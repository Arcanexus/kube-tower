"""Prometheus exporter: the last snapshot rendered as metrics (e.g. for a Grafana dashboard).

Metrics are computed on each scrape from the in-memory snapshot, so a series disappears
as soon as the image, chart or cluster is no longer found. To keep cardinality bounded:
- images are reported once (they are deduplicated across clusters), their usages separately;
- pods are only reported when no controller (Deployment, StatefulSet...) runs the same
  container in the same namespace, so pod names (which change on every rollout) are avoided;
- node images are reported as a count of nodes per cluster, not one series per node.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import UTC, datetime

from fastapi import APIRouter, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest, start_http_server
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily
from prometheus_client.registry import Collector

from kube_tower import __version__
from kube_tower.lifecycle import days_left, plain_version
from kube_tower.models import ImageReport, Severity, Snapshot, Status
from kube_tower.mutes import MuteCache
from kube_tower.versions import update_kind
from kube_tower.web.updates import AVAILABLE, available, chart_updates, image_updates

router = APIRouter()


def image_update(r: ImageReport) -> str:
    if r.status != Status.OUTDATED:
        return ""
    return update_kind(r.image.tag, r.latest_tag) or ("digest" if r.latest_digest else "")


def _workload_usages(r: ImageReport) -> set[tuple[str, str, str, str, str]]:
    """(cluster, namespace, kind, workload, container) running the image, without pods owned by a controller."""
    controllers = {(u.cluster, u.namespace, u.container) for u in r.usages if u.kind not in ("Pod", "Node")}
    return {
        (u.cluster, u.namespace or "", u.kind, u.name, u.container or "")
        for u in r.usages
        if u.kind != "Node" and (u.kind != "Pod" or (u.cluster, u.namespace, u.container) not in controllers)
    }


class SnapshotCollector(Collector):
    def __init__(self, backend, mutes=()):
        self.backend = backend
        self.mutes = mutes  # rules of `mutes`: muted updates and vulnerabilities are not counted
        self.mute_cache = MuteCache()

    def describe(self):
        return []  # labels depend on the snapshot: nothing to check at registration

    def collect(self):
        snap: Snapshot = self.mute_cache.snapshot(self.backend.snapshot, getattr(self.backend, "revision", None), self.mutes)
        yield self._muted(snap)
        yield from self._images(snap)
        yield from self._updates(snap)
        yield from self._vulnerabilities(snap)
        yield from self._security(snap)
        yield from self._charts(snap)
        yield from self._clusters(snap)
        yield from self._resources(snap)
        yield from self._scan(snap)

    def _images(self, snap: Snapshot):
        outdated = GaugeMetricFamily(
            "kube_tower_image_outdated",
            "1 if a newer version of the image is available, else 0 (one series per image, all clusters together)",
            labels=["image", "tag", "latest", "status", "update"],
        )
        workload = GaugeMetricFamily(
            "kube_tower_image_workload_info",
            "Workloads running the image (always 1); join with kube_tower_image_outdated on image and tag",
            labels=["cluster", "namespace", "kind", "workload", "container", "image", "tag"],
        )
        nodes = GaugeMetricFamily(
            "kube_tower_image_nodes",
            "Number of nodes of the cluster where the image is present (node.status.images)",
            labels=["cluster", "image", "tag"],
        )
        for r in snap.images:
            name, tag = r.image.name, r.image.tag or ""
            latest = r.latest_tag or (r.latest_digest or "" if r.status == Status.OUTDATED else "")
            outdated.add_metric([name, tag, latest, r.status.value, image_update(r)], r.status == Status.OUTDATED)
            for usage in sorted(_workload_usages(r)):
                workload.add_metric([*usage, name, tag], 1)
            for cluster, count in sorted(Counter(u.cluster for u in r.usages if u.kind == "Node").items()):
                nodes.add_metric([cluster, name, tag], count)
        return outdated, workload, nodes

    def _updates(self, snap: Snapshot):
        """Minor / patch and major updates told apart, and the age of the current and latest releases."""
        now = datetime.now(UTC)

        def days(when: datetime | None) -> float | None:
            return None if when is None else round((now - when).total_seconds() / 86400, 1)

        image_available = GaugeMetricFamily(
            "kube_tower_image_update_available",
            "1 if a newer release is published: update=minor for the same major version (minor or patch), "
            "update=major for a newer major version; version is the latest of each",
            labels=["image", "tag", "update", "version"],
        )
        image_age = GaugeMetricFamily(
            "kube_tower_image_release_age_days",
            "Days since the release of the current version, of the latest minor or patch release and of the "
            "latest major release (when newer) of the image; absent when the registry gives no date",
            labels=["image", "tag", "release", "version"],
        )
        for r in snap.images:
            name, tag = r.image.name, r.image.tag or ""
            kinds = available(r)
            minor, major = image_updates(r)
            versions = {"minor": minor[0] if "minor" in kinds else "", "major": major[0]}
            for kind in AVAILABLE:
                image_available.add_metric([name, tag, kind, versions[kind]], kind in kinds)
            current = r.current_released if r.image.tag else None
            for release, version, when in (
                ("current", tag, current),
                ("latest_minor", minor[0], minor[2]),
                ("latest_major", major[0], major[2]),
            ):
                if version and (age := days(when)) is not None:
                    image_age.add_metric([name, tag, release, version], age)
        chart_available = GaugeMetricFamily(
            "kube_tower_chart_update_available",
            "1 if a newer version of the chart is published: update=minor for the same major version (minor or "
            "patch), update=major for a newer major version; version is the latest of each",
            labels=["cluster", "application", "chart", "version_current", "update", "version"],
        )
        chart_age = GaugeMetricFamily(
            "kube_tower_chart_release_age_days",
            "Days since the release of the deployed version, of the latest minor or patch release and of the "
            "latest major release (when newer) of the chart; absent when the repository gives no date",
            labels=["cluster", "application", "chart", "release", "version"],
        )
        for c in snap.charts:
            kinds = available(c)
            minor, major = chart_updates(c)
            versions = {"minor": minor[0] if "minor" in kinds else "", "major": major[0]}
            for kind in AVAILABLE:
                chart_available.add_metric([c.cluster, c.application, c.chart, c.version, kind, versions[kind]], kind in kinds)
            for release, version, when in (
                ("current", c.version, c.current_released),
                ("latest_minor", *minor),
                ("latest_major", *major),
            ):
                if version and (age := days(when)) is not None:
                    chart_age.add_metric([c.cluster, c.application, c.chart, release, version], age)
        return image_available, image_age, chart_available, chart_age

    def _vulnerabilities(self, snap: Snapshot):
        total = GaugeMetricFamily(
            "kube_tower_image_vulnerabilities",
            "Known vulnerabilities of the image by severity (one series per image, all clusters together)",
            labels=["image", "tag", "severity", "source"],
        )
        fixable = GaugeMetricFamily(
            "kube_tower_image_vulnerabilities_fixable",
            "Vulnerabilities of the image fixed in a newer version of the package, by severity",
            labels=["image", "tag", "severity"],
        )
        eosl = GaugeMetricFamily(
            "kube_tower_image_os_eosl",
            "1 if the OS of the image is end of life (no more security fixes), else 0",
            labels=["image", "tag", "os"],
        )
        failed = GaugeMetricFamily(
            "kube_tower_image_vulnerability_scan_failed",
            "1 if the vulnerability scan of the image failed",
            labels=["image", "tag"],
        )
        for r in snap.images:
            v = r.vulnerabilities
            if v is None:
                continue
            name, tag = r.image.name, r.image.tag or ""
            failed.add_metric([name, tag], bool(v.message))
            if v.message:
                continue
            counts = v.counts()
            fixed = {s: sum(1 for x in v.vulnerabilities if x.severity == s and x.fixed_version) for s in Severity}
            for s in Severity:
                total.add_metric([name, tag, s.value, v.source], counts[s])
                fixable.add_metric([name, tag, s.value], fixed[s])
            if v.os:
                eosl.add_metric([name, tag, v.os], v.os_eosl)
        return total, fixable, eosl, failed

    def _security(self, snap: Snapshot):
        findings = GaugeMetricFamily(
            "kube_tower_security_findings",
            "Failed checks (and exposed secrets) of the Trivy Operator security reports, by namespace, type and severity",
            labels=["cluster", "namespace", "type", "severity"],
        )
        resources = GaugeMetricFamily(
            "kube_tower_security_resources",
            "Resources checked by Trivy Operator, by type, and whether they have findings",
            labels=["cluster", "type", "result"],
        )
        compliance = GaugeMetricFamily(
            "kube_tower_compliance_controls",
            "Controls of a Trivy Operator compliance report (CIS, NSA, PSS...), passed or failed",
            labels=["cluster", "compliance", "title", "result"],
        )
        totals: dict[tuple[str, str, str, str], int] = {}
        checked: dict[tuple[str, str, str], int] = {}
        for r in snap.security:
            for s, n in r.counts().items():
                key = (r.cluster, r.namespace or "", r.kind.value, s.value)
                totals[key] = totals.get(key, 0) + n
            key = (r.cluster, r.kind.value, "fail" if r.checks else "pass")
            checked[key] = checked.get(key, 0) + 1
        for labels, n in sorted(totals.items()):
            findings.add_metric(list(labels), n)
        for labels, n in sorted(checked.items()):
            resources.add_metric(list(labels), n)
        for c in snap.compliance:
            compliance.add_metric([c.cluster, c.id, c.title, "pass"], c.passed)
            compliance.add_metric([c.cluster, c.id, c.title, "fail"], c.failed)
        return findings, resources, compliance

    def _charts(self, snap: Snapshot):
        chart = GaugeMetricFamily(
            "kube_tower_chart_outdated",
            "1 if a newer version of the chart or of one of its subcharts is available, else 0",
            labels=[
                "cluster",
                "application",
                "destination_namespace",
                "chart",
                "source",
                "version",
                "latest",
                "status",
                "update",
                "manager",
            ],
        )
        dependency = GaugeMetricFamily(
            "kube_tower_chart_dependency_outdated",
            "1 if a newer version of the subchart is available, else 0",
            labels=["cluster", "application", "chart", "dependency", "version", "latest", "status", "update"],
        )
        for c in snap.charts:
            status = c.worst_status
            chart.add_metric(
                [
                    c.cluster,
                    c.application,
                    c.destination_namespace or "",
                    c.chart,
                    c.source_type,
                    c.version,
                    c.latest_version or "",
                    status.value,
                    update_kind(c.version, c.latest_version),
                    c.manager,
                ],
                status == Status.OUTDATED,
            )
            for d in c.dependencies:
                dependency.add_metric(
                    [
                        c.cluster,
                        c.application,
                        c.chart,
                        d.name,
                        d.version,
                        d.latest_version or "",
                        d.status.value if d.deployed else "not-deployed",
                        update_kind(d.version, d.latest_version),
                    ],
                    d.deployed and d.status == Status.OUTDATED,
                )
        return chart, dependency

    def _clusters(self, snap: Snapshot):
        reachable = GaugeMetricFamily("kube_tower_cluster_reachable", "1 if the cluster answered", labels=["cluster"])
        info = GaugeMetricFamily(
            "kube_tower_cluster_info", "Registered clusters (always 1)", labels=["cluster", "source", "version"]
        )
        for c in snap.clusters:
            reachable.add_metric([c.name], c.reachable)
            info.add_metric([c.name, c.source, c.version or ""], 1)
        # Nodes counted by group and version, not one series per node (Clusters page)
        nodes = GaugeMetricFamily(
            "kube_tower_nodes",
            "Nodes by role, node group, kubelet version and readiness",
            labels=["cluster", "role", "pool", "kubelet_version", "ready"],
        )
        counts = Counter((n.cluster, n.role, n.pool, n.kubelet_version, str(n.ready).lower()) for n in snap.nodes)
        for labels, count in sorted(counts.items()):
            nodes.add_metric(list(labels), count)
        # End of life and vulnerabilities of the Kubernetes and containerd versions (endoflife.date, OSV)
        eol = GaugeMetricFamily(
            "kube_tower_kubernetes_end_of_life_days",
            "Days until the end of life of the Kubernetes version of the API server (negative once passed)",
            labels=["cluster", "version", "cycle"],
        )
        platform = {(p.component, p.version): p for p in snap.platform}
        for c in snap.clusters:
            p = platform.get(("kubernetes", plain_version(c.version)))
            if p and (left := days_left(p.end_of_life)) is not None:
                eol.add_metric([c.name, c.version or "", p.cycle], left)
        cves = GaugeMetricFamily(
            "kube_tower_platform_vulnerabilities",
            "Known vulnerabilities of a Kubernetes or containerd version run by the clusters, by severity",
            labels=["component", "version", "severity"],
        )
        for p in snap.platform:
            for severity, count in p.counts().items():
                if count:
                    cves.add_metric([p.component, p.version, severity.value], count)
        deprecated = GaugeMetricFamily(
            "kube_tower_deprecated_api_requested",
            "Deprecated APIs requested since the API server started (always 1), with the release that removes them",
            labels=["cluster", "group", "version", "resource", "subresource", "removed_release"],
        )
        for a in snap.deprecated_apis:
            deprecated.add_metric([a.cluster, a.group, a.version, a.resource, a.subresource, a.removed_release], 1)
        return reachable, info, nodes, eol, cves, deprecated

    def _resources(self, snap: Snapshot):
        """The CPU and memory recommendations of krr: current and recommended values per container, and the
        containers by fit per cluster."""
        labels = ["cluster", "namespace", "kind", "workload", "container", "resource", "type"]
        current = GaugeMetricFamily(
            "kube_tower_resources_current",
            "Current request or limit of a container (CPU in cores, memory in bytes); absent when not set",
            labels=labels,
        )
        recommended = GaugeMetricFamily(
            "kube_tower_resources_recommended",
            "Request or limit that krr recommends (CPU in cores, memory in bytes); absent when none (no limit, not enough data)",
            labels=labels,
        )
        fits = GaugeMetricFamily(
            "kube_tower_resources_containers",
            "Containers analysed by krr, by fit of their requests and limits (critical, warning, ok, good, unknown)",
            labels=["cluster", "fit"],
        )
        for r in snap.resources:
            for resource, kind, value in r.values:
                series = [r.cluster, r.namespace, r.kind, r.name, r.container, resource, kind]
                if value.current is not None:
                    current.add_metric(series, value.current)
                if value.known and value.recommended is not None:
                    recommended.add_metric(series, value.recommended)
        counts = Counter((r.cluster, r.fit.value) for r in snap.resources)
        for (cluster, fit), n in sorted(counts.items()):
            fits.add_metric([cluster, fit], n)
        yield current
        yield recommended
        yield fits

    def _scan(self, snap: Snapshot):
        build = GaugeMetricFamily("kube_tower_build_info", "kube-tower version (always 1)", labels=["version"])
        build.add_metric([__version__], 1)
        yield build
        last = GaugeMetricFamily("kube_tower_last_scan_timestamp_seconds", "End of the last scan (Unix time)")
        duration = GaugeMetricFamily("kube_tower_last_scan_duration_seconds", "Duration of the last scan")
        errors = GaugeMetricFamily(
            "kube_tower_last_scan_errors",
            "Non fatal errors of the last scan (e.g. a forbidden resource, a registry that cannot be queried)",
        )
        vulnerabilities = GaugeMetricFamily(
            "kube_tower_last_vulnerability_scan_timestamp_seconds", "End of the last vulnerability scan (Unix time)"
        )
        if snap.vulnerabilities_finished_at:
            vulnerabilities.add_metric([], snap.vulnerabilities_finished_at.timestamp())
        if snap.finished_at:
            last.add_metric([], snap.finished_at.timestamp())
            if snap.started_at:
                duration.add_metric([], (snap.finished_at - snap.started_at).total_seconds())
            errors.add_metric([], len(snap.errors))
        yield from (last, duration, errors, vulnerabilities)
        yield GaugeMetricFamily("kube_tower_scan_in_progress", "1 while a scan is running", value=int(bool(self.backend.running)))
        scans = CounterMetricFamily("kube_tower_scans", "Scans since start, by result", labels=["result"])
        for result, count in sorted(self.backend.scans_total.items()):
            scans.add_metric([result], count)
        yield scans

    @staticmethod
    def _muted(snap: Snapshot) -> GaugeMetricFamily:
        """What the rules of `mutes` hide now: image and chart updates, vulnerabilities."""
        muted = GaugeMetricFamily("kube_tower_muted", "Updates and vulnerabilities muted by the rules of mutes", labels=["kind"])
        muted.add_metric(["image"], sum(1 for r in snap.images if r.muted))
        muted.add_metric(["chart"], sum(1 for c in snap.charts for d in (c, *(d for _, d in c.walk())) if d.muted))
        muted.add_metric(["vulnerability"], sum(len(r.vulnerabilities.muted) for r in snap.images if r.vulnerabilities))
        return muted


def start_metrics_server(backend, mutes, port: int, addr: str = "0.0.0.0"):  # noqa: S104 - the pod's own port
    """A second HTTP server serving only /metrics (settings.metricsPort), in a thread: (server, thread)."""
    registry = CollectorRegistry(auto_describe=False)
    registry.register(SnapshotCollector(backend, mutes))
    return start_http_server(port, addr, registry)


@router.get("/metrics", include_in_schema=False)
async def metrics(request: Request) -> Response:
    registry = CollectorRegistry(auto_describe=False)
    registry.register(SnapshotCollector(request.app.state.backend, request.app.state.settings.mutes))
    # In a thread: one series per image, chart and vulnerability count, the pages wait for nothing.
    return Response(await asyncio.to_thread(generate_latest, registry), media_type=CONTENT_TYPE_LATEST)

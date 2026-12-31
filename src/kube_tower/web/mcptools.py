"""Tools of the MCP server (web/mcp.py): what an AI agent may read and do in kube-tower.

Every tool reads the snapshot as the user of the request sees it (the rules of `mutes` applied, only the
clusters of their roles), like the pages and the JSON API. The answers are compact JSON, cut in pages
(`limit`, `offset`), so that a large installation does not fill the context of the agent. The action tools
(scan, rescan, retry) are only offered to a user whose role has their permission.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from fastapi import Request

from kube_tower.lifecycle import plain_version
from kube_tower.models import ChartDependency, ChartReport, ImageReport, Severity, Snapshot, Status
from kube_tower.web.login import snapshot_of
from kube_tower.web.metrics import image_update
from kube_tower.web.summary import counters, todo, workloads
from kube_tower.web.ui import urgency
from kube_tower.web.updates import available, chart_updates, image_updates

log = logging.getLogger(__name__)

MAX_LIMIT = 200  # rows of one page of a list tool
DETAIL_LIMIT = 50  # usages, vulnerabilities... of one detail tool
STATUSES = [s.value for s in Status]
SEVERITIES = [s.value for s in Severity]


class ToolError(Exception):
    """A tool could not answer (unknown image, bad argument): told to the agent as an error result."""


@dataclass
class Tool:
    name: str
    title: str
    description: str
    run: Callable[[Request, dict], Awaitable[Any] | Any]
    properties: dict = field(default_factory=dict)
    required: list[str] = field(default_factory=list)
    permission: str = ""  # an action: offered only to the users with this permission
    idempotent: bool = True

    def definition(self) -> dict:
        """As tools/list gives it."""
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": self.properties,
                "required": self.required,
                "additionalProperties": False,
            },
            "annotations": {
                "title": self.title,
                "readOnlyHint": not self.permission,
                "destructiveHint": False,
                "idempotentHint": self.idempotent,
                "openWorldHint": False,
            },
        }


# JSON Schemas of the arguments shared by several tools
CLUSTER = {"type": "string", "description": "Only this cluster (its name, as list_clusters gives it)."}
RUNNING = {
    "type": "boolean",
    "default": True,
    "description": "Only the images a pod runs (true, as the UI by default); false adds the images only declared "
    "by workloads without pods or cached on nodes.",
}
QUERY = {"type": "string", "description": "Only the items whose name contains this text (case ignored)."}
UPDATE = {
    "type": "string",
    "enum": ["minor", "major", "any"],
    "description": "Only the items with this kind of update available: minor (a newer minor or patch release of "
    "the same major version), major, or any.",
}
LIMIT = {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": 50, "description": "Rows of this page."}
OFFSET = {"type": "integer", "minimum": 0, "default": 0, "description": "Rows to skip: next_offset of the previous page."}
REF = {
    "type": "string",
    "description": "Image reference as list_images gives it, e.g. docker.io/library/redis:7.2.4. A part of it "
    "that matches one image only also works (redis:7.2.4).",
}
CHART_KEY = {
    "cluster": {"type": "string", "description": "Cluster of the application."},
    "namespace": {"type": "string", "description": "Namespace of the application (argocd for an ArgoCD Application)."},
    "application": {"type": "string", "description": "Name of the application (ArgoCD Application, Flux HelmRelease)."},
    "chart": {"type": "string", "description": "Name of the chart."},
}


def _str(args: dict, name: str, default: str = "") -> str:
    value = args.get(name, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ToolError(f"{name} must be a string")
    return value.strip()


def _bool(args: dict, name: str, default: bool) -> bool:
    value = args.get(name, default)
    if not isinstance(value, bool):
        raise ToolError(f"{name} must be true or false")
    return value


def _int(args: dict, name: str, default: int, low: int, high: int) -> int:
    value = args.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolError(f"{name} must be an integer from {low} to {high}")
    return value


def _choice(args: dict, name: str, choices: list[str]) -> str:
    value = _str(args, name).lower()
    if value and value not in choices:
        raise ToolError(f"{name} must be one of {', '.join(choices)}")
    return value


def _when(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _page(rows: list, args: dict) -> dict:
    limit, offset = _int(args, "limit", 50, 1, MAX_LIMIT), _int(args, "offset", 0, 0, 10**9)
    items = rows[offset : offset + limit]
    end = offset + len(items)
    return {"total": len(rows), "offset": offset, "items": items, "next_offset": end if end < len(rows) else None}


def _check_cluster(snap: Snapshot, cluster: str) -> None:
    if cluster and cluster not in {c.name for c in snap.clusters}:
        names = ", ".join(c.name for c in snap.clusters) or "none"
        raise ToolError(f"no cluster {cluster!r}: the clusters are {names}")


def _wanted(kinds: set[str], update: str) -> bool:
    return not update or (bool(kinds) if update == "any" else update in kinds)


# Images


def _vulnerability_counts(r: ImageReport) -> dict | str:
    v = r.vulnerabilities
    if v is None:
        return "not scanned"
    if v.message:
        return f"scan failed: {v.message}"
    counts = v.counts()
    return {
        "critical": counts[Severity.CRITICAL],
        "high": counts[Severity.HIGH],
        "medium": counts[Severity.MEDIUM],
        "low": counts[Severity.LOW],
        "fixable": v.fixable,
    }


def image_row(r: ImageReport) -> dict:
    (minor, *_), (major, *_) = image_updates(r)
    kinds = available(r)
    row = {
        "image": str(r.image),
        "status": r.status.value,
        "tag": r.image.tag,
        "update": image_update(r) or None,  # major, minor, patch, newer or digest (same tag pushed again)
        "minorUpdate": minor if "minor" in kinds else None,
        "majorUpdate": major or None,
        "clusters": r.clusters,
        "workloads": workloads(r),
        "running": r.running,
        "vulnerabilities": _vulnerability_counts(r),
    }
    if r.message:
        row["message"] = r.message
    if r.muted:
        row["muted"] = {"rule": r.muted.rule, "reason": r.muted.reason, "expires": r.muted.expires or None}
    return row


def _images(snap: Snapshot, args: dict) -> list[ImageReport]:
    cluster, running = _str(args, "cluster"), _bool(args, "running_only", True)
    _check_cluster(snap, cluster)
    return [r for r in snap.images if (not running or r.running) and (not cluster or cluster in r.clusters)]


def list_images(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    namespace, query = _str(args, "namespace"), _str(args, "query").lower()
    status, update = _choice(args, "status", STATUSES), _choice(args, "update", ["minor", "major", "any"])
    rows = [
        r
        for r in _images(snap, args)
        if (not namespace or any(u.namespace == namespace for u in r.usages))
        and (not query or query in str(r.image).lower())
        and (not status or r.status.value == status)
        and _wanted(available(r), update)
    ]
    return _page([image_row(r) for r in sorted(rows, key=urgency)], args)


def _find_image(snap: Snapshot, ref: str) -> ImageReport:
    if not ref:
        raise ToolError("ref is required")
    if report := snap.image(ref):
        return report
    found = [r for r in snap.images if ref.lower() in str(r.image).lower()]
    if len(found) == 1:
        return found[0]
    if not found:
        raise ToolError(f"no image matches {ref!r} in the last scan: list_images gives their references")
    names = ", ".join(str(r.image) for r in found[:10])
    raise ToolError(f"{len(found)} images match {ref!r}, give the full reference: {names}{'...' if len(found) > 10 else ''}")


def _vulnerabilities(r: ImageReport) -> list[dict]:
    v = r.vulnerabilities
    if v is None or v.message:
        return []
    order = list(Severity)
    rows = sorted(v.vulnerabilities, key=lambda x: (order.index(x.severity), not x.fixed_version, -(x.score or 0), x.id))
    return [
        {
            "id": x.id,
            "severity": x.severity.value,
            "package": x.package,
            "installed": x.installed_version,
            "fixed": x.fixed_version or None,
            "score": x.score,
            "title": x.title,
        }
        for x in rows
    ]


def get_image(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    r = _find_image(snap, _str(args, "ref"))
    (minor, _, minor_released), (major, _, major_released) = image_updates(r)
    usages = [u for u in r.usages if u.kind != "Node"]
    out = (
        image_row(r)
        | {
            "registry": r.image.registry,
            "repository": r.image.repository,
            "digest": r.image.digest,
            "latestTag": r.latest_tag,
            "currentReleased": _when(r.current_released),
            "minorReleased": _when(minor_released) if minor else None,
            "majorReleased": _when(major_released) if major else None,
            "pushedAgain": r.pushed_again,  # running digests older than the build now published under the tag
            "usedBy": [
                {
                    "cluster": u.cluster,
                    "namespace": u.namespace,
                    "kind": u.kind,
                    "name": u.name,
                    "container": u.container,
                    "owner": u.owner,
                }
                for u in usages[:DETAIL_LIMIT]
            ],
            "usages": len(usages),
            "nodesCaching": sum(1 for u in r.usages if u.kind == "Node"),
        }
    )
    if (v := r.vulnerabilities) is not None and not v.message:
        found = _vulnerabilities(r)
        out["scan"] = {"source": v.source, "scannedAt": _when(v.scanned_at), "os": v.os, "osEndOfLife": v.os_eosl}
        out["vulnerabilityList"] = found[:DETAIL_LIMIT]
        out["vulnerabilitiesMuted"] = len(v.muted)
        if len(found) > DETAIL_LIMIT:
            out["vulnerabilityListCut"] = f"first {DETAIL_LIMIT} of {len(found)}, most severe first"
    return out


# Helm charts


def chart_row(c: ChartReport) -> dict:
    (minor, _), (major, _) = chart_updates(c)
    kinds = available(c)
    row = {
        "cluster": c.cluster,
        "namespace": c.app_namespace,
        "application": c.application,
        "chart": c.chart,
        "version": c.version,
        "status": c.status.value,
        "minorUpdate": minor if "minor" in kinds else None,
        "majorUpdate": major or None,
        "repository": c.repository,
        "source": c.source_type,
        "manager": c.manager,
        "destinationNamespace": c.destination_namespace,
        "subchartsOutdated": sum(1 for _, d in c.walk() if d.deployed and d.status == Status.OUTDATED),
    }
    if c.message:
        row["message"] = c.message
    if c.muted:
        row["muted"] = {"rule": c.muted.rule, "reason": c.muted.reason, "expires": c.muted.expires or None}
    return row


def list_charts(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    cluster, namespace, query = _str(args, "cluster"), _str(args, "namespace"), _str(args, "query").lower()
    status, update = _choice(args, "status", STATUSES), _choice(args, "update", ["minor", "major", "any"])
    _check_cluster(snap, cluster)
    rows = [
        c
        for c in snap.charts
        if (not cluster or c.cluster == cluster)
        and (not namespace or namespace in (c.app_namespace, c.destination_namespace))
        and (not query or query in f"{c.application} {c.chart}".lower())
        and (not status or c.status.value == status)
        and _wanted(available(c), update)
    ]
    rank = {Status.OUTDATED: 0, Status.ERROR: 1, Status.UNKNOWN: 2, Status.UP_TO_DATE: 3}
    rows.sort(key=lambda c: ("major" not in available(c), rank.get(c.worst_status, 4), c.cluster, c.application, c.chart))
    return _page([chart_row(c) for c in rows], args)


def _dependency(d: ChartDependency) -> dict:
    out = {
        "name": d.alias or d.name,
        "chart": d.name,
        "version": d.version,
        "latestVersion": d.latest_version,
        "status": d.status.value,
        "repository": d.repository,
    }
    if d.not_deployed is not None:
        out["notDeployed"] = d.not_deployed or True
    if d.message:
        out["message"] = d.message
    if d.dependencies:
        out["dependencies"] = [_dependency(x) for x in d.dependencies]
    return out


def get_chart(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    key = [_str(args, k) for k in CHART_KEY]
    if not all(key):
        raise ToolError("cluster, namespace, application and chart are required (as list_charts gives them)")
    c = snap.chart(*key)
    if c is None:
        raise ToolError(f"no chart {key[3]!r} of application {key[1]}/{key[2]} in cluster {key[0]!r}: see list_charts")
    (minor, minor_released), (major, major_released) = chart_updates(c)
    return chart_row(c) | {
        "latestVersion": c.latest_version,
        "currentReleased": _when(c.current_released),
        "minorReleased": _when(minor_released) if minor else None,
        "majorReleased": _when(major_released) if major else None,
        "gitRef": c.git_ref,
        "path": c.path,
        "valueFiles": [f.path for f in c.value_files],
        "dependencies": [_dependency(d) for d in c.dependencies],
    }


# Vulnerabilities


def list_vulnerabilities(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    raw = args.get("severities", ["critical", "high"])
    if not isinstance(raw, list) or not all(isinstance(s, str) for s in raw):
        raise ToolError(f"severities must be a list of {', '.join(SEVERITIES)}")
    wanted = {s.lower() for s in raw} or set(SEVERITIES)
    if bad := wanted - set(SEVERITIES):
        raise ToolError(f"unknown severities {', '.join(sorted(bad))}: expected {', '.join(SEVERITIES)}")
    fixable, query = _bool(args, "fixable_only", False), _str(args, "query").lower()
    found: dict[str, dict] = {}
    for r in _images(snap, args):
        v = r.vulnerabilities
        if v is None or v.message:
            continue
        for x in v.vulnerabilities:
            if x.severity.value not in wanted or (fixable and not x.fixed_version):
                continue
            if query and query not in f"{x.id} {x.package} {r.image}".lower():
                continue
            row = found.setdefault(
                x.id,
                {
                    "id": x.id,
                    "severity": x.severity.value,
                    "score": x.score,
                    "title": x.title,
                    "url": x.url or None,
                    "packages": set(),
                    "fixedVersions": set(),
                    "images": [],
                },
            )
            row["packages"].add(x.package)
            if x.fixed_version:
                row["fixedVersions"].add(x.fixed_version)
            if str(r.image) not in row["images"]:
                row["images"].append(str(r.image))
    order = SEVERITIES
    rows = sorted(found.values(), key=lambda x: (order.index(x["severity"]), -len(x["images"]), -(x["score"] or 0), x["id"]))
    for row in rows:
        row["packages"], row["fixedVersions"] = sorted(row["packages"]), sorted(row["fixedVersions"])
        row["imageCount"], row["images"] = len(row["images"]), row["images"][:5]
    return _page(rows, args)


def get_vulnerability(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    cve = _str(args, "id")
    if not cve:
        raise ToolError("id is required, e.g. CVE-2024-3094")
    images, about = [], None
    for r in snap.images:
        v = r.vulnerabilities
        if v is None or v.message:
            continue
        for x in v.vulnerabilities + v.muted:
            if x.id.lower() == cve.lower():
                about = about or x
                images.append(
                    {
                        "image": str(r.image),
                        "package": x.package,
                        "installed": x.installed_version,
                        "fixed": x.fixed_version or None,
                        "clusters": r.clusters,
                        "running": r.running,
                        "muted": x.muted.reason or True if x.muted else False,
                    }
                )
    platform = [
        {"component": p.component, "version": p.version, "fixed": x.fixed_version or None}
        for p in snap.platform
        for x in p.vulnerabilities
        if x.id.lower() == cve.lower()
    ]
    if about is None and not platform:
        raise ToolError(f"{cve} was not found in the images nor the Kubernetes versions of the last scan")
    source = about or next(x for p in snap.platform for x in p.vulnerabilities if x.id.lower() == cve.lower())
    return {
        "id": source.id,
        "severity": source.severity.value,
        "score": source.score,
        "title": source.title,
        "url": source.url or None,
        "images": images[:DETAIL_LIMIT],
        "imageCount": len(images),
        "platform": platform,
    }


# Clusters and scans


def list_clusters(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    rows = []
    for c in snap.clusters:
        nodes = [n for n in snap.nodes if n.cluster == c.name]
        k8s = next((p for p in snap.platform if p.component == "kubernetes" and p.version == plain_version(c.version)), None)
        images = [r for r in snap.images if c.name in r.clusters and r.running]
        row = {
            "name": c.name,
            "reachable": c.reachable,
            "version": c.version,
            "source": c.source,
            "nodes": len(nodes),
            "nodesNotReady": sum(1 for n in nodes if not n.ready),
            "imagesRunning": len(images),
            "imagesOutdated": sum(1 for r in images if r.status == Status.OUTDATED),
            "charts": sum(1 for x in snap.charts if x.cluster == c.name),
            "chartsOutdated": sum(1 for x in snap.charts if x.cluster == c.name and x.status == Status.OUTDATED),
            "deprecatedApis": [
                {"apiVersion": d.api_version, "resource": d.resource, "removedIn": d.removed_release or None}
                for d in snap.deprecated_apis
                if d.cluster == c.name
            ],
        }
        if c.message:
            row["message"] = c.message
        if k8s is not None and not k8s.message:
            row["kubernetes"] = {
                "cycle": k8s.cycle,
                "endOfLife": k8s.end_of_life or None,
                "latestPatch": k8s.latest or None,
                "newestMinor": k8s.minor_latest or None,
                "minorsBehind": k8s.minors_behind,
                "newestMajor": k8s.major_latest or None,
                "vulnerabilities": len(k8s.vulnerabilities),
            }
        rows.append(row)
    return {"clusters": rows}


def get_summary(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    cluster = _str(args, "cluster")
    _check_cluster(snap, cluster)
    return counters(snap, running=_bool(args, "running_only", True), cluster=cluster) | {
        "lastScan": _when(snap.finished_at),
        "scanning": bool(request.app.state.backend.running),
    }


def list_todo(request: Request, args: dict) -> dict:
    snap = snapshot_of(request)
    cluster, limit = _str(args, "cluster"), _int(args, "limit", 20, 1, MAX_LIMIT)
    _check_cluster(snap, cluster)
    items, total = todo(snap, running=_bool(args, "running_only", True), cluster=cluster, limit=limit, per_kind=limit)
    return {
        "total": total,
        "items": [{"kind": t.tag, "level": t.level, "title": t.title, "detail": t.detail, "hint": t.hint} for t in items],
    }


def get_scan_status(request: Request, args: dict) -> dict:
    backend = request.app.state.backend
    snap = snapshot_of(request)
    return {
        "scanning": bool(backend.running),
        "checkingVersions": bool(backend.checking_versions),
        "busy": backend.busy,
        "startedAt": _when(snap.started_at),
        "finishedAt": _when(snap.finished_at),
        "vulnerabilitiesFinishedAt": _when(snap.vulnerabilities_finished_at),
        "rescanning": len(backend.rescanning),
        "errors": snap.errors[:20],
        "images": len(snap.images),
        "charts": len(snap.charts),
        "clusters": len(snap.clusters),
    }


# Actions


def _started(error: str | None, what: str) -> dict:
    if error:
        return {"started": False, "reason": error}
    return {"started": True, "next": f"{what}: get_scan_status tells when it is over"}


async def start_scan(request: Request, args: dict) -> dict:
    if await request.app.state.backend.trigger():
        return {"started": True, "next": "a full scan takes minutes: get_scan_status tells when it is over"}
    return {"started": False, "reason": "a scan is already running"}


async def rescan_image(request: Request, args: dict) -> dict:
    backend = request.app.state.backend
    seen = _find_image(snapshot_of(request), _str(args, "ref"))
    if (report := backend.snapshot.image(str(seen.image))) is None:  # the report the rescan updates
        raise ToolError(f"image {seen.image} is no longer in the last scan")
    versions, vulnerabilities = _bool(args, "versions", True), _bool(args, "vulnerabilities", True)
    if not versions and not vulnerabilities:
        raise ToolError("versions and vulnerabilities are both false: nothing to check")
    error = await backend.rescan_image(report, versions, vulnerabilities)
    return {"image": str(report.image)} | _started(error, "the tags of this image are checked again")


async def rescan_chart(request: Request, args: dict) -> dict:
    key = [_str(args, k) for k in CHART_KEY]
    if not all(key):
        raise ToolError("cluster, namespace, application and chart are required (as list_charts gives them)")
    if (report := snapshot_of(request).chart(*key)) is None:
        raise ToolError(f"no chart {key[3]!r} of application {key[1]}/{key[2]} in cluster {key[0]!r}: see list_charts")
    error = await request.app.state.backend.rescan_chart(report)
    return _started(error, "the chart and its subcharts are checked again")


async def retry_failed(request: Request, args: dict) -> dict:
    error = await request.app.state.backend.retry_failed()
    return _started(error, "every image, vulnerability scan and chart that failed is checked again")


TOOLS = [
    Tool(
        "get_summary",
        "Summary",
        "Counters of the Overview page: clusters (unreachable), images and Helm charts (outdated, minor or major "
        "update available, errors), images with critical or high CVEs, distinct critical and high CVEs, critical "
        "CVEs with a fix, end of life base images, items to act on, time of the last scan. Start here.",
        get_summary,
        {"cluster": CLUSTER, "running_only": RUNNING},
    ),
    Tool(
        "list_todo",
        "To do",
        "What to act on first, most urgent first: unreachable clusters, critical CVEs with a fix, failed checks, "
        "major updates of images and charts, tags pushed again with a new build, end of life base images.",
        list_todo,
        {"cluster": CLUSTER, "running_only": RUNNING, "limit": LIMIT | {"default": 20}},
    ),
    Tool(
        "list_images",
        "Container images",
        "Container images of the clusters (running or not) with their current tag, the newest minor or patch "
        "release and the newest major release found in their registry, the clusters and workloads using them and "
        "their vulnerability counts. Most urgent first (critical CVEs with a fix, then outdated, major first).",
        list_images,
        {
            "cluster": CLUSTER,
            "namespace": {"type": "string", "description": "Only the images used in this namespace."},
            "query": QUERY,
            "status": {
                "type": "string",
                "enum": STATUSES,
                "description": "Only the images in this state of their version check.",
            },
            "update": UPDATE,
            "running_only": RUNNING,
            "limit": LIMIT,
            "offset": OFFSET,
        },
    ),
    Tool(
        "get_image",
        "Image detail",
        "One image: its versions and their release dates, digests pushed again, the workloads using it, the "
        "vulnerabilities found in it (most severe first, with the version that fixes them).",
        get_image,
        {"ref": REF},
        ["ref"],
    ),
    Tool(
        "list_charts",
        "Helm charts",
        "Helm charts deployed by ArgoCD Applications or Flux HelmReleases, with their version, the newest minor and "
        "major releases in their repository and the number of outdated subcharts. Major updates first.",
        list_charts,
        {
            "cluster": CLUSTER,
            "namespace": {"type": "string", "description": "Only the applications in, or deploying to, this namespace."},
            "query": QUERY,
            "status": {
                "type": "string",
                "enum": STATUSES,
                "description": "Only the charts in this state of their version check.",
            },
            "update": UPDATE,
            "limit": LIMIT,
            "offset": OFFSET,
        },
    ),
    Tool(
        "get_chart",
        "Helm chart detail",
        "One Helm chart of an application: versions and release dates, source (repository, git path and ref), "
        "value files and the tree of its subcharts with their own versions.",
        get_chart,
        CHART_KEY,
        list(CHART_KEY),
    ),
    Tool(
        "list_vulnerabilities",
        "Vulnerabilities",
        "CVEs found in the images (Trivy), one row per CVE with the packages, fixed versions and images affected. "
        "Most severe first, then the most widespread.",
        list_vulnerabilities,
        {
            "severities": {
                "type": "array",
                "items": {"type": "string", "enum": SEVERITIES},
                "default": ["critical", "high"],
                "description": "Severities to list.",
            },
            "fixable_only": {"type": "boolean", "default": False, "description": "Only the CVEs with a fixed version."},
            "cluster": CLUSTER,
            "query": {"type": "string", "description": "Only the CVEs whose id, package or image contains this text."},
            "running_only": RUNNING,
            "limit": LIMIT,
            "offset": OFFSET,
        },
    ),
    Tool(
        "get_vulnerability",
        "CVE detail",
        "One CVE: its severity, score and title, every image where it was found (package, installed and fixed "
        "versions) and the Kubernetes or containerd versions it affects.",
        get_vulnerability,
        {"id": {"type": "string", "description": "CVE, GHSA... id, e.g. CVE-2024-3094."}},
        ["id"],
    ),
    Tool(
        "list_clusters",
        "Clusters",
        "The clusters: reachable or not, Kubernetes version, end of life and newer releases, nodes, deprecated APIs "
        "still requested, images and charts outdated.",
        list_clusters,
    ),
    Tool(
        "get_scan_status",
        "Scan status",
        "Whether a scan runs, when the last one started and ended, its errors, the rescans in progress.",
        get_scan_status,
    ),
    Tool(
        "start_scan",
        "Start a scan",
        "Start a full scan of every cluster, registry and Helm repository now (they also run on a schedule).",
        start_scan,
        permission="scan",
        idempotent=False,
    ),
    Tool(
        "rescan_image",
        "Rescan an image",
        "Check one image again: its versions in the registry and/or its vulnerabilities (every tag of the same "
        "repository is checked). Useful right after an update was deployed.",
        rescan_image,
        {
            "ref": REF,
            "versions": {"type": "boolean", "default": True, "description": "Check the registry for newer versions."},
            "vulnerabilities": {"type": "boolean", "default": True, "description": "Scan the vulnerabilities again."},
        },
        ["ref"],
        permission="rescan",
        idempotent=False,
    ),
    Tool(
        "rescan_chart",
        "Rescan a Helm chart",
        "Check one Helm chart and its subcharts again in their repositories.",
        rescan_chart,
        CHART_KEY,
        list(CHART_KEY),
        permission="rescan",
        idempotent=False,
    ),
    Tool(
        "retry_failed",
        "Retry what failed",
        "Check again every image, vulnerability scan and chart that failed in the last scan.",
        retry_failed,
        permission="retry",
        idempotent=False,
    ),
]
BY_NAME = {t.name: t for t in TOOLS}
ACTION_PERMISSIONS = frozenset(t.permission for t in TOOLS if t.permission)

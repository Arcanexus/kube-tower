"""Runs a full scan (discover clusters, collect, check) and keeps the last result in memory.

kube-tower is stateless: the latest Snapshot only lives in memory and is rebuilt
periodically and at startup. Scans run in a dedicated worker thread with its own event
loop and each cluster is collected in its own thread, so the web server (UI, API,
/healthz) stays responsive while a scan is running.

A full scan is split in tasks (tasks.py: collect a cluster, check versions, scan with Trivy) run by
the worker and trivy roles (worker.py); today every role runs in this process (LocalRunner).

One image or chart can also be rescanned on its own (from the UI or the API): its report is
checked again in a worker thread and updated in place in the current Snapshot.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import fnmatch
import logging
from collections.abc import AsyncIterator, Callable, Coroutine, Iterable
from datetime import UTC, datetime
from functools import partial

from kube_tower.clusters import Cluster, ClusterRegistry
from kube_tower.collectors.vulnerabilities import pick_report
from kube_tower.config import Settings
from kube_tower.lifecycle import lookup, platform_versions
from kube_tower.models import (
    ChartReport,
    ImageRef,
    ImageReport,
    ResourceRecommendation,
    ResourceScan,
    Snapshot,
    Status,
    VulnerabilityReport,
)
from kube_tower.mutes import mute_snapshot
from kube_tower.notify import Notifier, compose, new_findings
from kube_tower.registry.auth import AuthResults, Credentials, TokenCache
from kube_tower.registry.helm import HelmClient, IndexCache
from kube_tower.registry.oci import OCIClient
from kube_tower.registry.transport import RateLimits
from kube_tower.store import MemorySnapshotStore, SnapshotStore
from kube_tower.tasks import (
    CheckChartsTask,
    CheckImagesTask,
    CollectResult,
    CollectTask,
    LocalRunner,
    QueueRunner,
    ResourcesResult,
    ResourcesTask,
    Result,
    ScanVulnerabilitiesResult,
    ScanVulnerabilitiesTask,
    Task,
    TaskRunner,
)
from kube_tower.trivy import TrivyScanner, merge_scan_errors
from kube_tower.worker import Worker, run_in_thread

log = logging.getLogger(__name__)

KRR_RUNS = 2  # clusters analysed by krr at the same time (each run reads two weeks of Prometheus data)


@dataclasses.dataclass
class Activity:
    """Something running (or waiting to run) in the scanner, listed on the Administration page."""

    name: str
    state: str  # running, waiting
    started_at: datetime | None = None


def check_errors(snap: Snapshot) -> list[str]:
    """Version check failures, listed with the collection errors in the scan errors."""
    errors = [f"image {r.image}: {r.message}" for r in snap.images if r.status == Status.ERROR]
    for c in snap.charts:
        if c.status == Status.ERROR:
            errors.append(f"[{c.cluster}] chart {c.chart} of application {c.application}: {c.message}")
        errors += [
            f"[{c.cluster}] subchart {d.name} {d.version} of application {c.application}: {d.message}"
            for top in c.dependencies
            for _, d in top.walk()
            if d.status == Status.ERROR and d.deployed
        ]
    return errors


class Scanner:
    """The controller role: schedules the scans and the rescans, runs their tasks with `runner` and keeps the
    Snapshot in `store`. Without a runner, the tasks run on the Worker of this process (every role together).
    """

    def __init__(
        self,
        settings: Settings,
        registry: ClusterRegistry | None = None,
        store: SnapshotStore | None = None,
        runner: TaskRunner | None = None,
    ):
        self.settings = settings
        self.registry = registry or ClusterRegistry(settings.clusters)
        self.store = store or MemorySnapshotStore()
        # Changes at each new snapshot or result set in it (UI pods of other processes fetch it again then).
        self.revision = 0
        # The worker of this process: administration actions still use it directly.
        self.worker = Worker(settings)
        self.runner = runner or LocalRunner(self.worker)
        # A scan has two phases, each with its lock: the version checks (`_lock`), then the Trivy scans
        # (`_trivy_lock`). The next scan and the rescans can start while the Trivy phase runs.
        self._lock = asyncio.Lock()
        self._trivy_lock = asyncio.Lock()
        self._task: asyncio.Task | None = None
        self.scans_total = {"success": 0, "failure": 0}  # exported as kube_tower_scans_total
        # Keys (see image_key / chart_key) of the images and charts being rescanned on their own.
        self.rescanning: set[tuple] = set()
        self._rescans: set[asyncio.Task] = set()  # keeps the background rescans referenced
        # Start times of the scan phases in progress, and of the rescans (by key, with their name).
        self.versions_started_at: datetime | None = None
        self.trivy_started_at: datetime | None = None
        self.resources_started_at: datetime | None = None
        self.trivy_waiting = 0  # scans whose versions are checked, waiting for the Trivy phase of another one
        self._rescan_started: dict[tuple, tuple[str, datetime]] = {}
        # Set while an administration action holds the scan lock (e.g. Trivy database update): why scans must wait.
        self.busy: str | None = None

    @property
    def snapshot(self) -> Snapshot:
        return self.store.get()

    @snapshot.setter
    def snapshot(self, snap: Snapshot) -> None:
        self.store.set(snap)
        self.revision += 1

    def _changed(self) -> None:
        """The snapshot was changed in place: the UIs and the store take it again."""
        self.store.changed()
        self.revision += 1

    # State of the worker of this process (Trivy results, registry tokens...), kept between scans.

    @property
    def _clusters(self) -> dict[str, Cluster]:
        """The reachable clusters of the last scan, by name: the clusters tasks may name."""
        return self.worker.clusters

    @_clusters.setter
    def _clusters(self, clusters: dict[str, Cluster]) -> None:
        self.worker.clusters = clusters

    @property
    def trivy(self) -> TrivyScanner:
        return self.worker.trivy

    @property
    def registry_tokens(self) -> TokenCache:
        return self.worker.registry_tokens

    @property
    def registry_auth(self) -> AuthResults:
        return self.worker.registry_auth

    @property
    def rate_limits(self) -> RateLimits:
        return self.worker.rate_limits

    @property
    def helm_indexes(self) -> IndexCache:
        return self.worker.helm_indexes

    @property
    def pull_secrets(self) -> dict[str, tuple[str, str]]:
        return self.worker.pull_secrets

    @pull_secrets.setter
    def pull_secrets(self, value: dict[str, tuple[str, str]]) -> None:
        self.worker.pull_secrets = value

    @property
    def running(self) -> bool:
        """A scan is running, either phase (not an administration action holding the scan locks)."""
        return (self._lock.locked() or self._trivy_lock.locked()) and self.busy is None

    @property
    def checking_versions(self) -> bool:
        """A scan is in its version phase: no other scan nor rescan can start until it is over."""
        return self._lock.locked() and self.busy is None

    @property
    def locked(self) -> bool:
        """A scan (either phase) or an administration action holds a scan lock."""
        return self._lock.locked() or self._trivy_lock.locked()

    @contextlib.asynccontextmanager
    async def exclusive(self, reason: str) -> AsyncIterator[None]:
        """Hold both scan locks for an administration action: no scan nor rescan starts meanwhile."""
        async with self._lock, self._trivy_lock:
            self.busy = reason
            try:
                yield
            finally:
                self.busy = None

    async def scan(self) -> Snapshot:
        async with self._lock:
            self.versions_started_at = datetime.now(UTC)
            try:
                snap = await run_in_thread("scanner", lambda: asyncio.run(self._scan()))
            finally:
                self.versions_started_at = None
            # The scan before, for the notifications: what this one finds that it did not is new.
            previous = self.snapshot
            # Versions are shown as soon as they are checked, vulnerabilities fill in afterwards.
            self.snapshot = snap
        # The CPU and memory recommendations (krr) and the vulnerabilities (Trivy) fill in at the same time.
        phases = []
        if self.settings.resources.enabled:
            phases.append(self._resources_phase(snap))
        if self.settings.vulnerabilities.enabled:
            phases.append(self._vulnerability_phase(snap))
        try:
            await asyncio.gather(*phases)
        finally:
            self.notify(previous, snap)
        return snap

    def notify(self, previous: Snapshot, snap: Snapshot) -> None:
        """One message to the notification targets with what is new since the scan before (muted items left
        out), sent in the background: the tries again of a target that does not answer delay nothing."""
        settings = self.settings.notifications
        if not settings.targets or not settings.events:
            return
        mutes = self.settings.mutes
        try:
            found = new_findings(
                mute_snapshot(previous, mutes), mute_snapshot(snap, mutes), settings.events, self.settings.vulnerabilities.enabled
            )
        except Exception:  # noqa: BLE001 - a message never fails a scan
            log.exception("notifications: cannot compare this scan with the one before")
            return
        if previous.finished_at is None:
            log.info("notifications: first scan, the reference for the next ones (nothing sent)")
            return
        if not found:
            log.info("notifications: nothing new since the scan before")
            return
        log.info("notifications: %d new item(s) to tell", len(found))
        task = asyncio.create_task(Notifier(settings).send(compose(found, settings.max_lines)))
        self._rescans.add(task)
        task.add_done_callback(self._rescans.discard)

    def _reused_resources(self, clusters: list[str]) -> tuple[list[ResourceRecommendation], list[ResourceScan]]:
        """The krr results of the previous snapshot still fresh (resources.interval), for these clusters.
        A failed run is not kept: krr runs again at the next scan."""
        settings = self.settings.resources
        if not settings.enabled:
            return [], []
        now = datetime.now(UTC)
        previous = self.snapshot
        fresh = {
            s.cluster: s
            for s in previous.resource_scans
            if s.cluster in clusters
            and not s.message
            and s.scanned_at is not None
            and (now - s.scanned_at).total_seconds() < settings.interval
        }
        return [r for r in previous.resources if r.cluster in fresh], list(fresh.values())

    async def _resources_phase(self, snap: Snapshot) -> None:
        """Ask krr for the clusters whose recommendations are missing or too old (KRR_RUNS at a time)."""
        done = {s.cluster for s in snap.resource_scans}
        due = [c.name for c in snap.clusters if c.reachable and c.name not in done]
        if not due:
            return
        self.resources_started_at = datetime.now(UTC)
        try:
            await run_in_thread("krr", lambda: asyncio.run(self._recommend(snap, due)))
        except Exception as exc:  # noqa: BLE001 - the other phases and the next scans go on
            log.warning("CPU and memory recommendations interrupted: %s", exc)
            now = datetime.now(UTC)
            done = {s.cluster for s in snap.resource_scans}
            snap.resource_scans += [ResourceScan(c, now, message=f"interrupted: {exc}") for c in due if c not in done]
            self._changed()
        finally:
            self.resources_started_at = None

    async def _recommend(self, snap: Snapshot, clusters: list[str]) -> None:
        slots = asyncio.Semaphore(KRR_RUNS)

        async def one(cluster: str) -> None:
            async with slots:
                result: ResourcesResult = await self.runner.run(ResourcesTask(cluster))
            snap.resources = sorted([*snap.resources, *result.recommendations], key=lambda r: r.key)
            snap.resource_scans = sorted([*snap.resource_scans, result.scan], key=lambda s: s.cluster)
            self._changed()

        log.info("CPU and memory recommendations of krr for %d cluster(s): %s", len(clusters), ", ".join(clusters))
        await asyncio.gather(*(one(c) for c in clusters))

    async def _vulnerability_phase(self, snap: Snapshot) -> None:
        """The Trivy phase of a scan. When it fails, the images it did not scan get the reason (shown as
        "scan failed", retried by "Retry what failed") instead of staying "not scanned" until the next scan."""
        self.trivy_waiting += 1
        try:
            await self._trivy_lock.acquire()
        finally:
            self.trivy_waiting -= 1
        try:
            # A newer scan waiting for this lock too would make these results obsolete at once:
            # it scans its own snapshot (reusing the Trivy results cached meanwhile).
            if self.snapshot is snap:
                self.trivy_started_at = datetime.now(UTC)
                await run_in_thread("trivy", lambda: asyncio.run(self._scan_vulnerabilities(snap)))
            else:
                log.info("vulnerability scan skipped: a newer scan replaced this one")
        except Exception as exc:
            self._interrupted(snap, f"vulnerability scan interrupted: {exc}")
            raise
        finally:
            self.trivy_started_at = None
            self._trivy_lock.release()

    def _interrupted(self, snap: Snapshot, message: str) -> None:
        """Give the images the failed Trivy phase left without a report the reason."""
        settings = self.settings.vulnerabilities
        if not settings.trivy.enabled:
            return
        left = [r for r in snap.images if r.vulnerabilities is None and not vulnerabilities_ignored(r.image, settings.ignore)]
        for r in left:
            r.vulnerabilities = VulnerabilityReport("trivy", datetime.now(UTC), message=message)
        if left:
            snap.errors.append(f"{message} ({len(left)} image(s) not scanned, see the Vulnerabilities page)")
            self._changed()

    def activities(self) -> list[Activity]:
        """What runs now: the phases of the scan, the scans waiting for a Trivy phase, the rescans."""
        found = []
        if self.versions_started_at:
            found.append(Activity("Full scan: clusters and versions", "running", self.versions_started_at))
        if self.trivy_started_at:
            found.append(Activity("Full scan: vulnerabilities (Trivy)", "running", self.trivy_started_at))
        if self.resources_started_at:
            found.append(Activity("Full scan: CPU and memory recommendations (krr)", "running", self.resources_started_at))
        if self.trivy_waiting:
            found.append(Activity(f"Full scan: vulnerabilities (Trivy) of {self.trivy_waiting} newer scan(s)", "waiting"))
        for name, started_at in sorted(self._rescan_started.values(), key=lambda item: item[1]):
            found.append(Activity(f"Rescan of {name}", "running", started_at))
        return found

    async def _scan(self) -> Snapshot:
        """The scan itself, run in the worker thread's event loop."""
        snap = Snapshot(started_at=datetime.now(UTC))
        log.info("scan started")
        clusters, snap.clusters = await asyncio.to_thread(self.registry.discover)
        reachable = {s.name for s in snap.clusters if s.reachable}
        clusters = [c for c in clusters if c.name in reachable]
        self._clusters = {c.name: c for c in clusters}
        snap.resources, snap.resource_scans = self._reused_resources([c.name for c in clusters])
        log.info("%d cluster(s) to scan: %s", len(clusters), ", ".join(c.name for c in clusters) or "none")

        results: list[CollectResult] = await asyncio.gather(*(self.runner.run(CollectTask(c.name)) for c in clusters))
        operator_reports: dict[str, list[VulnerabilityReport]] = {}
        pull_secrets: dict[str, tuple[str, str]] = {}
        for result in results:
            snap.charts += result.charts
            snap.errors += result.errors
            snap.security += result.security
            snap.compliance += result.compliance
            snap.nodes += result.nodes
            snap.deprecated_apis += result.deprecated_apis
            for found in result.operator_reports:
                operator_reports.setdefault(found.image, []).append(found.report)
            for host, pair in result.pull_secrets.items():
                pull_secrets.setdefault(host, pair)  # the first Secret found for a host wins
        snap.images = merge_images(r.images for r in results)
        snap.trivy_operator = sorted(c.name for c, r in zip(clusters, results, strict=True) if r.trivy_operator)
        if self.settings.registries.use_image_pull_secrets:
            self.pull_secrets = pull_secrets
        log.info("collection done: %d distinct image(s), %d Helm chart(s)", len(snap.images), len(snap.charts))
        attach_operator_reports(snap.images, operator_reports)

        # The results are applied to the snapshot reports: in this process they are the same objects.
        versions = platform_versions(snap.clusters, snap.nodes)
        snap.images, snap.charts, snap.platform = await asyncio.gather(
            self._check_images(snap.images),
            self._check_charts(snap.charts),
            lookup(self.settings.kubernetes_versions, versions),
        )
        snap.charts.sort(key=lambda c: (c.cluster, c.application, c.chart))
        snap.errors += check_errors(snap)
        snap.finished_at = datetime.now(UTC)
        log.info(
            "scan finished in %.1fs: %d clusters, %d images, %d charts, %d errors",
            (snap.finished_at - snap.started_at).total_seconds(),
            len(clusters),
            len(snap.images),
            len(snap.charts),
            len(snap.errors),
        )
        return snap

    def credentials(self) -> Credentials:
        """The registry credentials, read again (Secrets may have been rotated), also given to Trivy."""
        return self.worker.credentials()

    def _clients(self) -> contextlib.AbstractAsyncContextManager[tuple[OCIClient, HelmClient, Credentials]]:
        """Registry and Helm repository clients of the worker of this process."""
        return self.worker.clients()

    async def _scan_vulnerabilities(self, snap: Snapshot) -> None:
        """Scan with Trivy the images without a Trivy Operator report, run in a worker thread's event loop."""
        settings = self.settings.vulnerabilities
        todo = [r for r in snap.images if r.vulnerabilities is None and not vulnerabilities_ignored(r.image, settings.ignore)]
        if todo and settings.trivy.enabled:
            result = await self._scan_images(todo, full=True)
            for r, vulnerabilities in zip(todo, result.vulnerabilities, strict=True):
                r.vulnerabilities = vulnerabilities
            snap.errors += result.errors
        snap.vulnerabilities_finished_at = datetime.now(UTC)
        self._changed()
        scanned = sum(1 for r in snap.images if r.vulnerabilities and not r.vulnerabilities.message)
        log.info("vulnerability scan finished: %d/%d images with a report", scanned, len(snap.images))

    async def _run_batches[T](
        self, items: list[T], key: Callable[[T], object], task: Callable[[list[T]], Task]
    ) -> tuple[list[Result], list[list[int]]]:
        """Run the tasks of the items: one task when every role runs in this process. In the distributed
        mode, batches of about internal.batchSize items, shared by the processes of the role; the items with
        the same key (an image name: its tag list is read once) stay in one batch. Returns the results and
        the positions in `items` of the items of each batch.
        """
        if not isinstance(self.runner, QueueRunner):
            batches = [list(range(len(items)))]
        else:
            groups: dict[object, list[int]] = {}
            for i, item in enumerate(items):
                groups.setdefault(key(item), []).append(i)
            batches = []
            size = max(1, self.settings.internal.batch_size)
            for group in groups.values():
                if batches and len(batches[-1]) + len(group) <= size:
                    batches[-1] += group
                else:
                    batches.append(group)
        results = await asyncio.gather(*(self.runner.run(task([items[i] for i in b])) for b in batches))
        return results, batches

    @staticmethod
    def _in_order[T](size: int, batches: list[list[int]], values: Iterable[list[T]]) -> list[T]:
        """The values the batches returned for their items, back in the order of the items."""
        out: list = [None] * size
        for positions, batch_values in zip(batches, values, strict=True):
            for i, value in zip(positions, batch_values, strict=True):
                out[i] = value
        return out

    async def _check_images(self, images: list[ImageReport]) -> list[ImageReport]:
        """The checked reports, in the order of `images` (the same objects when the worker is in this process)."""
        results, batches = await self._run_batches(images, lambda r: r.image.name, CheckImagesTask)
        return self._in_order(len(images), batches, (r.images for r in results))

    async def _check_charts(self, charts: list[ChartReport]) -> list[ChartReport]:
        results, batches = await self._run_batches(charts, lambda c: c.repository, CheckChartsTask)
        return self._in_order(len(charts), batches, (r.charts for r in results))

    async def _scan_images(self, images: list[ImageReport], full: bool = False, fresh: bool = False) -> ScanVulnerabilitiesResult:
        """Their vulnerability reports, in the order of `images`. Only a single task (every role in this
        process) is told it holds every image of the scan: a batch cannot tell the Trivy cache which are gone.
        """
        full = full and not isinstance(self.runner, QueueRunner)
        results, batches = await self._run_batches(
            images, lambda r: r.image.name, lambda b: ScanVulnerabilitiesTask(b, full=full, fresh=fresh)
        )
        return ScanVulnerabilitiesResult(
            self._in_order(len(images), batches, (r.vulnerabilities for r in results)),
            results[0].errors if len(results) == 1 else merge_scan_errors([e for r in results for e in r.errors]),
        )

    def can_rescan_vulnerabilities(self, report: ImageReport) -> bool:
        return can_rescan_vulnerabilities(self.settings, report)

    def same_name_images(self, report: ImageReport) -> list[ImageReport]:
        return same_name_images(self.snapshot, report)

    def rescan_image(self, report: ImageReport, versions: bool = True, vulnerabilities: bool = True) -> str | None:
        """Check again, in the background, every image with the name of this one: all its tags, used by
        workloads or only cached on nodes, including the ones that appeared on the clusters since the last
        scan (the clusters are read again first). Returns why it cannot start, None when started.
        """
        vulnerabilities = vulnerabilities and self.can_rescan_vulnerabilities(report)
        if not versions and not vulnerabilities:
            return "nothing to rescan (vulnerability scans are disabled or ignored for this image)"
        others = {image_key(r) for r in self.same_name_images(report)} - {image_key(report)}
        if busy := others & self.rescanning:
            return f"{len(busy)} image(s) named {report.image.name} are already being rescanned"
        error = self._start_rescan(
            image_key(report),
            f"images named {report.image.name}",
            partial(self._rescan_image, report, versions, vulnerabilities, others),
        )
        if error is None:
            self.rescanning |= others  # their detail panels show the rescan
        return error

    def rescan_chart(self, report: ChartReport) -> str | None:
        """Check one chart (and its subcharts) again in the background. Returns why it cannot start, None when started."""
        return self._start_rescan(
            chart_key(report), f"chart {report.chart} of application {report.application}", partial(self._rescan_chart, report)
        )

    def failed_items(self) -> tuple[list[ImageReport], list[ImageReport], list[ChartReport]]:
        return failed_items(self.settings, self.snapshot)

    def retry_failed(self) -> str | None:
        """Check again, in the background, everything that failed. Returns why it cannot start, None when started."""
        images, vulnerabilities, charts = self.failed_items()
        if not (images or vulnerabilities or charts):
            return "nothing failed in the last scan"
        keys = {image_key(r) for r in images + vulnerabilities} | {chart_key(c) for c in charts}
        if busy := keys & self.rescanning:
            return f"{len(busy)} of these items are already being rescanned"
        error = self._start_rescan(
            RETRY_KEY, "the failed items", partial(self._retry_failed, images, vulnerabilities, charts, keys)
        )
        if error is None:
            self.rescanning |= keys  # their detail panels show the rescan
        return error

    async def _retry_failed(
        self, images: list[ImageReport], vulnerabilities: list[ImageReport], charts: list[ChartReport], keys: set[tuple]
    ) -> None:
        """Run in a worker thread's event loop, like a scan but only for the failed items."""
        try:
            snap = self.snapshot
            before = check_errors(snap)
            log.info(
                "retrying what failed: %d image version check(s), %d vulnerability scan(s), %d chart(s)",
                len(images),
                len(vulnerabilities),
                len(charts),
            )
            fresh_images = [_fresh_image(r) for r in images]
            fresh_charts = [_fresh_chart(c) for c in charts]
            checked_images, checked_charts = await asyncio.gather(
                self._check_images(fresh_images), self._check_charts(fresh_charts)
            )
            for report, fresh in zip(images, checked_images, strict=True):
                _apply_image(report, fresh)
            for report, fresh in zip(charts, checked_charts, strict=True):
                _apply_chart(report, fresh)
            if vulnerabilities:
                # Failed scans are never cached.
                scanned = await self._scan_images(vulnerabilities)
                for report, v in zip(vulnerabilities, scanned.vulnerabilities, strict=True):
                    report.vulnerabilities = v
            refresh_check_errors(snap, before)
            images_left, vulnerabilities_left, charts_left = self.failed_items()
            log.info(
                "retry done: still failing %d image version check(s), %d vulnerability scan(s), %d chart(s)",
                len(images_left),
                len(vulnerabilities_left),
                len(charts_left),
            )
        finally:
            self.rescanning -= keys

    def _start_rescan(self, key: tuple, name: str, work: Callable[[], Coroutine]) -> str | None:
        if self.checking_versions:
            return "a scan is running, it checks everything again"
        if self.busy:
            return f"{self.busy}: try again when it is over"
        if key in self.rescanning:
            return f"{name} is already being rescanned"
        self.rescanning.add(key)
        self._rescan_started[key] = (name, datetime.now(UTC))
        task = asyncio.create_task(self._safe_rescan(key, name, work))
        self._rescans.add(task)
        task.add_done_callback(self._rescans.discard)
        return None

    async def _safe_rescan(self, key: tuple, name: str, work: Callable[[], Coroutine]) -> None:
        try:
            await run_in_thread("rescan", lambda: asyncio.run(work()))
        except Exception:  # noqa: BLE001 - the report keeps its previous result
            log.exception("rescan of %s failed", name)
        finally:
            self.rescanning.discard(key)
            self._rescan_started.pop(key, None)
            self._changed()

    async def _rescan_image(self, report: ImageReport, versions: bool, vulnerabilities: bool, others: set[tuple]) -> None:
        """Run in a worker thread's event loop. Results are computed apart, then set at once (no half-updated row)."""
        try:
            await self._rescan_image_work(report, versions, vulnerabilities)
        finally:
            self.rescanning -= others

    async def _rescan_image_work(self, report: ImageReport, versions: bool, vulnerabilities: bool) -> None:
        snap = self.snapshot
        before = check_errors(snap)
        name = report.image.name
        new = await self._collect_images_named(snap, name)
        group = [r for r in snap.images if r.image.name == name]
        # Images new to the snapshot were never checked: they get both checks.
        to_check = group if versions else new
        if to_check:
            log.info(
                "rescan of %s: checking the version of %d image(s): %s",
                name,
                len(to_check),
                ", ".join(r.image.tag or r.image.digest or "" for r in to_check),
            )
            # One task: the tag list of the repository is read once for all of them.
            checked = await self.runner.run(CheckImagesTask([_fresh_image(r) for r in to_check]))
            for r, f in zip(to_check, checked.images, strict=True):
                _apply_image(r, f)
                log.info("rescan of image %s: %s%s", r.image, r.status.value, f" (latest {r.latest_tag})" if r.latest_tag else "")
        to_scan = [r for r in (group if vulnerabilities else new) if self.can_rescan_vulnerabilities(r)]
        if to_scan:
            log.info("rescan of %s: scanning the vulnerabilities of %d image(s)", name, len(to_scan))
            await self._rescan_vulnerabilities(to_scan)
            for r in to_scan:
                v = r.vulnerabilities
                log.info(
                    "rescan of image %s: %s",
                    r.image,
                    f"vulnerability scan failed: {v.message}"
                    if v and v.message
                    else f"{len(v.vulnerabilities) if v else 0} vulnerabilities",
                )
        refresh_check_errors(snap, before)

    async def _collect_images_named(self, snap: Snapshot, name: str) -> list[ImageReport]:
        """Read the images of the clusters again and update those with this name in the snapshot: current
        usages for the known ones, the new ones (e.g. a new tag deployed) added. Returns the new ones.
        Images no longer found stay until the next full scan.
        """
        if not self.settings.images.enabled or not self._clusters:
            return []
        clusters = sorted(self._clusters)
        tasks = (
            CollectTask(c, charts=False, operator_reports=False, security=False, image_name=name, deprecated_apis=False)
            for c in clusters
        )
        results = await asyncio.gather(*(self.runner.run(t) for t in tasks), return_exceptions=True)
        collected: list[list[ImageReport]] = []
        for cluster, result in zip(clusters, results, strict=True):
            if isinstance(result, BaseException):
                log.warning("[%s] cannot read the images again: %s", cluster, result)
                continue
            for error in result.errors:
                log.warning(error)
            collected.append(result.images)
            self.pull_secrets = {**self.pull_secrets, **result.pull_secrets}
        known = {str(r.image): r for r in snap.images if r.image.name == name}
        new = []
        for found in merge_images(collected):
            if current := known.get(str(found.image)):
                current.usages, current.running_digests, current.sizes = found.usages, found.running_digests, found.sizes
            else:
                new.append(found)
        if new:
            snap.images = sorted([*snap.images, *new], key=lambda r: str(r.image))
            log.info(
                "rescan of %s: %d new image(s) found on the clusters: %s", name, len(new), ", ".join(str(r.image) for r in new)
            )
        return new

    async def _rescan_vulnerabilities(self, reports: list[ImageReport]) -> None:
        """Images with a Trivy Operator report get it read again from their clusters (the operator scans them,
        each cluster is read once). The others, and those whose report is gone, are scanned again with Trivy,
        ignoring the cached results.
        """
        settings = self.settings.vulnerabilities
        todo = reports
        if settings.trivy_operator:
            clusters = sorted({c for r in reports for c in r.clusters} & set(self._clusters))
            tasks = (CollectTask(c, images=False, charts=False, security=False, deprecated_apis=False) for c in clusters)
            results = await asyncio.gather(*(self.runner.run(t) for t in tasks), return_exceptions=True)
            found: dict[str, list[VulnerabilityReport]] = {}
            for cluster, result in zip(clusters, results, strict=True):
                if isinstance(result, BaseException):
                    log.warning("[%s] cannot read the Trivy Operator reports again: %s", cluster, result)
                    continue
                for error in result.errors:
                    log.warning(error)
                for operator_report in result.operator_reports:
                    found.setdefault(operator_report.image, []).append(operator_report.report)
            todo = []
            for r in reports:
                if candidates := found.get(str(r.image)):
                    r.vulnerabilities = pick_report(candidates, r.running_digests)
                else:
                    if r.vulnerabilities and r.vulnerabilities.source == "trivy-operator":
                        log.info("no Trivy Operator report left for %s", r.image)
                    todo.append(r)
        if not todo or not settings.trivy.enabled:
            return
        scanned = await self._scan_images(todo, fresh=True)
        for r, v in zip(todo, scanned.vulnerabilities, strict=True):
            r.vulnerabilities = v

    async def _rescan_chart(self, report: ChartReport) -> None:
        """Run in a worker thread's event loop. Results are computed apart, then set at once."""
        snap = self.snapshot
        before = check_errors(snap)
        log.info("[%s] rescan of chart %s of application %s", report.cluster, report.chart, report.application)
        checked = await self.runner.run(CheckChartsTask([_fresh_chart(report)]))
        _apply_chart(report, checked.charts[0])
        log.info(
            "[%s] rescan of chart %s of application %s: %s%s",
            report.cluster,
            report.chart,
            report.application,
            report.worst_status.value,
            f" (latest {report.latest_version})" if report.latest_version else "",
        )
        refresh_check_errors(snap, before)

    def trigger(self) -> bool:
        """Start a scan in the background unless one is checking versions (or an administration action holds the
        locks). A scan in its Trivy phase does not prevent it: the new one waits only for that phase.
        """
        if self._lock.locked():
            return False
        self._task = asyncio.create_task(self._safe_scan())
        return True

    async def _safe_scan(self) -> bool:
        """Whether the scan worked."""
        try:
            await self.scan()
            self.scans_total["success"] += 1
            return True
        except Exception as exc:  # noqa: BLE001 - keep the previous snapshot and the loop alive
            self.scans_total["failure"] += 1
            log.exception("scan failed: %s", exc or type(exc).__name__)
            return False

    def _reached_a_cluster(self) -> bool:
        clusters = self.snapshot.clusters
        return not clusters or any(c.reachable for c in clusters)

    async def run_forever(self) -> None:
        await asyncio.to_thread(self.store.load)  # this process is the active controller from now on
        self.revision += 1
        snap = self.snapshot
        unfinished = snap.finished_at is not None and snap.vulnerabilities_finished_at is None
        if unfinished and self.settings.vulnerabilities.enabled and not snap.vulnerabilities_resumed:
            # The previous controller stopped during the Trivy phase (restart, upgrade, standby taking
            # over): its images without a Trivy Operator report would stay "not scanned" until the next scan.
            # Once only: stored first, so a controller stopped again by this phase does not run it again.
            log.info("the vulnerability scan of the stored snapshot did not finish: running it now")
            snap.vulnerabilities_resumed = True
            self._changed()
            try:
                await self._vulnerability_phase(snap)
            except Exception:  # noqa: BLE001 - the images got the reason, the loop goes on
                log.exception("vulnerability scan of the stored snapshot failed")
        if snap.finished_at is not None and self.settings.resources.enabled:
            # krr just enabled (or a cluster added) and the controller restarted with the stored snapshot: the
            # clusters without krr results get them now instead of after refreshInterval. Those analysed keep
            # theirs; _resources_phase stores each result as it comes, so a restart does not ask twice.
            await self._resources_phase(snap)
        if (finished := self.snapshot.finished_at) is not None:  # read from the store (Redis)
            wait = self.settings.refresh_interval - (datetime.now(UTC) - finished).total_seconds()
            if wait > 0:
                log.info("the stored snapshot was scanned at %s: next scan in %ds", finished, wait)
                await asyncio.sleep(wait)
        failures = 0
        while True:
            if await self._safe_scan() and self._reached_a_cluster():
                failures = 0
                await asyncio.sleep(self.settings.refresh_interval)
                continue
            # A failed scan, or one that reached no cluster (API or DNS down, e.g. after an outage), is tried
            # again soon, not after refreshInterval: the pages would stay empty or out of date for hours.
            wait = min(RETRY_DELAYS[min(failures, len(RETRY_DELAYS) - 1)], self.settings.refresh_interval)
            failures += 1
            log.warning("scan failed %d time(s) in a row: next try in %ds", failures, wait)
            await asyncio.sleep(wait)


# Waits before trying a failed scan again, then every last one (never more than refreshInterval).
RETRY_DELAYS = (60, 300, 900, 1800)


RETRY_KEY = ("retry-failed",)


def _fresh_image(report: ImageReport) -> ImageReport:
    """A copy of the report to check again apart (the current results stay shown meanwhile)."""
    return dataclasses.replace(
        report,
        status=Status.UNKNOWN,
        latest_tag=None,
        latest_digest=None,
        tag_digest=None,
        latest_released=None,
        current_released=None,
        minor_tag=None,
        minor_released=None,
        minor_digest=None,
        platform_digests=set(),
        message=None,
    )


def _apply_image(report: ImageReport, fresh: ImageReport) -> None:
    report.status, report.message = fresh.status, fresh.message
    report.latest_tag, report.latest_digest, report.tag_digest = fresh.latest_tag, fresh.latest_digest, fresh.tag_digest
    report.latest_released, report.current_released = fresh.latest_released, fresh.current_released
    report.minor_tag, report.minor_released, report.minor_digest = fresh.minor_tag, fresh.minor_released, fresh.minor_digest
    report.platform_digests = fresh.platform_digests


def _fresh_chart(report: ChartReport) -> ChartReport:
    return dataclasses.replace(
        report,
        status=Status.UNKNOWN,
        latest_version=None,
        latest_released=None,
        current_released=None,
        minor_version=None,
        minor_released=None,
        message=None,
        dependencies=[],
    )


def _apply_chart(report: ChartReport, fresh: ChartReport) -> None:
    # `chart` is kept: it identifies the chart in the UI.
    report.version, report.status, report.latest_version = fresh.version, fresh.status, fresh.latest_version
    report.latest_released, report.current_released = fresh.latest_released, fresh.current_released
    report.minor_version, report.minor_released = fresh.minor_version, fresh.minor_released
    report.message, report.dependencies = fresh.message, fresh.dependencies


def image_key(report: ImageReport) -> tuple:
    return ("image", str(report.image))


def chart_key(report: ChartReport) -> tuple:
    return ("chart", *report.key)


def refresh_check_errors(snap: Snapshot, before: list[str]) -> None:
    """Replace the version check errors listed before a rescan by the current ones."""
    stale = set(before)
    snap.errors = [e for e in snap.errors if e not in stale] + check_errors(snap)


def can_rescan_vulnerabilities(settings: Settings, report: ImageReport) -> bool:
    """Whether a vulnerability rescan of the image can give a result (see Scanner._rescan_vulnerabilities)."""
    vuln = settings.vulnerabilities
    if not vuln.enabled or vulnerabilities_ignored(report.image, vuln.ignore):
        return False
    from_operator = report.vulnerabilities is not None and report.vulnerabilities.source == "trivy-operator"
    return vuln.trivy.enabled or (from_operator and vuln.trivy_operator)


def same_name_images(snap: Snapshot, report: ImageReport) -> list[ImageReport]:
    """The images of the snapshot with the name (registry/repository) of this one: every tag, used or not."""
    return [r for r in snap.images if r.image.name == report.image.name] or [report]


def failed_items(settings: Settings, snap: Snapshot) -> tuple[list[ImageReport], list[ImageReport], list[ChartReport]]:
    """What failed in the snapshot: image version checks, vulnerability scans, charts (or subcharts)."""
    images = [r for r in snap.images if r.status == Status.ERROR]
    vulnerabilities = [
        r for r in snap.images if r.vulnerabilities and r.vulnerabilities.message and can_rescan_vulnerabilities(settings, r)
    ]
    charts = [c for c in snap.charts if c.status == Status.ERROR or any(d.status == Status.ERROR for _, d in c.walk())]
    return images, vulnerabilities, charts


def vulnerabilities_ignored(image: ImageRef, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(image.name, p) or fnmatch.fnmatch(str(image), p) for p in patterns)


def merge_images(found: Iterable[list[ImageReport]]) -> list[ImageReport]:
    """The images collected on each cluster as one list sorted by reference: an image found on several
    clusters is one report with the usages and running digests of all of them.
    """
    merged: dict[str, ImageReport] = {}
    for reports in found:
        for report in reports:
            if (current := merged.setdefault(str(report.image), report)) is not report:
                current.usages += report.usages  # usages name their cluster: no duplicate across clusters
                current.running_digests |= report.running_digests
                for digest, size in report.sizes.items():
                    current.sizes[digest] = max(size, current.sizes.get(digest, 0))
    return sorted(merged.values(), key=lambda r: str(r.image))


def attach_operator_reports(images: list[ImageReport], reports: dict[str, list[VulnerabilityReport]]) -> None:
    """Give each image the Trivy Operator report of its reference (all clusters together)."""
    for image in images:
        if candidates := reports.get(str(image.image)):
            image.vulnerabilities = pick_report(candidates, image.running_digests)

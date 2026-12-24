"""Updates and vulnerabilities accepted for now: the rules of `mutes` (config.MuteRule).

A muted update shows as up to date (with what was muted and why), a muted vulnerability leaves the counts of its
image: the pages, the Overview, /api/summary, the metrics and the notifications all read the muted snapshot.
Built from the snapshot of the backend, which is never changed, so a rule added, changed or expired applies at
once, without a new scan. An update comes back as soon as a version outside the rule's `version` is published.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable
from datetime import UTC, datetime
from fnmatch import fnmatchcase

from kube_tower.config import MuteRule
from kube_tower.models import (
    ChartDependency,
    ChartReport,
    ImageReport,
    Muted,
    PlatformVersion,
    Snapshot,
    Status,
    Vulnerability,
)


def active_rules(rules: Iterable[MuteRule], now: datetime | None = None) -> list[MuteRule]:
    now = now or datetime.now(UTC)
    return [r for r in rules if r.active(now)]


def _muted(rule: MuteRule, versions: Iterable[str] = ()) -> Muted:
    return Muted(rule.target, rule.reason, str(rule.expires or ""), sorted(versions))


def _image_matches(pattern: str, report: ImageReport) -> bool:
    return fnmatchcase(report.image.name, pattern) or fnmatchcase(str(report.image), pattern)


def _versions_match(rule: MuteRule, versions: set[str]) -> bool:
    pattern = rule.version or "*"
    return all(fnmatchcase(v, pattern) for v in versions)


def image_update_versions(report: ImageReport) -> set[str]:
    """The versions an outdated image is offered: its latest minor and major releases, or its own tag when it was
    pushed again with a new build (same tag, new digest)."""
    tag = report.image.tag or ""
    versions = {t for t in (report.latest_tag, report.minor_tag) if t and t != tag}
    return versions or {tag}


def mute_image(report: ImageReport, rules: list[MuteRule]) -> ImageReport:
    """The image with its update and its vulnerabilities muted by the rules (the report itself when none)."""
    changes: dict = {}
    if report.status == Status.OUTDATED:
        versions = image_update_versions(report)
        for rule in rules:
            if rule.kind == "image" and _image_matches(rule.image, report) and _versions_match(rule, versions):
                tag = report.image.tag
                changes = {
                    "status": Status.UP_TO_DATE,
                    "latest_tag": tag if report.latest_tag else None,
                    "minor_tag": tag if report.minor_tag else None,
                    "latest_digest": report.tag_digest if report.latest_tag else report.latest_digest,
                    "latest_released": report.current_released if report.latest_tag else report.latest_released,
                    "minor_released": report.current_released if report.minor_tag else None,
                    "minor_digest": None,
                    "muted": _muted(rule, versions),
                }
                break
    vulns = report.vulnerabilities
    if vulns and vulns.vulnerabilities:
        cve_rules = [r for r in rules if r.kind == "vulnerability" and (not r.image or _image_matches(r.image, report))]
        if cve_rules:
            kept, muted = split_vulnerabilities(vulns.vulnerabilities, cve_rules)
            if muted:
                changes["vulnerabilities"] = dataclasses.replace(vulns, vulnerabilities=kept, muted=[*vulns.muted, *muted])
    return dataclasses.replace(report, **changes) if changes else report


def split_vulnerabilities(
    vulnerabilities: list[Vulnerability], rules: list[MuteRule]
) -> tuple[list[Vulnerability], list[Vulnerability]]:
    """(kept, muted): the muted ones carry the rule that mutes them."""
    kept, muted = [], []
    for v in vulnerabilities:
        rule = next((r for r in rules if fnmatchcase(v.id.upper(), r.cve.upper())), None)
        if rule is None:
            kept.append(v)
        else:
            muted.append(dataclasses.replace(v, muted=_muted(rule)))
    return kept, muted


def _chart_rule(name: str, versions: set[str], rules: list[MuteRule]) -> MuteRule | None:
    return next((r for r in rules if r.kind == "chart" and fnmatchcase(name, r.chart) and _versions_match(r, versions)), None)


def _chart_versions(version: str, latest: str | None, minor: str | None) -> set[str]:
    return {v for v in (latest, minor) if v and v != version}


def _mute_dependency(dep: ChartDependency, rules: list[MuteRule]) -> ChartDependency:
    changes: dict = {}
    subcharts = [_mute_dependency(d, rules) for d in dep.dependencies]
    if any(a is not b for a, b in zip(subcharts, dep.dependencies, strict=True)):
        changes["dependencies"] = subcharts
    versions = _chart_versions(dep.version, dep.latest_version, dep.minor_version)
    if dep.status == Status.OUTDATED and versions and (rule := _chart_rule(dep.name, versions, rules)):
        changes |= {
            "status": Status.UP_TO_DATE,
            "latest_version": dep.version,
            "minor_version": dep.version if dep.minor_version else None,
            "latest_released": None,
            "minor_released": None,
            "muted": _muted(rule, versions),
        }
    return dataclasses.replace(dep, **changes) if changes else dep


def mute_chart(report: ChartReport, rules: list[MuteRule]) -> ChartReport:
    """The chart with the updates of itself and of its subcharts muted by the rules (the report itself when none)."""
    changes: dict = {}
    dependencies = [_mute_dependency(d, rules) for d in report.dependencies]
    if any(a is not b for a, b in zip(dependencies, report.dependencies, strict=True)):
        changes["dependencies"] = dependencies
    versions = _chart_versions(report.version, report.latest_version, report.minor_version)
    if report.status == Status.OUTDATED and versions and (rule := _chart_rule(report.chart, versions, rules)):
        changes |= {
            "status": Status.UP_TO_DATE,
            "latest_version": report.version,
            "minor_version": report.version if report.minor_version else None,
            "latest_released": report.current_released,
            "minor_released": report.current_released if report.minor_version else None,
            "muted": _muted(rule, versions),
        }
    return dataclasses.replace(report, **changes) if changes else report


def mute_platform(version: PlatformVersion, rules: list[MuteRule]) -> PlatformVersion:
    """Vulnerabilities of Kubernetes and containerd muted by the rules without `image`."""
    cve_rules = [r for r in rules if r.kind == "vulnerability" and not r.image]
    if not cve_rules or not version.vulnerabilities:
        return version
    kept, muted = split_vulnerabilities(version.vulnerabilities, cve_rules)
    return dataclasses.replace(version, vulnerabilities=kept, muted=[*version.muted, *muted]) if muted else version


def mute_snapshot(snapshot: Snapshot, rules: Iterable[MuteRule], now: datetime | None = None) -> Snapshot:
    """The snapshot as the rules of `mutes` show it (the snapshot itself when no rule is active)."""
    active = active_rules(rules, now)
    if not active:
        return snapshot
    return dataclasses.replace(
        snapshot,
        images=[mute_image(r, active) for r in snapshot.images],
        charts=[mute_chart(c, active) for c in snapshot.charts],
        platform=[mute_platform(p, active) for p in snapshot.platform],
    )


def is_muted(item: ImageReport | ChartReport) -> bool:
    """Whether a rule mutes something of an image (its update, a vulnerability) or of a chart (it or a subchart)."""
    if isinstance(item, ImageReport):
        return item.muted is not None or bool(item.vulnerabilities and item.vulnerabilities.muted)
    return item.muted is not None or any(d.muted for _, d in item.walk())


def rule_usage(snapshot: Snapshot, rules: Iterable[MuteRule], now: datetime | None = None) -> list[tuple[MuteRule, bool, int]]:
    """(rule, active, what it mutes in the snapshot now) for the Administration: a rule muting nothing may be a typo."""
    now = now or datetime.now(UTC)
    out = []
    for rule in rules:
        if not rule.active(now):
            out.append((rule, False, 0))
            continue
        muted = mute_snapshot(snapshot, [rule], now)
        count = sum(1 for r in muted.images if r.muted)
        count += sum(len(r.vulnerabilities.muted) for r in muted.images if r.vulnerabilities)
        count += sum(1 for c in muted.charts for d in (c, *(d for _, d in c.walk())) if d.muted)
        count += sum(len(p.muted) for p in muted.platform)
        out.append((rule, True, count))
    return out


class MuteCache:
    """The snapshot as the rules show it, computed once per revision of the snapshot and set of active rules
    instead of at every request: with many images, vulnerabilities and rules it takes a large part of a
    second, during which the process serves nothing else. A rule that starts or expires gives another set of
    active rules, so it applies at the next request."""

    def __init__(self) -> None:
        self._muted: tuple[tuple, Snapshot] | None = None
        self._usage: tuple[tuple, list[tuple[MuteRule, bool, int]]] | None = None

    @staticmethod
    def _key(snapshot: Snapshot, revision: int | None, rules: list[MuteRule]) -> tuple | None:
        # Without a revision (a snapshot changed in place would not be seen), nothing is kept.
        return None if revision is None else (id(snapshot), revision, tuple(id(r) for r in rules))

    def snapshot(
        self, snapshot: Snapshot, revision: int | None, rules: Iterable[MuteRule], now: datetime | None = None
    ) -> Snapshot:
        rules = list(rules)
        active = active_rules(rules, now)
        if not active:
            return snapshot
        key = self._key(snapshot, revision, active)
        if key is not None and self._muted is not None and self._muted[0] == key:
            return self._muted[1]
        muted = mute_snapshot(snapshot, active, now)
        if key is not None:
            self._muted = (key, muted)
        return muted

    def usage(
        self, snapshot: Snapshot, revision: int | None, rules: Iterable[MuteRule], now: datetime | None = None
    ) -> list[tuple[MuteRule, bool, int]]:
        rules = list(rules)
        key = self._key(snapshot, revision, rules)
        if key is not None:
            key = (*key, tuple(r.active(now or datetime.now(UTC)) for r in rules))
            if self._usage is not None and self._usage[0] == key:
                return self._usage[1]
        usage = rule_usage(snapshot, rules, now)
        if key is not None:
            self._usage = (key, usage)
        return usage

"""Rules of `mutes`: muted updates and vulnerabilities, in the snapshot, the pages and the metrics."""

from datetime import UTC, datetime, timedelta

import pytest
import yaml
from fastapi.testclient import TestClient

from kube_tower.config import MuteRule, Settings, load_settings
from kube_tower.main import create_app
from kube_tower.models import (
    ChartDependency,
    ChartReport,
    ImageRef,
    ImageReport,
    PlatformVersion,
    Severity,
    Snapshot,
    Status,
    Vulnerability,
    VulnerabilityReport,
)
from kube_tower.mutes import MuteCache, image_update_versions, is_muted, mute_snapshot, rule_usage
from kube_tower.web.summary import summarize
from test_web import FakeScanner


def _image(tag="7.2", latest="8.0", minor="7.4", status=Status.OUTDATED, vulns=()):
    return ImageReport(
        ImageRef("docker.io", "library/redis", tag),
        status=status,
        latest_tag=latest,
        minor_tag=minor,
        tag_digest="sha256:current",
        latest_digest="sha256:latest",
        vulnerabilities=VulnerabilityReport("trivy", vulnerabilities=list(vulns)),
    )


def _vuln(id, severity=Severity.CRITICAL):
    return Vulnerability(id, severity, "openssl", "3.0", "3.1")


def test_update_muted_while_versions_match():
    report = _image()
    assert image_update_versions(report) == {"7.4", "8.0"}
    snap = Snapshot(images=[report])
    # Every version proposed must match: 8.0 is outside 7.*
    assert mute_snapshot(snap, [MuteRule(image="docker.io/library/redis", version="7.*")]).images[0] is report
    muted = mute_snapshot(snap, [MuteRule(image="*/redis", version="[78].*", reason="tested later")]).images[0]
    assert muted.status == Status.UP_TO_DATE and muted.latest_tag == muted.minor_tag == "7.2"
    assert (
        muted.muted.rule == "*/redis [78].*" and muted.muted.reason == "tested later" and muted.muted.versions == ["7.4", "8.0"]
    )
    assert is_muted(muted) and not is_muted(report)
    # The snapshot of the backend is left as it is
    assert report.status == Status.OUTDATED and report.muted is None
    # Any version by default, on the whole reference too
    assert mute_snapshot(snap, [MuteRule(image="docker.io/library/redis:7.2")]).images[0].muted
    # Up to date images and pushed again tags
    assert mute_snapshot(Snapshot(images=[_image(status=Status.UP_TO_DATE)]), [MuteRule(image="*")]).images[0].muted is None
    floating = ImageReport(ImageRef("docker.io", "library/redis", "latest"), status=Status.OUTDATED, latest_digest="sha256:new")
    assert image_update_versions(floating) == {"latest"}
    assert mute_snapshot(Snapshot(images=[floating]), [MuteRule(image="*redis")]).images[0].status == Status.UP_TO_DATE


def test_expired_rules_mute_nothing():
    snap = Snapshot(images=[_image()])
    yesterday = (datetime.now(UTC) - timedelta(days=1)).date().isoformat()
    tomorrow = (datetime.now(UTC) + timedelta(days=1)).date().isoformat()
    assert mute_snapshot(snap, [MuteRule(image="*", expires=yesterday)]) is snap
    assert mute_snapshot(snap, [MuteRule(image="*", expires=tomorrow)]).images[0].muted.expires == tomorrow
    # The last day is included
    today = datetime.now(UTC).date().isoformat()
    assert mute_snapshot(snap, [MuteRule(image="*", expires=today)]).images[0].muted
    assert [(a, n) for _, a, n in rule_usage(snap, [MuteRule(image="*", expires=yesterday), MuteRule(chart="x")])] == [
        (False, 0),
        (True, 0),
    ]


def test_vulnerabilities_muted():
    report = _image(status=Status.UP_TO_DATE, vulns=[_vuln("CVE-2024-1"), _vuln("CVE-2024-2", Severity.HIGH), _vuln("GHSA-x")])
    other = ImageReport(
        ImageRef("ghcr.io", "org/app", "1"), vulnerabilities=VulnerabilityReport("trivy", vulnerabilities=[_vuln("CVE-2024-1")])
    )
    platform = PlatformVersion("kubernetes", "1.30.4", vulnerabilities=[_vuln("CVE-2024-1"), _vuln("CVE-2025-9")])
    snap = Snapshot(images=[report, other], platform=[platform])
    rules = [MuteRule(cve="cve-2024-1", reason="not reachable"), MuteRule(cve="CVE-2024-*", image="*/redis")]
    muted = mute_snapshot(snap, rules)
    redis, app = muted.images
    assert [v.id for v in redis.vulnerabilities.vulnerabilities] == ["GHSA-x"]
    assert [(v.id, v.muted.rule) for v in redis.vulnerabilities.muted] == [
        ("CVE-2024-1", "cve-2024-1"),
        ("CVE-2024-2", "CVE-2024-* in */redis"),
    ]
    assert redis.vulnerabilities.counts()[Severity.CRITICAL] == 1 and app.vulnerabilities.vulnerabilities == []
    assert is_muted(redis) and redis.muted is None
    # Platform vulnerabilities: only the rules on every image
    assert [v.id for v in muted.platform[0].vulnerabilities] == ["CVE-2025-9"] and len(muted.platform[0].muted) == 1
    assert summarize(muted).vulnerabilities.images_with[Severity.CRITICAL] == 1
    assert [n for _, _, n in rule_usage(snap, rules)] == [3, 2]


def test_charts_and_subcharts_muted():
    chart = ChartReport(
        "c1", "app", "argocd", "redis", "https://charts", "18.0.0", "helm", status=Status.OUTDATED, latest_version="19.1.0",
        minor_version="18.2.0",
        dependencies=[
            ChartDependency("common", "2.0.0", "https://charts", Status.OUTDATED, "2.1.0", dependencies=[
                ChartDependency("helpers", "0.1.0", "https://charts", Status.OUTDATED, "0.2.0"),
            ]),
        ],
    )  # fmt: skip
    snap = Snapshot(charts=[chart])
    muted = mute_snapshot(snap, [MuteRule(chart="redis", version="1[89].*"), MuteRule(chart="helpers")]).charts[0]
    assert muted.status == Status.UP_TO_DATE and muted.latest_version == "18.0.0" and muted.muted.versions == ["18.2.0", "19.1.0"]
    common = muted.dependencies[0]
    assert common.muted is None and common.status == Status.OUTDATED and muted.worst_status == Status.OUTDATED
    assert common.dependencies[0].muted.rule == "helpers" and common.dependencies[0].latest_version == "0.1.0"
    assert is_muted(muted) and chart.status == Status.OUTDATED
    all_muted = mute_snapshot(snap, [MuteRule(chart="*")]).charts[0]
    assert all_muted.worst_status == Status.UP_TO_DATE


def test_settings_validation(tmp_path):
    path = tmp_path / "config.yaml"

    def load(rules):
        path.write_text(yaml.safe_dump({"mutes": rules}))
        return load_settings(str(path))

    rules = load(
        [{"image": "docker.io/library/redis", "version": "7.*", "reason": "r", "expires": "2027-03-31"}, {"cve": "CVE-1"}]
    ).mutes
    assert [r.kind for r in rules] == ["image", "vulnerability"] and rules[0].target == "docker.io/library/redis 7.*"
    for bad, text in (
        ({"reason": "nothing"}, "set image or chart"),
        ({"image": "a", "chart": "b"}, "set image or chart"),
        ({"cve": "CVE-1", "chart": "b"}, "not chart"),
        ({"cve": "CVE-1", "version": "1.*"}, "version is for updates"),
        ({"image": "a", "expires": "soon"}, "not a date"),
        ({"image": "a", "version": 7.2}, "put it in quotes"),
        ({"image": "a", "unknown": 1}, "unknown setting"),
    ):
        with pytest.raises(ValueError, match=text):
            load([bad])
    # YAML dates
    path.write_text("mutes:\n- image: a\n  expires: 2027-03-31\n")
    assert load_settings(str(path)).mutes[0].active(datetime(2027, 3, 31, 23, 0, tzinfo=UTC))


def test_pages_and_metrics_show_muted():
    scanner = FakeScanner()
    settings = Settings(
        mutes=[
            MuteRule(image="docker.io/library/nginx", reason="waiting for 1.28"),
            MuteRule(cve="CVE-2024-1"),
            MuteRule(chart="common"),
        ]
    )
    client = TestClient(create_app(settings, scanner, background=False))
    page = client.get("/images").text
    assert "badge-muted" in page and 'name="muted"' in page
    muted = client.get("/images?muted=1").text
    assert "library/nginx" in muted and "org/app" not in muted
    detail = client.get("/images/detail?ref=docker.io/library/nginx:1.25").text
    assert "waiting for 1.28" in detail and "Muted vulnerabilities (1)" in detail and "1.27" in detail
    assert "badge-muted" in client.get("/charts").text and "redis" in client.get("/charts?muted=1").text
    chart = client.get("/charts/detail?cluster=c1&namespace=argocd&app=redis&chart=redis").text
    assert "Subchart <code>common</code>" in chart
    metrics = client.get("/metrics").text
    assert 'kube_tower_muted{kind="image"} 1.0' in metrics and 'kube_tower_muted{kind="vulnerability"} 1.0' in metrics
    assert 'kube_tower_muted{kind="chart"} 1.0' in metrics
    outdated = [line for line in metrics.splitlines() if line.startswith("kube_tower_image_outdated{") and "nginx" in line]
    assert outdated and all(line.endswith(" 0.0") for line in outdated)
    summary = client.get("/api/summary").json()
    assert summary["cvesCritical"] == 0 and summary["imagesOutdated"] == 0
    settings_page = client.get("/administration?tab=settings").text
    assert "waiting for 1.28" in settings_page and "1 muted" in settings_page
    # The backend snapshot is never changed
    assert scanner.snapshot.images[0].status == Status.OUTDATED


def test_mute_cache(monkeypatch):
    """The muted snapshot is computed once per revision and set of active rules, not at every request."""
    import kube_tower.mutes as mutes_module

    calls = []
    real = mutes_module.mute_snapshot
    monkeypatch.setattr(mutes_module, "mute_snapshot", lambda *a, **k: calls.append(1) or real(*a, **k))
    snap = Snapshot(images=[_image(vulns=[_vuln("CVE-1")])])
    now = datetime(2027, 1, 10, tzinfo=UTC)
    rules = [MuteRule(cve="CVE-1"), MuteRule(image="*", expires="2027-01-15")]
    cache = MuteCache()
    first = cache.snapshot(snap, 1, rules, now)
    assert first.images[0].muted and cache.snapshot(snap, 1, rules, now) is first and len(calls) == 1
    # A new revision (the snapshot changed in place, a rescan): computed again
    assert cache.snapshot(snap, 2, rules, now) is not first and len(calls) == 2
    # A rule that expired: another set of active rules
    later = datetime(2027, 1, 20, tzinfo=UTC)
    assert not cache.snapshot(snap, 2, rules, later).images[0].muted and len(calls) == 3
    # No rule active: the snapshot itself
    assert cache.snapshot(snap, 2, [MuteRule(image="*", expires="2027-01-01")], now) is snap and len(calls) == 3
    # No revision known: nothing kept
    cache.snapshot(snap, None, rules, now)
    cache.snapshot(snap, None, rules, now)
    assert len(calls) == 5

    usage = cache.usage(snap, 2, rules, now)
    assert [count for _, _, count in usage] == [1, 1]
    assert cache.usage(snap, 2, rules, now) is usage
    assert cache.usage(snap, 2, rules, later) is not usage  # the second rule expired meanwhile
    assert cache.usage(snap, None, rules, now) is not cache.usage(snap, None, rules, now)


def test_pages_compute_the_mutes_once_per_revision(monkeypatch):
    import kube_tower.mutes as mutes_module

    calls = []
    real = mutes_module.mute_snapshot
    monkeypatch.setattr(mutes_module, "mute_snapshot", lambda *a, **k: calls.append(1) or real(*a, **k))
    scanner = FakeScanner()
    scanner.revision = 1
    client = TestClient(create_app(Settings(mutes=[MuteRule(cve="CVE-2024-1")]), scanner, background=False))
    for path in ("/", "/images", "/charts", "/api/summary", "/status?polling=1"):
        assert client.get(path).status_code == 200
    assert len(calls) == 1
    scanner.revision = 2
    client.get("/images")
    assert len(calls) == 2

"""Notifications on ntfy: the sending, what a scan tells, and the settings."""

import asyncio
import json
from datetime import UTC, datetime

import httpx
import pytest
import yaml

from kube_tower.config import MuteRule, NotificationsSettings, NotificationTarget, Settings, load_settings
from kube_tower.models import (
    ChartReport,
    ClusterStatus,
    ImageRef,
    ImageReport,
    Severity,
    Snapshot,
    Status,
    Vulnerability,
    VulnerabilityReport,
)
from kube_tower.notify import TEST, Message, Notifier, SendError, compose, findings, new_findings
from kube_tower.scanner import Scanner

NOW = datetime.now(UTC)


def _target(**kw):
    return NotificationTarget(**{"name": "phone", "url": "https://ntfy.example.com", "topic": "kube-tower", **kw})


def _notifier(handler, targets=None, url="https://kube-tower.example.com/"):
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)

    settings = NotificationsSettings(url=url, targets=targets or [_target()])
    return Notifier(settings, httpx.MockTransport(handler), sleep), sleeps


async def test_post_sends_json_with_token(tmp_path):
    token = tmp_path / "token"
    token.write_text("tk_secret\n")
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"id": "x"})

    notifier, _ = _notifier(handler, [_target(token_file=str(token))])
    assert await notifier.send(Message("title", "body", 4, markdown=True))
    request = seen[0]
    assert str(request.url) == "https://ntfy.example.com/" and request.headers["authorization"] == "Bearer tk_secret"
    body = json.loads(request.content)
    assert body == {
        "topic": "kube-tower",
        "title": "title",
        "message": "body",
        "priority": 4,
        "click": "https://kube-tower.example.com/",
        "markdown": True,
    }


async def test_errors_and_retries(tmp_path):
    codes = iter([503, 429, 200])

    def flaky(request):
        code = next(codes)
        return httpx.Response(code, headers={"retry-after": "60"} if code == 429 else {})

    notifier, sleeps = _notifier(flaky)
    assert await notifier.send(TEST) and sleeps == [5.0, 60.0]

    notifier, sleeps = _notifier(lambda r: httpx.Response(403))
    assert not await notifier.send(TEST) and sleeps == []  # refused: no new try
    with pytest.raises(SendError, match="may not write to the topic kube-tower"):
        await notifier.post(notifier.settings.targets[0], TEST)
    for code, text in ((302, "redirected"), (400, "HTTP 400")):
        notifier, _ = _notifier(lambda r, code=code: httpx.Response(code))
        with pytest.raises(SendError, match=text):
            await notifier.post(notifier.settings.targets[0], TEST)

    def down(request):
        raise httpx.ConnectError("boom tk_secret")

    notifier, sleeps = _notifier(down)
    assert not await notifier.send(TEST) and len(sleeps) == 3
    with pytest.raises(SendError, match="cannot connect") as exc:
        await notifier.post(notifier.settings.targets[0], TEST)
    assert "tk_secret" not in str(exc.value)

    def slow(request):
        raise httpx.ReadTimeout("slow")

    notifier, _ = _notifier(slow)
    with pytest.raises(SendError, match="no answer"):
        await notifier.post(notifier.settings.targets[0], TEST)
    # A missing token is not sent without one
    notifier, _ = _notifier(lambda r: httpx.Response(200), [_target(token_file=str(tmp_path / "missing"))])
    with pytest.raises(SendError, match="token is missing"):
        await notifier.post(notifier.settings.targets[0], TEST)


def _snapshot(vulns=(), latest="1.27", reachable=True, finished=True):
    image = ImageReport(
        ImageRef("docker.io", "library/nginx", "1.25"),
        status=Status.OUTDATED if latest else Status.UP_TO_DATE,
        latest_tag=latest,
        minor_tag="1.25",
        vulnerabilities=VulnerabilityReport("trivy", vulnerabilities=list(vulns)),
    )
    chart = ChartReport(
        "c1", "app", "argocd", "redis", "https://charts", "18.0.0", "helm", status=Status.OUTDATED, latest_version="19.0.0"
    )
    return Snapshot(
        images=[image],
        charts=[chart],
        clusters=[
            ClusterStatus("c1", "https://c1", "secret", True),
            ClusterStatus("c2", "https://c2", "secret", reachable, message="timeout"),
        ],
        finished_at=NOW if finished else None,
        vulnerabilities_finished_at=NOW if finished else None,
    )


CRITICAL = Vulnerability("CVE-2024-1", Severity.CRITICAL, "openssl", "3.0", "3.1")
UNFIXED = Vulnerability("CVE-2024-2", Severity.CRITICAL, "zlib", "1.2")
HIGH = Vulnerability("CVE-2024-3", Severity.HIGH, "curl", "7.0", "7.1")


def test_findings_by_event():
    snap = _snapshot([CRITICAL, UNFIXED, HIGH], latest="2.0", reachable=False)
    events = ["cluster-unreachable", "cve-critical-fixable", "update-major"]
    assert [(f.event, f.line) for f in findings(snap, events)] == [
        ("cluster-unreachable", "c2: timeout"),
        ("cve-critical-fixable", "CVE-2024-1 in docker.io/library/nginx:1.25 (openssl 3.0 → 3.1)"),
        ("update-major", "docker.io/library/nginx: 1.25 → 2.0"),
        ("update-major", "chart redis of app (c1): 18.0.0 → 19.0.0"),
    ]
    others = {f.event for f in findings(snap, ["cve-critical", "cve-high-fixable", "update-minor"])}
    assert others == {"cve-critical", "cve-high-fixable"}
    assert [f.line for f in findings(_snapshot(latest="1.27"), ["update-minor"])] == ["docker.io/library/nginx: 1.25 → 1.27"]
    assert not [f for f in findings(snap, ["cve-critical"], vulnerabilities=False)]


def test_only_what_is_new():
    events = ["cluster-unreachable", "cve-critical-fixable", "update-major"]
    before = _snapshot([CRITICAL], latest="2.0")
    after = _snapshot(
        [CRITICAL, Vulnerability("CVE-2025-9", Severity.CRITICAL, "glibc", "2.36", "2.37")], latest="2.0", reachable=False
    )
    assert [f.key for f in new_findings(before, after, events)] == [("c2",), ("docker.io/library/nginx", "CVE-2025-9")]
    # First scan: the reference
    assert new_findings(Snapshot(), after, events) == []
    # The scan before did not finish its vulnerabilities: no CVE compared
    unfinished = _snapshot([], latest="2.0")
    unfinished.vulnerabilities_finished_at = None
    assert [f.event for f in new_findings(unfinished, after, events)] == ["cluster-unreachable"]
    assert [f.event for f in new_findings(unfinished, after, events, vulnerabilities_enabled=False)] == [
        "cluster-unreachable",
        "cve-critical-fixable",
        "cve-critical-fixable",
    ]


def test_compose():
    found = new_findings(
        _snapshot(),
        _snapshot([CRITICAL, UNFIXED], latest="2.0", reachable=False),
        ["cve-critical", "update-major", "cluster-unreachable"],
    )
    message = compose(found, max_lines=1)
    assert message.priority == 4 and message.markdown
    assert message.title == "kube-tower: 1 unreachable clusters, 2 critical vulnerabilities, 1 major updates"
    assert "**Critical vulnerabilities** (2)\n- CVE-2024-1" in message.body and "- and 1 more" in message.body
    assert compose([f for f in found if f.event == "update-major"]).priority == 3


async def test_scanner_notifies_what_is_new(monkeypatch):
    sent = []

    async def send(self, message):
        sent.append(message)
        return True

    monkeypatch.setattr(Notifier, "send", send)
    settings = Settings(notifications=NotificationsSettings(targets=[_target()]))
    scanner = Scanner(settings)
    scanner.notify(Snapshot(), _snapshot([CRITICAL]))  # first scan
    scanner.notify(_snapshot(), _snapshot())  # nothing new
    await asyncio.sleep(0)
    assert sent == []
    scanner.notify(_snapshot(), _snapshot([CRITICAL], reachable=False))
    await asyncio.sleep(0)
    assert len(sent) == 1 and "CVE-2024-1" in sent[0].body and "c2" in sent[0].body
    # Muted items are never told
    settings.mutes = [MuteRule(cve="CVE-2024-1")]
    scanner.notify(_snapshot(), _snapshot([CRITICAL]))
    await asyncio.sleep(0)
    assert len(sent) == 1
    # No target: nothing computed
    scanner.settings = Settings()
    scanner.notify(_snapshot(), _snapshot([CRITICAL], reachable=False))
    await asyncio.sleep(0)
    assert len(sent) == 1


def test_settings(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"

    def load(data):
        path.write_text(yaml.safe_dump(data))
        return load_settings(str(path))

    settings = load(
        {
            "auth": {"url": "https://kt.example.com/"},
            "notifications": {"targets": [{"name": "a", "url": "https://ntfy.sh", "topic": "t"}]},
        }
    )
    assert settings.notifications.url == "https://kt.example.com/"
    assert settings.notifications.events == ["cluster-unreachable", "cve-critical-fixable", "update-major"]
    for bad, text in (
        ({"events": ["everything"]}, "expected some of"),
        ({"maxLines": 0}, "maxLines"),
        ({"targets": [{"name": "a", "url": "https://ntfy.sh", "topic": "t"}] * 2}, "each name once"),
        ({"targets": [{"name": "a", "type": "slack", "url": "https://x", "topic": "t"}]}, "expected ntfy"),
        ({"targets": [{"name": "a", "url": "https://ntfy.sh/topic", "topic": "t"}]}, "without the topic"),
        ({"targets": [{"name": "a", "url": "https://ntfy.sh", "topic": "a/b"}]}, "topic must be"),
    ):
        with pytest.raises(ValueError, match=text):
            load({"notifications": bad})

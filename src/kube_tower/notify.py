"""Messages on ntfy, for what nobody is in front of the screen to see.

A message never fails a scan. The tokens are secrets: they never go in a log, a check result or an answer of the
API. An error of httpx is not shown as is, its text may hold them.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

import httpx

from kube_tower.config import NotificationsSettings, NotificationTarget
from kube_tower.models import Severity, Snapshot

log = logging.getLogger(__name__)
RETRIES = (5.0, 30.0, 120.0)  # seconds before each new try
RETRY_AFTER_MAX = 300.0
TIMEOUT = 10.0
MESSAGE_MAX = 4096  # bytes: ntfy turns a longer message into an attachment
DEFAULT, HIGH = 3, 4  # priorities of ntfy


@dataclass(frozen=True)
class Message:
    title: str
    body: str
    priority: int = DEFAULT
    markdown: bool = False


TEST = Message("kube-tower: test", "The notifications of kube-tower arrive here.")


class SendError(Exception):
    """What went wrong, without any secret, and whether to try again."""

    def __init__(self, text: str, again: bool = False, after: float = 0.0):
        super().__init__(text)
        self.again, self.after = again, after


def _shorten(text: str, size: int) -> str:
    raw = text.encode()
    return text if len(raw) <= size else raw[: size - 3].decode(errors="ignore") + "…"


def _token(target: NotificationTarget) -> str:
    """Read at each send: a new token in the Secret applies without restart."""
    if not target.token_file:
        return ""
    try:
        token = Path(target.token_file).read_text().strip()
    except (OSError, UnicodeDecodeError):
        token = ""
    if not token:
        raise SendError(f"the token is missing or empty in the Secret ({target.token_file})")
    return token


def _retry_after(response: httpx.Response) -> float:
    """In seconds. It may also be a date: the usual delay then."""
    value = response.headers.get("retry-after", "").strip()
    return min(float(value), RETRY_AFTER_MAX) if re.fullmatch(r"\d{1,9}(\.\d+)?", value) else 0.0


class Notifier:
    def __init__(
        self,
        settings: NotificationsSettings,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self.settings, self.transport, self.sleep = settings, transport, sleep

    async def send(self, message: Message) -> bool:
        """The message to every target, with new tries when they can help. Whether one of them got it."""
        errors = await asyncio.gather(*(self._deliver(t, message) for t in self.settings.targets))
        return any(not e for e in errors)

    async def _deliver(self, target: NotificationTarget, message: Message) -> str:
        """The error, empty when the message is sent."""
        for delay in (*RETRIES, None):
            try:
                await self.post(target, message)
                log.info("notification %s: sent", target.name)
                return ""
            except SendError as exc:
                if delay is None or not exc.again:
                    log.warning("notification %s: not sent: %s", target.name, exc)
                    return str(exc)
                log.info("notification %s: %s, trying again", target.name, exc)
                await self.sleep(max(delay, exc.after))
        raise AssertionError("unreachable")

    async def post(self, target: NotificationTarget, message: Message) -> None:
        """One try. Raises SendError."""
        token = _token(target)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        body = {
            "topic": target.topic,
            "title": message.title,
            "message": _shorten(message.body, MESSAGE_MAX),
            "priority": message.priority,
        }
        if message.markdown:
            body["markdown"] = True
        if self.settings.url:
            body["click"] = self.settings.url
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, transport=self.transport, follow_redirects=False) as http:
                response = await http.post(target.url.rstrip("/") + "/", headers=headers, json=body)
        except httpx.TimeoutException:
            raise SendError(f"no answer within {TIMEOUT:.0f} s", again=True) from None
        except httpx.ConnectError:
            raise SendError("cannot connect (address, name, certificate or network policy)", again=True) from None
        except (httpx.UnsupportedProtocol, httpx.LocalProtocolError, httpx.InvalidURL, ValueError):
            raise SendError("the URL or the token is not valid") from None
        except Exception as exc:  # noqa: BLE001 - a message never breaks anything
            raise SendError(exc.__class__.__name__, again=isinstance(exc, httpx.TransportError)) from None
        code = response.status_code
        if code == 429 or code >= 500:
            raise SendError(f"HTTP {code}", again=True, after=_retry_after(response))
        if code in (401, 403):
            raise SendError(f"HTTP {code}: the token is refused, or may not write to the topic {target.topic}")
        if 300 <= code < 400:
            raise SendError(f"HTTP {code}: redirected, which is not followed; use the final URL")
        if code >= 400:
            raise SendError(f"HTTP {code}")


# After a scan: what is new since the scan before, in one message.


@dataclass(frozen=True)
class Finding:
    event: str  # a key of NOTIFICATION_EVENTS
    key: tuple  # what makes it the same from one scan to the next
    line: str


HEADINGS = {
    "cluster-unreachable": "Unreachable clusters",
    "cve-critical-fixable": "Critical vulnerabilities with a fix",
    "cve-critical": "Critical vulnerabilities",
    "cve-high-fixable": "High vulnerabilities with a fix",
    "update-major": "Major updates",
    "update-minor": "Minor and patch updates",
}
URGENT = {"cluster-unreachable", "cve-critical-fixable", "cve-critical"}


def _vulnerability_findings(snap: Snapshot, events: set[str]) -> list[Finding]:
    wanted = {
        "cve-critical-fixable": lambda v: v.severity == Severity.CRITICAL and v.fixed_version,
        "cve-critical": lambda v: v.severity == Severity.CRITICAL,
        "cve-high-fixable": lambda v: v.severity == Severity.HIGH and v.fixed_version,
    }
    out = []
    for report in snap.images:
        vulns = report.vulnerabilities
        if not vulns or vulns.message:
            continue
        for event, test in wanted.items():
            if event not in events:
                continue
            seen = set()
            for v in vulns.vulnerabilities:
                if test(v) and v.id not in seen:  # a CVE often affects several packages: once per image
                    seen.add(v.id)
                    fix = f" → {v.fixed_version}" if v.fixed_version else ", no fix yet"
                    line = f"{v.id} in {report.image} ({v.package} {v.installed_version}{fix})"
                    # By image name: a new tag still affected is not news
                    out.append(Finding(event, (report.image.name, v.id), line))
    return out


def _update_findings(snap: Snapshot, events: set[str]) -> list[Finding]:
    from kube_tower.web.updates import available, chart_updates, image_updates

    out = []
    for report in snap.images:
        kinds = available(report) & {e.removeprefix("update-") for e in events if e.startswith("update-")}
        (minor, *_), (major, *_) = image_updates(report)
        for kind, target in (("major", major), ("minor", minor)):
            if kind in kinds and target:
                where = f" ({', '.join(report.clusters)})" if report.clusters else ""
                line = f"{report.image.name}: {report.image.tag} → {target}{where}"
                out.append(Finding(f"update-{kind}", (report.image.name, report.image.tag, target), line))
    for chart in snap.charts:
        kinds = available(chart) & {e.removeprefix("update-") for e in events if e.startswith("update-")}
        (minor, _), (major, _) = chart_updates(chart)
        for kind, target in (("major", major), ("minor", minor)):
            if kind in kinds and target:
                line = f"chart {chart.chart} of {chart.application} ({chart.cluster}): {chart.version} → {target}"
                out.append(Finding(f"update-{kind}", (chart.cluster, chart.application, chart.chart, target), line))
    return out


def findings(snap: Snapshot, events: list[str] | set[str], vulnerabilities: bool = True) -> list[Finding]:
    """What the snapshot (muted, see mutes.py) has to tell, for these events. `vulnerabilities`: False while
    the vulnerability scan of the snapshot has not finished (its CVEs are not all known yet)."""
    events = set(events)
    out = [
        Finding("cluster-unreachable", (c.name,), f"{c.name}: {c.message or 'no answer'}")
        for c in snap.clusters
        if not c.reachable and "cluster-unreachable" in events
    ]
    if vulnerabilities:
        out += _vulnerability_findings(snap, events)
    return out + _update_findings(snap, events)


def new_findings(previous: Snapshot, current: Snapshot, events: list[str], vulnerabilities_enabled: bool = True) -> list[Finding]:
    """What `current` tells that `previous` did not. Nothing when there is no scan before (the first scan after a
    start without a stored snapshot is the reference). Vulnerabilities are compared only when both scans have
    finished theirs: a scan interrupted before would make every CVE look new."""
    if previous.finished_at is None:
        return []
    cves = not vulnerabilities_enabled or (
        previous.vulnerabilities_finished_at is not None and current.vulnerabilities_finished_at is not None
    )
    known = {(f.event, f.key) for f in findings(previous, events, cves)}
    return [f for f in findings(current, events, cves) if (f.event, f.key) not in known]


def compose(found: list[Finding], max_lines: int = 10) -> Message:
    """One message for the findings of a scan: a section per event, the urgent ones first."""
    by_event: dict[str, list[str]] = {}
    for f in found:
        lines = by_event.setdefault(f.event, [])
        if f.line not in lines:
            lines.append(f.line)
    order = [e for e in HEADINGS if e in by_event]
    sections = []
    for event in order:
        lines = by_event[event]
        text = [f"**{HEADINGS[event]}** ({len(lines)})", *(f"- {line}" for line in lines[:max_lines])]
        if len(lines) > max_lines:
            text.append(f"- and {len(lines) - max_lines} more")
        sections.append("\n".join(text))
    title = "kube-tower: " + ", ".join(f"{len(by_event[e])} {HEADINGS[e].lower()}" for e in order)
    return Message(title, "\n\n".join(sections), HIGH if URGENT & set(order) else DEFAULT, markdown=True)

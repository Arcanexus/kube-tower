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

"""Login: local accounts and sessions kept in signed cookies.

A session is a cookie signed with a key shared by every `ui` process (HMAC-SHA256): no session is stored,
any ui replica serves any request. The built-in `admin` password and the signing key live in
one Secret, created with random values by the controller when it is missing, like the
`argocd-initial-admin-secret` of ArgoCD. The chart mounts it in every pod with the ui role.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from kubernetes import client

from kube_tower.config import PERMISSIONS, ApiKey, AuthSettings, LocalUser

log = logging.getLogger(__name__)

COOKIE = "kube_tower_session"
ADMIN = "admin"
PASSWORD_KEY, SESSION_KEY, DEX_KEY = "admin.password", "session.key", "dex.clientSecret"


@dataclass(frozen=True)
class User:
    name: str
    roles: tuple[str, ...]  # readonly, admin or roles of auth.roles
    source: str = "local"  # local | oidc | anonymous | apikey
    permissions: frozenset[str] = frozenset()  # what the roles allow (config.PERMISSIONS)
    clusters: tuple[str, ...] | None = None  # patterns of the clusters the user sees, None: all of them

    @property
    def role(self) -> str:
        """The roles, as shown in the UI and the logs."""
        return ", ".join(self.roles)

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    @property
    def admin(self) -> bool:
        """Every permission: the admin role or a role with `*`."""
        return self.permissions >= set(PERMISSIONS)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def generate_secret() -> dict[str, str]:
    """Values of a new auth Secret: a random admin password, signing key and client secret of the chart's Dex."""
    return {PASSWORD_KEY: secrets.token_urlsafe(18), SESSION_KEY: secrets.token_urlsafe(48), DEX_KEY: secrets.token_urlsafe(32)}


def _read_or_create(core: client.CoreV1Api, namespace: str, name: str, values: dict[str, str]) -> tuple[client.V1Secret, bool]:
    """The Secret, created with `values` when it does not exist; whether it was created here."""
    try:
        return core.read_namespaced_secret(name, namespace), False
    except client.ApiException as exc:
        if exc.status != 404:
            raise
    body = client.V1Secret(
        metadata=client.V1ObjectMeta(name=name, labels={"app.kubernetes.io/part-of": "kube-tower"}),
        type="Opaque",
        string_data=values,
    )
    try:
        return core.create_namespaced_secret(namespace, body), True
    except client.ApiException as again:
        if again.status != 409:  # 409: another controller created it meanwhile
            raise
        return core.read_namespaced_secret(name, namespace), False


def _data(secret: client.V1Secret) -> dict[str, str]:
    return {k: base64.b64decode(v).decode() for k, v in (secret.data or {}).items()}


def ensure_secret(core: client.CoreV1Api, namespace: str, name: str) -> dict[str, str]:
    """The values of the auth Secret, created with random ones when it does not exist. A Secret made by
    someone else (ExternalSecret, values of the chart) is used as it is."""
    secret, created = _read_or_create(core, namespace, name, generate_secret())
    if created:
        log.info(
            "auth Secret %s/%s created: the password of the admin account is its key %s "
            "(kubectl -n %s get secret %s -o jsonpath='{.data.admin\\.password}' | base64 -d)",
            namespace,
            name,
            PASSWORD_KEY,
            namespace,
            name,
        )
    else:
        log.debug("auth Secret %s/%s found", namespace, name)
    data = _data(secret)
    if SESSION_KEY not in data:
        log.error("auth Secret %s/%s has no %s key: nobody can log in until it is added", namespace, name, SESSION_KEY)
    return data


REDIS_PASSWORD_KEY = "password"


def ensure_redis_secret(core: client.CoreV1Api, namespace: str, name: str) -> str:
    """The Valkey password of the Secret, created with a random one when it does not exist."""
    secret, created = _read_or_create(core, namespace, name, {REDIS_PASSWORD_KEY: secrets.token_urlsafe(32)})
    if created:
        log.info("Valkey password Secret %s/%s created with a random password", namespace, name)
    password = _data(secret).get(REDIS_PASSWORD_KEY, "")
    if not password:
        log.error("Secret %s/%s has no %s key: the processes cannot log in to Valkey", namespace, name, REDIS_PASSWORD_KEY)
    return password


# Format of the API keys: a prefix that says what they are (secret scanners can look for it, like sk-ant- for
# the keys of Anthropic) and at least 32 random characters. Make one with: echo "kt_$(openssl rand -hex 32)"
API_KEY_PREFIX = "kt_"
API_KEY_FORMAT = re.compile(r"kt_[A-Za-z0-9_-]{32,256}")
API_KEY_FORMAT_TEXT = "kt_ followed by 32 to 256 letters, digits, - or _ (e.g. kt_$(openssl rand -hex 32))"


class LoginThrottle:
    """Failed password checks per account, like ArgoCD: after MAX_FAILURES within WINDOW seconds, the account
    is refused without checking its password until the oldest of them is older than WINDOW. Parallel guesses
    get no answer either, whatever address they come from. Kept in the memory of each ui process."""

    MAX_FAILURES = 5
    WINDOW = 300.0  # seconds
    MAX_ACCOUNTS = 10_000  # names followed at most (guesses of unknown names must not fill the memory)

    def __init__(self) -> None:
        self._failures: dict[str, list[float]] = {}

    def _recent(self, name: str, now: float) -> list[float]:
        failures = [t for t in self._failures.get(name, ()) if t > now - self.WINDOW]
        if failures:
            self._failures[name] = failures
        else:
            self._failures.pop(name, None)
        return failures

    def locked(self, name: str, now: float | None = None) -> float:
        """Seconds until the account may try again, 0 when it may now."""
        now = time.monotonic() if now is None else now
        failures = self._recent(name, now)
        return failures[-self.MAX_FAILURES] + self.WINDOW - now if len(failures) >= self.MAX_FAILURES else 0.0

    def failed(self, name: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        if name not in self._failures and len(self._failures) >= self.MAX_ACCOUNTS:
            for other in list(self._failures):  # make room: forget the accounts with no recent failure
                self._recent(other, now)
            if len(self._failures) >= self.MAX_ACCOUNTS:
                self._failures.pop(next(iter(self._failures)))
        self._failures.setdefault(name, []).append(now)

    def succeeded(self, name: str) -> None:
        self._failures.pop(name, None)


class Authenticator:
    """Checks passwords and session cookies for one process with the ui role."""

    def __init__(self, settings: AuthSettings):
        self.settings = settings
        # Values of the auth Secret read from the Kubernetes API by a process running the controller: used until
        # the kubelet has mounted the Secret (about a minute after it is created).
        self.fallback: dict[str, str] = {}
        self._bad_format: set[str] = set()  # API keys whose value is in the wrong format, already logged
        self.throttle = LoginThrottle()

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    def _secret(self, key: str) -> str:
        path = Path(self.settings.secret_dir) / key
        try:
            if value := path.read_text().strip():
                return value
        except OSError:
            pass
        return self.fallback.get(key, "")

    def _key(self) -> bytes:
        return self._secret(SESSION_KEY).encode()

    def user(self, name: str, roles: list[str] | tuple[str, ...], source: str = "local") -> User:
        """A user with these roles and what they allow."""
        return User(name, tuple(roles), source, self.settings.permissions(roles), self.settings.clusters(roles))

    def ready(self) -> bool:
        """The signing key is known: sessions can be opened."""
        return bool(self._key())

    def _local(self, name: str) -> LocalUser | None:
        if name == ADMIN and self.settings.admin:
            return LocalUser(ADMIN, "admin")
        return next((u for u in self.settings.users if u.name == name), None)

    def _password(self, user: LocalUser) -> str:
        if user.name == ADMIN and self.settings.admin:
            return self._secret(PASSWORD_KEY)
        if user.password_file:
            try:
                return Path(user.password_file).read_text().strip()
            except OSError as exc:
                log.warning("password of user %r not readable from %s: %s", user.name, user.password_file, exc)
                return ""
        return os.environ.get(user.password_env, "") if user.password_env else ""

    def _fingerprint(self, password: str) -> str:
        """Ties a session to the password it was opened with: a new password closes the sessions."""
        return hmac.new(self._key(), b"password:" + password.encode(), hashlib.sha256).hexdigest()[:16]

    def locked(self, name: str) -> float:
        """Seconds before this account may try a password again (too many failures), 0 when it may now."""
        return self.throttle.locked(name)

    def check_password(self, name: str, password: str) -> User | None:
        """The user, None for a wrong password or an account locked by too many failures (see `locked`)."""
        if self.throttle.locked(name):
            return None
        user = self._local(name)
        expected = self._password(user) if user else ""
        # compare_digest on every attempt: the time taken does not tell whether the account exists
        valid = hmac.compare_digest(password.encode(), (expected or secrets.token_hex(16)).encode())
        if user and expected and valid:
            self.throttle.succeeded(name)
            return self.user(user.name, [user.role])
        self.throttle.failed(name)
        return None

    def _oauth_key(self) -> bytes:
        """Key of the OAuth tokens of the MCP server, derived from the session key: a session cookie is no
        token, a token is no session cookie."""
        key = self._key()
        return hmac.new(key, b"kube-tower oauth tokens", hashlib.sha256).digest() if key else b""

    def sign(self, payload: dict, oauth: bool = False) -> str:
        """`payload` as a cookie value signed with the session key (`oauth`: with the key of the OAuth tokens)."""
        key = self._oauth_key() if oauth else self._key()
        body = _b64(json.dumps(payload, separators=(",", ":")).encode())
        return f"{body}.{_b64(hmac.new(key, body.encode(), hashlib.sha256).digest())}"

    def unsign(self, value: str, now: float | None = None, oauth: bool = False) -> dict | None:
        """The payload of a value made by sign(), None when it is forged or expired (its `e`)."""
        key = self._oauth_key() if oauth else self._key()
        body, _, signature = value.partition(".")
        if not key or not signature:
            return None
        expected = _b64(hmac.new(key, body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature.encode(), expected.encode()):
            return None
        try:
            payload = json.loads(_unb64(body))
        except (ValueError, binascii.Error):
            return None
        if not isinstance(payload, dict) or payload.get("e", 0) < (now or time.time()):
            return None
        return payload

    def identity(self, user: User) -> dict:
        """Who a session or an OAuth token is for: the roles of an SSO user, the password fingerprint of a local
        one (a new password ends its sessions and tokens)."""
        if user.source == "oidc":  # the roles from the groups at login: a change applies at the next login
            return {"u": user.name, "s": "oidc", "r": list(user.roles)}
        local = self._local(user.name)
        return {"u": user.name, "f": self._fingerprint(self._password(local)) if local else ""}

    def session(self, user: User, now: float | None = None) -> str:
        """The cookie value of a new session."""
        return self.sign(self.identity(user) | {"e": int((now or time.time()) + self.settings.session_duration)})

    def from_session(self, value: str, now: float | None = None) -> User | None:
        """The user of a session cookie, None when it is forged, expired, or its password changed."""
        payload = self.unsign(value, now)
        return None if payload is None else self.from_identity(payload)

    def from_identity(self, payload: dict) -> User | None:
        """The user of a payload made by identity(), None when its password or its roles changed since."""
        if payload.get("s") == "oidc":
            roles = payload.get("r")
            roles = [roles] if isinstance(roles, str) else roles if isinstance(roles, list) else []  # str: 1.1 sessions
            # A role removed from the settings since the login is dropped; none left: the user logs in again.
            roles = [r for r in roles if r in self.settings.role_names]
            return self.user(payload.get("u", ""), roles, "oidc") if self.settings.oidc.issuer and roles else None
        local = self._local(payload.get("u", ""))
        if local is None:
            return None
        password = self._password(local)
        if not password or not hmac.compare_digest(payload.get("f", ""), self._fingerprint(password)):
            return None
        return self.user(local.name, [local.role])  # the role of now: a change applies to the open sessions

    @staticmethod
    def basic_credentials(header: str) -> tuple[str, str] | None:
        """(name, password) of an `Authorization: Basic` header, None for another scheme or a bad value."""
        scheme, _, credentials = header.partition(" ")
        if scheme.lower() != "basic":
            return None
        try:
            name, _, password = base64.b64decode(credentials).decode().partition(":")
        except (ValueError, binascii.Error):
            return None
        return name, password

    def from_basic(self, header: str) -> User | None:
        """The user of an `Authorization: Basic` header (scripts calling the API)."""
        credentials = self.basic_credentials(header)
        return self.check_password(*credentials) if credentials else None

    @staticmethod
    def _api_key_raw(key: ApiKey) -> str:
        if key.key_file:
            try:
                return Path(key.key_file).read_text().strip()
            except OSError as exc:
                log.warning("API key %r not readable from %s: %s", key.name, key.key_file, exc)
                return ""
        return os.environ.get(key.key_env, "").strip() if key.key_env else ""

    def _api_key_value(self, key: ApiKey) -> str:
        """The key, empty when it is not set or not in the format of the API keys (then it never matches)."""
        value = self._api_key_raw(key)
        if value and not API_KEY_FORMAT.fullmatch(value):
            if key.name not in self._bad_format:  # once per key, not at each request
                self._bad_format.add(key.name)
                log.warning("API key %r refused: its value is not in the expected format, %s", key.name, API_KEY_FORMAT_TEXT)
            return ""
        self._bad_format.discard(key.name)
        return value

    def api_key_state(self, key: ApiKey, now: float | None = None) -> str:
        """ok, expired, missing (no value where it is read from) or format (a value in the wrong format)."""
        if not self._api_key_raw(key):
            return "missing"
        if not self._api_key_value(key):
            return "format"
        expires = key.expires_at()
        return "expired" if expires and expires.timestamp() <= (now or time.time()) else "ok"

    def from_api_key(self, value: str, now: float | None = None) -> tuple[User | None, str]:
        """The user of an API key (`X-API-Key` or `Authorization: Bearer`), or None and why it is refused."""
        now = now or time.time()
        if not API_KEY_FORMAT.fullmatch(value):
            return None, f"invalid API key: expected {API_KEY_FORMAT_TEXT.split(' (')[0]}"
        matching = []
        for key in self.settings.api_keys:
            expected = self._api_key_value(key)
            # compare_digest with every key: the time taken does not tell which one is close
            if hmac.compare_digest(value.encode(), (expected or secrets.token_hex(16)).encode()) and expected:
                matching.append(key)
        if not matching:
            return None, "invalid API key"
        # The same value under several names (a key renewed under a new name): a valid one wins
        for key in matching:
            expires = key.expires_at()
            if not expires or expires.timestamp() > now:
                return self.user(key.name, [key.role], "apikey"), ""
        return None, f"API key {matching[0].name!r} expired (expires: {matching[0].expires})"

    @property
    def local_accounts(self) -> bool:
        """Some account logs in with a password (else the login page only offers the SSO)."""
        return self.settings.admin or bool(self.settings.users)

    @property
    def anonymous(self) -> User | None:
        role = self.settings.anonymous_role
        return self.user("anonymous", [role], "anonymous") if role else None

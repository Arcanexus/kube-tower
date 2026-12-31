"""Login page, sessions and roles on every request (auth.enabled).

Without a session a page leads to the login page, the API answers 401. Each request that changes something
(POST, DELETE: scans, rescans, retries, connectivity tests, Trivy actions) needs a permission of the user's
roles, and so do the Logs and Settings tabs of the Administration: without it the answer is 403. The requests
of the users that change something, and the refusals, are logged with their name.
"""

from __future__ import annotations

import asyncio
import logging
import math
import re
import secrets
import time
from contextvars import ContextVar
from urllib.parse import parse_qs, quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from kube_tower.auth import COOKIE, Authenticator, User
from kube_tower.config import PERMISSIONS
from kube_tower.models import Snapshot
from kube_tower.mutes import MuteCache
from kube_tower.oidc import OidcClient, OidcError, pkce
from kube_tower.scope import cluster_matcher, scope_snapshot

log = logging.getLogger(__name__)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Reached without a session: probes, static files, the login page itself.
OPEN_PATHS = ("/healthz", "/readyz", "/leaderz", "/login", "/auth/", "/api/dex/", "/static/")
# OAuth of the MCP server (web/oauth.py): its metadata and the endpoints the clients call without a login.
OAUTH_OPEN_PATHS = ("/.well-known/", "/oauth/register", "/oauth/token")
OIDC_COOKIE = "kube_tower_oidc"  # state of a login with the provider, while the user is there
OIDC_LOGIN_TIME = 600  # seconds to log in with the provider
FAILED_LOGIN_DELAY = 1.0  # seconds: slows down password guessing
# Who sends the request being served, for the templates: (login on, user).
OAUTH_TOKEN_PREFIX = "kto_"  # access tokens of web/oauth.py
current: ContextVar[tuple[bool, User | None]] = ContextVar("kube_tower_user", default=(False, None))


# Permission needed by each request that changes something (the API and the actions of the Administration).
# Any other one needs every permission (admin).
ACTION_PERMISSIONS = {
    "/api/refresh": ("scan",),
    "/administration/scan": ("scan",),
    "/api/rescan/image": ("rescan",),
    "/api/rescan/chart": ("rescan",),
    "/api/administration/retry-failed": ("retry",),
    "/administration/retry-failed": ("retry",),
    "/api/administration/trivy-db": ("trivy",),
    "/administration/trivy-db": ("trivy",),
    "/administration/trivy-status": ("trivy",),
    "/api/administration/trivy-cache": ("trivy",),
    "/administration/trivy-cache": ("trivy",),
    "/administration/trivy-cache-scan": ("trivy", "scan"),
    "/api/administration/connectivity": ("connectivity",),
    "/administration/connectivity": ("connectivity",),
}


def required_permissions(method: str, path: str, query: dict) -> tuple[str, ...]:
    """What a request needs besides a login: nothing for the pages, a permission for the actions, the Logs and
    Settings tabs."""
    if method not in SAFE_METHODS:
        # The tools of the MCP server check the permission of each action; approving an MCP client needs none.
        return () if path in ("/logout", "/mcp", "/oauth/authorize") else ACTION_PERMISSIONS.get(path, PERMISSIONS)
    if path == "/logs/tail" or (path == "/administration" and query.get("tab") == "logs"):
        return ("logs",)
    if path == "/administration" and query.get("tab") == "settings":
        return ("settings",)
    return ()


def can(permission: str) -> bool:
    """The user of the request may do this (config.PERMISSIONS): always when the login is off."""
    enabled, user = current.get()
    return not enabled or (user is not None and user.can(permission))


def current_permissions() -> frozenset[str]:
    """What the user of the request may do: everything when the login is off."""
    enabled, user = current.get()
    return frozenset(PERMISSIONS) if not enabled else user.permissions if user else frozenset()


def can_act() -> bool:
    """The request may change everything: login off, or every permission (admin)."""
    enabled, user = current.get()
    return not enabled or (user is not None and user.admin)


def current_user() -> User | None:
    return current.get()[1]


def visible_clusters() -> tuple[str, ...] | None:
    """Patterns of the clusters the user of the request sees, None for all of them (or the login off)."""
    enabled, user = current.get()
    return user.clusters if enabled and user is not None else None


def visible_checks(report) -> list:
    """The connectivity checks the user of the request sees: of the clusters of their roles only (the
    registries and Helm repositories are shared)."""
    visible = cluster_matcher(visible_clusters())
    return [c for c in report.checks if visible is None or c.kind != "cluster" or visible(c.target.split(" (")[0])]


def mute_cache(app) -> MuteCache:
    """The muted snapshot of the app, shared by its requests."""
    cache = getattr(app.state, "mute_cache", None)
    if cache is None:
        cache = app.state.mute_cache = MuteCache()
    return cache


def snapshot_of(request) -> Snapshot:
    """The last snapshot as the user of the request sees it: the rules of `mutes` applied, only the clusters of
    their roles. Cut once per request (a page reads it several times)."""
    snapshot = request.app.state.backend.snapshot
    cached = getattr(request.state, "kt_snapshot", None)
    if cached is None or cached[0] is not snapshot:
        mutes = getattr(getattr(request.app.state, "settings", None), "mutes", ())
        muted = mute_cache(request.app).snapshot(snapshot, getattr(request.app.state.backend, "revision", None), mutes)
        cached = (snapshot, scope_snapshot(muted, visible_clusters()))
        request.state.kt_snapshot = cached
    return cached[1]


# The page to go back to after the login: relative, without scheme nor host (no redirection to another site).
_NEXT = re.compile(r"(?!/)(?!.*//)(?!.*\.\.)[\w\-./]*(\?[\w\-.~%=&+]*)?")


def safe_next(value: str) -> str:
    return value if _NEXT.fullmatch(value or "") else ""


def _to_root(request: Request) -> str:
    """Relative path from the requested URL to the root of the UI, whatever the sub-path it is exposed under."""
    return "../" * (request.url.path.count("/") - 1) or ""


def _client(request: Request) -> str:
    """The address of the client, for the logs. Behind the ingress uvicorn sets it from X-Forwarded-For, sent by
    a proxy it trusts (FORWARDED_ALLOW_IPS): the first entry of that header is whatever the client wrote."""
    return request.client.host if request.client else "?"


def add_login(app: FastAPI, auth: Authenticator, oidc: OidcClient | None = None, oauth=None) -> None:
    """`oauth`: the authorization server of the MCP server (web/oauth.py), whose access tokens open /mcp."""
    from kube_tower.web.ui import templates  # the layout and its assets

    settings = auth.settings
    app.state.auth = auth  # the API tab of the Administration lists the API keys and their state
    if oidc is None and settings.oidc.issuer:
        oidc = OidcClient(settings)

    def api_key_of(request: Request) -> str:
        """The API key sent with the request: `X-API-Key: <key>` or `Authorization: Bearer <key>`."""
        if key := request.headers.get("x-api-key", "").strip():
            return key
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        return value.strip() if scheme.lower() == "bearer" else ""

    def user_of(request: Request) -> User | None:
        if (cookie := request.cookies.get(COOKIE)) and (user := auth.from_session(cookie)):
            return user
        if (header := request.headers.get("authorization")) and (user := auth.from_basic(header)):
            return user
        return auth.anonymous

    def unauthenticated(request: Request) -> Response:
        path = request.url.path
        if path == "/mcp":  # an MCP client finds there how to get a token (RFC 9728)
            challenge = oauth.challenge() if oauth else 'Bearer realm="kube-tower"'
            detail = "login required: an API key (X-API-Key or Authorization: Bearer)" + (
                " or an OAuth access token" if oauth else ""
            )
            return JSONResponse({"detail": detail}, 401, {"WWW-Authenticate": challenge})
        if path.startswith("/api/") or path == "/metrics":
            headers = {} if request.headers.get("HX-Request") else {"WWW-Authenticate": 'Basic realm="kube-tower"'}
            detail = "login required: a session, an API key (X-API-Key or Authorization: Bearer) or Basic auth of a local user"
            return JSONResponse({"detail": detail}, 401, headers)
        if request.headers.get("HX-Request"):  # polls and panels: the whole page goes to the login
            return Response(status_code=401, headers={"HX-Redirect": "login"})
        target = path.lstrip("/") + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"{_to_root(request)}login" + (f"?next={quote(target)}" if target else ""), 303)

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        path = request.url.path
        refused = ""
        basic, wait = None, 0.0
        if key := api_key_of(request):  # a key given: no fallback to a session or the anonymous role
            if oauth is not None and key.startswith(OAUTH_TOKEN_PREFIX):
                user, refused = oauth.user_of(key)
                if user is not None and path != "/mcp":
                    user, refused = None, "this OAuth access token is only for the MCP server (/mcp)"
            else:
                user, refused = auth.from_api_key(key)
        else:
            # Locked before this request (too many failed logins): its password is not checked
            if basic := auth.basic_credentials(request.headers.get("authorization", "")):
                wait = auth.locked(basic[0])
            user = user_of(request)
            if user is not None and user.source != "anonymous":
                wait = 0.0  # a session cookie
        current.set((True, user))
        if (
            path.startswith(OPEN_PATHS)
            or (oauth is not None and path.startswith(OAUTH_OPEN_PATHS))
            or (path == "/metrics" and settings.metrics_public)
            or (path == "/api/summary" and settings.summary_public)
        ):
            return await call_next(request)
        if refused:
            log.warning("%s %s from %s refused: %s", request.method, path, _client(request), refused)
            headers = {"WWW-Authenticate": oauth.challenge("invalid_token")} if oauth and path == "/mcp" else {}
            return JSONResponse({"detail": refused}, status_code=401, headers=headers)
        if wait:
            log.warning("Basic auth of %r from %s refused: too many failed logins", basic[0], _client(request))
            return JSONResponse(
                {"detail": f"too many failed logins for {basic[0]!r}: try again in {math.ceil(wait)}s"},
                status_code=429,
                headers={"Retry-After": str(math.ceil(wait))},
            )
        if basic and (user is None or user.source == "anonymous"):
            log.warning("failed Basic auth for %r from %s", basic[0], _client(request))
        if user is None:
            return unauthenticated(request)
        needed = required_permissions(request.method, path, request.query_params)
        if missing := [p for p in needed if not user.can(p)]:
            log.warning(
                "%s (%s) not allowed to %s %s: permission %s needed",
                user.name,
                user.role,
                request.method,
                path,
                ", ".join(missing),
            )
            return JSONResponse({"detail": f"permission {', '.join(missing)} needed"}, status_code=403)
        if request.method not in SAFE_METHODS and path not in ("/logout", "/mcp", "/oauth/authorize"):  # they log themselves
            log.info("%s (%s): %s %s", user.name, user.role, request.method, path)
        return await call_next(request)

    def login_page(request: Request, error: str = "", status: int = 200, name: str = "") -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "error": error,
                "name": name,
                "next": safe_next(request.query_params.get("next", "")),
                "ready": auth.ready(),
                "local_accounts": auth.local_accounts,
                "sso": settings.oidc.name if oidc else "",
            },
            status_code=status,
        )

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    async def login_form(request: Request):
        return login_page(request)

    @app.post("/login", include_in_schema=False)
    async def login(request: Request):
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode(errors="replace")).items()}
        name, password = form.get("username", "").strip(), form.get("password", "")
        if not auth.ready():
            return login_page(request, "kube-tower is creating its auth Secret: try again in a minute.", 503, name)
        if wait := auth.locked(name):
            log.warning("login of %r from %s refused: too many failed logins", name, _client(request))
            await asyncio.sleep(FAILED_LOGIN_DELAY)
            message = f"Too many failed logins for this account: try again in {math.ceil(wait / 60)} minute(s)."
            return login_page(request, message, 429, name)
        user = auth.check_password(name, password)
        if user is None:
            log.warning("failed login for %r from %s", name, _client(request))
            await asyncio.sleep(FAILED_LOGIN_DELAY)
            return login_page(request, "Wrong username or password.", 401, name)
        log.info("%s (%s) logged in from %s", user.name, user.role, _client(request))
        return logged_in(request, user, f"./{safe_next(form.get('next', ''))}")

    def logged_in(request: Request, user: User, target: str) -> Response:
        response = RedirectResponse(target, status_code=303)
        response.set_cookie(
            COOKIE,
            auth.session(user),
            max_age=settings.session_duration,
            path="/",
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https",
        )
        return response

    @app.get("/auth/login", include_in_schema=False)
    async def sso_login(request: Request):
        """To the provider, with the state of this login in a signed cookie (state, nonce, PKCE verifier)."""
        if oidc is None:
            return Response(status_code=404)
        if not auth.ready():
            return login_page(request, "kube-tower is creating its auth Secret: try again in a minute.", 503)
        state, nonce, (verifier, challenge) = secrets.token_urlsafe(24), secrets.token_urlsafe(24), pkce()
        try:
            url = await oidc.authorization_url(state, nonce, challenge)
        except OidcError as exc:
            log.warning("SSO login not started: %s", exc)
            return login_page(request, f"Single sign-on unavailable: {exc}", 502)
        payload = {"st": state, "n": nonce, "v": verifier, "x": safe_next(request.query_params.get("next", ""))}
        response = RedirectResponse(url, status_code=303)
        response.set_cookie(
            OIDC_COOKIE,
            auth.sign(payload | {"e": int(time.time() + OIDC_LOGIN_TIME)}),
            max_age=OIDC_LOGIN_TIME,
            path="/",
            httponly=True,
            samesite="lax",  # sent when the provider sends the user back (a top-level GET)
            secure=request.url.scheme == "https",
        )
        return response

    @app.get("/auth/callback", include_in_schema=False)
    async def sso_callback(request: Request):
        if oidc is None:
            return Response(status_code=404)
        params = request.query_params
        flow = auth.unsign(request.cookies.get(OIDC_COOKIE, ""))
        try:
            if error := params.get("error"):
                raise OidcError(f"the provider refused the login: {error} {params.get('error_description', '')}".strip())
            if flow is None or not secrets.compare_digest(params.get("state", ""), str(flow.get("st", ""))):
                raise OidcError("this login was not started here or took more than 10 minutes: log in again")
            user = await oidc.user(params.get("code", ""), flow["v"], flow["n"])
        except OidcError as exc:
            log.warning("SSO login failed from %s: %s", _client(request), exc)
            response = login_page(request, f"Single sign-on failed: {exc}", 401)
        else:
            log.info("%s (%s) logged in with %s from %s", user.name, user.role, settings.oidc.name, _client(request))
            response = logged_in(request, user, f"../{flow.get('x', '')}")  # from auth/callback to the root
        response.delete_cookie(OIDC_COOKIE, path="/")
        return response

    @app.post("/logout", include_in_schema=False)
    async def logout(request: Request):
        if user := current_user():
            log.info("%s logged out", user.name)
        response = RedirectResponse("login", status_code=303)
        response.delete_cookie(COOKIE, path="/")
        return response

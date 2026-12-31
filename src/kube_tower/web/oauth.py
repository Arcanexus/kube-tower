"""OAuth 2.1 for the MCP server: kube-tower is the authorization server of its own /mcp endpoint.

An MCP client (claude.ai, Claude Desktop, Claude Code, Cursor, VS Code...) finds the endpoints from the 401 of /mcp
(Protected Resource Metadata, RFC 9728, then Authorization Server Metadata, RFC 8414), registers itself
(Dynamic Client Registration, RFC 7591) and sends the user to /oauth/authorize. The user logs in to kube-tower
as usual (local account or SSO) and approves the client, which gets a code, then tokens (PKCE S256 only).

Nothing is stored, like the sessions (auth.py): the client ids, codes and tokens are payloads signed with a
key derived from the session key, so any ui replica checks them. A token carries who it is for like a session
cookie does: a new password of a local user ends its tokens, the roles of an SSO user are those of their login.
Changing `session.key` of the auth Secret ends every session and token. An access token only opens /mcp.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import ipaddress
import logging
import secrets
import time
from dataclasses import replace
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from kube_tower.auth import Authenticator, User
from kube_tower.config import Settings
from kube_tower.web.login import OAUTH_TOKEN_PREFIX, current_user
from kube_tower.web.mcptools import ACTION_PERMISSIONS

log = logging.getLogger(__name__)

ACCESS_PREFIX, REFRESH_PREFIX, CLIENT_PREFIX = OAUTH_TOKEN_PREFIX, "ktr_", "ktc_"
SCOPES = ("read", "actions")  # read: the read-only tools; actions: also the scan, rescan and retry tools
CODE_TTL = 120  # seconds to exchange an authorization code
CLIENT_TTL = 10 * 365 * 86400  # a registered client id does not expire (its tokens do)
MAX_REDIRECT_URIS, MAX_URI, MAX_NAME = 10, 2000, 100
# Schemes a client may never redirect to (code stolen by a page, or run as a script)
FORBIDDEN_SCHEMES = {"javascript", "data", "file", "vbscript", "about", "blob", "ftp", "ws", "wss"}
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class OAuthError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error, self.description, self.status = error, description, status

    def response(self) -> JSONResponse:
        return JSONResponse({"error": self.error, "error_description": self.description}, self.status, NO_STORE)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:24]


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _same_redirect(asked: str, registered: str) -> bool:
    """The redirect_uri of a request is one the client registered. On the loopback any port works (RFC 8252
    7.3: a local client listens on a free port it picks at each login)."""
    if asked == registered:
        return True
    a, r = urlsplit(asked), urlsplit(registered)
    return (
        a.scheme == r.scheme == "http"
        and _loopback(a.hostname or "")
        and a.hostname == r.hostname
        and (a.path, a.query) == (r.path, r.query)
    )


class OAuth:
    """The authorization server: metadata, client registration, authorization, tokens."""

    def __init__(self, auth: Authenticator, settings: Settings):
        self.auth = auth
        self.settings = settings.mcp.oauth
        self.issuer = settings.auth.url.rstrip("/")  # https://kube-tower.example.com, with its sub-path
        self.resource = f"{self.issuer}/mcp"

    # Metadata

    @property
    def resource_metadata_url(self) -> str:
        return f"{self.issuer}/.well-known/oauth-protected-resource/mcp"

    def resource_metadata(self) -> dict:
        return {
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "scopes_supported": list(SCOPES),
            "bearer_methods_supported": ["header"],
            "resource_name": "kube-tower",
            "resource_documentation": "https://github.com/Arcanexus/kube-tower/wiki/MCP",
        }

    def server_metadata(self) -> dict:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/oauth/authorize",
            "token_endpoint": f"{self.issuer}/oauth/token",
            "registration_endpoint": f"{self.issuer}/oauth/register",
            "scopes_supported": list(SCOPES),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": True,
            "service_documentation": "https://github.com/Arcanexus/kube-tower/wiki/MCP",
        }

    def challenge(self, error: str = "") -> str:
        """WWW-Authenticate of a 401 of /mcp: where the client finds how to get a token."""
        value = f'Bearer resource_metadata="{self.resource_metadata_url}"'
        return value + (f', error="{error}"' if error else "")

    # Clients (Dynamic Client Registration, RFC 7591), stateless: the client id is its signed metadata

    def _redirect_allowed(self, uri: str) -> bool:
        if len(uri) > MAX_URI or any(c.isspace() for c in uri) or "#" in uri:
            return False
        if self.settings.redirect_uris:
            return any(fnmatch.fnmatchcase(uri, p) for p in self.settings.redirect_uris)
        parts = urlsplit(uri)
        scheme = parts.scheme.lower()
        if scheme == "https":
            return bool(parts.hostname)
        if scheme == "http":
            return _loopback(parts.hostname or "")
        # A private-use scheme of a desktop app (cursor://, vscode://): a dotted or a plain name
        return bool(scheme) and scheme not in FORBIDDEN_SCHEMES and uri.startswith(f"{parts.scheme}:")

    def register(self, metadata: dict) -> dict:
        uris = metadata.get("redirect_uris")
        if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris):
            raise OAuthError("invalid_redirect_uri", "redirect_uris: a list of the URLs the client gets the code at")
        if len(uris) > MAX_REDIRECT_URIS:
            raise OAuthError("invalid_redirect_uri", f"at most {MAX_REDIRECT_URIS} redirect_uris")
        if bad := [u for u in uris if not self._redirect_allowed(u)]:
            allowed = (
                ", ".join(self.settings.redirect_uris)
                if self.settings.redirect_uris
                else "https URLs, http on the loopback (localhost, 127.0.0.1) and app schemes"
            )
            raise OAuthError("invalid_redirect_uri", f"redirect_uri {bad[0]!r} refused: allowed are {allowed}")
        grants = metadata.get("grant_types") or ["authorization_code", "refresh_token"]
        if not isinstance(grants, list) or "authorization_code" not in grants:
            raise OAuthError("invalid_client_metadata", "grant_types must include authorization_code")
        if metadata.get("response_types", ["code"]) != ["code"]:
            raise OAuthError("invalid_client_metadata", "response_types: only code")
        name = metadata.get("client_name") if isinstance(metadata.get("client_name"), str) else ""
        name = " ".join(name.split())[:MAX_NAME] or "MCP client"
        now = int(time.time())
        client_id = CLIENT_PREFIX + self.auth.sign({"t": "client", "n": name, "ru": uris, "e": now + CLIENT_TTL}, oauth=True)
        log.info("MCP OAuth client %r registered (redirect: %s)", name, ", ".join(uris))
        return {
            "client_id": client_id,
            "client_id_issued_at": now,
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": [g for g in grants if g in ("authorization_code", "refresh_token")],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",  # a public client: PKCE proves who exchanges the code
            "scope": " ".join(SCOPES),
        }

    def client(self, client_id: str) -> dict | None:
        """The metadata of a registered client, None for an id kube-tower did not make."""
        if not client_id.startswith(CLIENT_PREFIX):
            return None
        payload = self.auth.unsign(client_id[len(CLIENT_PREFIX) :], oauth=True)
        return payload if payload and payload.get("t") == "client" else None

    # Authorization

    def check_resource(self, resource: str) -> None:
        """The token is asked for this MCP server (RFC 8707), whatever the case of its scheme and host."""
        if not resource:
            return
        a, b = urlsplit(resource.rstrip("/")), urlsplit(self.resource)
        if (a.scheme.lower(), (a.netloc or "").lower(), a.path) != (b.scheme.lower(), b.netloc.lower(), b.path):
            raise OAuthError("invalid_target", f"resource {resource!r} is not this MCP server ({self.resource})")

    @staticmethod
    def scopes(asked: str) -> list[str]:
        """The scopes asked that kube-tower knows. None asked: read and actions (the tools allowed by the role)."""
        names = asked.split()
        return [s for s in SCOPES if s in names] if names else list(SCOPES)

    def code(self, user: User, client_id: str, redirect_uri: str, challenge: str, scopes: list[str], resource: str) -> str:
        payload = self.auth.identity(user) | {
            "t": "code",
            "c": _hash(client_id),
            "ru": redirect_uri,
            "ch": challenge,
            "sc": scopes,
            "n": secrets.token_urlsafe(8),
            "e": int(time.time()) + CODE_TTL,
        }
        return self.auth.sign(payload, oauth=True)

    def _tokens(self, identity: dict, client_id: str, scopes: list[str], refresh_expires: int) -> dict:
        now = int(time.time())
        base = identity | {"c": _hash(client_id), "sc": scopes}
        access = base | {
            "t": "access",
            "aud": self.resource,
            "e": now + self.settings.access_token_duration,
            "n": secrets.token_urlsafe(8),
        }
        refresh = base | {"t": "refresh", "e": refresh_expires, "n": secrets.token_urlsafe(8)}
        return {
            "access_token": ACCESS_PREFIX + self.auth.sign(access, oauth=True),
            "token_type": "Bearer",
            "expires_in": self.settings.access_token_duration,
            "refresh_token": REFRESH_PREFIX + self.auth.sign(refresh, oauth=True),
            "scope": " ".join(scopes),
        }

    @staticmethod
    def _identity(payload: dict) -> dict:
        return {k: payload[k] for k in ("u", "s", "r", "f") if k in payload}

    def exchange(self, form: dict) -> dict:
        """The answer of the token endpoint."""
        grant, client_id = form.get("grant_type", ""), form.get("client_id", "")
        client = self.client(client_id)
        if client is None:
            raise OAuthError("invalid_client", "unknown client_id: register the client again", 401)
        self.check_resource(form.get("resource", ""))
        if grant == "authorization_code":
            payload = self.auth.unsign(form.get("code", ""), oauth=True)
            if not payload or payload.get("t") != "code" or payload.get("c") != _hash(client_id):
                raise OAuthError("invalid_grant", "the code is wrong, expired (2 minutes) or for another client")
            if form.get("redirect_uri") and form["redirect_uri"] != payload.get("ru"):
                raise OAuthError("invalid_grant", "redirect_uri is not the one of the authorization request")
            verifier = form.get("code_verifier", "")
            if not verifier or not hmac.compare_digest(s256(verifier), str(payload.get("ch", ""))):
                raise OAuthError("invalid_grant", "code_verifier does not match the code_challenge (PKCE)")
            refresh_expires = int(time.time()) + self.settings.refresh_token_duration
        elif grant == "refresh_token":
            token = form.get("refresh_token", "")
            payload = (
                self.auth.unsign(token.removeprefix(REFRESH_PREFIX), oauth=True) if token.startswith(REFRESH_PREFIX) else None
            )
            if not payload or payload.get("t") != "refresh" or payload.get("c") != _hash(client_id):
                raise OAuthError("invalid_grant", "the refresh token is wrong, expired or for another client: log in again")
            refresh_expires = payload["e"]  # not extended: the user approves the client again when it ends
        else:
            raise OAuthError("unsupported_grant_type", "grant_type: authorization_code or refresh_token")
        user = self.auth.from_identity(payload)
        if user is None:
            raise OAuthError("invalid_grant", "the user's password or roles changed since the approval: log in again")
        scopes = [s for s in payload.get("sc", []) if s in SCOPES]
        asked = form.get("scope", "")
        if grant == "refresh_token" and asked:  # a refresh may narrow the scopes, never widen them
            scopes = [s for s in scopes if s in asked.split()]
        log.debug("MCP OAuth tokens issued to %s for client %r (%s)", user.name, client.get("n"), grant)
        return self._tokens(self._identity(payload), client_id, scopes, refresh_expires)

    def user_of(self, token: str) -> tuple[User | None, str]:
        """The user of an access token, or None and why it is refused."""
        payload = self.auth.unsign(token.removeprefix(ACCESS_PREFIX), oauth=True)
        if not payload or payload.get("t") != "access" or payload.get("aud") != self.resource:
            return None, "invalid or expired access token"
        user = self.auth.from_identity(payload)
        if user is None:
            return None, "access token of a user whose password or roles changed: log in again"
        # Only the tools of the MCP server: the actions with the actions scope and the user's permission
        permissions = user.permissions & ACTION_PERMISSIONS if "actions" in payload.get("sc", []) else frozenset()
        return replace(user, source="oauth", permissions=frozenset(permissions)), ""


def _form(body: bytes) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(body.decode(errors="replace")).items()}


def _redirect(uri: str, params: dict) -> RedirectResponse:
    sep = "&" if urlsplit(uri).query else "?"
    return RedirectResponse(uri + sep + urlencode({k: v for k, v in params.items() if v}), status_code=303)


def add_oauth(app: FastAPI, oauth: OAuth) -> None:
    from kube_tower.web.ui import templates

    app.state.oauth = oauth

    @app.get("/.well-known/oauth-protected-resource", include_in_schema=False)
    @app.get("/.well-known/oauth-protected-resource/mcp", include_in_schema=False)
    async def protected_resource():
        return JSONResponse(oauth.resource_metadata(), headers={"Cache-Control": "max-age=300"})

    @app.get("/.well-known/oauth-authorization-server", include_in_schema=False)
    @app.get("/.well-known/openid-configuration", include_in_schema=False)  # <issuer>/.well-known/... under a sub-path
    async def authorization_server():
        return JSONResponse(oauth.server_metadata(), headers={"Cache-Control": "max-age=300"})

    @app.post("/oauth/register", include_in_schema=False)
    async def register(request: Request):
        try:
            metadata = await request.json()
        except ValueError:
            return OAuthError("invalid_client_metadata", "the body must be the client metadata as JSON").response()
        if not isinstance(metadata, dict):
            return OAuthError("invalid_client_metadata", "the body must be a JSON object").response()
        try:
            return JSONResponse(oauth.register(metadata), 201, NO_STORE)
        except OAuthError as exc:
            return exc.response()

    def page(request: Request, status: int = 200, **context) -> HTMLResponse:
        return templates.TemplateResponse(request, "oauth.html", context, status_code=status)

    def authorization(params: dict) -> tuple[dict, str, str]:
        """(client, redirect_uri, error) of an authorization request: the error page when the client or its
        redirect_uri is not known (never redirect to an unchecked URL)."""
        client = oauth.client(params.get("client_id", ""))
        if client is None:
            return {}, "", "This application is not registered with kube-tower (unknown client_id): connect it again."
        uri = params.get("redirect_uri", "")
        if not uri and len(client["ru"]) == 1:
            uri = client["ru"][0]
        if not any(_same_redirect(uri, r) for r in client["ru"]):
            return client, "", "The redirect_uri of this request is not one the application registered."
        return client, uri, ""

    def refusal(params: dict) -> tuple[str, str]:
        """(error, description) to send back to the client, for a request it got wrong."""
        if params.get("response_type") != "code":
            return "unsupported_response_type", "response_type must be code"
        if not params.get("code_challenge") or params.get("code_challenge_method") != "S256":
            return "invalid_request", "PKCE is required: code_challenge with code_challenge_method S256"
        try:
            oauth.check_resource(params.get("resource", ""))
        except OAuthError as exc:
            return exc.error, exc.description
        return "", ""

    @app.get("/oauth/authorize", response_class=HTMLResponse, include_in_schema=False)
    async def authorize(request: Request):
        params = dict(request.query_params)
        client, uri, error = authorization(params)
        if error:
            return page(request, 400, error=error)
        if (code := refusal(params))[0]:
            return _redirect(
                uri, {"error": code[0], "error_description": code[1], "state": params.get("state"), "iss": oauth.issuer}
            )
        user = current_user()
        scopes = oauth.scopes(params.get("scope", ""))
        can_act = bool(user and user.permissions & ACTION_PERMISSIONS) and app.state.settings.mcp.actions
        return page(
            request,
            client=client["n"],
            redirect_host=urlsplit(uri).netloc or urlsplit(uri).scheme,
            user=user,
            params={k: params.get(k, "") for k in ("client_id", "state", "code_challenge", "resource")} | {"redirect_uri": uri},
            can_act=can_act,
            actions_asked="actions" in scopes,
        )

    @app.post("/oauth/authorize", include_in_schema=False)
    async def approve(request: Request):
        form = _form(await request.body())
        params = form | {"response_type": "code", "code_challenge_method": "S256"}
        client, uri, error = authorization(params)
        if error:
            return page(request, 400, error=error)
        state = form.get("state")
        if (code := refusal(params))[0]:
            return _redirect(uri, {"error": code[0], "error_description": code[1], "state": state, "iss": oauth.issuer})
        user = current_user()
        if form.get("decision") != "allow" or user is None:
            log.info("%s denied the MCP client %r", user.name if user else "?", client["n"])
            return _redirect(
                uri,
                {
                    "error": "access_denied",
                    "error_description": "the user denied the access",
                    "state": state,
                    "iss": oauth.issuer,
                },
            )
        scopes = ["read", "actions"] if form.get("actions") == "on" else ["read"]
        log.info("%s (%s) approved the MCP client %r (%s)", user.name, user.role, client["n"], " ".join(scopes))
        token = oauth.code(user, form["client_id"], uri, form["code_challenge"], scopes, form.get("resource", ""))
        return _redirect(uri, {"code": token, "state": state, "iss": oauth.issuer})

    @app.post("/oauth/token", include_in_schema=False)
    async def token(request: Request):
        try:
            return JSONResponse(oauth.exchange(_form(await request.body())), headers=NO_STORE)
        except OAuthError as exc:
            if exc.error != "invalid_grant":
                log.warning("MCP OAuth token request refused: %s", exc.description)
            return exc.response()

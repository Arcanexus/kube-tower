"""Single sign-on with OpenID Connect: authorization code flow with PKCE, kube-tower being a confidential client.

The ID token comes straight from the token endpoint of the provider, over a connection kube-tower opened:
its issuer, audience, expiry and nonce are checked, and its signature with the keys of the provider
(`jwks_uri`) when it is RS256, RS384 or RS512, the algorithms of Dex and of most providers (verified here
in pure Python: the image has no crypto library on every architecture). A token signed otherwise is
accepted from an https token endpoint, which TLS authenticates (OpenID Connect Core 3.1.3.7), refused from
an http one. The role comes from the groups of the user.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import secrets
import ssl
import time
from pathlib import Path
from urllib.parse import urlencode

import httpx

from kube_tower.auth import User
from kube_tower.config import AuthSettings

log = logging.getLogger(__name__)

DISCOVERY_TTL = 3600  # seconds: the provider metadata (and its keys) are read again after this
CLOCK_SKEW = 60  # seconds tolerated on the expiry of the ID token
TIMEOUT = 10


class OidcError(Exception):
    """Why a login with the provider failed, said to the user and logged."""


def _http_error(what: str, resp: httpx.Response) -> str:
    """`<what>: HTTP 400 Bad Request (invalid_client: <description>)`, with the OAuth error the provider gives."""
    message = f"{what}: HTTP {resp.status_code} {resp.reason_phrase}".rstrip()
    try:
        body = resp.json()
    except ValueError:
        body = {}
    if isinstance(body, dict) and body.get("error"):
        message += f" ({body['error']}" + (f": {body['error_description']}" if body.get("error_description") else "") + ")"
    if resp.status_code == 401 or (isinstance(body, dict) and body.get("error") == "invalid_client"):
        message += " - check auth.oidc.clientId and the client secret"
    return message


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce() -> tuple[str, str]:
    """(code_verifier, code_challenge) of PKCE with S256."""
    verifier = secrets.token_urlsafe(48)
    return verifier, _b64(hashlib.sha256(verifier.encode()).digest())


# DER prefix of the DigestInfo of each hash (RFC 8017 9.2), by JWS algorithm
RSA_ALGORITHMS = {
    "RS256": ("sha256", bytes.fromhex("3031300d060960864801650304020105000420")),
    "RS384": ("sha384", bytes.fromhex("3041300d060960864801650304020205000430")),
    "RS512": ("sha512", bytes.fromhex("3051300d060960864801650304020305000440")),
}
MIN_RSA_BITS = 2048


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def rsa_verify(n: int, e: int, message: bytes, signature: bytes, alg: str) -> bool:
    """RSASSA-PKCS1-v1_5 (RFC 8017 8.2.2): the whole encoded message is rebuilt and compared, so no lax
    parsing of the padding can be fooled by a forged signature."""
    name, prefix = RSA_ALGORITHMS[alg]
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != k or s >= n:
        return False
    digest_info = prefix + hashlib.new(name, message).digest()
    if k < len(digest_info) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - len(digest_info) - 3) + b"\x00" + digest_info
    return hmac.compare_digest(pow(s, e, n).to_bytes(k, "big"), expected)


def jwt_header(token: str) -> dict:
    try:
        header = json.loads(_unb64(token.split(".")[0]))
    except (IndexError, ValueError, binascii.Error) as exc:
        raise OidcError("the provider sent an ID token that is not a JWT") from exc
    if not isinstance(header, dict):
        raise OidcError("the provider sent an ID token that is not a JWT")
    return header


def jwt_claims(token: str) -> dict:
    """The claims of a JWT, without checking its signature (OidcClient.verify_signature does)."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError, binascii.Error) as exc:
        raise OidcError("the provider sent an ID token that is not a JWT") from exc
    if not isinstance(claims, dict):
        raise OidcError("the provider sent an ID token that is not a JWT")
    return claims


class OidcClient:
    def __init__(self, settings: AuthSettings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self.oidc = settings.oidc
        self.redirect_uri = settings.url.rstrip("/") + "/auth/callback"
        self._transport = transport
        self._metadata: dict | None = None
        self._metadata_at = 0.0
        self._jwks: list[dict] | None = None
        self._jwks_at = 0.0
        if self.oidc.issuer.startswith("http://"):
            log.warning(
                "auth.oidc.issuer %s is plain http: the ID tokens are trusted as the provider sends them, use https "
                "outside a cluster network",
                self.oidc.issuer,
            )

    def _client(self) -> httpx.AsyncClient:
        verify: ssl.SSLContext | bool = True
        if self.oidc.ca_file:
            verify = ssl.create_default_context()
            verify.load_verify_locations(self.oidc.ca_file)
        return httpx.AsyncClient(timeout=TIMEOUT, verify=verify, transport=self._transport)

    def _client_secret(self) -> str:
        if self.oidc.client_secret_file:
            try:
                return Path(self.oidc.client_secret_file).read_text().strip()
            except OSError as exc:
                raise OidcError(f"the client secret is not readable from {self.oidc.client_secret_file}: {exc}") from exc
        return os.environ.get(self.oidc.client_secret_env, "") if self.oidc.client_secret_env else ""

    async def metadata(self) -> dict:
        """The provider metadata (/.well-known/openid-configuration), kept an hour."""
        if self._metadata is not None and time.monotonic() - self._metadata_at < DISCOVERY_TTL:
            return self._metadata
        url = (self.oidc.provider_url or self.oidc.issuer).rstrip("/") + "/.well-known/openid-configuration"
        try:
            async with self._client() as client:
                resp = await client.get(url)
        except httpx.HTTPError as exc:
            raise OidcError(f"cannot reach the provider at {url}: {exc!r}") from exc
        if resp.status_code != 200:
            raise OidcError(_http_error(f"cannot read the provider metadata at {url}", resp))
        try:
            metadata = resp.json()
        except ValueError as exc:
            raise OidcError(f"the provider metadata at {url} is not JSON") from exc
        if metadata.get("issuer", "").rstrip("/") != self.oidc.issuer.rstrip("/"):
            raise OidcError(
                f"the provider says its issuer is {metadata.get('issuer')!r}, not {self.oidc.issuer!r}: "
                "copy it exactly into auth.oidc.issuer"
            )
        if self.oidc.provider_url:  # the browser goes to the issuer, kube-tower to the provider URL
            issuer, internal = self.oidc.issuer.rstrip("/"), self.oidc.provider_url.rstrip("/")
            for key in ("token_endpoint", "userinfo_endpoint", "jwks_uri"):
                if str(metadata.get(key, "")).startswith(issuer):
                    metadata[key] = internal + metadata[key][len(issuer) :]
        self._metadata, self._metadata_at = metadata, time.monotonic()
        return metadata

    async def authorization_url(self, state: str, nonce: str, challenge: str) -> str:
        metadata = await self.metadata()
        query = {
            "response_type": "code",
            "client_id": self.oidc.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(self.oidc.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        return f"{metadata['authorization_endpoint']}?{urlencode(query)}"

    def roles(self, groups: list[str]) -> list[str]:
        """The roles of a user in these groups (adminGroups, readonlyGroups, roleGroups), else defaultRole; empty
        when none (the user is refused)."""
        member = set(groups)
        mapping = {"admin": self.oidc.admin_groups, "readonly": self.oidc.readonly_groups}
        for role, role_groups in self.oidc.role_groups.items():
            mapping[role] = [*mapping.get(role, []), *role_groups]
        roles = [role for role, role_groups in mapping.items() if member & set(role_groups)]
        if not roles and self.oidc.default_role:
            roles = [self.oidc.default_role]
        return roles

    async def user(self, code: str, verifier: str, nonce: str) -> User:
        """The user who logged in: exchanges the code for the tokens, checks the ID token, maps the groups."""
        metadata = await self.metadata()
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri, "code_verifier": verifier}
        try:
            async with self._client() as client:
                resp = await client.post(metadata["token_endpoint"], data=form, auth=(self.oidc.client_id, self._client_secret()))
                if resp.status_code != 200:
                    raise OidcError(_http_error("the provider refused the login code", resp))
                tokens = resp.json()
                id_token = tokens.get("id_token", "")
                claims = jwt_claims(id_token)
                await self.verify_signature(client, id_token, metadata)
                claims = self._check(claims, metadata, nonce)
                if self.oidc.groups_claim not in claims and metadata.get("userinfo_endpoint") and tokens.get("access_token"):
                    info = await client.get(
                        metadata["userinfo_endpoint"], headers={"Authorization": f"Bearer {tokens['access_token']}"}
                    )
                    if info.status_code == 200 and info.json().get("sub") == claims.get("sub"):
                        claims = {**info.json(), **claims}
        except httpx.HTTPError as exc:
            raise OidcError(f"cannot reach the provider: {exc!r}") from exc
        except ValueError as exc:
            raise OidcError("the provider answered something that is not JSON") from exc
        name = str(claims.get(self.oidc.username_claim) or claims.get("email") or claims.get("sub") or "")
        groups = claims.get(self.oidc.groups_claim) or []
        groups = [groups] if isinstance(groups, str) else [str(g) for g in groups]
        roles = self.roles(groups)
        if not roles:
            raise OidcError(
                f"{name} is in none of the groups allowed in kube-tower (auth.oidc.adminGroups, readonlyGroups, roleGroups)"
            )
        log.debug("OIDC user %s, groups %s: roles %s", name, ", ".join(groups) or "none", ", ".join(roles))
        return User(name, tuple(roles), "oidc", self.settings.permissions(roles), self.settings.clusters(roles))

    async def _keys(self, client: httpx.AsyncClient, uri: str, refresh: bool = False) -> list[dict]:
        """The signing keys of the provider (JWKS), kept as long as the metadata; read again when a token
        names a key not known yet (the provider rotated its keys)."""
        if not refresh and self._jwks is not None and time.monotonic() - self._jwks_at < DISCOVERY_TTL:
            return self._jwks
        resp = await client.get(uri)
        if resp.status_code != 200:
            raise OidcError(_http_error(f"cannot read the signing keys of the provider at {uri}", resp))
        keys = resp.json().get("keys")
        if not isinstance(keys, list):
            raise OidcError(f"the signing keys of the provider at {uri} are not a JWKS")
        self._jwks, self._jwks_at = [k for k in keys if isinstance(k, dict)], time.monotonic()
        return self._jwks

    async def verify_signature(self, client: httpx.AsyncClient, token: str, metadata: dict) -> None:
        """Raises OidcError unless the ID token is signed by the provider (see the module docstring)."""
        header = jwt_header(token)
        alg, kid = str(header.get("alg", "")), header.get("kid")
        https = str(metadata.get("token_endpoint", "")).startswith("https://")
        uri = metadata.get("jwks_uri")
        if alg not in RSA_ALGORITHMS or not uri:
            if alg.lower() == "none" or not alg:
                raise OidcError("the ID token is not signed")
            if https:
                return  # authenticated by TLS
            raise OidcError(
                f"the ID token is signed with {alg}"
                + ("" if uri else " and the provider gives no jwks_uri")
                + ": kube-tower checks only RS256, RS384 and RS512 signatures, needed from a token endpoint in plain http"
            )
        parts = token.split(".")
        try:
            if len(parts) != 3:
                raise ValueError
            signature = _unb64(parts[2])
        except (ValueError, binascii.Error) as exc:
            raise OidcError("the provider sent an ID token that is not a JWT") from exc
        message = f"{parts[0]}.{parts[1]}".encode()
        for refresh in (False, True):
            keys = [
                k
                for k in await self._keys(client, uri, refresh)
                if k.get("kty") == "RSA" and k.get("use", "sig") == "sig" and (kid is None or k.get("kid") == kid)
            ]
            if keys or refresh:
                break
        if not keys:
            raise OidcError(f"no signing key {kid!r} among the keys of the provider")
        for key in keys:
            try:
                n, e = int.from_bytes(_unb64(key["n"]), "big"), int.from_bytes(_unb64(key["e"]), "big")
            except (KeyError, TypeError, ValueError, binascii.Error):
                continue
            if n.bit_length() >= MIN_RSA_BITS and rsa_verify(n, e, message, signature, alg):
                return
        raise OidcError("the signature of the ID token is not valid: it was not signed by the provider")

    def _check(self, claims: dict, metadata: dict, nonce: str) -> dict:
        if claims.get("iss", "").rstrip("/") != metadata["issuer"].rstrip("/"):
            raise OidcError(f"the ID token comes from {claims.get('iss')!r}, not from {metadata['issuer']!r}")
        audience = claims.get("aud")
        audiences = [audience] if isinstance(audience, str) else audience or []
        if self.oidc.client_id not in audiences or (len(audiences) > 1 and claims.get("azp") != self.oidc.client_id):
            raise OidcError(f"the ID token is for {audience!r}, not for the client {self.oidc.client_id!r}")
        if claims.get("exp", 0) < time.time() - CLOCK_SKEW:
            raise OidcError("the ID token has expired: check the clock of the provider and of kube-tower")
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OidcError("the ID token is not the answer to this login (nonce): log in again")
        return claims

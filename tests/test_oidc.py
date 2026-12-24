import base64
import hashlib
import json
import logging
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from kube_tower.auth import User
from kube_tower.config import AuthSettings, OidcSettings, RoleSettings, Settings, check_auth, load_settings
from kube_tower.main import create_app
from kube_tower.oidc import RSA_ALGORITHMS, OidcClient, OidcError, jwt_claims, pkce, rsa_verify
from test_web import FakeScanner

ISSUER = "https://idp.example.com/application/o/kube-tower/"
METADATA = {
    "issuer": ISSUER,
    "authorization_endpoint": "https://idp.example.com/authorize/",
    "token_endpoint": "https://idp.example.com/token/",
    "userinfo_endpoint": "https://idp.example.com/userinfo/",
}


def user(name: str, role: str, source: str = "local") -> User:
    """A user with one built-in role and its permissions."""
    return User(name, (role,), source, AuthSettings().permissions([role]))


def _jwt(**claims) -> str:
    def part(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'RS256'})}.{part(claims)}.c2ln"


def _claims(**extra):
    return {"iss": ISSUER, "aud": "kube-tower", "exp": time.time() + 300, "nonce": "n1", "sub": "u1", **extra}


def _settings(**oidc) -> AuthSettings:
    return AuthSettings(
        enabled=True,
        url="https://kt.example.com/tools/",
        oidc=OidcSettings(**({"name": "Authentik", "issuer": ISSUER, "client_id": "kube-tower", "admin_groups": ["ops"]} | oidc)),
    )


@pytest.fixture
def idp(monkeypatch):
    monkeypatch.setenv("KUBE_TOWER_OIDC_CLIENT_SECRET", "cs")
    with respx.mock(assert_all_called=False) as mock:
        mock.get(ISSUER.rstrip("/") + "/.well-known/openid-configuration").respond(json=METADATA)
        yield mock


def test_check_oidc_settings():
    check_auth(_settings())
    with pytest.raises(ValueError, match="clientId is required"):
        check_auth(AuthSettings(oidc=OidcSettings(issuer=ISSUER)))
    with pytest.raises(ValueError, match="auth.url is required"):
        check_auth(AuthSettings(oidc=OidcSettings(issuer=ISSUER, client_id="x")))
    with pytest.raises(ValueError, match="defaultRole 'root'"):
        check_auth(AuthSettings(url="https://x/", oidc=OidcSettings(issuer=ISSUER, client_id="x", default_role="root")))
    # SSO only: no local account needed
    check_auth(AuthSettings(enabled=True, admin=False, url="https://x/", oidc=OidcSettings(issuer=ISSUER, client_id="x")))


def test_helpers():
    verifier, challenge = pkce()
    assert len(verifier) > 43 and "=" not in challenge
    assert jwt_claims(_jwt(sub="a")) == {"sub": "a"}
    for bad in ("nope", "a.!!!.c", "a." + base64.urlsafe_b64encode(b"[1]").decode() + ".c"):
        with pytest.raises(OidcError, match="not a JWT"):
            jwt_claims(bad)


async def test_login(idp):
    oidc = OidcClient(_settings())
    assert oidc.redirect_uri == "https://kt.example.com/tools/auth/callback"
    url = await oidc.authorization_url("st", "n1", "ch")
    split = urlsplit(url)
    query = {k: v[0] for k, v in parse_qs(split.query).items()}
    assert url.startswith("https://idp.example.com/authorize/?")
    assert query == {
        "response_type": "code",
        "client_id": "kube-tower",
        "redirect_uri": "https://kt.example.com/tools/auth/callback",
        "scope": "openid profile email groups",
        "state": "st",
        "nonce": "n1",
        "code_challenge": "ch",
        "code_challenge_method": "S256",
    }

    token = idp.post(METADATA["token_endpoint"]).respond(
        json={"id_token": _jwt(**_claims(preferred_username="alice", groups=["ops", "dev"])), "access_token": "at"}
    )
    assert await oidc.user("code1", "ver1", "n1") == user("alice", "admin", "oidc")
    sent = token.calls.last.request
    assert parse_qs(sent.content.decode()) == {
        "grant_type": ["authorization_code"],
        "code": ["code1"],
        "redirect_uri": ["https://kt.example.com/tools/auth/callback"],
        "code_verifier": ["ver1"],
    }
    assert sent.headers["authorization"] == "Basic " + base64.b64encode(b"kube-tower:cs").decode()
    # The metadata is read once
    assert len(idp.calls) == 2


async def test_roles_and_userinfo(idp, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("cs2\n")
    oidc = OidcClient(_settings(readonly_groups=["dev"], default_role="", client_secret_file=str(secret)))
    assert (oidc.roles(["ops"]), oidc.roles(["dev"]), oidc.roles(["x"])) == (["admin"], ["readonly"], [])
    # No groups in the ID token: read from userinfo, the email names the user without preferred_username
    idp.post(METADATA["token_endpoint"]).respond(json={"id_token": _jwt(**_claims(email="bob@x")), "access_token": "at"})
    info = idp.get(METADATA["userinfo_endpoint"]).respond(json={"sub": "u1", "groups": "dev"})
    assert await oidc.user("c", "v", "n1") == user("bob@x", "readonly", "oidc")
    assert info.calls.last.request.headers["authorization"] == "Bearer at"
    assert idp.calls[1].request.headers["authorization"] == "Basic " + base64.b64encode(b"kube-tower:cs2").decode()
    # In none of the groups: refused
    info.respond(json={"sub": "u1", "groups": ["x"]})
    with pytest.raises(OidcError, match="bob@x is in none of the groups allowed"):
        await oidc.user("c", "v", "n1")


@pytest.mark.parametrize(
    "claims, error",
    [
        (_claims(iss="https://other/"), "comes from 'https://other/'"),
        (_claims(aud="other"), "is for 'other'"),
        (_claims(aud=["kube-tower", "other"]), "is for"),
        (_claims(exp=time.time() - 3600), "has expired"),
        (_claims(nonce="n2"), "not the answer to this login"),
    ],
)
async def test_id_token_checks(idp, claims, error):
    idp.post(METADATA["token_endpoint"]).respond(json={"id_token": _jwt(**claims)})
    with pytest.raises(OidcError, match=error):
        await OidcClient(_settings()).user("c", "v", "n1")


async def test_provider_errors(idp, tmp_path, caplog):
    oidc = OidcClient(_settings())
    idp.post(METADATA["token_endpoint"]).respond(400, json={"error": "invalid_client", "error_description": "bad secret"})
    with pytest.raises(OidcError, match=r"refused the login code: HTTP 400 Bad Request \(invalid_client: bad secret\) - check"):
        await oidc.user("c", "v", "n1")
    idp.post(METADATA["token_endpoint"]).respond(500, text="oops")
    with pytest.raises(OidcError, match="HTTP 500 Internal Server Error$"):
        await oidc.user("c", "v", "n1")
    idp.post(METADATA["token_endpoint"]).respond(200, text="not json")
    with pytest.raises(OidcError, match="not JSON"):
        await oidc.user("c", "v", "n1")
    idp.post(METADATA["token_endpoint"]).mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(OidcError, match="cannot reach the provider"):
        await oidc.user("c", "v", "n1")

    discovery = ISSUER.rstrip("/") + "/.well-known/openid-configuration"
    for response, error in (
        (httpx.Response(404), "cannot read the provider metadata at .*HTTP 404"),
        (httpx.Response(200, text="<html>"), "is not JSON"),
        (httpx.Response(200, json=METADATA | {"issuer": "https://idp.example.com/"}), "says its issuer is"),
    ):
        idp.get(discovery).mock(return_value=response)
        with pytest.raises(OidcError, match=error):
            await OidcClient(_settings()).metadata()
    idp.get(discovery).mock(side_effect=httpx.ConnectTimeout("slow"))
    with pytest.raises(OidcError, match="cannot reach the provider at"):
        await OidcClient(_settings()).metadata()

    with pytest.raises(OidcError, match="client secret is not readable"):
        OidcClient(_settings(client_secret_file=str(tmp_path / "missing")))._client_secret()
    OidcClient(_settings(issuer="http://dex:5556/dex"))
    assert "is plain http" in caplog.text
    ca = tmp_path / "ca.pem"
    ca.write_text("garbage")
    with pytest.raises(Exception):  # noqa: B017 - the CA file is loaded
        OidcClient(_settings(ca_file=str(ca)))._client()


def _app(tmp_path, **auth):
    (tmp_path / "session.key").write_text("k" * 40)
    (tmp_path / "admin.password").write_text("pw")
    settings = Settings()
    settings.auth = _settings(**auth.pop("oidc", {}))
    settings.auth.secret_dir = str(tmp_path)
    for key, value in auth.items():
        setattr(settings.auth, key, value)
    return TestClient(create_app(settings, FakeScanner(), background=False), base_url="https://kt.example.com")


def test_sso_flow(idp, tmp_path, caplog):
    c = _app(tmp_path)
    page = c.get("/login?next=images").text
    assert 'href="auth/login?next=images"' in page and "Log in with Authentik" in page and 'action="login"' in page

    r = c.get("/auth/login?next=images", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://idp.example.com/authorize/?")
    query = parse_qs(urlsplit(r.headers["location"]).query)
    state, nonce = query["state"][0], query["nonce"][0]
    assert "kube_tower_oidc" in r.cookies

    idp.post(METADATA["token_endpoint"]).respond(
        json={"id_token": _jwt(**_claims(nonce=nonce, preferred_username="alice", groups=["ops"]))}
    )
    with caplog.at_level(logging.INFO):
        r = c.get(f"/auth/callback?code=c1&state={state}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "../images"
    assert "alice (admin) logged in with Authentik" in caplog.text
    page = c.get("/").text
    assert "alice <small>admin</small>" in page and "Scan now" in page
    assert c.post("/api/refresh").status_code == 202

    # The same state cannot be used twice: its cookie is gone
    r = c.get(f"/auth/callback?code=c1&state={state}")
    assert r.status_code == 401 and "was not started here" in r.text
    assert 'href="../static/kube-tower.css' in r.text and 'href="../auth/login"' in r.text


def test_sso_errors(idp, tmp_path):
    c = _app(tmp_path, admin=False)
    page = c.get("/login").text
    assert "Log in with Authentik" in page and 'action="login"' not in page
    r = c.get("/auth/callback?error=access_denied&error_description=no+way")
    assert r.status_code == 401 and "the provider refused the login: access_denied no way" in r.text
    c.get("/auth/login", follow_redirects=False)
    assert "was not started here" in c.get("/auth/callback?code=x&state=forged").text

    idp.get(ISSUER.rstrip("/") + "/.well-known/openid-configuration").respond(503)
    c = _app(tmp_path, admin=False)  # the metadata read above is kept an hour
    r = c.get("/auth/login")
    assert r.status_code == 502 and "Single sign-on unavailable" in r.text

    # Without the session key
    (tmp_path / "session.key").unlink()
    assert c.get("/auth/login").status_code == 503


async def test_role_groups(idp):
    settings = _settings(role_groups={"team": ["dev", "qa"], "readonly": ["guests"]}, default_role="")
    settings.roles = {"team": RoleSettings(["rescan"])}
    check_auth(settings)
    oidc = OidcClient(settings)
    assert oidc.roles(["dev", "guests"]) == ["readonly", "team"] and oidc.roles(["ops", "qa"]) == ["admin", "team"]
    assert oidc.roles(["x"]) == []
    idp.post(METADATA["token_endpoint"]).respond(json={"id_token": _jwt(**_claims(groups=["qa", "guests"]))})
    alice = await oidc.user("c", "v", "n1")
    assert alice.roles == ("readonly", "team") and alice.permissions == {"logs", "settings", "rescan"}
    with pytest.raises(ValueError, match="roleGroups 'ops': expected one of readonly, admin$"):
        check_auth(_settings(role_groups={"ops": ["x"]}))
    with pytest.raises(ValueError, match="defaultRole 'ops': expected empty or one of readonly, admin"):
        check_auth(_settings(default_role="ops"))


def test_sso_session_roles(idp):
    from kube_tower.auth import Authenticator

    settings = _settings()
    settings.roles = {"team": RoleSettings(["rescan"])}
    auth = Authenticator(settings)
    auth.fallback = {"session.key": "k"}
    cookie = auth.session(auth.user("alice", ["team", "readonly"], "oidc"))
    assert auth.from_session(cookie).permissions == {"logs", "settings", "rescan"}
    old = auth.sign({"u": "bob", "e": time.time() + 60, "s": "oidc", "r": "admin"})  # session of kube-tower 1.1
    assert auth.from_session(old) == user("bob", "admin", "oidc")
    del settings.roles["team"]  # a role removed from the settings is dropped from the open sessions
    assert auth.from_session(cookie) == user("alice", "readonly", "oidc")
    assert auth.from_session(auth.session(auth.user("carol", ["team"], "oidc"))) is None


def test_sso_session_needs_sso(tmp_path, idp):
    from kube_tower.auth import Authenticator

    auth = Authenticator(_settings())
    auth.fallback = {"session.key": "k"}
    cookie = auth.session(user("alice", "readonly", "oidc"))
    assert auth.from_session(cookie) == user("alice", "readonly", "oidc")
    auth.settings.oidc.issuer = ""
    assert auth.from_session(cookie) is None


def test_no_sso_routes_without_issuer(tmp_path):
    (tmp_path / "session.key").write_text("k")
    settings = Settings()
    settings.auth = AuthSettings(enabled=True, secret_dir=str(tmp_path))
    c = TestClient(create_app(settings, FakeScanner(), background=False))
    assert c.get("/auth/login").status_code == 404 and c.get("/auth/callback").status_code == 404
    assert "Log in with" not in c.get("/login").text


def test_client_id_from_the_environment(tmp_path, monkeypatch):
    """The chart gives the client id of its Secret in $KUBE_TOWER_OIDC_CLIENT_ID: used when clientId is empty."""
    config = tmp_path / "config.yaml"
    config.write_text(f"auth:\n  enabled: true\n  url: https://x/\n  oidc:\n    issuer: {ISSUER}\n    clientId: ''\n")
    monkeypatch.setenv("KUBE_TOWER_OIDC_CLIENT_ID", " kube-tower\n")
    assert load_settings(str(config)).auth.oidc.client_id == "kube-tower"
    # A client id in the configuration wins
    config.write_text(f"auth:\n  enabled: true\n  url: https://x/\n  oidc:\n    issuer: {ISSUER}\n    clientId: mine\n")
    assert load_settings(str(config)).auth.oidc.client_id == "mine"
    monkeypatch.delenv("KUBE_TOWER_OIDC_CLIENT_ID")
    config.write_text(f"auth:\n  enabled: true\n  url: https://x/\n  oidc:\n    issuer: {ISSUER}\n")
    with pytest.raises(ValueError, match="KUBE_TOWER_OIDC_CLIENT_ID"):
        load_settings(str(config))


# A 2048-bit RSA key for the tests only (generated once, never used elsewhere)
TEST_N = int(
    "bd20a221d4e2362208242a7333dcfd083cbdf757af43b53d71041e8a6ccef18323b129799433a009ffcf969553529a1c6611"
    "e281cd5dd65e03a203b384ada84fc094149b55c5972d9f174417ced557ada1b74a4bd0a6f69a9a2d61f837d69bfa8855e618"
    "a652692086a05b10e672a3054d2c7bc3ebe932e0d7ffdfda5b40630c11615f9f8444ff257433820e869a4a41c6c21f59ebf6"
    "881bfadbeadb66be182ecfa5d89d8fd1b92ec3477d466625c2699e4821ef8f7e486de69aa39c5045c6ed87ce5288f300bd15"
    "1a0623121b3d7d64cfc7c734b1414306db7739235b5e038819753bb237fb87dd5976c97c174b61f2fbba98acfb0666afa371"
    "758a3d8a7733",
    16,
)
TEST_D = int(
    "28110dc8150d8762564f331f0cd1b8595264fc4d7b37e0e18f5bcc0c8f589819ac2a101b4da652354c18725258409b9d8092"
    "31664657a6de6bee9ad2213d98f6ac59b2b3e5cbe2672bd905f7f53d8541a78ce9147eb3a072c84eecfe64f5f63d713ca16e"
    "7f6dde0fa1f5bed529bd07844c012c872927523c08069129f54302b86216a0acac85f047851f47d795fcceac54b62678109e"
    "1249c68b788e9c43e7593d750938971036784a486022ac56528b5483548d76a3f2809e589da10851a210a96532eaa5e3ea39"
    "91ba5433abb06ca4562847e8857c8e0e454c83a34168d381864858705cd9c36900097c8792c4e4d7928bf72199f5b528f300"
    "2d9ff8a47761",
    16,
)
TEST_E = 65537
JWKS_URI = "https://idp.example.com/jwks/"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _signed(claims: dict, kid: str = "k1", alg: str = "RS256", n: int = TEST_N, d: int = TEST_D) -> str:
    """A JWT signed with RSASSA-PKCS1-v1_5 (computed here, without a crypto library)."""
    head = _b64url(json.dumps({"alg": alg, "kid": kid}).encode()) + "." + _b64url(json.dumps(claims).encode())
    name, prefix = RSA_ALGORITHMS[alg]
    k = (n.bit_length() + 7) // 8
    t = prefix + hashlib.new(name, head.encode()).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return head + "." + _b64url(pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big"))


def _jwk(kid: str = "k1", n: int = TEST_N) -> dict:
    return {"kty": "RSA", "kid": kid, "use": "sig", "n": _b64url(n.to_bytes(256, "big")), "e": _b64url(b"\x01\x00\x01")}


@pytest.fixture
def signing_idp(monkeypatch):
    monkeypatch.setenv("KUBE_TOWER_OIDC_CLIENT_SECRET", "cs")
    with respx.mock(assert_all_called=False) as mock:
        mock.get(ISSUER.rstrip("/") + "/.well-known/openid-configuration").respond(json=METADATA | {"jwks_uri": JWKS_URI})
        yield mock


def test_rsa_verify():
    message = b"header.payload"
    token = _signed({"sub": "a"}, alg="RS384")
    head, payload, sig = token.split(".")
    signature = base64.urlsafe_b64decode(sig + "==")
    assert rsa_verify(TEST_N, TEST_E, f"{head}.{payload}".encode(), signature, "RS384")
    assert not rsa_verify(TEST_N, TEST_E, message, signature, "RS384")
    assert not rsa_verify(TEST_N, TEST_E, f"{head}.{payload}".encode(), signature, "RS256")
    assert not rsa_verify(TEST_N, TEST_E, message, signature[1:], "RS384")  # wrong length
    assert not rsa_verify(TEST_N, TEST_E, message, (TEST_N + 1).to_bytes(257, "big")[1:], "RS384")  # s >= n
    assert not rsa_verify(TEST_N, 3, message, b"\x00" * 255 + b"\x01", "RS256")  # e=3 forgery attempt


async def test_signed_id_token(signing_idp):
    signing_idp.get(JWKS_URI).respond(json={"keys": [_jwk("old", n=TEST_N + 2), _jwk("k1")]})
    signing_idp.post(METADATA["token_endpoint"]).respond(json={"id_token": _signed(_claims(groups=["ops"]))})
    oidc = OidcClient(_settings())
    assert (await oidc.user("c", "v", "n1")).roles == ("admin",)
    # Same claims, signed by another key: refused
    other = _signed(_claims(groups=["ops"]), kid="k1", n=TEST_N, d=TEST_D + 2)
    signing_idp.post(METADATA["token_endpoint"]).respond(json={"id_token": other})
    with pytest.raises(OidcError, match="signature of the ID token is not valid"):
        await oidc.user("c", "v", "n1")
    # Claims changed after the signature (groups added): refused
    head, _, sig = _signed(_claims(groups=["dev"])).split(".")
    forged = f"{head}.{_b64url(json.dumps(_claims(groups=['ops'])).encode())}.{sig}"
    signing_idp.post(METADATA["token_endpoint"]).respond(json={"id_token": forged})
    with pytest.raises(OidcError, match="not valid"):
        await oidc.user("c", "v", "n1")
    unsigned = _b64url(b'{"alg": "none"}') + "." + _b64url(json.dumps(_claims(groups=["ops"])).encode()) + "."
    for token, error in (("a.b", "not a JWT"), (unsigned, "not signed"), ("x.y.z.w", "not a JWT")):
        signing_idp.post(METADATA["token_endpoint"]).respond(json={"id_token": token})
        with pytest.raises(OidcError, match=error):
            await oidc.user("c", "v", "n1")


async def test_signing_keys_rotated(signing_idp):
    keys = signing_idp.get(JWKS_URI)
    keys.side_effect = [
        httpx.Response(200, json={"keys": [_jwk("k0", n=TEST_N + 2)]}),
        httpx.Response(200, json={"keys": [_jwk("k1")]}),
        httpx.Response(200, json={"keys": [_jwk("k1")]}),
    ]
    signing_idp.post(METADATA["token_endpoint"]).respond(json={"id_token": _signed(_claims(groups=["ops"]))})
    oidc = OidcClient(_settings())
    assert (await oidc.user("c", "v", "n1")).name == "u1"  # k1 unknown: the keys are read again
    assert keys.call_count == 2
    await oidc.user("c", "v", "n1")
    assert keys.call_count == 2  # kept meanwhile
    signing_idp.post(METADATA["token_endpoint"]).respond(json={"id_token": _signed(_claims(), kid="k9")})
    with pytest.raises(OidcError, match="no signing key 'k9'"):
        await oidc.user("c", "v", "n1")


async def test_signing_keys_errors(signing_idp):
    signing_idp.post(METADATA["token_endpoint"]).respond(json={"id_token": _signed(_claims(groups=["ops"]))})
    signing_idp.get(JWKS_URI).respond(500)
    with pytest.raises(OidcError, match="cannot read the signing keys"):
        await OidcClient(_settings()).user("c", "v", "n1")
    signing_idp.get(JWKS_URI).respond(json={"keys": "x"})
    with pytest.raises(OidcError, match="not a JWKS"):
        await OidcClient(_settings()).user("c", "v", "n1")
    signing_idp.get(JWKS_URI).respond(json={"keys": [{"kty": "RSA", "kid": "k1", "n": "!!"}, _jwk("k1", n=3)]})
    with pytest.raises(OidcError, match="not valid"):  # unreadable key, key too small
        await OidcClient(_settings()).user("c", "v", "n1")


async def test_unchecked_algorithm_needs_https(monkeypatch):
    """ES256 (not checked here) is accepted from an https token endpoint only."""
    monkeypatch.setenv("KUBE_TOWER_OIDC_CLIENT_SECRET", "cs")
    token = _jwt(**_claims(groups=["ops"])).replace(_b64url(b'{"alg": "RS256"}'), _b64url(b'{"alg": "ES256"}'))
    for endpoint, ok in (("https://idp.example.com/token/", True), ("http://dex:5556/token", False)):
        with respx.mock(assert_all_called=False) as mock:
            metadata = METADATA | {"token_endpoint": endpoint, "jwks_uri": JWKS_URI}
            mock.get(ISSUER.rstrip("/") + "/.well-known/openid-configuration").respond(json=metadata)
            mock.post(endpoint).respond(json={"id_token": token})
            if ok:
                assert (await OidcClient(_settings()).user("c", "v", "n1")).name == "u1"
            else:
                with pytest.raises(OidcError, match="signed with ES256: kube-tower checks only RS256"):
                    await OidcClient(_settings()).user("c", "v", "n1")

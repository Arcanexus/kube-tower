import asyncio
import base64
import datetime
import logging
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from kubernetes import client

from kube_tower import main as main_module
from kube_tower.auth import COOKIE, Authenticator, LoginThrottle, User, ensure_secret
from kube_tower.config import PERMISSIONS, ApiKey, AuthSettings, LocalUser, RoleSettings, Settings, check_auth, load_settings
from kube_tower.main import create_app, keep_auth_secret
from kube_tower.web import login as login_module
from kube_tower.web.login import safe_next
from test_web import FakeScanner


def user(name: str, role: str, source: str = "local") -> User:
    """A user with one built-in role and its permissions."""
    return User(name, (role,), source, AuthSettings().permissions([role]))


@pytest.fixture
def secret_dir(tmp_path):
    (tmp_path / "admin.password").write_text("s3cret\n")
    (tmp_path / "session.key").write_text("k" * 40)
    return tmp_path


def _settings(secret_dir, **auth) -> Settings:
    settings = Settings()
    settings.auth = AuthSettings(enabled=True, secret_dir=str(secret_dir), **auth)
    return settings


def _client(settings: Settings):
    scanner = FakeScanner()
    return TestClient(create_app(settings, scanner, background=False)), scanner


def _login(c: TestClient, name: str, password: str, next: str = ""):
    return c.post("/login", data={"username": name, "password": password, "next": next}, follow_redirects=False)


def test_check_auth(tmp_path):
    check_auth(AuthSettings())
    with pytest.raises(ValueError, match="role must be one of readonly, admin"):
        check_auth(AuthSettings(users=[LocalUser("bob", "root")]))
    with pytest.raises(ValueError, match="anonymousRole 'admin'"):
        check_auth(AuthSettings(anonymous_role="admin"))
    with pytest.raises(ValueError, match="each name once"):
        check_auth(AuthSettings(users=[LocalUser("admin")]))
    with pytest.raises(ValueError, match="no account to log in with"):
        check_auth(AuthSettings(enabled=True, admin=False))
    config = tmp_path / "config.yaml"
    config.write_text("auth:\n  enabled: true\n  sessionDuration: 8h\n  users:\n    - name: alice\n      passwordEnv: ALICE\n")
    settings = load_settings(str(config))
    assert settings.auth.session_duration == 8 * 3600 and settings.auth.users == [LocalUser("alice", password_env="ALICE")]


def test_authenticator(secret_dir, monkeypatch):
    (secret_dir / "bob").write_text("bobpw")
    monkeypatch.setenv("CAROL_PASSWORD", "carolpw")
    auth = Authenticator(
        AuthSettings(
            enabled=True,
            secret_dir=str(secret_dir),
            users=[
                LocalUser("bob", password_file=str(secret_dir / "bob")),
                LocalUser("carol", "admin", password_env="CAROL_PASSWORD"),
                LocalUser("dave", password_file=str(secret_dir / "missing")),
                LocalUser("erin"),
            ],
        )
    )
    assert auth.ready()
    assert auth.check_password("admin", "s3cret") == user("admin", "admin")
    assert auth.check_password("admin", "wrong") is None
    assert auth.check_password("bob", "bobpw") == user("bob", "readonly")
    assert auth.check_password("carol", "carolpw") == user("carol", "admin")
    assert auth.check_password("dave", "") is None and auth.check_password("erin", "") is None
    assert auth.check_password("nobody", "s3cret") is None

    cookie = auth.session(user("bob", "readonly"), now=1000)
    assert auth.from_session(cookie, now=1000) == user("bob", "readonly")
    assert auth.from_session(cookie, now=1000 + 24 * 3600 + 1) is None  # expired
    body, _, signature = cookie.partition(".")
    assert auth.from_session(f"{body}x.{signature}", now=1000) is None  # tampered
    assert auth.from_session("garbage", now=1000) is None
    assert auth.from_session(body + ".", now=1000) is None
    # The role of now applies to the open sessions
    auth.settings.users[0].role = "admin"
    assert auth.from_session(cookie, now=1000) == user("bob", "admin")
    # A new password closes the sessions opened with the old one
    (secret_dir / "bob").write_text("newpw")
    assert auth.from_session(cookie, now=1000) is None
    # A session of a removed user is refused
    gone = auth.session(user("carol", "admin"), now=1000)
    auth.settings.users = auth.settings.users[:1]
    assert auth.from_session(gone, now=1000) is None

    basic = "Basic " + base64.b64encode(b"admin:s3cret").decode()
    assert auth.from_basic(basic) == user("admin", "admin")
    assert auth.from_basic("Bearer x") is None and auth.from_basic("Basic !!!") is None
    assert auth.anonymous is None
    auth.settings.anonymous_role = "readonly"
    assert auth.anonymous == user("anonymous", "readonly", "anonymous")


def test_authenticator_without_secret(tmp_path):
    auth = Authenticator(AuthSettings(enabled=True, secret_dir=str(tmp_path)))
    assert not auth.ready() and auth.check_password("admin", "") is None
    # The values read by the controller of the process, until the kubelet mounts the Secret
    auth.fallback = {"admin.password": "pw", "session.key": "key"}
    assert auth.ready() and auth.check_password("admin", "pw") == user("admin", "admin")
    auth.settings.admin = False
    assert auth.check_password("admin", "pw") is None


def _secret(**data):
    return client.V1Secret(data={k: base64.b64encode(v.encode()).decode() for k, v in data.items()})


def test_ensure_secret(caplog):
    core = MagicMock()
    core.read_namespaced_secret.return_value = _secret(**{"admin.password": "a", "session.key": "k"})
    assert ensure_secret(core, "ns", "kt-auth") == {"admin.password": "a", "session.key": "k"}
    assert not core.create_namespaced_secret.called

    # Missing: created with random values
    core = MagicMock()
    core.read_namespaced_secret.side_effect = client.ApiException(status=404)

    def create(namespace, body):
        assert namespace == "ns" and body.metadata.name == "kt-auth"
        assert len(body.string_data["admin.password"]) >= 20 and len(body.string_data["session.key"]) >= 60
        return _secret(**body.string_data)

    core.create_namespaced_secret.side_effect = create
    with caplog.at_level(logging.INFO):
        data = ensure_secret(core, "ns", "kt-auth")
    assert set(data) == {"admin.password", "session.key", "dex.clientSecret"} and "auth Secret ns/kt-auth created" in caplog.text

    # Created meanwhile by another controller
    core = MagicMock()
    core.read_namespaced_secret.side_effect = [client.ApiException(status=404), _secret(**{"admin.password": "b"})]
    core.create_namespaced_secret.side_effect = client.ApiException(status=409)
    assert ensure_secret(core, "ns", "kt-auth") == {"admin.password": "b"}
    assert "has no session.key key" in caplog.text

    core.read_namespaced_secret.side_effect = client.ApiException(status=403)
    with pytest.raises(client.ApiException):
        ensure_secret(core, "ns", "kt-auth")
    core.read_namespaced_secret.side_effect = client.ApiException(status=404)
    core.create_namespaced_secret.side_effect = client.ApiException(status=403)
    with pytest.raises(client.ApiException):
        ensure_secret(core, "ns", "kt-auth")


async def test_keep_auth_secret(monkeypatch, caplog, tmp_path):
    settings = _settings(tmp_path)
    scanner = MagicMock()
    scanner.registry.local_client.return_value = None
    await keep_auth_secret(settings, scanner, None)
    assert "the auth Secret is not created" in caplog.text

    scanner.registry.local_client.return_value = object()
    monkeypatch.setattr(main_module.client, "CoreV1Api", lambda _: "core")
    monkeypatch.setattr(main_module, "current_namespace", lambda: "ns")
    monkeypatch.setattr(main_module, "AUTH_SECRET_RETRY", 0)
    calls = []

    def ensure(core, namespace, name):
        calls.append((core, namespace, name))
        if len(calls) == 1:
            raise client.ApiException(status=403, reason="Forbidden")
        return {"session.key": "k"}

    monkeypatch.setattr(main_module, "ensure_secret", ensure)
    auth = Authenticator(settings.auth)
    await asyncio.wait_for(keep_auth_secret(settings, scanner, auth), 5)
    assert calls == [("core", "ns", "kube-tower-auth")] * 2 and auth.fallback == {"session.key": "k"}
    assert "cannot read or create the auth Secret ns/kube-tower-auth: 403 Forbidden" in caplog.text


def test_safe_next():
    assert safe_next("images?q=nginx&running=0") == "images?q=nginx&running=0"
    assert safe_next("images/detail?ref=docker.io%2Fnginx") == "images/detail?ref=docker.io%2Fnginx"
    for bad in ("/images", "//evil.example", "https://evil.example", "images/../../x", "a b", "images?x=<b>"):
        assert safe_next(bad) == "", bad


def test_login_flow(secret_dir, monkeypatch, caplog):
    monkeypatch.setattr(login_module, "FAILED_LOGIN_DELAY", 0)
    c, scanner = _client(_settings(secret_dir))
    # Without a session: pages lead to the login page (relative, whatever the sub-path), the API answers 401
    r = c.get("/images?q=nginx", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "login?next=images%3Fq%3Dnginx"
    r = c.get("/images/detail?ref=x", follow_redirects=False)
    assert r.headers["location"] == "../login?next=images/detail%3Fref%3Dx"
    assert c.get("/", follow_redirects=False).headers["location"] == "login"
    r = c.get("/status", headers={"HX-Request": "true"})
    assert r.status_code == 401 and r.headers["HX-Redirect"] == "login"
    r = c.get("/api/snapshot")
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == 'Basic realm="kube-tower"'
    assert "WWW-Authenticate" not in c.post("/api/refresh", headers={"HX-Request": "true"}).headers
    assert c.get("/healthz").status_code == 200 and c.get("/metrics").status_code == 200
    assert c.get("/static/kube-tower.css").status_code == 200
    page = c.get("/login?next=charts").text
    assert 'name="next" value="charts"' in page and 'action="login"' in page

    # Wrong password
    with caplog.at_level(logging.INFO):
        r = _login(c, "admin", "nope")
    assert r.status_code == 401 and "Wrong username or password" in r.text and 'value="admin"' in r.text
    assert "failed login for 'admin'" in caplog.text and COOKIE not in r.cookies

    # Admin: back to the page asked for, every action allowed and logged with the name
    r = _login(c, "admin", "s3cret", "charts?cluster=c1")
    assert r.status_code == 303 and r.headers["location"] == "./charts?cluster=c1"
    assert "HttpOnly" in r.headers["set-cookie"] and "SameSite=lax" in r.headers["set-cookie"]
    page = c.get("/").text
    assert "Scan now" in page and "admin <small>admin</small>" in page and 'action="logout"' in page
    with caplog.at_level(logging.INFO):
        assert c.post("/api/refresh").status_code == 202
    assert scanner.triggered == 1 and "admin (admin): POST /api/refresh" in caplog.text
    assert "Your role does not allow rescans" not in c.get("/images/detail?ref=docker.io/library/nginx:1.25").text

    # Log out
    r = c.post("/logout", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "login"
    c.cookies.clear()
    assert c.get("/", follow_redirects=False).status_code == 303


def test_readonly_user(secret_dir, monkeypatch):
    monkeypatch.setenv("BOB_PASSWORD", "bobpw")
    c, scanner = _client(_settings(secret_dir, users=[LocalUser("bob", password_env="BOB_PASSWORD")]))
    assert _login(c, "bob", "bobpw").status_code == 303
    page = c.get("/").text
    assert "bob <small>readonly</small>" in page and "Scan now" not in page
    assert "Your role does not allow rescans" in c.get("/images/detail?ref=docker.io/library/nginx:1.25").text
    page = c.get("/administration").text
    assert 'disabled title="Your role does not allow it (permission scan)"' in page
    assert "Read-only: your role does not allow the actions of this page" in page
    assert "tab=logs" in page and "tab=settings" in page  # readonly sees the logs and the settings
    assert c.get("/administration?tab=logs").status_code == 200
    r = c.post("/api/refresh")
    assert r.status_code == 403 and r.json() == {"detail": "permission scan needed"}
    assert c.post("/administration/scan").status_code == 403 and scanner.triggered == 0
    assert c.get("/api/snapshot").status_code == 200  # reading is allowed


def test_basic_auth_anonymous_and_metrics(secret_dir):
    c, scanner = _client(_settings(secret_dir, anonymous_role="readonly", metrics_public=False))
    # Anonymous visitors read, and are invited to log in to act
    page = c.get("/").text
    assert 'href="login"' in page and "Scan now" not in page
    assert c.post("/api/refresh").status_code == 403
    assert c.get("/metrics").status_code == 200  # anonymous readonly is a user
    # Scripts: Basic auth of a local user
    assert c.post("/api/refresh", auth=("admin", "s3cret")).status_code == 202 and scanner.triggered == 1

    c, _ = _client(_settings(secret_dir, metrics_public=False))
    assert c.get("/metrics").status_code == 401
    assert c.get("/metrics", auth=("admin", "s3cret")).status_code == 200


def test_login_without_secret(tmp_path):
    c, _ = _client(_settings(tmp_path))
    r = _login(c, "admin", "x")
    assert r.status_code == 503 and "creating its auth Secret" in r.text


def test_auth_off_by_default():
    c, scanner = _client(Settings())
    assert c.get("/").status_code == 200 and 'action="logout"' not in c.get("/").text
    assert c.post("/api/refresh").status_code == 202
    assert c.get("/login").status_code == 404


def test_custom_roles(secret_dir, monkeypatch, caplog):
    monkeypatch.setenv("BOB_PASSWORD", "bobpw")
    roles = {"team": RoleSettings(["rescan", "connectivity"]), "ops": RoleSettings(["*"])}
    c, scanner = _client(_settings(secret_dir, roles=roles, users=[LocalUser("bob", "team", password_env="BOB_PASSWORD")]))
    assert _login(c, "bob", "bobpw").status_code == 303
    page = c.get("/").text
    assert "bob <small>team</small>" in page and "Scan now" not in page
    # Rescans and connectivity tests allowed, the rest refused and logged with the permission missing
    assert "Your role does not allow rescans" not in c.get("/images/detail?ref=docker.io/library/nginx:1.25").text
    assert c.post("/api/rescan/image", params={"ref": "docker.io/library/nginx:1.25"}).status_code != 403
    assert c.post("/administration/connectivity").status_code == 200
    with caplog.at_level(logging.INFO):
        assert c.post("/api/refresh").status_code == 403
        assert c.post("/administration/trivy-cache-scan").status_code == 403
        assert c.post("/administration/unknown").status_code == 403  # an action not listed needs every permission
    assert "bob (team) not allowed to POST /api/refresh: permission scan needed" in caplog.text
    assert "permission trivy, scan needed" in caplog.text and scanner.triggered == 0
    # The Logs and Settings tabs are hidden and refused without their permission
    page = c.get("/administration").text
    assert "tab=logs" not in page and "tab=settings" not in page
    assert "Your role allows only some of the actions of this page" in page
    assert 'disabled title="Your role does not allow it (permission scan)"' in page
    assert c.get("/administration?tab=logs").status_code == 403 and c.get("/logs/tail").status_code == 403
    assert c.get("/administration?tab=settings").status_code == 403
    assert c.get("/administration?tab=clusters").status_code == 200


def test_role_permissions():
    auth = AuthSettings(roles={"team": RoleSettings(["rescan"]), "all": RoleSettings(["*", "rescan"])})
    assert auth.role_names == ["readonly", "admin", "team", "all"]
    assert auth.permissions(["readonly"]) == {"logs", "settings"}
    assert auth.permissions(["admin"]) == set(PERMISSIONS) == auth.permissions(["all"])
    assert auth.permissions(["readonly", "team"]) == {"logs", "settings", "rescan"}  # the union of the roles
    assert auth.permissions(["gone"]) == set()
    u = Authenticator(auth).user("x", ["all"])
    assert u.admin and u.role == "all" and u.can("trivy")
    assert not Authenticator(auth).user("y", ["team", "readonly"]).admin


def test_check_custom_roles(tmp_path):
    with pytest.raises(ValueError, match="readonly and admin are built-in roles"):
        check_auth(AuthSettings(roles={"admin": RoleSettings(["*"])}))
    with pytest.raises(ValueError, match="auth.roles.team.permissions 'delete': expected"):
        check_auth(AuthSettings(roles={"team": RoleSettings(["scan", "delete"])}))
    with pytest.raises(ValueError, match="role must be one of readonly, admin, team"):
        check_auth(AuthSettings(roles={"team": RoleSettings()}, users=[LocalUser("bob", "ops")]))
    check_auth(AuthSettings(roles={"team": RoleSettings()}, users=[LocalUser("bob", "team")], anonymous_role="team"))
    config = tmp_path / "config.yaml"
    config.write_text(
        "auth:\n  roles:\n    team_a:\n      permissions: [rescan]\n  users:\n    - name: bob\n      role: team_a\n"
    )
    settings = load_settings(str(config))
    assert settings.auth.roles == {"team_a": RoleSettings(["rescan"])} and settings.auth.users[0].role == "team_a"


def test_role_limited_to_clusters(secret_dir, monkeypatch):
    monkeypatch.setenv("BOB_PASSWORD", "bobpw")
    roles = {"edge": RoleSettings(["rescan", "connectivity"], ["c2*"])}
    c, scanner = _client(_settings(secret_dir, roles=roles, users=[LocalUser("bob", "edge", password_env="BOB_PASSWORD")]))
    assert _login(c, "bob", "bobpw").status_code == 303
    # Only the images, charts and clusters of c2, in the pages and the API
    snapshot = c.get("/api/snapshot").json()
    assert [i["image"]["repository"] for i in snapshot["images"]] == ["org/app"] and snapshot["charts"] == []
    assert [x["name"] for x in snapshot["clusters"]] == ["c2"]
    page = c.get("/images?running=0").text
    assert "org/app" in page and "library/nginx" not in page and "library/redis" not in page
    assert "redis" not in c.get("/charts").text.split("<main")[1]
    assert c.get("/images/detail", params={"ref": "docker.io/library/nginx:1.25"}).status_code == 404
    assert c.get("/images/detail", params={"ref": "ghcr.io/org/app:2.0"}).status_code == 200
    # No rescan of what the role does not see
    r = c.post("/api/rescan/image", params={"ref": "docker.io/library/nginx:1.25"})
    assert r.status_code == 404 and scanner.rescans == []
    r = c.post("/api/rescan/chart", params={"cluster": "c1", "namespace": "argocd", "app": "redis", "chart": "redis"})
    assert r.status_code == 404
    assert c.post("/api/rescan/image", params={"ref": "ghcr.io/org/app:2.0"}).status_code == 202
    clusters = c.get("/administration?tab=clusters").text
    assert "https://c2" in clusters and "https://c1" not in clusters
    unused = c.get("/api/administration/unused-images").json()
    assert {u["cluster"] for u in unused} == {"c2"}  # not the redis cached on a node of c1
    # The admin still sees everything
    c.cookies.clear()
    assert len(c.get("/api/snapshot", auth=("admin", "s3cret")).json()["images"]) == 3


def test_summary_needs_a_login_unless_public(secret_dir):
    c, _ = _client(_settings(secret_dir))
    assert c.get("/api/summary").status_code == 401
    assert c.get("/api/summary", auth=("admin", "s3cret")).status_code == 200

    c, _ = _client(_settings(secret_dir, summary_public=True))
    assert c.get("/api/snapshot").status_code == 401
    r = c.get("/api/summary")
    assert r.status_code == 200 and "imagesOutdated" in r.json()


def test_api_keys(secret_dir, monkeypatch, caplog):
    (secret_dir / "homepage.key").write_text("kt_hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh\n")
    monkeypatch.setenv("CI_KEY", "kt_cccccccccccccccccccccccccccccccccccccccc")
    keys = [
        ApiKey("homepage", key_file=str(secret_dir / "homepage.key")),
        ApiKey("ci", "admin", key_env="CI_KEY", expires="2999-12-31"),
        ApiKey("old", key_env="OLD_KEY", expires="2020-01-01"),
        ApiKey("unset", key_env="UNSET_KEY"),
    ]
    monkeypatch.setenv("OLD_KEY", "kt_oooooooooooooooooooooooooooooooooooooooo")
    c, scanner = _client(_settings(secret_dir, api_keys=keys))
    # X-API-Key or Authorization: Bearer, with the role of the key
    assert c.get("/api/summary", headers={"X-API-Key": "kt_hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"}).status_code == 200
    assert (
        c.get("/api/snapshot", headers={"Authorization": "Bearer kt_hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"}).status_code == 200
    )
    r = c.post("/api/refresh", headers={"X-API-Key": "kt_hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"})
    assert r.status_code == 403 and r.json() == {"detail": "permission scan needed"}
    assert (
        c.post("/api/refresh", headers={"X-API-Key": "kt_cccccccccccccccccccccccccccccccccccccccc"}).status_code == 202
        and scanner.triggered == 1
    )
    # refused: unknown, expired, an empty key never matches a key not set
    r = c.get("/api/summary", headers={"X-API-Key": "kt_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"})
    assert r.status_code == 401 and r.json() == {"detail": "invalid API key"}
    r = c.get("/api/summary", headers={"X-API-Key": "nope"})
    assert r.status_code == 401 and "expected kt_ followed by 32 to 256" in r.json()["detail"]
    r = c.get("/api/summary", headers={"X-API-Key": "kt_oooooooooooooooooooooooooooooooooooooooo"})
    assert r.status_code == 401 and r.json() == {"detail": "API key 'old' expired (expires: 2020-01-01)"}
    assert "refused: API key 'old' expired" in caplog.text
    assert c.get("/api/summary", headers={"Authorization": "Bearer "}).status_code == 401
    # a key rotated in its Secret applies at once
    (secret_dir / "homepage.key").write_text("kt_nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn")
    assert c.get("/api/summary", headers={"X-API-Key": "kt_hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"}).status_code == 401
    assert c.get("/api/summary", headers={"X-API-Key": "kt_nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"}).status_code == 200
    # the API tab lists them, never their values
    _login(c, "admin", "s3cret")
    page = c.get("/administration?tab=api").text
    assert "<code>homepage</code>" in page and ">2999-12-31</time>" in page and "Works until 3000-01-01 00:00 UTC" in page
    assert (
        page.count("expired</span>") == 1
        and "key missing" in page
        and "kt_nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn" not in page
        and "kt_cccccccccccccccccccccccccccccccccccccccc" not in page
    )


def test_api_key_settings():
    assert ApiKey("a", key_env="K").expires_at() is None
    assert ApiKey("a", key_env="K", expires=datetime.date(2027, 6, 30)).expires_at() == datetime.datetime(
        2027, 7, 1, tzinfo=datetime.UTC
    )
    assert ApiKey("a", key_env="K", expires="2027-06-30T12:00:00Z").expires_at().hour == 12
    with pytest.raises(ValueError, match="set keyFile or keyEnv"):
        check_auth(AuthSettings(api_keys=[ApiKey("a")]))
    with pytest.raises(ValueError, match="role must be one of"):
        check_auth(AuthSettings(api_keys=[ApiKey("a", "root", key_env="K")]))
    with pytest.raises(ValueError, match="each name once"):
        check_auth(AuthSettings(api_keys=[ApiKey("a", key_env="K"), ApiKey("a", key_env="L")]))
    with pytest.raises(ValueError, match="is not a date"):
        check_auth(AuthSettings(api_keys=[ApiKey("a", key_env="K", expires="next year")]))


def test_api_key_renewed_under_a_new_name(secret_dir, monkeypatch):
    monkeypatch.setenv("K", "kt_ssssssssssssssssssssssssssssssssssssssss")
    keys = [ApiKey("old", key_env="K", expires="2020-01-01"), ApiKey("new", key_env="K")]
    user, refused = Authenticator(AuthSettings(enabled=True, secret_dir=str(secret_dir), api_keys=keys)).from_api_key(
        "kt_ssssssssssssssssssssssssssssssssssssssss"
    )
    assert user.name == "new" and user.source == "apikey" and not refused


def test_api_key_in_the_wrong_format_never_works(secret_dir, monkeypatch, caplog):
    monkeypatch.setenv("SHORT", "abc")
    monkeypatch.setenv("NOPREFIX", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")
    keys = [ApiKey("short", key_env="SHORT"), ApiKey("noprefix", key_env="NOPREFIX")]
    auth = Authenticator(AuthSettings(enabled=True, secret_dir=str(secret_dir), api_keys=keys))
    assert auth.from_api_key("abc") == (None, "invalid API key: expected kt_ followed by 32 to 256 letters, digits, - or _")
    assert auth.from_api_key("kt_" + "z" * 40)[0] is None
    assert [auth.api_key_state(k) for k in keys] == ["format", "format"]
    assert caplog.text.count("API key 'short' refused: its value is not in the expected format") == 1


def test_client_address_not_taken_from_a_forged_header(secret_dir, caplog):
    c, _ = _client(_settings(secret_dir))
    c.post("/login", data={"username": "admin", "password": "wrong"}, headers={"X-Forwarded-For": "6.6.6.6"})
    assert "failed login for 'admin' from testclient" in caplog.text and "6.6.6.6" not in caplog.text


def test_security_headers_on_the_login_answers(secret_dir):
    c, _ = _client(_settings(secret_dir))
    for resp in (c.get("/", follow_redirects=False), c.get("/api/snapshot"), c.get("/login")):
        assert resp.headers["x-frame-options"] == "DENY", resp.status_code


def test_login_throttle():
    throttle = LoginThrottle()
    for i in range(4):
        throttle.failed("admin", now=100 + i)
    assert throttle.locked("admin", now=104) == 0
    throttle.failed("admin", now=104)
    assert throttle.locked("admin", now=105) == pytest.approx(295)  # until the 1st failure is 5 min old
    assert throttle.locked("other", now=105) == 0
    assert throttle.locked("admin", now=401) == 0
    throttle.failed("admin", now=401)
    assert throttle.locked("admin", now=402) == 0  # 4 failures left in the last 5 minutes
    throttle.succeeded("admin")
    assert throttle.locked("admin", now=402) == 0 and "admin" not in throttle._failures
    # Guesses of many names do not fill the memory
    throttle.MAX_ACCOUNTS = 3
    for name in "abcde":
        throttle.failed(name, now=500)
    assert len(throttle._failures) == 3
    throttle.failed("f", now=1000)  # the old ones are forgotten first
    assert list(throttle._failures) == ["f"]


def test_account_locked_after_failed_logins(secret_dir, monkeypatch, caplog):
    monkeypatch.setattr(login_module, "FAILED_LOGIN_DELAY", 0)
    c, _ = _client(_settings(secret_dir))
    for _ in range(LoginThrottle.MAX_FAILURES):
        assert _login(c, "admin", "guess").status_code == 401
    # Locked: even the right password is refused, without being checked
    r = _login(c, "admin", "s3cret")
    assert r.status_code == 429 and "Too many failed logins for this account: try again in 5 minute(s)" in r.text
    assert "login of 'admin' from testclient refused: too many failed logins" in caplog.text
    basic = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    r = c.get("/api/snapshot", headers=basic)
    assert r.status_code == 429 and r.headers["Retry-After"] == "300" and "too many failed logins" in r.json()["detail"]


def test_basic_auth_failures_lock_the_account(secret_dir, monkeypatch, caplog):
    c, _ = _client(_settings(secret_dir))
    wrong = {"Authorization": "Basic " + base64.b64encode(b"admin:guess").decode()}
    for _ in range(LoginThrottle.MAX_FAILURES):
        assert c.get("/api/snapshot", headers=wrong).status_code == 401
    assert "failed Basic auth for 'admin' from testclient" in caplog.text
    right = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    assert c.get("/api/snapshot", headers=right).status_code == 429

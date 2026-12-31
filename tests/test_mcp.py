import base64
import hashlib
import json
import logging
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from kube_tower.config import ApiKey, AuthSettings, LocalUser, McpOAuthSettings, McpSettings, RoleSettings, Settings, check_mcp
from kube_tower.main import create_app
from kube_tower.models import DeprecatedApi, NodeInfo, PlatformVersion, Severity, Vulnerability
from kube_tower.web import mcp as mcp_module
from kube_tower.web.oauth import _same_redirect, s256
from test_web import FakeScanner

KEY = "kt_" + "a" * 40
READ_KEY = "kt_" + "r" * 40
URL = "https://kt.example.com/"
MODERN = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


def _settings(tmp_path=None, **mcp) -> Settings:
    settings = Settings()
    settings.mcp = McpSettings(enabled=True, **mcp)
    if tmp_path is not None:
        (tmp_path / "admin.password").write_text("s3cret")
        (tmp_path / "session.key").write_text("k" * 40)
        (tmp_path / "admin-key").write_text(KEY)
        (tmp_path / "read-key").write_text(READ_KEY)
        (tmp_path / "bob").write_text("bobpw")
        settings.auth = AuthSettings(
            enabled=True,
            secret_dir=str(tmp_path),
            url=URL,
            users=[LocalUser("bob", "prod", password_file=str(tmp_path / "bob"))],
            roles={"prod": RoleSettings(["rescan"], ["c1"])},
            api_keys=[
                ApiKey("agent", "admin", key_file=str(tmp_path / "admin-key")),
                ApiKey("reader", "readonly", key_file=str(tmp_path / "read-key")),
            ],
        )
    return settings


def _client(settings: Settings):
    scanner = FakeScanner()
    snap = scanner.snapshot
    snap.nodes = [NodeInfo("c1", "n1", kubelet_version="v1.30.0"), NodeInfo("c1", "n2", ready=False)]
    snap.platform = [
        PlatformVersion(
            "kubernetes",
            "1.30.0",
            "1.30",
            "2025-06-28",
            "1.30.14",
            "1.35",
            vulnerabilities=[Vulnerability("CVE-2025-9", Severity.HIGH, "kubernetes", "1.30.0", "1.30.5")],
            minor_latest="1.35.1",
            minors_behind=5,
        )
    ]
    snap.deprecated_apis = [DeprecatedApi("c1", "policy", "v1beta1", "poddisruptionbudgets", removed_release="1.25")]
    return TestClient(create_app(settings, scanner, background=False)), scanner


def rpc(c: TestClient, method: str, params: dict | None = None, headers: dict | None = None, modern: bool = True, id_=1):
    params = dict(params or {})
    headers = dict(headers or {})
    if modern:
        params["_meta"] = MODERN
        headers = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method} | headers
    return c.post("/mcp", json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params}, headers=headers)


def call(c: TestClient, name: str, headers: dict | None = None, **arguments) -> dict:
    resp = rpc(c, "tools/call", {"name": name, "arguments": arguments}, headers)
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    assert result["resultType"] == "complete"
    return result


def data(c: TestClient, name: str, headers: dict | None = None, **arguments):
    result = call(c, name, headers, **arguments)
    assert result["isError"] is False, result
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    return result["structuredContent"]


def test_off_by_default():
    c = TestClient(create_app(Settings(), FakeScanner(), background=False))
    assert c.post("/mcp", json={}).status_code == 404
    assert c.get("/.well-known/oauth-protected-resource").status_code == 404


def test_discover_and_versions():
    c, _ = _client(_settings())
    resp = rpc(c, "server/discover")
    result = resp.json()["result"]
    assert result["supportedVersions"][0] == "2026-07-28" and "2025-06-18" in result["supportedVersions"]
    assert result["capabilities"] == {"tools": {"listChanged": False}} and result["ttlMs"] > 0
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "kube-tower"
    # An unknown version, a header that is not the version of _meta, another method in Mcp-Method
    bad = {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"_meta": MODERN | {MODERN_VERSION: "1900-01-01"}}}
    resp = c.post("/mcp", json=bad)
    assert resp.status_code == 400 and resp.json()["error"]["code"] == -32022
    assert resp.json()["error"]["data"]["requested"] == "1900-01-01" and resp.json()["id"] == 3
    resp = rpc(c, "tools/list", headers={"MCP-Protocol-Version": "2025-06-18"})
    assert resp.status_code == 400 and resp.json()["error"]["code"] == -32020
    resp = c.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": MODERN}},
        headers={"Mcp-Method": "tools/call"},
    )
    assert resp.status_code == 400 and "Mcp-Method" in resp.json()["error"]["message"]
    resp = rpc(c, "resources/list")
    assert resp.status_code == 404 and resp.json()["error"]["code"] == -32601
    resp = c.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"MCP-Protocol-Version": "1999-01-01"}
    )
    assert resp.status_code == 400 and resp.json()["error"]["code"] == -32022


MODERN_VERSION = "io.modelcontextprotocol/protocolVersion"


def test_legacy_handshake():
    c, _ = _client(_settings())
    resp = rpc(c, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x"}}, modern=False)
    result = resp.json()["result"]
    assert result["protocolVersion"] == "2025-06-18" and result["serverInfo"]["name"] == "kube-tower"
    assert "resultType" not in result and "mcp-session-id" not in resp.headers
    assert "get_summary" in result["instructions"]
    assert (
        rpc(c, "initialize", {"protocolVersion": "2099-01-01"}, modern=False).json()["result"]["protocolVersion"] == "2025-11-25"
    )
    note = c.post(
        "/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers={"MCP-Protocol-Version": "2025-06-18"}
    )
    assert note.status_code == 202 and note.content == b""
    assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 9, "result": {}}).status_code == 202
    assert rpc(c, "ping", modern=False).json()["result"] == {}
    tools = rpc(c, "tools/list", headers={"MCP-Protocol-Version": "2025-06-18"}, modern=False).json()["result"]["tools"]
    assert "ttlMs" not in tools and len(tools) == 14
    assert rpc(c, "prompts/list", modern=False).json()["result"] == {"prompts": []}
    assert rpc(c, "resources/templates/list", modern=False).json()["result"] == {"resourceTemplates": []}
    unknown = rpc(c, "nope", modern=False)
    assert unknown.status_code == 200 and unknown.json()["error"]["code"] == -32601
    assert c.get("/mcp").status_code == 405 and c.delete("/mcp").status_code == 405


def test_malformed_messages():
    c, _ = _client(_settings())
    assert c.post("/mcp", content=b"{not json").json()["error"]["code"] == -32700
    assert c.post("/mcp", json=[{"jsonrpc": "2.0", "id": 1, "method": "ping"}]).status_code == 400
    assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 1}).json()["error"]["code"] == -32600
    assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping", "params": "x"}).json()["error"]["code"] == -32602
    resp = rpc(c, "tools/call", {"name": "nope"})
    assert resp.json()["error"]["code"] == -32602 and "unknown tool" in resp.json()["error"]["message"]
    assert rpc(c, "tools/call", {"name": "get_summary", "arguments": "x"}).json()["error"]["code"] == -32602
    result = call(c, "get_summary", bogus=1)
    assert result["isError"] and "unknown argument(s) bogus" in result["content"][0]["text"]
    for name, args, message in (
        ("list_images", {"limit": 0}, "limit must be an integer"),
        ("list_images", {"running_only": "yes"}, "running_only must be true or false"),
        ("list_images", {"status": "old"}, "status must be one of"),
        ("list_images", {"query": 3}, "query must be a string"),
        ("list_images", {"cluster": "nope"}, "no cluster 'nope': the clusters are c1, c2"),
        ("get_image", {"ref": ""}, "ref is required"),
        ("get_image", {"ref": "docker.io"}, "2 images match"),
        ("get_image", {"ref": "quay.io/x"}, "no image matches"),
        ("get_chart", {"cluster": "c1"}, "are required"),
        ("get_chart", {"cluster": "c1", "namespace": "argocd", "application": "x", "chart": "y"}, "no chart 'y'"),
        ("list_vulnerabilities", {"severities": "high"}, "severities must be a list"),
        ("list_vulnerabilities", {"severities": ["bad"]}, "unknown severities bad"),
        ("get_vulnerability", {"id": ""}, "id is required"),
        ("get_vulnerability", {"id": "CVE-1999-0"}, "was not found"),
    ):
        result = call(c, name, **args)
        assert result["isError"] and message in result["content"][0]["text"], (name, result)


def test_read_tools():
    c, _ = _client(_settings())
    tools = {t["name"]: t for t in rpc(c, "tools/list").json()["result"]["tools"]}
    assert tools["list_images"]["annotations"]["readOnlyHint"] is True
    assert tools["start_scan"]["annotations"]["readOnlyHint"] is False and "start_scan" in tools  # login off: everything
    assert tools["get_image"]["inputSchema"]["required"] == ["ref"]
    summary = data(c, "get_summary")
    assert summary["imagesOutdated"] == 1 and summary["clustersUnreachable"] == 1 and summary["lastScan"]
    assert data(c, "get_summary", running_only=False)["images"] == 3
    todo = data(c, "list_todo")
    assert todo["total"] >= 1 and {"cluster", "1 critical"} <= {t["kind"] for t in todo["items"]}

    images = data(c, "list_images", running_only=False)
    assert images["total"] == 3 and images["next_offset"] is None
    first = images["items"][0]
    assert first["image"] == "docker.io/library/nginx:1.25" and first["vulnerabilities"]["critical"] == 1
    assert first["majorUpdate"] is None and first["update"] == "minor" and first["minorUpdate"] == "1.27"
    page = data(c, "list_images", running_only=False, limit=1, offset=1)
    assert len(page["items"]) == 1 and page["next_offset"] == 2
    assert data(c, "list_images", namespace="tools")["total"] == 1
    assert data(c, "list_images", running_only=False, query="REDIS")["items"][0]["vulnerabilities"] == "not scanned"
    assert data(c, "list_images", running_only=False, status="up-to-date")["items"][0]["vulnerabilities"].startswith(
        "scan failed"
    )
    assert data(c, "list_images", running_only=False, update="any")["total"] == 1
    assert data(c, "list_images", running_only=False, update="major")["total"] == 0
    assert data(c, "list_images", cluster="c2")["total"] == 0

    image = data(c, "get_image", ref="nginx:1.25")
    assert image["usages"] == 4 and image["usedBy"][0]["cluster"] == "c1" and image["scan"]["osEndOfLife"] is True
    assert [v["id"] for v in image["vulnerabilityList"]] == ["CVE-2024-1", "CVE-2024-2"]
    assert image["vulnerabilityList"][0]["fixed"] == "1.3"
    assert data(c, "get_image", ref="ghcr.io/org/app:2.0")["nodesCaching"] == 2

    charts = data(c, "list_charts")
    row = charts["items"][0]
    assert row["chart"] == "redis" and row["subchartsOutdated"] == 1 and row["status"] == "up-to-date"
    assert data(c, "list_charts", cluster="c1", namespace="argocd", query="red", status="up-to-date")["total"] == 1
    assert data(c, "list_charts", update="major")["total"] == 0
    chart = data(c, "get_chart", cluster="c1", namespace="argocd", application="redis", chart="redis")
    deps = chart["dependencies"]
    assert deps[0]["latestVersion"] == "2.1.0" and deps[1]["dependencies"][0]["name"] == "helpers"

    vulns = data(c, "list_vulnerabilities")
    assert [v["id"] for v in vulns["items"]] == ["CVE-2024-1"] and vulns["items"][0]["imageCount"] == 1
    assert data(c, "list_vulnerabilities", severities=[], running_only=False)["total"] == 2
    assert data(c, "list_vulnerabilities", severities=["low"], fixable_only=True)["total"] == 0
    assert data(c, "list_vulnerabilities", severities=["critical", "low"], query="curl")["total"] == 1
    cve = data(c, "get_vulnerability", id="cve-2024-1")
    assert cve["severity"] == "critical" and cve["images"][0]["fixed"] == "1.3" and cve["images"][0]["muted"] is False
    platform = data(c, "get_vulnerability", id="CVE-2025-9")
    assert platform["images"] == [] and platform["platform"] == [
        {"component": "kubernetes", "version": "1.30.0", "fixed": "1.30.5"}
    ]

    clusters = {x["name"]: x for x in data(c, "list_clusters")["clusters"]}
    assert clusters["c1"]["nodes"] == 2 and clusters["c1"]["nodesNotReady"] == 1
    assert clusters["c1"]["kubernetes"]["newestMinor"] == "1.35.1" and clusters["c1"]["kubernetes"]["vulnerabilities"] == 1
    assert clusters["c1"]["deprecatedApis"] == [
        {"apiVersion": "policy/v1beta1", "resource": "poddisruptionbudgets", "removedIn": "1.25"}
    ]
    assert clusters["c2"]["message"] == "timeout" and "kubernetes" not in clusters["c2"]
    status = data(c, "get_scan_status")
    assert status["scanning"] is False and status["images"] == 3 and status["finishedAt"]


def test_tool_failure_told_to_the_agent(monkeypatch, caplog):
    c, _ = _client(_settings())

    def broken(request, args):
        raise RuntimeError("boom")

    monkeypatch.setattr(mcp_module.BY_NAME["get_scan_status"], "run", broken)
    with caplog.at_level(logging.ERROR):
        result = call(c, "get_scan_status")
    assert result["isError"] and "get_scan_status failed: boom" in result["content"][0]["text"]
    assert "MCP tool get_scan_status failed" in caplog.text


def test_action_tools(caplog):
    c, scanner = _client(_settings())
    with caplog.at_level(logging.INFO):
        assert data(c, "start_scan")["started"] is True and scanner.triggered == 1
    assert "anonymous (login off): MCP tool start_scan" in caplog.text
    assert data(c, "rescan_image", ref="nginx:1.25", vulnerabilities=False)["started"] is True
    assert scanner.rescans[-1] == ("docker.io/library/nginx:1.25", True, False)
    assert call(c, "rescan_image", ref="nginx:1.25", versions=False, vulnerabilities=False)["isError"]
    assert data(c, "rescan_chart", cluster="c1", namespace="argocd", application="redis", chart="redis")["started"]
    assert call(c, "rescan_chart", cluster="c1")["isError"]
    assert call(c, "rescan_chart", cluster="c1", namespace="argocd", application="x", chart="y")["isError"]
    assert data(c, "retry_failed")["started"] and scanner.retried == 1
    scanner.rescan_error = "a scan is running"
    assert data(c, "retry_failed") == {"started": False, "reason": "a scan is running"}
    scanner.trigger = lambda: False
    assert data(c, "start_scan") == {"started": False, "reason": "a scan is already running"}
    # Read-only tools only, whatever the role
    c, _ = _client(_settings(actions=False))
    names = {t["name"] for t in rpc(c, "tools/list").json()["result"]["tools"]}
    assert "start_scan" not in names and "list_images" in names
    resp = rpc(c, "tools/call", {"name": "start_scan", "arguments": {}})
    assert resp.json()["error"]["code"] == -32602 and "needs the scan permission" in resp.json()["error"]["message"]


def test_api_keys_and_roles(tmp_path, caplog):
    c, scanner = _client(_settings(tmp_path))
    resp = rpc(c, "tools/list")
    assert resp.status_code == 401 and resp.headers["www-authenticate"].startswith("Bearer resource_metadata=")
    admin, reader = {"X-API-Key": KEY}, {"Authorization": f"Bearer {READ_KEY}"}
    names = {t["name"] for t in rpc(c, "tools/list", headers=admin).json()["result"]["tools"]}
    assert {"start_scan", "rescan_image", "retry_failed"} <= names
    names = {t["name"] for t in rpc(c, "tools/list", headers=reader).json()["result"]["tools"]}
    assert names.isdisjoint({"start_scan", "rescan_image", "rescan_chart", "retry_failed"}) and len(names) == 10
    assert rpc(c, "tools/call", {"name": "start_scan", "arguments": {}}, reader).json()["error"]["code"] == -32602
    with caplog.at_level(logging.INFO):
        assert data(c, "start_scan", admin)["started"] and scanner.triggered == 1
    assert "agent (admin): MCP tool start_scan {} (test 1)" in caplog.text
    assert "POST /mcp" not in caplog.text  # the tool call is the log line
    bad = rpc(c, "tools/list", headers={"X-API-Key": "kt_" + "z" * 40})
    assert bad.status_code == 401 and 'error="invalid_token"' in bad.headers["www-authenticate"]


def test_api_keys_only(tmp_path):
    settings = _settings(tmp_path, oauth=McpOAuthSettings(enabled=False))
    c, _ = _client(settings)
    resp = rpc(c, "tools/list")
    assert resp.status_code == 401 and resp.headers["www-authenticate"] == 'Bearer realm="kube-tower"'
    assert c.get("/.well-known/oauth-protected-resource", follow_redirects=False).status_code == 303  # to the login
    assert rpc(c, "tools/list", headers={"X-API-Key": KEY}).status_code == 200


def test_check_mcp():
    settings = Settings()
    settings.mcp = McpSettings(enabled=True)
    settings.auth = AuthSettings(enabled=True)
    with pytest.raises(ValueError, match="auth.url is required by mcp.oauth"):
        check_mcp(settings)
    settings.mcp.oauth.enabled = False
    check_mcp(settings)
    settings.auth.url = URL
    settings.mcp.oauth = McpOAuthSettings(access_token_duration=0)
    with pytest.raises(ValueError, match="mcp.oauth.accessTokenDuration must be a positive duration"):
        check_mcp(settings)


def test_load_mcp_settings(tmp_path):
    from kube_tower.config import load_settings

    config = tmp_path / "config.yaml"
    config.write_text(
        "mcp:\n  enabled: true\n  actions: false\n  oauth:\n    accessTokenDuration: 15m\n    refreshTokenDuration: 7d\n"
        "    redirectUris: ['https://claude.ai/api/mcp/auth_callback']\n"
    )
    settings = load_settings(str(config))
    assert settings.mcp.actions is False and settings.mcp.oauth.access_token_duration == 900
    assert settings.mcp.oauth.refresh_token_duration == 7 * 86400


# OAuth


def _pkce() -> tuple[str, str]:
    verifier = "v" * 50
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _register(c: TestClient, uris=("http://127.0.0.1:33418/callback",), name="Claude Code") -> str:
    resp = c.post("/oauth/register", json={"redirect_uris": list(uris), "client_name": name, "application_type": "native"})
    assert resp.status_code == 201, resp.text
    assert resp.json()["token_endpoint_auth_method"] == "none" and resp.headers["cache-control"] == "no-store"
    return resp.json()["client_id"]


def _authorize(c: TestClient, client_id: str, challenge: str, redirect="http://127.0.0.1:33418/callback", **extra):
    query = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "xyz-1",
        "resource": "https://kt.example.com/mcp",
    } | extra
    return c.get("/oauth/authorize", params=query, follow_redirects=False)


def _approve(c: TestClient, client_id: str, challenge: str, actions: bool = True, decision: str = "allow", **extra):
    form = (
        {
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:33418/callback",
            "state": "xyz-1",
            "code_challenge": challenge,
            "resource": "https://kt.example.com/mcp",
            "decision": decision,
        }
        | ({"actions": "on"} if actions else {})
        | extra
    )
    resp = c.post("/oauth/authorize", data=form, follow_redirects=False)
    assert resp.status_code == 303, resp.text
    return parse_qs(urlsplit(resp.headers["location"]).query), resp.headers["location"]


def _login(c: TestClient, name="admin", password="s3cret"):
    assert c.post("/login", data={"username": name, "password": password}, follow_redirects=False).status_code == 303


def _token(c: TestClient, **form):
    return c.post("/oauth/token", data=form)


def test_oauth_metadata(tmp_path):
    c, _ = _client(_settings(tmp_path))
    resource = c.get("/.well-known/oauth-protected-resource/mcp").json()
    assert resource["resource"] == "https://kt.example.com/mcp"
    assert resource["authorization_servers"] == ["https://kt.example.com"]
    assert c.get("/.well-known/oauth-protected-resource").json() == resource
    server = c.get("/.well-known/oauth-authorization-server").json()
    assert server["issuer"] == "https://kt.example.com" and server["code_challenge_methods_supported"] == ["S256"]
    assert server["registration_endpoint"] == "https://kt.example.com/oauth/register"
    assert c.get("/.well-known/openid-configuration").json() == server
    challenge = rpc(c, "tools/list").headers["www-authenticate"]
    assert challenge == 'Bearer resource_metadata="https://kt.example.com/.well-known/oauth-protected-resource/mcp"'


def test_oauth_registration(tmp_path):
    c, _ = _client(_settings(tmp_path))
    assert _register(c, ["https://claude.ai/api/mcp/auth_callback", "cursor://anysphere.cursor-mcp/oauth/callback"])
    for body, error in (
        ({}, "invalid_redirect_uri"),
        ({"redirect_uris": ["http://evil.example.com/cb"]}, "invalid_redirect_uri"),
        ({"redirect_uris": ["javascript:alert(1)"]}, "invalid_redirect_uri"),
        ({"redirect_uris": ["https://a.example.com/cb#x"]}, "invalid_redirect_uri"),
        ({"redirect_uris": ["https://a/cb"] * 11}, "invalid_redirect_uri"),
        ({"redirect_uris": ["https://a/cb"], "grant_types": ["client_credentials"]}, "invalid_client_metadata"),
        ({"redirect_uris": ["https://a/cb"], "response_types": ["token"]}, "invalid_client_metadata"),
    ):
        resp = c.post("/oauth/register", json=body)
        assert resp.status_code == 400 and resp.json()["error"] == error, body
    assert c.post("/oauth/register", content=b"nope").json()["error"] == "invalid_client_metadata"
    assert c.post("/oauth/register", json=[1]).json()["error"] == "invalid_client_metadata"
    # Only the patterns of mcp.oauth.redirectUris
    settings = _settings(tmp_path, oauth=McpOAuthSettings(redirect_uris=["https://claude.ai/*"]))
    c, _ = _client(settings)
    assert _register(c, ["https://claude.ai/api/mcp/auth_callback"])
    resp = c.post("/oauth/register", json={"redirect_uris": ["http://localhost:3000/cb"]})
    assert resp.status_code == 400 and "allowed are https://claude.ai/*" in resp.json()["error_description"]
    # Cross-site registration: no cookie involved, allowed
    assert (
        c.post(
            "/oauth/register", json={"redirect_uris": ["https://claude.ai/x"]}, headers={"Origin": "https://inspector.example"}
        ).status_code
        == 201
    )


def test_same_redirect():
    assert _same_redirect("http://127.0.0.1:5000/cb", "http://127.0.0.1:33418/cb")
    assert _same_redirect("http://localhost:5000/cb", "http://localhost/cb")
    assert not _same_redirect("http://127.0.0.1:5000/other", "http://127.0.0.1:33418/cb")
    assert not _same_redirect("https://a.example.com:444/cb", "https://a.example.com/cb")
    assert s256("x") == base64.urlsafe_b64encode(hashlib.sha256(b"x").digest()).rstrip(b"=").decode()


def test_oauth_flow(tmp_path, caplog):
    c, scanner = _client(_settings(tmp_path))
    client_id = _register(c)
    verifier, challenge = _pkce()
    # Not logged in: to the login page, then back to the approval
    resp = _authorize(c, client_id, challenge)
    assert resp.status_code == 303 and resp.headers["location"].startswith("../login?next=oauth/authorize%3F")
    next_ = parse_qs(urlsplit(resp.headers["location"]).query)["next"][0]
    login = c.post("/login", data={"username": "admin", "password": "s3cret", "next": next_}, follow_redirects=False)
    assert login.headers["location"] == f"./{next_}"
    page = c.get("/" + next_)
    assert page.status_code == 200 and "<strong>Claude Code</strong> wants to use kube-tower as admin" in page.text
    assert "127.0.0.1:33418" in page.text and 'name="actions" checked' in page.text
    with caplog.at_level(logging.INFO):
        query, location = _approve(c, client_id, challenge)
    assert location.startswith("http://127.0.0.1:33418/callback?") and query["state"] == ["xyz-1"]
    assert (
        query["iss"] == ["https://kt.example.com"]
        and "admin (admin) approved the MCP client 'Claude Code' (read actions)" in caplog.text
    )
    code = query["code"][0]
    # The code, once with the right verifier
    assert (
        _token(c, grant_type="authorization_code", code=code, client_id=client_id, code_verifier="w" * 50).json()["error"]
        == "invalid_grant"
    )
    other = _register(c, name="Other")
    assert (
        _token(c, grant_type="authorization_code", code=code, client_id=other, code_verifier=verifier).json()["error"]
        == "invalid_grant"
    )
    resp = _token(
        c,
        grant_type="authorization_code",
        code=code,
        client_id=client_id,
        code_verifier=verifier,
        redirect_uri="http://127.0.0.1:33418/callback",
        resource="https://KT.example.com/mcp/",
    )
    tokens = resp.json()
    assert resp.status_code == 200 and tokens["token_type"] == "Bearer" and tokens["scope"] == "read actions"
    assert tokens["access_token"].startswith("kto_") and tokens["refresh_token"].startswith("ktr_")
    bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
    names = {t["name"] for t in rpc(c, "tools/list", headers=bearer).json()["result"]["tools"]}
    assert "start_scan" in names
    with caplog.at_level(logging.INFO):
        assert data(c, "start_scan", bearer)["started"] and scanner.triggered == 1
    assert "admin (admin): MCP tool start_scan" in caplog.text
    # Only /mcp: not the API nor the pages
    assert c.get("/api/summary", headers=bearer, cookies={}).status_code == 401
    # Refresh: new tokens, same scopes, the refresh token of another client refused
    c.cookies.clear()
    refreshed = _token(c, grant_type="refresh_token", refresh_token=tokens["refresh_token"], client_id=client_id).json()
    assert refreshed["access_token"] != tokens["access_token"] and refreshed["scope"] == "read actions"
    narrowed = _token(c, grant_type="refresh_token", refresh_token=tokens["refresh_token"], client_id=client_id, scope="read")
    assert narrowed.json()["scope"] == "read"
    narrow = {"Authorization": f"Bearer {narrowed.json()['access_token']}"}
    assert "start_scan" not in {t["name"] for t in rpc(c, "tools/list", headers=narrow).json()["result"]["tools"]}
    assert (
        _token(c, grant_type="refresh_token", refresh_token=tokens["refresh_token"], client_id=other).json()["error"]
        == "invalid_grant"
    )
    assert _token(c, grant_type="refresh_token", refresh_token="ktr_x.y", client_id=client_id).json()["error"] == "invalid_grant"
    assert _token(c, grant_type="refresh_token", refresh_token="nope", client_id=client_id).json()["error"] == "invalid_grant"
    assert _token(c, grant_type="password", client_id=client_id).json()["error"] == "unsupported_grant_type"
    assert _token(c, grant_type="refresh_token", client_id="ktc_forged.x").status_code == 401
    assert (
        _token(c, grant_type="authorization_code", client_id=client_id, resource="https://other/mcp").json()["error"]
        == "invalid_target"
    )
    # A new password of the user ends its tokens
    (tmp_path / "admin.password").write_text("changed")
    resp = rpc(c, "tools/list", headers=bearer)
    assert resp.status_code == 401 and "password or roles changed" in resp.json()["detail"]
    assert (
        _token(c, grant_type="refresh_token", refresh_token=tokens["refresh_token"], client_id=client_id).json()["error"]
        == "invalid_grant"
    )
    forged = rpc(c, "tools/list", headers={"Authorization": "Bearer kto_eyJ0IjoiYWNjZXNzIn0.forged"})
    assert forged.status_code == 401 and 'error="invalid_token"' in forged.headers["www-authenticate"]


def test_oauth_read_only_approval_and_roles(tmp_path):
    c, _ = _client(_settings(tmp_path))
    client_id = _register(c)
    verifier, challenge = _pkce()
    _login(c, "bob", "bobpw")  # role prod: rescan only, cluster c1 only
    page = _authorize(c, client_id, challenge, scope="read")
    assert page.status_code == 200 and 'name="actions" >' in page.text.replace('name="actions"  >', 'name="actions" >')
    query, _ = _approve(c, client_id, challenge, actions=False)
    tokens = _token(c, grant_type="authorization_code", code=query["code"][0], client_id=client_id, code_verifier=verifier).json()
    assert tokens["scope"] == "read"
    c.cookies.clear()
    bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
    names = {t["name"] for t in rpc(c, "tools/list", headers=bearer).json()["result"]["tools"]}
    assert not names & {"start_scan", "rescan_image"}
    assert (
        data(c, "list_clusters", bearer)["clusters"][0]["name"] == "c1" and len(data(c, "list_clusters", bearer)["clusters"]) == 1
    )
    # With actions: only those of the role (rescan)
    _login(c, "bob", "bobpw")
    query, _ = _approve(c, client_id, challenge)
    tokens = _token(c, grant_type="authorization_code", code=query["code"][0], client_id=client_id, code_verifier=verifier).json()
    c.cookies.clear()
    names = {
        t["name"]
        for t in rpc(c, "tools/list", headers={"Authorization": f"Bearer {tokens['access_token']}"}).json()["result"]["tools"]
    }
    assert {"rescan_image", "rescan_chart"} <= names and not names & {"start_scan", "retry_failed"}


def test_oauth_authorize_errors(tmp_path, caplog):
    c, _ = _client(_settings(tmp_path))
    client_id = _register(c)
    _, challenge = _pkce()
    _login(c)
    resp = _authorize(c, "ktc_unknown", challenge)
    assert resp.status_code == 400 and "not registered with kube-tower" in resp.text
    resp = _authorize(c, client_id, challenge, redirect="https://evil.example.com/cb")
    assert resp.status_code == 400 and "not one the application registered" in resp.text
    # Errors of the request itself go back to the client
    for extra, error in (
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"resource": "https://other.example.com/mcp"}, "invalid_target"),
    ):
        resp = _authorize(c, client_id, challenge, **extra)
        assert resp.status_code == 303
        assert parse_qs(urlsplit(resp.headers["location"]).query)["error"] == [error]
    # redirect_uri may be left out when the client registered one only; another loopback port works
    assert _authorize(c, client_id, challenge, redirect="").status_code == 200
    assert _authorize(c, client_id, challenge, redirect="http://127.0.0.1:5999/callback").status_code == 200
    with caplog.at_level(logging.INFO):
        query, _ = _approve(c, client_id, challenge, decision="deny")
    assert query["error"] == ["access_denied"] and "admin denied the MCP client 'Claude Code'" in caplog.text
    query, _ = _approve(c, client_id, challenge, resource="https://other/mcp")
    assert query["error"] == ["invalid_target"]
    resp = c.post("/oauth/authorize", data={"client_id": "ktc_x", "decision": "allow"})
    assert resp.status_code == 400
    # The approval form from another site is refused (CSRF)
    resp = c.post("/oauth/authorize", data={"client_id": client_id}, headers={"Origin": "https://evil.example.com"})
    assert resp.status_code == 403
    # An expired code
    query, _ = _approve(c, client_id, challenge)
    c.app.state.oauth.settings.access_token_duration = 60
    import kube_tower.web.oauth as oauth_module

    real = time.time
    oauth_module.time.time = lambda: real() + 3600
    try:
        assert (
            _token(c, grant_type="authorization_code", code=query["code"][0], client_id=client_id, code_verifier="v" * 50).json()[
                "error"
            ]
            == "invalid_grant"
        )
    finally:
        oauth_module.time.time = real


def test_api_tab(tmp_path):
    c, _ = _client(_settings(tmp_path))
    _login(c)
    page = c.get("/administration?tab=api").text
    assert "MCP server" in page and "claude mcp add --transport http kube-tower https://kt.example.com/mcp</code>" in page
    assert "<code>start_scan</code>" in page and "approves the agent" in page
    c, _ = _client(_settings(tmp_path, oauth=McpOAuthSettings(enabled=False)))
    _login(c)
    page = c.get("/administration?tab=api").text
    assert '--header "X-API-Key: $KUBE_TOWER_API_KEY"' in page and "https://kt.example.com/mcp" in page
    c, _ = _client(_settings(actions=False))
    page = c.get("/administration?tab=api").text
    assert "login is off" in page and "http://testserver/mcp" in page and "<code>start_scan</code>" not in page
    c = TestClient(create_app(Settings(), FakeScanner(), background=False))
    assert 'id="mcp"' not in c.get("/administration?tab=api").text

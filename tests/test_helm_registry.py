import asyncio
import io
import tarfile

import httpx
import pytest
import respx
import yaml

from kube_tower.config import GitSettings
from kube_tower.registry.helm import (
    HELM_CHART_LAYER,
    HelmClient,
    IndexCache,
    chart_files_from_archive,
    chart_yaml_from_archive,
    is_oci,
    normalize_dependency_repository,
    split_oci_url,
)
from kube_tower.registry.oci import OCIClient, RegistryError


def _archive(chart: dict, files: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in [
            (f"{chart['name']}/Chart.yaml", chart),
            (f"{chart['name']}/charts/sub/Chart.yaml", {"name": "sub"}),
            (f"{chart['name']}/charts/sub/values.yaml", {"sub": True}),
            *((f"{chart['name']}/{path}", content) for path, content in (files or {}).items()),
        ]:
            data = yaml.safe_dump(content).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


INDEX = yaml.safe_dump(
    {
        "entries": {
            "app": [
                {"version": "1.1.0", "urls": ["app-1.1.0.tgz"]},
                {"version": "1.0.0", "urls": ["https://cdn.example.com/app-1.0.0.tgz"]},
            ]
        }
    }
)


def test_helpers():
    assert is_oci("oci://ghcr.io/x") and is_oci("ghcr.io/x") and not is_oci("https://charts.example.com")
    assert normalize_dependency_repository("file://../common") is None
    assert normalize_dependency_repository("@bitnami") is None
    assert normalize_dependency_repository("https://charts.example.com/") == "https://charts.example.com"
    with pytest.raises(RegistryError):
        chart_yaml_from_archive(_empty_archive())
    assert split_oci_url("oci://registry-1.docker.io/bitnamicharts/redis:21.0.0", "x") == (
        "registry-1.docker.io",
        "bitnamicharts/redis",
        "21.0.0",
    )
    assert split_oci_url("oci://ghcr.io/app", "1.0.0") == ("ghcr.io", "app", "1.0.0")
    assert split_oci_url("oci://localhost:5000/org/app", "1.0.0") == ("localhost:5000", "org/app", "1.0.0")


def _empty_archive() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz"):
        pass
    return buf.getvalue()


@respx.mock
async def test_http_repository_with_basic_auth():
    index = respx.get("https://charts.example.com/index.yaml").respond(200, text=INDEX)
    respx.get("https://charts.example.com/app-1.1.0.tgz").respond(
        200, content=_archive({"name": "app", "version": "1.1.0", "dependencies": [{"name": "redis"}]})
    )
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http, {"charts.example.com": ("u", "p")}), GitSettings())
        assert await helm.list_versions("https://charts.example.com", "app") == ["1.1.0", "1.0.0"]
        meta = await helm.chart_metadata("https://charts.example.com", "app", "1.1.0")
        with pytest.raises(RegistryError, match="chart missing is not published"):
            await helm.list_versions("https://charts.example.com", "missing")
        with pytest.raises(RegistryError, match="version 9.9.9"):
            await helm.chart_metadata("https://charts.example.com", "app", "9.9.9")
    assert meta["dependencies"] == [{"name": "redis"}]
    assert index.call_count == 1  # index cached
    assert index.calls[0].request.headers["authorization"].startswith("Basic ")


@respx.mock
async def test_http_repository_errors():
    respx.get("https://down.example.com/index.yaml").respond(500)
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        with pytest.raises(RegistryError, match="500"):
            await helm.list_versions("https://down.example.com", "app")


@respx.mock
async def test_oci_chart():
    respx.get("https://ghcr.io/v2/org/charts/app/tags/list?n=1000").respond(200, json={"tags": ["1.0.0", "1.2.0"]})
    respx.get("https://ghcr.io/v2/org/charts/app/manifests/1.2.0").respond(
        200, json={"layers": [{"mediaType": HELM_CHART_LAYER, "digest": "sha256:abc"}]}
    )
    respx.get("https://ghcr.io/v2/org/charts/app/blobs/sha256:abc").respond(
        200, content=_archive({"name": "app", "version": "1.2.0"})
    )
    respx.get("https://ghcr.io/v2/org/charts/notchart/manifests/1.0.0").respond(200, json={"layers": []})
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        assert await helm.list_versions("oci://ghcr.io/org/charts", "app") == ["1.0.0", "1.2.0"]
        assert (await helm.chart_metadata("ghcr.io/org/charts", "app", "1.2.0"))["version"] == "1.2.0"
        with pytest.raises(RegistryError, match="not a Helm chart"):
            await helm.chart_metadata("oci://ghcr.io/org/charts", "notchart", "1.0.0")


@respx.mock
async def test_oci_chart_with_build_metadata():
    """helm push stores 3.0.1+1 as the OCI tag 3.0.1_1; ArgoCD's targetRevision keeps the "+"."""
    respx.get("https://ghcr.io/v2/org/charts/app/tags/list?n=1000").respond(200, json={"tags": ["3.0.1", "3.0.1_1"]})
    respx.get("https://ghcr.io/v2/org/charts/app/manifests/3.0.1_1").respond(
        200,
        json={
            "annotations": {"org.opencontainers.image.created": "2026-11-10T00:00:00Z"},
            "layers": [{"mediaType": HELM_CHART_LAYER, "digest": "sha256:abc"}],
        },
    )
    respx.get("https://ghcr.io/v2/org/charts/app/blobs/sha256:abc").respond(
        200, content=_archive({"name": "app", "version": "3.0.1+1"})
    )
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        assert await helm.list_versions("oci://ghcr.io/org/charts", "app") == ["3.0.1", "3.0.1+1"]
        assert (await helm.chart_metadata("ghcr.io/org/charts", "app", "3.0.1+1"))["version"] == "3.0.1+1"
        assert await helm.release_date("ghcr.io/org/charts", "app", "3.0.1+1") is not None


@respx.mock
async def test_http_repository_index_pointing_to_oci_charts():
    """Bitnami's index.yaml lists the recent versions with oci:// URLs: they are read from the registry."""
    index = {
        "entries": {
            "redis": [
                {"version": "21.0.0", "urls": ["oci://registry-1.docker.io/bitnamicharts/redis:21.0.0"]},
                {"version": "20.3.0", "urls": ["https://charts.bitnami.com/bitnami/redis-20.3.0.tgz"]},
            ]
        }
    }
    respx.get("https://charts.bitnami.com/bitnami/index.yaml").respond(200, text=yaml.safe_dump(index))
    respx.get("https://registry-1.docker.io/v2/bitnamicharts/redis/manifests/21.0.0").respond(
        200, json={"layers": [{"mediaType": HELM_CHART_LAYER, "digest": "sha256:abc"}]}
    )
    respx.get("https://registry-1.docker.io/v2/bitnamicharts/redis/blobs/sha256:abc").respond(
        200, content=_archive({"name": "redis", "version": "21.0.0", "dependencies": [{"name": "common"}]})
    )
    respx.get("https://charts.bitnami.com/bitnami/redis-20.3.0.tgz").respond(
        200, content=_archive({"name": "redis", "version": "20.3.0"})
    )
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        meta = await helm.chart_metadata("https://charts.bitnami.com/bitnami", "redis", "21.0.0")
        assert meta["dependencies"] == [{"name": "common"}]
        assert (await helm.chart_metadata("https://charts.bitnami.com/bitnami", "redis", "20.3.0"))["version"] == "20.3.0"


@respx.mock
async def test_git_sources():
    respx.get("https://gitlab.com/grp/repo/-/raw/v1/charts/app/Chart.yaml").respond(200, text="name: app\nversion: 2.0.0\n")
    respx.get("https://raw.githubusercontent.com/org/repo/HEAD/missing/Chart.yaml").respond(404)
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        assert (await helm.git_chart_metadata("git@gitlab.com:grp/repo.git", "v1", "charts/app"))["version"] == "2.0.0"
        with pytest.raises(RegistryError, match=r"HTTP 404 Not Found - not found on raw.githubusercontent.com.*git.token"):
            await helm.git_chart_metadata("https://github.com/org/repo", "", "missing")
        with pytest.raises(RegistryError, match="no raw URL template"):
            await helm.git_chart_metadata("https://git.example.com/org/repo", "HEAD", "x")


@respx.mock
async def test_index_fetched_once_for_concurrent_charts_and_v_prefix():
    index = respx.get("https://charts.example.com/index.yaml").respond(200, text=INDEX)
    respx.get("https://charts.example.com/app-1.1.0.tgz").respond(200, content=_archive({"name": "app", "version": "1.1.0"}))
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        results = await asyncio.gather(*(helm.list_versions("https://charts.example.com", "app") for _ in range(5)))
        # ArgoCD targetRevision "v1.1.0" for a chart published as "1.1.0"
        meta = await helm.chart_metadata("https://charts.example.com", "app", "v1.1.0")
    assert results == [["1.1.0", "1.0.0"]] * 5
    assert index.call_count == 1
    assert meta["version"] == "1.1.0"


@respx.mock
async def test_ping_helm_repository():
    index = respx.get("https://charts.example.com/index.yaml").respond(200, text="apiVersion: v1\n")
    respx.get("https://private.example.com/index.yaml").respond(401)
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http, {"charts.example.com": ("u", "p")}), GitSettings())
        assert await helm.ping("https://charts.example.com/") == "index.yaml served with credentials"
        assert index.calls[-1].request.headers["authorization"].startswith("Basic ")
        with pytest.raises(RegistryError, match="HTTP 401"):
            await helm.ping("https://private.example.com")


@respx.mock
async def test_credentials_never_sent_over_http(monkeypatch):
    index = respx.get("http://charts.example.com/index.yaml").respond(200, text=INDEX)
    respx.get("http://public.example.com/index.yaml").respond(200, text=INDEX)
    raw = respx.get("http://git.example.com/org/repo/HEAD/app/Chart.yaml").respond(200, text="name: app\nversion: 1.0.0\n")
    async with httpx.AsyncClient() as http:
        helm = HelmClient(
            http,
            OCIClient(http, {"charts.example.com": ("u", "p")}),
            GitSettings(raw_url_templates={"git.example.com": "http://git.example.com/{owner}/{repo}/{ref}/{path}"}),
        )
        with pytest.raises(RegistryError, match="Helm repository of charts.example.com, which has credentials.*only https"):
            await helm.list_versions("http://charts.example.com", "app")
        # Without credentials, a plain http:// repository still works
        assert await helm.list_versions("http://public.example.com", "app") == ["1.1.0", "1.0.0"]
        assert (await helm.git_chart_metadata("https://git.example.com/org/repo", "HEAD", "app"))["version"] == "1.0.0"
        monkeypatch.setenv("GIT_TOKEN", "secret")
        with pytest.raises(RegistryError, match="raw URL template of git.example.com.*with a git token.*refused"):
            await helm.git_chart_metadata("https://git.example.com/org/repo", "v2", "app")
    assert not index.called
    assert "authorization" not in raw.calls[0].request.headers


@respx.mock
async def test_index_revalidated_between_scans():
    full = yaml.safe_load(INDEX)
    full["entries"]["app"][0]["description"] = "x" * 1000
    validators = {"ETag": '"v1"', "Last-Modified": "Sat, 24 Oct 2026 08:00:00 GMT"}
    route = respx.get("https://charts.example.com/index.yaml")
    route.side_effect = [
        httpx.Response(200, text=yaml.safe_dump(full), headers=validators),
        httpx.Response(304),
        httpx.Response(200, text=INDEX.replace("1.1.0", "1.2.0"), headers={"ETag": '"v2"'}),
    ]
    cache = IndexCache()
    async with httpx.AsyncClient() as http:
        for expected in (["1.1.0", "1.0.0"], ["1.1.0", "1.0.0"], ["1.2.0", "1.0.0"]):
            # A HelmClient per scan, the cache shared between them.
            helm = HelmClient(http, OCIClient(http), GitSettings(), cache)
            assert await helm.list_versions("https://charts.example.com", "app") == expected
    first, second, third = (call.request.headers for call in route.calls)
    assert "If-None-Match" not in first
    assert second["If-None-Match"] == '"v1"' and second["If-Modified-Since"] == "Sat, 24 Oct 2026 08:00:00 GMT"
    assert third["If-None-Match"] == '"v1"'
    # Only the versions and URLs are kept.
    assert cache.get("https://charts.example.com")[1]["entries"]["app"][0] == {"version": "1.2.0", "urls": ["app-1.2.0.tgz"]}


@respx.mock
async def test_index_without_validators_not_kept():
    route = respx.get("https://charts.example.com/index.yaml").respond(200, text=INDEX)
    cache = IndexCache()
    async with httpx.AsyncClient() as http:
        for _ in range(2):
            await HelmClient(http, OCIClient(http), GitSettings(), cache).list_versions("https://charts.example.com", "app")
    assert route.call_count == 2 and "If-None-Match" not in route.calls[1].request.headers
    assert cache.get("https://charts.example.com") is None


def test_chart_files_from_archive():
    data = _archive({"name": "app"}, {"values.yaml": {"redis": {"enabled": False}}, "values-prod.yaml": {"a": 1}})
    files = chart_files_from_archive(data, ("values-prod.yaml", "missing.yaml"))
    assert files.metadata == {"name": "app"} and files.values == {"redis": {"enabled": False}}
    assert list(files.files) == ["values-prod.yaml"] and yaml.safe_load(files.files["values-prod.yaml"]) == {"a": 1}
    assert chart_files_from_archive(_archive({"name": "app"})).values == {}  # no values.yaml


@respx.mock
async def test_chart_files_and_git_files():
    respx.get("https://charts.example.com/index.yaml").respond(200, text=INDEX)
    respx.get("https://charts.example.com/app-1.1.0.tgz").respond(
        200, content=_archive({"name": "app", "version": "1.1.0"}, {"values.yaml": {"x": True}})
    )
    raw = "https://raw.githubusercontent.com/o/r/main"
    respx.get(f"{raw}/apps/eso/values.yaml").respond(200, text="a: true\n")
    respx.get(f"{raw}/mon/values.yaml").respond(404)
    respx.get(f"{raw}/denied.yaml").respond(403)
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        assert (await helm.chart_files("https://charts.example.com", "app", "1.1.0")).values == {"x": True}
        assert await helm.git_file("https://github.com/o/r.git", "main", "/apps/eso/values.yaml") == "a: true\n"
        assert await helm.git_file("https://github.com/o/r.git", "main", "mon/values.yaml", missing_ok=True) is None
        assert await helm.git_chart_values("https://github.com/o/r.git", "main", "mon") == {}
        with pytest.raises(RegistryError, match="cannot read mon/values.yaml at main in https://github.com/o/r.git"):
            await helm.git_file("https://github.com/o/r.git", "main", "mon/values.yaml")
        with pytest.raises(RegistryError, match="403"):
            await helm.git_file("https://github.com/o/r.git", "main", "denied.yaml", missing_ok=True)


@respx.mock
async def test_git_token_file_reread_at_each_request(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_TOKEN", "from-env")
    token = tmp_path / "token"
    token.write_text("ghs_first\n")
    route = respx.get("https://raw.githubusercontent.com/o/r/HEAD/values.yaml").respond(200, text="a: 1\n")
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings(token_file=str(token)))
        await helm.git_file("https://github.com/o/r.git", "HEAD", "values.yaml")
        token.write_text("ghs_rotated\n")  # the kubelet refreshed the mounted Secret
        await helm.git_file("https://github.com/o/r.git", "HEAD", "values.yaml")
        token.unlink()  # unreadable: no token (the file wins over the env var), no crash
        await helm.git_file("https://github.com/o/r.git", "HEAD", "values.yaml")
    sent = [c.request.headers.get("authorization") for c in route.calls]
    assert sent == ["Bearer ghs_first", "Bearer ghs_rotated", None]


@respx.mock
async def test_release_date():
    from datetime import UTC, datetime

    index = (
        "entries:\n  app:\n"
        '  - version: 1.2.0\n    created: "2026-10-12T08:00:00.123456789Z"\n    urls: [app-1.2.0.tgz]\n'
        "  - version: 1.1.0\n    created: 2026-09-01T00:00:00Z\n    urls: [app-1.1.0.tgz]\n"
        "  - version: 1.0.0\n    urls: [app-1.0.0.tgz]\n"
    )
    respx.get("https://charts.example.com/index.yaml").respond(200, text=index)
    respx.get("https://ghcr.io/v2/org/charts/app/manifests/1.2.0").respond(
        200, json={"annotations": {"org.opencontainers.image.created": "2026-10-13T00:00:00Z"}}
    )
    async with httpx.AsyncClient() as http:
        helm = HelmClient(http, OCIClient(http), GitSettings())
        assert await helm.release_date("https://charts.example.com", "app", "1.2.0") == datetime(
            2026, 10, 12, 8, 0, 0, 123456, tzinfo=UTC
        )
        assert await helm.release_date("https://charts.example.com", "app", "1.1.0") == datetime(2026, 9, 1, tzinfo=UTC)
        assert await helm.release_date("https://charts.example.com", "app", "1.0.0") is None
        assert await helm.release_date("https://charts.example.com", "nope", "1.0.0") is None
        assert await helm.release_date("oci://ghcr.io/org/charts", "app", "1.2.0") == datetime(2026, 10, 13, tzinfo=UTC)


@respx.mock
async def test_git_token_per_host(monkeypatch, tmp_path):
    gh = respx.get("https://raw.githubusercontent.com/org/repo/HEAD/app/Chart.yaml").respond(200, text="name: app\n")
    gl = respx.get("https://gitlab.com/org/repo/-/raw/HEAD/app/Chart.yaml").respond(200, text="name: app\n")
    monkeypatch.setenv("GIT_TOKEN", "ghp_shared")
    (tmp_path / "gitlab").write_text("glpat_own\n")

    async def headers(git: GitSettings) -> tuple:
        async with httpx.AsyncClient() as http:
            helm = HelmClient(http, OCIClient(http), git)
            await helm.git_chart_metadata("https://github.com/org/repo", "", "app")
            await helm.git_chart_metadata("git@gitlab.com:org/repo.git", "", "app")
        return gh.calls[-1].request.headers.get("authorization"), gl.calls[-1].request.headers.get("authorization")

    # As before: the shared token goes to every host
    assert await headers(GitSettings()) == ("Bearer ghp_shared", "Bearer ghp_shared")
    assert GitSettings().shared_token_everywhere()
    # tokenHosts: only to the hosts it is for
    only_github = GitSettings(token_hosts=["github.com"])
    assert await headers(only_github) == ("Bearer ghp_shared", None)
    assert not only_github.shared_token_everywhere()
    # A token of its own for gitlab.com
    own = GitSettings(token_hosts=["github.com"], token_files={"gitlab.com": str(tmp_path / "gitlab")})
    assert await headers(own) == ("Bearer ghp_shared", "Bearer glpat_own")
    assert not GitSettings(token_files={"gitlab.com": str(tmp_path / "gitlab")}).shared_token_everywhere()
    # An unreadable file: no token rather than another one
    missing = GitSettings(token_hosts=["github.com"], token_files={"gitlab.com": str(tmp_path / "none")})
    assert await headers(missing) == ("Bearer ghp_shared", None)
    monkeypatch.delenv("GIT_TOKEN")
    assert not GitSettings().shared_token_everywhere()


def test_warning_when_the_git_token_goes_everywhere(monkeypatch, tmp_path, caplog):
    from kube_tower.config import load_settings

    monkeypatch.setenv("GIT_TOKEN", "ghp_shared")
    path = tmp_path / "config.yaml"
    path.write_text("{}\n")
    load_settings(str(path))
    assert "the git token is sent to every git host (github.com, gitlab.com)" in caplog.text
    caplog.clear()
    path.write_text("git: {tokenHosts: [github.com]}\n")
    assert load_settings(str(path)).git.token_hosts == ["github.com"]
    assert "every git host" not in caplog.text

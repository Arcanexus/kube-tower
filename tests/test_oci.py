import base64
import json

import httpx
import pytest
import respx

from kube_tower.registry.oci import OCIClient, RegistryError, load_docker_credentials, parse_docker_config, parse_image_ref


@pytest.mark.parametrize(
    "image,expected",
    [
        ("nginx", "docker.io/library/nginx:latest"),
        ("bitnami/redis:7.2", "docker.io/bitnami/redis:7.2"),
        ("ghcr.io/org/app:v1@sha256:abc", "ghcr.io/org/app:v1@sha256:abc"),
        ("localhost:5000/app", "localhost:5000/app:latest"),
        ("index.docker.io/library/busybox:1.36", "docker.io/library/busybox:1.36"),
        ("quay.io/prometheus/node-exporter@sha256:abc", "quay.io/prometheus/node-exporter@sha256:abc"),
    ],
)
def test_parse_image_ref(image, expected):
    assert str(parse_image_ref(image)) == expected


def test_load_docker_credentials(tmp_path):
    cfg = tmp_path / "config.json"
    auth = base64.b64encode(b"user:pass").decode()
    cfg.write_text(
        json.dumps({"auths": {"https://index.docker.io/v1/": {"auth": auth}, "ghcr.io": {"username": "u", "password": "p"}}})
    )
    assert load_docker_credentials(str(cfg)) == {"docker.io": ("user", "pass"), "ghcr.io": ("u", "p")}
    assert load_docker_credentials(str(tmp_path / "missing.json")) == {}


@respx.mock
async def test_list_tags_with_token_and_pagination():
    challenge = 'Bearer realm="https://auth.example.com/token",service="registry.example.com",scope="repository:app:pull"'
    tags = respx.get("https://registry.example.com/v2/app/tags/list?n=1000")
    tags.side_effect = [
        httpx.Response(401, headers={"www-authenticate": challenge}),
        httpx.Response(200, json={"tags": ["1.0"]}, headers={"link": '</v2/app/tags/list?n=1000&last=1.0>; rel="next"'}),
    ]
    respx.get("https://registry.example.com/v2/app/tags/list?n=1000&last=1.0").respond(200, json={"tags": ["1.1"]})
    token = respx.get("https://auth.example.com/token").respond(200, json={"token": "t0k"})
    async with httpx.AsyncClient() as http:
        assert await OCIClient(http).list_tags("registry.example.com", "app") == ["1.0", "1.1"]
    assert token.called
    assert tags.calls[-1].request.headers["authorization"] == "Bearer t0k"


@respx.mock
async def test_list_tags_warns_when_pages_are_cut(caplog):
    next_page = {"link": '</v2/app/tags/list?n=1000&last=1.0>; rel="next"'}
    respx.get("https://registry.example.com/v2/app/tags/list?n=1000").respond(200, json={"tags": ["1.0"]}, headers=next_page)
    async with httpx.AsyncClient() as http:
        assert await OCIClient(http, max_tag_pages=1).list_tags("registry.example.com", "app") == ["1.0"]
    assert "registry.example.com/app has more than 1 tags: only the first 1 pages were read" in caplog.text


@respx.mock
async def test_docker_hub_uses_api_host_and_digest():
    respx.head("https://registry-1.docker.io/v2/library/nginx/manifests/latest").respond(
        200, headers={"docker-content-digest": "sha256:123"}
    )
    async with httpx.AsyncClient() as http:
        assert await OCIClient(http).get_digest("docker.io", "library/nginx", "latest") == "sha256:123"


@respx.mock
async def test_platform_digests():
    base = "https://registry.example.com/v2/app/manifests"
    respx.get(f"{base}/sha256:index").respond(
        200, json={"manifests": [{"digest": "sha256:amd64", "platform": {"os": "linux"}}, {"digest": "sha256:arm64"}, {}]}
    )
    respx.get(f"{base}/sha256:single").respond(200, json={"config": {"digest": "sha256:c"}, "layers": []})
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http)
        assert await oci.get_platform_digests("registry.example.com", "app", "sha256:index") == {"sha256:amd64", "sha256:arm64"}
        assert await oci.get_platform_digests("registry.example.com", "app", "sha256:single") == set()


@respx.mock
async def test_registry_errors_and_basic_auth():
    respx.get("https://private.example.com/v2/app/tags/list?n=1000").mock(
        side_effect=[
            httpx.Response(401, headers={"www-authenticate": 'Basic realm="x"'}),
            httpx.Response(200, json={"tags": None}),
        ]
    )
    respx.get("https://denied.example.com/v2/app/tags/list?n=1000").respond(
        401, headers={"www-authenticate": 'Bearer realm="https://denied.example.com/token",service="x"'}
    )
    respx.get("https://denied.example.com/token").respond(403)
    respx.head("https://private.example.com/v2/app/manifests/missing").respond(404)
    respx.get("https://private.example.com/v2/app/blobs/sha256:x").respond(404)
    respx.get("https://private.example.com/v2/app/manifests/x").respond(404)
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http, {"private.example.com": ("u", "p")}, mirrors={"docker.io": "mirror.example.com"})
        assert await oci.list_tags("private.example.com", "app") == []
        assert oci._api_host("docker.io") == "mirror.example.com"
        with pytest.raises(
            RegistryError, match="cannot get a pull token for denied.example.com: HTTP 403 Forbidden - access denied"
        ):
            await oci.list_tags("denied.example.com", "app")
        with pytest.raises(RegistryError, match="cannot read the digest of private.example.com/app:missing"):
            await oci.get_digest("private.example.com", "app", "missing")
        with pytest.raises(RegistryError, match="cannot download private.example.com/app@sha256:x"):
            await oci.get_blob("private.example.com", "app", "sha256:x")
        with pytest.raises(RegistryError, match="cannot read the manifest of private.example.com/app:x"):
            await oci.get_manifest("private.example.com", "app", "x", "application/json")


@respx.mock
async def test_registry_redirect_authenticates_against_the_target():
    # registry.k8s.io redirects to a regional Artifact Registry, which asks for its own token
    respx.get("https://registry.k8s.io/v2/sig-storage/nfsplugin/tags/list?n=1000").respond(
        307,
        headers={"Location": "https://europe-docker.pkg.dev/v2/k8s-artifacts-prod/images/sig-storage/nfsplugin/tags/list?n=1000"},
    )
    target = respx.get("https://europe-docker.pkg.dev/v2/k8s-artifacts-prod/images/sig-storage/nfsplugin/tags/list?n=1000")
    target.side_effect = [
        httpx.Response(
            401,
            headers={
                "www-authenticate": 'Bearer realm="https://europe-docker.pkg.dev/v2/token",'
                'scope="repository:k8s-artifacts-prod/images/sig-storage/nfsplugin:pull"'
            },
        ),
        httpx.Response(200, json={"tags": ["v4.11.0", "v4.13.0"]}),
    ]
    token = respx.get("https://europe-docker.pkg.dev/v2/token").respond(200, json={"token": "t"})
    async with httpx.AsyncClient() as http:
        assert await OCIClient(http).list_tags("registry.k8s.io", "sig-storage/nfsplugin") == ["v4.11.0", "v4.13.0"]
    assert token.calls[0].request.url.params["scope"] == "repository:k8s-artifacts-prod/images/sig-storage/nfsplugin:pull"
    assert target.calls[1].request.headers["authorization"] == "Bearer t"


@respx.mock
async def test_too_many_redirects():
    respx.get("https://loop.example.com/v2/app/tags/list?n=1000").respond(
        302, headers={"Location": "https://loop.example.com/v2/app/tags/list?n=1000"}
    )
    async with httpx.AsyncClient() as http:
        with pytest.raises(RegistryError, match="too many redirects"):
            await OCIClient(http).list_tags("loop.example.com", "app")


@respx.mock
async def test_ping():
    respx.get("https://open.example.com/v2/").respond(200)
    challenge = 'Bearer realm="https://auth.example.com/token",service="bearer.example.com"'
    respx.get("https://bearer.example.com/v2/").respond(401, headers={"www-authenticate": challenge})
    token = respx.get("https://auth.example.com/token").respond(200, json={"token": "t"})
    basic = respx.get("https://basic.example.com/v2/")
    basic.side_effect = lambda request: httpx.Response(
        200 if "authorization" in request.headers else 401, headers={"www-authenticate": 'Basic realm="r"'}
    )
    respx.get("https://down.example.com/v2/").respond(503)
    async with httpx.AsyncClient() as http:
        client = OCIClient(http, {"bearer.example.com": ("u", "p"), "basic.example.com": ("u", "p")})
        assert await client.ping("open.example.com") == "answers anonymously"
        assert await client.ping("bearer.example.com") == "token obtained with credentials"
        assert "scope" not in token.calls[-1].request.url.params
        assert token.calls[-1].request.headers["authorization"].startswith("Basic ")
        assert await client.ping("bearer.example.com", "org/app") == "pull token for org/app obtained with credentials"
        assert token.calls[-1].request.url.params["scope"] == "repository:org/app:pull"
        assert await client.ping("basic.example.com") == "answers with credentials"
        with pytest.raises(RegistryError, match="requires credentials and none are configured"):
            await OCIClient(http).ping("basic.example.com")
        with pytest.raises(RegistryError, match="down.example.com refused the connection test: HTTP 503"):
            await client.ping("down.example.com")


CHALLENGE = 'Bearer realm="https://auth.example.com/token",service="registry.example.com"'


@respx.mock
async def test_refused_cached_token_is_renewed():
    """A token that expired during a long scan is replaced instead of being sent again."""
    tags = respx.get("https://registry.example.com/v2/app/tags/list?n=1000")
    tags.side_effect = lambda request: (
        httpx.Response(200, json={"tags": ["1.0"]})
        if request.headers.get("authorization") == "Bearer fresh"
        else httpx.Response(401, headers={"www-authenticate": CHALLENGE})
    )
    token = respx.get("https://auth.example.com/token").respond(200, json={"token": "fresh"})
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http)
        oci._tokens[("registry.example.com", "repository:app:pull")] = ("old", None)  # expired, no known lifetime
        assert await oci.list_tags("registry.example.com", "app") == ["1.0"]
        assert token.call_count == 1
        # The renewed token is cached: no new token request.
        assert await oci.list_tags("registry.example.com", "app") == ["1.0"]
    assert token.call_count == 1


@respx.mock
async def test_token_not_sent_after_its_lifetime(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("kube_tower.registry.oci.time.monotonic", lambda: now[0])
    tags = respx.get("https://registry.example.com/v2/app/tags/list?n=1000")
    tags.side_effect = lambda request: (
        httpx.Response(200, json={"tags": ["1.0"]})
        if "authorization" in request.headers
        else httpx.Response(401, headers={"www-authenticate": CHALLENGE})
    )
    token = respx.get("https://auth.example.com/token")
    token.side_effect = [
        httpx.Response(200, json={"token": "t1", "expires_in": 300}),
        httpx.Response(200, json={"token": "t2", "expires_in": 300}),
    ]
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http)
        await oci.list_tags("registry.example.com", "app")
        now[0] += 200  # still valid
        await oci.list_tags("registry.example.com", "app")
        assert tags.calls[-1].request.headers["authorization"] == "Bearer t1"
        now[0] += 80  # 280s: within the renewal margin, not sent
        await oci.list_tags("registry.example.com", "app")
    assert tags.calls[-1].request.headers["authorization"] == "Bearer t2"
    assert token.call_count == 2


@respx.mock
async def test_http_token_service_refused():
    challenge = 'Bearer realm="http://auth.example.com/token",service="registry.example.com"'
    respx.get("https://registry.example.com/v2/app/tags/list?n=1000").respond(401, headers={"www-authenticate": challenge})
    token = respx.get("http://auth.example.com/token").respond(200, json={"token": "t"})
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http, {"registry.example.com": ("user", "secret")})
        with pytest.raises(
            RegistryError, match=r"token service of registry.example.com uses http://auth.example.com/token: refused"
        ):
            await oci.list_tags("registry.example.com", "app")
    assert not token.called


@respx.mock
async def test_redirect_to_http_refused():
    respx.head("https://registry.example.com/v2/app/manifests/1.0").respond(
        307, headers={"location": "http://mirror.example.com/v2/app/manifests/1.0"}
    )
    plain = respx.head("http://mirror.example.com/v2/app/manifests/1.0").respond(200)
    async with httpx.AsyncClient() as http:
        with pytest.raises(RegistryError, match="redirect of registry.example.com/app uses http://mirror.example.com"):
            await OCIClient(http).get_digest("registry.example.com", "app", "1.0")
    assert not plain.called


@respx.mock
async def test_credentials_not_sent_to_another_host_after_redirect():
    """registry.example.com redirects to cdn.example.net: its credentials stay with it."""
    respx.get("https://registry.example.com/v2/app/tags/list?n=1000").respond(
        307, headers={"location": "https://cdn.example.net/v2/app/tags/list?n=1000"}
    )
    cdn = respx.get("https://cdn.example.net/v2/app/tags/list?n=1000")
    cdn.side_effect = lambda request: (
        httpx.Response(200, json={"tags": ["1.0"]})
        if "authorization" in request.headers
        else httpx.Response(401, headers={"www-authenticate": 'Bearer realm="https://cdn.example.net/token"'})
    )
    token = respx.get("https://cdn.example.net/token").respond(200, json={"token": "anon"})
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http, {"registry.example.com": ("user", "secret")})
        assert await oci.list_tags("registry.example.com", "app") == ["1.0"]
    assert "authorization" not in token.calls[0].request.headers  # anonymous token from the other host


@respx.mock
async def test_redirect_target_gets_its_own_credentials():
    respx.get("https://registry.example.com/v2/app/tags/list?n=1000").respond(
        307, headers={"location": "https://private.example.net/v2/app/tags/list?n=1000"}
    )
    target = respx.get("https://private.example.net/v2/app/tags/list?n=1000")
    target.side_effect = lambda request: (
        httpx.Response(200, json={"tags": ["2.0"]})
        if "authorization" in request.headers
        else httpx.Response(401, headers={"www-authenticate": 'Basic realm="private"'})
    )
    creds = {"registry.example.com": ("user", "secret"), "private.example.net": ("other", "pw")}
    async with httpx.AsyncClient() as http:
        assert await OCIClient(http, creds).list_tags("registry.example.com", "app") == ["2.0"]
        # Without credentials for the target, the registry's own are not sent to it
        calls_before = target.call_count
        with pytest.raises(RegistryError, match="401 Unauthorized - authentication required or refused by private.example.net"):
            await OCIClient(http, {"registry.example.com": ("user", "secret")}).list_tags("registry.example.com", "app")
    assert target.calls[1].request.headers["authorization"] == "Basic " + base64.b64encode(b"other:pw").decode()
    assert "authorization" not in target.calls[calls_before].request.headers


def test_docker_config_formats(tmp_path, caplog):
    cfg = tmp_path / "config.json"
    cfg.write_text(
        json.dumps(
            {
                "auths": {
                    "myacr.azurecr.io": {"identitytoken": "refresh"},
                    "Harbor.Example.com": {"auth": base64.b64encode(b"robot$ci:pw").decode()},
                    "empty.example.com": {},
                    "odd.example.com": "not an object",
                },
                "credsStore": "desktop",
            }
        )
    )
    assert load_docker_credentials(str(cfg)) == {
        "myacr.azurecr.io": ("00000000-0000-0000-0000-000000000000", "refresh"),
        "harbor.example.com": ("robot$ci", "pw"),
    }
    assert "credsStore/credHelpers are not supported" in caplog.text
    # The legacy .dockercfg format of kubernetes.io/dockercfg Secrets: the auths map itself
    assert parse_docker_config({"quay.io": {"auth": base64.b64encode(b"q:p").decode()}}) == {"quay.io": ("q", "p")}


@respx.mock
async def test_insecure_registry_falls_back_to_http():
    """registries.insecure: TLS not verified, plain http:// when https:// does not answer; no password over http://."""
    respx.get("https://registry.local:5000/v2/app/tags/list?n=1000").mock(side_effect=httpx.ConnectError("wrong version number"))
    plain = respx.get("http://registry.local:5000/v2/app/tags/list?n=1000")
    plain.side_effect = [
        httpx.Response(200, json={"tags": ["1.0"]}),
        httpx.Response(401, headers={"www-authenticate": 'Basic realm="registry"'}),
    ]
    respx.get("http://registry.local:5000/v2/").respond(401, headers={"www-authenticate": 'Basic realm="registry"'})
    async with httpx.AsyncClient() as http, httpx.AsyncClient() as insecure:
        oci = OCIClient(http, {"registry.local:5000": ("u", "p")}, insecure=["registry.local*"], insecure_http=insecure)
        assert oci.client_for("registry.local") is insecure and oci.client_for("ghcr.io") is http
        assert await oci.list_tags("registry.local:5000", "app") == ["1.0"]
        with pytest.raises(RegistryError, match="401"):
            await oci.list_tags("registry.local:5000", "app")
        assert "authorization" not in plain.calls[-1].request.headers
        with pytest.raises(RegistryError, match="asks for a password.*only https"):
            await oci.ping("registry.local:5000")

        # Hosts not listed in registries.insecure never fall back to http://
        respx.get("https://other.local/v2/app/tags/list?n=1000").mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(httpx.ConnectError):
            await oci.list_tags("other.local", "app")


@respx.mock
async def test_ping_insecure_anonymous_over_http():
    respx.get("https://registry.local/v2/").mock(side_effect=httpx.ConnectError("refused"))
    respx.get("http://registry.local/v2/").respond(200)
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http, insecure=["registry.local"])
        assert await oci.ping("registry.local") == "answers anonymously over plain http://"


@respx.mock
async def test_authentication_results_are_recorded():
    challenge = 'Bearer realm="https://{0}/token",service="{0}"'
    for host in ("good.example.com", "bad.example.com", "anon.example.com"):
        respx.get(f"https://{host}/v2/app/tags/list?n=1000").mock(
            side_effect=[httpx.Response(401, headers={"www-authenticate": challenge.format(host)}), httpx.Response(200, json={})]
        )
    respx.get("https://good.example.com/token").respond(200, json={"token": "t"})
    respx.get("https://bad.example.com/token").respond(401, json={"details": "incorrect username or password"})
    respx.get("https://anon.example.com/token").respond(200, json={"token": "t"})
    basic = 'Basic realm="x"'
    respx.get("https://basic.example.com/v2/app/tags/list?n=1000").mock(
        side_effect=[httpx.Response(401, headers={"www-authenticate": basic}), httpx.Response(200, json={})]
    )
    respx.get("https://wrong.example.com/v2/app/tags/list?n=1000").respond(401, headers={"www-authenticate": basic})
    credentials = {h: ("u", "p") for h in ("good.example.com", "bad.example.com", "basic.example.com", "wrong.example.com")}
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http, credentials)
        for host in ("good.example.com", "anon.example.com", "basic.example.com"):
            await oci.list_tags(host, "app")
        for host in ("bad.example.com", "wrong.example.com"):
            with pytest.raises(RegistryError):
                await oci.list_tags(host, "app")
    results = oci.auth_results
    assert results.get("good.example.com").ok and results.get("basic.example.com").ok
    assert results.get("anon.example.com") is None  # anonymous: says nothing about credentials
    bad = results.get("bad.example.com")
    assert not bad.ok and "bad.example.com refused the credentials: HTTP 401" in bad.message
    assert not results.get("wrong.example.com").ok


def test_parse_created():
    from datetime import UTC, datetime

    from kube_tower.registry.oci import parse_created

    assert parse_created("2024-10-01T12:34:56.123456789Z") == datetime(2024, 10, 1, 12, 34, 56, 123456, tzinfo=UTC)
    assert parse_created("2024-10-01T12:34:56") == datetime(2024, 10, 1, 12, 34, 56, tzinfo=UTC)
    # reproducible builds: no real date
    assert parse_created("1970-01-01T00:00:00Z") is None and parse_created("1980-01-01T00:00:01Z") is None
    assert parse_created("not a date") is None and parse_created(None) is None and parse_created(12) is None


@respx.mock
async def test_get_created():
    from datetime import UTC, datetime

    index = {
        "manifests": [
            {"digest": "sha256:att", "platform": {"os": "unknown", "architecture": "unknown"}},
            {"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}},
        ]
    }
    image = {"config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:cfg"}}
    respx.get("https://ghcr.io/v2/org/app/manifests/2.0").respond(200, json=index)
    respx.get("https://ghcr.io/v2/org/app/manifests/sha256:amd").respond(200, json=image)
    respx.get("https://ghcr.io/v2/org/app/blobs/sha256:cfg").respond(200, json={"created": "2026-10-12T08:00:00Z"})
    # annotated: no more request
    annotated = {"annotations": {"org.opencontainers.image.created": "2026-09-01T00:00:00Z"}, "layers": []}
    respx.get("https://quay.io/v2/org/app/manifests/1.0").respond(200, json=annotated)
    # a Helm chart without annotation: its config is the Chart.yaml
    chart = {"config": {"mediaType": "application/vnd.cncf.helm.config.v1+json", "digest": "sha256:chart"}}
    respx.get("https://ghcr.io/v2/org/charts/app/manifests/1.0.0").respond(200, json=chart)
    respx.get("https://quay.io/v2/org/empty/manifests/1.0").respond(200, json={"manifests": []})
    # Docker Hub: its web API, else the registry for private repositories
    respx.get("https://hub.docker.com/v2/repositories/library/nginx/tags/1.27").respond(
        200, json={"tag_last_pushed": "2026-08-15T10:00:00.123456Z"}
    )
    respx.get("https://hub.docker.com/v2/repositories/me/private/tags/1.0").respond(404)
    respx.get("https://registry-1.docker.io/v2/me/private/manifests/1.0").respond(200, json=annotated)
    async with httpx.AsyncClient() as http:
        oci = OCIClient(http)
        assert await oci.get_created("ghcr.io", "org/app", "2.0") == datetime(2026, 10, 12, 8, tzinfo=UTC)
        assert await oci.get_created("quay.io", "org/app", "1.0") == datetime(2026, 9, 1, tzinfo=UTC)
        assert await oci.get_created("ghcr.io", "org/charts/app", "1.0.0") is None
        assert await oci.get_created("quay.io", "org/empty", "1.0") is None
        assert (await oci.get_created("docker.io", "library/nginx", "1.27")).date().isoformat() == "2026-08-15"
        assert await oci.get_created("docker.io", "me/private", "1.0") == datetime(2026, 9, 1, tzinfo=UTC)

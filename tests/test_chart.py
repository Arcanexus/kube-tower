"""Helm chart rendering tests: run where helm is installed (the CI helm job), skipped otherwise."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from kube_tower.config import RoleSettings, load_settings

HELM = os.environ.get("HELM_BIN") or shutil.which("helm")
CHART = Path(__file__).parent.parent / "charts" / "kube-tower"

pytestmark = pytest.mark.skipif(HELM is None, reason="helm is not installed")


def render(tmp_path, values: dict, *args: str) -> dict[tuple[str, str], dict]:
    values_file = tmp_path / "values.yaml"
    values_file.write_text(yaml.safe_dump(values))
    out = subprocess.run(
        [HELM, "template", "kt", str(CHART), "-f", str(values_file), *args], check=True, capture_output=True, text=True
    ).stdout
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(out) if d}


def render_error(tmp_path, values: dict) -> str:
    values_file = tmp_path / "values.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run([HELM, "template", "kt", str(CHART), "-f", str(values_file)], capture_output=True, text=True)
    assert result.returncode != 0
    return result.stderr


def app_settings(tmp_path, docs):
    """The rendered config must be accepted by the application (unknown keys are rejected)."""
    path = tmp_path / "config.yaml"
    path.write_text(docs[("ConfigMap", "kt-kube-tower")]["data"]["config.yaml"])
    return load_settings(str(path))


def container(docs):
    return docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["spec"]["containers"][0]


def volumes(docs):
    return {v["name"]: v for v in docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["spec"]["volumes"]}


def test_defaults_create_no_secret(tmp_path):
    docs = render(tmp_path, {})
    assert not [k for k in docs if k[0] == "Secret"]
    assert app_settings(tmp_path, docs).clusters.secret_names == []
    assert "dockerconfig" not in volumes(docs)


def test_cluster_secrets_created_or_referenced(tmp_path):
    docs = render(
        tmp_path,
        {
            "clusters": [
                {"name": "prod", "server": "https://prod:6443", "config": {"bearerToken": "abc"}},
                {"name": "lab", "kubeconfig": "apiVersion: v1\nkind: Config\n"},
                {"existingSecret": "staging-cluster"},
            ],
            "config": {"clusters": {"secretNames": ["other", "staging-cluster"]}},
        },
    )
    prod = docs[("Secret", "kt-kube-tower-cluster-prod")]
    assert prod["metadata"]["labels"]["kube-tower.arcanexus.com/secret-type"] == "cluster"
    assert prod["stringData"] == {"name": "prod", "server": "https://prod:6443", "config": '{"bearerToken":"abc"}'}
    assert docs[("Secret", "kt-kube-tower-cluster-lab")]["stringData"]["kubeconfig"].startswith("apiVersion: v1")
    assert ("Secret", "kt-kube-tower-cluster-") not in docs
    assert len([k for k in docs if k[0] == "Secret"]) == 2

    # Every cluster Secret, created by the chart or not, is read by name: no list on secrets
    names = ["other", "staging-cluster", "kt-kube-tower-cluster-prod", "kt-kube-tower-cluster-lab"]
    settings = app_settings(tmp_path, docs)
    assert settings.clusters.secret_names == names and settings.clusters.list_secrets is False
    rules = docs[("Role", "kt-kube-tower-cluster-secrets")]["rules"]
    assert rules == [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": names, "verbs": ["get"]}]


def test_no_secret_access_by_default(tmp_path):
    docs = render(tmp_path, {})
    # Only the auth Secret of the login, on by default
    assert [k for k in docs if k[0] in ("Role", "RoleBinding")] == [
        ("Role", "kt-kube-tower-auth"),
        ("RoleBinding", "kt-kube-tower-auth"),
    ]
    docs = render(tmp_path, {"auth": {"enabled": False}})
    assert not [k for k in docs if k[0] in ("Role", "RoleBinding")]


def test_list_cluster_secrets(tmp_path):
    docs = render(tmp_path, {"config": {"clusters": {"listSecrets": True}}})
    assert docs[("Role", "kt-kube-tower-cluster-secrets")]["rules"] == [
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}
    ]
    assert ("RoleBinding", "kt-kube-tower-cluster-secrets") in docs
    assert app_settings(tmp_path, docs).clusters.list_secrets is True


def test_argocd_secrets_listed_or_read_by_name(tmp_path):
    docs = render(tmp_path, {"config": {"clusters": {"useArgocdSecrets": True}}})
    assert docs[("Role", "kt-kube-tower-argocd-clusters")]["rules"] == [
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}
    ]
    names = ["cluster-prod-123", "cluster-lab-456"]
    docs = render(tmp_path, {"config": {"clusters": {"useArgocdSecrets": True, "argocdSecretNames": names}}})
    assert docs[("Role", "kt-kube-tower-argocd-clusters")]["rules"] == [
        {"apiGroups": [""], "resources": ["secrets"], "resourceNames": names, "verbs": ["get"]}
    ]
    assert app_settings(tmp_path, docs).clusters.argocd_secret_names == names


def test_cluster_without_server_fails(tmp_path):
    assert "server or kubeconfig is required" in render_error(tmp_path, {"clusters": [{"name": "x"}]})
    assert "clusters[].name is required" in render_error(tmp_path, {"clusters": [{"server": "https://x"}]})


def test_registry_credentials_created_or_referenced(tmp_path):
    docs = render(
        tmp_path,
        {
            "registries": {
                "credentials": [
                    {"registry": "docker.io", "existingSecret": "dockerhub", "usernameKey": "username"},
                    {"registry": "ghcr.io", "existingSecret": "ghcr", "passwordKey": "token", "password": "ignored"},
                    {"registry": "quay.io", "username": "robot", "password": "s3cret", "passwordKey": "ignored"},
                ]
            }
        },
    )
    assert docs[("Secret", "kt-kube-tower-registry-2")]["stringData"] == {"password": "s3cret"}
    assert ("Secret", "kt-kube-tower-registry-1") not in docs
    vols = volumes(docs)
    assert [vols[f"registry-{i}"]["secret"]["secretName"] for i in range(3)] == ["dockerhub", "ghcr", "kt-kube-tower-registry-2"]

    creds = app_settings(tmp_path, docs).registries.credentials
    assert [(c.registry, c.username, c.username_file, c.password_file) for c in creds] == [
        ("docker.io", "", "/etc/kube-tower/registries/0/username", "/etc/kube-tower/registries/0/password"),
        ("ghcr.io", "", "", "/etc/kube-tower/registries/1/token"),
        ("quay.io", "robot", "", "/etc/kube-tower/registries/2/password"),
    ]


def test_registry_without_secret_fails(tmp_path):
    error = render_error(tmp_path, {"registries": {"credentials": [{"registry": "docker.io"}]}})
    assert "set existingSecret or password" in error


@pytest.mark.parametrize("content", [{"auths": {"ghcr.io": {"auth": "eA=="}}}, '{"auths": {"ghcr.io": {"auth": "eA=="}}}'])
def test_docker_config_created(tmp_path, content):
    docs = render(tmp_path, {"registries": {"dockerConfigJson": content}})
    secret = docs[("Secret", "kt-kube-tower-dockerconfig")]
    assert secret["type"] == "kubernetes.io/dockerconfigjson"
    assert yaml.safe_load(secret["stringData"][".dockerconfigjson"]) == {"auths": {"ghcr.io": {"auth": "eA=="}}}
    assert volumes(docs)["dockerconfig"]["secret"]["secretName"] == "kt-kube-tower-dockerconfig"


def test_docker_config_existing_secret_wins(tmp_path):
    docs = render(tmp_path, {"registries": {"existingSecret": "regcreds", "dockerConfigJson": {"auths": {}}}})
    assert ("Secret", "kt-kube-tower-dockerconfig") not in docs
    assert volumes(docs)["dockerconfig"]["secret"]["secretName"] == "regcreds"


@pytest.mark.parametrize(
    ("git", "secret", "key"),
    [
        ({"token": "ghp_x"}, "kt-kube-tower-git", "token"),
        ({"existingSecret": "git", "secretKey": "pat", "token": "x"}, "git", "pat"),
    ],
)
def test_git_token(tmp_path, git, secret, key):
    docs = render(tmp_path, {"git": git})
    assert (("Secret", "kt-kube-tower-git") in docs) == (secret == "kt-kube-tower-git")
    # Mounted as a file re-read at each request (a rotated token is picked up without a restart)
    assert volumes(docs)["git"]["secret"] == {"secretName": secret, "items": [{"key": key, "path": "token"}]}
    mounts = {m["name"]: m["mountPath"] for m in container(docs)["volumeMounts"]}
    assert mounts["git"] == "/etc/kube-tower/git"
    assert "GIT_TOKEN" not in {e["name"] for e in container(docs)["env"]}
    assert app_settings(tmp_path, docs).git.token_file == "/etc/kube-tower/git/token"


def test_no_git_token_no_volume(tmp_path):
    docs = render(tmp_path, {})
    assert "git" not in volumes(docs)
    assert app_settings(tmp_path, docs).git.token_file == ""


def test_git_token_per_host(tmp_path):
    git = {"token": "ghp_x", "tokenHosts": ["github.com"], "hosts": [{"host": "gitlab.com", "existingSecret": "gl"}]}
    docs = render(tmp_path, {"git": git})
    assert volumes(docs)["git-host-0"]["secret"] == {"secretName": "gl", "items": [{"key": "token", "path": "token"}]}
    mounts = {m["name"]: m["mountPath"] for m in container(docs)["volumeMounts"]}
    assert mounts["git-host-0"] == "/etc/kube-tower/git-hosts/0"
    settings = app_settings(tmp_path, docs).git
    assert settings.token_hosts == ["github.com"]
    assert settings.token_files == {"gitlab.com": "/etc/kube-tower/git-hosts/0/token"}
    assert "git.hosts[].existingSecret" in render_error(tmp_path, {"git": {"hosts": [{"host": "gitlab.com"}]}})
    assert "git.hosts[].host" in render_error(tmp_path, {"git": {"hosts": [{"existingSecret": "gl"}]}})


def test_credentials_change_restarts_pod(tmp_path):
    def checksum(token):
        docs = render(tmp_path, {"git": {"token": token}})
        return docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["metadata"]["annotations"]["checksum/credentials"]

    assert checksum("a") != checksum("b")


def test_probes(tmp_path):
    c = container(render(tmp_path, {}))
    for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
        assert c[probe]["httpGet"] == {"path": "/healthz", "port": "http"}
    assert c["startupProbe"]["failureThreshold"] * c["startupProbe"]["periodSeconds"] >= 300

    c = container(render(tmp_path, {"startupProbe": None, "livenessProbe": {"initialDelaySeconds": 30}}))
    assert "startupProbe" not in c
    assert c["livenessProbe"]["initialDelaySeconds"] == 30
    assert c["livenessProbe"]["periodSeconds"] == 20


def test_monitoring(tmp_path):
    assert not [k for k in render(tmp_path, {}) if k[0] == "ServiceMonitor" or k[1].endswith("-dashboard")]
    docs = render(
        tmp_path,
        {
            "serviceMonitor": {"enabled": True, "labels": {"release": "kps"}, "scrapeTimeout": "30s"},
            "grafanaDashboard": {"enabled": True, "namespace": "grafana", "annotations": {"grafana_folder": "Kubernetes"}},
        },
    )
    monitor = docs[("ServiceMonitor", "kt-kube-tower")]
    assert monitor["metadata"]["labels"]["release"] == "kps"
    assert monitor["spec"]["endpoints"][0]["honorLabels"] is True
    assert monitor["spec"]["endpoints"][0]["scrapeTimeout"] == "30s"
    dashboard = docs[("ConfigMap", "kt-kube-tower-dashboard")]
    assert dashboard["metadata"]["namespace"] == "grafana"
    assert dashboard["metadata"]["labels"]["grafana_dashboard"] == "1"
    assert dashboard["metadata"]["annotations"] == {"grafana_folder": "Kubernetes"}
    assert json.loads(dashboard["data"]["kube-tower.json"])["uid"] == "kube-tower"


def test_dashboard_sharing_format():
    """Exported "for sharing externally": grafana.com accepts it, the import form asks for the data source."""
    dashboard = json.loads((CHART / "dashboards" / "kube-tower.json").read_text())
    assert dashboard["id"] is None
    assert [(i["name"], i["type"], i["pluginId"]) for i in dashboard["__inputs"]] == [
        ("DS_PROMETHEUS", "datasource", "prometheus")
    ]
    requires = {(r["type"], r["id"]) for r in dashboard["__requires"]}
    assert {("grafana", "grafana"), ("datasource", "prometheus")} <= requires
    # The panels of the collapsed rows ("Tables · ...") are inside their row
    every = dashboard["panels"] + [q for p in dashboard["panels"] for q in p.get("panels", [])]
    panels = {p["type"] for p in every if p["type"] != "row"}
    assert panels == {r["id"] for r in dashboard["__requires"] if r["type"] == "panel"}
    variable = dashboard["templating"]["list"][0]
    assert (variable["type"], variable["current"]["value"]) == ("datasource", "${DS_PROMETHEUS}")
    sources = [p.get("datasource") for p in every] + [t.get("datasource") for p in every for t in p.get("targets", [])]
    assert all(s is None or s["uid"] == "${datasource}" for s in sources)


def test_dashboard_layout():
    """Graphs first, in open rows; the tables in collapsed rows below; no panel overlaps another."""
    dashboard = json.loads((CHART / "dashboards" / "kube-tower.json").read_text())
    rows = [p for p in dashboard["panels"] if p["type"] == "row"]
    opened = [p for p in dashboard["panels"] if p["type"] not in ("row", "table")]
    assert opened and not [p for p in dashboard["panels"] if p["type"] == "table"]  # no table in the open rows
    collapsed = [r for r in rows if r["collapsed"]]
    assert collapsed and all(r["title"].startswith("Tables") for r in collapsed)
    assert rows.index(collapsed[0]) == len(rows) - len(collapsed)  # after every open row
    assert all(q["type"] == "table" for r in collapsed for q in r["panels"])
    every = dashboard["panels"] + [q for r in collapsed for q in r["panels"]]
    cells = set()
    for p in every:
        g = p["gridPos"]
        assert g["x"] + g["w"] <= 24, p["title"]
        new = {(x, y) for x in range(g["x"], g["x"] + g["w"]) for y in range(g["y"], g["y"] + g["h"])}
        assert not cells & new, p["title"]
        cells |= new
    assert len({p["id"] for p in every}) == len(every)


def test_vulnerabilities_standalone_by_default(tmp_path):
    docs = render(tmp_path, {})
    settings = app_settings(tmp_path, docs).vulnerabilities
    assert settings.enabled and settings.trivy_operator and settings.trivy.server_url == ""
    assert settings.trivy.timeout == 600 and settings.trivy.rescan_interval == 86400
    assert volumes(docs)["trivy-cache"]["emptyDir"]["sizeLimit"] == "3Gi"
    assert {"name": "trivy-cache", "mountPath": settings.trivy.cache_dir} in container(docs)["volumeMounts"]
    assert not [k for k in docs if k[1] == "kt-kube-tower-trivy"]
    # The Trivy CLI is copied from the official image by an init container
    assert settings.trivy.binary == "/opt/trivy/bin/trivy"
    pod = docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["spec"]
    (init,) = pod["initContainers"]
    assert init["image"].split("@")[0] == "ghcr.io/aquasecurity/trivy:0.76.2"
    assert init["command"] == ["cp", "/usr/local/bin/trivy", "/opt/trivy/bin/trivy"]
    assert {"name": "trivy-bin", "mountPath": "/opt/trivy/bin", "readOnly": True} in container(docs)["volumeMounts"]
    assert volumes(docs)["trivy-bin"] == {"name": "trivy-bin", "emptyDir": {}}
    rules = docs[("ClusterRole", "kt-kube-tower")]["rules"]
    (trivy_rule,) = [r for r in rules if r.get("apiGroups") == ["aquasecurity.github.io"]]
    assert trivy_rule["verbs"] == ["get", "list"]
    assert {"vulnerabilityreports", "configauditreports", "exposedsecretreports", "clustercompliancereports"} <= set(
        trivy_rule["resources"]
    )


def test_trivy_server(tmp_path):
    docs = render(tmp_path, {"trivy": {"server": {"enabled": True}}})
    assert app_settings(tmp_path, docs).vulnerabilities.trivy.server_url == "http://kt-kube-tower-trivy:4954"
    server = docs[("Deployment", "kt-kube-tower-trivy")]
    service = docs[("Service", "kt-kube-tower-trivy")]
    labels = server["spec"]["template"]["metadata"]["labels"]
    assert server["spec"]["selector"]["matchLabels"] == labels == service["spec"]["selector"]
    # kube-tower's own Service and Deployment must not select the Trivy server pods
    kube_tower_selector = docs[("Service", "kt-kube-tower")]["spec"]["selector"]
    assert not kube_tower_selector.items() <= labels.items()
    assert docs[("Deployment", "kt-kube-tower")]["spec"]["selector"]["matchLabels"] == kube_tower_selector
    trivy = server["spec"]["template"]["spec"]["containers"][0]
    assert trivy["args"] == ["server", "--listen", "0.0.0.0:4954", "--cache-dir", "/cache"]
    assert (
        trivy["image"].split("@")[0] == "ghcr.io/aquasecurity/trivy:0.76.2" and trivy["securityContext"]["readOnlyRootFilesystem"]
    )
    assert "imagePullSecrets" not in server["spec"]["template"]["spec"]

    docs = render(
        tmp_path,
        {
            "trivy": {"server": {"enabled": True}},
            "config": {"vulnerabilities": {"trivy": {"serverUrl": "http://other:4954"}}},
            "imagePullSecrets": [{"name": "mirror"}],
        },
    )
    assert app_settings(tmp_path, docs).vulnerabilities.trivy.server_url == "http://other:4954"
    # A private trivy.image is pulled with the same secrets as kube-tower
    assert docs[("Deployment", "kt-kube-tower-trivy")]["spec"]["template"]["spec"]["imagePullSecrets"] == [{"name": "mirror"}]


@pytest.mark.parametrize(
    "values",
    [
        {"trivy": {"enabled": False}},  # e.g. linux/arm/v7 nodes: no official Trivy image
        {"config": {"vulnerabilities": {"enabled": False}}},
        {"config": {"vulnerabilities": {"trivy": {"enabled": False}}}},
    ],
)
def test_no_trivy_init_container(tmp_path, values):
    docs = render(tmp_path, values)
    assert "initContainers" not in docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["spec"]
    assert "trivy-bin" not in volumes(docs)
    assert app_settings(tmp_path, docs).vulnerabilities.trivy.binary == "trivy"


def test_trivy_images_and_custom_binary(tmp_path):
    values = {
        "trivy": {"image": {"tag": "0.76.1"}, "server": {"enabled": True, "image": {"repository": "mirror/trivy"}}},
        "config": {"vulnerabilities": {"trivy": {"binary": "/usr/bin/trivy"}}},
    }
    docs = render(tmp_path, values)
    assert docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["spec"]["initContainers"][0]["image"].endswith(":0.76.1")
    server = docs[("Deployment", "kt-kube-tower-trivy")]["spec"]["template"]["spec"]["containers"][0]
    assert server["image"] == "mirror/trivy:0.76.1"
    assert app_settings(tmp_path, docs).vulnerabilities.trivy.binary == "/usr/bin/trivy"


def test_exec_plugin_from_extra_init_container(tmp_path):
    docs = render(
        tmp_path,
        {
            "trivy": {"enabled": False},
            "config": {"clusters": {"execCommands": ["/opt/kube-tower/bin/kubelogin"]}},
            "extraInitContainers": [
                {"name": "kubelogin", "image": "plugins:1", "command": ["cp", "/kubelogin", "/opt/kube-tower/bin/"]}
            ],
            "extraEnv": [{"name": "AWS_REGION", "value": "eu-west-1"}],
            "extraVolumes": [{"name": "plugins", "emptyDir": {}}],
            "extraVolumeMounts": [{"name": "plugins", "mountPath": "/opt/kube-tower/bin", "readOnly": True}],
            "podLabels": {"azure.workload.identity/use": "true"},
        },
    )
    spec = docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["spec"]
    assert [c["name"] for c in spec["initContainers"]] == ["kubelogin"]
    assert {"name": "AWS_REGION", "value": "eu-west-1"} in container(docs)["env"]
    assert "plugins" in volumes(docs)
    assert {"name": "plugins", "mountPath": "/opt/kube-tower/bin", "readOnly": True} in container(docs)["volumeMounts"]
    assert app_settings(tmp_path, docs).clusters.exec_commands == ["/opt/kube-tower/bin/kubelogin"]
    labels = docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["metadata"]["labels"]
    assert labels["azure.workload.identity/use"] == "true" and "app.kubernetes.io/name" in labels


def test_extra_init_containers_after_trivy(tmp_path):
    docs = render(tmp_path, {"extraInitContainers": [{"name": "plugin", "image": "plugins:1"}]})
    names = [c["name"] for c in docs[("Deployment", "kt-kube-tower")]["spec"]["template"]["spec"]["initContainers"]]
    assert names == ["trivy", "plugin"]


def test_network_policies(tmp_path):
    assert not any(kind == "NetworkPolicy" for kind, _ in render(tmp_path, {}))  # optional
    docs = render(tmp_path, {"networkPolicy": {"enabled": True}})
    policy = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]
    assert policy["podSelector"]["matchLabels"] == docs[("Service", "kt-kube-tower")]["spec"]["selector"]
    assert policy["ingress"] == [
        {"ports": [{"port": "http", "protocol": "TCP"}]},
        {"ports": [{"port": "metrics", "protocol": "TCP"}]},
    ]
    dns, egress = policy["egress"]  # no Trivy server rule without the server
    assert {p["port"] for p in dns["ports"]} == {53} and "to" not in dns
    assert [p["port"] for p in egress["ports"]] == [443, 6443] and "to" not in egress
    assert ("NetworkPolicy", "kt-kube-tower-trivy") not in docs

    monitoring = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}}}
    docs = render(
        tmp_path,
        {
            "trivy": {"server": {"enabled": True}},
            "networkPolicy": {
                "enabled": True,
                "ingress": {"from": [monitoring]},
                "egress": {"to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}], "extra": [{"ports": [{"port": 5000}]}]},
            },
        },
    )
    policy = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]
    assert policy["ingress"][0]["from"] == [monitoring]
    _, egress, trivy, extra = policy["egress"]
    assert egress["to"] == [{"ipBlock": {"cidr": "10.0.0.0/8"}}] and extra == {"ports": [{"port": 5000}]}
    server_labels = docs[("Deployment", "kt-kube-tower-trivy")]["spec"]["template"]["metadata"]["labels"]
    assert trivy["to"] == [{"podSelector": {"matchLabels": server_labels}}] and trivy["ports"][0]["port"] == 4954
    server = docs[("NetworkPolicy", "kt-kube-tower-trivy")]["spec"]
    assert server["podSelector"]["matchLabels"] == server_labels
    assert server["ingress"][0]["from"] == [{"podSelector": {"matchLabels": policy["podSelector"]["matchLabels"]}}]
    assert server["egress"][1]["to"] == [{"ipBlock": {"cidr": "10.0.0.0/8"}}]


def test_cloud_registry_providers_need_no_secret(tmp_path):
    docs = render(
        tmp_path,
        {
            "registries": {
                "credentials": [
                    {"registry": "*.dkr.ecr.*.amazonaws.com", "provider": "aws"},
                    {"registry": "quay.io", "password": "s3cret"},
                    {"registry": "myacr.azurecr.io", "provider": "azure"},
                ]
            }
        },
    )
    assert not [k for k in docs if k[0] == "Secret" and k[1] != "kt-kube-tower-registry-1"]
    assert {"registry-1"} == {name for name in volumes(docs) if name.startswith("registry-")}
    creds = app_settings(tmp_path, docs).registries.credentials
    assert [(c.registry, c.provider, c.password_file) for c in creds] == [
        ("*.dkr.ecr.*.amazonaws.com", "aws", ""),
        ("quay.io", "static", "/etc/kube-tower/registries/1/password"),
        ("myacr.azurecr.io", "azure", ""),
    ]


@pytest.mark.parametrize(
    "ca,configmap,key",
    [
        ({"pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}, "kt-kube-tower-ca", "ca.crt"),
        ({"existingConfigMap": "corp-ca", "key": "root.pem"}, "corp-ca", "root.pem"),
    ],
)
def test_registry_ca(tmp_path, ca, configmap, key):
    docs = render(tmp_path, {"registries": {"ca": ca}})
    assert volumes(docs)["registry-ca"]["configMap"] == {"name": configmap, "items": [{"key": key, "path": "ca.crt"}]}
    assert {"name": "registry-ca", "mountPath": "/etc/kube-tower/ca", "readOnly": True} in container(docs)["volumeMounts"]
    assert app_settings(tmp_path, docs).registries.ca_file == "/etc/kube-tower/ca/ca.crt"
    if "pem" in ca:
        assert docs[("ConfigMap", "kt-kube-tower-ca")]["data"]["ca.crt"].startswith("-----BEGIN CERTIFICATE-----")
    else:
        assert ("ConfigMap", "kt-kube-tower-ca") not in docs


def test_image_pull_secrets_rbac(tmp_path):
    secrets_rule = {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
    assert secrets_rule not in render(tmp_path, {})[("ClusterRole", "kt-kube-tower")]["rules"]
    docs = render(tmp_path, {"config": {"registries": {"useImagePullSecrets": True, "insecure": ["registry.local:5000"]}}})
    assert secrets_rule in docs[("ClusterRole", "kt-kube-tower")]["rules"]
    settings = app_settings(tmp_path, docs).registries
    assert settings.use_image_pull_secrets and settings.insecure == ["registry.local:5000"] and settings.ca_file == ""


def test_chart_sources_rbac(tmp_path):
    list_secrets = {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}
    docs = render(tmp_path, {})
    rules = docs[("ClusterRole", "kt-kube-tower")]["rules"]
    assert list_secrets not in rules
    assert {"nonResourceURLs": ["/metrics"], "verbs": ["get"]} in rules  # deprecated APIs
    assert {"apiGroups": ["helm.toolkit.fluxcd.io"], "resources": ["helmreleases"], "verbs": ["get", "list"]} in rules
    helm = app_settings(tmp_path, docs).helm
    assert helm.flux and not helm.releases and helm.artifact_hub_url == "https://artifacthub.io"
    repos = {"ingress-nginx": "https://kubernetes.github.io/ingress-nginx"}
    docs = render(tmp_path, {"config": {"helm": {"releases": True, "repositories": repos}}})
    assert list_secrets in docs[("ClusterRole", "kt-kube-tower")]["rules"]
    helm = app_settings(tmp_path, docs).helm
    assert helm.releases and helm.repositories == repos


DISTRIBUTED = {"mode": "distributed", "redis": {"valkey": {"enabled": True}}}


def with_groups(groups):
    return {
        "mode": "distributed",
        "distributed": {"groups": groups},
        "redis": {"valkey": {"enabled": True}},
    }


def deployment(docs, group):
    return docs[("Deployment", f"kt-kube-tower-{group}")]["spec"]


def env(spec):
    return {e["name"]: e.get("value", e.get("valueFrom")) for e in spec["template"]["spec"]["containers"][0]["env"]}


def test_single_mode_is_one_pod_with_every_role(tmp_path):
    docs = render(tmp_path, {})
    assert [k for k in docs if k[0] == "Deployment"] == [("Deployment", "kt-kube-tower")]
    assert "KUBE_TOWER_ROLES" not in env(docs[("Deployment", "kt-kube-tower")]["spec"])
    assert ("Service", "kt-kube-tower-controller") not in docs
    assert not [k for k in docs if k[0] == "HorizontalPodAutoscaler" or k == ("Role", "kt-kube-tower-cluster-secrets")]
    assert app_settings(tmp_path, docs).internal.leader_election is False


def test_distributed_mode(tmp_path):
    docs = render(tmp_path, DISTRIBUTED | {"serviceMonitor": {"enabled": True}, "registries": {"ca": {"pem": "x"}}})
    assert sorted(k[1] for k in docs if k[0] == "Deployment") == [
        "kt-kube-tower-controller",
        "kt-kube-tower-trivy",
        "kt-kube-tower-ui",
        "kt-kube-tower-valkey",
        "kt-kube-tower-worker",
    ]
    roles = {g: env(deployment(docs, g))["KUBE_TOWER_ROLES"] for g in ("controller", "ui", "worker", "trivy")}
    assert roles == {"controller": "controller", "ui": "ui", "worker": "worker", "trivy": "trivy"}
    assert {g: deployment(docs, g)["replicas"] for g in roles} == {"controller": 2, "ui": 1, "worker": 2, "trivy": 1}
    assert not [k for k in docs if k[0] == "Secret"]  # no token: the pods only know Valkey
    for group in roles:
        spec = deployment(docs, group)
        assert spec["selector"]["matchLabels"]["app.kubernetes.io/component"] == group
        assert spec["template"]["metadata"]["labels"][f"kube-tower.arcanexus.com/{group}"] == "true"
        # every pod talks through Valkey, under the keys of this release, and never calls the controller
        assert "KUBE_TOWER_CONTROLLER_URL" not in env(spec) and "KUBE_TOWER_INTERNAL_TOKEN" not in env(spec)
        assert env(spec)["KUBE_TOWER_REDIS_URL"] == "redis://kt-kube-tower-valkey:6379/0"
        assert env(spec)["KUBE_TOWER_REDIS_KEY_PREFIX"] == "kt-kube-tower"

    assert deployment(docs, "controller")["strategy"]["rollingUpdate"] == {"maxUnavailable": 1, "maxSurge": 0}
    assert "strategy" not in deployment(docs, "ui")
    controller = deployment(docs, "controller")["template"]["spec"]
    assert controller["containers"][0]["readinessProbe"]["httpGet"]["path"] == "/healthz"
    assert {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}} in controller["containers"][0]["env"]
    assert controller["containers"][0]["ports"] == [
        {"name": "http", "containerPort": 8080},
        {"name": "metrics", "containerPort": 9090},
    ]
    # The ui pods reach no Kubernetes API nor registry: no token, no credentials
    ui = deployment(docs, "ui")["template"]["spec"]
    assert ui["automountServiceAccountToken"] is False
    assert ui["containers"][0]["readinessProbe"]["httpGet"]["path"] == "/healthz"
    assert {m["name"] for m in ui["containers"][0]["volumeMounts"]} == {"config", "tmp", "auth", "redis-password"}
    # The Trivy CLI and its cache in the trivy pod only
    trivy = deployment(docs, "trivy")["template"]["spec"]
    assert [c["name"] for c in trivy["initContainers"]] == ["trivy"]
    assert "initContainers" not in deployment(docs, "worker")["template"]["spec"]
    assert "trivy-cache" not in {v["name"] for v in deployment(docs, "worker")["template"]["spec"]["volumes"]}
    assert "registry-ca" in {v["name"] for v in deployment(docs, "worker")["template"]["spec"]["volumes"]}

    # The UI Service reaches the ui pods, the controller one the active controller (its /metrics)
    assert docs[("Service", "kt-kube-tower")]["spec"]["selector"]["kube-tower.arcanexus.com/ui"] == "true"
    active = docs[("Service", "kt-kube-tower-controller")]["spec"]
    assert active["selector"]["kube-tower.arcanexus.com/active-controller"] == "true"
    assert [p["port"] for p in active["ports"]] == [8080, 9090]
    monitored = docs[("ServiceMonitor", "kt-kube-tower")]["spec"]["selector"]["matchLabels"]
    assert monitored["app.kubernetes.io/component"] == "controller"
    lease = docs[("Role", "kt-kube-tower-leader-election")]["rules"]
    assert lease[1]["resourceNames"] == ["kt-kube-tower-controller"] and lease[1]["verbs"] == ["get", "update"]
    assert lease[2] == {"apiGroups": [""], "resources": ["pods"], "verbs": ["patch"]}

    settings = app_settings(tmp_path, docs)
    assert settings.internal.leader_election is True and settings.internal.lease_name == "kt-kube-tower-controller"
    assert settings.internal.label_pod is True


def test_distributed_groups(tmp_path):
    autoscaling = {"enabled": True, "maxReplicas": 6}
    docs = render(
        tmp_path,
        DISTRIBUTED
        | {
            "distributed": {
                "groups": {
                    # controller and ui together, trivy with more replicas and autoscaling (ignored)
                    "controller": {"roles": ["controller", "ui"], "replicas": 3},
                    "ui": None,
                    "worker": {"autoscaling": autoscaling},
                    "trivy": {"replicas": 4, "autoscaling": autoscaling},
                },
            }
        },
    )
    groups = ("controller", "trivy", "valkey", "worker")
    assert sorted(k[1] for k in docs if k[0] == "Deployment") == [f"kt-kube-tower-{g}" for g in groups]
    assert not [k for k in docs if k[0] == "Secret"]
    controller = env(deployment(docs, "controller"))
    assert controller["KUBE_TOWER_ROLES"] == "controller,ui"
    # A standby controller with the UI shows no inventory: the UI Service must skip it
    probe = deployment(docs, "controller")["template"]["spec"]["containers"][0]["readinessProbe"]
    assert probe["httpGet"]["path"] == "/leaderz"
    assert deployment(docs, "controller")["replicas"] == 3
    assert deployment(docs, "trivy")["replicas"] == 1
    assert "replicas" not in deployment(docs, "worker")
    hpa = docs[("HorizontalPodAutoscaler", "kt-kube-tower-worker")]["spec"]
    assert hpa["scaleTargetRef"]["name"] == "kt-kube-tower-worker" and hpa["maxReplicas"] == 6 and hpa["minReplicas"] == 1
    # Damped: a page load or a pod start does not add pods, one pod more per minute at most
    assert hpa["behavior"]["scaleUp"] == {
        "stabilizationWindowSeconds": 120,
        "policies": [{"type": "Pods", "value": 1, "periodSeconds": 60}],
    }
    assert hpa["behavior"]["scaleDown"] == {"stabilizationWindowSeconds": 300}
    assert [k for k in docs if k[0] == "HorizontalPodAutoscaler"] == [("HorizontalPodAutoscaler", "kt-kube-tower-worker")]


@pytest.mark.parametrize(
    ("values", "error"),
    [
        ({"mode": "multi"}, 'mode: "multi" is not single or distributed'),
        ({"mode": "distributed"}, "set redis.valkey.enabled=true or redis.url"),
        (with_groups({"trivy": None}), "runs the trivy role"),
        (with_groups({"ui": {"roles": ["ui", "controller"]}}), "the controller role must run in one group"),
        (with_groups({"ui": {"roles": ["web"]}}), 'unknown role "web"'),
        (with_groups({"web": {"replicas": 2}}), "web.roles is required"),
    ],
)
def test_distributed_mode_errors(tmp_path, values, error):
    assert error in render_error(tmp_path, values)


def test_valkey(tmp_path):
    docs = render(tmp_path, {"redis": {"valkey": {"enabled": True}, "password": "pw"}, "networkPolicy": {"enabled": True}})
    pod = env(docs[("Deployment", "kt-kube-tower")]["spec"])
    assert pod["KUBE_TOWER_REDIS_URL"] == "redis://kt-kube-tower-valkey:6379/0"
    assert pod["KUBE_TOWER_REDIS_PASSWORD"] == {"secretKeyRef": {"name": "kt-kube-tower-redis", "key": "password"}}
    valkey = docs[("Deployment", "kt-kube-tower-valkey")]["spec"]["template"]["spec"]
    assert valkey["containers"][0]["args"][-2:] == ["--requirepass", "$(VALKEY_PASSWORD)"]
    assert valkey["automountServiceAccountToken"] is False
    assert docs[("Service", "kt-kube-tower-valkey")]["spec"]["ports"][0]["port"] == 6379
    ingress = docs[("NetworkPolicy", "kt-kube-tower-valkey")]["spec"]["ingress"][0]
    assert ingress["from"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "kube-tower"
    egress = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]["egress"]
    assert {"port": 6379, "protocol": "TCP"} in egress[-1]["ports"]


def test_valkey_persistence(tmp_path):
    docs = render(tmp_path, {"redis": {"valkey": {"enabled": True}}})
    deploy = docs[("Deployment", "kt-kube-tower-valkey")]["spec"]
    args = deploy["template"]["spec"]["containers"][0]["args"]
    assert args[args.index("--appendonly") + 1] == "yes" and "everysec" in args
    assert deploy["template"]["spec"]["volumes"][0] == {"name": "data", "emptyDir": {}}
    assert "strategy" not in deploy and ("PersistentVolumeClaim", "kt-kube-tower-valkey") not in docs

    persistence = {"enabled": True, "size": "2Gi", "storageClass": "nfs"}
    docs = render(tmp_path, {"redis": {"valkey": {"enabled": True, "persistence": persistence}}})
    deploy = docs[("Deployment", "kt-kube-tower-valkey")]["spec"]
    assert deploy["strategy"] == {"type": "Recreate"}
    assert deploy["template"]["spec"]["volumes"][0]["persistentVolumeClaim"] == {"claimName": "kt-kube-tower-valkey"}
    claim = docs[("PersistentVolumeClaim", "kt-kube-tower-valkey")]
    assert claim["spec"]["storageClassName"] == "nfs" and claim["spec"]["resources"]["requests"]["storage"] == "2Gi"
    assert claim["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"

    assert "initContainers" not in deploy["template"]["spec"]

    persistence = {"enabled": True, "storageClass": "nfs", "volumePermissions": {"enabled": True}}
    docs = render(tmp_path, {"redis": {"valkey": {"enabled": True, "persistence": persistence}}})
    init = docs[("Deployment", "kt-kube-tower-valkey")]["spec"]["template"]["spec"]["initContainers"][0]
    assert init["command"][-1] == "chown -R 10001:10001 /data && chmod u+rwx /data"
    assert init["securityContext"]["runAsUser"] == 0 and init["securityContext"]["capabilities"]["add"] == ["CHOWN", "FOWNER"]
    assert init["volumeMounts"] == [{"name": "data", "mountPath": "/data"}]

    persistence = {"enabled": True, "existingClaim": "valkey-data"}
    docs = render(tmp_path, {"redis": {"valkey": {"enabled": True, "appendonly": False, "persistence": persistence}}})
    spec = docs[("Deployment", "kt-kube-tower-valkey")]["spec"]["template"]["spec"]
    assert spec["volumes"][0]["persistentVolumeClaim"] == {"claimName": "valkey-data"}
    args = spec["containers"][0]["args"]
    assert args[args.index("--appendonly") + 1] == "no" and "everysec" not in args
    assert ("PersistentVolumeClaim", "kt-kube-tower-valkey") not in docs


def test_existing_redis_in_distributed_mode(tmp_path):
    docs = render(
        tmp_path,
        DISTRIBUTED
        | {
            "redis": {"url": "rediss://redis.example:6380/1", "existingSecret": "redis", "passwordKey": "pass", "keyPrefix": "kt"}
        },
    )
    assert ("Deployment", "kt-kube-tower-valkey") not in docs
    controller = env(deployment(docs, "controller"))
    assert controller["KUBE_TOWER_REDIS_URL"] == "rediss://redis.example:6380/1"
    assert controller["KUBE_TOWER_REDIS_PASSWORD"] == {"secretKeyRef": {"name": "redis", "key": "pass"}}
    worker = env(deployment(docs, "worker"))  # every pod talks through it
    assert worker["KUBE_TOWER_REDIS_URL"] == "rediss://redis.example:6380/1" and worker["KUBE_TOWER_REDIS_KEY_PREFIX"] == "kt"
    assert worker["KUBE_TOWER_REDIS_PASSWORD"] == {"secretKeyRef": {"name": "redis", "key": "pass"}}
    render(tmp_path, {"redis": {"url": "redis://r:6379/0"}})  # no password


def test_distributed_network_policy(tmp_path):
    docs = render(tmp_path, DISTRIBUTED | {"networkPolicy": {"enabled": True}})
    spec = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]
    assert spec["ingress"] == [
        {"ports": [{"port": "http", "protocol": "TCP"}]},
        {"ports": [{"port": "metrics", "protocol": "TCP"}]},
    ]  # no internal port
    assert not any({"port": 8081, "protocol": "TCP"} in rule.get("ports", []) for rule in spec["egress"])
    assert {"port": 6379, "protocol": "TCP"} in spec["egress"][-1]["ports"]  # every pod reaches Valkey


def test_the_internal_api_values_of_rc3_are_ignored(tmp_path):
    values = DISTRIBUTED | {"distributed": {"internal": {"existingSecret": "kube-tower-internal"}}}
    docs = render(tmp_path, values)
    assert not [k for k in docs if k[0] == "Secret"] and ("Service", "kt-kube-tower-internal") not in docs


def test_auth_on_by_default(tmp_path):
    docs = render(tmp_path, {})
    settings = app_settings(tmp_path, docs).auth
    assert settings.enabled and settings.admin and settings.anonymous_role == ""
    assert ("Role", "kt-kube-tower-auth") in docs and "auth" in volumes(docs)


def test_auth_off(tmp_path):
    docs = render(tmp_path, {"auth": {"enabled": False}})
    assert "auth" not in yaml.safe_load(docs[("ConfigMap", "kt-kube-tower")]["data"]["config.yaml"])
    assert ("Role", "kt-kube-tower-auth") not in docs and "auth" not in volumes(docs)


def test_auth(tmp_path):
    users = [
        {"name": "alice", "existingSecret": "alice-pw"},
        {"name": "ops", "role": "admin", "existingSecret": "ops", "passwordKey": "pw"},
        {"name": "bob", "role": "team-prod", "existingSecret": "bob"},
    ]
    roles = {"team-prod": {"permissions": ["rescan", "connectivity"], "clusters": ["prod-*"]}}
    values = {"enabled": True, "users": users, "roles": roles, "anonymousRole": "readonly", "sessionDuration": "8h"}
    docs = render(tmp_path, {"auth": values})
    settings = app_settings(tmp_path, docs).auth
    assert settings.roles == {"team-prod": RoleSettings(["rescan", "connectivity"], ["prod-*"])}
    assert (
        settings.enabled
        and settings.admin
        and settings.anonymous_role == "readonly"
        and settings.metrics_public
        and not settings.summary_public
    )
    assert settings.session_duration == 8 * 3600
    assert (settings.secret_name, settings.secret_dir) == ("kt-kube-tower-auth", "/etc/kube-tower/auth")
    assert [(u.name, u.role, u.password_file) for u in settings.users] == [
        ("alice", "readonly", "/etc/kube-tower/users/0/password"),
        ("ops", "admin", "/etc/kube-tower/users/1/pw"),
        ("bob", "team-prod", "/etc/kube-tower/users/2/password"),
    ]
    # The auth Secret is created by kube-tower (kept on upgrades and ArgoCD syncs), mounted once it exists
    assert not [k for k in docs if k[0] == "Secret"]
    assert volumes(docs)["auth"]["secret"] == {"secretName": "kt-kube-tower-auth", "optional": True}
    assert volumes(docs)["user-1"]["secret"] == {"secretName": "ops"}
    mounts = {m["name"]: m["mountPath"] for m in container(docs)["volumeMounts"]}
    assert mounts["auth"] == "/etc/kube-tower/auth" and mounts["user-0"] == "/etc/kube-tower/users/0"
    rules = docs[("Role", "kt-kube-tower-auth")]["rules"]
    assert rules == [
        {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["kt-kube-tower-auth"], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]},
    ]
    assert docs[("RoleBinding", "kt-kube-tower-auth")]["roleRef"]["name"] == "kt-kube-tower-auth"

    # A Secret of your own (ExternalSecret...): read only, never created
    docs = render(
        tmp_path, {"auth": {"enabled": True, "existingSecret": "my-auth", "admin": False, "users": users, "roles": roles}}
    )
    assert app_settings(tmp_path, docs).auth.secret_name == "my-auth"
    assert docs[("Role", "kt-kube-tower-auth")]["rules"] == [
        {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["my-auth"], "verbs": ["get"]}
    ]
    assert "auth.users[0].existingSecret is required" in render_error(
        tmp_path, {"auth": {"enabled": True, "users": [{"name": "x"}]}}
    )


def test_auth_api_keys(tmp_path):
    keys = [
        {"name": "homepage", "existingSecret": "kt-homepage"},
        {"name": "ci", "role": "admin", "existingSecret": "kt-ci", "key": "token", "expires": "2027-06-30"},
    ]
    docs = render(tmp_path, {"auth": {"enabled": True, "apiKeys": keys, "summaryPublic": True}})
    settings = app_settings(tmp_path, docs).auth
    assert settings.summary_public
    assert [(k.name, k.role, k.key_file, k.expires) for k in settings.api_keys] == [
        ("homepage", "readonly", "/etc/kube-tower/api-keys/0/apiKey", ""),
        ("ci", "admin", "/etc/kube-tower/api-keys/1/token", "2027-06-30"),
    ]
    assert volumes(docs)["api-key-1"]["secret"] == {"secretName": "kt-ci"}
    mounts = {m["name"]: m["mountPath"] for m in container(docs)["volumeMounts"]}
    assert mounts["api-key-0"] == "/etc/kube-tower/api-keys/0"
    assert "auth.apiKeys[0].existingSecret is required" in render_error(
        tmp_path, {"auth": {"enabled": True, "apiKeys": [{"name": "x"}]}}
    )


def test_mcp(tmp_path):
    assert "mcp" not in yaml.safe_load(render(tmp_path, {})[("ConfigMap", "kt-kube-tower")]["data"]["config.yaml"])
    values = {"mcp": {"enabled": True, "actions": False, "oauth": {"redirectUris": ["https://claude.ai/*"]}}}
    assert "auth.url is required with mcp.oauth.enabled" in render_error(tmp_path, values)
    docs = render(tmp_path, values | {"auth": {"url": "https://kt.example.com/"}})
    settings = app_settings(tmp_path, docs)
    assert settings.mcp.enabled and not settings.mcp.actions and settings.auth.url == "https://kt.example.com/"
    assert settings.mcp.oauth.redirect_uris == ["https://claude.ai/*"] and settings.mcp.oauth.access_token_duration == 3600
    # API keys only: no URL needed
    docs = render(tmp_path, {"mcp": {"enabled": True, "oauth": {"enabled": False}}})
    assert not app_settings(tmp_path, docs).mcp.oauth.enabled


def test_auth_in_distributed_mode(tmp_path):
    docs = render(tmp_path, DISTRIBUTED | {"auth": {"enabled": True}})
    # Only the ui pods check the logins; the controller creates the Secret
    for group, mounted in (("ui", True), ("controller", False), ("worker", False), ("trivy", False)):
        spec = deployment(docs, group)["template"]["spec"]
        assert ("auth" in {v["name"] for v in spec["volumes"]}) is mounted, group
    assert ("Role", "kt-kube-tower-auth") in docs


def test_auth_oidc(tmp_path, monkeypatch):
    oidc = {
        "name": "Authentik",
        "issuer": "https://auth.example.com/application/o/kube-tower/",
        "existingSecret": "kt-oidc",
        "adminGroups": ["ops"],
        "roleGroups": {"team-prod": ["k8s-prod"]},
    }
    roles = {"team-prod": {"permissions": ["rescan"]}}
    docs = render(
        tmp_path, {"auth": {"enabled": True, "admin": False, "url": "https://kt.example.com/", "roles": roles, "oidc": oidc}}
    )
    # The client id and the client secret both come from the Secret
    variables = env(docs[("Deployment", "kt-kube-tower")]["spec"])
    assert variables["KUBE_TOWER_OIDC_CLIENT_ID"] == {"secretKeyRef": {"name": "kt-oidc", "key": "clientId"}}
    assert variables["KUBE_TOWER_OIDC_CLIENT_SECRET"] == {"secretKeyRef": {"name": "kt-oidc", "key": "clientSecret"}}
    config = yaml.safe_load(docs[("ConfigMap", "kt-kube-tower")]["data"]["config.yaml"])["auth"]["oidc"]
    assert "existingSecret" not in config and "clientIdKey" not in config and config["clientId"] == ""
    monkeypatch.setenv("KUBE_TOWER_OIDC_CLIENT_ID", "kube-tower")  # as the pod gets it from the Secret
    auth = app_settings(tmp_path, docs).auth
    assert auth.url == "https://kt.example.com/" and not auth.admin and auth.oidc.client_id == "kube-tower"
    assert auth.oidc.role_groups == {"team-prod": ["k8s-prod"]} and auth.permissions(["team-prod"]) == {"rescan"}
    assert (auth.oidc.name, auth.oidc.issuer, auth.oidc.client_id_env) == (
        "Authentik",
        oidc["issuer"],
        "KUBE_TOWER_OIDC_CLIENT_ID",
    )
    assert auth.oidc.admin_groups == ["ops"] and auth.oidc.default_role == "readonly" and auth.oidc.groups_claim == "groups"
    assert "auth.url is required" in render_error(tmp_path, {"auth": {"enabled": True, "oidc": oidc}})
    assert "auth.oidc.existingSecret is required" in render_error(
        tmp_path, {"auth": {"enabled": True, "url": "https://kt.example.com/", "oidc": {"issuer": oidc["issuer"]}}}
    )

    # Other keys; the client id in the values; clientSecret.existingSecret of 1.1.0-rc.1
    keys = oidc | {"clientIdKey": "id", "clientSecretKey": "secret"}
    variables = env(
        render(tmp_path, {"auth": {"url": "https://kt.example.com/", "oidc": keys}})[("Deployment", "kt-kube-tower")]["spec"]
    )
    assert variables["KUBE_TOWER_OIDC_CLIENT_ID"]["secretKeyRef"]["key"] == "id"
    assert variables["KUBE_TOWER_OIDC_CLIENT_SECRET"]["secretKeyRef"]["key"] == "secret"
    old = {"issuer": oidc["issuer"], "clientId": "kube-tower", "clientSecret": {"existingSecret": "kt-oidc", "key": "s"}}
    monkeypatch.delenv("KUBE_TOWER_OIDC_CLIENT_ID")
    docs = render(tmp_path, {"auth": {"url": "https://kt.example.com/", "oidc": old}})
    variables = env(docs[("Deployment", "kt-kube-tower")]["spec"])
    assert "KUBE_TOWER_OIDC_CLIENT_ID" not in variables
    assert variables["KUBE_TOWER_OIDC_CLIENT_SECRET"] == {"secretKeyRef": {"name": "kt-oidc", "key": "s"}}
    assert app_settings(tmp_path, docs).auth.oidc.client_id == "kube-tower"

    # Distributed: the client id on every pod (each checks the configuration), the secret on the ui pods only
    values = {"auth": {"url": "https://kt.example.com/", "oidc": oidc}} | DISTRIBUTED
    docs = render(tmp_path, values)
    controller, ui = (env(deployment(docs, role)) for role in ("controller", "ui"))
    assert "KUBE_TOWER_OIDC_CLIENT_ID" in controller and "KUBE_TOWER_OIDC_CLIENT_SECRET" not in controller
    assert "KUBE_TOWER_OIDC_CLIENT_SECRET" in ui
    # No issuer: no SSO in the config
    docs = render(tmp_path, {"auth": {"enabled": True, "url": "https://kt.example.com/"}})
    assert app_settings(tmp_path, docs).auth.oidc.issuer == ""


def test_dex(tmp_path):
    connectors = [{"type": "github", "id": "github", "name": "GitHub", "config": {"clientSecret": "$GITHUB_CLIENT_SECRET"}}]
    values = {
        "auth": {"enabled": True, "url": "https://kt.example.com/tools/", "oidc": {"adminGroups": ["my-org:ops"]}},
        "dex": {"enabled": True, "connectors": connectors, "envFrom": [{"secretRef": {"name": "dex-github"}}]},
        "networkPolicy": {"enabled": True},
    }
    docs = render(tmp_path, values)
    auth = app_settings(tmp_path, docs).auth
    # kube-tower serves Dex on <url>api/dex and is its OIDC client, reaching it through its Service
    assert auth.dex_url == "http://kt-kube-tower-dex:5556"
    assert auth.oidc.issuer == "https://kt.example.com/tools/api/dex" and auth.oidc.name == "Dex"
    assert auth.oidc.provider_url == "http://kt-kube-tower-dex:5556/tools/api/dex"
    assert auth.oidc.client_id == "kube-tower" and auth.oidc.client_secret_file == "/etc/kube-tower/auth/dex.clientSecret"
    assert auth.oidc.admin_groups == ["my-org:ops"]

    config = yaml.safe_load(docs[("Secret", "kt-kube-tower-dex")]["stringData"]["config.yaml"])
    assert config["issuer"] == "https://kt.example.com/tools/api/dex" and config["storage"] == {"type": "memory"}
    assert config["connectors"] == connectors
    assert config["staticClients"] == [
        {
            "id": "kube-tower",
            "name": "kube-tower",
            "secretEnv": "KUBE_TOWER_DEX_CLIENT_SECRET",
            "redirectURIs": ["https://kt.example.com/tools/auth/callback"],
        }
    ]
    dex = docs[("Deployment", "kt-kube-tower-dex")]["spec"]
    assert dex["replicas"] == 1
    pod = dex["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"] == {
        "name": "kt-kube-tower-auth",
        "key": "dex.clientSecret",
    }
    assert pod["containers"][0]["envFrom"] == [{"secretRef": {"name": "dex-github"}}]
    assert docs[("Service", "kt-kube-tower-dex")]["spec"]["ports"][0]["port"] == 5556
    # Only kube-tower reaches Dex
    assert (
        docs[("NetworkPolicy", "kt-kube-tower-dex")]["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"][
            "app.kubernetes.io/name"
        ]
        == "kube-tower"
    )
    egress = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]["egress"]
    assert any(rule.get("ports") == [{"port": 5556, "protocol": "TCP"}] for rule in egress)

    assert "dex.enabled needs auth.enabled" in render_error(tmp_path, {"auth": {"enabled": False}, "dex": {"enabled": True}})
    assert "dex.enabled needs auth.url" in render_error(tmp_path, {"auth": {"enabled": True}, "dex": {"enabled": True}})


def test_krr(tmp_path):
    docs = render(tmp_path, {"krr": {"enabled": True}, "networkPolicy": {"enabled": True}})
    settings = app_settings(tmp_path, docs)
    assert settings.resources.enabled and settings.resources.server_url == "http://kt-kube-tower-krr:8080"
    pod = docs[("Deployment", "kt-kube-tower-krr")]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    assert container["image"].split("@")[0] == "robustadev/krr:v1.31.3" and pod["serviceAccountName"] == "kt-kube-tower-krr"
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert env["KRR_ALLOWED_USERS"] == "system:serviceaccount:default:kt-kube-tower"
    assert container["securityContext"]["readOnlyRootFilesystem"]
    # the server is the file of the chart, and only kube-tower may call it (TokenReview)
    server = docs[("ConfigMap", "kt-kube-tower-krr")]["data"]["krr-server.py"]
    assert server == (CHART / "files" / "krr-server.py").read_text()
    binding = docs[("ClusterRoleBinding", "kt-kube-tower-krr-tokenreview")]
    assert binding["roleRef"]["name"] == "system:auth-delegator"
    assert docs[("Service", "kt-kube-tower-krr")]["spec"]["ports"][0]["port"] == 8080
    rules = docs[("ClusterRole", "kt-kube-tower")]["rules"]
    assert {"apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"], "verbs": ["get", "list"]} in rules
    assert {"apiGroups": [""], "resources": ["services/proxy"], "verbs": ["get", "create"]} in rules
    policy = docs[("NetworkPolicy", "kt-kube-tower-krr")]["spec"]
    assert policy["ingress"][0]["ports"] == [{"port": "krr", "protocol": "TCP"}]
    assert {"port": 9090, "protocol": "TCP"} in policy["egress"][1]["ports"]
    egress = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]["egress"]
    assert any(rule.get("ports") == [{"port": 8080, "protocol": "TCP"}] for rule in egress)


def test_krr_keeps_the_resources_settings(tmp_path):
    values = {
        "krr": {"enabled": True},
        "config": {"resources": {"enabled": False, "serverUrl": "http://mine:8080", "prometheus": [{"url": "http://p:9090"}]}},
    }
    settings = app_settings(tmp_path, render(tmp_path, values))
    assert not settings.resources.enabled and settings.resources.server_url == "http://mine:8080"
    assert settings.resources.prometheus[0].url == "http://p:9090"
    docs = render(tmp_path, {})
    assert ("Deployment", "kt-kube-tower-krr") not in docs and not app_settings(tmp_path, docs).resources.enabled


NTFY_TARGET = {
    "name": "arcanexus",
    "url": "https://notifs.example.com",
    "topic": "kube-tower",
    "existingSecret": "kube-tower-ntfy",
}
NTFY = {
    "enabled": True,
    "url": "https://ntfy.example.com",
    "existingSecret": "kt-ntfy",
    "ingress": {"enabled": True, "className": "traefik", "tls": [{"secretName": "t"}]},
    "config": {"auth-access": ["kube-tower:kube-tower:wo", "alex:kube-tower:ro"]},
}


def test_notifications(tmp_path):
    values = {
        "notifications": {
            "events": ["update-minor"],
            "maxLines": 3,
            "targets": [NTFY_TARGET, {"name": "open", "url": "https://ntfy.sh", "topic": 1234}],
        }
    }
    docs = render(tmp_path, values)
    settings = app_settings(tmp_path, docs).notifications
    shared, open_topic = settings.targets
    assert settings.events == ["update-minor"] and settings.max_lines == 3
    assert (shared.url, shared.topic, shared.token_file) == (
        "https://notifs.example.com",
        "kube-tower",
        "/etc/kube-tower/notifications/0/token",
    )
    assert open_topic.topic == "1234" and open_topic.token_file == ""
    assert volumes(docs)["notification-0"]["secret"] == {"secretName": "kube-tower-ntfy", "optional": True}
    assert "notification-1" not in volumes(docs)
    mounts = {m["name"]: m["mountPath"] for m in container(docs)["volumeMounts"]}
    assert mounts["notification-0"] == "/etc/kube-tower/notifications/0"
    # Defaults: the events of the documentation, no target, no ntfy
    docs = render(tmp_path, {})
    assert app_settings(tmp_path, docs).notifications.events == ["cluster-unreachable", "cve-critical-fixable", "update-major"]
    assert not [name for _, name in docs if "ntfy" in name]
    render(tmp_path, {"notifications": None, "ntfy": None})  # helm upgrade --reuse-values from 1.4 has no such keys


@pytest.mark.parametrize(
    "target, message",
    [
        ({"name": "a", "url": "https://ntfy.sh", "topic": "t", "token": "x"}, "unknown key token"),
        ({"name": "a", "url": "https://ntfy.sh", "topic": "t", "tokenKey": "t"}, "tokenKey needs existingSecret"),
        ({"url": "https://ntfy.sh", "topic": "t"}, "name is required"),
        ({"name": "a", "topic": "t"}, "url is required"),
    ],
)
def test_notification_target_errors(tmp_path, target, message):
    assert message in render_error(tmp_path, {"notifications": {"targets": [target]}})


def test_ntfy_server(tmp_path):
    docs = render(tmp_path, {"ntfy": NTFY, "networkPolicy": {"enabled": True}, "notifications": {"targets": [NTFY_TARGET]}})
    config = yaml.safe_load(docs[("ConfigMap", "kt-kube-tower-ntfy")]["data"]["server.yml"])
    assert config["base-url"] == "https://ntfy.example.com" and config["auth-default-access"] == "deny-all"
    assert config["auth-access"] == NTFY["config"]["auth-access"]
    deployment = docs[("Deployment", "kt-kube-tower-ntfy")]["spec"]
    assert (deployment["replicas"], deployment["strategy"]) == (1, {"type": "Recreate"})
    spec = deployment["template"]["spec"]
    assert spec["automountServiceAccountToken"] is False and spec["securityContext"]["runAsNonRoot"] is True
    env = {e["name"]: e["valueFrom"]["secretKeyRef"] for e in spec["containers"][0]["env"]}
    assert env == {
        "NTFY_AUTH_USERS": {"name": "kt-ntfy", "key": "users"},
        "NTFY_AUTH_TOKENS": {"name": "kt-ntfy", "key": "tokens"},
    }
    service = docs[("Service", "kt-kube-tower-ntfy")]["spec"]
    assert service["selector"] == deployment["template"]["metadata"]["labels"]
    assert docs[("Service", "kt-kube-tower")]["spec"]["selector"].items() - service["selector"].items()
    assert docs[("Ingress", "kt-kube-tower-ntfy")]["spec"]["rules"][0]["host"] == "ntfy.example.com"
    egress = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]["egress"]
    assert [r["ports"] for r in egress if r.get("to") == [{"podSelector": {"matchLabels": service["selector"]}}]] == [
        [{"port": 8080, "protocol": "TCP"}]
    ]
    # The ntfy of the chart is a target too, after those of the values
    targets = app_settings(tmp_path, docs).notifications.targets
    assert [(t.name, t.url, t.topic, t.token_file) for t in targets][1] == (
        "ntfy",
        "http://kt-kube-tower-ntfy",
        "kube-tower",
        "/etc/kube-tower/notifications/1/token",
    )
    assert volumes(docs)["notification-1"]["secret"] == {"secretName": "kt-ntfy", "optional": True}


@pytest.mark.parametrize(
    "change, message",
    [
        ({"url": ""}, "ntfy.url"),
        ({"url": "https://example.com/ntfy"}, "ntfy.url"),
        ({"existingSecret": ""}, "ntfy.existingSecret"),
        ({"config": {"auth-users": ["alex:hash:admin"]}}, "auth-users"),
    ],
)
def test_ntfy_server_errors(tmp_path, change, message):
    assert message in render_error(tmp_path, {"ntfy": {**NTFY, **change}})


VAP = ("--api-versions", "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy")


def test_admission_policy(tmp_path):
    def policy(values, *args):
        return render(tmp_path, values, *args).get(("ValidatingAdmissionPolicy", "kt-kube-tower-default"))

    # auto: only where the API server offers it, and only when kube-tower creates a Secret or patches pods
    assert policy({}) is None
    vap = policy({}, *VAP)
    assert vap["spec"]["matchConditions"][0]["expression"] == (
        'request.userInfo.username == "system:serviceaccount:default:kt-kube-tower"'
    )
    secrets, pods = (v["expression"] for v in vap["spec"]["validations"])
    assert '["kt-kube-tower-auth","kt-kube-tower-redis"]' in secrets
    assert "object.spec == oldObject.spec" in pods
    docs = render(tmp_path, {}, *VAP)
    binding = docs[("ValidatingAdmissionPolicyBinding", "kt-kube-tower-default")]["spec"]
    assert binding["validationActions"] == ["Deny"] and binding["policyName"] == "kt-kube-tower-default"
    assert binding["matchResources"]["namespaceSelector"]["matchLabels"] == {"kubernetes.io/metadata.name": "default"}
    assert policy({"auth": {"existingSecret": "mine"}}, *VAP) is None  # nothing to create, nor to patch
    assert policy({**DISTRIBUTED, "auth": {"existingSecret": "mine"}}, *VAP) is not None  # the leader's label
    assert policy({"rbac": {"admissionPolicy": False}}, *VAP) is None
    assert policy({"rbac": {"admissionPolicy": True}}) is not None


def test_default_side_images_pinned_by_digest(tmp_path):
    every = {
        **DISTRIBUTED,
        "dex": {"enabled": True},
        "krr": {"enabled": True},
        "ntfy": {"enabled": True, "url": "https://ntfy.example.com", "existingSecret": "ntfy"},
        "trivy": {"server": {"enabled": True}},
        "auth": {"url": "https://kt.example.com"},
    }
    docs = render(tmp_path, every)
    images = {
        c["image"]
        for d in docs.values()
        if d.get("kind") in ("Deployment", "StatefulSet")
        for c in d["spec"]["template"]["spec"].get("initContainers", []) + d["spec"]["template"]["spec"]["containers"]
    }
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    side = {values["redis"]["valkey"]["image"]["tag"], values["ntfy"]["image"]["tag"], values["dex"]["image"]["tag"]}
    side |= {values["trivy"]["image"]["tag"], values["krr"]["image"]["tag"]}
    pinned = {image for image in images if "@sha256:" in image}
    # Every image but kube-tower's own, whose digest comes with the release of this chart
    assert {image.split("@")[0].rsplit(":", 1)[1] for image in pinned} == side, images
    assert images - pinned == {"ghcr.io/arcanexus/kube-tower:" + yaml.safe_load((CHART / "Chart.yaml").read_text())["appVersion"]}
    # Another tag: pulled as it is; another digest: used
    other = render(
        tmp_path,
        {
            "trivy": {"image": {"tag": "0.99.0"}},
            "redis": {"valkey": {"enabled": True, "image": {"digest": "sha256:" + "a" * 64}}},
        },
    )
    images = {
        c["image"]
        for d in other.values()
        if d.get("kind") == "Deployment"
        for c in d["spec"]["template"]["spec"].get("initContainers", [])
    }
    assert "ghcr.io/aquasecurity/trivy:0.99.0" in images
    valkey = next(d for (kind, name), d in other.items() if kind in ("Deployment", "StatefulSet") and "valkey" in name)
    assert valkey["spec"]["template"]["spec"]["containers"][0]["image"].endswith("9.2.2@sha256:" + "a" * 64)


def test_forwarded_allow_ips(tmp_path):
    def allowed(values):
        docs = render(tmp_path, values)
        return {
            name: env(d["spec"]).get("FORWARDED_ALLOW_IPS")
            for (kind, name), d in docs.items()
            if kind == "Deployment" and d["spec"]["template"]["spec"]["containers"][0]["name"] == "kube-tower"
        }

    assert allowed({}) == {"kt-kube-tower": "*"}
    assert allowed({"proxy": {"forwardedAllowIps": "10.42.0.0/16"}}) == {"kt-kube-tower": "10.42.0.0/16"}
    distributed = allowed({**DISTRIBUTED, "proxy": {"forwardedAllowIps": "10.42.0.0/16"}})
    assert distributed["kt-kube-tower-ui"] == "10.42.0.0/16"
    assert distributed["kt-kube-tower-controller"] is None  # no ingress traffic: the image default


def test_frame_ancestors(tmp_path):
    assert app_settings(tmp_path, render(tmp_path, {})).frame_ancestors == []
    values = {"config": {"frameAncestors": ["https://home.example.com"]}}
    assert app_settings(tmp_path, render(tmp_path, values)).frame_ancestors == ["https://home.example.com"]


def test_metrics_on_a_port_of_their_own(tmp_path):
    """/metrics of the controller on metrics.port, which the ingress (UI port) does not publish."""
    docs = render(
        tmp_path,
        {
            "serviceMonitor": {"enabled": True},
            "networkPolicy": {
                "enabled": True,
                "ingress": {
                    "metricsFrom": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}}}]
                },
            },
        },
    )
    assert env(docs[("Deployment", "kt-kube-tower")]["spec"])["KUBE_TOWER_METRICS_PORT"] == "9090"
    ports = {p["name"]: p["port"] for p in docs[("Service", "kt-kube-tower")]["spec"]["ports"]}
    assert ports == {"http": 80, "metrics": 9090}
    assert docs[("ServiceMonitor", "kt-kube-tower")]["spec"]["endpoints"][0]["port"] == "metrics"
    rule = docs[("NetworkPolicy", "kt-kube-tower")]["spec"]["ingress"][1]
    assert rule["ports"] == [{"port": "metrics", "protocol": "TCP"}] and rule["from"][0]["namespaceSelector"]
    # Distributed: the controllers only, through their Service
    docs = render(tmp_path, DISTRIBUTED | {"serviceMonitor": {"enabled": True}})
    assert [p["name"] for p in docs[("Service", "kt-kube-tower")]["spec"]["ports"]] == ["http"]
    assert [p["name"] for p in docs[("Service", "kt-kube-tower-controller")]["spec"]["ports"]] == ["http", "metrics"]
    assert "KUBE_TOWER_METRICS_PORT" not in env(deployment(docs, "ui"))
    # metrics.port 0: on the UI port, as before
    docs = render(tmp_path, {"metrics": {"port": 0}, "serviceMonitor": {"enabled": True}})
    assert "KUBE_TOWER_METRICS_PORT" not in env(docs[("Deployment", "kt-kube-tower")]["spec"])
    assert docs[("ServiceMonitor", "kt-kube-tower")]["spec"]["endpoints"][0]["port"] == "http"


def _proxy_rules(docs):
    return [r for r in docs[("ClusterRole", "kt-kube-tower")]["rules"] if r.get("resources") == ["services/proxy"]]


def test_krr_service_proxy(tmp_path):
    """services/proxy only when krr reaches the Prometheus of this cluster through the API server, limited
    to krr.serviceProxy.resourceNames when given."""
    krr = {"enabled": True}
    assert _proxy_rules(render(tmp_path, {"krr": krr})) == [
        {"apiGroups": [""], "resources": ["services/proxy"], "verbs": ["get", "create"]}
    ]
    names = ["kube-prometheus-stack-prometheus:9090"]
    docs = render(tmp_path, {"krr": krr | {"serviceProxy": {"resourceNames": names}}})
    assert _proxy_rules(docs) == [
        {"apiGroups": [""], "resources": ["services/proxy"], "resourceNames": names, "verbs": ["get", "create"]}
    ]
    assert _proxy_rules(render(tmp_path, {"krr": krr | {"serviceProxy": {"enabled": False}}})) == []

    def with_prometheus(*entries):
        return render(tmp_path, {"krr": krr, "config": {"resources": {"prometheus": list(entries)}}})

    url = "http://kube-prometheus-stack-prometheus.monitoring:9090"
    assert _proxy_rules(with_prometheus({"url": url})) == []  # every cluster (default clusters ["*"])
    assert _proxy_rules(with_prometheus({"clusters": ["in-*"], "url": url})) == []
    assert _proxy_rules(with_prometheus({"clusters": ["prod-*"], "url": url})) != []  # not this cluster
    # The first entry matching the cluster wins: found in the cluster, then a url for the others
    assert _proxy_rules(with_prometheus({"clusters": ["in-cluster"]}, {"url": url})) != []


def test_valkey_password_generated_by_the_controller(tmp_path):
    """The chart's Valkey with no password given: the controller creates the Secret of a random one, Valkey
    waits for it, every kube-tower pod reads it from a mounted file."""
    docs = render(tmp_path, DISTRIBUTED)
    secret = "kt-kube-tower-redis"
    assert ("Secret", secret) not in docs  # created at run time, not by Helm (nothing to compare for ArgoCD)
    valkey = docs[("Deployment", "kt-kube-tower-valkey")]["spec"]["template"]["spec"]["containers"][0]
    assert "--requirepass" in valkey["args"]
    assert valkey["env"][0]["valueFrom"]["secretKeyRef"]["name"] == secret
    for group in ("controller", "ui", "worker", "trivy"):
        spec = deployment(docs, group)["template"]["spec"]
        assert env(deployment(docs, group))["KUBE_TOWER_REDIS_PASSWORD_FILE"] == "/etc/kube-tower/redis/password"
        assert "KUBE_TOWER_REDIS_PASSWORD" not in env(deployment(docs, group))
        volume = next(v for v in spec["volumes"] if v["name"] == "redis-password")
        assert volume["secret"] == {"secretName": secret, "optional": True}
        # only the controller creates it
        assert ("KUBE_TOWER_REDIS_PASSWORD_SECRET" in env(deployment(docs, group))) == (group == "controller")
    role = docs[("Role", "kt-kube-tower-redis")]["rules"]
    assert {"apiGroups": [""], "resources": ["secrets"], "resourceNames": [secret], "verbs": ["get"]} in role
    assert ("RoleBinding", "kt-kube-tower-redis") in docs
    assert app_settings(tmp_path, docs).redis.password_file == ""  # given by env vars, not the config file

    # A password given: no generation
    docs = render(tmp_path, DISTRIBUTED | {"redis": {"valkey": {"enabled": True}, "password": "s3cret"}})
    assert ("Role", "kt-kube-tower-redis") not in docs and ("Secret", secret) in docs
    assert "KUBE_TOWER_REDIS_PASSWORD_FILE" not in env(deployment(docs, "ui"))
    assert env(deployment(docs, "ui"))["KUBE_TOWER_REDIS_PASSWORD"]["secretKeyRef"]["name"] == secret
    # generatePassword false: no password, as before
    docs = render(tmp_path, DISTRIBUTED | {"redis": {"valkey": {"enabled": True, "generatePassword": False}}})
    assert ("Role", "kt-kube-tower-redis") not in docs
    assert (
        "--requirepass" not in docs[("Deployment", "kt-kube-tower-valkey")]["spec"]["template"]["spec"]["containers"][0]["args"]
    )


def test_valkey_network_policy_by_default(tmp_path):
    """Only the kube-tower pods reach the chart's Valkey, even with networkPolicy.enabled false."""
    docs = render(tmp_path, DISTRIBUTED)
    policy = docs[("NetworkPolicy", "kt-kube-tower-valkey")]["spec"]
    assert policy["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "kube-tower-valkey"
    assert policy["ingress"][0]["from"] == [
        {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "kube-tower", "app.kubernetes.io/instance": "kt"}}}
    ]
    assert ("NetworkPolicy", "kt-kube-tower") not in docs  # the others still need networkPolicy.enabled
    docs = render(tmp_path, DISTRIBUTED | {"redis": {"valkey": {"enabled": True, "networkPolicy": False}}})
    assert ("NetworkPolicy", "kt-kube-tower-valkey") not in docs

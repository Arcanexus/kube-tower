"""Application settings, read from a YAML file (mounted from a ConfigMap) and env vars.

Secrets (registry credentials, git tokens) are never stored in the ConfigMap: they
are mounted from Kubernetes Secrets as files or env vars and referenced here.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, get_args, get_origin, get_type_hints

import yaml

DEFAULT_CONFIG_PATH = "/etc/kube-tower/config.yaml"
_DURATION_RE = re.compile(r"^(\d+)([smhd]?)$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value: str | int) -> int:
    """Convert `30s`, `15m`, `6h`, `1d` or a number of seconds to seconds."""
    if isinstance(value, int):
        return value
    match = _DURATION_RE.match(str(value).strip())
    if not match:
        raise ValueError(f"invalid duration: {value!r}")
    return int(match[1]) * _UNITS[match[2]]


@dataclass
class LogsSettings:
    level: str = "INFO"
    format: str = "json"  # json | logfmt | custom


@dataclass
class ClustersSettings:
    in_cluster: bool = True
    in_cluster_name: str = "in-cluster"
    # Namespace where cluster secrets live; empty means the pod's own namespace.
    namespace: str = ""
    # Cluster secrets of that namespace, read by name whatever their labels (`get` on these Secrets only).
    secret_names: list[str] = field(default_factory=list)
    # Also list the Secrets of that namespace carrying secretLabelSelector. Listing needs `list` on
    # secrets, which reads every Secret of the namespace (RBAC cannot filter on labels): off by default.
    list_secrets: bool = False
    secret_label_selector: str = "kube-tower.arcanexus.com/secret-type=cluster"
    # Also reuse ArgoCD cluster secrets (label argocd.argoproj.io/secret-type=cluster).
    use_argocd_secrets: bool = False
    argocd_namespace: str = "argocd"
    # ArgoCD cluster secrets read by name. Empty: they are listed, which reads every Secret of the
    # ArgoCD namespace (argocd-secret, repository credentials...).
    argocd_secret_names: list[str] = field(default_factory=list)
    request_timeout: int = 30
    # Commands that kubeconfig exec plugins may run (e.g. /opt/kube-tower/bin/kubelogin for AKS), as
    # written in the kubeconfig. Empty: exec plugins are refused (a cluster Secret could run any command).
    exec_commands: list[str] = field(default_factory=list)
    # Labels naming the node group of a node (Clusters page), the first one found wins.
    node_pool_labels: list[str] = field(
        default_factory=lambda: [
            "eks.amazonaws.com/nodegroup",
            "cloud.google.com/gke-nodepool",
            "kubernetes.azure.com/agentpool",
            "karpenter.sh/nodepool",
            "node.kubernetes.io/pool",
        ]
    )


@dataclass
class ImagesSettings:
    enabled: bool = True
    include_node_images: bool = True
    include_prerelease: bool = False
    # Check the digest of floating tags (latest, stable...) against the registry.
    check_floating_digests: bool = True
    # Versioned tags too (`26.11.22`, `1.25`): a newer image pushed again under the latest tag is an update.
    check_pushed_again: bool = True
    # Read the published digests of the current and latest tags, shown in the image details.
    fetch_tag_digests: bool = True
    # Read when the latest tag was built (Docker Hub API, OCI annotation or image config), shown next to it.
    fetch_release_dates: bool = True
    # Ages in days where a release date turns from green (recent) to yellow, orange, then red (more than the
    # last one): for the current version (is it recent enough?) and the latest ones (still maintained?).
    release_age_days: list[int] = field(default_factory=lambda: [180, 365, 730])
    # fnmatch patterns on the image name (registry/repository), e.g. "registry.k8s.io/pause*".
    ignore: list[str] = field(default_factory=list)
    # Pages of 1000 tags read per repository: some have tens of thousands (CI builds), with the releases
    # anywhere in the list (ghcr.io lists them oldest first).
    max_tag_pages: int = 50


@dataclass
class HelmSettings:
    enabled: bool = True
    # Namespaces where ArgoCD Application objects are read; empty list means all namespaces.
    application_namespaces: list[str] = field(default_factory=lambda: ["argocd"])
    include_prerelease: bool = False
    check_dependencies: bool = True
    # Read when the latest versions were published (index.yaml, or an OCI annotation), shown next to them.
    fetch_release_dates: bool = True
    # Flux HelmReleases (helm.toolkit.fluxcd.io), with the URL of their HelmRepository, OCIRepository or
    # GitRepository. Nothing happens on a cluster without Flux.
    flux: bool = True
    # Releases installed with the helm command (`helm install`): their release Secrets (owner=helm) are read,
    # which needs `list secrets` in every namespace. Off by default for that reason.
    releases: bool = False
    # A Helm release does not record the repository of its chart: chart name (or fnmatch pattern) ->
    # repository, e.g. {"ingress-nginx": "https://kubernetes.github.io/ingress-nginx"}. Looked up first.
    repositories: dict[str, str] = field(default_factory=dict)
    # Otherwise, look the chart up on Artifact Hub (the official, then verified publisher, then most starred
    # package with its name). Empty: no lookup, the repository stays unknown.
    artifact_hub_url: str = "https://artifacthub.io"


@dataclass
class TrivySettings:
    """Trivy CLI, used for the images without a Trivy Operator report."""

    enabled: bool = True
    binary: str = "trivy"
    # Trivy server URL (client/server mode, e.g. http://kube-tower-trivy:4954): the server holds
    # the vulnerability database. Empty: standalone mode, the database is downloaded in cacheDir.
    server_url: str = ""
    cache_dir: str = "/tmp/trivy"
    timeout: int = 600  # per image
    concurrency: int = 2
    # Images are scanned again after this delay (new CVEs are published every day).
    rescan_interval: int = 24 * 3600
    ignore_unfixed: bool = False
    # Java DB (~1.5 GB) to scan Java archives (jar, war...): when disabled, they are skipped.
    java_db: bool = False
    extra_args: list[str] = field(default_factory=list)


@dataclass
class VulnerabilitiesSettings:
    enabled: bool = True
    # Read the VulnerabilityReports of Trivy Operator from the clusters where it is installed.
    trivy_operator: bool = True
    trivy: TrivySettings = field(default_factory=TrivySettings)
    # fnmatch patterns on the image name (registry/repository) of images never scanned.
    ignore: list[str] = field(default_factory=list)


@dataclass
class SecuritySettings:
    # Read the other reports of Trivy Operator (config audit, exposed secrets, RBAC, infrastructure,
    # compliance) for the Security page, shown when Trivy Operator is installed in a cluster.
    enabled: bool = True
    # Exposed secrets: the lines Trivy found are shown with the secret masked; off to leave them out.
    exposed_secrets: bool = True


@dataclass
class KubernetesVersionsSettings:
    """End of life and vulnerabilities of the Kubernetes and containerd versions of the clusters (Clusters page)."""

    enabled: bool = True
    # Release cycles of Kubernetes with their end of life (endoflife.date API format).
    end_of_life_url: str = "https://endoflife.date/api/kubernetes.json"
    # OSV API (or a mirror) queried for k8s.io/kubernetes and github.com/containerd/containerd.
    osv_url: str = "https://api.osv.dev/v1/query"
    # A cycle that reaches its end of life within this many days is shown as a warning.
    warn_days: int = 90
    timeout: int = 20
    # Deprecated APIs still requested, read from the apiserver_requested_deprecated_apis metric of the API
    # servers (needs `get` on the /metrics non-resource URL).
    deprecated_apis: bool = True


@dataclass
class PrometheusSettings:
    """The Prometheus that krr reads for some clusters (resources.prometheus). The first entry whose
    `clusters` match a cluster is used; a cluster matched by none lets krr find Prometheus in it."""

    # Names of the clusters, or fnmatch patterns (prod-*).
    clusters: list[str] = field(default_factory=lambda: ["*"])
    # e.g. http://prometheus-operated.monitoring:9090, https://thanos.example.com. Empty: krr finds Prometheus
    # (or VictoriaMetrics, Thanos, Mimir) in the cluster by its labels and reaches it through the API server.
    url: str = ""
    # One Prometheus for several clusters: the label that tells them apart (e.g. cluster), and its value for
    # these clusters (empty: the name of the cluster in kube-tower).
    cluster_label: str = ""
    cluster_value: str = ""
    # The Authorization header sent to Prometheus (e.g. "Bearer <token>"), read from an env var or a file
    # (mounted Secret) at each run, never written in the ConfigMap.
    auth_header_env: str = ""
    auth_header_file: str = ""
    # Other headers, e.g. {"X-Scope-OrgID": "team-a"} for Mimir.
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ResourcesSettings:
    """CPU and memory recommendations of krr (https://github.com/robusta-dev/krr), from the usage of the
    containers in Prometheus (Resources page). Off by default: it needs Prometheus."""

    enabled: bool = False
    # krr server of the Helm chart (krr.enabled), e.g. http://kube-tower-krr:8080. Empty: the krr command
    # below runs in the kube-tower pod (development, or an image of your own with krr).
    server_url: str = ""
    binary: str = "krr"
    # krr strategy: simple (requests from the 95th percentile of CPU and the peak memory, memory limit = request,
    # no CPU limit) or simple_limit (CPU limit too).
    strategy: str = "simple"
    # Other options of krr, as on its command line, e.g. ["--history_duration", "168", "--cpu_percentile", "99"].
    args: list[str] = field(default_factory=list)
    # Namespaces to analyse (empty: all).
    namespaces: list[str] = field(default_factory=list)
    # The recommendations of a cluster are reused for this long before krr runs again (they come from
    # two weeks of history by default: they change slowly).
    interval: int = 24 * 3600
    timeout: int = 15 * 60  # per cluster
    prometheus: list[PrometheusSettings] = field(default_factory=list)


@dataclass
class RegistryCredential:
    """Credentials for one registry host (container registry or Helm repository).

    Values are read from files (mounted Secrets) or env vars, never written in the ConfigMap.
    A token-only registry (e.g. ghcr.io with a PAT) only needs `passwordFile`/`passwordEnv`.
    `registry` is a host, or an fnmatch pattern of hosts (e.g. `*.dkr.ecr.*.amazonaws.com`).
    """

    registry: str
    # static: the username/password below. aws (Amazon ECR), gcp (Artifact Registry, gcr.io), azure (ACR):
    # short-lived tokens from the cloud identity of the pod (IRSA / EKS Pod Identity, GKE or AKS Workload Identity).
    provider: str = "static"
    username: str = ""
    username_file: str = ""
    username_env: str = ""
    password_file: str = ""
    password_env: str = ""


@dataclass
class RegistriesSettings:
    # Path of a docker config.json (kubernetes.io/dockerconfigjson secret mounted as a file).
    docker_config_path: str = "/etc/kube-tower/dockerconfig/config.json"
    # Per registry credentials; they take precedence over the docker config.json.
    credentials: list[RegistryCredential] = field(default_factory=list)
    # Registry host aliases, e.g. {"docker.io": "registry-1.docker.io"}.
    mirrors: dict[str, str] = field(default_factory=dict)
    # Also use the image pull secrets of the pods and workloads (kubernetes.io/dockerconfigjson Secrets read
    # in their namespace): needs `get` on Secrets in every namespace of the scanned clusters. Off by default.
    use_image_pull_secrets: bool = False
    # CA certificates (PEM file) trusted in addition to the public ones, e.g. for an internal Harbor or Artifactory.
    ca_file: str = ""
    # Hosts (or fnmatch patterns) whose TLS certificate is not verified, reached over plain http:// when
    # they do not answer in https://. Credentials are never sent over plain http://.
    insecure: list[str] = field(default_factory=list)
    concurrency: int = 8
    timeout: int = 20
    # Extra attempts for a request that timed out, failed to connect or got a 502/503/504.
    retries: int = 2


@dataclass
class GitSettings:
    # URL templates to fetch a raw file; {owner}, {repo}, {ref}, {path} are substituted.
    raw_url_templates: dict[str, str] = field(
        default_factory=lambda: {
            "github.com": "https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}",
            "gitlab.com": "https://gitlab.com/{owner}/{repo}/-/raw/{ref}/{path}",
        }
    )
    # Env var holding a token for private repositories (sent as a Bearer token).
    token_env: str = "GIT_TOKEN"
    # ...or a file holding it (mounted Secret), read at each request so a rotated short-lived token (e.g. a
    # GitHub App installation token refreshed by External Secrets) is used without a restart. Wins over
    # token_env when set.
    token_file: str = ""
    # Hosts (keys of raw_url_templates) the token above is sent to; empty: every host, a GitHub token then
    # also goes to gitlab.com. Set it to the host the token is for.
    token_hosts: list[str] = field(default_factory=list)
    # A token of its own for some hosts: {host: file holding the token}, re-read at each request, wins over
    # the token above for its host.
    token_files: dict[str, str] = field(default_factory=dict)

    def token_for(self, host: str) -> str:
        """The token sent to a git host: its own, else the shared one when the host may get it, else none."""
        if host in self.token_files:
            return _read_token(self.token_files[host])
        if self.token_hosts and host not in self.token_hosts:
            return ""
        if self.token_file:
            return _read_token(self.token_file)
        return os.environ.get(self.token_env, "")

    def shared_token_everywhere(self) -> bool:
        """A shared token goes to more than one host without token_hosts saying which."""
        has_token = bool(self.token_file or os.environ.get(self.token_env))
        return has_token and not self.token_hosts and len(set(self.raw_url_templates) - set(self.token_files)) > 1


def _read_token(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError as exc:
        logging.getLogger(__name__).warning("git token not readable from %s: %s", path, exc)
        return ""


# What one kube-tower process runs: any combination of the roles, `all` meaning every role (UI, API,
# scans, as before). Pods with different roles split the work for horizontal scaling, see
# docs/scaling.md and the design choices of docs/architecture.md.
ROLES = ("ui", "controller", "worker", "trivy")


@dataclass
class InternalSettings:
    """How the processes of the distributed mode share the work (unused when one process runs every role)."""

    # A task pulled by a worker and not answered within this time is given to another one (seconds or 10m).
    task_timeout: int = 30 * 60
    # Images (or charts) per version check or Trivy task: a scan is shared by the worker and trivy processes.
    batch_size: int = 50
    # Several controller replicas: one active, the others standbys, elected through a Kubernetes Lease.
    leader_election: bool = False
    # The Lease, in the namespace of the pod.
    lease_name: str = "kube-tower-controller"
    # Label the pod of the active controller kube-tower.arcanexus.com/active-controller=true (patch on its own
    # pod), for a Service selecting it (its /metrics) while the standbys stay ready. Off: use /leaderz as
    # readiness probe.
    label_pod: bool = False


@dataclass
class RedisSettings:
    """Redis / Valkey: required in the distributed mode, where the processes talk through it.
    The controller also keeps the snapshot there: a new controller (restart, or a standby taking over) starts
    with it instead of an empty inventory. Optional when one process runs every role."""

    # redis://host:6379/0, or rediss:// for TLS.
    url: str = ""
    # Env var holding the password (empty: no password, or the one in the URL).
    password_env: str = "KUBE_TOWER_REDIS_PASSWORD"
    # ...or a file holding it, re-read at each new connection (a mounted Secret, which may appear after the start).
    password_file: str = ""
    # Secret (in the namespace of kube-tower) that the controller creates with a random password when it is
    # missing, under the key `password`: the chart's Valkey with no password given. Empty: none created.
    password_secret: str = ""
    # Key of the snapshot: change it when several kube-tower installations share one Redis.
    key: str = "kube-tower:snapshot"
    # Prefix of the keys through which the processes of the distributed mode talk (bus.py): change it too
    # when several kube-tower installations share one Redis.
    key_prefix: str = "kube-tower"


# What a role may do besides looking at the pages: each action of the UI and the API needs one permission,
# the Logs and Settings tabs of the Administration need theirs. `*` gives every permission.
PERMISSIONS = ("scan", "rescan", "retry", "trivy", "connectivity", "logs", "settings")
# Built-in roles: `readonly` sees everything and runs nothing, `admin` may do everything. auth.roles adds others.
BUILTIN_ROLES: dict[str, tuple[str, ...]] = {"readonly": ("logs", "settings"), "admin": PERMISSIONS}


@dataclass
class RoleSettings:
    """A role of auth.roles: what its users may do besides looking at the pages, and the clusters they see."""

    permissions: list[str] = field(default_factory=list)
    # Names of the clusters its users see, fnmatch patterns (prod-*): empty, every cluster.
    clusters: list[str] = field(default_factory=list)


@dataclass
class LocalUser:
    """A local account (like the `accounts` of ArgoCD). Its password is read from a file (mounted Secret) or an
    env var at each login, never written in the ConfigMap: a new password applies without restart."""

    name: str
    role: str = "readonly"
    password_file: str = ""
    password_env: str = ""


@dataclass
class ApiKey:
    """A key for scripts and home dashboards (Homepage...), sent as `X-API-Key: <key>` or `Authorization: Bearer
    <key>`. Like the passwords, the key is read from a file (mounted Secret) or an env var at each request, never
    written in the ConfigMap: a new key applies without restart."""

    name: str
    role: str = "readonly"
    key_file: str = ""
    key_env: str = ""
    # Last day the key works (2027-06-30: until the end of that day, UTC) or an exact time (2027-06-30T12:00:00Z).
    # Empty: it never expires.
    expires: str = ""

    def expires_at(self) -> dt.datetime | None:
        """When the key stops working, None when it never expires. Raises ValueError on a value that is no date."""
        return expiration(self.expires)


def expiration(value: Any) -> dt.datetime | None:
    """When an `expires` value (API keys, mute rules) ends: the end of the day (UTC) of a date (2027-06-30), or an
    exact time (2027-06-30T12:00:00Z). None when empty (never). Raises ValueError on a value that is no date."""
    if value in ("", None):
        return None
    if isinstance(value, dt.datetime):
        parsed = value
    elif isinstance(value, dt.date):  # YAML reads 2027-06-30 as a date
        return dt.datetime.combine(value + dt.timedelta(days=1), dt.time(), dt.UTC)
    else:
        text = str(value).strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            return dt.datetime.combine(dt.date.fromisoformat(text) + dt.timedelta(days=1), dt.time(), dt.UTC)
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)


@dataclass
class OidcSettings:
    """Single sign-on with an OpenID Connect provider (Dex, Authentik, Keycloak, Entra ID, Okta...), the
    authorization code flow with PKCE. kube-tower is a confidential client of the provider."""

    # Shown on the login button: "Log in with <name>".
    name: str = "SSO"
    issuer: str = ""  # e.g. https://auth.example.com/application/o/kube-tower/ (empty: no SSO)
    client_id: str = ""
    client_id_env: str = "KUBE_TOWER_OIDC_CLIENT_ID"  # read when client_id is empty (the chart sets it)
    client_secret_file: str = ""
    client_secret_env: str = "KUBE_TOWER_OIDC_CLIENT_SECRET"
    scopes: list[str] = field(default_factory=lambda: ["openid", "profile", "email", "groups"])
    # Claims of the ID token (or of the userinfo endpoint) naming the user and listing their groups.
    username_claim: str = "preferred_username"
    groups_claim: str = "groups"
    # Roles from the groups: admin for adminGroups, readonly for readonlyGroups, the roles of roleGroups, else
    # defaultRole ("" refuses the users in none of these groups).
    admin_groups: list[str] = field(default_factory=list)
    readonly_groups: list[str] = field(default_factory=list)
    # Any role (built-in or of auth.roles) from the groups: {role: [groups]}. A user in the groups of several
    # roles gets the permissions of all of them.
    role_groups: dict[str, list[str]] = field(default_factory=dict)
    default_role: str = "readonly"
    # CA certificates (PEM file) of a provider with a private CA, in addition to the public ones.
    ca_file: str = ""
    # Where kube-tower itself reaches the provider, when not at the issuer URL (e.g. the Dex of the chart:
    # http://kube-tower-dex:5556/api/dex): the metadata, token and userinfo requests go there.
    provider_url: str = ""


@dataclass
class AuthSettings:
    """Login on the UI and the API (off by default: anyone who reaches kube-tower can use it)."""

    enabled: bool = False
    # Built-in `admin` account, its password in the auth Secret (`admin.password`, generated when missing).
    admin: bool = True
    users: list[LocalUser] = field(default_factory=list)
    # Keys for scripts and home dashboards, each with a role and an optional expiration (see ApiKey).
    api_keys: list[ApiKey] = field(default_factory=list)
    # Roles besides readonly and admin, by name: given to local users (users[].role) and OIDC groups (roleGroups).
    roles: dict[str, RoleSettings] = field(default_factory=dict)
    # Role of the visitors who are not logged in: "" (they must log in), readonly or a role of `roles`.
    anonymous_role: str = ""
    session_duration: int = 24 * 3600
    # Secret holding `admin.password` and `session.key` (the key signing the sessions, shared by every ui pod),
    # in the namespace of kube-tower: created with random values by the controller when missing. Mounted in
    # secretDir by the chart; a process running the controller also reads it from the Kubernetes API.
    secret_name: str = "kube-tower-auth"
    secret_dir: str = "/etc/kube-tower/auth"
    # /metrics stays open for Prometheus; false: it needs a login too (Basic auth of a local user).
    metrics_public: bool = True
    # /api/summary (counters for home dashboards such as Homepage) open without login; false (default): it needs
    # a login, an API key for instance.
    summary_public: bool = False
    # URL users open kube-tower with, e.g. https://kube-tower.example.com/ (with its sub-path): needed by the SSO,
    # whose provider sends users back to <url>auth/callback.
    url: str = ""
    oidc: OidcSettings = field(default_factory=OidcSettings)
    # Dex served by kube-tower on <url>api/dex, like ArgoCD (Helm chart: dex.enabled): the address of the Dex
    # Service, e.g. http://kube-tower-dex:5556. Empty: no Dex behind kube-tower.
    dex_url: str = ""

    @property
    def role_names(self) -> list[str]:
        return [*BUILTIN_ROLES, *self.roles]

    def permissions(self, roles: list[str] | tuple[str, ...]) -> frozenset[str]:
        """What users with these roles may do: the permissions of all of them (unknown roles give nothing)."""
        granted: set[str] = set()
        for role in roles:
            granted |= set(
                BUILTIN_ROLES[role] if role in BUILTIN_ROLES else self.roles[role].permissions if role in self.roles else ()
            )
        return frozenset(PERMISSIONS) if "*" in granted else frozenset(granted)

    def clusters(self, roles: list[str] | tuple[str, ...]) -> tuple[str, ...] | None:
        """Patterns of the clusters users with these roles see, None for every cluster: a role without
        `clusters` (readonly, admin included) shows them all, otherwise the patterns of all the roles add up."""
        patterns: list[str] = []
        for role in roles:
            if role in BUILTIN_ROLES or (role in self.roles and not self.roles[role].clusters):
                return None
            if role in self.roles:
                patterns += self.roles[role].clusters
        return tuple(dict.fromkeys(patterns))


@dataclass
class MuteRule:
    """An update or a vulnerability accepted for now (mutes): no longer counted, shown as muted, never notified.

    Updates: `image` (fnmatch on registry/repository, or on the whole reference) or `chart` (chart or subchart
    name), with `version`, an fnmatch pattern on the versions proposed: the update shows again as soon as a
    version outside it is published. Vulnerabilities: `cve` (fnmatch on the id), on every image or on those
    matching `image`. `expires` (2027-03-31, or an exact time) ends the rule.
    """

    image: str = ""
    chart: str = ""
    cve: str = ""
    version: str = "*"
    reason: str = ""
    expires: str = ""

    @property
    def kind(self) -> str:
        """vulnerability, image or chart."""
        return "vulnerability" if self.cve else "image" if self.image else "chart"

    @property
    def target(self) -> str:
        """What the rule mutes, as written: `CVE-2024-1234 in nginx*`, `docker.io/library/redis 8.*`."""
        if self.cve:
            return f"{self.cve} in {self.image}" if self.image else self.cve
        name = self.image or self.chart
        return name if self.version in ("", "*") else f"{name} {self.version}"

    def active(self, now: dt.datetime | None = None) -> bool:
        end = expiration(self.expires)
        return end is None or (now or dt.datetime.now(dt.UTC)) < end


@dataclass
class NotificationTarget:
    """Where the messages go (notify.py). The token is read from a file (mounted Secret) at each send."""

    name: str = ""
    type: str = "ntfy"  # the only one so far
    url: str = ""  # the server, e.g. https://ntfy.sh
    topic: str = ""
    token_file: str = ""  # access token; empty: none


# What a scan may tell (notify.py), only when it is new since the scan before: the defaults first.
NOTIFICATION_EVENTS = {
    "cluster-unreachable": "a cluster kube-tower cannot reach",
    "cve-critical-fixable": "a critical vulnerability with a fixed version",
    "update-major": "a new major version of an image or a chart",
    "cve-critical": "a critical vulnerability, fixed or not",
    "cve-high-fixable": "a high vulnerability with a fixed version",
    "update-minor": "a new minor or patch release of an image or a chart",
}
DEFAULT_NOTIFICATION_EVENTS = ["cluster-unreachable", "cve-critical-fixable", "update-major"]


@dataclass
class NotificationsSettings:
    # URL users open kube-tower with, opened by a tap on the message; empty: auth.url, else no link.
    url: str = ""
    targets: list[NotificationTarget] = field(default_factory=list)
    # What is sent after a scan (NOTIFICATION_EVENTS), in one message, only what is new since the scan before.
    events: list[str] = field(default_factory=lambda: list(DEFAULT_NOTIFICATION_EVENTS))
    # Lines of each kind in a message; the others are counted ("and 12 more").
    max_lines: int = 10


@dataclass
class McpOAuthSettings:
    """OAuth 2.1 for the MCP clients (claude.ai, Claude Desktop...), with kube-tower as the authorization server:
    the user logs in to kube-tower (local account or SSO) and approves the client, which gets tokens signed with
    the session key. Needs auth.enabled and auth.url."""

    enabled: bool = True
    access_token_duration: int = 3600
    # A refresh token gets a new access token without a new login: the user approves the client again after it.
    refresh_token_duration: int = 30 * 86400
    # redirect_uri a client may register (fnmatch patterns, e.g. https://claude.ai/api/mcp/auth_callback).
    # Empty: any https URL, and http on the loopback (local clients: Claude Code, Claude Desktop, Cursor...).
    redirect_uris: list[str] = field(default_factory=list)


@dataclass
class McpSettings:
    """MCP server on /mcp (processes with the ui role), for AI agents: what is outdated, vulnerable, failing."""

    enabled: bool = False
    # Tools that start a scan, rescan an image or a chart, retry what failed: offered to the users and keys
    # whose role has the scan, rescan or retry permission. false: read-only tools only, whatever the role.
    actions: bool = True
    oauth: McpOAuthSettings = field(default_factory=McpOAuthSettings)


@dataclass
class Settings:
    roles: list[str] = field(default_factory=lambda: ["all"])
    refresh_interval: int = 6 * 3600
    logs: LogsSettings = field(default_factory=LogsSettings)
    clusters: ClustersSettings = field(default_factory=ClustersSettings)
    images: ImagesSettings = field(default_factory=ImagesSettings)
    helm: HelmSettings = field(default_factory=HelmSettings)
    vulnerabilities: VulnerabilitiesSettings = field(default_factory=VulnerabilitiesSettings)
    security: SecuritySettings = field(default_factory=SecuritySettings)
    kubernetes_versions: KubernetesVersionsSettings = field(default_factory=KubernetesVersionsSettings)
    resources: ResourcesSettings = field(default_factory=ResourcesSettings)
    registries: RegistriesSettings = field(default_factory=RegistriesSettings)
    git: GitSettings = field(default_factory=GitSettings)
    internal: InternalSettings = field(default_factory=InternalSettings)
    redis: RedisSettings = field(default_factory=RedisSettings)
    auth: AuthSettings = field(default_factory=AuthSettings)
    notifications: NotificationsSettings = field(default_factory=NotificationsSettings)
    mcp: McpSettings = field(default_factory=McpSettings)
    mutes: list[MuteRule] = field(default_factory=list)
    # Origins allowed to show kube-tower in an iframe (CSP frame-ancestors): none by default.
    frame_ancestors: list[str] = field(default_factory=list)
    # Port of a second HTTP server of the controller serving only /metrics, without login: out of reach of the
    # ingress, which publishes the port of the UI. 0: /metrics on the port of the UI (auth.metricsPublic).
    metrics_port: int = 0

    @property
    def distributed(self) -> bool:
        """Some roles run in other processes: every exchange goes through Valkey."""
        return set(self.roles) != set(ROLES) and "all" not in self.roles


def _camel_to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _build(cls: type, data: dict[str, Any]) -> Any:
    hints = get_type_hints(cls)
    known = {f.name for f in fields(cls)}
    kwargs: dict[str, Any] = {}
    for key, value in (data or {}).items():
        attr = _camel_to_snake(key)
        if attr not in known:
            raise ValueError(f"unknown setting {key!r} in section {cls.__name__}")
        hint = hints[attr]
        if is_dataclass(hint):
            kwargs[attr] = _build(hint, value)
        elif get_origin(hint) is list and get_args(hint) and is_dataclass(get_args(hint)[0]):
            kwargs[attr] = [_build(get_args(hint)[0], item) for item in value or []]
        elif get_origin(hint) is dict and is_dataclass(get_args(hint)[1]):  # keys are names, kept as they are
            kwargs[attr] = {str(k): _build(get_args(hint)[1], item) for k, item in (value or {}).items()}
        elif hint is int and isinstance(value, str):  # durations: refreshInterval: 6h, timeout: 10m
            kwargs[attr] = parse_duration(value)
        else:
            kwargs[attr] = value
    return cls(**kwargs)


def load_settings(path: str | None = None) -> Settings:
    path = path or os.environ.get("KUBE_TOWER_CONFIG", DEFAULT_CONFIG_PATH)
    data: dict[str, Any] = {}
    if Path(path).is_file():
        data = yaml.safe_load(Path(path).read_text()) or {}
    settings = _build(Settings, data)
    if level := os.environ.get("KUBE_TOWER_LOG_LEVEL"):
        settings.logs.level = level
    if interval := os.environ.get("KUBE_TOWER_REFRESH_INTERVAL"):
        settings.refresh_interval = parse_duration(interval)
    if roles := os.environ.get("KUBE_TOWER_ROLES"):
        settings.roles = [r.strip() for r in roles.split(",") if r.strip()]
    if url := os.environ.get("KUBE_TOWER_REDIS_URL"):
        settings.redis.url = url
    if prefix := os.environ.get("KUBE_TOWER_REDIS_KEY_PREFIX"):
        settings.redis.key_prefix = prefix
    if port := os.environ.get("KUBE_TOWER_METRICS_PORT"):
        settings.metrics_port = int(port)
    if path := os.environ.get("KUBE_TOWER_REDIS_PASSWORD_FILE"):
        settings.redis.password_file = path
    if secret := os.environ.get("KUBE_TOWER_REDIS_PASSWORD_SECRET"):
        settings.redis.password_secret = secret
    oidc = settings.auth.oidc
    if not oidc.client_id and oidc.client_id_env:
        oidc.client_id = os.environ.get(oidc.client_id_env, "").strip()
    settings.roles = check_roles(settings.roles)
    check_release_age(settings.images.release_age_days)
    check_internal(settings)
    check_auth(settings.auth)
    if not settings.notifications.url:  # a tap on a message opens kube-tower
        settings.notifications.url = settings.auth.url
    check_notifications(settings.notifications)
    check_mutes(settings.mutes)
    check_mcp(settings)
    if settings.git.shared_token_everywhere():
        hosts = ", ".join(sorted(set(settings.git.raw_url_templates) - set(settings.git.token_files)))
        logging.getLogger(__name__).warning(
            "the git token is sent to every git host (%s): set git.tokenHosts to the host it is for", hosts
        )
    return settings


def check_roles(roles: list[str]) -> list[str]:
    """The roles of this process, `all` expanded, in a fixed order."""
    if unknown := [r for r in roles if r != "all" and r not in ROLES]:
        raise ValueError(f"unknown role(s) {', '.join(map(repr, unknown))}: expected all or a list of {', '.join(ROLES)}")
    chosen = set(ROLES) if "all" in roles else set(roles)
    if not chosen:
        raise ValueError(f"no role: expected all or a list of {', '.join(ROLES)}")
    return [r for r in ROLES if r in chosen]


def check_release_age(days: list[int]) -> None:
    """Three ages in days, from the youngest: where a release turns yellow, orange, then red."""
    if len(days) != 3 or not all(isinstance(d, int) and d > 0 for d in days) or sorted(set(days)) != list(days):
        raise ValueError(f"images.releaseAgeDays {days!r}: expected 3 numbers of days in increasing order, e.g. [180, 365, 730]")


def check_internal(settings: Settings) -> None:
    """The distributed mode needs Valkey (or Redis), where the processes talk."""
    if settings.distributed and not settings.redis.url:
        raise ValueError(
            f"roles {', '.join(settings.roles)}: the processes talk through Valkey or Redis, set redis.url"
            " (or $KUBE_TOWER_REDIS_URL)"
        )


def check_notifications(notifications: NotificationsSettings) -> None:
    """Each target has a name of its own, a server and a topic. The errors show no URL: it may hold a password."""
    if bad := [e for e in notifications.events if e not in NOTIFICATION_EVENTS]:
        raise ValueError(f"notifications.events {', '.join(map(repr, bad))}: expected some of {', '.join(NOTIFICATION_EVENTS)}")
    if not isinstance(notifications.max_lines, int) or notifications.max_lines < 1:
        raise ValueError("notifications.maxLines: a number of lines, 1 or more")
    names = [t.name for t in notifications.targets]
    if not all(isinstance(n, str) and n for n in names) or len(set(names)) != len(names):
        raise ValueError("notifications.targets: give each target a name, and each name once")
    for target in notifications.targets:
        key = f"notifications.targets {target.name!r}"
        if target.type != "ntfy":
            raise ValueError(f"{key}: type {target.type!r}, expected ntfy")
        if not re.fullmatch(r"https?://[^/\s@]+/?", str(target.url)):
            raise ValueError(f"{key}: url must be the address of the ntfy server, such as https://ntfy.sh, without the topic")
        if not re.fullmatch(r"[-_A-Za-z0-9]{1,64}", str(target.topic)):
            raise ValueError(f"{key}: topic must be 1 to 64 letters, digits, - or _")


def check_mutes(rules: list[MuteRule]) -> None:
    """Each rule mutes one thing: an image or chart update, or a vulnerability (on every image or some)."""
    for i, rule in enumerate(rules):
        key = f"mutes[{i}]"
        for name in ("image", "chart", "cve", "version", "reason"):
            if not isinstance(getattr(rule, name), str):
                raise ValueError(f"{key}.{name}: expected text, put it in quotes")
        if rule.cve and rule.chart:
            raise ValueError(f"{key}: cve mutes a vulnerability of images, it goes with image (or alone), not chart")
        if not rule.cve and bool(rule.image) == bool(rule.chart):
            raise ValueError(f"{key}: set image or chart (an update to mute), or cve (a vulnerability to mute)")
        if rule.cve and rule.version not in ("", "*"):
            raise ValueError(f"{key}: version is for updates; a vulnerability is muted whatever the version")
        try:
            expiration(rule.expires)
        except (TypeError, ValueError):
            raise ValueError(
                f"{key}: expires {rule.expires!r} is not a date (2027-03-31) or a time (2027-03-31T12:00:00Z)"
            ) from None


def check_mcp(settings: Settings) -> None:
    """OAuth of the MCP server: its URLs are made from auth.url."""
    mcp, auth = settings.mcp, settings.auth
    if mcp.enabled and mcp.oauth.enabled and auth.enabled and not auth.url.startswith(("https://", "http://")):
        raise ValueError(
            "auth.url is required by mcp.oauth (the URL users open kube-tower with, e.g. https://kube-tower.example.com/): "
            "the MCP clients find the OAuth endpoints from it. Set it, or mcp.oauth.enabled false (API keys only)"
        )
    for name in ("access_token_duration", "refresh_token_duration"):
        if getattr(mcp.oauth, name) <= 0:
            raise ValueError(f"mcp.oauth.{_camel(name)} must be a positive duration")


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(w.title() for w in rest)


def check_auth(auth: AuthSettings) -> None:
    """Roles of the users known, and someone able to log in when the login is on."""
    if clash := [r for r in auth.roles if r in BUILTIN_ROLES]:
        raise ValueError(f"auth.roles {', '.join(map(repr, clash))}: readonly and admin are built-in roles, choose another name")
    for name, role in auth.roles.items():
        if bad := [p for p in role.permissions if p != "*" and p not in PERMISSIONS]:
            raise ValueError(
                f"auth.roles.{name}.permissions {', '.join(map(repr, bad))}: expected * or some of {', '.join(PERMISSIONS)}"
            )
    roles = auth.role_names
    if bad := [u.name for u in auth.users if u.role not in roles]:
        raise ValueError(f"auth.users {', '.join(map(repr, bad))}: role must be one of {', '.join(roles)}")
    if auth.anonymous_role not in ("", *roles) or auth.anonymous_role == "admin":
        raise ValueError(
            f"auth.anonymousRole {auth.anonymous_role!r}: expected empty (login required), readonly or a role of auth.roles"
        )
    names = [u.name for u in auth.users] + (["admin"] if auth.admin else [])
    if len(set(names)) != len(names):
        raise ValueError("auth.users: each name once (admin is the built-in account unless auth.admin is false)")
    if bad := [k.name for k in auth.api_keys if k.role not in roles]:
        raise ValueError(f"auth.apiKeys {', '.join(map(repr, bad))}: role must be one of {', '.join(roles)}")
    keys = [k.name for k in auth.api_keys]
    if len(set(keys)) != len(keys):
        raise ValueError("auth.apiKeys: each name once")
    if bad := [k.name for k in auth.api_keys if not k.key_file and not k.key_env]:
        raise ValueError(f"auth.apiKeys {', '.join(map(repr, bad))}: set keyFile or keyEnv, where the key is read from")
    for key in auth.api_keys:
        try:
            key.expires_at()
        except (TypeError, ValueError):
            raise ValueError(
                f"auth.apiKeys {key.name!r}: expires {key.expires!r} is not a date (2027-06-30) or a time (2027-06-30T12:00:00Z)"
            ) from None
    oidc = auth.oidc
    if oidc.issuer:
        if not oidc.client_id:
            raise ValueError(
                f"auth.oidc.clientId is required with auth.oidc.issuer (or ${oidc.client_id_env}, set by the chart from the "
                "key clientId of auth.oidc.existingSecret)"
            )
        if not auth.url.startswith(("https://", "http://")):
            raise ValueError(
                "auth.url is required with auth.oidc.issuer: the URL users open kube-tower with "
                "(e.g. https://kube-tower.example.com/), the provider sends them back to <url>auth/callback"
            )
        if oidc.default_role not in ("", *roles):
            raise ValueError(f"auth.oidc.defaultRole {oidc.default_role!r}: expected empty or one of {', '.join(roles)}")
        if bad := [r for r in oidc.role_groups if r not in roles]:
            raise ValueError(f"auth.oidc.roleGroups {', '.join(map(repr, bad))}: expected one of {', '.join(roles)}")
    if auth.dex_url and not oidc.issuer:
        raise ValueError("auth.dexUrl: set auth.oidc.issuer to <auth.url>api/dex, the issuer of that Dex")
    if auth.enabled and not names and not oidc.issuer:
        raise ValueError("auth.enabled: no account to log in with, keep auth.admin, add auth.users or set auth.oidc")

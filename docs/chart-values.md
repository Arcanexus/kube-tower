# Chart values

Every value of the Helm chart `oci://ghcr.io/arcanexus/charts/kube-tower`. The application settings
under `config` are listed in [configuration](configuration.md); the guides explain each feature
([installation](installation.md), [clusters](clusters.md), [registries](registries.md),
[authentication](authentication.md), [vulnerabilities](vulnerabilities.md), [resources](resources.md), [scaling](scaling.md)).
The full list with comments is the chart's
[values.yaml](../charts/kube-tower/values.yaml).

| Value | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/arcanexus/kube-tower` | Image (amd64, arm64, arm/v7) |
| `image.tag` / `image.pullPolicy` | chart `appVersion` / `IfNotPresent` | Image tag (also the version shown by the UI) |
| `mode` | `single` | `single`: one pod with every role; `distributed`: one Deployment per group of roles, see [scaling](scaling.md) |
| `replicaCount` | `1` | Single mode: keep 1, the inventory lives in memory |
| `distributed.groups.<name>.roles` / `.replicas` / `.resources` / `.autoscaling` | controller ×2, ui ×1, worker ×2, trivy ×1 | Distributed mode: the Deployments and their roles; the trivy group always has 1 replica; `autoscaling` (ui, worker) from 1 to 4 pods with a damped `behavior`, see [scaling](scaling.md#sizing) |
| `distributed.groups.<name>.nodeSelector` / `.tolerations` / `.affinity` | top-level values | Scheduling of a group |
| `redis.valkey.enabled` | `false` | A Valkey Deployment through which the pods of the distributed mode talk, also keeping a copy of the inventory, see [scaling](scaling.md#redis--valkey). Distributed mode: this or `redis.url` is required |
| `redis.valkey.appendonly` | `true` | Valkey writes its data to an append-only file (fsync every second) in its volume, read back when it restarts |
| `redis.valkey.persistence.enabled` | `false` | A PersistentVolumeClaim for that volume (else an `emptyDir`: a new Valkey pod starts empty, the controller writes its copy again); the Deployment then uses the `Recreate` strategy |
| `redis.valkey.persistence.volumePermissions.enabled` | `false` | An init container (root, capabilities `CHOWN` and `FOWNER` only) that gives the volume to `podSecurityContext.runAsUser` before Valkey starts: for storage ignoring `fsGroup`, such as NFS (`Can't open or create append-only dir … Permission denied`) |
| `redis.valkey.persistence.existingClaim` / `.size` / `.storageClass` / `.accessModes` | `""` / `1Gi` / `""` (default class) / `[ReadWriteOnce]` | An existing claim, or the one the chart creates (kept on uninstall, `helm.sh/resource-policy: keep`) |
| `redis.valkey.generatePassword` | `true` | No password given (`redis.existingSecret`, `redis.password`): the controller creates the Secret `<release>-redis` with a random password (Role `get` on it and `create` on Secrets), read by Valkey and every kube-tower pod. At the first start the other pods wait (about a minute) until the kubelet mounts it |
| `redis.valkey.networkPolicy` | `true` | A NetworkPolicy letting only the kube-tower pods reach Valkey, even with `networkPolicy.enabled` off |
| `redis.valkey.image` / `.port` / `.resources` | `docker.io/valkey/valkey:9.2.2` / `6379` / 20m CPU, 64Mi | Valkey settings |
| `redis.url` | `""` | An existing Redis / Valkey instead (`redis://` or `rediss://`) |
| `redis.existingSecret` / `.passwordKey` / `.password` | `""` / `password` / `""` | Optional Redis password, also set on the chart's Valkey |
| `redis.keyPrefix` | `""` | Prefix of the keys of the distributed mode (empty: the release name) |
| `config` | see [configuration](configuration.md) | Application settings, rendered into a ConfigMap |
| `clusters` | `[]` | Remote clusters: Secrets created by the chart or `existingSecret`, see [clusters](clusters.md#registering-clusters-with-the-helm-chart) |
| `registries.credentials` | `[]` | Per registry credentials, existing Secret, inline password or cloud `provider` (`aws`, `gcp`, `azure`), see [registries](registries.md) |
| `registries.existingSecret` | `""` | A `kubernetes.io/dockerconfigjson` Secret |
| `registries.dockerConfigJson` | `{}` | Content of a `kubernetes.io/dockerconfigjson` Secret the chart creates |
| `registries.ca.existingConfigMap` / `.key` / `.pem` | `""` / `ca.crt` / `""` | CA certificates of internal registries, trusted by kube-tower and Trivy, see [registries](registries.md#tls-private-cas-and-insecure-registries) |
| `config.frameAncestors` | `[]` | Origins allowed to show kube-tower in an iframe (a dashboard); empty: none (`X-Frame-Options: DENY`), see [API](api.md) |
| `config.registries.useImagePullSecrets` | `false` | Reuse the image pull secrets of the workloads (adds `get` on secrets to the ClusterRole), see [registries](registries.md#reusing-the-image-pull-secrets) |
| `git.existingSecret` / `git.secretKey` | `""` / `token` | Existing Secret with a token for private git repositories holding charts or Helm value files (`$values/...`). Mounted as a file re-read at each request: a short-lived token rotated in the Secret (e.g. a GitHub App installation token from the External Secrets `GithubAccessToken` generator) is used without a restart |
| `git.token` | `""` | The same token inline, the chart creates the Secret |
| `git.tokenHosts` | `[]` | Hosts (keys of `config.git.rawUrlTemplates`) this token is sent to, e.g. `[github.com]`. Empty: every host, a GitHub token then also goes to gitlab.com (kube-tower logs a warning) |
| `git.hosts` | `[]` | A token of its own per git host: `host`, `existingSecret`, `secretKey` (`token`); wins over `git.existingSecret` for its host |
| `auth.enabled` | `true` | Login on the UI and the API, see [authentication](authentication.md) |
| `auth.admin` / `.users` / `.anonymousRole` | `true` / `[]` / `""` | Built-in `admin` account, local accounts (`name`, `role`, `existingSecret`, `passwordKey`), role of the visitors not logged in |
| `auth.roles` | `{}` | Roles besides `readonly` and `admin`: `{name: {permissions: [...], clusters: [...]}}`, see [RBAC](rbac.md) |
| `auth.existingSecret` | `""` | Secret with `admin.password` and `session.key`; empty: `<release>-auth`, created by kube-tower when missing |
| `auth.url` | `""` | URL users open kube-tower with, required by the SSO and by `mcp.oauth` |
| `auth.oidc.issuer` / `.existingSecret` / `.clientIdKey` / `.clientSecretKey` / `.clientId` | `""` / `""` / `clientId` / `clientSecret` / `""` | Single sign-on with an OIDC provider, see [authentication](authentication.md#single-sign-on-oidc) |
| `auth.oidc.adminGroups` / `.readonlyGroups` / `.roleGroups` / `.defaultRole` | `[]` / `[]` / `{}` / `readonly` | Roles from the groups of the user |
| `auth.oidc.name` / `.scopes` / `.usernameClaim` / `.groupsClaim` / `.caFile` | `SSO` / `openid profile email groups` / `preferred_username` / `groups` / `""` | Login button, claims, private CA |
| `dex.enabled` / `.name` / `.connectors` / `.env` / `.envFrom` | `false` / `Dex` / `[]` / `[]` / `[]` | Dex served by kube-tower on `<auth.url>api/dex`, like ArgoCD, see [authentication](authentication.md#dex-of-the-chart) |
| `dex.image` / `.resources` / `.nodeSelector` / `.tolerations` / `.affinity` | `ghcr.io/dexidp/dex:v2.46.1` / 10m CPU, 32Mi | Dex pod |
| `auth.sessionDuration` / `.metricsPublic` | `24h` / `true` | Session length; with `metrics.port: 0`, `/metrics` open for Prometheus or behind the login |
| `auth.apiKeys` | `[]` | API keys for scripts and home dashboards: `name`, `role`, `existingSecret`, `key` (default `apiKey`), `expires` (optional), see [authentication](authentication.md#api-keys) |
| `auth.summaryPublic` | `false` | `/api/summary` behind the login (an API key...) or open for home dashboards |
| `mcp.enabled` / `.actions` | `false` / `true` | [MCP server](mcp.md) on `<auth.url>mcp` for AI agents; the action tools for the roles with their permission |
| `mcp.oauth.enabled` / `.accessTokenDuration` / `.refreshTokenDuration` / `.redirectUris` | `true` / `1h` / `30d` / `[]` | OAuth with kube-tower as the authorization server (needs `auth.url`); redirect URLs clients may register (patterns) |
| `notifications.events` / `.maxLines` / `.url` | `[cluster-unreachable, cve-critical-fixable, update-major]` / `10` / `""` | What a scan tells on ntfy when it is new, lines per kind, link of the messages (empty: `auth.url`), see [notifications](notifications.md) |
| `notifications.targets` | `[]` | ntfy servers and topics: `name`, `url`, `topic`, `existingSecret` and `tokenKey` (default `token`) of an access token |
| `ntfy.enabled` / `.url` / `.topic` / `.existingSecret` | `false` / `""` / `kube-tower` / `""` | An [ntfy server of the chart](notifications.md#ntfy-of-the-chart), added to the targets as `ntfy`; `url` is its address for phones and browsers (own host name); the Secret holds `users`, `tokens` and `token` |
| `ntfy.config` / `.existingClaim` / `.ingress.*` | `{}` / `""` / disabled | More keys of its `server.yml`, PVC of its messages, Ingress on the host of `ntfy.url` |
| `ntfy.image` / `.resources` / `.nodeSelector` / `.tolerations` / `.affinity` | `docker.io/binwiederhier/ntfy:v2.39.0` / 10m CPU, 32Mi | ntfy pod |
| `config.mutes` | `[]` | Updates and vulnerabilities accepted for now, see [muting](muting.md) |
| `rbac.admissionPolicy` | `auto` | ValidatingAdmissionPolicy narrowing `create` on Secrets and `patch` on pods to kube-tower's own (Kubernetes 1.30+), see [permissions](permissions.md#admission-policy); `true` / `false` |
| `rbac.create` | `true` | Read-only ClusterRole and Role for cluster Secrets (and, with `auth.enabled`, `get` / `create` on the auth Secret) |
| `serviceAccount.create` / `.name` / `.annotations` | `true` / `""` / `{}` | ServiceAccount |
| `service.type` / `service.port` | `ClusterIP` / `80` | Service |
| `ingress.*` | disabled | Standard ingress settings |
| `proxy.forwardedAllowIps` | `*` | Addresses or CIDRs (comma-separated) allowed to set `X-Forwarded-Proto` / `X-Forwarded-For`: the ingress controller pods, e.g. the pod CIDR, see [network](network.md#behind-an-ingress) |
| `metrics.port` | `9090` | Port of the controller serving `/metrics` without login, not published by the ingress (port `metrics` of the Service, scraped by the ServiceMonitor); `0`: `/metrics` on the UI port |
| `serviceMonitor.enabled` / `.interval` / `.scrapeTimeout` | `false` / `5m` / `""` | Prometheus operator ServiceMonitor (`honorLabels: true`) |
| `serviceMonitor.labels` / `.metricRelabelings` | `{}` / `[]` | Extra labels (e.g. `release: kube-prometheus-stack`) and relabelings |
| `grafanaDashboard.enabled` | `false` | ConfigMap holding the [Grafana dashboard](metrics.md#grafana-dashboard) |
| `grafanaDashboard.namespace` / `.labels` / `.annotations` | release ns / `grafana_dashboard: "1"` / `{}` | Where and how the Grafana sidecar finds it |
| `trivy.enabled` | `true` | Init container copying the Trivy CLI into the pod, see [Trivy setups](vulnerabilities.md#trivy-setups) |
| `trivy.image.repository` / `.tag` / `.pullPolicy` | `ghcr.io/aquasecurity/trivy` / `0.76.2` / `IfNotPresent` | Image the Trivy CLI is copied from (amd64, arm64) |
| `trivy.cacheSizeLimit` | `3Gi` | `emptyDir` holding the Trivy database (standalone mode) |
| `trivy.server.enabled` | `false` | Trivy server Deployment and Service; kube-tower then scans in client mode |
| `trivy.server.image` | `{}` (= `trivy.image`) | Image of the Trivy server, merged over `trivy.image` |
| `*.image.digest` (`redis.valkey`, `dex`, `ntfy`, `trivy`, `krr`) | `""` | The default images of the chart are pulled by digest (`tag@sha256:…`), checked when the chart is released. Another `tag` is pulled as it is; `digest` pins it |
| `trivy.server.port` | `4954` | Port of the Trivy server Service |
| `trivy.server.cacheSizeLimit` | `3Gi` | `emptyDir` holding the database of the Trivy server |
| `trivy.server.resources` | 100m CPU / 256Mi requests, 1Gi memory limit | Trivy server resources |
| `trivy.server.nodeSelector` / `.tolerations` / `.affinity` | | Trivy server scheduling |
| `config.vulnerabilities.*` | see [configuration](configuration.md#vulnerabilities) | Trivy Operator reports, scan settings, ignored images; the Trivy modes are in [Trivy configuration](configuration.md#trivy-configuration) |
| `config.security.*` | `enabled: true`, `exposedSecrets: true` | Trivy Operator security reports of the [Security](security.md) page, see [audit](configuration.md#audit) |
| `krr.enabled` | `false` | A [krr](resources.md) Deployment and Service for the CPU and memory recommendations of the Resources page; turns `config.resources.enabled` on and sets `config.resources.serverUrl` |
| `krr.image` | `robustadev/krr:v1.31.3` | Official krr image (amd64, arm64) |
| `krr.port` / `.concurrency` | `8080` / `2` | Port of the krr Service; clusters analysed at the same time |
| `krr.resources` | 100m CPU / 512Mi requests, 2Gi memory limit | krr pod resources (krr loads the history of every container of a cluster) |
| `krr.extraEnv` | `[]` | e.g. `CERTIFICATE` (base64 PEM) to trust the private CA of a Prometheus |
| `krr.serviceProxy.enabled` | `true` | `services/proxy` on the local cluster, for the Prometheus krr finds there; left out when the `config.resources.prometheus` entry of that cluster gives a `url` |
| `krr.serviceProxy.resourceNames` | `[]` | Limit `services/proxy` to these Services, as krr names them (`<service>:<port>`, e.g. `kube-prometheus-stack-prometheus:9090`); empty: every Service of the cluster |
| `krr.networkPolicy.egressPorts` | `9090/TCP` | Ports of Prometheus reached directly, besides `networkPolicy.egress.ports` |
| `krr.nodeSelector` / `.tolerations` / `.affinity` | | krr pod scheduling |
| `config.resources.*` | see [configuration](configuration.md#resources-krr) | krr strategy and options, namespaces, interval, Prometheus per cluster |
| `startupProbe` / `livenessProbe` / `readinessProbe` | 5 min to start, then every 20s / 10s | Probes on `/healthz` (the chart sets `httpGet`); `null` disables one |
| `resources` | 50m CPU / 256Mi requests, 1536Mi memory limit | kube-tower pod resources (Trivy scans in standalone mode need the memory) |
| `nodeSelector`, `tolerations`, `affinity`, `podAnnotations`, `podLabels`, `imagePullSecrets` | | Usual pod settings |
| `extraInitContainers`, `extraEnv`, `extraVolumes`, `extraVolumeMounts` | `[]` | Added to the kube-tower pod, e.g. to copy an [exec plugin](clusters.md#managed-clusters-eks-gke-aks-exec-plugins) |
| `podSecurityContext`, `securityContext` | non-root, read-only root FS | Hardened by default |
| `networkPolicy.enabled` | `false` | NetworkPolicies of the kube-tower pod (with the egress to the ntfy of the chart), the Trivy server, krr, Dex and Valkey, see [network policies](network.md#network-policies) |
| `networkPolicy.ingress.from` | `[]` (any pod) | Who may reach the UI and API (port `http`) |
| `networkPolicy.ingress.metricsFrom` | `[]` (any pod) | Who may reach `/metrics` (port `metrics`, Prometheus) |
| `networkPolicy.egress.ports` / `.to` / `.extra` | `443`, `6443` / anywhere / `[]` | What kube-tower may reach besides DNS and the Trivy server |

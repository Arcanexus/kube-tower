# Troubleshooting

Start with the **scan errors** (the count next to the scan status, top right of every page) (collection and version check
errors) and the `message` under each `error` status. Each message says what failed, the HTTP or
Kubernetes status, and what to do; the Logs tab of the Administration page and the pod logs
(`kubectl -n kube-tower logs deploy/kube-tower`) give the details (set `logs.level: DEBUG` to see
every request).

## Startup and configuration

| Symptom | Cause | Fix |
| --- | --- | --- |
| `unknown setting 'xxx'` at startup | Typo in `config` | Keys are camelCase, see [configuration](configuration.md) |

## Login

| Symptom | Cause | Fix |
| --- | --- | --- |
| The login page says *kube-tower is creating its auth Secret* | First start: the controller creates the Secret `<release>-auth`, the ui pods see it once the kubelet has mounted it (about a minute) | Wait a minute. If it lasts, check the controller logs: `rbac.create: false` needs a Role with `get` on that Secret and `create` on Secrets, or bring one with `auth.existingSecret` |
| Lost password of `admin` | | Read it: `kubectl -n kube-tower get secret kube-tower-auth -o jsonpath='{.data.admin\.password}' \| base64 -d`; or change its `admin.password` key (the open sessions of `admin` close) |
| Scripts get `401` from the API after an upgrade to 1.1 | The login is on by default | Call the API with the Basic auth of a local account (`curl -u admin:$PASSWORD`), or set `auth.enabled: false` |
| *Too many failed logins for this account*, or `429` from the API with Basic auth | 5 wrong passwords for that account within 5 minutes (a guesser, or a script with an old password): it is locked until the first of them is 5 minutes old | Wait the time given (`Retry-After`); the log line `failed login for '<name>' from <address>` tells who tried. Give scripts an [API key](authentication.md#api-keys) instead of a password |

## Clusters

| Symptom | Cause | Fix |
| --- | --- | --- |
| `cannot list pods: 403 Forbidden` | The ServiceAccount used for that cluster lacks a permission | Apply `deploy/remote-cluster-rbac.yaml` on remote clusters; check `rbac.create` locally |
| A cluster Secret is ignored (cluster missing from the Clusters tab) | Cluster Secrets are read by name: a labelled Secret created outside the chart is not listed | Reference it with `clusters[].existingSecret` or `config.clusters.secretNames`, or set `config.clusters.listSecrets: true` (see [clusters](clusters.md#finding-cluster-secrets-by-label-optional)) |
| `cannot list secret cluster secrets in namespace …: 403` | `config.clusters.listSecrets` (or `useArgocdSecrets` without `argocdSecretNames`) is set but the Role does not allow `list` | Set it in the Helm values (the chart grants `list`), not only in the ConfigMap |
| `listing the ArgoCD cluster Secrets reads every Secret of namespace argocd` or `no ArgoCD cluster Secret in namespace argocd` (warning) | `config.clusters.useArgocdSecrets` without `argocdSecretNames`: kube-tower may read every Secret of the ArgoCD namespace | Set `argocdSecretNames` to the names given in the message, or `useArgocdSecrets: false` when there is no ArgoCD cluster Secret |
| Cluster `unreachable` | Wrong `server`, network policy or firewall, expired token, bad CA | Test from the pod: `kubectl -n kube-tower exec deploy/kube-tower -- python -c "import urllib.request,ssl;print(urllib.request.urlopen('https://<server>/version', context=ssl._create_unverified_context()).read())"` |
| `exec / AWS auth is not supported in the ArgoCD format` | The ArgoCD-format cluster Secret uses `execProviderConfig` or `awsAuthConfig` | Use a ServiceAccount token (`bearerToken`), or a `kubeconfig` key with an allowed exec plugin, see [managed clusters](clusters.md#managed-clusters-eks-gke-aks-exec-plugins) |
| `exec command '…' is not allowed` | The kubeconfig of the cluster Secret runs an exec plugin not listed in `clusters.execCommands` | Add the command, exactly as written in the kubeconfig, to `config.clusters.execCommands`, or use a ServiceAccount token |
| `… (a file path) is not supported` / `auth-provider is not supported` | The kubeconfig points to files of the pod or uses a legacy auth provider | Put the content inline (`token`, `*-data` keys), or use an exec plugin |
| The Clusters page shows *not looked up* for the Kubernetes CVEs, or no *EOL* tag | The controller cannot reach `endoflife.date` or `api.osv.dev` (the log says `cannot read the end of life…` or `cannot read the vulnerabilities…`) | Allow them in the egress of the controller, point `config.kubernetesVersions.endOfLifeUrl` and `osvUrl` to mirrors, or turn it off with `config.kubernetesVersions.enabled: false` (see [Clusters page](ui-clusters.md#where-the-data-comes-from)) |

## Registries and images

| Symptom | Cause | Fix |
| --- | --- | --- |
| Images in `error` with `cannot get a pull token …: HTTP 401` or `cannot list the tags of …: HTTP 401/403` | Private repository or wrong credentials | Add [registry credentials](registries.md); check the Administration page shows them as `loaded` and `accepted` (`refused` gives the registry's answer) |
| Images in `error` with `… did not answer before registries.timeout` | Slow or throttling registry (often Docker Hub with many anonymous requests) | Add Docker Hub credentials, lower `registries.concurrency`, increase `registries.timeout`; requests are already retried `registries.retries` times |
| Images in `error` with `cannot open a connection to … before registries.timeout` | No route from the pod to the registry: egress network policy, firewall, proxy, or IPv6 without connectivity | Test from the pod: `kubectl -n kube-tower exec deploy/kube-tower -- python -c "import httpx;print(httpx.get('https://registry-1.docker.io/v2/').status_code)"` (401 means reachable) |
| `… uses http://…: refused, only https:// is allowed` | A registry token service or redirect, a Helm repository with credentials, or a git raw URL template (with a git token) uses plain `http://`: the credentials would travel in clear text | Use the `https://` URL of the repository (or of `git.rawUrlTemplates`); for an internal Helm repository without TLS, remove its credentials |
| `no AWS identity for provider aws` / `no Azure identity for provider azure` | A registry has a cloud `provider` but the pod has no such identity | Annotate the ServiceAccount (IRSA role, Azure client id) and, for Azure, add the pod label `azure.workload.identity/use: "true"`, see [registries](registries.md#cloud-registries-tokens-from-the-identity-of-the-pod) |
| `cannot get an Amazon ECR token … (ecr:GetAuthorizationToken): HTTP 400/403` | The IAM role lacks `ecr:GetAuthorizationToken` | Attach `AmazonEC2ContainerRegistryReadOnly` to the role |
| `cannot reach the GKE metadata server …` | `provider: gcp` outside GKE, or the NetworkPolicy blocks `169.254.169.254:80` | Enable Workload Identity, allow the metadata server, or use a JSON key as static credentials |
| `certificate verify failed: unable to get local issuer certificate` | A registry (or a TLS-intercepting proxy) uses a private CA | Give the CA with `registries.ca`, see [registries](registries.md#tls-private-cas-and-insecure-registries) |
| `cannot read N image pull secret(s) …: 403 Forbidden` | `useImagePullSecrets` is set but the cluster's RBAC lacks `get` on secrets | Keep `rbac.create` locally; on remote clusters uncomment the secrets rule of `deploy/remote-cluster-rbac.yaml` |
| Images in `error` with `HTTP 429 Too Many Requests (retry in …)` | Rate limit of the registry. kube-tower already waits as long as the registry asks (`Retry-After`, up to 60 s) and pauses every request to that host meanwhile; beyond, the images of that host fail at once until the time given | Add credentials for the registry (anonymous requests are limited), use an account with a higher limit, lower `registries.concurrency`, scan less often (`refreshInterval`), then *Retry what failed* once the time has passed |
| `ghcr.io` images in `error` with `HTTP 429` | ghcr.io limits the tags listed per minute (44000 tags): a few repositories with tens of thousands of tags (CI builds, e.g. `immich-app/immich-server`) use it up | Handled: requests to ghcr.io wait and are retried (up to 4 times); credentials for ghcr.io (a GitHub token with `read:packages`) may get a higher limit; ignore unneeded repositories with `images.ignore` |
| Log `… has more than N tags: only the first … pages were read` | Repository with more tags than `images.maxTagPages` × 1000 | Raise `images.maxTagPages`, else the latest version can be missed |
| Log `registry-1.docker.io: no pulls left in the current window` | Docker Hub pull quota used up (it counts image pulls: Trivy's vulnerability scans pull the images it scans; kube-tower's own version checks only read tags and digests, which are not counted) | Credentials of an account with a higher limit, or a higher `vulnerabilities.trivy.rescanInterval` (images are scanned again less often) |

## Helm charts

| Symptom | Cause | Fix |
| --- | --- | --- |
| A chart in `error` with `cannot read the index.yaml of the Helm repository …: HTTP 401` | Private Helm repository | Add credentials for the repository host |
| A git chart in `error` with `cannot read <path>/Chart.yaml at <ref> in <repo>: HTTP 404` | Private git repository, wrong `path`, or the Application is not a Helm chart | Set `git.existingSecret` with a token; for non GitHub/GitLab hosts add a `git.rawUrlTemplates` entry |
| `no raw URL template for git host …` | Self-hosted git (Gitea, Bitbucket…) | Add a template, e.g. `gitea.example.com: https://gitea.example.com/{owner}/{repo}/raw/{ref}/{path}` |
| No Helm charts at all | ArgoCD Applications live in another namespace, or neither ArgoCD nor Flux is installed | Set `config.helm.applicationNamespaces` (`[]` = all namespaces); for charts installed with the helm command, `config.helm.releases: true` |
| A Helm release is *unknown*: `repository unknown` | Helm does not record the repository and Artifact Hub has no chart with this name | Add it to `config.helm.repositories`, see [chart sources](chart-sources.md) |
| A Helm release is checked against the wrong repository | Artifact Hub picked another package with the same name | Add the right one to `config.helm.repositories` |

## Versions

| Symptom | Cause | Fix |
| --- | --- | --- |
| A chart deployed as `28.4.0+4` is `up-to-date` although the repository publishes `28.4.0` | Build metadata (`+4`) does not order versions in SemVer: both are the same version | Expected |
| A tag reported `up-to-date` although a newer version exists | The newer version has a different tag shape (`1.2.3` vs `1.3.0-alpine`), another [versioning scheme](statuses.md#versioning-schemes) (`7` vs `4521`) or is a pre-release | Expected: kube-tower only compares tags of the same shape and scheme; enable `includePrerelease` for pre-releases |
| An image is `outdated` with `new digest` while its tag is the latest | The tag was pushed again with a new build (see [tags pushed again](statuses.md#tags-pushed-again)); a node still keeps the old build under the tag | Pull the new build (restart with `imagePullPolicy: Always`, or pin the digest shown in the details), or `images.checkPushedAgain: false` |
| Floating tag (`latest`) always `unknown` | No running digest known (workload not running, image not on nodes) | Expected; it becomes checkable once the image runs |

## Vulnerabilities

- **`trivy binary 'trivy' not found`**: Trivy is not installed: with the chart, set `trivy.enabled: true`;
  otherwise install it and set `vulnerabilities.trivy.binary`.
- **The pod stays in `Init` (`ImagePullBackOff` on the `trivy` init container)**: the node cannot pull
  `trivy.image` (no `arm/v7` variant, registry not reachable): use a mirror or set `trivy.enabled: false`.
- **`cannot download the Trivy database`**: the pod cannot reach `mirror.gcr.io` / `ghcr.io`
  (database registries). Allow them, or use a Trivy server that can.
- **`remote error: ... UNAUTHORIZED` / `DENIED`**: private image: add credentials for its registry.
- **The pod is OOMKilled or evicted**: standalone mode needs memory and disk for the database. Raise
  `resources.limits.memory` / `trivy.cacheSizeLimit`, lower `concurrency`, or enable `trivy.server`.
- **An image stays `not scanned`**: it has no report at all. Either it matches `vulnerabilities.ignore`,
  or `vulnerabilities.trivy.enabled` is `false` and Trivy Operator has no `VulnerabilityReport` for it
  (`kubectl get vulnerabilityreports -A | grep <image>`: the operator may not have scanned it yet, or its
  scan job failed), or the vulnerability phase of the last scan did not finish. A controller that
  starts with a stored snapshot whose vulnerability phase did not finish (it was restarted during
  that phase) runs it at once, once only (no loop if that phase stops the controller again); a vulnerability phase that fails gives the images it did not scan
  `scan failed` with the reason (retried by *Retry what failed* on the Administration page).

## CPU and memory recommendations (krr)

The Resources page shows, for each cluster, the message of its last krr run. The usual ones (Prometheus
not found, not enough history, kube-state-metrics missing, token refused) and their fix are in
[resources](resources.md#troubleshooting). The krr pod logs each run and each refused request
(`kubectl logs deploy/<release>-krr`).

## Performance and distributed mode

| Symptom | Cause | Fix |
| --- | --- | --- |
| Scan takes long | Many images or slow registries | Increase `registries.concurrency`, ignore irrelevant images with `images.ignore` |
| Log `the web server was blocked for …s` and pages slow during scans | The scan threads share the CPU (the Python GIL) with the web server | Give the pod more CPU (`resources`), or use the [distributed mode](scaling.md) so the scans run in other pods; if it persists, open an issue with the logs around the warning |
| Distributed mode: log `Valkey cannot be reached` or `cannot read the tasks from Valkey`, pages frozen on an old state | The pods talk through Valkey only: it is down, its password is wrong, or a NetworkPolicy blocks it | `kubectl -n kube-tower get pods -l app.kubernetes.io/component=valkey`, check `redis.url` / `redis.existingSecret`; the pods try again with growing delays and catch up once it answers |
| Pages empty after an outage of the cluster (API or DNS down), log `scan failed` | The scan failed or reached no cluster; before 1.5.0 the next try came only after `refreshInterval`, and a controller taking its Lease back while Valkey was unreachable started empty | Click *Scan now*, or wait: the scan is tried again after 1, 5, 15 then every 30 minutes. The log line `scan failed: …` gives the cause and its traceback. Set `redis.valkey.persistence.enabled` so a new Valkey pod keeps the inventory |
| Valkey in `CrashLoopBackOff`: `directory '/data' is not writable by current user` / `Can't open or create append-only dir appendonlydir: Permission denied` | `redis.valkey.persistence` on storage that ignores `fsGroup` (NFS, csi-driver-nfs) | Set `redis.valkey.persistence.volumePermissions.enabled: true`, or turn `persistence.enabled` off |
| Distributed mode: an action (Scan now, rescan) answers `the controller cannot be reached: no answer within 45s` | No active controller reads the actions in Valkey (it is starting, or a standby is taking over) | Wait about 15 s for the standby to take over; check the controller pods and their Lease (`kubectl -n kube-tower get lease`) |

## Metrics and Grafana

| Symptom | Cause | Fix |
| --- | --- | --- |
| A Grafana table (*Workloads running an outdated image*…) shows `found duplicate series for the match group … many-to-many matching not allowed`, the counts are doubled | Prometheus scrapes kube-tower twice (the chart's ServiceMonitor and a static scrape configuration): every series comes twice, with a different `job` | Pick one job in the **Job** selector of the dashboard, or remove one of the two scrapes ([metrics](metrics.md#scraping)) |

# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.6.0] - 2026-12-31

### Added

- MCP server for AI agents (`mcp.enabled`, off by default): Claude (claude.ai, Desktop, Code), Cursor, VS Code or
  any MCP client asks kube-tower on `<auth.url>mcp` what is outdated, vulnerable or failing. Streamable HTTP
  without session (any ui replica answers), protocol `2026-07-28` and the earlier revisions from `2025-03-26`.
  14 tools: `get_summary`, `list_todo`, `list_images`, `get_image`, `list_charts`, `get_chart`,
  `list_vulnerabilities`, `get_vulnerability`, `list_clusters`, `get_scan_status`, and the actions
  `start_scan`, `rescan_image`, `rescan_chart`, `retry_failed`, offered only to the roles with the `scan`,
  `rescan` or `retry` permission (`mcp.actions: false`: none). Agents see what their key or user sees (roles,
  clusters, mutes). They log in with an API key of `auth.apiKeys`, or with OAuth 2.1 (`mcp.oauth`, needs
  `auth.url`): kube-tower is the authorization server of its MCP server, with dynamic client registration,
  PKCE S256 and a page where the user, logged in as usual (local account or SSO), approves the agent and
  chooses whether it may start scans. Nothing is stored: client ids, codes and tokens are signed with a key
  derived from `session.key`; an access token (1 hour) only opens `/mcp`, a refresh token lasts 30 days, a new
  password ends them. The Administration API tab shows the MCP server card. New documentation page *MCP*.

## [1.5.2] - 2026-12-28

### Changed

- Dependencies (minor and patch releases): fastapi 0.168.1 → 0.168.4, uvicorn 0.57.0 → 0.58.0,
  prometheus-client 0.26.0 → 0.27.0, `opentelemetry-api` 1.46.1 → 1.46.2; tests: fakeredis 2.41.0 → 2.42.0;
  CI: `helm/kind-action` 1.14.0 → 1.15.2.

## [1.5.1] - 2026-12-24

### Fixed

- Images: with a newer major version, the *Latest minor/patch* column showed the version without its digest
  (the *Latest major* column had one). The digest of the latest minor or patch release is now read and shown
  below it, highlighted when it differs from the current one, in the list and the image panel.

## [1.5.0] - 2026-12-24

### Added

- Muting (`mutes`, Helm values `config.mutes`): accept an update or a vulnerability for now with a rule: an
  image (`registry/repository` or the whole reference) or a chart (subcharts too) with `version`, an fnmatch
  pattern on the versions proposed, or a vulnerability (`cve`, on every image or on those matching `image`),
  each with a `reason` and an optional `expires`. A muted update shows up to date with a *muted* badge and
  comes back as soon as a version outside the pattern is published; muted vulnerabilities leave the counts
  and are listed apart in the image panel. The Overview, `/api/summary`, the metrics and the notifications
  leave muted items out. **muted** chips on the Images and Helm charts pages, a *Muted updates and
  vulnerabilities* card in Administration > Credentials and settings (what each rule mutes now, expired
  rules), metric `kube_tower_muted{kind}`, shown in the *over time* graphs of the Grafana dashboard. New
  documentation page *Muting*.
- Notifications on ntfy: after each scan, one message with what is new since the scan before, by default an
  unreachable cluster, a critical vulnerability with a fix and a new major version of an image or a chart
  (`notifications.events`: also `cve-critical`, `cve-high-fixable`, `update-minor`), at most
  `notifications.maxLines` lines per kind, high priority for the urgent ones, a tap opens kube-tower. The
  first scan without a stored snapshot is the reference; vulnerabilities are compared once both scans have
  finished theirs; muted items are never told. Targets (`notifications.targets`: ntfy server, topic,
  access token from `existingSecret`, read at each message), new tries on `429` and `5xx`, and a test
  message from the connectivity test of the Administration. New documentation page *Notifications*.
- Helm chart: `ntfy.enabled` deploys an ntfy server of its own (access control on, users and tokens from
  `ntfy.existingSecret`, optional Ingress and PersistentVolumeClaim, `server.yml` keys in `ntfy.config`),
  added to the targets as `ntfy`, with the NetworkPolicy egress to it.
- The image and the chart are signed with cosign (keyless, the identity of the GitHub Actions workflow, in
  Sigstore's transparency log). The image carries an SBOM and the provenance of each platform (BuildKit
  attestations) and an SPDX SBOM attested with cosign, also attached to each GitHub Release
  (`kube-tower-vX.Y.Z.spdx.json`). New documentation page *Signed images and SBOM*.

### Security

- Helm chart: a ValidatingAdmissionPolicy (`rbac.admissionPolicy`, `auto`: Kubernetes 1.30+) narrows what RBAC
  cannot: the ServiceAccount of kube-tower only creates its own Secrets (`create` on Secrets could create any
  Secret of the namespace), and only changes the active-controller label of its own pods (`patch` on pods could
  change the image of any pod of the namespace, in distributed mode).
- `config.clusters.useArgocdSecrets` without `argocdSecretNames` (kube-tower may then read every Secret of the
  ArgoCD namespace): a warning at the first scan gives the names of the ArgoCD cluster Secrets found, to put in
  `argocdSecretNames`, or says there is none (`useArgocdSecrets: false`); the chart notes say it too.
- Pinned dependencies: the Python packages of the image, transitive ones included, are installed from a lock
  with the hashes of their files (`src/requirements.txt`, generated from `src/requirements.in`), the base image
  is pinned by digest, and the default side images of the chart (Valkey, Dex, ntfy, Trivy, krr) are pulled by
  digest. `image.digest` pins another one. A package or an image changed under the same version no longer gets
  in.
- `proxy.forwardedAllowIps` (Helm value, `FORWARDED_ALLOW_IPS` of the ui pods): who may set `X-Forwarded-Proto`
  and `X-Forwarded-For`, `*` by default; set it to the pod CIDR. The address of a failed login in the logs
  is the one uvicorn trusts: it was the first entry of `X-Forwarded-For`, written by the client.
- Git token per host: `git.tokenHosts` (setting `git.tokenHosts`) says which hosts get the git token, and
  `git.hosts` (setting `git.tokenFiles`) gives a host a token of its own from an existing Secret. The one git
  token was sent to every host of `git.rawUrlTemplates`, so a GitHub token also went to gitlab.com. Without
  `tokenHosts` it still is, with a warning at startup.
- CI: every GitHub Action pinned by commit SHA (the version in a comment, updated by Dependabot): a moved tag of a third-party action can no
  longer run other code with the rights to publish and sign the image.
- Security headers on every answer: `Content-Security-Policy` (`frame-ancestors 'none'; base-uri 'self';
  object-src 'none'`), `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `X-Content-Type-Options: nosniff`,
  and `Strict-Transport-Security` in https. Another site could show kube-tower in a frame and get a click on a
  button under a decoy (clickjacking). `frameAncestors` (Helm value `config.frameAncestors`) lists the origins
  allowed to frame it, for a dashboard.
- `/metrics` on a port of its own on the controller (Helm value `metrics.port`, `9090`, setting `metricsPort`,
  `KUBE_TOWER_METRICS_PORT`), without login and not published by the ingress: with `auth.metricsPublic: true`
  (the default), the whole inventory (clusters, workloads, images, vulnerabilities) was readable without login
  through the ingress. The ServiceMonitor scrapes the new port; `networkPolicy.ingress.metricsFrom` says who
  may reach it. `metrics.port: 0` keeps `/metrics` on the UI port.
- Login: after 5 wrong passwords within 5 minutes, on the login page or in the Basic auth of the API
  (which had no delay at all), the account is locked until the first of them is 5 minutes old: the
  password is no longer checked, the login page says so and the API answers `429` with `Retry-After`.
- Single sign-on: the signature of the ID token is now checked with the keys of the provider (`jwks_uri`)
  when it is RS256, RS384 or RS512 (Dex and most providers), instead of trusting the token endpoint
  alone. That matters for the Dex of the chart, reached in plain http inside the cluster. Other
  algorithms are accepted from an https token endpoint only.
- Helm chart, `krr.enabled`: `services/proxy` (requests to any Service of the cluster through the API
  server) is no longer granted when the `config.resources.prometheus` entry of the cluster kube-tower runs
  in gives a `url`, nor with `krr.serviceProxy.enabled: false`, and `krr.serviceProxy.resourceNames`
  limits it to the Prometheus Services (`kube-prometheus-stack-prometheus:9090`).
- Helm chart: the Valkey of the chart had no password unless one was given, so any pod of the cluster that
  reached it could read the registry credentials carried by the tasks, show a forged inventory to the users
  or start scans without logging in. With no password given (`redis.valkey.generatePassword`, default on),
  the controller now creates the Secret `<release>-redis` with a random password, read by Valkey
  and by every kube-tower pod (a mounted file, re-read at each new connection). A NetworkPolicy lets only
  the kube-tower pods reach Valkey, now even with `networkPolicy.enabled` off (`redis.valkey.networkPolicy`).
- A payload read from Valkey (task, result, snapshot) is refused past 512 MB once decompressed, so a forged
  message cannot fill the memory of a pod.

### Fixed

- Distributed mode, first start with a generated Valkey password: the worker, trivy and ui pods logged
  `Authentication required` for about a minute, until the kubelet mounted the Secret the controller had
  just created. They now wait for the password (`waiting for the Valkey password…`) and connect once it is
  there.
- Distributed mode: during a scan the controller publishes the inventory in Valkey at most every 15 seconds
  instead of after every task result (each ui pod read and decoded the whole inventory again every 2
  seconds); the progress still goes out every 2 seconds, and the final inventory at once.
- With mute rules, every page, panel, poll and `/api/summary` applied the rules to the whole inventory
  again, holding the process meanwhile (about 0.3 s per request with 400 images of 150 vulnerabilities
  and 30 rules). The muted inventory is now computed once per change of the inventory or of the active
  rules, for the pages, the metrics and the *Muted updates and vulnerabilities* card.
- After an outage of the cluster (API or DNS down) the inventory stayed empty for hours: a scan that fails,
  or reaches no cluster, is now tried again after 1, 5, 15 then every 30 minutes (at most
  `refreshInterval`) instead of after `refreshInterval`; a controller taking its Lease back gives Valkey
  about 2 minutes to answer, then keeps the inventory it has in memory when Valkey is down, lost its data
  or holds an older one, and writes it back.
- `log.exception` lines (`scan failed`…) had no cause in the `json`, `logfmt` and `custom` formats: they
  now carry the traceback (`exception` key in `json`), and `scan failed: <reason>`.
- Helm chart: the Valkey of the chart had no persistence at all. It now writes an append-only file
  (`redis.valkey.appendonly`, default on) and `redis.valkey.persistence` (`enabled`, `existingClaim`,
  `size`, `storageClass`, `accessModes`) puts it on a PersistentVolumeClaim, so a new Valkey pod keeps the
  inventory. `redis.valkey.persistence.volumePermissions.enabled` adds an init container giving the volume
  to the user of the pods, for storage that ignores `fsGroup` such as NFS.

## [1.4.0] - 2026-12-19

### Added

- `GET /api/summary`: the counters of the Overview as one flat JSON object (images and charts to update,
  minor/patch and major updates, critical and high CVEs, images with critical CVEs, fixable critical CVEs,
  to do, clusters, last scan), with `cluster` and `running` as the filters of the UI. Behind the login like the rest of the API;
  `auth.summaryPublic: true` opens it.
- API keys (`auth.apiKeys`): keys for scripts and home dashboards, sent as `X-API-Key` or
  `Authorization: Bearer`, each with a name, a role (permissions and clusters from RBAC) and an optional
  expiration (`expires`: last day or exact time), declared in the values with the key in a Secret (read
  at each request: rotated without restart). Keys have a fixed format, `kt_` followed by 32 to 256
  letters, digits, `-` or `_` (a prefix secret scanners can look for); a key in another format never works.
  Unknown and expired keys get a `401` that says why; the API tab of the Administration lists the keys and
  their state, never their values.
- New documentation page *Homepage and dashboards*: a kube-tower widget on Homepage (customapi), Dashy,
  Glance and Homarr, from `/api/summary` and an API key.

### Changed

- `opentelemetry-api` 1.45.0 → 1.46.1: 1.46.1 works with fastapi again (1.46.0 made every page answer
  `500`, see 1.3.7). fastapi 0.165.0 → 0.168.1, uvicorn 0.55.0 → 0.57.0, redis 8.2.0 → 8.2.1, PyYAML
  6.0.4 → 6.0.5 (minor and patch releases).

### Fixed

- Grafana dashboard: the *Workloads running an outdated image* table failed with `found duplicate series for
  the match group ... many-to-many matching not allowed` when a Prometheus scrapes kube-tower twice (the
  chart's ServiceMonitor and a static scrape configuration), and every count was doubled. A **Job** selector
  (the jobs of `kube_tower_build_info`) now filters every query of the dashboard on one job.

## [1.3.7] - 2026-12-10

### Changed

- Helm chart: Valkey image `9.2.1` → `9.2.2` (patch release).

### Fixed

- Helm charts: a version with build metadata (`gitea` `28.4.0+4` deployed, `28.4.0` published) was shown with
  an update arrow `28.4.0+4 → 28.4.0` and `28.4.0` as its latest minor/patch release, although its status was
  `up-to-date`. As in SemVer, what follows `+` is ignored: the arrow only shows a newer version, and the
  *Latest minor/patch* column keeps the deployed version.
- Every page answered `500` with `opentelemetry-api` 1.46 (released 2026-12-04, pulled by fastapi 0.165):
  fastapi calls `get_logger()` with the 1.45 arguments. `opentelemetry-api` is pinned to 1.45.0.

## [1.3.6] - 2026-12-03

### Added

- Tags pushed again: a version tag that is the latest one, but was pushed again with a new build since the
  pods pulled it (`jafea7/ctbrec-alpine:26.11.22` rebuilt under the same tag), is now `outdated` with the
  update `new digest`, like floating tags. The digests the pods and nodes run are compared with the digest the
  registry publishes for the tag, with the same registries, credentials and CA. On by default,
  `images.checkPushedAgain: false` turns it off. The Overview *To do* list shows these images, the image
  details mark each running digest and give the reference to pull, pinned by its digest.

### Changed

- Clusters page: the Kubernetes upgrades stand out. Under the version of the API server, its support (green
  *Supported until* with the days left, orange near the end of life, red after), then one line per upgrade
  with its release date, colored by kind: **Patch** in blue, **Minor** in yellow (orange from 2 releases
  behind, with the number of minor versions behind), **Major** in red. *Latest Kubernetes version* when
  there is nothing to take. The node detail panel shows the same for its kubelet. The latest patch of the
  newest release (`1.37.3`) is now read from endoflife.date, not only the release (`1.37`).

### Fixed

- Multi-architecture images: a running digest that is a platform manifest of the index published for the tag
  (some runtimes report it instead of the index digest) counts as the published image, for floating tags too.
  A floating tag is now `outdated` when any running digest is an older build, not only when none is the new one.

## [1.3.5] - 2026-11-26

### Changed

- Helm chart: Valkey image `9.1.3` → `9.2.1` (latest stable). kube-tower only uses streams, lists, pub/sub and
  plain keys, none touched by the 9.2 behaviour changes; Valkey keeps nothing on disk, so the new pod starts
  empty and the pods publish their state again.

## [1.3.4] - 2026-11-22

### Added

- `git.tokenFile`: the token for private git repositories can be read from a file (mounted Secret), re-read
  at each request. A short-lived token rotated in the Secret, such as a GitHub App installation token
  generated by the External Secrets `GithubAccessToken` generator (valid 1 hour), is used without restarting
  the pod. It wins over `git.tokenEnv` when set.

### Changed

- Helm chart: the git Secret (`git.existingSecret` / `git.token`) is mounted as a file
  (`/etc/kube-tower/git/token`, set as `git.tokenFile`) instead of the `GIT_TOKEN` env var, fixed at the start
  of the pod. The values are unchanged.

- The image runs on **Python 3.15** (was 3.13), and the CI tests on it. The Dockerfile reads the Python version
  from its base image, so a later Python upgrade only changes the two `FROM` lines.

## [1.3.3] - 2026-11-19

### Added

- Images page: the latest **minor / patch** release (same major version) and the latest **major** release are
  shown in their own columns, each with its release date, so a safe update and a major one are told apart
  (`15.4` → `15.10`, or `17.6`: the latest patch of the newest major version, not the next major). The
  detail panel lists the current, latest minor / patch and latest major versions, and an upgrade target for
  each. Both columns sort by release date (oldest first, then newest first; no date last). The API and the
  snapshot have the new `minor_tag` and `minor_released` fields of the images.
- Images page: the release dates of the current and latest versions are **colored by their age**: green
  under 6 months, yellow under a year, orange under 2 years, red beyond. You see whether the version you run
  is recent enough, and whether its major version or the image is still maintained. The ages are set with
  `images.releaseAgeDays` (default `[180, 365, 730]`).
- Helm charts page: the same **Latest minor/patch** and **Latest major** columns, each with its release date,
  and the release dates of the deployed and latest versions **colored by their age** (`images.releaseAgeDays`).
  The columns sort by release date; the detail panel lists the three versions. The API and the snapshot have
  the new `current_released`, `minor_version` and `minor_released` fields of the charts (`minor_version` of
  the subcharts too).
- Images and Helm charts pages: **Update** chips, *minor/patch* (a newer release in the same major version:
  the safe update) and *major* (a newer major version), with their counts (`?available=minor`,
  `?available=major`). An image or a chart can be in both.
- Overview: a **Minor/patch or major** card counts the images and Helm charts with each kind of update, and
  links to the lists filtered on it.
- Metrics: `kube_tower_image_update_available` and `kube_tower_chart_update_available` (`update` label
  `minor` or `major`, with the latest version of each), `kube_tower_image_release_age_days` and
  `kube_tower_chart_release_age_days` (age of the current, latest minor/patch and latest major releases).

### Changed

- **Grafana dashboard** reorganised, with every metric of the exporter: the graphs come first, by subject
  (overview, versions, vulnerabilities, security and compliance, clusters and scans, CPU and memory), and
  every table is in a folded *Tables · ...* row at the bottom, opened on demand, so the page stays short.
  New panels: minor/patch or major updates (now and over time), release age of the running and newest
  image versions and of the deployed chart versions, Kubernetes and containerd CVEs, Trivy Operator findings
  and compliance, Kubernetes end of life, nodes by kubelet version, deprecated APIs, scans, kube-tower
  version, krr fits and CPU / memory requested and recommended; tables of the updates and release ages,
  security findings, failed compliance controls, node groups, deprecated APIs, images on nodes and krr
  requests.
- Administration, **Pods** tab: a role tile is green while enough pods run the role (an active controller,
  at least one pod for the other roles), even when some pods are lost; only the number of lost (or not
  ready) pods is shown in orange. The tile turns red when no pod alive runs the role.
- Administration, **Pods** tab: a lost pod shows in its *State* column when it will be purged from the list
  (*purged in 11 min*): 15 minutes after its last report.

## [1.3.2] - 2026-11-10

### Changed

- Image details: the links to the image and its tags on the registry (Docker Hub, GitHub Packages, Quay...)
  are in the **version** card at the top, instead of the end of the folded *Versions and digests* section.
- Image details: the **vulnerabilities** card has the layout of the version card: a status (*fix available*
  or *no fix yet*) under its label, then the severity tiles and the fix bar, and the scan source on its last
  line, level with the registry links.

## [1.3.1] - 2026-11-10

### Fixed

- **OCI chart versions with build metadata** (`3.0.1+1`): `helm push` stores them under the tag `3.0.1_1`
  (a tag cannot hold `+`). kube-tower asked the registry for `3.0.1+1` and reported "404 Not Found"; it now
  reads `3.0.1_1` and lists the versions with their `+`, as Helm and ArgoCD do.
- The image of a tag is published only when the tag matches the versions of `pyproject.toml` and `Chart.yaml`,
  as the chart and the GitHub Release already were.

## [1.3.0] - 2026-11-10

### Added

- **Helm charts outside ArgoCD** (see [chart sources](docs/chart-sources.md)): the charts of **Flux
  HelmReleases** (on by default, `helm.flux`), with the URL of their HelmRepository, OCIRepository or
  GitRepository and the version Flux last installed; and, with `helm.releases: true`, the releases
  installed with the **helm command**, read from their release Secrets (the chart then adds `list secrets`
  to its ClusterRole). Helm does not record their repository: it comes from `helm.repositories` (chart name
  or pattern), else from Artifact Hub (`helm.artifactHubUrl`, `""` for none). The Helm charts page has a
  *Deployed by* column, and `kube_tower_chart_outdated` a `manager` label (`argocd`, `flux`, `helm`).
- **CPU and memory recommendations with [krr](https://github.com/robusta-dev/krr)** (`krr.enabled`, see
  [resources](docs/resources.md)): the chart runs the official krr image in a pod of its own, which
  kube-tower calls at each full scan with the kubeconfig of every cluster (only the kube-tower
  ServiceAccount is accepted, checked with a TokenReview). krr finds Prometheus in each cluster, or uses
  `config.resources.prometheus`. A **Resources** page (sidebar) lists the containers whose requests and
  limits are furthest from their usage, with totals per cluster, the analysis of krr and the resources
  block to paste in the manifest; the Clusters cards get a *CPU and memory* block; `GET /api/resources`
  and the `kube_tower_resources_*` metrics give the same data. Results are reused for
  `config.resources.interval` (24h). The chart adds the read rules krr needs (ReplicaSets, Jobs, HPAs,
  Services proxy to reach Prometheus) and a NetworkPolicy for the krr pod. A controller that starts from
  the inventory kept in Valkey (krr just enabled, restart) analyses at once the clusters without
  recommendations yet, instead of waiting for the next scan. When krr finds no Prometheus, the Resources page says
  why (the address it tried and the error) instead of krr's `AttributeError ... get_cluster_summary`.

- **Deprecated APIs** on the Clusters page (see [Clusters page](docs/ui-clusters.md#deprecated-apis)):
  the API versions clients still request that a coming Kubernetes release removes, read from the
  `apiserver_requested_deprecated_apis` metric of the API server. An error when the next minor release
  removes them, a warning for a later one, a note without a planned removal. The chart adds `get` on the
  `/metrics` URL to its ClusterRole (and `deploy/remote-cluster-rbac.yaml` for remote clusters);
  `kubernetesVersions.deprecatedApis: false` turns it off. Metric `kube_tower_deprecated_api_requested`.

- **Release workflow** (`release.yml`): each `v*.*.*` tag gets its GitHub Release, marked pre-release
  for `-rc.N`, with the notes of its CHANGELOG section and the image and chart to install. The tag must
  match the versions of `pyproject.toml` and `Chart.yaml`, else the release and the chart publication
  fail (see [releasing](docs/development.md#releasing)).

- **Every pod of the release on the Pods tab** of the Administration page: Valkey, Dex, the Trivy server and
  krr do not report themselves like the kube-tower pods, so they are read from the Kubernetes API (pods
  labelled with the release in its namespace, `KUBE_TOWER_RELEASE` set by the chart; kube-tower could already
  list the pods). One tile per component, their state (ready, or `pending`, `crashloopbackoff`...), image tag,
  start and restarts; the krr runs in progress from its health check.

- **Resizable columns** in every table (lists, detail panels, Administration): drag the right edge of a column
  header, or use the arrow keys on it; double-click for the automatic widths. The widths are kept in the
  browser for each table and survive the reloads of the lists.

### Changed

- `pyproject.toml` and `Chart.yaml` carry the real version (1.3.0) instead of `0.1.0`.
- Detail panels: the **rescan buttons** sit at the top, next to the full screen and close buttons.
- Image details reorganised: two cards at the top (the version change, with the release date of the
  current tag next to the latest one's, and the vulnerability counts as severity tiles),
  then foldable sections: **Used by** (open), **Versions and digests** (folded), **Vulnerabilities**
  (open) and **All vulnerabilities** (folded, open after a CVE search).
- Chart details: the **Subcharts** tree comes first.
- A click outside an open detail panel only closes it: it no longer opens the line under the pointer.
- Chart images updated: Dex `v2.41.1` → `v2.46.1`, Trivy `0.75.0` → `0.76.2`, Valkey `8.1.1` → `9.1.3`.
  Valkey keeps nothing on disk (`--save ""`, no AOF): the new pod starts empty and the pods publish
  their state again, as after any restart.
- Documentation: the Trivy and krr settings of the [configuration](docs/configuration.md#security) are
  regrouped. A **Security** part has three sections: **Trivy configuration** (embedded standalone, embedded
  client/server, your own Trivy server, external Trivy Operator only, with the values of each), **Vulnerabilities**
  (`config.vulnerabilities`) and **Audit** (`config.security`). A **Resources (krr)** part has the two ways krr
  reaches Prometheus and every key.

### Fixed

- The Grafana dashboard is in the format Grafana exports for sharing externally (`__inputs` with a
  `DS_PROMETHEUS` data source, `__requires`, `id: null`): grafana.com no longer warns *Old dashboard JSON
  format* when it is uploaded, and the import asks for the Prometheus data source. The Grafana sidecar
  still loads it as is, with the default Prometheus data source (see [Grafana dashboard](docs/metrics.md#grafana-dashboard)).
- krr reached the local cluster (`in-cluster`) and the clusters read from a kubeconfig without a token:
  the kubernetes client 37 keeps it under another key. The API server answered 401, so krr found no
  Prometheus. The kubeconfig given to krr now also carries the `proxy-url` of a cluster, and a test checks
  that it connects like kube-tower for every kind of cluster (see [how it runs](docs/resources.md#how-it-runs)).

## [1.2.0] - 2026-11-06

### Added

- **Custom roles** (`auth.roles`, see [RBAC](docs/rbac.md)): besides `readonly` and
  `admin`, roles with the permissions you choose among `scan`, `rescan`, `retry`, `trivy`, `connectivity`,
  `logs` and `settings` (`*`: all), given to local accounts or to OIDC groups (`auth.oidc.roleGroups`). A
  user in the groups of several roles gets the permissions of all of them. Each action needs its
  permission instead of the admin role: without it the button is greyed out with the reason, the API
  answers 403 naming the permission, and the refusal is logged. The Logs and Settings tabs of the
  Administration are hidden for the roles without `logs` or `settings`.
- **Clusters of a role** (`auth.roles.<role>.clusters`, names or patterns): its users only see those
  clusters, in every page, detail panel, Administration tab and the API. An image used in several clusters
  shows only its usages in theirs; the scan errors naming another cluster are hidden; rescanning what they
  don't see answers 404. A role without `clusters` (readonly and admin included) sees them all.
- **Clusters page** (sidebar, see [Clusters page](docs/ui-clusters.md)), with versions and vulnerabilities
  always in sight. One card per cluster: its state (healthy, to check, problem, unreachable), a ring of
  its nodes by kubelet version coloured against the API server, the versions, and the critical, high and
  medium CVEs of the images its pods run (each CVE counted once); then what to check (kubelet behind,
  newer than the API server or outside the supported skew, nodes not ready, cordoned or under pressure,
  kubelet versions mixed) and, folded, the OS, runtime and kernel differences. One card per node, grouped
  by role and node group (EKS, GKE, AKS, Karpenter labels, `clusters.nodePoolLabels`): name, kubelet
  version, CVEs of the images it runs, runtime and OS, pods. Click a node for its details and the images
  it runs. The nodes are read at each scan, even with `images.enabled: false`, with no new permission.
  New metric `kube_tower_nodes`. The Overview tile and the *To do* line of an unreachable cluster open
  this page.
- **End of life and vulnerabilities of Kubernetes** on the Clusters page: the release of each API server
  and kubelet gets an *EOL* tag when it is past (error) or near (warning, `kubernetesVersions.warnDays`) its
  end of life, read from endoflife.date, with its latest patch and the newest release; the vulnerabilities
  of the Kubernetes and containerd versions, read from OSV (each CVE counted once), are shown per cluster
  and per node next to those of the images, and listed with their fix in the node panel. Configurable
  sources for mirrors, or off for air-gapped clusters (`kubernetesVersions`). New metrics
  `kube_tower_kubernetes_end_of_life_days` and `kube_tower_platform_vulnerabilities`.
- **[RBAC](docs/rbac.md)** page in the documentation (wiki *RBAC*, in Configure): permissions, built-in
  and custom roles, how to give them (local accounts, OIDC groups, visitors), clusters of a role. The
  Authentication page keeps the login itself.

- **[Prerequisites](docs/prerequisites.md)** page in the documentation: Kubernetes and tool versions,
  optional components, network access, and hardware guidelines: defaults of every pod of the chart,
  CPU, memory and disk to plan by size of inventory (lab, medium, large), and what grows with what
  (memory per image measured on a synthetic inventory, Trivy databases, ui pods per user).
- **Copy a value of a detail panel with a click** (or `Enter`): image names, current and latest
  versions, digests, chart names, versions and repositories, ArgoCD Applications, namespaces, clusters,
  node names and versions. A copy icon shows on hover and a check once copied; on plain http it falls back to the copy
  of the browser.
- **Release date of the latest versions**, next to them in the lists and the detail panels: images
  (Docker Hub API, else the `org.opencontainers.image.created` annotation or the image config), Helm
  charts and subcharts (`index.yaml`, or the OCI annotation), and the latest patch and newest release
  of Kubernetes on the Clusters page (endoflife.date). Read once per version; off with
  `images.fetchReleaseDates` and `helm.fetchReleaseDates`.

### Changed

- **Usage page split** into one page per screen of the UI: [Overview](docs/ui-overview.md),
  [Images](docs/ui-images.md), [Helm charts](docs/ui-charts.md), [Security](docs/ui-security.md) and
  [Administration](docs/ui-administration.md). [Usage](docs/usage.md) keeps what all pages share
  (sidebar, top bar, lists, detail panels, theme, keyboard, About), with shorter text and tables.
- **Documentation and wiki reorganized** by what the reader wants to do, in six sections of the wiki
  sidebar: Getting started, Configure, Use the UI, Reference, Help, Inside kube-tower. New pages:
  [Quick start](docs/quick-start.md), [Upgrading](docs/upgrading.md) (with the steps each version needs),
  [Comparison](docs/comparison.md) (watchtower, Renovate, version-checker, Nova, Argo CD Image Updater,
  Trivy Operator), [Statuses and versions](docs/statuses.md), [Chart values](docs/chart-values.md),
  [API](docs/api.md), [Permissions](docs/permissions.md) and [Network and ports](docs/network.md). Each
  subject is written once: the Trivy settings, registry credentials, RBAC rules, network policies and
  metrics no longer appear on two or three pages. Troubleshooting is grouped by topic and holds the Trivy
  problems too. The guides show a screenshot of their page (new: the Pods tab of the distributed mode).
  The README is shorter and links to the wiki sections. The existing wiki page names are kept.

### Removed

- The ADRs (`docs/adr/`): their decisions are summed up in the
  [design choices](docs/architecture.md#design-choices) of the architecture page.

## [1.1.0] - 2026-11-04

### Added

- **Subcharts not deployed**: a subchart that the Helm values of the Application leave out of the
  release (`condition` or `tags` of `Chart.yaml` false, e.g. `bitwarden-sdk-server` in
  `external-secrets`) is shown *not deployed*: its version is still compared, but it no longer makes
  the chart outdated (status, chips, sort, metrics, scan errors). The values are the ones ArgoCD renders
  the chart with: defaults of the chart, `valueFiles` (in the chart, its git repository or a `$ref`
  source, read through `git.rawUrlTemplates` and `git.token`), `values` / `valuesObject` and
  `parameters`. Only their booleans are kept in the snapshot.

- **Product website** on GitHub Pages (https://arcanexus.github.io/kube-tower/): features, a tour
  of the screenshots, comparison with similar tools and quick start, published by the `pages.yml`
  workflow from `site/` with the screenshots of `docs/images/`.

- **Documentation in the [wiki](https://github.com/Arcanexus/kube-tower/wiki)**: `docs/` stays the source, the `wiki.yml` workflow
  publishes it to the wiki (sidebar, images, links between pages) after every merge to `main`.
- **Login and roles**, the ArgoCD way, on by default (`auth.enabled`, see
  [authentication](docs/authentication.md)): a built-in `admin` account whose password kube-tower
  generates in the Secret `<release>-auth` (`admin.password`, with the `session.key` signing the
  sessions), created at startup when missing so it stays the same on upgrades and ArgoCD syncs, or
  brought with `auth.existingSecret`. Local accounts (`auth.users`, passwords in Secrets). Two roles:
  `readonly` sees everything, `admin` also starts scans, rescans, retries, connectivity tests and the
  Trivy actions (the API answers 403 to the others, buttons are hidden or greyed out). Sessions in
  signed cookies that any ui pod serves, a new password closes the sessions opened with the old one.
  Login page, user and *Log out* at the bottom of the sidebar, visitors without login optionally
  `readonly` (`auth.anonymousRole`), Basic auth of local accounts for the API, `/metrics` open or
  protected (`auth.metricsPublic`). The actions and the failed logins are logged with the name of the user.
- **Single sign-on with OpenID Connect** (`auth.oidc`, see
  [authentication](docs/authentication.md#single-sign-on-oidc)): Dex, Authentik, Keycloak, Entra ID,
  Okta... with the authorization code flow and PKCE, the role from the groups of the user
  (`adminGroups`, `readonlyGroups`, `defaultRole`), the groups read from the ID token or the userinfo
  endpoint. *Log in with …* button on the login page, alone when there is no local account.
- **Dex in the chart**, like ArgoCD (`dex.enabled`, see
  [authentication](docs/authentication.md#dex-of-the-chart)): Dex served by kube-tower on
  `<auth.url>api/dex` (the browser only talks to kube-tower), its connectors (GitHub, GitLab, LDAP, SAML,
  Google, Microsoft, OIDC...) in the values, the client secret generated in the auth Secret
  (`dex.clientSecret`), a NetworkPolicy letting only kube-tower reach it.
- **Image size** in the detail panel of an image, as the nodes that pulled it report it
  (`node.status.images`): the size of the running digest, or a range when the digests or the
  architectures differ, and the size of each running digest in the *Digests* section. The nodes are
  read for the sizes even with `images.includeNodeImages: false`. The size is also in `/api/snapshot`
  (`sizes`, bytes by digest).

### Changed

- UI: the theme switch is a simple icon at the end of the sidebar's last line, next to the version and
  the GitHub link (still in the top bar on a phone); its tooltip tells the current theme.
- **The login is on by default** (`auth.enabled: true`): after an upgrade from 1.0, log in as `admin`
  with the password kube-tower generates in the Secret `<release>-auth`
  (`kubectl -n kube-tower get secret kube-tower-auth -o jsonpath='{.data.admin\.password}' | base64 -d`).
  Scripts calling the API need the Basic auth of a local account. Set `auth.enabled: false` to keep
  kube-tower open as in 1.0.
- The Secret of the single sign-on client holds the **client id and the client secret**:
  `auth.oidc.existingSecret` with the keys `clientId` and `clientSecret` (`clientIdKey`,
  `clientSecretKey`), so the client id stays out of the values too (ExternalSecrets, Sealed Secrets).
  `auth.oidc.clientId` still sets it in the values instead. `auth.oidc.clientSecret.existingSecret` and
  `.key` of 1.1.0-rc.1 keep working.

### Fixed

- Images left `not scanned` for hours: when the controller stopped during the vulnerability phase
  (restart, upgrade, ArgoCD sync, standby taking over), the snapshot it had stored in Valkey had no
  report for the images without a Trivy Operator report, and the next controller waited
  `refreshInterval` before scanning again. It now runs the unfinished vulnerability phase at once (once per snapshot, so a phase that stops the controller again cannot loop on restarts). When
  the vulnerability phase itself fails (e.g. the trivy pod restarted), the images it did not scan show
  `scan failed` with the reason and are retried by *Retry what failed*, instead of `not scanned`.
- Subcharts of HTTP Helm repositories whose `index.yaml` points to an OCI registry (Bitnami lists its
  recent versions as `oci://registry-1.docker.io/bitnamicharts/<chart>:<version>`): their `Chart.yaml`
  is now read from the registry instead of failing with `Request URL has an unsupported protocol 'oci://'`.
- Distributed mode: right after *Scan now* or another action, the page always shows what the action
  started (the controller publishes its state once the scan has taken its lock), and the action is
  removed from Valkey before the ui process gets its answer. The `test_ui_process_actions` test failed
  now and then because of it.

## [1.0.0] - 2026-10-30

### Added

- **Security** page for the reports of Trivy Operator (without it, the page says how to install it, with
  a link to its documentation): its config audit,
  exposed secrets, RBAC, infrastructure and compliance reports (CIS, NSA, Pod Security Standards) of
  every cluster. One tile per type of report with the share of resources passing every check (a
  filter), compliance tiles, one line per resource with findings (most severe first, severity chips,
  search on check IDs), detail panel with the failed checks, how to fix them and a link to the Aqua
  vulnerability database. Security card on the Overview (findings by severity, most exposed
  namespaces). Settings `security.enabled` and `security.exposedSecrets`, metrics
  `kube_tower_security_findings`, `kube_tower_security_resources`, `kube_tower_compliance_controls`.
  The chart's ClusterRole and `deploy/remote-cluster-rbac.yaml` read the new report CRDs.
- **About** page (link at the bottom of the sidebar, and on the version): version, latest release
  (asked to GitHub by the browser, never by kube-tower), links to the repository, the documentation,
  the changelog and to report a problem, what the instance runs (mode, roles, uptime, clusters, scan
  interval, configuration file) and the versions of its components.
- Groundwork for horizontal scaling ([design](docs/architecture.md#horizontal-scaling)): `roles`
  setting (`KUBE_TOWER_ROLES`) and `Snapshot.from_dict`, the inverse of the JSON
  encoding of `/api/snapshot`. The UI, the API and the metrics go through a `Backend` interface
  (`backend.py`) instead of the scanner, ready for `ui` pods that ask the controller. A full scan is
  split in tasks that can be sent as JSON (collect a cluster, check images, check charts, scan with
  Trivy), run by the worker of the process; the rescans and the retry of failed items are tasks too.
  The snapshot is kept behind a `SnapshotStore`.
- Preview of the roles running apart: a process with `controller` serves an internal API
  (`internal.port`, token in `$KUBE_TOWER_INTERNAL_TOKEN`) where processes with `worker` or `trivy`
  pull their tasks (`internal.controllerUrl`). Processes without `ui` only answer the health probes.
  The version checks and Trivy scans are split in batches of `internal.batchSize` images or charts,
  shared by these processes. Processes with `ui` and no `controller` show the state of the controller
  and send it the actions, over the same internal API. The Trivy actions of the Administration page
  reach the trivy processes, and the Logs page shows the controller's lines with the warnings of the
  worker and trivy processes. With `internal.leaderElection`, several controller replicas elect the
  active one through a Kubernetes `Lease`; the standbys are not ready until they take over. With
  `redis.url` (`KUBE_TOWER_REDIS_URL`), the controller keeps the snapshot in Redis or Valkey too: a
  restarted controller shows the last inventory at once instead of an empty one.
- Chart `mode: distributed` ([scaling](docs/scaling.md)): UI, controller (active + standby), worker and
  Trivy Deployments from `distributed.groups`, each with its replicas, resources and autoscaling, and
  `redis.valkey.enabled` / `redis.url` to keep the inventory across controller restarts. `mode: single`
  (the default) renders the same manifests as before. The active controller labels its pod
  (`internal.labelPod`), selected by the internal Service. New `/leaderz` probe: 503 on a standby
  controller. End-to-end test of the distributed mode on kind in CI.
- Administration page: **Roles and pods** section with one tile per role (green, orange when pods are
  lost, red when no pod runs it) and every pod with its roles, state (active / standby controller, ok,
  lost), current task, version and start time, read again every 5 seconds. Logs page: in the
  distributed mode, the lines of every pod with the pod name, filtered by role (**ui**, **controller**,
  **worker**, **trivy**). Every pod but the active controller reports to it every 5 seconds
  (`/internal/v1/heartbeat`), with its new log lines (the controller keeps the last 10,000); the
  controller pods get `KUBE_TOWER_CONTROLLER_URL` too. The warnings of the worker and trivy pods are
  no longer logged again by the controller with a `[pod]` prefix: they are on the Logs page with their pod.
- Docs: [architecture](docs/architecture.md) page with diagrams of the roles, the single and distributed
  modes, the internal API and a scan step by step; ArgoCD `Application` example of the distributed mode
  with the chart's Valkey in [scaling](docs/scaling.md).
- Images, Helm charts and Vulnerabilities load 30 rows at a time, the next ones when the bottom of the list
  comes into view, with an animated loading row, a count of the rows shown and a "N more below" button while rows are left to load;
  the column sort of these lists is done by the server.

- Synthesis: the types of **Pending image updates** and the registries of **Images by registry** open
  the Images page filtered on them (`images?update=major`, `images?registry=docker.io`), shown as a
  removable chip next to the other filters.

- Images page: a **Running only** switch next to the filters keeps the images that a pod runs
  (`images?running=1`); the counters follow it.
- Image details: **Used by** is a tree (cluster > namespace > workload > pods, then the nodes caching
  the image), with the node of each pod; workloads without pods are flagged. Pods now record their
  workload (`owner`) and node (`node`) in the API.
- Helm charts: the subchart trees (charts list and chart details) are drawn with the same lines as the
  image **Used by** tree; the chart details show each subchart's version, latest version and status in the tree.
- Detail panels can be resized by dragging their left edge, shown by a grip (or with the arrow keys), and opened full
  screen, as a large window centred over the page, with a button; each panel opens at the default size. A panel
  opens at once with a loading indicator while its content arrives.
- UI/UX review: the Images page always shows the current and the latest version with the start of
  their digests below (a different latest digest is highlighted), also in the image panel and the
  Synthesis; the Clusters page gets the figures of each cluster (images, charts, outdated, critical
  CVEs) linking to the filtered lists; the Settings page shows one table per section with readable
  durations and the values changed from the defaults (YAML kept below); a Trivy problem (binary not
  found, unreadable status) is shown in the scan status and on the Vulnerabilities page;
  Administration links to the API documentation, the JSON snapshot and the metrics; keyboard sorting
  of the columns and a "Skip to content" link; lists readable on phones (one block per line,
  secondary columns hidden).
- Docs: screenshots of the Clusters page, the vulnerabilities of an image, the dark theme and a
  phone; all screenshots retaken after the UI/UX review.

- Settings page: an **Authentication** column per registry credential, telling whether the registry
  accepted or refused it at the last request that sent it (scan, rescan or connectivity test), with
  the registry's answer when refused.
- Any registry: cloud registries get short-lived tokens from the identity of the pod with
  `provider: aws` (Amazon ECR, IRSA or EKS Pod Identity), `gcp` (Artifact Registry and gcr.io, GKE
  Workload Identity) or `azure` (ACR, AKS Workload Identity), without cloud SDK. Credentials can match
  several hosts with a pattern (`*.dkr.ecr.*.amazonaws.com`). Opt-in reuse of the image pull secrets of
  the workloads (`config.registries.useImagePullSecrets`). Private CAs (`registries.ca` in the chart,
  `registries.caFile`) and insecure registries with plain `http://` fallback (`registries.insecure`),
  for the version checks, the OCI Helm charts and the Trivy scans. Docker `config.json` identity
  tokens (`az acr login`) and legacy `.dockercfg` pull secrets are read. New page docs/registries.md
  with the method for each kind of registry (Docker Hub, ECR, Artifact Registry, ACR, Harbor,
  Artifactory, Nexus...).

- Chart: optional NetworkPolicies (`networkPolicy.enabled`) for the kube-tower pod and the Trivy
  server: only the `http` port is reachable (from `networkPolicy.ingress.from`), egress limited to DNS,
  the Trivy server and `networkPolicy.egress.ports` (443, 6443).
- Versioning scheme detection: each tag is told `semver`, `calver` (`2024.10.1`), `date` (`20241024`)
  or `build` (`4521`) and only compared with tags of the same scheme, so `redis:7` is no longer
  reported outdated because of a CI build number tag. The scheme is shown in the image details;
  updates that are not semver are reported as `newer` (metrics, Synthesis page, Grafana dashboard).
- UI: scan status redesigned as a pill at the top right (age of the last scan, errors menu, Refresh);
  on list pages only the list scrolls (title, filters, counters and column headers stay); sortable
  columns; CVE filter on the Vulnerabilities page (all or part of one or several IDs), matching
  vulnerabilities listed first in the detail panel. Documentation, README and screenshots refreshed.
- Vulnerabilities (CVE) of every image on a new Vulnerabilities page, in the image details and in the
  Prometheus metrics: read from Trivy Operator `VulnerabilityReports` when present, else scanned with
  the Trivy CLI (standalone, or client/server with the optional Trivy server of the chart,
  `trivy.server.enabled`). End of life OS releases are flagged. The Trivy CLI is not in the
  kube-tower image: the chart copies it from the official Trivy image with an init container
  (`trivy.enabled`, `trivy.image`).
- Rescan of one image (version and/or vulnerabilities) or one Helm chart from its detail panel, or
  with `POST /api/rescan/image` and `POST /api/rescan/chart`, without waiting for the next scan. An
  image rescan (version or vulnerabilities) covers every image with its name: all tags, used or only on
  nodes, including the new ones found on the clusters, which are read again first.
- Maintenance page: full scan, retry of what failed in the last scan, Trivy database status and
  update, Trivy results cache clearing, connectivity test of the clusters, registries, Helm
  repositories and Trivy server, and the list of unused node images with their `crictl rmi`
  command (kube-tower stays read-only). Also in the API under `/api/maintenance/…`.
- Vulnerabilities on the Synthesis page (critical CVEs tile and per cluster, images by worst severity,
  most vulnerable images) and a Vulnerabilities row in the Grafana dashboard.

- Inventory of container images from Pods, Deployments, StatefulSets, DaemonSets, CronJobs and nodes.
- Version check against the source registry (OCI distribution API), with tag shape matching and
  digest check for floating tags.
- Helm charts and subcharts deployed by ArgoCD Applications (Helm repositories, OCI, git paths).
- Multi-cluster support with ArgoCD-style cluster Secrets, optional reuse of ArgoCD cluster Secrets.
- Per registry credentials for container registries and Helm repositories.
- Web UI (Images, Helm charts, Clusters, Settings), JSON API and Prometheus metrics.
- Helm chart, multi-arch image (amd64, arm64, arm/v7), CI with coverage.
- Documentation: complete ArgoCD `Application` example (OCI chart, ingress, ArgoCD clusters, registry credentials).
- Prometheus exporter: update type (`major`/`minor`/`patch`/`digest`), workloads and node counts per image,
  subcharts, cluster info, scan duration, errors and counters, build info.
- Grafana dashboard (`charts/kube-tower/dashboards/kube-tower.json`), optionally deployed as a ConfigMap for the
  Grafana sidecar (`grafanaDashboard.enabled`); ServiceMonitor `honorLabels`, extra labels and relabelings.
- Helm chart: cluster, registry (per registry and dockerconfigjson) and git credentials can be
  created by the chart from the values or taken from existing Secrets; existing cluster Secrets
  are referenced by name (`clusters[].existingSecret`, new `clusters.secretNames` setting).
- Helm chart rendering tests.
- UI: Logs page following the application and scanner logs; light/dark theme switch; status counters
  filter the results; detail panels for images (digest comparison, registry links, usages) and charts;
  subcharts shown as an expanded tree, with the subcharts of subcharts; `latest` tags highlighted in red.
- UI: Synthesis home page (status distributions, pending updates, registries, most used outdated images,
  per cluster figures); the version shown by the UI and `kube_tower_build_info` comes from the image tag.

- Valkey bus of the distributed mode ([design](docs/architecture.md#the-processes-talk-through-valkey), first step): `bus.py`
  holds the Valkey keys through which the processes will talk instead of the internal HTTP API (task
  and result streams read by consumer groups, pending tasks given to another process, the published
  state and its revision, replies to the actions, one expiring key per process, capped log streams).
  New setting `redis.keyPrefix`.

### Changed

- Faster UI: the menu and the links of the pages no longer reload the whole page (only its content is
  swapped, styles and scripts stay loaded), pages and static files are gzip compressed (the static files
  go from 187 KB to 41 KB), and the static files are cached by browsers until the next release. Pages
  in a hidden browser tab stop polling.
- New look, without Pico CSS: one stylesheet of 45 KB (10 KB compressed) instead of 117 KB, lighter
  cards, tinted status badges and pill-shaped filter chips, in light and dark themes. On a phone, the
  pages are in a tab bar at the bottom of the screen and the About link and theme button in the top bar.
- UI reorganized in four pages, simpler to follow: **Overview** (four tiles and a **To do** list, most
  urgent first: unreachable clusters, critical CVEs with a fix, failed checks, major updates, floating
  tags pushed again, end of life OS), **Images** (versions and vulnerabilities together: one search for
  images, tags, registries and CVE IDs, chips for the version status, critical / high CVEs and CVEs with
  a fix, an Update column with the kind of update; one detail panel with the versions, vulnerabilities,
  usages and digests), **Helm charts** (one line per chart, the chart and its subcharts as one tree in
  the Status column, Application ArgoCD column) and **Administration** with tabs (Scans and Trivy,
  Clusters, Pods, Credentials and settings, API, Logs). The **Cluster** and **Running only** filters
  are in the top bar of every page and remembered by the browser. The former URLs (`synthesis`,
  `vulnerabilities`, `clusters`, `settings`, `logs`) redirect to the new pages.

- Distributed mode: every exchange between the pods goes through Valkey, and only the active controller
  orchestrates ([design](docs/architecture.md#the-processes-talk-through-valkey)). The controller queues the tasks in a Valkey
  stream per role, worker and trivy pods read them there and send their results back; a task not
  answered within `internal.taskTimeout` is given to another pod, three times at most, and a
  controller taking over empties the queues of the previous one. The controller publishes the state
  that the ui pods show (they read its revision every second, the inventory only when it has a new
  revision, instead of copying the whole state every 2 seconds) and runs the actions they send. Every
  pod writes an expiring presence key and ships its log lines to a capped stream, for the
  Administration and Logs pages. Valkey (or `redis.url`) is therefore **required** in distributed
  mode: the chart refuses to render without it and gives every pod its URL, password and key prefix
  (`redis.keyPrefix`, the release name by default). Migration from rc.3: see
  [scaling](docs/scaling.md#from-100-rc3).
- Chart, distributed mode: sizing from measures on a real inventory. `ui`: 1 replica, 100m CPU and 192Mi
  requested (was 2 replicas, 20m, 128Mi: with such a low request, the autoscaling target was reached at
  every page load and the HPA kept adding and removing pods); `worker`: 100m CPU and 256Mi requested.
  Autoscaling from 1 to 4 pods, damped by a default `autoscaling.behavior` (one pod more per minute at
  most, after 2 minutes above the target). [Scaling](docs/scaling.md#sizing) gives the CPU cost of each
  page: one ui pod serves about 10 users.
- UI: the Synthesis, Clusters, Images and Vulnerabilities pages count only the **running** images (used by
  a pod) by default: images only cached on nodes or declared by workloads without pods (scaled to zero,
  CronJob between two runs) no longer inflate the totals. A **Running images only** switch on each page
  shows them again (`running=0` in the URL), and the links of the Synthesis and Clusters pages keep the
  choice. The API and the metrics are unchanged.

### Removed

- UI: the list of unused node images of the Administration page (the grey icon of the Images page tells
  which images no pod runs; `api/administration/unused-images` still lists them).
- The internal API of the controller (port 8081, `/internal/v1/...`), its token
  (`$KUBE_TOWER_INTERNAL_TOKEN`) and the settings `internal.port`, `internal.controllerUrl`
  (`$KUBE_TOWER_CONTROLLER_URL`) and `internal.tokenEnv`. Chart: `distributed.internal.*` (ignored, the
  notes say so), the token Secret, the internal port of the controller pods and of the NetworkPolicy;
  the `<release>-internal` Service becomes `<release>-controller` (`/metrics` of the active controller).

### Fixed

- Image: 8 vulnerabilities (5 high) reported by Trivy in `setuptools` 70.3.0, `msgpack` 1.1.2 and
  `urllib3` 2.7.0. They came from the packages vendored by pip, which the base image ships and
  kube-tower never runs: pip is now removed from the image, which has no known vulnerability left.

- Clicks that needed to be repeated in the UI: a click beside an open detail panel only closed it (a
  filter field or menu needed a second click), and during a scan the status polled every 3 seconds
  replaced the *Scan now* button and closed the menu of problems under the pointer. A poll now replaces
  only what changed, and the end of a scan updates the page without reloading it (an open detail panel
  stays open).

- Distributed mode: the authentication status of the registries stayed **not tried yet** after a scan,
  because the worker pods, not the controller, query the registries. The results of the version checks
  now carry what the registries answered, and the controller keeps the latest answer of each one. The
  registry credentials and their status moved from the Settings page to the Administration page.
- Trivy scans failing on a transient error (an image layer read cut short with `unexpected EOF`, a
  connection reset or timeout, a registry answering 429 or 5xx) are tried again after 10 then 30
  seconds, up to 3 attempts, instead of waiting for the next scan. The retries are logged at INFO, the
  final failure as a warning.
- Distributed mode: the controller (and the pages of a controller with the ui role) blocked for several
  seconds at each batch of Trivy results (`the web server was blocked for 3.1s`). The results of the
  worker and trivy pods are now parsed and decoded in a thread, about 10 times faster; the ui pods get
  the snapshot only when it changed (it was sent to each ui pod every 2 seconds while a scan ran) and
  decode it in a thread; `/api/snapshot` and `/metrics` are serialized in a thread. Worker and trivy pods
  no longer warn that "the web server was blocked": they serve no page (logged at INFO).

- Pages and detail panels slow (several seconds) while a scan runs: the clusters' pods, workloads and nodes
  are read as plain JSON instead of Kubernetes client objects (about 40 times less CPU, which the scan
  threads share with the web server), Trivy Operator reports are read in smaller pages, and the web server
  gets the CPU back more often. A warning is logged when it could not answer for more than a second.

- A click on another row while a detail panel was open only closed the panel: the click is now passed
  on to the row, which opens its details at once.
- Pre-release versions are ordered like semver (`includePrerelease: true`): numeric identifiers are
  compared as numbers, so `1.0.0-rc.10` is newer than `1.0.0-rc.9` (it was compared as text).
- Security: the image given to Trivy comes after `--` and an image reference starting with `-` is
  refused, so an image name read from the clusters can never be taken as a Trivy option.
- Security: requests that change something (`POST`, `DELETE`) coming from another site through a
  browser are refused (403, from `Sec-Fetch-Site` or `Origin`), so a page on another site cannot start
  scans or clear the Trivy cache through the browser of someone who can reach kube-tower.
- Faster image collection on big clusters: an image used by thousands of pods or present on
  hundreds of nodes made each new usage slower to record (20,000 pods of one image: 30 s of CPU,
  now 0.1 s).
- Clusters are probed in parallel at the start of each scan and connectivity test: an unreachable
  cluster no longer delays the next ones by `clusters.requestTimeout` (30 s) each.
- Remote cluster clients are reused from one scan to the next while their Secret is unchanged
  (same `resourceVersion`). Before, each scan and connectivity test created new clients without
  closing the old ones (connection pools left open) and wrote the CA, client certificate and private
  key again to new files in `/tmp`, never deleted. Clients of changed or removed Secrets are closed
  and their files deleted; exec plugins also run less often (their token is reused until it expires).
- Security: registry credentials and tokens are never sent over plain `http://` any more. A token
  service (`realm`) or a registry redirect in `http://`, an `http://` Helm repository with
  credentials and an `http://` git raw URL template with a git token are refused with an explicit
  error. After a registry redirect to another host, the registry's credentials are no longer sent
  to that host: it gets the credentials configured for it, or anonymous access.
- Security: a cluster Secret holding a kubeconfig could make kube-tower run any command of its
  image (exec plugin), read files of the pod (`tokenFile`, `client-certificate`...) or use an
  `auth-provider`. Exec plugins now run only when their command is listed in the new
  `clusters.execCommands` setting (empty by default), so managed clusters (EKS, GKE, AKS) can still
  use their cloud identity; file paths and auth providers are refused. New chart values
  `extraInitContainers`, `extraEnv`, `extraVolumes`, `extraVolumeMounts` and `podLabels` to add the
  plugin to the pod. EKS, GKE and AKS examples and the list of supported authentication methods in
  docs/clusters.md.
- Registry tokens are renewed when they expire: a token refused with a 401 (e.g. a Docker Hub token,
  valid 5 minutes, during a long scan) is no longer sent again, and tokens are renewed before the end
  of the lifetime given by the registry (`expires_in`). Before, every later check of the repository
  failed with HTTP 401 until the end of the scan.
- Bursts of timeouts / disconnections in the middle of a scan: big Helm repository indexes
  (index.yaml) were parsed in the scan event loop, stalling every other request for up to minutes on
  small nodes. They are now parsed in a thread with libyaml, and downloaded once per repository
  even when several charts come from it.
- registry.k8s.io images in error with `HTTP 307 Temporary Redirect`: registry redirects are followed
  and authenticated against the target registry (regional Artifact Registry).
- Charts deployed with a `v` prefixed `targetRevision` (`v4.11.0`) for a chart published as `4.11.0`
  were reported as not published.
- Registry requests are retried (`registries.retries`, default 2, growing delay) after a timeout, a
  connection error or a 502/503/504, so a few dropped requests (Docker Hub bursts) no longer leave
  images in error. Timeout errors say whether the connection could not be opened, the registry did
  not answer, or too many requests were waiting.
- Releases tagged on the coverage badge commit published nothing: the badge commit no longer
  carries `[skip ci]` (which also skipped the tag push workflows); the Tests and Docker workflows
  ignore pushes to main that only change `.github/badges` instead.
- Pod restarting in a loop during long scans: scans run in a dedicated worker thread so the web
  server and `/healthz` stay responsive, each cluster is collected in its own thread (in parallel),
  Kubernetes lists are paginated, the chart adds a
  `startupProbe` and longer probe timeouts (`startupProbe`, `livenessProbe`, `readinessProbe` values).
- The UI reloads itself when the scan it shows as in progress is over.
- The UI works however it is exposed (http, https behind an ingress terminating TLS, port-forward,
  sub-path): every UI link is relative (no more mixed content errors), and uvicorn trusts the
  `X-Forwarded-*` headers.
- Version check errors (image, chart, subchart) are logged as warnings (Logs page, pod logs) and listed with the scan
  errors in the UI and the `kube_tower_last_scan_errors` metric; they were only shown in the tables.
- More detailed logs, each at the right level: HTTP requests, check results and objects listed
  (`DEBUG`), clusters, per cluster collection and check summaries (`INFO`), non fatal problems such
  as an unreachable cluster or a forbidden resource (`WARNING`). See the log levels in `docs/usage.md`.
- Explicit error messages: each one says what failed, the HTTP or Kubernetes status and what to do
  (e.g. `HTTP 429 Too Many Requests - rate limited by registry-1.docker.io: add credentials for it`,
  `403 Forbidden - the ServiceAccount used for this cluster is not allowed to list pods…`), for
  registries, Helm repositories, git hosts, clusters and cluster secrets.

### Changed

- Registry rate limits (HTTP 429) are retried after the delay the registry asks for (`Retry-After`, up to
  60 s, else a growing delay), and every request to that registry waits meanwhile instead of hitting the
  limit again. A longer limit makes the requests to that registry fail at once until then (instead of
  stalling the scan), with the time left in the error (`HTTP 429 Too Many Requests (retry in 90 min)`).
  A warning is logged when Docker Hub reports no pulls left in the current window.
- Without `Retry-After` (ghcr.io), a rate limited request waits 15 s, 30 s, then 60 s (4 times, apart
  from `registries.retries`): ghcr.io limits the tags listed per minute (44000), which repositories with
  tens of thousands of tags (CI builds, e.g. immich) use up.
- `images.maxTagPages` defaults to 50 pages of 1000 tags (was 10): ghcr.io lists the tags oldest first, so
  the recent releases of such repositories were missed. A warning is logged when a list is cut.

- Clusters page: the API server and the source under the cluster name, outdated images and charts
  under their totals, so the table fits without scrolling sideways.

- UI/UX review: a Helm chart row shows the worst status of the chart and its subcharts, like the
  counters and the filter ("chart up-to-date, subchart outdated"); vulnerability counters and the
  Synthesis tile say they count images ("Images with critical CVEs"); darker orange badges (4.5:1
  contrast); image names on one line with the registry dimmed; same running icon on the Images and
  Vulnerabilities lists; one card style for the Administration and Settings sections; Refresh and
  Scan everything become **Scan now**, the scan duration reads "took 3 min"; real plurals instead of
  "image(s)"; shorter page subtitles with an ⓘ explanation; detail panels show the findings first and
  the rescan buttons last.

- The Maintenance page is renamed Administration: page `administration` (the old `maintenance` URL
  redirects to it) and JSON API `/api/administration/...` (was `/api/maintenance/...`).
- Images page: an icon in front of each image tells whether a pod runs it (green play) or not (grey
  pause: workload scaled to zero, CronJob between two runs, image only cached on nodes).
- Performance: images and charts of the snapshot are looked up by key (detail panels, rescans, API)
  instead of scanning the whole list at each request and each poll of a rescan.
- Documentation: client/server Trivy mode recommended beyond a few dozen images (standalone mode
  downloads and analyses the shared base layers again for every image).
- Performance: the `index.yaml` of HTTP Helm repositories is kept between scans (only the chart
  versions and archive URLs) and downloaded again only when the repository says it changed
  (`ETag` / `Last-Modified`, HTTP 304): big indexes are no longer downloaded and parsed at each scan.
- Scans: the Trivy phase of a scan has its own lock. Once the versions are checked, a new scan,
  *Retry what failed* and the rescans can start without waiting for the vulnerability scans; a new
  scan waits only for the Trivy phase before running its own (skipped when a newer scan replaced it).
  The Trivy database update still waits for both phases. The status shows *Vulnerability scan in
  progress…* during the Trivy phase.
- Maintenance page: an *In progress* section first lists what runs (each scan phase, the scans
  waiting for a Trivy phase, the rescans and the maintenance actions) with their start time; the scan
  status at the top of every page links to it.
- Security: cluster Secrets are read by name only by default (`get` on these Secrets), instead of
  listing the Secrets of the namespace, which gave read access to all of them. The chart names
  the Secrets it creates and the `existingSecret` ones itself. **Labelled cluster Secrets created
  outside the chart are no longer found**: reference them with `clusters[].existingSecret` /
  `config.clusters.secretNames`, or set `config.clusters.listSecrets: true` to list them as before.
- New `config.clusters.argocdSecretNames`: with `useArgocdSecrets`, read only these ArgoCD cluster
  Secrets instead of listing every Secret of the ArgoCD namespace (still the default, with a
  warning in the docs and values.yaml).
- Smaller image: 31 MB compressed instead of 65 MB (amd64), 178 MB on disk instead of 373 MB. It is
  based on `python:3.13-alpine` and leaves out the unused asyncio client of the `kubernetes` package
  and its aiohttp dependencies. Dependencies are installed for each architecture without QEMU
  emulation, so the multi-arch build is faster.
- `kube_tower_image_outdated` gains an `update` label; `kube_tower_chart_outdated` gains `destination_namespace`,
  `source` and `update` labels.
- License changed from GPL-3.0 to Apache-2.0.

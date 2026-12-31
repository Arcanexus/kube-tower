<p align="center">
  <img src="docs/images/logo.svg" alt="kube-tower logo" width="120">
</p>

<h1 align="center">kube-tower</h1>

<p align="center">
  <strong>Versions, lifecycle and vulnerabilities of every image and Helm chart of your Kubernetes clusters, at a glance.</strong>
</p>

<p align="center">
  <a href="https://arcanexus.github.io/kube-tower/"><strong>Website</strong></a> ·
  <a href="https://github.com/Arcanexus/kube-tower/wiki"><strong>Documentation</strong></a> ·
  <a href="https://github.com/Arcanexus/kube-tower/releases"><strong>Releases</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Arcanexus/kube-tower/releases"><img src="https://img.shields.io/github/v/release/Arcanexus/kube-tower?include_prereleases&sort=semver&label=version" alt="Latest version"></a>
  <a href="https://github.com/Arcanexus/kube-tower/actions/workflows/docker-publish.yml"><img src="https://github.com/Arcanexus/kube-tower/actions/workflows/docker-publish.yml/badge.svg?branch=main" alt="Build"></a>
  <a href="https://github.com/Arcanexus/kube-tower/actions/workflows/tests.yml"><img src="https://github.com/Arcanexus/kube-tower/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests"></a>
  <a href="https://github.com/Arcanexus/kube-tower/actions/workflows/tests.yml"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Arcanexus/kube-tower/main/.github/badges/coverage.json" alt="Coverage"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Arcanexus/kube-tower" alt="License"></a>
  <a href="https://github.com/Arcanexus/kube-tower/pkgs/container/kube-tower"><img src="https://img.shields.io/badge/image-ghcr.io-blue?logo=docker&logoColor=white" alt="Image"></a>
</p>

---

kube-tower connects to all your Kubernetes clusters, inventories every **container image** and every
**Helm chart** (with its subcharts), and tells you which ones have a newer version available in their
registry. Think [watchtower](https://containrrr.dev/watchtower/), [Renovate](https://docs.renovatebot.com/)
or [version-checker](https://github.com/jetstack/version-checker), as a **read-only dashboard**: kube-tower
never updates anything, you stay in control of your GitOps workflow.

![Overview](docs/images/overview.png)

## Features

| | |
| --- | --- |
| 📦 **Every image** | Pods, Deployments, StatefulSets, DaemonSets and CronJobs (running or not) plus the images cached on nodes. |
| 🔎 **Checked at the source** | Each image is compared with the registry referenced in the manifest: Docker Hub, ghcr.io, quay.io, Amazon ECR, Artifact Registry, ACR, Harbor, Artifactory, Nexus or any OCI registry. |
| 🏷️ **Smart tag matching** | `1.25.3-alpine` is only compared with `x.y.z-alpine` tags, semver with semver (build metadata `+…` ignored, as in SemVer), calendar or date versions with their own kind; pre-releases are ignored unless you ask for them. The latest minor / patch and the latest major release are shown apart, each with its release date, for images and Helm charts, with a filter for each. |
| 🕰️ **Release age at a glance** | The release dates of the current version, of the latest minor / patch and of the latest major release of images and Helm charts are colored by age (green, yellow, orange, red; ages set with `images.releaseAgeDays`): is the version you run recent enough, and is its major version, or the image itself, still maintained? |
| 🔁 **Tags pushed again too** | The running digest is compared with the one the registry publishes for the tag, like watchtower: you know when a newer image was pushed under the same tag, for `latest`, `stable`… and for version tags rebuilt without a new tag (`26.11.22` pushed again). Multi-architecture images are matched by their index or platform digest. |
| ⎈ **Helm charts and subcharts** | Charts deployed by ArgoCD Applications, Flux HelmReleases or the helm command, from Helm repositories, OCI registries or git paths, with every dependency checked. A subchart that the Helm values of the Application leave out of the release (`condition` or `tags` false) is shown *not deployed* and does not make the chart outdated. |
| 🌐 **Multi-cluster** | Register clusters ArgoCD-style with a Secret, or reuse the cluster Secrets ArgoCD already has. A Clusters page shows each one at a glance: a ring of its nodes by Kubernetes version, the end of life of its release and the patch, minor or major upgrades it can take, each in its own color (endoflife.date), the vulnerabilities of its Kubernetes and containerd versions (OSV) and of the images its pods run, what to check (kubelets behind or newer than the API server, nodes not ready or cordoned, deprecated APIs still requested before the upgrade that removes them), then one card per node with its version and CVEs. |
| 🛡️ **Vulnerabilities (CVE)** | Read from Trivy Operator reports when the cluster has them, else scanned with Trivy (copied into the pod by the chart, standalone or client/server). Find the images affected by a CVE in one search. |
| 🔒 **Security (Trivy Operator)** | A Security page shows the other reports of Trivy Operator for every cluster: misconfigurations, secrets left in images, risky RBAC roles, nodes and control plane checks, and compliance (CIS, NSA, Pod Security Standards), with how to fix each finding. |
| 📏 **CPU and memory sizing (krr)** | With `krr.enabled`, the chart runs [krr](https://github.com/robusta-dev/krr) in a pod of its own for every cluster: a Resources page lists the containers whose requests and limits are furthest from their real usage (from Prometheus), with totals per cluster (*2.5 CPU less to reserve*) and the resources block to paste in the manifest. Exported as metrics too. |
| 🖥️ **A UI made for triage** | Six pages: an Overview with a *To do* list (most urgent first), Images with their versions and vulnerabilities in one list (one search for names, tags and CVE IDs), Helm charts with their subchart tree (*not deployed* badge for the subcharts the values leave out), Security (Trivy Operator reports), Clusters (nodes, their versions and vulnerabilities), Resources (krr recommendations, when on), Administration. *Cluster* and *Running only* filters common to every page (on by default, *Running only* leaves out the images no pod runs), filters kept in the URL, sortable and resizable columns with fixed headers, lists loaded 30 rows at a time as you scroll, resizable or full screen detail panels (rescan buttons at the top, version (with the registry and tags links) and vulnerability summary cards, foldable sections: a cluster › namespace › workload › pod tree of where each image is used, digests, image size, subchart tree, CVE list; click a name, version or namespace to copy it; a click outside only closes the panel), per item rescan, live logs, light and dark themes, made for phones too (tab bar at the bottom). No CSS framework: about 35 KB of compressed static files. |
| 🔐 **Registry authentication** | Per registry credentials, cloud identities (IRSA / EKS Pod Identity, GKE and AKS Workload Identity), reuse of the clusters' image pull secrets, private CAs. |
| 🧰 **Administration** | State of every role and pod (distributed mode), rescan one item or what failed, update the Trivy database, test the connectivity to clusters and registries, see whether each registry accepts the credentials, follow the logs of every pod. Read-only: nothing is ever changed in the clusters. |
| 🔑 **Login, SSO and roles** | Login the ArgoCD way: a built-in `admin` account with a generated password, local accounts, single sign-on with OpenID Connect (Authentik, Keycloak, Entra ID…) or with the Dex the chart can deploy (GitHub, LDAP, SAML…), with roles from the groups: a `readonly` role that sees everything, an `admin` role that also runs scans and actions, and your own roles with the permissions and clusters you choose, sessions any UI pod can serve, API keys (with a role and an optional expiration, declared as code) and Basic auth for scripts. |
| 🔕 **Mute what you accept** | Accept an update or a vulnerability for now with a rule of `mutes`: an image or chart and the versions you skip (`8.*`), or a CVE on every image or some, with the reason and an end date. Muted items are shown as such, leave every count, and come back when a version outside the rule is published or the rule expires. |
| 🔔 **Notifications (ntfy)** | After each scan, one [ntfy](https://ntfy.sh) message with what is new only: an unreachable cluster, a critical CVE with a fix, a new major version (minor updates and other CVEs on demand). To your ntfy server, or the one the chart can deploy. |
| ✍️ **Signed, with an SBOM** | The image and the chart are signed with cosign (keyless, Sigstore) and the image carries its SBOM and provenance, also attached to each release as SPDX ([verify](https://github.com/Arcanexus/kube-tower/wiki/Signed-images-and-SBOM)). |
| 🪶 **Stateless** | No database. One small pod, rebuilt inventory every few hours or on demand. |
| 🤖 **MCP server for AI agents** | With `mcp.enabled`, Claude (claude.ai, Desktop, Code), Cursor, VS Code or any MCP client asks kube-tower what is outdated, vulnerable or failing, and checks an image again once its update is deployed: 14 tools (summary, to do, images, charts, CVEs, clusters, scans), the actions only for the roles allowed to run them. Agents log in with an API key, or with OAuth: the user logs in to kube-tower as usual and approves the agent, which sees what they see ([setup](https://github.com/Arcanexus/kube-tower/wiki/MCP)). |
| 📈 **Observable** | JSON API and Prometheus metrics (versions, minor/patch and major updates, release ages, vulnerabilities, security, clusters, krr), with a ready-made Grafana dashboard: graphs first, tables in folded rows. A summary endpoint feeds a widget on [Homepage](https://gethomepage.dev), Dashy, Glance or Homarr ([setup](https://github.com/Arcanexus/kube-tower/wiki/Homepage-and-dashboards)). |

| Images | Helm charts |
| --- | --- |
| ![Images](docs/images/images.png) | ![Helm charts](docs/images/charts.png) |
| **Image details** | **Administration** |
| ![Image details](docs/images/image-detail.png) | ![Administration](docs/images/administration.png) |
| **Security** | **Clusters** |
| ![Security](docs/images/security.png) | ![Clusters](docs/images/clusters-page.png) |
| **Resources (krr)** | **About** |
| ![Resources](docs/images/resources.png) | ![About](docs/images/about.png) |
| **Dark theme** | **Login** |
| ![Dark theme](docs/images/dark.png) | ![Login](docs/images/login.png) |

## Quick start

```sh
helm install kube-tower oci://ghcr.io/arcanexus/charts/kube-tower \
  --namespace kube-tower --create-namespace
kubectl -n kube-tower port-forward svc/kube-tower 8080:80
# Password of the admin account, generated at the first start
kubectl -n kube-tower get secret kube-tower-auth -o jsonpath='{.data.admin\.password}' | base64 -d; echo
```

Open http://localhost:8080 and log in as `admin`: the first scan of the local cluster starts right away.
The [quick start](https://github.com/Arcanexus/kube-tower/wiki/Quick-start) goes on with the next steps: other clusters, private registries,
an ingress or ArgoCD, single sign-on.

## How it works

Every `refreshInterval` (6h by default), kube-tower lists the workloads, nodes, ArgoCD Applications and Flux HelmReleases
of every cluster with a read-only ServiceAccount, asks each registry for its published versions, reads
or scans the vulnerabilities of every image, and keeps the result in memory: no database. One pod does
it all, or the chart splits it in UI, controller, worker and Trivy pods for large inventories. See the
[architecture](https://github.com/Arcanexus/kube-tower/wiki/Architecture) and [scaling](https://github.com/Arcanexus/kube-tower/wiki/Scaling).

## Documentation

The documentation is in the **[wiki](https://github.com/Arcanexus/kube-tower/wiki)**, written in [`docs/`](docs/) next to the code and
published after every merge to `main`. The [product website](https://arcanexus.github.io/kube-tower/)
gives a tour of kube-tower.

| Section | Pages |
| --- | --- |
| Getting started | [Quick start](https://github.com/Arcanexus/kube-tower/wiki/Quick-start) · [Prerequisites](https://github.com/Arcanexus/kube-tower/wiki/Prerequisites) · [Installation](https://github.com/Arcanexus/kube-tower/wiki/Installation) · [Upgrading](https://github.com/Arcanexus/kube-tower/wiki/Upgrading) · [Comparison](https://github.com/Arcanexus/kube-tower/wiki/Comparison) |
| Configure | [Clusters](https://github.com/Arcanexus/kube-tower/wiki/Clusters) · [Registries](https://github.com/Arcanexus/kube-tower/wiki/Registries) · [Chart sources](https://github.com/Arcanexus/kube-tower/wiki/Chart-sources) · [Authentication](https://github.com/Arcanexus/kube-tower/wiki/Authentication) · [RBAC](https://github.com/Arcanexus/kube-tower/wiki/RBAC) · [Vulnerabilities](https://github.com/Arcanexus/kube-tower/wiki/Vulnerabilities) · [Security](https://github.com/Arcanexus/kube-tower/wiki/Security) · [Resources](https://github.com/Arcanexus/kube-tower/wiki/Resources) · [Scaling](https://github.com/Arcanexus/kube-tower/wiki/Scaling) · [Metrics and Grafana](https://github.com/Arcanexus/kube-tower/wiki/Metrics-and-Grafana) · [Homepage and dashboards](https://github.com/Arcanexus/kube-tower/wiki/Homepage-and-dashboards) · [MCP server](https://github.com/Arcanexus/kube-tower/wiki/MCP) · [Notifications](https://github.com/Arcanexus/kube-tower/wiki/Notifications) · [Muting](https://github.com/Arcanexus/kube-tower/wiki/Muting) |
| Use the UI | [Usage](https://github.com/Arcanexus/kube-tower/wiki/Usage) · [Overview](https://github.com/Arcanexus/kube-tower/wiki/Overview-page) · [Images](https://github.com/Arcanexus/kube-tower/wiki/Images-page) · [Helm charts](https://github.com/Arcanexus/kube-tower/wiki/Helm-charts-page) · [Security](https://github.com/Arcanexus/kube-tower/wiki/Security-page) · [Clusters](https://github.com/Arcanexus/kube-tower/wiki/Clusters-page) · [Resources](https://github.com/Arcanexus/kube-tower/wiki/Resources-page) · [Administration](https://github.com/Arcanexus/kube-tower/wiki/Administration-page) · [Statuses and versions](https://github.com/Arcanexus/kube-tower/wiki/Statuses-and-versions) |
| Reference | [Configuration](https://github.com/Arcanexus/kube-tower/wiki/Configuration) · [Chart values](https://github.com/Arcanexus/kube-tower/wiki/Chart-values) · [API](https://github.com/Arcanexus/kube-tower/wiki/API) · [Permissions](https://github.com/Arcanexus/kube-tower/wiki/Permissions) · [Network and ports](https://github.com/Arcanexus/kube-tower/wiki/Network-and-ports) · [Signed images and SBOM](https://github.com/Arcanexus/kube-tower/wiki/Signed-images-and-SBOM) |
| Help | [Troubleshooting](https://github.com/Arcanexus/kube-tower/wiki/Troubleshooting) · [Architecture](https://github.com/Arcanexus/kube-tower/wiki/Architecture) · [Development](https://github.com/Arcanexus/kube-tower/wiki/Development) |

## Compared to similar tools

| | kube-tower | watchtower | Renovate | version-checker |
| --- | --- | --- | --- | --- |
| Updates things for you | ❌ never | ✅ containers | ✅ pull requests | ❌ |
| Container images | ✅ | ✅ Docker only | ✅ from git | ✅ |
| Helm charts and subcharts | ✅ ArgoCD, Flux, helm | ❌ | ✅ from git | ❌ |
| Vulnerabilities (CVE) | ✅ Trivy | ❌ | ❌ | ❌ |
| Misconfigurations, secrets, compliance | ✅ Trivy Operator reports | ❌ | ❌ | ❌ |
| Several clusters in one view | ✅ | ❌ | n/a | ❌ one per cluster |
| Web UI | ✅ | ❌ | ❌ | ❌ (Grafana) |

More tools (Nova, Argo CD Image Updater, Trivy Operator) and how they work together with kube-tower:
see the [comparison](https://github.com/Arcanexus/kube-tower/wiki/Comparison).

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md), the [development guide](https://github.com/Arcanexus/kube-tower/wiki/Development) and the [changelog](CHANGELOG.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). Icons by [Lucide](https://lucide.dev) (ISC), [htmx](https://htmx.org) (0BSD).

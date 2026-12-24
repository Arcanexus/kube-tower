# Upgrading

kube-tower is stateless: an upgrade only restarts the pods, which scan again (with a Redis or Valkey,
the last inventory is shown at once). kube-tower shows a new version of its own chart in its Helm charts
page, and the About page tells when a newer release is published.

![About page](images/about.png)

## With Helm

```sh
helm upgrade kube-tower oci://ghcr.io/arcanexus/charts/kube-tower -n kube-tower --reuse-values --version <new>
```

## With ArgoCD

Bump `targetRevision` to the new chart version in the Application and sync.

## Version notes

Read the [changelog](../CHANGELOG.md) for every change. What needs a step of yours:

### 1.5.0: muting, notifications, signed images

- Notifications and mutes are off until you configure them. The security fixes below change some defaults: read them before upgrading.
- [Mute](muting.md) the updates and vulnerabilities you accept for now with `config.mutes`.
- Get the new items of each scan on ntfy with `notifications.targets`, or the ntfy server of the chart
  (`ntfy.enabled`), see [notifications](notifications.md). With `networkPolicy.enabled` and an external
  ntfy, its port (usually `443`) must be in `networkPolicy.egress.ports`.
- On Kubernetes 1.30+ the chart adds a cluster-scoped ValidatingAdmissionPolicy and its binding
  (`rbac.admissionPolicy: auto`): ArgoCD needs the right to create `validatingadmissionpolicies` and
  `validatingadmissionpolicybindings` (the `default` project of ArgoCD allows every cluster-scoped kind). ArgoCD renders the chart
  with the API versions of the cluster, so `auto` works there too.
- The chart pulls its default side images (Valkey, Dex, ntfy, Trivy, krr) by digest. A registry mirror or
  an admission policy that rewrites `image:` must accept `tag@sha256:…` references. A tag set in the values
  is pulled as before; add `image.digest` to pin it too.
- Set `proxy.forwardedAllowIps` to the pod CIDR (or the addresses of the ingress controller) so that only
  the ingress may set `X-Forwarded-Proto` and `X-Forwarded-For`. The default stays `*`. The address of a
  failed login in the logs is now the one uvicorn trusts, no longer the first entry of `X-Forwarded-For`.
- With a git token (`git.existingSecret` or `git.token`), set `git.tokenHosts` to the host it is for
  (`[github.com]`): without it the token still goes to every host of `config.git.rawUrlTemplates`, gitlab.com
  included, and kube-tower logs a warning at startup. A token for another host goes in `git.hosts`.
- kube-tower now forbids being shown in a frame (`X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`). If
  a dashboard shows it in an iframe, list the dashboard's origin in `config.frameAncestors`.
- `/metrics` moves to a port of its own on the controller, `metrics` (`9090`, `metrics.port`), without
  login, which the ingress does not publish: before, the whole inventory was readable without login
  through the ingress. The ServiceMonitor follows. A static scrape configuration must target port `9090`
  (or the `metrics` port of the Service), or set `metrics.port: 0` to keep `/metrics` on the UI port. With
  `networkPolicy.enabled`, allow Prometheus with `networkPolicy.ingress.metricsFrom`.
- From 1.5.0, the image and the chart are signed with cosign and the image carries its SBOM:
  [verify them](supply-chain.md) before deploying, or in an admission policy.
- Single sign-on: the ID tokens signed with RS256, RS384 or RS512 now need a valid signature; a provider
  signing with another algorithm (ES256...) must be reached in https (`auth.oidc.issuer` or
  `providerUrl`), else logins are refused.
- With `krr.enabled`, `services/proxy` is now left out when `config.resources.prometheus` gives the url of
  the Prometheus of the cluster kube-tower runs in; else limit it with `krr.serviceProxy.resourceNames`
  (`kube-prometheus-stack-prometheus:9090` for kube-prometheus-stack).
- The Valkey of the chart now gets a password when none is given: the controller creates the Secret
  `<release>-redis` (random password) and the Role to create it, and a NetworkPolicy lets only
  the kube-tower pods reach Valkey. Valkey and the kube-tower pods restart once; Valkey waits until the
  controller has created the Secret (a few seconds). To manage the password yourself, set
  `redis.existingSecret` (an ExternalSecret...) or `redis.password`; `redis.valkey.generatePassword: false`
  keeps Valkey without password. On a CNI that does not enforce NetworkPolicies the policy is ignored.
- The Valkey of the chart now writes an append-only file (`redis.valkey.appendonly`). Set
  `redis.valkey.persistence.enabled: true` (and `size`, `storageClass`) to keep the inventory on a
  PersistentVolumeClaim when the Valkey pod is replaced; its Deployment then uses the `Recreate` strategy.
  On NFS, also set `redis.valkey.persistence.volumePermissions.enabled: true`.

### 1.4.0: API keys and the summary endpoint

- Nothing to change: no new permission, every new setting is off by default.
- To show kube-tower on Homepage (or Dashy, Glance, Homarr), create an [API key](authentication.md#api-keys)
  (`auth.apiKeys`, a value `kt_` followed by at least 32 random characters in a Secret) and follow
  [Homepage and dashboards](dashboards.md).

### 1.3.0: krr, Flux, Helm releases and deprecated APIs

- On remote clusters, apply [`deploy/remote-cluster-rbac.yaml`](../deploy/remote-cluster-rbac.yaml)
  again: it adds the Flux HelmReleases and their sources, the read rules of [krr](resources.md)
  (ReplicaSets, Jobs, HPAs, Services proxy to reach Prometheus), and `get` on the `/metrics` URL of the API
  server (the [deprecated APIs](ui-clusters.md#deprecated-apis)). Without them the scan reports a
  permission error for these parts and carries on. The chart updates the ClusterRole of the local cluster.
- krr (`krr.enabled`) and the charts installed with the helm command (`helm.releases`) are off by default.

### 1.2.0: Clusters page and custom roles

- Nothing to do: the new settings have defaults, and `readonly` and `admin` keep their rights. Custom
  roles are optional, see [RBAC](rbac.md).
- The controller now asks [endoflife.date](https://endoflife.date) and [OSV](https://osv.dev) once per
  scan for the Kubernetes and containerd versions of the clusters. Behind a strict egress, allow
  `endoflife.date` and `api.osv.dev` (see [network](network.md)), point `config.kubernetesVersions` to
  mirrors, or set `config.kubernetesVersions.enabled: false`.
- `clusters` is now the new [Clusters page](ui-clusters.md), no longer a redirect to the Administration
  page: the registration and connectivity of the clusters stay in its Clusters tab.

### 1.1.0: the login is on by default

`auth.enabled` is now `true`: after an upgrade from 1.0, log in as `admin` with the password
kube-tower generates in the Secret `<release>-auth`:

```sh
kubectl -n kube-tower get secret kube-tower-auth -o jsonpath='{.data.admin\.password}' | base64 -d; echo
```

Scripts calling the API need the Basic auth of a local account (`curl -u admin:$PASSWORD`), see
[authentication](authentication.md#api-and-metrics). Set `auth.enabled: false` to keep kube-tower open as
in 1.0. With `rbac.create: false`, give the ServiceAccount the rights on the auth Secret, see
[permissions](permissions.md#login).

### 1.0.0: Security page and new pages

- The [Security](security.md) page reads more Trivy Operator reports: apply
  [`deploy/remote-cluster-rbac.yaml`](../deploy/remote-cluster-rbac.yaml) again on remote clusters (the
  chart updates its own ClusterRole).
- The former pages still answer, so bookmarks keep working: `synthesis` opens the Overview,
  `vulnerabilities` the Images page, `clusters` (until 1.2.0), `settings`, `logs` and `maintenance` the
  Administration page.

### 1.0.0-rc.4: the pods talk through Valkey

Up to rc.3 the pods talked over an internal API of the controller (port 8081) with a shared token. From
rc.4 they talk through Valkey only:

1. keep (or set) `redis.valkey.enabled: true`, or `redis.url`: the chart refuses to render without one;
2. remove `distributed.internal` from your values (ignored, the chart notes say so), then delete the
   Secret of the token (and its ExternalSecret);
3. sync: during the rollout, the pods of rc.3 lose the controller for less than a minute, the time the
   new ones replace them. The inventory kept in Valkey is shown at once.

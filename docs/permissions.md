# Permissions

kube-tower only reads: nothing is ever created, patched or deleted in the scanned clusters. This page
lists every Kubernetes permission it uses, where it runs and on the remote clusters, and the options
that widen them.

## On the cluster kube-tower runs in

On the cluster it runs in, kube-tower gets a ClusterRole with `get`/`list` on pods (also read for the
[Pods tab](ui-administration.md#pods): the pods of its own release), nodes,
deployments, statefulsets, daemonsets, cronjobs, `applications.argoproj.io`, the Flux
`helmreleases` and their `helmrepositories`, `gitrepositories` and `ocirepositories`, and
the Trivy Operator reports (`vulnerabilityreports`, `configauditreports`, `exposedsecretreports`,
`rbacassessmentreports`, `infraassessmentreports`, their cluster-scoped variants and
`clustercompliancereports`, all `aquasecurity.github.io`), `get` on the `/metrics` URL of the API
server (the deprecated APIs still requested, see [Clusters page](ui-clusters.md#deprecated-apis)),
plus `get` on the cluster Secrets
of its namespace named in `clusters[]` and `config.clusters.secretNames`, and on nothing else.
Install it in a namespace of its own.

With `krr.enabled`, the ClusterRole also reads what krr needs, see
[krr](#krr-cpu-and-memory-recommendations).

`rbac.create: false` skips the RBAC of the chart: give the ServiceAccount the same rules yourself.

## On remote clusters

[`deploy/remote-cluster-rbac.yaml`](../deploy/remote-cluster-rbac.yaml) creates the `kube-tower-reader`
ServiceAccount, its token Secret and a ClusterRole with the same read-only rules (pods, nodes,
workloads, ArgoCD Applications, Flux HelmReleases, Trivy Operator reports, the `/metrics` URL of the
API server). See [clusters](clusters.md) for the cluster
Secret built from its token. With an exec plugin (EKS, GKE, AKS), the cloud identity must be bound to
the same ClusterRole, see [managed clusters](clusters.md#managed-clusters-eks-gke-aks-exec-plugins).

## Options that widen the permissions

Four options widen them. The first two read **every** Secret of a namespace (Kubernetes RBAC cannot
restrict `list` to a label):

- `config.clusters.listSecrets: true`: `list` on the Secrets of its namespace, to find labelled
  cluster Secrets;
- `config.clusters.useArgocdSecrets: true` without `argocdSecretNames`: `list` on the Secrets of
  the ArgoCD namespace. With `argocdSecretNames`, only `get` on these Secrets.
- `config.registries.useImagePullSecrets: true`: `get` on Secrets in every namespace, to read the image
  pull secrets of the workloads (see [registries](registries.md#reusing-the-image-pull-secrets)). The
  chart adds it to the ClusterRole; on remote clusters, uncomment the rule of
  `deploy/remote-cluster-rbac.yaml`.
- `config.helm.releases: true`: `list` on **every Secret of the cluster**, to find the release Secrets of
  the charts installed with the helm command (see [chart sources](chart-sources.md#releases-installed-with-the-helm-command)).
  Only their chart name, version, subcharts and the booleans of their values are kept. The chart adds it
  to the ClusterRole; on remote clusters, uncomment the rule of `deploy/remote-cluster-rbac.yaml`.

## Login

With `auth.enabled` (the default), a Role gives `get` on the auth Secret `<release>-auth` and, unless
`auth.existingSecret` is set, `create` on Secrets: the controller creates that Secret with random values
at its first start (see [authentication](authentication.md#the-admin-account)).

## Valkey password

With the chart's Valkey and no password given (`redis.valkey.generatePassword`, the default), a Role gives
`get` on the Secret `<release>-redis` and `create` on Secrets: the controller creates that
Secret with a random password at its first start (see [scaling](scaling.md#redis--valkey)).

## Trivy Operator reports

kube-tower needs `get` and `list` on the report CRDs, for the vulnerabilities and the
[Security](security.md) page. The ClusterRole of the chart and `deploy/remote-cluster-rbac.yaml` hold this rule (re-apply the file on
remote clusters set up before 1.0, which only read the `vulnerabilityreports`):

```yaml
- apiGroups: ["aquasecurity.github.io"]
  resources: [vulnerabilityreports, configauditreports, clusterconfigauditreports, exposedsecretreports,
              rbacassessmentreports, clusterrbacassessmentreports, infraassessmentreports,
              clusterinfraassessmentreports, clustercompliancereports]
  verbs: ["get", "list"]
```

A `403` on one of them is shown in the scan errors (status pill) with the CRD that could not be listed;
the other types are still shown.

## krr (CPU and memory recommendations)

With `krr.enabled` ([resources](resources.md)), krr reads the analysed clusters with the credentials of
kube-tower, which it gets in a kubeconfig for each run. The ClusterRole of the chart (when `krr.enabled`)
and `deploy/remote-cluster-rbac.yaml` hold these rules; re-apply the file on remote clusters set up before
1.3:

```yaml
- apiGroups: [""]
  resources: ["namespaces", "services"]          # Prometheus is found by the labels of its Service
  verbs: ["get", "list"]
- apiGroups: [""]
  resources: ["services/proxy"]                  # and reached through the API server (no resources.prometheus url)
  verbs: ["get", "create"]
- apiGroups: ["apps"]
  resources: ["replicasets"]
  verbs: ["get", "list"]
- apiGroups: ["batch"]
  resources: ["jobs"]
  verbs: ["get", "list"]
- apiGroups: ["autoscaling"]
  resources: ["horizontalpodautoscalers"]
  verbs: ["get", "list"]
- apiGroups: ["argoproj.io"]
  resources: ["rollouts"]
  verbs: ["get", "list"]
- apiGroups: ["networking.k8s.io"]
  resources: ["ingresses"]                       # Prometheus exposed by an ingress
  verbs: ["get", "list"]
```

`services/proxy` lets kube-tower send requests to the Services it names through the API server. In the
cluster kube-tower runs in, the chart grants it only when krr reaches Prometheus that way:

- not at all when the `config.resources.prometheus` entry of that cluster gives a `url` (krr then calls
  Prometheus directly), or with `krr.serviceProxy.enabled: false`;
- on the Services of `krr.serviceProxy.resourceNames` only, as krr names them in the proxy URL
  (`<service>:<port>`, e.g. `kube-prometheus-stack-prometheus:9090`);
- on every Service of the cluster otherwise (the default, so that krr finds any Prometheus).

On a remote cluster, give the Prometheus `url`, or add `resourceNames` to that rule of
`deploy/remote-cluster-rbac.yaml`.

The krr pod has a ServiceAccount of its own bound to `system:auth-delegator` (`create` on `tokenreviews`
and `subjectaccessreviews`): it checks that its callers are the kube-tower ServiceAccount. It has no other
permission.

## Distributed mode

The pods running `controller` or `worker` (and `trivy`, for the cloud identities of
[registries](registries.md)) use the ServiceAccount of the chart, with the permissions above, plus `create` on `leases`, `get` / `update` on the
`<release>-controller` Lease and `patch` on the pods of the release namespace (the active controller
labels its own pod) in distributed mode.

## Admission policy

RBAC cannot give `create` on one Secret only, nor `patch` on the pods of one Deployment. With
`rbac.admissionPolicy: auto` (the default) and Kubernetes 1.30 or later, the chart adds a
ValidatingAdmissionPolicy and its binding, `<release>-<namespace>`, that narrow both for the ServiceAccount of
kube-tower, in the release namespace:

- it only creates its own Secrets (`<release>-auth`, `<release>-redis`);
- it only patches the pods of the release (labels `app.kubernetes.io/instance` and `name`), and only their
  `kube-tower.arcanexus.com/active-controller` label: not their image, spec or other labels.

Any other request of that ServiceAccount is refused by the API server (`ValidatingAdmissionPolicy
'<release>-<namespace>' … denied request`). `true` renders it even where the chart cannot see the API
(`helm template`, ArgoCD without the capabilities of the cluster), `false` leaves it out. It is only
rendered when kube-tower creates a Secret or patches pods.

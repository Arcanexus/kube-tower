# Administration page

Six tabs to run and check kube-tower; Logs is the last one. Each action needs a permission of
the user's role: without it, its button is greyed out. The Logs and Settings tabs are hidden for roles
without the `logs` or `settings` permission (see [RBAC](rbac.md)).

![Administration](images/administration.png)

## Scans and Trivy

The actions run in the background; the tab follows them and reloads when they are over.

| Section | What you can do |
| --- | --- |
| In progress | See what runs now (scan phases, rescans, actions) and since when |
| Scans | **Scan now**; **Retry what failed** checks again only what was in error (after fixing credentials or a rate limit) |
| Trivy | Trivy and database versions; **Update the database** (standalone mode); **Clear** the cached results, or **Clear and scan now** |
| Connectivity | **Test the connectivity** of every cluster, registry, Helm repository and the Trivy server, with the reason of each failure (proxy, DNS, TLS, 401/403…); a test message to every [notification](notifications.md) target |

A scan checks the versions first, then the vulnerabilities: during the Trivy phase, a new scan, *Retry
what failed* and the rescans can already start.

## Clusters

![Clusters](images/clusters.png)

Every cluster: API server, where it comes from (`in-cluster`, `secret`, `argocd-secret`), Kubernetes
version, whether it answered (or the error), and its images, charts and critical CVEs. Each number opens
the list of that cluster. See [clusters](clusters.md). Their nodes are on the [Clusters page](ui-clusters.md).

## Pods

![Pods](images/pods.png)

- One tile per role (**ui**, **controller**, **worker**, **trivy**): green while enough pods run the role
  (an active controller, at least one pod for the other roles), red when none alive runs it. Lost pods do
  not change the color of the tile: their number is shown in orange (e.g. *1 pod, **1 lost***), until they
  are forgotten 15 minutes after their last report. A pod stopped cleanly (rollout, scale down) is removed
  at once.
- Then every pod: roles, state (**active** / **standby** controller, **ok**, **lost** after 30 s without
  report, with the time left before it is purged from the list, e.g. *purged in 11 min*), current task,
  version, start time, last report. Refreshed every 5 seconds.
- In single mode, the only kube-tower line is the one pod. See [scaling](scaling.md).
- The other pods of the Helm release, which do not report themselves, are read from the Kubernetes API
  (those labelled `app.kubernetes.io/instance=<release>` in its namespace): **valkey**, **dex**, the Trivy
  server, **krr**. One tile per component, and a line per pod with its state (**ok** when ready, else the
  reason: `pending`, `crashloopbackoff`...), the tag of its image and its start time. The restarts of every pod
  show next to its state. The krr line also shows the krr runs in progress, read from its health check.

## Credentials and settings

![Credentials and settings](images/settings.png)

- **Credentials**: every registry credential loaded (Secrets, image pull secrets, cloud providers),
  where it comes from, its username, and whether the registry **accepted** or **refused** it (with the
  answer) or did **not try yet**. Secret values are never shown. See [registries](registries.md).
- **Muted updates and vulnerabilities**: the rules of [`mutes`](muting.md), their reason and end date, and
  what each one mutes now (*expired*, *matches nothing*: check the name or the pattern).
- **Settings**: the effective configuration, one table per section, values changed from the defaults
  highlighted, the whole YAML at the bottom. Secrets are only referenced, never shown.

## API

Links to the API documentation (`api/docs`), the last scan as JSON (`api/snapshot`) and the metrics
(`metrics`), and the list of the endpoints, among them `api/summary` for [home dashboards](dashboards.md).
With the login on, the **API keys** of `auth.apiKeys`: name, role, expiration and whether each one is
**valid**, **expired**, in the **wrong format** or its **key missing**, never the keys themselves (see
[API keys](authentication.md#api-keys)). With `mcp.enabled`, the **MCP server** card: its URL, how agents
log in (API key, OAuth), the command that adds it to Claude Code and the tools you may call (see
[MCP server](mcp.md)). See [API](api.md).

![MCP server card](images/mcp-api.png)

## Logs

![Logs](images/logs.png)

- The last 2000 lines of kube-tower, followed live like `kubectl logs -f`; filter by text or level,
  pause to read.
- Only lines at `logs.level` or above are kept: set `DEBUG` to debug a scan.
- In [distributed mode](scaling.md), the lines of every pod (the last 10,000), with the pod name and
  switches per role.

| Level | What is logged |
| --- | --- |
| `DEBUG` | Every registry, Helm repository and git request, tokens requested, objects listed, each check result |
| `INFO` | Scan start and end, clusters scanned, per cluster summaries, credentials loaded (names only) |
| `WARNING` | Non fatal problems: unreachable cluster, invalid cluster Secret, 403, item that cannot be checked |
| `ERROR` | A scan that failed as a whole (with the stack trace); the previous results are kept |

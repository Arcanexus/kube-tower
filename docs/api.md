# API

Everything the pages show is also available as JSON, for scripts and other tools. The interactive
OpenAPI documentation is served by kube-tower itself on `/api/docs`; the API tab of the
[Administration](ui-administration.md#api) page links to it. Prometheus metrics are on `/metrics` (port `metrics` of the controller, `9090`), see
[Metrics and Grafana](metrics.md).

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /api/snapshot` | The last scan: images, charts, clusters and their nodes, errors, timestamps |
| `GET /api/summary` | The counters of the Overview as one flat object (outdated images and charts, number of critical CVEs, to do, clusters, last scan), for [home dashboards](dashboards.md) such as Homepage; `cluster=…` and `running=false` as the filters of the UI |
| `POST /api/refresh` | Start a scan now (`{"started": false}` if one is already running) |
| `POST /api/rescan/image?ref=…` | Check an image again (`ref` as in the snapshot, e.g. `docker.io/library/nginx:1.25`): every image with its name is checked (all tags, including the new ones found on the clusters); `versions=false` or `vulnerabilities=false` to skip one part. 202 when started, 409 with a `reason` if a scan is running, 404 if unknown |
| `POST /api/rescan/chart?cluster=…&namespace=…&app=…&chart=…` | Check one Helm chart and its subcharts again (`namespace` is the Application's namespace) |
| `POST /api/administration/retry-failed` | Check again everything that failed in the last scan (202, or 409 with a `reason`) |
| `POST /api/administration/trivy-db` | Update the Trivy databases when a newer one is published (standalone mode) |
| `DELETE /api/administration/trivy-cache` | Forget the cached Trivy results (`{"cleared": n}`) |
| `POST /api/administration/connectivity` | Start a connectivity test; results with `GET /api/administration/connectivity` |
| `GET /api/administration/unused-images` | Images cached on nodes that no workload of their cluster uses |
| `GET /api/resources?cluster=…` | CPU and memory recommendations of [krr](resources.md) (CPU in cores, memory in bytes) and its last run per cluster; `cluster` is optional |
| `POST /mcp` | The [MCP server](mcp.md) for AI agents (`mcp.enabled`), JSON-RPC over Streamable HTTP; OAuth endpoints under `/.well-known/` and `/oauth/` |
| `GET /healthz` | Liveness |
| `GET /readyz` | 200 once the first scan has finished |
| `GET /api/docs` | Interactive OpenAPI documentation |

## Authentication

With the login on (the default), the API needs a session, an [API key](authentication.md#api-keys)
(`X-API-Key: <key>` or `Authorization: Bearer <key>`) or the Basic auth of a local account: `GET`
for every role, each `POST` and `DELETE` for the roles with its permission (others get a 403 naming
it, see [RBAC](rbac.md)). A role limited to some clusters only gets those in
`/api/snapshot` and the other answers. `/healthz`,
`/readyz` and `/metrics` stay open, `/api/summary` too with `auth.summaryPublic: true` (see [authentication](authentication.md#api-and-metrics)).
`/mcp` takes an API key or an OAuth access token of kube-tower, which opens `/mcp` only (see [MCP server](mcp.md)).

Requests that change something (`POST`, `DELETE`) are refused with a 403 when a browser says they come
from another site (`Sec-Fetch-Site`, else `Origin` compared with the host, or `X-Forwarded-Host` behind a
proxy): a page on another site cannot start scans through the browser of someone who can reach
kube-tower. The UI itself and clients that are not browsers (curl, scripts) are not affected.

Every answer carries security headers: `Content-Security-Policy: frame-ancestors 'none'; base-uri 'self';
object-src 'none'` and `X-Frame-Options: DENY` (no other site may show kube-tower in a frame and get a click
on a button under a decoy), `Referrer-Policy: same-origin`, `X-Content-Type-Options: nosniff`, and
`Strict-Transport-Security` when kube-tower is reached in https. To show kube-tower in an iframe of a
dashboard, list its origin in `frameAncestors` (Helm value `config.frameAncestors`), e.g.
`[https://home.example.com]`: `X-Frame-Options` is then left out.

## Examples

```sh
# Outdated images, as "image current -> latest"
curl -s -u admin:$PASSWORD http://kube-tower/api/snapshot \
  | jq -r '.images[] | select(.status=="outdated") | "\(.image.ref) -> \(.latest_tag // .latest_digest)"'
```

```sh
# Updates that stay in the same major version (minor_tag: latest release of the same major version,
# latest_tag: latest of all), with the release date of the current tag
curl -s -u admin:$PASSWORD http://kube-tower/api/snapshot \
  | jq -r '.images[] | select(.minor_tag and .minor_tag != .image.tag)
           | "\(.image.ref) (\(.current_released // "?")) -> \(.minor_tag) (\(.minor_released // "?"))"'
```

```sh
# Helm charts with a newer major version, and the latest version of their own major version
# (minor_version), with the release dates of the deployed and latest versions
curl -s -u admin:$PASSWORD http://kube-tower/api/snapshot \
  | jq -r '.charts[] | select(.latest_version and .minor_version and .latest_version != .minor_version)
           | "\(.chart) \(.version) (\(.current_released // "?")) -> \(.minor_version) / \(.latest_version) (\(.latest_released // "?"))"'
```

```sh
# Images with critical vulnerabilities, with the number of them
curl -s -u admin:$PASSWORD http://kube-tower/api/snapshot \
  | jq -r '.images[] | {ref: .image.ref, n: ([.vulnerabilities.vulnerabilities[]? | select(.severity=="critical")] | length)}
           | select(.n > 0) | "\(.ref) \(.n)"'

# Start a scan, then check one image again once it is over
curl -s -u admin:$PASSWORD -X POST http://kube-tower/api/refresh
curl -s -u admin:$PASSWORD -X POST "http://kube-tower/api/rescan/image?ref=docker.io/library/nginx:1.25"
```

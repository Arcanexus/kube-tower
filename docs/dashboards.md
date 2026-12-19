# Homepage and other dashboards

Show the figures of kube-tower on your home dashboard: outdated images and charts, critical CVEs, the to do list, unreachable clusters. Every dashboard below reads the same endpoint,
`GET /api/summary`, with the generic JSON widget it already has: nothing to install.

## The summary endpoint

`GET /api/summary` returns the counters of the [Overview page](ui-overview.md) as one flat JSON object:

```json
{
  "clusters": 3, "clustersUnreachable": 0,
  "images": 18, "imagesOutdated": 6, "imagesUpToDate": 9, "imagesUnknown": 2, "imagesError": 1,
  "imagesMinor": 5, "imagesMajor": 2,
  "charts": 6, "chartsOutdated": 3, "chartsUpToDate": 3, "chartsError": 0,
  "chartsMinor": 2, "chartsMajor": 1,
  "imagesScanned": 17, "imagesCritical": 2, "imagesHigh": 5, "cvesCritical": 7, "cvesHigh": 31,
  "fixableCritical": 4, "endOfLife": 1,
  "toDo": 9,
  "scanning": false, "lastScan": "2026-12-18T14:02:11+00:00"
}
```

| Field | Meaning |
| --- | --- |
| `clusters`, `clustersUnreachable` | clusters registered, those that did not answer at the last scan |
| `images`, `imagesOutdated`, `imagesUpToDate`, `imagesUnknown`, `imagesError` | images by [status](statuses.md) |
| `imagesMinor`, `imagesMajor` | images with a newer minor/patch release of their major version, with a newer major version (an image can be in both) |
| `charts`, `chartsOutdated`, `chartsUpToDate`, `chartsError`, `chartsMinor`, `chartsMajor` | the same for the Helm charts (worst status of the chart and its subcharts) |
| `imagesScanned`, `imagesCritical`, `imagesHigh` | images scanned for vulnerabilities, those with at least one critical, high CVE |
| `cvesCritical`, `cvesHigh` | number of critical, high CVEs (a CVE found in several images counts once) |
| `fixableCritical` | critical CVEs that have a fixed version, counted in each image where they are found |
| `endOfLife` | images whose OS release gets no more security fixes |
| `toDo` | items of the *To do* list of the Overview |
| `scanning`, `lastScan` | a scan is running; end of the last scan (ISO 8601, `null` before the first one) |

Parameters, as the filters of the top bar of the UI:

- `cluster=<name>`: only this cluster;
- `running=false`: also the images no pod runs (declared by workloads without pods, cached on nodes). By
  default, like the UI, only the images a pod runs are counted.

With the login on (the default), give the dashboard an [API key](authentication.md#api-keys) with the
`readonly` role: it sends it in the `X-API-Key` header. A role limited to some clusters only counts
those.

```yaml
# values.yaml of the kube-tower chart
auth:
  apiKeys:
    - name: homepage
      role: readonly
      existingSecret: kube-tower-homepage   # key apiKey of that Secret
      # expires: "2027-06-30"               # optional
```

```sh
kubectl -n kube-tower create secret generic kube-tower-homepage --from-literal=apiKey="kt_$(openssl rand -hex 32)"
```

To skip the key, `auth.summaryPublic: true` opens `/api/summary` without login: it only gives totals (no
image, chart or CVE names) and then counts every cluster.

The examples below use `http://kube-tower.kube-tower.svc` (the Service of the chart, when the dashboard
runs in the same cluster); use the URL of your ingress otherwise.

## Homepage

[Homepage](https://gethomepage.dev) shows the summary with its
[Custom API widget](https://gethomepage.dev/widgets/services/customapi/). In `services.yaml`:

```yaml
- Kubernetes:
    - kube-tower:
        icon: https://raw.githubusercontent.com/Arcanexus/kube-tower/main/docs/images/logo.svg
        href: https://kube-tower.example.com
        description: Versions and vulnerabilities
        widget:
          type: customapi
          url: http://kube-tower.kube-tower.svc/api/summary
          headers:
            X-API-Key: "{{HOMEPAGE_VAR_KUBE_TOWER_API_KEY}}"
          refreshInterval: 300000   # 5 minutes: the figures only change after a scan
          mappings:
            - field: imagesOutdated
              label: Outdated images
              format: number
            - field: chartsOutdated
              label: Outdated charts
              format: number
            - field: cvesCritical
              label: Critical CVEs
              format: number
            - field: toDo
              label: To do
              format: number
```

Blocks read best with about four counters: pick those that matter to you. For more lines, add
`display: list`, for example with the date of the last scan:

```yaml
          display: list
          mappings:
            - field: imagesOutdated
              label: Outdated images
              format: number
            - field: imagesMajor
              label: Major image updates
              format: number
            - field: chartsOutdated
              label: Outdated charts
              format: number
            - field: cvesCritical
              label: Critical CVEs
              format: number
            - field: fixableCritical
              label: Fixable critical CVEs
              format: number
            - field: clustersUnreachable
              label: Unreachable clusters
              format: number
            - field: lastScan
              label: Last scan
              format: relativeDate
```

`HOMEPAGE_VAR_KUBE_TOWER_API_KEY` is an environment variable of the Homepage pod, from the Secret of the
key. Homepage calls the API from its own server: the browser never sees the key, and kube-tower needs no
CORS setting.

## Dashy

[Dashy](https://dashy.to) has an [API Response widget](https://dashy.to/docs/widgets#api-response)
(`customapi`, recent versions) that takes the same mappings as Homepage. In `conf.yml`:

```yaml
sections:
  - name: Kubernetes
    widgets:
      - type: customapi
        useProxy: true   # through Dashy's server: kube-tower sends no CORS headers
        options:
          url: http://kube-tower.kube-tower.svc/api/summary
          headers:
            X-API-Key: your-api-key
          refreshInterval: 300000
          mappings:
            - field: imagesOutdated
              label: Outdated images
              format: number
            - field: chartsOutdated
              label: Outdated charts
              format: number
            - field: cvesCritical
              label: Critical CVEs
              format: number
            - field: lastScan
              label: Last scan
              format: relativeDate
```

## Glance

[Glance](https://github.com/glanceapp/glance) renders the JSON with its
[custom-api widget](https://github.com/glanceapp/glance/blob/main/docs/configuration.md#custom-api) and a
template:

![kube-tower in Glance](images/dashboard-glance.png)

In `glance.yml`:

```yaml
- type: custom-api
  title: kube-tower
  title-url: https://kube-tower.example.com
  cache: 5m
  url: http://kube-tower.kube-tower.svc/api/summary
  headers:
    X-API-Key: ${KUBE_TOWER_API_KEY}
  template: |
    <div class="flex justify-between text-center">
      <div>
        <div class="color-highlight size-h3">{{ .JSON.Int "imagesOutdated" }}</div>
        <div class="size-h6">OUTDATED IMAGES</div>
      </div>
      <div>
        <div class="color-highlight size-h3">{{ .JSON.Int "chartsOutdated" }}</div>
        <div class="size-h6">OUTDATED CHARTS</div>
      </div>
      <div>
        <div class="{{ if gt (.JSON.Int "cvesCritical") 0 }}color-negative{{ else }}color-positive{{ end }} size-h3">{{ .JSON.Int "cvesCritical" }}</div>
        <div class="size-h6">CRITICAL CVES</div>
      </div>
    </div>
```

## Homarr

[Homarr](https://homarr.dev) shows any JSON API with its
[Custom API widget](https://homarr.dev/docs/widgets/custom-api/), from a definition made in
**Management → Custom Widgets** (Homarr v2):

1. **API source** `default`: base URL `http://kube-tower.kube-tower.svc`, authentication **API-key
   header** `X-API-Key`, with the key made for the dashboard.
2. **Request** `summary`: `GET`, path `/api/summary`, kind **load**.
3. **Template** (JSX), for example:

   ```jsx
   <Group justify="space-around">
     <Stack gap={0} align="center"><Text fw={700} size="xl">{data.summary?.imagesOutdated}</Text><Text size="xs">Outdated images</Text></Stack>
     <Stack gap={0} align="center"><Text fw={700} size="xl">{data.summary?.chartsOutdated}</Text><Text size="xs">Outdated charts</Text></Stack>
     <Stack gap={0} align="center"><Text fw={700} size="xl" c={data.summary?.cvesCritical ? "red" : "green"}>{data.summary?.cvesCritical}</Text><Text size="xs">Critical CVEs</Text></Stack>
     <Stack gap={0} align="center"><Text fw={700} size="xl">{data.summary?.toDo}</Text><Text size="xs">To do</Text></Stack>
   </Group>
   ```

4. Add the widget to a board (**Add board content**), with a refresh interval of a few minutes.

Homarr makes the request from its server too.

## Other dashboards

Any dashboard that reads a JSON URL works the same way (for example the Infinity data source of
Grafana). For Prometheus-based dashboards, the
[metrics](metrics.md) give the same figures, per image and per chart.

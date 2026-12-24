# Muting

An update you decided to skip for now, or a vulnerability that does not concern you (the vulnerable code
is never run, a fix is planned), can be **muted**: kube-tower then stops counting it, shows it as muted
and never sends a [notification](notifications.md) for it. Muting changes nothing on the clusters.

kube-tower keeps no database: the rules are declared in the settings, under `mutes` (Helm values
`config.mutes`), each with the reason and an optional end date. A rule added, changed or expired applies
at once to the pages, the API and the metrics, without a new scan (the settings are read at start: with
the Helm chart, a change of the values restarts the pods).

```yaml
config:
  mutes:
    # An update: the image stays on 7.2, versions 7.x and 8.x are not proposed any more.
    # A 9.0 (outside the pattern) shows the update again.
    - image: docker.io/library/redis
      version: "[78].*"
      reason: "waiting for the application to support Redis 8"
      expires: 2027-03-31
    # Every update of a chart (and of the subcharts of that name)
    - chart: ingress-nginx
      reason: "upgraded with the cluster, next quarter"
    # A vulnerability, on every image
    - cve: CVE-2023-45853
      reason: "zlib minizip is not used"
    # Vulnerabilities on some images only (fnmatch patterns)
    - cve: "CVE-2024-*"
      image: "ghcr.io/example/legacy-*"
      reason: "image replaced in January"
      expires: 2027-01-31
```

## Rules

| Key | Description |
| --- | --- |
| `image` | An update of an image: fnmatch pattern on `registry/repository` (`docker.io/library/redis`, `*/redis`) or on the whole reference (`docker.io/library/redis:7.2`). With `cve`: the images where the vulnerability is muted |
| `chart` | An update of a Helm chart or of a subchart: fnmatch pattern on its name |
| `version` | Updates: fnmatch pattern on the versions proposed (`8.*`, `[78].*`, `1.2?.*`); default `*`. The update is muted while **every** version proposed (latest minor/patch and latest major) matches: as soon as a newer version outside the pattern is published, it shows again |
| `cve` | A vulnerability: fnmatch pattern on its ID (`CVE-2024-1234`, `GHSA-*`), any case. Without `image`, on every image and on the Kubernetes and containerd versions of the Clusters page |
| `reason` | Why: shown next to what is muted |
| `expires` | Last day the rule mutes (`2027-03-31`, until the end of that day UTC) or an exact time (`2027-03-31T12:00:00Z`); empty: never. An expired rule mutes nothing and is shown as expired |

A rule has `image` or `chart` (an update), or `cve` (a vulnerability, with an optional `image`), never
`cve` with `chart` nor `version` with `cve`: a wrong rule stops kube-tower at start with the reason, like
any other setting. Write versions in quotes (`"8.2"`): YAML would read `8.2` as a number.

## What changes

![A muted update and muted vulnerabilities in the image panel](images/image-muted.png)

- **Images and Helm charts pages**: a muted update shows the current version as up to date, with a
  *muted* badge (its tooltip gives the rule, the reason, the end date and the versions not proposed). The
  **muted** chip of the Update row lists what a rule mutes. The detail panel explains the rule.
- **Vulnerabilities**: muted vulnerabilities leave the counts of their image (tiles, chips, Overview, the
  to do list, *with a fix*) and are listed apart in the detail panel, under *Muted vulnerabilities*.
- **Overview, [`/api/summary`](api.md) and the [metrics](metrics.md)** leave muted items out;
  `kube_tower_muted{kind}` counts them (`image`, `chart`, `vulnerability`).
- **[Notifications](notifications.md)**: a muted item is never told.
- **Administration > Credentials and settings**: the *Muted updates and vulnerabilities* card lists the
  rules, their reason and end date, and what each mutes now. *Matches nothing* often means a typo in a
  name or a pattern.

![The rules in Administration](images/mutes.png)

Muting is not ignoring: `images.ignore` and `vulnerabilities.ignore` ([configuration](configuration.md))
leave images out of the inventory or of the scans altogether, a mute only hides what a rule says, for as
long as it says.

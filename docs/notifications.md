# Notifications

After each scan, kube-tower can send **one message** on [ntfy](https://ntfy.sh) with what is new since
the scan before: a phone (ntfy app), a browser or any client subscribed to the topic gets it. Nothing new,
no message.

## What is sent

`notifications.events` chooses what a message tells, only when it is new:

| Event | Default | A message when |
| --- | --- | --- |
| `cluster-unreachable` | yes | a cluster stops answering |
| `cve-critical-fixable` | yes | an image gets a critical vulnerability with a fixed version |
| `update-major` | yes | a new major version of an image or a chart is published |
| `cve-critical` | | a critical vulnerability, fixed or not |
| `cve-high-fixable` | | a high vulnerability with a fixed version |
| `update-minor` | | a new minor or patch release of an image or a chart (many messages) |

- One message per scan, a section per event, the urgent ones first, at most `maxLines` lines per section
  (the others are counted). A message with an unreachable cluster or a critical vulnerability has the
  *high* priority of ntfy, the others the default one. A tap opens kube-tower (`notifications.url`, else
  `auth.url`).
- **New** means not in the scan before. A vulnerability is new for an image name: the same CVE in a new
  tag of the image is not told again. Vulnerabilities are compared once both scans have finished theirs.
- The first scan after a start without a stored snapshot (no Valkey) is the reference: nothing is sent.
  With Valkey (`redis.valkey.enabled` or `redis.url`), the scan before is read back after a restart.
- [Muted](muting.md) updates and vulnerabilities are never told.
- A message never fails a scan: a target that does not answer (or answers `429` / `5xx`) gets 3 more
  tries (after 5 s, 30 s and 2 min, or its `Retry-After`); a refused token is logged once, with what to
  check. Tokens are never logged.

## Targets

```yaml
notifications:
  events: [cluster-unreachable, cve-critical-fixable, update-major]
  targets:
    - name: arcanexus
      url: https://notifs.example.com   # the ntfy server, without the topic
      topic: kube-tower
      existingSecret: kube-tower-ntfy   # optional: the access token of a topic with access control
      tokenKey: token
```

Each target is an ntfy server (`https://ntfy.sh` or your own) and a topic (letters, digits, `-`, `_`).
On a public server such as ntfy.sh, anyone who knows the topic reads it: pick a name nobody can guess, or
use a token. The token (`tk_...`, an access token of an ntfy user allowed to write to the topic) is read
from the Secret at each message: a new token applies without restart. The Secret is optional for the pod:
if it is missing, kube-tower starts and only the messages fail.

With the External Secrets Operator, the Secret can come from a secret store, for instance an AWS SSM
parameter holding the tokens of several clients:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: kube-tower-ntfy
  namespace: kube-tower
spec:
  secretStoreRef: {kind: ClusterSecretStore, name: aws-ssm}
  target: {name: kube-tower-ntfy}
  data:
    - secretKey: token
      remoteRef: {key: /ntfy/auth, property: kube-tower}
```

**Administration > Scans > Test the connectivity** sends a test message to every target and shows the
answer of each one (refused token, wrong topic, unreachable server...).

Without the chart, the same settings go in `config.yaml` with `tokenFile`, the path of the token:

```yaml
notifications:
  url: https://kube-tower.example.com/
  maxLines: 10
  targets:
    - {name: phone, url: https://ntfy.sh, topic: a-name-nobody-can-guess, tokenFile: /etc/kube-tower/ntfy/token}
```

## ntfy of the chart

`ntfy.enabled: true` deploys an ntfy server next to kube-tower and adds it to the targets as `ntfy`
(reached through its Service, `http://<release>-kube-tower-ntfy`). It is down when the cluster is: for
`cluster-unreachable` of that cluster, prefer an ntfy outside it.

```yaml
ntfy:
  enabled: true
  url: https://ntfy.example.com       # its own host name, no path: the address of the phones and browsers
  topic: kube-tower
  existingSecret: kube-tower-ntfy-server
  config:
    auth-access: ["kube-tower:kube-tower:wo", "alex:kube-tower:ro"]
  ingress:
    enabled: true
    className: traefik
    tls: [{secretName: ntfy-tls, hosts: [ntfy.example.com]}]
```

- Access control is on (`auth-default-access: deny-all`): `existingSecret` holds `users` and `tokens`
  (as `auth-users` and `auth-tokens` of ntfy, for instance `kube-tower:$2a$10$...:user` and
  `kube-tower:tk_...`) and `token`, the token kube-tower sends with.
- `config` adds keys to `server.yml` (`auth-access`, `upstream-base-url` for instant messages on iPhones,
  `cache-duration`...); users and tokens are refused there, they belong in the Secret.
- The messages of the last 12 hours are in an `emptyDir` (lost when the pod is replaced) unless
  `existingClaim` names a PersistentVolumeClaim. One replica, replaced with `Recreate`.
- With `networkPolicy.enabled`, kube-tower may reach the ntfy pod (port 8080).

All the values are in [chart values](chart-values.md).

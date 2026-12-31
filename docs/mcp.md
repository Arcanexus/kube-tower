# MCP server for AI agents

kube-tower serves an [MCP](https://modelcontextprotocol.io) server, so that an AI agent (Claude on claude.ai,
Claude Desktop, Claude Code, Cursor, VS Code, any MCP client) answers questions such as *what is outdated in
prod?*, *which images have a critical CVE with a fix?* or *which clusters reach their end of life?* from the
last scan, and checks an image again once you deployed its update.

The agent sees what its user sees: the same roles, the same clusters, the same [muted](muting.md) items.
It changes nothing in the clusters: the only actions are scans of kube-tower itself, offered to the roles
that may run them.

## Enable it

```yaml
# values.yaml of the chart
auth:
  url: https://kube-tower.example.com/   # needed by OAuth: the clients find its endpoints from it
mcp:
  enabled: true
```

The endpoint is `<auth.url>mcp`, e.g. `https://kube-tower.example.com/mcp`, served by every pod with the ui
role. It uses the *Streamable HTTP* transport without session: any ui replica answers any request, behind
any ingress, with no sticky session. It speaks the MCP revision `2026-07-28` and the earlier ones from
`2025-03-26` to `2025-11-25`, so recent and older clients both work.

The [Administration](ui-administration.md#api) API tab shows the URL, how clients log in, the tools you may
call and the command to add the server to Claude Code.

![MCP server card of the API tab](images/mcp-api.png)

## How agents log in

With the [login](authentication.md) on (the default), an agent logs in in one of two ways:

| | API key | OAuth |
| --- | --- | --- |
| For | a script, a shared agent, a client that takes a header | a person connecting their own client (claude.ai, Claude Desktop...) |
| Who it is | the key, with the role of `auth.apiKeys` | the user who approved it, with their roles and clusters |
| Setup | a key in a Secret, its name in `auth.apiKeys` | nothing: the client registers itself |
| Ends | when the key expires or is removed | after `mcp.oauth.refreshTokenDuration` (30 days), at a new password |

With the login off, anyone who reaches kube-tower may use the MCP server, like the rest of the API.

### With an API key

Create a key as for [home dashboards](authentication.md#api-keys), with the role the agent needs:
`readonly` for questions only, `admin` or a role of `auth.roles` with `scan`, `rescan` or `retry` to let it
start scans.

```bash
kubectl -n kube-tower create secret generic kube-tower-agent --from-literal=apiKey="kt_$(openssl rand -hex 32)"
```

```yaml
auth:
  apiKeys:
    - name: agent
      role: readonly
      existingSecret: kube-tower-agent
```

The client sends it as `X-API-Key: <key>` or `Authorization: Bearer <key>` (see the clients below).

### With OAuth

kube-tower is the OAuth 2.1 authorization server of its own MCP server, so nothing is set up in your
identity provider:

1. The client calls `/mcp` without a token and gets a `401` that points to
   `/.well-known/oauth-protected-resource/mcp`, which names kube-tower as the authorization server.
2. It reads `/.well-known/oauth-authorization-server` and registers itself on `/oauth/register` (dynamic
   client registration).
3. It opens `/oauth/authorize` in the browser. The user logs in to kube-tower as usual (local account or
   SSO) and approves the client. The page names the client, the account it acts as and the site it goes
   back to.

   ![Approval of an MCP client](images/mcp-approve.png)

4. The client exchanges the code (PKCE S256 only) for an access token (1 hour) and a refresh token (30 days),
   then calls `/mcp` with `Authorization: Bearer <token>`.

The box *Also let it start scans, rescan images and charts, retry what failed* shows when the user's role has
one of these permissions; without it the client only gets the read-only tools. A client asking only for the
`read` scope gets the box unticked.

Nothing is stored: the client ids, codes and tokens are signed with a key derived from `session.key` of the
auth Secret, so every ui replica checks them. Hence:

- a new password of a local user ends its tokens; an SSO user keeps the roles of the login, until the
  refresh token ends;
- a refresh does not extend the refresh token: after 30 days (`mcp.oauth.refreshTokenDuration`) the user
  approves the client again;
- to end every token at once (a lost laptop), change `session.key` in the auth Secret: every session and
  token ends;
- an access token only opens `/mcp`, never the pages nor the rest of the API.

Clients may register `https` redirect URLs, `http` ones on the loopback (`localhost`, `127.0.0.1`: local
clients listening on a port of their own) and app schemes (`cursor://`, `vscode://`). To accept only some,
list them in `mcp.oauth.redirectUris` (fnmatch patterns):

```yaml
mcp:
  enabled: true
  oauth:
    redirectUris:
      - https://claude.ai/api/mcp/auth_callback
      - http://localhost:*
      - http://127.0.0.1:*
```

kube-tower behind a sub-path (`https://example.com/kube-tower/`): clients look for the metadata at
`https://example.com/.well-known/oauth-protected-resource/kube-tower/mcp` first, outside of kube-tower. The
`401` of `/mcp` gives them the right URL, and the authorization server metadata is also served at
`<auth.url>.well-known/openid-configuration`, where clients look for a server with a path. If a client still
fails, route `/.well-known/oauth-protected-resource/kube-tower/mcp` and
`/.well-known/oauth-authorization-server/kube-tower` of the host to kube-tower (without the `/kube-tower`
part of the path).

## Clients

### Claude Code

```bash
# OAuth: Claude Code opens the browser at the first use (/mcp in Claude Code)
claude mcp add --transport http kube-tower https://kube-tower.example.com/mcp

# API key
claude mcp add --transport http kube-tower https://kube-tower.example.com/mcp \
  --header "X-API-Key: $KUBE_TOWER_API_KEY"
```

### claude.ai and Claude Desktop

*Settings > Connectors > Add custom connector*, URL `https://kube-tower.example.com/mcp`: the connector opens
the approval page of kube-tower (OAuth). claude.ai calls kube-tower from its own servers: kube-tower must be
reachable from the Internet for it.

### Cursor, VS Code and others

Any client of the *Streamable HTTP* transport works, with OAuth or with the header:

```json
{
  "mcpServers": {
    "kube-tower": {
      "url": "https://kube-tower.example.com/mcp",
      "headers": { "X-API-Key": "kt_..." }
    }
  }
}
```

(VS Code: the same under `"servers"` in `.vscode/mcp.json`, with `"type": "http"`.)

## Tools

The answers are compact JSON; the lists come in pages (`limit`, up to 200, and `offset`, the `next_offset`
of the previous page) so that a large installation does not fill the context of the agent. Most tools take
`cluster` (one cluster) and `running_only` (only the images a pod runs, true by default, as the UI).

| Tool | What it gives |
| --- | --- |
| `get_summary` | the counters of the [Overview](ui-overview.md), as [`/api/summary`](dashboards.md#the-summary-endpoint) |
| `list_todo` | the *To do* list of the Overview: what to act on first |
| `list_images` | images with their tag, newest minor and major releases, clusters, workloads, CVE counts; filters `namespace`, `query`, `status`, `update` (`minor`, `major`, `any`) |
| `get_image` | one image (`ref`, or a part of it matching one image): versions and release dates, digests pushed again, workloads, CVEs with their fixed version |
| `list_charts` | Helm charts with their version, newest releases, outdated subcharts; same filters |
| `get_chart` | one chart (`cluster`, `namespace`, `application`, `chart`): source, value files, tree of subcharts |
| `list_vulnerabilities` | one row per CVE (`severities`, critical and high by default, `fixable_only`, `query`): packages, fixed versions, images |
| `get_vulnerability` | one CVE (`id`): every image where it is found, the Kubernetes and containerd versions it affects |
| `list_clusters` | reachability, Kubernetes version, end of life and newer releases, nodes, deprecated APIs still used |
| `get_scan_status` | whether a scan runs, start and end of the last one, its errors |
| `start_scan` | a full scan now (permission `scan`) |
| `rescan_image` | checks an image again, versions and/or vulnerabilities (permission `rescan`) |
| `rescan_chart` | checks a chart and its subcharts again (permission `rescan`) |
| `retry_failed` | checks again what failed in the last scan (permission `retry`) |

The action tools are listed only for a key or a user whose role has their permission (see [RBAC](rbac.md)),
and never with `mcp.actions: false`. Each call of an action is logged with who made it (`agent (admin): MCP
tool start_scan {}`); calls of the read-only tools are logged at the DEBUG level.

## Settings

| Setting (`config.yaml`) | Chart value | Default | |
| --- | --- | --- | --- |
| `mcp.enabled` | `mcp.enabled` | `false` | serve `/mcp` |
| `mcp.actions` | `mcp.actions` | `true` | offer the action tools to the roles that may run them |
| `mcp.oauth.enabled` | `mcp.oauth.enabled` | `true` | OAuth (needs `auth.enabled` and `auth.url`); false: API keys only |
| `mcp.oauth.accessTokenDuration` | same | `1h` | life of an access token |
| `mcp.oauth.refreshTokenDuration` | same | `30d` | after it the user approves the client again |
| `mcp.oauth.redirectUris` | same | `[]` | redirect URLs clients may register (patterns); empty: https, loopback, app schemes |

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `404` on `/mcp` | `mcp.enabled` is false, or the request reached a pod without the ui role |
| `401 login required` | no key nor token sent: add the header, or let the client go through OAuth |
| `401 invalid API key` | the key is not in `auth.apiKeys`, expired, or not in the `kt_` format |
| `401 ... password or roles changed` | the user's password changed, or their role was removed: connect the client again |
| The client finds no OAuth server | `auth.url` is not the URL the client uses, or kube-tower is behind a sub-path (see above) |
| `redirect_uri ... refused` at registration | the URL of the client is not allowed by `mcp.oauth.redirectUris` |
| The approval page says the application is not registered | kube-tower's `session.key` changed since the client registered: remove and add the server again |
| No `start_scan` tool | the role has no `scan` permission, the box was not ticked at the approval, or `mcp.actions` is false |

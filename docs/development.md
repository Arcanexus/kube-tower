# Development

## Run locally

```sh
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r src/requirements.txt && pip install -r tests/requirements.txt

# Scans the cluster of your current kubeconfig context
cat > dev-config.yaml <<'YAML'
refreshInterval: 1h
logs: {level: DEBUG, format: custom}
YAML
KUBE_TOWER_CONFIG=dev-config.yaml PYTHONPATH=src \
  uvicorn --factory kube_tower.main:create_app --reload --port 8080
```

Without in-cluster credentials, kube-tower falls back to `~/.kube/config`. Cluster Secrets are
read from `clusters.namespace` (or `POD_NAMESPACE`, default `default`).

## Tests and coverage

```sh
pytest                              # tests + coverage (terminal, coverage.xml, htmlcov/)
ruff check src tests                # lint
ruff format src tests               # format
```

The build fails if coverage drops below the `fail_under` threshold of `pyproject.toml` (90%).
Tests never need a cluster or network access: Kubernetes APIs are mocked and HTTP calls are
intercepted with [respx](https://lundberg.github.io/respx/).

## Project layout

```
src/kube_tower/
  main.py              FastAPI app factory, background scan loop
  config.py            settings (config.yaml + env)
  models.py            data exchanged between collectors, checkers, the snapshot and the UI
  clusters.py          cluster discovery (in-cluster, Secrets, ArgoCD Secrets)
  collectors/          inventory: images.py (workloads, nodes), helm.py (ArgoCD Applications), flux.py (Flux
                       HelmReleases), releases.py (Helm release Secrets),
                       vulnerabilities.py (Trivy Operator VulnerabilityReports), security.py
                       (its config audit, exposed secrets, RBAC, infra and compliance reports)
  trivy.py             vulnerability scans with the Trivy CLI
  resources.py         CPU and memory recommendations: krr run through the krr pod (or a local krr), its JSON read
  registry/            oci.py (OCI distribution API), helm.py (Helm repos, OCI charts, git), auth.py
                       (credentials), cloud.py (ECR / Artifact Registry / ACR tokens), transport.py
                       (HTTP client, timeouts, retries)
  checkers.py          version comparison, one lookup per repository per scan
  versions.py          tag parsing and ordering
  scanner.py           controller: schedules full scans and rescans, merges the task results into the snapshot
  tasks.py             tasks of a scan (collect a cluster, check versions, Trivy scan) and their results, JSON-ready
  worker.py            runs the tasks (worker and trivy roles), keeps registry tokens, Helm indexes, Trivy cache
  store.py             where the snapshot is kept (memory, or memory + Redis / Valkey)
  election.py          controller election with a Kubernetes Lease, active controller pod label
  processes.py         the processes (pods) known to the controller and their state (Administration page)
  bus.py               Valkey keys through which the processes of the distributed mode talk
  internal.py          exchanges of the distributed mode: task puller, publisher of the controller, reporter
  administration.py    Administration actions (Trivy database, connectivity tests, unused node images for the API)
  backend.py           Backend interface: all the web layer may use of the scans and the administration
  errors.py            explicit error messages (what failed, status, what to do)
  logger.py            log formats; logbuffer.py keeps the last lines for the Logs tab (of every pod on a controller)
  web/                 ui.py + templates/ (Jinja2, htmx), summary.py (Overview figures and To do list), api.py,
                       metrics.py, resourceview.py (Resources page), static/ (htmx, kube-tower.css/.js,
                       icons; cached with asset())
charts/kube-tower/     Helm chart; files/krr-server.py is the HTTP front of krr run in the krr pod (stdlib only)
deploy/                manifests for remote clusters
docs/                  documentation, published to the wiki
.github/scripts/       docs_to_wiki.py (builds the wiki from docs/)
site/                  product website (plain HTML, CSS and JS), published on GitHub Pages
```

### Adding a source

- New kind of workload or inventory (e.g. Flux `HelmRelease`): add a collector in `collectors/`
  returning `ImageReport` / `ChartReport` objects, and call it from the collect task of `worker.py`.
  Tasks and results stay dataclasses of models, so they can be sent to another process as JSON
  (see `test_scan_tasks_survive_json` and `test_rescans_and_retry_are_tasks`): the scanner sends
  every task through its runner, it never calls a collector, a checker or Trivy itself.
- New kind of registry: add a client in `registry/` and use it from `checkers.py`.
- New page: add a route in `web/ui.py`, a template in `web/templates/` extending `base.html`
  (title in `{% block heading %}`, content in `{% block content %}`), a link in the sidebar of
  `base.html` and its name in the sub-path redirect script of `base.html`. Links must stay
  relative (no leading `/`), see `test_links_are_relative`. Icons come from the sprite
  `static/icons.svg` ([Lucide](https://lucide.dev) icons, add a `<symbol id="i-name">` to use
  `icon("name")`).
- Pages, API and metrics read and act through `request.app.state.backend` (`backend.py`), never
  the scanner or the administration directly (see `test_web_layer_only_talks_to_the_backend`): in the
  [distributed mode](architecture.md#distributed-mode) the `ui` pods get a backend that asks
  the controller. Something new the web needs from the scans is added to the `Backend` interface.
- List page: add `{% block layout %}list-page{% endblock %}` and wrap the table in
  `<div class="overflow-auto table-wrap">`: only the table scrolls, its header stays. Add
  `data-sort` to the sortable `<th>` (`data-sort="desc"` to sort descending first) and, when the
  text of a cell does not sort well, a `data-sort` value on the `<td>` (`kube-tower.js` sorts).
- Navigation: the links of the pages are boosted by htmx (`hx-boost` on `<body>`): a click swaps the
  body instead of loading the page again, so code run at page load in `kube-tower.js` must also run on
  `htmx:afterSettle`, and an inline `<script>` of a page must not leave listeners behind (see `logs.html`).
- Static files: reference them with `asset("name")` (e.g. `{{ asset("kube-tower.css") }}`), which adds
  `?v=<hash of the static files>`: versioned URLs are cached by browsers for a year, the content hash
  changes them on every release. Responses are gzip compressed.
- Styles: one stylesheet, `kube-tower.css`, no CSS framework. Colours are tokens (`--kt-*` on `:root`),
  redefined for the dark theme in `[data-theme="dark"]` and in the `prefers-color-scheme: dark` block (keep
  both in sync); use them instead of fixed colours so both themes follow. Buttons take `.outline`,
  `.secondary` and `.small`, cards are `<article>` (with an optional `<header>`), switches are
  `<input type="checkbox" role="switch">`. Phones (`max-width: 768px`) get the bottom tab bar.
- Polling (while a scan, a rescan or an action runs): add `polling=1` to the URL and
  `[document.visibilityState=='visible']` to `every Ns` so hidden tabs do not poll. A poll swaps only when
  its response changed (`kube-tower.js`), and should target the smallest element that changes, never the
  buttons the user may be clicking.

## CI

| Workflow | When | What |
| --- | --- | --- |
| `tests.yml` | push on `main`, pull requests | ruff, pytest with coverage (summary + HTML artifact), helm lint/template; commits the coverage badge data (`.github/badges/coverage.json`) to `main` when it changes |
| `docker-publish.yml` | push on `main`, tags, pull requests | runs the tests, builds the multi-arch image, pushes it to ghcr.io except for pull requests |
| `helm-publish.yml` | tags | checks the tag against the versions of the repository, packages the chart with the tag version and pushes it to `oci://ghcr.io/arcanexus/charts` |
| `release.yml` | tags | checks the tag, creates the GitHub Release (pre-release for `-rc.N`) with the notes of the CHANGELOG (`.github/scripts/release.py`) |
| `pages.yml` | push on `main` changing `site/`, `docs/images/` or the icons | publishes the product website on GitHub Pages: https://arcanexus.github.io/kube-tower/ |
| `wiki.yml` | push on `main` that changes `docs/` | publishes `docs/` to the [wiki](https://github.com/Arcanexus/kube-tower/wiki) |

## Dependencies

- `src/requirements.in` lists the direct dependencies, `src/requirements.txt` is the lock: every package,
  transitive ones included, with the hashes of its files. The image and the CI install it with
  `--require-hashes`, so a file changed on PyPI fails the build. After a change of `requirements.in`:

  ```sh
  uv pip compile src/requirements.in --universal --generate-hashes --python-version 3.15 -o src/requirements.txt
  ```

- The base image of the `Dockerfile` is pinned by digest (`python:3.15-alpine@sha256:…`); Dependabot
  updates the tag and the digest together.
- The side images of the chart (Valkey, Dex, ntfy, Trivy, krr) are pinned by digest in
  `kube-tower.imageDigests` (`_helpers.tpl`), for their default tag only. When a tag changes in
  `values.yaml`, put its digest there (`docker buildx imagetools inspect <image>:<tag>`, the `Digest` line):
  `test_default_side_images_pinned_by_digest` fails otherwise.

## Documentation

The documentation is written in `docs/` (Markdown, images in `docs/images/`) and changes in the same
pull request as the code: every change reviews and updates the README, the pages concerned and the
screenshots. After every merge to `main`, `wiki.yml` publishes it to the
[wiki](https://github.com/Arcanexus/kube-tower/wiki) with `.github/scripts/docs_to_wiki.py`.

The pages are sorted by what the reader wants to do, as in the sidebar of the wiki:

| Section | Pages | What goes there |
| --- | --- | --- |
| Getting started | Quick start, Prerequisites, Installation, Upgrading, Comparison | installing and evaluating kube-tower |
| Configure | Clusters, Registries, Authentication, Vulnerabilities, Security, Scaling, Metrics and Grafana | one guide per feature: what it does, how to set it up, with examples and a screenshot |
| Use the UI | Usage, Overview page, Images page, Helm charts page, Security page, Administration page, Statuses and versions | the pages of the UI, how the versions are compared |
| Reference | Configuration, Chart values, API, Permissions, Network and ports | complete tables, without the explanations of the guides |
| Help | Troubleshooting | symptom, cause and fix, grouped by topic |
| Inside kube-tower | Architecture, Development | how kube-tower is built, design choices, contributing |

Each subject is written once: a guide links to the reference instead of copying its tables (every
setting in Configuration, every chart value in Chart values, every metric in Metrics and Grafana, every
RBAC rule in Permissions), and a reference links back to its guide.

- `docs/README.md` becomes the Home page, the other pages get the names listed in `PAGES` of the
  script, which also sorts the sidebar (`_Sidebar.md`) in the sections above.
- Links between pages and to images are written as usual relative links (`clusters.md#x`,
  `images/a.png`) and work both on GitHub and in the wiki. Links to other files of the repository
  (`../deploy/x.yaml`) become links to the `main` branch on GitHub.
- Each wiki page ends with a link to its source: never edit the wiki itself, the next publication
  replaces it.
- Keep the wiki page names: the product website, the README and the UI link to them.

A new page must be added to `PAGES`, else the tests (`tests/test_docs_to_wiki.py`) and the
publication fail. To preview the wiki locally:

```sh
python .github/scripts/docs_to_wiki.py docs /tmp/wiki && ls /tmp/wiki
```

The wiki must exist before the first publication: enable it (Settings > Features > Wikis) and save a
first page in the Wiki tab, then run the **Wiki** workflow (it also runs by hand, *Run workflow*).

## Product website

`site/` holds the website: `index.html`, `style.css` and `site.js`, no framework and no build step.
The workflow copies `docs/images/` into `images/` and the UI icon sprite into `icons.svg`, so the website
always shows the screenshots of the README: regenerate them and the website follows. To preview it:

```sh
mkdir -p /tmp/site && cp -r site/. /tmp/site/ && cp -r docs/images /tmp/site/images \
  && cp src/kube_tower/web/static/icons.svg /tmp/site/ && python -m http.server -d /tmp/site 8000
```

GitHub Pages must be enabled once with **Settings › Pages › Source: GitHub Actions**.

## Releasing

The version being prepared is written in `pyproject.toml` and in `charts/kube-tower/Chart.yaml`
(`version` and `appVersion`), and the CHANGELOG lists its changes under `## [Unreleased]`. A test checks
that the three versions are the same.

1. In the first pull request of a new version, set it in `pyproject.toml` and `Chart.yaml`.
2. Merge the changes into `main`, then push release candidates: `git tag v1.3.0-rc.1 && git push origin v1.3.0-rc.1`.
3. For the final version, rename `## [Unreleased]` to `## [1.3.0] - <date>` in a pull request (and start a
   new empty `## [Unreleased]`), merge it, then push `v1.3.0`.
4. For a patch (`v1.3.1`), one pull request sets `1.3.1` in `pyproject.toml` and `Chart.yaml` and renames
   `## [Unreleased]` to `## [1.3.1] - <date>`; merge it, then push the tag.

For each tag, CI publishes the image `ghcr.io/arcanexus/kube-tower:1.3.0` (and `1.3`, `1` for a final
version), the chart `1.3.0` whose `appVersion` points to that image, and the GitHub Release of the tag:
marked pre-release for `-rc.N`, with the CHANGELOG section of the version (`[Unreleased]` for a release
candidate before the rename) and the image and chart to install. A release created by hand before the
workflow runs is left as it is. The workflows (image, chart and release) fail before publishing anything when the tag does not match the versions of
`pyproject.toml` and `Chart.yaml`, or when a final tag has no CHANGELOG section; to check a tag before
pushing it:

```sh
python .github/scripts/release.py v1.3.0-rc.1
```

The version shown by the UI comes from the tag (build argument `VERSION`, `dev` when run from the sources).

## Conventions

Pull request titles start with `[ADD]` or `[FIX]` and are written in English. Design decisions
are explained in the [design choices](architecture.md#design-choices) of the architecture page.

# The reusable workflows

Thirteen `workflow_call` workflows in `.github/workflows/`. A repository calls one from its own workflow and names its
runner. Each workflow pins every external action by 40-character commit SHA, so a caller inherits one reviewed set of
actions rather than keeping its own copy.

## How to call one

- **Pin CI workflows at `@master` and release workflows by 40-character commit SHA.** CI-class workflows
  (`reusable-docs.yml`, `reusable-docs-publish.yml`, `reusable-actionlint.yml`, `reusable-plugin-ci.yml`,
  `reusable-repository-check.yml`, `reusable-repository-check-v2.yml`, `reusable-openapi-parity.yml`,
  `reusable-console-check.yml`, `reusable-tear.yml`, `reusable-tear-nightly.yml`) may be called at `@master` so standards fixes inherit cleanly (`.github` is gated by
  its required `ci` check before merge), or pinned by full 40-character commit SHA. Release-class workflows
  (`reusable-release.yml`, `reusable-plugin-release.yml`, `reusable-service-release.yml`) always pin a full 40-character commit SHA.
- **Name the runner.** Every workflow takes `runner`, which is `boxd` in a private repository and `boxd-public` in a
  public one. It has no default, so the caller states which one it is.
- **Grant what the job needs.** A called workflow cannot hold more permission than its caller grants. The docs and CI
  workflows need `contents: read`; the Pages deploy needs `pages: write` and `id-token: write`; a release needs
  `contents: write`.
- **Never name a calling job `ci`.** GitHub reports each job of a called workflow as `<caller> / <callee>`, so a job
  named `ci` that calls one reports `ci / check`, `ci / docs` and `ci / ci`, and no check named `ci`: the required
  check cannot pass. Name the calling job for what it does, as `docs`, `actionlint` and `plugin` do below.
- **Let a plain `ci` need every job.** The repository's one required check is `ci`, and it is never a job that calls a
  reusable workflow. It needs every calling job and every job of the repository's own, and fails unless each result is
  `success`, so a failed or skipped job fails the check.

## `reusable-docs.yml`

Builds the MkDocs site with the repository's pinned `docs/requirements.txt` and `mkdocs build --strict`.

```yaml
jobs:
  docs:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-docs.yml@<40-character commit sha>
    with:
      runner: boxd-public
```

The calling job is `docs`; the caller's plain `ci` job adds it to its `needs`.

With `check_site_assets: true` the workflow also runs `scripts/check-site-assets.py` against the built site and fails
on any external script, stylesheet, image or font that a page loads, and on a local loaded asset URL that is missing,
escapes the site directory or resolves outside the site's subdirectory mount point. Local `<base href>` values are
resolved before relative page assets are checked. `check_site_assets` is false by default, so existing callers keep
their current behaviour unchanged. `scripts_ref` defaults to empty; when
`check_site_assets` is true it must name a full 40-character lowercase hex commit SHA of `.github`, and the workflow
fails closed if it is empty or not a SHA.

## `reusable-docs-publish.yml`

Builds the site and publishes it to GitHub Pages. The deploy job runs only on a push to `master`, so a manual run from
another branch builds and stops. Turning Pages on is a repository setting, so the master does it.

```yaml
name: docs
on:
  push:
    branches: [master]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  pages:
    permissions:
      pages: write
      id-token: write
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-docs-publish.yml@<40-character commit sha>
    with:
      runner: boxd-public
```

A private repository publishes nothing: it calls `reusable-docs.yml` in its `ci.yml` and never this workflow.

## `reusable-actionlint.yml`

Runs actionlint 1.7.12, pinned by version and by the SHA-256 of its tarball, over every workflow. It writes the four
organisation runner labels, `boxd`, `boxd-public`, `boxd-windows` and `boxd-deploy`, to a configuration file, so a
caller needs no copy of the list.

```yaml
jobs:
  actionlint:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-actionlint.yml@<40-character commit sha>
    with:
      runner: boxd-public
```

The calling job is `actionlint`; the caller's plain `ci` job adds it to its `needs`.

## `reusable-repository-check.yml`

Runs `scripts/repo-check --local` against the caller's tree: default branch (`master`), README sections and managed
FIGlet `standard` header, `AGENTS.md` baseline, `LICENSE`, `.github/CODEOWNERS`, MkDocs OpenMono pins, workflow action
pins and runner labels, British English house style, brand neutrality and personal-account dependency rules.

```yaml
jobs:
  repo-check:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-repository-check.yml@master
    with:
      runner: boxd-public
      kind: service
```

The calling job is `repo-check`; the caller's plain `ci` job adds it to its `needs`.

With `own-names: true` it also runs `scripts/own-names`, which fails when a tracked file outside tests, recorded cases,
licences and lock files names our own deployment. An exception is one line in `.github/own-names.txt`:
`path-glob  name  # why it stays`. One that nothing needs any more fails too. For a release's programs and unpacked
images, run `scripts/own-names --built PATH...` before publishing. Its exceptions start with `built:` and the file name.

## `reusable-repository-check-v2.yml`

The versioned successor to `reusable-repository-check.yml`. It runs the same `scripts/repo-check --local` checks.
`scripts_ref` is required and must be a full 40-character lowercase hex commit SHA, which is passed to the
`.org-github` checkout so the checker scripts always come from an explicit reviewed commit and never from moving
`master`. The workflow validates the SHA and fails closed before fetching when it is missing or malformed. Pin the
workflow and `scripts_ref` to the same reviewed commit.

```yaml
jobs:
  repo-check:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-repository-check-v2.yml@<40-character commit sha>
    with:
      runner: boxd-public
      kind: service
      scripts_ref: <40-character commit sha>
```

The workflow keeps `kind` and `own-names` with the same meaning as the original. It adds opt-in checks, all false by
default: `check_site_assets` builds the site and runs `scripts/check-site-assets.py`, which rejects external loaded
assets and local loaded asset URLs that are missing, escape the site directory or resolve outside its subdirectory
mount point; `check_llms` builds the site and runs `scripts/check-llms.py`, which requires a non-empty `llms.txt` and
resolves every local Markdown link against the published site, including files, directory indexes, relative and
root-relative paths, queries, percent encoding, HTML anchors and site containment; `check_openapi_parity` runs
`scripts/check-openapi-parity.py --check` against the spec path in `openapi_spec`; and `check_matrix` validates the
Feature Matrix at the safe relative path in `matrix_path` (default `features.json`) with the standalone
`scripts/check-feature-matrix.py` and compares it with the matrix at the pull request base. External links in
`llms.txt` are permitted and never fetched. For the known legacy pin
`1d5cdcc4ce63e6419b3a53ed2f0ce13aa1f173d1`, which predates `scripts/check-llms.py`, `check_llms` falls back to the old
non-empty `llms.txt` test and emits an explicit workflow warning; any other pin runs `scripts/check-llms.py` and fails
closed if it is missing. The original `reusable-repository-check.yml` is unchanged, so every existing caller keeps its
current behaviour.

`check_matrix` is false by default and leaves every existing input default unchanged. It accepts the current
`universal-audit.features/v1` and `artifacts.feature-matrix/v1` schemas, verifies live source witnesses, and fails
closed on malformed input, unsafe or symlinked paths, paths under the reserved `.git`, `.org-github` or `.matrix-base`
tooling and baseline directories, duplicate keys or IDs, removed features, reused or renumbered keys, keyless titles
and document titles, `next_id` regression, new IDs below the base watermark, illegal lifecycle transitions, invalid
lifecycle downgrades, `Deprecated` removal skips, `Removed` resurrection, mode loss on live or unchanged `Deprecated`
rows, and witness or test-witness loss.
It uses only the Python standard library and reads caller files as data, without importing or executing repository
code. On a pull request or merge group the workflow resolves the base commit from the event, checks it out with
`actions/checkout` into `.matrix-base`, and passes that directory as `--base-root`; it never takes a base ref from a
caller input. A push compares with the previous commit when one exists, and a first push or other event validates the
current matrix only. The checker runs with `python3 -I -B` from the pinned `.org-github` checkout.

## `reusable-openapi-parity.yml`

Runs the shared `scripts/check-openapi-parity.py` as a standalone `workflow_call` gate. It is for a repository with one
or more HTTP surfaces, each with its own OpenAPI JSON or YAML document. `scripts_ref` is required and must be a full
40-character lowercase hex commit SHA, which is passed to the `.org-github` checkout so the checker always comes from
an explicit reviewed commit. The workflow validates the SHA, validates every surface entry and fails closed before
fetching when either is missing or malformed. Pin the workflow and `scripts_ref` to the same reviewed commit.

```yaml
jobs:
  openapi-parity:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-openapi-parity.yml@<40-character commit sha>
    with:
      runner: boxd-public
      scripts_ref: <40-character commit sha>
      surfaces: |
        relay=specs/relay.openapi.json
        messagingd=specs/messagingd.openapi.json
```

`surfaces` is one `name=path` entry per line, with a unique name and a unique safe relative path per surface. Comments
start with `#` and blank lines are ignored. The workflow passes one `--spec` argument per surface, so each surface is
compared independently and an operation removed from one surface is never hidden by the same path on another. With
multiple surfaces, the checker reports a removed operation as `openapi:specs/relay.openapi.json:GET /v1/items`; the
matching row in `parity/openapi-removals.tsv` has `openapi` in the `kind` column and
`specs/relay.openapi.json:GET /v1/items` in the `name` column, without the `openapi:` prefix.

`base` is optional: empty uses the latest matching release tag as the baseline, while a named git ref is passed to
`--base`. `tag_pattern` defaults to `v*`. Paths, `base` and `tag_pattern` must not start with `-`. The workflow fails
closed when no tag matches, when the latest matching tag does not contain every named surface (rather than falling back
to an older tag), when a baseline or git ref is missing or unknown, when a spec document is malformed, or when an
unapproved operation removal is found. Approved removals stay in `parity/openapi-removals.tsv` as `kind`, `name`, `why`,
`approved_by` and `date`.

The calling job is `openapi-parity`; the caller's plain `ci` job adds it to its `needs`.

## `reusable-console-check.yml`

Runs `scripts/console-check` (Decision 0059) against a console brick's static bundle (`static-dir` or `static-file`,
with optional `build-command`): compressed asset budget (`<= 150 KiB` brotli), brand neutrality, zero external CDN or
font hosts, native HTML/DOM, canonical `tokens@1` (`--brand-*`) CSS custom properties and safe browser auth rules.
Services also invoke `scripts/console-check --url http://127.0.0.1:<port>` (plus `--check-theme`, `--check-dir-marker`
and `--check-disabled`) from their own live integration test job to prove `/` redirect, strict CSP, SPA fallback,
`/console/config.json` schema compliance and `?brand=` immunity. Live responses must include `base-uri 'none'`.

Use `--check-theme` to check the served CSS text. Add `--check-accent '#d34671'` to verify that a six-digit
hex override actually wins. This optional live check requires Node, Playwright and Chromium. Install the pinned
Playwright dependency in the service, run `npx playwright install chromium` and keep the checker and its
`console-contract` directory together. Chromium reads the computed token in both system colour schemes and
in forced light and dark modes. Use a colour distinct from both defaults.

```yaml
jobs:
  console-check:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-console-check.yml@master
    with:
      runner: boxd
      build-command: npm --prefix apps/web ci && npm --prefix apps/web run build
      static-dir: apps/web/dist
```

The calling job is `console-check`; the caller's plain `ci` job adds it to its `needs`.

## `reusable-tear.yml`

Runs the pull-request Tear model-based test gate (Decision 0061) under least privilege (`contents: read`): verifies the
pinned `/opt/tear/bin/tear` binary (falling back to a SHA-256-verified GitHub Release tarball), builds with `--locked`,
runs deterministic `--seed 1 --runs 100` smoke checks, runs the repository's planted-mutant proof (`./tear/prove.sh`)
and verifies `git diff --exit-code`.

```yaml
jobs:
  tear:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-tear.yml@master
    with:
      runner: boxd
```

The calling job is `tear`; the caller's plain `ci` job adds it to its `needs`.

A repository whose Cargo git dependency lives in a private repository, such as models depending on
`we-the-rebel-alliance/speech`, also passes `private-git-repo` and the read-only deploy key `private-git-ssh-key`:

```yaml
jobs:
  tear:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-tear.yml@master
    secrets:
      private-git-ssh-key: ${{ secrets.SPEECH_READ_DEPLOY_KEY }}
    with:
      runner: boxd
      private-git-repo: we-the-rebel-alliance/speech
```

Both values are optional and both empty by default, so a caller that names neither runs exactly as before. The
workflow stops before any gate when only one of the two is given, and refuses a `private-git-repo` that does not match
`^we-the-rebel-alliance/[A-Za-z0-9._-]+$`. The key is written to `${RUNNER_TEMP}` with mode `0600`, offered through
`GIT_SSH_COMMAND` against the pinned `github.com` ssh-ed25519 host key with `IdentitiesOnly=yes` and
`StrictHostKeyChecking=yes`, and a global `insteadOf` entry sends that repository's `https` URL to `ssh`. A cleanup
step runs with `if: always()` and removes the key and known-hosts files and reverts the entry. No gate step, input or
permission changes, so every check above still runs in full.

## `reusable-tear-nightly.yml`

Runs non-gating nightly Tear exploration (Decision 0061): discovers every `testId`, runs each test independently via
`--test <id>` with its own `--runs` and `--time` budget (preventing multi-test wall-clock starvation), fails on zero-run
starvation, always uploads `target/tear/` artefacts, and on scheduled failure opens or comments on a deduplicated GitHub
Issue without auto-closing issues on green runs. A failed upload, for example when the artifact quota is full, does not
fail the run: the run shows a warning and keeps the merged report in its summary.

```yaml
name: tear-nightly
on:
  schedule:
    - cron: "0 3 * * *"
  workflow_dispatch:

permissions:
  contents: read
  issues: write

jobs:
  nightly:
    permissions:
      contents: read
      issues: write
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-tear-nightly.yml@master
    with:
      runner: boxd
```

`private-git-repo` and the `private-git-ssh-key` secret work on this workflow exactly as on `reusable-tear.yml`, so a
private Cargo git dependency builds in the nightly exploration too. A caller that names neither runs as before, and the
nightly runs, budgets and issued reports are unchanged.

## `reusable-plugin-ci.yml`

The canonical CI of an OpenCode plugin on plugin-contract. `check` runs lint, typecheck, the committed `dist/` that the
sources produce, the tests, `plugin-kit check` and the generated docs check. `docs` builds the site, `actionlint` lints
the workflows, `install` is an optional OpenCode smoke test, and `ci` is the aggregate.

```yaml
jobs:
  plugin:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-plugin-ci.yml@<40-character commit sha>
    with:
      runner: boxd-public
      install: true

  ci:
    name: ci
    if: always()
    runs-on: boxd-public
    needs: [plugin]
    steps:
      - name: Every job passed
        env:
          PLUGIN: ${{ needs.plugin.result }}
        run: |
          set -euo pipefail
          test "$PLUGIN" = "success"
```

`install` is off unless the caller turns it on, because it downloads OpenCode. When it is on, `opencode-version`
defaults to `2.6.7`. The calling job is `plugin`, not `ci`, because GitHub reports the called workflow's jobs as
`plugin / check`, `plugin / docs`, `plugin / actionlint` and `plugin / ci`. The required check is the caller's plain
`ci` job, which needs `plugin` and fails unless it succeeded. Add every job of the caller's own to that `needs` and
compare its result in the step.

The plugin CI, plugin release, service release and docs publish workflows set `NODE_EXTRA_CA_CERTS` to
`/etc/ssl/certs/ca-certificates.crt`. The `boxd` and `boxd-public` runners intercept TLS, and Node trusts only its
bundled roots, so setup-node, `fetch`, plugin-kit and the Pages actions fail with `SELF_SIGNED_CERT_IN_CHAIN`. Ubuntu's
CA bundle carries the intercepting CA; a runner that lacks the file ignores the variable, so the setting is safe to
inherit everywhere.

Every workflow that runs a JavaScript action on our runners carries it, this repository's own `ci.yml` and `docs.yml`
included, and `scripts/check.py` fails one that does not. A caller's `env` never reaches a called workflow, so a
workflow that calls one of these needs the setting for the actions of its own jobs, and none for the call itself.
`reusable-actionlint.yml` and `reusable-docs.yml` carry it too, so a caller inherits it with the job.

## `reusable-release.yml`

The disabled beta protocol guard for every non-legacy repository: plugins, services, the platform, apps, tools and
contracts. A `beta-v0.0.N` annotated tag on a `master` ancestor is the intended release trigger, but publication is
disabled. `N` is ASCII `0` or `[1-9][0-9]*`; the manifest version (`package.json`, `Cargo.toml` or `VERSION`) must
be `0.0.N-beta`. Leading zeros, aliases, non-ASCII digits, malformed beta tags, contradictory version sources and
non-numeric ordering are rejected; patch 10 follows 9. The manifest and inventory `version_source.file` must be a raw
portable relative path; ambiguous forms such as `./package.json`, `a//b`, `.` and `a/` are rejected. The first release
is `beta-v0.0.0` and every next release is exactly one numeric patch above the highest beta tag; legacy `v*` tags are
ignored.

The disabled workflow has one `guard` job holding only `contents: read`, with no secrets, no publish job, no write
scope, no signing or cleanup, no artifact upload or download and no `gh release` commands. It validates the beta
protocol with the shared validator and then explicitly fails at the final publication gate before any upload or
publication effect. The closed release, profile, inventory, staged dependency, bundle, receipt and ledger schemas
and vectors live in `scripts/release-contract/`; their rules, profile requirements, immutable ledger checks,
sealed-bundle evidence links and handoff to `#31` to `#34` are in [the release contract](release-contract.md).
Publication is disabled in this tree; no live workflow or check has been run.

The `kind` input must be one of `plugin`, `service`, `platform`, `app`, `tool` or `contract`. The validator enforces
the closed profile requirements for required roles, per-target outputs, independent required check categories,
plugin conformance, special plugin-contract and plugin-template guards, and CycloneDX SBOMs with typed components.
A caller cannot remove required outputs or checks by changing the profile or target set; the protected workflow
must supply the central authoritative inventory. The workflow embeds the shared validator byte for byte in short
ordered append steps after one truncation step, each below 6,500 run bytes so actionlint and shellcheck complete
normally. `scripts/check.py` fails when any chunk is out of order or oversized or when the reassembled copy differs
from `scripts/release_protocol.py`.

```yaml
name: release
on:
  push:
    tags: ["beta-v0.0.*"]

permissions:
  contents: read

jobs:
  release:
    permissions:
      contents: read
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-release.yml@<40-character commit sha>
    with:
      runner: boxd-public
      kind: plugin
```

The kind is `plugin`, `service`, `platform`, `app`, `tool` or `contract`. `manifest-file` overrides the detected
version source. There are no build, artifact, SBOM, image or signing inputs in the disabled guard: the workflow
holds no secret, no write permission and no upload or release step, and fails at the publication gate after the
protocol check. The historical `reusable-plugin-release.yml` and `reusable-service-release.yml` are untouched
legacy workflows.

## `reusable-plugin-release.yml`

A `v*` tag on a commit of the default branch makes a non-draft GitHub Release from the committed `dist/`: the packed
package, `conformance.json` from `plugin-kit check --json`, and bare-filename `SHA256SUMS`. It never publishes to npm
and never uses `--clobber`. Every packed file can be read by every account, whatever modes the checkout has.

```yaml
name: release
on:
  push:
    tags: ["v*"]

permissions:
  contents: read

jobs:
  release:
    permissions:
      contents: write
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-plugin-release.yml@<40-character commit sha>
    with:
      runner: boxd-public
```

The tag must be `v` followed by the version in `package.json`. Only the owner decides a release; an agent never pushes
a tag on its own.

### A plugin with native assets

A plugin that ships native binaries builds them in an earlier job of the same run, uploads them as a workflow artifact,
and names that artifact as `extra-artifact`. Its files join `release/` before `SHA256SUMS` is written, so the Release
carries one sums over every asset and is created once, without `--clobber`.

```yaml
name: release
on:
  push:
    tags: ["v*"]

permissions:
  contents: read

jobs:
  native:
    runs-on: boxd-public
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<40-character commit sha> # v7.0.1
        with:
          persist-credentials: false
      - run: node scripts/build-native.mjs --release "$RUNNER_TEMP/native"
      - uses: actions/upload-artifact@<40-character commit sha> # v7.0.2
        with:
          name: native-files
          path: ${{ runner.temp }}/native
          if-no-files-found: error

  release:
    needs: native
    permissions:
      contents: write
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-plugin-release.yml@<40-character commit sha>
    with:
      runner: boxd-public
      extra-artifact: native-files
```

Every file the artifact holds joins the Release by its bare name, and the job fails when one of them would take a name
the release already has: the packed `.tgz`, `conformance.json`, `SHA256SUMS`, `SHA256SUMS.minisig` or `release.json`.
A caller that omits `extra-artifact` releases the tarball, `conformance.json` and `SHA256SUMS` exactly as before.

## `reusable-service-release.yml`

The release helper for a service, a platform or an app. It stages the files the caller names, writes a CycloneDX bill of
materials and a `release.json` with every file's digest and every GHCR image digest, writes bare-filename
`SHA256SUMS`, signs it when the minisign key and public key are set (decision 0034), and publishes a non-draft Release.

```yaml
name: release
on:
  push:
    tags: ["v*"]

permissions:
  contents: read

jobs:
  release:
    permissions:
      contents: write
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-service-release.yml@<40-character commit sha>
    with:
      runner: boxd
      build: npm ci --ignore-scripts && npm run build
      artifacts: |
        dist/*.tgz
        dist/*.json
      image-digests: |
        ghcr.io/we-the-rebel-alliance/messaging@sha256:0000000000000000000000000000000000000000000000000000000000000000
    secrets: inherit
```

`secrets: inherit` passes `RELEASE_MINISIGN_KEY` when the repository has it. `RELEASE_MINISIGN_PUBLIC_KEY` is read from
the caller's repository variables. With both set the release is signed and the signature is checked; with neither it is
unsigned and `release.json` says so; with only one the run stops before it publishes anything.

`artifacts` is one shell glob per line, relative to the repository root, and each file becomes a Release asset by its
bare name. `build` is optional: leave it empty when the files are already in the repository. `sbom-command` defaults to
`npm sbom --sbom-format cyclonedx`; another toolchain overrides it. `version` is optional: it defaults to
`package.json`'s version, then to the tag without its leading `v`.

## What a caller inherits

| Workflow | Runner input | Write permission | Secrets |
|---|---|---|---|
| `reusable-docs.yml` | `boxd` or `boxd-public` | none | none |
| `reusable-docs-publish.yml` | `boxd-public` | `pages: write`, `id-token: write` | none |
| `reusable-actionlint.yml` | `boxd` or `boxd-public` | none | none |
| `reusable-repository-check.yml` | `boxd` or `boxd-public` | none | none |
| `reusable-repository-check-v2.yml` | `boxd` or `boxd-public` | none | none |
| `reusable-openapi-parity.yml` | `boxd` or `boxd-public` | none | none |
| `reusable-console-check.yml` | `boxd` or `boxd-public` | none | none |
| `reusable-tear.yml` | `boxd` or `boxd-public` | none | `private-git-ssh-key`, optional |
| `reusable-tear-nightly.yml` | `boxd` or `boxd-public` | `issues: write` | `private-git-ssh-key`, optional |
| `reusable-plugin-ci.yml` | `boxd` or `boxd-public` | none | none |
| `reusable-release.yml` | `boxd` or `boxd-public` | none (disabled guard, `contents: read`) | none |
| `reusable-plugin-release.yml` | `boxd` or `boxd-public` | `contents: write` | none |
| `reusable-service-release.yml` | `boxd` or `boxd-public` | `contents: write` | `RELEASE_MINISIGN_KEY`, optional |

## Composite actions

### `setup-sccache`

Configures keyless GCS-backed `sccache` for Rust jobs on `boxd` runners (which pre-bake `/opt/sccache/bin/sccache` in `ci-base` v7+). Pull requests and feature branches authenticate as the read-only service account (`READ_ONLY`); only `master`, `main`, and GitHub Merge Queue refs authenticate as the read-write service account (`READ_WRITE`). Callers must grant `id-token: write` on the job and supply organisation variables (`CI_SCCACHE_BUCKET`, `CI_SCCACHE_WIF_PROVIDER`, `CI_SCCACHE_SA_READ`, `CI_SCCACHE_SA_WRITE`):

```yaml
jobs:
  rust:
    runs-on: boxd
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: we-the-rebel-alliance/.github/.github/actions/setup-sccache@<40-character commit sha>
        with:
          bucket: ${{ vars.CI_SCCACHE_BUCKET }}
          workload-identity-provider: ${{ vars.CI_SCCACHE_WIF_PROVIDER }}
          service-account-read: ${{ vars.CI_SCCACHE_SA_READ }}
          service-account-write: ${{ vars.CI_SCCACHE_SA_WRITE }}
```

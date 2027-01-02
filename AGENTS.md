# AGENTS.md

The agent map and the commands for `we-the-rebel-alliance/.github`, the repository that holds the organisation's
defaults once: the issue forms, the pull request template, the security policy, the profile and the reusable workflows.
Read this file before changing anything. The contract is [docs/reference/contract.md](docs/reference/contract.md), the
reusable workflows and their callers are [docs/reference/reusable-workflows.md](docs/reference/reusable-workflows.md),
and where this file is silent, [principles](https://github.com/we-the-rebel-alliance/principles) decides.

## The map

| Path | What it holds |
|---|---|
| `.github/ISSUE_TEMPLATE/` | The three forms, Feature, Bug and Task, and the contact link to the security policy |
| `.github/workflows/ci.yml` | This repository's own check: the defaults, the docs site, actionlint and the required `ci` aggregate |
| `.github/workflows/docs.yml` | The Pages build and deploy, held to a push to `master` |
| `.github/workflows/reusable-*.yml` | The thirteen reusable `workflow_call` workflows other repositories call |
| `.github/actionlint.yaml` | The four runner labels actionlint knows: `boxd`, `boxd-public`, `boxd-windows` and `boxd-deploy` |
| `.github/CODEOWNERS` | The reviewer of every file: the `maintainers` team |
| `profile/README.md` | The organisation's profile page |
| `scripts/check.py` | The check CI runs: the forms, the templates, the policy, the workflows and the profile |
| `scripts/release_protocol.py` | The shared release protocol, closed schema, profile, inventory, staged dependency, bundle, receipt and ledger validator embedded in `reusable-release.yml` |
| `scripts/release-contract/` | Closed release schemas and shared positive and negative vectors |
| `scripts/repo-check` | The organisation repository standards checker, FIGlet `standard` banner renderer and `--fix` tool |
| `scripts/check-site-assets.py` | Zero-dependency scanner that rejects external loaded scripts, stylesheets, images and fonts and missing, escaping or out-of-mount local asset URLs in a built site |
| `scripts/check-llms.py` | Zero-dependency scanner that requires a non-empty built `llms.txt` and resolves its local Markdown links, directory indexes, queries and anchors |
| `scripts/check-openapi-parity.py` | OpenAPI operation parity ratchet with canonical `METHOD /path` keys, per-surface comparison and local Path Item `$ref` resolution |
| `scripts/check-feature-matrix.py` | Standalone repository-agnostic Feature Matrix guard for current schemas, live witnesses and historical continuity against a base checkout |
| `.github/workflows/reusable-openapi-parity.yml` | Standalone named-surface OpenAPI parity workflow with pinned `scripts_ref` |
| `scripts/fonts/standard.flf` | SHA-256-pinned FIGlet `standard` font (BSD 3-Clause) used by `scripts/repo-check` |
| `scripts/test_*.py` | Unit tests for `check.py`, `repo-check`, `check-site-assets.py`, `check-llms.py`, `check-openapi-parity.py`, the OpenAPI parity workflow, `check-feature-matrix.py` and the Feature Matrix workflow step |
| `docs/` | This repository's documentation site, built with MkDocs Material |
| `mkdocs.yml` | The site's name, addresses, nav and strict build |

## Commands

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r docs/requirements.txt
.venv/bin/python -m unittest discover -s scripts -p 'test_*.py'
.venv/bin/python scripts/check.py
.venv/bin/mkdocs build --strict
```

`actionlint` lints the workflows in CI through `reusable-actionlint.yml`. Locally, install actionlint 1.7.12 and run
`actionlint -config-file .github/actionlint.yaml`; the workflow pins the release by version and by the SHA-256 of its
tarball.

## The rules

- **Public repository:** nothing internal goes here. No host name, machine name, token or secret, in a workflow, a
  comment or a document. The reusable workflows are called by public and private repositories alike.
- **One home for each default.** A repository of the organisation uses these forms, this template and this policy
  unless it has a distinct one with a comment that says why. Do not copy them into another repository.
- **Actions are pinned by commit.** Every `uses:` in a workflow names a 40-character commit SHA and a version comment,
  and a local workflow path is the only exception. `scripts/check.py` fails on anything else.
- **Runners are ours.** Every job names `boxd`, `boxd-public`, `boxd-windows` or `boxd-deploy`; never `ubuntu-latest`,
  `windows-latest` or `self-hosted`. The reusable workflows take the runner as an input.
- **No em dash, no contractions, British English.** Keep standalone prose brand-neutral (lowercase `metal`). The check reads every Markdown, YAML, Python and text file for an em dash.
- **A task is one pull request,** and it closes with `Closes #<task>`. A feature closes when its release reaches users,
  so it is named with `Refs`. The pull request template asks for the rest.

## Before a pull request

Run the commands above. They are what `ci` runs: the `check` job runs the tests and `scripts/check.py`, the `docs` job
runs `mkdocs build --strict`, and the `actionlint` job lints every workflow. A change under `.github/` also needs the
master's word, because it reaches every repository of the organisation.

<!-- org-baseline:start -->
## Organisation baseline

- **House style:** British English, short sentences, zero contractions and zero em or en dashes in prose.
- **Brand neutrality:** standalone platforms, services, plugins and contracts never name a client brand.
- **Pull requests:** branch from `master`, keep one concern per pull request and pass `ci` before merge.
- **No direct pushes or unapproved tags:** never push directly to `master` and never tag a release without approval.
- **Secrets:** never commit, log or print credentials, tokens or private keys.
- **Standards:** [repository-style.md](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/repository-style.md).
<!-- org-baseline:end -->

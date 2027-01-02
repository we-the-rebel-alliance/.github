# Architecture

How `we-the-rebel-alliance/.github` is laid out, what GitHub reads directly, what other repositories call and how
the local checks fit together. The contract is [the contract](../reference/contract.md) and the caller examples are on
[the reusable workflows page](../reference/reusable-workflows.md).

## What the repository holds

| Path | Role |
|---|---|
| `.github/ISSUE_TEMPLATE/` | The Feature, Bug and Task forms, and the contact link to the security policy |
| `pull_request_template.md` | The pull request sections, including what changes, why, what proves it and which task it closes |
| `SECURITY.md` | The organisation default security policy for repositories without one of their own |
| `profile/README.md` | The organisation profile page |
| `.github/workflows/ci.yml` | This repository's own check: `check`, `docs`, `actionlint` and the required `ci` aggregate |
| `.github/workflows/docs.yml` | The GitHub Pages build on a push to `master`, plus manual dispatch |
| `.github/workflows/reusable-*.yml` | The thirteen reusable `workflow_call` workflows that other repositories call |
| `.github/actionlint.yaml` | The four runner labels actionlint knows: `boxd`, `boxd-public`, `boxd-windows` and `boxd-deploy` |
| `.github/CODEOWNERS` | The reviewer of every file: the `maintainers` team |
| `.github/actions/` | Composite actions, including the release mirror and setup-sccache |
| `scripts/check.py` | The local check of forms, templates, policy, workflows, docs and the profile |
| `scripts/repo-check` | The organisation repository standards checker, including `--local` and `--fix` |
| `scripts/check-site-assets.py` | The zero-dependency scanner that rejects external loaded assets and missing, escaping or out-of-mount local asset URLs in a built site |
| `scripts/check-llms.py` | The zero-dependency scanner that requires a non-empty `llms.txt` and resolves its local Markdown links, directory indexes and anchors in a built site |
| `scripts/check-openapi-parity.py` | The OpenAPI operation parity ratchet with canonical `METHOD /path` keys, per-surface comparison and local `$ref` resolution |
| `scripts/check-feature-matrix.py` | The standalone repository-agnostic Feature Matrix guard for current schemas, live witnesses and historical continuity |
| `scripts/console-check` and `scripts/console-contract/` | Brick console conformance checker and `tokens@1` contract |
| `scripts/tear-runner` | Tear model-based and property-based verification runner |
| `scripts/own-names` | Detector for names of our own deployment, with recorded exceptions in `.github/own-names.txt` |
| `scripts/release_protocol.py` and `scripts/release-contract/` | Shared release protocol validator and closed schemas with positive and negative vectors |
| `scripts/release_seal.py` | The local beta candidate staging and sealing adapter |
| `scripts/verify-mirror` | Release mirror verification |
| `scripts/test_*.py` | Unit tests for the checkers and protocol validators |
| `docs/` | This repository's MkDocs Material documentation site, including `llms.txt` |
| `mkdocs.yml` | Site name, addresses, navigation, theme and strict build |

## Defaults and reusable workflows

GitHub reads the issue forms, pull request template, security policy and profile directly from this repository. A
repository of the organisation uses these defaults unless it has a distinct file with a comment that says why.

The reusable workflows are `workflow_call` workflows. Each takes its caller's runner as a required input and runs its
jobs on that runner. Every external action is pinned to a 40-character commit SHA with a version comment; a local
path is the only exception. CI-class workflows may be called at `@master` or a full commit SHA, while release-class
workflows always pin a full commit SHA.

The repository checker exists in two callable workflows:

- `reusable-repository-check.yml` runs `scripts/repo-check --local` and checks out the checker from the moving default
  branch. Existing callers keep its current behaviour.
- `reusable-repository-check-v2.yml` pins the checker checkout to the required `scripts_ref` commit SHA and validates
  that pin before fetching. It also carries the opt-in `check_site_assets`, `check_llms`, `check_openapi_parity` and
  `check_matrix` inputs, all false by default. `check_site_assets` runs `scripts/check-site-assets.py` over the built
  site, and `check_llms` runs `scripts/check-llms.py`, which requires a non-empty `llms.txt` and resolves its local
  Markdown links, directory URLs, queries, percent encoding, anchors and site containment. `check_matrix` runs
  `scripts/check-feature-matrix.py` over `matrix_path`, checks live witnesses, and compares with the matrix checked out
  at the pull request base in `.matrix-base`. The guard uses the standard library only and reads caller files as data.

`reusable-openapi-parity.yml` is the standalone OpenAPI gate. It validates `scripts_ref` and explicit `name=path`
surface entries, then passes one `--spec` per surface to `.org-github/scripts/check-openapi-parity.py`. Each named
surface is compared separately against the latest matching release tag or an explicit `base` ref, and the checker fails
closed on missing baselines, unknown refs, malformed documents and unapproved removals recorded in
`parity/openapi-removals.tsv`.

Other reusable workflows cover documentation builds and Pages publication, actionlint, console conformance, Tear
verification, plugin CI, plugin release, service release and the shared release protocol. The documentation workflow
builds with `mkdocs build --strict`, checks the self-hosted font bundle and can run the site asset scanner when
`check_site_assets` is true.

## Validation layers

The repository is checked in layers:

1. **Repository defaults and docs:** `scripts/check.py` validates the issue forms, field requirements, standard labels,
   security contact link, pull request template, README and profile, workflow triggers and action pins, runner labels,
   reusable workflow inputs, documentation configuration and local documentation files.
2. **Script unit tests:** `python3 -m unittest discover -s scripts -p 'test_*.py'` runs the fixture and regression tests
   for the checkers, including the console theme check, the release protocol tests, the site asset scanner, the
   `llms.txt` link checker, the OpenAPI parity workflow and the Feature Matrix guard and workflow.
3. **Site build:** `mkdocs build --strict` builds the site from the four pinned packages in `docs/requirements.txt`, and
   the `docs` job verifies that the site carries its self-hosted OpenMono faces and names no font host. The shared
   `scripts/check-llms.py` and `scripts/check-site-assets.py` checks can then verify the built `llms.txt` links and
   loaded assets.
4. **Workflow linting:** `reusable-actionlint.yml` runs actionlint 1.7.12 with the repository's runner labels. Locally,
   run the same version with `actionlint -config-file .github/actionlint.yaml`.
5. **Aggregate:** the `ci` job runs with `if: always()`, needs every other job and fails unless every result is
   `success`.

The scripts are deliberately standard-library-first. The check needs PyYAML from `requirements.txt`; the release
protocol, asset scanner, `llms.txt` linker and Feature Matrix guard are run with Python directly.

## What this repository is not

It holds no product code, release tags, packages or deployments. Product repositories keep their own code and releases,
and [principles](https://github.com/we-the-rebel-alliance/principles) holds the vision, principles, architecture and
decision ledger. The repository is public, so it names no internal host, machine, token or secret.

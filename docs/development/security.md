# Security

The security boundaries and checks for `we-the-rebel-alliance/.github`. The canonical reporting policy is
[SECURITY.md](https://github.com/we-the-rebel-alliance/.github/blob/master/SECURITY.md); this page maps the repository's
security rules and automation to the files that enforce them.

## Reporting a vulnerability

[SECURITY.md](https://github.com/we-the-rebel-alliance/.github/blob/master/SECURITY.md) is the default policy for every
repository of the organisation that has no policy of its own. It uses GitHub's private vulnerability reporting, not a
public issue, pull request or discussion. It sets the acknowledgement, triage, fix and disclosure timetable and names
the supported version rule. Report privately from the repository's **Security** tab.

## Public repository boundary

This repository is public and its reusable workflows are called by public and private repositories alike. Nothing
internal belongs here: no host name, machine name, token, key or secret, in a workflow, a comment or a document. No
product code, deployment manifest or client business logic belongs here either. The same boundary is stated in
[the contract](../reference/contract.md), [AGENTS.md](https://github.com/we-the-rebel-alliance/.github/blob/master/AGENTS.md)
and the organisation defaults.

## Workflow permissions and credentials

- Workflows declare least privilege, with `permissions: contents: read` at workflow or job level unless a release job
  needs write access granted by its caller.
- Checkouts set `persist-credentials: false`, so the job's token is not kept in the checkout configuration.
- Secrets are passed only to the step or called workflow that needs them; the repository commits no credential and no
  secret value.
- Every job runs on an organisation runner label named by the caller. The repository never falls back to a hosted
  runner, and actionlint is configured with the four labels `boxd`, `boxd-public`, `boxd-windows` and `boxd-deploy`.
- Checker workflows that need repository scripts take a validated `scripts_ref` commit SHA, check out
  `we-the-rebel-alliance/.github` into `.org-github` with sparse checkout of `scripts`, and run the pinned checker
  without persisted credentials. An empty or malformed `scripts_ref` fails before fetching.
- The installed beta release workflow has one read-only guard job, no secrets and no publication commands. The `ci`
  aggregate job uses `if: always()` and checks every upstream result, so skipped or failed jobs cannot pass.

## Action and workflow pinning

Every external `uses:` in a workflow or composite action names a 40-character commit SHA with a version comment. A local
workflow or action path is the only exception. `scripts/check.py` fails on a missing SHA pin or version comment, on a
runner label outside the organisation set, on a missing reusable workflow `runner` input, on a workflow that runs an
action without the CA certificate environment, and on documentation that loads an external asset. Release workflows pin
the shared release protocol and validate its closed inputs before use.

## OpenAPI parity inputs

`reusable-openapi-parity.yml` treats `surfaces` as untrusted text. It accepts only unique `[A-Za-z0-9._-]` surface names
and unique safe relative paths without empty, `.` or `..` segments, writes validated paths to a temporary list and passes
each path as a separate quoted `--spec` argument. `base` and `tag_pattern` must be single-line values. The shared
`scripts/check-openapi-parity.py` comes from the pinned `.org-github` commit and fails closed on missing baselines,
unknown refs, malformed documents, unresolved or external Path Item references and unapproved operation removals.

## Feature Matrix inputs

`check_matrix` in `reusable-repository-check-v2.yml` treats `matrix_path` as untrusted data. The workflow passes it
through the environment as a single quoted argument, never interpolates it into a shell script, and the standalone
`scripts/check-feature-matrix.py` accepts only a safe relative path inside the repository root without `.` or `..`
segments, control characters, backslashes, leading hyphens or symlink components. The matrix path, feature paths and
witness paths also refuse reserved tooling and baseline directories anywhere in the path: `.git`, `.org-github` and
`.matrix-base`, in any letter case. The checker reads JSON and witness files as data with `python3 -I -B`, uses only
the standard library and never imports or executes repository code. The
historical base is bound from the event, not from a caller input: a pull request uses `github.event.pull_request.base.sha`,
a merge group uses `github.event.merge_group.base_sha` and a push uses `github.event.before` when it is not all zeros.
The workflow validates the base as 40 lowercase hex characters, checks that commit out with `actions/checkout` into
`.matrix-base` with `persist-credentials: false`, and passes that directory as `--base-root`. The guard fails closed
on missing or malformed base data, duplicate JSON keys, unknown fields, removed features, key reuse, `next_id`
regression, new IDs below the base watermark, illegal lifecycle transitions, lifecycle downgrades, `Removed`
resurrection, mode loss and witness or test-witness loss.

## Checkers that enforce the boundary

| Check | What it rejects |
|---|---|
| `scripts/check.py` | Missing defaults, malformed forms, non-standard labels, unpinned actions, invalid runner labels, invalid documentation configuration and external documentation assets |
| `scripts/check-site-assets.py` | External loaded scripts, stylesheets, images and fonts in a built site, and local loaded URLs that are missing, escape the site directory or resolve outside the site's subdirectory mount point, including through a local `<base href>` |
| `scripts/check-llms.py` | Missing or empty `llms.txt`, and local Markdown links whose file, directory index, query, percent encoding, anchor or site containment does not resolve |
| `scripts/repo-check` | Repository standard violations: README structure, managed header, AGENTS baseline, licence, CODEOWNERS, self-hosted fonts, action pins and brand neutrality |
| `scripts/own-names` | Names of our own deployment in tracked files outside recorded exceptions |
| `scripts/check-openapi-parity.py` | OpenAPI operation removals without a recorded approval in `parity/openapi-removals.tsv`, including removals on one named surface that survive on another |
| `scripts/check-feature-matrix.py` | Malformed or unsafe Feature Matrix input, duplicate keys or IDs, removed features, key reuse, lifecycle downgrades or illegal transitions, mode loss and broken or lost witnesses against the base checkout |
| `scripts/console-check` | Console bundle budget, brand neutrality, external CDN or font hosts and `tokens@1` contract violations |
| `scripts/release_protocol.py` and `scripts/release_seal.py` | Unknown or failing release inputs, mismatched digests, duplicate JSON keys and stale or superseded evidence |
| `scripts/verify-mirror` | Missing or mismatched release mirror files and digests |
| Tear runner workflows | Model or property verification failures, unintended diffs and nightly starvation, without auto-closing issues on green |

## Review and ownership

[CODEOWNERS](https://github.com/we-the-rebel-alliance/.github/blob/master/.github/CODEOWNERS) names the `maintainers`
team for every file. A change under `.github/` reaches every repository of the organisation, so it needs the master's
word before it merges, in addition to the required `ci` check. The checks run on every pull request, push to `master`
and merge group.

## Site and documentation

The documentation site is static, self-contained and built with `mkdocs build --strict`. It declares no external font
host and loads no external script or stylesheet. Diagrams are native Markdown tables or flows; no JavaScript bundle is
vendored. The `docs` job verifies the self-hosted font files and rejects external font hosts. The shared
`scripts/check-site-assets.py` scanner verifies that every loaded asset resolves inside the built site and that local
asset URLs stay contained, while `scripts/check-llms.py` verifies that the published `llms.txt` is non-empty and its
local Markdown links resolve. Both checks are opt-in through `reusable-repository-check-v2.yml` and can be run locally
with Python. The same workflow carries the opt-in `check_matrix` guard, which validates a repository Feature Matrix and
with a base checkout rejects removals, key reuse, invalid lifecycle downgrades and witness loss.

## Local security checks

```bash
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/check.py
actionlint -config-file .github/actionlint.yaml
python3 scripts/check-llms.py <site-dir>
python3 scripts/check-site-assets.py <site-dir>
python3 scripts/check-feature-matrix.py --root . --matrix features.json
```

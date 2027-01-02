# CI

Every check runs on the organisation's runners, never on GitHub's hosted Linux or Windows runners (decision 0025).
This repository is public, so every job names `boxd-public`.

## The jobs

`ci.yml` triggers on a pull request, on a push to `master` and on a merge group, so the checks work in a merge queue.
It cancels an older run of the same ref except on `master`.

| Job | What it proves |
|---|---|
| `check` | The forms, the template, the policy, the reusable workflows and the profile pass `scripts/check.py`, and its own tests pass |
| `docs` | The site builds with `mkdocs build --strict` from the pinned `docs/requirements.txt` |
| `actionlint` | Every workflow parses as a workflow, through `reusable-actionlint.yml` |
| `ci` | The one required check: it runs even when a job it needs failed, and fails unless all of them passed |

`docs.yml` builds and publishes the site. Its deploy job runs only on a push to `master`; a manual run from another
branch builds and stops. Turning Pages on is a repository setting, so the master does it.

## The checks, locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r docs/requirements.txt
.venv/bin/python -m unittest discover -s scripts -p 'test_*.py'
.venv/bin/python scripts/check.py
.venv/bin/mkdocs build --strict
.venv/bin/python scripts/check-llms.py site
.venv/bin/python scripts/check-site-assets.py site
```

`scripts/check.py` reads every Markdown, YAML, Python and text file, and fails on an em dash. It also fails on an
action that is not pinned by a 40-character commit SHA with a version comment, on a job that names a runner other than
ours, and on a reusable workflow without its `runner` input.

`scripts/check-llms.py` requires a non-empty published `llms.txt` and resolves its local Markdown links against the
built site, including directory indexes, queries, percent encoding, anchors and site containment; external links are
permitted and never fetched. `scripts/check-site-assets.py` rejects external loaded scripts, stylesheets, images and
fonts, and local loaded asset URLs that are missing, escape the site directory or resolve outside its subdirectory
mount point. Both run over a built site directory and are enabled for callers through `reusable-repository-check-v2.yml`.

Install actionlint 1.7.12 to lint the workflows as CI does:

```bash
actionlint -config-file .github/actionlint.yaml
```

The workflow downloads the release pinned by version and by the SHA-256 of its tarball. `.github/actionlint.yaml` names
`boxd`, `boxd-public`, `boxd-windows` and `boxd-deploy`, so actionlint accepts a label that GitHub does not host.

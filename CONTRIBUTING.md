# Contributing

`we-the-rebel-alliance/.github` holds the defaults every repository of the organisation uses when it has none of its
own, and the six reusable workflows its repositories call. A change here reaches every repository, so it is small, it
is checked, and it is reviewed by someone other than its author.

The contract is [docs/reference/contract.md](docs/reference/contract.md), the reusable workflows and their callers are
[docs/reference/reusable-workflows.md](docs/reference/reusable-workflows.md), and [AGENTS.md](AGENTS.md) is the working
map. [principles](https://github.com/we-the-rebel-alliance/principles) is the one home for why we work this way.

## Before you open a pull request

You need Python 3 and a shell. The checks use PyYAML and MkDocs, both pinned.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r docs/requirements.txt
.venv/bin/python -m unittest discover -s scripts -p 'test_*.py'
.venv/bin/python scripts/check.py
.venv/bin/mkdocs build --strict
```

Install actionlint 1.7.12, the version the workflows pin, and lint the workflows:

```bash
actionlint -config-file .github/actionlint.yaml
```

## The pull request

- **One task, one pull request.** Open against `master`, never on another pull request's branch.
- **Use the template.** It asks what changes, why, what proves it and which task it closes.
- **Close your task with `Closes #<task>`.** Never close a feature that way: a feature closes when its release reaches
  users, so name it with `Refs`.
- **Name the checks you ran, and their result.** Do not claim a check you did not run. The section is "Local checks".
- **Say what a change under `.github/` reaches.** It needs the master's word before it merges, because it changes the
  default for every repository.

## Style

- British English, no contractions, no em dash. Lowercase `jelly`, `toqan` and `metal`.
- A sentence says what is true today. Do not write history, plans or decision numbers in a README, a page or a
  description; link the decision instead.
- One term for one concept. Quote a command, a path and an identifier in code formatting.

## Review

A review names the commit it read and posts one verdict. A lane never approves its own pull request, and the master
merges after a review on another model. A failing check is fixed before the pull request is ready, unless it fails the
same way on a clean `master`; then the pull request says so.

## Licence

MIT. See [LICENSE](LICENSE).

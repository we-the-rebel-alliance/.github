# .github

[![ci](https://github.com/we-the-rebel-alliance/.github/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/we-the-rebel-alliance/.github/actions/workflows/ci.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-yellow.svg)](LICENSE)

The organisation's defaults, kept once: the issue forms, the pull request template, the security policy and the profile
that every repository of the organisation uses when it has none of its own, and the six reusable workflows that give a
repository its checks, its documentation site and its releases. It is for everyone who opens an issue or a pull request
in one of our repositories, and for the agents that work with them.

## What it does

- **Opens an issue on its form.** A Feature, a Bug or a Task, with the fields the organisation asks for and the issue
  type already set.
- **Asks a pull request what it changes, why, what proves it and which task it closes.** So a task closes with its pull
  request, and a feature never does.
- **Gives a repository its checks and its release.** Six reusable `workflow_call` workflows cover the docs build, the
  Pages deploy, actionlint, plugin CI, plugin release and service release. Each takes `boxd` or `boxd-public` as its
  runner, pins every action by commit, and leaves the repository's own CI a few lines.
- **Says how to report a vulnerability privately.** [SECURITY.md](SECURITY.md) is the policy for every repository
  without one of its own.
- **Shows the organisation on GitHub.** [profile/README.md](profile/README.md) points at the principles and the map.

## Contract

- **For:** every repository of the organisation, and everyone who opens an issue or a pull request in one, so each
  default is written once. It also gives every repository the reusable workflows it calls for its checks, its docs site
  and its releases.
- **Not for:** product code, releases, deployments or the vision. Each product's repository holds its code and its
  release, [`deploy`](https://github.com/we-the-rebel-alliance/deploy) holds our deployment, and
  [principles](https://github.com/we-the-rebel-alliance/principles) holds the vision, the principles and the ledger of
  decisions.
- **Publishes:** no release and no package. GitHub serves these files as the defaults for every repository of the
  organisation that has none of its own, and the six reusable workflows are called by a repository at a pinned commit.
- **Consumes:** nothing. Its check reads the files here, with Python and PyYAML, pinned in
  [requirements.txt](requirements.txt). The reusable workflows use the actions they pin by commit and the
  organisation's runners, named by the caller.
- **Run by:** GitHub, which applies the defaults, and the repositories that call the reusable workflows from their own
  CI and release workflows. No deployment or product runs it.

## Highlights

- **One home for each default.** A change here reaches every repository without a file of its own, on the next issue or
  pull request.
- **The three types, and nothing else.** Each form sets Feature, Bug or Task, and no label holds a type.
- **Checked on every pull request.** The form schema, the fields, the standard labels, the policy, the action pins, the
  reusable workflows and the profile's links.
- **One reviewed set of actions.** A repository that calls a reusable workflow inherits actions pinned to 40-character
  commit SHAs with version comments, instead of keeping its own copy.
- **A private route for a vulnerability.** The policy names GitHub's private vulnerability reporting, and never a public
  issue.

## 30-second start

Nothing to install but the check's one package: clone the repository and run what CI runs.

```bash
git clone https://github.com/we-the-rebel-alliance/.github.git
cd .github
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/check.py
```

## Documentation

- [principles](https://github.com/we-the-rebel-alliance/principles) is the one home for the vision, the principles,
  each product's vision and how we work.
- [Issues](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/issues.md) says what a feature,
  a bug and a task are, and what each form asks.
- [The map](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/repositories.md) names every
  repository, its product and its kind.
- [The repository style](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/repository-style.md)
  says how a repository reads, and [CI](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/ci.md)
  says where every check runs.
- [The reusable workflows](docs/reference/reusable-workflows.md) has a caller example for each of the six, and
  [the contract](docs/reference/contract.md) says what this repository is for.
- [The security policy](SECURITY.md) and [the pull request template](pull_request_template.md) live here.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r docs/requirements.txt
.venv/bin/python -m unittest discover -s scripts -p 'test_*.py'
.venv/bin/python scripts/check.py
.venv/bin/mkdocs build --strict
```

CI runs the same commands: the `check` job runs the tests and `scripts/check.py`, the `docs` job runs
`mkdocs build --strict`, and the `actionlint` job lints every workflow. `ci` is the required check. Every job runs on
our boxd runners, and every action is pinned by commit. [CONTRIBUTING.md](CONTRIBUTING.md) has the longer version.

## Release

This repository cuts no releases and publishes no package. The default branch is the published state: a change takes
effect when its pull request passes `ci` and merges into `master`. The reusable workflows are consumed at the full
commit SHA a repository reviewed, never at a moving branch.

## Licence

MIT. See [LICENSE](LICENSE).

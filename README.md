# .github

[![ci](https://github.com/we-the-rebel-alliance/.github/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/we-the-rebel-alliance/.github/actions/workflows/ci.yml)

The organisation's defaults, kept once: the issue forms, the pull request template and the security policy that every repository of the organisation uses when it has none of its own. It is for everyone who opens an issue or a pull request in one of our repositories, and for the agents that work with them.

## What it does

- **Opens an issue on its form.** A Feature, a Bug or a Task, with the fields the organisation asks for and the issue type already set.
- **Asks a pull request what it changes, why, what proves it and which task it closes.** So a task closes with its pull request, and a feature never does.
- **Says how to report a vulnerability privately.** [SECURITY.md](SECURITY.md) is the policy for every repository without one of its own.
- **Shows the organisation on GitHub.** [profile/README.md](profile/README.md) points at the principles and the map.

## Contract

- **For:** every repository of the organisation, and everyone who opens an issue or a pull request in one, so each default is written once.
- **Not for:** product code, releases, deployments or the vision. Each product's repository holds its code and its release, [`deploy`](https://github.com/we-the-rebel-alliance/deploy) holds our deployment, and [principles](https://github.com/we-the-rebel-alliance/principles) holds the vision, the principles and the ledger of decisions.
- **Publishes:** no release and no package. GitHub serves these files as the defaults for every repository of the organisation that has none of its own.
- **Consumes:** nothing. Its check reads the files here, with Python and PyYAML, pinned in [requirements.txt](requirements.txt).
- **Run by:** nothing. No deployment or product runs it: GitHub applies the defaults and CI checks them.

## Highlights

- **One home for each default.** A change here reaches every repository without a file of its own, on the next issue or pull request.
- **The three types, and nothing else.** Each form sets Feature, Bug or Task, and no label holds a type.
- **Checked on every pull request.** The form schema, the fields, the standard labels, the policy and the profile's links.
- **A private route for a vulnerability.** The policy names GitHub's private vulnerability reporting, and never a public issue.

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

- [principles](https://github.com/we-the-rebel-alliance/principles) is the one home for the vision, the principles, each product's vision and how we work. Its site is [we-the-rebel-alliance.github.io/principles](https://we-the-rebel-alliance.github.io/principles/).
- [Issues](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/issues.md) says what a feature, a bug and a task are, and what each form asks.
- [The map](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/repositories.md) names every repository, its product and its kind.
- [The repository style](https://github.com/we-the-rebel-alliance/principles/blob/master/how-we-work/repository-style.md) says how a repository reads.
- [The security policy](SECURITY.md) and [the pull request template](pull_request_template.md) live here.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/check.py
```

CI runs the same command in the `check` job, and `ci` is the required check. Every job runs on our boxd runners.

## Release

This repository cuts no releases and publishes no package. The default branch is the published state: a change takes effect when its pull request passes `ci` and merges into `master`.

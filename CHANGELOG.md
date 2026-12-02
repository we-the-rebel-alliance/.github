# Changelog

Every change to the organisation's defaults, newest first.

## 2026-12-02

- Sets `.github/CODEOWNERS` to `* @we-the-rebel-alliance/maintainers`, the team that reviews every file in this
  repository, and makes the check require exactly that line.
- Adds six reusable `workflow_call` workflows: docs, docs publish, actionlint, plugin CI, plugin release and service
  release. Each takes `boxd` or `boxd-public` as its runner, pins every action by commit, and has a caller example in
  [docs/reference/reusable-workflows.md](docs/reference/reusable-workflows.md).
- Adds this repository's own checks to `ci`: the unit tests, `mkdocs build --strict`, actionlint through the reusable
  workflow, and a `ci` aggregate that needs all of them, on a pull request, a push to `master` and a merge group.
- Adds the public repository's files the standard asks for: `AGENTS.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE`,
  `.github/CODEOWNERS`, `.github/actionlint.yaml`, an MkDocs site and a Pages deploy workflow.
- Points the profile and the documentation at the `principles` repository's GitHub address, because its Pages site is
  private.

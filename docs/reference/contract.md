# The contract

What `we-the-rebel-alliance/.github` is for, and where its concerns end, so two repositories never hold the same thing.

- **For:** every repository of the organisation, and everyone who opens an issue or a pull request in one, so each
  default is written once. It also gives every repository the eleven reusable workflows it calls for its checks, its
  console conformance, its Tear model verification, its docs site and its releases.
- **Not for:** product code, releases, deployments or the vision. Each product's repository holds its code and its
  release, [`normal-deploy`](https://github.com/we-the-rebel-alliance/normal-deploy) holds Normal Cloud, and
  [principles](https://github.com/we-the-rebel-alliance/principles) holds the vision, the principles and the ledger of
  decisions.
- **Publishes:** no release and no package. GitHub serves the issue forms, the pull request template and the security
  policy as the defaults for every repository of the organisation that has none of its own. The eleven reusable workflows
  in `.github/workflows/` cover docs, docs publish, actionlint, repository standards, brick console conformance, Tear PR
  and nightly verification, plugin CI, plugin release and service release, alongside the canonical console schema and `tokens@1` stylesheet under `scripts/console-contract/`.
- **Consumes:** the release authority check reads GitHub metadata and verifies workflow identities using the dependencies in
  [`requirements.txt`](https://github.com/we-the-rebel-alliance/.github/blob/master/requirements.txt). The reusable
  workflows use the actions they pin by commit and the organisation's runners, named by the caller.
- **Run by:** GitHub, which applies the defaults, and the repositories that call the reusable workflows from their own
  CI and release workflows. No deployment or product runs this repository.

## The reusable workflows

A reusable workflow is called from another repository with `uses:`. The caller names its runner, pinning the commit of
this repository that it reviewed:

```yaml
jobs:
  docs:
    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-docs.yml@<40-character commit sha>
    with:
      runner: boxd-public
```

The runner is `boxd` in a private repository and `boxd-public` in a public one. Every action inside a reusable workflow
is pinned by a 40-character commit SHA with a version comment, and `actionlint` checks that in this repository's own
`ci`. The caller examples are [on the reusable workflows page](../reference/reusable-workflows.md). The closed
schemas, beta grammar, profile requirements, inventory interface and immutable ledger rules for the shared release
workflow are on [the release contract page](../reference/release-contract.md), and the pre-tag staging adapter is on
[sealing a beta candidate](../reference/release-sealing.md). [Release authority](release-authority.md) describes the
evidence required before tagging and promotion. Publication stays disabled until the remaining gates are complete.

## What this repository never holds

- **No internal name.** It is public, so no host name, machine name, token or secret appears here, in a workflow, a
  comment or a document.
- **No copy of a default.** A repository uses these files unless it has a distinct one, and a distinct one says why in
  a comment.
- **No product code.** The workflows run a repository's own commands; they carry none of its code.

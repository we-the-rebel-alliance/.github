# .github

The organisation's defaults, kept once: the issue forms, the pull request template, the security policy, the profile
and the thirteen reusable workflows every repository calls. It is for everyone who opens an issue or a pull request in one of
our repositories, for the people who run the checks, and for the agents that work with them.

## What is here

- **The three issue forms.** A Feature, a Bug or a Task, with the fields the organisation asks for and the issue type
  already set.
- **The pull request template.** It asks what changes, why, what proves it and which task it closes, so a task closes
  with its pull request and a feature never does.
- **The security policy.** [SECURITY.md](https://github.com/we-the-rebel-alliance/.github/blob/master/SECURITY.md) says
  how to report a vulnerability privately, and never in a public issue.
- **The reusable workflows and checkers.** Thirteen `workflow_call` workflows give a repository its CI, docs, Pages deploy,
  actionlint, repository standards check, standalone OpenAPI operation parity, brick console conformance check, Tear PR
  and nightly model verification, plugin release and service release, with every action pinned by commit.
- **This site.** The contract, the caller examples and the CI of this repository.

## Where to start

| If you want to | Read |
|---|---|
| Know what this repository is for, and where its concerns end | [The contract](reference/contract.md) |
| Understand the repository layout and validation layers | [Architecture](development/architecture.md) |
| Review the security boundaries and enforcing checks | [Security](development/security.md) |
| Call a workflow from another repository | [The reusable workflows](reference/reusable-workflows.md) |
| Run this repository's checks | [CI](development/ci.md) |
| Report a vulnerability | [The security policy](https://github.com/we-the-rebel-alliance/.github/blob/master/SECURITY.md) |

The vision, the principles and the way we work are in
[principles](https://github.com/we-the-rebel-alliance/principles).

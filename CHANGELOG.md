# Changelog

Every change to the organisation's defaults, newest first.

## 2026-12-23

- Adds `scripts/release_promote.py` for recoverable beta promotion. It records the approved tag and sealed files
  under a lock, reconciles interrupted requests, verifies owned drafts before publication and checks the published
  prerelease again by asset identity and content. Confirmed drift quarantines the release and blocks dependants.
  An incomplete observation cannot establish deletion. The workflow continues to block publication.
- Adds `scripts/release_authority.py` to check the operator, approval window, annotated tag, workflow identities
  and required checks on the approved commit. It verifies the current candidate seal, family attestation and upstream
  receipts at approval and promotion. The read-only evidence command distinguishes the reusable workflow from its
  caller. The gate captures each branch job's identity while its token is fresh, then checks the signed record
  against the completed attempt. A separate policy identifies the build workflow and the active publishing job.
  The latter needs fresh OIDC proof for the current attempt, runner, actor, environment and pinned callee.
  Resume checks the original approval against the ledger before accepting a new decision.
  The shared workflow still refuses publication while protected storage and operator checks are pending.

## 2026-12-22

- Adds `scripts/release_seal.py`, `scripts/test_release_seal.py`, an uninstalled safe example at
  `examples/release-staging.yml` and the sealing reference docs for `.github` #31 on the shared #30 release contract:
  independent expectations, separately signed CI authority receipts and isolated installed-test evidence with reviewed
  exit codes, digests and storage, rejection of static or synthetic fixture proofs, no caller scripts or package code in
  the verifier, persisted signed observations/verification/evidence packages, candidate metadata and exact current lock
  binding, externally required trusted bundle digest, canonical release bytes and canonical sorted LF `SHA256SUMS`,
  detached minisign signatures or reviewed unexpired exceptions, separately approved CI workflow, exact job IDs,
  names, categories and issuing App ID, coordinator allocated installed-test run and attempt with superseded receipt
  refusal, atomic no-replace staged publication without racy fallback, copied digest revalidation at seal, symlink
  refusal and focused regression tests. Publication stays disabled and no callable staging workflow is installed
  pending the #32 and #33 joins. CI installs pinned minisign 0.11 by SHA-256 so the signing tests never skip.
- Adds the operator-controlled offline canary suite in `scripts/release_canary.py`, its tests and
  `docs/development/release-canary.md`. It defines the bounded public and private disposable plan, authority grantor
  and grantee bound to the owner and operator identities, the approved central workflow pin and restricted evidence.
  Synthetic local stores run the real git, tag, SHA-256, minisign and `#30` contract validators through passing and
  failing controls for signatures, bounded exceptions, counters including a real numeric 9 to 10 exercise, caller
  and callee identity, approval, evidence, interrupted upload, mirrors, upstream receipts, spent patches, failed
  final root inventory preservation, post-publication quarantine and legacy retirement. Every outcome names and
  re-executes its gate; pending gates stay unverified and cannot count toward qualification. Legacy retirement
  requires complete, current, evidence-bound qualification, the exact replacement commit, independently rederived
  canonical case-coverage digests with fresh recursive verification of every prerequisite control from its current
  store on every retirement attempt before retirement (cached earlier passes are never trusted),
  seeded route and inventory fixtures read rather than synthesised and preserved byte for byte on refusal, exact
  route and inventory transition proofs, and approval binding the executing operator, dependency set, policy and
  current checks. The verifier enforces the canonical case-directory, run-index and identity bijection with a
  mandatory coverage cross-check, and missing, duplicate and extra evidence each execute their own rejection gates;
  the extra-file proof shows the actual stored extra entry against the exact canonical expected payload set while
  keeping every expected payload intact and separate from missing or changed entries. The independent
  verifier recomputes recorded state, signatures, Release counts and ledger transitions, blocks qualification on any
  coverage or evidence gap, and never claims production qualification from local simulation or self-asserted
  operator evidence. A missing minisign prerequisite fails the tests instead of skipping. No live workflow, ref,
  Release, provider or GitHub write was run, the `#31` to `#33` joins are identified in the documentation, and
  publication remains disabled.
- Defines the closed release contract in `scripts/release-contract/` (`release.v1`, `release-profile.v1`,
  `release-inventory.v1`, `staged-dependency.v1`, `sealed-bundle.v1`, `publication-receipt.v1` and
  `release-ledger.v1`) with shared positive and negative vectors. `scripts/release_protocol.py` now enforces exact
  ASCII `beta-v0.0.N` and `0.0.N-beta` grammar including 9 to 10 numeric ordering, the six canonical profiles and
  their required artefacts, targets and independent check categories, authoritative inventory policy, plugin
  conformance, typed CycloneDX SBOM requirements, special plugin-contract tarball/module/packed-exports and
  plugin-template generator checks, safe unique bare file names, image digest equality, canonical `release.json`
  bytes and byte-count binding to sealed bundles and payload metadata, self-checking receipt bundle digests,
  staged dependency and receipt chains, immutable ledger reconciliation, unresolved-tag allocation refusal and
  append-only transitions. Exported schema patterns are full-string and newline-safe for standard JSON Schema
  consumers and are checked by an independent evaluator. Ledger transitions require a resolved unchanged prefix,
  a single append starting in `tagged`, linear gap checks, unique Release IDs and no unresolved non-last entry;
  inventory entries bind the exact approved `{name, role, target}` output set, including uneven mappings, cover
  approved image-only target joins and allow shared SBOM/documentation files; repository names use canonical
  lowercase GitHub owner/repo grammar rejecting case aliases and `.`/`..` components across every schema;
  dependency receipts use a one-to-one lock and full receipt bijection per repository with multiple members as
  distinct exact assets. Ledger entries record an immutable unique approved `bundle_digest` plus nullable
  append-only evidence digest references without circular links; standalone validation and transitions enforce
  seal uniqueness, mandatory immutable original approval at append on every allocated entry, evidence location,
  chronology and dependencies (`verified` receipt plus verification, prepublication draft quarantine from
  tagged/staged with an observed unique draft release_id preserving approval alone and implying no publication,
  postpublication quarantine preserving evidence, no late approval on abandonment and no fabricated quarantine
  evidence). `plan_tag` requires the exact sealed bundle for both allocation and resume and returns the original
  approval digest on resume. The disabled beta workflow is now a single read-only guard job with no publish job, write
  scope, secrets, signing, cleanup, release commands or artifact upload/download; it fails closed before any
  publication effect. The workflow embeds the validator in bounded ordered chunks with a truncation step so
  actionlint and shellcheck run normally; publication remains disabled pending issues `#31` to `#34`, which own the
  seal, trusted promotion identity, recovery and canary work. No live workflow, provider, registry or canary check
  was run.
- Adds the shared release control plane `reusable-release.yml` and `scripts/release_protocol.py` for every non-legacy
  repository: the `beta-v0.0.<patch>` annotated tag and `0.0.<patch>-beta` manifest rule, exact-commit `ci` check,
  build and publish separation, `release.json`, bare-name `SHA256SUMS`, optional minisign signing in the publish job,
  and staged draft prerelease publication without `--clobber`. `scripts/check.py` guards the protocol with new tests;
  the older plugin and service release workflows remain as migration wrappers.

## 2026-12-20

- Adds optional, least-privilege read-only SSH passthrough to `reusable-tear.yml` and `reusable-tear-nightly.yml`, so a
  repository with a private Cargo git dependency (models depends on `we-the-rebel-alliance/speech` through
  `SPEECH_READ_DEPLOY_KEY`, models#1158) builds under Tear without a fork of the gate. A caller passes
  `private-git-repo` (`owner/name`, validated in bash against `^we-the-rebel-alliance/[A-Za-z0-9._-]+$`) and the
  `private-git-ssh-key` secret; both default to empty, a caller that names neither is unchanged, and a run that sets
  only one fails closed. The key is written to `${RUNNER_TEMP}` with mode `0600`, offered through `GIT_SSH_COMMAND`
  against the pinned `github.com` ssh-ed25519 host key with `IdentitiesOnly=yes` and `StrictHostKeyChecking=yes`, and a
  global `insteadOf` entry sends that repository's `https` URL to `ssh`. A cleanup step runs with `if: always()` and
  removes the key and reverts the entry. No gate, permission or `persist-credentials: false` changes.
  `scripts/check.py` gains `tear_private_git_failures` with tests in `scripts/test_check.py`.

## 2026-12-14

- Ships Decision 0062 Wave 1 trust-root and white-label updates: rewrites `profile/README.md` for Normal OS (replacing
  retired `toqan jelly`), cleans `CONTRIBUTING.md`, adds zero-default brand-neutral `.github/actions/release-mirror`
  backed by `scripts/verify-mirror` (`scripts/test_verify_mirror.py`), and tightens `scripts/repo-check` to require
  managed README headers, `AGENTS.md` baselines and a widened brand-neutrality lexicon.
- Adds org-wide `anomalyco/tear` verification workflows and standards guards under Decision 0061: zero-dependency
  `scripts/tear-runner` (`ensure-binary` with SHA-256 verification, starvation-proof per-test `nightly` runner with
  0-run detection, and deduplicated `file-issues` without auto-closing on green), `scripts/test_tear_runner.py`,
  `.github/workflows/reusable-tear.yml` (`contents: read` PR gate), `.github/workflows/reusable-tear-nightly.yml`
  (`issues: write` nightly exploration), and Tear baseline pin / `ci.yml` wiring checks in `scripts/repo-check`.
- Adds the brick default console contract and conformance tooling under Decision 0059 with zero new repositories:
  canonical `scripts/console-contract/config.schema.json` (`schema: 1`), `scripts/console-contract/tokens.css`
  (`tokens@1` `--brand-*` CSS custom properties), zero-dependency `scripts/console-check` (static bundle and live HTTP
  conformance), `scripts/test_console_check.py`, and `.github/workflows/reusable-console-check.yml`.

## 2026-12-08

- Sets `NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt` on `.github/workflows/docs.yml`, so this repository's
  Pages build reaches `actions/configure-pages`, `upload-pages-artifact` and `deploy-pages` on `boxd-public` instead of
  failing with `HttpError: self-signed certificate in certificate chain`. `ci.yml`, `reusable-actionlint.yml` and
  `reusable-docs.yml` carry the same setting, and `scripts/check.py` fails a workflow that runs a JavaScript action on
  our runners without it.
- Adds an optional `extra-artifact` input to the reusable plugin release, so a plugin that ships native binaries names
  the artifact an earlier job of its run uploaded. Its files join the Release by bare name before `SHA256SUMS` is
  written, so the Release carries one sums over every asset and is created once, without `--clobber`. A file that
  would take a name the release already has stops the run. A caller that omits the input releases exactly as before.
- Moves the plugin CI install smoke test to OpenCode `2.4.5`, the release the plugin contract now targets.
- Sets `NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt` on the plugin CI, plugin release, service release and
  docs publish workflows. The `boxd` and `boxd-public` runners intercept TLS, so Node actions failed with
  `SELF_SIGNED_CERT_IN_CHAIN`; Ubuntu's CA bundle carries the intercepting CA.

## 2026-12-03

- Names the reusable plugin CI caller `plugin` on the reusable-workflows page, keeps the required check exactly `ci`
  with a plain `ci` job that needs it, and makes `scripts/check.py` fail when a job named `ci` calls a reusable
  workflow, in this repository and in every YAML example under `docs/reference/`.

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

# Release authority

`scripts/release_authority.py` is the fail-closed release authority gate for issue #32. It reads trusted GitHub
platform evidence with GET requests only, verifies the caller and callee workflow identity, checks the current
operator and short-lived approval, and binds the approved master commit, all required checks, the annotated tag, the
shared sealed bundle, the family attestation and fresh upstream publication receipts.

The gate uses the [shared release contract](release-contract.md) in `scripts/release_protocol.py`. It calls the
shared validators for the beta tag and version grammar, the authoritative `release-inventory.v1` inventory, the
`staged-dependency.v1` locks, the `publication-receipt.v1` receipts and the `sealed-bundle.v1` seal. It does not copy
those validators or add a weaker caller profile. The [sealing adapter](release-sealing.md) produces the staged
bundle. Publication remains disabled until protected storage, promotion and the operator canary are in place.

## Decision phases

`python3 scripts/release_authority.py verify` separates pre-tag approval evidence from publication evidence:

- `approval` is the pre-tag decision. For a new tag it checks the current default-branch tip against the bound
  master commit, requires the target tag to be unused and exactly the next numeric beta patch, and checks only the
  pre-tag branch checks, such as `ci`, with signed full-ref OIDC evidence for those branch jobs or a verified durable
  signed CI authority receipt. It does not require the future tag-triggered publisher check or publisher OIDC token,
  because that tag run does not exist yet. A resume approval on an existing tag checks the tag object and tagger
  against the separate original tag authorization record and still checks only pre-tag branch evidence.
- `promotion` is the publication decision after the tag exists. It requires the annotated tag object, embedded name,
  peeled commit and tagger to match the original tag authorization, the approved commit to remain on the
  default-branch history, the current approval still to be valid, the pre-tag branch prerequisite checks to still be
  completed and successful and bind the approval, and the tag-triggered protected publishing job to be active and in
  progress with a fresh in-job publication OIDC callee proof. A completed publishing check, job, suite or workflow run
  is refused because the short-lived in-job token exists while the protected job runs. A durable receipt can carry
  the pre-tag branch evidence after its short-lived JWT expires, but it never replaces the fresh publication token or
  extends the approval window.

An approval is valid only between `issued_at` and `expires_at` and for no longer than
`approval_max_age_seconds`. Its operator must be a current owner or named delegate in the repository policy, not
revoked by login or numeric id, and inside any operator designation window. The approval binds the repository id,
tag, version, commit, master commit, profile, current policy digest, caller and central callee pins, environment,
bundle digest, manifest digest, seal record digest, every pre-tag check id with its suite, workflow run and attempt,
every dependency lock and receipt digest, the family attestation digest, the operator and the expiry. The policy
digest binds the full required check set, including the future tag-triggered publisher checks; their live IDs are
verified fresh at publication.

For an existing tag, the original tag authorization is a separate closed record binding the repository, tag,
version, commit, master commit, profile, exact tag object, ledger patch, candidate seal digests, embedded full
original approval record, its 64-hex `original_approval_digest`, operator and original issuance window. It is not a
free caller document: the embedded original approval must validate and hash to the immutable
`ledger.entries[patch].evidence.approval_digest` of the trusted accepted `#30` `release-ledger.v1` document passed by
`--ledger` (`ledger_value`), whose exact fields (`patch`, `tag`, `version`, `commit`, `tag_object`, `bundle_digest`,
`state`, `release_id`, `evidence`) and invariants are validated. The ledger entry must be `tagged` or `staged`, carry
no Release ID or publication/verification evidence, and match the fresh resume approval's tag object, bundle digest
and `original_approval_digest`. The tagger identity and creation time must fall inside the original approval's
issuance window. A current fresh resume approval may be issued after the tag was created and must still be current at
verification. A pre-tag approval with `resume: false` may also be used at promotion while it remains current, in which
case the tagger window is checked against that same approval. New-tag approval decisions expose `approval_digest`, the
same 64-hex canonical approval hash used for `#30` ledger evidence.

## Trusted GitHub evidence

The reader calls the GitHub REST API with `Accept: application/vnd.github+json` and
`X-GitHub-Api-Version: 2022-11-28`. It uses GET only, follows every `Link` `rel="next"` page to the same API origin,
detects pagination loops and truncated `total_count` results, rejects redirects, and never logs the token.

It verifies:

- the repository id, full name, default branch, visibility, archived flag and disabled flag;
- mandatory branch protection: the entire effective live required-check set from classic branch protection and
  applicable repository rulesets on the default branch. Classic protection must exist, required status checks must
  be non-empty and strict, every ruleset `required_status_checks` rule must be strict, every context must have one
  reported app id matching the policy app id, unknown or ambiguous identities fail, the live set must equal the
  policy branch-required check set, and no extra live required check, failed or absent, is permitted;
- the exact commit's workflow files by fetching their contents at that commit and checking the Git blob OID;
- all check suites and all check runs for the commit, including the check-run pages inside each suite, so a
  truncated list cannot hide a run;
- each completed branch prerequisite check's exact name, issuing app id and slug, completed status and `success`
  conclusion, with its completed successful suite, job and workflow run. A skipped, cancelled, failed, pending,
  neutral, stale, duplicate or superseded prerequisite check fails, and a lookalike job name cannot satisfy a required
  check. The latest workflow run attempt is authoritative: a same-name check run is ignored only when its exact
  `check_run_url`/`check_run_id` is proved to be a job in an earlier attempt of the same workflow run (including when
  a rerun received its own check suite). The same `check_run_url` in more than one attempt is refused even when the
  current attempt also matches. The gate refuses any other duplicate or conflict in app, workflow or suite;
- the active protected publishing check, suite, job and workflow run must all be `in_progress` with no conclusion,
  on the current exact run attempt, workflow path and blob OID, tag ref, approved commit and `push` event. A
  completed or queued publishing job, an earlier attempt, a mismatched environment, runner, actor or callee is
  refused;
- the check suite, workflow run, current run attempt, job id and `check_run_url` binding. A current check suite maps
  by its exact `check_suite_id` to exactly one workflow run; an earlier-attempt check run is only proved by the exact
  job `check_run_id` in an earlier attempt of that same workflow run. The verifier never falls back to a different
  workflow run. The check suite repository id, the workflow run repository id and `head_repository_id`, and the run
  head repository id must all equal the policy repository id. A check run that is not a job in the current run
  attempt is rejected as missing or superseded;
- the run path, event, branch or tag, head commit and lifecycle state for the role of that run;
- signed OIDC full-ref evidence for the pre-tag branch checks. A branch workflow's `head_branch` from the run API is
  not a full ref and a tag with the same name as the branch cannot prove `refs/heads/<branch>`. The pre-tag CI job
  must provide a GitHub-signed OIDC token whose `ref` is exactly `refs/heads/<branch>`, `ref_type` is `branch`,
  `workflow_ref` is `<repository>/<workflow_path>@refs/heads/<branch>`, `workflow_sha` and `sha` are the exact
  commit, and run id, run attempt, `check_run_id` and repository ids match the checked job. Constructed refs, caller
  strings and metadata-only evidence are rejected;
- the workflow run's `referenced_workflows` entry for a reusable caller;
- the caller workflow file blob OID at the exact commit, the central callee repository id, commit object and
  workflow file blob OID from the policy pin, and the separate reviewed build workflow repository id, commit object
  and file blob OID from the protected policy build identity. The build identity is bound by the seal and is
  independent of the publisher callee identity and runner;
- the remote beta tag set, rejecting malformed tags, leading zeros, skipped patches, reused patches and duplicate
  patches, and the source tag ref, annotated tag object, embedded name, peeled commit and tagger identity and time;
- the operator's GitHub OIDC actor login and id, the expected policy issuer, audience, short lifetime and fresh
  `iat`, subject, the repository and owner ids, event, tag ref, active environment, policy runner environment,
  caller workflow, callee workflow pinned to its commit SHA, run id, run attempt and `check_run_id` claim.

## Caller and callee identity

Caller fields and `github.workflow_sha` alone never prove the callee. The reusable publisher check needs a verified
GitHub Actions OIDC JWT signed by `https://token.actions.githubusercontent.com`. JWT verification has one path
through the pinned maintained libraries in `requirements.txt`: `PyJWT==2.15.1` with `cryptography==51.0.1`,
`cffi==2.1.1` and `pycparser==3.12`. There is no hand-written RSA, base64url or JWT crypto. PyJWT checks the RS256
signature, algorithm and header key id against the official JWKS key from
`https://token.actions.githubusercontent.com/.well-known/jwks`; the gate rejects keys smaller than 2048 bits and
unknown or duplicate key ids, then applies its explicit time checks against the injected decision clock and records
`workflow_ref` and `workflow_sha` for the caller separately from `job_workflow_ref` and `job_workflow_sha` for the
callee. The token claims must agree with the check run, job, workflow run attempt, `referenced_workflows` entry,
approval and policy pins. The raw token is never included in output or error text.

The protected policy names the isolated runner label for the publishing job in `publisher.runner`, the protected
environment in `publisher.environment` and the trusted operator list. The active publishing job labels must include
that exact runner label. Its OIDC `runner_environment` must match `publisher.runner_environment`. The repository
field `runner_environment` applies to branch CI, both at receipt staging and on a direct check. Each field is
required and must be `self-hosted` or `github-hosted`. The approving worker cannot choose a
runner, environment or actor through a command-line option or an approval field; those fields are closed and derived
from protected policy and the policy-designated operator. The policy also pins a separate reviewed build workflow
identity in `build` with its repository, repository id, workflow path, commit and file blob OID. `seal.workflow` must
equal that build identity. It is never compared with the publisher callee workflow and does not inherit the publisher
identity or runner.

The workflow run's `referenced_workflows` metadata is corroboration only. It is never authority on its own. Historical
runs can contain entries without a `ref` field, a `@master` call that resolved to a commit, a separate native attach
job, or an older reusable workflow such as `reusable-plugin-release.yml`. For example, the public
`we-the-rebel-alliance/gws-plugin` run `50873607309` attempt 1 on `v0.1.1` has caller
`.github/workflows/release.yml@37829ff86c80b882e4168d592c7df54ce6b95ea3`, an app id `15368` caller check and a
`referenced_workflows` entry for
`we-the-rebel-alliance/.github/.github/workflows/reusable-plugin-release.yml@df619fa03ec7fcd69cf0c415170edc204c6418b9`
without a `ref` field. That historical shape is corroboration only and is rejected for the new beta authority: the
policy pins the central `reusable-release.yml` commit and file blob, the protected OIDC `job_workflow_ref` must end
with `@<job_workflow_sha>`, and the run must contain exactly the policy required job set. A caller that uses
`@master` or another ref is rejected even when the metadata resolved to the trusted commit SHA. A failed attempt
followed by a success that skipped the protected publisher job, an extra publish job, or an extra attach job is
rejected, and a stale check from an older run attempt cannot satisfy the current attempt.

### Safe on-demand proof path for callee evidence

`python3 scripts/release_authority.py prove-callee --repo <owner/name> --run-id <id> [--check-run-id <id>]
[--token-file <path|->]` reads a real reusable workflow run on demand with GET only. It reports the caller workflow
run facts, the current attempt jobs, the run's `referenced_workflows`, and, when an OIDC token is supplied, the
verified caller and callee claims and a canonical digest. It performs no writes and mints no token of its own.

An operator can produce the short-lived OIDC token on demand in a disposable read-only test repository with a
`workflow_dispatch` caller and a `workflow_call` callee whose job has only `contents: read` and `id-token: write`.
The `id-token: write` permission only enables the job to request the GitHub OIDC JWT, as the GitHub documentation
states. The job should pass the token directly to
`release_authority.py prove-callee --token-file -` through a mode `0600` temporary file or stdin, and must never
print or upload the token. No such proof workflow was run in this change; the real operator canary is pending.

### Durable signed CI authority receipts

The pre-tag branch OIDC token is short-lived and may expire while the job or workflow is still running.
`python3 scripts/release_authority.py stage-ci-receipt --policy <policy.json> --repository <owner/name> --commit
<oid> --authority-id <id> --signing-key-file <path> --oidc-token-file <path|-> [--oidc-token-file ...] [--out
<new-file>]` verifies fresh exact full-ref OIDC tokens in real time while jobs may still be active and stages a
closed signed `release_ci_authority_receipt` per running job (`scope: pre_tag_branch_job_identity`,
`evidence_kind: branch_job_identity`). The raw JWT is never copied into the receipt or any output; only normalised
claims and exact authenticated remote identity facts are retained. Each receipt binds repository and owner ids, full
`refs/heads/<branch>` ref and commit, workflow path/commit/blob/ref, issuing App, check name/run/suite, exact job id,
name and `check_run_url`, run id and immutable run attempt, and branch workflow run identity/scope. Staging may emit a
partial set for jobs that have emitted fresh OIDC tokens, but it never approves anything.

Trusted Ed25519 authority public keys are configured by the protected policy in `ci_authorities` (top-level, or a
repository override), with optional authority `not_before`/`expires_at` windows. `signature` is an Ed25519 signature
over the canonical receipt body with `receipt_digest`. A receipt is accepted by `verify` through
`--ci-receipt-file` only when its signature verifies with a currently trusted, unexpired and unrevoked authority key
for the exact current policy digest. Approval, fresh resume approval and promotion then join the identity receipts to
the completed successful branch workflow run and live checks: the full policy job set and exact current-attempt jobs
must be successful and completed, the check/suite/app/job/run/attempt/ref/commit/workflow scope must match the immutable
receipt identity, and every required pre-tag branch check must be covered. A missing receipt, raw token or partial
coverage is refused; no partial approval is possible. Every use revalidates the current remote run and live checks and
rejects a rerun or new attempt, changed job or workflow blob, changed policy digest, retracted receipt (`retracted:
true` or `revocations.ci_receipt_digests`/`ci_receipt_ids`) or revoked/expired authority
(`revocations.ci_authority_ids`). Raw OIDC tokens for pre-tag checks and signed receipts cannot both cover the same
check. The tag-triggered publication callee still requires its own fresh OIDC token at promotion, and the approval
window is always checked independently.

This #32 durable CI authority receipt is distinct from the `#31` `beta-release-ci-receipt/v1` producer receipt that
`scripts/release_seal.py` consumes from an independently trusted minisign CI authority during candidate sealing. They
have different schemas, signing keys, fields and callers; this gate does not silently treat one as the other, and
their production integration remains an explicit future join.

## Shared release contract inputs

The policy embeds a `release-inventory.v1` document and the authority record for each releasing repository. The
inventory entry supplies the profile, exact outputs, required checks with their categories, trusted issuers and
repository dependencies. The policy cannot drop an inventory required check, use an untrusted check issuer, change
the profile, or substitute a weaker dependency set.

The seal input is the shared `sealed-bundle.v1` document validated by `validate_bundle`. Its workflow repository,
path and commit are the reviewed build identity from the protected policy, which is distinct from the publisher
callee identity and runner; its repository, tag, version, profile and commit must equal the approval; its
`bundle_digest`, `release_manifest_sha256` and canonical full bundle record digest (`seal_record_digest`) must equal
the approval binding. A signed bundle requires the shared `SHA256SUMS.minisig`
file. An exception must pass the shared reviewed exception check, be unexpired at the current date, and be allowed
by the repository signing policy. Cryptographic minisign verification and immutable staging belong to issue #31; this
gate consumes the shared sealed bundle and does not claim to verify the signature bytes itself.

The family attestation is an external closed record over the sealed members. It must be `passed`, not retracted, not
expired, issued before the approval, cover the exact target repository, tag, version, commit, profile, bundle digest
and manifest digest, cover every policy required family member and every dependency lock, and match its own digest
and the approval binding. Any attestation member that overlaps a dependency lock or upstream receipt must match every
immutable dependency and receipt field: repository, tag, version, commit, profile, bundle digest and manifest digest.
A matching repository name alone is not enough.

Each dependency is a shared `staged-dependency.v1` lock. Each receipt is a shared `publication-receipt.v1` document.
The gate calls the shared `validate_staged_dependency`, `validate_receipt`, `validate_verified_receipt` and
`validate_dependency_receipts` validators, requires a strict one-to-one verified, unretracted lock and receipt
bijection, including the receipt `bundle_digest` over its sorted assets, binds the exact receipt digest in the
approval, and rejects a stale, future, missing, quarantined, retracted, duplicate or mismatched receipt at approval
and again at promotion. A changed upstream commit, manifest digest or asset digest therefore stops the dependent
release. The durable ledger reconciliation and remote verification receipt remain issue #33.

## Official API references

- Check runs and check suites, including `filter=all`, `check_run_id` lookup and pagination:
  <https://docs.github.com/en/rest/checks/runs?apiVersion=2022-11-28> and
  <https://docs.github.com/en/rest/checks/suites?apiVersion=2022-11-28>
- Workflow runs, attempts and `referenced_workflows`:
  <https://docs.github.com/en/rest/actions/workflow-runs?apiVersion=2022-11-28>
- Workflow jobs and `check_run_url`:
  <https://docs.github.com/en/rest/actions/workflow-jobs?apiVersion=2022-11-28>
- Git references and annotated tag objects:
  <https://docs.github.com/en/rest/git/refs?apiVersion=2022-11-28> and
  <https://docs.github.com/en/rest/git/tags?apiVersion=2022-11-28>
- Repository, branch protection, effective branch rules, contents and commit comparison:
  <https://docs.github.com/en/rest/repos/repos?apiVersion=2022-11-28>,
  <https://docs.github.com/en/rest/branches/branch-protection?apiVersion=2022-11-28>,
  <https://docs.github.com/en/rest/repos/rules?apiVersion=2022-11-28>,
  <https://docs.github.com/en/rest/repos/contents?apiVersion=2022-11-28> and
  <https://docs.github.com/en/rest/commits/commits?apiVersion=2022-11-28>
- Pagination with `Link`:
  <https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api?apiVersion=2022-11-28>
- GitHub Actions OIDC claims and reusable workflow identity:
  <https://docs.github.com/en/actions/reference/security/oidc> and
  <https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows>
- Official OIDC discovery document:
  <https://token.actions.githubusercontent.com/.well-known/openid-configuration>

## Limits and pending work

- This change was tested offline with deterministic synthetic fixtures, synthetic disposable test keys created by
  `cryptography` and a fake HTTP opener, without host ports or the ports lock. It called the real shared #30
  validators on every shared positive and negative vector, including the updated inventory outputs, release-bundle
  and strict dependency-receipt vectors.
- The real operator canary, a real public and private disposable workflow run with a real GitHub OIDC token and a
  protected environment, is pending. No live workflow, tag, environment, ruleset, release, provider or secret was
  used or changed.
- The gate targets GitHub.com REST API `2022-11-28` and SHA-1 40-character commit and Git object ids. GitHub
  Enterprise Server and SHA-256 Git repositories are not covered.
- The central repository policy, protected approval store and operator list are protected inputs supplied by the
  final workflow. A caller cannot supply its own identity, checks, policy or approval as proof.
- The pre-tag CI workflow must request a short-lived GitHub OIDC token with `id-token: write` and either pass it to
  the gate in real time or stage a durable signed CI authority receipt immediately. A production CI authority key,
  protected receipt store and workflow wiring are not provisioned or changed here; only synthetic disposable keys
  were used in tests. The current workflow files and live settings stay untouched.
- The durable `release_ci_authority_receipt` here is the #32 approval/resume/promotion evidence receipt. The `#31`
  `beta-release-ci-receipt/v1` minisign producer receipt consumed by `scripts/release_seal.py` is a separate schema
  and integration boundary; no automatic conversion or production integration between the two is claimed.
- Cryptographic seal verification, immutable evidence storage, remote draft recovery, durable ledger locking and the
  final workflow integration remain with issues #31, #33 and #34. The shared `sealed-bundle.v1` record has no
  timestamp of its own, so currentness means the shared validator accepts it again at approval and promotion, its
  exception is unexpired, and its full record digest still matches the approval. The active publishing job tests are
  synthetic only; no live publishing job, OIDC token, environment or runner was used. The shared pending publication
  block stays in place.
- A real operator canary must still record the actual caller and callee claims, the protected environment, the
  operator identity and the observed remote refs and Release counts before the shared publisher is enabled. The
  historical examples above are metadata corroboration only; no new remote workflow call or credential was used for
  this change.

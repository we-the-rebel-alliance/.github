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
revoked by login or numeric id, and inside any operator designation window both when the approval was issued and at
the decision time. This check applies to new approvals and fresh resume approvals. An annotated tag tagger time
must satisfy `issued_at <= tagged_at < expires_at`; the approval expiry boundary is exclusive for new tags and for
the historic resume tag authorization window. The original approval embedded in a resume tag authorization remains
historic and immutable: its policy digest may predate the current policy as anchored by the immutable ledger digest,
and its historic operator designation is not re-evaluated at the current decision time beyond current operator
membership, revocation and the historic tagger time checks. The approval binds the repository id,
tag, version, commit, master commit, profile, current policy digest, caller and central callee pins, environment,
bundle digest, manifest digest, seal record digest, every pre-tag check id with its suite, workflow run and attempt,
every dependency lock and receipt digest, the family attestation digest, the operator and the expiry. The policy
digest binds the full required check set, including the future tag-triggered publisher checks; their live IDs are
verified fresh at publication.

For an existing tag, the original tag authorization is a separate closed record binding the repository, tag,
version, commit, master commit, profile, exact tag object, ledger patch, candidate seal digests, embedded full
original approval record, its 64-hex `original_approval_digest`, operator, required exact `tagger` name and email and
original issuance window. It is not a free caller document: the embedded original approval must validate and hash to
the immutable `ledger.entries[patch].evidence.approval_digest` of the trusted accepted `#30` `release-ledger.v1`
document passed by `--ledger` (`ledger_value`), whose exact fields (`patch`, `tag`, `version`, `commit`,
`tag_object`, `bundle_digest`, `state`, `release_id`, `evidence`) and invariants are validated. The ledger entry must
be `tagged` or `staged`, carry no Release ID or publication/verification evidence, and match the fresh resume
approval's tag object, bundle digest and `original_approval_digest`. The required tagger identity must match an
eligible operator and the exact tagger creation time must be at or after `issued_at` and strictly before
`expires_at` in the original approval's issuance window. The
actual annotated tag metadata must match the recorded tagger exactly apart from email case. A current fresh resume
approval may be issued after the tag was created and must still be current at verification. A pre-tag approval with
`resume: false` may also be used at promotion while it remains current, in which case the tagger window is checked
against that same approval. New-tag approval decisions expose `approval_digest`, the same 64-hex canonical approval
hash used for `#30` ledger evidence.

## Versioned policy and decision records

The protected policy is closed `release_authority_policy` schema `2`. Each repository entry requires a pinned
`run_actor` object with exactly `id` and `login`, and the publisher workflow policy requires its own distinct `id`
and `login` release author and uploader identity alongside the environment, runner, caller and callee pins. The
existing `operators` list remains the human operator source. An operator entry may also pin an exact `tagger`
object with `name` and `email`; when present both values must already belong to that operator's `git_names` and
`git_emails`, and annotated tag metadata must equal it. When it is absent, tag metadata must still belong to the
approved operator's git identities and active designation window, and a new-tag approval decision requires a
unique git name and email pair. The tagger is never taken from the run actor or the release publisher. Schema `1`
policies, missing `run_actor`, missing publisher `id` or `login` and unknown fields fail closed. Existing
`release_approval`, `release_tag_authorization` and CI authority receipt records keep schema `1`; approval and
resume checks are unchanged.

Every `verify` decision is a closed `release_authority_decision` schema `2` validated by
`validate_decision(value, *, policy=None, approval=None)`. Besides the existing evidence it carries exact
top-level `original_approval_digest`, `current_approval_digest`, `policy_digest`, `expires_at`, `default_tip`,
`tagger` (`name` and `email`), `run_actor` (`id` and `login`) and `publisher` (`id` and `login`). For a non-resume
approval the original and current approval digests both equal the canonical 64-hex `approval_digest(approval)`. For
a resume approval the original digest is the authenticated original approval digest anchored by the tag
authorization and immutable ledger entry, while the current digest is the fresh resume approval digest; a fresh
resume never overwrites the original digest. `policy_digest` equals the current `digest_json(policy)`, `expires_at`
equals the current approval expiry, `default_tip` equals the approved `master_commit` rather than a later moving
branch tip, `tagger` is the exact tag metadata name and email (or the selected operator tagger for a pre-tag
approval decision), and `run_actor` and `publisher` are copied only from the protected policy. Every nested
evidence object is closed, including the approval summary and dependencies, tag authorization summary, annotated
tag evidence, caller, callee, build, seal, family attestation, branch protection and every check, job, run, receipt
and token evidence entry. `validate_decision` rechecks the operator, tagger, run actor and publisher identities and
the evidence identities and digests against the supplied policy and approval even when `decision_digest` is
recomputed. It also revalidates every CI receipt authority id through the current policy trusted authority table
and revocations, and requires every publication check workflow blob OID to match the approved caller workflow blob
at the same path and commit. Missing, extra, malformed or mismatched fields fail closed, and `decision_digest`
covers the whole record except itself.

Both signed branch OIDC tokens, the signed publication OIDC callee token, every live resolved workflow run actor
and every durable CI authority receipt actor must match the policy-pinned `run_actor` login and id. The approval
operator and tagger are checked separately against the operator policy and tag metadata, so an automated tag push
actor is never confused with the human tagger or with the release author and uploader.

The helper `build_tag_authorization(policy_value, original_approval_value, prepared_object, window, tagger,
*, authorization_id=None)` builds and validates the existing `release_tag_authorization` record from an approved
full non-resume original approval, independently fetched complete annotated tag object evidence, the original
approval window object or two-item `(issued_at, expires_at)` sequence, and the exact tagger object. `prepared_object`
must be the complete tag object evidence returned by GitHub `GET /repos/{owner}/{repo}/git/tags/{sha}` through a
trusted reader, either directly or under a `tag_object` wrapper that may carry matching `tag`, `version`, `commit`
or `patch` corroboration. It must contain the tag object `sha`, the exact tag `tag` name, the exact target `object`
with `type: commit` and the approved `commit` `sha`, and the operator `tagger` with `name`, `email` and `date`
inside the approval window and operator designation window. A bare tag object OID, a nested bare OID and any
incomplete or unknown prepared object fail closed. The returned record embeds the full original approval, its exact
digest, the tag object OID, ledger patch, original operator, required exact tagger, window and exact target
evidence; it validates standalone through `validate_tag_authorization(value, policy, repo)` with no current
approval or ledger, while the resume and promotion paths still require the current resume approval and trusted
durable ledger. Verification requires the actual annotated tag metadata to match the recorded tagger.

### Exact API handoff for issue 33

The protected promotion adapter in issue 33 is the only caller of this library. It owns policy, approval, ledger,
reader, clock and protected storage, and it passes no caller-selected authority through worker arguments.

1. After creating the annotated tag object and before creating the ref, fetch the object independently through
   the trusted `GitHubReader.tag_object(repo, tag_object_sha)` path, which reads
   `GET /repos/{owner}/{repo}/git/tags/{sha}` with GET only. Pass the complete object evidence to
   `build_tag_authorization(policy_value, original_approval_value, prepared_object, window, tagger,
   authorization_id=...)`, with `window` equal to the original approval issuance window object or two-item
   sequence and `tagger` equal to the exact policy operator tagger. The returned
   `release_tag_authorization` schema `1` record is the durable tag-object-prepared intent. It preserves
   `original_approval` and `original_approval_digest` exactly as the original non-resume approval; it never
   rewrites the digest. A resume original approval is refused. Persist this record before creating the ref so a
   lost ref response can be reconciled from the original authorization without a new approval.
2. Call `verify(policy_value, approval_value, seal_value, attestation_value, receipts_value, reader, phase=...,
   tag_authorization_value=..., ledger_value=..., oidc_tokens=..., ci_authority_receipts=..., jwks=..., now=...)`
   for the current phase with a fresh reader and trusted UTC clock. Use `phase="approval"` for a new tag or
   `phase="approval"` with `tag_authorization_value` and `ledger_value` for a fresh resume before promotion, and
   `phase="promotion"` for the tag-triggered publication job. The returned decision exposes
   `original_approval_digest`, `current_approval_digest`, `policy_digest`, `expires_at`, `default_tip`, `tagger`,
   `run_actor`, `publisher`, `operator`, `approval`, `tag_authorization`, `tag`, resolved checks and evidence.
   Always call `validate_decision(decision, policy=current_policy, approval=current_approval)` before consuming
   it, so nested closed schemas and all policy, approval and identity bindings are enforced again after any
   transport or storage boundary. On resume, keep the original approval digest in ledger evidence and record the
   fresh approval digest separately; the original digest is never replaced.
3. Consume the decision for the next protected effect only while its exact approval, policy, digests, identities,
   tag object, tagger window and fresh phase evidence remain current. Recovery of an existing tag ref or an
   already published release uses the persisted original authorization or published ledger evidence and never
   invents new tag or publication authority.

No worker supplies a policy path, approval selector, tagger, run actor, publisher, repository id, tag object OID,
clock or endpoint. The promotion lane uses this exact handoff without reimplementing or bypassing these validators.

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
- every policy revocation on every authority path: the repository, the central publisher callee workflow SHA, the
  reviewed build workflow commit SHA and the branch CI workflow commit SHA are checked during approval and
  promotion, receipt staging, the branch observation hook and bridge reconciliation;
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
unknown or duplicate key ids, then applies its explicit time checks against the injected decision clock. The
decision clock is sampled at entry and again at decision completion after every GitHub pagination and JWKS read;
approval window, operator designation, seal and exception date, family attestation, upstream receipts, CI authority
windows and raw OIDC token times are all revalidated in that final network-free pass. Backwards clock movement fails
closed, production uses real UTC system time and the CLI has no frozen time option. It records `workflow_ref` and
`workflow_sha` for the caller separately from `job_workflow_ref` and `job_workflow_sha` for the callee. The token
claims must agree with the check run, job, workflow run attempt, `referenced_workflows` entry,
approval and policy pins. The raw token is never included in output or error text.

The protected policy names the isolated runner label for the publishing job in `publisher.runner`, the protected
environment in `publisher.environment`, the release author and uploader in `publisher.id` and `publisher.login`, the
workflow push and run actor in `run_actor` and the trusted operator list. The active publishing job labels must
include that exact runner label. Its OIDC `runner_environment` must match `publisher.runner_environment`. The
repository field `runner_environment` applies to branch CI, both at receipt staging and on a direct check. Each
field is required and must be `self-hosted` or `github-hosted`. The approving worker cannot choose a runner,
environment, run actor, tagger or publisher through a command-line option or an approval field; those fields are
closed and derived from protected policy. The OIDC branch and publication actor claims, the live workflow run
actor and the durable CI authority receipt actor must all match the pinned `run_actor`; tag metadata must match an
eligible operator, not the run actor or publisher. The policy also pins a separate reviewed build workflow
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
have different schemas, signing keys, fields and callers; this gate does not silently treat one as the other.
`scripts/release_ci_bridge.py` reconciles the two independent formats without converting or re-signing either, as
described below. Production issuance of the protected policy, protected approved digests and trusted keys remains a
protected deployment join, not a caller input.

## Reconciling #31 and #32 signed CI evidence

`scripts/release_ci_bridge.py` is the scoped consumer join between the `#31` signed verification evidence and the
`#32` authenticated pre-tag branch job receipts. The two inputs stay in their own formats throughout:

- The `#31` side is accessed only through `scripts/release_seal.py`. `load_verification_package` verifies the signed
  `ci-receipt.json`, `installed-evidence.json`, `observations.json` and `verification.json` package against the
  trusted `#31` policy, independent expectations, candidate, current dependency lock and optional inventory.
  `check_bundle` verifies a complete staged directory against the externally approved bundle digest, the candidate,
  the policy, expectations, lock and optional reviewed exception. Raw verification JSON is never accepted as proof.
- The `#32` side is accessed only through `scripts/release_authority.py`. `validate_policy` and
  `validate_ci_authority_receipt` verify the Ed25519 receipt signature, current policy digest, authority key window,
  revocations, repository, branch, commit, workflow path and blob, issuing App, run, check suite and attempt, OIDC
  claims, job and check identity. The `verify_branch_ci_checks` hook reuses the same policy, approval, branch
  protection and current-attempt check resolution as `verify` and binds every required pre-tag branch check to
  exactly one successful current job and one authenticated receipt. It does not import the bridge, stage OIDC tokens
  or call `verify`, so there is no dependency cycle with staging or approval.

The bridge never turns a `#31` receipt into a `#32` receipt, signs a `#32` receipt with a minisign key, turns a `#32`
receipt into a `#31` receipt, or trusts a JSON document that asserts its own verification. It does not modify or
re-sign either input. Its result record `release-ci-bridge-reconciliation/v1` reports the two input formats
separately with their distinct authority ids, key-material SHA-256 fingerprints and digests, plus a canonical
reconciliation digest for protected callers to bind; the result itself is not accepted as proof by any bridge
function. Issuer separation is mandatory: every `#31` producer role (CI authority, isolated adapter, verifier and
release signing key) must use a distinct identity and distinct Ed25519 key material from every `#32` CI authority,
and no aliases across roles are accepted. The bridge decodes the actual minisign Ed25519 public key bytes and the
actual `#32` Ed25519 public key bytes rather than comparing only names or encodings. The honest test pairing uses
distinct `#31` and `#32` issuer names and keys; reused names, reused key material or a mismatched role fail closed.

### Trusted orchestrator boundary and testing boundary

`scripts/release_ci_bridge.py` is a narrow library API for a trusted orchestrator only. It has no command line
entry point, no parser and no operator-facing `main`. It takes no caller-selected GitHub API URL, token environment,
HTTP reader, transport, protected-context loader or approval store path. The trusted orchestrator loads the
protected approved-digest context and protected `#31` paths, `#32` policy, receipts and approval, obtains a fresh
live branch observation through `release_authority.verify_branch_ci_checks` using its own trusted reader and clock,
and only then calls `reconcile_ci_evidence`. The bridge accepts an optional monotonic clock callable, defaulting to
real UTC system time, for trusted orchestration and synthetic testing; no CLI time option exists. It uses that clock
for receipt, authority-window, approval-window and observation-freshness checks, rejects future or stale
observations against the policy `receipt_max_age_seconds`, requires the observation `decided_at` to fall inside the
approval validity window at approval and promotion, and uses the clock date for staged bundle checks. After the last
file read it samples the clock again and revalidates approval and operator designation, branch receipts, the
observation and the staged sealed bundle with no new reads or network, reporting the completion time as
`decided_at`; backwards clock movement fails closed. A worker cannot select its own approved context or endpoint
through any bridge entry point.

The synthetic offline tests are a separate pure testing API and never become a production entry point. They build
disposable Ed25519, RSA and minisign 0.11 keys, a fake GET-only transport and synthetic GitHub responses in a
temporary directory, obtain a synthetic observation through the same canonical `verify_branch_ci_checks` hook, and
pass it to the library API with fake-advancing clocks to exercise expiry during the last read and backwards-time
refusal. No test helper constructs an endpoint for production code.

Every call requires a closed `release-ci-bridge-approved/v1` context supplied by protected policy or approval
storage. It pins the raw digests of the `#31` policy, expectations, `ci-receipt.json`, its `.minisig`,
`verification.json` and its `.minisig`, the approved Git blob OID of the branch CI workflow, the `#32` branch policy
canonical digest, the exact sorted list of approved `#32` receipt digests, and the externally approved `bundle_digest`,
`release_manifest_sha256` and `seal_record_digest` where those have been issued. Missing, unknown, malformed or
mismatched values fail closed. The `#32` branch policy and `#31` expectations still carry their own independent
digests; the trusted orchestrator prevents a worker from swapping a self-consistent set of files.

`reconcile_ci_evidence` accepts a phase of `verification`, `approval` or `promotion` and enforces the same exact
comparisons at all three phases:

- repository and numeric repository id across `#31` policy, expectations, candidate, CI receipt, signed verification,
  `#32` branch policy, current live checks, receipts and approval;
- exact commit, `push` event, full default branch ref and workflow ref;
- branch workflow repository, path, commit SHA, Git blob OID and pinned policy blob across the independent
  expectations, signed verification evidence, current live workflow contents, `#32` receipts and approval checks;
- issuing App id and slug across `#31` expectations and CI receipt, `#32` policy, inventory issuer, receipts, live
  checks and approval checks;
- run id, immutable run attempt and check suite id, including the nested live run `event`, `head_branch`,
  `repository_id` and `head_repository_id`, with every nested value matched against the approved policy, signed
  receipts and approved repository, and exactly one shared run, suite and attempt for the approved CI job set. A run
  identifier cannot mix current attempt numbers or check suite ids across checks. Any contradictory nested value
  fails closed;
- exact workflow facts: `verify_branch_ci_checks` extracts job-level reusable workflow `uses` edges from the
  verified workflow file content at the exact commit and blob OID. The bridge reconciles every
  `referenced_workflows` entry against those exact workflow facts and resolution rules: local push references use
  the exact commit and branch ref, pinned remote references use the requested commit, and mutable remote references
  match their requested ref and resolved `refs/heads` or `refs/tags` ref. Matching includes the exact requested
  revision, so the same callee path called at different pinned SHAs or with differing branch, tag or local ref
  kinds is preserved, including local and remote references to the same path at different revisions. Every mutable
  branch or tag reference in one repository must resolve to one SHA across all files and raw path forms in the run:
  for example `@master` and `@refs/heads/master` denote the same mutable `refs/heads/master` ref and cannot carry
  different SHAs. Explicitly pinned SHA references, local references, and different branch and tag refs remain
  distinct. Duplicate path and SHA entries, contradictory or conflicting SHA entries for one path, conflicting
  mutable refs and entries ungrounded in the exact workflow uses fail closed. Multiple genuinely distinct
  references are preserved. This is reference-level
  corroboration from the verified workflow content and run API only; it is not OIDC token proof and does not prove
  a job executed the callee commit;
- successful job ids, names and categories across approved `#31` expectations, signed `ci-receipt.json`, signed
  observations, signed `verification.json`, `#32` inventory categories, authenticated branch receipts, live current
  jobs and approval checks. Skipped, failed, stale, superseded, extra, duplicate or lookalike jobs fail.

The `approval` and `promotion` phases additionally require a current, unexpired approval whose operator is not
revoked, whose checks bind every live check, suite, run, attempt and workflow blob, and whose policy, bundle,
manifest and seal-record digests match the protected approved context and, when supplied, the verified `#31` staged
sealed bundle. Every call validates the received live branch observation structure and freshness, compares its
validated receipts with the canonical receipt validation, rechecks revocations, authority windows, policy digests
and receipt retraction against the current system clock, and rejects a new run attempt or a changed job, workflow
blob or check state. `verification` refuses an approval record because none exists before approval.

Every nested live observation fact is validated closed against the policy, receipts and approved context: the
check status and conclusion, the job and run status and conclusion, the reusable flag, active publication marker,
runner fields, referenced workflows, repository owner, check, job, run and suite identities, workflow path, SHA,
blob and ref, and the complete current-attempt jobs list. Missing, extra, duplicate or contradictory nested values
fail closed. Comparable receipt, approval and nested observation values use strict typed equality, so JSON `true`
never matches integer `1` and `false` never matches `0`. The bridge keeps its public APIs separately composable as
inputs for issue #33:
`validate_approved_context`, `load_verified_ci_evidence`, `validate_branch_receipts` and `reconcile_ci_evidence`
each return records, never an authorisation decision. A partial receipt staging result and a bridge phase result
are inputs to the trusted orchestrator, not permission to promote.

`release_authority.verify` alone is insufficient to authorise promotion: it checks the #32 authority evidence but
does not load or reconcile the signed #31 candidate evidence. The #33 orchestrator owns mandatory bridge integration
and the final promotion decision. The bridge in `scripts/release_ci_bridge.py` reconciles branch CI evidence. Its
offline tests are in `scripts/test_release_ci_bridge.py`. It validates policy through `release_authority` and reads
the branch observation from `verify_branch_ci_checks`. Before promotion, `release_authority.verify` checks the
candidate build workflow, publisher callee and runner environments against their separate policy entries. The sealed
bundle digest and record digest bind those checks to the candidate without rewriting either input. Neither the
bridge result nor a `verify` result replaces the #33 orchestration, durable ledger reconciliation and remote
promotion checks.

### Future production join

Protected approval-context storage and digest issuance, trusted production minisign and Ed25519 keys, the trusted
orchestrator call site, workflow activation and the disposable canaries remain future work under the protected
gateway and issues `#33` and `#34`. The library boundary here does not provision a protected invocation service or
claim that any production caller is already wired.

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
  and integration boundary; `scripts/release_ci_bridge.py` reconciles them without converting or re-signing either.
  Protected approved-context digest issuance, trusted production keys and final workflow wiring remain pending.
- The bridge was exercised offline with synthetic GitHub responses, disposable minisign 0.11 keys and synthetic
  Ed25519 and RSA keys only. No live workflow, protected digest store, external key, network service or publication
  was used. It has no caller-facing command line or selectable endpoint or clock; a trusted orchestrator boundary
  and protected digest store remain future work. The separate publisher/build identity lane joins at the unchanged
  `verify_branch_ci_checks` branch checks interface and `verify`; the bridge does not claim ownership of that policy
  distinction.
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

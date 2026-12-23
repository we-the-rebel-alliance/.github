# The release canary

`scripts/release_canary.py` is the operator-controlled, offline part of issue `#34` in `.github`. It defines the
isolated canary plan, builds synthetic local stores for the required pass and fail controls, and independently
verifies recorded state and coverage against the real release contract in
[the release contract](../reference/release-contract.md). It has no automatic effect path. It never calls GitHub,
dispatches a workflow, creates a ref or Release, reads a credential or contacts a provider. The protected workflow
does not call it, and publication remains disabled until issues `#31` to `#34` are integrated and independently
verified.

## The isolated canary plan

A canary plan is a closed, versioned document validated by `validate_plan`:

- **Targets:** one disposable `canary-*` repository with `public` visibility on `boxd-public`, and one with `private`
  visibility on `boxd`. A product repository, a non-canary name, a duplicate target or a mismatched runner is rejected.
- **Approved central pin:** the central workflow repository, path and full 40-character commit OID are recorded in the
  plan, pinned in the authority and copied into every request and manifest.
- **Separate authority:** a named owner or delegate from `policy.approved_owners` grants a bounded `canary` authority to
  the plan operator named by `policy.operator` for exactly the plan targets and the approved central pin. The grantor
  and grantee are bound to the request owner and operator identities; changing either independently is rejected. A
  grantor equal to the grantee, an over-long window, an expired grant or a scope change is rejected.
- **Separate identities:** build, evaluation, approval and publication identities are distinct. The operator is
  separate from those four, from the authority grantor and from approved owners. Every case request carries the closed
  identity set and the authority scope.
- **Restricted evidence:** the plan requires restricted classification and a positive retention period. Local stores
  hold only synthetic repositories, payload bytes, public keys and JSON evidence. No private key, raw log or provider
  data belongs in the run store.

The synthetic plan uses `canary-lab/canary-public` and `canary-lab/canary-private`. A real operator run uses
disposable repositories under the organisation with the same isolated target rules. No product repository may serve
as the first canary.

## Required controls

Every scenario has at least one verified passing control and one verified failing or quarantine control. The
catalogue is closed, so a missing, duplicate, unknown or unobserved control is an evidence gap. Each recorded outcome
names the gate that produced it, and the verifier re-executes that gate against the stored state instead of trusting
an outcome label or a hand-written rejection reason.

| Scenario | Passing control | Failing or quarantine control |
|---|---|---|
| `canary-targets` | signed public and signed private releases | product target and wrong runner |
| `signing` | valid minisign signature | tampered signature and partial key configuration |
| `seal` | current seal binds the manifest and ledger digest | missing, changed and duplicate seal digests |
| `exception` | bounded reviewed exception | expired exception and missing exception |
| `counter` | next numeric patch and a real 9 to 10 counter exercise | malformed counter and skipped patch |
| `workflow-identity` | matching issuer and callee | wrong issuer, wrong callee and untrusted check issuer |
| `approval` | current approval binds operator, dependencies, policy, checks, candidate and seal | lost approval, cross-repository and cross-tag approvals, absent and changed approvals on every ledger state |
| `evidence` | complete evidence | independent missing, duplicate and extra evidence gates |
| `interrupted-upload` | owned draft resumed and verified | foreign draft and changed bytes on resume |
| `resume-authorisation` | separate fresh resume authorisation bound to the original approval | missing fresh authorisation and the reused original approval |
| `mirror` | create-only mirror matches the seal | mirror collision leaves foreign bytes intact |
| `upstream-receipt` | matching verified dependency receipt | changed commit, changed digest and quarantined upstream |
| `spent-patch` | spent tag stays spent and the next patch succeeds | reuse of a spent tag and move or delete attempt |
| `final-root-check` | all root checks pass | last root check fails and the previous inventory stays intact |
| `publish-recovery` | lost publish response reconciles to one verified Release | bad download is quarantined and deployment does not advance |
| `prepublication-quarantine` | observed unique draft quarantine preserves approval alone | duplicate or absent draft IDs and fabricated quarantine evidence |
| `disabled-workflow` | disabled workflow guard fails closed before any Release or artifact effect path | a live publish or upload effect path is refused |
| `legacy-retirement` | legacy route retires after complete current qualification | retirement before qualification is refused |

For each control the verifier independently recomputes and checks:

- the remote branch and beta tag counts, annotated tag object OIDs, embedded names and peeled commits;
- every release record, Release ID, draft, prerelease and `latest=false` flag, and asset byte length and SHA-256;
- manifest, sealed bundle, bare-name `SHA256SUMS`, detached signature or bounded exception, publication receipt and
  append-only ledger state transitions through the real `scripts/release_protocol.py` validators;
- minisign verification with the local executable and the stored synthetic public key; a missing executable fails
  closed and the tests fail rather than skip;
- deployment pins, mirror bytes, dependency lock and receipt equality, final root inventory and qualification
  coverage;
- the canonical case-directory, run-index and case-identity bijection, including a mandatory cross-check of every
  retirement qualification entry against the verified canonical case evidence;
- approval bindings required by decision 0086: the exact executing operator, separate approver, repository, tag,
  commit, seal, dependency set, policy, current successful checks and time window;
- regression of the #30 joins: plugin required check categories, exact canonical `release.json` bytes in the sealed
  bundle, and canonical receipt bundle and manifest digests;
- recorded observations against a fresh read of the store, so stale, edited or reflected observations are gaps.

A control whose real gate is still pending is recorded in `PENDING_GATES`. Its result is reported as `unverified`, it
never appears in verified controls, and it cannot count toward coverage or qualification. The current synthetic run
executes an executable local gate for every control; live protected-workflow execution remains in the
offline-versus-live canary gap below.

## Legacy retirement qualification

A legacy route retires only after a complete qualification of the replacement release. The qualification record is
closed and carries:

- a bounded current-evidence window (`qualified_at`, `expires_at`, at most one hour) checked against the retirement
  time;
- the exact replacement tag, version, commit, annotated tag object, Release ID, manifest digest, bundle digest,
  receipt state and receipt digest, checked against the current ledger, remote peeled commit, tag, sealed bundle and
  verified receipt;
- one `verified` coverage entry per qualification control with the SHA-256 digest of that control's actual recorded
  case evidence, rederived independently from the canonical `cases/<scenario>/<control>/case.json` before retirement,
  and each referenced prerequisite control is independently re-verified recursively against its current store on
  every retirement attempt before retirement, without trusting a supplied or earlier cache; a rehashed or
  subsequently changed prerequisite case cannot qualify.

Legacy inventory and route fixtures are seeded once. Retirement reads those measured states independently instead of
synthesising before/after inventory or an active route. The gate proves both route documents and both inventory
snapshots: the before and after route ids and replacement match, inventory before equals inventory after and is
present, only the exact `active` to `retired` transition with `retired_at` is allowed for an accepted retirement, and
a refusal preserves the actual route and inventory state byte for byte while recording only its rejected attempt.
Missing documents never compare equal to missing documents. `complete=false`, a quarantined or retracted replacement
receipt, a stale qualification window, a wrong replacement commit or tag, a changed receipt or seal digest, a coverage
gap, an unverified prerequisite and a mismatched or moved evidence digest all stop retirement without mutating the
route or inventory.

Duplicate, extra and missing evidence controls execute independent rejection gates and payload classifications. The
extra-file proof compares the actual stored extra entry against the exact canonical expected payload set from the
inventory, shows the extra entry with its sealed and stored byte length and SHA-256, proves every expected payload is
otherwise intact, and keeps missing, changed, duplicate and extra classifications separate.

## Operator commands

The commands are explicit local operations. They never touch GitHub.

```bash
python3 scripts/release_canary.py plan --workflow-commit <40-character central workflow commit>
python3 scripts/release_canary.py simulate --store <new empty directory>
python3 scripts/release_canary.py verify --store <directory holding run.json>
```

`simulate` creates a new directory and refuses to overwrite a non-empty one. It needs local git and minisign 0.11 on
`PATH`, or `RELEASE_CANARY_MINISIGN` set to the executable. It creates an ephemeral synthetic signing key outside the
store, deletes it when the run ends, and keeps only the synthetic public key. It uses real git commits, annotated tags,
SHA-256 sums, minisign signatures and the #30 positive vectors, schemas and validators. A missing signer fails
before any store is written, and the unit tests fail on that missing prerequisite.

`verify` emits a JSON report with each case, coverage, gaps, the approved central pin, the publication gate status and
the evidence class. Exit status is zero only when all required controls verified and coverage is complete. The
qualification field is:

- `not-claimed` for a complete `synthetic-local` run, because simulation is not production canary evidence;
- `blocked` whenever any evidence gap, pending outcome or unverified control exists.

Self-asserted `operator-recorded` evidence is never eligible from this offline tool. That path stays blocked until a
trusted external verifier authenticates immutable platform records, the approved central workflow pin and the
identities. An operator-recorded run must be executed by an operator holding the separate bounded authority on
disposable public and private targets, with the real protected workflow pinned to the approved central commit. Its
restricted evidence stays outside public release assets and issues. Only an independent reviewer and the owner may
accept it.

## Integration joins and limits

- **#30 is integrated:** the canary imports the real `scripts/release_protocol.py` APIs, uses the closed schemas and
  checks grammar, inventory authority, release, canonical bundle bytes, receipt, dependency, ledger reconciliation
  and append-only transitions, and reads the positive vector documents as templates. The inventory builder bridges
  the revised #30 output interface while the newer #30 iteration is pending.
- **#31 seal** is simulated locally with real protocol and minisign checks. The join is to call the real seal
  verifier for staging, signing and exception checks instead of the local synthetic bundle builder.
- **#32 authority** is simulated locally with executable request and approval gates. The join is to replace request
  issuer, caller, callee, check and approval assertions with trusted platform evidence from the real protected
  workflow.
- **#33 promotion** is simulated locally with executable draft, mirror, recovery and quarantine gates. The join is to
  drive draft staging, resume, mirror, reconciliation and quarantine through the real promotion implementation and
  record its real remote refs and Release IDs.
- **Offline-versus-live canary gap:** every control in this document is exercised offline with synthetic local
  stores. Live disposable public and private canary runs need GitHub and publisher credentials that are unavailable
  offline, so they remain a production canary gap and are not claimed or faked here. No real job, ref, Release,
  provider, secret or GitHub write is performed by this change.
- **Production canary** remains to be run by the owner or delegate on disposable public and private repositories.
- **Publication** stays disabled. `validate_publication_preconditions` still refuses with `#31` to `#34`, and the
  workflow still fails closed before any artifact upload or Release write.
- The synthetic simulation covers the canary protocol and ledger, not the six profile build matrices or a provider
  evaluation. Those remain with their owning issues.

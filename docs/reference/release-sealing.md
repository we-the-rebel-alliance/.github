# Sealing a beta candidate

`scripts/release_seal.py` stages, independently verifies and seals one beta candidate before any tag exists. It is the
`#31` local adapter on the shared `#30` release contract. The beta tag grammar, the six release profiles, `release.json`
(`release.v1`), the sealed bundle (`sealed-bundle.v1`), staged dependency locks (`staged-dependency.v1`), the
authoritative inventory and the ledger are validated only by `scripts/release_protocol.py`. This adapter does not carry
a second grammar or schema validator.

## Uninstalled example and pending production joins

No callable staging workflow is installed in `.github/workflows/`. The safe uninstalled example lives at
`examples/release-staging.yml`; it has manual dispatch only, no `workflow_call`, no environment, no secrets, no write
permission and no key-handling path. It rejects staged and unstaged tracked changes. Authoritative expectations and
trusted central policy issuance belong to `#32`; the durable ledger, protected evidence storage, remote promotion and
draft verification belong to `#33`; disposable canaries belong to `#34`. Production must supply trusted policies listing
distinct CI authority, isolated adapter, verifier and release-signing identities and keys, plus independently signed
producer receipts and protected evidence storage. The local adapter only enforces these bindings; it does not grant
production authority.

## Independent expectations

Before verification or sealing, an independent expectations document (`beta-release-expectations/v1`) must be supplied
from outside the candidate and caller data:

```json
{
  "schema": "beta-release-expectations/v1",
  "repository": "example/plugin",
  "repository_id": 123,
  "tag": "beta-v0.0.0",
  "version": "0.0.0-beta",
  "commit": "<40-character lowercase commit OID>",
  "profile": "plugin",
  "workflow": {
    "repository": "we-the-rebel-alliance/.github",
    "path": ".github/workflows/release.yml",
    "commit": "<40-character workflow commit OID>"
  },
  "builder": {"id": "build-job"},
  "verifier_id": "independent-verifier",
  "ci": {
    "workflow": {
      "repository": "we-the-rebel-alliance/.github",
      "path": ".github/workflows/ci.yml",
      "commit": "<40-character approved CI workflow commit OID>"
    },
    "issuing_app_id": 15368,
    "run_id": 300,
    "run_attempt": 2,
    "jobs": [{"id": 9001, "name": "ci", "category": "ci"}]
  },
  "installed_test": {"run_id": 400, "attempt": 1},
  "candidate_digest": "sha256:<64 lowercase hex characters>",
  "upstream_lock": {
    "name": "release-dependencies.json",
    "bytes": 216,
    "sha256": "<64 lowercase hex characters>"
  },
  "policy_sha256": "<raw SHA-256 of policy.json>",
  "inventory_sha256": "<raw SHA-256 of inventory.json, or null>",
  "signing": {
    "disposition": "minisign",
    "exception_sha256": null
  }
}
```

The expectations pin the repository, numeric repository id, intended tag and version, exact commit, profile, candidate
build workflow, builder identity, verifier identity, an independently approved CI workflow (which may differ from the
candidate build workflow), CI issuing App ID, run id, attempt and exact job IDs, names and categories, the coordinator
allocated installed-test run id and attempt, candidate digest, upstream lock digest, policy digest, optional inventory
digest and signing disposition (with the raw SHA-256 of `security/release-exception.json` when unsigned). Unknown
fields, unknown schema versions, duplicate JSON keys, builder and verifier collisions and mismatched digests fail
closed.

## Independent producers and genuine observations

The policy (`beta-release-policy/v1`) is a closed trusted input issued by `#32` in production. It names distinct CI
authority, isolated adapter, verifier and release-signing identities and keys, the approved CI event, allowed CI
workflows separate from allowed candidate build workflows, allowed storage kinds and required checks. Shared public
keys or identities across producer roles are rejected.

Verification requires two independently signed producer receipts and actual evidence files:

- The **CI receipt** (`beta-release-ci-receipt/v1`) is signed with a detached minisign signature by a trusted CI
  authority. It binds the approved repository, repository id, commit, event, independently approved CI workflow,
  issuing App ID, run id, run attempt and exact approved job IDs, names and categories, requires `read_only: true` and
  a UTC observation time, and every job conclusion must be success. A local rehash is never accepted as CI success and
  a matching job name alone is insufficient.
- The **installed-test evidence** (`beta-release-installed-test-evidence/v1`) is signed with a detached minisign
  signature by a trusted isolated adapter whose identity and configured digest match the policy. Its provenance must be
  `kind: isolated-installed-test`, `isolated: true` and `synthetic: false`; static-fixture or synthetic proofs are
  rejected and cannot be promoted. It binds the same candidate identity, digests, expectations, policy and upstream
  lock, the coordinator allocated installed-test run id and attempt, tools, reviewed checks with observed process exit
  codes (a successful conclusion requires exit code 0), per-check evidence file names, and stored evidence entries with
  allowed storage kind and locator. The adapter observes real isolated installed tests outside the verifier.

Freshness and supersession are the responsibility of the protected `#32`/`#33` source: it allocates a fresh
coordinator run id and attempt in the authoritative expectations for every installed-test run, reissues expectations
and acceptance only for the current allocation, and refuses stale approvals or receipts. The local adapter enforces
that the signed adapter receipt matches the current allocated run id and attempt, so an earlier successful receipt for
the same candidate bytes is rejected as superseded after a rerun.

The verifier never runs candidate code, package scripts, caller scripts or a caller-supplied verification command. It
only validates the detached producer receipts, rehashes the actual evidence files against the signed receipt digests,
combines the observed CI and installed-test checks, and writes a signed observation record
(`beta-release-observations/v1`) and signed `verification.json` bound to the expectations, policy, candidate digest and
manifest digest, receipt and signature digests, tools, per-check results and evidence metadata. Each required check must
come from the genuine producer source: `ci` category checks from the CI receipt and other required checks from the
isolated installed-test evidence. Missing, failed, inconsistent or unsupported observations are refused.

The complete persisted verification package contains `ci-receipt.json` and its `.minisig`, `installed-evidence.json`
and its `.minisig`, `observations.json` and its `.minisig`, `verification.json` and its `.minisig`, and the actual
`evidence/` files. It is written atomically as one directory.

## Protected sealing and checking

`seal` requires the candidate directory, expectations, verification package directory, trusted policy, current exact
upstream dependency lock when one is expected, and optional inventory, plus complete minisign key configuration or a
reviewed `release-exception.json` as the expectations require. It rehashes all evidence files, revalidates every
producer and verifier signature and binding, requires the current lock bytes and candidate lock copy to match,
validates the shared release contract and inventory, and writes the exact canonical `release.json` bytes, canonical
sorted LF `SHA256SUMS` covering payloads plus `release.json`, and the detached `SHA256SUMS.minisig` or copied exception.

The seal output is one complete staged directory published atomically: `bundle/` with the sealed files, `seal.json`
(`beta-release-seal/v1`) with the expectations snapshot, CI receipt and signature digests, installed evidence and
signature digests, observations and signature digests, verification and signature digests, evidence bundle digest,
policy, inventory and exception digests, nested `sealed-bundle.v1` and bundle digest, and `verification/` containing
the exact copied verification package. Before publishing, sealing revalidates the copied package and compares its
actual copied verification, observations and evidence digests with the original verified inputs. Atomic publication
uses no-replace rename only; it has no racy fallback, propagates collisions without replacing or unlinking competing
records, and fails closed when the atomic no-replace API is unavailable.

`check` requires the staged directory, actual candidate directory, expectations, trusted policy, current exact
dependency lock, externally required trusted bundle digest (`--bundle-digest`), and optional inventory or reviewed
exception file. It revalidates the complete staged layout, all producer and verifier signatures, actual persisted and
copied file and evidence digests, candidate-bound metadata (repository, tag, version, commit, profile, workflow,
version source, build provenance and toolchain, notes, targets, files, images, dependencies, SBOM and pack digest)
against the authenticated candidate, sealed payloads against that candidate on both signed and exception paths,
canonical sorted LF `SHA256SUMS`, detached signature or exception bytes and policy deadline, policy, inventory and
exception digests, and the current lock. The manifest and seal record are never accepted as self-asserted proof.

## Immutable verified snapshot

`scripts/release_seal.py` exposes a library snapshot for protected consumers such as the `#33` promotion adapter. It
is the only supported way to pass sealed bytes from this adapter without reopening caller-visible paths:

```python
verify_staged_snapshot(
    *,
    staged_dir,
    candidate_dir,
    expectations,
    policy,
    bundle_digest,
    dependency_lock="",
    inventory="",
    exception="",
) -> VerifiedStagedSnapshot
```

The call captures the staged directory through no-follow directory descriptors into immutable `bytes`. It refuses
symlinks, non-regular entries, unsafe names, short reads and observed changes to file or directory identity, size or
change times. This walk cannot detect every concurrent write or provide a single filesystem transaction. Use
immutable staging storage. The verifier writes the captured bytes to a private temporary directory and applies the same full
staged release validation that `check_bundle` uses, including every producer and verifier signature, evidence file,
canonical `SHA256SUMS`, bundle, manifest, candidate binding, policy, inventory, lock and exception rule. The private
copy is read back and must equal the captured bytes before it is removed. The returned snapshot is built from the
captured verified bytes, and the original staged path is never reopened after capture. Replacing, deleting or linking
that path after capture, or mutating the private copy after validation, cannot change the snapshot. The protected
publisher must call `verify_staged_snapshot` itself with independently trusted inputs. A caller can construct a
`VerifiedStagedSnapshot` value, so its type alone proves nothing about the bytes.

The snapshot accepts no caller clock, date, public key, verifier or trust override. It uses the current UTC date
internally for exception deadlines, and the supplied trusted policy is the only source of keys and trust. The snapshot
contains no source path, temporary path or clock value. Its fields are:

- `staged_files`: read-only mapping from staged relative path to exact verified bytes.
- `bundle_files`: read-only mapping from bare bundle file name to exact verified bytes, ready for `#33`.
- `verification_files`: read-only mapping from verification package relative path, including `evidence/`, to exact
  verified bytes.
- `seal_bytes` and `seal_record_bytes`: the exact verified `seal.json` bytes.
- `release_bytes`: the exact verified canonical `release.json` bytes.
- `seal_record`, `sealed_bundle`, `release`, `package` and `verification_identity`: fresh deep copies parsed from
  immutable verified bytes. Mutating a returned copy cannot alter the snapshot.
- `canonical_sealed_bundle_bytes`: the canonical UTF-8 JSON bytes of the validated `sealed-bundle.v1` record.
- `seal_record_digest`: `sha256:` plus the SHA-256 of `canonical_sealed_bundle_bytes`, equal to the `#32` approval
  `seal_record_digest` computed by `release_authority.digest_json` over the validated sealed bundle.
- `bundle_digest` and `release_manifest_sha256`: the canonical bundle digest and manifest SHA-256.
- `policy_sha256`, `expectations_sha256`, `candidate_manifest_sha256`, `inventory_sha256` and `exception_sha256`: the
  verified independent digests, with `null` where the seal records no inventory or exception.
- `evidence_digest` and `verification_file_digests`: the verified package evidence digest and per-file digests.
- `verification_identity`: the signed verification identity fields, file digests and evidence metadata.

The object is frozen, its mappings are read-only and every value is immutable bytes or text; JSON accessors return
fresh dictionaries. A protected adapter builds a `#33` promotion request only from these verified bytes and records,
never from a worker-supplied path, and must require an externally approved `bundle_digest` for every fresh decision.
Workers receive no parser, clock, key, policy path or trust override from the snapshot.

The existing `check` CLI and `check_bundle` function retain their previous path-based behaviour and `--today` option for
local checks. The snapshot does not create approvals, tags, releases or publication receipts, does not activate any
workflow, and does not fetch remote GitHub evidence. The reviewed exception file remains an external trusted input;
the snapshot exposes its verified digest but does not return a copy of its bytes.

## Test prerequisite

The release seal tests require the established `minisign` 0.11 binary and do not skip signing cases when it is
missing. Continuous integration installs the pinned `minisign_0.11-1_amd64.deb` prerequisite with its pinned SHA-256
before running the suite. Tests generate ephemeral synthetic key pairs only in temporary directories; no repository
secret, live key, credential, network service, provider account or GitHub workflow is used.

## Limits and pending interfaces

- This work performs no tag, approval, publication, Release upload, registry call, remote execution or live workflow
  run. The shared release workflow keeps its publication guard until `.github` issues `#31` to `#34` are complete.
  The immutable snapshot is the `#31` join point for `#33`; no protected adapter or workflow wiring is installed here.
- Authoritative expectations issuance, trusted central policy and inventory assembly, exact caller and callee identity,
  checks and approvals belong to `.github` issue `#32`. In production, that trusted policy must name the real CI
  authority, isolated adapter and evidence storage.
- Recoverable promotion, the durable ledger, dependency receipt matching, remote draft verification, quarantine and
  protected production evidence storage belong to `.github` issue `#33`.
- Disposable public and private canaries belong to `.github` issue `#34`. The uninstalled example must not be copied
  into `.github/workflows` until those joins exist.
- The coordinator joins the latest `#30` preliminary protocol snapshots without changing this branch parent. Local
  checks were exercised against the base and read-only `201a1d4`, `c2aecd7`, `4358544` and `8718d64` snapshots
  where applicable.

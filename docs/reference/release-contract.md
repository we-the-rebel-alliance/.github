# The release contract

`scripts/release_protocol.py` is the shared validator for the beta release line. It also embeds byte for byte in
`.github/workflows/reusable-release.yml` so the protected workflow runs the reviewed copy. Because actionlint
shellcheck stalls on one oversized shell heredoc and a GitHub run step is capped at 21,000 characters, the workflow
truncates a trusted `RUNNER_TEMP` file once and appends the validator in ordered, bounded chunks of at most 6,500 run
bytes each. `scripts/check.py` fails when any chunk is out of order, lacks the truncation step, exceeds the bound,
runs after the gate, or when the reassembled chunks differ from `scripts/release_protocol.py`.

The closed schemas are in `scripts/release-contract/`:

- `release.schema.json` (`release.v1`) for `release.json`
- `profile.schema.json` (`release-profile.v1`) for the six canonical profile policies
- `inventory.schema.json` (`release-inventory.v1`) for the authoritative repository inventory
- `staged-dependency.schema.json` (`staged-dependency.v1`) for dependency locks
- `bundle.schema.json` (`sealed-bundle.v1`) for sealed bundles
- `receipt.schema.json` (`publication-receipt.v1`) for publication receipts
- `ledger.schema.json` (`release-ledger.v1`) for the durable per-repository ledger

Every schema is closed with `additionalProperties: false`, rejects unknown schema versions and unknown fields, and
is checked by the shared positive and negative vectors in `scripts/release-contract/vectors/positive.json` and
`negative.json`. Exported `pattern` constraints use ECMA-262 start anchoring plus a negative any-character
lookahead, `^(?:...)(?![\s\S])`, so standard JSON Schema consumers reject longer strings and trailing newlines;
the tests verify the schemas with an independent JSON Schema evaluator. The vectors are synthetic public examples.
They are not evidence of a live release or of a check run on GitHub.

## Beta tag and version grammar

A beta tag is exactly `beta-v0.0.N` and its manifest version is exactly `0.0.N-beta`, where `N` is ASCII `0` or
`[1-9][0-9]*`. The full strings are matched, so leading zeros (`beta-v0.0.00`, `0.0.01-beta`), Unicode digits, tag
aliases such as `v0.0.9-beta`, trailing spaces and mismatched patches are rejected. Ordering is numeric, so patch 10
follows patch 9.

`version_source.file` in both the release manifest and the authoritative inventory must be a raw non-empty portable
relative path. It is checked before any path normalisation, so forward-slash separated segments must be non-empty and
must not be `.` or `..`, and the raw string must have no leading slash, Windows drive prefix, backslash or control
character. Ambiguous forms such as `./package.json`, `a//b`, `.` and `a/` are rejected in the validator, the canonical
schemas and the shared readers rather than being normalised.

The protocol gate reads the canonical version source (`package.json`, `Cargo.toml`, `VERSION` or an explicit
`--manifest-file` and `--version-field`), rejects contradictory version sources, verifies the annotated tag object,
its embedded tag name, the peeled commit, the default-branch ancestry and, for a new tag, the exact approved
default-branch tip. A resumed tag verifies its original approved target even after the default branch has advanced.

Every repository field in every schema uses canonical lowercase GitHub `owner/repo` grammar. The owner contains
lowercase letters or digits with single internal hyphens and cannot start or end with a hyphen; the repository
contains lowercase letters, digits, dots, underscores or hyphens. Uppercase case aliases such as `EXAMPLE/PLUGIN`
are rejected rather than normalised, and path components `.` and `..` are rejected in both segments, while
`we-the-rebel-alliance/.github` remains valid. Uniqueness, self-dependency, receipt matching, dependency-lock
bijection and special-profile repository rules all compare these exact canonical names.

## The six profiles

| Profile | Required artefact roles | Per-target requirement | Required independent check categories | CycloneDX SBOM |
|---|---|---|---|---|
| `contract` | `schema`, `vectors`, `acceptance`, `rejection` | `schema`, `vectors` | `ci`, `consumer-acceptance`, `consumer-rejection` | not required by default |
| `plugin` | `tarball`, `conformance`, `coverage`, `evaluation` | `tarball` | `ci`, `plugin-conformance`, `plugin-install` | not required by default |
| `service` | `sbom` | `binary` or `image` | `ci`, `api-wire`, `migration`, `config`, `health`, `upgrade`, `rollback` | required |
| `platform` | `package`, `compatibility`, `provenance`, `sbom` | `package` | `ci`, `compatibility-matrix`, `host-engine-sdk-pins`, `install`, `upgrade`, `optional-service-degradation`, `rollback` | required |
| `app` | `installer`, `signature`, `sbom` | `installer`, `signature` | `ci`, `host-matrix`, `install-smoke`, `update-smoke` | required |
| `tool` | `sbom` | `binary` or `package` | `ci`, `usage`, `clean-install-run` | required |

The common release manifest requires `release.v1`, repository, tag, version, commit, profile, beta channel, pinned
workflow repository, path and commit, canonical version source, build toolchain and provenance, signing
disposition, notes with features, fixes, breaks and migration, successful candidate-check evidence, exact targets,
payload files with bare names, byte lengths and SHA-256 digests, images, dependencies, SBOM metadata and, for a
plugin, a pack digest. Each check evidence entry carries one category, so a single test result cannot stand in for
two required checks; the profile policy independently requires every category listed above, in addition to any
repository inventory check. A plugin needs `conformance.json`; native assets need a provenance artefact. A `sbom`
file must end in `.cdx.json`, its metadata must match the declared shipped dependencies, and `validate_cyclonedx`
requires `bomFormat`, `specVersion`, `version` and `components`, plus a valid CycloneDX `type`, `name` and `version`
on every component, and checks the components against those dependencies.

Two repositories have additional guards from the approved profile policy. `we-the-rebel-alliance/plugin-contract`
must use the `contract` profile and include an installable `.tgz` tarball, a standalone conformance module (`.mjs`,
`.js` or `.cjs`) and schema bundle, plus an independent `packed-exports` check. `we-the-rebel-alliance/plugin-template`
must use the `plugin` profile and include template `generator` evidence plus an independent `template-generator`
end-to-end check.

There are no caller-provided weaker profile records. `validate_profile_record` accepts only the exact canonical
record for the named profile. File names must be unique bare ASCII names without path separators or leading
options; reserved seal names (`release.json`, `SHA256SUMS`, `SHA256SUMS.minisig`) are rejected in the manifest and
post-seal approval, receipt, tag and ledger files are rejected in a sealed bundle.

## Authoritative inventory

`inventory.schema.json` is the interface the protected workflow uses for central policy. Each entry records the
repository, owner, disposition (`releasing`, `infrastructure`, `docs-deploy`, `frozen-legacy` or `deferred`),
profile, canonical version file and field, exact targets, exact approved `outputs`, required checks with name,
issuer and category, trusted issuers, required images with digests, repository dependencies and mirror policy. An
archived flag is not a disposition and is rejected as an unknown field.

Each approved output is an exact `{name, role, target}` record. The release manifest must carry that exact file
set with matching roles and targets: missing approved files, undeclared extra payloads and role or target changes
are rejected. The comparison is keyed by exact name and does not assume one file per role or one role per file, so
uneven mappings such as multiple files sharing a role are supported. Approved target coverage includes both
approved output targets and approved image targets, so multiple image-only service targets with shared SBOM and
documentation outputs are describable. The release manifest images must match the inventory's required images by
exact `(target, name, digest)` join. `validate_release` with an inventory also rejects a repository that is not
`releasing`, a weaker or different caller profile, missing or extra targets, a contradictory version source, an
untrusted issuer, a missing required check, and a missing or mismatched image digest. The central policy must come
from the protected workflow's pinned inventory, never from caller-supplied identity or policy fields.

## Staged dependencies, sealed bundles and receipts

A staged dependency lock records repository, exact commit, intended tag and version, `release.json` SHA-256 and
assets by bare name, byte length and SHA-256. `release.json` excludes itself, the sums, any signature and all future
approval or publication receipts. `SHA256SUMS` covers the payloads plus the final manifest.

A sealed bundle lists all final files in sorted order, requires `release.json` and `SHA256SUMS`, requires
`SHA256SUMS.minisig` for a signed bundle, and accepts a reviewed, unexpired per-repository exception otherwise.
`bundle_digest` is the SHA-256 of the canonical sorted JSON list of every final file name, byte length and digest.
`release.json` is bound by its exact canonical UTF-8 bytes, including one final newline, with sorted keys, compact
separators and ASCII escapes. Release-to-bundle validation recomputes those bytes and requires the bundle's
`release.json` entry length and SHA-256 and its `release_manifest_sha256` to match, and requires the sealed payload
name, byte length and digest metadata to match the manifest exactly. Post-seal approval, receipt, tag and ledger
files are rejected.

A publication receipt binds the repository, tag, version, commit, profile, annotated tag object, non-draft
prerelease with `latest=false`, manifest digest, bundle digest and remote asset IDs, byte lengths and digests. Its
`bundle_digest` is always checked against the canonical sorted list of its own assets, even without an external
bundle.

`validate_dependency_receipts` requires a strict bijection between staged dependency locks and publication
receipts. A repository has one version line at a time: exactly one canonical staged dependency lock and exactly one
matching verified, unretracted full receipt per upstream release repository. One upstream release may carry
multiple deliverables or members; they are listed as distinct assets in that single lock and single receipt with
exact distinct bare names, byte lengths and SHA-256 digests, never as two ambiguous receipts for the same repository
and tag. Consumers match repository, tag, version, commit, manifest digest and the exact complete asset set, and
reject duplicate dependency locks, duplicate receipts, extra receipts with no lock, missing receipts, and split or
partial member sets. Only verified receipts are pin-eligible.

## Ledger and immutable order

The ledger starts at patch 0 and records contiguous numeric patches, exact tag and version, source commit,
annotated tag object, state, Release ID, the approved complete `bundle_digest` and an `evidence` record of
`approval_digest` plus nullable append-only `publication_receipt_digest` and `verification_digest`. Every allocated
entry requires a 64-character `bundle_digest`; the digest must be unique across the whole ledger and is immutable on
every transition, enforced by standalone ledger validation as well as transitions, independently of `plan_tag`.
Every allocated entry also requires the immutable original `approval_digest` at append, on every state (`tagged`,
`staged`, `abandoned`, `published`, `verified` and `quarantined`); no ledger entry may carry a null approval. A
fresh resume authorisation is separate external evidence and never overwrites the original approval digest;
`plan_tag` does not modify the ledger and returns the original approval digest on resume. Pre-tag discarded
attempts remain in `discarded_attempts` without an entry, bundle digest or approval. These are digest references to
external records: the sealed bundle, `release.json`, sums and signature contain no ledger fields, so the connection
adds no circular reference. Every remote beta tag must reconcile with a ledger entry: malformed, unrecorded,
absent, moved, lightweight, out-of-order and skipped patches fail. Patch gaps are checked by walking the contiguous
prefix, so a malformed very large gap is rejected without allocating a range up to that value. More than one
unresolved tag fails, and an unresolved tag may only be the last entry. Non-null Release IDs must be unique across
the ledger.

Standalone ledger validation enforces evidence location, chronology and dependencies. `tagged`, `staged` and
`abandoned` entries have no Release ID and carry no publication receipt or verification evidence. A `published`
entry has a Release ID and carries neither receipt nor verification evidence; a `verified` entry has a Release ID
and requires both the publication receipt and verification digests. `verification_digest` requires
`publication_receipt_digest` and a Release ID. A `quarantined` entry requires a unique observed Release ID and
carries either both receipt and verification evidence or neither. Prepublication quarantine is allowed from
`tagged` or `staged` only when an observed unique draft `release_id` establishes ownership; it preserves evidence
exactly (the immutable approval alone), adds no publication or verification evidence and implies no publication. An
absent or duplicate draft ID is rejected, and fabricating publication or verification evidence is rejected.
Postpublication quarantine follows `published`, `verified` or `quarantined` and preserves the existing evidence
exactly. Abandonment follows only `tagged`, `staged` or `abandoned` and preserves existing evidence. An appended
entry starts `tagged` with its required immutable original `approval_digest`, no Release ID, no publication or
verification evidence and a unique seal digest.

A failed pre-tag build is recorded only in `discarded_attempts` and consumes no number. A created tag, including an
abandoned one without a Release, consumes its patch permanently. `plan_tag` distinguishes resuming an existing
approved tag from allocating the next numeric patch, and both paths require the exact sealed bundle for the tag,
version and commit target. The sealed bundle is validated, must match the ledger repository and approved target,
and its `bundle_digest` is returned by `plan_tag` and stored on the allocated entry. A resume additionally requires
the sealed `bundle_digest` to equal the immutable digest recorded on the approved ledger entry. A new tag requires
`commit == approved_commit == default_tip`, no unresolved ledger entry and an unused bundle digest. A resume
requires `commit == approved_commit ==` the original ledger commit and the matching remote tag object, while the
default tip may have advanced; the protocol gate separately checks ancestry of the approved original target.
`plan_tag` also refuses reuse of a spent patch.

`validate_ledger_transition` keeps earlier entries, immutable fields (including `bundle_digest`), Release IDs,
append-only evidence digests and discarded attempts append-only. A transition may append exactly one new patch
only when the prior prefix is fully resolved and unchanged, and the appended entry must start in the exact initial
state `tagged` with no Release ID and no later evidence references. Mixed append and state rewrite, multiple
appends at once, unresolved prefix appends, state rewrites of more than one existing entry, illegal state
transitions and removal of entries or attempts are rejected.

## Promotion engine

`scripts/release_promote.py` owns the recoverable remote promotion boundary for `#33`. It uses the shared ledger and
validators above for every state change and remote ref check:

- `PromotionStore` and `RepositoryLedger` keep one durable per-repository `flock` lock, a hash-chained append-only
  transition ledger and a compare-and-set revision. Every transition validates the before and after ledger with
  `validate_ledger` and `validate_ledger_transition`, and every remote tag reconciliation calls `reconcile_ledger`.
  A missing, moved, malformed, lightweight, unrecorded or out-of-order beta ref stops promotion. A head pointer
  detects truncated transition history.
- `GitHubClient` is the production GitHub REST client and takes an injected `HttpTransport`. The production
  `UrllibTransport` is never used by tests, which exercise the client through synthetic in-memory HTTP. The client
  has no delete or overwrite operation. It lists every page of refs, releases and assets, creates an annotated tag
  only for the next numeric patch, creates one owned draft, and publishes it once with `draft=false`,
  `prerelease=true` and `make_latest=false`.
- `ReleasePromoter` verifies the sealed bytes, release manifest, `SHA256SUMS` and detached signature or reviewed
  exception locally before any mutation. It reconciles an interrupted tag ref, asset upload or publish response from
  remote IDs and digests instead of repeating the mutation, records the expected tag object OID before writing a tag
  ref, and never adopts an unrecorded annotated tag or a draft whose creation response had no recorded release ID.
  It checks the expected publisher identity from the authority grant on release authors and asset uploaders, uploads
  only missing assets, and downloads and verifies the complete draft before publication and the non-draft release
  again afterwards. A retry revalidates an existing verified staged receipt in place without regenerating its
  timestamp or digest, and requires current approval matching the original authorisation. The complete recorded
  asset ID set is authoritative: before issuing or reusing any receipt, the exact downloaded asset identity set must
  equal the complete recorded history, so a replaced, missing, extra or reassigned ID, or competing asset history,
  quarantines the draft and retains the original receipt and records for investigation rather than uploading a
  replacement or publishing. Publication requires a durable `publish_intent` recorded before the
  mutation, bound to the current approval grant, the verified staged receipt digest, the Release ID and the exact
  publish payload; recovery without a unique matching intent is rejected. Live verification requires the GitHub
  `immutable` flag, exact staged and live asset IDs, digests and sizes, `prerelease=true`, `draft=false`, and confirms
  the release is not returned by the real `releases/latest` endpoint instead of trusting echoed response fields.
  Each verified draft and live release writes an immutable staged or publication receipt. Any mismatch quarantines
  the tag or release in the ledger and stops dependants; the original tag, draft or release is never moved, deleted
  or overwritten. Proven incompatible tag objects, including annotated tags targeting trees or nested tags, are
  propagated through reconciliation so verified receipts are revoked, and restoring the old ref cannot resurrect a
  quarantined receipt; transport or API outages do not count as confirmed drift. A created tag stays spent, and a
  published fault requires a new approved patch. `StorePrerequisiteProvider` requires an injected GitHub client to
  reconcile dependency tag drift plus the verified Release's current state, fields and assets before dependent use;
  tag refs alone are insufficient. Dependency observations are acquired while holding the dependency ledger lock,
  serialised with concurrent upstream promotion so stale refs or release reads cannot revoke a newly verified
  receipt. Public dependency reconciliation refuses precomputed remote refs and requires fresh ref and Release
  observers inside the ordered locks; confirmed tag drift is evaluated and revoked before the Release observation,
  so a later Release read failure cannot discard confirmed drift. The public `PromotionStore.verified_receipt`
  lookup also requires fresh observations and reconciliation under those locks instead of returning a local receipt
  directly. Release observers must return a typed `ReleaseObservation` (`intact`, `drift` or `inconclusive`); `None`
  or untyped results never authenticate or revoke. Before annotated tag objects are fetched, observed tag ref heads
  are checked against expected ledger refs using explicit per-ref outcomes; known drift is preserved even alongside
  malformed, duplicate/ambiguous or unrelated failing refs, and unresolved expected refs are never represented as
  deleted or revoked while confirmed drift still quarantines its own tag. Injected prerequisite ref providers are
  structurally validated so `None` or partial ref objects become inconclusive outcomes instead of missing or
  non-annotated drift. Typed observations must include an explicit validated outcome and matching observed ref for
  the requested target; missing outcomes, empty outcomes/ref lists or inconsistent observed refs stop uncertain
  without revocation or authentication. Annotated remote refs require a complete non-empty embedded tag name;
  injected annotated refs with valid IDs but missing/null names are malformed/inconclusive, never confirmed drift.
  Consistency of every typed outcome against its matching, duplicate, malformed or absent remote refs is checked
  before any irreversible write: contradictory drift against an intact matching ref, duplicate target refs or a
  malformed target ref do not revoke. Named valid target-ref evidence that independently differs from the ledger
  proves drift and quarantines that target even alongside unrelated nameless or malformed entries in any order;
  unrelated malformed data never authenticates a receipt or proves target deletion, and absence of target evidence
  is ambiguous when the observation is malformed, incomplete or contains duplicate unrelated refs (while clean
  explicit absence drift still conforms). Genuine live drift evidence preserves only the actually observed ref head
  fields (`name`, `object_type`, `object_id`) when the object was not verified, never invented `tag_name` or
  `peeled_commit` values; embedded/peeled drift records use only values verified from the fetched tag object. Moved
  heads differing from the expected tag object prove drift regardless of reported object type, while any partial
  head whose SHA still matches the expected annotated tag object, reported as tag, commit, tree or blob, is
  contradictory and cannot prove drift. Full refs claiming the same expected tag-object SHA with a non-tag type or
  unverified contradictory embedded/peeled fields are likewise inconclusive; only a genuinely different named head
  or metadata whose provenance comes from an independent fetched tag-object observation establishes revocation.
  That provenance is carried separately from provider-supplied ref fields; untrusted prerequisite providers cannot
  forge `verified_object` or provenance markers inside ref dicts to revoke same-SHA claims. Independent tags with
  validated proven named drift reconcile without revoking inconsistent or duplicate-unrelated tags. Every
  independently
  confirmed tag drift is reconciled in one pass with fresh persisted quarantine evidence, including already
  quarantined tags, in either ledger order, so an earlier quarantine cannot repeatedly mask later confirmed drift.
  Expected tag objects are hydrated before
  unrelated refs so a moved, missing or non-annotated expected ref or embedded-name/peeled-commit drift is revoked
  without an unrelated tag-object failure masking it; duplicate expected refs stay ambiguous, tag-object GET
  responses must match the requested SHA, and a Release GET by ID returning another Release ID is
  malformed/inconclusive rather than proven drift. Returned asset observations are fully type/state/uploader
  validated before any extra-set quarantine, recorded asset IDs are compared before any asset download so
  same-size/same-digest/same-uploader replacements quarantine without first downloading, all observed identity
  metadata is compared before any asset download, and confirmed byte drift or inconclusive download failures are
  ordered so earlier inconclusive failures do not mask known later drift. Promotions and dependency reconciliations
  acquire
  an ordered store-wide promotion lock before any per-repository ledger lock and reconcile dependencies one at a
  time, so dependency lock ordering cannot invert or deadlock. Successful API responses for repository identity,
  tag refs, tag objects, Release listings, Release/latest objects and Release assets are type- and
  completeness-checked on read; malformed or partial successful responses raise inconclusive observations that
  cannot be mistaken for confirmed ID, field, asset or tag drift and never trigger revocation or quarantine.
  Verified
  dependency Releases that are missing, reverted to draft, changed in fields/author or have missing, extra, moved,
  uploader-changed or byte-changed assets are confirmed drift and quarantine the upstream receipt; transient or
  ambiguous 404 observations stay uncertain without revocation. Release bytes use the shared canonical UTF-8
  JSON with a final newline, and ledger transitions follow the shared validator rules. Every allocation and resume
  passes the sealed bundle to `plan_tag` and stores its immutable unique `bundle_digest`. Every ledger entry carries
  the original `approval_digest` at append and across transitions; fresh stage or publish approvals remain separate
  and never overwrite it. The `publication_receipt_digest` and `verification_digest` pair is written only on the
  `published` to `verified` transition after live verification, points at immutable receipt and verification
  records, and both digests plus the approval and bundle digests are recomputed on reread and recovery. Draft
  quarantine carries only the observed unique draft Release ID and preserves the approval evidence exactly.
  Abandonment and quarantine preserve evidence unchanged. Durable publication intent is reconciled before local
  bundle, prerequisite or new authority checks: a published Release from a lost response is verified or quarantined
  from its stored intent evidence without new authority, and stale checks cannot abandon or strand a draft or live
  Release. Durable live recovery requires the observed GitHub `published_at` timestamp and binds expiry checks to
  that publication date, including the inclusive expiry boundary, never to a retry request date or the earlier
  pre-authorised intent validation date; missing or invalid publication time stays uncertain, while new publication
  effects still require current authority and expiry. After reconciling, a stale or mismatched caller commit or
  bundle is refused separately rather than returned as recovery success or conflated with recovery outcomes, and
  draft prepublish retries remain non-repeating. A lone 404 is never proof of absence: confirmed missing releases
  require corroboration by a complete paginated release listing before quarantine, while ambiguous 404s, failed or
  incomplete pagination, and transient reads remain uncertain and cannot return stale verified evidence until
  reconciled. Previously verified releases reconcile confirmed missing releases, reverted drafts and remote drift
  regardless of stale retry data, preserve durable evidence, and treat transport or rate-limit errors as transient
  and uncertain API errors as non-revoking failures. Before a missing Release may be confirmed from a 404, the
  authenticated repository response must prove the expected durable repository identity and effective push
  permission, because draft Releases can otherwise be invisible while a listing silently omits them; without that
  proof or complete pagination, absence remains uncertain. GitHub 403 rate-limit responses are transient and never
  revoke verified evidence without proof of drift.
- `load_bundle_directory` and `workflow_request` are the eventual workflow adapter from a sealed bundle JSON and its
  immutable artifact directory. No workflow invokes this adapter yet, and no release trigger has been added.

The protected `#31` seal must supply the `sealed-bundle.v1` document, exact immutable bytes and a trusted minisign
verifier (or an unexpired reviewed exception carried by the bundle). The protected `#32` verifier must supply an
`AuthorityGrant` from server-side evidence at the `tag`, `stage` and `publish` phases, including the expected
`PublisherIdentity` (GitHub user id and login) of the release publisher. `FailClosedAuthority` refuses until that
verifier is integrated. Repository dependency receipts are checked with `validate_dependency_receipts`, and
dependent use reconciles remote refs to revoke receipts on confirmed tag drift; the final inventory, trusted
publisher identity map and trusted receipt provider join remains with `#31`, `#32` and `#34`.

## Disabled until verified

Publication is disabled in this change. `GATE_IMPLEMENTATION` marks `#31` (sealed candidate, immutable storage and
signature verification), `#32` (trusted promotion identity, exact checks and approval), `#33` (recoverable
promotion and remote draft verification) and `#34` (disposable public and private canaries) as incomplete.
`validate_publication_preconditions` and the workflow's `publication` subcommand fail closed with those gate names.
The `#31` staging adapter validates every release, bundle, dependency lock, profile, SBOM and inventory document
with this shared validator, and its uninstalled example stays outside `.github/workflows`; see
[sealing a beta candidate](release-sealing.md). The promotion engine has offline tests. The workflow continues
to refuse publication until all four gates pass together.

The disabled beta workflow contains one read-only `guard` job with `contents: read` only. It declares no secrets,
no publish job, no write scope, no signing or cleanup, no `gh release` commands and no artifact upload or download.
It validates the beta protocol and then explicitly fails at the final `publication` step before any upload or
publication effect. `scripts/check.py` and its tests reject any publishing job, write permission, secret access,
artifact action, release command or step after the disabled gate. The historical plugin and service release
workflows are untouched.

### Handoff to #31 to #34

- `#31` seal must validate the exact complete bundle and write its unique `bundle_digest` once to the protected
  ledger and journal; the sealed release payload never includes ledger, approval or receipt fields. Standalone
  ledger validation rejects a duplicate seal digest even before `plan_tag` runs.
- `#32` approval binds the repository, tag, commit and approved `bundle_digest`; the immutable original
  `approval_digest` is required at append on every allocated entry and never overwritten. Fresh resume
  authorisation is separate evidence and does not replace it. `plan_tag` requires that trusted seal for both
  allocation and resume and returns the original approval digest on resume.
- `#33` promotion fails on missing, changed or cross-approved seals, links `publication_receipt_digest` and
  `verification_digest` together when moving `published` to `verified`, preserves evidence exactly on quarantine or
  abandonment, and permits `tagged`/`staged` to `quarantined` only with an observed unique draft `release_id`,
  approval preserved alone and no publication or verification evidence. Absent or duplicate draft IDs and
  fabricated evidence are refused, and every existing entry remains immutable.
- `#34` canaries must cover missing and changed seals, duplicate seal digests, cross-repository and cross-tag
  approvals, absent or changed approvals on every state, truthful prepublication draft quarantine preserving
  approval alone, duplicate or absent draft IDs, fabricated quarantine evidence, separate fresh resume
  authorisation, and prove that no disabled workflow path can create a Release or upload an artifact.

These are static fail-closed boundaries; no live workflow, GitHub API check, registry lookup, signature
verification, seal or canary has been run in this repository. The validator takes inventory, remote refs, sealed
bundles and registry evidence as inputs supplied by the protected gate. It does not fetch remote state, verify a
minisign key or implement the separate `#31` to `#34` work.

The offline canary plan, synthetic local stores and independent recorded-evidence verifier for `#34` are documented
in [the release canary](../development/release-canary.md). They never enable publication.

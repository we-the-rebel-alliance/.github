# Recoverable release promotion

`scripts/release_promote.py` is the recoverable promotion boundary for issue `#33`. It uses the shared ledger,
validators and publication gates in `scripts/release_protocol.py` without changing them. The module is a library
only: it has no command line entry point, and no workflow is activated by this change.

The protected adapter above `#31`, `#32` and `#33` is the only production caller. That adapter supplies the
verified sealed bundle snapshot, the trusted repository identity, an `AuthorityVerifier`, the trusted store and
clock, and the protected promotion context. Workers cannot choose an authority identity, phase, scope, policy,
endpoint or date through the public promotion entry points.

## Split allocation and existing-tag promotion

The tag boundary is explicit:

- `ReleasePromoter.allocate(request)` is allocator-only. It verifies the sealed candidate, reconciles remote refs,
  checks fresh prerequisites and fresh `tag` authority, allocates or recovers one annotated tag, writes the
  immutable `tagged` ledger entry and stops. It never creates a draft Release, uploads an asset or publishes a
  Release. It returns an `AllocationResult` with the tag object, state, action, revision and the exact persisted
  `release_tag_authorization` record.
- `ReleasePromoter.promote(request)` is existing-tag promotion. It requires an allocated ledger entry (or may
  reconcile a durable tag intent to the existing tag entry without new authority), then obtains fresh `stage` and
  `publish` decisions inside the active protected tag job. It refuses to allocate a new tag. It returns a
  `PromotionResult` only after draft verification, publication and live verification, or after authority-free
  publication recovery.

`tag` maps to the `#32` approval phase. `stage` and `publish` map to fresh `#32` promotion decisions. The phase is
chosen by the called method and is never taken from `PromotionRequest`, caller JSON or the authorization context.
Both public methods accept only the validated `PromotionRequest`.

## Authority grant

`AuthorityVerifier.authorize(request, phase, context)` must return an `AuthorityGrant` carrying all of the
following fields:

- `operator`, `approval_id`, `approved_commit`, `default_tip`, `repository`, `repository_id`, `tag`, `version`,
  `profile`, `bundle_digest` and `signing_disposition`;
- `publisher` as `PublisherIdentity(id, login)` and `tagger` as `TaggerIdentity(name, email)`;
- `original_approval_digest`, `current_approval_digest`, `decision_digest`, `policy_digest` and `expires_at`;
- the exact full `original_approval` record, and for a fresh resume approval the exact full `current_approval`
  record;
- the exact original `tag_authorization` record for an existing tag where required, and the optional
  `tag_authorization_id`;
- the optional `grant_digest`.

`original_approval_digest` and `current_approval_digest` are the exact 64-hex `#32` canonical approval digests.
`decision_digest` and `policy_digest` are the `sha256:` digests produced by the `#32` decision and policy
canonicalisation. If a grant supplies `grant_digest`, it must equal the SHA-256 of the canonical operation grant
payload; promotion computes and persists the same value otherwise.

The grant validation is fail closed. It requires:

- exact `#32` approval record shapes and exact canonical digests, with all candidate fields matching the sealed
  bundle, the request and the immutable ledger entry;
- the original approval to be the pre-tag non-resume approval, and a fresh resume approval to carry its own
  distinct approval id and digest while anchoring the immutable original approval digest;
- the current approval's `tag_object_sha` to match the durable tag object for a resume approval;
- `policy_digest` to equal the current approval policy digest, `expires_at` to equal the current approval expiry,
  and the trusted store clock to show an active, unexpired approval before any new effect; the grant deadline is
  checked again immediately before every remote mutation, including after earlier uploads and journal writes, so
  an expired grant never authorises a retry or a later mutation in a multi-step operation;
- the grant `tagger` to match the stored actual tagger for an existing tag and the grant `tag_authorization` to
  equal the exact stored record when supplied or required by a fresh resume approval;
- the fresh prerequisite dependency locks and receipt digests to match the current approval's approved
  dependencies and receipt digests.

`default_tip` must be the approved master commit, not a later moving default-branch tip. A new tag allocation
requires no existing entry and no prior tag authorization. Existing-tag phases require an allocated entry and the
exact stored original tag authorization.

## Durable ledger fields and digests

The shared `release-ledger.v1` schema is unchanged. Every ledger entry keeps its immutable original approval
digest in `entries[patch].evidence.approval_digest`. That value is always the exact `#32`
`original_approval_digest` of the original pre-tag approval. It is never a hash of a local grant payload and is
never replaced by a fresh resume approval.

Tag intents, prepared tag object records, tag creation records, draft intents, draft creation records,
publication intents and verified publication records persist the separate fields:

- `original_approval_digest` and `current_approval_digest`;
- `grant_digest`, the canonical operation grant payload digest, kept distinct from both approval digests;
- `decision_digest`, `policy_digest` and `expires_at`;
- the actual tagger as `{name, email}` and the publisher as `{id, login}`;
- the exact original `release_tag_authorization` and its embedded original approval where the tag boundary is
  recorded.

Publish intent binds the current grant digest, exact original and current approval digests, approval id, policy
digest, decision digest, expiry, tagger, publisher, staged receipt digest and exact publish payload. Recovery from
a durable publication intent validates that bound evidence without asking for new authority; recovery never creates
a new effect.

## Prewritten tag authorization

After the annotated tag object is created, and before any tag ref creation request, promotion builds and validates
the exact closed `#32` `release_tag_authorization` record. Its fields are the `#32` schema and kind, authorization
id, repository and repository id, tag, version, commit, master commit, profile, tag object SHA, ledger patch,
embedded full original approval, exact original approval digest, caller, callee, environment, bundle digest,
release manifest digest, seal record digest, operator, tagger, issuance time and expiry. The record tagger must equal
the exact actual tagger persisted in the prepared object and tag creation transitions.

Before the record is appended or any ref is created, the tag object is independently observed with a GET request
and must have the exact tag object id, embedded tag name, requested message, approved commit target, exact persisted
tagger name and email, a valid tagger timestamp, and a tagger timestamp inside the original authorization window
with an exclusive expiry boundary. A missing, malformed, mismatched or out-of-window tag object stops promotion
before any tag authorization evidence or tag ref is written.

The record is appended in the durable `tag_object_prepared` transition before `POST /git/refs` is sent. A retry
revalidates the stored record and independently re-observes the tag object before attempting any ref write. A
missing, tampered, conflicting or mismatched record stops promotion before the ref mutation.

The actual tagger is persisted in the tag intent, prepared object and creation records and is sent as the tagger
object in the annotated tag creation request. Tag object creation never sends an approval or publisher as a
substitute tagger.

## Lost tag responses and pre-authority reconciliation

Before any authority request, tag reconciliation compares remote beta refs with the durable ledger and active tag
intent. If a remote beta tag is absent from the ledger, promotion checks the active intent, the prepared tag object
OID and the prewritten exact `release_tag_authorization` against the actual annotated remote ref. When they match,
the ledger entry is completed from that durable original authorization without new authority, even after the
original approval expiry and even when the current verifier would refuse a new effect.

If the remote ref is absent, any new tag object or ref write requires fresh current authority. An unrecorded remote
ref without a matching durable intent, a newly appearing unrecorded ref during fresh reconciliation, a mismatched
tag object OID, a malformed or lightweight ref, duplicate or malformed ref-listing identities, a conflicting
authorization, an authoritatively missing or malformed tag object, or a mismatched ref is refused and records
permanent durable `remote_ref_quarantined` evidence in the append-only transition history. That permanent evidence
prevents every later allocation or promotion retry for the repository even if the remote ref is subsequently
removed. Missing tag object corroboration requires the exact expected repository id, matching full name and
visibility, and does not require push permission, so read-only callers can still corroborate a genuine absence while
a recreated repository with a different id cannot spoof it. Temporary observation unavailability, including
transport, server and permission failures, uncorroborated 404 responses, and malformed transport JSON without
confirmed ref or object identity evidence, remains retryable and is not quarantined. An existing ledger entry whose
remote ref drifted is quarantined through the normal ledger path.

Already-published evidence and already-authorised tag intents are recovered without new authority. Every new
draft, asset upload or publication effect still requires a fresh, unexpired authority decision.

## Fresh prerequisite evidence in authorization context

Each allocation, stage and publish authorization call receives a freshly loaded and validated
`PrerequisiteDocuments` set from the injected provider. Promotion passes the evidence in the authorization context
under `prerequisites`, with matching `prerequisite_receipt_digests` and `prerequisite_dependency_digests` entries.
The evidence contains the exact validated `staged-dependency.v1` locks and `publication-receipt.v1` receipts plus
their `#32`-style canonical digests:

```json
{
  "prerequisites": {
    "dependencies": [],
    "receipts": [],
    "dependency_digests": [{"repository": "example/upstream", "digest": "sha256:..."}],
    "receipt_digests": [{"repository": "example/upstream", "receipt_digest": "sha256:..."}]
  },
  "prerequisite_receipt_digests": [{"repository": "example/upstream", "receipt_digest": "sha256:..."}],
  "prerequisite_dependency_digests": [{"repository": "example/upstream", "digest": "sha256:..."}],
  "tag_authorization": {}
}
```

The context also records derived ledger state, revision, release id and staged receipt digest where applicable.
The verifier compares the fresh dependency locks and receipt digests with the current approval's approved
dependencies and receipt digests; a changed, missing, extra, retracted or stale prerequisite stops the decision.
Callers cannot supply their own context, identity, scope or phase.

## Recovery, quarantine and limits

Promotion persists append-only transitions under one per-repository lock and one ordered store lock. It never
deletes, moves or overwrites a tag, draft, asset or Release. A changed candidate after tagging abandons the spent
patch. A mismatching or foreign draft, changed asset bytes, wrong publisher author or uploader, wrong Release
fields, missing draft or published Release, or live verification mismatch quarantines the entry and preserves its
immutable approval evidence. A created or recovered tag consumes its patch permanently. A published fault requires
a new approved patch.

The production transport remains injectable, and the module opens no network path by itself. Tests use only
synthetic stores, synthetic GitHub HTTP transports and disposable in-memory data. The protected adapter,
provisioning of policy, approvals, keys and receipts, workflow wiring and real tag push canaries remain with `#34`
and the protected deployment join. No live tag, publication, workflow activation or administrative change is
performed by this module.

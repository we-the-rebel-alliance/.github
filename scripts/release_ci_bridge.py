#!/usr/bin/env python3
"""Reconcile #31 signed CI evidence with #32 authenticated branch job receipts.

The bridge is a consumer of two deliberately separate, independently valid evidence formats:

- `#31` `beta-release-ci-receipt/v1` inside a signed verification package or staged release directory,
  verified only through `scripts/release_seal.py` (`load_verification_package` or `check_bundle`);
- `#32` `release_ci_authority_receipt` documents, verified only through `scripts/release_authority.py`
  against the current protected policy, revocations, live branch run, checks and approvals.

The bridge never converts one format into the other and never re-signs either. It does not accept its own JSON
output, a digest or a self-asserted claims document as proof. Every call revalidates the canonical inputs and
compares exact repository, repository id, commit, event and full ref, workflow path, SHA and Git blob OID, issuing
App, run, check suite and attempt, and successful job ids, names and categories against externally approved
expectations and the signed candidate verification evidence. The same reconciliation is enforced at the
verification, approval and promotion phases.

This module is a library API for a trusted orchestrator only. It has no command line entry point and takes no
caller-selected GitHub endpoint, token environment or approval store, and no frozen CLI time option. The
orchestrator must load the protected approved-digest context and protected policy/approval inputs, obtain a fresh
live branch observation through `release_authority.verify_branch_ci_checks` with its trusted reader and clock, and
call this library. An optional monotonic clock callable defaults to real UTC system time; the clock is sampled again
after the last file read and all time-sensitive evidence is revalidated at completion with no new reads or network,
with backwards time rejected. Offline tests build synthetic observations with disposable keys, fake transports and
fake-advancing clocks outside this production API.

The public functions stay separately composable for issue #33: `validate_approved_context`,
`load_verified_ci_evidence`, `validate_branch_receipts` and `reconcile_ci_evidence` each accept canonical inputs and
return records, never an authorisation decision. A reconciliation record is an input for the protected orchestrator,
not proof and not permission to promote. `release_authority.verify` alone is also insufficient to authorise
promotion: it does not load or reconcile the signed #31 candidate evidence. The #33 orchestrator owns mandatory
bridge integration, the durable ledger and the final promotion decision; no partial receipt staging or phase result
may be treated as authorisation.

Live observations carry exact job-level `uses` edges extracted from the verified workflow content at the exact
commit and blob OID. The bridge reconciles `referenced_workflows` entries against those facts and the exact
requested revision, allowing the same callee path at different pinned SHAs or with differing branch, tag and local
ref kinds, while requiring one SHA for each mutable branch or tag ref in a repository across files and raw path
forms such as `@master` and `@refs/heads/master`. Duplicate or conflicting path/SHA entries and entries not grounded
in the exact workflow uses are rejected. `referenced_workflows` is reference-level corroboration only; it does not prove OIDC token claims, active
job-to-callee binding or job execution identity. Comparable receipt, approval and nested observation values are
compared with strict JSON types so booleans never match integers.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_authority as authority  # noqa: E402
import release_protocol as protocol  # noqa: E402
import release_seal as seal  # noqa: E402

Problem = protocol.Problem

SCHEMA_APPROVED = "release-ci-bridge-approved/v1"
SCHEMA_RECONCILIATION = "release-ci-bridge-reconciliation/v1"
KIND_RECONCILIATION = "release_ci_evidence_reconciliation"
PHASES = ("verification", "approval", "promotion")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
OID = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Problem(f"{label} must be a JSON object")
    return value


def _keys(obj: dict[str, Any], keys: set[str], label: str) -> None:
    present = set(obj)
    missing = sorted(keys - present)
    unknown = sorted(present - keys)
    if missing:
        raise Problem(f"{label} is missing {', '.join(missing)}")
    if unknown:
        raise Problem(f"{label} has unknown field {', '.join(unknown)}")


def _hex64(value: Any, label: str) -> str:
    if not isinstance(value, str) or HEX64.fullmatch(value) is None:
        raise Problem(f"{label} must be 64 lowercase hex characters")
    return value


def _oid(value: Any, label: str) -> str:
    if not isinstance(value, str) or OID.fullmatch(value) is None:
        raise Problem(f"{label} must be a 40-character lowercase Git object OID")
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise Problem(f"{label} must be sha256:<64 lowercase hex characters>")
    return value


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _system_now() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_bridge_clock(clock: Callable[[], datetime] | None = None) -> Any:
    source = clock if clock is not None else (lambda: _system_now())
    if not isinstance(source, authority._DecisionClock) and not callable(source):
        raise Problem("clock must be callable")
    return authority._resolve_clock(clock=source)


def _minisign_key_material(public_key: Any, where: str) -> bytes:
    if not isinstance(public_key, str) or seal.PUBLIC_KEY_RE.fullmatch(public_key) is None:
        raise Problem(f"{where} is not a minisign public key")
    try:
        raw = base64.b64decode(public_key, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise Problem(f"{where} is not valid minisign base64") from error
    if len(raw) != 42:
        raise Problem(f"{where} does not decode to a minisign Ed25519 public key")
    return raw[-32:]


def _effective_branch_authorities(policy: dict[str, Any], repo: str) -> list[dict[str, Any]]:
    repo_policy = policy["repositories"][repo]
    entries = (
        repo_policy["ci_authorities"]
        if "ci_authorities" in repo_policy
        else policy.get("ci_authorities", [])
    )
    if not entries:
        raise Problem(f"branch policy has no trusted CI authorities for {repo!r}")
    return entries


def _validate_issuer_separation(
    policy31: dict[str, Any], branch_policy: dict[str, Any], repo: str
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Require distinct #31 producer and #32 CI authority identities and actual Ed25519 key material."""
    producers: list[tuple[str, str, bytes]] = []
    producer_groups = (
        (policy31["allowed_ci_authorities"], "ci_authority"),
        (policy31["allowed_isolated_adapters"], "isolated_adapter"),
        (policy31["allowed_verifiers"], "verifier"),
        (policy31["signing"]["allowed_public_keys"], "release_signing"),
    )
    for entries, role in producer_groups:
        for entry in entries:
            material = _minisign_key_material(
                entry["public_key"], f"#31 {role} {entry['id']!r} public key"
            )
            producers.append((entry["id"], role, material))
    for index, (left_id, left_role, left_key) in enumerate(producers):
        for right_id, right_role, right_key in producers[index + 1 :]:
            if left_id == right_id:
                raise Problem(
                    f"#31 {left_role} and {right_role} reuse the issuer identity {left_id!r}"
                )
            if left_key == right_key:
                raise Problem(
                    f"#31 {left_role} and {right_role} reuse the same Ed25519 key material"
                )
    branch_authorities: list[tuple[str, bytes]] = []
    for index, entry in enumerate(_effective_branch_authorities(branch_policy, repo)):
        raw_key = authority._decode_ed25519_public_key(
            entry["public_key"], f"branch policy CI authority[{index}].public_key"
        )
        branch_authorities.append((entry["id"], raw_key))
    for index, (left_id, left_key) in enumerate(branch_authorities):
        for right_id, right_key in branch_authorities[index + 1 :]:
            if left_id == right_id:
                raise Problem("branch policy repeats a CI authority identity")
            if left_key == right_key:
                raise Problem("branch policy reuses the same CI authority Ed25519 key material")
    branch_keys = {entry_id: key for entry_id, key in branch_authorities}
    producer_keys = {entry_id: key for entry_id, _role, key in producers}
    for left_id, left_role, left_key in producers:
        for right_id, right_key in branch_authorities:
            if left_id == right_id:
                raise Problem(
                    f"#31 {left_role} identity {left_id!r} aliases a #32 CI authority; "
                    "distinct issuer identities are required"
                )
            if left_key == right_key:
                raise Problem(
                    f"#31 {left_role} key material aliases a #32 CI authority; "
                    "distinct issuer key material is required"
                )
    return producer_keys, branch_keys


def validate_approved_context(value: Any) -> dict[str, Any]:
    """Validate the closed approved-digest context supplied by protected policy or approval storage."""
    label = "approved context"
    obj = _object(value, label)
    keys = {
        "schema",
        "policy_sha256",
        "expectations_sha256",
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "verification_sha256",
        "verification_signature_sha256",
        "workflow_blob_sha",
        "branch_policy_digest",
        "branch_receipt_digests",
        "bundle_digest",
        "release_manifest_sha256",
        "seal_record_digest",
    }
    _keys(obj, keys, label)
    if obj["schema"] != SCHEMA_APPROVED:
        raise Problem(f"{label}.schema must be {SCHEMA_APPROVED}")
    for field in (
        "policy_sha256",
        "expectations_sha256",
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "verification_sha256",
        "verification_signature_sha256",
    ):
        _hex64(obj[field], f"{label}.{field}")
    _oid(obj["workflow_blob_sha"], f"{label}.workflow_blob_sha")
    _digest(obj["branch_policy_digest"], f"{label}.branch_policy_digest")
    if obj["bundle_digest"] is not None:
        _hex64(obj["bundle_digest"], f"{label}.bundle_digest")
    if obj["release_manifest_sha256"] is not None:
        _hex64(obj["release_manifest_sha256"], f"{label}.release_manifest_sha256")
    if obj["seal_record_digest"] is not None:
        _digest(obj["seal_record_digest"], f"{label}.seal_record_digest")
    receipt_digests = obj["branch_receipt_digests"]
    if not isinstance(receipt_digests, list) or not receipt_digests:
        raise Problem(f"{label}.branch_receipt_digests must be a non-empty list")
    validated_digests = [
        _digest(item, f"{label}.branch_receipt_digests[{index}]")
        for index, item in enumerate(receipt_digests)
    ]
    if validated_digests != sorted(validated_digests):
        raise Problem(f"{label}.branch_receipt_digests must be sorted")
    if len(set(validated_digests)) != len(validated_digests):
        raise Problem(f"{label}.branch_receipt_digests has duplicates")
    return obj


def load_verified_ci_evidence(
    *,
    policy_path: str | Path,
    expectations_path: str | Path,
    candidate_dir: str | Path,
    dependency_lock: str | Path = "",
    inventory: str | Path = "",
    verification_dir: str | Path | None = None,
    staged_dir: str | Path | None = None,
    exception: str | Path = "",
    approved_digests: Any,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Load #31 signed CI evidence through the canonical release_seal validators only.

    Pass `verification_dir` to verify a signed verification package through `load_verification_package`, or
    `staged_dir` to verify a complete staged release through `check_bundle` with the externally approved bundle
    digest. Passing both cross-checks that they contain the same signed package. Raw JSON files are never accepted
    without the canonical cryptographic verification path.
    """
    approved = validate_approved_context(approved_digests)
    if verification_dir is None and staged_dir is None:
        raise Problem("#31 evidence requires verification_dir or staged_dir verified by release_seal")
    decision_clock = _resolve_bridge_clock(clock)
    started_time = decision_clock.sample()
    policy, policy_sha256 = seal.load_policy(policy_path)
    expectations, expectations_sha256 = seal.load_expectations(expectations_path)
    if policy_sha256 != approved["policy_sha256"]:
        raise Problem("#31 policy digest does not match the approved independent context")
    if expectations_sha256 != approved["expectations_sha256"]:
        raise Problem("#31 expectations digest does not match the approved independent context")
    seal.check_expectations_policy(expectations, policy, policy_sha256)
    candidate, manifest_sha, _payload = seal.load_candidate(candidate_dir)
    seal.check_policy_candidate(policy, candidate)
    seal.check_expectations_candidate(expectations, candidate)
    inventory_obj, _inventory_sha256 = seal.load_inventory_for_expectations(
        str(inventory) if inventory else None, expectations
    )
    seal.require_current_lock(
        str(dependency_lock) if dependency_lock else "", expectations, candidate, policy
    )

    today_text = started_time.date().isoformat()
    package: dict[str, Any] | None = None
    verified_staged: dict[str, Any] | None = None
    if verification_dir is not None:
        package = seal.load_verification_package(
            verification_dir,
            policy=policy,
            expectations=expectations,
            expectations_sha256=expectations_sha256,
            policy_sha256=policy_sha256,
            candidate=candidate,
            manifest_sha=manifest_sha,
            inventory=inventory_obj,
        )
    if staged_dir is not None:
        bundle_digest = approved["bundle_digest"]
        if bundle_digest is None:
            raise Problem("staged #31 evidence requires an approved independent bundle digest")
        if approved["release_manifest_sha256"] is None or approved["seal_record_digest"] is None:
            raise Problem(
                "staged #31 evidence requires approved independent manifest and seal record digests"
            )
        args = SimpleNamespace(
            staged_dir=str(staged_dir),
            candidate_dir=str(candidate_dir),
            expectations=str(expectations_path),
            policy=str(policy_path),
            dependency_lock=str(dependency_lock) if dependency_lock else "",
            inventory=str(inventory) if inventory else "",
            exception=str(exception) if exception else "",
            bundle_digest=bundle_digest,
            today=today_text,
        )
        checked_digest = seal.check_bundle(args)
        if checked_digest != bundle_digest:
            raise Problem("staged #31 bundle digest does not match the approved independent digest")
        staged_package = seal.load_verification_package(
            Path(staged_dir) / "verification",
            policy=policy,
            expectations=expectations,
            expectations_sha256=expectations_sha256,
            policy_sha256=policy_sha256,
            candidate=candidate,
            manifest_sha=manifest_sha,
            inventory=inventory_obj,
        )
        seal_path = seal.check_path(Path(staged_dir) / "seal.json", "seal record")
        seal_obj, _seal_raw = seal.load_json(seal_path, "seal record")
        seal_record = seal.validate_external_seal_obj(seal_obj)
        if seal_record["expected"] != expectations:
            raise Problem("staged seal expected snapshot does not match the independent expectations")
        if seal_record["expectations_sha256"] != expectations_sha256:
            raise Problem("staged seal expectations digest does not match the independent expectations")
        if seal_record["policy_sha256"] != policy_sha256:
            raise Problem("staged seal policy digest does not match the trusted policy")
        if seal_record["candidate_manifest_sha256"] != manifest_sha:
            raise Problem("staged seal candidate manifest digest does not match the verified candidate")
        if seal_record["bundle_digest"] != bundle_digest:
            raise Problem("staged seal bundle digest does not match the approved independent digest")
        resolved_today = today_text
        sealed_bundle = protocol.validate_bundle(
            seal_record["sealed_bundle"], as_of=resolved_today
        )
        if sealed_bundle["bundle_digest"] != bundle_digest:
            raise Problem("staged sealed bundle digest does not match the approved independent digest")
        if sealed_bundle["release_manifest_sha256"] != approved["release_manifest_sha256"]:
            raise Problem("staged sealed bundle manifest digest does not match the approved independent context")
        if authority.digest_json(sealed_bundle) != approved["seal_record_digest"]:
            raise Problem("staged sealed bundle record digest does not match the approved independent context")
        if (
            sealed_bundle["repository"] != expectations["repository"]
            or sealed_bundle["tag"] != expectations["tag"]
            or sealed_bundle["version"] != expectations["version"]
            or sealed_bundle["commit"] != expectations["commit"]
            or sealed_bundle["profile"] != expectations["profile"]
        ):
            raise Problem("staged sealed bundle does not bind the approved candidate identity")
        if package is not None:
            if package["file_digests"] != staged_package["file_digests"]:
                raise Problem("verification package digests differ from the staged verification package")
            if package["evidence_digest"] != staged_package["evidence_digest"]:
                raise Problem("verification evidence digest differs from the staged verification package")
            if package["verification"] != staged_package["verification"]:
                raise Problem("verification.json differs from the staged verification package")
            if package["ci_receipt"] != staged_package["ci_receipt"]:
                raise Problem("ci-receipt.json differs from the staged verification package")
        else:
            package = staged_package
        verified_staged = {
            "seal": seal_record,
            "sealed_bundle": sealed_bundle,
            "bundle_digest": bundle_digest,
        }
    assert package is not None
    file_digests = package["file_digests"]
    approved_files = {
        "ci-receipt.json": approved["ci_receipt_sha256"],
        "ci-receipt.json.minisig": approved["ci_receipt_signature_sha256"],
        "verification.json": approved["verification_sha256"],
        "verification.json.minisig": approved["verification_signature_sha256"],
    }
    for filename, expected_digest in approved_files.items():
        if file_digests.get(filename) != expected_digest:
            raise Problem(
                f"#31 {filename} digest does not match the approved independent context"
            )
    completed_time = decision_clock.sample()
    if verified_staged is not None:
        try:
            protocol.validate_bundle(
                verified_staged["sealed_bundle"],
                as_of=completed_time.date().isoformat(),
            )
        except protocol.Problem as error:
            raise Problem(f"staged sealed bundle: {error}") from error
    return {
        "policy": policy,
        "policy_sha256": policy_sha256,
        "expectations": expectations,
        "expectations_sha256": expectations_sha256,
        "candidate": candidate,
        "manifest_sha256": manifest_sha,
        "package": package,
        "verification_dir": str(verification_dir) if verification_dir is not None else None,
        "staged": verified_staged,
        "approved": approved,
    }


def _normalise_receipts(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        if value.get("kind") == authority.CI_AUTHORITY_RECEIPT_BUNDLE_KIND:
            bundle = _object(value, "CI authority receipt bundle")
            _keys(bundle, {"schema", "kind", "receipts"}, "CI authority receipt bundle")
            if bundle["schema"] != authority.SCHEMA:
                raise Problem(f"CI authority receipt bundle.schema must be {authority.SCHEMA}")
            receipts = bundle["receipts"]
            if not isinstance(receipts, list):
                raise Problem("CI authority receipt bundle.receipts must be a list")
            return list(receipts)
        if value.get("kind") == authority.CI_AUTHORITY_RECEIPT_KIND:
            return [value]
    raise Problem("branch CI receipts must be a list, a receipt or a closed receipt bundle")


def _validate_branch_receipts_at(
    branch_policy: Any,
    repo: str,
    receipts_value: Any,
    approved: dict[str, Any],
    current_time: datetime,
) -> list[dict[str, Any]]:
    policy = authority.validate_policy(branch_policy)
    policy_digest = authority.digest_json(policy)
    if policy_digest != approved["branch_policy_digest"]:
        raise Problem("branch policy digest does not match the approved independent context")
    if repo not in policy["repositories"]:
        raise Problem(f"branch policy has no repository entry for {repo!r}")
    repo_policy = policy["repositories"][repo]
    authority._check_policy_revocations(
        policy,
        repo,
        callee_sha=repo_policy["publisher"]["callee"]["sha"],
        build_commit=repo_policy["build"]["commit"],
    )
    raw_receipts = _normalise_receipts(receipts_value)
    if not raw_receipts:
        raise Problem("branch CI receipts must not be empty")
    if len(raw_receipts) > 1024:
        raise Problem("branch CI receipt list is too long")
    validated: list[dict[str, Any]] = []
    for index, value in enumerate(raw_receipts):
        try:
            receipt = authority.validate_ci_authority_receipt(
                value, policy, repo, current_time
            )
        except Problem as error:
            raise Problem(f"branch CI receipt[{index}]: {error}") from error
        validated.append(receipt)
    actual_digests = sorted(receipt["receipt_digest"] for receipt in validated)
    if len(set(actual_digests)) != len(actual_digests):
        raise Problem("branch CI receipts repeat a receipt digest")
    if actual_digests != approved["branch_receipt_digests"]:
        raise Problem("branch CI receipts do not match the approved independent receipt digests")
    receipt_ids = [receipt["receipt_id"] for receipt in validated]
    if len(set(receipt_ids)) != len(receipt_ids):
        raise Problem("branch CI receipts repeat a receipt id")
    check_ids = [receipt["check_run_id"] for receipt in validated]
    if len(set(check_ids)) != len(check_ids):
        raise Problem("branch CI receipts repeat a check run id")
    return sorted(validated, key=lambda item: (item["check_name"], item["check_run_id"]))


def validate_branch_receipts(
    branch_policy: Any,
    repo: str,
    receipts_value: Any,
    approved_digests: Any,
    clock: Callable[[], datetime] | None = None,
) -> list[dict[str, Any]]:
    """Validate #32 branch receipts through the single canonical authority validator."""
    approved = validate_approved_context(approved_digests)
    decision_clock = _resolve_bridge_clock(clock)
    current_time = decision_clock.sample()
    return _validate_branch_receipts_at(
        branch_policy, repo, receipts_value, approved, current_time
    )


def _inventory_required_check_categories(
    branch_policy: dict[str, Any], repo: str, app_slug_by_name: dict[str, str]
) -> dict[str, str]:
    entry = next(
        (
            item
            for item in branch_policy["inventory"]["repositories"]
            if item["repository"] == repo
        ),
        None,
    )
    if entry is None:
        raise Problem(f"branch policy inventory has no entry for {repo!r}")
    categories: dict[str, str] = {}
    for required in entry["required_checks"]:
        name = required["name"]
        if name in categories:
            raise Problem(f"branch policy inventory repeats required check {name!r}")
        if app_slug_by_name.get(name) != required["issuer"]:
            raise Problem(
                f"branch policy inventory check {name!r} issuer does not match the branch check app"
            )
        categories[name] = required["category"]
    for name in app_slug_by_name:
        if name not in categories:
            raise Problem(f"branch policy inventory is missing required check {name!r}")
    return categories


OBSERVATION_CHECK_KEYS = {
    "name",
    "app_id",
    "app_slug",
    "check_run_id",
    "check_suite_id",
    "check_status",
    "check_conclusion",
    "job_id",
    "job_name",
    "job_status",
    "job_conclusion",
    "job_check_run_url",
    "active_publication_job",
    "runner",
    "runner_labels",
    "run_id",
    "run_attempt",
    "workflow_path",
    "workflow_blob_sha",
    "workflow_ref",
    "event",
    "head_branch",
    "branch",
    "reusable",
    "workflow_uses",
    "referenced_workflows",
    "repository",
    "repository_id",
    "commit",
    "run",
    "jobs",
}
OBSERVATION_RUN_KEYS = {
    "id",
    "attempt",
    "path",
    "event",
    "head_sha",
    "head_branch",
    "status",
    "conclusion",
    "check_suite_id",
    "repository_id",
    "head_repository_id",
    "actor",
}
OBSERVATION_JOB_KEYS = {
    "id",
    "name",
    "run_id",
    "run_attempt",
    "head_sha",
    "status",
    "conclusion",
    "check_run_id",
}


def _observation_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise Problem(f"{label} must be a non-empty string")
    return value


def _observation_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise Problem(f"{label} must be a positive integer")
    return value


def _observation_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise Problem(f"{label} must be a boolean")
    return value


def _observation_conclusion(value: Any, label: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise Problem(f"{label} must be a string or null")
    return value


def _strict_equal(left: Any, right: Any) -> bool:
    """Compare JSON values without Python's True == 1 and False == 0 coercion."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if set(left) != set(right):
            return False
        return all(_strict_equal(left[key], right[key]) for key in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(_strict_equal(a, b) for a, b in zip(left, right))
    return left == right


def _parse_referenced_workflow(entry: dict[str, Any], where: str) -> dict[str, Any]:
    raw_path = _observation_text(entry["path"], f"{where}.path")
    if raw_path.count("@") != 1:
        raise Problem(f"{where}.path must be owner/repo/workflow@ref")
    repo_and_path, suffix = raw_path.rsplit("@", 1)
    if not suffix or any(character.isspace() for character in suffix):
        raise Problem(f"{where}.path has an invalid ref suffix")
    parts = repo_and_path.split("/")
    if len(parts) < 4:
        raise Problem(f"{where}.path is missing a repository or workflow path")
    ref_repository = parts[0] + "/" + parts[1]
    workflow_path = "/".join(parts[2:])
    authority._repo(ref_repository, f"{where}.path repository")
    authority._validate_workflow_path(workflow_path, f"{where}.path workflow")
    sha = _oid(entry["sha"], f"{where}.sha")
    ref = entry.get("ref")
    if ref is not None:
        if not isinstance(ref, str) or not ref or any(character.isspace() for character in ref):
            raise Problem(f"{where}.ref must be a non-empty ref string or null")
    return {
        "raw_path": raw_path,
        "repository": ref_repository,
        "workflow_path": workflow_path,
        "suffix": suffix,
        "sha": sha,
        "ref": ref,
    }


def _mutable_reference_full_ref(parsed: dict[str, Any], where: str) -> str | None:
    """Return the resolved branch or tag ref for a mutable reference, or None for pinned/local OIDs."""
    suffix = parsed["suffix"]
    if authority.OID.fullmatch(suffix) is not None:
        return None
    ref = parsed["ref"]
    if suffix.startswith("refs/heads/") or suffix.startswith("refs/tags/"):
        if ref is not None and ref != suffix:
            raise Problem(f"{where} path suffix {suffix!r} conflicts with ref {ref!r}")
        return suffix
    if ref is None or not (
        ref.startswith("refs/heads/") or ref.startswith("refs/tags/")
    ):
        raise Problem(f"{where} mutable workflow reference needs a branch or tag ref")
    if ref not in (f"refs/heads/{suffix}", f"refs/tags/{suffix}"):
        raise Problem(f"{where} mutable path suffix {suffix!r} conflicts with ref {ref!r}")
    return ref


def _parse_workflow_use(use: Any, source_repo: str, where: str) -> dict[str, Any]:
    if not isinstance(use, str) or not use or any(character.isspace() for character in use):
        raise Problem(f"{where}.uses must be a non-empty reusable workflow reference")
    if use.startswith("./"):
        target_path = use[2:]
        authority._validate_workflow_path(target_path, f"{where}.uses")
        return {
            "kind": "local",
            "target_repository": source_repo,
            "target_path": target_path,
            "requested_ref": None,
        }
    if use.count("@") != 1:
        raise Problem(f"{where}.uses remote reference must be ref-qualified")
    target, requested_ref = use.rsplit("@", 1)
    if not requested_ref or any(character.isspace() for character in requested_ref):
        raise Problem(f"{where}.uses remote reference has an invalid ref")
    parts = target.split("/")
    if len(parts) < 4:
        raise Problem(f"{where}.uses remote reference is missing a repository or workflow path")
    target_repository = parts[0] + "/" + parts[1]
    target_path = "/".join(parts[2:])
    authority._repo(target_repository, f"{where}.uses repository")
    authority._validate_workflow_path(target_path, f"{where}.uses workflow")
    return {
        "kind": "remote",
        "target_repository": target_repository,
        "target_path": target_path,
        "requested_ref": requested_ref,
    }


def _reconcile_referenced_workflows(
    check: dict[str, Any],
    parsed_refs: list[dict[str, Any]],
    *,
    default_branch: str,
    commit: str,
) -> None:
    """Ground referenced_workflows in the exact verified workflow `uses` edges and run resolution facts."""
    name = check["name"]
    workflow_uses = check["workflow_uses"]
    if not workflow_uses:
        if parsed_refs:
            raise Problem(
                f"branch check {name!r} referenced_workflows has entries but the exact verified workflow has no reusable uses"
            )
        return
    remaining = {index: parsed for index, parsed in enumerate(parsed_refs)}
    source_repo = check["repository"]
    for use_index, use_entry in enumerate(workflow_uses):
        job_id = use_entry["job_id"]
        use = use_entry["uses"]
        parsed_use = _parse_workflow_use(
            use, source_repo, f"branch check {name!r} workflow_uses[{use_index}]"
        )
        expected_suffix = (
            commit if parsed_use["kind"] == "local" else parsed_use["requested_ref"]
        )
        matches = [
            index
            for index, item in remaining.items()
            if item["repository"] == parsed_use["target_repository"]
            and item["workflow_path"] == parsed_use["target_path"]
            and item["suffix"] == expected_suffix
        ]
        if len(matches) != 1:
            raise Problem(
                f"branch check {name!r} workflow use from job {job_id!r} is unmatched: matched {len(matches)} referenced workflows for the exact requested revision; expected exactly one"
            )
        parsed = remaining.pop(matches[0])
        where = f"branch check {name!r} referenced workflow for job {job_id!r}"
        if parsed_use["kind"] == "local":
            if parsed["sha"] != commit:
                raise Problem(f"{where} local SHA does not equal the exact run commit")
            if parsed["suffix"] != parsed["sha"]:
                raise Problem(f"{where} local path suffix does not match its SHA")
            if parsed["ref"] != f"refs/heads/{default_branch}":
                raise Problem(f"{where} local ref does not match the branch ref")
        else:
            requested_ref = parsed_use["requested_ref"]
            if authority.OID.fullmatch(requested_ref) is not None:
                if parsed["sha"] != requested_ref:
                    raise Problem(f"{where} pinned SHA does not match the requested commit")
                if parsed["suffix"] not in (requested_ref, parsed["sha"]):
                    raise Problem(f"{where} pinned path suffix contradicts its SHA")
            else:
                if parsed["suffix"] != requested_ref:
                    raise Problem(f"{where} mutable path suffix does not match the requested ref")
                expected_refs = (
                    {requested_ref}
                    if requested_ref.startswith("refs/")
                    else {
                        f"refs/heads/{requested_ref}",
                        f"refs/tags/{requested_ref}",
                    }
                )
                if parsed["ref"] is not None and parsed["ref"] not in expected_refs:
                    raise Problem(f"{where} mutable ref does not match the requested ref")
    if remaining:
        raise Problem(
            f"branch check {name!r} referenced_workflows has unmatched entries not grounded in the exact verified workflow uses"
        )


def _validate_live_observation(
    observation: Any,
    *,
    approved: dict[str, Any],
    branch_policy: dict[str, Any],
    repo: str,
    repo_id: int,
    commit: str,
    receipts: list[dict[str, Any]],
    approval_obj: dict[str, Any] | None,
    phase: str,
    current_time: datetime,
) -> dict[str, Any]:
    """Validate the closed live branch observation supplied by a trusted orchestrator.

    Every nested fact is checked against the protected branch policy, the validated signed branch receipts and the
    independent approved context. Missing or extra fields, contradictory nested values and incomplete job lists fail
    closed; the bridge never trusts the observation merely because it is a dictionary.
    """
    label = "live branch observation"
    obj = _object(observation, label)
    _keys(
        obj,
        {
            "policy_digest",
            "repository",
            "default_branch",
            "commit",
            "branch_protection",
            "branch_checks",
            "ci_authority_receipts",
            "approval",
            "decided_at",
        },
        label,
    )
    if _digest(obj["policy_digest"], f"{label}.policy_digest") != approved["branch_policy_digest"]:
        raise Problem("live branch observation policy digest does not match the approved context")
    repo_policy = branch_policy["repositories"][repo]
    repository = _object(obj["repository"], f"{label}.repository")
    _keys(repository, {"id", "full_name", "owner"}, f"{label}.repository")
    if _observation_int(repository["id"], f"{label}.repository.id") != repo_id:
        raise Problem("live branch observation repository does not match the approved repository")
    if repository["full_name"] != repo:
        raise Problem("live branch observation repository does not match the approved repository")
    owner = _object(repository["owner"], f"{label}.repository.owner")
    _keys(owner, {"login", "id"}, f"{label}.repository.owner")
    owner_login = _observation_text(owner["login"], f"{label}.repository.owner.login")
    owner_id = _observation_int(owner["id"], f"{label}.repository.owner.id")
    if obj["default_branch"] != repo_policy["default_branch"]:
        raise Problem("live branch observation default branch does not match the branch policy")
    if obj["commit"] != commit:
        raise Problem("live branch observation commit does not match the independent expectations")
    protection = _object(obj["branch_protection"], f"{label}.branch_protection")
    _keys(protection, {"strict", "checks", "ruleset_checks"}, f"{label}.branch_protection")
    if protection["strict"] is not True:
        raise Problem("live branch observation branch protection is not strict")
    if (
        isinstance(protection["ruleset_checks"], bool)
        or not isinstance(protection["ruleset_checks"], int)
        or protection["ruleset_checks"] < 0
    ):
        raise Problem("live branch observation ruleset check count is invalid")
    protection_checks = protection["checks"]
    if not isinstance(protection_checks, list) or not protection_checks:
        raise Problem("live branch observation branch protection checks are missing")
    expected_protection = {
        check["name"]: check["app_id"]
        for check in repo_policy["required_checks"]
        if "branch" in check
    }
    observed_protection: dict[str, int] = {}
    for index, item in enumerate(protection_checks):
        entry = _object(item, f"{label}.branch_protection.checks[{index}]")
        _keys(entry, {"name", "app_id"}, f"{label}.branch_protection.checks[{index}]")
        name = entry["name"]
        if not isinstance(name, str) or name in observed_protection:
            raise Problem("live branch observation branch protection check names are invalid")
        if isinstance(entry["app_id"], bool) or not isinstance(entry["app_id"], int):
            raise Problem("live branch observation branch protection app id is invalid")
        observed_protection[name] = entry["app_id"]
    if observed_protection != expected_protection:
        raise Problem("live branch observation branch protection checks do not match the policy")
    decided_at = authority.parse_timestamp(obj["decided_at"], f"{label}.decided_at")
    age = (current_time - decided_at).total_seconds()
    if age < -5:
        raise Problem("live branch observation is dated in the future")
    if age > repo_policy["receipt_max_age_seconds"]:
        raise Problem("live branch observation is stale")
    if approval_obj is not None:
        approval_issued = authority.parse_timestamp(
            approval_obj["issued_at"], f"{label}.approval.issued_at"
        )
        approval_expires = authority.parse_timestamp(
            approval_obj["expires_at"], f"{label}.approval.expires_at"
        )
        if decided_at < approval_issued or decided_at >= approval_expires:
            raise Problem("live branch observation was not decided within the approval validity window")
    observed_receipts = obj["ci_authority_receipts"]
    if not isinstance(observed_receipts, list):
        raise Problem("live branch observation receipts must be a list")
    for index, item in enumerate(observed_receipts):
        if not isinstance(item, dict):
            raise Problem(f"live branch observation receipts[{index}] must be a JSON object")
    def receipt_key(item: dict[str, Any]) -> tuple[str, int]:
        check_name = item.get("check_name")
        check_run_id = item.get("check_run_id")
        if not isinstance(check_name, str):
            raise Problem("live branch observation receipt check_name is invalid")
        if isinstance(check_run_id, bool) or not isinstance(check_run_id, int):
            raise Problem("live branch observation receipt check_run_id is invalid")
        return (check_name, check_run_id)
    observed_receipts_sorted = sorted(observed_receipts, key=receipt_key)
    if not _strict_equal(
        observed_receipts_sorted,
        sorted(receipts, key=lambda item: (item["check_name"], item["check_run_id"])),
    ):
        raise Problem("live branch observation receipts do not match the validated receipts")
    for receipt in receipts:
        if not _strict_equal(receipt["owner_login"], owner_login) or not _strict_equal(
            receipt["owner_id"], owner_id
        ):
            raise Problem("live branch observation repository owner does not match the validated receipts")
    if phase == "verification":
        if obj["approval"] is not None or approval_obj is not None:
            raise Problem("the verification phase live observation must not carry an approval")
    else:
        if approval_obj is None or not _strict_equal(obj["approval"], approval_obj):
            raise Problem("live branch observation approval does not match the protected approval")
    branch_checks = obj["branch_checks"]
    if not isinstance(branch_checks, list) or not branch_checks:
        raise Problem("live branch observation branch checks are missing")
    policy_branch_checks = {
        check["name"]: check for check in repo_policy["required_checks"] if "branch" in check
    }
    if len(policy_branch_checks) != sum(
        1 for check in repo_policy["required_checks"] if "branch" in check
    ):
        raise Problem("branch policy repeats a pre-tag branch check name")
    receipt_by_check_run_id: dict[int, dict[str, Any]] = {}
    for receipt in receipts:
        if receipt["check_run_id"] in receipt_by_check_run_id:
            raise Problem("validated branch receipts repeat a check run id")
        receipt_by_check_run_id[receipt["check_run_id"]] = receipt
    observed_names: set[str] = set()
    checks_by_run: dict[int, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    run_identity_by_id: dict[int, tuple[int, int]] = {}
    for index, item in enumerate(branch_checks):
        where = f"{label}.branch_checks[{index}]"
        check = _object(item, where)
        _keys(check, OBSERVATION_CHECK_KEYS, where)
        name = _observation_text(check["name"], f"{where}.name")
        if name in observed_names:
            raise Problem(f"live branch observation repeats the branch check {name!r}")
        observed_names.add(name)
        policy_check = policy_branch_checks.get(name)
        if policy_check is None:
            raise Problem(f"live branch observation branch check {name!r} is not a policy branch check")
        app_id = _observation_int(check["app_id"], f"{where}.app_id")
        app_slug = _observation_text(check["app_slug"], f"{where}.app_slug")
        check_run_id = _observation_int(check["check_run_id"], f"{where}.check_run_id")
        check_suite_id = _observation_int(check["check_suite_id"], f"{where}.check_suite_id")
        check_status = _observation_text(check["check_status"], f"{where}.check_status")
        check_conclusion = _observation_conclusion(
            check["check_conclusion"], f"{where}.check_conclusion"
        )
        job_id = _observation_int(check["job_id"], f"{where}.job_id")
        job_name = _observation_text(check["job_name"], f"{where}.job_name")
        job_status = _observation_text(check["job_status"], f"{where}.job_status")
        job_conclusion = _observation_conclusion(
            check["job_conclusion"], f"{where}.job_conclusion"
        )
        job_check_run_url = _observation_text(
            check["job_check_run_url"], f"{where}.job_check_run_url"
        )
        active_publication_job = _observation_bool(
            check["active_publication_job"], f"{where}.active_publication_job"
        )
        runner = check["runner"]
        if runner is not None and not isinstance(runner, str):
            raise Problem(f"{where}.runner must be a string or null")
        runner_labels = check["runner_labels"]
        if not isinstance(runner_labels, list) or any(
            not isinstance(value, str) for value in runner_labels
        ):
            raise Problem(f"{where}.runner_labels must be a list of strings")
        run_id = _observation_int(check["run_id"], f"{where}.run_id")
        run_attempt = _observation_int(check["run_attempt"], f"{where}.run_attempt")
        workflow_path = _observation_text(check["workflow_path"], f"{where}.workflow_path")
        workflow_blob_sha = _oid(check["workflow_blob_sha"], f"{where}.workflow_blob_sha")
        workflow_ref = _observation_text(check["workflow_ref"], f"{where}.workflow_ref")
        event = _observation_text(check["event"], f"{where}.event")
        head_branch = _observation_text(check["head_branch"], f"{where}.head_branch")
        branch = _observation_text(check["branch"], f"{where}.branch")
        reusable = _observation_bool(check["reusable"], f"{where}.reusable")
        workflow_uses = check["workflow_uses"]
        if not isinstance(workflow_uses, list):
            raise Problem(f"{where}.workflow_uses must be a list")
        observed_job_ids: set[str] = set()
        for use_index, item in enumerate(workflow_uses):
            use_where = f"{where}.workflow_uses[{use_index}]"
            use_entry = _object(item, use_where)
            _keys(use_entry, {"job_id", "uses"}, use_where)
            use_job_id = _observation_text(use_entry["job_id"], f"{use_where}.job_id")
            if use_job_id in observed_job_ids:
                raise Problem(f"{where}.workflow_uses repeats the job id {use_job_id!r}")
            observed_job_ids.add(use_job_id)
            use_text = _observation_text(use_entry["uses"], f"{use_where}.uses")
            _parse_workflow_use(use_text, check["repository"], use_where)
        referenced_workflows = check["referenced_workflows"]
        if not isinstance(referenced_workflows, list):
            raise Problem(f"{where}.referenced_workflows must be a list")
        parsed_refs: list[dict[str, Any]] = []
        seen_reference_pairs: set[tuple[str, str]] = set()
        seen_reference_paths: dict[str, str] = {}
        mutable_reference_shas: dict[tuple[str, str], str] = {}
        for entry_index, entry in enumerate(referenced_workflows):
            entry_where = f"{where}.referenced_workflows[{entry_index}]"
            if not isinstance(entry, dict):
                raise Problem(f"{entry_where} must be a JSON object")
            unknown = sorted(set(entry) - {"path", "sha", "ref"})
            if unknown:
                raise Problem(f"{entry_where} has unknown field {', '.join(unknown)}")
            if "path" not in entry or "sha" not in entry:
                raise Problem(f"{entry_where} is missing path or sha")
            parsed = _parse_referenced_workflow(entry, entry_where)
            pair = (parsed["raw_path"], parsed["sha"])
            if pair in seen_reference_pairs:
                raise Problem(
                    f"{where}.referenced_workflows has a duplicate path and SHA entry"
                )
            if parsed["raw_path"] in seen_reference_paths:
                raise Problem(
                    f"{where}.referenced_workflows has contradictory or conflicting SHA entries for path {parsed['raw_path']!r}"
                )
            seen_reference_pairs.add(pair)
            seen_reference_paths[parsed["raw_path"]] = parsed["sha"]
            full_ref = _mutable_reference_full_ref(parsed, entry_where)
            if full_ref is not None:
                mutable_key = (parsed["repository"].casefold(), full_ref)
                previous_sha = mutable_reference_shas.get(mutable_key)
                if previous_sha is not None and previous_sha != parsed["sha"]:
                    raise Problem(
                        f"{where}.referenced_workflows has conflicting mutable ref {full_ref!r} SHAs in repository {parsed['repository']!r}"
                    )
                mutable_reference_shas[mutable_key] = parsed["sha"]
            parsed_refs.append(parsed)
        repository_name = _observation_text(check["repository"], f"{where}.repository")
        check_repository_id = _observation_int(
            check["repository_id"], f"{where}.repository_id"
        )
        check_commit = _oid(check["commit"], f"{where}.commit")
        if check_status != "completed" or check_conclusion != "success":
            raise Problem(
                f"current branch check {name!r} check_status or check_conclusion is not completed success"
            )
        if job_status != "completed" or job_conclusion != "success":
            raise Problem(f"current branch check {name!r} is not a successful completed job")
        if reusable is not False or policy_check["reusable"] is not False:
            raise Problem(f"current branch check {name!r} reusable flag contradicts the branch policy")
        if active_publication_job is not False:
            raise Problem(
                f"current branch check {name!r} active_publication_job contradicts pre-tag branch evidence"
            )
        if runner is not None or runner_labels:
            raise Problem(
                f"current branch check {name!r} runner or runner_labels contradicts pre-tag branch evidence"
            )
        if (
            app_id != policy_check["app_id"]
            or app_slug != policy_check["app_slug"]
        ):
            raise Problem(f"branch check {name!r} App does not match the policy branch check")
        if (
            workflow_path != policy_check["workflow_path"]
            or branch != policy_check["branch"]
            or workflow_blob_sha != approved["workflow_blob_sha"]
            or (
                "workflow_blob_sha" in policy_check
                and policy_check["workflow_blob_sha"] != workflow_blob_sha
            )
        ):
            raise Problem(
                f"branch workflow path, SHA, blob or ref does not match for {name!r}"
            )
        expected_workflow_ref = (
            f"{repo}/{policy_check['workflow_path']}@refs/heads/{policy_check['branch']}"
        )
        if workflow_ref != expected_workflow_ref:
            raise Problem(
                f"branch workflow path, SHA, blob or ref does not match for {name!r}"
            )
        receipt = receipt_by_check_run_id.get(check_run_id)
        if receipt is None:
            raise Problem(
                f"branch receipt for {name!r} does not bind the live check, job and run"
            )
        run = _object(check["run"], f"{where}.run")
        _keys(run, OBSERVATION_RUN_KEYS, f"{where}.run")
        run_id_nested = _observation_int(run["id"], f"{where}.run.id")
        run_attempt_nested = _observation_int(run["attempt"], f"{where}.run.attempt")
        run_path = _observation_text(run["path"], f"{where}.run.path")
        run_event = _observation_text(run["event"], f"{where}.run.event")
        run_head_sha = _oid(run["head_sha"], f"{where}.run.head_sha")
        run_head_branch = _observation_text(run["head_branch"], f"{where}.run.head_branch")
        run_status = _observation_text(run["status"], f"{where}.run.status")
        run_conclusion = _observation_conclusion(run["conclusion"], f"{where}.run.conclusion")
        run_check_suite_id = _observation_int(
            run["check_suite_id"], f"{where}.run.check_suite_id"
        )
        run_repository_id = _observation_int(
            run["repository_id"], f"{where}.run.repository_id"
        )
        run_head_repository_id = _observation_int(
            run["head_repository_id"], f"{where}.run.head_repository_id"
        )
        run_actor = _object(run["actor"], f"{where}.run.actor")
        _keys(run_actor, {"id", "login"}, f"{where}.run.actor")
        run_actor_login = _observation_text(run_actor["login"], f"{where}.run.actor.login")
        run_actor_id = _observation_int(run_actor["id"], f"{where}.run.actor.id")
        if (
            run_actor_login.casefold() != repo_policy["run_actor"]["login"].casefold()
            or run_actor_id != repo_policy["run_actor"]["id"]
        ):
            raise Problem(
                f"current branch check {name!r} run actor does not match the pinned run_actor"
            )
        if run_status != "completed" or run_conclusion != "success":
            raise Problem(f"current branch check {name!r} is not a successful completed job or run")
        if (
            event != "push"
            or run_event != "push"
            or policy_check["event"] != "push"
            or head_branch != repo_policy["default_branch"]
            or branch != repo_policy["default_branch"]
            or run_head_branch != repo_policy["default_branch"]
            or repository_name != repo
            or check_repository_id != repo_id
            or run_repository_id != repo_id
            or run_head_repository_id != repo_id
            or check_commit != commit
            or run_head_sha != commit
        ):
            raise Problem(
                f"branch event, ref, repository or commit does not match for {name!r}"
            )
        if (
            run_id != run_id_nested
            or run_attempt != run_attempt_nested
            or check_suite_id != run_check_suite_id
        ):
            raise Problem(
                f"branch run, suite or attempt does not match for {name!r}"
            )
        if (
            receipt["check_name"] != name
            or receipt["app_id"] != app_id
            or receipt["app_slug"] != app_slug
            or receipt["check_run_id"] != check_run_id
            or receipt["check_suite_id"] != check_suite_id
            or receipt["job_id"] != job_id
            or receipt["job_name"] != job_name
            or receipt["job_check_run_url"] != job_check_run_url
            or receipt["run_id"] != run_id
            or receipt["run_attempt"] != run_attempt
            or receipt["workflow_path"] != workflow_path
            or receipt["workflow_sha"] != commit
            or receipt["workflow_blob_sha"] != workflow_blob_sha
            or receipt["workflow_ref"] != workflow_ref
            or receipt["run_path"] != run_path
            or receipt["run_event"] != run_event
            or receipt["run_head_sha"] != run_head_sha
            or receipt["run_head_branch"] != run_head_branch
            or receipt["run_check_suite_id"] != run_check_suite_id
            or receipt["run_repository_id"] != run_repository_id
            or receipt["run_head_repository_id"] != run_head_repository_id
            or receipt["branch"] != branch
            or receipt["ref"] != f"refs/heads/{branch}"
            or receipt["commit"] != check_commit
            or run_path != workflow_path
        ):
            raise Problem(
                f"branch receipt for {name!r} does not bind the live check, job, run, workflow, App or repository"
            )
        jobs_value = check["jobs"]
        if not isinstance(jobs_value, list) or not jobs_value:
            raise Problem(f"branch check {name!r} jobs list is missing or incomplete")
        jobs: list[dict[str, Any]] = []
        job_ids: set[int] = set()
        job_names: set[str] = set()
        job_check_ids: set[int] = set()
        for job_index, job_value in enumerate(jobs_value):
            job_where = f"{where}.jobs[{job_index}]"
            job = _object(job_value, job_where)
            _keys(job, OBSERVATION_JOB_KEYS, job_where)
            nested_job_id = _observation_int(job["id"], f"{job_where}.id")
            nested_job_name = _observation_text(job["name"], f"{job_where}.name")
            nested_job_run_id = _observation_int(job["run_id"], f"{job_where}.run_id")
            nested_job_run_attempt = _observation_int(
                job["run_attempt"], f"{job_where}.run_attempt"
            )
            nested_job_head_sha = _oid(job["head_sha"], f"{job_where}.head_sha")
            nested_job_status = _observation_text(job["status"], f"{job_where}.status")
            nested_job_conclusion = _observation_conclusion(
                job["conclusion"], f"{job_where}.conclusion"
            )
            nested_job_check_run_id = _observation_int(
                job["check_run_id"], f"{job_where}.check_run_id"
            )
            if (
                nested_job_id in job_ids
                or nested_job_name in job_names
                or nested_job_check_run_id in job_check_ids
            ):
                raise Problem(f"branch check {name!r} jobs list repeats a job identity")
            job_ids.add(nested_job_id)
            job_names.add(nested_job_name)
            job_check_ids.add(nested_job_check_run_id)
            if (
                nested_job_status != "completed"
                or nested_job_conclusion != "success"
                or nested_job_head_sha != commit
                or nested_job_run_id != run_id
                or nested_job_run_attempt != run_attempt
            ):
                raise Problem(
                    f"branch check {name!r} jobs list contains a contradictory or incomplete job"
                )
            jobs.append(job)
        matching_jobs = [job for job in jobs if job["id"] == job_id]
        if len(matching_jobs) != 1:
            raise Problem(f"branch check {name!r} jobs list is missing the observed job")
        matching_job = matching_jobs[0]
        if (
            matching_job["name"] != job_name
            or matching_job["check_run_id"] != check_run_id
            or matching_job["status"] != job_status
            or matching_job["conclusion"] != job_conclusion
        ):
            raise Problem(f"branch check {name!r} jobs list contradicts the observed job")
        _reconcile_referenced_workflows(
            check,
            parsed_refs,
            default_branch=repo_policy["default_branch"],
            commit=commit,
        )
        if run_id in run_identity_by_id:
            previous_attempt, previous_suite = run_identity_by_id[run_id]
            if previous_attempt != run_attempt:
                raise Problem(
                    f"branch run {run_id} mixes current attempts {previous_attempt} and {run_attempt}; one current attempt is required"
                )
            if previous_suite != check_suite_id:
                raise Problem(
                    f"branch run {run_id} mixes check suites {previous_suite} and {check_suite_id}; one suite is required per run"
                )
        else:
            run_identity_by_id[run_id] = (run_attempt, check_suite_id)
        checks_by_run.setdefault(run_id, []).append((check, receipt))
    if observed_names != set(policy_branch_checks):
        missing = sorted(set(policy_branch_checks) - observed_names)
        extra = sorted(observed_names - set(policy_branch_checks))
        raise Problem(
            f"live branch observation branch checks do not match the policy "
            f"(missing={missing!r}, extra={extra!r})"
        )
    observed_check_ids = [check["check_run_id"] for check in branch_checks]
    if len(set(observed_check_ids)) != len(observed_check_ids):
        raise Problem("live branch observation repeats a branch check run id")
    if set(observed_check_ids) != set(receipt_by_check_run_id):
        raise Problem(
            "live branch observation branch checks do not match the validated CI authority receipts"
        )
    if len(checks_by_run) != 1:
        raise Problem(
            "live branch observation branch checks do not share exactly one current workflow run"
        )
    for run_id, group in checks_by_run.items():
        run_attempt, check_suite_id = run_identity_by_id[run_id]
        expected_jobs = {
            (check["job_id"], check["name"], check["check_run_id"]) for check, _receipt in group
        }
        job_lists = [check["jobs"] for check, _receipt in group]
        canonical_jobs = sorted(job_lists[0], key=lambda job: job["id"])
        if any(len(jobs) != len(canonical_jobs) for jobs in job_lists):
            raise Problem(
                f"branch run {run_id} attempt {run_attempt} checks carry incomplete jobs lists"
            )
        for jobs in job_lists[1:]:
            if not _strict_equal(sorted(jobs, key=lambda job: job["id"]), canonical_jobs):
                raise Problem(
                    f"branch run {run_id} attempt {run_attempt} checks carry contradictory jobs lists"
                )
        referenced_lists = [check["referenced_workflows"] for check, _receipt in group]
        if any(not _strict_equal(item, referenced_lists[0]) for item in referenced_lists[1:]):
            raise Problem(
                f"branch run {run_id} attempt {run_attempt} checks carry contradictory referenced workflows"
            )
        if any(
            check["workflow_path"] != group[0][0]["workflow_path"]
            or check["workflow_ref"] != group[0][0]["workflow_ref"]
            or check["workflow_blob_sha"] != group[0][0]["workflow_blob_sha"]
            or check["workflow_uses"] != group[0][0]["workflow_uses"]
            for check, _receipt in group
        ):
            raise Problem(
                f"branch run {run_id} attempt {run_attempt} checks carry contradictory workflow facts"
            )
        observed_jobs = {
            (job["id"], job["name"], job["check_run_id"]) for job in canonical_jobs
        }
        if observed_jobs != expected_jobs:
            raise Problem(
                f"branch run {run_id} attempt {run_attempt} jobs list is not the complete observed job set"
            )
    return obj


def reconcile_ci_evidence(
    *,
    phase: str,
    policy_path: str | Path,
    expectations_path: str | Path,
    candidate_dir: str | Path,
    dependency_lock: str | Path = "",
    inventory: str | Path = "",
    verification_dir: str | Path | None = None,
    staged_dir: str | Path | None = None,
    exception: str | Path = "",
    approved_digests: Any,
    branch_policy: Any,
    branch_receipts: Any,
    live_observation: Any,
    approval: Any = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Reconcile verified #31 evidence, #32 receipts and a fresh trusted live observation.

    This library entry point is for a trusted orchestrator only. It accepts no endpoint, token environment,
    reader or protected-context loader. The caller must supply the protected approved-digest context, protected
    policy/evidence/approval inputs, and a fresh live observation produced by
    `release_authority.verify_branch_ci_checks` with the orchestrator's trusted reader and clock. An optional
    monotonic clock callable defaults to real UTC system time. The returned record is a reconciliation input for
    issue #33, not an authorisation decision or proof; issue #33 owns the mandatory bridge integration and final
    promotion decision.
    """
    if phase not in PHASES:
        raise Problem(f"phase must be one of {', '.join(PHASES)}")
    decision_clock = _resolve_bridge_clock(clock)
    current_time = decision_clock.sample()
    approved = validate_approved_context(approved_digests)
    verified = load_verified_ci_evidence(
        policy_path=policy_path,
        expectations_path=expectations_path,
        candidate_dir=candidate_dir,
        dependency_lock=dependency_lock,
        inventory=inventory,
        verification_dir=verification_dir,
        staged_dir=staged_dir,
        exception=exception,
        approved_digests=approved,
        clock=decision_clock,
    )
    policy31 = verified["policy"]
    expectations = verified["expectations"]
    candidate = verified["candidate"]
    package = verified["package"]
    ci_receipt = package["ci_receipt"]
    verification = package["verification"]
    observations = package["observations"]
    repo = expectations["repository"]
    repo_id = expectations["repository_id"]
    commit = expectations["commit"]
    branch_policy_value = authority.validate_policy(branch_policy)
    if authority.digest_json(branch_policy_value) != approved["branch_policy_digest"]:
        raise Problem("branch policy digest does not match the approved independent context")
    if repo not in branch_policy_value["repositories"]:
        raise Problem(f"branch policy has no repository entry for {repo!r}")
    repo_policy = branch_policy_value["repositories"][repo]
    if repo_id != repo_policy["repository_id"]:
        raise Problem("repository id does not match the branch policy")
    if repo_id != ci_receipt["repository_id"] or repo_id != verification["repository_id"]:
        raise Problem("repository id does not match the signed candidate verification evidence")
    if ci_receipt["repository"] != repo or verification["repository"] != repo:
        raise Problem("repository does not match the signed verification evidence")
    if ci_receipt["commit"] != commit or verification["commit"] != commit:
        raise Problem("commit does not match the signed verification evidence")
    if candidate["repository"] != repo or candidate["commit"] != commit:
        raise Problem("candidate identity does not match the independent expectations")
    if expectations["profile"] != candidate["profile"] or expectations["profile"] != verification["profile"]:
        raise Problem("profile does not match the signed verification evidence")
    if policy31["repository"] != repo or policy31["profile"] != expectations["profile"]:
        raise Problem("#31 policy does not match the approved repository and profile")
    inventory_entry = next(
        (
            item
            for item in branch_policy_value["inventory"]["repositories"]
            if item["repository"] == repo
        ),
        None,
    )
    if inventory_entry is None or inventory_entry["profile"] != expectations["profile"]:
        raise Problem("branch policy inventory profile does not match the approved profile")
    authority._check_policy_revocations(
        branch_policy_value,
        repo,
        branch_commit=commit,
        callee_sha=repo_policy["publisher"]["callee"]["sha"],
        build_commit=repo_policy["build"]["commit"],
    )
    producer_keys, branch_keys = _validate_issuer_separation(
        policy31, branch_policy_value, repo
    )
    ci_authority_id = ci_receipt["authority"]["id"]
    if ci_authority_id not in producer_keys:
        raise Problem("#31 CI receipt authority is not a trusted #31 producer")

    approval_obj: dict[str, Any] | None = None
    if phase == "verification":
        if approval is not None:
            raise Problem("the verification phase must not carry a release approval")
    else:
        if approval is None:
            raise Problem(f"the {phase} phase requires an externally approved release approval")
        for field in ("bundle_digest", "release_manifest_sha256", "seal_record_digest"):
            if approved[field] is None:
                raise Problem(f"the {phase} phase requires approved independent {field}")
        approval_obj = authority.validate_approval(approval, branch_policy_value, repo)
        authority._validate_approval_window(approval_obj, repo_policy, current_time)
        authority._check_approval_operator(
            repo_policy, branch_policy_value, approval_obj, current_time
        )

    validated_receipts = _validate_branch_receipts_at(
        branch_policy_value,
        repo,
        branch_receipts,
        approved,
        current_time,
    )
    live = _validate_live_observation(
        live_observation,
        approved=approved,
        branch_policy=branch_policy_value,
        repo=repo,
        repo_id=repo_id,
        commit=commit,
        receipts=validated_receipts,
        approval_obj=approval_obj,
        phase=phase,
        current_time=current_time,
    )
    branch_checks = live["branch_checks"]
    receipts = live["ci_authority_receipts"]
    branch_checks_by_id = {item["check_run_id"]: item for item in branch_checks}
    if len(branch_checks_by_id) != len(branch_checks):
        raise Problem("current branch checks do not have unique check run ids")
    if len(receipts) != len(branch_checks):
        raise Problem("branch receipts do not cover the exact current branch check set")
    if {item["check_run_id"] for item in receipts} != set(branch_checks_by_id):
        raise Problem("branch receipts do not bind the exact current branch check run ids")

    ci_expected = expectations["ci"]
    if ci_receipt["workflow"] != ci_expected["workflow"]:
        raise Problem("signed CI receipt workflow does not match the independent expectations")
    ci_workflow = ci_expected["workflow"]
    if ci_workflow["repository"] != repo:
        raise Problem("#31 approved CI workflow must belong to the candidate repository")
    if ci_workflow["commit"] != commit:
        raise Problem("#31 approved CI workflow commit must equal the approved candidate commit")
    default_branch = live["default_branch"]
    expected_ref = f"refs/heads/{default_branch}"
    expected_workflow_ref = f"{repo}/{ci_workflow['path']}@refs/heads/{default_branch}"
    if ci_receipt["event"] != policy31["ci_event"]:
        raise Problem("signed CI receipt event does not match the approved #31 policy event")
    if ci_receipt["event"] != "push" or policy31["ci_event"] != "push":
        raise Problem("the branch CI event must be the approved push event")
    if ci_receipt["issuing_app_id"] != ci_expected["issuing_app_id"]:
        raise Problem("signed CI receipt App id does not match the independent expectations")
    if ci_receipt["run_id"] != ci_expected["run_id"] or ci_receipt["run_attempt"] != ci_expected["run_attempt"]:
        raise Problem("signed CI receipt run id or attempt does not match the independent expectations")
    expected_run_id = ci_expected["run_id"]
    expected_attempt = ci_expected["run_attempt"]
    expected_app_id = ci_expected["issuing_app_id"]

    branch_policy_checks = [
        check for check in repo_policy["required_checks"] if "branch" in check
    ]
    branch_policy_checks_by_name = {check["name"]: check for check in branch_policy_checks}
    if len(branch_policy_checks_by_name) != len(branch_policy_checks):
        raise Problem("branch policy has duplicate pre-tag branch check names")
    app_slug_by_name = {
        name: check["app_slug"] for name, check in branch_policy_checks_by_name.items()
    }
    categories_by_name = _inventory_required_check_categories(
        branch_policy_value, repo, app_slug_by_name
    )

    expected_jobs = ci_expected["jobs"]
    expected_by_id = {}
    expected_by_name = {}
    for job in expected_jobs:
        if job["id"] in expected_by_id or job["name"] in expected_by_name:
            raise Problem("independent expectations repeat a CI job id or name")
        expected_by_id[job["id"]] = job
        expected_by_name[job["name"]] = job
    expected_job_set = {
        (job["id"], job["name"], job["category"]) for job in expected_jobs
    }
    if {name for name in branch_policy_checks_by_name} != set(expected_by_name):
        raise Problem("branch policy branch checks do not match the approved CI job names")
    if set(categories_by_name) != set(expected_by_name):
        raise Problem("branch policy inventory checks do not match the approved CI job names")

    ci_jobs = ci_receipt["jobs"]
    if len({job["id"] for job in ci_jobs}) != len(ci_jobs):
        raise Problem("signed CI receipt repeats a job id")
    if len({job["name"] for job in ci_jobs}) != len(ci_jobs):
        raise Problem("signed CI receipt repeats a job name")
    ci_job_set = {(job["id"], job["name"], job["category"]) for job in ci_jobs}
    if ci_job_set != expected_job_set:
        raise Problem("signed CI receipt jobs do not match the approved exact job ids, names and categories")
    if any(job["conclusion"] != "success" for job in ci_jobs):
        raise Problem("signed CI receipt contains a non-successful job")

    ci_observations = [
        check for check in observations["checks"] if check["source"] == "ci"
    ]
    if len(ci_observations) != len(expected_jobs):
        raise Problem("signed candidate observations do not cover the exact CI job set")
    observed_set = {
        (check["name"], check["category"], check["conclusion"]) for check in ci_observations
    }
    expected_observation_set = {
        (job["name"], job["category"], "success") for job in expected_jobs
    }
    if observed_set != expected_observation_set:
        raise Problem("signed candidate observations do not match the approved CI jobs")
    if any(
        check["exit_code"] is not None or check["reviewed"] is not True
        for check in ci_observations
    ):
        raise Problem("signed candidate CI observations are malformed")

    verification_checks = verification["checks"]
    ci_release_checks = [
        check
        for check in verification_checks
        if check["issuer"] == ci_authority_id
    ]
    if len(ci_release_checks) != len(expected_jobs):
        raise Problem("signed verification checks do not cover the exact CI job set")
    release_check_set = {
        (
            check["name"],
            check["category"],
            check["conclusion"],
            check["run_id"],
            check["attempt"],
        )
        for check in ci_release_checks
    }
    expected_release_check_set = {
        (
            job["name"],
            job["category"],
            "success",
            expected_run_id,
            expected_attempt,
        )
        for job in expected_jobs
    }
    if release_check_set != expected_release_check_set:
        raise Problem("signed verification checks do not match the approved CI jobs and run")

    receipt_by_check_id = {receipt["check_run_id"]: receipt for receipt in receipts}
    tuples = set()
    observed_run_suite: set[tuple[int, int, int]] = set()
    observed_app_ids: set[int] = set()
    observed_app_slugs: set[str] = set()
    successful_jobs: list[dict[str, Any]] = []
    for check in branch_checks:
        receipt = receipt_by_check_id[check["check_run_id"]]
        name = check["name"]
        if name not in expected_by_name:
            raise Problem(f"branch check {name!r} is not an approved CI job")
        expected_job = expected_by_name[name]
        policy_check = branch_policy_checks_by_name[name]
        if (
            check["job_id"] != receipt["job_id"]
            or check["run_id"] != receipt["run_id"]
            or check["run_attempt"] != receipt["run_attempt"]
            or check["check_suite_id"] != receipt["check_suite_id"]
            or check["job_name"] != receipt["job_name"]
            or check["job_check_run_url"] != receipt["job_check_run_url"]
        ):
            raise Problem(f"branch receipt for {name!r} does not bind the live check, job and run")
        if check["check_status"] != "completed" or check["check_conclusion"] != "success":
            raise Problem(f"current branch check {name!r} check_status or check_conclusion is not completed success")
        if check["reusable"] is not False:
            raise Problem(f"current branch check {name!r} reusable flag contradicts the branch policy")
        if (
            check["job_status"] != "completed"
            or check["job_conclusion"] != "success"
            or check["run"]["status"] != "completed"
            or check["run"]["conclusion"] != "success"
        ):
            raise Problem(f"current branch check {name!r} is not a successful completed job")
        if (
            check["run"]["id"] != check["run_id"]
            or check["run"]["attempt"] != check["run_attempt"]
            or check["run"]["check_suite_id"] != check["check_suite_id"]
        ):
            raise Problem(f"current branch check {name!r} nested run facts contradict the check")
        if not isinstance(check.get("jobs"), list) or not check["jobs"] or not any(
            isinstance(job, dict)
            and job.get("id") == check["job_id"]
            and job.get("name") == check["job_name"]
            and job.get("check_run_id") == check["check_run_id"]
            and job.get("run_id") == check["run_id"]
            and job.get("run_attempt") == check["run_attempt"]
            and job.get("head_sha") == commit
            and job.get("status") == "completed"
            and job.get("conclusion") == "success"
            for job in check.get("jobs", [])
        ):
            raise Problem(f"current branch check {name!r} jobs list is incomplete or contradictory")
        if (
            receipt["job_id"] != expected_job["id"]
            or receipt["job_name"] != expected_job["name"]
            or receipt["check_name"] != expected_job["name"]
            or receipt["job_name"] != receipt["check_name"]
            or categories_by_name[name] != expected_job["category"]
        ):
            raise Problem(
                f"branch receipt jobs do not match the approved exact job ids, names and categories for {name!r}"
            )
        if (
            receipt["app_id"] != expected_app_id
            or check["app_id"] != expected_app_id
            or policy_check["app_id"] != expected_app_id
            or receipt["app_slug"] != policy_check["app_slug"]
            or check["app_slug"] != policy_check["app_slug"]
        ):
            raise Problem(f"branch receipt App does not match the approved CI App for {name!r}")
        if (
            receipt["workflow_path"] != ci_workflow["path"]
            or check["workflow_path"] != ci_workflow["path"]
            or policy_check["workflow_path"] != ci_workflow["path"]
            or receipt["workflow_sha"] != commit
            or receipt["workflow_blob_sha"] != approved["workflow_blob_sha"]
            or check["workflow_blob_sha"] != approved["workflow_blob_sha"]
            or (
                "workflow_blob_sha" in policy_check
                and policy_check["workflow_blob_sha"] != approved["workflow_blob_sha"]
            )
            or receipt["workflow_ref"] != expected_workflow_ref
            or check["workflow_ref"] != expected_workflow_ref
        ):
            raise Problem(f"branch workflow path, SHA, blob or ref does not match for {name!r}")
        if (
            receipt["run_event"] != "push"
            or check["event"] != "push"
            or check["run"]["event"] != "push"
            or receipt["run_event"] != check["run"]["event"]
            or policy_check["event"] != "push"
            or receipt["ref"] != expected_ref
            or receipt["ref_type"] != "branch"
            or receipt["branch"] != default_branch
            or receipt["run_head_branch"] != default_branch
            or check["branch"] != default_branch
            or check["head_branch"] != default_branch
            or check["run"]["head_branch"] != default_branch
            or receipt["run_head_branch"] != check["run"]["head_branch"]
            or receipt["run_path"] != ci_workflow["path"]
            or check["run"]["path"] != ci_workflow["path"]
            or receipt["run_head_sha"] != commit
            or check["commit"] != commit
            or check["run"]["head_sha"] != commit
            or check["repository"] != repo
            or check["repository_id"] != repo_id
            or receipt["run_repository_id"] != repo_id
            or receipt["run_head_repository_id"] != repo_id
            or check["run"]["repository_id"] != repo_id
            or receipt["run_repository_id"] != check["run"]["repository_id"]
            or check["run"]["head_repository_id"] != repo_id
            or receipt["run_head_repository_id"] != check["run"]["head_repository_id"]
        ):
            raise Problem(f"branch event, ref, repository or commit does not match for {name!r}")
        if (
            receipt["run_id"] != expected_run_id
            or receipt["run_attempt"] != expected_attempt
            or check["run_id"] != expected_run_id
            or check["run_attempt"] != expected_attempt
            or check["run"]["id"] != expected_run_id
            or check["run"]["attempt"] != expected_attempt
            or check["run"]["check_suite_id"] != receipt["check_suite_id"]
            or receipt["run_check_suite_id"] != receipt["check_suite_id"]
        ):
            raise Problem(f"branch run, suite or attempt does not match the approved CI run for {name!r}")
        observed_run_suite.add(
            (receipt["run_id"], receipt["run_attempt"], receipt["check_suite_id"])
        )
        observed_app_ids.add(check["app_id"])
        observed_app_slugs.add(check["app_slug"])
        if len(receipt["oidc_claims"].get("jti", "")) == 0:
            raise Problem(f"branch receipt OIDC claims for {name!r} are incomplete")
        tuples.add((receipt["job_id"], receipt["check_name"], categories_by_name[name]))
        successful_jobs.append(
            {
                "id": receipt["job_id"],
                "name": receipt["check_name"],
                "category": categories_by_name[name],
                "conclusion": check["job_conclusion"],
                "check_run_id": receipt["check_run_id"],
                "check_suite_id": receipt["check_suite_id"],
                "job_check_run_url": receipt["job_check_run_url"],
                "receipt_id": receipt["receipt_id"],
                "receipt_digest": receipt["receipt_digest"],
            }
        )
    if tuples != expected_job_set:
        raise Problem("reconciled branch jobs do not match the approved exact job ids, names and categories")
    if len(observed_run_suite) != 1:
        raise Problem("reconciled branch receipts do not share one run, suite and attempt")
    if len(observed_app_ids) != 1 or observed_app_ids != {expected_app_id}:
        raise Problem("reconciled branch checks do not share the approved App id")
    if len(observed_app_slugs) != 1:
        raise Problem("reconciled branch checks do not share one issuing App slug")
    if len({item["workflow_blob_sha"] for item in branch_checks}) != 1:
        raise Problem("reconciled branch checks do not share one workflow blob OID")
    if any(item["workflow_path"] != ci_workflow["path"] for item in branch_checks):
        raise Problem("reconciled branch checks do not share the approved CI workflow path")
    successful_jobs.sort(key=lambda item: (item["id"], item["name"], item["category"]))

    approval_summary: dict[str, Any] | None = None
    staged = verified["staged"]
    if phase != "verification":
        assert approval_obj is not None
        if (
            approval_obj["repository"] != repo
            or approval_obj["repository_id"] != repo_id
            or approval_obj["commit"] != commit
            or approval_obj["profile"] != expectations["profile"]
            or approval_obj["policy_digest"] != approved["branch_policy_digest"]
        ):
            raise Problem("approval does not bind the reconciled repository, commit, profile and policy")
        if approval_obj["tag"] != expectations["tag"] or approval_obj["version"] != expectations["version"]:
            raise Problem("approval tag or version does not match the independent expectations")
        approval_checks = {item["name"]: item for item in approval_obj["checks"]}
        if set(approval_checks) != set(branch_policy_checks_by_name):
            raise Problem("approval checks do not match the current pre-tag branch checks")
        for check in branch_checks:
            approved_check = approval_checks[check["name"]]
            receipt = receipt_by_check_id[check["check_run_id"]]
            if (
                approved_check["app_id"] != expected_app_id
                or approved_check["app_id"] != check["app_id"]
                or approved_check["app_slug"] != check["app_slug"]
                or approved_check["check_run_id"] != check["check_run_id"]
                or approved_check["check_suite_id"] != check["check_suite_id"]
                or approved_check["run_id"] != check["run_id"]
                or approved_check["run_attempt"] != check["run_attempt"]
                or approved_check["workflow_blob_sha"] != approved["workflow_blob_sha"]
                or receipt["check_suite_id"] != approved_check["check_suite_id"]
                or receipt["run_id"] != approved_check["run_id"]
                or receipt["run_attempt"] != approved_check["run_attempt"]
            ):
                raise Problem(f"approval check {check['name']!r} does not bind the reconciled evidence")
        if approved["bundle_digest"] != approval_obj["bundle_digest"]:
            raise Problem("approval bundle digest does not match the approved independent bundle digest")
        if approved["release_manifest_sha256"] != approval_obj["release_manifest_sha256"]:
            raise Problem("approval release manifest digest does not match the approved independent context")
        if approved["seal_record_digest"] != approval_obj["seal_record_digest"]:
            raise Problem("approval seal record digest does not match the approved independent context")
        if staged is not None:
            seal_record = staged["seal"]
            sealed_bundle = staged["sealed_bundle"]
            if approval_obj["bundle_digest"] != seal_record["bundle_digest"]:
                raise Problem("approval bundle digest does not match the staged signed evidence")
            if approval_obj["release_manifest_sha256"] != sealed_bundle["release_manifest_sha256"]:
                raise Problem("approval release manifest digest does not match the staged signed bundle")
            if approval_obj["seal_record_digest"] != authority.digest_json(sealed_bundle):
                raise Problem("approval seal record digest does not match the staged signed bundle")
            if approval_obj["bundle_digest"] != verified["staged"]["bundle_digest"]:
                raise Problem("approval bundle digest does not match the verified staged bundle")
        approval_summary = {
            "approval_id": approval_obj["approval_id"],
            "approval_digest": authority.approval_digest(approval_obj),
            "policy_digest": approval_obj["policy_digest"],
            "bundle_digest": approval_obj["bundle_digest"],
            "release_manifest_sha256": approval_obj["release_manifest_sha256"],
            "seal_record_digest": approval_obj["seal_record_digest"],
            "operator": approval_obj["operator"],
            "issued_at": approval_obj["issued_at"],
            "expires_at": approval_obj["expires_at"],
        }
    elif staged is not None:
        if approved["bundle_digest"] is None:
            raise Problem("staged #31 evidence requires an approved independent bundle digest")

    # Final time-sensitive pass at decision completion after every file/read step, with no new reads or network.
    completed_time = decision_clock.sample()
    if approval_obj is not None:
        authority._validate_approval_window(approval_obj, repo_policy, completed_time)
        authority._check_approval_operator(
            repo_policy, branch_policy_value, approval_obj, completed_time
        )
    completed_receipts = _validate_branch_receipts_at(
        branch_policy_value,
        repo,
        branch_receipts,
        approved,
        completed_time,
    )
    live = _validate_live_observation(
        live_observation,
        approved=approved,
        branch_policy=branch_policy_value,
        repo=repo,
        repo_id=repo_id,
        commit=commit,
        receipts=completed_receipts,
        approval_obj=approval_obj,
        phase=phase,
        current_time=completed_time,
    )
    if verified["staged"] is not None:
        try:
            protocol.validate_bundle(
                verified["staged"]["sealed_bundle"],
                as_of=completed_time.date().isoformat(),
            )
        except protocol.Problem as error:
            raise Problem(f"staged sealed bundle: {error}") from error

    run_id, run_attempt, check_suite_id = next(iter(observed_run_suite))
    result: dict[str, Any] = {
        "schema": SCHEMA_RECONCILIATION,
        "kind": KIND_RECONCILIATION,
        "phase": phase,
        "repository": repo,
        "repository_id": repo_id,
        "tag": expectations["tag"],
        "version": expectations["version"],
        "profile": expectations["profile"],
        "commit": commit,
        "event": policy31["ci_event"],
        "ref": expected_ref,
        "workflow": {
            "repository": repo,
            "path": ci_workflow["path"],
            "sha": commit,
            "blob_sha": approved["workflow_blob_sha"],
            "ref": expected_workflow_ref,
        },
        "app": {
            "id": expected_app_id,
            "slug": next(iter(observed_app_slugs)),
        },
        "run": {
            "id": run_id,
            "attempt": run_attempt,
            "check_suite_id": check_suite_id,
            "event": policy31["ci_event"],
            "head_branch": default_branch,
            "head_sha": commit,
        },
        "jobs": successful_jobs,
        "ci_evidence": {
            "format": seal.SCHEMA_CI_RECEIPT,
            "authority_id": ci_authority_id,
            "authority_key_sha256": _sha256_hex(producer_keys[ci_authority_id]),
            "ci_receipt_sha256": approved["ci_receipt_sha256"],
            "ci_receipt_signature_sha256": approved["ci_receipt_signature_sha256"],
            "verification_sha256": approved["verification_sha256"],
            "verification_signature_sha256": approved["verification_signature_sha256"],
            "policy_sha256": approved["policy_sha256"],
            "expectations_sha256": approved["expectations_sha256"],
            "bundle_digest": verified["staged"]["bundle_digest"] if staged is not None else None,
            "candidate_digest": expectations["candidate_digest"],
            "candidate_manifest_sha256": verified["manifest_sha256"],
        },
        "branch_receipts": [
            {
                "format": authority.CI_AUTHORITY_RECEIPT_KIND,
                "receipt_id": receipt["receipt_id"],
                "receipt_digest": receipt["receipt_digest"],
                "authority_id": receipt["authority_id"],
                "authority_key_sha256": _sha256_hex(branch_keys[receipt["authority_id"]]),
                "policy_digest": receipt["policy_digest"],
                "check_name": receipt["check_name"],
                "check_run_id": receipt["check_run_id"],
                "check_suite_id": receipt["check_suite_id"],
                "job_id": receipt["job_id"],
                "job_name": receipt["job_name"],
                "run_id": receipt["run_id"],
                "run_attempt": receipt["run_attempt"],
                "verified_at": receipt["verified_at"],
            }
            for receipt in receipts
        ],
        "approved": {
            "branch_policy_digest": approved["branch_policy_digest"],
            "branch_receipt_digests": list(approved["branch_receipt_digests"]),
            "workflow_blob_sha": approved["workflow_blob_sha"],
            "bundle_digest": approved["bundle_digest"],
            "release_manifest_sha256": approved["release_manifest_sha256"],
            "seal_record_digest": approved["seal_record_digest"],
        },
        "approval": approval_summary,
        "decided_at": authority._format_timestamp(completed_time),
    }
    result["reconciliation_digest"] = authority.digest_json(result)
    return result

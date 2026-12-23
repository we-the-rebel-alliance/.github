#!/usr/bin/env python3
"""Trusted GitHub evidence reader and fail-closed release authority gate.

The module reads GitHub platform evidence over GET only, verifies caller and callee workflow identity with the
signed GitHub Actions OIDC token, and decides whether a short-lived approval may tag or publish the exact candidate.
Official API references are in docs/reference/release-authority.md.

The reader accepts no caller-supplied identity or check result as proof. It pages every list endpoint, binds check
runs to their check suite, current workflow run attempt and job, ignores only proved same-run superseded earlier
attempts, verifies workflow files by Git blob OID at the exact commit, checks the annotated tag object and its peeled
commit, and verifies the seal, family attestation and fresh upstream publication receipts. Pre-tag full-ref OIDC
evidence can be staged as durable signed per-running-job identity receipts while jobs are active and revalidated
against the completed joined branch run, live checks, immutable attempt scope, current policy digest and retractions
at later approval, resume and promotion. Resume authorisations are authenticated by an embedded original approval
record whose 64-hex digest matches the immutable accepted #30 ledger evidence and exact ledger entry fields. Missing,
ambiguous, stale, skipped, failed, superseded or lookalike evidence fails closed.

The final workflow integration, the shared schema types, the seal producer and the durable ledger are owned by the
other release lanes. This module keeps those joins as closed, explicit records and adapters. `verify` alone is not
sufficient to authorise promotion: it does not load or reconcile the signed #31 candidate evidence. Issue #33 owns
that mandatory bridge integration, the durable ledger and the final promotion decision.

Run: python3 scripts/release_authority.py --help
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import jwt
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import release_protocol as protocol

SCHEMA = 1
POLICY_SCHEMA = 2
DECISION_SCHEMA = 2
API_VERSION = "2022-11-28"
DEFAULT_API_URL = "https://api.github.com"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
OIDC_JWKS_URI = "https://token.actions.githubusercontent.com/.well-known/jwks"
GITHUB_ACTIONS_APP_ID = 15368
GITHUB_ACTIONS_APP_SLUG = "github-actions"
# #32 pre-tag OIDC evidence receipt. This is intentionally distinct from #31's minisign
# beta-release-ci-receipt/v1 producer receipt consumed by scripts/release_seal.py.
CI_AUTHORITY_RECEIPT_KIND = "release_ci_authority_receipt"
CI_AUTHORITY_RECEIPT_SIGNATURE_ALGORITHM = "ed25519"
CI_AUTHORITY_RECEIPT_BUNDLE_KIND = "release_ci_authority_receipt_bundle"
CI_JOB_IDENTITY_SCOPE = "pre_tag_branch_job_identity"
CI_JOB_IDENTITY_EVIDENCE_KIND = "branch_job_identity"

PROFILES = protocol.PROFILES
VISIBILITIES = ("public", "private")
RUNNER_ENVIRONMENTS = ("self-hosted", "github-hosted")
OPERATOR_ROLES = ("owner", "delegate")

OID = re.compile(r"^[0-9a-f]{40}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
BETA_TAG = protocol.BETA_TAG
BETA_VERSION = protocol.BETA_VERSION
REPO_NAME = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
WORKFLOW_PATH = re.compile(r"^\.github/workflows/[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml$")
BRANCH_NAME = re.compile(r"^[A-Za-z0-9._/-]+$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")
TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$")
OIDC_ALGORITHMS = ("RS256",)

# Reuse the shared release protocol's Problem class so the shared validators and this gate fail with one type.
Problem = protocol.Problem


# ---------------------------------------------------------------------------------------------------------------
# Strict values, canonical JSON and digests
# ---------------------------------------------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise Problem(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def loads_strict(text: str, where: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as error:
        raise Problem(f"{where} is not valid JSON: {error}") from error
    except Problem as error:
        raise Problem(f"{where}: {error}") from error


def load_json_file(path: Path, where: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise Problem(f"{where} cannot be read: {error}") from error
    return loads_strict(text, where)


def canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise Problem(f"cannot canonicalise JSON: {error}") from error


def digest_json(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value)).hexdigest()


def approval_digest(value: Any) -> str:
    """Exact 64-hex SHA-256 of a closed approval record, matching the #30 ledger approval_digest field."""
    if not isinstance(value, dict):
        raise Problem("the original approval record must be a JSON object")
    return hashlib.sha256(canonical_json(value)).hexdigest()


def sha256_hex(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def git_blob_oid(content: bytes) -> str:
    header = f"blob {len(content)}\0".encode("ascii")
    return hashlib.sha1(header + content).hexdigest()


def _dict(value: Any, where: str, allowed: tuple[str, ...], required: tuple[str, ...] = ()) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Problem(f"{where} is not a JSON object")
    missing = [key for key in required if key not in value]
    if missing:
        raise Problem(f"{where} is missing {', '.join(missing)}")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise Problem(f"{where} has unknown fields: {', '.join(unknown)}")
    for key in value:
        if not isinstance(key, str):
            raise Problem(f"{where} has a non-string field")
    return value


def _string(
    value: Any,
    where: str,
    *,
    pattern: re.Pattern[str] | None = None,
    minimum: int = 1,
    maximum: int | None = None,
) -> str:
    if not isinstance(value, str):
        raise Problem(f"{where} is not a string")
    if len(value) < minimum:
        raise Problem(f"{where} is too short")
    if maximum is not None and len(value) > maximum:
        raise Problem(f"{where} is too long")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise Problem(f"{where} has an invalid format")
    return value


def _bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise Problem(f"{where} is not a boolean")
    return value


def _int(value: Any, where: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise Problem(f"{where} is not an integer")
    if minimum is not None and value < minimum:
        raise Problem(f"{where} is below {minimum}")
    if maximum is not None and value > maximum:
        raise Problem(f"{where} is above {maximum}")
    return value


def _list(value: Any, where: str, *, minimum: int = 0) -> list[Any]:
    if not isinstance(value, list):
        raise Problem(f"{where} is not a list")
    if len(value) < minimum:
        raise Problem(f"{where} has fewer than {minimum} items")
    return value


def _enum(value: Any, where: str, choices: tuple[str, ...]) -> str:
    text = _string(value, where)
    if text not in choices:
        raise Problem(f"{where} is not one of {', '.join(choices)}")
    return text


def _oid(value: Any, where: str) -> str:
    return _string(value, where, pattern=OID)


def _sha256(value: Any, where: str) -> str:
    return _string(value, where, pattern=SHA256_HEX)


def _digest(value: Any, where: str) -> str:
    return _string(value, where, pattern=DIGEST)


def _repo(value: Any, where: str) -> str:
    return _string(value, where, pattern=REPO_NAME)


def _identity(value: Any, where: str) -> dict[str, Any]:
    identity = _dict(value, where, ("id", "login"), ("id", "login"))
    _int(identity["id"], f"{where}.id", minimum=1)
    _string(identity["login"], f"{where}.login", pattern=LOGIN)
    return identity


def _tagger_identity(value: Any, where: str) -> dict[str, Any]:
    tagger = _dict(value, where, ("name", "email"), ("name", "email"))
    _string(tagger["name"], f"{where}.name", maximum=256)
    _string(tagger["email"], f"{where}.email", pattern=EMAIL, maximum=320)
    return tagger


def parse_timestamp(value: Any, where: str) -> datetime:
    text = _string(value, where, pattern=TIMESTAMP)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise Problem(f"{where} is not a valid timestamp") from error
    if parsed.tzinfo is None:
        raise Problem(f"{where} has no timezone")
    return parsed.astimezone(timezone.utc)


def _timestamp(value: Any, where: str) -> datetime:
    return parse_timestamp(value, where)


def _now(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise Problem("now must be timezone aware")
    return value.astimezone(timezone.utc)


class _DecisionClock:
    """Monotonic-invocation decision clock that rejects backwards time."""

    def __init__(self, source: Callable[[], datetime]):
        if not callable(source):
            raise Problem("clock must be callable")
        self._source = source
        self._last: datetime | None = None

    def sample(self) -> datetime:
        value = self._source()
        if not isinstance(value, datetime):
            raise Problem("the decision clock did not return a datetime")
        if value.tzinfo is None:
            raise Problem("the decision clock must be timezone aware")
        value = value.astimezone(timezone.utc)
        if self._last is not None and value < self._last:
            raise Problem("the decision clock moved backwards")
        self._last = value
        return value

    def __call__(self) -> datetime:
        return self.sample()


def _resolve_clock(
    now: datetime | Callable[[], datetime] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> _DecisionClock:
    if now is not None and clock is not None:
        raise Problem("pass either now or clock, not both")
    selected: Any = clock if clock is not None else now
    if isinstance(selected, _DecisionClock):
        return selected
    if selected is None:
        return _DecisionClock(lambda: datetime.now(timezone.utc))
    if isinstance(selected, datetime):
        if selected.tzinfo is None:
            raise Problem("now must be timezone aware")
        fixed = selected.astimezone(timezone.utc)
        return _DecisionClock(lambda: fixed)
    if callable(selected):
        return _DecisionClock(selected)
    raise Problem("now must be a timezone-aware datetime or clock")


def _seconds_between(earlier: datetime, later: datetime) -> float:
    return (later - earlier).total_seconds()


# ---------------------------------------------------------------------------------------------------------------
# Closed record validation: policy, approval, seal, family attestation and receipts
# ---------------------------------------------------------------------------------------------------------------


def _validate_oidc_policy(value: Any) -> dict[str, Any]:
    oidc = _dict(
        value,
        "policy.oidc",
        ("issuer", "jwks_uri", "audience", "max_token_age_seconds"),
        ("issuer", "jwks_uri", "audience", "max_token_age_seconds"),
    )
    if oidc["issuer"] != OIDC_ISSUER:
        raise Problem(f"policy.oidc.issuer must be {OIDC_ISSUER}")
    if oidc["jwks_uri"] != OIDC_JWKS_URI:
        raise Problem(f"policy.oidc.jwks_uri must be {OIDC_JWKS_URI}")
    _string(oidc["audience"], "policy.oidc.audience", minimum=1, maximum=512)
    _int(oidc["max_token_age_seconds"], "policy.oidc.max_token_age_seconds", minimum=1, maximum=3600)
    return oidc


def _validate_revocations(value: Any) -> dict[str, Any]:
    rev = _dict(
        value,
        "policy.revocations",
        (
            "repositories",
            "operators",
            "operator_ids",
            "workflow_shas",
            "ci_receipt_digests",
            "ci_receipt_ids",
            "ci_authority_ids",
        ),
        ("repositories", "operators", "operator_ids", "workflow_shas"),
    )
    repos = _list(rev["repositories"], "policy.revocations.repositories")
    for index, item in enumerate(repos):
        _repo(item, f"policy.revocations.repositories[{index}]")
    if len({item.casefold() for item in repos}) != len(repos):
        raise Problem("policy.revocations.repositories has duplicates")
    logins = _list(rev["operators"], "policy.revocations.operators")
    for index, item in enumerate(logins):
        _string(item, f"policy.revocations.operators[{index}]", pattern=LOGIN)
    if len({item.casefold() for item in logins}) != len(logins):
        raise Problem("policy.revocations.operators has duplicates")
    ids = _list(rev["operator_ids"], "policy.revocations.operator_ids")
    for index, item in enumerate(ids):
        _int(item, f"policy.revocations.operator_ids[{index}]", minimum=1)
    if len(set(ids)) != len(ids):
        raise Problem("policy.revocations.operator_ids has duplicates")
    shas = _list(rev["workflow_shas"], "policy.revocations.workflow_shas")
    for index, item in enumerate(shas):
        _oid(item, f"policy.revocations.workflow_shas[{index}]")
    if len(set(shas)) != len(shas):
        raise Problem("policy.revocations.workflow_shas has duplicates")
    if "ci_receipt_digests" in rev:
        digests = _list(rev["ci_receipt_digests"], "policy.revocations.ci_receipt_digests")
        for index, item in enumerate(digests):
            _digest(item, f"policy.revocations.ci_receipt_digests[{index}]")
        if len(set(digests)) != len(digests):
            raise Problem("policy.revocations.ci_receipt_digests has duplicates")
    if "ci_receipt_ids" in rev:
        receipt_ids = _list(rev["ci_receipt_ids"], "policy.revocations.ci_receipt_ids")
        for index, item in enumerate(receipt_ids):
            _string(item, f"policy.revocations.ci_receipt_ids[{index}]", pattern=IDENTIFIER)
        if len(set(receipt_ids)) != len(receipt_ids):
            raise Problem("policy.revocations.ci_receipt_ids has duplicates")
    if "ci_authority_ids" in rev:
        authority_ids = _list(rev["ci_authority_ids"], "policy.revocations.ci_authority_ids")
        for index, item in enumerate(authority_ids):
            _string(item, f"policy.revocations.ci_authority_ids[{index}]", pattern=IDENTIFIER)
        if len(set(authority_ids)) != len(authority_ids):
            raise Problem("policy.revocations.ci_authority_ids has duplicates")
    return rev


def _check_policy_revocations(
    policy: dict[str, Any],
    repo: str,
    *,
    branch_commit: str | None = None,
    callee_sha: str | None = None,
    build_commit: str | None = None,
) -> None:
    """Enforce every repository and workflow SHA revocation on every authority path.

    The branch CI workflow, the central publisher callee and the independently reviewed build workflow are
    separate identities. A decision, receipt staging call, branch observation hook or bridge reconciliation must
    reject revocation of any of them, not only the subset that path happens to name directly.
    """
    revocations = policy["revocations"]
    if repo.casefold() in {item.casefold() for item in revocations["repositories"]}:
        raise Problem(f"repository {repo!r} is revoked by policy")
    revoked = set(revocations["workflow_shas"])
    if branch_commit is not None and branch_commit in revoked:
        raise Problem("the branch CI workflow commit OID is revoked by policy")
    if callee_sha is not None and callee_sha in revoked:
        raise Problem("the publisher callee workflow OID is revoked by policy")
    if build_commit is not None and build_commit in revoked:
        raise Problem("the build workflow OID is revoked by policy")


def _decode_ed25519_public_key(value: Any, where: str) -> bytes:
    text = _string(value, where, minimum=1, maximum=1024)
    if text.startswith("-----BEGIN"):
        try:
            loaded = serialization.load_pem_public_key(text.encode("ascii"))
        except (ValueError, TypeError) as error:
            raise Problem(f"{where} is not a valid Ed25519 public key PEM") from error
        if not isinstance(loaded, Ed25519PublicKey):
            raise Problem(f"{where} must be an Ed25519 public key")
        return loaded.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise Problem(f"{where} is not valid base64") from error
    if len(raw) != 32:
        raise Problem(f"{where} must encode a 32-byte Ed25519 public key")
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as error:
        raise Problem(f"{where} is not an Ed25519 public key") from error
    return raw


def _validate_ci_authorities(value: Any, where: str) -> list[dict[str, Any]]:
    authorities = _list(value, where, minimum=1)
    ids: set[str] = set()
    keys: set[bytes] = set()
    for index, item in enumerate(authorities):
        entry_where = f"{where}[{index}]"
        entry = _dict(
            item,
            entry_where,
            ("id", "public_key", "not_before", "expires_at"),
            ("id", "public_key"),
        )
        authority_id = _string(entry["id"], f"{entry_where}.id", pattern=IDENTIFIER)
        if authority_id in ids:
            raise Problem(f"{where} repeats authority id {authority_id!r}")
        ids.add(authority_id)
        raw_key = _decode_ed25519_public_key(entry["public_key"], f"{entry_where}.public_key")
        if raw_key in keys:
            raise Problem(f"{where} repeats a public key")
        keys.add(raw_key)
        for field in ("not_before", "expires_at"):
            if field in entry:
                _timestamp(entry[field], f"{entry_where}.{field}")
        if "not_before" in entry and "expires_at" in entry:
            if _timestamp(entry["not_before"], f"{entry_where}.not_before") >= _timestamp(
                entry["expires_at"], f"{entry_where}.expires_at"
            ):
                raise Problem(f"{entry_where} has a contradictory not_before and expires_at")
    return authorities


def _repo_ci_authorities(policy: dict[str, Any], repo: str) -> list[dict[str, Any]]:
    repo_policy = policy["repositories"][repo]
    if "ci_authorities" in repo_policy:
        return repo_policy["ci_authorities"]
    return policy.get("ci_authorities", [])


def _trusted_ci_authority(
    policy: dict[str, Any], repo: str, authority_id: str, now: datetime
) -> dict[str, Any]:
    _string(authority_id, "CI authority id", pattern=IDENTIFIER)
    revocations = policy["revocations"]
    if authority_id in revocations.get("ci_authority_ids", []):
        raise Problem(f"CI authority {authority_id!r} is revoked by policy")
    matches = [
        entry for entry in _repo_ci_authorities(policy, repo) if entry["id"] == authority_id
    ]
    if len(matches) != 1:
        raise Problem(f"policy does not trust CI authority {authority_id!r} for {repo}")
    authority = matches[0]
    if "not_before" in authority and now < _timestamp(authority["not_before"], f"CI authority {authority_id}.not_before"):
        raise Problem(f"CI authority {authority_id!r} is not active yet")
    if "expires_at" in authority and now >= _timestamp(authority["expires_at"], f"CI authority {authority_id}.expires_at"):
        raise Problem(f"CI authority {authority_id!r} has expired")
    _decode_ed25519_public_key(authority["public_key"], f"CI authority {authority_id}.public_key")
    return authority


def _validate_signing_policy(value: Any, where: str) -> dict[str, Any]:
    signing = _dict(
        value,
        where,
        ("allow_exception",),
        ("allow_exception",),
    )
    _bool(signing["allow_exception"], f"{where}.allow_exception")
    return signing


def _inventory_entry(policy: dict[str, Any], repo: str) -> dict[str, Any]:
    for entry in policy["inventory"]["repositories"]:
        if entry["repository"] == repo:
            return entry
    raise Problem(f"policy.inventory has no entry for {repo!r}")


def _workflow_job_uses(content: bytes, where: str) -> list[dict[str, str]]:
    """Extract exact job-level reusable workflow `uses` edges from verified workflow bytes."""
    try:
        document = yaml.safe_load(content.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as error:
        raise Problem(f"{where} is not valid UTF-8 workflow YAML") from error
    if document is None:
        return []
    if not isinstance(document, dict):
        raise Problem(f"{where} workflow root is not a mapping")
    jobs = document.get("jobs")
    if jobs is None:
        return []
    if not isinstance(jobs, dict):
        raise Problem(f"{where} workflow jobs is not a mapping")
    uses_entries: list[dict[str, str]] = []
    for job_id, job in jobs.items():
        if not isinstance(job_id, str) or not job_id:
            raise Problem(f"{where} workflow has an invalid job id")
        if not isinstance(job, dict):
            raise Problem(f"{where} workflow job {job_id!r} is not a mapping")
        uses = job.get("uses")
        if uses is None:
            continue
        if not isinstance(uses, str):
            raise Problem(f"{where} workflow job {job_id!r} uses is not a string")
        uses = uses.strip()
        if not uses or any(character.isspace() for character in uses):
            raise Problem(f"{where} workflow job {job_id!r} uses is invalid")
        uses_entries.append({"job_id": job_id, "uses": uses})
    return sorted(uses_entries, key=lambda item: (item["job_id"], item["uses"]))


def _validate_workflow_path(value: Any, where: str) -> str:
    return _string(value, where, pattern=WORKFLOW_PATH)


def _validate_referenced_workflow_ref(value: Any, where: str) -> None:
    if value is not None:
        if not isinstance(value, str) or not value or any(character.isspace() for character in value):
            raise Problem(f"{where} must be a non-empty ref string or null")


def _validate_caller_policy(value: Any, repo: str, where: str) -> dict[str, Any]:
    caller = _dict(
        value,
        where,
        ("repository", "path", "blob_sha"),
        ("repository", "path"),
    )
    _repo(caller["repository"], f"{where}.repository")
    if caller["repository"] != repo:
        raise Problem(f"{where}.repository must be {repo}")
    _validate_workflow_path(caller["path"], f"{where}.path")
    if "blob_sha" in caller:
        _oid(caller["blob_sha"], f"{where}.blob_sha")
    return caller


def _validate_callee_policy(value: Any, where: str) -> dict[str, Any]:
    callee = _dict(
        value,
        where,
        ("repository", "repository_id", "path", "sha", "blob_sha"),
        ("repository", "repository_id", "path", "sha", "blob_sha"),
    )
    _repo(callee["repository"], f"{where}.repository")
    _int(callee["repository_id"], f"{where}.repository_id", minimum=1)
    _validate_workflow_path(callee["path"], f"{where}.path")
    _oid(callee["sha"], f"{where}.sha")
    _oid(callee["blob_sha"], f"{where}.blob_sha")
    return callee


def _validate_build_policy(value: Any, where: str) -> dict[str, Any]:
    build = _dict(
        value,
        where,
        ("repository", "repository_id", "path", "commit", "blob_sha"),
        ("repository", "repository_id", "path", "commit", "blob_sha"),
    )
    _repo(build["repository"], f"{where}.repository")
    _int(build["repository_id"], f"{where}.repository_id", minimum=1)
    _validate_workflow_path(build["path"], f"{where}.path")
    _oid(build["commit"], f"{where}.commit")
    _oid(build["blob_sha"], f"{where}.blob_sha")
    return build


def _validate_publisher_policy(value: Any, repo: str, where: str) -> dict[str, Any]:
    publisher = _dict(
        value,
        where,
        ("id", "login", "environment", "runner", "runner_environment", "caller", "callee"),
        ("id", "login", "environment", "runner", "runner_environment", "caller", "callee"),
    )
    _int(publisher["id"], f"{where}.id", minimum=1)
    _string(publisher["login"], f"{where}.login", pattern=LOGIN)
    _string(publisher["environment"], f"{where}.environment", maximum=255)
    _string(publisher["runner"], f"{where}.runner", pattern=SAFE_NAME, maximum=128)
    _enum(publisher["runner_environment"], f"{where}.runner_environment", RUNNER_ENVIRONMENTS)
    _validate_caller_policy(publisher["caller"], repo, f"{where}.caller")
    _validate_callee_policy(publisher["callee"], f"{where}.callee")
    if publisher["callee"]["repository"] == repo:
        raise Problem(f"{where}.callee.repository must be the central publisher, not the caller repository")
    return publisher


def _validate_check_policy(value: Any, where: str, repo: str, default_branch: str) -> dict[str, Any]:
    check = _dict(
        value,
        where,
        ("name", "app_id", "app_slug", "workflow_path", "workflow_blob_sha", "event", "branch", "tag", "reusable"),
        ("name", "app_id", "app_slug", "workflow_path", "event", "reusable"),
    )
    _string(check["name"], f"{where}.name", minimum=1, maximum=256)
    _int(check["app_id"], f"{where}.app_id", minimum=1)
    _string(check["app_slug"], f"{where}.app_slug", minimum=1, maximum=128)
    _validate_workflow_path(check["workflow_path"], f"{where}.workflow_path")
    if "workflow_blob_sha" in check:
        _oid(check["workflow_blob_sha"], f"{where}.workflow_blob_sha")
    if check["event"] != "push":
        raise Problem(f"{where}.event must be push")
    _bool(check["reusable"], f"{where}.reusable")
    has_branch = "branch" in check
    has_tag = "tag" in check
    if has_branch == has_tag:
        raise Problem(f"{where} must state exactly one of branch or tag")
    if has_branch:
        _string(check["branch"], f"{where}.branch", pattern=BRANCH_NAME)
        if check["branch"] != default_branch:
            raise Problem(f"{where}.branch must be the approved default branch {default_branch}")
        if check["reusable"]:
            raise Problem(f"{where} cannot mark a branch check as reusable")
    if has_tag:
        if check["tag"] is not True:
            raise Problem(f"{where}.tag must be true")
        if not check["reusable"]:
            raise Problem(f"{where} tag checks must be reusable publisher checks")
    return check


def _validate_operator_policy(value: Any, where: str):  # type: ignore[no-untyped-def]
    operator = _dict(
        value,
        where,
        ("login", "id", "role", "git_names", "git_emails", "tagger", "not_before", "expires_at"),
        ("login", "id", "role", "git_names", "git_emails"),
    )
    _string(operator["login"], f"{where}.login", pattern=LOGIN)
    _int(operator["id"], f"{where}.id", minimum=1)
    _enum(operator["role"], f"{where}.role", OPERATOR_ROLES)
    names = _list(operator["git_names"], f"{where}.git_names", minimum=1)
    for index, item in enumerate(names):
        _string(item, f"{where}.git_names[{index}]", maximum=256)
    if len(set(names)) != len(names):
        raise Problem(f"{where}.git_names has duplicates")
    emails = _list(operator["git_emails"], f"{where}.git_emails", minimum=1)
    for index, item in enumerate(emails):
        _string(item, f"{where}.git_emails[{index}]", pattern=EMAIL, maximum=320)
    if len({item.casefold() for item in emails}) != len(emails):
        raise Problem(f"{where}.git_emails has duplicates")
    if "tagger" in operator:
        tagger = _tagger_identity(operator["tagger"], f"{where}.tagger")
        if tagger["name"] not in names:
            raise Problem(f"{where}.tagger.name is not one of the operator git_names")
        if tagger["email"].casefold() not in {item.casefold() for item in emails}:
            raise Problem(f"{where}.tagger.email is not one of the operator git_emails")
    for field in ("not_before", "expires_at"):
        if field in operator:
            _timestamp(operator[field], f"{where}.{field}")
    if "not_before" in operator and "expires_at" in operator:
        if _timestamp(operator["not_before"], f"{where}.not_before") >= _timestamp(
            operator["expires_at"], f"{where}.expires_at"
        ):
            raise Problem(f"{where} has a contradictory not_before and expires_at")
    return operator


def validate_policy(value: Any) -> dict[str, Any]:
    policy = _dict(
        value,
        "policy",
        (
            "schema",
            "kind",
            "revision",
            "oidc",
            "revocations",
            "inventory",
            "repositories",
            "ci_authorities",
        ),
        ("schema", "kind", "revision", "oidc", "revocations", "inventory", "repositories"),
    )
    if policy["schema"] != POLICY_SCHEMA:
        raise Problem(f"policy.schema must be {POLICY_SCHEMA}")
    if policy["kind"] != "release_authority_policy":
        raise Problem("policy.kind must be release_authority_policy")
    _string(policy["revision"], "policy.revision", maximum=256)
    _validate_oidc_policy(policy["oidc"])
    _validate_revocations(policy["revocations"])
    if "ci_authorities" in policy:
        _validate_ci_authorities(policy["ci_authorities"], "policy.ci_authorities")
    # The authoritative inventory is the shared release-inventory.v1 contract from issue #30.
    inventory = protocol.validate_inventory(policy["inventory"])
    repositories = policy["repositories"]
    if not isinstance(repositories, dict) or not repositories:
        raise Problem("policy.repositories is not a non-empty object")
    inventory_repositories = {item["repository"] for item in inventory["repositories"]}
    for repo, entry in repositories.items():
        _repo(repo, "policy.repositories key")
        repo_where = f"policy.repositories[{repo!r}]"
        item = _dict(
            entry,
            repo_where,
            (
                "repository_id",
                "default_branch",
                "visibility",
                "runner_environment",
                "signing",
                "publisher",
                "run_actor",
                "build",
                "required_checks",
                "operators",
                "required_family_members",
                "approval_max_age_seconds",
                "receipt_max_age_seconds",
                "ci_authorities",
            ),
            (
                "repository_id",
                "default_branch",
                "visibility",
                "runner_environment",
                "signing",
                "publisher",
                "run_actor",
                "build",
                "required_checks",
                "operators",
                "required_family_members",
                "approval_max_age_seconds",
                "receipt_max_age_seconds",
            ),
        )
        if "ci_authorities" in item:
            _validate_ci_authorities(item["ci_authorities"], f"{repo_where}.ci_authorities")
        if repo not in inventory_repositories:
            raise Problem(f"{repo_where} has no entry in policy.inventory")
        inventory_entry = _inventory_entry(policy, repo)
        if inventory_entry["disposition"] != "releasing":
            raise Problem(f"{repo_where} is not a releasing repository in the authoritative inventory")
        if inventory_entry["profile"] not in PROFILES:
            raise Problem(f"{repo_where} has no canonical release profile in the authoritative inventory")
        if repo.casefold() in {
            name.casefold() for name in inventory_entry["repository_dependencies"]
        }:
            raise Problem(f"{repo_where} inventory dependencies cannot contain the repository itself")
        _int(item["repository_id"], f"{repo_where}.repository_id", minimum=1)
        default_branch = _string(item["default_branch"], f"{repo_where}.default_branch", pattern=BRANCH_NAME)
        _enum(item["visibility"], f"{repo_where}.visibility", VISIBILITIES)
        _enum(item["runner_environment"], f"{repo_where}.runner_environment", RUNNER_ENVIRONMENTS)
        _validate_signing_policy(item["signing"], f"{repo_where}.signing")
        publisher = _validate_publisher_policy(item["publisher"], repo, f"{repo_where}.publisher")
        _identity(item["run_actor"], f"{repo_where}.run_actor")
        build = _validate_build_policy(item["build"], f"{repo_where}.build")
        if (
            build["repository"] == publisher["callee"]["repository"]
            and build["path"] == publisher["callee"]["path"]
        ):
            raise Problem(
                f"{repo_where}.build must bind a reviewed build workflow distinct from the publisher callee"
            )

        checks = _list(item["required_checks"], f"{repo_where}.required_checks", minimum=1)
        names: set[str] = set()
        trusted_issuers = set(inventory_entry["trusted_issuers"])
        for index, check_value in enumerate(checks):
            check = _validate_check_policy(
                check_value, f"{repo_where}.required_checks[{index}]", repo, default_branch
            )
            if check["name"] in names:
                raise Problem(f"{repo_where}.required_checks repeats the name {check['name']!r}")
            if check["app_slug"] not in trusted_issuers:
                raise Problem(f"{repo_where}.required_checks uses untrusted issuer {check['app_slug']!r}")
            names.add(check["name"])
        for inventory_check in inventory_entry["required_checks"]:
            if inventory_check["name"] not in names:
                raise Problem(
                    f"{repo_where}.required_checks is missing inventory check {inventory_check['name']!r}"
                )
            policy_check = next(check for check in checks if check["name"] == inventory_check["name"])
            if policy_check["app_slug"] != inventory_check["issuer"]:
                raise Problem(
                    f"{repo_where}.required_checks binds {inventory_check['name']!r} to another issuer"
                )
        ci_checks = [
            check
            for check in checks
            if not check["reusable"] and check["name"] == "ci" and check.get("branch") == default_branch
        ]
        if not ci_checks:
            raise Problem(f"{repo_where}.required_checks needs the exact branch ci check")
        publisher_checks = [
            check
            for check in checks
            if check["reusable"]
            and check["workflow_path"] == publisher["caller"]["path"]
            and check.get("tag") is True
        ]
        if not publisher_checks:
            raise Problem(f"{repo_where}.required_checks needs a reusable tag check on the publisher workflow")
        for check in checks:
            if "tag" in check and check["workflow_path"] != publisher["caller"]["path"]:
                raise Problem(
                    f"{repo_where}.required_checks tag check {check['name']!r} must run on the publisher workflow"
                )

        operators = _list(item["operators"], f"{repo_where}.operators", minimum=1)
        logins: set[str] = set()
        operator_ids: set[int] = set()
        roles: list[str] = []
        for index, operator_value in enumerate(operators):
            operator = _validate_operator_policy(operator_value, f"{repo_where}.operators[{index}]")
            folded = operator["login"].casefold()
            if folded in logins:
                raise Problem(f"{repo_where}.operators repeats the login {operator['login']!r}")
            if operator["id"] in operator_ids:
                raise Problem(f"{repo_where}.operators repeats the id {operator['id']}")
            logins.add(folded)
            operator_ids.add(operator["id"])
            roles.append(operator["role"])
        if "owner" not in roles:
            raise Problem(f"{repo_where}.operators needs an owner")

        family = _list(item["required_family_members"], f"{repo_where}.required_family_members")
        _validate_repo_list(family, f"{repo_where}.required_family_members")
        for field in ("approval_max_age_seconds", "receipt_max_age_seconds"):
            _int(item[field], f"{repo_where}.{field}", minimum=1, maximum=30 * 24 * 60 * 60)
    return policy


def _validate_repo_list(values: list[Any], where: str) -> None:
    for index, item in enumerate(values):
        _repo(item, f"{where}[{index}]")
    if len({item.casefold() for item in values}) != len(values):
        raise Problem(f"{where} has duplicates")


def validate_approval(
    value: Any,
    policy: dict[str, Any],
    repo: str,
    *,
    require_current_policy: bool = True,
) -> dict[str, Any]:
    approval = _dict(
        value,
        "approval",
        (
            "schema",
            "kind",
            "approval_id",
            "repository",
            "repository_id",
            "tag",
            "version",
            "commit",
            "master_commit",
            "profile",
            "policy_digest",
            "resume",
            "tag_object_sha",
            "original_approval_digest",
            "caller",
            "callee",
            "environment",
            "bundle_digest",
            "release_manifest_sha256",
            "seal_record_digest",
            "checks",
            "dependencies",
            "receipt_digests",
            "family_attestation_digest",
            "operator",
            "issued_at",
            "expires_at",
        ),
        (
            "schema",
            "kind",
            "approval_id",
            "repository",
            "repository_id",
            "tag",
            "version",
            "commit",
            "master_commit",
            "profile",
            "policy_digest",
            "resume",
            "caller",
            "callee",
            "environment",
            "bundle_digest",
            "release_manifest_sha256",
            "seal_record_digest",
            "checks",
            "dependencies",
            "receipt_digests",
            "family_attestation_digest",
            "operator",
            "issued_at",
            "expires_at",
        ),
    )
    if approval["schema"] != SCHEMA:
        raise Problem(f"approval.schema must be {SCHEMA}")
    if approval["kind"] != "release_approval":
        raise Problem("approval.kind must be release_approval")
    _string(approval["approval_id"], "approval.approval_id", pattern=IDENTIFIER)
    _repo(approval["repository"], "approval.repository")
    if approval["repository"] not in policy["repositories"]:
        raise Problem(f"policy has no repository entry for {approval['repository']!r}")
    if repo != approval["repository"]:
        raise Problem(f"approval.repository is {approval['repository']!r}, expected {repo!r}")
    repo_policy = policy["repositories"][repo]
    inventory_entry = _inventory_entry(policy, repo)
    _int(approval["repository_id"], "approval.repository_id", minimum=1)
    if approval["repository_id"] != repo_policy["repository_id"]:
        raise Problem("approval.repository_id does not match the policy")
    _string(approval["tag"], "approval.tag", pattern=BETA_TAG)
    _string(approval["version"], "approval.version", pattern=BETA_VERSION)
    protocol.validate_tag_and_version(approval["tag"], approval["version"])
    _oid(approval["commit"], "approval.commit")
    _oid(approval["master_commit"], "approval.master_commit")
    if approval["commit"] != approval["master_commit"]:
        raise Problem("approval.master_commit must equal approval.commit")
    _enum(approval["profile"], "approval.profile", PROFILES)
    if approval["profile"] != inventory_entry["profile"]:
        raise Problem("approval.profile does not match the authoritative inventory")
    _digest(approval["policy_digest"], "approval.policy_digest")
    if require_current_policy and approval["policy_digest"] != digest_json(policy):
        raise Problem("approval.policy_digest does not match the current policy")
    resume = _bool(approval["resume"], "approval.resume")
    if "tag_object_sha" in approval:
        _oid(approval["tag_object_sha"], "approval.tag_object_sha")
        if not resume:
            raise Problem("approval.tag_object_sha is only valid for a resume approval")
    elif resume:
        raise Problem("approval.tag_object_sha is required for a resume approval")
    if "original_approval_digest" in approval:
        _sha256(approval["original_approval_digest"], "approval.original_approval_digest")
        if not resume:
            raise Problem("approval.original_approval_digest is only valid for a resume approval")
    elif resume:
        raise Problem("approval.original_approval_digest is required for a resume approval")

    caller = _dict(
        approval["caller"],
        "approval.caller",
        ("repository", "repository_id", "path", "blob_sha"),
        ("repository", "repository_id", "path", "blob_sha"),
    )
    _repo(caller["repository"], "approval.caller.repository")
    _int(caller["repository_id"], "approval.caller.repository_id", minimum=1)
    _validate_workflow_path(caller["path"], "approval.caller.path")
    _oid(caller["blob_sha"], "approval.caller.blob_sha")
    policy_caller = repo_policy["publisher"]["caller"]
    if (
        caller["repository"] != repo
        or caller["repository_id"] != repo_policy["repository_id"]
        or caller["path"] != policy_caller["path"]
    ):
        raise Problem("approval.caller does not match the policy publisher caller")
    if "blob_sha" in policy_caller and caller["blob_sha"] != policy_caller["blob_sha"]:
        raise Problem("approval.caller.blob_sha does not match the policy pin")

    callee = _dict(
        approval["callee"],
        "approval.callee",
        ("repository", "repository_id", "path", "sha", "blob_sha"),
        ("repository", "repository_id", "path", "sha", "blob_sha"),
    )
    _validate_callee_policy(callee, "approval.callee")
    if callee != repo_policy["publisher"]["callee"]:
        raise Problem("approval.callee does not match the policy publisher callee")
    _string(approval["environment"], "approval.environment", maximum=255)
    if approval["environment"] != repo_policy["publisher"]["environment"]:
        raise Problem("approval.environment does not match the policy publisher environment")

    _sha256(approval["bundle_digest"], "approval.bundle_digest")
    _sha256(approval["release_manifest_sha256"], "approval.release_manifest_sha256")
    _digest(approval["seal_record_digest"], "approval.seal_record_digest")
    _digest(approval["family_attestation_digest"], "approval.family_attestation_digest")

    checks = _list(approval["checks"], "approval.checks", minimum=1)
    check_names: set[str] = set()
    for index, item in enumerate(checks):
        where = f"approval.checks[{index}]"
        check = _dict(
            item,
            where,
            (
                "name",
                "app_id",
                "app_slug",
                "check_run_id",
                "check_suite_id",
                "run_id",
                "run_attempt",
                "workflow_blob_sha",
            ),
            (
                "name",
                "app_id",
                "app_slug",
                "check_run_id",
                "check_suite_id",
                "run_id",
                "run_attempt",
                "workflow_blob_sha",
            ),
        )
        name = _string(check["name"], f"{where}.name", minimum=1, maximum=256)
        if name in check_names:
            raise Problem(f"approval.checks repeats the check name {name!r}")
        check_names.add(name)
        _int(check["app_id"], f"{where}.app_id", minimum=1)
        _string(check["app_slug"], f"{where}.app_slug", minimum=1, maximum=128)
        _int(check["check_run_id"], f"{where}.check_run_id", minimum=1)
        _int(check["check_suite_id"], f"{where}.check_suite_id", minimum=1)
        _int(check["run_id"], f"{where}.run_id", minimum=1)
        _int(check["run_attempt"], f"{where}.run_attempt", minimum=1)
        _oid(check["workflow_blob_sha"], f"{where}.workflow_blob_sha")
    # An approval is issued before a new tag exists, so it binds only the pre-tag branch checks. The tag-triggered
    # publisher checks are publication evidence and are checked only after the tag exists.
    policy_checks = {
        check["name"]: check for check in repo_policy["required_checks"] if "branch" in check
    }
    if check_names != set(policy_checks):
        missing = sorted(set(policy_checks) - check_names)
        extra = sorted(check_names - set(policy_checks))
        detail = []
        if missing:
            detail.append(f"missing {', '.join(missing)}")
        if extra:
            detail.append(f"extra {', '.join(extra)}")
        raise Problem(f"approval.checks does not match the pre-tag policy checks ({'; '.join(detail)})")
    for check in checks:
        expected = policy_checks[check["name"]]
        if (
            check["app_id"] != expected["app_id"]
            or check["app_slug"] != expected["app_slug"]
        ):
            raise Problem(f"approval check {check['name']!r} has the wrong issuing app")

    dependencies = _list(approval["dependencies"], "approval.dependencies")
    repos: set[str] = set()
    for index, item in enumerate(dependencies):
        try:
            lock = protocol.validate_staged_dependency(item)
        except protocol.Problem as error:
            raise Problem(f"approval.dependencies[{index}]: {error}") from error
        folded = lock["repository"].casefold()
        if folded in repos:
            raise Problem(f"approval.dependencies repeats the repository {lock['repository']!r}")
        repos.add(folded)
        if lock["repository"].casefold() == repo.casefold():
            raise Problem("approval.dependencies cannot contain the repository itself")
    adopted = {name.casefold() for name in inventory_entry["repository_dependencies"]}
    missing_adopted = sorted(adopted - repos)
    extra_dependencies = sorted(repos - adopted)
    if missing_adopted or extra_dependencies:
        detail = []
        if missing_adopted:
            detail.append(f"missing {', '.join(missing_adopted)}")
        if extra_dependencies:
            detail.append(f"extra {', '.join(extra_dependencies)}")
        raise Problem(f"approval.dependencies does not match the authoritative inventory ({'; '.join(detail)})")

    receipt_digests = _list(approval["receipt_digests"], "approval.receipt_digests")
    receipt_repos: set[str] = set()
    for index, item in enumerate(receipt_digests):
        where = f"approval.receipt_digests[{index}]"
        entry = _dict(
            item,
            where,
            ("repository", "receipt_digest"),
            ("repository", "receipt_digest"),
        )
        repository = _repo(entry["repository"], f"{where}.repository")
        _digest(entry["receipt_digest"], f"{where}.receipt_digest")
        folded = repository.casefold()
        if folded in receipt_repos:
            raise Problem(f"approval.receipt_digests repeats the repository {repository!r}")
        receipt_repos.add(folded)
    if receipt_repos != repos:
        raise Problem("approval.receipt_digests must bind exactly one receipt for every dependency")

    operator = _dict(
        approval["operator"],
        "approval.operator",
        ("login", "id"),
        ("login", "id"),
    )
    _string(operator["login"], "approval.operator.login", pattern=LOGIN)
    _int(operator["id"], "approval.operator.id", minimum=1)
    _timestamp(approval["issued_at"], "approval.issued_at")
    _timestamp(approval["expires_at"], "approval.expires_at")
    return approval


def validate_durable_ledger(value: Any, repo: str) -> dict[str, Any]:
    """Validate the accepted #30 release-ledger.v1 evidence fields and invariants for resume anchoring."""
    try:
        ledger = protocol.validate_ledger(value)
    except protocol.Problem as error:
        raise Problem(f"ledger: {error}") from error
    if ledger["repository"] != repo:
        raise Problem("ledger.repository does not match the approval repository")
    return ledger


def validate_resume_ledger(
    value: Any,
    policy: dict[str, Any],
    repo: str,
    approval: dict[str, Any],
    authorization: dict[str, Any],
) -> dict[str, Any]:
    """Anchor the resume record to the immutable accepted #30 ledger entry and original approval digest."""
    ledger = validate_durable_ledger(value, repo)
    entry = next((item for item in ledger["entries"] if item["tag"] == approval["tag"]), None)
    if entry is None:
        raise Problem(f"resume tag {approval['tag']!r} is absent from the durable ledger")
    if entry["patch"] != protocol.beta_patch(approval["tag"]):
        raise Problem("ledger resume entry patch does not match the tag")
    if entry["patch"] != authorization["ledger_patch"]:
        raise Problem("tag_authorization.ledger_patch does not match the durable ledger entry")
    if entry["version"] != approval["version"] or entry["commit"] != approval["commit"]:
        raise Problem("ledger resume entry version or commit does not match the approved target")
    if entry["tag_object"] != approval["tag_object_sha"] or entry["tag_object"] != authorization["tag_object_sha"]:
        raise Problem("ledger resume entry tag_object does not match the immutable approved tag object")
    if entry["bundle_digest"] != approval["bundle_digest"] or entry["bundle_digest"] != authorization["bundle_digest"]:
        raise Problem("ledger resume entry bundle_digest does not match the approved sealed bundle")
    if entry["state"] not in ("tagged", "staged"):
        raise Problem(f"ledger resume entry state {entry['state']!r} is not tagged or staged")
    if entry["release_id"] is not None:
        raise Problem("ledger resume entry cannot carry a Release ID")
    evidence = entry["evidence"]
    if evidence["approval_digest"] != authorization["original_approval_digest"]:
        raise Problem("ledger immutable approval_digest does not match the original approval digest")
    if evidence["approval_digest"] != approval["original_approval_digest"]:
        raise Problem("approval original_approval_digest does not match the immutable ledger approval_digest")
    if evidence["publication_receipt_digest"] is not None or evidence["verification_digest"] is not None:
        raise Problem("ledger resume entry cannot carry publication or verification evidence")
    return entry


def _validate_tagger_against_operator(
    value: Any,
    operator_policy: dict[str, Any],
    where: str,
) -> dict[str, Any]:
    tagger = _tagger_identity(value, where)
    if tagger["name"] not in operator_policy["git_names"]:
        raise Problem(f"the {where} name does not match the eligible operator")
    if tagger["email"].casefold() not in {
        item.casefold() for item in operator_policy["git_emails"]
    }:
        raise Problem(f"the {where} email does not match the eligible operator")
    if "tagger" in operator_policy:
        exact = operator_policy["tagger"]
        if (
            tagger["name"] != exact["name"]
            or tagger["email"].casefold() != exact["email"].casefold()
        ):
            raise Problem(f"the {where} does not match the exact policy operator tagger")
    return tagger


def _selected_operator_tagger(operator_policy: dict[str, Any], where: str) -> dict[str, str]:
    if "tagger" in operator_policy:
        return {
            "name": operator_policy["tagger"]["name"],
            "email": operator_policy["tagger"]["email"],
        }
    if len(operator_policy["git_names"]) == 1 and len(operator_policy["git_emails"]) == 1:
        return {
            "name": operator_policy["git_names"][0],
            "email": operator_policy["git_emails"][0],
        }
    raise Problem(f"the {where} policy must select an exact tagger name and email")


def _prepared_tag_object_sha(
    prepared_object: Any,
    approval: dict[str, Any],
    tagger: dict[str, Any],
    operator_policy: dict[str, Any],
    issued_at: datetime,
    expires_at: datetime,
) -> str:
    if isinstance(prepared_object, str):
        raise Problem(
            "prepared object must be the complete independently fetched annotated tag object evidence, "
            "not a bare tag object OID"
        )
    if not isinstance(prepared_object, dict):
        raise Problem("prepared object must be the complete independently fetched annotated tag object evidence")
    candidates: list[str] = []
    if "sha" in prepared_object:
        candidates.append(_oid(prepared_object["sha"], "prepared_object.sha"))
    if "tag_object_sha" in prepared_object:
        candidates.append(_oid(prepared_object["tag_object_sha"], "prepared_object.tag_object_sha"))
    nested_tag_object: dict[str, Any] | None = None
    if "tag_object" in prepared_object:
        raw = prepared_object["tag_object"]
        if isinstance(raw, str):
            raise Problem(
                "prepared_object.tag_object must be complete annotated tag object evidence, "
                "not a bare tag object OID"
            )
        if not isinstance(raw, dict):
            raise Problem("prepared_object.tag_object is not an object")
        nested_tag_object = raw
        if "sha" not in raw:
            raise Problem("prepared_object.tag_object is missing sha")
        candidates.append(_oid(raw["sha"], "prepared_object.tag_object.sha"))
    if not candidates:
        raise Problem("prepared object has no tag object OID")
    if len(set(candidates)) != 1:
        raise Problem("prepared object carries conflicting tag object OIDs")
    tag_object_sha = candidates[0]
    if nested_tag_object is not None:
        _dict(
            nested_tag_object,
            "prepared_object.tag_object",
            ("sha", "tag", "message", "node_id", "url", "verification", "object", "tagger"),
            ("sha", "tag", "object", "tagger"),
        )
        allowed_wrapper = (
            "sha",
            "tag_object_sha",
            "tag_object",
            "tag",
            "version",
            "commit",
            "patch",
        )
        wrapper = _dict(prepared_object, "prepared_object", allowed_wrapper, ("tag_object",))
        evidence = nested_tag_object
        if "tag" in wrapper and wrapper["tag"] != approval["tag"]:
            raise Problem("prepared object tag does not match the original approval")
    else:
        evidence = _dict(
            prepared_object,
            "prepared_object",
            (
                "sha",
                "tag_object_sha",
                "tag",
                "message",
                "node_id",
                "url",
                "verification",
                "object",
                "tagger",
                "version",
                "commit",
                "patch",
            ),
            ("tag", "object", "tagger"),
        )
        wrapper = evidence

    missing = [field for field in ("tag", "object", "tagger") if field not in evidence]
    if missing:
        raise Problem(
            "prepared object must be complete annotated tag object evidence; missing "
            + ", ".join(missing)
        )
    if evidence["tag"] != approval["tag"]:
        raise Problem("prepared object tag does not match the original approval")
    if "version" in wrapper and wrapper["version"] != approval["version"]:
        raise Problem("prepared object version does not match the original approval")
    if "commit" in wrapper and wrapper["commit"] != approval["commit"]:
        raise Problem("prepared object commit does not match the original approval")
    if "patch" in wrapper and wrapper["patch"] != protocol.beta_patch(approval["tag"]):
        raise Problem("prepared object patch does not match the original approval")
    target = _dict(
        evidence["object"],
        "prepared object target",
        ("type", "sha", "url"),
        ("type", "sha"),
    )
    if _string(target["type"], "prepared object target type") != "commit":
        raise Problem("prepared object target type must be commit")
    if _oid(target["sha"], "prepared object target sha") != approval["commit"]:
        raise Problem("prepared object does not peel to the approved commit")
    if "url" in target:
        _string(target["url"], "prepared object target url", minimum=1, maximum=1024)
    raw_tagger = _dict(
        evidence["tagger"],
        "prepared object tagger",
        ("name", "email", "date"),
        ("name", "email", "date"),
    )
    name = _string(raw_tagger["name"], "prepared_object.tagger.name", maximum=256)
    email = _string(
        raw_tagger["email"], "prepared_object.tagger.email", pattern=EMAIL, maximum=320
    )
    if name != tagger["name"] or email.casefold() != tagger["email"].casefold():
        raise Problem("prepared object tagger does not match the supplied tagger")
    tagged_at = _timestamp(raw_tagger["date"], "prepared_object.tagger.date")
    if tagged_at < issued_at or tagged_at >= expires_at:
        raise Problem("prepared object tagger date is outside the approval window")
    if "not_before" in operator_policy and tagged_at < _timestamp(
        operator_policy["not_before"], "operator.not_before"
    ):
        raise Problem("prepared object tagger was not an active operator when the tag was created")
    if "expires_at" in operator_policy and tagged_at >= _timestamp(
        operator_policy["expires_at"], "operator.expires_at"
    ):
        raise Problem(
            "prepared object tagger operator designation had expired when the tag was created"
        )
    return tag_object_sha


def build_tag_authorization(
    policy_value: Any,
    original_approval_value: Any,
    prepared_object: Any,
    window: Any,
    tagger: Any,
    *,
    authorization_id: str | None = None,
) -> dict[str, Any]:
    """Build and validate an original release_tag_authorization from the approved original approval."""
    policy = validate_policy(policy_value)
    if not isinstance(original_approval_value, dict):
        raise Problem("the original approval record must be a JSON object")
    repo = original_approval_value.get("repository")
    if not isinstance(repo, str):
        raise Problem("original approval.repository is missing")
    original_approval = validate_approval(original_approval_value, policy, repo)
    if original_approval["resume"] is not False:
        raise Problem("tag authorization requires a non-resume original approval")
    repo_policy = policy["repositories"][repo]
    if repo.casefold() in {item.casefold() for item in policy["revocations"]["repositories"]}:
        raise Problem(f"repository {repo!r} is revoked by policy")
    if original_approval["callee"]["sha"] in policy["revocations"]["workflow_shas"]:
        raise Problem("the publisher callee workflow OID is revoked by policy")
    if repo_policy["build"]["commit"] in policy["revocations"]["workflow_shas"]:
        raise Problem("the build workflow OID is revoked by policy")
    operator_policy = _policy_operator(repo_policy, policy, original_approval["operator"], "approval")
    tagger_value = _validate_tagger_against_operator(
        tagger, operator_policy, "tag authorization tagger"
    )
    if isinstance(window, dict):
        normalized_window = _dict(
            window, "window", ("issued_at", "expires_at"), ("issued_at", "expires_at")
        )
        issued_text = normalized_window["issued_at"]
        expires_text = normalized_window["expires_at"]
    elif isinstance(window, (list, tuple)) and len(window) == 2:
        issued_text, expires_text = window
    else:
        raise Problem("window must be an object with issued_at and expires_at or a two-item sequence")
    issued_at = _timestamp(issued_text, "window.issued_at")
    expires_at = _timestamp(expires_text, "window.expires_at")
    approval_issued = _timestamp(original_approval["issued_at"], "approval.issued_at")
    approval_expires = _timestamp(original_approval["expires_at"], "approval.expires_at")
    if issued_at != approval_issued or expires_at != approval_expires:
        raise Problem("tag authorization window does not match the original approval")
    if expires_at <= issued_at:
        raise Problem("tag authorization.expires_at must be after issued_at")
    if _seconds_between(issued_at, expires_at) > repo_policy["approval_max_age_seconds"]:
        raise Problem("tag authorization lifetime exceeds the policy maximum")
    tag_object_sha = _prepared_tag_object_sha(
        prepared_object, original_approval, tagger_value, operator_policy, issued_at, expires_at
    )
    if authorization_id is None:
        authorization_id = f"tag-authorization-{original_approval['tag']}"
    else:
        _string(authorization_id, "tag authorization.authorization_id", pattern=IDENTIFIER)
    record = {
        "schema": SCHEMA,
        "kind": "release_tag_authorization",
        "authorization_id": authorization_id,
        "repository": original_approval["repository"],
        "repository_id": original_approval["repository_id"],
        "tag": original_approval["tag"],
        "version": original_approval["version"],
        "commit": original_approval["commit"],
        "master_commit": original_approval["master_commit"],
        "profile": original_approval["profile"],
        "tag_object_sha": tag_object_sha,
        "ledger_patch": protocol.beta_patch(original_approval["tag"]),
        "original_approval": copy.deepcopy(original_approval),
        "original_approval_digest": approval_digest(original_approval),
        "caller": copy.deepcopy(original_approval["caller"]),
        "callee": copy.deepcopy(original_approval["callee"]),
        "environment": original_approval["environment"],
        "bundle_digest": original_approval["bundle_digest"],
        "release_manifest_sha256": original_approval["release_manifest_sha256"],
        "seal_record_digest": original_approval["seal_record_digest"],
        "operator": copy.deepcopy(original_approval["operator"]),
        "tagger": copy.deepcopy(tagger_value),
        "issued_at": original_approval["issued_at"],
        "expires_at": original_approval["expires_at"],
    }
    return validate_tag_authorization(record, policy, repo)


def validate_tag_authorization(
    value: Any,
    policy: dict[str, Any],
    repo: str,
    approval: dict[str, Any] | None = None,
    ledger_value: Any = None,
) -> dict[str, Any]:
    """Validate the authenticated original authorization separately from a current fresh resume approval."""
    authorization = _dict(
        value,
        "tag_authorization",
        (
            "schema",
            "kind",
            "authorization_id",
            "repository",
            "repository_id",
            "tag",
            "version",
            "commit",
            "master_commit",
            "profile",
            "tag_object_sha",
            "ledger_patch",
            "original_approval",
            "original_approval_digest",
            "caller",
            "callee",
            "environment",
            "bundle_digest",
            "release_manifest_sha256",
            "seal_record_digest",
            "operator",
            "tagger",
            "issued_at",
            "expires_at",
        ),
        (
            "schema",
            "kind",
            "authorization_id",
            "repository",
            "repository_id",
            "tag",
            "version",
            "commit",
            "master_commit",
            "profile",
            "tag_object_sha",
            "ledger_patch",
            "original_approval",
            "original_approval_digest",
            "caller",
            "callee",
            "environment",
            "bundle_digest",
            "release_manifest_sha256",
            "seal_record_digest",
            "operator",
            "tagger",
            "issued_at",
            "expires_at",
        ),
    )
    if authorization["schema"] != SCHEMA:
        raise Problem(f"tag_authorization.schema must be {SCHEMA}")
    if authorization["kind"] != "release_tag_authorization":
        raise Problem("tag_authorization.kind must be release_tag_authorization")
    _string(authorization["authorization_id"], "tag_authorization.authorization_id", pattern=IDENTIFIER)
    _repo(authorization["repository"], "tag_authorization.repository")
    if authorization["repository"] != repo:
        raise Problem("tag_authorization.repository does not match the approval")
    repo_policy = policy["repositories"][repo]
    inventory_entry = _inventory_entry(policy, repo)
    _int(authorization["repository_id"], "tag_authorization.repository_id", minimum=1)
    if authorization["repository_id"] != repo_policy["repository_id"]:
        raise Problem("tag_authorization.repository_id does not match the policy")
    _string(authorization["tag"], "tag_authorization.tag", pattern=BETA_TAG)
    _string(authorization["version"], "tag_authorization.version", pattern=BETA_VERSION)
    protocol.validate_tag_and_version(authorization["tag"], authorization["version"])
    _oid(authorization["commit"], "tag_authorization.commit")
    _oid(authorization["master_commit"], "tag_authorization.master_commit")
    if authorization["commit"] != authorization["master_commit"]:
        raise Problem("tag_authorization.master_commit must equal tag_authorization.commit")
    _enum(authorization["profile"], "tag_authorization.profile", PROFILES)
    if authorization["profile"] != inventory_entry["profile"]:
        raise Problem("tag_authorization.profile does not match the authoritative inventory")
    tag_object_sha = _oid(authorization["tag_object_sha"], "tag_authorization.tag_object_sha")
    if approval is not None and approval.get("tag_object_sha") != tag_object_sha:
        raise Problem("tag_authorization.tag_object_sha does not match the current approval tag object")
    ledger_patch = _int(authorization["ledger_patch"], "tag_authorization.ledger_patch", minimum=0)
    if ledger_patch != protocol.beta_patch(authorization["tag"]):
        raise Problem("tag_authorization.ledger_patch does not match the tag patch")
    original_approval_digest = _sha256(
        authorization["original_approval_digest"], "tag_authorization.original_approval_digest"
    )
    original_approval = validate_approval(
        authorization["original_approval"], policy, repo, require_current_policy=False
    )
    if original_approval["resume"] is not False:
        raise Problem("tag_authorization.original_approval must be a pre-tag non-resume approval")
    if approval_digest(original_approval) != original_approval_digest:
        raise Problem("tag_authorization.original_approval_digest does not match the original approval record")
    if approval is not None and approval.get("original_approval_digest") != original_approval_digest:
        raise Problem("approval.original_approval_digest does not match the original approval record")
    compared_fields = (
        "repository",
        "repository_id",
        "tag",
        "version",
        "commit",
        "master_commit",
        "profile",
        "caller",
        "callee",
        "environment",
        "bundle_digest",
        "release_manifest_sha256",
        "seal_record_digest",
    )
    if approval is not None:
        for field in compared_fields:
            if authorization[field] != approval[field]:
                raise Problem(f"tag_authorization.{field} does not match the current approval")
            if original_approval[field] != approval[field]:
                raise Problem(
                    f"tag_authorization.original_approval.{field} does not match the current approval"
                )
    else:
        for field in compared_fields:
            if authorization[field] != original_approval[field]:
                raise Problem(
                    f"tag_authorization.{field} does not match the original approval record"
                )
    for field in ("operator", "issued_at", "expires_at"):
        if authorization[field] != original_approval[field]:
            raise Problem(f"tag_authorization.{field} does not match the original approval record")
    caller = _dict(
        authorization["caller"],
        "tag_authorization.caller",
        ("repository", "repository_id", "path", "blob_sha"),
        ("repository", "repository_id", "path", "blob_sha"),
    )
    _repo(caller["repository"], "tag_authorization.caller.repository")
    _int(caller["repository_id"], "tag_authorization.caller.repository_id", minimum=1)
    _validate_workflow_path(caller["path"], "tag_authorization.caller.path")
    _oid(caller["blob_sha"], "tag_authorization.caller.blob_sha")
    if caller != original_approval["caller"]:
        raise Problem("tag_authorization.caller does not match the original approval record")
    if approval is not None and caller != approval["caller"]:
        raise Problem("tag_authorization.caller does not match the current approval")
    callee = _dict(
        authorization["callee"],
        "tag_authorization.callee",
        ("repository", "repository_id", "path", "sha", "blob_sha"),
        ("repository", "repository_id", "path", "sha", "blob_sha"),
    )
    _validate_callee_policy(callee, "tag_authorization.callee")
    if callee != original_approval["callee"]:
        raise Problem("tag_authorization.callee does not match the original approval record")
    if approval is not None and callee != approval["callee"]:
        raise Problem("tag_authorization.callee does not match the current approval")
    _string(authorization["environment"], "tag_authorization.environment", maximum=255)
    if authorization["environment"] != original_approval["environment"]:
        raise Problem("tag_authorization.environment does not match the original approval record")
    if approval is not None and authorization["environment"] != approval["environment"]:
        raise Problem("tag_authorization.environment does not match the current approval")
    _sha256(authorization["bundle_digest"], "tag_authorization.bundle_digest")
    _sha256(authorization["release_manifest_sha256"], "tag_authorization.release_manifest_sha256")
    _digest(authorization["seal_record_digest"], "tag_authorization.seal_record_digest")
    operator = _dict(
        authorization["operator"],
        "tag_authorization.operator",
        ("login", "id"),
        ("login", "id"),
    )
    _string(operator["login"], "tag_authorization.operator.login", pattern=LOGIN)
    _int(operator["id"], "tag_authorization.operator.id", minimum=1)
    issued_at = _timestamp(authorization["issued_at"], "tag_authorization.issued_at")
    expires_at = _timestamp(authorization["expires_at"], "tag_authorization.expires_at")
    if expires_at <= issued_at:
        raise Problem("tag_authorization.expires_at must be after issued_at")
    if _seconds_between(issued_at, expires_at) > repo_policy["approval_max_age_seconds"]:
        raise Problem("tag_authorization lifetime exceeds the policy maximum")
    # The original approval is historic and immutable. Keep its existing operator membership and revocation check;
    # do not re-evaluate its historic operator designation against the current policy at decision time.
    operator_policy = _policy_operator(repo_policy, policy, operator, "tag authorization")
    _validate_tagger_against_operator(
        authorization["tagger"], operator_policy, "tag_authorization.tagger"
    )
    if approval is None:
        return authorization
    if ledger_value is None:
        raise Problem("a resume requires the trusted durable ledger with the immutable original approval_digest")
    validate_resume_ledger(ledger_value, policy, repo, approval, authorization)
    return authorization


def validate_seal(
    value: Any,
    policy: dict[str, Any],
    repo: str,
    approval: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    """Validate the shared sealed-bundle.v1 record and bind it to the approved candidate and publisher."""
    repo_policy = policy["repositories"][repo]
    try:
        seal = protocol.validate_bundle(value, as_of=now.date().isoformat())
    except protocol.Problem as error:
        raise Problem(f"seal: {error}") from error
    assert isinstance(seal, dict)
    if (
        seal["repository"] != approval["repository"]
        or seal["tag"] != approval["tag"]
        or seal["version"] != approval["version"]
        or seal["profile"] != approval["profile"]
        or seal["commit"] != approval["commit"]
        or seal["channel"] != "beta"
    ):
        raise Problem("seal does not bind the approved repository, tag, version, profile and commit")
    build = repo_policy["build"]
    expected_workflow = {
        "repository": build["repository"],
        "path": build["path"],
        "commit": build["commit"],
    }
    if seal["workflow"] != expected_workflow:
        raise Problem("seal.workflow does not match the approved reviewed build workflow")
    if approval["bundle_digest"] != seal["bundle_digest"]:
        raise Problem("approval.bundle_digest does not match the sealed bundle")
    if approval["release_manifest_sha256"] != seal["release_manifest_sha256"]:
        raise Problem("approval.release_manifest_sha256 does not match the sealed bundle")
    if approval["seal_record_digest"] != digest_json(seal):
        raise Problem("approval.seal_record_digest does not match the sealed bundle record")
    disposition = seal["signing"]["disposition"]
    if disposition == "exception":
        if not repo_policy["signing"]["allow_exception"]:
            raise Problem("policy does not allow an unsigned release exception")
    elif disposition != "signed":
        raise Problem("seal.signing.disposition must be signed or exception")
    return seal


def validate_family_attestation(
    value: Any,
    policy: dict[str, Any],
    repo: str,
    approval: dict[str, Any],
    seal: dict[str, Any],
    receipts: list[dict[str, Any]],
    now: datetime,
) -> dict[str, Any]:
    repo_policy = policy["repositories"][repo]
    attestation = _dict(
        value,
        "family_attestation",
        (
            "schema",
            "kind",
            "attestation_id",
            "family",
            "result",
            "verifier",
            "evidence_digest",
            "members",
            "issued_at",
            "expires_at",
            "retracted",
            "attestation_digest",
        ),
        (
            "schema",
            "kind",
            "attestation_id",
            "family",
            "result",
            "verifier",
            "evidence_digest",
            "members",
            "issued_at",
            "expires_at",
            "retracted",
            "attestation_digest",
        ),
    )
    if attestation["schema"] != SCHEMA:
        raise Problem(f"family_attestation.schema must be {SCHEMA}")
    if attestation["kind"] != "family_attestation":
        raise Problem("family_attestation.kind must be family_attestation")
    _string(attestation["attestation_id"], "family_attestation.attestation_id", pattern=IDENTIFIER)
    _string(attestation["family"], "family_attestation.family", maximum=256)
    if attestation["result"] != "passed":
        raise Problem("family_attestation.result must be passed")
    _string(attestation["verifier"], "family_attestation.verifier", maximum=256)
    _digest(attestation["evidence_digest"], "family_attestation.evidence_digest")
    if _bool(attestation["retracted"], "family_attestation.retracted"):
        raise Problem("family_attestation is retracted")
    issued_at = _timestamp(attestation["issued_at"], "family_attestation.issued_at")
    expires_at = _timestamp(attestation["expires_at"], "family_attestation.expires_at")
    if expires_at <= issued_at:
        raise Problem("family_attestation.expires_at must be after issued_at")
    if issued_at > now:
        raise Problem("family_attestation.issued_at is in the future")
    if expires_at <= now:
        raise Problem("family_attestation has expired")
    if issued_at > _timestamp(approval["issued_at"], "approval.issued_at"):
        raise Problem("family_attestation was issued after the approval")
    members = _list(attestation["members"], "family_attestation.members", minimum=1)
    locks_by_repo = {lock["repository"].casefold(): lock for lock in approval["dependencies"]}
    receipts_by_repo = {receipt["repository"].casefold(): receipt for receipt in receipts}
    seen: set[str] = set()
    target_found = False
    for index, item in enumerate(members):
        where = f"family_attestation.members[{index}]"
        member = _dict(
            item,
            where,
            (
                "repository",
                "tag",
                "version",
                "commit",
                "profile",
                "bundle_digest",
                "release_manifest_sha256",
            ),
            (
                "repository",
                "tag",
                "version",
                "commit",
                "profile",
                "bundle_digest",
                "release_manifest_sha256",
            ),
        )
        member_repo = _repo(member["repository"], f"{where}.repository")
        if member_repo.casefold() in seen:
            raise Problem(f"family_attestation.members repeats the repository {member_repo!r}")
        seen.add(member_repo.casefold())
        _string(member["tag"], f"{where}.tag", pattern=BETA_TAG)
        _string(member["version"], f"{where}.version", pattern=BETA_VERSION)
        protocol.validate_tag_and_version(member["tag"], member["version"])
        _oid(member["commit"], f"{where}.commit")
        _enum(member["profile"], f"{where}.profile", PROFILES)
        _sha256(member["bundle_digest"], f"{where}.bundle_digest")
        _sha256(member["release_manifest_sha256"], f"{where}.release_manifest_sha256")
        folded = member_repo.casefold()
        if member_repo == repo:
            if (
                member["tag"] != approval["tag"]
                or member["version"] != approval["version"]
                or member["commit"] != approval["commit"]
                or member["profile"] != approval["profile"]
                or member["bundle_digest"] != approval["bundle_digest"]
                or member["release_manifest_sha256"] != approval["release_manifest_sha256"]
                or member["bundle_digest"] != seal["bundle_digest"]
                or member["release_manifest_sha256"] != seal["release_manifest_sha256"]
            ):
                raise Problem("family_attestation target member does not bind the approved candidate and seal")
            target_found = True
        if folded in locks_by_repo or folded in receipts_by_repo:
            lock = locks_by_repo.get(folded)
            receipt = receipts_by_repo.get(folded)
            if lock is None or receipt is None:
                raise Problem(
                    f"family_attestation member {member_repo!r} overlaps an incomplete upstream dependency or receipt"
                )
            expected_immutable = {
                "tag": lock["tag"],
                "version": lock["version"],
                "commit": lock["commit"],
                "profile": receipt["profile"],
                "bundle_digest": receipt["bundle_digest"],
                "release_manifest_sha256": lock["release_manifest_sha256"],
            }
            for field, expected_value in expected_immutable.items():
                if member[field] != expected_value:
                    raise Problem(
                        f"family_attestation member {member_repo!r} {field} does not match the immutable dependency and receipt"
                    )
            if (
                receipt["tag"] != lock["tag"]
                or receipt["version"] != lock["version"]
                or receipt["commit"] != lock["commit"]
                or receipt["manifest_sha256"] != lock["release_manifest_sha256"]
            ):
                raise Problem(
                    f"family_attestation member {member_repo!r} does not match the upstream receipt"
                )
    if not target_found:
        raise Problem("family_attestation does not cover the approved repository")
    for dependency_repo in approval["dependencies"]:
        if dependency_repo["repository"].casefold() not in seen:
            raise Problem(
                f"family_attestation does not cover dependency {dependency_repo['repository']!r}"
            )
    for required_name in repo_policy["required_family_members"]:
        if required_name.casefold() not in seen:
            raise Problem(f"family_attestation does not cover required member {required_name}")
    stored_digest = _digest(attestation["attestation_digest"], "family_attestation.attestation_digest")
    body = {key: item for key, item in attestation.items() if key != "attestation_digest"}
    if stored_digest != digest_json(body):
        raise Problem("family_attestation.attestation_digest does not match the record")
    if approval["family_attestation_digest"] != stored_digest:
        raise Problem("approval.family_attestation_digest does not match the family attestation")
    return attestation


def validate_receipts(
    value: Any,
    policy: dict[str, Any],
    repo: str,
    approval: dict[str, Any],
    now: datetime,
) -> list[dict[str, Any]]:
    repo_policy = policy["repositories"][repo]
    receipts = _list(value, "receipts")
    normalised: list[dict[str, Any]] = []
    for index, item in enumerate(receipts):
        try:
            receipt = protocol.validate_receipt(item)
            protocol.validate_verified_receipt(receipt)
        except protocol.Problem as error:
            raise Problem(f"receipts[{index}]: {error}") from error
        assert isinstance(receipt, dict)
        normalised.append(receipt)
    try:
        protocol.validate_dependency_receipts(approval["dependencies"], normalised)
    except protocol.Problem as error:
        raise Problem(f"upstream dependency receipts: {error}") from error
    binding = {
        entry["repository"].casefold(): entry["receipt_digest"]
        for entry in approval["receipt_digests"]
    }
    by_repository = {receipt["repository"].casefold(): receipt for receipt in normalised}
    for lock in approval["dependencies"]:
        folded = lock["repository"].casefold()
        receipt = by_repository.get(folded)
        if receipt is None:
            raise Problem(f"missing upstream publication receipt for {lock['repository']}")
        if binding.get(folded) != digest_json(receipt):
            raise Problem(f"upstream receipt digest for {lock['repository']} does not match the approval binding")
        verified_at = _timestamp(receipt["verified_at"], f"receipts[{lock['repository']}].verified_at")
        if verified_at > now:
            raise Problem(f"upstream receipt for {lock['repository']} was verified in the future")
        if verified_at > _timestamp(approval["issued_at"], "approval.issued_at"):
            raise Problem(f"upstream receipt for {lock['repository']} was verified after the approval")
        if _seconds_between(verified_at, now) > repo_policy["receipt_max_age_seconds"]:
            raise Problem(f"upstream receipt for {lock['repository']} is stale for the policy")
    return normalised


# ---------------------------------------------------------------------------------------------------------------
# GitHub HTTP reader, GET only, strict pagination
# ---------------------------------------------------------------------------------------------------------------


class RawResponse:
    __slots__ = ("status", "headers", "body")

    def __init__(self, status: int, headers: dict[str, str], body: bytes):
        self.status = status
        self.headers = {key.lower(): value for key, value in headers.items()}
        self.body = body


class Transport:
    """Read-only GET transport for GitHub API and JWKS requests."""

    def get(self, url: str, headers: dict[str, str]) -> RawResponse:  # pragma: no cover - abstract
        raise NotImplementedError


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None:
        raise Problem("a URL must not carry credentials")
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise Problem(f"unsupported URL scheme {scheme!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise Problem("a URL has no host")
    try:
        port = parsed.port
    except ValueError as error:
        raise Problem("a URL has an invalid port") from error
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _is_loopback_host(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


def _validate_base_url(base_url: str) -> str:
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise Problem("the API base URL must be an origin without a path, query or fragment")
    scheme, host, port = _origin(base_url)
    if scheme == "http" and not _is_loopback_host(host):
        raise Problem("plain http is only allowed for a loopback test URL")
    return f"{scheme}://{parsed.netloc.lower()}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise Problem(f"GitHub redirect {code} is not followed")


class HttpTransport(Transport):
    """A GET-only HTTPS transport with no redirects, proxies or token logging."""

    def __init__(
        self,
        base_url: str = DEFAULT_API_URL,
        token: str | None = None,
        timeout: int = 30,
        opener: Any | None = None,
    ):
        self.base_url = _validate_base_url(base_url)
        site = urllib.parse.urlsplit(self.base_url)
        default_port = 443 if site.scheme == "https" else 80
        self.origin = (site.scheme, (site.hostname or "").lower(), site.port or default_port)
        if token is not None:
            if not isinstance(token, str) or not token or "\n" in token or "\r" in token:
                raise Problem("the GitHub token is invalid")
        self._token = token
        self.timeout = timeout
        self._opener = opener if opener is not None else urllib.request.build_opener(
            _NoRedirect(), urllib.request.ProxyHandler({})
        )

    def __repr__(self) -> str:  # never expose the token
        return f"HttpTransport(base_url={self.base_url!r})"

    def get(self, url: str, headers: dict[str, str]) -> RawResponse:
        if _origin(url) != self.origin:
            raise Problem("a request URL is outside the configured API origin")
        request_headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "we-the-rebel-alliance-release-authority/1",
        }
        request_headers.update(headers)
        if self._token:
            request_headers["Authorization"] = f"Bearer {self._token}"
        request = urllib.request.Request(url, headers=request_headers, method="GET")
        try:
            response = self._opener.open(request, timeout=self.timeout)
            try:
                status = getattr(response, "status", 200)
                response_headers = {key: value for key, value in response.headers.items()}
                body = response.read(32 * 1024 * 1024 + 1)
            finally:
                response.close()
        except urllib.error.HTTPError as error:
            try:
                body = error.read(32 * 1024 * 1024 + 1)
            finally:
                error.close()
            return RawResponse(error.code, {key: value for key, value in error.headers.items()}, body)
        except Problem:
            raise
        except (urllib.error.URLError, OSError, TimeoutError) as error:
            raise Problem(f"GitHub GET failed: {type(error).__name__}") from error
        if len(body) > 32 * 1024 * 1024:
            raise Problem("GitHub response exceeded the size limit")
        return RawResponse(status, response_headers, body)


def _parse_next_link(header: str | None, current_url: str, expected_origin: tuple[str, str, int]) -> str | None:
    if not header:
        return None
    parts: list[str] = []
    current: list[str] = []
    inside = False
    for character in header:
        if character == "<":
            inside = True
        elif character == ">":
            inside = False
        if character == "," and not inside:
            parts.append("".join(current))
            current = []
        else:
            current.append(character)
    parts.append("".join(current))
    next_urls: list[str] = []
    for part in parts:
        text = part.strip()
        match = re.fullmatch(r"<([^>]+)>\s*(.*)", text)
        if match is None:
            raise Problem("the GitHub Link header is malformed")
        raw_url, params = match.groups()
        rels: list[str] = []
        for parameter in params.split(";"):
            parameter = parameter.strip()
            if not parameter:
                continue
            if "=" not in parameter:
                raise Problem("the GitHub Link header has a malformed parameter")
            key, value = parameter.split("=", 1)
            if key.strip().lower() != "rel":
                continue
            value = value.strip().strip('"')
            rels.extend(value.split())
        if "next" in rels:
            resolved = urllib.parse.urljoin(current_url, raw_url)
            if urllib.parse.urlsplit(resolved).fragment:
                raise Problem("the GitHub next link has a fragment")
            if _origin(resolved) != expected_origin:
                raise Problem("the GitHub next link points outside the API origin")
            next_urls.append(resolved)
    if len(next_urls) > 1:
        raise Problem("the GitHub Link header has more than one next link")
    return next_urls[0] if next_urls else None


class GitHubReader:
    """Trusted read side of the GitHub REST API, version 2022-11-28."""

    HEADERS = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "we-the-rebel-alliance-release-authority/1",
    }

    def __init__(self, transport: Transport, base_url: str = DEFAULT_API_URL):
        self.transport = transport
        self.base_url = _validate_base_url(base_url)
        site = urllib.parse.urlsplit(self.base_url)
        default_port = 443 if site.scheme == "https" else 80
        self.origin = (site.scheme, (site.hostname or "").lower(), site.port or default_port)

    def _request_json(self, url: str, *, allow_404: bool = False, where: str = "GitHub response") -> Any:
        if _origin(url) != self.origin:
            raise Problem("a GitHub API URL is outside the configured origin")
        response = self.transport.get(url, dict(self.HEADERS))
        if response.status == 404 and allow_404:
            return None
        if response.status != 200:
            path = urllib.parse.urlsplit(url).path
            raise Problem(f"GitHub API returned {response.status} for {path}")
        try:
            text = response.body.decode("utf-8")
        except UnicodeDecodeError as error:
            raise Problem(f"{where} is not UTF-8") from error
        return loads_strict(text, where)

    def _path_url(self, path: str, query: dict[str, str] | None = None) -> str:
        if not path.startswith("/") or "?" in path or "#" in path:
            raise Problem("an API path is malformed")
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        return url

    def _get(self, path: str, *, query: dict[str, str] | None = None, allow_404: bool = False, where: str) -> Any:
        return self._request_json(self._path_url(path, query), allow_404=allow_404, where=where)

    def _paged(
        self,
        path: str,
        *,
        key: str | None,
        query: dict[str, str] | None = None,
        where: str,
        max_pages: int = 200,
    ) -> list[Any]:
        query = dict(query or {})
        query["per_page"] = "100"
        url = self._path_url(path, query)
        items: list[Any] = []
        total_count: int | None = None
        visited: set[str] = set()
        for page_number in range(1, max_pages + 1):
            if url in visited:
                raise Problem(f"{where} pagination loops")
            visited.add(url)
            response = self.transport.get(url, dict(self.HEADERS))
            if response.status != 200:
                raise Problem(f"GitHub API returned {response.status} for {urllib.parse.urlsplit(url).path}")
            try:
                text = response.body.decode("utf-8")
            except UnicodeDecodeError as error:
                raise Problem(f"{where} is not UTF-8") from error
            payload = loads_strict(text, where)
            if key is None:
                if not isinstance(payload, list):
                    raise Problem(f"{where} is not a list")
                page_items = payload
            else:
                if not isinstance(payload, dict):
                    raise Problem(f"{where} is not an object")
                if key not in payload or not isinstance(payload[key], list):
                    raise Problem(f"{where} has no {key} list")
                if "total_count" not in payload:
                    raise Problem(f"{where} has no total_count")
                page_total = _int(payload["total_count"], f"{where}.total_count", minimum=0)
                if total_count is None:
                    total_count = page_total
                elif total_count != page_total:
                    raise Problem(f"{where} changed total_count between pages")
                page_items = payload[key]
            items.extend(page_items)
            next_url = _parse_next_link(response.headers.get("link"), url, self.origin)
            if next_url is None:
                break
            url = next_url
        else:
            raise Problem(f"{where} pagination exceeded {max_pages} pages")
        if total_count is not None and len(items) != total_count:
            raise Problem(f"{where} pagination returned {len(items)} of {total_count} items")
        return items

    @staticmethod
    def _repo_path(repo: str) -> str:
        _repo(repo, "repository")
        owner, name = repo.split("/", 1)
        return f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(name, safe='')}"

    @staticmethod
    def _minimal_repository(value: Any, where: str) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise Problem(f"{where} is not a repository object")
        repo_id = _int(value.get("id"), f"{where}.id", minimum=1)
        full_name = _string(value.get("full_name"), f"{where}.full_name", pattern=REPO_NAME)
        return {"id": repo_id, "full_name": full_name}

    def repository(self, repo: str) -> dict[str, Any]:
        data = self._get(self._repo_path(repo), where=f"repository {repo}")
        if not isinstance(data, dict):
            raise Problem(f"repository {repo} is not an object")
        _int(data.get("id"), f"repository {repo}.id", minimum=1)
        _string(data.get("full_name"), f"repository {repo}.full_name")
        _string(data.get("default_branch"), f"repository {repo}.default_branch")
        _enum(data.get("visibility"), f"repository {repo}.visibility", VISIBILITIES)
        if data.get("archived") is True or data.get("disabled") is True:
            raise Problem(f"repository {repo} is archived or disabled")
        owner = data.get("owner")
        if not isinstance(owner, dict):
            raise Problem(f"repository {repo} has no owner object")
        _string(owner.get("login"), f"repository {repo}.owner.login")
        _int(owner.get("id"), f"repository {repo}.owner.id", minimum=1)
        return data

    def branch(self, repo: str, branch: str) -> str:
        _string(branch, "branch", pattern=BRANCH_NAME)
        path = f"{self._repo_path(repo)}/git/ref/heads/{urllib.parse.quote(branch, safe='')}"
        data = self._get(path, where=f"branch {branch}")
        if not isinstance(data, dict):
            raise Problem(f"branch {branch} is not an object")
        if data.get("ref") != f"refs/heads/{branch}":
            raise Problem(f"branch response ref is {data.get('ref')!r}, expected refs/heads/{branch}")
        obj = data.get("object")
        if not isinstance(obj, dict) or obj.get("type") != "commit":
            raise Problem(f"branch {branch} does not point at a commit object")
        return _oid(obj.get("sha"), f"branch {branch}.object.sha")

    def branch_protection(self, repo: str, branch: str) -> dict[str, Any]:
        _string(branch, "branch", pattern=BRANCH_NAME)
        path = f"{self._repo_path(repo)}/branches/{urllib.parse.quote(branch, safe='')}/protection"
        data = self._get(path, allow_404=True, where=f"branch protection for {branch}")
        if data is None:
            raise Problem(f"mandatory branch protection for {branch} is missing")
        if not isinstance(data, dict):
            raise Problem(f"branch protection for {branch} is not an object")
        required = data.get("required_status_checks")
        if not isinstance(required, dict):
            raise Problem(f"mandatory branch protection for {branch} has no required status checks")
        strict = _bool(required.get("strict"), f"branch protection {branch}.required_status_checks.strict")
        checks_raw = required.get("checks")
        if not isinstance(checks_raw, list) or not checks_raw:
            raise Problem(f"branch protection for {branch} lists no required status check")
        checks: list[dict[str, Any]] = []
        for index, item in enumerate(checks_raw):
            where = f"branch protection {branch}.checks[{index}]"
            entry = _dict(item, where, ("context", "app_id"), ("context", "app_id"))
            context = _string(entry["context"], f"{where}.context")
            app_id = entry["app_id"]
            if app_id is not None:
                _int(app_id, f"{where}.app_id")
            checks.append({"context": context, "app_id": app_id})
        contexts_raw = required.get("contexts", [])
        if not isinstance(contexts_raw, list):
            raise Problem(f"branch protection for {branch}.contexts is not a list")
        contexts = [
            _string(item, f"branch protection {branch}.contexts[{index}]")
            for index, item in enumerate(contexts_raw)
        ]
        return {"strict": strict, "checks": checks, "contexts": contexts}

    def branch_rules(self, repo: str, branch: str) -> list[dict[str, Any]]:
        _string(branch, "branch", pattern=BRANCH_NAME)
        path = f"{self._repo_path(repo)}/rules/branches/{urllib.parse.quote(branch, safe='')}"
        items = self._paged(
            path,
            key=None,
            query={"per_page": "100"},
            where=f"branch rules for {branch}",
        )
        rules: list[dict[str, Any]] = []
        for index, item in enumerate(items):
            where = f"branch rules[{index}]"
            if not isinstance(item, dict):
                raise Problem(f"{where} is not an object")
            rule_type = _string(item.get("type"), f"{where}.type")
            if "ruleset_id" in item:
                _int(item["ruleset_id"], f"{where}.ruleset_id", minimum=1)
            if "ruleset_source_type" in item:
                _string(item["ruleset_source_type"], f"{where}.ruleset_source_type")
            if "ruleset_source" in item:
                _string(item["ruleset_source"], f"{where}.ruleset_source")
            if rule_type != "required_status_checks":
                rules.append({"type": rule_type})
                continue
            parameters = _dict(
                item.get("parameters"),
                f"{where}.parameters",
                (
                    "required_status_checks",
                    "strict_required_status_checks_policy",
                    "do_not_enforce_on_create",
                ),
                ("required_status_checks", "strict_required_status_checks_policy"),
            )
            strict = _bool(
                parameters["strict_required_status_checks_policy"],
                f"{where}.parameters.strict_required_status_checks_policy",
            )
            if "do_not_enforce_on_create" in parameters:
                _bool(
                    parameters["do_not_enforce_on_create"],
                    f"{where}.parameters.do_not_enforce_on_create",
                )
            required_checks_raw = _list(
                parameters["required_status_checks"],
                f"{where}.parameters.required_status_checks",
                minimum=1,
            )
            required_checks: list[dict[str, Any]] = []
            for check_index, check_item in enumerate(required_checks_raw):
                check_where = f"{where}.parameters.required_status_checks[{check_index}]"
                entry = _dict(
                    check_item,
                    check_where,
                    ("context", "integration_id"),
                    ("context",),
                )
                context = _string(entry.get("context"), f"{check_where}.context")
                integration_id = entry.get("integration_id")
                if integration_id is not None:
                    _int(integration_id, f"{check_where}.integration_id", minimum=1)
                required_checks.append({"context": context, "app_id": integration_id})
            rules.append({"type": rule_type, "strict": strict, "checks": required_checks})
        return rules

    def contents(self, repo: str, path: str, ref: str) -> dict[str, Any]:
        _validate_workflow_path(path, "contents path")
        _oid(ref, "contents ref")
        quoted = urllib.parse.quote(path, safe="/")
        url_path = f"{self._repo_path(repo)}/contents/{quoted}"
        data = self._get(url_path, query={"ref": ref}, where=f"contents {path}@${ref}")
        if not isinstance(data, dict):
            raise Problem(f"contents {path}@{ref} is not a file object")
        if data.get("type") != "file":
            raise Problem(f"contents {path}@{ref} is not a file")
        if data.get("path") != path:
            raise Problem(f"contents response path does not match {path}")
        blob_sha = _oid(data.get("sha"), f"contents {path}.sha")
        size = _int(data.get("size"), f"contents {path}.size", minimum=0)
        if data.get("encoding") != "base64" or not isinstance(data.get("content"), str):
            raise Problem(f"contents {path}@{ref} has no base64 content")
        try:
            content = base64.b64decode("".join(data["content"].split()), validate=True)
        except (ValueError, base64.binascii.Error) as error:
            raise Problem(f"contents {path}@{ref} has invalid base64") from error
        if len(content) != size:
            raise Problem(f"contents {path}@{ref} length does not match the API size")
        if git_blob_oid(content) != blob_sha:
            raise Problem(f"contents {path}@{ref} content does not match its Git blob OID")
        return {
            "blob_sha": blob_sha,
            "sha256": sha256_hex(content),
            "bytes": len(content),
            "content": content,
        }

    def git_commit(self, repo: str, sha: str) -> dict[str, Any]:
        _oid(sha, "commit sha")
        data = self._get(f"{self._repo_path(repo)}/git/commits/{sha}", where=f"commit {sha}")
        if not isinstance(data, dict):
            raise Problem(f"commit {sha} is not an object")
        if data.get("sha") != sha:
            raise Problem(f"commit response sha does not match {sha}")
        return data

    def compare_ancestor(self, repo: str, base: str, head: str) -> dict[str, Any]:
        _oid(base, "compare base")
        _oid(head, "compare head")
        path = f"{self._repo_path(repo)}/compare/{base}...{head}"
        data = self._get(path, where=f"compare {base}...{head}")
        if not isinstance(data, dict):
            raise Problem("compare response is not an object")
        status = data.get("status")
        if status not in ("ahead", "identical"):
            raise Problem(f"commit {base} is not an ancestor of {head} (status {status!r})")
        base_commit = data.get("base_commit")
        if not isinstance(base_commit, dict) or base_commit.get("sha") != base:
            raise Problem("compare response does not name the base commit")
        merge_base = data.get("merge_base_commit")
        if not isinstance(merge_base, dict) or merge_base.get("sha") != base:
            raise Problem("compare merge base is not the approved commit")
        return data

    def tag_ref(self, repo: str, tag: str) -> dict[str, Any] | None:
        _string(tag, "tag", pattern=BETA_TAG)
        path = f"{self._repo_path(repo)}/git/ref/tags/{urllib.parse.quote(tag, safe='')}"
        data = self._get(path, allow_404=True, where=f"tag ref {tag}")
        if data is None:
            return None
        if not isinstance(data, dict):
            raise Problem(f"tag ref {tag} is not an object")
        if data.get("ref") != f"refs/tags/{tag}":
            raise Problem(f"tag ref response is {data.get('ref')!r}, expected refs/tags/{tag}")
        obj = data.get("object")
        if not isinstance(obj, dict):
            raise Problem(f"tag ref {tag} has no object")
        object_type = _string(obj.get("type"), f"tag ref {tag}.object.type")
        object_sha = _oid(obj.get("sha"), f"tag ref {tag}.object.sha")
        return {"ref": data["ref"], "object": {"type": object_type, "sha": object_sha}}

    def tag_object(self, repo: str, sha: str) -> dict[str, Any]:
        _oid(sha, "tag object sha")
        data = self._get(f"{self._repo_path(repo)}/git/tags/{sha}", where=f"tag object {sha}")
        if not isinstance(data, dict):
            raise Problem(f"tag object {sha} is not an object")
        if data.get("sha") != sha:
            raise Problem("tag object response sha does not match the requested tag object")
        _string(data.get("tag"), f"tag object {sha}.tag")
        target = data.get("object")
        if not isinstance(target, dict):
            raise Problem(f"tag object {sha} has no target")
        _string(target.get("type"), f"tag object {sha}.object.type")
        _oid(target.get("sha"), f"tag object {sha}.object.sha")
        tagger = data.get("tagger")
        if not isinstance(tagger, dict):
            raise Problem(f"tag object {sha} has no tagger")
        _string(tagger.get("name"), f"tag object {sha}.tagger.name")
        _string(tagger.get("email"), f"tag object {sha}.tagger.email")
        _timestamp(tagger.get("date"), f"tag object {sha}.tagger.date")
        return data

    def list_tags(self, repo: str) -> list[dict[str, Any]]:
        items = self._paged(f"{self._repo_path(repo)}/tags", key=None, where=f"tags for {repo}")
        names: set[str] = set()
        result: list[dict[str, Any]] = []
        for index, item in enumerate(items):
            where = f"tags[{index}]"
            if not isinstance(item, dict):
                raise Problem(f"{where} is not an object")
            name = _string(item.get("name"), f"{where}.name", maximum=255)
            if name in names:
                raise Problem(f"tags response repeats {name!r}")
            names.add(name)
            commit = item.get("commit")
            if not isinstance(commit, dict):
                raise Problem(f"{where} has no commit")
            _oid(commit.get("sha"), f"{where}.commit.sha")
            result.append(item)
        return result

    def workflows_runs_for_commit(self, repo: str, commit: str) -> list[dict[str, Any]]:
        _oid(commit, "commit")
        items = self._paged(
            f"{self._repo_path(repo)}/actions/runs",
            query={"head_sha": commit},
            key="workflow_runs",
            where=f"workflow runs for {commit}",
        )
        seen: set[int] = set()
        result: list[dict[str, Any]] = []
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                raise Problem(f"workflow_runs[{index}] is not an object")
            run_id = _int(item.get("id"), f"workflow_runs[{index}].id", minimum=1)
            if run_id in seen:
                raise Problem(f"workflow runs repeated id {run_id}")
            seen.add(run_id)
            if item.get("head_sha") != commit:
                raise Problem(f"workflow run {run_id} is for another commit")
            _int(item.get("check_suite_id"), f"workflow_runs[{index}].check_suite_id", minimum=1)
            result.append(item)
        return result

    def workflow_run(self, repo: str, run_id: int) -> dict[str, Any]:
        _int(run_id, "run_id", minimum=1)
        data = self._get(f"{self._repo_path(repo)}/actions/runs/{run_id}", where=f"workflow run {run_id}")
        if not isinstance(data, dict):
            raise Problem(f"workflow run {run_id} is not an object")
        if data.get("id") != run_id:
            raise Problem(f"workflow run response id does not match {run_id}")
        _int(data.get("run_attempt"), f"workflow run {run_id}.run_attempt", minimum=1)
        _oid(data.get("head_sha"), f"workflow run {run_id}.head_sha")
        _string(data.get("path"), f"workflow run {run_id}.path")
        _string(data.get("event"), f"workflow run {run_id}.event")
        _string(data.get("status"), f"workflow run {run_id}.status")
        if data.get("conclusion") is not None:
            _string(data.get("conclusion"), f"workflow run {run_id}.conclusion")
        _int(data.get("check_suite_id"), f"workflow run {run_id}.check_suite_id", minimum=1)
        run_repository = self._minimal_repository(
            data.get("repository"), f"workflow run {run_id}.repository"
        )
        if run_repository["full_name"] != repo:
            raise Problem(f"workflow run {run_id} repository does not match {repo}")
        head_repository = self._minimal_repository(
            data.get("head_repository"), f"workflow run {run_id}.head_repository"
        )
        raw_head_repository_id = data.get("head_repository_id")
        if raw_head_repository_id is None:
            head_repository_id = head_repository["id"]
        else:
            head_repository_id = _int(
                raw_head_repository_id, f"workflow run {run_id}.head_repository_id", minimum=1
            )
        if head_repository["full_name"] != repo or head_repository["id"] != head_repository_id:
            raise Problem(f"workflow run {run_id} head repository does not match {repo}")
        if head_repository_id != run_repository["id"]:
            raise Problem(f"workflow run {run_id} head repository id differs from the run repository id")
        data["head_repository_id"] = head_repository_id
        referenced = data.get("referenced_workflows")
        if referenced is not None:
            if not isinstance(referenced, list):
                raise Problem(f"workflow run {run_id}.referenced_workflows is not a list")
            for index, item in enumerate(referenced):
                where = f"workflow run {run_id}.referenced_workflows[{index}]"
                ref_entry = _dict(item, where, ("path", "sha", "ref"), ("path", "sha"))
                _string(ref_entry["path"], f"{where}.path")
                _oid(ref_entry["sha"], f"{where}.sha")
                if "ref" in ref_entry:
                    _validate_referenced_workflow_ref(ref_entry["ref"], f"{where}.ref")
        return data

    def run_attempt_jobs(self, repo: str, run_id: int, attempt: int) -> list[dict[str, Any]]:
        _int(run_id, "run_id", minimum=1)
        _int(attempt, "attempt", minimum=1)
        items = self._paged(
            f"{self._repo_path(repo)}/actions/runs/{run_id}/attempts/{attempt}/jobs",
            key="jobs",
            where=f"jobs for run {run_id} attempt {attempt}",
        )
        seen: set[int] = set()
        result: list[dict[str, Any]] = []
        for index, item in enumerate(items):
            where = f"jobs[{index}]"
            if not isinstance(item, dict):
                raise Problem(f"{where} is not an object")
            job_id = _int(item.get("id"), f"{where}.id", minimum=1)
            if job_id in seen:
                raise Problem(f"jobs repeated id {job_id}")
            seen.add(job_id)
            if item.get("run_id") != run_id:
                raise Problem(f"job {job_id} belongs to another workflow run")
            if item.get("run_attempt") != attempt:
                raise Problem(f"job {job_id} belongs to another run attempt")
            _oid(item.get("head_sha"), f"{where}.head_sha")
            _string(item.get("status"), f"{where}.status")
            if item.get("conclusion") is not None:
                _string(item.get("conclusion"), f"{where}.conclusion")
            _string(item.get("name"), f"{where}.name")
            _string(item.get("check_run_url"), f"{where}.check_run_url")
            labels = item.get("labels")
            if labels is not None:
                # Skipped jobs can have no assigned runner. Keep them in the attempt
                # inventory; a publishing job still needs its specific runner below.
                if not isinstance(labels, list):
                    raise Problem(f"{where}.labels is not a list")
                for label_index, label in enumerate(labels):
                    _string(label, f"{where}.labels[{label_index}]", maximum=128)
            result.append(item)
        return result

    def _url_is_api_path(self, url: str, expected_path: str) -> bool:
        if not isinstance(url, str):
            return False
        try:
            if _origin(url) != self.origin:
                return False
            parsed = urllib.parse.urlsplit(url)
        except (Problem, ValueError):
            return False
        return parsed.path == expected_path and not parsed.query and not parsed.fragment

    def check_run_id_from_url(self, url: str, repo: str) -> int | None:
        if not isinstance(url, str):
            return None
        try:
            if _origin(url) != self.origin:
                return None
            parsed = urllib.parse.urlsplit(url)
        except (Problem, ValueError):
            return None
        if parsed.query or parsed.fragment:
            return None
        prefix = f"{self._repo_path(repo)}/check-runs/"
        if not parsed.path.startswith(prefix):
            return None
        suffix = parsed.path[len(prefix) :]
        if re.fullmatch(r"[1-9][0-9]*", suffix) is None:
            return None
        return int(suffix)

    def check_run(self, repo: str, check_run_id: int) -> dict[str, Any]:
        """Read one check run by id from the documented GitHub API."""
        _int(check_run_id, "check_run_id", minimum=1)
        data = self._get(
            f"{self._repo_path(repo)}/check-runs/{check_run_id}",
            where=f"check run {check_run_id}",
        )
        if not isinstance(data, dict):
            raise Problem(f"check run {check_run_id} is not an object")
        if data.get("id") != check_run_id:
            raise Problem(f"check run response id does not match {check_run_id}")
        _oid(data.get("head_sha"), f"check run {check_run_id}.head_sha")
        self._validate_check_run(data, data["head_sha"], None, f"check run {check_run_id}")
        return data

    def check_runs_for_commit(self, repo: str, commit: str) -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, Any]]]:
        _oid(commit, "commit")
        suites_raw = self._paged(
            f"{self._repo_path(repo)}/commits/{commit}/check-suites",
            key="check_suites",
            where=f"check suites for {commit}",
        )
        suites: dict[int, dict[str, Any]] = {}
        for index, item in enumerate(suites_raw):
            if not isinstance(item, dict):
                raise Problem(f"check_suites[{index}] is not an object")
            suite_id = _int(item.get("id"), f"check_suites[{index}].id", minimum=1)
            if suite_id in suites:
                raise Problem(f"check suites repeated id {suite_id}")
            if item.get("head_sha") != commit:
                raise Problem(f"check suite {suite_id} is for another commit")
            suite_repository = self._minimal_repository(
                item.get("repository"), f"check suite {suite_id}.repository"
            )
            if suite_repository["full_name"] != repo:
                raise Problem(f"check suite {suite_id} repository does not match {repo}")
            app = item.get("app")
            if isinstance(app, dict):
                _int(app.get("id"), f"check suite {suite_id}.app.id", minimum=1)
                _string(app.get("slug"), f"check suite {suite_id}.app.slug")
            suites[suite_id] = item

        runs: dict[int, dict[str, Any]] = {}
        for suite_id in suites:
            suite_runs = self._paged(
                f"{self._repo_path(repo)}/check-suites/{suite_id}/check-runs",
                query={"filter": "all"},
                key="check_runs",
                where=f"check runs for suite {suite_id}",
            )
            seen_in_suite: set[int] = set()
            for index, item in enumerate(suite_runs):
                if not isinstance(item, dict):
                    raise Problem(f"check run in suite {suite_id} is not an object")
                run_id = _int(item.get("id"), f"check run in suite {suite_id}.id", minimum=1)
                if run_id in seen_in_suite:
                    raise Problem(f"check run {run_id} is repeated in suite {suite_id}")
                seen_in_suite.add(run_id)
                self._validate_check_run(item, commit, suite_id, f"check run {run_id}")
                if run_id in runs and runs[run_id] != item:
                    raise Problem(f"check run {run_id} differs between endpoints")
                runs[run_id] = item

        direct = self._paged(
            f"{self._repo_path(repo)}/commits/{commit}/check-runs",
            query={"filter": "all"},
            key="check_runs",
            where=f"check runs for {commit}",
        )
        seen_direct: set[int] = set()
        for index, item in enumerate(direct):
            if not isinstance(item, dict):
                raise Problem(f"direct check run[{index}] is not an object")
            run_id = _int(item.get("id"), f"direct check run[{index}].id", minimum=1)
            if run_id in seen_direct:
                raise Problem(f"direct check run {run_id} is repeated")
            seen_direct.add(run_id)
            self._validate_check_run(item, commit, None, f"check run {run_id}")
            if run_id in runs and runs[run_id] != item:
                raise Problem(f"check run {run_id} differs between endpoints")
            runs[run_id] = item
        for run_id, item in runs.items():
            suite = item.get("check_suite")
            if not isinstance(suite, dict) or suite.get("id") not in suites:
                raise Problem(f"check run {run_id} has no matching check suite")
        return runs, suites

    @staticmethod
    def _validate_check_run(item: dict[str, Any], commit: str, suite_id: int | None, where: str) -> None:
        if item.get("head_sha") != commit:
            raise Problem(f"{where} is for another commit")
        _string(item.get("name"), f"{where}.name", minimum=1, maximum=256)
        _string(item.get("status"), f"{where}.status")
        if item.get("conclusion") is not None:
            _string(item.get("conclusion"), f"{where}.conclusion")
        suite = item.get("check_suite")
        if not isinstance(suite, dict):
            raise Problem(f"{where} has no check_suite")
        actual_suite = _int(suite.get("id"), f"{where}.check_suite.id", minimum=1)
        if suite_id is not None and actual_suite != suite_id:
            raise Problem(f"{where} does not belong to check suite {suite_id}")
        app = item.get("app")
        if not isinstance(app, dict):
            raise Problem(f"{where} has no app")
        _int(app.get("id"), f"{where}.app.id", minimum=1)
        _string(app.get("slug"), f"{where}.app.slug")


# ---------------------------------------------------------------------------------------------------------------
# Signed GitHub Actions OIDC evidence
# ---------------------------------------------------------------------------------------------------------------


OIDC_BASE_CLAIMS = (
    "iss",
    "aud",
    "exp",
    "iat",
    "jti",
    "sub",
    "repository",
    "repository_id",
    "repository_owner",
    "repository_owner_id",
    "actor",
    "actor_id",
    "workflow_ref",
    "workflow_sha",
    "ref",
    "ref_type",
    "sha",
    "event_name",
    "runner_environment",
    "run_id",
    "run_attempt",
    "check_run_id",
)
OIDC_REQUIRED_CLAIMS = OIDC_BASE_CLAIMS + (
    "job_workflow_ref",
    "job_workflow_sha",
    "environment",
)


def _oidc_key(jwks: dict[str, Any], kid: str) -> Any:
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        raise Problem("the OIDC JWKS has no keys")
    matches = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
    if len(matches) != 1:
        raise Problem("the OIDC JWKS has no unique key for the token kid")
    jwk = matches[0]
    if jwk.get("kty") != "RSA":
        raise Problem("the OIDC key is not RSA")
    if jwk.get("use") not in (None, "sig"):
        raise Problem("the OIDC key is not a signature key")
    if jwk.get("alg") not in (None, "RS256"):
        raise Problem("the OIDC key is not RS256")
    try:
        pyjwk = jwt.PyJWK.from_dict(jwk, algorithm="RS256")
    except (jwt.PyJWTError, ValueError, TypeError) as error:
        raise Problem("the OIDC JWK is invalid") from error
    key = pyjwk.key
    key_size = getattr(key, "key_size", None)
    if not isinstance(key_size, int) or key_size < 2048:
        raise Problem("the OIDC RSA key is smaller than 2048 bits")
    return key


def _decode_oidc_token(
    token: str,
    jwks: dict[str, Any],
    audience: str,
    required_claims: tuple[str, ...] = OIDC_REQUIRED_CLAIMS,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify a GitHub Actions OIDC token through the pinned PyJWT library and return its header and claims."""
    if not isinstance(token, str) or not token:
        raise Problem("the OIDC token is not a compact JWT")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as error:
        raise Problem("the OIDC token is not a compact JWT") from error
    if not isinstance(header, dict):
        raise Problem("the OIDC JWT header is not an object")
    allowed_header = {"alg", "typ", "kid", "x5t", "x5t#S256"}
    unknown_header = sorted(set(header) - allowed_header)
    if unknown_header:
        raise Problem(f"the OIDC JWT header has unknown fields: {', '.join(unknown_header)}")
    if header.get("alg") not in OIDC_ALGORITHMS:
        raise Problem("the OIDC JWT algorithm must be RS256")
    kid = _string(header.get("kid"), "OIDC JWT kid", maximum=256)
    key = _oidc_key(jwks, kid)
    try:
        claims = jwt.decode(
            token,
            key=key,
            algorithms=["RS256"],
            options={
                "verify_signature": True,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
                "require": list(required_claims),
            },
            leeway=0,
        )
    except jwt.InvalidSignatureError as error:
        raise Problem("the OIDC JWT signature is invalid") from error
    except jwt.MissingRequiredClaimError as error:
        raise Problem(f"the OIDC token is missing required claim: {error}") from error
    except jwt.PyJWTError as error:
        raise Problem("the OIDC token failed JWT verification") from error
    if not isinstance(claims, dict):
        raise Problem("the OIDC JWT payload is not an object")
    if claims.get("iss") != OIDC_ISSUER:
        raise Problem("the OIDC token issuer is not trusted")
    token_audience = claims.get("aud")
    if isinstance(token_audience, str):
        if token_audience != audience:
            raise Problem("the OIDC token audience is not the approved audience")
    elif isinstance(token_audience, list) and all(isinstance(item, str) for item in token_audience):
        if audience not in token_audience:
            raise Problem("the OIDC token audience is not the approved audience")
    else:
        raise Problem("the OIDC token audience is invalid")
    return header, claims


def _claim_string(claims: dict[str, Any], name: str, pattern: re.Pattern[str] | None = None) -> str:
    return _string(claims.get(name), f"OIDC claim {name}", pattern=pattern)


def _claim_positive_int(claims: dict[str, Any], name: str) -> int:
    value = claims.get(name)
    if isinstance(value, bool):
        raise Problem(f"OIDC claim {name} is not an integer")
    if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*", value):
        return int(value)
    if isinstance(value, int) and value > 0:
        return value
    raise Problem(f"OIDC claim {name} is not a positive integer")


def _validate_oidc_times(
    claims: dict[str, Any],
    now: datetime,
    max_age_seconds: int,
) -> tuple[int, int]:
    exp = _int(claims.get("exp"), "OIDC claim exp", minimum=1)
    iat = _int(claims.get("iat"), "OIDC claim iat", minimum=1)
    if "nbf" in claims:
        nbf = _int(claims.get("nbf"), "OIDC claim nbf", minimum=1)
        if nbf > int(now.timestamp()):
            raise Problem("the OIDC token is not valid yet")
    else:
        nbf = iat
    timestamp_now = now.timestamp()
    if iat > timestamp_now:
        raise Problem("the OIDC token was issued in the future")
    if exp <= timestamp_now:
        raise Problem("the OIDC token has expired")
    if exp <= iat:
        raise Problem("the OIDC token lifetime is invalid")
    if max_age_seconds < exp - iat:
        raise Problem("the OIDC token lifetime exceeds the policy limit")
    if timestamp_now - iat > max_age_seconds:
        raise Problem("the OIDC token is older than the policy limit")
    _string(claims.get("jti"), "OIDC claim jti", minimum=1, maximum=256)
    return iat, exp


def verify_oidc_token(
    token: str,
    jwks: dict[str, Any],
    expected: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    """Verify a GitHub Actions OIDC JWT through PyJWT and return normalised claims without the token."""
    _header, claims = _decode_oidc_token(token, jwks, expected["audience"])
    expected_audience = expected["audience"]
    expected_issuer = expected.get("issuer", OIDC_ISSUER)
    if claims.get("iss") != expected_issuer:
        raise Problem("the OIDC token issuer is not the expected policy issuer")
    iat, exp = _validate_oidc_times(claims, now, int(expected["max_token_age_seconds"]))

    repository = _claim_string(claims, "repository", REPO_NAME)
    if repository != expected["repository"]:
        raise Problem("the OIDC token repository does not match")
    if _claim_positive_int(claims, "repository_id") != expected["repository_id"]:
        raise Problem("the OIDC token repository_id does not match")
    owner_login = _claim_string(claims, "repository_owner")
    if owner_login != expected["owner_login"]:
        raise Problem("the OIDC token repository_owner does not match")
    owner_id = _claim_positive_int(claims, "repository_owner_id")
    if expected.get("owner_id") is not None and owner_id != expected["owner_id"]:
        raise Problem("the OIDC token repository_owner_id does not match")
    if _claim_string(claims, "workflow_ref") != expected["workflow_ref"]:
        raise Problem("the OIDC token caller workflow_ref does not match")
    if _claim_string(claims, "workflow_sha", OID) != expected["commit"]:
        raise Problem("the OIDC token caller workflow_sha does not match the approved commit")
    if _claim_string(claims, "job_workflow_ref") != expected["job_workflow_ref"]:
        raise Problem("the OIDC token callee job_workflow_ref does not match the approved publisher")
    if _claim_string(claims, "job_workflow_sha", OID) != expected["callee_sha"]:
        raise Problem("the OIDC token callee job_workflow_sha does not match the approved publisher")
    if _claim_string(claims, "ref") != f"refs/tags/{expected['tag']}":
        raise Problem("the OIDC token ref does not match the approved tag")
    if _claim_string(claims, "ref_type") != "tag":
        raise Problem("the OIDC token ref_type is not tag")
    if _claim_string(claims, "sha", OID) != expected["commit"]:
        raise Problem("the OIDC token sha does not match the approved commit")
    if _claim_string(claims, "event_name") != "push":
        raise Problem("the OIDC token event_name is not push")
    if _claim_string(claims, "environment") != expected["environment"]:
        raise Problem("the OIDC token environment does not match")
    if _claim_string(claims, "runner_environment") != expected["runner_environment"]:
        raise Problem("the OIDC token runner_environment does not match the policy")
    if _claim_string(claims, "actor").casefold() != expected["actor_login"].casefold():
        raise Problem("the OIDC token actor does not match the pinned run_actor")
    if _claim_positive_int(claims, "actor_id") != expected["actor_id"]:
        raise Problem("the OIDC token actor_id does not match the pinned run_actor")
    if _claim_positive_int(claims, "run_id") != expected["run_id"]:
        raise Problem("the OIDC token run_id does not match the check run's workflow run")
    if _claim_positive_int(claims, "run_attempt") != expected["run_attempt"]:
        raise Problem("the OIDC token run_attempt does not match the current workflow run attempt")
    if _claim_positive_int(claims, "check_run_id") != expected["check_run_id"]:
        raise Problem("the OIDC token check_run_id does not match the checked job")

    subject = _claim_string(claims, "sub")
    old_subject = f"repo:{repository}:environment:{expected['environment']}"
    immutable_subject = (
        f"repo:{owner_login}@{owner_id}/{repository.split('/', 1)[1]}@{expected['repository_id']}"
        f":environment:{expected['environment']}"
    )
    if subject not in (old_subject, immutable_subject):
        raise Problem("the OIDC token subject does not bind the repository and environment")

    return {
        "issuer": OIDC_ISSUER,
        "audience": expected_audience,
        "subject": subject,
        "jti": claims["jti"],
        "issued_at": datetime.fromtimestamp(iat, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "actor": claims["actor"],
        "actor_id": expected["actor_id"],
        "repository": repository,
        "repository_id": expected["repository_id"],
        "repository_owner": owner_login,
        "repository_owner_id": owner_id,
        "event_name": "push",
        "ref": f"refs/tags/{expected['tag']}",
        "ref_type": "tag",
        "sha": expected["commit"],
        "workflow_ref": expected["workflow_ref"],
        "workflow_sha": expected["commit"],
        "job_workflow_ref": expected["job_workflow_ref"],
        "job_workflow_sha": expected["callee_sha"],
        "environment": expected["environment"],
        "runner_environment": expected["runner_environment"],
        "run_id": expected["run_id"],
        "run_attempt": expected["run_attempt"],
        "check_run_id": expected["check_run_id"],
    }


def verify_branch_oidc_token(
    token: str,
    jwks: dict[str, Any],
    expected: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    """Verify signed GitHub OIDC evidence for a pre-tag branch workflow with its full branch ref."""
    _header, claims = _decode_oidc_token(
        token, jwks, expected["audience"], required_claims=OIDC_BASE_CLAIMS
    )
    expected_audience = expected["audience"]
    expected_issuer = expected.get("issuer", OIDC_ISSUER)
    if claims.get("iss") != expected_issuer:
        raise Problem("the branch OIDC token issuer is not the expected policy issuer")
    iat, exp = _validate_oidc_times(claims, now, int(expected["max_token_age_seconds"]))
    repository = _claim_string(claims, "repository", REPO_NAME)
    if repository != expected["repository"]:
        raise Problem("the branch OIDC token repository does not match")
    if _claim_positive_int(claims, "repository_id") != expected["repository_id"]:
        raise Problem("the branch OIDC token repository_id does not match")
    owner_login = _claim_string(claims, "repository_owner")
    if owner_login != expected["owner_login"]:
        raise Problem("the branch OIDC token repository_owner does not match")
    owner_id = _claim_positive_int(claims, "repository_owner_id")
    if expected.get("owner_id") is not None and owner_id != expected["owner_id"]:
        raise Problem("the branch OIDC token repository_owner_id does not match")
    branch = expected["branch"]
    full_ref = f"refs/heads/{branch}"
    workflow_ref = f"{expected['repository']}/{expected['workflow_path']}@{full_ref}"
    if _claim_string(claims, "workflow_ref") != workflow_ref:
        raise Problem("the branch OIDC token workflow_ref does not match the full branch workflow ref")
    if _claim_string(claims, "workflow_sha", OID) != expected["commit"]:
        raise Problem("the branch OIDC token workflow_sha does not match the approved commit")
    if _claim_string(claims, "ref") != full_ref:
        raise Problem("the branch OIDC token ref is not the full approved branch ref")
    if _claim_string(claims, "ref_type") != "branch":
        raise Problem("the branch OIDC token ref_type is not branch")
    if _claim_string(claims, "sha", OID) != expected["commit"]:
        raise Problem("the branch OIDC token sha does not match the approved commit")
    if _claim_string(claims, "event_name") != "push":
        raise Problem("the branch OIDC token event_name is not push")
    if _claim_string(claims, "runner_environment") != expected["runner_environment"]:
        raise Problem("the branch OIDC token runner_environment does not match the policy")
    if _claim_positive_int(claims, "run_id") != expected["run_id"]:
        raise Problem("the branch OIDC token run_id does not match the check run's workflow run")
    if _claim_positive_int(claims, "run_attempt") != expected["run_attempt"]:
        raise Problem("the branch OIDC token run_attempt does not match the current workflow run attempt")
    if _claim_positive_int(claims, "check_run_id") != expected["check_run_id"]:
        raise Problem("the branch OIDC token check_run_id does not match the checked job")
    actor = _claim_string(claims, "actor")
    actor_id = _claim_positive_int(claims, "actor_id")
    if "actor_login" not in expected or "actor_id" not in expected:
        raise Problem("the branch OIDC expectation must bind the pinned run_actor")
    if actor.casefold() != expected["actor_login"].casefold():
        raise Problem("the branch OIDC token actor does not match the pinned run_actor")
    if actor_id != expected["actor_id"]:
        raise Problem("the branch OIDC token actor_id does not match the pinned run_actor")
    if claims.get("environment") not in (None, ""):
        raise Problem("the branch OIDC token must not carry a protected environment claim")
    job_workflow_ref = claims.get("job_workflow_ref")
    job_workflow_sha = claims.get("job_workflow_sha")
    if job_workflow_ref is not None or job_workflow_sha is not None:
        if job_workflow_ref != workflow_ref or job_workflow_sha != expected["commit"]:
            raise Problem("the branch OIDC token job_workflow claims do not match the branch workflow")
    subject = _claim_string(claims, "sub")
    old_subject = f"repo:{repository}:ref:{full_ref}"
    immutable_subject = (
        f"repo:{owner_login}@{owner_id}/{repository.split('/', 1)[1]}@{expected['repository_id']}"
        f":ref:{full_ref}"
    )
    if subject not in (old_subject, immutable_subject):
        raise Problem("the branch OIDC token subject does not bind the repository and full branch ref")
    return {
        "evidence_kind": "branch_ref",
        "issuer": OIDC_ISSUER,
        "audience": expected_audience,
        "subject": subject,
        "jti": claims["jti"],
        "issued_at": datetime.fromtimestamp(iat, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "actor": actor,
        "actor_id": actor_id,
        "repository": repository,
        "repository_id": expected["repository_id"],
        "repository_owner": owner_login,
        "repository_owner_id": owner_id,
        "event_name": "push",
        "ref": full_ref,
        "ref_type": "branch",
        "sha": expected["commit"],
        "workflow_ref": workflow_ref,
        "workflow_sha": expected["commit"],
        "runner_environment": expected["runner_environment"],
        "run_id": expected["run_id"],
        "run_attempt": expected["run_attempt"],
        "check_run_id": expected["check_run_id"],
    }


BRANCH_RECEIPT_OIDC_FIELDS = (
    "evidence_kind",
    "issuer",
    "audience",
    "subject",
    "jti",
    "issued_at",
    "expires_at",
    "actor",
    "actor_id",
    "repository",
    "repository_id",
    "repository_owner",
    "repository_owner_id",
    "event_name",
    "ref",
    "ref_type",
    "sha",
    "workflow_ref",
    "workflow_sha",
    "runner_environment",
    "run_id",
    "run_attempt",
    "check_run_id",
)


def _format_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _verify_branch_oidc_for_check(
    token: str,
    jwks: dict[str, Any],
    policy: dict[str, Any],
    repo: str,
    repo_policy: dict[str, Any],
    repository: dict[str, Any],
    check_item: dict[str, Any],
    current_time: datetime,
) -> dict[str, Any]:
    expected_branch = {
        "issuer": policy["oidc"]["issuer"],
        "audience": policy["oidc"]["audience"],
        "max_token_age_seconds": policy["oidc"]["max_token_age_seconds"],
        "repository": repo,
        "repository_id": repo_policy["repository_id"],
        "owner_login": repository["owner"]["login"],
        "owner_id": repository["owner"]["id"],
        "branch": check_item["branch"],
        "workflow_path": check_item["workflow_path"],
        "commit": check_item["commit"],
        "runner_environment": repo_policy["runner_environment"],
        "actor_login": repo_policy["run_actor"]["login"],
        "actor_id": repo_policy["run_actor"]["id"],
        "run_id": check_item["run_id"],
        "run_attempt": check_item["run_attempt"],
        "check_run_id": check_item["check_run_id"],
    }
    result = verify_branch_oidc_token(token, jwks, expected_branch, current_time)
    result["check_name"] = check_item["name"]
    return result


def _load_ed25519_private_key(value: Any) -> Ed25519PrivateKey:
    if isinstance(value, Ed25519PrivateKey):
        return value
    if isinstance(value, bytes):
        raw_value = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise Problem("the CI authority signing key is empty")
        if text.startswith("-----BEGIN"):
            try:
                loaded = serialization.load_pem_private_key(text.encode("ascii"), password=None)
            except (ValueError, TypeError) as error:
                raise Problem("the CI authority signing key PEM is invalid") from error
            if not isinstance(loaded, Ed25519PrivateKey):
                raise Problem("the CI authority signing key must be Ed25519")
            return loaded
        try:
            raw_value = base64.b64decode(text, validate=True)
        except (ValueError, base64.binascii.Error) as error:
            raise Problem("the CI authority signing key is not valid base64") from error
    else:
        raise Problem("the CI authority signing key must be an Ed25519 private key")
    if len(raw_value) != 32:
        raise Problem("the CI authority signing key must be a 32-byte Ed25519 private key")
    try:
        return Ed25519PrivateKey.from_private_bytes(raw_value)
    except ValueError as error:
        raise Problem("the CI authority signing key is invalid") from error


def _receipt_signature(value: Any, where: str) -> tuple[str, bytes]:
    signature = _dict(value, where, ("algorithm", "value"), ("algorithm", "value"))
    if signature["algorithm"] != CI_AUTHORITY_RECEIPT_SIGNATURE_ALGORITHM:
        raise Problem(f"{where}.algorithm must be {CI_AUTHORITY_RECEIPT_SIGNATURE_ALGORITHM}")
    encoded = _string(signature["value"], f"{where}.value", minimum=1, maximum=512)
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise Problem(f"{where}.value is not valid base64") from error
    if len(raw) != 64:
        raise Problem(f"{where}.value must be a 64-byte Ed25519 signature")
    return signature["algorithm"], raw


def _ci_receipt_body(receipt: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in receipt.items()
        if key not in ("receipt_digest", "signature")
    }


def _sign_ci_authority_receipt(
    body: dict[str, Any],
    signing_key: Any,
    authority: dict[str, Any],
) -> dict[str, Any]:
    key = _load_ed25519_private_key(signing_key)
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    authority_raw = _decode_ed25519_public_key(
        authority["public_key"], f"CI authority {authority['id']}.public_key"
    )
    if public_raw != authority_raw:
        raise Problem("the CI authority signing key does not match the trusted authority public key")
    receipt_digest = digest_json(body)
    signed_body = dict(body)
    signed_body["receipt_digest"] = receipt_digest
    signature_bytes = key.sign(canonical_json(signed_body))
    receipt = dict(signed_body)
    receipt["signature"] = {
        "algorithm": CI_AUTHORITY_RECEIPT_SIGNATURE_ALGORITHM,
        "value": base64.b64encode(signature_bytes).decode("ascii"),
    }
    return receipt


def sign_ci_authority_receipt(
    body: dict[str, Any],
    signing_key: Any,
    authority: dict[str, Any],
) -> dict[str, Any]:
    """Public helper used by tests and staging adapters to sign a receipt body with an Ed25519 authority key."""
    return _sign_ci_authority_receipt(body, signing_key, authority)


def _validate_receipt_oidc_claims(
    value: Any,
    receipt: dict[str, Any],
    policy: dict[str, Any],
    consumed_at: datetime,
) -> dict[str, Any]:
    claims = _dict(
        value,
        "CI authority receipt.oidc_claims",
        BRANCH_RECEIPT_OIDC_FIELDS,
        BRANCH_RECEIPT_OIDC_FIELDS,
    )
    if claims["evidence_kind"] != "branch_ref":
        raise Problem("CI authority receipt.oidc_claims.evidence_kind must be branch_ref")
    if claims["issuer"] != OIDC_ISSUER:
        raise Problem("CI authority receipt OIDC issuer is not trusted")
    if claims["audience"] != policy["oidc"]["audience"]:
        raise Problem("CI authority receipt OIDC audience does not match the current policy")
    _string(claims["jti"], "CI authority receipt.oidc_claims.jti", minimum=1, maximum=256)
    _string(claims["actor"], "CI authority receipt.oidc_claims.actor", minimum=1, maximum=256)
    _int(claims["actor_id"], "CI authority receipt.oidc_claims.actor_id", minimum=1)
    issued_at = _timestamp(claims["issued_at"], "CI authority receipt.oidc_claims.issued_at")
    expires_at = _timestamp(claims["expires_at"], "CI authority receipt.oidc_claims.expires_at")
    verified_at = _timestamp(receipt["verified_at"], "CI authority receipt.verified_at")
    if expires_at <= issued_at:
        raise Problem("CI authority receipt OIDC token lifetime is invalid")
    if verified_at < issued_at:
        raise Problem("CI authority receipt was verified before the OIDC token was issued")
    if verified_at >= expires_at:
        raise Problem("CI authority receipt was verified after the OIDC token expired")
    max_age = int(policy["oidc"]["max_token_age_seconds"])
    if _seconds_between(issued_at, expires_at) > max_age:
        raise Problem("CI authority receipt OIDC token lifetime exceeds the policy limit")
    if _seconds_between(issued_at, verified_at) > max_age:
        raise Problem("CI authority receipt OIDC token was older than the policy limit when verified")
    repository = receipt["repository"]
    repository_id = receipt["repository_id"]
    owner_login = receipt["owner_login"]
    owner_id = receipt["owner_id"]
    ref = receipt["ref"]
    branch = receipt["branch"]
    commit = receipt["commit"]
    workflow_ref = receipt["workflow_ref"]
    if claims["repository"] != repository or claims["repository_id"] != repository_id:
        raise Problem("CI authority receipt OIDC claims do not match the repository")
    if claims["repository_owner"] != owner_login or claims["repository_owner_id"] != owner_id:
        raise Problem("CI authority receipt OIDC claims do not match the repository owner")
    if claims["event_name"] != "push":
        raise Problem("CI authority receipt OIDC event_name must be push")
    if claims["ref"] != ref or claims["ref_type"] != "branch":
        raise Problem("CI authority receipt OIDC claims do not match the full branch ref")
    if claims["sha"] != commit or claims["workflow_sha"] != commit:
        raise Problem("CI authority receipt OIDC claims do not match the approved commit")
    if claims["workflow_ref"] != workflow_ref:
        raise Problem("CI authority receipt OIDC claims do not match the branch workflow ref")
    if claims["runner_environment"] != receipt["runner_environment"]:
        raise Problem("CI authority receipt OIDC claims do not match the runner environment")
    if claims["run_id"] != receipt["run_id"] or claims["run_attempt"] != receipt["run_attempt"]:
        raise Problem("CI authority receipt OIDC claims do not match the workflow run and attempt")
    if claims["check_run_id"] != receipt["check_run_id"]:
        raise Problem("CI authority receipt OIDC claims do not match the check run")
    subject = _string(claims["subject"], "CI authority receipt.oidc_claims.subject")
    old_subject = f"repo:{repository}:ref:{ref}"
    immutable_subject = (
        f"repo:{owner_login}@{owner_id}/{repository.split('/', 1)[1]}@{repository_id}"
        f":ref:{ref}"
    )
    if subject not in (old_subject, immutable_subject):
        raise Problem("CI authority receipt OIDC subject does not bind the repository and full branch ref")
    if receipt["branch"] != receipt["run_head_branch"]:
        raise Problem("CI authority receipt branch does not match the workflow run head branch")
    return claims


def validate_ci_authority_receipt(
    value: Any,
    policy: dict[str, Any],
    repo: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate a durable signed CI authority receipt against the current policy and decision clock."""
    current_time = _now(now)
    _repo(repo, "repository")
    if repo not in policy["repositories"]:
        raise Problem(f"policy has no repository entry for {repo!r}")
    repo_policy = policy["repositories"][repo]
    receipt = _dict(
        value,
        "CI authority receipt",
        (
            "schema",
            "kind",
            "receipt_id",
            "authority_id",
            "policy_digest",
            "scope",
            "repository",
            "repository_id",
            "owner_login",
            "owner_id",
            "branch",
            "ref",
            "ref_type",
            "commit",
            "workflow_path",
            "workflow_sha",
            "workflow_blob_sha",
            "workflow_ref",
            "check_name",
            "app_id",
            "app_slug",
            "check_run_id",
            "check_suite_id",
            "job_id",
            "job_name",
            "job_check_run_url",
            "run_id",
            "run_attempt",
            "run_path",
            "run_event",
            "run_head_sha",
            "run_head_branch",
            "run_check_suite_id",
            "run_repository_id",
            "run_head_repository_id",
            "evidence_kind",
            "oidc_claims",
            "runner_environment",
            "verified_at",
            "retracted",
            "receipt_digest",
            "signature",
        ),
        (
            "schema",
            "kind",
            "receipt_id",
            "authority_id",
            "policy_digest",
            "scope",
            "repository",
            "repository_id",
            "owner_login",
            "owner_id",
            "branch",
            "ref",
            "ref_type",
            "commit",
            "workflow_path",
            "workflow_sha",
            "workflow_blob_sha",
            "workflow_ref",
            "check_name",
            "app_id",
            "app_slug",
            "check_run_id",
            "check_suite_id",
            "job_id",
            "job_name",
            "job_check_run_url",
            "run_id",
            "run_attempt",
            "run_path",
            "run_event",
            "run_head_sha",
            "run_head_branch",
            "run_check_suite_id",
            "run_repository_id",
            "run_head_repository_id",
            "evidence_kind",
            "oidc_claims",
            "runner_environment",
            "verified_at",
            "retracted",
            "receipt_digest",
            "signature",
        ),
    )
    if receipt["schema"] != SCHEMA:
        raise Problem(f"CI authority receipt.schema must be {SCHEMA}")
    if receipt["kind"] != CI_AUTHORITY_RECEIPT_KIND:
        raise Problem(f"CI authority receipt.kind must be {CI_AUTHORITY_RECEIPT_KIND}")
    if receipt["scope"] != CI_JOB_IDENTITY_SCOPE:
        raise Problem(f"CI authority receipt.scope must be {CI_JOB_IDENTITY_SCOPE}")
    receipt_id = _string(receipt["receipt_id"], "CI authority receipt.receipt_id", pattern=IDENTIFIER)
    _string(receipt["authority_id"], "CI authority receipt.authority_id", pattern=IDENTIFIER)
    if _bool(receipt["retracted"], "CI authority receipt.retracted"):
        raise Problem("CI authority receipt is retracted")
    stored_digest = _digest(receipt["receipt_digest"], "CI authority receipt.receipt_digest")
    body = _ci_receipt_body(receipt)
    computed_digest = digest_json(body)
    revocations = policy["revocations"]
    if (
        receipt_id in revocations.get("ci_receipt_ids", [])
        or stored_digest in revocations.get("ci_receipt_digests", [])
        or computed_digest in revocations.get("ci_receipt_digests", [])
    ):
        raise Problem("CI authority receipt is retracted by the current policy")
    _digest(receipt["policy_digest"], "CI authority receipt.policy_digest")
    if receipt["policy_digest"] != digest_json(policy):
        raise Problem("CI authority receipt policy_digest does not match the current policy")
    _repo(receipt["repository"], "CI authority receipt.repository")
    if receipt["repository"] != repo:
        raise Problem("CI authority receipt.repository does not match the requested repository")
    if _int(receipt["repository_id"], "CI authority receipt.repository_id", minimum=1) != repo_policy["repository_id"]:
        raise Problem("CI authority receipt.repository_id does not match the current policy")
    _string(receipt["owner_login"], "CI authority receipt.owner_login", minimum=1, maximum=256)
    _int(receipt["owner_id"], "CI authority receipt.owner_id", minimum=1)
    branch = _string(receipt["branch"], "CI authority receipt.branch", pattern=BRANCH_NAME)
    if branch != repo_policy["default_branch"]:
        raise Problem("CI authority receipt.branch is not the policy default branch")
    if receipt["ref"] != f"refs/heads/{branch}":
        raise Problem("CI authority receipt.ref is not the full branch ref")
    if receipt["ref_type"] != "branch":
        raise Problem("CI authority receipt.ref_type must be branch")
    commit = _oid(receipt["commit"], "CI authority receipt.commit")
    _check_policy_revocations(
        policy,
        repo,
        branch_commit=commit,
        callee_sha=repo_policy["publisher"]["callee"]["sha"],
        build_commit=repo_policy["build"]["commit"],
    )
    workflow_path = _validate_workflow_path(
        receipt["workflow_path"], "CI authority receipt.workflow_path"
    )
    if _oid(receipt["workflow_sha"], "CI authority receipt.workflow_sha") != commit:
        raise Problem("CI authority receipt.workflow_sha does not match the commit")
    _oid(receipt["workflow_blob_sha"], "CI authority receipt.workflow_blob_sha")
    expected_workflow_ref = f"{repo}/{workflow_path}@refs/heads/{branch}"
    if receipt["workflow_ref"] != expected_workflow_ref:
        raise Problem("CI authority receipt.workflow_ref does not match the full branch workflow ref")
    check_name = _string(receipt["check_name"], "CI authority receipt.check_name", minimum=1, maximum=256)
    app_id = _int(receipt["app_id"], "CI authority receipt.app_id", minimum=1)
    app_slug = _string(receipt["app_slug"], "CI authority receipt.app_slug", minimum=1, maximum=128)
    policy_checks = [
        check
        for check in repo_policy["required_checks"]
        if "branch" in check
        and not check["reusable"]
        and check["name"] == check_name
    ]
    if len(policy_checks) != 1:
        raise Problem("CI authority receipt does not name a current required pre-tag branch check")
    expected_check = policy_checks[0]
    if (
        expected_check["branch"] != branch
        or expected_check["app_id"] != app_id
        or expected_check["app_slug"] != app_slug
        or expected_check["workflow_path"] != workflow_path
        or ("workflow_blob_sha" in expected_check and expected_check["workflow_blob_sha"] != receipt["workflow_blob_sha"])
    ):
        raise Problem("CI authority receipt does not match the policy branch check")
    check_run_id = _int(receipt["check_run_id"], "CI authority receipt.check_run_id", minimum=1)
    check_suite_id = _int(receipt["check_suite_id"], "CI authority receipt.check_suite_id", minimum=1)
    job_id = _int(receipt["job_id"], "CI authority receipt.job_id", minimum=1)
    job_name = _string(receipt["job_name"], "CI authority receipt.job_name", minimum=1, maximum=256)
    _string(receipt["job_check_run_url"], "CI authority receipt.job_check_run_url", minimum=1, maximum=2048)
    if job_name != check_name:
        raise Problem("CI authority receipt.job_name does not match the check name")
    _int(receipt["run_id"], "CI authority receipt.run_id", minimum=1)
    _int(receipt["run_attempt"], "CI authority receipt.run_attempt", minimum=1)
    if receipt["run_path"] != workflow_path:
        raise Problem("CI authority receipt.run_path does not match the branch workflow path")
    if receipt["run_event"] != "push":
        raise Problem("CI authority receipt.run_event must be push")
    if _oid(receipt["run_head_sha"], "CI authority receipt.run_head_sha") != commit:
        raise Problem("CI authority receipt.run_head_sha does not match the commit")
    if receipt["run_head_branch"] != branch:
        raise Problem("CI authority receipt.run_head_branch does not match the branch")
    if _int(receipt["run_check_suite_id"], "CI authority receipt.run_check_suite_id", minimum=1) != check_suite_id:
        raise Problem("CI authority receipt.run_check_suite_id does not match the check suite")
    if _int(receipt["run_repository_id"], "CI authority receipt.run_repository_id", minimum=1) != repo_policy["repository_id"]:
        raise Problem("CI authority receipt.run_repository_id does not match the policy repository")
    if _int(receipt["run_head_repository_id"], "CI authority receipt.run_head_repository_id", minimum=1) != repo_policy["repository_id"]:
        raise Problem("CI authority receipt.run_head_repository_id does not match the policy repository")
    if receipt["evidence_kind"] != CI_JOB_IDENTITY_EVIDENCE_KIND:
        raise Problem(f"CI authority receipt.evidence_kind must be {CI_JOB_IDENTITY_EVIDENCE_KIND}")
    _enum(receipt["runner_environment"], "CI authority receipt.runner_environment", RUNNER_ENVIRONMENTS)
    if receipt["runner_environment"] != repo_policy["runner_environment"]:
        raise Problem("CI authority receipt.runner_environment does not match the policy")
    verified_at = _timestamp(receipt["verified_at"], "CI authority receipt.verified_at")
    if verified_at > current_time:
        raise Problem("CI authority receipt was verified in the future")
    receipt_claims = _validate_receipt_oidc_claims(
        receipt["oidc_claims"], receipt, policy, current_time
    )
    if (
        receipt_claims["actor"].casefold() != repo_policy["run_actor"]["login"].casefold()
        or receipt_claims["actor_id"] != repo_policy["run_actor"]["id"]
    ):
        raise Problem("CI authority receipt actor does not match the policy run_actor")
    authority = _trusted_ci_authority(policy, repo, receipt["authority_id"], current_time)
    if stored_digest != computed_digest:
        raise Problem("CI authority receipt.receipt_digest does not match the record")
    signed_body = dict(body)
    signed_body["receipt_digest"] = stored_digest
    _algorithm, signature_bytes = _receipt_signature(receipt["signature"], "CI authority receipt.signature")
    public_raw = _decode_ed25519_public_key(
        authority["public_key"], f"CI authority {authority['id']}.public_key"
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            signature_bytes, canonical_json(signed_body)
        )
    except InvalidSignature as error:
        raise Problem("CI authority receipt signature is invalid for the trusted CI authority") from error
    return receipt


def _bind_ci_authority_receipt(
    receipt: dict[str, Any],
    check_item: dict[str, Any],
    policy: dict[str, Any],
    repo: str,
    repository: dict[str, Any],
    approval: dict[str, Any],
) -> None:
    repo_policy = policy["repositories"][repo]
    if check_item["reusable"] or "branch" not in check_item or check_item["branch"] is None:
        raise Problem("a CI authority receipt is only valid for a pre-tag branch check")
    if check_item["run"]["status"] != "completed" or check_item["run"]["conclusion"] != "success":
        raise Problem("the joined branch workflow run is not a successful completed run")
    if (
        check_item.get("job_status") != "completed"
        or check_item.get("job_conclusion") != "success"
    ):
        raise Problem("the joined branch job is not successful and completed")
    branch = check_item["branch"]
    if (
        receipt["scope"] != CI_JOB_IDENTITY_SCOPE
        or receipt["repository"] != repo
        or receipt["repository_id"] != repo_policy["repository_id"]
        or receipt["owner_login"] != repository["owner"]["login"]
        or receipt["owner_id"] != repository["owner"]["id"]
    ):
        raise Problem("CI authority receipt repository or owner does not match the current repository")
    if (
        receipt["branch"] != branch
        or receipt["ref"] != f"refs/heads/{branch}"
        or receipt["ref_type"] != "branch"
        or receipt["commit"] != approval["commit"]
    ):
        raise Problem("CI authority receipt branch or commit does not match the current check and approval")
    workflow_ref = f"{repo}/{check_item['workflow_path']}@refs/heads/{branch}"
    if (
        receipt["workflow_path"] != check_item["workflow_path"]
        or receipt["workflow_sha"] != approval["commit"]
        or receipt["workflow_blob_sha"] != check_item["workflow_blob_sha"]
        or receipt["workflow_ref"] != workflow_ref
        or check_item["workflow_ref"] != workflow_ref
    ):
        raise Problem("CI authority receipt workflow does not match the current workflow blob and pin")
    if (
        receipt["check_name"] != check_item["name"]
        or receipt["app_id"] != check_item["app_id"]
        or receipt["app_slug"] != check_item["app_slug"]
        or receipt["check_run_id"] != check_item["check_run_id"]
        or receipt["check_suite_id"] != check_item["check_suite_id"]
        or receipt["job_id"] != check_item["job_id"]
        or receipt["job_name"] != check_item.get("job_name")
        or receipt["job_check_run_url"] != check_item.get("job_check_run_url")
        or receipt["run_id"] != check_item["run_id"]
        or receipt["run_attempt"] != check_item["run_attempt"]
    ):
        raise Problem("CI authority receipt check, app, suite, job, run or attempt does not match the current remote run")
    current_run = check_item["run"]
    if (
        receipt["run_path"] != current_run["path"]
        or receipt["run_event"] != current_run["event"]
        or receipt["run_head_sha"] != current_run["head_sha"]
        or receipt["run_head_branch"] != current_run["head_branch"]
        or receipt["run_check_suite_id"] != current_run["check_suite_id"]
        or receipt["run_repository_id"] != current_run["repository_id"]
        or receipt["run_head_repository_id"] != current_run["head_repository_id"]
        or receipt["run_id"] != current_run["id"]
        or receipt["run_attempt"] != current_run["attempt"]
    ):
        raise Problem("CI authority receipt remote workflow run facts do not match the current remote run")
    if receipt["runner_environment"] != repo_policy["runner_environment"]:
        raise Problem("CI authority receipt runner environment does not match the current policy")


def _validate_live_run_actor(detail: dict[str, Any], run_actor: dict[str, Any], where: str) -> None:
    actor = detail.get("actor")
    if not isinstance(actor, dict):
        raise Problem(f"{where} has no live actor identity for the pinned run_actor")
    login = actor.get("login")
    actor_id = actor.get("id")
    if (
        not isinstance(login, str)
        or login.casefold() != run_actor["login"].casefold()
        or isinstance(actor_id, bool)
        or not isinstance(actor_id, int)
        or actor_id != run_actor["id"]
    ):
        raise Problem(f"{where} live actor does not match the pinned run_actor")


def _locate_live_branch_job(
    reader: GitHubReader,
    repo: str,
    repo_id: int,
    commit: str,
    policy_check: dict[str, Any],
    check_run_id: int,
    check_runs: dict[int, dict[str, Any]],
    suites: dict[int, dict[str, Any]],
    workflow_runs: list[dict[str, Any]],
    run_cache: dict[int, dict[str, Any]],
    jobs_cache: dict[tuple[int, int], list[dict[str, Any]]],
    workflow_blob_sha: str,
    run_actor: dict[str, Any],
) -> dict[str, Any]:
    """Authenticate one live per-job branch identity without requiring the job, check or run to be completed."""
    name = policy_check["name"]
    matching_runs = [item for item in check_runs.values() if item["id"] == check_run_id]
    if len(matching_runs) != 1:
        raise Problem(f"check_run_id {check_run_id} is not uniquely discovered on {commit}")
    check_run = matching_runs[0]
    if check_run["name"] != name:
        raise Problem(f"check run {check_run_id} name {check_run['name']!r} does not match policy check {name!r}")
    app = check_run["app"]
    if app["id"] != policy_check["app_id"] or app["slug"] != policy_check["app_slug"]:
        raise Problem(f"check {name!r} was issued by an untrusted app")
    if check_run["status"] not in ("in_progress", "completed"):
        raise Problem(f"check {name!r} is not active or completed")
    suite_id = check_run["check_suite"]["id"]
    suite = suites.get(suite_id)
    if suite is None or suite.get("head_sha") != commit:
        raise Problem(f"check {name!r} has no check suite bound to the exact commit")
    suite_repository = suite.get("repository")
    if not isinstance(suite_repository, dict) or suite_repository.get("id") != repo_id:
        raise Problem(f"check {name!r} check suite repository id does not match the policy repository")
    suite_app = suite.get("app")
    if isinstance(suite_app, dict):
        if suite_app.get("id") != policy_check["app_id"] or suite_app.get("slug") != policy_check["app_slug"]:
            raise Problem(f"check {name!r} has a check suite from an untrusted app")
    candidate_runs = [item for item in workflow_runs if item.get("check_suite_id") == suite_id]
    if len(candidate_runs) != 1:
        raise Problem(
            f"check {name!r} check suite {suite_id} matches {len(candidate_runs)} workflow runs; expected exactly one"
        )
    run_id = candidate_runs[0]["id"]
    if run_id not in run_cache:
        run_cache[run_id] = reader.workflow_run(repo, run_id)
    detail = run_cache[run_id]
    if detail.get("check_suite_id") != suite_id:
        raise Problem(f"workflow run {run_id} does not belong to check suite {suite_id}")
    if (
        detail["repository"]["id"] != repo_id
        or detail["head_repository_id"] != repo_id
        or detail["head_repository"]["id"] != repo_id
    ):
        raise Problem(f"workflow run {run_id} repository ids do not match the policy repository")
    if detail["head_sha"] != commit:
        raise Problem(f"workflow run {run_id} is for another commit")
    if detail["path"] != policy_check["workflow_path"]:
        raise Problem(f"check {name!r} came from workflow {detail['path']!r}, not {policy_check['workflow_path']!r}")
    if detail["event"] != policy_check["event"]:
        raise Problem(f"check {name!r} run was triggered by {detail['event']!r}, not push")
    if detail.get("head_branch") != policy_check["branch"]:
        raise Problem(f"check {name!r} did not run on branch {policy_check['branch']!r}")
    _validate_live_run_actor(detail, run_actor, f"workflow run {run_id}")
    attempt = detail["run_attempt"]
    expected_path = f"/repos/{repo}/check-runs/{check_run_id}"
    matches: list[tuple[int, dict[str, Any]]] = []
    for candidate_attempt in range(1, attempt + 1):
        key = (run_id, candidate_attempt)
        if key not in jobs_cache:
            jobs_cache[key] = reader.run_attempt_jobs(repo, run_id, candidate_attempt)
        found = [
            job
            for job in jobs_cache[key]
            if reader._url_is_api_path(job["check_run_url"], expected_path)
        ]
        if len(found) > 1:
            raise Problem(f"check {name!r} maps to multiple jobs in workflow run attempt {candidate_attempt}")
        for job in found:
            matches.append((candidate_attempt, job))
    if not matches:
        raise Problem(f"check {name!r} is not a job in the current run attempt; it is missing or superseded")
    if len(matches) > 1:
        raise Problem(f"check {name!r} check_run_url appears in multiple workflow run attempts; ambiguous")
    found_attempt, job = matches[0]
    if found_attempt != attempt:
        raise Problem(f"check {name!r} is not a job in the current run attempt; it is missing or superseded")
    if job["run_id"] != run_id or job["run_attempt"] != attempt or job["head_sha"] != commit:
        raise Problem(f"check {name!r} job is from another run, attempt or commit")
    if job["name"] != name:
        raise Problem(f"check {name!r} does not match the job name {job['name']!r}")
    if job["status"] not in ("in_progress", "completed"):
        raise Problem(f"check {name!r} job is not active or completed")
    return {
        "repository": repo,
        "repository_id": repo_id,
        "branch": policy_check["branch"],
        "commit": commit,
        "workflow_path": policy_check["workflow_path"],
        "workflow_sha": commit,
        "workflow_blob_sha": workflow_blob_sha,
        "workflow_ref": f"{repo}/{policy_check['workflow_path']}@refs/heads/{policy_check['branch']}",
        "check_name": name,
        "app_id": policy_check["app_id"],
        "app_slug": policy_check["app_slug"],
        "check_run_id": check_run_id,
        "check_suite_id": suite_id,
        "job_id": job["id"],
        "job_name": job["name"],
        "job_check_run_url": job["check_run_url"],
        "run_id": run_id,
        "run_attempt": attempt,
        "run_path": detail["path"],
        "run_event": detail["event"],
        "run_head_sha": detail["head_sha"],
        "run_head_branch": detail.get("head_branch"),
        "run_check_suite_id": suite_id,
        "run_repository_id": detail["repository"]["id"],
        "run_head_repository_id": detail["head_repository_id"],
        "run_actor": {
            "id": detail["actor"]["id"],
            "login": detail["actor"]["login"],
        },
    }


def stage_ci_authority_receipts(
    policy_value: Any,
    repo: str,
    commit: str,
    reader: GitHubReader,
    *,
    oidc_tokens: list[str] | None = None,
    signing_key: Any,
    authority_id: str,
    now: datetime | Callable[[], datetime] | None = None,
    clock: Callable[[], datetime] | None = None,
    jwks: dict[str, Any] | None = None,
    jwks_transport: Transport | None = None,
) -> list[dict[str, Any]]:
    """Verify fresh per-job full-ref OIDC tokens while jobs may still be running and stage signed identity evidence.

    The raw OIDC JWTs are verified through PyJWT and discarded; each receipt binds one exact repository/ref/commit,
    workflow, App, check, job, run and immutable attempt scope. Later approval, resume and promotion join these
    receipts to the completed successful branch run, live checks and full required job set, revalidating policy,
    authority window and retraction every time. A partial set of receipts can be staged, but never approves a release.
    """
    decision_clock = _resolve_clock(now, clock)
    current_time = decision_clock.sample()
    _repo(repo, "repository")
    _oid(commit, "commit")
    policy = validate_policy(policy_value)
    if repo not in policy["repositories"]:
        raise Problem(f"policy has no repository entry for {repo!r}")
    repo_policy = policy["repositories"][repo]
    _check_policy_revocations(
        policy,
        repo,
        branch_commit=commit,
        callee_sha=repo_policy["publisher"]["callee"]["sha"],
        build_commit=repo_policy["build"]["commit"],
    )
    authority = _trusted_ci_authority(policy, repo, authority_id, current_time)
    signing = _load_ed25519_private_key(signing_key)
    signing_public = signing.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if signing_public != _decode_ed25519_public_key(
        authority["public_key"], f"CI authority {authority_id}.public_key"
    ):
        raise Problem("the CI authority signing key does not match the trusted authority public key")
    repository = reader.repository(repo)
    if repository["id"] != repo_policy["repository_id"]:
        raise Problem(f"repository {repo} id {repository['id']} does not match the policy")
    if repository["full_name"] != repo:
        raise Problem(f"repository full_name is {repository['full_name']!r}, expected {repo!r}")
    if repository["default_branch"] != repo_policy["default_branch"]:
        raise Problem("repository default branch does not match the policy")
    if repository["visibility"] != repo_policy["visibility"]:
        raise Problem("repository visibility does not match the policy")

    pre_tag_policy_checks = [
        check for check in repo_policy["required_checks"] if "branch" in check
    ]
    if not pre_tag_policy_checks:
        raise Problem("policy has no pre-tag branch checks to stage CI authority receipts for")
    checks_by_name = {check["name"]: check for check in pre_tag_policy_checks}
    workflow_blobs: dict[str, str] = {}
    for check in pre_tag_policy_checks:
        path = check["workflow_path"]
        if path not in workflow_blobs:
            contents = reader.contents(repo, path, commit)
            if "workflow_blob_sha" in check and contents["blob_sha"] != check["workflow_blob_sha"]:
                raise Problem(f"workflow {path} blob OID does not match the policy pin")
            workflow_blobs[path] = contents["blob_sha"]
    tokens = list(oidc_tokens or [])
    if not tokens:
        raise Problem("staging CI authority receipts needs the fresh pre-tag branch-ref OIDC tokens")
    if jwks is None:
        if jwks_transport is None:
            jwks_transport = HttpTransport("https://token.actions.githubusercontent.com")
        jwks = fetch_jwks(OIDC_JWKS_URI, jwks_transport)
    check_runs, suites = reader.check_runs_for_commit(repo, commit)
    workflow_runs = reader.workflows_runs_for_commit(repo, commit)
    run_cache: dict[int, dict[str, Any]] = {}
    jobs_cache: dict[tuple[int, int], list[dict[str, Any]]] = {}
    seen_check_ids: set[int] = set()
    staged_identities: list[
        tuple[dict[str, Any], dict[str, Any], str, dict[str, Any]]
    ] = []
    for token in tokens:
        try:
            check_run_id = _peek_oidc_claim_int(token, "check_run_id")
        except Problem as error:
            raise Problem(f"the OIDC token cannot be matched to a pre-tag branch check: {error}") from error
        if check_run_id in seen_check_ids:
            raise Problem(f"the OIDC token for check run {check_run_id} is duplicated")
        seen_check_ids.add(check_run_id)
        check_run = check_runs.get(check_run_id)
        if check_run is None:
            raise Problem("the OIDC token check_run_id does not match a discovered check run on the commit")
        policy_check = checks_by_name.get(check_run["name"])
        if policy_check is None:
            raise Problem("the OIDC token check_run_id does not match a required pre-tag branch check")
        identity = _locate_live_branch_job(
            reader,
            repo,
            repo_policy["repository_id"],
            commit,
            policy_check,
            check_run_id,
            check_runs,
            suites,
            workflow_runs,
            run_cache,
            jobs_cache,
            workflow_blobs[policy_check["workflow_path"]],
            repo_policy["run_actor"],
        )
        expected_branch = {
            "audience": policy["oidc"]["audience"],
            "max_token_age_seconds": policy["oidc"]["max_token_age_seconds"],
            "repository": repo,
            "repository_id": repo_policy["repository_id"],
            "owner_login": repository["owner"]["login"],
            "owner_id": repository["owner"]["id"],
            "branch": identity["branch"],
            "workflow_path": identity["workflow_path"],
            "commit": commit,
            "runner_environment": repo_policy["runner_environment"],
            "actor_login": repo_policy["run_actor"]["login"],
            "actor_id": repo_policy["run_actor"]["id"],
            "run_id": identity["run_id"],
            "run_attempt": identity["run_attempt"],
            "check_run_id": identity["check_run_id"],
        }
        staged_identities.append((policy_check, identity, token, expected_branch))
    # Verify tokens and sign receipts only at completion after every GitHub/JWKS read, with no new network access.
    completed_time = decision_clock.sample()
    current_time = completed_time
    authority = _trusted_ci_authority(policy, repo, authority_id, completed_time)
    staged: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    for policy_check, identity, token, expected_branch in staged_identities:
        result = verify_branch_oidc_token(token, jwks, expected_branch, completed_time)
        result["check_name"] = identity["check_name"]
        staged.append((policy_check, identity, result))
    receipts: list[dict[str, Any]] = []
    for _policy_check, identity, result in staged:
        body = {
            "schema": SCHEMA,
            "kind": CI_AUTHORITY_RECEIPT_KIND,
            "receipt_id": f"ci-receipt-{identity['run_id']}-{identity['run_attempt']}-{identity['check_run_id']}",
            "authority_id": authority_id,
            "policy_digest": digest_json(policy),
            "scope": CI_JOB_IDENTITY_SCOPE,
            "repository": repo,
            "repository_id": repo_policy["repository_id"],
            "owner_login": repository["owner"]["login"],
            "owner_id": repository["owner"]["id"],
            "branch": identity["branch"],
            "ref": f"refs/heads/{identity['branch']}",
            "ref_type": "branch",
            "commit": commit,
            "workflow_path": identity["workflow_path"],
            "workflow_sha": commit,
            "workflow_blob_sha": identity["workflow_blob_sha"],
            "workflow_ref": identity["workflow_ref"],
            "check_name": identity["check_name"],
            "app_id": identity["app_id"],
            "app_slug": identity["app_slug"],
            "check_run_id": identity["check_run_id"],
            "check_suite_id": identity["check_suite_id"],
            "job_id": identity["job_id"],
            "job_name": identity["job_name"],
            "job_check_run_url": identity["job_check_run_url"],
            "run_id": identity["run_id"],
            "run_attempt": identity["run_attempt"],
            "run_path": identity["run_path"],
            "run_event": identity["run_event"],
            "run_head_sha": identity["run_head_sha"],
            "run_head_branch": identity["run_head_branch"],
            "run_check_suite_id": identity["run_check_suite_id"],
            "run_repository_id": identity["run_repository_id"],
            "run_head_repository_id": identity["run_head_repository_id"],
            "evidence_kind": CI_JOB_IDENTITY_EVIDENCE_KIND,
            "oidc_claims": {field: result[field] for field in BRANCH_RECEIPT_OIDC_FIELDS},
            "runner_environment": repo_policy["runner_environment"],
            "verified_at": _format_timestamp(current_time),
            "retracted": False,
        }
        receipt = _sign_ci_authority_receipt(body, signing, authority)
        receipt = validate_ci_authority_receipt(receipt, policy, repo, current_time)
        receipts.append(receipt)
    return sorted(receipts, key=lambda item: (item["check_name"], item["check_run_id"]))


stage_ci_receipts = stage_ci_authority_receipts


def fetch_jwks(jwks_uri: str, transport: Transport) -> dict[str, Any]:
    if jwks_uri != OIDC_JWKS_URI:
        raise Problem(f"the JWKS URI must be {OIDC_JWKS_URI}")
    response = transport.get(
        jwks_uri,
        {
            "Accept": "application/json",
            "User-Agent": "we-the-rebel-alliance-release-authority/1",
        },
    )
    if response.status != 200:
        raise Problem(f"the OIDC JWKS endpoint returned {response.status}")
    try:
        text = response.body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Problem("the OIDC JWKS is not UTF-8") from error
    jwks = loads_strict(text, "OIDC JWKS")
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise Problem("the OIDC JWKS has no keys list")
    return jwks


# ---------------------------------------------------------------------------------------------------------------
# Release authority decision
# ---------------------------------------------------------------------------------------------------------------


def _policy_operator(
    repo_policy: dict[str, Any],
    policy: dict[str, Any],
    operator: dict[str, Any],
    where: str,
) -> dict[str, Any]:
    revoked = policy["revocations"]
    if operator["login"].casefold() in {item.casefold() for item in revoked["operators"]}:
        raise Problem(f"the operator {operator['login']!r} is revoked")
    if operator["id"] in revoked["operator_ids"]:
        raise Problem(f"the operator id {operator['id']} is revoked")
    matches = [
        item
        for item in repo_policy["operators"]
        if item["login"].casefold() == operator["login"].casefold() and item["id"] == operator["id"]
    ]
    if len(matches) != 1:
        if where == "approval":
            raise Problem(f"the approval operator {operator['login']!r} is not a current operator for the repository")
        raise Problem(f"the {where} operator {operator['login']!r} is not an operator for the repository")
    return matches[0]


def _check_operator_designation_at(
    current: dict[str, Any],
    moment: datetime,
    when: str,
) -> None:
    if "not_before" in current and moment < _timestamp(
        current["not_before"], "operator.not_before"
    ):
        if when == "issuance":
            raise Problem(
                f"the operator {current['login']!r} is not active yet: the approval was issued "
                "before the operator designation started"
            )
        raise Problem(f"the operator {current['login']!r} was not active yet at {when}")
    if "expires_at" in current and moment >= _timestamp(
        current["expires_at"], "operator.expires_at"
    ):
        if when == "issuance":
            raise Problem(
                f"the operator {current['login']!r} has expired: the approval was issued after "
                "the operator designation expired"
            )
        raise Problem(f"the operator {current['login']!r} had expired at {when}")


def _check_current_operator(
    repo_policy: dict[str, Any],
    policy: dict[str, Any],
    operator: dict[str, Any],
    now: datetime,
    *,
    issued_at: datetime | None = None,
) -> dict[str, Any]:
    current = _policy_operator(repo_policy, policy, operator, "approval")
    if issued_at is not None:
        _check_operator_designation_at(current, issued_at, "issuance")
    if "not_before" in current and now < _timestamp(current["not_before"], "operator.not_before"):
        raise Problem(f"the operator {current['login']!r} is not active yet")
    if "expires_at" in current and now >= _timestamp(current["expires_at"], "operator.expires_at"):
        raise Problem(f"the operator {current['login']!r} has expired")
    return current


def _check_approval_operator(
    repo_policy: dict[str, Any],
    policy: dict[str, Any],
    approval: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    """Check the current approval operator at its issuance and at the decision time."""
    issued_at = _timestamp(approval["issued_at"], "approval.issued_at")
    return _check_current_operator(
        repo_policy, policy, approval["operator"], now, issued_at=issued_at
    )


def _validate_approval_window(
    approval: dict[str, Any],
    repo_policy: dict[str, Any],
    now: datetime,
) -> tuple[datetime, datetime]:
    issued_at = _timestamp(approval["issued_at"], "approval.issued_at")
    expires_at = _timestamp(approval["expires_at"], "approval.expires_at")
    if expires_at <= issued_at:
        raise Problem("approval.expires_at must be after approval.issued_at")
    if issued_at > now:
        raise Problem("approval.issued_at is in the future")
    if expires_at <= now:
        raise Problem("the approval has expired")
    max_age = repo_policy["approval_max_age_seconds"]
    if _seconds_between(issued_at, now) > max_age:
        raise Problem("the approval is older than the policy maximum")
    if _seconds_between(issued_at, expires_at) > max_age:
        raise Problem("the approval lifetime exceeds the policy maximum")
    return issued_at, expires_at


def _verify_tag_object(
    reader: GitHubReader,
    repo: str,
    tag: str,
    approved_commit: str,
    tag_ref: dict[str, Any],
    operator: dict[str, Any],
    issued_at: datetime,
    expires_at: datetime,
    expected_object_sha: str | None,
) -> dict[str, Any]:
    if tag_ref["object"]["type"] != "tag":
        raise Problem(f"tag {tag!r} is lightweight, not an annotated tag object")
    object_sha = tag_ref["object"]["sha"]
    if expected_object_sha is not None and object_sha != expected_object_sha:
        raise Problem("the tag object OID changed from the approved object")
    tag_object = reader.tag_object(repo, object_sha)
    if tag_object["tag"] != tag:
        raise Problem(f"the tag object embeds name {tag_object['tag']!r}, not {tag!r}")
    target = tag_object["object"]
    if target["type"] != "commit":
        raise Problem(f"tag {tag!r} does not peel to a commit")
    if target["sha"] != approved_commit:
        raise Problem(f"tag {tag!r} peels to {target['sha']}, not the approved commit {approved_commit}")
    tagger = tag_object["tagger"]
    if tagger["name"] not in operator["git_names"]:
        raise Problem("the annotated tag tagger name does not match the approved operator")
    if tagger["email"].casefold() not in {item.casefold() for item in operator["git_emails"]}:
        raise Problem("the annotated tag tagger email does not match the approved operator")
    if "tagger" in operator:
        exact = operator["tagger"]
        if (
            tagger["name"] != exact["name"]
            or tagger["email"].casefold() != exact["email"].casefold()
        ):
            raise Problem("the annotated tag tagger does not match the exact approved operator tagger")
    tagged_at = _timestamp(tagger["date"], "tag tagger.date")
    if tagged_at < issued_at or tagged_at >= expires_at:
        raise Problem("the tag was created outside the approval validity window")
    if "not_before" in operator and tagged_at < _timestamp(operator["not_before"], "operator.not_before"):
        raise Problem("the tagger was not an active operator when the tag was created")
    if "expires_at" in operator and tagged_at >= _timestamp(operator["expires_at"], "operator.expires_at"):
        raise Problem("the tagger operator designation had expired when the tag was created")
    return {
        "tag_object_sha": object_sha,
        "embedded_name": tag_object["tag"],
        "peeled_commit": target["sha"],
        "tagger": {
            "name": tagger["name"],
            "email": tagger["email"],
            "date": tagger["date"],
        },
    }


def _validate_beta_tags(tag: str, names: list[str]) -> int:
    if not isinstance(names, list) or any(not isinstance(name, str) for name in names):
        raise Problem("remote tags are not a list of strings")
    beta_names = [name for name in names if name.startswith("beta")]
    target_patch = protocol.validate_next_patch(tag, beta_names)
    previous = sorted(
        {protocol.beta_patch(name) for name in beta_names if name != tag}
    )
    if previous and previous != list(range(0, previous[-1] + 1)):
        raise Problem("remote beta tags skip an earlier patch")
    return target_patch


def _validate_branch_protection(
    reader: GitHubReader,
    repo: str,
    branch: str,
    required_checks: list[dict[str, Any]],
) -> dict[str, Any]:
    protection = reader.branch_protection(repo, branch)
    if protection["strict"] is not True:
        raise Problem(f"branch protection for {branch} must enable strict required status checks")
    live: dict[str, set[int | None]] = {}
    for entry in protection["checks"]:
        live.setdefault(entry["context"], set()).add(entry["app_id"])
    for context in protection["contexts"]:
        if context not in live:
            live[context] = {None}
    ruleset_checks = 0
    for rule in reader.branch_rules(repo, branch):
        if rule["type"] != "required_status_checks":
            continue
        if rule["strict"] is not True:
            raise Problem(f"ruleset required status checks for {branch} must be strict")
        for entry in rule["checks"]:
            live.setdefault(entry["context"], set()).add(entry["app_id"])
            ruleset_checks += 1
    expected = {
        check["name"]: check["app_id"]
        for check in required_checks
        if check.get("branch") == branch
    }
    if not expected:
        raise Problem(f"policy has no branch-required checks for protected branch {branch}")
    for context, app_ids in sorted(live.items()):
        if None in app_ids or any(not isinstance(app_id, int) for app_id in app_ids):
            raise Problem(f"branch protection for {branch} has an unknown app identity for check {context!r}")
        if len(app_ids) != 1:
            raise Problem(f"branch protection for {branch} has ambiguous app identities for check {context!r}")
        app_id = next(iter(app_ids))
        if context not in expected:
            raise Problem(f"branch protection for {branch} requires an unapproved live check {context!r}")
        if expected[context] != app_id:
            raise Problem(
                f"branch protection for {branch} binds check {context!r} to another app "
                f"({app_id}), not the policy app {expected[context]}"
            )
    for context in sorted(expected):
        if context not in live:
            raise Problem(f"branch protection for {branch} does not require the policy check {context!r}")
    return {
        "strict": True,
        "checks": [{"name": context, "app_id": expected[context]} for context in sorted(expected)],
        "ruleset_checks": ruleset_checks,
    }


def _resolve_required_checks(
    reader: GitHubReader,
    repo: str,
    repo_id: int,
    commit: str,
    tag: str,
    required_checks: list[dict[str, Any]],
    approval_checks: dict[str, dict[str, Any]] | None,
    callee: dict[str, Any],
    *,
    publisher: dict[str, Any] | None = None,
    run_actor: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    if run_actor is None:
        raise Problem("check resolution requires the pinned run_actor")
    check_runs, suites = reader.check_runs_for_commit(repo, commit)
    workflow_blobs: dict[str, str] = {}
    workflow_uses_by_path: dict[str, list[dict[str, str]]] = {}
    for check in required_checks:
        if check["workflow_path"] not in workflow_blobs:
            contents = reader.contents(repo, check["workflow_path"], commit)
            if "workflow_blob_sha" in check and contents["blob_sha"] != check["workflow_blob_sha"]:
                raise Problem(f"workflow {check['workflow_path']} blob OID does not match the policy pin")
            workflow_blobs[check["workflow_path"]] = contents["blob_sha"]
            workflow_uses_by_path[check["workflow_path"]] = _workflow_job_uses(
                contents["content"], f"workflow {check['workflow_path']}"
            )
        elif "workflow_blob_sha" in check and workflow_blobs[check["workflow_path"]] != check["workflow_blob_sha"]:
            raise Problem(f"workflow {check['workflow_path']} blob OID does not match the policy pin")

    workflow_runs = reader.workflows_runs_for_commit(repo, commit)
    run_cache: dict[int, dict[str, Any]] = {}
    jobs_cache: dict[tuple[int, int], list[dict[str, Any]]] = {}

    verified: list[dict[str, Any]] = []
    for check in required_checks:
        name = check["name"]
        matching = [item for item in check_runs.values() if item["name"] == name]
        if not matching:
            lookalikes = sorted(
                {
                    item["name"]
                    for item in check_runs.values()
                    if item["name"].startswith(name + " ")
                    or item["name"].startswith(name + "/")
                    or item["name"].startswith(name + " /")
                }
            )
            suffix = f"; found lookalike names {', '.join(lookalikes)}" if lookalikes else ""
            raise Problem(f"required check {name!r} is missing on {commit}{suffix}")

        # Inspect every same-name check run before choosing. An untrusted App, repository or suite conflict is
        # never suppressed merely because another same-name run exists. Only a check run proved by its workflow
        # run's earlier attempt job list to be a superseded same-run attempt may be ignored.
        candidates: list[dict[str, Any]] = []
        for matching_run in matching:
            app = matching_run["app"]
            if app["id"] != check["app_id"] or app["slug"] != check["app_slug"]:
                raise Problem(f"check {name!r} was issued by an untrusted app")
            suite_id = matching_run["check_suite"]["id"]
            suite = suites.get(suite_id)
            if suite is None or suite.get("head_sha") != commit:
                raise Problem(f"check {name!r} has no check suite bound to the exact commit")
            suite_repository = suite.get("repository")
            if not isinstance(suite_repository, dict) or suite_repository.get("id") != repo_id:
                raise Problem(f"check {name!r} check suite repository id does not match the policy repository")
            suite_app = suite.get("app")
            if isinstance(suite_app, dict):
                if suite_app.get("id") != check["app_id"] or suite_app.get("slug") != check["app_slug"]:
                    raise Problem(f"check {name!r} has a check suite from an untrusted app")

            candidate_runs = [item for item in workflow_runs if item.get("check_suite_id") == suite_id]
            if len(candidate_runs) > 1:
                raise Problem(
                    f"check {name!r} check suite {suite_id} matches {len(candidate_runs)} workflow runs; expected exactly one"
                )
            expected_check_path = f"/repos/{repo}/check-runs/{matching_run['id']}"
            if not candidate_runs:
                # A re-run may give an earlier attempt its own check suite. Prove the exact check_run_id is a job
                # in an earlier attempt of exactly one workflow run for this commit; a current-attempt job in a
                # different suite or any multiple match is a workflow conflict, and an unproved check is not ignored.
                workflow_matches: list[tuple[int, int, dict[str, Any], dict[str, Any]]] = []
                for scanned_run in workflow_runs:
                    scanned_run_id = scanned_run["id"]
                    if scanned_run_id not in run_cache:
                        run_cache[scanned_run_id] = reader.workflow_run(repo, scanned_run_id)
                    scanned_detail = run_cache[scanned_run_id]
                    if (
                        scanned_detail["repository"]["id"] != repo_id
                        or scanned_detail["head_repository_id"] != repo_id
                        or scanned_detail["head_repository"]["id"] != repo_id
                    ):
                        raise Problem(
                            f"workflow run {scanned_run_id} repository ids do not match the policy repository"
                        )
                    if scanned_detail["head_sha"] != commit:
                        raise Problem(f"workflow run {scanned_run_id} is for another commit")
                    for scanned_attempt in range(1, scanned_detail["run_attempt"] + 1):
                        scanned_key = (scanned_run_id, scanned_attempt)
                        if scanned_key not in jobs_cache:
                            jobs_cache[scanned_key] = reader.run_attempt_jobs(
                                repo, scanned_run_id, scanned_attempt
                            )
                        scanned_jobs = [
                            job
                            for job in jobs_cache[scanned_key]
                            if reader._url_is_api_path(job["check_run_url"], expected_check_path)
                        ]
                        if len(scanned_jobs) > 1:
                            raise Problem(f"check {name!r} maps to multiple jobs in a workflow run attempt")
                        for scanned_job in scanned_jobs:
                            workflow_matches.append(
                                (scanned_run_id, scanned_attempt, scanned_detail, scanned_job)
                            )
                if not workflow_matches:
                    raise Problem(
                        f"check {name!r} check suite {suite_id} matches 0 workflow runs; expected exactly one"
                    )
                if len(workflow_matches) > 1:
                    raise Problem(f"check {name!r} matches multiple workflow runs or attempts; ambiguous")
                scanned_run_id, earlier_attempt, scanned_detail, earlier_job = workflow_matches[0]
                if earlier_attempt == scanned_detail["run_attempt"]:
                    raise Problem(
                        f"check {name!r} check suite {suite_id} matches 0 workflow runs; expected exactly one"
                    )
                if scanned_detail["path"] != check["workflow_path"] or scanned_detail["event"] != check["event"]:
                    raise Problem(f"check {name!r} proved earlier attempt has a conflicting workflow or event")
                if "branch" in check:
                    if scanned_detail.get("head_branch") != check["branch"]:
                        raise Problem(f"check {name!r} proved earlier attempt has a conflicting branch")
                elif scanned_detail.get("head_branch") != tag:
                    raise Problem(f"check {name!r} proved earlier attempt has a conflicting tag")
                if earlier_job["name"] != name:
                    raise Problem(f"check {name!r} earlier attempt job name does not match")
                candidates.append(
                    {
                        "status": "superseded",
                        "check_run": matching_run,
                        "suite_id": suite_id,
                        "run_id": scanned_run_id,
                        "attempt": scanned_detail["run_attempt"],
                        "earlier_attempt": earlier_attempt,
                        "detail": scanned_detail,
                        "job": earlier_job,
                    }
                )
                continue
            run_item = candidate_runs[0]
            run_id = run_item["id"]
            if run_id not in run_cache:
                run_cache[run_id] = reader.workflow_run(repo, run_id)
            detail = run_cache[run_id]
            if detail.get("check_suite_id") != suite_id:
                raise Problem(f"workflow run {run_id} does not belong to check suite {suite_id}")
            if (
                detail["repository"]["id"] != repo_id
                or detail["head_repository_id"] != repo_id
                or detail["head_repository"]["id"] != repo_id
            ):
                raise Problem(f"workflow run {run_id} repository ids do not match the policy repository")
            if detail["head_sha"] != commit:
                raise Problem(f"workflow run {run_id} is for another commit")
            attempt = detail["run_attempt"]
            cache_key = (run_id, attempt)
            if cache_key not in jobs_cache:
                jobs_cache[cache_key] = reader.run_attempt_jobs(repo, run_id, attempt)
            current_jobs = [
                job
                for job in jobs_cache[cache_key]
                if reader._url_is_api_path(job["check_run_url"], expected_check_path)
            ]
            if len(current_jobs) > 1:
                raise Problem(f"check {name!r} maps to multiple jobs in the current run attempt")
            # Scan every attempt, not just the current one. The same check_run_url in two attempts is an ambiguous
            # job identity even when the current attempt also matches.
            earlier_match: tuple[int, dict[str, Any]] | None = None
            for earlier_attempt in range(1, attempt):
                earlier_key = (run_id, earlier_attempt)
                if earlier_key not in jobs_cache:
                    jobs_cache[earlier_key] = reader.run_attempt_jobs(repo, run_id, earlier_attempt)
                earlier_jobs = [
                    job
                    for job in jobs_cache[earlier_key]
                    if reader._url_is_api_path(job["check_run_url"], expected_check_path)
                ]
                if len(earlier_jobs) > 1:
                    raise Problem(f"check {name!r} maps to multiple jobs in an earlier run attempt")
                if len(earlier_jobs) == 1:
                    if earlier_match is not None:
                        raise Problem(f"check {name!r} matches multiple earlier run attempts; ambiguous")
                    earlier_match = (earlier_attempt, earlier_jobs[0])
            if len(current_jobs) == 1:
                if earlier_match is not None:
                    raise Problem(
                        f"check {name!r} check_run_url appears in the current and an earlier run attempt; ambiguous"
                    )
                candidates.append(
                    {
                        "status": "current",
                        "check_run": matching_run,
                        "suite_id": suite_id,
                        "run_id": run_id,
                        "attempt": attempt,
                        "detail": detail,
                        "job": current_jobs[0],
                    }
                )
                continue
            # Prove an earlier check run is an earlier attempt of this same workflow run by finding the exact
            # check_run_url in the earlier attempt jobs. A missing or unproven match is not ignored.
            if earlier_match is not None:
                earlier_attempt, earlier_job = earlier_match
                if earlier_job["name"] != name:
                    raise Problem(f"check {name!r} earlier attempt job name does not match")
                candidates.append(
                    {
                        "status": "superseded",
                        "check_run": matching_run,
                        "suite_id": suite_id,
                        "run_id": run_id,
                        "attempt": attempt,
                        "earlier_attempt": earlier_attempt,
                        "detail": detail,
                        "job": earlier_job,
                    }
                )
            else:
                candidates.append(
                    {
                        "status": "unproven",
                        "check_run": matching_run,
                        "suite_id": suite_id,
                        "run_id": run_id,
                        "attempt": attempt,
                        "detail": detail,
                        "job": None,
                    }
                )

        current = [item for item in candidates if item["status"] == "current"]
        unproven = [item for item in candidates if item["status"] == "unproven"]
        if len(current) > 1:
            raise Problem(f"required check {name!r} has multiple or superseded ambiguous current check runs on {commit}")
        if unproven:
            if len(matching) > 1:
                raise Problem(f"required check {name!r} has multiple or superseded unproven check runs on {commit}")
            raise Problem(
                f"check {name!r} is not a job in the current run attempt; it is missing or superseded"
            )
        if not current:
            raise Problem(
                f"check {name!r} is not a job in the current run attempt; it is missing or superseded"
            )
        chosen = current[0]
        for candidate in candidates:
            if candidate["status"] == "superseded" and candidate["run_id"] != chosen["run_id"]:
                raise Problem(
                    f"required check {name!r} has an ambiguous conflict between multiple workflow runs"
                )
        check_run = chosen["check_run"]
        suite_id = chosen["suite_id"]
        run_id = chosen["run_id"]
        attempt = chosen["attempt"]
        detail = chosen["detail"]
        job = chosen["job"]
        _validate_live_run_actor(detail, run_actor, f"workflow run {run_id}")
        suite = suites[suite_id]
        is_publication = "tag" in check
        if is_publication:
            # The publisher job is still running when its short-lived in-job OIDC token is checked. Completed
            # publication evidence is never accepted as fresh in-job authority.
            if check_run["status"] != "in_progress" or check_run["conclusion"] is not None:
                raise Problem(
                    f"publishing check {name!r} is not an active in-progress check; completed publication evidence is refused"
                )
            if job["run_id"] != run_id or job["run_attempt"] != attempt:
                raise Problem(f"publishing check {name!r} job is from another run or attempt")
            if job["head_sha"] != commit or job["status"] != "in_progress" or job["conclusion"] is not None:
                raise Problem(f"publishing check {name!r} job is not an active in-progress job on the exact commit")
            if job["name"] != name:
                raise Problem(f"publishing check {name!r} does not match the job name {job['name']!r}")
            if detail["status"] != "in_progress" or detail["conclusion"] is not None:
                raise Problem(
                    f"workflow run {run_id} for publishing check {name!r} is not in progress; completed publication evidence is refused"
                )
            if suite.get("status") != "in_progress" or suite.get("conclusion") is not None:
                raise Problem(f"check suite {suite_id} for publishing check {name!r} is not in progress")
            if publisher is None:
                raise Problem(f"publishing check {name!r} requires the protected publisher policy")
            runner = publisher["runner"]
            labels = job.get("labels")
            if (
                not isinstance(labels, list)
                or not labels
                or any(not isinstance(label, str) for label in labels)
                or runner not in labels
            ):
                raise Problem(
                    f"publishing job {name!r} is not on the policy-designated runner {runner!r}"
                )
            if not publisher["environment"]:
                raise Problem("the protected publisher policy needs an active environment")
        else:
            if check_run["status"] != "completed":
                raise Problem(f"check {name!r} is not completed")
            if check_run["conclusion"] != "success":
                raise Problem(f"check {name!r} conclusion is {check_run['conclusion']!r}, not success")
            if job["run_id"] != run_id or job["run_attempt"] != attempt:
                raise Problem(f"check {name!r} job is from another run or attempt")
            if job["head_sha"] != commit or job["status"] != "completed" or job["conclusion"] != "success":
                raise Problem(f"check {name!r} job is not a successful completed job on the exact commit")
            if job["name"] != name:
                raise Problem(f"check {name!r} does not match the job name {job['name']!r}")
            if detail["status"] != "completed" or detail["conclusion"] != "success":
                raise Problem(f"workflow run {run_id} for check {name!r} is not a successful completed run")
            if suite.get("status") != "completed" or suite.get("conclusion") != "success":
                raise Problem(f"check suite {suite_id} for check {name!r} is not a successful completed suite")
        if detail["path"] != check["workflow_path"]:
            raise Problem(
                f"check {name!r} came from workflow {detail['path']!r}, not {check['workflow_path']!r}"
            )
        if detail["event"] != check["event"]:
            raise Problem(f"check {name!r} run was triggered by {detail['event']!r}, not push")
        if "branch" in check:
            if detail.get("head_branch") != check["branch"]:
                raise Problem(f"check {name!r} did not run on branch {check['branch']!r}")
        else:
            if detail.get("head_branch") != tag:
                raise Problem(f"check {name!r} did not run on tag {tag!r}")
        if check["reusable"]:
            referenced = detail.get("referenced_workflows")
            expected_path = f"{callee['repository']}/{callee['path']}@{callee['sha']}"
            if not isinstance(referenced, list) or not any(
                isinstance(entry, dict)
                and entry.get("path") == expected_path
                and entry.get("sha") == callee["sha"]
                for entry in referenced
            ):
                raise Problem(
                    f"check {name!r} run does not reference the approved callee workflow {expected_path}"
                )
        actual_suite_id = suite_id
        if approval_checks is not None:
            approved = approval_checks.get(name)
            if approved is None:
                raise Problem(f"approval is missing the pre-tag check {name!r}")
            if (
                approved["check_run_id"] != check_run["id"]
                or approved["check_suite_id"] != actual_suite_id
                or approved["run_id"] != run_id
                or approved["run_attempt"] != attempt
                or approved["workflow_blob_sha"] != workflow_blobs[check["workflow_path"]]
            ):
                raise Problem(f"approval check {name!r} does not bind the current check, suite, run and attempt")

        current_jobs = jobs_cache[(run_id, attempt)]
        normalised_jobs: list[dict[str, Any]] = []
        for attempt_job in sorted(current_jobs, key=lambda item: item["id"]):
            job_check_run_id = reader.check_run_id_from_url(attempt_job["check_run_url"], repo)
            if job_check_run_id is None:
                raise Problem(f"check {name!r} workflow job {attempt_job['id']} has an invalid check_run_url")
            normalised_jobs.append(
                {
                    "id": attempt_job["id"],
                    "name": attempt_job["name"],
                    "run_id": attempt_job["run_id"],
                    "run_attempt": attempt_job["run_attempt"],
                    "head_sha": attempt_job["head_sha"],
                    "status": attempt_job["status"],
                    "conclusion": attempt_job.get("conclusion"),
                    "check_run_id": job_check_run_id,
                }
            )
        verified.append(
            {
                "name": name,
                "app_id": check["app_id"],
                "app_slug": check["app_slug"],
                "check_run_id": check_run["id"],
                "check_suite_id": actual_suite_id,
                "check_status": check_run["status"],
                "check_conclusion": check_run.get("conclusion"),
                "job_id": job["id"],
                "job_name": job["name"],
                "job_status": job["status"],
                "job_conclusion": job.get("conclusion"),
                "job_check_run_url": job["check_run_url"],
                "active_publication_job": is_publication,
                "runner": publisher["runner"] if is_publication and publisher is not None else None,
                "runner_labels": list(job.get("labels") or []) if is_publication else [],
                "run_id": run_id,
                "run_attempt": attempt,
                "workflow_path": check["workflow_path"],
                "workflow_blob_sha": workflow_blobs[check["workflow_path"]],
                "workflow_ref": f"{repo}/{check['workflow_path']}@refs/tags/{tag}"
                if "tag" in check
                else f"{repo}/{check['workflow_path']}@refs/heads/{check.get('branch')}",
                "event": detail["event"],
                "head_branch": detail.get("head_branch"),
                "branch": check.get("branch"),
                "reusable": check["reusable"],
                "workflow_uses": workflow_uses_by_path[check["workflow_path"]],
                "referenced_workflows": detail.get("referenced_workflows") or [],
                "repository": repo,
                "repository_id": repo_id,
                "commit": commit,
                "run": {
                    "id": run_id,
                    "attempt": attempt,
                    "path": detail["path"],
                    "event": detail["event"],
                    "head_sha": commit,
                    "head_branch": detail.get("head_branch"),
                    "status": detail["status"],
                    "conclusion": detail["conclusion"],
                    "check_suite_id": actual_suite_id,
                    "repository_id": detail["repository"]["id"],
                    "head_repository_id": detail["head_repository_id"],
                    "actor": {
                        "id": detail["actor"]["id"],
                        "login": detail["actor"]["login"],
                    },
                },
                "jobs": normalised_jobs,
            }
        )

    # A publisher workflow run must contain exactly the jobs the policy requires for that workflow and trigger.
    # An extra native attach or legacy publish job cannot hide beside the approved job set.
    bound: dict[int, set[str]] = {}
    for item in verified:
        bound.setdefault(item["run_id"], set()).add(item["name"])
    for run_id, names in bound.items():
        detail = run_cache[run_id]
        attempt = detail["run_attempt"]
        jobs = jobs_cache[(run_id, attempt)]
        job_names = [job["name"] for job in jobs]
        if len(job_names) != len(set(job_names)):
            raise Problem(f"workflow run {run_id} has duplicate job names")
        expected: set[str] = set()
        for check in required_checks:
            if check["workflow_path"] != detail["path"]:
                continue
            if "branch" in check and detail.get("head_branch") == check["branch"]:
                expected.add(check["name"])
            if "tag" in check and detail.get("head_branch") == tag:
                expected.add(check["name"])
        actual = set(job_names)
        if actual != expected or names != expected:
            extra = sorted(actual - expected)
            missing = sorted(expected - actual)
            unbound = sorted(expected - names)
            raise Problem(
                f"workflow run {run_id} job set does not match the policy required checks "
                f"(extra={extra!r}, missing={missing!r}, unbound={unbound!r})"
            )
    return sorted(verified, key=lambda item: item["name"])


def _validate_decision_approval_summary(value: Any, where: str) -> dict[str, Any]:
    fields = (
        "approval_id",
        "issued_at",
        "expires_at",
        "bundle_digest",
        "release_manifest_sha256",
        "seal_record_digest",
        "family_attestation_digest",
        "policy_digest",
        "approval_digest",
        "dependencies",
    )
    approval = _dict(value, where, fields, fields)
    _string(approval["approval_id"], f"{where}.approval_id", pattern=IDENTIFIER)
    issued_at = _timestamp(approval["issued_at"], f"{where}.issued_at")
    expires_at = _timestamp(approval["expires_at"], f"{where}.expires_at")
    if expires_at <= issued_at:
        raise Problem(f"{where}.expires_at must be after issued_at")
    _sha256(approval["bundle_digest"], f"{where}.bundle_digest")
    _sha256(approval["release_manifest_sha256"], f"{where}.release_manifest_sha256")
    _digest(approval["seal_record_digest"], f"{where}.seal_record_digest")
    _digest(approval["family_attestation_digest"], f"{where}.family_attestation_digest")
    _digest(approval["policy_digest"], f"{where}.policy_digest")
    _sha256(approval["approval_digest"], f"{where}.approval_digest")
    dependencies = _list(approval["dependencies"], f"{where}.dependencies")
    seen: set[str] = set()
    for index, item in enumerate(dependencies):
        entry_where = f"{where}.dependencies[{index}]"
        entry = _dict(
            item,
            entry_where,
            (
                "repository",
                "tag",
                "version",
                "commit",
                "release_manifest_sha256",
                "receipt_digest",
            ),
            (
                "repository",
                "tag",
                "version",
                "commit",
                "release_manifest_sha256",
                "receipt_digest",
            ),
        )
        repository = _repo(entry["repository"], f"{entry_where}.repository")
        folded = repository.casefold()
        if folded in seen:
            raise Problem(f"{entry_where} repeats repository {repository!r}")
        seen.add(folded)
        _string(entry["tag"], f"{entry_where}.tag", pattern=BETA_TAG)
        _string(entry["version"], f"{entry_where}.version", pattern=BETA_VERSION)
        protocol.validate_tag_and_version(entry["tag"], entry["version"])
        _oid(entry["commit"], f"{entry_where}.commit")
        _sha256(entry["release_manifest_sha256"], f"{entry_where}.release_manifest_sha256")
        _digest(entry["receipt_digest"], f"{entry_where}.receipt_digest")
    return approval


def _validate_decision_tag_authorization_summary(value: Any, where: str) -> dict[str, Any]:
    fields = (
        "authorization_id",
        "operator",
        "issued_at",
        "expires_at",
        "tag_object_sha",
        "ledger_patch",
        "original_approval_digest",
    )
    authorization = _dict(value, where, fields, fields)
    _string(authorization["authorization_id"], f"{where}.authorization_id", pattern=IDENTIFIER)
    operator = _dict(
        authorization["operator"],
        f"{where}.operator",
        ("login", "id"),
        ("login", "id"),
    )
    _string(operator["login"], f"{where}.operator.login", pattern=LOGIN)
    _int(operator["id"], f"{where}.operator.id", minimum=1)
    issued_at = _timestamp(authorization["issued_at"], f"{where}.issued_at")
    expires_at = _timestamp(authorization["expires_at"], f"{where}.expires_at")
    if expires_at <= issued_at:
        raise Problem(f"{where}.expires_at must be after issued_at")
    _oid(authorization["tag_object_sha"], f"{where}.tag_object_sha")
    _int(authorization["ledger_patch"], f"{where}.ledger_patch", minimum=0)
    _sha256(authorization["original_approval_digest"], f"{where}.original_approval_digest")
    return authorization


def _validate_decision_tag(value: Any, where: str, *, authorization_present: bool) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Problem(f"{where} is not a JSON object")
    if value.get("present") is False:
        tag = _dict(value, where, ("present", "authorized_by"), ("present", "authorized_by"))
        if _bool(tag["present"], f"{where}.present"):
            raise Problem(f"{where}.present must be false or true tag evidence")
        _string(tag["authorized_by"], f"{where}.authorized_by", pattern=IDENTIFIER)
        return tag
    fields = ["tag_object_sha", "embedded_name", "peeled_commit", "tagger"]
    if authorization_present:
        fields.append("authorization_id")
    tag = _dict(value, where, tuple(fields), tuple(fields))
    _oid(tag["tag_object_sha"], f"{where}.tag_object_sha")
    _string(tag["embedded_name"], f"{where}.embedded_name", pattern=BETA_TAG)
    _oid(tag["peeled_commit"], f"{where}.peeled_commit")
    tagger = _dict(
        tag["tagger"],
        f"{where}.tagger",
        ("name", "email", "date"),
        ("name", "email", "date"),
    )
    _string(tagger["name"], f"{where}.tagger.name", maximum=256)
    _string(tagger["email"], f"{where}.tagger.email", pattern=EMAIL, maximum=320)
    _timestamp(tagger["date"], f"{where}.tagger.date")
    if authorization_present:
        _string(tag["authorization_id"], f"{where}.authorization_id", pattern=IDENTIFIER)
    return tag


def _validate_decision_check_shape(value: Any, where: str) -> dict[str, Any]:
    fields = (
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
    )
    check = _dict(value, where, fields, fields)
    _string(check["name"], f"{where}.name", minimum=1, maximum=256)
    _int(check["app_id"], f"{where}.app_id", minimum=1)
    _string(check["app_slug"], f"{where}.app_slug", minimum=1, maximum=128)
    _int(check["check_run_id"], f"{where}.check_run_id", minimum=1)
    _int(check["check_suite_id"], f"{where}.check_suite_id", minimum=1)
    _string(check["check_status"], f"{where}.check_status", minimum=1, maximum=64)
    if check["check_conclusion"] is not None:
        _string(check["check_conclusion"], f"{where}.check_conclusion", minimum=1, maximum=64)
    _int(check["job_id"], f"{where}.job_id", minimum=1)
    _string(check["job_name"], f"{where}.job_name", minimum=1, maximum=256)
    _string(check["job_status"], f"{where}.job_status", minimum=1, maximum=64)
    if check["job_conclusion"] is not None:
        _string(check["job_conclusion"], f"{where}.job_conclusion", minimum=1, maximum=64)
    _string(check["job_check_run_url"], f"{where}.job_check_run_url", minimum=1, maximum=2048)
    active = _bool(check["active_publication_job"], f"{where}.active_publication_job")
    if check["runner"] is not None:
        _string(check["runner"], f"{where}.runner", minimum=1, maximum=128)
    labels = _list(check["runner_labels"], f"{where}.runner_labels")
    for index, label in enumerate(labels):
        _string(label, f"{where}.runner_labels[{index}]", minimum=1, maximum=128)
    _int(check["run_id"], f"{where}.run_id", minimum=1)
    _int(check["run_attempt"], f"{where}.run_attempt", minimum=1)
    _validate_workflow_path(check["workflow_path"], f"{where}.workflow_path")
    _oid(check["workflow_blob_sha"], f"{where}.workflow_blob_sha")
    _string(check["workflow_ref"], f"{where}.workflow_ref", minimum=1, maximum=1024)
    if check["event"] != "push":
        raise Problem(f"{where}.event must be push")
    if check["head_branch"] is not None:
        _string(check["head_branch"], f"{where}.head_branch", minimum=1, maximum=255)
    if check["branch"] is not None:
        _string(check["branch"], f"{where}.branch", pattern=BRANCH_NAME)
    _bool(check["reusable"], f"{where}.reusable")
    workflow_uses = _list(check["workflow_uses"], f"{where}.workflow_uses")
    observed_job_ids: set[str] = set()
    for index, item in enumerate(workflow_uses):
        use_where = f"{where}.workflow_uses[{index}]"
        use = _dict(item, use_where, ("job_id", "uses"), ("job_id", "uses"))
        job_id = _string(use["job_id"], f"{use_where}.job_id", minimum=1, maximum=256)
        if job_id in observed_job_ids:
            raise Problem(f"{where}.workflow_uses repeats the job id {job_id!r}")
        observed_job_ids.add(job_id)
        _string(use["uses"], f"{use_where}.uses", minimum=1, maximum=1024)
    referenced = _list(check["referenced_workflows"], f"{where}.referenced_workflows")
    for index, item in enumerate(referenced):
        entry_where = f"{where}.referenced_workflows[{index}]"
        entry = _dict(item, entry_where, ("path", "sha", "ref"), ("path", "sha"))
        _string(entry["path"], f"{entry_where}.path", minimum=1, maximum=512)
        _oid(entry["sha"], f"{entry_where}.sha")
        if "ref" in entry:
            _validate_referenced_workflow_ref(entry["ref"], f"{entry_where}.ref")
    _repo(check["repository"], f"{where}.repository")
    _int(check["repository_id"], f"{where}.repository_id", minimum=1)
    _oid(check["commit"], f"{where}.commit")
    run_fields = (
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
    )
    run = _dict(check["run"], f"{where}.run", run_fields, run_fields)
    _int(run["id"], f"{where}.run.id", minimum=1)
    _int(run["attempt"], f"{where}.run.attempt", minimum=1)
    _validate_workflow_path(run["path"], f"{where}.run.path")
    if run["event"] != "push":
        raise Problem(f"{where}.run.event must be push")
    _oid(run["head_sha"], f"{where}.run.head_sha")
    if run["head_branch"] is not None:
        _string(run["head_branch"], f"{where}.run.head_branch", minimum=1, maximum=255)
    _string(run["status"], f"{where}.run.status", minimum=1, maximum=64)
    if run["conclusion"] is not None:
        _string(run["conclusion"], f"{where}.run.conclusion", minimum=1, maximum=64)
    _int(run["check_suite_id"], f"{where}.run.check_suite_id", minimum=1)
    _int(run["repository_id"], f"{where}.run.repository_id", minimum=1)
    _int(run["head_repository_id"], f"{where}.run.head_repository_id", minimum=1)
    _identity(run["actor"], f"{where}.run.actor")
    if run["id"] != check["run_id"] or run["attempt"] != check["run_attempt"]:
        raise Problem(f"{where}.run does not bind the check workflow run and attempt")
    if run["check_suite_id"] != check["check_suite_id"]:
        raise Problem(f"{where}.run does not bind the check suite")
    if run["path"] != check["workflow_path"]:
        raise Problem(f"{where}.run.path does not match the check workflow path")
    if run["event"] != check["event"] or run["head_sha"] != check["commit"]:
        raise Problem(f"{where}.run does not bind the check event and commit")
    if run["head_branch"] != check["head_branch"]:
        raise Problem(f"{where}.run does not bind the check head branch")
    if run["status"] != check["check_status"] or run["conclusion"] != check["check_conclusion"]:
        raise Problem(f"{where}.run status does not match the check status")
    if run["repository_id"] != check["repository_id"] or run["head_repository_id"] != check["repository_id"]:
        raise Problem(f"{where}.run repository ids do not match the check repository")
    jobs = _list(check["jobs"], f"{where}.jobs", minimum=1)
    job_ids: set[int] = set()
    for index, item in enumerate(jobs):
        job_where = f"{where}.jobs[{index}]"
        job = _dict(
            item,
            job_where,
            (
                "id",
                "name",
                "run_id",
                "run_attempt",
                "head_sha",
                "status",
                "conclusion",
                "check_run_id",
            ),
            (
                "id",
                "name",
                "run_id",
                "run_attempt",
                "head_sha",
                "status",
                "conclusion",
                "check_run_id",
            ),
        )
        job_id = _int(job["id"], f"{job_where}.id", minimum=1)
        if job_id in job_ids:
            raise Problem(f"{where}.jobs repeats job id {job_id}")
        job_ids.add(job_id)
        _string(job["name"], f"{job_where}.name", minimum=1, maximum=256)
        if _int(job["run_id"], f"{job_where}.run_id", minimum=1) != check["run_id"]:
            raise Problem(f"{job_where}.run_id does not match the check run")
        if _int(job["run_attempt"], f"{job_where}.run_attempt", minimum=1) != check["run_attempt"]:
            raise Problem(f"{job_where}.run_attempt does not match the check attempt")
        if _oid(job["head_sha"], f"{job_where}.head_sha") != check["commit"]:
            raise Problem(f"{job_where}.head_sha does not match the check commit")
        _string(job["status"], f"{job_where}.status", minimum=1, maximum=64)
        if job["conclusion"] is not None:
            _string(job["conclusion"], f"{job_where}.conclusion", minimum=1, maximum=64)
        _int(job["check_run_id"], f"{job_where}.check_run_id", minimum=1)
    matching_jobs = [job for job in jobs if job["id"] == check["job_id"]]
    if len(matching_jobs) != 1:
        raise Problem(f"{where}.job_id does not bind one job in the current attempt")
    job = matching_jobs[0]
    if (
        job["name"] != check["job_name"]
        or job["status"] != check["job_status"]
        or job["conclusion"] != check["job_conclusion"]
        or job["check_run_id"] != check["check_run_id"]
    ):
        raise Problem(f"{where} job identity does not match the bound job")
    if active:
        if check["check_status"] != "in_progress" or check["check_conclusion"] is not None:
            raise Problem(f"{where} publishing check is not active and in progress")
        if check["job_status"] != "in_progress" or check["job_conclusion"] is not None:
            raise Problem(f"{where} publishing job is not active and in progress")
        if run["status"] != "in_progress" or run["conclusion"] is not None:
            raise Problem(f"{where} publishing run is not active and in progress")
        if check["runner"] is None or check["runner"] not in labels:
            raise Problem(f"{where} publishing runner is not bound to its runner label")
        if check["branch"] is not None:
            raise Problem(f"{where} publishing check must not bind a branch")
        if check["head_branch"] is None:
            raise Problem(f"{where} publishing check has no tag head branch")
    else:
        if check["check_status"] != "completed" or check["check_conclusion"] != "success":
            raise Problem(f"{where} prerequisite check is not completed successfully")
        if check["job_status"] != "completed" or check["job_conclusion"] != "success":
            raise Problem(f"{where} prerequisite job is not completed successfully")
        if run["status"] != "completed" or run["conclusion"] != "success":
            raise Problem(f"{where} prerequisite run is not completed successfully")
        if check["runner"] is not None or labels:
            raise Problem(f"{where} prerequisite check must not carry publishing runner evidence")
        if check["branch"] is None or check["head_branch"] != check["branch"]:
            raise Problem(f"{where} prerequisite check must bind the exact branch")
    return check


def _validate_decision_ref_evidence(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Problem(f"{where} is not a JSON object")
    if "evidence_source" in value:
        fields = BRANCH_RECEIPT_OIDC_FIELDS + (
            "check_name",
            "evidence_source",
            "receipt_id",
            "receipt_digest",
            "authority_id",
        )
        entry = _dict(value, where, fields, fields)
        if entry["evidence_source"] != "ci_authority_receipt":
            raise Problem(f"{where}.evidence_source is not ci_authority_receipt")
        _string(entry["receipt_id"], f"{where}.receipt_id", pattern=IDENTIFIER)
        _digest(entry["receipt_digest"], f"{where}.receipt_digest")
        _string(entry["authority_id"], f"{where}.authority_id", pattern=IDENTIFIER)
    else:
        fields = BRANCH_RECEIPT_OIDC_FIELDS + ("check_name",)
        entry = _dict(value, where, fields, fields)
    if entry["evidence_kind"] != "branch_ref":
        raise Problem(f"{where}.evidence_kind must be branch_ref")
    if entry["issuer"] != OIDC_ISSUER:
        raise Problem(f"{where}.issuer is not trusted")
    _string(entry["audience"], f"{where}.audience", minimum=1, maximum=512)
    _string(entry["subject"], f"{where}.subject", minimum=1, maximum=1024)
    _string(entry["jti"], f"{where}.jti", minimum=1, maximum=256)
    issued_at = _timestamp(entry["issued_at"], f"{where}.issued_at")
    expires_at = _timestamp(entry["expires_at"], f"{where}.expires_at")
    if expires_at <= issued_at:
        raise Problem(f"{where} OIDC token lifetime is invalid")
    _string(entry["actor"], f"{where}.actor", minimum=1, maximum=256)
    _int(entry["actor_id"], f"{where}.actor_id", minimum=1)
    _repo(entry["repository"], f"{where}.repository")
    _int(entry["repository_id"], f"{where}.repository_id", minimum=1)
    _string(entry["repository_owner"], f"{where}.repository_owner", minimum=1, maximum=256)
    _int(entry["repository_owner_id"], f"{where}.repository_owner_id", minimum=1)
    if entry["event_name"] != "push":
        raise Problem(f"{where}.event_name must be push")
    _string(entry["ref"], f"{where}.ref", minimum=1, maximum=512)
    if entry["ref_type"] != "branch":
        raise Problem(f"{where}.ref_type must be branch")
    _oid(entry["sha"], f"{where}.sha")
    _string(entry["workflow_ref"], f"{where}.workflow_ref", minimum=1, maximum=1024)
    _oid(entry["workflow_sha"], f"{where}.workflow_sha")
    _enum(entry["runner_environment"], f"{where}.runner_environment", RUNNER_ENVIRONMENTS)
    _int(entry["run_id"], f"{where}.run_id", minimum=1)
    _int(entry["run_attempt"], f"{where}.run_attempt", minimum=1)
    _int(entry["check_run_id"], f"{where}.check_run_id", minimum=1)
    _string(entry["check_name"], f"{where}.check_name", minimum=1, maximum=256)
    return entry


def _validate_decision_receipt_summary(value: Any, where: str) -> dict[str, Any]:
    fields = (
        "receipt_id",
        "receipt_digest",
        "authority_id",
        "policy_digest",
        "check_name",
        "check_run_id",
        "check_suite_id",
        "job_id",
        "run_id",
        "run_attempt",
        "verified_at",
    )
    summary = _dict(value, where, fields, fields)
    _string(summary["receipt_id"], f"{where}.receipt_id", pattern=IDENTIFIER)
    _digest(summary["receipt_digest"], f"{where}.receipt_digest")
    _string(summary["authority_id"], f"{where}.authority_id", pattern=IDENTIFIER)
    _digest(summary["policy_digest"], f"{where}.policy_digest")
    _string(summary["check_name"], f"{where}.check_name", minimum=1, maximum=256)
    _int(summary["check_run_id"], f"{where}.check_run_id", minimum=1)
    _int(summary["check_suite_id"], f"{where}.check_suite_id", minimum=1)
    _int(summary["job_id"], f"{where}.job_id", minimum=1)
    _int(summary["run_id"], f"{where}.run_id", minimum=1)
    _int(summary["run_attempt"], f"{where}.run_attempt", minimum=1)
    _timestamp(summary["verified_at"], f"{where}.verified_at")
    return summary


def _validate_decision_callee_evidence(value: Any, where: str) -> dict[str, Any]:
    fields = (
        "issuer",
        "audience",
        "subject",
        "jti",
        "issued_at",
        "expires_at",
        "actor",
        "actor_id",
        "repository",
        "repository_id",
        "repository_owner",
        "repository_owner_id",
        "event_name",
        "ref",
        "ref_type",
        "sha",
        "workflow_ref",
        "workflow_sha",
        "job_workflow_ref",
        "job_workflow_sha",
        "environment",
        "runner_environment",
        "run_id",
        "run_attempt",
        "check_run_id",
        "check_name",
        "evidence_kind",
    )
    entry = _dict(value, where, fields, fields)
    if entry["evidence_kind"] != "publisher_callee":
        raise Problem(f"{where}.evidence_kind must be publisher_callee")
    if entry["issuer"] != OIDC_ISSUER:
        raise Problem(f"{where}.issuer is not trusted")
    _string(entry["audience"], f"{where}.audience", minimum=1, maximum=512)
    _string(entry["subject"], f"{where}.subject", minimum=1, maximum=1024)
    _string(entry["jti"], f"{where}.jti", minimum=1, maximum=256)
    issued_at = _timestamp(entry["issued_at"], f"{where}.issued_at")
    expires_at = _timestamp(entry["expires_at"], f"{where}.expires_at")
    if expires_at <= issued_at:
        raise Problem(f"{where} OIDC token lifetime is invalid")
    _string(entry["actor"], f"{where}.actor", minimum=1, maximum=256)
    _int(entry["actor_id"], f"{where}.actor_id", minimum=1)
    _repo(entry["repository"], f"{where}.repository")
    _int(entry["repository_id"], f"{where}.repository_id", minimum=1)
    _string(entry["repository_owner"], f"{where}.repository_owner", minimum=1, maximum=256)
    _int(entry["repository_owner_id"], f"{where}.repository_owner_id", minimum=1)
    if entry["event_name"] != "push":
        raise Problem(f"{where}.event_name must be push")
    _string(entry["ref"], f"{where}.ref", minimum=1, maximum=512)
    if entry["ref_type"] != "tag":
        raise Problem(f"{where}.ref_type must be tag")
    _oid(entry["sha"], f"{where}.sha")
    _string(entry["workflow_ref"], f"{where}.workflow_ref", minimum=1, maximum=1024)
    _oid(entry["workflow_sha"], f"{where}.workflow_sha")
    _string(entry["job_workflow_ref"], f"{where}.job_workflow_ref", minimum=1, maximum=1024)
    _oid(entry["job_workflow_sha"], f"{where}.job_workflow_sha")
    _string(entry["environment"], f"{where}.environment", minimum=1, maximum=255)
    _enum(entry["runner_environment"], f"{where}.runner_environment", RUNNER_ENVIRONMENTS)
    _int(entry["run_id"], f"{where}.run_id", minimum=1)
    _int(entry["run_attempt"], f"{where}.run_attempt", minimum=1)
    _int(entry["check_run_id"], f"{where}.check_run_id", minimum=1)
    _string(entry["check_name"], f"{where}.check_name", minimum=1, maximum=256)
    return entry


def _validate_decision_upstream_receipt(value: Any, where: str) -> dict[str, Any]:
    fields = (
        "repository",
        "tag",
        "version",
        "commit",
        "profile",
        "tag_object",
        "manifest_sha256",
        "bundle_digest",
        "state",
        "verified_at",
        "verifier",
        "digest",
    )
    receipt = _dict(value, where, fields, fields)
    _repo(receipt["repository"], f"{where}.repository")
    _string(receipt["tag"], f"{where}.tag", pattern=BETA_TAG)
    _string(receipt["version"], f"{where}.version", pattern=BETA_VERSION)
    protocol.validate_tag_and_version(receipt["tag"], receipt["version"])
    _oid(receipt["commit"], f"{where}.commit")
    _enum(receipt["profile"], f"{where}.profile", PROFILES)
    _oid(receipt["tag_object"], f"{where}.tag_object")
    _sha256(receipt["manifest_sha256"], f"{where}.manifest_sha256")
    _sha256(receipt["bundle_digest"], f"{where}.bundle_digest")
    if receipt["state"] != "verified":
        raise Problem(f"{where}.state must be verified")
    _timestamp(receipt["verified_at"], f"{where}.verified_at")
    _string(receipt["verifier"], f"{where}.verifier", minimum=1, maximum=256)
    _digest(receipt["digest"], f"{where}.digest")
    return receipt


def _validate_decision_branch_protection(value: Any, where: str) -> dict[str, Any]:
    protection = _dict(
        value,
        where,
        ("strict", "checks", "ruleset_checks"),
        ("strict", "checks", "ruleset_checks"),
    )
    if protection["strict"] is not True:
        raise Problem(f"{where}.strict must be true")
    _int(protection["ruleset_checks"], f"{where}.ruleset_checks", minimum=0)
    checks = _list(protection["checks"], f"{where}.checks", minimum=1)
    names: list[str] = []
    for index, item in enumerate(checks):
        entry_where = f"{where}.checks[{index}]"
        entry = _dict(item, entry_where, ("name", "app_id"), ("name", "app_id"))
        name = _string(entry["name"], f"{entry_where}.name", minimum=1, maximum=256)
        _int(entry["app_id"], f"{entry_where}.app_id", minimum=1)
        if name in names:
            raise Problem(f"{where}.checks repeats the check name {name!r}")
        names.append(name)
    if names != sorted(names):
        raise Problem(f"{where}.checks must be sorted by name")
    return protection


def validate_decision(
    value: Any,
    *,
    policy: dict[str, Any] | None = None,
    approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate the closed versioned release authority decision and its exact identity bindings."""
    fields = (
        "schema",
        "kind",
        "phase",
        "repository",
        "repository_id",
        "default_branch",
        "master_commit",
        "commit",
        "tag",
        "version",
        "profile",
        "resume",
        "original_approval_digest",
        "current_approval_digest",
        "policy_digest",
        "expires_at",
        "default_tip",
        "tagger",
        "run_actor",
        "publisher",
        "operator",
        "approval",
        "tag_authorization",
        "caller",
        "callee",
        "build",
        "pre_tag_checks",
        "pre_tag_ref_evidence",
        "ci_authority_receipts",
        "publication_checks",
        "checks",
        "callee_evidence",
        "seal",
        "family_attestation",
        "upstream_receipts",
        "branch_protection",
        "decided_at",
        "decision_digest",
    )
    decision = _dict(value, "decision", fields, fields)
    if decision["schema"] != DECISION_SCHEMA:
        raise Problem(f"decision.schema must be {DECISION_SCHEMA}")
    if decision["kind"] != "release_authority_decision":
        raise Problem("decision.kind must be release_authority_decision")
    phase = _enum(decision["phase"], "decision.phase", ("approval", "promotion"))
    repo = _repo(decision["repository"], "decision.repository")
    repository_id = _int(decision["repository_id"], "decision.repository_id", minimum=1)
    default_branch = _string(decision["default_branch"], "decision.default_branch", pattern=BRANCH_NAME)
    _oid(decision["master_commit"], "decision.master_commit")
    commit = _oid(decision["commit"], "decision.commit")
    if decision["master_commit"] != commit:
        raise Problem("decision.commit must equal decision.master_commit")
    if not isinstance(decision["tag"], dict):
        raise Problem("decision.tag is not a JSON object")
    _string(decision["version"], "decision.version", pattern=BETA_VERSION)
    _enum(decision["profile"], "decision.profile", PROFILES)
    resume = _bool(decision["resume"], "decision.resume")
    _sha256(decision["original_approval_digest"], "decision.original_approval_digest")
    _sha256(decision["current_approval_digest"], "decision.current_approval_digest")
    _digest(decision["policy_digest"], "decision.policy_digest")
    expires_at = _timestamp(decision["expires_at"], "decision.expires_at")
    _oid(decision["default_tip"], "decision.default_tip")
    if decision["default_tip"] != decision["master_commit"]:
        raise Problem("decision.default_tip must equal the approved master commit")
    tagger = _tagger_identity(decision["tagger"], "decision.tagger")
    run_actor = _identity(decision["run_actor"], "decision.run_actor")
    publisher = _identity(decision["publisher"], "decision.publisher")
    operator = _dict(
        decision["operator"], "decision.operator", ("login", "id", "role"), ("login", "id", "role")
    )
    _string(operator["login"], "decision.operator.login", pattern=LOGIN)
    _int(operator["id"], "decision.operator.id", minimum=1)
    _enum(operator["role"], "decision.operator.role", OPERATOR_ROLES)
    approval_summary = _validate_decision_approval_summary(decision["approval"], "decision.approval")
    tag_authorization: dict[str, Any] | None = None
    if decision["tag_authorization"] is not None:
        tag_authorization = _validate_decision_tag_authorization_summary(
            decision["tag_authorization"], "decision.tag_authorization"
        )
    if (tag_authorization is not None) != resume:
        raise Problem("decision.tag_authorization must be present exactly for a resume approval")
    tag = _validate_decision_tag(
        decision["tag"], "decision.tag", authorization_present=tag_authorization is not None
    )
    caller_fields = ("repository", "path", "blob_sha", "workflow_ref")
    caller = _dict(decision["caller"], "decision.caller", caller_fields, caller_fields)
    _repo(caller["repository"], "decision.caller.repository")
    _validate_workflow_path(caller["path"], "decision.caller.path")
    _oid(caller["blob_sha"], "decision.caller.blob_sha")
    _string(caller["workflow_ref"], "decision.caller.workflow_ref", minimum=1, maximum=1024)
    callee_fields = ("repository", "repository_id", "path", "sha", "blob_sha", "workflow_ref")
    callee = _dict(decision["callee"], "decision.callee", callee_fields, callee_fields)
    _repo(callee["repository"], "decision.callee.repository")
    _int(callee["repository_id"], "decision.callee.repository_id", minimum=1)
    _validate_workflow_path(callee["path"], "decision.callee.path")
    _oid(callee["sha"], "decision.callee.sha")
    _oid(callee["blob_sha"], "decision.callee.blob_sha")
    _string(callee["workflow_ref"], "decision.callee.workflow_ref", minimum=1, maximum=1024)
    build_fields = ("repository", "repository_id", "path", "commit", "blob_sha", "workflow_ref")
    build = _dict(decision["build"], "decision.build", build_fields, build_fields)
    _repo(build["repository"], "decision.build.repository")
    _int(build["repository_id"], "decision.build.repository_id", minimum=1)
    _validate_workflow_path(build["path"], "decision.build.path")
    _oid(build["commit"], "decision.build.commit")
    _oid(build["blob_sha"], "decision.build.blob_sha")
    _string(build["workflow_ref"], "decision.build.workflow_ref", minimum=1, maximum=1024)
    seal_fields = ("bundle_digest", "release_manifest_sha256", "signing_disposition", "signature", "workflow")
    seal = _dict(decision["seal"], "decision.seal", seal_fields, seal_fields)
    _sha256(seal["bundle_digest"], "decision.seal.bundle_digest")
    _sha256(seal["release_manifest_sha256"], "decision.seal.release_manifest_sha256")
    disposition = _enum(
        seal["signing_disposition"], "decision.seal.signing_disposition", ("signed", "exception")
    )
    if disposition == "signed":
        if seal["signature"] != "SHA256SUMS.minisig":
            raise Problem("decision.seal.signature must be SHA256SUMS.minisig for a signed bundle")
    elif seal["signature"] is not None:
        raise Problem("decision.seal.signature must be null for an excepted bundle")
    seal_workflow = _dict(
        seal["workflow"],
        "decision.seal.workflow",
        ("repository", "path", "commit"),
        ("repository", "path", "commit"),
    )
    _repo(seal_workflow["repository"], "decision.seal.workflow.repository")
    _validate_workflow_path(seal_workflow["path"], "decision.seal.workflow.path")
    _oid(seal_workflow["commit"], "decision.seal.workflow.commit")
    family_fields = ("attestation_id", "attestation_digest", "evidence_digest", "expires_at")
    family = _dict(decision["family_attestation"], "decision.family_attestation", family_fields, family_fields)
    _string(family["attestation_id"], "decision.family_attestation.attestation_id", pattern=IDENTIFIER)
    _digest(family["attestation_digest"], "decision.family_attestation.attestation_digest")
    _digest(family["evidence_digest"], "decision.family_attestation.evidence_digest")
    family_expires = _timestamp(family["expires_at"], "decision.family_attestation.expires_at")
    protection = _validate_decision_branch_protection(
        decision["branch_protection"], "decision.branch_protection"
    )
    pre_tag_checks = [
        _validate_decision_check_shape(item, f"decision.pre_tag_checks[{index}]")
        for index, item in enumerate(
            _list(decision["pre_tag_checks"], "decision.pre_tag_checks")
        )
    ]
    publication_checks = [
        _validate_decision_check_shape(item, f"decision.publication_checks[{index}]")
        for index, item in enumerate(
            _list(decision["publication_checks"], "decision.publication_checks")
        )
    ]
    checks = [
        _validate_decision_check_shape(item, f"decision.checks[{index}]")
        for index, item in enumerate(_list(decision["checks"], "decision.checks"))
    ]
    pre_tag_ref_evidence = [
        _validate_decision_ref_evidence(item, f"decision.pre_tag_ref_evidence[{index}]")
        for index, item in enumerate(
            _list(decision["pre_tag_ref_evidence"], "decision.pre_tag_ref_evidence")
        )
    ]
    ci_receipts = [
        _validate_decision_receipt_summary(item, f"decision.ci_authority_receipts[{index}]")
        for index, item in enumerate(
            _list(decision["ci_authority_receipts"], "decision.ci_authority_receipts")
        )
    ]
    callee_evidence = [
        _validate_decision_callee_evidence(item, f"decision.callee_evidence[{index}]")
        for index, item in enumerate(_list(decision["callee_evidence"], "decision.callee_evidence"))
    ]
    upstream_receipts = [
        _validate_decision_upstream_receipt(item, f"decision.upstream_receipts[{index}]")
        for index, item in enumerate(
            _list(decision["upstream_receipts"], "decision.upstream_receipts")
        )
    ]
    decided_at = _timestamp(decision["decided_at"], "decision.decided_at")
    stored_digest = _digest(decision["decision_digest"], "decision.decision_digest")
    body = {key: item for key, item in decision.items() if key != "decision_digest"}
    if digest_json(body) != stored_digest:
        raise Problem("decision.decision_digest does not match the record")
    if approval_summary["approval_digest"] != decision["current_approval_digest"]:
        raise Problem("decision approval_digest does not match current_approval_digest")
    if approval_summary["policy_digest"] != decision["policy_digest"]:
        raise Problem("decision.approval.policy_digest does not match decision.policy_digest")
    if decision["expires_at"] != approval_summary["expires_at"]:
        raise Problem("decision.expires_at does not match the approval expires_at")
    if tag.get("present") is False and tag["authorized_by"] != approval_summary["approval_id"]:
        raise Problem("decision.tag.authorized_by does not match the approval id")
    if policy is not None and decision["policy_digest"] != digest_json(policy):
        raise Problem("decision.policy_digest does not match the current policy")
    repo_policy: dict[str, Any] | None = None
    if policy is not None:
        validated_policy = validate_policy(policy)
        if repo not in validated_policy["repositories"]:
            raise Problem(f"decision.repository {repo!r} is not in the current policy")
        repo_policy = validated_policy["repositories"][repo]
        if repository_id != repo_policy["repository_id"]:
            raise Problem("decision.repository_id does not match the current policy")
        if default_branch != repo_policy["default_branch"]:
            raise Problem("decision.default_branch does not match the current policy")
        if decision["profile"] != _inventory_entry(validated_policy, repo)["profile"]:
            raise Problem("decision.profile does not match the authoritative inventory")
        if run_actor != {
            "id": repo_policy["run_actor"]["id"],
            "login": repo_policy["run_actor"]["login"],
        }:
            raise Problem("decision.run_actor does not match the current policy run_actor")
        if publisher != {
            "id": repo_policy["publisher"]["id"],
            "login": repo_policy["publisher"]["login"],
        }:
            raise Problem("decision.publisher does not match the current policy publisher")
        matched_operator = _policy_operator(repo_policy, validated_policy, operator, "decision")
        if matched_operator["role"] != operator["role"]:
            raise Problem("decision.operator.role does not match the current policy operator")
        if tag_authorization is not None:
            tag_operator_policy = _policy_operator(
                repo_policy,
                validated_policy,
                tag_authorization["operator"],
                "tag authorization",
            )
            _validate_tagger_against_operator(tagger, tag_operator_policy, "decision tagger")
            tag_duration = _seconds_between(
                _timestamp(tag_authorization["issued_at"], "decision.tag_authorization.issued_at"),
                _timestamp(tag_authorization["expires_at"], "decision.tag_authorization.expires_at"),
            )
            if tag_duration > repo_policy["approval_max_age_seconds"]:
                raise Problem("decision.tag_authorization lifetime exceeds the policy maximum")
        else:
            _validate_tagger_against_operator(tagger, matched_operator, "decision tagger")
            if tag.get("present") is False:
                selected = _selected_operator_tagger(matched_operator, "decision tagger")
                if tagger != selected:
                    raise Problem("decision.tagger does not match the selected operator tagger")
    if approval is not None:
        current = approval_digest(approval)
        original = (
            approval["original_approval_digest"] if approval.get("resume") else current
        )
        if decision["current_approval_digest"] != current:
            raise Problem("decision.current_approval_digest does not match the current approval")
        if decision["original_approval_digest"] != original:
            raise Problem("decision.original_approval_digest does not match the original approval")
        if decision["policy_digest"] != approval["policy_digest"]:
            raise Problem("decision.policy_digest does not match the approval policy digest")
        if decision["expires_at"] != approval["expires_at"]:
            raise Problem("decision.expires_at does not match the current approval")
        if decision["default_tip"] != approval["master_commit"]:
            raise Problem("decision.default_tip does not match the approved master commit")
        if decision["resume"] != approval["resume"]:
            raise Problem("decision.resume does not match the current approval")
        for field in (
            "repository",
            "repository_id",
            "commit",
            "master_commit",
            "version",
            "profile",
        ):
            if decision[field] != approval[field]:
                raise Problem(f"decision.{field} does not match the current approval")
        approval_operator = approval.get("operator")
        if not isinstance(approval_operator, dict):
            raise Problem("approval.operator is not a JSON object")
        if (
            operator["id"] != approval_operator.get("id")
            or operator["login"].casefold() != str(approval_operator.get("login", "")).casefold()
        ):
            raise Problem("decision.operator does not match the approval operator")
        expected_summary = {
            "approval_id": approval["approval_id"],
            "issued_at": approval["issued_at"],
            "expires_at": approval["expires_at"],
            "bundle_digest": approval["bundle_digest"],
            "release_manifest_sha256": approval["release_manifest_sha256"],
            "seal_record_digest": approval["seal_record_digest"],
            "family_attestation_digest": approval["family_attestation_digest"],
            "policy_digest": approval["policy_digest"],
            "approval_digest": current,
        }
        for field, expected_value in expected_summary.items():
            if approval_summary[field] != expected_value:
                raise Problem(f"decision.approval.{field} does not match the current approval")
        receipt_map = {
            entry["repository"].casefold(): entry["receipt_digest"]
            for entry in approval["receipt_digests"]
        }
        expected_dependencies = [
            {
                "repository": lock["repository"],
                "tag": lock["tag"],
                "version": lock["version"],
                "commit": lock["commit"],
                "release_manifest_sha256": lock["release_manifest_sha256"],
                "receipt_digest": receipt_map.get(lock["repository"].casefold()),
            }
            for lock in approval["dependencies"]
        ]
        if approval_summary["dependencies"] != expected_dependencies:
            raise Problem("decision.approval.dependencies does not match the current approval")
        if caller["path"] != approval["caller"]["path"] or caller["blob_sha"] != approval["caller"]["blob_sha"]:
            raise Problem("decision.caller does not match the current approval caller")
        if {
            "repository": callee["repository"],
            "repository_id": callee["repository_id"],
            "path": callee["path"],
            "sha": callee["sha"],
            "blob_sha": callee["blob_sha"],
        } != approval["callee"]:
            raise Problem("decision.callee does not match the current approval callee")
        if seal["bundle_digest"] != approval["bundle_digest"]:
            raise Problem("decision.seal.bundle_digest does not match the approval bundle digest")
        if seal["release_manifest_sha256"] != approval["release_manifest_sha256"]:
            raise Problem("decision.seal.release_manifest_sha256 does not match the approval manifest")
        if family["attestation_digest"] != approval["family_attestation_digest"]:
            raise Problem("decision.family_attestation does not match the approval attestation digest")
        if tag_authorization is not None:
            if tag_authorization["original_approval_digest"] != decision["original_approval_digest"]:
                raise Problem("decision.tag_authorization does not match the original approval digest")
            if tag_authorization["tag_object_sha"] != approval.get("tag_object_sha"):
                raise Problem("decision.tag_authorization does not match the approved tag object")
    if not resume and decision["original_approval_digest"] != decision["current_approval_digest"]:
        raise Problem("decision.original_approval_digest must equal current_approval_digest for a new approval")
    if tag_authorization is not None:
        if tag_authorization["original_approval_digest"] != decision["original_approval_digest"]:
            raise Problem("decision.tag_authorization does not match the original approval digest")
        if tag.get("present") is False or tag["tag_object_sha"] != tag_authorization["tag_object_sha"]:
            raise Problem("decision.tag does not match the tag authorization object")
        if tag.get("authorization_id") != tag_authorization["authorization_id"]:
            raise Problem("decision.tag.authorization_id does not match the tag authorization")
    tag_name: str | None = None
    if approval is not None:
        tag_name = approval["tag"]
    elif tag.get("present") is not False:
        tag_name = tag["embedded_name"]
    if tag_name is not None:
        protocol.validate_tag_and_version(tag_name, decision["version"])
    if tag_name is not None and tag_authorization is not None:
        if tag_authorization["ledger_patch"] != protocol.beta_patch(tag_name):
            raise Problem("decision.tag_authorization.ledger_patch does not match the tag patch")
    if tag.get("present") is False:
        if phase != "approval" or resume or tag_authorization is not None:
            raise Problem("decision.tag present=false is only valid for a new pre-tag approval")
        if approval is not None and tag["authorized_by"] != approval["approval_id"]:
            raise Problem("decision.tag.authorized_by does not match the approval id")
        if policy is not None:
            matched = _policy_operator(repo_policy, validated_policy, operator, "decision")
            selected = _selected_operator_tagger(matched, "decision tagger")
            if tagger != selected:
                raise Problem("decision.tagger does not match the selected operator tagger")
            _validate_tagger_against_operator(tagger, matched, "decision tagger")
    else:
        if tag["embedded_name"] != tag_name:
            raise Problem("decision.tag.embedded_name does not match the tag name")
        if approval is not None:
            if tag["embedded_name"] != approval["tag"]:
                raise Problem("decision.tag.embedded_name does not match the approved tag")
            if tag["peeled_commit"] != approval["commit"]:
                raise Problem("decision.tag.peeled_commit does not match the approved commit")
            if resume and tag["tag_object_sha"] != approval.get("tag_object_sha"):
                raise Problem("decision.tag.tag_object_sha does not match the approved tag object")
        elif tag["peeled_commit"] != commit:
            raise Problem("decision.tag.peeled_commit does not match the decision commit")
        tag_tagger = tag["tagger"]
        if tag_tagger["name"] != tagger["name"] or tag_tagger["email"] != tagger["email"]:
            raise Problem("decision.tagger does not match the annotated tag metadata")
        if tag_authorization is not None:
            window_issued = _timestamp(
                tag_authorization["issued_at"], "decision.tag_authorization.issued_at"
            )
            window_expires = _timestamp(
                tag_authorization["expires_at"], "decision.tag_authorization.expires_at"
            )
        else:
            window_issued = _timestamp(approval_summary["issued_at"], "decision.approval.issued_at")
            window_expires = _timestamp(approval_summary["expires_at"], "decision.approval.expires_at")
        tagged_at = _timestamp(tag_tagger["date"], "decision.tag.tagger.date")
        if tagged_at < window_issued or tagged_at >= window_expires:
            raise Problem("decision.tag.tagger.date is outside the approval validity window")
    approved_issued = _timestamp(approval_summary["issued_at"], "decision.approval.issued_at")
    approved_expires = _timestamp(approval_summary["expires_at"], "decision.approval.expires_at")
    if not (approved_issued <= decided_at < approved_expires):
        raise Problem("decision.decided_at is outside the approval validity window")
    if decided_at >= expires_at:
        raise Problem("decision.decided_at is outside the decision expiry")
    if family_expires <= decided_at:
        raise Problem("decision.family_attestation has expired")
    if caller["repository"] != repo:
        raise Problem("decision.caller.repository does not match the decision repository")
    expected_caller_ref = (
        f"{repo}/{caller['path']}@refs/tags/{tag_name}"
        if tag_name is not None
        else f"{repo}/{caller['path']}@refs/tags/"
    )
    if tag_name is not None:
        if caller["workflow_ref"] != expected_caller_ref:
            raise Problem("decision.caller.workflow_ref does not match the repository, path and tag")
    elif not caller["workflow_ref"].startswith(expected_caller_ref):
        raise Problem("decision.caller.workflow_ref does not match the repository and path")
    expected_callee_ref = f"{callee['repository']}/{callee['path']}@{callee['sha']}"
    if callee["workflow_ref"] != expected_callee_ref:
        raise Problem("decision.callee.workflow_ref does not match its repository, path and sha")
    expected_build_ref = f"{build['repository']}/{build['path']}@{build['commit']}"
    if build["workflow_ref"] != expected_build_ref:
        raise Problem("decision.build.workflow_ref does not match its repository, path and commit")
    expected_seal_workflow = {
        "repository": build["repository"],
        "path": build["path"],
        "commit": build["commit"],
    }
    if seal["workflow"] != expected_seal_workflow:
        raise Problem("decision.seal.workflow does not match the build workflow identity")
    if approval_summary["bundle_digest"] != seal["bundle_digest"]:
        raise Problem("decision.approval.bundle_digest does not match the sealed bundle")
    if approval_summary["release_manifest_sha256"] != seal["release_manifest_sha256"]:
        raise Problem("decision.approval.release_manifest_sha256 does not match the sealed bundle")
    if approval_summary["family_attestation_digest"] != family["attestation_digest"]:
        raise Problem("decision.approval.family_attestation_digest does not match the attestation")
    if repo_policy is not None:
        policy_caller = repo_policy["publisher"]["caller"]
        if caller["path"] != policy_caller["path"]:
            raise Problem("decision.caller.path does not match the policy publisher caller")
        if "blob_sha" in policy_caller and caller["blob_sha"] != policy_caller["blob_sha"]:
            raise Problem("decision.caller.blob_sha does not match the policy pin")
        if {
            "repository": callee["repository"],
            "repository_id": callee["repository_id"],
            "path": callee["path"],
            "sha": callee["sha"],
            "blob_sha": callee["blob_sha"],
        } != repo_policy["publisher"]["callee"]:
            raise Problem("decision.callee does not match the policy publisher callee")
        if {
            "repository": build["repository"],
            "repository_id": build["repository_id"],
            "path": build["path"],
            "commit": build["commit"],
            "blob_sha": build["blob_sha"],
        } != repo_policy["build"]:
            raise Problem("decision.build does not match the policy build workflow")
        if disposition == "exception" and not repo_policy["signing"]["allow_exception"]:
            raise Problem("decision.seal.signing_disposition exception is not allowed by the policy")
        expected_protection = [
            {"name": check["name"], "app_id": check["app_id"]}
            for check in sorted(
                (item for item in repo_policy["required_checks"] if "branch" in item),
                key=lambda item: item["name"],
            )
        ]
        if protection["checks"] != expected_protection:
            raise Problem("decision.branch_protection does not match the policy branch-required checks")
    if pre_tag_checks != sorted(pre_tag_checks, key=lambda item: item["name"]):
        raise Problem("decision.pre_tag_checks must be sorted by name")
    if publication_checks != sorted(publication_checks, key=lambda item: item["name"]):
        raise Problem("decision.publication_checks must be sorted by name")
    if checks != sorted(pre_tag_checks + publication_checks, key=lambda item: item["name"]):
        raise Problem("decision.checks does not bind the pre-tag and publication checks")
    if any(item["active_publication_job"] for item in pre_tag_checks):
        raise Problem("decision.pre_tag_checks cannot carry an active publication job")
    if any(not item["active_publication_job"] for item in publication_checks):
        raise Problem("decision.publication_checks must carry active publication jobs")
    if phase == "approval":
        if publication_checks or callee_evidence:
            raise Problem("an approval decision must not carry publication checks or callee evidence")
    else:
        if tag.get("present") is False:
            raise Problem("a promotion decision requires the annotated tag object")
    pre_names = [item["name"] for item in pre_tag_checks]
    publication_names = [item["name"] for item in publication_checks]
    if len(set(pre_names)) != len(pre_names):
        raise Problem("decision.pre_tag_checks repeats a check name")
    if len(set(publication_names)) != len(publication_names):
        raise Problem("decision.publication_checks repeats a check name")
    if repo_policy is not None:
        branch_policy_names = {
            item["name"] for item in repo_policy["required_checks"] if "branch" in item
        }
        tag_policy_names = {
            item["name"] for item in repo_policy["required_checks"] if "tag" in item
        }
        if set(pre_names) != branch_policy_names:
            raise Problem("decision.pre_tag_checks does not match the policy branch-required checks")
        if phase == "promotion" and set(publication_names) != tag_policy_names:
            raise Problem("decision.publication_checks does not match the policy tag-required checks")
    if approval is not None:
        approval_check_names = {item["name"] for item in approval["checks"]}
        if set(pre_names) != approval_check_names:
            raise Problem("decision.pre_tag_checks does not match the approval checks")
        approval_checks_by_name = {item["name"]: item for item in approval["checks"]}
        for index, check in enumerate(pre_tag_checks):
            approved = approval_checks_by_name.get(check["name"])
            if approved is None:
                raise Problem(f"decision.pre_tag_checks[{index}] is missing from the approval checks")
            if (
                approved["check_run_id"] != check["check_run_id"]
                or approved["check_suite_id"] != check["check_suite_id"]
                or approved["run_id"] != check["run_id"]
                or approved["run_attempt"] != check["run_attempt"]
                or approved["workflow_blob_sha"] != check["workflow_blob_sha"]
                or approved["app_id"] != check["app_id"]
                or approved["app_slug"] != check["app_slug"]
            ):
                raise Problem(
                    f"decision.pre_tag_checks[{index}] does not bind the approval check identity"
                )
    for index, check in enumerate(pre_tag_checks + publication_checks):
        where = f"decision checks[{index}]"
        if (
            check["repository"] != repo
            or check["repository_id"] != repository_id
            or check["commit"] != commit
        ):
            raise Problem(f"{where} does not bind the decision repository and commit")
        if (
            check["run"]["actor"]["id"] != run_actor["id"]
            or check["run"]["actor"]["login"].casefold() != run_actor["login"].casefold()
        ):
            raise Problem(f"{where} run actor does not match decision.run_actor")
        if check["run"]["repository_id"] != repository_id or check["run"]["head_repository_id"] != repository_id:
            raise Problem(f"{where} run repository ids do not match the decision repository")
        policy_check: dict[str, Any] | None = None
        if repo_policy is not None:
            matching = [
                item
                for item in repo_policy["required_checks"]
                if item["name"] == check["name"]
                and (("tag" in item) == check["active_publication_job"])
            ]
            if len(matching) != 1:
                raise Problem(f"{where} does not match one policy required check for its role")
            policy_check = matching[0]
            if (
                check["app_id"] != policy_check["app_id"]
                or check["app_slug"] != policy_check["app_slug"]
                or check["workflow_path"] != policy_check["workflow_path"]
                or check["event"] != policy_check["event"]
                or check["reusable"] != policy_check["reusable"]
            ):
                raise Problem(f"{where} does not match the policy check identity")
            if "workflow_blob_sha" in policy_check and check["workflow_blob_sha"] != policy_check["workflow_blob_sha"]:
                raise Problem(f"{where}.workflow_blob_sha does not match the policy pin")
            if check["active_publication_job"]:
                if (
                    check["runner"] != repo_policy["publisher"]["runner"]
                    or repo_policy["publisher"]["runner"] not in check["runner_labels"]
                ):
                    raise Problem(f"{where} runner does not match the policy publisher runner")
        if check["active_publication_job"]:
            if tag_name is None:
                raise Problem(f"{where} cannot bind a publication check without a tag name")
            if check["branch"] is not None or check["head_branch"] != tag_name:
                raise Problem(f"{where} does not bind the exact tag head branch")
            if check["workflow_path"] != caller["path"]:
                raise Problem(f"{where}.workflow_path does not match the approved caller workflow")
            if check["workflow_blob_sha"] != caller["blob_sha"]:
                raise Problem(f"{where}.workflow_blob_sha does not match the approved caller blob")
            expected_ref = (
                f"{repo}/{check['workflow_path']}@refs/tags/{tag_name}"
            )
        else:
            branch_name = policy_check["branch"] if policy_check is not None else check["branch"]
            if check["branch"] != branch_name or check["head_branch"] != branch_name:
                raise Problem(f"{where} does not bind the exact branch")
            expected_ref = f"{repo}/{check['workflow_path']}@refs/heads/{branch_name}"
        if check["workflow_ref"] != expected_ref:
            raise Problem(f"{where}.workflow_ref does not match the exact ref")
        if (
            check["workflow_path"] == caller["path"]
            and check["workflow_blob_sha"] != caller["blob_sha"]
        ):
            raise Problem(f"{where}.workflow_blob_sha does not match the approved caller blob")
        if check["reusable"]:
            if policy_check is None:
                raise Problem(f"{where} reusable check requires the policy callee identity")
            expected_workflow = f"{callee['repository']}/{callee['path']}@{callee['sha']}"
            if not any(
                entry["path"] == expected_workflow and entry["sha"] == callee["sha"]
                for entry in check["referenced_workflows"]
            ):
                raise Problem(f"{where} does not reference the bound callee workflow")
    if tag_name is not None:
        expected_caller_ref = f"{repo}/{caller['path']}@refs/tags/{tag_name}"
        if caller["workflow_ref"] != expected_caller_ref:
            raise Problem("decision.caller.workflow_ref does not match the repository, path and tag")
    ref_by_check: dict[str, dict[str, Any]] = {}
    for index, entry in enumerate(pre_tag_ref_evidence):
        where = f"decision.pre_tag_ref_evidence[{index}]"
        matches = [
            item
            for item in pre_tag_checks
            if item["name"] == entry["check_name"]
            and item["check_run_id"] == entry["check_run_id"]
        ]
        if len(matches) != 1:
            raise Problem(f"{where} does not bind a unique pre-tag check")
        check = matches[0]
        if entry["check_name"] in ref_by_check:
            raise Problem(f"{where} duplicates pre-tag proof for check {entry['check_name']!r}")
        if (
            entry["repository"] != repo
            or entry["repository_id"] != repository_id
            or entry["actor_id"] != run_actor["id"]
            or entry["actor"].casefold() != run_actor["login"].casefold()
            or entry["sha"] != commit
            or entry["workflow_sha"] != commit
            or entry["ref"] != f"refs/heads/{default_branch}"
            or entry["workflow_ref"] != check["workflow_ref"]
            or entry["run_id"] != check["run_id"]
            or entry["run_attempt"] != check["run_attempt"]
        ):
            raise Problem(f"{where} does not bind the pre-tag check and run actor identity")
        if repo_policy is not None:
            if entry["audience"] != validated_policy["oidc"]["audience"]:
                raise Problem(f"{where}.audience does not match the policy audience")
            if entry["runner_environment"] != repo_policy["runner_environment"]:
                raise Problem(f"{where}.runner_environment does not match the policy")
        ref_by_check[entry["check_name"]] = entry
    if set(ref_by_check) != set(pre_names):
        raise Problem("decision.pre_tag_ref_evidence does not cover every pre-tag branch check")
    receipt_by_check: dict[str, dict[str, Any]] = {}
    for index, summary in enumerate(ci_receipts):
        where = f"decision.ci_authority_receipts[{index}]"
        matches = [
            item
            for item in pre_tag_checks
            if item["name"] == summary["check_name"]
            and item["check_run_id"] == summary["check_run_id"]
            and item["check_suite_id"] == summary["check_suite_id"]
            and item["job_id"] == summary["job_id"]
            and item["run_id"] == summary["run_id"]
            and item["run_attempt"] == summary["run_attempt"]
        ]
        if len(matches) != 1:
            raise Problem(f"{where} does not bind a unique pre-tag check identity")
        if summary["policy_digest"] != decision["policy_digest"]:
            raise Problem(f"{where}.policy_digest does not match the decision policy digest")
        if approval is not None and summary["policy_digest"] != approval["policy_digest"]:
            raise Problem(f"{where}.policy_digest does not match the approval policy digest")
        if repo_policy is not None:
            _trusted_ci_authority(validated_policy, repo, summary["authority_id"], decided_at)
        if summary["check_name"] in receipt_by_check:
            raise Problem(f"{where} duplicates the receipt for check {summary['check_name']!r}")
        entry = ref_by_check[summary["check_name"]]
        if (
            entry.get("evidence_source") != "ci_authority_receipt"
            or entry["receipt_id"] != summary["receipt_id"]
            or entry["receipt_digest"] != summary["receipt_digest"]
            or entry["authority_id"] != summary["authority_id"]
        ):
            raise Problem(f"{where} does not match the pre-tag reference evidence receipt")
        receipt_by_check[summary["check_name"]] = summary
    for index, entry in enumerate(pre_tag_ref_evidence):
        if entry.get("evidence_source") == "ci_authority_receipt" and entry["check_name"] not in receipt_by_check:
            raise Problem(
                f"decision.pre_tag_ref_evidence[{index}] receipt has no matching CI authority receipt summary"
            )
    if ci_receipts != sorted(ci_receipts, key=lambda item: (item["check_name"], item["check_run_id"])):
        raise Problem("decision.ci_authority_receipts must be sorted by check name and run id")
    callee_by_check: dict[str, dict[str, Any]] = {}
    for index, entry in enumerate(callee_evidence):
        where = f"decision.callee_evidence[{index}]"
        matches = [
            item
            for item in publication_checks
            if item["name"] == entry["check_name"]
            and item["check_run_id"] == entry["check_run_id"]
        ]
        if len(matches) != 1:
            raise Problem(f"{where} does not bind a unique publication check")
        check = matches[0]
        if entry["check_name"] in callee_by_check:
            raise Problem(f"{where} duplicates callee evidence for check {entry['check_name']!r}")
        if (
            entry["repository"] != repo
            or entry["repository_id"] != repository_id
            or entry["actor_id"] != run_actor["id"]
            or entry["actor"].casefold() != run_actor["login"].casefold()
            or entry["sha"] != commit
            or entry["workflow_sha"] != commit
            or entry["ref"] != f"refs/tags/{tag_name}"
            or entry["workflow_ref"] != caller["workflow_ref"]
            or entry["job_workflow_ref"] != callee["workflow_ref"]
            or entry["job_workflow_sha"] != callee["sha"]
            or entry["run_id"] != check["run_id"]
            or entry["run_attempt"] != check["run_attempt"]
        ):
            raise Problem(f"{where} does not bind the publication check, callee and run actor identity")
        if approval is not None and entry["environment"] != approval["environment"]:
            raise Problem(f"{where}.environment does not match the approval environment")
        if repo_policy is not None:
            if entry["audience"] != validated_policy["oidc"]["audience"]:
                raise Problem(f"{where}.audience does not match the policy audience")
            if entry["runner_environment"] != repo_policy["publisher"]["runner_environment"]:
                raise Problem(f"{where}.runner_environment does not match the policy publisher")
            if entry["environment"] != repo_policy["publisher"]["environment"]:
                raise Problem(f"{where}.environment does not match the policy publisher environment")
        callee_by_check[entry["check_name"]] = entry
    if set(callee_by_check) != set(publication_names):
        raise Problem("decision.callee_evidence does not cover every publication check")
    if phase == "promotion" and not callee_evidence:
        raise Problem("a promotion decision requires fresh publication callee evidence")
    dependency_by_repo = {
        entry["repository"].casefold(): entry for entry in approval_summary["dependencies"]
    }
    upstream_by_repo: dict[str, dict[str, Any]] = {}
    for index, receipt in enumerate(upstream_receipts):
        where = f"decision.upstream_receipts[{index}]"
        folded = receipt["repository"].casefold()
        if folded in upstream_by_repo:
            raise Problem(f"{where} repeats repository {receipt['repository']!r}")
        upstream_by_repo[folded] = receipt
        dependency = dependency_by_repo.get(folded)
        if dependency is None:
            raise Problem(f"{where} has no matching approval dependency")
        if (
            receipt["repository"] != dependency["repository"]
            or receipt["tag"] != dependency["tag"]
            or receipt["version"] != dependency["version"]
            or receipt["commit"] != dependency["commit"]
            or receipt["manifest_sha256"] != dependency["release_manifest_sha256"]
            or receipt["digest"] != dependency["receipt_digest"]
        ):
            raise Problem(f"{where} does not bind the approval dependency and receipt digest")
    if set(upstream_by_repo) != set(dependency_by_repo):
        raise Problem("decision.upstream_receipts does not match the approval dependencies")
    for index, receipt in enumerate(upstream_receipts):
        verified_at = _timestamp(
            receipt["verified_at"], f"decision.upstream_receipts[{index}].verified_at"
        )
        if verified_at > approved_issued:
            raise Problem(
                f"decision.upstream_receipts[{index}] was verified after the approval"
            )
    if upstream_receipts != sorted(
        upstream_receipts, key=lambda item: (item["repository"], item["tag"])
    ):
        raise Problem("decision.upstream_receipts must be sorted by repository and tag")
    return decision


def verify(
    policy_value: Any,
    approval_value: Any,
    seal_value: Any,
    attestation_value: Any,
    receipts_value: Any,
    reader: GitHubReader,
    *,
    phase: str = "promotion",
    tag_authorization_value: Any = None,
    ledger_value: Any = None,
    ledger: Any = None,
    oidc_tokens: list[str] | None = None,
    ci_authority_receipts: list[Any] | None = None,
    ci_receipts: list[Any] | None = None,
    jwks: dict[str, Any] | None = None,
    jwks_transport: Transport | None = None,
    now: datetime | Callable[[], datetime] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Verify trusted platform evidence and return a fail-closed authority decision.

    This checks the #32 authority evidence only. It does not load or reconcile the signed #31 candidate evidence,
    so its result alone is insufficient to authorise promotion; issue #33 must require the bridge reconciliation
    as part of its protected orchestration.
    """
    if phase not in ("approval", "promotion"):
        raise Problem("phase must be approval or promotion")
    if ledger_value is not None and ledger is not None:
        raise Problem("pass either ledger_value or ledger, not both")
    if ledger_value is None and ledger is not None:
        ledger_value = ledger
    if ci_authority_receipts is not None and ci_receipts is not None:
        raise Problem("pass either ci_authority_receipts or ci_receipts, not both")
    ci_receipt_values = list(
        ci_authority_receipts if ci_authority_receipts is not None else (ci_receipts or [])
    )
    decision_clock = _resolve_clock(now, clock)
    current_time = decision_clock.sample()
    policy = validate_policy(policy_value)
    approval_repo = approval_value.get("repository") if isinstance(approval_value, dict) else None
    if not isinstance(approval_repo, str):
        raise Problem("approval.repository is missing")
    approval = validate_approval(approval_value, policy, approval_repo)
    repo = approval["repository"]
    repo_policy = policy["repositories"][repo]
    _check_policy_revocations(
        policy,
        repo,
        branch_commit=approval["commit"],
        callee_sha=approval["callee"]["sha"],
        build_commit=repo_policy["build"]["commit"],
    )
    issued_at, expires_at = _validate_approval_window(approval, repo_policy, current_time)
    operator = _check_approval_operator(repo_policy, policy, approval, current_time)
    seal = validate_seal(seal_value, policy, repo, approval, current_time)
    receipts = validate_receipts(receipts_value, policy, repo, approval, current_time)
    attestation = validate_family_attestation(
        attestation_value, policy, repo, approval, seal, receipts, current_time
    )

    repository = reader.repository(repo)
    if repository["id"] != repo_policy["repository_id"]:
        raise Problem(f"repository {repo} id {repository['id']} does not match the policy")
    if repository["full_name"] != repo:
        raise Problem(f"repository full_name is {repository['full_name']!r}, expected {repo!r}")
    if repository["default_branch"] != repo_policy["default_branch"]:
        raise Problem("repository default branch does not match the policy")
    if repository["visibility"] != repo_policy["visibility"]:
        raise Problem("repository visibility does not match the policy")
    master_sha = reader.branch(repo, repo_policy["default_branch"])
    if phase == "approval" and not approval["resume"]:
        if master_sha != approval["master_commit"]:
            raise Problem("the repository default branch tip does not equal the approved master commit")
    else:
        if master_sha != approval["commit"]:
            reader.compare_ancestor(repo, approval["commit"], master_sha)

    protection = _validate_branch_protection(
        reader, repo, repo_policy["default_branch"], repo_policy["required_checks"]
    )

    caller_contents = reader.contents(repo, approval["caller"]["path"], approval["commit"])
    if caller_contents["blob_sha"] != approval["caller"]["blob_sha"]:
        raise Problem("approval.caller.blob_sha does not match the workflow file at the exact commit")
    callee = approval["callee"]
    callee_repository = reader.repository(callee["repository"])
    if callee_repository["id"] != callee["repository_id"]:
        raise Problem("the callee workflow repository id does not match the policy")
    if callee_repository["full_name"] != callee["repository"]:
        raise Problem("the callee workflow repository name does not match the policy")
    if callee_repository.get("archived") is True or callee_repository.get("disabled") is True:
        raise Problem("the callee workflow repository is archived or disabled")
    reader.git_commit(callee["repository"], callee["sha"])
    callee_contents = reader.contents(callee["repository"], callee["path"], callee["sha"])
    if callee_contents["blob_sha"] != callee["blob_sha"]:
        raise Problem("the callee workflow file blob OID does not match the approved policy pin")
    build = repo_policy["build"]
    build_repository = reader.repository(build["repository"])
    if build_repository["id"] != build["repository_id"]:
        raise Problem("the build workflow repository id does not match the policy")
    if build_repository["full_name"] != build["repository"]:
        raise Problem("the build workflow repository name does not match the policy")
    reader.git_commit(build["repository"], build["commit"])
    build_contents = reader.contents(build["repository"], build["path"], build["commit"])
    if build_contents["blob_sha"] != build["blob_sha"]:
        raise Problem("the build workflow file blob OID does not match the approved policy pin")

    tag_names = [item["name"] for item in reader.list_tags(repo)]
    _validate_beta_tags(approval["tag"], tag_names)
    tag_ref = reader.tag_ref(repo, approval["tag"])
    if tag_ref is not None and approval["tag"] not in tag_names:
        raise Problem("the tag ref exists but the tags list does not include it")
    if tag_ref is None and approval["tag"] in tag_names:
        raise Problem("the tags list names the target tag but its ref does not exist")
    tag_authorization: dict[str, Any] | None = None
    tagger_operator = operator
    if phase == "approval":
        if approval["resume"]:
            if tag_ref is None:
                raise Problem(f"resume approval names tag {approval['tag']!r}, but the tag does not exist")
            if tag_authorization_value is None:
                raise Problem("a resume approval requires the original tag authorization record")
            tag_authorization = validate_tag_authorization(
                tag_authorization_value, policy, repo, approval, ledger_value
            )
            tagger_operator = _policy_operator(
                repo_policy, policy, tag_authorization["operator"], "tag authorization"
            )
            tag_evidence = _verify_tag_object(
                reader,
                repo,
                approval["tag"],
                approval["commit"],
                tag_ref,
                tagger_operator,
                _timestamp(tag_authorization["issued_at"], "tag_authorization.issued_at"),
                _timestamp(tag_authorization["expires_at"], "tag_authorization.expires_at"),
                approval["tag_object_sha"],
            )
        else:
            if tag_ref is not None:
                raise Problem(f"tag {approval['tag']!r} already exists; allocate a new patch or approve a resume")
            if tag_authorization_value is not None:
                raise Problem("a new tag approval must not carry a prior tag authorization")
            tag_evidence = {"present": False, "authorized_by": approval["approval_id"]}
    else:
        if tag_ref is None:
            raise Problem(f"tag {approval['tag']!r} does not exist for promotion")
        if approval["resume"]:
            if tag_authorization_value is None:
                raise Problem("a fresh resume approval requires the original tag authorization record")
            tag_authorization = validate_tag_authorization(
                tag_authorization_value, policy, repo, approval, ledger_value
            )
            tagger_operator = _policy_operator(
                repo_policy, policy, tag_authorization["operator"], "tag authorization"
            )
            tag_evidence = _verify_tag_object(
                reader,
                repo,
                approval["tag"],
                approval["commit"],
                tag_ref,
                tagger_operator,
                _timestamp(tag_authorization["issued_at"], "tag_authorization.issued_at"),
                _timestamp(tag_authorization["expires_at"], "tag_authorization.expires_at"),
                approval["tag_object_sha"],
            )
        else:
            if tag_authorization_value is not None:
                raise Problem("a pre-tag approval must not carry a separate tag authorization")
            tag_evidence = _verify_tag_object(
                reader,
                repo,
                approval["tag"],
                approval["commit"],
                tag_ref,
                operator,
                issued_at,
                expires_at,
                None,
            )
    if tag_authorization is not None:
        authorized_tagger = tag_authorization["tagger"]
        actual_tagger = tag_evidence["tagger"]
        if (
            authorized_tagger["name"] != actual_tagger["name"]
            or authorized_tagger["email"].casefold() != actual_tagger["email"].casefold()
        ):
            raise Problem("the annotated tag tagger does not match the original tag authorization")
        tag_evidence["authorization_id"] = tag_authorization["authorization_id"]

    pre_tag_policy_checks = [
        check for check in repo_policy["required_checks"] if "branch" in check
    ]
    publication_policy_checks = [
        check for check in repo_policy["required_checks"] if "tag" in check
    ]
    approval_checks_by_name = {item["name"]: item for item in approval["checks"]}
    verified_pre_tag = _resolve_required_checks(
        reader,
        repo,
        repo_policy["repository_id"],
        approval["commit"],
        approval["tag"],
        pre_tag_policy_checks,
        approval_checks_by_name,
        callee,
        run_actor=repo_policy["run_actor"],
    )
    verified_publication: list[dict[str, Any]] = []
    if phase == "promotion":
        verified_publication = _resolve_required_checks(
            reader,
            repo,
            repo_policy["repository_id"],
            approval["commit"],
            approval["tag"],
            publication_policy_checks,
            None,
            callee,
            publisher=repo_policy["publisher"],
            run_actor=repo_policy["run_actor"],
        )
    branch_checks = [item for item in verified_pre_tag if not item["reusable"]]
    publisher_checks = [item for item in verified_publication if item["reusable"]]
    tokens = list(oidc_tokens or [])
    owner_login = repository["owner"]["login"]
    validated_receipts_by_check_id: dict[int, dict[str, Any]] = {}
    ci_receipt_summaries: list[dict[str, Any]] = []
    for index, value in enumerate(ci_receipt_values):
        try:
            receipt = validate_ci_authority_receipt(value, policy, repo, current_time)
        except Problem as error:
            raise Problem(f"CI authority receipt[{index}]: {error}") from error
        matches = [
            item
            for item in branch_checks
            if item["check_run_id"] == receipt["check_run_id"]
            and item["name"] == receipt["check_name"]
        ]
        if len(matches) != 1:
            raise Problem(
                f"CI authority receipt[{index}] does not match a unique current required pre-tag branch check"
            )
        check_item = matches[0]
        _bind_ci_authority_receipt(receipt, check_item, policy, repo, repository, approval)
        if receipt["check_run_id"] in validated_receipts_by_check_id:
            raise Problem(
                f"CI authority receipt for check run {receipt['check_run_id']} is duplicated"
            )
        validated_receipts_by_check_id[receipt["check_run_id"]] = receipt
        ci_receipt_summaries.append(
            {
                "receipt_id": receipt["receipt_id"],
                "receipt_digest": receipt["receipt_digest"],
                "authority_id": receipt["authority_id"],
                "policy_digest": receipt["policy_digest"],
                "check_name": receipt["check_name"],
                "check_run_id": receipt["check_run_id"],
                "check_suite_id": receipt["check_suite_id"],
                "job_id": receipt["job_id"],
                "run_id": receipt["run_id"],
                "run_attempt": receipt["run_attempt"],
                "verified_at": receipt["verified_at"],
            }
        )

    token_branch_checks = [
        item for item in branch_checks if item["check_run_id"] not in validated_receipts_by_check_id
    ]
    token_checks = token_branch_checks + publisher_checks
    pre_tag_evidence: list[dict[str, Any]] = []
    callee_evidence: list[dict[str, Any]] = []
    token_records: list[tuple[str, str, dict[str, Any], dict[str, Any] | None]] = []
    if tokens:
        if jwks is None:
            if jwks_transport is None:
                jwks_transport = HttpTransport("https://token.actions.githubusercontent.com")
            jwks = fetch_jwks(OIDC_JWKS_URI, jwks_transport)
        branch_results: list[dict[str, Any]] = []
        callee_results: list[dict[str, Any]] = []
        seen_check_ids: set[int] = set()
        for token in tokens:
            try:
                check_run_id = _peek_oidc_claim_int(token, "check_run_id")
            except Problem as error:
                raise Problem(f"the OIDC token cannot be matched to a required check: {error}") from error
            branch_matches = [item for item in branch_checks if item["check_run_id"] == check_run_id]
            publisher_matches = [item for item in publisher_checks if item["check_run_id"] == check_run_id]
            if len(branch_matches) + len(publisher_matches) != 1:
                raise Problem("the OIDC token check_run_id does not match a required check in this phase")
            if check_run_id in seen_check_ids:
                raise Problem(f"the OIDC token for check run {check_run_id} is duplicated")
            if check_run_id in validated_receipts_by_check_id:
                raise Problem(
                    f"check run {check_run_id} has both OIDC token and CI authority receipt evidence"
                )
            seen_check_ids.add(check_run_id)
            check_item = (branch_matches or publisher_matches)[0]
            if branch_matches:
                result = _verify_branch_oidc_for_check(
                    token, jwks, policy, repo, repo_policy, repository, check_item, current_time
                )
                token_records.append((token, "branch", check_item, None))
                branch_results.append(result)
            else:
                expected_publisher = {
                    "issuer": policy["oidc"]["issuer"],
                    "audience": policy["oidc"]["audience"],
                    "max_token_age_seconds": policy["oidc"]["max_token_age_seconds"],
                    "repository": repo,
                    "repository_id": repo_policy["repository_id"],
                    "owner_login": owner_login,
                    "owner_id": repository["owner"]["id"],
                    "tag": approval["tag"],
                    "commit": approval["commit"],
                    "workflow_ref": f"{repo}/{approval['caller']['path']}@refs/tags/{approval['tag']}",
                    "job_workflow_ref": f"{callee['repository']}/{callee['path']}@{callee['sha']}",
                    "callee_sha": callee["sha"],
                    "environment": approval["environment"],
                    "runner_environment": repo_policy["publisher"]["runner_environment"],
                    "actor_login": repo_policy["run_actor"]["login"],
                    "actor_id": repo_policy["run_actor"]["id"],
                    "run_id": check_item["run_id"],
                    "run_attempt": check_item["run_attempt"],
                    "check_run_id": check_item["check_run_id"],
                }
                result = verify_oidc_token(token, jwks, expected_publisher, current_time)
                token_records.append((token, "publisher", check_item, expected_publisher))
                result["check_name"] = check_item["name"]
                result["evidence_kind"] = "publisher_callee"
                callee_results.append(result)
        branch_by_id = {item["check_run_id"]: item for item in branch_results}
        callee_by_id = {item["check_run_id"]: item for item in callee_results}
        for check_item in token_branch_checks:
            if check_item["check_run_id"] not in branch_by_id:
                raise Problem(
                    f"pre-tag check {check_item['name']!r} has no verified branch-ref OIDC evidence or trusted CI authority receipt"
                )
        for check_item in publisher_checks:
            if check_item["check_run_id"] not in callee_by_id:
                raise Problem(
                    f"required reusable check {check_item['name']!r} has no unique verified OIDC callee evidence"
                )
        required_check_ids = {item["check_run_id"] for item in token_checks}
        if seen_check_ids != required_check_ids:
            raise Problem("OIDC evidence covers an unexpected check run")
        callee_evidence = sorted(callee_results, key=lambda item: item["check_run_id"])
    else:
        for check_item in token_branch_checks:
            raise Problem(
                f"pre-tag check {check_item['name']!r} has no verified branch-ref OIDC evidence or trusted CI authority receipt"
            )
        for check_item in publisher_checks:
            raise Problem(
                f"required reusable check {check_item['name']!r} has no unique verified OIDC callee evidence"
            )
    for check_item in branch_checks:
        receipt = validated_receipts_by_check_id.get(check_item["check_run_id"])
        if receipt is None:
            continue
        claims = receipt["oidc_claims"]
        entry = {field: claims[field] for field in BRANCH_RECEIPT_OIDC_FIELDS if field in claims}
        entry.update(
            {
                "check_name": receipt["check_name"],
                "evidence_source": "ci_authority_receipt",
                "receipt_id": receipt["receipt_id"],
                "receipt_digest": receipt["receipt_digest"],
                "authority_id": receipt["authority_id"],
            }
        )
        pre_tag_evidence.append(entry)
    if tokens:
        pre_tag_evidence.extend(branch_results)
    pre_tag_evidence = sorted(pre_tag_evidence, key=lambda item: item["check_run_id"])
    verified_checks = sorted(
        verified_pre_tag + verified_publication, key=lambda item: item["name"]
    )

    # Final time-sensitive pass at decision completion after every GitHub/JWKS read, with no new network access.
    completed_time = decision_clock.sample()
    _validate_approval_window(approval, repo_policy, completed_time)
    operator = _check_approval_operator(repo_policy, policy, approval, completed_time)
    seal = validate_seal(seal_value, policy, repo, approval, completed_time)
    receipts = validate_receipts(receipts_value, policy, repo, approval, completed_time)
    attestation = validate_family_attestation(
        attestation_value, policy, repo, approval, seal, receipts, completed_time
    )
    for index, value in enumerate(ci_receipt_values):
        try:
            validate_ci_authority_receipt(value, policy, repo, completed_time)
        except Problem as error:
            raise Problem(f"CI authority receipt[{index}]: {error}") from error
    if tokens:
        if jwks is None:
            raise Problem("OIDC JWKS evidence is unavailable for final validation")
        for token, kind, check_item, expected_publisher in token_records:
            if kind == "branch":
                _verify_branch_oidc_for_check(
                    token, jwks, policy, repo, repo_policy, repository, check_item, completed_time
                )
            else:
                assert expected_publisher is not None
                verify_oidc_token(token, jwks, expected_publisher, completed_time)
    current_time = completed_time

    receipt_binding = {
        entry["repository"].casefold(): entry["receipt_digest"]
        for entry in approval["receipt_digests"]
    }
    current_approval_digest = approval_digest(approval)
    original_approval_digest_value = (
        approval["original_approval_digest"]
        if approval["resume"]
        else current_approval_digest
    )
    if tag_evidence.get("present") is False:
        tagger_identity = _selected_operator_tagger(operator, "operator")
    else:
        tagger_identity = {
            "name": tag_evidence["tagger"]["name"],
            "email": tag_evidence["tagger"]["email"],
        }
    run_actor_identity = {
        "id": repo_policy["run_actor"]["id"],
        "login": repo_policy["run_actor"]["login"],
    }
    publisher_identity = {
        "id": repo_policy["publisher"]["id"],
        "login": repo_policy["publisher"]["login"],
    }
    evidence = {
        "schema": DECISION_SCHEMA,
        "kind": "release_authority_decision",
        "phase": phase,
        "repository": repo,
        "repository_id": repo_policy["repository_id"],
        "default_branch": repo_policy["default_branch"],
        "master_commit": approval["master_commit"],
        "commit": approval["commit"],
        "version": approval["version"],
        "profile": approval["profile"],
        "resume": approval["resume"],
        "original_approval_digest": original_approval_digest_value,
        "current_approval_digest": current_approval_digest,
        "policy_digest": approval["policy_digest"],
        "expires_at": approval["expires_at"],
        "default_tip": approval["master_commit"],
        "tagger": tagger_identity,
        "run_actor": run_actor_identity,
        "publisher": publisher_identity,
        "operator": {"login": operator["login"], "id": operator["id"], "role": operator["role"]},
        "approval": {
            "approval_id": approval["approval_id"],
            "issued_at": approval["issued_at"],
            "expires_at": approval["expires_at"],
            "bundle_digest": seal["bundle_digest"],
            "release_manifest_sha256": approval["release_manifest_sha256"],
            "seal_record_digest": approval["seal_record_digest"],
            "family_attestation_digest": approval["family_attestation_digest"],
            "policy_digest": approval["policy_digest"],
            "approval_digest": approval_digest(approval),
            "dependencies": [
                {
                    "repository": lock["repository"],
                    "tag": lock["tag"],
                    "version": lock["version"],
                    "commit": lock["commit"],
                    "release_manifest_sha256": lock["release_manifest_sha256"],
                    "receipt_digest": receipt_binding.get(lock["repository"].casefold()),
                }
                for lock in approval["dependencies"]
            ],
        },
        "tag_authorization": (
            None
            if tag_authorization is None
            else {
                "authorization_id": tag_authorization["authorization_id"],
                "operator": tag_authorization["operator"],
                "issued_at": tag_authorization["issued_at"],
                "expires_at": tag_authorization["expires_at"],
                "tag_object_sha": tag_authorization["tag_object_sha"],
                "ledger_patch": tag_authorization["ledger_patch"],
                "original_approval_digest": tag_authorization["original_approval_digest"],
            }
        ),
        "caller": {
            "repository": repo,
            "path": approval["caller"]["path"],
            "blob_sha": caller_contents["blob_sha"],
            "workflow_ref": f"{repo}/{approval['caller']['path']}@refs/tags/{approval['tag']}",
        },
        "callee": {
            "repository": callee["repository"],
            "repository_id": callee["repository_id"],
            "path": callee["path"],
            "sha": callee["sha"],
            "blob_sha": callee_contents["blob_sha"],
            "workflow_ref": f"{callee['repository']}/{callee['path']}@{callee['sha']}",
        },
        "build": {
            "repository": build["repository"],
            "repository_id": build["repository_id"],
            "path": build["path"],
            "commit": build["commit"],
            "blob_sha": build_contents["blob_sha"],
            "workflow_ref": f"{build['repository']}/{build['path']}@{build['commit']}",
        },
        "tag": tag_evidence,
        "pre_tag_checks": verified_pre_tag,
        "pre_tag_ref_evidence": pre_tag_evidence,
        "ci_authority_receipts": sorted(
            ci_receipt_summaries, key=lambda item: (item["check_name"], item["check_run_id"])
        ),
        "publication_checks": verified_publication,
        "checks": verified_checks,
        "callee_evidence": callee_evidence,
        "seal": {
            "bundle_digest": seal["bundle_digest"],
            "release_manifest_sha256": seal["release_manifest_sha256"],
            "signing_disposition": seal["signing"]["disposition"],
            "signature": seal["signing"]["signature"],
            "workflow": seal["workflow"],
        },
        "family_attestation": {
            "attestation_id": attestation["attestation_id"],
            "attestation_digest": attestation["attestation_digest"],
            "evidence_digest": attestation["evidence_digest"],
            "expires_at": attestation["expires_at"],
        },
        "upstream_receipts": sorted(
            [
                {
                    "repository": receipt["repository"],
                    "tag": receipt["tag"],
                    "version": receipt["version"],
                    "commit": receipt["commit"],
                    "profile": receipt["profile"],
                    "tag_object": receipt["tag_object"],
                    "manifest_sha256": receipt["manifest_sha256"],
                    "bundle_digest": receipt["bundle_digest"],
                    "state": receipt["state"],
                    "verified_at": receipt["verified_at"],
                    "verifier": receipt["verifier"],
                    "digest": digest_json(receipt),
                }
                for receipt in receipts
            ],
            key=lambda item: (item["repository"], item["tag"]),
        ),
        "branch_protection": protection,
        "decided_at": _format_timestamp(current_time),
    }
    evidence["decision_digest"] = digest_json(evidence)
    validate_decision(evidence, policy=policy, approval=approval)
    return evidence


def _peek_oidc_claim_int(token: str, claim: str) -> int:
    """Read a routing claim only; the full token is verified through PyJWT before any decision."""
    if not isinstance(token, str) or not token:
        raise Problem("the OIDC token is not a compact JWT")
    try:
        payload = jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except jwt.PyJWTError as error:
        raise Problem("the OIDC token is not a compact JWT") from error
    if not isinstance(payload, dict):
        raise Problem("the OIDC JWT payload is not an object")
    return _claim_positive_int(payload, claim)


# ---------------------------------------------------------------------------------------------------------------
# Safe on-demand callee proof for a real reusable workflow run
# ---------------------------------------------------------------------------------------------------------------


def prove_callee(
    reader: GitHubReader,
    repo: str,
    run_id: int,
    *,
    check_run_id: int | None = None,
    token: str | None = None,
    audience: str | None = None,
    jwks: dict[str, Any] | None = None,
    jwks_transport: Transport | None = None,
    now: datetime | Callable[[], datetime] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Read one real workflow run on demand and report caller and callee evidence without writes."""
    _repo(repo, "repository")
    _int(run_id, "run_id", minimum=1)
    if check_run_id is not None:
        _int(check_run_id, "check_run_id", minimum=1)
    decision_clock = _resolve_clock(now, clock)
    current_time = decision_clock.sample()
    repository = reader.repository(repo)
    run = reader.workflow_run(repo, run_id)
    attempt = run["run_attempt"]
    jobs = reader.run_attempt_jobs(repo, run_id, attempt)
    selected_jobs = jobs
    if check_run_id is not None:
        expected_path = f"/repos/{repo}/check-runs/{check_run_id}"
        selected_jobs = [job for job in jobs if reader._url_is_api_path(job["check_run_url"], expected_path)]
        if len(selected_jobs) != 1:
            raise Problem(f"check run {check_run_id} is not a unique job in run {run_id} attempt {attempt}")
        job = selected_jobs[0]
        active = job["status"] == "in_progress" and job.get("conclusion") is None
        completed_success = job["status"] == "completed" and job["conclusion"] == "success"
        if job["name"] is None or not (active or completed_success):
            raise Problem(f"check run {check_run_id} is not an active in-progress or successful completed job")
    referenced = run.get("referenced_workflows")
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "kind": "callee_proof",
        "repository": repo,
        "repository_id": repository["id"],
        "run_id": run_id,
        "run_attempt": attempt,
        "run_path": run["path"],
        "run_head_sha": run["head_sha"],
        "run_event": run["event"],
        "run_status": run["status"],
        "run_conclusion": run.get("conclusion"),
        "run_head_branch": run.get("head_branch"),
        "jobs": [
            {
                "id": job["id"],
                "name": job["name"],
                "status": job["status"],
                "conclusion": job.get("conclusion"),
                "check_run_url": job["check_run_url"],
                "workflow_name": job.get("workflow_name"),
            }
            for job in selected_jobs
        ],
        "referenced_workflows": referenced or [],
        "caller": {
            "path": run["path"],
            "sha": run["head_sha"],
            "event": run["event"],
            "head_branch": run.get("head_branch"),
        },
        "oidc_claims": None,
    }
    if token is not None:
        if check_run_id is None:
            raise Problem("an OIDC token needs a check_run_id to bind the callee job")
        if jwks is None:
            if jwks_transport is None:
                jwks_transport = HttpTransport("https://token.actions.githubusercontent.com")
            jwks = fetch_jwks(OIDC_JWKS_URI, jwks_transport)
        completed_time = decision_clock.sample()
        current_time = completed_time
        owner_login = repository["owner"]["login"]
        expected_audience = audience or f"https://github.com/{owner_login}"
        # Verify signature, issuer, audience, lifetime and repository binding, then cross-check run facts.
        claims_expected = {
            "audience": expected_audience,
            "max_token_age_seconds": 3600,
            "repository": repo,
            "repository_id": repository["id"],
            "owner_login": owner_login,
            "owner_id": repository["owner"]["id"],
            "tag": "",
            "commit": run["head_sha"],
            "workflow_ref": "",
            "job_workflow_ref": "",
            "callee_sha": "",
            "environment": "",
            "runner_environment": "",
            "actor_login": "",
            "actor_id": 0,
            "run_id": run_id,
            "run_attempt": attempt,
            "check_run_id": check_run_id,
        }
        # A proof token is checked against the run facts rather than a policy expectation. Verify the signature and
        # the run-bound claims with a dedicated local helper so no policy or operator value is trusted from the token.
        proof_claims = _verify_proof_oidc_token(token, jwks, claims_expected, repository, run, selected_jobs[0], current_time)
        if isinstance(referenced, list):
            if not any(
                isinstance(entry, dict)
                and entry.get("path") == proof_claims["job_workflow_ref"]
                and entry.get("sha") == proof_claims["job_workflow_sha"]
                for entry in referenced
            ):
                raise Problem("the OIDC token callee does not match the run referenced_workflows corroboration")
        result["oidc_claims"] = proof_claims
        result["callee"] = {
            "workflow_ref": proof_claims["job_workflow_ref"],
            "job_workflow_sha": proof_claims["job_workflow_sha"],
        }
    if token is None:
        decision_clock.sample()
    result["proof_digest"] = digest_json(result)
    return result


def _verify_proof_oidc_token(
    token: str,
    jwks: dict[str, Any],
    expected: dict[str, Any],
    repository: dict[str, Any],
    run: dict[str, Any],
    job: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    """Verify a proof OIDC token through the same PyJWT path and cross-check it against the run facts."""
    expected_audience = expected["audience"]
    _header, claims = _decode_oidc_token(token, jwks, expected_audience)
    iat, exp = _validate_oidc_times(claims, now, 3600)
    if _claim_string(claims, "repository") != repository["full_name"]:
        raise Problem("the OIDC token repository does not match the run repository")
    if _claim_positive_int(claims, "repository_id") != repository["id"]:
        raise Problem("the OIDC token repository_id does not match the run repository")
    if _claim_string(claims, "repository_owner") != repository["owner"]["login"]:
        raise Problem("the OIDC token repository_owner does not match the repository owner")
    if _claim_positive_int(claims, "repository_owner_id") != repository["owner"]["id"]:
        raise Problem("the OIDC token repository_owner_id does not match the repository owner")
    if _claim_positive_int(claims, "run_id") != run["id"] or _claim_positive_int(claims, "run_attempt") != run["run_attempt"]:
        raise Problem("the OIDC token run_id or run_attempt does not match the workflow run")
    workflow_ref = _claim_string(claims, "workflow_ref")
    workflow_sha = _claim_string(claims, "workflow_sha", OID)
    if workflow_ref.split("@", 1)[0] != f"{repository['full_name']}/{run['path']}":
        raise Problem("the OIDC token caller workflow_ref does not match the run workflow path")
    if workflow_sha != run["head_sha"]:
        raise Problem("the OIDC token workflow_sha does not match the run commit")
    job_workflow_ref = _claim_string(claims, "job_workflow_ref")
    job_workflow_sha = _claim_string(claims, "job_workflow_sha", OID)
    if not job_workflow_ref.endswith("@" + job_workflow_sha):
        raise Problem("the OIDC token job_workflow_ref is not pinned to job_workflow_sha")
    if _claim_positive_int(claims, "check_run_id") != expected["check_run_id"]:
        raise Problem("the OIDC token check_run_id does not match the job")
    if "run_id" in job and job["run_id"] != run["id"]:
        raise Problem("the job does not belong to the run")
    if job["head_sha"] != run["head_sha"]:
        raise Problem("the job head_sha does not match the run commit")
    active = job["status"] == "in_progress" and job.get("conclusion") is None
    completed_success = job["status"] == "completed" and job["conclusion"] == "success"
    if not (active or completed_success):
        raise Problem("the job is not an active in-progress or successful completed job")
    return {
        "issuer": OIDC_ISSUER,
        "audience": expected_audience,
        "subject": _claim_string(claims, "sub"),
        "jti": _claim_string(claims, "jti"),
        "issued_at": datetime.fromtimestamp(iat, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "actor": _claim_string(claims, "actor"),
        "actor_id": _claim_positive_int(claims, "actor_id"),
        "repository": _claim_string(claims, "repository"),
        "repository_id": repository["id"],
        "repository_owner": _claim_string(claims, "repository_owner"),
        "repository_owner_id": repository["owner"]["id"],
        "event_name": _claim_string(claims, "event_name"),
        "ref": _claim_string(claims, "ref"),
        "ref_type": _claim_string(claims, "ref_type"),
        "sha": _claim_string(claims, "sha", OID),
        "workflow_ref": workflow_ref,
        "workflow_sha": workflow_sha,
        "job_workflow_ref": job_workflow_ref,
        "job_workflow_sha": job_workflow_sha,
        "environment": _claim_string(claims, "environment"),
        "runner_environment": _claim_string(claims, "runner_environment"),
        "run_id": run["id"],
        "run_attempt": run["run_attempt"],
        "check_run_id": expected["check_run_id"],
    }


# ---------------------------------------------------------------------------------------------------------------
# CI evidence reconciliation hook
# ---------------------------------------------------------------------------------------------------------------


def verify_branch_ci_checks(
    policy_value: Any,
    repo: str,
    commit: str,
    reader: GitHubReader,
    *,
    ci_authority_receipts: list[Any] | None = None,
    approval_value: Any = None,
    now: datetime | Callable[[], datetime] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Resolve current pre-tag branch checks and bind signed CI authority receipts.

    This is the narrow #32 hook used by scripts/release_ci_bridge.py. It reuses the same policy, revocation,
    approval, branch protection and check-resolution path as verify() without importing the bridge, staging OIDC
    tokens, validating any #31 document or performing writes. Every required pre-tag branch check must have exactly
    one successful current-attempt job and exactly one bound signed receipt. The observation it returns is input to
    the bridge and issue #33 orchestration; it is not by itself a promotion authorisation.
    """
    decision_clock = _resolve_clock(now, clock)
    current_time = decision_clock.sample()
    policy = validate_policy(policy_value)
    _repo(repo, "repository")
    _oid(commit, "commit")
    if repo not in policy["repositories"]:
        raise Problem(f"policy has no repository entry for {repo!r}")
    repo_policy = policy["repositories"][repo]
    _check_policy_revocations(
        policy,
        repo,
        branch_commit=commit,
        callee_sha=repo_policy["publisher"]["callee"]["sha"],
        build_commit=repo_policy["build"]["commit"],
    )

    approval: dict[str, Any] | None = None
    approval_checks: dict[str, dict[str, Any]] | None = None
    if approval_value is not None:
        approval = validate_approval(approval_value, policy, repo)
        if approval["commit"] != commit:
            raise Problem("the release approval commit does not match the branch CI commit")
        _validate_approval_window(approval, repo_policy, current_time)
        _check_approval_operator(repo_policy, policy, approval, current_time)
        approval_checks = {item["name"]: item for item in approval["checks"]}
    elif approval_value is None:
        approval = None

    repository = reader.repository(repo)
    if repository["id"] != repo_policy["repository_id"]:
        raise Problem(f"repository {repo} id {repository['id']} does not match the policy")
    if repository["full_name"] != repo:
        raise Problem(f"repository full_name is {repository['full_name']!r}, expected {repo!r}")
    if repository["default_branch"] != repo_policy["default_branch"]:
        raise Problem("repository default branch does not match the policy")
    if repository["visibility"] != repo_policy["visibility"]:
        raise Problem("repository visibility does not match the policy")
    protection = _validate_branch_protection(
        reader, repo, repo_policy["default_branch"], repo_policy["required_checks"]
    )
    pre_tag_policy_checks = [
        check for check in repo_policy["required_checks"] if "branch" in check
    ]
    if not pre_tag_policy_checks:
        raise Problem("policy has no pre-tag branch checks to reconcile")
    verified = _resolve_required_checks(
        reader,
        repo,
        repo_policy["repository_id"],
        commit,
        approval["tag"] if approval is not None else "",
        pre_tag_policy_checks,
        approval_checks,
        repo_policy["publisher"]["callee"],
        run_actor=repo_policy["run_actor"],
    )
    branch_checks = [item for item in verified if not item["reusable"] and "branch" in item]
    if len(branch_checks) != len(pre_tag_policy_checks):
        raise Problem("resolved pre-tag branch check set does not match the policy branch checks")

    # Final time-sensitive pass after every GitHub read, with no new network access.
    completed_time = decision_clock.sample()
    if approval is not None:
        _validate_approval_window(approval, repo_policy, completed_time)
        _check_approval_operator(repo_policy, policy, approval, completed_time)
    current_time = completed_time
    receipts = list(ci_authority_receipts or [])
    if not receipts:
        raise Problem("CI evidence reconciliation requires authenticated branch job receipts")
    validated: list[dict[str, Any]] = []
    bound_check_ids: set[int] = set()
    for index, value in enumerate(receipts):
        try:
            receipt = validate_ci_authority_receipt(value, policy, repo, current_time)
        except Problem as error:
            raise Problem(f"CI authority receipt[{index}]: {error}") from error
        matches = [
            item
            for item in branch_checks
            if item["check_run_id"] == receipt["check_run_id"]
            and item["name"] == receipt["check_name"]
        ]
        if len(matches) != 1:
            raise Problem(
                f"CI authority receipt[{index}] does not match a unique current required pre-tag branch check"
            )
        check_item = matches[0]
        # _bind_ci_authority_receipt reads only approval["commit"] from its approval argument. The verification
        # phase has no approval record, so bind the receipt to the exact independently approved commit.
        binding = approval if approval is not None else {"commit": commit}
        _bind_ci_authority_receipt(receipt, check_item, policy, repo, repository, binding)
        if receipt["check_run_id"] in bound_check_ids:
            raise Problem(f"CI authority receipt for check run {receipt['check_run_id']} is duplicated")
        bound_check_ids.add(receipt["check_run_id"])
        validated.append(receipt)
    missing = sorted(
        item["name"] for item in branch_checks if item["check_run_id"] not in bound_check_ids
    )
    if missing:
        raise Problem(f"CI authority receipts are missing required branch checks: {', '.join(missing)}")
    if len(validated) != len(branch_checks):
        raise Problem("CI authority receipts do not cover the exact current pre-tag branch check set")
    return {
        "policy_digest": digest_json(policy),
        "repository": {
            "id": repository["id"],
            "full_name": repository["full_name"],
            "owner": {
                "login": repository["owner"]["login"],
                "id": repository["owner"]["id"],
            },
        },
        "default_branch": repo_policy["default_branch"],
        "commit": commit,
        "branch_protection": protection,
        "branch_checks": branch_checks,
        "ci_authority_receipts": sorted(
            validated, key=lambda item: (item["check_name"], item["check_run_id"])
        ),
        "approval": approval,
        "decided_at": _format_timestamp(current_time),
    }


# ---------------------------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------------------------


def _read_text(path: str, where: str) -> str:
    if path == "-":
        return sys.stdin.read()
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as error:
        raise Problem(f"{where} cannot be read: {error}") from error


def _token_from_env(name: str) -> str | None:
    import os

    value = os.environ.get(name, "")
    if not value:
        return None
    return value


def _load_ci_receipt_file(path: str) -> list[Any]:
    value = load_json_file(Path(path), "CI authority receipt")
    if isinstance(value, list):
        return value
    if not isinstance(value, dict):
        raise Problem("CI authority receipt file must contain an object or list")
    if value.get("kind") == CI_AUTHORITY_RECEIPT_BUNDLE_KIND:
        bundle = _dict(
            value,
            "CI authority receipt bundle",
            ("schema", "kind", "receipts"),
            ("schema", "kind", "receipts"),
        )
        if bundle["schema"] != SCHEMA:
            raise Problem(f"CI authority receipt bundle.schema must be {SCHEMA}")
        return _list(bundle["receipts"], "CI authority receipt bundle.receipts")
    return [value]


def _write_new_json(path: str, value: Any) -> None:
    try:
        with Path(path).open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    except OSError as error:
        raise Problem(f"the CI authority receipt output cannot be written: {error}") from error


def _cmd_verify(
    args: argparse.Namespace,
    *,
    api_transport: Transport | None = None,
    oidc_transport: Transport | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    policy = load_json_file(Path(args.policy), "policy")
    approval = load_json_file(Path(args.approval), "approval")
    seal = load_json_file(Path(args.seal), "seal")
    attestation = load_json_file(Path(args.attestation), "family attestation")
    receipts = load_json_file(Path(args.receipts), "receipts") if args.receipts else []
    tag_authorization = (
        load_json_file(Path(args.tag_authorization), "tag authorization")
        if args.tag_authorization
        else None
    )
    ledger = load_json_file(Path(args.ledger), "ledger") if args.ledger else None
    token = _token_from_env(args.token_env)
    if api_transport is None:
        api_transport = HttpTransport(args.api_url, token=token)
    reader = GitHubReader(api_transport, args.api_url)
    tokens = []
    for path in args.oidc_token_file or []:
        tokens.append(_read_text(path, "OIDC token file").strip())
    ci_receipts: list[Any] = []
    for path in args.ci_receipt_file or []:
        ci_receipts.extend(_load_ci_receipt_file(path))
    return verify(
        policy,
        approval,
        seal,
        attestation,
        receipts,
        reader,
        phase=args.phase,
        tag_authorization_value=tag_authorization,
        ledger_value=ledger,
        oidc_tokens=tokens,
        ci_authority_receipts=ci_receipts,
        jwks_transport=oidc_transport,
        clock=clock,
    )


def _cmd_stage_ci_receipts(
    args: argparse.Namespace,
    *,
    api_transport: Transport | None = None,
    oidc_transport: Transport | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    policy = load_json_file(Path(args.policy), "policy")
    token = _token_from_env(args.token_env)
    if api_transport is None:
        api_transport = HttpTransport(args.api_url, token=token)
    reader = GitHubReader(api_transport, args.api_url)
    tokens = []
    for path in args.oidc_token_file or []:
        tokens.append(_read_text(path, "OIDC token file").strip())
    signing_key = _read_text(args.signing_key_file, "CI authority signing key file")
    receipts = stage_ci_authority_receipts(
        policy,
        args.repository,
        args.commit,
        reader,
        oidc_tokens=tokens,
        signing_key=signing_key,
        authority_id=args.authority_id,
        jwks_transport=oidc_transport,
        clock=clock,
    )
    result = {
        "schema": SCHEMA,
        "kind": CI_AUTHORITY_RECEIPT_BUNDLE_KIND,
        "receipts": receipts,
    }
    if args.out:
        _write_new_json(args.out, result)
    return result


def _cmd_prove_callee(
    args: argparse.Namespace,
    *,
    api_transport: Transport | None = None,
    oidc_transport: Transport | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    token = _token_from_env(args.token_env)
    if api_transport is None:
        api_transport = HttpTransport(args.api_url, token=token)
    reader = GitHubReader(api_transport, args.api_url)
    oidc_token = _read_text(args.token_file, "OIDC token file").strip() if args.token_file else None
    return prove_callee(
        reader,
        args.repo,
        args.run_id,
        check_run_id=args.check_run_id,
        token=oidc_token,
        audience=args.audience,
        jwks_transport=oidc_transport,
        clock=clock,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    verify_parser = sub.add_parser("verify", help="verify an approval at the approval or promotion phase")
    verify_parser.add_argument("--policy", required=True)
    verify_parser.add_argument("--approval", required=True)
    verify_parser.add_argument("--seal", required=True)
    verify_parser.add_argument("--attestation", required=True)
    verify_parser.add_argument("--receipts", default="")
    verify_parser.add_argument("--tag-authorization", default="")
    verify_parser.add_argument("--ledger", default="")
    verify_parser.add_argument("--phase", choices=("approval", "promotion"), default="promotion")
    verify_parser.add_argument("--oidc-token-file", action="append", default=[])
    verify_parser.add_argument(
        "--ci-receipt-file",
        "--ci-authority-receipt-file",
        dest="ci_receipt_file",
        action="append",
        default=[],
    )
    verify_parser.add_argument("--api-url", default=DEFAULT_API_URL)
    verify_parser.add_argument("--token-env", default="GITHUB_TOKEN")

    stage_parser = sub.add_parser(
        "stage-ci-receipt",
        aliases=["stage-ci-receipts"],
        help="verify fresh pre-tag full-ref OIDC tokens and stage durable signed CI authority receipts",
    )
    stage_parser.add_argument("--policy", required=True)
    stage_parser.add_argument("--repository", "--repo", dest="repository", required=True)
    stage_parser.add_argument("--commit", required=True)
    stage_parser.add_argument("--authority-id", required=True)
    stage_parser.add_argument("--signing-key-file", required=True)
    stage_parser.add_argument("--oidc-token-file", action="append", required=True)
    stage_parser.add_argument("--out", default="")
    stage_parser.add_argument("--api-url", default=DEFAULT_API_URL)
    stage_parser.add_argument("--token-env", default="GITHUB_TOKEN")

    proof_parser = sub.add_parser(
        "prove-callee",
        help="on demand GET-only proof of caller and callee identity for a real workflow run",
    )
    proof_parser.add_argument("--repo", required=True)
    proof_parser.add_argument("--run-id", type=int, required=True)
    proof_parser.add_argument("--check-run-id", type=int, default=None)
    proof_parser.add_argument("--token-file", default="", help="GitHub Actions OIDC JWT file, or - for stdin")
    proof_parser.add_argument("--audience", default="")
    proof_parser.add_argument("--api-url", default=DEFAULT_API_URL)
    proof_parser.add_argument("--token-env", default="GITHUB_TOKEN")
    return parser


def main(
    argv: list[str] | None = None,
    *,
    api_transport: Transport | None = None,
    oidc_transport: Transport | None = None,
    clock: Callable[[], datetime] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            result = _cmd_verify(
                args, api_transport=api_transport, oidc_transport=oidc_transport, clock=clock
            )
        elif args.command in ("stage-ci-receipt", "stage-ci-receipts"):
            result = _cmd_stage_ci_receipts(
                args,
                api_transport=api_transport,
                oidc_transport=oidc_transport,
                clock=clock,
            )
        else:
            result = _cmd_prove_callee(
                args,
                api_transport=api_transport,
                oidc_transport=oidc_transport,
                clock=clock,
            )
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    except Problem as error:
        print(f"release authority: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

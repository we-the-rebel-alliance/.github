#!/usr/bin/env python3
"""Recoverable remote release promotion, durable per-repository locking and append-only transitions.

Issue #33 promotes one sealed candidate for an approved beta tag. It uses the shared validators and ledger from
``scripts/release_protocol.py`` and keeps the publication gates in that module untouched. The production GitHub API
client takes an injected HTTP transport, so tests exercise the real client over synthetic in-memory HTTP without a
network call.

The module deliberately leaves two joins to the separate protected gates:

* ``#31`` supplies the sealed ``sealed-bundle.v1`` document, the exact immutable bundle bytes and a detached signature
  verifier (or the reviewed exception carried by the bundle).
* ``#32`` supplies an ``AuthorityVerifier`` that independently verifies the operator, approval, exact checks, trusted
  workflow identity and fresh signing policy at each promotion phase.

No caller-provided JSON is accepted as proof of identity, approval or policy. The promotion path is not wired into a
release-triggering workflow while the shared publication gates remain incomplete.
"""

from __future__ import annotations

import copy
import datetime
import fcntl
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Protocol, Sequence

try:
    import release_protocol as protocol
except ImportError:  # pragma: no cover - direct script execution from another directory
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import release_protocol as protocol

TRANSITION_SCHEMA = "release-promotion-transition.v1"
SEQUENCE_FILE = re.compile(r"^([0-9]{20})\.json$")
TIMESTAMP_TEXT = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$"
)
TAGGER_TIMESTAMP_TEXT = TIMESTAMP_TEXT
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
USER_AGENT = "we-the-rebel-alliance-release-promote"

PHASE_TAG = "tag"
PHASE_STAGE = "stage"
PHASE_PUBLISH = "publish"
FIXED_PHASES = (PHASE_TAG, PHASE_STAGE, PHASE_PUBLISH)

AUTHORITY_APPROVAL_FIELDS = frozenset(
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
    )
)
AUTHORITY_APPROVAL_REQUIRED_FIELDS = AUTHORITY_APPROVAL_FIELDS - {"tag_object_sha", "original_approval_digest"}
TAG_AUTHORIZATION_FIELDS = frozenset(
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
    )
)
CALLER_FIELDS = frozenset(("repository", "repository_id", "path", "blob_sha"))
CALLEE_FIELDS = frozenset(("repository", "repository_id", "path", "sha", "blob_sha"))
CHECK_FIELDS = frozenset(
    (
        "name",
        "app_id",
        "app_slug",
        "check_run_id",
        "check_suite_id",
        "run_id",
        "run_attempt",
        "workflow_blob_sha",
    )
)

_UNSET = object()

UNRESOLVED_STATES = tuple(protocol.UNRESOLVED_LEDGER_STATES)
TERMINAL_STATES = ("verified", "quarantined", "abandoned")


class PromotionError(Exception):
    """A promotion rule or remote invariant is not met."""


class ValidationError(PromotionError):
    """A request, ledger or sealed bundle is not valid."""


class StaleRequestError(ValidationError):
    """The caller request does not match the reconciled durable candidate."""


class BundleIntegrityError(ValidationError):
    """The local or downloaded bytes do not match the sealed bundle."""


class AssetIdentityMismatchError(BundleIntegrityError):
    """Recorded asset identities differ from current remote assets before any download."""

    def __init__(self, message: str, mismatches: Mapping[str, dict]) -> None:
        self.mismatches = copy.deepcopy(dict(mismatches))
        super().__init__(message)


class SignatureVerifierUnavailable(ValidationError):
    """A signed bundle needs a configured verifier and none is available."""


class LedgerConflict(PromotionError):
    """An append used a stale ledger revision."""


class LedgerCorrupt(PromotionError):
    """The durable transition ledger is missing, changed or malformed."""


class IdentityError(LedgerCorrupt):
    """The repository identity does not match the durable store."""


class ReconciliationError(PromotionError):
    """Remote beta tags do not reconcile with the ledger."""


class TagDriftError(ReconciliationError):
    """A ledger tag ref was confirmed moved, deleted or changed remotely."""

    def __init__(self, tag: str, reason: str) -> None:
        self.tag = tag
        self.reason = reason
        super().__init__(f"remote tag {tag!r} drifted: {reason}")


class PrerequisiteError(PromotionError):
    """Required upstream receipts do not match the staged dependency locks."""


class AuthorityError(PromotionError):
    """The protected authority verifier refused or returned a mismatched grant."""


class QuarantineError(PromotionError):
    """A remote mismatch quarantined the tag or release."""


class TagSpentError(PromotionError):
    """The tag or patch is spent and cannot be reused or repaired in place."""


class ReceiptError(PromotionError):
    """No verified, unretracted receipt exists for this repository and tag."""


class InterruptedResponse(PromotionError):
    """A remote mutation has an uncertain response that must be reconciled before retrying."""


class UncertainRemoteError(PromotionError):
    """A remote read failed in a way that is neither confirmed drift nor a transient interruption."""


def utc_timestamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_repository_name(repository: Any) -> str:
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise ValidationError("repository must be owner/name with safe ASCII characters")
    owner, name = repository.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise ValidationError("repository contains a traversal segment")
    return repository


def _validate_repository_id(repository_id: Any) -> int:
    if isinstance(repository_id, bool) or not isinstance(repository_id, int) or repository_id < 1:
        raise ValidationError("repository_id must be a positive integer")
    return repository_id


def _validate_tag(tag: Any) -> str:
    try:
        protocol.beta_patch(tag)
    except protocol.Problem as error:
        raise ValidationError(str(error)) from error
    return tag  # type: ignore[return-value]


def _validate_commit(value: Any, label: str) -> str:
    if not isinstance(value, str) or HEX40.fullmatch(value) is None:
        raise ValidationError(f"{label} must be a 40-character lowercase hex OID")
    return value


def _validate_hex64(value: Any, label: str) -> str:
    if not isinstance(value, str) or HEX64.fullmatch(value) is None:
        raise ValidationError(f"{label} must be a 64-character lowercase SHA-256 digest")
    return value


def _parse_timestamp(value: Any, label: str = "timestamp") -> datetime.datetime:
    if not isinstance(value, str) or TIMESTAMP_TEXT.fullmatch(value) is None:
        raise ValidationError(f"{label} must be a UTC timestamp")
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValidationError(f"{label} is not a valid UTC timestamp") from error
    if parsed.tzinfo is None:
        raise ValidationError(f"{label} has no timezone")
    return parsed.astimezone(datetime.timezone.utc)


def _validate_timestamp(value: Any, label: str = "timestamp") -> str:
    _parse_timestamp(value, label)
    return value


def _timestamp_value(value: str) -> datetime.datetime:
    return _parse_timestamp(value)


def _tag_tagger_timestamp(value: Any, label: str = "tagger date") -> datetime.datetime:
    if not isinstance(value, str) or TAGGER_TIMESTAMP_TEXT.fullmatch(value) is None:
        raise ValidationError(f"{label} must be a UTC timestamp")
    return _parse_timestamp(value, label)


class _MonotonicClock:
    """Promotion clock wrapper that preserves fractional seconds and rejects backwards time."""

    def __init__(self, source: Callable[[], Any]) -> None:
        if not callable(source):
            raise ValidationError("clock must be callable")
        self._source = source
        self._last: datetime.datetime | None = None

    def __call__(self) -> str:
        value = self._source()
        if isinstance(value, datetime.datetime):
            if value.tzinfo is None:
                raise ValidationError("clock must be timezone aware")
            normalized = value.astimezone(datetime.timezone.utc)
            if normalized.microsecond:
                text = normalized.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            else:
                text = normalized.strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            text = _validate_timestamp(value, "clock")
        parsed = _parse_timestamp(text, "clock")
        if self._last is not None and parsed < self._last:
            raise ValidationError("clock moved backwards")
        self._last = parsed
        return text


def _validate_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise ValidationError(f"{label} must be sha256:<64 lowercase hex characters>")
    return value


def _validate_identifier(value: Any, label: str) -> str:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise ValidationError(f"{label} is not a valid identifier")
    return value


def _authority_canonical(value: Any) -> bytes:
    """Canonical JSON used by the #32 authority gate for approvals and decisions."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValidationError("value cannot be canonicalised as JSON") from error


def _authority_digest_json(value: Any) -> str:
    return "sha256:" + _sha256(_authority_canonical(value))


def _authority_approval_digest(value: Any) -> str:
    if not isinstance(value, dict):
        raise ValidationError("authority approval record must be a JSON object")
    return _sha256(_authority_canonical(value))


# Compatibility name used by older internal callers: the exact #32 canonical approval digest.
def _approval_payload_digest(payload: Mapping[str, Any]) -> str:
    return _authority_approval_digest(dict(payload))


def _timestamp_date(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        _parse_timestamp(value, "timestamp")
    except ValidationError:
        return None
    date_text = value[:10]
    try:
        datetime.date.fromisoformat(date_text)
    except ValueError:
        return None
    return date_text


def _validate_date_text(value: Any) -> str | None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return None
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return None
    return value


def _validate_text(value: Any, label: str, *, maximum: int | None = None, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} must be a non-empty string")
    if maximum is not None and len(value) > maximum:
        raise ValidationError(f"{label} is too long")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise ValidationError(f"{label} is malformed")
    return value


def _validate_positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{label} must be a positive integer")
    return value


def _validate_approval_caller(value: Any, label: str) -> dict:
    if not isinstance(value, dict) or set(value) != CALLER_FIELDS:
        raise ValidationError(f"{label} is malformed")
    _validate_repository_name(value.get("repository"))
    _validate_positive_int(value.get("repository_id"), f"{label}.repository_id")
    _validate_text(value.get("path"), f"{label}.path", maximum=255)
    _validate_commit(value.get("blob_sha"), f"{label}.blob_sha")
    return copy.deepcopy(value)


def _validate_approval_callee(value: Any, label: str) -> dict:
    if not isinstance(value, dict) or set(value) != CALLEE_FIELDS:
        raise ValidationError(f"{label} is malformed")
    _validate_repository_name(value.get("repository"))
    _validate_positive_int(value.get("repository_id"), f"{label}.repository_id")
    _validate_text(value.get("path"), f"{label}.path", maximum=255)
    _validate_commit(value.get("sha"), f"{label}.sha")
    _validate_commit(value.get("blob_sha"), f"{label}.blob_sha")
    return copy.deepcopy(value)


def _validate_approval_operator(value: Any, label: str) -> dict:
    if not isinstance(value, dict) or set(value) != {"login", "id"}:
        raise ValidationError(f"{label} is malformed")
    _validate_text(value.get("login"), f"{label}.login", maximum=39, pattern=LOGIN)
    _validate_positive_int(value.get("id"), f"{label}.id")
    return copy.deepcopy(value)


def _validate_approval_checks(value: Any, label: str) -> list[dict]:
    if not isinstance(value, list) or not value:
        raise ValidationError(f"{label} must be a non-empty list")
    names: set[str] = set()
    for index, item in enumerate(value):
        where = f"{label}[{index}]"
        if not isinstance(item, dict) or set(item) != CHECK_FIELDS:
            raise ValidationError(f"{where} is malformed")
        name = _validate_text(item.get("name"), f"{where}.name", maximum=256)
        if name in names:
            raise ValidationError(f"{label} repeats check name {name!r}")
        names.add(name)
        _validate_positive_int(item.get("app_id"), f"{where}.app_id")
        _validate_text(item.get("app_slug"), f"{where}.app_slug", maximum=128)
        for field in ("check_run_id", "check_suite_id", "run_id", "run_attempt"):
            _validate_positive_int(item.get(field), f"{where}.{field}")
        _validate_commit(item.get("workflow_blob_sha"), f"{where}.workflow_blob_sha")
    return copy.deepcopy(value)


def _validate_approval_dependencies(value: Any, label: str) -> list[dict]:
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list")
    repositories: set[str] = set()
    validated: list[dict] = []
    for index, item in enumerate(value):
        try:
            lock = protocol.validate_staged_dependency(item)
        except protocol.Problem as error:
            raise ValidationError(f"{label}[{index}]: {error}") from error
        folded = lock["repository"].casefold()
        if folded in repositories:
            raise ValidationError(f"{label} repeats repository {lock['repository']!r}")
        repositories.add(folded)
        validated.append(copy.deepcopy(lock))
    return validated


def _validate_approval_receipt_digests(value: Any, label: str) -> list[dict]:
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list")
    repositories: set[str] = set()
    validated: list[dict] = []
    for index, item in enumerate(value):
        where = f"{label}[{index}]"
        if not isinstance(item, dict) or set(item) != {"repository", "receipt_digest"}:
            raise ValidationError(f"{where} is malformed")
        repository = _validate_repository_name(item.get("repository"))
        digest = _validate_digest(item.get("receipt_digest"), f"{where}.receipt_digest")
        folded = repository.casefold()
        if folded in repositories:
            raise ValidationError(f"{label} repeats repository {repository!r}")
        repositories.add(folded)
        validated.append({"repository": repository, "receipt_digest": digest})
    return validated


def _validate_approval_document(
    payload: Any,
    expected_digest: Any,
    *,
    repository: str,
    repository_id: int,
    tag: str,
    version: str,
    commit: str,
    profile: str,
    bundle_digest: str,
    release_manifest_sha256: str,
    require_resume: bool | None = None,
    label: str = "authority approval",
) -> dict:
    if not isinstance(payload, dict):
        raise ValidationError(f"{label} must be a JSON object")
    digest = _validate_hex64(expected_digest, f"{label} digest")
    if _authority_approval_digest(payload) != digest:
        raise ValidationError(f"{label} record does not match its exact #32 approval digest")
    resume = payload.get("resume")
    if not isinstance(resume, bool):
        raise ValidationError(f"{label}.resume must be a boolean")
    if require_resume is not None and resume is not require_resume:
        raise ValidationError(f"{label}.resume must be {require_resume}")
    expected_fields = AUTHORITY_APPROVAL_FIELDS if resume else AUTHORITY_APPROVAL_REQUIRED_FIELDS
    if set(payload) != expected_fields:
        raise ValidationError(f"{label} is not the exact closed #32 approval record")
    if payload["schema"] != 1 or payload["kind"] != "release_approval":
        raise ValidationError(f"{label} has an unknown schema or kind")
    _validate_identifier(payload["approval_id"], f"{label}.approval_id")
    _validate_repository_name(payload["repository"])
    _validate_positive_int(payload["repository_id"], f"{label}.repository_id")
    _validate_tag(payload["tag"])
    if not isinstance(payload["version"], str) or protocol.BETA_VERSION.fullmatch(payload["version"]) is None:
        raise ValidationError(f"{label}.version is malformed")
    try:
        protocol.validate_tag_and_version(payload["tag"], payload["version"])
    except protocol.Problem as error:
        raise ValidationError(f"{label}: {error}") from error
    approval_commit = _validate_commit(payload["commit"], f"{label}.commit")
    master_commit = _validate_commit(payload["master_commit"], f"{label}.master_commit")
    if approval_commit != master_commit:
        raise ValidationError(f"{label}.master_commit must equal commit")
    if payload["profile"] not in protocol.PROFILES:
        raise ValidationError(f"{label}.profile is unknown")
    _validate_digest(payload["policy_digest"], f"{label}.policy_digest")
    if resume:
        _validate_commit(payload["tag_object_sha"], f"{label}.tag_object_sha")
        _validate_hex64(payload["original_approval_digest"], f"{label}.original_approval_digest")
    caller = _validate_approval_caller(payload["caller"], f"{label}.caller")
    callee = _validate_approval_callee(payload["callee"], f"{label}.callee")
    _validate_text(payload["environment"], f"{label}.environment", maximum=255)
    _validate_hex64(payload["bundle_digest"], f"{label}.bundle_digest")
    _validate_hex64(payload["release_manifest_sha256"], f"{label}.release_manifest_sha256")
    _validate_digest(payload["seal_record_digest"], f"{label}.seal_record_digest")
    _validate_approval_checks(payload["checks"], f"{label}.checks")
    dependencies = _validate_approval_dependencies(payload["dependencies"], f"{label}.dependencies")
    receipt_digests = _validate_approval_receipt_digests(payload["receipt_digests"], f"{label}.receipt_digests")
    dependency_repositories = {item["repository"].casefold() for item in dependencies}
    receipt_repositories = {item["repository"].casefold() for item in receipt_digests}
    if dependency_repositories != receipt_repositories:
        raise ValidationError(f"{label}.receipt_digests must cover exactly every dependency")
    _validate_digest(payload["family_attestation_digest"], f"{label}.family_attestation_digest")
    operator = _validate_approval_operator(payload["operator"], f"{label}.operator")
    issued_at = _validate_timestamp(payload["issued_at"], f"{label}.issued_at")
    expires_at = _validate_timestamp(payload["expires_at"], f"{label}.expires_at")
    if _timestamp_value(expires_at) <= _timestamp_value(issued_at):
        raise ValidationError(f"{label}.expires_at must be after issued_at")
    expected = {
        "repository": _validate_repository_name(repository),
        "repository_id": _validate_repository_id(repository_id),
        "tag": _validate_tag(tag),
        "version": version,
        "commit": _validate_commit(commit, "request commit"),
        "profile": profile,
        "bundle_digest": _validate_hex64(bundle_digest, "request bundle_digest"),
        "release_manifest_sha256": _validate_hex64(release_manifest_sha256, "request release_manifest_sha256"),
    }
    for field, value in expected.items():
        if payload[field] != value:
            raise ValidationError(f"{label}.{field} does not match the sealed candidate")
    if payload["master_commit"] != expected["commit"]:
        raise ValidationError(f"{label}.master_commit does not match the sealed candidate commit")
    # Keep local aliases live for the static checks below.
    if not caller or not callee or not operator:  # pragma: no cover - validators above guarantee truthy values
        raise ValidationError(f"{label} is incomplete")
    return copy.deepcopy(payload)


def _validate_tag_authorization_document(
    authorization: Any,
    *,
    repository: str,
    repository_id: int,
    tag: str,
    version: str,
    commit: str,
    profile: str,
    bundle_digest: str,
    release_manifest_sha256: str,
    tag_object_sha: str,
    ledger_patch: int,
    original_approval_digest: str,
    original_approval: Mapping[str, Any] | None = None,
    expected_tagger: TaggerIdentity | None = None,
    label: str = "tag authorization",
) -> dict:
    if not isinstance(authorization, dict) or set(authorization) != TAG_AUTHORIZATION_FIELDS:
        raise ValidationError(f"{label} is not the exact closed #32 release_tag_authorization record")
    if authorization["schema"] != 1 or authorization["kind"] != "release_tag_authorization":
        raise ValidationError(f"{label} has an unknown schema or kind")
    _validate_identifier(authorization["authorization_id"], f"{label}.authorization_id")
    approval_digest = _validate_hex64(
        authorization["original_approval_digest"], f"{label}.original_approval_digest"
    )
    expected_digest = _validate_hex64(original_approval_digest, "expected original_approval_digest")
    if approval_digest != expected_digest:
        raise ValidationError(f"{label}.original_approval_digest does not match the immutable original approval")
    embedded = authorization["original_approval"]
    if not isinstance(embedded, dict):
        raise ValidationError(f"{label}.original_approval must be an object")
    if embedded.get("resume") is not False:
        raise ValidationError(f"{label}.original_approval must be a pre-tag non-resume approval")
    validated_approval = _validate_approval_document(
        embedded,
        approval_digest,
        repository=repository,
        repository_id=repository_id,
        tag=tag,
        version=version,
        commit=commit,
        profile=profile,
        bundle_digest=bundle_digest,
        release_manifest_sha256=release_manifest_sha256,
        require_resume=False,
        label=f"{label}.original_approval",
    )
    if original_approval is not None and validated_approval != dict(original_approval):
        raise ValidationError(f"{label}.original_approval does not match the expected original approval record")
    expected_tag_object = _validate_commit(tag_object_sha, "expected tag_object_sha")
    if _validate_commit(authorization["tag_object_sha"], f"{label}.tag_object_sha") != expected_tag_object:
        raise ValidationError(f"{label}.tag_object_sha does not match the expected tag object")
    if isinstance(ledger_patch, bool) or not isinstance(ledger_patch, int) or ledger_patch < 0:
        raise ValidationError("expected ledger_patch must be a non-negative integer")
    patch = protocol.beta_patch(tag)
    if authorization["ledger_patch"] != patch or ledger_patch != patch:
        raise ValidationError(f"{label}.ledger_patch does not match the tag patch")
    for field in (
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
    ):
        if authorization[field] != validated_approval[field]:
            raise ValidationError(f"{label}.{field} does not match the original approval record")
    for field in ("operator", "issued_at", "expires_at"):
        if authorization[field] != validated_approval[field]:
            raise ValidationError(f"{label}.{field} does not match the original approval record")
    expected = {
        "repository": _validate_repository_name(repository),
        "repository_id": _validate_repository_id(repository_id),
        "tag": _validate_tag(tag),
        "version": version,
        "commit": _validate_commit(commit, "expected commit"),
        "master_commit": _validate_commit(commit, "expected commit"),
        "profile": profile,
        "bundle_digest": _validate_hex64(bundle_digest, "expected bundle_digest"),
        "release_manifest_sha256": _validate_hex64(
            release_manifest_sha256, "expected release_manifest_sha256"
        ),
    }
    for field, value in expected.items():
        if authorization[field] != value:
            raise ValidationError(f"{label}.{field} does not match the expected candidate")
    _validate_approval_caller(authorization["caller"], f"{label}.caller")
    _validate_approval_callee(authorization["callee"], f"{label}.callee")
    _validate_approval_operator(authorization["operator"], f"{label}.operator")
    try:
        tagger = _tagger_from_dict(authorization["tagger"], f"{label}.tagger")
    except AuthorityError as error:
        raise ValidationError(str(error)) from error
    if expected_tagger is not None:
        expected = _validate_tagger_identity(expected_tagger, f"{label}.expected tagger")
        if tagger != expected:
            raise ValidationError(f"{label}.tagger does not match the persisted actual tagger")
    _validate_text(authorization["environment"], f"{label}.environment", maximum=255)
    _validate_digest(authorization["seal_record_digest"], f"{label}.seal_record_digest")
    issued_at = _validate_timestamp(authorization["issued_at"], f"{label}.issued_at")
    expires_at = _validate_timestamp(authorization["expires_at"], f"{label}.expires_at")
    if _timestamp_value(expires_at) <= _timestamp_value(issued_at):
        raise ValidationError(f"{label}.expires_at must be after issued_at")
    return copy.deepcopy(authorization)


def _build_tag_authorization(
    grant: "AuthorityGrant",
    request: "PromotionRequest",
    tag_object_sha: str,
    ledger_patch: int,
) -> dict:
    original = _validate_approval_document(
        grant.original_approval,
        grant.original_approval_digest,
        repository=request.repository,
        repository_id=request.repository_id,
        tag=request.tag,
        version=request.version,
        commit=request.commit,
        profile=request.profile,
        bundle_digest=request.bundle["bundle_digest"],
        release_manifest_sha256=request.bundle["release_manifest_sha256"],
        require_resume=False,
        label="grant original approval",
    )
    authorization_id = grant.tag_authorization_id or grant.approval_id
    _validate_identifier(authorization_id, "tag authorization id")
    tagger = _validate_tagger_identity(grant.tagger, "authority tagger")
    authorization = {
        "schema": 1,
        "kind": "release_tag_authorization",
        "authorization_id": authorization_id,
        "repository": original["repository"],
        "repository_id": original["repository_id"],
        "tag": original["tag"],
        "version": original["version"],
        "commit": original["commit"],
        "master_commit": original["master_commit"],
        "profile": original["profile"],
        "tag_object_sha": _validate_commit(tag_object_sha, "prepared tag object id"),
        "ledger_patch": ledger_patch,
        "original_approval": copy.deepcopy(original),
        "original_approval_digest": grant.original_approval_digest,
        "caller": copy.deepcopy(original["caller"]),
        "callee": copy.deepcopy(original["callee"]),
        "environment": original["environment"],
        "bundle_digest": original["bundle_digest"],
        "release_manifest_sha256": original["release_manifest_sha256"],
        "seal_record_digest": original["seal_record_digest"],
        "operator": copy.deepcopy(original["operator"]),
        "tagger": _tagger_dict(tagger),
        "issued_at": original["issued_at"],
        "expires_at": original["expires_at"],
    }
    return _validate_tag_authorization_document(
        authorization,
        repository=request.repository,
        repository_id=request.repository_id,
        tag=request.tag,
        version=request.version,
        commit=request.commit,
        profile=request.profile,
        bundle_digest=request.bundle["bundle_digest"],
        release_manifest_sha256=request.bundle["release_manifest_sha256"],
        tag_object_sha=tag_object_sha,
        ledger_patch=ledger_patch,
        original_approval_digest=grant.original_approval_digest,
        original_approval=original,
        expected_tagger=tagger,
    )


def _remote_ref_record_problem(ref: Any) -> str | None:
    if not isinstance(ref, dict):
        return "remote ref is not an object"
    name = ref.get("name")
    if not isinstance(name, str) or not name:
        return "remote ref has no name"
    object_type = ref.get("object_type")
    if object_type not in ("tag", "commit"):
        return f"remote ref {name!r} has an invalid object type"
    object_id = ref.get("object_id")
    if not isinstance(object_id, str) or HEX40.fullmatch(object_id) is None:
        return f"remote ref {name!r} has an invalid object id"
    peeled = ref.get("peeled_commit")
    if not isinstance(peeled, str) or HEX40.fullmatch(peeled) is None:
        return f"remote ref {name!r} has an invalid peeled commit"
    if "tag_name" not in ref:
        return f"remote ref {name!r} is missing its embedded tag name field"
    embedded = ref["tag_name"]
    if object_type == "tag":
        if not isinstance(embedded, str) or not embedded:
            return f"annotated remote ref {name!r} is missing a complete embedded tag name"
    elif embedded is not None and not isinstance(embedded, str):
        return f"remote ref {name!r} has an invalid embedded tag name"
    return None


def _observed_ref_head_problem(ref: Any) -> str | None:
    if not isinstance(ref, dict):
        return "partial ref head is not an object"
    if not set(ref).issubset({"name", "object_type", "object_id"}):
        return "ref is not an observed-head-only record"
    name = ref.get("name")
    if not isinstance(name, str) or not name:
        return "observed head has no name"
    if ref.get("object_type") not in ("tag", "commit", "tree", "blob"):
        return f"observed head {name!r} has an invalid object type"
    object_id = ref.get("object_id")
    if not isinstance(object_id, str) or HEX40.fullmatch(object_id) is None:
        return f"observed head {name!r} has an invalid object id"
    return None


def _expected_ref_record_matches(entry: Mapping[str, Any], ref: Mapping[str, Any]) -> bool:
    return (
        ref.get("object_type") == "tag"
        and ref.get("tag_name") == entry.get("tag")
        and ref.get("object_id") == entry.get("tag_object")
        and ref.get("peeled_commit") == entry.get("commit")
    )


def _typed_ref_outcome_consistency(
    tag: str,
    outcome: "RefOutcome",
    entry: Mapping[str, Any] | None,
    remote_refs: Any,
    *,
    observation_error: BaseException | None = None,
    verified_tag_objects: frozenset[tuple[str, str, str, str]] = frozenset(),
) -> str | None:
    if not isinstance(outcome, RefOutcome):
        return f"outcome for {tag!r} is untyped"
    if not isinstance(remote_refs, list):
        return "remote refs observation is not a list"
    matching: list[dict] = []
    malformed_entries = 0
    target_named_malformed = False
    seen_names: set[str] = set()
    duplicate_names: set[str] = set()
    for ref in remote_refs:
        if not isinstance(ref, dict) or not isinstance(ref.get("name"), str) or not ref["name"]:
            malformed_entries += 1
            continue
        ref_name = ref["name"]
        if ref_name in seen_names:
            duplicate_names.add(ref_name)
        else:
            seen_names.add(ref_name)
        is_partial = set(ref).issubset({"name", "object_type", "object_id"})
        problem = _observed_ref_head_problem(ref) if is_partial else _remote_ref_record_problem(ref)
        if ref_name == tag:
            if problem is not None:
                target_named_malformed = True
            else:
                matching.append(ref)
        elif problem is not None:
            malformed_entries += 1
    if target_named_malformed:
        return f"remote refs observation contains a malformed ref for {tag!r}"
    if len(matching) > 1:
        return f"duplicate remote ref observations for {tag!r}"
    if outcome.kind == "observed":
        if malformed_entries:
            return "remote refs observation contains malformed entries that cannot authenticate the target"
        if duplicate_names:
            return f"remote refs observation contains duplicate refs {sorted(duplicate_names)!r}"
        if outcome.ref is None:
            return f"observed outcome for {tag!r} has no ref"
        if len(matching) != 1 or matching[0] != outcome.ref:
            return f"observed outcome for {tag!r} does not match exactly one remote ref"
        if entry is not None and not _expected_ref_record_matches(entry, matching[0]):
            return f"observed remote ref for {tag!r} contradicts the expected ledger fields"
        return None
    if outcome.kind == "drift":
        if matching:
            matched = matching[0]
            if set(matched).issubset({"name", "object_type", "object_id"}):
                if entry is not None and matched.get("object_id") == entry.get("tag_object"):
                    return (
                        f"partial observed head for {tag!r} matches the expected tag object and "
                        "cannot prove drift regardless of its reported type"
                    )
                return None
            if entry is not None:
                same_expected_object = matched.get("object_id") == entry.get("tag_object")
                if same_expected_object:
                    if matched.get("object_type") != "tag":
                        return (
                            f"full ref for {tag!r} reports a non-annotated type for the expected "
                            "annotated tag object and cannot prove drift"
                        )
                    if _expected_ref_record_matches(entry, matched):
                        return f"drift outcome for {tag!r} contradicts a matching expected remote ref"
                    provenance = (
                        tag,
                        matched.get("object_id") if isinstance(matched.get("object_id"), str) else "",
                        matched.get("tag_name") if isinstance(matched.get("tag_name"), str) else "",
                        (
                            matched.get("peeled_commit")
                            if isinstance(matched.get("peeled_commit"), str)
                            else ""
                        ),
                    )
                    if provenance not in verified_tag_objects:
                        return (
                            f"full ref for {tag!r} contradicts the expected tag object without "
                            "independently fetched tag-object provenance"
                        )
            return None
        if malformed_entries or observation_error is not None or duplicate_names:
            return (
                f"absence of target ref {tag!r} is ambiguous with malformed, duplicate or "
                "incomplete observations"
            )
        return None
    if outcome.kind == "inconclusive":
        return None
    return f"outcome for {tag!r} has an unknown kind"


def _duplicate_beta_ref_names(remote_refs: list[dict]) -> list[str]:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for ref in remote_refs:
        name = ref.get("name")
        if isinstance(name, str) and "beta" in name:
            if name in seen:
                duplicates.add(name)
            seen.add(name)
    return sorted(duplicates)


def _validate_safe_name(name: Any) -> str:
    if not isinstance(name, str) or SAFE_NAME.fullmatch(name) is None:
        raise ValidationError(f"unsafe file name {name!r}; use a bare ASCII name")
    return name


def _parse_release_json(data: bytes) -> dict:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BundleIntegrityError("release.json is not valid UTF-8 JSON") from error
    if not isinstance(value, dict):
        raise BundleIntegrityError("release.json must be a JSON object")
    return value


def _canonical_release_bytes(manifest: object) -> bytes:
    if not isinstance(manifest, dict):
        raise ValidationError("release manifest must be an object")
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return encoded + b"\n"


def parse_sha256sums(data: bytes) -> dict[str, str]:
    """Parse GNU sha256sum output for bare safe names, with no duplicate or extra entries."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise BundleIntegrityError("SHA256SUMS is not ASCII") from error
    entries: dict[str, str] = {}
    lines = text.splitlines()
    if not lines:
        raise BundleIntegrityError("SHA256SUMS is empty")
    for number, line in enumerate(lines, start=1):
        match = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if match is None:
            raise BundleIntegrityError(f"SHA256SUMS line {number} is not a bare-name checksum")
        digest, name = match.group(1), match.group(2)
        if name in entries:
            raise BundleIntegrityError(f"SHA256SUMS names {name!r} more than once")
        entries[name] = digest
    return entries


def verify_bundle_files(
    bundle: object,
    files: Mapping[str, bytes],
    *,
    signature_verifier: Callable[[bytes, bytes, dict], bool] | None,
    as_of: datetime.date | str | None = None,
) -> dict:
    """Verify exact bundle bytes, manifest, sums, and signature or reviewed exception using shared validators."""
    try:
        document = protocol.validate_bundle(bundle, as_of=as_of)
    except protocol.Problem as error:
        raise ValidationError(str(error)) from error
    assert isinstance(document, dict)
    if not isinstance(files, Mapping):
        raise BundleIntegrityError("bundle files must be a mapping from bare name to bytes")
    expected = [entry["name"] for entry in document["files"]]
    actual_names: list[str] = []
    for name, content in files.items():
        _validate_safe_name(name)
        if not isinstance(content, (bytes, bytearray)):
            raise BundleIntegrityError(f"bundle file {name!r} is not bytes")
        actual_names.append(name)
    if sorted(actual_names) != sorted(expected):
        missing = sorted(set(expected) - set(actual_names))
        extra = sorted(set(actual_names) - set(expected))
        raise BundleIntegrityError(f"bundle file set differs from the seal (missing={missing!r}, extra={extra!r})")
    actual_meta: list[dict[str, Any]] = []
    for entry in document["files"]:
        name = entry["name"]
        content = bytes(files[name])
        if len(content) != entry["bytes"]:
            raise BundleIntegrityError(f"bundle file {name!r} has {len(content)} bytes, sealed {entry['bytes']}")
        digest = _sha256(content)
        if digest != entry["sha256"]:
            raise BundleIntegrityError(f"bundle file {name!r} digest differs from the seal")
        actual_meta.append({"name": name, "bytes": len(content), "sha256": digest})
    if protocol.bundle_digest(actual_meta) != document["bundle_digest"]:
        raise BundleIntegrityError("canonical bundle digest differs from the seal")
    release_bytes = bytes(files["release.json"])
    if _sha256(release_bytes) != document["release_manifest_sha256"]:
        raise BundleIntegrityError("release.json digest differs from release_manifest_sha256")
    release = _parse_release_json(release_bytes)
    canonical = (
        protocol.canonical_release_bytes(release)
        if hasattr(protocol, "canonical_release_bytes")
        else _canonical_release_bytes(release)
    )
    if release_bytes != canonical:
        raise BundleIntegrityError("release.json is not canonical UTF-8 JSON with sorted keys and a final newline")
    try:
        protocol.validate_release(release, as_of=as_of)
        protocol.validate_release_against_bundle(release, document, as_of=as_of)
    except protocol.Problem as error:
        raise ValidationError(str(error)) from error
    sums_expected = set(expected) - {"SHA256SUMS", "SHA256SUMS.minisig"}
    sums = parse_sha256sums(bytes(files["SHA256SUMS"]))
    if set(sums) != sums_expected:
        missing = sorted(sums_expected - set(sums))
        extra = sorted(set(sums) - sums_expected)
        raise BundleIntegrityError(f"SHA256SUMS names differ from the sealed payload and manifest (missing={missing!r}, extra={extra!r})")
    for name, digest in sums.items():
        if _sha256(bytes(files[name])) != digest:
            raise BundleIntegrityError(f"SHA256SUMS digest mismatch for {name!r}")
    signing = document["signing"]
    if signing["disposition"] == "signed":
        signature_name = signing["signature"]
        if signature_name != "SHA256SUMS.minisig" or signature_name not in files:
            raise BundleIntegrityError("signed bundle is missing SHA256SUMS.minisig")
        if signature_verifier is None:
            raise SignatureVerifierUnavailable("signed bundle requires a configured signature verifier")
        try:
            verified = signature_verifier(bytes(files["SHA256SUMS"]), bytes(files[signature_name]), document)
        except Exception as error:  # noqa: BLE001 - any verifier failure is a failed verification
            raise BundleIntegrityError(f"signature verifier failed: {type(error).__name__}") from error
        if not verified:
            raise BundleIntegrityError("detached signature verification failed")
    else:
        if "SHA256SUMS.minisig" in files:
            raise BundleIntegrityError("an excepted bundle must not carry SHA256SUMS.minisig")
    return release


def verify_local_bundle(
    request: "PromotionRequest",
    signature_verifier: Callable[[bytes, bytes, dict], bool] | None,
) -> dict:
    return verify_bundle_files(
        request.bundle,
        request.files,
        signature_verifier=signature_verifier,
        as_of=request.as_of,
    )


# ---------------------------------------------------------------------------
# Durable per-repository locking and append-only transition ledger
# ---------------------------------------------------------------------------

_lock_guard = threading.Lock()
_lock_states: dict[str, "_LockState"] = {}


class _LockState:
    def __init__(self) -> None:
        self.thread_lock = threading.RLock()
        self.depth = 0
        self.fd: int | None = None


def _reset_locks_after_fork() -> None:
    global _lock_states
    _lock_states = {}


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_locks_after_fork)


def _lock_state_for(path: Path) -> _LockState:
    key = str(path.resolve())
    with _lock_guard:
        state = _lock_states.get(key)
        if state is None:
            state = _LockState()
            _lock_states[key] = state
        return state


class _ReentrantFileLock:
    """A reentrant in-process and cross-process exclusive flock around one lock file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.state: _LockState | None = None

    def __enter__(self) -> "_ReentrantFileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        state = _lock_state_for(self.path)
        state.thread_lock.acquire()
        try:
            if state.depth == 0:
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                except BaseException:
                    os.close(fd)
                    raise
                state.fd = fd
            state.depth += 1
        except BaseException:
            state.thread_lock.release()
            raise
        self.state = state
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        state = self.state
        self.state = None
        if state is None:
            return
        try:
            state.depth -= 1
            if state.depth == 0 and state.fd is not None:
                fd = state.fd
                state.fd = None
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            state.thread_lock.release()


def _write_once(path: Path, data: bytes) -> bool:
    """Create an immutable file atomically. Return False when an identical file already exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".part")
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with open(temporary, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        try:
            os.link(temporary, path)
            created = True
        except FileExistsError:
            try:
                existing = path.read_bytes()
            except OSError as error:
                raise LedgerCorrupt(f"cannot read existing immutable file {path.name}") from error
            if existing != data:
                raise LedgerCorrupt(f"immutable file {path.name} already exists with different content")
            created = False
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return created
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


@dataclass(frozen=True)
class LedgerSnapshot:
    repository: str
    repository_id: int
    revision: int
    ledger: dict
    head: str | None
    transition: dict | None


def empty_ledger(repository: str) -> dict:
    return {"schema": "release-ledger.v1", "repository": repository, "entries": [], "discarded_attempts": []}


class RepositoryLedger:
    """One durable repository ledger: flock, compare-and-set append, hash-chained immutable transitions."""

    def __init__(
        self,
        root: Path,
        repository: str,
        repository_id: int,
        *,
        clock: Callable[[], Any] = utc_timestamp,
    ) -> None:
        self.repository = _validate_repository_name(repository)
        self.repository_id = _validate_repository_id(repository_id)
        self.root = Path(root)
        self.clock = clock if isinstance(clock, _MonotonicClock) else _MonotonicClock(clock)
        self.directory = self.root / "repos" / str(self.repository_id)
        self.transitions_dir = self.directory / "transitions"
        self.receipts_dir = self.directory / "receipts"
        self.lock_path = self.directory / "lock"
        self.identity_path = self.directory / "identity.json"
        self.head_path = self.directory / "head.json"
        self._initialize()

    def _initialize(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        self.transitions_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.receipts_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.lock():
            if self.identity_path.exists():
                try:
                    identity = json.loads(self.identity_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as error:
                    raise IdentityError("repository identity is malformed") from error
                if identity != {"repository": self.repository, "repository_id": self.repository_id}:
                    raise IdentityError(
                        f"repository identity mismatch for {self.repository!r} #{self.repository_id}"
                    )
            else:
                payload = _canonical({"repository": self.repository, "repository_id": self.repository_id}) + b"\n"
                _write_once(self.identity_path, payload)

    def lock(self) -> _ReentrantFileLock:
        return _ReentrantFileLock(self.lock_path)

    def _timestamp(self) -> str:
        return _validate_timestamp(self.clock(), "clock")

    def _timestamp_seconds(self) -> str:
        return _timestamp_value(self._timestamp()).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _write_head(self, sequence: int, digest: str) -> None:
        data = _canonical({"sequence": sequence, "sha256": digest}) + b"\n"
        fd, temporary_name = tempfile.mkstemp(dir=self.directory, prefix=".tmp-head-", suffix=".part")
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.head_path)
            directory_fd = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def _read_head(self) -> tuple[int, str] | None:
        if not self.head_path.exists():
            return None
        if not self.head_path.is_file() or self.head_path.is_symlink():
            raise LedgerCorrupt("ledger head pointer is not a regular file")
        try:
            value = json.loads(self.head_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise LedgerCorrupt("ledger head pointer is malformed") from error
        if (
            not isinstance(value, dict)
            or set(value) != {"sequence", "sha256"}
            or isinstance(value["sequence"], bool)
            or not isinstance(value["sequence"], int)
            or value["sequence"] < 1
            or not isinstance(value["sha256"], str)
            or HEX64.fullmatch(value["sha256"]) is None
        ):
            raise LedgerCorrupt("ledger head pointer is malformed")
        return value["sequence"], value["sha256"]

    def _recompute_ledger_evidence(self, records: list[tuple[dict, str]]) -> None:
        history = [record for record, _ in records]
        for record in history:
            for entry in record["ledger"]["entries"]:
                evidence = entry.get("evidence")
                if not isinstance(evidence, dict):
                    raise LedgerCorrupt("ledger entry has no evidence record")
                approval_digest = evidence.get("approval_digest")
                if not isinstance(approval_digest, str) or HEX64.fullmatch(approval_digest) is None:
                    raise LedgerCorrupt("ledger entry has no immutable approval_digest")
                approval_found = False
                authorization_found = False
                for candidate_record in history:
                    details = candidate_record["details"]
                    if details.get("tag") != entry["tag"]:
                        continue
                    if candidate_record["event"] not in ("tag_intent", "tag_object_prepared", "tag_created"):
                        continue
                    payload = details.get("original_approval")
                    candidate_digest = details.get("original_approval_digest")
                    authorization = details.get("tag_authorization")
                    if isinstance(authorization, dict) and payload is None:
                        payload = authorization.get("original_approval")
                        candidate_digest = authorization.get("original_approval_digest")
                    if not isinstance(payload, dict) or candidate_digest != approval_digest:
                        continue
                    try:
                        release_manifest_sha256 = payload.get("release_manifest_sha256")
                        validated_approval = _validate_approval_document(
                            payload,
                            approval_digest,
                            repository=self.repository,
                            repository_id=self.repository_id,
                            tag=entry["tag"],
                            version=entry["version"],
                            commit=entry["commit"],
                            profile=payload.get("profile"),
                            bundle_digest=entry["bundle_digest"],
                            release_manifest_sha256=release_manifest_sha256,
                            require_resume=False,
                            label="original approval",
                        )
                        if validated_approval["repository"] != self.repository:
                            raise ValidationError("original approval repository mismatch")
                        raw_tagger = details.get("tagger")
                        expected_tagger = None
                        if raw_tagger is not None:
                            try:
                                expected_tagger = _tagger_from_dict(raw_tagger, "original tag tagger")
                            except AuthorityError as error:
                                raise ValidationError(str(error)) from error
                        if isinstance(authorization, dict):
                            if expected_tagger is None:
                                raise ValidationError(
                                    "tag authorization evidence is missing the persisted actual tagger"
                                )
                            _validate_tag_authorization_document(
                                authorization,
                                repository=self.repository,
                                repository_id=self.repository_id,
                                tag=entry["tag"],
                                version=entry["version"],
                                commit=entry["commit"],
                                profile=validated_approval["profile"],
                                bundle_digest=entry["bundle_digest"],
                                release_manifest_sha256=release_manifest_sha256,
                                tag_object_sha=entry["tag_object"],
                                ledger_patch=entry["patch"],
                                original_approval_digest=approval_digest,
                                original_approval=validated_approval,
                                expected_tagger=expected_tagger,
                                label="tag authorization",
                            )
                            authorization_found = True
                    except ValidationError as error:
                        raise LedgerCorrupt(
                            f"original approval evidence for {entry['tag']!r} is invalid: {error}"
                        ) from error
                    approval_found = True
                    if authorization_found:
                        break
                if not approval_found:
                    raise LedgerCorrupt(f"original approval evidence for {entry['tag']!r} is absent")
                if not authorization_found:
                    raise LedgerCorrupt(
                        f"original tag authorization evidence for {entry['tag']!r} is absent"
                    )
                publication_digest = evidence.get("publication_receipt_digest")
                verification_digest = evidence.get("verification_digest")
                if publication_digest is None and verification_digest is None:
                    continue
                if not isinstance(publication_digest, str) or not isinstance(verification_digest, str):
                    raise LedgerCorrupt("ledger evidence digests must be present or absent together")
                matched_details = None
                for candidate_record in history:
                    details = candidate_record["details"]
                    if candidate_record["event"] != "published_verified" or details.get("tag") != entry["tag"]:
                        continue
                    receipt = details.get("receipt")
                    verification = details.get("verification")
                    if not isinstance(receipt, dict) or not isinstance(verification, dict):
                        continue
                    if (
                        _sha256(_canonical(receipt) + b"\n") == publication_digest
                        and _sha256(_canonical(verification) + b"\n") == verification_digest
                    ):
                        matched_details = details
                if matched_details is None:
                    raise LedgerCorrupt(f"ledger evidence for {entry['tag']!r} has no matching verification record")
                receipt = matched_details["receipt"]
                verification = matched_details["verification"]
                try:
                    stored_receipt = self.read_receipt_file(publication_digest, "publication")
                    stored_verification = self.read_receipt_file(verification_digest, "verification")
                except (ValidationError, LedgerCorrupt) as error:
                    raise LedgerCorrupt(str(error)) from error
                if stored_receipt != receipt or stored_verification != verification:
                    raise LedgerCorrupt(f"immutable evidence files for {entry['tag']!r} differ from the journal")
                try:
                    protocol.validate_verified_receipt(receipt)
                except protocol.Problem as error:
                    raise LedgerCorrupt(f"publication receipt for {entry['tag']!r} is invalid: {error}") from error
                if (
                    verification.get("publication_receipt_digest") != publication_digest
                    or verification.get("bundle_digest") != entry["bundle_digest"]
                    or verification.get("assets") != receipt.get("assets")
                    or verification.get("release", {}).get("id") != entry["release_id"]
                ):
                    raise LedgerCorrupt(f"verification evidence for {entry['tag']!r} does not match its ledger entry")

    def _read_records(self) -> list[tuple[dict, str]]:
        if not self.transitions_dir.exists():
            return []
        paths: list[tuple[int, Path]] = []
        for path in sorted(self.transitions_dir.iterdir()):
            if path.name.startswith(".tmp-"):
                continue
            match = SEQUENCE_FILE.fullmatch(path.name)
            if match is None:
                raise LedgerCorrupt(f"unexpected file {path.name!r} in the transition ledger")
            if not path.is_file() or path.is_symlink():
                raise LedgerCorrupt(f"transition {path.name!r} is not a regular file")
            paths.append((int(match.group(1)), path))
        paths.sort(key=lambda item: item[0])
        records: list[tuple[dict, str]] = []
        previous_hash: str | None = None
        previous_ledger: dict | None = None
        for expected_sequence, (sequence, path) in enumerate(paths, start=1):
            if sequence != expected_sequence:
                raise LedgerCorrupt(f"transition sequence gap: expected {expected_sequence}, found {sequence}")
            raw = path.read_bytes()
            digest = _sha256(raw)
            try:
                record = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise LedgerCorrupt(f"transition {sequence} is not valid JSON") from error
            if not isinstance(record, dict):
                raise LedgerCorrupt(f"transition {sequence} is not a JSON object")
            required = {"schema", "repository", "repository_id", "sequence", "previous", "recorded_at", "event", "ledger", "details"}
            if set(record) != required:
                raise LedgerCorrupt(f"transition {sequence} has unexpected fields")
            if record["schema"] != TRANSITION_SCHEMA:
                raise LedgerCorrupt(f"transition {sequence} has an unknown schema")
            if record["repository"] != self.repository or record["repository_id"] != self.repository_id:
                raise IdentityError(f"transition {sequence} belongs to another repository")
            if record["sequence"] != sequence:
                raise LedgerCorrupt(f"transition {sequence} has a mismatched sequence field")
            if record["previous"] != previous_hash:
                raise LedgerCorrupt(f"transition {sequence} does not continue the hash chain")
            _validate_timestamp(record["recorded_at"], f"transition {sequence} recorded_at")
            if not isinstance(record["event"], str) or not record["event"]:
                raise LedgerCorrupt(f"transition {sequence} has no event name")
            if not isinstance(record["details"], dict):
                raise LedgerCorrupt(f"transition {sequence} details is not an object")
            ledger = record["ledger"]
            try:
                protocol.validate_ledger(ledger)
                if previous_ledger is not None:
                    protocol.validate_ledger_transition(previous_ledger, ledger)
            except protocol.Problem as error:
                raise LedgerCorrupt(f"transition {sequence} ledger is invalid: {error}") from error
            if ledger.get("repository") != self.repository:
                raise IdentityError(f"transition {sequence} ledger names another repository")
            records.append((record, raw))
            previous_hash = digest
            previous_ledger = ledger
        self._recompute_ledger_evidence(records)
        return records

    def _read_locked(self) -> LedgerSnapshot:
        records = self._read_records()
        stored_head = self._read_head()
        if not records:
            if stored_head is not None:
                raise LedgerCorrupt("ledger head pointer exists without any transitions")
            ledger = empty_ledger(self.repository)
            try:
                protocol.validate_ledger(ledger)
            except protocol.Problem as error:  # pragma: no cover - empty ledger is shared-valid
                raise LedgerCorrupt(str(error)) from error
            return LedgerSnapshot(self.repository, self.repository_id, 0, ledger, None, None)
        actual_sequence = len(records)
        actual_hash = _sha256(records[-1][1])
        if stored_head is None:
            raise LedgerCorrupt("ledger head pointer is missing")
        stored_sequence, stored_hash = stored_head
        if stored_sequence > actual_sequence:
            raise LedgerCorrupt(
                f"ledger head names transition {stored_sequence}, but only {actual_sequence} are present"
            )
        if stored_sequence == actual_sequence:
            if stored_hash != actual_hash:
                raise LedgerCorrupt("ledger head hash does not match the last transition")
        else:
            earlier_hash = _sha256(records[stored_sequence - 1][1])
            if earlier_hash != stored_hash:
                raise LedgerCorrupt("ledger head hash does not match its recorded transition")
            # A crash after the immutable transition and before the pointer update is repaired by advancing it.
            self._write_head(actual_sequence, actual_hash)
        record, raw = records[-1]
        return LedgerSnapshot(
            repository=self.repository,
            repository_id=self.repository_id,
            revision=record["sequence"],
            ledger=copy.deepcopy(record["ledger"]),
            head=actual_hash,
            transition=copy.deepcopy(record),
        )

    def read(self) -> LedgerSnapshot:
        with self.lock():
            return self._read_locked()

    def history(self) -> list[dict]:
        with self.lock():
            return [copy.deepcopy(record) for record, _ in self._read_records()]

    def append(
        self,
        expected_revision: int,
        event: str,
        ledger: dict | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> LedgerSnapshot:
        """Compare-and-set append: the current head revision must equal expected_revision."""
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision < 0:
            raise ValidationError("expected_revision must be a non-negative integer")
        if not isinstance(event, str) or not event:
            raise ValidationError("event must be a non-empty string")
        if details is not None and not isinstance(details, Mapping):
            raise ValidationError("details must be a mapping")
        with self.lock():
            current = self._read_locked()
            if expected_revision != current.revision:
                raise LedgerConflict(
                    f"repository {self.repository} is at revision {current.revision}, expected {expected_revision}"
                )
            new_ledger = copy.deepcopy(current.ledger if ledger is None else ledger)
            try:
                protocol.validate_ledger(new_ledger)
                protocol.validate_ledger_transition(current.ledger, new_ledger)
            except protocol.Problem as error:
                raise ValidationError(str(error)) from error
            if new_ledger.get("repository") != self.repository:
                raise ValidationError("ledger repository does not match this repository")
            record = {
                "schema": TRANSITION_SCHEMA,
                "repository": self.repository,
                "repository_id": self.repository_id,
                "sequence": current.revision + 1,
                "previous": current.head,
                "recorded_at": self._timestamp(),
                "event": event,
                "ledger": new_ledger,
                "details": copy.deepcopy(dict(details or {})),
            }
            raw = _canonical(record) + b"\n"
            target = self.transitions_dir / f"{current.revision + 1:020d}.json"
            try:
                created = _write_once(target, raw)
            except LedgerCorrupt:
                raise
            if not created:
                raise LedgerConflict(f"transition {current.revision + 1} already exists")
            digest = _sha256(raw)
            self._write_head(record["sequence"], digest)
            return LedgerSnapshot(
                repository=self.repository,
                repository_id=self.repository_id,
                revision=record["sequence"],
                ledger=copy.deepcopy(new_ledger),
                head=digest,
                transition=copy.deepcopy(record),
            )

    def update(
        self,
        expected_revision: int,
        event: str,
        mutate: Callable[[dict], None],
        details: Mapping[str, Any] | None = None,
    ) -> LedgerSnapshot:
        with self.lock():
            current = self._read_locked()
            if expected_revision != current.revision:
                raise LedgerConflict(
                    f"repository {self.repository} is at revision {current.revision}, expected {expected_revision}"
                )
            candidate = copy.deepcopy(current.ledger)
            mutate(candidate)
            return self.append(expected_revision, event, candidate, details)

    def write_receipt_file(self, receipt: Mapping[str, Any], kind: str) -> str:
        if not re.fullmatch(r"[a-z-]+", kind):
            raise ValidationError("receipt kind must be lowercase words")
        data = _canonical(dict(receipt)) + b"\n"
        digest = _sha256(data)
        target = self.receipts_dir / kind / f"{digest}.json"
        _write_once(target, data)
        return digest

    def read_receipt_file(self, digest: str, kind: str) -> dict:
        _validate_hex64(digest, "evidence digest")
        if not re.fullmatch(r"[a-z-]+", kind):
            raise ValidationError("evidence kind must be lowercase words")
        target = self.receipts_dir / kind / f"{digest}.json"
        if target.is_symlink() or not target.is_file():
            raise LedgerCorrupt(f"immutable {kind} evidence {digest} is missing")
        raw = target.read_bytes()
        if _sha256(raw) != digest:
            raise LedgerCorrupt(f"immutable {kind} evidence {digest} does not match its digest")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise LedgerCorrupt(f"immutable {kind} evidence {digest} is not valid JSON") from error
        if not isinstance(document, dict):
            raise LedgerCorrupt(f"immutable {kind} evidence {digest} is not an object")
        if raw != _canonical(document) + b"\n":
            raise LedgerCorrupt(f"immutable {kind} evidence {digest} is not canonical JSON")
        return document

    def latest_receipt(self, tag: str) -> dict | None:
        receipt = None
        for record in self.history():
            details = record["details"]
            candidate = details.get("receipt")
            if isinstance(candidate, dict) and candidate.get("tag") == tag:
                receipt = candidate
        return copy.deepcopy(receipt) if receipt is not None else None

    def latest_staged_receipt(self, tag: str) -> dict | None:
        receipt = None
        for record in self.history():
            details = record["details"]
            candidate = details.get("staged_receipt")
            if isinstance(candidate, dict) and details.get("tag") == tag:
                receipt = candidate
        return copy.deepcopy(receipt) if receipt is not None else None

    def verified_receipt(self, tag: str) -> dict:
        _validate_tag(tag)
        snapshot = self.read()
        entry = next((item for item in snapshot.ledger["entries"] if item["tag"] == tag), None)
        if entry is None:
            raise ReceiptError(f"tag {tag!r} is absent from the ledger for {self.repository}")
        if entry["state"] != "verified":
            raise ReceiptError(f"tag {tag!r} is {entry['state']!r}, not verified")
        for record in self.history():
            details = record["details"]
            if record["event"] == "quarantined" and details.get("tag") == tag:
                raise ReceiptError(f"tag {tag!r} was quarantined: {details.get('reason', 'no reason recorded')}")
        receipt = self.latest_receipt(tag)
        if receipt is None:
            raise ReceiptError(f"tag {tag!r} has no publication receipt")
        if receipt.get("state") != "verified":
            raise ReceiptError(f"tag {tag!r} receipt is {receipt.get('state')!r}, not verified")
        try:
            protocol.validate_verified_receipt(receipt)
        except protocol.Problem as error:
            raise ReceiptError(str(error)) from error
        return receipt

    def quarantine_reason(self, tag: str) -> str | None:
        reason = None
        for record in self.history():
            details = record["details"]
            if record["event"] == "quarantined" and details.get("tag") == tag:
                reason = str(details.get("reason") or "quarantined")
        return reason

    def revoke_on_drift(
        self,
        tag: str,
        reason: str,
        *,
        refresh_quarantined: bool = False,
    ) -> LedgerSnapshot | None:
        """Durably quarantine a verified or published tag whose remote ref drifted."""
        _validate_tag(tag)
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError("drift reason must be non-empty")
        with self.lock():
            snapshot = self._read_locked()
            entry = next((item for item in snapshot.ledger["entries"] if item["tag"] == tag), None)
            if entry is None:
                raise ReceiptError(f"tag {tag!r} is absent from the ledger for {self.repository}")
            if entry["state"] == "quarantined":
                if not refresh_quarantined:
                    return snapshot
            elif entry["state"] not in ("verified", "published"):
                raise ReceiptError(
                    f"tag {tag!r} is {entry['state']!r}; only a verified or published tag can be revoked on drift"
                )
            if entry["release_id"] is None:
                raise LedgerCorrupt(f"tag {tag!r} has no release id for quarantine")
            candidate = copy.deepcopy(snapshot.ledger)
            target = next(item for item in candidate["entries"] if item["tag"] == tag)
            target["state"] = "quarantined"
            return self.append(
                snapshot.revision,
                "quarantined",
                candidate,
                details={
                    "tag": tag,
                    "commit": entry["commit"],
                    "release_id": entry["release_id"],
                    "reason": reason,
                    "source": "confirmed-tag-drift",
                },
            )


def confirmed_tag_drift(ledger_document: dict, remote_refs: list[dict], tag: str | None = None) -> tuple[str, str] | None:
    """Return (tag, reason) when a ledger entry's remote ref is confirmed absent or changed."""
    if not isinstance(remote_refs, list):
        raise UncertainRemoteError("remote tag observation is not a list")
    remote_beta: dict[str, dict] = {}
    for ref in remote_refs:
        problem = _remote_ref_record_problem(ref)
        if problem is not None:
            raise UncertainRemoteError(f"remote tag observation is malformed: {problem}")
        name = ref["name"]
        if "beta" in name:
            remote_beta[name] = ref
    for entry in ledger_document["entries"]:
        if tag is not None and entry["tag"] != tag:
            continue
        ref = remote_beta.get(entry["tag"])
        if ref is None:
            return entry["tag"], "remote tag ref is absent"
        if ref.get("object_type") != "tag":
            return entry["tag"], "remote tag is no longer an annotated tag object"
        if ref.get("tag_name") != entry["tag"]:
            return entry["tag"], "remote tag embeds a different tag name"
        if ref.get("object_id") != entry["tag_object"]:
            return entry["tag"], "remote tag object moved"
        if ref.get("peeled_commit") != entry["commit"]:
            return entry["tag"], "remote tag peeled commit moved"
    return None


@dataclass(frozen=True)
class ReleaseObservation:
    """Typed result of observing a verified dependency Release.

    ``intact`` authenticates the observed Release; ``drift`` is a confirmed mismatch that revokes the receipt;
    ``inconclusive`` forbids both authentication and revocation until fresh authoritative observations succeed.
    A missing or untyped result (for example ``None``) is treated as inconclusive, never as authentication.
    """

    kind: str
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in ("intact", "drift", "inconclusive"):
            raise ValidationError("ReleaseObservation kind must be intact, drift or inconclusive")
        if self.kind == "drift":
            if not isinstance(self.reason, str) or not self.reason.strip():
                raise ValidationError("a drift ReleaseObservation requires a non-empty reason")
        elif self.reason is not None and not isinstance(self.reason, str):
            raise ValidationError("ReleaseObservation reason must be a string or None")


@dataclass(frozen=True)
class RefOutcome:
    """Typed outcome for one expected tag ref observation."""

    kind: str
    ref: dict | None = None
    reason: str | None = None
    error: BaseException | None = None

    def __post_init__(self) -> None:
        if self.kind not in ("observed", "drift", "inconclusive"):
            raise ValidationError("RefOutcome kind must be observed, drift or inconclusive")
        if self.kind == "observed":
            if not isinstance(self.ref, dict):
                raise ValidationError("an observed RefOutcome requires a ref record")
            problem = _remote_ref_record_problem(self.ref)
            if problem is not None:
                raise ValidationError(f"an observed RefOutcome ref is malformed: {problem}")
            if self.reason is not None or self.error is not None:
                raise ValidationError("an observed RefOutcome cannot carry a reason or error")
        elif self.kind == "drift":
            if not isinstance(self.reason, str) or not self.reason.strip():
                raise ValidationError("a drift RefOutcome requires a non-empty reason")
            if self.ref is not None or self.error is not None:
                raise ValidationError("a drift RefOutcome cannot carry a ref or error")
        else:
            if self.ref is not None:
                raise ValidationError("an inconclusive RefOutcome cannot carry a ref")


@dataclass(frozen=True)
class BetaRefObservation:
    """Explicit per-ref observation for remote beta tag refs.

    ``expected_outcomes`` maps each requested expected ledger tag to an explicit outcome. Inconclusive or
    ambiguous expected refs are never represented as absent refs, so partial observations cannot misclassify a
    deleted tag or revoke the wrong receipt.
    """

    remote_refs: list[dict]
    expected_outcomes: dict[str, RefOutcome]
    error: BaseException | None = None
    verified_tag_objects: frozenset[tuple[str, str, str, str]] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.remote_refs, list):
            raise ValidationError("BetaRefObservation remote_refs must be a list")
        if not isinstance(self.expected_outcomes, dict):
            raise ValidationError("BetaRefObservation expected_outcomes must be a mapping")
        for tag, outcome in self.expected_outcomes.items():
            if not isinstance(tag, str) or not tag or not isinstance(outcome, RefOutcome):
                raise ValidationError("BetaRefObservation contains a malformed expected outcome")
        if not isinstance(self.verified_tag_objects, frozenset):
            raise ValidationError("BetaRefObservation verified_tag_objects must be a frozenset")
        for provenance in self.verified_tag_objects:
            if (
                not isinstance(provenance, tuple)
                or len(provenance) != 4
                or any(not isinstance(value, str) or not value for value in provenance)
            ):
                raise ValidationError("BetaRefObservation contains malformed tag-object provenance")


class PromotionStore:
    """A synthetic or protected store holding per-repository append-only ledgers."""

    def __init__(self, root: str | Path, *, clock: Callable[[], Any] = utc_timestamp) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.clock = clock if isinstance(clock, _MonotonicClock) else _MonotonicClock(clock)

    def promotion_lock(self) -> _ReentrantFileLock:
        """Ordered store-wide promotion lock acquired before any per-repository ledger lock."""
        return _ReentrantFileLock(self.root / "promotion.lock")

    def open(self, repository: str, repository_id: int) -> RepositoryLedger:
        return RepositoryLedger(self.root, repository, repository_id, clock=self.clock)

    def find(self, repository: str) -> RepositoryLedger | None:
        repository = _validate_repository_name(repository)
        directory = self.root / "repos"
        if not directory.exists():
            return None
        matches: list[tuple[int, dict]] = []
        for child in sorted(directory.iterdir()):
            if not child.is_dir():
                continue
            identity_path = child / "identity.json"
            if not identity_path.is_file():
                continue
            try:
                identity = json.loads(identity_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                raise IdentityError(f"repository identity in {child.name!r} is malformed") from error
            if identity.get("repository") == repository:
                repository_id = identity.get("repository_id")
                if isinstance(repository_id, bool) or not isinstance(repository_id, int) or repository_id < 1:
                    raise IdentityError(f"repository identity in {child.name!r} has an invalid id")
                matches.append((repository_id, identity))
        if len(matches) > 1:
            raise IdentityError(f"repository {repository!r} appears more than once in the store")
        if not matches:
            return None
        repository_id, _ = matches[0]
        return self.open(repository, repository_id)

    def verified_receipt(
        self,
        repository: str,
        tag: str,
        client: "GitHubClient | None" = None,
        *,
        remote_refs_observer: Callable[
            ["RepositoryLedger", "LedgerSnapshot", str],
            list[dict],
        ]
        | None = None,
        release_observer: Callable[
            ["RepositoryLedger", "LedgerSnapshot", dict],
            ReleaseObservation,
        ]
        | None = None,
    ) -> dict:
        """Public receipt lookup: always reconcile fresh authoritative observations before returning a receipt."""
        if client is not None:
            if remote_refs_observer is not None or release_observer is not None:
                raise ValidationError(
                    "pass either a GitHub client or explicit observation callbacks to verified_receipt"
                )

            def observe_refs(
                ledger: "RepositoryLedger",
                snapshot: LedgerSnapshot,
                requested_tag: str,
            ) -> BetaRefObservation:
                entry = next(
                    (item for item in snapshot.ledger["entries"] if item["tag"] == requested_tag),
                    None,
                )
                expected = {requested_tag: entry} if entry is not None else None
                return client.observe_beta_remote_refs(
                    ledger.repository,
                    expected_entries=expected,
                    expected_repository_id=ledger.repository_id,
                )

            def observe_release(
                ledger: "RepositoryLedger",
                snapshot: LedgerSnapshot,
                entry: dict,
            ) -> ReleaseObservation:
                return _dependency_release_drift(client, ledger, entry)

            return self.reconcile_verified_receipt(
                repository,
                tag,
                remote_refs_observer=observe_refs,
                release_observer=observe_release,
            )
        return self.reconcile_verified_receipt(
            repository,
            tag,
            remote_refs_observer=remote_refs_observer,
            release_observer=release_observer,
        )

    def reconcile_verified_receipt(
        self,
        repository: str,
        tag: str,
        remote_refs: list[dict] | None = None,
        *,
        remote_refs_observer: Callable[
            ["RepositoryLedger", "LedgerSnapshot", str],
            BetaRefObservation,
        ]
        | None = None,
        release_observer: Callable[
            ["RepositoryLedger", "LedgerSnapshot", dict],
            ReleaseObservation,
        ]
        | None = None,
        remote_observer: object = None,
    ) -> dict:
        """Revoke a verified receipt on confirmed drift, then return only a reconciled receipt.

        Every path requires fresh tag-ref and verified Release observations acquired while holding the ordered
        store-wide promotion lock and the dependency ledger lock. Precomputed remote refs are refused. Tag drift is
        evaluated and revoked before any subsequent Release observation, so confirmed drift cannot be discarded.
        The Release observer must return a typed ``ReleaseObservation``; ``None`` or untyped results stay
        inconclusive and never authenticate a receipt.
        """
        if (
            remote_refs is not None
            or remote_refs_observer is None
            or release_observer is None
            or remote_observer is not None
        ):
            raise ValidationError(
                "dependency reconciliation requires fresh refs and Release observations inside ordered locks"
            )
        with self.promotion_lock():
            ledger = self.find(repository)
            if ledger is None:
                raise ReceiptError(f"no durable ledger exists for repository {repository!r}")
            with ledger.lock():
                snapshot = ledger.read()
                entry = next((item for item in snapshot.ledger["entries"] if item["tag"] == tag), None)
                if entry is None or entry.get("state") not in ("verified", "published"):
                    return ledger.verified_receipt(tag)
                ref_observation = remote_refs_observer(ledger, snapshot, tag)
                if not isinstance(ref_observation, BetaRefObservation):
                    raise UncertainRemoteError(
                        "dependency remote refs observer returned no typed per-ref observation"
                    )
                target_outcome = ref_observation.expected_outcomes.get(tag)
                if target_outcome is None:
                    raise UncertainRemoteError(
                        f"dependency remote refs observation lacks an explicit outcome for target {tag!r}"
                    )
                remote_refs = ref_observation.remote_refs
                consistency_problem = _typed_ref_outcome_consistency(
                    tag,
                    target_outcome,
                    entry,
                    remote_refs,
                    observation_error=ref_observation.error,
                    verified_tag_objects=ref_observation.verified_tag_objects,
                )
                if consistency_problem is not None:
                    raise UncertainRemoteError(
                        f"remote tag observation for {tag!r} is inconsistent: {consistency_problem}"
                    )
                if target_outcome.kind == "drift":
                    assert isinstance(target_outcome.reason, str)
                    ledger.revoke_on_drift(tag, f"confirmed tag drift: {target_outcome.reason}")
                    raise ReceiptError(
                        f"receipt for {repository} {tag} is revoked: {target_outcome.reason}"
                    )
                if target_outcome.kind == "inconclusive":
                    if target_outcome.error is not None:
                        raise target_outcome.error
                    raise UncertainRemoteError(
                        f"remote tag observation for {tag!r} is inconclusive: {target_outcome.reason}"
                    )
                if target_outcome.kind != "observed" or target_outcome.ref is None:
                    raise UncertainRemoteError(
                        f"remote tag observation for {tag!r} is not a validated observed ref"
                    )
                if any(
                    outcome.kind != "observed"
                    for other_tag, outcome in ref_observation.expected_outcomes.items()
                    if other_tag != tag
                ):
                    raise UncertainRemoteError(
                        "dependency remote refs observation includes unresolved expected tags"
                    )
                if ref_observation.error is not None:
                    raise ref_observation.error
                for ref in remote_refs:
                    problem = _remote_ref_record_problem(ref)
                    if problem is not None:
                        raise UncertainRemoteError(
                            f"dependency remote refs observation contains a malformed ref: {problem}"
                        )
                duplicate_names = _duplicate_beta_ref_names(remote_refs)
                if duplicate_names:
                    raise UncertainRemoteError(
                        f"dependency remote refs observation contains duplicate tags {duplicate_names!r}"
                    )
                drift = confirmed_tag_drift(snapshot.ledger, remote_refs, tag)
                if drift is not None:
                    raise UncertainRemoteError(
                        f"observed target outcome for {tag!r} contradicts confirmed drift check"
                    )
                try:
                    protocol.reconcile_ledger(snapshot.ledger, remote_refs)
                except protocol.Problem as error:
                    raise ReceiptError(f"receipt for {repository} {tag} cannot be reconciled: {error}") from error
                if entry is not None and entry.get("state") == "verified":
                    observation = release_observer(ledger, snapshot, entry)
                    if not isinstance(observation, ReleaseObservation):
                        raise UncertainRemoteError(
                            "dependency Release observer returned no typed observation; authentication is inconclusive"
                        )
                    if observation.kind == "inconclusive":
                        raise UncertainRemoteError(
                            observation.reason or "dependency Release observation is inconclusive"
                        )
                    if observation.kind == "drift":
                        assert isinstance(observation.reason, str)
                        ledger.revoke_on_drift(tag, f"confirmed release drift: {observation.reason}")
                        raise ReceiptError(f"receipt for {repository} {tag} is revoked: {observation.reason}")
                    if observation.kind != "intact":
                        raise UncertainRemoteError("dependency Release observation is inconclusive")
                return ledger.verified_receipt(tag)


@dataclass(frozen=True)
class PrerequisiteDocuments:
    dependencies: tuple[dict, ...] = ()
    receipts: tuple[dict, ...] = ()


class EmptyPrerequisiteProvider:
    def load(self, request: "PromotionRequest") -> PrerequisiteDocuments:
        return PrerequisiteDocuments()


class StorePrerequisiteProvider:
    """Read and remotely reconcile verified dependency receipts from the durable store."""

    def __init__(
        self,
        store: PromotionStore,
        dependencies: Sequence[dict],
        *,
        remote_refs_provider: Callable[[str], list[dict]] | None = None,
        client: "GitHubClient | None" = None,
    ) -> None:
        self.store = store
        self.dependencies = tuple(copy.deepcopy(dependency) for dependency in dependencies)
        self.remote_refs_provider = remote_refs_provider
        self.client = client

    def _observe_refs(
        self,
        ledger: "RepositoryLedger",
        snapshot: LedgerSnapshot,
        tag: str,
    ) -> BetaRefObservation:
        # Ref observations may come from a client or an injected provider; confirmed tag drift is
        # revoked before the Release observer requires a client for full Release integrity checks.
        entry = next((item for item in snapshot.ledger["entries"] if item["tag"] == tag), None)
        expected = {tag: entry} if entry is not None else {}
        if self.client is not None:
            return self.client.observe_beta_remote_refs(
                ledger.repository,
                expected_entries=expected or None,
                expected_repository_id=ledger.repository_id,
            )
        if self.remote_refs_provider is not None:
            refs = self.remote_refs_provider(ledger.repository)
            if not isinstance(refs, list):
                raise UncertainRemoteError("remote refs provider returned a malformed observation")
            valid_refs: list[dict] = []
            raw_by_name: dict[str, dict] = {}
            malformed_names: set[str] = set()
            duplicate_names: set[str] = set()
            parse_error: GitHubApiError | None = None
            for item in refs:
                try:
                    problem = _remote_ref_record_problem(item)
                    if problem is not None:
                        raise GitHubApiError(0, f"remote refs provider returned malformed observation: {problem}")
                    assert isinstance(item, dict)
                    ref_name = item["name"]
                    if ref_name in raw_by_name or ref_name in malformed_names or ref_name in duplicate_names:
                        duplicate_names.add(ref_name)
                        raise GitHubApiError(0, f"duplicate remote tag {ref_name!r}")
                    raw_by_name[ref_name] = item
                    valid_refs.append(item)
                except GitHubApiError as error:
                    name = item.get("name") if isinstance(item, dict) and isinstance(item.get("name"), str) else None
                    if name:
                        malformed_names.add(name)
                    if parse_error is None:
                        parse_error = error
            outcomes: dict[str, RefOutcome] = {}
            for expected_tag, expected_entry in expected.items():
                if expected_tag in duplicate_names or expected_tag in malformed_names:
                    outcomes[expected_tag] = RefOutcome(
                        "inconclusive",
                        reason="duplicate or malformed remote tag ref observation",
                    )
                    continue
                ref = raw_by_name.get(expected_tag)
                if ref is None:
                    if parse_error is None:
                        outcomes[expected_tag] = RefOutcome(
                            "drift",
                            reason="remote tag ref is absent",
                        )
                    else:
                        outcomes[expected_tag] = RefOutcome(
                            "inconclusive",
                            reason="remote refs observation is incomplete",
                        )
                    continue
                if ref.get("object_type") != "tag":
                    outcomes[expected_tag] = RefOutcome(
                        "drift",
                        reason="remote tag is no longer an annotated tag object",
                    )
                elif ref.get("tag_name") != expected_tag:
                    outcomes[expected_tag] = RefOutcome(
                        "drift",
                        reason="remote tag embeds a different tag name",
                    )
                elif ref.get("object_id") != expected_entry.get("tag_object"):
                    outcomes[expected_tag] = RefOutcome(
                        "drift",
                        reason="remote tag object moved",
                    )
                elif ref.get("peeled_commit") != expected_entry.get("commit"):
                    outcomes[expected_tag] = RefOutcome(
                        "drift",
                        reason="remote tag peeled commit moved",
                    )
                else:
                    outcomes[expected_tag] = RefOutcome("observed", ref=ref)
            return BetaRefObservation(
                remote_refs=valid_refs,
                expected_outcomes=outcomes,
                error=parse_error,
            )
        raise PrerequisiteError("remote tag drift verification is required before using a dependency receipt")

    def _observe_release(
        self,
        ledger: "RepositoryLedger",
        snapshot: LedgerSnapshot,
        entry: dict,
    ) -> ReleaseObservation:
        if self.client is None:
            return ReleaseObservation(
                "inconclusive",
                "dependency release verification requires an injected GitHub client; tag refs alone cannot prove "
                "the verified Release state, fields and assets remain intact",
            )
        return _dependency_release_drift(self.client, ledger, entry)

    def load(self, request: "PromotionRequest") -> PrerequisiteDocuments:
        receipts: list[dict] = []
        for dependency in self.dependencies:
            repository = dependency.get("repository") if isinstance(dependency, dict) else None
            tag = dependency.get("tag") if isinstance(dependency, dict) else None
            if not isinstance(repository, str) or not isinstance(tag, str):
                raise PrerequisiteError("staged dependency lock is missing repository or tag")
            # Dependencies are reconciled one at a time under the ordered store-wide promotion lock:
            # refs are observed and tag drift is revoked before the Release read, and only the
            # caller's ledger lock and the current dependency's ledger lock are ever nested.
            receipts.append(
                self.store.reconcile_verified_receipt(
                    repository,
                    tag,
                    remote_refs_observer=self._observe_refs,
                    release_observer=self._observe_release,
                )
            )
        return PrerequisiteDocuments(self.dependencies, tuple(receipts))


# ---------------------------------------------------------------------------
# Real GitHub client behind an injected HTTP transport
# ---------------------------------------------------------------------------


class TransportError(PromotionError):
    """The HTTP transport failed before a complete response was received."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class HttpTransport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> HttpResponse: ...


class UrllibTransport:
    """The production HTTP transport. Tests inject their own transport and never open a socket."""

    def __init__(self, timeout: float = 30.0) -> None:
        self.timeout = timeout

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> HttpResponse:
        request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                response_headers = {key.lower(): value for key, value in response.headers.items()}
                return HttpResponse(int(response.status), response_headers, response.read())
        except urllib.error.HTTPError as error:
            try:
                content = error.read()
            except Exception:  # noqa: BLE001 - error body is optional
                content = b""
            response_headers = {key.lower(): value for key, value in (error.headers or {}).items()}
            return HttpResponse(int(error.code), response_headers, content)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise TransportError(f"{method} request failed: {type(error).__name__}") from error


class GitHubClientError(PromotionError):
    def __init__(self, status: int, message: str) -> None:
        self.status = status
        self.message = message
        super().__init__(message)


class GitHubNotFound(GitHubClientError):
    pass


class GitHubConflict(GitHubClientError):
    pass


class GitHubServerError(GitHubClientError):
    pass


class GitHubApiError(GitHubClientError):
    pass


class TagObjectNotFound(GitHubNotFound):
    """The observed tag object endpoint reports the referenced tag object missing."""


class TagObjectIdentityError(GitHubApiError):
    """The observed tag object response is malformed or contradicts its requested identity."""


class RemoteRefIdentityError(GitHubApiError, UncertainRemoteError):
    """The observed remote ref listing contains a confirmed malformed or duplicate ref identity."""


def _header(headers: Mapping[str, str], name: str) -> str | None:
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def _next_link(headers: Mapping[str, str]) -> str | None:
    header = _header(headers, "link")
    if not header:
        return None
    for part in header.split(","):
        match = re.search(r"<([^>]+)>\s*;\s*rel=\"?([^\";,]+)\"?", part.strip())
        if match and match.group(2).strip() == "next":
            return match.group(1)
    return None


def _positive_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value > 0


def _validate_repository_observation(data: Any, label: str = "repository") -> dict:
    if not isinstance(data, dict):
        raise GitHubApiError(0, f"{label} response is not an object")
    if not _positive_int(data.get("id")):
        raise GitHubApiError(0, f"{label} response has a malformed or missing id")
    full_name = data.get("full_name")
    if not isinstance(full_name, str) or not full_name.strip():
        raise GitHubApiError(0, f"{label} response has a malformed or missing full_name")
    permissions = data.get("permissions")
    if not isinstance(permissions, dict) or any(not isinstance(value, bool) for value in permissions.values()):
        raise GitHubApiError(0, f"{label} response has malformed or missing permissions")
    return data


def _validate_release_observation(
    data: Any,
    *,
    require_full: bool = False,
    label: str = "release",
) -> dict:
    if not isinstance(data, dict):
        raise GitHubApiError(0, f"{label} response is not an object")
    if "id" not in data or not _positive_int(data.get("id")):
        raise GitHubApiError(0, f"{label} response has a malformed or missing id")
    if "tag_name" not in data or not isinstance(data.get("tag_name"), str) or not data["tag_name"]:
        raise GitHubApiError(0, f"{label} response has a malformed or missing tag_name")
    if "name" not in data or not (data["name"] is None or isinstance(data["name"], str)):
        raise GitHubApiError(0, f"{label} response has a malformed or missing name")
    if "body" not in data or not (data["body"] is None or isinstance(data["body"], str)):
        raise GitHubApiError(0, f"{label} response has a malformed or missing body")
    if "draft" not in data or not isinstance(data["draft"], bool):
        raise GitHubApiError(0, f"{label} response has a malformed or missing draft flag")
    if "prerelease" not in data or not isinstance(data["prerelease"], bool):
        raise GitHubApiError(0, f"{label} response has a malformed or missing prerelease flag")
    if require_full or "immutable" in data:
        if "immutable" not in data or not isinstance(data["immutable"], bool):
            raise GitHubApiError(0, f"{label} response has a malformed or missing immutable flag")
    if require_full or "published_at" in data:
        if "published_at" not in data or not (
            data["published_at"] is None or isinstance(data["published_at"], str)
        ):
            raise GitHubApiError(0, f"{label} response has a malformed or missing published_at")
    if require_full or "author" in data:
        author = data.get("author")
        if "author" not in data or not isinstance(author, dict):
            raise GitHubApiError(0, f"{label} response has a malformed or missing author")
        if not _positive_int(author.get("id")):
            raise GitHubApiError(0, f"{label} response has a malformed author id")
        if not isinstance(author.get("login"), str) or not author["login"].strip():
            raise GitHubApiError(0, f"{label} response has a malformed author login")
    return data


def _validate_asset_observation(data: Any, label: str = "release asset") -> dict:
    if not isinstance(data, dict):
        raise GitHubApiError(0, f"{label} response is not an object")
    if "id" not in data or not _positive_int(data.get("id")):
        raise GitHubApiError(0, f"{label} response has a malformed or missing id")
    if "name" not in data or not isinstance(data.get("name"), str) or not data["name"]:
        raise GitHubApiError(0, f"{label} response has a malformed or missing name")
    if "size" not in data or isinstance(data["size"], bool) or not isinstance(data["size"], int) or data["size"] < 0:
        raise GitHubApiError(0, f"{label} response has a malformed or missing size")
    if "state" in data and not isinstance(data["state"], str):
        raise GitHubApiError(0, f"{label} response has a malformed state")
    if "uploader" in data:
        uploader = data["uploader"]
        if not isinstance(uploader, dict) or not _positive_int(uploader.get("id")):
            raise GitHubApiError(0, f"{label} response has a malformed uploader")
        if not isinstance(uploader.get("login"), str) or not uploader["login"].strip():
            raise GitHubApiError(0, f"{label} response has a malformed uploader login")
    if "digest" in data and not (data["digest"] is None or isinstance(data["digest"], str)):
        raise GitHubApiError(0, f"{label} response has a malformed digest")
    return data


def _asset_upload_metadata_problem(asset: Any) -> str | None:
    if not isinstance(asset, dict):
        return "asset observation is not an object"
    if not isinstance(asset.get("state"), str):
        return "state is missing or malformed"
    uploader = asset.get("uploader")
    if not isinstance(uploader, dict):
        return "uploader is missing or malformed"
    if not _positive_int(uploader.get("id")):
        return "uploader id is malformed"
    if not isinstance(uploader.get("login"), str) or not uploader["login"].strip():
        return "uploader login is malformed"
    return None


def _validate_tag_object_observation(data: Any, label: str = "git tag") -> dict:
    if not isinstance(data, dict):
        raise GitHubApiError(0, f"{label} response is not an object")
    if "tag" not in data or not isinstance(data.get("tag"), str) or not data["tag"]:
        raise GitHubApiError(0, f"{label} response has a malformed or missing tag")
    if not isinstance(data.get("message"), str):
        raise GitHubApiError(0, f"{label} response has a malformed or missing message")
    target = data.get("object")
    if not isinstance(target, dict):
        raise GitHubApiError(0, f"{label} response has a malformed or missing object")
    if not isinstance(target.get("sha"), str) or HEX40.fullmatch(target["sha"]) is None:
        raise GitHubApiError(0, f"{label} response has a malformed target sha")
    if target.get("type") not in ("commit", "tag", "tree", "blob"):
        raise GitHubApiError(0, f"{label} response has a malformed or missing target type")
    tagger = data.get("tagger")
    if not isinstance(tagger, dict):
        raise GitHubApiError(0, f"{label} response has a malformed or missing tagger")
    if not isinstance(tagger.get("name"), str) or not tagger["name"].strip():
        raise GitHubApiError(0, f"{label} response has a malformed or missing tagger name")
    email = tagger.get("email")
    if not isinstance(email, str) or EMAIL.fullmatch(email) is None:
        raise GitHubApiError(0, f"{label} response has a malformed or missing tagger email")
    try:
        _tag_tagger_timestamp(tagger.get("date"), f"{label} tagger date")
    except ValidationError as error:
        raise GitHubApiError(0, f"{label} response has a malformed or missing tagger date") from error
    return data


class GitHubClient:
    """Production GitHub REST client with pagination and no delete or clobber operation."""

    def __init__(
        self,
        transport: HttpTransport,
        token: str | None,
        *,
        api_base: str = "https://api.github.com",
        upload_base: str = "https://uploads.github.com",
        per_page: int = 100,
        timeout: float = 30.0,
    ) -> None:
        self.transport = transport
        self.token = token
        self.api_base = api_base.rstrip("/")
        self.upload_base = upload_base.rstrip("/")
        if per_page < 1:
            raise ValidationError("per_page must be positive")
        self.per_page = per_page
        self.timeout = timeout

    def _headers(self, *, accept: str, content_type: str | None = None) -> dict[str, str]:
        headers = {
            "Accept": accept,
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def _url(self, base: str, path: str, params: Mapping[str, Any] | None = None) -> str:
        url = base + path
        if params:
            query = urllib.parse.urlencode({key: value for key, value in params.items() if value is not None})
            if query:
                url = f"{url}?{query}"
        return url

    def _request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        accept: str = "application/vnd.github+json",
        content_type: str | None = None,
    ) -> HttpResponse:
        headers = self._headers(accept=accept, content_type=content_type)
        try:
            response = self.transport.request(method, url, headers, body)
        except TransportError:
            raise
        if not isinstance(response, HttpResponse):
            raise TransportError("transport did not return an HttpResponse")
        if response.status >= 400:
            message = ""
            try:
                parsed = json.loads(response.body.decode("utf-8"))
                if isinstance(parsed, dict):
                    message = str(parsed.get("message") or "")
            except (UnicodeDecodeError, json.JSONDecodeError):
                message = response.body[:200].decode("utf-8", errors="replace")
            path = urllib.parse.urlparse(url).path
            text = f"GitHub API {method} {path} returned {response.status}"
            if message:
                text += f": {message[:300]}"
            if response.status == 404:
                raise GitHubNotFound(response.status, text)
            if response.status in (409, 422):
                raise GitHubConflict(response.status, text)
            rate_limited = response.status == 403 and (
                "rate limit" in message.casefold()
                or bool(_header(response.headers, "retry-after"))
                or _header(response.headers, "x-ratelimit-remaining") == "0"
            )
            if response.status >= 500 or response.status in (408, 429) or rate_limited:
                raise GitHubServerError(response.status, text)
            raise GitHubApiError(response.status, text)
        return response

    def _json(self, response: HttpResponse) -> Any:
        try:
            return json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise GitHubApiError(response.status, "GitHub API returned invalid JSON") from error

    def _paginate(self, path: str, params: Mapping[str, Any] | None = None) -> list[dict]:
        query = {"per_page": self.per_page}
        if params:
            query.update(params)
        url: str | None = self._url(self.api_base, path, query)
        seen: set[str] = set()
        items: list[dict] = []
        advertised_next = False
        while url:
            if url in seen:
                raise GitHubApiError(0, "GitHub API pagination loop")
            seen.add(url)
            response = self._request("GET", url)
            data = self._json(response)
            if not isinstance(data, list):
                raise GitHubApiError(response.status, "GitHub API pagination expected a list")
            if advertised_next and not data:
                raise GitHubApiError(response.status, "GitHub API pagination next page was unexpectedly empty")
            for item in data:
                if not isinstance(item, dict):
                    raise GitHubApiError(response.status, "GitHub API pagination returned a non-object item")
                items.append(item)
            next_url = _next_link(response.headers)
            if next_url is not None:
                url = next_url
                advertised_next = True
                continue
            link_header = _header(response.headers, "link")
            if link_header is not None and re.search(r'rel\s*=\s*"?next\b', link_header, re.IGNORECASE):
                raise GitHubApiError(response.status, "GitHub API pagination returned a malformed next link")
            if link_header is None and len(data) == self.per_page:
                parsed = urllib.parse.urlparse(url)
                values = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                page = int(values.get("page", ["1"])[0])
                values["page"] = [str(page + 1)]
                url = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(values, doseq=True)))
                advertised_next = False
                continue
            url = None
        return items

    def get_repository(self, repository: str) -> dict:
        repository = _validate_repository_name(repository)
        response = self._request("GET", self._url(self.api_base, f"/repos/{repository}"))
        return _validate_repository_observation(self._json(response))

    def observe_beta_remote_refs(
        self,
        repository: str,
        *,
        expected_entries: Mapping[str, Mapping[str, Any]] | None = None,
        expected_repository_id: int | None = None,
    ) -> BetaRefObservation:
        repository = _validate_repository_name(repository)
        expected_entries = dict(expected_entries or {})
        if expected_repository_id is not None and not _positive_int(expected_repository_id):
            raise GitHubApiError(0, "expected repository id is malformed")
        expected_meta: dict[str, tuple[str, str]] = {}
        for expected_tag, expected_entry in expected_entries.items():
            expected_object = expected_entry.get("tag_object") if isinstance(expected_entry, Mapping) else None
            expected_commit = expected_entry.get("commit") if isinstance(expected_entry, Mapping) else None
            if (
                not isinstance(expected_tag, str)
                or not isinstance(expected_object, str)
                or HEX40.fullmatch(expected_object) is None
                or not isinstance(expected_commit, str)
                or HEX40.fullmatch(expected_commit) is None
            ):
                raise GitHubApiError(0, "expected ledger ref metadata is malformed")
            expected_meta[expected_tag] = (expected_object, expected_commit)
        refs = self._paginate(f"/repos/{repository}/git/matching-refs/tags/")
        raw_refs: list[dict] = []
        raw_by_name: dict[str, dict] = {}
        malformed_names: set[str] = set()
        duplicate_names: set[str] = set()
        parse_error: RemoteRefIdentityError | None = None
        for item in refs:
            ref_name = item.get("ref")
            name = (
                ref_name[len("refs/tags/") :]
                if isinstance(ref_name, str) and ref_name.startswith("refs/tags/")
                else None
            )
            try:
                if not isinstance(ref_name, str) or not ref_name.startswith("refs/tags/"):
                    raise RemoteRefIdentityError(0, "remote ref listing returned a malformed ref")
                assert isinstance(name, str)
                if not name:
                    raise RemoteRefIdentityError(0, "remote ref listing returned an empty tag name")
                if "beta" not in name:
                    continue
                if name in raw_by_name or name in malformed_names or name in duplicate_names:
                    duplicate_names.add(name)
                    raise RemoteRefIdentityError(0, f"duplicate remote tag {name!r}")
                obj = item.get("object")
                if not isinstance(obj, dict):
                    raise RemoteRefIdentityError(0, f"remote tag {name!r} has no object")
                object_id = obj.get("sha")
                if not isinstance(object_id, str) or HEX40.fullmatch(object_id) is None:
                    raise RemoteRefIdentityError(0, f"remote tag {name!r} has a malformed object id")
                object_type = obj.get("type")
                if object_type not in ("tag", "commit", "tree", "blob"):
                    raise RemoteRefIdentityError(0, f"remote tag {name!r} has no valid object type")
                raw = {
                    "name": name,
                    "object_type": object_type,
                    "object_id": object_id,
                }
                raw_refs.append(raw)
                raw_by_name[name] = raw
            except RemoteRefIdentityError as error:
                if name:
                    malformed_names.add(name)
                if parse_error is None:
                    parse_error = error
                continue
        expected_outcomes: dict[str, RefOutcome] = {}
        drift_evidence: dict[str, dict] = {}
        verified_tag_objects: set[tuple[str, str, str, str]] = set()
        for expected_tag, (expected_object, expected_commit) in expected_meta.items():
            if expected_tag in duplicate_names or expected_tag in malformed_names:
                expected_outcomes[expected_tag] = RefOutcome(
                    "inconclusive",
                    reason="duplicate or malformed remote tag ref observation",
                    error=parse_error if parse_error is not None else None,
                )
                continue
            raw_ref = raw_by_name.get(expected_tag)
            if raw_ref is None:
                if parse_error is None:
                    expected_outcomes[expected_tag] = RefOutcome(
                        "drift",
                        reason="remote tag ref is absent",
                    )
                else:
                    expected_outcomes[expected_tag] = RefOutcome(
                        "inconclusive",
                        reason="remote ref listing is incomplete",
                        error=parse_error,
                    )
                continue
            if raw_ref["object_type"] != "tag":
                expected_outcomes[expected_tag] = RefOutcome(
                    "drift",
                    reason="remote tag is no longer an annotated tag object",
                )
                drift_evidence[expected_tag] = {
                    "name": expected_tag,
                    "object_type": raw_ref["object_type"],
                    "object_id": raw_ref["object_id"],
                }
                continue
            if raw_ref["object_id"] != expected_object:
                expected_outcomes[expected_tag] = RefOutcome(
                    "drift",
                    reason="remote tag object moved",
                )
                drift_evidence[expected_tag] = {
                    "name": expected_tag,
                    "object_type": raw_ref["object_type"],
                    "object_id": raw_ref["object_id"],
                }
                continue
            try:
                tag_object = self.get_git_tag(
                    repository,
                    raw_ref["object_id"],
                    expected_repository_id=expected_repository_id,
                )
            except PromotionError as error:
                expected_outcomes[expected_tag] = RefOutcome(
                    "inconclusive",
                    reason=f"tag object observation failed: {type(error).__name__}",
                    error=error,
                )
                continue
            embedded = tag_object["tag"]
            target_sha = tag_object["object"]["sha"]
            if embedded != expected_tag:
                expected_outcomes[expected_tag] = RefOutcome(
                    "drift",
                    reason="remote tag embeds a different tag name",
                )
                drift_evidence[expected_tag] = {
                    "name": expected_tag,
                    "object_type": "tag",
                    "object_id": raw_ref["object_id"],
                    "peeled_commit": target_sha,
                    "tag_name": embedded,
                }
                verified_tag_objects.add(
                    (expected_tag, raw_ref["object_id"], embedded, target_sha)
                )
                continue
            if target_sha != expected_commit:
                expected_outcomes[expected_tag] = RefOutcome(
                    "drift",
                    reason="remote tag peeled commit moved",
                )
                drift_evidence[expected_tag] = {
                    "name": expected_tag,
                    "object_type": "tag",
                    "object_id": raw_ref["object_id"],
                    "peeled_commit": target_sha,
                    "tag_name": embedded,
                }
                verified_tag_objects.add(
                    (expected_tag, raw_ref["object_id"], embedded, target_sha)
                )
                continue
            expected_outcomes[expected_tag] = RefOutcome(
                "observed",
                ref={
                    "name": expected_tag,
                    "object_type": "tag",
                    "object_id": raw_ref["object_id"],
                    "peeled_commit": target_sha,
                    "tag_name": embedded,
                },
            )
        observed_refs = []
        for expected_tag, outcome in expected_outcomes.items():
            if outcome.kind == "observed" and outcome.ref is not None:
                observed_refs.append(outcome.ref)
            elif outcome.kind == "drift" and expected_tag in drift_evidence:
                observed_refs.append(drift_evidence[expected_tag])
        if any(outcome.kind != "observed" for outcome in expected_outcomes.values()) or parse_error is not None:
            # Preserve per-ref drift/unresolved outcomes with named drift evidence; do not fetch unrelated
            # objects that could mask them.
            return BetaRefObservation(
                remote_refs=observed_refs,
                expected_outcomes=expected_outcomes,
                error=parse_error,
                verified_tag_objects=frozenset(verified_tag_objects),
            )
        hydrate_names = [
            raw["name"]
            for raw in raw_refs
            if raw["name"] not in expected_entries
        ]
        hydrate_by_name = {raw["name"]: raw for raw in raw_refs}
        for name in hydrate_names:
            raw = hydrate_by_name[name]
            object_id = raw["object_id"]
            object_type = raw["object_type"]
            if object_type == "tag":
                # A lone 404 for the embedded object may mask authorization, so propagate it as an
                # uncertain read instead of inferring a moved or malformed remote tag object.
                try:
                    tag_object = self.get_git_tag(
                        repository,
                        object_id,
                        corroborate_missing=True,
                        expected_repository_id=expected_repository_id,
                    )
                except PromotionError as error:
                    return BetaRefObservation(
                        remote_refs=sorted(observed_refs, key=lambda item: item["name"]),
                        expected_outcomes=expected_outcomes,
                        error=error,
                        verified_tag_objects=frozenset(verified_tag_objects),
                    )
                embedded = tag_object["tag"]
                target_sha = tag_object["object"]["sha"]
                # A target that is a tag, tree or blob is propagated as a non-commit peel so
                # reconciliation can prove drift instead of hiding it behind an API error.
                peeled = target_sha
            else:
                # Lightweight refs and directly referenced trees or blobs are proven incompatible objects.
                # The shared remote-ref schema only carries tag or commit, so map them to commit for drift checks.
                object_type = "commit"
                embedded = None
                peeled = object_id
            observed_refs.append(
                {
                    "name": raw["name"],
                    "object_type": object_type,
                    "object_id": object_id,
                    "peeled_commit": peeled,
                    "tag_name": embedded,
                }
            )
        observed_refs.sort(key=lambda entry: entry["name"])
        return BetaRefObservation(
            remote_refs=observed_refs,
            expected_outcomes=expected_outcomes,
            error=None,
            verified_tag_objects=frozenset(verified_tag_objects),
        )

    def list_beta_remote_refs(
        self,
        repository: str,
        *,
        expected_entries: Mapping[str, Mapping[str, Any]] | None = None,
        expected_repository_id: int | None = None,
    ) -> list[dict]:
        observation = self.observe_beta_remote_refs(
            repository,
            expected_entries=expected_entries,
            expected_repository_id=expected_repository_id,
        )
        for expected_tag, outcome in observation.expected_outcomes.items():
            if outcome.kind == "drift":
                raise GitHubApiError(0, f"remote tag {expected_tag!r} drift: {outcome.reason}")
            if outcome.kind == "inconclusive":
                if outcome.error is not None:
                    raise outcome.error
                raise GitHubApiError(
                    0,
                    f"remote tag {expected_tag!r} observation is inconclusive: {outcome.reason}",
                )
        if observation.error is not None:
            raise observation.error
        return list(observation.remote_refs)

    def _tag_object_absence_corroborated(
        self,
        repository: str,
        expected_repository_id: int | None,
    ) -> bool:
        """Prove exact repository identity and visibility before treating a tag object 404 as missing."""
        if expected_repository_id is None or not _positive_int(expected_repository_id):
            return False
        try:
            record = self.get_repository(repository)
        except PromotionError:
            return False
        if not isinstance(record, dict):
            return False
        if record.get("id") != expected_repository_id:
            return False
        full_name = record.get("full_name")
        if not isinstance(full_name, str) or full_name.casefold() != repository.casefold():
            return False
        if not isinstance(record.get("private"), bool):
            return False
        permissions = record.get("permissions")
        if not isinstance(permissions, dict):
            return False
        return True

    def get_git_tag(
        self,
        repository: str,
        sha: str,
        *,
        corroborate_missing: bool = False,
        expected_repository_id: int | None = None,
    ) -> dict:
        repository = _validate_repository_name(repository)
        _validate_commit(sha, "tag object id")
        try:
            response = self._request(
                "GET", self._url(self.api_base, f"/repos/{repository}/git/tags/{sha}")
            )
        except GitHubNotFound as error:
            if corroborate_missing and self._tag_object_absence_corroborated(
                repository, expected_repository_id
            ):
                raise TagObjectNotFound(error.status, error.message) from error
            raise GitHubNotFound(error.status, error.message) from error
        payload = self._json(response)
        try:
            data = _validate_tag_object_observation(payload)
        except GitHubApiError as error:
            raise TagObjectIdentityError(error.status, error.message) from error
        if (
            not isinstance(data.get("sha"), str)
            or HEX40.fullmatch(data["sha"]) is None
            or data["sha"] != sha
        ):
            raise TagObjectIdentityError(0, "git tag response does not match the requested tag object id")
        return data

    def create_tag_object(
        self,
        repository: str,
        tag: str,
        message: str,
        commit: str,
        *,
        tagger: Mapping[str, Any],
    ) -> dict:
        repository = _validate_repository_name(repository)
        try:
            tagger_identity = _tagger_from_dict(dict(tagger), "tag creation tagger")
        except AuthorityError as error:
            raise ValidationError(str(error)) from error
        payload = {
            "tag": tag,
            "message": message,
            "object": commit,
            "type": "commit",
            "tagger": _tagger_dict(tagger_identity),
        }
        body = _canonical(payload)
        response = self._request(
            "POST",
            self._url(self.api_base, f"/repos/{repository}/git/tags"),
            body=body,
            content_type="application/json",
        )
        data = _validate_tag_object_observation(self._json(response), label="git tag creation")
        response_tagger = data.get("tagger")
        if isinstance(response_tagger, dict):
            if (
                response_tagger.get("name") != tagger_identity.name
                or response_tagger.get("email") != tagger_identity.email
            ):
                raise GitHubApiError(0, "git tag creation response tagger does not match the requested tagger")
        return data

    def create_tag_ref(self, repository: str, tag: str, sha: str) -> dict:
        repository = _validate_repository_name(repository)
        payload = {"ref": f"refs/tags/{tag}", "sha": sha}
        body = _canonical(payload)
        response = self._request(
            "POST",
            self._url(self.api_base, f"/repos/{repository}/git/refs"),
            body=body,
            content_type="application/json",
        )
        data = self._json(response)
        if not isinstance(data, dict):
            raise GitHubApiError(0, "git ref creation response is not an object")
        ref_value = data.get("ref")
        obj = data.get("object")
        if (
            not isinstance(ref_value, str)
            or ref_value != f"refs/tags/{tag}"
            or not isinstance(obj, dict)
            or obj.get("type") != "tag"
            or not isinstance(obj.get("sha"), str)
            or HEX40.fullmatch(obj["sha"]) is None
        ):
            raise GitHubApiError(0, "git ref creation response is malformed or incomplete")
        return data

    def list_releases(self, repository: str) -> list[dict]:
        repository = _validate_repository_name(repository)
        return [
            _validate_release_observation(item, label="release listing item")
            for item in self._paginate(f"/repos/{repository}/releases")
        ]

    def get_release(self, repository: str, release_id: int) -> dict:
        repository = _validate_repository_name(repository)
        response = self._request("GET", self._url(self.api_base, f"/repos/{repository}/releases/{release_id}"))
        data = _validate_release_observation(self._json(response), require_full=True)
        if data["id"] != release_id:
            raise GitHubApiError(0, "release response id does not match the requested release id")
        return data

    def get_latest_release(self, repository: str) -> dict | None:
        repository = _validate_repository_name(repository)
        try:
            response = self._request("GET", self._url(self.api_base, f"/repos/{repository}/releases/latest"))
        except GitHubNotFound:
            return None
        return _validate_release_observation(self._json(response), label="latest release")

    def create_release(self, repository: str, payload: Mapping[str, Any]) -> dict:
        repository = _validate_repository_name(repository)
        response = self._request(
            "POST",
            self._url(self.api_base, f"/repos/{repository}/releases"),
            body=_canonical(dict(payload)),
            content_type="application/json",
        )
        return _validate_release_observation(
            self._json(response), require_full=True, label="release creation"
        )

    def update_release(self, repository: str, release_id: int, payload: Mapping[str, Any]) -> dict:
        repository = _validate_repository_name(repository)
        response = self._request(
            "PATCH",
            self._url(self.api_base, f"/repos/{repository}/releases/{release_id}"),
            body=_canonical(dict(payload)),
            content_type="application/json",
        )
        return _validate_release_observation(
            self._json(response), require_full=True, label="release update"
        )

    def list_release_assets(self, repository: str, release_id: int) -> list[dict]:
        repository = _validate_repository_name(repository)
        return [
            _validate_asset_observation(item)
            for item in self._paginate(f"/repos/{repository}/releases/{release_id}/assets")
        ]

    def upload_release_asset(
        self,
        repository: str,
        release_id: int,
        name: str,
        content: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> dict:
        repository = _validate_repository_name(repository)
        name = _validate_safe_name(name)
        if not isinstance(content, (bytes, bytearray)):
            raise ValidationError("release asset content must be bytes")
        url = self._url(
            self.upload_base,
            f"/repos/{repository}/releases/{release_id}/assets",
            {"name": name},
        )
        response = self._request(
            "POST",
            url,
            body=bytes(content),
            content_type=content_type,
            accept="application/vnd.github+json",
        )
        return _validate_asset_observation(self._json(response), label="release asset upload")

    def download_release_asset(self, repository: str, asset_id: int) -> bytes:
        repository = _validate_repository_name(repository)
        response = self._request(
            "GET",
            self._url(self.api_base, f"/repos/{repository}/releases/assets/{asset_id}"),
            accept="application/octet-stream",
        )
        return response.body


def _release_absence_corroborated(
    client: Any,
    repository: str,
    expected_repository_id: int,
    release_id: int,
    tag: str,
) -> bool:
    """Return True only with proven current draft visibility and a complete release listing.

    Draft Releases can be invisible to callers without push access, and a 404 on the release lookup can mask the
    same authorization boundary. Require the authenticated repository identity to match the durable ledger and its
    effective permissions to prove push access before a complete release listing may establish absence.
    """
    try:
        repository_record = client.get_repository(repository)
    except GitHubNotFound as error:
        raise UncertainRemoteError(
            "release absence is uncorroborated: the authenticated repository identity is not visible"
        ) from error
    except (TransportError, GitHubServerError) as error:
        raise InterruptedResponse(
            "release absence corroboration was interrupted; retry verification"
        ) from error
    except GitHubClientError as error:
        raise UncertainRemoteError(
            "release absence corroboration received an uncertain repository identity error"
        ) from error
    if not isinstance(repository_record, dict):
        raise UncertainRemoteError("release absence is uncorroborated: repository identity is malformed")
    identifier = repository_record.get("id")
    full_name = repository_record.get("full_name")
    permissions = repository_record.get("permissions")
    if (
        isinstance(identifier, bool)
        or not isinstance(identifier, int)
        or identifier < 1
        or identifier != expected_repository_id
    ):
        raise UncertainRemoteError(
            "release absence is uncorroborated: authenticated repository identity differs from the durable ledger"
        )
    if not isinstance(full_name, str) or full_name.casefold() != repository.casefold():
        raise UncertainRemoteError(
            "release absence is uncorroborated: authenticated repository name differs from the durable ledger"
        )
    if not isinstance(permissions, dict) or permissions.get("push") is not True:
        raise UncertainRemoteError(
            "release absence is uncorroborated: push permission is not proven, so draft visibility is incomplete"
        )
    try:
        releases = client.list_releases(repository)
    except GitHubNotFound as error:
        raise UncertainRemoteError(
            "release absence is uncorroborated: the release listing is not visible"
        ) from error
    except (TransportError, GitHubServerError) as error:
        raise InterruptedResponse(
            "release absence corroboration was interrupted; retry verification"
        ) from error
    except GitHubClientError as error:
        raise UncertainRemoteError(
            "release absence corroboration received an uncertain remote error"
        ) from error
    for item in releases:
        if not isinstance(item, dict):
            raise UncertainRemoteError("release absence corroboration returned a malformed release")
        item_id = item.get("id")
        if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id < 1:
            raise UncertainRemoteError("release absence corroboration returned a release without a valid id")
        if item_id == release_id or item.get("tag_name") == tag:
            return False
    return True


def _dependency_release_drift(
    client: Any,
    ledger: "RepositoryLedger",
    entry: dict,
) -> ReleaseObservation:
    """Return a typed observation for a verified dependency Release."""
    repository = ledger.repository
    tag = entry.get("tag")
    release_id = entry.get("release_id")
    if (
        not isinstance(tag, str)
        or isinstance(release_id, bool)
        or not isinstance(release_id, int)
        or release_id < 1
    ):
        raise LedgerCorrupt("verified dependency entry has no valid tag or release id")
    try:
        receipt = ledger.verified_receipt(tag)
        evidence = entry.get("evidence")
        if not isinstance(evidence, dict):
            raise ValidationError("verified dependency entry has no evidence record")
        verification = ledger.read_receipt_file(
            _validate_hex64(evidence.get("verification_digest"), "verification_digest"),
            "verification",
        )
    except (LedgerCorrupt, ValidationError, protocol.Problem) as error:
        raise PromotionError(f"dependency verification evidence cannot be read: {error}") from error
    if (
        not isinstance(receipt.get("release"), dict)
        or receipt.get("release", {}).get("id") != release_id
        or not isinstance(verification.get("release"), dict)
        or verification.get("release", {}).get("id") != release_id
    ):
        return ReleaseObservation("drift", "verified dependency evidence names a different release id")
    try:
        publisher = _publisher_from_dict(verification.get("publisher"), "dependency verification publisher")
    except AuthorityError as error:
        raise PromotionError(f"dependency verification publisher is invalid: {error}") from error
    try:
        release = client.get_release(repository, release_id)
    except GitHubNotFound as error:
        if _release_absence_corroborated(client, repository, ledger.repository_id, release_id, tag):
            return ReleaseObservation("drift", "verified Release is missing remotely")
        raise UncertainRemoteError(
            "dependency release lookup returned 404 but a complete release listing still records it"
        ) from error
    except (TransportError, GitHubServerError) as error:
        raise InterruptedResponse("dependency Release verification was interrupted; retry") from error
    except GitHubClientError as error:
        raise UncertainRemoteError(
            "dependency Release verification received an uncertain remote error"
        ) from error
    if not isinstance(release, dict):
        raise UncertainRemoteError("dependency Release response is not an object")
    if release.get("id") != release_id:
        raise UncertainRemoteError(
            "dependency Release lookup returned a different release id; response is malformed"
        )
    if release.get("tag_name") != tag or release.get("name") != tag:
        return ReleaseObservation("drift", "verified Release tag or name changed")
    if release.get("draft") is not False:
        return ReleaseObservation("drift", "verified Release is no longer published non-draft")
    if release.get("prerelease") is not True:
        return ReleaseObservation("drift", "verified Release prerelease flag changed")
    if release.get("immutable") is not True:
        return ReleaseObservation("drift", "verified Release immutable flag changed")
    body = release.get("body")
    if not isinstance(body, str) or _sha256(body.encode("utf-8")) != verification.get("notes_sha256"):
        return ReleaseObservation("drift", "verified Release notes changed")
    if not _release_author_matches(release, publisher):
        return ReleaseObservation("drift", "verified Release author changed")
    try:
        latest = client.get_latest_release(repository)
    except (TransportError, GitHubServerError) as error:
        raise InterruptedResponse("dependency Release verification was interrupted; retry") from error
    except GitHubClientError as error:
        raise UncertainRemoteError("dependency Release verification received an uncertain remote error") from error
    if latest is not None and (latest.get("id") == release_id or latest.get("tag_name") == tag):
        return ReleaseObservation("drift", "verified Release is now returned as latest")
    expected_assets = verification.get("assets")
    if not isinstance(expected_assets, list):
        raise UncertainRemoteError("verified dependency assets are malformed")
    expected_by_name: dict[str, dict] = {}
    for item in expected_assets:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise UncertainRemoteError("verified dependency assets are malformed")
        expected_by_name[item["name"]] = item
    try:
        remote_assets = client.list_release_assets(repository, release_id)
    except GitHubNotFound as error:
        raise UncertainRemoteError(
            "dependency asset listing returned 404; cannot infer drift from a lone 404"
        ) from error
    except (TransportError, GitHubServerError) as error:
        raise InterruptedResponse("dependency asset verification was interrupted; retry") from error
    except GitHubClientError as error:
        raise UncertainRemoteError(
            "dependency asset verification received an uncertain remote error"
        ) from error
    remote_by_name: dict[str, dict] = {}
    remote_ids: set[int] = set()
    for asset in remote_assets:
        if not isinstance(asset, dict):
            raise UncertainRemoteError("dependency release asset observation is not an object")
        asset_id = asset.get("id")
        name = asset.get("name")
        if (
            isinstance(asset_id, bool)
            or not isinstance(asset_id, int)
            or asset_id < 1
            or not isinstance(name, str)
            or not name
        ):
            raise UncertainRemoteError("dependency release asset observation has invalid identity")
        if asset_id in remote_ids or name in remote_by_name:
            return ReleaseObservation("drift", "remote release assets have duplicate identities")
        remote_ids.add(asset_id)
        remote_by_name[name] = asset
    for name, asset in sorted(remote_by_name.items()):
        problem = _asset_upload_metadata_problem(asset)
        if problem is not None:
            raise UncertainRemoteError(
                f"dependency release asset {name!r} observation is incomplete: {problem}"
            )
    if set(remote_by_name) != set(expected_by_name):
        return ReleaseObservation("drift", "remote release asset set differs from verified receipt")
    metadata_drifts: list[str] = []
    for name in sorted(expected_by_name):
        expected = expected_by_name[name]
        asset = remote_by_name[name]
        if asset.get("id") != expected.get("id"):
            metadata_drifts.append(f"release asset {name!r} id changed")
        if asset.get("size") != expected.get("bytes"):
            metadata_drifts.append(f"release asset {name!r} size changed")
        if not _asset_uploader_matches(asset, publisher):
            metadata_drifts.append(f"release asset {name!r} uploader or state changed")
        digest = asset.get("digest")
        if digest is not None and digest != f"sha256:{expected.get('sha256')}":
            metadata_drifts.append(f"release asset {name!r} metadata digest changed")
    if metadata_drifts:
        return ReleaseObservation("drift", "; ".join(metadata_drifts))
    byte_drifts: list[str] = []
    download_errors: list[BaseException] = []
    for name in sorted(expected_by_name):
        expected = expected_by_name[name]
        asset = remote_by_name[name]
        try:
            content = client.download_release_asset(repository, asset["id"])
        except GitHubNotFound as error:
            download_errors.append(
                UncertainRemoteError("dependency asset download returned 404; cannot infer drift from a lone 404")
            )
            continue
        except (TransportError, GitHubServerError) as error:
            download_errors.append(
                InterruptedResponse("dependency asset verification was interrupted; retry")
            )
            continue
        except GitHubClientError as error:
            download_errors.append(
                UncertainRemoteError("dependency asset verification received an uncertain remote error")
            )
            continue
        if (
            not isinstance(content, (bytes, bytearray))
            or len(content) != expected.get("bytes")
            or _sha256(bytes(content)) != expected.get("sha256")
        ):
            byte_drifts.append(f"release asset {name!r} bytes changed")
    if byte_drifts:
        return ReleaseObservation("drift", "; ".join(byte_drifts))
    if download_errors:
        raise download_errors[0]
    return ReleaseObservation("intact")


# ---------------------------------------------------------------------------
# Protected authority and release notes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TaggerIdentity:
    name: str
    email: str


def _validate_tagger_identity(tagger: Any, label: str = "tagger") -> TaggerIdentity:
    if not isinstance(tagger, TaggerIdentity):
        raise AuthorityError(f"{label} must be a TaggerIdentity")
    if not isinstance(tagger.name, str) or not tagger.name.strip():
        raise AuthorityError(f"{label} name must be non-empty")
    if not isinstance(tagger.email, str) or EMAIL.fullmatch(tagger.email) is None:
        raise AuthorityError(f"{label} email must be a bare email address")
    return tagger


def _tagger_dict(tagger: TaggerIdentity) -> dict:
    tagger = _validate_tagger_identity(tagger)
    return {"name": tagger.name, "email": tagger.email}


def _tagger_from_dict(value: Any, label: str = "tagger") -> TaggerIdentity:
    if not isinstance(value, dict) or set(value) != {"name", "email"}:
        raise AuthorityError(f"{label} is malformed")
    return _validate_tagger_identity(TaggerIdentity(value.get("name"), value.get("email")), label)


@dataclass(frozen=True)
class PublisherIdentity:
    id: int
    login: str


def _validate_publisher_identity(publisher: Any, label: str = "publisher") -> PublisherIdentity:
    if not isinstance(publisher, PublisherIdentity):
        raise AuthorityError(f"{label} must be a PublisherIdentity")
    if isinstance(publisher.id, bool) or not isinstance(publisher.id, int) or publisher.id < 1:
        raise AuthorityError(f"{label} id must be a positive integer")
    if not isinstance(publisher.login, str) or not publisher.login.strip():
        raise AuthorityError(f"{label} login must be non-empty")
    return publisher


def _publisher_dict(publisher: PublisherIdentity) -> dict:
    return {"id": publisher.id, "login": publisher.login}


def _publisher_from_dict(value: Any, label: str = "publisher") -> PublisherIdentity:
    if not isinstance(value, dict) or set(value) != {"id", "login"}:
        raise AuthorityError(f"{label} is malformed")
    return _validate_publisher_identity(PublisherIdentity(value.get("id"), value.get("login")), label)


@dataclass(frozen=True)
class AuthorityGrant:
    operator: str
    approval_id: str
    approved_commit: str
    default_tip: str
    repository: str
    repository_id: int
    tag: str
    version: str
    profile: str
    bundle_digest: str
    signing_disposition: str
    publisher: PublisherIdentity
    original_approval_digest: str
    current_approval_digest: str
    decision_digest: str
    policy_digest: str
    expires_at: str
    tagger: TaggerIdentity
    original_approval: dict
    current_approval: dict | None = None
    tag_authorization: dict | None = None
    tag_authorization_id: str | None = None
    grant_digest: str | None = None


def _grant_approval_payload(grant: AuthorityGrant) -> dict:
    publisher = _validate_publisher_identity(grant.publisher, "authority publisher")
    tagger = _validate_tagger_identity(grant.tagger, "authority tagger")
    return {
        "operator": grant.operator,
        "approval_id": grant.approval_id,
        "approved_commit": grant.approved_commit,
        "default_tip": grant.default_tip,
        "repository": grant.repository,
        "repository_id": grant.repository_id,
        "tag": grant.tag,
        "version": grant.version,
        "profile": grant.profile,
        "bundle_digest": grant.bundle_digest,
        "signing_disposition": grant.signing_disposition,
        "publisher": _publisher_dict(publisher),
        "original_approval_digest": grant.original_approval_digest,
        "current_approval_digest": grant.current_approval_digest,
        "decision_digest": grant.decision_digest,
        "policy_digest": grant.policy_digest,
        "expires_at": grant.expires_at,
        "tagger": _tagger_dict(tagger),
    }


GRANT_PAYLOAD_FIELDS = frozenset(
    (
        "operator",
        "approval_id",
        "approved_commit",
        "default_tip",
        "repository",
        "repository_id",
        "tag",
        "version",
        "profile",
        "bundle_digest",
        "signing_disposition",
        "publisher",
        "original_approval_digest",
        "current_approval_digest",
        "decision_digest",
        "policy_digest",
        "expires_at",
        "tagger",
    )
)


def _grant_payload(grant: AuthorityGrant) -> dict:
    return _grant_approval_payload(grant)


def _grant_digest(grant: AuthorityGrant) -> str:
    return _sha256(_canonical(_grant_approval_payload(grant)))


VERIFICATION_FIELDS = {
    "schema",
    "repository",
    "repository_id",
    "tag",
    "version",
    "commit",
    "profile",
    "tag_object",
    "release",
    "bundle_digest",
    "manifest_sha256",
    "staged_receipt_sha256",
    "publication_receipt_digest",
    "assets",
    "publisher",
    "notes_sha256",
    "verified_at",
    "verifier",
    "checks",
}


def _empty_evidence(approval_digest: str) -> dict:
    return {
        "approval_digest": _validate_hex64(approval_digest, "approval_digest"),
        "publication_receipt_digest": None,
        "verification_digest": None,
    }


def _new_ledger_entry(
    *,
    patch: int,
    tag: str,
    version: str,
    commit: str,
    tag_object: str,
    bundle_digest: str,
    approval_digest: str,
) -> dict:
    return {
        "patch": patch,
        "tag": tag,
        "version": version,
        "commit": commit,
        "tag_object": tag_object,
        "bundle_digest": _validate_hex64(bundle_digest, "bundle_digest"),
        "state": "tagged",
        "release_id": None,
        "evidence": _empty_evidence(approval_digest),
    }


def _user_matches(value: Any, publisher: PublisherIdentity) -> bool:
    if not isinstance(value, dict):
        return False
    identifier = value.get("id")
    login = value.get("login")
    return (
        not isinstance(identifier, bool)
        and isinstance(identifier, int)
        and identifier == publisher.id
        and isinstance(login, str)
        and login.casefold() == publisher.login.casefold()
    )


def _release_author_matches(release: Any, publisher: PublisherIdentity) -> bool:
    return isinstance(release, dict) and _user_matches(release.get("author"), publisher)


def _asset_uploader_matches(asset: Any, publisher: PublisherIdentity) -> bool:
    return (
        isinstance(asset, dict)
        and asset.get("state") == "uploaded"
        and _user_matches(asset.get("uploader"), publisher)
    )


class AuthorityVerifier(Protocol):
    def authorize(
        self,
        request: "PromotionRequest",
        phase: str,
        context: Mapping[str, Any],
    ) -> AuthorityGrant: ...


class FailClosedAuthority:
    """Default adapter until the protected #32 verifier is integrated."""

    def authorize(self, request: "PromotionRequest", phase: str, context: Mapping[str, Any]) -> AuthorityGrant:
        raise AuthorityError(
            "the protected #32 authority verifier is not integrated; promotion refuses to invent approval or checks"
        )


def render_release_notes(notes: Mapping[str, Any]) -> str:
    sections = (
        ("features", "Features"),
        ("fixes", "Fixes"),
        ("breaks", "Breaking changes"),
        ("migration", "Migration"),
    )
    parts: list[str] = []
    for key, title in sections:
        items = notes.get(key) or []
        if not isinstance(items, list):
            raise ValidationError(f"release notes {key!r} must be a list")
        if items:
            lines = "\n".join(f"- {item}" for item in items)
            parts.append(f"## {title}\n\n{lines}")
    if not parts:
        return "No user-facing changes.\n"
    return "\n\n".join(parts) + "\n"


@dataclass(frozen=True)
class PromotionRequest:
    repository: str
    repository_id: int
    tag: str
    version: str
    commit: str
    profile: str
    bundle: dict
    release: dict
    files: dict[str, bytes]
    tag_message: str = ""
    as_of: str | None = None

    @classmethod
    def from_bundle(
        cls,
        bundle: dict,
        files: Mapping[str, bytes],
        *,
        repository_id: int,
        tag_message: str = "",
        as_of: str | None = None,
    ) -> "PromotionRequest":
        if not isinstance(bundle, dict):
            raise ValidationError("bundle document must be an object")
        if not isinstance(files, Mapping):
            raise ValidationError("bundle files must be a mapping")
        materialised = {str(name): bytes(content) for name, content in files.items()}
        if "release.json" not in materialised:
            raise ValidationError("bundle files must include release.json")
        release = _parse_release_json(materialised["release.json"])
        return cls(
            repository=bundle.get("repository"),  # type: ignore[arg-type]
            repository_id=repository_id,
            tag=bundle.get("tag"),  # type: ignore[arg-type]
            version=bundle.get("version"),  # type: ignore[arg-type]
            commit=bundle.get("commit"),  # type: ignore[arg-type]
            profile=bundle.get("profile"),  # type: ignore[arg-type]
            bundle=copy.deepcopy(bundle),
            release=release,
            files=materialised,
            tag_message=tag_message,
            as_of=as_of,
        )


@dataclass(frozen=True)
class PromotionResult:
    repository: str
    repository_id: int
    tag: str
    version: str
    commit: str
    profile: str
    patch: int
    tag_object: str
    release_id: int
    state: str
    receipt: dict
    action: str
    revision: int


@dataclass(frozen=True)
class AllocationResult:
    repository: str
    repository_id: int
    tag: str
    version: str
    commit: str
    profile: str
    patch: int
    tag_object: str
    state: str
    action: str
    revision: int
    tag_authorization: dict


# ---------------------------------------------------------------------------
# Promotion state machine
# ---------------------------------------------------------------------------


def _validate_documents(request: PromotionRequest) -> str:
    repository = _validate_repository_name(request.repository)
    _validate_repository_id(request.repository_id)
    tag = _validate_tag(request.tag)
    _validate_commit(request.commit, "commit")
    if not isinstance(request.version, str) or protocol.BETA_VERSION.fullmatch(request.version) is None:
        raise ValidationError("version must be 0.0.N-beta with the exact ASCII grammar")
    if not isinstance(request.profile, str) or request.profile not in protocol.PROFILES:
        raise ValidationError("profile must be one of the six release profiles")
    if not isinstance(request.bundle, dict) or not isinstance(request.release, dict):
        raise ValidationError("bundle and release must be JSON objects")
    try:
        protocol.validate_bundle(request.bundle, as_of=request.as_of)
        protocol.validate_release(request.release, as_of=request.as_of)
        protocol.validate_release_against_bundle(request.release, request.bundle, as_of=request.as_of)
        protocol.validate_tag_and_version(tag, request.version)
    except protocol.Problem as error:
        raise ValidationError(str(error)) from error
    for field, expected in (
        ("repository", repository),
        ("tag", tag),
        ("version", request.version),
        ("commit", request.commit),
        ("profile", request.profile),
    ):
        if request.bundle.get(field) != expected or request.release.get(field) != expected:
            raise ValidationError(f"request {field} does not match the sealed bundle and release manifest")
    return render_release_notes(request.release["notes"])


class ReleasePromoter:
    """Promote one sealed beta bundle through a recoverable draft and verify the published prerelease."""

    def __init__(
        self,
        store: PromotionStore,
        client: GitHubClient,
        authority: AuthorityVerifier | Callable[..., AuthorityGrant],
        *,
        signature_verifier: Callable[[bytes, bytes, dict], bool] | None = None,
        prerequisites: Any = None,
        verifier_id: str = "release-promote",
    ) -> None:
        self.store = store
        self.client = client
        self.authority = authority
        self.signature_verifier = signature_verifier
        self.prerequisites = prerequisites if prerequisites is not None else EmptyPrerequisiteProvider()
        self.verifier_id = verifier_id

    # -- small ledger helpers -------------------------------------------------

    def _append(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        event: str,
        *,
        new_ledger: dict | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> LedgerSnapshot:
        return ledger.append(snapshot.revision, event, new_ledger, details)

    def _entry(self, snapshot: LedgerSnapshot, tag: str) -> dict | None:
        return next((copy.deepcopy(entry) for entry in snapshot.ledger["entries"] if entry["tag"] == tag), None)

    def _replace_entry(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        tag: str,
        event: str,
        *,
        state: str,
        release_id: int | None | object = _UNSET,
        evidence: Mapping[str, Any] | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> LedgerSnapshot:
        candidate = copy.deepcopy(snapshot.ledger)
        entry = next((item for item in candidate["entries"] if item["tag"] == tag), None)
        if entry is None:
            raise ValidationError(f"tag {tag!r} is absent from the ledger")
        entry["state"] = state
        if release_id is not _UNSET:
            entry["release_id"] = release_id  # type: ignore[assignment]
        if evidence is not None:
            entry["evidence"] = copy.deepcopy(dict(evidence))
        return self._append(ledger, snapshot, event, new_ledger=candidate, details=details)

    def _record_error(self, ledger: RepositoryLedger, phase: str, error: BaseException) -> None:
        try:
            latest = ledger.read()
            self._append(
                ledger,
                latest,
                "error",
                details={"phase": phase, "reason": f"{type(error).__name__}: {error}"[:500]},
            )
        except PromotionError:
            pass

    def _candidate_digest(self, ledger: RepositoryLedger, tag: str) -> str | None:
        bound = None
        for record in ledger.history():
            details = record["details"]
            if details.get("tag") == tag and isinstance(details.get("bundle_digest"), str):
                if record["event"] in ("tag_intent", "tag_created", "candidate_bound", "published_verified"):
                    bound = details["bundle_digest"]
        return bound

    def _active_tag_intents(self, ledger: RepositoryLedger) -> dict[str, dict]:
        active: dict[str, dict] = {}
        for record in ledger.history():
            event = record["event"]
            details = record["details"]
            tag = details.get("tag")
            if event == "tag_intent" and isinstance(tag, str):
                active[tag] = copy.deepcopy(details)
            elif event == "tag_intent_cancelled" and isinstance(tag, str):
                active.pop(tag, None)
            elif event == "tag_object_prepared" and isinstance(tag, str):
                # The prepared tag object is bound to the active tag intent.
                continue
            elif event == "tag_created" and isinstance(tag, str):
                active.pop(tag, None)
            elif event in ("quarantined", "abandoned", "published_verified") and isinstance(tag, str):
                active.pop(tag, None)
        return active

    def _expected_tag_object(self, ledger: RepositoryLedger, tag: str) -> dict | None:
        prepared: dict | None = None
        for record in ledger.history():
            event = record["event"]
            details = record["details"]
            if details.get("tag") != tag:
                continue
            if event == "tag_intent":
                prepared = None
            elif event == "tag_intent_cancelled":
                prepared = None
            elif event == "tag_object_prepared":
                prepared = copy.deepcopy(details)
            elif event in ("tag_created", "quarantined", "abandoned", "published_verified"):
                prepared = None
        return prepared

    def _publish_intents(self, ledger: RepositoryLedger, tag: str) -> list[dict]:
        intents: list[dict] = []
        for record in ledger.history():
            details = record["details"]
            if record["event"] == "publish_intent" and details.get("tag") == tag:
                intents.append(copy.deepcopy(details))
        return intents

    def _latest_quarantine_reason(self, ledger: RepositoryLedger, tag: str) -> str | None:
        return ledger.quarantine_reason(tag)

    # -- durable evidence helpers ---------------------------------------------

    def _bundle_digest_from_request(self, request: PromotionRequest) -> str:
        metadata = [
            {
                "name": entry["name"],
                "bytes": entry["bytes"],
                "sha256": entry["sha256"],
            }
            for entry in request.bundle["files"]
        ]
        return protocol.bundle_digest(metadata)

    def _validate_original_approval_record(
        self,
        payload: Any,
        approval_digest: Any,
        request: PromotionRequest,
        *,
        label: str = "original approval",
    ) -> dict:
        try:
            return _validate_approval_document(
                payload,
                approval_digest,
                repository=request.repository,
                repository_id=request.repository_id,
                tag=request.tag,
                version=request.version,
                commit=request.commit,
                profile=request.profile,
                bundle_digest=request.bundle["bundle_digest"],
                release_manifest_sha256=request.bundle["release_manifest_sha256"],
                require_resume=False,
                label=label,
            )
        except ValidationError as error:
            raise ValidationError(str(error)) from error

    def _validate_current_approval_record(
        self,
        payload: Any,
        approval_digest: Any,
        request: PromotionRequest,
        *,
        label: str = "current approval",
    ) -> dict:
        return _validate_approval_document(
            payload,
            approval_digest,
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            commit=request.commit,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            release_manifest_sha256=request.bundle["release_manifest_sha256"],
            label=label,
        )

    def _original_approval_payload(
        self,
        ledger: RepositoryLedger,
        entry: dict,
        request: PromotionRequest,
    ) -> dict:
        evidence = entry.get("evidence")
        if not isinstance(evidence, dict):
            raise ValidationError("ledger entry has no evidence record")
        approval_digest = evidence.get("approval_digest")
        if not isinstance(approval_digest, str) or HEX64.fullmatch(approval_digest) is None:
            raise ValidationError("every ledger entry requires a non-null original approval_digest")
        payload: dict | None = None
        seen_authorization = False
        for record in ledger.history():
            details = record["details"]
            if details.get("tag") != entry["tag"]:
                continue
            if record["event"] not in ("tag_intent", "tag_object_prepared", "tag_created"):
                continue
            candidate = details.get("original_approval")
            candidate_digest = details.get("original_approval_digest")
            authorization = details.get("tag_authorization")
            if isinstance(authorization, dict):
                seen_authorization = True
                if candidate is None:
                    candidate = authorization.get("original_approval")
                    candidate_digest = authorization.get("original_approval_digest")
            if (
                isinstance(candidate, dict)
                and candidate_digest == approval_digest
                and _authority_approval_digest(candidate) == approval_digest
            ):
                payload = copy.deepcopy(candidate)
                if seen_authorization:
                    break
        if payload is None:
            raise ValidationError("the original approval record for the ledger entry is absent")
        if not seen_authorization:
            raise ValidationError("the original tag authorization record for the ledger entry is absent")
        return self._validate_original_approval_record(payload, approval_digest, request)

    def _stored_tag_authorization(self, ledger: RepositoryLedger, tag: str) -> dict | None:
        found: dict | None = None
        for record in ledger.history():
            details = record["details"]
            if details.get("tag") != tag:
                continue
            event = record["event"]
            if event in ("tag_intent", "tag_intent_cancelled"):
                found = None
                continue
            authorization = details.get("tag_authorization")
            if authorization is None:
                continue
            if not isinstance(authorization, dict):
                raise ValidationError("stored tag authorization is malformed")
            if found is None:
                found = copy.deepcopy(authorization)
            elif _canonical(found) != _canonical(authorization):
                raise ValidationError(f"conflicting stored tag authorizations exist for {tag!r}")
        return found

    def _stored_tagger(self, ledger: RepositoryLedger, tag: str) -> TaggerIdentity | None:
        found: TaggerIdentity | None = None
        for record in ledger.history():
            details = record["details"]
            if details.get("tag") != tag:
                continue
            event = record["event"]
            if event == "tag_intent_cancelled":
                found = None
                continue
            if event not in ("tag_intent", "tag_object_prepared", "tag_created"):
                continue
            tagger_value = details.get("tagger")
            if tagger_value is None:
                continue
            tagger = _tagger_from_dict(tagger_value, "stored tagger")
            if found is None:
                found = tagger
            elif found != tagger:
                raise ValidationError(f"conflicting stored taggers exist for {tag!r}")
        return found

    def _validate_stored_tag_authorization(
        self,
        ledger: RepositoryLedger,
        entry: dict,
        request: PromotionRequest,
    ) -> dict:
        authorization = self._stored_tag_authorization(ledger, entry["tag"])
        if authorization is None:
            raise ValidationError("the original tag authorization record for the ledger entry is absent")
        original = self._original_approval_payload(ledger, entry, request)
        approval_digest = _validate_hex64(
            entry["evidence"]["approval_digest"], "ledger original approval_digest"
        )
        stored_tagger = self._stored_tagger(ledger, entry["tag"])
        if stored_tagger is None:
            raise ValidationError("the stored original tagger is absent")
        return _validate_tag_authorization_document(
            authorization,
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            commit=request.commit,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            release_manifest_sha256=request.bundle["release_manifest_sha256"],
            tag_object_sha=entry["tag_object"],
            ledger_patch=entry["patch"],
            original_approval_digest=approval_digest,
            original_approval=original,
            expected_tagger=stored_tagger,
            label="stored tag authorization",
        )

    def _validate_entry_evidence(
        self,
        ledger: RepositoryLedger,
        entry: dict,
        request: PromotionRequest,
    ) -> dict:
        bundle_digest = entry.get("bundle_digest")
        if not isinstance(bundle_digest, str) or HEX64.fullmatch(bundle_digest) is None:
            raise ValidationError("ledger entry has no valid immutable bundle_digest")
        recomputed = self._bundle_digest_from_request(request)
        if recomputed != request.bundle["bundle_digest"] or bundle_digest != recomputed:
            raise ValidationError("ledger bundle_digest does not match the recomputed sealed bundle")
        evidence = entry.get("evidence")
        if not isinstance(evidence, dict) or set(evidence) != {
            "approval_digest",
            "publication_receipt_digest",
            "verification_digest",
        }:
            raise ValidationError("ledger entry evidence record is malformed")
        self._original_approval_payload(ledger, entry, request)
        publication_digest = evidence.get("publication_receipt_digest")
        verification_digest = evidence.get("verification_digest")
        for label, value in (
            ("publication_receipt_digest", publication_digest),
            ("verification_digest", verification_digest),
        ):
            if value is not None:
                _validate_hex64(value, label)
        if (publication_digest is None) != (verification_digest is None):
            raise ValidationError("publication and verification evidence must be present or absent together")
        state = entry.get("state")
        if state == "verified" and (publication_digest is None or verification_digest is None):
            raise ValidationError("a verified ledger entry requires publication receipt and verification digests")
        if state in ("tagged", "staged", "published", "abandoned") and (
            publication_digest is not None or verification_digest is not None
        ):
            raise ValidationError(f"a {state} ledger entry cannot carry publication or verification evidence")
        return evidence

    def _build_verification_record(
        self,
        request: PromotionRequest,
        entry: dict,
        release_id: int,
        staged_receipt_sha256: str,
        receipt_digest: str,
        asset_receipts: list[dict],
        publisher: PublisherIdentity,
        notes_body: str,
        verified_at: str,
    ) -> dict:
        return {
            "schema": "publication-verification.v1",
            "repository": request.repository,
            "repository_id": request.repository_id,
            "tag": request.tag,
            "version": request.version,
            "commit": request.commit,
            "profile": request.profile,
            "tag_object": entry["tag_object"],
            "release": {
                "id": release_id,
                "tag": request.tag,
                "draft": False,
                "prerelease": True,
                "latest": False,
                "immutable": True,
            },
            "bundle_digest": request.bundle["bundle_digest"],
            "manifest_sha256": request.bundle["release_manifest_sha256"],
            "staged_receipt_sha256": staged_receipt_sha256,
            "publication_receipt_digest": receipt_digest,
            "assets": sorted(asset_receipts, key=lambda item: item["name"]),
            "publisher": _publisher_dict(publisher),
            "notes_sha256": _sha256(notes_body.encode("utf-8")),
            "verified_at": verified_at,
            "verifier": self.verifier_id,
            "checks": {
                "draft": False,
                "prerelease": True,
                "latest": False,
                "immutable": True,
                "author_matches_publisher": True,
                "uploaders_match_publisher": True,
                "signature_disposition": request.bundle["signing"]["disposition"],
            },
        }

    def _load_verified_evidence(
        self,
        ledger: RepositoryLedger,
        request: PromotionRequest,
        entry: dict,
        *,
        as_of: str | None = None,
    ) -> tuple[dict, dict, str, str]:
        if entry.get("state") != "verified":
            raise ValidationError("verified evidence requested for a non-verified ledger entry")
        evidence = self._validate_entry_evidence(ledger, entry, request)
        publication_digest = _validate_hex64(evidence.get("publication_receipt_digest"), "publication_receipt_digest")
        verification_digest = _validate_hex64(evidence.get("verification_digest"), "verification_digest")
        details = None
        for record in ledger.history():
            record_details = record["details"]
            if (
                record["event"] == "published_verified"
                and record_details.get("tag") == request.tag
                and isinstance(record_details.get("receipt"), dict)
                and isinstance(record_details.get("verification"), dict)
            ):
                details = record_details
        if details is None:
            raise ValidationError("verified ledger entry has no existing verification record")
        receipt = details["receipt"]
        verification = details["verification"]
        if _sha256(_canonical(receipt) + b"\n") != publication_digest:
            raise ValidationError("publication receipt digest does not recompute from existing evidence")
        if _sha256(_canonical(verification) + b"\n") != verification_digest:
            raise ValidationError("verification digest does not recompute from existing evidence")
        try:
            stored_receipt = ledger.read_receipt_file(publication_digest, "publication")
            stored_verification = ledger.read_receipt_file(verification_digest, "verification")
        except LedgerCorrupt as error:
            raise ValidationError(str(error)) from error
        if stored_receipt != receipt or stored_verification != verification:
            raise ValidationError("immutable evidence files differ from the journal record")
        try:
            protocol.validate_verified_receipt(
                receipt,
                request.bundle,
                as_of=request.as_of if as_of is None else as_of,
            )
        except protocol.Problem as error:
            raise ValidationError(str(error)) from error
        for field in ("repository", "tag", "version", "commit", "profile"):
            if receipt.get(field) != request.bundle[field]:
                raise ValidationError(f"publication receipt {field} does not match the sealed bundle")
        if (
            receipt.get("tag_object") != entry["tag_object"]
            or receipt.get("release", {}).get("id") != entry["release_id"]
            or receipt.get("manifest_sha256") != request.bundle["release_manifest_sha256"]
            or receipt.get("bundle_digest") != request.bundle["bundle_digest"]
        ):
            raise ValidationError("publication receipt does not match the ledger entry and sealed bundle")
        if set(verification) != VERIFICATION_FIELDS:
            raise ValidationError("verification record is malformed")
        if (
            verification.get("repository") != request.repository
            or verification.get("repository_id") != request.repository_id
            or verification.get("tag") != request.tag
            or verification.get("version") != request.version
            or verification.get("commit") != request.commit
            or verification.get("profile") != request.profile
            or verification.get("tag_object") != entry["tag_object"]
            or verification.get("bundle_digest") != request.bundle["bundle_digest"]
            or verification.get("manifest_sha256") != request.bundle["release_manifest_sha256"]
            or verification.get("publication_receipt_digest") != publication_digest
            or verification.get("assets") != receipt.get("assets")
            or verification.get("verified_at") != receipt.get("verified_at")
            or verification.get("verifier") != receipt.get("verifier")
        ):
            raise ValidationError("verification record does not match the publication receipt and ledger entry")
        _publisher_from_dict(verification.get("publisher"), "verification publisher")
        expected_checks = {
            "draft": False,
            "prerelease": True,
            "latest": False,
            "immutable": True,
            "author_matches_publisher": True,
            "uploaders_match_publisher": True,
            "signature_disposition": request.bundle["signing"]["disposition"],
        }
        if verification.get("checks") != expected_checks:
            raise ValidationError("verification record checks do not match the approved verification")
        if verification.get("release") != {
            "id": entry["release_id"],
            "tag": request.tag,
            "draft": False,
            "prerelease": True,
            "latest": False,
            "immutable": True,
        }:
            raise ValidationError("verification record release does not match the ledger entry")
        return receipt, verification, publication_digest, verification_digest

    # -- authority and prerequisites -----------------------------------------

    def _prerequisite_evidence(self, documents: PrerequisiteDocuments) -> dict:
        if not isinstance(documents, PrerequisiteDocuments):
            raise PrerequisiteError("prerequisite provider did not return PrerequisiteDocuments")
        try:
            dependencies = [
                copy.deepcopy(protocol.validate_staged_dependency(item))
                for item in documents.dependencies
            ]
            receipts = [copy.deepcopy(protocol.validate_receipt(item)) for item in documents.receipts]
            protocol.validate_dependency_receipts(dependencies, receipts)
        except protocol.Problem as error:
            raise PrerequisiteError(str(error)) from error
        dependency_digests = sorted(
            [
                {"repository": item["repository"], "digest": _authority_digest_json(item)}
                for item in dependencies
            ],
            key=lambda item: item["repository"].casefold(),
        )
        receipt_digests = sorted(
            [
                {
                    "repository": item["repository"],
                    "receipt_digest": _authority_digest_json(item),
                }
                for item in receipts
            ],
            key=lambda item: item["repository"].casefold(),
        )
        return {
            "dependencies": dependencies,
            "receipts": receipts,
            "dependency_digests": dependency_digests,
            "receipt_digests": receipt_digests,
        }

    def _authorize(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        phase: str,
        prerequisites: PrerequisiteDocuments,
        *,
        entry: dict | None = None,
        release_id: int | None = None,
        staged_receipt_sha256: str | None = None,
    ) -> AuthorityGrant:
        if phase not in FIXED_PHASES:
            raise AuthorityError("authorization phase is not one of the fixed promotion phases")
        if not isinstance(prerequisites, PrerequisiteDocuments):
            raise PrerequisiteError("fresh prerequisite documents are required for authorization")
        evidence = self._prerequisite_evidence(prerequisites)
        entry = copy.deepcopy(entry) if entry is not None else self._entry(snapshot, request.tag)
        if phase == PHASE_TAG and entry is not None:
            raise AuthorityError("the tag allocation phase requires no existing ledger entry")
        if phase in (PHASE_STAGE, PHASE_PUBLISH) and entry is None:
            raise AuthorityError("existing-tag promotion requires an allocated ledger entry")
        if phase == PHASE_STAGE and entry is not None and entry.get("state") not in ("tagged", "staged"):
            raise AuthorityError("the stage phase requires a tagged or staged ledger entry")
        if phase == PHASE_PUBLISH and entry is not None and entry.get("state") not in ("staged", "published"):
            raise AuthorityError("the publish phase requires a staged or published ledger entry")
        stored_authorization: dict | None = None
        stored_tagger: TaggerIdentity | None = None
        if entry is not None:
            try:
                stored_authorization = self._validate_stored_tag_authorization(ledger, entry, request)
                stored_tagger = self._stored_tagger(ledger, request.tag)
                if stored_tagger is None:
                    raise ValidationError("the stored original tagger is absent")
            except ValidationError as error:
                raise AuthorityError(str(error)) from error
        context = {
            "ledger_state": entry["state"] if entry is not None else None,
            "revision": snapshot.revision,
            "release_id": release_id,
            "staged_receipt_sha256": staged_receipt_sha256,
            "tag_authorization": copy.deepcopy(stored_authorization),
            "prerequisites": copy.deepcopy(evidence),
            "prerequisite_receipt_digests": copy.deepcopy(evidence["receipt_digests"]),
            "prerequisite_dependency_digests": copy.deepcopy(evidence["dependency_digests"]),
        }
        verifier = self.authority.authorize if hasattr(self.authority, "authorize") else self.authority
        try:
            grant = verifier(request, phase, dict(context))
        except AuthorityError:
            raise
        except Exception as error:  # noqa: BLE001 - any authority failure is fail-closed
            raise AuthorityError(f"authority verifier failed: {type(error).__name__}") from error
        if not isinstance(grant, AuthorityGrant):
            raise AuthorityError("authority verifier did not return an AuthorityGrant")
        try:
            self._validate_grant(
                grant,
                request,
                phase,
                evidence,
                ledger,
                entry,
                stored_authorization,
                stored_tagger,
            )
        except ValidationError as error:
            raise AuthorityError(f"authority grant is invalid: {error}") from error
        return grant

    def _validate_grant(
        self,
        grant: AuthorityGrant,
        request: PromotionRequest,
        phase: str,
        prerequisite_evidence: Mapping[str, Any],
        ledger: RepositoryLedger,
        entry: dict | None,
        stored_authorization: dict | None,
        stored_tagger: TaggerIdentity | None,
    ) -> None:
        if not isinstance(grant.operator, str) or not grant.operator.strip():
            raise ValidationError("authority grant has no operator")
        _validate_identifier(grant.approval_id, "authority approval_id")
        _validate_commit(grant.approved_commit, "authority approved_commit")
        _validate_commit(grant.default_tip, "authority default_tip")
        _validate_repository_name(grant.repository)
        _validate_repository_id(grant.repository_id)
        _validate_tag(grant.tag)
        if not isinstance(grant.version, str) or protocol.BETA_VERSION.fullmatch(grant.version) is None:
            raise ValidationError("authority grant version is malformed")
        if grant.profile not in protocol.PROFILES:
            raise ValidationError("authority grant profile is unknown")
        _validate_hex64(grant.bundle_digest, "authority bundle_digest")
        if grant.signing_disposition not in ("signed", "exception"):
            raise ValidationError("authority grant signing disposition is unknown")
        _publisher = _validate_publisher_identity(grant.publisher, "authority grant publisher")
        _tagger = _validate_tagger_identity(grant.tagger, "authority grant tagger")
        original_digest = _validate_hex64(grant.original_approval_digest, "authority original_approval_digest")
        current_digest = _validate_hex64(grant.current_approval_digest, "authority current_approval_digest")
        _validate_digest(grant.decision_digest, "authority decision_digest")
        _validate_digest(grant.policy_digest, "authority policy_digest")
        _validate_timestamp(grant.expires_at, "authority expires_at")
        if grant.grant_digest is not None:
            supplied = _validate_hex64(grant.grant_digest, "authority grant_digest")
            if supplied != _grant_digest(grant):
                raise ValidationError("authority grant_digest does not match the grant payload")
        if grant.tag_authorization_id is not None:
            _validate_identifier(grant.tag_authorization_id, "tag authorization id")
        expected = {
            "repository": request.repository,
            "repository_id": request.repository_id,
            "tag": request.tag,
            "version": request.version,
            "profile": request.profile,
            "bundle_digest": request.bundle["bundle_digest"],
            "approved_commit": request.commit,
            "default_tip": request.commit,
            "signing_disposition": request.bundle["signing"]["disposition"],
        }
        for field, value in expected.items():
            if getattr(grant, field) != value:
                raise ValidationError(f"authority grant {field} does not match the sealed candidate")
        original = _validate_approval_document(
            grant.original_approval,
            original_digest,
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            commit=request.commit,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            release_manifest_sha256=request.bundle["release_manifest_sha256"],
            require_resume=False,
            label="grant original approval",
        )
        current_payload = grant.current_approval if grant.current_approval is not None else original
        current = _validate_approval_document(
            current_payload,
            current_digest,
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            commit=request.commit,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            release_manifest_sha256=request.bundle["release_manifest_sha256"],
            label="grant current approval",
        )
        if current["resume"] is False:
            if current_digest != original_digest or current != original:
                raise ValidationError("a non-resume current approval must be the exact original approval")
        else:
            if entry is None:
                raise ValidationError("a resume approval requires an allocated tag entry")
            if current["original_approval_digest"] != original_digest:
                raise ValidationError("current resume approval does not anchor the immutable original approval digest")
            if current_digest == original_digest:
                raise ValidationError("a fresh resume approval must have its own distinct digest")
            if current["approval_id"] == original["approval_id"]:
                raise ValidationError("a fresh resume approval must have its own distinct approval id")
            if current.get("tag_object_sha") != entry.get("tag_object"):
                raise ValidationError("current resume approval tag_object_sha does not match the durable tag object")
            if grant.tag_authorization is None:
                raise ValidationError("a fresh resume approval requires the exact original tag authorization record")
            for field in (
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
            ):
                if current[field] != original[field]:
                    raise ValidationError(f"current resume approval changed immutable {field}")
        if current["policy_digest"] != grant.policy_digest:
            raise ValidationError("authority grant policy_digest does not match the current approval policy digest")
        if current["approval_id"] != grant.approval_id:
            raise ValidationError("authority grant approval_id does not match the current approval")
        if current["operator"]["login"] != grant.operator:
            raise ValidationError("authority grant operator does not match the current approval operator")
        if current["expires_at"] != grant.expires_at:
            raise ValidationError("authority grant expires_at does not match the current approval expiry")
        now_text = ledger._timestamp()
        now = _timestamp_value(now_text)
        issued = _timestamp_value(current["issued_at"])
        expires = _timestamp_value(grant.expires_at)
        if now < issued:
            raise ValidationError("authority approval is not yet valid")
        if now >= expires:
            raise ValidationError("authority grant has expired and cannot authorise a new effect")
        if entry is not None:
            evidence = entry.get("evidence")
            if not isinstance(evidence, dict):
                raise ValidationError("ledger entry has no evidence record")
            if evidence.get("approval_digest") != original_digest:
                raise ValidationError("authority grant original_approval_digest does not match the immutable ledger digest")
            if stored_authorization is None:
                raise ValidationError("the stored original tag authorization is absent")
            if grant.tag_authorization is not None and grant.tag_authorization != stored_authorization:
                raise ValidationError("authority grant tag_authorization differs from the stored original record")
            if current["resume"] and grant.tag_authorization != stored_authorization:
                raise ValidationError("a fresh resume approval must carry the exact stored tag authorization")
            if stored_tagger is not None and grant.tagger != stored_tagger:
                raise ValidationError("authority grant tagger differs from the stored actual tagger")
        else:
            if phase != PHASE_TAG:
                raise ValidationError("tagless authorization is only valid for tag allocation")
            if grant.tag_authorization is not None:
                raise ValidationError("a new tag allocation must not carry a prior tag authorization record")
        # Compare the freshly validated prerequisite evidence with the current approval binding.
        approval_dependencies = {item["repository"].casefold(): item for item in current["dependencies"]}
        fresh_dependencies = {
            item["repository"].casefold(): item for item in prerequisite_evidence["dependencies"]
        }
        if set(approval_dependencies) != set(fresh_dependencies):
            raise ValidationError("fresh prerequisite dependencies do not match the approved dependency locks")
        for repository in approval_dependencies:
            if approval_dependencies[repository] != fresh_dependencies[repository]:
                raise ValidationError("fresh prerequisite dependency lock differs from the approved lock")
        approval_receipts = {
            item["repository"].casefold(): item["receipt_digest"]
            for item in current["receipt_digests"]
        }
        fresh_receipts = {
            item["repository"].casefold(): item["receipt_digest"]
            for item in prerequisite_evidence["receipt_digests"]
        }
        if approval_receipts != fresh_receipts:
            raise ValidationError("fresh prerequisite receipt evidence does not match the approved receipt digests")

    def _require_grant_active(
        self,
        ledger: RepositoryLedger,
        grant: AuthorityGrant,
        operation: str,
    ) -> None:
        if not isinstance(grant, AuthorityGrant):
            raise AuthorityError(f"a valid authority grant is required before {operation}")
        try:
            expires_text = _validate_timestamp(grant.expires_at, "grant expires_at")
        except ValidationError as error:
            raise AuthorityError(str(error)) from error
        now = _timestamp_value(ledger._timestamp())
        if now >= _timestamp_value(expires_text):
            raise AuthorityError(
                f"authority grant expired before {operation}; no mutation is attempted and fresh authority is required"
            )

    def _validate_observed_tag_object(
        self,
        observed: Any,
        *,
        sha: str,
        tag: str,
        message: str,
        commit: str,
        tagger: TaggerIdentity,
        issued_at: str,
        expires_at: str,
        label: str = "observed tag object",
    ) -> dict:
        data = _validate_tag_object_observation(observed, label)
        if data.get("sha") != sha:
            raise GitHubApiError(0, f"{label} response does not match the expected tag object id")
        if data.get("tag") != tag:
            raise ReconciliationError(f"{label} embeds a different tag name")
        if data.get("message") != message:
            raise ReconciliationError(f"{label} message does not match the exact requested tag message")
        target = data.get("object")
        if not isinstance(target, dict) or target.get("sha") != commit or target.get("type") != "commit":
            raise ReconciliationError(f"{label} does not peel to the approved commit")
        tagger_data = data.get("tagger")
        if not isinstance(tagger_data, dict):
            raise GitHubApiError(0, f"{label} response has no tagger")
        try:
            observed_tagger = _tagger_from_dict(
                {"name": tagger_data.get("name"), "email": tagger_data.get("email")},
                f"{label} tagger",
            )
            tagged_at = _tag_tagger_timestamp(tagger_data.get("date"), f"{label} tagger date")
            issued = _timestamp_value(_validate_timestamp(issued_at, "original authorization issued_at"))
            expires = _timestamp_value(_validate_timestamp(expires_at, "original authorization expires_at"))
        except (AuthorityError, ValidationError) as error:
            raise AuthorityError(f"{label} tagger is malformed: {error}") from error
        if observed_tagger != tagger:
            raise AuthorityError(f"{label} tagger identity does not match the exact persisted actual tagger")
        if tagged_at < issued or tagged_at >= expires:
            raise AuthorityError(
                f"{label} tagger timestamp is outside the original authorization window with exclusive expiry"
            )
        return data

    def _observe_authorized_tag_object(
        self,
        repository: str,
        sha: str,
        *,
        expected_repository_id: int,
        tag: str,
        message: str,
        commit: str,
        tagger: TaggerIdentity,
        issued_at: str,
        expires_at: str,
        label: str = "observed tag object",
    ) -> dict:
        observed = self.client.get_git_tag(
            repository,
            sha,
            corroborate_missing=True,
            expected_repository_id=expected_repository_id,
        )
        return self._validate_observed_tag_object(
            observed,
            sha=sha,
            tag=tag,
            message=message,
            commit=commit,
            tagger=tagger,
            issued_at=issued_at,
            expires_at=expires_at,
            label=label,
        )

    def _remote_ref_quarantine_reason(self, ledger: RepositoryLedger) -> str | None:
        reason: str | None = None
        for record in ledger.history():
            if record["event"] != "remote_ref_quarantined":
                continue
            details = record["details"]
            reason = str(details.get("reason") or "unrecorded or mismatching remote ref")
        return reason

    def _assert_not_remotely_quarantined(self, ledger: RepositoryLedger) -> None:
        reason = self._remote_ref_quarantine_reason(ledger)
        if reason is not None:
            raise QuarantineError(
                f"repository has permanent durable remote-ref quarantine evidence ({reason}); retry is refused even if the ref disappears"
            )

    def _record_remote_ref_quarantine(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        observed_refs: Sequence[Mapping[str, Any]] | None,
        reason: str,
    ) -> LedgerSnapshot:
        details = {
            "tag": request.tag,
            "requested_tag": request.tag,
            "commit": request.commit,
            "reason": str(reason)[:500],
            "observed_refs": copy.deepcopy([dict(item) for item in (observed_refs or [])]),
            "permanent": True,
            "recovery": "manual investigation required; retry remains refused even after the remote ref disappears",
        }
        return self._append(ledger, snapshot, "remote_ref_quarantined", details=details)

    def _load_prerequisites(self, request: PromotionRequest) -> PrerequisiteDocuments:
        provider = self.prerequisites.load if hasattr(self.prerequisites, "load") else self.prerequisites
        try:
            documents = provider(request)
        except PrerequisiteError:
            raise
        except (InterruptedResponse, UncertainRemoteError):
            raise
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse("prerequisite verification was interrupted; retry") from error
        except GitHubClientError as error:
            raise UncertainRemoteError(
                "prerequisite verification received an uncertain remote error"
            ) from error
        except Exception as error:  # noqa: BLE001 - a provider failure blocks promotion
            raise PrerequisiteError(f"prerequisite provider failed: {type(error).__name__}") from error
        if not isinstance(documents, PrerequisiteDocuments):
            raise PrerequisiteError("prerequisite provider did not return PrerequisiteDocuments")
        try:
            protocol.validate_dependency_receipts(list(documents.dependencies), list(documents.receipts))
        except protocol.Problem as error:
            raise PrerequisiteError(str(error)) from error
        return documents

    def _require_prerequisites_documents(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        *,
        abandon_on_failure: bool = True,
    ) -> tuple[LedgerSnapshot, PrerequisiteDocuments]:
        try:
            documents = self._load_prerequisites(request)
            return snapshot, documents
        except PrerequisiteError as error:
            entry = self._entry(snapshot, request.tag)
            has_publication_intent = bool(self._publish_intents(ledger, request.tag))
            if (
                abandon_on_failure
                and not has_publication_intent
                and entry is not None
                and entry["state"] in ("tagged", "staged")
            ):
                draft = self._journal_draft_created(ledger, request.tag)
                snapshot = self._replace_entry(
                    ledger,
                    snapshot,
                    request.tag,
                    "abandoned",
                    state="abandoned",
                    release_id=None,
                    details={
                        "tag": request.tag,
                        "commit": request.commit,
                        "release_id_draft": draft.get("release_id") if draft else None,
                        "reason": f"prerequisite changed after tagging before publication: {error}",
                    },
                )
            raise

    def _require_prerequisites(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        *,
        abandon_on_failure: bool = True,
    ) -> LedgerSnapshot:
        snapshot, _documents = self._require_prerequisites_documents(
            ledger, snapshot, request, abandon_on_failure=abandon_on_failure
        )
        return snapshot

    # -- remote tag helpers ---------------------------------------------------

    def _expected_ledger_refs(self, snapshot: LedgerSnapshot) -> dict[str, dict]:
        return {entry["tag"]: entry for entry in snapshot.ledger["entries"]}

    def _reconcile_confirmed_tag_drifts(
        self,
        ledger: RepositoryLedger,
        drift_outcomes: list[tuple[str, str]],
    ) -> None:
        """Persist fresh quarantine evidence for every independently confirmed tag drift in one pass."""
        latest = ledger.read()
        entries_by_tag = {entry["tag"]: entry for entry in latest.ledger["entries"]}
        for tag, reason in drift_outcomes:
            entry = entries_by_tag.get(tag)
            if entry is None:
                continue
            if entry["state"] in ("verified", "published"):
                ledger.revoke_on_drift(tag, f"confirmed tag drift: {reason}")
            elif entry["state"] == "quarantined":
                ledger.revoke_on_drift(
                    tag,
                    f"confirmed tag drift: {reason}",
                    refresh_quarantined=True,
                )

    def _observed_remote_refs(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        repository: str,
        expected_entries: Mapping[str, Mapping[str, Any]],
    ) -> list[dict]:
        observation = self.client.observe_beta_remote_refs(
            repository,
            expected_entries=expected_entries,
            expected_repository_id=ledger.repository_id,
        )
        if not isinstance(observation, BetaRefObservation):
            raise UncertainRemoteError("remote ref observer returned no typed per-ref observation")
        expected_outcomes = observation.expected_outcomes
        missing = [tag for tag in expected_entries if tag not in expected_outcomes]
        unexpected = [tag for tag in expected_outcomes if tag not in expected_entries]
        # Validate consistency of every typed outcome before writing any quarantine evidence.
        outcome_problems: dict[str, str] = {}
        consistent_drifts: list[tuple[str, str]] = []
        for tag in expected_entries:
            outcome = expected_outcomes.get(tag)
            if outcome is None:
                continue
            problem = _typed_ref_outcome_consistency(
                tag,
                outcome,
                expected_entries[tag],
                observation.remote_refs,
                observation_error=observation.error,
                verified_tag_objects=observation.verified_tag_objects,
            )
            if problem is not None:
                outcome_problems[tag] = problem
                continue
            if outcome.kind == "drift":
                consistent_drifts.append((tag, outcome.reason or "remote tag drifted"))
        if consistent_drifts:
            self._reconcile_confirmed_tag_drifts(ledger, consistent_drifts)
            first_tag, first_reason = consistent_drifts[0]
            raise TagDriftError(first_tag, first_reason)
        if outcome_problems:
            tag, problem = next(iter(outcome_problems.items()))
            raise UncertainRemoteError(
                f"remote tag observation for {tag!r} is inconsistent: {problem}"
            )
        if missing:
            raise UncertainRemoteError(
                f"remote tag observation omitted expected tags {sorted(missing)!r}"
            )
        if unexpected:
            raise UncertainRemoteError(
                f"remote tag observation returned unexpected tags {sorted(unexpected)!r}"
            )
        for expected_tag, outcome in expected_outcomes.items():
            if outcome.kind == "inconclusive":
                if outcome.error is not None:
                    raise outcome.error
                raise UncertainRemoteError(
                    f"remote tag observation for {expected_tag!r} is inconclusive: {outcome.reason}"
                )
            if outcome.kind != "observed" or outcome.ref is None:
                raise UncertainRemoteError(
                    f"remote tag observation for {expected_tag!r} is not a validated observed ref"
                )
        remote_refs = list(observation.remote_refs)
        for ref in remote_refs:
            problem = _remote_ref_record_problem(ref)
            if problem is not None:
                raise UncertainRemoteError(
                    f"remote tag observation contains a malformed ref: {problem}"
                )
        duplicate_names = _duplicate_beta_ref_names(remote_refs)
        if duplicate_names:
            raise UncertainRemoteError(
                f"remote tag observation contains duplicate tags {duplicate_names!r}"
            )
        if observation.error is not None:
            raise observation.error
        return remote_refs

    def _pending_tag_details(
        self,
        request: PromotionRequest,
        intent: dict,
        prepared: dict,
        ref: dict,
        *,
        expected_patch: int,
    ) -> dict:
        if not isinstance(intent, dict) or not isinstance(prepared, dict):
            raise ValidationError("pending tag intent or prepared object record is malformed")
        tag = request.tag
        if intent.get("tag") != tag or prepared.get("tag") != tag:
            raise ValidationError("pending tag intent does not match the requested tag")
        if intent.get("version") != request.version or prepared.get("version") != request.version:
            raise ValidationError("pending tag intent does not match the requested version")
        if intent.get("commit") != request.commit or prepared.get("commit") != request.commit:
            raise ValidationError("pending tag intent does not match the requested commit")
        if intent.get("profile") != request.profile or prepared.get("profile") != request.profile:
            raise ValidationError("pending tag intent does not match the requested profile")
        if intent.get("patch") != expected_patch or prepared.get("patch") != expected_patch:
            raise ValidationError("pending tag intent is not the next numeric patch")
        bundle_digest = _validate_hex64(intent.get("bundle_digest"), "pending intent bundle_digest")
        if (
            bundle_digest != request.bundle["bundle_digest"]
            or prepared.get("bundle_digest") != bundle_digest
        ):
            raise ValidationError("pending tag intent does not match the sealed bundle")
        tag_object = _validate_commit(prepared.get("tag_object"), "prepared tag object id")
        if ref.get("object_id") != tag_object:
            raise ValidationError("remote tag does not match the recorded expected tag object OID")
        if ref.get("object_type") != "tag" or ref.get("tag_name") != tag or ref.get("peeled_commit") != request.commit:
            raise ValidationError("remote tag is not the matching approved annotated tag")
        original_digest = _validate_hex64(
            prepared.get("original_approval_digest", intent.get("original_approval_digest")),
            "pending original approval_digest",
        )
        if intent.get("original_approval_digest") != original_digest:
            raise ValidationError("pending tag intent original approval digest differs from the prepared object")
        original = _validate_approval_document(
            prepared.get("original_approval", intent.get("original_approval")),
            original_digest,
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            commit=request.commit,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            release_manifest_sha256=request.bundle["release_manifest_sha256"],
            require_resume=False,
            label="pending original approval",
        )
        current_digest = _validate_hex64(
            prepared.get("current_approval_digest", intent.get("current_approval_digest")),
            "pending current approval_digest",
        )
        current = _validate_approval_document(
            prepared.get("current_approval", intent.get("current_approval")),
            current_digest,
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            commit=request.commit,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            release_manifest_sha256=request.bundle["release_manifest_sha256"],
            require_resume=False,
            label="pending current approval",
        )
        if current_digest != original_digest or current != original:
            raise ValidationError("pending tag allocation must be bound to the exact original approval")
        if prepared.get("decision_digest") != intent.get("decision_digest"):
            raise ValidationError("pending tag decision digest differs between intent and prepared object")
        decision_digest = _validate_digest(prepared.get("decision_digest"), "pending decision_digest")
        if prepared.get("policy_digest") != intent.get("policy_digest"):
            raise ValidationError("pending tag policy digest differs between intent and prepared object")
        policy_digest = _validate_digest(prepared.get("policy_digest"), "pending policy_digest")
        if policy_digest != current["policy_digest"]:
            raise ValidationError("pending tag policy digest does not match the original approval policy digest")
        expires_at = _validate_timestamp(prepared.get("expires_at"), "pending expires_at")
        if expires_at != original["expires_at"]:
            raise ValidationError("pending tag expiry does not match the original approval expiry")
        if prepared.get("grant_digest") != intent.get("grant_digest"):
            raise ValidationError("pending tag grant digest differs between intent and prepared object")
        grant_digest = _validate_hex64(prepared.get("grant_digest"), "pending grant_digest")
        grant_payload = prepared.get("grant", intent.get("grant"))
        if not isinstance(grant_payload, dict) or set(grant_payload) != GRANT_PAYLOAD_FIELDS:
            raise ValidationError("pending tag grant payload is malformed")
        if _sha256(_canonical(grant_payload)) != grant_digest:
            raise ValidationError("pending tag grant digest does not recompute")
        expected_grant_fields = {
            "operator": original["operator"]["login"],
            "approval_id": original["approval_id"],
            "approved_commit": request.commit,
            "default_tip": request.commit,
            "repository": request.repository,
            "repository_id": request.repository_id,
            "tag": request.tag,
            "version": request.version,
            "profile": request.profile,
            "bundle_digest": request.bundle["bundle_digest"],
            "signing_disposition": request.bundle["signing"]["disposition"],
            "original_approval_digest": original_digest,
            "current_approval_digest": current_digest,
            "decision_digest": decision_digest,
            "policy_digest": policy_digest,
            "expires_at": expires_at,
        }
        for field, value in expected_grant_fields.items():
            if grant_payload.get(field) != value:
                raise ValidationError("pending tag grant payload does not match its recorded digests or candidate")
        if prepared.get("tagger") != intent.get("tagger"):
            raise ValidationError("pending tag tagger differs between intent and prepared object")
        tagger = _tagger_from_dict(prepared.get("tagger"), "pending tag tagger")
        if prepared.get("publisher") != intent.get("publisher"):
            raise ValidationError("pending tag publisher differs between intent and prepared object")
        publisher = _publisher_from_dict(prepared.get("publisher"), "pending tag publisher")
        if grant_payload.get("tagger") != _tagger_dict(tagger) or grant_payload.get("publisher") != _publisher_dict(publisher):
            raise ValidationError("pending tag identities do not match the grant payload")
        if prepared.get("approval_id") != intent.get("approval_id") or prepared.get("approval_id") is None:
            raise ValidationError("pending tag approval id differs between intent and prepared object")
        if prepared.get("approval_id") != original["approval_id"] or prepared.get("operator") != original["operator"]["login"]:
            raise ValidationError("pending tag approval identity does not match the original approval")
        message = request.tag_message or request.tag
        message_sha = _sha256(message.encode("utf-8"))
        if (
            intent.get("tag_message_sha256") != message_sha
            or prepared.get("message_sha256") != message_sha
        ):
            raise ValidationError("pending tag message does not match the requested tag message")
        if prepared.get("release_manifest_sha256") != request.bundle["release_manifest_sha256"]:
            raise ValidationError("pending tag manifest digest does not match the sealed bundle")
        authorization = _validate_tag_authorization_document(
            prepared.get("tag_authorization"),
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            commit=request.commit,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            release_manifest_sha256=request.bundle["release_manifest_sha256"],
            tag_object_sha=tag_object,
            ledger_patch=expected_patch,
            original_approval_digest=original_digest,
            original_approval=original,
            expected_tagger=tagger,
            label="prepared tag authorization",
        )
        return {
            "tag": tag,
            "patch": expected_patch,
            "version": request.version,
            "commit": request.commit,
            "tag_object": tag_object,
            "bundle_digest": bundle_digest,
            "approval_id": original["approval_id"],
            "operator": original["operator"]["login"],
            "publisher": _publisher_dict(publisher),
            "tagger": _tagger_dict(tagger),
            "original_approval_digest": original_digest,
            "original_approval": copy.deepcopy(original),
            "current_approval_digest": current_digest,
            "current_approval": copy.deepcopy(current),
            "decision_digest": decision_digest,
            "policy_digest": policy_digest,
            "expires_at": expires_at,
            "grant_digest": grant_digest,
            "grant": copy.deepcopy(grant_payload),
            "tag_authorization": authorization,
            "tag_message_sha256": message_sha,
            "release_manifest_sha256": request.bundle["release_manifest_sha256"],
        }

    def _complete_tag_from_intent(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        intent: dict,
        prepared: dict,
        ref: dict,
        remote_refs: list[dict],
        *,
        expected_patch: int,
        recovered: bool,
    ) -> tuple[LedgerSnapshot, dict]:
        try:
            details_common = self._pending_tag_details(
                request, intent, prepared, ref, expected_patch=expected_patch
            )
            message = request.tag_message or request.tag
            self._observe_authorized_tag_object(
                request.repository,
                details_common["tag_object"],
                expected_repository_id=ledger.repository_id,
                tag=request.tag,
                message=message,
                commit=request.commit,
                tagger=_tagger_from_dict(details_common["tagger"], "prepared tagger"),
                issued_at=details_common["tag_authorization"]["issued_at"],
                expires_at=details_common["tag_authorization"]["expires_at"],
                label="pending tag object",
            )
            candidate_entry = _new_ledger_entry(
                patch=expected_patch,
                tag=request.tag,
                version=request.version,
                commit=request.commit,
                tag_object=details_common["tag_object"],
                bundle_digest=details_common["bundle_digest"],
                approval_digest=details_common["original_approval_digest"],
            )
        except (TransportError, GitHubServerError):
            raise
        except (TagObjectNotFound, TagObjectIdentityError):
            raise
        except GitHubClientError as error:
            raise UncertainRemoteError(
                "tag object observation is unavailable; no confirmed identity conflict was observed"
            ) from error
        except (ValidationError, AuthorityError, ReconciliationError) as error:
            raise ReconciliationError(str(error)) from error
        candidate = copy.deepcopy(snapshot.ledger)
        candidate["entries"].append(candidate_entry)
        try:
            protocol.validate_ledger(candidate)
            protocol.validate_ledger_transition(snapshot.ledger, candidate)
            protocol.reconcile_ledger(candidate, remote_refs)
        except protocol.Problem as error:
            raise ReconciliationError(str(error)) from error
        details = {**details_common, "recovered": recovered}
        snapshot = self._append(ledger, snapshot, "tag_created", new_ledger=candidate, details=details)
        entry = self._entry(snapshot, request.tag)
        if entry is None:  # pragma: no cover - append just created the entry
            raise ReconciliationError("completed tag entry is absent from the ledger")
        return snapshot, entry

    def _reconcile_remote(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
    ) -> LedgerSnapshot:
        entries_by_tag = {entry["tag"]: entry for entry in snapshot.ledger["entries"]}
        try:
            remote_refs = self._observed_remote_refs(
                ledger,
                snapshot,
                request.repository,
                self._expected_ledger_refs(snapshot),
            )
        except (TransportError, GitHubServerError):
            raise
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [],
                f"confirmed malformed or missing remote beta ref identity: {error}",
            )
            raise
        except GitHubClientError:
            raise
        remote_beta = {ref["name"]: ref for ref in remote_refs if "beta" in ref["name"]}
        unrecorded = sorted(name for name in remote_beta if name not in entries_by_tag)
        if unrecorded:
            unrecorded_refs = [remote_beta[name] for name in unrecorded]
            try:
                active = self._active_tag_intents(ledger)
                if len(unrecorded) != 1:
                    raise ReconciliationError(f"multiple unrecorded remote beta tags: {unrecorded!r}")
                name = unrecorded[0]
                if name != request.tag:
                    raise ReconciliationError(
                        f"unrecorded remote beta ref {name!r} does not match the requested tag {request.tag!r}"
                    )
                intent = active.get(name)
                ref = remote_beta[name]
                if intent is None:
                    raise ReconciliationError(f"remote beta ref {name!r} is unrecorded in the durable ledger")
                if protocol.BETA_TAG.fullmatch(name) is None:
                    raise ReconciliationError(f"remote beta ref {name!r} is malformed")
                if ref["object_type"] != "tag" or ref["tag_name"] != name:
                    raise ReconciliationError(f"remote beta ref {name!r} is not a matching annotated tag")
                if ref["peeled_commit"] != intent.get("commit"):
                    raise ReconciliationError(f"remote beta ref {name!r} peels to a different commit than its intent")
                if intent.get("tag") != name or intent.get("version") != protocol.format_version(protocol.beta_patch(name)):
                    raise ReconciliationError("pending tag intent does not match the remote tag")
                prepared = self._expected_tag_object(ledger, name)
                if prepared is None:
                    raise ReconciliationError(
                        f"remote beta ref {name!r} has no recorded expected tag object OID and cannot be adopted"
                    )
                if prepared.get("tag_object") != ref["object_id"]:
                    raise ReconciliationError(
                        f"remote beta ref {name!r} does not match the recorded expected tag object OID"
                    )
                if prepared.get("tag_authorization") is None:
                    raise ReconciliationError(
                        f"remote beta ref {name!r} has no prewritten release_tag_authorization and cannot be adopted"
                    )
                patch = intent.get("patch")
                if patch != len(snapshot.ledger["entries"]):
                    raise ReconciliationError("pending tag intent is not the next numeric patch")
                snapshot, _entry = self._complete_tag_from_intent(
                    ledger,
                    snapshot,
                    request,
                    intent,
                    prepared,
                    ref,
                    remote_refs,
                    expected_patch=patch,
                    recovered=True,
                )
            except (TransportError, GitHubServerError) as error:
                raise InterruptedResponse(
                    "remote beta ref recovery was interrupted; retry after fresh observation"
                ) from error
            except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as error:
                snapshot = self._record_remote_ref_quarantine(
                    ledger, snapshot, request, unrecorded_refs, str(error)
                )
                raise
            except UncertainRemoteError:
                raise
            except (TagDriftError, LedgerConflict, LedgerCorrupt, QuarantineError, TagSpentError):
                raise
            except PromotionError as error:
                snapshot = self._record_remote_ref_quarantine(
                    ledger, snapshot, request, unrecorded_refs, str(error)
                )
                raise
        try:
            protocol.reconcile_ledger(snapshot.ledger, remote_refs)
        except protocol.Problem as error:
            drift = confirmed_tag_drift(snapshot.ledger, remote_refs)
            if drift is not None:
                raise TagDriftError(*drift) from error
            raise ReconciliationError(str(error)) from error
        return snapshot

    def _fresh_reconcile(self, ledger: RepositoryLedger, snapshot: LedgerSnapshot, request: PromotionRequest) -> SnapshotAndRefs:
        try:
            remote_refs = self._observed_remote_refs(
                ledger,
                snapshot,
                request.repository,
                self._expected_ledger_refs(snapshot),
            )
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [],
                f"confirmed malformed or missing remote ref identity during fresh reconciliation: {error}",
            )
            raise ReconciliationError(
                f"confirmed malformed or missing remote ref identity during fresh reconciliation: {error}"
            ) from error
        entries_by_tag = {entry["tag"]: entry for entry in snapshot.ledger["entries"]}
        remote_beta = {ref["name"]: ref for ref in remote_refs if "beta" in ref["name"]}
        unrecorded = sorted(name for name in remote_beta if name not in entries_by_tag)
        if unrecorded:
            unrecorded_refs = [remote_beta[name] for name in unrecorded]
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                unrecorded_refs,
                f"newly appeared unrecorded remote beta refs during fresh reconciliation: {unrecorded!r}",
            )
            raise ReconciliationError(
                f"newly appeared unrecorded remote beta refs during fresh reconciliation: {unrecorded!r}"
            )
        try:
            protocol.reconcile_ledger(snapshot.ledger, remote_refs)
        except protocol.Problem as error:
            drift = confirmed_tag_drift(snapshot.ledger, remote_refs)
            if drift is not None:
                raise TagDriftError(*drift) from error
            raise ReconciliationError(str(error)) from error
        return SnapshotAndRefs(snapshot, remote_refs)

    def _observed_publication_date(self, release: Any, label: str = "published release") -> str:
        if not isinstance(release, dict):
            raise UncertainRemoteError(f"{label} is not an object with a reliably observed publication time")
        publication_as_of = _timestamp_date(release.get("published_at"))
        if publication_as_of is None:
            raise UncertainRemoteError(f"{label} has no valid observed published_at timestamp")
        return publication_as_of

    def _handle_missing_release(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        release_id: int,
        reason: str,
    ) -> None:
        if _release_absence_corroborated(
            self.client,
            request.repository,
            ledger.repository_id,
            release_id,
            request.tag,
        ):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                reason,
                {"release_id": release_id, "corroborated_absence": True},
            )
        raise UncertainRemoteError(
            "release lookup returned 404 but a complete release listing still records the release; absence is inconclusive"
        )

    def _require_caller_candidate(
        self,
        request: PromotionRequest,
        entry: dict,
        intent: dict | None,
    ) -> None:
        bundle = request.bundle if isinstance(request.bundle, dict) else {}
        expected_profile = None
        expected_repository = None
        expected_approval = None
        if isinstance(intent, dict):
            stored_bundle = intent.get("sealed_bundle")
            if isinstance(stored_bundle, dict):
                expected_profile = stored_bundle.get("profile")
                expected_repository = stored_bundle.get("repository")
            grant_payload = intent.get("grant")
            if isinstance(grant_payload, dict):
                expected_approval = grant_payload
                if expected_profile is None:
                    expected_profile = grant_payload.get("profile")
                if expected_repository is None:
                    expected_repository = grant_payload.get("repository")
        problems: list[str] = []
        if request.tag != entry.get("tag"):
            problems.append("tag")
        if request.version != entry.get("version") or bundle.get("version") != entry.get("version"):
            problems.append("version")
        if request.commit != entry.get("commit") or bundle.get("commit") != entry.get("commit"):
            problems.append("commit")
        if bundle.get("bundle_digest") != entry.get("bundle_digest"):
            problems.append("bundle digest")
        try:
            recomputed = self._bundle_digest_from_request(request)
        except (KeyError, TypeError, ValueError, protocol.Problem):
            recomputed = None
        if recomputed != entry.get("bundle_digest"):
            problems.append("sealed bundle files")
        if bundle.get("repository") != request.repository or (
            expected_repository is not None and request.repository != expected_repository
        ):
            problems.append("repository")
        if expected_profile is not None and (
            request.profile != expected_profile or bundle.get("profile") != expected_profile
        ):
            problems.append("profile")
        if expected_approval is not None:
            if (
                expected_approval.get("approved_commit") != request.commit
                or expected_approval.get("bundle_digest") != bundle.get("bundle_digest")
                or expected_approval.get("tag") != request.tag
                or expected_approval.get("version") != request.version
                or expected_approval.get("profile") != request.profile
                or expected_approval.get("repository") != request.repository
                or expected_approval.get("repository_id") != request.repository_id
            ):
                problems.append("publication intent approval")
        if isinstance(intent, dict) and (
            intent.get("commit") != entry.get("commit")
            or intent.get("bundle_digest") != entry.get("bundle_digest")
        ):
            problems.append("publication intent")
        if problems:
            raise StaleRequestError(
                "caller request does not match the reconciled durable candidate: "
                + ", ".join(dict.fromkeys(problems))
            )

    def _reconcile_durable_publication(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
    ) -> PromotionResult | None:
        """Recover a published Release from durable intent before stage checks or new authority."""
        entry = self._entry(snapshot, request.tag)
        if entry is None or entry["state"] not in ("staged", "published", "verified"):
            return None
        intents = self._publish_intents(ledger, request.tag)
        if not intents:
            return None
        if len(intents) != 1:
            raise PromotionError("ambiguous publication intents exist for the tag")
        intent = intents[0]
        release_id = intent.get("release_id")
        if isinstance(release_id, bool) or not isinstance(release_id, int) or release_id < 1:
            raise PromotionError("durable publication intent has no valid Release ID")
        try:
            release = self.client.get_release(request.repository, release_id)
        except GitHubNotFound:
            self._handle_missing_release(
                ledger,
                snapshot,
                request,
                release_id,
                "durable publication intent release is missing remotely",
            )
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse(
                "durable publication reconciliation was interrupted; retry verification"
            ) from error
        except GitHubClientError as error:
            raise UncertainRemoteError(
                "durable publication reconciliation received an uncertain remote error"
            ) from error
        if release.get("draft") is True:
            if entry["state"] in ("verified", "published"):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "a previously released publication was reverted to a draft",
                    {"release_id": release_id},
                )
            # The staged mutation never applied; keep draft prepublish recovery non-repeating.
            return None
        stored_bundle = intent.get("sealed_bundle")
        stored_release = intent.get("release_manifest")
        stored_notes = intent.get("notes_body")
        if not isinstance(stored_bundle, dict) or not isinstance(stored_release, dict) or not isinstance(stored_notes, str):
            raise PromotionError("durable publication intent lacks its sealed recovery evidence")
        publication_as_of = self._observed_publication_date(
            release, "durable publication intent release"
        )
        try:
            protocol.validate_bundle(stored_bundle, as_of=publication_as_of)
            protocol.validate_release(stored_release, as_of=publication_as_of)
            protocol.validate_release_against_bundle(stored_release, stored_bundle, as_of=publication_as_of)
            if (
                stored_bundle.get("repository") != request.repository
                or stored_bundle.get("tag") != request.tag
                or stored_bundle.get("tag") != entry["tag"]
                or stored_bundle.get("version") != entry["version"]
                or stored_bundle.get("commit") != entry["commit"]
                or stored_bundle.get("bundle_digest") != entry["bundle_digest"]
                or stored_bundle.get("bundle_digest") != intent.get("bundle_digest")
                or stored_bundle.get("release_manifest_sha256") != intent.get("manifest_sha256")
                or _sha256(stored_notes.encode("utf-8")) != intent.get("notes_sha256")
            ):
                raise ValidationError("durable publication intent evidence does not match the ledger entry")
            recovery_request = PromotionRequest(
                repository=stored_bundle["repository"],
                repository_id=request.repository_id,
                tag=stored_bundle["tag"],
                version=stored_bundle["version"],
                commit=stored_bundle["commit"],
                profile=stored_bundle["profile"],
                bundle=copy.deepcopy(stored_bundle),
                release=copy.deepcopy(stored_release),
                files={},
                tag_message=request.tag_message,
                as_of=publication_as_of,
            )
            self._validate_entry_evidence(ledger, entry, recovery_request)
        except (BundleIntegrityError, ValidationError, AuthorityError, protocol.Problem) as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "durable publication intent evidence cannot verify the live Release",
                {"error": str(error)},
            )
        try:
            self._fresh_reconcile(ledger, snapshot, recovery_request)
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                recovery_request,
                [],
                f"confirmed malformed or missing remote ref identity during durable reconciliation: {error}",
            )
            raise ReconciliationError(str(error)) from error
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse(
                "durable publication reconciliation was interrupted; retry verification"
            ) from error
        except GitHubClientError as error:
            raise UncertainRemoteError(
                "durable publication reconciliation received an uncertain remote error"
            ) from error
        if entry["state"] == "verified":
            return self._verify_existing_verified(ledger, snapshot, recovery_request, entry, stored_notes)
        return self._recover_existing_published(
            ledger,
            snapshot,
            recovery_request,
            release_id,
            stored_notes,
            action="resumed",
        )

    # -- entry points ---------------------------------------------------------

    def _check_existing_entry(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
    ) -> dict | None:
        entry = self._entry(snapshot, request.tag)
        if entry is None:
            return None
        if entry["state"] == "quarantined":
            reason = self._latest_quarantine_reason(ledger, request.tag)
            raise QuarantineError(
                f"tag {request.tag!r} is quarantined ({reason or 'no reason'}); a new approved patch is required"
            )
        if entry["state"] == "abandoned":
            raise TagSpentError(
                f"tag {request.tag!r} is abandoned and spent; a new approved patch is required"
            )
        if entry["version"] != request.version or entry["commit"] != request.commit:
            raise StaleRequestError(
                "request tag, version or commit does not match the durable ledger entry"
            )
        if entry["bundle_digest"] != request.bundle["bundle_digest"]:
            if (
                entry["state"] in ("tagged", "staged")
                and not self._publish_intents(ledger, request.tag)
            ):
                snapshot = self._replace_entry(
                    ledger,
                    snapshot,
                    request.tag,
                    "abandoned",
                    state="abandoned",
                    release_id=None,
                    details={
                        "tag": request.tag,
                        "commit": request.commit,
                        "bundle_digest": entry["bundle_digest"],
                        "reason": "sealed candidate changed after tagging; patch spent",
                    },
                )
                raise TagSpentError(
                    f"tag {request.tag!r} is spent: the sealed candidate changed after tagging"
                )
            raise StaleRequestError(
                "request bundle differs from the immutable ledger bundle_digest"
            )
        self._validate_entry_evidence(ledger, entry, request)
        return entry

    def allocate(self, request: PromotionRequest) -> "AllocationResult":
        """Allocator-only entry point: create or recover the approved annotated tag and stop before staging."""
        ledger = self.store.open(request.repository, request.repository_id)
        phase = "validate"
        try:
            with self.store.promotion_lock(), ledger.lock():
                snapshot = ledger.read()
                self._assert_not_remotely_quarantined(ledger)
                phase = "validate"
                _validate_documents(request)
                if request.files is None:
                    raise ValidationError("bundle files are missing")
                phase = "verify-local"
                try:
                    verify_local_bundle(request, self.signature_verifier)
                except BundleIntegrityError as error:
                    entry = self._entry(snapshot, request.tag)
                    if (
                        entry is not None
                        and entry["state"] in ("tagged", "staged")
                        and not self._publish_intents(ledger, request.tag)
                    ):
                        snapshot = self._replace_entry(
                            ledger,
                            snapshot,
                            request.tag,
                            "abandoned",
                            state="abandoned",
                            release_id=None,
                            details={
                                "tag": request.tag,
                                "commit": request.commit,
                                "bundle_digest": request.bundle.get("bundle_digest"),
                                "reason": "sealed bundle bytes are missing or changed after tagging; patch spent",
                                "error": str(error),
                            },
                        )
                        raise TagSpentError(
                            f"tag {request.tag!r} is spent: sealed bundle bytes changed after tagging; start the next approved patch"
                        ) from error
                    raise
                phase = "reconcile-tags"
                # Pre-authority reconciliation completes a lost tag response from the durable matching
                # intent and the actual remote ref, even after the original approval has expired.
                snapshot = self._reconcile_remote(ledger, snapshot, request)
                entry = self._check_existing_entry(ledger, snapshot, request)
                if entry is not None:
                    if entry["state"] not in ("tagged", "staged", "published", "verified"):
                        raise ValidationError(f"unknown ledger state {entry['state']!r}")
                    created = [
                        record["details"]
                        for record in ledger.history()
                        if record["event"] == "tag_created"
                        and record["details"].get("tag") == request.tag
                    ]
                    if created and created[-1].get("recovered") is True:
                        action = "recovered"
                    elif entry["state"] in ("tagged", "staged"):
                        action = "existing"
                    else:
                        action = "existing"
                    stored_authorization = self._validate_stored_tag_authorization(ledger, entry, request)
                    return AllocationResult(
                        repository=request.repository,
                        repository_id=request.repository_id,
                        tag=request.tag,
                        version=request.version,
                        commit=request.commit,
                        profile=request.profile,
                        patch=entry["patch"],
                        tag_object=entry["tag_object"],
                        state=entry["state"],
                        action=action,
                        revision=snapshot.revision,
                        tag_authorization=copy.deepcopy(stored_authorization),
                    )
                phase = "prerequisites"
                unresolved = [item["tag"] for item in snapshot.ledger["entries"] if item["state"] in UNRESOLVED_STATES]
                if unresolved:
                    raise ReconciliationError(
                        f"cannot allocate a new tag while {unresolved!r} is unresolved"
                    )
                prerequisites = self._load_prerequisites(request)
                phase = "authorize-tag"
                grant = self._authorize(
                    ledger,
                    snapshot,
                    request,
                    PHASE_TAG,
                    prerequisites,
                    entry=None,
                )
                phase = "plan-tag"
                try:
                    plan = protocol.plan_tag(
                        snapshot.ledger,
                        self._observed_remote_refs(
                            ledger,
                            snapshot,
                            request.repository,
                            self._expected_ledger_refs(snapshot),
                        ),
                        tag=request.tag,
                        version=request.version,
                        commit=request.commit,
                        approved_commit=grant.approved_commit,
                        default_tip=grant.default_tip,
                        bundle=request.bundle,
                        as_of=request.as_of,
                    )
                except protocol.Problem as error:
                    raise ValidationError(str(error)) from error
                if plan["action"] != "allocate":
                    raise ValidationError("plan_tag did not allocate the requested new tag")
                if plan.get("bundle_digest") != request.bundle["bundle_digest"]:
                    raise ValidationError("plan_tag returned a different sealed bundle_digest")
                phase = "create-tag"
                snapshot = self._cancel_stale_tag_intents(ledger, snapshot, request)
                snapshot, entry, recovered = self._create_tag(ledger, snapshot, request, grant, plan)
                stored_authorization = self._validate_stored_tag_authorization(ledger, entry, request)
                return AllocationResult(
                    repository=request.repository,
                    repository_id=request.repository_id,
                    tag=request.tag,
                    version=request.version,
                    commit=request.commit,
                    profile=request.profile,
                    patch=entry["patch"],
                    tag_object=entry["tag_object"],
                    state=entry["state"],
                    action="recovered" if recovered else "allocated",
                    revision=snapshot.revision,
                    tag_authorization=copy.deepcopy(stored_authorization),
                )
        except (QuarantineError, TagSpentError):
            raise
        except TagDriftError as error:
            try:
                latest = ledger.read()
                entry = self._entry(latest, error.tag)
                if entry is not None and entry["state"] in ("verified", "published"):
                    ledger.revoke_on_drift(error.tag, str(error))
            except PromotionError:
                pass
            self._record_error(ledger, phase, error)
            raise
        except PromotionError as error:
            self._record_error(ledger, phase, error)
            raise
        except protocol.Problem as error:
            wrapped = ValidationError(str(error))
            self._record_error(ledger, phase, wrapped)
            raise wrapped from error

    def promote(self, request: PromotionRequest) -> PromotionResult:
        """Existing-tag promotion entry point: the allocator must have created the ledger entry first."""
        ledger = self.store.open(request.repository, request.repository_id)
        phase = "validate"
        try:
            with self.store.promotion_lock(), ledger.lock():
                snapshot = ledger.read()
                self._assert_not_remotely_quarantined(ledger)
                phase = "reconcile-publication-intent"
                recovered = self._reconcile_durable_publication(ledger, snapshot, request)
                if recovered is not None:
                    reconciled = ledger.read()
                    reconciled_entry = self._entry(reconciled, request.tag)
                    if reconciled_entry is not None:
                        intents = self._publish_intents(ledger, request.tag)
                        self._require_caller_candidate(
                            request,
                            reconciled_entry,
                            intents[-1] if intents else None,
                        )
                    return recovered
                entry = self._entry(snapshot, request.tag)
                intents = self._publish_intents(ledger, request.tag)
                if (
                    entry is not None
                    and entry["state"] in ("staged", "published", "verified")
                    and intents
                ):
                    self._require_caller_candidate(request, entry, intents[-1])
                phase = "validate"
                notes_body = _validate_documents(request)
                if request.files is None:
                    raise ValidationError("bundle files are missing")
                phase = "verify-local"
                try:
                    verify_local_bundle(request, self.signature_verifier)
                except BundleIntegrityError as error:
                    entry = self._entry(snapshot, request.tag)
                    if (
                        entry is not None
                        and entry["state"] in ("tagged", "staged")
                        and not self._publish_intents(ledger, request.tag)
                    ):
                        snapshot = self._replace_entry(
                            ledger,
                            snapshot,
                            request.tag,
                            "abandoned",
                            state="abandoned",
                            release_id=None,
                            details={
                                "tag": request.tag,
                                "commit": request.commit,
                                "bundle_digest": request.bundle.get("bundle_digest"),
                                "reason": "sealed bundle bytes are missing or changed after tagging; patch spent",
                                "error": str(error),
                            },
                        )
                        raise TagSpentError(
                            f"tag {request.tag!r} is spent: sealed bundle bytes changed after tagging; start the next approved patch"
                        ) from error
                    raise
                phase = "reconcile-tags"
                snapshot = self._reconcile_remote(ledger, snapshot, request)
                entry = self._check_existing_entry(ledger, snapshot, request)
                if entry is None:
                    raise ValidationError(
                        "no allocated tag entry exists for this tag; run the allocator before existing-tag promotion"
                    )
                if entry["state"] == "verified":
                    phase = "verify-published"
                    return self._verify_existing_verified(ledger, snapshot, request, entry, notes_body)
                if entry["state"] == "published":
                    phase = "verify-published"
                    return self._verify_published(ledger, snapshot, request, entry, notes_body)
                if entry["state"] in ("tagged", "staged"):
                    phase = "stage"
                    snapshot = self._resume_tagged_or_staged(ledger, snapshot, request, entry, notes_body)
                    return snapshot
                raise ValidationError(f"unknown ledger state {entry['state']!r}")
        except (QuarantineError, TagSpentError):
            raise
        except TagDriftError as error:
            try:
                latest = ledger.read()
                entry = self._entry(latest, error.tag)
                if entry is not None and entry["state"] in ("verified", "published"):
                    ledger.revoke_on_drift(error.tag, str(error))
            except PromotionError:
                pass
            self._record_error(ledger, phase, error)
            raise
        except PromotionError as error:
            self._record_error(ledger, phase, error)
            raise
        except protocol.Problem as error:
            wrapped = ValidationError(str(error))
            self._record_error(ledger, phase, wrapped)
            raise wrapped from error

    def _cancel_stale_tag_intents(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
    ) -> LedgerSnapshot:
        active = self._active_tag_intents(ledger)
        for tag, details in sorted(active.items()):
            if tag == request.tag:
                expected = {
                    "tag": request.tag,
                    "version": request.version,
                    "commit": request.commit,
                    "profile": request.profile,
                    "bundle_digest": request.bundle["bundle_digest"],
                    "tag_message_sha256": _sha256((request.tag_message or request.tag).encode("utf-8")),
                }
                if all(details.get(key) == value for key, value in expected.items()):
                    continue
            snapshot = self._append(
                ledger,
                snapshot,
                "tag_intent_cancelled",
                details={
                    "tag": tag,
                    "reason": "superseded before tag creation; the failed pre-tag attempt consumed no number",
                },
            )
        return snapshot

    def _create_tag(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        grant: AuthorityGrant,
        plan: dict,
    ) -> tuple[LedgerSnapshot, dict, bool]:
        tag = request.tag
        patch = plan["patch"]
        message = request.tag_message or request.tag
        message_sha = _sha256(message.encode("utf-8"))
        original_digest = _validate_hex64(grant.original_approval_digest, "authority original_approval_digest")
        current_digest = _validate_hex64(grant.current_approval_digest, "authority current_approval_digest")
        if current_digest != original_digest:
            raise AuthorityError("a new tag allocation must use the original non-resume approval")
        decision_digest = _validate_digest(grant.decision_digest, "authority decision_digest")
        policy_digest = _validate_digest(grant.policy_digest, "authority policy_digest")
        expires_at = _validate_timestamp(grant.expires_at, "authority expires_at")
        tagger = _validate_tagger_identity(grant.tagger)
        publisher = _validate_publisher_identity(grant.publisher)
        grant_payload = _grant_payload(grant)
        grant_digest = _grant_digest(grant)
        active = self._active_tag_intents(ledger)
        existing_intent = active.get(tag)
        expected_intent = {
            "tag": tag,
            "version": request.version,
            "commit": request.commit,
            "profile": request.profile,
            "patch": patch,
            "bundle_digest": request.bundle["bundle_digest"],
            "tag_message_sha256": message_sha,
            "release_manifest_sha256": request.bundle["release_manifest_sha256"],
            "original_approval_digest": original_digest,
            "current_approval_digest": current_digest,
            "decision_digest": decision_digest,
            "policy_digest": policy_digest,
            "expires_at": expires_at,
            "grant_digest": grant_digest,
            "tagger": _tagger_dict(tagger),
            "publisher": _publisher_dict(publisher),
        }
        if existing_intent is not None:
            if all(existing_intent.get(key) == value for key, value in expected_intent.items()):
                intent = existing_intent
            else:
                snapshot = self._append(
                    ledger,
                    snapshot,
                    "tag_intent_cancelled",
                    details={"tag": tag, "reason": "superseded before tag creation by fresh authority"},
                )
                existing_intent = None
        if existing_intent is None:
            intent_details = {
                **expected_intent,
                "approval_id": grant.approval_id,
                "operator": grant.operator,
                "original_approval": copy.deepcopy(grant.original_approval),
                "current_approval": copy.deepcopy(
                    grant.current_approval if grant.current_approval is not None else grant.original_approval
                ),
                "grant": copy.deepcopy(grant_payload),
                "recorded_reason": "pre-tag checks and approval complete",
            }
            snapshot = self._append(ledger, snapshot, "tag_intent", details=intent_details)
            intent = intent_details
        prepared = self._expected_tag_object(ledger, tag)
        if prepared is not None:
            if (
                prepared.get("tag") != tag
                or prepared.get("version") != request.version
                or prepared.get("commit") != request.commit
                or prepared.get("profile") != request.profile
                or prepared.get("patch") != patch
                or prepared.get("message_sha256") != message_sha
                or prepared.get("original_approval_digest") != original_digest
                or prepared.get("current_approval_digest") != current_digest
                or prepared.get("grant_digest") != grant_digest
                or prepared.get("decision_digest") != decision_digest
                or prepared.get("policy_digest") != policy_digest
                or prepared.get("expires_at") != expires_at
                or prepared.get("tagger") != _tagger_dict(tagger)
                or prepared.get("publisher") != _publisher_dict(publisher)
            ):
                raise ReconciliationError(
                    "an existing prepared tag object expectation does not match the current intent and approval"
                )
            expected_tag_object = _validate_commit(prepared.get("tag_object"), "prepared tag object id")
            expected_ref = {
                "name": tag,
                "object_type": "tag",
                "object_id": expected_tag_object,
                "peeled_commit": request.commit,
                "tag_name": tag,
            }
            # Revalidate the exact prewritten authorization and independently observed tag object
            # before any ref creation.
            details_common = self._pending_tag_details(
                request, intent, prepared, expected_ref, expected_patch=patch
            )
            try:
                self._observe_authorized_tag_object(
                    request.repository,
                    expected_tag_object,
                    expected_repository_id=ledger.repository_id,
                    tag=tag,
                    message=message,
                    commit=request.commit,
                    tagger=_tagger_from_dict(details_common["tagger"], "prepared tagger"),
                    issued_at=details_common["tag_authorization"]["issued_at"],
                    expires_at=details_common["tag_authorization"]["expires_at"],
                    label="prepared tag object",
                )
            except (TransportError, GitHubServerError) as error:
                raise InterruptedResponse(
                    "prepared tag object observation was interrupted before any ref write"
                ) from error
        else:
            self._require_grant_active(ledger, grant, "annotated tag object creation")
            try:
                created_object = self.client.create_tag_object(
                    request.repository,
                    tag,
                    message,
                    request.commit,
                    tagger=_tagger_dict(tagger),
                )
            except (TransportError, GitHubServerError) as error:
                try:
                    remote_refs = self._observed_remote_refs(
                        ledger,
                        snapshot,
                        request.repository,
                        self._expected_ledger_refs(snapshot),
                    )
                except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as lookup_error:
                    snapshot = self._record_remote_ref_quarantine(
                        ledger,
                        snapshot,
                        request,
                        [],
                        f"lost tag object creation response observed a confirmed remote ref or tag object conflict: {lookup_error}",
                    )
                    raise ReconciliationError(
                        f"lost tag object creation response observed a confirmed remote ref or tag object conflict: {lookup_error}"
                    ) from lookup_error
                except (TagDriftError, LedgerConflict, LedgerCorrupt, QuarantineError, TagSpentError, ReconciliationError):
                    raise
                except PromotionError as lookup_error:
                    raise InterruptedResponse(
                        "tag object creation response was interrupted and remote reconciliation is temporarily unavailable"
                    ) from lookup_error
                offending = [ref for ref in remote_refs if ref["name"] == tag]
                if offending:
                    snapshot = self._record_remote_ref_quarantine(
                        ledger,
                        snapshot,
                        request,
                        offending,
                        f"remote tag {tag!r} appeared without a recorded expected tag object OID and cannot be adopted",
                    )
                    raise ReconciliationError(
                        f"remote tag {tag!r} appeared without a recorded expected tag object OID and cannot be adopted"
                    ) from error
                raise InterruptedResponse(
                    "tag object creation response was interrupted before any ref write; retry the same approved attempt"
                ) from error
            if not isinstance(created_object, dict):
                raise GitHubApiError(0, "tag object creation returned an invalid object")
            expected_tag_object = _validate_commit(created_object.get("sha"), "created tag object id")
            try:
                self._observe_authorized_tag_object(
                    request.repository,
                    expected_tag_object,
                    expected_repository_id=ledger.repository_id,
                    tag=tag,
                    message=message,
                    commit=request.commit,
                    tagger=tagger,
                    issued_at=grant.original_approval["issued_at"],
                    expires_at=grant.original_approval["expires_at"],
                    label="created tag object",
                )
            except (TransportError, GitHubServerError) as error:
                raise InterruptedResponse(
                    "created tag object observation was interrupted before any evidence or ref write"
                ) from error
            authorization = _build_tag_authorization(grant, request, expected_tag_object, patch)
            prepared_details = {
                "tag": tag,
                "tag_object": expected_tag_object,
                "version": request.version,
                "commit": request.commit,
                "profile": request.profile,
                "patch": patch,
                "message_sha256": message_sha,
                "release_manifest_sha256": request.bundle["release_manifest_sha256"],
                "bundle_digest": request.bundle["bundle_digest"],
                "approval_id": grant.approval_id,
                "operator": grant.operator,
                "publisher": _publisher_dict(publisher),
                "tagger": _tagger_dict(tagger),
                "original_approval_digest": original_digest,
                "original_approval": copy.deepcopy(grant.original_approval),
                "current_approval_digest": current_digest,
                "current_approval": copy.deepcopy(
                    grant.current_approval if grant.current_approval is not None else grant.original_approval
                ),
                "decision_digest": decision_digest,
                "policy_digest": policy_digest,
                "expires_at": expires_at,
                "grant_digest": grant_digest,
                "grant": copy.deepcopy(grant_payload),
                "tag_authorization": authorization,
            }
            snapshot = self._append(ledger, snapshot, "tag_object_prepared", details=prepared_details)
            prepared = prepared_details
        self._require_grant_active(ledger, grant, "tag reference creation")
        try:
            self.client.create_tag_ref(request.repository, tag, expected_tag_object)
        except (TransportError, GitHubServerError, GitHubConflict) as error:
            snapshot, recovered_entry = self._recover_or_interrupt_tag(
                ledger,
                snapshot,
                request,
                intent,
                prepared,
                expected_tag_object,
                error,
            )
            return snapshot, recovered_entry, True
        try:
            remote_refs = self._observed_remote_refs(
                ledger,
                snapshot,
                request.repository,
                self._expected_ledger_refs(snapshot),
            )
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as observation_error:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [],
                f"post-write observation reported a confirmed remote ref or tag object conflict: {observation_error}",
            )
            raise ReconciliationError(
                f"post-write observation reported a confirmed remote ref or tag object conflict: {observation_error}"
            ) from observation_error
        except (TransportError, GitHubServerError, UncertainRemoteError, GitHubApiError, GitHubClientError) as observation_error:
            raise InterruptedResponse(
                "post-write tag observation is temporarily unavailable; retry recovery without a new authority"
            ) from observation_error
        except (TagDriftError, LedgerConflict, LedgerCorrupt, QuarantineError, TagSpentError, ReconciliationError):
            raise
        except PromotionError:
            raise
        live = next((ref for ref in remote_refs if ref["name"] == tag), None)
        if live is None:
            snapshot, recovered_entry = self._recover_or_interrupt_tag(
                ledger,
                snapshot,
                request,
                intent,
                prepared,
                expected_tag_object,
                InterruptedResponse("tag ref creation has no visible remote ref yet"),
            )
            return snapshot, recovered_entry, True
        if live["object_type"] != "tag" or live["tag_name"] != tag or live["peeled_commit"] != request.commit:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [live],
                f"created remote tag {tag!r} is not the approved annotated tag",
            )
            raise ReconciliationError(f"created remote tag {tag!r} is not the approved annotated tag")
        if live["object_id"] != expected_tag_object:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [live],
                f"created remote tag {tag!r} points to a different tag object",
            )
            raise ReconciliationError(f"created remote tag {tag!r} points to a different tag object")
        patch = plan["patch"]
        try:
            snapshot, entry = self._complete_tag_from_intent(
                ledger,
                snapshot,
                request,
                intent,
                prepared,
                live,
                remote_refs,
                expected_patch=patch,
                recovered=False,
            )
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger, snapshot, request, [live], str(error)
            )
            raise ReconciliationError(str(error)) from error
        except (TransportError, GitHubServerError, UncertainRemoteError, GitHubApiError, GitHubClientError) as error:
            raise InterruptedResponse(
                "created remote tag object verification is temporarily unavailable; retry recovery"
            ) from error
        except (TagDriftError, LedgerConflict, LedgerCorrupt, QuarantineError, TagSpentError):
            raise
        except PromotionError as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger, snapshot, request, [live], str(error)
            )
            raise
        return snapshot, entry, False

    def _recover_or_interrupt_tag(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        intent: dict,
        prepared: dict,
        expected_tag_sha: str,
        error: BaseException,
    ) -> tuple[LedgerSnapshot, dict]:
        tag = request.tag
        expected_tag_sha = _validate_commit(expected_tag_sha, "expected tag object id")
        try:
            remote_refs = self._observed_remote_refs(
                ledger,
                snapshot,
                request.repository,
                self._expected_ledger_refs(snapshot),
            )
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as lookup_error:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [],
                f"lost-response recovery observed a confirmed remote ref or tag object conflict: {lookup_error}",
            )
            raise ReconciliationError(
                f"lost-response recovery observed a confirmed remote ref or tag object conflict: {lookup_error}"
            ) from lookup_error
        except (TransportError, GitHubServerError, UncertainRemoteError, GitHubApiError, GitHubClientError) as lookup_error:
            raise InterruptedResponse("tag creation response was interrupted and remote reconciliation is temporarily unavailable") from lookup_error
        except (TagDriftError, LedgerConflict, LedgerCorrupt, QuarantineError, TagSpentError, ReconciliationError):
            raise
        except PromotionError:
            raise
        live = next((ref for ref in remote_refs if ref["name"] == tag), None)
        if live is None:
            raise InterruptedResponse(
                "tag creation response was interrupted and the remote tag is absent; retry the same approved attempt"
            ) from error
        if (
            live["object_type"] != "tag"
            or live["tag_name"] != tag
            or live["peeled_commit"] != intent.get("commit")
        ):
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [live],
                f"remote tag {tag!r} does not match its pending intent",
            )
            raise ReconciliationError(f"remote tag {tag!r} does not match its pending intent")
        if live["object_id"] != expected_tag_sha:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [live],
                f"remote tag {tag!r} points to a different tag object than the recorded expected OID",
            )
            raise ReconciliationError(
                f"remote tag {tag!r} points to a different tag object than the recorded expected OID"
            )
        patch = intent.get("patch")
        if not isinstance(patch, int) or isinstance(patch, bool) or patch < 0:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [live],
                "pending tag intent has an invalid patch",
            )
            raise ReconciliationError("pending tag intent has an invalid patch")
        try:
            return self._complete_tag_from_intent(
                ledger,
                snapshot,
                request,
                intent,
                prepared,
                live,
                remote_refs,
                expected_patch=patch,
                recovered=True,
            )
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger, snapshot, request, [live], str(error)
            )
            raise ReconciliationError(str(error)) from error
        except (TransportError, GitHubServerError, UncertainRemoteError, GitHubApiError, GitHubClientError) as error:
            raise InterruptedResponse(
                "recovered remote tag object observation is temporarily unavailable; retry recovery"
            ) from error
        except (TagDriftError, LedgerConflict, LedgerCorrupt, QuarantineError, TagSpentError):
            raise
        except PromotionError as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger, snapshot, request, [live], str(error)
            )
            raise

    def _resume_tagged_or_staged(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        entry: dict,
        notes_body: str,
    ) -> PromotionResult:
        snapshot, prerequisite_documents = self._require_prerequisites_documents(ledger, snapshot, request)
        entry = self._entry(snapshot, request.tag)
        assert entry is not None
        grant = self._authorize(
            ledger,
            snapshot,
            request,
            PHASE_STAGE,
            prerequisite_documents,
            entry=entry,
            release_id=None,
        )
        try:
            plan = protocol.plan_tag(
                snapshot.ledger,
                self._observed_remote_refs(
                    ledger,
                    snapshot,
                    request.repository,
                    self._expected_ledger_refs(snapshot),
                ),
                tag=request.tag,
                version=request.version,
                commit=request.commit,
                approved_commit=grant.approved_commit,
                default_tip=grant.default_tip,
                bundle=request.bundle,
                as_of=request.as_of,
            )
        except protocol.Problem as error:
            raise ValidationError(str(error)) from error
        if plan["action"] != "resume":
            raise ValidationError("plan_tag did not resume the existing approved tag")
        if plan.get("bundle_digest") != request.bundle["bundle_digest"]:
            raise ValidationError("plan_tag returned a different sealed bundle_digest")
        snapshot = self._ensure_candidate_bound(ledger, snapshot, request, grant)
        entry = self._entry(snapshot, request.tag)
        assert entry is not None
        return self._stage_and_publish(
            ledger,
            snapshot,
            request,
            entry,
            notes_body,
            stage_grant=grant,
            action="resumed",
        )

    def _ensure_candidate_bound(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        grant: AuthorityGrant,
    ) -> LedgerSnapshot:
        entry = self._entry(snapshot, request.tag)
        if entry is None or entry.get("bundle_digest") != request.bundle["bundle_digest"]:
            raise TagSpentError("the sealed candidate differs from the immutable ledger bundle_digest")
        self._validate_entry_evidence(ledger, entry, request)
        return snapshot

    # -- draft staging --------------------------------------------------------

    def _stage_and_publish(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        entry: dict,
        notes_body: str,
        *,
        stage_grant: AuthorityGrant | None = None,
        action: str = "resumed",
    ) -> PromotionResult:
        tag = request.tag
        if stage_grant is None:
            snapshot, prerequisite_documents = self._require_prerequisites_documents(ledger, snapshot, request)
            entry = self._entry(snapshot, tag)
            assert entry is not None
            stage_grant = self._authorize(
                ledger,
                snapshot,
                request,
                PHASE_STAGE,
                prerequisite_documents,
                entry=entry,
                release_id=None,
            )
            snapshot = self._ensure_candidate_bound(ledger, snapshot, request, stage_grant)
            entry = self._entry(snapshot, tag)
            assert entry is not None
        publisher = _validate_publisher_identity(stage_grant.publisher)
        entry = self._entry(snapshot, tag)
        assert entry is not None
        self._validate_entry_evidence(ledger, entry, request)
        if entry["state"] == "tagged":
            # Recheck the tag ref immediately before creating any draft.
            fresh = self._fresh_reconcile(ledger, snapshot, request)
            snapshot = fresh.snapshot
            entry = self._entry(snapshot, tag)
            assert entry is not None
            self._validate_entry_evidence(ledger, entry, request)
        releases = [item for item in self.client.list_releases(request.repository) if item.get("tag_name") == tag]
        journal_created = self._journal_draft_created(ledger, tag)
        journal_intent = self._journal_draft_intent(ledger, tag)
        if releases:
            if len(releases) > 1:
                release_id = self._choose_owned_release_id(ledger, tag, releases, journal_created)
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "multiple releases exist for the tag",
                    {"release_ids": sorted(item.get("id") for item in releases if isinstance(item.get("id"), int))},
                )
            release = releases[0]
            release_id = self._valid_release_id(release)
            if journal_created is None:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "release exists without a recorded release id or unique operation proof",
                    {"observed_release_id": release_id},
                )
            if journal_created.get("release_id") != release_id:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "remote release id differs from the owned draft",
                    {"expected_release_id": journal_created.get("release_id"), "observed_release_id": release_id},
                )
            if not _release_author_matches(release, publisher):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "release author does not match the expected publisher",
                    {"observed_release_id": release_id},
                )
            if release.get("draft") is True:
                if not self._release_fields_match(release, tag, notes_body, draft=True):
                    self._quarantine(
                        ledger,
                        snapshot,
                        request,
                        release_id,
                        "owned draft fields do not match the approved tag and notes",
                        {"observed_release_id": release_id},
                    )
                snapshot, release_id = self._stage_assets(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    notes_body,
                    stage_grant,
                )
                return self._publish_and_verify(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    notes_body,
                    stage_grant,
                    action=action,
                )
            return self._recover_existing_published(
                ledger, snapshot, request, release_id, notes_body, action=action
            )
        # No remote release exists for the tag.
        has_publication_intent = bool(self._publish_intents(ledger, tag))
        if journal_created is not None:
            if has_publication_intent:
                raise ReconciliationError(
                    f"recorded draft for {tag!r} is not visible remotely; publication intent preserved"
                )
            snapshot = self._replace_entry(
                ledger,
                snapshot,
                tag,
                "abandoned",
                state="abandoned",
                release_id=None,
                details={
                    "tag": tag,
                    "commit": request.commit,
                    "reason": "the recorded draft is missing remotely; patch spent",
                    "release_id_expected": journal_created.get("release_id"),
                },
            )
            raise TagSpentError(f"tag {tag!r} is spent: the recorded draft is missing remotely")
        if entry["state"] == "staged" and journal_created is None:
            if has_publication_intent:
                raise ReconciliationError(
                    f"staged entry {tag!r} has no visible draft; publication intent preserved"
                )
            snapshot = self._replace_entry(
                ledger,
                snapshot,
                tag,
                "abandoned",
                state="abandoned",
                release_id=None,
                details={
                    "tag": tag,
                    "commit": request.commit,
                    "reason": "ledger says staged but no staged draft exists; patch spent",
                },
            )
            raise TagSpentError(f"tag {tag!r} is spent: the staged draft is missing")
        if journal_intent is not None and (
            not self._draft_intent_matches_request(journal_intent, request, notes_body)
            or journal_intent.get("grant_digest") != _grant_digest(stage_grant)
        ):
            snapshot = self._append(
                ledger,
                snapshot,
                "draft_intent_cancelled",
                details={"tag": tag, "reason": "superseded before the draft was created"},
            )
            journal_intent = None
        if journal_intent is None:
            intent_details = {
                "tag": tag,
                "commit": request.commit,
                "bundle_digest": request.bundle["bundle_digest"],
                "notes_sha256": _sha256(notes_body.encode("utf-8")),
                "name": tag,
                "draft": True,
                "prerelease": True,
                "make_latest": "false",
                "publisher": _publisher_dict(publisher),
                "approval_id": stage_grant.approval_id,
                "operator": stage_grant.operator,
                "tagger": _tagger_dict(stage_grant.tagger),
                "original_approval_digest": stage_grant.original_approval_digest,
                "current_approval_digest": stage_grant.current_approval_digest,
                "decision_digest": stage_grant.decision_digest,
                "policy_digest": stage_grant.policy_digest,
                "expires_at": stage_grant.expires_at,
                "grant_digest": _grant_digest(stage_grant),
            }
            snapshot = self._append(ledger, snapshot, "draft_intent", details=intent_details)
            journal_intent = intent_details
        release, recovered = self._create_draft(
            ledger,
            snapshot,
            request,
            notes_body,
            journal_intent,
            publisher,
            stage_grant,
        )
        release_id = self._valid_release_id(release)
        snapshot = self._append(
            ledger,
            snapshot,
            "draft_created",
            details={
                "tag": tag,
                "release_id": release_id,
                "commit": request.commit,
                "bundle_digest": request.bundle["bundle_digest"],
                "notes_sha256": _sha256(notes_body.encode("utf-8")),
                "publisher": _publisher_dict(publisher),
                "tagger": _tagger_dict(stage_grant.tagger),
                "original_approval_digest": stage_grant.original_approval_digest,
                "current_approval_digest": stage_grant.current_approval_digest,
                "decision_digest": stage_grant.decision_digest,
                "policy_digest": stage_grant.policy_digest,
                "expires_at": stage_grant.expires_at,
                "grant_digest": _grant_digest(stage_grant),
                "recovered": recovered,
            },
        )
        snapshot, release_id = self._stage_assets(
            ledger,
            snapshot,
            request,
            release_id,
            notes_body,
            stage_grant,
        )
        return self._publish_and_verify(
            ledger,
            snapshot,
            request,
            release_id,
            notes_body,
            stage_grant,
            action=action,
        )

    def _journal_draft_intent(self, ledger: RepositoryLedger, tag: str) -> dict | None:
        intent = None
        for record in ledger.history():
            details = record["details"]
            if record["event"] == "draft_intent" and details.get("tag") == tag:
                intent = copy.deepcopy(details)
            elif record["event"] == "draft_intent_cancelled" and details.get("tag") == tag:
                intent = None
            elif record["event"] == "draft_created" and details.get("tag") == tag:
                intent = None
            elif record["event"] in ("abandoned", "quarantined", "published_verified") and details.get("tag") == tag:
                intent = None
        return intent

    def _journal_draft_created(self, ledger: RepositoryLedger, tag: str) -> dict | None:
        created = None
        for record in ledger.history():
            details = record["details"]
            if record["event"] == "draft_created" and details.get("tag") == tag:
                created = copy.deepcopy(details)
        return created

    def _journal_staged_receipt(self, ledger: RepositoryLedger, tag: str) -> dict | None:
        return ledger.latest_staged_receipt(tag)

    def _draft_intent_matches_request(self, intent: dict, request: PromotionRequest, notes_body: str) -> bool:
        return (
            intent.get("tag") == request.tag
            and intent.get("commit") == request.commit
            and intent.get("bundle_digest") == request.bundle["bundle_digest"]
            and intent.get("notes_sha256") == _sha256(notes_body.encode("utf-8"))
        )

    def _create_draft(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        notes_body: str,
        intent: dict,
        publisher: PublisherIdentity,
        stage_grant: AuthorityGrant,
    ) -> tuple[dict, bool]:
        payload = {
            "tag_name": request.tag,
            "target_commitish": request.commit,
            "name": request.tag,
            "body": notes_body,
            "draft": True,
            "prerelease": True,
            "make_latest": "false",
        }
        self._require_grant_active(ledger, stage_grant, "release draft creation")
        try:
            release = self.client.create_release(request.repository, payload)
        except (TransportError, GitHubServerError) as error:
            try:
                releases = [
                    item for item in self.client.list_releases(request.repository) if item.get("tag_name") == request.tag
                ]
            except PromotionError as lookup_error:
                raise InterruptedResponse("draft creation response was interrupted and reconciliation failed") from lookup_error
            if len(releases) == 0:
                raise InterruptedResponse(
                    "draft creation response was interrupted and no remote draft exists yet; retry the same approval"
                ) from error
            release_id = self._valid_release_id(releases[0])
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "release seen after an interrupted draft creation has no recorded release id or unique operation proof",
                {"observed_release_id": release_id, "observed_count": len(releases)},
            )
        except GitHubConflict as error:
            releases = [
                item for item in self.client.list_releases(request.repository) if item.get("tag_name") == request.tag
            ]
            if releases:
                release_id = self._valid_release_id(releases[0])
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "release already exists without a recorded release id or unique operation proof",
                    {"observed_release_id": release_id, "observed_count": len(releases)},
                )
            raise error
        if not isinstance(release, dict):
            raise GitHubApiError(0, "release creation returned an invalid object")
        release_id = self._valid_release_id(release)
        try:
            fetched = self.client.get_release(request.repository, release_id)
        except PromotionError:
            fetched = release
        if not _release_author_matches(fetched, publisher):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "created draft author does not match the expected publisher",
                {"observed_release_id": release_id},
            )
        if not self._release_fields_match(fetched, request.tag, notes_body, draft=True):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "created draft fields do not match the approved tag and notes",
                {"observed_release_id": release_id},
            )
        return fetched, False

    def _valid_release_id(self, release: dict) -> int:
        release_id = release.get("id") if isinstance(release, dict) else None
        if isinstance(release_id, bool) or not isinstance(release_id, int) or release_id < 1:
            raise GitHubApiError(0, "release has no positive integer id")
        return release_id

    def _choose_owned_release_id(
        self,
        ledger: RepositoryLedger,
        tag: str,
        releases: list[dict],
        journal_created: dict | None,
    ) -> int:
        if journal_created is not None and isinstance(journal_created.get("release_id"), int):
            for release in releases:
                if release.get("id") == journal_created["release_id"]:
                    return int(journal_created["release_id"])
        ids = [release.get("id") for release in releases if isinstance(release.get("id"), int) and release["id"] > 0]
        if not ids:
            raise GitHubApiError(0, f"releases for {tag!r} have no ids")
        return int(ids[0])

    def _release_fields_match(self, release: dict, tag: str, notes_body: str, *, draft: bool) -> bool:
        if not isinstance(release, dict):
            return False
        fields_match = (
            release.get("tag_name") == tag
            and release.get("name") == tag
            and release.get("body") == notes_body
            and release.get("draft") is draft
            and release.get("prerelease") is True
        )
        if not fields_match:
            return False
        if draft:
            return True
        return release.get("immutable") is True

    def _remote_asset_map(self, repository: str, release_id: int) -> dict[str, dict]:
        assets = self.client.list_release_assets(repository, release_id)
        by_name: dict[str, dict] = {}
        ids: set[int] = set()
        for asset in assets:
            asset_id = asset.get("id")
            name = asset.get("name")
            if isinstance(asset_id, bool) or not isinstance(asset_id, int) or asset_id < 1:
                raise BundleIntegrityError("remote release asset has no positive integer id")
            _validate_safe_name(name)
            if asset_id in ids or name in by_name:
                raise BundleIntegrityError(f"duplicate remote release asset {name!r} or id {asset_id!r}")
            ids.add(asset_id)
            by_name[name] = asset
        return by_name

    def _download_and_check_assets(
        self,
        request: PromotionRequest,
        release_id: int,
        *,
        require_exact: bool,
        publisher: PublisherIdentity,
        recorded_assets: Mapping[str, dict] | None = None,
    ) -> tuple[dict[str, bytes], list[dict]]:
        by_name = self._remote_asset_map(request.repository, release_id)
        expected = {entry["name"]: entry for entry in request.bundle["files"]}
        # Validate every returned asset's structural upload metadata before deciding on set differences.
        for name, asset in sorted(by_name.items()):
            problem = _asset_upload_metadata_problem(asset)
            if problem is not None:
                raise GitHubApiError(0, f"remote asset {name!r} observation is incomplete: {problem}")
        if require_exact and set(by_name) != set(expected):
            missing = sorted(set(expected) - set(by_name))
            extra = sorted(set(by_name) - set(expected))
            raise BundleIntegrityError(
                f"remote assets differ from the seal (missing={missing!r}, extra={extra!r})"
            )
        for name, asset in sorted(by_name.items()):
            if name not in expected:
                raise BundleIntegrityError(f"remote release has an extra asset {name!r}")
            if not _asset_uploader_matches(asset, publisher):
                raise BundleIntegrityError(f"remote asset {name!r} uploader or state does not match the expected publisher")
            if asset.get("size") != expected[name]["bytes"]:
                raise BundleIntegrityError(f"remote asset {name!r} has a different size")
            metadata_digest = asset.get("digest")
            if metadata_digest is not None:
                if metadata_digest != f"sha256:{expected[name]['sha256']}":
                    raise BundleIntegrityError(f"remote asset {name!r} has a mismatched metadata digest")
        if recorded_assets is not None:
            identity_mismatches: dict[str, dict] = {}
            for name in sorted(expected):
                recorded = recorded_assets.get(name)
                if not isinstance(recorded, dict):
                    identity_mismatches[name] = {"problem": "asset has no recorded identity"}
                    continue
                if (
                    recorded.get("bytes") != expected[name]["bytes"]
                    or recorded.get("sha256") != expected[name]["sha256"]
                ):
                    identity_mismatches[name] = {
                        "problem": "recorded asset digest differs from the seal",
                        "recorded_id": recorded.get("id"),
                        "recorded_bytes": recorded.get("bytes"),
                    }
                    continue
                asset = by_name.get(name)
                if asset is None:
                    identity_mismatches[name] = {
                        "problem": "recorded asset is missing from downloaded set",
                        "recorded_id": recorded.get("id"),
                    }
                    continue
                if asset.get("id") != recorded.get("id"):
                    identity_mismatches[name] = {
                        "problem": "downloaded asset identity differs from recorded history",
                        "recorded_id": recorded.get("id"),
                        "observed_id": asset.get("id"),
                        "recorded_bytes": recorded.get("bytes"),
                        "observed_bytes": asset.get("size"),
                    }
            for name in sorted(set(recorded_assets) - set(expected)):
                recorded = recorded_assets[name]
                identity_mismatches[name] = {
                    "problem": "recorded asset is not in the sealed bundle",
                    "recorded_id": recorded.get("id") if isinstance(recorded, dict) else None,
                }
            if identity_mismatches:
                raise AssetIdentityMismatchError(
                    "remote release asset identities differ from recorded history before download",
                    identity_mismatches,
                )
        files: dict[str, bytes] = {}
        receipts: list[dict] = []
        byte_mismatches: list[str] = []
        download_errors: list[BaseException] = []
        for name in sorted(by_name):
            asset = by_name[name]
            try:
                content = self.client.download_release_asset(request.repository, asset["id"])
            except (TransportError, GitHubClientError) as error:
                download_errors.append(error)
                continue
            if len(content) != expected[name]["bytes"] or _sha256(content) != expected[name]["sha256"]:
                byte_mismatches.append(name)
                continue
            files[name] = content
            receipts.append(
                {
                    "name": name,
                    "id": asset["id"],
                    "bytes": len(content),
                    "sha256": _sha256(content),
                }
            )
        if byte_mismatches:
            raise BundleIntegrityError(
                f"downloaded asset {byte_mismatches[0]!r} does not match the sealed bytes"
            )
        if download_errors:
            raise download_errors[0]
        return files, receipts

    def _stage_assets(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        release_id: int,
        notes_body: str,
        stage_grant: AuthorityGrant,
    ) -> tuple[LedgerSnapshot, int]:
        # Reconcile every existing asset, add only missing ones, and never overwrite or delete.
        publisher = _validate_publisher_identity(stage_grant.publisher)
        try:
            recorded_assets = self._recorded_asset_history(ledger, request.tag, release_id)
        except ValidationError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "recorded asset history is competing or invalid",
                {"error": str(error)},
            )
        by_name = self._remote_asset_map(request.repository, release_id)
        expected = {entry["name"]: entry for entry in request.bundle["files"]}
        for name, asset in sorted(by_name.items()):
            problem = _asset_upload_metadata_problem(asset)
            if problem is not None:
                raise GitHubApiError(0, f"remote asset {name!r} observation is incomplete: {problem}")
        # The complete recorded set is authoritative: a missing or reassigned recorded asset is drift.
        for name, item in sorted(recorded_assets.items()):
            if name not in expected:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"recorded asset {name!r} is not in the sealed bundle",
                    {"asset": name},
                )
            if item["bytes"] != expected[name]["bytes"] or item["sha256"] != expected[name]["sha256"]:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"recorded asset {name!r} digest differs from the seal",
                    {"asset": name},
                )
            asset = by_name.get(name)
            if asset is None:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"recorded asset {name!r} id {item['id']} is missing from the remote draft",
                    {"asset": name, "recorded_asset_id": item["id"]},
                )
            if asset.get("id") != item["id"]:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"release draft asset {name!r} id changed from the recorded asset id",
                    {"asset": name, "recorded_asset_id": item["id"], "observed_asset_id": asset.get("id")},
                )
        to_adopt: list[str] = []
        for name, asset in sorted(by_name.items()):
            if name not in expected:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"release draft carries a foreign asset {name!r}",
                    {"asset": name},
                )
            if not _asset_uploader_matches(asset, publisher):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"release draft asset {name!r} uploader or state does not match the expected publisher",
                    {"asset": name},
                )
            if name in recorded_assets and recorded_assets[name]["id"] != asset.get("id"):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"release draft asset {name!r} id changed from the recorded asset id",
                    {"asset": name},
                )
            if asset.get("size") != expected[name]["bytes"]:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"release draft asset {name!r} has a different size",
                    {"asset": name},
                )
            metadata_digest = asset.get("digest")
            if metadata_digest is not None and metadata_digest != f"sha256:{expected[name]['sha256']}":
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"release draft asset {name!r} has a mismatched metadata digest",
                    {"asset": name},
                )
            if name not in recorded_assets:
                to_adopt.append(name)
        byte_mismatches: list[str] = []
        download_errors: list[BaseException] = []
        for name in sorted(by_name):
            asset = by_name[name]
            try:
                content = self.client.download_release_asset(request.repository, asset["id"])
            except (TransportError, GitHubClientError) as error:
                download_errors.append(error)
                continue
            if len(content) != expected[name]["bytes"] or _sha256(content) != expected[name]["sha256"]:
                byte_mismatches.append(name)
        if byte_mismatches:
            name = byte_mismatches[0]
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                f"release draft asset {name!r} bytes differ from the seal",
                {"asset": name},
            )
        if download_errors:
            raise download_errors[0]
        for name in to_adopt:
            asset = by_name[name]
            snapshot = self._append(
                ledger,
                snapshot,
                "asset_adopted",
                details={
                    "tag": request.tag,
                    "release_id": release_id,
                    "asset_id": asset["id"],
                    "name": name,
                    "bytes": expected[name]["bytes"],
                    "sha256": expected[name]["sha256"],
                },
            )
            recorded_assets[name] = {
                "id": asset["id"],
                "bytes": expected[name]["bytes"],
                "sha256": expected[name]["sha256"],
            }
        for entry in request.bundle["files"]:
            name = entry["name"]
            if name in by_name:
                continue
            if name in recorded_assets:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"recorded asset {name!r} is missing and cannot be replaced or reassigned",
                    {"asset": name, "recorded_asset_id": recorded_assets[name]["id"]},
                )
            content = bytes(request.files[name])
            self._require_grant_active(ledger, stage_grant, f"release asset upload {name!r}")
            try:
                uploaded = self.client.upload_release_asset(request.repository, release_id, name, content)
            except (TransportError, GitHubServerError, GitHubConflict) as error:
                try:
                    reconciled = self._remote_asset_map(request.repository, release_id)
                except PromotionError as lookup_error:
                    raise InterruptedResponse(f"asset upload {name!r} response was interrupted and reconciliation failed") from lookup_error
                asset = reconciled.get(name)
                if asset is None:
                    raise InterruptedResponse(
                        f"asset upload {name!r} response was interrupted and the asset is absent; retry the same approved attempt"
                    ) from error
                if not _asset_uploader_matches(asset, publisher):
                    self._quarantine(
                        ledger,
                        snapshot,
                        request,
                        release_id,
                        f"asset {name!r} visible after an interrupted upload has an unexpected uploader or state",
                        {"asset": name},
                    )
                if asset.get("size") != entry["bytes"]:
                    self._quarantine(
                        ledger,
                        snapshot,
                        request,
                        release_id,
                        f"asset {name!r} visible after an interrupted upload has a different size",
                        {"asset": name},
                    )
                downloaded = self.client.download_release_asset(request.repository, asset["id"])
                if len(downloaded) != entry["bytes"] or _sha256(downloaded) != entry["sha256"]:
                    self._quarantine(
                        ledger,
                        snapshot,
                        request,
                        release_id,
                        f"asset {name!r} visible after an interrupted upload has different bytes",
                        {"asset": name},
                    )
                uploaded = asset
            if not isinstance(uploaded, dict) or uploaded.get("name") != name:
                raise GitHubApiError(0, f"release asset upload for {name!r} returned an unexpected object")
            if not _asset_uploader_matches(uploaded, publisher):
                raise GitHubApiError(0, f"release asset upload for {name!r} returned an unexpected uploader or state")
            asset_id = uploaded.get("id")
            if isinstance(asset_id, bool) or not isinstance(asset_id, int) or asset_id < 1:
                raise GitHubApiError(0, f"release asset upload for {name!r} has no id")
            if any(item["id"] == asset_id for item in recorded_assets.values()):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    f"asset {name!r} reused an asset id already recorded for another name",
                    {"asset": name, "asset_id": asset_id},
                )
            snapshot = self._append(
                ledger,
                snapshot,
                "asset_uploaded",
                details={
                    "tag": request.tag,
                    "release_id": release_id,
                    "asset_id": asset_id,
                    "name": name,
                    "bytes": entry["bytes"],
                    "sha256": entry["sha256"],
                },
            )
            recorded_assets[name] = {
                "id": asset_id,
                "bytes": entry["bytes"],
                "sha256": entry["sha256"],
            }
            by_name[name] = uploaded
        try:
            files, asset_receipts = self._download_and_check_assets(
                request,
                release_id,
                require_exact=True,
                publisher=publisher,
                recorded_assets=recorded_assets,
            )
            verify_bundle_files(
                request.bundle,
                files,
                signature_verifier=self.signature_verifier,
                as_of=request.as_of,
            )
        except AssetIdentityMismatchError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "downloaded draft asset identities differ from the complete recorded asset history",
                {"asset_mismatches": error.mismatches},
            )
        except (BundleIntegrityError, ValidationError) as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "downloaded draft assets failed verification",
                {"error": str(error)},
            )
        mismatches = self._asset_identity_mismatches(
            recorded_assets,
            asset_receipts,
            {entry["name"] for entry in request.bundle["files"]},
        )
        if mismatches:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "downloaded draft asset identities differ from the complete recorded asset history",
                {"asset_mismatches": mismatches},
            )
        candidate_receipt = {
            "repository": request.repository,
            "repository_id": request.repository_id,
            "tag": request.tag,
            "version": request.version,
            "commit": request.commit,
            "profile": request.profile,
            "release_id": release_id,
            "bundle_digest": request.bundle["bundle_digest"],
            "manifest_sha256": request.bundle["release_manifest_sha256"],
            "notes_sha256": _sha256(notes_body.encode("utf-8")),
            "assets": sorted(asset_receipts, key=lambda item: item["name"]),
            "publisher": _publisher_dict(publisher),
        }
        existing_receipt = ledger.latest_staged_receipt(request.tag)
        existing_sha = self._staged_receipt_sha256(ledger, request.tag)
        if existing_receipt is not None:
            if (
                existing_sha is None
                or _sha256(_canonical(existing_receipt) + b"\n") != existing_sha
                or not isinstance(existing_receipt, dict)
            ):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "the existing verified staged receipt digest is inconsistent with the durable ledger",
                    {"staged_receipt_sha256": existing_sha},
                )
            for key, value in candidate_receipt.items():
                if existing_receipt.get(key) != value:
                    self._quarantine(
                        ledger,
                        snapshot,
                        request,
                        release_id,
                        f"the existing verified staged receipt does not match the revalidated draft field {key!r}",
                        {"staged_receipt_sha256": existing_sha},
                    )
            if (
                not isinstance(existing_receipt.get("verified_at"), str)
                or not isinstance(existing_receipt.get("verifier"), str)
                or not isinstance(existing_receipt.get("operator"), str)
                or not isinstance(existing_receipt.get("approval_id"), str)
            ):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "the existing verified staged receipt is incomplete",
                    {"staged_receipt_sha256": existing_sha},
                )
            # Revalidate the immutable staged receipt in place; never regenerate its digest or timestamp on retry.
            return snapshot, release_id
        staged_receipt = {
            **candidate_receipt,
            "verified_at": ledger._timestamp_seconds(),
            "verifier": self.verifier_id,
            "operator": stage_grant.operator,
            "approval_id": stage_grant.approval_id,
        }
        try:
            staged_sha = ledger.write_receipt_file(staged_receipt, "staged")
        except LedgerCorrupt as error:
            raise PromotionError(str(error)) from error
        current = self._entry(snapshot, request.tag)
        assert current is not None
        if current["state"] != "staged":
            snapshot = self._replace_entry(
                ledger,
                snapshot,
                request.tag,
                "draft_verified",
                state="staged",
                release_id=None,
                details={
                    "tag": request.tag,
                    "release_id": release_id,
                    "staged_receipt": staged_receipt,
                    "staged_receipt_sha256": staged_sha,
                    "bundle_digest": request.bundle["bundle_digest"],
                    "notes_sha256": staged_receipt["notes_sha256"],
                },
            )
        else:
            snapshot = self._append(
                ledger,
                snapshot,
                "draft_verified",
                details={
                    "tag": request.tag,
                    "release_id": release_id,
                    "staged_receipt": staged_receipt,
                    "staged_receipt_sha256": staged_sha,
                    "bundle_digest": request.bundle["bundle_digest"],
                    "notes_sha256": staged_receipt["notes_sha256"],
                },
            )
        return snapshot, release_id

    def _asset_identity_mismatches(
        self,
        recorded_assets: dict[str, dict],
        asset_receipts: list[dict],
        expected_names: set[str],
    ) -> dict[str, dict]:
        observed: dict[str, dict] = {}
        for receipt in asset_receipts:
            if not isinstance(receipt, dict) or not isinstance(receipt.get("name"), str):
                return {"_receipt": {"problem": "malformed downloaded asset receipt"}}
            observed[receipt["name"]] = receipt
        mismatches: dict[str, dict] = {}
        for name in sorted(set(recorded_assets) - expected_names):
            mismatches[name] = {"problem": "recorded asset is not in the sealed bundle"}
        for name in sorted(expected_names):
            recorded = recorded_assets.get(name)
            live = observed.get(name)
            if recorded is None:
                mismatches[name] = {
                    "problem": "asset has no recorded identity",
                    "observed_id": live.get("id") if isinstance(live, dict) else None,
                }
            elif live is None:
                mismatches[name] = {
                    "problem": "recorded asset is missing from downloaded set",
                    "recorded_id": recorded["id"],
                }
            elif (
                live.get("id") != recorded["id"]
                or live.get("bytes") != recorded["bytes"]
                or live.get("sha256") != recorded["sha256"]
            ):
                mismatches[name] = {
                    "problem": "downloaded asset identity differs from recorded history",
                    "recorded_id": recorded["id"],
                    "observed_id": live.get("id"),
                    "recorded_bytes": recorded["bytes"],
                    "observed_bytes": live.get("bytes"),
                }
        for name in sorted(set(observed) - expected_names):
            mismatches[name] = {
                "problem": "downloaded asset is not in the sealed bundle",
                "observed_id": observed[name].get("id"),
            }
        return mismatches

    def _recorded_asset_history(self, ledger: RepositoryLedger, tag: str, release_id: int) -> dict[str, dict]:
        recorded: dict[str, dict] = {}
        id_to_name: dict[int, str] = {}
        def merge(name: Any, asset_id: Any, bytes_count: Any, sha256: Any, source: str) -> None:
            if not isinstance(name, str):
                raise ValidationError(f"recorded asset in {source} has no name")
            _validate_safe_name(name)
            if isinstance(asset_id, bool) or not isinstance(asset_id, int) or asset_id < 1:
                raise ValidationError(f"recorded asset {name!r} in {source} has no positive id")
            if isinstance(bytes_count, bool) or not isinstance(bytes_count, int) or bytes_count < 0:
                raise ValidationError(f"recorded asset {name!r} in {source} has no valid size")
            _validate_hex64(sha256, f"recorded asset {name!r} sha256")
            candidate = {"id": asset_id, "bytes": bytes_count, "sha256": sha256}
            existing = recorded.get(name)
            if existing is not None and existing != candidate:
                raise ValidationError(f"competing recorded history for asset {name!r}")
            other_name = id_to_name.get(asset_id)
            if other_name is not None and other_name != name:
                raise ValidationError(
                    f"competing recorded asset id {asset_id} for {other_name!r} and {name!r}"
                )
            recorded[name] = candidate
            id_to_name[asset_id] = name

        for record in ledger.history():
            details = record["details"]
            if details.get("tag") != tag:
                continue
            event = record["event"]
            if event in ("asset_uploaded", "asset_adopted"):
                if details.get("release_id") != release_id:
                    raise ValidationError(f"recorded asset history for {tag} names another release id")
                merge(
                    details.get("name"),
                    details.get("asset_id"),
                    details.get("bytes"),
                    details.get("sha256"),
                    event,
                )
            elif event == "draft_verified":
                staged = details.get("staged_receipt")
                if not isinstance(staged, dict):
                    raise ValidationError(f"staged receipt record for {tag} is malformed")
                if staged.get("release_id") != release_id:
                    raise ValidationError(f"staged receipt record for {tag} names another release id")
                for asset in staged.get("assets") or []:
                    if not isinstance(asset, dict):
                        raise ValidationError(f"staged receipt asset for {tag} is malformed")
                    merge(
                        asset.get("name"),
                        asset.get("id"),
                        asset.get("bytes"),
                        asset.get("sha256"),
                        "draft_verified",
                    )
        return recorded

    # -- publication and live verification ------------------------------------

    def _transition_staged_to_published(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        release_id: int,
        *,
        recovered: bool,
    ) -> LedgerSnapshot:
        return self._replace_entry(
            ledger,
            snapshot,
            request.tag,
            "published",
            state="published",
            release_id=release_id,
            details={
                "tag": request.tag,
                "release_id": release_id,
                "commit": request.commit,
                "recovered": recovered,
            },
        )

    def _staged_receipt_for(
        self,
        ledger: RepositoryLedger,
        tag: str,
        release_id: int,
    ) -> tuple[dict, str]:
        receipt = ledger.latest_staged_receipt(tag)
        digest = self._staged_receipt_sha256(ledger, tag)
        if receipt is None or digest is None:
            raise ValidationError("the verified staged receipt is missing from the durable ledger")
        if _sha256(_canonical(receipt) + b"\n") != digest:
            raise ValidationError("the staged receipt digest does not match the ledger record")
        if receipt.get("tag") != tag or receipt.get("release_id") != release_id:
            raise ValidationError("the staged receipt does not bind this tag and release id")
        return receipt, digest

    def _publish_intent_details(
        self,
        request: PromotionRequest,
        entry: dict,
        release_id: int,
        staged_sha: str,
        notes_body: str,
        grant: AuthorityGrant,
        valid_as_of: str,
    ) -> dict:
        publisher = _validate_publisher_identity(grant.publisher)
        tagger = _validate_tagger_identity(grant.tagger)
        mutation = {"draft": False, "prerelease": True, "make_latest": "false"}
        return {
            "tag": request.tag,
            "release_id": release_id,
            "commit": request.commit,
            "tag_object": entry["tag_object"],
            "bundle_digest": request.bundle["bundle_digest"],
            "manifest_sha256": request.bundle["release_manifest_sha256"],
            "notes_sha256": _sha256(notes_body.encode("utf-8")),
            "staged_receipt_sha256": staged_sha,
            "grant": _grant_payload(grant),
            "grant_digest": _grant_digest(grant),
            "original_approval_digest": _validate_hex64(
                grant.original_approval_digest, "grant original_approval_digest"
            ),
            "current_approval_digest": _validate_hex64(
                grant.current_approval_digest, "grant current_approval_digest"
            ),
            "approval_id": grant.approval_id,
            "operator": grant.operator,
            "decision_digest": _validate_digest(grant.decision_digest, "grant decision_digest"),
            "policy_digest": _validate_digest(grant.policy_digest, "grant policy_digest"),
            "expires_at": _validate_timestamp(grant.expires_at, "grant expires_at"),
            "publisher": _publisher_dict(publisher),
            "tagger": _tagger_dict(tagger),
            "mutation": mutation,
            "mutation_digest": _sha256(_canonical(mutation)),
            "sealed_bundle": copy.deepcopy(request.bundle),
            "release_manifest": copy.deepcopy(request.release),
            "notes_body": notes_body,
            "valid_as_of": valid_as_of,
        }

    def _match_publish_intent(
        self,
        ledger: RepositoryLedger,
        request: PromotionRequest,
        release_id: int,
        staged_sha: str,
        *,
        grant: AuthorityGrant | None = None,
    ) -> dict | None:
        intents = self._publish_intents(ledger, request.tag)
        if not intents:
            return None
        if len(intents) != 1:
            raise PromotionError("ambiguous publication intents exist for the tag")
        intent = intents[0]
        expected = {
            "tag": request.tag,
            "release_id": release_id,
            "commit": request.commit,
            "bundle_digest": request.bundle["bundle_digest"],
            "manifest_sha256": request.bundle["release_manifest_sha256"],
            "staged_receipt_sha256": staged_sha,
        }
        for field, value in expected.items():
            if intent.get(field) != value:
                raise PromotionError(f"publication intent does not match the {field} of the verified draft")
        mutation = {"draft": False, "prerelease": True, "make_latest": "false"}
        if (
            intent.get("mutation") != mutation
            or intent.get("mutation_digest") != _sha256(_canonical(mutation))
        ):
            raise PromotionError("publication intent mutation does not match the exact approved publish payload")
        grant_payload = intent.get("grant")
        if not isinstance(grant_payload, dict) or set(grant_payload) != GRANT_PAYLOAD_FIELDS:
            raise PromotionError("publication intent has no complete operation grant record")
        grant_digest = _validate_hex64(intent.get("grant_digest"), "publication intent grant_digest")
        if _sha256(_canonical(grant_payload)) != grant_digest:
            raise PromotionError("publication intent grant digest is invalid")
        publisher = _publisher_from_dict(grant_payload.get("publisher"), "publication intent publisher")
        if intent.get("publisher") != _publisher_dict(publisher):
            raise PromotionError("publication intent publisher does not match its grant")
        tagger = _tagger_from_dict(grant_payload.get("tagger"), "publication intent tagger")
        if intent.get("tagger") != _tagger_dict(tagger):
            raise PromotionError("publication intent tagger does not match its grant")
        if (
            intent.get("original_approval_digest") != grant_payload.get("original_approval_digest")
            or intent.get("current_approval_digest") != grant_payload.get("current_approval_digest")
            or intent.get("decision_digest") != grant_payload.get("decision_digest")
            or intent.get("policy_digest") != grant_payload.get("policy_digest")
            or intent.get("expires_at") != grant_payload.get("expires_at")
            or intent.get("approval_id") != grant_payload.get("approval_id")
            or intent.get("operator") != grant_payload.get("operator")
        ):
            raise PromotionError("publication intent recorded grant digests or identities disagree with its grant")
        if grant is not None:
            if intent.get("grant_digest") != _grant_digest(grant):
                raise PromotionError("publication intent is bound to a different current authority grant")
            if grant_payload != _grant_payload(grant):
                raise PromotionError("publication intent grant does not match the current authority grant")
        else:
            if (
                grant_payload.get("repository") != request.repository
                or grant_payload.get("repository_id") != request.repository_id
                or grant_payload.get("tag") != request.tag
                or grant_payload.get("version") != request.version
                or grant_payload.get("profile") != request.profile
                or grant_payload.get("approved_commit") != request.commit
                or grant_payload.get("default_tip") != request.commit
                or grant_payload.get("bundle_digest") != request.bundle["bundle_digest"]
                or grant_payload.get("signing_disposition") != request.bundle["signing"]["disposition"]
            ):
                raise PromotionError("publication intent grant does not match the sealed candidate")
        return intent

    def _publish_and_verify(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        release_id: int,
        notes_body: str,
        stage_grant: AuthorityGrant,
        *,
        action: str = "resumed",
    ) -> PromotionResult:
        tag = request.tag
        publisher = _validate_publisher_identity(stage_grant.publisher)
        try:
            stored_staged, staged_sha = self._staged_receipt_for(ledger, tag, release_id)
        except ValidationError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "verified staged receipt is unavailable before publication",
                {"error": str(error)},
            )
        # Verify the complete draft again immediately before publication.
        release = self.client.get_release(request.repository, release_id)
        if release.get("draft") is not True:
            return self._recover_existing_published(
                ledger, snapshot, request, release_id, notes_body, action=action
            )
        if not self._release_fields_match(release, tag, notes_body, draft=True):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "release fields changed before publication",
                {"release_id": release_id},
            )
        if not _release_author_matches(release, publisher):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "draft author does not match the expected publisher before publication",
                {"release_id": release_id},
            )
        staged_assets = stored_staged.get("assets")
        recorded_assets = (
            {
                asset["name"]: asset
                for asset in staged_assets
                if isinstance(asset, dict) and isinstance(asset.get("name"), str)
            }
            if isinstance(staged_assets, list)
            else None
        )
        try:
            files, asset_receipts = self._download_and_check_assets(
                request,
                release_id,
                require_exact=True,
                publisher=publisher,
                recorded_assets=recorded_assets,
            )
            release_manifest = verify_bundle_files(
                request.bundle,
                files,
                signature_verifier=self.signature_verifier,
                as_of=request.as_of,
            )
            if release_manifest != request.release:
                raise BundleIntegrityError("draft release.json differs from the approved manifest")
            expected_assets = sorted(stored_staged.get("assets") or [], key=lambda item: item["name"])
            if sorted(asset_receipts, key=lambda item: item["name"]) != expected_assets:
                raise BundleIntegrityError("draft asset ids or digests differ from the verified staged receipt")
            if (
                stored_staged.get("repository") != request.repository
                or stored_staged.get("tag") != tag
                or stored_staged.get("version") != request.version
                or stored_staged.get("commit") != request.commit
                or stored_staged.get("profile") != request.profile
                or stored_staged.get("bundle_digest") != request.bundle["bundle_digest"]
                or stored_staged.get("manifest_sha256") != request.bundle["release_manifest_sha256"]
                or stored_staged.get("notes_sha256") != _sha256(notes_body.encode("utf-8"))
                or stored_staged.get("release_id") != release_id
                or stored_staged.get("publisher") != _publisher_dict(publisher)
            ):
                raise BundleIntegrityError("verified staged receipt does not bind the approved candidate")
        except (BundleIntegrityError, ValidationError) as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "complete draft verification before publication failed",
                {"error": str(error)},
            )
        # Reconcile the tag and recheck prerequisites and fresh approval immediately before publish.
        self._fresh_reconcile(ledger, snapshot, request)
        snapshot, publish_prerequisites = self._require_prerequisites_documents(ledger, snapshot, request)
        publish_entry = self._entry(snapshot, tag)
        if publish_entry is None or publish_entry["state"] == "abandoned":
            raise PrerequisiteError("prerequisite changed before publication; the tagged candidate is abandoned")
        publish_grant = self._authorize(
            ledger,
            snapshot,
            request,
            PHASE_PUBLISH,
            publish_prerequisites,
            entry=publish_entry,
            release_id=release_id,
            staged_receipt_sha256=staged_sha,
        )
        publish_publisher = _validate_publisher_identity(publish_grant.publisher)
        if publish_publisher != publisher:
            raise AuthorityError("the publish grant publisher differs from the staged publisher")
        existing_intent = self._match_publish_intent(
            ledger,
            request,
            release_id,
            staged_sha,
            grant=publish_grant,
        )
        if existing_intent is None:
            if isinstance(request.as_of, datetime.date):
                valid_as_of = request.as_of.isoformat()
            elif request.as_of is None:
                valid_as_of = ledger._timestamp()[:10]
            else:
                valid_as_of = _validate_date_text(request.as_of)
                if valid_as_of is None:
                    raise ValidationError("request as_of must be a valid YYYY-MM-DD date")
            intent = self._publish_intent_details(
                request,
                self._entry(snapshot, tag),
                release_id,
                staged_sha,
                notes_body,
                publish_grant,
                valid_as_of,
            )
            snapshot = self._append(ledger, snapshot, "publish_intent", details=intent)
        else:
            intent = existing_intent
        payload = {"draft": False, "prerelease": True, "make_latest": "false"}
        self._require_grant_active(ledger, publish_grant, "release publication")
        try:
            response = self.client.update_release(request.repository, release_id, payload)
        except (TransportError, GitHubServerError) as error:
            try:
                current_release = self.client.get_release(request.repository, release_id)
            except GitHubNotFound as lookup_error:
                raise InterruptedResponse(
                    "publish response was interrupted and the owned release is not visible; reconcile before any retry"
                ) from lookup_error
            except PromotionError as lookup_error:
                raise InterruptedResponse("publish response was interrupted and reconciliation failed") from lookup_error
            if current_release.get("draft") is False:
                if not self._release_fields_match(current_release, tag, notes_body, draft=False):
                    self._quarantine(
                        ledger,
                        snapshot,
                        request,
                        release_id,
                        "published release fields do not match approval after an interrupted response",
                        {"release_id": release_id},
                    )
                if not _release_author_matches(current_release, publish_publisher):
                    self._quarantine(
                        ledger,
                        snapshot,
                        request,
                        release_id,
                        "published release author does not match the expected publisher after an interrupted response",
                        {"release_id": release_id},
                    )
                self._observed_publication_date(
                    current_release,
                    "published release after an interrupted response",
                )
                snapshot = self._transition_staged_to_published(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    recovered=True,
                )
                return self._verify_live_and_receipt(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    notes_body,
                    staged_receipt=stored_staged,
                    publish_grant=publish_grant,
                    publish_intent=intent,
                    action=action,
                )
            if current_release.get("draft") is True:
                raise InterruptedResponse(
                    "publish response was interrupted and the release is still a draft; retry after reconciliation"
                ) from error
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "release has an ambiguous draft state after an interrupted publish",
                {"release_id": release_id},
            )
        if not isinstance(response, dict):
            raise GitHubApiError(0, "release update returned an invalid object")
        snapshot = self._transition_staged_to_published(
            ledger,
            snapshot,
            request,
            release_id,
            recovered=False,
        )
        return self._verify_live_and_receipt(
            ledger,
            snapshot,
            request,
            release_id,
            notes_body,
            staged_receipt=stored_staged,
            publish_grant=publish_grant,
            publish_intent=intent,
            action=action,
        )

    def _recover_existing_published(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        release_id: int,
        notes_body: str,
        *,
        action: str = "resumed",
    ) -> PromotionResult:
        tag = request.tag
        try:
            staged_receipt, staged_sha = self._staged_receipt_for(ledger, tag, release_id)
        except ValidationError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published recovery has no verified staged receipt",
                {"error": str(error)},
            )
        try:
            intent = self._match_publish_intent(ledger, request, release_id, staged_sha, grant=None)
        except PromotionError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published recovery rejected an ambiguous or mismatched publication intent",
                {"error": str(error)},
            )
        if intent is None:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published release has no durable approved publication intent",
                {"release_id": release_id},
            )
        publisher = _publisher_from_dict(intent["publisher"], "publication intent publisher")
        try:
            release = self.client.get_release(request.repository, release_id)
        except GitHubNotFound:
            self._handle_missing_release(
                ledger,
                snapshot,
                request,
                release_id,
                "published release is missing during recovery",
            )
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse("published recovery was interrupted; retry verification") from error
        except (GitHubConflict, GitHubApiError) as error:
            raise UncertainRemoteError(
                "published recovery received an uncertain remote error"
            ) from error
        if not self._release_fields_match(release, tag, notes_body, draft=False):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "existing published release does not match the approved fields",
                {"release_id": release_id},
            )
        if not _release_author_matches(release, publisher):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "existing published release author does not match the approved publisher",
                {"release_id": release_id},
            )
        self._observed_publication_date(release, "published release during recovery")
        current = self._entry(snapshot, tag)
        assert current is not None
        if current["state"] == "staged":
            snapshot = self._transition_staged_to_published(
                ledger,
                snapshot,
                request,
                release_id,
                recovered=True,
            )
        elif current["state"] != "published":
            raise ValidationError("unexpected ledger state for published recovery")
        return self._verify_live_and_receipt(
            ledger,
            snapshot,
            request,
            release_id,
            notes_body,
            staged_receipt=staged_receipt,
            publish_intent=intent,
            action=action,
        )

    def _verify_published(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        entry: dict,
        notes_body: str,
    ) -> PromotionResult:
        release_id = entry["release_id"]
        if not isinstance(release_id, int):
            raise LedgerCorrupt("published entry has no release id")
        tag = request.tag
        try:
            staged_receipt, staged_sha = self._staged_receipt_for(ledger, tag, release_id)
        except ValidationError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published verification has no verified staged receipt",
                {"error": str(error)},
            )
        try:
            intent = self._match_publish_intent(ledger, request, release_id, staged_sha, grant=None)
        except PromotionError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published verification rejected an ambiguous or mismatched publication intent",
                {"error": str(error)},
            )
        if intent is None:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published release has no durable approved publication intent",
                {"release_id": release_id},
            )
        return self._verify_live_and_receipt(
            ledger,
            snapshot,
            request,
            release_id,
            notes_body,
            staged_receipt=staged_receipt,
            publish_intent=intent,
            action="resumed",
        )

    def _verify_existing_verified(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        entry: dict,
        notes_body: str,
    ) -> PromotionResult:
        release_id = entry["release_id"]
        if not isinstance(release_id, int):
            raise LedgerCorrupt("verified entry has no release id")
        tag = request.tag
        try:
            staged_receipt, staged_sha = self._staged_receipt_for(ledger, tag, release_id)
        except ValidationError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "verified recovery has no verified staged receipt",
                {"error": str(error)},
            )
        try:
            intent = self._match_publish_intent(ledger, request, release_id, staged_sha, grant=None)
        except PromotionError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "verified recovery rejected an ambiguous or mismatched publication intent",
                {"error": str(error)},
            )
        if intent is None:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "verified release has no durable approved publication intent",
                {"release_id": release_id},
            )
        # Re-verify the live release against the recomputed immutable evidence; never publish twice.
        return self._verify_live_and_receipt(
            ledger,
            snapshot,
            request,
            release_id,
            notes_body,
            staged_receipt=staged_receipt,
            publish_intent=intent,
            action="verified-existing",
        )

    def _staged_receipt_sha256(self, ledger: RepositoryLedger, tag: str) -> str | None:
        digest = None
        for record in ledger.history():
            details = record["details"]
            if details.get("tag") == tag and isinstance(details.get("staged_receipt_sha256"), str):
                digest = details["staged_receipt_sha256"]
        return digest

    def _verify_live_and_receipt(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        release_id: int,
        notes_body: str,
        *,
        staged_receipt: dict | None,
        publish_grant: AuthorityGrant | None = None,
        publish_intent: dict | None = None,
        existing_receipt: dict | None = None,
        action: str = "resumed",
    ) -> PromotionResult:
        tag = request.tag
        current = self._entry(snapshot, tag)
        assert current is not None
        try:
            self._validate_entry_evidence(ledger, current, request)
        except ValidationError as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "ledger entry evidence does not recompute before live verification",
                {"error": str(error)},
            )
        if staged_receipt is None:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "live verification has no verified staged receipt",
                {"release_id": release_id},
            )
        try:
            if publish_intent is not None:
                publisher = _publisher_from_dict(
                    publish_intent["publisher"],
                    "publication intent publisher",
                )
            else:
                publisher = _publisher_from_dict(
                    staged_receipt.get("publisher"),
                    "staged receipt publisher",
                )
        except (AuthorityError, KeyError, TypeError) as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "live verification has no valid expected publisher",
                {"error": type(error).__name__},
            )
        try:
            release = self.client.get_release(request.repository, release_id)
        except GitHubNotFound:
            self._handle_missing_release(
                ledger,
                snapshot,
                request,
                release_id,
                "published release is missing during verification",
            )
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse("published verification was interrupted; retry verification") from error
        except GitHubClientError as error:
            raise UncertainRemoteError(
                "published verification received an uncertain remote error"
            ) from error
        if not self._release_fields_match(release, tag, notes_body, draft=False):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published release fields, prerelease or immutable flag do not match approval",
                {"release_id": release_id},
            )
        if not _release_author_matches(release, publisher):
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published release author does not match the approved publisher",
                {"release_id": release_id},
            )
        publication_as_of = self._observed_publication_date(release, "published release")
        stored_verified: tuple[dict, dict, str, str] | None = None
        if current["state"] == "verified":
            try:
                stored_verified = self._load_verified_evidence(
                    ledger,
                    request,
                    current,
                    as_of=publication_as_of,
                )
            except (ValidationError, PromotionError) as error:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "verified evidence is absent or does not recompute",
                    {"error": str(error)},
                )
            existing_receipt = stored_verified[0]
        if stored_verified is not None:
            stored_publisher = _publisher_from_dict(
                stored_verified[1].get("publisher"), "verification publisher"
            )
            if stored_publisher != publisher:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "stored verification publisher does not match the approved publisher",
                    {"release_id": release_id},
                )
        # The remote tag and all beta refs must still reconcile exactly with the ledger.
        try:
            self._fresh_reconcile(ledger, snapshot, request)
        except (TagObjectNotFound, TagObjectIdentityError, RemoteRefIdentityError) as error:
            snapshot = self._record_remote_ref_quarantine(
                ledger,
                snapshot,
                request,
                [],
                f"confirmed malformed or missing remote ref identity during published verification: {error}",
            )
            raise ReconciliationError(str(error)) from error
        except (InterruptedResponse, UncertainRemoteError):
            raise
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse("published verification was interrupted during tag reconciliation") from error
        except GitHubClientError as error:
            raise UncertainRemoteError(
                "published verification received an uncertain remote error during tag reconciliation"
            ) from error
        except PromotionError as error:
            snapshot = ledger.read()
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "remote tag or beta refs drifted during publication",
                {"error": str(error)},
            )
        try:
            latest = self.client.get_latest_release(request.repository)
            if latest is not None and (latest.get("id") == release_id or latest.get("tag_name") == tag):
                raise BundleIntegrityError("published beta release is returned by the latest release endpoint")
            releases = [
                item for item in self.client.list_releases(request.repository) if item.get("tag_name") == tag
            ]
            if len(releases) != 1 or releases[0].get("id") != release_id:
                raise BundleIntegrityError("the tag does not map to exactly one owned release")
            _validate_release_observation(releases[0], require_full=True, label="re-listed release")
            if not self._release_fields_match(releases[0], tag, notes_body, draft=False):
                raise BundleIntegrityError("re-listed release fields or immutable flag do not match approval")
            if not _release_author_matches(releases[0], publisher):
                raise BundleIntegrityError("re-listed release author does not match the approved publisher")
            relisted_publication_as_of = _timestamp_date(releases[0].get("published_at"))
            if relisted_publication_as_of is None:
                raise UncertainRemoteError(
                    "re-listed release has no valid observed published_at timestamp"
                )
            if relisted_publication_as_of != publication_as_of:
                raise UncertainRemoteError(
                    "re-listed release has a different observed publication time"
                )
            try:
                recorded_assets = self._recorded_asset_history(ledger, tag, release_id)
            except ValidationError as error:
                raise BundleIntegrityError(f"recorded asset history is invalid: {error}") from error
            files, asset_receipts = self._download_and_check_assets(
                request,
                release_id,
                require_exact=True,
                publisher=publisher,
                recorded_assets=recorded_assets,
            )
            release_manifest = verify_bundle_files(
                request.bundle,
                files,
                signature_verifier=self.signature_verifier,
                as_of=publication_as_of,
            )
            if release_manifest != request.release:
                raise BundleIntegrityError("published release.json differs from the approved manifest")
            mismatches = self._asset_identity_mismatches(
                recorded_assets,
                asset_receipts,
                {entry["name"] for entry in request.bundle["files"]},
            )
            if mismatches:
                raise BundleIntegrityError(
                    "published asset identities differ from the complete recorded asset history: "
                    + ", ".join(sorted(mismatches))
                )
            expected_assets = sorted(staged_receipt.get("assets") or [], key=lambda item: item["name"])
            if sorted(asset_receipts, key=lambda item: item["name"]) != expected_assets:
                raise BundleIntegrityError("published asset ids or digests differ from the verified staged receipt")
            if (
                staged_receipt.get("release_id") != release_id
                or staged_receipt.get("repository") != request.repository
                or staged_receipt.get("tag") != tag
                or staged_receipt.get("version") != request.version
                or staged_receipt.get("commit") != request.commit
                or staged_receipt.get("profile") != request.profile
                or staged_receipt.get("bundle_digest") != request.bundle["bundle_digest"]
                or staged_receipt.get("manifest_sha256") != request.bundle["release_manifest_sha256"]
                or staged_receipt.get("notes_sha256") != _sha256(notes_body.encode("utf-8"))
                or staged_receipt.get("publisher") != _publisher_dict(publisher)
            ):
                raise BundleIntegrityError("published release does not match the verified staged receipt")
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse("published verification was interrupted; retry verification") from error
        except (GitHubConflict, GitHubApiError) as error:
            raise UncertainRemoteError(
                "published verification received an uncertain remote error"
            ) from error
        except GitHubNotFound as error:
            raise UncertainRemoteError(
                "published verification received an uncorroborated 404; retry verification"
            ) from error
        except (BundleIntegrityError, ValidationError, AuthorityError, protocol.Problem) as error:
            self._quarantine(
                ledger,
                snapshot,
                request,
                release_id,
                "published release verification failed",
                {"error": str(error)},
            )
        expected_assets = sorted(asset_receipts, key=lambda item: item["name"])
        if current["state"] == "verified":
            if stored_verified is None:
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "verified state has no recomputed evidence",
                    {"release_id": release_id},
                )
            stored_receipt, stored_verification, publication_digest, verification_digest = stored_verified
            stage_sha = self._staged_receipt_sha256(ledger, tag)
            if (
                stored_receipt.get("assets") != expected_assets
                or stored_verification.get("assets") != expected_assets
                or stored_receipt.get("repository") != request.repository
                or stored_receipt.get("tag") != tag
                or stored_receipt.get("version") != request.version
                or stored_receipt.get("commit") != request.commit
                or stored_receipt.get("profile") != request.profile
                or stored_receipt.get("tag_object") != current["tag_object"]
                or stored_receipt.get("release", {}).get("id") != release_id
                or stored_receipt.get("manifest_sha256") != request.bundle["release_manifest_sha256"]
                or stored_receipt.get("bundle_digest") != request.bundle["bundle_digest"]
                or stored_receipt.get("state") != "verified"
                or stored_verification.get("notes_sha256") != _sha256(notes_body.encode("utf-8"))
                or stored_verification.get("publisher") != _publisher_dict(publisher)
                or stored_verification.get("staged_receipt_sha256") != stage_sha
                or stored_verification.get("release", {}).get("id") != release_id
            ):
                self._quarantine(
                    ledger,
                    snapshot,
                    request,
                    release_id,
                    "live release records differ from the recomputed verified evidence",
                    {"release_id": release_id},
                )
            return PromotionResult(
                request.repository,
                request.repository_id,
                tag,
                request.version,
                request.commit,
                request.profile,
                current["patch"],
                current["tag_object"],
                release_id,
                current["state"],
                copy.deepcopy(stored_receipt),
                action,
                snapshot.revision,
            )
        if current["state"] != "published":
            raise ValidationError("unexpected ledger state for publication verification")
        verified_at = ledger._timestamp_seconds()
        receipt = {
            "schema": "publication-receipt.v1",
            "repository": request.repository,
            "tag": tag,
            "version": request.version,
            "commit": request.commit,
            "profile": request.profile,
            "tag_object": current["tag_object"],
            "release": {
                "id": release_id,
                "tag": tag,
                "draft": False,
                "prerelease": True,
                "latest": False,
            },
            "manifest_sha256": request.bundle["release_manifest_sha256"],
            "bundle_digest": request.bundle["bundle_digest"],
            "assets": expected_assets,
            "state": "verified",
            "verified_at": verified_at,
            "verifier": self.verifier_id,
        }
        try:
            protocol.validate_verified_receipt(receipt, request.bundle, as_of=publication_as_of)
        except protocol.Problem as error:
            raise ValidationError(str(error)) from error
        stage_sha = self._staged_receipt_sha256(ledger, tag)
        if stage_sha is None:
            raise ValidationError("verified staged receipt digest is absent before verification transition")
        try:
            receipt_sha = ledger.write_receipt_file(receipt, "publication")
            verification = self._build_verification_record(
                request,
                current,
                release_id,
                stage_sha,
                receipt_sha,
                expected_assets,
                publisher,
                notes_body,
                verified_at,
            )
            verification_digest = ledger.write_receipt_file(verification, "verification")
            stored_receipt = ledger.read_receipt_file(receipt_sha, "publication")
            stored_verification = ledger.read_receipt_file(verification_digest, "verification")
        except LedgerCorrupt as error:
            raise PromotionError(str(error)) from error
        if stored_receipt != receipt or stored_verification != verification:
            raise PromotionError("immutable verification evidence does not recompute from stored records")
        approval_digest = current["evidence"]["approval_digest"]
        evidence = {
            "approval_digest": approval_digest,
            "publication_receipt_digest": receipt_sha,
            "verification_digest": verification_digest,
        }
        operator = publish_grant.operator if publish_grant else (
            publish_intent["operator"] if publish_intent is not None else None
        )
        approval_id = publish_grant.approval_id if publish_grant else (
            publish_intent["approval_id"] if publish_intent is not None else None
        )
        intent_digest = _sha256(_canonical(publish_intent)) if publish_intent is not None else None
        details = {
            "tag": tag,
            "release_id": release_id,
            "receipt": receipt,
            "verification": verification,
            "receipt_sha256": receipt_sha,
            "publication_receipt_digest": receipt_sha,
            "verification_digest": verification_digest,
            "staged_receipt_sha256": stage_sha,
            "publish_intent_digest": intent_digest,
            "publisher": _publisher_dict(publisher),
            "bundle_digest": request.bundle["bundle_digest"],
            "notes_sha256": _sha256(notes_body.encode("utf-8")),
            "operator": operator,
            "approval_id": approval_id,
            "approval_digest": approval_digest,
            "original_approval_digest": approval_digest,
            "current_approval_digest": (
                publish_grant.current_approval_digest
                if publish_grant is not None
                else (publish_intent.get("current_approval_digest") if publish_intent is not None else None)
            ),
            "decision_digest": (
                publish_grant.decision_digest
                if publish_grant is not None
                else (publish_intent.get("decision_digest") if publish_intent is not None else None)
            ),
            "policy_digest": (
                publish_grant.policy_digest
                if publish_grant is not None
                else (publish_intent.get("policy_digest") if publish_intent is not None else None)
            ),
            "expires_at": (
                publish_grant.expires_at
                if publish_grant is not None
                else (publish_intent.get("expires_at") if publish_intent is not None else None)
            ),
            "grant_digest": (
                _grant_digest(publish_grant)
                if publish_grant is not None
                else (publish_intent.get("grant_digest") if publish_intent is not None else None)
            ),
            "tagger": (
                _tagger_dict(publish_grant.tagger)
                if publish_grant is not None
                else (publish_intent.get("tagger") if publish_intent is not None else None)
            ),
        }
        snapshot = self._replace_entry(
            ledger,
            snapshot,
            tag,
            "published_verified",
            state="verified",
            release_id=release_id,
            evidence=evidence,
            details=details,
        )
        return PromotionResult(
            request.repository,
            request.repository_id,
            tag,
            request.version,
            request.commit,
            request.profile,
            current["patch"],
            current["tag_object"],
            release_id,
            "verified",
            copy.deepcopy(receipt),
            action,
            snapshot.revision,
        )

    def _quarantine(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        release_id: int,
        reason: str,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        tag = request.tag
        entry = self._entry(snapshot, tag)
        if entry is None:
            raise QuarantineError(f"{reason}: tag {tag!r} is absent from the ledger")
        if entry["state"] == "quarantined":
            raise QuarantineError(f"tag {tag!r} is quarantined: {reason}")
        if entry["state"] == "abandoned":
            raise TagSpentError(f"tag {tag!r} is abandoned: {reason}")
        details = {
            "tag": tag,
            "commit": request.commit,
            "release_id": release_id,
            "reason": reason,
        }
        if extra:
            details.update(copy.deepcopy(dict(extra)))
        try:
            self._replace_entry(
                ledger,
                snapshot,
                tag,
                "quarantined",
                state="quarantined",
                release_id=release_id,
                details=details,
            )
        except ValidationError as error:
            raise PromotionError(f"cannot record quarantine for {tag!r}: {error}") from error
        raise QuarantineError(f"tag {tag!r} quarantined: {reason}")


@dataclass(frozen=True)
class SnapshotAndRefs:
    snapshot: LedgerSnapshot
    remote_refs: list[dict]


# ---------------------------------------------------------------------------
# Eventual workflow adapter: load a sealed artifact directory without touching a workflow
# ---------------------------------------------------------------------------


def load_bundle_directory(directory: str | Path, bundle_document: dict, *, as_of: str | None = None) -> tuple[dict, dict[str, bytes]]:
    """Read an immutable artifact directory for a sealed bundle, refusing symlinks and extra files."""
    root = Path(directory)
    if not root.is_dir() or root.is_symlink():
        raise ValidationError("bundle directory must be a regular directory")
    try:
        document = protocol.validate_bundle(bundle_document, as_of=as_of)
    except protocol.Problem as error:
        raise ValidationError(str(error)) from error
    expected = [entry["name"] for entry in document["files"]]
    expected_set = set(expected)
    files: dict[str, bytes] = {}
    for child in sorted(root.iterdir()):
        if child.is_symlink():
            raise ValidationError(f"bundle file {child.name!r} is a symlink")
        if not child.is_file():
            raise ValidationError(f"bundle directory contains a non-file entry {child.name!r}")
        if child.name not in expected_set:
            raise ValidationError(f"bundle directory contains an extra file {child.name!r}")
        files[child.name] = child.read_bytes()
    missing = sorted(expected_set - set(files))
    if missing:
        raise ValidationError(f"bundle directory is missing files {missing!r}")
    for entry in document["files"]:
        content = files[entry["name"]]
        if len(content) != entry["bytes"] or _sha256(content) != entry["sha256"]:
            raise BundleIntegrityError(f"bundle directory file {entry['name']!r} differs from the seal")
    return document, files


def workflow_request(
    bundle_path: str | Path,
    artifact_directory: str | Path,
    *,
    repository_id: int,
    tag_message: str = "",
    as_of: str | None = None,
) -> PromotionRequest:
    """Build a PromotionRequest from a sealed bundle JSON and its immutable artifact directory."""
    try:
        bundle_document = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValidationError("sealed bundle document is missing or not valid JSON") from error
    if not isinstance(bundle_document, dict):
        raise ValidationError("sealed bundle document must be an object")
    bundle, files = load_bundle_directory(artifact_directory, bundle_document, as_of=as_of)
    return PromotionRequest.from_bundle(
        bundle,
        files,
        repository_id=repository_id,
        tag_message=tag_message,
        as_of=as_of,
    )

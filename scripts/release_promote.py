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
TIMESTAMP_TEXT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
USER_AGENT = "we-the-rebel-alliance-release-promote"

PHASE_TAG = "tag"
PHASE_STAGE = "stage"
PHASE_PUBLISH = "publish"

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


def _validate_timestamp(value: Any, label: str = "timestamp") -> str:
    if not isinstance(value, str) or TIMESTAMP_TEXT.fullmatch(value) is None:
        raise ValidationError(f"{label} must be YYYY-MM-DDTHH:MM:SSZ")
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise ValidationError(f"{label} is not a valid UTC timestamp") from error
    return value


def _timestamp_date(value: Any) -> str | None:
    if not isinstance(value, str) or TIMESTAMP_TEXT.fullmatch(value) is None:
        return None
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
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
        clock: Callable[[], str] = utc_timestamp,
    ) -> None:
        self.repository = _validate_repository_name(repository)
        self.repository_id = _validate_repository_id(repository_id)
        self.root = Path(root)
        self.clock = clock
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
        value = self.clock()
        if isinstance(value, datetime.datetime):
            value = value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return _validate_timestamp(value, "clock")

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
                for candidate_record in history:
                    details = candidate_record["details"]
                    if details.get("tag") != entry["tag"]:
                        continue
                    if candidate_record["event"] not in ("tag_intent", "tag_object_prepared", "tag_created"):
                        continue
                    payload = details.get("approval")
                    if not isinstance(payload, dict) or _approval_payload_digest(payload) != approval_digest:
                        continue
                    if set(payload) != APPROVAL_PAYLOAD_FIELDS:
                        raise LedgerCorrupt("original approval evidence is incomplete or has unknown fields")
                    if (
                        payload.get("repository") != self.repository
                        or payload.get("repository_id") != self.repository_id
                        or payload.get("tag") != entry["tag"]
                        or payload.get("version") != entry["version"]
                        or payload.get("profile") not in protocol.PROFILES
                        or payload.get("bundle_digest") != entry["bundle_digest"]
                        or payload.get("approved_commit") != entry["commit"]
                        or payload.get("signing_disposition") not in ("signed", "exception")
                    ):
                        raise LedgerCorrupt(f"original approval evidence for {entry['tag']!r} does not match the ledger entry")
                    for field in ("approved_commit", "default_tip"):
                        value = payload.get(field)
                        if not isinstance(value, str) or HEX40.fullmatch(value) is None:
                            raise LedgerCorrupt(f"original approval evidence has invalid {field}")
                    for field in ("operator", "approval_id"):
                        value = payload.get(field)
                        if not isinstance(value, str) or not value.strip():
                            raise LedgerCorrupt(f"original approval evidence has no {field}")
                    publisher = payload.get("publisher")
                    if (
                        not isinstance(publisher, dict)
                        or set(publisher) != {"id", "login"}
                        or isinstance(publisher.get("id"), bool)
                        or not isinstance(publisher.get("id"), int)
                        or publisher.get("id") < 1
                        or not isinstance(publisher.get("login"), str)
                        or not publisher.get("login").strip()
                    ):
                        raise LedgerCorrupt("original approval evidence has an invalid publisher")
                    approval_found = True
                    break
                if not approval_found:
                    raise LedgerCorrupt(f"original approval evidence for {entry['tag']!r} is absent")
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

    def __init__(self, root: str | Path, *, clock: Callable[[], str] = utc_timestamp) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.clock = clock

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
                return client.observe_beta_remote_refs(ledger.repository, expected_entries=expected)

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
    target = data.get("object")
    if not isinstance(target, dict):
        raise GitHubApiError(0, f"{label} response has a malformed or missing object")
    if not isinstance(target.get("sha"), str) or HEX40.fullmatch(target["sha"]) is None:
        raise GitHubApiError(0, f"{label} response has a malformed target sha")
    if target.get("type") not in ("commit", "tag", "tree", "blob"):
        raise GitHubApiError(0, f"{label} response has a malformed or missing target type")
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
    ) -> BetaRefObservation:
        repository = _validate_repository_name(repository)
        expected_entries = dict(expected_entries or {})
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
        parse_error: GitHubApiError | None = None
        for item in refs:
            ref_name = item.get("ref")
            name = (
                ref_name[len("refs/tags/") :]
                if isinstance(ref_name, str) and ref_name.startswith("refs/tags/")
                else None
            )
            try:
                if not isinstance(ref_name, str) or not ref_name.startswith("refs/tags/"):
                    raise GitHubApiError(0, "remote ref listing returned a malformed ref")
                assert isinstance(name, str)
                if not name:
                    raise GitHubApiError(0, "remote ref listing returned an empty tag name")
                if "beta" not in name:
                    continue
                if name in raw_by_name or name in malformed_names or name in duplicate_names:
                    duplicate_names.add(name)
                    raise GitHubApiError(0, f"duplicate remote tag {name!r}")
                obj = item.get("object")
                if not isinstance(obj, dict):
                    raise GitHubApiError(0, f"remote tag {name!r} has no object")
                object_id = obj.get("sha")
                if not isinstance(object_id, str) or HEX40.fullmatch(object_id) is None:
                    raise GitHubApiError(0, f"remote tag {name!r} has a malformed object id")
                object_type = obj.get("type")
                if object_type not in ("tag", "commit", "tree", "blob"):
                    raise GitHubApiError(0, f"remote tag {name!r} has no valid object type")
                raw = {
                    "name": name,
                    "object_type": object_type,
                    "object_id": object_id,
                }
                raw_refs.append(raw)
                raw_by_name[name] = raw
            except GitHubApiError as error:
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
                tag_object = self.get_git_tag(repository, raw_ref["object_id"])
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
                    tag_object = self.get_git_tag(repository, object_id)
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
    ) -> list[dict]:
        observation = self.observe_beta_remote_refs(repository, expected_entries=expected_entries)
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

    def get_git_tag(self, repository: str, sha: str) -> dict:
        repository = _validate_repository_name(repository)
        _validate_commit(sha, "tag object id")
        response = self._request("GET", self._url(self.api_base, f"/repos/{repository}/git/tags/{sha}"))
        data = _validate_tag_object_observation(self._json(response))
        if (
            not isinstance(data.get("sha"), str)
            or HEX40.fullmatch(data["sha"]) is None
            or data["sha"] != sha
        ):
            raise GitHubApiError(0, "git tag response does not match the requested tag object id")
        return data

    def create_tag_object(self, repository: str, tag: str, message: str, commit: str) -> dict:
        repository = _validate_repository_name(repository)
        payload = {"tag": tag, "message": message, "object": commit, "type": "commit"}
        body = _canonical(payload)
        response = self._request(
            "POST",
            self._url(self.api_base, f"/repos/{repository}/git/tags"),
            body=body,
            content_type="application/json",
        )
        return _validate_tag_object_observation(self._json(response), label="git tag creation")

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
    publisher: PublisherIdentity | None = None


def _grant_approval_payload(grant: AuthorityGrant) -> dict:
    publisher = _validate_publisher_identity(grant.publisher, "authority publisher")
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
    }


def _approval_payload_digest(payload: Mapping[str, Any]) -> str:
    return _sha256(_canonical(dict(payload)))


def _grant_digest(grant: AuthorityGrant) -> str:
    return _approval_payload_digest(_grant_approval_payload(grant))


APPROVAL_PAYLOAD_FIELDS = {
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
}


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

    def _validate_approval_record(self, payload: Any, approval_digest: Any, request: PromotionRequest) -> dict:
        if not isinstance(approval_digest, str) or HEX64.fullmatch(approval_digest) is None:
            raise ValidationError("every ledger entry requires a non-null original approval_digest")
        if not isinstance(payload, dict) or set(payload) != APPROVAL_PAYLOAD_FIELDS:
            raise ValidationError("the original approval record is incomplete or carries unknown fields")
        if _approval_payload_digest(payload) != approval_digest:
            raise ValidationError("the original approval record does not match approval_digest")
        if not isinstance(payload.get("operator"), str) or not payload["operator"].strip():
            raise ValidationError("the original approval record has no operator")
        if not isinstance(payload.get("approval_id"), str) or not payload["approval_id"].strip():
            raise ValidationError("the original approval record has no approval id")
        _validate_commit(payload.get("approved_commit"), "original approval approved_commit")
        _validate_commit(payload.get("default_tip"), "original approval default_tip")
        _publisher_from_dict(payload.get("publisher"), "original approval publisher")
        if (
            payload.get("repository") != request.repository
            or payload.get("repository_id") != request.repository_id
            or payload.get("tag") != request.tag
            or payload.get("version") != request.version
            or payload.get("profile") != request.profile
            or payload.get("bundle_digest") != request.bundle["bundle_digest"]
            or payload.get("approved_commit") != request.commit
            or payload.get("signing_disposition") != request.bundle["signing"]["disposition"]
        ):
            raise ValidationError("the original approval record does not match the sealed candidate")
        return copy.deepcopy(payload)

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
        for record in ledger.history():
            details = record["details"]
            if details.get("tag") != entry["tag"]:
                continue
            if record["event"] not in ("tag_intent", "tag_object_prepared", "tag_created"):
                continue
            candidate = details.get("approval")
            if isinstance(candidate, dict) and _approval_payload_digest(candidate) == approval_digest:
                payload = copy.deepcopy(candidate)
                break
        if payload is None:
            raise ValidationError("the original approval record for the ledger entry is absent")
        return self._validate_approval_record(payload, approval_digest, request)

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

    def _authorize(
        self,
        request: PromotionRequest,
        phase: str,
        context: Mapping[str, Any],
    ) -> AuthorityGrant:
        verifier = self.authority.authorize if hasattr(self.authority, "authorize") else self.authority
        try:
            grant = verifier(request, phase, dict(context))
        except AuthorityError:
            raise
        except Exception as error:  # noqa: BLE001 - any authority failure is fail-closed
            raise AuthorityError(f"authority verifier failed: {type(error).__name__}") from error
        if not isinstance(grant, AuthorityGrant):
            raise AuthorityError("authority verifier did not return an AuthorityGrant")
        if not isinstance(grant.operator, str) or not grant.operator.strip():
            raise AuthorityError("authority grant has no operator")
        if not isinstance(grant.approval_id, str) or not grant.approval_id.strip():
            raise AuthorityError("authority grant has no approval id")
        _validate_commit(grant.approved_commit, "authority approved_commit")
        _validate_commit(grant.default_tip, "authority default_tip")
        _validate_publisher_identity(grant.publisher, "authority grant publisher")
        expected = {
            "repository": request.repository,
            "repository_id": request.repository_id,
            "tag": request.tag,
            "version": request.version,
            "profile": request.profile,
            "bundle_digest": request.bundle["bundle_digest"],
            "approved_commit": request.commit,
            "signing_disposition": request.bundle["signing"]["disposition"],
        }
        for field, value in expected.items():
            if getattr(grant, field) != value:
                raise AuthorityError(f"authority grant {field} does not match the sealed candidate")
        return grant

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

    def _require_prerequisites(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        *,
        abandon_on_failure: bool = True,
    ) -> LedgerSnapshot:
        try:
            self._load_prerequisites(request)
            return snapshot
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
        observation = self.client.observe_beta_remote_refs(repository, expected_entries=expected_entries)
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

    def _reconcile_remote(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
    ) -> LedgerSnapshot:
        remote_refs = self._observed_remote_refs(
            ledger,
            snapshot,
            request.repository,
            self._expected_ledger_refs(snapshot),
        )
        entries_by_tag = {entry["tag"]: entry for entry in snapshot.ledger["entries"]}
        remote_beta = {ref["name"]: ref for ref in remote_refs if "beta" in ref["name"]}
        unrecorded = sorted(name for name in remote_beta if name not in entries_by_tag)
        if unrecorded:
            active = self._active_tag_intents(ledger)
            if len(unrecorded) != 1:
                raise ReconciliationError(f"multiple unrecorded remote beta tags: {unrecorded!r}")
            name = unrecorded[0]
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
            expected_object = self._expected_tag_object(ledger, name)
            if expected_object is None:
                raise ReconciliationError(
                    f"remote beta ref {name!r} has no recorded expected tag object OID and cannot be adopted"
                )
            if expected_object.get("tag_object") != ref["object_id"]:
                raise ReconciliationError(
                    f"remote beta ref {name!r} does not match the recorded expected tag object OID"
                )
            if (
                expected_object.get("commit") != intent.get("commit")
                or expected_object.get("tag") != name
                or expected_object.get("version") != intent.get("version")
                or expected_object.get("patch") != intent.get("patch")
            ):
                raise ReconciliationError("recorded tag object expectation does not match the pending intent")
            patch = intent.get("patch")
            if patch != len(snapshot.ledger["entries"]):
                raise ReconciliationError("pending tag intent is not the next numeric patch")
            try:
                expected_request = SimpleNamespace(
                    repository=request.repository,
                    repository_id=request.repository_id,
                    tag=name,
                    version=intent.get("version"),
                    commit=intent.get("commit"),
                    profile=(
                        intent.get("profile")
                        or (intent.get("approval") or {}).get("profile")
                        if isinstance(intent.get("approval"), dict)
                        else request.profile
                    ),
                    bundle={
                        "bundle_digest": intent.get("bundle_digest"),
                        "signing": {
                            "disposition": (
                                intent.get("approval", {}).get("signing_disposition")
                                if isinstance(intent.get("approval"), dict)
                                else None
                            )
                        },
                    },
                )
                approval = self._validate_approval_record(
                    intent.get("approval"),
                    intent.get("approval_digest"),
                    expected_request,
                )
                bundle_digest = _validate_hex64(intent.get("bundle_digest"), "intent bundle_digest")
                if approval["bundle_digest"] != bundle_digest or approval["approved_commit"] != intent.get("commit"):
                    raise ValidationError("pending tag intent approval does not match its candidate")
                candidate_entry = _new_ledger_entry(
                    patch=patch,
                    tag=name,
                    version=intent["version"],
                    commit=intent["commit"],
                    tag_object=ref["object_id"],
                    bundle_digest=bundle_digest,
                    approval_digest=intent["approval_digest"],
                )
            except ValidationError as error:
                raise ReconciliationError(str(error)) from error
            candidate = copy.deepcopy(snapshot.ledger)
            candidate["entries"].append(candidate_entry)
            try:
                protocol.validate_ledger(candidate)
                protocol.validate_ledger_transition(snapshot.ledger, candidate)
                protocol.reconcile_ledger(candidate, remote_refs)
            except protocol.Problem as error:
                raise ReconciliationError(str(error)) from error
            details = {
                "tag": name,
                "patch": patch,
                "version": intent["version"],
                "commit": intent["commit"],
                "tag_object": ref["object_id"],
                "bundle_digest": bundle_digest,
                "approval_id": intent.get("approval_id"),
                "operator": intent.get("operator"),
                "approval_digest": intent.get("approval_digest"),
                "approval": approval,
                "recovered": True,
            }
            snapshot = self._append(ledger, snapshot, "tag_created", new_ledger=candidate, details=details)
        try:
            protocol.reconcile_ledger(snapshot.ledger, remote_refs)
        except protocol.Problem as error:
            drift = confirmed_tag_drift(snapshot.ledger, remote_refs)
            if drift is not None:
                raise TagDriftError(*drift) from error
            raise ReconciliationError(str(error)) from error
        return snapshot

    def _fresh_reconcile(self, ledger: RepositoryLedger, snapshot: LedgerSnapshot, request: PromotionRequest) -> SnapshotAndRefs:
        remote_refs = self._observed_remote_refs(
            ledger,
            snapshot,
            request.repository,
            self._expected_ledger_refs(snapshot),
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
            approval = intent.get("approval")
            if isinstance(approval, dict):
                expected_approval = approval
                if expected_profile is None:
                    expected_profile = approval.get("profile")
                if expected_repository is None:
                    expected_repository = approval.get("repository")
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

    # -- entry point ----------------------------------------------------------

    def promote(self, request: PromotionRequest) -> PromotionResult:
        ledger = self.store.open(request.repository, request.repository_id)
        phase = "validate"
        try:
            with self.store.promotion_lock(), ledger.lock():
                snapshot = ledger.read()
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
                entry = self._entry(snapshot, request.tag)
                if entry is not None:
                    if entry["state"] == "quarantined":
                        reason = self._latest_quarantine_reason(ledger, request.tag)
                        raise QuarantineError(
                            f"tag {request.tag!r} is quarantined ({reason or 'no reason'}); a new approved patch is required"
                        )
                    if entry["state"] == "abandoned":
                        raise TagSpentError(f"tag {request.tag!r} is abandoned and spent; a new approved patch is required")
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
                # No entry yet: pre-tag prerequisites, authority, allocation and tag creation.
                phase = "prerequisites"
                unresolved = [item["tag"] for item in snapshot.ledger["entries"] if item["state"] in UNRESOLVED_STATES]
                if unresolved:
                    raise ReconciliationError(
                        f"cannot allocate a new tag while {unresolved!r} is unresolved"
                    )
                self._load_prerequisites(request)
                phase = "authorize-tag"
                context = {"ledger_state": None, "revision": snapshot.revision, "release_id": None}
                grant = self._authorize(request, PHASE_TAG, context)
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
                snapshot, entry = self._create_tag(ledger, snapshot, request, grant, plan)
                phase = "stage"
                result = self._stage_and_publish(
                    ledger,
                    snapshot,
                    request,
                    entry,
                    notes_body,
                    action="allocated",
                )
                return result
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
    ) -> tuple[LedgerSnapshot, dict]:
        tag = request.tag
        patch = plan["patch"]
        message = request.tag_message or request.tag
        message_sha = _sha256(message.encode("utf-8"))
        approval_digest = _grant_digest(grant)
        publisher = _validate_publisher_identity(grant.publisher)
        active = self._active_tag_intents(ledger)
        existing_intent = active.get(tag)
        expected_intent = {
            "tag": tag,
            "version": request.version,
            "commit": request.commit,
            "patch": patch,
            "bundle_digest": request.bundle["bundle_digest"],
            "tag_message_sha256": message_sha,
            "release_manifest_sha256": request.bundle["release_manifest_sha256"],
        }
        approval_payload = _grant_approval_payload(grant)
        if existing_intent is not None:
            existing_approval = existing_intent.get("approval")
            if (
                all(existing_intent.get(key) == value for key, value in expected_intent.items())
                and existing_intent.get("approval_digest") == approval_digest
                and isinstance(existing_approval, dict)
                and _approval_payload_digest(existing_approval) == approval_digest
            ):
                intent = existing_intent
            else:
                snapshot = self._append(
                    ledger,
                    snapshot,
                    "tag_intent_cancelled",
                    details={"tag": tag, "reason": "superseded before tag creation"},
                )
                existing_intent = None
        if existing_intent is None:
            intent_details = {
                **expected_intent,
                "approval_id": grant.approval_id,
                "operator": grant.operator,
                "publisher": _publisher_dict(publisher),
                "approval_digest": approval_digest,
                "approval": approval_payload,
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
                or prepared.get("patch") != patch
                or prepared.get("message_sha256") != message_sha
                or prepared.get("approval_digest") != approval_digest
            ):
                raise ReconciliationError(
                    "an existing prepared tag object expectation does not match the current intent and approval"
                )
            expected_tag_object = _validate_commit(prepared.get("tag_object"), "prepared tag object id")
        else:
            try:
                created_object = self.client.create_tag_object(request.repository, tag, message, request.commit)
            except (TransportError, GitHubServerError) as error:
                try:
                    remote_refs = self._observed_remote_refs(
                        ledger,
                        snapshot,
                        request.repository,
                        self._expected_ledger_refs(snapshot),
                    )
                except PromotionError as lookup_error:
                    raise InterruptedResponse(
                        "tag object creation response was interrupted and remote reconciliation failed"
                    ) from lookup_error
                if any(ref["name"] == tag for ref in remote_refs):
                    raise ReconciliationError(
                        f"remote tag {tag!r} appeared without a recorded expected tag object OID and cannot be adopted"
                    ) from error
                raise InterruptedResponse(
                    "tag object creation response was interrupted before any ref write; retry the same approved attempt"
                ) from error
            if not isinstance(created_object, dict):
                raise GitHubApiError(0, "tag object creation returned an invalid object")
            expected_tag_object = _validate_commit(created_object.get("sha"), "created tag object id")
            target = created_object.get("object")
            if (
                created_object.get("tag") != tag
                or not isinstance(target, dict)
                or target.get("sha") != request.commit
                or target.get("type") != "commit"
            ):
                raise GitHubApiError(0, "created tag object does not match the requested tag and commit")
            prepared_details = {
                "tag": tag,
                "tag_object": expected_tag_object,
                "version": request.version,
                "commit": request.commit,
                "patch": patch,
                "message_sha256": message_sha,
                "approval_id": grant.approval_id,
                "operator": grant.operator,
                "publisher": _publisher_dict(publisher),
                "approval_digest": approval_digest,
                "approval": approval_payload,
            }
            snapshot = self._append(ledger, snapshot, "tag_object_prepared", details=prepared_details)
        try:
            self.client.create_tag_ref(request.repository, tag, expected_tag_object)
        except (TransportError, GitHubServerError, GitHubConflict) as error:
            snapshot, recovered = self._recover_or_interrupt_tag(
                ledger,
                snapshot,
                request,
                intent,
                expected_tag_object,
                error,
            )
            return snapshot, recovered
        remote_refs = self._observed_remote_refs(
            ledger,
            snapshot,
            request.repository,
            self._expected_ledger_refs(snapshot),
        )
        live = next((ref for ref in remote_refs if ref["name"] == tag), None)
        if live is None:
            snapshot, recovered = self._recover_or_interrupt_tag(
                ledger,
                snapshot,
                request,
                intent,
                expected_tag_object,
                InterruptedResponse("tag ref creation has no visible remote ref yet"),
            )
            return snapshot, recovered
        if live["object_type"] != "tag" or live["tag_name"] != tag or live["peeled_commit"] != request.commit:
            raise ReconciliationError(f"created remote tag {tag!r} is not the approved annotated tag")
        if live["object_id"] != expected_tag_object:
            raise ReconciliationError(f"created remote tag {tag!r} points to a different tag object")
        candidate = copy.deepcopy(snapshot.ledger)
        candidate["entries"].append(
            _new_ledger_entry(
                patch=patch,
                tag=tag,
                version=request.version,
                commit=request.commit,
                tag_object=live["object_id"],
                bundle_digest=request.bundle["bundle_digest"],
                approval_digest=approval_digest,
            )
        )
        try:
            protocol.validate_ledger(candidate)
            protocol.validate_ledger_transition(snapshot.ledger, candidate)
            protocol.reconcile_ledger(candidate, remote_refs)
        except protocol.Problem as error_message:
            raise ReconciliationError(str(error_message)) from error_message
        details = {
            "tag": tag,
            "patch": patch,
            "version": request.version,
            "commit": request.commit,
            "tag_object": live["object_id"],
            "bundle_digest": request.bundle["bundle_digest"],
            "approval_id": grant.approval_id,
            "operator": grant.operator,
            "publisher": _publisher_dict(publisher),
            "approval_digest": approval_digest,
            "approval": approval_payload,
            "recovered": False,
        }
        snapshot = self._append(ledger, snapshot, "tag_created", new_ledger=candidate, details=details)
        entry = self._entry(snapshot, tag)
        assert entry is not None
        return snapshot, entry

    def _recover_or_interrupt_tag(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        intent: dict,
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
        except PromotionError as lookup_error:
            raise InterruptedResponse("tag creation response was interrupted and remote reconciliation failed") from lookup_error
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
            raise ReconciliationError(f"remote tag {tag!r} does not match its pending intent")
        if live["object_id"] != expected_tag_sha:
            raise ReconciliationError(
                f"remote tag {tag!r} points to a different tag object than the recorded expected OID"
            )
        try:
            expected_request = SimpleNamespace(
                repository=request.repository,
                repository_id=request.repository_id,
                tag=tag,
                version=intent.get("version"),
                commit=intent.get("commit"),
                profile=(
                    intent.get("profile")
                    or (intent.get("approval") or {}).get("profile")
                    if isinstance(intent.get("approval"), dict)
                    else request.profile
                ),
                bundle={
                    "bundle_digest": intent.get("bundle_digest"),
                    "signing": {
                        "disposition": (
                            intent.get("approval", {}).get("signing_disposition")
                            if isinstance(intent.get("approval"), dict)
                            else None
                        )
                    },
                },
            )
            approval = self._validate_approval_record(
                intent.get("approval"),
                intent.get("approval_digest"),
                expected_request,
            )
            bundle_digest = _validate_hex64(intent.get("bundle_digest"), "intent bundle_digest")
            if approval["bundle_digest"] != bundle_digest or approval["approved_commit"] != intent.get("commit"):
                raise ValidationError("pending tag intent approval does not match its candidate")
            candidate_entry = _new_ledger_entry(
                patch=intent["patch"],
                tag=tag,
                version=intent["version"],
                commit=intent["commit"],
                tag_object=live["object_id"],
                bundle_digest=bundle_digest,
                approval_digest=intent["approval_digest"],
            )
        except ValidationError as validation_error:
            raise ReconciliationError(str(validation_error)) from validation_error
        candidate = copy.deepcopy(snapshot.ledger)
        candidate["entries"].append(candidate_entry)
        try:
            protocol.validate_ledger(candidate)
            protocol.validate_ledger_transition(snapshot.ledger, candidate)
            protocol.reconcile_ledger(candidate, remote_refs)
        except protocol.Problem as validation_error:
            raise ReconciliationError(str(validation_error)) from validation_error
        details = {
            "tag": tag,
            "patch": intent["patch"],
            "version": intent["version"],
            "commit": intent["commit"],
            "tag_object": live["object_id"],
            "bundle_digest": bundle_digest,
            "approval_id": intent.get("approval_id"),
            "operator": intent.get("operator"),
            "publisher": intent.get("publisher"),
            "approval_digest": intent.get("approval_digest"),
            "approval": approval,
            "recovered": True,
        }
        snapshot = self._append(ledger, snapshot, "tag_created", new_ledger=candidate, details=details)
        entry = self._entry(snapshot, tag)
        assert entry is not None
        return snapshot, entry

    def _resume_tagged_or_staged(
        self,
        ledger: RepositoryLedger,
        snapshot: LedgerSnapshot,
        request: PromotionRequest,
        entry: dict,
        notes_body: str,
    ) -> PromotionResult:
        snapshot = self._require_prerequisites(ledger, snapshot, request)
        grant = self._authorize(
            request,
            PHASE_STAGE,
            {"ledger_state": entry["state"], "revision": snapshot.revision, "release_id": None},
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
            snapshot = self._require_prerequisites(ledger, snapshot, request)
            entry = self._entry(snapshot, tag)
            assert entry is not None
            stage_grant = self._authorize(
                request,
                PHASE_STAGE,
                {"ledger_state": entry["state"], "revision": snapshot.revision, "release_id": None},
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
        if journal_intent is not None and not self._draft_intent_matches_request(journal_intent, request, notes_body):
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
            "verified_at": ledger._timestamp(),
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
            "approval": _grant_approval_payload(grant),
            "approval_digest": _grant_digest(grant),
            "publisher": _publisher_dict(publisher),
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
        approval = intent.get("approval")
        if not isinstance(approval, dict):
            raise PromotionError("publication intent has no approval record")
        if intent.get("approval_digest") != _sha256(_canonical(approval)):
            raise PromotionError("publication intent approval digest is invalid")
        publisher = _publisher_from_dict(approval.get("publisher"), "publication intent publisher")
        if intent.get("publisher") != _publisher_dict(publisher):
            raise PromotionError("publication intent publisher does not match its approval")
        if grant is not None:
            if intent.get("approval_digest") != _grant_digest(grant):
                raise PromotionError("publication intent is bound to a different current approval")
            if approval != _grant_approval_payload(grant):
                raise PromotionError("publication intent approval does not match the current authority grant")
        else:
            required_approval = {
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
            }
            if set(approval) != required_approval:
                raise PromotionError("publication intent approval record is incomplete")
            if (
                approval.get("repository") != request.repository
                or approval.get("repository_id") != request.repository_id
                or approval.get("tag") != request.tag
                or approval.get("version") != request.version
                or approval.get("profile") != request.profile
                or approval.get("approved_commit") != request.commit
                or approval.get("bundle_digest") != request.bundle["bundle_digest"]
                or approval.get("signing_disposition") != request.bundle["signing"]["disposition"]
            ):
                raise PromotionError("publication intent approval does not match the sealed candidate")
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
        # Reconcile the tag and recheck prerequisites and approval immediately before publish.
        self._fresh_reconcile(ledger, snapshot, request)
        snapshot = self._require_prerequisites(ledger, snapshot, request)
        if self._entry(snapshot, tag)["state"] == "abandoned":
            raise PrerequisiteError("prerequisite changed before publication; the tagged candidate is abandoned")
        publish_grant = self._authorize(
            request,
            PHASE_PUBLISH,
            {
                "ledger_state": self._entry(snapshot, tag)["state"],
                "revision": snapshot.revision,
                "release_id": release_id,
                "staged_receipt_sha256": staged_sha,
                "operator": stage_grant.operator,
            },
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
        publisher = _publisher_from_dict(intent["approval"]["publisher"], "publication intent publisher")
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
                    publish_intent["approval"]["publisher"],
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
        except (InterruptedResponse, UncertainRemoteError):
            raise
        except (TransportError, GitHubServerError) as error:
            raise InterruptedResponse("published verification was interrupted during tag reconciliation") from error
        except GitHubClientError as error:
            raise UncertainRemoteError(
                "published verification received an uncertain remote error during tag reconciliation"
            ) from error
        except PromotionError as error:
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
        verified_at = ledger._timestamp()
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
            publish_intent["approval"]["operator"] if publish_intent is not None else None
        )
        approval_id = publish_grant.approval_id if publish_grant else (
            publish_intent["approval"]["approval_id"] if publish_intent is not None else None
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

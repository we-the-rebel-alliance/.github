#!/usr/bin/env python3
"""Stage, independently verify and seal a beta release candidate before tagging.

This is the #31 local sealing adapter on the shared #30 release contract. Every release, profile, staged dependency,
inventory, CycloneDX, canonical release bytes and sealed bundle rule is delegated to `scripts/release_protocol.py`.
The trusted verifier runs only the fixed offline install/observation fixture in this file, never candidate package code
or caller scripts. Observations, verification metadata, signatures and evidence files are persisted together and
rehashed at seal and check. Seal and verification outputs are published as complete directories atomically without
replacing or unlinking competing records.

No tag, approval, publication receipt or Release is executed or created here.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from types import MappingProxyType

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_protocol as protocol  # noqa: E402

Problem = protocol.Problem

SCHEMA_CANDIDATE = "beta-release-candidate/v1"
SCHEMA_METADATA = "beta-release-candidate-metadata/v1"
SCHEMA_EXPECTATIONS = "beta-release-expectations/v1"
SCHEMA_CI_RECEIPT = "beta-release-ci-receipt/v1"
SCHEMA_INSTALLED_EVIDENCE = "beta-release-installed-test-evidence/v1"
SCHEMA_OBSERVATIONS = "beta-release-observations/v1"
SCHEMA_VERIFICATION = "beta-release-verification/v1"
SCHEMA_POLICY = "beta-release-policy/v1"
SCHEMA_SEAL = "beta-release-seal/v1"

HAS_CHECK_CATEGORIES = "category" in getattr(protocol, "CHECK_SCHEMA", {}).get("properties", {})
CHECK_CATEGORIES = tuple(getattr(protocol, "CHECK_CATEGORIES", ()))
CHECK_CONCLUSIONS = tuple(getattr(protocol, "CHECK_CONCLUSIONS", ("success",)))

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
PUBLIC_KEY_RE = re.compile(r"^RW[A-Za-z0-9+/]+={0,2}$")
NUMERIC_RE = re.compile(r"^[1-9][0-9]{0,63}$")
SUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,254})$")

CANDIDATE_METADATA = {"candidate.json", "dependency-lock.json"}
PLACEHOLDER_CHECK_BASE = {
    "name": "candidate-stage",
    "issuer": "candidate-stage",
    "conclusion": "success",
    "run_id": 1,
    "attempt": 1,
}


def canonical_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_digest(value) -> str:
    return "sha256:" + sha256_hex(canonical_bytes(value))


def release_manifest_bytes(manifest: dict) -> bytes:
    shared = getattr(protocol, "canonical_release_bytes", None)
    if shared is not None:
        return shared(manifest)
    if not isinstance(manifest, dict):
        raise Problem("release manifest: expected an object")
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8") + b"\n"


def check_path(path: Path | str, label: str, *, allow_missing_leaf: bool = False) -> Path:
    raw = Path(os.path.abspath(os.fspath(path)))
    parts = raw.parts
    current = Path(parts[0])
    for index, part in enumerate(parts[1:], start=1):
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError as error:
            if allow_missing_leaf and index == len(parts) - 1:
                return raw
            raise Problem(f"{label} does not exist") from error
        if stat.S_ISLNK(info.st_mode):
            raise Problem(f"{label} traverses a symlink")
        if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise Problem(f"{label} has a non-directory parent")
        if index == len(parts) - 1 and not allow_missing_leaf and not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise Problem(f"{label} is not a regular file or directory")
    return raw


def require_new_path(path: Path | str, label: str) -> Path:
    raw = check_path(path, label, allow_missing_leaf=True)
    try:
        os.lstat(raw)
    except FileNotFoundError:
        pass
    else:
        raise Problem(f"{label} already exists")
    parent = raw.parent
    check_path(parent, f"{label} parent")
    if not parent.is_dir():
        raise Problem(f"{label} parent is not a directory")
    return raw


def _renameat2_function():
    if os.name != "posix":
        return None
    libc = ctypes.CDLL(None, use_errno=True)
    return getattr(libc, "renameat2", None)


def rename_noreplace(source: Path, target: Path) -> None:
    function = _renameat2_function()
    if function is None:
        raise Problem("atomic no-replace directory publication is unavailable on this platform")
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    result = function(-100, os.fsencode(source), -100, os.fsencode(target), 1)
    if result == 0:
        return
    code = ctypes.get_errno()
    if code in (errno.EEXIST, errno.ENOTEMPTY):
        raise FileExistsError(str(target))
    if code in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        raise Problem("atomic no-replace directory publication is unavailable on this platform")
    raise OSError(code, os.strerror(code), str(target))


def publish_directory_atomically(work: Path, out: Path, label: str) -> None:
    if os.path.lexists(out):
        raise Problem(f"{label} already exists; refusing to replace or remove it")
    try:
        rename_noreplace(work, out)
    except FileExistsError as error:
        raise Problem(f"{label} already exists; refusing to replace or remove it") from error


def read_bytes_nofollow(path: Path | str, label: str) -> tuple[bytes, os.stat_result]:
    raw = check_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(raw, flags)
    except OSError as error:
        raise Problem(f"{label} cannot be opened without following a symlink: {error}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Problem(f"{label} is not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), info
    finally:
        os.close(fd)


def digest_bytes(data: bytes) -> dict:
    return {"bytes": len(data), "sha256": sha256_hex(data)}


def digest_regular_nofollow(path: Path | str, label: str) -> dict:
    raw = check_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(raw, flags)
    except OSError as error:
        raise Problem(f"{label} cannot be opened without following a symlink: {error}") from error
    digest = hashlib.sha256()
    size = 0
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Problem(f"{label} is not a regular file")
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    finally:
        os.close(fd)
    return {"bytes": size, "sha256": digest.hexdigest()}


def write_regular_nofollow(path: Path | str, data: bytes, label: str) -> None:
    raw = check_path(path, label, allow_missing_leaf=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(raw, flags, 0o644)
    except OSError as error:
        raise Problem(f"cannot create {label} without following a symlink: {error}") from error
    try:
        offset = 0
        while offset < len(data):
            offset += os.write(fd, data[offset:])
    finally:
        os.close(fd)


def copy_regular_nofollow(source: Path | str, target: Path | str, label: str) -> dict:
    data, _ = read_bytes_nofollow(source, label)
    write_regular_nofollow(target, data, f"{label} target")
    return digest_bytes(data)


def _read_fd_all(fd: int) -> bytes:
    chunks = []
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _open_directory_nofollow(raw: Path, label: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    parts = raw.parts
    if not parts:
        raise Problem(f"{label} cannot be opened as a directory")
    descriptor: int | None = None
    try:
        descriptor = os.open(parts[0], flags)
        for part in parts[1:]:
            next_descriptor = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        return descriptor
    except OSError as error:
        if descriptor is not None:
            os.close(descriptor)
        raise Problem(f"{label} cannot be opened as a directory without following a symlink: {error}") from error


def _capture_stamp(info: os.stat_result) -> tuple[int, ...]:
    # Reading an entry can update its access time. Never use that as a change signal.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _capture_tree_bytes(path: Path | str, label: str) -> tuple[dict[str, bytes], tuple[str, ...]]:
    """Read one complete directory tree through directory file descriptors into immutable byte strings.

    The path is checked once, then every directory and file is opened relative to its parent descriptor with
    O_NOFOLLOW. Compare identity and change metadata around each read. These checks detect observed changes;
    only full verification against independent evidence can establish the identity of the captured bytes.
    """
    raw = check_path(path, label)
    info = os.lstat(raw)
    if not stat.S_ISDIR(info.st_mode):
        raise Problem(f"{label} is not a directory")
    root_fd = _open_directory_nofollow(raw, label)
    files: dict[str, bytes] = {}
    directories: set[str] = set()
    try:
        def visit(directory_fd: int, prefix: str, expected: os.stat_result) -> None:
            if _capture_stamp(os.fstat(directory_fd)) != _capture_stamp(expected):
                raise Problem(f"{label} changed while opening directory {prefix!r}")
            try:
                names = sorted(os.listdir(directory_fd))
            except OSError as error:
                raise Problem(f"{label} cannot be listed: {error}") from error
            for name in names:
                if not name or name in (".", "..") or "/" in name or "\x00" in name:
                    raise Problem(f"{label} contains an unsafe entry name")
                relative = prefix + name
                try:
                    entry_info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                except OSError as error:
                    raise Problem(f"{label} changed while reading {relative!r}: {error}") from error
                if stat.S_ISLNK(entry_info.st_mode):
                    raise Problem(f"{label} contains a symlink")
                if stat.S_ISDIR(entry_info.st_mode):
                    directories.add(relative)
                    sub_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
                    try:
                        sub_fd = os.open(name, sub_flags, dir_fd=directory_fd)
                    except OSError as error:
                        raise Problem(f"{label} changed while reading {relative!r}: {error}") from error
                    try:
                        visit(sub_fd, relative + "/", entry_info)
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(entry_info.st_mode):
                    try:
                        file_fd = os.open(
                            name,
                            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                            dir_fd=directory_fd,
                        )
                    except OSError as error:
                        raise Problem(f"{label} changed while reading {relative!r}: {error}") from error
                    try:
                        file_info = os.fstat(file_fd)
                        if not stat.S_ISREG(file_info.st_mode) or _capture_stamp(file_info) != _capture_stamp(entry_info):
                            raise Problem(f"{label} changed while reading {relative!r}")
                        content = _read_fd_all(file_fd)
                        if len(content) != file_info.st_size or _capture_stamp(os.fstat(file_fd)) != _capture_stamp(file_info):
                            raise Problem(f"{label} changed while reading {relative!r}")
                        files[relative] = content
                    finally:
                        os.close(file_fd)
                else:
                    raise Problem(f"{label} contains non-regular entry {relative!r}")

            if _capture_stamp(os.fstat(directory_fd)) != _capture_stamp(expected):
                raise Problem(f"{label} changed while reading directory {prefix!r}")

        visit(root_fd, "", info)
    finally:
        os.close(root_fd)
    return files, tuple(sorted(directories))


def _materialise_tree_bytes(files: Mapping[str, bytes], directories: tuple[str, ...]) -> Path:
    """Write captured bytes into a private temporary directory and return its path."""
    root = Path(tempfile.mkdtemp(prefix=".release-snapshot-"))
    try:
        for relative in sorted(directories, key=lambda item: (item.count("/"), item)):
            parts = relative.split("/")
            if any(part in ("", ".", "..") for part in parts):
                raise Problem("captured directory name is unsafe")
            (root.joinpath(*parts)).mkdir()
        for relative in sorted(files):
            parts = relative.split("/")
            if any(part in ("", ".", "..") for part in parts):
                raise Problem("captured file name is unsafe")
            target = root.joinpath(*parts)
            if not target.parent.is_dir():
                raise Problem("captured file has no captured parent directory")
            data = files[relative]
            if not isinstance(data, bytes):
                raise Problem("captured file bytes are not immutable")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(target, flags, 0o600)
            except OSError as error:
                raise Problem(f"cannot write private snapshot copy: {error}") from error
            try:
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
            finally:
                os.close(fd)
        return root
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Problem(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value):
    raise Problem(f"invalid JSON constant {value}")


def load_json(path: Path | str, label: str):
    raw, _ = read_bytes_nofollow(path, label)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Problem(f"{label} is not UTF-8: {error}") from error
    try:
        value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except json.JSONDecodeError as error:
        raise Problem(f"{label} is not valid JSON: {error}") from error
    return value, raw


def write_json_bytes(value) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def expect_object(value, label: str) -> dict:
    if not isinstance(value, dict):
        raise Problem(f"{label} must be a JSON object")
    return value


def expect_keys(obj: dict, keys: set[str], label: str) -> None:
    present = set(obj)
    missing = sorted(keys - present)
    unknown = sorted(present - keys)
    if missing:
        raise Problem(f"{label} is missing {', '.join(missing)}")
    if unknown:
        raise Problem(f"{label} has unknown field {', '.join(unknown)}")


def text_value(value, label: str, *, maximum: int = 2000) -> str:
    if not isinstance(value, str) or not value.strip():
        raise Problem(f"{label} must be a non-empty string")
    if len(value) > maximum:
        raise Problem(f"{label} is too long")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise Problem(f"{label} contains a control character")
    return value


def id_value(value, label: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise Problem(f"{label} is not a safe identifier")
    return value


def positive_int(value, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise Problem(f"{label} must be a positive integer")
    return value


def parse_cli_int(value: str, label: str) -> int:
    if not isinstance(value, str) or not NUMERIC_RE.fullmatch(value):
        raise Problem(f"{label} must be a positive integer")
    return int(value)


def parse_date(value, label: str) -> date:
    if not isinstance(value, str) or protocol.DATE_TEXT.fullmatch(value) is None:
        raise Problem(f"{label} must be YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise Problem(f"{label} is not a valid date") from error


def resolve_today(value: str | None) -> date:
    if value is None:
        return datetime.now(timezone.utc).date()
    return parse_date(value, "--today")


def hex64_value(value, label: str) -> str:
    if not isinstance(value, str) or HEX64_RE.fullmatch(value) is None:
        raise Problem(f"{label} must be 64 lowercase hex characters")
    return value


def safe_name(value, label: str, forbidden: tuple[str, ...] = ()) -> str:
    if not isinstance(value, str) or protocol.SAFE_NAME.fullmatch(value) is None:
        raise Problem(f"{label} is not a safe bare ASCII file name")
    if value in forbidden:
        raise Problem(f"{label} uses reserved file name {value}")
    return value


def scan_directory(directory: Path | str, label: str) -> dict[str, dict]:
    root = check_path(directory, label)
    if not root.is_dir():
        raise Problem(f"{label} is not a directory")
    entries: dict[str, dict] = {}
    for child in sorted(root.iterdir(), key=lambda path: path.name):
        info = os.lstat(child)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise Problem(f"{label} contains {child.name!r}, which is not a regular file")
        safe_name(child.name, f"{label} file name")
        entry = digest_regular_nofollow(child, f"{label} file {child.name}")
        entries[child.name] = {"name": child.name, **entry}
    return entries


def validate_workflow_shape(value, label: str) -> dict:
    obj = expect_object(value, label)
    expect_keys(obj, {"repository", "path", "commit"}, label)
    repository = obj["repository"]
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem(f"{label}.repository must be owner/name")
    path = obj["path"]
    if not isinstance(path, str) or protocol.WORKFLOW_PATH.fullmatch(path) is None:
        raise Problem(f"{label}.path must be a .github/workflows YAML path")
    commit = obj["commit"]
    if not isinstance(commit, str) or protocol.HEX40.fullmatch(commit) is None:
        raise Problem(f"{label}.commit must be a 40-character lowercase commit OID")
    return {"repository": repository, "path": path, "commit": commit}


def parse_workflow_ref(value: str, commit: str) -> dict:
    if not isinstance(value, str) or value.count("@") != 1:
        raise Problem("--workflow-ref must be <owner>/<repo>/.github/workflows/<name>.yml@<ref>")
    left, ref = value.split("@", 1)
    if not ref or not ref.startswith("refs/") or ".." in ref or any(ord(char) < 33 for char in ref):
        raise Problem("--workflow-ref must carry a full ref after @")
    parts = left.split("/", 2)
    if len(parts) != 3:
        raise Problem("--workflow-ref must be <owner>/<repo>/<path>@<ref>")
    return validate_workflow_shape(
        {"repository": f"{parts[0]}/{parts[1]}", "path": parts[2], "commit": commit},
        "workflow",
    )


def validate_builder(value, label: str) -> dict:
    obj = expect_object(value, label)
    expect_keys(obj, {"id"}, label)
    return {"id": text_value(obj["id"], f"{label}.id", maximum=500)}


def validate_file_entries(value, label: str, *, require_nonempty: bool = False) -> list[dict]:
    if not isinstance(value, list):
        raise Problem(f"{label} must be a list")
    if require_nonempty and not value:
        raise Problem(f"{label} must not be empty")
    entries = []
    names: set[str] = set()
    for index, entry in enumerate(value):
        item = expect_object(entry, f"{label}[{index}]")
        expect_keys(item, {"name", "bytes", "sha256"}, f"{label}[{index}]")
        name = safe_name(item["name"], f"{label}[{index}].name", protocol.FORBIDDEN_BUNDLE_NAMES)
        if name in names:
            raise Problem(f"{label} lists {name} twice")
        names.add(name)
        size = item["bytes"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise Problem(f"{label}[{index}].bytes must be a non-negative integer")
        digest = item["sha256"]
        if not isinstance(digest, str) or protocol.HEX64.fullmatch(digest) is None:
            raise Problem(f"{label}[{index}].sha256 must be 64 lowercase hex characters")
        entries.append({"name": name, "bytes": size, "sha256": digest})
    return entries


def validate_lock_metadata(value, label: str) -> dict | None:
    if value is None:
        return None
    obj = expect_object(value, label)
    expect_keys(obj, {"name", "bytes", "sha256"}, label)
    name = safe_name(obj["name"], f"{label}.name", protocol.FORBIDDEN_RELEASE_NAMES)
    size = positive_int(obj["bytes"], f"{label}.bytes")
    digest = hex64_value(obj["sha256"], f"{label}.sha256")
    return {"name": name, "bytes": size, "sha256": digest}


def _validate_producer_list(value, label: str, *, adapter: bool = False) -> list[dict]:
    if not isinstance(value, list) or not value:
        raise Problem(f"{label} must be a non-empty list")
    result = []
    ids: set[str] = set()
    keys: set[str] = set()
    for index, entry in enumerate(value):
        item = expect_object(entry, f"{label}[{index}]")
        keys_expected = {"id", "public_key", "adapter_digest"} if adapter else {"id", "public_key"}
        expect_keys(item, keys_expected, f"{label}[{index}]")
        producer_id = id_value(item["id"], f"{label}[{index}].id")
        if producer_id in ids:
            raise Problem(f"{label} lists {producer_id} twice")
        ids.add(producer_id)
        public_key = item["public_key"]
        if not isinstance(public_key, str) or PUBLIC_KEY_RE.fullmatch(public_key) is None:
            raise Problem(f"{label}[{index}].public_key is not a minisign public key")
        if public_key in keys:
            raise Problem(f"{label} lists a public key twice")
        keys.add(public_key)
        cleaned = {"id": producer_id, "public_key": public_key}
        if adapter:
            cleaned["adapter_digest"] = hex64_value(item["adapter_digest"], f"{label}[{index}].adapter_digest")
        result.append(cleaned)
    return result


def validate_policy_obj(obj) -> dict:
    label = "policy"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "repository",
        "profile",
        "require_dependency_lock",
        "ci_event",
        "allowed_storage_kinds",
        "allowed_ci_authorities",
        "allowed_isolated_adapters",
        "allowed_ci_workflows",
        "allowed_build_workflows",
        "allowed_verifiers",
        "required_checks",
        "signing",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_POLICY:
        raise Problem(f"{label}.schema must be {SCHEMA_POLICY}")
    repository = obj["repository"]
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem(f"{label}.repository must be owner/name")
    if obj["profile"] not in protocol.PROFILES:
        raise Problem(f"{label}.profile is not one of {', '.join(protocol.PROFILES)}")
    if not isinstance(obj["require_dependency_lock"], bool):
        raise Problem(f"{label}.require_dependency_lock must be a boolean")
    text_value(obj["ci_event"], f"{label}.ci_event", maximum=100)
    storage_kinds = obj["allowed_storage_kinds"]
    if not isinstance(storage_kinds, list) or not storage_kinds:
        raise Problem(f"{label}.allowed_storage_kinds must be a non-empty list")
    seen_storage: set[str] = set()
    for index, kind in enumerate(storage_kinds):
        value = id_value(kind, f"{label}.allowed_storage_kinds[{index}]")
        if value in seen_storage:
            raise Problem(f"{label}.allowed_storage_kinds lists {value} twice")
        seen_storage.add(value)
    ci_authorities = _validate_producer_list(obj["allowed_ci_authorities"], f"{label}.allowed_ci_authorities")
    adapters = _validate_producer_list(obj["allowed_isolated_adapters"], f"{label}.allowed_isolated_adapters", adapter=True)
    for group_name in ("allowed_ci_workflows", "allowed_build_workflows"):
        workflows = obj[group_name]
        if not isinstance(workflows, list) or not workflows:
            raise Problem(f"{label}.{group_name} must be a non-empty list")
        seen_workflows: set[bytes] = set()
        for index, workflow in enumerate(workflows):
            cleaned = validate_workflow_shape(workflow, f"{label}.{group_name}[{index}]")
            encoded = canonical_bytes(cleaned)
            if encoded in seen_workflows:
                raise Problem(f"{label}.{group_name} lists a workflow twice")
            seen_workflows.add(encoded)
    verifiers = _validate_producer_list(obj["allowed_verifiers"], f"{label}.allowed_verifiers")
    checks = obj["required_checks"]
    if not isinstance(checks, list) or not checks:
        raise Problem(f"{label}.required_checks must be a non-empty list")
    seen_checks: set[tuple[str, str]] = set()
    for index, check in enumerate(checks):
        item = expect_object(check, f"{label}.required_checks[{index}]")
        expect_keys(item, {"name", "category"}, f"{label}.required_checks[{index}]")
        name = id_value(item["name"], f"{label}.required_checks[{index}].name")
        category = id_value(item["category"], f"{label}.required_checks[{index}].category")
        if CHECK_CATEGORIES and category not in CHECK_CATEGORIES:
            raise Problem(f"{label}.required_checks[{index}].category is not a shared check category")
        key = (name, category)
        if key in seen_checks:
            raise Problem(f"{label}.required_checks lists {key!r} twice")
        seen_checks.add(key)
    signing = expect_object(obj["signing"], f"{label}.signing")
    expect_keys(signing, {"mode", "allowed_public_keys", "exception_deadline"}, f"{label}.signing")
    mode = signing["mode"]
    if mode not in ("required", "exception-allowed"):
        raise Problem(f"{label}.signing.mode must be required or exception-allowed")
    release_keys = _validate_producer_list(signing["allowed_public_keys"], f"{label}.signing.allowed_public_keys")
    all_ids: list[str] = []
    all_keys: list[str] = []
    for group in (ci_authorities, adapters, verifiers, release_keys):
        all_ids.extend(entry["id"] for entry in group)
        all_keys.extend(entry["public_key"] for entry in group)
    if len(set(all_ids)) != len(all_ids):
        raise Problem(f"{label}: producer identities across CI, adapter, verifier and release signing must be distinct")
    if len(set(all_keys)) != len(all_keys):
        raise Problem(f"{label}: public keys across CI, adapter, verifier and release signing must be distinct")
    deadline = signing["exception_deadline"]
    if mode == "required":
        if deadline is not None:
            raise Problem(f"{label}.signing.exception_deadline must be null when signing is required")
    else:
        parse_date(deadline, f"{label}.signing.exception_deadline")
    return obj


def load_policy(path: Path | str) -> tuple[dict, str]:
    obj, raw = load_json(path, "policy")
    policy = validate_policy_obj(obj)
    return policy, sha256_hex(raw)


def validate_expectations_obj(obj) -> dict:
    label = "expectations"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "repository",
        "repository_id",
        "tag",
        "version",
        "commit",
        "profile",
        "workflow",
        "builder",
        "verifier_id",
        "ci",
        "installed_test",
        "candidate_digest",
        "upstream_lock",
        "policy_sha256",
        "inventory_sha256",
        "signing",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_EXPECTATIONS:
        raise Problem(f"{label}.schema must be {SCHEMA_EXPECTATIONS}")
    repository = obj["repository"]
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem(f"{label}.repository must be owner/name")
    positive_int(obj["repository_id"], f"{label}.repository_id")
    protocol.validate_tag_and_version(obj["tag"], obj["version"])
    if not isinstance(obj["commit"], str) or protocol.HEX40.fullmatch(obj["commit"]) is None:
        raise Problem(f"{label}.commit must be a 40-character lowercase commit OID")
    if obj["profile"] not in protocol.PROFILES:
        raise Problem(f"{label}.profile is not one of {', '.join(protocol.PROFILES)}")
    validate_workflow_shape(obj["workflow"], f"{label}.workflow")
    validate_builder(obj["builder"], f"{label}.builder")
    verifier_id = id_value(obj["verifier_id"], f"{label}.verifier_id")
    if verifier_id == obj["builder"]["id"]:
        raise Problem(f"{label}.verifier_id must differ from the builder identity")
    ci = expect_object(obj["ci"], f"{label}.ci")
    expect_keys(ci, {"workflow", "issuing_app_id", "run_id", "run_attempt", "jobs"}, f"{label}.ci")
    validate_workflow_shape(ci["workflow"], f"{label}.ci.workflow")
    positive_int(ci["issuing_app_id"], f"{label}.ci.issuing_app_id")
    positive_int(ci["run_id"], f"{label}.ci.run_id")
    positive_int(ci["run_attempt"], f"{label}.ci.run_attempt")
    jobs = ci["jobs"]
    if not isinstance(jobs, list) or not jobs:
        raise Problem(f"{label}.ci.jobs must be a non-empty list")
    seen_job_ids: set[int] = set()
    seen_jobs: set[tuple[str, str]] = set()
    for index, job in enumerate(jobs):
        item = expect_object(job, f"{label}.ci.jobs[{index}]")
        expect_keys(item, {"id", "name", "category"}, f"{label}.ci.jobs[{index}]")
        job_id = positive_int(item["id"], f"{label}.ci.jobs[{index}].id")
        if job_id in seen_job_ids:
            raise Problem(f"{label}.ci.jobs lists id {job_id} twice")
        seen_job_ids.add(job_id)
        name = text_value(item["name"], f"{label}.ci.jobs[{index}].name", maximum=200)
        category = text_value(item["category"], f"{label}.ci.jobs[{index}].category", maximum=200)
        key = (name, category)
        if key in seen_jobs:
            raise Problem(f"{label}.ci.jobs lists {key!r} twice")
        seen_jobs.add(key)
    installed_test = expect_object(obj["installed_test"], f"{label}.installed_test")
    expect_keys(installed_test, {"run_id", "attempt"}, f"{label}.installed_test")
    positive_int(installed_test["run_id"], f"{label}.installed_test.run_id")
    positive_int(installed_test["attempt"], f"{label}.installed_test.attempt")
    if not isinstance(obj["candidate_digest"], str) or DIGEST_RE.fullmatch(obj["candidate_digest"]) is None:
        raise Problem(f"{label}.candidate_digest must be sha256:<64 hex>")
    validate_lock_metadata(obj["upstream_lock"], f"{label}.upstream_lock")
    hex64_value(obj["policy_sha256"], f"{label}.policy_sha256")
    if obj["inventory_sha256"] is not None:
        hex64_value(obj["inventory_sha256"], f"{label}.inventory_sha256")
    signing = expect_object(obj["signing"], f"{label}.signing")
    expect_keys(signing, {"disposition", "exception_sha256"}, f"{label}.signing")
    disposition = signing["disposition"]
    if disposition not in ("minisign", "exception"):
        raise Problem(f"{label}.signing.disposition must be minisign or exception")
    if disposition == "minisign":
        if signing["exception_sha256"] is not None:
            raise Problem(f"{label}.signing.exception_sha256 must be null for minisign signing")
    else:
        if signing["exception_sha256"] is None:
            raise Problem(f"{label}.signing.exception_sha256 is required for an exception")
        hex64_value(signing["exception_sha256"], f"{label}.signing.exception_sha256")
    return obj


def load_expectations(path: Path | str) -> tuple[dict, str]:
    obj, raw = load_json(path, "expectations")
    expectations = validate_expectations_obj(obj)
    return expectations, sha256_hex(raw)


def find_verifier(policy: dict, verifier_id: str) -> dict:
    for entry in policy["allowed_verifiers"]:
        if entry["id"] == verifier_id:
            return entry
    raise Problem(f"verifier {verifier_id!r} is not allowed by the policy")


def find_ci_authority(policy: dict, authority_id: str) -> dict:
    for entry in policy["allowed_ci_authorities"]:
        if entry["id"] == authority_id:
            return entry
    raise Problem(f"CI authority {authority_id!r} is not allowed by the policy")


def find_adapter(policy: dict, adapter_id: str) -> dict:
    for entry in policy["allowed_isolated_adapters"]:
        if entry["id"] == adapter_id:
            return entry
    raise Problem(f"isolated adapter {adapter_id!r} is not allowed by the policy")


def trusted_issuer_ids(policy: dict) -> set[str]:
    return {
        entry["id"]
        for group in (
            policy["allowed_ci_authorities"],
            policy["allowed_isolated_adapters"],
            policy["allowed_verifiers"],
        )
        for entry in group
    }


def find_release_key(policy: dict, public_key: str) -> dict:
    for entry in policy["signing"]["allowed_public_keys"]:
        if entry["public_key"] == public_key:
            return entry
    raise Problem("the signing public key is not trusted by the policy")


def check_policy_candidate(policy: dict, candidate: dict) -> None:
    if policy["repository"] != candidate["repository"]:
        raise Problem("candidate repository does not match the policy")
    if policy["profile"] != candidate["profile"]:
        raise Problem("candidate profile does not match the policy")
    if candidate["workflow"] not in policy["allowed_build_workflows"]:
        raise Problem("candidate build workflow is not allowed by the policy")
    if policy["require_dependency_lock"] and candidate["upstream_lock"] is None:
        raise Problem("policy requires an upstream dependency lock")


def check_expectations_candidate(expectations: dict, candidate: dict) -> None:
    for field in ("repository", "repository_id", "tag", "version", "commit", "profile", "workflow", "builder"):
        if expectations[field] != candidate[field]:
            raise Problem(f"candidate {field} does not match the independent expectations")
    if candidate["candidate_digest"] != expectations["candidate_digest"]:
        raise Problem("candidate digest does not match the independent expectations")
    if candidate["upstream_lock"] != expectations["upstream_lock"]:
        raise Problem("candidate upstream lock does not match the independent expectations")


def check_expectations_policy(expectations: dict, policy: dict, policy_sha256: str) -> None:
    if expectations["policy_sha256"] != policy_sha256:
        raise Problem("policy digest does not match the independent expectations")
    if expectations["repository"] != policy["repository"]:
        raise Problem("expectations repository does not match the policy")
    if expectations["profile"] != policy["profile"]:
        raise Problem("expectations profile does not match the policy")
    if expectations["workflow"] not in policy["allowed_build_workflows"]:
        raise Problem("expectations build workflow is not allowed by the policy")
    if expectations["ci"]["workflow"] not in policy["allowed_ci_workflows"]:
        raise Problem("expectations CI workflow is not allowed by the policy")
    find_verifier(policy, expectations["verifier_id"])


def validate_sbom_file(root: Path, fields: dict) -> None:
    sbom = fields.get("sbom")
    if sbom is None:
        return
    document, _ = load_json(root / sbom["file"], f"SBOM {sbom['file']}")
    protocol.validate_cyclonedx(document, expected_dependencies=fields.get("dependencies", []))


def release_fields(fields: dict) -> dict:
    return {
        "repository": fields["repository"],
        "tag": fields["tag"],
        "version": fields["version"],
        "commit": fields["commit"],
        "profile": fields["profile"],
        "workflow": fields["workflow"],
        "version_source": fields["version_source"],
        "build": fields["build"],
        "notes": fields["notes"],
        "targets": fields["targets"],
        "files": fields["files"],
        "images": fields["images"],
        "dependencies": fields["dependencies"],
        "sbom": fields["sbom"],
        "pack_digest": fields["pack_digest"],
    }


def placeholder_checks(profile: str, repository: str) -> list[dict]:
    if not HAS_CHECK_CATEGORIES:
        return [dict(PLACEHOLDER_CHECK_BASE)]
    categories = list(protocol.PROFILE_POLICIES[profile].get("required_checks", []))
    special = getattr(protocol, "SPECIAL_REPOSITORY_REQUIREMENTS", {}).get(repository)
    if special:
        categories.extend(special.get("required_checks", ()))
    if not categories:
        categories = ["ci"]
    return [
        {
            "name": f"candidate-stage-{index}",
            "issuer": "candidate-stage",
            "category": category,
            "conclusion": "success",
            "run_id": 1,
            "attempt": 1,
        }
        for index, category in enumerate(dict.fromkeys(categories), start=1)
    ]


def validate_release_fields(
    fields: dict,
    *,
    inventory: dict | None = None,
    as_of: date | None = None,
    checks: list[dict] | None = None,
    signing: dict | None = None,
) -> dict:
    manifest = {
        "schema": "release.v1",
        **release_fields(fields),
        "channel": "beta",
        "signing": signing if signing is not None else {"disposition": "minisign", "exception": None},
        "checks": checks if checks is not None else placeholder_checks(fields["profile"], fields["repository"]),
    }
    return protocol.validate_release(manifest, inventory=inventory, as_of=as_of)


def candidate_digest(record: dict) -> str:
    content = dict(record)
    content.pop("candidate_digest", None)
    return canonical_digest(content)


def validate_candidate_obj(obj) -> dict:
    label = "candidate.json"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "channel",
        "repository",
        "repository_id",
        "tag",
        "version",
        "commit",
        "profile",
        "workflow",
        "version_source",
        "build",
        "builder",
        "notes",
        "targets",
        "files",
        "images",
        "dependencies",
        "sbom",
        "pack_digest",
        "upstream_lock",
        "candidate_digest",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_CANDIDATE:
        raise Problem(f"{label}.schema must be {SCHEMA_CANDIDATE}")
    if obj["channel"] != "beta":
        raise Problem(f"{label}.channel must be beta")
    positive_int(obj["repository_id"], f"{label}.repository_id")
    validate_builder(obj["builder"], f"{label}.builder")
    files = obj["files"]
    if isinstance(files, list) and all(isinstance(entry, dict) and isinstance(entry.get("name"), str) for entry in files):
        names = [entry["name"] for entry in files]
        if names != sorted(names):
            raise Problem(f"{label}.files must be sorted by name")
    validate_lock_metadata(obj["upstream_lock"], f"{label}.upstream_lock")
    digest = obj["candidate_digest"]
    if not isinstance(digest, str) or DIGEST_RE.fullmatch(digest) is None:
        raise Problem(f"{label}.candidate_digest must be sha256:<64 hex>")
    if candidate_digest(obj) != digest:
        raise Problem(f"{label}.candidate_digest does not match the candidate record")
    validate_release_fields(obj)
    return obj


def validate_metadata_obj(obj, payload_names: set[str]) -> dict:
    label = "candidate metadata"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "version_source",
        "toolchain",
        "notes",
        "targets",
        "files",
        "images",
        "dependencies",
        "sbom",
        "pack_digest",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_METADATA:
        raise Problem(f"{label}.schema must be {SCHEMA_METADATA}")
    mapping = obj["files"]
    if not isinstance(mapping, dict):
        raise Problem(f"{label}.files must be an object mapping bare file names to role and target")
    mapped_names = set(mapping)
    if mapped_names != payload_names:
        missing = sorted(payload_names - mapped_names)
        extra = sorted(mapped_names - payload_names)
        if missing:
            raise Problem(f"{label}.files does not describe payload files: {', '.join(missing)}")
        if extra:
            raise Problem(f"{label}.files names files absent from the payload: {', '.join(extra)}")
    for name, entry in mapping.items():
        safe_name(name, f"{label}.files key", protocol.FORBIDDEN_RELEASE_NAMES + protocol.FORBIDDEN_BUNDLE_NAMES)
        item = expect_object(entry, f"{label}.files[{name!r}]")
        expect_keys(item, {"role", "target"}, f"{label}.files[{name!r}]")
        if not isinstance(item["role"], str) or not isinstance(item["target"], str):
            raise Problem(f"{label}.files[{name!r}] role and target must be strings")
    return obj


def load_candidate(directory: Path | str) -> tuple[dict, str, dict[str, dict]]:
    root = check_path(directory, "candidate directory")
    if not root.is_dir():
        raise Problem("candidate directory is not a directory")
    obj, raw = load_json(root / "candidate.json", "candidate.json")
    candidate = validate_candidate_obj(obj)
    actual = scan_directory(root, "candidate directory")
    expected_names = {"candidate.json"} | {entry["name"] for entry in candidate["files"]}
    if candidate["upstream_lock"] is not None:
        expected_names.add("dependency-lock.json")
    actual_names = set(actual)
    missing = sorted(expected_names - actual_names)
    extra = sorted(actual_names - expected_names)
    if missing:
        raise Problem(f"candidate directory is missing {', '.join(missing)}")
    if extra:
        raise Problem(f"candidate directory has unlisted file {', '.join(extra)}")
    for entry in candidate["files"]:
        present = actual[entry["name"]]
        if present["bytes"] != entry["bytes"] or present["sha256"] != entry["sha256"]:
            raise Problem(f"candidate payload {entry['name']} does not match candidate.json")
    lock = candidate["upstream_lock"]
    if lock is not None:
        present = actual["dependency-lock.json"]
        if present["bytes"] != lock["bytes"] or present["sha256"] != lock["sha256"]:
            raise Problem("candidate dependency-lock.json does not match the recorded upstream lock")
        document, _ = load_json(root / "dependency-lock.json", "dependency lock")
        protocol.validate_staged_dependency(document)
    validate_sbom_file(root, candidate)
    return candidate, sha256_hex(raw), actual


def require_current_lock(path: str, expectations: dict, candidate: dict, policy: dict) -> None:
    expected = expectations["upstream_lock"]
    if expected is None:
        if path:
            raise Problem("expectations carry no upstream lock; refusing a substituted lock file")
        if policy["require_dependency_lock"]:
            raise Problem("policy requires an upstream dependency lock")
        return
    if not path:
        raise Problem("the current upstream dependency lock file is required")
    lock_path = check_path(path, "dependency lock")
    lock_bytes, _ = read_bytes_nofollow(lock_path, "dependency lock")
    if len(lock_bytes) != expected["bytes"] or sha256_hex(lock_bytes) != expected["sha256"]:
        raise Problem("the current dependency lock differs from the independent expectations")
    lock_document, _ = load_json(lock_path, "dependency lock")
    protocol.validate_staged_dependency(lock_document)
    if candidate["upstream_lock"] != expected:
        raise Problem("the candidate upstream lock differs from the independent expectations")


def canonical_sums_bytes(work: Path, names: list[str]) -> bytes:
    ordered = sorted(names)
    if len(set(ordered)) != len(ordered):
        raise Problem("SHA256SUMS names must be unique")
    return "".join(f"{digest_regular_nofollow(work / name, name)['sha256']}  {name}\n" for name in ordered).encode("utf-8")


def validate_canonical_sums(sums_bytes: bytes, actual: dict[str, dict]) -> None:
    if b"\r" in sums_bytes:
        raise Problem("SHA256SUMS must use LF line endings only")
    if not sums_bytes.endswith(b"\n"):
        raise Problem("SHA256SUMS must end with a final newline")
    try:
        text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Problem("SHA256SUMS is not UTF-8") from error
    lines = text.split("\n")[:-1]
    if not lines or any(not line for line in lines):
        raise Problem("SHA256SUMS must not be empty or contain blank lines")
    listed: list[str] = []
    expected: dict[str, str] = {}
    for line_number, line in enumerate(lines, start=1):
        match = SUM_LINE_RE.fullmatch(line)
        if match is None:
            raise Problem(f"SHA256SUMS line {line_number} is not a safe bare-name checksum line")
        digest, name = match.group(1), match.group(2)
        if name in expected:
            raise Problem(f"SHA256SUMS lists {name} twice")
        expected[name] = digest
        listed.append(name)
    if listed != sorted(listed):
        raise Problem("SHA256SUMS must be in exact canonical sorted name order")
    for name, digest in expected.items():
        if name not in actual:
            raise Problem(f"SHA256SUMS lists missing file {name}")
        if actual[name]["sha256"] != digest:
            raise Problem(f"SHA256SUMS digest mismatch for {name}")


def build_release_checks(
    checks: list[dict],
    ci_authority_id: str,
    ci_run_id: int,
    ci_attempt: int,
    adapter_id: str,
    adapter_run_id: int,
    adapter_attempt: int,
) -> list[dict]:
    result = []
    for item in checks:
        if item["source"] == "ci":
            issuer = ci_authority_id
            run_id = ci_run_id
            attempt = ci_attempt
        else:
            issuer = adapter_id
            run_id = adapter_run_id
            attempt = adapter_attempt
        entry = {
            "name": item["name"],
            "issuer": issuer,
            "conclusion": item["conclusion"],
            "run_id": run_id,
            "attempt": attempt,
        }
        if HAS_CHECK_CATEGORIES:
            entry["category"] = item["category"]
        result.append(entry)
    result.sort(key=lambda item: (item["name"], item["issuer"], item.get("category", "")))
    return result


def check_required_sources(policy: dict, observation_checks: list[dict]) -> None:
    for required in policy["required_checks"]:
        source = "ci" if required["category"] == "ci" else "installed"
        matched = any(
            item["name"] == required["name"]
            and item["category"] == required["category"]
            and item["conclusion"] == "success"
            and item["source"] == source
            for item in observation_checks
        )
        if not matched:
            raise Problem(
                f"missing genuine {source} observation for required check {required['name']!r} category {required['category']!r}"
            )


def combined_observation_checks(ci_receipt: dict, installed_evidence: dict) -> list[dict]:
    checks = []
    for job in ci_receipt["jobs"]:
        checks.append(
            {
                "name": job["name"],
                "category": job["category"],
                "conclusion": job["conclusion"],
                "source": "ci",
                "exit_code": None,
                "reviewed": True,
            }
        )
    for check in installed_evidence["checks"]:
        checks.append(
            {
                "name": check["name"],
                "category": check["category"],
                "conclusion": check["conclusion"],
                "source": "installed",
                "exit_code": check["exit_code"],
                "reviewed": check["reviewed"],
            }
        )
    checks.sort(key=lambda item: (item["name"], item["category"], item["source"]))
    return checks


def bind_ci_receipt(receipt: dict, policy: dict, expectations: dict, candidate: dict) -> dict:
    authority = find_ci_authority(policy, receipt["authority"]["id"])
    if receipt["event"] != policy["ci_event"]:
        raise Problem("CI receipt event does not match the approved policy event")
    if receipt["repository"] != expectations["repository"] or receipt["repository"] != candidate["repository"]:
        raise Problem("CI receipt repository does not match the approved repository")
    if receipt["repository_id"] != expectations["repository_id"] or receipt["repository_id"] != candidate["repository_id"]:
        raise Problem("CI receipt repository id does not match the approved repository id")
    if receipt["commit"] != expectations["commit"] or receipt["commit"] != candidate["commit"]:
        raise Problem("CI receipt commit does not match the approved commit")
    ci_expected = expectations["ci"]
    if receipt["workflow"] != ci_expected["workflow"]:
        raise Problem("CI receipt workflow does not match the independently approved CI workflow")
    if receipt["issuing_app_id"] != ci_expected["issuing_app_id"]:
        raise Problem("CI receipt issuing App ID does not match the approved CI App ID")
    if receipt["run_id"] != ci_expected["run_id"] or receipt["run_attempt"] != ci_expected["run_attempt"]:
        raise Problem("CI receipt run id or attempt does not match the approved CI attempt")
    expected_jobs = {(job["id"], job["name"], job["category"]) for job in ci_expected["jobs"]}
    actual_jobs = {(job["id"], job["name"], job["category"]) for job in receipt["jobs"]}
    if actual_jobs != expected_jobs:
        raise Problem("CI receipt jobs do not match the approved exact job ids, names and categories")
    failed = [job for job in receipt["jobs"] if job["conclusion"] != "success"]
    if failed:
        raise Problem("CI receipt contains a non-successful job")
    return authority


def bind_installed_evidence(receipt: dict, policy: dict, expectations: dict, candidate: dict, manifest_sha: str, expectations_sha256: str, policy_sha256: str) -> dict:
    adapter = find_adapter(policy, receipt["producer"]["id"])
    if receipt["provenance"]["adapter"]["digest"] != adapter["adapter_digest"]:
        raise Problem("installed evidence adapter digest does not match the trusted policy adapter")
    for field in ("repository", "repository_id", "tag", "version", "commit", "profile", "workflow"):
        if receipt[field] != expectations[field] or receipt[field] != candidate[field]:
            raise Problem(f"installed evidence {field} does not match the approved candidate")
    if receipt["candidate_digest"] != candidate["candidate_digest"] or receipt["candidate_digest"] != expectations["candidate_digest"]:
        raise Problem("installed evidence candidate digest does not match the approved candidate")
    allocated = expectations["installed_test"]
    if receipt["run_id"] != allocated["run_id"] or receipt["attempt"] != allocated["attempt"]:
        raise Problem(
            "installed-test receipt run id or attempt is stale or superseded and does not match the current coordinator allocation"
        )
    if receipt["candidate_manifest_sha256"] != manifest_sha:
        raise Problem("installed evidence candidate manifest digest does not match candidate.json")
    if receipt["expectations_sha256"] != expectations_sha256:
        raise Problem("installed evidence expectations digest does not match the independent expectations")
    if receipt["policy_sha256"] != policy_sha256:
        raise Problem("installed evidence policy digest does not match the trusted policy")
    if receipt["upstream_lock"] != candidate["upstream_lock"]:
        raise Problem("installed evidence upstream lock does not match the candidate")
    failed = [check for check in receipt["checks"] if check["conclusion"] != "success"]
    if failed:
        raise Problem("installed evidence contains failed observations: " + "; ".join(f"{item['name']}: exit {item['exit_code']}" for item in failed))
    return adapter


def load_inventory_for_expectations(path: str | None, expectations: dict) -> tuple[dict | None, str | None]:
    expected_sha = expectations["inventory_sha256"]
    if expected_sha is None:
        if path:
            raise Problem("expectations carry no inventory digest; refusing a substituted inventory")
        return None, None
    if not path:
        raise Problem("expectations require an inventory file")
    inventory_obj, raw = load_json(path, "inventory")
    protocol.validate_inventory(inventory_obj)
    actual_sha = sha256_hex(raw)
    if actual_sha != expected_sha:
        raise Problem("inventory digest does not match the independent expectations")
    return inventory_obj, actual_sha


def validate_checks_shared(value, label: str) -> list[dict]:
    if not isinstance(value, list) or not value:
        raise Problem(f"{label} must be a non-empty list")
    required_keys = {"name", "issuer", "conclusion", "run_id", "attempt"}
    if HAS_CHECK_CATEGORIES:
        required_keys.add("category")
    checks = []
    for index, entry in enumerate(value):
        item = expect_object(entry, f"{label}[{index}]")
        expect_keys(item, required_keys, f"{label}[{index}]")
        text_value(item["name"], f"{label}[{index}].name", maximum=200)
        text_value(item["issuer"], f"{label}[{index}].issuer", maximum=200)
        positive_int(item["run_id"], f"{label}[{index}].run_id")
        positive_int(item["attempt"], f"{label}[{index}].attempt")
        if not isinstance(item["conclusion"], str) or item["conclusion"] not in CHECK_CONCLUSIONS:
            raise Problem(f"{label}[{index}].conclusion is not a shared check conclusion")
        cleaned = {
            "name": item["name"],
            "issuer": item["issuer"],
            "conclusion": item["conclusion"],
            "run_id": item["run_id"],
            "attempt": item["attempt"],
        }
        if HAS_CHECK_CATEGORIES:
            text_value(item["category"], f"{label}[{index}].category", maximum=200)
            if CHECK_CATEGORIES and item["category"] not in CHECK_CATEGORIES:
                raise Problem(f"{label}[{index}].category is not a shared check category")
            cleaned["category"] = item["category"]
        checks.append(cleaned)
    return checks


def validate_storage_obj(value, label: str, policy: dict | None = None) -> dict:
    obj = expect_object(value, label)
    expect_keys(obj, {"kind", "locator"}, label)
    kind = text_value(obj["kind"], f"{label}.kind", maximum=100)
    locator = text_value(obj["locator"], f"{label}.locator", maximum=2000)
    if policy is not None and kind not in policy["allowed_storage_kinds"]:
        raise Problem(f"{label}.kind {kind!r} is not an allowed trusted storage kind")
    return {"kind": kind, "locator": locator}


def validate_stored_evidence_entries(value, label: str, *, policy: dict | None = None) -> list[dict]:
    if not isinstance(value, list) or not value:
        raise Problem(f"{label} must be a non-empty list")
    entries = []
    names: set[str] = set()
    for index, entry in enumerate(value):
        item = expect_object(entry, f"{label}[{index}]")
        expect_keys(item, {"name", "bytes", "sha256", "storage"}, f"{label}[{index}]")
        name = safe_name(item["name"], f"{label}[{index}].name", protocol.FORBIDDEN_BUNDLE_NAMES)
        if name in names:
            raise Problem(f"{label} lists {name} twice")
        names.add(name)
        size = item["bytes"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise Problem(f"{label}[{index}].bytes must be a non-negative integer")
        digest = item["sha256"]
        if not isinstance(digest, str) or protocol.HEX64.fullmatch(digest) is None:
            raise Problem(f"{label}[{index}].sha256 must be 64 lowercase hex characters")
        storage = validate_storage_obj(item["storage"], f"{label}[{index}].storage", policy)
        entries.append({"name": name, "bytes": size, "sha256": digest, "storage": storage})
    if [entry["name"] for entry in entries] != sorted(entry["name"] for entry in entries):
        raise Problem(f"{label} must be sorted by name")
    return entries


def validate_tools(value, label: str) -> list[dict]:
    if not isinstance(value, list) or not value:
        raise Problem(f"{label} must be a non-empty list")
    tools = []
    seen: set[str] = set()
    for index, tool in enumerate(value):
        item = expect_object(tool, f"{label}[{index}]")
        expect_keys(item, {"name", "version"}, f"{label}[{index}]")
        name = text_value(item["name"], f"{label}[{index}].name", maximum=100)
        version = text_value(item["version"], f"{label}[{index}].version", maximum=100)
        if name in seen:
            raise Problem(f"{label} lists {name} twice")
        seen.add(name)
        tools.append({"name": name, "version": version})
    return tools


def validate_ci_receipt_obj(obj) -> dict:
    label = "ci-receipt.json"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "authority",
        "repository",
        "repository_id",
        "commit",
        "event",
        "workflow",
        "issuing_app_id",
        "run_id",
        "run_attempt",
        "read_only",
        "observed_at",
        "jobs",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_CI_RECEIPT:
        raise Problem(f"{label}.schema must be {SCHEMA_CI_RECEIPT}")
    authority = expect_object(obj["authority"], f"{label}.authority")
    expect_keys(authority, {"id"}, f"{label}.authority")
    id_value(authority["id"], f"{label}.authority.id")
    repository = obj["repository"]
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem(f"{label}.repository must be owner/name")
    positive_int(obj["repository_id"], f"{label}.repository_id")
    if not isinstance(obj["commit"], str) or protocol.HEX40.fullmatch(obj["commit"]) is None:
        raise Problem(f"{label}.commit must be a 40-character lowercase commit OID")
    text_value(obj["event"], f"{label}.event", maximum=100)
    validate_workflow_shape(obj["workflow"], f"{label}.workflow")
    positive_int(obj["issuing_app_id"], f"{label}.issuing_app_id")
    positive_int(obj["run_id"], f"{label}.run_id")
    positive_int(obj["run_attempt"], f"{label}.run_attempt")
    if obj["read_only"] is not True:
        raise Problem(f"{label}.read_only must be true for an independent read-only CI receipt")
    observed = obj["observed_at"]
    if not isinstance(observed, str) or protocol.TIMESTAMP_TEXT.fullmatch(observed) is None:
        raise Problem(f"{label}.observed_at must be a UTC timestamp")
    try:
        datetime.strptime(observed, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise Problem(f"{label}.observed_at is not a valid UTC timestamp") from error
    jobs = obj["jobs"]
    if not isinstance(jobs, list) or not jobs:
        raise Problem(f"{label}.jobs must be a non-empty list")
    seen_ids: set[int] = set()
    seen_checks: set[tuple[str, str]] = set()
    for index, entry in enumerate(jobs):
        job = expect_object(entry, f"{label}.jobs[{index}]")
        expect_keys(job, {"id", "name", "category", "conclusion"}, f"{label}.jobs[{index}]")
        job_id = positive_int(job["id"], f"{label}.jobs[{index}].id")
        if job_id in seen_ids:
            raise Problem(f"{label}.jobs lists id {job_id} twice")
        seen_ids.add(job_id)
        name = text_value(job["name"], f"{label}.jobs[{index}].name", maximum=200)
        category = text_value(job["category"], f"{label}.jobs[{index}].category", maximum=200)
        if not isinstance(job["conclusion"], str) or job["conclusion"] not in CHECK_CONCLUSIONS:
            raise Problem(f"{label}.jobs[{index}].conclusion is not a shared check conclusion")
        key = (name, category)
        if key in seen_checks:
            raise Problem(f"{label}.jobs lists {key!r} twice")
        seen_checks.add(key)
    return obj


def validate_installed_evidence_obj(obj, policy: dict) -> dict:
    label = "installed-evidence.json"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "producer",
        "provenance",
        "repository",
        "repository_id",
        "tag",
        "version",
        "commit",
        "profile",
        "workflow",
        "candidate_digest",
        "candidate_manifest_sha256",
        "expectations_sha256",
        "policy_sha256",
        "upstream_lock",
        "run_id",
        "attempt",
        "tools",
        "checks",
        "evidence",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_INSTALLED_EVIDENCE:
        raise Problem(f"{label}.schema must be {SCHEMA_INSTALLED_EVIDENCE}")
    producer = expect_object(obj["producer"], f"{label}.producer")
    expect_keys(producer, {"id"}, f"{label}.producer")
    id_value(producer["id"], f"{label}.producer.id")
    provenance = expect_object(obj["provenance"], f"{label}.provenance")
    expect_keys(provenance, {"kind", "isolated", "synthetic", "adapter"}, f"{label}.provenance")
    if provenance["kind"] != "isolated-installed-test":
        raise Problem(f"{label}.provenance.kind must be isolated-installed-test; static or synthetic fixture proofs are ineligible")
    if provenance["isolated"] is not True:
        raise Problem(f"{label}.provenance.isolated must be true")
    if provenance["synthetic"] is not False:
        raise Problem(f"{label}.provenance.synthetic must be false; synthetic fixtures cannot be promoted")
    adapter = expect_object(provenance["adapter"], f"{label}.provenance.adapter")
    expect_keys(adapter, {"id", "digest"}, f"{label}.provenance.adapter")
    adapter_id = id_value(adapter["id"], f"{label}.provenance.adapter.id")
    adapter_digest = hex64_value(adapter["digest"], f"{label}.provenance.adapter.digest")
    if producer["id"] != adapter_id:
        raise Problem(f"{label}.producer.id must match the configured isolated adapter identity")
    repository = obj["repository"]
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem(f"{label}.repository must be owner/name")
    positive_int(obj["repository_id"], f"{label}.repository_id")
    protocol.validate_tag_and_version(obj["tag"], obj["version"])
    if not isinstance(obj["commit"], str) or protocol.HEX40.fullmatch(obj["commit"]) is None:
        raise Problem(f"{label}.commit must be a 40-character lowercase commit OID")
    if obj["profile"] not in protocol.PROFILES:
        raise Problem(f"{label}.profile is not one of {', '.join(protocol.PROFILES)}")
    validate_workflow_shape(obj["workflow"], f"{label}.workflow")
    if not isinstance(obj["candidate_digest"], str) or DIGEST_RE.fullmatch(obj["candidate_digest"]) is None:
        raise Problem(f"{label}.candidate_digest must be sha256:<64 hex>")
    for field in ("candidate_manifest_sha256", "expectations_sha256", "policy_sha256"):
        hex64_value(obj[field], f"{label}.{field}")
    validate_lock_metadata(obj["upstream_lock"], f"{label}.upstream_lock")
    positive_int(obj["run_id"], f"{label}.run_id")
    positive_int(obj["attempt"], f"{label}.attempt")
    validate_tools(obj["tools"], f"{label}.tools")
    evidence = validate_stored_evidence_entries(obj["evidence"], f"{label}.evidence", policy=policy)
    evidence_names = {entry["name"] for entry in evidence}
    checks = obj["checks"]
    if not isinstance(checks, list) or not checks:
        raise Problem(f"{label}.checks must be a non-empty list")
    seen_checks: set[tuple[str, str]] = set()
    for index, entry in enumerate(checks):
        check = expect_object(entry, f"{label}.checks[{index}]")
        expect_keys(
            check,
            {"name", "category", "conclusion", "exit_code", "reviewed", "evidence_files"},
            f"{label}.checks[{index}]",
        )
        name = text_value(check["name"], f"{label}.checks[{index}].name", maximum=200)
        category = text_value(check["category"], f"{label}.checks[{index}].category", maximum=200)
        if not isinstance(check["conclusion"], str) or check["conclusion"] not in CHECK_CONCLUSIONS:
            raise Problem(f"{label}.checks[{index}].conclusion is not a shared check conclusion")
        exit_code = check["exit_code"]
        if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code < 0 or exit_code > 255:
            raise Problem(f"{label}.checks[{index}].exit_code must be an observed process exit code from 0 to 255")
        if check["reviewed"] is not True:
            raise Problem(f"{label}.checks[{index}].reviewed must be true for a reviewed installed check")
        if check["conclusion"] == "success" and exit_code != 0:
            raise Problem(f"{label}.checks[{index}]: a successful conclusion requires observed exit_code 0")
        evidence_files = check["evidence_files"]
        if not isinstance(evidence_files, list) or not evidence_files:
            raise Problem(f"{label}.checks[{index}].evidence_files must be a non-empty list")
        seen_files: set[str] = set()
        for file_index, file_name in enumerate(evidence_files):
            safe = safe_name(file_name, f"{label}.checks[{index}].evidence_files[{file_index}]", protocol.FORBIDDEN_BUNDLE_NAMES)
            if safe in seen_files:
                raise Problem(f"{label}.checks[{index}].evidence_files lists {safe} twice")
            if safe not in evidence_names:
                raise Problem(f"{label}.checks[{index}].evidence_files names unknown evidence {safe}")
            seen_files.add(safe)
        key = (name, category)
        if key in seen_checks:
            raise Problem(f"{label}.checks lists {key!r} twice")
        seen_checks.add(key)
    adapter_entry = find_adapter(policy, adapter_id)
    if adapter_entry["adapter_digest"] != adapter_digest:
        raise Problem(f"{label}.provenance.adapter.digest does not match the trusted policy adapter digest")
    return obj


def validate_observations_obj(obj) -> dict:
    label = "observations.json"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "repository",
        "repository_id",
        "tag",
        "version",
        "commit",
        "profile",
        "workflow",
        "builder",
        "verifier",
        "candidate_digest",
        "candidate_manifest_sha256",
        "expectations_sha256",
        "policy_sha256",
        "upstream_lock",
        "run_id",
        "attempt",
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "installed_evidence_sha256",
        "installed_evidence_signature_sha256",
        "tools",
        "checks",
        "evidence",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_OBSERVATIONS:
        raise Problem(f"{label}.schema must be {SCHEMA_OBSERVATIONS}")
    repository = obj["repository"]
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem(f"{label}.repository must be owner/name")
    positive_int(obj["repository_id"], f"{label}.repository_id")
    protocol.validate_tag_and_version(obj["tag"], obj["version"])
    if not isinstance(obj["commit"], str) or protocol.HEX40.fullmatch(obj["commit"]) is None:
        raise Problem(f"{label}.commit must be a 40-character lowercase commit OID")
    if obj["profile"] not in protocol.PROFILES:
        raise Problem(f"{label}.profile is not one of {', '.join(protocol.PROFILES)}")
    validate_workflow_shape(obj["workflow"], f"{label}.workflow")
    validate_builder(obj["builder"], f"{label}.builder")
    verifier = expect_object(obj["verifier"], f"{label}.verifier")
    expect_keys(verifier, {"id"}, f"{label}.verifier")
    id_value(verifier["id"], f"{label}.verifier.id")
    if obj["verifier"]["id"] == obj["builder"]["id"]:
        raise Problem("the verifier identity must differ from the builder identity")
    if not isinstance(obj["candidate_digest"], str) or DIGEST_RE.fullmatch(obj["candidate_digest"]) is None:
        raise Problem(f"{label}.candidate_digest must be sha256:<64 hex>")
    for field in (
        "candidate_manifest_sha256",
        "expectations_sha256",
        "policy_sha256",
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "installed_evidence_sha256",
        "installed_evidence_signature_sha256",
    ):
        hex64_value(obj[field], f"{label}.{field}")
    validate_lock_metadata(obj["upstream_lock"], f"{label}.upstream_lock")
    positive_int(obj["run_id"], f"{label}.run_id")
    positive_int(obj["attempt"], f"{label}.attempt")
    validate_tools(obj["tools"], f"{label}.tools")
    validate_stored_evidence_entries(obj["evidence"], f"{label}.evidence")
    checks = obj["checks"]
    if not isinstance(checks, list) or not checks:
        raise Problem(f"{label}.checks must be a non-empty list")
    seen_checks: set[tuple[str, str, str]] = set()
    for index, entry in enumerate(checks):
        check = expect_object(entry, f"{label}.checks[{index}]")
        expect_keys(
            check,
            {"name", "category", "conclusion", "source", "exit_code", "reviewed"},
            f"{label}.checks[{index}]",
        )
        name = text_value(check["name"], f"{label}.checks[{index}].name", maximum=200)
        category = text_value(check["category"], f"{label}.checks[{index}].category", maximum=200)
        if not isinstance(check["conclusion"], str) or check["conclusion"] not in CHECK_CONCLUSIONS:
            raise Problem(f"{label}.checks[{index}].conclusion is not a shared check conclusion")
        source = check["source"]
        if source not in ("ci", "installed"):
            raise Problem(f"{label}.checks[{index}].source must be ci or installed")
        exit_code = check["exit_code"]
        if source == "ci":
            if exit_code is not None:
                raise Problem(f"{label}.checks[{index}].exit_code must be null for CI receipt observations")
        else:
            if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code < 0 or exit_code > 255:
                raise Problem(f"{label}.checks[{index}].exit_code must be an observed process exit code from 0 to 255")
            if check["conclusion"] == "success" and exit_code != 0:
                raise Problem(f"{label}.checks[{index}]: a successful installed check requires exit_code 0")
        if check["reviewed"] is not True:
            raise Problem(f"{label}.checks[{index}].reviewed must be true")
        key = (name, category, source)
        if key in seen_checks:
            raise Problem(f"{label}.checks lists {key!r} twice")
        seen_checks.add(key)
    return obj


def validate_verification_obj(obj) -> dict:
    label = "verification.json"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "repository",
        "repository_id",
        "tag",
        "version",
        "commit",
        "profile",
        "workflow",
        "builder",
        "candidate_digest",
        "candidate_manifest_sha256",
        "expectations_sha256",
        "policy_sha256",
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "installed_evidence_sha256",
        "installed_evidence_signature_sha256",
        "observations_sha256",
        "observations_signature_sha256",
        "verifier",
        "run_id",
        "attempt",
        "checks",
        "evidence",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_VERIFICATION:
        raise Problem(f"{label}.schema must be {SCHEMA_VERIFICATION}")
    repository = obj["repository"]
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem(f"{label}.repository must be owner/name")
    positive_int(obj["repository_id"], f"{label}.repository_id")
    protocol.validate_tag_and_version(obj["tag"], obj["version"])
    if not isinstance(obj["commit"], str) or protocol.HEX40.fullmatch(obj["commit"]) is None:
        raise Problem(f"{label}.commit must be a 40-character lowercase commit OID")
    if obj["profile"] not in protocol.PROFILES:
        raise Problem(f"{label}.profile is not one of {', '.join(protocol.PROFILES)}")
    validate_workflow_shape(obj["workflow"], f"{label}.workflow")
    validate_builder(obj["builder"], f"{label}.builder")
    if not isinstance(obj["candidate_digest"], str) or DIGEST_RE.fullmatch(obj["candidate_digest"]) is None:
        raise Problem(f"{label}.candidate_digest must be sha256:<64 hex>")
    for field in (
        "candidate_manifest_sha256",
        "expectations_sha256",
        "policy_sha256",
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "installed_evidence_sha256",
        "installed_evidence_signature_sha256",
        "observations_sha256",
        "observations_signature_sha256",
    ):
        hex64_value(obj[field], f"{label}.{field}")
    verifier = expect_object(obj["verifier"], f"{label}.verifier")
    expect_keys(verifier, {"id"}, f"{label}.verifier")
    id_value(verifier["id"], f"{label}.verifier.id")
    positive_int(obj["run_id"], f"{label}.run_id")
    positive_int(obj["attempt"], f"{label}.attempt")
    validate_checks_shared(obj["checks"], f"{label}.checks")
    validate_stored_evidence_entries(obj["evidence"], f"{label}.evidence")
    return obj


def validate_external_seal_obj(obj) -> dict:
    label = "seal record"
    obj = expect_object(obj, label)
    keys = {
        "schema",
        "expectations_sha256",
        "expected",
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "installed_evidence_sha256",
        "installed_evidence_signature_sha256",
        "observations_sha256",
        "observations_signature_sha256",
        "verification_sha256",
        "verification_signature_sha256",
        "evidence_digest",
        "candidate_manifest_sha256",
        "policy_sha256",
        "inventory_sha256",
        "exception_sha256",
        "sealed_bundle",
        "bundle_digest",
    }
    expect_keys(obj, keys, label)
    if obj["schema"] != SCHEMA_SEAL:
        raise Problem(f"{label}.schema must be {SCHEMA_SEAL}")
    hex64_value(obj["expectations_sha256"], f"{label}.expectations_sha256")
    validate_expectations_obj(obj["expected"])
    for field in (
        "ci_receipt_sha256",
        "ci_receipt_signature_sha256",
        "installed_evidence_sha256",
        "installed_evidence_signature_sha256",
        "observations_sha256",
        "observations_signature_sha256",
        "verification_sha256",
        "verification_signature_sha256",
        "evidence_digest",
        "candidate_manifest_sha256",
        "policy_sha256",
    ):
        hex64_value(obj[field], f"{label}.{field}")
    if obj["inventory_sha256"] is not None:
        hex64_value(obj["inventory_sha256"], f"{label}.inventory_sha256")
    if obj["exception_sha256"] is not None:
        hex64_value(obj["exception_sha256"], f"{label}.exception_sha256")
    hex64_value(obj["bundle_digest"], f"{label}.bundle_digest")
    return obj


def minisign_binary() -> str:
    binary = os.environ.get("MINISIGN") or shutil.which("minisign")
    if not binary:
        raise Problem("minisign is not installed on PATH")
    return binary


def check_regular_file(path: Path, label: str) -> Path:
    raw = check_path(path, label)
    info = os.lstat(raw)
    if not stat.S_ISREG(info.st_mode):
        raise Problem(f"{label} is not a regular file")
    return raw


def minisign_sign(message: Path, key_file: Path, signature: Path, trusted_comment: str) -> None:
    check_regular_file(key_file, "minisign secret key file")
    raw_message = check_regular_file(message, "signed file")
    check_path(signature, "minisign signature", allow_missing_leaf=True)
    if os.path.lexists(signature):
        raise Problem(f"refusing to overwrite signature {signature.name}")
    result = subprocess.run(
        [minisign_binary(), "-S", "-s", str(key_file), "-m", str(raw_message), "-x", str(signature), "-t", trusted_comment],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise Problem(f"minisign signing failed: {detail}")
    check_regular_file(signature, "minisign signature")


def minisign_verify_with(message: Path, signature: Path, public_key: str, trusted_comment: str) -> bool:
    raw_message = check_regular_file(message, "signed file")
    raw_signature = check_regular_file(signature, "minisign signature")
    if not isinstance(public_key, str) or PUBLIC_KEY_RE.fullmatch(public_key) is None:
        raise Problem("the minisign public key is malformed")
    signature_bytes, _ = read_bytes_nofollow(raw_signature, "minisign signature")
    try:
        lines = signature_bytes.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise Problem("the minisign signature is not UTF-8") from error
    if len(lines) != 4 or not lines[0].startswith("untrusted comment: "):
        raise Problem("the minisign signature does not have the standard format")
    if lines[2] != f"trusted comment: {trusted_comment}":
        raise Problem("the minisign signature trusted comment does not match")
    result = subprocess.run(
        [minisign_binary(), "-V", "-q", "-P", public_key, "-m", str(raw_message), "-x", str(raw_signature)],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


def minisign_verify(message: Path, signature: Path, public_key: str, trusted_comment: str, detail: str) -> None:
    if not minisign_verify_with(message, signature, public_key, trusted_comment):
        raise Problem(detail)


def create_candidate(args: argparse.Namespace) -> str:
    payload_dir = check_path(args.payload_dir, "payload directory")
    out_dir = require_new_path(args.out, "candidate output directory")
    repository = args.repository
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        raise Problem("--repository must be owner/name")
    repository_id = parse_cli_int(str(args.repository_id), "--repository-id")
    protocol.validate_tag_and_version(args.tag, args.version)
    if not isinstance(args.commit, str) or protocol.HEX40.fullmatch(args.commit) is None:
        raise Problem("--commit must be a 40-character lowercase commit OID")
    if args.profile not in protocol.PROFILES:
        raise Problem(f"--profile must be one of {', '.join(protocol.PROFILES)}")
    workflow = parse_workflow_ref(args.workflow_ref, args.workflow_sha)
    builder = validate_builder({"id": args.builder_id}, "builder")
    run_id = parse_cli_int(str(args.run_id), "--run-id")
    attempt = parse_cli_int(str(args.run_attempt), "--run-attempt")
    payload_files = scan_directory(payload_dir, "payload directory")
    if not payload_files:
        raise Problem("payload directory contains no files")
    metadata_obj, _ = load_json(args.metadata, "candidate metadata")
    metadata = validate_metadata_obj(metadata_obj, set(payload_files))
    files = []
    for name in sorted(payload_files):
        mapping = metadata["files"][name]
        entry = payload_files[name]
        files.append(
            {
                "name": name,
                "bytes": entry["bytes"],
                "sha256": entry["sha256"],
                "role": mapping["role"],
                "target": mapping["target"],
            }
        )
    upstream_lock = None
    lock_bytes = None
    if args.dependency_lock:
        lock_path = check_path(args.dependency_lock, "dependency lock")
        lock_bytes, _ = read_bytes_nofollow(lock_path, "dependency lock")
        if not lock_bytes:
            raise Problem("dependency lock is empty")
        lock_document, _ = load_json(lock_path, "dependency lock")
        protocol.validate_staged_dependency(lock_document)
        upstream_lock = {
            "name": safe_name(lock_path.name, "dependency lock name", protocol.FORBIDDEN_RELEASE_NAMES),
            "bytes": len(lock_bytes),
            "sha256": sha256_hex(lock_bytes),
        }
    record = {
        "schema": SCHEMA_CANDIDATE,
        "channel": "beta",
        "repository": repository,
        "repository_id": repository_id,
        "tag": args.tag,
        "version": args.version,
        "commit": args.commit,
        "profile": args.profile,
        "workflow": workflow,
        "version_source": metadata["version_source"],
        "build": {
            "toolchain": metadata["toolchain"],
            "provenance": {"run_id": run_id, "attempt": attempt},
        },
        "builder": builder,
        "notes": metadata["notes"],
        "targets": metadata["targets"],
        "files": files,
        "images": metadata["images"],
        "dependencies": metadata["dependencies"],
        "sbom": metadata["sbom"],
        "pack_digest": metadata["pack_digest"],
        "upstream_lock": upstream_lock,
    }
    record["candidate_digest"] = candidate_digest(record)
    validate_candidate_obj(record)
    validate_sbom_file(payload_dir, record)
    work = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}.tmp-", dir=out_dir.parent))
    try:
        for entry in files:
            copied = copy_regular_nofollow(payload_dir / entry["name"], work / entry["name"], f"payload {entry['name']}")
            if copied["bytes"] != entry["bytes"] or copied["sha256"] != entry["sha256"]:
                raise Problem(f"candidate copy of {entry['name']} changed while staging")
        if upstream_lock is not None:
            write_regular_nofollow(work / "dependency-lock.json", lock_bytes, "dependency-lock.json")
        write_regular_nofollow(work / "candidate.json", write_json_bytes(record), "candidate.json")
        staged_candidate, _, _ = load_candidate(work)
        if staged_candidate["candidate_digest"] != record["candidate_digest"]:
            raise Problem("staged candidate digest changed")
        publish_directory_atomically(work, out_dir, "candidate output directory")
        work = None
    finally:
        if work is not None and work.exists():
            shutil.rmtree(work)
    return record["candidate_digest"]


def scan_evidence_directory(directory: Path | str, expected_entries: list[dict], policy: dict) -> tuple[dict[str, dict], str]:
    root = check_path(directory, "evidence directory")
    if not root.is_dir():
        raise Problem("evidence directory is not a directory")
    actual = scan_tree_regular(root, "evidence directory")
    expected = {entry["name"]: entry for entry in expected_entries}
    if not expected:
        raise Problem("installed evidence names no actual evidence files")
    if set(actual) != set(expected):
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        raise Problem(f"evidence directory does not match the signed receipt (missing={missing!r}, extra={extra!r})")
    for name, entry in expected.items():
        present = actual[name]
        if present["bytes"] != entry["bytes"] or present["sha256"] != entry["sha256"]:
            raise Problem(f"evidence file {name} does not match the signed receipt byte length and SHA-256")
    digest_entries = [
        {"name": name, "bytes": actual[name]["bytes"], "sha256": actual[name]["sha256"]}
        for name in sorted(expected)
    ]
    return actual, protocol.bundle_digest(digest_entries)


def create_verification(args: argparse.Namespace) -> str:
    policy, policy_sha256 = load_policy(args.policy)
    expectations, expectations_sha256 = load_expectations(args.expectations)
    check_expectations_policy(expectations, policy, policy_sha256)
    candidate, manifest_sha, _ = load_candidate(args.candidate_dir)
    check_policy_candidate(policy, candidate)
    check_expectations_candidate(expectations, candidate)
    require_current_lock(args.dependency_lock or "", expectations, candidate, policy)
    verifier_id = expectations["verifier_id"]
    verifier = find_verifier(policy, verifier_id)
    if verifier_id == candidate["builder"]["id"]:
        raise Problem("the verifier identity must differ from the builder identity")
    run_id = parse_cli_int(str(args.run_id), "--run-id")
    attempt = parse_cli_int(str(args.run_attempt), "--run-attempt")
    inventory, _ = load_inventory_for_expectations(args.inventory or None, expectations)

    ci_path = check_path(args.ci_receipt, "CI receipt")
    ci_obj, ci_raw = load_json(ci_path, "ci-receipt.json")
    ci_receipt = validate_ci_receipt_obj(ci_obj)
    ci_sig_path = Path(str(ci_path) + ".minisig")
    ci_sig_raw, _ = read_bytes_nofollow(ci_sig_path, "CI receipt signature")
    ci_authority = bind_ci_receipt(ci_receipt, policy, expectations, candidate)
    minisign_verify(
        ci_path,
        ci_sig_path,
        ci_authority["public_key"],
        f"ci {expectations['commit']}",
        "CI receipt signature is not valid for the trusted CI authority",
    )

    installed_path = check_path(args.installed_evidence, "installed evidence")
    installed_obj, installed_raw = load_json(installed_path, "installed-evidence.json")
    installed = validate_installed_evidence_obj(installed_obj, policy)
    installed_sig_path = Path(str(installed_path) + ".minisig")
    installed_sig_raw, _ = read_bytes_nofollow(installed_sig_path, "installed evidence signature")
    adapter = bind_installed_evidence(
        installed, policy, expectations, candidate, manifest_sha, expectations_sha256, policy_sha256
    )
    minisign_verify(
        installed_path,
        installed_sig_path,
        adapter["public_key"],
        f"installed {expectations['candidate_digest']}",
        "installed evidence signature is not valid for the trusted isolated adapter",
    )
    evidence_entries = installed["evidence"]
    _actual_evidence, evidence_digest = scan_evidence_directory(args.evidence_dir, evidence_entries, policy)

    observation_checks = combined_observation_checks(ci_receipt, installed)
    check_required_sources(policy, observation_checks)
    release_checks = build_release_checks(
        observation_checks,
        ci_authority["id"],
        ci_receipt["run_id"],
        ci_receipt["run_attempt"],
        adapter["id"],
        installed["run_id"],
        installed["attempt"],
    )
    validate_release_fields(candidate, inventory=inventory, checks=release_checks)
    ci_sha = sha256_hex(ci_raw)
    ci_sig_sha = sha256_hex(ci_sig_raw)
    installed_sha = sha256_hex(installed_raw)
    installed_sig_sha = sha256_hex(installed_sig_raw)
    observations = {
        "schema": SCHEMA_OBSERVATIONS,
        "repository": candidate["repository"],
        "repository_id": candidate["repository_id"],
        "tag": candidate["tag"],
        "version": candidate["version"],
        "commit": candidate["commit"],
        "profile": candidate["profile"],
        "workflow": candidate["workflow"],
        "builder": candidate["builder"],
        "verifier": {"id": verifier_id},
        "candidate_digest": candidate["candidate_digest"],
        "candidate_manifest_sha256": manifest_sha,
        "expectations_sha256": expectations_sha256,
        "policy_sha256": policy_sha256,
        "upstream_lock": candidate["upstream_lock"],
        "run_id": run_id,
        "attempt": attempt,
        "ci_receipt_sha256": ci_sha,
        "ci_receipt_signature_sha256": ci_sig_sha,
        "installed_evidence_sha256": installed_sha,
        "installed_evidence_signature_sha256": installed_sig_sha,
        "tools": installed["tools"],
        "checks": observation_checks,
        "evidence": evidence_entries,
    }
    validate_observations_obj(observations)
    out = require_new_path(args.out, "verification output directory")
    key_file = check_regular_file(Path(args.verifier_key), "verifier minisign secret key")
    work = Path(tempfile.mkdtemp(prefix=f".{out.name}.tmp-", dir=out.parent))
    try:
        write_regular_nofollow(work / "ci-receipt.json", ci_raw, "ci-receipt.json")
        write_regular_nofollow(work / "ci-receipt.json.minisig", ci_sig_raw, "ci-receipt.json.minisig")
        write_regular_nofollow(work / "installed-evidence.json", installed_raw, "installed-evidence.json")
        write_regular_nofollow(work / "installed-evidence.json.minisig", installed_sig_raw, "installed-evidence.json.minisig")
        evidence_dir = work / "evidence"
        evidence_dir.mkdir()
        for entry in evidence_entries:
            data, _ = read_bytes_nofollow(Path(args.evidence_dir) / entry["name"], f"evidence {entry['name']}")
            if len(data) != entry["bytes"] or sha256_hex(data) != entry["sha256"]:
                raise Problem(f"evidence file {entry['name']} changed while persisting")
            write_regular_nofollow(evidence_dir / entry["name"], data, f"evidence {entry['name']}")
        observations_path = work / "observations.json"
        write_regular_nofollow(observations_path, write_json_bytes(observations), "observations.json")
        observations_sig = work / "observations.json.minisig"
        minisign_sign(observations_path, key_file, observations_sig, f"observations {candidate['candidate_digest']}")
        minisign_verify(
            observations_path,
            observations_sig,
            verifier["public_key"],
            f"observations {candidate['candidate_digest']}",
            "the verifier key does not match the allowed verifier public key",
        )
        observations_bytes, _ = read_bytes_nofollow(observations_path, "observations.json")
        observations_sig_bytes, _ = read_bytes_nofollow(observations_sig, "observations signature")
        record = {
            "schema": SCHEMA_VERIFICATION,
            "repository": candidate["repository"],
            "repository_id": candidate["repository_id"],
            "tag": candidate["tag"],
            "version": candidate["version"],
            "commit": candidate["commit"],
            "profile": candidate["profile"],
            "workflow": candidate["workflow"],
            "builder": candidate["builder"],
            "candidate_digest": candidate["candidate_digest"],
            "candidate_manifest_sha256": manifest_sha,
            "expectations_sha256": expectations_sha256,
            "policy_sha256": policy_sha256,
            "ci_receipt_sha256": ci_sha,
            "ci_receipt_signature_sha256": ci_sig_sha,
            "installed_evidence_sha256": installed_sha,
            "installed_evidence_signature_sha256": installed_sig_sha,
            "observations_sha256": sha256_hex(observations_bytes),
            "observations_signature_sha256": sha256_hex(observations_sig_bytes),
            "verifier": {"id": verifier_id},
            "run_id": run_id,
            "attempt": attempt,
            "checks": release_checks,
            "evidence": evidence_entries,
        }
        validate_verification_obj(record)
        verification_path = work / "verification.json"
        write_regular_nofollow(verification_path, write_json_bytes(record), "verification.json")
        verification_sig = work / "verification.json.minisig"
        minisign_sign(verification_path, key_file, verification_sig, f"verification {candidate['candidate_digest']}")
        minisign_verify(
            verification_path,
            verification_sig,
            verifier["public_key"],
            f"verification {candidate['candidate_digest']}",
            "the verifier key does not match the allowed verifier public key",
        )
        load_verification_package(
            work,
            policy=policy,
            expectations=expectations,
            expectations_sha256=expectations_sha256,
            policy_sha256=policy_sha256,
            candidate=candidate,
            manifest_sha=manifest_sha,
            inventory=inventory,
        )
        publish_directory_atomically(work, out, "verification output directory")
        work = None
    finally:
        if work is not None and work.exists():
            shutil.rmtree(work)
    return candidate["candidate_digest"]


def validate_exception_policy(exception: dict, policy: dict, today: date) -> None:
    deadline = parse_date(policy["signing"]["exception_deadline"], "policy.signing.exception_deadline")
    if deadline < today:
        raise Problem("the policy exception deadline has elapsed")
    expires = parse_date(exception["expires"], "release exception.expires")
    if expires < today:
        raise Problem("the release exception has expired")
    if expires > deadline:
        raise Problem("the release exception outlives the policy exception deadline")


def scan_tree_regular(root: Path, label: str) -> dict[str, dict]:
    if root.is_symlink() or not root.is_dir():
        raise Problem(f"{label} is not a real directory")
    entries: dict[str, dict] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        info = os.lstat(path)
        if stat.S_ISDIR(info.st_mode):
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise Problem(f"{label} contains non-regular entry {relative!r}")
        safe_name(path.name, f"{label} file name")
        data, _ = read_bytes_nofollow(path, f"{label} file {relative}")
        entries[relative] = {"name": relative, "bytes": len(data), "sha256": sha256_hex(data)}
    return entries


def load_verification_package(
    directory: Path | str,
    *,
    policy: dict,
    expectations: dict,
    expectations_sha256: str,
    policy_sha256: str,
    candidate: dict,
    manifest_sha: str,
    inventory: dict | None,
) -> dict:
    root = check_path(directory, "verification package")
    if not root.is_dir():
        raise Problem("verification package is not a directory")
    for child in root.iterdir():
        if child.is_symlink():
            raise Problem("verification package contains a symlink")
    expected_top = {
        "ci-receipt.json",
        "ci-receipt.json.minisig",
        "installed-evidence.json",
        "installed-evidence.json.minisig",
        "observations.json",
        "observations.json.minisig",
        "verification.json",
        "verification.json.minisig",
        "evidence",
    }
    actual_top = {child.name for child in root.iterdir()}
    if actual_top != expected_top:
        missing = sorted(expected_top - actual_top)
        extra = sorted(actual_top - expected_top)
        raise Problem(f"verification package layout is incomplete or has extra entries (missing={missing!r}, extra={extra!r})")
    evidence_root = check_path(root / "evidence", "verification evidence directory")
    if not evidence_root.is_dir():
        raise Problem("verification evidence is not a directory")

    file_names = [
        "ci-receipt.json",
        "ci-receipt.json.minisig",
        "installed-evidence.json",
        "installed-evidence.json.minisig",
        "observations.json",
        "observations.json.minisig",
        "verification.json",
        "verification.json.minisig",
    ]
    file_raw: dict[str, bytes] = {}
    file_digests: dict[str, str] = {}
    for filename in file_names:
        data, _ = read_bytes_nofollow(root / filename, filename)
        file_raw[filename] = data
        file_digests[filename] = sha256_hex(data)

    ci_receipt_obj, _ = load_json(root / "ci-receipt.json", "ci-receipt.json")
    ci_receipt = validate_ci_receipt_obj(ci_receipt_obj)
    ci_authority = bind_ci_receipt(ci_receipt, policy, expectations, candidate)
    minisign_verify(
        root / "ci-receipt.json",
        root / "ci-receipt.json.minisig",
        ci_authority["public_key"],
        f"ci {expectations['commit']}",
        "CI receipt signature is not valid for the trusted CI authority",
    )

    installed_obj, _ = load_json(root / "installed-evidence.json", "installed-evidence.json")
    installed = validate_installed_evidence_obj(installed_obj, policy)
    adapter = bind_installed_evidence(
        installed, policy, expectations, candidate, manifest_sha, expectations_sha256, policy_sha256
    )
    minisign_verify(
        root / "installed-evidence.json",
        root / "installed-evidence.json.minisig",
        adapter["public_key"],
        f"installed {candidate['candidate_digest']}",
        "installed evidence signature is not valid for the trusted isolated adapter",
    )

    evidence_entries = installed["evidence"]
    actual_evidence = scan_tree_regular(evidence_root, "verification evidence")
    expected_evidence = {entry["name"]: entry for entry in evidence_entries}
    if set(actual_evidence) != set(expected_evidence):
        missing = sorted(set(expected_evidence) - set(actual_evidence))
        extra = sorted(set(actual_evidence) - set(expected_evidence))
        raise Problem(f"verification evidence directory does not match the signed installed evidence (missing={missing!r}, extra={extra!r})")
    for entry in evidence_entries:
        present = actual_evidence[entry["name"]]
        if present["bytes"] != entry["bytes"] or present["sha256"] != entry["sha256"]:
            raise Problem(f"evidence file {entry['name']} does not match the declared byte length and SHA-256")
    evidence_digest = protocol.bundle_digest(
        [
            {"name": entry["name"], "bytes": entry["bytes"], "sha256": entry["sha256"]}
            for entry in evidence_entries
        ]
    )

    observations_obj, _ = load_json(root / "observations.json", "observations.json")
    observations = validate_observations_obj(observations_obj)
    verifier_id = expectations["verifier_id"]
    if observations["verifier"]["id"] != verifier_id:
        raise Problem("observations verifier identity does not match the independent expectations")
    verifier = find_verifier(policy, verifier_id)
    minisign_verify(
        root / "observations.json",
        root / "observations.json.minisig",
        verifier["public_key"],
        f"observations {candidate['candidate_digest']}",
        "observations.json signature is not valid for the allowed verifier key",
    )
    if observations["builder"]["id"] == observations["verifier"]["id"]:
        raise Problem("the verifier identity must differ from the builder identity")
    for field in ("repository", "repository_id", "tag", "version", "commit", "profile", "workflow", "builder"):
        if observations[field] != candidate[field] or observations[field] != expectations[field]:
            raise Problem(f"observations {field} does not match the approved candidate")
    if observations["candidate_digest"] != candidate["candidate_digest"] or observations["candidate_digest"] != expectations["candidate_digest"]:
        raise Problem("observations candidate digest does not match the approved candidate")
    if observations["candidate_manifest_sha256"] != manifest_sha:
        raise Problem("observations candidate manifest digest does not match candidate.json")
    if observations["expectations_sha256"] != expectations_sha256:
        raise Problem("observations expectations digest does not match the independent expectations")
    if observations["policy_sha256"] != policy_sha256:
        raise Problem("observations policy digest does not match the trusted policy")
    if observations["upstream_lock"] != candidate["upstream_lock"]:
        raise Problem("observations upstream lock does not match the candidate")
    if observations["ci_receipt_sha256"] != file_digests["ci-receipt.json"] or observations["ci_receipt_signature_sha256"] != file_digests["ci-receipt.json.minisig"]:
        raise Problem("observations CI receipt or signature digest does not match the persisted receipt")
    if observations["installed_evidence_sha256"] != file_digests["installed-evidence.json"] or observations["installed_evidence_signature_sha256"] != file_digests["installed-evidence.json.minisig"]:
        raise Problem("observations installed evidence or signature digest does not match the persisted evidence")
    if observations["tools"] != installed["tools"]:
        raise Problem("observations tools do not match the signed installed evidence tools")
    if observations["evidence"] != evidence_entries:
        raise Problem("observations evidence does not match the signed installed evidence")
    expected_observation_checks = combined_observation_checks(ci_receipt, installed)
    if observations["checks"] != expected_observation_checks:
        raise Problem("observations checks do not match the signed CI and installed producer receipts")
    check_required_sources(policy, observations["checks"])

    verification_obj, _ = load_json(root / "verification.json", "verification.json")
    verification = validate_verification_obj(verification_obj)
    if verification["verifier"]["id"] != verifier_id:
        raise Problem("verification.json verifier identity does not match the independent expectations")
    minisign_verify(
        root / "verification.json",
        root / "verification.json.minisig",
        verifier["public_key"],
        f"verification {candidate['candidate_digest']}",
        "verification.json signature is not valid for the allowed verifier key",
    )
    for field in ("repository", "repository_id", "tag", "version", "commit", "profile", "workflow", "builder"):
        if verification[field] != candidate[field] or verification[field] != expectations[field]:
            raise Problem(f"verification.json {field} does not match the approved candidate")
    if verification["candidate_digest"] != candidate["candidate_digest"] or verification["candidate_digest"] != expectations["candidate_digest"]:
        raise Problem("verification.json candidate digest does not match the approved candidate")
    if verification["candidate_manifest_sha256"] != manifest_sha:
        raise Problem("verification.json candidate manifest digest does not match candidate.json")
    if verification["expectations_sha256"] != expectations_sha256:
        raise Problem("verification.json expectations digest does not match the independent expectations")
    if verification["policy_sha256"] != policy_sha256:
        raise Problem("verification.json policy digest does not match the trusted policy")
    expected_file_fields = {
        "ci_receipt_sha256": "ci-receipt.json",
        "ci_receipt_signature_sha256": "ci-receipt.json.minisig",
        "installed_evidence_sha256": "installed-evidence.json",
        "installed_evidence_signature_sha256": "installed-evidence.json.minisig",
        "observations_sha256": "observations.json",
        "observations_signature_sha256": "observations.json.minisig",
    }
    for field, filename in expected_file_fields.items():
        if verification[field] != file_digests[filename]:
            raise Problem(f"verification.json {field} does not match the persisted file digest")
    if verification["run_id"] != observations["run_id"] or verification["attempt"] != observations["attempt"]:
        raise Problem("verification.json run identity does not match observations.json")
    expected_release_checks = build_release_checks(
        observations["checks"],
        ci_authority["id"],
        ci_receipt["run_id"],
        ci_receipt["run_attempt"],
        adapter["id"],
        installed["run_id"],
        installed["attempt"],
    )
    if verification["checks"] != expected_release_checks:
        raise Problem("verification.json checks do not match the genuine producer observations")
    if verification["evidence"] != evidence_entries:
        raise Problem("verification.json evidence does not match the signed installed evidence")
    validate_release_fields(candidate, inventory=inventory, checks=verification["checks"])
    return {
        "ci_receipt": ci_receipt,
        "installed_evidence": installed,
        "observations": observations,
        "verification": verification,
        "file_digests": file_digests,
        "evidence_digest": evidence_digest,
        "evidence_entries": evidence_entries,
    }


def validate_bundle_files(
    root: Path,
    manifest: dict,
    policy: dict,
    today: date,
) -> tuple[list[dict], str]:
    actual = scan_directory(root, "sealed bundle")
    for metadata_name in ("release.json", "SHA256SUMS"):
        if metadata_name not in actual:
            raise Problem(f"sealed bundle is missing {metadata_name}")
    payload_names = {entry["name"] for entry in manifest["files"]}
    if payload_names & set(protocol.FORBIDDEN_BUNDLE_NAMES):
        raise Problem("release.json payloads include a forbidden post-seal file name")
    signing_disposition = manifest["signing"]["disposition"]
    expected_names = payload_names | {"release.json", "SHA256SUMS"}
    if signing_disposition == "minisign":
        expected_names.add("SHA256SUMS.minisig")
    actual_names = set(actual)
    missing = sorted(expected_names - actual_names)
    extra = sorted(actual_names - expected_names)
    if missing:
        raise Problem(f"sealed bundle is missing {', '.join(missing)}")
    if extra:
        raise Problem(f"sealed bundle has unlisted file {', '.join(extra)}")
    for entry in manifest["files"]:
        present = actual[entry["name"]]
        if present["bytes"] != entry["bytes"] or present["sha256"] != entry["sha256"]:
            raise Problem(f"sealed payload {entry['name']} does not match release.json")
    release_bytes = read_bytes_nofollow(root / "release.json", "release.json")[0]
    if release_bytes != release_manifest_bytes(manifest):
        raise Problem("release.json is not the canonical UTF-8 manifest bytes")
    sums_bytes, _ = read_bytes_nofollow(root / "SHA256SUMS", "SHA256SUMS")
    validate_canonical_sums(sums_bytes, actual)
    listed_names = [line.split("  ", 1)[1] for line in sums_bytes.decode("utf-8").split("\n")[:-1]]
    required_sum_names = payload_names | {"release.json"}
    if set(listed_names) != required_sum_names:
        missing_sums = sorted(required_sum_names - set(listed_names))
        extra_sums = sorted(set(listed_names) - required_sum_names)
        if missing_sums:
            raise Problem(f"SHA256SUMS omits {', '.join(missing_sums)}")
        raise Problem(f"SHA256SUMS lists unexpected {', '.join(extra_sums)}")
    if manifest["repository"] != policy["repository"]:
        raise Problem("release.json repository does not match the policy")
    if manifest["profile"] != policy["profile"]:
        raise Problem("release.json profile does not match the policy")
    if manifest["workflow"] not in policy["allowed_build_workflows"]:
        raise Problem("release.json build workflow is not allowed by the policy")
    allowed_verifiers = trusted_issuer_ids(policy)
    if not any(check["issuer"] in allowed_verifiers for check in manifest["checks"]):
        raise Problem("release.json checks carry no trusted producer issuer")
    for required in policy["required_checks"]:
        matched = any(
            check["name"] == required["name"]
            and check["issuer"] in allowed_verifiers
            and (not HAS_CHECK_CATEGORIES or check.get("category") == required["category"])
            for check in manifest["checks"]
        )
        if not matched:
            raise Problem(f"release.json is missing trusted check evidence for {required['name']}")
    if manifest["signing"]["disposition"] == "minisign":
        signature_path = root / "SHA256SUMS.minisig"
        matched = False
        for entry in policy["signing"]["allowed_public_keys"]:
            try:
                if minisign_verify_with(
                    root / "SHA256SUMS",
                    signature_path,
                    entry["public_key"],
                    f"{manifest['repository']} {manifest['tag']}",
                ):
                    matched = True
                    break
            except Problem:
                continue
        if not matched:
            raise Problem("the detached signature is not valid for any trusted policy key")
    else:
        if policy["signing"]["mode"] != "exception-allowed":
            raise Problem("policy requires a signed release")
        if "SHA256SUMS.minisig" in actual:
            raise Problem("an unsigned exception bundle carries SHA256SUMS.minisig")
        validate_exception_policy(manifest["signing"]["exception"], policy, today)
    entries = [actual[name] for name in sorted(actual)]
    return entries, protocol.bundle_digest(entries)


def create_seal(args: argparse.Namespace) -> str:
    today = resolve_today(args.today)
    policy, policy_sha256 = load_policy(args.policy)
    expectations, expectations_sha256 = load_expectations(args.expectations)
    check_expectations_policy(expectations, policy, policy_sha256)
    candidate_dir = check_path(args.candidate_dir, "candidate directory")
    candidate, manifest_sha, _ = load_candidate(candidate_dir)
    check_policy_candidate(policy, candidate)
    check_expectations_candidate(expectations, candidate)
    inventory, inventory_sha256 = load_inventory_for_expectations(args.inventory or None, expectations)
    require_current_lock(args.dependency_lock or "", expectations, candidate, policy)
    package = load_verification_package(
        args.verification_dir,
        policy=policy,
        expectations=expectations,
        expectations_sha256=expectations_sha256,
        policy_sha256=policy_sha256,
        candidate=candidate,
        manifest_sha=manifest_sha,
        inventory=inventory,
    )
    verification = package["verification"]
    signing_key = Path(args.signing_key) if args.signing_key else None
    signing_public = args.signing_public_key or None
    exception_path = Path(args.exception) if args.exception else None
    if (signing_key is None) != (signing_public is None):
        raise Problem("partial minisign key configuration: supply both the private key and the public key, or neither")
    exception = None
    exception_sha256 = None
    if expectations["signing"]["disposition"] == "minisign":
        if exception_path is not None:
            raise Problem("expectations require minisign signing; refusing an exception")
        if signing_key is None:
            raise Problem("expectations require a detached minisign signature")
        check_regular_file(signing_key, "minisign secret key")
        find_release_key(policy, signing_public)
        signing = {"disposition": "minisign", "exception": None}
    else:
        if signing_key is not None or signing_public is not None:
            raise Problem("expectations require an exception; refusing signing keys")
        if policy["signing"]["mode"] != "exception-allowed":
            raise Problem("policy requires a signed release")
        if exception_path is None:
            raise Problem("expectations require a reviewed release exception")
        if exception_path.name != "release-exception.json":
            raise Problem("the release exception file must be named release-exception.json")
        exception_obj, exception_raw = load_json(exception_path, "release exception")
        exception = expect_object(exception_obj, "release exception")
        exception_sha256 = sha256_hex(exception_raw)
        if exception_sha256 != expectations["signing"]["exception_sha256"]:
            raise Problem("release exception digest does not match the independent expectations")
        signing = {"disposition": "exception", "exception": exception}
    manifest = validate_release_fields(
        candidate,
        inventory=inventory,
        as_of=today,
        checks=verification["checks"],
        signing=signing,
    )
    if exception is not None:
        validate_exception_policy(manifest["signing"]["exception"], policy, today)
    out_dir = require_new_path(args.out, "staged release directory")
    work = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}.tmp-", dir=out_dir.parent))
    try:
        bundle_dir = work / "bundle"
        bundle_dir.mkdir()
        for entry in candidate["files"]:
            copied = copy_regular_nofollow(candidate_dir / entry["name"], bundle_dir / entry["name"], f"staged payload {entry['name']}")
            if copied["bytes"] != entry["bytes"] or copied["sha256"] != entry["sha256"]:
                raise Problem(f"staged payload {entry['name']} changed while sealing")
        release_bytes = release_manifest_bytes(manifest)
        write_regular_nofollow(bundle_dir / "release.json", release_bytes, "release.json")
        sum_names = sorted({entry["name"] for entry in candidate["files"]} | {"release.json"})
        sums_bytes = canonical_sums_bytes(bundle_dir, sum_names)
        write_regular_nofollow(bundle_dir / "SHA256SUMS", sums_bytes, "SHA256SUMS")
        if signing["disposition"] == "minisign":
            minisign_sign(
                bundle_dir / "SHA256SUMS",
                signing_key,
                bundle_dir / "SHA256SUMS.minisig",
                f"{candidate['repository']} {candidate['tag']}",
            )
            minisign_verify(
                bundle_dir / "SHA256SUMS",
                bundle_dir / "SHA256SUMS.minisig",
                signing_public,
                f"{candidate['repository']} {candidate['tag']}",
                "the signing key does not match the configured public key",
            )
        final_entries = [entry for entry in scan_directory(bundle_dir, "sealed bundle").values()]
        bundle = {
            "schema": "sealed-bundle.v1",
            "repository": manifest["repository"],
            "tag": manifest["tag"],
            "version": manifest["version"],
            "commit": manifest["commit"],
            "profile": manifest["profile"],
            "channel": "beta",
            "workflow": manifest["workflow"],
            "release_manifest_sha256": sha256_hex(release_bytes),
            "files": protocol.canonical_bundle_list(final_entries),
            "bundle_digest": protocol.bundle_digest(final_entries),
            "signing": {
                "disposition": "signed" if manifest["signing"]["disposition"] == "minisign" else "exception",
                "signature": "SHA256SUMS.minisig" if manifest["signing"]["disposition"] == "minisign" else None,
                "exception": manifest["signing"]["exception"],
            },
        }
        protocol.validate_bundle(bundle, as_of=today)
        protocol.validate_release_against_bundle(manifest, bundle, as_of=today)
        validate_bundle_files(bundle_dir, manifest, policy, today)
        verification_copy = work / "verification"
        verification_copy.mkdir()
        for filename in package["file_digests"]:
            copy_regular_nofollow(Path(args.verification_dir) / filename, verification_copy / filename, f"verification {filename}")
        evidence_copy = verification_copy / "evidence"
        evidence_copy.mkdir()
        for entry in package["evidence_entries"]:
            copy_regular_nofollow(
                Path(args.verification_dir) / "evidence" / entry["name"],
                evidence_copy / entry["name"],
                f"verification evidence {entry['name']}",
            )
        copied_package = load_verification_package(
            verification_copy,
            policy=policy,
            expectations=expectations,
            expectations_sha256=expectations_sha256,
            policy_sha256=policy_sha256,
            candidate=candidate,
            manifest_sha=manifest_sha,
            inventory=inventory,
        )
        if copied_package["file_digests"] != package["file_digests"]:
            raise Problem("copied verification and observation file digests do not match the originals")
        if copied_package["evidence_digest"] != package["evidence_digest"]:
            raise Problem("copied evidence digests do not match the original verified evidence")
        if copied_package["observations"] != package["observations"] or copied_package["verification"] != package["verification"]:
            raise Problem("copied observations or verification metadata changed during sealing")
        copied_digests = copied_package["file_digests"]
        seal_record = {
            "schema": SCHEMA_SEAL,
            "expectations_sha256": expectations_sha256,
            "expected": expectations,
            "ci_receipt_sha256": copied_digests["ci-receipt.json"],
            "ci_receipt_signature_sha256": copied_digests["ci-receipt.json.minisig"],
            "installed_evidence_sha256": copied_digests["installed-evidence.json"],
            "installed_evidence_signature_sha256": copied_digests["installed-evidence.json.minisig"],
            "observations_sha256": copied_digests["observations.json"],
            "observations_signature_sha256": copied_digests["observations.json.minisig"],
            "verification_sha256": copied_digests["verification.json"],
            "verification_signature_sha256": copied_digests["verification.json.minisig"],
            "evidence_digest": copied_package["evidence_digest"],
            "candidate_manifest_sha256": manifest_sha,
            "policy_sha256": policy_sha256,
            "inventory_sha256": inventory_sha256,
            "exception_sha256": exception_sha256,
            "sealed_bundle": bundle,
            "bundle_digest": bundle["bundle_digest"],
        }
        validate_external_seal_obj(seal_record)
        write_regular_nofollow(work / "seal.json", write_json_bytes(seal_record), "seal.json")
        publish_directory_atomically(work, out_dir, "staged release directory")
        work = None
        return bundle["bundle_digest"]
    finally:
        if work is not None and work.exists():
            shutil.rmtree(work)


def _verify_staged_release(args: argparse.Namespace) -> dict:
    today = resolve_today(args.today)
    if not args.bundle_digest:
        raise Problem("an externally required trusted bundle digest is required")
    if HEX64_RE.fullmatch(args.bundle_digest) is None:
        raise Problem("expected bundle digest must be 64 lowercase hex characters")
    policy, policy_sha256 = load_policy(args.policy)
    expectations, expectations_sha256 = load_expectations(args.expectations)
    check_expectations_policy(expectations, policy, policy_sha256)
    candidate_dir = check_path(args.candidate_dir, "candidate directory")
    candidate, manifest_sha, _ = load_candidate(candidate_dir)
    check_policy_candidate(policy, candidate)
    check_expectations_candidate(expectations, candidate)
    inventory, inventory_sha256 = load_inventory_for_expectations(args.inventory or None, expectations)
    require_current_lock(args.dependency_lock or "", expectations, candidate, policy)

    root = check_path(args.staged_dir, "staged release directory")
    if not root.is_dir():
        raise Problem("staged release directory is not a directory")
    expected_top = {"bundle", "seal.json", "verification"}
    actual_top = {child.name for child in root.iterdir()}
    for child in root.iterdir():
        if child.is_symlink():
            raise Problem("staged release directory contains a symlink")
    if actual_top != expected_top:
        missing = sorted(expected_top - actual_top)
        extra = sorted(actual_top - expected_top)
        raise Problem(f"staged release layout is incomplete or has extra entries (missing={missing!r}, extra={extra!r})")
    seal_obj, _ = load_json(root / "seal.json", "seal record")
    seal = validate_external_seal_obj(seal_obj)
    if seal["expectations_sha256"] != expectations_sha256:
        raise Problem("seal record expectations digest does not match the independent expectations")
    if seal["expected"] != expectations:
        raise Problem("seal record expected snapshot does not match the independent expectations")
    if seal["policy_sha256"] != policy_sha256:
        raise Problem("seal record policy digest does not match the supplied policy")
    if seal["inventory_sha256"] != inventory_sha256:
        raise Problem("seal record inventory digest does not match the supplied inventory")
    if seal["candidate_manifest_sha256"] != manifest_sha:
        raise Problem("seal record candidate manifest digest does not match candidate.json")

    package = load_verification_package(
        root / "verification",
        policy=policy,
        expectations=expectations,
        expectations_sha256=expectations_sha256,
        policy_sha256=policy_sha256,
        candidate=candidate,
        manifest_sha=manifest_sha,
        inventory=inventory,
    )
    verification = package["verification"]
    digests = package["file_digests"]
    expected_seal_digests = {
        "ci_receipt_sha256": digests["ci-receipt.json"],
        "ci_receipt_signature_sha256": digests["ci-receipt.json.minisig"],
        "installed_evidence_sha256": digests["installed-evidence.json"],
        "installed_evidence_signature_sha256": digests["installed-evidence.json.minisig"],
        "observations_sha256": digests["observations.json"],
        "observations_signature_sha256": digests["observations.json.minisig"],
        "verification_sha256": digests["verification.json"],
        "verification_signature_sha256": digests["verification.json.minisig"],
        "evidence_digest": package["evidence_digest"],
    }
    for field, value in expected_seal_digests.items():
        if seal[field] != value:
            raise Problem(f"seal record {field} does not match the actual persisted verification package")

    bundle_dir = check_path(root / "bundle", "sealed bundle")
    if not bundle_dir.is_dir():
        raise Problem("sealed bundle is not a directory")
    manifest_obj, _ = load_json(bundle_dir / "release.json", "release.json")
    manifest = protocol.validate_release(manifest_obj, inventory=inventory, as_of=today)
    validate_sbom_file(bundle_dir, manifest)
    expected_fields = release_fields(candidate)
    actual_fields = release_fields(manifest)
    if actual_fields != expected_fields:
        differing = sorted(key for key in expected_fields if expected_fields[key] != actual_fields.get(key))
        raise Problem(f"release.json candidate-bound metadata does not match the authenticated candidate: {', '.join(differing)}")
    expected_disposition = "minisign" if expectations["signing"]["disposition"] == "minisign" else "exception"
    if manifest["signing"]["disposition"] != expected_disposition:
        raise Problem("release.json signing disposition does not match the independent expectations")
    if manifest["checks"] != verification["checks"]:
        raise Problem("release.json checks do not match the signed verification record")
    if manifest["files"] != candidate["files"]:
        raise Problem("release.json payloads do not match the independently verified candidate files")
    bundle = protocol.validate_bundle(seal["sealed_bundle"], as_of=today)
    protocol.validate_release_against_bundle(manifest, bundle, as_of=today)
    actual_entries, bundle_digest = validate_bundle_files(bundle_dir, manifest, policy, today)
    if bundle["files"] != protocol.canonical_bundle_list(actual_entries):
        raise Problem("seal record bundle files do not match the sealed bundle")
    if bundle["bundle_digest"] != seal["bundle_digest"] or bundle_digest != bundle["bundle_digest"]:
        raise Problem("the sealed bundle digest does not match the external seal")
    if bundle_digest != args.bundle_digest or seal["bundle_digest"] != args.bundle_digest:
        raise Problem("the sealed bundle digest does not match the externally required trusted bundle digest")
    release_bytes = read_bytes_nofollow(bundle_dir / "release.json", "release.json")[0]
    if sha256_hex(release_bytes) != bundle["release_manifest_sha256"]:
        raise Problem("release.json digest does not match the external seal")

    if seal["exception_sha256"] is not None:
        if not args.exception:
            raise Problem("the external seal records an exception digest; supply the reviewed exception file")
        if Path(args.exception).name != "release-exception.json":
            raise Problem("the release exception file must be named release-exception.json")
        exception_obj, exception_raw = load_json(args.exception, "release exception")
        if sha256_hex(exception_raw) != seal["exception_sha256"]:
            raise Problem("release exception bytes do not match the external seal digest")
        if sha256_hex(exception_raw) != expectations["signing"]["exception_sha256"]:
            raise Problem("release exception bytes do not match the independent expectations")
        if exception_obj != manifest["signing"]["exception"]:
            raise Problem("release exception does not match the copied signing exception")
        validate_exception_policy(manifest["signing"]["exception"], policy, today)
    else:
        if args.exception:
            raise Problem("the external seal records no exception; refusing an unexpected exception file")
        if expectations["signing"]["disposition"] != "minisign":
            raise Problem("expectations require an exception but the external seal records none")
    return {
        "bundle_digest": bundle_digest,
        "seal_record": seal,
        "sealed_bundle": bundle,
        "manifest": manifest,
        "release_bytes": release_bytes,
        "package": package,
        "policy_sha256": policy_sha256,
        "expectations_sha256": expectations_sha256,
        "inventory_sha256": inventory_sha256,
        "candidate_manifest_sha256": manifest_sha,
    }


def check_bundle(args: argparse.Namespace) -> str:
    return _verify_staged_release(args)["bundle_digest"]


@dataclass(frozen=True)
class VerifiedStagedSnapshot:
    """Immutable verified bytes and records from one complete #31 staged release verification.

    All byte maps are read-only mappings of immutable bytes. JSON accessors return fresh deep copies, so mutating a
    returned object cannot alter the snapshot. No source path or clock value is retained.
    """

    staged_files: Mapping[str, bytes]
    bundle_files: Mapping[str, bytes]
    verification_files: Mapping[str, bytes]
    seal_bytes: bytes
    release_bytes: bytes
    seal_record_digest: str
    bundle_digest: str
    release_manifest_sha256: str
    policy_sha256: str
    expectations_sha256: str
    candidate_manifest_sha256: str
    inventory_sha256: str | None
    exception_sha256: str | None
    evidence_digest: str
    verification_file_digests: Mapping[str, str]
    _seal_record_json: bytes = field(repr=False)
    _sealed_bundle_json: bytes = field(repr=False)
    _package_json: bytes = field(repr=False)
    _verification_identity_json: bytes = field(repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "staged_files", MappingProxyType(dict(self.staged_files)))
        object.__setattr__(self, "bundle_files", MappingProxyType(dict(self.bundle_files)))
        object.__setattr__(self, "verification_files", MappingProxyType(dict(self.verification_files)))
        object.__setattr__(
            self,
            "verification_file_digests",
            MappingProxyType(dict(self.verification_file_digests)),
        )

    def _json(self, raw: bytes) -> dict:
        return json.loads(raw.decode("utf-8"))

    @property
    def seal_record_bytes(self) -> bytes:
        return self.seal_bytes

    @property
    def canonical_sealed_bundle_bytes(self) -> bytes:
        return self._sealed_bundle_json

    @property
    def seal_record(self) -> dict:
        return self._json(self._seal_record_json)

    @property
    def sealed_bundle(self) -> dict:
        return self._json(self._sealed_bundle_json)

    @property
    def release(self) -> dict:
        return self._json(self.release_bytes)

    @property
    def package(self) -> dict:
        return self._json(self._package_json)

    @property
    def verification_identity(self) -> dict:
        return self._json(self._verification_identity_json)


def verify_staged_snapshot(
    *,
    staged_dir: Path | str,
    candidate_dir: Path | str,
    expectations: Path | str,
    policy: Path | str,
    bundle_digest: str,
    dependency_lock: Path | str = "",
    inventory: Path | str = "",
    exception: Path | str = "",
) -> VerifiedStagedSnapshot:
    """Verify one complete #31 staged directory once and return its immutable verified snapshot.

    The staged tree is captured through no-follow descriptors into immutable bytes, written to a private temporary
    directory, and validated exclusively by the shared full staged release verifier. The verified bytes are compared
    with the captured bytes before the temp copy is removed. The returned snapshot never contains a source path, accepts
    no caller clock or trust override, and keeps the exact bundle, seal record, verification package and digests for
    protected consumption.
    """
    if not bundle_digest:
        raise Problem("an externally required trusted bundle digest is required")
    if not isinstance(bundle_digest, str) or HEX64_RE.fullmatch(bundle_digest) is None:
        raise Problem("expected bundle digest must be 64 lowercase hex characters")
    captured_files, captured_directories = _capture_tree_bytes(staged_dir, "staged release directory")
    today = datetime.now(timezone.utc).date()
    private_root = _materialise_tree_bytes(captured_files, captured_directories)
    try:
        args = argparse.Namespace(
            staged_dir=str(private_root),
            candidate_dir=str(candidate_dir),
            expectations=str(expectations),
            policy=str(policy),
            dependency_lock=str(dependency_lock or ""),
            inventory=str(inventory or ""),
            exception=str(exception or ""),
            bundle_digest=bundle_digest,
            today=today.isoformat(),
        )
        verified = _verify_staged_release(args)
        verified_files, verified_directories = _capture_tree_bytes(private_root, "verified staged release copy")
        if verified_files != captured_files or verified_directories != captured_directories:
            raise Problem("staged release bytes changed while verifying")
    finally:
        shutil.rmtree(private_root, ignore_errors=True)

    staged_files = {name: data for name, data in captured_files.items()}
    bundle_files = {
        name[len("bundle/"):]: data
        for name, data in staged_files.items()
        if name.startswith("bundle/") and "/" not in name[len("bundle/"):]
    }
    verification_files = {
        name[len("verification/"):]: data
        for name, data in staged_files.items()
        if name.startswith("verification/")
    }
    seal_bytes = staged_files["seal.json"]
    release_bytes = staged_files["bundle/release.json"]
    seal_record = verified["seal_record"]
    sealed_bundle = verified["sealed_bundle"]
    package = verified["package"]
    if json.loads(seal_bytes.decode("utf-8")) != seal_record:
        raise Problem("verified seal record does not match the captured seal bytes")
    if release_bytes != verified["release_bytes"]:
        raise Problem("verified release manifest does not match the captured bundle bytes")
    expected_bundle_names = {entry["name"] for entry in sealed_bundle["files"]}
    if set(bundle_files) != expected_bundle_names:
        raise Problem("verified bundle file bytes do not match the sealed bundle record")
    for entry in sealed_bundle["files"]:
        content = bundle_files[entry["name"]]
        if len(content) != entry["bytes"] or sha256_hex(content) != entry["sha256"]:
            raise Problem(f"verified bundle file {entry['name']} does not match the sealed bundle record")
    file_digests = package["file_digests"]
    if set(verification_files) != set(file_digests) | {
        f"evidence/{entry['name']}" for entry in package["evidence_entries"]
    }:
        raise Problem("verified verification package bytes do not match the verification package record")
    for filename, expected_digest in file_digests.items():
        if sha256_hex(verification_files[filename]) != expected_digest:
            raise Problem(f"verified {filename} bytes do not match the verification package digests")
    evidence_digest = protocol.bundle_digest(
        [
            {
                "name": entry["name"],
                "bytes": len(verification_files[f"evidence/{entry['name']}"]),
                "sha256": sha256_hex(verification_files[f"evidence/{entry['name']}"]),
            }
            for entry in package["evidence_entries"]
        ]
    )
    if evidence_digest != package["evidence_digest"]:
        raise Problem("verified evidence bytes do not match the verification package evidence digest")

    verification_record = package["verification"]
    identity = {
        "schema": verification_record["schema"],
        "repository": verification_record["repository"],
        "repository_id": verification_record["repository_id"],
        "tag": verification_record["tag"],
        "version": verification_record["version"],
        "commit": verification_record["commit"],
        "profile": verification_record["profile"],
        "workflow": verification_record["workflow"],
        "builder": verification_record["builder"],
        "verifier": verification_record["verifier"],
        "candidate_digest": verification_record["candidate_digest"],
        "candidate_manifest_sha256": verification_record["candidate_manifest_sha256"],
        "expectations_sha256": verification_record["expectations_sha256"],
        "policy_sha256": verification_record["policy_sha256"],
        "run_id": verification_record["run_id"],
        "attempt": verification_record["attempt"],
        "evidence_digest": package["evidence_digest"],
        "file_digests": package["file_digests"],
        "evidence": package["evidence_entries"],
    }
    canonical_bundle_bytes = canonical_bytes(sealed_bundle)
    seal_record_digest = "sha256:" + sha256_hex(canonical_bundle_bytes)
    return VerifiedStagedSnapshot(
        staged_files=staged_files,
        bundle_files=bundle_files,
        verification_files=verification_files,
        seal_bytes=seal_bytes,
        release_bytes=release_bytes,
        seal_record_digest=seal_record_digest,
        bundle_digest=verified["bundle_digest"],
        release_manifest_sha256=sealed_bundle["release_manifest_sha256"],
        policy_sha256=verified["policy_sha256"],
        expectations_sha256=verified["expectations_sha256"],
        candidate_manifest_sha256=verified["candidate_manifest_sha256"],
        inventory_sha256=seal_record["inventory_sha256"],
        exception_sha256=seal_record["exception_sha256"],
        evidence_digest=package["evidence_digest"],
        verification_file_digests=package["file_digests"],
        _seal_record_json=canonical_bytes(seal_record),
        _sealed_bundle_json=canonical_bundle_bytes,
        _package_json=canonical_bytes(package),
        _verification_identity_json=canonical_bytes(identity),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    candidate = sub.add_parser("candidate", help="stage the build candidate and write candidate.json")
    candidate.add_argument("--payload-dir", required=True)
    candidate.add_argument("--out", required=True)
    candidate.add_argument("--repository", required=True)
    candidate.add_argument("--repository-id", required=True)
    candidate.add_argument("--tag", required=True)
    candidate.add_argument("--version", required=True)
    candidate.add_argument("--commit", required=True)
    candidate.add_argument("--profile", required=True)
    candidate.add_argument("--workflow-ref", required=True)
    candidate.add_argument("--workflow-sha", required=True)
    candidate.add_argument("--builder-id", required=True)
    candidate.add_argument("--run-id", required=True)
    candidate.add_argument("--run-attempt", required=True)
    candidate.add_argument("--metadata", required=True)
    candidate.add_argument("--dependency-lock", default="")

    verify = sub.add_parser("verify", help="run the trusted offline observations and sign verification")
    verify.add_argument("--candidate-dir", required=True)
    verify.add_argument("--expectations", required=True)
    verify.add_argument("--policy", required=True)
    verify.add_argument("--dependency-lock", default="")
    verify.add_argument("--verifier-key", required=True)
    verify.add_argument("--ci-receipt", required=True)
    verify.add_argument("--installed-evidence", required=True)
    verify.add_argument("--evidence-dir", required=True)
    verify.add_argument("--run-id", required=True)
    verify.add_argument("--run-attempt", required=True)
    verify.add_argument("--out", required=True)
    verify.add_argument("--inventory", default="")

    seal = sub.add_parser("seal", help="seal a verified candidate against independent expectations without product hooks")
    seal.add_argument("--candidate-dir", required=True)
    seal.add_argument("--expectations", required=True)
    seal.add_argument("--verification-dir", required=True)
    seal.add_argument("--policy", required=True)
    seal.add_argument("--dependency-lock", default="")
    seal.add_argument("--out", required=True)
    seal.add_argument("--signing-key", default="")
    seal.add_argument("--signing-public-key", default="")
    seal.add_argument("--exception", default="")
    seal.add_argument("--inventory", default="")
    seal.add_argument("--today", default=None)

    check = sub.add_parser("check", help="revalidate a staged set, candidate payloads, observations and evidence")
    check.add_argument("--staged-dir", required=True)
    check.add_argument("--candidate-dir", required=True)
    check.add_argument("--expectations", required=True)
    check.add_argument("--policy", required=True)
    check.add_argument("--dependency-lock", default="")
    check.add_argument("--inventory", default="")
    check.add_argument("--exception", default="")
    check.add_argument("--bundle-digest", default=None)
    check.add_argument("--today", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "candidate":
            print(create_candidate(args))
        elif args.command == "verify":
            create_verification(args)
            print("verification written")
        elif args.command == "seal":
            print(create_seal(args))
        elif args.command == "check":
            print(check_bundle(args))
        return 0
    except Problem as error:
        print(f"release seal: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

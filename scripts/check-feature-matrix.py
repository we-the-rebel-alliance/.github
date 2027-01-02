#!/usr/bin/env python3
"""Standalone historical Feature Matrix guard.

Validates a repository Feature Matrix against its current schema and live
source witnesses, then optionally compares it with the matrix at a base
checkout. The guard is repository-agnostic, uses only the Python standard
library and never imports or runs repository code.

Supported current schemas:
  * `universal-audit.features/v1` (`features.json`): numeric append-only IDs,
    stable keys, lifecycle states and strict witnesses.
  * `artifacts.feature-matrix/v1` (`docs/feature-matrix.json`): stable string
    IDs, lifecycle states, modes and source witnesses.

Exit codes:
  0 ready
  1 defect or historical regression
  2 schema, argument or file error
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import stat
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_U64 = (1 << 64) - 1
UNIVERSAL_SCHEMA = "universal-audit.features/v1"
ARTIFACTS_SCHEMA = "artifacts.feature-matrix/v1"

UNIVERSAL_STATUSES = ("Active", "Skeleton", "Experimental", "Deprecated", "Removed")
UNIVERSAL_WITNESS_KINDS = (
    "dir",
    "file",
    "literal",
    "symbol",
    "operation",
    "cli",
    "tool",
    "test_selector",
)
UNIVERSAL_ROOT_FIELDS = frozenset({"schema", "next_id", "features"})
UNIVERSAL_FEATURE_FIELDS = frozenset({
    "id",
    "key",
    "title",
    "status",
    "reason",
    "replacement",
    "since",
    "witnesses",
    "test_witnesses",
})
UNIVERSAL_WITNESS_FIELDS = frozenset({"kind", "path", "value"})
UNIVERSAL_LEGAL_TRANSITIONS: dict[str, frozenset[str]] = {
    "Skeleton": frozenset({"Skeleton", "Experimental", "Active", "Deprecated"}),
    "Experimental": frozenset({"Experimental", "Active", "Deprecated"}),
    "Active": frozenset({"Active", "Deprecated"}),
    "Deprecated": frozenset({"Deprecated", "Removed"}),
    "Removed": frozenset({"Removed"}),
}

ARTIFACTS_STATUSES = ("Active", "Experimental", "Deprecated", "Removed")
ARTIFACTS_MODES = ("Local", "One-Server", "Cloud", "All")
ARTIFACTS_CONCRETE_MODES = ("Local", "One-Server", "Cloud")
ARTIFACTS_ROOT_FIELDS = frozenset({"schema", "next_id", "snapshot", "domains", "features"})
ARTIFACTS_SNAPSHOT_FIELDS = frozenset({"label", "version", "workspace_crates"})
ARTIFACTS_DOMAIN_FIELDS = frozenset({"id", "section", "title", "intro"})
ARTIFACTS_FEATURE_FIELDS = frozenset({
    "id",
    "title",
    "domain",
    "status",
    "modes",
    "path",
    "gate",
    "witnesses",
    "crates",
    "openapi_ops",
    "starter_apps",
    "notes",
    "deprecated_in",
    "removed_in",
    "replaced_by",
    "migration",
})
ARTIFACTS_WITNESS_FIELDS = frozenset({"path", "literal", "symbol"})
ARTIFACTS_LIVE_STATUSES = frozenset({"Active", "Experimental"})

SAFE_ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."
)
RESERVED_PATH_SEGMENTS = frozenset({".git", ".org-github", ".matrix-base"})


class SchemaError(ValueError):
    """Raised on schema, argument or file errors (exit 2)."""


@dataclass(frozen=True)
class Witness:
    kind: str
    path: str
    value: str = ""


@dataclass(frozen=True)
class UniversalFeature:
    id: int
    key: str
    title: str
    status: str
    reason: str
    replacement: str
    since: str
    witnesses: tuple[Witness, ...]
    test_witnesses: tuple[Witness, ...]


@dataclass(frozen=True)
class UniversalMatrix:
    schema: str
    next_id: int
    features: tuple[UniversalFeature, ...]


@dataclass(frozen=True)
class ArtifactWitness:
    path: str
    literal: str | None
    symbol: str | None


@dataclass(frozen=True)
class ArtifactFeature:
    id: str
    number: int
    title: str
    domain: str
    status: str
    modes: tuple[str, ...]
    path: str
    gate: str
    witnesses: tuple[ArtifactWitness, ...]
    crates: tuple[str, ...]
    openapi_ops: tuple[str, ...]
    starter_apps: tuple[str, ...]
    notes: str
    deprecated_in: str
    removed_in: str
    replaced_by: str | None
    has_replaced_by: bool
    migration: str


@dataclass(frozen=True)
class ArtifactMatrix:
    schema: str
    next_id: int
    features: tuple[ArtifactFeature, ...]


# ---------------------------------------------------------------------------
# Strict JSON and path handling
# ---------------------------------------------------------------------------


def _reject_surrogates(value: Any, what: str) -> None:
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise SchemaError(f"{what}: text contains a Unicode surrogate")
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise SchemaError(f"{what}: key contains a Unicode surrogate")
            _reject_surrogates(item, what)
    elif isinstance(value, list):
        for item in value:
            _reject_surrogates(item, what)


def _strict_json_loads(text: str, what: str) -> Any:
    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise SchemaError(f"{what}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def constant_hook(value: str) -> Any:
        raise SchemaError(f"{what}: invalid JSON constant {value}")

    try:
        value = json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_constant=constant_hook,
        )
    except SchemaError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SchemaError(f"{what}: invalid JSON: {exc}") from exc
    _reject_surrogates(value, what)
    return value


def _has_ctrl(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _normalize_rel(raw: str) -> str:
    value = raw.strip()
    while value.startswith("./"):
        value = value[2:]
    while len(value) > 1 and value.endswith("/"):
        value = value[:-1]
    return value


def _reserved_path_segment(path: str) -> str | None:
    for segment in path.split("/"):
        if segment.casefold() in RESERVED_PATH_SEGMENTS:
            return segment
    return None


def _is_safe_rel_path(path: str) -> bool:
    if not path or path.startswith("/") or path.startswith("-") or "\\" in path:
        return False
    if _has_ctrl(path):
        return False
    if path == ".":
        return True
    return all(seg not in ("", ".", "..") for seg in path.split("/"))


def _is_safe_matrix_path(raw: str) -> bool:
    if not isinstance(raw, str) or raw != raw.strip():
        return False
    norm = _normalize_rel(raw)
    return norm != "." and _is_safe_rel_path(norm)


def _normalized_matrix_path(raw: str) -> str:
    if not _is_safe_matrix_path(raw):
        raise SchemaError(
            "matrix path must be a safe relative file path inside the repository root "
            f"(got {raw!r})"
        )
    norm = _normalize_rel(raw)
    reserved = _reserved_path_segment(norm)
    if reserved is not None:
        raise SchemaError(
            f"matrix path must not use the reserved tooling or baseline directory "
            f"{reserved!r} (got {raw!r})"
        )
    return norm


def _walk_components(root: Path, rel: str, what: str) -> tuple[Path, os.stat_result]:
    if not _is_safe_rel_path(rel):
        raise SchemaError(f"{what}: unsafe relative path {rel!r}")
    reserved = _reserved_path_segment(rel)
    if reserved is not None:
        raise SchemaError(
            f"{what}: refusing reserved tooling or baseline directory {reserved!r}"
        )
    root_abs = Path(os.path.abspath(str(root)))
    current = root_abs
    st: os.stat_result | None = None
    if rel == ".":
        try:
            st = os.lstat(current)
        except OSError as exc:
            raise SchemaError(f"{what} not found: {current} ({exc})") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SchemaError(f"refusing symlink {what}: {current}")
        return current, st
    for segment in rel.split("/"):
        current = current / segment
        try:
            st = os.lstat(current)
        except OSError as exc:
            raise SchemaError(f"{what} not found: {current} ({exc})") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SchemaError(f"refusing symlink component in {what}: {current}")
    try:
        resolved = current.resolve(strict=True)
        root_resolved = root_abs.resolve(strict=True)
    except OSError as exc:
        raise SchemaError(f"{what} not found: {current} ({exc})") from exc
    if not resolved.is_relative_to(root_resolved):
        raise SchemaError(f"{what} escapes the repository root: {current}")
    assert st is not None
    return current, st


def _walk_optional_contained(root: Path, rel: str, what: str) -> tuple[bool, os.stat_result | None]:
    """Walks an existing path without following symlinks, returning missing as False."""
    reserved = _reserved_path_segment(rel)
    if reserved is not None:
        raise SchemaError(
            f"{what}: refusing reserved tooling or baseline directory {reserved!r}"
        )
    root_abs = Path(os.path.abspath(str(root)))
    current = root_abs
    st: os.stat_result | None = None
    for segment in rel.split("/"):
        current = current / segment
        try:
            st = os.lstat(current)
        except OSError:
            return False, None
        if stat.S_ISLNK(st.st_mode):
            raise SchemaError(f"refusing symlink component in {what}: {current}")
    try:
        resolved = current.resolve(strict=True)
        root_resolved = root_abs.resolve(strict=True)
    except OSError:
        return False, None
    if not resolved.is_relative_to(root_resolved):
        raise SchemaError(f"{what} escapes the repository root: {current}")
    return True, st


def _read_text_file(root: Path, rel: str, what: str) -> str:
    root_abs = Path(os.path.abspath(str(root)))
    if not root_abs.is_dir():
        raise SchemaError(f"{what} root is not a directory: {root}")
    full, st = _walk_components(root_abs, rel, what)
    if not stat.S_ISREG(st.st_mode):
        raise SchemaError(f"{what} is not a regular file: {rel}")
    if st.st_size > MAX_FILE_BYTES:
        raise SchemaError(f"{what} exceeds maximum size ({MAX_FILE_BYTES} bytes)")
    try:
        data = full.read_bytes()
    except OSError as exc:
        raise SchemaError(f"failed to read {what} {rel}: {exc}") from exc
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SchemaError(f"{what} is not valid UTF-8: {rel}") from exc


# ---------------------------------------------------------------------------
# Universal audit schema parsing and validation
# ---------------------------------------------------------------------------


def _is_safe_id(value: str) -> bool:
    if not value or len(value) > 64 or value.startswith("-"):
        return False
    return all(ch in SAFE_ID_CHARS for ch in value)


def _reject_unknown_fields(obj: dict[str, Any], allowed: frozenset[str], ctx: str) -> None:
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        names = ", ".join(repr(name) for name in unknown)
        raise SchemaError(f"{ctx}: unknown field(s) {names}")


def _require_str(obj: dict[str, Any], field: str, ctx: str, *, required: bool = True) -> str:
    if field not in obj:
        if required:
            raise SchemaError(f"{ctx}: missing required string field '{field}'")
        return ""
    value = obj[field]
    if not isinstance(value, str):
        raise SchemaError(f"{ctx}: field '{field}' must be a string")
    if required and not value.strip():
        raise SchemaError(f"{ctx}: missing or empty required string field '{field}'")
    return value


def _require_u64(obj: dict[str, Any], field: str, ctx: str) -> int:
    if field not in obj:
        raise SchemaError(f"{ctx}: missing required integer field '{field}'")
    value = obj[field]
    if not isinstance(value, int) or isinstance(value, bool):
        raise SchemaError(f"{ctx}: field '{field}' must be a non-negative 64-bit integer")
    if value < 0 or value > MAX_U64:
        raise SchemaError(f"{ctx}: field '{field}' must be a non-negative 64-bit integer")
    return value


def _parse_universal_witnesses(
    raw: Any,
    field: str,
    ctx: str,
    *,
    require_nonempty: bool,
) -> tuple[Witness, ...]:
    if not isinstance(raw, list):
        raise SchemaError(f"{ctx}: field '{field}' must be an array")
    out: list[Witness] = []
    for index, item in enumerate(raw):
        wctx = f"{ctx}.{field}[{index}]"
        if not isinstance(item, dict):
            raise SchemaError(f"{wctx}: must be an object")
        _reject_unknown_fields(item, UNIVERSAL_WITNESS_FIELDS, wctx)
        kind = _require_str(item, "kind", wctx)
        if kind not in UNIVERSAL_WITNESS_KINDS:
            raise SchemaError(
                f"{wctx}: invalid witness kind {kind!r} "
                f"(expected {'|'.join(UNIVERSAL_WITNESS_KINDS)})"
            )
        raw_path = _require_str(item, "path", wctx)
        path = _normalize_rel(raw_path)
        reserved = _reserved_path_segment(path)
        if reserved is not None:
            raise SchemaError(
                f"{wctx}: witness path {path!r} uses the reserved tooling or baseline "
                f"directory {reserved!r}"
            )
        if not _is_safe_rel_path(path):
            raise SchemaError(f"{wctx}: invalid witness path {path!r}")
        value = _require_str(item, "value", wctx, required=False)
        if kind == "literal" and value == "":
            raise SchemaError(f"{wctx}: literal witness on '{path}' requires non-empty 'value'")
        if kind not in ("dir", "file", "literal") and not value.strip():
            raise SchemaError(f"{wctx}: {kind} witness on '{path}' requires non-empty 'value'")
        out.append(Witness(kind=kind, path=path, value=value))
    if require_nonempty and not out:
        raise SchemaError(f"{ctx}: must declare at least one non-empty '{field}' entry")
    return tuple(out)


def _parse_universal(text: str, source: str) -> UniversalMatrix:
    obj = _strict_json_loads(text, f"feature matrix {source}")
    if not isinstance(obj, dict):
        raise SchemaError("feature matrix root must be a JSON object")
    _reject_unknown_fields(obj, UNIVERSAL_ROOT_FIELDS, "feature matrix")
    schema = obj.get("schema")
    if schema != UNIVERSAL_SCHEMA:
        raise SchemaError(
            f"unexpected feature matrix schema {schema!r} (expected {UNIVERSAL_SCHEMA!r})"
        )
    next_id = _require_u64(obj, "next_id", "feature matrix")
    if next_id < 1:
        raise SchemaError("feature matrix next_id must be >= 1")
    if "features" not in obj:
        raise SchemaError("missing required array field 'features'")
    raw_features = obj["features"]
    if not isinstance(raw_features, list):
        raise SchemaError("field 'features' must be an array")

    seen_ids: set[int] = set()
    seen_keys: set[str] = set()
    max_id = 0
    features: list[UniversalFeature] = []
    for index, item in enumerate(raw_features):
        fctx = f"features[{index}]"
        if not isinstance(item, dict):
            raise SchemaError(f"{fctx}: each feature entry must be an object")
        _reject_unknown_fields(item, UNIVERSAL_FEATURE_FIELDS, fctx)
        fid = _require_u64(item, "id", fctx)
        if fid < 1:
            raise SchemaError("feature id must be >= 1")
        if fid in seen_ids:
            raise SchemaError(f"duplicate feature id {fid}")
        seen_ids.add(fid)
        max_id = max(max_id, fid)

        key = _require_str(item, "key", fctx, required=False)
        if key:
            if not _is_safe_id(key):
                raise SchemaError(f"feature {fid}: invalid key {key!r}")
            if key in seen_keys:
                raise SchemaError(f"duplicate feature key {key!r}")
            seen_keys.add(key)
        ctx = f"feature {key} (#{fid})" if key else f"feature #{fid}"
        title = _require_str(item, "title", ctx)
        status = _require_str(item, "status", ctx)
        if status not in UNIVERSAL_STATUSES:
            raise SchemaError(
                f"{ctx}: invalid feature status {status!r} "
                f"(expected {'|'.join(UNIVERSAL_STATUSES)})"
            )
        reason = _require_str(item, "reason", ctx, required=False)
        replacement = _require_str(item, "replacement", ctx, required=False)
        since = _require_str(item, "since", ctx, required=False)
        if status in ("Deprecated", "Removed"):
            if not reason.strip():
                raise SchemaError(f"{ctx}: status {status} requires non-empty 'reason' tombstone")
            if not replacement.strip():
                raise SchemaError(f"{ctx}: status {status} requires non-empty 'replacement' tombstone")
            if not since.strip():
                raise SchemaError(f"{ctx}: status {status} requires non-empty 'since' tombstone")
        require_witness = status == "Active"
        if "witnesses" not in item:
            if require_witness:
                raise SchemaError(f"{ctx}: missing required 'witnesses' array for Active feature")
            witnesses: tuple[Witness, ...] = ()
        else:
            witnesses = _parse_universal_witnesses(
                item["witnesses"],
                "witnesses",
                ctx,
                require_nonempty=require_witness,
            )
        if "test_witnesses" in item:
            test_witnesses = _parse_universal_witnesses(
                item["test_witnesses"],
                "test_witnesses",
                ctx,
                require_nonempty=False,
            )
        else:
            test_witnesses = ()
        features.append(UniversalFeature(
            id=fid,
            key=key,
            title=title,
            status=status,
            reason=reason,
            replacement=replacement,
            since=since,
            witnesses=witnesses,
            test_witnesses=test_witnesses,
        ))
    if not features:
        raise SchemaError("empty_scaffold: feature matrix 'features' array must not be empty")
    if next_id <= max_id:
        raise SchemaError(
            f"feature matrix invariant violated: next_id ({next_id}) "
            f"must be > max(id) ({max_id})"
        )
    return UniversalMatrix(schema=schema, next_id=next_id, features=tuple(features))


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_" or ord(ch) >= 0x80


def _is_token_char(ch: str) -> bool:
    return _is_word_char(ch) or ch == "-"


def _boundary_match(content: str, needle: str, boundary: Callable[[str], bool]) -> bool:
    if not needle:
        return False
    start = 0
    while True:
        index = content.find(needle, start)
        if index < 0:
            return False
        end = index + len(needle)
        left_ok = index == 0 or not boundary(content[index - 1])
        right_ok = end >= len(content) or not boundary(content[end])
        if left_ok and right_ok:
            return True
        start = index + 1


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _has_skip_decorator(node: ast.AST) -> bool:
    decorators = getattr(node, "decorator_list", [])
    for decorator in decorators:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        name = _dotted_name(target)
        parts = [part for part in name.split(".") if part]
        if any(part in ("skip", "skipIf", "skipUnless", "skipif") for part in parts):
            return True
        if name.endswith((".skip", ".skipIf", ".skipUnless")):
            return True
    return False


def _is_test_class(node: ast.ClassDef) -> bool:
    if node.name.startswith("Test"):
        return True
    for base in node.bases:
        name = _dotted_name(base)
        if name in (
            "TestCase",
            "unittest.TestCase",
            "IsolatedAsyncioTestCase",
            "unittest.IsolatedAsyncioTestCase",
        ):
            return True
    return False


def _python_selector(content: str, needle: str) -> bool:
    if not needle:
        return False
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return False
    names: set[str] = set()
    qualified: set[str] = set()
    classes: set[str] = set()

    def collect_func(fn: ast.FunctionDef | ast.AsyncFunctionDef, cls: str | None) -> bool:
        if not fn.name.startswith("test") or _has_skip_decorator(fn):
            return False
        names.add(fn.name)
        if cls is not None:
            qualified.add(f"{cls}.{fn.name}")
        return True

    for top in tree.body:
        if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
            collect_func(top, None)
        elif isinstance(top, ast.ClassDef):
            if _has_skip_decorator(top) or not _is_test_class(top):
                continue
            has_test_method = False
            for item in top.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name.startswith("test") and collect_func(item, top.name):
                        has_test_method = True
            if has_test_method:
                classes.add(top.name)
    return needle in names or needle in classes or needle in qualified


def _match_universal_witness(kind: str, content: str, needle: str) -> bool:
    if kind == "literal":
        return needle in content
    if kind in ("operation", "cli", "tool"):
        return _boundary_match(content, needle, _is_token_char)
    if kind == "test_selector":
        if not needle:
            return False
        return _boundary_match(content, needle, _is_word_char)
    return _boundary_match(content, needle, _is_word_char)


def _verify_universal_witness(root: Path, witness: Witness) -> str | None:
    if not _is_safe_rel_path(witness.path):
        return f"{witness.kind} witness '{witness.path}' has an unsafe path"
    reserved = _reserved_path_segment(witness.path)
    if reserved is not None:
        return (
            f"{witness.kind} witness '{witness.path}' uses the reserved tooling or "
            f"baseline directory '{reserved}'"
        )
    root_abs = Path(os.path.abspath(str(root)))
    full = root_abs
    st: os.stat_result | None = None
    if witness.path == ".":
        try:
            st = os.lstat(full)
        except OSError:
            return f"missing {witness.kind} witness '{witness.path}'"
        if stat.S_ISLNK(st.st_mode):
            return f"{witness.kind} witness '{witness.path}' is a symlink"
    else:
        for segment in witness.path.split("/"):
            full = full / segment
            try:
                st = os.lstat(full)
            except OSError:
                return f"missing {witness.kind} witness '{witness.path}'"
            if stat.S_ISLNK(st.st_mode):
                return (
                    f"{witness.kind} witness '{witness.path}' traverses "
                    f"symlink component '{segment}'"
                )
    assert st is not None
    try:
        resolved = full.resolve(strict=True)
        root_resolved = root_abs.resolve(strict=True)
    except OSError:
        return f"missing {witness.kind} witness '{witness.path}'"
    if not resolved.is_relative_to(root_resolved):
        return f"{witness.kind} witness '{witness.path}' escapes the root"
    if witness.kind == "dir":
        if not stat.S_ISDIR(st.st_mode):
            return f"dir witness '{witness.path}' is not a directory"
        return None
    if witness.kind == "file":
        if not stat.S_ISREG(st.st_mode):
            return f"file witness '{witness.path}' is not a regular file"
        if st.st_size > MAX_FILE_BYTES:
            return f"file witness '{witness.path}' exceeds maximum size ({MAX_FILE_BYTES} bytes)"
        return None
    if not stat.S_ISREG(st.st_mode):
        return f"{witness.kind} witness '{witness.path}' is not a regular file"
    if witness.kind != "literal" and not witness.value.strip():
        return f"{witness.kind} witness on '{witness.path}' requires non-empty 'value'"
    if st.st_size > MAX_FILE_BYTES:
        return f"{witness.kind} witness '{witness.path}' exceeds maximum size ({MAX_FILE_BYTES} bytes)"
    try:
        data = full.read_bytes()
    except OSError:
        return f"failed to read {witness.kind} witness '{witness.path}'"
    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        return f"{witness.kind} witness '{witness.path}' is not valid UTF-8"
    if witness.kind == "test_selector" and witness.path.endswith(".py"):
        matched = _python_selector(content, witness.value)
    else:
        matched = _match_universal_witness(witness.kind, content, witness.value)
    if not matched:
        return f"{witness.kind} witness '{witness.value}' not found in '{witness.path}'"
    return None


def _validate_universal_witnesses(matrix: UniversalMatrix, root: Path) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for feature in sorted(matrix.features, key=lambda f: (f.id, f.key)):
        label = f"feature {feature.key} (#{feature.id})" if feature.key else f"feature #{feature.id}"
        if feature.status not in ("Active", "Skeleton", "Experimental"):
            continue
        for field_name, entries in (
            ("witnesses", feature.witnesses),
            ("test_witnesses", feature.test_witnesses),
        ):
            for witness in entries:
                reason = _verify_universal_witness(root, witness)
                if reason is None:
                    continue
                if feature.status == "Active":
                    code = "witness_broken" if field_name == "witnesses" else "test_witness_broken"
                elif feature.status == "Experimental":
                    code = "experimental_witness_hygiene"
                else:
                    code = "skeleton_witness_hygiene"
                message = reason if feature.status == "Active" else (
                    f"{feature.status} witness hygiene: {label}: {reason}"
                )
                errors.append({
                    "code": code,
                    "feature_id": feature.id,
                    "feature_key": feature.key or None,
                    "message": f"{label}: {message}" if feature.status == "Active" else message,
                })
    return errors


def _compare_universal(base: UniversalMatrix, head: UniversalMatrix) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    base_by_id = {feature.id: feature for feature in base.features}
    head_by_id = {feature.id: feature for feature in head.features}

    for fid in sorted(base_by_id):
        before = base_by_id[fid]
        if fid not in head_by_id:
            errors.append({
                "code": "feature_deleted",
                "feature_id": fid,
                "feature_key": before.key or None,
                "message": (
                    f"feature id {fid} (key {before.key!r}) was deleted; "
                    "feature IDs are append-only"
                ),
            })
            continue
        after = head_by_id[fid]
        if before.key != after.key:
            errors.append({
                "code": "key_changed",
                "feature_id": fid,
                "feature_key": after.key or before.key or None,
                "message": (
                    f"feature id {fid} key changed from {before.key!r} to {after.key!r}; "
                    "feature keys are not renumberable"
                ),
            })

    base_key_to_id = {feature.key: feature.id for feature in base.features if feature.key}
    head_key_to_id = {feature.key: feature.id for feature in head.features if feature.key}
    for key in sorted(set(base_key_to_id) & set(head_key_to_id)):
        if base_key_to_id[key] != head_key_to_id[key]:
            errors.append({
                "code": "key_reassigned",
                "feature_id": head_key_to_id[key],
                "feature_key": key,
                "message": (
                    f"feature key {key!r} moved from id {base_key_to_id[key]} "
                    f"to id {head_key_to_id[key]} (ID/key swap or renumbering)"
                ),
            })

    for fid in sorted(set(base_by_id) & set(head_by_id)):
        before = base_by_id[fid]
        after = head_by_id[fid]
        if before.key or after.key:
            continue
        if before.title != after.title:
            errors.append({
                "code": "title_changed",
                "feature_id": fid,
                "feature_key": None,
                "message": (
                    f"keyless feature id {fid} title changed from {before.title!r} "
                    f"to {after.title!r}; keyless identities are not renumberable"
                ),
            })
    base_keyless_titles = {
        feature.title: feature.id for feature in base.features if not feature.key
    }
    for fid in sorted(head_by_id):
        if fid in base_by_id:
            continue
        after = head_by_id[fid]
        if after.key:
            continue
        original = base_keyless_titles.get(after.title)
        if original is not None:
            errors.append({
                "code": "title_reused",
                "feature_id": fid,
                "feature_key": None,
                "message": (
                    f"keyless feature #{fid} reuses the title {after.title!r} "
                    f"of keyless base feature #{original}; renumbering is forbidden"
                ),
            })

    if head.next_id < base.next_id:
        errors.append({
            "code": "next_id_regression",
            "message": (
                f"next_id regressed from {base.next_id} to {head.next_id}; "
                "next_id must be monotonically non-decreasing"
            ),
        })

    for fid in sorted(head_by_id):
        if fid in base_by_id:
            continue
        if fid < base.next_id:
            after = head_by_id[fid]
            errors.append({
                "code": "feature_id_below_next_id",
                "feature_id": fid,
                "feature_key": after.key or None,
                "message": (
                    f"new feature {after.key or '#' + str(fid)} (#{fid}) reuses an ID "
                    f"below base next_id ({base.next_id})"
                ),
            })

    live_statuses = {"Active", "Skeleton", "Experimental"}
    for fid in sorted(set(base_by_id) & set(head_by_id)):
        before = base_by_id[fid]
        after = head_by_id[fid]
        if before.status != after.status:
            if before.status == "Removed" and after.status != "Removed":
                errors.append({
                    "code": "lifecycle_resurrection",
                    "feature_id": fid,
                    "feature_key": before.key or after.key or None,
                    "message": (
                        f"feature {before.key or '#' + str(fid)} (#{fid}) resurrected "
                        f"from Removed to {after.status} without explicit approval"
                    ),
                })
            elif after.status not in UNIVERSAL_LEGAL_TRANSITIONS.get(before.status, frozenset()):
                if after.status == "Removed" and before.status in live_statuses:
                    errors.append({
                        "code": "lifecycle_skipped",
                        "feature_id": fid,
                        "feature_key": before.key or after.key or None,
                        "message": (
                            f"feature {before.key or '#' + str(fid)} (#{fid}) moved "
                            f"{before.status} -> Removed, skipping required Deprecated state"
                        ),
                    })
                else:
                    errors.append({
                        "code": "lifecycle_illegal",
                        "feature_id": fid,
                        "feature_key": before.key or after.key or None,
                        "message": (
                            f"illegal lifecycle transition for feature "
                            f"{before.key or '#' + str(fid)} (#{fid}): "
                            f"{before.status} -> {after.status}"
                        ),
                    })
        preserve_witnesses = (
            (before.status in live_statuses and after.status in live_statuses)
            or (before.status == "Deprecated" and after.status == "Deprecated")
        )
        if preserve_witnesses:
            base_w = Counter((w.kind, w.path, w.value) for w in before.witnesses)
            head_w = Counter((w.kind, w.path, w.value) for w in after.witnesses)
            removed_w = [t for t in sorted(base_w) if base_w[t] > head_w[t]]
            if removed_w:
                desc = ", ".join(f"{kind}:{path}:{value!r}" for kind, path, value in removed_w)
                errors.append({
                    "code": "witnesses_gutted",
                    "feature_id": fid,
                    "feature_key": before.key or after.key or None,
                    "message": (
                        f"feature {before.key or '#' + str(fid)} (#{fid}) removed "
                        f"witness(es): {desc}"
                    ),
                })
            base_tw = Counter((w.kind, w.path, w.value) for w in before.test_witnesses)
            head_tw = Counter((w.kind, w.path, w.value) for w in after.test_witnesses)
            removed_tw = [t for t in sorted(base_tw) if base_tw[t] > head_tw[t]]
            if removed_tw:
                desc = ", ".join(f"{kind}:{path}:{value!r}" for kind, path, value in removed_tw)
                errors.append({
                    "code": "test_witnesses_gutted",
                    "feature_id": fid,
                    "feature_key": before.key or after.key or None,
                    "message": (
                        f"feature {before.key or '#' + str(fid)} (#{fid}) removed "
                        f"test witness(es): {desc}"
                    ),
                })
    return errors


# ---------------------------------------------------------------------------
# Artifacts feature matrix schema parsing and validation
# ---------------------------------------------------------------------------


def _canonical_repo_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise SchemaError("path is missing or empty")
    if "\\" in raw:
        raise SchemaError(f"path {raw!r} must use forward slashes")
    if raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        raise SchemaError(f"path {raw!r} must be repository-relative")
    if any(ch in raw for ch in "*?[]{}"):
        raise SchemaError(f"path {raw!r} must be a single path without globs")
    if _has_ctrl(raw):
        raise SchemaError(f"path {raw!r} contains a control character")
    reserved = _reserved_path_segment(raw)
    if reserved is not None:
        raise SchemaError(
            f"path {raw!r} uses the reserved tooling or baseline directory {reserved!r}"
        )
    if not _is_safe_rel_path(raw) or raw == ".":
        raise SchemaError(f"path {raw!r} has an unsafe or empty segment")
    return raw


def _artifacts_id_number(value: Any, ctx: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value:
        raise SchemaError(f"{ctx}: id must be a non-empty string")
    import re

    match = re.fullmatch(r"AF-F-([0-9]{3,})", value)
    if match is None:
        raise SchemaError(f"{ctx}: id must match AF-F-NNN")
    number = int(match.group(1))
    if number < 1:
        raise SchemaError(f"{ctx}: id number must be at least 1")
    return value, number


def _require_artifacts_string(obj: dict[str, Any], field: str, ctx: str, *, allow_empty: bool = False) -> str:
    if field not in obj:
        raise SchemaError(f"{ctx}: missing required string field '{field}'")
    value = obj[field]
    if not isinstance(value, str):
        raise SchemaError(f"{ctx}: field '{field}' must be a string")
    if not allow_empty and not value.strip():
        raise SchemaError(f"{ctx}: field '{field}' must be non-empty")
    return value


def _parse_artifacts(text: str, source: str) -> ArtifactMatrix:
    obj = _strict_json_loads(text, f"feature matrix {source}")
    if not isinstance(obj, dict):
        raise SchemaError("feature matrix root must be a JSON object")
    _reject_unknown_fields(obj, ARTIFACTS_ROOT_FIELDS, "feature matrix")
    schema = obj.get("schema")
    if schema != ARTIFACTS_SCHEMA:
        raise SchemaError(
            f"unexpected feature matrix schema {schema!r} (expected {ARTIFACTS_SCHEMA!r})"
        )
    next_id = _require_u64(obj, "next_id", "feature matrix")
    if next_id < 1 or next_id > (1 << 53) - 1:
        raise SchemaError("feature matrix next_id must be a positive safe integer")

    snapshot = obj.get("snapshot")
    if not isinstance(snapshot, dict):
        raise SchemaError("feature matrix snapshot must be an object")
    _reject_unknown_fields(snapshot, ARTIFACTS_SNAPSHOT_FIELDS, "snapshot")
    _require_artifacts_string(snapshot, "label", "snapshot")
    _require_artifacts_string(snapshot, "version", "snapshot")
    workspace_crates = _require_u64(snapshot, "workspace_crates", "snapshot")
    if workspace_crates < 1:
        raise SchemaError("snapshot.workspace_crates must be a positive integer")

    domains_raw = obj.get("domains")
    if not isinstance(domains_raw, list) or not domains_raw:
        raise SchemaError("feature matrix domains must be a non-empty array")
    domain_ids: set[str] = set()
    domain_sections: set[int] = set()
    for index, domain in enumerate(domains_raw):
        ctx = f"domains[{index}]"
        if not isinstance(domain, dict):
            raise SchemaError(f"{ctx}: must be an object")
        _reject_unknown_fields(domain, ARTIFACTS_DOMAIN_FIELDS, ctx)
        domain_id = _require_artifacts_string(domain, "id", ctx)
        if domain_id in domain_ids:
            raise SchemaError(f"{ctx}: duplicate domain id {domain_id!r}")
        domain_ids.add(domain_id)
        section = _require_u64(domain, "section", ctx)
        if section < 1:
            raise SchemaError(f"{ctx}: section must be a positive integer")
        if section in domain_sections:
            raise SchemaError(f"{ctx}: duplicate section number {section}")
        domain_sections.add(section)
        _require_artifacts_string(domain, "title", ctx)
        if "intro" not in domain or not isinstance(domain["intro"], str):
            raise SchemaError(f"{ctx}: field 'intro' must be a string")

    features_raw = obj.get("features")
    if not isinstance(features_raw, list) or not features_raw:
        raise SchemaError("feature matrix features must be a non-empty array")
    features: list[ArtifactFeature] = []
    seen_ids: set[str] = set()
    previous_number = 0
    max_number = 0
    for index, item in enumerate(features_raw):
        ctx = f"features[{index}]"
        if not isinstance(item, dict):
            raise SchemaError(f"{ctx}: each feature entry must be an object")
        _reject_unknown_fields(item, ARTIFACTS_FEATURE_FIELDS, ctx)
        fid, number = _artifacts_id_number(item.get("id"), ctx)
        if fid in seen_ids:
            raise SchemaError(f"{ctx}: duplicate feature id {fid!r}")
        if number <= previous_number:
            raise SchemaError(
                f"{ctx}: ids must be strictly sorted ascending after {previous_number:03d}"
            )
        seen_ids.add(fid)
        previous_number = max(previous_number, number)
        max_number = max(max_number, number)
        label = fid
        title = _require_artifacts_string(item, "title", label)
        domain = _require_artifacts_string(item, "domain", label)
        if domain not in domain_ids:
            raise SchemaError(f"{label}: domain {domain!r} is not declared in domains")
        status = _require_artifacts_string(item, "status", label)
        if status not in ARTIFACTS_STATUSES:
            raise SchemaError(
                f"{label}: status must be one of {', '.join(ARTIFACTS_STATUSES)}"
            )
        modes_raw = item.get("modes")
        if not isinstance(modes_raw, list) or not modes_raw:
            raise SchemaError(f"{label}: modes must be a non-empty array")
        seen_modes: set[str] = set()
        modes: list[str] = []
        for mode in modes_raw:
            if not isinstance(mode, str) or mode not in ARTIFACTS_MODES:
                raise SchemaError(f"{label}: unknown mode {mode!r}")
            if mode in seen_modes:
                raise SchemaError(f"{label}: duplicate mode {mode!r}")
            seen_modes.add(mode)
            modes.append(mode)
        if "All" in seen_modes and len(seen_modes) > 1:
            raise SchemaError(f"{label}: mode 'All' cannot be combined with other modes")
        path = _canonical_repo_path(item.get("path"))
        gate = _require_artifacts_string(item, "gate", label)

        witnesses_raw = item.get("witnesses")
        if not isinstance(witnesses_raw, list):
            raise SchemaError(f"{label}: witnesses must be an array")
        if status != "Removed" and not witnesses_raw:
            raise SchemaError(f"{label}: live features need at least one witness")
        witnesses: list[ArtifactWitness] = []
        for witness_index, witness in enumerate(witnesses_raw):
            wctx = f"{label} witnesses[{witness_index}]"
            if not isinstance(witness, dict):
                raise SchemaError(f"{wctx}: witness must be an object")
            _reject_unknown_fields(witness, ARTIFACTS_WITNESS_FIELDS, wctx)
            witness_path = _canonical_repo_path(witness.get("path"))
            has_literal = "literal" in witness
            has_symbol = "symbol" in witness
            if has_literal == has_symbol:
                raise SchemaError(f"{wctx}: witness must carry exactly one of 'literal' or 'symbol'")
            literal = witness.get("literal") if has_literal else None
            symbol = witness.get("symbol") if has_symbol else None
            if has_literal and (not isinstance(literal, str) or not literal.strip()):
                raise SchemaError(f"{wctx}: literal must be a non-empty string")
            if has_symbol:
                import re

                if not isinstance(symbol, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", symbol):
                    raise SchemaError(f"{wctx}: symbol {symbol!r} is not an identifier")
            witnesses.append(ArtifactWitness(path=witness_path, literal=literal, symbol=symbol))

        notes = item.get("notes")
        if not isinstance(notes, str):
            raise SchemaError(f"{label}: field 'notes' must be a string")

        def string_array(field: str) -> tuple[str, ...]:
            value = item.get(field)
            if not isinstance(value, list):
                raise SchemaError(f"{label}: field '{field}' must be an array")
            seen: set[str] = set()
            output: list[str] = []
            for entry in value:
                if not isinstance(entry, str) or not entry.strip():
                    raise SchemaError(f"{label}: field '{field}' must hold non-empty strings")
                if entry in seen:
                    raise SchemaError(f"{label}: field '{field}' lists {entry!r} more than once")
                seen.add(entry)
                output.append(entry)
            return tuple(output)

        crates = string_array("crates")
        openapi_ops = string_array("openapi_ops")
        starter_apps = string_array("starter_apps")

        deprecated_in = item.get("deprecated_in", "")
        removed_in = item.get("removed_in", "")
        migration = item.get("migration", "")
        if not isinstance(deprecated_in, str):
            raise SchemaError(f"{label}: field 'deprecated_in' must be a string")
        if not isinstance(removed_in, str):
            raise SchemaError(f"{label}: field 'removed_in' must be a string")
        if not isinstance(migration, str):
            raise SchemaError(f"{label}: field 'migration' must be a string")
        has_replaced_by = "replaced_by" in item
        replaced_by = item.get("replaced_by")
        if replaced_by is not None and not isinstance(replaced_by, str):
            raise SchemaError(f"{label}: field 'replaced_by' must be null or a string")
        if status in ("Deprecated", "Removed"):
            if not deprecated_in.strip():
                raise SchemaError(f"{label}: {status} requires non-empty deprecated_in")
            if not migration.strip():
                raise SchemaError(f"{label}: {status} requires non-empty migration")
            if not has_replaced_by:
                raise SchemaError(f"{label}: {status} requires replaced_by")
            if replaced_by is not None:
                _artifacts_id_number(replaced_by, label)
                if replaced_by == fid:
                    raise SchemaError(f"{label}: replaced_by cannot point at itself")
            if status == "Removed" and not removed_in.strip():
                raise SchemaError(f"{label}: Removed requires non-empty removed_in")
        elif has_replaced_by and replaced_by is not None:
            if not isinstance(replaced_by, str):
                raise SchemaError(f"{label}: field 'replaced_by' must be null or a string")
            _artifacts_id_number(replaced_by, label)

        features.append(ArtifactFeature(
            id=fid,
            number=number,
            title=title,
            domain=domain,
            status=status,
            modes=tuple(modes),
            path=path,
            gate=gate,
            witnesses=tuple(witnesses),
            crates=crates,
            openapi_ops=openapi_ops,
            starter_apps=starter_apps,
            notes=notes,
            deprecated_in=deprecated_in,
            removed_in=removed_in,
            replaced_by=replaced_by,
            has_replaced_by=has_replaced_by,
            migration=migration,
        ))

    if next_id <= max_number:
        raise SchemaError(
            f"feature matrix invariant violated: next_id ({next_id}) "
            f"must be > max id number ({max_number})"
        )
    by_id = {feature.id: feature for feature in features}
    for feature in features:
        if (
            feature.status in ("Deprecated", "Removed")
            and isinstance(feature.replaced_by, str)
        ):
            target = by_id.get(feature.replaced_by)
            if target is None:
                raise SchemaError(
                    f"{feature.id}: replaced_by {feature.replaced_by!r} is not a tracked feature id"
                )
            if target.status == "Removed":
                raise SchemaError(
                    f"{feature.id}: replaced_by {feature.replaced_by!r} points to a Removed feature"
                )
        if isinstance(feature.replaced_by, str) and feature.replaced_by != feature.id:
            seen = {feature.id}
            cursor: str | None = feature.replaced_by
            while isinstance(cursor, str):
                if cursor in seen:
                    raise SchemaError(f"{feature.id}: replaced_by chain contains a cycle")
                seen.add(cursor)
                target = by_id.get(cursor)
                if target is None or not isinstance(target.replaced_by, str):
                    break
                cursor = target.replaced_by
    return ArtifactMatrix(schema=schema, next_id=next_id, features=tuple(features))


def _expand_modes(modes: tuple[str, ...]) -> set[str]:
    expanded: set[str] = set()
    for mode in modes:
        if mode == "All":
            expanded.update(ARTIFACTS_CONCRETE_MODES)
        else:
            expanded.add(mode)
    return expanded


def _validate_artifacts_live(matrix: ArtifactMatrix, root: Path) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for feature in sorted(matrix.features, key=lambda f: f.number):
        if feature.status != "Removed":
            try:
                exists, st = _walk_optional_contained(root, feature.path, f"{feature.id} path")
                if not exists or st is None:
                    raise SchemaError(f"{feature.id}: path {feature.path!r} does not exist")
            except SchemaError as exc:
                errors.append({
                    "code": "path_broken",
                    "feature_id": feature.id,
                    "message": str(exc),
                })
        if feature.status == "Removed":
            continue
        for witness in feature.witnesses:
            try:
                full, st = _walk_components(
                    Path(os.path.abspath(str(root))),
                    witness.path,
                    f"{feature.id} witness",
                )
                if not stat.S_ISREG(st.st_mode):
                    raise SchemaError(
                        f"{feature.id}: witness path {witness.path!r} is not a file"
                    )
                if st.st_size > MAX_FILE_BYTES:
                    raise SchemaError(
                        f"{feature.id}: witness path {witness.path!r} exceeds maximum size"
                    )
                content = full.read_bytes().decode("utf-8")
            except (SchemaError, OSError, UnicodeDecodeError) as exc:
                message = str(exc) if isinstance(exc, SchemaError) else (
                    f"{feature.id}: cannot read witness {witness.path!r}: {exc}"
                )
                errors.append({
                    "code": "witness_broken",
                    "feature_id": feature.id,
                    "message": message,
                })
                continue
            if witness.literal is not None:
                matched = witness.literal in content
                detail = f"literal {witness.literal!r}"
            else:
                assert witness.symbol is not None
                matched = _boundary_match(content, witness.symbol, _is_word_char)
                detail = f"symbol {witness.symbol!r}"
            if not matched:
                errors.append({
                    "code": "witness_broken",
                    "feature_id": feature.id,
                    "message": (
                        f"{feature.id}: stale witness, {witness.path!r} does not contain {detail}"
                    ),
                })
    return errors


def _compare_artifacts(base: ArtifactMatrix, head: ArtifactMatrix) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    base_by_id = {feature.id: feature for feature in base.features}
    head_by_id = {feature.id: feature for feature in head.features}

    if head.next_id < base.next_id:
        errors.append({
            "code": "next_id_regression",
            "message": (
                f"next_id regressed from {base.next_id} to {head.next_id}; "
                "next_id must be monotonically non-decreasing"
            ),
        })

    for fid in sorted(base_by_id, key=lambda value: base_by_id[value].number):
        before = base_by_id[fid]
        if fid not in head_by_id:
            errors.append({
                "code": "feature_deleted",
                "feature_id": fid,
                "message": f"feature {fid} was deleted; retired IDs must remain as tombstones",
            })
            continue
        after = head_by_id[fid]
        if after.title != before.title:
            errors.append({
                "code": "title_changed",
                "feature_id": fid,
                "message": (
                    f"feature {fid} title changed from {before.title!r} to {after.title!r} "
                    "(id reused or renumbered)"
                ),
            })
        if after.domain != before.domain:
            errors.append({
                "code": "domain_changed",
                "feature_id": fid,
                "message": (
                    f"feature {fid} moved domain from {before.domain!r} to {after.domain!r}"
                ),
            })

    for fid in sorted(head_by_id, key=lambda value: head_by_id[value].number):
        if fid in base_by_id:
            continue
        after = head_by_id[fid]
        if after.number < base.next_id:
            errors.append({
                "code": "feature_id_below_next_id",
                "feature_id": fid,
                "message": (
                    f"new feature {fid} was allocated below the base next_id {base.next_id} "
                    "(reused or retired id)"
                ),
            })
    base_titles = {feature.title: feature.id for feature in base.features}
    for fid in sorted(head_by_id, key=lambda value: head_by_id[value].number):
        if fid in base_by_id:
            continue
        after = head_by_id[fid]
        original = base_titles.get(after.title)
        if original is not None and original != fid:
            errors.append({
                "code": "title_reused",
                "feature_id": fid,
                "message": (
                    f"feature {fid} reuses the title of base feature {original}; "
                    "renumbering is forbidden"
                ),
            })

    for fid in sorted(set(base_by_id) & set(head_by_id), key=lambda value: base_by_id[value].number):
        before = base_by_id[fid]
        after = head_by_id[fid]
        if before.status == "Removed" and after.status != "Removed":
            errors.append({
                "code": "lifecycle_resurrection",
                "feature_id": fid,
                "message": f"feature {fid} was Removed at base and cannot return as {after.status}",
            })
        elif before.status == "Deprecated" and after.status not in ("Deprecated", "Removed"):
            errors.append({
                "code": "lifecycle_illegal",
                "feature_id": fid,
                "message": f"feature {fid} was Deprecated at base and cannot return as {after.status}",
            })
        elif before.status in ARTIFACTS_LIVE_STATUSES:
            if after.status == "Removed":
                errors.append({
                    "code": "lifecycle_skipped",
                    "feature_id": fid,
                    "message": (
                        f"feature {fid} moved directly from {before.status} to Removed "
                        "without passing through Deprecated"
                    ),
                })
            elif before.status == "Active" and after.status == "Experimental":
                errors.append({
                    "code": "lifecycle_illegal",
                    "feature_id": fid,
                    "message": f"feature {fid} downgraded from Active to Experimental",
                })
            elif after.status == "Deprecated" and (
                not after.deprecated_in.strip()
                or not after.migration.strip()
                or not after.has_replaced_by
            ):
                errors.append({
                    "code": "lifecycle_illegal",
                    "feature_id": fid,
                    "message": (
                        f"feature {fid} became Deprecated without deprecated_in, "
                        "replaced_by and migration"
                    ),
                })
        preserve_coverage = (
            (before.status in ARTIFACTS_LIVE_STATUSES and after.status in ARTIFACTS_LIVE_STATUSES)
            or (before.status == "Deprecated" and after.status == "Deprecated")
        )
        if preserve_coverage:
            lost_modes = sorted(_expand_modes(before.modes) - _expand_modes(after.modes))
            if lost_modes:
                errors.append({
                    "code": "mode_lost",
                    "feature_id": fid,
                    "message": f"feature {fid} lost mode(s): {', '.join(lost_modes)}",
                })
            base_w = Counter(
                (w.path, w.literal, w.symbol) for w in before.witnesses
            )
            head_w = Counter(
                (w.path, w.literal, w.symbol) for w in after.witnesses
            )
            removed_w = [
                entry
                for entry in sorted(
                    base_w,
                    key=lambda value: (
                        value[0],
                        value[1] or "",
                        value[2] or "",
                    ),
                )
                if base_w[entry] > head_w[entry]
            ]
            if removed_w:
                description = ", ".join(
                    f"{path}:{'literal ' + repr(literal) if literal is not None else 'symbol ' + repr(symbol)}"
                    for path, literal, symbol in removed_w
                )
                errors.append({
                    "code": "witnesses_gutted",
                    "feature_id": fid,
                    "message": f"feature {fid} removed witness(es): {description}",
                })
    return errors


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


def _parse_matrix(text: str, source: str) -> UniversalMatrix | ArtifactMatrix:
    try:
        obj = _strict_json_loads(text, f"feature matrix {source}")
    except SchemaError:
        raise
    if not isinstance(obj, dict):
        raise SchemaError("feature matrix root must be a JSON object")
    schema = obj.get("schema")
    if schema == UNIVERSAL_SCHEMA:
        return _parse_universal(text, source)
    if schema == ARTIFACTS_SCHEMA:
        return _parse_artifacts(text, source)
    raise SchemaError(
        f"unsupported feature matrix schema {schema!r} "
        f"(expected {UNIVERSAL_SCHEMA!r} or {ARTIFACTS_SCHEMA!r})"
    )


def _error_sort_key(error: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(error.get("code", "")),
        str(error.get("feature_id", "")),
        str(error.get("message", "")),
    )


def _run(root_arg: str, matrix_arg: str, base_root_arg: str | None) -> tuple[list[dict[str, Any]], str]:
    rel = _normalized_matrix_path(matrix_arg)
    root = Path(os.path.abspath(root_arg))
    if not root.is_dir():
        raise SchemaError(f"repository root is not a directory: {root_arg}")
    head_text = _read_text_file(root, rel, "feature matrix")
    head = _parse_matrix(head_text, rel)

    errors: list[dict[str, Any]] = []
    base: UniversalMatrix | ArtifactMatrix | None = None
    if base_root_arg is not None:
        if not base_root_arg.strip():
            raise SchemaError("base root must not be empty")
        base_root = Path(os.path.abspath(base_root_arg))
        if not base_root.is_dir():
            raise SchemaError(f"base root is not a directory: {base_root_arg}")
        base_text = _read_text_file(base_root, rel, "base feature matrix")
        base = _parse_matrix(base_text, f"base {rel}")
        if base.schema != head.schema:
            raise SchemaError(
                f"feature matrix schema changed between base ({base.schema!r}) and head ({head.schema!r})"
            )
        if isinstance(base, UniversalMatrix) and isinstance(head, UniversalMatrix):
            errors.extend(_compare_universal(base, head))
        elif isinstance(base, ArtifactMatrix) and isinstance(head, ArtifactMatrix):
            errors.extend(_compare_artifacts(base, head))
        else:
            raise SchemaError("base and head feature matrix schemas do not match")
    if isinstance(head, UniversalMatrix):
        errors.extend(_validate_universal_witnesses(head, root))
        counts = Counter(feature.status for feature in head.features)
        summary = (
            f"feature-matrix: ok ({len(head.features)} features, next_id {head.next_id}, "
            f"Active {counts.get('Active', 0)}, Deprecated {counts.get('Deprecated', 0)}, "
            f"Removed {counts.get('Removed', 0)}, schema {head.schema})"
        )
    else:
        errors.extend(_validate_artifacts_live(head, root))
        counts = Counter(feature.status for feature in head.features)
        summary = (
            f"feature-matrix: ok ({len(head.features)} features, next_id {head.next_id}, "
            f"Active {counts.get('Active', 0)}, Deprecated {counts.get('Deprecated', 0)}, "
            f"Removed {counts.get('Removed', 0)}, schema {head.schema})"
        )
    if base is not None:
        summary += " (compared with base)"
    errors.sort(key=_error_sort_key)
    return errors, summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate a repository Feature Matrix and optionally compare it with "
            "a base checkout across the same relative matrix path."
        )
    )
    parser.add_argument("--root", default=".", help="current repository root (default: .)")
    parser.add_argument(
        "--matrix",
        default="features.json",
        help="safe relative path to the Feature Matrix (default: features.json)",
    )
    parser.add_argument(
        "--base-root",
        default=None,
        help="optional base repository checkout root for the historical ratchet",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    try:
        errors, summary = _run(args.root, args.matrix, args.base_root)
    except SchemaError as exc:
        message = str(exc)
        if not message.startswith("feature matrix") and not message.startswith("base "):
            message = f"feature matrix: {message}"
        print(f"schema_error: {message}", file=sys.stderr)
        return 2
    if errors:
        for error in errors:
            print(f"{error['code']}: {error['message']}", file=sys.stderr)
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

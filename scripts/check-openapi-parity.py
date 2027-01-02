#!/usr/bin/env python3
"""Prevent unapproved OpenAPI operation removals between releases.

Compares one or more OpenAPI JSON or YAML files against the latest matching release tag (or
`--base REF`). If an HTTP method and path disappears, CI fails until a row in
`parity/openapi-removals.tsv` records what was removed, why, who approved it and when.

Operations are identified by canonical `METHOD /path` pairs per surface (spec file), so a
document that omits `operationId` is still checked, and removing an operation from one of
several specs is never hidden by the same path surviving in another spec. Local Path Item
`$ref` aliases, such as `#/paths/~1router~1v1~1models` or `#/components/pathItems/Model`,
resolve inside the same document so every published path is counted.

Parsing fails closed: malformed JSON or YAML, a missing or non-mapping top-level document or
`paths` section, malformed JSON Pointers and unsupported YAML constructs raise `ValueError`
instead of being treated as an empty API.

YAML is parsed with PyYAML when available. The standard-library fallback parses simple block
and flow mappings, JSON-in-YAML, and quoted scalars, and raises `ValueError` on constructs it
does not support rather than silently counting zero operations.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import unquote

try:
    import yaml as _yaml
except Exception:  # pragma: no cover - exercised by tests that disable PyYAML
    _yaml = None

DEFAULT_REMOVALS = Path("parity") / "openapi-removals.tsv"
METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
_HEADER = ["kind", "name", "why", "approved_by", "date"]
_KINDS = ("openapi",)


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if quote:
            if ch == quote and (idx == 0 or line[idx - 1] != "\\"):
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _split_mapping_line(line: str) -> tuple[str, str] | None:
    """Split a YAML mapping line into its key and value text, respecting quoted keys."""
    quote: str | None = None
    for idx, ch in enumerate(line):
        if quote:
            if ch == quote and (idx == 0 or line[idx - 1] != "\\"):
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == ":" and (idx + 1 == len(line) or line[idx + 1].isspace()):
            key_text = line[:idx].strip()
            rest = line[idx + 1 :].strip()
            return _parse_yaml_key(key_text), rest
    return None


def _parse_yaml_key(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return _parse_yaml_scalar(text)
    return text


def _parse_yaml_scalar(text: str) -> str:
    value = text.strip()
    if not value:
        return ""
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    if value.startswith('"'):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as error:
            raise ValueError(f"unterminated or invalid double-quoted YAML scalar {value!r}") from error
        if not isinstance(parsed, str):
            raise ValueError(f"expected a string YAML scalar, got {value!r}")
        return parsed
    if value[0] in "[{&*!|>@`%":
        raise ValueError(f"unsupported YAML construct {value!r}")
    if value in ("~", "null", "Null", "NULL"):
        return ""
    return value


def _split_top_level(text: str, separator: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    quote: str | None = None
    index = 0
    while index < len(text):
        ch = text[index]
        if quote:
            current.append(ch)
            if quote == '"' and ch == "\\" and index + 1 < len(text):
                index += 1
                current.append(text[index])
            elif ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            current.append(ch)
        elif ch in "{[":
            depth += 1
            current.append(ch)
        elif ch in "}]":
            depth -= 1
            current.append(ch)
        elif ch == separator and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
        index += 1
    if quote:
        raise ValueError(f"unterminated quote in YAML flow collection {text!r}")
    if depth != 0:
        raise ValueError(f"unbalanced brackets in YAML flow collection {text!r}")
    parts.append("".join(current))
    return parts


def _split_flow_pair(item: str) -> tuple[str, str]:
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(item):
        ch = item[index]
        if quote:
            if quote == '"' and ch == "\\" and index + 1 < len(item):
                index += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
        elif ch == ":" and depth == 0:
            return item[:index].strip(), item[index + 1 :].strip()
        index += 1
    raise ValueError(f"unsupported YAML flow mapping item {item!r}")


def _parse_flow_mapping(text: str) -> dict[str, object]:
    value = text.strip()
    if not (value.startswith("{") and value.endswith("}")):
        raise ValueError(f"unsupported YAML flow value {value!r}")
    inner = value[1:-1].strip()
    result: dict[str, object] = {}
    if not inner:
        return result
    for item in _split_top_level(inner, ","):
        if not item.strip():
            continue
        key_text, value_text = _split_flow_pair(item)
        key = _parse_yaml_key(key_text)
        stripped = value_text.strip()
        if stripped.startswith("{"):
            result[key] = _parse_flow_mapping(stripped)
        elif stripped.startswith("["):
            raise ValueError(f"unsupported YAML flow sequence {stripped!r}")
        else:
            result[key] = _parse_yaml_scalar(stripped)
    return result


def _yaml_document_lines(raw: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    for raw_line in raw.splitlines():
        line = _strip_yaml_comment(raw_line).rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        if stripped in ("---", "..."):
            continue
        if line[: len(line) - len(line.lstrip())].count("\t"):
            raise ValueError("tab indentation in YAML is not supported")
        indent = len(line) - len(line.lstrip())
        lines.append((indent, stripped))
    return lines


def _parse_yaml_block(
    lines: list[tuple[int, str]], index: int, indent: int
) -> tuple[dict[str, object], int]:
    result: dict[str, object] = {}
    while index < len(lines):
        line_indent, text = lines[index]
        if line_indent < indent:
            break
        if line_indent > indent:
            raise ValueError(f"unexpected indentation in YAML near {text!r}")
        if text.startswith("- ") or text == "-":
            raise ValueError("YAML block sequences are not supported by the fallback parser")
        parsed = _split_mapping_line(text)
        if not parsed:
            raise ValueError(f"unsupported YAML line {text!r}")
        key, rest = parsed
        index += 1
        if rest == "":
            if index < len(lines) and lines[index][0] > indent:
                child_indent = lines[index][0]
                child, index = _parse_yaml_block(lines, index, child_indent)
                result[key] = child
            else:
                result[key] = None
        else:
            if rest.startswith("{"):
                result[key] = _parse_flow_mapping(rest)
            elif rest.startswith("["):
                raise ValueError(f"unsupported YAML flow sequence {rest!r}")
            else:
                result[key] = _parse_yaml_scalar(rest)
            if index < len(lines) and lines[index][0] > indent:
                raise ValueError(f"unsupported nested block after scalar {text!r}")
    return result, index


def _yaml_fallback_document(raw: str) -> object:
    stripped = raw.strip()
    if not stripped:
        raise ValueError("empty YAML document")
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            if stripped.startswith("{") and stripped.endswith("}"):
                return _parse_flow_mapping(stripped)
            raise ValueError(f"invalid JSON/YAML flow document: {stripped[:80]!r}") from None
    lines = _yaml_document_lines(raw)
    if not lines:
        raise ValueError("empty YAML document")
    if lines[0][0] != 0:
        raise ValueError("top-level YAML document must start at column zero")
    if lines[0][1].startswith("- ") or lines[0][1] == "-":
        raise ValueError("YAML block sequences are not supported by the fallback parser")
    document, _ = _parse_yaml_block(lines, 0, 0)
    return document


def _decode_pointer_token(token: str) -> str:
    decoded = unquote(token)
    index = 0
    while index < len(decoded):
        if decoded[index] == "~":
            if index + 1 >= len(decoded) or decoded[index + 1] not in ("0", "1"):
                raise ValueError(f"invalid JSON Pointer escape in token {token!r}")
            index += 2
            continue
        index += 1
    return decoded.replace("~1", "/").replace("~0", "~")


def _decode_pointer(ref: str) -> list[str]:
    if ref == "#":
        return []
    if not ref.startswith("#/"):
        raise ValueError(f"not a local JSON pointer: {ref!r}")
    return [_decode_pointer_token(part) for part in ref[2:].split("/")]


def _resolve_path_item(document: Mapping[str, object], ref: str, spec_path: str) -> object:
    if not ref.startswith("#"):
        raise ValueError(f"{spec_path}: external Path Item $ref {ref!r} is not supported")
    if ref == "#":
        raise ValueError(f"{spec_path}: malformed Path Item $ref {ref!r}")
    try:
        tokens = _decode_pointer(ref)
    except ValueError as error:
        raise ValueError(f"{spec_path}: malformed Path Item $ref {ref!r}: {error}") from error
    if len(tokens) == 2 and tokens[0] == "paths":
        paths = document.get("paths")
        if not isinstance(paths, dict) or tokens[1] not in paths:
            raise ValueError(f"{spec_path}: Path Item $ref {ref!r} resolves to nothing")
        return paths[tokens[1]]
    if len(tokens) == 3 and tokens[0] == "components" and tokens[1] == "pathItems":
        components = document.get("components")
        path_items = components.get("pathItems") if isinstance(components, dict) else None
        if not isinstance(path_items, dict) or tokens[2] not in path_items:
            raise ValueError(f"{spec_path}: Path Item $ref {ref!r} resolves to nothing")
        return path_items[tokens[2]]
    raise ValueError(
        f"{spec_path}: unsupported or malformed Path Item $ref {ref!r}; "
        "expected #/paths/<key> or #/components/pathItems/<key>"
    )


def _path_item_methods(
    document: Mapping[str, object],
    item: object,
    ref_seen: frozenset[str],
    spec_path: str,
) -> set[str]:
    methods: set[str] = set()
    if not isinstance(item, dict):
        raise ValueError(f"{spec_path}: a Path Item is not a mapping")
    for key, value in item.items():
        if isinstance(key, str) and key.lower() in METHODS:
            if not isinstance(value, Mapping):
                raise ValueError(f"{spec_path}: operation {key!r} on a Path Item is not a mapping")
            methods.add(key.upper())
    ref = item.get("$ref")
    if isinstance(ref, str):
        if ref in ref_seen:
            raise ValueError(f"{spec_path}: cyclic Path Item $ref {ref!r}")
        target = _resolve_path_item(document, ref, spec_path)
        methods |= _path_item_methods(document, target, ref_seen | {ref}, spec_path)
    return methods


def _document_operations(document: object, spec_path: str) -> set[str]:
    if not isinstance(document, dict):
        raise ValueError(f"{spec_path}: OpenAPI document is not a mapping")
    if "paths" not in document or not isinstance(document["paths"], dict):
        raise ValueError(f"{spec_path}: OpenAPI document has no `paths` mapping")
    paths = document["paths"]
    operations: set[str] = set()
    for path, item in paths.items():
        if not isinstance(path, str):
            raise ValueError(f"{spec_path}: a paths key is not a string")
        for method in _path_item_methods(document, item, frozenset(), spec_path):
            operations.add(f"{method} {path}")
    return operations


def _parse_json_operations(raw: str, spec_path: str) -> set[str]:
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"{spec_path}: invalid JSON: {error}") from error
    return _document_operations(document, spec_path)


def _parse_yaml_operations(raw: str, spec_path: str) -> set[str]:
    if _yaml is not None:
        try:
            document = _yaml.safe_load(raw)
        except Exception as error:
            raise ValueError(f"{spec_path}: invalid YAML: {error}") from error
    else:
        try:
            document = _yaml_fallback_document(raw)
        except ValueError as error:
            raise ValueError(f"{spec_path}: invalid or unsupported YAML: {error}") from error
    return _document_operations(document, spec_path)


def parse_operations(raw: str, spec_path: str) -> set[str]:
    if spec_path.endswith((".yaml", ".yml")):
        return _parse_yaml_operations(raw, spec_path)
    return _parse_json_operations(raw, spec_path)


def load_removals(path: Path | None = None) -> set[tuple[str, str]]:
    path = path or (Path.cwd() / DEFAULT_REMOVALS)
    allowed: set[tuple[str, str]] = set()
    if not path.exists():
        return allowed
    header_seen = False
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = [part.strip() for part in line.split("\t")]
        if not header_seen:
            header_seen = True
            if fields != _HEADER:
                raise SystemExit(
                    f"{path}:{lineno}: expected header row: " + "\t".join(_HEADER)
                )
            continue
        if len(fields) != 5 or any(not field for field in fields):
            raise SystemExit(
                f"{path}:{lineno}: expected 5 non-empty tab-separated fields: kind, name, why, approved_by, date"
            )
        if fields[0] not in _KINDS:
            raise SystemExit(
                f"{path}:{lineno}: unknown kind {fields[0]!r}; expected one of {', '.join(_KINDS)}"
            )
        allowed.add((fields[0], fields[1]))
    return allowed


def latest_tag(root: Path, spec_paths: list[str], pattern: str = "v*") -> str | None:
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "versionsort.suffix=-",
            "tag",
            "--list",
            pattern,
            "--sort=-v:refname",
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or "unable to list git tags"
        raise SystemExit(f"Git tag lookup failed: {detail}")
    for tag in proc.stdout.splitlines():
        if all(
            subprocess.run(
                ["git", "-C", str(root), "cat-file", "-e", f"{tag}:{spec}"],
                capture_output=True,
            ).returncode == 0
            for spec in spec_paths
        ):
            return tag
    return None


def read_git_ops(root: Path, ref: str, spec_paths: list[str]) -> dict[str, set[str]]:
    surfaces: dict[str, set[str]] = {}
    for spec in spec_paths:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{ref}:{spec}"],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            detail = proc.stderr.strip() or f"cannot read {spec} at {ref}"
            raise SystemExit(f"Git lookup failed for {ref}: {detail}")
        surfaces[spec] = parse_operations(proc.stdout, spec)
    return surfaces


def read_worktree_ops(root: Path, spec_paths: list[str]) -> dict[str, set[str]]:
    surfaces: dict[str, set[str]] = {}
    for spec in spec_paths:
        surfaces[spec] = parse_operations((root / spec).read_text(encoding="utf-8"), spec)
    return surfaces


def _as_surfaces(ops: set[str] | Mapping[str, set[str]]) -> dict[str, set[str]]:
    if isinstance(ops, Mapping):
        return {str(spec): set(values) for spec, values in ops.items()}
    return {"": set(ops)}


def diff_ops(
    old_ops: set[str] | Mapping[str, set[str]],
    new_ops: set[str] | Mapping[str, set[str]],
    allowed: set[tuple[str, str]] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    allowed = allowed or set()
    old_surfaces = _as_surfaces(old_ops)
    new_surfaces = _as_surfaces(new_ops)
    specs = sorted(set(old_surfaces) | set(new_surfaces))
    include_spec = len(specs) > 1
    added: set[str] = set()
    missing: set[str] = set()
    approved: set[str] = set()
    for spec in specs:
        old = old_surfaces.get(spec, set())
        new = new_surfaces.get(spec, set())
        for op in new - old:
            name = f"{spec}:{op}" if include_spec else op
            added.add(f"openapi:{name}")
        for op in old - new:
            name = f"{spec}:{op}" if include_spec else op
            entry = f"openapi:{name}"
            if ("openapi", name) in allowed:
                approved.add(entry)
            else:
                missing.add(entry)
    return sorted(added), sorted(missing), sorted(approved)


def format_one_line(added: list[str], missing: list[str], approved: list[str]) -> str:
    extra = f"; approved removals: {len(approved)}" if approved else ""
    return (
        f"added ({len(added)}): {', '.join(added) if added else 'none'}; "
        f"missing ({len(missing)}): {', '.join(missing) if missing else 'none'}{extra}"
    )


def _operation_count(ops: set[str] | Mapping[str, set[str]]) -> int:
    if isinstance(ops, Mapping):
        return sum(len(values) for values in ops.values())
    return len(ops)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="check current OpenAPI files against latest release tag")
    mode.add_argument("--diff", nargs="+", metavar="REF", help="compare REF to HEAD, or OLD_REF to NEW_REF")
    parser.add_argument("--spec", action="append", required=True, help="OpenAPI JSON/YAML path relative to repo root")
    parser.add_argument("--root", default=".", help="repository root directory (defaults to the working directory)")
    parser.add_argument("--tag-pattern", default="v*", help="git tag glob for release lookup")
    parser.add_argument("--base", metavar="REF", help="override the baseline git ref used by --check")
    parser.add_argument("--strict", action="store_true", help="exit non-zero if --diff finds missing operations")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    allowed = load_removals(root / DEFAULT_REMOVALS)
    if args.diff:
        if args.base:
            parser.error("--base cannot be used with --diff")
        if len(args.diff) not in (1, 2):
            parser.error("--diff accepts one or two git refs")
        old_ref, new_ref = (args.diff[0], "HEAD") if len(args.diff) == 1 else args.diff
        added, missing, approved = diff_ops(
            read_git_ops(root, old_ref, args.spec),
            read_git_ops(root, new_ref, args.spec),
            allowed,
        )
        print(format_one_line(added, missing, approved))
        return int(args.strict and bool(missing))

    tag = args.base or latest_tag(root, args.spec, args.tag_pattern)
    if not tag:
        raise SystemExit(f"No tag matching {args.tag_pattern!r} contains {args.spec}; pass --base REF")
    old_ops = read_git_ops(root, tag, args.spec)
    new_ops = read_worktree_ops(root, args.spec)
    added, missing, approved = diff_ops(old_ops, new_ops, allowed)
    if missing:
        raise SystemExit(
            f"OpenAPI parity ratchet failed against {tag}. Missing operations require an approved row in parity/openapi-removals.tsv:\n"
            + "\n".join(f"  - {item}" for item in missing)
        )
    print(
        f"openapi parity ok vs {tag}: operations={_operation_count(new_ops)}; "
        f"added={len(added)}; approved removals={len(approved)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Prevent unapproved OpenAPI operation removals between releases.

Compares one or more OpenAPI JSON or YAML files against the latest matching release tag (or
`--base REF`). If an HTTP method and path disappears, CI fails until a row in
`parity/openapi-removals.tsv` records what was removed, why, who approved it and when.

Operations are identified by canonical `METHOD /path` pairs, so a document that omits
`operationId` is still checked. Local Path Item `$ref` aliases, such as
`#/paths/~1router~1v1~1models` or `#/components/pathItems/Model`, resolve inside the same
document so every published path is counted.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote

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
            key = line[:idx].strip().strip("'\"")
            rest = line[idx + 1 :].strip()
            return key, rest
    return None


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _decode_pointer_token(token: str) -> str:
    return unquote(unquote(token)).replace("~1", "/").replace("~0", "~")


def _decode_pointer(ref: str) -> list[str]:
    if ref == "#":
        return []
    if not ref.startswith("#/"):
        raise ValueError(f"not a local JSON pointer: {ref!r}")
    return [_decode_pointer_token(part) for part in ref[2:].split("/")]


def _json_pointer(document: object, ref: str, spec_path: str) -> object:
    if not ref.startswith("#"):
        raise ValueError(f"{spec_path}: external Path Item $ref {ref!r} is not supported")
    node: object = document
    for token in _decode_pointer(ref):
        if isinstance(node, dict):
            if token not in node:
                raise ValueError(f"{spec_path}: Path Item $ref {ref!r} resolves to nothing")
            node = node[token]
        elif isinstance(node, list):
            try:
                node = node[int(token)]
            except (ValueError, IndexError) as error:
                raise ValueError(f"{spec_path}: Path Item $ref {ref!r} resolves to nothing") from error
        else:
            raise ValueError(f"{spec_path}: Path Item $ref {ref!r} resolves to nothing")
    return node


def _json_path_item_methods(
    document: object, item: object, ref_seen: frozenset[str], spec_path: str
) -> set[str]:
    methods: set[str] = set()
    if not isinstance(item, dict):
        raise ValueError(f"{spec_path}: a Path Item is not a mapping")
    for key in item:
        if key.lower() in METHODS:
            methods.add(key.upper())
    ref = item.get("$ref")
    if isinstance(ref, str):
        if ref in ref_seen:
            raise ValueError(f"{spec_path}: cyclic Path Item $ref {ref!r}")
        target = _json_pointer(document, ref, spec_path)
        methods |= _json_path_item_methods(document, target, ref_seen | {ref}, spec_path)
    return methods


def _parse_json_operations(raw: str, spec_path: str) -> set[str]:
    document = json.loads(raw)
    paths = document.get("paths") if isinstance(document, dict) else None
    if not isinstance(paths, dict):
        return set()
    operations: set[str] = set()
    for path, item in paths.items():
        for method in _json_path_item_methods(document, item, frozenset(), spec_path):
            operations.add(f"{method} {path}")
    return operations


def _yaml_document_lines(raw: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    for raw_line in raw.splitlines():
        line = _strip_yaml_comment(raw_line).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        lines.append((indent, line.strip()))
    return lines


def _yaml_child_block(lines: list[tuple[int, str]], start: int, parent_indent: int) -> list[tuple[int, str]]:
    block: list[tuple[int, str]] = []
    for indent, text in lines[start + 1 :]:
        if indent <= parent_indent:
            break
        block.append((indent, text))
    return block


def _yaml_section_block(lines: list[tuple[int, str]], section: str) -> list[tuple[int, str]]:
    for index, (indent, text) in enumerate(lines):
        if indent != 0:
            continue
        parsed = _split_mapping_line(text)
        if parsed and parsed[0] == section and parsed[1] in ("", "{}"):
            return _yaml_child_block(lines, index, indent)
    return []


def _parse_yaml_entry(child_lines: list[tuple[int, str]]) -> dict[str, object]:
    methods: set[str] = set()
    ref: str | None = None
    if not child_lines:
        return {"methods": methods, "ref": ref}
    child_indent = min(indent for indent, _ in child_lines)
    for indent, text in child_lines:
        if indent != child_indent or text.startswith("- "):
            continue
        parsed = _split_mapping_line(text)
        if not parsed:
            continue
        key, rest = parsed
        lowered = key.lower()
        if lowered in METHODS:
            if rest == "" or rest.replace(" ", "") == "{}":
                methods.add(lowered.upper())
        elif key == "$ref" and rest:
            ref = _unquote(rest)
    return {"methods": methods, "ref": ref}


def _parse_yaml_entries(block: list[tuple[int, str]], key_filter) -> dict[str, dict[str, object]]:
    entries: dict[str, dict[str, object]] = {}
    if not block:
        return entries
    entry_indent = min(indent for indent, _ in block)
    current: str | None = None
    child_lines: dict[str, list[tuple[int, str]]] = {}
    for indent, text in block:
        if indent == entry_indent:
            parsed = _split_mapping_line(text)
            if parsed and key_filter(parsed[0]):
                current = parsed[0]
                child_lines[current] = []
            else:
                current = None
        elif current is not None and indent > entry_indent:
            child_lines[current].append((indent, text))
    for key, lines in child_lines.items():
        entries[key] = _parse_yaml_entry(lines)
    return entries


def _parse_yaml_operations(raw: str, spec_path: str) -> set[str]:
    lines = _yaml_document_lines(raw)
    paths = _parse_yaml_entries(_yaml_section_block(lines, "paths"), lambda key: key.startswith("/"))

    components = _yaml_section_block(lines, "components")
    path_items: dict[str, dict[str, object]] = {}
    if components:
        component_indent = min(indent for indent, _ in components)
        path_items_block: list[tuple[int, str]] = []
        for index, (indent, text) in enumerate(components):
            if indent != component_indent:
                continue
            parsed = _split_mapping_line(text)
            if parsed and parsed[0] == "pathItems" and parsed[1] in ("", "{}"):
                path_items_block = _yaml_child_block(components, index, indent)
                break
        path_items = _parse_yaml_entries(path_items_block, lambda key: bool(key))

    resolved: dict[str, set[str]] = {}

    def resolve(key: str, entry: dict[str, object], seen: frozenset[str]) -> set[str]:
        if key in resolved:
            return resolved[key]
        methods = set(entry["methods"])  # type: ignore[arg-type]
        ref = entry.get("ref")
        if isinstance(ref, str) and ref:
            if ref in seen:
                raise ValueError(f"{spec_path}: cyclic Path Item $ref {ref!r}")
            if ref.startswith("#/paths/"):
                target_key = _decode_pointer_token(ref[len("#/paths/") :])
                if target_key not in paths:
                    raise ValueError(f"{spec_path}: Path Item $ref {ref!r} resolves to nothing")
                methods |= resolve(target_key, paths[target_key], seen | {ref})
            elif ref.startswith("#/components/pathItems/"):
                name = _decode_pointer_token(ref[len("#/components/pathItems/") :])
                if name not in path_items:
                    raise ValueError(f"{spec_path}: Path Item $ref {ref!r} resolves to nothing")
                methods |= resolve(name, path_items[name], seen | {ref})
            elif ref.startswith("#/"):
                raise ValueError(f"{spec_path}: unsupported local Path Item $ref {ref!r}")
            else:
                raise ValueError(f"{spec_path}: external Path Item $ref {ref!r} is not supported")
        resolved[key] = methods
        return methods

    operations: set[str] = set()
    for path, entry in paths.items():
        for method in resolve(path, entry, frozenset()):
            operations.add(f"{method} {path}")
    return operations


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


def read_git_ops(root: Path, ref: str, spec_paths: list[str]) -> set[str]:
    ops: set[str] = set()
    for spec in spec_paths:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{ref}:{spec}"],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            detail = proc.stderr.strip() or f"cannot read {spec} at {ref}"
            raise SystemExit(f"Git lookup failed for {ref}: {detail}")
        ops.update(parse_operations(proc.stdout, spec))
    return ops


def read_worktree_ops(root: Path, spec_paths: list[str]) -> set[str]:
    ops: set[str] = set()
    for spec in spec_paths:
        ops.update(parse_operations((root / spec).read_text(encoding="utf-8"), spec))
    return ops


def diff_ops(
    old_ops: set[str], new_ops: set[str], allowed: set[tuple[str, str]] | None = None
) -> tuple[list[str], list[str], list[str]]:
    allowed = allowed or set()
    added = [f"openapi:{op}" for op in sorted(new_ops - old_ops)]
    missing: list[str] = []
    approved: list[str] = []
    for op in sorted(old_ops - new_ops):
        (approved if ("openapi", op) in allowed else missing).append(f"openapi:{op}")
    return added, missing, approved


def format_one_line(added: list[str], missing: list[str], approved: list[str]) -> str:
    extra = f"; approved removals: {len(approved)}" if approved else ""
    return (
        f"added ({len(added)}): {', '.join(added) if added else 'none'}; "
        f"missing ({len(missing)}): {', '.join(missing) if missing else 'none'}{extra}"
    )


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
    print(f"openapi parity ok vs {tag}: operations={len(new_ops)}; added={len(added)}; approved removals={len(approved)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

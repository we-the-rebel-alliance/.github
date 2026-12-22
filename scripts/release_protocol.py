#!/usr/bin/env python3
"""The shared release protocol gate for every non-legacy repository.

The gate validates the beta tag line, the manifest version, the annotated tag object, the default-branch
ancestor and the next patch number. The caller checks the exact commit's `ci` check separately with the
GitHub API, because that needs the job token and the checks permission.

Run: python3 scripts/release_protocol.py gate --tag beta-v0.0.0 --default-branch master --commit <sha>
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

BETA_TAG = re.compile(r"^beta-v0\.0\.(\d+)$")
BETA_VERSION = re.compile(r"^0\.0\.(\d+)-beta$")
KINDS = ("plugin", "service", "platform", "app", "tool", "contract")
NON_PLUGIN_KINDS = tuple(kind for kind in KINDS if kind != "plugin")


class Problem(Exception):
    """The release protocol is not met."""


def beta_patch(tag: str) -> int:
    match = BETA_TAG.fullmatch(tag)
    if match is None:
        raise Problem(f"tag {tag!r} is not beta-v0.0.<patch>")
    return int(match.group(1))


def version_patch(version: str) -> int:
    match = BETA_VERSION.fullmatch(version)
    if match is None:
        raise Problem(f"version {version!r} is not 0.0.<patch>-beta")
    return int(match.group(1))


def validate_tag_and_version(tag: str, version: str) -> int:
    """The tag and the manifest version name the same beta patch."""
    tag_patch = beta_patch(tag)
    version_patch_value = version_patch(version)
    if tag_patch != version_patch_value:
        raise Problem(f"tag {tag!r} names patch {tag_patch}, but the manifest version {version!r} names patch {version_patch_value}")
    return tag_patch


def validate_next_patch(tag: str, tags: list[str]) -> int:
    """The next release is beta-v0.0.0 first, then exactly one patch above every earlier beta tag."""
    patch = beta_patch(tag)
    if tag in tags:
        others = [value for value in tags if value != tag]
    else:
        others = list(tags)
    previous = sorted({beta_patch(value) for value in others if BETA_TAG.fullmatch(value)})
    expected = 0 if not previous else previous[-1] + 1
    if patch != expected:
        previous_text = "none" if not previous else str(previous[-1])
        raise Problem(f"tag {tag!r} is patch {patch}, expected patch {expected} after {previous_text}")
    return patch


def manifest_version(repo: Path, manifest_file: str = "") -> str:
    """Read the single canonical version source: package.json, Cargo.toml or VERSION."""
    if manifest_file:
        path = (repo / manifest_file).resolve()
        if repo.resolve() not in path.parents and path != repo.resolve():
            raise Problem(f"manifest file {manifest_file!r} is outside the repository")
        if not path.is_file():
            raise Problem(f"manifest file {manifest_file!r} does not exist")
    else:
        candidates = [name for name in ("package.json", "Cargo.toml", "VERSION") if (repo / name).is_file()]
        if not candidates:
            raise Problem("no manifest file: add package.json, Cargo.toml or VERSION, or pass manifest-file")
        path = repo / candidates[0]
    text = path.read_text(encoding="utf-8")
    if path.name == "package.json" or path.suffix == ".json":
        try:
            value = json.loads(text).get("version")
        except json.JSONDecodeError as error:
            raise Problem(f"{path.name} is not valid JSON: {error}") from error
        if not isinstance(value, str) or not value:
            raise Problem(f"{path.name} has no version string")
        return value
    if path.name == "Cargo.toml" or path.suffix == ".toml":
        matches = re.findall(r'^\s*version\s*=\s*"([^"]+)"\s*$', text, flags=re.M)
        if not matches:
            raise Problem(f"{path.name} has no version string")
        return matches[0]
    value = text.strip()
    if not value or "\n" in value:
        raise Problem(f"{path.name} is not a single version line")
    return value


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise Problem(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout.strip()


def check_annotated_tag(repo: Path, tag: str, commit: str) -> str:
    """The tag is an annotated tag object whose peeled commit is the checked-out commit."""
    try:
        kind = git(repo, "cat-file", "-t", f"refs/tags/{tag}")
    except Problem as error:
        raise Problem(f"tag {tag!r} is not present in the checkout") from error
    if kind != "tag":
        raise Problem(f"tag {tag!r} is {kind}, not an annotated tag")
    target = git(repo, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    head = git(repo, "rev-parse", "HEAD")
    if target != commit:
        raise Problem(f"tag {tag!r} targets commit {target}, not the checked-out commit {commit}")
    if head != commit:
        raise Problem(f"the checkout is at commit {head}, not {commit}")
    return target


def check_ancestor(repo: Path, commit: str, default_branch: str) -> None:
    result = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", commit, f"origin/{default_branch}"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise Problem(f"commit {commit} is not an ancestor of origin/{default_branch}")


def check_kind(kind: str) -> None:
    if kind not in KINDS:
        raise Problem(f"kind {kind!r} is not one of {', '.join(KINDS)}")


def gate(args: argparse.Namespace) -> str:
    check_kind(args.kind)
    repo = Path(args.repo).resolve()
    tags = [line for line in git(repo, "tag", "--list", "beta-v*").splitlines() if line]
    commit = check_annotated_tag(repo, args.tag, args.commit)
    version = manifest_version(repo, args.manifest_file)
    validate_tag_and_version(args.tag, version)
    validate_next_patch(args.tag, tags)
    check_ancestor(repo, commit, args.default_branch)
    return version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    gate_parser = sub.add_parser("gate", help="validate the tag, manifest, annotated tag, patch and ancestry")
    gate_parser.add_argument("--repo", default=".", help="repository working tree")
    gate_parser.add_argument("--tag", required=True, help="pushed tag, for example beta-v0.0.0")
    gate_parser.add_argument("--manifest-file", default="", help="manifest file, or detect package.json, Cargo.toml or VERSION")
    gate_parser.add_argument("--default-branch", default="master", help="default branch name")
    gate_parser.add_argument("--commit", required=True, help="expected tagged commit OID")
    gate_parser.add_argument("--kind", required=True, help="plugin, service, platform, app, tool or contract")
    args = parser.parse_args(argv)
    try:
        if args.command == "gate":
            print(gate(args))
        return 0
    except Problem as error:
        print(f"release protocol: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

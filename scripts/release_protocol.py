#!/usr/bin/env python3
"""The shared release protocol, profile, stage, bundle, receipt and ledger validator.

The validator owns the exact beta tag and version grammar, the six closed release profile schemas, the
authoritative inventory interface, staged dependency locks, sealed bundles, publication receipts and the durable
per-repository ledger checks. It uses only the Python standard library so the protected workflow can embed this file
byte for byte and run it without installing anything.

Issue #30 implements the validator and vectors. Publication remains disabled until the separate seal (#31),
promotion identity (#32), recovery and draft verification (#33) and canary (#34) gates are complete.

Run: python3 scripts/release_protocol.py gate --tag beta-v0.0.0 --default-branch master --commit <sha>
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


def _full_pattern(body: str) -> str:
    """Portable JSON Schema full-string, newline-safe pattern anchoring.

    JSON Schema treats pattern as a search, not Python fullmatch. The start anchor binds the beginning, and the
    negative any-character lookahead rejects every extra character including a trailing newline. The expression uses
    only ECMA-262 syntax so independent JSON Schema consumers agree with the Python validator.
    """
    return f"^(?:{body})(?![\\s\\S])"


# Exact ASCII grammar. The explicit [0-9] classes reject Unicode digits, and the patch alternative rejects a leading
# zero. fullmatch rejects trailing newlines and aliases.
BETA_TAG = re.compile(r"beta-v0\.0\.(0|[1-9][0-9]*)")
BETA_VERSION = re.compile(r"0\.0\.(0|[1-9][0-9]*)-beta")
BETA_TAG_ANY_DIGITS = re.compile(r"beta-v0\.0\.([0-9]+)")
BETA_VERSION_ANY_DIGITS = re.compile(r"0\.0\.([0-9]+)-beta")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
# Canonical lowercase GitHub owner/repository grammar. The owner cannot contain dots, underscores or a leading or
# trailing hyphen; the repository may contain lowercase letters, digits, dots, underscores and hyphens, but cannot be
# a path component of only dots such as "." or "..". ".github" remains valid.
GITHUB_OWNER_BODY = r"[a-z0-9](?:[a-z0-9]|-[a-z0-9])*"
GITHUB_REPOSITORY_BODY = r"[a-z0-9._-]+"
REPOSITORY_BODY = rf"{GITHUB_OWNER_BODY}/(?!\.+(?![\s\S])){GITHUB_REPOSITORY_BODY}"
REPOSITORY = re.compile(REPOSITORY_BODY)
WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml")
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
TARGET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
DATE_TEXT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
TIMESTAMP_TEXT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
GHCR_NAME = re.compile(r"ghcr\.io/[a-z0-9][a-z0-9._/-]*")
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

KINDS = ("plugin", "service", "platform", "app", "tool", "contract")
NON_PLUGIN_KINDS = tuple(kind for kind in KINDS if kind != "plugin")
PROFILES = ("contract", "plugin", "service", "platform", "app", "tool")
FILE_ROLES = (
    "payload",
    "schema",
    "vectors",
    "acceptance",
    "rejection",
    "tarball",
    "module",
    "conformance",
    "coverage",
    "evaluation",
    "native",
    "provenance",
    "sbom",
    "binary",
    "installer",
    "signature",
    "package",
    "compatibility",
    "generator",
)
TARGET_ROLES = FILE_ROLES + ("image",)
CHECK_CATEGORIES = (
    "ci",
    "consumer-acceptance",
    "consumer-rejection",
    "packed-exports",
    "plugin-conformance",
    "plugin-install",
    "template-generator",
    "api-wire",
    "migration",
    "config",
    "health",
    "upgrade",
    "rollback",
    "compatibility-matrix",
    "host-engine-sdk-pins",
    "install",
    "optional-service-degradation",
    "host-matrix",
    "install-smoke",
    "update-smoke",
    "usage",
    "clean-install-run",
)
CYCLONEDX_COMPONENT_TYPES = (
    "application",
    "framework",
    "library",
    "container",
    "operating-system",
    "device",
    "firmware",
    "file",
    "platform",
    "device-driver",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
)
DISPOSITIONS = ("releasing", "infrastructure", "docs-deploy", "frozen-legacy", "deferred")
MIRROR_MODES = ("none", "create-only")
CHECK_CONCLUSIONS = (
    "success",
    "failure",
    "neutral",
    "cancelled",
    "skipped",
    "timed_out",
    "action_required",
    "stale",
    "startup_failure",
)
SIGNING_DISPOSITIONS = ("minisign", "exception")
BUNDLE_SIGNING_DISPOSITIONS = ("signed", "exception")
RECEIPT_STATES = ("verified", "quarantined", "retracted")
LEDGER_STATES = ("tagged", "staged", "published", "verified", "quarantined", "abandoned")
UNRESOLVED_LEDGER_STATES = ("tagged", "staged", "published")
PRETAG_STAGES = ("prepared", "built", "evaluated", "sealed", "approved")
ATTEMPT_OUTCOMES = ("failed", "cancelled", "rejected")
CYCLONEDX_SPEC_VERSIONS = ("1.4", "1.5", "1.6")
FORBIDDEN_RELEASE_NAMES = ("release.json", "SHA256SUMS", "SHA256SUMS.minisig")
FORBIDDEN_BUNDLE_NAMES = (
    "approval.json",
    "receipt.json",
    "publication-receipt.json",
    "tag.json",
    "ledger.json",
)

# Closed profile policies. A caller cannot replace or weaken these records: validate_profile_record requires exact
# equality with the canonical record for the named profile.
PROFILE_POLICIES = {
    "contract": {
        "schema": "release-profile.v1",
        "profile": "contract",
        "required_roles": ["schema", "vectors", "acceptance", "rejection"],
        "per_target_required": ["schema", "vectors"],
        "per_target_any": [],
        "requires_sbom": False,
        "requires_conformance": False,
        "allows_images": False,
        "conformance_name": None,
        "required_checks": ["ci", "consumer-acceptance", "consumer-rejection"],
    },
    "plugin": {
        "schema": "release-profile.v1",
        "profile": "plugin",
        "required_roles": ["tarball", "conformance", "coverage", "evaluation"],
        "per_target_required": ["tarball"],
        "per_target_any": [],
        "requires_sbom": False,
        "requires_conformance": True,
        "allows_images": False,
        "conformance_name": "conformance.json",
        "required_checks": ["ci", "plugin-conformance", "plugin-install"],
    },
    "service": {
        "schema": "release-profile.v1",
        "profile": "service",
        "required_roles": ["sbom"],
        "per_target_required": [],
        "per_target_any": [["binary", "image"]],
        "requires_sbom": True,
        "requires_conformance": False,
        "allows_images": True,
        "conformance_name": None,
        "required_checks": ["ci", "api-wire", "migration", "config", "health", "upgrade", "rollback"],
    },
    "platform": {
        "schema": "release-profile.v1",
        "profile": "platform",
        "required_roles": ["package", "compatibility", "provenance", "sbom"],
        "per_target_required": ["package"],
        "per_target_any": [],
        "requires_sbom": True,
        "requires_conformance": False,
        "allows_images": False,
        "conformance_name": None,
        "required_checks": [
            "ci",
            "compatibility-matrix",
            "host-engine-sdk-pins",
            "install",
            "upgrade",
            "optional-service-degradation",
            "rollback",
        ],
    },
    "app": {
        "schema": "release-profile.v1",
        "profile": "app",
        "required_roles": ["installer", "signature", "sbom"],
        "per_target_required": ["installer", "signature"],
        "per_target_any": [],
        "requires_sbom": True,
        "requires_conformance": False,
        "allows_images": False,
        "conformance_name": None,
        "required_checks": ["ci", "host-matrix", "install-smoke", "update-smoke"],
    },
    "tool": {
        "schema": "release-profile.v1",
        "profile": "tool",
        "required_roles": ["sbom"],
        "per_target_required": [],
        "per_target_any": [["binary", "package"]],
        "requires_sbom": True,
        "requires_conformance": False,
        "allows_images": False,
        "conformance_name": None,
        "required_checks": ["ci", "usage", "clean-install-run"],
    },
}

# Per-repository requirements from the approved profile policy. A repository cannot avoid these by choosing another
# profile or by passing a weaker inventory entry.
PLUGIN_CONTRACT_REPOSITORY = "we-the-rebel-alliance/plugin-contract"
PLUGIN_TEMPLATE_REPOSITORY = "we-the-rebel-alliance/plugin-template"
SPECIAL_REPOSITORY_REQUIREMENTS = {
    PLUGIN_CONTRACT_REPOSITORY: {
        "profile": "contract",
        "required_roles": ("tarball", "module", "schema"),
        "required_checks": ("packed-exports",),
    },
    PLUGIN_TEMPLATE_REPOSITORY: {
        "profile": "plugin",
        "required_roles": ("generator",),
        "required_checks": ("template-generator",),
    },
}

# The remaining release gates belong to separate issues. Publication stays disabled until each is implemented and
# independently verified. No caller input can set these entries.
GATE_IMPLEMENTATION = {
    "#30": {"name": "beta counter, profiles, schemas and vectors", "complete": True},
    "#31": {"name": "sealed candidate, immutable storage and signature verification", "complete": False},
    "#32": {"name": "trusted promotion identity, exact checks and approval", "complete": False},
    "#33": {"name": "recoverable promotion and remote draft verification", "complete": False},
    "#34": {"name": "disposable public and private canaries", "complete": False},
}


class Problem(Exception):
    """The release protocol is not met."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _json_equal(left: object, right: object) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return type(left) is type(right) and left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, dict):
        return set(left) == set(right) and all(_json_equal(left[key], right[key]) for key in left)
    return left == right


def _validate_schema(value: object, schema: dict, path: str = "$") -> None:
    """A small, strict JSON Schema subset shared by every closed document type."""
    if "const" in schema and not _json_equal(value, schema["const"]):
        raise Problem(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and not any(_json_equal(value, option) for option in schema["enum"]):
        raise Problem(f"{path}: {value!r} is not one of {schema['enum']!r}")
    if "type" in schema:
        expected = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        matched = False
        for name in expected:
            if name == "object" and isinstance(value, dict):
                matched = True
            elif name == "array" and isinstance(value, list):
                matched = True
            elif name == "string" and isinstance(value, str):
                matched = True
            elif name == "integer" and _is_int(value):
                matched = True
            elif name == "boolean" and isinstance(value, bool):
                matched = True
            elif name == "null" and value is None:
                matched = True
        if not matched:
            raise Problem(f"{path}: expected type {schema['type']!r}, got {type(value).__name__}")
    if value is None:
        return
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        for name in required:
            if name not in value:
                raise Problem(f"{path}: missing required field {name!r}")
        if schema.get("additionalProperties") is False:
            for name in value:
                if name not in properties:
                    raise Problem(f"{path}.{name}: unknown field")
        for name, child in properties.items():
            if name in value:
                _validate_schema(value[name], child, f"{path}.{name}")
    elif isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise Problem(f"{path}: expected at least {schema['minItems']} item(s)")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise Problem(f"{path}: expected at most {schema['maxItems']} item(s)")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                _validate_schema(item, item_schema, f"{path}[{index}]")
    elif isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise Problem(f"{path}: expected at least {schema['minLength']} character(s)")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise Problem(f"{path}: expected at most {schema['maxLength']} character(s)")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise Problem(f"{path}: {value!r} does not match {schema['pattern']!r}")
    elif _is_int(value):
        if "minimum" in schema and value < schema["minimum"]:
            raise Problem(f"{path}: expected at least {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise Problem(f"{path}: expected at most {schema['maximum']}")


def _nonempty_string() -> dict:
    return {"type": "string", "minLength": 1}


def _enum(values: tuple[str, ...] | list[str]) -> dict:
    return {"enum": list(values)}


def _array(items: dict, minimum: int = 0) -> dict:
    schema = {"type": "array", "items": items}
    if minimum:
        schema["minItems"] = minimum
    return schema


def _object(properties: dict, required: list[str]) -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": required,
        "properties": properties,
    }


HEX40_SCHEMA = {"type": "string", "pattern": _full_pattern(r"[0-9a-f]{40}")}
HEX64_SCHEMA = {"type": "string", "pattern": _full_pattern(r"[0-9a-f]{64}")}
REPOSITORY_SCHEMA = {"type": "string", "pattern": _full_pattern(REPOSITORY_BODY)}
TAG_SCHEMA = {"type": "string", "pattern": _full_pattern(r"beta-v0\.0\.(0|[1-9][0-9]*)")}
VERSION_SCHEMA = {"type": "string", "pattern": _full_pattern(r"0\.0\.(0|[1-9][0-9]*)-beta")}
DATE_SCHEMA = {"type": "string", "pattern": _full_pattern(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")}
TIMESTAMP_SCHEMA = {"type": "string", "pattern": _full_pattern(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")}
NAME_SCHEMA = {"type": "string", "pattern": _full_pattern(r"[A-Za-z0-9][A-Za-z0-9._+-]*")}
TARGET_SCHEMA = {"type": "string", "pattern": _full_pattern(r"[A-Za-z0-9][A-Za-z0-9._+-]*")}
ROLE_SCHEMA = _enum(FILE_ROLES)
# A raw portable relative path: no leading slash, Windows drive prefix, backslash or control character, and no empty,
# "." or ".." slash-separated segment. The pattern is checked as written rather than after any path normalisation.
VERSION_SOURCE_FILE_BODY = (
    r"(?![A-Za-z]:)"
    r"(?:(?!\.{1,2}(?:/|(?![\s\S])))[^/\\\x00-\x1f\x7f]+)"
    r"(?:/(?:(?!\.{1,2}(?:/|(?![\s\S])))[^/\\\x00-\x1f\x7f]+))*"
)
VERSION_SOURCE_FILE_SCHEMA = {"type": "string", "pattern": _full_pattern(VERSION_SOURCE_FILE_BODY)}
VERSION_SOURCE_SCHEMA = _object(
    {
        "file": VERSION_SOURCE_FILE_SCHEMA,
        "field": _nonempty_string(),
    },
    ["file", "field"],
)
WORKFLOW_SCHEMA = _object(
    {
        "repository": REPOSITORY_SCHEMA,
        "path": {"type": "string", "pattern": _full_pattern(r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml")},
        "commit": HEX40_SCHEMA,
    },
    ["repository", "path", "commit"],
)
EXCEPTION_SCHEMA = _object(
    {
        "id": _nonempty_string(),
        "owner": _nonempty_string(),
        "reason": _nonempty_string(),
        "expires": DATE_SCHEMA,
    },
    ["id", "owner", "reason", "expires"],
)
SIGNING_SCHEMA = _object(
    {
        "disposition": _enum(SIGNING_DISPOSITIONS),
        "exception": {"type": ["object", "null"], "additionalProperties": False, "required": ["id", "owner", "reason", "expires"], "properties": EXCEPTION_SCHEMA["properties"]},
    },
    ["disposition", "exception"],
)
NOTES_SCHEMA = _object(
    {
        "features": _array(_nonempty_string()),
        "fixes": _array(_nonempty_string()),
        "breaks": _array(_nonempty_string()),
        "migration": _array(_nonempty_string()),
    },
    ["features", "fixes", "breaks", "migration"],
)
CHECK_SCHEMA = _object(
    {
        "name": _nonempty_string(),
        "issuer": _nonempty_string(),
        "category": _enum(CHECK_CATEGORIES),
        "conclusion": _enum(CHECK_CONCLUSIONS),
        "run_id": {"type": "integer", "minimum": 1},
        "attempt": {"type": "integer", "minimum": 1},
    },
    ["name", "issuer", "category", "conclusion", "run_id", "attempt"],
)
BUILD_SCHEMA = _object(
    {
        "toolchain": _array(_nonempty_string(), 1),
        "provenance": _object(
            {
                "run_id": {"type": "integer", "minimum": 1},
                "attempt": {"type": "integer", "minimum": 1},
            },
            ["run_id", "attempt"],
        ),
    },
    ["toolchain", "provenance"],
)
RELEASE_FILE_SCHEMA = _object(
    {
        "name": NAME_SCHEMA,
        "bytes": {"type": "integer", "minimum": 0},
        "sha256": HEX64_SCHEMA,
        "role": ROLE_SCHEMA,
        "target": TARGET_SCHEMA,
    },
    ["name", "bytes", "sha256", "role", "target"],
)
IMAGE_SCHEMA = _object(
    {
        "target": TARGET_SCHEMA,
        "name": {"type": "string", "pattern": _full_pattern(r"ghcr\.io/[a-z0-9][a-z0-9._/-]*")},
        "digest": {"type": "string", "pattern": _full_pattern(r"sha256:[0-9a-f]{64}")},
    },
    ["target", "name", "digest"],
)
COMPONENT_SCHEMA = _object(
    {
        "name": _nonempty_string(),
        "version": _nonempty_string(),
    },
    ["name", "version"],
)
SBOM_COMPONENT_SCHEMA = _object(
    {
        "type": _enum(CYCLONEDX_COMPONENT_TYPES),
        "name": _nonempty_string(),
        "version": _nonempty_string(),
    },
    ["type", "name", "version"],
)
SBOM_SCHEMA = _object(
    {
        "file": NAME_SCHEMA,
        "bom_format": {"const": "CycloneDX"},
        "spec_version": _enum(CYCLONEDX_SPEC_VERSIONS),
        "components": _array(SBOM_COMPONENT_SCHEMA),
    },
    ["file", "bom_format", "spec_version", "components"],
)

RELEASE_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/we-the-rebel-alliance/.github/blob/master/scripts/release-contract/release.schema.json",
    "title": "Beta release manifest v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "repository",
        "tag",
        "version",
        "commit",
        "profile",
        "channel",
        "workflow",
        "version_source",
        "build",
        "signing",
        "notes",
        "checks",
        "targets",
        "files",
        "images",
        "dependencies",
        "sbom",
        "pack_digest",
    ],
    "properties": {
        "schema": {"const": "release.v1"},
        "repository": REPOSITORY_SCHEMA,
        "tag": TAG_SCHEMA,
        "version": VERSION_SCHEMA,
        "commit": HEX40_SCHEMA,
        "profile": _enum(PROFILES),
        "channel": {"const": "beta"},
        "workflow": WORKFLOW_SCHEMA,
        "version_source": VERSION_SOURCE_SCHEMA,
        "build": BUILD_SCHEMA,
        "signing": SIGNING_SCHEMA,
        "notes": NOTES_SCHEMA,
        "checks": _array(CHECK_SCHEMA, 1),
        "targets": _array(TARGET_SCHEMA, 1),
        "files": _array(RELEASE_FILE_SCHEMA, 1),
        "images": _array(IMAGE_SCHEMA),
        "dependencies": _array(COMPONENT_SCHEMA),
        "sbom": {"type": ["object", "null"], "additionalProperties": False, "required": ["file", "bom_format", "spec_version", "components"], "properties": SBOM_SCHEMA["properties"]},
        "pack_digest": {"type": ["string", "null"], "pattern": _full_pattern(r"[0-9a-f]{64}")},
    },
}

PROFILE_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/we-the-rebel-alliance/.github/blob/master/scripts/release-contract/profile.schema.json",
    "title": "Release profile policy v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "profile",
        "required_roles",
        "per_target_required",
        "per_target_any",
        "requires_sbom",
        "requires_conformance",
        "allows_images",
        "conformance_name",
        "required_checks",
    ],
    "properties": {
        "schema": {"const": "release-profile.v1"},
        "profile": _enum(PROFILES),
        "required_roles": _array(ROLE_SCHEMA),
        "per_target_required": _array(ROLE_SCHEMA),
        "per_target_any": _array(_array(_enum(TARGET_ROLES)), 0),
        "requires_sbom": {"type": "boolean"},
        "requires_conformance": {"type": "boolean"},
        "allows_images": {"type": "boolean"},
        "conformance_name": {"type": ["string", "null"]},
        "required_checks": _array(_enum(CHECK_CATEGORIES), 1),
    },
}

INVENTORY_OUTPUT_SCHEMA = _object(
    {
        "name": NAME_SCHEMA,
        "role": ROLE_SCHEMA,
        "target": TARGET_SCHEMA,
    },
    ["name", "role", "target"],
)
INVENTORY_ENTRY_SCHEMA = _object(
    {
        "repository": REPOSITORY_SCHEMA,
        "owner": _nonempty_string(),
        "disposition": _enum(DISPOSITIONS),
        "profile": {"type": ["string", "null"], "enum": [None, *PROFILES]},
        "version_source": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "required": ["file", "field"],
            "properties": VERSION_SOURCE_SCHEMA["properties"],
        },
        "targets": _array(TARGET_SCHEMA),
        "outputs": _array(INVENTORY_OUTPUT_SCHEMA),
        "required_checks": _array(
            _object(
                {
                    "name": _nonempty_string(),
                    "issuer": _nonempty_string(),
                    "category": _enum(CHECK_CATEGORIES),
                },
                ["name", "issuer", "category"],
            )
        ),
        "trusted_issuers": _array(_nonempty_string()),
        "required_images": _array(IMAGE_SCHEMA),
        "repository_dependencies": _array(REPOSITORY_SCHEMA),
        "mirror": _object(
            {
                "required": {"type": "boolean"},
                "mode": _enum(MIRROR_MODES),
            },
            ["required", "mode"],
        ),
    },
    [
        "repository",
        "owner",
        "disposition",
        "profile",
        "version_source",
        "targets",
        "outputs",
        "required_checks",
        "trusted_issuers",
        "required_images",
        "repository_dependencies",
        "mirror",
    ],
)
INVENTORY_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/we-the-rebel-alliance/.github/blob/master/scripts/release-contract/inventory.schema.json",
    "title": "Authoritative release inventory v1",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema", "repositories"],
    "properties": {
        "schema": {"const": "release-inventory.v1"},
        "repositories": _array(INVENTORY_ENTRY_SCHEMA, 1),
    },
}

ASSET_SCHEMA = _object(
    {
        "name": NAME_SCHEMA,
        "bytes": {"type": "integer", "minimum": 0},
        "sha256": HEX64_SCHEMA,
    },
    ["name", "bytes", "sha256"],
)

DEPENDENCY_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/we-the-rebel-alliance/.github/blob/master/scripts/release-contract/staged-dependency.schema.json",
    "title": "Staged dependency lock v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "repository",
        "tag",
        "version",
        "commit",
        "release_manifest_sha256",
        "assets",
    ],
    "properties": {
        "schema": {"const": "staged-dependency.v1"},
        "repository": REPOSITORY_SCHEMA,
        "tag": TAG_SCHEMA,
        "version": VERSION_SCHEMA,
        "commit": HEX40_SCHEMA,
        "release_manifest_sha256": HEX64_SCHEMA,
        "assets": _array(ASSET_SCHEMA, 2),
    },
}

BUNDLE_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/we-the-rebel-alliance/.github/blob/master/scripts/release-contract/bundle.schema.json",
    "title": "Sealed release bundle v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "repository",
        "tag",
        "version",
        "commit",
        "profile",
        "channel",
        "workflow",
        "release_manifest_sha256",
        "files",
        "bundle_digest",
        "signing",
    ],
    "properties": {
        "schema": {"const": "sealed-bundle.v1"},
        "repository": REPOSITORY_SCHEMA,
        "tag": TAG_SCHEMA,
        "version": VERSION_SCHEMA,
        "commit": HEX40_SCHEMA,
        "profile": _enum(PROFILES),
        "channel": {"const": "beta"},
        "workflow": WORKFLOW_SCHEMA,
        "release_manifest_sha256": HEX64_SCHEMA,
        "files": _array(ASSET_SCHEMA, 2),
        "bundle_digest": HEX64_SCHEMA,
        "signing": _object(
            {
                "disposition": _enum(BUNDLE_SIGNING_DISPOSITIONS),
                "signature": {"type": ["string", "null"]},
                "exception": {"type": ["object", "null"], "additionalProperties": False, "required": ["id", "owner", "reason", "expires"], "properties": EXCEPTION_SCHEMA["properties"]},
            },
            ["disposition", "signature", "exception"],
        ),
    },
}

RECEIPT_ASSET_SCHEMA = _object(
    {
        "name": NAME_SCHEMA,
        "id": {"type": "integer", "minimum": 1},
        "bytes": {"type": "integer", "minimum": 0},
        "sha256": HEX64_SCHEMA,
    },
    ["name", "id", "bytes", "sha256"],
)
RECEIPT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/we-the-rebel-alliance/.github/blob/master/scripts/release-contract/receipt.schema.json",
    "title": "Publication receipt v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "repository",
        "tag",
        "version",
        "commit",
        "profile",
        "tag_object",
        "release",
        "manifest_sha256",
        "bundle_digest",
        "assets",
        "state",
        "verified_at",
        "verifier",
    ],
    "properties": {
        "schema": {"const": "publication-receipt.v1"},
        "repository": REPOSITORY_SCHEMA,
        "tag": TAG_SCHEMA,
        "version": VERSION_SCHEMA,
        "commit": HEX40_SCHEMA,
        "profile": _enum(PROFILES),
        "tag_object": HEX40_SCHEMA,
        "release": _object(
            {
                "id": {"type": "integer", "minimum": 1},
                "tag": TAG_SCHEMA,
                "draft": {"const": False},
                "prerelease": {"const": True},
                "latest": {"const": False},
            },
            ["id", "tag", "draft", "prerelease", "latest"],
        ),
        "manifest_sha256": HEX64_SCHEMA,
        "bundle_digest": HEX64_SCHEMA,
        "assets": _array(RECEIPT_ASSET_SCHEMA, 2),
        "state": _enum(RECEIPT_STATES),
        "verified_at": TIMESTAMP_SCHEMA,
        "verifier": _nonempty_string(),
    },
}

EVIDENCE_REF_SCHEMA = {"type": ["string", "null"], "pattern": _full_pattern(r"[0-9a-f]{64}")}
LEDGER_EVIDENCE_SCHEMA = _object(
    {
        "approval_digest": HEX64_SCHEMA,
        "publication_receipt_digest": EVIDENCE_REF_SCHEMA,
        "verification_digest": EVIDENCE_REF_SCHEMA,
    },
    ["approval_digest", "publication_receipt_digest", "verification_digest"],
)
LEDGER_ENTRY_SCHEMA = _object(
    {
        "patch": {"type": "integer", "minimum": 0},
        "tag": TAG_SCHEMA,
        "version": VERSION_SCHEMA,
        "commit": HEX40_SCHEMA,
        "tag_object": HEX40_SCHEMA,
        "bundle_digest": HEX64_SCHEMA,
        "state": _enum(LEDGER_STATES),
        "release_id": {"type": ["integer", "null"], "minimum": 1},
        "evidence": LEDGER_EVIDENCE_SCHEMA,
    },
    [
        "patch",
        "tag",
        "version",
        "commit",
        "tag_object",
        "bundle_digest",
        "state",
        "release_id",
        "evidence",
    ],
)
LEDGER_ATTEMPT_SCHEMA = _object(
    {
        "commit": HEX40_SCHEMA,
        "stage": _enum(PRETAG_STAGES),
        "outcome": _enum(ATTEMPT_OUTCOMES),
        "reason": _nonempty_string(),
    },
    ["commit", "stage", "outcome", "reason"],
)
LEDGER_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/we-the-rebel-alliance/.github/blob/master/scripts/release-contract/ledger.schema.json",
    "title": "Durable beta release ledger v1",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema", "repository", "entries", "discarded_attempts"],
    "properties": {
        "schema": {"const": "release-ledger.v1"},
        "repository": REPOSITORY_SCHEMA,
        "entries": _array(LEDGER_ENTRY_SCHEMA),
        "discarded_attempts": _array(LEDGER_ATTEMPT_SCHEMA),
    },
}

SCHEMAS = {
    "release": RELEASE_SCHEMA,
    "profile": PROFILE_SCHEMA,
    "inventory": INVENTORY_SCHEMA,
    "staged-dependency": DEPENDENCY_SCHEMA,
    "bundle": BUNDLE_SCHEMA,
    "receipt": RECEIPT_SCHEMA,
    "ledger": LEDGER_SCHEMA,
}


def _require_hex40(value: object, path: str) -> str:
    if not isinstance(value, str) or HEX40.fullmatch(value) is None:
        raise Problem(f"{path}: expected a full 40-character lowercase hex commit OID")
    return value


def _require_hex64(value: object, path: str) -> str:
    if not isinstance(value, str) or HEX64.fullmatch(value) is None:
        raise Problem(f"{path}: expected a 64-character lowercase hex SHA-256 digest")
    return value


def _require_repository(value: object, path: str = "$.repository") -> str:
    if not isinstance(value, str) or REPOSITORY.fullmatch(value) is None:
        raise Problem(f"{path}: expected canonical lowercase GitHub owner/name without . or .. components")
    owner, name = value.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise Problem(f"{path}: repository contains a traversal segment")
    return value


def _require_safe_name(value: object, path: str) -> str:
    if not isinstance(value, str):
        raise Problem(f"{path}: expected a bare file name string")
    if SAFE_NAME.fullmatch(value) is None:
        raise Problem(f"{path}: unsafe file name {value!r}; use a bare ASCII name without path separators or options")
    return value


def _require_target(value: object, path: str) -> str:
    if not isinstance(value, str) or TARGET_NAME.fullmatch(value) is None:
        raise Problem(f"{path}: unsafe target name {value!r}")
    return value


def _require_relative_text(value: object, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise Problem(f"{path}: expected a non-empty relative path")
    if (
        "\\" in value
        or "\x00" in value
        or value.startswith("/")
        or re.match(r"[A-Za-z]:", value) is not None
        or re.search(r"[\x00-\x1f\x7f]", value) is not None
    ):
        raise Problem(f"{path}: path must be relative and portable")
    parts = value.split("/")
    if ".." in parts:
        raise Problem(f"{path}: path is outside the repository")
    if any(part in ("", ".") for part in parts):
        raise Problem(f"{path}: path is not normalized")
    return value


def _parse_date(value: object, path: str) -> datetime.date:
    if not isinstance(value, str) or DATE_TEXT.fullmatch(value) is None:
        raise Problem(f"{path}: expected a date in YYYY-MM-DD form")
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as error:
        raise Problem(f"{path}: invalid date {value!r}") from error


def _parse_timestamp(value: object, path: str) -> None:
    if not isinstance(value, str) or TIMESTAMP_TEXT.fullmatch(value) is None:
        raise Problem(f"{path}: expected a UTC timestamp in YYYY-MM-DDTHH:MM:SSZ form")
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise Problem(f"{path}: invalid timestamp {value!r}") from error


def _as_of(value: datetime.date | str | None) -> datetime.date:
    if value is None:
        return datetime.date.today()
    if isinstance(value, datetime.date):
        return value
    if isinstance(value, str):
        return _parse_date(value, "as_of")
    raise Problem("as_of: expected a date or YYYY-MM-DD")


def _check_exception(exception: object, path: str, as_of: datetime.date) -> None:
    if not isinstance(exception, dict):
        raise Problem(f"{path}: a reviewed exception is required")
    expires = _parse_date(exception.get("expires"), f"{path}.expires")
    if expires < as_of:
        raise Problem(f"{path}: signing exception expired on {expires.isoformat()}")
    for key in ("id", "owner", "reason"):
        if not isinstance(exception.get(key), str) or not exception.get(key, "").strip():
            raise Problem(f"{path}.{key}: expected a non-empty string")


# Grammar and version helpers. These names are kept for existing callers.
def beta_patch(tag: str) -> int:
    if not isinstance(tag, str):
        raise Problem(f"tag {tag!r} is not beta-v0.0.<patch>")
    match = BETA_TAG.fullmatch(tag)
    if match is None:
        loose = BETA_TAG_ANY_DIGITS.fullmatch(tag)
        if loose is not None and loose.group(1).startswith("0"):
            raise Problem(f"tag {tag!r} has a leading zero in its patch; N is 0 or [1-9][0-9]*")
        raise Problem(f"tag {tag!r} is not beta-v0.0.<patch> with ASCII N = 0 or a non-zero digit followed by digits")
    return int(match.group(1))


def version_patch(version: str) -> int:
    if not isinstance(version, str):
        raise Problem(f"version {version!r} is not 0.0.<patch>-beta")
    match = BETA_VERSION.fullmatch(version)
    if match is None:
        loose = BETA_VERSION_ANY_DIGITS.fullmatch(version)
        if loose is not None and loose.group(1).startswith("0"):
            raise Problem(f"version {version!r} has a leading zero in its patch; N is 0 or [1-9][0-9]*")
        raise Problem(f"version {version!r} is not 0.0.<patch>-beta with ASCII N = 0 or a non-zero digit followed by digits")
    return int(match.group(1))


def format_tag(patch: int) -> str:
    if not _is_int(patch) or patch < 0:
        raise Problem(f"patch {patch!r} is not a non-negative integer")
    return f"beta-v0.0.{patch}"


def format_version(patch: int) -> str:
    if not _is_int(patch) or patch < 0:
        raise Problem(f"patch {patch!r} is not a non-negative integer")
    return f"0.0.{patch}-beta"


def validate_tag_and_version(tag: str, version: str) -> int:
    """The tag and the manifest version name the same beta patch."""
    tag_patch = beta_patch(tag)
    version_patch_value = version_patch(version)
    if tag_patch != version_patch_value:
        raise Problem(
            f"tag {tag!r} names patch {tag_patch}, but the manifest version {version!r} names patch {version_patch_value}"
        )
    return tag_patch


def _is_beta_ref(name: object) -> bool:
    return isinstance(name, str) and "beta" in name


def validate_next_patch(tag: str, tags: list[str]) -> int:
    """The next release is beta-v0.0.0 first, then exactly one patch above every earlier beta tag.

    Ordering is numeric, not lexical, so patch 10 follows 9. Any malformed beta tag is rejected rather than ignored.
    """
    patch = beta_patch(tag)
    if not isinstance(tags, list):
        raise Problem("tags: expected a list of tag names")
    parsed: dict[int, str] = {}
    for value in tags:
        if not isinstance(value, str):
            raise Problem(f"tag entry {value!r} is not a string")
        if _is_beta_ref(value):
            previous_patch = beta_patch(value)
            if previous_patch in parsed and parsed[previous_patch] != value:
                raise Problem(f"two beta tags name patch {previous_patch}: {parsed[previous_patch]!r} and {value!r}")
            parsed[previous_patch] = value
    others = {value for value in tags if value != tag}
    previous = sorted({beta_patch(value) for value in others if _is_beta_ref(value)})
    expected = 0 if not previous else previous[-1] + 1
    if patch != expected:
        previous_text = "none" if not previous else str(previous[-1])
        if patch < expected and patch in parsed and parsed[patch] != tag:
            raise Problem(f"tag {tag!r} reuses spent patch {patch}, expected patch {expected} after {previous_text}")
        if patch > expected:
            raise Problem(f"tag {tag!r} skips patch {expected} after {previous_text}; expected patch {expected}")
        raise Problem(f"tag {tag!r} is patch {patch}, expected patch {expected} after {previous_text}")
    return patch


def _safe_relative(repo: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative:
        raise Problem("manifest file is empty")
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise Problem(f"manifest file {relative!r} is outside the repository")
    path = (repo / candidate).resolve()
    root = repo.resolve()
    if root not in path.parents and path != root:
        raise Problem(f"manifest file {relative!r} is outside the repository")
    return path


def _field_value(document: object, field: str, path: str) -> object:
    current = document
    for part in field.split("."):
        if not isinstance(current, dict) or part not in current:
            raise Problem(f"{path}: missing version field {field!r}")
        current = current[part]
    return current


def _toml_table_value(text: str, table: str, key: str, name: str) -> str:
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        table_match = re.fullmatch(r"\[([A-Za-z0-9_.-]+)\]", stripped)
        if table_match is not None:
            section = table_match.group(1)
            continue
        if section != table and table != "":
            continue
        if not section and table == "":
            pass
        match = re.fullmatch(rf'{re.escape(key)}\s*=\s*"([^"]+)"', stripped)
        if match is not None:
            return match.group(1)
    raise Problem(f"{name}: no version string")


def _read_version_file(path: Path, field: str = "") -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise Problem(f"{path.name} cannot be read: {error}") from error
    if path.name == "package.json" or path.suffix == ".json":
        try:
            document = json.loads(text)
        except json.JSONDecodeError as error:
            raise Problem(f"{path.name} is not valid JSON: {error}") from error
        if not isinstance(document, dict):
            raise Problem(f"{path.name} is not a JSON object")
        value = _field_value(document, field or "version", path.name)
        if not isinstance(value, str) or not value:
            raise Problem(f"{path.name} has no version string")
        return value
    if path.name == "Cargo.toml" or path.suffix == ".toml":
        if field:
            parts = field.split(".")
            if len(parts) == 2:
                value = _toml_table_value(text, parts[0], parts[1], path.name)
            elif len(parts) == 1:
                value = _toml_table_value(text, "", parts[0], path.name)
            else:
                raise Problem(f"{path.name}: unsupported version field {field!r}")
        else:
            try:
                value = _toml_table_value(text, "package", "version", path.name)
            except Problem:
                value = _toml_table_value(text, "", "version", path.name)
        return value
    if field and field != "version":
        raise Problem(f"{path.name}: unsupported version field {field!r}")
    value = text.strip()
    if not value or "\n" in value:
        raise Problem(f"{path.name} is not a single version line")
    return value


def manifest_version(repo: Path, manifest_file: str = "", field: str = "") -> str:
    """Read the single canonical version source, rejecting contradictory sources."""
    if manifest_file:
        path = _safe_relative(repo, manifest_file)
        if not path.is_file():
            raise Problem(f"manifest file {manifest_file!r} does not exist")
        return _read_version_file(path, field)
    candidates = [name for name in ("package.json", "Cargo.toml", "VERSION") if (repo / name).is_file()]
    if not candidates:
        raise Problem("no manifest file: add package.json, Cargo.toml or VERSION, or pass manifest-file")
    readings = [(name, _read_version_file(repo / name, field)) for name in candidates]
    distinct = {value for _, value in readings}
    if len(distinct) > 1:
        detail = ", ".join(f"{name}={value}" for name, value in readings)
        raise Problem(f"contradictory version sources: {detail}")
    return readings[0][1]


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise Problem(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout.strip()


def _tag_embedded_name(repo: Path, tag: str) -> str:
    body = git(repo, "cat-file", "-p", f"refs/tags/{tag}")
    for line in body.splitlines():
        if line == "":
            break
        if line.startswith("tag "):
            return line[4:]
    raise Problem(f"tag {tag!r} does not embed a tag name")


def check_annotated_tag(repo: Path, tag: str, commit: str) -> str:
    """The tag is an annotated tag object with its embedded name, peeling to the checked-out commit."""
    beta_patch(tag)
    _require_hex40(commit, "commit")
    try:
        kind = git(repo, "cat-file", "-t", f"refs/tags/{tag}")
    except Problem as error:
        raise Problem(f"tag {tag!r} is not present in the checkout") from error
    if kind != "tag":
        raise Problem(f"tag {tag!r} is {kind}, not an annotated tag")
    embedded = _tag_embedded_name(repo, tag)
    if embedded != tag:
        raise Problem(f"tag {tag!r} embeds the name {embedded!r}, not its exact ref name")
    target = git(repo, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    head = git(repo, "rev-parse", "HEAD")
    if target != commit:
        raise Problem(f"tag {tag!r} targets commit {target}, not the checked-out commit {commit}")
    if head != commit:
        raise Problem(f"the checkout is at commit {head}, not {commit}")
    return target


def check_ancestor(repo: Path, commit: str, default_branch: str, exact_tip: bool = False) -> None:
    if not isinstance(default_branch, str) or not re.fullmatch(r"[A-Za-z0-9._/-]+", default_branch) or ".." in default_branch:
        raise Problem(f"default branch {default_branch!r} is not a safe branch name")
    result = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", commit, f"origin/{default_branch}"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise Problem(f"commit {commit} is not an ancestor of origin/{default_branch}")
    if exact_tip:
        tip = git(repo, "rev-parse", f"origin/{default_branch}")
        if commit != tip:
            raise Problem(f"new tag commit {commit} is not the exact approved origin/{default_branch} tip {tip}")


def check_kind(kind: str) -> None:
    if kind not in KINDS:
        raise Problem(f"kind {kind!r} is not one of {', '.join(KINDS)}")


def validate_profile_record(record: object) -> dict:
    """A profile record is valid only when it is exactly the canonical closed policy for its named profile."""
    _validate_schema(record, PROFILE_SCHEMA)
    assert isinstance(record, dict)
    profile = record["profile"]
    canonical = PROFILE_POLICIES[profile]
    for key, expected in canonical.items():
        if not _json_equal(record[key], expected):
            raise Problem(f"$.{key}: profile {profile!r} is weakened or differs from the canonical policy")
    return record


def validate_cyclonedx(document: object, expected_dependencies: list[dict] | None = None) -> dict:
    """Validate a CycloneDX JSON bill of materials against the shipped dependencies when supplied."""
    if not isinstance(document, dict):
        raise Problem("cyclonedx: expected a JSON object")
    for field in ("bomFormat", "specVersion", "version", "components"):
        if field not in document:
            raise Problem(f"cyclonedx: missing required field {field!r}")
    if document["bomFormat"] != "CycloneDX":
        raise Problem("cyclonedx.bomFormat: expected 'CycloneDX'")
    if document["specVersion"] not in CYCLONEDX_SPEC_VERSIONS:
        raise Problem(f"cyclonedx.specVersion: expected one of {list(CYCLONEDX_SPEC_VERSIONS)!r}")
    version = document["version"]
    if not _is_int(version) or version < 1:
        raise Problem("cyclonedx.version: expected a positive integer")
    components = document["components"]
    if not isinstance(components, list):
        raise Problem("cyclonedx.components: expected an array")
    observed: set[tuple[str, str]] = set()
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            raise Problem(f"cyclonedx.components[{index}]: expected an object")
        for field in ("type", "name", "version"):
            if field not in component:
                raise Problem(f"cyclonedx.components[{index}]: missing required field {field!r}")
        component_type = component["type"]
        if not isinstance(component_type, str) or component_type not in CYCLONEDX_COMPONENT_TYPES:
            raise Problem(
                f"cyclonedx.components[{index}].type: expected one of {list(CYCLONEDX_COMPONENT_TYPES)!r}"
            )
        name = component["name"]
        version_value = component["version"]
        if not isinstance(name, str) or not name:
            raise Problem(f"cyclonedx.components[{index}].name: expected a non-empty string")
        if not isinstance(version_value, str) or not version_value:
            raise Problem(f"cyclonedx.components[{index}].version: expected a non-empty string")
        observed.add((name, version_value))
    if expected_dependencies is not None:
        expected: set[tuple[str, str]] = set()
        for index, dependency in enumerate(expected_dependencies):
            if not isinstance(dependency, dict):
                raise Problem(f"expected_dependencies[{index}]: expected an object")
            name = dependency.get("name")
            version_value = dependency.get("version")
            if not isinstance(name, str) or not name or not isinstance(version_value, str) or not version_value:
                raise Problem(f"expected_dependencies[{index}]: expected non-empty name and version")
            expected.add((name, version_value))
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        if missing:
            raise Problem(f"cyclonedx.components: missing shipped dependencies {missing!r}")
        if extra:
            raise Problem(f"cyclonedx.components: unexpected components {extra!r}")
    return document


def validate_release(manifest: object, inventory: object | None = None, as_of: datetime.date | str | None = None) -> dict:
    """Validate a closed release.v1 manifest, its profile artefacts and targets, and optional inventory authority."""
    _validate_schema(manifest, RELEASE_SCHEMA)
    assert isinstance(manifest, dict)
    _require_repository(manifest["repository"])
    patch = validate_tag_and_version(manifest["tag"], manifest["version"])
    _require_hex40(manifest["commit"], "$.commit")
    profile = manifest["profile"]
    policy = PROFILE_POLICIES[profile]
    special = SPECIAL_REPOSITORY_REQUIREMENTS.get(manifest["repository"])
    if special is not None and profile != special["profile"]:
        raise Problem(
            f"repository {manifest['repository']!r} requires the {special['profile']!r} profile, not {profile!r}"
        )
    date = _as_of(as_of)

    workflow = manifest["workflow"]
    _require_repository(workflow["repository"], "$.workflow.repository")
    if WORKFLOW_PATH.fullmatch(workflow["path"]) is None:
        raise Problem("$.workflow.path: expected a path under .github/workflows/")
    _require_hex40(workflow["commit"], "$.workflow.commit")

    source = manifest["version_source"]
    _require_relative_text(source["file"], "$.version_source.file")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*(\.[A-Za-z_][A-Za-z0-9_.-]*)*", source["field"]):
        raise Problem("$.version_source.field: expected a field name")

    if len({value for value in manifest["build"]["toolchain"]}) != len(manifest["build"]["toolchain"]):
        raise Problem("$.build.toolchain: duplicate entries")
    if any(not value.strip() for value in manifest["build"]["toolchain"]):
        raise Problem("$.build.toolchain: entries must not be blank")

    signing = manifest["signing"]
    if signing["disposition"] == "minisign":
        if signing["exception"] is not None:
            raise Problem("$.signing.exception: must be null for minisign signing")
    else:
        _check_exception(signing["exception"], "$.signing.exception", date)

    notes = manifest["notes"]
    for key in ("features", "fixes", "breaks", "migration"):
        if any(not item.strip() for item in notes[key]):
            raise Problem(f"$.notes.{key}: notes must not be blank")

    checks = manifest["checks"]
    seen_checks: set[tuple[str, str]] = set()
    seen_check_categories: set[str] = set()
    for index, check in enumerate(checks):
        key = (check["name"], check["issuer"])
        if key in seen_checks:
            raise Problem(f"$.checks[{index}]: duplicate check evidence for {key!r}")
        seen_checks.add(key)
        if check["conclusion"] != "success":
            raise Problem(f"$.checks[{index}].conclusion: candidate-check evidence must be success, not {check['conclusion']!r}")
        seen_check_categories.add(check["category"])

    targets = manifest["targets"]
    if len(set(targets)) != len(targets):
        raise Problem("$.targets: duplicate target")
    for index, target in enumerate(targets):
        _require_target(target, f"$.targets[{index}]")

    seen_names: set[str] = set()
    seen_roles: dict[str, set[str]] = {target: set() for target in targets}
    files_by_name: dict[str, dict] = {}
    for index, entry in enumerate(manifest["files"]):
        name = _require_safe_name(entry["name"], f"$.files[{index}].name")
        if name in FORBIDDEN_RELEASE_NAMES:
            raise Problem(f"$.files[{index}].name: {name!r} is written by the seal, not included in release.json")
        if name in seen_names:
            raise Problem(f"$.files[{index}].name: duplicate file name {name!r}")
        seen_names.add(name)
        target = _require_target(entry["target"], f"$.files[{index}].target")
        if target not in seen_roles:
            raise Problem(f"$.files[{index}].target: {target!r} is not declared in targets")
        if entry["role"] == "conformance" and name != "conformance.json":
            raise Problem(f"$.files[{index}].name: the conformance report must be named conformance.json")
        if entry["role"] == "sbom" and not name.endswith(".cdx.json"):
            raise Problem(f"$.files[{index}].name: an SBOM must be a .cdx.json file")
        if entry["role"] == "tarball" and not name.endswith(".tgz"):
            raise Problem(f"$.files[{index}].name: a plugin tarball must end in .tgz")
        if entry["role"] == "module" and not name.endswith((".mjs", ".js", ".cjs")):
            raise Problem(f"$.files[{index}].name: a standalone conformance module must end in .mjs, .js or .cjs")
        seen_roles[target].add(entry["role"])
        files_by_name[name] = entry

    roles = {entry["role"] for entry in manifest["files"]}
    for required_role in policy["required_roles"]:
        if required_role not in roles:
            if required_role == "conformance":
                raise Problem(f"profile {profile!r} requires conformance.json")
            if required_role == "sbom":
                raise Problem(f"profile {profile!r} requires a CycloneDX SBOM file")
            raise Problem(f"profile {profile!r} requires a {required_role!r} artifact")
    for target in targets:
        for required_role in policy["per_target_required"]:
            if required_role not in seen_roles[target]:
                raise Problem(f"profile {profile!r} requires a {required_role!r} artifact for target {target!r}")
        for choices in policy["per_target_any"]:
            if not any(role in seen_roles[target] for role in choices if role != "image") and not (
                "image" in choices and any(image["target"] == target for image in manifest["images"])
            ):
                raise Problem(
                    f"profile {profile!r} requires one of {choices!r} for target {target!r}"
                )
    if "native" in roles and "provenance" not in roles:
        raise Problem("native assets require native provenance")
    if policy["requires_conformance"] and "conformance" not in roles:
        raise Problem(f"profile {profile!r} requires conformance.json")
    if profile == "plugin" and manifest["pack_digest"] is None:
        raise Problem("profile 'plugin' requires pack_digest")
    if profile != "plugin" and manifest["pack_digest"] is not None:
        raise Problem(f"profile {profile!r} must not carry a plugin pack_digest")
    if not policy["allows_images"] and manifest["images"]:
        raise Problem(f"profile {profile!r} does not allow image targets")

    required_categories = list(policy["required_checks"])
    if special is not None:
        for required_role in special["required_roles"]:
            if required_role not in roles:
                if required_role == "generator":
                    raise Problem(f"repository {manifest['repository']!r} requires template generator evidence")
                if required_role == "module":
                    raise Problem(f"repository {manifest['repository']!r} requires a standalone conformance module")
                raise Problem(f"repository {manifest['repository']!r} requires a {required_role!r} artifact")
        required_categories.extend(special["required_checks"])
    for category in dict.fromkeys(required_categories):
        if category not in seen_check_categories:
            raise Problem(
                f"profile {profile!r} requires independent successful check evidence for category {category!r}"
            )

    seen_images: set[tuple[str, str]] = set()
    for index, image in enumerate(manifest["images"]):
        target = _require_target(image["target"], f"$.images[{index}].target")
        if target not in seen_roles:
            raise Problem(f"$.images[{index}].target: {target!r} is not declared in targets")
        if GHCR_NAME.fullmatch(image["name"]) is None:
            raise Problem(f"$.images[{index}].name: expected a lowercase ghcr.io image name")
        if IMAGE_DIGEST.fullmatch(image["digest"]) is None:
            raise Problem(f"$.images[{index}].digest: expected sha256 followed by 64 lowercase hex characters")
        key = (image["target"], image["name"])
        if key in seen_images:
            raise Problem(f"$.images[{index}]: duplicate image target {key!r}")
        seen_images.add(key)

    seen_dependencies: set[tuple[str, str]] = set()
    for index, dependency in enumerate(manifest["dependencies"]):
        key = (dependency["name"], dependency["version"])
        if key in seen_dependencies:
            raise Problem(f"$.dependencies[{index}]: duplicate dependency {key!r}")
        seen_dependencies.add(key)
        if not dependency["name"].strip() or not dependency["version"].strip():
            raise Problem(f"$.dependencies[{index}]: name and version must not be blank")

    sbom = manifest["sbom"]
    sbom_files = [entry for entry in manifest["files"] if entry["role"] == "sbom"]
    if sbom is not None:
        if sbom["file"] not in files_by_name or files_by_name[sbom["file"]]["role"] != "sbom":
            raise Problem("$.sbom.file: must name a file with role 'sbom'")
        seen_components = {(item["name"], item["version"]) for item in sbom["components"]}
        if len(seen_components) != len(sbom["components"]):
            raise Problem("$.sbom.components: duplicate component")
        if seen_components != seen_dependencies:
            missing = sorted(seen_dependencies - seen_components)
            extra = sorted(seen_components - seen_dependencies)
            raise Problem(f"$.sbom: CycloneDX components do not match shipped dependencies (missing={missing!r}, extra={extra!r})")
    if policy["requires_sbom"]:
        if "sbom" not in roles or sbom is None:
            raise Problem(f"profile {profile!r} requires a CycloneDX SBOM and sbom metadata")
    else:
        if "sbom" in roles and sbom is None:
            raise Problem("release carries an SBOM file without sbom metadata")
        if sbom is not None and "sbom" not in roles:
            raise Problem("$.sbom: metadata names no SBOM file")

    if inventory is not None:
        inventory_document = validate_inventory(inventory)
        entry = inventory_entry(inventory_document, manifest["repository"])
        if entry["disposition"] != "releasing":
            raise Problem(f"repository {manifest['repository']!r} is {entry['disposition']!r}, not a releasing repository")
        if manifest["profile"] != entry["profile"]:
            raise Problem(
                f"caller profile {manifest['profile']!r} is weaker or different from the authoritative profile {entry['profile']!r}"
            )
        if set(manifest["targets"]) != set(entry["targets"]):
            missing = sorted(set(entry["targets"]) - set(manifest["targets"]))
            extra = sorted(set(manifest["targets"]) - set(entry["targets"]))
            raise Problem(f"release targets do not match the authoritative target set (missing={missing!r}, extra={extra!r})")
        if not _json_equal(manifest["version_source"], entry["version_source"]):
            raise Problem("release version_source contradicts the authoritative inventory version source")
        approved_outputs = {output["name"]: output for output in entry["outputs"]}
        observed_outputs = {
            entry["name"]: {"name": entry["name"], "role": entry["role"], "target": entry["target"]}
            for entry in manifest["files"]
        }
        missing_outputs = sorted(set(approved_outputs) - set(observed_outputs))
        extra_outputs = sorted(set(observed_outputs) - set(approved_outputs))
        if missing_outputs:
            raise Problem(f"inventory requires the file {missing_outputs[0]!r}")
        if extra_outputs:
            raise Problem(f"release contains undeclared file {extra_outputs[0]!r} not in inventory")
        for name in sorted(set(approved_outputs) & set(observed_outputs)):
            if observed_outputs[name]["role"] != approved_outputs[name]["role"]:
                raise Problem(
                    f"file {name!r} has role {observed_outputs[name]['role']!r}, inventory requires {approved_outputs[name]['role']!r}"
                )
            if observed_outputs[name]["target"] != approved_outputs[name]["target"]:
                raise Problem(
                    f"file {name!r} has target {observed_outputs[name]['target']!r}, inventory requires {approved_outputs[name]['target']!r}"
                )
        trusted_issuers = set(entry["trusted_issuers"])
        if not trusted_issuers:
            raise Problem("inventory has no trusted issuer")
        for index, check in enumerate(manifest["checks"]):
            if check["issuer"] not in trusted_issuers:
                raise Problem(f"$.checks[{index}].issuer: {check['issuer']!r} is not a trusted issuer")
        for required_check in entry["required_checks"]:
            key = (required_check["name"], required_check["issuer"], required_check["category"])
            matching = [
                check
                for check in manifest["checks"]
                if (check["name"], check["issuer"], check["category"]) == key
            ]
            if not matching:
                raise Problem(f"inventory required check {key!r} has no successful evidence")
        expected_images = {
            (image["target"], image["name"], image["digest"]) for image in entry["required_images"]
        }
        observed_images = {
            (image["target"], image["name"], image["digest"]) for image in manifest["images"]
        }
        if expected_images != observed_images:
            missing_images = sorted(expected_images - observed_images)
            mismatched = sorted(
                (expected, observed)
                for expected in expected_images - observed_images
                for observed in observed_images
                if expected[0] == observed[0] and expected[1] == observed[1]
            )
            if mismatched:
                raise Problem(f"image digest mismatch against inventory evidence: {mismatched!r}")
            raise Problem(f"release images do not match inventory required images (missing={missing_images!r})")
    return manifest


def inventory_entry(inventory: dict, repository: str) -> dict:
    for entry in inventory["repositories"]:
        if entry["repository"] == repository:
            return entry
    raise Problem(f"repository {repository!r} is absent from the authoritative inventory")


def validate_inventory(document: object) -> dict:
    """Validate the authoritative inventory document. A caller cannot weaken or replace it."""
    _validate_schema(document, INVENTORY_SCHEMA)
    assert isinstance(document, dict)
    seen: set[str] = set()
    for index, entry in enumerate(document["repositories"]):
        path = f"$.repositories[{index}]"
        repository = _require_repository(entry["repository"], f"{path}.repository")
        if repository in seen:
            raise Problem(f"{path}.repository: duplicate repository {repository!r}")
        seen.add(repository)
        if not entry["owner"].strip():
            raise Problem(f"{path}.owner: expected a non-empty owner")
        disposition = entry["disposition"]
        releasing = disposition == "releasing"
        if releasing:
            if entry["profile"] is None:
                raise Problem(f"{path}.profile: a releasing repository requires a profile")
            special = SPECIAL_REPOSITORY_REQUIREMENTS.get(repository)
            if special is not None and entry["profile"] != special["profile"]:
                raise Problem(
                    f"{path}.profile: {repository!r} requires the {special['profile']!r} profile"
                )
            if entry["version_source"] is None:
                raise Problem(f"{path}.version_source: a releasing repository requires a canonical version source")
            source = entry["version_source"]
            _require_relative_text(source["file"], f"{path}.version_source.file")
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*(\.[A-Za-z_][A-Za-z0-9_.-]*)*", source["field"]):
                raise Problem(f"{path}.version_source.field: expected a field name")
            if not entry["targets"]:
                raise Problem(f"{path}.targets: a releasing repository requires exact targets")
            if len(set(entry["targets"])) != len(entry["targets"]):
                raise Problem(f"{path}.targets: duplicate target")
            for target_index, target in enumerate(entry["targets"]):
                _require_target(target, f"{path}.targets[{target_index}]")
            if not entry["outputs"]:
                raise Problem(f"{path}.outputs: a releasing repository requires its exact approved output set")
            output_names: set[str] = set()
            output_targets: set[str] = set()
            output_roles: set[str] = set()
            for output_index, output in enumerate(entry["outputs"]):
                output_path = f"{path}.outputs[{output_index}]"
                name = _require_safe_name(output["name"], f"{output_path}.name")
                if name in FORBIDDEN_RELEASE_NAMES:
                    raise Problem(f"{output_path}.name: reserved name {name!r}")
                if name in output_names:
                    raise Problem(f"{output_path}.name: duplicate output name {name!r}")
                output_names.add(name)
                target = _require_target(output["target"], f"{output_path}.target")
                if target not in entry["targets"]:
                    raise Problem(f"{output_path}.target: not in targets")
                output_targets.add(target)
                if output["role"] not in FILE_ROLES:
                    raise Problem(f"{output_path}.role: unknown role")
                output_roles.add(output["role"])
            if special is not None:
                for required_role in special["required_roles"]:
                    if required_role not in output_roles:
                        raise Problem(
                            f"{path}.outputs: {repository!r} requires a {required_role!r} approved output"
                        )
            if not entry["required_checks"]:
                raise Problem(f"{path}.required_checks: a releasing repository requires independent checks")
            check_keys: set[tuple[str, str]] = set()
            for check_index, check in enumerate(entry["required_checks"]):
                if not check["name"].strip() or not check["issuer"].strip():
                    raise Problem(f"{path}.required_checks[{check_index}]: expected non-empty name and issuer")
                key = (check["name"], check["issuer"])
                if key in check_keys:
                    raise Problem(f"{path}.required_checks[{check_index}]: duplicate check")
                check_keys.add(key)
            if special is not None:
                known_categories = {check["category"] for check in entry["required_checks"]}
                for category in special["required_checks"]:
                    if category not in known_categories:
                        raise Problem(
                            f"{path}.required_checks: {repository!r} requires the {category!r} check"
                        )
            if not entry["trusted_issuers"]:
                raise Problem(f"{path}.trusted_issuers: a releasing repository requires trusted issuers")
            if len(set(entry["trusted_issuers"])) != len(entry["trusted_issuers"]):
                raise Problem(f"{path}.trusted_issuers: duplicate issuer")
            for check in entry["required_checks"]:
                if check["issuer"] not in entry["trusted_issuers"]:
                    raise Problem(f"{path}.required_checks: issuer {check['issuer']!r} is not trusted")
            seen_images_entry: set[tuple[str, str]] = set()
            for image_index, image in enumerate(entry["required_images"]):
                target = _require_target(image["target"], f"{path}.required_images[{image_index}].target")
                if target not in entry["targets"]:
                    raise Problem(f"{path}.required_images[{image_index}].target: not in targets")
                if GHCR_NAME.fullmatch(image["name"]) is None:
                    raise Problem(f"{path}.required_images[{image_index}].name: expected a ghcr.io image")
                if IMAGE_DIGEST.fullmatch(image["digest"]) is None:
                    raise Problem(f"{path}.required_images[{image_index}].digest: invalid image digest")
                image_key = (image["target"], image["name"])
                if image_key in seen_images_entry:
                    raise Problem(f"{path}.required_images[{image_index}]: duplicate image target")
                seen_images_entry.add(image_key)
            image_targets = {image["target"] for image in entry["required_images"]}
            covered_targets = output_targets | image_targets
            if covered_targets != set(entry["targets"]):
                missing_targets = sorted(set(entry["targets"]) - covered_targets)
                raise Problem(f"{path}: no approved output or image for targets {missing_targets!r}")
            if len(set(entry["repository_dependencies"])) != len(entry["repository_dependencies"]):
                raise Problem(f"{path}.repository_dependencies: duplicate dependency")
            for dependency_index, dependency in enumerate(entry["repository_dependencies"]):
                dependency_repository = _require_repository(
                    dependency, f"{path}.repository_dependencies[{dependency_index}]"
                )
                if dependency_repository == repository:
                    raise Problem(f"{path}.repository_dependencies[{dependency_index}]: repository depends on itself")
        else:
            if entry["profile"] is not None:
                raise Problem(f"{path}.profile: only a releasing repository has a profile")
            if entry["version_source"] is not None:
                raise Problem(f"{path}.version_source: only a releasing repository has a version source")
            for key in (
                "targets",
                "outputs",
                "required_checks",
                "trusted_issuers",
                "required_images",
                "repository_dependencies",
            ):
                if entry[key]:
                    raise Problem(f"{path}.{key}: a {disposition!r} repository has no release requirements")
        mirror = entry["mirror"]
        if mirror["required"] and mirror["mode"] != "create-only":
            raise Problem(f"{path}.mirror: a required mirror must use create-only mode")
        if not mirror["required"] and mirror["mode"] != "none":
            raise Problem(f"{path}.mirror: contradictory mirror policy")
    return document


def canonical_bundle_list(files: list[dict]) -> list[dict]:
    return sorted(
        ({"name": entry["name"], "bytes": entry["bytes"], "sha256": entry["sha256"]} for entry in files),
        key=lambda entry: entry["name"],
    )


def bundle_digest(files: list[dict]) -> str:
    """SHA-256 over the canonical sorted list of all final file names, byte lengths and digests."""
    canonical = canonical_bundle_list(files)
    encoded = json.dumps(canonical, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def canonical_release_bytes(manifest: object) -> bytes:
    """The exact canonical UTF-8 bytes of release.json, including its final newline.

    Keys are sorted, separators are compact and non-ASCII characters are escaped. A seal must write these exact bytes
    and the bundle must bind both their SHA-256 and their byte count.
    """
    if not isinstance(manifest, dict):
        raise Problem("release manifest: expected an object")
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return encoded + b"\n"


def canonical_release_sha256(manifest: object) -> str:
    return hashlib.sha256(canonical_release_bytes(manifest)).hexdigest()


def validate_staged_dependency(document: object) -> dict:
    _validate_schema(document, DEPENDENCY_SCHEMA)
    assert isinstance(document, dict)
    _require_repository(document["repository"])
    validate_tag_and_version(document["tag"], document["version"])
    _require_hex40(document["commit"], "$.commit")
    _require_hex64(document["release_manifest_sha256"], "$.release_manifest_sha256")
    names: set[str] = set()
    by_name: dict[str, dict] = {}
    for index, asset in enumerate(document["assets"]):
        name = _require_safe_name(asset["name"], f"$.assets[{index}].name")
        if name in FORBIDDEN_BUNDLE_NAMES:
            raise Problem(f"$.assets[{index}].name: {name!r} belongs outside the sealed payload")
        if name in names:
            raise Problem(f"$.assets[{index}].name: duplicate asset name {name!r}")
        names.add(name)
        by_name[name] = asset
    for required in ("release.json", "SHA256SUMS"):
        if required not in by_name:
            raise Problem(f"$.assets: missing required asset {required!r}")
    if by_name["release.json"]["sha256"] != document["release_manifest_sha256"]:
        raise Problem("$.release_manifest_sha256: does not match the release.json asset digest")
    return document


def validate_bundle(document: object, as_of: datetime.date | str | None = None) -> dict:
    _validate_schema(document, BUNDLE_SCHEMA)
    assert isinstance(document, dict)
    _require_repository(document["repository"])
    validate_tag_and_version(document["tag"], document["version"])
    _require_hex40(document["commit"], "$.commit")
    _require_hex64(document["release_manifest_sha256"], "$.release_manifest_sha256")
    date = _as_of(as_of)
    workflow = document["workflow"]
    _require_repository(workflow["repository"], "$.workflow.repository")
    if WORKFLOW_PATH.fullmatch(workflow["path"]) is None:
        raise Problem("$.workflow.path: expected a path under .github/workflows/")
    _require_hex40(workflow["commit"], "$.workflow.commit")
    names: list[str] = []
    by_name: dict[str, dict] = {}
    for index, entry in enumerate(document["files"]):
        name = _require_safe_name(entry["name"], f"$.files[{index}].name")
        if name in FORBIDDEN_BUNDLE_NAMES:
            raise Problem(f"$.files[{index}].name: {name!r} is a post-seal approval, receipt or tag file")
        if name in by_name:
            raise Problem(f"$.files[{index}].name: duplicate file name {name!r}")
        names.append(name)
        by_name[name] = entry
    if names != sorted(names):
        raise Problem("$.files: bundle files must be listed in sorted order")
    for required in ("release.json", "SHA256SUMS"):
        if required not in by_name:
            raise Problem(f"$.files: missing required file {required!r}")
    if by_name["release.json"]["sha256"] != document["release_manifest_sha256"]:
        raise Problem("$.release_manifest_sha256: does not match release.json")
    signing = document["signing"]
    signature = signing["signature"]
    if signing["disposition"] == "signed":
        if signature != "SHA256SUMS.minisig" or "SHA256SUMS.minisig" not in by_name:
            raise Problem("$.signing: signed bundle requires SHA256SUMS.minisig")
        if signing["exception"] is not None:
            raise Problem("$.signing.exception: contradictory exception on a signed bundle")
    else:
        if signature is not None:
            raise Problem("$.signing.signature: an excepted bundle must not carry a signature file")
        if "SHA256SUMS.minisig" in by_name:
            raise Problem("$.files: an excepted bundle must not carry SHA256SUMS.minisig")
        _check_exception(signing["exception"], "$.signing.exception", date)
    computed = bundle_digest(document["files"])
    if computed != document["bundle_digest"]:
        raise Problem("$.bundle_digest: does not match the canonical sorted bundle files")
    return document


def validate_receipt(
    document: object,
    bundle: object | None = None,
    as_of: datetime.date | str | None = None,
) -> dict:
    _validate_schema(document, RECEIPT_SCHEMA)
    assert isinstance(document, dict)
    _require_repository(document["repository"])
    validate_tag_and_version(document["tag"], document["version"])
    _require_hex40(document["commit"], "$.commit")
    _require_hex40(document["tag_object"], "$.tag_object")
    _require_hex64(document["manifest_sha256"], "$.manifest_sha256")
    _require_hex64(document["bundle_digest"], "$.bundle_digest")
    _parse_timestamp(document["verified_at"], "$.verified_at")
    release = document["release"]
    if release["tag"] != document["tag"]:
        raise Problem("$.release.tag: contradicts the receipt tag")
    if release["draft"] is not False:
        raise Problem("$.release.draft: a published receipt must be non-draft")
    if release["prerelease"] is not True:
        raise Problem("$.release.prerelease: a beta receipt must be a prerelease")
    if release["latest"] is not False:
        raise Problem("$.release.latest: a beta receipt must have latest=false")
    names: set[str] = set()
    ids: set[int] = set()
    by_name: dict[str, dict] = {}
    for index, asset in enumerate(document["assets"]):
        name = _require_safe_name(asset["name"], f"$.assets[{index}].name")
        if name in FORBIDDEN_BUNDLE_NAMES:
            raise Problem(f"$.assets[{index}].name: {name!r} belongs outside the published assets")
        if name in names:
            raise Problem(f"$.assets[{index}].name: duplicate asset name {name!r}")
        if asset["id"] in ids:
            raise Problem(f"$.assets[{index}].id: duplicate release asset id {asset['id']!r}")
        names.add(name)
        ids.add(asset["id"])
        by_name[name] = asset
    for required in ("release.json", "SHA256SUMS"):
        if required not in by_name:
            raise Problem(f"$.assets: missing required asset {required!r}")
    if by_name["release.json"]["sha256"] != document["manifest_sha256"]:
        raise Problem("$.manifest_sha256: does not match the release.json asset digest")
    computed_digest = bundle_digest(document["assets"])
    if computed_digest != document["bundle_digest"]:
        raise Problem("$.bundle_digest: does not match the canonical sorted receipt asset list")
    if bundle is not None:
        bundle_document = validate_bundle(bundle, as_of)
        for field in ("repository", "tag", "version", "commit", "profile"):
            if document[field] != bundle_document[field]:
                raise Problem(f"$.{field}: receipt does not match the sealed bundle")
        if document["manifest_sha256"] != bundle_document["release_manifest_sha256"]:
            raise Problem("$.manifest_sha256: receipt does not match the sealed manifest")
        if document["bundle_digest"] != bundle_document["bundle_digest"]:
            raise Problem("$.bundle_digest: receipt does not match the sealed bundle digest")
        expected_assets = {
            (entry["name"], entry["bytes"], entry["sha256"]) for entry in bundle_document["files"]
        }
        observed_assets = {
            (entry["name"], entry["bytes"], entry["sha256"]) for entry in document["assets"]
        }
        if expected_assets != observed_assets:
            raise Problem("$.assets: receipt assets do not match the sealed bundle")
        if document["state"] == "verified":
            signature = bundle_document["signing"]["signature"]
            if signature is not None and signature not in by_name:
                raise Problem("$.assets: verified receipt is missing the detached signature")
    return document


def validate_verified_receipt(receipt: object, bundle: object | None = None, as_of: datetime.date | str | None = None) -> dict:
    document = validate_receipt(receipt, bundle, as_of)
    assert isinstance(document, dict)
    if document["state"] != "verified":
        raise Problem(f"receipt state is {document['state']!r}; only a verified, unretracted receipt is pin-eligible")
    return document


def validate_dependency_receipts(dependencies: list[object], receipts: list[object]) -> None:
    """Bijection: one canonical staged dependency and one full verified receipt per repository.

    A repository has one version line at a time. One staged dependency lock and one matching receipt cover the
    upstream release, with every deliverable member identified by its exact distinct bare asset name, byte length and
    SHA-256. Duplicate locks, duplicate or extra receipts, missing receipts and per-member split receipts are refused.
    """
    if not isinstance(dependencies, list) or not isinstance(receipts, list):
        raise Problem("dependencies and receipts must be lists")
    validated_dependencies = [validate_staged_dependency(item) for item in dependencies]
    validated_receipts = [validate_receipt(item) for item in receipts]
    dependency_repositories: set[str] = set()
    for dependency in validated_dependencies:
        repository = dependency["repository"]
        if repository in dependency_repositories:
            raise Problem(
                f"duplicate staged dependency for repository {repository!r}; one version line per repository at a time"
            )
        dependency_repositories.add(repository)
    seen_receipts: set[str] = set()
    receipts_by_repository: dict[str, dict] = {}
    for receipt in validated_receipts:
        if receipt["repository"] in seen_receipts:
            raise Problem(f"duplicate receipt for repository {receipt['repository']!r}")
        seen_receipts.add(receipt["repository"])
        receipts_by_repository[receipt["repository"]] = receipt
    for repository in sorted(seen_receipts - dependency_repositories):
        raise Problem(f"unexpected publication receipt for repository {repository!r} with no staged dependency")
    for dependency in validated_dependencies:
        repository = dependency["repository"]
        receipt = receipts_by_repository.get(repository)
        if receipt is None:
            raise Problem(f"missing publication receipt for dependency {repository!r}")
        if receipt["state"] != "verified":
            raise Problem(f"receipt for dependency {repository!r} is {receipt['state']!r}, not verified and unretracted")
        for field in ("tag", "version", "commit"):
            if receipt[field] != dependency[field]:
                raise Problem(f"receipt for dependency {repository!r} has a mismatched {field}")
        if receipt["manifest_sha256"] != dependency["release_manifest_sha256"]:
            raise Problem(f"receipt for dependency {repository!r} has a mismatched manifest digest")
        expected = {(asset["name"], asset["bytes"], asset["sha256"]) for asset in dependency["assets"]}
        observed = {(asset["name"], asset["bytes"], asset["sha256"]) for asset in receipt["assets"]}
        if expected != observed:
            raise Problem(f"receipt for dependency {repository!r} has mismatched assets")


def _ledger_internal(document: dict) -> None:
    entries = document["entries"]
    patches = [entry["patch"] for entry in entries]
    if patches != sorted(patches):
        raise Problem("$.entries: ledger entries are out of numeric order")
    if len(set(patches)) != len(patches):
        raise Problem("$.entries: duplicate patch number")
    for index, patch in enumerate(patches):
        if patch != index:
            raise Problem(f"$.entries: skipped beta patch {index}")
    seen_tags: set[str] = set()
    seen_bundle_digests: set[str] = set()
    seen_release_ids: set[int] = set()
    unresolved_indexes: list[int] = []
    for index, entry in enumerate(entries):
        path = f"$.entries[{index}]"
        if entry["patch"] != index:
            raise Problem(f"$.entries: skipped beta patch {index}")
        validate_tag_and_version(entry["tag"], entry["version"])
        if beta_patch(entry["tag"]) != entry["patch"]:
            raise Problem(f"{path}.tag: tag {entry['tag']!r} does not match patch {entry['patch']}")
        _require_hex40(entry["commit"], f"{path}.commit")
        _require_hex40(entry["tag_object"], f"{path}.tag_object")
        _require_hex64(entry["bundle_digest"], f"{path}.bundle_digest")
        if entry["bundle_digest"] in seen_bundle_digests:
            raise Problem(f"{path}.bundle_digest: duplicate bundle digest {entry['bundle_digest']}")
        seen_bundle_digests.add(entry["bundle_digest"])
        if entry["tag"] in seen_tags:
            raise Problem(f"{path}.tag: duplicate tag")
        seen_tags.add(entry["tag"])
        state = entry["state"]
        release_id = entry["release_id"]
        if state in UNRESOLVED_LEDGER_STATES:
            unresolved_indexes.append(index)
        if state in ("tagged", "staged", "abandoned"):
            if release_id is not None:
                raise Problem(f"{path}.release_id: must be null for state {state!r}")
        else:
            if release_id is None:
                raise Problem(f"{path}.release_id: required for state {state!r}")
            if release_id in seen_release_ids:
                raise Problem(f"{path}.release_id: duplicate release id {release_id}")
            seen_release_ids.add(release_id)
        evidence = entry["evidence"]
        _require_hex64(evidence["approval_digest"], f"{path}.evidence.approval_digest")
        for field in ("publication_receipt_digest", "verification_digest"):
            if evidence[field] is not None:
                _require_hex64(evidence[field], f"{path}.evidence.{field}")
        publication_ref = evidence["publication_receipt_digest"]
        verification_ref = evidence["verification_digest"]
        if publication_ref is not None and state not in ("published", "verified", "quarantined"):
            raise Problem(f"{path}.evidence.publication_receipt_digest: requires a published, verified or quarantined state")
        if verification_ref is not None and state not in ("verified", "quarantined"):
            raise Problem(f"{path}.evidence.verification_digest: requires a verified or quarantined state")
        if release_id is None and (publication_ref is not None or verification_ref is not None):
            raise Problem(f"{path}.evidence: publication and verification evidence require a Release ID")
        if verification_ref is not None and publication_ref is None:
            raise Problem(f"{path}.evidence.verification_digest: requires publication_receipt_digest")
        if state == "published" and (publication_ref is not None or verification_ref is not None):
            raise Problem(f"{path}.evidence: published state cannot carry publication receipt or verification evidence before verification")
        if state == "verified" and (publication_ref is None or verification_ref is None):
            raise Problem(f"{path}.evidence: verified state requires publication receipt and verification evidence")
        if state == "quarantined" and (publication_ref is None) != (verification_ref is None):
            raise Problem(f"{path}.evidence: quarantined state requires both publication receipt and verification evidence, or neither")
        if state == "abandoned" and (publication_ref is not None or verification_ref is not None):
            raise Problem(f"{path}.evidence: abandoned state cannot carry publication or verification evidence")
    if len(unresolved_indexes) > 1:
        raise Problem("$.entries: more than one unresolved tag")
    if unresolved_indexes and unresolved_indexes[0] != len(entries) - 1:
        raise Problem(f"$.entries[{unresolved_indexes[0]}].state: unresolved tag must be the last ledger entry")
    seen_attempts: set[tuple] = set()
    for index, attempt in enumerate(document["discarded_attempts"]):
        path = f"$.discarded_attempts[{index}]"
        _require_hex40(attempt["commit"], f"{path}.commit")
        if not attempt["reason"].strip():
            raise Problem(f"{path}.reason: expected a non-empty reason")
        key = (attempt["commit"], attempt["stage"], attempt["outcome"], attempt["reason"])
        if key in seen_attempts:
            raise Problem(f"{path}: duplicate discarded attempt")
        seen_attempts.add(key)


def validate_ledger(document: object) -> dict:
    _validate_schema(document, LEDGER_SCHEMA)
    assert isinstance(document, dict)
    _require_repository(document["repository"])
    _ledger_internal(document)
    return document


def reconcile_ledger(ledger: object, remote_refs: list[object]) -> int:
    """Reconcile every remote beta tag with the immutable ledger. Return the next numeric patch."""
    document = validate_ledger(ledger)
    if not isinstance(remote_refs, list):
        raise Problem("remote_refs: expected a list")
    refs: dict[str, dict] = {}
    for index, ref in enumerate(remote_refs):
        path = f"remote_refs[{index}]"
        if not isinstance(ref, dict):
            raise Problem(f"{path}: expected an object")
        allowed = {"name", "object_type", "object_id", "peeled_commit", "tag_name"}
        unknown = set(ref) - allowed
        if unknown:
            raise Problem(f"{path}: unknown field {sorted(unknown)[0]!r}")
        name = ref.get("name")
        if not isinstance(name, str) or not name:
            raise Problem(f"{path}.name: expected a non-empty tag name")
        if name in refs:
            raise Problem(f"{path}.name: duplicate remote tag {name!r}")
        object_type = ref.get("object_type")
        if object_type not in ("tag", "commit"):
            raise Problem(f"{path}.object_type: expected 'tag' or 'commit'")
        _require_hex40(ref.get("object_id"), f"{path}.object_id")
        _require_hex40(ref.get("peeled_commit"), f"{path}.peeled_commit")
        tag_name = ref.get("tag_name")
        if tag_name is not None and not isinstance(tag_name, str):
            raise Problem(f"{path}.tag_name: expected a string or null")
        refs[name] = ref
    entries_by_tag = {entry["tag"]: entry for entry in document["entries"]}
    beta_refs = {name: ref for name, ref in refs.items() if _is_beta_ref(name)}
    for name, ref in sorted(beta_refs.items()):
        if BETA_TAG.fullmatch(name) is None:
            raise Problem(f"remote beta ref {name!r} is malformed; aliases and non-exact tags are not allowed")
        if ref["object_type"] != "tag":
            raise Problem(f"remote beta ref {name!r} is lightweight, not an annotated tag object")
        if ref["tag_name"] != name:
            raise Problem(f"remote beta ref {name!r} embeds tag name {ref['tag_name']!r}")
        entry = entries_by_tag.get(name)
        if entry is None:
            raise Problem(f"remote beta ref {name!r} is unrecorded in the ledger")
        if ref["object_id"] != entry["tag_object"]:
            raise Problem(f"remote beta tag {name!r} moved: tag object differs from the ledger")
        if ref["peeled_commit"] != entry["commit"]:
            raise Problem(f"remote beta tag {name!r} moved: peeled commit differs from the ledger")
    for entry in document["entries"]:
        if entry["tag"] not in beta_refs:
            raise Problem(f"ledger beta tag {entry['tag']!r} is absent from the remote refs")
    return len(document["entries"])


def validate_ledger_transition(previous: object, current: object) -> dict:
    """The ledger is append-only: earlier entries and discarded attempts stay immutable."""
    before = validate_ledger(previous)
    after = validate_ledger(current)
    if before["repository"] != after["repository"]:
        raise Problem("ledger repository changed")
    if len(after["entries"]) < len(before["entries"]):
        raise Problem("ledger entries were removed")
    before_count = len(before["entries"])
    after_count = len(after["entries"])
    if after_count > before_count:
        if after_count != before_count + 1:
            raise Problem("ledger transition must append exactly one patch at a time")
        if any(entry["state"] in UNRESOLVED_LEDGER_STATES for entry in before["entries"]):
            raise Problem("ledger transition cannot append while an earlier tag is unresolved; resolve the prefix first")
        if after["entries"][:before_count] != before["entries"]:
            raise Problem("ledger transition cannot mix an append with a state rewrite")
        appended = after["entries"][-1]
        if appended["patch"] != before_count:
            raise Problem(f"$.entries[{before_count}].patch: appended entry is not the next patch")
        if appended["state"] != "tagged" or appended["release_id"] is not None:
            raise Problem("appended ledger entry must start in exact initial state 'tagged' with no release id")
        if appended["evidence"]["approval_digest"] is None:
            raise Problem("appended ledger entry requires the immutable original approval_digest")
        if (
            appended["evidence"]["publication_receipt_digest"] is not None
            or appended["evidence"]["verification_digest"] is not None
        ):
            raise Problem("appended ledger entry must start with no publication or verification evidence")
        if any(entry["bundle_digest"] == appended["bundle_digest"] for entry in before["entries"]):
            raise Problem(f"$.entries[{before_count}].bundle_digest: duplicate bundle digest")
    allowed_transitions = {
        "tagged": {"tagged", "staged", "abandoned", "quarantined"},
        "staged": {"staged", "published", "abandoned", "quarantined"},
        "published": {"published", "verified", "quarantined"},
        "verified": {"verified", "quarantined"},
        "quarantined": {"quarantined"},
        "abandoned": {"abandoned"},
    }
    changed_entries = 0
    for index, old in enumerate(before["entries"]):
        new = after["entries"][index]
        if old != new:
            changed_entries += 1
        for field in ("patch", "tag", "version", "commit", "tag_object", "bundle_digest"):
            if old[field] != new[field]:
                raise Problem(f"$.entries[{index}].{field}: immutable ledger field changed")
        if new["state"] not in allowed_transitions[old["state"]]:
            raise Problem(f"$.entries[{index}].state: illegal transition from {old['state']!r} to {new['state']!r}")
        if old["evidence"]["approval_digest"] != new["evidence"]["approval_digest"]:
            raise Problem(f"$.entries[{index}].evidence.approval_digest: immutable original approval changed")
        if old["release_id"] is not None and new["release_id"] != old["release_id"]:
            raise Problem(f"$.entries[{index}].release_id: immutable release id changed")
        if old["release_id"] is None and new["release_id"] is not None and new["state"] not in ("published", "verified", "quarantined"):
            raise Problem(f"$.entries[{index}].release_id: cannot be set before publication")
        if old["state"] in ("tagged", "staged") and new["state"] == "quarantined":
            if new["release_id"] is None:
                raise Problem(f"$.entries[{index}].release_id: prepublication quarantine requires an observed draft release_id")
        if new["state"] in ("quarantined", "abandoned") and new["evidence"] != old["evidence"]:
            raise Problem(f"$.entries[{index}]: {new['state']} transition must preserve evidence and cannot add or change it")
        for field in ("publication_receipt_digest", "verification_digest"):
            old_ref = old["evidence"][field]
            new_ref = new["evidence"][field]
            if old_ref is not None and new_ref != old_ref:
                raise Problem(f"$.entries[{index}].evidence.{field}: immutable evidence digest changed")
            if old_ref is None and new_ref is not None:
                if field == "publication_receipt_digest" and new["state"] != "verified":
                    raise Problem(f"$.entries[{index}].evidence.publication_receipt_digest: can first appear only with verified state")
                if field == "verification_digest":
                    if new["state"] != "verified":
                        raise Problem(f"$.entries[{index}].evidence.verification_digest: can first appear only with verified state")
                    if new["evidence"]["publication_receipt_digest"] is None:
                        raise Problem(f"$.entries[{index}].evidence.verification_digest: requires publication_receipt_digest")
    if after_count == before_count and changed_entries > 1:
        raise Problem("ledger transition may rewrite only one entry at a time")
    if len(after["discarded_attempts"]) < len(before["discarded_attempts"]):
        raise Problem("$.discarded_attempts: earlier attempts were removed")
    if after["discarded_attempts"][: len(before["discarded_attempts"])] != before["discarded_attempts"]:
        raise Problem("$.discarded_attempts: earlier attempts changed")
    return after


def plan_tag(
    ledger: object,
    remote_refs: list[object],
    *,
    tag: str,
    version: str,
    commit: str,
    approved_commit: str,
    default_tip: str,
    bundle: object | None = None,
    as_of: datetime.date | str | None = None,
) -> dict:
    """Decide whether an approved tag is resumed or the next numeric patch is allocated.

    Both decisions require the exact sealed bundle for the tag, version and commit target. A resume also requires
    the sealed bundle_digest to equal the immutable digest recorded on the approved ledger entry. Later approval,
    publication receipt and verification records are linked only by digest refs in entry.evidence; nothing inside
    the sealed bundle or release.json refers back to the ledger, so there is no circular reference.
    """
    document = validate_ledger(ledger)
    reconcile_ledger(document, remote_refs)
    patch = validate_tag_and_version(tag, version)
    _require_hex40(commit, "commit")
    _require_hex40(approved_commit, "approved_commit")
    _require_hex40(default_tip, "default_tip")
    if bundle is None:
        raise Problem("approved sealed bundle is required for tag allocation or resume")
    sealed = validate_bundle(bundle, as_of=as_of)
    if sealed["repository"] != document["repository"]:
        raise Problem("sealed bundle repository does not match the ledger repository")
    if sealed["tag"] != tag or sealed["version"] != version or sealed["commit"] != commit:
        raise Problem("sealed bundle target does not match the approved tag, version and commit")
    seal_digest = sealed["bundle_digest"]
    refs = {ref["name"]: ref for ref in remote_refs}
    existing = next((entry for entry in document["entries"] if entry["tag"] == tag), None)
    if existing is not None:
        if existing["state"] not in ("tagged", "staged"):
            raise Problem(
                f"tag {tag!r} reuses spent patch {patch}; state {existing['state']!r} is already resolved and a new patch is required"
            )
        if existing["commit"] != commit or existing["commit"] != approved_commit:
            raise Problem(f"resume of {tag!r} does not match the original approved target {existing['commit']}")
        if existing["tag_object"] != refs[tag]["object_id"]:
            raise Problem(f"resume of {tag!r} found a moved tag object")
        if existing["patch"] != patch:
            raise Problem(f"resume of {tag!r} has a mismatched patch")
        if existing["bundle_digest"] != seal_digest:
            raise Problem(f"seal for tag {tag!r} does not match the approved ledger bundle_digest")
        return {
            "action": "resume",
            "patch": patch,
            "tag": tag,
            "version": version,
            "commit": commit,
            "tag_object": existing["tag_object"],
            "bundle_digest": seal_digest,
            "approval_digest": existing["evidence"]["approval_digest"],
        }
    unresolved = [entry for entry in document["entries"] if entry["state"] in UNRESOLVED_LEDGER_STATES]
    if unresolved:
        first = unresolved[0]
        raise Problem(
            f"cannot allocate a new tag while {first['tag']!r} is unresolved in state {first['state']!r}"
        )
    next_patch = len(document["entries"])
    if patch < next_patch:
        raise Problem(f"tag {tag!r} reuses spent patch {patch}; the next allocated patch is {next_patch}")
    if patch > next_patch:
        raise Problem(f"tag {tag!r} skips patch {next_patch}; the next allocated patch is {next_patch}")
    if approved_commit != commit:
        raise Problem(f"new tag {tag!r} commit does not match the approved target")
    if commit != default_tip:
        raise Problem(f"new tag {tag!r} does not peel to the exact approved default tip")
    if tag in refs:
        raise Problem(f"tag {tag!r} exists remotely but is absent from the ledger")
    if any(entry["bundle_digest"] == seal_digest for entry in document["entries"]):
        raise Problem("sealed bundle digest is already bound to another ledger entry")
    return {
        "action": "allocate",
        "patch": patch,
        "tag": tag,
        "version": version,
        "commit": commit,
        "bundle_digest": seal_digest,
    }


def validate_release_against_bundle(
    release: object,
    bundle: object,
    as_of: datetime.date | str | None = None,
) -> dict:
    manifest = validate_release(release, as_of=as_of)
    sealed = validate_bundle(bundle, as_of=as_of)
    for field in ("repository", "tag", "version", "commit", "profile"):
        if manifest[field] != sealed[field]:
            raise Problem(f"$.{field}: release manifest and sealed bundle disagree")
    if not _json_equal(manifest["workflow"], sealed["workflow"]):
        raise Problem("$.workflow: release manifest and sealed bundle disagree")
    canonical = canonical_release_bytes(manifest)
    canonical_sha = hashlib.sha256(canonical).hexdigest()
    release_json_entry = next((entry for entry in sealed["files"] if entry["name"] == "release.json"), None)
    if (
        release_json_entry is None
        or sealed["release_manifest_sha256"] != canonical_sha
        or release_json_entry["sha256"] != canonical_sha
        or release_json_entry["bytes"] != len(canonical)
    ):
        raise Problem(
            "release.json canonical bytes and count do not match the sealed bundle manifest digest"
        )
    bundle_payloads = {
        (entry["name"], entry["bytes"], entry["sha256"])
        for entry in sealed["files"]
        if entry["name"] not in ("release.json", "SHA256SUMS", "SHA256SUMS.minisig")
    }
    manifest_files = {
        (entry["name"], entry["bytes"], entry["sha256"]) for entry in manifest["files"]
    }
    if bundle_payloads != manifest_files:
        raise Problem("$.files: release manifest file list does not match the sealed payload files")
    expected_disposition = "signed" if manifest["signing"]["disposition"] == "minisign" else "exception"
    if sealed["signing"]["disposition"] != expected_disposition:
        raise Problem("$.signing: release manifest and sealed bundle signing dispositions disagree")
    if expected_disposition == "exception" and not _json_equal(
        manifest["signing"]["exception"], sealed["signing"]["exception"]
    ):
        raise Problem("$.signing.exception: release manifest and sealed bundle exceptions disagree")
    return sealed


def publication_gates() -> dict:
    return {key: dict(value) for key, value in GATE_IMPLEMENTATION.items()}


def validate_publication_preconditions(
    release: object,
    inventory: object,
    bundle: object,
    dependencies: list[object] | None = None,
    receipts: list[object] | None = None,
    as_of: datetime.date | str | None = None,
) -> None:
    """Fail closed: #31 to #34 are separate gates and publication is disabled while any is incomplete."""
    validate_release(release, inventory=inventory, as_of=as_of)
    validate_release_against_bundle(release, bundle, as_of=as_of)
    inventory_document = validate_inventory(inventory)
    assert isinstance(release, dict)
    entry = inventory_entry(inventory_document, release["repository"])
    validated_dependencies = [validate_staged_dependency(item) for item in dependencies or []]
    declared_dependencies = set(entry["repository_dependencies"])
    provided_dependencies = {item["repository"] for item in validated_dependencies}
    missing = sorted(declared_dependencies - provided_dependencies)
    extra = sorted(provided_dependencies - declared_dependencies)
    if missing or extra:
        raise Problem(
            f"dependency locks do not match the authoritative inventory (missing={missing!r}, extra={extra!r})"
        )
    validate_dependency_receipts(validated_dependencies, receipts or [])
    incomplete = [key for key, value in GATE_IMPLEMENTATION.items() if not value["complete"]]
    if incomplete:
        raise Problem(
            "publication is disabled until the remaining release gates are complete: "
            + ", ".join(f"{key} {GATE_IMPLEMENTATION[key]['name']}" for key in incomplete)
        )


def git_remote_refs(repo: Path) -> list[dict]:
    refs: list[dict] = []
    for name in [line for line in git(repo, "tag", "--list").splitlines() if line]:
        object_type = git(repo, "cat-file", "-t", f"refs/tags/{name}")
        object_id = git(repo, "rev-parse", f"refs/tags/{name}")
        peeled = git(repo, "rev-parse", f"refs/tags/{name}^{{commit}}")
        embedded: str | None = None
        if object_type == "tag":
            try:
                embedded = _tag_embedded_name(repo, name)
            except Problem:
                embedded = ""
        refs.append(
            {
                "name": name,
                "object_type": object_type,
                "object_id": object_id,
                "peeled_commit": peeled,
                "tag_name": embedded,
            }
        )
    return refs


def load_json(path: str | Path, label: str = "document") -> object:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise Problem(f"{label} {path!r} does not exist") from error
    except json.JSONDecodeError as error:
        raise Problem(f"{label} {path!r} is not valid JSON: {error}") from error


def gate(args: argparse.Namespace) -> str:
    check_kind(args.kind)
    repo = Path(args.repo).resolve()
    tags = [line for line in git(repo, "tag", "--list").splitlines() if line]
    commit = check_annotated_tag(repo, args.tag, args.commit)
    version_field = getattr(args, "version_field", "")
    version = manifest_version(repo, args.manifest_file, version_field)
    validate_tag_and_version(args.tag, version)
    validate_next_patch(args.tag, tags)
    resume = bool(getattr(args, "resume", False))
    check_ancestor(repo, commit, args.default_branch, exact_tip=not resume)
    ledger_path = getattr(args, "ledger", "")
    if resume and not ledger_path:
        raise Problem("resuming an existing approved tag requires the durable ledger to verify the original target")
    if ledger_path:
        ledger = load_json(ledger_path, "ledger")
        refs = git_remote_refs(repo)
        reconcile_ledger(ledger, refs)
        if resume:
            entry = next((item for item in ledger["entries"] if item["tag"] == args.tag), None)
            if entry is None:
                raise Problem(f"resume tag {args.tag!r} is absent from the durable ledger")
            if entry["state"] not in ("tagged", "staged"):
                raise Problem(f"resume tag {args.tag!r} is already resolved in state {entry['state']!r}")
            if entry["commit"] != commit:
                raise Problem(f"resume tag {args.tag!r} does not match the original approved target {entry['commit']}")
            remote = next(item for item in refs if item["name"] == args.tag)
            if remote["object_id"] != entry["tag_object"]:
                raise Problem(f"resume tag {args.tag!r} found a moved tag object")
    return version


def _validate_document_command(args: argparse.Namespace) -> None:
    entity = args.entity
    document = load_json(args.file, entity)
    as_of = args.as_of
    if entity == "release":
        inventory = load_json(args.inventory, "inventory") if args.inventory else None
        validate_release(document, inventory=inventory, as_of=as_of)
    elif entity == "profile":
        validate_profile_record(document)
    elif entity == "inventory":
        validate_inventory(document)
    elif entity == "staged-dependency":
        validate_staged_dependency(document)
    elif entity == "bundle":
        validate_bundle(document, as_of=as_of)
    elif entity == "receipt":
        bundle = load_json(args.bundle, "bundle") if args.bundle else None
        validate_receipt(document, bundle, as_of=as_of)
    elif entity == "ledger":
        validate_ledger(document)
    else:
        raise Problem(f"unknown entity {entity!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    gate_parser = sub.add_parser("gate", help="validate the tag, manifest, annotated tag, patch and ancestry")
    gate_parser.add_argument("--repo", default=".", help="repository working tree")
    gate_parser.add_argument("--tag", required=True, help="pushed tag, for example beta-v0.0.0")
    gate_parser.add_argument("--manifest-file", default="", help="manifest file, or detect package.json, Cargo.toml or VERSION")
    gate_parser.add_argument("--version-field", default="", help="field within the canonical version file, for example version")
    gate_parser.add_argument("--default-branch", default="master", help="default branch name")
    gate_parser.add_argument("--commit", required=True, help="expected tagged commit OID")
    gate_parser.add_argument("--kind", required=True, help="plugin, service, platform, app, tool or contract")
    gate_parser.add_argument("--resume", action="store_true", help="resume an existing approved tag even if master advanced")
    gate_parser.add_argument("--ledger", default="", help="optional durable ledger JSON to reconcile with local tags")

    validate_parser = sub.add_parser("validate", help="validate a closed release contract document")
    validate_parser.add_argument("entity", choices=("release", "profile", "inventory", "staged-dependency", "bundle", "receipt", "ledger"))
    validate_parser.add_argument("file", help="JSON document")
    validate_parser.add_argument("--inventory", default="", help="authoritative inventory JSON for a release")
    validate_parser.add_argument("--bundle", default="", help="sealed bundle JSON for a receipt")
    validate_parser.add_argument("--as-of", default=None, help="date for exception expiry, YYYY-MM-DD")

    ledger_parser = sub.add_parser("ledger-check", help="reconcile a ledger with all remote beta refs")
    ledger_parser.add_argument("--ledger", required=True)
    ledger_parser.add_argument("--remote-refs", required=True)

    plan_parser = sub.add_parser("plan-tag", help="decide between resuming an approved tag and allocating the next patch")
    plan_parser.add_argument("--ledger", required=True)
    plan_parser.add_argument("--remote-refs", required=True)
    plan_parser.add_argument("--tag", required=True)
    plan_parser.add_argument("--version", required=True)
    plan_parser.add_argument("--commit", required=True)
    plan_parser.add_argument("--approved-commit", required=True)
    plan_parser.add_argument("--default-tip", required=True)
    plan_parser.add_argument("--bundle", required=True, help="exact sealed bundle JSON")
    plan_parser.add_argument("--as-of", default=None, help="date for exception expiry, YYYY-MM-DD")

    transition_parser = sub.add_parser("ledger-transition", help="verify an append-only ledger transition")
    transition_parser.add_argument("--previous", required=True)
    transition_parser.add_argument("--current", required=True)

    sub.add_parser("publication", help="fail closed while the remaining release gates are incomplete")
    sub.add_parser("publication-gates", help="print the gate implementation status as JSON")

    args = parser.parse_args(argv)
    try:
        if args.command == "gate":
            print(gate(args))
        elif args.command == "validate":
            _validate_document_command(args)
            print("ok")
        elif args.command == "ledger-check":
            next_patch = reconcile_ledger(load_json(args.ledger, "ledger"), load_json(args.remote_refs, "remote refs"))
            print(next_patch)
        elif args.command == "plan-tag":
            result = plan_tag(
                load_json(args.ledger, "ledger"),
                load_json(args.remote_refs, "remote refs"),
                tag=args.tag,
                version=args.version,
                commit=args.commit,
                approved_commit=args.approved_commit,
                default_tip=args.default_tip,
                bundle=load_json(args.bundle, "bundle"),
                as_of=args.as_of,
            )
            print(json.dumps(result, sort_keys=True))
        elif args.command == "ledger-transition":
            validate_ledger_transition(load_json(args.previous, "previous ledger"), load_json(args.current, "current ledger"))
            print("ok")
        elif args.command == "publication":
            incomplete = [key for key, value in GATE_IMPLEMENTATION.items() if not value["complete"]]
            if incomplete:
                raise Problem(
                    "publication is disabled until the remaining release gates are complete: "
                    + ", ".join(f"{key} {GATE_IMPLEMENTATION[key]['name']}" for key in incomplete)
                )
            raise Problem("publication requires the verified seal, approval and remote draft inputs that #31 to #34 add")
        elif args.command == "publication-gates":
            print(json.dumps(publication_gates(), sort_keys=True))
        return 0
    except Problem as error:
        print(f"release protocol: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

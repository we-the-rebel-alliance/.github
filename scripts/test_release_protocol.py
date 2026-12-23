#!/usr/bin/env python3
"""Tests for the shared release protocol gate in scripts/release_protocol.py."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_protocol as protocol  # noqa: E402


def run(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "PATH": "/usr/bin:/bin",
        },
    )
    return result.stdout.strip()


def repository(version: str = "0.0.0-beta", tags: list[str] | None = None) -> tuple[tempfile.TemporaryDirectory, Path, str]:
    temporary = tempfile.TemporaryDirectory()
    repo = Path(temporary.name)
    run(repo, "init", "-q", "-b", "master")
    (repo / "package.json").write_text(json.dumps({"name": "example", "version": version}) + "\n", encoding="utf-8")
    run(repo, "add", ".")
    run(repo, "commit", "-q", "-m", "initial")
    commit = run(repo, "rev-parse", "HEAD")
    run(repo, "update-ref", "refs/remotes/origin/master", commit)
    for tag in tags or []:
        run(repo, "tag", "-a", tag, "-m", tag)
    return temporary, repo, commit


class TagAndVersion(unittest.TestCase):
    def test_a_matching_beta_tag_and_version_pass(self):
        self.assertEqual(protocol.validate_tag_and_version("beta-v0.0.0", "0.0.0-beta"), 0)
        self.assertEqual(protocol.validate_tag_and_version("beta-v0.0.14", "0.0.14-beta"), 14)

    def test_a_tag_without_the_beta_prefix_fails(self):
        with self.assertRaisesRegex(protocol.Problem, "beta-v0.0.<patch>"):
            protocol.beta_patch("v0.0.0-beta")

    def test_a_version_without_the_beta_suffix_fails(self):
        with self.assertRaisesRegex(protocol.Problem, "0.0.<patch>-beta"):
            protocol.version_patch("0.0.0")

    def test_a_tag_and_version_with_different_patches_fail(self):
        with self.assertRaisesRegex(protocol.Problem, "names patch 0"):
            protocol.validate_tag_and_version("beta-v0.0.0", "0.0.1-beta")

    def test_another_line_fails(self):
        with self.assertRaises(protocol.Problem):
            protocol.beta_patch("beta-v0.1.0")


class NextPatch(unittest.TestCase):
    def test_the_first_release_is_patch_zero(self):
        self.assertEqual(protocol.validate_next_patch("beta-v0.0.0", ["beta-v0.0.0"]), 0)

    def test_the_next_release_is_exactly_one_above_the_highest_beta_patch(self):
        tags = ["beta-v0.0.0", "beta-v0.0.1", "beta-v0.0.2"]
        self.assertEqual(protocol.validate_next_patch("beta-v0.0.3", ["beta-v0.0.0", "beta-v0.0.1", "beta-v0.0.2", "beta-v0.0.3"]), 3)

    def test_a_skipped_patch_fails(self):
        with self.assertRaisesRegex(protocol.Problem, "expected patch 3"):
            protocol.validate_next_patch("beta-v0.0.4", ["beta-v0.0.0", "beta-v0.0.1", "beta-v0.0.2", "beta-v0.0.4"])

    def test_reusing_an_earlier_patch_fails(self):
        with self.assertRaisesRegex(protocol.Problem, "expected patch 2"):
            protocol.validate_next_patch("beta-v0.0.0", ["beta-v0.0.0", "beta-v0.0.1"])

    def test_old_legacy_v_tags_are_ignored(self):
        self.assertEqual(protocol.validate_next_patch("beta-v0.0.0", ["v0.0.14", "beta-v0.0.0"]), 0)


class Manifest(unittest.TestCase):
    def test_package_json_is_detected(self):
        temporary, repo, _ = repository("0.0.4-beta")
        self.addCleanup(temporary.cleanup)
        self.assertEqual(protocol.manifest_version(repo), "0.0.4-beta")

    def test_cargo_toml_is_read(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "Cargo.toml").write_text('[package]\nname = "metal"\nversion = "0.0.0-beta"\n', encoding="utf-8")
            self.assertEqual(protocol.manifest_version(repo), "0.0.0-beta")

    def test_version_file_is_read(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "VERSION").write_text("0.0.0-beta\n", encoding="utf-8")
            self.assertEqual(protocol.manifest_version(repo), "0.0.0-beta")

    def test_a_manifest_outside_the_repository_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            with self.assertRaisesRegex(protocol.Problem, "outside the repository"):
                protocol.manifest_version(repo, "../package.json")


class Gate(unittest.TestCase):
    def args(self, repo: Path, commit: str, tag: str = "beta-v0.0.0", kind: str = "plugin") -> object:
        return protocol.argparse.Namespace(
            repo=str(repo),
            tag=tag,
            commit=commit,
            manifest_file="",
            default_branch="master",
            kind=kind,
        )

    def test_a_valid_release_passes(self):
        temporary, repo, commit = repository()
        self.addCleanup(temporary.cleanup)
        run(repo, "tag", "-a", "beta-v0.0.0", "-m", "beta-v0.0.0")
        self.assertEqual(protocol.gate(self.args(repo, commit)), "0.0.0-beta")

    def test_a_lightweight_tag_fails(self):
        temporary, repo, commit = repository()
        self.addCleanup(temporary.cleanup)
        run(repo, "tag", "beta-v0.0.0")
        with self.assertRaisesRegex(protocol.Problem, "not an annotated tag"):
            protocol.gate(self.args(repo, commit))

    def test_a_commit_from_a_side_branch_fails_ancestry(self):
        temporary, repo, commit = repository()
        self.addCleanup(temporary.cleanup)
        run(repo, "checkout", "-q", "-b", "side")
        (repo / "side.txt").write_text("side\n", encoding="utf-8")
        run(repo, "add", ".")
        run(repo, "commit", "-q", "-m", "side")
        side = run(repo, "rev-parse", "HEAD")
        run(repo, "tag", "-a", "beta-v0.0.0", "-m", "beta-v0.0.0")
        with self.assertRaisesRegex(protocol.Problem, "not an ancestor"):
            protocol.gate(self.args(repo, side))

    def test_an_unknown_kind_fails(self):
        with self.assertRaisesRegex(protocol.Problem, "not one of"):
            protocol.check_kind("other")

    def test_the_embedded_tag_name_must_match_the_ref_name(self):
        temporary, repo, commit = repository()
        self.addCleanup(temporary.cleanup)
        body = (
            f"object {commit}\n"
            "type commit\n"
            "tag beta-v0.0.1\n"
            "tagger Test <test@example.invalid> 0 +0000\n"
            "\n"
            "wrong embedded name\n"
        )
        tag_object = subprocess.run(
            ["git", "-C", str(repo), "hash-object", "-t", "tag", "-w", "--stdin"],
            input=body,
            check=True,
            capture_output=True,
            text=True,
            env={
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
                "PATH": "/usr/bin:/bin",
            },
        ).stdout.strip()
        run(repo, "update-ref", "refs/tags/beta-v0.0.0", tag_object)
        with self.assertRaisesRegex(protocol.Problem, "embeds the name"):
            protocol.gate(self.args(repo, commit))

    def test_a_new_tag_must_peel_to_the_exact_default_tip(self):
        temporary, repo, commit = repository()
        self.addCleanup(temporary.cleanup)
        run(repo, "tag", "-a", "beta-v0.0.0", "-m", "beta-v0.0.0")
        (repo / "later.txt").write_text("later\n", encoding="utf-8")
        run(repo, "add", ".")
        run(repo, "commit", "-q", "-m", "advance")
        later = run(repo, "rev-parse", "HEAD")
        run(repo, "update-ref", "refs/remotes/origin/master", later)
        run(repo, "checkout", "-q", commit)
        with self.assertRaisesRegex(protocol.Problem, "exact approved"):
            protocol.gate(self.args(repo, commit))
        namespace = self.args(repo, commit)
        namespace.resume = True
        with self.assertRaisesRegex(protocol.Problem, "requires the durable ledger"):
            protocol.gate(namespace)
        tag_object = run(repo, "rev-parse", "refs/tags/beta-v0.0.0")
        ledger = {
            "schema": "release-ledger.v1",
            "repository": "example/example",
            "entries": [
                {
                    "patch": 0,
                    "tag": "beta-v0.0.0",
                    "version": "0.0.0-beta",
                    "commit": commit,
                    "tag_object": tag_object,
                    "bundle_digest": "e" * 64,
                    "state": "tagged",
                    "release_id": None,
                    "evidence": {
                        "approval_digest": "c" * 64,
                        "publication_receipt_digest": None,
                        "verification_digest": None,
                    },
                }
            ],
            "discarded_attempts": [],
        }
        ledger_path = repo / "ledger.json"
        ledger_path.write_text(json.dumps(ledger), encoding="utf-8")
        namespace.ledger = str(ledger_path)
        self.assertEqual(protocol.gate(namespace), "0.0.0-beta")

    def test_a_malformed_beta_tag_in_the_checkout_fails_the_patch_sequence(self):
        temporary, repo, commit = repository()
        self.addCleanup(temporary.cleanup)
        run(repo, "tag", "-a", "beta-v0.0.00", "-m", "bad")
        run(repo, "tag", "-a", "beta-v0.0.0", "-m", "beta-v0.0.0")
        with self.assertRaisesRegex(protocol.Problem, "leading zero"):
            protocol.gate(self.args(repo, commit))


class GrammarAndNumericOrder(unittest.TestCase):
    def test_leading_zero_tags_and_versions_fail(self):
        for tag in ("beta-v0.0.00", "beta-v0.0.01", "beta-v0.0.0010"):
            with self.subTest(tag=tag), self.assertRaisesRegex(protocol.Problem, "leading zero"):
                protocol.beta_patch(tag)
        for version in ("0.0.00-beta", "0.0.01-beta", "0.0.010-beta"):
            with self.subTest(version=version), self.assertRaisesRegex(protocol.Problem, "leading zero"):
                protocol.version_patch(version)

    def test_non_ascii_digits_and_aliases_fail(self):
        for tag in ("beta-v0.0.\u0669", "v0.0.9-beta", "0.0.9-beta", "beta-v0.0.9 ", "beta-v0.1.0"):
            with self.subTest(tag=tag), self.assertRaisesRegex(protocol.Problem, "not beta-v0.0.<patch>"):
                protocol.beta_patch(tag)
        for version in ("0.0.\u0669-beta", "0.0.9", "v0.0.9-beta", "0.0.9-beta.1"):
            with self.subTest(version=version), self.assertRaisesRegex(protocol.Problem, "not 0.0.<patch>-beta"):
                protocol.version_patch(version)

    def test_nine_to_ten_is_numeric_not_lexical(self):
        tags = [f"beta-v0.0.{patch}" for patch in range(10)]
        self.assertEqual(protocol.validate_next_patch("beta-v0.0.10", tags), 10)
        with self.assertRaisesRegex(protocol.Problem, "skips patch 10"):
            protocol.validate_next_patch("beta-v0.0.11", tags + ["beta-v0.0.11"])

    def test_malformed_beta_tags_are_not_ignored(self):
        with self.assertRaisesRegex(protocol.Problem, "leading zero"):
            protocol.validate_next_patch("beta-v0.0.0", ["beta-v0.0.00"])


class VersionSources(unittest.TestCase):
    def test_contradictory_version_sources_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "package.json").write_text(json.dumps({"version": "0.0.0-beta"}) + "\n", encoding="utf-8")
            (repo / "VERSION").write_text("0.0.1-beta\n", encoding="utf-8")
            with self.assertRaisesRegex(protocol.Problem, "contradictory version sources"):
                protocol.manifest_version(repo)

    def test_a_designated_json_field_is_read(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "package.json").write_text(json.dumps({"release": {"version": "0.0.3-beta"}}) + "\n", encoding="utf-8")
            self.assertEqual(protocol.manifest_version(repo, "package.json", "release.version"), "0.0.3-beta")


class ClosedSchemasAndVectors(unittest.TestCase):
    CONTRACT = Path(__file__).resolve().parent / "release-contract"
    SCHEMA_FILES = {
        "release": "release.schema.json",
        "profile": "profile.schema.json",
        "inventory": "inventory.schema.json",
        "staged-dependency": "staged-dependency.schema.json",
        "bundle": "bundle.schema.json",
        "receipt": "receipt.schema.json",
        "ledger": "ledger.schema.json",
    }

    def dispatch(self, case):
        validator = case["validator"]
        document = case["document"]
        context = case.get("context") or {}
        if validator == "tag-version":
            protocol.validate_tag_and_version(document["tag"], document["version"])
        elif validator == "profile":
            protocol.validate_profile_record(document)
        elif validator == "inventory":
            protocol.validate_inventory(document)
        elif validator == "release":
            protocol.validate_release(document, inventory=context.get("inventory"), as_of=context.get("as_of"))
        elif validator == "staged-dependency":
            protocol.validate_staged_dependency(document)
        elif validator == "bundle":
            protocol.validate_bundle(document, as_of=context.get("as_of"))
        elif validator == "receipt":
            protocol.validate_receipt(document, bundle=context.get("bundle"), as_of=context.get("as_of"))
        elif validator == "verified-release":
            protocol.validate_release_against_bundle(document["release"], document["bundle"], as_of=context.get("as_of"))
            protocol.validate_verified_receipt(document["receipt"], document["bundle"], as_of=context.get("as_of"))
        elif validator == "release-bundle":
            protocol.validate_release_against_bundle(document["release"], document["bundle"], as_of=context.get("as_of"))
        elif validator == "dependency-receipts":
            protocol.validate_dependency_receipts(document["dependencies"], document["receipts"])
        elif validator == "cyclonedx":
            protocol.validate_cyclonedx(document, expected_dependencies=context.get("expected_dependencies"))
        elif validator == "ledger":
            if "remote_refs" in context:
                protocol.reconcile_ledger(document, context["remote_refs"])
            else:
                protocol.validate_ledger(document)
        elif validator == "ledger-transition":
            protocol.validate_ledger_transition(document["previous"], document["current"])
        elif validator == "plan-tag":
            protocol.plan_tag(
                document["ledger"],
                document["remote_refs"],
                tag=document["tag"],
                version=document["version"],
                commit=document["commit"],
                approved_commit=document["approved_commit"],
                default_tip=document["default_tip"],
                bundle=document.get("bundle"),
            )
        elif validator == "publication":
            protocol.validate_publication_preconditions(
                document["release"],
                document["inventory"],
                document["bundle"],
                document.get("dependencies", []),
                document.get("receipts", []),
                as_of=context.get("as_of"),
            )
        else:
            self.fail(f"unknown vector validator {validator!r}")

    def test_schema_files_match_the_validator_constants_and_are_closed(self):
        for key, filename in self.SCHEMA_FILES.items():
            with self.subTest(schema=key):
                path = self.CONTRACT / filename
                self.assertTrue(path.is_file())
                document = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(document, protocol.SCHEMAS[key])
                self.assertIs(document["additionalProperties"], False)

    def test_the_positive_corpus_is_accepted(self):
        document = json.loads((self.CONTRACT / "vectors" / "positive.json").read_text(encoding="utf-8"))
        self.assertEqual(document["schema"], "release-vectors.v1")
        self.assertGreater(len(document["cases"]), 20)
        for case in document["cases"]:
            with self.subTest(case=case["id"]):
                self.dispatch(case)

    def test_the_negative_corpus_is_rejected_with_its_reason(self):
        document = json.loads((self.CONTRACT / "vectors" / "negative.json").read_text(encoding="utf-8"))
        self.assertEqual(document["schema"], "release-vectors.v1")
        self.assertGreater(len(document["cases"]), 50)
        ids = {case["id"] for case in document["cases"]}
        for required in (
            "ledger/absent-patch",
            "ledger/moved-tag-object",
            "ledger/spent-patch",
            "ledger/skipped-patch",
            "plan-tag/skipped-patch",
            "plan-tag/unresolved-blocks-allocation",
            "plan-tag/new-approved-target-mismatch",
            "plan-tag/resume-wrong-approved-target",
            "plan-tag/missing-seal-allocation",
            "plan-tag/missing-seal-resume",
            "plan-tag/changed-seal-resume",
            "plan-tag/cross-approval-resume",
            "plan-tag/changed-seal-allocation",
            "plan-tag/cross-approval-allocation",
            "plan-tag/wrong-repository-seal",
            "ledger/missing-bundle-digest",
            "ledger/seal-duplicate",
            "ledger/transition-append-duplicate-seal",
            "ledger/transition-tagged-to-quarantine-fabricated",
            "ledger/quarantine-without-release",
            "ledger/transition-quarantine-adds-evidence",
            "ledger/transition-tagged-to-quarantine-absent-id",
            "ledger/transition-quarantine-duplicate-release-id",
            "ledger/approval-changed-on-abandoned",
            "ledger/approval-changed-on-published",
            "ledger/approval-changed-on-staged",
            "ledger/approval-changed-on-quarantine",
            "ledger/missing-approval-tagged",
            "ledger/missing-approval-staged",
            "ledger/missing-approval-abandoned",
            "ledger/missing-approval-published",
            "ledger/missing-approval-verified",
            "ledger/missing-approval-quarantined",
            "ledger/append-without-approval",
            "ledger/abandoned-publication-evidence",
            "ledger/verified-without-evidence",
            "ledger/verification-without-receipt",
            "ledger/quarantine-partial-evidence",
            "ledger/evidence-digest-immutable",
            "ledger/evidence-too-early",
            "ledger/transition-bundle-digest-changed",
            "ledger/transition-modified-entry",
            "ledger/transition-append-not-initial",
            "ledger/transition-append-while-unresolved",
            "ledger/transition-append-and-rewrite",
            "ledger/transition-double-append",
            "ledger/duplicate-release-id",
            "ledger/unresolved-non-last",
            "ledger/huge-skipped-patch",
            "release-bundle/changed-notes-same-size",
            "release-bundle/payload-metadata-mismatch",
            "release/undeclared-extra-payload",
            "release/inventory-role-mismatch",
            "release/missing-inventory-approved-file",
            "release/service-two-image-target-digest-mismatch",
            "release/service-missing-image-target",
            "release/uppercase-repository",
            "release/repository-dot-component",
            "release/repository-dot-dot-component",
            "release/owner-dot-component",
            "release/uppercase-workflow-repository",
            "release/special-repository-case-alias",
            "inventory/uppercase-repository",
            "inventory/repository-dependency-dot-component",
            "inventory/image-target-uncovered",
            "staged-dependency/uppercase-repository",
            "receipt/uppercase-repository",
            "bundle/uppercase-workflow-repository",
            "ledger/uppercase-repository",
            "dependency-receipts/case-alias-lock",
            "dependency-receipts/case-alias-receipt",
            "dependency-receipts/bundle-digest-mismatch",
            "dependency-receipts/duplicate-repository-line",
            "dependency-receipts/extra-receipt",
            "dependency-receipts/duplicate-receipt",
            "dependency-receipts/two-member-missing-asset",
            "cyclonedx/missing-component-type",
            "release/plugin-contract-missing-tarball",
            "release/plugin-contract-missing-module",
            "release/plugin-contract-missing-schema",
            "release/plugin-contract-missing-packed-exports-check",
            "release/plugin-template-missing-generator",
            "release/plugin-template-missing-template-check",
            "release/missing-required-profile-check",
            "publication/disabled-until-gates",
        ):
            self.assertIn(required, ids)
        for case in document["cases"]:
            with self.subTest(case=case["id"]):
                with self.assertRaises(protocol.Problem) as caught:
                    self.dispatch(case)
                self.assertIn(case["error_contains"], str(caught.exception))

    def test_all_six_profiles_have_positive_release_vectors(self):
        document = json.loads((self.CONTRACT / "vectors" / "positive.json").read_text(encoding="utf-8"))
        ids = {case["id"] for case in document["cases"]}
        for profile in protocol.PROFILES:
            self.assertIn(f"release/{profile}-valid", ids)
        for required in (
            "release/plugin-contract-valid",
            "release/plugin-template-valid",
            "release/plugin-uneven-outputs",
            "release/service-two-image-targets",
            "ledger/transition-append-tagged",
            "ledger/transition-evidence-refs",
            "ledger/verified-with-evidence",
            "ledger/append-with-approval",
            "ledger/transition-quarantine-preserves-evidence",
            "ledger/transition-abandon-preserves-approval",
            "ledger/transition-tagged-to-quarantine-draft",
            "ledger/transition-staged-to-quarantine-draft",
            "plan-tag/resume-at-default-tip",
            "dependency-receipts/two-members",
        ):
            self.assertIn(required, ids)

    def test_relative_version_source_paths_are_checked_raw_and_portable(self):
        for value in (
            "package.json",
            "sub/package.json",
            "versions/plugin.json",
            ".github/workflows/release.yml",
            "...",
        ):
            with self.subTest(valid=value):
                self.assertEqual(protocol._require_relative_text(value, "$.version_source.file"), value)
        invalid = {
            "": "expected a non-empty relative path",
            ".": "path is not normalized",
            "./package.json": "path is not normalized",
            "a//b": "path is not normalized",
            "a/./b": "path is not normalized",
            "a/": "path is not normalized",
            "a/../b": "path is outside the repository",
            "../package.json": "path is outside the repository",
            "/package.json": "path must be relative and portable",
            "a\\b.json": "path must be relative and portable",
            "a\u0000b": "path must be relative and portable",
            "C:/package.json": "path must be relative and portable",
            "package.json\n": "path must be relative and portable",
        }
        for value, message in invalid.items():
            with self.subTest(invalid=value), self.assertRaisesRegex(protocol.Problem, re.escape(message)):
                protocol._require_relative_text(value, "$.version_source.file")

    def test_every_exported_pattern_is_full_string_and_newline_safe(self):
        def patterns(node):
            if isinstance(node, dict):
                if "pattern" in node:
                    yield node["pattern"]
                for value in node.values():
                    yield from patterns(value)
            elif isinstance(node, list):
                for value in node:
                    yield from patterns(value)

        found = 0
        for key, schema in protocol.SCHEMAS.items():
            for pattern in patterns(schema):
                with self.subTest(schema=key, pattern=pattern):
                    found += 1
                    self.assertTrue(pattern.startswith("^"))
                    self.assertTrue(pattern.endswith(r"(?![\s\S])"))
                    self.assertNotIn("$", pattern)
                    self.assertIsNotNone(re.compile(pattern))
        self.assertGreater(found, 10)


class IndependentJsonSchema:
    """A separate JSON Schema evaluator used only by tests to check the exported schema documents.

    It deliberately uses re.search like a standard JSON Schema consumer, unlike the production validator's
    schema walker, and knows only the standard keywords used by the exported documents.
    """

    def __init__(self, schema):
        self.schema = schema

    @staticmethod
    def _same(left, right):
        if isinstance(left, bool) or isinstance(right, bool):
            return isinstance(left, bool) and isinstance(right, bool) and left == right
        if type(left) is not type(right):
            return False
        if isinstance(left, list):
            return len(left) == len(right) and all(IndependentJsonSchema._same(a, b) for a, b in zip(left, right))
        if isinstance(left, dict):
            return set(left) == set(right) and all(IndependentJsonSchema._same(left[k], right[k]) for k in left)
        return left == right

    def validate(self, instance, schema=None, path="$"):
        schema = self.schema if schema is None else schema
        errors: list[str] = []
        if "const" in schema and not self._same(instance, schema["const"]):
            errors.append(f"{path}: const")
        if "enum" in schema and not any(self._same(instance, item) for item in schema["enum"]):
            errors.append(f"{path}: enum")
        if "type" in schema:
            kinds = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            matched = False
            for kind in kinds:
                if kind == "object" and isinstance(instance, dict):
                    matched = True
                elif kind == "array" and isinstance(instance, list):
                    matched = True
                elif kind == "string" and isinstance(instance, str):
                    matched = True
                elif kind == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                    matched = True
                elif kind == "boolean" and isinstance(instance, bool):
                    matched = True
                elif kind == "null" and instance is None:
                    matched = True
            if not matched:
                errors.append(f"{path}: type")
        if instance is None:
            return errors
        if isinstance(instance, dict):
            for name in schema.get("required", []):
                if name not in instance:
                    errors.append(f"{path}: missing {name}")
            properties = schema.get("properties", {})
            if schema.get("additionalProperties") is False:
                for name in instance:
                    if name not in properties:
                        errors.append(f"{path}.{name}: additional")
            for name, child in properties.items():
                if name in instance:
                    errors.extend(self.validate(instance[name], child, f"{path}.{name}"))
        elif isinstance(instance, list):
            if "minItems" in schema and len(instance) < schema["minItems"]:
                errors.append(f"{path}: minItems")
            if "maxItems" in schema and len(instance) > schema["maxItems"]:
                errors.append(f"{path}: maxItems")
            if "items" in schema:
                for index, item in enumerate(instance):
                    errors.extend(self.validate(item, schema["items"], f"{path}[{index}]"))
        elif isinstance(instance, str):
            if "minLength" in schema and len(instance) < schema["minLength"]:
                errors.append(f"{path}: minLength")
            if "maxLength" in schema and len(instance) > schema["maxLength"]:
                errors.append(f"{path}: maxLength")
            if "pattern" in schema and re.search(schema["pattern"], instance) is None:
                errors.append(f"{path}: pattern")
        elif isinstance(instance, int) and not isinstance(instance, bool):
            if "minimum" in schema and instance < schema["minimum"]:
                errors.append(f"{path}: minimum")
            if "maximum" in schema and instance > schema["maximum"]:
                errors.append(f"{path}: maximum")
        return errors


class IndependentJsonSchemaChecks(unittest.TestCase):
    CONTRACT = Path(__file__).resolve().parent / "release-contract"

    def schema(self, key):
        return json.loads((self.CONTRACT / self._filenames()[key]).read_text(encoding="utf-8"))

    @staticmethod
    def _filenames():
        return {
            "release": "release.schema.json",
            "profile": "profile.schema.json",
            "inventory": "inventory.schema.json",
            "staged-dependency": "staged-dependency.schema.json",
            "bundle": "bundle.schema.json",
            "receipt": "receipt.schema.json",
            "ledger": "ledger.schema.json",
        }

    def validate_case_documents(self, case):
        validator = case["validator"]
        document = case["document"]
        context = case.get("context") or {}
        checks = []
        if validator == "release" or validator == "release-bundle":
            checks.append(("release", document["release"] if validator == "release-bundle" else document))
        elif validator == "profile":
            checks.append(("profile", document))
        elif validator == "inventory":
            checks.append(("inventory", document))
        elif validator == "staged-dependency":
            checks.append(("staged-dependency", document))
        elif validator == "bundle":
            checks.append(("bundle", document))
        elif validator == "receipt":
            checks.append(("receipt", document))
        elif validator == "verified-release":
            checks.extend(
                [
                    ("release", document["release"]),
                    ("bundle", document["bundle"]),
                    ("receipt", document["receipt"]),
                ]
            )
        elif validator == "dependency-receipts":
            checks.extend(("staged-dependency", item) for item in document["dependencies"])
            checks.extend(("receipt", item) for item in document["receipts"])
        elif validator == "publication":
            checks.append(("release", document["release"]))
            checks.append(("inventory", document["inventory"]))
            checks.append(("bundle", document["bundle"]))
        elif validator == "ledger":
            checks.append(("ledger", document))
        elif validator == "ledger-transition":
            checks.append(("ledger", document["previous"]))
            checks.append(("ledger", document["current"]))
        elif validator == "plan-tag":
            checks.append(("ledger", document["ledger"]))
        return checks

    def test_the_independent_validator_accepts_every_positive_schema_document(self):
        document = json.loads((self.CONTRACT / "vectors" / "positive.json").read_text(encoding="utf-8"))
        checked = 0
        for case in document["cases"]:
            for key, value in self.validate_case_documents(case):
                checked += 1
                with self.subTest(case=case["id"], schema=key):
                    self.assertEqual(IndependentJsonSchema(self.schema(key)).validate(value), [])
        self.assertGreater(checked, 20)

    def test_the_independent_validator_rejects_schema_negative_vectors(self):
        document = json.loads((self.CONTRACT / "vectors" / "negative.json").read_text(encoding="utf-8"))
        path_slugs = (
            "empty",
            "dot",
            "dot-prefix",
            "double-slash",
            "dot-segment",
            "trailing-slash",
            "parent-segment",
            "leading-parent",
            "absolute",
            "backslash",
            "nul",
            "drive-prefix",
            "newline",
        )
        ids = {
            "release/unknown-field",
            "release/wrong-schema",
            "release/unsafe-file-name",
            "profile/unknown-field",
            "inventory/archived-flag",
            "inventory/uppercase-repository",
            "staged-dependency/unsafe-name",
            "staged-dependency/uppercase-repository",
            "bundle/unknown-field",
            "bundle/uppercase-workflow-repository",
            "receipt/unknown-field",
            "receipt/uppercase-repository",
            "release/uppercase-repository",
            "release/repository-dot-component",
            "release/repository-dot-dot-component",
            "release/owner-dot-component",
            "release/uppercase-workflow-repository",
            "ledger/uppercase-repository",
            "ledger/missing-bundle-digest",
        } | {
            f"{validator}/version-source-file-{slug}"
            for validator in ("release", "inventory")
            for slug in path_slugs
        }
        for case in document["cases"]:
            if case["id"] not in ids:
                continue
            with self.subTest(case=case["id"]):
                checked = self.validate_case_documents(case)
                self.assertTrue(checked)
                rejected = False
                for key, value in checked:
                    if IndependentJsonSchema(self.schema(key)).validate(value):
                        rejected = True
                self.assertTrue(rejected, f"{case['id']} was accepted by the independent JSON Schema validator")

    def test_independent_patterns_reject_trailing_newlines_in_positive_documents(self):
        document = json.loads((self.CONTRACT / "vectors" / "positive.json").read_text(encoding="utf-8"))
        cases = {case["id"]: case for case in document["cases"]}
        release = json.loads(json.dumps(cases["release/plugin-valid"]["document"]))
        schema = IndependentJsonSchema(self.schema("release"))
        for field in ("tag", "version", "commit", "repository"):
            with self.subTest(field=field):
                mutated = json.loads(json.dumps(release))
                mutated[field] = mutated[field] + "\n"
                self.assertTrue(schema.validate(mutated))
        mutated = json.loads(json.dumps(release))
        mutated["files"][0]["name"] = mutated["files"][0]["name"] + "\n"
        self.assertTrue(schema.validate(mutated))


class BlockersAndBoundaries(unittest.TestCase):
    CONTRACT = Path(__file__).resolve().parent / "release-contract"

    def positive_cases(self):
        document = json.loads((self.CONTRACT / "vectors" / "positive.json").read_text(encoding="utf-8"))
        return {case["id"]: case for case in document["cases"]}

    def test_plan_tag_rejects_unresolved_before_allocation(self):
        cases = self.positive_cases()
        allocate = cases["plan-tag/allocate-ten"]["document"]
        ledger = json.loads(json.dumps(allocate["ledger"]))
        refs = json.loads(json.dumps(allocate["remote_refs"]))
        ledger["entries"][9]["state"] = "tagged"
        ledger["entries"][9]["release_id"] = None
        ledger["entries"][9]["evidence"] = {
            "approval_digest": "a" * 64,
            "publication_receipt_digest": None,
            "verification_digest": None,
        }
        refs[9]["name"] = "beta-v0.0.9"
        refs[9]["tag_name"] = "beta-v0.0.9"
        with self.assertRaisesRegex(protocol.Problem, "unresolved"):
            protocol.plan_tag(
                ledger,
                refs,
                tag="beta-v0.0.10",
                version="0.0.10-beta",
                commit=allocate["commit"],
                approved_commit=allocate["commit"],
                default_tip=allocate["commit"],
                bundle=allocate["bundle"],
            )

    def test_canonical_release_bytes_bind_notes_and_count(self):
        cases = self.positive_cases()
        release = cases["release/plugin-valid"]["document"]
        bundle = cases["bundle/signed-valid"]["document"]
        original = protocol.canonical_release_bytes(release)
        mutated = json.loads(json.dumps(release))
        mutated["notes"]["features"] = ["Adds a different feature."]
        changed = protocol.canonical_release_bytes(mutated)
        self.assertEqual(len(original), len(changed))
        self.assertNotEqual(hashlib.sha256(original).hexdigest(), hashlib.sha256(changed).hexdigest())
        with self.assertRaisesRegex(protocol.Problem, "canonical bytes and count"):
            protocol.validate_release_against_bundle(mutated, bundle, as_of="2026-12-22")

    def test_receipt_bundle_digest_is_checked_without_an_external_bundle(self):
        cases = self.positive_cases()
        receipt = json.loads(json.dumps(cases["receipt/verified-valid"]["document"]))
        receipt["bundle_digest"] = "0" * 64
        with self.assertRaisesRegex(protocol.Problem, "canonical sorted receipt asset list"):
            protocol.validate_receipt(receipt)

    def test_cyclonedx_requires_component_type(self):
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [{"name": "example-dep", "version": "1.0.0"}],
        }
        with self.assertRaisesRegex(protocol.Problem, "missing required field 'type'"):
            protocol.validate_cyclonedx(sbom, [{"name": "example-dep", "version": "1.0.0"}])

    def test_special_repositories_and_profile_check_categories_are_required(self):
        self.assertEqual(
            protocol.PROFILE_POLICIES["service"]["required_checks"],
            ["ci", "api-wire", "migration", "config", "health", "upgrade", "rollback"],
        )
        self.assertEqual(
            protocol.SPECIAL_REPOSITORY_REQUIREMENTS[protocol.PLUGIN_CONTRACT_REPOSITORY]["required_roles"],
            ("tarball", "module", "schema"),
        )
        self.assertIn(
            "packed-exports",
            protocol.SPECIAL_REPOSITORY_REQUIREMENTS[protocol.PLUGIN_CONTRACT_REPOSITORY]["required_checks"],
        )
        self.assertIn(
            "template-generator",
            protocol.SPECIAL_REPOSITORY_REQUIREMENTS[protocol.PLUGIN_TEMPLATE_REPOSITORY]["required_checks"],
        )

    def test_ledger_transitions_require_resolved_prefix_and_initial_tagged_state(self):
        positive = self.positive_cases()
        append = positive["ledger/transition-append-tagged"]["document"]
        protocol.validate_ledger_transition(append["previous"], append["current"])

        base_entry = {
            "schema": "release-ledger.v1",
            "repository": "example/plugin",
            "entries": [],
            "discarded_attempts": [],
        }
        empty_evidence = {
            "approval_digest": "a" * 64,
            "publication_receipt_digest": None,
            "verification_digest": None,
        }
        entry_zero = {
            "patch": 0,
            "tag": "beta-v0.0.0",
            "version": "0.0.0-beta",
            "commit": "a" * 40,
            "tag_object": "b" * 40,
            "bundle_digest": "e" * 64,
            "state": "tagged",
            "release_id": None,
            "evidence": copy.deepcopy(empty_evidence),
        }
        verified_evidence = {
            "approval_digest": "a" * 64,
            "publication_receipt_digest": "1" * 64,
            "verification_digest": "2" * 64,
        }
        entry_one = {
            "patch": 1,
            "tag": "beta-v0.0.1",
            "version": "0.0.1-beta",
            "commit": "c" * 40,
            "tag_object": "d" * 40,
            "bundle_digest": "f" * 64,
            "state": "verified",
            "release_id": 1001,
            "evidence": copy.deepcopy(verified_evidence),
        }
        previous = json.loads(json.dumps(base_entry))
        previous["entries"] = [entry_zero]
        current = json.loads(json.dumps(base_entry))
        current["entries"] = [entry_zero, entry_one]
        with self.assertRaisesRegex(protocol.Problem, "unresolved"):
            protocol.validate_ledger_transition(previous, current)

        resolved_zero = json.loads(json.dumps(entry_zero))
        resolved_zero["state"] = "verified"
        resolved_zero["release_id"] = 1000
        resolved_zero["evidence"] = copy.deepcopy(verified_evidence)
        previous = json.loads(json.dumps(base_entry))
        previous["entries"] = [resolved_zero]
        current = json.loads(json.dumps(base_entry))
        current["entries"] = [resolved_zero, json.loads(json.dumps(entry_one))]
        with self.assertRaisesRegex(protocol.Problem, "exact initial state 'tagged'"):
            protocol.validate_ledger_transition(previous, current)

        mixed = json.loads(json.dumps(entry_zero))
        mixed["state"] = "quarantined"
        mixed["release_id"] = 1000
        current = json.loads(json.dumps(base_entry))
        current["entries"] = [
            mixed,
            {
                "patch": 1,
                "tag": "beta-v0.0.1",
                "version": "0.0.1-beta",
                "commit": "c" * 40,
                "tag_object": "d" * 40,
                "bundle_digest": "f" * 64,
                "state": "tagged",
                "release_id": None,
                "evidence": copy.deepcopy(empty_evidence),
            },
        ]
        with self.assertRaisesRegex(protocol.Problem, "mix an append with a state rewrite"):
            protocol.validate_ledger_transition(previous, current)

    def test_huge_patch_gap_is_rejected_without_allocating_a_range(self):
        ledger = {
            "schema": "release-ledger.v1",
            "repository": "example/plugin",
            "entries": [
                {
                    "patch": 0,
                    "tag": "beta-v0.0.0",
                    "version": "0.0.0-beta",
                    "commit": "a" * 40,
                    "tag_object": "b" * 40,
                    "bundle_digest": "e" * 64,
                    "state": "verified",
                    "release_id": 1000,
                    "evidence": {"approval_digest": "a" * 64, "publication_receipt_digest": "1" * 64, "verification_digest": "2" * 64},
                },
                {
                    "patch": 10**12,
                    "tag": f"beta-v0.0.{10**12}",
                    "version": f"0.0.{10**12}-beta",
                    "commit": "c" * 40,
                    "tag_object": "d" * 40,
                    "bundle_digest": "f" * 64,
                    "state": "verified",
                    "release_id": 1001,
                    "evidence": {"approval_digest": "b" * 64, "publication_receipt_digest": "3" * 64, "verification_digest": "4" * 64},
                },
            ],
            "discarded_attempts": [],
        }
        with self.assertRaisesRegex(protocol.Problem, "skipped beta patch 1"):
            protocol.validate_ledger(ledger)

    def test_ledger_release_ids_are_unique_and_unresolved_only_at_the_tail(self):
        ledger = {
            "schema": "release-ledger.v1",
            "repository": "example/plugin",
            "entries": [
                {
                    "patch": 0,
                    "tag": "beta-v0.0.0",
                    "version": "0.0.0-beta",
                    "commit": "a" * 40,
                    "tag_object": "b" * 40,
                    "bundle_digest": "e" * 64,
                    "state": "verified",
                    "release_id": 1000,
                    "evidence": {"approval_digest": "a" * 64, "publication_receipt_digest": "1" * 64, "verification_digest": "2" * 64},
                },
                {
                    "patch": 1,
                    "tag": "beta-v0.0.1",
                    "version": "0.0.1-beta",
                    "commit": "c" * 40,
                    "tag_object": "d" * 40,
                    "bundle_digest": "f" * 64,
                    "state": "verified",
                    "release_id": 1000,
                    "evidence": {"approval_digest": "b" * 64, "publication_receipt_digest": "3" * 64, "verification_digest": "4" * 64},
                },
            ],
            "discarded_attempts": [],
        }
        with self.assertRaisesRegex(protocol.Problem, "duplicate release id"):
            protocol.validate_ledger(ledger)
        ledger["entries"][1]["release_id"] = 1001
        ledger["entries"][0]["state"] = "tagged"
        ledger["entries"][0]["release_id"] = None
        ledger["entries"][0]["evidence"] = {
            "approval_digest": "a" * 64,
            "publication_receipt_digest": None,
            "verification_digest": None,
        }
        with self.assertRaisesRegex(protocol.Problem, "unresolved tag must be the last ledger entry"):
            protocol.validate_ledger(ledger)

    def test_ledger_seal_uniqueness_and_evidence_chronology_regressions(self):
        negative = json.loads((self.CONTRACT / "vectors" / "negative.json").read_text(encoding="utf-8"))
        cases = {case["id"]: case for case in negative["cases"]}
        for case_id in (
            "ledger/seal-duplicate",
            "ledger/transition-append-duplicate-seal",
            "ledger/transition-tagged-to-quarantine-fabricated",
            "ledger/quarantine-without-release",
            "ledger/transition-quarantine-adds-evidence",
            "ledger/transition-tagged-to-quarantine-absent-id",
            "ledger/transition-quarantine-duplicate-release-id",
            "ledger/approval-changed-on-abandoned",
            "ledger/approval-changed-on-published",
            "ledger/approval-changed-on-staged",
            "ledger/approval-changed-on-quarantine",
            "ledger/missing-approval-tagged",
            "ledger/missing-approval-staged",
            "ledger/missing-approval-abandoned",
            "ledger/missing-approval-published",
            "ledger/missing-approval-verified",
            "ledger/missing-approval-quarantined",
            "ledger/append-without-approval",
            "ledger/abandoned-publication-evidence",
            "ledger/verified-without-evidence",
            "ledger/verification-without-receipt",
            "ledger/quarantine-partial-evidence",
        ):
            with self.subTest(case=case_id):
                case = cases[case_id]
                document = case["document"]
                with self.assertRaisesRegex(protocol.Problem, case["error_contains"]):
                    if case["validator"] == "ledger":
                        protocol.validate_ledger(document)
                    else:
                        protocol.validate_ledger_transition(document["previous"], document["current"])
        positive = self.positive_cases()
        for case_id in (
            "ledger/transition-quarantine-preserves-evidence",
            "ledger/transition-abandon-preserves-approval",
            "ledger/append-with-approval",
            "ledger/transition-tagged-to-quarantine-draft",
            "ledger/transition-staged-to-quarantine-draft",
        ):
            document = positive[case_id]["document"]
            protocol.validate_ledger_transition(document["previous"], document["current"])

    def test_resume_and_new_tag_approved_tip_invariants(self):
        positive = self.positive_cases()
        resume = positive["plan-tag/resume-existing"]["document"]
        ledger_before = json.dumps(resume["ledger"], sort_keys=True)
        original_approval = resume["ledger"]["entries"][10]["evidence"]["approval_digest"]
        advanced = protocol.plan_tag(
            resume["ledger"],
            resume["remote_refs"],
            tag=resume["tag"],
            version=resume["version"],
            commit=resume["commit"],
            approved_commit=resume["approved_commit"],
            default_tip="f" * 40,
            bundle=resume["bundle"],
        )
        self.assertEqual(advanced["action"], "resume")
        self.assertEqual(advanced["bundle_digest"], resume["bundle"]["bundle_digest"])
        self.assertEqual(advanced["approval_digest"], original_approval)
        self.assertEqual(json.dumps(resume["ledger"], sort_keys=True), ledger_before)
        with self.assertRaisesRegex(protocol.Problem, "original approved target"):
            protocol.plan_tag(
                resume["ledger"],
                resume["remote_refs"],
                tag=resume["tag"],
                version=resume["version"],
                commit=resume["commit"],
                approved_commit="e" * 40,
                default_tip=resume["commit"],
                bundle=resume["bundle"],
            )
        allocate = positive["plan-tag/allocate-ten"]["document"]
        allocated = protocol.plan_tag(
            allocate["ledger"],
            allocate["remote_refs"],
            tag=allocate["tag"],
            version=allocate["version"],
            commit=allocate["commit"],
            approved_commit=allocate["commit"],
            default_tip=allocate["commit"],
            bundle=allocate["bundle"],
        )
        self.assertEqual(allocated["bundle_digest"], allocate["bundle"]["bundle_digest"])
        with self.assertRaisesRegex(protocol.Problem, "sealed bundle is required"):
            protocol.plan_tag(
                allocate["ledger"],
                allocate["remote_refs"],
                tag=allocate["tag"],
                version=allocate["version"],
                commit=allocate["commit"],
                approved_commit=allocate["commit"],
                default_tip=allocate["commit"],
            )
        with self.assertRaisesRegex(protocol.Problem, "does not match the approved target"):
            protocol.plan_tag(
                allocate["ledger"],
                allocate["remote_refs"],
                tag=allocate["tag"],
                version=allocate["version"],
                commit=allocate["commit"],
                approved_commit="e" * 40,
                default_tip=allocate["commit"],
                bundle=allocate["bundle"],
            )
        changed_ledger = json.loads(json.dumps(resume["ledger"]))
        changed_ledger["entries"][10]["bundle_digest"] = "9" * 64
        with self.assertRaisesRegex(protocol.Problem, "approved ledger bundle_digest"):
            protocol.plan_tag(
                changed_ledger,
                resume["remote_refs"],
                tag=resume["tag"],
                version=resume["version"],
                commit=resume["commit"],
                approved_commit=resume["approved_commit"],
                default_tip=resume["default_tip"],
                bundle=resume["bundle"],
            )

    def test_inventory_binds_exact_output_names_roles_and_targets(self):
        positive = self.positive_cases()
        case = positive["release/plugin-valid"]
        release = json.loads(json.dumps(case["document"]))
        inventory = json.loads(json.dumps(case["context"]["inventory"]))
        protocol.validate_release(release, inventory=inventory, as_of="2026-12-22")
        extra = json.loads(json.dumps(release["files"][0]))
        extra["name"] = "extra.tgz"
        extra["bytes"] += 1
        release["files"].append(extra)
        with self.assertRaisesRegex(protocol.Problem, "undeclared file 'extra.tgz' not in inventory"):
            protocol.validate_release(release, inventory=inventory, as_of="2026-12-22")
        uneven = positive["release/plugin-uneven-outputs"]
        protocol.validate_release(
            uneven["document"], inventory=uneven["context"]["inventory"], as_of="2026-12-22"
        )

    def test_dependency_receipts_require_one_canonical_lock_receipt_bijection(self):
        positive = self.positive_cases()
        negative = json.loads((self.CONTRACT / "vectors" / "negative.json").read_text(encoding="utf-8"))
        negatives = {case["id"]: case for case in negative["cases"]}
        two_members = positive["dependency-receipts/two-members"]["document"]
        protocol.validate_dependency_receipts(two_members["dependencies"], two_members["receipts"])
        for case_id in (
            "dependency-receipts/missing",
            "dependency-receipts/duplicate-repository-line",
            "dependency-receipts/extra-receipt",
            "dependency-receipts/duplicate-receipt",
            "dependency-receipts/two-member-missing-asset",
            "dependency-receipts/case-alias-lock",
            "dependency-receipts/case-alias-receipt",
        ):
            with self.subTest(case=case_id):
                document = negatives[case_id]["document"]
                with self.assertRaises(protocol.Problem):
                    protocol.validate_dependency_receipts(document["dependencies"], document["receipts"])

    def test_repository_names_use_canonical_lowercase_github_owner_repo_grammar(self):
        for repository in (
            "example/plugin",
            "we-the-rebel-alliance/.github",
            "a/b",
            "a-b/c_d.e",
            "owner/.hidden",
        ):
            with self.subTest(valid=repository):
                self.assertIsNotNone(protocol.REPOSITORY.fullmatch(repository))
                self.assertEqual(protocol._require_repository(repository), repository)
        for repository in (
            "EXAMPLE/PLUGIN",
            "example/Plugin",
            "./plugin",
            "../plugin",
            "example/.",
            "example/..",
            "example/...",
            "own_er/plugin",
            "-owner/plugin",
            "owner-/plugin",
            "owner/plugin/child",
            "owner//plugin",
        ):
            with self.subTest(invalid=repository):
                self.assertIsNone(protocol.REPOSITORY.fullmatch(repository))
                with self.assertRaises(protocol.Problem):
                    protocol._require_repository(repository)

        positive = self.positive_cases()
        case = positive["release/plugin-valid"]
        release = json.loads(json.dumps(case["document"]))
        inventory = copy.deepcopy(case["context"]["inventory"])
        for value in ("EXAMPLE/PLUGIN", "example/.", "example/.."):
            release["repository"] = value
            with self.subTest(release=value), self.assertRaisesRegex(protocol.Problem, "does not match"):
                protocol.validate_release(release, inventory=inventory, as_of="2026-12-22")
        release = json.loads(json.dumps(case["document"]))
        inventory["repositories"][1]["repository"] = "EXAMPLE/PLUGIN"
        with self.assertRaisesRegex(protocol.Problem, "does not match"):
            protocol.validate_inventory(inventory)

    def test_image_only_service_targets_are_covered_by_approved_images(self):
        positive = self.positive_cases()
        case = positive["release/service-two-image-targets"]
        release = case["document"]
        inventory = case["context"]["inventory"]
        self.assertEqual(release["targets"], ["linux-amd64", "linux-arm64"])
        self.assertEqual([image["target"] for image in release["images"]], ["linux-amd64", "linux-arm64"])
        protocol.validate_inventory(inventory)
        protocol.validate_release(release, inventory=inventory, as_of="2026-12-22")
        entry = next(item for item in inventory["repositories"] if item["repository"] == "example/image-service")
        self.assertEqual({output["target"] for output in entry["outputs"]}, {"linux-amd64"})
        self.assertEqual({image["target"] for image in entry["required_images"]}, {"linux-amd64", "linux-arm64"})
        bad_inventory = json.loads(json.dumps(inventory))
        bad_entry = next(item for item in bad_inventory["repositories"] if item["repository"] == "example/image-service")
        bad_entry["required_images"] = bad_entry["required_images"][:1]
        with self.assertRaisesRegex(protocol.Problem, "no approved output or image for targets \\['linux-arm64'\\]"):
            protocol.validate_inventory(bad_inventory)


class PublicationBoundary(unittest.TestCase):
    def test_the_gates_report_31_to_34_incomplete(self):
        gates = protocol.publication_gates()
        self.assertTrue(gates["#30"]["complete"])
        for issue in ("#31", "#32", "#33", "#34"):
            self.assertFalse(gates[issue]["complete"])

    def test_publication_preconditions_refuse_even_valid_inputs(self):
        positive = json.loads(
            (Path(__file__).resolve().parent / "release-contract" / "vectors" / "positive.json").read_text(
                encoding="utf-8"
            )
        )
        cases = {case["id"]: case for case in positive["cases"]}
        release = cases["release/plugin-valid"]
        inventory = release["context"]["inventory"]
        bundle = cases["bundle/signed-valid"]["document"]
        with self.assertRaisesRegex(protocol.Problem, "#31"):
            protocol.validate_publication_preconditions(
                release["document"], inventory, bundle, as_of="2026-12-22"
            )

    def test_validate_cyclonedx_rejects_a_missing_dependency(self):
        with self.assertRaisesRegex(protocol.Problem, "missing shipped dependencies"):
            protocol.validate_cyclonedx(
                {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []},
                [{"name": "example-dep", "version": "1.0.0"}],
            )


class LedgerTransition(unittest.TestCase):
    def test_a_transition_cannot_change_an_earlier_entry(self):
        vectors = json.loads(
            (Path(__file__).resolve().parent / "release-contract" / "vectors" / "positive.json").read_text(
                encoding="utf-8"
            )
        )
        cases = {case["id"]: case for case in vectors["cases"]}
        transition = cases["ledger/transition-published"]["document"]
        previous = transition["previous"]
        current = json.loads(json.dumps(transition["current"]))
        current["entries"][0]["commit"] = "f" * 40
        with self.assertRaisesRegex(protocol.Problem, "immutable ledger field changed"):
            protocol.validate_ledger_transition(previous, current)

    def test_failed_pre_tag_attempts_do_not_consume_a_patch(self):
        ledger = {
            "schema": "release-ledger.v1",
            "repository": "example/plugin",
            "entries": [],
            "discarded_attempts": [
                {"commit": "a" * 40, "stage": "built", "outcome": "failed", "reason": "pre-tag failure"}
            ],
        }
        protocol.validate_ledger(ledger)
        next_patch = protocol.reconcile_ledger(ledger, [])
        self.assertEqual(next_patch, 0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for the shared release protocol gate in scripts/release_protocol.py."""

from __future__ import annotations

import json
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


if __name__ == "__main__":
    unittest.main()

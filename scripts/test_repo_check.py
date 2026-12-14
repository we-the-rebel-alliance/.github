#!/usr/bin/env python3
"""Unit tests for scripts/repo-check (FIGlet standard banner, --local checks, --fix)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "repo-check"
LOADER = importlib.machinery.SourceFileLoader("repo_check_mod", str(SCRIPT))
SPEC = importlib.util.spec_from_loader("repo_check_mod", LOADER)
rc = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(rc)


class BannerTests(unittest.TestCase):
    def test_aurum_matches_reference(self):
        lines = rc.render_banner("Aurum")
        self.assertEqual(lines, [
            "    _",
            r"   / \  _   _ _ __ _   _ _ __ ___",
            r"  / _ \| | | | '__| | | | '_ ` _ \\"[:-1],
            r" / ___ \ |_| | |  | |_| | | | | | |",
            r"/_/   \_\__,_|_|   \__,_|_| |_| |_|",
        ])

    def test_long_title_wraps_under_76_columns(self):
        lines = rc.render_banner("Engineering Plugin", max_cols=76)
        self.assertTrue(any(line == "" for line in lines))
        self.assertLessEqual(max(len(line) for line in lines), 76)


class LocalCheckAndFixTests(unittest.TestCase):
    def _make_clean_repo(self, tmp: pathlib.Path, *, public: bool = True, kind: str = "service"):
        (tmp / ".github" / "workflows").mkdir(parents=True)
        (tmp / "docs" / "reference").mkdir(parents=True)
        (tmp / "docs" / "stylesheets").mkdir(parents=True)
        (tmp / "LICENSE").write_text("MIT License\n\nCopyright (c) 2026 we-the-rebel-alliance\n", encoding="utf-8")
        if public:
            (tmp / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
        (tmp / "README.md").write_text(
            "# Demo\n\n"
            "## What it does\n\nDoes work.\n\n"
            "## Contract\n\n"
            "- **For:** people.\n"
            "- **Not for:** other things.\n"
            "- **Publishes:** releases.\n"
            "- **Consumes:** nothing.\n"
            "- **Run by:** normal-deploy.\n\n"
            "## Development\n\nRun checks.\n\n"
            "## Licence\n\nMIT.\n",
            encoding="utf-8",
        )
        (tmp / "AGENTS.md").write_text("# AGENTS.md\n\nRead [docs/reference/contract.md](docs/reference/contract.md).\n", encoding="utf-8")
        (tmp / "mkdocs.yml").write_text(
            "site_name: demo\nstrict: true\ntheme:\n  name: material\n  font: false\n",
            encoding="utf-8",
        )
        (tmp / "docs" / "index.md").write_text("# Demo\n", encoding="utf-8")
        (tmp / "docs" / "reference" / "contract.md").write_text("# Contract\n", encoding="utf-8")
        (tmp / "docs" / "requirements.txt").write_text("mkdocs==1.6.1\n", encoding="utf-8")
        (tmp / "docs" / "stylesheets" / "extra.css").write_text(':root { --md-code-font: "OpenMono"; }\n', encoding="utf-8")
        runner = "boxd-public" if public else "boxd"
        (tmp / ".github" / "workflows" / "ci.yml").write_text(
            "name: ci\non: [pull_request, merge_group]\njobs:\n"
            f"  docs:\n    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-docs.yml@master\n    with:\n      runner: {runner}\n",
            encoding="utf-8",
        )
        if public:
            (tmp / ".github" / "workflows" / "docs.yml").write_text(
                "name: docs\non:\n  push:\n    branches: [master]\njobs:\n"
                "  pages:\n    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-docs-publish.yml@master\n"
                "    with:\n      runner: boxd-public\n",
                encoding="utf-8",
            )

    def test_fix_then_local_check_passes(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._make_clean_repo(root, public=True, kind="service")
            changed = rc.apply_fixes(
                root,
                repo="demo",
                kind="service",
                public=True,
                title="Demo",
                tagline_1="Fast bricks.",
                tagline_2="Self-hostable by default.",
                strip="OpenAPI · SDK · CLI · MCP",
                licence="MIT",
                lang="Rust",
                has_release=True,
            )
            self.assertIn("README.md", changed)
            self.assertIn("AGENTS.md", changed)
            self.assertIn(".github/CODEOWNERS", changed)
            problems = rc.check_local(root, repo="demo", kind="service", public=True, default_branch="master")
            self.assertEqual(problems, [])
            # Idempotent re-run must safely handle FIGlet backslashes and Unicode escapes in existing headers
            changed_again = rc.apply_fixes(
                root, repo="demo", kind="service", public=True,
                title=None, tagline_1=None, tagline_2=None, strip=None,
                licence=None, lang=None, has_release=True,
            )
            self.assertEqual(changed_again, [])

    def test_flags_main_default_branch_and_stale_opencode_and_personal_deps(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._make_clean_repo(root, public=False, kind="service")
            rc.apply_fixes(
                root, repo="demo", kind="service", public=False,
                title="Demo", tagline_1="One.", tagline_2="Two.",
                strip="A · B", licence="MIT", lang="Rust", has_release=True,
            )
            (root / "AGENTS.md").write_text(
                (root / "AGENTS.md").read_text(encoding="utf-8") + "\nTargets OpenCode 2.4.5.\n",
                encoding="utf-8",
            )
            (root / "install.sh").write_text(
                "curl https://raw.githubusercontent.com/joe-broadhead/dbt-nova/main/x\n"
                "curl https://raw.githubusercontent.com/joe-broadhead/secret-tool/main/x\n",
                encoding="utf-8",
            )
            problems = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="main")
            joined = "\n".join(problems)
            self.assertIn("default-branch: `main`, expected `master`", joined)
            self.assertIn("stale OpenCode 2.4.x", joined)
            self.assertNotIn("dbt-nova", joined)
            self.assertIn("secret-tool", joined)

    def test_hosted_macos_and_matrix_runners_allowed(self):
        self.assertTrue(rc.is_allowed_runner("boxd"))
        self.assertTrue(rc.is_allowed_runner("macos-26"))
        self.assertTrue(rc.is_allowed_runner("macos-15-intel"))
        self.assertTrue(rc.is_allowed_runner("ubuntu-24.04-arm"))
        self.assertFalse(rc.is_allowed_runner("ubuntu-latest"))
        self.assertFalse(rc.is_allowed_runner("${{ matrix.os }}"))
        self.assertFalse(rc.is_allowed_runner("${{ inputs.runner }}"))

    def test_unconstrained_matrix_and_non_reusable_input_runners_fail(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._make_clean_repo(root, public=False, kind="service")
            rc.apply_fixes(
                root, repo="demo", kind="service", public=False,
                title="Demo", tagline_1="One.", tagline_2="Two.",
                strip="A · B", licence="MIT", lang="Rust", has_release=True,
            )
            # 1) Step `with: os: boxd` outside `matrix:` must NOT satisfy `runs-on: ${{ matrix.os }}`
            sneaky = (
                "name: ci\non: [push]\njobs:\n"
                "  bad:\n"
                "    strategy:\n      matrix:\n        node: [24]\n"
                "    runs-on: ${{ matrix.os }}\n"
                "    steps:\n      - uses: actions/checkout@" + ("a" * 40) + "\n        with:\n          os: boxd\n"
                "      - run: mkdocs build --strict\n"
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(sneaky, encoding="utf-8")
            probs = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master")
            self.assertTrue(any("disallowed runner" in p and "${{ matrix.os }}" in p for p in probs), probs)

            # 2) `${{ inputs.runner }}` in a non-reusable push workflow must fail
            non_reusable = (
                "name: ci\non: [push]\njobs:\n"
                "  bad:\n    runs-on: ${{ inputs.runner }}\n    steps:\n      - run: mkdocs build --strict\n"
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(non_reusable, encoding="utf-8")
            probs2 = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master")
            self.assertTrue(any("disallowed runner" in p and "${{ inputs.runner }}" in p for p in probs2), probs2)

            # 3) Verified matrix inside `matrix:` passes
            good_matrix = (
                "name: ci\non: [push]\njobs:\n"
                "  ok:\n"
                "    strategy:\n      matrix:\n        runner: [boxd, macos-15]\n"
                "    runs-on: ${{ matrix.runner }}\n    steps:\n      - run: mkdocs build --strict\n"
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(good_matrix, encoding="utf-8")
            probs3 = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master")
            self.assertFalse([p for p in probs3 if "disallowed runner" in p], probs3)

    def test_tear_pin_and_ci_wiring_checks(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._make_clean_repo(root, public=False, kind="service")
            rc.apply_fixes(
                root, repo="demo", kind="service", public=False,
                title="Demo", tagline_1="One.", tagline_2="Two.",
                strip="A · B", licence="MIT", lang="Rust", has_release=True,
            )
            (root / "tear").mkdir()
            # Commented-out TEAR_REV + branch="dev" must NOT bypass check
            (root / "tear" / "Cargo.toml").write_text(
                f'[dependencies]\n# rev = "{rc.TEAR_REV}"\ntear-host = {{ git = "https://github.com/anomalyco/tear", branch = "dev" }}\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                '{"private": true, "dependencies": {"@anomaly/tear": "^0.3.1"}, "devDependencies": {"@anomaly/tear": "^0.3.1"}}\n',
                encoding="utf-8",
            )
            probs = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master")
            joined = "\n".join(probs)
            self.assertIn("`tear-host` from anomalyco/tear must pin", joined)
            self.assertIn("no `tear` job is wired in CI", joined)
            self.assertIn("move `@anomaly/tear` from `dependencies`", joined)
            self.assertIn("expected exact `0.3.1`", joined)

            # `needs: [tear-nightly]` must NOT falsely satisfy job `tear`
            (root / "tear" / "Cargo.toml").write_text(
                f'[dependencies]\n'
                f'tear-host = {{ git = "https://github.com/anomalyco/tear", rev = "{rc.TEAR_REV}" }}\n'
                f'other-dep = {{ git = "https://github.com/example/other", rev = "1111111111111111111111111111111111111111" }}\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                f'{{"private": true, "devDependencies": {{"@anomaly/tear": "{rc.TEAR_VERSION}"}}}}\n',
                encoding="utf-8",
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\non: [pull_request, merge_group]\njobs:\n"
                "  docs:\n    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-docs.yml@master\n    with:\n      runner: boxd\n"
                "  tear:\n    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-tear.yml@master\n    with:\n      runner: boxd\n"
                "  ci:\n    runs-on: boxd\n    needs: [docs, tear-nightly]\n    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            probs_bad_needs = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master")
            self.assertTrue(any("must need the `tear` job" in p for p in probs_bad_needs), probs_bad_needs)

            # Multi-line `needs:` with inline and full-line comments passes cleanly
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\non: [pull_request, merge_group]\njobs:\n"
                "  docs:\n    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-docs.yml@master\n    with:\n      runner: boxd\n"
                "  tear:\n    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-tear.yml@master\n    with:\n      runner: boxd\n"
                "  ci:\n    runs-on: boxd\n    needs: # aggregate\n      - docs\n      # model tests\n      - tear\n    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            probs_ok = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master")
            self.assertEqual(probs_ok, [])

    def test_missing_header_baseline_and_widened_brand_guard_fail(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._make_clean_repo(root, public=False, kind="service")
            (root / "docs" / "index.md").write_text("# Demo\n\nDeployed on Normal OS at itsnormalusercontent.ai.\n", encoding="utf-8")
            probs = rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master")
            joined = "\n".join(probs)
            self.assertIn("missing managed FIGlet header", joined)
            self.assertIn("missing `## Organisation baseline`", joined)
            self.assertIn("names a retired product brand", joined)

            # Lowercase technical prose ("normal OS process", "normal cloud deployment") must NOT falsely trip
            rc.apply_fixes(
                root, repo="demo", kind="service", public=False,
                title="Demo", tagline_1="One.", tagline_2="Two.",
                strip="A · B", licence="MIT", lang="Rust", has_release=True,
            )
            (root / "docs" / "index.md").write_text(
                "# Demo\n\nRuns as a normal OS process in a normal cloud deployment with a normal ID token.\n",
                encoding="utf-8",
            )
            self.assertEqual(
                rc.check_local(root, repo="demo", kind="service", public=False, default_branch="master"),
                [],
            )

    def test_dot_github_self_check_passes(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        problems = rc.check_local(root, repo=".github", kind="docs", public=True, default_branch="master")
        self.assertEqual(problems, [], problems)


if __name__ == "__main__":
    unittest.main()

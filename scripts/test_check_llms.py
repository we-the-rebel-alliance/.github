#!/usr/bin/env python3
"""Unit tests for scripts/check-llms.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-llms.py"
SPEC = importlib.util.spec_from_file_location("check_llms", SCRIPT)
assert SPEC and SPEC.loader
check_llms = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = check_llms
SPEC.loader.exec_module(check_llms)


def _mkdocs_command() -> list[str] | None:
    executable = shutil.which("mkdocs")
    if executable:
        return [executable]
    if importlib.util.find_spec("mkdocs") is not None:
        return [sys.executable, "-m", "mkdocs"]
    return None


class LlmsLinkCheckTests(unittest.TestCase):
    def _problems(self, files: dict[str, str]) -> list[str]:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            for relative, content in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return check_llms.problems_for(root)

    def test_healthy_built_site_resolves_routes_indexes_files_anchors_and_external_links(self) -> None:
        llms = (
            "# Example\n\n"
            "- [Home](./): home\n"
            "- [Home root](/) : root\n"
            "- [Guide](guide/): guide\n"
            "- [Guide without slash](guide): guide\n"
            "- [Guide page](guide/index.html): page\n"
            "- [Guide anchor](guide/#setup): setup\n"
            "- [Legacy anchor](guide/#legacy): legacy\n"
            "- [Explicit html](page.html#section): page\n"
            "- [File](files/contract.txt?download=1): contract\n"
            "- [Encoded file](files/my%20file.txt): file with a space\n"
            "- [Encoded anchor](guide/#a%20b): encoded anchor\n"
            "- [Self](#example): this file\n"
            "- [Repository](https://github.com/we-the-rebel-alliance/example/blob/master/AGENTS.md): repo\n"
            "- [External](https://example.invalid/docs): external\n"
            "- [Mail](mailto:team@example.invalid): mail\n"
            "- ![Logo](missing/logo.png): image ignored\n"
            "- [Reference][guide-ref]: reference\n"
            "\n[guide-ref]: guide/ \"Guide title\"\n"
            "\n"
            "Inline code `[fake](missing/)` is ignored.\n"
            "\n"
            "```markdown\n"
            "[Fenced](../outside)\n"
            "```\n"
            "\n"
            "~~~\n"
            "[Tilde fenced](missing-again/)\n"
            "~~~\n"
            "\n"
            "<!-- [Commented](missing-comment/) -->\n"
        )
        problems = self._problems(
            {
                "llms.txt": llms,
                "index.html": '<h1 id="home">Home</h1>',
                "page.html": '<h2 id="section">Section</h2>',
                "guide/index.html": (
                    '<h1 id="setup">Setup</h1><a name="legacy"></a><h2 id="a b">Spaced</h2>'
                ),
                "files/contract.txt": "contract\n",
                "files/my file.txt": "spaced\n",
            }
        )
        self.assertEqual(problems, [])

    def test_missing_empty_and_non_regular_llms_txt_reported(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "index.html").write_text("<p>home</p>", encoding="utf-8")
            missing = check_llms.problems_for(root)
            self.assertTrue(any("no llms.txt" in problem for problem in missing), missing)
            (root / "llms.txt").write_text("", encoding="utf-8")
            empty = check_llms.problems_for(root)
            self.assertTrue(any("empty" in problem for problem in empty), empty)
            (root / "llms.txt").write_text(" \n\t\n", encoding="utf-8")
            whitespace = check_llms.problems_for(root)
            self.assertTrue(any("empty" in problem for problem in whitespace), whitespace)
            (root / "llms.txt").write_bytes(b"\xff\xfe")
            invalid = check_llms.problems_for(root)
            self.assertTrue(any("UTF-8" in problem for problem in invalid), invalid)
            (root / "llms.txt").unlink()
            (root / "real.txt").write_text("- [Home](./)\n", encoding="utf-8")
            os.symlink("real.txt", root / "llms.txt")
            symlink = check_llms.problems_for(root)
            self.assertTrue(any("not a regular file" in problem for problem in symlink), symlink)
            (root / "llms.txt").unlink()
            (root / "llms.txt").mkdir()
            directory = check_llms.problems_for(root)
            self.assertTrue(any("not a regular file" in problem for problem in directory), directory)

    def test_root_relative_links_honor_the_site_mount(self) -> None:
        canonical = {
            "index.html": (
                '<link rel="canonical" href="https://example.invalid/.github/">'
                "<h1 id=\"home\">Home</h1>"
            ),
            "stylesheets/extra.css": "body { margin: 0; }\n",
            "llms.txt": (
                "- [Mounted](/.github/stylesheets/extra.css)\n"
                "- [Mounted root](/.github/)\n"
            ),
        }
        self.assertEqual(self._problems(canonical), [])
        canonical["llms.txt"] = "- [Out of mount](/stylesheets/extra.css)\n"
        problems = self._problems(canonical)
        self.assertTrue(
            any("outside the site mount '/.github'" in problem for problem in problems),
            problems,
        )
        sitemap = {
            "index.html": '<h1 id="home">Home</h1>',
            "stylesheets/extra.css": "body { margin: 0; }\n",
            "sitemap.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>https://example.invalid/.github/</loc></url>"
                "</urlset>"
            ),
            "llms.txt": (
                "- [Mounted](/.github/stylesheets/extra.css)\n"
                "- [Out of mount](/stylesheets/extra.css)\n"
            ),
        }
        problems = self._problems(sitemap)
        self.assertTrue(
            any("outside the site mount '/.github'" in problem for problem in problems),
            problems,
        )

    def test_missing_routes_and_anchors_reported(self) -> None:
        files = {
            "index.html": '<h1 id="home">Home</h1>',
            "guide/index.html": '<h1 id="setup">Setup</h1>',
            "empty-dir/.keep": "",
            "llms.txt": (
                "# Example\n"
                "- [Missing route](missing/)\n"
                "- [Missing no slash](missing)\n"
                "- [Directory without index](empty-dir/)\n"
                "- [Trailing slash on a page](index.html/)\n"
                "- [Missing anchor](guide/#missing)\n"
                "- [Wrong case anchor](guide/#Setup)\n"
                "- [Missing self anchor](#missing)\n"
            ),
        }
        problems = self._problems(files)
        self.assertTrue(any("'missing/' does not resolve to a published route" in p for p in problems), problems)
        self.assertTrue(any("'missing' does not resolve to a published route" in p for p in problems), problems)
        self.assertTrue(any("empty-dir/" in p and "published route" in p for p in problems), problems)
        self.assertTrue(any("index.html/" in p and "published route" in p for p in problems), problems)
        self.assertTrue(any("anchor #missing is missing in guide/index.html" in p for p in problems), problems)
        self.assertTrue(any("anchor #Setup is missing in guide/index.html" in p for p in problems), problems)
        self.assertTrue(any("anchor #missing is missing in llms.txt" in p for p in problems), problems)

    def test_containment_rejects_traversal_encoded_paths_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            parent = pathlib.Path(raw)
            root = parent / "site"
            root.mkdir()
            (parent / "outside.txt").write_text("secret\n", encoding="utf-8")
            outside = parent / "outside"
            outside.mkdir()
            (outside / "index.html").write_text('<h1 id="outside">Outside</h1>', encoding="utf-8")
            (root / "index.html").write_text('<h1 id="home">Home</h1>', encoding="utf-8")
            (root / "guide").mkdir()
            (root / "guide" / "index.html").write_text('<h1 id="setup">Setup</h1>', encoding="utf-8")
            os.symlink(outside, root / "escape")
            os.symlink(parent / "outside.txt", root / "outside-link.txt")
            targets = (
                "../outside.txt",
                "/../outside.txt",
                "%2e%2e/outside.txt",
                "guide/../../outside.txt",
                "..%2foutside.txt",
                "..%5coutside.txt",
                "escape/",
                "escape",
                "outside-link.txt",
            )
            for index, target in enumerate(targets):
                with self.subTest(target=target):
                    (root / "llms.txt").write_text(f"- [Escape]({target})\n", encoding="utf-8")
                    problems = check_llms.problems_for(root)
                    self.assertTrue(problems, target)
                    self.assertTrue(
                        any("site root" in problem for problem in problems),
                        problems,
                    )

    def test_unsupported_schemes_and_malformed_targets_reported(self) -> None:
        files = {
            "index.html": '<h1 id="home">Home</h1>',
            "llms.txt": (
                "- [Script](javascript:alert(1))\n"
                "- [File](file:///etc/passwd)\n"
                "- [Bad host](//../outside.txt)\n"
            ),
        }
        problems = self._problems(files)
        self.assertTrue(any("unsupported scheme 'javascript'" in p for p in problems), problems)
        self.assertTrue(any("unsupported scheme 'file'" in p for p in problems), problems)
        self.assertTrue(any("invalid external host" in p for p in problems), problems)

    def test_markdown_parsing_handles_titles_angles_escapes_and_nested_parentheses(self) -> None:
        files = {
            "index.html": "<h1>Home</h1>",
            "guide/index.html": '<h1 id="setup">Setup</h1>',
            "files/guide (draft).txt": "draft\n",
            "llms.txt": (
                '- [Title](guide/ "Guide title")\n'
                "- [Single title](guide/ 'Guide title')\n"
                "- [Angle](<files/guide (draft).txt>)\n"
                r"- \[Escaped\](missing/)" "\n"
                "- [Nested](files/guide%20%28draft%29.txt)\n"
                "- [Paren title](guide/ (Guide title))\n"
            ),
        }
        self.assertEqual(self._problems(files), [])
        files["llms.txt"] = "- [Missing](missing/ \"Title\")\n"
        problems = self._problems(files)
        self.assertTrue(any("published route" in p for p in problems), problems)

    def test_main_and_self_test_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "index.html").write_text("<p>healthy</p>", encoding="utf-8")
            (root / "llms.txt").write_text("- [Home](./)\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(check_llms.main(["check-llms.py", "--self-test"]), 0)
                self.assertEqual(check_llms.main(["check-llms.py", str(root)]), 0)
            self.assertIn("--self-test passed", out.getvalue())
            (root / "llms.txt").write_text("- [Missing](missing/)\n", encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(check_llms.main(["check-llms.py", str(root)]), 1)
                self.assertEqual(check_llms.main(["check-llms.py", str(root / "missing")]), 2)
                self.assertEqual(check_llms.main(["check-llms.py"]), 2)
            self.assertIn("published route", err.getvalue())
            self.assertIn("is not a directory", err.getvalue())


@unittest.skipUnless(_mkdocs_command() is not None, "mkdocs is not installed")
class MkDocsBuildTests(unittest.TestCase):
    def test_real_mkdocs_build_resolves_routes_and_anchors(self) -> None:
        command = _mkdocs_command()
        assert command is not None
        with tempfile.TemporaryDirectory() as raw:
            repo = pathlib.Path(raw) / "repo"
            docs = repo / "docs"
            docs.mkdir(parents=True)
            (repo / "mkdocs.yml").write_text(
                "site_name: Example\n"
                "strict: true\n"
                "theme:\n"
                "  name: mkdocs\n",
                encoding="utf-8",
            )
            (docs / "index.md").write_text("# Home\n\n[Guide](guide.md)\n", encoding="utf-8")
            (docs / "guide.md").write_text(
                "# Guide\n\n## Setup steps\n\nFollow the steps.\n", encoding="utf-8"
            )
            (docs / "llms.txt").write_text(
                "# Example\n\n"
                "- [Home](./): overview\n"
                "- [Guide](guide/): guide\n"
                "- [Guide without slash](guide): guide\n"
                "- [Section](#example): this file\n"
                "- [Setup anchor](guide/#setup-steps): setup\n"
                "- [Repository](https://github.com/we-the-rebel-alliance/example/blob/master/AGENTS.md): repo\n",
                encoding="utf-8",
            )
            site = pathlib.Path(raw) / "site"
            completed = subprocess.run(
                [*command, "build", "--strict", "-d", str(site)],
                cwd=repo,
                text=True,
                capture_output=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue((site / "llms.txt").is_file())
            self.assertTrue((site / "guide" / "index.html").is_file())
            self.assertEqual(check_llms.problems_for(site), [])
            (site / "llms.txt").write_text(
                "- [Missing route](missing/)\n- [Missing anchor](guide/#missing)\n",
                encoding="utf-8",
            )
            problems = check_llms.problems_for(site)
            self.assertTrue(any("published route" in problem for problem in problems), problems)
            self.assertTrue(any("anchor #missing" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()

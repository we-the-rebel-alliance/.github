#!/usr/bin/env python3
"""Unit tests for scripts/check-site-assets.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-site-assets.py"
SPEC = importlib.util.spec_from_file_location("check_site_assets", SCRIPT)
assert SPEC and SPEC.loader
site_assets = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = site_assets
SPEC.loader.exec_module(site_assets)


class SiteAssetScannerTests(unittest.TestCase):
    def _problems(self, files: dict[str, str]) -> list[str]:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            for relative, text in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            return site_assets.problems_for(root)

    def test_healthy_site_allows_relative_assets_external_anchors_and_unused_strings(self) -> None:
        problems = self._problems(
            {
                "index.html": (
                    '<link rel="stylesheet" href="assets/site.css">'
                    '<link rel="icon" href="assets/favicon.ico">'
                    "<script src=javascripts/mermaid.min.js></script>"
                    '<img src="assets/logo.svg" alt="">'
                    '<a href="https://github.com/we-the-rebel-alliance">link</a>'
                    '<link rel="canonical" href="https://example.invalid/page/">'
                    '<link rel="alternate" href="https://example.invalid/feed.xml">'
                    '<link rel="dns-prefetch" href="//fonts.googleapis.com">'
                    '<link rel="preconnect" href="https://fonts.gstatic.com">'
                    "<!-- <script src=https://cdn.jsdelivr.net/old.js></script> -->"
                ),
                "javascripts/mermaid.min.js": "// vendored fallback names https://unpkg.com/mermaid\n",
                "assets/site.css": (
                    "@font-face { src: url(../fonts/x.woff2); }\n"
                    "a { background: url(data:image/png;base64,AAAA); }\n"
                    "/* @import url(https://fonts.googleapis.com/css2?family=Inter); */\n"
                ),
            }
        )
        self.assertEqual(problems, [])

    def test_external_script_reported_quoted_and_unquoted(self) -> None:
        for markup in (
            '<script src="https://unpkg.com/x/dist/x.js"></script>',
            "<script src=https://unpkg.com/x/dist/x.js></script>",
            "<script defer src='//cdn.jsdelivr.net/npm/x.js'></script>",
        ):
            with self.subTest(markup=markup):
                problems = self._problems({"index.html": markup})
                self.assertEqual(len(problems), 1)
                self.assertIn("loads a script from", problems[0])

    def test_external_stylesheet_and_icon_reported(self) -> None:
        problems = self._problems(
            {
                "index.html": (
                    '<link rel="stylesheet" href="https://cdn.jsdelivr.net/x.css">'
                    '<link rel="shortcut icon" href="//cdnjs.cloudflare.com/x.ico">'
                    '<link rel="preload" as="font" href="https://fonts.gstatic.com/x.woff2">'
                )
            }
        )
        self.assertEqual(len(problems), 3)
        self.assertTrue(all("stylesheet or link" in problem for problem in problems))

    def test_external_image_reported(self) -> None:
        problems = self._problems(
            {"index.html": '<img alt="x" src="https://cdn.example.com/logo.png">'}
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("loads an image from", problems[0])
        self.assertIn("cdn.example.com", problems[0])

    def test_external_css_import_and_url_reported(self) -> None:
        problems = self._problems(
            {
                "index.html": '<link rel="stylesheet" href="stylesheets/extra.css">',
                "stylesheets/extra.css": (
                    '@import url("https://fonts.googleapis.com/css2?family=Inter");\n'
                    "@import 'https://fonts.bunny.net/css';\n"
                    "@font-face { src: url(//cdnjs.cloudflare.com/ajax/libs/x.woff2); }\n"
                    ".hero { background: url(https://cdn.example.com/hero.png); }\n"
                ),
            }
        )
        joined = "\n".join(problems)
        self.assertIn("fonts.googleapis.com", joined)
        self.assertIn("fonts.bunny.net", joined)
        self.assertIn("cdnjs.cloudflare.com", joined)
        self.assertIn("cdn.example.com", joined)
        self.assertTrue(all("imports a font or stylesheet from" in problem for problem in problems))

    def test_inline_style_block_external_url_reported(self) -> None:
        problems = self._problems(
            {"index.html": "<style>@import url(https://fonts.googleapis.com/css2);</style>"}
        )
        self.assertTrue(any("fonts.googleapis.com" in problem for problem in problems), problems)

    def test_site_with_no_html_pages_fails(self) -> None:
        problems = self._problems({"stylesheets/extra.css": "body { margin: 0; }\n"})
        self.assertEqual(len(problems), 1)
        self.assertIn("no HTML pages", problems[0])

    def test_is_external(self) -> None:
        self.assertTrue(site_assets.is_external("https://unpkg.com/x.js"))
        self.assertTrue(site_assets.is_external("//cdn.jsdelivr.net/x.css"))
        self.assertTrue(site_assets.is_external("HTTP://example.invalid/x"))
        self.assertFalse(site_assets.is_external("/assets/x.css"))
        self.assertFalse(site_assets.is_external("../fonts/x.woff2"))
        self.assertFalse(site_assets.is_external("data:font/woff2;base64,AAAA"))
        self.assertFalse(site_assets.is_external("#anchor"))

    def test_quoted_greater_than_before_src_is_not_a_bypass(self) -> None:
        for markup in (
            '<script data-tpl="a -> b" src="https://cdn.example.com/x.js"></script>',
            "<link data-tpl='a > b' rel=stylesheet href='https://cdn.example.com/x.css'>",
            '<img alt="a -> b" src="https://cdn.example.com/x.png">',
        ):
            with self.subTest(markup=markup):
                problems = self._problems({"index.html": markup})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("cdn.example.com", problems[0])

    def test_html_entity_encoded_url_is_decoded(self) -> None:
        for markup in (
            '<script src="https:&#47;&#47;cdn.example.com/ent.js"></script>',
            '<script src="https:&#x2f;&#x2f;cdn.example.com/ent.js"></script>',
            '<img src="https:&#47;&#47;cdn.example.com/ent.png" alt="">',
        ):
            with self.subTest(markup=markup):
                problems = self._problems({"index.html": markup})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("cdn.example.com", problems[0])

    def test_comment_opener_inside_script_string_does_not_hide_later_tag(self) -> None:
        markup = (
            '<script>var marker = "<!--";</script>'
            '<script src="https://cdn.example.com/after.js"></script>'
        )
        problems = self._problems({"index.html": markup})
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("cdn.example.com", problems[0])
        healthy = '<script>var marker = "<!--";</script><p>ok</p>'
        self.assertEqual(self._problems({"index.html": healthy}), [])

    def test_srcset_on_img_and_source_is_reported(self) -> None:
        cases = (
            '<img src="assets/ok.png" srcset="assets/ok.png 1x, https://cdn.example.com/2x.png 2x">',
            '<img srcset="https://cdn.example.com/one.png 1x, assets/two.png 2x" src="assets/ok.png">',
            '<picture><source srcset="https://cdn.example.com/hero.webp 1x"></picture>',
        )
        for markup in cases:
            with self.subTest(markup=markup):
                problems = self._problems({"index.html": markup})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("cdn.example.com", problems[0])

    def test_inline_style_attributes_are_scanned(self) -> None:
        for markup in (
            '<div style="background-image: url(https://cdn.example.com/bg.png)"></div>',
            "<div style=\"background: url('//cdn.example.com/bg.png')\"></div>",
            '<p style="background: image-set(url(https://cdn.example.com/a.png) 1x)">x</p>',
        ):
            with self.subTest(markup=markup):
                problems = self._problems({"index.html": markup})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("cdn.example.com", problems[0])

    def test_other_loaded_asset_surfaces_are_scanned(self) -> None:
        cases = (
            ('<iframe src="https://cdn.example.com/frame.html"></iframe>', "iframe"),
            ('<video src="https://cdn.example.com/clip.mp4"></video>', "video src"),
            ('<video poster="https://cdn.example.com/poster.png"></video>', "video poster"),
            ('<audio src="https://cdn.example.com/sound.mp3"></audio>', "audio"),
            ('<embed src="https://cdn.example.com/plugin.swf">', "embed"),
            ('<object data="https://cdn.example.com/object.svg"></object>', "object data"),
            ('<source src="https://cdn.example.com/clip.webm">', "source src"),
            ('<track src="https://cdn.example.com/captions.vtt">', "track"),
            ('<img src="https://cdn.example.com/logo.png">', "img"),
        )
        for markup, label in cases:
            with self.subTest(label=label):
                problems = self._problems({"index.html": markup})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("cdn.example.com", problems[0])

    def test_css_image_set_and_style_block_are_scanned(self) -> None:
        cases = (
            (
                "stylesheets/extra.css",
                ".hero { background-image: image-set(url(https://cdn.example.com/a.png) 1x, \"https://cdn.example.com/b.png\" 2x); }\n",
            ),
            (
                "index.html",
                '<style>.hero { background: url("https://cdn.example.com/style.png"); }</style>',
            ),
            ("index.html", "<style>@import 'https://cdn.example.com/style.css';</style>"),
        )
        for relative, text in cases:
            with self.subTest(relative=relative, text=text[:40]):
                problems = self._problems({relative: text})
                self.assertIn("cdn.example.com", "\n".join(problems))

    def test_image_set_balanced_scan_reports_nested_and_bare_string_urls(self) -> None:
        cases = (
            'image-set(url(assets/a.png) 1x, "https://cdn.example.com/b.png" 2x)',
            'image-set("assets/a.avif" type("image/avif"), "https://cdn.example.com/b.png" type("image/png"))',
        )
        for declaration in cases:
            with self.subTest(declaration=declaration):
                problems = self._problems(
                    {
                        "index.html": '<link rel="stylesheet" href="stylesheets/extra.css">',
                        "stylesheets/extra.css": f".hero {{ background-image: {declaration}; }}\n",
                    }
                )
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("b.png", problems[0])

    def test_link_imagesrcset_and_external_base_are_reported(self) -> None:
        cases = (
            (
                '<link rel="preload" as="image" imagesrcset="https://cdn.example.com/hero.png 2x">',
                "hero.png",
            ),
            ('<base href="https://cdn.example.com/">', "cdn.example.com"),
        )
        for markup, expected in cases:
            with self.subTest(markup=markup):
                problems = self._problems({"index.html": markup})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(expected, problems[0])

    def test_main_and_self_test_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "index.html").write_text("<p>healthy</p>", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(site_assets.main(["check-site-assets.py", "--self-test"]), 0)
                self.assertEqual(site_assets.main(["check-site-assets.py", str(root)]), 0)
            self.assertIn("--self-test passed", out.getvalue())
            (root / "index.html").write_text(
                '<script src="https://unpkg.com/x.js"></script>', encoding="utf-8"
            )
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(site_assets.main(["check-site-assets.py", str(root)]), 1)
                self.assertEqual(site_assets.main(["check-site-assets.py", str(root / "missing")]), 2)
                self.assertEqual(site_assets.main(["check-site-assets.py"]), 2)
            self.assertIn("unpkg.com", err.getvalue())
            self.assertIn("is not a directory", err.getvalue())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for scripts/check-site-assets.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import pathlib
import subprocess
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
                "assets/favicon.ico": "",
                "assets/logo.svg": "",
                "fonts/x.woff2": "",
                "assets/site.css": (
                    "@font-face { src: url(../fonts/x.woff2); }\n"
                    "a { background: url(data:image/png;base64,AAAA); }\n"
                    "a::after { content: \"url(https://docs.example/help)\"; }\n"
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
                problems = self._problems(
                    {
                        "index.html": markup,
                        "assets/ok.png": "",
                        "assets/two.png": "",
                    }
                )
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

                        "stylesheets/assets/a.png": "",
                        "stylesheets/assets/a.avif": "",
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

    def test_css_import_without_whitespace_and_with_escapes_is_reported(self) -> None:
        cases = (
            '@import"https://cdn.example.com/theme.css";\n',
            "@import/**/'https://cdn.example.com/theme.css';\n",
            '@\\69 mport "https://cdn.example.com/theme.css";\n',
        )
        for css in cases:
            with self.subTest(css=css):
                problems = self._problems(
                    {
                        "index.html": '<link rel="stylesheet" href="stylesheets/extra.css">',
                        "stylesheets/extra.css": css,
                    }
                )
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("cdn.example.com", problems[0])

    def test_css_strings_that_mention_url_are_not_assets(self) -> None:
        problems = self._problems(
            {
                "index.html": (
                    '<link rel="stylesheet" href="stylesheets/extra.css">'
                    "<style>.inline::after { content: \"url(https://docs.example/help)\"; }</style>"
                ),
                "stylesheets/extra.css": (
                    'a::after { content: "url(https://docs.example/help)"; }\n'
                    "b::before { content: '@import \"https://cdn.example/theme.css\"'; }\n"
                    'c::after { content: "url(assets/missing.png)"; }\n'
                    "d { background: url(data:image/png;base64,AAAA); }\n"
                ),
            }
        )
        self.assertEqual(problems, [])

    def test_css_local_targets_are_resolved_and_checked(self) -> None:
        healthy = self._problems(
            {
                "index.html": '<link rel="stylesheet" href="stylesheets/extra.css">',
                "stylesheets/extra.css": (
                    '@import "theme.css";\n'
                    ".hero { background: url(../assets/bg.png); }\n"
                ),
                "stylesheets/theme.css": "",
                "assets/bg.png": "",
            }
        )
        self.assertEqual(healthy, [])
        missing = self._problems(
            {
                "index.html": '<link rel="stylesheet" href="stylesheets/extra.css">',
                "stylesheets/extra.css": (
                    '@import "missing.css";\n'
                    ".hero { background: url(../assets/missing.png); }\n"
                ),
            }
        )
        self.assertEqual(len(missing), 2, missing)
        self.assertTrue(all("missing local asset" in problem for problem in missing))
        self.assertIn("missing.css", "\n".join(missing))
        self.assertIn("missing.png", "\n".join(missing))
        escape = self._problems(
            {
                "index.html": '<link rel="stylesheet" href="stylesheets/extra.css">',
                "stylesheets/extra.css": ".hero { background: url(../../outside.png); }\n",
            }
        )
        self.assertEqual(len(escape), 1, escape)
        self.assertIn("escapes the site", escape[0])

    def test_input_type_image_is_scanned(self) -> None:
        external = self._problems(
            {"index.html": '<input type="IMAGE" src="https://cdn.example.com/button.png">'}
        )
        self.assertEqual(len(external), 1, external)
        self.assertIn("cdn.example.com", external[0])
        missing = self._problems({"index.html": "<input type=image src=missing-button.png>"})
        self.assertEqual(len(missing), 1, missing)
        self.assertIn("missing local asset", missing[0])
        inert = self._problems({"index.html": '<input type="text" src="not-loaded.png">'})
        self.assertEqual(inert, [])

    def test_missing_local_assets_are_reported_on_loaded_surfaces(self) -> None:
        cases = (
            ("index.html", '<script src="missing.js"></script>', "missing.js"),
            ("index.html", '<link rel="stylesheet" href="missing.css">', "missing.css"),
            ("index.html", '<img src="missing.png">', "missing.png"),
            (
                "index.html",
                '<img src="assets/ok.png" srcset="assets/ok.png 1x, missing-2x.png 2x">',
                "missing-2x.png",
            ),
            ("index.html", '<iframe src="missing.html"></iframe>', "missing.html"),
            ("index.html", '<video poster="missing-poster.png"></video>', "missing-poster.png"),
            ("index.html", '<audio src="missing.mp3"></audio>', "missing.mp3"),
            ("index.html", '<object data="missing.svg"></object>', "missing.svg"),
            ("index.html", '<img src="guide/">', "guide/"),
        )
        for relative, text, expected in cases:
            with self.subTest(expected=expected):
                problems = self._problems({relative: text, "assets/ok.png": ""})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("missing local asset", problems[0])
                self.assertIn(expected, problems[0])

    def test_directory_asset_route_with_index_page_is_accepted(self) -> None:
        problems = self._problems(
            {
                "index.html": '<iframe src="guide/"></iframe>',
                "guide/index.html": "<p>ok</p>",
            }
        )
        self.assertEqual(problems, [])

    def test_local_escapes_are_reported(self) -> None:
        cases = (
            ("index.html", '<img src="../outside.png">'),
            ("index.html", '<img src="/../outside.png">'),
            ("guide/index.html", '<img src="../../outside.png">'),
            ("guide/index.html", '<img src="..%2f..%2foutside.png">'),
            ("guide/index.html", '<img src="..\\..\\outside.png">'),
        )
        for relative, markup in cases:
            with self.subTest(markup=markup):
                problems = self._problems({relative: markup})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("escapes the site", problems[0])

    def test_symlink_escape_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            outer = pathlib.Path(raw)
            root = outer / "site"
            outside = outer / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "leak.png").write_text("", encoding="utf-8")
            (root / "index.html").write_text('<img src="assets/leak.png">', encoding="utf-8")
            try:
                os.symlink(outside, root / "assets")
            except (OSError, NotImplementedError) as error:
                self.skipTest(f"symlink is unavailable: {error}")
            problems = site_assets.problems_for(root)
            self.assertEqual(len(problems), 1, problems)
            self.assertIn("escapes the site", problems[0])

    def test_local_urls_preserve_origin_before_decoding(self) -> None:
        canonical = '<link rel="canonical" href="https://example.invalid/project/">'
        for segment in ("%2e%2e", ".%2E", "%2e."):
            markup = f'<base href="/project/{segment}/"><img src="logo.svg">'
            self.assertTrue(self._problems({"index.html": canonical + markup, "logo.svg": ""}))
        for prefix in (r"/\other.invalid", "%2F%2Fother.invalid", "%5c%5cother.invalid"):
            for markup in (
                f'<base href="{prefix}/project/"><img src="logo.svg">',
                f'<base href="/project/"><img src="{prefix}/project/logo.svg">',
                f'<img src="{prefix}/project/logo.svg">',
            ):
                with self.subTest(markup=markup):
                    self.assertTrue(self._problems({"index.html": canonical + markup, "logo.svg": ""}))
        self.assertEqual(self._problems({
            "index.html": canonical + '<base href="/project/local%20dir/"><img src="my%20logo.svg">',
            "local dir/my logo.svg": "",
        }), [])

    def test_local_base_href_changes_relative_asset_resolution(self) -> None:
        healthy = {
            "guide/index.html": (
                '<base href="../assets/">'
                '<img src="logo.svg">'
                '<link rel="stylesheet" href="site.css">'
            ),
            "assets/logo.svg": "",
            "assets/site.css": "",
        }
        self.assertEqual(self._problems(healthy), [])
        wrong_root = {
            "guide/index.html": '<base href="../assets/"><img src="logo.svg">',
            "logo.svg": "",
        }
        problems = self._problems(wrong_root)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("missing local asset", problems[0])
        wrong_directory = {
            "guide/page.html": '<base href="assets/"><img src="logo.svg">',
            "guide/logo.svg": "",
        }
        problems = self._problems(wrong_directory)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("missing local asset", problems[0])
        mounted = {
            "index.html": (
                '<link rel="canonical" href="https://example.invalid/project/">'
                '<base href="/project/assets/"><img src="logo.svg">'
            ),
            "assets/logo.svg": "",
        }
        self.assertEqual(self._problems(mounted), [])
        escaped_base = {
            "index.html": (
                '<link rel="canonical" href="https://example.invalid/project/">'
                '<base href="/outside/"><img src="logo.svg">'
            ),
            "assets/logo.svg": "",
        }
        problems = self._problems(escaped_base)
        self.assertTrue(any("escapes the site mount" in problem for problem in problems), problems)
        no_trailing_slash = {
            "index.html": (
                '<link rel="canonical" href="https://example.invalid/project/">'
                '<base href="/project"><img src="assets/logo.svg">'
            ),
            "assets/logo.svg": "",
        }
        problems = self._problems(no_trailing_slash)
        self.assertTrue(any("escapes the site" in problem for problem in problems), problems)
        with_trailing_slash = {
            "index.html": (
                '<link rel="canonical" href="https://example.invalid/project/">'
                '<base href="/project/"><img src="assets/logo.svg">'
            ),
            "assets/logo.svg": "",
        }
        self.assertEqual(self._problems(with_trailing_slash), [])

    def test_dot_and_dotdot_document_bases_resolve_to_directories(self) -> None:
        dot = {
            "guide/index.html": '<base href="."><img src="logo.svg">',
            "guide/logo.svg": "",
        }
        self.assertEqual(self._problems(dot), [])
        dot_wrong = {
            "guide/index.html": '<base href="."><img src="logo.svg">',
            "logo.svg": "",
        }
        problems = self._problems(dot_wrong)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("missing local asset", problems[0])
        dotdot = {
            "guide/sub/page.html": '<base href=".."><img src="logo.svg">',
            "guide/logo.svg": "",
        }
        self.assertEqual(self._problems(dotdot), [])
        dotdot_wrong = {
            "guide/sub/page.html": '<base href=".."><img src="logo.svg">',
            "logo.svg": "",
        }
        problems = self._problems(dotdot_wrong)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("missing local asset", problems[0])
        mounted_dot = {
            "guide/index.html": (
                '<link rel="canonical" href="https://example.invalid/project/guide/">'
                '<base href="."><img src="logo.svg">'
            ),
            "guide/logo.svg": "",
        }
        self.assertEqual(self._problems(mounted_dot), [])

    def test_srcset_data_uri_with_comma_and_descriptor_is_accepted(self) -> None:
        problems = self._problems(
            {
                "index.html": (
                    '<img src="assets/logo.svg" '
                    'srcset="data:image/png;base64,AAAA 1x, assets/logo.svg 2x">'
                ),
                "assets/logo.svg": "",
            }
        )
        self.assertEqual(problems, [])
        missing = self._problems(
            {
                "index.html": (
                    '<img srcset="data:image/png;base64,AAAA 1x, assets/missing.svg 2x">'
                ),
            }
        )
        self.assertEqual(len(missing), 1, missing)
        self.assertIn("missing.svg", missing[0])

    def test_symlinked_directory_index_target_is_recontained(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            outer = pathlib.Path(raw)
            root = outer / "site"
            outside = outer / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "index.html").write_text("<p>outside</p>", encoding="utf-8")
            (root / "index.html").write_text('<iframe src="guide/"></iframe>', encoding="utf-8")
            (root / "guide").mkdir()
            try:
                os.symlink(outside / "index.html", root / "guide" / "index.html")
            except (OSError, NotImplementedError) as error:
                self.skipTest(f"symlink is unavailable: {error}")
            problems = site_assets.problems_for(root)
            self.assertTrue(any("escapes the site" in problem for problem in problems), problems)

    def test_subdirectory_site_url_from_sitemap_and_canonical(self) -> None:
        sitemap_files = {
            "index.html": (
                '<link rel="stylesheet" href="/project/assets/site.css">'
                '<img src="/project/assets/logo.svg">'
                '<img src="assets/logo.svg">'
            ),
            "guide/index.html": (
                '<img src="../assets/logo.svg">'
                '<img src="/project/assets/logo.svg">'
                '<iframe src="/project/guide/"></iframe>'
            ),
            "404.html": (
                '<link rel="stylesheet" href="/project/assets/site.css">'
                '<img src="/project/assets/logo.svg">'
            ),
            "assets/site.css": ".x { background: url(/project/assets/bg.png); }\n",
            "assets/logo.svg": "",
            "assets/bg.png": "",
            "sitemap.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>https://example.invalid/project/</loc></url>"
                "<url><loc>https://example.invalid/project/guide/</loc></url>"
                "</urlset>"
            ),
        }
        self.assertEqual(self._problems(sitemap_files), [])
        sitemap_files["index.html"] = '<img src="/assets/logo.svg">'
        problems = self._problems(sitemap_files)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("escapes the site", problems[0])
        sitemap_files["index.html"] = '<img src="/project/assets/missing.svg">'
        problems = self._problems(sitemap_files)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("missing local asset", problems[0])
        canonical_files = {
            "guide/index.html": (
                '<link rel="canonical" href="https://example.invalid/project/guide/">'
                '<img src="/project/assets/logo.svg">'
            ),
            "assets/logo.svg": "",
        }
        self.assertEqual(self._problems(canonical_files), [])
        root_canonical_files = {
            "index.html": (
                '<link rel="canonical" href="https://example.invalid/project/">'
                '<img src="/project/assets/logo.svg">'
            ),
            "assets/logo.svg": "",
        }
        self.assertEqual(self._problems(root_canonical_files), [])

    @unittest.skipUnless(
        importlib.util.find_spec("mkdocs") is not None and importlib.util.find_spec("material") is not None,
        "mkdocs with Material for MkDocs is not installed",
    )
    def test_actual_generated_mkdocs_site_with_negative_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            workspace = pathlib.Path(raw)
            docs = workspace / "docs"
            (docs / "guide").mkdir(parents=True)
            (docs / "assets").mkdir()
            (docs / "stylesheets").mkdir()
            (docs / "index.md").write_text("# Home\n\n![logo](assets/logo.svg)\n", encoding="utf-8")
            (docs / "guide" / "index.md").write_text(
                "# Guide\n\n![logo](/project/assets/logo.svg)\n", encoding="utf-8"
            )
            (docs / "assets" / "logo.svg").write_text(
                '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n', encoding="utf-8"
            )
            (docs / "assets" / "font.woff2").write_text("", encoding="utf-8")
            (docs / "stylesheets" / "extra.css").write_text(
                '@font-face { font-family: "Demo"; src: url("../assets/font.woff2"); }\n'
                '.note::after { content: "url(https://docs.example/help)"; }\n',
                encoding="utf-8",
            )
            config = workspace / "mkdocs.yml"
            config.write_text(
                "site_name: Demo\n"
                "site_url: https://example.invalid/project/\n"
                "use_directory_urls: true\n"
                "strict: true\n"
                "theme:\n"
                "  name: material\n"
                "  font: false\n"
                "extra_css:\n"
                "  - stylesheets/extra.css\n",
                encoding="utf-8",
            )
            site = workspace / "site"
            completed = subprocess.run(
                [sys.executable, "-m", "mkdocs", "build", "--strict", "-f", str(config), "-d", str(site)],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue((site / "guide" / "index.html").is_file())
            self.assertEqual(site_assets.problems_for(site), [])
            guide_page = site / "guide" / "index.html"
            guide_page.write_text(
                guide_page.read_text(encoding="utf-8")
                + '<input type=image src=https://cdn.example.com/button.png>'
                + '<img src="missing-local.svg">'
                + '<img src="../../outside.svg">',
                encoding="utf-8",
            )
            extra_css = site / "stylesheets" / "extra.css"
            extra_css.write_text(
                extra_css.read_text(encoding="utf-8")
                + '@import"https://cdn.example.com/theme.css";\n',
                encoding="utf-8",
            )
            problems = site_assets.problems_for(site)
            joined = "\n".join(problems)
            self.assertIn("cdn.example.com/button.png", joined)
            self.assertIn("cdn.example.com/theme.css", joined)
            self.assertIn("missing-local.svg", joined)
            self.assertIn("outside.svg", joined)
            self.assertIn("escapes the site", joined)
            self.assertNotIn("docs.example", joined)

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

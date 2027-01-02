#!/usr/bin/env python3
"""Prove a built MkDocs site loads no script, stylesheet, image or font from another host.

    python3 check-site-assets.py [--self-test] <site-dir>

The site is self-hosted: every loaded `<script src>`, `<link href>`, `<img src>` and CSS
`@import` or `url(...)` must resolve inside the site directory, so a compromise or an outage at a
third-party CDN cannot reach a reader. An ordinary anchor to another site, a canonical link or a
comment is prose and is allowed; only a *loaded* asset is refused.

HTML minification removes the quotes around most attributes, so the patterns accept a quoted or an
unquoted value. A vendored file may still carry the text of a CDN URL inside a JavaScript string, so
the scan reads the HTML and stylesheets that define what a page loads rather than grepping every byte
of every bundle.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile

EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//", re.I)

TAG = re.compile(r"<(script|link|img)\b([^>]*)>", re.I)
ATTRIBUTE = re.compile(
    r"""\b([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)
STYLE_BLOCK = re.compile(r"<style\b[^>]*>(.*?)</style>", re.I | re.S)
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
CSS_COMMENT = re.compile(r"/\*.*?\*/", re.S)

CSS_IMPORT = re.compile(rf"@import\s+(?:url\(\s*)?[\"']?([^\"')\s]+)", re.I)
CSS_URL = re.compile(r"url\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\s\"']+))\s*\)", re.I)

LOADED_LINK_RELS = {
    "stylesheet",
    "icon",
    "shortcut",
    "apple-touch-icon",
    "apple-touch-icon-precomposed",
    "mask-icon",
    "fluid-icon",
    "manifest",
    "preload",
    "modulepreload",
    "prefetch",
}


def _value(match: re.Match) -> str:
    for group in match.groups():
        if group is not None:
            return group
    return ""


def _attributes(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for match in ATTRIBUTE.finditer(text):
        name = match.group(1).lower()
        value = next((group for group in match.groups()[1:] if group is not None), "")
        found.setdefault(name, value)
    return found


def is_external(target: str) -> bool:
    return bool(EXTERNAL.match(target.strip()))


def _css_problems(rel: pathlib.Path | str, text: str) -> list[str]:
    problems: list[str] = []
    clean = CSS_COMMENT.sub(" ", text)
    for pattern in (CSS_IMPORT, CSS_URL):
        for match in pattern.finditer(clean):
            target = _value(match)
            if is_external(target):
                problems.append(f"{rel}: imports a font or stylesheet from {target}")
    return problems


def _link_loads(attributes: dict[str, str]) -> bool:
    rel = attributes.get("rel", "").strip().lower()
    if not rel:
        return True
    return any(token in LOADED_LINK_RELS for token in rel.split())


def problems_for(root: pathlib.Path) -> list[str]:
    problems: list[str] = []
    pages = sorted(root.glob("**/*.html"))
    if not pages:
        problems.append(f"{root}: no HTML pages to check")
    for page in pages:
        rel = page.relative_to(root)
        text = HTML_COMMENT.sub(" ", page.read_text(encoding="utf-8", errors="replace"))
        for match in TAG.finditer(text):
            tag = match.group(1).lower()
            attributes = _attributes(match.group(2))
            if tag == "script":
                target = attributes.get("src", "")
                if target and is_external(target):
                    problems.append(f"{rel}: loads a script from {target}")
            elif tag == "img":
                target = attributes.get("src", "")
                if target and is_external(target):
                    problems.append(f"{rel}: loads an image from {target}")
            elif tag == "link":
                target = attributes.get("href", "")
                if target and _link_loads(attributes) and is_external(target):
                    problems.append(f"{rel}: loads a stylesheet or link from {target}")
        for style in STYLE_BLOCK.finditer(text):
            problems.extend(_css_problems(rel, style.group(1)))
    for sheet in sorted(root.glob("**/*.css")):
        rel = sheet.relative_to(root)
        text = sheet.read_text(encoding="utf-8", errors="replace")
        problems.extend(_css_problems(rel, text))
    return list(dict.fromkeys(problems))


def self_test() -> int:
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        root = pathlib.Path(raw)
        (root / "javascripts").mkdir()
        (root / "javascripts" / "mermaid.min.js").write_text(
            "// vendored bundle names https://unpkg.com/mermaid but never loads it\n", encoding="utf-8"
        )
        (root / "assets").mkdir()
        (root / "stylesheets").mkdir()
        (root / "stylesheets" / "extra.css").write_text(
            "@font-face { src: url(../fonts/x.woff2); }\n/* url(https://cdn.example.com/old.woff2) */\n",
            encoding="utf-8",
        )
        healthy = (
            '<link rel="stylesheet" href="assets/stylesheets/main.css">'
            "<script src=javascripts/mermaid.min.js></script>"
            '<img src="assets/logo.svg" alt="">'
            '<a href="https://github.com/we-the-rebel-alliance">link</a>'
            '<link rel="canonical" href="https://example.invalid/page/">'
            "<!-- <script src=https://cdn.jsdelivr.net/old.js></script> -->"
        )
        (root / "index.html").write_text(healthy, encoding="utf-8")
        if problems_for(root):
            problems.append("a self-hosted page must pass, with external prose and unused strings allowed")
        (root / "index.html").write_text(
            "<script src=https://unpkg.com/x/dist/x.js></script>", encoding="utf-8"
        )
        if not any("unpkg.com" in problem for problem in problems_for(root)):
            problems.append("an external script must be reported, quoted or not")
        (root / "index.html").write_text(
            '<link rel=stylesheet href="//cdn.jsdelivr.net/x.css">', encoding="utf-8"
        )
        if not any("cdn.jsdelivr.net" in problem for problem in problems_for(root)):
            problems.append("an external stylesheet link must be reported")
        (root / "index.html").write_text(
            "<img src=https://cdn.example.com/logo.png>", encoding="utf-8"
        )
        if not any("cdn.example.com" in problem for problem in problems_for(root)):
            problems.append("an external image must be reported")
        (root / "index.html").write_text(healthy, encoding="utf-8")
        (root / "stylesheets" / "extra.css").write_text(
            '@import url("https://fonts.googleapis.com/css2?family=Inter");\n', encoding="utf-8"
        )
        if not any("fonts.googleapis.com" in problem for problem in problems_for(root)):
            problems.append("an external stylesheet import must be reported")
    if problems:
        for problem in problems:
            print(f"check-site-assets: self-test: {problem}", file=sys.stderr)
        return 1
    print("check-site-assets: --self-test passed")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) != 2:
        print("usage: check-site-assets.py [--self-test] <site-dir>", file=sys.stderr)
        return 2
    root = pathlib.Path(argv[1])
    if not root.is_dir():
        print(f"check-site-assets: {root} is not a directory", file=sys.stderr)
        return 2
    problems = problems_for(root)
    if problems:
        for problem in problems:
            print(f"check-site-assets: {problem}", file=sys.stderr)
        return 1
    print("check-site-assets: every loaded script, stylesheet, image and font is served from the site")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

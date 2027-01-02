#!/usr/bin/env python3
"""Prove a built MkDocs site loads no script, stylesheet, image or font from another host.

    python3 check-site-assets.py [--self-test] <site-dir>

The site is self-hosted: every loaded asset must resolve inside the site directory, so a compromise or an outage at a
third-party CDN cannot reach a reader. An ordinary anchor to another site, a canonical link or a comment is prose and
is allowed; only a *loaded* asset is refused.

HTML is parsed with the standard library `html.parser.HTMLParser`, so quoted attributes may contain `>`, character
references are decoded, `<!--` inside a `<script>` string is data rather than a comment, and every loaded asset surface
is inspected: `<script src>`, `<link href>` for loaded relations, `<img>` and `<source>` `src`/`srcset`, `<iframe src>`,
`<video>` `src`/`poster`, `<audio src>`, `<embed src>`, `<object data>`, `<track src>`, inline `style` attributes,
`<style>` blocks and CSS files with `url(...)`, `@import` and `image-set(...)`.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile
from html.parser import HTMLParser

EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//", re.I)
CSS_COMMENT = re.compile(r"/\*.*?\*/", re.S)
CSS_IMPORT = re.compile(
    r"""@import\s+(?:url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"'\s]+))\s*\)|"([^"]*)"|'([^']*)')""",
    re.I,
)
CSS_URL = re.compile(r"""url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"'\s]+))\s*\)""", re.I)
CSS_IMAGE_SET = re.compile(r"(?:-webkit-)?image-set\s*\(", re.I)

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


def is_external(target: str) -> bool:
    return bool(EXTERNAL.match(target.strip()))


def _balanced_css_body(text: str, open_paren: int) -> str:
    """Return the text inside the parenthesis at ``open_paren``, respecting quotes and nesting."""
    depth = 0
    quote: str | None = None
    index = open_paren
    while index < len(text):
        ch = text[index]
        if quote:
            if ch == "\\" and index + 1 < len(text):
                index += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : index]
        index += 1
    return text[open_paren + 1 :]


def _quoted_css_strings(text: str) -> list[str]:
    strings: list[str] = []
    index = 0
    while index < len(text):
        ch = text[index]
        if ch in ("'", '"'):
            quote = ch
            index += 1
            chars: list[str] = []
            while index < len(text):
                current = text[index]
                if current == "\\" and index + 1 < len(text):
                    chars.append(text[index + 1])
                    index += 2
                    continue
                if current == quote:
                    break
                chars.append(current)
                index += 1
            strings.append("".join(chars))
        index += 1
    return strings


def _css_targets(text: str) -> list[str]:
    targets: list[str] = []
    clean = CSS_COMMENT.sub(" ", text)
    for match in CSS_IMPORT.finditer(clean):
        targets.append(_value(match))
    for match in CSS_URL.finditer(clean):
        targets.append(_value(match))
    for match in CSS_IMAGE_SET.finditer(clean):
        body = _balanced_css_body(clean, match.end() - 1)
        for url_match in CSS_URL.finditer(body):
            targets.append(_value(url_match))
        for string in _quoted_css_strings(body):
            targets.append(string)
    return targets


def _css_problems(rel: pathlib.Path | str, text: str) -> list[str]:
    problems: list[str] = []
    for target in _css_targets(text):
        if is_external(target):
            problems.append(f"{rel}: imports a font or stylesheet from {target.strip()}")
    return problems


def _srcset_urls(value: str) -> list[str]:
    urls: list[str] = []
    for candidate in value.split(","):
        parts = candidate.strip().split()
        if parts:
            urls.append(parts[0])
    return urls


def _link_loads(attributes: dict[str, list[str]]) -> bool:
    rels = " ".join(attributes.get("rel", [])).strip().lower()
    if not rels:
        return True
    return any(token in LOADED_LINK_RELS for token in rels.split())


class _AssetHTMLParser(HTMLParser):
    def __init__(self, rel: pathlib.Path | str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel = rel
        self.problems: list[str] = []
        self._style_buffer: list[str] | None = None

    def _asset(self, target: str, message: str) -> None:
        target = target.strip()
        if target and is_external(target):
            self.problems.append(f"{self.rel}: {message} {target}")

    def _srcset(self, value: str, message: str) -> None:
        for url in _srcset_urls(value):
            self._asset(url, message)

    def _inline_css(self, text: str) -> None:
        self.problems.extend(_css_problems(self.rel, text))

    def _attributes(self, attrs: list[tuple[str, str | None]]) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for name, value in attrs:
            if not name:
                continue
            found.setdefault(name.lower(), []).append(value or "")
        return found

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attributes = self._attributes(attrs)
        for style in attributes.get("style", []):
            self._inline_css(style)
        if tag == "style":
            self._style_buffer = []
            return
        for src in attributes.get("src", []):
            if tag == "script":
                self._asset(src, "loads a script from")
            elif tag == "img":
                self._asset(src, "loads an image from")
            elif tag in ("source", "video", "audio", "track"):
                self._asset(src, "loads media from")
            elif tag == "iframe":
                self._asset(src, "loads a frame from")
            elif tag in ("embed", "object"):
                self._asset(src, "loads an embedded object from")
        for srcset in attributes.get("srcset", []):
            if tag == "img":
                self._srcset(srcset, "loads an image from")
            elif tag == "source":
                self._srcset(srcset, "loads media from")
        if tag == "base":
            for href in attributes.get("href", []):
                self._asset(href, "sets the document base URL to")
        if tag == "link":
            if _link_loads(attributes):
                for href in attributes.get("href", []):
                    self._asset(href, "loads a stylesheet or link from")
            for srcset in attributes.get("imagesrcset", []):
                self._srcset(srcset, "loads an image from")
        if tag == "video":
            for poster in attributes.get("poster", []):
                self._asset(poster, "loads an image from")
        if tag == "object":
            for data in attributes.get("data", []):
                self._asset(data, "loads an embedded object from")
        if tag == "image":
            for key in ("href", "xlink:href"):
                for target in attributes.get(key, []):
                    self._asset(target, "loads an image from")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "style" and self._style_buffer is not None:
            self._inline_css("".join(self._style_buffer))
            self._style_buffer = None

    def handle_data(self, data: str) -> None:
        if self._style_buffer is not None:
            self._style_buffer.append(data)

    def close(self) -> None:
        super().close()
        if self._style_buffer is not None:
            self._inline_css("".join(self._style_buffer))
            self._style_buffer = None


def problems_for(root: pathlib.Path) -> list[str]:
    problems: list[str] = []
    pages = sorted(root.glob("**/*.html"))
    if not pages:
        problems.append(f"{root}: no HTML pages to check")
    for page in pages:
        rel = page.relative_to(root)
        parser = _AssetHTMLParser(rel)
        parser.feed(page.read_text(encoding="utf-8", errors="replace"))
        parser.close()
        problems.extend(parser.problems)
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
            "<script>var opener = '<!-- not a comment';</script>"
            '<img src="assets/logo.svg" alt="a -> b">'
            '<img src="assets/logo.svg" srcset="assets/logo.svg 1x, assets/logo-2x.svg 2x">'
            '<div style="background: url(assets/bg.png)"></div>'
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
        (root / "index.html").write_text(
            "<img alt='a -> b' srcset='assets/ok.png 1x, https://cdn.example.com/2x.png 2x'>", encoding="utf-8"
        )
        if not any("cdn.example.com" in problem for problem in problems_for(root)):
            problems.append("an external image in srcset must be reported")
        (root / "index.html").write_text(
            '<div style="background:url(//cdn.example.com/bg.png)"></div>', encoding="utf-8"
        )
        if not any("cdn.example.com" in problem for problem in problems_for(root)):
            problems.append("an external url in an inline style must be reported")
        (root / "index.html").write_text(
            '<script src="https:&#47;&#47;cdn.example.com/ent.js"></script>', encoding="utf-8"
        )
        if not any("cdn.example.com" in problem for problem in problems_for(root)):
            problems.append("an entity-encoded external url must be reported")
        (root / "index.html").write_text(
            '<script>var marker = "<!--";</script><script src="https://cdn.example.com/after.js"></script>',
            encoding="utf-8",
        )
        if not any("cdn.example.com" in problem for problem in problems_for(root)):
            problems.append("a comment opener in a script string must not hide a later script")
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

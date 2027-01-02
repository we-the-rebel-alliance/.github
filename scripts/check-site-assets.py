#!/usr/bin/env python3
"""Prove a built MkDocs site loads every script, stylesheet, image and font from itself.

    python3 check-site-assets.py [--self-test] <site-dir>

The site is self-hosted: every loaded asset must resolve to an existing file inside the site directory, so a compromise
or an outage at a third-party CDN cannot reach a reader. An ordinary anchor to another site, a canonical link or a
comment is prose and is allowed; only a *loaded* asset is refused. A local URL that is missing, escapes the site
directory or resolves outside the site's subdirectory mount point is also refused.

HTML is parsed with the standard library `html.parser.HTMLParser`, so quoted attributes may contain `>`, character
references are decoded, `<!--` inside a `<script>` string is data rather than a comment, and every loaded asset surface
is inspected: `<script src>`, `<link href>` for loaded relations, `<img>` and `<source>` `src`/`srcset`, `<input
type=image>`, `<iframe src>`, `<video>` `src`/`poster`, `<audio src>`, `<embed src>`, `<object data>`, `<track src>`,
inline `style` attributes, `<style>` blocks and CSS files with `url(...)`, `@import` and `image-set(...)`.

CSS is tokenised with strings and comments respected, so `content: "url(https://example.invalid/help)"` is text rather
than a loaded URL, while `@import"https://cdn.example/theme.css"` without whitespace is still an import.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile
import urllib.parse
import xml.etree.ElementTree as ElementTree
from collections import Counter
from html.parser import HTMLParser

EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//", re.I)
SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*):", re.I)
IGNORED_SCHEMES = {"data", "blob", "about", "mailto", "tel", "javascript"}
IMAGE_SET_FUNCTIONS = {"image-set", "-webkit-image-set"}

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


def is_external(target: str) -> bool:
    return bool(EXTERNAL.match(target.strip()))


def _css_escape(text: str, index: int) -> tuple[str, int]:
    """Decode the CSS escape starting at the backslash at ``index``."""
    index += 1
    if index >= len(text):
        return "", index
    if text[index] in "\r\n\f":
        if text[index] == "\r" and index + 1 < len(text) and text[index + 1] == "\n":
            return "", index + 2
        return "", index + 1
    if text[index] in "0123456789abcdefABCDEF":
        start = index
        while index < len(text) and index - start < 6 and text[index] in "0123456789abcdefABCDEF":
            index += 1
        codepoint = int(text[start:index], 16)
        if index < len(text) and text[index] in " \t\r\n\f":
            if text[index] == "\r" and index + 1 < len(text) and text[index + 1] == "\n":
                index += 2
            else:
                index += 1
        if codepoint == 0 or codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
            return "\ufffd", index
        return chr(codepoint), index
    return text[index], index + 1


def _css_string(text: str, index: int) -> tuple[str, int]:
    quote = text[index]
    index += 1
    chars: list[str] = []
    while index < len(text):
        char = text[index]
        if char == "\\":
            decoded, index = _css_escape(text, index)
            chars.append(decoded)
            continue
        if char == quote:
            return "".join(chars), index + 1
        chars.append(char)
        index += 1
    return "".join(chars), index


def _css_ident(text: str, index: int) -> tuple[str, int]:
    chars: list[str] = []
    while index < len(text):
        char = text[index]
        if char == "\\":
            decoded, index = _css_escape(text, index)
            chars.append(decoded)
            continue
        if char.isalnum() or char in "_-" or ord(char) >= 128:
            chars.append(char)
            index += 1
            continue
        break
    return "".join(chars), index


def _skip_css_space_and_comments(text: str, index: int) -> int:
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = len(text) if end < 0 else end + 2
            continue
        break
    return index


def _css_url(text: str, open_paren: int) -> tuple[str, int]:
    """Read a ``url(...)`` token whose opening parenthesis is at ``open_paren``."""
    index = _skip_css_space_and_comments(text, open_paren + 1)
    if index < len(text) and text[index] in "'\"":
        value, index = _css_string(text, index)
        index = _skip_css_space_and_comments(text, index)
        if index < len(text) and text[index] == ")":
            index += 1
        return value, index
    chars: list[str] = []
    while index < len(text):
        char = text[index]
        if char == ")":
            return "".join(chars).strip(), index + 1
        if char == "\\":
            decoded, index = _css_escape(text, index)
            chars.append(decoded)
            continue
        chars.append(char)
        index += 1
    return "".join(chars).strip(), index


def _css_balanced(text: str, open_paren: int) -> tuple[str, int]:
    """Return the body inside the parenthesis at ``open_paren`` and the index after its close."""
    depth = 0
    index = open_paren
    while index < len(text):
        char = text[index]
        if char in "'\"":
            _, index = _css_string(text, index)
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = len(text) if end < 0 else end + 2
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : index], index + 1
        index += 1
    return text[open_paren + 1 :], index


def _css_image_set_targets(body: str) -> list[str]:
    targets: list[str] = []
    depth = 0
    index = 0
    while index < len(body):
        char = body[index]
        if char.isspace() or char == ",":
            index += 1
            continue
        if body.startswith("/*", index):
            end = body.find("*/", index + 2)
            index = len(body) if end < 0 else end + 2
            continue
        if char in "'\"":
            value, index = _css_string(body, index)
            if depth == 0:
                targets.append(value)
            continue
        if char == "(":
            depth += 1
            index += 1
            continue
        if char == ")":
            depth = max(0, depth - 1)
            index += 1
            continue
        if char.isalpha() or char in "_-\\" or ord(char) >= 128:
            name, next_index = _css_ident(body, index)
            if next_index < len(body) and body[next_index] == "(":
                lowered = name.lower()
                if lowered == "url":
                    value, index = _css_url(body, next_index)
                    targets.append(value)
                    continue
                if lowered in IMAGE_SET_FUNCTIONS:
                    nested, index = _css_balanced(body, next_index)
                    targets.extend(_css_image_set_targets(nested))
                    continue
            index = next_index
            continue
        index += 1
    return targets


def _css_targets(text: str) -> list[str]:
    targets: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = len(text) if end < 0 else end + 2
            continue
        if char in "'\"":
            _, index = _css_string(text, index)
            continue
        if char == "@":
            name, next_index = _css_ident(text, index + 1)
            if name.lower() == "import":
                candidate = _skip_css_space_and_comments(text, next_index)
                if candidate < len(text) and text[candidate] in "'\"":
                    value, index = _css_string(text, candidate)
                    targets.append(value)
                    continue
                if candidate < len(text) and (text[candidate].isalpha() or text[candidate] in "_-\\"):
                    function, after_name = _css_ident(text, candidate)
                    if function.lower() == "url" and after_name < len(text) and text[after_name] == "(":
                        value, index = _css_url(text, after_name)
                        targets.append(value)
                        continue
                index = next_index
                continue
            index = next_index
            continue
        if char.isalpha() or char in "_-\\" or ord(char) >= 128:
            name, next_index = _css_ident(text, index)
            if next_index < len(text) and text[next_index] == "(":
                lowered = name.lower()
                if lowered == "url":
                    value, index = _css_url(text, next_index)
                    targets.append(value)
                    continue
                if lowered in IMAGE_SET_FUNCTIONS:
                    body, index = _css_balanced(text, next_index)
                    targets.extend(_css_image_set_targets(body))
                    continue
            index = next_index
            continue
        index += 1
    return targets


def _local_url_path(value: str, parent: str | None = None) -> str:
    """Keep URL resolution separate from decoding a path for the file system."""
    if "\\" in value or re.search(r"%(?:2f|5c)", value, re.I):
        raise ValueError("ambiguous path separator")
    if any("%" in part and urllib.parse.unquote(part) in (".", "..") for part in value.split("/")):
        raise ValueError("encoded dot segment")
    if parent is not None:
        joined = urllib.parse.urlsplit(urllib.parse.urljoin("https://site.invalid" + parent, value))
        if joined.scheme != "https" or joined.netloc != "site.invalid":
            raise ValueError("document origin changed")
        # A document base is still a URL. Decode only on the final file lookup.
        return joined.path
    return urllib.parse.unquote(value, errors="strict")


class _Site:
    def __init__(self, root: pathlib.Path, base: str) -> None:
        self.root = root
        self.base = base.strip("/")

    def resolve_base_href(self, rel: pathlib.Path, href: str) -> tuple[str | None, str | None]:
        raw = href.strip()
        if is_external(raw):
            return None, f"sets the document base URL to {raw}"
        scheme_match = SCHEME.match(raw)
        if scheme_match and scheme_match.group(1).lower() not in ("http", "https"):
            return None, f"sets the document base URL to {raw} (not a local URL)"
        try:
            parsed = urllib.parse.urlsplit(raw)
            if parsed.scheme or parsed.netloc:
                raise ValueError("non-local base")
            path_part = parsed.path
        except ValueError:
            return None, f"sets the document base URL to {raw} (malformed local URL)"
        prefix = "/" + self.base if self.base else ""
        document_path = f"{prefix}/{rel.as_posix()}"
        if path_part:
            try:
                resolved_path = _local_url_path(path_part, document_path)
            except ValueError:
                return None, f"sets the document base URL to {raw} (malformed local URL)"
            if not resolved_path.startswith("/"):
                return None, f"sets the document base URL to {raw} (malformed local URL)"
        else:
            resolved_path = document_path
        if self.base and resolved_path != prefix and not resolved_path.startswith(prefix + "/"):
            return None, f"sets the document base URL to {raw} (local document base escapes the site mount)"
        return resolved_path, None

    def asset_problems(
        self,
        rel: pathlib.Path,
        target: str,
        message: str,
        base_url_path: str | None = None,
    ) -> list[str]:
        raw = target.strip()
        if not raw:
            return []
        if is_external(raw):
            return [f"{rel}: {message} {raw}"]
        if raw.startswith("#"):
            return []
        scheme_match = SCHEME.match(raw)
        if scheme_match and scheme_match.group(1).lower() in IGNORED_SCHEMES:
            return []
        if scheme_match:
            return [f"{rel}: {message} {raw} (not a local asset)"]
        path_part = re.split(r"[?#]", raw, maxsplit=1)[0]
        if not path_part:
            return []
        try:
            if base_url_path is None:
                path_part = _local_url_path(path_part)
        except ValueError:
            return [f"{rel}: {message} {raw} (ambiguous local asset path may indicate a URL that escapes the site)"]
        if base_url_path is not None:
            try:
                resolved_path = _local_url_path(_local_url_path(path_part, base_url_path))
            except ValueError:
                return [f"{rel}: {message} {raw} (malformed local asset URL)"]
            if self.base:
                prefix = "/" + self.base
                if resolved_path == prefix:
                    path_part = ""
                elif resolved_path.startswith(prefix + "/"):
                    path_part = resolved_path[len(prefix) + 1 :]
                else:
                    return [f"{rel}: {message} {raw} (local asset escapes the site)"]
            else:
                if not resolved_path.startswith("/"):
                    return [f"{rel}: {message} {raw} (local asset escapes the site)"]
                path_part = resolved_path[1:]
            stack = []
        else:
            before = rel.parent if rel.parent != pathlib.Path(".") else pathlib.Path()
            stack = list(before.parts)
            if path_part.startswith("/"):
                if self.base:
                    prefix = "/" + self.base
                    if path_part == prefix or path_part == prefix + "/":
                        path_part = ""
                    elif path_part.startswith(prefix + "/"):
                        path_part = path_part[len(prefix) + 1 :]
                    else:
                        return [f"{rel}: {message} {raw} (local asset escapes the site)"]
                else:
                    path_part = path_part[1:]
                stack = []
        trailing_slash = path_part.endswith("/")
        for segment in path_part.split("/"):
            if segment in ("", "."):
                continue
            if segment == "..":
                if not stack:
                    return [f"{rel}: {message} {raw} (local asset escapes the site)"]
                stack.pop()
                continue
            stack.append(segment)
        candidate = self.root.joinpath(*stack)
        try:
            resolved = candidate.resolve(strict=False)
            resolved.relative_to(self.root)
            if resolved.is_dir():
                resolved = (resolved / "index.html").resolve(strict=False)
                resolved.relative_to(self.root)
            elif trailing_slash:
                return [f"{rel}: {message} {raw} (missing local asset)"]
        except (OSError, ValueError, RuntimeError):
            return [f"{rel}: {message} {raw} (local asset escapes the site)"]
        try:
            exists = resolved.is_file()
        except (OSError, ValueError):
            exists = False
        if exists:
            return []
        return [f"{rel}: {message} {raw} (missing local asset)"]


def _css_problems(
    rel: pathlib.Path | str,
    text: str,
    site: _Site | None = None,
    base_url_path: str | None = None,
) -> list[str]:
    rel_path = pathlib.Path(rel)
    problems: list[str] = []
    for target in _css_targets(text):
        if site is None:
            if is_external(target):
                problems.append(f"{rel_path}: imports a font or stylesheet from {target.strip()}")
            continue
        problems.extend(
            site.asset_problems(
                rel_path,
                target,
                "imports a font or stylesheet from",
                base_url_path=base_url_path,
            )
        )
    return problems


def _srcset_urls(value: str) -> list[str]:
    urls: list[str] = []
    index = 0
    length = len(value)
    while index < length:
        while index < length and (value[index].isspace() or value[index] == ","):
            index += 1
        if index >= length:
            break
        start = index
        while index < length and not value[index].isspace():
            index += 1
        token = value[start:index]
        trailing_commas = len(token) - len(token.rstrip(","))
        if trailing_commas:
            token = token.rstrip(",")
        if token:
            urls.append(token)
        if trailing_commas:
            continue
        while index < length and value[index] != ",":
            index += 1
        if index < length and value[index] == ",":
            index += 1
    return urls


def _link_loads(attributes: dict[str, list[str]]) -> bool:
    rels = " ".join(attributes.get("rel", [])).strip().lower()
    if not rels:
        return True
    return any(token in LOADED_LINK_RELS for token in rels.split())


class _BaseParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "base":
            return
        for name, value in attrs:
            if name and name.lower() == "href":
                self.hrefs.append(value or "")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


class _AssetHTMLParser(HTMLParser):
    def __init__(
        self,
        rel: pathlib.Path | str,
        site: _Site,
        base_url_path: str | None = None,
    ) -> None:
        super().__init__(convert_charrefs=True)
        self.rel = pathlib.Path(rel)
        self.site = site
        self.base_url_path = base_url_path
        self.problems: list[str] = []
        self._style_buffer: list[str] | None = None

    def _asset(self, target: str, message: str) -> None:
        self.problems.extend(
            self.site.asset_problems(
                self.rel,
                target,
                message,
                base_url_path=self.base_url_path,
            )
        )

    def _srcset(self, value: str, message: str) -> None:
        for url in _srcset_urls(value):
            self._asset(url, message)

    def _inline_css(self, text: str) -> None:
        self.problems.extend(_css_problems(self.rel, text, self.site, base_url_path=self.base_url_path))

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
        input_types = {value.strip().lower() for item in attributes.get("type", []) for value in item.split()}
        for src in attributes.get("src", []):
            if tag == "script":
                self._asset(src, "loads a script from")
            elif tag == "img":
                self._asset(src, "loads an image from")
            elif tag == "input" and "image" in input_types:
                self._asset(src, "loads an image from")
            elif tag in ("source", "video", "audio", "track"):
                self._asset(src, "loads media from")
            elif tag == "iframe":
                self._asset(src, "loads a frame from")
            elif tag in ("embed", "object"):
                self._asset(src, "loads an embedded object from")
        for srcset in attributes.get("srcset", []):
            if tag in ("img", "input") and (tag == "img" or "image" in input_types):
                self._srcset(srcset, "loads an image from")
            elif tag == "source":
                self._srcset(srcset, "loads media from")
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


class _CanonicalParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.canonicals: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "link":
            return
        attributes: dict[str, str] = {}
        for name, value in attrs:
            if name:
                attributes[name.lower()] = value or ""
        rels = attributes.get("rel", "").lower().split()
        href = attributes.get("href", "").strip()
        if "canonical" in rels and href:
            self.canonicals.append(href)


def _page_route(rel: pathlib.Path) -> str | None:
    if rel.name == "404.html":
        return None
    if rel.name == "index.html":
        parent = rel.parent.as_posix()
        return "" if parent == "." else parent + "/"
    return rel.as_posix()


def _base_from_path(url_path: str, route: str) -> str | None:
    url_path = urllib.parse.unquote(url_path)
    if not url_path.startswith("/"):
        return None
    if route == "":
        if url_path.endswith("/"):
            return url_path.strip("/")
        return None
    suffix = "/" + route
    if url_path.endswith(suffix):
        return url_path[: -len(suffix)].strip("/")
    return None


def _sitemap_locations(root: pathlib.Path) -> list[str]:
    sitemap = root / "sitemap.xml"
    if not sitemap.is_file():
        return []
    try:
        tree = ElementTree.parse(sitemap)
    except (ElementTree.ParseError, OSError):
        return []
    locations: list[str] = []
    for element in tree.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag == "loc" and element.text and element.text.strip():
            locations.append(element.text.strip())
    return locations


def _detect_site_base(root: pathlib.Path, pages: list[pathlib.Path]) -> str:
    routes: list[tuple[pathlib.Path, str]] = []
    for page in pages:
        route = _page_route(page.relative_to(root))
        if route is not None:
            routes.append((page, route))
    candidates: list[str] = []
    for location in _sitemap_locations(root):
        parsed = urllib.parse.urlsplit(location)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            continue
        matches = []
        for _, route in routes:
            base = _base_from_path(parsed.path, route)
            if base is not None:
                matches.append((len(route), base))
        if matches:
            matches.sort(key=lambda item: item[0], reverse=True)
            candidates.append(matches[0][1])
    if candidates:
        return Counter(candidates).most_common(1)[0][0]
    canonical_candidates: list[str] = []
    for page, route in routes:
        parser = _CanonicalParser()
        try:
            parser.feed(page.read_text(encoding="utf-8", errors="replace"))
            parser.close()
        except OSError:
            continue
        for href in parser.canonicals:
            parsed = urllib.parse.urlsplit(href)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                continue
            base = _base_from_path(parsed.path, route)
            if base is not None:
                canonical_candidates.append(base)
    if canonical_candidates:
        return Counter(canonical_candidates).most_common(1)[0][0]
    return ""


def problems_for(root: pathlib.Path) -> list[str]:
    root = root.resolve()
    problems: list[str] = []
    pages = sorted(root.glob("**/*.html"))
    if not pages:
        problems.append(f"{root}: no HTML pages to check")
    site = _Site(root, _detect_site_base(root, pages))
    for page in pages:
        rel = page.relative_to(root)
        text = page.read_text(encoding="utf-8", errors="replace")
        base_parser = _BaseParser()
        base_parser.feed(text)
        base_parser.close()
        base_url_path: str | None = None
        for position, href in enumerate(base_parser.hrefs):
            stripped_href = href.strip()
            if is_external(stripped_href) or SCHEME.match(stripped_href):
                problems.append(f"{rel}: sets the document base URL to {stripped_href}")
                continue
            if position == 0:
                resolved_base, error = site.resolve_base_href(rel, href)
                if error is not None:
                    problems.append(f"{rel}: {error}")
                else:
                    base_url_path = resolved_base
        parser = _AssetHTMLParser(rel, site, base_url_path=base_url_path)
        parser.feed(text)
        parser.close()
        problems.extend(parser.problems)
    for sheet in sorted(root.glob("**/*.css")):
        rel = sheet.relative_to(root)
        text = sheet.read_text(encoding="utf-8", errors="replace")
        problems.extend(_css_problems(rel, text, site))
    return list(dict.fromkeys(problems))


def self_test() -> int:
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        root = pathlib.Path(raw)
        (root / "javascripts").mkdir()
        (root / "javascripts" / "mermaid.min.js").write_text(
            "// vendored bundle names https://unpkg.com/mermaid but never loads it\n", encoding="utf-8"
        )
        (root / "assets" / "stylesheets").mkdir(parents=True)
        (root / "assets" / "stylesheets" / "main.css").write_text("body { margin: 0; }\n", encoding="utf-8")
        for relative in ("assets/logo.svg", "assets/logo-2x.svg", "assets/bg.png"):
            (root / relative).write_text("", encoding="utf-8")
        (root / "fonts").mkdir()
        (root / "fonts" / "x.woff2").write_text("", encoding="utf-8")
        (root / "stylesheets").mkdir()
        (root / "stylesheets" / "extra.css").write_text(
            "@font-face { src: url(../fonts/x.woff2); }\n/* url(https://cdn.example.com/old.woff2) */\n"
            '.note::after { content: "url(https://docs.example/help)"; }\n',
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
            "<input type=image src=https://cdn.example.com/button.png>", encoding="utf-8"
        )
        if not any("cdn.example.com" in problem for problem in problems_for(root)):
            problems.append("an external input image must be reported")
        (root / "index.html").write_text(
            "<img alt='a -> b' srcset='assets/logo.svg 1x, https://cdn.example.com/2x.png 2x'>", encoding="utf-8"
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
        (root / "index.html").write_text(
            '<script src="javascripts/missing.js"></script>', encoding="utf-8"
        )
        if not any("missing local asset" in problem for problem in problems_for(root)):
            problems.append("a missing local asset must be reported")
        (root / "index.html").write_text(
            '<img src="../outside.png">', encoding="utf-8"
        )
        if not any("escapes the site" in problem for problem in problems_for(root)):
            problems.append("a local asset outside the site must be reported")
        (root / "index.html").write_text(healthy, encoding="utf-8")
        (root / "stylesheets" / "extra.css").write_text(
            '@import url("https://fonts.googleapis.com/css2?family=Inter");\n', encoding="utf-8"
        )
        if not any("fonts.googleapis.com" in problem for problem in problems_for(root)):
            problems.append("an external stylesheet import must be reported")
        (root / "stylesheets" / "extra.css").write_text(
            '@import"https://cdn.example/theme.css";\n', encoding="utf-8"
        )
        if not any("cdn.example" in problem for problem in problems_for(root)):
            problems.append("an external import without whitespace must be reported")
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

#!/usr/bin/env python3
"""Prove a built MkDocs site publishes a valid llms.txt and its local links resolve.

    python3 check-llms.py [--self-test] <site-dir>

The built site must contain a non-empty regular file at ``llms.txt``. Every local Markdown link
in it is resolved against the published site: files, directory indexes, root-relative and
relative paths, queries, percent encoding, anchors in HTML pages and containment inside the site
root, including symlinks. External http/https and mailto links, including links to repository
files on GitHub, are permitted and never fetched.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import os
import pathlib
import re
import stat
import string
import sys
import tempfile
import xml.etree.ElementTree as ElementTree
from collections import Counter
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

ALLOWED_EXTERNAL_SCHEMES = {"http", "https", "mailto", "tel"}
HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::\d+)?$"
)
REFERENCE_DEFINITION = re.compile(
    r"^ {0,3}\[([^\]\n]+)\]:[ \t]*(?:<([^>\n]*)>|([^\s]+))"
)
MARKDOWN_HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$", re.M)


def _unescape_markdown(value: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(value):
        ch = value[index]
        if ch == "\\" and index + 1 < len(value) and value[index + 1] in string.punctuation:
            out.append(value[index + 1])
            index += 2
            continue
        out.append(ch)
        index += 1
    return "".join(out)


def _mask_range(chars: list[str], start: int, end: int) -> None:
    for index in range(start, end):
        if chars[index] not in "\r\n":
            chars[index] = " "


def _visible_markdown(text: str) -> str:
    """Return text with fenced code, inline code and HTML comments blanked out."""
    chars = list(text)
    fence_char: str | None = None
    fence_length = 0
    offset = 0
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        if fence_char is not None:
            closing = re.match(
                r"^ {0,3}" + re.escape(fence_char) + "{" + str(fence_length) + r",}\s*$",
                body,
            )
            _mask_range(chars, offset, offset + len(line))
            if closing:
                fence_char = None
                fence_length = 0
        else:
            opening = re.match(r"^ {0,3}(`{3,}|~{3,})", body)
            if opening:
                run = opening.group(1)
                fence_char = run[0]
                fence_length = len(run)
                _mask_range(chars, offset, offset + len(line))
        offset += len(line)

    index = 0
    length = len(chars)
    while index < length:
        ch = chars[index]
        if ch == "\\" and index + 1 < length and chars[index + 1] in string.punctuation:
            index += 2
            continue
        if ch == "`":
            run_end = index
            while run_end < length and chars[run_end] == "`":
                run_end += 1
            run_length = run_end - index
            cursor = run_end
            close = -1
            while cursor < length:
                if chars[cursor] == "`":
                    close_end = cursor
                    while close_end < length and chars[close_end] == "`":
                        close_end += 1
                    if close_end - cursor == run_length:
                        close = close_end
                        break
                    cursor = close_end
                else:
                    cursor += 1
            if close != -1:
                _mask_range(chars, index, close)
                index = close
            else:
                index = run_end
            continue
        if chars[index : index + 4] == list("<!--"):
            cursor = index + 4
            close = -1
            while cursor + 2 < length:
                if chars[cursor : cursor + 3] == list("-->"):
                    close = cursor + 3
                    break
                cursor += 1
            if close == -1:
                close = length
            _mask_range(chars, index, close)
            index = close
            continue
        index += 1
    return "".join(chars)


def _matching_bracket(text: str, open_index: int) -> int:
    depth = 0
    index = open_index
    length = len(text)
    while index < length:
        ch = text[index]
        if ch == "\\" and index + 1 < length and text[index + 1] in string.punctuation:
            index += 2
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def _parse_destination(text: str, open_paren: int) -> tuple[str, int] | None:
    """Parse an inline link destination and optional title starting at ``(``."""
    length = len(text)
    index = open_paren + 1
    while index < length and text[index] in " \t\r\n":
        index += 1
    if index < length and text[index] == "<":
        index += 1
        out: list[str] = []
        while index < length:
            ch = text[index]
            if ch == "\\" and index + 1 < length and text[index + 1] in string.punctuation:
                out.append(text[index + 1])
                index += 2
                continue
            if ch == ">":
                index += 1
                break
            if ch in "\r\n":
                return None
            out.append(ch)
            index += 1
        else:
            return None
        destination = "".join(out)
    else:
        out = []
        depth = 0
        while index < length:
            ch = text[index]
            if ch == "\\" and index + 1 < length and text[index + 1] in string.punctuation:
                out.append(text[index + 1])
                index += 2
                continue
            if ch == "(":
                depth += 1
                out.append(ch)
                index += 1
                continue
            if ch == ")":
                if depth == 0:
                    return "".join(out), index + 1
                depth -= 1
                out.append(ch)
                index += 1
                continue
            if ch in " \t\r\n":
                break
            out.append(ch)
            index += 1
        if index >= length or depth != 0:
            return None
        destination = "".join(out)

    while index < length and text[index] in " \t\r\n":
        index += 1
    if index < length and text[index] == ")":
        return destination, index + 1

    if index < length and text[index] in "\"'(":
        opener = text[index]
        closer = ")" if opener == "(" else opener
        index += 1
        while index < length:
            ch = text[index]
            if ch == "\\" and index + 1 < length and text[index + 1] in string.punctuation:
                index += 2
                continue
            if ch == closer:
                index += 1
                break
            if opener == "(" and ch == "(":
                return None
            index += 1
        else:
            return None
        while index < length and text[index] in " \t\r\n":
            index += 1
        if index < length and text[index] == ")":
            return destination, index + 1
    return None


def link_targets(text: str) -> list[tuple[int, str]]:
    """Return the (line number, destination) of every Markdown link in ``text``."""
    visible = _visible_markdown(text)
    references: dict[str, str] = {}
    for line in visible.splitlines():
        match = REFERENCE_DEFINITION.match(line)
        if match:
            label, angle, bare = match.groups()
            target = angle if angle is not None else bare
            if target is not None:
                references[_normalise_label(_unescape_markdown(label))] = _unescape_markdown(target)

    links: list[tuple[int, str]] = []
    index = 0
    line_number = 1
    length = len(visible)

    def advance(to: int) -> None:
        nonlocal index, line_number
        line_number += visible[index:to].count("\n")
        index = to

    while index < length:
        ch = visible[index]
        if ch in "\r\n":
            advance(index + 1)
            continue
        if ch == "\\" and index + 1 < length and visible[index + 1] in string.punctuation:
            advance(index + 2)
            continue
        if ch == "!" and index + 1 < length and visible[index + 1] == "[":
            close = _matching_bracket(visible, index + 1)
            if close == -1:
                advance(index + 2)
                continue
            after = close + 1
            if after < length and visible[after] == "(":
                parsed = _parse_destination(visible, after)
                if parsed is not None:
                    advance(parsed[1])
                    continue
            if after < length and visible[after] == "[":
                close_reference = _matching_bracket(visible, after)
                if close_reference != -1:
                    advance(close_reference + 1)
                    continue
            advance(close + 1)
            continue
        if ch == "[":
            close = _matching_bracket(visible, index)
            if close == -1:
                advance(index + 1)
                continue
            label = visible[index + 1 : close]
            after = close + 1
            if after < length and visible[after] == "(":
                parsed = _parse_destination(visible, after)
                if parsed is None:
                    advance(close + 1)
                    continue
                destination, end = parsed
                links.append((line_number, destination))
                advance(end)
                continue
            if after < length and visible[after] == ":":
                advance(close + 1)
                continue
            target: str | None = None
            end = close + 1
            if after < length and visible[after] == "[":
                close_reference = _matching_bracket(visible, after)
                if close_reference != -1:
                    reference = visible[after + 1 : close_reference]
                    key = _normalise_label(_unescape_markdown(reference or label))
                    if key in references:
                        target = references[key]
                    end = close_reference + 1
            else:
                key = _normalise_label(_unescape_markdown(label))
                if key in references:
                    target = references[key]
            if target is not None:
                links.append((line_number, target))
            advance(end)
            continue
        advance(index + 1)
    return links


def _normalise_label(label: str) -> str:
    return " ".join(label.split()).casefold()


def _markdown_anchors(text: str) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    for match in MARKDOWN_HEADING.finditer(_visible_markdown(text)):
        heading = match.group(1)
        heading = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", heading)
        heading = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
        heading = heading.replace("`", "")
        heading = re.sub(r"<[^>]+>", "", heading)
        heading = re.sub(r"[*_~]", "", heading)
        slug = re.sub(r"[^\w\s-]", "", heading.lower())
        slug = re.sub(r"[-\s]+", "-", slug).strip("-")
        if not slug:
            continue
        count = counts.get(slug, 0)
        counts[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
    return anchors


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name and name.lower() in ("id", "name") and value:
                self.anchors.add(value)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def _html_anchors(page: pathlib.Path) -> set[str]:
    parser = _AnchorParser()
    parser.feed(page.read_text(encoding="utf-8", errors="replace"))
    parser.close()
    return parser.anchors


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

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def _page_route(rel: pathlib.Path) -> str | None:
    if rel.name == "404.html":
        return None
    if rel.name == "index.html":
        parent = rel.parent.as_posix()
        return "" if parent == "." else parent + "/"
    return rel.as_posix()


def _base_from_path(url_path: str, route: str) -> str | None:
    url_path = unquote(url_path)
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


def _detect_site_base(root: pathlib.Path) -> str:
    pages = sorted(root.glob("**/*.html"))
    routes: list[tuple[pathlib.Path, str]] = []
    for page in pages:
        try:
            route = _page_route(page.relative_to(root))
        except ValueError:
            continue
        if route is not None:
            routes.append((page, route))
    candidates: list[str] = []
    for location in _sitemap_locations(root):
        parsed = urlsplit(location)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            continue
        matches: list[tuple[int, str]] = []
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
            parsed = urlsplit(href)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                continue
            base = _base_from_path(parsed.path, route)
            if base is not None:
                canonical_candidates.append(base)
    if canonical_candidates:
        return Counter(canonical_candidates).most_common(1)[0][0]
    return ""


def _is_contained(root: pathlib.Path, candidate: pathlib.Path) -> bool:
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return False
    try:
        return os.path.commonpath((str(root), str(resolved))) == str(root)
    except ValueError:
        return False


def _regular_file(path: pathlib.Path) -> bool:
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except OSError:
        return False


def _classify_target(target: str) -> tuple[str, str]:
    """Return ("external"|"local"|"problem", detail)."""
    stripped = target.strip()
    if stripped.startswith("//"):
        try:
            parts = urlsplit(stripped)
        except ValueError:
            return "problem", f"link '{target}' is not a valid URL"
        if parts.netloc:
            if HOST_RE.match(parts.netloc):
                return "external", ""
            return "problem", f"link '{target}' has an invalid external host"
        return "local", ""
    try:
        parts = urlsplit(stripped)
    except ValueError:
        return "problem", f"link '{target}' is not a valid URL"
    scheme = parts.scheme.lower()
    if scheme:
        if scheme in ALLOWED_EXTERNAL_SCHEMES:
            return "external", ""
        return "problem", f"link '{target}' uses unsupported scheme '{scheme}'"
    return "local", ""


def _resolve_local(
    root: pathlib.Path, target: str, base: str = ""
) -> tuple[pathlib.Path | None, str]:
    """Resolve a local target to a published file or return a problem message."""
    try:
        parts = urlsplit(target)
    except ValueError:
        return None, f"link '{target}' is not a valid URL"
    raw_path = parts.path
    if "\x00" in raw_path or "%00" in raw_path.lower():
        return None, f"link '{target}' contains a NUL byte"
    decoded_path = unquote(raw_path)
    if "\x00" in decoded_path:
        return None, f"link '{target}' contains a NUL byte"
    decoded_path = decoded_path.replace("\\", "/")
    if decoded_path.startswith("/") and base:
        prefix = "/" + base.strip("/")
        if decoded_path == prefix or decoded_path == prefix + "/":
            decoded_path = "/"
        elif decoded_path.startswith(prefix + "/"):
            decoded_path = "/" + decoded_path[len(prefix) + 1 :]
        else:
            return None, f"link '{target}' resolves outside the site mount '{prefix}'"

    if decoded_path == "":
        llms = root / "llms.txt"
        if not _is_contained(root, llms):
            return None, f"link '{target}' resolves outside the site root"
        if not _regular_file(llms):
            return None, f"link '{target}' does not resolve to a regular file"
        return llms, ""

    segments: list[str] = []
    for segment in decoded_path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not segments:
                return None, f"link '{target}' escapes the site root"
            segments.pop()
            continue
        segments.append(segment)

    trailing_slash = decoded_path.endswith("/")
    if not segments:
        candidate = root / "index.html"
        if not _is_contained(root, candidate):
            return None, f"link '{target}' resolves outside the site root"
        if not _regular_file(candidate):
            return None, f"link '{target}' does not resolve to a published route"
        return candidate, ""

    if trailing_slash:
        candidate = root.joinpath(*segments, "index.html")
        if not _is_contained(root, candidate):
            return None, f"link '{target}' resolves outside the site root"
        if not _regular_file(candidate):
            return None, f"link '{target}' does not resolve to a published route"
        return candidate, ""

    direct = root.joinpath(*segments)
    if not _is_contained(root, direct):
        return None, f"link '{target}' resolves outside the site root"
    if _regular_file(direct):
        return direct, ""
    index = direct / "index.html"
    if not _is_contained(root, index):
        return None, f"link '{target}' resolves outside the site root"
    if _regular_file(index):
        return index, ""
    return None, f"link '{target}' does not resolve to a published route"


def link_report(root: pathlib.Path) -> tuple[list[str], int]:
    """Return (problems, number of local links checked) for the built site."""
    root = pathlib.Path(root).resolve()
    if not root.is_dir():
        return [f"{root}: not a directory"], 0
    llms = root / "llms.txt"
    try:
        info = llms.lstat()
    except FileNotFoundError:
        return [f"{root}: the built site has no llms.txt"], 0
    except OSError as error:
        return [f"{root}: cannot inspect llms.txt: {error}"], 0
    if not stat.S_ISREG(info.st_mode):
        return [f"{root}: llms.txt is not a regular file"], 0
    if info.st_size == 0:
        return [f"{root}: llms.txt is empty"], 0
    try:
        text = llms.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [f"{root}: llms.txt is not valid UTF-8"], 0
    except OSError as error:
        return [f"{root}: cannot read llms.txt: {error}"], 0
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text.strip():
        return [f"{root}: llms.txt is empty"], 0

    site_base = _detect_site_base(root)
    self_anchors: set[str] | None = None
    anchor_cache: dict[pathlib.Path, set[str]] = {}
    problems: list[str] = []
    local_links = 0
    for line_number, raw_target in link_targets(text):
        target = raw_target.strip()
        if not target:
            problems.append(f"llms.txt:{line_number}: link has an empty target")
            continue
        kind, detail = _classify_target(target)
        if kind == "external":
            continue
        if kind == "problem":
            problems.append(f"llms.txt:{line_number}: {detail}")
            continue
        local_links += 1
        resolved, error = _resolve_local(root, target, site_base)
        if resolved is None:
            problems.append(f"llms.txt:{line_number}: {error}")
            continue
        try:
            parts = urlsplit(target)
            fragment = unquote(parts.fragment)
        except ValueError:
            fragment = ""
        if fragment:
            if resolved == llms:
                if self_anchors is None:
                    self_anchors = _markdown_anchors(text)
                if fragment not in self_anchors:
                    problems.append(
                        f"llms.txt:{line_number}: anchor #{fragment} is missing in llms.txt"
                    )
            elif resolved.suffix.lower() in (".html", ".htm"):
                anchors = anchor_cache.get(resolved)
                if anchors is None:
                    anchors = _html_anchors(resolved)
                    anchor_cache[resolved] = anchors
                if fragment not in anchors:
                    relative = resolved.relative_to(root).as_posix()
                    problems.append(
                        f"llms.txt:{line_number}: anchor #{fragment} is missing in {relative}"
                    )
    return list(dict.fromkeys(problems)), local_links


def problems_for(root: pathlib.Path) -> list[str]:
    return link_report(root)[0]


def self_test() -> int:
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        root = pathlib.Path(raw)
        (root / "guide").mkdir()
        (root / "guide" / "index.html").write_text(
            '<h1 id="setup">Setup</h1><a name="legacy"></a>', encoding="utf-8"
        )
        (root / "index.html").write_text('<h1 id="home">Home</h1>', encoding="utf-8")
        (root / "files").mkdir()
        (root / "files" / "contract.txt").write_text("contract\n", encoding="utf-8")
        llms = root / "llms.txt"
        healthy = (
            "# Site\n\n"
            "- [Home](./): home\n"
            "- [Guide](guide/): guide\n"
            "- [Guide anchor](guide/#setup): setup\n"
            "- [Contract](files/contract.txt): contract\n"
            "- [Repository](https://github.com/we-the-rebel-alliance/repo/blob/master/AGENTS.md): repo\n"
            "- [Section](#site): this file\n"
            "```\n[ignored](../outside)\n```\n"
        )
        llms.write_text(healthy, encoding="utf-8")
        if problems_for(root):
            problems.append("a healthy built site must pass")

        llms.write_text("- [Missing](missing/)\n", encoding="utf-8")
        if not any("published route" in problem for problem in problems_for(root)):
            problems.append("a missing route must be reported")

        llms.write_text("- [Anchor](guide/#missing)\n", encoding="utf-8")
        if not any("anchor #missing" in problem for problem in problems_for(root)):
            problems.append("a missing anchor must be reported")

        llms.write_text("- [Escape](../outside.txt)\n", encoding="utf-8")
        if not any("escapes the site root" in problem for problem in problems_for(root)):
            problems.append("a link escaping the site root must be reported")

        llms.write_text("", encoding="utf-8")
        if not any("empty" in problem for problem in problems_for(root)):
            problems.append("an empty llms.txt must be reported")

        llms.unlink()
        if not any("no llms.txt" in problem for problem in problems_for(root)):
            problems.append("a missing llms.txt must be reported")

    if problems:
        for problem in problems:
            print(f"check-llms: self-test: {problem}", file=sys.stderr)
        return 1
    print("check-llms: --self-test passed")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) != 2:
        print("usage: check-llms.py [--self-test] <site-dir>", file=sys.stderr)
        return 2
    root = pathlib.Path(argv[1])
    if not root.is_dir():
        print(f"check-llms: {root} is not a directory", file=sys.stderr)
        return 2
    problems, local_links = link_report(root)
    if problems:
        for problem in problems:
            print(f"check-llms: {problem}", file=sys.stderr)
        return 1
    print(f"check-llms: llms.txt is present and {local_links} local links resolve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

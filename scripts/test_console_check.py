#!/usr/bin/env python3
"""Fixture and live HTTP tests for scripts/console-check (Decision 0059)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "console-check"

loader = importlib.machinery.SourceFileLoader("console_check", str(SCRIPT))
spec = importlib.util.spec_from_loader("console_check", loader)
assert spec is not None
cc = importlib.util.module_from_spec(spec)
loader.exec_module(cc)


VALID_CONFIG = {
    "schema": 1,
    "service": {"id": "artifacts", "version": "0.0.13", "apiBase": ""},
    "brand": {
        "name": "Artifacts",
        "appId": "artifacts",
        "accentHex": "#2563eb",
        "logoUrl": "/console/assets/logo.svg",
        "faviconUrl": None,
        "supportUrl": "https://example.org/support",
        "docsUrl": "https://example.org/docs",
        "footerText": None,
        "themeUrl": "/console/theme.css",
    },
    "auth": {
        "modes": ["key", "oidc"],
        "oidc": {
            "issuer": "https://id.example.org",
            "clientId": "artifacts-console",
            "audience": "artifacts",
            "scopes": ["openid", "email", "profile"],
        },
        "keyLabel": "Workspace API key",
    },
    "features": {"analytics": True},
    "suiteLinks": [{"label": "Suite", "href": "https://console.example.org/", "active": False}],
}

VALID_CSS = """
:root {
  --brand-bg: #f6f6f7;
  --brand-surface: #ffffff;
  --brand-ink: #14151a;
  --brand-accent: #2563eb;
}
"""

VALID_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Artifacts</title>
  <link rel="stylesheet" href="/console/app.css">
  <link rel="stylesheet" href="/console/theme.css">
</head>
<body><main id="root">Artifacts console</main><script src="/console/app.js"></script></body>
</html>
"""

STRICT_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https:; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)


class ConfigValidationTests(unittest.TestCase):
    def test_valid_config_passes(self) -> None:
        self.assertEqual(cc.validate_config(VALID_CONFIG), [])

    def test_rejects_wrong_schema_and_unsafe_urls(self) -> None:
        bad = json.loads(json.dumps(VALID_CONFIG))
        bad["schema"] = 2
        bad["brand"]["logoUrl"] = "javascript:alert(1)"
        bad["brand"]["accentHex"] = "blue"
        bad["suiteLinks"] = [{"label": "Bad", "href": "//evil.example/x"}]
        errs = cc.validate_config(bad)
        self.assertTrue(any("schema must be integer 1" in e for e in errs))
        self.assertTrue(any("brand.logoUrl" in e for e in errs))
        self.assertTrue(any("brand.accentHex" in e for e in errs))
        self.assertTrue(any("suiteLinks[0].href" in e for e in errs))

    def test_rejects_oidc_mode_without_issuer_or_client_id(self) -> None:
        bad = json.loads(json.dumps(VALID_CONFIG))
        bad["auth"]["oidc"]["issuer"] = None
        errs = cc.validate_config(bad)
        self.assertTrue(any("auth.oidc.issuer" in e for e in errs))

        key_only = json.loads(json.dumps(VALID_CONFIG))
        key_only["auth"] = {"modes": ["key"], "oidc": None, "keyLabel": "Workspace key"}
        self.assertEqual(cc.validate_config(key_only), [])

    def test_rejects_backslash_open_redirect_whitespace_unhashable_and_null_scopes(self) -> None:
        self.assertFalse(cc.is_safe_url("/\\evil.com"))
        self.assertFalse(cc.is_safe_url(" https://example.org"))
        self.assertFalse(cc.is_safe_url("https://example.org "))
        self.assertTrue(cc.is_safe_url("/console/assets/logo.svg"))

        bad = json.loads(json.dumps(VALID_CONFIG))
        bad["auth"]["modes"] = [{}]
        bad["auth"]["oidc"]["scopes"] = None
        errs = cc.validate_config(bad)
        self.assertTrue(any("auth.modes" in e for e in errs))
        self.assertTrue(any("auth.oidc.scopes" in e for e in errs))

    def test_csp_case_insensitivity_first_wins_and_script_src_elem(self) -> None:
        self.assertEqual(cc.check_csp("default-src 'none'; script-src 'SELF'; frame-ancestors 'NONE'; base-uri 'NONE'"), [])
        self.assertTrue(
            any("'unsafe-inline'" in e for e in cc.check_csp("script-src 'self' 'UNSAFE-INLINE'; frame-ancestors 'none'"))
        )
        self.assertTrue(
            any(
                "'unsafe-inline'" in e
                for e in cc.check_csp("script-src 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'")
            )
        )
        self.assertTrue(
            any(
                "script-src-elem" in e
                for e in cc.check_csp("script-src 'self'; script-src-elem 'UNSAFE-INLINE'; frame-ancestors 'none'")
            )
        )

    def test_base_uri_must_be_explicit_and_exclusive(self) -> None:
        for directive in ("", "base-uri 'self'", "base-uri 'none' 'self'", "base-uri 'self'; base-uri 'none'"):
            with self.subTest(directive=directive):
                policy = "script-src 'self'; frame-ancestors 'none'; " + directive
                self.assertIn("base-uri", " ".join(cc.check_csp(policy)))

    def test_rejects_brand_leak_unless_allowed(self) -> None:
        leaked = json.loads(json.dumps(VALID_CONFIG))
        leaked["brand"]["docsUrl"] = "https://docs.itsnormal.ai/"
        self.assertTrue(cc.validate_config(leaked))
        self.assertEqual(cc.validate_config(leaked, allow_brand=True), [])

    def test_contract_files_exist_and_schema_is_valid_json(self) -> None:
        schema_path = ROOT / "scripts" / "console-contract" / "config.schema.json"
        tokens_path = ROOT / "scripts" / "console-contract" / "tokens.css"
        self.assertTrue(schema_path.is_file())
        self.assertTrue(tokens_path.is_file())
        parsed = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(parsed["properties"]["schema"]["const"], 1)
        css = tokens_path.read_text(encoding="utf-8")
        for token in cc.REQUIRED_TOKENS:
            self.assertIn(token, css)


class StaticBundleTests(unittest.TestCase):
    def test_clean_static_dir_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text(VALID_HTML, encoding="utf-8")
            (root / "app.css").write_text(VALID_CSS, encoding="utf-8")
            (root / "app.js").write_text("sessionStorage.setItem('k', '1');", encoding="utf-8")
            problems, summary = cc.check_static(
                root,
                is_file=False,
                max_brotli_bytes=cc.MAX_BROTLI_BYTES_DEFAULT,
                allow_brand=False,
                allow_canvas=False,
                require_tokens=True,
            )
            self.assertEqual(problems, [])
            self.assertEqual(summary["files"], 3)

    def test_detects_budget_brand_cdn_canvas_and_localstorage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text(
                "<canvas></canvas><link href='https://fonts.googleapis.com/css'>itsnormal.ai",
                encoding="utf-8",
            )
            (root / "app.js").write_text(
                "localStorage.setItem('auth_token', 'x'); url.searchParams.get('brand'); location.hash='#id_token_session=1';",
                encoding="utf-8",
            )
            problems, _ = cc.check_static(
                root,
                is_file=False,
                max_brotli_bytes=10,
                allow_brand=False,
                allow_canvas=False,
                require_tokens=True,
            )
            joined = "\n".join(problems)
            self.assertIn("exceeding budget", joined)
            self.assertIn("leaks brand string", joined)
            self.assertIn("external CDN or font host", joined)
            self.assertIn("localStorage", joined)
            self.assertIn("?brand=", joined)
            self.assertIn("#id_token_session=", joined)
            self.assertIn("<canvas>", joined)
            self.assertIn("tokens@1", joined)


class LiveServerTests(unittest.TestCase):
    def _serve(self, handler_cls: type[BaseHTTPRequestHandler]):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        host, port = server.server_address
        return server, f"http://{host}:{port}"

    @unittest.skipUnless(os.environ.get("CHECK_CONSOLE_BROWSER"), "requires Node, Playwright and Chromium")
    def test_computed_accent_checks_the_cascade(self) -> None:
        tokens = (ROOT / "scripts" / "console-contract" / "tokens.css").read_bytes()
        defaults = tokens
        override = b":root { --brand-accent: #d34671; }"

        class ThemeHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                assets = {
                    "/console/": ("text/html", VALID_HTML.encode()),
                    "/console/app.css": ("text/css", defaults),
                    "/console/theme.css": ("text/css", override),
                    "/console/app.js": ("text/javascript", b""),
                }
                if self.path not in assets:
                    self.send_error(404)
                    return
                mime, body = assets[self.path]
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.end_headers()
                self.wfile.write(body)

        server, url = self._serve(ThemeHandler)
        try:
            self.assertEqual(cc.check_accent(url, "#D34671"), [])
            defaults = tokens + b':root[data-brand-mode="dark"] { --brand-accent: #7aa2ff; }'
            self.assertIn("dark mode", " ".join(cc.check_accent(url, "#d34671")))
            defaults = tokens
            override = b"/* --brand-accent: #d34671; */"
            self.assertIn("computed --brand-accent", " ".join(cc.check_accent(url, "#d34671")))
        finally:
            server.shutdown()
            server.server_close()

    def test_compliant_live_server_passes_all_rungs(self) -> None:
        class GoodHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/console/")
                    self.end_headers()
                elif path == "/console/config.json":
                    body = json.dumps(VALID_CONFIG).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Vary", "Host")
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/console/theme.css":
                    body = b":root { --brand-accent: #123456; }"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/css")
                    self.end_headers()
                    self.wfile.write(body)
                elif path.startswith("/console/"):
                    body = (VALID_HTML + "<!-- custom-dir-ok -->").encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Security-Policy", STRICT_CSP)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

        server, url = self._serve(GoodHandler)
        try:
            problems = cc.check_live(
                url,
                allow_brand=False,
                allow_canvas=False,
                check_theme="--brand-accent: #123456",
                check_dir_marker="custom-dir-ok",
                check_disabled=False,
            )
            self.assertEqual(problems, [])
        finally:
            server.shutdown()
            server.server_close()

    def test_live_server_catches_404_deep_link_unsafe_csp_and_brand_param(self) -> None:
        class BadHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/":
                    self.send_response(404)
                    self.end_headers()
                elif path == "/console/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header(
                        "Content-Security-Policy",
                        "script-src 'self' 'unsafe-inline'; connect-src https://*.boxd.sh",
                    )
                    self.end_headers()
                    self.wfile.write(b"<html></html>")
                elif path == "/console/config.json":
                    cfg = json.loads(json.dumps(VALID_CONFIG))
                    if "brand=" in self.path:
                        cfg["brand"]["name"] = "Injected"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(cfg).encode("utf-8"))
                else:
                    self.send_response(404)
                    self.end_headers()

        server, url = self._serve(BadHandler)
        try:
            problems = cc.check_live(
                url,
                allow_brand=False,
                allow_canvas=False,
                check_theme=None,
                check_dir_marker=None,
                check_disabled=False,
            )
            joined = "\n".join(problems)
            self.assertIn("GET / expected redirect", joined)
            self.assertIn("'unsafe-inline'", joined)
            self.assertIn("boxd.sh", joined)
            self.assertIn("frame-ancestors", joined)
            self.assertIn("SPA fallback", joined)
            self.assertIn("Cache-Control: no-store", joined)
            self.assertIn("Vary: Host", joined)
            self.assertIn("?brand=", joined)
        finally:
            server.shutdown()
            server.server_close()

    def test_disabled_check_passes_on_404(self) -> None:
        class OffHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                self.send_response(404)
                self.end_headers()

        server, url = self._serve(OffHandler)
        try:
            self.assertEqual(
                cc.check_live(
                    url,
                    allow_brand=False,
                    allow_canvas=False,
                    check_theme=None,
                    check_dir_marker=None,
                    check_disabled=True,
                ),
                [],
            )
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

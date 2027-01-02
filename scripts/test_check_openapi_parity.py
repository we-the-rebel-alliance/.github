#!/usr/bin/env python3
"""Unit tests for scripts/check-openapi-parity.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent / "check-openapi-parity.py"
SPEC = importlib.util.spec_from_file_location("check_openapi_parity", SCRIPT)
assert SPEC and SPEC.loader
parity = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = parity
SPEC.loader.exec_module(parity)


class ParseOperationsTests(unittest.TestCase):
    def test_parses_json_and_yaml_operations_by_method_and_path(self) -> None:
        raw_json = '{"paths":{"/v1/health":{"get":{}},"/v1/items":{"post":{},"delete":{}}}}'
        self.assertEqual(
            parity.parse_operations(raw_json, "openapi.json"),
            {"GET /v1/health", "POST /v1/items", "DELETE /v1/items"},
        )
        raw_yaml = (
            "openapi: 3.1.0\n"
            "components:\n"
            "  schemas:\n"
            "    Nested:\n"
            "      paths:\n"
            "        /fake:\n"
            "          get: {}\n"
            "paths:\n"
            "  '/v1/health': # quoted path\n"
            "    get: {} # inline mapping\n"
            '  "/v1/items":\n'
            "    post:\n"
            "      properties:\n"
            "        delete:\n"
            "          type: boolean\n"
            "    patch:\n"
            "      summary: update\n"
            "components2:\n"
            "  /ignored:\n"
            "    get: {}\n"
        )
        self.assertEqual(
            parity.parse_operations(raw_yaml, "api.yaml"),
            {"GET /v1/health", "POST /v1/items", "PATCH /v1/items"},
        )

    def test_json_path_item_ref_aliases_resolve_without_operation_id(self) -> None:
        raw = (
            '{"paths":{'
            '"/router/v1/models":{"get":{},"post":{}},'
            '"/models/v1/models":{"$ref":"#/paths/~1router~1v1~1models"},'
            '"/items/{id}":{"get":{}},'
            '"/alias/{id}":{"$ref":"#/paths/~1items~1%7Bid%7D"},'
            '"/shared":{"$ref":"#/components/pathItems/Shared"}'
            '},"components":{"pathItems":{"Shared":{"put":{},"delete":{}}}}}'
        )
        operations = parity.parse_operations(raw, "openapi.json")
        self.assertIn("GET /models/v1/models", operations)
        self.assertIn("POST /models/v1/models", operations)
        self.assertIn("GET /alias/{id}", operations)
        self.assertIn("PUT /shared", operations)
        self.assertIn("DELETE /shared", operations)
        self.assertEqual(len(operations), 8)

    def test_yaml_path_item_ref_aliases_and_components_resolve(self) -> None:
        raw = (
            "openapi: 3.1.0\n"
            "paths:\n"
            "  /router/v1/models:\n"
            "    get:\n"
            "      summary: list\n"
            "    post: {}\n"
            "  /models/v1/models:\n"
            "    $ref: '#/paths/~1router~1v1~1models'\n"
            "  /alias/{id}:\n"
            "    $ref: '#/paths/~1router~1v1~1models~1%7Bid%7D'\n"
            "  /router/v1/models/{id}:\n"
            "    get: {}\n"
            "  /shared:\n"
            "    $ref: '#/components/pathItems/Shared'\n"
            "components:\n"
            "  pathItems:\n"
            "    Shared:\n"
            "      put: {}\n"
            "      delete: {}\n"
            "  schemas:\n"
            "    Ignored:\n"
            "      post: {}\n"
        )
        operations = parity.parse_operations(raw, "openapi.yaml")
        self.assertIn("GET /models/v1/models", operations)
        self.assertIn("POST /models/v1/models", operations)
        self.assertIn("GET /alias/{id}", operations)
        self.assertIn("PUT /shared", operations)
        self.assertIn("DELETE /shared", operations)
        self.assertNotIn("POST /Ignored", operations)
        self.assertEqual(len(operations), 8)

    def test_broken_or_cyclic_or_external_refs_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            parity.parse_operations(
                '{"paths":{"/a":{"$ref":"#/paths/~1b"},"/b":{"$ref":"#/paths/~1a"}}}',
                "openapi.json",
            )
        with self.assertRaises(ValueError):
            parity.parse_operations(
                '{"paths":{"/a":{"$ref":"#/paths/~1missing"}}}',
                "openapi.json",
            )
        with self.assertRaises(ValueError):
            parity.parse_operations(
                '{"paths":{"/a":{"$ref":"other.json#/paths/~1a"}}}',
                "openapi.json",
            )
        with self.assertRaises(ValueError):
            parity.parse_operations(
                "paths:\n"
                "  /a:\n"
                "    $ref: '#/paths/~1b'\n"
                "  /b:\n"
                "    $ref: '#/paths/~1a'\n",
                "openapi.yaml",
            )
        with self.assertRaises(ValueError):
            parity.parse_operations(
                "paths:\n"
                "  /a:\n"
                "    $ref: '#/components/pathItems/Missing'\n"
                "components:\n"
                "  pathItems:\n"
                "    Other:\n"
                "      get: {}\n",
                "openapi.yaml",
            )


class RemovalsAndDiffTests(unittest.TestCase):
    def test_diff_and_removals_validation(self) -> None:
        added, missing, approved = parity.diff_ops(
            {"GET /a", "POST /b"},
            {"GET /a", "POST /c"},
            {("openapi", "POST /b")},
        )
        self.assertEqual(added, ["openapi:POST /c"])
        self.assertEqual(missing, [])
        self.assertEqual(approved, ["openapi:POST /b"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "openapi-removals.tsv"
            path.write_text(
                "# Approved removals.\n"
                "kind\tname\twhy\tapproved_by\tdate\n"
                "openapi\tPOST /b\tretired\tMaintainer\t2027-01-02\n",
                encoding="utf-8",
            )
            self.assertEqual(parity.load_removals(path), {("openapi", "POST /b")})
            for text in (
                "kind\tname\twhy\tapprover\tdate\n",
                "kind\tname\twhy\tapproved_by\tdate\nroute\tGET /a\twhy\tJoe\t2026-12-28\n",
                "kind\tname\twhy\tapproved_by\tdate\nopenapi\tGET /a\twhy\t\t2026-12-28\n",
                "kind\tname\twhy\tapproved_by\tdate\nkind\tname\twhy\tapproved_by\tdate\n",
            ):
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(SystemExit):
                    parity.load_removals(path)

    def test_format_one_line(self) -> None:
        self.assertEqual(
            parity.format_one_line(["openapi:GET /a"], [], []),
            "added (1): openapi:GET /a; missing (0): none",
        )
        self.assertEqual(
            parity.format_one_line([], ["openapi:POST /b"], ["openapi:GET /old"]),
            "added (0): none; missing (1): openapi:POST /b; approved removals: 1",
        )

    def test_latest_tag_orders_final_above_prerelease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.check_call(["git", "init", "-q", str(repo)])
            spec = repo / "openapi.json"
            spec.write_text('{"paths":{}}\n', encoding="utf-8")
            subprocess.check_call(["git", "-C", str(repo), "add", "."])
            subprocess.check_call(["git", "-C", str(repo), "commit", "-qm", "init"], env=env)
            for tag in ("v0.0.0-beta.9", "v0.0.0-beta.10", "v0.0.0-beta.11"):
                subprocess.check_call(["git", "-C", str(repo), "tag", tag])
            self.assertEqual(parity.latest_tag(repo, ["openapi.json"]), "v0.0.0-beta.11")
            subprocess.check_call(["git", "-C", str(repo), "tag", "v0.0.0"])
            self.assertEqual(parity.latest_tag(repo, ["openapi.json"]), "v0.0.0")
            subprocess.check_call(["git", "-C", str(repo), "rm", "-q", "openapi.json"])
            subprocess.check_call(["git", "-C", str(repo), "commit", "-qm", "drop"], env=env)
            subprocess.check_call(["git", "-C", str(repo), "tag", "v0.0.1"])
            self.assertEqual(parity.latest_tag(repo, ["openapi.json"]), "v0.0.0")


class CliTests(unittest.TestCase):
    def test_cli_diff_strict_and_errors(self) -> None:
        def fake_read(_root: Path, ref: str, _specs: list[str]) -> set[str]:
            return {"GET /old"} if ref == "old" else {"GET /new"}

        with (
            mock.patch.object(parity, "read_git_ops", side_effect=fake_read),
            mock.patch.object(parity, "load_removals", return_value=set()),
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = parity.main(["--root", ".", "--spec", "openapi.json", "--diff", "old", "new", "--strict"])
            self.assertEqual(rc, 1)
            self.assertIn("added (1): openapi:GET /new; missing (1): openapi:GET /old", buf.getvalue())
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            parity.main(["--spec", "openapi.json", "--base", "HEAD", "--diff", "old"])
        with self.assertRaises(SystemExit):
            parity.read_git_ops(Path.cwd(), "nonexistent-ref-parity-check", ["openapi.json"])

    def test_cli_check_reports_parity_and_fails_on_missing_operation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (
                mock.patch.object(parity, "latest_tag", return_value="v1.0.0"),
                mock.patch.object(parity, "read_git_ops", return_value={"GET /a", "POST /b"}),
                mock.patch.object(parity, "read_worktree_ops", return_value={"GET /a", "POST /b", "PUT /c"}),
                mock.patch.object(parity, "load_removals", return_value=set()),
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = parity.main(["--root", str(root), "--check", "--spec", "openapi.json"])
                self.assertEqual(rc, 0)
                self.assertIn("openapi parity ok vs v1.0.0: operations=3; added=1; approved removals=0", buf.getvalue())
            with (
                mock.patch.object(parity, "latest_tag", return_value="v1.0.0"),
                mock.patch.object(parity, "read_git_ops", return_value={"GET /a", "POST /b"}),
                mock.patch.object(parity, "read_worktree_ops", return_value={"GET /a"}),
                mock.patch.object(parity, "load_removals", return_value=set()),
            ):
                with self.assertRaises(SystemExit) as raised, contextlib.redirect_stdout(io.StringIO()):
                    parity.main(["--root", str(root), "--check", "--spec", "openapi.json"])
                self.assertIn("POST /b", str(raised.exception))
            with mock.patch.object(parity, "latest_tag", return_value=None):
                with self.assertRaises(SystemExit) as raised, contextlib.redirect_stdout(io.StringIO()):
                    parity.main(["--root", str(root), "--check", "--spec", "openapi.json"])
                self.assertIn("pass --base REF", str(raised.exception))


if __name__ == "__main__":
    unittest.main()

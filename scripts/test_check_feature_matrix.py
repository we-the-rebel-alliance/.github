#!/usr/bin/env python3
"""Tests for scripts/check-feature-matrix.py."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-feature-matrix.py"
SPEC = importlib.util.spec_from_file_location("check_feature_matrix", SCRIPT)
assert SPEC and SPEC.loader
fm = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = fm
SPEC.loader.exec_module(fm)

UNIVERSAL = "universal-audit.features/v1"
ARTIFACTS = "artifacts.feature-matrix/v1"

DEFAULT_FILES = {
    "src/core.py": "def core():\n    return 1\n",
    "tests/test_core.py": "def test_core():\n    assert True\n",
}


def _matrix(features: list[dict], next_id: int | None = None) -> dict:
    max_id = max((int(f["id"]) for f in features), default=0)
    return {
        "schema": UNIVERSAL,
        "next_id": next_id if next_id is not None else max_id + 1,
        "features": features,
    }


def _feature(
    fid: int,
    key: str,
    status: str = "Active",
    *,
    witnesses: list[dict] | None = None,
    test_witnesses: list[dict] | None = None,
    **extra: object,
) -> dict:
    row: dict = {
        "id": fid,
        "key": key,
        "title": f"Feature {key}",
        "status": status,
    }
    if witnesses is not None:
        row["witnesses"] = witnesses
    elif status == "Active":
        row["witnesses"] = [{"kind": "file", "path": "src/core.py"}]
    if test_witnesses is not None:
        row["test_witnesses"] = test_witnesses
    row.update(extra)
    return row


def _tombstone(status: str, replacement: str = "F-1") -> dict:
    return {
        "reason": "retired",
        "replacement": replacement,
        "since": "v0.1.0",
    }


def _write_files(root: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _run_cli(
    root: Path,
    *args: str,
    matrix: str = "features.json",
    base_root: Path | None = None,
) -> tuple[int, str, str]:
    command = [
        sys.executable,
        "-I",
        "-B",
        str(SCRIPT),
        "--root",
        str(root),
        f"--matrix={matrix}",
    ]
    if base_root is not None:
        command.extend(["--base-root", str(base_root)])
    command.extend(args)
    proc = subprocess.run(command, text=True, capture_output=True, check=False)
    return proc.returncode, proc.stdout, proc.stderr


class UniversalMatrixTests(unittest.TestCase):
    def _repo(self, td: str, name: str, matrix: dict | str, files: dict[str, str] | None = None) -> Path:
        root = Path(td) / name
        root.mkdir()
        all_files = dict(DEFAULT_FILES if files is None else files)
        all_files["features.json"] = matrix if isinstance(matrix, str) else json.dumps(matrix)
        _write_files(root, all_files)
        return root

    def test_standalone_accepts_all_witness_kinds_without_bloodproof(self) -> None:
        files = {
            "src/app.py": 'def run_job():\n    return "GET /jobs bloodproof check toolname"\n',
            "tests/test_app.py": (
                "import unittest\n"
                "class TestApp(unittest.TestCase):\n"
                "    def test_run_job(self):\n"
                "        assert True\n"
            ),
        }
        witnesses = [
            {"kind": "dir", "path": "src"},
            {"kind": "file", "path": "src/app.py"},
            {"kind": "literal", "path": "src/app.py", "value": "def run_job("},
            {"kind": "symbol", "path": "src/app.py", "value": "run_job"},
            {"kind": "operation", "path": "src/app.py", "value": "GET /jobs"},
            {"kind": "cli", "path": "src/app.py", "value": "bloodproof check"},
            {"kind": "tool", "path": "src/app.py", "value": "toolname"},
            {"kind": "test_selector", "path": "tests/test_app.py", "value": "TestApp.test_run_job"},
        ]
        matrix = _matrix([
            _feature(
                1,
                "F-1",
                witnesses=witnesses,
                test_witnesses=[
                    {"kind": "file", "path": "tests/test_app.py"},
                    {"kind": "test_selector", "path": "tests/test_app.py", "value": "test_run_job"},
                ],
            ),
            _feature(2, "F-2", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
            _feature(3, "F-3", "Experimental", witnesses=[{"kind": "file", "path": "src/app.py"}]),
        ])
        with tempfile.TemporaryDirectory() as td:
            root = self._repo(td, "repo", matrix, files)
            rc, out, err = _run_cli(root, base_root=root)
            self.assertEqual(rc, 0, out + err)
            self.assertIn("schema universal-audit.features/v1", out)
            self.assertIn("(compared with base)", out)

    def test_accepts_current_minimal_machines_style_shape(self) -> None:
        matrix = _matrix([
            {
                "id": 1,
                "key": "MCH-F-001",
                "title": "Feature with only current producer fields",
                "status": "Active",
                "witnesses": [
                    {"kind": "file", "path": "crates/core.rs"},
                    {"kind": "literal", "path": "crates/core.rs", "value": "pub struct Core"},
                ],
            }
        ], next_id=2)
        files = {"crates/core.rs": "pub struct Core;\n"}
        with tempfile.TemporaryDirectory() as td:
            root = self._repo(td, "repo", matrix, files)
            rc, out, err = _run_cli(root, base_root=root)
            self.assertEqual(rc, 0, out + err)
            self.assertIn("1 features", out)

    def test_rejects_schema_invalid_inputs_and_unsafe_paths(self) -> None:
        base = _matrix([_feature(1, "F-1")])
        with tempfile.TemporaryDirectory() as td:
            bad_root = _matrix([_feature(1, "F-1")])
            bad_root["openapi_op"] = "nope"
            root = self._repo(td, "badroot", bad_root)
            rc, _, err = _run_cli(root)
            self.assertEqual(rc, 2)
            self.assertIn("openapi_op", err)

            bad_feature = _matrix([_feature(1, "F-1")])
            bad_feature["features"][0]["openapi_op"] = "nope"
            root = self._repo(td, "badfeature", bad_feature)
            rc, _, err = _run_cli(root)
            self.assertEqual(rc, 2)
            self.assertIn("openapi_op", err)

            bad_witness = _matrix([_feature(
                1,
                "F-1",
                witnesses=[{"kind": "file", "path": "src/core.py", "openapi_op": "GET /x"}],
            )])
            root = self._repo(td, "badwitness", bad_witness)
            rc, _, err = _run_cli(root)
            self.assertEqual(rc, 2)
            self.assertIn("openapi_op", err)

            raw_duplicate = (
                '{"schema": "universal-audit.features/v1", "next_id": 2, '
                '"next_id": 3, "features": [{"id": 1, "key": "F-1", '
                '"title": "T", "status": "Active", "witnesses": '
                '[{"kind": "file", "path": "src/core.py"}]}]}'
            )
            root = self._repo(td, "dupjson", raw_duplicate)
            rc, _, err = _run_cli(root)
            self.assertEqual(rc, 2)
            self.assertIn("duplicate JSON key", err)

            for label, matrix, needle in (
                ("duplicate id", _matrix([_feature(1, "F-1"), _feature(1, "F-2")]), "duplicate feature id"),
                ("duplicate key", _matrix([_feature(1, "F-1"), _feature(2, "F-1")]), "duplicate feature key"),
                ("bad next id", _matrix([_feature(1, "F-1"), _feature(3, "F-3")], next_id=3), "next_id"),
                ("bad status", _matrix([_feature(1, "F-1", "Live")]), "invalid feature status"),
                ("no witnesses", _matrix([{"id": 1, "key": "F-1", "title": "T", "status": "Active"}]), "witnesses"),
                ("bad tombstone", _matrix([_feature(1, "F-1", "Deprecated", witnesses=[], reason="r", replacement="F", since="")]), "since"),
                ("bad json", "{", "invalid JSON"),
                ("huge int", '{"schema": "universal-audit.features/v1", "next_id": ' + "9" * 5000 + ', "features": []}', "invalid JSON"),
                ("bad schema", {"schema": "other/v1", "next_id": 1, "features": []}, "unsupported feature matrix schema"),
            ):
                with self.subTest(case=label):
                    root = self._repo(td, label.replace(" ", "-"), matrix)
                    rc, _, err = _run_cli(root)
                    self.assertEqual(rc, 2, err)
                    self.assertIn(needle, err)

            good = self._repo(td, "good", base)
            for label, path in (
                ("parent", "../features.json"),
                ("absolute", "/etc/features.json"),
                ("dash", "-features.json"),
                ("newline", "features.json\n"),
                ("backslash", "src\\features.json"),
                ("dot", "."),
                ("empty", ""),
            ):
                with self.subTest(path=label):
                    rc, _, err = _run_cli(good, matrix=path)
                    self.assertEqual(rc, 2, err)
                    self.assertIn("matrix path", err)

            real = good / "real.json"
            real.write_text(json.dumps(base), encoding="utf-8")
            (good / "features.json").unlink()
            os.symlink("real.json", good / "features.json")
            rc, _, err = _run_cli(good)
            self.assertEqual(rc, 2)
            self.assertIn("symlink", err)

            outside = Path(td) / "outside"
            outside.mkdir()
            (outside / "core.py").write_text("def core():\n    return 1\n", encoding="utf-8")
            linked = Path(td) / "linked"
            linked.mkdir()
            _write_files(linked, {"features.json": json.dumps(base)})
            os.symlink(outside, linked / "src")
            rc, _, err = _run_cli(linked)
            self.assertEqual(rc, 1)
            self.assertIn("witness_broken", err)
            self.assertIn("symlink", err)

            (good / "features.json").unlink()
            (good / "features.json").write_text(json.dumps(base), encoding="utf-8")
            missing_base = Path(td) / "missing-base"
            missing_base.mkdir()
            rc, _, err = _run_cli(good, base_root=missing_base)
            self.assertEqual(rc, 2)
            self.assertIn("base feature matrix", err)

            wrong_schema_base = Path(td) / "wrong-schema-base"
            wrong_schema_base.mkdir()
            (wrong_schema_base / "features.json").write_text(
                json.dumps({"schema": "other/v1", "next_id": 1, "features": []}),
                encoding="utf-8",
            )
            rc, _, err = _run_cli(good, base_root=wrong_schema_base)
            self.assertEqual(rc, 2)
            self.assertIn("unsupported feature matrix schema", err)

    def test_rejects_tooling_and_baseline_paths_but_allows_repository_github(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _write_files(root, {
                ".github/workflows/ci.yml": "name: ci\n",
                ".matrix-base/legacy.py": "def legacy():\n    return 1\n",
                ".org-github/scripts/check.py": "def check():\n    return 1\n",
                ".git/config": "[core]\n",
                ".GIT/config": "[core]\n",
                "src/.matrix-base/legacy.py": "def nested():\n    return 1\n",
                "src/core.py": "def core():\n    return 1\n",
            })
            for label, path in (
                ("baseline", ".matrix-base/legacy.py"),
                ("baseline dot", "./.matrix-base/legacy.py"),
                ("tooling", ".org-github/scripts/check.py"),
                ("git", ".git/config"),
                ("git upper", ".GIT/config"),
                ("nested baseline", "src/.matrix-base/legacy.py"),
            ):
                with self.subTest(case=label):
                    matrix = _matrix([_feature(
                        1,
                        "F-1",
                        witnesses=[{"kind": "file", "path": path}],
                    )])
                    (root / "features.json").write_text(json.dumps(matrix), encoding="utf-8")
                    rc, _, err = _run_cli(root)
                    self.assertEqual(rc, 2, err)
                    self.assertIn("reserved tooling or baseline", err)

            allowed = _matrix([_feature(
                1,
                "F-1",
                witnesses=[{"kind": "file", "path": ".github/workflows/ci.yml"}],
            )])
            (root / "features.json").write_text(json.dumps(allowed), encoding="utf-8")
            rc, out, err = _run_cli(root)
            self.assertEqual(rc, 0, out + err)

            (root / ".matrix-base" / "features.json").write_text(
                json.dumps(_matrix([_feature(1, "F-1")])),
                encoding="utf-8",
            )
            rc, _, err = _run_cli(root, matrix=".matrix-base/features.json")
            self.assertEqual(rc, 2)
            self.assertIn("reserved tooling or baseline", err)


class UniversalRatchetTests(unittest.TestCase):
    def _compare(
        self,
        base_matrix: dict,
        head_matrix: dict,
        *,
        matrix: str = "features.json",
        base_files: dict[str, str] | None = None,
        head_files: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            head = Path(td) / "head"
            base.mkdir()
            head.mkdir()
            _write_files(base, dict(base_files if base_files is not None else DEFAULT_FILES))
            _write_files(head, dict(head_files if head_files is not None else DEFAULT_FILES))
            (base / matrix).parent.mkdir(parents=True, exist_ok=True)
            (head / matrix).parent.mkdir(parents=True, exist_ok=True)
            (base / matrix).write_text(json.dumps(base_matrix), encoding="utf-8")
            (head / matrix).write_text(json.dumps(head_matrix), encoding="utf-8")
            return _run_cli(head, matrix=matrix, base_root=base)

    def _base(self, next_id: int = 5) -> dict:
        return _matrix([
            _feature(
                1,
                "F-1",
                "Active",
                witnesses=[
                    {"kind": "file", "path": "src/core.py"},
                    {"kind": "literal", "path": "src/core.py", "value": "def core("},
                ],
                test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}],
            ),
            _feature(2, "F-2", "Active"),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
        ], next_id=next_id)

    def test_rejects_key_reuse_and_removals(self) -> None:
        base = self._base()
        head_active = _matrix([
            _feature(1, "F-1", "Active", witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def core("},
            ], test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}]),
            _feature(2, "F-2", "Active"),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
        ], next_id=5)
        rc, _, err = self._compare(base, head_active)
        self.assertEqual(rc, 0, err)

        duplicate = _matrix([
            _feature(1, "F-1"),
            _feature(2, "F-1"),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
        ], next_id=5)
        rc, _, err = self._compare(base, duplicate)
        self.assertEqual(rc, 2)
        self.assertIn("duplicate feature key", err)

        renamed = _matrix([
            _feature(1, "F-1-NEW", "Active", witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def core("},
            ], test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}]),
            _feature(2, "F-2"),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
        ], next_id=5)
        rc, _, err = self._compare(base, renamed)
        self.assertEqual(rc, 1)
        self.assertIn("key_changed", err)

        swapped = _matrix([
            _feature(1, "F-2", "Active", witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def core("},
            ], test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}]),
            _feature(2, "F-1"),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
        ], next_id=5)
        rc, _, err = self._compare(base, swapped)
        self.assertEqual(rc, 1)
        self.assertIn("key_reassigned", err)
        self.assertIn("key_changed", err)

        deleted = _matrix([
            _feature(1, "F-1", "Active", witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def core("},
            ], test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}]),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
        ], next_id=5)
        rc, _, err = self._compare(base, deleted)
        self.assertEqual(rc, 1)
        self.assertIn("feature_deleted", err)

        low_id = _matrix([
            _feature(1, "F-1", "Active", witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def core("},
            ], test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}]),
            _feature(2, "F-2"),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
            _feature(4, "F-4"),
        ], next_id=5)
        rc, _, err = self._compare(base, low_id)
        self.assertEqual(rc, 1)
        self.assertIn("feature_id_below_next_id", err)

        regression = self._base(next_id=20)
        head_regression = self._base(next_id=8)
        rc, _, err = self._compare(regression, head_regression)
        self.assertEqual(rc, 1)
        self.assertIn("next_id_regression", err)

        reused_key = _matrix([
            _feature(1, "F-1", "Active", witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def core("},
            ], test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}]),
            _feature(3, "F-3", "Deprecated", witnesses=[], **_tombstone("Deprecated")),
            _feature(4, "F-2"),
        ], next_id=5)
        rc, _, err = self._compare(self._base(next_id=4), reused_key)
        self.assertEqual(rc, 1)
        self.assertIn("feature_deleted", err)
        self.assertIn("key_reassigned", err)

    def test_rejects_invalid_lifecycle_downgrades_and_resurrection(self) -> None:
        base = _matrix([
            _feature(1, "F-1", "Active"),
            _feature(2, "F-2", "Deprecated", witnesses=[], reason="old", replacement="F-1", since="v0.1.0"),
            _feature(3, "F-3", "Removed", witnesses=[], reason="gone", replacement="F-1", since="v0.1.0"),
            _feature(4, "F-4", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
        ], next_id=5)
        cases = {
            "active to skeleton": (
                _matrix([
                    _feature(1, "F-1", "Skeleton", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                    _feature(2, "F-2", "Deprecated", witnesses=[], reason="old", replacement="F-1", since="v0.1.0"),
                    _feature(3, "F-3", "Removed", witnesses=[], reason="gone", replacement="F-1", since="v0.1.0"),
                    _feature(4, "F-4", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                ], next_id=5),
                "lifecycle_illegal",
            ),
            "active to experimental": (
                _matrix([
                    _feature(1, "F-1", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                    _feature(2, "F-2", "Deprecated", witnesses=[], reason="old", replacement="F-1", since="v0.1.0"),
                    _feature(3, "F-3", "Removed", witnesses=[], reason="gone", replacement="F-1", since="v0.1.0"),
                    _feature(4, "F-4", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                ], next_id=5),
                "lifecycle_illegal",
            ),
            "active to removed": (
                _matrix([
                    _feature(1, "F-1", "Removed", witnesses=[], reason="gone", replacement="F-2", since="v0.1.0"),
                    _feature(2, "F-2", "Deprecated", witnesses=[], reason="old", replacement="F-1", since="v0.1.0"),
                    _feature(3, "F-3", "Removed", witnesses=[], reason="gone", replacement="F-1", since="v0.1.0"),
                    _feature(4, "F-4", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                ], next_id=5),
                "lifecycle_skipped",
            ),
            "deprecated to active": (
                _matrix([
                    _feature(1, "F-1", "Active"),
                    _feature(2, "F-2", "Active"),
                    _feature(3, "F-3", "Removed", witnesses=[], reason="gone", replacement="F-1", since="v0.1.0"),
                    _feature(4, "F-4", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                ], next_id=5),
                "lifecycle_illegal",
            ),
            "removed resurrection": (
                _matrix([
                    _feature(1, "F-1", "Active"),
                    _feature(2, "F-2", "Deprecated", witnesses=[], reason="old", replacement="F-1", since="v0.1.0"),
                    _feature(3, "F-3", "Active"),
                    _feature(4, "F-4", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                ], next_id=5),
                "lifecycle_resurrection",
            ),
            "experimental to skeleton": (
                _matrix([
                    _feature(1, "F-1", "Active"),
                    _feature(2, "F-2", "Deprecated", witnesses=[], reason="old", replacement="F-1", since="v0.1.0"),
                    _feature(3, "F-3", "Removed", witnesses=[], reason="gone", replacement="F-1", since="v0.1.0"),
                    _feature(4, "F-4", "Skeleton", witnesses=[{"kind": "file", "path": "src/core.py"}]),
                ], next_id=5),
                "lifecycle_illegal",
            ),
        }
        for label, (head, needle) in cases.items():
            with self.subTest(case=label):
                rc, _, err = self._compare(base, head)
                self.assertEqual(rc, 1, err)
                self.assertIn(needle, err)

        valid = _matrix([
            _feature(1, "F-1", "Deprecated", witnesses=[], reason="sunset", replacement="F-2", since="v0.2.0"),
            _feature(2, "F-2", "Deprecated", witnesses=[], reason="old", replacement="F-1", since="v0.1.0"),
            _feature(3, "F-3", "Removed", witnesses=[], reason="gone", replacement="F-1", since="v0.1.0"),
            _feature(4, "F-4", "Active"),
            _feature(5, "F-5", "Active"),
        ], next_id=6)
        rc, _, err = self._compare(base, valid)
        self.assertEqual(rc, 0, err)

    def test_rejects_witness_and_test_witness_loss_and_broken_witnesses(self) -> None:
        base = _matrix([
            _feature(
                1,
                "F-1",
                "Active",
                witnesses=[
                    {"kind": "file", "path": "src/core.py"},
                    {"kind": "literal", "path": "src/core.py", "value": "def core("},
                ],
                test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}],
            ),
            _feature(2, "F-2", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
        ], next_id=3)

        one_lost = _matrix([
            _feature(
                1,
                "F-1",
                "Active",
                witnesses=[{"kind": "file", "path": "src/core.py"}],
                test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}],
            ),
            _feature(2, "F-2", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
        ], next_id=3)
        rc, _, err = self._compare(base, one_lost)
        self.assertEqual(rc, 1)
        self.assertIn("witnesses_gutted", err)

        test_lost = _matrix([
            _feature(
                1,
                "F-1",
                "Active",
                witnesses=[
                    {"kind": "file", "path": "src/core.py"},
                    {"kind": "literal", "path": "src/core.py", "value": "def core("},
                ],
                test_witnesses=[],
            ),
            _feature(2, "F-2", "Experimental", witnesses=[{"kind": "file", "path": "src/core.py"}]),
        ], next_id=3)
        rc, _, err = self._compare(base, test_lost)
        self.assertEqual(rc, 1)
        self.assertIn("test_witnesses_gutted", err)

        experimental_lost = _matrix([
            _feature(
                1,
                "F-1",
                "Active",
                witnesses=[
                    {"kind": "file", "path": "src/core.py"},
                    {"kind": "literal", "path": "src/core.py", "value": "def core("},
                ],
                test_witnesses=[{"kind": "file", "path": "tests/test_core.py"}],
            ),
            _feature(2, "F-2", "Experimental", witnesses=[]),
        ], next_id=3)
        rc, _, err = self._compare(base, experimental_lost)
        self.assertEqual(rc, 1)
        self.assertIn("witnesses_gutted", err)

        broken_file = _matrix([_feature(
            1,
            "F-1",
            witnesses=[{"kind": "file", "path": "src/missing.py"}],
        )])
        rc, _, err = self._compare(broken_file, broken_file)
        self.assertEqual(rc, 1)
        self.assertIn("witness_broken", err)
        self.assertIn("missing file witness", err)

        broken_literal = _matrix([_feature(
            1,
            "F-1",
            witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def missing("},
            ],
        )])
        rc, _, err = self._compare(broken_literal, broken_literal)
        self.assertEqual(rc, 1)
        self.assertIn("witness_broken", err)

        broken_experimental = _matrix([_feature(
            1,
            "F-1",
            "Experimental",
            witnesses=[{"kind": "file", "path": "src/missing.py"}],
        )])
        rc, _, err = self._compare(broken_experimental, broken_experimental)
        self.assertEqual(rc, 1)
        self.assertIn("experimental_witness_hygiene", err)

        skipped_test = "import unittest\nclass TestSkipped(unittest.TestCase):\n    @unittest.skip('no')\n    def test_skipped(self):\n        pass\n"
        skip_files = {**DEFAULT_FILES, "tests/test_skip.py": skipped_test}
        skipped = _matrix([_feature(
            1,
            "F-1",
            test_witnesses=[{"kind": "test_selector", "path": "tests/test_skip.py", "value": "test_skipped"}],
        )])
        rc, _, err = self._compare(skipped, skipped, head_files=skip_files)
        self.assertEqual(rc, 1)
        self.assertIn("witness_broken", err)

    def test_rejects_moving_or_changing_a_keyless_feature_title(self) -> None:
        base = _matrix([
            {
                "id": 1,
                "key": "",
                "title": "Legacy job",
                "status": "Active",
                "witnesses": [{"kind": "file", "path": "src/core.py"}],
            }
        ], next_id=2)
        rc, _, err = self._compare(base, base)
        self.assertEqual(rc, 0, err)

        moved = _matrix([
            {
                "id": 1,
                "key": "",
                "title": "Renamed job",
                "status": "Active",
                "witnesses": [{"kind": "file", "path": "src/core.py"}],
            },
            {
                "id": 2,
                "key": "",
                "title": "Legacy job",
                "status": "Active",
                "witnesses": [{"kind": "file", "path": "src/core.py"}],
            },
        ], next_id=3)
        rc, _, err = self._compare(base, moved)
        self.assertEqual(rc, 1, err)
        self.assertIn("title_changed", err)
        self.assertIn("title_reused", err)

        renamed = _matrix([
            {
                "id": 1,
                "key": "",
                "title": "Different job",
                "status": "Active",
                "witnesses": [{"kind": "file", "path": "src/core.py"}],
            }
        ], next_id=2)
        rc, _, err = self._compare(base, renamed)
        self.assertEqual(rc, 1, err)
        self.assertIn("title_changed", err)

    def test_new_keyless_feature_may_share_a_keyed_title_and_stay_stable(self) -> None:
        base = _matrix([
            _feature(1, "F-1"),
        ], next_id=2)
        base["features"][0]["title"] = "Shared title"
        head = _matrix([
            _feature(1, "F-1"),
            {
                "id": 2,
                "key": "",
                "title": "Shared title",
                "status": "Active",
                "witnesses": [{"kind": "file", "path": "src/core.py"}],
            },
        ], next_id=3)
        head["features"][0]["title"] = "Shared title"
        rc, _, err = self._compare(base, head)
        self.assertEqual(rc, 0, err)
        rc, _, err = self._compare(head, head)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("title_reused", err)

    def test_rejects_witness_loss_on_unchanged_deprecated_feature(self) -> None:
        base = _matrix([_feature(
            1,
            "F-1",
            "Deprecated",
            witnesses=[
                {"kind": "file", "path": "src/core.py"},
                {"kind": "literal", "path": "src/core.py", "value": "def core("},
            ],
            reason="old",
            replacement="F-2",
            since="v0.1.0",
        )], next_id=2)
        head = _matrix([_feature(
            1,
            "F-1",
            "Deprecated",
            witnesses=[{"kind": "file", "path": "src/core.py"}],
            reason="old",
            replacement="F-2",
            since="v0.1.0",
        )], next_id=2)
        rc, _, err = self._compare(base, head)
        self.assertEqual(rc, 1, err)
        self.assertIn("witnesses_gutted", err)

    def test_base_checkout_uses_same_relative_matrix_path(self) -> None:
        base = _matrix([_feature(1, "F-1")], next_id=2)
        head = _matrix([_feature(1, "F-1"), _feature(2, "F-2")], next_id=3)
        with tempfile.TemporaryDirectory() as td:
            base_root = Path(td) / "base"
            head_root = Path(td) / "head"
            base_root.mkdir()
            head_root.mkdir()
            _write_files(base_root, {**DEFAULT_FILES, "nested/matrix.json": json.dumps(base)})
            _write_files(head_root, {**DEFAULT_FILES, "nested/matrix.json": json.dumps(head)})
            rc, out, err = _run_cli(
                head_root,
                matrix="nested/matrix.json",
                base_root=base_root,
            )
            self.assertEqual(rc, 0, out + err)
            self.assertIn("(compared with base)", out)

            (base_root / "nested" / "matrix.json").unlink()
            rc, _, err = _run_cli(
                head_root,
                matrix="nested/matrix.json",
                base_root=base_root,
            )
            self.assertEqual(rc, 2)
            self.assertIn("base feature matrix", err)


class ArtifactsMatrixTests(unittest.TestCase):
    def _artifact_matrix(
        self,
        features: list[dict] | None = None,
        *,
        next_id: int = 2,
    ) -> dict:
        return {
            "schema": ARTIFACTS,
            "next_id": next_id,
            "snapshot": {"label": "v0.0.23", "version": "0.0.23", "workspace_crates": 1},
            "domains": [{
                "id": "workspace-crates",
                "section": 1,
                "title": "Workspace crates",
                "intro": "One crate.",
            }],
            "features": features if features is not None else [self._artifact_feature("AF-F-001")],
        }

    def _artifact_feature(
        self,
        fid: str,
        *,
        status: str = "Active",
        modes: list[str] | None = None,
        witnesses: list[dict] | None = None,
        title: str | None = None,
        **extra: object,
    ) -> dict:
        row: dict = {
            "id": fid,
            "title": title or f"Feature {fid}",
            "domain": "workspace-crates",
            "status": status,
            "modes": modes or ["All"],
            "path": "src",
            "gate": "make test",
            "witnesses": witnesses if witnesses is not None else [
                {"path": "src/core.py", "literal": "def core("},
                {"path": "src/core.py", "symbol": "core"},
            ],
            "crates": ["core"],
            "openapi_ops": ["GET /v1/core"],
            "starter_apps": ["doc"],
            "notes": "A neutral feature.",
        }
        if status in ("Deprecated", "Removed"):
            row.update({
                "deprecated_in": "0.0.23",
                "migration": "Use another feature.",
                "replaced_by": None,
            })
        if status == "Removed":
            row["removed_in"] = "0.0.24"
        row.update(extra)
        return row

    def _write_artifact_repo(self, root: Path, matrix: dict) -> None:
        _write_files(root, {
            "src/core.py": "def core():\n    return 1\n",
            "docs/feature-matrix.json": json.dumps(matrix),
        })

    def test_accepts_current_artifacts_producer_shape_at_same_revision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            matrix = self._artifact_matrix()
            self._write_artifact_repo(root, matrix)
            rc, out, err = _run_cli(
                root,
                matrix="docs/feature-matrix.json",
                base_root=root,
            )
            self.assertEqual(rc, 0, out + err)
            self.assertIn("schema artifacts.feature-matrix/v1", out)

    def test_rejects_reserved_artifacts_feature_and_witness_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            matrix = self._artifact_matrix()
            self._write_artifact_repo(root, matrix)
            _write_files(root, {
                ".matrix-base/legacy.py": "def core():\n    return 1\n",
                ".org-github/scripts/check.py": "def core():\n    return 1\n",
                ".git/config": "[core]\n",
            })
            for path in (
                ".matrix-base/legacy.py",
                ".org-github/scripts/check.py",
                ".git/config",
            ):
                with self.subTest(case=path):
                    bad = self._artifact_matrix()
                    bad["features"][0]["witnesses"] = [{"path": path, "literal": "def core("}]
                    self._write_artifact_repo(root, bad)
                    rc, _, err = _run_cli(root, matrix="docs/feature-matrix.json")
                    self.assertEqual(rc, 2, err)
                    self.assertIn("reserved tooling or baseline", err)
            bad_path = self._artifact_matrix()
            bad_path["features"][0]["path"] = ".matrix-base"
            self._write_artifact_repo(root, bad_path)
            rc, _, err = _run_cli(root, matrix="docs/feature-matrix.json")
            self.assertEqual(rc, 2, err)
            self.assertIn("reserved tooling or baseline", err)

    def test_rejects_artifacts_removals_downgrades_and_witness_loss(self) -> None:
        def compare(base: dict, head: dict) -> tuple[int, str]:
            with tempfile.TemporaryDirectory() as td:
                base_root = Path(td) / "base"
                head_root = Path(td) / "head"
                base_root.mkdir()
                head_root.mkdir()
                self._write_artifact_repo(base_root, base)
                self._write_artifact_repo(head_root, head)
                rc, out, err = _run_cli(
                    head_root,
                    matrix="docs/feature-matrix.json",
                    base_root=base_root,
                )
                return rc, out + err

        base = self._artifact_matrix()
        rc, output = compare(base, self._artifact_matrix())
        self.assertEqual(rc, 0, output)

        removed_feature = self._artifact_matrix(
            [self._artifact_feature("AF-F-002", title="Replacement")],
            next_id=3,
        )
        rc, output = compare(base, removed_feature)
        self.assertEqual(rc, 1)
        self.assertIn("feature_deleted", output)

        downgrade = self._artifact_matrix(
            [self._artifact_feature("AF-F-001", status="Experimental")],
        )
        rc, output = compare(base, downgrade)
        self.assertEqual(rc, 1)
        self.assertIn("lifecycle_illegal", output)

        skipped = self._artifact_matrix(
            [self._artifact_feature("AF-F-001", status="Removed")],
        )
        rc, output = compare(base, skipped)
        self.assertEqual(rc, 1)
        self.assertIn("lifecycle_skipped", output)

        mode_loss = self._artifact_matrix(
            [self._artifact_feature("AF-F-001", modes=["Local"])],
        )
        rc, output = compare(base, mode_loss)
        self.assertEqual(rc, 1)
        self.assertIn("mode_lost", output)

        witness_loss = self._artifact_matrix([
            self._artifact_feature(
                "AF-F-001",
                witnesses=[{"path": "src/core.py", "literal": "def core("}],
            )
        ])
        rc, output = compare(base, witness_loss)
        self.assertEqual(rc, 1)
        self.assertIn("witnesses_gutted", output)

        title_reuse = self._artifact_matrix([
            self._artifact_feature("AF-F-001"),
            self._artifact_feature("AF-F-002", title="Feature AF-F-001"),
        ], next_id=3)
        rc, output = compare(base, title_reuse)
        self.assertEqual(rc, 1)
        self.assertIn("title_reused", output)

        deprecated_base = self._artifact_matrix([
            self._artifact_feature("AF-F-001", status="Deprecated", modes=["All"])
        ])
        deprecated_head = self._artifact_matrix([
            self._artifact_feature(
                "AF-F-001",
                status="Deprecated",
                modes=["Local"],
                witnesses=[{"path": "src/core.py", "literal": "def core("}],
            )
        ])
        rc, output = compare(deprecated_base, deprecated_head)
        self.assertEqual(rc, 1)
        self.assertIn("mode_lost", output)
        self.assertIn("witnesses_gutted", output)

        invalid = self._artifact_matrix()
        invalid["features"][0]["unknown"] = True
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            self._write_artifact_repo(root, invalid)
            rc, _, err = _run_cli(root, matrix="docs/feature-matrix.json")
            self.assertEqual(rc, 2)
            self.assertIn("unknown", err)


if __name__ == "__main__":
    unittest.main()

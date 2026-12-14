#!/usr/bin/env python3
"""Unit tests for scripts/verify-mirror (Decision 0062)."""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify-mirror"

loader = importlib.machinery.SourceFileLoader("verify_mirror", str(SCRIPT))
spec = importlib.util.spec_from_loader("verify_mirror", loader)
assert spec is not None
vm = importlib.util.module_from_spec(spec)
loader.exec_module(vm)


class VerifyMirrorTests(unittest.TestCase):
    def _write_release(self, root: Path) -> None:
        a = b"tarball-bytes"
        b = json.dumps({"tag": "v0.1.0", "signature": "none"}).encode("utf-8")
        (root / "demo-0.1.0.tgz").write_bytes(a)
        (root / "release.json").write_bytes(b)
        sums = (
            f"{hashlib.sha256(a).hexdigest()}  demo-0.1.0.tgz\n"
            f"{hashlib.sha256(b).hexdigest()}  release.json\n"
        )
        (root / "SHA256SUMS").write_text(sums, encoding="utf-8")

    def test_valid_unsigned_release_orders_sums_last(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_release(root)
            summary, objects = vm.verify_directory(root, product="memory", tag="v0.1.0")
            self.assertIn("unsigned", summary)
            self.assertEqual(
                objects,
                ["memory/v0.1.0/demo-0.1.0.tgz", "memory/v0.1.0/release.json", "memory/v0.1.0/SHA256SUMS"],
            )

    def test_rejects_bad_path_segments_extra_files_and_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_release(root)
            with self.assertRaises(ValueError):
                vm.verify_directory(root, product="../evil", tag="v0.1.0")
            with self.assertRaises(ValueError):
                vm.verify_directory(root, product="memory", tag="v0.1.0/../../x")
            (root / "sneaky.txt").write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                vm.verify_directory(root, product="memory", tag="v0.1.0")
            (root / "sneaky.txt").unlink()
            (root / "demo-0.1.0.tgz").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                vm.verify_directory(root, product="memory", tag="v0.1.0")

    def test_accepts_binary_marker_and_rejects_empty_dir_globs_and_bad_release_json(self) -> None:
        with self.assertRaises(ValueError):
            vm.verify_directory("", product="memory", tag="v0.1.0")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            a = b"bin-bytes"
            (root / "demo-0.1.0.tgz").write_bytes(a)
            (root / "SHA256SUMS").write_text(f"{hashlib.sha256(a).hexdigest()} *demo-0.1.0.tgz\n", encoding="utf-8")
            _, objects = vm.verify_directory(root, product="memory", tag="v0.1.0")
            self.assertEqual(objects, ["memory/v0.1.0/demo-0.1.0.tgz", "memory/v0.1.0/SHA256SUMS"])
            (root / "release.json").write_text("[]", encoding="utf-8")
            (root / "SHA256SUMS").write_text(
                f"{hashlib.sha256(a).hexdigest()}  demo-0.1.0.tgz\n"
                f"{hashlib.sha256(b'[]').hexdigest()}  release.json\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                vm.verify_directory(root, product="memory", tag="v0.1.0")

    def test_rejects_non_bare_sums_and_missing_pubkey_when_signed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_release(root)
            (root / "SHA256SUMS").write_text("0" * 64 + "  ./demo-0.1.0.tgz\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                vm.verify_directory(root, product="memory", tag="v0.1.0")
            self._write_release(root)
            (root / "SHA256SUMS.minisig").write_text("sig", encoding="utf-8")
            with self.assertRaises(ValueError):
                vm.verify_directory(root, product="memory", tag="v0.1.0", public_key="")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for scripts/tear-runner (Decision 0061)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "tear-runner"

loader = importlib.machinery.SourceFileLoader("tear_runner", str(SCRIPT))
spec = importlib.util.spec_from_loader("tear_runner", loader)
assert spec is not None
tr = importlib.util.module_from_spec(spec)
loader.exec_module(tr)


def write_fake_tear(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class BinaryAndExtractionTests(unittest.TestCase):
    def test_version_matches_exact_token(self) -> None:
        self.assertTrue(tr.version_matches("tear 0.3.1", "0.3.1"))
        self.assertTrue(tr.version_matches("tear v0.3.1\n", "0.3.1"))
        self.assertFalse(tr.version_matches("tear 0.3.10", "0.3.1"))
        self.assertFalse(tr.version_matches("tear 0.3.0", "0.3.1"))

    def test_safe_extract_rejects_traversal_and_extracts_clean_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_tar = root / "bad.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                info = tarfile.TarInfo("../evil")
                payload = b"bad"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            with self.assertRaises(ValueError):
                tr.safe_extract_tear(bad_tar, root / "out1")

            good_tar = root / "good.tar.gz"
            with tarfile.open(good_tar, "w:gz") as tf:
                info = tarfile.TarInfo("tear-0.3.1/tear")
                payload = b"#!/bin/sh\necho tear 0.3.1\n"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            extracted = tr.safe_extract_tear(good_tar, root / "out2")
            self.assertTrue(extracted.is_file())
            self.assertTrue(tr.probe_binary(extracted, "0.3.1"))


class NightlyRunnerTests(unittest.TestCase):
    def test_nightly_runs_each_discovered_test_independently(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake = write_fake_tear(
                root / "fake-tear",
                """
import json, sys
from pathlib import Path
args = sys.argv[1:]
out = Path(args[args.index("--out") + 1])
if "--test" not in args:
    out.write_text(json.dumps({"tests": [{"testId": "alpha", "passed": 1}, {"testId": "beta", "passed": 1}]}))
else:
    tid = args[args.index("--test") + 1]
    runs = int(args[args.index("--runs") + 1])
    out.write_text(json.dumps({"tests": [{"testId": tid, "passed": runs, "failedRuns": 0, "failure": None}]}))
""",
            )
            code, merged = tr.run_nightly(
                tear_bin=str(fake),
                target="tear/Cargo.toml",
                no_build=True,
                runs=50,
                time_budget="1m",
                out_dir=root / "out",
            )
            self.assertEqual(code, 0)
            self.assertTrue(merged["ok"])
            self.assertEqual([t["testId"] for t in merged["tests"]], ["alpha", "beta"])
            self.assertEqual([t["passed"] for t in merged["tests"]], [50, 50])
            self.assertEqual(tr.build_issue_payloads(merged, run_url="https://example.org/run/1"), [])

    def test_nightly_catches_zero_run_starvation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake = write_fake_tear(
                root / "fake-tear",
                """
import json, sys
from pathlib import Path
args = sys.argv[1:]
out = Path(args[args.index("--out") + 1])
if "--test" not in args:
    out.write_text(json.dumps({"tests": [{"testId": "t1", "passed": 1}, {"testId": "t2", "passed": 1}]}))
else:
    tid = args[args.index("--test") + 1]
    passed = 100 if tid == "t1" else 0
    out.write_text(json.dumps({"tests": [{"testId": tid, "passed": passed, "failedRuns": 0, "failure": None}]}))
""",
            )
            code, merged = tr.run_nightly(
                tear_bin=str(fake),
                target="tear/Cargo.toml",
                no_build=True,
                runs=100,
                time_budget="1m",
                out_dir=root / "out",
            )
            self.assertEqual(code, 2)
            self.assertFalse(merged["ok"])
            self.assertTrue(any("0 runs" in e for e in merged["infraErrors"]))
            payloads = tr.build_issue_payloads(merged, run_url="https://example.org/run/2")
            self.assertEqual([t for t, _ in payloads], ["tear: nightly infrastructure"])

    def test_nightly_reports_product_failure_with_replay_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake = write_fake_tear(
                root / "fake-tear",
                """
import json, sys
from pathlib import Path
args = sys.argv[1:]
out = Path(args[args.index("--out") + 1])
if "--test" not in args:
    out.write_text(json.dumps({"tests": [{"testId": "models-ledger", "passed": 1}]}))
else:
    out.write_text(json.dumps({"tests": [{
        "testId": "models-ledger",
        "passed": 12,
        "failedRuns": 1,
        "failure": {
            "ident": "assert:balance-conserved",
            "seed": 42,
            "replayToken": "tpbt1_deadbeef",
            "steps": [{"action": "debit", "amount": 100}],
            "message": "balance went negative"
        }
    }]}))
    sys.exit(1)
""",
            )
            code, merged = tr.run_nightly(
                tear_bin=str(fake),
                target="tear/Cargo.toml",
                no_build=True,
                runs=50,
                time_budget="1m",
                out_dir=root / "out",
            )
            self.assertEqual(code, 1)
            self.assertFalse(merged["ok"])
            payloads = tr.build_issue_payloads(merged, run_url="https://example.org/run/3")
            self.assertEqual(len(payloads), 1)
            title, body = payloads[0]
            self.assertEqual(title, "tear: models-ledger assert:balance-conserved")
            self.assertIn("--replay tpbt1_deadbeef", body)
            self.assertIn("https://example.org/run/3", body)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for scripts/tear-runner (Decision 0061), matching real Tear v0.3.1 JSON."""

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

    def test_safe_extract_rejects_traversal_duplicates_oversize_and_extracts_clean_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Traversal
            bad_tar = root / "bad.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                info = tarfile.TarInfo("../evil")
                info.size = 3
                tf.addfile(info, io.BytesIO(b"bad"))
            with self.assertRaises(ValueError):
                tr.safe_extract_tear(bad_tar, root / "out1")

            # Duplicate tear binary
            dup_tar = root / "dup.tar.gz"
            with tarfile.open(dup_tar, "w:gz") as tf:
                for p in ("a/tear", "b/tear"):
                    info = tarfile.TarInfo(p)
                    info.size = 4
                    tf.addfile(info, io.BytesIO(b"1234"))
            with self.assertRaises(ValueError):
                tr.safe_extract_tear(dup_tar, root / "out2")

            # Oversized binary rejected
            big_tar = root / "big.tar.gz"
            with tarfile.open(big_tar, "w:gz") as tf:
                info = tarfile.TarInfo("tear-0.3.1/tear")
                info.size = 100
                tf.addfile(info, io.BytesIO(b"x" * 100))
            with self.assertRaises(ValueError):
                tr.safe_extract_tear(big_tar, root / "out3", max_bytes=32)

            # Clean binary
            good_tar = root / "good.tar.gz"
            with tarfile.open(good_tar, "w:gz") as tf:
                info = tarfile.TarInfo("tear-0.3.1/tear")
                payload = b"#!/bin/sh\necho tear 0.3.1\n"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            extracted = tr.safe_extract_tear(good_tar, root / "out4")
            self.assertTrue(extracted.is_file())
            self.assertTrue(tr.probe_binary(extracted, "0.3.1"))


class NightlyRunnerTests(unittest.TestCase):
    def test_nightly_unwraps_real_v031_multi_test_json_and_runs_independently(self) -> None:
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
    out.write_text(json.dumps({
        "status": "pass",
        "masked": False,
        "tests": [
            {"test": "speech-guard", "status": "pass", "report": {"testId": "speech-guard", "runs": 1, "passed": 1, "failedRuns": 0, "failure": None}},
            {"test": "speech-open-calls", "status": "pass", "report": {"testId": "speech-open-calls", "runs": 1, "passed": 1, "failedRuns": 0, "failure": None}},
        ],
    }))
else:
    tid = args[args.index("--test") + 1]
    runs = int(args[args.index("--runs") + 1])
    out.write_text(json.dumps({
        "status": "pass",
        "tests": [
            {"test": tid, "status": "pass", "report": {"testId": tid, "runs": runs, "passed": runs, "failedRuns": 0, "failure": None}}
        ],
    }))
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
            self.assertEqual([t["testId"] for t in merged["tests"]], ["speech-guard", "speech-open-calls"])
            self.assertEqual([t["passed"] for t in merged["tests"]], [50, 50])
            self.assertEqual(tr.build_issue_payloads(merged, run_url="https://example.org/run/1"), [])

    def test_nightly_catches_zero_run_starvation_in_wrapped_v031_shape(self) -> None:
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
    out.write_text(json.dumps({"tests": [
        {"test": "t1", "status": "pass", "report": {"testId": "t1", "passed": 1, "failedRuns": 0, "failure": None}},
        {"test": "t2", "status": "pass", "report": {"testId": "t2", "passed": 1, "failedRuns": 0, "failure": None}},
    ]}))
else:
    tid = args[args.index("--test") + 1]
    passed = 100 if tid == "t1" else 0
    out.write_text(json.dumps({"tests": [
        {"test": tid, "status": "pass", "report": {"testId": tid, "passed": passed, "failedRuns": 0, "failure": None}}
    ]}))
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
            self.assertEqual([(p["title"], p["issue_type"]) for p in payloads], [("tear: nightly infrastructure", "Task")])

    def test_nightly_parses_real_v031_guided_failure_nested_kind_and_origin(self) -> None:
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
    out.write_text(json.dumps({"tests": [
        {"test": "models-ledger", "status": "pass", "report": {"testId": "models-ledger", "passed": 1, "failedRuns": 0, "failure": None}}
    ]}))
else:
    out.write_text(json.dumps({"tests": [{
        "test": "models-ledger",
        "status": "fail",
        "report": {
            "testId": "models-ledger",
            "passed": 12,
            "failedRuns": 1,
            "lastReplayToken": "tpbt1_fallback",
            "failure": {
                "seed": 42,
                "kind": {
                    "kind": "assert",
                    "step": 2,
                    "phase": "check",
                    "name": "assert:balance-conserved",
                    "message": "balance went negative"
                },
                "origin": {
                    "property": "models-ledger",
                    "operator": "assert:balance-conserved",
                    "kind": "assert"
                },
                "steps": [{"action": "debit", "amount": 100}],
                "replayToken": "tpbt1_deadbeef"
            }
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
            p = payloads[0]
            self.assertEqual(p["title"], "tear: models-ledger assert:balance-conserved")
            self.assertEqual(p["issue_type"], "Bug")
            self.assertIn("--test models-ledger --replay tpbt1_deadbeef", p["body"])
            self.assertIn("balance went negative", p["body"])
            self.assertIn("https://example.org/run/3", p["body"])


if __name__ == "__main__":
    unittest.main()

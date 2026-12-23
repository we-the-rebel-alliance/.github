#!/usr/bin/env python3
"""Guard-protected offline tests for the immutable #31 staged release snapshot API.

All cases use temporary directories, ephemeral synthetic minisign keys and synthetic receipts only. No network,
provider account, repository secret, live key or GitHub service is used. The tests require the pinned minisign 0.11
binary on PATH like the release seal suite.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import release_authority as authority  # noqa: E402
import release_protocol as protocol  # noqa: E402
import release_seal as seal  # noqa: E402
import test_release_seal as base  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def staged_tree_bytes(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def snapshot_call(
    scenario: base.Scenario,
    *,
    staged_dir: Path | None = None,
    candidate_dir: Path | None = None,
    expectations: Path | None = None,
    policy: Path | None = None,
    dependency_lock: Path | str | None = None,
    inventory: Path | None = None,
    exception: Path | None = None,
    bundle_digest: str | None = None,
):
    kwargs = {
        "staged_dir": staged_dir if staged_dir is not None else scenario.staged,
        "candidate_dir": candidate_dir if candidate_dir is not None else scenario.candidate,
        "expectations": expectations if expectations is not None else scenario.expectations,
        "policy": policy if policy is not None else scenario.policy,
        "bundle_digest": bundle_digest if bundle_digest is not None else scenario.bundle_digest,
    }
    if dependency_lock is not False:
        kwargs["dependency_lock"] = str(scenario.lock if dependency_lock is None else dependency_lock)
    if inventory is not None:
        kwargs["inventory"] = inventory
    if exception is not None:
        kwargs["exception"] = exception
    return seal.verify_staged_snapshot(**kwargs)


class CaptureChecks(unittest.TestCase):
    def test_replaced_directory_is_refused_before_descent(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "bundle").mkdir()
            original = os.open

            def replace(name, flags, *args, **kwargs):
                if name == "bundle":
                    (root / "bundle").rename(root / "old")
                    (root / "bundle").mkdir()
                return original(name, flags, *args, **kwargs)

            with mock.patch.object(seal.os, "open", side_effect=replace):
                with self.assertRaisesRegex(protocol.Problem, "changed while opening directory"):
                    seal._capture_tree_bytes(root, "fixture")

    def test_observed_write_or_directory_change_during_read_is_refused(self):
        for change in ("file", "directory"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                item = root / "payload"
                item.write_bytes(b"one")
                original = seal._read_fd_all

                def mutate(fd):
                    content = original(fd)
                    if change == "file":
                        item.write_bytes(b"longer")
                    else:
                        (root / "extra").write_bytes(b"new")
                        info = root.stat()
                        os.utime(root, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
                    return content

                with mock.patch.object(seal, "_read_fd_all", side_effect=mutate):
                    with self.assertRaisesRegex(protocol.Problem, "changed while reading"):
                        seal._capture_tree_bytes(root, "fixture")


class SnapshotFlow(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.scenario = base.Scenario(self.root)

    def prepare_signed(self) -> None:
        self.scenario.prepare_signed()
        self.scenario.seal_signed()

    def test_signed_snapshot_returns_exact_immutable_bytes_records_and_approval_digest(self):
        self.prepare_signed()
        scenario = self.scenario
        before = staged_tree_bytes(scenario.staged)
        created: list[Path] = []
        original_mkdtemp = tempfile.mkdtemp

        def recording_mkdtemp(*args, **kwargs):
            path = Path(original_mkdtemp(*args, **kwargs))
            created.append(path)
            return str(path)

        with mock.patch.object(seal.tempfile, "mkdtemp", side_effect=recording_mkdtemp):
            snapshot = snapshot_call(scenario)
        self.assertTrue(created)
        self.assertTrue(all(not path.exists() for path in created))

        self.assertEqual(dict(snapshot.staged_files), before)
        expected_bundle = {
            name[len("bundle/"):]: data
            for name, data in before.items()
            if name.startswith("bundle/") and "/" not in name[len("bundle/"):]
        }
        expected_verification = {
            name[len("verification/"):]: data
            for name, data in before.items()
            if name.startswith("verification/")
        }
        self.assertEqual(dict(snapshot.bundle_files), expected_bundle)
        self.assertEqual(dict(snapshot.verification_files), expected_verification)
        self.assertEqual(snapshot.seal_bytes, before["seal.json"])
        self.assertEqual(snapshot.seal_record_bytes, before["seal.json"])
        self.assertEqual(snapshot.release_bytes, before["bundle/release.json"])

        seal_record = json.loads(before["seal.json"].decode("utf-8"))
        self.assertEqual(snapshot.seal_record, seal_record)
        validated_bundle = protocol.validate_bundle(
            seal_record["sealed_bundle"],
            as_of=datetime.now(timezone.utc).date(),
        )
        self.assertEqual(snapshot.sealed_bundle, validated_bundle)
        self.assertEqual(
            snapshot.canonical_sealed_bundle_bytes,
            authority.canonical_json(validated_bundle),
        )
        self.assertEqual(snapshot.seal_record_digest, authority.digest_json(validated_bundle))
        self.assertEqual(
            snapshot.seal_record_digest,
            "sha256:" + sha256_bytes(authority.canonical_json(validated_bundle)),
        )
        self.assertEqual(snapshot.bundle_digest, scenario.bundle_digest)
        self.assertEqual(snapshot.release_manifest_sha256, validated_bundle["release_manifest_sha256"])
        self.assertEqual(snapshot.policy_sha256, sha256_bytes(scenario.policy.read_bytes()))
        self.assertEqual(snapshot.expectations_sha256, sha256_bytes(scenario.expectations.read_bytes()))
        self.assertEqual(snapshot.candidate_manifest_sha256, sha256_bytes((scenario.candidate / "candidate.json").read_bytes()))
        self.assertIsNone(snapshot.inventory_sha256)
        self.assertIsNone(snapshot.exception_sha256)
        self.assertEqual(snapshot.release, json.loads(before["bundle/release.json"].decode("utf-8")))

        package = snapshot.package
        self.assertEqual(dict(snapshot.verification_file_digests), package["file_digests"])
        self.assertEqual(snapshot.evidence_digest, package["evidence_digest"])
        identity = snapshot.verification_identity
        verification = package["verification"]
        for field_name in (
            "repository",
            "repository_id",
            "tag",
            "version",
            "commit",
            "profile",
            "workflow",
            "builder",
            "verifier",
            "candidate_digest",
            "candidate_manifest_sha256",
            "expectations_sha256",
            "policy_sha256",
            "run_id",
            "attempt",
        ):
            self.assertEqual(identity[field_name], verification[field_name])
        self.assertEqual(identity["file_digests"], package["file_digests"])
        self.assertEqual(identity["evidence"], package["evidence_entries"])
        for filename, digest in package["file_digests"].items():
            self.assertEqual(sha256_bytes(snapshot.verification_files[filename]), digest)

        with self.assertRaises(AttributeError):
            snapshot.bundle_digest = "0" * 64
        with self.assertRaises(TypeError):
            snapshot.staged_files["seal.json"] = b""
        with self.assertRaises(TypeError):
            snapshot.bundle_files["release.json"] = b""
        with self.assertRaises(TypeError):
            snapshot.verification_files["verification.json"] = b""
        with self.assertRaises(TypeError):
            snapshot.verification_file_digests["verification.json"] = "0" * 64
        changed_record = snapshot.seal_record
        changed_record["bundle_digest"] = "0" * 64
        self.assertNotEqual(snapshot.seal_record["bundle_digest"], "0" * 64)
        changed_bundle = snapshot.sealed_bundle
        changed_bundle["tag"] = "beta-v0.0.1"
        self.assertEqual(snapshot.sealed_bundle["tag"], base.TAG)
        changed_package = snapshot.package
        changed_package["verification"]["run_id"] = 99999
        self.assertNotEqual(snapshot.package["verification"]["run_id"], 99999)
        changed_identity = snapshot.verification_identity
        changed_identity["file_digests"]["verification.json"] = "0" * 64
        self.assertNotEqual(snapshot.verification_identity["file_digests"]["verification.json"], "0" * 64)
        self.assertIsInstance(snapshot.canonical_sealed_bundle_bytes, bytes)
        self.assertNotIn(str(self.root), repr(snapshot))
        for absent in ("staged_dir", "path", "source_path", "temp_dir", "today", "clock"):
            self.assertFalse(hasattr(snapshot, absent))

        # The existing check command retains its digest behaviour and agrees with the snapshot.
        scenario.assert_ok(scenario.check(digest=scenario.bundle_digest))

    def test_pointer_drift_and_byte_drift_after_capture_do_not_affect_snapshot(self):
        self.prepare_signed()
        scenario = self.scenario
        original_payload = (scenario.staged / "bundle" / "example-plugin-0.0.0-beta.tgz").read_bytes()
        original = seal._verify_staged_release
        private_paths: list[Path] = []

        def racing_verifier(args):
            private_path = Path(args.staged_dir)
            private_paths.append(private_path)
            self.assertNotEqual(private_path.resolve(), scenario.staged.resolve())
            # Replace the caller-visible staged directory and its bytes after capture.
            replacement = self.root / "replacement-staged"
            shutil.copytree(scenario.staged, replacement)
            (replacement / "bundle" / "example-plugin-0.0.0-beta.tgz").write_bytes(b"replaced bytes\n")
            (replacement / "seal.json").write_bytes(b'{"changed":true}\n')
            shutil.rmtree(scenario.staged)
            replacement.rename(scenario.staged)
            return original(args)

        with mock.patch.object(seal, "_verify_staged_release", side_effect=racing_verifier):
            snapshot = snapshot_call(scenario)
        self.assertEqual(len(private_paths), 1)
        self.assertFalse(private_paths[0].exists())
        self.assertEqual(snapshot.bundle_files["example-plugin-0.0.0-beta.tgz"], original_payload)
        self.assertNotEqual((scenario.staged / "bundle" / "example-plugin-0.0.0-beta.tgz").read_bytes(), original_payload)
        before_digest = snapshot.seal_record_digest
        before_bytes = snapshot.bundle_files["example-plugin-0.0.0-beta.tgz"]

        # Chmod, mtime and replacing the source pointer with a symlink cannot change the snapshot.
        shutil.rmtree(scenario.staged)
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        scenario.staged.symlink_to(elsewhere, target_is_directory=True)
        self.assertEqual(snapshot.seal_record_digest, before_digest)
        self.assertEqual(snapshot.bundle_files["example-plugin-0.0.0-beta.tgz"], before_bytes)
        with self.assertRaisesRegex(protocol.Problem, "symlink"):
            snapshot_call(scenario)

    def test_private_copy_change_after_validation_is_rejected(self):
        self.prepare_signed()
        scenario = self.scenario
        original = seal._verify_staged_release

        def tampering_verifier(args):
            result = original(args)
            target = Path(args.staged_dir) / "bundle" / "release.json"
            target.write_bytes(target.read_bytes() + b" ")
            return result

        with mock.patch.object(seal, "_verify_staged_release", side_effect=tampering_verifier):
            with self.assertRaisesRegex(protocol.Problem, "changed while verifying"):
                snapshot_call(scenario)
        self.assertTrue((scenario.staged / "bundle" / "release.json").is_file())
        snapshot = snapshot_call(scenario)
        self.assertEqual(snapshot.bundle_digest, scenario.bundle_digest)

    def test_swapping_components_and_metadata_tampering_are_rejected(self):
        self.prepare_signed()
        scenario = self.scenario
        saved = self.root / "saved-staged"
        shutil.copytree(scenario.staged, saved)

        def reset() -> None:
            shutil.rmtree(scenario.staged)
            shutil.copytree(saved, scenario.staged)

        snapshot_call(scenario)
        bundle_payload = scenario.staged / "bundle" / "conformance.json"
        other_payload = scenario.staged / "bundle" / "coverage.json"
        original_bundle_payload = bundle_payload.read_bytes()
        bundle_payload.write_bytes(other_payload.read_bytes())
        other_payload.write_bytes(original_bundle_payload)
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        release_path = scenario.staged / "bundle" / "release.json"
        release_obj = json.loads(release_path.read_text(encoding="utf-8"))
        release_obj["notes"]["features"] = ["swapped metadata"]
        release_path.write_bytes(seal.release_manifest_bytes(release_obj))
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        seal_path = scenario.staged / "seal.json"
        seal_obj = json.loads(seal_path.read_text(encoding="utf-8"))
        for field_name, value in (
            ("expectations_sha256", "0" * 64),
            ("policy_sha256", "0" * 64),
            ("candidate_manifest_sha256", "0" * 64),
            ("bundle_digest", "0" * 64),
        ):
            changed = copy.deepcopy(seal_obj)
            changed[field_name] = value
            base.write_json(seal_path, changed)
            with self.subTest(field=field_name):
                with self.assertRaises(protocol.Problem):
                    snapshot_call(scenario)
        reset()

        verification_path = scenario.staged / "verification" / "verification.json"
        verification_obj = json.loads(verification_path.read_text(encoding="utf-8"))
        verification_obj["run_id"] = 777777
        base.write_json(verification_path, verification_obj)
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        ci_path = scenario.staged / "verification" / "ci-receipt.json"
        installed_path = scenario.staged / "verification" / "installed-evidence.json"
        saved_ci = ci_path.read_bytes()
        saved_installed = installed_path.read_bytes()
        ci_path.write_bytes(saved_installed)
        installed_path.write_bytes(saved_ci)
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        signature_path = scenario.staged / "bundle" / "SHA256SUMS.minisig"
        swapped_signature = scenario.staged / "verification" / "verification.json.minisig"
        saved_signature = signature_path.read_bytes()
        saved_verification_signature = swapped_signature.read_bytes()
        signature_path.write_bytes(saved_verification_signature)
        swapped_signature.write_bytes(saved_signature)
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        evidence_path = scenario.staged / "verification" / "evidence" / "install-observed.json"
        evidence_path.write_bytes(evidence_path.read_bytes() + b"tamper")
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        (scenario.staged / "extra.json").write_text("{}\n", encoding="utf-8")
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        link_path = scenario.staged / "bundle" / "conformance.json"
        link_path.unlink()
        link_path.symlink_to(saved / "bundle" / "conformance.json")
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        with self.assertRaisesRegex(protocol.Problem, "trusted bundle digest"):
            snapshot_call(scenario, bundle_digest="0" * 64)
        with self.assertRaisesRegex(protocol.Problem, "64 lowercase hex characters"):
            snapshot_call(scenario, bundle_digest="not-a-digest")

        other_root = self.root / "other-signed"
        other = base.Scenario(other_root, conformance=b'{"conforms":true,"different":true}\n')
        other.prepare_signed()
        other.seal_signed()
        with self.assertRaisesRegex(protocol.Problem, "candidate"):
            snapshot_call(scenario, candidate_dir=other.candidate)
        with self.assertRaisesRegex(protocol.Problem, "policy"):
            snapshot_call(scenario, policy=other.policy)

    def test_signed_unsigned_and_untrusted_signature_negatives(self):
        self.prepare_signed()
        scenario = self.scenario
        saved = self.root / "saved-signed"
        shutil.copytree(scenario.staged, saved)

        def reset() -> None:
            shutil.rmtree(scenario.staged)
            shutil.copytree(saved, scenario.staged)

        signature_path = scenario.staged / "bundle" / "SHA256SUMS.minisig"
        base.sign_detached(
            scenario.staged / "bundle" / "SHA256SUMS",
            scenario.other_secret,
            f"{base.REPOSITORY} {base.TAG}",
        )
        with self.assertRaisesRegex(protocol.Problem, "not valid for any trusted policy key"):
            snapshot_call(scenario)
        reset()

        signature_path.unlink()
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario)
        reset()

        # Snapshots never accept unsigned bytes when the policy requires minisign.
        unsigned_root = self.root / "unsigned-required"
        unsigned = base.Scenario(unsigned_root)
        unsigned.stage()
        path = unsigned_root / "release-exception.json"
        base.write_json(
            path,
            {
                "id": "EX-1",
                "owner": "maintainers",
                "reason": "Synthetic reviewed exception for tests.",
                "expires": "2098-12-31",
            },
        )
        unsigned.write_expectations(signing_disposition="exception", exception_path=path)
        unsigned.write_receipts()
        unsigned.assert_ok(unsigned.verify())
        unsigned.assert_fail(unsigned.seal(exception=path), "policy requires a signed release")
        self.assertFalse(unsigned.staged.exists())


class SnapshotExceptionFlow(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def exception(self, *, deadline: str = "2099-01-01", expires: str = "2098-12-31", **overrides) -> Path:
        value = {
            "id": "EX-1",
            "owner": "maintainers",
            "reason": "Synthetic reviewed exception for tests.",
            "expires": expires,
        }
        value.update(overrides)
        path = self.root / "release-exception.json"
        base.write_json(path, value)
        return path

    def prepare(self, *, deadline: str = "2099-01-01", expires: str = "2098-12-31", seal_today: str | None = None):
        scenario = base.Scenario(self.root, policy_mode="exception-allowed", deadline=deadline)
        path = self.exception(deadline=deadline, expires=expires)
        scenario.stage()
        scenario.write_expectations(signing_disposition="exception", exception_path=path)
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        scenario.assert_ok(scenario.seal(exception=path, today=seal_today))
        return scenario, path

    def test_exception_snapshot_returns_canonical_bundle_and_rejects_unsigned_mismatches(self):
        scenario, path = self.prepare()
        snapshot = snapshot_call(scenario, exception=path)
        self.assertEqual(snapshot.seal_record["exception_sha256"], sha256_bytes(path.read_bytes()))
        self.assertEqual(snapshot.exception_sha256, sha256_bytes(path.read_bytes()))
        self.assertIsNone(snapshot.inventory_sha256)
        self.assertEqual(snapshot.sealed_bundle["signing"]["disposition"], "exception")
        self.assertIsNone(snapshot.sealed_bundle["signing"]["signature"])
        self.assertNotIn("SHA256SUMS.minisig", snapshot.bundle_files)
        self.assertEqual(snapshot.seal_record_digest, authority.digest_json(snapshot.sealed_bundle))
        self.assertEqual(
            dict(snapshot.verification_file_digests),
            snapshot.package["file_digests"],
        )
        with self.assertRaisesRegex(protocol.Problem, "supply the reviewed exception file"):
            snapshot_call(scenario)
        wrong = self.root / "wrong" / "release-exception.json"
        wrong.parent.mkdir()
        base.write_json(wrong, json.loads(path.read_text(encoding="utf-8")) | {"reason": "changed"})
        with self.assertRaisesRegex(protocol.Problem, "release exception bytes do not match"):
            snapshot_call(scenario, exception=wrong)

        saved = self.root / "saved-exception"
        shutil.copytree(scenario.staged, saved)
        (scenario.staged / "bundle" / "SHA256SUMS.minisig").write_bytes(b"unsigned exception with signature\n")
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario, exception=path)
        shutil.rmtree(scenario.staged)
        shutil.copytree(saved, scenario.staged)
        (scenario.staged / "bundle" / "SHA256SUMS").write_bytes(b"changed sums\n")
        with self.assertRaises(protocol.Problem):
            snapshot_call(scenario, exception=path)

    def test_expired_exception_and_caller_clock_or_trust_overrides_are_refused(self):
        scenario, path = self.prepare(
            deadline="2020-01-01",
            expires="2020-01-01",
            seal_today="2019-12-31",
        )
        with self.assertRaisesRegex(protocol.Problem, "expired"):
            snapshot_call(scenario, exception=path)

        parameters = inspect.signature(seal.verify_staged_snapshot).parameters
        self.assertEqual(
            set(parameters),
            {
                "staged_dir",
                "candidate_dir",
                "expectations",
                "policy",
                "bundle_digest",
                "dependency_lock",
                "inventory",
                "exception",
            },
        )
        with self.assertRaises(TypeError):
            seal.verify_staged_snapshot(
                staged_dir=scenario.staged,
                candidate_dir=scenario.candidate,
                expectations=scenario.expectations,
                policy=scenario.policy,
                bundle_digest=scenario.bundle_digest,
                exception=path,
                today="2099-01-01",
            )
        with self.assertRaises(TypeError):
            seal.verify_staged_snapshot(
                staged_dir=scenario.staged,
                candidate_dir=scenario.candidate,
                expectations=scenario.expectations,
                policy=scenario.policy,
                bundle_digest=scenario.bundle_digest,
                exception=path,
                public_key=scenario.release_public,
            )


if __name__ == "__main__":
    unittest.main()

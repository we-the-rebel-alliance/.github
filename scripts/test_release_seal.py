#!/usr/bin/env python3
"""Tests for scripts/release_seal.py on the shared #30 release contract.

Every minisign key is generated ephemerally in a temporary directory. The tests require the established minisign
0.11 prerequisite instead of skipping when it is absent; CI installs it by pinned version and SHA-256. No repository
secret, live provider, network service or GitHub workflow is read or changed.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import release_protocol as protocol  # noqa: E402
import release_seal as seal  # noqa: E402

WORKFLOW_REPOSITORY = "we-the-rebel-alliance/.github"
WORKFLOW_PATH = ".github/workflows/release.yml"
WORKFLOW_COMMIT = "f" * 40
CI_WORKFLOW_PATH = ".github/workflows/ci.yml"
CI_WORKFLOW_COMMIT = "c" * 40
COMMIT = "e" * 40
REPOSITORY = "example/plugin"
TAG = "beta-v0.0.0"
VERSION = "0.0.0-beta"
BUILDER_ID = "build-job"
VERIFIER_ID = "independent-verifier"
CI_AUTHORITY_ID = "ci-authority"
ADAPTER_ID = "isolated-adapter"
ADAPTER_DIGEST = "ab" * 32
CI_RUN_ID = 300
CI_ATTEMPT = 2
CI_APP_ID = 15368
CI_JOB_ID = 9001
CI_JOBS = [{"id": CI_JOB_ID, "name": "ci", "category": "ci"}]
INSTALLED_RUN_ID = 400
INSTALLED_ATTEMPT = 1
DEFAULT_CI_PUBLIC = "RW" + "B" * 54
DEFAULT_ADAPTER_PUBLIC = "RW" + "C" * 54

TRUSTED_CHECKS = [
    {"name": "ci", "category": "ci"},
    {"name": "plugin-conformance", "category": "plugin-conformance"},
    {"name": "plugin-install", "category": "plugin-install"},
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, value, *, pretty: bool = True) -> None:
    if pretty:
        text = json.dumps(value, sort_keys=True, indent=2) + "\n"
    else:
        text = json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
    path.write_text(text, encoding="utf-8")


def require_minisign() -> str:
    binary = os.environ.get("MINISIGN") or shutil.which("minisign")
    if not binary:
        raise AssertionError("minisign 0.11 is a mandatory test prerequisite (pinned by version and SHA-256 in CI)")
    result = subprocess.run([binary, "-v"], capture_output=True, text=True)
    first = (result.stdout or result.stderr).splitlines()[0] if (result.stdout or result.stderr) else ""
    if result.returncode != 0 or not first.startswith("minisign 0.11"):
        raise AssertionError(f"minisign 0.11 is required; observed {first!r}")
    return binary


def make_keypair(directory: Path, name: str) -> tuple[str, Path]:
    binary = require_minisign()
    public = directory / f"{name}.pub"
    secret = directory / f"{name}.key"
    result = subprocess.run([binary, "-G", "-W", "-p", str(public), "-s", str(secret)], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"minisign key generation failed: {result.stderr or result.stdout}")
    key_line = next(line for line in public.read_text(encoding="utf-8").splitlines() if line.startswith("RW"))
    return key_line, secret


def sign_detached(path: Path, secret: Path, comment: str) -> Path:
    binary = require_minisign()
    signature = Path(str(path) + ".minisig")
    if signature.exists():
        signature.unlink()
    result = subprocess.run(
        [binary, "-S", "-s", str(secret), "-m", str(path), "-x", str(signature), "-t", comment],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"minisign signing failed: {result.stderr or result.stdout}")
    return signature


def make_tar_gz(version: str = VERSION, *, unsafe: str = "") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        if unsafe == "symlink":
            info = tarfile.TarInfo("package/link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
        files = {
            "package/package.json": (json.dumps({"name": "example-plugin", "version": version}) + "\n").encode("utf-8"),
            "package/dist/index.js": b"export const example = true;\n",
        }
        if unsafe == "traversal":
            files["../escape.txt"] = b"escape\n"
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def plugin_payload(directory: Path, *, tarball: bytes | None = None, conformance: bytes | None = None) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "example-plugin-0.0.0-beta.tgz": tarball if tarball is not None else make_tar_gz(),
        "conformance.json": conformance if conformance is not None else b'{"conforms":true}\n',
        "coverage.json": b'{"covered":true}\n',
        "evaluation.json": b'{"passed":true}\n',
    }
    for name, content in files.items():
        (directory / name).write_bytes(content)
    return files


def plugin_metadata(pack_digest: str = "a" * 64) -> dict:
    return {
        "schema": seal.SCHEMA_METADATA,
        "version_source": {"file": "package.json", "field": "version"},
        "toolchain": ["node@24.0.0", "python@3.12.3"],
        "notes": {"features": ["Adds a synthetic feature."], "fixes": [], "breaks": [], "migration": []},
        "targets": ["universal"],
        "files": {
            "example-plugin-0.0.0-beta.tgz": {"role": "tarball", "target": "universal"},
            "conformance.json": {"role": "conformance", "target": "universal"},
            "coverage.json": {"role": "coverage", "target": "universal"},
            "evaluation.json": {"role": "evaluation", "target": "universal"},
        },
        "images": [],
        "dependencies": [],
        "sbom": None,
        "pack_digest": pack_digest,
    }


def staged_dependency() -> dict:
    return {
        "schema": "staged-dependency.v1",
        "repository": "example/dependency",
        "tag": "beta-v0.0.0",
        "version": "0.0.0-beta",
        "commit": "d" * 40,
        "release_manifest_sha256": "c" * 64,
        "assets": [
            {"name": "SHA256SUMS", "bytes": 10, "sha256": "b" * 64},
            {"name": "release.json", "bytes": 20, "sha256": "c" * 64},
        ],
    }


def make_policy(
    verifier_public: str,
    release_public: str,
    ci_public: str = DEFAULT_CI_PUBLIC,
    adapter_public: str = DEFAULT_ADAPTER_PUBLIC,
    *,
    mode: str = "required",
    deadline: str | None = None,
    checks: list[dict] | None = None,
    ci_event: str = "push",
    adapter_digest: str = ADAPTER_DIGEST,
) -> dict:
    return {
        "schema": seal.SCHEMA_POLICY,
        "repository": REPOSITORY,
        "profile": "plugin",
        "require_dependency_lock": True,
        "ci_event": ci_event,
        "allowed_storage_kinds": ["content-addressed"],
        "allowed_ci_authorities": [{"id": CI_AUTHORITY_ID, "public_key": ci_public}],
        "allowed_isolated_adapters": [
            {"id": ADAPTER_ID, "public_key": adapter_public, "adapter_digest": adapter_digest}
        ],
        "allowed_ci_workflows": [
            {"repository": WORKFLOW_REPOSITORY, "path": CI_WORKFLOW_PATH, "commit": CI_WORKFLOW_COMMIT}
        ],
        "allowed_build_workflows": [
            {"repository": WORKFLOW_REPOSITORY, "path": WORKFLOW_PATH, "commit": WORKFLOW_COMMIT}
        ],
        "allowed_verifiers": [{"id": VERIFIER_ID, "public_key": verifier_public}],
        "required_checks": checks if checks is not None else copy.deepcopy(TRUSTED_CHECKS),
        "signing": {
            "mode": mode,
            "allowed_public_keys": [{"id": "release-key-1", "public_key": release_public}],
            "exception_deadline": deadline,
        },
    }


class Scenario:
    def __init__(self, root: Path, *, policy_mode: str = "required", deadline: str | None = None, conformance: bytes | None = None):
        self.root = root
        self.payload = root / "payload"
        self.files = plugin_payload(self.payload, conformance=conformance)
        self.metadata = root / "metadata.json"
        write_json(self.metadata, plugin_metadata())
        self.lock = root / "release-dependencies.json"
        write_json(self.lock, staged_dependency())
        self.release_public, self.release_secret = make_keypair(root, "release")
        self.verifier_public, self.verifier_secret = make_keypair(root, "verifier")
        self.ci_public, self.ci_secret = make_keypair(root, "ci")
        self.adapter_public, self.adapter_secret = make_keypair(root, "adapter")
        self.other_public, self.other_secret = make_keypair(root, "other")
        self.policy = root / "policy.json"
        write_json(
            self.policy,
            make_policy(
                self.verifier_public,
                self.release_public,
                self.ci_public,
                self.adapter_public,
                mode=policy_mode,
                deadline=deadline,
            ),
        )
        self.candidate = root / "candidate"
        self.expectations = root / "expectations.json"
        self.verification = root / "verification-package"
        self.staged = root / "staged"
        self.inventory = root / "inventory.json"
        self.ci_receipt = root / "ci-receipt.json"
        self.installed_evidence = root / "installed-evidence.json"
        self.receipt_evidence_dir = root / "receipt-evidence"
        self.receipt_evidence_dir.mkdir()
        self.bundle_digest = ""
        self.digest = ""
        self.candidate_record: dict = {}

    def run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "release_seal.py"), *args],
            capture_output=True,
            text=True,
            env=dict(os.environ),
        )

    def assert_ok(self, result: subprocess.CompletedProcess) -> subprocess.CompletedProcess:
        if result.returncode != 0:
            raise AssertionError(f"command failed ({result.returncode}):\nstdout={result.stdout}\nstderr={result.stderr}")
        return result

    def assert_fail(self, result: subprocess.CompletedProcess, contains: str = "") -> subprocess.CompletedProcess:
        if result.returncode == 0:
            raise AssertionError(f"command unexpectedly passed:\nstdout={result.stdout}\nstderr={result.stderr}")
        if contains and contains not in result.stderr:
            raise AssertionError(f"stderr did not contain {contains!r}:\n{result.stderr}")
        return result

    def policy_doc(self, **kwargs) -> dict:
        return make_policy(self.verifier_public, self.release_public, self.ci_public, self.adapter_public, **kwargs)

    def stage_result(self, out: Path | None = None) -> subprocess.CompletedProcess:
        return self.run(
            "candidate",
            "--payload-dir", str(self.payload),
            "--out", str(out if out is not None else self.candidate),
            "--repository", REPOSITORY,
            "--repository-id", "123",
            "--tag", TAG,
            "--version", VERSION,
            "--commit", COMMIT,
            "--profile", "plugin",
            "--workflow-ref", f"{WORKFLOW_REPOSITORY}/{WORKFLOW_PATH}@refs/heads/master",
            "--workflow-sha", WORKFLOW_COMMIT,
            "--builder-id", BUILDER_ID,
            "--run-id", "101",
            "--run-attempt", "1",
            "--metadata", str(self.metadata),
            "--dependency-lock", str(self.lock),
        )

    def stage(self) -> subprocess.CompletedProcess:
        result = self.assert_ok(self.stage_result())
        self.digest = result.stdout.strip()
        self.candidate_record = json.loads((self.candidate / "candidate.json").read_text(encoding="utf-8"))
        return result

    def write_expectations(
        self,
        *,
        signing_disposition: str = "minisign",
        exception_path: Path | None = None,
        inventory_sha256: str | None = None,
        policy_path: Path | None = None,
        overrides: dict | None = None,
    ) -> dict:
        record = self.candidate_record
        policy_file = policy_path if policy_path is not None else self.policy
        exception_sha = sha256_bytes(exception_path.read_bytes()) if exception_path is not None else None
        expectations = {
            "schema": seal.SCHEMA_EXPECTATIONS,
            "repository": record["repository"],
            "repository_id": record["repository_id"],
            "tag": record["tag"],
            "version": record["version"],
            "commit": record["commit"],
            "profile": record["profile"],
            "workflow": record["workflow"],
            "builder": record["builder"],
            "verifier_id": VERIFIER_ID,
            "ci": {
                "workflow": {
                    "repository": WORKFLOW_REPOSITORY,
                    "path": CI_WORKFLOW_PATH,
                    "commit": CI_WORKFLOW_COMMIT,
                },
                "issuing_app_id": CI_APP_ID,
                "run_id": CI_RUN_ID,
                "run_attempt": CI_ATTEMPT,
                "jobs": copy.deepcopy(CI_JOBS),
            },
            "installed_test": {"run_id": INSTALLED_RUN_ID, "attempt": INSTALLED_ATTEMPT},
            "candidate_digest": record["candidate_digest"],
            "upstream_lock": record["upstream_lock"],
            "policy_sha256": sha256_bytes(policy_file.read_bytes()),
            "inventory_sha256": inventory_sha256,
            "signing": {"disposition": signing_disposition, "exception_sha256": exception_sha},
        }
        if overrides:
            expectations.update(overrides)
        write_json(self.expectations, expectations)
        return expectations

    def write_receipts(self) -> None:
        for name, content in {
            "conformance-observed.json": b'{"check":"plugin-conformance","exit_code":0}\n',
            "install-observed.json": b'{"check":"plugin-install","exit_code":0,"isolated":true}\n',
        }.items():
            (self.receipt_evidence_dir / name).write_bytes(content)
        evidence_entries = [
            {
                "name": name,
                "bytes": len(content),
                "sha256": sha256_bytes(content),
                "storage": {"kind": "content-addressed", "locator": f"isolated-store://example/{name}"},
            }
            for name, content in sorted(
                {
                    "conformance-observed.json": b'{"check":"plugin-conformance","exit_code":0}\n',
                    "install-observed.json": b'{"check":"plugin-install","exit_code":0,"isolated":true}\n',
                }.items()
            )
        ]
        ci = {
            "schema": seal.SCHEMA_CI_RECEIPT,
            "authority": {"id": CI_AUTHORITY_ID},
            "repository": REPOSITORY,
            "repository_id": 123,
            "commit": COMMIT,
            "event": "push",
            "workflow": json.loads(self.expectations.read_text(encoding="utf-8"))["ci"]["workflow"],
            "issuing_app_id": CI_APP_ID,
            "run_id": CI_RUN_ID,
            "run_attempt": CI_ATTEMPT,
            "read_only": True,
            "observed_at": "2026-12-22T12:00:00Z",
            "jobs": [
                {"id": job["id"], "name": job["name"], "category": job["category"], "conclusion": "success"}
                for job in CI_JOBS
            ],
        }
        write_json(self.ci_receipt, ci)
        sign_detached(self.ci_receipt, self.ci_secret, f"ci {COMMIT}")
        installed = {
            "schema": seal.SCHEMA_INSTALLED_EVIDENCE,
            "producer": {"id": ADAPTER_ID},
            "provenance": {
                "kind": "isolated-installed-test",
                "isolated": True,
                "synthetic": False,
                "adapter": {"id": ADAPTER_ID, "digest": ADAPTER_DIGEST},
            },
            "repository": self.candidate_record["repository"],
            "repository_id": self.candidate_record["repository_id"],
            "tag": self.candidate_record["tag"],
            "version": self.candidate_record["version"],
            "commit": self.candidate_record["commit"],
            "profile": self.candidate_record["profile"],
            "workflow": self.candidate_record["workflow"],
            "candidate_digest": self.candidate_record["candidate_digest"],
            "candidate_manifest_sha256": sha256_bytes((self.candidate / "candidate.json").read_bytes()),
            "expectations_sha256": sha256_bytes(self.expectations.read_bytes()),
            "policy_sha256": sha256_bytes(self.policy.read_bytes()),
            "upstream_lock": self.candidate_record["upstream_lock"],
            "run_id": INSTALLED_RUN_ID,
            "attempt": INSTALLED_ATTEMPT,
            "tools": [{"name": "node", "version": "24.0.0"}, {"name": "isolated-adapter", "version": "1"}],
            "checks": [
                {
                    "name": "plugin-conformance",
                    "category": "plugin-conformance",
                    "conclusion": "success",
                    "exit_code": 0,
                    "reviewed": True,
                    "evidence_files": ["conformance-observed.json"],
                },
                {
                    "name": "plugin-install",
                    "category": "plugin-install",
                    "conclusion": "success",
                    "exit_code": 0,
                    "reviewed": True,
                    "evidence_files": ["install-observed.json"],
                },
            ],
            "evidence": evidence_entries,
        }
        write_json(self.installed_evidence, installed)
        sign_detached(self.installed_evidence, self.adapter_secret, f"installed {self.candidate_record['candidate_digest']}")

    def rewrite_ci(self, changes: dict | None = None, *, signer: Path | None = None, remove_signature: bool = False) -> None:
        obj = json.loads(self.ci_receipt.read_text(encoding="utf-8"))
        if changes:
            obj.update(changes)
        write_json(self.ci_receipt, obj)
        if remove_signature:
            sig = Path(str(self.ci_receipt) + ".minisig")
            if sig.exists():
                sig.unlink()
        else:
            sign_detached(self.ci_receipt, signer if signer is not None else self.ci_secret, f"ci {COMMIT}")

    def rewrite_installed(
        self,
        *,
        changes: dict | None = None,
        checks: list[dict] | None = None,
        provenance: dict | None = None,
        signer: Path | None = None,
        remove_signature: bool = False,
    ) -> None:
        obj = json.loads(self.installed_evidence.read_text(encoding="utf-8"))
        if changes:
            obj.update(changes)
        if checks is not None:
            obj["checks"] = checks
        if provenance is not None:
            obj["provenance"] = provenance
        write_json(self.installed_evidence, obj)
        if remove_signature:
            sig = Path(str(self.installed_evidence) + ".minisig")
            if sig.exists():
                sig.unlink()
        else:
            sign_detached(
                self.installed_evidence,
                signer if signer is not None else self.adapter_secret,
                f"installed {self.candidate_record['candidate_digest']}",
            )

    def verify(
        self,
        *,
        key: Path | None = None,
        expectations: Path | None = None,
        policy: Path | None = None,
        inventory: Path | None = None,
        dependency_lock: Path | None | bool = None,
        out: Path | None = None,
        ci_receipt: Path | None | bool = None,
        installed_evidence: Path | None | bool = None,
        evidence_dir: Path | None | bool = None,
    ) -> subprocess.CompletedProcess:
        args = [
            "verify",
            "--candidate-dir", str(self.candidate),
            "--expectations", str(expectations if expectations is not None else self.expectations),
            "--policy", str(policy if policy is not None else self.policy),
            "--verifier-key", str(key if key is not None else self.verifier_secret),
            "--run-id", "202",
            "--run-attempt", "1",
            "--out", str(out if out is not None else self.verification),
        ]
        if dependency_lock is not False:
            args.extend(["--dependency-lock", str(self.lock if dependency_lock is None else dependency_lock)])
        if ci_receipt is not False:
            args.extend(["--ci-receipt", str(self.ci_receipt if ci_receipt is None else ci_receipt)])
        if installed_evidence is not False:
            args.extend(["--installed-evidence", str(self.installed_evidence if installed_evidence is None else installed_evidence)])
        if evidence_dir is not False:
            args.extend(["--evidence-dir", str(self.receipt_evidence_dir if evidence_dir is None else evidence_dir)])
        if inventory is not None:
            args.extend(["--inventory", str(inventory)])
        return self.run(*args)

    def seal(
        self,
        *,
        signing_key: Path | None = None,
        signing_public: str | None = None,
        exception: Path | None = None,
        dependency_lock: Path | None | bool = None,
        today: str | None = None,
        policy: Path | None = None,
        expectations: Path | None = None,
        inventory: Path | None = None,
        candidate_dir: Path | None = None,
        verification_dir: Path | None = None,
        out: Path | None = None,
    ) -> subprocess.CompletedProcess:
        args = [
            "seal",
            "--candidate-dir", str(candidate_dir if candidate_dir is not None else self.candidate),
            "--expectations", str(expectations if expectations is not None else self.expectations),
            "--verification-dir", str(verification_dir if verification_dir is not None else self.verification),
            "--policy", str(policy if policy is not None else self.policy),
            "--out", str(out if out is not None else self.staged),
        ]
        if dependency_lock is not False:
            args.extend(["--dependency-lock", str(self.lock if dependency_lock is None else dependency_lock)])
        if signing_key is not None:
            args.extend(["--signing-key", str(signing_key)])
        if signing_public is not None:
            args.extend(["--signing-public-key", signing_public])
        if exception is not None:
            args.extend(["--exception", str(exception)])
        if inventory is not None:
            args.extend(["--inventory", str(inventory)])
        if today is not None:
            args.extend(["--today", today])
        result = self.run(*args)
        if result.returncode == 0:
            self.bundle_digest = result.stdout.strip()
        return result

    def check(
        self,
        *,
        staged_dir: Path | None = None,
        candidate_dir: Path | None = None,
        expectations: Path | None = None,
        policy: Path | None = None,
        dependency_lock: Path | None | bool = None,
        inventory: Path | None = None,
        exception: Path | None = None,
        digest: str | bool | None = None,
        today: str | None = None,
    ) -> subprocess.CompletedProcess:
        args = [
            "check",
            "--staged-dir", str(staged_dir if staged_dir is not None else self.staged),
            "--candidate-dir", str(candidate_dir if candidate_dir is not None else self.candidate),
            "--expectations", str(expectations if expectations is not None else self.expectations),
            "--policy", str(policy if policy is not None else self.policy),
        ]
        if dependency_lock is not False:
            args.extend(["--dependency-lock", str(self.lock if dependency_lock is None else dependency_lock)])
        if digest is not False:
            value = self.bundle_digest if digest is None else digest
            if value is not None:
                args.extend(["--bundle-digest", str(value)])
        if inventory is not None:
            args.extend(["--inventory", str(inventory)])
        if exception is not None:
            args.extend(["--exception", str(exception)])
        if today is not None:
            args.extend(["--today", today])
        return self.run(*args)

    def prepare_signed(self) -> None:
        self.stage()
        self.write_expectations()
        self.write_receipts()
        self.assert_ok(self.verify())

    def seal_signed(self) -> subprocess.CompletedProcess:
        return self.assert_ok(
            self.seal(signing_key=self.release_secret, signing_public=self.release_public, dependency_lock=self.lock)
        )


class FullFlow(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.scenario = Scenario(self.root)

    def test_required_minisign_0_11_is_available(self):
        self.assertIn("minisign 0.11", subprocess.run([require_minisign(), "-v"], capture_output=True, text=True).stdout)

    def test_signed_flow_uses_genuine_producer_receipts_and_persists_evidence(self):
        scenario = self.scenario
        scenario.prepare_signed()
        package = scenario.verification
        self.assertEqual(
            {child.name for child in package.iterdir()},
            {
                "ci-receipt.json", "ci-receipt.json.minisig",
                "installed-evidence.json", "installed-evidence.json.minisig",
                "observations.json", "observations.json.minisig",
                "verification.json", "verification.json.minisig",
                "evidence",
            },
        )
        observations = json.loads((package / "observations.json").read_text(encoding="utf-8"))
        self.assertEqual(observations["ci_receipt_sha256"], sha256_bytes((package / "ci-receipt.json").read_bytes()))
        self.assertEqual(observations["installed_evidence_sha256"], sha256_bytes((package / "installed-evidence.json").read_bytes()))
        self.assertEqual({check["source"] for check in observations["checks"]}, {"ci", "installed"})
        installed_check = next(check for check in observations["checks"] if check["name"] == "plugin-install")
        self.assertEqual(installed_check["exit_code"], 0)
        self.assertTrue(installed_check["reviewed"])
        self.assertTrue((package / "observations.json.minisig").is_file())
        self.assertTrue((package / "verification.json.minisig").is_file())
        verification = json.loads((package / "verification.json").read_text(encoding="utf-8"))
        issuers = {check["issuer"] for check in verification["checks"]}
        self.assertEqual(issuers, {CI_AUTHORITY_ID, ADAPTER_ID})

        result = scenario.seal_signed()
        bundle_digest = result.stdout.strip()
        self.assertRegex(bundle_digest, r"^[0-9a-f]{64}$")
        self.assertEqual({child.name for child in scenario.staged.iterdir()}, {"bundle", "seal.json", "verification"})
        bundle_dir = scenario.staged / "bundle"
        release = json.loads((bundle_dir / "release.json").read_text(encoding="utf-8"))
        self.assertEqual((bundle_dir / "release.json").read_bytes(), seal.release_manifest_bytes(release))
        protocol.validate_release(release, as_of="2026-12-22")
        foreign = json.loads((scenario.staged / "seal.json").read_text(encoding="utf-8"))
        bundle = foreign["sealed_bundle"]
        protocol.validate_bundle(bundle, as_of="2026-12-22")
        protocol.validate_release_against_bundle(release, bundle, as_of="2026-12-22")
        self.assertEqual(foreign["ci_receipt_sha256"], sha256_bytes((package / "ci-receipt.json").read_bytes()))
        self.assertEqual(foreign["installed_evidence_sha256"], sha256_bytes((package / "installed-evidence.json").read_bytes()))
        self.assertEqual(foreign["observations_sha256"], sha256_bytes((package / "observations.json").read_bytes()))
        self.assertEqual(foreign["verification_sha256"], sha256_bytes((package / "verification.json").read_bytes()))
        self.assertEqual(foreign["expectations_sha256"], sha256_bytes(scenario.expectations.read_bytes()))
        self.assertEqual(foreign["policy_sha256"], sha256_bytes(scenario.policy.read_bytes()))
        evidence_entries = [
            {"name": path.name, "bytes": path.stat().st_size, "sha256": sha256_bytes(path.read_bytes())}
            for path in sorted((package / "evidence").iterdir(), key=lambda item: item.name)
        ]
        self.assertEqual(foreign["evidence_digest"], protocol.bundle_digest(evidence_entries))
        self.assertEqual(foreign["bundle_digest"], bundle["bundle_digest"])
        self.assertEqual(bundle_digest, foreign["bundle_digest"])
        scenario.assert_ok(scenario.check(today="2026-12-22"))

    def test_missing_or_static_synthetic_and_broken_installed_observations_rejected(self):
        scenario = self.scenario
        scenario.stage()
        scenario.write_expectations()
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        shutil.rmtree(scenario.verification)

        scenario.assert_fail(scenario.verify(ci_receipt=False), "ci-receipt")
        scenario.assert_fail(scenario.verify(installed_evidence=False), "installed-evidence")
        scenario.assert_fail(scenario.verify(evidence_dir=False), "evidence-dir")

        static_provenance = {
            "kind": "static-fixture",
            "isolated": False,
            "synthetic": False,
            "adapter": {"id": ADAPTER_ID, "digest": ADAPTER_DIGEST},
        }
        scenario.rewrite_installed(provenance=static_provenance)
        scenario.assert_fail(scenario.verify(), "static or synthetic fixture proofs are ineligible")
        synthetic_provenance = {
            "kind": "isolated-installed-test",
            "isolated": True,
            "synthetic": True,
            "adapter": {"id": ADAPTER_ID, "digest": ADAPTER_DIGEST},
        }
        scenario.rewrite_installed(provenance=synthetic_provenance)
        scenario.assert_fail(scenario.verify(), "synthetic fixtures cannot be promoted")

        scenario.write_receipts()
        broken_success = json.loads(scenario.installed_evidence.read_text(encoding="utf-8"))
        broken_success["checks"][1]["exit_code"] = 1
        scenario.rewrite_installed(checks=broken_success["checks"])
        scenario.assert_fail(scenario.verify(), "successful conclusion requires observed exit_code 0")
        broken_failure = copy.deepcopy(broken_success["checks"])
        broken_failure[1]["conclusion"] = "failure"
        scenario.rewrite_installed(checks=broken_failure)
        scenario.assert_fail(scenario.verify(), "failed observations")

        scenario.write_receipts()
        scenario.rewrite_installed(remove_signature=True)
        scenario.assert_fail(scenario.verify(), "does not exist")
        scenario.write_receipts()
        scenario.rewrite_installed(signer=scenario.other_secret)
        scenario.assert_fail(scenario.verify(), "not valid for the trusted isolated adapter")
        scenario.write_receipts()
        scenario.rewrite_ci(remove_signature=True)
        scenario.assert_fail(scenario.verify(), "does not exist")
        scenario.write_receipts()
        scenario.rewrite_ci(signer=scenario.other_secret)
        scenario.assert_fail(scenario.verify(), "not valid for the trusted CI authority")
        self.assertFalse(scenario.verification.exists())

    def test_ci_receipt_must_bind_approved_repo_event_commit_workflow_attempt_jobs(self):
        scenario = self.scenario
        scenario.stage()
        scenario.write_expectations()
        scenario.write_receipts()
        build_workflow = json.loads(scenario.expectations.read_text(encoding="utf-8"))["workflow"]
        cases = [
            ({"event": "pull_request"}, "approved policy event"),
            ({"repository": "example/other"}, "approved repository"),
            ({"commit": "1" * 40}, "approved commit"),
            ({"workflow": build_workflow}, "independently approved CI workflow"),
            ({"issuing_app_id": 12345}, "approved CI App ID"),
            ({"read_only": False}, "read_only must be true"),
            ({"run_attempt": 9}, "run id or attempt"),
            ({"jobs": [{"id": CI_JOB_ID, "name": "other", "category": "ci", "conclusion": "success"}]}, "exact job ids, names and categories"),
            ({"jobs": [{"id": CI_JOB_ID + 1, "name": "ci", "category": "ci", "conclusion": "success"}]}, "exact job ids, names and categories"),
            ({"jobs": [{"id": CI_JOB_ID, "name": "ci", "category": "ci", "conclusion": "skipped"}]}, "non-successful job"),
        ]
        for changes, expected in cases:
            with self.subTest(changes=changes):
                scenario.write_receipts()
                scenario.rewrite_ci(changes=changes)
                scenario.assert_fail(scenario.verify(), expected)
                self.assertFalse(scenario.verification.exists())
        scenario.write_receipts()
        policy = scenario.policy_doc()
        policy["allowed_verifiers"][0]["public_key"] = scenario.ci_public
        with self.assertRaises(protocol.Problem):
            seal.validate_policy_obj(policy)
        policy = scenario.policy_doc()
        policy["allowed_verifiers"][0]["id"] = CI_AUTHORITY_ID
        with self.assertRaises(protocol.Problem):
            seal.validate_policy_obj(policy)

    def test_ci_workflow_is_configurable_distinct_from_candidate_build_workflow(self):
        scenario = self.scenario
        scenario.stage()
        candidate_workflow = scenario.candidate_record["workflow"]
        scenario.write_expectations()
        expectations = json.loads(scenario.expectations.read_text(encoding="utf-8"))
        self.assertNotEqual(expectations["ci"]["workflow"], candidate_workflow)
        self.assertNotEqual(expectations["workflow"], expectations["ci"]["workflow"])
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        shutil.rmtree(scenario.verification)
        # An expectations CI workflow outside the trusted policy CI workflows is refused.
        scenario.write_expectations(
            overrides={"ci": {**expectations["ci"], "workflow": candidate_workflow}}
        )
        scenario.assert_fail(scenario.verify(), "CI workflow is not allowed by the policy")

    def test_installed_test_run_and_attempt_are_coordinator_allocated_and_supersede_old_receipts(self):
        scenario = self.scenario
        scenario.prepare_signed()
        shutil.rmtree(scenario.verification)
        expectations = json.loads(scenario.expectations.read_text(encoding="utf-8"))
        new_allocation = {
            "run_id": expectations["installed_test"]["run_id"] + 1,
            "attempt": expectations["installed_test"]["attempt"] + 1,
        }
        scenario.write_expectations(overrides={"installed_test": new_allocation})
        # The old successful receipt for the same candidate bytes is now superseded by the fresh allocation.
        scenario.assert_fail(scenario.verify(), "stale or superseded")
        self.assertFalse(scenario.verification.exists())
        # The adapter receipt must carry the independent coordinator allocation, not only its own run metadata.
        scenario.write_receipts()
        scenario.rewrite_installed(changes={"run_id": new_allocation["run_id"], "attempt": new_allocation["attempt"] - 1})
        scenario.assert_fail(scenario.verify(), "stale or superseded")
        scenario.rewrite_installed(changes={"run_id": new_allocation["run_id"], "attempt": new_allocation["attempt"]})
        scenario.assert_ok(scenario.verify())

    def test_unsupported_caller_script_check_has_no_genuine_observation(self):
        scenario = self.scenario
        checks = copy.deepcopy(TRUSTED_CHECKS) + [{"name": "caller-script", "category": "plugin-install"}]
        write_json(scenario.policy, scenario.policy_doc(checks=checks))
        scenario.stage()
        scenario.write_expectations()
        scenario.write_receipts()
        scenario.assert_fail(scenario.verify(), "missing genuine installed observation for required check")

    def test_verify_rejects_expectations_policy_key_and_lock_mismatches(self):
        scenario = self.scenario
        scenario.stage()
        scenario.write_expectations()
        scenario.write_receipts()
        scenario.assert_fail(scenario.verify(key=scenario.other_secret), "does not match the allowed verifier public key")
        scenario.write_expectations(overrides={"candidate_digest": "sha256:" + "0" * 64})
        scenario.assert_fail(scenario.verify(), "candidate digest does not match")
        scenario.write_expectations(overrides={"commit": "1" * 40})
        scenario.assert_fail(scenario.verify(), "candidate commit does not match")
        scenario.write_expectations(overrides={"verifier_id": BUILDER_ID})
        scenario.assert_fail(scenario.verify(), "must differ from the builder identity")
        scenario.write_expectations()
        policy = scenario.policy_doc(ci_event="workflow_dispatch")
        write_json(scenario.policy, policy)
        scenario.assert_fail(scenario.verify(), "policy digest does not match")
        write_json(scenario.policy, scenario.policy_doc())
        scenario.write_expectations()
        changed_lock = staged_dependency()
        changed_lock["commit"] = "9" * 40
        lock_path = self.root / "changed-lock.json"
        write_json(lock_path, changed_lock)
        scenario.assert_fail(scenario.verify(dependency_lock=lock_path), "current dependency lock differs")
        scenario.assert_fail(scenario.verify(dependency_lock=False), "current upstream dependency lock file is required")

    def test_seal_requires_current_lock_rehashed_evidence_and_distinct_signatures(self):
        scenario = self.scenario
        scenario.prepare_signed()
        changed_lock = self.root / "changed-lock.json"
        changed = staged_dependency()
        changed["commit"] = "9" * 40
        write_json(changed_lock, changed)
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public, dependency_lock=changed_lock),
            "current dependency lock differs",
        )
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public, dependency_lock=False),
            "current upstream dependency lock file is required",
        )
        self.assertFalse(scenario.staged.exists())

        evidence_file = scenario.verification / "evidence" / "install-observed.json"
        original = evidence_file.read_bytes()
        evidence_file.write_bytes(original + b"tampered")
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public),
            "does not match the declared byte length and SHA-256",
        )
        self.assertFalse(scenario.staged.exists())
        evidence_file.write_bytes(original)

        ci_path = scenario.verification / "ci-receipt.json"
        ci_original = ci_path.read_bytes()
        ci_obj = json.loads(ci_original)
        ci_obj["run_attempt"] = 9
        write_json(ci_path, ci_obj)
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public),
            "run id or attempt",
        )
        ci_path.write_bytes(ci_original)

        observations_sig = scenario.verification / "observations.json.minisig"
        sig_original = observations_sig.read_bytes()
        observations_sig.write_bytes(sig_original.replace(b"trusted comment:", b"trusted comment: x"))
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public),
            "signature",
        )
        observations_sig.write_bytes(sig_original)
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret),
            "partial minisign key configuration",
        )
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.other_public),
            "not trusted by the policy",
        )
        scenario.assert_fail(scenario.seal(), "require a detached minisign signature")

    def test_seal_and_check_bind_candidate_metadata_payloads_and_external_bundle_digest(self):
        scenario = self.scenario
        scenario.prepare_signed()
        result = scenario.seal_signed()
        bundle_digest = result.stdout.strip()
        scenario.assert_ok(scenario.check(today="2026-12-22"))
        scenario.assert_fail(scenario.check(digest=False), "externally required trusted bundle digest")
        scenario.assert_fail(scenario.check(digest="0" * 64), "externally required trusted bundle digest")
        other_root = self.root / "other-candidate-root"
        other = Scenario(other_root, conformance=b'{"conforms":true,"different":true}\n')
        other.stage()
        scenario.assert_fail(scenario.check(candidate_dir=other.candidate, digest=bundle_digest, today="2026-12-22"), "candidate")

        # Mutating candidate-bound metadata in the staged manifest is rejected before trusting the manifest.
        release_path = scenario.staged / "bundle" / "release.json"
        release = json.loads(release_path.read_text(encoding="utf-8"))
        release["notes"] = {"features": ["tampered metadata"], "fixes": [], "breaks": [], "migration": []}
        write_json(release_path, release)
        scenario.assert_fail(
            scenario.check(digest=bundle_digest, today="2026-12-22"),
            "candidate-bound metadata does not match",
        )

    def test_seal_compares_actual_copied_verification_and_evidence_digests(self):
        scenario = self.scenario
        scenario.prepare_signed()
        original_loader = seal.load_verification_package

        def patched_loader(directory, **kwargs):
            result = original_loader(directory, **kwargs)
            if Path(directory).name == "verification":
                result = copy.deepcopy(result)
                result["evidence_digest"] = "0" * 64
            return result

        args = argparse.Namespace(
            candidate_dir=str(scenario.candidate),
            expectations=str(scenario.expectations),
            verification_dir=str(scenario.verification),
            policy=str(scenario.policy),
            dependency_lock=str(scenario.lock),
            out=str(scenario.staged),
            signing_key=str(scenario.release_secret),
            signing_public_key=scenario.release_public,
            exception="",
            inventory="",
            today="2026-12-22",
        )
        with mock.patch.object(seal, "load_verification_package", side_effect=patched_loader):
            with self.assertRaises(protocol.Problem) as caught:
                seal.create_seal(args)
        self.assertIn("copied evidence digests do not match", str(caught.exception))
        self.assertFalse(scenario.staged.exists())

    def test_check_rejects_tampering_in_staged_verification_seal_and_canonical_sums(self):
        scenario = self.scenario
        scenario.prepare_signed()
        result = scenario.seal_signed()
        bundle_digest = result.stdout.strip()
        scenario.assert_ok(scenario.check(today="2026-12-22"))
        snapshot = self.root / "staged-snapshot"
        shutil.copytree(scenario.staged, snapshot)

        def reset() -> None:
            shutil.rmtree(scenario.staged)
            shutil.copytree(snapshot, scenario.staged)

        for rel in (
            ("verification", "evidence", "install-observed.json"),
            ("verification", "observations.json"),
            ("verification", "ci-receipt.json"),
            ("verification", "verification.json.minisig"),
        ):
            path = scenario.staged.joinpath(*rel)
            original = path.read_bytes()
            path.write_bytes(original + b"tamper")
            scenario.assert_fail(scenario.check(digest=bundle_digest, today="2026-12-22"), "")
            path.write_bytes(original)

        seal_path = scenario.staged / "seal.json"
        seal_obj = json.loads(seal_path.read_text(encoding="utf-8"))
        seal_obj["evidence_digest"] = "0" * 64
        write_json(seal_path, seal_obj)
        scenario.assert_fail(scenario.check(digest=bundle_digest, today="2026-12-22"), "seal record evidence_digest")
        reset()

        sums_path = scenario.staged / "bundle" / "SHA256SUMS"
        sums_lines = sums_path.read_text(encoding="utf-8").splitlines()
        sums_path.write_text("\n".join(reversed(sums_lines)) + "\n", encoding="utf-8")
        scenario.assert_fail(scenario.check(digest=bundle_digest, today="2026-12-22"), "canonical sorted name order")
        reset()
        sums_path = scenario.staged / "bundle" / "SHA256SUMS"
        sums_path.write_bytes(sums_path.read_bytes().replace(b"\n", b"\r\n"))
        scenario.assert_fail(scenario.check(digest=bundle_digest, today="2026-12-22"), "LF line endings")
        reset()
        sums_path = scenario.staged / "bundle" / "SHA256SUMS"
        sums_path.write_bytes(sums_path.read_bytes().rstrip(b"\n"))
        scenario.assert_fail(scenario.check(digest=bundle_digest, today="2026-12-22"), "final newline")
        reset()
        (scenario.staged / "bundle" / "extra.txt").write_text("extra\n", encoding="utf-8")
        scenario.assert_fail(scenario.check(digest=bundle_digest, today="2026-12-22"), "unlisted file")
        reset()
        (scenario.staged / "verification" / "observations.json.minisig").unlink()
        scenario.assert_fail(scenario.check(digest=bundle_digest, today="2026-12-22"), "layout is incomplete")

    def test_atomic_collision_preserves_records_and_no_racy_rename_fallback(self):
        scenario = self.scenario
        scenario.stage()
        scenario.write_expectations()
        scenario.write_receipts()
        scenario.verification.mkdir()
        sentinel = scenario.verification / "sentinel.txt"
        sentinel.write_text("competing verification record\n", encoding="utf-8")
        scenario.assert_fail(scenario.verify(), "already exists")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "competing verification record\n")
        self.assertFalse((scenario.verification / "verification.json").exists())
        shutil.rmtree(scenario.verification)
        scenario.assert_ok(scenario.verify())
        scenario.staged.mkdir()
        staged_sentinel = scenario.staged / "sentinel.txt"
        staged_sentinel.write_text("competing staged record\n", encoding="utf-8")
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public),
            "already exists",
        )
        self.assertEqual(staged_sentinel.read_text(encoding="utf-8"), "competing staged record\n")
        self.assertEqual({child.name for child in scenario.staged.iterdir()}, {"sentinel.txt"})
        shutil.rmtree(scenario.staged)

        scenario.assert_ok(scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public))
        scenario.assert_ok(scenario.check(today="2026-12-22"))

        payload_link = self.root / "payload-link"
        payload_link.symlink_to(scenario.payload)
        scenario.assert_fail(
            scenario.run(
                "candidate",
                "--payload-dir", str(payload_link),
                "--out", str(self.root / "candidate-link"),
                "--repository", REPOSITORY,
                "--repository-id", "123",
                "--tag", TAG,
                "--version", VERSION,
                "--commit", COMMIT,
                "--profile", "plugin",
                "--workflow-ref", f"{WORKFLOW_REPOSITORY}/{WORKFLOW_PATH}@refs/heads/master",
                "--workflow-sha", WORKFLOW_COMMIT,
                "--builder-id", BUILDER_ID,
                "--run-id", "101",
                "--run-attempt", "1",
                "--metadata", str(scenario.metadata),
                "--dependency-lock", str(scenario.lock),
            ),
            "symlink",
        )
        policy_link = self.root / "policy-link.json"
        policy_link.symlink_to(scenario.policy)
        scenario.assert_fail(scenario.verify(out=self.root / "verification-link", policy=policy_link), "symlink")

        source = self.root / "rename-source"
        source.mkdir()
        (source / "record").write_text("owned\n", encoding="utf-8")
        target = self.root / "rename-target"
        with mock.patch.object(seal, "_renameat2_function", return_value=None):
            with self.assertRaises(protocol.Problem):
                seal.rename_noreplace(source, target)
        self.assertTrue((source / "record").is_file())
        self.assertFalse(target.exists())
        existing = self.root / "rename-existing"
        existing.mkdir()
        (existing / "keep").write_text("competing\n", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            seal.rename_noreplace(source, existing)
        self.assertTrue((source / "record").is_file())
        self.assertEqual((existing / "keep").read_text(encoding="utf-8"), "competing\n")

    def test_shared_inventory_binds_all_rehashed_expectations_at_seal_and_check(self):
        scenario = self.scenario
        check_entries = []
        for spec in TRUSTED_CHECKS:
            issuer = CI_AUTHORITY_ID if spec["category"] == "ci" else ADAPTER_ID
            entry = {"name": spec["name"], "issuer": issuer}
            if seal.HAS_CHECK_CATEGORIES:
                entry["category"] = spec["category"]
            check_entries.append(entry)
        inventory_entry = {
            "repository": REPOSITORY,
            "owner": "maintainers",
            "disposition": "releasing",
            "profile": "plugin",
            "version_source": {"file": "package.json", "field": "version"},
            "targets": ["universal"],
            "required_checks": check_entries,
            "trusted_issuers": [CI_AUTHORITY_ID, ADAPTER_ID],
            "required_images": [],
            "repository_dependencies": [],
            "mirror": {"required": False, "mode": "none"},
        }
        if "outputs" in protocol.INVENTORY_ENTRY_SCHEMA["properties"]:
            inventory_entry["outputs"] = [
                {"name": "example-plugin-0.0.0-beta.tgz", "role": "tarball", "target": "universal"},
                {"name": "conformance.json", "role": "conformance", "target": "universal"},
                {"name": "coverage.json", "role": "coverage", "target": "universal"},
                {"name": "evaluation.json", "role": "evaluation", "target": "universal"},
            ]
        else:
            inventory_entry["required_roles"] = ["tarball", "conformance", "coverage", "evaluation"]
            inventory_entry["required_files"] = ["conformance.json"]
        inventory = {"schema": "release-inventory.v1", "repositories": [inventory_entry]}
        write_json(scenario.inventory, inventory)
        scenario.stage()
        scenario.write_expectations(inventory_sha256=sha256_bytes(scenario.inventory.read_bytes()))
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify(inventory=scenario.inventory))
        scenario.assert_ok(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public, inventory=scenario.inventory)
        )
        scenario.assert_ok(scenario.check(inventory=scenario.inventory, today="2026-12-22"))
        changed = copy.deepcopy(inventory)
        changed["repositories"][0]["profile"] = "contract"
        write_json(scenario.inventory, changed)
        scenario.assert_fail(
            scenario.check(inventory=scenario.inventory, today="2026-12-22"),
            "inventory digest does not match",
        )

    def test_shared_schema_rejects_unknown_fields_and_observations_tampering(self):
        scenario = self.scenario
        metadata = plugin_metadata()
        metadata["unexpected"] = True
        scenario.metadata.write_text(json.dumps(metadata) + "\n", encoding="utf-8")
        scenario.assert_fail(scenario.stage_result(), "unknown field")
        scenario.metadata.write_text(json.dumps(plugin_metadata()) + "\n", encoding="utf-8")
        scenario.stage()
        scenario.write_expectations()
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        observations_path = scenario.verification / "observations.json"
        observations = json.loads(observations_path.read_text(encoding="utf-8"))
        observations["commit"] = "9" * 40
        write_json(observations_path, observations)
        scenario.assert_fail(
            scenario.seal(signing_key=scenario.release_secret, signing_public=scenario.release_public),
            "signature is not valid",
        )


class ExceptionFlow(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.scenario = Scenario(self.root, policy_mode="exception-allowed", deadline="2030-01-01")

    def exception(self, **overrides) -> Path:
        value = {
            "id": "EX-1",
            "owner": "maintainers",
            "reason": "Synthetic reviewed exception for tests.",
            "expires": "2029-12-31",
        }
        value.update(overrides)
        path = self.root / "release-exception.json"
        write_json(path, value)
        return path

    def prepare_exception(self) -> Path:
        scenario = self.scenario
        scenario.stage()
        path = self.exception()
        scenario.write_expectations(signing_disposition="exception", exception_path=path)
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        return path

    def test_exception_path_binds_candidate_payloads_metadata_and_exception_bytes(self):
        scenario = self.scenario
        exception = self.prepare_exception()
        result = scenario.assert_ok(scenario.seal(exception=exception, today="2026-12-22"))
        bundle_digest = result.stdout.strip()
        release = json.loads((scenario.staged / "bundle" / "release.json").read_text(encoding="utf-8"))
        self.assertEqual(release["signing"]["disposition"], "exception")
        self.assertEqual(release["signing"]["exception"], json.loads(exception.read_text(encoding="utf-8")))
        self.assertFalse((scenario.staged / "bundle" / "SHA256SUMS.minisig").exists())
        scenario.assert_ok(scenario.check(exception=exception, today="2026-12-22"))
        scenario.assert_fail(scenario.check(exception=exception, today="2030-01-02"), "exception")
        scenario.assert_fail(scenario.check(today="2026-12-22"), "supply the reviewed exception file")
        wrong = self.exception(reason="tampered")
        scenario.assert_fail(scenario.check(exception=wrong, today="2026-12-22"), "release exception bytes do not match")
        candidate_payload = scenario.candidate / "conformance.json"
        original = candidate_payload.read_bytes()
        candidate_payload.write_bytes(b"changed")
        scenario.assert_fail(scenario.check(exception=exception, digest=bundle_digest, today="2026-12-22"), "does not match candidate.json")
        candidate_payload.write_bytes(original)
        release_path = scenario.staged / "bundle" / "release.json"
        release["notes"] = {"features": ["tampered exception metadata"], "fixes": [], "breaks": [], "migration": []}
        write_json(release_path, release)
        scenario.assert_fail(
            scenario.check(exception=exception, digest=bundle_digest, today="2026-12-22"),
            "candidate-bound metadata does not match",
        )
        (scenario.staged / "verification" / "observations.json.minisig").unlink()
        scenario.assert_fail(scenario.check(exception=exception, today="2026-12-22"), "layout is incomplete")

    def test_exception_schema_digest_policy_and_partial_keys_fail(self):
        scenario = self.scenario
        scenario.stage()
        exception = self.exception()
        scenario.write_expectations(signing_disposition="exception", exception_path=exception)
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        scenario.assert_fail(
            scenario.seal(
                signing_key=scenario.release_secret,
                signing_public=scenario.release_public,
                exception=exception,
                today="2026-12-22",
            ),
            "refusing signing keys",
        )
        scenario.assert_fail(scenario.seal(exception=exception, today="2030-01-02"), "expired")
        original_exception = exception.read_bytes()
        exception.write_bytes(original_exception + b"\n")
        scenario.assert_fail(scenario.seal(exception=exception, today="2026-12-22"), "release exception digest does not match")
        exception.write_bytes(original_exception)
        extra = self.exception(reviewed=True)
        scenario.write_expectations(signing_disposition="exception", exception_path=extra)
        shutil.rmtree(scenario.verification)
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        scenario.assert_fail(scenario.seal(exception=extra, today="2026-12-22"), "unknown field")
        self.exception()
        scenario.write_expectations(signing_disposition="exception", exception_path=exception)
        shutil.rmtree(scenario.verification)
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        scenario.assert_ok(scenario.seal(exception=exception, today="2026-12-22"))
        write_json(scenario.policy, scenario.policy_doc(mode="exception-allowed", deadline="2026-12-21"))
        scenario.assert_fail(scenario.check(exception=exception, today="2026-12-22"), "policy digest does not match")

    def test_required_policy_does_not_allow_an_exception(self):
        scenario = self.scenario
        scenario.stage()
        exception = self.exception()
        write_json(scenario.policy, scenario.policy_doc(mode="required", deadline=None))
        scenario.write_expectations(signing_disposition="exception", exception_path=exception)
        scenario.write_receipts()
        scenario.assert_ok(scenario.verify())
        scenario.assert_fail(scenario.seal(exception=exception, today="2026-12-22"), "policy requires a signed release")
        self.assertFalse(scenario.staged.exists())


class SharedValidationBoundary(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPTS / "release_seal.py"), *args], capture_output=True, text=True)

    def metadata_fixture(self) -> tuple[Path, Path, Path]:
        payload = self.root / "payload-boundary"
        payload.mkdir()
        component = {"name": "dep", "version": "1.0.0"}
        if getattr(protocol, "SBOM_COMPONENT_SCHEMA", None) is not None:
            component = {"type": "library", **component}
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": [component]}
        (payload / "example.bin").write_bytes(b"binary bytes\n")
        write_json(payload / "bom.cdx.json", bom)
        metadata = {
            "schema": seal.SCHEMA_METADATA,
            "version_source": {"file": "package.json", "field": "version"},
            "toolchain": ["python@3.12.3"],
            "notes": {"features": ["Adds a tool."], "fixes": [], "breaks": [], "migration": []},
            "targets": ["linux-amd64"],
            "files": {
                "example.bin": {"role": "binary", "target": "linux-amd64"},
                "bom.cdx.json": {"role": "sbom", "target": "linux-amd64"},
            },
            "images": [],
            "dependencies": [{"name": "dep", "version": "1.0.0"}],
            "sbom": {
                "file": "bom.cdx.json",
                "bom_format": "CycloneDX",
                "spec_version": "1.5",
                "components": [component],
            },
            "pack_digest": None,
        }
        metadata_path = self.root / "metadata-boundary.json"
        write_json(metadata_path, metadata)
        lock = self.root / "lock-boundary.json"
        write_json(lock, staged_dependency())
        return payload, metadata_path, lock

    def candidate_args(self, payload: Path, metadata: Path, lock: Path, out: Path, profile: str = "tool", tag: str = TAG, version: str = VERSION) -> list[str]:
        return [
            "candidate",
            "--payload-dir", str(payload),
            "--out", str(out),
            "--repository", REPOSITORY,
            "--repository-id", "123",
            "--tag", tag,
            "--version", version,
            "--commit", COMMIT,
            "--profile", profile,
            "--workflow-ref", f"{WORKFLOW_REPOSITORY}/{WORKFLOW_PATH}@refs/heads/master",
            "--workflow-sha", WORKFLOW_COMMIT,
            "--builder-id", BUILDER_ID,
            "--run-id", "101",
            "--run-attempt", "1",
            "--metadata", str(metadata),
            "--dependency-lock", str(lock),
        ]

    def test_candidate_uses_shared_tag_profile_and_schema_validation(self):
        payload, metadata, lock = self.metadata_fixture()
        common = self.candidate_args(payload, metadata, lock, self.root / "candidate-boundary")
        result = self.run_cli(*common)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads((self.root / "candidate-boundary" / "candidate.json").read_text(encoding="utf-8"))
        self.assertEqual(record["profile"], "tool")
        self.assertEqual([entry["name"] for entry in record["files"]], ["bom.cdx.json", "example.bin"])
        seal.validate_release_fields(record)
        bad_tag = common[:]
        bad_tag[bad_tag.index(TAG)] = "beta-v0.0.00"
        bad_tag[bad_tag.index(str(self.root / "candidate-boundary"))] = str(self.root / "candidate-bad-tag")
        self.assertNotEqual(self.run_cli(*bad_tag).returncode, 0)
        bad_version = common[:]
        bad_version[bad_version.index(VERSION)] = "0.0.1-beta"
        bad_version[bad_version.index(str(self.root / "candidate-boundary"))] = str(self.root / "candidate-bad-version")
        self.assertNotEqual(self.run_cli(*bad_version).returncode, 0)
        bad_profile = common[:]
        bad_profile[bad_profile.index("tool")] = "unknown"
        bad_profile[bad_profile.index(str(self.root / "candidate-boundary"))] = str(self.root / "candidate-bad-profile")
        self.assertNotEqual(self.run_cli(*bad_profile).returncode, 0)

    def test_candidate_validates_sbom_content_with_shared_cyclonedx(self):
        payload, metadata, lock = self.metadata_fixture()
        write_json(payload / "bom.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []})
        result = self.run_cli(*self.candidate_args(payload, metadata, lock, self.root / "candidate-bad-sbom"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing shipped dependencies", result.stderr)

    def test_candidate_rejects_invalid_staged_dependency_lock_with_shared_validator(self):
        payload, metadata, lock = self.metadata_fixture()
        write_json(lock, {"schema": "staged-dependency.v1"})
        result = self.run_cli(*self.candidate_args(payload, metadata, lock, self.root / "candidate-bad-lock"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing required field", result.stderr)

    def test_policy_rejects_weaker_profile_unknown_schema_and_shared_producer_keys(self):
        valid = make_policy("RW" + "E" * 54, "RW" + "F" * 54, DEFAULT_CI_PUBLIC, DEFAULT_ADAPTER_PUBLIC)
        self.assertEqual(seal.validate_policy_obj(valid)["profile"], "plugin")
        with self.assertRaises(protocol.Problem):
            seal.validate_policy_obj(valid | {"profile": "weaker"})
        with self.assertRaises(protocol.Problem):
            seal.validate_policy_obj(valid | {"schema": "beta-release-policy/v99"})
        shared = copy.deepcopy(valid)
        shared["allowed_verifiers"][0]["public_key"] = shared["allowed_ci_authorities"][0]["public_key"]
        with self.assertRaises(protocol.Problem):
            seal.validate_policy_obj(shared)


if __name__ == "__main__":
    unittest.main()

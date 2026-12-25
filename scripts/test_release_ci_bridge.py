#!/usr/bin/env python3
"""Offline synthetic integration tests for scripts/release_ci_bridge.py.

Every minisign key pair is disposable and generated in a temporary directory with the real minisign 0.11 binary.
Every Ed25519 authority key, RSA OIDC key, GitHub API response and #31 candidate is synthetic. The tests call the
real #30, #31 and #32 canonical validators, use a fake GET-only transport and never touch network, live GitHub,
secrets, tags, workflows, releases or publication.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import inspect
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import release_authority as authority  # noqa: E402
import release_ci_bridge as bridge  # noqa: E402
import release_seal as seal  # noqa: E402

REPO = "example/plugin"
REPO_ID = 123
OWNER_LOGIN = "example"
OWNER_ID = 500
CENTRAL_REPO = "we-the-rebel-alliance/.github"
CENTRAL_ID = 222
COMMIT = "e" * 40
TAG = "beta-v0.0.0"
VERSION = "0.0.0-beta"
PROFILE = "plugin"
CI_PATH = ".github/workflows/ci.yml"
CI_CONTENT = b"name: ci\non: push\n"
CI_BLOB = authority.git_blob_oid(CI_CONTENT)
RELEASE_PATH = ".github/workflows/release.yml"
RELEASE_CONTENT = b"name: release\n"
RELEASE_BLOB = authority.git_blob_oid(RELEASE_CONTENT)
CALLEE_PATH = ".github/workflows/reusable-release.yml"
CALLEE_CONTENT = b"name: reusable release\n"
CALLEE_SHA = "f" * 40
CALLEE_BLOB = authority.git_blob_oid(CALLEE_CONTENT)
BUILD_PATH = ".github/workflows/build.yml"
BUILD_CONTENT = b"name: build\non: push\n"
BUILD_BLOB = authority.git_blob_oid(BUILD_CONTENT)
RUN_ID = 3001
RUN_ATTEMPT = 1
SUITE_ID = 2001
CHECK_RUN_ID = 1001
JOB_ID = 9001
APP_ID = 15368
APP_SLUG = "github-actions"
BUILDER_ID = "build-job"
VERIFIER_ID = "independent-verifier"
PRODUCER_AUTHORITY_ID = "ci-producer-authority"
BRANCH_AUTHORITY_ID = "branch-receipt-authority"
ADAPTER_ID = "isolated-adapter"
ADAPTER_DIGEST = "ab" * 32
NOW = datetime.now(timezone.utc).replace(microsecond=0)
AUDIENCE = "https://github.com/example"


class FakeClock:
    def __init__(self, value: datetime):
        self.value = value
        self.samples = 0

    def __call__(self) -> datetime:
        self.samples += 1
        return self.value

    def advance(self, **kwargs) -> None:
        self.value = self.value + timedelta(**kwargs)
TRUSTED_CHECKS = [
    {"name": "ci", "category": "ci"},
    {"name": "plugin-conformance", "category": "plugin-conformance"},
    {"name": "plugin-install", "category": "plugin-install"},
]
CI_JOBS = [{"id": JOB_ID, "name": "ci", "category": "ci"}]

POSITIVE = json.loads(
    (SCRIPTS / "release-contract" / "vectors" / "positive.json").read_text(encoding="utf-8")
)
INVENTORY = copy.deepcopy(
    next(case for case in POSITIVE["cases"] if case["id"] == "inventory/valid")["document"]
)

RSA_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_JWK = jwt.algorithms.RSAAlgorithm.to_jwk(RSA_PRIVATE_KEY.public_key(), as_dict=True)
RSA_JWK.update({"kid": "test-key-1", "use": "sig", "alg": "RS256"})
JWKS = {"keys": [RSA_JWK]}
BRANCH_AUTHORITY_PRIVATE = Ed25519PrivateKey.generate()
BRANCH_AUTHORITY_PUBLIC = base64.b64encode(
    BRANCH_AUTHORITY_PRIVATE.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
).decode("ascii")


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        raise AssertionError("minisign 0.11 is a mandatory test prerequisite")
    result = subprocess.run([binary, "-v"], capture_output=True, text=True)
    first = (result.stdout or result.stderr).splitlines()[0] if (result.stdout or result.stderr) else ""
    if result.returncode != 0 or not first.startswith("minisign 0.11"):
        raise AssertionError(f"minisign 0.11 is required; observed {first!r}")
    return binary


def make_keypair(directory: Path, name: str) -> tuple[str, Path]:
    binary = require_minisign()
    public = directory / f"{name}.pub"
    secret = directory / f"{name}.key"
    result = subprocess.run(
        [binary, "-G", "-W", "-p", str(public), "-s", str(secret)], capture_output=True, text=True
    )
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


def minisign_private_key(secret_path: Path) -> Ed25519PrivateKey:
    """Extract the disposable Ed25519 seed from a passwordless minisign 0.11 secret key file."""
    lines = secret_path.read_text(encoding="utf-8").splitlines()
    if len(lines) < 2:
        raise AssertionError("minisign secret key file is malformed")
    raw = base64.b64decode(lines[1], validate=True)
    if len(raw) != 158:
        raise AssertionError("unexpected minisign 0.11 passwordless secret key length")
    return Ed25519PrivateKey.from_private_bytes(raw[62:94])


def make_tar_gz(version: str = VERSION) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        files = {
            "package/package.json": (json.dumps({"name": "example-plugin", "version": version}) + "\n").encode("utf-8"),
            "package/dist/index.js": b"export const example = true;\n",
        }
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def plugin_payload(directory: Path) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "example-plugin-0.0.0-beta.tgz": make_tar_gz(),
        "conformance.json": b'{"conforms":true}\n',
        "coverage.json": b'{"covered":true}\n',
        "evaluation.json": b'{"passed":true}\n',
    }
    for name, content in files.items():
        (directory / name).write_bytes(content)
    return files


def plugin_metadata() -> dict:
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
        "pack_digest": "a" * 64,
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


def branch_token_claims(
    *,
    now: datetime = NOW,
    commit: str = COMMIT,
    branch: str = "master",
    workflow_path: str = CI_PATH,
    run_id: int = RUN_ID,
    run_attempt: int = RUN_ATTEMPT,
    check_run_id: int = CHECK_RUN_ID,
) -> dict:
    iat = int(now.timestamp()) - 300
    full_ref = f"refs/heads/{branch}"
    return {
        "iss": authority.OIDC_ISSUER,
        "aud": AUDIENCE,
        "sub": f"repo:{REPO}:ref:{full_ref}",
        "jti": "jti-branch-1",
        "iat": iat,
        "nbf": iat,
        "exp": iat + 900,
        "repository": REPO,
        "repository_id": REPO_ID,
        "repository_owner": OWNER_LOGIN,
        "repository_owner_id": OWNER_ID,
        "actor": "merger",
        "actor_id": 77,
        "workflow_ref": f"{REPO}/{workflow_path}@{full_ref}",
        "workflow_sha": commit,
        "ref": full_ref,
        "ref_type": "branch",
        "sha": commit,
        "event_name": "push",
        "runner_environment": "self-hosted",
        "run_id": str(run_id),
        "run_attempt": str(run_attempt),
        "check_run_id": str(check_run_id),
    }


def sign_branch_token(**overrides) -> str:
    return jwt.encode(
        branch_token_claims(**overrides),
        RSA_PRIVATE_KEY,
        algorithm="RS256",
        headers={"kid": "test-key-1", "typ": "JWT"},
    )


class World:
    """Synthetic GitHub REST API state for one approved pre-tag branch job."""

    def __init__(
        self,
        *,
        commit: str = COMMIT,
        run_id: int = RUN_ID,
        run_attempt: int = RUN_ATTEMPT,
        check_run_id: int = CHECK_RUN_ID,
        job_id: int = JOB_ID,
        app_id: int = APP_ID,
        app_slug: str = APP_SLUG,
        workflow_path: str = CI_PATH,
        workflow_content: bytes = CI_CONTENT,
        check_name: str = "ci",
        check_status: str = "completed",
        check_conclusion: str = "success",
        job_status: str = "completed",
        job_conclusion: str = "success",
        run_status: str = "completed",
        run_conclusion: str = "success",
    ) -> None:
        self.commit = commit
        self.run_id = run_id
        self.run_attempt = run_attempt
        self.check_run_id = check_run_id
        self.job_id = job_id
        self.app_id = app_id
        self.app_slug = app_slug
        self.workflow_path = workflow_path
        self.workflow_content = workflow_content
        repo_field = {"id": REPO_ID, "full_name": REPO}
        self.repo = {
            "id": REPO_ID,
            "full_name": REPO,
            "default_branch": "master",
            "visibility": "public",
            "archived": False,
            "disabled": False,
            "owner": {"login": OWNER_LOGIN, "id": OWNER_ID},
        }
        self.contents = {
            (workflow_path, commit): (workflow_path, workflow_content),
            (RELEASE_PATH, commit): (RELEASE_PATH, RELEASE_CONTENT),
        }
        self.protection = {
            "required_status_checks": {
                "strict": True,
                "checks": [{"context": check_name, "app_id": app_id}],
                "contexts": [check_name],
            }
        }
        self.branch_rules: list[dict] = []
        self.suites = [
            {
                "id": SUITE_ID,
                "head_sha": commit,
                "head_branch": "master",
                "status": run_status,
                "conclusion": run_conclusion,
                "repository": copy.deepcopy(repo_field),
                "app": {"id": app_id, "slug": app_slug},
            }
        ]
        self.check_runs = [
            {
                "id": check_run_id,
                "name": check_name,
                "head_sha": commit,
                "status": check_status,
                "conclusion": check_conclusion,
                "check_suite": {"id": SUITE_ID},
                "app": {"id": app_id, "slug": app_slug},
            }
        ]
        self.runs = [
            {
                "id": run_id,
                "head_sha": commit,
                "path": workflow_path,
                "event": "push",
                "status": run_status,
                "conclusion": run_conclusion,
                "head_branch": "master",
                "run_attempt": run_attempt,
                "check_suite_id": SUITE_ID,
                "repository": copy.deepcopy(repo_field),
                "head_repository_id": REPO_ID,
                "head_repository": copy.deepcopy(repo_field),
                "actor": {"id": 77, "login": "merger"},
                "referenced_workflows": [],
            }
        ]
        self.jobs = {
            (run_id, run_attempt): [
                {
                    "id": job_id,
                    "run_id": run_id,
                    "run_attempt": run_attempt,
                    "head_sha": commit,
                    "status": job_status,
                    "conclusion": job_conclusion,
                    "name": check_name,
                    "check_run_url": f"https://api.github.com/repos/{REPO}/check-runs/{check_run_id}",
                    "workflow_name": "ci",
                }
            ]
        }

    def _response(self, payload, status: int = 200) -> authority.RawResponse:
        return authority.RawResponse(status, {}, json.dumps(payload).encode("utf-8"))

    def handle(self, url: str, headers: dict[str, str]) -> authority.RawResponse:
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path == f"/repos/{REPO}":
            return self._response(self.repo)
        if path == f"/repos/{REPO}/branches/master/protection":
            return self._response(self.protection)
        if path == f"/repos/{REPO}/rules/branches/master":
            return self._response(self.branch_rules)
        if path.startswith(f"/repos/{REPO}/contents/"):
            relative = path[len(f"/repos/{REPO}/contents/") :]
            ref = (query.get("ref") or [""])[0]
            item = self.contents.get((relative, ref))
            if item is None:
                return self._response({"message": "not found"}, 404)
            item_path, content = item
            return self._response(
                {
                    "type": "file",
                    "path": item_path,
                    "sha": authority.git_blob_oid(content),
                    "size": len(content),
                    "encoding": "base64",
                    "content": base64.b64encode(content).decode("ascii"),
                }
            )
        if path == f"/repos/{REPO}/commits/{self.commit}/check-suites":
            return self._response({"total_count": len(self.suites), "check_suites": self.suites})
        if path.startswith(f"/repos/{REPO}/check-suites/") and path.endswith("/check-runs"):
            return self._response({"total_count": len(self.check_runs), "check_runs": self.check_runs})
        if path == f"/repos/{REPO}/commits/{self.commit}/check-runs":
            return self._response({"total_count": len(self.check_runs), "check_runs": self.check_runs})
        if path.startswith(f"/repos/{REPO}/check-runs/"):
            check_id = path.rsplit("/", 1)[1]
            if check_id.isdigit():
                found = next((item for item in self.check_runs if item["id"] == int(check_id)), None)
                if found is not None:
                    return self._response(found)
            return self._response({"message": "not found"}, 404)
        if path == f"/repos/{REPO}/actions/runs":
            head = (query.get("head_sha") or [""])[0]
            runs = [run for run in self.runs if run["head_sha"] == head]
            return self._response({"total_count": len(runs), "workflow_runs": runs})
        if path.startswith(f"/repos/{REPO}/actions/runs/"):
            rest = path[len(f"/repos/{REPO}/actions/runs/") :].split("/")
            run_id = int(rest[0])
            if len(rest) == 1:
                run = next((item for item in self.runs if item["id"] == run_id), None)
                if run is None:
                    return self._response({"message": "not found"}, 404)
                return self._response(run)
            if len(rest) == 4 and rest[1] == "attempts" and rest[3] == "jobs":
                attempt = int(rest[2])
                jobs = self.jobs.get((run_id, attempt), [])
                return self._response({"total_count": len(jobs), "jobs": jobs})
        return self._response({"message": "not found"}, 404)


class FakeTransport(authority.Transport):
    def __init__(self, world: World):
        self.world = world
        self.requests: list[tuple[str, dict[str, str]]] = []

    def get(self, url: str, headers: dict[str, str]) -> authority.RawResponse:
        self.requests.append((url, dict(headers)))
        return self.world.handle(url, headers)


def branch_policy_document(
    *,
    app_id: int = APP_ID,
    workflow_path: str = CI_PATH,
    workflow_blob_sha: str = CI_BLOB,
    check_name: str = "ci",
    inventory: dict | None = None,
    extra_revocations: dict | None = None,
    operator: dict | None = None,
    authority_expires_at: str | None = None,
    authority_id: str = BRANCH_AUTHORITY_ID,
    authority_public: str = BRANCH_AUTHORITY_PUBLIC,
) -> dict:
    policy = {
        "schema": 2,
        "kind": "release_authority_policy",
        "revision": "test-rev-1",
        "oidc": {
            "issuer": authority.OIDC_ISSUER,
            "jwks_uri": authority.OIDC_JWKS_URI,
            "audience": AUDIENCE,
            "max_token_age_seconds": 1800,
        },
        "revocations": {
            "repositories": [],
            "operators": [],
            "operator_ids": [],
            "workflow_shas": [],
            "ci_receipt_digests": [],
            "ci_receipt_ids": [],
            "ci_authority_ids": [],
        },
        "inventory": copy.deepcopy(INVENTORY if inventory is None else inventory),
        "repositories": {
            REPO: {
                "repository_id": REPO_ID,
                "default_branch": "master",
                "visibility": "public",
                "runner_environment": "self-hosted",
                "signing": {"allow_exception": True},
                "publisher": {
                    "id": 88,
                    "login": "release-publisher",
                    "environment": "release",
                    "caller": {
                        "repository": REPO,
                        "path": RELEASE_PATH,
                        "blob_sha": RELEASE_BLOB,
                    },
                    "callee": {
                        "repository": CENTRAL_REPO,
                        "repository_id": CENTRAL_ID,
                        "path": CALLEE_PATH,
                        "sha": CALLEE_SHA,
                        "blob_sha": CALLEE_BLOB,
                    },
                    "runner": "boxd",
                    "runner_environment": "self-hosted",
                },
                "run_actor": {"id": 77, "login": "merger"},
                "build": {
                    "repository": REPO,
                    "repository_id": REPO_ID,
                    "path": BUILD_PATH,
                    "commit": COMMIT,
                    "blob_sha": BUILD_BLOB,
                },
                "required_checks": [
                    {
                        "name": check_name,
                        "app_id": app_id,
                        "app_slug": APP_SLUG,
                        "workflow_path": workflow_path,
                        "workflow_blob_sha": workflow_blob_sha,
                        "event": "push",
                        "branch": "master",
                        "reusable": False,
                    },
                    {
                        "name": "release / publish",
                        "app_id": APP_ID,
                        "app_slug": APP_SLUG,
                        "workflow_path": RELEASE_PATH,
                        "workflow_blob_sha": RELEASE_BLOB,
                        "event": "push",
                        "tag": True,
                        "reusable": True,
                    },
                ],
                "operators": [
                    copy.deepcopy(
                        operator
                        if operator is not None
                        else {
                            "login": "alice",
                            "id": 42,
                            "role": "owner",
                            "git_names": ["Alice Example"],
                            "git_emails": ["alice@example.invalid"],
                        }
                    )
                ],
                "required_family_members": [],
                "approval_max_age_seconds": 3600,
                "receipt_max_age_seconds": 3600,
            }
        },
    }
    authority_entry = {"id": authority_id, "public_key": authority_public}
    if authority_expires_at is not None:
        authority_entry["expires_at"] = authority_expires_at
    policy["ci_authorities"] = [authority_entry]
    if extra_revocations:
        for key, values in extra_revocations.items():
            policy["revocations"][key] = list(values)
    return policy


def stage_branch_receipts(
    policy: dict,
    *,
    world: World | None = None,
    now: datetime = NOW,
    workflow_path: str | None = None,
    signing_key: Ed25519PrivateKey = BRANCH_AUTHORITY_PRIVATE,
    authority_id: str | None = None,
) -> tuple[World, authority.GitHubReader, list[dict]]:
    world = world if world is not None else World()
    reader = authority.GitHubReader(FakeTransport(world))
    policy_branch_check = next(
        check for check in policy["repositories"][REPO]["required_checks"] if "branch" in check
    )
    token = sign_branch_token(
        now=now,
        commit=world.commit,
        workflow_path=workflow_path or policy_branch_check["workflow_path"],
        run_id=world.run_id,
        run_attempt=world.run_attempt,
        check_run_id=world.check_run_id,
    )
    receipts = authority.stage_ci_authority_receipts(
        policy,
        REPO,
        world.commit,
        reader,
        oidc_tokens=[token],
        signing_key=signing_key,
        authority_id=authority_id or policy["ci_authorities"][0]["id"],
        jwks=JWKS,
        now=now,
    )
    return world, reader, receipts


def observe_branch_checks(
    policy: dict,
    reader: authority.GitHubReader,
    receipts: list[dict],
    *,
    approval: dict | None = None,
    now: datetime = NOW,
) -> dict:
    """Pure test helper: produce a synthetic live observation through the canonical #32 hook."""
    return authority.verify_branch_ci_checks(
        policy,
        REPO,
        COMMIT,
        reader,
        ci_authority_receipts=receipts,
        approval_value=approval,
        now=now,
    )


def re_sign_receipt(receipt: dict, changes: dict) -> dict:
    clean = {
        key: copy.deepcopy(value)
        for key, value in receipt.items()
        if key not in ("receipt_digest", "signature")
    }
    clean.update(copy.deepcopy(changes))
    return authority.sign_ci_authority_receipt(
        clean,
        BRANCH_AUTHORITY_PRIVATE,
        {"id": BRANCH_AUTHORITY_ID, "public_key": BRANCH_AUTHORITY_PUBLIC},
    )


class BridgeActorPolicyTests(unittest.TestCase):
    """The bridge consumes the versioned #32 branch policy and pinned run actor without conversion."""

    def test_branch_policy_requires_versioned_run_actor_and_publisher_identity(self):
        policy = branch_policy_document()
        authority.validate_policy(policy)
        mutations = [
            ("old schema", lambda p: p.update({"schema": 1}), "schema"),
            ("missing run_actor", lambda p: p["repositories"][REPO].pop("run_actor"), "missing run_actor"),
            (
                "missing publisher identity",
                lambda p: p["repositories"][REPO]["publisher"].pop("login"),
                "missing login",
            ),
            (
                "malformed run_actor",
                lambda p: p["repositories"][REPO].update({"run_actor": {"id": 77, "login": "bad login"}}),
                "invalid format",
            ),
        ]
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                broken = branch_policy_document()
                mutate(broken)
                with self.assertRaisesRegex(authority.Problem, message):
                    authority.validate_policy(broken)

    def test_branch_oidc_and_live_run_actors_are_pinned_to_run_actor(self):
        policy = branch_policy_document()
        world, reader, receipts = stage_branch_receipts(policy)
        observation = observe_branch_checks(policy, reader, receipts)
        self.assertEqual(observation["policy_digest"], authority.digest_json(policy))
        self.assertEqual(observation["branch_checks"][0]["run"]["actor"], {"id": 77, "login": "merger"})
        self.assertEqual(receipts[0]["oidc_claims"]["actor"], "merger")

        world, reader, receipts = stage_branch_receipts(branch_policy_document())
        world.runs[0]["actor"] = {"id": 42, "login": "alice"}
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            observe_branch_checks(policy, reader, receipts)

        mutated = copy.deepcopy(receipts[0])
        mutated["oidc_claims"]["actor"] = "alice"
        mutated["oidc_claims"]["actor_id"] = 42
        mutated = re_sign_receipt(mutated, {})
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            authority.validate_ci_authority_receipt(mutated, policy, REPO, NOW)


class Scenario:
    def __init__(
        self,
        root: Path,
        *,
        ci_event: str = "push",
        ci_workflow_repo: str = REPO,
        ci_workflow_path: str = CI_PATH,
        ci_workflow_commit: str = COMMIT,
    ) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.payload = root / "payload"
        plugin_payload(self.payload)
        self.metadata = root / "metadata.json"
        write_json(self.metadata, plugin_metadata())
        self.lock = root / "release-dependencies.json"
        write_json(self.lock, staged_dependency())
        self.release_public, self.release_secret = make_keypair(root, "release")
        self.verifier_public, self.verifier_secret = make_keypair(root, "verifier")
        self.ci_public, self.ci_secret = make_keypair(root, "ci")
        self.adapter_public, self.adapter_secret = make_keypair(root, "adapter")
        self.policy = root / "policy.json"
        write_json(
            self.policy,
            {
                "schema": seal.SCHEMA_POLICY,
                "repository": REPO,
                "profile": PROFILE,
                "require_dependency_lock": True,
                "ci_event": ci_event,
                "allowed_storage_kinds": ["content-addressed"],
                "allowed_ci_authorities": [{"id": PRODUCER_AUTHORITY_ID, "public_key": self.ci_public}],
                "allowed_isolated_adapters": [
                    {
                        "id": ADAPTER_ID,
                        "public_key": self.adapter_public,
                        "adapter_digest": ADAPTER_DIGEST,
                    }
                ],
                "allowed_ci_workflows": [
                    {
                        "repository": ci_workflow_repo,
                        "path": ci_workflow_path,
                        "commit": ci_workflow_commit,
                    }
                ],
                "allowed_build_workflows": [
                    {"repository": CENTRAL_REPO, "path": CALLEE_PATH, "commit": CALLEE_SHA}
                ],
                "allowed_verifiers": [{"id": VERIFIER_ID, "public_key": self.verifier_public}],
                "required_checks": copy.deepcopy(TRUSTED_CHECKS),
                "signing": {
                    "mode": "required",
                    "allowed_public_keys": [{"id": "release-key-1", "public_key": self.release_public}],
                    "exception_deadline": None,
                },
            },
        )
        self.candidate = root / "candidate"
        self.expectations = root / "expectations.json"
        self.verification = root / "verification-package"
        self.staged = root / "staged"
        self.ci_receipt = root / "ci-receipt.json"
        self.installed_evidence = root / "installed-evidence.json"
        self.receipt_evidence_dir = root / "receipt-evidence"
        self.receipt_evidence_dir.mkdir()
        self.ci_workflow = {
            "repository": ci_workflow_repo,
            "path": ci_workflow_path,
            "commit": ci_workflow_commit,
        }
        self.ci_jobs = copy.deepcopy(CI_JOBS)
        self._build_candidate()
        self._write_expectations()
        self._write_receipts()
        self._verify()
        self.bundle_digest = self._seal()
        self.branch_policy = branch_policy_document()
        authority.validate_policy(self.branch_policy)
        self.world, self.reader, self.branch_receipts = stage_branch_receipts(self.branch_policy)
        self.approved = self._approved_context()
        self.approval = self._approval_document()
        self.observation = self.observe()
        self.approval_observation = self.observe(self.approval)

    def observe(
        self,
        approval: dict | None = None,
        *,
        policy: dict | None = None,
        reader: authority.GitHubReader | None = None,
        receipts: list[dict] | None = None,
        now: datetime = NOW,
    ) -> dict:
        return observe_branch_checks(
            policy if policy is not None else self.branch_policy,
            reader if reader is not None else self.reader,
            receipts if receipts is not None else self.branch_receipts,
            approval=approval,
            now=now,
        )

    def observation_for_approval(self, approval: dict) -> dict:
        observation = copy.deepcopy(self.approval_observation)
        observation["approval"] = copy.deepcopy(approval)
        return observation

    def run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "release_seal.py"), *args],
            capture_output=True,
            text=True,
            env=dict(os.environ),
        )

    def assert_ok(self, result: subprocess.CompletedProcess) -> subprocess.CompletedProcess:
        if result.returncode != 0:
            raise AssertionError(
                f"command failed ({result.returncode}):\nstdout={result.stdout}\nstderr={result.stderr}"
            )
        return result

    def _build_candidate(self) -> None:
        result = self.assert_ok(
            self.run(
                "candidate",
                "--payload-dir", str(self.payload),
                "--out", str(self.candidate),
                "--repository", REPO,
                "--repository-id", str(REPO_ID),
                "--tag", TAG,
                "--version", VERSION,
                "--commit", COMMIT,
                "--profile", PROFILE,
                "--workflow-ref", f"{CENTRAL_REPO}/{CALLEE_PATH}@refs/heads/master",
                "--workflow-sha", CALLEE_SHA,
                "--builder-id", BUILDER_ID,
                "--run-id", "101",
                "--run-attempt", "1",
                "--metadata", str(self.metadata),
                "--dependency-lock", str(self.lock),
            )
        )
        self.candidate_digest = result.stdout.strip()
        self.candidate_record = json.loads((self.candidate / "candidate.json").read_text(encoding="utf-8"))

    def _write_expectations(self) -> None:
        record = self.candidate_record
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
                "workflow": copy.deepcopy(self.ci_workflow),
                "issuing_app_id": APP_ID,
                "run_id": RUN_ID,
                "run_attempt": RUN_ATTEMPT,
                "jobs": copy.deepcopy(CI_JOBS),
            },
            "installed_test": {"run_id": 400, "attempt": 1},
            "candidate_digest": record["candidate_digest"],
            "upstream_lock": record["upstream_lock"],
            "policy_sha256": sha256_bytes(self.policy.read_bytes()),
            "inventory_sha256": None,
            "signing": {"disposition": "minisign", "exception_sha256": None},
        }
        write_json(self.expectations, expectations)

    def _write_receipts(self) -> None:
        evidence = {
            "conformance-observed.json": b'{"check":"plugin-conformance","exit_code":0}\n',
            "install-observed.json": b'{"check":"plugin-install","exit_code":0,"isolated":true}\n',
        }
        for name, content in evidence.items():
            (self.receipt_evidence_dir / name).write_bytes(content)
        evidence_entries = [
            {
                "name": name,
                "bytes": len(content),
                "sha256": sha256_bytes(content),
                "storage": {"kind": "content-addressed", "locator": f"isolated-store://example/{name}"},
            }
            for name, content in sorted(evidence.items())
        ]
        ci = {
            "schema": seal.SCHEMA_CI_RECEIPT,
            "authority": {"id": PRODUCER_AUTHORITY_ID},
            "repository": REPO,
            "repository_id": REPO_ID,
            "commit": COMMIT,
            "event": json.loads(self.policy.read_text(encoding="utf-8"))["ci_event"],
            "workflow": copy.deepcopy(self.ci_workflow),
            "issuing_app_id": APP_ID,
            "run_id": RUN_ID,
            "run_attempt": RUN_ATTEMPT,
            "read_only": True,
            "observed_at": iso(NOW),
            "jobs": [
                {
                    "id": job["id"],
                    "name": job["name"],
                    "category": job["category"],
                    "conclusion": "success",
                }
                for job in self.ci_jobs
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
            "repository": REPO,
            "repository_id": REPO_ID,
            "tag": TAG,
            "version": VERSION,
            "commit": COMMIT,
            "profile": PROFILE,
            "workflow": self.candidate_record["workflow"],
            "candidate_digest": self.candidate_record["candidate_digest"],
            "candidate_manifest_sha256": sha256_bytes((self.candidate / "candidate.json").read_bytes()),
            "expectations_sha256": sha256_bytes(self.expectations.read_bytes()),
            "policy_sha256": sha256_bytes(self.policy.read_bytes()),
            "upstream_lock": self.candidate_record["upstream_lock"],
            "run_id": 400,
            "attempt": 1,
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
        sign_detached(
            self.installed_evidence,
            self.adapter_secret,
            f"installed {self.candidate_record['candidate_digest']}",
        )

    def _verify(self) -> None:
        self.assert_ok(
            self.run(
                "verify",
                "--candidate-dir", str(self.candidate),
                "--expectations", str(self.expectations),
                "--policy", str(self.policy),
                "--dependency-lock", str(self.lock),
                "--verifier-key", str(self.verifier_secret),
                "--ci-receipt", str(self.ci_receipt),
                "--installed-evidence", str(self.installed_evidence),
                "--evidence-dir", str(self.receipt_evidence_dir),
                "--run-id", "202",
                "--run-attempt", "1",
                "--out", str(self.verification),
            )
        )

    def _seal(self) -> str:
        result = self.assert_ok(
            self.run(
                "seal",
                "--candidate-dir", str(self.candidate),
                "--expectations", str(self.expectations),
                "--verification-dir", str(self.verification),
                "--policy", str(self.policy),
                "--dependency-lock", str(self.lock),
                "--signing-key", str(self.release_secret),
                "--signing-public-key", self.release_public,
                "--out", str(self.staged),
                "--today", NOW.date().isoformat(),
            )
        )
        return result.stdout.strip()

    def _approved_context(self) -> dict:
        package = self.verification
        seal_record = json.loads((self.staged / "seal.json").read_text(encoding="utf-8"))
        sealed_bundle = seal_record["sealed_bundle"]
        return {
            "schema": bridge.SCHEMA_APPROVED,
            "policy_sha256": sha256_bytes(self.policy.read_bytes()),
            "expectations_sha256": sha256_bytes(self.expectations.read_bytes()),
            "ci_receipt_sha256": sha256_bytes((package / "ci-receipt.json").read_bytes()),
            "ci_receipt_signature_sha256": sha256_bytes(
                (package / "ci-receipt.json.minisig").read_bytes()
            ),
            "verification_sha256": sha256_bytes((package / "verification.json").read_bytes()),
            "verification_signature_sha256": sha256_bytes(
                (package / "verification.json.minisig").read_bytes()
            ),
            "workflow_blob_sha": CI_BLOB,
            "branch_policy_digest": authority.digest_json(self.branch_policy),
            "branch_receipt_digests": sorted(
                receipt["receipt_digest"] for receipt in self.branch_receipts
            ),
            "bundle_digest": self.bundle_digest,
            "release_manifest_sha256": sealed_bundle["release_manifest_sha256"],
            "seal_record_digest": authority.digest_json(sealed_bundle),
        }

    def _approval_document(self) -> dict:
        seal_record = json.loads((self.staged / "seal.json").read_text(encoding="utf-8"))
        sealed_bundle = seal_record["sealed_bundle"]
        return {
            "schema": 1,
            "kind": "release_approval",
            "approval_id": "approval-1",
            "repository": REPO,
            "repository_id": REPO_ID,
            "tag": TAG,
            "version": VERSION,
            "commit": COMMIT,
            "master_commit": COMMIT,
            "profile": PROFILE,
            "policy_digest": authority.digest_json(self.branch_policy),
            "resume": False,
            "caller": {
                "repository": REPO,
                "repository_id": REPO_ID,
                "path": RELEASE_PATH,
                "blob_sha": RELEASE_BLOB,
            },
            "callee": copy.deepcopy(self.branch_policy["repositories"][REPO]["publisher"]["callee"]),
            "environment": "release",
            "bundle_digest": sealed_bundle["bundle_digest"],
            "release_manifest_sha256": sealed_bundle["release_manifest_sha256"],
            "seal_record_digest": authority.digest_json(sealed_bundle),
            "checks": [
                {
                    "name": "ci",
                    "app_id": APP_ID,
                    "app_slug": APP_SLUG,
                    "check_run_id": CHECK_RUN_ID,
                    "check_suite_id": SUITE_ID,
                    "run_id": RUN_ID,
                    "run_attempt": RUN_ATTEMPT,
                    "workflow_blob_sha": CI_BLOB,
                }
            ],
            "dependencies": [],
            "receipt_digests": [],
            "family_attestation_digest": "sha256:" + "3" * 64,
            "operator": {"login": "alice", "id": 42},
            "issued_at": iso(NOW - timedelta(minutes=5)),
            "expires_at": iso(NOW + timedelta(minutes=30)),
        }

    def kwargs(self, phase: str = "verification", **overrides) -> dict:
        values = {
            "phase": phase,
            "policy_path": self.policy,
            "expectations_path": self.expectations,
            "candidate_dir": self.candidate,
            "dependency_lock": self.lock,
            "inventory": "",
            "verification_dir": self.verification,
            "staged_dir": None,
            "exception": "",
            "approved_digests": copy.deepcopy(self.approved),
            "branch_policy": copy.deepcopy(self.branch_policy),
            "branch_receipts": copy.deepcopy(self.branch_receipts),
            "live_observation": copy.deepcopy(self.observation),
            "approval": None,
        }
        values.update(overrides)
        return values


def tree_snapshot(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): sha256_bytes(path.read_bytes())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class ReleaseCiBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.base = Scenario(Path(cls.temporary.name) / "base")
        cls.ci_receipt = json.loads((cls.base.verification / "ci-receipt.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def assertProblem(self, kwargs: dict, contains: str = "") -> None:
        with self.assertRaises(bridge.Problem) as caught:
            bridge.reconcile_ci_evidence(**kwargs)
        if contains:
            self.assertIn(contains, str(caught.exception))

    def test_reconciles_signed_evidence_at_verification_approval_and_promotion(self):
        before_verification = tree_snapshot(self.base.verification)
        before_staged = tree_snapshot(self.base.staged)
        before_receipts = copy.deepcopy(self.base.branch_receipts)
        verification = bridge.reconcile_ci_evidence(**self.base.kwargs("verification"))
        approval = bridge.reconcile_ci_evidence(
            **self.base.kwargs(
                "approval",
                approval=copy.deepcopy(self.base.approval),
                live_observation=copy.deepcopy(self.base.approval_observation),
            )
        )
        promotion = bridge.reconcile_ci_evidence(
            **self.base.kwargs(
                "promotion",
                approval=copy.deepcopy(self.base.approval),
                live_observation=copy.deepcopy(self.base.approval_observation),
            )
        )
        for result, phase in (
            (verification, "verification"),
            (approval, "approval"),
            (promotion, "promotion"),
        ):
            self.assertEqual(result["schema"], bridge.SCHEMA_RECONCILIATION)
            self.assertEqual(result["phase"], phase)
            self.assertEqual(result["repository"], REPO)
            self.assertEqual(result["repository_id"], REPO_ID)
            self.assertEqual(result["commit"], COMMIT)
            self.assertEqual(result["event"], "push")
            self.assertEqual(result["ref"], "refs/heads/master")
            self.assertEqual(
                result["workflow"],
                {
                    "repository": REPO,
                    "path": CI_PATH,
                    "sha": COMMIT,
                    "blob_sha": CI_BLOB,
                    "ref": f"{REPO}/{CI_PATH}@refs/heads/master",
                },
            )
            self.assertEqual(result["app"], {"id": APP_ID, "slug": APP_SLUG})
            self.assertEqual(
                result["run"],
                {
                    "id": RUN_ID,
                    "attempt": RUN_ATTEMPT,
                    "check_suite_id": SUITE_ID,
                    "event": "push",
                    "head_branch": "master",
                    "head_sha": COMMIT,
                },
            )
            self.assertEqual(
                result["jobs"],
                [
                    {
                        "id": JOB_ID,
                        "name": "ci",
                        "category": "ci",
                        "conclusion": "success",
                        "check_run_id": CHECK_RUN_ID,
                        "check_suite_id": SUITE_ID,
                        "job_check_run_url": f"https://api.github.com/repos/{REPO}/check-runs/{CHECK_RUN_ID}",
                        "receipt_id": self.base.branch_receipts[0]["receipt_id"],
                        "receipt_digest": self.base.branch_receipts[0]["receipt_digest"],
                    }
                ],
            )
            self.assertEqual(result["ci_evidence"]["format"], "beta-release-ci-receipt/v1")
            self.assertEqual(result["branch_receipts"][0]["format"], "release_ci_authority_receipt")
            self.assertEqual(result["ci_evidence"]["authority_id"], PRODUCER_AUTHORITY_ID)
            self.assertEqual(result["branch_receipts"][0]["authority_id"], BRANCH_AUTHORITY_ID)
            producer_key = base64.b64decode(self.base.ci_public)[-32:]
            branch_key = base64.b64decode(BRANCH_AUTHORITY_PUBLIC)
            self.assertEqual(
                result["ci_evidence"]["authority_key_sha256"], sha256_bytes(producer_key)
            )
            self.assertEqual(
                result["branch_receipts"][0]["authority_key_sha256"],
                sha256_bytes(branch_key),
            )
            self.assertNotEqual(
                result["ci_evidence"]["authority_key_sha256"],
                result["branch_receipts"][0]["authority_key_sha256"],
            )
            self.assertEqual(
                result["ci_evidence"]["ci_receipt_sha256"],
                self.base.approved["ci_receipt_sha256"],
            )
            self.assertRegex(result["reconciliation_digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertIsNone(verification["approval"])
        self.assertEqual(approval["approval"]["approval_id"], "approval-1")
        self.assertEqual(approval["approval"]["approval_digest"], authority.approval_digest(self.base.approval))
        self.assertEqual(promotion["approval"], approval["approval"])
        # The two signed formats are never modified, converted or re-signed.
        self.assertEqual(tree_snapshot(self.base.verification), before_verification)
        self.assertEqual(tree_snapshot(self.base.staged), before_staged)
        self.assertEqual(self.base.branch_receipts, before_receipts)
        with self.assertRaises(bridge.Problem):
            seal.validate_ci_receipt_obj(self.base.branch_receipts[0])
        with self.assertRaises(bridge.Problem):
            authority.validate_ci_authority_receipt(
                self.ci_receipt, self.base.branch_policy, REPO, NOW
            )

    def test_verification_package_and_staged_bundle_verified_inputs(self):
        staged = bridge.reconcile_ci_evidence(
            **self.base.kwargs("verification", verification_dir=None, staged_dir=self.base.staged)
        )
        self.assertEqual(staged["ci_evidence"]["bundle_digest"], self.base.bundle_digest)
        both = bridge.reconcile_ci_evidence(
            **self.base.kwargs(
                "verification",
                verification_dir=self.base.verification,
                staged_dir=self.base.staged,
            )
        )
        self.assertEqual(both["reconciliation_digest"], staged["reconciliation_digest"])
        approved = copy.deepcopy(self.base.approved)
        approved["bundle_digest"] = None
        self.assertProblem(
            self.base.kwargs(
                "verification",
                verification_dir=None,
                staged_dir=self.base.staged,
                approved_digests=approved,
            ),
            "approved independent bundle digest",
        )
        for field, bad, expected in (
            ("bundle_digest", "0" * 64, "bundle digest"),
            ("release_manifest_sha256", "0" * 64, "manifest digest"),
            ("seal_record_digest", "sha256:" + "0" * 64, "record digest"),
        ):
            approved = copy.deepcopy(self.base.approved)
            approved[field] = bad
            self.assertProblem(
                self.base.kwargs(
                    "verification",
                    verification_dir=None,
                    staged_dir=self.base.staged,
                    approved_digests=approved,
                ),
                expected,
            )
        self.assertProblem(
            self.base.kwargs("verification", verification_dir=None, staged_dir=None),
            "verification_dir or staged_dir",
        )

    def test_requires_canonical_31_signature_and_approved_digests(self):
        # No self-asserted JSON proof: tampering a signed package fails the canonical minisign verification.
        with tempfile.TemporaryDirectory() as temporary:
            tampered = Path(temporary) / "verification"
            shutil.copytree(self.base.verification, tampered)
            receipt = json.loads((tampered / "ci-receipt.json").read_text(encoding="utf-8"))
            receipt["jobs"][0]["conclusion"] = "success"
            receipt["jobs"][0]["id"] = 9002
            write_json(tampered / "ci-receipt.json", receipt)
            self.assertProblem(
                self.base.kwargs("verification", verification_dir=tampered),
            )
            staged = Path(temporary) / "staged"
            shutil.copytree(self.base.staged, staged)
            bundle_file = staged / "bundle" / "conformance.json"
            bundle_file.write_bytes(b'{"conforms":false}\n')
            self.assertProblem(
                self.base.kwargs("verification", verification_dir=None, staged_dir=staged)
            )
        for field in (
            "policy_sha256",
            "expectations_sha256",
            "ci_receipt_sha256",
            "ci_receipt_signature_sha256",
            "verification_sha256",
            "verification_signature_sha256",
            "workflow_blob_sha",
            "branch_policy_digest",
        ):
            approved = copy.deepcopy(self.base.approved)
            approved[field] = (
                "0" * 40
                if field == "workflow_blob_sha"
                else (
                    "sha256:" + "0" * 64
                    if field == "branch_policy_digest"
                    else "0" * 64
                )
            )
            self.assertProblem(
                self.base.kwargs("verification", approved_digests=approved),
                "workflow" if field == "workflow_blob_sha" else "approved independent context",
            )
        approved = copy.deepcopy(self.base.approved)
        approved["branch_receipt_digests"] = ["sha256:" + "0" * 64]
        self.assertProblem(
            self.base.kwargs("verification", approved_digests=approved),
            "approved independent receipt digests",
        )
        approved = copy.deepcopy(self.base.approved)
        approved["branch_receipt_digests"] = list(
            reversed(self.base.approved["branch_receipt_digests"] + ["sha256:" + "1" * 64])
        )
        self.assertProblem(self.base.kwargs("verification", approved_digests=approved))
        malformed = copy.deepcopy(self.base.approved)
        malformed["extra"] = True
        self.assertProblem(
            self.base.kwargs("verification", approved_digests=malformed),
            "unknown field",
        )

    def test_exact_app_run_suite_attempt_job_and_category_comparisons(self):
        # Job id mismatch: the #32 side is internally valid for another job id, but does not match #31.
        policy = branch_policy_document()
        world = World(job_id=9002)
        _world, reader, receipts = stage_branch_receipts(policy, world=world)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(policy=policy, reader=reader, receipts=receipts),
                approved_digests=approved,
            ),
            "job ids, names and categories",
        )

        # Run id mismatch.
        policy = branch_policy_document()
        world = World(run_id=3002)
        _world, reader, receipts = stage_branch_receipts(policy, world=world)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(policy=policy, reader=reader, receipts=receipts),
                approved_digests=approved,
            ),
            "approved CI run",
        )

        # App id mismatch.
        policy = branch_policy_document(app_id=9999)
        world = World(app_id=9999)
        _world, reader, receipts = stage_branch_receipts(policy, world=world)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(policy=policy, reader=reader, receipts=receipts),
                approved_digests=approved,
            ),
            "App",
        )

        # Category mismatch through the authoritative inventory check category.
        inventory = copy.deepcopy(INVENTORY)
        for entry in inventory["repositories"]:
            if entry["repository"] == REPO:
                entry["required_checks"][0]["category"] = "migration"
        policy = branch_policy_document(inventory=inventory)
        world = World()
        _world, reader, receipts = stage_branch_receipts(policy, world=world)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(policy=policy, reader=reader, receipts=receipts),
                approved_digests=approved,
            ),
            "categories",
        )

    def test_exact_workflow_path_sha_blob_and_live_run_checks(self):
        # Approved workflow blob digest mismatch.
        approved = copy.deepcopy(self.base.approved)
        approved["workflow_blob_sha"] = "0" * 40
        self.assertProblem(
            self.base.kwargs("verification", approved_digests=approved),
            "workflow",
        )
        # Workflow path mismatch on the #32 side.
        policy = branch_policy_document(workflow_path=".github/workflows/lint.yml", workflow_blob_sha=CI_BLOB)
        world = World(workflow_path=".github/workflows/lint.yml")
        _world, reader, receipts = stage_branch_receipts(policy, world=world)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(policy=policy, reader=reader, receipts=receipts),
                approved_digests=approved,
            ),
            "workflow",
        )
        # Workflow blob mismatch on the #32 and live side.
        changed_content = b"name: ci\non: push\n# changed\n"
        changed_blob = authority.git_blob_oid(changed_content)
        policy = branch_policy_document(workflow_blob_sha=changed_blob)
        world = World(workflow_content=changed_content)
        _world, reader, receipts = stage_branch_receipts(policy, world=world)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(policy=policy, reader=reader, receipts=receipts),
                approved_digests=approved,
            ),
            "workflow",
        )
        # The canonical live hook refuses a failed current run, and the bridge refuses a failed observation.
        failed_world = copy.deepcopy(self.base.world)
        failed_world.check_runs[0]["conclusion"] = "failure"
        failed_world.jobs[(RUN_ID, RUN_ATTEMPT)][0]["conclusion"] = "failure"
        failed_reader = authority.GitHubReader(FakeTransport(failed_world))
        with self.assertRaises(authority.Problem):
            self.base.observe(reader=failed_reader)
        failed_observation = copy.deepcopy(self.base.observation)
        failed_observation["branch_checks"][0]["job_conclusion"] = "failure"
        self.assertProblem(
            self.base.kwargs("verification", live_observation=failed_observation),
            "successful completed job",
        )
        # A new attempt or changed branch check observed after staging is refused.
        changed_attempt = copy.deepcopy(self.base.observation)
        changed_attempt["branch_checks"][0]["run"]["attempt"] = 2
        self.assertProblem(
            self.base.kwargs("verification", live_observation=changed_attempt),
        )
        changed_check = copy.deepcopy(self.base.observation)
        changed_check["branch_checks"][0]["job_id"] = 9002
        self.assertProblem(
            self.base.kwargs("verification", live_observation=changed_check),
        )

    def test_nested_live_run_fields_and_observation_approval_window(self):
        for key, value, expected in (
            ("event", "pull_request", "branch event"),
            ("head_branch", "other", "branch event"),
            ("repository_id", REPO_ID + 1, "branch event"),
            ("head_repository_id", REPO_ID + 1, "branch event"),
        ):
            observation = copy.deepcopy(self.base.observation)
            observation["branch_checks"][0]["run"][key] = value
            self.assertProblem(
                self.base.kwargs("verification", live_observation=observation),
                expected,
            )

        # A current approval does not make a live observation decided outside its validity window acceptable.
        approval = copy.deepcopy(self.base.approval)
        approval["issued_at"] = iso(NOW - timedelta(minutes=1))
        approval["expires_at"] = iso(NOW + timedelta(minutes=30))
        observation = self.base.observation_for_approval(approval)
        observation["decided_at"] = iso(NOW - timedelta(minutes=2))
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=approval,
                live_observation=observation,
            ),
            "approval validity window",
        )

    def test_live_observation_nested_facts_jobs_and_contradictions_fail_closed(self):
        extra_job = {
            "id": 9002,
            "name": "extra",
            "run_id": RUN_ID,
            "run_attempt": RUN_ATTEMPT,
            "head_sha": COMMIT,
            "status": "completed",
            "conclusion": "success",
            "check_run_id": 1002,
        }
        cases = [
            (
                "check status",
                lambda o: o["branch_checks"][0].update(
                    {"check_status": "in_progress", "check_conclusion": None}
                ),
                "check_status",
            ),
            (
                "check conclusion",
                lambda o: o["branch_checks"][0].update({"check_conclusion": "failure"}),
                "check_conclusion",
            ),
            (
                "check reusable",
                lambda o: o["branch_checks"][0].update({"reusable": True}),
                "reusable",
            ),
            (
                "active publication job",
                lambda o: o["branch_checks"][0].update({"active_publication_job": True}),
                "active_publication_job",
            ),
            (
                "branch runner",
                lambda o: o["branch_checks"][0].update({"runner": "boxd"}),
                "runner",
            ),
            (
                "branch runner labels",
                lambda o: o["branch_checks"][0].update({"runner_labels": ["boxd"]}),
                "runner",
            ),
            (
                "missing jobs",
                lambda o: o["branch_checks"][0].pop("jobs"),
                "missing",
            ),
            (
                "empty jobs",
                lambda o: o["branch_checks"][0].update({"jobs": []}),
                "jobs",
            ),
            (
                "nested job failure",
                lambda o: o["branch_checks"][0]["jobs"][0].update(
                    {"status": "failure", "conclusion": "failure"}
                ),
                "jobs",
            ),
            (
                "nested job wrong commit",
                lambda o: o["branch_checks"][0]["jobs"][0].update({"head_sha": "f" * 40}),
                "jobs",
            ),
            (
                "nested job wrong check run",
                lambda o: o["branch_checks"][0]["jobs"][0].update({"check_run_id": 9999}),
                "jobs",
            ),
            (
                "extra nested job",
                lambda o: o["branch_checks"][0]["jobs"].append(copy.deepcopy(extra_job)),
                "jobs",
            ),
            (
                "missing nested job field",
                lambda o: o["branch_checks"][0]["jobs"][0].pop("conclusion"),
                "missing",
            ),
            (
                "extra nested job field",
                lambda o: o["branch_checks"][0]["jobs"][0].update({"extra": True}),
                "unknown field",
            ),
            (
                "missing check field",
                lambda o: o["branch_checks"][0].pop("check_status"),
                "missing",
            ),
            (
                "extra check field",
                lambda o: o["branch_checks"][0].update({"extra": True}),
                "unknown field",
            ),
            (
                "missing run field",
                lambda o: o["branch_checks"][0]["run"].pop("status"),
                "missing",
            ),
            (
                "extra run field",
                lambda o: o["branch_checks"][0]["run"].update({"extra": True}),
                "unknown field",
            ),
            (
                "nested run active",
                lambda o: o["branch_checks"][0]["run"].update(
                    {"status": "in_progress", "conclusion": None}
                ),
                "successful completed job",
            ),
            (
                "nested run path",
                lambda o: o["branch_checks"][0]["run"].update(
                    {"path": ".github/workflows/other.yml"}
                ),
                "workflow",
            ),
            (
                "nested run event",
                lambda o: o["branch_checks"][0]["run"].update({"event": "pull_request"}),
                "branch event",
            ),
            (
                "nested run attempt",
                lambda o: o["branch_checks"][0]["run"].update({"attempt": 2}),
                "attempt",
            ),
            (
                "nested run suite",
                lambda o: o["branch_checks"][0]["run"].update({"check_suite_id": 2002}),
                "suite",
            ),
            (
                "referenced workflows wrong type",
                lambda o: o["branch_checks"][0].update({"referenced_workflows": "none"}),
                "referenced_workflows",
            ),
            (
                "repository owner",
                lambda o: o["repository"]["owner"].update({"id": 999}),
                "owner",
            ),
            (
                "receipt not object",
                lambda o: o["ci_authority_receipts"].__setitem__(0, "x"),
                "receipt",
            ),
        ]
        for label, mutate, expected in cases:
            with self.subTest(label=label):
                observation = copy.deepcopy(self.base.observation)
                mutate(observation)
                self.assertProblem(
                    self.base.kwargs("verification", live_observation=observation),
                    expected,
                )

    def test_referenced_workflows_grounded_in_exact_uses_and_strict_types(self):
        older_sha = "1" * 40
        other_sha = "2" * 40
        tag_sha = "c" * 40
        custom_content = (
            "name: ci\n"
            "on: push\n"
            "jobs:\n"
            "  local_one:\n"
            "    uses: ./.github/workflows/reusable-one.yml\n"
            "  local_two:\n"
            "    uses: ./.github/workflows/reusable-two.yml\n"
            "  remote_same_path:\n"
            f"    uses: {REPO}/.github/workflows/reusable-one.yml@{older_sha}\n"
            "  pinned_one:\n"
            f"    uses: {CENTRAL_REPO}/{CALLEE_PATH}@{CALLEE_SHA}\n"
            "  pinned_two:\n"
            f"    uses: {CENTRAL_REPO}/{CALLEE_PATH}@{other_sha}\n"
            "  mutable_branch:\n"
            f"    uses: {CENTRAL_REPO}/.github/workflows/reusable-other.yml@master\n"
            "  mutable_full_same:\n"
            f"    uses: {CENTRAL_REPO}/.github/workflows/reusable-other.yml@refs/heads/master\n"
            "  mutable_full_tag:\n"
            f"    uses: {CENTRAL_REPO}/.github/workflows/reusable-other.yml@refs/tags/v1\n"
            "  mutable_other_file:\n"
            f"    uses: {CENTRAL_REPO}/.github/workflows/reusable-extra.yml@master\n"
            "  mutable_tag:\n"
            f"    uses: {CENTRAL_REPO}/.github/workflows/reusable-other.yml@v1\n"
        ).encode("utf-8")
        custom_blob = authority.git_blob_oid(custom_content)
        world = World(workflow_content=custom_content)
        world.runs[0]["referenced_workflows"] = [
            {
                "path": f"{REPO}/.github/workflows/reusable-one.yml@{COMMIT}",
                "sha": COMMIT,
                "ref": "refs/heads/master",
            },
            {
                "path": f"{REPO}/.github/workflows/reusable-one.yml@{older_sha}",
                "sha": older_sha,
                "ref": "refs/tags/v2",
            },
            {
                "path": f"{REPO}/.github/workflows/reusable-two.yml@{COMMIT}",
                "sha": COMMIT,
                "ref": "refs/heads/master",
            },
            {
                "path": f"{CENTRAL_REPO}/{CALLEE_PATH}@{CALLEE_SHA}",
                "sha": CALLEE_SHA,
                "ref": None,
            },
            {
                "path": f"{CENTRAL_REPO}/{CALLEE_PATH}@{other_sha}",
                "sha": other_sha,
                "ref": "refs/heads/master",
            },
            {
                "path": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@master",
                "sha": "a" * 40,
                "ref": "refs/heads/master",
            },
            {
                "path": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@refs/heads/master",
                "sha": "a" * 40,
                "ref": "refs/heads/master",
            },
            {
                "path": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@refs/tags/v1",
                "sha": tag_sha,
                "ref": "refs/tags/v1",
            },
            {
                "path": f"{CENTRAL_REPO}/.github/workflows/reusable-extra.yml@master",
                "sha": "a" * 40,
                "ref": "refs/heads/master",
            },
            {
                "path": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@v1",
                "sha": tag_sha,
                "ref": "refs/tags/v1",
            },
        ]
        policy = branch_policy_document(workflow_blob_sha=custom_blob)
        _world, reader, receipts = stage_branch_receipts(policy, world=world)
        approved = self._approved_for(policy, receipts)
        approved["workflow_blob_sha"] = custom_blob
        observation = self.base.observe(policy=policy, reader=reader, receipts=receipts)
        self.assertEqual(
            observation["branch_checks"][0]["workflow_uses"],
            [
                {"job_id": "local_one", "uses": "./.github/workflows/reusable-one.yml"},
                {"job_id": "local_two", "uses": "./.github/workflows/reusable-two.yml"},
                {"job_id": "mutable_branch", "uses": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@master"},
                {"job_id": "mutable_full_same", "uses": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@refs/heads/master"},
                {"job_id": "mutable_full_tag", "uses": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@refs/tags/v1"},
                {"job_id": "mutable_other_file", "uses": f"{CENTRAL_REPO}/.github/workflows/reusable-extra.yml@master"},
                {"job_id": "mutable_tag", "uses": f"{CENTRAL_REPO}/.github/workflows/reusable-other.yml@v1"},
                {"job_id": "pinned_one", "uses": f"{CENTRAL_REPO}/{CALLEE_PATH}@{CALLEE_SHA}"},
                {"job_id": "pinned_two", "uses": f"{CENTRAL_REPO}/{CALLEE_PATH}@{other_sha}"},
                {"job_id": "remote_same_path", "uses": f"{REPO}/.github/workflows/reusable-one.yml@{older_sha}"},
            ],
        )
        result = bridge.reconcile_ci_evidence(
            **self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=observation,
                approved_digests=approved,
            )
        )
        self.assertEqual(result["repository"], REPO)

        duplicate = copy.deepcopy(observation)
        duplicate["branch_checks"][0]["referenced_workflows"].append(
            copy.deepcopy(duplicate["branch_checks"][0]["referenced_workflows"][0])
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=duplicate,
                approved_digests=approved,
            ),
            "duplicate",
        )
        contradictory = copy.deepcopy(observation)
        changed = copy.deepcopy(
            contradictory["branch_checks"][0]["referenced_workflows"][0]
        )
        changed["sha"] = "b" * 40
        contradictory["branch_checks"][0]["referenced_workflows"].append(changed)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=contradictory,
                approved_digests=approved,
            ),
            "contradictory",
        )
        missing = copy.deepcopy(observation)
        missing["branch_checks"][0]["referenced_workflows"].pop(0)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=missing,
                approved_digests=approved,
            ),
            "matched 0 referenced workflows",
        )
        unmatched = copy.deepcopy(observation)
        unmatched["branch_checks"][0]["referenced_workflows"].append(
            {
                "path": f"{REPO}/.github/workflows/fake.yml@{COMMIT}",
                "sha": COMMIT,
                "ref": "refs/heads/master",
            }
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=unmatched,
                approved_digests=approved,
            ),
            "unmatched entries",
        )
        # Same mutable resolved ref with different raw path forms or files must keep one SHA.
        same_ref_conflict = copy.deepcopy(observation)
        for entry in same_ref_conflict["branch_checks"][0]["referenced_workflows"]:
            if entry["path"].endswith("reusable-other.yml@refs/heads/master"):
                entry["sha"] = "d" * 40
                break
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=same_ref_conflict,
                approved_digests=approved,
            ),
            "conflicting mutable ref",
        )
        other_file_conflict = copy.deepcopy(observation)
        for entry in other_file_conflict["branch_checks"][0]["referenced_workflows"]:
            if entry["path"].endswith("reusable-extra.yml@master"):
                entry["sha"] = "d" * 40
                break
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=other_file_conflict,
                approved_digests=approved,
            ),
            "conflicting mutable ref",
        )
        # A single check cannot smuggle a reference when the exact workflow has no reusable uses.
        single = copy.deepcopy(self.base.observation)
        single["branch_checks"][0]["referenced_workflows"] = [
            {
                "path": f"{REPO}/{CI_PATH}@{COMMIT}",
                "sha": COMMIT,
                "ref": "refs/heads/master",
            }
        ]
        self.assertProblem(
            self.base.kwargs("verification", live_observation=single),
            "exact verified workflow has no reusable uses",
        )
        # Strict typed equality keeps JSON true distinct from integer 1 in receipts and approval.
        typed_receipt = copy.deepcopy(self.base.observation)
        typed_receipt["ci_authority_receipts"][0]["run_attempt"] = True
        self.assertProblem(
            self.base.kwargs("verification", live_observation=typed_receipt),
            "validated receipts",
        )
        typed_approval = self.base.observation_for_approval(self.base.approval)
        typed_approval["approval"]["checks"][0]["run_attempt"] = True
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=copy.deepcopy(self.base.approval),
                live_observation=typed_approval,
            ),
            "approval does not match",
        )

    def test_live_observation_requires_unique_attempt_and_suite_per_run(self):
        policy = branch_policy_document()
        second_policy_check = copy.deepcopy(
            policy["repositories"][REPO]["required_checks"][0]
        )
        second_policy_check["name"] = "ci2"
        policy["repositories"][REPO]["required_checks"].append(second_policy_check)
        policy_digest = authority.digest_json(policy)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = policy_digest
        base_check = copy.deepcopy(self.base.observation["branch_checks"][0])
        base_receipt = copy.deepcopy(self.base.branch_receipts[0])

        def build_observation(attempt: int, suite_id: int) -> tuple[dict, list[dict]]:
            observation = copy.deepcopy(self.base.observation)
            observation["policy_digest"] = policy_digest
            observation["branch_protection"]["checks"].append(
                {"name": "ci2", "app_id": APP_ID}
            )
            second_check = copy.deepcopy(base_check)
            second_check.update(
                {
                    "name": "ci2",
                    "check_run_id": 1002,
                    "check_suite_id": suite_id,
                    "job_id": 9002,
                    "job_name": "ci2",
                    "job_check_run_url": (
                        f"https://api.github.com/repos/{REPO}/check-runs/1002"
                    ),
                    "run_attempt": attempt,
                }
            )
            second_check["run"]["attempt"] = attempt
            second_check["run"]["check_suite_id"] = suite_id
            second_check["jobs"] = [
                {
                    "id": 9002,
                    "name": "ci2",
                    "run_id": RUN_ID,
                    "run_attempt": attempt,
                    "head_sha": COMMIT,
                    "status": "completed",
                    "conclusion": "success",
                    "check_run_id": 1002,
                }
            ]
            second_receipt = copy.deepcopy(base_receipt)
            second_receipt.update(
                {
                    "check_name": "ci2",
                    "check_run_id": 1002,
                    "check_suite_id": suite_id,
                    "run_check_suite_id": suite_id,
                    "job_id": 9002,
                    "job_name": "ci2",
                    "job_check_run_url": (
                        f"https://api.github.com/repos/{REPO}/check-runs/1002"
                    ),
                    "run_attempt": attempt,
                }
            )
            observation["branch_checks"].append(second_check)
            observation["ci_authority_receipts"] = [
                copy.deepcopy(base_receipt),
                second_receipt,
            ]
            return observation, [copy.deepcopy(base_receipt), second_receipt]

        for attempt, suite_id, expected in (
            (2, SUITE_ID, "mixes current attempts"),
            (RUN_ATTEMPT, 2002, "mixes check suites"),
        ):
            with self.subTest(attempt=attempt, suite_id=suite_id):
                observation, receipts = build_observation(attempt, suite_id)
                with self.assertRaisesRegex(bridge.Problem, expected):
                    bridge._validate_live_observation(
                        observation,
                        approved=approved,
                        branch_policy=policy,
                        repo=REPO,
                        repo_id=REPO_ID,
                        commit=COMMIT,
                        receipts=receipts,
                        approval_obj=None,
                        phase="verification",
                        current_time=NOW,
                    )

    def test_commit_ref_event_and_repository_mismatches_fail_closed(self):
        # A validly re-signed #32 receipt for another commit is refused by the current-run binding.
        clean = copy.deepcopy(self.base.branch_receipts[0])
        other_commit = "d" * 40
        claims = copy.deepcopy(clean["oidc_claims"])
        claims["sha"] = other_commit
        claims["workflow_sha"] = other_commit
        forged = re_sign_receipt(
            clean,
            {
                "commit": other_commit,
                "workflow_sha": other_commit,
                "run_head_sha": other_commit,
                "oidc_claims": claims,
            },
        )
        approved = copy.deepcopy(self.base.approved)
        approved["branch_receipt_digests"] = [forged["receipt_digest"]]
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_receipts=[forged],
                approved_digests=approved,
            ),
        )
        # A validly re-signed receipt with another ref or event is refused by the canonical validator.
        claims = copy.deepcopy(clean["oidc_claims"])
        claims["ref"] = "refs/tags/beta-v0.0.0"
        claims["ref_type"] = "tag"
        forged_ref = re_sign_receipt(clean, {"ref": "refs/tags/beta-v0.0.0", "oidc_claims": claims})
        approved = copy.deepcopy(self.base.approved)
        approved["branch_receipt_digests"] = [forged_ref["receipt_digest"]]
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_receipts=[forged_ref],
                approved_digests=approved,
            ),
            "ref",
        )
        claims = copy.deepcopy(clean["oidc_claims"])
        claims["event_name"] = "pull_request"
        forged_event = re_sign_receipt(clean, {"oidc_claims": claims})
        approved = copy.deepcopy(self.base.approved)
        approved["branch_receipt_digests"] = [forged_event["receipt_digest"]]
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_receipts=[forged_event],
                approved_digests=approved,
            ),
            "event",
        )
        # Repository id mismatch is refused by the canonical #32 validator.
        policy = branch_policy_document()
        policy["repositories"][REPO]["repository_id"] = REPO_ID + 1
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                approved_digests=approved,
            )
        )

    def test_31_event_and_workflow_mismatch_with_valid_independent_evidence(self):
        # A separate, internally valid #31 flow with a non-push event cannot reconcile with #32 push receipts.
        with tempfile.TemporaryDirectory() as temporary:
            other = Scenario(Path(temporary) / "event", ci_event="workflow_dispatch")
            self.assertProblem(
                other.kwargs("verification"),
                "push",
            )
        # A central CI workflow repository is valid #31 evidence but cannot match the candidate branch workflow.
        with tempfile.TemporaryDirectory() as temporary:
            other = Scenario(
                Path(temporary) / "central",
                ci_workflow_repo=CENTRAL_REPO,
                ci_workflow_path=".github/workflows/ci.yml",
                ci_workflow_commit="c" * 40,
            )
            self.assertProblem(
                other.kwargs("verification"),
                "candidate repository",
            )

    def test_approval_phase_binds_check_identity_policy_bundle_and_current_window(self):
        self.assertProblem(
            self.base.kwargs("verification", approval=copy.deepcopy(self.base.approval)),
            "verification phase",
        )
        self.assertProblem(
            self.base.kwargs("approval"),
            "externally approved release approval",
        )
        for field, value, expected in (
            ("tag", "beta-v0.0.1", "patch"),
            ("version", "0.0.1-beta", "patch"),
            ("commit", "d" * 40, "master_commit"),
            ("profile", "contract", "profile"),
            ("repository_id", REPO_ID + 1, "repository_id"),
            ("bundle_digest", "0" * 64, "bundle digest"),
            ("release_manifest_sha256", "1" * 64, "release manifest"),
            ("seal_record_digest", "sha256:" + "2" * 64, "seal record"),
            ("policy_digest", "sha256:" + "4" * 64, "policy"),
        ):
            approval = copy.deepcopy(self.base.approval)
            approval[field] = value
            self.assertProblem(
                self.base.kwargs(
                    "approval",
                    approval=approval,
                    live_observation=self.base.observation_for_approval(approval),
                ),
                expected,
            )
        approval = copy.deepcopy(self.base.approval)
        approval["checks"][0]["check_run_id"] = 1002
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=approval,
                live_observation=self.base.observation_for_approval(approval),
            ),
            "check",
        )
        approval = copy.deepcopy(self.base.approval)
        approval["checks"][0]["check_suite_id"] = 2002
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=approval,
                live_observation=self.base.observation_for_approval(approval),
            ),
        )
        approval = copy.deepcopy(self.base.approval)
        approval["checks"][0]["run_id"] = 3002
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=approval,
                live_observation=self.base.observation_for_approval(approval),
            ),
        )
        approval = copy.deepcopy(self.base.approval)
        approval["checks"][0]["run_attempt"] = 2
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=approval,
                live_observation=self.base.observation_for_approval(approval),
            ),
        )
        approval = copy.deepcopy(self.base.approval)
        approval["checks"][0]["workflow_blob_sha"] = "0" * 40
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=approval,
                live_observation=self.base.observation_for_approval(approval),
            ),
        )
        # Expired approval and revoked operator are refused against the current system clock.
        expired = copy.deepcopy(self.base.approval)
        expired["issued_at"] = iso(NOW - timedelta(minutes=60))
        expired["expires_at"] = iso(NOW - timedelta(minutes=1))
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=expired,
                live_observation=self.base.observation_for_approval(expired),
            ),
            "expired",
        )
        policy = branch_policy_document(extra_revocations={"operators": ["alice"]})
        approval = copy.deepcopy(self.base.approval)
        approval["policy_digest"] = authority.digest_json(policy)
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        # The receipt was signed with the old policy digest, so re-stage against the current policy.
        _world, reader, receipts = stage_branch_receipts(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        self.assertProblem(
            self.base.kwargs(
                "approval",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(policy=policy, reader=reader, receipts=receipts),
                approved_digests=approved,
                approval=approval,
            ),
            "revoked",
        )

    def _approved_for(self, policy: dict, receipts: list[dict]) -> dict:
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        approved["branch_receipt_digests"] = sorted(r["receipt_digest"] for r in receipts)
        return approved

    def test_revocations_retraction_and_policy_digest_are_rechecked(self):
        # Retracted signed receipt remains invalid even when it is validly re-signed and approved by digest.
        retracted = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]), {"retracted": True}
        )
        approved = copy.deepcopy(self.base.approved)
        approved["branch_receipt_digests"] = [retracted["receipt_digest"]]
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_receipts=[retracted],
                approved_digests=approved,
            ),
            "retracted",
        )
        # Receipt id revocation in the current policy.
        policy = copy.deepcopy(self.base.branch_policy)
        policy["revocations"]["ci_receipt_ids"] = [
            self.base.branch_receipts[0]["receipt_id"]
        ]
        receipt = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]),
            {"policy_digest": authority.digest_json(policy)},
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=[receipt],
                approved_digests=self._approved_for(policy, [receipt]),
            ),
            "retracted",
        )
        # Authority id revocation.
        policy = branch_policy_document()
        policy["revocations"]["ci_authority_ids"] = [BRANCH_AUTHORITY_ID]
        receipt = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]),
            {"policy_digest": authority.digest_json(policy)},
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=[receipt],
                approved_digests=self._approved_for(policy, [receipt]),
            ),
            "revoked",
        )
        # Expired authority key.
        policy = branch_policy_document(authority_expires_at=iso(NOW - timedelta(minutes=1)))
        receipt = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]),
            {"policy_digest": authority.digest_json(policy)},
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=[receipt],
                approved_digests=self._approved_for(policy, [receipt]),
            ),
            "expired",
        )
        # Repository revocation.
        policy = branch_policy_document(extra_revocations={"repositories": [REPO]})
        receipt = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]),
            {"policy_digest": authority.digest_json(policy)},
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=[receipt],
                approved_digests=self._approved_for(policy, [receipt]),
            ),
            "revoked",
        )
        # Callee workflow sha revocation.
        policy = branch_policy_document(extra_revocations={"workflow_shas": [CALLEE_SHA]})
        receipt = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]),
            {"policy_digest": authority.digest_json(policy)},
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=[receipt],
                approved_digests=self._approved_for(policy, [receipt]),
            ),
            "revoked",
        )
        # Branch workflow commit sha revocation.
        policy = branch_policy_document(extra_revocations={"workflow_shas": [COMMIT]})
        receipt = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]),
            {"policy_digest": authority.digest_json(policy)},
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=[receipt],
                approved_digests=self._approved_for(policy, [receipt]),
            ),
            "revoked",
        )
        # Build workflow commit sha revocation is enforced independently of the branch workflow commit.
        build_sha = "b" * 40
        policy = branch_policy_document()
        policy["repositories"][REPO]["build"]["commit"] = build_sha
        policy["revocations"]["workflow_shas"] = [build_sha]
        receipt = re_sign_receipt(
            copy.deepcopy(self.base.branch_receipts[0]),
            {"policy_digest": authority.digest_json(policy)},
        )
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=[receipt],
                approved_digests=self._approved_for(policy, [receipt]),
            ),
            "build workflow OID is revoked",
        )

    def test_approval_operator_designation_is_checked_at_issuance_and_decision(self):
        operator = {
            "login": "alice",
            "id": 42,
            "role": "owner",
            "git_names": ["Alice Example"],
            "git_emails": ["alice@example.invalid"],
            "not_before": iso(NOW - timedelta(minutes=3)),
        }
        policy = branch_policy_document(operator=operator)
        approval = copy.deepcopy(self.base.approval)
        approval["policy_digest"] = authority.digest_json(policy)
        approval["issued_at"] = iso(NOW - timedelta(minutes=5))
        approval["expires_at"] = iso(NOW + timedelta(minutes=30))
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        self.assertProblem(
            self.base.kwargs(
                "approval",
                branch_policy=policy,
                approved_digests=approved,
                approval=approval,
                live_observation=self.base.observation_for_approval(approval),
            ),
            "not active yet",
        )
        operator = {
            "login": "alice",
            "id": 42,
            "role": "owner",
            "git_names": ["Alice Example"],
            "git_emails": ["alice@example.invalid"],
            "expires_at": iso(NOW - timedelta(minutes=1)),
        }
        policy = branch_policy_document(operator=operator)
        approval = copy.deepcopy(self.base.approval)
        approval["policy_digest"] = authority.digest_json(policy)
        approval["issued_at"] = iso(NOW - timedelta(minutes=5))
        approval["expires_at"] = iso(NOW + timedelta(minutes=30))
        approved = copy.deepcopy(self.base.approved)
        approved["branch_policy_digest"] = authority.digest_json(policy)
        self.assertProblem(
            self.base.kwargs(
                "approval",
                branch_policy=policy,
                approved_digests=approved,
                approval=approval,
                live_observation=self.base.observation_for_approval(approval),
            ),
            "expired",
        )

    def test_requires_distinct_issuer_identities_and_actual_key_material(self):
        # Honest paired issuers are distinct in both name and actual Ed25519 key material.
        result = bridge.reconcile_ci_evidence(**self.base.kwargs("verification"))
        self.assertEqual(result["ci_evidence"]["authority_id"], PRODUCER_AUTHORITY_ID)
        self.assertEqual(result["branch_receipts"][0]["authority_id"], BRANCH_AUTHORITY_ID)
        self.assertNotEqual(
            result["ci_evidence"]["authority_key_sha256"],
            result["branch_receipts"][0]["authority_key_sha256"],
        )

        # Same issuer name in a different role is refused even with a valid receipt and live observation.
        policy = branch_policy_document(
            authority_id=PRODUCER_AUTHORITY_ID,
            authority_public=BRANCH_AUTHORITY_PUBLIC,
        )
        _world, reader, receipts = stage_branch_receipts(policy)
        approved = self._approved_for(policy, receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(
                    policy=policy, reader=reader, receipts=receipts
                ),
                approved_digests=approved,
            ),
            "distinct issuer identities",
        )

        # Same actual Ed25519 key material across #31 and #32 roles is refused even with distinct names.
        raw_producer_key = base64.b64decode(self.base.ci_public)[-32:]
        derived_private = minisign_private_key(self.base.ci_secret)
        derived_public = derived_private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.assertEqual(derived_public, raw_producer_key)
        policy = branch_policy_document(
            authority_id=BRANCH_AUTHORITY_ID,
            authority_public=base64.b64encode(raw_producer_key).decode("ascii"),
        )
        _world, reader, receipts = stage_branch_receipts(policy, signing_key=derived_private)
        approved = self._approved_for(policy, receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(
                    policy=policy, reader=reader, receipts=receipts
                ),
                approved_digests=approved,
            ),
            "distinct issuer key material",
        )

        # Same issuer name as the #31 verifier in the #32 CI authority role is also refused.
        policy = branch_policy_document(
            authority_id=VERIFIER_ID,
            authority_public=BRANCH_AUTHORITY_PUBLIC,
        )
        _world, reader, receipts = stage_branch_receipts(policy)
        approved = self._approved_for(policy, receipts)
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_policy=policy,
                branch_receipts=receipts,
                live_observation=self.base.observe(
                    policy=policy, reader=reader, receipts=receipts
                ),
                approved_digests=approved,
            ),
            "distinct issuer identities",
        )

    def test_library_boundary_and_live_observation_freshness(self):
        self.assertFalse(hasattr(bridge, "main"))
        self.assertFalse(hasattr(bridge, "build_parser"))
        self.assertFalse(hasattr(bridge, "load_branch_receipt_file"))
        reconcile_parameters = inspect.signature(bridge.reconcile_ci_evidence).parameters
        self.assertIn("live_observation", reconcile_parameters)
        for forbidden in (
            "reader",
            "now",
            "today",
            "api_url",
            "token_env",
            "transport",
            "endpoint",
        ):
            self.assertNotIn(forbidden, reconcile_parameters)
        self.assertNotIn("now", inspect.signature(bridge.validate_branch_receipts).parameters)
        self.assertNotIn(
            "today", inspect.signature(bridge.load_verified_ci_evidence).parameters
        )
        self.assertIn("clock", reconcile_parameters)
        self.assertIn("clock", inspect.signature(bridge.validate_branch_receipts).parameters)
        self.assertIn(
            "clock", inspect.signature(bridge.load_verified_ci_evidence).parameters
        )
        # Stale or future live observations and receipt mismatches fail closed against the system clock.
        stale = copy.deepcopy(self.base.observation)
        stale["decided_at"] = iso(NOW - timedelta(hours=2))
        self.assertProblem(
            self.base.kwargs("verification", live_observation=stale), "stale"
        )
        future = copy.deepcopy(self.base.observation)
        future["decided_at"] = iso(
            datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=5)
        )
        self.assertProblem(
            self.base.kwargs("verification", live_observation=future), "future"
        )
        missing = copy.deepcopy(self.base.observation)
        del missing["ci_authority_receipts"]
        self.assertProblem(
            self.base.kwargs("verification", live_observation=missing), "missing"
        )
        extra = copy.deepcopy(self.base.observation)
        extra["unexpected"] = True
        self.assertProblem(
            self.base.kwargs("verification", live_observation=extra), "unknown field"
        )
        changed_receipts = copy.deepcopy(self.base.observation)
        changed_receipts["ci_authority_receipts"][0]["receipt_digest"] = (
            "sha256:" + "0" * 64
        )
        self.assertProblem(
            self.base.kwargs("verification", live_observation=changed_receipts),
            "validated receipts",
        )
        # Approval phases require the live observation to carry the same protected approval.
        self.assertProblem(
            self.base.kwargs(
                "approval",
                approval=copy.deepcopy(self.base.approval),
                live_observation=copy.deepcopy(self.base.observation),
            ),
            "approval does not match",
        )

    def test_clock_revalidation_after_reads_backwards_and_preservation(self):
        from unittest import mock

        original_loader = seal.load_verification_package

        def advancing_loader(clock, **delta):
            def load(*args, **kwargs):
                result = original_loader(*args, **kwargs)
                clock.advance(**delta)
                return result

            return load

        # Approval expiry during the last bridge file read is rejected in the final completion pass.
        clock = FakeClock(NOW)
        approval = copy.deepcopy(self.base.approval)
        approval["issued_at"] = iso(NOW - timedelta(minutes=5))
        approval["expires_at"] = iso(NOW + timedelta(minutes=10))
        observation = self.base.observation_for_approval(approval)
        with mock.patch.object(
            seal,
            "load_verification_package",
            side_effect=advancing_loader(clock, minutes=15),
        ):
            self.assertProblem(
                self.base.kwargs(
                    "approval",
                    approval=approval,
                    live_observation=observation,
                    clock=clock,
                ),
                "expired",
            )

        # Branch receipt authority expiry during reads is rejected in the final completion pass.
        policy = branch_policy_document(
            authority_expires_at=iso(NOW + timedelta(minutes=10))
        )
        _world, reader, receipts = stage_branch_receipts(policy)
        approved = self._approved_for(policy, receipts)
        observation = self.base.observe(
            policy=policy, reader=reader, receipts=receipts
        )
        clock = FakeClock(NOW)
        with mock.patch.object(
            seal,
            "load_verification_package",
            side_effect=advancing_loader(clock, minutes=15),
        ):
            self.assertProblem(
                self.base.kwargs(
                    "verification",
                    branch_policy=policy,
                    branch_receipts=receipts,
                    live_observation=observation,
                    approved_digests=approved,
                    clock=clock,
                ),
                "expired",
            )

        # Live observation freshness is revalidated at completion, not at the pre-read sample.
        clock = FakeClock(NOW)
        with mock.patch.object(
            seal,
            "load_verification_package",
            side_effect=advancing_loader(clock, hours=2),
        ):
            self.assertProblem(
                self.base.kwargs("verification", clock=clock),
                "stale",
            )

        class BackwardsClock:
            def __init__(self):
                self.calls = 0

            def __call__(self):
                self.calls += 1
                return NOW if self.calls == 1 else NOW - timedelta(seconds=1)

        self.assertProblem(
            self.base.kwargs("verification", clock=BackwardsClock()),
            "clock moved backwards",
        )

        # The completion clock is the injected clock, and result decided_at is the completion time.
        clock = FakeClock(NOW + timedelta(minutes=5))
        result = bridge.reconcile_ci_evidence(
            **self.base.kwargs(
                "approval",
                approval=copy.deepcopy(self.base.approval),
                live_observation=copy.deepcopy(self.base.approval_observation),
                clock=clock,
            )
        )
        self.assertGreaterEqual(clock.samples, 2)
        self.assertEqual(result["decided_at"], iso(NOW + timedelta(minutes=5)))
        self.assertNotEqual(
            result["decided_at"], self.base.approval_observation["decided_at"]
        )

    def test_no_self_asserted_proof_and_canonical_validator_use(self):
        # A self-consistent JSON document without a trusted signature is refused.
        fake = copy.deepcopy(self.base.branch_receipts[0])
        fake["signature"]["value"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        approved = copy.deepcopy(self.base.approved)
        approved["branch_receipt_digests"] = [fake["receipt_digest"]]
        self.assertProblem(
            self.base.kwargs(
                "verification",
                branch_receipts=[fake],
                approved_digests=approved,
            ),
            "signature",
        )
        # The reconciliation result itself is not accepted as an input proof.
        result = bridge.reconcile_ci_evidence(**self.base.kwargs("verification"))
        self.assertProblem(
            self.base.kwargs("verification", branch_receipts=result),
        )
        self.assertProblem(
            self.base.kwargs("verification", approval=result),
        )
        self.assertProblem(
            self.base.kwargs("verification", live_observation=result),
            "live branch observation",
        )
        # A self-asserted approved context with a missing key fails closed.
        approved = copy.deepcopy(self.base.approved)
        del approved["ci_receipt_sha256"]
        self.assertProblem(
            self.base.kwargs("verification", approved_digests=approved),
            "missing",
        )
        # The canonical #31 validators are required: patching load_verification_package or check_bundle is observed.
        from unittest import mock

        with mock.patch.object(seal, "load_verification_package", side_effect=seal.Problem("injected 31 validator")):
            self.assertProblem(
                self.base.kwargs("verification"),
                "injected 31 validator",
            )
        with mock.patch.object(authority, "validate_ci_authority_receipt", side_effect=authority.Problem("injected 32 validator")):
            self.assertProblem(
                self.base.kwargs("verification"),
                "injected 32 validator",
            )


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for the trusted GitHub evidence reader and release authority gate.

The tests use synthetic API responses, synthetic RSA keys and the shared public vectors in
scripts/release-contract/vectors/. They call the real shared release_protocol validators and never access a live
GitHub account, token, workflow run or secret.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_authority as authority  # noqa: E402
import release_protocol as protocol  # noqa: E402

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "release-contract" / "vectors"
POSITIVE = json.loads((VECTORS / "positive.json").read_text(encoding="utf-8"))
NEGATIVE = json.loads((VECTORS / "negative.json").read_text(encoding="utf-8"))
POS_BY_ID = {case["id"]: case for case in POSITIVE["cases"]}

NOW = datetime(2026, 12, 22, 12, 30, 0, tzinfo=timezone.utc)


class FakeClock:
    def __init__(self, value: datetime):
        self.value = value
        self.samples = 0

    def __call__(self) -> datetime:
        self.samples += 1
        return self.value

    def advance(self, **kwargs) -> None:
        self.value = self.value + timedelta(**kwargs)


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


RSA_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public_jwk(private_key=RSA_PRIVATE_KEY, kid: str = "test-key-1") -> dict:
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return jwk


RSA_JWK = public_jwk()
JWKS = {"keys": [RSA_JWK]}

CI_AUTHORITY_ID = "ci-authority-1"
CI_AUTHORITY_PRIVATE = Ed25519PrivateKey.generate()


def ed25519_public_b64(private_key=CI_AUTHORITY_PRIVATE) -> str:
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


CI_AUTHORITY_PUBLIC = ed25519_public_b64()


def add_ci_authority(fixture: dict, *, expires_at: str | None = None) -> None:
    entry = {"id": CI_AUTHORITY_ID, "public_key": CI_AUTHORITY_PUBLIC}
    if expires_at is not None:
        entry["expires_at"] = expires_at
    fixture["policy"]["ci_authorities"] = [entry]
    fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])


def sign_jwt(claims: dict, key=RSA_PRIVATE_KEY, *, kid: str = "test-key-1") -> str:
    """Create disposable test tokens through PyJWT and cryptography; no application path signs tokens."""
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid, "typ": "JWT"})


# Shared #30 positive document fixtures. The authority gate must call the real shared validators on these shapes.
INVENTORY = copy.deepcopy(POS_BY_ID["inventory/valid"]["document"])
for _entry in INVENTORY["repositories"]:
    if _entry["repository"] == "example/contract":
        _entry["repository_dependencies"] = ["example/plugin"]
STAGED_DEPENDENCY = copy.deepcopy(POS_BY_ID["staged-dependency/valid"]["document"])
PUBLICATION_RECEIPT = copy.deepcopy(POS_BY_ID["receipt/verified-valid"]["document"])

TARGET_REPO = "example/contract"
DEPENDENCY_REPO = "example/plugin"
CENTRAL_REPO = "we-the-rebel-alliance/.github"
TARGET_REPO_ID = 101
CENTRAL_REPO_ID = 222
OWNER_ID = 500
CALLEE_SHA = "1111111111111111111111111111111111111111"
COMMIT = STAGED_DEPENDENCY["commit"]
TAG = "beta-v0.0.9"
VERSION = "0.0.9-beta"
CALLER_CONTENT = b"name: release\non:\n  push:\n    tags: ['beta-v0.0.*']\n"
CI_CONTENT = b"name: ci\non: push\n"
CALLEE_CONTENT = b"name: reusable release\n"
BUILD_SHA = "3333333333333333333333333333333333333333"
BUILD_PATH = ".github/workflows/release-build.yml"
BUILD_CONTENT = b"name: reviewed build\non: workflow_call\n"
CALLER_BLOB = authority.git_blob_oid(CALLER_CONTENT)
CI_BLOB = authority.git_blob_oid(CI_CONTENT)
CALLEE_BLOB = authority.git_blob_oid(CALLEE_CONTENT)
BUILD_BLOB = authority.git_blob_oid(BUILD_CONTENT)
PUBLISHER_RUNNER = "boxd-deploy"
TAG_OBJECT_SHA = "2222222222222222222222222222222222222222"


def target_bundle() -> dict:
    bundle = copy.deepcopy(POS_BY_ID["bundle/signed-valid"]["document"])
    bundle["repository"] = TARGET_REPO
    bundle["tag"] = TAG
    bundle["version"] = VERSION
    bundle["commit"] = COMMIT
    bundle["profile"] = "contract"
    bundle["workflow"] = {
        "repository": CENTRAL_REPO,
        "path": BUILD_PATH,
        "commit": BUILD_SHA,
    }
    bundle["bundle_digest"] = protocol.bundle_digest(bundle["files"])
    protocol.validate_bundle(bundle, as_of="2026-12-22")
    return bundle


def policy_document(allow_exception: bool = True) -> dict:
    return {
        "schema": 2,
        "kind": "release_authority_policy",
        "revision": "test-rev-1",
        "oidc": {
            "issuer": authority.OIDC_ISSUER,
            "jwks_uri": authority.OIDC_JWKS_URI,
            "audience": "https://github.com/example",
            "max_token_age_seconds": 1800,
        },
        "revocations": {"repositories": [], "operators": [], "operator_ids": [], "workflow_shas": []},
        "inventory": copy.deepcopy(INVENTORY),
        "repositories": {
            TARGET_REPO: {
                "repository_id": TARGET_REPO_ID,
                "default_branch": "master",
                "visibility": "public",
                "runner_environment": "self-hosted",
                "signing": {"allow_exception": allow_exception},
                "publisher": {
                    "id": 88,
                    "login": "release-publisher",
                    "environment": "release",
                    "runner": PUBLISHER_RUNNER,
                    "runner_environment": "self-hosted",
                    "caller": {
                        "repository": TARGET_REPO,
                        "path": ".github/workflows/release.yml",
                        "blob_sha": CALLER_BLOB,
                    },
                    "callee": {
                        "repository": CENTRAL_REPO,
                        "repository_id": CENTRAL_REPO_ID,
                        "path": ".github/workflows/reusable-release.yml",
                        "sha": CALLEE_SHA,
                        "blob_sha": CALLEE_BLOB,
                    },
                },
                "run_actor": {"id": 77, "login": "merger"},
                "build": {
                    "repository": CENTRAL_REPO,
                    "repository_id": CENTRAL_REPO_ID,
                    "path": BUILD_PATH,
                    "commit": BUILD_SHA,
                    "blob_sha": BUILD_BLOB,
                },
                "required_checks": [
                    {
                        "name": "ci",
                        "app_id": 15368,
                        "app_slug": "github-actions",
                        "workflow_path": ".github/workflows/ci.yml",
                        "workflow_blob_sha": CI_BLOB,
                        "event": "push",
                        "branch": "master",
                        "reusable": False,
                    },
                    {
                        "name": "release / publish",
                        "app_id": 15368,
                        "app_slug": "github-actions",
                        "workflow_path": ".github/workflows/release.yml",
                        "workflow_blob_sha": CALLER_BLOB,
                        "event": "push",
                        "tag": True,
                        "reusable": True,
                    },
                ],
                "operators": [
                    {
                        "login": "alice",
                        "id": 42,
                        "role": "owner",
                        "git_names": ["Alice Example"],
                        "git_emails": ["alice@example.invalid"],
                        "tagger": {"name": "Alice Example", "email": "alice@example.invalid"},
                    }
                ],
                "required_family_members": [],
                "approval_max_age_seconds": 3600,
                "receipt_max_age_seconds": 3600,
            }
        },
    }


def attestation_document(approval_issued_at: str = "2026-12-22T12:05:00Z") -> dict:
    bundle = target_bundle()
    document = {
        "schema": 1,
        "kind": "family_attestation",
        "attestation_id": "attestation-1",
        "family": "beta-family",
        "result": "passed",
        "verifier": "example-verifier",
        "evidence_digest": "sha256:" + "3" * 64,
        "members": [
            {
                "repository": TARGET_REPO,
                "tag": TAG,
                "version": VERSION,
                "commit": COMMIT,
                "profile": "contract",
                "bundle_digest": bundle["bundle_digest"],
                "release_manifest_sha256": bundle["release_manifest_sha256"],
            },
            {
                "repository": DEPENDENCY_REPO,
                "tag": STAGED_DEPENDENCY["tag"],
                "version": STAGED_DEPENDENCY["version"],
                "commit": STAGED_DEPENDENCY["commit"],
                "profile": PUBLICATION_RECEIPT["profile"],
                "bundle_digest": PUBLICATION_RECEIPT["bundle_digest"],
                "release_manifest_sha256": STAGED_DEPENDENCY["release_manifest_sha256"],
            },
        ],
        "issued_at": "2026-12-22T12:01:00Z",
        "expires_at": "2026-12-22T14:00:00Z",
        "retracted": False,
    }
    document["attestation_digest"] = authority.digest_json(document)
    return document


def approval_document(
    policy: dict,
    attestation: dict,
    *,
    resume: bool = False,
    tag_object_sha: str | None = None,
    original_approval_digest: str | None = None,
    approval_id: str = "approval-1",
    issued_at: str = "2026-12-22T12:05:00Z",
    expires_at: str = "2026-12-22T13:00:00Z",
) -> dict:
    bundle = target_bundle()
    approval = {
        "schema": 1,
        "kind": "release_approval",
        "approval_id": approval_id,
        "repository": TARGET_REPO,
        "repository_id": TARGET_REPO_ID,
        "tag": TAG,
        "version": VERSION,
        "commit": COMMIT,
        "master_commit": COMMIT,
        "profile": "contract",
        "policy_digest": authority.digest_json(policy),
        "resume": resume,
        "caller": {
            "repository": TARGET_REPO,
            "repository_id": TARGET_REPO_ID,
            "path": ".github/workflows/release.yml",
            "blob_sha": CALLER_BLOB,
        },
        "callee": copy.deepcopy(policy["repositories"][TARGET_REPO]["publisher"]["callee"]),
        "environment": "release",
        "bundle_digest": bundle["bundle_digest"],
        "release_manifest_sha256": bundle["release_manifest_sha256"],
        "seal_record_digest": authority.digest_json(bundle),
        "checks": [
            {
                "name": "ci",
                "app_id": 15368,
                "app_slug": "github-actions",
                "check_run_id": 1001,
                "check_suite_id": 2001,
                "run_id": 3001,
                "run_attempt": 1,
                "workflow_blob_sha": CI_BLOB,
            }
        ],
        "dependencies": [copy.deepcopy(STAGED_DEPENDENCY)],
        "receipt_digests": [
            {"repository": DEPENDENCY_REPO, "receipt_digest": authority.digest_json(PUBLICATION_RECEIPT)}
        ],
        "family_attestation_digest": attestation["attestation_digest"],
        "operator": {"login": "alice", "id": 42},
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    if resume:
        approval["tag_object_sha"] = tag_object_sha or TAG_OBJECT_SHA
        if original_approval_digest is not None:
            approval["original_approval_digest"] = original_approval_digest
    return approval


def tag_authorization_document(
    approval: dict,
    *,
    original_approval: dict,
    issued_at: str = "2026-12-22T11:55:00Z",
    expires_at: str = "2026-12-22T12:20:00Z",
    operator: dict | None = None,
) -> dict:
    recorded_operator = copy.deepcopy(operator or original_approval["operator"])
    return {
        "schema": 1,
        "kind": "release_tag_authorization",
        "authorization_id": "authorization-1",
        "repository": approval["repository"],
        "repository_id": approval["repository_id"],
        "tag": approval["tag"],
        "version": approval["version"],
        "commit": approval["commit"],
        "master_commit": approval["master_commit"],
        "profile": approval["profile"],
        "tag_object_sha": approval["tag_object_sha"],
        "ledger_patch": protocol.beta_patch(approval["tag"]),
        "original_approval": copy.deepcopy(original_approval),
        "original_approval_digest": authority.approval_digest(original_approval),
        "caller": copy.deepcopy(approval["caller"]),
        "callee": copy.deepcopy(approval["callee"]),
        "environment": approval["environment"],
        "bundle_digest": approval["bundle_digest"],
        "release_manifest_sha256": approval["release_manifest_sha256"],
        "seal_record_digest": approval["seal_record_digest"],
        "operator": recorded_operator,
        "tagger": {"name": "Alice Example", "email": "alice@example.invalid"},
        "issued_at": issued_at,
        "expires_at": expires_at,
    }


def ledger_document(approval: dict, original_approval_digest: str) -> dict:
    patch = protocol.beta_patch(approval["tag"])
    entries = []
    for index in range(patch):
        entries.append(
            {
                "patch": index,
                "tag": f"beta-v0.0.{index}",
                "version": f"0.0.{index}-beta",
                "commit": hashlib.sha256(f"commit-{index}".encode()).hexdigest()[:40],
                "tag_object": hashlib.sha256(f"tag-{index}".encode()).hexdigest()[:40],
                "bundle_digest": hashlib.sha256(f"bundle-{index}".encode()).hexdigest(),
                "state": "abandoned",
                "release_id": None,
                "evidence": {
                    "approval_digest": hashlib.sha256(f"approval-{index}".encode()).hexdigest(),
                    "publication_receipt_digest": None,
                    "verification_digest": None,
                },
            }
        )
    entries.append(
        {
            "patch": patch,
            "tag": approval["tag"],
            "version": approval["version"],
            "commit": approval["commit"],
            "tag_object": approval["tag_object_sha"],
            "bundle_digest": approval["bundle_digest"],
            "state": "tagged",
            "release_id": None,
            "evidence": {
                "approval_digest": original_approval_digest,
                "publication_receipt_digest": None,
                "verification_digest": None,
            },
        }
    )
    return {
        "schema": "release-ledger.v1",
        "repository": approval["repository"],
        "entries": entries,
        "discarded_attempts": [],
    }


def refresh_attestation(fixture: dict) -> None:
    body = {key: value for key, value in fixture["attestation"].items() if key != "attestation_digest"}
    fixture["attestation"]["attestation_digest"] = authority.digest_json(body)
    fixture["approval"]["family_attestation_digest"] = fixture["attestation"]["attestation_digest"]


def branch_token_claims(
    *,
    now: datetime = NOW,
    commit: str = COMMIT,
    branch: str = "master",
    ref: str | None = None,
    ref_type: str | None = None,
    workflow_ref: str | None = None,
) -> dict:
    iat = int(now.timestamp()) - 300
    full_ref = ref or f"refs/heads/{branch}"
    return {
        "iss": authority.OIDC_ISSUER,
        "aud": "https://github.com/example",
        "sub": f"repo:{TARGET_REPO}:ref:{full_ref}",
        "jti": "jti-branch-1",
        "iat": iat,
        "nbf": iat,
        "exp": iat + 900,
        "repository": TARGET_REPO,
        "repository_id": TARGET_REPO_ID,
        "repository_owner": "example",
        "repository_owner_id": OWNER_ID,
        "actor": "merger",
        "actor_id": 77,
        "workflow_ref": workflow_ref or f"{TARGET_REPO}/.github/workflows/ci.yml@{full_ref}",
        "workflow_sha": commit,
        "ref": full_ref,
        "ref_type": ref_type or ("tag" if full_ref.startswith("refs/tags/") else "branch"),
        "sha": commit,
        "event_name": "push",
        "runner_environment": "self-hosted",
        "run_id": "3001",
        "run_attempt": "1",
        "check_run_id": "1001",
    }


def publish_token_claims(
    *,
    now: datetime = NOW,
    tag: str = TAG,
    commit: str = COMMIT,
    callee_sha: str = CALLEE_SHA,
    environment: str = "release",
    timestamp: int | None = None,
) -> dict:
    iat = int(now.timestamp()) - 300 if timestamp is None else timestamp
    exp = iat + 900
    return {
        "iss": authority.OIDC_ISSUER,
        "aud": "https://github.com/example",
        "sub": f"repo:{TARGET_REPO}:environment:{environment}",
        "jti": "jti-test-1",
        "iat": iat,
        "nbf": iat,
        "exp": exp,
        "repository": TARGET_REPO,
        "repository_id": TARGET_REPO_ID,
        "repository_owner": "example",
        "repository_owner_id": OWNER_ID,
        "actor": "merger",
        "actor_id": 77,
        "workflow": "release",
        "workflow_ref": f"{TARGET_REPO}/.github/workflows/release.yml@refs/tags/{tag}",
        "workflow_sha": commit,
        "job_workflow_ref": f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{callee_sha}",
        "job_workflow_sha": callee_sha,
        "ref": f"refs/tags/{tag}",
        "ref_type": "tag",
        "sha": commit,
        "event_name": "push",
        "environment": environment,
        "runner_environment": "self-hosted",
        "run_id": "3002",
        "run_attempt": "1",
        "check_run_id": "1002",
    }


class World:
    """Synthetic GitHub REST API state shaped like the documented 2022-11-28 responses."""

    def __init__(self) -> None:
        self.repos = {
            TARGET_REPO: {
                "id": TARGET_REPO_ID,
                "full_name": TARGET_REPO,
                "default_branch": "master",
                "visibility": "public",
                "archived": False,
                "disabled": False,
                "owner": {"login": "example", "id": OWNER_ID},
            },
            CENTRAL_REPO: {
                "id": CENTRAL_REPO_ID,
                "full_name": CENTRAL_REPO,
                "default_branch": "master",
                "visibility": "public",
                "archived": False,
                "disabled": False,
                "owner": {"login": "we-the-rebel-alliance", "id": 600},
            },
        }
        self.master_sha = COMMIT
        self.contents = {
            (TARGET_REPO, ".github/workflows/release.yml", COMMIT): (".github/workflows/release.yml", CALLER_CONTENT),
            (TARGET_REPO, ".github/workflows/ci.yml", COMMIT): (".github/workflows/ci.yml", CI_CONTENT),
            (CENTRAL_REPO, ".github/workflows/reusable-release.yml", CALLEE_SHA): (
                ".github/workflows/reusable-release.yml",
                CALLEE_CONTENT,
            ),
            (CENTRAL_REPO, BUILD_PATH, BUILD_SHA): (BUILD_PATH, BUILD_CONTENT),
        }
        self.commits = {(TARGET_REPO, COMMIT), (CENTRAL_REPO, CALLEE_SHA), (CENTRAL_REPO, BUILD_SHA)}
        self.protection = {
            "required_status_checks": {
                "strict": True,
                "checks": [{"context": "ci", "app_id": 15368}],
                "contexts": ["ci"],
            }
        }
        self.branch_rules: list[dict] = []
        self.tags: list[str] = [f"beta-v0.0.{patch}" for patch in range(9)]
        self.tag_ref: dict | None = None
        self.tag_object: dict | None = None
        self.compare_response: dict | None = None
        self.run_detail_overrides: dict[int, dict] = {}
        repo_field = {"id": TARGET_REPO_ID, "full_name": TARGET_REPO}
        self.suites = [
            {
                "id": 2001,
                "head_sha": COMMIT,
                "head_branch": "master",
                "status": "completed",
                "conclusion": "success",
                "repository": copy.deepcopy(repo_field),
                "app": {"id": 15368, "slug": "github-actions"},
            },
            {
                "id": 2002,
                "head_sha": COMMIT,
                "head_branch": TAG,
                "status": "in_progress",
                "conclusion": None,
                "repository": copy.deepcopy(repo_field),
                "app": {"id": 15368, "slug": "github-actions"},
            },
        ]
        self.check_runs = [
            {
                "id": 1001,
                "name": "ci",
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "check_suite": {"id": 2001},
                "app": {"id": 15368, "slug": "github-actions"},
            },
            {
                "id": 1002,
                "name": "release / publish",
                "head_sha": COMMIT,
                "status": "in_progress",
                "conclusion": None,
                "check_suite": {"id": 2002},
                "app": {"id": 15368, "slug": "github-actions"},
            },
        ]
        self.runs = [
            {
                "id": 3001,
                "head_sha": COMMIT,
                "path": ".github/workflows/ci.yml",
                "event": "push",
                "status": "completed",
                "conclusion": "success",
                "head_branch": "master",
                "run_attempt": 1,
                "check_suite_id": 2001,
                "repository": copy.deepcopy(repo_field),
                "head_repository_id": TARGET_REPO_ID,
                "head_repository": copy.deepcopy(repo_field),
                "actor": {"id": 77, "login": "merger"},
                "referenced_workflows": [],
            },
            {
                "id": 3002,
                "head_sha": COMMIT,
                "path": ".github/workflows/release.yml",
                "event": "push",
                "status": "in_progress",
                "conclusion": None,
                "head_branch": TAG,
                "run_attempt": 1,
                "check_suite_id": 2002,
                "repository": copy.deepcopy(repo_field),
                "head_repository_id": TARGET_REPO_ID,
                "head_repository": copy.deepcopy(repo_field),
                "actor": {"id": 77, "login": "merger"},
                "referenced_workflows": [
                    {
                        "path": f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{CALLEE_SHA}",
                        "sha": CALLEE_SHA,
                    }
                ],
            },
        ]
        self.jobs = {
            (3001, 1): [
                {
                    "id": 1001,
                    "run_id": 3001,
                    "run_attempt": 1,
                    "head_sha": COMMIT,
                    "status": "completed",
                    "conclusion": "success",
                    "name": "ci",
                    "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1001",
                    "workflow_name": "ci",
                    "labels": ["boxd-public"],
                }
            ],
            (3002, 1): [
                {
                    "id": 1002,
                    "run_id": 3002,
                    "run_attempt": 1,
                    "head_sha": COMMIT,
                    "status": "in_progress",
                    "conclusion": None,
                    "name": "release / publish",
                    "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1002",
                    "workflow_name": "release",
                    "labels": [PUBLISHER_RUNNER],
                }
            ],
        }

    def set_tag(self) -> None:
        self.tags = [f"beta-v0.0.{patch}" for patch in range(9)] + [TAG]
        self.tag_ref = {"ref": f"refs/tags/{TAG}", "object": {"type": "tag", "sha": TAG_OBJECT_SHA}}
        self.tag_object = {
            "sha": TAG_OBJECT_SHA,
            "tag": TAG,
            "message": "release",
            "tagger": {"name": "Alice Example", "email": "alice@example.invalid", "date": "2026-12-22T12:10:00Z"},
            "object": {"type": "commit", "sha": COMMIT},
            "verification": {"verified": False, "reason": "unsigned", "payload": None, "signature": None},
        }

    def _response(self, payload, status: int = 200) -> authority.RawResponse:
        return authority.RawResponse(status, {}, json.dumps(payload).encode("utf-8"))

    def handle(self, url: str, headers: dict[str, str]) -> authority.RawResponse:
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        parts = path.split("/")
        if path == "/repos/example/contract":
            return self._response(self.repos[TARGET_REPO])
        if path == f"/repos/{CENTRAL_REPO}":
            return self._response(self.repos[CENTRAL_REPO])
        if path == f"/repos/{TARGET_REPO}/git/ref/heads/master":
            if self.master_sha is None:
                return self._response({"message": "not found"}, 404)
            return self._response(
                {"ref": "refs/heads/master", "object": {"type": "commit", "sha": self.master_sha}}
            )
        if path == f"/repos/{TARGET_REPO}/branches/master/protection":
            if self.protection is None:
                return self._response({"message": "not found"}, 404)
            return self._response(self.protection)
        if path == f"/repos/{TARGET_REPO}/rules/branches/master":
            return self._response(self.branch_rules)
        if path.startswith(f"/repos/{TARGET_REPO}/contents/") or path.startswith(f"/repos/{CENTRAL_REPO}/contents/"):
            if path.startswith(f"/repos/{TARGET_REPO}/contents/"):
                repo = TARGET_REPO
                relative = path[len(f"/repos/{TARGET_REPO}/contents/") :]
            else:
                repo = CENTRAL_REPO
                relative = path[len(f"/repos/{CENTRAL_REPO}/contents/") :]
            ref = (query.get("ref") or [""])[0]
            item = self.contents.get((repo, relative, ref))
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
        if path.startswith(f"/repos/{TARGET_REPO}/git/commits/") or path.startswith(
            f"/repos/{CENTRAL_REPO}/git/commits/"
        ):
            if path.startswith("/repos/example/contract/"):
                repo = TARGET_REPO
                sha = path[len(f"/repos/{TARGET_REPO}/git/commits/") :]
            else:
                repo = CENTRAL_REPO
                sha = path[len(f"/repos/{CENTRAL_REPO}/git/commits/") :]
            if (repo, sha) not in self.commits:
                return self._response({"message": "not found"}, 404)
            return self._response({"sha": sha})
        if path.startswith(f"/repos/{TARGET_REPO}/compare/"):
            pair = path[len(f"/repos/{TARGET_REPO}/compare/") :]
            base, _, head = pair.partition("...")
            if self.compare_response is not None:
                return self._response(self.compare_response)
            status = "identical" if base == head else "ahead"
            return self._response(
                {
                    "status": status,
                    "base_commit": {"sha": base},
                    "merge_base_commit": {"sha": base},
                }
            )
        if path == f"/repos/{TARGET_REPO}/tags":
            return self._response(
                [{"name": name, "commit": {"sha": COMMIT}} for name in self.tags]
            )
        if path.startswith(f"/repos/{TARGET_REPO}/git/ref/tags/"):
            if self.tag_ref is None:
                return self._response({"message": "not found"}, 404)
            return self._response(self.tag_ref)
        if path.startswith(f"/repos/{TARGET_REPO}/git/tags/"):
            if self.tag_object is None:
                return self._response({"message": "not found"}, 404)
            return self._response(self.tag_object)
        if path == f"/repos/{TARGET_REPO}/commits/{COMMIT}/check-suites":
            return self._response({"total_count": len(self.suites), "check_suites": self.suites})
        if path.startswith(f"/repos/{TARGET_REPO}/check-suites/") and path.endswith("/check-runs"):
            suite_id = int(path.split("/")[-2])
            runs = [run for run in self.check_runs if run["check_suite"]["id"] == suite_id]
            return self._response({"total_count": len(runs), "check_runs": runs})
        if path.startswith(f"/repos/{TARGET_REPO}/check-runs/"):
            check_run_id = path.rsplit("/", 1)[1]
            if check_run_id.isdigit():
                found = next(
                    (run for run in self.check_runs if run["id"] == int(check_run_id)), None
                )
                if found is not None:
                    return self._response(found)
            return self._response({"message": "not found"}, 404)
        if path == f"/repos/{TARGET_REPO}/commits/{COMMIT}/check-runs":
            return self._response({"total_count": len(self.check_runs), "check_runs": self.check_runs})
        if path == f"/repos/{TARGET_REPO}/actions/runs":
            runs = [run for run in self.runs if run["head_sha"] == (query.get("head_sha") or [""])[0]]
            return self._response({"total_count": len(runs), "workflow_runs": runs})
        if path.startswith(f"/repos/{TARGET_REPO}/actions/runs/"):
            rest = path[len(f"/repos/{TARGET_REPO}/actions/runs/") :].split("/")
            run_id = int(rest[0])
            if len(rest) == 1:
                if run_id in self.run_detail_overrides:
                    return self._response(self.run_detail_overrides[run_id])
                run = next((item for item in self.runs if item["id"] == run_id), None)
                if run is None:
                    return self._response({"message": "not found"}, 404)
                return self._response(run)
            if len(rest) == 4 and rest[1] == "attempts" and rest[3] == "jobs":
                attempt = int(rest[2])
                jobs = self.jobs.get((run_id, attempt), [])
                return self._response({"total_count": len(jobs), "jobs": jobs})
        return self._response({"message": "not found"}, 404)


def make_fixture(
    *,
    phase: str = "promotion",
    now: datetime = NOW,
    allow_exception: bool = True,
    resume: bool = False,
    approval_issued_at: str = "2026-12-22T12:05:00Z",
    approval_expires_at: str = "2026-12-22T13:00:00Z",
    auth_issued_at: str = "2026-12-22T11:55:00Z",
    auth_expires_at: str = "2026-12-22T12:20:00Z",
) -> dict:
    policy = policy_document(allow_exception=allow_exception)
    attestation = attestation_document()
    original_approval = None
    original_approval_digest = None
    if resume:
        original_approval = approval_document(
            policy,
            attestation,
            resume=False,
            approval_id="original-approval-1",
            issued_at=auth_issued_at,
            expires_at=auth_expires_at,
        )
        original_approval_digest = authority.approval_digest(original_approval)
    approval = approval_document(
        policy,
        attestation,
        resume=resume,
        original_approval_digest=original_approval_digest,
        issued_at=approval_issued_at,
        expires_at=approval_expires_at,
    )
    world = World()
    if phase == "promotion" or resume:
        world.set_tag()
    tag_authorization = (
        tag_authorization_document(
            approval,
            original_approval=original_approval,
            issued_at=auth_issued_at,
            expires_at=auth_expires_at,
        )
        if resume
        else None
    )
    ledger = ledger_document(approval, original_approval_digest) if resume else None
    token = sign_jwt(publish_token_claims(now=now))
    branch_token = sign_jwt(branch_token_claims(now=now))
    return {
        "policy": policy,
        "approval": approval,
        "bundle": target_bundle(),
        "attestation": attestation,
        "receipts": [copy.deepcopy(PUBLICATION_RECEIPT)],
        "tag_authorization": tag_authorization,
        "ledger": ledger,
        "token": token,
        "branch_token": branch_token,
        "jwks": JWKS,
        "world": world,
        "reader": authority.GitHubReader(FakeResponseTransport(world)),
        "now": now,
    }


class FakeResponseTransport(authority.Transport):
    def __init__(self, world: World):
        self.world = world
        self.requests: list[tuple[str, dict[str, str]]] = []

    def get(self, url: str, headers: dict[str, str]) -> authority.RawResponse:
        self.requests.append((url, dict(headers)))
        return self.world.handle(url, headers)


class ScriptedTransport(authority.Transport):
    def __init__(self, routes: dict[str, tuple[int, dict, object]]):
        self.routes = routes
        self.requests: list[str] = []

    def get(self, url: str, headers: dict[str, str]) -> authority.RawResponse:
        self.requests.append(url)
        if url not in self.routes:
            return authority.RawResponse(404, {}, b'{"message":"not found"}')
        status, response_headers, payload = self.routes[url]
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return authority.RawResponse(status, response_headers, body)


def run_verify(fixture: dict, **overrides):
    phase = overrides.pop("phase", "promotion")
    clock = overrides.pop("clock", None)
    if "oidc_tokens" in overrides:
        oidc_tokens = overrides.pop("oidc_tokens")
    else:
        oidc_tokens = (
            [fixture["branch_token"], fixture["token"]]
            if phase == "promotion"
            else [fixture["branch_token"]]
        )
    arguments = {
        "policy_value": fixture["policy"],
        "approval_value": fixture["approval"],
        "seal_value": fixture["bundle"],
        "attestation_value": fixture["attestation"],
        "receipts_value": fixture["receipts"],
        "reader": fixture["reader"],
        "phase": phase,
        "tag_authorization_value": overrides.pop(
            "tag_authorization_value", fixture.get("tag_authorization")
        ),
        "ledger_value": overrides.pop("ledger_value", fixture.get("ledger")),
        "oidc_tokens": oidc_tokens,
        "jwks": fixture["jwks"],
    }
    if clock is None:
        arguments["now"] = fixture["now"]
    else:
        arguments["clock"] = clock
    arguments.update(overrides)
    return authority.verify(**arguments)


def stage_receipts(
    fixture: dict,
    *,
    now: datetime | None = None,
    clock=None,
    tokens: list[str] | None = None,
    signing_key=CI_AUTHORITY_PRIVATE,
    policy: dict | None = None,
) -> list[dict]:
    arguments = {
        "oidc_tokens": [fixture["branch_token"]] if tokens is None else tokens,
        "signing_key": signing_key,
        "authority_id": CI_AUTHORITY_ID,
        "jwks": fixture["jwks"],
    }
    if clock is None:
        arguments["now"] = now or fixture["now"]
    else:
        arguments["clock"] = clock
    return authority.stage_ci_authority_receipts(
        policy if policy is not None else fixture["policy"],
        TARGET_REPO,
        COMMIT,
        fixture["reader"],
        **arguments,
    )


def re_sign_receipt(body: dict) -> dict:
    clean = {
        key: copy.deepcopy(value)
        for key, value in body.items()
        if key not in ("receipt_digest", "signature")
    }
    return authority.sign_ci_authority_receipt(
        clean,
        CI_AUTHORITY_PRIVATE,
        {"id": CI_AUTHORITY_ID, "public_key": CI_AUTHORITY_PUBLIC},
    )


class SharedContractVectors(unittest.TestCase):
    """Call the real shared #30 validators on every shared positive and negative vector."""

    def dispatch(self, case):
        validator = case["validator"]
        document = case["document"]
        context = case.get("context") or {}
        if validator == "tag-version":
            protocol.validate_tag_and_version(document["tag"], document["version"])
        elif validator == "profile":
            protocol.validate_profile_record(document)
        elif validator == "inventory":
            protocol.validate_inventory(document)
        elif validator == "release":
            protocol.validate_release(document, inventory=context.get("inventory"), as_of=context.get("as_of"))
        elif validator == "staged-dependency":
            protocol.validate_staged_dependency(document)
        elif validator == "bundle":
            protocol.validate_bundle(document, as_of=context.get("as_of"))
        elif validator == "receipt":
            protocol.validate_receipt(document, bundle=context.get("bundle"), as_of=context.get("as_of"))
        elif validator == "verified-release":
            protocol.validate_release_against_bundle(
                document["release"], document["bundle"], as_of=context.get("as_of")
            )
            protocol.validate_verified_receipt(
                document["receipt"], document["bundle"], as_of=context.get("as_of")
            )
        elif validator == "release-bundle":
            protocol.validate_release_against_bundle(
                document["release"], document["bundle"], as_of=context.get("as_of")
            )
        elif validator == "dependency-receipts":
            protocol.validate_dependency_receipts(document["dependencies"], document["receipts"])
        elif validator == "cyclonedx":
            protocol.validate_cyclonedx(document, expected_dependencies=context.get("expected_dependencies"))
        elif validator == "ledger":
            if "remote_refs" in context:
                protocol.reconcile_ledger(document, context["remote_refs"])
            else:
                protocol.validate_ledger(document)
        elif validator == "ledger-transition":
            protocol.validate_ledger_transition(document["previous"], document["current"])
        elif validator == "plan-tag":
            protocol.plan_tag(
                document["ledger"],
                document["remote_refs"],
                tag=document["tag"],
                version=document["version"],
                commit=document["commit"],
                approved_commit=document["approved_commit"],
                default_tip=document["default_tip"],
                bundle=document.get("bundle"),
            )
        elif validator == "publication":
            protocol.validate_publication_preconditions(
                document["release"],
                document["inventory"],
                document["bundle"],
                document.get("dependencies", []),
                document.get("receipts", []),
                as_of=context.get("as_of"),
            )
        else:
            self.fail(f"unknown shared vector validator {validator!r}")

    def test_shared_positive_vectors_pass_real_validators(self):
        for case in POSITIVE["cases"]:
            with self.subTest(case=case["id"]):
                self.dispatch(case)

    def test_shared_negative_vectors_fail_with_their_reason(self):
        for case in NEGATIVE["cases"]:
            with self.subTest(case=case["id"]):
                with self.assertRaises(protocol.Problem) as caught:
                    self.dispatch(case)
                self.assertIn(case["error_contains"], str(caught.exception))

    def test_pending_publication_blocks_remain_in_place(self):
        gates = protocol.publication_gates()
        for issue in ("#31", "#32", "#33", "#34"):
            self.assertFalse(gates[issue]["complete"])
        with self.assertRaises(protocol.Problem) as caught:
            protocol.validate_publication_preconditions(
                POS_BY_ID["release/plugin-valid"]["document"],
                POS_BY_ID["release/plugin-valid"]["context"]["inventory"],
                POS_BY_ID["bundle/signed-valid"]["document"],
                as_of="2026-12-22",
            )
        self.assertIn("#31", str(caught.exception))

    def test_authority_uses_shared_inventory_validator_on_its_negative_vectors(self):
        policy = policy_document()
        for case in NEGATIVE["cases"]:
            if case["validator"] != "inventory":
                continue
            with self.subTest(case=case["id"]):
                broken = copy.deepcopy(policy)
                broken["inventory"] = case["document"]
                with self.assertRaises(authority.Problem) as caught:
                    authority.validate_policy(broken)
                self.assertIn(case["error_contains"], str(caught.exception))

    def test_authority_rejects_shared_negative_staged_dependency_and_bundle_vectors(self):
        policy = authority.validate_policy(policy_document())
        attestation = attestation_document()
        approval = approval_document(policy_document(), attestation)
        for case in NEGATIVE["cases"]:
            if case["validator"] == "staged-dependency":
                with self.subTest(case=case["id"]):
                    broken = copy.deepcopy(approval)
                    broken["dependencies"] = [case["document"]]
                    with self.assertRaises(authority.Problem):
                        authority.validate_approval(broken, policy, TARGET_REPO)
            if case["validator"] == "bundle":
                with self.subTest(case=case["id"]):
                    with self.assertRaises(authority.Problem):
                        authority.validate_seal(case["document"], policy, TARGET_REPO, approval, NOW)


class ReaderTests(unittest.TestCase):
    def test_reader_uses_only_get_and_required_headers(self):
        fixture = make_fixture(phase="approval")
        result = run_verify(fixture, phase="approval")
        self.assertEqual(result["caller"]["repository"], TARGET_REPO)
        transport = fixture["reader"].transport
        self.assertTrue(transport.requests)
        for _url, headers in transport.requests:
            self.assertEqual(headers.get("X-GitHub-Api-Version"), "2022-11-28")
            self.assertEqual(headers.get("Accept"), "application/vnd.github+json")

    def test_offline_http_transport_uses_get_headers_and_paginates_without_ports(self):
        requests: list[tuple[str, str, dict[str, str]]] = []
        pages = {
            "https://api.github.com/repos/example/repo/tags?per_page=100": (
                200,
                {"Link": '<https://api.github.com/repos/example/repo/tags?page=2&per_page=100>; rel="next"'},
                [{"name": "beta-v0.0.0", "commit": {"sha": "a" * 40}}],
            ),
            "https://api.github.com/repos/example/repo/tags?page=2&per_page=100": (
                200,
                {},
                [{"name": "beta-v0.0.1", "commit": {"sha": "b" * 40}}],
            ),
        }

        class FakeResponse:
            def __init__(self, status: int, headers: dict[str, str], body: bytes):
                self.status = status
                self.headers = headers
                self._body = body

            def read(self, _limit: int = -1) -> bytes:
                return self._body

            def close(self) -> None:
                return None

        class FakeOpener:
            def open(self, request, timeout=None):
                headers = {key.lower(): value for key, value in request.header_items()}
                requests.append((request.full_url, request.get_method(), headers))
                status, response_headers, payload = pages[request.full_url]
                return FakeResponse(status, response_headers, json.dumps(payload).encode("utf-8"))

        opener = FakeOpener()
        transport = authority.HttpTransport("https://api.github.com", token="synthetic-token", opener=opener)
        self.assertNotIn("synthetic-token", repr(transport))
        reader = authority.GitHubReader(transport)
        names = [item["name"] for item in reader.list_tags("example/repo")]
        self.assertEqual(names, ["beta-v0.0.0", "beta-v0.0.1"])
        self.assertEqual(len(requests), 2)
        for _url, method, headers in requests:
            self.assertEqual(method, "GET")
            self.assertEqual(headers.get("authorization"), "Bearer synthetic-token")
            self.assertEqual(headers.get("x-github-api-version"), "2022-11-28")
            self.assertEqual(headers.get("accept"), "application/vnd.github+json")
        with self.assertRaisesRegex(authority.Problem, "redirect"):
            authority._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://api.github.com/x")
        with self.assertRaisesRegex(authority.Problem, "loopback"):
            authority.HttpTransport("http://example.invalid")
        with self.assertRaisesRegex(authority.Problem, "outside the configured API origin"):
            transport.get("https://evil.example/repos/example/repo", {})

    def test_pagination_rejects_loops_mismatched_totals_and_cross_origin_links(self):
        base = "https://api.github.com/repos/example/repo/tags?per_page=100"
        looped = ScriptedTransport({base: (200, {"Link": f'<{base}>; rel="next"'}, [])})
        with self.assertRaisesRegex(authority.Problem, "loops"):
            authority.GitHubReader(looped).list_tags("example/repo")
        cross = ScriptedTransport(
            {base: (200, {"Link": '<https://evil.example/tags?page=2>; rel="next"'}, [])}
        )
        with self.assertRaisesRegex(authority.Problem, "outside the API origin"):
            authority.GitHubReader(cross).list_tags("example/repo")
        malformed = ScriptedTransport({base: (200, {"Link": "not-a-link"}, [])})
        with self.assertRaisesRegex(authority.Problem, "malformed"):
            authority.GitHubReader(malformed).list_tags("example/repo")

        runs_url = f"https://api.github.com/repos/example/repo/actions/runs?head_sha={'c' * 40}&per_page=100"
        page2 = "https://api.github.com/repos/example/repo/actions/runs?head_sha=" + "c" * 40 + "&page=2&per_page=100"
        transport = ScriptedTransport(
            {
                runs_url: (
                    200,
                    {"Link": f'<{page2}>; rel="next"'},
                    {
                        "total_count": 2,
                        "workflow_runs": [
                            {"id": 1, "head_sha": "c" * 40, "path": ".github/workflows/ci.yml", "check_suite_id": 10},
                        ],
                    },
                ),
                page2: (
                    200,
                    {},
                    {
                        "total_count": 2,
                        "workflow_runs": [
                            {"id": 2, "head_sha": "c" * 40, "path": ".github/workflows/ci.yml", "check_suite_id": 10},
                        ],
                    },
                ),
            }
        )
        runs = authority.GitHubReader(transport).workflows_runs_for_commit("example/repo", "c" * 40)
        self.assertEqual([item["id"] for item in runs], [1, 2])

        wrong_total = ScriptedTransport(
            {
                runs_url: (
                    200,
                    {},
                    {"total_count": 2, "workflow_runs": [{"id": 1, "head_sha": "c" * 40, "check_suite_id": 10}]},
                )
            }
        )
        with self.assertRaisesRegex(authority.Problem, "pagination returned 1 of 2"):
            authority.GitHubReader(wrong_total).workflows_runs_for_commit("example/repo", "c" * 40)

        duplicate = ScriptedTransport(
            {
                base: (
                    200,
                    {},
                    [
                        {"name": "beta-v0.0.0", "commit": {"sha": "a" * 40}},
                        {"name": "beta-v0.0.0", "commit": {"sha": "a" * 40}},
                    ],
                )
            }
        )
        with self.assertRaisesRegex(authority.Problem, "repeats"):
            authority.GitHubReader(duplicate).list_tags("example/repo")

    def test_non_200_responses_fail_closed_without_body_leakage(self):
        url = "https://api.github.com/repos/example/repo"
        transport = ScriptedTransport({url: (500, {}, {"message": "synthetic-secret-body"})})
        with self.assertRaises(authority.Problem) as caught:
            authority.GitHubReader(transport)._get("/repos/example/repo", where="repository")
        self.assertIn("returned 500", str(caught.exception))
        self.assertNotIn("synthetic-secret-body", str(caught.exception))

    def test_repository_and_branch_evidence_must_match_policy(self):
        fixture = make_fixture()
        fixture["world"].repos[TARGET_REPO]["id"] = 999
        with self.assertRaisesRegex(authority.Problem, "does not match the policy"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].repos[TARGET_REPO]["archived"] = True
        with self.assertRaisesRegex(authority.Problem, "archived"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].master_sha = "d" * 40
        with self.assertRaisesRegex(authority.Problem, "default branch tip"):
            run_verify(fixture, phase="approval")
        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"] = []
        fixture["world"].protection["required_status_checks"]["contexts"] = []
        with self.assertRaisesRegex(authority.Problem, "required status check"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"][0]["app_id"] = 999
        with self.assertRaisesRegex(authority.Problem, "another app"):
            run_verify(fixture)

    def test_workflow_contents_are_verified_by_git_blob_oid(self):
        fixture = make_fixture()
        fixture["world"].contents[(TARGET_REPO, ".github/workflows/release.yml", COMMIT)] = (
            ".github/workflows/release.yml",
            b"tampered\n",
        )
        with self.assertRaisesRegex(authority.Problem, "blob_sha"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].contents.pop((CENTRAL_REPO, ".github/workflows/reusable-release.yml", CALLEE_SHA))
        with self.assertRaisesRegex(authority.Problem, "404"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].contents[(CENTRAL_REPO, BUILD_PATH, BUILD_SHA)] = (BUILD_PATH, b"tampered build\n")
        with self.assertRaisesRegex(authority.Problem, "build workflow file blob OID"):
            run_verify(fixture, phase="approval")


class CheckEvidenceTests(unittest.TestCase):
    def test_valid_approval_and_promotion_pass(self):
        fixture = make_fixture(phase="approval")
        result = run_verify(fixture, phase="approval")
        self.assertEqual(result["phase"], "approval")
        self.assertEqual(result["checks"][0]["name"], "ci")
        self.assertEqual(result["pre_tag_checks"][0]["name"], "ci")
        self.assertEqual(result["publication_checks"], [])
        self.assertEqual(result["callee_evidence"], [])
        self.assertEqual(result["tag"]["present"], False)
        self.assertEqual(result["callee"]["workflow_ref"], f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{CALLEE_SHA}")
        self.assertEqual(result["decision_digest"], authority.digest_json({k: v for k, v in result.items() if k != "decision_digest"}))

        fixture = make_fixture(phase="promotion")
        result = run_verify(fixture, phase="promotion")
        self.assertEqual(result["tag"]["embedded_name"], TAG)
        self.assertEqual(result["tag"]["peeled_commit"], COMMIT)
        self.assertEqual(result["operator"]["login"], "alice")
        self.assertEqual(result["publication_checks"][0]["name"], "release / publish")
        self.assertTrue(result["publication_checks"][0]["active_publication_job"])
        self.assertEqual(result["publication_checks"][0]["check_status"], "in_progress")
        self.assertEqual(result["publication_checks"][0]["job_status"], "in_progress")
        self.assertEqual(result["publication_checks"][0]["runner"], PUBLISHER_RUNNER)
        self.assertEqual(result["build"]["path"], BUILD_PATH)
        self.assertEqual(result["build"]["commit"], BUILD_SHA)
        self.assertNotEqual(result["build"]["workflow_ref"], result["callee"]["workflow_ref"])
        self.assertEqual(
            result["seal"]["workflow"],
            {
                "repository": result["build"]["repository"],
                "path": result["build"]["path"],
                "commit": result["build"]["commit"],
            },
        )
        self.assertEqual(result["callee_evidence"][0]["job_workflow_ref"], result["callee"]["workflow_ref"])

    def test_skipped_failed_pending_lookalike_and_wrong_app_checks_fail(self):
        mutations = [
            ("skipped", lambda run: run.update({"conclusion": "skipped"}), "not success"),
            ("failure", lambda run: run.update({"conclusion": "failure"}), "not success"),
            ("pending", lambda run: run.update({"status": "in_progress", "conclusion": None}), "not completed"),
            ("lookalike", lambda run: run.update({"name": "ci / docs"}), "missing"),
            ("wrong app", lambda run: run.update({"app": {"id": 999, "slug": "other"}}), "untrusted app"),
            ("wrong sha", lambda run: run.update({"head_sha": "d" * 40}), "another commit"),
        ]
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                fixture = make_fixture()
                for check_run in fixture["world"].check_runs:
                    if check_run["id"] == 1001:
                        mutate(check_run)
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)

    def test_duplicate_or_superseded_check_runs_fail(self):
        fixture = make_fixture()
        fixture["world"].check_runs.append(copy.deepcopy(fixture["world"].check_runs[0]))
        fixture["world"].check_runs[-1]["id"] = 1009
        with self.assertRaisesRegex(authority.Problem, "multiple or superseded"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].check_runs[0]["conclusion"] = "failure"
        with self.assertRaisesRegex(authority.Problem, "not success"):
            run_verify(fixture)

    def test_check_suite_must_bind_the_exact_commit_and_app(self):
        fixture = make_fixture()
        fixture["world"].suites[0]["head_sha"] = "d" * 40
        with self.assertRaisesRegex(authority.Problem, "another commit"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].suites[0]["app"] = {"id": 999, "slug": "other"}
        with self.assertRaisesRegex(authority.Problem, "untrusted app"):
            run_verify(fixture)

    def test_check_must_be_in_the_current_run_attempt_and_job(self):
        fixture = make_fixture()
        fixture["world"].runs[0]["run_attempt"] = 2
        fixture["world"].jobs[(3001, 2)] = []
        fixture["world"].jobs.pop((3001, 1))
        with self.assertRaisesRegex(authority.Problem, "missing or superseded"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].jobs[(3001, 1)][0]["conclusion"] = "failure"
        with self.assertRaisesRegex(authority.Problem, "not a successful completed job"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].jobs[(3001, 1)][0]["name"] = "ci / docs"
        with self.assertRaisesRegex(authority.Problem, "job name"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].runs[0]["path"] = ".github/workflows/other.yml"
        with self.assertRaisesRegex(authority.Problem, "workflow"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].runs[0]["event"] = "pull_request"
        with self.assertRaisesRegex(authority.Problem, "triggered by"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].runs[0]["head_branch"] = "feature"
        with self.assertRaisesRegex(authority.Problem, "branch"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].runs[0]["conclusion"] = "failure"
        with self.assertRaisesRegex(authority.Problem, "not a successful completed run"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].runs[1]["referenced_workflows"] = []
        with self.assertRaisesRegex(authority.Problem, "does not reference the approved callee"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["world"].jobs[(3001, 1)][0]["check_run_url"] = "https://evil.example/repos/example/contract/check-runs/1001"
        with self.assertRaisesRegex(authority.Problem, "missing or superseded"):
            run_verify(fixture)

    def test_approval_must_bind_the_exact_check_suite_run_and_attempt(self):
        mutations = [
            ("check_run_id", lambda check: check.update({"check_run_id": 9999})),
            ("check_suite_id", lambda check: check.update({"check_suite_id": 9999})),
            ("run_id", lambda check: check.update({"run_id": 9999})),
            ("run_attempt", lambda check: check.update({"run_attempt": 2})),
            ("workflow_blob_sha", lambda check: check.update({"workflow_blob_sha": "e" * 40})),
        ]
        for label, mutate in mutations:
            with self.subTest(label=label):
                fixture = make_fixture()
                for check in fixture["approval"]["checks"]:
                    if check["name"] == "ci":
                        mutate(check)
                with self.assertRaises(authority.Problem):
                    run_verify(fixture)

    def test_pretag_approval_is_separated_from_publication_evidence(self):
        fixture = make_fixture(phase="approval")
        world = fixture["world"]
        world.check_runs = [run for run in world.check_runs if run["id"] == 1001]
        world.suites = [suite for suite in world.suites if suite["id"] == 2001]
        world.runs = [run for run in world.runs if run["id"] == 3001]
        world.jobs = {(3001, 1): world.jobs[(3001, 1)]}
        world.tag_ref = None
        world.tag_object = None
        world.tags = [f"beta-v0.0.{patch}" for patch in range(9)]
        result = run_verify(fixture, phase="approval", oidc_tokens=[fixture["branch_token"]])
        self.assertEqual(result["tag"]["present"], False)
        self.assertEqual(result["pre_tag_checks"][0]["name"], "ci")
        self.assertEqual(result["pre_tag_ref_evidence"][0]["ref"], "refs/heads/master")
        self.assertEqual(result["publication_checks"], [])
        self.assertEqual(result["callee_evidence"], [])
        with self.assertRaisesRegex(authority.Problem, "does not exist"):
            run_verify(fixture, phase="promotion", oidc_tokens=[])

        fixture = make_fixture(phase="approval")
        fixture["approval"]["checks"].append(
            {
                "name": "release / publish",
                "app_id": 15368,
                "app_slug": "github-actions",
                "check_run_id": 1002,
                "check_suite_id": 2002,
                "run_id": 3002,
                "run_attempt": 1,
                "workflow_blob_sha": CALLER_BLOB,
            }
        )
        with self.assertRaisesRegex(authority.Problem, "pre-tag policy checks"):
            run_verify(fixture, phase="approval")

        fixture = make_fixture(phase="promotion")
        fixture["world"].check_runs = [run for run in fixture["world"].check_runs if run["id"] == 1001]
        fixture["world"].suites = [suite for suite in fixture["world"].suites if suite["id"] == 2001]
        with self.assertRaisesRegex(authority.Problem, "missing"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        with self.assertRaisesRegex(authority.Problem, "branch-ref OIDC evidence"):
            run_verify(fixture, oidc_tokens=[])
        fixture = make_fixture(phase="promotion")
        with self.assertRaisesRegex(authority.Problem, "no unique verified OIDC callee evidence"):
            run_verify(fixture, oidc_tokens=[fixture["branch_token"]])

    def test_exact_suite_to_workflow_repository_and_attempt_binding_no_fallback(self):
        fixture = make_fixture(phase="promotion")
        world = fixture["world"]
        world.runs = [run for run in world.runs if run["id"] != 3002]
        decoy = copy.deepcopy(world.runs[0])
        decoy.update(
            {
                "id": 3003,
                "check_suite_id": 9999,
                "path": ".github/workflows/release.yml",
                "head_branch": TAG,
            }
        )
        world.runs.append(decoy)
        decoy_job = copy.deepcopy(world.jobs[(3002, 1)][0])
        decoy_job["run_id"] = 3003
        world.jobs[(3003, 1)] = [decoy_job]
        with self.assertRaisesRegex(authority.Problem, "matches 0 workflow runs"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        fixture["world"].suites[0]["repository"]["id"] = 999
        with self.assertRaisesRegex(authority.Problem, "suite repository id"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        run = fixture["world"].runs[0]
        run["repository"]["id"] = 999
        run["head_repository"]["id"] = 999
        run["head_repository_id"] = 999
        with self.assertRaisesRegex(authority.Problem, "repository ids do not match"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        fixture["world"].runs[0]["head_repository_id"] = 999
        with self.assertRaisesRegex(authority.Problem, "head repository"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        detail = copy.deepcopy(fixture["world"].runs[1])
        detail["check_suite_id"] = 9999
        fixture["world"].run_detail_overrides[3002] = detail
        with self.assertRaisesRegex(authority.Problem, "does not belong to check suite"):
            run_verify(fixture)

    def test_mandatory_protection_compares_full_live_classic_and_ruleset_set(self):
        def ruleset(checks, *, strict=True):
            return [
                {
                    "type": "required_status_checks",
                    "ruleset_id": 77,
                    "ruleset_source_type": "Repository",
                    "ruleset_source": TARGET_REPO,
                    "parameters": {
                        "required_status_checks": [
                            {"context": context, "integration_id": app_id} for context, app_id in checks
                        ],
                        "strict_required_status_checks_policy": strict,
                        "do_not_enforce_on_create": False,
                    },
                }
            ]

        fixture = make_fixture()
        fixture["world"].protection = None
        with self.assertRaisesRegex(authority.Problem, "branch protection"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["strict"] = False
        with self.assertRaisesRegex(authority.Problem, "strict"):
            run_verify(fixture)

        # Another workflow's required check is live but absent from the commit evidence.
        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"].append(
            {"context": "other / build", "app_id": 15368}
        )
        fixture["world"].protection["required_status_checks"]["contexts"].append("other / build")
        with self.assertRaisesRegex(authority.Problem, "unapproved live check"):
            run_verify(fixture)

        # Another workflow's required check is live and failing on the commit.
        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"].append(
            {"context": "other / build", "app_id": 15368}
        )
        fixture["world"].protection["required_status_checks"]["contexts"].append("other / build")
        fixture["world"].suites.append(
            {
                "id": 2005,
                "head_sha": COMMIT,
                "head_branch": "master",
                "status": "completed",
                "conclusion": "failure",
                "repository": {"id": TARGET_REPO_ID, "full_name": TARGET_REPO},
                "app": {"id": 15368, "slug": "github-actions"},
            }
        )
        fixture["world"].check_runs.append(
            {
                "id": 1005,
                "name": "other / build",
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "failure",
                "check_suite": {"id": 2005},
                "app": {"id": 15368, "slug": "github-actions"},
            }
        )
        with self.assertRaisesRegex(authority.Problem, "unapproved live check"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"] = [
            {"context": "other / build", "app_id": 15368}
        ]
        fixture["world"].protection["required_status_checks"]["contexts"] = ["other / build"]
        with self.assertRaisesRegex(authority.Problem, "unapproved live check|does not require the policy check"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"][0]["app_id"] = None
        with self.assertRaisesRegex(authority.Problem, "unknown app identity"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"][0]["app_id"] = 999
        with self.assertRaisesRegex(authority.Problem, "another app"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["checks"].append(
            {"context": "ci", "app_id": 999}
        )
        with self.assertRaisesRegex(authority.Problem, "ambiguous"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].protection["required_status_checks"]["contexts"].append("orphan")
        with self.assertRaisesRegex(authority.Problem, "unknown app identity"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].branch_rules = ruleset([("ci", 15368), ("other / build", 15368)])
        with self.assertRaisesRegex(authority.Problem, "unapproved live check"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].branch_rules = ruleset([("ci", 15368)], strict=False)
        with self.assertRaisesRegex(authority.Problem, "strict"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].branch_rules = ruleset([("ci", None)])
        with self.assertRaisesRegex(authority.Problem, "unknown app identity"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].branch_rules = ruleset([("ci", 15368), ("ci", 999)])
        with self.assertRaisesRegex(authority.Problem, "ambiguous"):
            run_verify(fixture)

        fixture = make_fixture()
        fixture["world"].branch_rules = [{"type": "deletion"}] + ruleset([("ci", 15368)])
        result = run_verify(fixture)
        self.assertEqual(result["branch_protection"]["ruleset_checks"], 1)

    def test_check_pagination_reads_all_suites_and_direct_runs(self):
        # Put one required check only on a second page of the direct endpoint and on a suite page.
        fixture = make_fixture()
        reader = authority.GitHubReader(fixture["reader"].transport)
        runs, suites = reader.check_runs_for_commit(TARGET_REPO, COMMIT)
        self.assertEqual(sorted(runs), [1001, 1002])
        self.assertEqual(sorted(suites), [2001, 2002])

    def test_legacy_skipped_extra_job_stale_rerun_and_at_master_shapes_fail(self):
        # A skipped or completed protected job is rejected rather than accepted as active in-job evidence.
        fixture = make_fixture()
        fixture["world"].check_runs[1]["status"] = "completed"
        fixture["world"].check_runs[1]["conclusion"] = "skipped"
        fixture["world"].jobs[(3002, 1)][0]["status"] = "completed"
        fixture["world"].jobs[(3002, 1)][0]["conclusion"] = "skipped"
        with self.assertRaisesRegex(authority.Problem, "not an active in-progress|not success|not a successful"):
            run_verify(fixture)
        # An extra publish or native attach job beside the required publisher job is rejected.
        fixture = make_fixture()
        fixture["world"].jobs[(3002, 1)].append(
            {
                "id": 1099,
                "run_id": 3002,
                "run_attempt": 1,
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "name": "release / publish-extra",
                "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1099",
                "workflow_name": "release",
            }
        )
        with self.assertRaisesRegex(authority.Problem, "job set does not match"):
            run_verify(fixture)
        # A stale successful check from attempt 1 cannot satisfy a run that is now on attempt 2.
        fixture = make_fixture()
        fixture["world"].runs[1]["run_attempt"] = 2
        fixture["world"].jobs[(3002, 2)] = [
            {
                "id": 1003,
                "run_id": 3002,
                "run_attempt": 2,
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "failure",
                "name": "release / publish",
                "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1003",
                "workflow_name": "release",
            }
        ]
        with self.assertRaisesRegex(authority.Problem, "missing or superseded"):
            run_verify(fixture)
        # A failed attempt followed by a success that skipped the protected publish job is rejected.
        fixture = make_fixture()
        fixture["world"].runs[1]["run_attempt"] = 2
        fixture["world"].check_runs[1]["id"] = 1003
        fixture["world"].check_runs[1]["conclusion"] = "skipped"
        fixture["world"].jobs[(3002, 2)] = [
            {
                "id": 1003,
                "run_id": 3002,
                "run_attempt": 2,
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "skipped",
                "name": "release / publish",
                "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1003",
                "workflow_name": "release",
            }
        ]
        with self.assertRaisesRegex(authority.Problem, "not an active in-progress|not success|missing or superseded"):
            run_verify(fixture)
        # Legacy @master resolution is rejected even when the metadata resolves to the trusted SHA.
        fixture = make_fixture()
        fixture["world"].runs[1]["referenced_workflows"][0]["path"] = (
            f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@refs/heads/master"
        )
        with self.assertRaisesRegex(authority.Problem, "does not reference the approved callee"):
            run_verify(fixture)
        fixture = make_fixture()
        claims = publish_token_claims(now=NOW)
        claims["job_workflow_ref"] = f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@refs/heads/master"
        claims["job_workflow_sha"] = CALLEE_SHA
        with self.assertRaisesRegex(authority.Problem, "job_workflow_ref"):
            run_verify(fixture, oidc_tokens=[sign_jwt(claims)])
        # Metadata alone is corroboration, never authority, without the protected OIDC proof.
        fixture = make_fixture()
        with self.assertRaisesRegex(authority.Problem, "no unique verified OIDC callee evidence"):
            run_verify(fixture, oidc_tokens=[fixture["branch_token"]])

    def test_public_legacy_gws_plugin_release_shape_is_rejected_as_new_beta_authority(self):
        """The public historical run shape is corroboration only and is not accepted for the new beta line."""
        fixture = make_fixture()
        # Caller v0.1.1 release workflow calling the legacy reusable plugin release workflow, plus a native job.
        fixture["world"].runs[1]["path"] = ".github/workflows/release.yml"
        fixture["world"].runs[1]["head_branch"] = "v0.1.1"
        fixture["world"].runs[1]["head_sha"] = "37829ff86c80b882e4168d592c7df54ce6b95ea3"
        fixture["world"].runs[1]["referenced_workflows"] = [
            {
                "path": "we-the-rebel-alliance/.github/.github/workflows/reusable-plugin-release.yml@df619fa03ec7fcd69cf0c415170edc204c6418b9",
                "sha": "df619fa03ec7fcd69cf0c415170edc204c6418b9",
            }
        ]
        fixture["world"].jobs[(3002, 1)].append(
            {
                "id": 1098,
                "run_id": 3002,
                "run_attempt": 1,
                "head_sha": "37829ff86c80b882e4168d592c7df54ce6b95ea3",
                "status": "completed",
                "conclusion": "success",
                "name": "attach native assets",
                "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1098",
                "workflow_name": "release",
            }
        )
        with self.assertRaises(authority.Problem):
            run_verify(fixture)

    def test_decision_referenced_workflow_ref_accepts_null_and_rejects_malformed(self):
        fixture = make_fixture(phase="approval")
        result = run_verify(fixture, phase="approval")
        check = copy.deepcopy(result["pre_tag_checks"][0])
        check["referenced_workflows"] = [
            {
                "path": f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{CALLEE_SHA}",
                "sha": CALLEE_SHA,
                "ref": None,
            }
        ]
        validated = authority._validate_decision_check_shape(check, "test.check")
        self.assertIsNone(validated["referenced_workflows"][0]["ref"])
        for bad_ref in ("", " ", "refs/heads/master\nmaster", 1):
            broken = copy.deepcopy(check)
            broken["referenced_workflows"][0]["ref"] = bad_ref
            with self.subTest(ref=bad_ref), self.assertRaisesRegex(
                authority.Problem, "non-empty ref"
            ):
                authority._validate_decision_check_shape(broken, "test.check")
        fixture = make_fixture()
        fixture["world"].runs[1]["referenced_workflows"][0]["ref"] = None
        run_verify(fixture)


class PublicationJobAuthorityTests(unittest.TestCase):
    """The protected publishing job is active when its fresh in-job OIDC evidence is checked."""

    def test_active_publishing_job_and_separate_build_identity_pass(self):
        fixture = make_fixture(phase="promotion")
        result = run_verify(fixture)
        publication = result["publication_checks"][0]
        self.assertTrue(publication["active_publication_job"])
        self.assertEqual(publication["check_status"], "in_progress")
        self.assertIsNone(publication["check_conclusion"])
        self.assertEqual(publication["job_status"], "in_progress")
        self.assertIsNone(publication["job_conclusion"])
        self.assertEqual(publication["run"]["status"], "in_progress")
        self.assertIsNone(publication["run"]["conclusion"])
        self.assertEqual(publication["runner"], PUBLISHER_RUNNER)
        self.assertIn(PUBLISHER_RUNNER, publication["runner_labels"])
        self.assertEqual(result["build"]["repository"], CENTRAL_REPO)
        self.assertEqual(result["build"]["repository_id"], CENTRAL_REPO_ID)
        self.assertEqual(result["build"]["path"], BUILD_PATH)
        self.assertEqual(result["build"]["commit"], BUILD_SHA)
        self.assertEqual(result["build"]["blob_sha"], BUILD_BLOB)
        self.assertEqual(
            result["seal"]["workflow"],
            {"repository": CENTRAL_REPO, "path": BUILD_PATH, "commit": BUILD_SHA},
        )
        self.assertNotEqual(result["build"]["workflow_ref"], result["callee"]["workflow_ref"])
        self.assertNotEqual(result["seal"]["workflow"]["path"], ".github/workflows/reusable-release.yml")
        evidence = result["callee_evidence"][0]
        self.assertEqual(evidence["issuer"], authority.OIDC_ISSUER)
        self.assertEqual(evidence["ref"], f"refs/tags/{TAG}")
        self.assertEqual(evidence["ref_type"], "tag")
        self.assertEqual(evidence["environment"], "release")
        self.assertEqual(evidence["runner_environment"], "self-hosted")
        self.assertEqual(evidence["actor"], "merger")
        self.assertEqual(evidence["actor_id"], 77)
        self.assertEqual(evidence["job_workflow_ref"], result["callee"]["workflow_ref"])
        self.assertEqual(evidence["job_workflow_sha"], CALLEE_SHA)
        approval_fixture = make_fixture(phase="approval")
        approval = run_verify(
            approval_fixture, phase="approval", oidc_tokens=[approval_fixture["branch_token"]]
        )
        self.assertEqual(approval["publication_checks"], [])
        self.assertEqual(approval["callee_evidence"], [])
        self.assertEqual(approval["build"]["commit"], BUILD_SHA)

    def test_completed_or_inactive_publishing_evidence_is_refused(self):
        cases = [
            (
                "completed check",
                lambda f: f["world"].check_runs[1].update({"status": "completed", "conclusion": "success"}),
                "not an active in-progress check",
            ),
            (
                "completed job",
                lambda f: f["world"].jobs[(3002, 1)][0].update({"status": "completed", "conclusion": "success"}),
                "job is not an active in-progress job",
            ),
            (
                "completed run",
                lambda f: f["world"].runs[1].update({"status": "completed", "conclusion": "success"}),
                "not in progress",
            ),
            (
                "completed suite",
                lambda f: f["world"].suites[1].update({"status": "completed", "conclusion": "success"}),
                "suite .* is not in progress",
            ),
            (
                "queued check",
                lambda f: f["world"].check_runs[1].update({"status": "queued", "conclusion": None}),
                "not an active in-progress check",
            ),
            (
                "queued job",
                lambda f: f["world"].jobs[(3002, 1)][0].update({"status": "queued", "conclusion": None}),
                "job is not an active in-progress job",
            ),
            (
                "check with conclusion",
                lambda f: f["world"].check_runs[1].update({"conclusion": "success"}),
                "not an active in-progress check",
            ),
            (
                "job with conclusion",
                lambda f: f["world"].jobs[(3002, 1)][0].update({"conclusion": "failure"}),
                "job is not an active in-progress job",
            ),
            (
                "run with conclusion",
                lambda f: f["world"].runs[1].update({"conclusion": "failure"}),
                "not in progress",
            ),
            (
                "suite with conclusion",
                lambda f: f["world"].suites[1].update({"conclusion": "failure"}),
                "suite .* is not in progress",
            ),
        ]
        for label, mutate, message in cases:
            with self.subTest(label=label):
                fixture = make_fixture(phase="promotion")
                mutate(fixture)
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)

    def test_publishing_job_workflow_tag_commit_event_and_attempt_bindings_fail(self):
        cases = [
            (
                "another tag",
                lambda f: f["world"].runs[1].update({"head_branch": "beta-v0.0.8"}),
                "did not run on tag",
            ),
            (
                "another event",
                lambda f: f["world"].runs[1].update({"event": "push_request"}),
                "triggered by",
            ),
            (
                "another workflow path",
                lambda f: f["world"].runs[1].update({"path": ".github/workflows/other.yml"}),
                "workflow",
            ),
            (
                "another run commit",
                lambda f: f["world"].run_detail_overrides.update(
                    {3002: {**copy.deepcopy(f["world"].runs[1]), "head_sha": "d" * 40}}
                ),
                "another commit",
            ),
            (
                "another suite commit",
                lambda f: f["world"].suites[1].update({"head_sha": "d" * 40}),
                "another commit",
            ),
            (
                "job check run mismatch",
                lambda f: f["world"].jobs[(3002, 1)][0].update(
                    {"check_run_url": "https://api.github.com/repos/example/contract/check-runs/1099"}
                ),
                "missing or superseded",
            ),
            (
                "job attempt mismatch",
                lambda f: f["world"].jobs[(3002, 1)][0].update({"run_attempt": 2}),
                "another run attempt",
            ),
            (
                "missing callee reference",
                lambda f: f["world"].runs[1].update({"referenced_workflows": []}),
                "does not reference the approved callee",
            ),
        ]
        for label, mutate, message in cases:
            with self.subTest(label=label):
                fixture = make_fixture(phase="promotion")
                mutate(fixture)
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)

    def test_active_environment_runner_actor_issuer_and_fresh_oidc_fail_closed(self):
        def token(claims):
            return sign_jwt(claims)

        cases = [
            (
                "wrong environment",
                lambda f: token(
                    publish_token_claims(now=NOW)
                    | {"environment": "other", "sub": f"repo:{TARGET_REPO}:environment:other"}
                ),
                "environment",
            ),
            (
                "wrong environment subject",
                lambda f: token(publish_token_claims(now=NOW) | {"sub": f"repo:{TARGET_REPO}:ref:refs/tags/{TAG}"}),
                "subject",
            ),
            (
                "wrong runner environment",
                lambda f: token(publish_token_claims(now=NOW) | {"runner_environment": "github-hosted"}),
                "runner_environment",
            ),
            (
                "wrong actor",
                lambda f: token(publish_token_claims(now=NOW) | {"actor": "bob"}),
                "actor",
            ),
            (
                "wrong actor id",
                lambda f: token(publish_token_claims(now=NOW) | {"actor_id": 99}),
                "actor_id",
            ),
            (
                "wrong issuer",
                lambda f: token(publish_token_claims(now=NOW) | {"iss": "https://evil.example"}),
                "issuer",
            ),
            (
                "expired token",
                lambda f: token(
                    publish_token_claims(now=NOW, timestamp=int(NOW.timestamp()) - 2000)
                ),
                "expired|lifetime",
            ),
            (
                "wrong tag ref",
                lambda f: token(publish_token_claims(now=NOW) | {"ref": "refs/heads/master"}),
                "ref",
            ),
            (
                "wrong tag workflow ref",
                lambda f: token(
                    publish_token_claims(now=NOW)
                    | {"workflow_ref": f"{TARGET_REPO}/.github/workflows/release.yml@refs/heads/master"}
                ),
                "workflow_ref",
            ),
            (
                "wrong callee pin",
                lambda f: token(publish_token_claims(now=NOW) | {"job_workflow_sha": "d" * 40}),
                "job_workflow_sha",
            ),
            (
                "wrong run attempt",
                lambda f: token(publish_token_claims(now=NOW) | {"run_attempt": "2"}),
                "run_attempt",
            ),
        ]
        for label, make_token, message in cases:
            with self.subTest(label=label):
                fixture = make_fixture(phase="promotion")
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(
                        fixture,
                        oidc_tokens=[fixture["branch_token"], make_token(fixture)],
                    )
        fixture = make_fixture(phase="promotion")
        fixture["world"].jobs[(3002, 1)][0]["labels"] = ["boxd-public"]
        with self.assertRaisesRegex(authority.Problem, "policy-designated runner"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        fixture["world"].jobs[(3002, 1)][0].pop("labels")
        with self.assertRaisesRegex(authority.Problem, "policy-designated runner"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        fixture["world"].jobs[(3002, 1)][0]["labels"] = []
        with self.assertRaisesRegex(authority.Problem, "policy-designated runner"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        fixture["policy"]["repositories"][TARGET_REPO]["publisher"]["environment"] = ""
        with self.assertRaisesRegex(authority.Problem, "environment"):
            authority.validate_policy(fixture["policy"])
        fixture = make_fixture(phase="promotion")
        fixture["policy"]["repositories"][TARGET_REPO]["publisher"]["runner"] = ""
        with self.assertRaisesRegex(authority.Problem, "runner"):
            authority.validate_policy(fixture["policy"])
        fixture = make_fixture(phase="promotion")
        fixture["approval"]["runner"] = PUBLISHER_RUNNER
        with self.assertRaisesRegex(authority.Problem, "unknown fields"):
            run_verify(fixture)
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            authority.build_parser().parse_args(
                [
                    "verify",
                    "--policy", "p",
                    "--approval", "a",
                    "--seal", "s",
                    "--attestation", "t",
                    "--runner", PUBLISHER_RUNNER,
                ]
            )

    def test_build_identity_is_policy_pinned_separate_from_publisher_and_runner(self):
        fixture = make_fixture(phase="promotion")
        fixture["policy"]["repositories"][TARGET_REPO].pop("build")
        with self.assertRaisesRegex(authority.Problem, "missing build"):
            authority.validate_policy(fixture["policy"])
        fixture = make_fixture(phase="promotion")
        fixture["policy"]["repositories"][TARGET_REPO]["publisher"].pop("runner")
        with self.assertRaisesRegex(authority.Problem, "missing runner"):
            authority.validate_policy(fixture["policy"])
        fixture = make_fixture(phase="promotion")
        fixture["policy"]["repositories"][TARGET_REPO]["build"]["path"] = (
            fixture["policy"]["repositories"][TARGET_REPO]["publisher"]["callee"]["path"]
        )
        fixture["policy"]["repositories"][TARGET_REPO]["build"]["repository"] = (
            fixture["policy"]["repositories"][TARGET_REPO]["publisher"]["callee"]["repository"]
        )
        with self.assertRaisesRegex(authority.Problem, "distinct from the publisher callee"):
            authority.validate_policy(fixture["policy"])
        fixture = make_fixture(phase="promotion")
        fixture["bundle"]["workflow"] = {
            "repository": CENTRAL_REPO,
            "path": ".github/workflows/reusable-release.yml",
            "commit": CALLEE_SHA,
        }
        fixture["approval"]["seal_record_digest"] = authority.digest_json(fixture["bundle"])
        with self.assertRaisesRegex(authority.Problem, "build workflow"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        fixture["policy"]["revocations"]["workflow_shas"] = [BUILD_SHA]
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "build workflow OID is revoked"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        fixture["policy"]["repositories"][TARGET_REPO]["build"]["blob_sha"] = "e" * 40
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "build workflow file blob OID"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        fixture["world"].commits.discard((CENTRAL_REPO, BUILD_SHA))
        with self.assertRaisesRegex(authority.Problem, "404"):
            run_verify(fixture)


class LatestAttemptTests(unittest.TestCase):
    def _latest_attempt_fixture(self, *, new_suite: bool = False) -> dict:
        fixture = make_fixture()
        world = fixture["world"]
        world.runs[0]["run_attempt"] = 2
        suite_id = 2003 if new_suite else 2001
        if new_suite:
            world.suites.append(
                {
                    "id": suite_id,
                    "head_sha": COMMIT,
                    "head_branch": "master",
                    "status": "completed",
                    "conclusion": "success",
                    "repository": {"id": TARGET_REPO_ID, "full_name": TARGET_REPO},
                    "app": {"id": 15368, "slug": "github-actions"},
                }
            )
            world.runs[0]["check_suite_id"] = suite_id
        world.check_runs.append(
            {
                "id": 1003,
                "name": "ci",
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "check_suite": {"id": suite_id},
                "app": {"id": 15368, "slug": "github-actions"},
            }
        )
        world.jobs[(3001, 2)] = [
            {
                "id": 1003,
                "run_id": 3001,
                "run_attempt": 2,
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "name": "ci",
                "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1003",
                "workflow_name": "ci",
            }
        ]
        fixture["approval"]["checks"][0].update(
            {"check_run_id": 1003, "check_suite_id": suite_id, "run_attempt": 2}
        )
        claims = branch_token_claims(now=NOW)
        claims["check_run_id"] = "1003"
        claims["run_attempt"] = "2"
        fixture["branch_token"] = sign_jwt(claims)
        return fixture

    def test_latest_attempt_ignores_proved_same_run_earlier_attempts(self):
        for new_suite in (False, True):
            with self.subTest(new_suite=new_suite):
                fixture = self._latest_attempt_fixture(new_suite=new_suite)
                result = run_verify(fixture)
                pre_tag = result["pre_tag_checks"][0]
                self.assertEqual(pre_tag["check_run_id"], 1003)
                self.assertEqual(pre_tag["run_attempt"], 2)
                self.assertEqual(pre_tag["check_suite_id"], 2003 if new_suite else 2001)
                self.assertEqual(pre_tag["job_id"], 1003)
                self.assertEqual(result["ci_authority_receipts"], [])

    def test_skipped_job_in_previous_attempt_does_not_need_runner_labels(self):
        fixture = self._latest_attempt_fixture(new_suite=True)
        world = fixture["world"]
        world.jobs[(3001, 1)][0].update(conclusion="skipped", labels=[])
        world.check_runs[0]["conclusion"] = "skipped"
        result = run_verify(fixture)
        self.assertEqual(result["pre_tag_checks"][0]["job_id"], 1003)
        self.assertEqual(result["pre_tag_checks"][0]["run_attempt"], 2)

    def test_empty_labels_do_not_allow_an_extra_skipped_publisher_job(self):
        fixture = make_fixture()
        jobs = fixture["world"].jobs[(3002, 1)]
        jobs.append(dict(jobs[0], id=1099, status="completed", conclusion="skipped", labels=[],
                         name="release / legacy",
                         check_run_url="https://api.github.com/repos/example/contract/check-runs/1099"))
        with self.assertRaisesRegex(authority.Problem, "job set does not match"):
            run_verify(fixture)

    def test_current_attempt_failure_never_falls_back_to_earlier_success(self):
        fixture = self._latest_attempt_fixture()
        fixture["world"].check_runs[2]["conclusion"] = "failure"
        fixture["world"].jobs[(3001, 2)][0]["conclusion"] = "failure"
        with self.assertRaisesRegex(authority.Problem, "not success"):
            run_verify(fixture)

        fixture = self._latest_attempt_fixture()
        fixture["world"].jobs[(3001, 2)] = []
        with self.assertRaisesRegex(authority.Problem, "missing or superseded|multiple or superseded"):
            run_verify(fixture)

    def test_ambiguous_job_workflow_app_and_suite_conflicts_fail_closed(self):
        # A valid latest attempt does not suppress a same-name check from an untrusted App.
        fixture = self._latest_attempt_fixture()
        duplicate = copy.deepcopy(fixture["world"].check_runs[0])
        duplicate["id"] = 1009
        duplicate["app"] = {"id": 999, "slug": "other"}
        fixture["world"].check_runs.append(duplicate)
        with self.assertRaisesRegex(authority.Problem, "untrusted app"):
            run_verify(fixture)

        # An extra same-name check run that is not proved superseded is ambiguous.
        fixture = self._latest_attempt_fixture()
        duplicate = copy.deepcopy(fixture["world"].check_runs[0])
        duplicate["id"] = 1009
        fixture["world"].check_runs.append(duplicate)
        with self.assertRaisesRegex(authority.Problem, "multiple or superseded"):
            run_verify(fixture)

        # Two current workflow runs/suites with the same required check are ambiguous.
        fixture = self._latest_attempt_fixture(new_suite=True)
        world = fixture["world"]
        world.suites.append(
            {
                "id": 2004,
                "head_sha": COMMIT,
                "head_branch": "master",
                "status": "completed",
                "conclusion": "success",
                "repository": {"id": TARGET_REPO_ID, "full_name": TARGET_REPO},
                "app": {"id": 15368, "slug": "github-actions"},
            }
        )
        world.runs.append(
            {
                "id": 3004,
                "head_sha": COMMIT,
                "path": ".github/workflows/ci.yml",
                "event": "push",
                "status": "completed",
                "conclusion": "success",
                "head_branch": "master",
                "run_attempt": 1,
                "check_suite_id": 2004,
                "repository": {"id": TARGET_REPO_ID, "full_name": TARGET_REPO},
                "head_repository_id": TARGET_REPO_ID,
                "head_repository": {"id": TARGET_REPO_ID, "full_name": TARGET_REPO},
                "referenced_workflows": [],
            }
        )
        world.check_runs.append(
            {
                "id": 1004,
                "name": "ci",
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "check_suite": {"id": 2004},
                "app": {"id": 15368, "slug": "github-actions"},
            }
        )
        world.jobs[(3004, 1)] = [
            {
                "id": 1004,
                "run_id": 3004,
                "run_attempt": 1,
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "name": "ci",
                "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1004",
                "workflow_name": "ci",
            }
        ]
        with self.assertRaisesRegex(authority.Problem, "ambiguous current check runs|matches 2 workflow runs"):
            run_verify(fixture)

        # A job duplicated in an earlier attempt is ambiguous, not ignored.
        fixture = self._latest_attempt_fixture()
        duplicate_job = copy.deepcopy(fixture["world"].jobs[(3001, 1)][0])
        duplicate_job["id"] = 1008
        fixture["world"].jobs[(3001, 1)].append(duplicate_job)
        with self.assertRaisesRegex(authority.Problem, "multiple jobs"):
            run_verify(fixture)

        # A suite from an untrusted App cannot be ignored as an earlier attempt.
        fixture = self._latest_attempt_fixture(new_suite=True)
        fixture["world"].suites[0]["app"] = {"id": 999, "slug": "other"}
        with self.assertRaisesRegex(authority.Problem, "untrusted app"):
            run_verify(fixture)

    def test_same_check_run_url_in_two_attempts_is_refused_even_when_current_matches(self):
        fixture = self._latest_attempt_fixture()
        duplicate = copy.deepcopy(fixture["world"].jobs[(3001, 2)][0])
        duplicate["id"] = 1013
        duplicate["run_attempt"] = 1
        fixture["world"].jobs[(3001, 1)].append(duplicate)
        with self.assertRaisesRegex(authority.Problem, "current and an earlier run attempt|multiple workflow run attempts"):
            run_verify(fixture)

        # The live per-job identity staging path also refuses the same duplicate URL.
        fixture = self._latest_attempt_fixture()
        add_ci_authority(fixture)
        fixture["world"].runs[0]["status"] = "in_progress"
        fixture["world"].runs[0]["conclusion"] = None
        fixture["world"].check_runs[2]["status"] = "in_progress"
        fixture["world"].check_runs[2]["conclusion"] = None
        fixture["world"].jobs[(3001, 2)][0]["status"] = "in_progress"
        fixture["world"].jobs[(3001, 2)][0]["conclusion"] = None
        duplicate = copy.deepcopy(fixture["world"].jobs[(3001, 2)][0])
        duplicate["id"] = 1013
        duplicate["run_attempt"] = 1
        fixture["world"].jobs[(3001, 1)].append(duplicate)
        with self.assertRaisesRegex(authority.Problem, "multiple workflow run attempts"):
            stage_receipts(fixture, tokens=[fixture["branch_token"]])

    def test_github_discovery_supports_check_run_id_endpoint(self):
        fixture = make_fixture()
        reader = authority.GitHubReader(fixture["reader"].transport)
        check_run = reader.check_run(TARGET_REPO, 1001)
        self.assertEqual(check_run["id"], 1001)
        self.assertEqual(check_run["name"], "ci")
        with self.assertRaisesRegex(authority.Problem, "returned 404"):
            reader.check_run(TARGET_REPO, 9999)


class OidcTests(unittest.TestCase):
    def test_valid_token_records_separate_caller_and_callee(self):
        fixture = make_fixture()
        expected = {
            "audience": "https://github.com/example",
            "max_token_age_seconds": 1800,
            "repository": TARGET_REPO,
            "repository_id": TARGET_REPO_ID,
            "owner_login": "example",
            "owner_id": OWNER_ID,
            "tag": TAG,
            "commit": COMMIT,
            "workflow_ref": f"{TARGET_REPO}/.github/workflows/release.yml@refs/tags/{TAG}",
            "job_workflow_ref": f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{CALLEE_SHA}",
            "callee_sha": CALLEE_SHA,
            "environment": "release",
            "runner_environment": "self-hosted",
            "actor_login": "merger",
            "actor_id": 77,
            "run_id": 3002,
            "run_attempt": 1,
            "check_run_id": 1002,
        }
        claims = authority.verify_oidc_token(fixture["token"], JWKS, expected, NOW)
        self.assertEqual(claims["workflow_sha"], COMMIT)
        self.assertEqual(claims["job_workflow_sha"], CALLEE_SHA)
        self.assertNotIn(fixture["token"], json.dumps(claims))

    def test_immutable_subject_claim_is_accepted(self):
        fixture = make_fixture()
        claims = publish_token_claims(now=NOW)
        claims["sub"] = f"repo:example@{OWNER_ID}/contract@{TARGET_REPO_ID}:environment:release"
        token = sign_jwt(claims)
        expected = {
            "audience": "https://github.com/example",
            "max_token_age_seconds": 1800,
            "repository": TARGET_REPO,
            "repository_id": TARGET_REPO_ID,
            "owner_login": "example",
            "owner_id": OWNER_ID,
            "tag": TAG,
            "commit": COMMIT,
            "workflow_ref": f"{TARGET_REPO}/.github/workflows/release.yml@refs/tags/{TAG}",
            "job_workflow_ref": f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{CALLEE_SHA}",
            "callee_sha": CALLEE_SHA,
            "environment": "release",
            "runner_environment": "self-hosted",
            "actor_login": "merger",
            "actor_id": 77,
            "run_id": 3002,
            "run_attempt": 1,
            "check_run_id": 1002,
        }
        self.assertIn("environment:release", authority.verify_oidc_token(token, JWKS, expected, NOW)["subject"])

    def test_token_signature_algorithm_and_claims_fail_closed(self):
        fixture = make_fixture()
        base = publish_token_claims(now=NOW)
        expected = {
            "audience": "https://github.com/example",
            "max_token_age_seconds": 1800,
            "repository": TARGET_REPO,
            "repository_id": TARGET_REPO_ID,
            "owner_login": "example",
            "owner_id": OWNER_ID,
            "tag": TAG,
            "commit": COMMIT,
            "workflow_ref": f"{TARGET_REPO}/.github/workflows/release.yml@refs/tags/{TAG}",
            "job_workflow_ref": f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{CALLEE_SHA}",
            "callee_sha": CALLEE_SHA,
            "environment": "release",
            "runner_environment": "self-hosted",
            "actor_login": "merger",
            "actor_id": 77,
            "run_id": 3002,
            "run_attempt": 1,
            "check_run_id": 1002,
        }

        def mutate(change):
            claims = copy.deepcopy(base)
            change(claims)
            return sign_jwt(claims)

        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        def unsigned_none(claims):
            head = jwt.utils.base64url_encode(
                json.dumps({"alg": "none", "typ": "JWT", "kid": "test-key-1"}, separators=(",", ":")).encode()
            ).decode("ascii")
            body = jwt.utils.base64url_encode(json.dumps(claims, separators=(",", ":")).encode()).decode("ascii")
            return f"{head}.{body}."

        cases = [
            ("bad signature", lambda: sign_jwt(base, key=other_key), "signature"),
            ("algorithm none", lambda: unsigned_none(base), "RS256"),
            ("unknown kid", lambda: sign_jwt(base, kid="other"), "unique key"),
            ("wrong issuer", lambda: mutate(lambda c: c.update({"iss": "https://example.invalid"})), "issuer"),
            ("wrong audience", lambda: mutate(lambda c: c.update({"aud": "https://github.com/other"})), "audience"),
            ("expired", lambda: mutate(lambda c: c.update({"iat": int(NOW.timestamp()) - 1000, "exp": int(NOW.timestamp()) - 1})), "expired"),
            ("future issue", lambda: mutate(lambda c: c.update({"iat": int(NOW.timestamp()) + 60, "exp": int(NOW.timestamp()) + 600})), "future"),
            ("nbf future", lambda: mutate(lambda c: c.update({"nbf": int(NOW.timestamp()) + 60})), "not valid yet"),
            ("too old", lambda: mutate(lambda c: c.update({"iat": int(NOW.timestamp()) - 1900, "nbf": int(NOW.timestamp()) - 1900, "exp": int(NOW.timestamp()) + 100})), "lifetime|older"),
            ("too long", lambda: mutate(lambda c: c.update({"iat": int(NOW.timestamp()) - 10, "nbf": int(NOW.timestamp()) - 10, "exp": int(NOW.timestamp()) + 2000})), "lifetime"),
            ("wrong repository", lambda: mutate(lambda c: c.update({"repository": "example/other"})), "repository"),
            ("wrong repository id", lambda: mutate(lambda c: c.update({"repository_id": 999})), "repository_id"),
            ("wrong owner", lambda: mutate(lambda c: c.update({"repository_owner": "other"})), "repository_owner"),
            ("wrong caller workflow_sha", lambda: mutate(lambda c: c.update({"workflow_sha": "d" * 40})), "workflow_sha"),
            ("wrong caller workflow_ref", lambda: mutate(lambda c: c.update({"workflow_ref": f"{TARGET_REPO}/.github/workflows/other.yml@refs/tags/{TAG}"})), "workflow_ref"),
            ("missing callee proof", lambda: mutate(lambda c: c.pop("job_workflow_ref")), "job_workflow_ref"),
            ("wrong callee sha", lambda: mutate(lambda c: c.update({"job_workflow_sha": "d" * 40})), "job_workflow_sha"),
            ("wrong ref", lambda: mutate(lambda c: c.update({"ref": "refs/heads/master"})), "ref"),
            ("wrong ref type", lambda: mutate(lambda c: c.update({"ref_type": "branch"})), "ref_type"),
            ("wrong sha", lambda: mutate(lambda c: c.update({"sha": "d" * 40})), "sha"),
            ("wrong event", lambda: mutate(lambda c: c.update({"event_name": "workflow_dispatch"})), "event_name"),
            ("wrong environment", lambda: mutate(lambda c: c.update({"environment": "other"})), "environment"),
            ("wrong runner environment", lambda: mutate(lambda c: c.update({"runner_environment": "github-hosted"})), "runner_environment"),
            ("wrong actor", lambda: mutate(lambda c: c.update({"actor": "bob"})), "actor"),
            ("wrong actor id", lambda: mutate(lambda c: c.update({"actor_id": 99})), "actor_id"),
            ("wrong run id", lambda: mutate(lambda c: c.update({"run_id": "999"})), "run_id"),
            ("wrong attempt", lambda: mutate(lambda c: c.update({"run_attempt": "2"})), "run_attempt"),
            ("wrong check run", lambda: mutate(lambda c: c.update({"check_run_id": "1001"})), "check_run_id"),
            ("wrong subject", lambda: mutate(lambda c: c.update({"sub": f"repo:{TARGET_REPO}:ref:refs/tags/{TAG}"})), "subject"),
        ]
        for label, token_factory, message in cases:
            with self.subTest(label=label):
                token = token_factory()
                with self.assertRaisesRegex(authority.Problem, message):
                    authority.verify_oidc_token(token, JWKS, expected, NOW)
                try:
                    authority.verify_oidc_token(token, JWKS, expected, NOW)
                except authority.Problem as error:
                    self.assertNotIn(token, str(error))

    def test_weak_or_duplicate_jwks_keys_fail(self):
        weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        weak_jwk = public_jwk(weak_key, kid="test-key-1")
        token = sign_jwt(publish_token_claims(now=NOW))
        with self.assertRaisesRegex(authority.Problem, "smaller than 2048"):
            authority.verify_oidc_token(token, {"keys": [weak_jwk]}, {"audience": "https://github.com/example"}, NOW)
        fixture = make_fixture()
        duplicate = {"keys": [RSA_JWK, RSA_JWK]}
        with self.assertRaisesRegex(authority.Problem, "unique key"):
            authority.verify_oidc_token(fixture["token"], duplicate, {"audience": "https://github.com/example"}, NOW)

    def test_verify_requires_a_matching_verified_token_for_every_reusable_check(self):
        fixture = make_fixture()
        with self.assertRaisesRegex(authority.Problem, "branch-ref OIDC evidence"):
            run_verify(fixture, oidc_tokens=[])
        fixture = make_fixture()
        with self.assertRaisesRegex(authority.Problem, "no unique verified OIDC callee evidence"):
            run_verify(fixture, oidc_tokens=[fixture["branch_token"]])
        fixture = make_fixture()
        bad = sign_jwt(publish_token_claims(now=NOW, commit="d" * 40))
        with self.assertRaisesRegex(authority.Problem, "sha"):
            run_verify(fixture, oidc_tokens=[fixture["branch_token"], bad])
        fixture = make_fixture()
        with self.assertRaisesRegex(authority.Problem, "duplicated|unexpected|matches a required|no unique verified"):
            run_verify(
                fixture,
                oidc_tokens=[fixture["branch_token"], fixture["token"], fixture["token"]],
            )

    def test_pretag_branch_evidence_requires_full_ref_signed_claims(self):
        fixture = make_fixture()
        claims = branch_token_claims(now=NOW)
        claims["ref"] = "refs/tags/master"
        claims["ref_type"] = "tag"
        claims["workflow_ref"] = f"{TARGET_REPO}/.github/workflows/ci.yml@refs/tags/master"
        claims["sub"] = f"repo:{TARGET_REPO}:ref:refs/tags/master"
        with self.assertRaisesRegex(authority.Problem, "workflow_ref|full approved branch ref|ref_type|subject"):
            run_verify(
                fixture,
                oidc_tokens=[sign_jwt(claims), fixture["token"]],
            )
        fixture = make_fixture()
        claims = branch_token_claims(now=NOW)
        claims["ref"] = "refs/heads/master"
        claims["ref_type"] = "branch"
        claims["workflow_ref"] = f"{TARGET_REPO}/.github/workflows/other.yml@refs/heads/master"
        with self.assertRaisesRegex(authority.Problem, "workflow_ref"):
            run_verify(fixture, oidc_tokens=[sign_jwt(claims), fixture["token"]])
        fixture = make_fixture()
        claims = branch_token_claims(now=NOW)
        claims["run_attempt"] = "2"
        with self.assertRaisesRegex(authority.Problem, "run_attempt"):
            run_verify(fixture, oidc_tokens=[sign_jwt(claims), fixture["token"]])
        fixture = make_fixture()
        claims = branch_token_claims(now=NOW)
        claims["sha"] = "d" * 40
        with self.assertRaisesRegex(authority.Problem, "sha"):
            run_verify(fixture, oidc_tokens=[sign_jwt(claims), fixture["token"]])
        fixture = make_fixture()
        claims = branch_token_claims(now=NOW)
        claims["run_id"] = "9999"
        with self.assertRaisesRegex(authority.Problem, "run_id"):
            run_verify(fixture, oidc_tokens=[sign_jwt(claims), fixture["token"]])
        fixture = make_fixture()
        claims = branch_token_claims(now=NOW)
        claims["repository_id"] = 999
        with self.assertRaisesRegex(authority.Problem, "repository_id"):
            run_verify(fixture, oidc_tokens=[sign_jwt(claims), fixture["token"]])
        fixture = make_fixture(phase="approval")
        with self.assertRaisesRegex(authority.Problem, "branch-ref OIDC evidence"):
            run_verify(fixture, phase="approval", oidc_tokens=[])

    def test_prove_callee_on_demand_reads_only_and_reports_both_identities(self):
        fixture = make_fixture()
        result = authority.prove_callee(
            fixture["reader"],
            TARGET_REPO,
            3002,
            check_run_id=1002,
            token=fixture["token"],
            jwks=JWKS,
            now=NOW,
        )
        self.assertEqual(result["run_path"], ".github/workflows/release.yml")
        self.assertEqual(result["caller"]["path"], ".github/workflows/release.yml")
        self.assertEqual(result["oidc_claims"]["job_workflow_ref"], f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@{CALLEE_SHA}")
        self.assertEqual(result["callee"]["job_workflow_sha"], CALLEE_SHA)
        self.assertNotIn(fixture["token"], json.dumps(result))
        self.assertEqual(result["proof_digest"], authority.digest_json({k: v for k, v in result.items() if k != "proof_digest"}))
        with self.assertRaisesRegex(authority.Problem, "unique job"):
            authority.prove_callee(fixture["reader"], TARGET_REPO, 3002, check_run_id=1001, jwks=JWKS, now=NOW)
        metadata_only = authority.prove_callee(fixture["reader"], TARGET_REPO, 3002, check_run_id=1002, now=NOW)
        self.assertIsNone(metadata_only["oidc_claims"])
        self.assertNotIn("callee", metadata_only)
        claims = publish_token_claims(now=NOW)
        claims["job_workflow_ref"] = f"{CENTRAL_REPO}/.github/workflows/reusable-release.yml@refs/heads/master"
        claims["job_workflow_sha"] = CALLEE_SHA
        with self.assertRaisesRegex(authority.Problem, "pinned to job_workflow_sha"):
            authority.prove_callee(
                fixture["reader"],
                TARGET_REPO,
                3002,
                check_run_id=1002,
                token=sign_jwt(claims),
                jwks=JWKS,
                now=NOW,
            )


class CiAuthorityReceiptTests(unittest.TestCase):
    def test_branch_and_publisher_may_have_independent_runner_environments(self):
        fixture = make_fixture(phase="promotion")
        repo = fixture["policy"]["repositories"][TARGET_REPO]
        repo["runner_environment"] = "github-hosted"
        fixture["world"].jobs[(3001, 1)][0]["labels"] = ["linux"]
        add_ci_authority(fixture)
        with self.assertRaisesRegex(authority.Problem, "runner_environment"):
            stage_receipts(fixture)
        fixture["branch_token"] = sign_jwt(branch_token_claims(now=NOW) | {"runner_environment": "github-hosted"})
        self.assertEqual(run_verify(fixture)["callee_evidence"][0]["runner_environment"], "self-hosted")
        receipts = stage_receipts(fixture)
        self.assertEqual(receipts[0]["runner_environment"], "github-hosted")
        result = run_verify(fixture, oidc_tokens=[fixture["token"]], ci_authority_receipts=receipts)
        self.assertEqual(result["callee_evidence"][0]["runner_environment"], "self-hosted")
        wrong = sign_jwt(publish_token_claims(now=NOW) | {"runner_environment": "github-hosted"})
        with self.assertRaisesRegex(authority.Problem, "runner_environment"):
            run_verify(fixture, oidc_tokens=[wrong], ci_authority_receipts=receipts)

    def test_publisher_hosting_class_is_required_in_protected_policy(self):
        for value in (None, "other"):
            with self.subTest(value=value):
                policy = policy_document()
                publisher = policy["repositories"][TARGET_REPO]["publisher"]
                if value is None:
                    del publisher["runner_environment"]
                else:
                    publisher["runner_environment"] = value
                with self.assertRaisesRegex(authority.Problem, "runner_environment"):
                    authority.validate_policy(policy)

    def test_stage_receipt_verifies_real_time_and_approval_uses_it_without_raw_jwt(self):
        fixture = make_fixture(phase="approval")
        add_ci_authority(fixture)
        receipts = stage_receipts(fixture)
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        self.assertEqual(receipt["kind"], authority.CI_AUTHORITY_RECEIPT_KIND)
        self.assertEqual(receipt["repository"], TARGET_REPO)
        self.assertEqual(receipt["repository_id"], TARGET_REPO_ID)
        self.assertEqual(receipt["ref"], "refs/heads/master")
        self.assertEqual(receipt["commit"], COMMIT)
        self.assertEqual(receipt["workflow_path"], ".github/workflows/ci.yml")
        self.assertEqual(receipt["workflow_blob_sha"], CI_BLOB)
        self.assertEqual(receipt["app_id"], 15368)
        self.assertEqual(receipt["check_run_id"], 1001)
        self.assertEqual(receipt["check_suite_id"], 2001)
        self.assertEqual(receipt["job_id"], 1001)
        self.assertEqual(receipt["run_id"], 3001)
        self.assertEqual(receipt["run_attempt"], 1)
        self.assertEqual(receipt["oidc_claims"]["ref"], "refs/heads/master")
        self.assertEqual(receipt["oidc_claims"]["ref_type"], "branch")
        serialized = json.dumps(receipts, sort_keys=True)
        self.assertNotIn(fixture["branch_token"], serialized)
        self.assertNotIn(fixture["token"], serialized)
        self.assertNotIn("eyJ", serialized)

        result = run_verify(
            fixture,
            phase="approval",
            oidc_tokens=[],
            ci_authority_receipts=receipts,
        )
        self.assertEqual(result["ci_authority_receipts"][0]["receipt_id"], receipt["receipt_id"])
        self.assertEqual(
            result["ci_authority_receipts"][0]["receipt_digest"], receipt["receipt_digest"]
        )
        self.assertEqual(
            result["pre_tag_ref_evidence"][0]["evidence_source"], "ci_authority_receipt"
        )
        self.assertEqual(result["pre_tag_ref_evidence"][0]["ref"], "refs/heads/master")
        self.assertNotIn(fixture["branch_token"], json.dumps(result, sort_keys=True))

    def test_early_staged_job_identity_survives_expired_branch_jwt_until_joined_run_succeeds(self):
        fixture = make_fixture(phase="promotion")
        add_ci_authority(fixture)
        world = fixture["world"]

        def set_branch_status(status: str, conclusion: str | None) -> None:
            for run in world.runs:
                if run["id"] == 3001:
                    run["status"] = status
                    run["conclusion"] = conclusion
            for suite in world.suites:
                if suite["id"] == 2001:
                    suite["status"] = status
                    suite["conclusion"] = conclusion
            for check in world.check_runs:
                if check["id"] == 1001:
                    check["status"] = status
                    check["conclusion"] = conclusion
            for job in world.jobs[(3001, 1)]:
                job["status"] = status
                job["conclusion"] = conclusion

        set_branch_status("in_progress", None)
        receipts = stage_receipts(fixture, now=NOW)
        self.assertEqual(receipts[0]["scope"], authority.CI_JOB_IDENTITY_SCOPE)
        self.assertEqual(receipts[0]["job_name"], "ci")
        self.assertEqual(
            receipts[0]["job_check_run_url"],
            "https://api.github.com/repos/example/contract/check-runs/1001",
        )
        self.assertEqual(receipts[0]["run_attempt"], 1)
        self.assertNotIn(fixture["branch_token"], json.dumps(receipts, sort_keys=True))

        later = datetime(2026, 12, 22, 12, 50, 0, tzinfo=timezone.utc)
        fresh_publish = sign_jwt(publish_token_claims(now=later))
        # A running or incomplete joined run/check is not approved.
        with self.assertRaisesRegex(authority.Problem, "not completed|not success"):
            run_verify(
                fixture,
                phase="promotion",
                oidc_tokens=[fresh_publish],
                ci_authority_receipts=receipts,
                now=later,
            )
        set_branch_status("completed", "success")
        # Once joined to the completed run, the raw branch JWT is expired and cannot be replayed.
        with self.assertRaisesRegex(authority.Problem, "expired"):
            run_verify(
                fixture,
                phase="promotion",
                oidc_tokens=[fixture["branch_token"], fresh_publish],
                ci_authority_receipts=[],
                now=later,
            )
        result = run_verify(
            fixture,
            phase="promotion",
            oidc_tokens=[fresh_publish],
            ci_authority_receipts=receipts,
            now=later,
        )
        self.assertEqual(result["pre_tag_checks"][0]["job_status"], "completed")
        self.assertEqual(result["pre_tag_checks"][0]["run"]["status"], "completed")
        self.assertEqual(
            result["pre_tag_ref_evidence"][0]["evidence_source"], "ci_authority_receipt"
        )
        self.assertEqual(result["callee_evidence"][0]["check_run_id"], 1002)

    def test_partial_staging_cannot_approve_missing_required_branch_job(self):
        fixture = make_fixture(phase="approval")
        add_ci_authority(fixture)
        policy = fixture["policy"]
        repo_policy = policy["repositories"][TARGET_REPO]
        second_check = copy.deepcopy(repo_policy["required_checks"][0])
        second_check["name"] = "ci2"
        repo_policy["required_checks"].append(second_check)
        fixture["approval"]["policy_digest"] = authority.digest_json(policy)
        approval_second_check = copy.deepcopy(fixture["approval"]["checks"][0])
        approval_second_check.update(
            {"name": "ci2", "check_run_id": 1005, "check_suite_id": 2001}
        )
        fixture["approval"]["checks"].append(approval_second_check)
        world = fixture["world"]
        world.protection["required_status_checks"]["checks"].append(
            {"context": "ci2", "app_id": 15368}
        )
        world.protection["required_status_checks"]["contexts"].append("ci2")
        world.check_runs.append(
            {
                "id": 1005,
                "name": "ci2",
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "check_suite": {"id": 2001},
                "app": {"id": 15368, "slug": "github-actions"},
            }
        )
        world.jobs[(3001, 1)].append(
            {
                "id": 1005,
                "run_id": 3001,
                "run_attempt": 1,
                "head_sha": COMMIT,
                "status": "completed",
                "conclusion": "success",
                "name": "ci2",
                "check_run_url": "https://api.github.com/repos/example/contract/check-runs/1005",
                "workflow_name": "ci",
            }
        )
        first = stage_receipts(fixture, tokens=[fixture["branch_token"]])
        self.assertEqual([receipt["check_name"] for receipt in first], ["ci"])
        with self.assertRaisesRegex(authority.Problem, "pre-tag check 'ci2'.*no verified branch-ref OIDC evidence"):
            run_verify(
                fixture, phase="approval", oidc_tokens=[], ci_authority_receipts=first
            )
        second_claims = branch_token_claims(now=NOW)
        second_claims["check_run_id"] = "1005"
        second_claims["jti"] = "jti-branch-2"
        second_token = sign_jwt(second_claims)
        receipts = stage_receipts(
            fixture, tokens=[fixture["branch_token"], second_token]
        )
        self.assertEqual(
            sorted(receipt["check_name"] for receipt in receipts), ["ci", "ci2"]
        )
        result = run_verify(
            fixture, phase="approval", oidc_tokens=[], ci_authority_receipts=receipts
        )
        self.assertEqual(len(result["ci_authority_receipts"]), 2)
        # Removing one receipt again fails closed, never partially approving.
        with self.assertRaisesRegex(authority.Problem, "no verified branch-ref OIDC evidence"):
            run_verify(
                fixture,
                phase="approval",
                oidc_tokens=[],
                ci_authority_receipts=[receipts[0]],
            )

    def test_receipt_staging_and_branch_hook_enforce_all_revocations_and_operator_issuance(self):
        for sha, message in (
            (COMMIT, "branch CI workflow commit OID is revoked"),
            (BUILD_SHA, "build workflow OID is revoked"),
            (CALLEE_SHA, "publisher callee workflow OID is revoked"),
        ):
            with self.subTest(stage_revocation=sha):
                fixture = make_fixture(phase="approval")
                fixture["policy"]["revocations"]["workflow_shas"] = [sha]
                add_ci_authority(fixture)
                with self.assertRaisesRegex(authority.Problem, message):
                    stage_receipts(fixture)

        for sha, message in (
            (BUILD_SHA, "build workflow OID is revoked"),
            (COMMIT, "branch CI workflow commit OID is revoked"),
            (CALLEE_SHA, "publisher callee workflow OID is revoked"),
        ):
            with self.subTest(hook_revocation=sha):
                fixture = make_fixture(phase="approval")
                add_ci_authority(fixture)
                receipts = stage_receipts(fixture)
                fixture["policy"]["revocations"]["workflow_shas"] = [sha]
                fixture["approval"]["policy_digest"] = authority.digest_json(
                    fixture["policy"]
                )
                with self.assertRaisesRegex(authority.Problem, message):
                    authority.verify_branch_ci_checks(
                        fixture["policy"],
                        TARGET_REPO,
                        COMMIT,
                        fixture["reader"],
                        ci_authority_receipts=receipts,
                        approval_value=fixture["approval"],
                        now=fixture["now"],
                    )

        fixture = make_fixture(phase="approval")
        add_ci_authority(fixture)
        receipts = stage_receipts(fixture)
        fixture["policy"]["repositories"][TARGET_REPO]["operators"][0]["not_before"] = (
            "2026-12-22T12:10:00Z"
        )
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "not active yet|operator designation"):
            authority.verify_branch_ci_checks(
                fixture["policy"],
                TARGET_REPO,
                COMMIT,
                fixture["reader"],
                ci_authority_receipts=receipts,
                approval_value=fixture["approval"],
                now=fixture["now"],
            )

    def test_later_resume_and_promotion_use_receipt_while_tokens_and_approval_stay_fresh(self):
        promotion_time = datetime(2026, 12, 22, 12, 50, 0, tzinfo=timezone.utc)
        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:45:00Z",
            approval_expires_at="2026-12-22T13:30:00Z",
            auth_issued_at="2026-12-22T11:55:00Z",
            auth_expires_at="2026-12-22T12:20:00Z",
        )
        add_ci_authority(fixture)
        receipts = stage_receipts(fixture)
        fresh_publish = sign_jwt(publish_token_claims(now=promotion_time))

        # The branch JWT is expired at the later decision and cannot be replayed.
        with self.assertRaisesRegex(authority.Problem, "expired"):
            run_verify(
                fixture,
                phase="promotion",
                oidc_tokens=[fixture["branch_token"], fresh_publish],
                ci_authority_receipts=[],
                now=promotion_time,
            )
        # A later fresh resume approval and promotion accept the durable receipt.
        result = run_verify(
            fixture,
            phase="approval",
            oidc_tokens=[],
            ci_authority_receipts=receipts,
            now=promotion_time,
        )
        self.assertTrue(result["resume"])
        result = run_verify(
            fixture,
            phase="promotion",
            oidc_tokens=[fresh_publish],
            ci_authority_receipts=receipts,
            now=promotion_time,
        )
        self.assertEqual(result["pre_tag_ref_evidence"][0]["evidence_source"], "ci_authority_receipt")
        self.assertEqual(result["callee_evidence"][0]["check_run_id"], 1002)
        self.assertEqual(len(result["callee_evidence"]), 1)

        # The publication token is still required fresh and is never replaced by the branch receipt.
        with self.assertRaisesRegex(authority.Problem, "no unique verified OIDC callee evidence"):
            run_verify(
                fixture,
                phase="promotion",
                oidc_tokens=[],
                ci_authority_receipts=receipts,
                now=promotion_time,
            )
        stale_publish = sign_jwt(publish_token_claims(now=datetime(2026, 12, 22, 12, 20, 0, tzinfo=timezone.utc)))
        with self.assertRaisesRegex(authority.Problem, "expired"):
            run_verify(
                fixture,
                phase="promotion",
                oidc_tokens=[stale_publish],
                ci_authority_receipts=receipts,
                now=promotion_time,
            )
        # The approval itself remains independently subject to its expiry window.
        later = datetime(2026, 12, 22, 13, 35, 0, tzinfo=timezone.utc)
        late_publish = sign_jwt(publish_token_claims(now=later))
        with self.assertRaisesRegex(authority.Problem, "approval has expired"):
            run_verify(
                fixture,
                phase="promotion",
                oidc_tokens=[late_publish],
                ci_authority_receipts=receipts,
                now=later,
            )

    def test_receipt_revalidates_remote_policy_retraction_and_signature(self):
        fixture = make_fixture(phase="approval")
        add_ci_authority(fixture)
        receipts = stage_receipts(fixture)

        tampered = copy.deepcopy(receipts[0])
        tampered["signature"]["value"] = base64.b64encode(b"\0" * 64).decode("ascii")
        with self.assertRaisesRegex(authority.Problem, "signature is invalid"):
            run_verify(
                fixture, phase="approval", oidc_tokens=[], ci_authority_receipts=[tampered]
            )
        tampered_digest = copy.deepcopy(receipts[0])
        tampered_digest["receipt_digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(authority.Problem, "receipt_digest does not match"):
            run_verify(
                fixture, phase="approval", oidc_tokens=[], ci_authority_receipts=[tampered_digest]
            )
        unsigned = {key: value for key, value in receipts[0].items() if key != "signature"}
        with self.assertRaisesRegex(authority.Problem, "missing signature"):
            run_verify(
                fixture, phase="approval", oidc_tokens=[], ci_authority_receipts=[unsigned]
            )

        with self.assertRaisesRegex(authority.Problem, "does not match the trusted authority"):
            stage_receipts(fixture, signing_key=Ed25519PrivateKey.generate())
        with self.assertRaisesRegex(authority.Problem, "does not trust CI authority"):
            authority.stage_ci_authority_receipts(
                fixture["policy"],
                TARGET_REPO,
                COMMIT,
                fixture["reader"],
                oidc_tokens=[fixture["branch_token"]],
                signing_key=CI_AUTHORITY_PRIVATE,
                authority_id="other-authority",
                jwks=fixture["jwks"],
                now=NOW,
            )

        # A later policy revision changes the current policy digest; an old receipt is stale.
        stale_policy = make_fixture(phase="approval")
        add_ci_authority(stale_policy)
        stale_receipts = stage_receipts(stale_policy)
        stale_policy["policy"]["revision"] = "test-rev-2"
        stale_policy["approval"]["policy_digest"] = authority.digest_json(stale_policy["policy"])
        with self.assertRaisesRegex(authority.Problem, "policy_digest does not match the current policy"):
            run_verify(
                stale_policy,
                phase="approval",
                oidc_tokens=[],
                ci_authority_receipts=stale_receipts,
            )

        # Signed retraction flag and policy revocation both stop receipt use.
        retracted = copy.deepcopy(receipts[0])
        retracted["retracted"] = True
        with self.assertRaisesRegex(authority.Problem, "retracted"):
            run_verify(
                fixture, phase="approval", oidc_tokens=[], ci_authority_receipts=[retracted]
            )
        revoked_policy = make_fixture(phase="approval")
        add_ci_authority(revoked_policy)
        revoked_receipts = stage_receipts(revoked_policy)
        revoked_policy["policy"]["revocations"]["ci_receipt_digests"] = [
            revoked_receipts[0]["receipt_digest"]
        ]
        revoked_policy["approval"]["policy_digest"] = authority.digest_json(revoked_policy["policy"])
        with self.assertRaisesRegex(authority.Problem, "retracted by the current policy"):
            run_verify(
                revoked_policy,
                phase="approval",
                oidc_tokens=[],
                ci_authority_receipts=revoked_receipts,
            )
        revoked_id_policy = make_fixture(phase="approval")
        add_ci_authority(revoked_id_policy)
        revoked_id_receipts = stage_receipts(revoked_id_policy)
        revoked_id_policy["policy"]["revocations"]["ci_receipt_ids"] = [
            revoked_id_receipts[0]["receipt_id"]
        ]
        revoked_id_policy["approval"]["policy_digest"] = authority.digest_json(
            revoked_id_policy["policy"]
        )
        with self.assertRaisesRegex(authority.Problem, "retracted by the current policy"):
            run_verify(
                revoked_id_policy,
                phase="approval",
                oidc_tokens=[],
                ci_authority_receipts=revoked_id_receipts,
            )

        # A revoked authority key stops receipt use even when the receipt is re-signed for the new policy.
        authority_revoked = make_fixture(phase="approval")
        add_ci_authority(authority_revoked)
        authority_receipts = stage_receipts(authority_revoked)
        authority_revoked["policy"]["revocations"]["ci_authority_ids"] = [CI_AUTHORITY_ID]
        authority_revoked["approval"]["policy_digest"] = authority.digest_json(
            authority_revoked["policy"]
        )
        reauthorized = copy.deepcopy(authority_receipts[0])
        reauthorized["policy_digest"] = authority.digest_json(authority_revoked["policy"])
        reauthorized = re_sign_receipt(reauthorized)
        with self.assertRaisesRegex(authority.Problem, "revoked by policy"):
            run_verify(
                authority_revoked,
                phase="approval",
                oidc_tokens=[],
                ci_authority_receipts=[reauthorized],
            )

        # Authority expiry is checked afresh at every use.
        expiring = make_fixture(phase="approval")
        add_ci_authority(expiring, expires_at="2026-12-22T12:35:00Z")
        expiring_receipts = stage_receipts(expiring)
        with self.assertRaisesRegex(authority.Problem, "has expired"):
            run_verify(
                expiring,
                phase="approval",
                oidc_tokens=[],
                ci_authority_receipts=expiring_receipts,
                now=datetime(2026, 12, 22, 12, 50, 0, tzinfo=timezone.utc),
            )

        # A changed remote job is revalidated from GitHub, not trusted from the receipt.
        remote = make_fixture(phase="approval")
        add_ci_authority(remote)
        remote_receipts = stage_receipts(remote)
        remote["world"].jobs[(3001, 1)][0]["conclusion"] = "failure"
        with self.assertRaisesRegex(authority.Problem, "not a successful completed job"):
            run_verify(
                remote, phase="approval", oidc_tokens=[], ci_authority_receipts=remote_receipts
            )

        # A properly re-signed receipt for a different check run is rejected against current remote state.
        rebound = copy.deepcopy(receipts[0])
        rebound["check_run_id"] = 9999
        rebound["oidc_claims"]["check_run_id"] = 9999
        rebound = re_sign_receipt(rebound)
        with self.assertRaisesRegex(authority.Problem, "does not match the current remote run|does not match a unique"):
            run_verify(
                fixture, phase="approval", oidc_tokens=[], ci_authority_receipts=[rebound]
            )

        # Raw branch token and signed receipt for the same check cannot both be supplied.
        duplicate = make_fixture()
        add_ci_authority(duplicate)
        duplicate_receipts = stage_receipts(duplicate)
        with self.assertRaisesRegex(authority.Problem, "both OIDC token and CI authority receipt"):
            run_verify(
                duplicate,
                phase="promotion",
                oidc_tokens=[duplicate["branch_token"], duplicate["token"]],
                ci_authority_receipts=duplicate_receipts,
            )

    def test_stage_cli_verifies_without_retaining_token_and_verify_accepts_receipt_file(self):
        fixture = make_fixture(phase="approval")
        add_ci_authority(fixture)
        class JwksTransport(authority.Transport):
            def get(self, url, headers):
                if url != authority.OIDC_JWKS_URI:
                    return authority.RawResponse(404, {}, b"{}")
                return authority.RawResponse(200, {}, json.dumps(JWKS).encode("utf-8"))

        import contextlib
        import io

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = {}
            for name in ("policy", "approval", "bundle", "attestation", "receipts", "token", "branch_token"):
                paths[name] = root / f"{name}.json"
            paths["policy"].write_text(json.dumps(fixture["policy"]), encoding="utf-8")
            paths["approval"].write_text(json.dumps(fixture["approval"]), encoding="utf-8")
            paths["bundle"].write_text(json.dumps(fixture["bundle"]), encoding="utf-8")
            paths["attestation"].write_text(json.dumps(fixture["attestation"]), encoding="utf-8")
            paths["receipts"].write_text(json.dumps(fixture["receipts"]), encoding="utf-8")
            paths["branch_token"].write_text(fixture["branch_token"], encoding="utf-8")
            private_raw = CI_AUTHORITY_PRIVATE.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            key_path = root / "ci-authority.key"
            key_path.write_text(base64.b64encode(private_raw).decode("ascii"), encoding="utf-8")
            receipt_path = root / "ci-receipts.json"

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = authority.main(
                    [
                        "stage-ci-receipt",
                        "--policy", str(paths["policy"]),
                        "--repository", TARGET_REPO,
                        "--commit", COMMIT,
                        "--authority-id", CI_AUTHORITY_ID,
                        "--signing-key-file", str(key_path),
                        "--oidc-token-file", str(paths["branch_token"]),
                        "--out", str(receipt_path),
                    ],
                    api_transport=fixture["reader"].transport,
                    oidc_transport=JwksTransport(),
                    clock=lambda: NOW,
                )
            self.assertEqual(code, 0)
            rendered = output.getvalue()
            self.assertIn(authority.CI_AUTHORITY_RECEIPT_BUNDLE_KIND, rendered)
            self.assertNotIn(fixture["branch_token"], rendered)
            written = receipt_path.read_text(encoding="utf-8")
            self.assertNotIn(fixture["branch_token"], written)
            self.assertNotIn("eyJ", written)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = authority.main(
                    [
                        "verify",
                        "--policy", str(paths["policy"]),
                        "--approval", str(paths["approval"]),
                        "--seal", str(paths["bundle"]),
                        "--attestation", str(paths["attestation"]),
                        "--receipts", str(paths["receipts"]),
                        "--ci-receipt-file", str(receipt_path),
                        "--phase", "approval",
                    ],
                    api_transport=fixture["reader"].transport,
                    oidc_transport=JwksTransport(),
                    clock=lambda: NOW,
                )
            self.assertEqual(code, 0)
            rendered = output.getvalue()
            self.assertIn('"evidence_source": "ci_authority_receipt"', rendered)
            self.assertNotIn(fixture["branch_token"], rendered)


class TagAndMasterTests(unittest.TestCase):
    def test_annotated_tag_embedded_name_peeled_commit_and_tagger_must_match(self):
        fixtures = []
        fixture = make_fixture()
        fixture["world"].tag_ref["object"]["type"] = "commit"
        fixtures.append((fixture, "lightweight"))
        fixture = make_fixture()
        fixture["world"].tag_object["tag"] = "beta-v0.0.8"
        fixtures.append((fixture, "embeds name"))
        fixture = make_fixture()
        fixture["world"].tag_object["object"]["sha"] = "d" * 40
        fixtures.append((fixture, "peels to"))
        fixture = make_fixture()
        fixture["world"].tag_object["tagger"]["email"] = "bob@example.invalid"
        fixtures.append((fixture, "tagger email"))
        fixture = make_fixture()
        fixture["world"].tag_object["tagger"]["name"] = "Bob"
        fixtures.append((fixture, "tagger name"))
        fixture = make_fixture()
        fixture["world"].tag_object["tagger"]["date"] = "2026-12-22T12:04:00Z"
        fixtures.append((fixture, "outside the approval validity window"))
        fixture = make_fixture()
        fixture["world"].tag_object["tagger"]["date"] = "2026-12-22T13:01:00Z"
        fixtures.append((fixture, "outside the approval validity window"))
        fixture = make_fixture()
        fixture["world"].tag_object["tagger"]["date"] = "2026-12-22T13:00:00Z"
        fixtures.append((fixture, "outside the approval validity window"))
        fixture = make_fixture()
        fixture["world"].tag_object["sha"] = "e" * 40
        fixtures.append((fixture, "sha does not match"))
        for fixture, message in fixtures:
            with self.subTest(message=message):
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)

    def test_tag_expiry_boundary_is_exclusive_for_new_and_resume(self):
        fixture = make_fixture(phase="promotion")
        fixture["world"].tag_object["tagger"]["date"] = "2026-12-22T13:00:00Z"
        with self.assertRaisesRegex(authority.Problem, "outside the approval validity window"):
            run_verify(fixture)
        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
            auth_issued_at="2026-12-22T11:55:00Z",
            auth_expires_at="2026-12-22T12:20:00Z",
        )
        fixture["world"].tag_object["tagger"]["date"] = "2026-12-22T12:20:00Z"
        with self.assertRaisesRegex(authority.Problem, "outside the approval validity window"):
            run_verify(fixture)

    def test_tag_allocation_rejects_existing_missing_malformed_skipped_and_duplicate_tags(self):
        fixture = make_fixture(phase="approval")
        fixture["world"].set_tag()
        with self.assertRaisesRegex(authority.Problem, "already exists"):
            run_verify(fixture, phase="approval")
        fixture = make_fixture(phase="promotion")
        fixture["world"].tag_ref = None
        fixture["world"].tags = [f"beta-v0.0.{patch}" for patch in range(9)]
        with self.assertRaisesRegex(authority.Problem, "does not exist"):
            run_verify(fixture)
        # A resume approval binds an existing annotated tag and object OID through the original authorization.
        fixture = make_fixture(phase="approval", resume=True)
        result = run_verify(fixture, phase="approval")
        self.assertTrue(result["resume"])
        fixture["approval"]["tag_object_sha"] = "e" * 40
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "tag_object_sha|OID changed"):
            run_verify(fixture, phase="approval")

        for tags, message in [
            (["beta-v0.0.00"], "leading zero"),
            (["beta-v0.0.7"], "skips patch"),
            (["beta-v0.0.8"], "skip an earlier patch|expected patch"),
            (["beta-v0.0.9"], "skips patch|expected patch|already exists"),
        ]:
            fixture = make_fixture(phase="approval")
            fixture["world"].tags = tags
            fixture["world"].tag_ref = None
            with self.subTest(tags=tags):
                with self.assertRaises(authority.Problem):
                    run_verify(fixture, phase="approval")

    def test_master_must_be_approved_tip_at_approval_and_ancestor_at_promotion(self):
        fixture = make_fixture(phase="approval")
        fixture["world"].master_sha = "d" * 40
        with self.assertRaisesRegex(authority.Problem, "default branch tip"):
            run_verify(fixture, phase="approval")
        fixture = make_fixture(phase="promotion")
        fixture["world"].master_sha = "d" * 40
        run_verify(fixture)
        fixture["world"].compare_response = {
            "status": "diverged",
            "base_commit": {"sha": COMMIT},
            "merge_base_commit": {"sha": COMMIT},
        }
        with self.assertRaisesRegex(authority.Problem, "not an ancestor"):
            run_verify(fixture)
        fixture = make_fixture(phase="promotion")
        fixture["world"].master_sha = "d" * 40
        fixture["world"].compare_response = {
            "status": "ahead",
            "base_commit": {"sha": COMMIT},
            "merge_base_commit": {"sha": "e" * 40},
        }
        with self.assertRaisesRegex(authority.Problem, "merge base"):
            run_verify(fixture)


class ApprovalRecordTests(unittest.TestCase):
    def test_approval_and_operator_expiry_fail_closed(self):
        cases = [
            ("expired approval", lambda f: f["approval"].update({"expires_at": "2026-12-22T12:29:00Z"}), "expired"),
            ("future issue", lambda f: f["approval"].update({"issued_at": "2026-12-22T12:31:00Z"}), "future"),
            ("ttl too long", lambda f: f["approval"].update({"expires_at": "2026-12-22T13:06:00Z", "issued_at": "2026-12-22T12:05:00Z"}), "lifetime"),
            ("age too old", lambda f: (f["approval"].update({"issued_at": "2026-12-22T11:00:00Z", "expires_at": "2026-12-22T13:00:00Z"}), f["attestation"].update({"issued_at": "2026-12-22T10:59:00Z"})), "older than the policy maximum|lifetime"),
            ("expired operator", lambda f: f["policy"]["repositories"][TARGET_REPO]["operators"][0].update({"expires_at": "2026-12-22T12:00:00Z"}), "expired"),
            ("operator not yet active", lambda f: f["policy"]["repositories"][TARGET_REPO]["operators"][0].update({"not_before": "2026-12-22T13:00:00Z"}), "not active yet"),
            ("revoked operator", lambda f: f["policy"]["revocations"].update({"operators": ["alice"]}), "revoked"),
            ("revoked operator id", lambda f: f["policy"]["revocations"].update({"operator_ids": [42]}), "revoked"),
            ("unknown operator", lambda f: f["approval"]["operator"].update({"login": "bob", "id": 99}), "not a current operator"),
        ]
        for label, mutate, message in cases:
            with self.subTest(label=label):
                fixture = make_fixture()
                mutate(fixture)
                if label in ("expired operator", "operator not yet active", "revoked operator", "revoked operator id"):
                    fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)

    def test_approval_operator_must_be_designated_at_issuance_and_decision_including_resume(self):
        # A new approval issued before the operator designation starts is refused even at a later decision time.
        for phase in ("approval", "promotion"):
            with self.subTest(phase=phase):
                fixture = make_fixture(phase=phase)
                fixture["policy"]["repositories"][TARGET_REPO]["operators"][0]["not_before"] = (
                    "2026-12-22T12:10:00Z"
                )
                fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
                with self.assertRaisesRegex(
                    authority.Problem, "not active yet|operator designation"
                ):
                    run_verify(
                        fixture,
                        phase=phase,
                        oidc_tokens=(
                            [fixture["branch_token"], fixture["token"]]
                            if phase == "promotion"
                            else [fixture["branch_token"]]
                        ),
                    )
        # Once the designation window covers the issuance and the decision, the same approval passes.
        fixture = make_fixture(phase="approval")
        fixture["policy"]["repositories"][TARGET_REPO]["operators"][0]["not_before"] = (
            "2026-12-22T12:00:00Z"
        )
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        run_verify(fixture, phase="approval", oidc_tokens=[fixture["branch_token"]])

        # A fresh resume approval uses a new operator and is checked at its own issuance and decision.
        fixture = make_fixture(
            phase="approval",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        fixture["policy"]["repositories"][TARGET_REPO]["operators"].append(
            {
                "login": "bob",
                "id": 99,
                "role": "delegate",
                "git_names": ["Bob Delegate"],
                "git_emails": ["bob@example.invalid"],
                "not_before": "2026-12-22T12:30:00Z",
            }
        )
        fixture["approval"]["operator"] = {"login": "bob", "id": 99}
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        fixture["world"].check_runs = [
            run for run in fixture["world"].check_runs if run["id"] == 1001
        ]
        fixture["world"].suites = [
            suite for suite in fixture["world"].suites if suite["id"] == 2001
        ]
        fixture["world"].runs = [run for run in fixture["world"].runs if run["id"] == 3001]
        fixture["world"].jobs = {(3001, 1): fixture["world"].jobs[(3001, 1)]}
        with self.assertRaisesRegex(authority.Problem, "not active yet|operator designation"):
            run_verify(fixture, phase="approval", oidc_tokens=[fixture["branch_token"]])

        # The historic immutable original approval keeps its own issuance window; a fresh resume operator may be
        # current while the original operator designation has expired after the tag was created.
        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        fixture["policy"]["repositories"][TARGET_REPO]["operators"][0]["expires_at"] = (
            "2026-12-22T12:15:00Z"
        )
        fixture["policy"]["repositories"][TARGET_REPO]["operators"].append(
            {
                "login": "bob",
                "id": 99,
                "role": "delegate",
                "git_names": ["Bob Delegate"],
                "git_emails": ["bob@example.invalid"],
            }
        )
        fixture["approval"]["operator"] = {"login": "bob", "id": 99}
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        result = run_verify(fixture)
        self.assertEqual(result["operator"]["login"], "bob")
        self.assertEqual(result["tag_authorization"]["operator"]["login"], "alice")

    def test_approval_profile_policy_and_revocation_bindings_fail(self):
        fixture = make_fixture()
        fixture["approval"]["profile"] = "plugin"
        with self.assertRaisesRegex(authority.Problem, "authoritative inventory"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["approval"]["policy_digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(authority.Problem, "policy_digest"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["policy"]["revocations"]["workflow_shas"] = [CALLEE_SHA]
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "revoked"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["policy"]["revocations"]["repositories"] = [TARGET_REPO]
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "revoked"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["policy"]["revocations"]["workflow_shas"] = [BUILD_SHA]
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "build workflow OID is revoked"):
            run_verify(fixture)
        for phase in ("approval", "promotion"):
            with self.subTest(branch_revocation_phase=phase):
                fixture = make_fixture(phase=phase)
                fixture["policy"]["revocations"]["workflow_shas"] = [COMMIT]
                fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
                with self.assertRaisesRegex(
                    authority.Problem, "branch CI workflow commit OID is revoked"
                ):
                    run_verify(
                        fixture,
                        phase=phase,
                        oidc_tokens=(
                            [fixture["branch_token"], fixture["token"]]
                            if phase == "promotion"
                            else [fixture["branch_token"]]
                        ),
                    )
        fixture = make_fixture()
        fixture["approval"]["master_commit"] = "d" * 40
        with self.assertRaisesRegex(authority.Problem, "master_commit"):
            run_verify(fixture)

    def test_contract_records_stay_closed(self):
        fixture = make_fixture()
        cases = [
            ("approval extra", "approval", lambda doc: doc.update({"extra": True}), "unknown fields"),
            ("approval schema", "approval", lambda doc: doc.update({"schema": 2}), "schema"),
            ("seal extra", "bundle", lambda doc: doc.update({"extra": True}), "seal:"),
            ("attestation extra", "attestation", lambda doc: doc.update({"extra": True}), "unknown fields"),
            ("policy extra", "policy", lambda doc: doc.update({"extra": True}), "unknown fields"),
            ("policy schema", "policy", lambda doc: doc.update({"schema": 1}), "schema"),
            ("oidc issuer", "policy", lambda doc: doc["oidc"].update({"issuer": "https://evil.example"}), "issuer"),
            ("policy repo missing inventory", "policy", lambda doc: doc["inventory"].update({"repositories": [entry for entry in doc["inventory"]["repositories"] if entry["repository"] != TARGET_REPO]}), "inventory"),
            ("non releasing repo", "policy", lambda doc: doc["repositories"].update({"example/docs": copy.deepcopy(doc["repositories"][TARGET_REPO])}), "not a releasing repository|no entry"),
        ]
        for label, key, mutate, message in cases:
            with self.subTest(label=label):
                fixture = make_fixture()
                mutate(fixture[key])
                if label.startswith("policy"):
                    try:
                        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
                    except authority.Problem:
                        pass
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)

    def test_policy_check_and_operator_configuration_fails_closed(self):
        mutations = [
            ("untrusted issuer", lambda p: p["repositories"][TARGET_REPO]["required_checks"][0].update({"app_slug": "other"}), "untrusted issuer"),
            ("missing inventory check", lambda p: p["repositories"][TARGET_REPO]["required_checks"].pop(0), "missing inventory|branch ci"),
            ("wrong check issuer", lambda p: p["repositories"][TARGET_REPO]["required_checks"][0].update({"app_slug": "other"}), "untrusted issuer"),
            ("no ci check", lambda p: p["repositories"][TARGET_REPO]["required_checks"][0].update({"name": "other"}), "missing inventory|ci check"),
            ("no publisher check", lambda p: p["repositories"][TARGET_REPO]["required_checks"].pop(1), "reusable tag check"),
            ("duplicate operator", lambda p: p["repositories"][TARGET_REPO]["operators"].append(copy.deepcopy(p["repositories"][TARGET_REPO]["operators"][0])), "repeats"),
            ("no owner", lambda p: p["repositories"][TARGET_REPO]["operators"][0].update({"role": "delegate"}), "owner"),
            ("bad signing", lambda p: p["repositories"][TARGET_REPO]["signing"].update({"trusted_key_ids": ["k"]}), "unknown fields"),
            ("bad branch", lambda p: p["repositories"][TARGET_REPO]["required_checks"][0].update({"branch": "main"}), "approved default branch"),
            ("bad tag bool", lambda p: p["repositories"][TARGET_REPO]["required_checks"][1].update({"tag": False}), "tag must be true"),
        ]
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                policy = policy_document()
                mutate(policy)
                with self.assertRaisesRegex(authority.Problem, message):
                    authority.validate_policy(policy)


class SealAttestationReceiptTests(unittest.TestCase):
    def test_seal_must_be_shared_valid_bundle_bound_to_candidate_and_build(self):
        fixture = make_fixture()
        fixture["bundle"]["repository"] = "example/other"
        with self.assertRaises(authority.Problem):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["bundle"]["bundle_digest"] = "0" * 64
        with self.assertRaisesRegex(authority.Problem, "bundle_digest|bundle"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["bundle"]["workflow"]["commit"] = "d" * 40
        fixture["bundle"]["bundle_digest"] = protocol.bundle_digest(fixture["bundle"]["files"])
        fixture["approval"]["bundle_digest"] = fixture["bundle"]["bundle_digest"]
        fixture["approval"]["seal_record_digest"] = authority.digest_json(fixture["bundle"])
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        fixture["attestation"]["members"][0]["bundle_digest"] = fixture["bundle"]["bundle_digest"]
        fixture["attestation"]["attestation_digest"] = authority.digest_json(
            {k: v for k, v in fixture["attestation"].items() if k != "attestation_digest"}
        )
        fixture["approval"]["family_attestation_digest"] = fixture["attestation"]["attestation_digest"]
        with self.assertRaisesRegex(authority.Problem, "build workflow"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["approval"]["bundle_digest"] = "f" * 64
        with self.assertRaisesRegex(authority.Problem, "bundle_digest"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["approval"]["release_manifest_sha256"] = "f" * 64
        with self.assertRaisesRegex(authority.Problem, "release_manifest_sha256"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["approval"]["seal_record_digest"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(authority.Problem, "seal_record_digest"):
            run_verify(fixture)

    def test_signing_exception_obeys_policy_and_shared_expiry(self):
        base_bundle = copy.deepcopy(POS_BY_ID["bundle/signed-valid"]["document"])
        muted = copy.deepcopy(base_bundle)
        muted["repository"] = TARGET_REPO
        muted["tag"] = TAG
        muted["version"] = VERSION
        muted["commit"] = COMMIT
        muted["profile"] = "contract"
        muted["workflow"] = {
            "repository": CENTRAL_REPO,
            "path": BUILD_PATH,
            "commit": BUILD_SHA,
        }
        muted["files"] = [entry for entry in muted["files"] if entry["name"] != "SHA256SUMS.minisig"]
        muted["signing"] = {
            "disposition": "exception",
            "signature": None,
            "exception": {
                "id": "exception-1",
                "owner": "alice",
                "reason": "Owner-approved bounded exception.",
                "expires": "2026-12-23",
            },
        }
        muted["bundle_digest"] = protocol.bundle_digest(muted["files"])
        protocol.validate_bundle(muted, as_of="2026-12-22")
        fixture = make_fixture(allow_exception=True)
        fixture["bundle"] = copy.deepcopy(muted)
        fixture["approval"]["bundle_digest"] = muted["bundle_digest"]
        fixture["approval"]["seal_record_digest"] = authority.digest_json(fixture["bundle"])
        fixture["attestation"]["members"][0]["bundle_digest"] = muted["bundle_digest"]
        fixture["attestation"]["attestation_digest"] = authority.digest_json(
            {k: v for k, v in fixture["attestation"].items() if k != "attestation_digest"}
        )
        fixture["approval"]["family_attestation_digest"] = fixture["attestation"]["attestation_digest"]
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        result = run_verify(fixture)
        self.assertEqual(result["seal"]["signing_disposition"], "exception")
        fixture["policy"]["repositories"][TARGET_REPO]["signing"]["allow_exception"] = False
        custom = target_bundle()
        fixture["bundle"] = custom
        fixture["approval"]["bundle_digest"] = custom["bundle_digest"]
        fixture["approval"]["seal_record_digest"] = authority.digest_json(custom)
        fixture["attestation"]["members"][0]["bundle_digest"] = custom["bundle_digest"]
        fixture["attestation"]["attestation_digest"] = authority.digest_json(
            {k: v for k, v in fixture["attestation"].items() if k != "attestation_digest"}
        )
        fixture["approval"]["family_attestation_digest"] = fixture["attestation"]["attestation_digest"]
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        result = run_verify(fixture)
        self.assertEqual(result["seal"]["signing_disposition"], "signed")
        # An expired shared exception fails in the shared validator even when policy allows exceptions.
        fixture = make_fixture()
        fixture["bundle"] = copy.deepcopy(muted)
        fixture["bundle"]["signing"]["exception"]["expires"] = "2026-12-21"
        fixture["approval"]["bundle_digest"] = fixture["bundle"]["bundle_digest"]
        fixture["attestation"]["members"][0]["bundle_digest"] = fixture["bundle"]["bundle_digest"]
        fixture["attestation"]["attestation_digest"] = authority.digest_json(
            {k: v for k, v in fixture["attestation"].items() if k != "attestation_digest"}
        )
        fixture["approval"]["family_attestation_digest"] = fixture["attestation"]["attestation_digest"]
        with self.assertRaisesRegex(authority.Problem, "expired"):
            run_verify(fixture)

    def test_family_attestation_must_be_current_complete_and_bound(self):
        case_mutations = [
            ("failed", lambda a: a.update({"result": "failed"}), "passed"),
            ("retracted", lambda a: a.update({"retracted": True}), "retracted"),
            ("expired", lambda a: a.update({"expires_at": "2026-12-22T12:29:00Z"}), "expired"),
            ("future", lambda a: a.update({"issued_at": "2026-12-22T12:31:00Z"}), "future"),
            ("after approval", lambda a: a.update({"issued_at": "2026-12-22T12:06:00Z"}), "issued after"),
            ("missing target", lambda a: a["members"].pop(), "does not cover|fewer than 1"),
            ("wrong digest", lambda a: a["members"][0].update({"bundle_digest": "0" * 64}), "target member"),
            ("wrong manifest", lambda a: a["members"][0].update({"release_manifest_sha256": "0" * 64}), "target member"),
            ("wrong commit", lambda a: a["members"][0].update({"commit": "d" * 40}), "target member"),
            ("duplicate member", lambda a: a["members"].append(copy.deepcopy(a["members"][0])), "repeats"),
            ("bad digest", lambda a: a.update({"attestation_digest": "sha256:" + "0" * 64}), "attestation_digest"),
        ]
        for label, mutate, message in case_mutations:
            with self.subTest(label=label):
                fixture = make_fixture()
                mutate(fixture["attestation"])
                if label in ("failed", "retracted", "expired", "future", "after approval", "wrong digest", "wrong manifest", "wrong commit"):
                    fixture["attestation"]["attestation_digest"] = authority.digest_json(
                        {k: v for k, v in fixture["attestation"].items() if k != "attestation_digest"}
                    )
                    fixture["approval"]["family_attestation_digest"] = fixture["attestation"]["attestation_digest"]
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)
        fixture = make_fixture()
        fixture["approval"]["family_attestation_digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(authority.Problem, "does not match the family attestation"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["policy"]["repositories"][TARGET_REPO]["required_family_members"] = ["example/other"]
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        with self.assertRaisesRegex(authority.Problem, "required member"):
            run_verify(fixture)

    def test_family_attestation_matches_overlapping_dependency_and_receipt(self):
        for field, value in [
            ("commit", "d" * 40),
            ("profile", "contract"),
            ("bundle_digest", "0" * 64),
            ("release_manifest_sha256", "0" * 64),
        ]:
            with self.subTest(field=field):
                fixture = make_fixture()
                fixture["attestation"]["members"][1][field] = value
                refresh_attestation(fixture)
                with self.assertRaisesRegex(authority.Problem, "immutable dependency and receipt"):
                    run_verify(fixture)
        fixture = make_fixture()
        fixture["attestation"]["members"][1]["tag"] = "beta-v0.0.8"
        fixture["attestation"]["members"][1]["version"] = "0.0.8-beta"
        refresh_attestation(fixture)
        with self.assertRaisesRegex(authority.Problem, "immutable dependency and receipt"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["attestation"]["members"].pop(1)
        refresh_attestation(fixture)
        with self.assertRaisesRegex(authority.Problem, "does not cover dependency"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["receipts"][0]["profile"] = "contract"
        fixture["approval"]["receipt_digests"] = [
            {"repository": DEPENDENCY_REPO, "receipt_digest": authority.digest_json(fixture["receipts"][0])}
        ]
        with self.assertRaisesRegex(authority.Problem, "immutable dependency and receipt"):
            run_verify(fixture)

    def test_upstream_receipts_must_be_fresh_verified_unretracted_and_matching(self):
        cases = [
            ("missing receipt", lambda f: f.update({"receipts": []}), "missing publication receipt"),
            ("quarantined", lambda f: f["receipts"][0].update({"state": "quarantined"}), "pin-eligible|quarantined|not verified"),
            ("retracted", lambda f: f["receipts"][0].update({"state": "retracted"}), "pin-eligible|retracted|not verified"),
            ("wrong commit", lambda f: f["receipts"][0].update({"commit": "d" * 40}), "mismatched|commit"),
            ("wrong manifest", lambda f: f["receipts"][0].update({"manifest_sha256": "0" * 64}), "mismatched|manifest"),
            ("wrong asset digest", lambda f: f["receipts"][0]["assets"][0].update({"sha256": "0" * 64}), "bundle_digest|mismatched assets|assets"),
            ("extra asset", lambda f: f["receipts"][0]["assets"].append({"name": "extra.txt", "id": 99, "bytes": 1, "sha256": "0" * 64}), "bundle_digest|mismatched|assets"),
            (
                "stale",
                lambda f: (
                    f["receipts"][0].update({"verified_at": "2026-12-22T11:00:00Z"}),
                    f["approval"].update(
                        {"receipt_digests": [{"repository": DEPENDENCY_REPO, "receipt_digest": authority.digest_json(f["receipts"][0])}]}
                    ),
                ),
                "stale",
            ),
            (
                "future",
                lambda f: (
                    f["receipts"][0].update({"verified_at": "2026-12-22T12:40:00Z"}),
                    f["approval"].update(
                        {"receipt_digests": [{"repository": DEPENDENCY_REPO, "receipt_digest": authority.digest_json(f["receipts"][0])}]}
                    ),
                ),
                "future",
            ),
            (
                "after approval",
                lambda f: (
                    f["receipts"][0].update({"verified_at": "2026-12-22T12:06:00Z"}),
                    f["approval"].update(
                        {"receipt_digests": [{"repository": DEPENDENCY_REPO, "receipt_digest": authority.digest_json(f["receipts"][0])}]}
                    ),
                ),
                "after the approval",
            ),
            ("digest binding", lambda f: f["approval"].update({"receipt_digests": [{"repository": DEPENDENCY_REPO, "receipt_digest": "sha256:" + "0" * 64}]}), "digest"),
            ("extra dependency receipt", lambda f: f["receipts"].append(copy.deepcopy(f["receipts"][0])), "duplicate receipt"),
        ]
        for label, mutate, message in cases:
            with self.subTest(label=label):
                fixture = make_fixture()
                mutate(fixture)
                with self.assertRaisesRegex(authority.Problem, message):
                    run_verify(fixture)
        fixture = make_fixture()
        fixture["approval"]["dependencies"] = []
        fixture["approval"]["receipt_digests"] = []
        with self.assertRaisesRegex(authority.Problem, "inventory"):
            run_verify(fixture)
        fixture = make_fixture()
        fixture["approval"]["dependencies"].append(copy.deepcopy(STAGED_DEPENDENCY))
        with self.assertRaisesRegex(authority.Problem, "repeats"):
            run_verify(fixture)


class DecisionClockTests(unittest.TestCase):
    class AdvancingTransport(authority.Transport):
        def __init__(self, inner, clock, **delta):
            self.inner = inner
            self.clock = clock
            self.delta = delta

        def get(self, url, headers):
            response = self.inner.get(url, headers)
            self.clock.advance(**self.delta)
            return response

    class AdvancingJwksTransport(authority.Transport):
        def __init__(self, clock, **delta):
            self.clock = clock
            self.delta = delta

        def get(self, url, headers):
            self.clock.advance(**self.delta)
            return authority.RawResponse(200, {}, json.dumps(JWKS).encode("utf-8"))

    def test_expiry_during_last_reads_is_revalidated_at_completion(self):
        cases = [
            (
                "approval",
                lambda f: (
                    f["approval"].update({"expires_at": "2026-12-22T12:35:00Z"}),
                ),
                "approval has expired",
            ),
            (
                "operator",
                lambda f: (
                    f["policy"]["repositories"][TARGET_REPO]["operators"][0].update(
                        {"expires_at": "2026-12-22T12:35:00Z"}
                    ),
                    f["approval"].update(
                        {"policy_digest": authority.digest_json(f["policy"])}
                    ),
                ),
                "expired",
            ),
        ]
        for label, mutate, expected in cases:
            with self.subTest(label=label):
                fixture = make_fixture(phase="approval")
                mutate(fixture)
                clock = FakeClock(NOW)
                fixture["reader"] = authority.GitHubReader(
                    self.AdvancingTransport(
                        fixture["reader"].transport, clock, minutes=5
                    )
                )
                with self.assertRaisesRegex(authority.Problem, expected):
                    run_verify(
                        fixture,
                        phase="approval",
                        oidc_tokens=[fixture["branch_token"]],
                        clock=clock,
                    )

        # JWT expires during the final JWKS retrieval read.
        fixture = make_fixture(phase="promotion")
        clock = FakeClock(NOW)
        with self.assertRaisesRegex(authority.Problem, "expired"):
            run_verify(
                fixture,
                jwks=None,
                jwks_transport=self.AdvancingJwksTransport(clock, minutes=15),
                clock=clock,
            )

        # Staging verifies tokens after the last GitHub read rather than at entry.
        fixture = make_fixture(phase="approval")
        add_ci_authority(fixture)
        clock = FakeClock(NOW)
        fixture["reader"] = authority.GitHubReader(
            self.AdvancingTransport(fixture["reader"].transport, clock, minutes=5)
        )
        with self.assertRaisesRegex(authority.Problem, "expired"):
            stage_receipts(fixture, clock=clock)

        # The branch hook revalidates approval/operator designation after its final read.
        fixture = make_fixture(phase="approval")
        fixture["policy"]["repositories"][TARGET_REPO]["operators"][0]["expires_at"] = (
            "2026-12-22T12:35:00Z"
        )
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        add_ci_authority(fixture)
        receipts = stage_receipts(fixture, now=NOW)
        clock = FakeClock(NOW)
        advancing_reader = authority.GitHubReader(
            self.AdvancingTransport(fixture["reader"].transport, clock, minutes=5)
        )
        with self.assertRaisesRegex(authority.Problem, "expired"):
            authority.verify_branch_ci_checks(
                fixture["policy"],
                TARGET_REPO,
                COMMIT,
                advancing_reader,
                ci_authority_receipts=receipts,
                approval_value=fixture["approval"],
                clock=clock,
            )

    def test_backwards_clock_and_clock_preservation(self):
        class BackwardsClock:
            def __init__(self):
                self.calls = 0

            def __call__(self):
                self.calls += 1
                return NOW if self.calls == 1 else NOW - timedelta(seconds=1)

        fixture = make_fixture(phase="approval")
        with self.assertRaisesRegex(authority.Problem, "clock moved backwards"):
            run_verify(
                fixture,
                phase="approval",
                oidc_tokens=[fixture["branch_token"]],
                clock=BackwardsClock(),
            )

        fixture = make_fixture(phase="approval")
        clock = FakeClock(NOW)
        fixture["reader"] = authority.GitHubReader(
            self.AdvancingTransport(fixture["reader"].transport, clock, seconds=1)
        )
        result = run_verify(
            fixture,
            phase="approval",
            oidc_tokens=[fixture["branch_token"]],
            clock=clock,
        )
        self.assertGreater(clock.value, NOW)
        self.assertGreaterEqual(clock.samples, 2)
        self.assertEqual(
            result["decided_at"], authority._format_timestamp(clock.value)
        )
        self.assertNotEqual(
            result["decided_at"], authority._format_timestamp(NOW)
        )


class ResumeAuthorizationTests(unittest.TestCase):
    def test_fresh_resume_approval_may_postdate_tag_with_original_authorization(self):
        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
            auth_issued_at="2026-12-22T11:55:00Z",
            auth_expires_at="2026-12-22T12:20:00Z",
        )
        result = run_verify(fixture)
        self.assertGreater(result["approval"]["issued_at"], result["tag"]["tagger"]["date"])
        self.assertEqual(result["tag_authorization"]["authorization_id"], "authorization-1")
        self.assertEqual(result["tag"]["tagger"]["email"], "alice@example.invalid")

        fixture = make_fixture(
            phase="approval",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        fixture["world"].check_runs = [run for run in fixture["world"].check_runs if run["id"] == 1001]
        fixture["world"].suites = [suite for suite in fixture["world"].suites if suite["id"] == 2001]
        fixture["world"].runs = [run for run in fixture["world"].runs if run["id"] == 3001]
        fixture["world"].jobs = {(3001, 1): fixture["world"].jobs[(3001, 1)]}
        result = run_verify(fixture, phase="approval", oidc_tokens=[fixture["branch_token"]])
        self.assertEqual(result["publication_checks"], [])
        self.assertEqual(result["tag"]["authorization_id"], "authorization-1")

        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        with self.assertRaisesRegex(authority.Problem, "requires the original tag authorization"):
            run_verify(fixture, tag_authorization_value=None)

        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        fixture["world"].tag_object["tagger"]["date"] = "2026-12-22T12:26:00Z"
        with self.assertRaisesRegex(authority.Problem, "outside the approval validity window"):
            run_verify(fixture)

        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        with self.assertRaisesRegex(authority.Problem, "approval has expired"):
            run_verify(fixture, now=datetime(2026, 12, 22, 13, 5, 0, tzinfo=timezone.utc))

        fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        fixture["policy"]["repositories"][TARGET_REPO]["operators"].append(
            {
                "login": "bob",
                "id": 99,
                "role": "delegate",
                "git_names": ["Bob Delegate"],
                "git_emails": ["bob@example.invalid"],
            }
        )
        fixture["approval"]["operator"] = {"login": "bob", "id": 99}
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        result = run_verify(fixture)
        self.assertEqual(result["operator"]["login"], "bob")
        self.assertEqual(result["tag"]["tagger"]["email"], "alice@example.invalid")
        self.assertEqual(result["callee_evidence"][0]["actor"], "merger")

    def test_forged_resume_record_and_ledger_fail_closed(self):
        def resume_fixture() -> dict:
            return make_fixture(
                phase="promotion",
                resume=True,
                approval_issued_at="2026-12-22T12:25:00Z",
                approval_expires_at="2026-12-22T13:00:00Z",
            )

        fixture = resume_fixture()
        with self.assertRaisesRegex(authority.Problem, "trusted durable ledger"):
            run_verify(fixture, ledger_value=None)

        fixture = resume_fixture()
        fixture["tag_authorization"].pop("original_approval")
        with self.assertRaisesRegex(authority.Problem, "missing original_approval"):
            run_verify(fixture)

        fixture = resume_fixture()
        fixture["tag_authorization"]["issued_at"] = "2026-12-22T11:56:00Z"
        with self.assertRaisesRegex(authority.Problem, "does not match the original approval"):
            run_verify(fixture)

        fixture = resume_fixture()
        fixture["tag_authorization"]["original_approval"]["approval_id"] = "forged-approval"
        with self.assertRaisesRegex(authority.Problem, "original_approval_digest does not match"):
            run_verify(fixture)

        # Recomputing the digest after changing the original approval still fails the immutable ledger anchor.
        fixture = resume_fixture()
        tampered = copy.deepcopy(fixture["tag_authorization"]["original_approval"])
        tampered["approval_id"] = "forged-approval-2"
        new_digest = authority.approval_digest(tampered)
        fixture["tag_authorization"]["original_approval"] = tampered
        fixture["tag_authorization"]["original_approval_digest"] = new_digest
        fixture["approval"]["original_approval_digest"] = new_digest
        with self.assertRaisesRegex(authority.Problem, "immutable approval_digest"):
            run_verify(fixture)

        fixture = resume_fixture()
        fixture["ledger"]["entries"][-1]["evidence"]["approval_digest"] = "f" * 64
        with self.assertRaisesRegex(authority.Problem, "immutable approval_digest"):
            run_verify(fixture)

        fixture = resume_fixture()
        fixture["ledger"]["entries"][-1]["tag_object"] = "e" * 40
        with self.assertRaisesRegex(authority.Problem, "ledger resume entry tag_object"):
            run_verify(fixture)

        fixture = resume_fixture()
        fixture["ledger"]["entries"][-1].pop("evidence")
        with self.assertRaisesRegex(authority.Problem, r"ledger: .*missing required field 'evidence'"):
            run_verify(fixture)

        fixture = resume_fixture()
        fixture["ledger"]["entries"][-1]["state"] = "published"
        fixture["ledger"]["entries"][-1]["release_id"] = 7
        with self.assertRaisesRegex(authority.Problem, "release_id|not tagged or staged|publication"):
            run_verify(fixture)

        fixture = resume_fixture()
        fixture["approval"]["original_approval_digest"] = "0" * 64
        with self.assertRaisesRegex(authority.Problem, "original_approval_digest"):
            run_verify(fixture)

    def test_jwt_validation_uses_pinned_library_and_no_custom_crypto(self):
        requirements = (HERE.parent / "requirements.txt").read_text(encoding="utf-8")
        for pin in ("PyJWT==2.15.1", "cryptography==51.0.1", "cffi==2.1.1", "pycparser==3.12"):
            self.assertIn(pin, requirements)
        self.assertTrue(hasattr(authority, "jwt"))
        for removed in ("_rsa_verify_rs256", "_jwt_json", "_b64url_decode"):
            self.assertFalse(hasattr(authority, removed))


class ActorIdentityDecisionTests(unittest.TestCase):
    def test_policy_v2_requires_distinct_run_actor_and_publisher_identity(self):
        authority.validate_policy(policy_document())
        mutations = [
            ("old schema", lambda p: p.update({"schema": 1}), "schema"),
            ("missing run_actor", lambda p: p["repositories"][TARGET_REPO].pop("run_actor"), "missing run_actor"),
            (
                "run_actor extra field",
                lambda p: p["repositories"][TARGET_REPO]["run_actor"].update({"role": "owner"}),
                "unknown fields",
            ),
            (
                "run_actor bad id",
                lambda p: p["repositories"][TARGET_REPO]["run_actor"].update({"id": 0}),
                "below 1|integer",
            ),
            (
                "run_actor bad login",
                lambda p: p["repositories"][TARGET_REPO]["run_actor"].update({"login": "bad login"}),
                "invalid format",
            ),
            (
                "publisher missing id",
                lambda p: p["repositories"][TARGET_REPO]["publisher"].pop("id"),
                "missing id",
            ),
            (
                "publisher missing login",
                lambda p: p["repositories"][TARGET_REPO]["publisher"].pop("login"),
                "missing login",
            ),
            (
                "publisher bad id",
                lambda p: p["repositories"][TARGET_REPO]["publisher"].update({"id": True}),
                "integer",
            ),
            (
                "publisher bad login",
                lambda p: p["repositories"][TARGET_REPO]["publisher"].update({"login": "bad login"}),
                "invalid format",
            ),
            (
                "operator tagger outside git identity",
                lambda p: p["repositories"][TARGET_REPO]["operators"][0]["tagger"].update(
                    {"email": "other@example.invalid"}
                ),
                "tagger.email",
            ),
            (
                "operator tagger extra field",
                lambda p: p["repositories"][TARGET_REPO]["operators"][0]["tagger"].update(
                    {"date": "2026-12-22T12:00:00Z"}
                ),
                "unknown fields",
            ),
        ]
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                policy = policy_document()
                mutate(policy)
                with self.assertRaisesRegex(authority.Problem, message):
                    authority.validate_policy(policy)

    def test_oidc_and_live_run_actors_use_the_pinned_run_actor(self):
        fixture = make_fixture(phase="promotion")
        operator_token = sign_jwt(publish_token_claims(now=NOW) | {"actor": "alice", "actor_id": 42})
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            run_verify(fixture, oidc_tokens=[fixture["branch_token"], operator_token])

        fixture = make_fixture(phase="approval")
        branch_operator_token = sign_jwt(
            branch_token_claims(now=NOW) | {"actor": "alice", "actor_id": 42}
        )
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            run_verify(fixture, phase="approval", oidc_tokens=[branch_operator_token])

        fixture = make_fixture(phase="promotion")
        fixture["world"].runs[1]["actor"] = {"id": 42, "login": "alice"}
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        fixture["world"].runs[0]["actor"] = {"id": 77, "login": "someone-else"}
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        fixture["world"].runs[0].pop("actor")
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            run_verify(fixture)

        fixture = make_fixture(phase="approval")
        add_ci_authority(fixture)
        receipts = stage_receipts(fixture)
        mutated = copy.deepcopy(receipts[0])
        mutated["oidc_claims"]["actor"] = "alice"
        mutated["oidc_claims"]["actor_id"] = 42
        mutated = re_sign_receipt(mutated)
        with self.assertRaisesRegex(authority.Problem, "run_actor"):
            authority.validate_ci_authority_receipt(
                mutated, fixture["policy"], TARGET_REPO, fixture["now"]
            )

    def test_tag_metadata_matches_the_actual_eligible_operator_not_the_run_actor(self):
        fixture = make_fixture(phase="promotion")
        fixture["world"].tag_object["tagger"]["name"] = "merger"
        fixture["world"].tag_object["tagger"]["email"] = "release-publisher@example.invalid"
        with self.assertRaisesRegex(authority.Problem, "tagger"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        operator = fixture["policy"]["repositories"][TARGET_REPO]["operators"][0]
        operator["git_names"].append("Alice Alias")
        operator["git_emails"].append("alice.alias@example.invalid")
        fixture["approval"]["policy_digest"] = authority.digest_json(fixture["policy"])
        fixture["world"].tag_object["tagger"]["name"] = "Alice Alias"
        fixture["world"].tag_object["tagger"]["email"] = "alice.alias@example.invalid"
        with self.assertRaisesRegex(authority.Problem, "exact approved operator tagger"):
            run_verify(fixture)

        fixture = make_fixture(phase="promotion")
        fixture["world"].tag_object["tagger"]["name"] = "Alice Example"
        fixture["world"].tag_object["tagger"]["email"] = "ALICE@example.invalid"
        result = run_verify(fixture)
        self.assertEqual(result["tagger"], {"name": "Alice Example", "email": "ALICE@example.invalid"})

    def test_decisions_are_closed_and_bind_exact_digests_defaults_and_identities(self):
        fixture = make_fixture(phase="promotion")
        result = run_verify(fixture)
        current_digest = authority.approval_digest(fixture["approval"])
        self.assertEqual(result["schema"], authority.DECISION_SCHEMA)
        self.assertEqual(result["original_approval_digest"], current_digest)
        self.assertEqual(result["current_approval_digest"], current_digest)
        self.assertEqual(result["approval"]["approval_digest"], current_digest)
        self.assertEqual(result["policy_digest"], authority.digest_json(fixture["policy"]))
        self.assertEqual(result["expires_at"], fixture["approval"]["expires_at"])
        self.assertEqual(result["default_tip"], fixture["approval"]["master_commit"])
        self.assertEqual(result["default_tip"], COMMIT)
        self.assertEqual(result["tagger"], {"name": "Alice Example", "email": "alice@example.invalid"})
        self.assertEqual(result["run_actor"], {"id": 77, "login": "merger"})
        self.assertEqual(result["publisher"], {"id": 88, "login": "release-publisher"})
        self.assertEqual(
            authority.validate_decision(
                result, policy=fixture["policy"], approval=fixture["approval"]
            ),
            result,
        )

        approval_fixture = make_fixture(phase="approval")
        approval_result = run_verify(
            approval_fixture, phase="approval", oidc_tokens=[approval_fixture["branch_token"]]
        )
        self.assertEqual(approval_result["schema"], authority.DECISION_SCHEMA)
        self.assertEqual(
            approval_result["current_approval_digest"],
            authority.approval_digest(approval_fixture["approval"]),
        )
        self.assertEqual(approval_result["original_approval_digest"], approval_result["current_approval_digest"])
        self.assertEqual(approval_result["default_tip"], COMMIT)
        self.assertEqual(approval_result["tagger"], result["tagger"])
        self.assertEqual(approval_result["run_actor"], result["run_actor"])
        self.assertEqual(approval_result["publisher"], result["publisher"])

        resume_fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
            auth_issued_at="2026-12-22T11:55:00Z",
            auth_expires_at="2026-12-22T12:20:00Z",
        )
        resume_result = run_verify(resume_fixture)
        original_digest = authority.approval_digest(resume_fixture["tag_authorization"]["original_approval"])
        fresh_digest = authority.approval_digest(resume_fixture["approval"])
        self.assertNotEqual(original_digest, fresh_digest)
        self.assertEqual(resume_result["original_approval_digest"], original_digest)
        self.assertEqual(resume_result["current_approval_digest"], fresh_digest)
        self.assertEqual(resume_result["approval"]["approval_digest"], fresh_digest)
        self.assertEqual(resume_result["tagger"], {"name": "Alice Example", "email": "alice@example.invalid"})
        authority.validate_decision(
            resume_result, policy=resume_fixture["policy"], approval=resume_fixture["approval"]
        )

        mutations = [
            ("extra field", lambda d: d.update({"extra": True}), "unknown fields"),
            ("missing field", lambda d: d.pop("publisher"), "missing publisher"),
            ("tagger extra", lambda d: d["tagger"].update({"date": "2026-12-22T12:10:00Z"}), "unknown fields"),
            ("run_actor extra", lambda d: d["run_actor"].update({"role": "owner"}), "unknown fields"),
            ("wrong original digest", lambda d: d.update({"original_approval_digest": "0" * 64}), "decision_digest"),
        ]
        for label, mutate, message in mutations:
            with self.subTest(label=label):
                mutated = copy.deepcopy(result)
                mutate(mutated)
                with self.assertRaisesRegex(authority.Problem, message):
                    authority.validate_decision(mutated)

        altered = copy.deepcopy(result)
        altered["default_tip"] = "d" * 40
        altered["master_commit"] = "d" * 40
        altered["commit"] = "d" * 40
        body = {key: value for key, value in altered.items() if key != "decision_digest"}
        altered["decision_digest"] = authority.digest_json(body)
        with self.assertRaisesRegex(authority.Problem, "peeled_commit|default_tip|does not match"):
            authority.validate_decision(altered)
        with self.assertRaisesRegex(authority.Problem, "default_tip"):
            authority.validate_decision(
                altered, policy=fixture["policy"], approval=fixture["approval"]
            )

    def _redigest(self, decision):
        mutated = copy.deepcopy(decision)
        body = {key: value for key, value in mutated.items() if key != "decision_digest"}
        mutated["decision_digest"] = authority.digest_json(body)
        return mutated

    def test_decision_rejects_nested_open_schemas_and_unbound_identities(self):
        fixture = make_fixture(phase="promotion")
        result = run_verify(fixture)
        policy = fixture["policy"]
        approval = fixture["approval"]
        mutations = [
            ("operator login", lambda d: d["operator"].update({"login": "bob"})),
            ("operator id", lambda d: d["operator"].update({"id": 99})),
            ("operator role", lambda d: d["operator"].update({"role": "delegate"})),
            ("operator extra", lambda d: d["operator"].update({"git_names": ["Alice Example"]})),
            ("publisher login", lambda d: d["publisher"].update({"login": "merger"})),
            ("publisher id", lambda d: d["publisher"].update({"id": 77})),
            ("publisher extra", lambda d: d["publisher"].update({"role": "owner"})),
            ("run_actor login", lambda d: d["run_actor"].update({"login": "alice"})),
            ("run_actor id", lambda d: d["run_actor"].update({"id": 42})),
            ("run_actor extra", lambda d: d["run_actor"].update({"role": "owner"})),
            ("tagger name", lambda d: d["tagger"].update({"name": "Alice Alias"})),
            ("tagger email", lambda d: d["tagger"].update({"email": "alice.alias@example.invalid"})),
            ("tagger extra", lambda d: d["tagger"].update({"date": "2026-12-22T12:10:00Z"})),
            ("approval extra", lambda d: d["approval"].update({"extra": True})),
            ("approval bundle", lambda d: d["approval"].update({"bundle_digest": "f" * 64})),
            (
                "approval dependency extra",
                lambda d: d["approval"]["dependencies"][0].update({"extra": True}),
            ),
            (
                "approval dependency receipt",
                lambda d: d["approval"]["dependencies"][0].update({"receipt_digest": "sha256:" + "f" * 64}),
            ),
            ("tag extra", lambda d: d["tag"].update({"extra": True})),
            ("tag embedded name", lambda d: d["tag"].update({"embedded_name": "beta-v0.0.8"})),
            ("tag peeled commit", lambda d: d["tag"].update({"peeled_commit": "e" * 40})),
            ("tag tagger extra", lambda d: d["tag"]["tagger"].update({"extra": True})),
            ("tag tagger date", lambda d: d["tag"]["tagger"].update({"date": "2026-12-22T13:01:00Z"})),
            ("tag tagger at expiry", lambda d: d["tag"]["tagger"].update({"date": "2026-12-22T13:00:00Z"})),
            ("caller extra", lambda d: d["caller"].update({"extra": True})),
            ("caller blob", lambda d: d["caller"].update({"blob_sha": "e" * 40})),
            ("caller workflow ref", lambda d: d["caller"].update({"workflow_ref": "example/contract/x.yml@refs/tags/x"})),
            ("callee extra", lambda d: d["callee"].update({"extra": True})),
            ("callee sha", lambda d: d["callee"].update({"sha": "e" * 40})),
            ("build extra", lambda d: d["build"].update({"extra": True})),
            ("build commit", lambda d: d["build"].update({"commit": "e" * 40})),
            ("seal extra", lambda d: d["seal"].update({"extra": True})),
            ("seal bundle", lambda d: d["seal"].update({"bundle_digest": "f" * 64})),
            ("seal signature", lambda d: d["seal"].update({"signature": None})),
            ("seal workflow extra", lambda d: d["seal"]["workflow"].update({"extra": True})),
            ("family extra", lambda d: d["family_attestation"].update({"extra": True})),
            (
                "family digest",
                lambda d: d["family_attestation"].update({"attestation_digest": "sha256:" + "f" * 64}),
            ),
            ("protection extra", lambda d: d["branch_protection"].update({"extra": True})),
            (
                "protection check extra",
                lambda d: d["branch_protection"]["checks"][0].update({"extra": True}),
            ),
            (
                "protection app",
                lambda d: d["branch_protection"]["checks"][0].update({"app_id": 999}),
            ),
            ("check extra", lambda d: d["pre_tag_checks"][0].update({"extra": True})),
            ("check run extra", lambda d: d["pre_tag_checks"][0]["run"].update({"extra": True})),
            (
                "check job extra",
                lambda d: d["pre_tag_checks"][0]["jobs"][0].update({"extra": True}),
            ),
            (
                "check run id",
                lambda d: d["pre_tag_checks"][0].update({"run_id": 3999}),
            ),
            (
                "check actor",
                lambda d: d["pre_tag_checks"][0]["run"]["actor"].update({"login": "alice"}),
            ),
            (
                "ref evidence extra",
                lambda d: d["pre_tag_ref_evidence"][0].update({"extra": True}),
            ),
            (
                "ref evidence sha",
                lambda d: d["pre_tag_ref_evidence"][0].update({"sha": "e" * 40}),
            ),
            (
                "publication caller blob",
                lambda d: (
                    d["publication_checks"][0].update({"workflow_blob_sha": "e" * 40}),
                    d["checks"][1].update({"workflow_blob_sha": "e" * 40}),
                ),
            ),
            (
                "publication caller path",
                lambda d: (
                    d["publication_checks"][0].update(
                        {"workflow_path": ".github/workflows/other.yml"}
                    ),
                    d["checks"][1].update({"workflow_path": ".github/workflows/other.yml"}),
                ),
            ),
            (
                "callee evidence extra",
                lambda d: d["callee_evidence"][0].update({"extra": True}),
            ),
            (
                "callee evidence actor",
                lambda d: d["callee_evidence"][0].update({"actor_id": 42}),
            ),
            (
                "callee evidence environment",
                lambda d: d["callee_evidence"][0].update({"environment": "other"}),
            ),
            ("upstream extra", lambda d: d["upstream_receipts"][0].update({"extra": True})),
            (
                "upstream digest",
                lambda d: d["upstream_receipts"][0].update({"digest": "sha256:" + "f" * 64}),
            ),
            (
                "upstream state",
                lambda d: d["upstream_receipts"][0].update({"state": "quarantined"}),
            ),
            (
                "checks list mismatch",
                lambda d: d.__setitem__("checks", list(reversed(d["checks"]))),
            ),
        ]
        for label, mutate in mutations:
            with self.subTest(label=label):
                mutated = copy.deepcopy(result)
                mutate(mutated)
                mutated = self._redigest(mutated)
                with self.assertRaises(authority.Problem):
                    authority.validate_decision(
                        mutated, policy=policy, approval=approval
                    )

        resume_fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        resume_result = run_verify(resume_fixture)
        resume_mutations = [
            (
                "tag authorization extra",
                lambda d: d["tag_authorization"].update({"extra": True}),
            ),
            (
                "tag authorization operator",
                lambda d: d["tag_authorization"]["operator"].update({"login": "bob"}),
            ),
            (
                "tag authorization object",
                lambda d: d["tag_authorization"].update({"tag_object_sha": "e" * 40}),
            ),
            (
                "tag authorization digest",
                lambda d: d["tag_authorization"].update({"original_approval_digest": "f" * 64}),
            ),
            (
                "tag authorization window",
                lambda d: d["tag_authorization"].update(
                    {"expires_at": "2026-12-22T12:05:00Z"}
                ),
            ),
        ]
        for label, mutate in resume_mutations:
            with self.subTest(label=label):
                mutated = copy.deepcopy(resume_result)
                mutate(mutated)
                mutated = self._redigest(mutated)
                with self.assertRaises(authority.Problem):
                    authority.validate_decision(
                        mutated,
                        policy=resume_fixture["policy"],
                        approval=resume_fixture["approval"],
                    )

        no_pin_fixture = make_fixture(phase="promotion")
        no_pin_fixture["policy"]["repositories"][TARGET_REPO]["required_checks"][1].pop(
            "workflow_blob_sha"
        )
        no_pin_fixture["approval"]["policy_digest"] = authority.digest_json(
            no_pin_fixture["policy"]
        )
        no_pin_result = run_verify(no_pin_fixture)
        no_pin_mutated = copy.deepcopy(no_pin_result)
        no_pin_mutated["publication_checks"][0]["workflow_blob_sha"] = "e" * 40
        no_pin_mutated["checks"][1]["workflow_blob_sha"] = "e" * 40
        no_pin_mutated = self._redigest(no_pin_mutated)
        with self.assertRaisesRegex(authority.Problem, "caller blob"):
            authority.validate_decision(
                no_pin_mutated,
                policy=no_pin_fixture["policy"],
                approval=no_pin_fixture["approval"],
            )

        receipt_fixture = make_fixture(phase="approval")
        add_ci_authority(receipt_fixture)
        receipts = stage_receipts(receipt_fixture)
        receipt_result = run_verify(
            receipt_fixture,
            phase="approval",
            oidc_tokens=[],
            ci_authority_receipts=receipts,
        )
        rogue_authority = copy.deepcopy(receipt_result)
        rogue_authority["ci_authority_receipts"][0]["authority_id"] = "rogue-authority"
        rogue_authority["pre_tag_ref_evidence"][0]["authority_id"] = "rogue-authority"
        rogue_authority = self._redigest(rogue_authority)
        with self.assertRaisesRegex(authority.Problem, "does not trust CI authority|revoked"):
            authority.validate_decision(
                rogue_authority,
                policy=receipt_fixture["policy"],
                approval=receipt_fixture["approval"],
            )
        receipt_mutations = [
            (
                "ci receipt extra",
                lambda d: d["ci_authority_receipts"][0].update({"extra": True}),
            ),
            (
                "ci receipt digest",
                lambda d: d["ci_authority_receipts"][0].update({"receipt_digest": "sha256:" + "f" * 64}),
            ),
            (
                "ci receipt policy",
                lambda d: d["ci_authority_receipts"][0].update({"policy_digest": "sha256:" + "f" * 64}),
            ),
            (
                "receipt ref extra",
                lambda d: d["pre_tag_ref_evidence"][0].update({"receipt_id": "other-receipt"}),
            ),
        ]
        for label, mutate in receipt_mutations:
            with self.subTest(label=label):
                mutated = copy.deepcopy(receipt_result)
                mutate(mutated)
                mutated = self._redigest(mutated)
                with self.assertRaises(authority.Problem):
                    authority.validate_decision(
                        mutated,
                        policy=receipt_fixture["policy"],
                        approval=receipt_fixture["approval"],
                    )

    def test_build_tag_authorization_returns_a_validated_existing_record(self):
        fixture = make_fixture(phase="approval")
        original = fixture["approval"]
        tagger = {"name": "Alice Example", "email": "alice@example.invalid"}
        window = {"issued_at": original["issued_at"], "expires_at": original["expires_at"]}
        prepared = {
            "sha": TAG_OBJECT_SHA,
            "tag": TAG,
            "object": {"type": "commit", "sha": COMMIT},
            "tagger": {**tagger, "date": "2026-12-22T12:10:00Z"},
        }
        authorization = authority.build_tag_authorization(
            fixture["policy"], original, prepared, window, tagger
        )
        self.assertEqual(authorization["schema"], 1)
        self.assertEqual(authorization["kind"], "release_tag_authorization")
        self.assertEqual(authorization["tag_object_sha"], TAG_OBJECT_SHA)
        self.assertEqual(authorization["original_approval"], original)
        self.assertEqual(authorization["original_approval_digest"], authority.approval_digest(original))
        self.assertEqual(authorization["tagger"], tagger)
        self.assertEqual(authorization["operator"], original["operator"])
        self.assertEqual(authorization["ledger_patch"], protocol.beta_patch(TAG))
        self.assertEqual(
            authority.validate_tag_authorization(authorization, fixture["policy"], TARGET_REPO),
            authorization,
        )
        self.assertEqual(
            authority.build_tag_authorization(
                fixture["policy"],
                original,
                prepared,
                (window["issued_at"], window["expires_at"]),
                tagger,
                authorization_id="authorization-1",
            )["authorization_id"],
            "authorization-1",
        )
        fixture["world"].set_tag()
        nested_complete = authority.build_tag_authorization(
            fixture["policy"],
            original,
            {"tag_object": fixture["world"].tag_object, "version": VERSION, "commit": COMMIT},
            window,
            tagger,
        )
        self.assertEqual(nested_complete["tag_object_sha"], TAG_OBJECT_SHA)
        with self.assertRaisesRegex(authority.Problem, "complete|bare|OID"):
            authority.build_tag_authorization(
                fixture["policy"], original, TAG_OBJECT_SHA, window, tagger
            )
        with self.assertRaisesRegex(authority.Problem, "complete|bare|OID"):
            authority.build_tag_authorization(
                fixture["policy"],
                original,
                {"tag_object": TAG_OBJECT_SHA, "tag": TAG, "object": {"type": "commit", "sha": COMMIT}},
                window,
                tagger,
            )
        built_without_tagger = copy.deepcopy(authorization)
        built_without_tagger.pop("tagger")
        with self.assertRaisesRegex(authority.Problem, "missing tagger"):
            authority.validate_tag_authorization(built_without_tagger, fixture["policy"], TARGET_REPO)

        resume_fixture = make_fixture(
            phase="promotion",
            resume=True,
            approval_issued_at="2026-12-22T12:25:00Z",
            approval_expires_at="2026-12-22T13:00:00Z",
        )
        built = authority.build_tag_authorization(
            resume_fixture["policy"],
            resume_fixture["tag_authorization"]["original_approval"],
            resume_fixture["world"].tag_object,
            {
                "issued_at": resume_fixture["tag_authorization"]["issued_at"],
                "expires_at": resume_fixture["tag_authorization"]["expires_at"],
            },
            tagger,
            authorization_id="authorization-1",
        )
        resume_fixture["tag_authorization"] = built
        resumed = run_verify(resume_fixture)
        self.assertEqual(resumed["tag"]["authorization_id"], "authorization-1")
        self.assertEqual(resumed["original_approval_digest"], built["original_approval_digest"])

        failure_cases = [
            (
                "ineligible tagger",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"], prepared, window,
                    {"name": "Merger", "email": "merger@example.invalid"},
                ),
                "eligible operator",
            ),
            (
                "tagger extra field",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"], prepared, window,
                    {**tagger, "date": "2026-12-22T12:10:00Z"},
                ),
                "unknown fields",
            ),
            (
                "window mismatch",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"], prepared,
                    {"issued_at": "2026-12-22T11:56:00Z", "expires_at": window["expires_at"]},
                    tagger,
                ),
                "window",
            ),
            (
                "conflicting prepared OID",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {"sha": TAG_OBJECT_SHA, "tag_object_sha": "e" * 40}, window, tagger,
                ),
                "conflicting",
            ),
            (
                "bare prepared OID",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"], TAG_OBJECT_SHA, window, tagger,
                ),
                "complete|bare|OID",
            ),
            (
                "incomplete prepared object",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"], {"sha": TAG_OBJECT_SHA, "tag": TAG}, window, tagger,
                ),
                "missing|complete",
            ),
            (
                "missing prepared target type",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "object": {"sha": COMMIT}}, window, tagger,
                ),
                "missing type|target",
            ),
            (
                "wrong prepared target type",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "object": {"type": "tag", "sha": COMMIT}}, window, tagger,
                ),
                "target type must be commit",
            ),
            (
                "missing prepared target sha",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "object": {"type": "commit"}}, window, tagger,
                ),
                "missing sha|target",
            ),
            (
                "wrong prepared tag",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"], {**prepared, "tag": "beta-v0.0.8"}, window, tagger,
                ),
                "tag does not match",
            ),
            (
                "wrong prepared commit",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "object": {"type": "commit", "sha": "d" * 40}}, window, tagger,
                ),
                "approved commit",
            ),
            (
                "missing prepared tagger date",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "tagger": {
                        "name": "Alice Example", "email": "alice@example.invalid"
                    }},
                    window, tagger,
                ),
                "missing date|complete",
            ),
            (
                "prepared object extra field",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"], {**prepared, "extra": True}, window, tagger,
                ),
                "unknown fields",
            ),
            (
                "prepared tagger mismatch",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "tagger": {**tagger, "email": "other@example.invalid", "date": "2026-12-22T12:10:00Z"}},
                    window, tagger,
                ),
                "tagger does not match",
            ),
            (
                "prepared tagger outside window",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "tagger": {**tagger, "date": "2026-12-22T13:01:00Z"}},
                    window, tagger,
                ),
                "outside the approval window",
            ),
            (
                "prepared tagger at expiry",
                lambda f: authority.build_tag_authorization(
                    f["policy"], f["approval"],
                    {**prepared, "tagger": {**tagger, "date": "2026-12-22T13:00:00Z"}},
                    window, tagger,
                ),
                "outside the approval window",
            ),
            (
                "resume original approval",
                lambda f: authority.build_tag_authorization(
                    f["policy"],
                    {
                        **f["approval"],
                        "resume": True,
                        "tag_object_sha": TAG_OBJECT_SHA,
                        "original_approval_digest": "0" * 64,
                    },
                    prepared, window, tagger,
                ),
                "unknown fields|non-resume",
            ),
            (
                "old policy schema",
                lambda f: authority.build_tag_authorization(
                    {**f["policy"], "schema": 1}, f["approval"], prepared, window, tagger,
                ),
                "schema",
            ),
        ]
        for label, action, message in failure_cases:
            with self.subTest(label=label):
                fresh = make_fixture(phase="approval")
                with self.assertRaisesRegex(authority.Problem, message):
                    action(fresh)


class CliAndProofTests(unittest.TestCase):
    def test_main_verify_and_prove_routes_report_json_without_tokens(self):
        fixture = make_fixture()
        class JwksTransport(authority.Transport):
            def get(self, url, headers):
                if url != authority.OIDC_JWKS_URI:
                    return authority.RawResponse(404, {}, b"{}")
                return authority.RawResponse(200, {}, json.dumps(JWKS).encode("utf-8"))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = {}
            for name in ("policy", "approval", "bundle", "attestation", "receipts", "token", "branch_token"):
                paths[name] = root / f"{name}.json"
            paths["policy"].write_text(json.dumps(fixture["policy"]), encoding="utf-8")
            paths["approval"].write_text(json.dumps(fixture["approval"]), encoding="utf-8")
            paths["bundle"].write_text(json.dumps(fixture["bundle"]), encoding="utf-8")
            paths["attestation"].write_text(json.dumps(fixture["attestation"]), encoding="utf-8")
            paths["receipts"].write_text(json.dumps(fixture["receipts"]), encoding="utf-8")
            paths["token"].write_text(fixture["token"], encoding="utf-8")
            paths["branch_token"].write_text(fixture["branch_token"], encoding="utf-8")
            import contextlib
            import io

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = authority.main(
                    [
                        "verify",
                        "--policy", str(paths["policy"]),
                        "--approval", str(paths["approval"]),
                        "--seal", str(paths["bundle"]),
                        "--attestation", str(paths["attestation"]),
                        "--receipts", str(paths["receipts"]),
                        "--oidc-token-file", str(paths["branch_token"]),
                        "--oidc-token-file", str(paths["token"]),
                        "--phase", "promotion",
                    ],
                    api_transport=fixture["reader"].transport,
                    oidc_transport=JwksTransport(),
                    clock=lambda: NOW,
                )
            self.assertEqual(code, 0)
            rendered = output.getvalue()
            self.assertIn('"kind": "release_authority_decision"', rendered)
            self.assertNotIn(fixture["token"], rendered)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = authority.main(
                    [
                        "prove-callee",
                        "--repo", TARGET_REPO,
                        "--run-id", "3002",
                        "--check-run-id", "1002",
                        "--token-file", str(paths["token"]),
                    ],
                    api_transport=fixture["reader"].transport,
                    oidc_transport=JwksTransport(),
                    clock=lambda: NOW,
                )
            self.assertEqual(code, 0)
            rendered = output.getvalue()
            self.assertIn('"kind": "callee_proof"', rendered)
            self.assertNotIn(fixture["token"], rendered)

            paths["approval"].write_text(json.dumps({**fixture["approval"], "extra": True}), encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                code = authority.main(
                    [
                        "verify",
                        "--policy", str(paths["policy"]),
                        "--approval", str(paths["approval"]),
                        "--seal", str(paths["bundle"]),
                        "--attestation", str(paths["attestation"]),
                        "--receipts", str(paths["receipts"]),
                        "--oidc-token-file", str(paths["branch_token"]),
                        "--oidc-token-file", str(paths["token"]),
                    ],
                    api_transport=fixture["reader"].transport,
                    oidc_transport=JwksTransport(),
                    clock=lambda: NOW,
                )
            self.assertEqual(code, 1)
            self.assertIn("unknown fields", errors.getvalue())
            self.assertNotIn(fixture["token"], errors.getvalue())

    def test_no_frozen_cli_time_option(self):
        import contextlib
        import io

        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            with self.assertRaises(SystemExit):
                authority.main(
                    [
                        "prove-callee",
                        "--repo", TARGET_REPO,
                        "--run-id", "3002",
                        "--now", "2026-12-22T12:30:00Z",
                    ]
                )

    def test_docs_reference_official_apis_and_pending_canary(self):
        page = HERE.parent / "docs" / "reference" / "release-authority.md"
        self.assertTrue(page.is_file())
        text = page.read_text(encoding="utf-8")
        for url in (
            "https://docs.github.com/en/rest/checks/runs?apiVersion=2022-11-28",
            "https://docs.github.com/en/rest/actions/workflow-runs?apiVersion=2022-11-28",
            "https://docs.github.com/en/rest/actions/workflow-jobs?apiVersion=2022-11-28",
            "https://docs.github.com/en/rest/git/tags?apiVersion=2022-11-28",
            "https://docs.github.com/en/actions/reference/security/oidc",
            "https://token.actions.githubusercontent.com/.well-known/openid-configuration",
        ):
            self.assertIn(url, text)
        self.assertIn("pending", text.lower())
        self.assertIn("Exact API handoff for issue 33", text)
        self.assertIn("build_tag_authorization", text)
        self.assertIn("validate_decision", text)
        self.assertIn("real operator canary", text.lower())
        self.assertIn("beta-release-ci-receipt/v1", text)
        self.assertIn("scripts/release_seal.py", text)
        self.assertIn("stage-ci-receipt", text)


if __name__ == "__main__":
    unittest.main()

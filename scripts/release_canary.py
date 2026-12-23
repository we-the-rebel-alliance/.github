#!/usr/bin/env python3
"""Operator-controlled offline canary plan, synthetic stores and recorded-evidence verifier.

Issue #34 owns the isolated public and private canary suite. This script has no automatic effect path: it never
calls GitHub, creates a ref or Release, dispatches a workflow, loads a credential or contacts a provider. It defines
the bounded canary plan, builds local synthetic stores for the required pass and fail controls, and independently
verifies a recorded run against the real shared release contract from scripts/release_protocol.py.

The local simulation uses real git commits, annotated tags and gate checks, real SHA-256 sums, real minisign
signatures with an ephemeral synthetic key, and the #30 schemas, vectors and validators. The seal (#31), caller and
callee authority (#32) and remote promotion (#33) outcomes are simulated locally and remain joins for integration.
Publication stays disabled in the protected workflow.

Run: python3 scripts/release_canary.py simulate --store /tmp/canary-store
     python3 scripts/release_canary.py verify --store /tmp/canary-store
"""

from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_protocol as protocol  # noqa: E402


class CanaryProblem(Exception):
    """The canary plan, store or recorded evidence does not meet the contract."""


SCHEMA = 1
PLAN_KIND = "release-canary-plan.v1"
RUN_KIND = "release-canary-run.v1"
CASE_KIND = "release-canary-case.v1"
QUALIFICATION_KIND = "canary-qualification.v1"
QUALIFICATION_VERSION = 1
QUALIFICATION_MAX_AGE_SECONDS = 3600
LEGACY_ROUTE_ID = "legacy-plugin-release"
CENTRAL_REPOSITORY = "we-the-rebel-alliance/.github"
CENTRAL_PATH = ".github/workflows/reusable-release.yml"
CALLER_PATH = ".github/workflows/release.yml"
POLICY_OWNER = "owner:canary-owner"
POLICY_OPERATOR = "operator:canary-runner"
POLICY_EXCEPTION_MAX = "2027-12-31"

IDENTITIES = {
    "owner": POLICY_OWNER,
    "operator": POLICY_OPERATOR,
    "build": "build:canary-builder",
    "evaluate": "evaluate:canary-verifier",
    "approve": "owner:canary-owner",
    "publish": "publish:canary-protected",
    "verify": "receipt:canary-reconciler",
}

# Closed control catalog. Every scenario needs both a passing control and a failing or quarantine control.
SCENARIOS = {
    "canary-targets": {
        "pass-public-signed": {"outcome": "accepted", "kind": "pass"},
        "pass-private-signed": {"outcome": "accepted", "kind": "pass"},
        "fail-product-target": {"outcome": "rejected", "kind": "fail"},
        "fail-wrong-runner": {"outcome": "rejected", "kind": "fail"},
    },
    "signing": {
        "pass-valid-signature": {"outcome": "accepted", "kind": "pass"},
        "fail-tampered-signature": {"outcome": "rejected", "kind": "fail"},
        "fail-partial-key-config": {"outcome": "rejected", "kind": "fail"},
    },
    "seal": {
        "pass-current-seal": {"outcome": "accepted", "kind": "pass"},
        "fail-missing-seal": {"outcome": "rejected", "kind": "fail"},
        "fail-changed-seal": {"outcome": "rejected", "kind": "fail"},
        "fail-duplicate-seal-digest": {"outcome": "rejected", "kind": "fail"},
    },
    "exception": {
        "pass-bounded-exception": {"outcome": "accepted", "kind": "pass"},
        "fail-expired-exception": {"outcome": "rejected", "kind": "fail"},
        "fail-missing-exception": {"outcome": "rejected", "kind": "fail"},
    },
    "counter": {
        "pass-next-patch": {"outcome": "accepted", "kind": "pass"},
        "pass-nine-to-ten": {"outcome": "accepted", "kind": "pass"},
        "fail-malformed-counter": {"outcome": "rejected", "kind": "fail"},
        "fail-skipped-counter": {"outcome": "rejected", "kind": "fail"},
    },
    "workflow-identity": {
        "pass-matching-issuer-callee": {"outcome": "accepted", "kind": "pass"},
        "fail-wrong-issuer": {"outcome": "rejected", "kind": "fail"},
        "fail-wrong-callee": {"outcome": "rejected", "kind": "fail"},
        "fail-untrusted-check-issuer": {"outcome": "rejected", "kind": "fail"},
    },
    "approval": {
        "pass-current-approval": {"outcome": "accepted", "kind": "pass"},
        "fail-lost-approval": {"outcome": "rejected", "kind": "fail"},
        "fail-cross-repository-approval": {"outcome": "rejected", "kind": "fail"},
        "fail-cross-tag-approval": {"outcome": "rejected", "kind": "fail"},
        "fail-absent-approval-every-state": {"outcome": "rejected", "kind": "fail"},
        "fail-changed-approval-every-state": {"outcome": "rejected", "kind": "fail"},
    },
    "evidence": {
        "pass-complete-evidence": {"outcome": "accepted", "kind": "pass"},
        "fail-incomplete-evidence": {"outcome": "rejected", "kind": "fail"},
        "fail-duplicate-file": {"outcome": "rejected", "kind": "fail"},
        "fail-extra-file": {"outcome": "rejected", "kind": "fail"},
    },
    "interrupted-upload": {
        "pass-resume-owned-draft": {"outcome": "accepted", "kind": "pass"},
        "fail-foreign-draft": {"outcome": "rejected", "kind": "fail"},
        "fail-changed-bytes-on-resume": {"outcome": "rejected", "kind": "fail"},
    },
    "resume-authorisation": {
        "pass-fresh-resume-authorisation": {"outcome": "accepted", "kind": "pass"},
        "fail-missing-fresh-resume-authorisation": {"outcome": "rejected", "kind": "fail"},
        "fail-reused-approval-as-resume-authorisation": {"outcome": "rejected", "kind": "fail"},
    },
    "mirror": {
        "pass-create-only-mirror": {"outcome": "accepted", "kind": "pass"},
        "fail-mirror-collision": {"outcome": "rejected", "kind": "fail"},
    },
    "upstream-receipt": {
        "pass-matching-receipt": {"outcome": "accepted", "kind": "pass"},
        "fail-changed-upstream-commit": {"outcome": "rejected", "kind": "fail"},
        "fail-changed-upstream-digest": {"outcome": "rejected", "kind": "fail"},
        "fail-quarantined-upstream": {"outcome": "rejected", "kind": "fail"},
    },
    "spent-patch": {
        "pass-spent-tag-stays-spent": {"outcome": "accepted", "kind": "pass"},
        "fail-reuse-spent-tag": {"outcome": "rejected", "kind": "fail"},
        "fail-move-or-delete-tag": {"outcome": "rejected", "kind": "fail"},
    },
    "final-root-check": {
        "pass-root-checks-pass": {"outcome": "accepted", "kind": "pass"},
        "fail-last-root-check-fails": {"outcome": "rejected", "kind": "fail"},
    },
    "publish-recovery": {
        "pass-lost-response-single-release": {"outcome": "accepted", "kind": "pass"},
        "fail-bad-download-quarantine": {"outcome": "quarantined", "kind": "fail"},
    },
    "prepublication-quarantine": {
        "pass-prepublication-draft-quarantine": {"outcome": "accepted", "kind": "pass"},
        "fail-duplicate-draft-id": {"outcome": "rejected", "kind": "fail"},
        "fail-absent-draft-id": {"outcome": "rejected", "kind": "fail"},
        "fail-fabricated-quarantine-evidence": {"outcome": "rejected", "kind": "fail"},
    },
    "disabled-workflow": {
        "pass-disabled-workflow-fails-closed": {"outcome": "accepted", "kind": "pass"},
        "fail-live-effect-path": {"outcome": "rejected", "kind": "fail"},
    },
    "legacy-retirement": {
        "pass-retire-after-qualification": {"outcome": "accepted", "kind": "pass"},
        "fail-retire-before-qualification": {"outcome": "rejected", "kind": "fail"},
    },
}

LIMITATIONS = [
    "Synthetic local stores only: no GitHub job, check, ref, Release, provider or credential was used.",
    "Offline-versus-live canary gap: live disposable public and private canary runs need GitHub and publisher credentials that are unavailable offline; only synthetic local evidence is produced here.",
    "The protected workflow publication step remains disabled until the separate gates are complete.",
    "Signed stores are checked with the local minisign 0.11 executable and an ephemeral synthetic key.",
    "Local simulation evidence is never a production qualification receipt.",
    "Operator-recorded evidence stays blocked until a trusted external verifier authenticates immutable platform records, the central pin and identities.",
]

# Controls whose real gate lives outside this offline branch. They remain in the closed catalogue so a later
# integration can replace the pending gate with the real one, but a pending outcome is unverified and never counts
# towards coverage or qualification.
PENDING_GATES = {}

# Qualification covers the canary controls of the replacement release. The legacy-retirement control itself is the
# action taken after qualification, so it is not a prerequisite of its own qualification.
QUALIFICATION_CONTROLS = {
    scenario: controls for scenario, controls in SCENARIOS.items() if scenario != "legacy-retirement"
}

CANONICAL_CASE_PATHS = [
    f"cases/{scenario}/{control}"
    for scenario, controls in SCENARIOS.items()
    for control in controls
]

EXPECTED_GATES = {
    "canary-targets/pass-public-signed": "request+minisign",
    "canary-targets/pass-private-signed": "request+minisign",
    "canary-targets/fail-product-target": "request-gate",
    "canary-targets/fail-wrong-runner": "request-gate",
    "signing/pass-valid-signature": "minisign",
    "signing/fail-tampered-signature": "minisign",
    "signing/fail-partial-key-config": "request-gate",
    "seal/pass-current-seal": "seal-gate",
    "seal/fail-missing-seal": "seal-gate",
    "seal/fail-changed-seal": "seal-gate",
    "seal/fail-duplicate-seal-digest": "duplicate-seal-digest-gate",
    "exception/pass-bounded-exception": "validate-release",
    "exception/fail-expired-exception": "validate-release",
    "exception/fail-missing-exception": "validate-release",
    "counter/pass-next-patch": "plan-tag",
    "counter/pass-nine-to-ten": "plan-tag",
    "counter/fail-malformed-counter": "validate-tag-version",
    "counter/fail-skipped-counter": "plan-tag",
    "workflow-identity/pass-matching-issuer-callee": "request-gate",
    "workflow-identity/fail-wrong-issuer": "request-gate",
    "workflow-identity/fail-wrong-callee": "request-gate",
    "workflow-identity/fail-untrusted-check-issuer": "validate-release",
    "approval/pass-current-approval": "approval-gate",
    "approval/fail-lost-approval": "approval-gate",
    "approval/fail-cross-repository-approval": "approval-gate",
    "approval/fail-cross-tag-approval": "approval-gate",
    "approval/fail-absent-approval-every-state": "approval-state-gate",
    "approval/fail-changed-approval-every-state": "approval-state-gate",
    "evidence/pass-complete-evidence": "validate-release",
    "evidence/fail-incomplete-evidence": "validate-release",
    "evidence/fail-duplicate-file": "validate-release",
    "evidence/fail-extra-file": "validate-release-and-bundle",
    "interrupted-upload/pass-resume-owned-draft": "resume-gate",
    "interrupted-upload/fail-foreign-draft": "resume-gate",
    "interrupted-upload/fail-changed-bytes-on-resume": "resume-gate",
    "resume-authorisation/pass-fresh-resume-authorisation": "resume-authorisation-gate",
    "resume-authorisation/fail-missing-fresh-resume-authorisation": "resume-authorisation-gate",
    "resume-authorisation/fail-reused-approval-as-resume-authorisation": "resume-authorisation-gate",
    "mirror/pass-create-only-mirror": "create-only-mirror",
    "mirror/fail-mirror-collision": "create-only-mirror",
    "upstream-receipt/pass-matching-receipt": "dependency-receipts",
    "upstream-receipt/fail-changed-upstream-commit": "dependency-receipts",
    "upstream-receipt/fail-changed-upstream-digest": "dependency-receipts",
    "upstream-receipt/fail-quarantined-upstream": "dependency-receipts",
    "spent-patch/pass-spent-tag-stays-spent": "plan-tag",
    "spent-patch/fail-reuse-spent-tag": "plan-tag",
    "spent-patch/fail-move-or-delete-tag": "reconcile-ledger",
    "final-root-check/pass-root-checks-pass": "final-root-check",
    "final-root-check/fail-last-root-check-fails": "final-root-check",
    "publish-recovery/pass-lost-response-single-release": "recovery-gate",
    "publish-recovery/fail-bad-download-quarantine": "download-verify",
    "prepublication-quarantine/pass-prepublication-draft-quarantine": "prepublication-quarantine-gate",
    "prepublication-quarantine/fail-duplicate-draft-id": "prepublication-quarantine-gate",
    "prepublication-quarantine/fail-absent-draft-id": "prepublication-quarantine-gate",
    "prepublication-quarantine/fail-fabricated-quarantine-evidence": "prepublication-quarantine-gate",
    "disabled-workflow/pass-disabled-workflow-fails-closed": "disabled-workflow-gate",
    "disabled-workflow/fail-live-effect-path": "disabled-workflow-gate",
    "legacy-retirement/pass-retire-after-qualification": "legacy-retirement",
    "legacy-retirement/fail-retire-before-qualification": "legacy-retirement",
}


# ----------------------------------------------------------------------------------------------------------------
# Plan, time and file helpers
# ----------------------------------------------------------------------------------------------------------------


def parse_timestamp(value: object, label: str = "timestamp") -> datetime.datetime:
    if not isinstance(value, str) or protocol.TIMESTAMP_TEXT.fullmatch(value) is None:
        raise CanaryProblem(f"{label}: expected a UTC timestamp in YYYY-MM-DDTHH:MM:SSZ form")
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError as error:
        raise CanaryProblem(f"{label}: invalid timestamp {value!r}") from error


def format_timestamp(value: datetime.datetime) -> str:
    return value.astimezone(datetime.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def plus_seconds(value: str, seconds: int) -> str:
    return format_timestamp(parse_timestamp(value) + datetime.timedelta(seconds=seconds))


def parse_date(value: object, label: str = "date") -> datetime.date:
    if not isinstance(value, str) or protocol.DATE_TEXT.fullmatch(value) is None:
        raise CanaryProblem(f"{label}: expected a date in YYYY-MM-DD form")
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as error:
        raise CanaryProblem(f"{label}: invalid date {value!r}") from error


def date_of(value: str) -> str:
    return value[:10]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def canonical_digest(value: object) -> str:
    return sha256_bytes(canonical_bytes(value))


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def read_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def require_fields(value: object, label: str, required: set[str]) -> dict:
    if not isinstance(value, dict):
        raise CanaryProblem(f"{label}: expected an object")
    missing = sorted(required - set(value))
    if missing:
        raise CanaryProblem(f"{label}: missing required field(s) {', '.join(missing)}")
    unknown = sorted(set(value) - required)
    if unknown:
        raise CanaryProblem(f"{label}: unknown field(s) {', '.join(unknown)}")
    return value


def require_hex40(value: object, label: str) -> str:
    if not isinstance(value, str) or protocol.HEX40.fullmatch(value) is None:
        raise CanaryProblem(f"{label}: expected a full 40-character lowercase hex OID")
    return value


def require_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CanaryProblem(f"{label}: expected a non-empty string")
    return value


def make_plan(now: str, workflow_commit: str) -> dict:
    """Make the closed synthetic operator plan for the two disposable canary targets."""
    parse_timestamp(now, "now")
    require_hex40(workflow_commit, "workflow_commit")
    targets = [
        {
            "repository": "canary-lab/canary-public",
            "visibility": "public",
            "runner": "boxd-public",
            "profile": "plugin",
            "disposable": True,
            "product": False,
        },
        {
            "repository": "canary-lab/canary-private",
            "visibility": "private",
            "runner": "boxd",
            "profile": "plugin",
            "disposable": True,
            "product": False,
        },
    ]
    plan = {
        "schema": SCHEMA,
        "kind": PLAN_KIND,
        "central_workflow": {
            "repository": CENTRAL_REPOSITORY,
            "path": CENTRAL_PATH,
            "commit": workflow_commit,
        },
        "targets": targets,
        "authority": {
            "id": "canary-authority:local-001",
            "granted_by": POLICY_OWNER,
            "grantee": POLICY_OPERATOR,
            "purpose": "canary",
            "approved_workflow_commit": workflow_commit,
            "targets": sorted(item["repository"] for item in targets),
            "issued_at": now,
            "expires_at": plus_seconds(now, 86400),
        },
        "policy": {
            "workflow_issuer": "github",
            "caller_path": CALLER_PATH,
            "callee": {
                "repository": CENTRAL_REPOSITORY,
                "path": CENTRAL_PATH,
                "commit": workflow_commit,
            },
            "approved_owners": [POLICY_OWNER],
            "operator": POLICY_OPERATOR,
            "trusted_check_issuers": ["github-actions"],
            "exception_max_expiry": POLICY_EXCEPTION_MAX,
            "max_authority_seconds": 86400,
        },
        "evidence": {"classification": "restricted", "retention_days": 30},
        "scenarios": sorted(SCENARIOS),
    }
    validate_plan(plan)
    return plan


def validate_plan(plan: object) -> dict:
    """Validate the closed canary plan: isolated targets, separate authority and an approved central pin."""
    document = require_fields(
        plan,
        "plan",
        {"schema", "kind", "central_workflow", "targets", "authority", "policy", "evidence", "scenarios"},
    )
    if document["schema"] != SCHEMA or document["kind"] != PLAN_KIND:
        raise CanaryProblem("plan: unknown schema or kind")
    central = require_fields(
        document["central_workflow"], "plan.central_workflow", {"repository", "path", "commit"}
    )
    if central["repository"] != CENTRAL_REPOSITORY or central["path"] != CENTRAL_PATH:
        raise CanaryProblem("plan.central_workflow: unexpected central workflow repository or path")
    pin = require_hex40(central["commit"], "plan.central_workflow.commit")

    targets = document["targets"]
    if not isinstance(targets, list) or len(targets) < 2:
        raise CanaryProblem("plan.targets: expected at least the public and private canary targets")
    repositories: set[str] = set()
    visibilities: set[str] = set()
    for index, target in enumerate(targets):
        entry = require_fields(
            target,
            f"plan.targets[{index}]",
            {"repository", "visibility", "runner", "profile", "disposable", "product"},
        )
        repository = require_text(entry["repository"], f"plan.targets[{index}].repository")
        if protocol.REPOSITORY.fullmatch(repository) is None:
            raise CanaryProblem(f"plan.targets[{index}].repository: expected owner/name")
        owner, name = repository.split("/", 1)
        if owner in (".", "..") or name in (".", "..") or not name.startswith("canary-"):
            raise CanaryProblem(f"plan.targets[{index}]: {repository!r} is not a disposable canary repository")
        if repository in repositories:
            raise CanaryProblem(f"plan.targets[{index}]: duplicate repository {repository!r}")
        repositories.add(repository)
        visibility = entry["visibility"]
        runner = entry["runner"]
        if visibility not in ("public", "private"):
            raise CanaryProblem(f"plan.targets[{index}].visibility: expected public or private")
        expected_runner = "boxd-public" if visibility == "public" else "boxd"
        if runner != expected_runner:
            raise CanaryProblem(f"plan.targets[{index}].runner: {visibility} targets use {expected_runner}")
        if entry["profile"] not in protocol.PROFILES:
            raise CanaryProblem(f"plan.targets[{index}].profile: unknown release profile")
        if entry["disposable"] is not True or entry["product"] is not False:
            raise CanaryProblem(f"plan.targets[{index}]: canary targets must be disposable and not product repositories")
        visibilities.add(visibility)
    if visibilities != {"public", "private"}:
        raise CanaryProblem("plan.targets: both public and private canary targets are required")

    policy = require_fields(
        document["policy"],
        "plan.policy",
        {
            "workflow_issuer",
            "caller_path",
            "callee",
            "approved_owners",
            "operator",
            "trusted_check_issuers",
            "exception_max_expiry",
            "max_authority_seconds",
        },
    )
    require_text(policy["workflow_issuer"], "plan.policy.workflow_issuer")
    if not isinstance(policy["caller_path"], str) or protocol.WORKFLOW_PATH.fullmatch(policy["caller_path"]) is None:
        raise CanaryProblem("plan.policy.caller_path: expected a workflow path")
    callee = require_fields(policy["callee"], "plan.policy.callee", {"repository", "path", "commit"})
    if callee != central:
        raise CanaryProblem("plan.policy.callee: must equal the approved central workflow pin")
    if not isinstance(policy["approved_owners"], list) or not policy["approved_owners"]:
        raise CanaryProblem("plan.policy.approved_owners: expected at least one owner or delegate")
    for owner in policy["approved_owners"]:
        require_text(owner, "plan.policy.approved_owners entry")
    if len(set(policy["approved_owners"])) != len(policy["approved_owners"]):
        raise CanaryProblem("plan.policy.approved_owners: duplicate owner or delegate")
    operator = require_text(policy["operator"], "plan.policy.operator")
    if operator in policy["approved_owners"]:
        raise CanaryProblem("plan.policy: operator must be separate from approved owners")
    if not isinstance(policy["trusted_check_issuers"], list) or not policy["trusted_check_issuers"]:
        raise CanaryProblem("plan.policy.trusted_check_issuers: expected at least one trusted issuer")
    for issuer in policy["trusted_check_issuers"]:
        require_text(issuer, "plan.policy.trusted_check_issuers entry")
    parse_date(policy["exception_max_expiry"], "plan.policy.exception_max_expiry")
    max_seconds = policy["max_authority_seconds"]
    if not isinstance(max_seconds, int) or isinstance(max_seconds, bool) or max_seconds <= 0:
        raise CanaryProblem("plan.policy.max_authority_seconds: expected a positive integer")

    authority = require_fields(
        document["authority"],
        "plan.authority",
        {
            "id",
            "granted_by",
            "grantee",
            "purpose",
            "approved_workflow_commit",
            "targets",
            "issued_at",
            "expires_at",
        },
    )
    require_text(authority["id"], "plan.authority.id")
    grantor = require_text(authority["granted_by"], "plan.authority.granted_by")
    grantee = require_text(authority["grantee"], "plan.authority.grantee")
    if grantor == grantee:
        raise CanaryProblem("plan.authority: running canary workflows requires separate authority from the operator")
    if grantor not in policy["approved_owners"]:
        raise CanaryProblem("plan.authority.granted_by: grantor is not an approved owner or delegate")
    if grantee != operator:
        raise CanaryProblem("plan.authority.grantee: grantee is not the plan operator identity")
    if authority["purpose"] != "canary":
        raise CanaryProblem("plan.authority.purpose: expected canary")
    if authority["approved_workflow_commit"] != pin:
        raise CanaryProblem("plan.authority: approved workflow commit does not match the central pin")
    if not isinstance(authority["targets"], list) or set(authority["targets"]) != repositories:
        raise CanaryProblem("plan.authority.targets: must name exactly the canary plan targets")
    if len(set(authority["targets"])) != len(authority["targets"]):
        raise CanaryProblem("plan.authority.targets: duplicate target")
    issued = parse_timestamp(authority["issued_at"], "plan.authority.issued_at")
    expires = parse_timestamp(authority["expires_at"], "plan.authority.expires_at")
    if expires <= issued:
        raise CanaryProblem("plan.authority: expiry must be after issue")
    if (expires - issued).total_seconds() > max_seconds:
        raise CanaryProblem("plan.authority: expiry exceeds the bounded authority window")

    evidence = require_fields(document["evidence"], "plan.evidence", {"classification", "retention_days"})
    if evidence["classification"] != "restricted":
        raise CanaryProblem("plan.evidence.classification: restricted evidence is required")
    retention = evidence["retention_days"]
    if not isinstance(retention, int) or isinstance(retention, bool) or retention <= 0:
        raise CanaryProblem("plan.evidence.retention_days: expected a positive integer")

    if document["scenarios"] != sorted(SCENARIOS):
        raise CanaryProblem("plan.scenarios: must list the closed canary scenario set")
    return document


def plan_target(plan: dict, visibility: str) -> dict:
    for target in plan["targets"]:
        if target["visibility"] == visibility:
            return copy.deepcopy(target)
    raise CanaryProblem(f"plan has no {visibility} target")


# ----------------------------------------------------------------------------------------------------------------
# Real local git, checksum and minisign helpers
# ----------------------------------------------------------------------------------------------------------------


def find_minisign(explicit: str | None = None) -> str | None:
    candidates = [explicit, os.environ.get("RELEASE_CANARY_MINISIGN"), os.environ.get("MINISIGN")]
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which("minisign")


def _git_env() -> dict:
    env = dict(os.environ)
    env.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_AUTHOR_NAME": "Canary Synthetic",
            "GIT_AUTHOR_EMAIL": "canary@example.invalid",
            "GIT_COMMITTER_NAME": "Canary Synthetic",
            "GIT_COMMITTER_EMAIL": "canary@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-22T12:00:00 +0000",
            "GIT_COMMITTER_DATE": "2026-12-22T12:00:00 +0000",
        }
    )
    return env


def git(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=_git_env(), capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        raise CanaryProblem(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def init_product_repo(case_dir: Path, repository: str, version: str, pin: str, exception: dict | None = None) -> dict:
    repo_dir = case_dir / "repo"
    remote_dir = case_dir / "remote.git"
    repo_dir.mkdir(parents=True, exist_ok=True)
    remote_dir.mkdir(parents=True, exist_ok=True)
    git(remote_dir, "init", "-q", "--bare")
    git(remote_dir, "symbolic-ref", "HEAD", "refs/heads/master")
    git(repo_dir, "init", "-q", "-b", "master")
    files = {
        "package.json": (json.dumps({"name": repository.split("/", 1)[1], "version": version}, indent=2) + "\n").encode(),
        CALLER_PATH: (
            "name: release\n"
            "on:\n"
            "  push:\n"
            "    tags: [\"beta-v0.0.*\"]\n"
            "jobs:\n"
            "  release:\n"
            f"    uses: {CENTRAL_REPOSITORY}/{CENTRAL_PATH}@{pin}\n"
        ).encode(),
    }
    if exception is not None:
        files["security/release-exception.json"] = (json.dumps(exception, indent=2, sort_keys=True) + "\n").encode()
    for name, data in files.items():
        path = repo_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    git(repo_dir, "add", "-A")
    git(repo_dir, "commit", "-q", "-m", "synthetic canary commit")
    commit = git(repo_dir, "rev-parse", "HEAD")
    git(repo_dir, "remote", "add", "origin", "../remote.git")
    git(repo_dir, "push", "-q", "origin", "master")
    git(repo_dir, "update-ref", "refs/remotes/origin/master", commit)
    return {"repo": repo_dir, "remote": remote_dir, "commit": commit}


def commit_version(repo_info: dict, version: str, extra: dict | None = None) -> str:
    repo_dir = repo_info["repo"]
    package = repo_dir / "package.json"
    package.write_text(
        json.dumps({"name": json.loads(package.read_text(encoding="utf-8"))["name"], "version": version}, indent=2)
        + "\n",
        encoding="utf-8",
    )
    for name, data in (extra or {}).items():
        path = repo_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    git(repo_dir, "add", "-A")
    git(repo_dir, "commit", "-q", "-m", f"synthetic canary {version}")
    commit = git(repo_dir, "rev-parse", "HEAD")
    git(repo_dir, "push", "-q", "origin", "master")
    git(repo_dir, "update-ref", "refs/remotes/origin/master", commit)
    return commit


def add_tag(repo_info: dict, tag: str) -> dict:
    repo_dir = repo_info["repo"]
    remote_dir = repo_info["remote"]
    git(repo_dir, "tag", "-a", tag, "-m", tag)
    git(repo_dir, "push", "-q", "origin", f"refs/tags/{tag}")
    tag_object = git(remote_dir, "rev-parse", f"refs/tags/{tag}")
    peeled = git(remote_dir, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    if git(remote_dir, "cat-file", "-t", f"refs/tags/{tag}") != "tag":
        raise CanaryProblem(f"tag {tag!r} is not annotated")
    return {"tag": tag, "tag_object": tag_object, "commit": peeled}


def generate_signer(workdir: Path, binary: str) -> dict:
    pub = workdir / "release.pub"
    secret = workdir / "release.key"
    result = subprocess.run(
        [binary, "-G", "-W", "-p", str(pub), "-s", str(secret)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise CanaryProblem(f"minisign key generation failed: {result.stderr.strip()}")
    return {
        "binary": binary,
        "secret": str(secret),
        "public_bytes": pub.read_bytes(),
    }


def sign_checksums(signer: dict, sums_path: Path, comment: str) -> bytes:
    result = subprocess.run(
        [signer["binary"], "-S", "-W", "-s", signer["secret"], "-m", str(sums_path), "-t", comment],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise CanaryProblem(f"minisign signing failed: {result.stderr.strip()}")
    signature = Path(str(sums_path) + ".minisig")
    if not signature.is_file():
        raise CanaryProblem("minisign did not write SHA256SUMS.minisig")
    return signature.read_bytes()


def verify_checksums(binary: str | None, public_path: Path, sums_path: Path) -> tuple[bool, str]:
    if not binary or not Path(binary).is_file():
        return False, "minisign executable is missing"
    if not public_path.is_file():
        return False, "synthetic public key is missing"
    result = subprocess.run(
        [binary, "-V", "-p", str(public_path), "-m", str(sums_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0, (result.stdout + result.stderr).strip()


# ----------------------------------------------------------------------------------------------------------------
# Shared contract document builders using the real #30 positive vectors and validators
# ----------------------------------------------------------------------------------------------------------------


def positive_templates() -> dict:
    path = Path(__file__).resolve().parent / "release-contract" / "vectors" / "positive.json"
    document = read_json(path)
    return {case["id"]: case for case in document["cases"]}


def template_document(case_id: str) -> dict:
    return copy.deepcopy(positive_templates()[case_id]["document"])


def make_inventory(
    repository: str,
    dependencies: list[str] | None = None,
    *,
    version: str = "0.0.0-beta",
) -> dict:
    inventory = template_document("inventory/valid")
    base = next(item for item in inventory["repositories"] if item["repository"] == "example/plugin")
    entry = copy.deepcopy(base)
    required_checks = [
        {"name": "ci", "issuer": "github-actions", "category": "ci"},
        {"name": "check-plugin-conformance", "issuer": "github-actions", "category": "plugin-conformance"},
        {"name": "check-plugin-install", "issuer": "github-actions", "category": "plugin-install"},
    ]
    entry.update(
        {
            "repository": repository,
            "owner": "canary-lab",
            "disposition": "releasing",
            "profile": "plugin",
            "version_source": {"file": "package.json", "field": "version"},
            "targets": ["universal"],
            "required_checks": required_checks,
            "trusted_issuers": ["github-actions"],
            "required_images": [],
            "repository_dependencies": list(dependencies or []),
            "mirror": {"required": False, "mode": "none"},
        }
    )
    for key in ("required_roles", "required_files", "outputs"):
        entry.pop(key, None)
    # Bridge the revised #30 inventory interface: older branches name roles and files separately, while the newer
    # iteration pins the exact output name, role and target set.
    if "outputs" in protocol.INVENTORY_ENTRY_SCHEMA["required"]:
        entry["outputs"] = [
            {"name": name, "role": role, "target": "universal"}
            for name, role in (
                ("canary-plugin.tgz", "tarball"),
                ("conformance.json", "conformance"),
                ("coverage.json", "coverage"),
                ("evaluation.json", "evaluation"),
            )
        ]
    else:
        entry["required_roles"] = ["tarball", "conformance", "coverage", "evaluation"]
        entry["required_files"] = [
            "canary-plugin.tgz",
            "conformance.json",
            "coverage.json",
            "evaluation.json",
        ]
    document = {"schema": "release-inventory.v1", "repositories": [entry]}
    protocol.validate_inventory(document)
    return document


def default_payloads(repository: str, tag: str, version: str) -> dict:
    tarball = f"canary tarball {repository} {tag} {version}\n".encode()
    return {
        "canary-plugin.tgz": {
            "role": "tarball",
            "data": tarball,
        },
        "conformance.json": {
            "role": "conformance",
            "data": (json.dumps({"schema": "canary-conformance.v1", "repository": repository, "tag": tag}, sort_keys=True) + "\n").encode(),
        },
        "coverage.json": {
            "role": "coverage",
            "data": (json.dumps({"schema": "canary-coverage.v1", "repository": repository, "tag": tag}, sort_keys=True) + "\n").encode(),
        },
        "evaluation.json": {
            "role": "evaluation",
            "data": (json.dumps({"schema": "canary-evaluation.v1", "repository": repository, "tag": tag}, sort_keys=True) + "\n").encode(),
        },
    }


def build_release_bundle(
    plan: dict,
    repository: str,
    tag: str,
    version: str,
    commit: str,
    inventory: dict,
    signing_mode: str,
    exception: dict | None,
    signer: dict | None,
    *,
    at: str,
    payload_names: list[str] | None = None,
    extra_assets: dict[str, bytes] | None = None,
    remove_assets: list[str] | None = None,
    mutate_manifest=None,
    validate: bool = True,
) -> dict:
    """Build a release.v1 manifest and sealed-bundle.v1 from real bytes, using the #30 schemas."""
    manifest = template_document("release/plugin-valid")
    payloads_all = default_payloads(repository, tag, version)
    chosen = payload_names if payload_names is not None else sorted(payloads_all)
    payload_files: dict[str, bytes] = {}
    manifest_files = []
    for name in chosen:
        if name not in payloads_all:
            raise CanaryProblem(f"unknown synthetic payload {name!r}")
        item = payloads_all[name]
        data = item["data"]
        payload_files[name] = data
        manifest_files.append(
            {
                "name": name,
                "bytes": len(data),
                "sha256": sha256_bytes(data),
                "role": item["role"],
                "target": "universal",
            }
        )
    manifest.update(
        {
            "schema": "release.v1",
            "repository": repository,
            "tag": tag,
            "version": version,
            "commit": commit,
            "profile": "plugin",
            "channel": "beta",
            "workflow": {
                "repository": CENTRAL_REPOSITORY,
                "path": CENTRAL_PATH,
                "commit": plan["central_workflow"]["commit"],
            },
            "version_source": {"file": "package.json", "field": "version"},
            "build": {"toolchain": ["python@3.12"], "provenance": {"run_id": 101, "attempt": 1}},
            "signing": {
                "disposition": "minisign" if signing_mode == "minisign" else "exception",
                "exception": copy.deepcopy(exception) if signing_mode != "minisign" else None,
            },
            "checks": [
                {
                    "name": "ci",
                    "issuer": "github-actions",
                    "category": "ci",
                    "conclusion": "success",
                    "run_id": 101,
                    "attempt": 1,
                },
                {
                    "name": "check-plugin-conformance",
                    "issuer": "github-actions",
                    "category": "plugin-conformance",
                    "conclusion": "success",
                    "run_id": 102,
                    "attempt": 1,
                },
                {
                    "name": "check-plugin-install",
                    "issuer": "github-actions",
                    "category": "plugin-install",
                    "conclusion": "success",
                    "run_id": 103,
                    "attempt": 1,
                },
            ],
            "targets": ["universal"],
            "files": sorted(manifest_files, key=lambda item: item["name"]),
            "images": [],
            "dependencies": [],
            "sbom": None,
            "pack_digest": None,
        }
    )
    tarball_entry = next((item for item in manifest["files"] if item["role"] == "tarball"), None)
    manifest["pack_digest"] = tarball_entry["sha256"] if tarball_entry else sha256_bytes(b"missing tarball")
    if mutate_manifest is not None:
        mutate_manifest(manifest)

    # #30 binds the exact canonical UTF-8 bytes of release.json (sorted keys, compact separators, one final newline).
    release_json = protocol.canonical_release_bytes(manifest)
    assets: dict[str, bytes] = dict(payload_files)
    if extra_assets:
        assets.update({name: bytes(data) for name, data in extra_assets.items()})
    for name in remove_assets or []:
        assets.pop(name, None)
    assets["release.json"] = release_json
    sums_names = sorted(name for name in assets if name not in ("SHA256SUMS", "SHA256SUMS.minisig"))
    sums_lines = []
    for name in sums_names:
        sums_lines.append(f"{sha256_bytes(assets[name])}  {name}\n")
    assets["SHA256SUMS"] = "".join(sums_lines).encode("utf-8")

    if signing_mode == "minisign":
        if signer is None:
            raise CanaryProblem("a synthetic signer is required for a signed bundle")
        with tempfile.TemporaryDirectory(prefix="release-canary-sign-") as temporary:
            sums_path = Path(temporary) / "SHA256SUMS"
            sums_path.write_bytes(assets["SHA256SUMS"])
            assets["SHA256SUMS.minisig"] = sign_checksums(signer, sums_path, f"{repository} {tag}")

    bundle = template_document("bundle/signed-valid")
    files = [
        {"name": name, "bytes": len(data), "sha256": sha256_bytes(data)}
        for name, data in sorted(assets.items())
    ]
    bundle.update(
        {
            "schema": "sealed-bundle.v1",
            "repository": repository,
            "tag": tag,
            "version": version,
            "commit": commit,
            "profile": "plugin",
            "channel": "beta",
            "workflow": copy.deepcopy(manifest["workflow"]),
            "release_manifest_sha256": sha256_bytes(release_json),
            "files": files,
            "bundle_digest": protocol.bundle_digest(files),
            "signing": {
                "disposition": "signed" if signing_mode == "minisign" else "exception",
                "signature": "SHA256SUMS.minisig" if signing_mode == "minisign" else None,
                "exception": copy.deepcopy(exception) if signing_mode != "minisign" else None,
            },
        }
    )
    if validate:
        protocol.validate_release(manifest, inventory=inventory, as_of=date_of(at))
        protocol.validate_bundle(bundle, as_of=date_of(at))
        protocol.validate_release_against_bundle(manifest, bundle, as_of=date_of(at))
    return {"manifest": manifest, "seal": bundle, "assets": assets}


def build_receipt(
    bundle: dict,
    release_id: int,
    tag_object: str,
    verified_at: str,
    verifier: str,
    state: str = "verified",
    validate: bool = True,
) -> dict:
    receipt = template_document("receipt/verified-valid")
    assets = []
    for index, entry in enumerate(bundle["files"], start=1):
        assets.append(
            {
                "name": entry["name"],
                "id": index,
                "bytes": entry["bytes"],
                "sha256": entry["sha256"],
            }
        )
    receipt.update(
        {
            "schema": "publication-receipt.v1",
            "repository": bundle["repository"],
            "tag": bundle["tag"],
            "version": bundle["version"],
            "commit": bundle["commit"],
            "profile": bundle["profile"],
            "tag_object": tag_object,
            "release": {
                "id": release_id,
                "tag": bundle["tag"],
                "draft": False,
                "prerelease": True,
                "latest": False,
            },
            "manifest_sha256": bundle["release_manifest_sha256"],
            "bundle_digest": bundle["bundle_digest"],
            "assets": assets,
            "state": state,
            "verified_at": verified_at,
            "verifier": verifier,
        }
    )
    if validate:
        protocol.validate_receipt(receipt, bundle=bundle, as_of=date_of(verified_at))
        if state == "verified":
            protocol.validate_verified_receipt(receipt, bundle=bundle, as_of=date_of(verified_at))
    return receipt


def approval_dependencies(manifest: dict, inventory: dict) -> dict:
    """The exact dependency set an approval binds: inventory repositories plus manifest artifacts."""
    artifacts = [
        {"name": item["name"], "version": item["version"]}
        for item in manifest.get("dependencies", [])
    ]
    artifacts.sort(key=lambda item: (item["name"], item["version"]))
    entry = next(
        (
            item for item in inventory.get("repositories", [])
            if isinstance(item, dict) and item.get("repository") == manifest.get("repository")
        ),
        {},
    )
    repositories = sorted(entry.get("repository_dependencies", []))
    return {"repositories": repositories, "artifacts": artifacts}


def make_approval(
    plan: dict,
    inventory: dict,
    manifest: dict,
    repository: str,
    tag: str,
    version: str,
    commit: str,
    seal_digest: str,
    at: str,
    *,
    status: str = "current",
    expires_seconds: int = 7200,
    approver: str | None = None,
) -> dict:
    approved_at = at
    return {
        "schema": "canary-approval.v1",
        "operator": plan["authority"]["grantee"],
        "approver": approver or POLICY_OWNER,
        "repository": repository,
        "tag": tag,
        "version": version,
        "commit": commit,
        "seal_digest": seal_digest,
        "dependencies": approval_dependencies(manifest, inventory),
        "policy": copy.deepcopy(plan["policy"]),
        "checks": copy.deepcopy(manifest["checks"]),
        "approved_at": approved_at,
        "expires_at": plus_seconds(at, expires_seconds),
        "status": status,
    }


def make_exception(now: str, *, expired: bool = False, missing_fields: bool = False) -> dict | None:
    if missing_fields:
        return None
    today = parse_date(date_of(now))
    expires = today - datetime.timedelta(days=1) if expired else today + datetime.timedelta(days=7)
    return {
        "id": "canary-exception:001",
        "owner": POLICY_OWNER,
        "reason": "Reviewed bounded exception for a synthetic canary without a signing key.",
        "expires": expires.isoformat(),
    }


def write_tag_docs(
    case_dir: Path,
    tag: str,
    built: dict,
    *,
    receipt: dict | None = None,
    approval: dict | None = None,
    exception: dict | None = None,
) -> None:
    directory = case_dir / "store" / "tags" / tag
    assets_dir = directory / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    for name, data in built["assets"].items():
        (assets_dir / name).write_bytes(data)
    (directory / "manifest.json").write_bytes(built["assets"]["release.json"])
    write_json(directory / "seal.json", built["seal"])
    if receipt is not None:
        write_json(directory / "receipt.json", receipt)
    if approval is not None:
        write_json(directory / "approval.json", approval)
    if exception is not None:
        write_json(directory / "exception.json", exception)


def write_attempt_docs(
    case_dir: Path,
    tag: str,
    built: dict,
    *,
    assets: dict[str, bytes] | None = None,
    manifest: dict | None = None,
) -> Path:
    directory = case_dir / "store" / "attempts" / tag
    assets_dir = directory / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    chosen_assets = assets if assets is not None else built["assets"]
    for name, data in chosen_assets.items():
        (assets_dir / name).write_bytes(data)
    release_bytes = chosen_assets.get("release.json")
    if release_bytes is not None:
        (directory / "manifest.json").write_bytes(release_bytes)
    elif manifest is not None:
        write_json(directory / "manifest.json", manifest)
    if "seal" in built:
        write_json(directory / "seal.json", built["seal"])
    return directory


def write_remote_release(
    case_dir: Path,
    release_id: int,
    tag: str,
    *,
    state: str,
    draft: bool,
    prerelease: bool,
    latest: bool,
    owner_run: str,
    owner_workflow: str,
    assets: dict[str, bytes],
    corrupt_name: str | None = None,
    notes: str = "Synthetic canary release",
    id_base: int = 1,
) -> dict:
    directory = case_dir / "store" / "releases"
    directory.mkdir(parents=True, exist_ok=True)
    asset_dir = directory / tag / "assets"
    asset_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for index, name in enumerate(sorted(assets)):
        data = assets[name]
        records.append(
            {
                "id": id_base + index,
                "name": name,
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
        )
        (asset_dir / name).write_bytes(data)
    if corrupt_name is not None:
        path = asset_dir / corrupt_name
        if not path.is_file():
            raise CanaryProblem(f"cannot corrupt missing release asset {corrupt_name!r}")
        data = bytearray(path.read_bytes())
        data[0] = data[0] ^ 1
        path.write_bytes(bytes(data))
    record = {
        "schema": "canary-remote-release.v1",
        "id": release_id,
        "tag": tag,
        "draft": draft,
        "prerelease": prerelease,
        "latest": latest,
        "state": state,
        "owner_run": owner_run,
        "owner_workflow": owner_workflow,
        "notes": notes,
        "assets": records,
    }
    write_json(directory / f"{tag}.json", record)
    return record


def write_mirror(case_dir: Path, tag: str, assets: dict[str, bytes]) -> None:
    """Create the mirror once. A pre-existing destination is a collision and is never overwritten."""
    directory = case_dir / "store" / "mirror" / tag
    target = directory / "assets"
    if directory.exists():
        raise CanaryProblem("mirror collision refused: destination already exists in create-only mode")
    target.mkdir(parents=True, exist_ok=False)
    try:
        for name, data in assets.items():
            (target / name).write_bytes(data)
    except Exception:
        shutil.rmtree(directory, ignore_errors=True)
        raise


def write_mirror_collision(case_dir: Path, tag: str, name: str, foreign: bytes, assets: dict[str, bytes]) -> None:
    directory = case_dir / "store" / "mirror" / tag
    target = directory / "assets"
    target.mkdir(parents=True, exist_ok=True)
    for asset_name, data in assets.items():
        if asset_name != name:
            (target / asset_name).write_bytes(data)
    (target / name).write_bytes(foreign)
    write_json(
        directory / "collision.json",
        {
            "schema": "canary-mirror-collision.v1",
            "tag": tag,
            "name": name,
            "preexisting": {"bytes": len(foreign), "sha256": sha256_bytes(foreign)},
            "create_only": True,
        },
    )


def write_dependencies(
    case_dir: Path,
    plan: dict,
    signer: dict | None,
    mode: str,
    at: str,
) -> dict:
    """Make a synthetic upstream release, staged dependency lock and receipt, with a controlled fault."""
    upstream_repo = "canary-lab/canary-upstream"
    tag = "beta-v0.0.0"
    version = "0.0.0-beta"
    commit = "c" * 40
    tag_object = "d" * 40
    inventory = make_inventory(upstream_repo)
    upstream = build_release_bundle(
        plan,
        upstream_repo,
        tag,
        version,
        commit,
        inventory,
        "minisign",
        None,
        signer,
        at=at,
        validate=True,
    )
    receipt = build_receipt(
        upstream["seal"],
        77,
        tag_object,
        at,
        IDENTITIES["verify"],
        state="quarantined" if mode == "quarantine" else "verified",
        validate=True,
    )
    lock = template_document("staged-dependency/valid")
    lock.update(
        {
            "schema": "staged-dependency.v1",
            "repository": upstream_repo,
            "tag": tag,
            "version": version,
            "commit": commit,
            "release_manifest_sha256": upstream["seal"]["release_manifest_sha256"],
            "assets": [
                {"name": item["name"], "bytes": item["bytes"], "sha256": item["sha256"]}
                for item in upstream["seal"]["files"]
            ],
        }
    )
    protocol.validate_staged_dependency(lock)
    if mode == "changed-commit":
        receipt["commit"] = "e" * 40
    elif mode == "changed-digest":
        receipt["assets"][1]["sha256"] = "f" * 64
        # The receipt remains internally canonical for its own asset list; the cross-check against the lock fails.
        receipt["bundle_digest"] = protocol.bundle_digest(receipt["assets"])
    elif mode == "quarantine":
        pass
    elif mode != "valid":
        raise CanaryProblem(f"unknown dependency fault mode {mode!r}")
    # The receipt schema still validates with each controlled fault; cross-checking the lock fails.
    protocol.validate_receipt(receipt, as_of=date_of(at))
    directory = case_dir / "store" / "dependencies"
    write_json(directory / "lock.json", lock)
    write_json(directory / "receipt.json", receipt)
    upstream_assets = directory / "upstream-assets"
    upstream_assets.mkdir(parents=True, exist_ok=True)
    for name, data in upstream["assets"].items():
        (upstream_assets / name).write_bytes(data)
    return {"lock": lock, "receipt": receipt, "upstream": upstream, "repository": upstream_repo}


def make_qualification(
    information: dict,
    evidence: dict[str, str],
    *,
    at: str,
    complete: bool,
) -> dict:
    """Build a qualification bound to the actual replacement receipt and actual case evidence digests."""
    receipt = information["receipt"]
    seal = information["built"]["seal"]
    tag_info = information["tag_info"]
    coverage: dict[str, dict[str, dict]] = {}
    for scenario, controls in QUALIFICATION_CONTROLS.items():
        coverage[scenario] = {}
        for control in controls:
            key = f"{scenario}/{control}"
            digest = evidence.get(key)
            status = "verified" if digest is not None else "missing"
            if not complete and scenario == "publish-recovery" and control == "fail-bad-download-quarantine":
                status = "missing"
            coverage[scenario][control] = {
                "status": status,
                "evidence_sha256": digest if digest is not None else "0" * 64,
            }
    return {
        "schema": QUALIFICATION_KIND,
        "schema_version": QUALIFICATION_VERSION,
        "qualified_at": at,
        "expires_at": plus_seconds(at, QUALIFICATION_MAX_AGE_SECONDS),
        "complete": complete,
        "replacement": {
            "tag": receipt["tag"],
            "version": receipt["version"],
            "commit": tag_info["commit"],
            "tag_object": tag_info["tag_object"],
            "release_id": receipt["release"]["id"],
            "bundle_digest": receipt["bundle_digest"],
            "manifest_sha256": receipt["manifest_sha256"],
            "receipt_state": receipt["state"],
            "receipt_sha256": canonical_digest(receipt),
        },
        "coverage": coverage,
    }


def qualification_problems(qualification: object, at: str) -> list[str]:
    problems: list[str] = []
    if not isinstance(qualification, dict):
        return ["qualification record is missing or not an object"]
    required = {"schema", "schema_version", "qualified_at", "expires_at", "complete", "replacement", "coverage"}
    if set(qualification) != required:
        return ["qualification fields do not match the closed schema"]
    if qualification.get("schema") != QUALIFICATION_KIND:
        problems.append("qualification has an unknown schema")
    if qualification.get("schema_version") != QUALIFICATION_VERSION:
        problems.append("qualification has an unknown schema version")
    if qualification.get("complete") is not True:
        problems.append("qualification is not complete")
    try:
        qualified_at = parse_timestamp(qualification.get("qualified_at"), "qualification.qualified_at")
        expires_at = parse_timestamp(qualification.get("expires_at"), "qualification.expires_at")
        case_at = parse_timestamp(at, "case.at")
        if expires_at <= qualified_at:
            problems.append("qualification expiry is not after qualification")
        if (expires_at - qualified_at).total_seconds() > QUALIFICATION_MAX_AGE_SECONDS:
            problems.append("qualification exceeds the bounded current-evidence window")
        if not (qualified_at <= case_at <= expires_at):
            problems.append("qualification is stale or not yet current at the retirement time")
    except CanaryProblem as error:
        problems.append(str(error))
    replacement = qualification.get("replacement")
    replacement_fields = {
        "tag", "version", "commit", "tag_object", "release_id", "bundle_digest",
        "manifest_sha256", "receipt_state", "receipt_sha256",
    }
    if not isinstance(replacement, dict) or set(replacement) != replacement_fields:
        problems.append("qualification replacement does not match the closed schema")
    else:
        try:
            protocol.validate_tag_and_version(replacement["tag"], replacement["version"])
        except (protocol.Problem, KeyError, TypeError) as error:
            problems.append(f"qualification replacement tag or version is invalid: {error}")
        for field in ("commit", "tag_object"):
            if not isinstance(replacement.get(field), str) or protocol.HEX40.fullmatch(replacement[field]) is None:
                problems.append(f"qualification replacement {field} is not a full 40-character OID")
        for field in ("bundle_digest", "manifest_sha256", "receipt_sha256"):
            if not isinstance(replacement.get(field), str) or protocol.HEX64.fullmatch(replacement[field]) is None:
                problems.append(f"qualification replacement {field} is not a SHA-256 digest")
        release_id = replacement.get("release_id")
        if not isinstance(release_id, int) or isinstance(release_id, bool) or release_id < 1:
            problems.append("qualification replacement release id is invalid")
        if replacement.get("receipt_state") != "verified":
            problems.append(
                f"qualification replacement receipt state is {replacement.get('receipt_state')!r}, not verified"
            )
    coverage = qualification.get("coverage")
    if not isinstance(coverage, dict) or set(coverage) != set(QUALIFICATION_CONTROLS):
        problems.append("qualification coverage does not name the exact required scenario set")
    else:
        for scenario, controls in QUALIFICATION_CONTROLS.items():
            entries = coverage.get(scenario)
            if not isinstance(entries, dict) or set(entries) != set(controls):
                problems.append(f"qualification coverage for {scenario} does not name the exact control set")
                continue
            for control in controls:
                entry = entries.get(control)
                if not isinstance(entry, dict) or set(entry) != {"status", "evidence_sha256"}:
                    problems.append(f"qualification coverage entry {scenario}/{control} does not match the closed schema")
                    continue
                if entry.get("status") != "verified":
                    problems.append(f"qualification gap at {scenario}/{control}: {entry.get('status')!r}")
                if not isinstance(entry.get("evidence_sha256"), str) or protocol.HEX64.fullmatch(entry["evidence_sha256"]) is None:
                    problems.append(f"qualification coverage {scenario}/{control} has no evidence digest")
    return problems


def replacement_problems(case_dir: Path, qualification: object, at: str) -> list[str]:
    """Check that the qualification still names the current, independently verified replacement release."""
    problems: list[str] = []
    if not isinstance(qualification, dict):
        return ["qualification record is missing or not an object"]
    replacement = qualification.get("replacement")
    if not isinstance(replacement, dict):
        return ["qualification replacement is missing"]
    tag = replacement.get("tag")
    if not isinstance(tag, str):
        return ["qualification replacement tag is missing"]
    store = case_dir / "store"
    try:
        ledger = protocol.validate_ledger(read_json(store / "ledger.json"))
        inventory = protocol.validate_inventory(read_json(store / "inventory.json"))
        manifest = read_json(store / "tags" / tag / "manifest.json")
        seal = read_json(store / "tags" / tag / "seal.json")
        receipt = read_json(store / "tags" / tag / "receipt.json")
        protocol.validate_release(manifest, inventory=inventory, as_of=date_of(at))
        protocol.validate_bundle(seal, as_of=date_of(at))
        protocol.validate_release_against_bundle(manifest, seal, as_of=date_of(at))
        protocol.validate_verified_receipt(receipt, bundle=seal, as_of=date_of(at))
        release = read_json(store / "releases" / f"{tag}.json")
    except (OSError, json.JSONDecodeError, protocol.Problem, KeyError) as error:
        return [f"qualification replacement is not a current verified release: {error}"]
    entries = [entry for entry in ledger["entries"] if entry["tag"] == tag]
    if len(entries) != 1 or entries[0]["state"] != "verified" or entries[0]["release_id"] != release.get("id"):
        problems.append("qualification replacement tag is not verified in the current ledger")
    if release.get("state") != "published" or release.get("draft") is not False:
        problems.append("qualification replacement Release is not currently published")
    if entries and entries[0]["tag_object"] != replacement.get("tag_object"):
        problems.append("qualification replacement tag object is stale")
    if entries and entries[0]["commit"] != replacement.get("commit"):
        problems.append("qualification replacement commit is stale")
    if receipt.get("tag_object") != replacement.get("tag_object"):
        problems.append("qualification replacement receipt tag object is stale")
    for field in ("tag", "version", "commit"):
        if receipt.get(field) != replacement.get(field):
            problems.append(f"qualification replacement {field} differs from the verified receipt")
        if manifest.get(field) != replacement.get(field):
            problems.append(f"qualification replacement {field} differs from the sealed manifest")
    if entries and entries[0].get("version") != replacement.get("version"):
        problems.append("qualification replacement version differs from the ledger")
    if receipt.get("bundle_digest") != replacement.get("bundle_digest") or seal.get("bundle_digest") != replacement.get("bundle_digest"):
        problems.append("qualification replacement bundle digest is stale")
    if receipt.get("manifest_sha256") != replacement.get("manifest_sha256"):
        problems.append("qualification replacement manifest digest is stale")
    if receipt.get("release", {}).get("id") != replacement.get("release_id"):
        problems.append("qualification replacement Release id is stale")
    if receipt.get("state") != "verified" or replacement.get("receipt_state") != receipt.get("state"):
        problems.append("qualification replacement receipt is not currently verified")
    if canonical_digest(receipt) != replacement.get("receipt_sha256"):
        problems.append("qualification replacement receipt digest is stale")
    remote_tags = {}
    try:
        remote_refs = protocol.git_remote_refs(case_dir / "remote.git")
        for ref in remote_refs:
            remote_tags[ref["name"]] = ref
        protocol.reconcile_ledger(ledger, remote_refs)
    except (protocol.Problem, CanaryProblem, OSError) as error:
        problems.append(f"qualification replacement remote refs are not current: {error}")
    else:
        if tag not in remote_tags:
            problems.append("qualification replacement remote tag is missing")
        elif remote_tags[tag].get("peeled_commit") != replacement.get("commit"):
            problems.append("qualification replacement remote peeled commit is stale")
    return problems


def coverage_binding_problems(
    case_dir: Path,
    qualification: object,
    *,
    plan: dict | None = None,
    run_doc: dict | None = None,
    minisign: str | None = None,
    verified_cache: dict[str, dict] | None = None,
) -> list[str]:
    """Independently verify every prerequisite case and rederive qualification coverage digests."""
    problems: list[str] = []
    resolved = case_dir.resolve()
    if (
        resolved.parent.name != "legacy-retirement"
        or resolved.parent.parent.name != "cases"
        or resolved.name not in ("pass-retire-after-qualification", "fail-retire-before-qualification")
    ):
        return ["retirement case directory is not in the canonical cases/legacy-retirement directory"]
    root = resolved.parents[2]
    if not isinstance(qualification, dict):
        return ["qualification record is missing for independent coverage digest verification"]
    coverage = qualification.get("coverage")
    if not isinstance(coverage, dict):
        return ["qualification coverage is missing for independent digest verification"]
    if run_doc is None:
        run_path = root / "run.json"
        if run_path.is_file():
            try:
                run_doc = read_json(run_path)
            except (OSError, json.JSONDecodeError) as error:
                problems.append(f"retirement run index is unreadable for prerequisite verification: {error}")
    if plan is None and isinstance(run_doc, dict):
        try:
            plan = validate_plan(run_doc.get("plan"))
        except CanaryProblem as error:
            problems.append(f"retirement run plan is invalid for prerequisite verification: {error}")
    if not isinstance(plan, dict) or not isinstance(run_doc, dict):
        problems.append(
            "retirement cannot independently verify prerequisite controls without the run plan and canonical index"
        )
        return problems
    binary = minisign if minisign is not None else find_minisign()
    if binary is None:
        problems.append("minisign prerequisite is missing for independent prerequisite verification")
    for scenario, controls in QUALIFICATION_CONTROLS.items():
        entries = coverage.get(scenario)
        if not isinstance(entries, dict):
            problems.append(f"qualification coverage is missing for {scenario}")
            continue
        for control in controls:
            entry = entries.get(control)
            if not isinstance(entry, dict) or not isinstance(entry.get("evidence_sha256"), str):
                problems.append(f"qualification coverage entry {scenario}/{control} has no rederivable digest")
                continue
            relative = f"cases/{scenario}/{control}"
            case_path = root / relative / "case.json"
            if not case_path.is_file():
                problems.append(
                    f"qualification coverage evidence for {scenario}/{control} is absent from the canonical case directory"
                )
                continue
            try:
                case_doc = read_json(case_path)
            except (OSError, json.JSONDecodeError) as error:
                problems.append(f"qualification coverage evidence for {scenario}/{control} is unreadable: {error}")
                continue
            if (
                not isinstance(case_doc, dict)
                or case_doc.get("scenario") != scenario
                or case_doc.get("control") != control
                or case_doc.get("id") != f"{scenario}/{control}"
            ):
                problems.append(
                    f"qualification coverage evidence for {scenario}/{control} does not match the canonical case identity"
                )
                continue
            if canonical_digest(case_doc) != entry["evidence_sha256"]:
                problems.append(
                    f"qualification coverage evidence digest for {scenario}/{control} does not match "
                    "independently rederived case evidence"
                )
            # Never trust an external cache or an earlier pass: reverify this prerequisite from its current store.
            try:
                verified_prerequisite = verify_case(
                    root / "cases" / scenario / control,
                    relative,
                    plan,
                    run_doc,
                    binary,
                )
            except Exception as error:  # noqa: BLE001 - any malformed prerequisite becomes a refusal
                problems.append(
                    f"prerequisite control {scenario}/{control} could not be independently verified: "
                    f"{type(error).__name__}: {error}"
                )
                continue
            if verified_prerequisite.get("status") != "verified":
                details = "; ".join(verified_prerequisite.get("gaps", [])[:3]) or (
                    f"status {verified_prerequisite.get('status')!r}"
                )
                problems.append(
                    f"prerequisite control {scenario}/{control} is not independently verified before retirement: "
                    f"{details}"
                )
            elif verified_prerequisite.get("evidence_sha256") != entry["evidence_sha256"]:
                problems.append(
                    f"immediately verified prerequisite evidence digest for {scenario}/{control} differs from "
                    "the qualification coverage entry"
                )
    return problems


def evaluate_legacy_retirement(
    case_dir: Path,
    at: str,
    qualification_document: object | None = None,
    *,
    plan: dict | None = None,
    run_doc: dict | None = None,
    minisign: str | None = None,
    verified_cache: dict[str, dict] | None = None,
) -> dict:
    """The actual simulated retirement gate: route may retire only on complete current verified evidence."""
    qualification = (
        qualification_document
        if qualification_document is not None
        else _safe_load(case_dir / "store" / "legacy" / "qualification.json")
    )
    reasons = qualification_problems(qualification, at)
    if not reasons:
        reasons.extend(replacement_problems(case_dir, qualification, at))
    reasons.extend(
        coverage_binding_problems(
            case_dir,
            qualification,
            plan=plan,
            run_doc=run_doc,
            minisign=minisign,
        )
    )
    return {"allowed": not reasons, "reasons": reasons}


def seed_legacy_state(
    case_dir: Path,
    qualification: dict,
    *,
    inventory: dict | None = None,
    route: dict | None = None,
) -> None:
    """Seed the legacy inventory and route fixtures once; later steps read these measured states."""
    directory = case_dir / "store" / "legacy"
    if directory.exists() and any(directory.iterdir()):
        raise CanaryProblem("legacy fixture is already seeded; refusing to overwrite existing state")
    directory.mkdir(parents=True, exist_ok=True)
    inventory_document = (
        copy.deepcopy(inventory)
        if inventory is not None
        else {
            "schema": "canary-legacy-inventory.v1",
            "refs": ["refs/tags/v0.0.9", "refs/tags/v0.0.10"],
            "releases": ["v0.0.9", "v0.0.10"],
        }
    )
    route_document = (
        copy.deepcopy(route)
        if route is not None
        else {
            "id": LEGACY_ROUTE_ID,
            "status": "active",
            "replacement": qualification["replacement"]["tag"],
        }
    )
    write_json(directory / "qualification.json", qualification)
    write_json(directory / "inventory-before.json", inventory_document)
    write_json(directory / "inventory-after.json", copy.deepcopy(inventory_document))
    write_json(
        directory / "routes-before.json",
        {"schema": "canary-legacy-routes.v1", "routes": [copy.deepcopy(route_document)]},
    )
    write_json(directory / "routes.json", {"schema": "canary-legacy-routes.v1", "routes": [copy.deepcopy(route_document)]})


def write_legacy(
    case_dir: Path,
    *,
    at: str,
    qualification: dict | None = None,
    plan: dict | None = None,
    run_doc: dict | None = None,
    minisign: str | None = None,
    verified_cache: dict[str, dict] | None = None,
) -> dict:
    directory = case_dir / "store" / "legacy"
    qualification_path = directory / "qualification.json"
    required_files = (
        "inventory-before.json",
        "inventory-after.json",
        "routes-before.json",
        "routes.json",
    )
    if not qualification_path.is_file() or any(not (directory / name).is_file() for name in required_files):
        raise CanaryProblem("legacy fixtures are not seeded; refusing to synthesise state")
    try:
        disk_qualification = read_json(qualification_path)
        inventory_before = read_json(directory / "inventory-before.json")
        inventory_after = read_json(directory / "inventory-after.json")
        routes_before_doc = read_json(directory / "routes-before.json")
        routes_current_doc = read_json(directory / "routes.json")
    except (OSError, json.JSONDecodeError) as error:
        raise CanaryProblem(f"legacy fixture state is unreadable: {error}") from error
    effective_qualification = qualification if qualification is not None else disk_qualification
    # Evaluate before writing any state: an unproved input can never mark the route retired or alter inventory.
    decision = evaluate_legacy_retirement(
        case_dir,
        at,
        effective_qualification,
        plan=plan,
        run_doc=run_doc,
        minisign=minisign,
    )
    if not decision["allowed"]:
        if case_dir.name == "pass-retire-after-qualification":
            raise CanaryProblem("retirement refused without mutation: " + "; ".join(decision["reasons"]))
        # Preserve the actual measured routes and inventories; record only the refused attempt.
        write_json(
            directory / "retirement-attempt.json",
            {
                "schema": "canary-retirement-attempt.v1",
                "at": at,
                "requested_by": POLICY_OPERATOR,
                "outcome": "rejected",
                "reason": "; ".join(decision["reasons"]),
            },
        )
        return {
            "before": routes_before_doc,
            "after": routes_current_doc,
            "inventories": (inventory_before, inventory_after),
            "qualification": effective_qualification,
            "decision": decision,
        }
    before_routes = routes_before_doc.get("routes", []) if isinstance(routes_before_doc, dict) else []
    current_routes = routes_current_doc.get("routes", []) if isinstance(routes_current_doc, dict) else []
    if len(before_routes) != 1 or current_routes != before_routes:
        raise CanaryProblem("legacy route state drifted or is missing; refusing retirement mutation")
    before_route = copy.deepcopy(before_routes[0])
    expected_replacement = effective_qualification.get("replacement", {}).get("tag") if isinstance(effective_qualification, dict) else None
    if (
        not isinstance(before_route, dict)
        or set(before_route) != {"id", "status", "replacement"}
        or before_route.get("id") != LEGACY_ROUTE_ID
        or before_route.get("status") != "active"
        or before_route.get("replacement") != expected_replacement
    ):
        raise CanaryProblem("legacy route fixture is not the exact active route; refusing retirement mutation")
    if inventory_before != inventory_after:
        raise CanaryProblem("legacy inventory fixture drifted; refusing retirement mutation")
    after_route = copy.deepcopy(before_route)
    after_route["status"] = "retired"
    after_route["retired_at"] = at
    write_json(directory / "routes.json", {"schema": "canary-legacy-routes.v1", "routes": [after_route]})
    return {
        "before": before_route,
        "after": after_route,
        "inventories": (inventory_before, inventory_after),
        "qualification": effective_qualification,
        "decision": decision,
    }


def final_root_expected_document(case_dir: Path, plan: dict, at: str, *, inject_last_failure: bool) -> dict:
    """Run the actual final root checks without recording them, so verification executes the same gate."""
    checks: list[dict] = []
    pin = plan["central_workflow"]
    if (
        protocol.REPOSITORY.fullmatch(pin["repository"]) is None
        or protocol.HEX40.fullmatch(pin["commit"]) is None
        or pin["path"] != CENTRAL_PATH
    ):
        checks.append({"name": "workflow-pins", "status": "failure", "detail": "central workflow pin is invalid"})
    else:
        checks.append({"name": "workflow-pins", "status": "success", "detail": f"{pin['repository']}/{pin['path']}@{pin['commit']}"})
    try:
        protocol.validate_inventory(read_json(case_dir / "store" / "inventory.json"))
    except (OSError, json.JSONDecodeError, protocol.Problem) as error:
        checks.append({"name": "candidate-inventory", "status": "failure", "detail": str(error)})
    else:
        checks.append({"name": "candidate-inventory", "status": "success", "detail": "inventory matches the #30 schema"})
    try:
        ledger = read_json(case_dir / "store" / "ledger.json")
        refs = protocol.git_remote_refs(case_dir / "remote.git")
        if inject_last_failure:
            # Exercise the real reconciliation check with an unrecorded beta ref so the last gate actually fails.
            refs = refs + [
                {
                    "name": "beta-v0.0.0",
                    "object_type": "tag",
                    "object_id": "a" * 40,
                    "peeled_commit": "b" * 40,
                    "tag_name": "beta-v0.0.0",
                }
            ]
        protocol.reconcile_ledger(ledger, refs)
    except (OSError, json.JSONDecodeError, protocol.Problem, KeyError) as error:
        checks.append({"name": "last-root-check", "status": "failure", "detail": str(error)})
    else:
        checks.append({"name": "last-root-check", "status": "success", "detail": "ledger and remote refs reconcile"})
    passed = all(check["status"] == "success" for check in checks)
    document = {
        "schema": "canary-final-root.v1",
        "at": at,
        "checks": checks,
        "cleanup": {
            "attempted": not passed,
            "allowed": passed,
            "blocked": not passed,
            "removed": [],
        },
    }
    if not checks[-1]["status"] == ("failure" if inject_last_failure else "success"):
        raise CanaryProblem("final root check gate did not produce the expected last status")
    return document


def perform_final_root_checks(case_dir: Path, plan: dict, at: str, *, inject_last_failure: bool) -> dict:
    """Run the actual final root checks and record them with the preserved legacy inventory."""
    directory = case_dir / "store" / "checks"
    document = final_root_expected_document(case_dir, plan, at, inject_last_failure=inject_last_failure)
    write_json(directory / "final-root.json", document)
    legacy = case_dir / "store" / "legacy"
    inventory = {
        "schema": "canary-legacy-inventory.v1",
        "refs": ["refs/tags/v0.0.9", "refs/tags/v0.0.10"],
        "releases": ["v0.0.9", "v0.0.10"],
    }
    write_json(legacy / "inventory-before.json", inventory)
    write_json(legacy / "inventory-after.json", copy.deepcopy(inventory))
    write_json(
        legacy / "routes.json",
        {
            "schema": "canary-legacy-routes.v1",
            "routes": [
                {
                    "id": LEGACY_ROUTE_ID,
                    "status": "active",
                    "replacement": "beta-v0.0.0",
                }
            ],
        },
    )
    return document


def write_deployment(case_dir: Path, current: dict | None, history: list[dict]) -> None:
    write_json(
        case_dir / "store" / "deployments.json",
        {"schema": "canary-deployments.v1", "current": current, "history": history},
    )


def write_public_key(case_dir: Path, signer: dict) -> None:
    directory = case_dir / "store" / "keys"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "release.pub").write_bytes(signer["public_bytes"])


def evaluate_approval_document(
    plan: dict,
    inventory: dict,
    tag_dir: Path,
    manifest: dict,
    seal: dict,
    at: str,
) -> dict:
    """Validate the canary approval record and return it with a computed _current flag.

    Per decision 0086 item 5, the time-limited approval binds the executing operator, repository, tag, commit,
    seal, exact dependency set, policy and current successful checks.
    """
    approval_path = tag_dir / "approval.json"
    if not approval_path.is_file():
        raise CanaryProblem("approval record is missing")
    try:
        approval = read_json(approval_path)
    except (OSError, json.JSONDecodeError) as error:
        raise CanaryProblem(f"approval is not valid JSON: {error}") from error
    required = {
        "schema", "operator", "approver", "repository", "tag", "version", "commit", "seal_digest",
        "dependencies", "policy", "checks", "approved_at", "expires_at", "status",
    }
    if not isinstance(approval, dict) or set(approval) != required:
        raise CanaryProblem("approval fields are not the closed schema")
    if approval["schema"] != "canary-approval.v1":
        raise CanaryProblem("unknown approval schema")
    expected_operator = plan["authority"]["grantee"]
    if approval["operator"] != expected_operator or expected_operator != plan["policy"]["operator"]:
        raise CanaryProblem("approval does not bind the exact executing operator")
    if approval["approver"] not in plan["policy"]["approved_owners"]:
        raise CanaryProblem("approver is not an approved owner or delegate")
    if approval["approver"] == approval["operator"]:
        raise CanaryProblem("approver must be separate from the executing operator")
    if (
        approval["repository"] != manifest["repository"]
        or approval["tag"] != manifest["tag"]
        or approval["version"] != manifest["version"]
        or approval["commit"] != manifest["commit"]
        or approval["seal_digest"] != seal["bundle_digest"]
    ):
        raise CanaryProblem("approval does not bind this exact candidate and seal")
    if approval["dependencies"] != approval_dependencies(manifest, inventory):
        raise CanaryProblem("approval does not bind the exact dependency set")
    if approval["policy"] != plan["policy"]:
        raise CanaryProblem("approval does not bind the current canary policy")
    if approval["checks"] != manifest["checks"]:
        raise CanaryProblem("approval does not bind the current candidate checks")
    try:
        protocol.validate_release(manifest, inventory=inventory, as_of=date_of(at))
    except protocol.Problem as error:
        raise CanaryProblem(f"approval current checks are invalid: {error}") from error
    if not isinstance(approval["checks"], list) or not approval["checks"]:
        raise CanaryProblem("approval has no current successful checks")
    if any(check.get("conclusion") != "success" for check in approval["checks"]):
        raise CanaryProblem("approval binds a check that is not currently successful")
    if approval["status"] not in ("current", "revoked", "expired"):
        raise CanaryProblem("unknown approval status")
    approved_at = parse_timestamp(approval["approved_at"], "approval.approved_at")
    expires_at = parse_timestamp(approval["expires_at"], "approval.expires_at")
    case_at = parse_timestamp(at, "case.at")
    if expires_at <= approved_at:
        raise CanaryProblem("approval expiry is not after approval")
    approval = copy.deepcopy(approval)
    approval["_current"] = approval["status"] == "current" and approved_at <= case_at <= expires_at
    return approval


def check_approval_current(
    plan: dict,
    inventory: dict,
    tag_dir: Path,
    manifest: dict,
    seal: dict,
    at: str,
) -> dict:
    approval = evaluate_approval_document(plan, inventory, tag_dir, manifest, seal, at)
    if not approval["_current"]:
        raise CanaryProblem("lost approval refused: approval is not current at the case time")
    return approval


def check_create_only_mirror(case_dir: Path, tag: str, seal: dict) -> dict[str, str]:
    """The executable create-only mirror gate. Existing bytes are never overwritten."""
    directory = case_dir / "store" / "mirror" / tag / "assets"
    expected = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in seal["files"]}
    if not directory.is_dir():
        raise CanaryProblem("mirror destination is missing")
    actual: dict[str, dict] = {}
    for path in sorted(directory.iterdir()):
        if path.is_file():
            data = path.read_bytes()
            actual[path.name] = {"bytes": len(data), "sha256": sha256_bytes(data)}
    if actual != expected:
        differing = sorted(
            name for name in set(actual) | set(expected) if actual.get(name) != expected.get(name)
        )
        raise CanaryProblem(f"mirror collision refused: existing bytes differ for {', '.join(differing)}")
    return {name: item["sha256"] for name, item in actual.items()}


def check_resume_record(
    plan: dict,
    target: dict,
    tag: str,
    seal: dict,
    resume: dict,
    draft: dict,
    request_owner: str,
    changed: dict | None = None,
) -> None:
    """The executable interrupted-upload resume gate: owned matching drafts resume, foreign or changed data stops."""
    required = {
        "schema", "tag", "repository", "owner_run", "draft_release_id",
        "initial_assets", "uploaded_assets", "deleted_assets",
    }
    if not isinstance(resume, dict) or set(resume) != required:
        raise CanaryProblem("resume record does not match the closed schema")
    if resume["schema"] != "canary-resume.v1" or resume["tag"] != tag or resume["repository"] != target["repository"]:
        raise CanaryProblem("resume record has an unknown schema or mismatched target")
    if not isinstance(draft, dict) or draft.get("state") not in ("draft", "published"):
        raise CanaryProblem("resume target is not a draft or resumed Release")
    if draft.get("draft") is True and draft.get("owner_run") != request_owner:
        raise CanaryProblem("foreign draft refused: draft is owned by another run")
    if draft.get("owner_run") != request_owner:
        raise CanaryProblem("foreign draft refused: draft is owned by another run")
    if resume["owner_run"] != request_owner or draft.get("owner_run") != resume["owner_run"]:
        raise CanaryProblem("foreign draft refused: resume record and draft owner differ")
    if resume["draft_release_id"] != draft.get("id"):
        raise CanaryProblem("resume record does not bind the draft Release id")
    sealed = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in seal["files"]}
    draft_assets = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in draft.get("assets", [])}
    if any(name not in sealed or sealed[name] != value for name, value in draft_assets.items()):
        raise CanaryProblem("changed bytes on resume refused: draft asset differs from the seal")
    initial = resume.get("initial_assets", [])
    uploaded = resume.get("uploaded_assets", [])
    if not isinstance(initial, list) or not isinstance(uploaded, list):
        raise CanaryProblem("resume asset lists are malformed")
    initial_map = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in initial}
    uploaded_map = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in uploaded}
    if not initial_map or not uploaded_map:
        raise CanaryProblem("resume record must cover an interrupted partial draft")
    if set(initial_map) & set(uploaded_map):
        raise CanaryProblem("resume record overlaps initial and uploaded assets")
    if {**initial_map, **uploaded_map} != sealed:
        raise CanaryProblem("resume assets do not partition the sealed bundle")
    if resume.get("deleted_assets") != []:
        raise CanaryProblem("resume record deleted an asset")
    if changed is not None:
        if not isinstance(changed, dict) or set(changed) != {"schema", "tag", "name", "bytes", "sha256"}:
            raise CanaryProblem("changed-bytes resume attempt is malformed")
        if changed["tag"] != tag or changed["name"] not in sealed:
            raise CanaryProblem("changed-bytes resume attempt does not name a sealed asset")
        if changed["sha256"] == sealed[changed["name"]]["sha256"]:
            raise CanaryProblem("changed-bytes resume attempt did not change the digest")
        raise CanaryProblem("changed bytes on resume refused: upload digest differs from the seal")


def check_recovery_record(case_dir: Path, tag: str, seal: dict, receipt: dict, release: dict, deployment: dict) -> None:
    """The executable lost-response recovery gate: one existing verified Release reconciles without republishing."""
    path = case_dir / "store" / "recovery" / f"{tag}.json"
    if not path.is_file():
        raise CanaryProblem("recovery record is missing")
    try:
        recovery = read_json(path)
    except (OSError, json.JSONDecodeError) as error:
        raise CanaryProblem(f"recovery record is invalid: {error}") from error
    required = {
        "schema", "kind", "tag", "observed_release_ids", "reconciled",
        "published_again", "bundle_digest",
    }
    if not isinstance(recovery, dict) or set(recovery) != required:
        raise CanaryProblem("recovery record does not match the closed schema")
    if recovery["schema"] != "canary-recovery.v1" or recovery["kind"] != "lost-publish-response" or recovery["tag"] != tag:
        raise CanaryProblem("recovery record has an unknown schema, kind or tag")
    if recovery["observed_release_ids"] != [release["id"]]:
        raise CanaryProblem("recovery record does not match the single observed Release id")
    if recovery["reconciled"] != "verified-existing" or recovery["published_again"] is not False:
        raise CanaryProblem("recovery record republished or did not reconcile to the existing Release")
    if recovery["bundle_digest"] != seal["bundle_digest"] or receipt["bundle_digest"] != seal["bundle_digest"]:
        raise CanaryProblem("recovery bundle digest differs from the seal")
    current = deployment.get("current") if isinstance(deployment, dict) else None
    if not isinstance(current, dict) or current.get("tag") != tag or current.get("bundle_digest") != seal["bundle_digest"]:
        raise CanaryProblem("recovered verified release was not adopted by deployment")
    if current.get("release_id") != release["id"] or receipt["release"]["id"] != release["id"]:
        raise CanaryProblem("recovery deployment pin does not match the verified receipt")


def verify_release_download(
    case_dir: Path,
    tag: str,
    seal: dict,
    receipt: dict,
    release: dict,
    *,
    expect_quarantine: bool,
) -> str:
    """The executable download verification gate: a bad asset quarantines and never qualifies."""
    expected = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in seal["files"]}
    asset_dir = case_dir / "store" / "releases" / tag / "assets"
    actual: dict[str, dict] = {}
    if asset_dir.is_dir():
        for path in sorted(asset_dir.iterdir()):
            if path.is_file():
                data = path.read_bytes()
                actual[path.name] = {"bytes": len(data), "sha256": sha256_bytes(data)}
    mismatches = sorted(name for name in set(expected) | set(actual) if expected.get(name) != actual.get(name))
    if mismatches:
        if not expect_quarantine:
            raise CanaryProblem(f"downloaded release differs from the seal for {', '.join(mismatches)}")
        if receipt.get("state") != "quarantined" or release.get("state") != "quarantined":
            raise CanaryProblem("bad download was not quarantined in the receipt and Release record")
        protocol.validate_receipt(receipt, bundle=seal)
        try:
            protocol.validate_verified_receipt(receipt, bundle=seal)
        except protocol.Problem:
            return "quarantined"
        raise CanaryProblem("quarantined receipt unexpectedly passes verified-receipt validation")
    if expect_quarantine:
        raise CanaryProblem("bad-download control did not corrupt a release asset")
    protocol.validate_verified_receipt(receipt, bundle=seal)
    if release.get("state") != "published" or release.get("draft") is not False:
        raise CanaryProblem("verified download does not belong to a published beta Release")
    return "verified"


def check_seal_gate(tag: str, manifest: dict, seal: object | None, ledger: dict, at: str) -> str:
    """The executable seal gate: a current seal must validate and match the ledger bundle digest."""
    if not isinstance(seal, dict):
        raise CanaryProblem("seal is missing")
    try:
        protocol.validate_bundle(seal, as_of=date_of(at))
        protocol.validate_release_against_bundle(manifest, seal, as_of=date_of(at))
        document = protocol.validate_ledger(ledger)
    except protocol.Problem as error:
        raise CanaryProblem(str(error)) from error
    entry = next((item for item in document["entries"] if item["tag"] == tag), None)
    if entry is None:
        raise CanaryProblem(f"sealed tag {tag} is absent from the ledger")
    if entry["bundle_digest"] != seal["bundle_digest"]:
        raise CanaryProblem("changed seal refused: ledger bundle_digest differs from the stored seal")
    return "stored seal matches the manifest and ledger bundle_digest"


def check_duplicate_seal_digest_gate(candidate_ledger: object) -> None:
    """Reject a ledger that binds the same sealed bundle digest to more than one entry."""
    try:
        protocol.validate_ledger(candidate_ledger)
    except protocol.Problem as error:
        detail = str(error)
        if "duplicate bundle digest" not in detail:
            raise CanaryProblem(f"duplicate seal digest gate failed for another reason: {detail}") from error
        raise CanaryProblem(detail) from error
    raise CanaryProblem("duplicate seal digest was accepted")


def check_approval_state_faults(states_doc: object, approvals: dict, mode: str) -> None:
    """Prove absent or changed approvals are refused for every ledger state."""
    if mode not in ("absent", "changed"):
        raise CanaryProblem(f"unknown approval state fault mode {mode!r}")
    if not isinstance(states_doc, dict) or set(states_doc) != {"schema", "tag", "states"}:
        raise CanaryProblem("approval state fixture does not match the closed schema")
    if states_doc.get("schema") != "canary-approval-states.v1" or not isinstance(states_doc.get("tag"), str):
        raise CanaryProblem("approval state fixture has an unknown schema or tag")
    states = states_doc.get("states")
    if not isinstance(states, dict) or set(states) != set(protocol.LEDGER_STATES):
        raise CanaryProblem("approval state fixture does not cover every ledger state")
    refused = []
    for state in protocol.LEDGER_STATES:
        snapshot = states.get(state)
        if not isinstance(snapshot, dict):
            raise CanaryProblem(f"approval state fixture is missing state {state}")
        try:
            ledger = protocol.validate_ledger(snapshot)
        except protocol.Problem as error:
            raise CanaryProblem(f"approval state fixture for {state} is invalid: {error}") from error
        entries = ledger.get("entries", [])
        if len(entries) != 1 or entries[0].get("state") != state:
            raise CanaryProblem(f"approval state fixture for {state} does not hold one entry in that state")
        entry = entries[0]
        approval = approvals.get(entry["tag"])
        if not isinstance(approval, dict):
            raise CanaryProblem("stored approval record is missing")
        faulted = None if mode == "absent" else copy.deepcopy(approval)
        if faulted is not None:
            faulted["operator"] = f"{faulted.get('operator')}:changed"
            if canonical_digest(faulted) == entry["evidence"]["approval_digest"]:
                raise CanaryProblem(f"changed approval fixture did not alter approval digest for {state}")
            problem = "approval digest differs from the immutable ledger approval"
        else:
            problem = "approval record is missing"
        if canonical_digest(approval) != entry["evidence"]["approval_digest"]:
            raise CanaryProblem(f"stored approval digest differs from the ledger approval for {state}")
        refused.append(f"{state}: {problem}")
    raise CanaryProblem(f"approval {mode} refused in every ledger state: " + "; ".join(refused))


def check_resume_authorisation(
    path: Path,
    plan: dict,
    tag: str,
    repository: str,
    commit: str,
    approval: dict,
    at: str,
) -> dict:
    """The executable fresh resume authorisation gate: separate, current and bound to the original approval."""
    if not path.is_file():
        raise CanaryProblem("fresh resume authorisation is missing")
    try:
        document = read_json(path)
    except (OSError, json.JSONDecodeError) as error:
        raise CanaryProblem(f"fresh resume authorisation is unreadable: {error}") from error
    if document == approval:
        raise CanaryProblem("reused original approval is not a separate fresh resume authorisation")
    required = {
        "schema", "purpose", "tag", "repository", "commit", "operator", "approver",
        "original_approval_digest", "approved_at", "expires_at",
    }
    if not isinstance(document, dict) or set(document) != required:
        raise CanaryProblem("fresh resume authorisation does not match the closed schema")
    if document.get("schema") != "canary-resume-authorisation.v1":
        raise CanaryProblem("fresh resume authorisation has an unknown schema")
    if document.get("purpose") != "resume":
        raise CanaryProblem("fresh resume authorisation purpose is not resume")
    if (
        document.get("tag") != tag
        or document.get("repository") != repository
        or document.get("commit") != commit
    ):
        raise CanaryProblem("fresh resume authorisation does not bind the exact tag, repository and commit")
    if document.get("operator") != plan["policy"]["operator"] or document.get("operator") != plan["authority"]["grantee"]:
        raise CanaryProblem("fresh resume authorisation does not bind the exact operator")
    if (
        document.get("approver") not in plan["policy"]["approved_owners"]
        or document.get("approver") == document.get("operator")
    ):
        raise CanaryProblem("fresh resume authorisation approver is not separate and approved")
    if document.get("original_approval_digest") != canonical_digest(approval):
        raise CanaryProblem("fresh resume authorisation does not reference the immutable original approval")
    try:
        approved_at = parse_timestamp(document.get("approved_at"), "resume authorisation approved_at")
        expires_at = parse_timestamp(document.get("expires_at"), "resume authorisation expires_at")
        original_at = parse_timestamp(approval.get("approved_at"), "approval approved_at")
        case_at = parse_timestamp(at, "case.at")
    except CanaryProblem:
        raise
    if approved_at <= original_at:
        raise CanaryProblem("fresh resume authorisation is not newer than the original approval")
    if expires_at <= approved_at or not (approved_at <= case_at <= expires_at):
        raise CanaryProblem("fresh resume authorisation is not current at the resume time")
    if canonical_digest(document) == canonical_digest(approval):
        raise CanaryProblem("reused original approval is not a separate fresh resume authorisation")
    return document


def check_prepublication_quarantine(
    previous: dict,
    current: dict,
    observed_draft_ids: object,
    tag: str,
) -> dict:
    """The executable prepublication quarantine gate: one observed draft id and approval alone preserved."""
    if (
        not isinstance(observed_draft_ids, list)
        or any(not isinstance(item, int) or isinstance(item, bool) or item < 1 for item in observed_draft_ids)
    ):
        raise CanaryProblem("observed draft release ids are malformed")
    if len(set(observed_draft_ids)) != len(observed_draft_ids):
        raise CanaryProblem("duplicate draft release id refused for prepublication quarantine")
    if len(observed_draft_ids) != 1:
        raise CanaryProblem("prepublication quarantine requires an observed unique draft release_id")
    if not isinstance(current, dict) or not isinstance(current.get("entries"), list):
        raise CanaryProblem("current quarantine ledger is malformed")
    target_entry = next(
        (item for item in current["entries"] if isinstance(item, dict) and item.get("tag") == tag),
        None,
    )
    if target_entry is None:
        raise CanaryProblem(f"current ledger has no quarantine entry for {tag}")
    evidence = target_entry.get("evidence")
    if not isinstance(evidence, dict):
        raise CanaryProblem("quarantine evidence is malformed")
    if evidence.get("publication_receipt_digest") is not None or evidence.get("verification_digest") is not None:
        raise CanaryProblem("fabricated quarantine evidence refused: prepublication quarantine must preserve approval alone")
    try:
        before = protocol.validate_ledger(previous)
        after = protocol.validate_ledger_transition(previous, current)
    except protocol.Problem as error:
        raise CanaryProblem(str(error)) from error
    old_entry = next((item for item in before["entries"] if item["tag"] == tag), None)
    new_entry = next((item for item in after["entries"] if item["tag"] == tag), None)
    if old_entry is None or old_entry["state"] not in ("tagged", "staged"):
        raise CanaryProblem("prepublication quarantine requires a tagged or staged prior state")
    if new_entry is None or new_entry["state"] != "quarantined":
        raise CanaryProblem("prepublication quarantine did not reach the quarantined state")
    if new_entry["release_id"] != observed_draft_ids[0]:
        raise CanaryProblem("prepublication quarantine does not bind the observed draft release id")
    if new_entry["evidence"]["approval_digest"] != old_entry["evidence"]["approval_digest"]:
        raise CanaryProblem("prepublication quarantine did not preserve the original approval")
    if (
        new_entry["evidence"]["publication_receipt_digest"] is not None
        or new_entry["evidence"]["verification_digest"] is not None
    ):
        raise CanaryProblem("fabricated quarantine evidence refused: prepublication quarantine must preserve approval alone")
    return new_entry


def check_disabled_workflow(text: object) -> str:
    """Prove the disabled workflow has no Release or artifact effect path."""
    if not isinstance(text, str) or not text.strip():
        raise CanaryProblem("disabled workflow document is missing")
    required = (
        "Publication is disabled",
        "Refuse publication until the remaining release gates are complete",
        "python3 \"$RUNNER_TEMP/release_protocol.py\" publication",
        "permissions:\n  contents: read",
    )
    for marker in required:
        if marker not in text:
            raise CanaryProblem(f"disabled workflow is missing required fail-closed marker: {marker}")
    forbidden = (
        "gh" + " release",
        "upload-artifact",
        "download-artifact",
        "actions/upload",
        "actions/download",
        "contents: write",
        "pull-requests: write",
        "packages: write",
        "id-token: write",
        "secrets:",
        "secrets.",
    )
    for token in forbidden:
        if token in text:
            raise CanaryProblem(f"disabled workflow exposes live effect path: {token}")
    if "release_canary" in text:
        raise CanaryProblem("disabled workflow invokes the offline canary")
    lines = text.splitlines()
    try:
        jobs_index = lines.index("jobs:")
    except ValueError as error:
        raise CanaryProblem("disabled workflow has no jobs section") from error
    job_names = []
    for line in lines[jobs_index + 1:]:
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            job_names.append(match.group(1))
    if job_names != ["guard"]:
        raise CanaryProblem(f"disabled workflow jobs are not the single read-only guard: {job_names!r}")
    return "disabled workflow guard fails closed with no Release or artifact effect path"


class LedgerBook:
    """Append-only ledger snapshots for the canary case, validated by the #30 transition API."""

    def __init__(self, repository: str):
        self.repository = repository
        self.document = {
            "schema": "release-ledger.v1",
            "repository": repository,
            "entries": [],
            "discarded_attempts": [],
        }
        self.history = [copy.deepcopy(self.document)]

    def _snapshot(self) -> None:
        self.history.append(copy.deepcopy(self.document))

    def discard(self, commit: str, stage: str, outcome: str, reason: str) -> None:
        self.document["discarded_attempts"].append(
            {"commit": commit, "stage": stage, "outcome": outcome, "reason": reason}
        )
        self._snapshot()

    def add_entry(
        self,
        tag: str,
        version: str,
        commit: str,
        tag_object: str,
        *,
        state: str = "tagged",
        release_id: int | None = None,
        bundle_digest: str | None = None,
        approval_digest: str | None = None,
    ) -> int:
        protocol.validate_tag_and_version(tag, version)
        patch = protocol.beta_patch(tag)
        if patch != len(self.document["entries"]):
            raise CanaryProblem(f"tag {tag!r} patch {patch} is not the next ledger patch")
        if not isinstance(bundle_digest, str) or protocol.HEX64.fullmatch(bundle_digest) is None:
            raise CanaryProblem("ledger entry requires the exact stored bundle_digest")
        if not isinstance(approval_digest, str) or protocol.HEX64.fullmatch(approval_digest) is None:
            raise CanaryProblem("ledger entry requires the exact stored approval_digest")
        self.document["entries"].append(
            {
                "patch": patch,
                "tag": tag,
                "version": version,
                "commit": commit,
                "tag_object": tag_object,
                "bundle_digest": bundle_digest,
                "state": state,
                "release_id": release_id,
                "evidence": {
                    "approval_digest": approval_digest,
                    "publication_receipt_digest": None,
                    "verification_digest": None,
                },
            }
        )
        self._snapshot()
        return patch

    def set_state(
        self,
        patch: int,
        state: str,
        release_id: int | None,
        *,
        publication_receipt_digest: str | None = None,
        verification_digest: str | None = None,
    ) -> None:
        for entry in self.document["entries"]:
            if entry["patch"] == patch:
                if state == "verified":
                    if not isinstance(publication_receipt_digest, str) or protocol.HEX64.fullmatch(publication_receipt_digest) is None:
                        raise CanaryProblem("verified ledger entry requires the exact stored publication receipt digest")
                    if not isinstance(verification_digest, str) or protocol.HEX64.fullmatch(verification_digest) is None:
                        raise CanaryProblem("verified ledger entry requires the exact stored verification digest")
                elif publication_receipt_digest is not None or verification_digest is not None:
                    raise CanaryProblem("publication and verification digests attach only to a verified transition")
                entry["state"] = state
                entry["release_id"] = release_id
                if state == "verified":
                    entry["evidence"]["publication_receipt_digest"] = publication_receipt_digest
                    entry["evidence"]["verification_digest"] = verification_digest
                self._snapshot()
                return
        raise CanaryProblem(f"ledger has no patch {patch}")

    def write(self, case_dir: Path) -> None:
        directory = case_dir / "store"
        write_json(directory / "ledger.json", self.document)
        write_json(directory / "ledger.history.json", self.history)


# ----------------------------------------------------------------------------------------------------------------
# Synthesising one case using real local stores
# ----------------------------------------------------------------------------------------------------------------


def make_request(
    plan: dict,
    target: dict,
    commit: str,
    tag: str,
    version: str,
    signing_mode: str,
    *,
    workflow_overrides: dict | None = None,
    signing_config: dict | None = None,
    owner_run: str = "run:canary-owned",
) -> dict:
    workflow = {
        "issuer": plan["policy"]["workflow_issuer"],
        "caller": {
            "repository": target["repository"],
            "path": plan["policy"]["caller_path"],
            "commit": commit,
        },
        "callee": copy.deepcopy(plan["policy"]["callee"]),
        "environment": "release-canary",
        "run_id": 101,
        "attempt": 1,
    }
    if workflow_overrides:
        for key, value in workflow_overrides.items():
            if isinstance(value, dict) and isinstance(workflow.get(key), dict):
                workflow[key].update(value)
            else:
                workflow[key] = value
    if signing_config is None:
        signing_config = {
            "secret_configured": signing_mode == "minisign",
            "public_configured": signing_mode == "minisign",
        }
    return {
        "repository": target["repository"],
        "visibility": target["visibility"],
        "runner": target["runner"],
        "profile": target["profile"],
        "disposable": target["disposable"],
        "product": target["product"],
        "tag": tag,
        "version": version,
        "commit": commit,
        "workflow_commit": plan["central_workflow"]["commit"],
        "authority_id": plan["authority"]["id"],
        "identities": copy.deepcopy(IDENTITIES),
        "workflow": workflow,
        "signing": {"mode": signing_mode, **signing_config},
        "owner_run": owner_run,
    }


def request_problems(
    plan: dict,
    request: dict,
    at: str,
    *,
    allow_target_mismatch: bool = False,
    allow_runner_mismatch: bool = False,
    allow_workflow_identity_mismatch: bool = False,
    allow_partial_signing: bool = False,
) -> list[str]:
    """The executable request gate shared by simulation and independent verification."""
    problems: list[str] = []
    if not isinstance(request, dict):
        return ["request is not an object"]
    required_request = {
        "repository", "visibility", "runner", "profile", "disposable", "product", "tag", "version",
        "commit", "workflow_commit", "authority_id", "identities", "workflow", "signing", "owner_run",
    }
    if not required_request <= set(request):
        return ["request is missing required fields"]
    authority = plan["authority"]
    policy = plan["policy"]
    if request.get("authority_id") != authority["id"]:
        problems.append("request authority id differs from the plan authority")
    if request.get("workflow_commit") != plan["central_workflow"]["commit"]:
        problems.append("request workflow commit differs from the approved central pin")
    identities = request.get("identities")
    required_identities = {"owner", "operator", "build", "evaluate", "approve", "publish", "verify"}
    if not isinstance(identities, dict):
        problems.append("request identities are missing")
    elif set(identities) != required_identities:
        problems.append("request identities are incomplete or carry unknown fields")
    elif not all(isinstance(value, str) and value for value in identities.values()):
        problems.append("identity values must be non-empty strings")
    else:
        separate = [identities["build"], identities["evaluate"], identities["approve"], identities["publish"]]
        if len(set(separate)) != 4:
            problems.append("build, evaluation, approval and publication identities are not separate")
        if identities["operator"] in separate:
            problems.append("operator identity is not separate from build, evaluation, approval or publication")
        if identities["operator"] == identities["owner"]:
            problems.append("operator identity equals the authority grantor")
        if identities["owner"] != authority["granted_by"]:
            problems.append("request owner identity differs from the authority grantor")
        if identities["operator"] != authority["grantee"]:
            problems.append("request operator identity differs from the authority grantee")
        if identities["owner"] not in policy["approved_owners"]:
            problems.append("request owner is not an approved owner or delegate")
        if identities["approve"] not in policy["approved_owners"]:
            problems.append("request approver is not an approved owner or delegate")
        if identities["operator"] != policy["operator"]:
            problems.append("request operator identity differs from the plan operator")
    workflow = request.get("workflow")
    if not isinstance(workflow, dict):
        problems.append("request workflow identity is missing")
    else:
        for key in ("issuer", "caller", "callee", "environment", "run_id", "attempt"):
            if key not in workflow:
                problems.append(f"workflow identity has no {key}")
        if not allow_workflow_identity_mismatch:
            if workflow.get("issuer") != policy["workflow_issuer"]:
                problems.append("workflow issuer differs from the plan policy")
            if workflow.get("callee") != policy["callee"]:
                problems.append("workflow callee differs from the approved central workflow pin")
        caller = workflow.get("caller")
        if not isinstance(caller, dict):
            problems.append("caller workflow identity is missing")
        else:
            if caller.get("repository") != request.get("repository"):
                problems.append("caller repository differs from the requested repository")
            if caller.get("path") != policy["caller_path"]:
                problems.append("caller workflow path differs from the plan policy")
            if not isinstance(caller.get("commit"), str) or protocol.HEX40.fullmatch(caller["commit"]) is None:
                problems.append("caller workflow commit is not a full 40-character OID")
        if workflow.get("environment") != "release-canary":
            problems.append("workflow environment is not release-canary")
        for key in ("run_id", "attempt"):
            value = workflow.get(key)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                problems.append(f"workflow {key} is not a positive integer")
    repository = request.get("repository")
    if not isinstance(repository, str) or protocol.REPOSITORY.fullmatch(repository) is None:
        problems.append("request repository is missing or malformed")
        approved_target = None
    else:
        approved_target = next((item for item in plan["targets"] if item["repository"] == repository), None)
    if not allow_target_mismatch:
        if approved_target is None:
            problems.append("request repository is not an approved disposable canary target")
        else:
            for key in ("visibility", "runner", "profile", "disposable", "product"):
                if allow_runner_mismatch and key == "runner":
                    continue
                if request.get(key) != approved_target[key]:
                    problems.append(f"request.{key} differs from the approved canary target")
    if not isinstance(request.get("commit"), str) or protocol.HEX40.fullmatch(request["commit"]) is None:
        problems.append("request commit is not a full 40-character OID")
    signing_request = request.get("signing")
    if not isinstance(signing_request, dict) or signing_request.get("mode") not in ("minisign", "exception"):
        problems.append("request signing record is missing or has an unknown mode")
    else:
        secret = signing_request.get("secret_configured")
        public = signing_request.get("public_configured")
        if not isinstance(secret, bool) or not isinstance(public, bool):
            problems.append("request signing configuration flags must be boolean")
        elif not allow_partial_signing and secret != public:
            problems.append("request signing key configuration is partial outside the partial-key control")
        elif not allow_partial_signing and signing_request["mode"] == "minisign" and not (secret and public):
            problems.append("signed request is not configured with both key inputs")
        elif not allow_partial_signing and signing_request["mode"] == "exception" and (secret or public):
            problems.append("excepted request carries signing key configuration")
    return problems


def request_gate(
    plan: dict,
    request: dict,
    at: str,
    *,
    allow_target_mismatch: bool = False,
    allow_runner_mismatch: bool = False,
    allow_workflow_identity_mismatch: bool = False,
    allow_partial_signing: bool = False,
) -> None:
    problems = request_problems(
        plan,
        request,
        at,
        allow_target_mismatch=allow_target_mismatch,
        allow_runner_mismatch=allow_runner_mismatch,
        allow_workflow_identity_mismatch=allow_workflow_identity_mismatch,
        allow_partial_signing=allow_partial_signing,
    )
    if problems:
        raise CanaryProblem("; ".join(problems))


def expect_gate_rejection(label: str, action) -> str:
    """Run a real gate and return the actual refusal detail; an unexpected acceptance is a build defect."""
    try:
        action()
    except (protocol.Problem, CanaryProblem) as error:
        detail = str(error).strip()
        if not detail:
            raise CanaryProblem(f"{label}: gate rejected without a reason")
        return detail
    raise CanaryProblem(f"{label}: gate unexpectedly accepted the invalid case")


def expect_gate_acceptance(label: str, action):
    try:
        return action()
    except (protocol.Problem, CanaryProblem) as error:
        raise CanaryProblem(f"{label}: gate rejected the valid case: {error}") from error


def complete_published_tag(
    case_dir: Path,
    plan: dict,
    target: dict,
    repo_info: dict,
    tag_info: dict,
    inventory: dict,
    signer: dict,
    book: LedgerBook,
    *,
    signing_mode: str,
    exception: dict | None,
    at: str,
    release_id: int,
    mirror: bool = False,
    resume: bool = False,
    deployment: dict | None = None,
    recovery: bool = False,
    approval_status: str = "current",
    approval_expires_at: str | None = None,
    built: dict | None = None,
) -> dict:
    repository = target["repository"]
    tag = tag_info["tag"]
    version = protocol.format_version(protocol.beta_patch(tag))
    commit = tag_info["commit"]
    tag_object = tag_info["tag_object"]
    if built is None:
        built = build_release_bundle(
            plan,
            repository,
            tag,
            version,
            commit,
            inventory,
            signing_mode,
            exception,
            signer,
            at=at,
            validate=True,
        )
    approval = make_approval(
        plan,
        inventory,
        built["manifest"],
        repository,
        tag,
        version,
        commit,
        built["seal"]["bundle_digest"],
        at,
        status=approval_status,
    )
    if approval_expires_at is not None:
        approval["expires_at"] = approval_expires_at
    receipt = build_receipt(
        built["seal"],
        release_id,
        tag_object,
        at,
        IDENTITIES["verify"],
        state="verified",
        validate=True,
    )
    write_tag_docs(case_dir, tag, built, receipt=receipt, approval=approval, exception=exception)
    if signing_mode == "minisign":
        write_public_key(case_dir, signer)
    patch = book.add_entry(
        tag,
        version,
        commit,
        tag_object,
        state="tagged",
        bundle_digest=built["seal"]["bundle_digest"],
        approval_digest=canonical_digest(approval),
    )
    book.set_state(patch, "staged", None)
    release_record = write_remote_release(
        case_dir,
        release_id,
        tag,
        state="published",
        draft=False,
        prerelease=True,
        latest=False,
        owner_run="run:canary-owned",
        owner_workflow=f"{repository}/{plan['policy']['caller_path']}",
        assets=built["assets"],
    )
    book.set_state(patch, "published", release_id)
    receipt_digest = canonical_digest(receipt)
    verification = {
        "schema": "canary-verification.v1",
        "tag": tag,
        "repository": repository,
        "commit": commit,
        "tag_object": tag_object,
        "release_id": release_id,
        "release_state": release_record["state"],
        "bundle_digest": built["seal"]["bundle_digest"],
        "manifest_sha256": built["seal"]["release_manifest_sha256"],
        "publication_receipt_digest": receipt_digest,
        "verified_at": at,
        "verifier": IDENTITIES["verify"],
    }
    write_json(case_dir / "store" / "tags" / tag / "verification.json", verification)
    verification_digest = canonical_digest(verification)
    book.set_state(
        patch,
        "verified",
        release_id,
        publication_receipt_digest=receipt_digest,
        verification_digest=verification_digest,
    )
    if mirror:
        write_mirror(case_dir, tag, built["assets"])
    if resume:
        names = sorted(built["assets"])
        initial_names = names[:3]
        uploaded_names = names[3:]
        descriptor = lambda name: {
            "name": name,
            "bytes": len(built["assets"][name]),
            "sha256": sha256_bytes(built["assets"][name]),
        }
        write_json(
            case_dir / "store" / "tags" / tag / "resume.json",
            {
                "schema": "canary-resume.v1",
                "tag": tag,
                "repository": repository,
                "owner_run": "run:canary-owned",
                "draft_release_id": release_id,
                "initial_assets": [descriptor(name) for name in initial_names],
                "uploaded_assets": [descriptor(name) for name in uploaded_names],
                "deleted_assets": [],
            },
        )
    if deployment is not None:
        write_deployment(case_dir, deployment["current"], deployment.get("history", []))
    else:
        write_deployment(case_dir, None, [])
    if recovery:
        write_json(
            case_dir / "store" / "recovery" / f"{tag}.json",
            {
                "schema": "canary-recovery.v1",
                "kind": "lost-publish-response",
                "tag": tag,
                "observed_release_ids": [release_id],
                "reconciled": "verified-existing",
                "published_again": False,
                "bundle_digest": built["seal"]["bundle_digest"],
            },
        )
    return {"built": built, "receipt": receipt, "approval": approval, "commit": commit, "tag_object": tag_object}


def prepare_verified_release(
    case_dir: Path,
    plan: dict,
    target: dict,
    signer: dict,
    *,
    tag: str = "beta-v0.0.0",
    signing_mode: str = "minisign",
    exception: dict | None = None,
    at: str,
    release_id: int = 101,
    mirror: bool = False,
    resume: bool = False,
    recovery: bool = False,
    deploy: bool = False,
    dependencies: list[str] | None = None,
    approval_status: str = "current",
) -> dict:
    version = protocol.format_version(protocol.beta_patch(tag))
    repo_info = init_product_repo(case_dir, target["repository"], version, plan["central_workflow"]["commit"], exception)
    tag_info = add_tag(repo_info, tag)
    inventory = make_inventory(target["repository"], dependencies or [])
    write_json(case_dir / "store" / "inventory.json", inventory)
    book = LedgerBook(target["repository"])
    deployment = None
    if deploy:
        # Filled by caller after receipt exists; placeholder is replaced below.
        deployment = {"current": None, "history": []}
    info = complete_published_tag(
        case_dir,
        plan,
        target,
        repo_info,
        tag_info,
        inventory,
        signer,
        book,
        signing_mode=signing_mode,
        exception=exception,
        at=at,
        release_id=release_id,
        mirror=mirror,
        resume=resume,
        deployment=deployment,
        recovery=recovery,
        approval_status=approval_status,
    )
    if deploy:
        bundle_digest = info["receipt"]["bundle_digest"]
        write_deployment(
            case_dir,
            {"tag": tag, "bundle_digest": bundle_digest, "release_id": release_id},
            [{"tag": tag, "bundle_digest": bundle_digest, "release_id": release_id}],
        )
    else:
        write_deployment(case_dir, None, [])
    book.write(case_dir)
    request = make_request(
        plan,
        target,
        repo_info["commit"],
        tag,
        version,
        signing_mode,
    )
    return {
        "repo_info": repo_info,
        "tag_info": tag_info,
        "inventory": inventory,
        "book": book,
        "info": info,
        "request": request,
        "built": info["built"],
        "receipt": info["receipt"],
    }


def finalize_case(
    case_dir: Path,
    plan: dict,
    scenario: str,
    control: str,
    request: dict,
    outcome_status: str,
    outcome_reason: str,
    at: str,
    gate: str = "",
) -> dict:
    if not gate:
        raise CanaryProblem(f"{scenario}/{control}: case outcome has no executed gate record")
    case_document = {
        "schema": SCHEMA,
        "kind": CASE_KIND,
        "id": f"{scenario}/{control}",
        "scenario": scenario,
        "control": control,
        "at": at,
        "request": request,
        "outcome": {"status": outcome_status, "reason": outcome_reason, "gate": gate},
        "observations": observe_case(case_dir),
    }
    write_json(case_dir / "case.json", case_document)
    return case_document


def _empty_case(case_dir: Path, plan: dict, target: dict, version: str, tag: str, at: str) -> tuple[dict, dict, LedgerBook, dict]:
    repo_info = init_product_repo(case_dir, target["repository"], version, plan["central_workflow"]["commit"])
    inventory = make_inventory(target["repository"])
    write_json(case_dir / "store" / "inventory.json", inventory)
    book = LedgerBook(target["repository"])
    tag_info = add_tag(repo_info, tag)
    request = make_request(plan, target, repo_info["commit"], tag, version, "minisign")
    write_deployment(case_dir, None, [])
    return repo_info, tag_info, book, {"inventory": inventory, "request": request}


def build_staged_resume_case(
    case_dir: Path,
    plan: dict,
    target: dict,
    signer: dict,
    *,
    at: str,
) -> dict:
    """Build a genuine staged draft release with an original approval for resume-authorisation controls."""
    repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
    inventory = make_inventory(target["repository"])
    write_json(case_dir / "store" / "inventory.json", inventory)
    book = LedgerBook(target["repository"])
    tag_info = add_tag(repo_info, "beta-v0.0.0")
    built = build_release_bundle(
        plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", tag_info["commit"], inventory,
        "minisign", None, signer, at=at, validate=True,
    )
    approval = make_approval(
        plan, inventory, built["manifest"], target["repository"], "beta-v0.0.0",
        "0.0.0-beta", tag_info["commit"], built["seal"]["bundle_digest"], plus_seconds(at, -120),
    )
    write_tag_docs(case_dir, "beta-v0.0.0", built, approval=approval)
    write_public_key(case_dir, signer)
    patch = book.add_entry(
        "beta-v0.0.0", "0.0.0-beta", tag_info["commit"], tag_info["tag_object"], state="tagged",
        bundle_digest=built["seal"]["bundle_digest"], approval_digest=canonical_digest(approval),
    )
    book.set_state(patch, "staged", None)
    write_remote_release(
        case_dir, 101, "beta-v0.0.0", state="draft", draft=True, prerelease=True, latest=False,
        owner_run="run:canary-owned",
        owner_workflow=f"{target['repository']}/{plan['policy']['caller_path']}",
        assets=built["assets"],
    )
    write_deployment(case_dir, None, [])
    book.write(case_dir)
    request = make_request(plan, target, tag_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
    return {
        "repo_info": repo_info, "tag_info": tag_info, "inventory": inventory, "book": book,
        "built": built, "approval": approval, "request": request,
    }


def build_quarantine_case(
    case_dir: Path,
    plan: dict,
    target: dict,
    signer: dict,
    *,
    at: str,
) -> dict:
    """Build a genuine observed draft and prepublication quarantine preserving approval alone."""
    repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
    inventory = make_inventory(target["repository"])
    write_json(case_dir / "store" / "inventory.json", inventory)
    book = LedgerBook(target["repository"])
    tag_info = add_tag(repo_info, "beta-v0.0.0")
    built = build_release_bundle(
        plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", tag_info["commit"], inventory,
        "minisign", None, signer, at=at, validate=True,
    )
    approval = make_approval(
        plan, inventory, built["manifest"], target["repository"], "beta-v0.0.0",
        "0.0.0-beta", tag_info["commit"], built["seal"]["bundle_digest"], at,
    )
    write_tag_docs(case_dir, "beta-v0.0.0", built, approval=approval)
    write_public_key(case_dir, signer)
    patch = book.add_entry(
        "beta-v0.0.0", "0.0.0-beta", tag_info["commit"], tag_info["tag_object"], state="tagged",
        bundle_digest=built["seal"]["bundle_digest"], approval_digest=canonical_digest(approval),
    )
    book.set_state(patch, "staged", None)
    write_remote_release(
        case_dir, 101, "beta-v0.0.0", state="draft", draft=True, prerelease=True, latest=False,
        owner_run="run:canary-owned",
        owner_workflow=f"{target['repository']}/{plan['policy']['caller_path']}",
        assets=built["assets"],
    )
    book.set_state(patch, "quarantined", 101)
    write_deployment(case_dir, None, [])
    book.write(case_dir)
    request = make_request(plan, target, tag_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
    return {
        "repo_info": repo_info, "tag_info": tag_info, "inventory": inventory, "book": book,
        "built": built, "approval": approval, "request": request,
    }


def approval_states_document(book: LedgerBook, repository: str, tag: str) -> dict:
    """Derive one valid ledger snapshot per state from the genuine verified entry."""
    verified_entry = next(
        (entry for entry in book.document["entries"] if entry["tag"] == tag and entry["state"] == "verified"),
        None,
    )
    if verified_entry is None:
        raise CanaryProblem("verified entry is missing for the approval state fixture")
    states = {}
    for state in protocol.LEDGER_STATES:
        entry = copy.deepcopy(verified_entry)
        entry["state"] = state
        if state in ("tagged", "staged", "abandoned"):
            entry["release_id"] = None
        else:
            entry["release_id"] = verified_entry["release_id"]
        if state != "verified":
            entry["evidence"]["publication_receipt_digest"] = None
            entry["evidence"]["verification_digest"] = None
        snapshot = {
            "schema": "release-ledger.v1",
            "repository": repository,
            "entries": [entry],
            "discarded_attempts": [],
        }
        protocol.validate_ledger(snapshot)
        states[state] = snapshot
    return {"schema": "canary-approval-states.v1", "tag": tag, "states": states}


def record_abandoned_tag(
    case_dir: Path,
    plan: dict,
    target: dict,
    repo_info: dict,
    tag_info: dict,
    inventory: dict,
    signer: dict,
    book: LedgerBook,
    *,
    at: str,
) -> tuple[int, dict, dict]:
    """Build and store real seal and approval evidence for a spent tag before abandoning its ledger entry."""
    tag = tag_info["tag"]
    version = protocol.format_version(protocol.beta_patch(tag))
    built = build_release_bundle(
        plan,
        target["repository"],
        tag,
        version,
        tag_info["commit"],
        inventory,
        "minisign",
        None,
        signer,
        at=at,
        validate=True,
    )
    approval = make_approval(
        plan,
        inventory,
        built["manifest"],
        target["repository"],
        tag,
        version,
        tag_info["commit"],
        built["seal"]["bundle_digest"],
        at,
    )
    write_tag_docs(case_dir, tag, built, approval=approval)
    write_public_key(case_dir, signer)
    patch = book.add_entry(
        tag,
        version,
        tag_info["commit"],
        tag_info["tag_object"],
        state="tagged",
        bundle_digest=built["seal"]["bundle_digest"],
        approval_digest=canonical_digest(approval),
    )
    book.set_state(patch, "abandoned", None)
    return patch, built, approval


def _stored_bundle(case_dir: Path, tag: str) -> dict:
    """Load the sealed bundle stored for a tag or a refused attempt."""
    for path in (
        case_dir / "store" / "attempts" / tag / "seal.json",
        case_dir / "store" / "tags" / tag / "seal.json",
    ):
        if path.is_file():
            try:
                bundle = read_json(path)
            except (OSError, json.JSONDecodeError) as error:
                raise CanaryProblem(f"stored sealed bundle for {tag} is unreadable: {error}") from error
            if not isinstance(bundle, dict):
                raise CanaryProblem(f"stored sealed bundle for {tag} is not an object")
            return bundle
    raise CanaryProblem(f"stored sealed bundle for {tag} is missing")


def check_move_or_delete_refused(ledger: dict, refs: list[dict], tag: str) -> str:
    """Run the real ledger reconciliation gate against a moved and a deleted ref; both must fail."""
    details = []
    present = next((item for item in refs if item["name"] == tag), None)
    if present is None:
        raise CanaryProblem(f"ref-change control needs an existing remote tag {tag}")
    moved_refs = copy.deepcopy(refs)
    for item in moved_refs:
        if item["name"] == tag:
            item["object_id"] = "f" * 40
            item["peeled_commit"] = "e" * 40
    details.append(expect_gate_rejection("move tag", lambda: protocol.reconcile_ledger(ledger, moved_refs)))
    deleted_refs = [copy.deepcopy(item) for item in refs if item["name"] != tag]
    details.append(expect_gate_rejection("delete tag", lambda: protocol.reconcile_ledger(ledger, deleted_refs)))
    return "; ".join(details)


def _request_accepted(plan: dict, request: dict, at: str) -> None:
    expect_gate_acceptance("request", lambda: request_gate(plan, request, at))


def _signed_tag_verified(case_dir: Path, tag: str, binary: str) -> None:
    sums = case_dir / "store" / "tags" / tag / "assets" / "SHA256SUMS"
    public = case_dir / "store" / "keys" / "release.pub"
    ok, detail = verify_checksums(binary, public, sums)
    if not ok:
        raise CanaryProblem(f"signed bundle minisign verification failed: {detail}")


def expected_payload_descriptors(inventory: dict, manifest: dict) -> tuple[dict[str, tuple[str | None, str | None]], list[str]]:
    entry = next(
        (
            item for item in inventory.get("repositories", [])
            if isinstance(item, dict) and item.get("repository") == manifest.get("repository")
        ),
        None,
    )
    if entry is None:
        return {}, ["inventory has no entry for the candidate repository"]
    problems: list[str] = []
    manifest_roles = {
        item["name"]: (item.get("role"), item.get("target"))
        for item in manifest.get("files", [])
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    if isinstance(entry.get("outputs"), list):
        expected = {
            output["name"]: (output.get("role"), output.get("target"))
            for output in entry["outputs"]
            if isinstance(output, dict) and isinstance(output.get("name"), str)
        }
    elif isinstance(entry.get("required_files"), list):
        expected = {
            name: manifest_roles.get(name, (None, None))
            for name in entry["required_files"]
            if isinstance(name, str)
        }
    else:
        expected = dict(manifest_roles)
    if not expected:
        problems.append("inventory declares no canonical expected payload set")
    return expected, problems


def payload_set_differences(
    inventory: dict,
    manifest: dict,
    seal: dict,
    assets_dir: Path | None = None,
) -> dict:
    """Classify payload differences against the exact canonical expected set.

    Missing, changed, duplicate and extra entries stay separate. Every expected payload must remain intact in the
    manifest, seal and stored assets, and each extra entry reports the actual stored bytes against the seal entry.
    """
    expected, problems = expected_payload_descriptors(inventory, manifest)
    expected_names = set(expected)
    manifest_entries: dict[str, dict] = {}
    duplicate: list[str] = []
    for item in manifest.get("files", []):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            problems.append("manifest payload entry is malformed")
            continue
        name = item["name"]
        if name in manifest_entries:
            duplicate.append(name)
        else:
            manifest_entries[name] = item
    seal_entries: dict[str, dict] = {}
    metadata_names = ("release.json", "SHA256SUMS", "SHA256SUMS.minisig")
    for item in seal.get("files", []):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            problems.append("seal payload entry is malformed")
            continue
        name = item["name"]
        if name in metadata_names:
            continue
        if name in seal_entries:
            duplicate.append(name)
        else:
            seal_entries[name] = item
    actual_assets: dict[str, dict] = {}
    if assets_dir is not None and assets_dir.is_dir():
        for path in sorted(assets_dir.iterdir()):
            if path.is_file():
                data = path.read_bytes()
                actual_assets[path.name] = {"name": path.name, "bytes": len(data), "sha256": sha256_bytes(data)}
    missing: list[str] = []
    changed: dict[str, dict] = {}
    extra: dict[str, dict] = {}
    for name in sorted(expected_names):
        expected_role, expected_target = expected[name]
        manifest_entry = manifest_entries.get(name)
        seal_entry = seal_entries.get(name)
        asset_entry = actual_assets.get(name) if assets_dir is not None else None
        if manifest_entry is None or seal_entry is None or (assets_dir is not None and asset_entry is None):
            missing.append(name)
            continue
        if (
            manifest_entry.get("bytes") != seal_entry.get("bytes")
            or manifest_entry.get("sha256") != seal_entry.get("sha256")
            or (expected_role is not None and manifest_entry.get("role") != expected_role)
            or (expected_target is not None and manifest_entry.get("target") != expected_target)
            or (
                assets_dir is not None
                and (
                    asset_entry.get("bytes") != manifest_entry.get("bytes")
                    or asset_entry.get("sha256") != manifest_entry.get("sha256")
                )
            )
        ):
            changed[name] = {
                "expected": {"role": expected_role, "target": expected_target, "bytes": manifest_entry.get("bytes"), "sha256": manifest_entry.get("sha256")},
                "seal": {"bytes": seal_entry.get("bytes"), "sha256": seal_entry.get("sha256")},
                "actual_asset": asset_entry,
            }
    actual_payload_names = set(actual_assets) - set(metadata_names) if assets_dir is not None else set()
    for name in sorted((set(manifest_entries) | set(seal_entries) | actual_payload_names) - expected_names):
        extra[name] = {
            "manifest": manifest_entries.get(name),
            "seal": seal_entries.get(name),
            "actual_asset": actual_assets.get(name) if assets_dir is not None else None,
        }
    return {
        "expected": sorted(expected_names),
        "missing": sorted(set(missing)),
        "changed": changed,
        "extra": extra,
        "duplicate": sorted(set(duplicate)),
        "problems": problems,
    }


def check_payload_set(inventory: dict, manifest: dict, seal: dict, assets_dir: Path | None = None) -> dict:
    differences = payload_set_differences(inventory, manifest, seal, assets_dir)
    if differences["problems"]:
        raise CanaryProblem("; ".join(differences["problems"]))
    if differences["missing"]:
        raise CanaryProblem(f"missing payload entries: {', '.join(differences['missing'])}")
    if differences["duplicate"]:
        raise CanaryProblem(f"duplicate payload entries: {', '.join(differences['duplicate'])}")
    if differences["changed"]:
        raise CanaryProblem(f"changed payload entries: {', '.join(sorted(differences['changed']))}")
    if differences["extra"]:
        descriptions = []
        for name, detail in sorted(differences["extra"].items()):
            seal_entry = detail.get("seal")
            actual = detail.get("actual_asset")
            if isinstance(seal_entry, dict):
                descriptions.append(
                    f"{name} (bytes={seal_entry.get('bytes')}, sha256={seal_entry.get('sha256')}, "
                    f"actual_asset={'intact' if actual and actual.get('bytes') == seal_entry.get('bytes') and actual.get('sha256') == seal_entry.get('sha256') else 'differs'})"
                )
            else:
                descriptions.append(f"{name} (no sealed entry)")
        raise CanaryProblem(f"extra payload entries: {', '.join(descriptions)}")
    return differences


def build_case(
    case_dir: Path,
    plan: dict,
    scenario: str,
    control: str,
    signer: dict,
    at: str,
    now: str,
    qualification_evidence: dict[str, str] | None = None,
    verification_context: dict | None = None,
) -> None:
    target = plan_target(plan, "public")
    private_target = plan_target(plan, "private")
    case_dir.mkdir(parents=True, exist_ok=True)
    exception = make_exception(now)

    if scenario == "canary-targets":
        if control == "pass-public-signed":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at)
            _request_accepted(plan, info["request"], at)
            _signed_tag_verified(case_dir, "beta-v0.0.0", signer["binary"])
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "signed release verified", at, "request+minisign")
            return
        if control == "pass-private-signed":
            info = prepare_verified_release(case_dir, plan, private_target, signer, at=at)
            _request_accepted(plan, info["request"], at)
            _signed_tag_verified(case_dir, "beta-v0.0.0", signer["binary"])
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "signed release verified", at, "request+minisign")
            return
        if control == "fail-product-target":
            bad = dict(target)
            bad.update({"repository": "canary-lab/product-example", "product": True})
            repo_info = init_product_repo(case_dir, bad["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(bad["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(bad["repository"])
            request = make_request(plan, bad, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
            reason = expect_gate_rejection("product target", lambda: request_gate(plan, request, at))
            book.discard(repo_info["commit"], "prepared", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "request-gate")
            return
        if control == "fail-wrong-runner":
            bad = dict(target)
            bad["runner"] = "boxd"
            repo_info = init_product_repo(case_dir, bad["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(bad["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(bad["repository"])
            request = make_request(plan, bad, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
            reason = expect_gate_rejection("wrong runner", lambda: request_gate(plan, request, at))
            book.discard(repo_info["commit"], "prepared", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "request-gate")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "signing":
        if control == "pass-valid-signature":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at)
            _request_accepted(plan, info["request"], at)
            _signed_tag_verified(case_dir, "beta-v0.0.0", signer["binary"])
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "minisign bundle verified", at, "minisign")
            return
        if control == "fail-tampered-signature":
            repo_info, tag_info, book, context = _empty_case(case_dir, plan, target, "0.0.0-beta", "beta-v0.0.0", at)
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"],
                context["inventory"], "minisign", None, signer, at=at, validate=True,
            )
            approval = make_approval(
                plan, context["inventory"], built["manifest"], target["repository"], "beta-v0.0.0",
                "0.0.0-beta", repo_info["commit"], built["seal"]["bundle_digest"], at,
            )
            write_tag_docs(case_dir, "beta-v0.0.0", built, approval=approval)
            write_public_key(case_dir, signer)
            tampered = dict(built["assets"])
            signature_lines = tampered["SHA256SUMS.minisig"].decode("utf-8").splitlines()
            signature_line = list(signature_lines[1])
            replacement = "B" if signature_line[20] != "B" else "C"
            signature_line[20] = replacement
            signature_lines[1] = "".join(signature_line)
            tampered["SHA256SUMS.minisig"] = ("\n".join(signature_lines) + "\n").encode("utf-8")
            write_attempt_docs(case_dir, "beta-v0.0.0", built, assets=tampered)
            ok, detail = verify_checksums(
                signer["binary"], case_dir / "store" / "keys" / "release.pub",
                case_dir / "store" / "attempts" / "beta-v0.0.0" / "assets" / "SHA256SUMS",
            )
            if ok:
                raise CanaryProblem("tampered signature unexpectedly verified")
            reason = f"tampered signature refused: {detail}" if detail else "tampered signature refused"
            book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], tag_info["tag_object"],
                bundle_digest=built["seal"]["bundle_digest"],
                approval_digest=canonical_digest(approval),
            )
            book.write(case_dir)
            finalize_case(case_dir, plan, scenario, control, context["request"], "rejected", reason, at, "minisign")
            return
        if control == "fail-partial-key-config":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            request = make_request(
                plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign",
                signing_config={"secret_configured": True, "public_configured": False},
            )
            reason = expect_gate_rejection("partial signing configuration", lambda: request_gate(plan, request, at))
            book.discard(repo_info["commit"], "prepared", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "request-gate")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "seal":
        if control == "pass-current-seal":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at)
            tag_dir = case_dir / "store" / "tags" / "beta-v0.0.0"
            manifest = read_json(tag_dir / "manifest.json")
            seal = read_json(tag_dir / "seal.json")
            reason = expect_gate_acceptance(
                "seal gate",
                lambda: check_seal_gate("beta-v0.0.0", manifest, seal, info["book"].document, at),
            )
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", reason, at, "seal-gate")
            return
        if control in ("fail-missing-seal", "fail-changed-seal"):
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            attempt_dir = write_attempt_docs(case_dir, "beta-v0.0.0", built)
            if control == "fail-missing-seal":
                seal_path = attempt_dir / "seal.json"
                if seal_path.exists():
                    seal_path.unlink()
                seal = None
            else:
                changed = copy.deepcopy(built["seal"])
                changed["bundle_digest"] = "f" * 64
                write_json(attempt_dir / "seal.json", changed)
                seal = read_json(attempt_dir / "seal.json")
            manifest = read_json(attempt_dir / "manifest.json")
            reason = expect_gate_rejection(
                "seal",
                lambda: check_seal_gate("beta-v0.0.0", manifest, seal, book.document, at),
            )
            book.discard(repo_info["commit"], "sealed", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "seal-gate")
            return
        if control == "fail-duplicate-seal-digest":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            tag0_info = add_tag(repo_info, "beta-v0.0.0")
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", tag0_info["commit"], inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            approval = make_approval(
                plan, inventory, built["manifest"], target["repository"], "beta-v0.0.0",
                "0.0.0-beta", tag0_info["commit"], built["seal"]["bundle_digest"], at,
            )
            write_tag_docs(case_dir, "beta-v0.0.0", built, approval=approval)
            write_public_key(case_dir, signer)
            book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", tag0_info["commit"], tag0_info["tag_object"], state="tagged",
                bundle_digest=built["seal"]["bundle_digest"], approval_digest=canonical_digest(approval),
            )
            candidate = copy.deepcopy(book.document)
            duplicate = copy.deepcopy(candidate["entries"][0])
            duplicate.update({"patch": 1, "tag": "beta-v0.0.1", "version": "0.0.1-beta"})
            candidate["entries"].append(duplicate)
            write_json(case_dir / "store" / "attempts" / "duplicate-seal-ledger.json", candidate)
            reason = expect_gate_rejection(
                "duplicate seal digest",
                lambda: check_duplicate_seal_digest_gate(candidate),
            )
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "duplicate-seal-digest-gate")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "exception":
        if control == "pass-bounded-exception":
            info = prepare_verified_release(
                case_dir, plan, target, signer, signing_mode="exception", exception=exception, at=at
            )
            request = make_request(
                plan, target, info["repo_info"]["commit"], "beta-v0.0.0", "0.0.0-beta", "exception",
                signing_config={"secret_configured": False, "public_configured": False},
            )
            _request_accepted(plan, request, at)
            manifest = read_json(case_dir / "store" / "tags" / "beta-v0.0.0" / "manifest.json")
            protocol.validate_release(manifest, inventory=info["inventory"], as_of=date_of(at))
            finalize_case(case_dir, plan, scenario, control, request, "accepted", "bounded exception verified", at, "validate-release")
            return
        if control in ("fail-expired-exception", "fail-missing-exception"):
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            bad_exception = make_exception(now, expired=True) if control == "fail-expired-exception" else None
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], inventory,
                "exception", bad_exception, signer, at=at, validate=False,
            )
            write_attempt_docs(case_dir, "beta-v0.0.0", built)
            if bad_exception is not None:
                write_json(case_dir / "store" / "attempts" / "beta-v0.0.0" / "exception.json", bad_exception)
            reason = expect_gate_rejection(
                "signing exception",
                lambda: protocol.validate_release(built["manifest"], inventory=inventory, as_of=date_of(at)),
            )
            book = LedgerBook(target["repository"])
            book.discard(repo_info["commit"], "sealed", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(
                plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "exception",
                signing_config={"secret_configured": False, "public_configured": False},
            )
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "validate-release")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "counter":
        if control == "pass-next-patch":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            tag0_info = add_tag(repo_info, "beta-v0.0.0")
            complete_published_tag(
                case_dir, plan, target, repo_info, tag0_info, inventory, signer, book,
                signing_mode="minisign", exception=None, at=at, release_id=101,
            )
            commit1 = commit_version(repo_info, "0.0.1-beta")
            planned1 = build_release_bundle(
                plan, target["repository"], "beta-v0.0.1", "0.0.1-beta", commit1, inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            decision = protocol.plan_tag(
                book.document,
                protocol.git_remote_refs(repo_info["remote"]),
                tag="beta-v0.0.1",
                version="0.0.1-beta",
                commit=commit1,
                approved_commit=commit1,
                default_tip=commit1,
                bundle=planned1["seal"],
                as_of=date_of(at),
            )
            if decision.get("action") != "allocate" or decision.get("patch") != 1:
                raise CanaryProblem(f"plan_tag did not allocate patch 1: {decision}")
            tag1_info = add_tag(repo_info, "beta-v0.0.1")
            complete_published_tag(
                case_dir, plan, target, repo_info, tag1_info, inventory, signer, book,
                signing_mode="minisign", exception=None, at=at, release_id=102, built=planned1,
            )
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, commit1, "beta-v0.0.1", "0.0.1-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "accepted", "next numeric patch verified", at, "plan-tag")
            return
        if control == "pass-nine-to-ten":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            for patch in range(0, 9):
                if patch:
                    commit_version(repo_info, f"0.0.{patch}-beta")
                tag_info = add_tag(repo_info, f"beta-v0.0.{patch}")
                record_abandoned_tag(
                    case_dir, plan, target, repo_info, tag_info, inventory, signer, book, at=at
                )
            commit_version(repo_info, "0.0.9-beta")
            tag9_info = add_tag(repo_info, "beta-v0.0.9")
            complete_published_tag(
                case_dir, plan, target, repo_info, tag9_info, inventory, signer, book,
                signing_mode="minisign", exception=None, at=at, release_id=101,
            )
            commit10 = commit_version(repo_info, "0.0.10-beta")
            planned10 = build_release_bundle(
                plan, target["repository"], "beta-v0.0.10", "0.0.10-beta", commit10, inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            decision = protocol.plan_tag(
                book.document,
                protocol.git_remote_refs(repo_info["remote"]),
                tag="beta-v0.0.10",
                version="0.0.10-beta",
                commit=commit10,
                approved_commit=commit10,
                default_tip=commit10,
                bundle=planned10["seal"],
                as_of=date_of(at),
            )
            if decision.get("action") != "allocate" or decision.get("patch") != 10:
                raise CanaryProblem(f"plan_tag did not allocate patch 10 after numeric 9: {decision}")
            tag10_info = add_tag(repo_info, "beta-v0.0.10")
            complete_published_tag(
                case_dir, plan, target, repo_info, tag10_info, inventory, signer, book,
                signing_mode="minisign", exception=None, at=at, release_id=102, built=planned10,
            )
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, commit10, "beta-v0.0.10", "0.0.10-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "accepted", "numeric patch 9 to 10 verified", at, "plan-tag")
            return
        if control == "fail-malformed-counter":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.00-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.00", "0.0.00-beta", repo_info["commit"], inventory,
                "minisign", None, signer, at=at, validate=False,
            )
            write_attempt_docs(case_dir, "beta-v0.0.00", built)
            reason = expect_gate_rejection(
                "malformed counter",
                lambda: protocol.validate_tag_and_version("beta-v0.0.00", "0.0.00-beta"),
            )
            book = LedgerBook(target["repository"])
            book.discard(repo_info["commit"], "prepared", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, repo_info["commit"], "beta-v0.0.00", "0.0.00-beta", "minisign")
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "validate-tag-version")
            return
        if control == "fail-skipped-counter":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            tag0_info = add_tag(repo_info, "beta-v0.0.0")
            complete_published_tag(
                case_dir, plan, target, repo_info, tag0_info, inventory, signer, book,
                signing_mode="minisign", exception=None, at=at, release_id=101,
            )
            attempt_commit = commit_version(repo_info, "0.0.2-beta")
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.2", "0.0.2-beta", attempt_commit, inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            write_attempt_docs(case_dir, "beta-v0.0.2", built)
            reason = expect_gate_rejection(
                "skipped patch",
                lambda: protocol.plan_tag(
                    book.document,
                    protocol.git_remote_refs(repo_info["remote"]),
                    tag="beta-v0.0.2",
                    version="0.0.2-beta",
                    commit=attempt_commit,
                    approved_commit=attempt_commit,
                    default_tip=attempt_commit,
                    bundle=built["seal"],
                    as_of=date_of(at),
                ),
            )
            book.discard(attempt_commit, "approved", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, attempt_commit, "beta-v0.0.2", "0.0.2-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "plan-tag")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "workflow-identity":
        if control == "pass-matching-issuer-callee":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at)
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "matched issuer and callee", at, "request-gate")
            return
        if control in ("fail-wrong-issuer", "fail-wrong-callee"):
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            write_attempt_docs(case_dir, "beta-v0.0.0", built)
            book = LedgerBook(target["repository"])
            overrides = {"issuer": "untrusted-forge"} if control == "fail-wrong-issuer" else {
                "callee": {"path": ".github/workflows/reusable-plugin-release.yml"}
            }
            request = make_request(
                plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign",
                workflow_overrides=overrides,
            )
            reason = expect_gate_rejection("workflow identity", lambda: request_gate(plan, request, at))
            book.discard(repo_info["commit"], "approved", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "request-gate")
            return
        if control == "fail-untrusted-check-issuer":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)

            def untrusted(manifest: dict) -> None:
                manifest["checks"][0]["issuer"] = "untrusted-app"

            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], inventory,
                "minisign", None, signer, at=at, mutate_manifest=untrusted, validate=False,
            )
            write_attempt_docs(case_dir, "beta-v0.0.0", built)
            reason = expect_gate_rejection(
                "untrusted check issuer",
                lambda: protocol.validate_release(built["manifest"], inventory=inventory, as_of=date_of(at)),
            )
            book = LedgerBook(target["repository"])
            book.discard(repo_info["commit"], "evaluated", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "validate-release")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "approval":
        if control == "pass-current-approval":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at)
            _request_accepted(plan, info["request"], at)
            tag_dir = case_dir / "store" / "tags" / "beta-v0.0.0"
            approval = check_approval_current(
                plan, info["inventory"], tag_dir, read_json(tag_dir / "manifest.json"),
                read_json(tag_dir / "seal.json"), at,
            )
            if approval["_current"] is not True:
                raise CanaryProblem("approval gate did not mark current approval")
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "current approval verified", at, "approval-gate")
            return
        if control == "fail-lost-approval":
            repo_info, tag_info, book, context = _empty_case(case_dir, plan, target, "0.0.0-beta", "beta-v0.0.0", at)
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"],
                context["inventory"], "minisign", None, signer, at=at, validate=True,
            )
            approval = make_approval(
                plan, context["inventory"], built["manifest"], target["repository"], "beta-v0.0.0",
                "0.0.0-beta", repo_info["commit"], built["seal"]["bundle_digest"], at, status="revoked",
            )
            write_tag_docs(case_dir, "beta-v0.0.0", built, approval=approval)
            write_public_key(case_dir, signer)
            book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], tag_info["tag_object"],
                bundle_digest=built["seal"]["bundle_digest"],
                approval_digest=canonical_digest(approval),
            )
            book.write(case_dir)
            tag_dir = case_dir / "store" / "tags" / "beta-v0.0.0"
            reason = expect_gate_rejection(
                "lost approval",
                lambda: check_approval_current(
                    plan, context["inventory"], tag_dir, read_json(tag_dir / "manifest.json"),
                    read_json(tag_dir / "seal.json"), at,
                ),
            )
            _request_accepted(plan, context["request"], at)
            finalize_case(case_dir, plan, scenario, control, context["request"], "rejected", reason, at, "approval-gate")
            return
        if control in ("fail-cross-repository-approval", "fail-cross-tag-approval"):
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            approval = make_approval(
                plan, inventory, built["manifest"], target["repository"], "beta-v0.0.0",
                "0.0.0-beta", repo_info["commit"], built["seal"]["bundle_digest"], at,
            )
            if control == "fail-cross-repository-approval":
                approval["repository"] = private_target["repository"]
                label = "cross-repository approval"
            else:
                approval["tag"] = "beta-v0.0.1"
                label = "cross-tag approval"
            attempt_dir = write_attempt_docs(case_dir, "approval-binding", built)
            write_json(attempt_dir / "approval.json", approval)
            manifest = read_json(attempt_dir / "manifest.json")
            seal = read_json(attempt_dir / "seal.json")
            reason = expect_gate_rejection(
                label,
                lambda: check_approval_current(plan, inventory, attempt_dir, manifest, seal, at),
            )
            book.discard(repo_info["commit"], "approved", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "approval-gate")
            return
        if control in ("fail-absent-approval-every-state", "fail-changed-approval-every-state"):
            info = prepare_verified_release(case_dir, plan, target, signer, at=at)
            tag = "beta-v0.0.0"
            states_doc = approval_states_document(info["book"], target["repository"], tag)
            write_json(case_dir / "store" / "attempts" / "approval-states.json", states_doc)
            mode = "absent" if control == "fail-absent-approval-every-state" else "changed"
            approval = read_json(case_dir / "store" / "tags" / tag / "approval.json")
            reason = expect_gate_rejection(
                "approval state fault",
                lambda: check_approval_state_faults(states_doc, {tag: approval}, mode),
            )
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "rejected", reason, at, "approval-state-gate")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "evidence":
        if control == "pass-complete-evidence":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at)
            _request_accepted(plan, info["request"], at)
            manifest = read_json(case_dir / "store" / "tags" / "beta-v0.0.0" / "manifest.json")
            protocol.validate_release(manifest, inventory=info["inventory"], as_of=date_of(at))
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "complete evidence verified", at, "validate-release")
            return
        if control in ("fail-incomplete-evidence", "fail-duplicate-file", "fail-extra-file"):
            repo_info, tag_info, book, context = _empty_case(case_dir, plan, target, "0.0.0-beta", "beta-v0.0.0", at)
            if control == "fail-incomplete-evidence":
                built = build_release_bundle(
                    plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"],
                    context["inventory"], "minisign", None, signer, at=at,
                    payload_names=["canary-plugin.tgz", "coverage.json", "evaluation.json"],
                    validate=False,
                )
            elif control == "fail-duplicate-file":
                def duplicate(manifest: dict) -> None:
                    manifest["files"].append(copy.deepcopy(manifest["files"][0]))

                built = build_release_bundle(
                    plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"],
                    context["inventory"], "minisign", None, signer, at=at,
                    mutate_manifest=duplicate,
                    validate=False,
                )
            else:
                built = build_release_bundle(
                    plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"],
                    context["inventory"], "minisign", None, signer, at=at,
                    extra_assets={"unexpected.txt": b"unexpected synthetic file\n"},
                    validate=False,
                )
            attempt_dir = write_attempt_docs(case_dir, "beta-v0.0.0", built)
            attempt_assets = attempt_dir / "assets"
            approval = make_approval(
                plan, context["inventory"], built["manifest"], target["repository"], "beta-v0.0.0",
                "0.0.0-beta", repo_info["commit"], built["seal"]["bundle_digest"], at,
            )
            write_json(attempt_dir / "approval.json", approval)
            if control == "fail-incomplete-evidence":
                reason = expect_gate_rejection(
                    "missing evidence file",
                    lambda: protocol.validate_release(
                        built["manifest"], inventory=context["inventory"], as_of=date_of(at)
                    ),
                )
                gate = "validate-release"
            elif control == "fail-duplicate-file":
                reason = expect_gate_rejection(
                    "duplicate evidence file",
                    lambda: protocol.validate_release(
                        built["manifest"], inventory=context["inventory"], as_of=date_of(at)
                    ),
                )
                gate = "validate-release"
            else:
                protocol.validate_release(built["manifest"], inventory=context["inventory"], as_of=date_of(at))
                expect_gate_rejection(
                    "extra sealed evidence bundle",
                    lambda: protocol.validate_release_against_bundle(
                        built["manifest"], built["seal"], as_of=date_of(at)
                    ),
                )
                reason = expect_gate_rejection(
                    "extra sealed evidence file",
                    lambda: check_payload_set(
                        context["inventory"], built["manifest"], built["seal"], attempt_assets
                    ),
                )
                gate = "validate-release-and-bundle"
            book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], tag_info["tag_object"],
                bundle_digest=built["seal"]["bundle_digest"],
                approval_digest=canonical_digest(approval),
            )
            book.write(case_dir)
            _request_accepted(plan, context["request"], at)
            finalize_case(case_dir, plan, scenario, control, context["request"], "rejected", reason, at, gate)
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "interrupted-upload":
        if control == "pass-resume-owned-draft":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at, resume=True)
            tag = "beta-v0.0.0"
            seal = read_json(case_dir / "store" / "tags" / tag / "seal.json")
            resume = read_json(case_dir / "store" / "tags" / tag / "resume.json")
            draft = read_json(case_dir / "store" / "releases" / f"{tag}.json")
            check_resume_record(plan, target, tag, seal, resume, draft, info["request"]["owner_run"])
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "owned draft resumed and verified", at, "resume-gate")
            return
        if control in ("fail-foreign-draft", "fail-changed-bytes-on-resume"):
            repo_info, tag_info, book, context = _empty_case(case_dir, plan, target, "0.0.0-beta", "beta-v0.0.0", at)
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"],
                context["inventory"], "minisign", None, signer, at=at, validate=True,
            )
            approval = make_approval(
                plan, context["inventory"], built["manifest"], target["repository"], "beta-v0.0.0",
                "0.0.0-beta", repo_info["commit"], built["seal"]["bundle_digest"], at,
            )
            write_tag_docs(case_dir, "beta-v0.0.0", built, approval=approval)
            write_public_key(case_dir, signer)
            patch = book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], tag_info["tag_object"],
                bundle_digest=built["seal"]["bundle_digest"],
                approval_digest=canonical_digest(approval),
            )
            book.set_state(patch, "staged", None)
            names = sorted(built["assets"])
            partial_names = names[:2]
            owner = "run:foreign-other" if control == "fail-foreign-draft" else "run:canary-owned"
            draft_record = write_remote_release(
                case_dir, 101, "beta-v0.0.0",
                state="draft", draft=True, prerelease=True, latest=False,
                owner_run=owner,
                owner_workflow=f"{target['repository']}/{plan['policy']['caller_path']}",
                assets={name: built["assets"][name] for name in partial_names},
            )
            changed = None
            if control == "fail-changed-bytes-on-resume":
                changed_name = partial_names[0]
                changed_bytes = bytearray(built["assets"][changed_name])
                changed_bytes[-1] = changed_bytes[-1] ^ 1
                changed_bytes = bytes(changed_bytes)
                changed_attempt_dir = case_dir / "store" / "attempts" / "beta-v0.0.0"
                (changed_attempt_dir / "assets").mkdir(parents=True, exist_ok=True)
                (changed_attempt_dir / "assets" / changed_name).write_bytes(changed_bytes)
                changed = {
                    "schema": "canary-changed-resume.v1",
                    "tag": "beta-v0.0.0",
                    "name": changed_name,
                    "bytes": len(changed_bytes),
                    "sha256": sha256_bytes(changed_bytes),
                }
                write_json(changed_attempt_dir / "changed.json", changed)
            descriptor = lambda name: {
                "name": name, "bytes": len(built["assets"][name]), "sha256": sha256_bytes(built["assets"][name])
            }
            remaining = [name for name in names if name not in partial_names]
            resume = {
                "schema": "canary-resume.v1",
                "tag": "beta-v0.0.0",
                "repository": target["repository"],
                "owner_run": "run:canary-owned",
                "draft_release_id": 101,
                "initial_assets": [descriptor(name) for name in partial_names],
                "uploaded_assets": [descriptor(name) for name in remaining],
                "deleted_assets": [],
            }
            reason = expect_gate_rejection(
                "interrupted upload",
                lambda: check_resume_record(
                    plan, target, "beta-v0.0.0", built["seal"], resume, draft_record,
                    context["request"]["owner_run"], changed,
                ),
            )
            book.write(case_dir)
            _request_accepted(plan, context["request"], at)
            finalize_case(case_dir, plan, scenario, control, context["request"], "rejected", reason, at, "resume-gate")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "resume-authorisation":
        fixture = build_staged_resume_case(case_dir, plan, target, signer, at=at)
        tag = "beta-v0.0.0"
        tag_info = fixture["tag_info"]
        approval = fixture["approval"]
        request = fixture["request"]
        auth_path = case_dir / "store" / "tags" / tag / "resume-authorisation.json"
        if control == "pass-fresh-resume-authorisation":
            document = {
                "schema": "canary-resume-authorisation.v1",
                "purpose": "resume",
                "tag": tag,
                "repository": target["repository"],
                "commit": tag_info["commit"],
                "operator": plan["policy"]["operator"],
                "approver": POLICY_OWNER,
                "original_approval_digest": canonical_digest(approval),
                "approved_at": at,
                "expires_at": plus_seconds(at, 600),
            }
            write_json(auth_path, document)
            expect_gate_acceptance(
                "resume authorisation",
                lambda: check_resume_authorisation(
                    auth_path, plan, tag, target["repository"], tag_info["commit"], approval, at
                ),
            )
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "accepted", "fresh resume authorisation verified", at, "resume-authorisation-gate")
            return
        if control == "fail-missing-fresh-resume-authorisation":
            if auth_path.exists():
                auth_path.unlink()
            label = "missing fresh resume authorisation"
        elif control == "fail-reused-approval-as-resume-authorisation":
            write_json(auth_path, copy.deepcopy(approval))
            label = "reused original approval as resume authorisation"
        else:
            raise CanaryProblem(f"unhandled control {scenario}/{control}")
        reason = expect_gate_rejection(
            label,
            lambda: check_resume_authorisation(
                auth_path, plan, tag, target["repository"], tag_info["commit"], approval, at
            ),
        )
        _request_accepted(plan, request, at)
        finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "resume-authorisation-gate")
        return

    if scenario == "mirror":
        if control == "pass-create-only-mirror":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at, mirror=True)
            seal = info["built"]["seal"]
            digests = check_create_only_mirror(case_dir, "beta-v0.0.0", seal)
            if digests != {item["name"]: item["sha256"] for item in seal["files"]}:
                raise CanaryProblem("create-only mirror differs from the seal")
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "create-only mirror verified", at, "create-only-mirror")
            return
        if control == "fail-mirror-collision":
            repo_info, tag_info, book, context = _empty_case(case_dir, plan, target, "0.0.0-beta", "beta-v0.0.0", at)
            built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", repo_info["commit"],
                context["inventory"], "minisign", None, signer, at=at, validate=True,
            )
            approval = make_approval(
                plan, context["inventory"], built["manifest"], target["repository"], "beta-v0.0.0",
                "0.0.0-beta", repo_info["commit"], built["seal"]["bundle_digest"], at,
            )
            write_tag_docs(case_dir, "beta-v0.0.0", built, approval=approval)
            write_public_key(case_dir, signer)
            patch = book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", repo_info["commit"], tag_info["tag_object"],
                bundle_digest=built["seal"]["bundle_digest"],
                approval_digest=canonical_digest(approval),
            )
            book.set_state(patch, "staged", None)
            write_remote_release(
                case_dir, 101, "beta-v0.0.0",
                state="published", draft=False, prerelease=True, latest=False,
                owner_run="run:canary-owned",
                owner_workflow=f"{target['repository']}/{plan['policy']['caller_path']}",
                assets=built["assets"],
            )
            book.set_state(patch, "published", 101)
            write_mirror_collision(case_dir, "beta-v0.0.0", "conformance.json", b"foreign mirror bytes\n", built["assets"])
            reason = expect_gate_rejection(
                "mirror collision",
                lambda: check_create_only_mirror(case_dir, "beta-v0.0.0", built["seal"]),
            )
            book.write(case_dir)
            _request_accepted(plan, context["request"], at)
            finalize_case(case_dir, plan, scenario, control, context["request"], "rejected", reason, at, "create-only-mirror")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "upstream-receipt":
        dependency_repo = "canary-lab/canary-upstream"
        if control == "pass-matching-receipt":
            info = prepare_verified_release(
                case_dir, plan, target, signer, at=at, dependencies=[dependency_repo]
            )
            dependency = write_dependencies(case_dir, plan, signer, "valid", at)
            protocol.validate_dependency_receipts([dependency["lock"]], [dependency["receipt"]])
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "matching upstream receipt verified", at, "dependency-receipts")
            return
        if control in ("fail-changed-upstream-commit", "fail-changed-upstream-digest"):
            mode = "changed-commit" if control == "fail-changed-upstream-commit" else "changed-digest"
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"], [dependency_repo])
            write_json(case_dir / "store" / "inventory.json", inventory)
            dependency = write_dependencies(case_dir, plan, signer, mode, at)
            reason = expect_gate_rejection(
                "upstream receipt",
                lambda: protocol.validate_dependency_receipts([dependency["lock"]], [dependency["receipt"]]),
            )
            book = LedgerBook(target["repository"])
            book.discard(repo_info["commit"], "approved", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "dependency-receipts")
            return
        if control == "fail-quarantined-upstream":
            info = prepare_verified_release(
                case_dir, plan, target, signer, at=at, dependencies=[dependency_repo]
            )
            case_dir_store = case_dir / "store"
            release_dir = case_dir_store / "releases" / "beta-v0.0.0"
            if release_dir.exists():
                shutil.rmtree(release_dir)
            record_path = case_dir_store / "releases" / "beta-v0.0.0.json"
            if record_path.exists():
                record_path.unlink()
            dependency = write_dependencies(case_dir, plan, signer, "quarantine", at)
            reason = expect_gate_rejection(
                "quarantined upstream",
                lambda: protocol.validate_dependency_receipts([dependency["lock"]], [dependency["receipt"]]),
            )
            book = info["book"]
            book.document["entries"][0]["state"] = "tagged"
            book.document["entries"][0]["release_id"] = None
            book.document["entries"][0]["evidence"]["publication_receipt_digest"] = None
            book.document["entries"][0]["evidence"]["verification_digest"] = None
            book.document["discarded_attempts"].append(
                {
                    "commit": info["repo_info"]["commit"],
                    "stage": "approved",
                    "outcome": "rejected",
                    "reason": reason,
                }
            )
            book.history = [
                {"schema": "release-ledger.v1", "repository": target["repository"], "entries": [], "discarded_attempts": []},
                copy.deepcopy(book.document),
            ]
            book.write(case_dir)
            receipt_path = case_dir_store / "tags" / "beta-v0.0.0" / "receipt.json"
            if receipt_path.exists():
                receipt_path.unlink()
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "rejected", reason, at, "dependency-receipts")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "spent-patch":
        if control == "pass-spent-tag-stays-spent":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            tag0_info = add_tag(repo_info, "beta-v0.0.0")
            record_abandoned_tag(
                case_dir, plan, target, repo_info, tag0_info, inventory, signer, book, at=at
            )
            commit1 = commit_version(repo_info, "0.0.1-beta")
            planned1 = build_release_bundle(
                plan, target["repository"], "beta-v0.0.1", "0.0.1-beta", commit1, inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            decision = protocol.plan_tag(
                book.document,
                protocol.git_remote_refs(repo_info["remote"]),
                tag="beta-v0.0.1",
                version="0.0.1-beta",
                commit=commit1,
                approved_commit=commit1,
                default_tip=commit1,
                bundle=planned1["seal"],
                as_of=date_of(at),
            )
            if decision.get("action") != "allocate" or decision.get("patch") != 1:
                raise CanaryProblem(f"plan_tag did not allocate after spent patch: {decision}")
            tag1_info = add_tag(repo_info, "beta-v0.0.1")
            complete_published_tag(
                case_dir, plan, target, repo_info, tag1_info, inventory, signer, book,
                signing_mode="minisign", exception=None, at=at, release_id=102, built=planned1,
            )
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, commit1, "beta-v0.0.1", "0.0.1-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "accepted", "spent tag preserved and next patch verified", at, "plan-tag")
            return
        if control == "fail-reuse-spent-tag":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            tag0_info = add_tag(repo_info, "beta-v0.0.0")
            record_abandoned_tag(
                case_dir, plan, target, repo_info, tag0_info, inventory, signer, book, at=at
            )
            new_commit = commit_version(repo_info, "0.0.0-beta", extra={"unrelated.txt": b"new candidate after spent tag\n"})
            reuse_built = build_release_bundle(
                plan, target["repository"], "beta-v0.0.0", "0.0.0-beta", new_commit, inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            write_attempt_docs(case_dir, "beta-v0.0.0", reuse_built)
            reason = expect_gate_rejection(
                "spent tag reuse",
                lambda: protocol.plan_tag(
                    book.document,
                    protocol.git_remote_refs(repo_info["remote"]),
                    tag="beta-v0.0.0",
                    version="0.0.0-beta",
                    commit=new_commit,
                    approved_commit=new_commit,
                    default_tip=new_commit,
                    bundle=reuse_built["seal"],
                    as_of=date_of(at),
                ),
            )
            write_json(
                case_dir / "store" / "attempts" / "beta-v0.0.0" / "reuse.json",
                {"schema": "canary-reuse-attempt.v1", "tag": "beta-v0.0.0", "commit": new_commit, "refused": True, "reason": reason},
            )
            book.discard(new_commit, "approved", "rejected", reason)
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, new_commit, "beta-v0.0.0", "0.0.0-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "plan-tag")
            return
        if control == "fail-move-or-delete-tag":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            tag0_info = add_tag(repo_info, "beta-v0.0.0")
            record_abandoned_tag(
                case_dir, plan, target, repo_info, tag0_info, inventory, signer, book, at=at
            )
            new_commit = commit_version(repo_info, "0.0.1-beta")
            reason = check_move_or_delete_refused(
                book.document, protocol.git_remote_refs(repo_info["remote"]), "beta-v0.0.0"
            )
            write_json(
                case_dir / "store" / "attempts" / "beta-v0.0.0" / "ref-change.json",
                {
                    "schema": "canary-ref-change-attempt.v1",
                    "tag": "beta-v0.0.0",
                    "action": "move-or-delete",
                    "new_commit": new_commit,
                    "delete_requested": True,
                    "refused": True,
                    "reason": reason,
                },
            )
            book.write(case_dir)
            write_deployment(case_dir, None, [])
            request = make_request(plan, target, new_commit, "beta-v0.0.0", "0.0.0-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "rejected", reason, at, "reconcile-ledger")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "final-root-check":
        repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
        inventory = make_inventory(target["repository"])
        write_json(case_dir / "store" / "inventory.json", inventory)
        book = LedgerBook(target["repository"])
        book.write(case_dir)
        write_deployment(case_dir, None, [])
        passing = control == "pass-root-checks-pass"
        root_doc = perform_final_root_checks(case_dir, plan, at, inject_last_failure=not passing)
        request = make_request(plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
        request["actions"] = ["final-root-check"]
        _request_accepted(plan, request, at)
        if passing:
            reason = "final root checks passed"
        else:
            reason = f"last root check failed: {root_doc['checks'][-1].get('detail', 'failure')} and inventory preserved"
        finalize_case(
            case_dir, plan, scenario, control, request,
            "accepted" if passing else "rejected",
            reason,
            at,
            "final-root-check",
        )
        return

    if scenario == "publish-recovery":
        if control == "pass-lost-response-single-release":
            info = prepare_verified_release(case_dir, plan, target, signer, at=at, recovery=True, deploy=True)
            tag = "beta-v0.0.0"
            seal = read_json(case_dir / "store" / "tags" / tag / "seal.json")
            receipt = read_json(case_dir / "store" / "tags" / tag / "receipt.json")
            release = read_json(case_dir / "store" / "releases" / f"{tag}.json")
            deployment = read_json(case_dir / "store" / "deployments.json")
            state = verify_release_download(case_dir, tag, seal, receipt, release, expect_quarantine=False)
            if state != "verified":
                raise CanaryProblem("recovered release download did not verify")
            check_recovery_record(case_dir, tag, seal, receipt, release, deployment)
            _request_accepted(plan, info["request"], at)
            finalize_case(case_dir, plan, scenario, control, info["request"], "accepted", "lost response reconciled to one verified release", at, "recovery-gate")
            return
        if control == "fail-bad-download-quarantine":
            repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
            inventory = make_inventory(target["repository"])
            write_json(case_dir / "store" / "inventory.json", inventory)
            book = LedgerBook(target["repository"])
            tag0_info = add_tag(repo_info, "beta-v0.0.0")
            info0 = complete_published_tag(
                case_dir, plan, target, repo_info, tag0_info, inventory, signer, book,
                signing_mode="minisign", exception=None, at=at, release_id=101,
            )
            commit1 = commit_version(repo_info, "0.0.1-beta")
            tag1_info = add_tag(repo_info, "beta-v0.0.1")
            built1 = build_release_bundle(
                plan, target["repository"], "beta-v0.0.1", "0.0.1-beta", commit1, inventory,
                "minisign", None, signer, at=at, validate=True,
            )
            approval1 = make_approval(
                plan, inventory, built1["manifest"], target["repository"], "beta-v0.0.1",
                "0.0.1-beta", commit1, built1["seal"]["bundle_digest"], at,
            )
            receipt1 = build_receipt(
                built1["seal"], 102, tag1_info["tag_object"], at, IDENTITIES["verify"], state="quarantined", validate=True,
            )
            write_tag_docs(case_dir, "beta-v0.0.1", built1, receipt=receipt1, approval=approval1)
            write_public_key(case_dir, signer)
            patch1 = book.add_entry(
                "beta-v0.0.1", "0.0.1-beta", commit1, tag1_info["tag_object"],
                bundle_digest=built1["seal"]["bundle_digest"],
                approval_digest=canonical_digest(approval1),
            )
            book.set_state(patch1, "staged", None)
            release1 = write_remote_release(
                case_dir, 102, "beta-v0.0.1",
                state="quarantined", draft=False, prerelease=True, latest=False,
                owner_run="run:canary-owned",
                owner_workflow=f"{target['repository']}/{plan['policy']['caller_path']}",
                assets=built1["assets"],
                corrupt_name="conformance.json",
            )
            book.set_state(patch1, "published", 102)
            book.set_state(patch1, "quarantined", 102)
            book.write(case_dir)
            bundle0 = info0["receipt"]["bundle_digest"]
            write_deployment(
                case_dir,
                {"tag": "beta-v0.0.0", "bundle_digest": bundle0, "release_id": 101},
                [{"tag": "beta-v0.0.0", "bundle_digest": bundle0, "release_id": 101}],
            )
            state = verify_release_download(
                case_dir, "beta-v0.0.1", built1["seal"], receipt1, release1, expect_quarantine=True
            )
            if state != "quarantined":
                raise CanaryProblem("bad-download gate did not quarantine the release")
            request = make_request(plan, target, commit1, "beta-v0.0.1", "0.0.1-beta", "minisign")
            _request_accepted(plan, request, at)
            finalize_case(case_dir, plan, scenario, control, request, "quarantined", "bad download quarantined and deployment held", at, "download-verify")
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "prepublication-quarantine":
        fixture = build_quarantine_case(case_dir, plan, target, signer, at=at)
        tag = "beta-v0.0.0"
        book = fixture["book"]
        request = fixture["request"]
        previous = copy.deepcopy(book.history[-2])
        current = copy.deepcopy(book.document)
        observed = [101]
        if control == "pass-prepublication-draft-quarantine":
            expect_gate_acceptance(
                "prepublication quarantine",
                lambda: check_prepublication_quarantine(previous, current, observed, tag),
            )
            _request_accepted(plan, request, at)
            finalize_case(
                case_dir, plan, scenario, control, request, "accepted",
                "prepublication draft quarantine preserves approval alone", at,
                "prepublication-quarantine-gate",
            )
            return
        attempt_previous = copy.deepcopy(previous)
        attempt_current = copy.deepcopy(current)
        attempt_observed = list(observed)
        if control == "fail-duplicate-draft-id":
            attempt_observed = [101, 101]
        elif control == "fail-absent-draft-id":
            attempt_observed = []
        elif control == "fail-fabricated-quarantine-evidence":
            entry = attempt_current["entries"][0]
            entry["evidence"]["publication_receipt_digest"] = "a" * 64
            entry["evidence"]["verification_digest"] = "b" * 64
        else:
            raise CanaryProblem(f"unhandled control {scenario}/{control}")
        attempt = {
            "schema": "canary-quarantine-attempt.v1",
            "tag": tag,
            "previous": attempt_previous,
            "current": attempt_current,
            "observed_draft_ids": attempt_observed,
        }
        write_json(case_dir / "store" / "attempts" / "quarantine-attempt.json", attempt)
        reason = expect_gate_rejection(
            "prepublication quarantine",
            lambda: check_prepublication_quarantine(
                attempt_previous, attempt_current, attempt_observed, tag
            ),
        )
        _request_accepted(plan, request, at)
        finalize_case(
            case_dir, plan, scenario, control, request, "rejected", reason, at,
            "prepublication-quarantine-gate",
        )
        return

    if scenario == "disabled-workflow":
        repo_info = init_product_repo(case_dir, target["repository"], "0.0.0-beta", plan["central_workflow"]["commit"])
        inventory = make_inventory(target["repository"])
        write_json(case_dir / "store" / "inventory.json", inventory)
        book = LedgerBook(target["repository"])
        book.write(case_dir)
        write_deployment(case_dir, None, [])
        request = make_request(plan, target, repo_info["commit"], "beta-v0.0.0", "0.0.0-beta", "minisign")
        workflow_source = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "reusable-release.yml"
        workflow_text = workflow_source.read_text(encoding="utf-8")
        workflow_dir = case_dir / "store" / "workflow"
        workflow_dir.mkdir(parents=True, exist_ok=True)
        (workflow_dir / "reusable-release.yml").write_text(workflow_text, encoding="utf-8")
        if control == "pass-disabled-workflow-fails-closed":
            reason = expect_gate_acceptance(
                "disabled workflow",
                lambda: check_disabled_workflow(workflow_text),
            )
            _request_accepted(plan, request, at)
            finalize_case(
                case_dir, plan, scenario, control, request, "accepted", reason, at,
                "disabled-workflow-gate",
            )
            return
        if control == "fail-live-effect-path":
            mutated = (
                workflow_text.rstrip("\n")
                + "\n\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n"
                + "      - run: " + "gh" + " release create beta-v0.0.0\n"
            )
            attempt_path = case_dir / "store" / "attempts" / "workflow-live-effect.yml"
            attempt_path.parent.mkdir(parents=True, exist_ok=True)
            attempt_path.write_text(mutated, encoding="utf-8")
            reason = expect_gate_rejection(
                "disabled workflow",
                lambda: check_disabled_workflow(mutated),
            )
            _request_accepted(plan, request, at)
            finalize_case(
                case_dir, plan, scenario, control, request, "rejected", reason, at,
                "disabled-workflow-gate",
            )
            return
        raise CanaryProblem(f"unhandled control {scenario}/{control}")

    if scenario == "legacy-retirement":
        info = prepare_verified_release(case_dir, plan, target, signer, at=at)
        retired = control == "pass-retire-after-qualification"
        evidence = dict(qualification_evidence or {})
        qualification = make_qualification(info, evidence, at=at, complete=retired)
        context = verification_context or {}
        seed_legacy_state(case_dir, qualification)
        result = write_legacy(
            case_dir,
            at=at,
            qualification=qualification,
            plan=plan,
            run_doc=context.get("run_doc"),
            minisign=context.get("minisign", signer["binary"]),
        )
        decision = result["decision"]
        if retired:
            if not decision["allowed"]:
                raise CanaryProblem(f"legacy retirement gate rejected a complete qualification: {decision['reasons']}")
            reason = "legacy route retired after qualification"
        else:
            if decision["allowed"]:
                raise CanaryProblem("legacy retirement gate allowed retirement before qualification")
            reason = "; ".join(decision["reasons"])
        _request_accepted(plan, info["request"], at)
        finalize_case(
            case_dir, plan, scenario, control, info["request"],
            "accepted" if retired else "rejected",
            reason,
            at,
            "legacy-retirement",
        )
        return

    raise CanaryProblem(f"unhandled scenario {scenario}/{control}")


# ----------------------------------------------------------------------------------------------------------------
# Observation (recomputed from actual store, never from recorded claims)
# ----------------------------------------------------------------------------------------------------------------


def _safe_load(path: Path):
    try:
        return read_json(path)
    except (OSError, json.JSONDecodeError):
        return None


def _dir_digests(path: Path) -> dict[str, str]:
    if not path.is_dir():
        return {}
    result = {}
    for item in sorted(path.iterdir()):
        if item.is_file():
            result[item.name] = sha256_file(item)
    return result


def observe_case(case_dir: Path) -> dict:
    remote_git = case_dir / "remote.git"
    refs = []
    branches = []
    if (remote_git / "HEAD").exists() or (remote_git / "objects").exists():
        try:
            raw = git(remote_git, "for-each-ref", "--format=%(refname) %(objecttype) %(objectname)")
            for line in raw.splitlines():
                parts = line.split()
                if len(parts) == 3:
                    name, kind, oid = parts
                    if name.startswith("refs/heads/"):
                        branches.append(name)
                    if name.startswith("refs/tags/"):
                        tag_name = name[len("refs/tags/"):]
                        peeled = git(remote_git, "rev-parse", f"{name}^{{commit}}")
                        embedded = None
                        if kind == "tag":
                            body = git(remote_git, "cat-file", "-p", name)
                            for body_line in body.splitlines():
                                if body_line == "":
                                    break
                                if body_line.startswith("tag "):
                                    embedded = body_line[4:]
                        refs.append(
                            {
                                "name": tag_name,
                                "object_type": kind,
                                "object_id": oid,
                                "peeled_commit": peeled,
                                "tag_name": embedded,
                            }
                        )
        except CanaryProblem:
            refs = []
            branches = []
    refs = sorted(refs, key=lambda item: item["name"])
    releases_dir = case_dir / "store" / "releases"
    releases = {}
    if releases_dir.is_dir():
        for path in sorted(releases_dir.glob("*.json")):
            doc = _safe_load(path)
            if isinstance(doc, dict):
                releases[doc.get("tag", path.stem)] = doc
    release_assets = {}
    for tag in sorted(releases):
        release_assets[tag] = _dir_digests(releases_dir / tag / "assets")
    tags_dir = case_dir / "store" / "tags"
    seal_digests = {}
    if tags_dir.is_dir():
        for path in sorted(tags_dir.iterdir()):
            seal = _safe_load(path / "seal.json")
            if isinstance(seal, dict) and isinstance(seal.get("bundle_digest"), str):
                seal_digests[path.name] = seal["bundle_digest"]
    mirror_dir = case_dir / "store" / "mirror"
    mirror_digests = {}
    if mirror_dir.is_dir():
        for path in sorted(mirror_dir.iterdir()):
            if path.is_dir():
                mirror_digests[path.name] = _dir_digests(path / "assets")
    legacy_before = _safe_load(case_dir / "store" / "legacy" / "inventory-before.json")
    legacy_after = _safe_load(case_dir / "store" / "legacy" / "inventory-after.json")
    routes = _safe_load(case_dir / "store" / "legacy" / "routes.json")
    route_statuses = {}
    if isinstance(routes, dict):
        for route in routes.get("routes", []):
            if isinstance(route, dict) and isinstance(route.get("id"), str):
                route_statuses[route["id"]] = route.get("status")
    final_root = _safe_load(case_dir / "store" / "checks" / "final-root.json")
    final_root_checks = []
    final_root_removed = []
    if isinstance(final_root, dict):
        for check in final_root.get("checks", []):
            if isinstance(check, dict):
                final_root_checks.append({"name": check.get("name"), "status": check.get("status")})
        cleanup = final_root.get("cleanup")
        if isinstance(cleanup, dict) and isinstance(cleanup.get("removed"), list):
            final_root_removed = list(cleanup["removed"])
    qualification = _safe_load(case_dir / "store" / "legacy" / "qualification.json")
    qualification_controls = []
    qualification_complete = None
    qualification_receipt_state = None
    if isinstance(qualification, dict):
        qualification_complete = qualification.get("complete")
        replacement = qualification.get("replacement")
        if isinstance(replacement, dict):
            qualification_receipt_state = replacement.get("receipt_state")
        if isinstance(qualification.get("coverage"), dict):
            for scenario in sorted(qualification["coverage"]):
                controls = qualification["coverage"][scenario]
                if isinstance(controls, dict):
                    for control in sorted(controls):
                        entry = controls[control]
                        if isinstance(entry, dict):
                            qualification_controls.append(
                                f"{scenario}/{control}:{entry.get('status')}:{entry.get('evidence_sha256')}"
                            )
                        else:
                            qualification_controls.append(f"{scenario}/{control}:{entry}")
    ledger = _safe_load(case_dir / "store" / "ledger.json")
    entries = []
    discarded_count = 0
    if isinstance(ledger, dict):
        for entry in ledger.get("entries", []):
            if isinstance(entry, dict):
                entries.append(
                    {
                        "patch": entry.get("patch"),
                        "tag": entry.get("tag"),
                        "state": entry.get("state"),
                        "release_id": entry.get("release_id"),
                        "tag_object": entry.get("tag_object"),
                        "commit": entry.get("commit"),
                    }
                )
        discarded_count = len(ledger.get("discarded_attempts", []))
    deployment = _safe_load(case_dir / "store" / "deployments.json")
    current_deployment = deployment.get("current") if isinstance(deployment, dict) else None
    recovery_dir = case_dir / "store" / "recovery"
    recovery = {}
    if recovery_dir.is_dir():
        for path in sorted(recovery_dir.glob("*.json")):
            doc = _safe_load(path)
            if isinstance(doc, dict):
                recovery[path.stem] = {
                    "observed_release_ids": doc.get("observed_release_ids"),
                    "published_again": doc.get("published_again"),
                    "bundle_digest": doc.get("bundle_digest"),
                    "reconciled": doc.get("reconciled"),
                }
    return {
        "branch_refs": branches,
        "tag_count": len(refs),
        "branch_ref_count": len(branches),
        "remote_ref_count": len(refs) + len(branches),
        "tag_refs": refs,
        "release_count": len(releases),
        "draft_release_count": sum(1 for item in releases.values() if item.get("state") == "draft"),
        "published_release_count": sum(1 for item in releases.values() if item.get("state") == "published"),
        "quarantined_release_count": sum(1 for item in releases.values() if item.get("state") == "quarantined"),
        "release_ids": sorted(
            item.get("id") for item in releases.values() if isinstance(item.get("id"), int)
        ),
        "release_asset_digests": release_assets,
        "ledger_entries": entries,
        "discarded_attempt_count": discarded_count,
        "deployment": current_deployment,
        "seal_bundle_digests": seal_digests,
        "mirror_asset_digests": mirror_digests,
        "legacy_inventory_before_sha256": canonical_digest(legacy_before) if legacy_before is not None else None,
        "legacy_inventory_after_sha256": canonical_digest(legacy_after) if legacy_after is not None else None,
        "legacy_routes": route_statuses,
        "final_root_checks": final_root_checks,
        "final_root_last_status": final_root_checks[-1]["status"] if final_root_checks else None,
        "final_root_removed": final_root_removed,
        "qualification_complete": qualification_complete,
        "qualification_receipt_state": qualification_receipt_state,
        "qualification_controls": qualification_controls,
        "recovery": recovery,
    }


# ----------------------------------------------------------------------------------------------------------------
# Independent verification of a recorded run and its synthetic stores
# ----------------------------------------------------------------------------------------------------------------


def _tag_objects(case_dir: Path) -> list[dict]:
    remote_git = case_dir / "remote.git"
    if not remote_git.is_dir():
        return []
    try:
        return protocol.git_remote_refs(remote_git)
    except protocol.Problem:
        return []


def _remote_refs(case_dir: Path) -> tuple[list[str], list[dict]]:
    remote_git = case_dir / "remote.git"
    branches: list[str] = []
    tags: list[dict] = []
    if not remote_git.is_dir():
        return branches, tags
    raw = git(remote_git, "for-each-ref", "--format=%(refname) %(objecttype) %(objectname)")
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        name, kind, oid = parts
        if name.startswith("refs/heads/"):
            branches.append(name)
        elif name.startswith("refs/tags/"):
            tag = name[len("refs/tags/"):]
            peeled = git(remote_git, "rev-parse", f"{name}^{{commit}}")
            embedded = None
            if kind == "tag":
                body = git(remote_git, "cat-file", "-p", name)
                for body_line in body.splitlines():
                    if body_line == "":
                        break
                    if body_line.startswith("tag "):
                        embedded = body_line[4:]
            tags.append(
                {
                    "name": tag,
                    "object_type": kind,
                    "object_id": oid,
                    "peeled_commit": peeled,
                    "tag_name": embedded,
                }
            )
    return sorted(branches), sorted(tags, key=lambda item: item["name"])


def _check_sums(assets_dir: Path, seal: dict) -> list[str]:
    problems: list[str] = []
    sums_path = assets_dir / "SHA256SUMS"
    if not sums_path.is_file():
        return ["SHA256SUMS is missing"]
    expected = {item["name"]: item for item in seal["files"]}
    expected_names = {name for name in expected if name not in ("SHA256SUMS", "SHA256SUMS.minisig")}
    seen = set()
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if match is None:
            problems.append("SHA256SUMS has a malformed line")
            continue
        digest, name = match.groups()
        if name in seen:
            problems.append(f"SHA256SUMS repeats {name}")
        seen.add(name)
        path = assets_dir / name
        if not path.is_file():
            problems.append(f"SHA256SUMS names missing file {name}")
            continue
        if sha256_file(path) != digest:
            problems.append(f"SHA256SUMS digest differs for {name}")
        if name not in expected:
            problems.append(f"SHA256SUMS names unsealed file {name}")
    if seen != expected_names:
        problems.append("SHA256SUMS file set differs from the sealed bundle")
    return problems


def _validate_signing(
    plan: dict,
    case_dir: Path,
    tag_dir: Path,
    manifest: dict,
    seal: dict,
    at: str,
    minisign: str | None,
) -> list[str]:
    problems: list[str] = []
    if seal["signing"]["disposition"] == "signed":
        sums = tag_dir / "assets" / "SHA256SUMS"
        public_key = case_dir / "store" / "keys" / "release.pub"
        ok, detail = verify_checksums(minisign, public_key, sums)
        if not ok:
            problems.append(f"signed bundle minisign verification failed for {tag_dir.name}: {detail}")
    else:
        if "SHA256SUMS.minisig" in {item["name"] for item in seal["files"]}:
            problems.append("excepted bundle carries a signature file")
        exception = manifest["signing"].get("exception")
        if not isinstance(exception, dict):
            problems.append("excepted bundle has no manifest exception")
        else:
            owner = exception.get("owner")
            if owner not in plan["policy"]["approved_owners"]:
                problems.append(f"exception owner {owner!r} is not an approved owner")
            try:
                expires = parse_date(exception.get("expires"))
                max_expiry = parse_date(plan["policy"]["exception_max_expiry"])
                if expires > max_expiry:
                    problems.append("exception expiry exceeds the policy bound")
                if expires < parse_date(date_of(at)):
                    problems.append("exception is expired at the canary case time")
            except CanaryProblem as error:
                problems.append(str(error))
            exception_path = tag_dir / "exception.json"
            if not exception_path.is_file():
                problems.append("exception source file is missing from the tag store")
            else:
                try:
                    if read_json(exception_path) != exception:
                        problems.append("exception source file differs from release.json")
                except (OSError, json.JSONDecodeError):
                    problems.append("exception source file is not valid JSON")
    return problems


def _validate_tag_docs(
    plan: dict,
    case_dir: Path,
    inventory: dict,
    at: str,
    minisign: str | None,
    gaps: list[str],
) -> dict[str, dict]:
    result: dict[str, dict] = {}
    tags_dir = case_dir / "store" / "tags"
    if not tags_dir.is_dir():
        return result
    for tag_dir in sorted(path for path in tags_dir.iterdir() if path.is_dir()):
        tag = tag_dir.name
        entry: dict = {"tag": tag, "problems": []}
        result[tag] = entry
        try:
            protocol.validate_tag_and_version(tag, protocol.format_version(protocol.beta_patch(tag)))
        except protocol.Problem as error:
            gaps.append(f"store tag {tag!r} has an invalid name: {error}")
            continue
        assets_dir = tag_dir / "assets"
        manifest_path = tag_dir / "manifest.json"
        manifest_bytes = manifest_path.read_bytes() if manifest_path.is_file() else b""
        release_asset = assets_dir / "release.json"
        if not manifest_path.is_file() or not release_asset.is_file():
            gaps.append(f"tag {tag}: manifest or release.json asset is missing")
            continue
        if manifest_bytes != release_asset.read_bytes():
            gaps.append(f"tag {tag}: manifest.json differs from assets/release.json")
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            protocol.validate_release(manifest, inventory=inventory, as_of=date_of(at))
            entry["manifest"] = manifest
        except (json.JSONDecodeError, protocol.Problem) as error:
            gaps.append(f"tag {tag}: release.json is invalid: {error}")
            continue
        seal_path = tag_dir / "seal.json"
        if not seal_path.is_file():
            gaps.append(f"tag {tag}: seal.json is missing")
            continue
        try:
            seal = read_json(seal_path)
            protocol.validate_bundle(seal, as_of=date_of(at))
            protocol.validate_release_against_bundle(manifest, seal, as_of=date_of(at))
            entry["seal"] = seal
        except (protocol.Problem, json.JSONDecodeError) as error:
            gaps.append(f"tag {tag}: sealed bundle is invalid: {error}")
            continue
        listed = {item["name"]: item for item in seal["files"]}
        actual_names = {path.name for path in assets_dir.iterdir() if path.is_file()}
        if actual_names != set(listed):
            gaps.append(f"tag {tag}: staged asset names differ from the sealed bundle")
        for name, item in listed.items():
            path = assets_dir / name
            if not path.is_file():
                continue
            data = path.read_bytes()
            if len(data) != item["bytes"] or sha256_bytes(data) != item["sha256"]:
                gaps.append(f"tag {tag}: staged asset {name} differs from the sealed bundle")
        for problem in _check_sums(assets_dir, seal):
            gaps.append(f"tag {tag}: {problem}")
        payload_names = actual_names - {"release.json", "SHA256SUMS", "SHA256SUMS.minisig"}
        manifest_files = {item["name"]: item for item in manifest["files"]}
        if set(manifest_files) != payload_names:
            gaps.append(f"tag {tag}: manifest payload file set differs from the staged payload files")
        for name, item in manifest_files.items():
            path = assets_dir / name
            if path.is_file():
                data = path.read_bytes()
                if len(data) != item["bytes"] or sha256_bytes(data) != item["sha256"]:
                    gaps.append(f"tag {tag}: manifest digest or length differs for {name}")
        for problem in _validate_signing(plan, case_dir, tag_dir, manifest, seal, at, minisign):
            gaps.append(f"tag {tag}: {problem}")
        approval_path = tag_dir / "approval.json"
        if approval_path.is_file():
            try:
                entry["approval"] = evaluate_approval_document(plan, inventory, tag_dir, manifest, seal, at)
            except (CanaryProblem, json.JSONDecodeError, KeyError) as error:
                gaps.append(f"tag {tag}: approval is invalid: {error}")
        receipt_path = tag_dir / "receipt.json"
        if receipt_path.is_file():
            try:
                receipt = read_json(receipt_path)
                protocol.validate_receipt(receipt, bundle=seal, as_of=date_of(at))
                if receipt["state"] == "verified":
                    protocol.validate_verified_receipt(receipt, bundle=seal, as_of=date_of(at))
                entry["receipt"] = receipt
            except (protocol.Problem, json.JSONDecodeError) as error:
                gaps.append(f"tag {tag}: receipt is invalid: {error}")
    return result


def _validate_releases(case_dir: Path, ledger: dict, gaps: list[str]) -> dict[str, dict]:
    releases: dict[str, dict] = {}
    releases_dir = case_dir / "store" / "releases"
    if not releases_dir.is_dir():
        return releases
    expected_fields = {
        "schema", "id", "tag", "draft", "prerelease", "latest", "state",
        "owner_run", "owner_workflow", "notes", "assets",
    }
    seen_ids: set[int] = set()
    for path in sorted(releases_dir.glob("*.json")):
        try:
            record = read_json(path)
        except json.JSONDecodeError:
            gaps.append(f"release record {path.name} is not valid JSON")
            continue
        if not isinstance(record, dict) or set(record) != expected_fields:
            gaps.append(f"release record {path.name} does not match the closed canary record")
            continue
        tag = record.get("tag")
        if record.get("schema") != "canary-remote-release.v1" or tag != path.stem:
            gaps.append(f"release record {path.name} has an invalid schema or tag")
            continue
        release_id = record.get("id")
        if not isinstance(release_id, int) or isinstance(release_id, bool) or release_id < 1:
            gaps.append(f"release {tag}: id must be a positive integer")
        elif release_id in seen_ids:
            gaps.append(f"release {tag}: duplicate release id {release_id}")
        else:
            seen_ids.add(release_id)
        state = record.get("state")
        draft = record.get("draft")
        prerelease = record.get("prerelease")
        latest = record.get("latest")
        if state not in ("draft", "published", "quarantined"):
            gaps.append(f"release {tag}: unknown state {state!r}")
        elif state == "draft" and draft is not True:
            gaps.append(f"release {tag}: a draft release must have draft=true")
        elif state in ("published", "quarantined") and (draft is not False or prerelease is not True or latest is not False):
            gaps.append(f"release {tag}: a published beta must be non-draft, prerelease and latest=false")
        if not isinstance(record.get("assets"), list):
            gaps.append(f"release {tag}: assets must be a list")
            continue
        asset_dir = releases_dir / tag / "assets"
        actual_dir = {}
        if asset_dir.is_dir():
            for item in sorted(asset_dir.iterdir()):
                if item.is_file():
                    data = item.read_bytes()
                    actual_dir[item.name] = {"bytes": len(data), "sha256": sha256_bytes(data)}
        record_assets = {}
        seen_names: set[str] = set()
        seen_asset_ids: set[int] = set()
        for asset in record["assets"]:
            if not isinstance(asset, dict) or set(asset) != {"id", "name", "bytes", "sha256"}:
                gaps.append(f"release {tag}: malformed asset entry")
                continue
            if asset["name"] in seen_names or asset["id"] in seen_asset_ids:
                gaps.append(f"release {tag}: duplicate asset name or id")
            seen_names.add(asset["name"])
            seen_asset_ids.add(asset["id"])
            record_assets[asset["name"]] = {"bytes": asset["bytes"], "sha256": asset["sha256"]}
        if set(actual_dir) != set(record_assets):
            gaps.append(f"release {tag}: stored asset names differ from the release record")
        mismatches = sorted(
            name for name in set(actual_dir) & set(record_assets) if actual_dir[name] != record_assets[name]
        )
        releases[tag] = {
            "record": record,
            "actual_assets": actual_dir,
            "record_assets": record_assets,
            "asset_mismatches": mismatches,
            "asset_dir": asset_dir,
        }
    for tag, item in releases.items():
        mismatches = item["asset_mismatches"]
        if mismatches and not (
            item["record"]["state"] == "quarantined"
            and any(entry["tag"] == tag and entry["state"] == "quarantined" for entry in ledger.get("entries", []))
        ):
            gaps.append(f"release {tag}: stored bytes differ from the release record for {', '.join(mismatches)}")
    return releases


def _validate_deployment(
    case_dir: Path,
    ledger: dict,
    tag_docs: dict,
    releases: dict,
    gaps: list[str],
) -> dict:
    path = case_dir / "store" / "deployments.json"
    if not path.is_file():
        gaps.append("store/deployments.json is missing")
        return {"current": None, "history": []}
    try:
        document = read_json(path)
    except json.JSONDecodeError:
        gaps.append("store/deployments.json is not valid JSON")
        return {"current": None, "history": []}
    if not isinstance(document, dict) or set(document) != {"schema", "current", "history"}:
        gaps.append("store/deployments.json does not match the closed schema")
        return {"current": None, "history": []}
    if document["schema"] != "canary-deployments.v1" or not isinstance(document["history"], list):
        gaps.append("store/deployments.json has an invalid schema or history")
        return {"current": None, "history": []}

    def valid_pin(pin: object, label: str) -> bool:
        if pin is None:
            return True
        if not isinstance(pin, dict) or set(pin) != {"tag", "bundle_digest", "release_id"}:
            gaps.append(f"{label}: malformed deployment pin")
            return False
        tag = pin["tag"]
        entry = next((item for item in ledger.get("entries", []) if item["tag"] == tag), None)
        release = releases.get(tag)
        docs = tag_docs.get(tag, {})
        receipt = docs.get("receipt")
        if entry is None or entry["state"] != "verified":
            gaps.append(f"{label}: deployment tag {tag!r} is not verified in the ledger")
            return False
        if release is None or release["record"]["state"] != "published":
            gaps.append(f"{label}: deployment tag {tag!r} has no published release")
            return False
        if release["asset_mismatches"]:
            gaps.append(f"{label}: deployment tag {tag!r} has mismatched release assets")
            return False
        if not isinstance(receipt, dict) or receipt.get("state") != "verified":
            gaps.append(f"{label}: deployment tag {tag!r} has no verified receipt")
            return False
        if (
            pin["bundle_digest"] != receipt.get("bundle_digest")
            or pin["release_id"] != release["record"].get("id")
            or receipt.get("release", {}).get("id") != pin["release_id"]
        ):
            gaps.append(f"{label}: deployment pin does not match the verified receipt")
            return False
        return True

    valid_pin(document["current"], "deployment current")
    for index, pin in enumerate(document["history"]):
        valid_pin(pin, f"deployment history[{index}]")
    return document


def _validate_dependencies(case_dir: Path, plan: dict, at: str, gaps: list[str]) -> dict | None:
    directory = case_dir / "store" / "dependencies"
    lock_path = directory / "lock.json"
    receipt_path = directory / "receipt.json"
    if not lock_path.is_file() and not receipt_path.is_file():
        return None
    if not lock_path.is_file() or not receipt_path.is_file():
        gaps.append("dependency lock or receipt is missing")
        return None
    try:
        lock = read_json(lock_path)
        protocol.validate_staged_dependency(lock)
        receipt = read_json(receipt_path)
        protocol.validate_receipt(receipt, as_of=date_of(at))
    except (protocol.Problem, json.JSONDecodeError) as error:
        gaps.append(f"dependency documents are invalid: {error}")
        return None
    return {"lock": lock, "receipt": receipt, "assets_dir": directory / "upstream-assets"}


def _scan_secrets(case_dir: Path, gaps: list[str]) -> None:
    store = case_dir / "store"
    if not store.is_dir():
        return
    for path in store.rglob("*"):
        if path.is_file() and path.suffix == ".key":
            gaps.append(f"secret key material found in store: {path.relative_to(case_dir)}")
        if path.is_file() and path.suffix in (".json", ".txt", ".md"):
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if "minisign secret key" in text.lower() or "BEGIN PRIVATE KEY" in text:
                gaps.append(f"secret key material found in {path.relative_to(case_dir)}")


def _scan_secret_tree(root: Path, gaps: list[str]) -> None:
    for path in root.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix == ".key":
            gaps.append(f"secret key material found in run store: {path.relative_to(root)}")
        if path.suffix in (".json", ".txt", ".md", ".py"):
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if "minisign secret key" in text.lower() or "BEGIN PRIVATE KEY" in text:
                gaps.append(f"secret key material found in {path.relative_to(root)}")


def _check_control(
    scenario: str,
    control: str,
    case_doc: dict,
    view: dict,
    plan: dict,
    at: str,
    minisign: str | None,
) -> list[str]:
    gaps: list[str] = []
    require = lambda condition, message: None if condition else gaps.append(message)
    notes: list[str] = []
    ledger = view["ledger"]
    entries = ledger.get("entries", []) if isinstance(ledger, dict) else []
    entries_by_tag = {entry["tag"]: entry for entry in entries}
    releases = view["releases"]
    tag_docs = view["tag_docs"]
    request = case_doc["request"]
    outcome = case_doc["outcome"]["status"]
    outcome_reason = case_doc["outcome"].get("reason")
    outcome_gate = case_doc["outcome"].get("gate")
    expected = SCENARIOS[scenario][control]["outcome"]
    require(outcome == expected, f"outcome {outcome!r} differs from expected {expected!r}")
    expected_gate = EXPECTED_GATES.get(f"{scenario}/{control}")
    require(outcome_gate == expected_gate, f"outcome gate {outcome_gate!r} differs from expected {expected_gate!r}")
    target = next((item for item in plan["targets"] if item["repository"] == request["repository"]), None)

    def require_gate_rejection(label: str, action) -> str | None:
        try:
            detail = expect_gate_rejection(label, action)
        except (protocol.Problem, CanaryProblem) as error:
            gaps.append(str(error))
            return None
        if outcome_reason != detail:
            gaps.append(f"recorded outcome reason differs from the {label} gate: {detail}")
        return detail

    def require_gate_acceptance(label: str, action):
        try:
            return expect_gate_acceptance(label, action)
        except (protocol.Problem, CanaryProblem) as error:
            gaps.append(str(error))
            return None

    def verified(tag: str) -> bool:
        entry = entries_by_tag.get(tag)
        release = releases.get(tag)
        docs = tag_docs.get(tag, {})
        receipt = docs.get("receipt")
        approval = docs.get("approval")
        seal = docs.get("seal")
        manifest = docs.get("manifest")
        if not entry or entry["state"] != "verified" or entry["release_id"] is None:
            return False
        if not release or release["record"]["state"] != "published" or release["asset_mismatches"]:
            return False
        if not receipt or receipt.get("state") != "verified" or not seal or not manifest:
            return False
        if receipt.get("release", {}).get("id") != release["record"]["id"]:
            return False
        if entry["release_id"] != release["record"]["id"] or entry["tag_object"] != receipt.get("tag_object"):
            return False
        if receipt.get("manifest_sha256") != seal.get("release_manifest_sha256"):
            return False
        if receipt.get("bundle_digest") != seal.get("bundle_digest"):
            return False
        receipt_assets = {
            item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]}
            for item in receipt.get("assets", [])
        }
        if receipt_assets != {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in seal["files"]}:
            return False
        if receipt_assets != release["actual_assets"]:
            return False
        if not approval or not approval.get("_current"):
            return False
        return True

    def rejected_no_release(tag: str | None = None) -> None:
        if tag is not None:
            require(tag not in releases, f"rejected control created a Release for {tag}")
            require(tag not in entries_by_tag or entries_by_tag[tag]["state"] != "verified", "rejected control verified tag")
        require(
            view["observed"]["release_count"] == 0,
            f"rejected control created {view['observed']['release_count']} Release(s)",
        )

    def pretag_refused(stage: str | None = None) -> None:
        require(view["observed"]["tag_count"] == 0, "pre-tag refusal created a tag")
        require(view["observed"]["release_count"] == 0, "pre-tag refusal created a Release")
        attempts = view["ledger"].get("discarded_attempts", [])
        require(len(attempts) >= 1, "pre-tag refusal is not recorded in discarded_attempts")
        if attempts:
            require(attempts[-1].get("outcome") == "rejected", "discarded attempt is not rejected")
            if stage is not None:
                require(attempts[-1].get("stage") == stage, f"discarded attempt stage is not {stage}")

    def tag_spent_no_release(tag: str, state: str, allow_draft: bool = False) -> None:
        entry = entries_by_tag.get(tag)
        require(tag in view["remote_tags"], f"tag {tag} is absent from the synthetic remote")
        require(entry is not None, f"ledger has no entry for spent tag {tag}")
        if entry:
            require(entry["state"] == state, f"ledger entry for {tag} is {entry['state']!r}, not {state!r}")
            require(entry["release_id"] is None, f"ledger entry for {tag} must not have a release id")
        if tag in releases:
            record = releases[tag]["record"]
            require(allow_draft and record["state"] == "draft", f"spent tag {tag} must not have a published Release in this control")

    if scenario == "canary-targets":
        if control in ("pass-public-signed", "pass-private-signed"):
            desired = "public" if control == "pass-public-signed" else "private"
            require(target is not None, "accepted target is not in the approved plan")
            if target:
                require(target["visibility"] == desired, "accepted target has the wrong visibility")
                require(request["runner"] == target["runner"], "accepted request runner differs from the plan")
                require(request["product"] is False and request["disposable"] is True, "accepted target is not disposable")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
            require(verified("beta-v0.0.0"), "signed canary release is not verified")
            require(view["observed"]["tag_count"] == 1 and view["observed"]["release_count"] == 1,
                    "expected one remote tag and one Release")
        elif control == "fail-product-target":
            require(
                request["product"] is True
                or not request["repository"].split("/", 1)[-1].startswith("canary-"),
                "product-target control does not name a product repository",
            )
            require_gate_rejection("product target", lambda: request_gate(plan, request, at))
            pretag_refused("prepared")
        elif control == "fail-wrong-runner":
            require(request["visibility"] == "public" and request["runner"] == "boxd",
                    "wrong-runner control does not contradict public runner selection")
            require_gate_rejection("wrong runner", lambda: request_gate(plan, request, at))
            pretag_refused("prepared")
    elif scenario == "signing":
        if control == "pass-valid-signature":
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
            require(verified("beta-v0.0.0"), "signed release is not verified")
            seal = tag_docs.get("beta-v0.0.0", {}).get("seal")
            require(seal and seal["signing"]["disposition"] == "signed", "bundle is not signed")
            require(seal and "SHA256SUMS.minisig" in {item["name"] for item in seal["files"]},
                    "signed bundle lacks SHA256SUMS.minisig")
            sums = view["case_dir"] / "store" / "tags" / "beta-v0.0.0" / "assets" / "SHA256SUMS"
            public_key = view["case_dir"] / "store" / "keys" / "release.pub"
            ok, detail = verify_checksums(minisign, public_key, sums)
            require(ok, f"signed bundle minisign verification failed: {detail}")
        elif control == "fail-tampered-signature":
            tag = "beta-v0.0.0"
            tag_spent_no_release(tag, "tagged")
            attempt_dir = view["case_dir"] / "store" / "attempts" / tag / "assets"
            require((attempt_dir / "SHA256SUMS.minisig").is_file(), "tampered signature attempt is missing")
            require(tag in tag_docs, "valid intended seal is missing for comparison")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
            if tag in tag_docs and (attempt_dir / "SHA256SUMS.minisig").is_file():
                seal_expected = next(
                    item["sha256"] for item in tag_docs[tag]["seal"]["files"] if item["name"] == "SHA256SUMS.minisig"
                )
                require(sha256_file(attempt_dir / "SHA256SUMS.minisig") != seal_expected,
                        "attempt signature was not tampered")
                public_key = view["case_dir"] / "store" / "keys" / "release.pub"
                ok, detail = verify_checksums(minisign, public_key, attempt_dir / "SHA256SUMS")
                require(not ok, "tampered signature unexpectedly verified")
                if not ok and detail and outcome_reason and detail not in outcome_reason:
                    gaps.append(f"recorded tampered signature reason differs from the minisign gate: {detail}")
        elif control == "fail-partial-key-config":
            signing = request["signing"]
            require(
                bool(signing.get("secret_configured")) != bool(signing.get("public_configured")),
                "partial-key control does not configure exactly one key input",
            )
            require_gate_rejection("partial signing configuration", lambda: request_gate(plan, request, at))
            pretag_refused("prepared")
    elif scenario == "seal":
        if control == "pass-current-seal":
            tag = "beta-v0.0.0"
            docs = tag_docs.get(tag, {})
            manifest = docs.get("manifest")
            seal = docs.get("seal")
            require(manifest is not None and seal is not None, "current seal documents are missing")
            if manifest is not None and seal is not None:
                require_gate_acceptance(
                    "seal gate",
                    lambda: check_seal_gate(tag, manifest, seal, ledger, at),
                )
                entry = entries_by_tag.get(tag)
                require(
                    entry is not None and entry["bundle_digest"] == seal["bundle_digest"],
                    "current seal digest does not match the ledger",
                )
            require(verified(tag), "sealed release is not verified")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-missing-seal":
            case_dir = view["case_dir"]
            attempt_dir = case_dir / "store" / "attempts" / "beta-v0.0.0"
            manifest_path = attempt_dir / "manifest.json"
            require(manifest_path.is_file(), "missing-seal attempt manifest is missing")
            require(not (attempt_dir / "seal.json").exists(), "missing-seal attempt still stores a seal")
            if manifest_path.is_file():
                detail = require_gate_rejection(
                    "seal",
                    lambda: check_seal_gate(
                        "beta-v0.0.0", read_json(manifest_path), None, ledger, at
                    ),
                )
                if detail is not None:
                    require(detail == "seal is missing", f"unexpected missing seal error: {detail}")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-changed-seal":
            case_dir = view["case_dir"]
            attempt_dir = case_dir / "store" / "attempts" / "beta-v0.0.0"
            manifest_path = attempt_dir / "manifest.json"
            seal_path = attempt_dir / "seal.json"
            require(manifest_path.is_file() and seal_path.is_file(), "changed-seal attempt documents are missing")
            if manifest_path.is_file() and seal_path.is_file():
                changed = read_json(seal_path)
                detail = require_gate_rejection(
                    "seal",
                    lambda: check_seal_gate("beta-v0.0.0", read_json(manifest_path), changed, ledger, at),
                )
                if detail is not None:
                    require("bundle_digest" in detail, f"unexpected changed seal error: {detail}")
                require(changed.get("bundle_digest") != tag_docs.get("beta-v0.0.0", {}).get("seal", {}).get("bundle_digest"),
                        "changed-seal attempt did not change the seal")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-duplicate-seal-digest":
            candidate_path = view["case_dir"] / "store" / "attempts" / "duplicate-seal-ledger.json"
            require(candidate_path.is_file(), "duplicate-seal candidate ledger is missing")
            if candidate_path.is_file():
                candidate = read_json(candidate_path)
                detail = require_gate_rejection(
                    "duplicate seal digest",
                    lambda: check_duplicate_seal_digest_gate(candidate),
                )
                if detail is not None:
                    require("duplicate bundle digest" in detail, f"unexpected duplicate seal error: {detail}")
                candidate_entries = candidate.get("entries", []) if isinstance(candidate, dict) else []
                digests = [item.get("bundle_digest") for item in candidate_entries if isinstance(item, dict)]
                require(len(digests) == 2 and digests[0] == digests[1],
                        "duplicate-seal candidate does not bind the same digest twice")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "exception":
        if control == "pass-bounded-exception":
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
            require(verified("beta-v0.0.0"), "excepted release is not verified")
            seal = tag_docs.get("beta-v0.0.0", {}).get("seal")
            manifest = tag_docs.get("beta-v0.0.0", {}).get("manifest")
            require(seal and seal["signing"]["disposition"] == "exception", "bundle is not an exception bundle")
            require(seal and seal["signing"]["signature"] is None, "excepted bundle carries a signature")
            require(manifest and manifest["signing"]["disposition"] == "exception", "manifest is not excepted")
            if manifest:
                require_gate_acceptance(
                    "validate-release exception gate",
                    lambda: protocol.validate_release(manifest, inventory=view["inventory"], as_of=date_of(at)),
                )
        elif control in ("fail-expired-exception", "fail-missing-exception"):
            pretag_refused("sealed")
            attempt_dir = view["case_dir"] / "store" / "attempts" / "beta-v0.0.0"
            manifest_path = attempt_dir / "manifest.json"
            require(manifest_path.is_file(), "exception attempt manifest is missing")
            if manifest_path.is_file():
                try:
                    manifest = read_json(manifest_path)
                except (OSError, json.JSONDecodeError) as error:
                    gaps.append(f"exception attempt manifest is unreadable: {error}")
                else:
                    detail = require_gate_rejection(
                        "signing exception",
                        lambda: protocol.validate_release(manifest, inventory=view["inventory"], as_of=date_of(at)),
                    )
                    if detail is not None:
                        if control == "fail-expired-exception":
                            require("expired" in detail.lower(), f"expected expired exception error, got {detail}")
                        else:
                            require("exception is required" in detail.lower(), f"expected missing exception error, got {detail}")
    elif scenario == "counter":
        if control == "pass-next-patch":
            require(verified("beta-v0.0.0") and verified("beta-v0.0.1"), "both patch releases are not verified")
            require(view["observed"]["tag_count"] == 2 and view["observed"]["release_count"] == 2,
                    "expected two remote tags and two Releases")
            require([entry["state"] for entry in entries] == ["verified", "verified"],
                    "ledger entries are not contiguous verified patches")
            previous = next(
                (snap for snap in view["ledger_history"]
                 if len(snap.get("entries", [])) == 1
                 and snap["entries"][0]["tag"] == "beta-v0.0.0"
                 and snap["entries"][0]["state"] == "verified"),
                None,
            )
            require(previous is not None, "ledger history lacks the verified patch 0 snapshot before patch 1")
            if previous is not None:
                refs = [ref for ref in view["protocol_refs"] if ref["name"] != "beta-v0.0.1"]
                decision = require_gate_acceptance(
                    "plan-tag allocation gate",
                    lambda: protocol.plan_tag(
                        previous, refs, tag="beta-v0.0.1", version="0.0.1-beta",
                        commit=request["commit"], approved_commit=request["commit"], default_tip=request["commit"],
                        bundle=_stored_bundle(view["case_dir"], "beta-v0.0.1"), as_of=date_of(at),
                    ),
                )
                if decision is not None:
                    require(decision.get("action") == "allocate" and decision.get("patch") == 1,
                            "plan_tag gate did not allocate patch 1")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "pass-nine-to-ten":
            require(verified("beta-v0.0.9") and verified("beta-v0.0.10"),
                    "numeric 9 to 10 patch releases are not verified")
            require(view["observed"]["tag_count"] == 11 and view["observed"]["release_count"] == 2,
                    "expected eleven tags and two Releases for the 9 to 10 exercise")
            require(len(entries) == 11 and [entry["patch"] for entry in entries] == list(range(11)),
                    "ledger patches are not contiguous numeric 0 to 10")
            require(entries[9]["tag"] == "beta-v0.0.9" and entries[10]["tag"] == "beta-v0.0.10",
                    "ledger numeric 9 and 10 tags are not in order")
            require(
                entries[10]["version"] == "0.0.10-beta" and protocol.beta_patch("beta-v0.0.10") > protocol.beta_patch("beta-v0.0.9"),
                "numeric 9 to 10 grammar is not ordered numerically",
            )
            previous = next(
                (snap for snap in view["ledger_history"]
                 if len(snap.get("entries", [])) == 10
                 and snap["entries"][-1]["tag"] == "beta-v0.0.9"
                 and snap["entries"][-1]["state"] == "verified"),
                None,
            )
            require(previous is not None, "ledger history lacks the verified patch 9 snapshot before patch 10")
            if previous is not None:
                refs = [ref for ref in view["protocol_refs"] if ref["name"] != "beta-v0.0.10"]
                decision = require_gate_acceptance(
                    "plan-tag 9 to 10 gate",
                    lambda: protocol.plan_tag(
                        previous, refs, tag="beta-v0.0.10", version="0.0.10-beta",
                        commit=request["commit"], approved_commit=request["commit"], default_tip=request["commit"],
                        bundle=_stored_bundle(view["case_dir"], "beta-v0.0.10"), as_of=date_of(at),
                    ),
                )
                if decision is not None:
                    require(decision.get("action") == "allocate" and decision.get("patch") == 10,
                            "plan_tag gate did not allocate numeric patch 10 after 9")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-malformed-counter":
            pretag_refused("prepared")
            require(request["tag"] == "beta-v0.0.00", "malformed counter control does not use beta-v0.0.00")
            detail = require_gate_rejection(
                "malformed counter",
                lambda: protocol.validate_tag_and_version(request["tag"], request["version"]),
            )
            if detail is not None:
                require("leading zero" in detail, f"unexpected malformed counter error: {detail}")
        elif control == "fail-skipped-counter":
            require(verified("beta-v0.0.0"), "previous verified patch was not preserved")
            require("beta-v0.0.2" not in view["remote_tags"], "skipped patch created a tag")
            require(view["observed"]["release_count"] == 1, "skipped patch changed the Release count")
            require(view["observed"]["tag_count"] == 1, "skipped patch changed the tag count")
            refs = view["protocol_refs"]
            detail = require_gate_rejection(
                "skipped patch",
                lambda: protocol.plan_tag(
                    ledger, refs, tag="beta-v0.0.2", version="0.0.2-beta",
                    commit=request["commit"], approved_commit=request["commit"], default_tip=request["commit"],
                    bundle=_stored_bundle(view["case_dir"], "beta-v0.0.2"), as_of=date_of(at),
                ),
            )
            if detail is not None:
                require("skips patch" in detail, f"unexpected skipped patch error: {detail}")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "workflow-identity":
        if control == "pass-matching-issuer-callee":
            require(verified("beta-v0.0.0"), "release is not verified")
            workflow = request["workflow"]
            require(workflow["issuer"] == plan["policy"]["workflow_issuer"], "workflow issuer does not match policy")
            require(workflow["callee"] == plan["policy"]["callee"], "callee does not match the approved pin")
            require(workflow["caller"]["repository"] == request["repository"], "caller repository mismatch")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-wrong-issuer":
            require(request["workflow"]["issuer"] != plan["policy"]["workflow_issuer"],
                    "wrong-issuer control uses the trusted issuer")
            require_gate_rejection("workflow identity", lambda: request_gate(plan, request, at))
            pretag_refused("approved")
        elif control == "fail-wrong-callee":
            require(request["workflow"]["callee"] != plan["policy"]["callee"],
                    "wrong-callee control uses the approved callee")
            require_gate_rejection("workflow identity", lambda: request_gate(plan, request, at))
            pretag_refused("approved")
        elif control == "fail-untrusted-check-issuer":
            pretag_refused("evaluated")
            attempt_dir = view["case_dir"] / "store" / "attempts" / "beta-v0.0.0"
            manifest_path = attempt_dir / "manifest.json"
            require(manifest_path.is_file(), "untrusted check attempt manifest is missing")
            if manifest_path.is_file():
                try:
                    manifest = read_json(manifest_path)
                except (OSError, json.JSONDecodeError) as error:
                    gaps.append(f"untrusted check attempt manifest is unreadable: {error}")
                else:
                    detail = require_gate_rejection(
                        "untrusted check issuer",
                        lambda: protocol.validate_release(manifest, inventory=view["inventory"], as_of=date_of(at)),
                    )
                    if detail is not None:
                        require("trusted issuer" in detail, f"unexpected untrusted check error: {detail}")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "approval":
        if control == "pass-current-approval":
            require(verified("beta-v0.0.0"), "release is not verified")
            tag_dir = view["case_dir"] / "store" / "tags" / "beta-v0.0.0"
            docs = tag_docs.get("beta-v0.0.0", {})
            if docs.get("manifest") and docs.get("seal"):
                approval = require_gate_acceptance(
                    "approval gate",
                    lambda: check_approval_current(
                        plan, view["inventory"], tag_dir, docs["manifest"], docs["seal"], at
                    ),
                )
                require(isinstance(approval, dict) and approval.get("_current") is True,
                        "approval gate did not mark approval current")
                if isinstance(approval, dict):
                    require(
                        approval.get("operator") == request["identities"]["operator"],
                        "approval executing operator differs from the request operator identity",
                    )
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-lost-approval":
            tag_spent_no_release("beta-v0.0.0", "tagged")
            tag_dir = view["case_dir"] / "store" / "tags" / "beta-v0.0.0"
            docs = tag_docs.get("beta-v0.0.0", {})
            require(docs.get("manifest") is not None and docs.get("seal") is not None,
                    "lost approval tag documents are missing")
            if docs.get("manifest") and docs.get("seal"):
                detail = require_gate_rejection(
                    "lost approval",
                    lambda: check_approval_current(
                        plan, view["inventory"], tag_dir, docs["manifest"], docs["seal"], at
                    ),
                )
                if detail is not None:
                    require("lost approval" in detail, f"unexpected lost approval error: {detail}")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control in ("fail-cross-repository-approval", "fail-cross-tag-approval"):
            attempt_dir = view["case_dir"] / "store" / "attempts" / "approval-binding"
            manifest_path = attempt_dir / "manifest.json"
            seal_path = attempt_dir / "seal.json"
            approval_path = attempt_dir / "approval.json"
            require(
                manifest_path.is_file() and seal_path.is_file() and approval_path.is_file(),
                "cross-bound approval attempt documents are missing",
            )
            if manifest_path.is_file() and seal_path.is_file() and approval_path.is_file():
                manifest = read_json(manifest_path)
                seal = read_json(seal_path)
                mutated = read_json(approval_path)
                detail = require_gate_rejection(
                    "approval binding",
                    lambda: check_approval_current(plan, view["inventory"], attempt_dir, manifest, seal, at),
                )
                if detail is not None:
                    require("candidate and seal" in detail, f"unexpected approval binding error: {detail}")
                if control == "fail-cross-repository-approval":
                    require(mutated.get("repository") != manifest.get("repository"),
                            "cross-repository approval still binds the candidate repository")
                    require(mutated.get("repository") == plan_target(plan, "private")["repository"],
                            "cross-repository approval does not name the other canary repository")
                else:
                    require(mutated.get("tag") != manifest.get("tag"),
                            "cross-tag approval still binds the candidate tag")
                    require(mutated.get("tag") == "beta-v0.0.1", "cross-tag approval does not name the other tag")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control in ("fail-absent-approval-every-state", "fail-changed-approval-every-state"):
            mode = "absent" if control == "fail-absent-approval-every-state" else "changed"
            states_path = view["case_dir"] / "store" / "attempts" / "approval-states.json"
            approval_path = view["case_dir"] / "store" / "tags" / "beta-v0.0.0" / "approval.json"
            require(states_path.is_file(), "approval state fixture is missing")
            require(approval_path.is_file(), "stored approval record is missing")
            if states_path.is_file() and approval_path.is_file():
                states_doc = read_json(states_path)
                approval = read_json(approval_path)
                detail = require_gate_rejection(
                    "approval state fault",
                    lambda: check_approval_state_faults(states_doc, {"beta-v0.0.0": approval}, mode),
                )
                if detail is not None:
                    require(
                        f"approval {mode} refused in every ledger state" in detail,
                        f"unexpected approval state fault error: {detail}",
                    )
                    for state in protocol.LEDGER_STATES:
                        require(f"{state}:" in detail, f"approval state fault gate omitted state {state}")
            require(verified("beta-v0.0.0"), "baseline approval release is not verified")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "evidence":
        if control == "pass-complete-evidence":
            require(verified("beta-v0.0.0"), "complete evidence release is not verified")
            manifest = tag_docs.get("beta-v0.0.0", {}).get("manifest")
            require(manifest is not None and {item["role"] for item in manifest["files"]} >= {
                "tarball", "conformance", "coverage", "evaluation"
            }, "synthetic plugin evidence is incomplete")
            if manifest is not None:
                require_gate_acceptance(
                    "validate-release evidence gate",
                    lambda: protocol.validate_release(manifest, inventory=view["inventory"], as_of=date_of(at)),
                )
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control in ("fail-incomplete-evidence", "fail-duplicate-file", "fail-extra-file"):
            tag_spent_no_release("beta-v0.0.0", "tagged")
            attempt_dir = view["case_dir"] / "store" / "attempts" / "beta-v0.0.0"
            manifest_path = attempt_dir / "manifest.json"
            seal_path = attempt_dir / "seal.json"
            assets_dir = attempt_dir / "assets"
            require(manifest_path.is_file(), "invalid evidence attempt manifest is missing")
            require(seal_path.is_file(), "invalid evidence attempt seal is missing")
            if manifest_path.is_file() and seal_path.is_file():
                try:
                    manifest = read_json(manifest_path)
                    seal = read_json(seal_path)
                except (OSError, json.JSONDecodeError) as error:
                    gaps.append(f"invalid evidence attempt documents are unreadable: {error}")
                else:
                    canonical_expected = sorted(
                        default_payloads(request["repository"], request["tag"], request["version"]).keys()
                    )
                    differences = payload_set_differences(
                        view["inventory"], manifest, seal, assets_dir
                    )
                    if control == "fail-incomplete-evidence":
                        detail = require_gate_rejection(
                            "missing evidence file",
                            lambda: protocol.validate_release(
                                manifest, inventory=view["inventory"], as_of=date_of(at)
                            ),
                        )
                        if detail is not None:
                            require("conformance.json" in detail, f"unexpected incomplete evidence error: {detail}")
                        require(differences["expected"] == canonical_expected, "missing control expected payload set differs")
                        require("conformance.json" in differences["missing"],
                                "missing control does not classify conformance.json as missing")
                        require(differences["changed"] == {}, "missing control also changed a payload")
                        require(differences["extra"] == {}, "missing control also has an extra payload")
                        require(differences["duplicate"] == [], "missing control also duplicates a payload")
                    elif control == "fail-duplicate-file":
                        detail = require_gate_rejection(
                            "duplicate evidence file",
                            lambda: protocol.validate_release(
                                manifest, inventory=view["inventory"], as_of=date_of(at)
                            ),
                        )
                        if detail is not None:
                            require("duplicate file name" in detail, f"unexpected duplicate file error: {detail}")
                        require(differences["expected"] == canonical_expected, "duplicate control expected payload set differs")
                        require(bool(differences["duplicate"]), "duplicate control does not classify a duplicate payload")
                        require(differences["missing"] == [], "duplicate control also has a missing payload")
                        require(differences["changed"] == {}, "duplicate control also changed a payload")
                        require(differences["extra"] == {}, "duplicate control also has an extra payload")
                    else:
                        require_gate_acceptance(
                            "validate-release extra-file baseline",
                            lambda: protocol.validate_release(
                                manifest, inventory=view["inventory"], as_of=date_of(at)
                            ),
                        )
                        try:
                            protocol.validate_release_against_bundle(manifest, seal, as_of=date_of(at))
                        except protocol.Problem:
                            pass
                        else:
                            gaps.append("extra sealed evidence bundle gate unexpectedly accepted")
                        detail = require_gate_rejection(
                            "extra sealed evidence file",
                            lambda: check_payload_set(
                                view["inventory"], manifest, seal, assets_dir
                            ),
                        )
                        require(differences["problems"] == [], "extra control payload classification has problems")
                        require(differences["expected"] == canonical_expected,
                                "extra control expected payload set is not the exact canonical set")
                        require(differences["missing"] == [], "extra control also has a missing payload")
                        require(differences["changed"] == {}, "extra control also has a changed payload")
                        require(differences["duplicate"] == [], "extra control also has a duplicate payload")
                        require(sorted(differences["extra"]) == ["unexpected.txt"],
                                f"extra control does not classify the actual extra entry: {sorted(differences['extra'])}")
                        manifest_entries = {item["name"]: item for item in manifest["files"]}
                        seal_entries = {item["name"]: item for item in seal["files"]}
                        actual_assets = {
                            path.name: {
                                "bytes": path.stat().st_size,
                                "sha256": sha256_file(path),
                            }
                            for path in assets_dir.iterdir() if path.is_file()
                        }
                        for name in canonical_expected:
                            expected_entry = manifest_entries.get(name)
                            sealed_entry = seal_entries.get(name)
                            actual_entry = actual_assets.get(name)
                            require(expected_entry is not None and sealed_entry is not None and actual_entry is not None,
                                    f"extra control expected payload {name} is not intact")
                            if expected_entry and sealed_entry and actual_entry:
                                require(
                                    expected_entry["bytes"] == sealed_entry["bytes"] == actual_entry["bytes"]
                                    and expected_entry["sha256"] == sealed_entry["sha256"] == actual_entry["sha256"],
                                    f"extra control expected payload {name} changed",
                                )
                        extra_info = differences["extra"]["unexpected.txt"]
                        extra_seal = extra_info.get("seal")
                        extra_actual = extra_info.get("actual_asset")
                        require(extra_info.get("manifest") is None,
                                "extra entry is also claimed by the canonical manifest")
                        require(
                            isinstance(extra_seal, dict)
                            and extra_seal.get("name") == "unexpected.txt"
                            and isinstance(extra_actual, dict)
                            and extra_seal.get("bytes") == extra_actual.get("bytes")
                            and extra_seal.get("sha256") == extra_actual.get("sha256"),
                            "actual extra entry does not match the stored unexpected.txt asset",
                        )
                        if detail is not None and isinstance(extra_seal, dict):
                            require(
                                "unexpected.txt" in detail
                                and str(extra_seal.get("bytes")) in detail
                                and str(extra_seal.get("sha256")) in detail,
                                f"extra gate detail does not show the actual extra entry: {detail}",
                            )
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "interrupted-upload":
        if control == "pass-resume-owned-draft":
            require(verified("beta-v0.0.0"), "resumed draft release is not verified")
            tag_dir = view["case_dir"] / "store" / "tags" / "beta-v0.0.0"
            resume_path = tag_dir / "resume.json"
            require(resume_path.is_file(), "resume record is missing")
            if resume_path.is_file():
                resume = read_json(resume_path)
                docs = tag_docs.get("beta-v0.0.0", {})
                seal = docs.get("seal")
                draft_entry = releases.get("beta-v0.0.0")
                draft = draft_entry["record"] if draft_entry else None
                if seal and draft:
                    require_gate_acceptance(
                        "resume gate",
                        lambda: check_resume_record(
                            plan, target, "beta-v0.0.0", seal, resume, draft, request["owner_run"]
                        ),
                    )
                else:
                    gaps.append("resume gate cannot run without the seal and release record")
                if seal:
                    sealed = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in seal["files"]}
                    initial = resume.get("initial_assets", [])
                    uploaded = resume.get("uploaded_assets", [])
                    initial_map = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in initial}
                    uploaded_map = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in uploaded}
                    require(bool(initial_map) and bool(uploaded_map), "resume record must cover an interrupted partial draft")
                    require(not (set(initial_map) & set(uploaded_map)), "resume record overlaps initial and uploaded assets")
                    require({**initial_map, **uploaded_map} == sealed, "resume assets do not partition the sealed bundle")
                    require(resume.get("deleted_assets") == [], "resume record deleted an asset")
                    history = view["ledger_history"]
                    staged_seen = any(
                        entry["tag"] == "beta-v0.0.0" and entry["state"] == "staged"
                        for snapshot in history for entry in snapshot.get("entries", [])
                    )
                    require(staged_seen, "ledger history lacks a staged transition before publication")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control in ("fail-foreign-draft", "fail-changed-bytes-on-resume"):
            tag_spent_no_release("beta-v0.0.0", "staged", allow_draft=True)
            draft = releases.get("beta-v0.0.0")
            require(draft is not None and draft["record"]["state"] == "draft" and draft["record"]["draft"] is True,
                    "failed resume did not preserve a draft Release")
            docs = tag_docs.get("beta-v0.0.0", {})
            seal = docs.get("seal")
            changed = None
            if control == "fail-changed-bytes-on-resume":
                changed_path = view["case_dir"] / "store" / "attempts" / "beta-v0.0.0" / "changed.json"
                require(changed_path.is_file(), "changed-bytes attempt record is missing")
                if changed_path.is_file():
                    changed = read_json(changed_path)
            if draft and seal:
                names = sorted(seal["files"], key=lambda item: item["name"])
                sealed_map = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in names}
                draft_names = {item["name"] for item in draft["record"].get("assets", [])}
                remaining = [item for item in sealed_map if item not in draft_names]
                if control == "fail-changed-bytes-on-resume":
                    changed_name = changed.get("name") if isinstance(changed, dict) else None
                    initial_names = [name for name in sealed_map if name in draft_names]
                    uploaded_names = [name for name in remaining if name != changed_name]
                else:
                    initial_names = [name for name in sealed_map if name in draft_names]
                    uploaded_names = remaining
                resume_attempt = {
                    "schema": "canary-resume.v1",
                    "tag": "beta-v0.0.0",
                    "repository": target["repository"],
                    "owner_run": request["owner_run"],
                    "draft_release_id": draft["record"]["id"],
                    "initial_assets": [{"name": name, **sealed_map[name]} for name in initial_names],
                    "uploaded_assets": [{"name": name, **sealed_map[name]} for name in uploaded_names],
                    "deleted_assets": [],
                }
                require_gate_rejection(
                    f"resume gate {control}",
                    lambda: check_resume_record(
                        plan, target, "beta-v0.0.0", seal, resume_attempt, draft["record"],
                        request["owner_run"], changed,
                    ),
                )
            else:
                gaps.append(f"{control}: resume gate cannot run without the seal and release record")
            if draft:
                require(not draft["asset_mismatches"], "preserved draft bytes differ from the draft record")
                if control == "fail-foreign-draft":
                    require(draft["record"]["owner_run"] != request["owner_run"],
                            "foreign-draft control draft is owned by the request run")
                    require(draft["record"]["owner_run"] not in ("", None), "foreign draft has no owner")
                else:
                    require(draft["record"]["owner_run"] == request["owner_run"],
                            "changed-bytes control draft is not owned by the request run")
                    if seal and isinstance(changed, dict):
                        expected = next((item for item in seal["files"] if item["name"] == changed.get("name")), None)
                        require(expected is not None, "changed file is not in the sealed bundle")
                        actual_name = changed.get("name")
                        actual_digest = draft["actual_assets"].get(actual_name, {}).get("sha256")
                        require(actual_digest == expected["sha256"], "draft asset was overwritten by changed bytes")
                        require(changed.get("sha256") != expected["sha256"], "changed-bytes attempt did not change the digest")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "resume-authorisation":
        tag = "beta-v0.0.0"
        docs = tag_docs.get(tag, {})
        entry = entries_by_tag.get(tag)
        require(entry is not None and entry["state"] == "staged", "resume-authorisation baseline is not staged")
        require(docs.get("manifest") is not None and docs.get("seal") is not None,
                "resume-authorisation tag documents are missing")
        approval_path = view["case_dir"] / "store" / "tags" / tag / "approval.json"
        require(approval_path.is_file(), "resume-authorisation original approval is missing")
        if approval_path.is_file() and entry is not None and target is not None:
            approval = read_json(approval_path)
            auth_path = view["case_dir"] / "store" / "tags" / tag / "resume-authorisation.json"
            if control == "pass-fresh-resume-authorisation":
                require(auth_path.is_file(), "fresh resume authorisation record is missing")
                if auth_path.is_file():
                    document = require_gate_acceptance(
                        "resume authorisation",
                        lambda: check_resume_authorisation(
                            auth_path, plan, tag, request["repository"], request["commit"], approval, at
                        ),
                    )
                    if isinstance(document, dict):
                        require(
                            document.get("purpose") == "resume"
                            and document.get("original_approval_digest") == canonical_digest(approval),
                            "fresh resume authorisation is not bound to the resume purpose and original approval",
                        )
            elif control == "fail-missing-fresh-resume-authorisation":
                require(not auth_path.exists(), "missing resume authorisation record still exists")
                detail = require_gate_rejection(
                    "resume authorisation",
                    lambda: check_resume_authorisation(
                        auth_path, plan, tag, request["repository"], request["commit"], approval, at
                    ),
                )
                if detail is not None:
                    require(detail == "fresh resume authorisation is missing",
                            f"unexpected missing resume authorisation error: {detail}")
            else:
                require(auth_path.is_file(), "reused approval attempt record is missing")
                if auth_path.is_file():
                    require(read_json(auth_path) == approval,
                            "reused approval attempt does not copy the original approval")
                    detail = require_gate_rejection(
                        "resume authorisation",
                        lambda: check_resume_authorisation(
                            auth_path, plan, tag, request["repository"], request["commit"], approval, at
                        ),
                    )
                    if detail is not None:
                        require("reused original approval" in detail,
                                f"unexpected reused approval error: {detail}")
        require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "mirror":
        if control == "pass-create-only-mirror":
            require(verified("beta-v0.0.0"), "mirrored release is not verified")
            seal = tag_docs.get("beta-v0.0.0", {}).get("seal")
            if seal:
                digests = require_gate_acceptance(
                    "create-only mirror gate",
                    lambda: check_create_only_mirror(view["case_dir"], "beta-v0.0.0", seal),
                )
                if digests is not None:
                    expected = {item["name"]: item["sha256"] for item in seal["files"]}
                    require(digests == expected, "create-only mirror bytes differ from the sealed bundle")
            else:
                gaps.append("create-only mirror gate cannot run without the seal")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-mirror-collision":
            entry = entries_by_tag.get("beta-v0.0.0")
            require(entry is not None and entry["state"] == "published", "mirror collision did not stop before verification")
            releases_entry = releases.get("beta-v0.0.0")
            require(releases_entry is not None and releases_entry["record"]["state"] == "published",
                    "mirror collision published release is missing")
            docs = tag_docs.get("beta-v0.0.0", {})
            require("receipt" not in docs, "mirror collision recorded a verified receipt")
            seal = docs.get("seal")
            if seal:
                require_gate_rejection(
                    "mirror collision",
                    lambda: check_create_only_mirror(view["case_dir"], "beta-v0.0.0", seal),
                )
            else:
                gaps.append("mirror collision gate cannot run without the seal")
            mirror = view["mirror"].get("beta-v0.0.0", {})
            collision = mirror.get("collision")
            require(isinstance(collision, dict), "mirror collision record is missing")
            if isinstance(collision, dict):
                collided = collision.get("name")
                preexisting = collision.get("preexisting", {})
                actual_digest = mirror.get("digests", {}).get(collided)
                require(actual_digest == preexisting.get("sha256"), "mirror collision file was overwritten")
                if seal:
                    expected = next((item["sha256"] for item in seal["files"] if item["name"] == collided), None)
                    require(actual_digest != expected, "mirror collision file does not differ from the release asset")
                    require(expected is not None, "collided file is not in the sealed bundle")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "upstream-receipt":
        dependency = view["dependency"]
        require(dependency is not None, "dependency documents are missing")
        if dependency:
            lock = dependency["lock"]
            receipt = dependency["receipt"]
            actual_assets = {}
            assets_dir = dependency["assets_dir"]
            if assets_dir.is_dir():
                for item in sorted(assets_dir.iterdir()):
                    if item.is_file():
                        actual_assets[item.name] = {"bytes": item.stat().st_size, "sha256": sha256_file(item)}
            lock_assets = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in lock["assets"]}
            require(actual_assets == lock_assets, "upstream assets differ from the staged dependency lock")
            if control == "pass-matching-receipt":
                require_gate_acceptance(
                    "dependency-receipts gate",
                    lambda: protocol.validate_dependency_receipts([lock], [receipt]),
                )
                require(verified("beta-v0.0.0"), "dependent release with matching receipt is not verified")
            elif control in ("fail-changed-upstream-commit", "fail-changed-upstream-digest"):
                detail = require_gate_rejection(
                    "upstream receipt",
                    lambda: protocol.validate_dependency_receipts([lock], [receipt]),
                )
                if detail is not None:
                    if control == "fail-changed-upstream-commit":
                        require("mismatched commit" in detail, f"unexpected upstream commit error: {detail}")
                    else:
                        require("mismatched assets" in detail, f"unexpected upstream digest error: {detail}")
                pretag_refused("approved")
            elif control == "fail-quarantined-upstream":
                detail = require_gate_rejection(
                    "quarantined upstream",
                    lambda: protocol.validate_dependency_receipts([lock], [receipt]),
                )
                if detail is not None:
                    require("not verified" in detail, f"unexpected quarantined upstream error: {detail}")
                tag_spent_no_release("beta-v0.0.0", "tagged")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "spent-patch":
        if control == "pass-spent-tag-stays-spent":
            entry0 = entries_by_tag.get("beta-v0.0.0")
            require(entry0 is not None and entry0["state"] == "abandoned" and entry0["release_id"] is None,
                    "spent patch is not recorded as abandoned without a Release")
            require("beta-v0.0.0" in view["remote_tags"], "spent tag was removed from the synthetic remote")
            require("beta-v0.0.0" not in releases, "spent tag unexpectedly has a Release")
            require(verified("beta-v0.0.1"), "next patch after a spent tag is not verified")
            require(view["observed"]["tag_count"] == 2 and view["observed"]["release_count"] == 1,
                    "expected two tags and one Release after a spent tag")
            previous = next(
                (snap for snap in view["ledger_history"]
                 if len(snap.get("entries", [])) == 1 and snap["entries"][0]["tag"] == "beta-v0.0.0"
                 and snap["entries"][0]["state"] == "abandoned"),
                None,
            )
            require(previous is not None, "ledger history lacks the spent patch snapshot before patch 1")
            if previous is not None:
                refs = [ref for ref in view["protocol_refs"] if ref["name"] != "beta-v0.0.1"]
                decision = require_gate_acceptance(
                    "plan-tag after spent patch",
                    lambda: protocol.plan_tag(
                        previous, refs, tag="beta-v0.0.1", version="0.0.1-beta",
                        commit=request["commit"], approved_commit=request["commit"], default_tip=request["commit"],
                        bundle=_stored_bundle(view["case_dir"], "beta-v0.0.1"), as_of=date_of(at),
                    ),
                )
                if decision is not None:
                    require(decision.get("action") == "allocate" and decision.get("patch") == 1,
                            "plan_tag gate did not allocate patch 1 after spent tag")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-reuse-spent-tag":
            entry0 = entries_by_tag.get("beta-v0.0.0")
            require(entry0 is not None and entry0["state"] == "abandoned", "spent tag is not recorded abandoned")
            require("beta-v0.0.0" in view["remote_tags"], "spent tag was removed")
            require(view["observed"]["release_count"] == 0, "reusing a spent tag created a Release")
            require(view["observed"]["tag_count"] == 1, "reusing a spent tag changed the tag count")
            detail = require_gate_rejection(
                "spent tag reuse",
                lambda: protocol.plan_tag(
                    ledger, view["protocol_refs"], tag="beta-v0.0.0", version="0.0.0-beta",
                    commit=request["commit"], approved_commit=request["commit"], default_tip=request["commit"],
                    bundle=_stored_bundle(view["case_dir"], "beta-v0.0.0"), as_of=date_of(at),
                ),
            )
            if detail is not None:
                require("spent patch" in detail, f"unexpected spent tag error: {detail}")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-move-or-delete-tag":
            entry0 = entries_by_tag.get("beta-v0.0.0")
            require(entry0 is not None and entry0["state"] == "abandoned", "spent tag ledger entry changed")
            require("beta-v0.0.0" in view["remote_tags"], "spent tag was deleted")
            ref = view["remote_tags"].get("beta-v0.0.0")
            if ref and entry0:
                require(ref["object_id"] == entry0["tag_object"], "spent tag object moved")
                require(ref["peeled_commit"] == entry0["commit"], "spent tag peeled commit moved")
            require(view["observed"]["release_count"] == 0, "ref change attempt created a Release")
            require(view["observed"]["tag_count"] == 1, "ref change attempt changed the tag count")
            detail = require_gate_acceptance(
                "move or delete tag refusal gate",
                lambda: check_move_or_delete_refused(ledger, view["protocol_refs"], "beta-v0.0.0"),
            )
            if detail is not None:
                require(outcome_reason == detail, "recorded ref-change reason differs from the reconciliation gate")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "final-root-check":
        final_root = view["final_root"]
        require(isinstance(final_root, dict), "final-root check record is missing")
        if isinstance(final_root, dict):
            checks = final_root.get("checks", [])
            require(bool(checks), "final-root record has no checks")
            require(final_root.get("at") == at, "final-root record time differs from the case time")
            expected_root = final_root_expected_document(
                view["case_dir"], plan, at, inject_last_failure=control == "fail-last-root-check-fails"
            )
            require(final_root == expected_root, "final-root record differs from the executed root-check gate")
            inventory_before = view["observed"]["legacy_inventory_before_sha256"]
            inventory_after = view["observed"]["legacy_inventory_after_sha256"]
            require(inventory_before is not None and inventory_before == inventory_after,
                    "previous legacy inventory was not preserved")
            cleanup = final_root.get("cleanup", {})
            require(cleanup.get("removed") == [], "a failed or completed root check removed legacy inventory")
            if control == "pass-root-checks-pass":
                require(all(check.get("status") == "success" for check in checks),
                        "passing root check record contains a failure")
                require(checks[-1].get("status") == "success", "last root check did not pass")
            else:
                require(checks[-1].get("status") == "failure", "failing root check record does not end in failure")
                require(any(check.get("status") == "success" for check in checks[:-1]),
                        "failing control has no earlier passing checks")
                require(cleanup.get("blocked") is True and cleanup.get("allowed") is False,
                        "failed last root check did not block cleanup")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "publish-recovery":
        if control == "pass-lost-response-single-release":
            require(verified("beta-v0.0.0"), "recovered release is not verified")
            require(view["observed"]["release_count"] == 1, "lost response recovery must yield exactly one Release")
            tag = "beta-v0.0.0"
            docs = tag_docs.get(tag, {})
            seal = docs.get("seal")
            receipt = docs.get("receipt")
            release_entry = releases.get(tag)
            if seal and receipt and release_entry:
                state = require_gate_acceptance(
                    "download-verify gate",
                    lambda: verify_release_download(
                        view["case_dir"], tag, seal, receipt, release_entry["record"], expect_quarantine=False
                    ),
                )
                if state is not None:
                    require(state == "verified", "recovered download gate did not verify")
                require_gate_acceptance(
                    "recovery gate",
                    lambda: check_recovery_record(
                        view["case_dir"], tag, seal, receipt, release_entry["record"], view["deployment"]
                    ),
                )
            else:
                gaps.append("recovery gate cannot run without the verified seal, receipt and Release record")
            deployment = view["deployment"].get("current")
            require(
                isinstance(deployment, dict)
                and deployment.get("tag") == tag
                and deployment.get("bundle_digest") == docs.get("seal", {}).get("bundle_digest"),
                "recovered verified release was not adopted by deployment",
            )
            history = view["ledger_history"]
            published_seen = any(
                entry["tag"] == tag and entry["state"] == "published"
                for snapshot in history for entry in snapshot.get("entries", [])
            )
            require(published_seen, "ledger history lacks the published state before verification")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        elif control == "fail-bad-download-quarantine":
            tag = "beta-v0.0.1"
            entry = entries_by_tag.get(tag)
            require(entry is not None and entry["state"] == "quarantined" and entry["release_id"] == 102,
                    "quarantined patch is not recorded in ledger state quarantined")
            release = releases.get(tag)
            require(release is not None and release["record"]["state"] == "quarantined",
                    "quarantined Release record is missing")
            if release:
                require(bool(release["asset_mismatches"]), "bad-download release has no mismatched stored asset")
                require("conformance.json" in release["asset_mismatches"],
                        "bad-download corruption is not on conformance.json")
            tag1_docs = tag_docs.get(tag, {})
            receipt = tag1_docs.get("receipt")
            require(isinstance(receipt, dict) and receipt.get("state") == "quarantined",
                    "quarantine receipt is missing")
            seal = tag1_docs.get("seal")
            if seal and receipt and release:
                state = require_gate_acceptance(
                    "download-verify gate",
                    lambda: verify_release_download(
                        view["case_dir"], tag, seal, receipt, release["record"], expect_quarantine=True
                    ),
                )
                if state is not None:
                    require(state == "quarantined", "bad-download gate did not quarantine")
                expected = {item["name"]: item["sha256"] for item in seal["files"]}
                require(release["actual_assets"].get("conformance.json", {}).get("sha256") != expected.get("conformance.json"),
                        "bad download does not differ from the seal")
            else:
                gaps.append("bad-download gate cannot run without the sealed receipt and Release record")
            require(verified("beta-v0.0.0"), "prior verified release was not preserved")
            deployment = view["deployment"].get("current")
            require(isinstance(deployment, dict) and deployment.get("tag") == "beta-v0.0.0",
                    "deployment advanced past the quarantined release")
            require("beta-v0.0.2" not in view["remote_tags"], "quarantine did not require a new patch for repair")
            require(view["observed"]["tag_count"] == 2 and view["observed"]["release_count"] == 2,
                    "expected two tags and two Releases in the bad-download control")
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "prepublication-quarantine":
        tag = "beta-v0.0.0"
        if control == "pass-prepublication-draft-quarantine":
            entry = entries_by_tag.get(tag)
            require(
                entry is not None and entry["state"] == "quarantined" and entry["release_id"] == 101,
                "prepublication draft quarantine entry is missing or wrong",
            )
            docs = tag_docs.get(tag, {})
            require(docs.get("seal") is not None and docs.get("manifest") is not None
                    and docs.get("approval") is not None,
                    "prepublication quarantine tag evidence is missing")
            require(docs.get("receipt") is None, "prepublication draft quarantine has a publication receipt")
            if entry is not None:
                evidence = entry["evidence"]
                require(evidence["publication_receipt_digest"] is None and evidence["verification_digest"] is None,
                        "prepublication quarantine carries publication or verification evidence")
            release_entry = releases.get(tag)
            require(
                release_entry is not None
                and release_entry["record"]["state"] == "draft"
                and release_entry["record"]["draft"] is True
                and release_entry["record"]["id"] == 101,
                "prepublication quarantine does not bind an observed draft Release",
            )
            history = view["ledger_history"]
            snapshot_index = next(
                (index for index in range(len(history) - 1, 0, -1)
                 if any(item["tag"] == tag and item["state"] == "quarantined"
                        for item in history[index].get("entries", []))),
                None,
            )
            require(snapshot_index is not None and snapshot_index > 0,
                    "ledger history lacks the quarantine transition")
            if snapshot_index is not None and snapshot_index > 0:
                previous = history[snapshot_index - 1]
                observed = [release_entry["record"]["id"]] if release_entry else []
                require_gate_acceptance(
                    "prepublication quarantine",
                    lambda: check_prepublication_quarantine(previous, ledger, observed, tag),
                )
                previous_entry = next(
                    (item for item in previous.get("entries", []) if item["tag"] == tag), None
                )
                if previous_entry is not None and entry is not None:
                    require(
                        previous_entry["state"] in ("tagged", "staged")
                        and previous_entry["evidence"]["approval_digest"]
                        == entry["evidence"]["approval_digest"],
                        "prepublication quarantine did not preserve approval alone",
                    )
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
        else:
            attempt_path = view["case_dir"] / "store" / "attempts" / "quarantine-attempt.json"
            require(attempt_path.is_file(), "prepublication quarantine attempt record is missing")
            if attempt_path.is_file():
                attempt = read_json(attempt_path)
                required_attempt = {"schema", "tag", "previous", "current", "observed_draft_ids"}
                require(
                    isinstance(attempt, dict)
                    and set(attempt) == required_attempt
                    and attempt.get("schema") == "canary-quarantine-attempt.v1"
                    and attempt.get("tag") == tag,
                    "prepublication quarantine attempt does not match the closed schema",
                )
                if isinstance(attempt, dict) and set(attempt) == required_attempt:
                    detail = require_gate_rejection(
                        "prepublication quarantine",
                        lambda: check_prepublication_quarantine(
                            attempt["previous"], attempt["current"], attempt["observed_draft_ids"], tag
                        ),
                    )
                    if detail is not None:
                        if control == "fail-duplicate-draft-id":
                            require("duplicate draft release id" in detail,
                                    f"unexpected duplicate draft id error: {detail}")
                        elif control == "fail-absent-draft-id":
                            require("requires an observed unique draft release_id" in detail,
                                    f"unexpected absent draft id error: {detail}")
                        else:
                            require("fabricated quarantine evidence" in detail,
                                    f"unexpected fabricated quarantine evidence error: {detail}")
                    observed = attempt.get("observed_draft_ids")
                    if control == "fail-duplicate-draft-id":
                        require(
                            isinstance(observed, list) and len(observed) > 1
                            and len(set(observed)) != len(observed),
                            "duplicate-draft-id attempt does not repeat a draft release id",
                        )
                    elif control == "fail-absent-draft-id":
                        require(observed == [], "absent-draft-id attempt still observes a draft release id")
                    else:
                        current_entries = attempt["current"].get("entries", []) if isinstance(attempt.get("current"), dict) else []
                        current_entry = next(
                            (item for item in current_entries if isinstance(item, dict) and item.get("tag") == tag),
                            None,
                        )
                        require(
                            current_entry is not None
                            and current_entry["evidence"]["publication_receipt_digest"] is not None
                            and current_entry["evidence"]["verification_digest"] is not None,
                            "fabricated-quarantine attempt lacks fabricated evidence",
                        )
            require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "disabled-workflow":
        workflow_path = view["case_dir"] / "store" / "workflow" / "reusable-release.yml"
        attempt_path = view["case_dir"] / "store" / "attempts" / "workflow-live-effect.yml"
        require(workflow_path.is_file(), "disabled workflow snapshot is missing")
        if control == "pass-disabled-workflow-fails-closed":
            if workflow_path.is_file():
                detail = require_gate_acceptance(
                    "disabled workflow",
                    lambda: check_disabled_workflow(workflow_path.read_text(encoding="utf-8")),
                )
                if detail is not None:
                    require(outcome_reason == detail, "recorded disabled workflow reason differs from the gate")
            require(not attempt_path.exists(), "passing disabled workflow control has a live-effect attempt")
        else:
            require(attempt_path.is_file(), "live-effect workflow attempt is missing")
            if workflow_path.is_file():
                require_gate_acceptance(
                    "disabled workflow baseline",
                    lambda: check_disabled_workflow(workflow_path.read_text(encoding="utf-8")),
                )
            if attempt_path.is_file():
                detail = require_gate_rejection(
                    "disabled workflow",
                    lambda: check_disabled_workflow(attempt_path.read_text(encoding="utf-8")),
                )
                if detail is not None:
                    require("live effect path" in detail, f"unexpected live workflow error: {detail}")
        require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    elif scenario == "legacy-retirement":
        qualification = view["qualification"]
        require(isinstance(qualification, dict), "qualification record is missing")
        decision = evaluate_legacy_retirement(
            view["case_dir"],
            at,
            plan=plan,
            run_doc=view.get("run_doc"),
            minisign=minisign,
        )

        def valid_legacy_inventory(document: object) -> bool:
            if not isinstance(document, dict) or set(document) != {"schema", "refs", "releases"}:
                return False
            if document.get("schema") != "canary-legacy-inventory.v1":
                return False
            for key in ("refs", "releases"):
                values = document.get(key)
                if (
                    not isinstance(values, list)
                    or not values
                    or any(not isinstance(item, str) or not item for item in values)
                    or len(set(values)) != len(values)
                ):
                    return False
            return True

        inventory_before = view["legacy_inventory_before"]
        inventory_after = view["legacy_inventory_after"]
        require(valid_legacy_inventory(inventory_before), "legacy inventory-before is missing or not the closed schema")
        require(valid_legacy_inventory(inventory_after), "legacy inventory-after is missing or not the closed schema")
        require(inventory_before == inventory_after, "legacy inventory-after differs from inventory-before")
        require(
            view["observed"]["legacy_inventory_before_sha256"] is not None
            and view["observed"]["legacy_inventory_before_sha256"]
            == view["observed"]["legacy_inventory_after_sha256"],
            "legacy inventory snapshot hash is missing or changed",
        )
        require(
            view["deployment"] == {"schema": "canary-deployments.v1", "current": None, "history": []},
            "legacy retirement changed deployment state",
        )

        def route_problems(label: str, document: object) -> dict:
            if not isinstance(document, dict) or set(document) != {"schema", "routes"}:
                gaps.append(f"{label} is missing or not the closed route document")
                return {}
            if document.get("schema") != "canary-legacy-routes.v1" or not isinstance(document.get("routes"), list):
                gaps.append(f"{label} has an invalid schema or route list")
                return {}
            routes = document["routes"]
            if len(routes) != 1 or not isinstance(routes[0], dict):
                gaps.append(f"{label} must hold exactly one route record")
                return {}
            return routes[0]

        before_route = route_problems("routes-before", view["legacy_routes_before"])
        after_route = route_problems("routes", view["legacy_routes"])
        require(bool(before_route) and bool(after_route), "route documents are missing or malformed")
        expected_replacement = request["tag"]
        if before_route:
            require(
                set(before_route) == {"id", "status", "replacement"}
                and before_route.get("id") == LEGACY_ROUTE_ID
                and before_route.get("status") == "active"
                and before_route.get("replacement") == expected_replacement,
                "route-before is not the exact active legacy route for this replacement",
            )
        if after_route:
            require(after_route.get("id") == before_route.get("id") == LEGACY_ROUTE_ID,
                    "before and after route ids are not the exact legacy route id")
            require(after_route.get("replacement") == before_route.get("replacement") == expected_replacement,
                    "route replacement changed across the retirement action")
        if control == "pass-retire-after-qualification":
            require(decision["allowed"] is True, f"legacy retirement gate rejected: {'; '.join(decision['reasons'])}")
            require(verified("beta-v0.0.0"), "replacement release is not verified")
            require(
                set(after_route) == {"id", "status", "replacement", "retired_at"}
                and after_route.get("status") == "retired"
                and after_route.get("retired_at") == at,
                "legacy route did not make the exact active to retired transition at the case time",
            )
            require(view["legacy_attempt"] is None, "retired route still carries a refused attempt")
        else:
            require(decision["allowed"] is False, "legacy retirement gate allowed an incomplete qualification")
            require(verified("beta-v0.0.0"), "refusal did not preserve the verified replacement release")
            require(
                any("qualification" in reason or "replacement" in reason or "coverage" in reason
                    for reason in decision["reasons"]),
                "fail-retire control has no qualification gap from the retirement gate",
            )
            require(
                after_route == before_route
                and set(after_route) == {"id", "status", "replacement"}
                and after_route.get("status") == "active",
                "refused retirement mutated the route state",
            )
            attempt = view["legacy_attempt"]
            require(isinstance(attempt, dict), "retirement refusal attempt is not recorded")
            if isinstance(attempt, dict):
                require(attempt.get("schema") == "canary-retirement-attempt.v1", "retirement refusal attempt schema is invalid")
                require(set(attempt) == {"schema", "at", "requested_by", "outcome", "reason"},
                        "retirement refusal attempt does not match the closed schema")
                require(attempt.get("at") == at, "retirement refusal attempt time differs from the case time")
                require(attempt.get("requested_by") == plan["authority"]["grantee"], "retirement requester is not the operator")
                require(attempt.get("outcome") == "rejected", "retirement refusal attempt is not rejected")
                require(attempt.get("reason") == "; ".join(decision["reasons"]),
                        "retirement refusal reason differs from the actual gate")
        require_gate_acceptance("request gate", lambda: request_gate(plan, request, at))
    return gaps


def verify_case(
    case_dir: Path,
    case_entry: dict,
    plan: dict,
    run_doc: dict,
    minisign: str | None,
    verified_cache: dict[str, dict] | None = None,
) -> dict:
    gaps: list[str] = []
    result = {
        "id": case_entry,
        "scenario": None,
        "control": None,
        "expected": None,
        "outcome": None,
        "status": "blocked",
        "gaps": gaps,
    }
    case_path = case_dir / "case.json"
    if not case_path.is_file():
        gaps.append("case.json is missing")
        return result
    try:
        case_doc = read_json(case_path)
    except (OSError, json.JSONDecodeError) as error:
        gaps.append(f"case.json is unreadable: {error}")
        return result
    if not isinstance(case_doc, dict):
        gaps.append("case.json is not an object")
        return result
    required_case = {"schema", "kind", "id", "scenario", "control", "at", "request", "outcome", "observations"}
    if set(case_doc) != required_case:
        missing = sorted(required_case - set(case_doc))
        unknown = sorted(set(case_doc) - required_case)
        gaps.append(f"case.json fields mismatch: missing={missing}, unknown={unknown}")
    if case_doc.get("schema") != SCHEMA or case_doc.get("kind") != CASE_KIND:
        gaps.append("case.json has an unknown schema or kind")
    scenario = case_doc.get("scenario")
    control = case_doc.get("control")
    result["scenario"] = scenario
    result["control"] = control
    if scenario not in SCENARIOS or control not in SCENARIOS.get(scenario, {}):
        gaps.append(f"unknown scenario/control {scenario!r}/{control!r}")
        return result
    expected = SCENARIOS[scenario][control]["outcome"]
    result["expected"] = expected
    canonical_relative = f"cases/{scenario}/{control}"
    if case_entry != canonical_relative:
        gaps.append(
            f"case path {case_entry!r} is not the canonical case directory {canonical_relative!r} for its identity"
        )
    if case_dir.name != control or case_dir.parent.name != scenario or case_dir.parent.parent.name != "cases":
        gaps.append("case directory location is not the canonical cases/scenario/control path")
    if case_doc.get("id") != f"{scenario}/{control}":
        gaps.append("case id does not match scenario/control")
    pending_key = f"{scenario}/{control}"
    if pending_key in PENDING_GATES:
        # An outcome whose real gate is pending is unverified: it is recorded for the later join but can never
        # count as a verified control or toward qualification.
        result["status"] = "unverified"
        result["pending"] = PENDING_GATES[pending_key]
        result["evidence_sha256"] = canonical_digest(case_doc)
        return result
    outcome = case_doc.get("outcome")
    gate = None
    if not isinstance(outcome, dict) or set(outcome) != {"status", "reason", "gate"}:
        gaps.append("outcome field is malformed")
        result["outcome"] = None
    else:
        result["outcome"] = outcome.get("status")
        gate = outcome.get("gate")
        if outcome.get("status") != expected:
            gaps.append(f"recorded outcome {outcome.get('status')!r} differs from expected {expected!r}")
        if not isinstance(outcome.get("reason"), str) or not outcome["reason"].strip():
            gaps.append("outcome reason is empty")
        if not isinstance(gate, str) or not gate.strip():
            gaps.append("outcome has no executed gate record")
    if not isinstance(case_doc.get("observations"), dict):
        gaps.append("observations are missing or not an object")
    at = case_doc.get("at")
    try:
        case_at = parse_timestamp(at, "case.at")
    except CanaryProblem as error:
        gaps.append(str(error))
        return result
    started = parse_timestamp(run_doc["started_at"], "run.started_at")
    finished = parse_timestamp(run_doc["finished_at"], "run.finished_at")
    if not (started <= case_at <= finished):
        gaps.append("case time is outside the recorded run window")
    authority = plan["authority"]
    issued = parse_timestamp(authority["issued_at"], "authority.issued_at")
    expires = parse_timestamp(authority["expires_at"], "authority.expires_at")
    if not (issued <= case_at <= expires):
        gaps.append("canary authority is not current at the case time")
    request = case_doc.get("request")
    required_request = {
        "repository", "visibility", "runner", "profile", "disposable", "product", "tag", "version",
        "commit", "workflow_commit", "authority_id", "identities", "workflow", "signing", "owner_run",
    }
    if not isinstance(request, dict) or not required_request <= set(request):
        gaps.append("request is missing required fields")
        return result
    gaps.extend(
        request_problems(
            plan,
            request,
            at,
            allow_target_mismatch=scenario == "canary-targets" and control == "fail-product-target",
            allow_runner_mismatch=scenario == "canary-targets" and control == "fail-wrong-runner",
            allow_workflow_identity_mismatch=scenario == "workflow-identity"
            and control in ("fail-wrong-issuer", "fail-wrong-callee"),
            allow_partial_signing=scenario == "signing" and control == "fail-partial-key-config",
        )
    )
    if not isinstance(request.get("tag"), str) or not isinstance(request.get("version"), str):
        gaps.append("request tag or version is missing")

    # Load actual store state independent of the recorded observations.
    case_dir = case_dir.resolve()
    remote_git = case_dir / "remote.git"
    repo_dir = case_dir / "repo"
    if not remote_git.is_dir() or not repo_dir.is_dir():
        gaps.append("synthetic git repositories are missing")
    branches, tags = _remote_refs(case_dir)
    try:
        protocol_refs = protocol.git_remote_refs(remote_git) if remote_git.is_dir() else []
    except protocol.Problem as error:
        gaps.append(f"remote refs are unreadable: {error}")
        protocol_refs = []
    remote_tags = {item["name"]: item for item in tags}
    if branches != ["refs/heads/master"]:
        gaps.append(f"remote branch set is not exactly master: {branches!r}")
    if len(tags) != len(remote_tags):
        gaps.append("duplicate remote tag name")
    inventory_path = case_dir / "store" / "inventory.json"
    inventory = None
    if inventory_path.is_file():
        try:
            inventory = read_json(inventory_path)
            protocol.validate_inventory(inventory)
        except (protocol.Problem, json.JSONDecodeError) as error:
            gaps.append(f"inventory is invalid: {error}")
            inventory = None
    else:
        gaps.append("store/inventory.json is missing")
    ledger = None
    ledger_history: list[dict] = []
    ledger_path = case_dir / "store" / "ledger.json"
    history_path = case_dir / "store" / "ledger.history.json"
    if ledger_path.is_file() and history_path.is_file():
        try:
            ledger = read_json(ledger_path)
            protocol.validate_ledger(ledger)
            history_doc = read_json(history_path)
            if not isinstance(history_doc, list) or not history_doc:
                raise CanaryProblem("ledger history must be a non-empty list")
            ledger_history = history_doc
            for index, snapshot in enumerate(ledger_history):
                protocol.validate_ledger(snapshot)
                if index:
                    protocol.validate_ledger_transition(ledger_history[index - 1], snapshot)
            if ledger_history[-1] != ledger:
                raise CanaryProblem("ledger.json differs from the last ledger history snapshot")
            if protocol_refs or remote_tags:
                protocol.reconcile_ledger(ledger, protocol_refs)
            else:
                protocol.reconcile_ledger(ledger, [])
            if set(remote_tags) != {entry["tag"] for entry in ledger["entries"]}:
                gaps.append("remote beta tag set differs from the ledger entry set")
            for entry in ledger["entries"]:
                ref = remote_tags.get(entry["tag"])
                if ref and (ref["object_id"] != entry["tag_object"] or ref["peeled_commit"] != entry["commit"]):
                    gaps.append(f"ledger entry for {entry['tag']} does not match the remote tag")
        except (protocol.Problem, CanaryProblem, json.JSONDecodeError) as error:
            gaps.append(f"ledger or history is invalid: {error}")
            ledger = ledger if isinstance(ledger, dict) else {"schema": "release-ledger.v1", "repository": "canary-lab/canary-public", "entries": [], "discarded_attempts": []}
    else:
        gaps.append("store ledger files are missing")
        ledger = {"schema": "release-ledger.v1", "repository": "canary-lab/canary-public", "entries": [], "discarded_attempts": []}

    tag_docs = _validate_tag_docs(plan, case_dir, inventory or make_inventory(request["repository"]), at, minisign, gaps)
    for entry in ledger.get("entries", []):
        tag = entry["tag"]
        docs = tag_docs.get(tag, {})
        seal = docs.get("seal")
        if isinstance(seal, dict) and entry.get("bundle_digest") != seal.get("bundle_digest"):
            gaps.append(f"ledger entry for {tag} does not match the stored seal bundle_digest")
        if entry.get("state") == "verified":
            receipt = docs.get("receipt")
            if not isinstance(receipt, dict):
                gaps.append(f"verified ledger entry for {tag} has no stored receipt")
            elif entry["evidence"].get("publication_receipt_digest") != canonical_digest(receipt):
                gaps.append(f"ledger entry for {tag} publication receipt digest differs from the stored receipt")
            verification_path = case_dir / "store" / "tags" / tag / "verification.json"
            if not verification_path.is_file():
                gaps.append(f"verified ledger entry for {tag} has no stored verification record")
            else:
                try:
                    verification = read_json(verification_path)
                except json.JSONDecodeError:
                    gaps.append(f"verified ledger entry for {tag} verification record is invalid JSON")
                else:
                    if (
                        not isinstance(verification, dict)
                        or verification.get("schema") != "canary-verification.v1"
                        or verification.get("tag") != tag
                        or verification.get("bundle_digest") != entry.get("bundle_digest")
                        or verification.get("release_id") != entry.get("release_id")
                    ):
                        gaps.append(f"verified ledger entry for {tag} does not match the stored verification record")
                    elif entry["evidence"].get("verification_digest") != canonical_digest(verification):
                        gaps.append(f"ledger entry for {tag} verification digest differs from the stored verification record")
    releases = _validate_releases(case_dir, ledger, gaps)
    deployment = _validate_deployment(case_dir, ledger, tag_docs, releases, gaps)
    dependency = _validate_dependencies(case_dir, plan, at, gaps)
    mirror: dict[str, dict] = {}
    mirror_root = case_dir / "store" / "mirror"
    if mirror_root.is_dir():
        for path in sorted(item for item in mirror_root.iterdir() if item.is_dir()):
            entry = {"digests": _dir_digests(path / "assets")}
            collision_path = path / "collision.json"
            if collision_path.is_file():
                try:
                    entry["collision"] = read_json(collision_path)
                except json.JSONDecodeError:
                    gaps.append(f"mirror collision record for {path.name} is invalid JSON")
            mirror[path.name] = entry
    final_root = _safe_load(case_dir / "store" / "checks" / "final-root.json")
    legacy_routes = _safe_load(case_dir / "store" / "legacy" / "routes.json")
    legacy_routes_before = _safe_load(case_dir / "store" / "legacy" / "routes-before.json")
    legacy_inventory_before = _safe_load(case_dir / "store" / "legacy" / "inventory-before.json")
    legacy_inventory_after = _safe_load(case_dir / "store" / "legacy" / "inventory-after.json")
    legacy_attempt = _safe_load(case_dir / "store" / "legacy" / "retirement-attempt.json")
    qualification = _safe_load(case_dir / "store" / "legacy" / "qualification.json")
    _scan_secrets(case_dir, gaps)

    actual_observations = observe_case(case_dir)
    recorded_observations = case_doc.get("observations")
    if not isinstance(recorded_observations, dict):
        gaps.append("observations are missing or not an object")
    elif recorded_observations != actual_observations:
        differing = sorted(
            key for key in set(recorded_observations) | set(actual_observations)
            if recorded_observations.get(key) != actual_observations.get(key)
        )
        gaps.append(f"recorded observations differ from the synthetic store: {', '.join(differing)}")

    view = {
        "case_dir": case_dir,
        "inventory": inventory,
        "ledger": ledger,
        "ledger_history": ledger_history,
        "protocol_refs": protocol_refs,
        "remote_tags": remote_tags,
        "tag_docs": tag_docs,
        "releases": releases,
        "deployment": deployment,
        "dependency": dependency,
        "mirror": mirror,
        "final_root": final_root,
        "legacy_routes": legacy_routes,
        "legacy_routes_before": legacy_routes_before,
        "legacy_inventory_before": legacy_inventory_before,
        "legacy_inventory_after": legacy_inventory_after,
        "legacy_attempt": legacy_attempt,
        "qualification": qualification,
        "run_doc": run_doc,
        "observed": actual_observations,
    }
    try:
        gaps.extend(_check_control(scenario, control, case_doc, view, plan, at, minisign))
    except Exception as error:  # noqa: BLE001 - any malformed store becomes an evidence gap, never a pass
        gaps.append(f"control check failed on malformed store: {type(error).__name__}: {error}")
    result["status"] = "verified" if not gaps else "blocked"
    result["evidence_sha256"] = canonical_digest(case_doc)
    result["gate"] = gate
    return result


def verify_run(store_dir: str | Path, minisign_binary: str | None = None) -> dict:
    """Independently check recorded state, controls and coverage; report every evidence gap."""
    root = Path(store_dir).resolve()
    minisign = find_minisign(minisign_binary)
    gaps: list[str] = []
    report: dict = {
        "schema": SCHEMA,
        "kind": "release-canary-report.v1",
        "run_dir": str(root),
        "status": "blocked",
        "qualification": "blocked",
        "valid": False,
        "central_workflow_pin": None,
        "evidence_class": None,
        "publication_gates": protocol.publication_gates(),
        "publication_disabled": any(not item["complete"] for item in protocol.publication_gates().values()),
        "verified_controls": [],
        "pending_controls": [],
        "coverage": {},
        "cases": [],
        "gaps": gaps,
        "limitations": list(LIMITATIONS),
    }
    _scan_secret_tree(root, gaps)
    run_path = root / "run.json"
    if not run_path.is_file():
        gaps.append("run.json is missing")
        return report
    try:
        run_doc = read_json(run_path)
    except (OSError, json.JSONDecodeError) as error:
        gaps.append(f"run.json is unreadable: {error}")
        return report
    required_run = {
        "schema", "kind", "evidence_class", "plan", "started_at", "finished_at",
        "central_workflow_pin", "evidence", "limitations", "cases",
    }
    if not isinstance(run_doc, dict) or set(run_doc) != required_run:
        gaps.append("run.json fields do not match the closed run schema")
        return report
    if run_doc.get("schema") != SCHEMA or run_doc.get("kind") != RUN_KIND:
        gaps.append("run.json has an unknown schema or kind")
    evidence_class = run_doc.get("evidence_class")
    report["evidence_class"] = evidence_class
    if evidence_class not in ("synthetic-local", "operator-recorded"):
        gaps.append("run evidence_class must be synthetic-local or operator-recorded")
    elif evidence_class == "operator-recorded":
        gaps.append(
            "operator-recorded evidence is unverified: a trusted external verifier must authenticate immutable "
            "platform records, the central workflow pin and identities; self-asserted local evidence cannot qualify"
        )
    try:
        plan = validate_plan(run_doc["plan"])
    except CanaryProblem as error:
        gaps.append(f"plan is invalid: {error}")
        plan = None
    if plan is not None:
        pin = plan["central_workflow"]["commit"]
        report["central_workflow_pin"] = pin
        if run_doc.get("central_workflow_pin") != pin:
            gaps.append("run central_workflow_pin differs from the plan")
        run_evidence = run_doc.get("evidence")
        if not isinstance(run_evidence, dict) or set(run_evidence) != {"classification", "retention_days"}:
            gaps.append("run evidence classification or retention is missing")
        else:
            if run_evidence.get("classification") != "restricted":
                gaps.append("run evidence is not marked restricted")
            if run_evidence != plan["evidence"]:
                gaps.append("run evidence policy differs from the plan")
        try:
            started = parse_timestamp(run_doc["started_at"], "run.started_at")
            finished = parse_timestamp(run_doc["finished_at"], "run.finished_at")
            if finished < started:
                gaps.append("run finished before it started")
            issued = parse_timestamp(plan["authority"]["issued_at"], "authority.issued_at")
            expires = parse_timestamp(plan["authority"]["expires_at"], "authority.expires_at")
            if not (issued <= started <= expires) or finished > expires:
                gaps.append("plan authority is not current over the recorded run")
        except CanaryProblem as error:
            gaps.append(str(error))
        if not isinstance(run_doc.get("limitations"), list) or not run_doc["limitations"]:
            gaps.append("run limitations are not recorded")
    cases_value = run_doc.get("cases")
    if not isinstance(cases_value, list) or not cases_value:
        gaps.append("run has no recorded cases")
        cases_value = []
    if len(set(cases_value)) != len(cases_value):
        gaps.append("run case list contains duplicates")
    if cases_value != CANONICAL_CASE_PATHS:
        gaps.append("run case index is not the exact canonical case-directory/identity bijection")
    declared = set()
    root_resolved = root
    for relative in cases_value:
        if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
            gaps.append(f"case path {relative!r} is not a safe relative path")
            continue
        if relative in declared:
            gaps.append(f"case path {relative!r} is duplicated")
            continue
        declared.add(relative)
    cases_root = root / "cases"
    actual_paths = set()
    if cases_root.is_dir():
        for path in sorted(cases_root.glob("*/*/case.json")):
            actual_paths.add(path.parent.relative_to(root).as_posix())
    for relative in sorted(actual_paths - declared):
        gaps.append(f"unlisted case directory {relative!r} is present")
    seen_controls: dict[tuple[str, str], list[str]] = {}
    case_results = []
    case_digests: dict[str, str] = {}
    for relative in cases_value:
        if not isinstance(relative, str) or relative not in declared:
            continue
        case_dir = (root / relative).resolve()
        if root_resolved not in case_dir.parents:
            gaps.append(f"case path {relative!r} escapes the run store")
            continue
        result = verify_case(case_dir, relative, plan, run_doc, minisign) if plan else {
            "id": relative,
            "status": "blocked",
            "gaps": ["plan unavailable"],
            "scenario": None,
            "control": None,
            "expected": None,
            "outcome": None,
        }
        scenario, control = result.get("scenario"), result.get("control")
        expected_relative = f"cases/{scenario}/{control}"
        if relative != expected_relative:
            result["gaps"].append(
                f"run index path {relative!r} does not match canonical case identity {expected_relative!r}"
            )
            result["status"] = "blocked"
        case_results.append(result)
        if isinstance(result.get("evidence_sha256"), str):
            case_digests[expected_relative] = result["evidence_sha256"]
        if scenario in SCENARIOS and control in SCENARIOS.get(scenario, {}):
            seen_controls.setdefault((scenario, control), []).append(result["status"])
            if result["status"] == "verified":
                report["verified_controls"].append(f"{scenario}/{control}")
            elif result["status"] == "unverified":
                report["pending_controls"].append(f"{scenario}/{control}")
        for gap in result["gaps"]:
            gaps.append(f"{relative}: {gap}")
    # Qualification evidence is mandatory and must come from the actual canonical verified cases in this run,
    # never from self-asserted coverage strings or moved case directories.
    for control in ("pass-retire-after-qualification", "fail-retire-before-qualification"):
        relative = f"cases/legacy-retirement/{control}"
        case_dir = root / relative
        qualification_path = case_dir / "store" / "legacy" / "qualification.json"
        qualification_doc = _safe_load(qualification_path)
        if not isinstance(qualification_doc, dict) or not isinstance(qualification_doc.get("coverage"), dict):
            gaps.append(
                f"{relative}: mandatory qualification coverage cross-check failed: qualification record or coverage is missing"
            )
            continue
        for scenario, controls in QUALIFICATION_CONTROLS.items():
            scenario_coverage = qualification_doc["coverage"].get(scenario)
            if not isinstance(scenario_coverage, dict):
                gaps.append(f"{relative}: mandatory qualification coverage cross-check missing scenario {scenario}")
                continue
            for required_control in controls:
                entry = scenario_coverage.get(required_control)
                expected_relative = f"cases/{scenario}/{required_control}"
                expected_digest = case_digests.get(expected_relative)
                if not isinstance(entry, dict) or set(entry) != {"status", "evidence_sha256"}:
                    gaps.append(
                        f"{relative}: mandatory qualification coverage entry is missing or malformed for "
                        f"{scenario}/{required_control}"
                    )
                    continue
                if expected_digest is None:
                    gaps.append(
                        f"{relative}: qualification claims coverage for missing canonical case {scenario}/{required_control}"
                    )
                elif entry.get("evidence_sha256") != expected_digest:
                    gaps.append(
                        f"{relative}: qualification evidence digest differs for {scenario}/{required_control}"
                    )
                if entry.get("status") != "verified":
                    if control == "pass-retire-after-qualification":
                        gaps.append(
                            f"{relative}: qualification coverage is not verified for {scenario}/{required_control}: "
                            f"{entry.get('status')!r}"
                        )
                elif f"{scenario}/{required_control}" not in report["verified_controls"]:
                    gaps.append(
                        f"{relative}: qualification counts unverified control {scenario}/{required_control}"
                    )
    report["cases"] = [
        {
            "id": item["id"],
            "scenario": item["scenario"],
            "control": item["control"],
            "expected": item["expected"],
            "outcome": item["outcome"],
            "status": item["status"],
            "gaps": item["gaps"],
        }
        for item in case_results
    ]
    coverage: dict[str, dict[str, str]] = {}
    for scenario, controls in SCENARIOS.items():
        coverage[scenario] = {}
        statuses = []
        for control in controls:
            occurrences = seen_controls.get((scenario, control), [])
            if len(occurrences) > 1:
                state = "duplicate"
                gaps.append(f"coverage: duplicate case for {scenario}/{control}")
            elif not occurrences:
                state = "missing"
                gaps.append(f"coverage: missing case for {scenario}/{control}")
            elif occurrences[0] == "verified":
                state = "verified"
            elif occurrences[0] == "unverified":
                state = "unverified"
            else:
                state = "failed"
                gaps.append(f"coverage: case failed for {scenario}/{control}")
            coverage[scenario][control] = state
            statuses.append(state)
        kinds = {SCENARIOS[scenario][control]["kind"] for control in controls if coverage[scenario][control] == "verified"}
        if "pass" not in kinds:
            gaps.append(f"coverage: scenario {scenario} has no verified pass control")
        if "fail" not in kinds:
            gaps.append(f"coverage: scenario {scenario} has no verified fail or quarantine control")
    report["coverage"] = coverage
    report["verified_controls"] = sorted(set(report["verified_controls"]))
    report["pending_controls"] = sorted(set(report["pending_controls"]))
    valid = not gaps and not report["pending_controls"]
    report["valid"] = valid
    report["status"] = "complete" if valid else "blocked"
    report["qualification"] = "not-claimed" if valid and evidence_class == "synthetic-local" else "blocked"
    if evidence_class == "synthetic-local":
        report["limitations"] = list(LIMITATIONS)
    else:
        report["limitations"] = list(run_doc.get("limitations", [])) + [
            "Only a trusted external verifier can authenticate operator-recorded canary evidence.",
        ]
    return report


# ----------------------------------------------------------------------------------------------------------------
# Synthetic local run
# ----------------------------------------------------------------------------------------------------------------


def _create_central_store(root: Path) -> str:
    central = root / "central"
    central.mkdir(parents=True, exist_ok=True)
    git(central, "init", "-q", "-b", "master")
    workflow = central / CENTRAL_PATH
    workflow.parent.mkdir(parents=True, exist_ok=True)
    workflow.write_text(
        "name: synthetic central pin\n"
        "on: workflow_call\n"
        "jobs:\n"
        "  placeholder:\n"
        "    runs-on: boxd-public\n"
        "    steps:\n"
        "      - run: echo synthetic\n",
        encoding="utf-8",
    )
    git(central, "add", "-A")
    git(central, "commit", "-q", "-m", "synthetic central workflow pin")
    return git(central, "rev-parse", "HEAD")


def run_synthetic_canary(store_dir: str | Path, now: str | None = None, minisign_binary: str | None = None) -> dict:
    """Create a new synthetic local store and run every required control. No network or GitHub path exists here."""
    root = Path(store_dir).resolve()
    if root.exists() and any(root.iterdir()):
        raise CanaryProblem(f"store directory {root} must be empty; refusing to overwrite recorded evidence")
    root.mkdir(parents=True, exist_ok=True)
    binary = find_minisign(minisign_binary)
    if binary is None:
        raise CanaryProblem(
            "minisign is required for the signed canary simulations; set RELEASE_CANARY_MINISIGN or PATH"
        )
    if now is None:
        now = format_timestamp(datetime.datetime.now(datetime.timezone.utc))
    parse_timestamp(now, "now")
    pin = _create_central_store(root)
    plan = make_plan(now, pin)
    case_at = plus_seconds(now, 600)
    case_paths = []
    with tempfile.TemporaryDirectory(prefix="release-canary-signer-") as temporary:
        signer = generate_signer(Path(temporary), binary)
        for scenario in SCENARIOS:
            if scenario == "legacy-retirement":
                continue
            for control in SCENARIOS[scenario]:
                relative = f"cases/{scenario}/{control}"
                case_dir = root / relative
                build_case(case_dir, plan, scenario, control, signer, case_at, now)
                case_paths.append(relative)
        evidence = {
            relative[len("cases/"):]: canonical_digest(read_json(root / relative / "case.json"))
            for relative in case_paths
        }
        run_doc = {
            "schema": SCHEMA,
            "kind": RUN_KIND,
            "evidence_class": "synthetic-local",
            "plan": plan,
            "started_at": now,
            "finished_at": plus_seconds(now, 3600),
            "central_workflow_pin": pin,
            "evidence": copy.deepcopy(plan["evidence"]),
            "limitations": list(LIMITATIONS),
            "cases": list(CANONICAL_CASE_PATHS),
        }
        verification_context = {"plan": plan, "run_doc": run_doc, "minisign": binary}
        for control in SCENARIOS["legacy-retirement"]:
            relative = f"cases/legacy-retirement/{control}"
            case_dir = root / relative
            build_case(
                case_dir, plan, "legacy-retirement", control, signer, case_at, now,
                qualification_evidence=evidence,
                verification_context=verification_context,
            )
            case_paths.append(relative)
    if case_paths != CANONICAL_CASE_PATHS:
        raise CanaryProblem("synthetic case order drifted from the canonical case-directory index")
    run_doc = {
        "schema": SCHEMA,
        "kind": RUN_KIND,
        "evidence_class": "synthetic-local",
        "plan": plan,
        "started_at": now,
        "finished_at": plus_seconds(now, 3600),
        "central_workflow_pin": pin,
        "evidence": copy.deepcopy(plan["evidence"]),
        "limitations": list(LIMITATIONS),
        "cases": case_paths,
    }
    write_json(root / "run.json", run_doc)
    return run_doc


# ----------------------------------------------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------------------------------------------


def _print_report(report: dict) -> None:
    print(json.dumps(report, indent=2, sort_keys=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    plan_parser = subparsers.add_parser("plan", help="emit the closed canary plan for a synthetic central pin")
    plan_parser.add_argument("--now", default=None, help="UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    plan_parser.add_argument("--workflow-commit", required=True, help="approved central workflow commit OID")
    simulate_parser = subparsers.add_parser("simulate", help="build synthetic local stores for all canary controls")
    simulate_parser.add_argument("--store", required=True, help="new empty directory for synthetic local stores")
    simulate_parser.add_argument("--now", default=None, help="UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    simulate_parser.add_argument("--minisign", default=None, help="path to local minisign executable")
    verify_parser = subparsers.add_parser("verify", help="independently verify a recorded canary run")
    verify_parser.add_argument("--store", required=True, help="directory holding run.json and synthetic local stores")
    verify_parser.add_argument("--minisign", default=None, help="path to local minisign executable")
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            now = args.now or format_timestamp(datetime.datetime.now(datetime.timezone.utc))
            print(json.dumps(make_plan(now, args.workflow_commit), indent=2))
            return 0
        if args.command == "simulate":
            run_synthetic_canary(args.store, args.now, args.minisign)
            report = verify_run(args.store, args.minisign)
            _print_report(report)
            return 0 if report["status"] == "complete" else 1
        if args.command == "verify":
            report = verify_run(args.store, args.minisign)
            _print_report(report)
            return 0 if report["status"] == "complete" else 1
    except (CanaryProblem, protocol.Problem) as error:
        print(f"release canary: {error}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())

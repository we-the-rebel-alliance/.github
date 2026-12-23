#!/usr/bin/env python3
"""Unit and integration tests for scripts/release_promote.py using synthetic stores and HTTP.

All tests use temporary directories and an in-memory HTTP transport. No real GitHub account, token, repository,
release, tag, socket or provider is used.
"""

from __future__ import annotations

import copy
import dataclasses
import datetime
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_protocol as protocol  # noqa: E402
import release_promote as promote  # noqa: E402
import release_authority as authority_gate  # noqa: E402

FIXED_TIME = "2026-12-22T12:00:00Z"
AS_OF = "2026-12-22"


def sha_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fake_commit(seed: str) -> str:
    return sha_text(seed)[:40]


class Fixture:
    def __init__(self, bundle: dict, files: dict[str, bytes], release: dict) -> None:
        self.bundle = bundle
        self.files = files
        self.release = release

    def request(
        self,
        *,
        repository_id: int = 1,
        tag_message: str = "beta release",
        as_of: str | None = AS_OF,
    ) -> promote.PromotionRequest:
        return promote.PromotionRequest.from_bundle(
            self.bundle,
            self.files,
            repository_id=repository_id,
            tag_message=tag_message,
            as_of=as_of,
        )


def make_fixture(
    *,
    repository: str = "example/plugin",
    tag: str = "beta-v0.0.0",
    version: str = "0.0.0-beta",
    commit: str | None = None,
    signed: bool = True,
    exception_expires: str = "2027-01-01",
    workflow_commit: str | None = None,
    notes_feature: str = "Adds a synthetic feature.",
    validation_as_of: str = AS_OF,
) -> Fixture:
    commit = commit or fake_commit(f"commit:{tag}:{version}")
    workflow_commit = workflow_commit or fake_commit("workflow")
    tarball_name = f"example-plugin-{version}.tgz"
    payloads = {
        tarball_name: f"synthetic tarball {version}\n".encode("utf-8"),
        "conformance.json": b'{"conformance":"synthetic"}\n',
        "coverage.json": b'{"coverage":"synthetic"}\n',
        "evaluation.json": b'{"evaluation":"synthetic"}\n',
    }
    payload_roles = {
        tarball_name: "tarball",
        "conformance.json": "conformance",
        "coverage.json": "coverage",
        "evaluation.json": "evaluation",
    }
    exception = None if signed else {
        "id": "exception-1",
        "owner": "maintainers",
        "reason": "Synthetic reviewed signing exception.",
        "expires": exception_expires,
    }
    release = {
        "schema": "release.v1",
        "repository": repository,
        "tag": tag,
        "version": version,
        "commit": commit,
        "profile": "plugin",
        "channel": "beta",
        "workflow": {
            "repository": "we-the-rebel-alliance/.github",
            "path": ".github/workflows/reusable-release.yml",
            "commit": workflow_commit,
        },
        "version_source": {"file": "package.json", "field": "version"},
        "build": {"toolchain": ["node@24.0.0"], "provenance": {"run_id": 101, "attempt": 1}},
        "signing": {"disposition": "minisign" if signed else "exception", "exception": exception},
        "notes": {"features": [notes_feature], "fixes": [], "breaks": [], "migration": []},
        "checks": (
            [
                {
                    "name": category,
                    "issuer": "github-actions",
                    "category": category,
                    "conclusion": "success",
                    "run_id": 101,
                    "attempt": 1,
                }
                for category in ("ci", "plugin-conformance", "plugin-install")
            ]
            if "category" in getattr(getattr(protocol, "CHECK_SCHEMA", {}), "get", lambda *_: {})("properties", {})
            else [{"name": "ci", "issuer": "github-actions", "conclusion": "success", "run_id": 101, "attempt": 1}]
        ),
        "targets": ["universal"],
        "files": [
            {
                "name": name,
                "bytes": len(payloads[name]),
                "sha256": hashlib.sha256(payloads[name]).hexdigest(),
                "role": payload_roles[name],
                "target": "universal",
            }
            for name in sorted(payloads)
        ],
        "images": [],
        "dependencies": [],
        "sbom": None,
        "pack_digest": hashlib.sha256(payloads[tarball_name]).hexdigest(),
    }
    protocol.validate_release(release, as_of=validation_as_of)
    release_bytes = (
        protocol.canonical_release_bytes(release)
        if hasattr(protocol, "canonical_release_bytes")
        else json.dumps(release, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8") + b"\n"
    )
    files: dict[str, bytes] = dict(payloads)
    files["release.json"] = release_bytes
    sums_basis = sorted(files)
    sums_bytes = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sums_basis).encode("ascii")
    files["SHA256SUMS"] = sums_bytes
    if signed:
        files["SHA256SUMS.minisig"] = b"minisig:" + hashlib.sha256(sums_bytes).hexdigest().encode("ascii")
    bundle_files = [
        {"name": name, "bytes": len(files[name]), "sha256": hashlib.sha256(files[name]).hexdigest()}
        for name in sorted(files)
    ]
    bundle = {
        "schema": "sealed-bundle.v1",
        "repository": repository,
        "tag": tag,
        "version": version,
        "commit": commit,
        "profile": "plugin",
        "channel": "beta",
        "workflow": copy.deepcopy(release["workflow"]),
        "release_manifest_sha256": hashlib.sha256(release_bytes).hexdigest(),
        "files": bundle_files,
        "bundle_digest": protocol.bundle_digest(bundle_files),
        "signing": {
            "disposition": "signed" if signed else "exception",
            "signature": "SHA256SUMS.minisig" if signed else None,
            "exception": copy.deepcopy(exception),
        },
    }
    protocol.validate_bundle(bundle, as_of=validation_as_of)
    protocol.validate_release_against_bundle(release, bundle, as_of=validation_as_of)
    return Fixture(bundle, files, release)


def signature_ok(sums: bytes, signature: bytes, bundle: dict) -> bool:
    return signature == b"minisig:" + hashlib.sha256(sums).hexdigest().encode("ascii")


def promote_all(promoter, request):
    """Run the allocator-only entry point followed by existing-tag promotion."""
    promoter.allocate(request)
    return promoter.promote(request)


class FakeAuthority:
    def __init__(
        self,
        default_tips: dict[str, str] | None = None,
        *,
        dependencies=(),
        receipts=(),
        tagger: promote.TaggerIdentity | None = None,
        approval_id: str | None = None,
        issued_at: str = "2026-12-22T11:55:00Z",
        expires_at: str = "2027-01-01T00:00:00Z",
        policy_digest: str | None = None,
    ) -> None:
        self.calls: list[dict] = []
        self.fail_phases: set[str] = set()
        self.default_tips = dict(default_tips or {})
        self.publisher = promote.PublisherIdentity(id=777, login="release-bot")
        self.tagger = tagger or promote.TaggerIdentity("Alice Example", "alice@example.invalid")
        self.tag_authorization_id: str | None = None
        self.approval_id: str | None = approval_id
        self.issued_at = issued_at
        self.expires_at = expires_at
        self.policy_digest = policy_digest or authority_gate.digest_json({"synthetic_policy": "release-authority"})
        self._configured_dependencies = [copy.deepcopy(item) for item in dependencies]
        self._configured_receipts = [copy.deepcopy(item) for item in receipts]
        self._use_configured_prerequisites = bool(dependencies or receipts)
        self._originals: dict[str, tuple[dict, str]] = {}

    def _approval_document(
        self,
        request,
        *,
        approval_id: str,
        resume: bool,
        original: dict | None,
        tag_object_sha: str | None,
        context: dict,
    ) -> dict:
        if self._use_configured_prerequisites:
            dependencies = copy.deepcopy(self._configured_dependencies)
            receipts = copy.deepcopy(self._configured_receipts)
        else:
            evidence = context.get("prerequisites") or {}
            dependencies = copy.deepcopy(evidence.get("dependencies") or [])
            receipts = copy.deepcopy(evidence.get("receipts") or [])
        receipt_digests = [
            {
                "repository": receipt["repository"],
                "receipt_digest": authority_gate.digest_json(receipt),
            }
            for receipt in receipts
        ]
        approval = {
            "schema": 1,
            "kind": "release_approval",
            "approval_id": approval_id,
            "repository": request.repository,
            "repository_id": request.repository_id,
            "tag": request.tag,
            "version": request.version,
            "commit": request.commit,
            "master_commit": request.commit,
            "profile": request.profile,
            "policy_digest": self.policy_digest,
            "resume": resume,
            "caller": {
                "repository": request.repository,
                "repository_id": request.repository_id,
                "path": ".github/workflows/release.yml",
                "blob_sha": fake_commit("caller-workflow"),
            },
            "callee": {
                "repository": "we-the-rebel-alliance/.github",
                "repository_id": 99,
                "path": ".github/workflows/reusable-release.yml",
                "sha": fake_commit("callee-workflow"),
                "blob_sha": fake_commit("callee-blob"),
            },
            "environment": "release",
            "bundle_digest": request.bundle["bundle_digest"],
            "release_manifest_sha256": request.bundle["release_manifest_sha256"],
            "seal_record_digest": authority_gate.digest_json({"synthetic_seal": request.tag}),
            "checks": [
                {
                    "name": "ci",
                    "app_id": 15368,
                    "app_slug": "github-actions",
                    "check_run_id": 1001,
                    "check_suite_id": 2001,
                    "run_id": 3001,
                    "run_attempt": 1,
                    "workflow_blob_sha": fake_commit("ci-workflow"),
                }
            ],
            "dependencies": dependencies,
            "receipt_digests": receipt_digests,
            "family_attestation_digest": authority_gate.digest_json({"synthetic_attestation": request.tag}),
            "operator": {"login": "synthetic-operator", "id": 42},
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }
        if resume:
            if original is None or tag_object_sha is None:
                raise promote.AuthorityError("synthetic resume requires an original approval and tag object")
            approval["tag_object_sha"] = tag_object_sha
            approval["original_approval_digest"] = authority_gate.approval_digest(original)
        return approval

    def authorize(self, request, phase, context):
        self.calls.append(
            {
                "phase": phase,
                "tag": request.tag,
                "context": copy.deepcopy(dict(context)),
                "request": request,
            }
        )
        if phase in self.fail_phases:
            raise promote.AuthorityError(f"synthetic authority refusal at {phase}")
        context_copy = copy.deepcopy(dict(context))
        original_pair = self._originals.get(request.tag)
        if original_pair is None:
            original = self._approval_document(
                request,
                approval_id=self.approval_id or f"approval-{request.tag}",
                resume=False,
                original=None,
                tag_object_sha=None,
                context=context_copy,
            )
            original_digest = authority_gate.approval_digest(original)
            self._originals[request.tag] = (copy.deepcopy(original), original_digest)
        else:
            original, original_digest = original_pair
        desired_id = self.approval_id or original["approval_id"]
        if desired_id == original["approval_id"]:
            current = copy.deepcopy(original)
            current_digest = original_digest
            authorization = None
        else:
            stored_authorization = context_copy.get("tag_authorization")
            tag_object_sha = (
                stored_authorization.get("tag_object_sha")
                if isinstance(stored_authorization, dict)
                else None
            )
            current = self._approval_document(
                request,
                approval_id=desired_id,
                resume=True,
                original=original,
                tag_object_sha=tag_object_sha,
                context=context_copy,
            )
            current_digest = authority_gate.approval_digest(current)
            authorization = copy.deepcopy(stored_authorization)
        decision = {
            "synthetic_decision": True,
            "tag": request.tag,
            "phase": phase,
            "current_approval_digest": current_digest,
            "original_approval_digest": original_digest,
        }
        return promote.AuthorityGrant(
            operator=current["operator"]["login"],
            approval_id=current["approval_id"],
            approved_commit=request.commit,
            default_tip=request.commit,
            repository=request.repository,
            repository_id=request.repository_id,
            tag=request.tag,
            version=request.version,
            profile=request.profile,
            bundle_digest=request.bundle["bundle_digest"],
            signing_disposition=request.bundle["signing"]["disposition"],
            publisher=self.publisher,
            original_approval_digest=original_digest,
            current_approval_digest=current_digest,
            decision_digest=authority_gate.digest_json(decision),
            policy_digest=current["policy_digest"],
            expires_at=current["expires_at"],
            tagger=self.tagger,
            original_approval=copy.deepcopy(original),
            current_approval=copy.deepcopy(current),
            tag_authorization=authorization,
            tag_authorization_id=self.tag_authorization_id,
        )


class StaticPrerequisites:
    def __init__(self, dependencies=(), receipts=()) -> None:
        self.dependencies = list(dependencies)
        self.receipts = list(receipts)

    def load(self, request):
        return promote.PrerequisiteDocuments(tuple(self.dependencies), tuple(self.receipts))


def dependency_from_fixture(fixture: Fixture, *, repository: str | None = None) -> dict:
    document = {
        "schema": "staged-dependency.v1",
        "repository": repository or fixture.bundle["repository"],
        "tag": fixture.bundle["tag"],
        "version": fixture.bundle["version"],
        "commit": fixture.bundle["commit"],
        "release_manifest_sha256": fixture.bundle["release_manifest_sha256"],
        "assets": [
            {"name": entry["name"], "bytes": entry["bytes"], "sha256": entry["sha256"]}
            for entry in fixture.bundle["files"]
        ],
    }
    return protocol.validate_staged_dependency(document)


class FakeGitHubTransport:
    """A minimal in-memory GitHub API transport for synthetic promotion tests."""

    def __init__(
        self,
        repository: str = "example/plugin",
        *,
        per_page: int = 100,
        repository_id: int | None = None,
    ) -> None:
        self.repository = repository
        self.per_page = per_page
        if repository_id is None:
            repository_id = 2 if repository == "example/upstream" else 1
        self.repository_id = repository_id
        self.repository_full_name = repository
        self.repository_permissions = {
            "admin": True,
            "maintain": True,
            "push": True,
            "triage": True,
            "pull": True,
        }
        self.omit_drafts_from_list = False
        self.lock = threading.RLock()
        self.log: list[dict] = []
        self.refs: dict[str, dict] = {}
        self.tag_objects: dict[str, dict] = {}
        self.releases: dict[int, dict] = {}
        self.assets: dict[int, dict[int, dict]] = {}
        self.asset_bytes: dict[int, bytes] = {}
        self.next_release_id = 70
        self.next_asset_id = 500
        self.next_object = 1000
        self.latest_tag: str | None = None
        self.corrupt_downloads: dict[int, bytes] = {}
        self.include_asset_digest = True
        self.hook = None
        self.publisher = {"id": 777, "login": "release-bot", "type": "Bot"}
        self.publish_immutable = True

    def _sha(self, label: str) -> str:
        self.next_object += 1
        return sha_text(f"{label}:{self.next_object}")[:40]

    def add_annotated_tag(
        self,
        tag: str,
        commit: str,
        message: str | None = None,
        *,
        tagger: dict | None = None,
        tagger_date: str = FIXED_TIME,
    ) -> str:
        sha = self._sha(f"tag:{tag}")
        self.tag_objects[sha] = {
            "sha": sha,
            "tag": tag,
            "message": message or tag,
            "object": {"sha": commit, "type": "commit"},
            "tagger": tagger or {
                "name": "Alice Example",
                "email": "alice@example.invalid",
                "date": tagger_date,
            },
        }
        self.refs[tag] = {"sha": sha, "type": "tag", "commit": commit, "tag_name": tag}
        return sha

    def add_lightweight_tag(self, tag: str, commit: str) -> None:
        self.refs[tag] = {"sha": commit, "type": "commit", "commit": commit, "tag_name": None}

    def _release_view(self, release_id: int) -> dict:
        release = self.releases[release_id]
        return copy.deepcopy({key: value for key, value in release.items() if key != "asset_ids"})

    def _read_body(self, body):
        if body is None:
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except Exception:  # noqa: BLE001 - binary uploads are returned as bytes
            return body

    def _page(self, items: list, url: str, query: dict[str, list[str]], response_hook=None):
        path = urllib.parse.urlparse(url).path
        page = int(query.get("page", ["1"])[0])
        per_page = int(query.get("per_page", [str(self.per_page)])[0])
        start = (page - 1) * per_page
        chunk = items[start : start + per_page]
        headers: dict[str, str] = {}
        if start + per_page < len(items):
            next_query = {"per_page": [str(per_page)], "page": [str(page + 1)]}
            next_url = f"https://api.github.com{path}?{urllib.parse.urlencode(next_query, doseq=True)}"
            headers["link"] = f'<{next_url}>; rel="next"'
        if response_hook is not None:
            response_hook(chunk, headers)
        return chunk, headers

    def _json_response(self, status: int, value, headers: dict[str, str] | None = None) -> promote.HttpResponse:
        return promote.HttpResponse(
            status,
            dict(headers or {}),
            json.dumps(value, sort_keys=True).encode("utf-8"),
        )

    def _error(self, status: int, message: str) -> promote.HttpResponse:
        return self._json_response(status, {"message": message})

    def request(self, method, url, headers, body):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        info = {
            "method": method,
            "url": url,
            "path": path,
            "query": query,
            "headers": dict(headers),
            "body": body,
        }
        override = None
        if self.hook is not None:
            override = self.hook("before", info)
        with self.lock:
            if isinstance(override, promote.HttpResponse):
                response = override
            else:
                response = self._dispatch(method, path, query, headers, body)
            record = dict(info)
            record["status"] = response.status
            record["response"] = response
            self.log.append(record)
        if self.hook is not None:
            self.hook("after", info, response)
        return response

    def _dispatch(self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body):
        parts = [part for part in path.split("/") if part]
        if len(parts) < 3 or parts[0] != "repos":
            return self._error(404, "not found")
        repository = f"{parts[1]}/{parts[2]}"
        if repository != self.repository:
            return self._error(404, "repository not found")
        if len(parts) == 3:
            if method != "GET":
                return self._error(405, "method not allowed")
            return self._json_response(
                200,
                {
                    "id": self.repository_id,
                    "full_name": self.repository_full_name,
                    "name": parts[2],
                    "private": True,
                    "permissions": copy.deepcopy(self.repository_permissions),
                },
            )
        rest = parts[3:]
        if rest[:3] == ["git", "matching-refs", "tags"]:
            if method != "GET":
                return self._error(405, "method not allowed")
            items = []
            for name in sorted(self.refs):
                ref = self.refs[name]
                items.append(
                    {
                        "ref": f"refs/tags/{name}",
                        "object": {"sha": ref["sha"], "type": ref["type"]},
                    }
                )
            chunk, extra_headers = self._page(items, "https://api.github.com" + path + "?" + urllib.parse.urlencode(query, doseq=True), query)
            return self._json_response(200, chunk, extra_headers)
        if rest[:2] == ["git", "tags"]:
            if len(rest) == 2:
                if method != "POST":
                    return self._error(405, "method not allowed")
                payload = self._read_body(body)
                if not isinstance(payload, dict):
                    return self._error(400, "invalid body")
                tag = payload.get("tag")
                commit = payload.get("object")
                tagger = payload.get("tagger")
                if not isinstance(tag, str) or not isinstance(commit, str):
                    return self._error(422, "invalid tag object")
                if (
                    not isinstance(tagger, dict)
                    or not isinstance(tagger.get("name"), str)
                    or not tagger.get("name").strip()
                    or not isinstance(tagger.get("email"), str)
                    or "@" not in tagger.get("email")
                ):
                    return self._error(422, "invalid tag tagger")
                if tag in self.refs:
                    return self._error(422, "tag exists")
                sha = self._sha(f"tag:{tag}")
                tag_object = {
                    "sha": sha,
                    "tag": tag,
                    "message": str(payload.get("message") or ""),
                    "object": {"sha": commit, "type": "commit"},
                    "tagger": {
                        "name": tagger["name"],
                        "email": tagger["email"],
                        "date": FIXED_TIME,
                    },
                }
                self.tag_objects[sha] = tag_object
                return self._json_response(201, tag_object)
            if len(rest) == 3 and method == "GET":
                tag_object = self.tag_objects.get(rest[2])
                if tag_object is None:
                    return self._error(404, "tag object not found")
                return self._json_response(200, tag_object)
            return self._error(405, "method not allowed")
        if rest == ["git", "refs"]:
            if method != "POST":
                return self._error(405, "method not allowed")
            payload = self._read_body(body)
            if not isinstance(payload, dict):
                return self._error(400, "invalid body")
            ref_value = payload.get("ref")
            sha = payload.get("sha")
            if not isinstance(ref_value, str) or not ref_value.startswith("refs/tags/") or not isinstance(sha, str):
                return self._error(422, "invalid ref")
            tag = ref_value[len("refs/tags/") :]
            if tag in self.refs:
                return self._error(422, "reference already exists")
            tag_object = self.tag_objects.get(sha)
            if tag_object is None or tag_object.get("tag") != tag:
                return self._error(422, "tag object does not match")
            self.refs[tag] = {
                "sha": sha,
                "type": "tag",
                "commit": tag_object["object"]["sha"],
                "tag_name": tag_object["tag"],
            }
            return self._json_response(201, {"ref": ref_value, "object": {"sha": sha, "type": "tag"}})
        if rest[:1] == ["releases"]:
            if len(rest) == 1:
                if method == "GET":
                    hides_drafts = (
                        self.omit_drafts_from_list
                        or self.repository_permissions.get("push") is not True
                    )
                    items = [
                        self._release_view(release_id)
                        for release_id in sorted(self.releases)
                        if not (hides_drafts and self.releases[release_id].get("draft") is True)
                    ]
                    chunk, extra = self._page(
                        items,
                        "https://api.github.com" + path + "?" + urllib.parse.urlencode(query, doseq=True),
                        query,
                    )
                    return self._json_response(200, chunk, extra)
                if method == "POST":
                    payload = self._read_body(body)
                    if not isinstance(payload, dict):
                        return self._error(400, "invalid body")
                    release_id = self.next_release_id
                    self.next_release_id += 1
                    draft = bool(payload.get("draft", False))
                    prerelease = bool(payload.get("prerelease", False))
                    release = {
                        "id": release_id,
                        "tag_name": payload.get("tag_name"),
                        "target_commitish": payload.get("target_commitish"),
                        "name": payload.get("name"),
                        "body": payload.get("body"),
                        "draft": draft,
                        "prerelease": prerelease,
                        "immutable": False if draft else self.publish_immutable,
                        "published_at": None if draft else "2026-12-22T12:00:00Z",
                        "author": copy.deepcopy(self.publisher),
                    }
                    self.releases[release_id] = release
                    self.assets[release_id] = {}
                    return self._json_response(201, self._release_view(release_id))
                return self._error(405, "method not allowed")
            if len(rest) == 2 and rest[1] == "latest":
                if method != "GET":
                    return self._error(405, "method not allowed")
                if self.latest_tag is not None:
                    for release_id, release in self.releases.items():
                        if release.get("tag_name") == self.latest_tag:
                            return self._json_response(200, self._release_view(release_id))
                    return self._error(404, "no latest release")
                candidates = [
                    (release_id, release)
                    for release_id, release in self.releases.items()
                    if release.get("draft") is False and release.get("prerelease") is False
                ]
                if not candidates:
                    return self._error(404, "no latest release")
                release_id, _ = max(candidates, key=lambda item: item[0])
                return self._json_response(200, self._release_view(release_id))
            if len(rest) == 2 and rest[1].isdigit():
                release_id = int(rest[1])
                release = self.releases.get(release_id)
                if release is None:
                    return self._error(404, "release not found")
                if method == "GET":
                    return self._json_response(200, self._release_view(release_id))
                if method == "PATCH":
                    payload = self._read_body(body)
                    if not isinstance(payload, dict):
                        return self._error(400, "invalid body")
                    for key in ("draft", "prerelease", "name", "body", "target_commitish", "tag_name"):
                        if key in payload:
                            release[key] = payload[key]
                    if payload.get("draft") is False:
                        release["immutable"] = self.publish_immutable
                        release["published_at"] = "2026-12-22T12:00:00Z"
                    elif payload.get("draft") is True:
                        release["immutable"] = False
                        release["published_at"] = None
                    return self._json_response(200, self._release_view(release_id))
                return self._error(405, "method not allowed")
            if len(rest) == 3 and rest[1].isdigit() and rest[2] == "assets":
                release_id = int(rest[1])
                if release_id not in self.releases:
                    return self._error(404, "release not found")
                if method == "GET":
                    items = [
                        copy.deepcopy(self.assets[release_id][asset_id])
                        for asset_id in sorted(self.assets[release_id])
                    ]
                    chunk, extra = self._page(
                        items,
                        "https://api.github.com" + path + "?" + urllib.parse.urlencode(query, doseq=True),
                        query,
                    )
                    return self._json_response(200, chunk, extra)
                if method == "POST":
                    name_values = query.get("name")
                    name = name_values[0] if name_values else None
                    if not isinstance(name, str) or not isinstance(body, (bytes, bytearray)):
                        return self._error(422, "invalid upload")
                    for existing in self.assets[release_id].values():
                        if existing["name"] == name:
                            return self._error(422, "asset already exists")
                    asset_id = self.next_asset_id
                    self.next_asset_id += 1
                    content = bytes(body)
                    meta = {
                        "id": asset_id,
                        "name": name,
                        "size": len(content),
                        "content_type": headers.get("Content-Type", "application/octet-stream"),
                        "state": "uploaded",
                        "uploader": copy.deepcopy(self.publisher),
                    }
                    if self.include_asset_digest:
                        meta["digest"] = "sha256:" + hashlib.sha256(content).hexdigest()
                    self.assets[release_id][asset_id] = meta
                    self.asset_bytes[asset_id] = content
                    return self._json_response(201, copy.deepcopy(meta))
                return self._error(405, "method not allowed")
            if len(rest) == 3 and rest[1] == "assets" and rest[2].isdigit():
                asset_id = int(rest[2])
                if method != "GET":
                    return self._error(405, "method not allowed")
                if asset_id not in self.asset_bytes:
                    return self._error(404, "asset not found")
                content = self.corrupt_downloads.get(asset_id, self.asset_bytes[asset_id])
                return promote.HttpResponse(200, {"content-type": "application/octet-stream"}, content)
        return self._error(404, "not found")


class FullPromoter(promote.ReleasePromoter):
    """Test helper that allocates only when no tag entry exists, then runs existing-tag promotion."""

    def promote(self, request):
        with self.store.promotion_lock():
            ledger = self.store.open(request.repository, request.repository_id)
            if self._entry(ledger.read(), request.tag) is None:
                self.allocate(request)
            return super().promote(request)


def make_promoter(store, transport, authority, *, full: bool = True, **kwargs):
    per_page = kwargs.pop("per_page", 100)
    client = promote.GitHubClient(transport, token="synthetic-token", per_page=per_page)
    kwargs.setdefault("signature_verifier", signature_ok)
    promoter_class = FullPromoter if full else promote.ReleasePromoter
    return promoter_class(store, client, authority, **kwargs)


def make_receipt(fixture: Fixture, *, release_id: int = 900, tag_object: str | None = None, state: str = "verified") -> dict:
    bundle = fixture.bundle
    receipt = {
        "schema": "publication-receipt.v1",
        "repository": bundle["repository"],
        "tag": bundle["tag"],
        "version": bundle["version"],
        "commit": bundle["commit"],
        "profile": bundle["profile"],
        "tag_object": tag_object or fake_commit("tag-object:" + bundle["tag"]),
        "release": {
            "id": release_id,
            "tag": bundle["tag"],
            "draft": False,
            "prerelease": True,
            "latest": False,
        },
        "manifest_sha256": bundle["release_manifest_sha256"],
        "bundle_digest": bundle["bundle_digest"],
        "assets": [
            {
                "name": entry["name"],
                "id": index,
                "bytes": entry["bytes"],
                "sha256": entry["sha256"],
            }
            for index, entry in enumerate(bundle["files"], start=1)
        ],
        "state": state,
        "verified_at": FIXED_TIME,
        "verifier": "synthetic-verifier",
    }
    return receipt


def make_tag_authorization(
    approval: dict,
    tag_object_sha: str,
    *,
    authorization_id: str = "authorization-1",
    tagger: dict | None = None,
) -> dict:
    patch = protocol.beta_patch(approval["tag"])
    tagger_value = tagger or {"name": "Alice Example", "email": "alice@example.invalid"}
    return {
        "schema": 1,
        "kind": "release_tag_authorization",
        "authorization_id": authorization_id,
        "repository": approval["repository"],
        "repository_id": approval["repository_id"],
        "tag": approval["tag"],
        "version": approval["version"],
        "commit": approval["commit"],
        "master_commit": approval["master_commit"],
        "profile": approval["profile"],
        "tag_object_sha": tag_object_sha,
        "ledger_patch": patch,
        "original_approval": copy.deepcopy(approval),
        "original_approval_digest": authority_gate.approval_digest(approval),
        "caller": copy.deepcopy(approval["caller"]),
        "callee": copy.deepcopy(approval["callee"]),
        "environment": approval["environment"],
        "bundle_digest": approval["bundle_digest"],
        "release_manifest_sha256": approval["release_manifest_sha256"],
        "seal_record_digest": approval["seal_record_digest"],
        "operator": copy.deepcopy(approval["operator"]),
        "tagger": copy.deepcopy(tagger_value),
        "issued_at": approval["issued_at"],
        "expires_at": approval["expires_at"],
    }


def make_authority_policy(fixture: Fixture) -> dict:
    repository = fixture.bundle["repository"]
    outputs = [
        {"name": item["name"], "role": item["role"], "target": item["target"]}
        for item in fixture.release["files"]
    ]
    return {
        "schema": 2,
        "kind": "release_authority_policy",
        "revision": "test-rev-1",
        "oidc": {
            "issuer": authority_gate.OIDC_ISSUER,
            "jwks_uri": authority_gate.OIDC_JWKS_URI,
            "audience": "https://github.com/example",
            "max_token_age_seconds": 1800,
        },
        "revocations": {
            "repositories": [],
            "operators": [],
            "operator_ids": [],
            "workflow_shas": [],
        },
        "inventory": {
            "schema": "release-inventory.v1",
            "repositories": [
                {
                    "repository": repository,
                    "owner": "maintainers",
                    "disposition": "releasing",
                    "profile": fixture.bundle["profile"],
                    "version_source": copy.deepcopy(fixture.release["version_source"]),
                    "targets": copy.deepcopy(fixture.release["targets"]),
                    "outputs": outputs,
                    "required_checks": [
                        {"name": "ci", "issuer": "github-actions", "category": "ci"}
                    ],
                    "trusted_issuers": ["github-actions"],
                    "required_images": [],
                    "repository_dependencies": [],
                    "mirror": {"required": False, "mode": "none"},
                }
            ],
        },
        "repositories": {
            repository: {
                "repository_id": 1,
                "default_branch": "master",
                "visibility": "public",
                "runner_environment": "self-hosted",
                "signing": {"allow_exception": True},
                "publisher": {
                    "id": 777,
                    "login": "release-bot",
                    "environment": "release",
                    "runner": "boxd-deploy",
                    "runner_environment": "self-hosted",
                    "caller": {
                        "repository": repository,
                        "path": ".github/workflows/release.yml",
                        "blob_sha": fake_commit("caller-workflow"),
                    },
                    "callee": {
                        "repository": "we-the-rebel-alliance/.github",
                        "repository_id": 99,
                        "path": ".github/workflows/reusable-release.yml",
                        "sha": fake_commit("callee-workflow"),
                        "blob_sha": fake_commit("callee-blob"),
                    },
                },
                "run_actor": {"id": 77, "login": "merger"},
                "build": {
                    "repository": "we-the-rebel-alliance/.github",
                    "repository_id": 99,
                    "path": ".github/workflows/release-build.yml",
                    "commit": fake_commit("build-workflow"),
                    "blob_sha": fake_commit("build-blob"),
                },
                "required_checks": [
                    {
                        "name": "ci",
                        "app_id": 15368,
                        "app_slug": "github-actions",
                        "workflow_path": ".github/workflows/ci.yml",
                        "workflow_blob_sha": fake_commit("ci-workflow"),
                        "event": "push",
                        "branch": "master",
                        "reusable": False,
                    },
                    {
                        "name": "release / publish",
                        "app_id": 15368,
                        "app_slug": "github-actions",
                        "workflow_path": ".github/workflows/release.yml",
                        "workflow_blob_sha": fake_commit("caller-workflow"),
                        "event": "push",
                        "tag": True,
                        "reusable": True,
                    },
                ],
                "operators": [
                    {
                        "login": "synthetic-operator",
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


def make_release_approval(request, *, approval_id: str = "approval-0", authority: FakeAuthority | None = None) -> dict:
    helper_authority = authority or FakeAuthority()
    return helper_authority._approval_document(
        request,
        approval_id=approval_id,
        resume=False,
        original=None,
        tag_object_sha=None,
        context={"prerequisites": {"dependencies": [], "receipts": []}},
    )


def mutation_requests(log: list[dict]) -> list[dict]:
    return [item for item in log if item["method"] in ("POST", "PATCH", "PUT", "DELETE")]


def stored_receipt(store, repository: str, tag: str) -> dict:
    ledger = store.find(repository)
    if ledger is None:
        raise promote.ReceiptError(f"no durable ledger exists for repository {repository!r}")
    return ledger.verified_receipt(tag)


def requests_for(log: list[dict], method: str, suffix: str = "", contains: str = "") -> list[dict]:
    found = []
    for item in log:
        if item["method"] != method:
            continue
        if suffix and not item["path"].endswith(suffix):
            continue
        if contains and contains not in item["path"]:
            continue
        found.append(item)
    return found


class BundleFixtureTests(unittest.TestCase):
    def test_fixture_is_valid_for_shared_validators(self):
        signed = make_fixture(signed=True)
        self.assertEqual(protocol.validate_bundle(signed.bundle, as_of=AS_OF)["tag"], "beta-v0.0.0")
        unsigned = make_fixture(signed=False)
        self.assertEqual(protocol.validate_bundle(unsigned.bundle, as_of=AS_OF)["signing"]["disposition"], "exception")
        protocol.validate_release_against_bundle(unsigned.release, unsigned.bundle, as_of=AS_OF)

    def test_verify_bundle_files_accepts_valid_signed_and_exception_bundles(self):
        signed = make_fixture()
        promote.verify_bundle_files(signed.bundle, signed.files, signature_verifier=signature_ok, as_of=AS_OF)
        unsigned = make_fixture(signed=False)
        promote.verify_bundle_files(unsigned.bundle, unsigned.files, signature_verifier=None, as_of=AS_OF)

    def test_verify_bundle_files_rejects_tampered_bytes_missing_sums_and_bad_signature(self):
        signed = make_fixture()
        tampered = dict(signed.files)
        tampered["conformance.json"] = tampered["conformance.json"] + b"x"
        with self.assertRaises(promote.BundleIntegrityError):
            promote.verify_bundle_files(signed.bundle, tampered, signature_verifier=signature_ok, as_of=AS_OF)
        missing = dict(signed.files)
        del missing["conformance.json"]
        with self.assertRaises(promote.BundleIntegrityError):
            promote.verify_bundle_files(signed.bundle, missing, signature_verifier=signature_ok, as_of=AS_OF)
        with self.assertRaises(promote.BundleIntegrityError):
            promote.verify_bundle_files(
                signed.bundle,
                signed.files,
                signature_verifier=lambda sums, sig, bundle: False,
                as_of=AS_OF,
            )
        with self.assertRaises(promote.SignatureVerifierUnavailable):
            promote.verify_bundle_files(signed.bundle, signed.files, signature_verifier=None, as_of=AS_OF)
        expired = make_fixture(
            signed=False,
            exception_expires="2026-01-01",
            validation_as_of="2025-12-22",
        )
        with self.assertRaises(promote.ValidationError):
            promote.verify_bundle_files(expired.bundle, expired.files, signature_verifier=None, as_of=AS_OF)

    def test_sha256sums_rejects_unsafe_and_duplicate_names(self):
        with self.assertRaises(promote.BundleIntegrityError):
            promote.parse_sha256sums(("0" * 64 + "  ../release.json\n").encode("ascii"))
        line = f"{'0' * 64}  release.json\n"
        with self.assertRaises(promote.BundleIntegrityError):
            promote.parse_sha256sums((line + line).encode("ascii"))


class BasicPromotionTests(unittest.TestCase):
    def test_signed_promotion_uses_one_draft_one_publish_and_verifies_twice(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            result = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            snapshot = ledger.read()
            self.assertEqual(result.action, "resumed")
            self.assertEqual(snapshot.ledger["entries"][0]["state"], "verified")
            self.assertEqual(snapshot.ledger["schema"], "release-ledger.v1")
            entry = snapshot.ledger["entries"][0]
            self.assertEqual(entry["tag"], "beta-v0.0.0")
            self.assertEqual(entry["state"], "verified")
            self.assertEqual(entry["release_id"], result.release_id)
            self.assertEqual(result.state, "verified")
            self.assertEqual([call["phase"] for call in authority.calls], ["tag", "stage", "publish"])
            self.assertEqual(result.tag_object, transport.refs["beta-v0.0.0"]["sha"])
            self.assertIsNone(transport.latest_tag)
            protocol.validate_ledger(snapshot.ledger)
            protocol.validate_verified_receipt(result.receipt, fixture.bundle, as_of=AS_OF)
            self.assertEqual(ledger.verified_receipt("beta-v0.0.0"), result.receipt)
            self.assertIsNotNone(ledger.latest_staged_receipt("beta-v0.0.0"))
            releases = list(transport.releases.values())
            self.assertEqual(len(releases), 1)
            release = releases[0]
            self.assertFalse(release["draft"])
            self.assertTrue(release["prerelease"])
            self.assertTrue(release["immutable"])
            self.assertEqual(release["body"], promote.render_release_notes(fixture.release["notes"]))
            self.assertNotIn("make_latest", release)
            self.assertNotIn("latest", release)
            self.assertEqual(release["author"]["id"], 777)
            uploaded = transport.assets[release["id"]]
            self.assertEqual(set(asset["name"] for asset in uploaded.values()), set(fixture.files))
            for asset in uploaded.values():
                self.assertEqual(transport.asset_bytes[asset["id"]], fixture.files[asset["name"]])
            written_methods = [
                item["method"]
                for item in transport.log
                if item["method"] in ("POST", "PATCH", "PUT", "DELETE")
            ]
            self.assertNotIn("DELETE", written_methods)
            update_requests = [
                item
                for item in transport.log
                if item["method"] == "PATCH" and item["path"].endswith(f"/releases/{release['id']}")
            ]
            self.assertEqual(len(update_requests), 1)
            payload = json.loads(update_requests[0]["body"].decode("utf-8"))
            self.assertEqual(payload, {"draft": False, "prerelease": True, "make_latest": "false"})
            # Draft downloads happened before publish and live downloads happened after it.
            update_index = transport.log.index(update_requests[0])
            before_downloads = [
                item
                for item in transport.log[:update_index]
                if item["method"] == "GET" and "/releases/assets/" in item["path"]
            ]
            after_downloads = [
                item
                for item in transport.log[update_index:]
                if item["method"] == "GET" and "/releases/assets/" in item["path"]
            ]
            self.assertEqual(len(before_downloads), 2 * len(fixture.files))
            self.assertEqual(len(after_downloads), len(fixture.files))
            self.assertTrue(any(item["path"].endswith("/releases/latest") for item in transport.log))
            for item in transport.log:
                self.assertEqual(item["headers"].get("Authorization"), "Bearer synthetic-token")

    def test_unsigned_exception_promotion_passes_with_shared_exception_validation(self):
        fixture = make_fixture(signed=False)
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            result = make_promoter(store, transport, authority, signature_verifier=None).promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(result.receipt["state"], "verified")
            self.assertNotIn("SHA256SUMS.minisig", fixture.files)

    def test_tampered_local_bundle_makes_no_http_request(self):
        fixture = make_fixture()
        files = dict(fixture.files)
        files["conformance.json"] = files["conformance.json"] + b"tampered"
        request = promote.PromotionRequest.from_bundle(fixture.bundle, files, repository_id=1, as_of=AS_OF)
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.BundleIntegrityError):
                make_promoter(store, transport, authority).promote(request)
            self.assertEqual(transport.log, [])
            self.assertEqual(authority.calls, [])
            self.assertEqual(store.open("example/plugin", 1).read().ledger["entries"], [])

    def test_missing_authority_verifier_fails_closed(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, promote.FailClosedAuthority())
            with self.assertRaisesRegex(promote.AuthorityError, "#32"):
                promoter.promote(fixture.request())
            self.assertEqual(transport.refs, {})
            self.assertEqual(transport.releases, {})
            self.assertEqual(store.open("example/plugin", 1).read().ledger["entries"], [])
            self.assertFalse(
                any(item["method"] in ("POST", "PATCH", "PUT", "DELETE") for item in transport.log)
            )

    def test_expired_exception_fails_before_any_remote_call(self):
        fixture = make_fixture(
            signed=False,
            exception_expires="2026-01-01",
            validation_as_of="2025-12-22",
        )
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.ValidationError):
                make_promoter(store, transport, authority, signature_verifier=None).promote(fixture.request())
            self.assertEqual(transport.log, [])
            self.assertEqual(authority.calls, [])


class LedgerStoreTests(unittest.TestCase):
    def test_empty_ledger_identity_lock_and_shared_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            ledger = store.open("example/plugin", 42)
            snapshot = ledger.read()
            self.assertEqual(snapshot.revision, 0)
            self.assertEqual(snapshot.ledger, promote.empty_ledger("example/plugin"))
            protocol.validate_ledger(snapshot.ledger)
            self.assertTrue(ledger.lock_path.is_file())
            with ledger.lock():
                with ledger.lock():
                    self.assertEqual(ledger.read().revision, 0)
            reopened = store.open("example/plugin", 42)
            self.assertEqual(reopened.read().ledger["repository"], "example/plugin")
            with self.assertRaises(promote.IdentityError):
                store.open("example/other", 42)
            with self.assertRaises(promote.ValidationError):
                store.open("example/plugin", 0)
            with self.assertRaises(promote.ValidationError):
                store.open("example/plugin", True)
            with self.assertRaises(promote.ValidationError):
                store.open("../escape", 43)

    def test_compare_and_set_and_shared_transition_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = make_fixture()
            request = fixture.request()
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            ledger = store.open("example/plugin", 1)
            tag_object = fake_commit("tag-object")
            commit = request.commit
            approval_payload = make_release_approval(request, approval_id="approval-0")
            approval_digest = authority_gate.approval_digest(approval_payload)
            authorization = make_tag_authorization(approval_payload, tag_object)
            first = ledger.append(
                0,
                "tag_intent",
                details={
                    "tag": "beta-v0.0.0",
                    "bundle_digest": request.bundle["bundle_digest"],
                    "original_approval": approval_payload,
                    "original_approval_digest": approval_digest,
                },
            )
            self.assertEqual(first.revision, 1)
            with self.assertRaises(promote.LedgerConflict):
                ledger.append(0, "stale", details={})
            with self.assertRaises(promote.LedgerConflict):
                ledger.update(0, "stale", lambda candidate: None)
            candidate = copy.deepcopy(first.ledger)
            candidate["entries"].append(
                promote._new_ledger_entry(
                    patch=0,
                    tag="beta-v0.0.0",
                    version="0.0.0-beta",
                    commit=commit,
                    tag_object=tag_object,
                    bundle_digest=request.bundle["bundle_digest"],
                    approval_digest=approval_digest,
                )
            )
            second = ledger.append(
                1,
                "tag_created",
                candidate,
                details={
                    "tag": "beta-v0.0.0",
                    "original_approval": approval_payload,
                    "original_approval_digest": approval_digest,
                    "tag_authorization": authorization,
                    "tagger": {"name": "Alice Example", "email": "alice@example.invalid"},
                },
            )
            protocol.validate_ledger(second.ledger)
            protocol.validate_ledger_transition(first.ledger, second.ledger)
            # Immutable entry fields and illegal transitions are refused by the shared validator.
            modified = copy.deepcopy(second.ledger)
            modified["entries"][0]["commit"] = fake_commit("other")
            with self.assertRaises(promote.ValidationError):
                ledger.append(2, "illegal", modified, details={})
            skipped = copy.deepcopy(second.ledger)
            skipped["entries"][0]["state"] = "verified"
            skipped["entries"][0]["release_id"] = 99
            with self.assertRaises(promote.ValidationError):
                ledger.append(2, "illegal", skipped, details={})
            # Informational same-ledger events remain valid.
            third = ledger.append(2, "error", details={"phase": "synthetic", "reason": "example"})
            self.assertEqual(third.ledger, second.ledger)
            history = ledger.history()
            self.assertEqual([record["event"] for record in history], ["tag_intent", "tag_created", "error"])
            self.assertEqual(history[0]["sequence"], 1)
            self.assertEqual(history[2]["previous"], second.head)

    def test_append_only_chain_detects_tampering_and_missing_transitions(self):
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            ledger = store.open("example/plugin", 1)
            ledger.append(0, "first", details={"tag": "beta-v0.0.0"})
            ledger.append(1, "second", details={"tag": "beta-v0.0.0"})
            path = ledger.transitions_dir / "00000000000000000001.json"
            original = path.read_bytes()
            path.chmod(0o600)
            path.write_bytes(original.replace(b'"first"', b'"other"', 1))
            with self.assertRaises(promote.LedgerCorrupt):
                ledger.read()
            path.write_bytes(b"not json\n")
            with self.assertRaises(promote.LedgerCorrupt):
                ledger.read()
            path.write_bytes(original)
            (ledger.transitions_dir / "00000000000000000002.json").unlink()
            with self.assertRaises(promote.LedgerCorrupt):
                ledger.read()

    def test_concurrent_cas_append_yields_one_winner_and_append_only_history(self):
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            ledger = store.open("example/plugin", 1)
            barrier = threading.Barrier(3)
            results: list[object] = []

            def worker(index: int) -> None:
                barrier.wait()
                try:
                    results.append(ledger.append(0, "race", details={"index": index}))
                except Exception as error:  # noqa: BLE001 - assert on the typed conflict below
                    results.append(error)

            threads = [threading.Thread(target=worker, args=(index,)) for index in range(2)]
            for thread in threads:
                thread.start()
            barrier.wait()
            for thread in threads:
                thread.join()
            successes = [item for item in results if isinstance(item, promote.LedgerSnapshot)]
            conflicts = [item for item in results if isinstance(item, promote.LedgerConflict)]
            self.assertEqual(len(successes), 1)
            self.assertEqual(len(conflicts), 1)
            self.assertEqual(ledger.read().revision, 1)
            self.assertEqual(len(ledger.history()), 1)

    def test_cross_process_compare_and_set_uses_the_durable_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            store.open("example/plugin", 1)
            scripts_path = str(Path(__file__).resolve().parent)
            code = (
                "import sys\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import release_promote as p\n"
                "store = p.PromotionStore(sys.argv[2], clock=lambda: '2026-12-22T12:00:00Z')\n"
                "ledger = store.open('example/plugin', 1)\n"
                "try:\n"
                "    ledger.append(0, 'process', details={'pid': sys.argv[3]})\n"
                "except p.LedgerConflict:\n"
                "    raise SystemExit(3)\n"
            )
            processes = [
                subprocess.Popen(
                    [sys.executable, "-c", code, scripts_path, directory, str(index)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for index in range(2)
            ]
            codes = [process.wait(timeout=20) for process in processes]
            for process in processes:
                process.stdout.close()
                process.stderr.close()
            self.assertEqual(sorted(codes), [0, 3])
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().revision, 1)
            self.assertEqual(len(ledger.history()), 1)


class RecoveryTests(unittest.TestCase):
    def test_lost_tag_ref_response_recovers_one_spent_tag_without_duplicate(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        calls = {"refs": 0}

        def hook(stage, info, *rest):
            if stage == "after" and info["method"] == "POST" and info["path"].endswith("/git/refs"):
                calls["refs"] += 1
                if calls["refs"] == 1:
                    raise promote.TransportError("synthetic lost tag ref response")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            result = make_promoter(store, transport, authority).promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            snapshot = ledger.read()
            self.assertEqual(result.state, "verified")
            self.assertEqual(len(snapshot.ledger["entries"]), 1)
            self.assertEqual(snapshot.ledger["entries"][0]["patch"], 0)
            self.assertEqual(len(transport.refs), 1)
            self.assertEqual(len(requests_for(transport.log, "POST", "/git/refs")), 1)
            created = [
                record
                for record in ledger.history()
                if record["event"] == "tag_created"
            ]
            self.assertEqual(len(created), 1)
            self.assertTrue(created[0]["details"]["recovered"])

    def test_lost_tag_creation_without_remote_ref_consumes_no_number_and_retries_patch_zero(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted tag ref request")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            snapshot = ledger.read()
            self.assertEqual(snapshot.ledger["entries"], [])
            self.assertEqual(transport.refs, {})
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            final = ledger.read()
            self.assertEqual(len(final.ledger["entries"]), 1)
            self.assertEqual(final.ledger["entries"][0]["patch"], 0)
            self.assertEqual(len(transport.refs), 1)
            protocol.validate_ledger(final.ledger)

    def test_lost_tag_object_response_leaves_no_number_spent_and_retry_creates_patch_zero(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"drop": True}

        def hook(stage, info, *rest):
            if (
                state["drop"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/git/tags")
            ):
                state["drop"] = False
                raise promote.TransportError("synthetic lost tag object response")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs, {})
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(result.patch, 0)
            self.assertEqual(ledger.read().ledger["entries"][0]["patch"], 0)
            self.assertEqual(set(transport.refs), {"beta-v0.0.0"})

    def test_lost_draft_create_response_fails_closed_without_recorded_release_id(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"drop": True}

        def hook(stage, info, *rest):
            if (
                state["drop"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/repos/example/plugin/releases")
            ):
                state["drop"] = False
                raise promote.TransportError("synthetic lost draft response")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.QuarantineError):
                make_promoter(store, transport, authority).promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(len(requests_for(transport.log, "POST", "/releases")), 1)
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertEqual(requests_for(transport.log, "POST", contains="/assets"), [])
            self.assertNotIn("draft_created", [record["event"] for record in ledger.history()])
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def test_lost_asset_upload_response_reconciles_without_duplicate_or_overwrite(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"uploads": 0, "dropped": False, "armed": True}

        def hook(stage, info, *rest):
            if info["method"] == "POST" and info["path"].endswith("/assets"):
                if stage == "before":
                    state["uploads"] += 1
                    if state["armed"] and state["uploads"] == 3:
                        state["armed"] = False
                        raise promote.TransportError("synthetic interrupted upload before mutation")
                if stage == "after" and state["uploads"] == 1 and not state["dropped"]:
                    state["dropped"] = True
                    raise promote.TransportError("synthetic lost upload response")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            self.assertEqual(len(transport.releases), 1)
            release_id = next(iter(transport.releases))
            self.assertEqual(len(transport.assets[release_id]), 2)
            state["uploads"] = 0
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            uploads = requests_for(transport.log, "POST", contains="/assets")
            self.assertEqual(len(transport.assets[result.release_id]), len(fixture.files))
            # The lost response is logged once and every remaining file is uploaded exactly once.
            self.assertEqual(len(uploads), len(fixture.files))
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))
            self.assertEqual(len(transport.releases), 1)

    def test_partial_upload_resume_adds_missing_assets_only(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail_second": True, "uploads": 0}

        def hook(stage, info, *rest):
            if info["method"] == "POST" and info["path"].endswith("/assets"):
                if stage == "before":
                    state["uploads"] += 1
                    if state["fail_second"] and state["uploads"] == 2:
                        state["fail_second"] = False
                        raise promote.TransportError("synthetic partial upload interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            release_id = next(iter(transport.releases))
            first_assets = copy.deepcopy(transport.assets[release_id])
            self.assertEqual(len(first_assets), 1)
            existing_id = next(iter(first_assets))
            state["uploads"] = 0
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(result.release_id, release_id)
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(len(transport.assets[release_id]), len(fixture.files))
            self.assertIn(existing_id, transport.assets[release_id])
            successful_uploads = requests_for(transport.log, "POST", contains="/assets")
            self.assertEqual(len(successful_uploads), len(fixture.files))
            uploaded_names = [item["query"]["name"][0] for item in successful_uploads]
            self.assertEqual(len(uploaded_names), len(set(uploaded_names)))
            names = [asset["name"] for asset in transport.assets[release_id].values()]
            self.assertEqual(len(names), len(set(names)))
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))

    def test_lost_publish_response_is_verified_and_receipted_without_second_publish(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"drop": True}

        def hook(stage, info, *rest):
            if (
                state["drop"]
                and stage == "after"
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["drop"] = False
                raise promote.TransportError("synthetic lost publish response")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            result = make_promoter(store, transport, authority).promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(result.state, "verified")
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)
            published = [record for record in ledger.history() if record["event"] == "published"]
            self.assertEqual(len(published), 1)
            self.assertTrue(published[0]["details"]["recovered"])
            protocol.validate_verified_receipt(result.receipt, fixture.bundle, as_of=AS_OF)

    def test_publish_interrupted_before_mutation_keeps_staged_and_retry_publishes_once(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if state["fail"] and stage == "before" and info["method"] == "PATCH" and "/releases/" in info["path"]:
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted publish before mutation")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            self.assertEqual(len(transport.releases), 1)
            release_id = next(iter(transport.releases))
            self.assertTrue(transport.releases[release_id]["draft"])
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(result.release_id, release_id)
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)
            self.assertEqual(len(requests_for(transport.log, "POST", "/releases")), 1)

    def test_crash_after_publish_mutation_before_ledger_transition_is_verified_without_patch(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "after"
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["fail"] = False
                raise RuntimeError("synthetic process crash after publish")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(RuntimeError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            release_id = next(iter(transport.releases))
            self.assertFalse(transport.releases[release_id]["draft"])
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(result.release_id, release_id)
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)

    def test_retry_after_verified_returns_existing_receipt_without_any_mutation(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            revision = ledger.read().revision
            before = len(transport.log)
            second = promoter.promote(fixture.request())
            self.assertEqual(second.receipt, first.receipt)
            self.assertEqual(second.action, "verified-existing")
            self.assertEqual(second.revision, revision)
            self.assertEqual(ledger.read().revision, revision)
            self.assertEqual(mutation_requests(transport.log[before:]), [])
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(len(transport.refs), 1)


class MismatchAndQuarantineTests(unittest.TestCase):
    def test_changed_draft_asset_bytes_are_quarantined_without_overwrite_or_delete(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail_second": True, "uploads": 0}

        def hook(stage, info, *rest):
            if info["method"] == "POST" and info["path"].endswith("/assets") and stage == "before":
                state["uploads"] += 1
                if state["fail_second"] and state["uploads"] == 2:
                    state["fail_second"] = False
                    raise promote.TransportError("synthetic partial upload interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            release_id = next(iter(transport.releases))
            asset_id = next(iter(transport.assets[release_id]))
            original = transport.asset_bytes[asset_id]
            transport.asset_bytes[asset_id] = b"Z" * len(original)
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(entry["release_id"], release_id)
            self.assertIn(asset_id, transport.assets[release_id])
            self.assertEqual(transport.asset_bytes[asset_id], b"Z" * len(original))
            self.assertTrue(transport.releases[release_id]["draft"])
            self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), 1)
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())

    def test_extra_draft_asset_is_quarantined_and_preserved(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail_second": True, "uploads": 0}

        def hook(stage, info, *rest):
            if info["method"] == "POST" and info["path"].endswith("/assets") and stage == "before":
                state["uploads"] += 1
                if state["fail_second"] and state["uploads"] == 2:
                    state["fail_second"] = False
                    raise promote.TransportError("synthetic partial upload interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            release_id = next(iter(transport.releases))
            transport.assets[release_id][9999] = {
                "id": 9999,
                "name": "foreign.bin",
                "size": 3,
                "content_type": "application/octet-stream",
                "state": "uploaded",
                "uploader": copy.deepcopy(transport.publisher),
            }
            transport.asset_bytes[9999] = b"abc"
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            self.assertIn(9999, transport.assets[release_id])
            self.assertEqual(transport.asset_bytes[9999], b"abc")
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))

    def test_foreign_draft_is_refused_and_never_deleted_overwritten_or_published(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        foreign = {
            "id": 500,
            "tag_name": "beta-v0.0.0",
            "target_commitish": fixture.bundle["commit"],
            "name": "beta-v0.0.0",
            "body": "foreign notes",
            "draft": True,
            "prerelease": True,
            "make_latest": "false",
        }
        transport.next_release_id = 500
        transport.releases[500] = copy.deepcopy(foreign)
        transport.assets[500] = {}
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.QuarantineError):
                make_promoter(store, transport, authority).promote(fixture.request())
            self.assertEqual(transport.releases[500]["body"], "foreign notes")
            self.assertTrue(transport.releases[500]["draft"])
            self.assertEqual(transport.assets[500], {})
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertEqual(requests_for(transport.log, "POST", "/releases"), [])
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))
            ledger = store.open("example/plugin", 1)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(entry["release_id"], 500)

    def test_mutation_between_draft_verification_and_publish_blocks_publication(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"downloads": 0, "mutated": False}
        original_asset: dict[str, object] = {}

        def hook(stage, info, *rest):
            if stage == "after" and info["method"] == "GET" and "/releases/assets/" in info["path"]:
                state["downloads"] += 1
                if state["downloads"] == len(fixture.files) and not state["mutated"]:
                    state["mutated"] = True
                    release_id = next(iter(transport.releases))
                    asset_id = next(iter(transport.assets[release_id]))
                    original_asset["id"] = asset_id
                    original_asset["bytes"] = transport.asset_bytes[asset_id]
                    transport.asset_bytes[asset_id] = b"Q" * len(original_asset["bytes"])

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.QuarantineError):
                make_promoter(store, transport, authority).promote(fixture.request())
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            release_id = next(iter(transport.releases))
            self.assertTrue(transport.releases[release_id]["draft"])
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            self.assertEqual(
                transport.asset_bytes[original_asset["id"]],
                b"Q" * len(original_asset["bytes"]),
            )
            self.assertEqual(requests_for(transport.log, "PATCH"), [])

    def test_post_publish_bad_download_quarantines_no_receipt_and_preserves_release(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"published": False}

        def hook(stage, info, *rest):
            if (
                not state["published"]
                and stage == "after"
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["published"] = True
                release_id = next(iter(transport.releases))
                asset_id = next(iter(transport.assets[release_id]))
                original = transport.asset_bytes[asset_id]
                transport.corrupt_downloads[asset_id] = b"B" * len(original)

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.QuarantineError):
                make_promoter(store, transport, authority).promote(fixture.request())
            release_id = next(iter(transport.releases))
            self.assertFalse(transport.releases[release_id]["draft"])
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))
            ledger = store.open("example/plugin", 1)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(entry["release_id"], release_id)
            self.assertIsNone(ledger.latest_receipt("beta-v0.0.0"))
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def test_post_publish_wrong_latest_notes_or_flags_are_quarantined(self):
        for mutation in ("latest", "prerelease", "notes", "extra_asset"):
            with self.subTest(mutation=mutation):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                state = {"done": False}

                def hook(stage, info, *rest, transport=transport, state=state, mutation=mutation):
                    if (
                        not state["done"]
                        and stage == "after"
                        and info["method"] == "PATCH"
                        and "/releases/" in info["path"]
                    ):
                        state["done"] = True
                        release_id = next(iter(transport.releases))
                        if mutation == "latest":
                            transport.latest_tag = "beta-v0.0.0"
                        elif mutation == "prerelease":
                            transport.releases[release_id]["prerelease"] = False
                        elif mutation == "notes":
                            transport.releases[release_id]["body"] = "unapproved notes"
                        else:
                            transport.assets[release_id][8888] = {
                                "id": 8888,
                                "name": "extra.bin",
                                "size": 1,
                                "content_type": "application/octet-stream",
                                "state": "uploaded",
                                "uploader": copy.deepcopy(transport.publisher),
                            }
                            transport.asset_bytes[8888] = b"x"

                transport.hook = hook
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    with self.assertRaises(promote.QuarantineError):
                        make_promoter(store, transport, authority).promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "quarantined")
                    self.assertIsNone(ledger.latest_receipt("beta-v0.0.0"))
                    self.assertEqual(len(transport.releases), 1)


class SpentPatchAndNextPatchTests(unittest.TestCase):
    def test_changed_candidate_after_tag_abandons_patch_and_next_patch_publishes(self):
        fixture0 = make_fixture(notes_feature="First candidate.")
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True, "uploads": 0}

        def hook(stage, info, *rest):
            if info["method"] == "POST" and info["path"].endswith("/assets") and stage == "before":
                state["uploads"] += 1
                if state["fail"] and state["uploads"] == 2:
                    state["fail"] = False
                    raise promote.TransportError("synthetic partial upload interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture0.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "tagged")
            changed = make_fixture(notes_feature="Changed after tag.")
            with self.assertRaises(promote.TagSpentError):
                promoter.promote(changed.request())
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "abandoned")
            self.assertIsNone(ledger.read().ledger["entries"][0]["release_id"])
            next_fixture = make_fixture(
                tag="beta-v0.0.1",
                version="0.0.1-beta",
                commit=fake_commit("commit:patch1"),
                notes_feature="Next approved patch.",
            )
            result = promoter.promote(next_fixture.request())
            snapshot = ledger.read()
            self.assertEqual(result.state, "verified")
            self.assertEqual(result.action, "resumed")
            self.assertEqual([entry["patch"] for entry in snapshot.ledger["entries"]], [0, 1])
            self.assertEqual([entry["state"] for entry in snapshot.ledger["entries"]], ["abandoned", "verified"])
            self.assertEqual(snapshot.ledger["entries"][0]["tag"], "beta-v0.0.0")
            protocol.validate_ledger(snapshot.ledger)
            protocol.validate_verified_receipt(result.receipt, next_fixture.bundle, as_of=AS_OF)
            self.assertEqual(set(transport.refs), {"beta-v0.0.0", "beta-v0.0.1"})

    def test_unresolved_created_tag_blocks_new_patch_until_resumed(self):
        fixture0 = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/repos/example/plugin/releases")
            ):
                state["fail"] = False
                raise promote.GitHubApiError(403, "synthetic permission refusal")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.PromotionError):
                promoter.promote(fixture0.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "tagged")
            self.assertEqual(set(transport.refs), {"beta-v0.0.0"})
            fixture1 = make_fixture(
                tag="beta-v0.0.1",
                version="0.0.1-beta",
                commit=fake_commit("commit:patch1"),
            )
            with self.assertRaises(promote.ReconciliationError):
                promoter.promote(fixture1.request())
            self.assertNotIn("beta-v0.0.1", transport.refs)
            result = promoter.promote(fixture0.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")

    def test_published_fault_requires_new_patch_and_never_reuses_patch(self):
        fixture0 = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"bad": True}

        def hook(stage, info, *rest):
            if (
                state["bad"]
                and stage == "after"
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["bad"] = False
                release_id = next(iter(transport.releases))
                asset_id = next(iter(transport.assets[release_id]))
                original = transport.asset_bytes[asset_id]
                transport.corrupt_downloads[asset_id] = b"X" * len(original)

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture0.request())
            ledger = store.open("example/plugin", 1)
            entry0 = ledger.read().ledger["entries"][0]
            self.assertEqual(entry0["state"], "quarantined")
            quarantined_release = entry0["release_id"]
            revision = ledger.read().revision
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture0.request())
            self.assertEqual(ledger.read().revision, revision)
            self.assertEqual(len(requests_for(transport.log, "POST", "/releases")), 1)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)
            fixture1 = make_fixture(
                tag="beta-v0.0.1",
                version="0.0.1-beta",
                commit=fake_commit("commit:patch1"),
                notes_feature="Repairs the published fault.",
            )
            # Clear the corrupted download so the new patch can verify cleanly.
            transport.corrupt_downloads.clear()
            result = promoter.promote(fixture1.request())
            self.assertEqual(result.state, "verified")
            snapshot = ledger.read()
            self.assertEqual([entry["state"] for entry in snapshot.ledger["entries"]], ["quarantined", "verified"])
            self.assertEqual(snapshot.ledger["entries"][0]["release_id"], quarantined_release)
            self.assertTrue(any(rel["id"] == quarantined_release for rel in transport.releases.values()))
            protocol.validate_ledger(snapshot.ledger)


class PrerequisiteAndRollbackTests(unittest.TestCase):
    def test_missing_or_retracted_dependency_receipt_blocks_before_tag_without_consuming_number(self):
        dependency_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(dependency_fixture)
        valid_receipt = make_receipt(dependency_fixture)
        protocol.validate_verified_receipt(valid_receipt, dependency_fixture.bundle, as_of=AS_OF)
        retracted = copy.deepcopy(valid_receipt)
        retracted["state"] = "retracted"
        protocol.validate_receipt(retracted, dependency_fixture.bundle, as_of=AS_OF)
        fixture = make_fixture()
        authority = FakeAuthority()
        prerequisites = StaticPrerequisites([dependency], [])
        transport = FakeGitHubTransport()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, prerequisites=prerequisites)
            with self.assertRaises(promote.PrerequisiteError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs, {})
            self.assertEqual(transport.releases, {})
            self.assertEqual(authority.calls, [])
            prerequisites.receipts = [retracted]
            with self.assertRaises(promote.PrerequisiteError):
                promoter.promote(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertNotIn("beta-v0.0.0", transport.refs)
            changed_asset = copy.deepcopy(valid_receipt)
            changed_asset["assets"][0]["sha256"] = "0" * 64
            prerequisites.receipts = [changed_asset]
            with self.assertRaises(promote.PrerequisiteError):
                promoter.promote(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertNotIn("beta-v0.0.0", transport.refs)
            prerequisites.receipts = [valid_receipt]
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(ledger.read().ledger["entries"][0]["patch"], 0)

    def test_changed_dependency_after_tag_abandons_before_publish_and_next_patch_requires_new_approval(self):
        dependency_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(dependency_fixture)
        valid_receipt = make_receipt(dependency_fixture)
        fixture = make_fixture()
        authority1 = FakeAuthority()
        transport = FakeGitHubTransport()
        calls = {"count": 0}
        changed = copy.deepcopy(valid_receipt)
        changed["commit"] = fake_commit("changed-upstream-commit")

        class ChangingPrerequisites:
            def load(self, request):
                calls["count"] += 1
                receipts = [valid_receipt] if calls["count"] < 3 else [changed]
                return promote.PrerequisiteDocuments((dependency,), tuple(receipts))

        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(
                store,
                transport,
                authority1,
                prerequisites=ChangingPrerequisites(),
            )
            with self.assertRaises(promote.PrerequisiteError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "abandoned")
            release_id = next(iter(transport.releases))
            self.assertTrue(transport.releases[release_id]["draft"])
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertEqual(set(transport.refs), {"beta-v0.0.0"})
            fixture1 = make_fixture(
                tag="beta-v0.0.1",
                version="0.0.1-beta",
                commit=fake_commit("commit:patch1"),
                notes_feature="New approved patch after dependency change.",
            )
            authority2 = FakeAuthority()
            static = StaticPrerequisites([dependency], [valid_receipt])
            result = make_promoter(store, transport, authority2, prerequisites=static).promote(fixture1.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(
                [entry["state"] for entry in ledger.read().ledger["entries"]],
                ["abandoned", "verified"],
            )
            self.assertEqual([call["phase"] for call in authority2.calls], ["tag", "stage", "publish"])

    def test_upstream_quarantine_stops_dependants_and_keeps_prior_dependant_release_intact(self):
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(upstream_fixture)
        upstream_transport = FakeGitHubTransport("example/upstream")
        dependant_transport = FakeGitHubTransport("example/plugin")
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
        )
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            upstream_promoter = make_promoter(store, upstream_transport, FakeAuthority())
            upstream_result = upstream_promoter.promote(upstream_fixture.request(repository_id=2))
            upstream_client = promote.GitHubClient(upstream_transport, token="synthetic-token")
            provider = promote.StorePrerequisiteProvider(store, [dependency], client=upstream_client)
            dependant_promoter = make_promoter(
                store,
                dependant_transport,
                FakeAuthority(),
                prerequisites=provider,
            )
            first = dependant_promoter.promote(fixture0.request(repository_id=1))
            self.assertEqual(first.state, "verified")
            self.assertEqual(stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"], "verified")
            # A bad live download on a later upstream verification quarantines the upstream tag.
            release_id = next(iter(upstream_transport.releases))
            asset_id = next(iter(upstream_transport.assets[release_id]))
            original = upstream_transport.asset_bytes[asset_id]
            upstream_transport.corrupt_downloads[asset_id] = b"Y" * len(original)
            with self.assertRaises(promote.QuarantineError):
                upstream_promoter.promote(upstream_fixture.request(repository_id=2))
            upstream_ledger = store.open("example/upstream", 2)
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "quarantined")
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/upstream", "beta-v0.0.0")
            # A new dependant patch is stopped before allocating a tag, and the prior dependant release remains valid.
            dependant_entries = copy.deepcopy(store.open("example/plugin", 1).read().ledger["entries"])
            with self.assertRaises(promote.PrerequisiteError):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(store.open("example/plugin", 1).read().ledger["entries"], dependant_entries)
            self.assertNotIn("beta-v0.0.1", dependant_transport.refs)
            previous_receipt = stored_receipt(store, "example/plugin", "beta-v0.0.0")
            self.assertEqual(previous_receipt, first.receipt)
            # The earlier upstream receipt remains a valid document, but it is no longer pin-eligible.
            protocol.validate_receipt(upstream_result.receipt, upstream_fixture.bundle, as_of=AS_OF)


class ConcurrencyTests(unittest.TestCase):
    def test_two_concurrent_promotions_yield_one_release_and_one_tag(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            barrier = threading.Barrier(3)
            results: list[object] = []

            def worker():
                promoter = make_promoter(store, transport, authority)
                barrier.wait()
                try:
                    results.append(promoter.promote(fixture.request()))
                except Exception as error:  # noqa: BLE001 - assert on the typed results below
                    results.append(error)

            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            barrier.wait()
            for thread in threads:
                thread.join()
            successes = [item for item in results if isinstance(item, promote.PromotionResult)]
            errors = [item for item in results if isinstance(item, BaseException)]
            self.assertEqual(errors, [])
            self.assertEqual(len(successes), 2)
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(set(transport.refs), {"beta-v0.0.0"})
            self.assertEqual(len(set(result.release_id for result in successes)), 1)
            self.assertEqual(len(set(result.receipt["bundle_digest"] for result in successes)), 1)
            self.assertEqual(len(requests_for(transport.log, "POST", "/git/refs")), 1)
            self.assertEqual(len(requests_for(transport.log, "POST", "/releases")), 1)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)
            self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), len(fixture.files))
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))
            ledger = store.open("example/plugin", 1)
            snapshot = ledger.read()
            self.assertEqual(len(snapshot.ledger["entries"]), 1)
            self.assertEqual(snapshot.ledger["entries"][0]["state"], "verified")
            protocol.validate_ledger(snapshot.ledger)


class TagReconciliationAndResumeTests(unittest.TestCase):
    def test_resume_existing_approved_tag_ignores_advanced_default_tip(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/repos/example/plugin/releases")
            ):
                state["fail"] = False
                raise promote.GitHubApiError(403, "synthetic refusal before draft")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.PromotionError):
                promoter.promote(fixture.request())
            tagged = transport.refs["beta-v0.0.0"]["sha"]
            authority.default_tips["beta-v0.0.0"] = fake_commit("master-advanced")
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(result.action, "resumed")
            self.assertEqual(transport.refs["beta-v0.0.0"]["sha"], tagged)
            self.assertEqual(len(requests_for(transport.log, "POST", "/git/refs")), 1)

    def test_new_tag_must_peel_to_exact_approved_default_tip(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()

        class BadDefaultTipAuthority(FakeAuthority):
            def authorize(self, request, phase, context):
                grant = super().authorize(request, phase, context)
                return promote.AuthorityGrant(
                    operator=grant.operator,
                    approval_id=grant.approval_id,
                    approved_commit=grant.approved_commit,
                    default_tip=fake_commit("different-master-tip"),
                    repository=grant.repository,
                    repository_id=grant.repository_id,
                    tag=grant.tag,
                    version=grant.version,
                    profile=grant.profile,
                    bundle_digest=grant.bundle_digest,
                    signing_disposition=grant.signing_disposition,
                    publisher=grant.publisher,
                    original_approval_digest=grant.original_approval_digest,
                    current_approval_digest=grant.current_approval_digest,
                    decision_digest=grant.decision_digest,
                    policy_digest=grant.policy_digest,
                    expires_at=grant.expires_at,
                    tagger=grant.tagger,
                    original_approval=grant.original_approval,
                    current_approval=grant.current_approval,
                    tag_authorization=grant.tag_authorization,
                    tag_authorization_id=grant.tag_authorization_id,
                    grant_digest=grant.grant_digest,
                )

        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.AuthorityError):
                make_promoter(store, transport, BadDefaultTipAuthority()).promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs, {})
            self.assertEqual(transport.releases, {})
            self.assertEqual(mutation_requests(transport.log), [])

    def test_lightweight_malformed_unrecorded_and_skipped_remote_refs_are_refused(self):
        cases = (
            ("lightweight", lambda transport: transport.add_lightweight_tag("beta-v0.0.0", fake_commit("c"))),
            ("malformed", lambda transport: transport.add_annotated_tag("beta-v0.0.00", fake_commit("c"))),
            ("non_beta_prefix", lambda transport: transport.add_annotated_tag("beta-v0.1.0", fake_commit("c"))),
            ("skipped_tag", lambda transport: transport.add_annotated_tag("beta-v0.0.2", fake_commit("c"))),
        )
        for label, setup in cases:
            with self.subTest(label=label):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                setup(transport)
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    with self.assertRaises(promote.ReconciliationError):
                        make_promoter(store, transport, authority).promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    self.assertEqual(ledger.read().ledger["entries"], [])
                    self.assertEqual(transport.releases, {})
                    self.assertEqual(authority.calls, [])
            # The clean store accepts patch zero afterwards and creates no skipped patch.
            fixture = make_fixture()
            clean_transport = FakeGitHubTransport()
            with tempfile.TemporaryDirectory() as directory:
                store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                result = make_promoter(store, clean_transport, FakeAuthority()).promote(fixture.request())
                self.assertEqual(result.state, "verified")
                self.assertEqual(len(result.receipt["assets"]), len(fixture.files))

    def test_moved_ledger_tag_is_refused_and_blocks_reconciliation(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            moved_object = transport.add_annotated_tag("other", fake_commit("other"))
            transport.refs["beta-v0.0.0"]["sha"] = moved_object
            before = len(transport.log)
            with self.assertRaises(promote.ReconciliationError):
                promoter.promote(fixture.request())
            self.assertEqual(requests_for(transport.log[before:], "POST"), [])
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/plugin", "beta-v0.0.0")
            self.assertEqual(ledger.read().ledger["entries"][0]["release_id"], first.release_id)

    def test_authority_grant_mismatch_and_signing_downgrade_fail_before_mutation(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()

        class BadAuthority(FakeAuthority):
            def authorize(self, request, phase, context):
                grant = super().authorize(request, phase, context)
                return promote.AuthorityGrant(
                    operator=grant.operator,
                    approval_id=grant.approval_id,
                    approved_commit=grant.approved_commit,
                    default_tip=grant.default_tip,
                    repository=grant.repository,
                    repository_id=grant.repository_id,
                    tag=grant.tag,
                    version=grant.version,
                    profile=grant.profile,
                    bundle_digest="0" * 64,
                    signing_disposition=grant.signing_disposition,
                    publisher=grant.publisher,
                )

        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.AuthorityError):
                make_promoter(store, transport, BadAuthority()).promote(fixture.request())
            self.assertEqual(transport.refs, {})
            self.assertEqual(transport.releases, {})
            self.assertEqual(mutation_requests(transport.log), [])
            self.assertEqual(store.open("example/plugin", 1).read().ledger["entries"], [])

    def test_pagination_fetches_all_refs_releases_assets_and_refuses_duplicate(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        for release_id, tag in ((1, "v0.0.1"), (2, "v0.0.2")):
            transport.releases[release_id] = {
                "id": release_id,
                "tag_name": tag,
                "name": tag,
                "body": "",
                "draft": False,
                "prerelease": False,
            }
            transport.assets[release_id] = {}
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            result = make_promoter(
                store,
                transport,
                authority,
                per_page=2,
            ).promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertTrue(
                any(
                    item["method"] == "GET"
                    and "/releases/" in item["path"]
                    and item["path"].endswith("/assets")
                    and item["query"].get("page") == ["2"]
                    for item in transport.log
                )
            )
            self.assertTrue(
                any(
                    item["method"] == "GET"
                    and item["path"].endswith("/releases")
                    and item["query"].get("page") == ["2"]
                    for item in transport.log
                )
            )

    def test_staged_and_publication_receipts_are_written_immutably(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            result = make_promoter(store, transport, FakeAuthority()).promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            staged_files = list((ledger.receipts_dir / "staged").glob("*.json"))
            publication_files = list((ledger.receipts_dir / "publication").glob("*.json"))
            self.assertGreaterEqual(len(staged_files), 1)
            self.assertEqual(len(publication_files), 1)
            saved = json.loads(publication_files[0].read_text(encoding="utf-8"))
            self.assertEqual(saved, result.receipt)
            protocol.validate_verified_receipt(saved, fixture.bundle, as_of=AS_OF)
            staged_receipt = ledger.latest_staged_receipt("beta-v0.0.0")
            self.assertEqual(staged_receipt["release_id"], result.release_id)
            self.assertEqual(len(staged_receipt["assets"]), len(fixture.files))


class ReviewFixTests(unittest.TestCase):
    def test_denied_publish_then_external_publish_is_rejected_without_intent(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        authority.fail_phases.add("publish")
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            self.assertNotIn("publish_intent", [record["event"] for record in ledger.history()])
            release_id = next(iter(transport.releases))
            self.assertTrue(transport.releases[release_id]["draft"])
            # Externally publish the working draft after the denied publish phase.
            transport.releases[release_id]["draft"] = False
            transport.releases[release_id]["immutable"] = True
            transport.releases[release_id]["published_at"] = FIXED_TIME
            authority.fail_phases.clear()
            before = len(transport.log)
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            self.assertEqual(requests_for(transport.log[before:], "PATCH"), [])
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertNotIn("publish_intent", [record["event"] for record in ledger.history()])
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def test_durable_publish_intent_is_recorded_before_mutation_and_reused_on_retry(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if state["fail"] and stage == "before" and info["method"] == "PATCH" and "/releases/" in info["path"]:
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted publish before mutation")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            intents = [record for record in ledger.history() if record["event"] == "publish_intent"]
            self.assertEqual(len(intents), 1)
            intent = intents[0]["details"]
            release_id = next(iter(transport.releases))
            draft_verified = [record for record in ledger.history() if record["event"] == "draft_verified"][-1]
            staged_sha = draft_verified["details"]["staged_receipt_sha256"]
            self.assertEqual(intent["tag"], "beta-v0.0.0")
            self.assertEqual(intent["release_id"], release_id)
            self.assertEqual(intent["commit"], fixture.bundle["commit"])
            self.assertEqual(intent["bundle_digest"], fixture.bundle["bundle_digest"])
            self.assertEqual(intent["manifest_sha256"], fixture.bundle["release_manifest_sha256"])
            self.assertEqual(intent["staged_receipt_sha256"], staged_sha)
            self.assertEqual(intent["mutation"], {"draft": False, "prerelease": True, "make_latest": "false"})
            self.assertEqual(intent["mutation_digest"], hashlib.sha256(promote._canonical(intent["mutation"])).hexdigest())
            self.assertEqual(intent["grant"]["approval_id"], f"approval-{fixture.bundle['tag']}")
            self.assertEqual(intent["grant"]["operator"], "synthetic-operator")
            self.assertEqual(intent["approval_id"], f"approval-{fixture.bundle['tag']}")
            self.assertEqual(intent["publisher"], {"id": 777, "login": "release-bot"})
            self.assertEqual(intent["tagger"], {"name": "Alice Example", "email": "alice@example.invalid"})
            self.assertEqual(
                intent["grant_digest"],
                hashlib.sha256(promote._canonical(intent["grant"])).hexdigest(),
            )
            self.assertEqual(intent["current_approval_digest"], intent["original_approval_digest"])
            self.assertRegex(intent["original_approval_digest"], r"^[0-9a-f]{64}$")
            self.assertRegex(intent["decision_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertRegex(intent["policy_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(intent["expires_at"], authority.expires_at)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            intents_after = [record for record in ledger.history() if record["event"] == "publish_intent"]
            self.assertEqual(len(intents_after), 1)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)

    def test_publish_intent_bound_to_other_approval_is_rejected_before_mutation(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True, "patch_attempts": 0}

        def hook(stage, info, *rest):
            if stage == "before" and info["method"] == "PATCH" and "/releases/" in info["path"]:
                state["patch_attempts"] += 1
                if state["fail"]:
                    state["fail"] = False
                    raise promote.TransportError("synthetic interrupted publish before mutation")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            authority.approval_id = "approval-replaced"
            with self.assertRaisesRegex(promote.PromotionError, "publication intent"):
                promoter.promote(fixture.request())
            self.assertEqual(state["patch_attempts"], 1)
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            self.assertEqual(len([r for r in ledger.history() if r["event"] == "publish_intent"]), 1)
            release_id = next(iter(transport.releases))
            self.assertTrue(transport.releases[release_id]["draft"])

    def test_interrupted_before_draft_mutation_with_matching_draft_fails_closed(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/repos/example/plugin/releases")
            ):
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted draft creation before mutation")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "tagged")
            self.assertEqual(transport.releases, {})
            # A foreign author creates a draft with every metadata field matching the pending intent.
            notes = promote.render_release_notes(fixture.release["notes"])
            foreign = {
                "id": 500,
                "tag_name": "beta-v0.0.0",
                "target_commitish": fixture.bundle["commit"],
                "name": "beta-v0.0.0",
                "body": notes,
                "draft": True,
                "prerelease": True,
                "immutable": False,
                "published_at": None,
                "author": {"id": 777, "login": "release-bot", "type": "Bot"},
            }
            transport.next_release_id = 501
            transport.releases[500] = copy.deepcopy(foreign)
            transport.assets[500] = {}
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(entry["release_id"], 500)
            self.assertEqual(transport.releases[500]["body"], notes)
            self.assertEqual(transport.assets[500], {})
            self.assertEqual(requests_for(transport.log, "POST", contains="/assets"), [])
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertNotIn("draft_created", [record["event"] for record in ledger.history()])

    def test_interrupted_tag_object_creation_never_adopts_independent_matching_tag(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"drop": True}

        def hook(stage, info, *rest):
            if (
                state["drop"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/git/tags")
            ):
                state["drop"] = False
                raise promote.TransportError("synthetic lost tag object response")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs, {})
            self.assertNotIn("tag_object_prepared", [record["event"] for record in ledger.history()])
            foreign_object = transport.add_annotated_tag("beta-v0.0.0", fixture.bundle["commit"])
            with self.assertRaisesRegex(promote.ReconciliationError, "expected tag object"):
                promoter.promote(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs["beta-v0.0.0"]["sha"], foreign_object)
            self.assertEqual(transport.releases, {})
            self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])

    def test_expected_tag_object_oid_recorded_before_ref_and_independent_ref_refused(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if state["fail"] and stage == "before" and info["method"] == "POST" and info["path"].endswith("/git/refs"):
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted tag ref write")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            prepared = [record for record in ledger.history() if record["event"] == "tag_object_prepared"]
            self.assertEqual(len(prepared), 1)
            expected_oid = prepared[0]["details"]["tag_object"]
            self.assertIn(expected_oid, transport.tag_objects)
            self.assertEqual(ledger.read().ledger["entries"], [])
            foreign_object = transport.add_annotated_tag("beta-v0.0.0", fixture.bundle["commit"])
            self.assertNotEqual(foreign_object, expected_oid)
            with self.assertRaisesRegex(promote.ReconciliationError, "expected tag object"):
                promoter.promote(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs["beta-v0.0.0"]["sha"], foreign_object)
            # Clearing the mismatching ref cannot erase permanent durable quarantine evidence.
            transport.refs.pop("beta-v0.0.0")
            with self.assertRaisesRegex(promote.QuarantineError, "permanent durable remote-ref quarantine"):
                promoter.promote(fixture.request())
            self.assertEqual(transport.refs, {})
            events = [record["event"] for record in ledger.history()]
            self.assertIn("remote_ref_quarantined", events)
            self.assertNotIn("tag_created", events)

    def test_deleted_verified_tag_is_revoked_and_dependent_receipt_blocked(self):
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(upstream_fixture)
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
        )
        for drift in ("moved", "deleted"):
            with self.subTest(drift=drift):
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    upstream_transport_local = FakeGitHubTransport("example/upstream")
                    dependant_transport = FakeGitHubTransport("example/plugin")
                    upstream_promoter = make_promoter(store, upstream_transport_local, FakeAuthority())
                    upstream_promoter.promote(upstream_fixture.request(repository_id=2))
                    upstream_client = promote.GitHubClient(upstream_transport_local, token="synthetic-token")
                    provider = promote.StorePrerequisiteProvider(store, [dependency], client=upstream_client)
                    dependant_promoter = make_promoter(
                        store,
                        dependant_transport,
                        FakeAuthority(),
                        prerequisites=provider,
                    )
                    first = dependant_promoter.promote(fixture0.request(repository_id=1))
                    self.assertEqual(first.state, "verified")
                    if drift == "deleted":
                        upstream_transport_local.refs.pop("beta-v0.0.0")
                    else:
                        moved = upstream_transport_local.add_annotated_tag("other", fake_commit("other"))
                        upstream_transport_local.refs["beta-v0.0.0"]["sha"] = moved
                    with self.assertRaises(promote.PrerequisiteError):
                        dependant_promoter.promote(fixture1.request(repository_id=1))
                    upstream_ledger = store.open("example/upstream", 2)
                    self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "quarantined")
                    with self.assertRaises(promote.ReceiptError):
                        stored_receipt(store, "example/upstream", "beta-v0.0.0")
                    self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                    self.assertNotIn("beta-v0.0.1", dependant_transport.refs)

    def test_live_verification_requires_immutable_flag(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        transport.publish_immutable = False
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.QuarantineError):
                make_promoter(store, transport, FakeAuthority()).promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            release_id = next(iter(transport.releases))
            self.assertFalse(transport.releases[release_id]["immutable"])
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def test_live_verification_requires_staged_asset_ids(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"mutated": False}

        def hook(stage, info, *rest):
            if (
                not state["mutated"]
                and stage == "after"
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["mutated"] = True
                release_id = next(iter(transport.releases))
                old_id = next(iter(transport.assets[release_id]))
                old_meta = copy.deepcopy(transport.assets[release_id].pop(old_id))
                old_bytes = transport.asset_bytes[old_id]
                new_id = 9001
                new_meta = copy.deepcopy(old_meta)
                new_meta["id"] = new_id
                transport.assets[release_id][new_id] = new_meta
                transport.asset_bytes[new_id] = old_bytes

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            with self.assertRaises(promote.QuarantineError):
                make_promoter(store, transport, authority).promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def test_echoed_make_latest_and_latest_fields_do_not_replace_real_api_checks(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"mutated": False}

        def hook(stage, info, *rest):
            if (
                not state["mutated"]
                and stage == "after"
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["mutated"] = True
                release_id = next(iter(transport.releases))
                transport.releases[release_id]["make_latest"] = "true"
                transport.releases[release_id]["latest"] = True

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            result = make_promoter(store, transport, authority).promote(fixture.request())
            self.assertEqual(result.state, "verified")
            release_id = next(iter(transport.releases))
            self.assertIsNone(transport.latest_tag)
            self.assertEqual(len(transport.releases), 1)
            self.assertEqual(transport.releases[release_id]["make_latest"], "true")


class FreshReviewTests(unittest.TestCase):
    def test_retry_after_interrupted_patch_reuses_original_staged_receipt_with_advanced_clock(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        clock_state = {"now": "2026-12-22T12:00:00Z"}
        state = {"fail": True, "patches": 0}

        def hook(stage, info, *rest):
            if stage == "before" and info["method"] == "PATCH" and "/releases/" in info["path"]:
                state["patches"] += 1
                if state["fail"]:
                    state["fail"] = False
                    raise promote.TransportError("synthetic interrupted publish before mutation")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            first_history = ledger.history()
            draft_events = [record for record in first_history if record["event"] == "draft_verified"]
            intents = [record for record in first_history if record["event"] == "publish_intent"]
            self.assertEqual(len(draft_events), 1)
            self.assertEqual(len(intents), 1)
            original_sha = draft_events[0]["details"]["staged_receipt_sha256"]
            original_receipt = draft_events[0]["details"]["staged_receipt"]
            self.assertEqual(original_receipt["verified_at"], "2026-12-22T12:00:00Z")
            self.assertEqual(intents[0]["details"]["staged_receipt_sha256"], original_sha)
            staged_files_before = sorted((ledger.receipts_dir / "staged").glob("*.json"))
            self.assertEqual(len(staged_files_before), 1)
            clock_state["now"] = "2026-12-23T12:00:00Z"
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
            after_history = ledger.history()
            self.assertEqual(len([r for r in after_history if r["event"] == "draft_verified"]), 1)
            self.assertEqual(len([r for r in after_history if r["event"] == "publish_intent"]), 1)
            latest_staged = ledger.latest_staged_receipt("beta-v0.0.0")
            self.assertEqual(latest_staged, original_receipt)
            self.assertEqual(hashlib.sha256(promote._canonical(latest_staged) + b"\n").hexdigest(), original_sha)
            staged_files_after = sorted((ledger.receipts_dir / "staged").glob("*.json"))
            self.assertEqual(staged_files_before, staged_files_after)
            self.assertEqual(result.receipt["verified_at"], "2026-12-23T12:00:00Z")
            self.assertEqual(state["patches"], 2)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)
            self.assertEqual(len(transport.releases), 1)

    def test_resume_requires_current_valid_approval_and_original_authorisation(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if state["fail"] and stage == "before" and info["method"] == "PATCH" and "/releases/" in info["path"]:
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted publish before mutation")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            staged_before = ledger.latest_staged_receipt("beta-v0.0.0")
            authority.fail_phases.add("publish")
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            self.assertEqual(ledger.latest_staged_receipt("beta-v0.0.0"), staged_before)
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            release_id = next(iter(transport.releases))
            self.assertTrue(transport.releases[release_id]["draft"])
            authority.fail_phases.clear()
            authority.approval_id = "replacement-approval"
            with self.assertRaisesRegex(promote.PromotionError, "publication intent"):
                promoter.promote(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            self.assertTrue(transport.releases[release_id]["draft"])
            self.assertEqual(ledger.latest_staged_receipt("beta-v0.0.0"), staged_before)

    def _interrupt_after_first_upload(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"uploads": 0, "fail": True}

        def hook(stage, info, *rest):
            if info["method"] == "POST" and info["path"].endswith("/assets") and stage == "before":
                state["uploads"] += 1
                if state["fail"] and state["uploads"] == 2:
                    state["fail"] = False
                    raise promote.TransportError("synthetic partial upload interruption")

        transport.hook = hook
        temporary = tempfile.TemporaryDirectory()
        store = promote.PromotionStore(temporary.name, clock=lambda: FIXED_TIME)
        promoter = make_promoter(store, transport, authority)
        with self.assertRaises(promote.InterruptedResponse):
            promoter.promote(fixture.request())
        ledger = store.open("example/plugin", 1)
        release_id = next(iter(transport.releases))
        asset_id, meta = next(iter(transport.assets[release_id].items()))
        uploaded = [record for record in ledger.history() if record["event"] == "asset_uploaded"]
        self.assertEqual(len(uploaded), 1)
        self.assertEqual(uploaded[0]["details"]["asset_id"], asset_id)
        return temporary, fixture, transport, promoter, ledger, release_id, asset_id, meta, uploaded[0]

    def test_missing_recorded_asset_id_is_drift_and_never_replaced(self):
        for mode in ("missing", "reassigned", "competing_history"):
            with self.subTest(mode=mode):
                temporary, fixture, transport, promoter, ledger, release_id, asset_id, meta, uploaded = (
                    self._interrupt_after_first_upload()
                )
                self.addCleanup(temporary.cleanup)
                name = meta["name"]
                if mode == "missing":
                    del transport.assets[release_id][asset_id]
                    transport.asset_bytes.pop(asset_id, None)
                elif mode == "reassigned":
                    new_id = 9999
                    transport.assets[release_id][new_id] = {**meta, "id": new_id}
                    transport.asset_bytes[new_id] = transport.asset_bytes.pop(asset_id)
                    del transport.assets[release_id][asset_id]
                else:
                    snapshot = ledger.read()
                    ledger.append(
                        snapshot.revision,
                        "asset_uploaded",
                        details={
                            "tag": fixture.bundle["tag"],
                            "release_id": release_id,
                            "asset_id": asset_id + 1000,
                            "name": name,
                            "bytes": uploaded["details"]["bytes"],
                            "sha256": uploaded["details"]["sha256"],
                        },
                    )
                before = len(transport.log)
                with self.assertRaises(promote.QuarantineError):
                    promoter.promote(fixture.request())
                self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
                self.assertEqual(requests_for(transport.log[before:], "POST", contains="/assets"), [])
                self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))
                if mode == "missing":
                    self.assertNotIn(name, [a["name"] for a in transport.assets[release_id].values()])
                elif mode == "reassigned":
                    self.assertIn(9999, transport.assets[release_id])
                with self.assertRaises(promote.ReceiptError):
                    ledger.verified_receipt("beta-v0.0.0")

    def _replace_asset_same_bytes(self, transport, release_id, old_id, new_id):
        meta = copy.deepcopy(transport.assets[release_id].pop(old_id))
        content = transport.asset_bytes.pop(old_id)
        new_meta = {**meta, "id": new_id}
        transport.assets[release_id][new_id] = new_meta
        transport.asset_bytes[new_id] = content
        return new_meta

    def test_replacement_between_upload_and_final_draft_download_stops_before_intent(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"asset_lists": 0, "replaced": False}

        def hook(stage, info, *rest):
            if (
                stage == "before"
                and info["method"] == "GET"
                and info["path"].startswith("/repos/example/plugin/releases/")
                and info["path"].endswith("/assets")
            ):
                state["asset_lists"] += 1
                if state["asset_lists"] == 2 and not state["replaced"]:
                    release_id = next(iter(transport.releases))
                    old_id, old_meta = next(iter(transport.assets[release_id].items()))
                    state["old_id"] = old_id
                    state["new_id"] = old_id + 10000
                    state["name"] = old_meta["name"]
                    self._replace_asset_same_bytes(transport, release_id, old_id, state["new_id"])
                    state["replaced"] = True

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            events = [record["event"] for record in ledger.history()]
            self.assertNotIn("draft_verified", events)
            self.assertNotIn("publish_intent", events)
            self.assertNotIn("published_verified", events)
            uploaded = [r for r in ledger.history() if r["event"] == "asset_uploaded"]
            self.assertEqual(len(uploaded), len(fixture.files))
            recorded = next(r for r in uploaded if r["details"]["name"] == state["name"])
            self.assertEqual(recorded["details"]["asset_id"], state["old_id"])
            quarantined = [r for r in ledger.history() if r["event"] == "quarantined"][-1]
            mismatch = quarantined["details"]["asset_mismatches"][state["name"]]
            self.assertEqual(mismatch["recorded_id"], state["old_id"])
            self.assertEqual(mismatch["observed_id"], state["new_id"])
            self.assertEqual(list((ledger.receipts_dir / "staged").glob("*.json")), [])
            self.assertEqual(list((ledger.receipts_dir / "publication").glob("*.json")), [])
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            release_id = next(iter(transport.releases))
            self.assertIn(state["new_id"], transport.assets[release_id])
            self.assertNotIn(state["old_id"], transport.assets[release_id])
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def test_replacement_during_final_download_of_resumed_partial_draft_quarantines(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"phase": "interrupt", "uploads": 0, "asset_lists": 0, "replaced": False}

        def hook(stage, info, *rest):
            if state["phase"] == "resume":
                if (
                    stage == "before"
                    and info["method"] == "GET"
                    and info["path"].startswith("/repos/example/plugin/releases/")
                    and info["path"].endswith("/assets")
                ):
                    state["asset_lists"] += 1
                    if state["asset_lists"] == 2 and not state["replaced"]:
                        release_id = next(iter(transport.releases))
                        old_id, old_meta = next(iter(transport.assets[release_id].items()))
                        state["old_id"] = old_id
                        state["new_id"] = old_id + 20000
                        state["name"] = old_meta["name"]
                        self._replace_asset_same_bytes(transport, release_id, old_id, state["new_id"])
                        state["replaced"] = True
                return
            if (
                stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/assets")
            ):
                state["uploads"] += 1
                if state["uploads"] == 2:
                    raise promote.TransportError("synthetic partial upload interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "tagged")
            state["phase"] = "resume"
            state["asset_lists"] = 0
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            events = [record["event"] for record in ledger.history()]
            self.assertNotIn("draft_verified", events)
            self.assertNotIn("publish_intent", events)
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            recorded = [
                r for r in ledger.history()
                if r["event"] == "asset_uploaded" and r["details"]["name"] == state["name"]
            ]
            self.assertEqual(len(recorded), 1)
            self.assertEqual(recorded[0]["details"]["asset_id"], state["old_id"])
            quarantined = [r for r in ledger.history() if r["event"] == "quarantined"][-1]
            mismatch = quarantined["details"]["asset_mismatches"][state["name"]]
            self.assertEqual(mismatch["recorded_id"], state["old_id"])
            self.assertEqual(mismatch["observed_id"], state["new_id"])
            self.assertEqual(list((ledger.receipts_dir / "staged").glob("*.json")), [])
            self.assertEqual(list((ledger.receipts_dir / "publication").glob("*.json")), [])
            self.assertFalse(any(item["method"] == "DELETE" for item in transport.log))

    def test_replacement_on_resumed_staged_draft_retains_original_receipt_and_blocks_intent(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        authority.fail_phases.add("publish")
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            self.assertNotIn("publish_intent", [record["event"] for record in ledger.history()])
            original_receipt = ledger.latest_staged_receipt("beta-v0.0.0")
            original_sha = [r for r in ledger.history() if r["event"] == "draft_verified"][-1]["details"][
                "staged_receipt_sha256"
            ]
            staged_files_before = sorted((ledger.receipts_dir / "staged").glob("*.json"))
            self.assertEqual(len(staged_files_before), 1)
            release_id = next(iter(transport.releases))
            old_id, old_meta = next(iter(transport.assets[release_id].items()))
            new_id = old_id + 30000
            hook_state = {"active": False, "asset_lists": 0}

            def hook(stage, info, *rest):
                if (
                    hook_state["active"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and info["path"].startswith("/repos/example/plugin/releases/")
                    and info["path"].endswith("/assets")
                ):
                    hook_state["asset_lists"] += 1
                    if hook_state["asset_lists"] == 2:
                        self._replace_asset_same_bytes(transport, release_id, old_id, new_id)
                        hook_state["active"] = False

            transport.hook = hook
            hook_state["active"] = True
            authority.fail_phases.clear()
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            history = ledger.history()
            self.assertNotIn("publish_intent", [record["event"] for record in history])
            quarantined = [record for record in history if record["event"] == "quarantined"][-1]
            self.assertEqual(
                quarantined["details"]["reason"],
                "downloaded draft asset identities differ from the complete recorded asset history",
            )
            self.assertEqual(ledger.latest_staged_receipt("beta-v0.0.0"), original_receipt)
            self.assertEqual(
                hashlib.sha256(promote._canonical(ledger.latest_staged_receipt("beta-v0.0.0")) + b"\n").hexdigest(),
                original_sha,
            )
            self.assertEqual(sorted((ledger.receipts_dir / "staged").glob("*.json")), staged_files_before)
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertIn(new_id, transport.assets[release_id])
            self.assertNotIn(old_id, transport.assets[release_id])
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def _replace_verified_tag_with_incompatible_object(self, transport, mode):
        tag = "beta-v0.0.0"
        if mode == "direct_tree_ref":
            tree_sha = fake_commit("tree-object")
            transport.refs[tag] = {"sha": tree_sha, "type": "tree", "commit": tree_sha, "tag_name": None}
            return transport.refs[tag]
        foreign_sha = transport._sha(f"foreign-tag-{mode}")
        if mode == "tree_target":
            target = {"sha": fake_commit("tree-target"), "type": "tree"}
        else:
            nested_sha = transport._sha("nested-tag-target")
            transport.tag_objects[nested_sha] = {
                "sha": nested_sha,
                "tag": "nested",
                "message": "nested",
                "object": {"sha": fake_commit("nested-commit"), "type": "commit"},
                "tagger": {
                    "name": "Alice Example",
                    "email": "alice@example.invalid",
                    "date": FIXED_TIME,
                },
            }
            target = {"sha": nested_sha, "type": "tag"}
        transport.tag_objects[foreign_sha] = {
            "sha": foreign_sha,
            "tag": tag,
            "message": "foreign replacement",
            "object": target,
            "tagger": {
                "name": "Alice Example",
                "email": "alice@example.invalid",
                "date": FIXED_TIME,
            },
        }
        transport.refs[tag] = {
            "sha": foreign_sha,
            "type": "tag",
            "commit": target["sha"] if target["type"] == "commit" else None,
            "tag_name": tag,
        }
        return transport.refs[tag]

    def test_incompatible_verified_tag_objects_revoke_receipt_and_restore_does_not_resurrect(self):
        for mode in ("tree_target", "nested_tag_target", "direct_tree_ref"):
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    first = promoter.promote(fixture.request())
                    self.assertEqual(first.state, "verified")
                    original_ref = copy.deepcopy(transport.refs["beta-v0.0.0"])
                    replaced = self._replace_verified_tag_with_incompatible_object(transport, mode)
                    before = len(transport.log)
                    with self.assertRaises(promote.PromotionError):
                        promoter.promote(fixture.request())
                    self.assertEqual(requests_for(transport.log[before:], "POST", contains="/git/refs"), [])
                    ledger = store.open("example/plugin", 1)
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
                    with self.assertRaises(promote.ReceiptError):
                        stored_receipt(store, "example/plugin", "beta-v0.0.0")
                    # Restoring the original ref must not resurrect the revoked receipt or tag.
                    transport.refs["beta-v0.0.0"] = copy.deepcopy(original_ref)
                    with self.assertRaises(promote.ReceiptError):
                        stored_receipt(store, "example/plugin", "beta-v0.0.0")
                    with self.assertRaises(promote.QuarantineError):
                        promoter.promote(fixture.request())
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
                    self.assertEqual(transport.refs["beta-v0.0.0"], original_ref)
                    self.assertNotEqual(transport.refs["beta-v0.0.0"], replaced)

    def test_outage_during_reconciliation_does_not_revoke_verified_receipt(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            state = {"fail": True}

            def hook(stage, info, *rest):
                if (
                    state["fail"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and "/git/tags/" in info["path"]
                ):
                    state["fail"] = False
                    raise promote.TransportError("synthetic GitHub outage")

            transport.hook = hook
            with self.assertRaises(promote.PromotionError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertEqual(ledger.history()[-1]["event"], "error")


class EvidenceIntegrationTests(unittest.TestCase):
    def test_every_transition_records_approval_bundle_and_recomputable_verified_evidence(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            result = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            snapshot = ledger.read()
            entry = snapshot.ledger["entries"][0]
            recomputed_bundle = protocol.bundle_digest(
                [
                    {"name": name, "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
                    for name, content in sorted(fixture.files.items())
                ]
            )
            self.assertEqual(recomputed_bundle, fixture.bundle["bundle_digest"])
            self.assertEqual(entry["bundle_digest"], recomputed_bundle)
            evidence = entry["evidence"]
            self.assertEqual(set(evidence), {"approval_digest", "publication_receipt_digest", "verification_digest"})
            self.assertRegex(evidence["approval_digest"], r"^[0-9a-f]{64}$")
            self.assertRegex(evidence["publication_receipt_digest"], r"^[0-9a-f]{64}$")
            self.assertRegex(evidence["verification_digest"], r"^[0-9a-f]{64}$")
            history = ledger.history()
            approvals = [
                record["details"]["original_approval"]
                for record in history
                if record["event"] == "tag_intent"
                and isinstance(record["details"].get("original_approval"), dict)
            ]
            self.assertEqual(len(approvals), 1)
            self.assertEqual(authority_gate.approval_digest(approvals[0]), evidence["approval_digest"])
            seen_states = set()
            for record in history:
                if not record["ledger"]["entries"]:
                    continue
                manifest_entry = record["ledger"]["entries"][0]
                seen_states.add(manifest_entry["state"])
                self.assertEqual(manifest_entry["bundle_digest"], recomputed_bundle)
                self.assertEqual(manifest_entry["evidence"]["approval_digest"], evidence["approval_digest"])
                if manifest_entry["state"] in ("tagged", "staged", "abandoned"):
                    self.assertIsNone(manifest_entry["release_id"])
                    self.assertIsNone(manifest_entry["evidence"]["publication_receipt_digest"])
                    self.assertIsNone(manifest_entry["evidence"]["verification_digest"])
                if manifest_entry["state"] == "published":
                    self.assertEqual(manifest_entry["release_id"], result.release_id)
                    self.assertIsNone(manifest_entry["evidence"]["publication_receipt_digest"])
                    self.assertIsNone(manifest_entry["evidence"]["verification_digest"])
                if manifest_entry["state"] == "verified":
                    self.assertEqual(manifest_entry["release_id"], result.release_id)
                    self.assertEqual(
                        manifest_entry["evidence"]["publication_receipt_digest"],
                        evidence["publication_receipt_digest"],
                    )
                    self.assertEqual(
                        manifest_entry["evidence"]["verification_digest"],
                        evidence["verification_digest"],
                    )
            self.assertTrue({"tagged", "staged", "published", "verified"} <= seen_states)
            receipt = ledger.read_receipt_file(evidence["publication_receipt_digest"], "publication")
            verification = ledger.read_receipt_file(evidence["verification_digest"], "verification")
            self.assertEqual(
                hashlib.sha256(promote._canonical(receipt) + b"\n").hexdigest(),
                evidence["publication_receipt_digest"],
            )
            self.assertEqual(
                hashlib.sha256(promote._canonical(verification) + b"\n").hexdigest(),
                evidence["verification_digest"],
            )
            self.assertEqual(verification["publication_receipt_digest"], evidence["publication_receipt_digest"])
            self.assertEqual(verification["assets"], receipt["assets"])
            self.assertEqual(verification["bundle_digest"], recomputed_bundle)
            protocol.validate_verified_receipt(receipt, fixture.bundle, as_of=AS_OF)
            revision = ledger.read().revision
            retry = promoter.promote(fixture.request())
            self.assertEqual(retry.receipt, result.receipt)
            self.assertEqual(retry.revision, revision)
            self.assertEqual(ledger.read().ledger["entries"][0]["evidence"], evidence)

    def test_tampered_verified_evidence_is_rejected_on_reread_and_recovery(self):
        for kind in ("publication", "verification"):
            with self.subTest(kind=kind):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    result = promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    digest = ledger.read().ledger["entries"][0]["evidence"][
                        "publication_receipt_digest" if kind == "publication" else "verification_digest"
                    ]
                    path = ledger.receipts_dir / kind / f"{digest}.json"
                    original = path.read_bytes()
                    path.write_bytes(original + b" ")
                    with self.assertRaises(promote.PromotionError):
                        ledger.verified_receipt("beta-v0.0.0")
                    before = len(transport.log)
                    with self.assertRaises(promote.PromotionError):
                        promoter.promote(fixture.request())
                    self.assertEqual(requests_for(transport.log[before:], "PATCH"), [])
                    self.assertEqual(requests_for(transport.log[before:], "POST", contains="/assets"), [])
                    path.write_bytes(original)
                    self.assertEqual(ledger.verified_receipt("beta-v0.0.0"), result.receipt)
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")

    def test_fresh_stage_and_publish_approval_does_not_overwrite_original_ledger_approval(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/repos/example/plugin/releases")
            ):
                state["fail"] = False
                raise promote.GitHubApiError(403, "synthetic refusal before draft")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.GitHubApiError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            original_approval_digest = entry_before["evidence"]["approval_digest"]
            authority.approval_id = "fresh-approval"
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            entry_after = ledger.read().ledger["entries"][0]
            self.assertEqual(entry_after["evidence"]["approval_digest"], original_approval_digest)
            self.assertRegex(entry_after["evidence"]["publication_receipt_digest"], r"^[0-9a-f]{64}$")
            self.assertRegex(entry_after["evidence"]["verification_digest"], r"^[0-9a-f]{64}$")
            history = ledger.history()
            intents = [record for record in history if record["event"] == "publish_intent"]
            self.assertEqual(len(intents), 1)
            intent_details = intents[0]["details"]
            self.assertEqual(intent_details["approval_id"], "fresh-approval")
            self.assertEqual(intent_details["grant"]["approval_id"], "fresh-approval")
            self.assertEqual(intent_details["original_approval_digest"], original_approval_digest)
            self.assertNotEqual(intent_details["current_approval_digest"], original_approval_digest)
            self.assertEqual(
                intent_details["grant_digest"],
                hashlib.sha256(promote._canonical(intent_details["grant"])).hexdigest(),
            )
            for record in history:
                if not record["ledger"]["entries"]:
                    continue
                self.assertEqual(
                    record["ledger"]["entries"][0]["evidence"]["approval_digest"],
                    original_approval_digest,
                )

    def test_absent_original_approval_record_fails_closed_before_any_mutation(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        tag_object = transport.add_annotated_tag("beta-v0.0.0", fixture.bundle["commit"])
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            ledger = store.open("example/plugin", 1)
            snapshot = ledger.read()
            candidate = copy.deepcopy(snapshot.ledger)
            candidate["entries"].append(
                promote._new_ledger_entry(
                    patch=0,
                    tag="beta-v0.0.0",
                    version="0.0.0-beta",
                    commit=fixture.bundle["commit"],
                    tag_object=tag_object,
                    bundle_digest=fixture.bundle["bundle_digest"],
                    approval_digest="a" * 64,
                )
            )
            ledger.append(0, "tag_created", candidate, details={"tag": "beta-v0.0.0"})
            with self.assertRaises(promote.PromotionError):
                make_promoter(store, transport, authority).promote(fixture.request())
            self.assertEqual(transport.releases, {})
            self.assertEqual(mutation_requests(transport.log), [])
            with self.assertRaises(promote.LedgerCorrupt):
                ledger.read()

    def test_draft_quarantine_uses_observed_draft_id_and_preserves_approval_evidence(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"uploads": 0, "fail": True}

        def hook(stage, info, *rest):
            if stage == "before" and info["method"] == "POST" and info["path"].endswith("/assets"):
                state["uploads"] += 1
                if state["fail"] and state["uploads"] == 2:
                    state["fail"] = False
                    raise promote.TransportError("synthetic partial upload interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            before = ledger.read().ledger["entries"][0]
            self.assertIsNone(before["release_id"])
            approval_digest = before["evidence"]["approval_digest"]
            release_id = next(iter(transport.releases))
            old_id = next(iter(transport.assets[release_id]))
            del transport.assets[release_id][old_id]
            transport.asset_bytes.pop(old_id, None)
            before_retry = len(transport.log)
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            after = ledger.read().ledger["entries"][0]
            self.assertEqual(after["state"], "quarantined")
            self.assertEqual(after["release_id"], release_id)
            self.assertEqual(
                after["evidence"],
                {
                    "approval_digest": approval_digest,
                    "publication_receipt_digest": None,
                    "verification_digest": None,
                },
            )
            self.assertIsNone(ledger.latest_receipt("beta-v0.0.0"))
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertEqual(requests_for(transport.log[before_retry:], "POST", "/releases"), [])
            self.assertEqual(requests_for(transport.log[before_retry:], "POST", contains="/assets"), [])
            with self.assertRaises(promote.ReceiptError):
                ledger.verified_receipt("beta-v0.0.0")

    def test_plan_tag_receives_sealed_bundle_for_allocation_and_resume(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            original_plan = protocol.plan_tag
            calls = []

            def spy(*args, **kwargs):
                calls.append(copy.deepcopy(kwargs))
                return original_plan(*args, **kwargs)

            with mock.patch.object(protocol, "plan_tag", side_effect=spy):
                result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(len(calls), 2)
            self.assertTrue(all(call["bundle"] == fixture.bundle for call in calls))
            self.assertTrue(all(call["as_of"] == AS_OF for call in calls))
            state = {"fail": True}

            def hook(stage, info, *rest):
                if state["fail"] and stage == "before" and info["method"] == "PATCH" and "/releases/" in info["path"]:
                    state["fail"] = False
                    raise promote.TransportError("synthetic interrupted publish before mutation")

            fixture_resume = make_fixture(tag="beta-v0.0.0", version="0.0.0-beta", commit=fake_commit("resume-commit"))
            transport2 = FakeGitHubTransport()
            transport2.hook = hook
            with tempfile.TemporaryDirectory() as directory2:
                store2 = promote.PromotionStore(directory2, clock=lambda: FIXED_TIME)
                promoter2 = make_promoter(store2, transport2, FakeAuthority())
                with self.assertRaises(promote.InterruptedResponse):
                    promoter2.promote(fixture_resume.request())
                calls.clear()
                with mock.patch.object(protocol, "plan_tag", side_effect=spy):
                    resumed = promoter2.promote(fixture_resume.request())
                self.assertEqual(resumed.state, "verified")
                self.assertGreaterEqual(len(calls), 1)
                self.assertTrue(all(call["bundle"] == fixture_resume.bundle for call in calls))
                self.assertTrue(all(call["as_of"] == AS_OF for call in calls))


class StaleEvidenceAndRateLimitTests(unittest.TestCase):
    def _crash_after_publish_mutation(self, fixture, *, fail_before=False):
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"failed": False}
        phase = "before" if fail_before else "after"

        def hook(stage, info, *rest):
            if (
                not state["failed"]
                and stage == phase
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["failed"] = True
                if fail_before:
                    raise promote.TransportError("synthetic interrupted publish before mutation")
                raise RuntimeError("synthetic crash after publish mutation")

        transport.hook = hook
        temporary = tempfile.TemporaryDirectory()
        store = promote.PromotionStore(temporary.name, clock=lambda: FIXED_TIME)
        return temporary, transport, authority, store

    def test_lost_publish_response_verifies_without_new_authority_when_checks_go_stale(self):
        for scenario in ("approval_expired", "bundle_corrupt", "prerequisites_changed"):
            with self.subTest(scenario=scenario):
                fixture = make_fixture()
                temporary, transport, authority, store = self._crash_after_publish_mutation(fixture)
                self.addCleanup(temporary.cleanup)

                class SwitchablePrerequisites:
                    def __init__(self):
                        self.failed = False
                        self.calls = 0

                    def load(self, request):
                        self.calls += 1
                        if self.failed:
                            raise promote.PrerequisiteError("synthetic prerequisite change")
                        return promote.PrerequisiteDocuments()

                prerequisites = SwitchablePrerequisites()
                promoter = make_promoter(store, transport, authority, prerequisites=prerequisites)
                with self.assertRaises(RuntimeError):
                    promoter.promote(fixture.request())
                ledger = store.open("example/plugin", 1)
                staged = ledger.read().ledger["entries"][0]
                self.assertEqual(staged["state"], "staged")
                self.assertEqual(staged["release_id"], None)
                self.assertEqual(staged["evidence"]["publication_receipt_digest"], None)
                self.assertEqual(len([r for r in ledger.history() if r["event"] == "publish_intent"]), 1)
                release_id = next(iter(transport.releases))
                self.assertFalse(transport.releases[release_id]["draft"])
                authority_calls_before = len(authority.calls)
                prerequisite_calls_before = prerequisites.calls
                uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
                patches_before = len(requests_for(transport.log, "PATCH"))
                retry_request = fixture.request()
                if scenario == "approval_expired":
                    authority.fail_phases.update({"tag", "stage", "publish"})
                elif scenario == "bundle_corrupt":
                    bad_files = dict(fixture.files)
                    bad_files["conformance.json"] = bad_files["conformance.json"] + b"corrupt"
                    retry_request = promote.PromotionRequest.from_bundle(
                        fixture.bundle, bad_files, repository_id=1, as_of=AS_OF
                    )
                else:
                    prerequisites.failed = True
                result = promoter.promote(retry_request)
                self.assertEqual(result.state, "verified")
                self.assertEqual(result.release_id, release_id)
                self.assertEqual(len(authority.calls), authority_calls_before)
                if scenario == "prerequisites_changed":
                    self.assertEqual(prerequisites.calls, prerequisite_calls_before)
                state = ledger.read().ledger["entries"][0]
                self.assertEqual(state["state"], "verified")
                self.assertEqual(state["release_id"], release_id)
                self.assertEqual(
                    state["evidence"]["approval_digest"],
                    staged["evidence"]["approval_digest"],
                )
                self.assertRegex(state["evidence"]["publication_receipt_digest"], r"^[0-9a-f]{64}$")
                self.assertRegex(state["evidence"]["verification_digest"], r"^[0-9a-f]{64}$")
                events = [record["event"] for record in ledger.history()]
                self.assertNotIn("abandoned", events)
                self.assertNotIn("quarantined", events)
                self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                self.assertEqual(
                    len(requests_for(transport.log, "POST", contains="/assets")),
                    uploads_before,
                )
                self.assertEqual(len(transport.releases), 1)
                self.assertEqual(ledger.verified_receipt("beta-v0.0.0"), result.receipt)

    def test_lost_publish_before_mutation_keeps_staged_draft_when_checks_go_stale(self):
        for scenario in ("approval_expired", "bundle_corrupt", "prerequisites_changed"):
            with self.subTest(scenario=scenario):
                fixture = make_fixture()
                temporary, transport, authority, store = self._crash_after_publish_mutation(
                    fixture, fail_before=True
                )
                self.addCleanup(temporary.cleanup)

                class SwitchablePrerequisites:
                    def __init__(self):
                        self.failed = False
                        self.calls = 0

                    def load(self, request):
                        self.calls += 1
                        if self.failed:
                            raise promote.PrerequisiteError("synthetic prerequisite change")
                        return promote.PrerequisiteDocuments()

                prerequisites = SwitchablePrerequisites()
                promoter = make_promoter(store, transport, authority, prerequisites=prerequisites)
                with self.assertRaises(promote.InterruptedResponse):
                    promoter.promote(fixture.request())
                ledger = store.open("example/plugin", 1)
                entry_before = ledger.read().ledger["entries"][0]
                self.assertEqual(entry_before["state"], "staged")
                release_id = next(iter(transport.releases))
                self.assertTrue(transport.releases[release_id]["draft"])
                revision_before = ledger.read().revision
                uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
                patches_before = len(requests_for(transport.log, "PATCH"))
                retry_request = fixture.request()
                if scenario == "approval_expired":
                    authority.fail_phases.update({"stage", "publish"})
                elif scenario == "bundle_corrupt":
                    bad_files = dict(fixture.files)
                    bad_files["conformance.json"] = bad_files["conformance.json"] + b"corrupt"
                    retry_request = promote.PromotionRequest.from_bundle(
                        fixture.bundle, bad_files, repository_id=1, as_of=AS_OF
                    )
                else:
                    prerequisites.failed = True
                with self.assertRaises(promote.PromotionError):
                    promoter.promote(retry_request)
                entry_after = ledger.read().ledger["entries"][0]
                self.assertEqual(entry_after["state"], "staged")
                self.assertIsNone(entry_after["release_id"])
                self.assertEqual(entry_after["evidence"], entry_before["evidence"])
                self.assertEqual(len([r for r in ledger.history() if r["event"] == "publish_intent"]), 1)
                self.assertNotIn("abandoned", [record["event"] for record in ledger.history()])
                self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
                self.assertGreaterEqual(ledger.read().revision, revision_before)
                self.assertTrue(transport.releases[release_id]["draft"])
                self.assertEqual(len(transport.releases), 1)
                self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                self.assertEqual(
                    len(requests_for(transport.log, "POST", contains="/assets")),
                    uploads_before,
                )

    def test_lost_publish_response_quarantines_remote_mismatch_without_new_authority(self):
        fixture = make_fixture()
        temporary, transport, authority, store = self._crash_after_publish_mutation(fixture)
        self.addCleanup(temporary.cleanup)

        class FailingPrerequisites:
            def __init__(self):
                self.calls = 0
                self.fail = False

            def load(self, request):
                self.calls += 1
                if self.fail:
                    raise promote.PrerequisiteError("synthetic prerequisite failure")
                return promote.PrerequisiteDocuments()

        prerequisites = FailingPrerequisites()
        promoter = make_promoter(store, transport, authority, prerequisites=prerequisites)
        with self.assertRaises(RuntimeError):
            promoter.promote(fixture.request())
        ledger = store.open("example/plugin", 1)
        staged = ledger.read().ledger["entries"][0]
        release_id = next(iter(transport.releases))
        transport.releases[release_id]["body"] = "tampered after interrupted publish"
        authority.fail_phases.update({"tag", "stage", "publish"})
        prerequisites.fail = True
        authority_calls = len(authority.calls)
        prereq_calls = prerequisites.calls
        patches = len(requests_for(transport.log, "PATCH"))
        uploads = len(requests_for(transport.log, "POST", contains="/assets"))
        with self.assertRaises(promote.QuarantineError):
            promoter.promote(fixture.request())
        entry = ledger.read().ledger["entries"][0]
        self.assertEqual(entry["state"], "quarantined")
        self.assertEqual(entry["release_id"], release_id)
        self.assertEqual(entry["evidence"], staged["evidence"])
        self.assertEqual(len(authority.calls), authority_calls)
        self.assertEqual(prerequisites.calls, prereq_calls)
        self.assertEqual(len(requests_for(transport.log, "PATCH")), patches)
        self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), uploads)
        self.assertEqual(transport.releases[release_id]["body"], "tampered after interrupted publish")

    def test_durable_live_recovery_uses_bound_publication_time_not_retry_as_of(self):
        cases = (
            ("garbage_retry_as_of", "2026-12-22T12:00:00Z", "not-a-date", "verified"),
            ("later_expired_retry_as_of", "2026-12-22T12:00:00Z", "2027-06-01", "verified"),
            ("expiry_boundary_publication", "2026-12-31T23:59:59Z", "2027-06-01", "verified"),
            ("missing_observed_time", None, "2027-06-01", "uncertain"),
            ("invalid_observed_time", "not-a-timestamp", AS_OF, "uncertain"),
            ("invalid_calendar_observed_time", "2026-13-40T00:00:00Z", AS_OF, "uncertain"),
            ("observed_publication_after_exception_expiry", "2027-01-01T00:00:00Z", AS_OF, "quarantined"),
        )
        for label, published_at, retry_as_of, outcome in cases:
            with self.subTest(label=label):
                fixture = make_fixture(signed=False, exception_expires="2026-12-31")
                temporary, transport, authority, store = self._crash_after_publish_mutation(fixture)
                self.addCleanup(temporary.cleanup)
                promoter = make_promoter(store, transport, authority)
                with self.assertRaises(RuntimeError):
                    promoter.promote(fixture.request())
                ledger = store.open("example/plugin", 1)
                staged = ledger.read().ledger["entries"][0]
                release_id = next(iter(transport.releases))
                transport.releases[release_id]["published_at"] = published_at
                intent = next(
                    record["details"]
                    for record in ledger.history()
                    if record["event"] == "publish_intent"
                )
                self.assertEqual(intent["valid_as_of"], AS_OF)
                authority.fail_phases.update({"tag", "stage", "publish"})
                calls_before = len(authority.calls)
                patches_before = len(requests_for(transport.log, "PATCH"))
                uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
                retry_request = promote.PromotionRequest.from_bundle(
                    fixture.bundle,
                    fixture.files,
                    repository_id=1,
                    as_of=retry_as_of,
                )
                if outcome == "verified":
                    result = promoter.promote(retry_request)
                    self.assertEqual(result.state, "verified")
                    self.assertEqual(result.release_id, release_id)
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "verified")
                    self.assertEqual(entry["evidence"]["approval_digest"], staged["evidence"]["approval_digest"])
                    self.assertRegex(entry["evidence"]["publication_receipt_digest"], r"^[0-9a-f]{64}$")
                    self.assertRegex(entry["evidence"]["verification_digest"], r"^[0-9a-f]{64}$")
                    self.assertEqual(len(authority.calls), calls_before)
                    self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                    self.assertEqual(
                        len(requests_for(transport.log, "POST", contains="/assets")),
                        uploads_before,
                    )
                elif outcome == "quarantined":
                    with self.assertRaises(promote.QuarantineError):
                        promoter.promote(retry_request)
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "quarantined")
                    self.assertEqual(entry["release_id"], release_id)
                    self.assertEqual(
                        entry["evidence"],
                        {
                            "approval_digest": staged["evidence"]["approval_digest"],
                            "publication_receipt_digest": None,
                            "verification_digest": None,
                        },
                    )
                    self.assertEqual(len(authority.calls), calls_before)
                    self.assertNotIn("abandoned", [record["event"] for record in ledger.history()])
                else:
                    with self.assertRaises(promote.UncertainRemoteError):
                        promoter.promote(retry_request)
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "staged")
                    self.assertIsNone(entry["release_id"])
                    self.assertEqual(entry["evidence"], staged["evidence"])
                    events = [record["event"] for record in ledger.history()]
                    self.assertNotIn("abandoned", events)
                    self.assertNotIn("quarantined", events)
                    self.assertEqual(len([r for r in ledger.history() if r["event"] == "publish_intent"]), 1)
                    self.assertEqual(len(authority.calls), calls_before)
                    self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                    self.assertEqual(
                        len(requests_for(transport.log, "POST", contains="/assets")),
                        uploads_before,
                    )
                    transport.releases[release_id]["published_at"] = "2026-12-22T12:00:00Z"
                    result = promoter.promote(retry_request)
                    self.assertEqual(result.state, "verified")
                    self.assertEqual(len(authority.calls), calls_before)
                    self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                    self.assertEqual(
                        len(requests_for(transport.log, "POST", contains="/assets")),
                        uploads_before,
                    )
                    self.assertEqual(ledger.verified_receipt("beta-v0.0.0"), result.receipt)

    def test_verified_recovery_ignores_garbage_or_later_retry_as_of(self):
        fixture = make_fixture(signed=False, exception_expires="2026-12-31")
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            release_id = next(iter(transport.releases))
            transport.releases[release_id]["published_at"] = "2026-12-31T23:59:59Z"
            authority.fail_phases.update({"tag", "stage", "publish"})
            calls_before = len(authority.calls)
            for as_of in ("not-a-date", "2027-06-01"):
                retry_request = promote.PromotionRequest.from_bundle(
                    fixture.bundle,
                    fixture.files,
                    repository_id=1,
                    as_of=as_of,
                )
                result = promoter.promote(retry_request)
                self.assertEqual(result.receipt, first.receipt)
                self.assertEqual(result.state, "verified")
                entry = ledger.read().ledger["entries"][0]
                self.assertEqual(entry["state"], "verified")
                self.assertEqual(entry["evidence"], entry_before["evidence"])
                self.assertEqual(len(authority.calls), calls_before)
                self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])

    def test_verified_recovery_missing_or_invalid_observed_time_is_uncertain(self):
        fixture = make_fixture(signed=False, exception_expires="2026-12-31")
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            release_id = next(iter(transport.releases))
            authority.fail_phases.update({"tag", "stage", "publish"})
            calls_before = len(authority.calls)
            for bad_time in (None, "", "not-a-timestamp", "2026-13-40T00:00:00Z"):
                transport.releases[release_id]["published_at"] = bad_time
                with self.assertRaises(promote.UncertainRemoteError):
                    promoter.promote(fixture.request())
                entry = ledger.read().ledger["entries"][0]
                self.assertEqual(entry["state"], "verified")
                self.assertEqual(entry["evidence"], entry_before["evidence"])
                self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
                self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                self.assertEqual(len(authority.calls), calls_before)
            transport.releases[release_id]["published_at"] = "2026-12-31T23:59:59Z"
            retry_request = promote.PromotionRequest.from_bundle(
                fixture.bundle,
                fixture.files,
                repository_id=1,
                as_of="2027-06-01",
            )
            retry = promoter.promote(retry_request)
            self.assertEqual(retry.receipt, first.receipt)
            self.assertEqual(len(authority.calls), calls_before)
            transport.releases[release_id]["published_at"] = "2027-01-01T00:00:00Z"
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(entry["evidence"], entry_before["evidence"])
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/plugin", "beta-v0.0.0")

    def test_live_verification_binds_observed_publication_time_and_expiry_boundary(self):
        # Publication on the exception expiry date is accepted at the inclusive boundary.
        fixture = make_fixture(signed=False, exception_expires="2026-12-22", validation_as_of=AS_OF)
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            result = make_promoter(store, transport, authority).promote(fixture.request(as_of=AS_OF))
            self.assertEqual(result.state, "verified")
            entry = store.open("example/plugin", 1).read().ledger["entries"][0]
            self.assertEqual(entry["state"], "verified")
            protocol.validate_verified_receipt(result.receipt, fixture.bundle, as_of="2026-12-22")
        # Observed publication after exception expiry is refused even though the request date was valid.
        fixture = make_fixture(signed=False, exception_expires="2026-12-21", validation_as_of="2026-12-21")
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request(as_of="2026-12-21"))
            ledger = store.open("example/plugin", 1)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertIsNone(entry["evidence"]["publication_receipt_digest"])
            self.assertIsNone(entry["evidence"]["verification_digest"])
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 1)
            self.assertEqual(len(transport.releases), 1)
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/plugin", "beta-v0.0.0")

    def test_live_verification_missing_or_invalid_publication_time_is_uncertain_and_recoverable(self):
        for bad_time in (None, "", "not-a-timestamp"):
            with self.subTest(bad_time=bad_time):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                state = {"corrupt": True}

                def hook(stage, info, *rest, bad_time=bad_time, state=state):
                    if (
                        state["corrupt"]
                        and stage == "after"
                        and info["method"] == "PATCH"
                        and "/releases/" in info["path"]
                    ):
                        state["corrupt"] = False
                        release_id = next(iter(transport.releases))
                        transport.releases[release_id]["published_at"] = bad_time

                transport.hook = hook
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    with self.assertRaises(promote.UncertainRemoteError):
                        promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "published")
                    self.assertIsNone(entry["evidence"]["publication_receipt_digest"])
                    self.assertIsNone(entry["evidence"]["verification_digest"])
                    self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
                    patches_before = len(requests_for(transport.log, "PATCH"))
                    uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
                    with self.assertRaises(promote.ReceiptError):
                        stored_receipt(store, "example/plugin", "beta-v0.0.0")
                    release_id = next(iter(transport.releases))
                    transport.releases[release_id]["published_at"] = FIXED_TIME
                    calls_before = len(authority.calls)
                    result = promoter.promote(fixture.request())
                    self.assertEqual(result.state, "verified")
                    self.assertEqual(len(authority.calls), calls_before)
                    self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                    self.assertEqual(
                        len(requests_for(transport.log, "POST", contains="/assets")),
                        uploads_before,
                    )
                    self.assertEqual(ledger.verified_receipt("beta-v0.0.0"), result.receipt)

    def test_recovery_rejects_stale_caller_after_reconciling_durable_release(self):
        for scenario in ("other_candidate", "stale_commit", "stale_bundle_digest"):
            with self.subTest(scenario=scenario):
                fixture = make_fixture()
                temporary, transport, authority, store = self._crash_after_publish_mutation(fixture)
                self.addCleanup(temporary.cleanup)
                promoter = make_promoter(store, transport, authority)
                with self.assertRaises(RuntimeError):
                    promoter.promote(fixture.request())
                ledger = store.open("example/plugin", 1)
                staged = ledger.read().ledger["entries"][0]
                release_id = next(iter(transport.releases))
                authority.fail_phases.update({"tag", "stage", "publish"})
                calls_before = len(authority.calls)
                patches_before = len(requests_for(transport.log, "PATCH"))
                uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
                if scenario == "other_candidate":
                    stale_request = make_fixture(
                        commit=fake_commit("stale-candidate"),
                        notes_feature="Stale candidate.",
                    ).request()
                elif scenario == "stale_commit":
                    stale_request = dataclasses.replace(
                        fixture.request(),
                        commit=fake_commit("stale-commit"),
                    )
                else:
                    stale_bundle = copy.deepcopy(fixture.bundle)
                    stale_bundle["bundle_digest"] = "0" * 64
                    stale_request = dataclasses.replace(fixture.request(), bundle=stale_bundle)
                with self.assertRaises(promote.StaleRequestError):
                    promoter.promote(stale_request)
                entry = ledger.read().ledger["entries"][0]
                self.assertEqual(entry["state"], "verified")
                self.assertEqual(entry["release_id"], release_id)
                self.assertEqual(entry["evidence"]["approval_digest"], staged["evidence"]["approval_digest"])
                self.assertRegex(entry["evidence"]["publication_receipt_digest"], r"^[0-9a-f]{64}$")
                self.assertRegex(entry["evidence"]["verification_digest"], r"^[0-9a-f]{64}$")
                events = [record["event"] for record in ledger.history()]
                self.assertNotIn("abandoned", events)
                self.assertNotIn("quarantined", events)
                self.assertEqual(len(authority.calls), calls_before)
                self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                self.assertEqual(
                    len(requests_for(transport.log, "POST", contains="/assets")),
                    uploads_before,
                )
                self.assertEqual(len(transport.releases), 1)
                reconciled_receipt = ledger.verified_receipt("beta-v0.0.0")
                result = promoter.promote(fixture.request())
                self.assertEqual(result.state, "verified")
                self.assertEqual(result.receipt, reconciled_receipt)
                self.assertEqual(len(authority.calls), calls_before)
                self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                self.assertEqual(
                    len(requests_for(transport.log, "POST", contains="/assets")),
                    uploads_before,
                )

    def test_draft_prepublish_stale_caller_refused_without_repeat_or_mutation(self):
        fixture = make_fixture()
        temporary, transport, authority, store = self._crash_after_publish_mutation(
            fixture, fail_before=True
        )
        self.addCleanup(temporary.cleanup)
        promoter = make_promoter(store, transport, authority)
        with self.assertRaises(promote.InterruptedResponse):
            promoter.promote(fixture.request())
        ledger = store.open("example/plugin", 1)
        entry_before = ledger.read().ledger["entries"][0]
        release_id = next(iter(transport.releases))
        self.assertTrue(transport.releases[release_id]["draft"])
        authority_calls = len(authority.calls)
        patches = len(requests_for(transport.log, "PATCH"))
        uploads = len(requests_for(transport.log, "POST", contains="/assets"))
        stale_request = make_fixture(
            commit=fake_commit("stale-draft-candidate"),
            notes_feature="Stale draft.",
        ).request()
        with self.assertRaises(promote.StaleRequestError):
            promoter.promote(stale_request)
        entry = ledger.read().ledger["entries"][0]
        self.assertEqual(entry["state"], "staged")
        self.assertIsNone(entry["release_id"])
        self.assertEqual(entry["evidence"], entry_before["evidence"])
        events = [record["event"] for record in ledger.history()]
        self.assertNotIn("abandoned", events)
        self.assertNotIn("quarantined", events)
        self.assertEqual(len([r for r in ledger.history() if r["event"] == "publish_intent"]), 1)
        self.assertEqual(len(authority.calls), authority_calls)
        self.assertTrue(transport.releases[release_id]["draft"])
        self.assertEqual(len(transport.releases), 1)
        self.assertEqual(len(requests_for(transport.log, "PATCH")), patches)
        self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), uploads)
        result = promoter.promote(fixture.request())
        self.assertEqual(result.state, "verified")
        self.assertEqual(len(transport.releases), 1)
        self.assertEqual(len(requests_for(transport.log, "PATCH")), patches + 1)
        self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), uploads)

    def test_ambiguous_404_with_visible_release_is_uncertain_on_verified_and_staged_recovery(self):
        # Previously verified release: a lone 404 must not quarantine or return stale verified success.
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            release_id = next(iter(transport.releases))
            authority.fail_phases.update({"tag", "stage", "publish"})
            calls_before = len(authority.calls)
            patches_before = len(requests_for(transport.log, "PATCH"))
            uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
            state = {"miss": True}

            def hook(stage, info, *rest):
                if (
                    state["miss"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/releases/{release_id}")
                ):
                    return promote.HttpResponse(
                        404,
                        {"content-type": "application/json"},
                        b'{"message":"Not Found"}',
                    )
                return None

            transport.hook = hook
            before = len(transport.log)
            with self.assertRaises(promote.UncertainRemoteError):
                promoter.promote(fixture.request())
            self.assertEqual(requests_for(transport.log[before:], "PATCH"), [])
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "verified")
            self.assertEqual(entry["evidence"], entry_before["evidence"])
            self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertEqual(len(authority.calls), calls_before)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
            self.assertEqual(
                len(requests_for(transport.log, "POST", contains="/assets")),
                uploads_before,
            )
            state["miss"] = False
            retry = promoter.promote(fixture.request())
            self.assertEqual(retry.receipt, first.receipt)
            self.assertEqual(ledger.read().ledger["entries"][0]["evidence"], entry_before["evidence"])
        # Lost publish response with the release still visible remotely: uncertain, not quarantined.
        fixture = make_fixture()
        temporary, transport, authority, store = self._crash_after_publish_mutation(fixture)
        self.addCleanup(temporary.cleanup)
        promoter = make_promoter(store, transport, authority)
        with self.assertRaises(RuntimeError):
            promoter.promote(fixture.request())
        ledger = store.open("example/plugin", 1)
        staged = ledger.read().ledger["entries"][0]
        release_id = next(iter(transport.releases))
        patches_before = len(requests_for(transport.log, "PATCH"))
        uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
        authority_calls = len(authority.calls)

        def staged_hook(stage, info, *rest):
            if (
                stage == "before"
                and info["method"] == "GET"
                and info["path"].endswith(f"/releases/{release_id}")
            ):
                return promote.HttpResponse(
                    404,
                    {"content-type": "application/json"},
                    b'{"message":"Not Found"}',
                )
            return None

        transport.hook = staged_hook
        with self.assertRaises(promote.UncertainRemoteError):
            promoter.promote(fixture.request())
        entry = ledger.read().ledger["entries"][0]
        self.assertEqual(entry["state"], "staged")
        self.assertEqual(entry["evidence"], staged["evidence"])
        self.assertNotIn("abandoned", [record["event"] for record in ledger.history()])
        self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
        self.assertEqual(len(authority.calls), authority_calls)
        self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
        self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), uploads_before)
        transport.hook = None
        result = promoter.promote(fixture.request())
        self.assertEqual(result.state, "verified")
        self.assertEqual(len(authority.calls), authority_calls)

    def test_404_corroboration_rejects_transient_and_incomplete_release_listing(self):
        modes = (
            "server_error",
            "listing_404",
            "incomplete_next_error",
            "incomplete_next_empty",
        )
        for mode in modes:
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority, per_page=1)
                    first = promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry_before = ledger.read().ledger["entries"][0]
                    release_id = next(iter(transport.releases))
                    if mode.startswith("incomplete"):
                        transport.releases[1] = {
                            "id": 1,
                            "tag_name": "v0.0.1",
                            "name": "v0.0.1",
                            "body": "",
                            "draft": False,
                            "prerelease": False,
                            "immutable": True,
                            "published_at": FIXED_TIME,
                        }
                        transport.assets[1] = {}
                    state = {"active": True}

                    def hook(stage, info, *rest, mode=mode, release_id=release_id, state=state):
                        if not state["active"] or stage != "before" or info["method"] != "GET":
                            return None
                        if info["path"].endswith(f"/releases/{release_id}"):
                            return promote.HttpResponse(
                                404,
                                {"content-type": "application/json"},
                                b'{"message":"Not Found"}',
                            )
                        if info["path"].endswith("/repos/example/plugin/releases"):
                            pages = info["query"].get("page", ["1"])
                            page = pages[0] if pages else "1"
                            if mode == "server_error" or (
                                mode == "incomplete_next_error" and page == "2"
                            ):
                                return promote.HttpResponse(
                                    500,
                                    {"content-type": "application/json"},
                                    b'{"message":"synthetic outage"}',
                                )
                            if mode == "listing_404":
                                return promote.HttpResponse(
                                    404,
                                    {"content-type": "application/json"},
                                    b'{"message":"Not Found"}',
                                )
                            if mode == "incomplete_next_empty" and page == "2":
                                return promote.HttpResponse(
                                    200,
                                    {"content-type": "application/json"},
                                    b"[]",
                                )
                        return None

                    transport.hook = hook
                    before = len(transport.log)
                    expected = (
                        promote.InterruptedResponse
                        if mode in ("server_error", "incomplete_next_error")
                        else promote.UncertainRemoteError
                    )
                    with self.assertRaises(expected):
                        promoter.promote(fixture.request())
                    self.assertEqual(requests_for(transport.log[before:], "PATCH"), [])
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "verified")
                    self.assertEqual(entry["evidence"], entry_before["evidence"])
                    self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
                    self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                    state["active"] = False
                    retry = promoter.promote(fixture.request())
                    self.assertEqual(retry.receipt, first.receipt)

    def test_lone_404_on_live_subreads_is_uncertain_without_quarantine(self):
        for target in ("releases_list", "asset_download", "tag_object"):
            with self.subTest(target=target):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    first = promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry_before = ledger.read().ledger["entries"][0]
                    state = {"active": True}

                    def hook(stage, info, *rest, target=target, state=state):
                        if not state["active"] or stage != "before" or info["method"] != "GET":
                            return None
                        if target == "releases_list":
                            match = info["path"].endswith("/repos/example/plugin/releases")
                        elif target == "asset_download":
                            match = "/releases/assets/" in info["path"]
                        else:
                            match = "/git/tags/" in info["path"]
                        if match:
                            state["active"] = False
                            return promote.HttpResponse(
                                404,
                                {"content-type": "application/json"},
                                b'{"message":"Not Found"}',
                            )
                        return None

                    transport.hook = hook
                    before = len(transport.log)
                    with self.assertRaises(promote.UncertainRemoteError):
                        promoter.promote(fixture.request())
                    self.assertEqual(requests_for(transport.log[before:], "PATCH"), [])
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "verified")
                    self.assertEqual(entry["evidence"], entry_before["evidence"])
                    self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
                    self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                    retry = promoter.promote(fixture.request())
                    self.assertEqual(retry.receipt, first.receipt)

    def _promote_verified_ready(self, fixture):
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        temporary = tempfile.TemporaryDirectory()
        store = promote.PromotionStore(temporary.name, clock=lambda: FIXED_TIME)
        return temporary, transport, authority, store

    def test_verified_missing_release_quarantines_preserving_evidence_regardless_of_stale_data(self):
        fixture = make_fixture()
        temporary, transport, authority, store = self._promote_verified_ready(fixture)
        self.addCleanup(temporary.cleanup)

        class FailingPrerequisites:
            def __init__(self):
                self.calls = 0
                self.fail = False

            def load(self, request):
                self.calls += 1
                if self.fail:
                    raise promote.PrerequisiteError("synthetic prerequisite failure")
                return promote.PrerequisiteDocuments()

        prerequisites = FailingPrerequisites()
        promoter = make_promoter(store, transport, authority, prerequisites=prerequisites)
        first = promoter.promote(fixture.request())
        ledger = store.open("example/plugin", 1)
        entry_before = ledger.read().ledger["entries"][0]
        release_id = entry_before["release_id"]
        prerequisites.fail = True
        patches = len(requests_for(transport.log, "PATCH"))
        uploads = len(requests_for(transport.log, "POST", contains="/assets"))
        transport.releases.pop(release_id)
        transport.assets.pop(release_id, None)
        authority.fail_phases.update({"tag", "stage", "publish"})
        authority_calls = len(authority.calls)
        prereq_calls = prerequisites.calls
        bad_files = dict(fixture.files)
        bad_files["conformance.json"] = bad_files["conformance.json"] + b"stale"
        stale_request = promote.PromotionRequest.from_bundle(
            fixture.bundle,
            bad_files,
            repository_id=1,
            as_of="not-a-date",
        )
        with self.assertRaises(promote.QuarantineError):
            promoter.promote(stale_request)
        entry = ledger.read().ledger["entries"][0]
        self.assertEqual(entry["state"], "quarantined")
        self.assertEqual(entry["release_id"], release_id)
        self.assertEqual(entry["evidence"], entry_before["evidence"])
        self.assertEqual(len(authority.calls), authority_calls)
        self.assertEqual(prerequisites.calls, prereq_calls)
        self.assertEqual(len(requests_for(transport.log, "PATCH")), patches)
        self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), uploads)
        with self.assertRaises(promote.ReceiptError):
            stored_receipt(store, "example/plugin", "beta-v0.0.0")

    def test_verified_reverted_draft_quarantines_preserving_evidence_regardless_of_stale_data(self):
        fixture = make_fixture()
        temporary, transport, authority, store = self._promote_verified_ready(fixture)
        self.addCleanup(temporary.cleanup)

        class FailingPrerequisites:
            def __init__(self):
                self.calls = 0
                self.fail = False

            def load(self, request):
                self.calls += 1
                if self.fail:
                    raise promote.PrerequisiteError("synthetic prerequisite failure")
                return promote.PrerequisiteDocuments()

        prerequisites = FailingPrerequisites()
        promoter = make_promoter(store, transport, authority, prerequisites=prerequisites)
        promoter.promote(fixture.request())
        ledger = store.open("example/plugin", 1)
        entry_before = ledger.read().ledger["entries"][0]
        release_id = entry_before["release_id"]
        prerequisites.fail = True
        transport.releases[release_id]["draft"] = True
        authority.fail_phases.update({"tag", "stage", "publish"})
        authority_calls = len(authority.calls)
        prereq_calls = prerequisites.calls
        patches = len(requests_for(transport.log, "PATCH"))
        uploads = len(requests_for(transport.log, "POST", contains="/assets"))
        stale_request = promote.PromotionRequest.from_bundle(
            fixture.bundle,
            dict(fixture.files),
            repository_id=1,
            as_of="not-a-date",
        )
        with self.assertRaises(promote.QuarantineError):
            promoter.promote(stale_request)
        entry = ledger.read().ledger["entries"][0]
        self.assertEqual(entry["state"], "quarantined")
        self.assertEqual(entry["release_id"], release_id)
        self.assertEqual(entry["evidence"], entry_before["evidence"])
        self.assertTrue(transport.releases[release_id]["draft"])
        self.assertEqual(len(authority.calls), authority_calls)
        self.assertEqual(prerequisites.calls, prereq_calls)
        self.assertEqual(len(requests_for(transport.log, "PATCH")), patches)
        self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), uploads)
        with self.assertRaises(promote.ReceiptError):
            stored_receipt(store, "example/plugin", "beta-v0.0.0")

    def test_verified_transient_and_uncertain_reads_do_not_revoke_or_quarantine(self):
        cases = ("transport", "server_error", "uncertain_403")
        for mode in cases:
            with self.subTest(mode=mode):
                fixture = make_fixture()
                temporary, transport, authority, store = self._promote_verified_ready(fixture)
                self.addCleanup(temporary.cleanup)
                promoter = make_promoter(store, transport, authority)
                first = promoter.promote(fixture.request())
                ledger = store.open("example/plugin", 1)
                entry_before = ledger.read().ledger["entries"][0]
                release_id = entry_before["release_id"]
                state = {"active": True}

                def hook(stage, info, *rest, mode=mode, release_id=release_id, state=state):
                    if (
                        not state["active"]
                        or stage != "before"
                        or info["method"] != "GET"
                        or not info["path"].endswith(f"/releases/{release_id}")
                    ):
                        return None
                    state["active"] = False
                    if mode == "transport":
                        raise promote.TransportError("synthetic network interruption")
                    if mode == "server_error":
                        return promote.HttpResponse(
                            500,
                            {"content-type": "application/json"},
                            b'{"message":"synthetic server error"}',
                        )
                    return promote.HttpResponse(
                        403,
                        {"content-type": "application/json"},
                        b'{"message":"Resource not accessible by integration"}',
                    )

                transport.hook = hook
                expected_error = (
                    promote.UncertainRemoteError if mode == "uncertain_403" else promote.InterruptedResponse
                )
                with self.assertRaises(expected_error):
                    promoter.promote(fixture.request())
                entry = ledger.read().ledger["entries"][0]
                self.assertEqual(entry["state"], "verified")
                self.assertEqual(entry["evidence"], entry_before["evidence"])
                self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
                self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                retry = promoter.promote(fixture.request())
                self.assertEqual(retry.receipt, first.receipt)

    def test_rate_limited_403_during_verified_reread_is_transient_without_revocation(self):
        for target in ("release", "asset", "refs"):
            with self.subTest(target=target):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    first = promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry_before = ledger.read().ledger["entries"][0]
                    release_id = next(iter(transport.releases))
                    state = {"limited": True}

                    def hook(stage, info, *rest):
                        if not state["limited"] or stage != "before" or info["method"] != "GET":
                            return None
                        if target == "release":
                            target_match = info["path"].endswith(f"/releases/{release_id}")
                        elif target == "asset":
                            target_match = "/releases/assets/" in info["path"]
                        else:
                            target_match = "/git/matching-refs/" in info["path"]
                        if target_match:
                            return promote.HttpResponse(
                                403,
                                {"x-ratelimit-remaining": "0", "retry-after": "60", "content-type": "application/json"},
                                b'{"message":"API rate limit exceeded for synthetic client"}',
                            )
                        return None

                    transport.hook = hook
                    before = len(transport.log)
                    with self.assertRaises(promote.InterruptedResponse):
                        promoter.promote(fixture.request())
                    self.assertEqual(requests_for(transport.log[before:], "PATCH"), [])
                    entry_after = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry_after["state"], "verified")
                    self.assertEqual(entry_after["evidence"], entry_before["evidence"])
                    self.assertNotIn("quarantined", [r["event"] for r in ledger.history()])
                    self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                    state["limited"] = False
                    retry = promoter.promote(fixture.request())
                    self.assertEqual(retry.receipt, first.receipt)
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                    self.assertEqual(ledger.read().ledger["entries"][0]["evidence"], entry_before["evidence"])
                    self.assertEqual(len(transport.releases), 1)


class DependencyIntegrityAndVisibilityTests(unittest.TestCase):
    def _interrupted_prepublish_draft(self, fixture):
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"failed": False}

        def hook(stage, info, *rest):
            if (
                not state["failed"]
                and stage == "before"
                and info["method"] == "PATCH"
                and "/releases/" in info["path"]
            ):
                state["failed"] = True
                raise promote.TransportError("synthetic interrupted publish before mutation")

        transport.hook = hook
        temporary = tempfile.TemporaryDirectory()
        store = promote.PromotionStore(temporary.name, clock=lambda: FIXED_TIME)
        promoter = make_promoter(store, transport, authority)
        with self.assertRaises(promote.InterruptedResponse):
            promoter.promote(fixture.request())
        ledger = store.open("example/plugin", 1)
        release_id = next(iter(transport.releases))
        self.assertTrue(transport.releases[release_id]["draft"])
        return temporary, transport, authority, store, promoter, ledger, release_id

    def test_hidden_draft_404_does_not_confirm_absence_without_proven_draft_visibility(self):
        modes = ("no_push", "wrong_repository_id", "wrong_repository_name", "repository_404")
        for mode in modes:
            with self.subTest(mode=mode):
                fixture = make_fixture()
                temporary, transport, authority, store, promoter, ledger, release_id = (
                    self._interrupted_prepublish_draft(fixture)
                )
                self.addCleanup(temporary.cleanup)
                entry_before = ledger.read().ledger["entries"][0]
                authority.fail_phases.update({"tag", "stage", "publish"})
                calls_before = len(authority.calls)
                patches_before = len(requests_for(transport.log, "PATCH"))
                uploads_before = len(requests_for(transport.log, "POST", contains="/assets"))
                if mode == "no_push":
                    transport.repository_permissions["push"] = False
                elif mode == "wrong_repository_id":
                    transport.repository_id = 999
                elif mode == "wrong_repository_name":
                    transport.repository_full_name = "example/other"

                def hook(stage, info, *rest, mode=mode, release_id=release_id):
                    if stage != "before" or info["method"] != "GET":
                        return None
                    if info["path"].endswith(f"/releases/{release_id}"):
                        return promote.HttpResponse(
                            404,
                            {"content-type": "application/json"},
                            b'{"message":"Not Found"}',
                        )
                    if mode == "repository_404" and info["path"].endswith("/repos/example/plugin"):
                        return promote.HttpResponse(
                            404,
                            {"content-type": "application/json"},
                            b'{"message":"Not Found"}',
                        )
                    return None

                transport.hook = hook
                with self.assertRaises(promote.UncertainRemoteError):
                    promoter.promote(fixture.request())
                entry = ledger.read().ledger["entries"][0]
                self.assertEqual(entry["state"], "staged")
                self.assertIsNone(entry["release_id"])
                self.assertEqual(entry["evidence"], entry_before["evidence"])
                events = [record["event"] for record in ledger.history()]
                self.assertNotIn("abandoned", events)
                self.assertNotIn("quarantined", events)
                self.assertEqual(len([r for r in ledger.history() if r["event"] == "publish_intent"]), 1)
                self.assertEqual(len(authority.calls), calls_before)
                self.assertTrue(transport.releases[release_id]["draft"])
                self.assertEqual(len(transport.releases), 1)
                self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before)
                self.assertEqual(
                    len(requests_for(transport.log, "POST", contains="/assets")),
                    uploads_before,
                )
                # Restoring visibility unblocks the same draft without a duplicate tag, draft or upload.
                transport.hook = None
                transport.repository_permissions["push"] = True
                transport.repository_id = 1
                transport.repository_full_name = "example/plugin"
                authority.fail_phases.clear()
                result = promoter.promote(fixture.request())
                self.assertEqual(result.state, "verified")
                self.assertEqual(len(transport.releases), 1)
                self.assertEqual(len(transport.refs), 1)
                self.assertEqual(len(requests_for(transport.log, "PATCH")), patches_before + 1)
                self.assertEqual(
                    len(requests_for(transport.log, "POST", contains="/assets")),
                    uploads_before,
                )

    def test_dependency_reconcile_checks_verified_release_state_fields_and_assets(self):
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(upstream_fixture)
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
        )
        mutations = (
            "body",
            "name",
            "draft",
            "prerelease",
            "immutable",
            "author",
            "asset_missing",
            "asset_extra",
            "asset_replaced_id",
            "asset_corrupt_bytes",
            "asset_uploader",
            "release_missing",
        )
        for mode in mutations:
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    upstream_transport = FakeGitHubTransport("example/upstream")
                    dependant_transport = FakeGitHubTransport("example/plugin")
                    upstream_promoter = make_promoter(store, upstream_transport, FakeAuthority())
                    upstream_promoter.promote(upstream_fixture.request(repository_id=2))
                    upstream_client = promote.GitHubClient(upstream_transport, token="synthetic-token")
                    provider = promote.StorePrerequisiteProvider(store, [dependency], client=upstream_client)
                    dependant_promoter = make_promoter(
                        store,
                        dependant_transport,
                        FakeAuthority(),
                        prerequisites=provider,
                    )
                    first = dependant_promoter.promote(fixture0.request(repository_id=1))
                    self.assertEqual(first.state, "verified")
                    upstream_ledger = store.open("example/upstream", 2)
                    entry_before = upstream_ledger.read().ledger["entries"][0]
                    release_id = entry_before["release_id"]
                    release = upstream_transport.releases[release_id]
                    asset_ids = sorted(upstream_transport.assets[release_id])
                    asset_id = asset_ids[0]
                    asset_meta = upstream_transport.assets[release_id][asset_id]
                    if mode == "body":
                        release["body"] = "tampered release notes"
                    elif mode == "name":
                        release["name"] = "wrong-name"
                    elif mode == "draft":
                        release["draft"] = True
                    elif mode == "prerelease":
                        release["prerelease"] = False
                    elif mode == "immutable":
                        release["immutable"] = False
                    elif mode == "author":
                        release["author"]["login"] = "attacker"
                    elif mode == "asset_missing":
                        del upstream_transport.assets[release_id][asset_id]
                        upstream_transport.asset_bytes.pop(asset_id, None)
                    elif mode == "asset_extra":
                        upstream_transport.assets[release_id][99999] = {
                            "id": 99999,
                            "name": "foreign.bin",
                            "size": 3,
                            "content_type": "application/octet-stream",
                            "state": "uploaded",
                            "uploader": copy.deepcopy(upstream_transport.publisher),
                        }
                        upstream_transport.asset_bytes[99999] = b"abc"
                    elif mode == "asset_replaced_id":
                        new_id = asset_id + 100000
                        moved = copy.deepcopy(asset_meta)
                        moved["id"] = new_id
                        upstream_transport.assets[release_id][new_id] = moved
                        upstream_transport.asset_bytes[new_id] = upstream_transport.asset_bytes.pop(asset_id)
                        del upstream_transport.assets[release_id][asset_id]
                    elif mode == "asset_corrupt_bytes":
                        original = upstream_transport.asset_bytes[asset_id]
                        upstream_transport.asset_bytes[asset_id] = b"X" * len(original)
                    elif mode == "asset_uploader":
                        asset_meta["uploader"]["login"] = "attacker"
                    elif mode == "release_missing":
                        upstream_transport.releases.pop(release_id)
                        upstream_transport.assets.pop(release_id, None)
                    upstream_before_mutations = len(
                        [
                            item
                            for item in upstream_transport.log
                            if item["method"] in ("POST", "PATCH", "PUT", "DELETE")
                        ]
                    )
                    dependent_before = copy.deepcopy(
                        store.open("example/plugin", 1).read().ledger["entries"]
                    )
                    with self.assertRaises(promote.PrerequisiteError):
                        dependant_promoter.promote(fixture1.request(repository_id=1))
                    self.assertEqual(
                        upstream_ledger.read().ledger["entries"][0]["state"],
                        "quarantined",
                    )
                    self.assertEqual(
                        upstream_ledger.read().ledger["entries"][0]["evidence"],
                        entry_before["evidence"],
                    )
                    with self.assertRaises(promote.ReceiptError):
                        stored_receipt(store, "example/upstream", "beta-v0.0.0")
                    self.assertEqual(
                        store.open("example/plugin", 1).read().ledger["entries"],
                        dependent_before,
                    )
                    self.assertNotIn("beta-v0.0.1", dependant_transport.refs)
                    self.assertEqual(
                        stored_receipt(store, "example/plugin", "beta-v0.0.0"),
                        first.receipt,
                    )
                    self.assertEqual(
                        len(
                            [
                                item
                                for item in upstream_transport.log
                                if item["method"] in ("POST", "PATCH", "PUT", "DELETE")
                            ]
                        ),
                        upstream_before_mutations,
                    )

    def test_dependency_hidden_draft_404_remains_uncertain_without_revocation(self):
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(upstream_fixture)
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
        )
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            upstream_transport = FakeGitHubTransport("example/upstream")
            dependant_transport = FakeGitHubTransport("example/plugin")
            upstream_promoter = make_promoter(store, upstream_transport, FakeAuthority())
            upstream_promoter.promote(upstream_fixture.request(repository_id=2))
            upstream_client = promote.GitHubClient(upstream_transport, token="synthetic-token")
            provider = promote.StorePrerequisiteProvider(store, [dependency], client=upstream_client)
            dependant_promoter = make_promoter(
                store,
                dependant_transport,
                FakeAuthority(),
                prerequisites=provider,
            )
            first = dependant_promoter.promote(fixture0.request(repository_id=1))
            upstream_ledger = store.open("example/upstream", 2)
            entry_before = upstream_ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            # A caller without push access can get 404 for an intact draft and a listing that omits drafts.
            upstream_transport.releases[release_id]["draft"] = True
            upstream_transport.repository_permissions["push"] = False

            def hook(stage, info, *rest):
                if (
                    stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/releases/{release_id}")
                ):
                    return promote.HttpResponse(
                        404,
                        {"content-type": "application/json"},
                        b'{"message":"Not Found"}',
                    )
                return None

            upstream_transport.hook = hook
            with self.assertRaises(promote.UncertainRemoteError):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "verified")
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["evidence"], entry_before["evidence"])
            self.assertEqual(stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"], "verified")
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertNotIn("beta-v0.0.1", dependant_transport.refs)
            self.assertNotIn("quarantined", [r["event"] for r in upstream_ledger.history()])

    def test_dependency_transient_release_read_stays_uncertain_without_revocation(self):
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(upstream_fixture)
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
        )
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            upstream_transport = FakeGitHubTransport("example/upstream")
            dependant_transport = FakeGitHubTransport("example/plugin")
            make_promoter(store, upstream_transport, FakeAuthority()).promote(
                upstream_fixture.request(repository_id=2)
            )
            upstream_client = promote.GitHubClient(upstream_transport, token="synthetic-token")
            provider = promote.StorePrerequisiteProvider(store, [dependency], client=upstream_client)
            dependant_promoter = make_promoter(
                store,
                dependant_transport,
                FakeAuthority(),
                prerequisites=provider,
            )
            first = dependant_promoter.promote(fixture0.request(repository_id=1))
            upstream_ledger = store.open("example/upstream", 2)
            entry_before = upstream_ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            state = {"active": True}

            def hook(stage, info, *rest):
                if (
                    state["active"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/releases/{release_id}")
                ):
                    state["active"] = False
                    return promote.HttpResponse(
                        500,
                        {"content-type": "application/json"},
                        b'{"message":"synthetic outage"}',
                    )
                return None

            upstream_transport.hook = hook
            with self.assertRaises(promote.InterruptedResponse):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "verified")
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["evidence"], entry_before["evidence"])
            self.assertEqual(stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"], "verified")
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertNotIn("beta-v0.0.1", dependant_transport.refs)
            upstream_transport.hook = None
            result = dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(result.state, "verified")

    def test_concurrent_upstream_promotion_cannot_be_revoked_by_stale_dependency_refs(self):
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(upstream_fixture)
        fixture = make_fixture()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            # The dependency ledger exists but has no verified entries before the concurrent promotion.
            store.open("example/upstream", 2)
            upstream_transport = FakeGitHubTransport("example/upstream")
            dependant_transport = FakeGitHubTransport("example/plugin")
            gate = {"started": threading.Event(), "release": threading.Event(), "blocked": False}

            def hook(stage, info, *rest):
                if (
                    stage == "before"
                    and info["method"] == "POST"
                    and info["path"].endswith("/git/tags")
                    and not gate["blocked"]
                ):
                    gate["blocked"] = True
                    gate["started"].set()
                    self.assertTrue(gate["release"].wait(10))

            upstream_transport.hook = hook
            results: dict[str, object] = {}

            def promote_upstream():
                try:
                    results["upstream"] = make_promoter(
                        store, upstream_transport, FakeAuthority()
                    ).promote(upstream_fixture.request(repository_id=2))
                except BaseException as error:  # noqa: BLE001 - asserted below
                    results["upstream_error"] = error

            upstream_thread = threading.Thread(target=promote_upstream)
            upstream_thread.start()
            self.assertTrue(gate["started"].wait(10))

            def promote_dependant():
                try:
                    upstream_client = promote.GitHubClient(upstream_transport, token="synthetic-token")
                    provider = promote.StorePrerequisiteProvider(store, [dependency], client=upstream_client)
                    results["dependant"] = make_promoter(
                        store,
                        dependant_transport,
                        FakeAuthority(),
                        prerequisites=provider,
                    ).promote(fixture.request(repository_id=1))
                except BaseException as error:  # noqa: BLE001 - asserted below
                    results["dependant_error"] = error

            dependant_thread = threading.Thread(target=promote_dependant)
            dependant_thread.start()
            time.sleep(0.1)
            gate["release"].set()
            upstream_thread.join(timeout=10)
            dependant_thread.join(timeout=10)
            self.assertFalse(upstream_thread.is_alive())
            self.assertFalse(dependant_thread.is_alive())
            self.assertNotIn("upstream_error", results)
            self.assertNotIn("dependant_error", results)
            self.assertEqual(results["upstream"].state, "verified")
            self.assertEqual(results["dependant"].state, "verified")
            upstream_ledger = store.open("example/upstream", 2)
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "verified")
            self.assertEqual(stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"], "verified")
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0")["state"], "verified")


class ObservationValidationAndDriftTests(unittest.TestCase):
    def _upstream_dependency_environment(self, directory):
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(upstream_fixture)
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
        )
        store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
        upstream_transport = FakeGitHubTransport("example/upstream")
        dependant_transport = FakeGitHubTransport("example/plugin")
        upstream_result = make_promoter(store, upstream_transport, FakeAuthority()).promote(
            upstream_fixture.request(repository_id=2)
        )
        upstream_client = promote.GitHubClient(upstream_transport, token="synthetic-token")
        provider = promote.StorePrerequisiteProvider(store, [dependency], client=upstream_client)
        dependant_promoter = make_promoter(
            store,
            dependant_transport,
            FakeAuthority(),
            prerequisites=provider,
        )
        first = dependant_promoter.promote(fixture0.request(repository_id=1))
        return (
            store,
            upstream_transport,
            dependant_transport,
            upstream_result,
            upstream_fixture,
            dependency,
            fixture1,
            dependant_promoter,
            first,
        )

    def test_reconcile_verified_receipt_refuses_precomputed_remote_refs(self):
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            upstream_fixture = make_fixture(
                repository="example/upstream",
                tag="beta-v0.0.0",
                version="0.0.0-beta",
                commit=fake_commit("upstream-commit"),
            )
            transport = FakeGitHubTransport("example/upstream")
            make_promoter(store, transport, FakeAuthority()).promote(
                upstream_fixture.request(repository_id=2)
            )
            ledger = store.open("example/upstream", 2)
            entry_before = ledger.read().ledger["entries"][0]
            refs_before = len(transport.log)
            for kwargs in (
                {"remote_refs": []},
                {},
                {"remote_observer": lambda ledger, snapshot, tag: ([], None)},
                {
                    "remote_refs": [],
                    "remote_refs_observer": lambda ledger, snapshot, tag: [],
                    "release_observer": lambda ledger, snapshot, entry: None,
                },
            ):
                with self.assertRaises(promote.ValidationError):
                    store.reconcile_verified_receipt(
                        "example/upstream",
                        "beta-v0.0.0",
                        **kwargs,
                    )
            with self.assertRaises(promote.ValidationError):
                store.reconcile_verified_receipt("example/upstream", "beta-v0.0.0", [])
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
            self.assertEqual(ledger.read().ledger["entries"][0]["evidence"], entry_before["evidence"])
            self.assertEqual(stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"], "verified")
            self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
            self.assertEqual(len(transport.log), refs_before)

    def test_confirmed_moved_tag_quarantines_even_when_release_read_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            (
                store,
                upstream_transport,
                dependant_transport,
                _upstream_result,
                upstream_fixture,
                dependency,
                fixture1,
                dependant_promoter,
                first,
            ) = self._upstream_dependency_environment(directory)
            upstream_ledger = store.open("example/upstream", 2)
            entry_before = upstream_ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            moved = upstream_transport.add_annotated_tag("other", fake_commit("other"))
            upstream_transport.refs["beta-v0.0.0"]["sha"] = moved
            release_reads = {"count": 0}

            def hook(stage, info, *rest):
                if (
                    stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/releases/{release_id}")
                ):
                    release_reads["count"] += 1
                    return promote.HttpResponse(
                        503,
                        {"content-type": "application/json"},
                        b'{"message":"synthetic unavailable"}',
                    )
                return None

            upstream_transport.hook = hook
            with self.assertRaises(promote.PrerequisiteError):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(release_reads["count"], 0)
            self.assertEqual(
                upstream_ledger.read().ledger["entries"][0]["state"],
                "quarantined",
            )
            self.assertEqual(
                upstream_ledger.read().ledger["entries"][0]["evidence"],
                entry_before["evidence"],
            )
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/upstream", "beta-v0.0.0")
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertNotIn("beta-v0.0.1", dependant_transport.refs)

    def test_malformed_successful_observations_do_not_quarantine_verified_release(self):
        targets = (
            "release_object",
            "release_partial",
            "latest_object",
            "release_listing_item",
            "asset_listing_item",
        )
        for target in targets:
            with self.subTest(target=target):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    first = promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry_before = ledger.read().ledger["entries"][0]
                    release_id = entry_before["release_id"]
                    state = {"active": True}

                    def body_for(target=target, release_id=release_id):
                        if target == "release_partial":
                            return json.dumps({"id": release_id}).encode("utf-8")
                        if target == "release_listing_item" or target == "asset_listing_item" or target == "ref_listing_item":
                            return b"[{}]"
                        return b"{}"

                    def hook(stage, info, *rest, target=target, release_id=release_id, state=state):
                        if not state["active"] or stage != "before" or info["method"] != "GET":
                            return None
                        if target in ("release_object", "release_partial"):
                            match = info["path"].endswith(f"/releases/{release_id}")
                        elif target == "latest_object":
                            match = info["path"].endswith("/releases/latest")
                        elif target == "release_listing_item":
                            match = info["path"].endswith("/repos/example/plugin/releases")
                        elif target == "asset_listing_item":
                            match = info["path"].endswith(f"/releases/{release_id}/assets")
                        elif target == "ref_listing_item":
                            match = "/git/matching-refs/tags/" in info["path"]
                        else:
                            match = "/git/tags/" in info["path"]
                        if not match:
                            return None
                        state["active"] = False
                        return promote.HttpResponse(
                            200,
                            {"content-type": "application/json"},
                            body_for(),
                        )

                    transport.hook = hook
                    before = len(transport.log)
                    with self.assertRaises(promote.UncertainRemoteError):
                        promoter.promote(fixture.request())
                    self.assertEqual(requests_for(transport.log[before:], "PATCH"), [])
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "verified")
                    self.assertEqual(entry["evidence"], entry_before["evidence"])
                    self.assertNotIn("quarantined", [record["event"] for record in ledger.history()])
                    self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                    retry = promoter.promote(fixture.request())
                    self.assertEqual(retry.receipt, first.receipt)

    def test_dependency_malformed_observations_stay_uncertain_without_revocation(self):
        modes = (
            "release_empty",
            "latest_empty",
            "asset_empty_item",
            "asset_incomplete",
            "refs_empty_item",
            "tag_object_empty",
        )
        for mode in modes:
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as directory:
                    (
                        store,
                        upstream_transport,
                        dependant_transport,
                        _upstream_result,
                        _upstream_fixture,
                        _dependency,
                        fixture1,
                        dependant_promoter,
                        first,
                    ) = self._upstream_dependency_environment(directory)
                    upstream_ledger = store.open("example/upstream", 2)
                    entry_before = upstream_ledger.read().ledger["entries"][0]
                    release_id = entry_before["release_id"]
                    upstream_receipt = stored_receipt(store, "example/upstream", "beta-v0.0.0")
                    stripped_assets = [
                        {
                            "id": asset["id"],
                            "name": asset["name"],
                            "size": asset["bytes"],
                        }
                        for asset in upstream_receipt["assets"]
                    ]
                    state = {"active": True}

                    def hook(stage, info, *rest, mode=mode, release_id=release_id, state=state):
                        if not state["active"] or stage != "before" or info["method"] != "GET":
                            return None
                        if mode == "release_empty":
                            match = info["path"].endswith(f"/releases/{release_id}")
                            body = b"{}"
                        elif mode == "latest_empty":
                            match = info["path"].endswith("/releases/latest")
                            body = b"{}"
                        elif mode == "asset_empty_item":
                            match = info["path"].endswith(f"/releases/{release_id}/assets")
                            body = b"[{}]"
                        elif mode == "asset_incomplete":
                            match = info["path"].endswith(f"/releases/{release_id}/assets")
                            body = json.dumps(stripped_assets).encode("utf-8")
                        elif mode == "refs_empty_item":
                            match = "/git/matching-refs/tags/" in info["path"]
                            body = b"[{}]"
                        else:
                            match = "/git/tags/" in info["path"]
                            body = b"{}"
                        if not match:
                            return None
                        state["active"] = False
                        return promote.HttpResponse(
                            200,
                            {"content-type": "application/json"},
                            body,
                        )

                    upstream_transport.hook = hook
                    upstream_before_mutations = len(
                        [
                            item
                            for item in upstream_transport.log
                            if item["method"] in ("POST", "PATCH", "PUT", "DELETE")
                        ]
                    )
                    with self.assertRaises(promote.UncertainRemoteError):
                        dependant_promoter.promote(fixture1.request(repository_id=1))
                    self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "verified")
                    self.assertEqual(
                        upstream_ledger.read().ledger["entries"][0]["evidence"],
                        entry_before["evidence"],
                    )
                    self.assertEqual(
                        stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"],
                        "verified",
                    )
                    self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
                    self.assertNotIn("beta-v0.0.1", dependant_transport.refs)
                    self.assertNotIn("quarantined", [r["event"] for r in upstream_ledger.history()])
                    self.assertEqual(
                        len(
                            [
                                item
                                for item in upstream_transport.log
                                if item["method"] in ("POST", "PATCH", "PUT", "DELETE")
                            ]
                        ),
                        upstream_before_mutations,
                    )
                    upstream_transport.hook = None
                    result = dependant_promoter.promote(fixture1.request(repository_id=1))
                    self.assertEqual(result.state, "verified")


class FinalOrderedObservationTests(unittest.TestCase):
    def _upstream_dependency_environment(self, directory):
        return ObservationValidationAndDriftTests()._upstream_dependency_environment(directory)

    def test_public_verified_receipt_requires_fresh_remote_reconciliation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            upstream_fixture = make_fixture(
                repository="example/upstream",
                tag="beta-v0.0.0",
                version="0.0.0-beta",
                commit=fake_commit("upstream-commit"),
            )
            transport = FakeGitHubTransport("example/upstream")
            make_promoter(store, transport, FakeAuthority()).promote(
                upstream_fixture.request(repository_id=2)
            )
            ledger = store.open("example/upstream", 2)
            entry_before = ledger.read().ledger["entries"][0]
            with self.assertRaises(promote.ValidationError):
                store.verified_receipt("example/upstream", "beta-v0.0.0")
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
            moved = transport.add_annotated_tag("other", fake_commit("other"))
            transport.refs["beta-v0.0.0"]["sha"] = moved
            client = promote.GitHubClient(transport, token="synthetic-token")
            with self.assertRaises(promote.ReceiptError):
                store.verified_receipt("example/upstream", "beta-v0.0.0", client=client)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            self.assertEqual(ledger.read().ledger["entries"][0]["evidence"], entry_before["evidence"])
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/upstream", "beta-v0.0.0")

    def test_release_observer_typed_results_drive_auth_drift_and_inconclusion(self):
        for mode in ("none", "string", "inconclusive", "drift"):
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    upstream_fixture = make_fixture(
                        repository="example/upstream",
                        tag="beta-v0.0.0",
                        version="0.0.0-beta",
                        commit=fake_commit("upstream-commit"),
                    )
                    transport = FakeGitHubTransport("example/upstream")
                    make_promoter(store, transport, FakeAuthority()).promote(
                        upstream_fixture.request(repository_id=2)
                    )
                    ledger = store.open("example/upstream", 2)
                    entry_before = ledger.read().ledger["entries"][0]
                    client = promote.GitHubClient(transport, token="synthetic-token")

                    def refs_observer(ledger_arg, snapshot, tag):
                        entry = next(
                            item
                            for item in snapshot.ledger["entries"]
                            if item["tag"] == tag
                        )
                        return client.observe_beta_remote_refs(
                            ledger_arg.repository,
                            expected_entries={tag: entry},
                        )

                    if mode == "none":
                        release_observer = lambda ledger_arg, snapshot, entry: None
                        expected = promote.UncertainRemoteError
                    elif mode == "string":
                        release_observer = lambda ledger_arg, snapshot, entry: "typed-looking drift string"
                        expected = promote.UncertainRemoteError
                    elif mode == "inconclusive":
                        release_observer = lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                            "inconclusive", "fresh observation unavailable"
                        )
                        expected = promote.UncertainRemoteError
                    else:
                        release_observer = lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                            "drift", "typed synthetic release drift"
                        )
                        expected = promote.ReceiptError
                    with self.assertRaises(expected):
                        store.reconcile_verified_receipt(
                            "example/upstream",
                            "beta-v0.0.0",
                            remote_refs_observer=refs_observer,
                            release_observer=release_observer,
                        )
                    entry_after = ledger.read().ledger["entries"][0]
                    if mode == "drift":
                        self.assertEqual(entry_after["state"], "quarantined")
                        self.assertEqual(entry_after["evidence"], entry_before["evidence"])
                        with self.assertRaises(promote.ReceiptError):
                            stored_receipt(store, "example/upstream", "beta-v0.0.0")
                    else:
                        self.assertEqual(entry_after["state"], "verified")
                        self.assertEqual(entry_after["evidence"], entry_before["evidence"])
                        self.assertEqual(
                            stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"],
                            "verified",
                        )
                        self.assertNotIn(
                            "quarantined",
                            [record["event"] for record in ledger.history()],
                        )

    def test_moved_ref_revoked_before_unrelated_tag_object_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            (
                store,
                upstream_transport,
                dependant_transport,
                _upstream_result,
                _upstream_fixture,
                _dependency,
                fixture1,
                dependant_promoter,
                first,
            ) = self._upstream_dependency_environment(directory)
            upstream_ledger = store.open("example/upstream", 2)
            entry_before = upstream_ledger.read().ledger["entries"][0]
            moved = upstream_transport.add_annotated_tag("other", fake_commit("other"))
            upstream_transport.refs["beta-v0.0.0"]["sha"] = moved
            upstream_transport.add_annotated_tag("beta-v0.0.9", fake_commit("unrelated"))
            tag_reads = {"count": 0}

            def hook(stage, info, *rest):
                if stage == "before" and info["method"] == "GET" and "/git/tags/" in info["path"]:
                    tag_reads["count"] += 1
                    return promote.HttpResponse(
                        503,
                        {"content-type": "application/json"},
                        b'{"message":"synthetic unavailable"}',
                    )
                return None

            upstream_transport.hook = hook
            with self.assertRaises(promote.PrerequisiteError):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(tag_reads["count"], 0)
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "quarantined")
            self.assertEqual(
                upstream_ledger.read().ledger["entries"][0]["evidence"],
                entry_before["evidence"],
            )
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/upstream", "beta-v0.0.0")
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertNotIn("beta-v0.0.1", dependant_transport.refs)

    def test_tag_get_response_must_match_requested_sha(self):
        for mode in ("wrong_sha", "missing_sha"):
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    first = promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry_before = ledger.read().ledger["entries"][0]
                    expected_sha = entry_before["tag_object"]
                    state = {"active": True}

                    def hook(stage, info, *rest, mode=mode, expected_sha=expected_sha, state=state):
                        if (
                            not state["active"]
                            or stage != "before"
                            or info["method"] != "GET"
                            or not info["path"].endswith(f"/git/tags/{expected_sha}")
                        ):
                            return None
                        state["active"] = False
                        tag_object = copy.deepcopy(transport.tag_objects[expected_sha])
                        if mode == "wrong_sha":
                            tag_object["sha"] = fake_commit("wrong-tag-sha")
                        else:
                            tag_object.pop("sha", None)
                        return promote.HttpResponse(
                            200,
                            {"content-type": "application/json"},
                            json.dumps(tag_object).encode("utf-8"),
                        )

                    transport.hook = hook
                    with self.assertRaises(promote.ReconciliationError):
                        promoter.promote(fixture.request())
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "verified")
                    self.assertEqual(entry["evidence"], entry_before["evidence"])
                    self.assertNotIn("quarantined", [r["event"] for r in ledger.history()])
                    self.assertIn("remote_ref_quarantined", [r["event"] for r in ledger.history()])
                    self.assertEqual(
                        stored_receipt(store, "example/plugin", "beta-v0.0.0"),
                        first.receipt,
                    )
                    transport.hook = None
                    with self.assertRaises(promote.QuarantineError):
                        promoter.promote(fixture.request())

    def test_release_id_mismatch_on_get_is_malformed_not_proven_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            (
                store,
                upstream_transport,
                dependant_transport,
                _upstream_result,
                _upstream_fixture,
                _dependency,
                fixture1,
                dependant_promoter,
                first,
            ) = self._upstream_dependency_environment(directory)
            upstream_ledger = store.open("example/upstream", 2)
            entry_before = upstream_ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            state = {"active": True}

            def hook(stage, info, *rest):
                if (
                    state["active"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/releases/{release_id}")
                ):
                    state["active"] = False
                    release = copy.deepcopy(upstream_transport.releases[release_id])
                    release["id"] = release_id + 100000
                    return promote.HttpResponse(
                        200,
                        {"content-type": "application/json"},
                        json.dumps(release).encode("utf-8"),
                    )
                return None

            upstream_transport.hook = hook
            with self.assertRaises(promote.UncertainRemoteError):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "verified")
            self.assertEqual(
                upstream_ledger.read().ledger["entries"][0]["evidence"],
                entry_before["evidence"],
            )
            self.assertEqual(
                stored_receipt(store, "example/upstream", "beta-v0.0.0")["state"],
                "verified",
            )
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertNotIn("beta-v0.0.1", dependant_transport.refs)
            self.assertNotIn("quarantined", [r["event"] for r in upstream_ledger.history()])
            upstream_transport.hook = None
            result = dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(result.state, "verified")

    def test_asset_observation_completeness_precedes_extra_set_quarantine(self):
        # Dependency reconciliation: malformed extra asset stays inconclusive.
        with tempfile.TemporaryDirectory() as directory:
            (
                store,
                upstream_transport,
                dependant_transport,
                _upstream_result,
                _upstream_fixture,
                _dependency,
                fixture1,
                dependant_promoter,
                first,
            ) = self._upstream_dependency_environment(directory)
            upstream_ledger = store.open("example/upstream", 2)
            entry_before = upstream_ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            state = {"active": True}

            def hook(stage, info, *rest):
                if (
                    state["active"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/releases/{release_id}/assets")
                ):
                    state["active"] = False
                    assets = [
                        copy.deepcopy(meta)
                        for meta in upstream_transport.assets[release_id].values()
                    ]
                    assets.append({"id": 99999, "name": "extra.bin", "size": 1})
                    return promote.HttpResponse(
                        200,
                        {"content-type": "application/json"},
                        json.dumps(assets).encode("utf-8"),
                    )
                return None

            upstream_transport.hook = hook
            with self.assertRaises(promote.UncertainRemoteError):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "verified")
            self.assertEqual(
                upstream_ledger.read().ledger["entries"][0]["evidence"],
                entry_before["evidence"],
            )
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertNotIn("quarantined", [r["event"] for r in upstream_ledger.history()])
            upstream_transport.hook = None
            result = dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(result.state, "verified")
        # Live verification: malformed extra asset stays inconclusive instead of quarantining.
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            state = {"active": True}

            def live_hook(stage, info, *rest):
                if (
                    state["active"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/releases/{release_id}/assets")
                ):
                    state["active"] = False
                    assets = [
                        copy.deepcopy(meta)
                        for meta in transport.assets[release_id].values()
                    ]
                    assets.append({"id": 99999, "name": "extra.bin", "size": 1})
                    return promote.HttpResponse(
                        200,
                        {"content-type": "application/json"},
                        json.dumps(assets).encode("utf-8"),
                    )
                return None

            transport.hook = live_hook
            with self.assertRaises(promote.UncertainRemoteError):
                promoter.promote(fixture.request())
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "verified")
            self.assertEqual(entry["evidence"], entry_before["evidence"])
            self.assertNotIn("quarantined", [r["event"] for r in ledger.history()])
            self.assertEqual(
                stored_receipt(store, "example/plugin", "beta-v0.0.0"),
                first.receipt,
            )
            retry = promoter.promote(fixture.request())
            self.assertEqual(retry.receipt, first.receipt)

    def test_asset_metadata_drift_precedes_earlier_download_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            (
                store,
                upstream_transport,
                dependant_transport,
                _upstream_result,
                upstream_fixture,
                _dependency,
                fixture1,
                dependant_promoter,
                first,
            ) = self._upstream_dependency_environment(directory)
            upstream_ledger = store.open("example/upstream", 2)
            entry_before = upstream_ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            receipt = stored_receipt(store, "example/upstream", "beta-v0.0.0")
            last_asset = sorted(receipt["assets"], key=lambda item: item["name"])[-1]
            # Mutate a later expected asset's identity metadata while every asset download fails.
            asset_id = last_asset["id"]
            upstream_transport.assets[release_id][asset_id]["id"] = asset_id + 500000
            upstream_transport.assets[release_id][asset_id]["name"] = last_asset["name"]
            download_reads = {"count": 0}

            def hook(stage, info, *rest):
                if stage == "before" and info["method"] == "GET" and "/releases/assets/" in info["path"]:
                    download_reads["count"] += 1
                    return promote.HttpResponse(
                        503,
                        {"content-type": "application/json"},
                        b'{"message":"synthetic unavailable"}',
                    )
                return None

            upstream_transport.hook = hook
            with self.assertRaises(promote.PrerequisiteError):
                dependant_promoter.promote(fixture1.request(repository_id=1))
            self.assertEqual(download_reads["count"], 0)
            self.assertEqual(upstream_ledger.read().ledger["entries"][0]["state"], "quarantined")
            self.assertEqual(
                upstream_ledger.read().ledger["entries"][0]["evidence"],
                entry_before["evidence"],
            )
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/upstream", "beta-v0.0.0")
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first.receipt)
            self.assertNotIn("beta-v0.0.1", dependant_transport.refs)


class PerRefOutcomeAndAssetOrderTests(unittest.TestCase):
    def _two_verified_patches(self, directory):
        store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
            notes_feature="Second verified patch.",
        )
        transport = FakeGitHubTransport()
        promoter = make_promoter(store, transport, FakeAuthority())
        first0 = promoter.promote(fixture0.request())
        first1 = promoter.promote(fixture1.request())
        return store, fixture0, fixture1, transport, promoter, first0, first1

    def test_malformed_and_moved_expected_refs_revoke_only_confirmed_drift_both_orders(self):
        for malformed_order, moved_order in (("first", "second"), ("second", "first")):
            with self.subTest(malformed=malformed_order, moved=moved_order):
                with tempfile.TemporaryDirectory() as directory:
                    (
                        store,
                        fixture0,
                        fixture1,
                        transport,
                        promoter,
                        first0,
                        first1,
                    ) = self._two_verified_patches(directory)
                    tags = {"first": "beta-v0.0.0", "second": "beta-v0.0.1"}
                    malformed_tag = tags[malformed_order]
                    moved_tag = tags[moved_order]
                    malformed_sha = fake_commit("other")
                    # Duplicate raw beta matching-ref entry with a malformed shape makes the expected ref ambiguous.
                    malformed_entry = {
                        "ref": f"refs/tags/{malformed_tag}",
                        "object": {"sha": "not-a-sha", "type": "tag"},
                    }
                    moved_object = transport.add_annotated_tag("other", fake_commit("moved-target"))
                    transport.refs[moved_tag]["sha"] = moved_object
                    state = {"malformed": malformed_entry}

                    def raw_hook(stage, info, *rest, transport=transport, state=state):
                        if (
                            stage == "before"
                            and info["method"] == "GET"
                            and "/git/matching-refs/tags/" in info["path"]
                        ):
                            items = []
                            for name in sorted(transport.refs):
                                if name == state["malformed"]["ref"].split("refs/tags/")[1]:
                                    items.append(copy.deepcopy(state["malformed"]))
                                else:
                                    ref = transport.refs[name]
                                    items.append(
                                        {
                                            "ref": f"refs/tags/{name}",
                                            "object": {"sha": ref["sha"], "type": ref["type"]},
                                        }
                                    )
                            return promote.HttpResponse(
                                200,
                                {"content-type": "application/json"},
                                json.dumps(items).encode("utf-8"),
                            )
                        return None

                    transport.hook = raw_hook
                    ledger = store.open("example/plugin", 1)
                    entry_before = {
                        entry["tag"]: copy.deepcopy(entry)
                        for entry in ledger.read().ledger["entries"]
                    }
                    with self.assertRaises(promote.ReconciliationError):
                        promoter.promote(fixture1.request())
                    entries = {entry["tag"]: entry for entry in ledger.read().ledger["entries"]}
                    moved_entry = entries[moved_tag]
                    unresolved_entry = entries[malformed_tag]
                    self.assertEqual(moved_entry["state"], "quarantined")
                    self.assertEqual(moved_entry["evidence"], entry_before[moved_tag]["evidence"])
                    with self.assertRaises(promote.ReceiptError):
                        stored_receipt(store, "example/plugin", moved_tag)
                    self.assertEqual(unresolved_entry["state"], "verified")
                    self.assertEqual(unresolved_entry["evidence"], entry_before[malformed_tag]["evidence"])
                    expected_receipt = first0.receipt if malformed_tag == "beta-v0.0.0" else first1.receipt
                    self.assertEqual(
                        stored_receipt(store, "example/plugin", malformed_tag),
                        expected_receipt,
                    )

    def test_duplicate_expected_refs_are_ambiguous_and_do_not_revoke(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            ref = copy.deepcopy(transport.refs["beta-v0.0.0"])
            moved = transport.add_annotated_tag("other", fake_commit("other"))
            duplicate_payload = [
                {
                    "ref": "refs/tags/beta-v0.0.0",
                    "object": {"sha": moved, "type": "tag"},
                },
                {
                    "ref": "refs/tags/beta-v0.0.0",
                    "object": {"sha": ref["sha"], "type": "tag"},
                },
            ]

            def hook(stage, info, *rest):
                if (
                    stage == "before"
                    and info["method"] == "GET"
                    and "/git/matching-refs/tags/" in info["path"]
                ):
                    return promote.HttpResponse(
                        200,
                        {"content-type": "application/json"},
                        json.dumps(duplicate_payload).encode("utf-8"),
                    )
                return None

            transport.hook = hook
            with self.assertRaises(promote.ReconciliationError):
                promoter.promote(fixture.request())
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "verified")
            self.assertEqual(entry["evidence"], entry_before["evidence"])
            self.assertNotIn("quarantined", [r["event"] for r in ledger.history()])
            self.assertIn("remote_ref_quarantined", [r["event"] for r in ledger.history()])
            self.assertEqual(
                stored_receipt(store, "example/plugin", "beta-v0.0.0"),
                first.receipt,
            )

    def test_unrelated_tag_object_failure_does_not_mask_embedded_name_or_peeled_drift(self):
        for mode in ("embedded_name", "peeled_commit"):
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry_before = ledger.read().ledger["entries"][0]
                    expected_sha = entry_before["tag_object"]
                    unrelated = transport.add_annotated_tag("beta-v0.0.9", fake_commit("unrelated"))
                    reads = {"unrelated": 0}

                    def hook(
                        stage,
                        info,
                        *rest,
                        mode=mode,
                        expected_sha=expected_sha,
                        unrelated=unrelated,
                        reads=reads,
                    ):
                        if stage != "before" or info["method"] != "GET" or "/git/tags/" not in info["path"]:
                            return None
                        if info["path"].endswith(f"/git/tags/{unrelated}"):
                            reads["unrelated"] += 1
                            return promote.HttpResponse(
                                503,
                                {"content-type": "application/json"},
                                b'{"message":"synthetic unrelated failure"}',
                            )
                        if info["path"].endswith(f"/git/tags/{expected_sha}"):
                            tag_object = copy.deepcopy(transport.tag_objects[expected_sha])
                            if mode == "embedded_name":
                                tag_object["tag"] = "wrong-embedded-name"
                            else:
                                tag_object["object"]["sha"] = fake_commit("different-target")
                            return promote.HttpResponse(
                                200,
                                {"content-type": "application/json"},
                                json.dumps(tag_object).encode("utf-8"),
                            )
                        return None

                    transport.hook = hook
                    with self.assertRaises(promote.ReconciliationError):
                        promoter.promote(fixture.request())
                    self.assertEqual(reads["unrelated"], 0)
                    entry = ledger.read().ledger["entries"][0]
                    self.assertEqual(entry["state"], "quarantined")
                    self.assertEqual(entry["evidence"], entry_before["evidence"])
                    with self.assertRaises(promote.ReceiptError):
                        stored_receipt(store, "example/plugin", "beta-v0.0.0")

    def test_same_size_digest_uploader_asset_id_replacement_quarantines_before_download(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            release_id = entry_before["release_id"]
            asset_id = next(iter(transport.assets[release_id]))
            original = copy.deepcopy(transport.assets[release_id][asset_id])
            replacement_id = asset_id + 999999
            replacement = copy.deepcopy(original)
            replacement["id"] = replacement_id
            # Same size, same digest, same uploader/state; only the asset ID differs.
            transport.assets[release_id][replacement_id] = replacement
            transport.asset_bytes[replacement_id] = transport.asset_bytes[asset_id]
            del transport.assets[release_id][asset_id]
            del transport.asset_bytes[asset_id]
            download_reads = {"count": 0}

            def hook(stage, info, *rest):
                if stage == "before" and info["method"] == "GET" and "/releases/assets/" in info["path"]:
                    download_reads["count"] += 1
                    return promote.HttpResponse(
                        503,
                        {"content-type": "application/json"},
                        b'{"message":"synthetic unavailable"}',
                    )
                return None

            transport.hook = hook
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            self.assertEqual(download_reads["count"], 0)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(entry["evidence"], entry_before["evidence"])
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/plugin", "beta-v0.0.0")


class FinalOutcomeAndMultiDriftTests(unittest.TestCase):
    def _verified_upstream(self, directory):
        store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
        upstream_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        transport = FakeGitHubTransport("example/upstream")
        make_promoter(store, transport, FakeAuthority()).promote(
            upstream_fixture.request(repository_id=2)
        )
        return store, transport

    def _two_verified_patches(self, directory):
        store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
        fixture0 = make_fixture()
        fixture1 = make_fixture(
            tag="beta-v0.0.1",
            version="0.0.1-beta",
            commit=fake_commit("commit:patch1"),
            notes_feature="Second verified patch.",
        )
        transport = FakeGitHubTransport()
        promoter = make_promoter(store, transport, FakeAuthority())
        first0 = promoter.promote(fixture0.request())
        first1 = promoter.promote(fixture1.request())
        return store, fixture0, fixture1, transport, promoter, first0, first1

    def test_injected_prerequisite_malformed_refs_do_not_revoke_valid_receipt(self):
        for mode in ("none", "partial_name", "missing_tag_name", "null_tag_name"):
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as directory:
                    store, _transport = self._verified_upstream(directory)
                    ledger = store.open("example/upstream", 2)
                    entry_before = ledger.read().ledger["entries"][0]
                    first = stored_receipt(store, "example/upstream", "beta-v0.0.0")
                    if mode == "none":
                        malformed_refs = [None]
                    elif mode == "partial_name":
                        malformed_refs = [{"name": "beta-v0.0.0"}]
                    else:
                        base_ref = {
                            "name": "beta-v0.0.0",
                            "object_type": "tag",
                            "object_id": entry_before["tag_object"],
                            "peeled_commit": entry_before["commit"],
                        }
                        if mode == "null_tag_name":
                            base_ref["tag_name"] = None
                        malformed_refs = [base_ref]
                    provider = promote.StorePrerequisiteProvider(
                        store,
                        [],
                        remote_refs_provider=lambda repository, malformed_refs=malformed_refs: copy.deepcopy(
                            malformed_refs
                        ),
                    )
                    with self.assertRaises(promote.UncertainRemoteError):
                        store.reconcile_verified_receipt(
                            "example/upstream",
                            "beta-v0.0.0",
                            remote_refs_observer=provider._observe_refs,
                            release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                "intact"
                            ),
                        )
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                    self.assertEqual(
                        ledger.read().ledger["entries"][0]["evidence"],
                        entry_before["evidence"],
                    )
                    self.assertNotIn(
                        "quarantined",
                        [record["event"] for record in ledger.history()],
                    )
                    self.assertEqual(
                        stored_receipt(store, "example/upstream", "beta-v0.0.0"),
                        first,
                    )

    def test_typed_ref_observation_requires_validated_target_outcome(self):
        with tempfile.TemporaryDirectory() as directory:
            store, transport = self._verified_upstream(directory)
            ledger = store.open("example/upstream", 2)
            entry_before = ledger.read().ledger["entries"][0]
            first = stored_receipt(store, "example/upstream", "beta-v0.0.0")
            valid_ref = {
                "name": "beta-v0.0.0",
                "object_type": "tag",
                "object_id": entry_before["tag_object"],
                "peeled_commit": entry_before["commit"],
                "tag_name": "beta-v0.0.0",
            }
            observations = (
                promote.BetaRefObservation([], {}, None),
                promote.BetaRefObservation(
                    [],
                    {"beta-v0.0.0": promote.RefOutcome("observed", ref=valid_ref)},
                    None,
                ),
                promote.BetaRefObservation(
                    [],
                    {"beta-v0.0.0": promote.RefOutcome("inconclusive", reason="malformed")},
                    None,
                ),
                promote.BetaRefObservation(
                    [],
                    {"other": promote.RefOutcome("inconclusive", reason="unrelated")},
                    None,
                ),
            )
            for observation in observations:
                with self.assertRaises(promote.UncertainRemoteError):
                    store.reconcile_verified_receipt(
                        "example/upstream",
                        "beta-v0.0.0",
                        remote_refs_observer=lambda ledger_arg, snapshot, tag, observation=observation: observation,
                        release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                            "intact"
                        ),
                    )
                self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                self.assertEqual(
                    ledger.read().ledger["entries"][0]["evidence"],
                    entry_before["evidence"],
                )
                self.assertNotIn(
                    "quarantined",
                    [record["event"] for record in ledger.history()],
                )
                self.assertEqual(
                    stored_receipt(store, "example/upstream", "beta-v0.0.0"),
                    first,
                )

    def test_all_confirmed_tag_drifts_reconcile_in_one_pass_both_orders(self):
        for prequarantine_order in ("first", "second"):
            with self.subTest(prequarantine=prequarantine_order):
                with tempfile.TemporaryDirectory() as directory:
                    (
                        store,
                        fixture0,
                        fixture1,
                        transport,
                        promoter,
                        first0,
                        first1,
                    ) = self._two_verified_patches(directory)
                    ledger = store.open("example/plugin", 1)
                    tags = {"first": "beta-v0.0.0", "second": "beta-v0.0.1"}
                    pre_tag = tags[prequarantine_order]
                    later_tag = tags["second" if prequarantine_order == "first" else "first"]
                    moved_pre = transport.add_annotated_tag("other-pre", fake_commit("moved-pre"))
                    transport.refs[pre_tag]["sha"] = moved_pre
                    # Pre-quarantine one tag, then drift the other and reconcile in one pass.
                    with self.assertRaises(promote.PromotionError):
                        promoter.promote(fixture1.request())
                    entries = {entry["tag"]: entry for entry in ledger.read().ledger["entries"]}
                    self.assertEqual(entries[pre_tag]["state"], "quarantined")
                    self.assertEqual(entries[later_tag]["state"], "verified")
                    evidence_before = {
                        tag: copy.deepcopy(entry["evidence"]) for tag, entry in entries.items()
                    }
                    moved_later = transport.add_annotated_tag("other-later", fake_commit("moved-later"))
                    transport.refs[later_tag]["sha"] = moved_later
                    quarantine_events_before = len(
                        [record for record in ledger.history() if record["event"] == "quarantined"]
                    )
                    with self.assertRaises(promote.PromotionError):
                        promoter.promote(fixture0.request() if later_tag == "beta-v0.0.0" else fixture1.request())
                    entries_after = {
                        entry["tag"]: entry for entry in ledger.read().ledger["entries"]
                    }
                    for tag in ("beta-v0.0.0", "beta-v0.0.1"):
                        self.assertEqual(entries_after[tag]["state"], "quarantined")
                        self.assertEqual(entries_after[tag]["evidence"], evidence_before[tag])
                        with self.assertRaises(promote.ReceiptError):
                            stored_receipt(store, "example/plugin", tag)
                    quarantine_events_after = [
                        record for record in ledger.history() if record["event"] == "quarantined"
                    ]
                    self.assertEqual(
                        len(quarantine_events_after),
                        quarantine_events_before + 2,
                    )
                    self.assertEqual(
                        {record["details"]["tag"] for record in quarantine_events_after[-2:]},
                        {"beta-v0.0.0", "beta-v0.0.1"},
                    )
                    # Re-reading persisted ledger state from a fresh handle preserves both quarantines.
                    reopened = store.open("example/plugin", 1)
                    self.assertEqual(
                        [entry["state"] for entry in reopened.read().ledger["entries"]],
                        ["quarantined", "quarantined"],
                    )

    def test_two_fresh_tag_drifts_reconcile_in_single_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            (
                store,
                fixture0,
                fixture1,
                transport,
                promoter,
                first0,
                first1,
            ) = self._two_verified_patches(directory)
            ledger = store.open("example/plugin", 1)
            entries_before = {
                entry["tag"]: copy.deepcopy(entry) for entry in ledger.read().ledger["entries"]
            }
            moved0 = transport.add_annotated_tag("other-0", fake_commit("moved-0"))
            moved1 = transport.add_annotated_tag("other-1", fake_commit("moved-1"))
            transport.refs["beta-v0.0.0"]["sha"] = moved0
            transport.refs["beta-v0.0.1"]["sha"] = moved1
            with self.assertRaises(promote.PromotionError):
                promoter.promote(fixture1.request())
            entries_after = {
                entry["tag"]: entry for entry in ledger.read().ledger["entries"]
            }
            for tag, entry_before in entries_before.items():
                self.assertEqual(entries_after[tag]["state"], "quarantined")
                self.assertEqual(entries_after[tag]["evidence"], entry_before["evidence"])
                with self.assertRaises(promote.ReceiptError):
                    stored_receipt(store, "example/plugin", tag)
            quarantine_events = [
                record for record in ledger.history() if record["event"] == "quarantined"
            ]
            self.assertEqual(
                {record["details"]["tag"] for record in quarantine_events},
                {"beta-v0.0.0", "beta-v0.0.1"},
            )


class OutcomeConsistencyBeforeWriteTests(unittest.TestCase):
    def _verified_upstream(self, directory):
        return FinalOutcomeAndMultiDriftTests()._verified_upstream(directory)

    def _two_verified_patches(self, directory):
        return FinalOutcomeAndMultiDriftTests()._two_verified_patches(directory)

    def test_store_reconcile_checks_outcome_consistency_before_revoking(self):
        cases = (
            ("observed", "matching", "authenticate"),
            ("observed", "multiple", "uncertain"),
            ("observed", "absent", "uncertain"),
            ("observed", "moved_mismatch", "uncertain"),
            ("observed", "malformed", "uncertain"),
            ("drift", "matching", "uncertain"),
            ("drift", "moved_matching", "revoke"),
            ("drift", "multiple", "uncertain"),
            ("drift", "absent", "revoke"),
            ("drift", "malformed", "uncertain"),
            ("inconclusive", "matching", "uncertain"),
            ("inconclusive", "multiple", "uncertain"),
            ("inconclusive", "absent", "uncertain"),
            ("inconclusive", "malformed", "uncertain"),
        )
        for kind, refs_mode, expected in cases:
            with self.subTest(kind=kind, refs_mode=refs_mode):
                with tempfile.TemporaryDirectory() as directory:
                    store, _transport = self._verified_upstream(directory)
                    ledger = store.open("example/upstream", 2)
                    entry = ledger.read().ledger["entries"][0]
                    tag = entry["tag"]
                    first = stored_receipt(store, "example/upstream", tag)
                    entry_before = ledger.read().ledger["entries"][0]
                    good_ref = {
                        "name": tag,
                        "object_type": "tag",
                        "object_id": entry["tag_object"],
                        "peeled_commit": entry["commit"],
                        "tag_name": tag,
                    }
                    moved_ref = {
                        **good_ref,
                        "object_id": fake_commit("moved-consistent-drift"),
                    }
                    malformed_ref = {
                        "name": tag,
                        "object_type": "tag",
                        "object_id": entry["tag_object"],
                        "peeled_commit": entry["commit"],
                    }
                    if kind == "observed":
                        outcome = promote.RefOutcome("observed", ref=good_ref)
                        if refs_mode == "matching":
                            refs = [good_ref]
                        elif refs_mode == "multiple":
                            refs = [good_ref, good_ref]
                        elif refs_mode == "absent":
                            refs = []
                        elif refs_mode == "malformed":
                            refs = [malformed_ref]
                        else:
                            refs = [moved_ref]
                    elif kind == "drift":
                        outcome = promote.RefOutcome("drift", reason="synthetic drift")
                        if refs_mode == "matching":
                            refs = [good_ref]
                        elif refs_mode == "moved_matching":
                            refs = [moved_ref]
                        elif refs_mode == "multiple":
                            refs = [moved_ref, moved_ref]
                        elif refs_mode == "malformed":
                            refs = [malformed_ref]
                        else:
                            refs = []
                    else:
                        outcome = promote.RefOutcome("inconclusive", reason="synthetic inconclusive")
                        if refs_mode == "matching":
                            refs = [good_ref]
                        elif refs_mode == "multiple":
                            refs = [good_ref, good_ref]
                        elif refs_mode == "malformed":
                            refs = [malformed_ref]
                        else:
                            refs = []
                    # Build observations directly for duplicate/malformed/absent consistency tests.
                    observation = promote.BetaRefObservation(
                        refs,
                        {tag: outcome},
                        None,
                    )
                    if expected == "authenticate":
                        result = store.reconcile_verified_receipt(
                            "example/upstream",
                            tag,
                            remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation=observation: observation,
                            release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                "intact"
                            ),
                        )
                        self.assertEqual(result, first)
                        self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                    elif expected == "revoke":
                        with self.assertRaises(promote.ReceiptError):
                            store.reconcile_verified_receipt(
                                "example/upstream",
                                tag,
                                remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation=observation: observation,
                                release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                    "intact"
                                ),
                            )
                        self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
                        self.assertEqual(
                            ledger.read().ledger["entries"][0]["evidence"],
                            entry_before["evidence"],
                        )
                        with self.assertRaises(promote.ReceiptError):
                            stored_receipt(store, "example/upstream", tag)
                    else:
                        with self.assertRaises(promote.UncertainRemoteError):
                            store.reconcile_verified_receipt(
                                "example/upstream",
                                tag,
                                remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation=observation: observation,
                                release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                    "intact"
                                ),
                            )
                        self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                        self.assertEqual(
                            ledger.read().ledger["entries"][0]["evidence"],
                            entry_before["evidence"],
                        )
                        self.assertNotIn(
                            "quarantined",
                            [record["event"] for record in ledger.history()],
                        )
                        self.assertEqual(stored_receipt(store, "example/upstream", tag), first)

    def test_release_promote_consistency_checks_precede_multi_drift_writes(self):
        for inconsistent_order in ("first", "second"):
            for mode in ("contradictory", "malformed"):
                with self.subTest(inconsistent=inconsistent_order, mode=mode):
                    with tempfile.TemporaryDirectory() as directory:
                        (
                            store,
                            fixture0,
                            fixture1,
                            transport,
                            promoter,
                            first0,
                            first1,
                        ) = self._two_verified_patches(directory)
                        ledger = store.open("example/plugin", 1)
                        snapshot = ledger.read()
                        entries = {entry["tag"]: entry for entry in snapshot.ledger["entries"]}
                        good = {
                            tag: {
                                "name": tag,
                                "object_type": "tag",
                                "object_id": entry["tag_object"],
                                "peeled_commit": entry["commit"],
                                "tag_name": tag,
                            }
                            for tag, entry in entries.items()
                        }
                        moved = {
                            tag: {
                                **ref,
                                "object_id": fake_commit(f"moved-{tag}"),
                            }
                            for tag, ref in good.items()
                        }
                        tags = {"first": "beta-v0.0.0", "second": "beta-v0.0.1"}
                        consistent_tag = tags["second" if inconsistent_order == "first" else "first"]
                        inconsistent_tag = tags[inconsistent_order]
                        if mode == "contradictory":
                            inconsistent_ref = good[inconsistent_tag]
                        else:
                            inconsistent_ref = {
                                "name": inconsistent_tag,
                                "object_type": "tag",
                                "object_id": entries[inconsistent_tag]["tag_object"],
                                "peeled_commit": entries[inconsistent_tag]["commit"],
                            }
                        observation = promote.BetaRefObservation(
                            [moved[consistent_tag], inconsistent_ref],
                            {
                                consistent_tag: promote.RefOutcome(
                                    "drift", reason="consistent synthetic drift"
                                ),
                                inconsistent_tag: promote.RefOutcome(
                                    "drift", reason="contradictory synthetic drift"
                                ),
                            },
                            None,
                        )
                        expected_entries = {tag: entries[tag] for tag in ("beta-v0.0.0", "beta-v0.0.1")}
                        with mock.patch.object(
                            promoter.client,
                            "observe_beta_remote_refs",
                            return_value=observation,
                        ):
                            with self.assertRaises(promote.TagDriftError):
                                promoter._observed_remote_refs(
                                    ledger,
                                    snapshot,
                                    "example/plugin",
                                    expected_entries,
                                )
                        entries_after = {
                            entry["tag"]: entry for entry in ledger.read().ledger["entries"]
                        }
                        self.assertEqual(entries_after[consistent_tag]["state"], "quarantined")
                        self.assertEqual(
                            entries_after[consistent_tag]["evidence"],
                            entries[consistent_tag]["evidence"],
                        )
                        self.assertEqual(entries_after[inconsistent_tag]["state"], "verified")
                        self.assertEqual(
                            entries_after[inconsistent_tag]["evidence"],
                            entries[inconsistent_tag]["evidence"],
                        )
                        self.assertEqual(
                            stored_receipt(store, "example/plugin", inconsistent_tag),
                            first0.receipt if inconsistent_tag == "beta-v0.0.0" else first1.receipt,
                        )

    def test_nameless_malformed_ref_does_not_block_named_drift_evidence_both_orders(self):
        for order in ("malformed_first", "named_first"):
            for path in ("store", "prerequisite"):
                with self.subTest(order=order, path=path):
                    with tempfile.TemporaryDirectory() as directory:
                        store, _transport = self._verified_upstream(directory)
                        ledger = store.open("example/upstream", 2)
                        entry_before = ledger.read().ledger["entries"][0]
                        tag = entry_before["tag"]
                        moved_ref = {
                            "name": tag,
                            "object_type": "tag",
                            "object_id": fake_commit("moved-named-evidence"),
                            "peeled_commit": entry_before["commit"],
                            "tag_name": tag,
                        }
                        refs = (
                            [None, moved_ref]
                            if order == "malformed_first"
                            else [moved_ref, None]
                        )
                        if path == "store":
                            observation = promote.BetaRefObservation(
                                refs,
                                {tag: promote.RefOutcome("drift", reason="named drift evidence")},
                                None,
                            )
                            observer = (
                                lambda ledger_arg, snapshot, requested_tag, observation=observation: observation
                            )
                        else:
                            provider = promote.StorePrerequisiteProvider(
                                store,
                                [],
                                remote_refs_provider=lambda repository, refs=refs: copy.deepcopy(refs),
                            )
                            observer = provider._observe_refs
                        with self.assertRaises(promote.ReceiptError):
                            store.reconcile_verified_receipt(
                                "example/upstream",
                                tag,
                                remote_refs_observer=observer,
                                release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                    "intact"
                                ),
                            )
                        entry = ledger.read().ledger["entries"][0]
                        self.assertEqual(entry["state"], "quarantined")
                        self.assertEqual(entry["evidence"], entry_before["evidence"])
                        with self.assertRaises(promote.ReceiptError):
                            stored_receipt(store, "example/upstream", tag)

    def test_absent_target_evidence_ambiguous_and_malformed_cannot_authenticate(self):
        with tempfile.TemporaryDirectory() as directory:
            store, _transport = self._verified_upstream(directory)
            ledger = store.open("example/upstream", 2)
            entry = ledger.read().ledger["entries"][0]
            tag = entry["tag"]
            first = stored_receipt(store, "example/upstream", tag)
            entry_before = copy.deepcopy(entry)
            malformed_named_other = {
                "name": "beta-v0.0.9",
                "object_type": "tag",
                "object_id": entry["tag_object"],
                "peeled_commit": entry["commit"],
            }
            good_ref = {
                "name": tag,
                "object_type": "tag",
                "object_id": entry["tag_object"],
                "peeled_commit": entry["commit"],
                "tag_name": tag,
            }
            cases = (
                (
                    promote.RefOutcome("drift", reason="drift with only nameless data"),
                    [None],
                ),
                (
                    promote.RefOutcome("drift", reason="drift with only unrelated malformed data"),
                    [malformed_named_other],
                ),
                (
                    promote.RefOutcome("observed", ref=good_ref),
                    [None, good_ref],
                ),
                (
                    promote.RefOutcome("observed", ref=good_ref),
                    [good_ref, malformed_named_other],
                ),
            )
            for outcome, refs in cases:
                with self.subTest(outcome=outcome.kind, refs=refs):
                    observation = promote.BetaRefObservation(refs, {tag: outcome}, None)
                    release_calls = {"count": 0}

                    def release_observer(ledger_arg, snapshot, entry):
                        release_calls["count"] += 1
                        return promote.ReleaseObservation("intact")

                    with self.assertRaises(promote.UncertainRemoteError):
                        store.reconcile_verified_receipt(
                            "example/upstream",
                            tag,
                            remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation=observation: observation,
                            release_observer=release_observer,
                        )
                    self.assertEqual(release_calls["count"], 0)
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                    self.assertEqual(
                        ledger.read().ledger["entries"][0]["evidence"],
                        entry_before["evidence"],
                    )
                    self.assertNotIn(
                        "quarantined",
                        [record["event"] for record in ledger.history()],
                    )
                    self.assertEqual(stored_receipt(store, "example/upstream", tag), first)

    def test_release_promote_nameless_malformed_ref_preserves_named_drift_evidence(self):
        for order in ("malformed_first", "named_first"):
            with self.subTest(order=order):
                with tempfile.TemporaryDirectory() as directory:
                    (
                        store,
                        fixture0,
                        fixture1,
                        transport,
                        promoter,
                        first0,
                        first1,
                    ) = self._two_verified_patches(directory)
                    ledger = store.open("example/plugin", 1)
                    snapshot = ledger.read()
                    entries = {entry["tag"]: entry for entry in snapshot.ledger["entries"]}
                    tag = "beta-v0.0.0"
                    entry = entries[tag]
                    moved_ref = {
                        "name": tag,
                        "object_type": "tag",
                        "object_id": fake_commit("moved-promote-evidence"),
                        "peeled_commit": entry["commit"],
                        "tag_name": tag,
                    }
                    refs = [None, moved_ref] if order == "malformed_first" else [moved_ref, None]
                    observation = promote.BetaRefObservation(
                        refs,
                        {tag: promote.RefOutcome("drift", reason="named explicit drift")},
                        None,
                    )
                    expected_entries = {tag: entry}
                    with mock.patch.object(
                        promoter.client,
                        "observe_beta_remote_refs",
                        return_value=observation,
                    ):
                        with self.assertRaises(promote.TagDriftError):
                            promoter._observed_remote_refs(
                                ledger,
                                snapshot,
                                "example/plugin",
                                expected_entries,
                            )
                    entries_after = {
                        item["tag"]: item for item in ledger.read().ledger["entries"]
                    }
                    self.assertEqual(entries_after[tag]["state"], "quarantined")
                    self.assertEqual(entries_after[tag]["evidence"], entry["evidence"])
                    self.assertEqual(entries_after["beta-v0.0.1"]["state"], "verified")
                    self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.1"), first1.receipt)

    def test_duplicate_unrelated_refs_make_absence_ambiguous_but_named_drift_persists(self):
        for path in ("store", "promote"):
            for order in ("duplicates_first", "target_first"):
                with self.subTest(path=path, order=order):
                    with tempfile.TemporaryDirectory() as directory:
                        store, _transport = self._verified_upstream(directory)
                        ledger = store.open("example/upstream", 2)
                        entry = ledger.read().ledger["entries"][0]
                        tag = entry["tag"]
                        unrelated = {
                            "name": "beta-v0.0.9",
                            "object_type": "tag",
                            "object_id": fake_commit("unrelated-a"),
                            "peeled_commit": fake_commit("unrelated-a-commit"),
                            "tag_name": "beta-v0.0.9",
                        }
                        moved = {
                            "name": tag,
                            "object_type": "tag",
                            "object_id": fake_commit("moved-target-evidence"),
                            "peeled_commit": entry["commit"],
                            "tag_name": tag,
                        }
                        # Negative: target absent, duplicate unrelated valid refs, explicit absence drift, no error.
                        absent_refs = [unrelated, unrelated]
                        absent_observation = promote.BetaRefObservation(
                            absent_refs,
                            {tag: promote.RefOutcome("drift", reason="remote tag ref is absent")},
                            None,
                        )
                        if path == "store":
                            with self.assertRaises(promote.UncertainRemoteError):
                                store.reconcile_verified_receipt(
                                    "example/upstream",
                                    tag,
                                    remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, absent_observation=absent_observation: absent_observation,
                                    release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                        "intact"
                                    ),
                                )
                        else:
                            snapshot = ledger.read()
                            promoter = make_promoter(store, promote.GitHubClient(_transport, token="synthetic-token"), FakeAuthority())
                            with mock.patch.object(
                                promoter.client,
                                "observe_beta_remote_refs",
                                return_value=absent_observation,
                            ):
                                with self.assertRaises(promote.UncertainRemoteError):
                                    promoter._observed_remote_refs(
                                        ledger,
                                        snapshot,
                                        "example/upstream",
                                        {tag: entry},
                                    )
                        self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                        self.assertNotIn(
                            "quarantined",
                            [record["event"] for record in ledger.history()],
                        )
                        # Positive: independently proven named target drift persists despite duplicate unrelated refs.
                        positive_refs = (
                            [unrelated, unrelated, moved]
                            if order == "duplicates_first"
                            else [moved, unrelated, unrelated]
                        )
                        positive_observation = promote.BetaRefObservation(
                            positive_refs,
                            {tag: promote.RefOutcome("drift", reason="remote tag object moved")},
                            None,
                        )
                        if path == "store":
                            with self.assertRaises(promote.ReceiptError):
                                store.reconcile_verified_receipt(
                                    "example/upstream",
                                    tag,
                                    remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, positive_observation=positive_observation: positive_observation,
                                    release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                        "intact"
                                    ),
                                )
                        else:
                            snapshot = ledger.read()
                            promoter = make_promoter(store, promote.GitHubClient(_transport, token="synthetic-token"), FakeAuthority())
                            with mock.patch.object(
                                promoter.client,
                                "observe_beta_remote_refs",
                                return_value=positive_observation,
                            ):
                                with self.assertRaises(promote.TagDriftError):
                                    promoter._observed_remote_refs(
                                        ledger,
                                        snapshot,
                                        "example/upstream",
                                        {tag: entry},
                                    )
                        self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
                        self.assertEqual(
                            ledger.read().ledger["entries"][0]["evidence"],
                            entry["evidence"],
                        )

    def test_moved_live_evidence_is_observed_head_only_without_invented_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            store, transport = self._verified_upstream(directory)
            ledger = store.open("example/upstream", 2)
            entry = ledger.read().ledger["entries"][0]
            tag = entry["tag"]
            moved_object = transport.add_annotated_tag("other-moved", fake_commit("moved-other-target"))
            transport.refs[tag]["sha"] = moved_object
            client = promote.GitHubClient(transport, token="synthetic-token")
            observation = client.observe_beta_remote_refs(
                "example/upstream",
                expected_entries={tag: entry},
            )
            self.assertIsInstance(observation, promote.BetaRefObservation)
            self.assertEqual(observation.expected_outcomes[tag].kind, "drift")
            target_refs = [ref for ref in observation.remote_refs if ref.get("name") == tag]
            self.assertEqual(len(target_refs), 1)
            self.assertEqual(
                target_refs[0],
                {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": moved_object,
                },
            )
            self.assertNotIn("tag_name", target_refs[0])
            self.assertNotIn("peeled_commit", target_refs[0])
            # The partial observed head with a moved SHA independently proves drift.
            with self.assertRaises(promote.ReceiptError):
                store.reconcile_verified_receipt(
                    "example/upstream",
                    tag,
                    remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation=observation: observation,
                    release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation("intact"),
                )
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "quarantined")
            # A partial head whose SHA still matches the expected tag object cannot prove drift alone.
            with tempfile.TemporaryDirectory() as second:
                store2, _transport2 = self._verified_upstream(second)
                ledger2 = store2.open("example/upstream", 2)
                entry2 = ledger2.read().ledger["entries"][0]
                tag2 = entry2["tag"]
                partial_same = {
                    "name": tag2,
                    "object_type": "tag",
                    "object_id": entry2["tag_object"],
                }
                observation2 = promote.BetaRefObservation(
                    [partial_same],
                    {tag2: promote.RefOutcome("drift", reason="partial head cannot prove drift")},
                    None,
                )
                with self.assertRaises(promote.UncertainRemoteError):
                    store2.reconcile_verified_receipt(
                        "example/upstream",
                        tag2,
                        remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation2=observation2: observation2,
                        release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation("intact"),
                    )
                self.assertEqual(ledger2.read().ledger["entries"][0]["state"], "verified")
                self.assertNotIn(
                    "quarantined",
                    [record["event"] for record in ledger2.history()],
                )

    def test_all_inconsistent_typed_drifts_write_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            (
                store,
                fixture0,
                fixture1,
                transport,
                promoter,
                first0,
                first1,
            ) = self._two_verified_patches(directory)
            ledger = store.open("example/plugin", 1)
            snapshot = ledger.read()
            entries = {entry["tag"]: entry for entry in snapshot.ledger["entries"]}
            refs = [
                {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": entry["tag_object"],
                    "peeled_commit": entry["commit"],
                    "tag_name": tag,
                }
                for tag, entry in entries.items()
            ]
            observation = promote.BetaRefObservation(
                refs,
                {
                    tag: promote.RefOutcome("drift", reason="contradicted synthetic drift")
                    for tag in entries
                },
                None,
            )
            with mock.patch.object(
                promoter.client,
                "observe_beta_remote_refs",
                return_value=observation,
            ):
                with self.assertRaises(promote.UncertainRemoteError):
                    promoter._observed_remote_refs(
                        ledger,
                        snapshot,
                        "example/plugin",
                        entries,
                    )
            self.assertEqual(
                [entry["state"] for entry in ledger.read().ledger["entries"]],
                ["verified", "verified"],
            )
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.0"), first0.receipt)
            self.assertEqual(stored_receipt(store, "example/plugin", "beta-v0.0.1"), first1.receipt)
            self.assertNotIn(
                "quarantined",
                [record["event"] for record in ledger.history()],
            )


class SameObjectContradictionTests(unittest.TestCase):
    def _verified_upstream(self, directory):
        return FinalOutcomeAndMultiDriftTests()._verified_upstream(directory)

    def _two_verified_patches(self, directory):
        return FinalOutcomeAndMultiDriftTests()._two_verified_patches(directory)

    def _reconcile_observation(self, path, store, transport, ledger, entry, observation):
        tag = entry["tag"]
        if path == "store":
            store.reconcile_verified_receipt(
                "example/upstream",
                tag,
                remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation=observation: observation,
                release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation("intact"),
            )
            return
        snapshot = ledger.read()
        promoter = make_promoter(
            store,
            promote.GitHubClient(transport, token="synthetic-token"),
            FakeAuthority(),
        )
        with mock.patch.object(
            promoter.client,
            "observe_beta_remote_refs",
            return_value=observation,
        ):
            promoter._observed_remote_refs(ledger, snapshot, "example/upstream", {tag: entry})

    def test_partial_head_matching_expected_sha_is_inconclusive_for_all_types_both_paths(self):
        for path in ("store", "promote"):
            for object_type in ("tag", "commit", "tree", "blob"):
                with self.subTest(path=path, object_type=object_type):
                    with tempfile.TemporaryDirectory() as directory:
                        store, transport = self._verified_upstream(directory)
                        ledger = store.open("example/upstream", 2)
                        entry = ledger.read().ledger["entries"][0]
                        tag = entry["tag"]
                        first = stored_receipt(store, "example/upstream", tag)
                        partial = {
                            "name": tag,
                            "object_type": object_type,
                            "object_id": entry["tag_object"],
                        }
                        observation = promote.BetaRefObservation(
                            [partial],
                            {tag: promote.RefOutcome("drift", reason="contradictory partial head")},
                            None,
                        )
                        with self.assertRaises(promote.UncertainRemoteError):
                            self._reconcile_observation(
                                path,
                                store,
                                transport,
                                ledger,
                                entry,
                                observation,
                            )
                        self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                        self.assertNotIn(
                            "quarantined",
                            [record["event"] for record in ledger.history()],
                        )
                        self.assertEqual(stored_receipt(store, "example/upstream", tag), first)

    def test_partial_head_different_sha_proves_drift_for_all_types_both_paths(self):
        for path in ("store", "promote"):
            for object_type in ("tag", "commit", "tree", "blob"):
                with self.subTest(path=path, object_type=object_type):
                    with tempfile.TemporaryDirectory() as directory:
                        store, transport = self._verified_upstream(directory)
                        ledger = store.open("example/upstream", 2)
                        entry = ledger.read().ledger["entries"][0]
                        entry_before = copy.deepcopy(entry)
                        tag = entry["tag"]
                        partial = {
                            "name": tag,
                            "object_type": object_type,
                            "object_id": fake_commit(f"different-head-{object_type}"),
                        }
                        observation = promote.BetaRefObservation(
                            [partial],
                            {tag: promote.RefOutcome("drift", reason="different named head")},
                            None,
                        )
                        expected_error = (
                            promote.ReceiptError if path == "store" else promote.TagDriftError
                        )
                        with self.assertRaises(expected_error):
                            self._reconcile_observation(
                                path,
                                store,
                                transport,
                                ledger,
                                entry,
                                observation,
                            )
                        entry_after = ledger.read().ledger["entries"][0]
                        self.assertEqual(entry_after["state"], "quarantined")
                        self.assertEqual(entry_after["evidence"], entry_before["evidence"])

    def test_full_same_object_contradictions_need_independent_verification(self):
        cases = (
            (
                "full_commit_same_sha",
                lambda entry, tag: {
                    "name": tag,
                    "object_type": "commit",
                    "object_id": entry["tag_object"],
                    "peeled_commit": entry["commit"],
                    "tag_name": None,
                },
                False,
            ),
            (
                "full_tag_wrong_name_same_sha",
                lambda entry, tag: {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": entry["tag_object"],
                    "peeled_commit": entry["commit"],
                    "tag_name": "other-embedded-name",
                },
                False,
            ),
            (
                "full_tag_wrong_peeled_same_sha",
                lambda entry, tag: {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": entry["tag_object"],
                    "peeled_commit": fake_commit("different-peeled"),
                    "tag_name": tag,
                },
                False,
            ),
            (
                "full_tag_exact_match",
                lambda entry, tag: {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": entry["tag_object"],
                    "peeled_commit": entry["commit"],
                    "tag_name": tag,
                },
                False,
            ),
            (
                "full_tag_wrong_name_forged_marker",
                lambda entry, tag: {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": entry["tag_object"],
                    "peeled_commit": entry["commit"],
                    "tag_name": "forged-wrong-name",
                    "verified_object": True,
                },
                False,
            ),
            (
                "full_tag_wrong_peeled_forged_marker",
                lambda entry, tag: {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": entry["tag_object"],
                    "peeled_commit": fake_commit("forged-different-peeled"),
                    "tag_name": tag,
                    "verified_object": True,
                },
                False,
            ),
            (
                "full_tag_different_head_sha",
                lambda entry, tag: {
                    "name": tag,
                    "object_type": "tag",
                    "object_id": fake_commit("full-different-head"),
                    "peeled_commit": entry["commit"],
                    "tag_name": tag,
                },
                True,
            ),
        )
        for name, build_ref, should_revoke in cases:
            for path in ("store", "promote"):
                with self.subTest(case=name, path=path):
                    with tempfile.TemporaryDirectory() as directory:
                        store, transport = self._verified_upstream(directory)
                        ledger = store.open("example/upstream", 2)
                        entry = ledger.read().ledger["entries"][0]
                        entry_before = copy.deepcopy(entry)
                        tag = entry["tag"]
                        first = stored_receipt(store, "example/upstream", tag)
                        observation = promote.BetaRefObservation(
                            [build_ref(entry, tag)],
                            {tag: promote.RefOutcome("drift", reason="synthetic full ref contradiction")},
                            None,
                        )
                        if should_revoke:
                            expected_error = (
                                promote.ReceiptError if path == "store" else promote.TagDriftError
                            )
                            with self.assertRaises(expected_error):
                                self._reconcile_observation(
                                    path,
                                    store,
                                    transport,
                                    ledger,
                                    entry,
                                    observation,
                                )
                            entry_after = ledger.read().ledger["entries"][0]
                            self.assertEqual(entry_after["state"], "quarantined")
                            self.assertEqual(entry_after["evidence"], entry_before["evidence"])
                        else:
                            with self.assertRaises(promote.UncertainRemoteError):
                                self._reconcile_observation(
                                    path,
                                    store,
                                    transport,
                                    ledger,
                                    entry,
                                    observation,
                                )
                            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                            self.assertNotIn(
                                "quarantined",
                                [record["event"] for record in ledger.history()],
                            )
                            self.assertEqual(stored_receipt(store, "example/upstream", tag), first)

    def test_fetched_tag_object_provenance_allows_same_sha_drift_in_both_paths(self):
        for path in ("store", "promote"):
            for mode in ("embedded_name", "peeled_commit"):
                with self.subTest(path=path, mode=mode):
                    with tempfile.TemporaryDirectory() as directory:
                        store, transport = self._verified_upstream(directory)
                        ledger = store.open("example/upstream", 2)
                        entry = ledger.read().ledger["entries"][0]
                        entry_before = copy.deepcopy(entry)
                        tag = entry["tag"]
                        expected_sha = entry["tag_object"]
                        reads = {"count": 0}

                        def hook(
                            stage,
                            info,
                            *rest,
                            mode=mode,
                            expected_sha=expected_sha,
                            reads=reads,
                        ):
                            if (
                                stage == "before"
                                and info["method"] == "GET"
                                and info["path"].endswith(f"/git/tags/{expected_sha}")
                            ):
                                reads["count"] += 1
                                tag_object = copy.deepcopy(transport.tag_objects[expected_sha])
                                if mode == "embedded_name":
                                    tag_object["tag"] = "fetched-wrong-name"
                                else:
                                    tag_object["object"]["sha"] = fake_commit("fetched-different-peel")
                                return promote.HttpResponse(
                                    200,
                                    {"content-type": "application/json"},
                                    json.dumps(tag_object).encode("utf-8"),
                                )
                            return None

                        transport.hook = hook
                        client = promote.GitHubClient(transport, token="synthetic-token")
                        observation = client.observe_beta_remote_refs(
                            "example/upstream",
                            expected_entries={tag: entry},
                        )
                        self.assertEqual(reads["count"], 1)
                        self.assertEqual(observation.expected_outcomes[tag].kind, "drift")
                        self.assertTrue(observation.verified_tag_objects)
                        target_ref = next(
                            ref for ref in observation.remote_refs if ref.get("name") == tag
                        )
                        self.assertNotIn("verified_object", target_ref)
                        if path == "store":
                            with self.assertRaises(promote.ReceiptError):
                                store.reconcile_verified_receipt(
                                    "example/upstream",
                                    tag,
                                    remote_refs_observer=lambda ledger_arg, snapshot, requested_tag, observation=observation: observation,
                                    release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                        "intact"
                                    ),
                                )
                        else:
                            snapshot = ledger.read()
                            promoter = make_promoter(
                                store,
                                promote.GitHubClient(transport, token="synthetic-token"),
                                FakeAuthority(),
                            )
                            with mock.patch.object(
                                promoter.client,
                                "observe_beta_remote_refs",
                                return_value=observation,
                            ):
                                with self.assertRaises(promote.TagDriftError):
                                    promoter._observed_remote_refs(
                                        ledger,
                                        snapshot,
                                        "example/upstream",
                                        {tag: entry},
                                    )
                        entry_after = ledger.read().ledger["entries"][0]
                        self.assertEqual(entry_after["state"], "quarantined")
                        self.assertEqual(entry_after["evidence"], entry_before["evidence"])

    def test_untrusted_provider_forged_provenance_cannot_revoke_same_sha(self):
        for mode in ("embedded_name", "peeled_commit"):
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as directory:
                    store, _transport = self._verified_upstream(directory)
                    ledger = store.open("example/upstream", 2)
                    entry = ledger.read().ledger["entries"][0]
                    entry_before = copy.deepcopy(entry)
                    tag = entry["tag"]
                    first = stored_receipt(store, "example/upstream", tag)
                    forged = {
                        "name": tag,
                        "object_type": "tag",
                        "object_id": entry["tag_object"],
                        "peeled_commit": (
                            entry["commit"]
                            if mode == "embedded_name"
                            else fake_commit("forged-provider-peel")
                        ),
                        "tag_name": (
                            "forged-provider-name" if mode == "embedded_name" else tag
                        ),
                        "verified_object": True,
                        "verified_tag_objects": True,
                    }
                    provider = promote.StorePrerequisiteProvider(
                        store,
                        [],
                        remote_refs_provider=lambda repository, forged=forged: [copy.deepcopy(forged)],
                    )
                    with self.assertRaises(promote.UncertainRemoteError):
                        store.reconcile_verified_receipt(
                            "example/upstream",
                            tag,
                            remote_refs_observer=provider._observe_refs,
                            release_observer=lambda ledger_arg, snapshot, entry: promote.ReleaseObservation(
                                "intact"
                            ),
                        )
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                    self.assertEqual(
                        ledger.read().ledger["entries"][0]["evidence"],
                        entry_before["evidence"],
                    )
                    self.assertNotIn(
                        "quarantined",
                        [record["event"] for record in ledger.history()],
                    )
                    self.assertEqual(stored_receipt(store, "example/upstream", tag), first)

    def test_contradictory_same_object_does_not_block_independent_positive_proof(self):
        for contradictory_order in ("first", "second"):
            with self.subTest(contradictory=contradictory_order):
                with tempfile.TemporaryDirectory() as directory:
                    (
                        store,
                        fixture0,
                        fixture1,
                        transport,
                        promoter,
                        first0,
                        first1,
                    ) = self._two_verified_patches(directory)
                    ledger = store.open("example/plugin", 1)
                    snapshot = ledger.read()
                    entries = {entry["tag"]: entry for entry in snapshot.ledger["entries"]}
                    tags = {"first": "beta-v0.0.0", "second": "beta-v0.0.1"}
                    contradictory_tag = tags[contradictory_order]
                    positive_tag = tags["second" if contradictory_order == "first" else "first"]
                    contradictory_ref = {
                        "name": contradictory_tag,
                        "object_type": "commit",
                        "object_id": entries[contradictory_tag]["tag_object"],
                    }
                    positive_ref = {
                        "name": positive_tag,
                        "object_type": "tag",
                        "object_id": fake_commit("independent-positive-head"),
                    }
                    observation = promote.BetaRefObservation(
                        [contradictory_ref, positive_ref, None],
                        {
                            contradictory_tag: promote.RefOutcome(
                                "drift", reason="contradictory same-object partial"
                            ),
                            positive_tag: promote.RefOutcome(
                                "drift", reason="independent positive named head"
                            ),
                        },
                        None,
                    )
                    with mock.patch.object(
                        promoter.client,
                        "observe_beta_remote_refs",
                        return_value=observation,
                    ):
                        with self.assertRaises(promote.TagDriftError):
                            promoter._observed_remote_refs(
                                ledger,
                                snapshot,
                                "example/plugin",
                                entries,
                            )
                    entries_after = {
                        item["tag"]: item for item in ledger.read().ledger["entries"]
                    }
                    self.assertEqual(entries_after[contradictory_tag]["state"], "verified")
                    self.assertEqual(entries_after[positive_tag]["state"], "quarantined")
                    self.assertEqual(
                        entries_after[positive_tag]["evidence"],
                        entries[positive_tag]["evidence"],
                    )
                    self.assertEqual(
                        stored_receipt(store, "example/plugin", contradictory_tag),
                        first0.receipt if contradictory_tag == "beta-v0.0.0" else first1.receipt,
                    )


class PromotionJoinContractTests(unittest.TestCase):
    def test_allocator_only_prewrites_exact_tag_authorization_and_actual_tagger_before_ref(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        authority.tag_authorization_id = "authorization-1"
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            ledger = store.open("example/plugin", 1)

            def hook(stage, info, *rest):
                if (
                    stage == "before"
                    and info["method"] == "POST"
                    and info["path"].endswith("/git/refs")
                ):
                    history = ledger.history()
                    prepared = [
                        record for record in history if record["event"] == "tag_object_prepared"
                    ]
                    self.assertEqual(len(prepared), 1)
                    self.assertTrue(prepared[0]["details"]["tag_authorization"])
                    self.assertNotIn("tag_created", [record["event"] for record in history])

            transport.hook = hook
            promoter = make_promoter(store, transport, authority, full=False)
            allocation = promoter.allocate(fixture.request())
            self.assertEqual(allocation.state, "tagged")
            self.assertEqual(allocation.action, "allocated")
            self.assertEqual(allocation.tag_object, transport.refs["beta-v0.0.0"]["sha"])
            self.assertEqual(transport.releases, {})
            self.assertEqual(mutations := mutation_requests(transport.log), [
                item
                for item in transport.log
                if item["path"].endswith("/git/tags") or item["path"].endswith("/git/refs")
            ])
            self.assertEqual([call["phase"] for call in authority.calls], ["tag"])
            tag_requests = requests_for(transport.log, "POST", "/git/tags")
            self.assertEqual(len(tag_requests), 1)
            tag_payload = json.loads(tag_requests[0]["body"].decode("utf-8"))
            self.assertEqual(
                tag_payload["tagger"],
                {"name": "Alice Example", "email": "alice@example.invalid"},
            )
            tag_object = transport.tag_objects[allocation.tag_object]
            self.assertEqual(tag_object["tagger"]["name"], "Alice Example")
            self.assertEqual(tag_object["tagger"]["email"], "alice@example.invalid")
            history = ledger.history()
            created = next(record for record in history if record["event"] == "tag_created")
            details = created["details"]
            original = details["original_approval"]
            original_digest = authority_gate.approval_digest(original)
            self.assertEqual(details["original_approval_digest"], original_digest)
            self.assertEqual(details["current_approval_digest"], original_digest)
            self.assertRegex(details["grant_digest"], r"^[0-9a-f]{64}$")
            self.assertNotEqual(details["grant_digest"], original_digest)
            self.assertEqual(
                details["grant_digest"],
                hashlib.sha256(promote._canonical(details["grant"])).hexdigest(),
            )
            self.assertRegex(details["decision_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertRegex(details["policy_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(details["policy_digest"], original["policy_digest"])
            self.assertEqual(details["expires_at"], original["expires_at"])
            self.assertEqual(details["tagger"], {"name": "Alice Example", "email": "alice@example.invalid"})
            self.assertEqual(details["publisher"], {"id": 777, "login": "release-bot"})
            authorization = details["tag_authorization"]
            self.assertEqual(set(authorization), promote.TAG_AUTHORIZATION_FIELDS)
            expected_authorization = make_tag_authorization(original, allocation.tag_object)
            self.assertEqual(authorization, expected_authorization)
            self.assertEqual(authorization["original_approval_digest"], original_digest)
            self.assertEqual(authorization["ledger_patch"], 0)
            self.assertEqual(authorization["tag_object_sha"], allocation.tag_object)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "tagged")
            self.assertEqual(entry["evidence"]["approval_digest"], original_digest)
            self.assertNotEqual(entry["evidence"]["approval_digest"], details["grant_digest"])
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "tagged")
            self.assertEqual(len(transport.releases), 0)
            self.assertEqual(len(requests_for(transport.log, "PATCH")), 0)
            self.assertEqual(len(requests_for(transport.log, "POST", "/releases")), 0)

    def test_promote_requires_allocated_entry_and_calls_only_stage_and_publish(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            raw = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.ValidationError):
                raw.promote(fixture.request())
            self.assertEqual(transport.refs, {})
            self.assertEqual(transport.releases, {})
            self.assertEqual(authority.calls, [])
            allocation = raw.allocate(fixture.request())
            self.assertEqual(allocation.state, "tagged")
            self.assertEqual([call["phase"] for call in authority.calls], ["tag"])
            replayed = raw.allocate(fixture.request())
            self.assertEqual(replayed.action, "existing")
            self.assertEqual([call["phase"] for call in authority.calls], ["tag"])
            result = raw.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual([call["phase"] for call in authority.calls], ["tag", "stage", "publish"])
            self.assertEqual(len(requests_for(transport.log, "POST", "/git/refs")), 1)
            self.assertEqual(len(requests_for(transport.log, "POST", "/releases")), 1)

    def test_lost_tag_ref_after_expiry_recovers_without_new_authority(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        clock_state = {"now": "2026-12-22T12:00:00Z"}
        state = {"lost": True, "observation_failed": False}

        def hook(stage, info, *rest):
            if (
                state["lost"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["lost"] = False
                raise promote.TransportError("synthetic lost tag ref response")
            if (
                not state["observation_failed"]
                and not state["lost"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags" in info["path"]
            ):
                state["observation_failed"] = True
                raise promote.TransportError("synthetic reconciliation interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(set(transport.refs), {"beta-v0.0.0"})
            prepared = [
                record for record in ledger.history() if record["event"] == "tag_object_prepared"
            ]
            self.assertEqual(len(prepared), 1)
            self.assertEqual(
                set(prepared[0]["details"]["tag_authorization"]),
                promote.TAG_AUTHORIZATION_FIELDS,
            )
            self.assertEqual(len(requests_for(transport.log, "POST", "/git/refs")), 1)
            calls_before = len(authority.calls)
            authority.fail_phases.add("tag")
            clock_state["now"] = "2026-12-25T12:00:00Z"
            recovered = promoter.allocate(fixture.request())
            self.assertEqual(recovered.state, "tagged")
            self.assertEqual(recovered.action, "recovered")
            self.assertEqual(len(authority.calls), calls_before)
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "tagged")
            self.assertEqual(entry["evidence"]["approval_digest"], recovered.tag_authorization["original_approval_digest"])
            self.assertEqual(len(requests_for(transport.log, "POST", "/git/refs")), 1)
            self.assertEqual(transport.releases, {})

    def test_lost_tag_ref_absent_after_expiry_requires_fresh_authority(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority(issued_at="2026-12-22T11:55:00Z", expires_at="2026-12-22T13:00:00Z")
        clock_state = {"now": "2026-12-22T12:00:00Z"}
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted tag ref write")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs, {})
            calls_before = len(authority.calls)
            clock_state["now"] = "2026-12-25T12:00:00Z"
            with self.assertRaises(promote.AuthorityError):
                promoter.allocate(fixture.request())
            self.assertEqual(len(authority.calls), calls_before + 1)
            self.assertEqual(transport.refs, {})
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(len(requests_for(transport.log, "POST", "/git/refs")), 0)

    def test_fresh_resume_preserves_original_ledger_digest_and_records_all_grant_fields(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/repos/example/plugin/releases")
            ):
                state["fail"] = False
                raise promote.GitHubApiError(403, "synthetic refusal before draft")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            promoter.allocate(fixture.request())
            with self.assertRaises(promote.GitHubApiError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            before = ledger.read().ledger["entries"][0]
            original_digest = before["evidence"]["approval_digest"]
            tag_created = next(record for record in ledger.history() if record["event"] == "tag_created")
            original = tag_created["details"]["original_approval"]
            self.assertEqual(original_digest, authority_gate.approval_digest(original))
            authority.approval_id = "fresh-approval"
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            after = ledger.read().ledger["entries"][0]
            self.assertEqual(after["evidence"]["approval_digest"], original_digest)
            history = ledger.history()
            publish_intent = next(record for record in history if record["event"] == "publish_intent")["details"]
            self.assertEqual(publish_intent["original_approval_digest"], original_digest)
            self.assertNotEqual(publish_intent["current_approval_digest"], original_digest)
            self.assertEqual(publish_intent["approval_id"], "fresh-approval")
            self.assertEqual(publish_intent["grant"]["original_approval_digest"], original_digest)
            self.assertEqual(publish_intent["grant"]["current_approval_digest"], publish_intent["current_approval_digest"])
            self.assertRegex(publish_intent["decision_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertRegex(publish_intent["policy_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(publish_intent["expires_at"], authority.expires_at)
            self.assertEqual(publish_intent["tagger"], {"name": "Alice Example", "email": "alice@example.invalid"})
            self.assertEqual(publish_intent["publisher"], {"id": 777, "login": "release-bot"})
            self.assertEqual(
                publish_intent["grant_digest"],
                hashlib.sha256(promote._canonical(publish_intent["grant"])).hexdigest(),
            )
            resume_calls = [call for call in authority.calls if call["phase"] in ("stage", "publish")]
            self.assertTrue(resume_calls)
            for call in resume_calls:
                self.assertIsInstance(call["context"]["tag_authorization"], dict)
                self.assertEqual(
                    call["context"]["tag_authorization"]["original_approval_digest"],
                    original_digest,
                )
            for record in history:
                if not record["ledger"]["entries"]:
                    continue
                self.assertEqual(
                    record["ledger"]["entries"][0]["evidence"]["approval_digest"],
                    original_digest,
                )

    def test_fresh_prerequisite_evidence_reaches_authorization_and_changed_receipt_is_refused(self):
        dependency_fixture = make_fixture(
            repository="example/upstream",
            tag="beta-v0.0.0",
            version="0.0.0-beta",
            commit=fake_commit("upstream-commit"),
        )
        dependency = dependency_from_fixture(dependency_fixture)
        first_receipt = make_receipt(dependency_fixture)
        changed_receipt = copy.deepcopy(first_receipt)
        changed_receipt["verified_at"] = "2026-12-22T12:01:00Z"
        protocol.validate_verified_receipt(first_receipt, dependency_fixture.bundle, as_of=AS_OF)
        protocol.validate_verified_receipt(changed_receipt, dependency_fixture.bundle, as_of=AS_OF)
        fixture = make_fixture()
        transport = FakeGitHubTransport()

        class TogglePrerequisites:
            def __init__(self):
                self.receipts = [first_receipt]
                self.calls = 0

            def load(self, request):
                self.calls += 1
                return promote.PrerequisiteDocuments((dependency,), tuple(self.receipts))

        prerequisites = TogglePrerequisites()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(
                store, transport, authority, full=False, prerequisites=prerequisites
            )
            allocation = promoter.allocate(fixture.request())
            self.assertEqual(allocation.state, "tagged")
            tag_call = authority.calls[0]
            self.assertEqual(tag_call["phase"], "tag")
            evidence = tag_call["context"]["prerequisites"]
            self.assertEqual(evidence["dependencies"], [dependency])
            self.assertEqual(evidence["receipts"], [first_receipt])
            self.assertEqual(
                evidence["receipt_digests"],
                [
                    {
                        "repository": "example/upstream",
                        "receipt_digest": authority_gate.digest_json(first_receipt),
                    }
                ],
            )
            self.assertEqual(
                tag_call["context"]["prerequisite_receipt_digests"],
                evidence["receipt_digests"],
            )
            prerequisites.receipts = [changed_receipt]
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            self.assertEqual(transport.releases, {})
            self.assertEqual(requests_for(transport.log, "POST", "/releases"), [])
            self.assertEqual([record["event"] for record in store.open("example/plugin", 1).history()][-1], "error")

    def test_tagger_and_tag_authorization_mismatches_fail_before_new_effects(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            promoter.allocate(fixture.request())
            authority.tagger = promote.TaggerIdentity("Mallory", "mallory@example.invalid")
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            self.assertEqual(transport.releases, {})
            self.assertEqual(requests_for(transport.log, "POST", "/releases"), [])
            authority.tagger = promote.TaggerIdentity("Alice Example", "alice@example.invalid")

            class BadAuthorizationAuthority(FakeAuthority):
                def authorize(self, request, phase, context):
                    grant = super().authorize(request, phase, context)
                    if phase != "tag":
                        tampered = copy.deepcopy(grant.tag_authorization)
                        tampered["ledger_patch"] = 1
                        return promote.AuthorityGrant(
                            operator=grant.operator,
                            approval_id=grant.approval_id,
                            approved_commit=grant.approved_commit,
                            default_tip=grant.default_tip,
                            repository=grant.repository,
                            repository_id=grant.repository_id,
                            tag=grant.tag,
                            version=grant.version,
                            profile=grant.profile,
                            bundle_digest=grant.bundle_digest,
                            signing_disposition=grant.signing_disposition,
                            publisher=grant.publisher,
                            original_approval_digest=grant.original_approval_digest,
                            current_approval_digest=grant.current_approval_digest,
                            decision_digest=grant.decision_digest,
                            policy_digest=grant.policy_digest,
                            expires_at=grant.expires_at,
                            tagger=grant.tagger,
                            original_approval=grant.original_approval,
                            current_approval=grant.current_approval,
                            tag_authorization=tampered,
                            tag_authorization_id=grant.tag_authorization_id,
                            grant_digest=grant.grant_digest,
                        )
                    return grant

            bad_promoter = make_promoter(store, transport, BadAuthorizationAuthority(), full=False)
            with self.assertRaises(promote.AuthorityError):
                bad_promoter.promote(fixture.request())
            self.assertEqual(transport.releases, {})
            self.assertEqual(requests_for(transport.log, "POST", "/releases"), [])

    def test_authority_and_promote_tag_authorization_records_cross_validate(self):
        fixture = make_fixture()
        policy = make_authority_policy(fixture)
        issued_at = "2026-12-22T11:55:00.250000Z"
        expires_at = "2026-12-22T12:20:00.750000Z"
        transport = FakeGitHubTransport()
        authority = FakeAuthority(
            issued_at=issued_at,
            expires_at=expires_at,
            policy_digest=authority_gate.digest_json(policy),
        )
        tagger = {"name": "Alice Example", "email": "alice@example.invalid"}
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            allocation = promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            created = next(record for record in ledger.history() if record["event"] == "tag_created")
            details = created["details"]
            promote_record = details["tag_authorization"]
            self.assertEqual(set(promote_record), promote.TAG_AUTHORIZATION_FIELDS)
            self.assertEqual(promote_record["tagger"], details["tagger"])
            self.assertEqual(
                authority_gate.validate_tag_authorization(promote_record, policy, "example/plugin"),
                promote_record,
            )
            prepared = transport.tag_objects[allocation.tag_object]
            authority_record = authority_gate.build_tag_authorization(
                policy,
                details["original_approval"],
                prepared,
                {"issued_at": issued_at, "expires_at": expires_at},
                tagger,
                authorization_id="authority-authorization-1",
            )
            self.assertEqual(set(authority_record), promote.TAG_AUTHORIZATION_FIELDS)
            document_kwargs = {
                "repository": fixture.bundle["repository"],
                "repository_id": 1,
                "tag": fixture.bundle["tag"],
                "version": fixture.bundle["version"],
                "commit": fixture.bundle["commit"],
                "profile": fixture.bundle["profile"],
                "bundle_digest": fixture.bundle["bundle_digest"],
                "release_manifest_sha256": fixture.bundle["release_manifest_sha256"],
                "tag_object_sha": allocation.tag_object,
                "ledger_patch": 0,
                "original_approval_digest": details["original_approval_digest"],
                "original_approval": details["original_approval"],
                "expected_tagger": promote.TaggerIdentity(tagger["name"], tagger["email"]),
            }
            self.assertEqual(
                promote._validate_tag_authorization_document(authority_record, **document_kwargs),
                authority_record,
            )
            tampered = copy.deepcopy(authority_record)
            tampered["tagger"] = {"name": "Mallory", "email": "mallory@example.invalid"}
            with self.assertRaisesRegex(promote.ValidationError, "tagger"):
                promote._validate_tag_authorization_document(tampered, **document_kwargs)
            missing = copy.deepcopy(authority_record)
            missing.pop("tagger")
            with self.assertRaisesRegex(promote.ValidationError, "release_tag_authorization"):
                promote._validate_tag_authorization_document(missing, **document_kwargs)

    def test_fractional_timestamps_and_monotonic_clock_preserve_deadlines(self):
        self.assertEqual(
            promote._validate_timestamp("2026-12-22T12:00:00.123456Z"),
            "2026-12-22T12:00:00.123456Z",
        )
        self.assertEqual(
            promote._timestamp_value("2026-12-22T12:00:00.123456Z").microsecond,
            123456,
        )
        for bad in (
            "2026-12-22T12:00:00.1234567Z",
            "2026-12-22T12:00:00+00:00",
            "2026-13-40T00:00:00Z",
            "2026-12-22T12:00:00Z ",
        ):
            with self.subTest(timestamp=bad), self.assertRaises(promote.ValidationError):
                promote._validate_timestamp(bad)
        with tempfile.TemporaryDirectory() as directory:
            exact = datetime.datetime(
                2026, 12, 22, 12, 20, 0, 750001, tzinfo=datetime.timezone.utc
            )
            store = promote.PromotionStore(directory, clock=lambda: exact)
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger._timestamp(), "2026-12-22T12:20:00.750001Z")
            self.assertEqual(ledger._timestamp(), "2026-12-22T12:20:00.750001Z")
            self.assertEqual(ledger._timestamp_seconds(), "2026-12-22T12:20:00Z")
            backwards = {"value": exact}

            def moving_clock():
                return backwards["value"]

            monotonic_store = promote.PromotionStore(directory, clock=moving_clock)
            monotonic_ledger = monotonic_store.open("example/plugin", 1)
            self.assertEqual(monotonic_ledger._timestamp(), "2026-12-22T12:20:00.750001Z")
            backwards["value"] = exact - datetime.timedelta(microseconds=1)
            with self.assertRaisesRegex(promote.ValidationError, "backwards"):
                monotonic_ledger._timestamp()
            authority_clock = authority_gate._DecisionClock(lambda: exact)
            injected = promote.PromotionStore(directory, clock=authority_clock)
            self.assertEqual(
                injected.open("example/plugin", 1)._timestamp(),
                "2026-12-22T12:20:00.750001Z",
            )

    def test_default_clock_refuses_fractional_expiry_with_microsecond_precision(self):
        fixture = make_fixture()
        real_datetime = datetime.datetime

        class FixedDateTime(real_datetime):
            @classmethod
            def now(cls, tz=None):
                value = cls(2026, 12, 22, 12, 20, 0, 750000)
                return value if tz is None else value.replace(tzinfo=tz)

        with mock.patch.object(promote.datetime, "datetime", FixedDateTime):
            self.assertEqual(
                promote.utc_timestamp(),
                FixedDateTime(2026, 12, 22, 12, 20, 0, 750000, tzinfo=datetime.timezone.utc),
            )
            transport = FakeGitHubTransport()
            authority = FakeAuthority(
                issued_at="2026-12-22T11:55:00Z",
                expires_at="2026-12-22T12:20:00.500000Z",
            )
            with tempfile.TemporaryDirectory() as directory:
                store = promote.PromotionStore(directory)
                ledger = store.open("example/plugin", 1)
                self.assertEqual(ledger._timestamp(), "2026-12-22T12:20:00.750000Z")
                self.assertEqual(ledger._timestamp_seconds(), "2026-12-22T12:20:00Z")
                promoter = make_promoter(store, transport, authority, full=False)
                with self.assertRaisesRegex(promote.AuthorityError, "expired"):
                    promoter.allocate(fixture.request())
                self.assertEqual(transport.refs, {})
                self.assertEqual(requests_for(transport.log, "POST", "/git/tags"), [])
                self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])

    def test_no_worker_phase_or_identity_is_accepted_by_public_entry_points(self):
        import inspect

        self.assertEqual(
            list(inspect.signature(promote.ReleasePromoter.allocate).parameters),
            ["self", "request"],
        )
        self.assertEqual(
            list(inspect.signature(promote.ReleasePromoter.promote).parameters),
            ["self", "request"],
        )
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(TypeError):
                promoter.allocate(fixture.request(), phase="publish")  # type: ignore[call-arg]
            with self.assertRaises(TypeError):
                promoter.promote(fixture.request(), context={"operator": "mallory"})  # type: ignore[call-arg]
            self.assertEqual(authority.calls, [])
            self.assertEqual(transport.log, [])


class ReviewHardeningTests(unittest.TestCase):
    def test_grant_expiry_rechecked_before_tag_object_creation(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority(
            issued_at="2026-12-22T11:55:00Z", expires_at="2026-12-22T12:00:05Z"
        )
        clock_state = {"now": FIXED_TIME}

        def hook(stage, info, *rest):
            if (
                stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags" in info["path"]
                and len(authority.calls) == 1
            ):
                clock_state["now"] = "2026-12-22T12:00:05Z"

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.AuthorityError):
                promoter.allocate(fixture.request())
            self.assertEqual(requests_for(transport.log, "POST", "/git/tags"), [])
            self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            calls_before = len(authority.calls)
            with self.assertRaises(promote.AuthorityError):
                promoter.allocate(fixture.request())
            self.assertEqual(len(authority.calls), calls_before + 1)
            self.assertEqual(requests_for(transport.log, "POST", "/git/tags"), [])
            self.assertEqual(ledger.read().ledger["entries"], [])

    def test_grant_expiry_rechecked_after_tag_object_prewrite_before_ref(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority(
            issued_at="2026-12-22T11:55:00Z", expires_at="2026-12-22T12:00:05Z"
        )
        clock_state = {"now": FIXED_TIME}

        def hook(stage, info, *rest):
            if (
                stage == "before"
                and info["method"] == "GET"
                and "/git/tags/" in info["path"]
                and "/matching-refs/" not in info["path"]
            ):
                clock_state["now"] = "2026-12-22T12:00:05Z"

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.AuthorityError):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            events = [record["event"] for record in ledger.history()]
            self.assertIn("tag_object_prepared", events)
            self.assertNotIn("tag_created", events)
            self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])
            self.assertEqual(transport.refs, {})
            self.assertEqual(ledger.read().ledger["entries"], [])
            with self.assertRaises(promote.AuthorityError):
                promoter.allocate(fixture.request())
            self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])
            self.assertEqual(transport.refs, {})

    def test_grant_expiry_rechecked_after_draft_intent_before_release(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority(
            issued_at="2026-12-22T11:55:00Z", expires_at="2026-12-22T12:00:05Z"
        )
        clock_state = {"now": FIXED_TIME}
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority, full=False)
            promoter.allocate(fixture.request())
            original_append = promoter._append

            def append_wrapper(ledger, snapshot, event, **kwargs):
                result = original_append(ledger, snapshot, event, **kwargs)
                if event == "draft_intent":
                    clock_state["now"] = "2026-12-22T12:00:05Z"
                return result

            with mock.patch.object(promoter, "_append", side_effect=append_wrapper):
                with self.assertRaises(promote.AuthorityError):
                    promoter.promote(fixture.request())
            self.assertEqual(requests_for(transport.log, "POST", "/releases"), [])
            self.assertEqual(transport.releases, {})
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "tagged")
            self.assertIn("draft_intent", [record["event"] for record in ledger.history()])
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            self.assertEqual(requests_for(transport.log, "POST", "/releases"), [])
            self.assertEqual(transport.releases, {})

    def test_grant_expiry_rechecked_after_earlier_asset_uploads_and_journal_write(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority(
            issued_at="2026-12-22T11:55:00Z", expires_at="2026-12-22T12:00:05Z"
        )
        clock_state = {"now": FIXED_TIME}
        state = {"uploads": 0}

        def hook(stage, info, *rest):
            if stage == "after" and info["method"] == "POST" and info["path"].endswith("/assets"):
                state["uploads"] += 1
                if state["uploads"] == 1:
                    clock_state["now"] = "2026-12-22T12:00:05Z"

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority, full=False)
            promoter.allocate(fixture.request())
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), 1)
            self.assertEqual(
                len([record for record in store.open("example/plugin", 1).history() if record["event"] == "asset_uploaded"]),
                1,
            )
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            self.assertEqual(len(requests_for(transport.log, "POST", contains="/assets")), 1)
            self.assertEqual(requests_for(transport.log, "PATCH"), [])

    def test_grant_expiry_rechecked_after_publish_intent_before_publish(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority(
            issued_at="2026-12-22T11:55:00Z", expires_at="2026-12-22T12:00:05Z"
        )
        clock_state = {"now": FIXED_TIME}
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: clock_state["now"])
            promoter = make_promoter(store, transport, authority, full=False)
            promoter.allocate(fixture.request())
            original_append = promoter._append

            def append_wrapper(ledger, snapshot, event, **kwargs):
                result = original_append(ledger, snapshot, event, **kwargs)
                if event == "publish_intent":
                    clock_state["now"] = "2026-12-22T12:00:05Z"
                return result

            with mock.patch.object(promoter, "_append", side_effect=append_wrapper):
                with self.assertRaises(promote.AuthorityError):
                    promoter.promote(fixture.request())
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            release_id = next(iter(transport.releases))
            self.assertTrue(transport.releases[release_id]["draft"])
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"][0]["state"], "staged")
            self.assertIn("publish_intent", [record["event"] for record in ledger.history()])
            with self.assertRaises(promote.AuthorityError):
                promoter.promote(fixture.request())
            self.assertEqual(requests_for(transport.log, "PATCH"), [])
            self.assertTrue(transport.releases[release_id]["draft"])

    def test_independent_tag_object_observation_rejects_missing_and_malformed_evidence(self):
        modes = (
            "missing",
            "malformed_json",
            "missing_tagger",
            "malformed_tagger_date",
            "wrong_tagger_name",
            "wrong_tagger_email",
            "wrong_message",
            "expired_boundary",
            "before_issued",
        )
        for mode in modes:
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority(
                    issued_at="2026-12-22T11:55:00Z", expires_at="2026-12-22T13:00:00Z"
                )

                def hook(stage, info, *rest, mode=mode, transport=transport):
                    if (
                        stage == "before"
                        and info["method"] == "GET"
                        and "/git/tags/" in info["path"]
                        and "/matching-refs/" not in info["path"]
                    ):
                        if mode == "missing":
                            return promote.HttpResponse(
                                404,
                                {"content-type": "application/json"},
                                json.dumps({"message": "not found"}).encode("utf-8"),
                            )
                        if mode == "malformed_json":
                            return promote.HttpResponse(
                                200, {"content-type": "application/json"}, b"not-json"
                            )
                        sha = info["path"].rsplit("/", 1)[-1]
                        tag_object = copy.deepcopy(transport.tag_objects[sha])
                        if mode == "missing_tagger":
                            tag_object.pop("tagger")
                        elif mode == "malformed_tagger_date":
                            tag_object["tagger"]["date"] = "not-a-timestamp"
                        elif mode == "wrong_tagger_name":
                            tag_object["tagger"]["name"] = "Mallory"
                        elif mode == "wrong_tagger_email":
                            tag_object["tagger"]["email"] = "mallory@example.invalid"
                        elif mode == "wrong_message":
                            tag_object["message"] = "different tag message"
                        elif mode == "expired_boundary":
                            tag_object["tagger"]["date"] = "2026-12-22T13:00:00Z"
                        elif mode == "before_issued":
                            tag_object["tagger"]["date"] = "2026-12-22T11:54:59Z"
                        return promote.HttpResponse(
                            200,
                            {"content-type": "application/json"},
                            json.dumps(tag_object).encode("utf-8"),
                        )
                    return None

                transport.hook = hook
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority, full=False)
                    with self.assertRaises(promote.PromotionError):
                        promoter.allocate(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    events = [record["event"] for record in ledger.history()]
                    self.assertNotIn("tag_object_prepared", events)
                    self.assertNotIn("tag_created", events)
                    self.assertEqual(ledger.read().ledger["entries"], [])
                    self.assertEqual(transport.refs, {})
                    self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])

    def test_fractional_tagger_at_exclusive_expiry_is_refused(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority(
            issued_at="2026-12-22T11:55:00.250000Z",
            expires_at="2026-12-22T12:20:00.750000Z",
        )

        def hook(stage, info, *rest):
            if (
                stage == "before"
                and info["method"] == "GET"
                and "/git/tags/" in info["path"]
                and "/matching-refs/" not in info["path"]
            ):
                sha = info["path"].rsplit("/", 1)[-1]
                tag_object = copy.deepcopy(transport.tag_objects[sha])
                tag_object["tagger"]["date"] = "2026-12-22T12:20:00.750000Z"
                return promote.HttpResponse(
                    200,
                    {"content-type": "application/json"},
                    json.dumps(tag_object).encode("utf-8"),
                )
            return None

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaisesRegex(promote.AuthorityError, "exclusive expiry"):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            events = [record["event"] for record in ledger.history()]
            self.assertNotIn("tag_object_prepared", events)
            self.assertNotIn("tag_created", events)
            self.assertEqual(ledger.read().ledger["entries"], [])
            self.assertEqual(transport.refs, {})
            self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])

    def test_unrecorded_and_mismatching_refs_quarantine_permanently_after_removal(self):
        # Unrecorded valid annotated ref with no durable intent.
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        transport.add_annotated_tag("beta-v0.0.0", fixture.bundle["commit"])
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.ReconciliationError):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            events = [record["event"] for record in ledger.history()]
            self.assertIn("remote_ref_quarantined", events)
            self.assertEqual(ledger.read().ledger["entries"], [])
            transport.refs.pop("beta-v0.0.0")
            calls_before = len(authority.calls)
            with self.assertRaises(promote.QuarantineError):
                promoter.allocate(fixture.request())
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            self.assertEqual(len(authority.calls), calls_before)
            self.assertEqual(requests_for(transport.log, "POST", "/git/refs"), [])
            self.assertEqual(transport.refs, {})

        # Lost response leaves a prepared tag object; a foreign ref mismatches it and is then removed.
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"fail": True}

        def hook(stage, info, *rest):
            if (
                state["fail"]
                and stage == "before"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["fail"] = False
                raise promote.TransportError("synthetic interrupted tag ref write")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            prepared = [record for record in ledger.history() if record["event"] == "tag_object_prepared"]
            self.assertEqual(len(prepared), 1)
            foreign_object = transport.add_annotated_tag("beta-v0.0.0", fixture.bundle["commit"])
            self.assertNotEqual(foreign_object, prepared[0]["details"]["tag_object"])
            with self.assertRaises(promote.ReconciliationError):
                promoter.allocate(fixture.request())
            events = [record["event"] for record in ledger.history()]
            self.assertIn("remote_ref_quarantined", events)
            transport.refs.pop("beta-v0.0.0")
            with self.assertRaises(promote.QuarantineError):
                promoter.allocate(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"], [])

        # Lost response leaves an actual ref whose tag object is then malformed; removal cannot clear quarantine.
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"lost": True, "observation_failed": False}

        def hook(stage, info, *rest):
            if (
                state["lost"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["lost"] = False
                raise promote.TransportError("synthetic lost tag ref response")
            if (
                not state["observation_failed"]
                and not state["lost"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags" in info["path"]
            ):
                state["observation_failed"] = True
                raise promote.TransportError("synthetic reconciliation interruption")

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            self.assertEqual(ledger.read().ledger["entries"], [])
            ref = transport.refs["beta-v0.0.0"]
            transport.tag_objects[ref["sha"]].pop("tagger")
            transport.hook = None
            with self.assertRaises(promote.PromotionError):
                promoter.allocate(fixture.request())
            events = [record["event"] for record in ledger.history()]
            self.assertIn("remote_ref_quarantined", events)
            transport.refs.pop("beta-v0.0.0")
            with self.assertRaises(promote.QuarantineError):
                promoter.allocate(fixture.request())
            self.assertEqual(ledger.read().ledger["entries"], [])

    def test_fresh_reconcile_newly_appearing_unrecorded_ref_quarantines_permanently(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"ref_groups": 0}

        def hook(stage, info, *rest):
            if (
                stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags" in info["path"]
                and len(authority.calls) >= 2
            ):
                state["ref_groups"] += 1
                if state["ref_groups"] == 2:
                    transport.add_annotated_tag("beta-v0.0.1", fake_commit("new-unrecorded-ref"))

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            promoter.allocate(fixture.request())
            with self.assertRaises(promote.PromotionError):
                promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            events = [record["event"] for record in ledger.history()]
            self.assertIn("remote_ref_quarantined", events)
            self.assertEqual(transport.releases, {})
            transport.hook = None
            transport.refs.pop("beta-v0.0.1")
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())
            self.assertEqual(transport.releases, {})
            self.assertEqual(requests_for(transport.log, "POST", "/releases"), [])

    def test_post_write_missing_or_malformed_tag_object_is_permanently_quarantined(self):
        for mode in ("missing", "malformed", "permission", "post_write_malformed"):
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                state = {"after_ref_lost": False, "write_failed": False, "observed": 0, "post_ref": False}

                def hook(stage, info, *rest, mode=mode, state=state, transport=transport):
                    if (
                        not state["write_failed"]
                        and stage == "after"
                        and info["method"] == "POST"
                        and info["path"].endswith("/git/refs")
                    ):
                        state["after_ref_lost"] = True
                        state["write_failed"] = True
                        if mode == "post_write_malformed":
                            state["post_ref"] = True
                            return None
                        raise promote.TransportError("synthetic lost tag ref response")
                    if (
                        state["after_ref_lost"]
                        and stage == "before"
                        and info["method"] == "GET"
                        and "/git/tags/" in info["path"]
                        and "/matching-refs/" not in info["path"]
                    ):
                        state["observed"] += 1
                        if mode == "permission":
                            return promote.HttpResponse(
                                403,
                                {"content-type": "application/json"},
                                b'{"message":"Resource not accessible by integration"}',
                            )
                        if mode == "missing":
                            return promote.HttpResponse(
                                404,
                                {"content-type": "application/json"},
                                b'{"message":"Not Found"}',
                            )
                        sha = info["path"].rsplit("/", 1)[-1]
                        tag_object = copy.deepcopy(transport.tag_objects[sha])
                        tag_object.pop("tagger")
                        return promote.HttpResponse(
                            200,
                            {"content-type": "application/json"},
                            json.dumps(tag_object).encode("utf-8"),
                        )
                    return None

                transport.hook = hook
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority, full=False)
                    if mode == "permission":
                        with self.assertRaises(promote.InterruptedResponse):
                            promoter.allocate(fixture.request())
                        ledger = store.open("example/plugin", 1)
                        events = [record["event"] for record in ledger.history()]
                        self.assertNotIn("remote_ref_quarantined", events)
                        transport.hook = None
                        recovered = promoter.allocate(fixture.request())
                        self.assertEqual(recovered.action, "recovered")
                        self.assertEqual(recovered.state, "tagged")
                        self.assertEqual(
                            ledger.read().ledger["entries"][0]["evidence"]["approval_digest"],
                            recovered.tag_authorization["original_approval_digest"],
                        )
                    else:
                        with self.assertRaises(promote.PromotionError):
                            promoter.allocate(fixture.request())
                        ledger = store.open("example/plugin", 1)
                        events = [record["event"] for record in ledger.history()]
                        self.assertIn("remote_ref_quarantined", events)
                        self.assertEqual(ledger.read().ledger["entries"], [])
                        transport.hook = None
                        transport.refs.pop("beta-v0.0.0")
                        with self.assertRaises(promote.QuarantineError):
                            promoter.allocate(fixture.request())
                        self.assertEqual(ledger.read().ledger["entries"], [])

    def test_permission_failure_during_frame_observation_does_not_quarantine(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"active": True}

        def hook(stage, info, *rest):
            if (
                state["active"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags" in info["path"]
            ):
                state["active"] = False
                return promote.HttpResponse(
                    403,
                    {"content-type": "application/json"},
                    b'{"message":"Resource not accessible by integration"}',
                )
            return None

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.PromotionError):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            events = [record["event"] for record in ledger.history()]
            self.assertNotIn("remote_ref_quarantined", events)
            self.assertEqual(ledger.read().ledger["entries"], [])
            transport.hook = None
            allocation = promoter.allocate(fixture.request())
            self.assertEqual(allocation.state, "tagged")
            result = promoter.promote(fixture.request())
            self.assertEqual(result.state, "verified")
            self.assertEqual(transport.releases[next(iter(transport.releases))]["draft"], False)

    def test_fresh_reconcile_confirmed_tag_and_ref_conflicts_quarantine_before_downgrade(self):
        for mode in ("malformed_object", "missing_object", "parse_error"):
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority)
                    first = promoter.promote(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    entry_before = ledger.read().ledger["entries"][0]
                    if mode == "parse_error":
                        valid_ref = {
                            "ref": "refs/tags/beta-v0.0.0",
                            "object": {
                                "sha": entry_before["tag_object"],
                                "type": "tag",
                            },
                        }

                        def hook(stage, info, *rest, valid_ref=valid_ref):
                            if (
                                stage == "before"
                                and info["method"] == "GET"
                                and "/git/matching-refs/tags/" in info["path"]
                            ):
                                return promote.HttpResponse(
                                    200,
                                    {"content-type": "application/json"},
                                    json.dumps([valid_ref, {}]).encode("utf-8"),
                                )
                            return None

                        transport.hook = hook
                    else:
                        bad_sha = fake_commit(f"new-unrecorded-{mode}")
                        transport.tag_objects[bad_sha] = {
                            "sha": bad_sha,
                            "tag": "beta-v0.0.1",
                            "message": "beta-v0.0.1",
                            "object": {"sha": fake_commit("other"), "type": "commit"},
                            "tagger": {
                                "name": "Alice Example",
                                "email": "alice@example.invalid",
                                "date": FIXED_TIME,
                            },
                        }
                        if mode == "malformed_object":
                            transport.tag_objects[bad_sha].pop("tagger")
                        elif mode == "missing_object":
                            del transport.tag_objects[bad_sha]
                        transport.refs["beta-v0.0.1"] = {
                            "sha": bad_sha,
                            "type": "tag",
                            "commit": fake_commit("other"),
                            "tag_name": "beta-v0.0.1",
                        }
                    with self.assertRaises(promote.ReconciliationError):
                        promoter.promote(fixture.request())
                    events = [record["event"] for record in ledger.history()]
                    self.assertIn("remote_ref_quarantined", events)
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "verified")
                    self.assertEqual(ledger.read().ledger["entries"][0]["evidence"], entry_before["evidence"])
                    self.assertEqual(
                        stored_receipt(store, "example/plugin", "beta-v0.0.0"),
                        first.receipt,
                    )
                    transport.hook = None
                    transport.refs.pop("beta-v0.0.1", None)
                    with self.assertRaises(promote.QuarantineError):
                        promoter.promote(fixture.request())

    def test_verify_live_refreshes_snapshot_after_fresh_reconcile_quarantine(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"refs": 0, "armed": False}

        def hook(stage, info, *rest):
            if (
                state["armed"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags" in info["path"]
            ):
                state["refs"] += 1
                if state["refs"] == 2:
                    transport.add_annotated_tag("beta-v0.0.1", fake_commit("new-unrecorded-ref"))

        transport.hook = hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            first = promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            state["refs"] = 0
            state["armed"] = True
            with self.assertRaises(promote.PromotionError):
                promoter.promote(fixture.request())
            entry = ledger.read().ledger["entries"][0]
            self.assertEqual(entry["state"], "quarantined")
            self.assertEqual(entry["evidence"], entry_before["evidence"])
            with self.assertRaises(promote.ReceiptError):
                stored_receipt(store, "example/plugin", "beta-v0.0.0")
            self.assertIn("remote_ref_quarantined", [record["event"] for record in ledger.history()])
            transport.hook = None
            transport.refs.pop("beta-v0.0.1")
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())

    def test_reconcile_remote_quarantines_unrecorded_object_conflict_with_existing_entry(self):
        for mode in ("malformed", "missing"):
            with self.subTest(mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority, full=False)
                    promoter.allocate(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    bad_sha = fake_commit(f"unrecorded-{mode}")
                    if mode == "malformed":
                        transport.tag_objects[bad_sha] = {
                            "sha": bad_sha,
                            "tag": "beta-v0.0.1",
                            "message": "beta-v0.0.1",
                            "object": {"sha": fake_commit("other"), "type": "commit"},
                            "tagger": {
                                "name": "Alice Example",
                                "email": "alice@example.invalid",
                                "date": FIXED_TIME,
                            },
                        }
                        transport.tag_objects[bad_sha].pop("tagger")
                    transport.refs["beta-v0.0.1"] = {
                        "sha": bad_sha,
                        "type": "tag",
                        "commit": fake_commit("other"),
                        "tag_name": "beta-v0.0.1",
                    }
                    with self.assertRaises(promote.PromotionError):
                        promoter.promote(fixture.request())
                    events = [record["event"] for record in ledger.history()]
                    self.assertIn("remote_ref_quarantined", events)
                    self.assertEqual(ledger.read().ledger["entries"][0]["state"], "tagged")
                    transport.refs.pop("beta-v0.0.1")
                    with self.assertRaises(promote.QuarantineError):
                        promoter.promote(fixture.request())

    def test_confirmed_ref_listing_and_ledger_conflicts_never_downgraded(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"lost": False}

        def hook(stage, info, *rest):
            if (
                not state["lost"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["lost"] = True
                raise promote.TransportError("synthetic lost tag ref response")
            if (
                state["lost"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags/" in info["path"]
            ):
                return promote.HttpResponse(
                    200,
                    {"content-type": "application/json"},
                    b"[]",
                )
            if (
                state["lost"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags/" in info["path"]
            ):
                return promote.HttpResponse(
                    200,
                    {"content-type": "application/json"},
                    json.dumps([{"ref": "not-a-tag-ref"}]).encode("utf-8"),
                )
            return None

        def malformed_hook(stage, info, *rest):
            if (
                not state["lost"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["lost"] = True
                raise promote.TransportError("synthetic lost tag ref response")
            if (
                state["lost"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/matching-refs/tags/" in info["path"]
            ):
                return promote.HttpResponse(
                    200,
                    {"content-type": "application/json"},
                    json.dumps([{"ref": "not-a-tag-ref"}]).encode("utf-8"),
                )
            return None

        transport.hook = malformed_hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.ReconciliationError) as caught:
                promoter.allocate(fixture.request())
            self.assertNotIsInstance(caught.exception, promote.InterruptedResponse)
            ledger = store.open("example/plugin", 1)
            self.assertIn("remote_ref_quarantined", [record["event"] for record in ledger.history()])
            transport.hook = None
            transport.refs.pop("beta-v0.0.0", None)
            with self.assertRaises(promote.QuarantineError):
                promoter.allocate(fixture.request())

        error_factories = (
            lambda: promote.TagDriftError("beta-v0.0.0", "synthetic drift"),
            lambda: promote.LedgerConflict("synthetic ledger conflict"),
            lambda: promote.LedgerCorrupt("synthetic ledger corruption"),
        )
        for path in ("post_write", "lost_response"):
            for factory in error_factories:
                with self.subTest(path=path, error=type(factory()).__name__):
                    fixture = make_fixture()
                    transport = FakeGitHubTransport()
                    authority = FakeAuthority()
                    if path == "lost_response":
                        def hook(stage, info, *rest):
                            if (
                                stage == "after"
                                and info["method"] == "POST"
                                and info["path"].endswith("/git/refs")
                            ):
                                raise promote.TransportError("synthetic lost tag ref response")
                            return None

                        transport.hook = hook
                    with tempfile.TemporaryDirectory() as directory:
                        store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                        promoter = make_promoter(store, transport, authority, full=False)
                        original = promoter._observed_remote_refs
                        calls = {"count": 0}

                        def flaky(*args, **kwargs):
                            calls["count"] += 1
                            if calls["count"] == 3:
                                raise factory()
                            return original(*args, **kwargs)

                        with mock.patch.object(promoter, "_observed_remote_refs", side_effect=flaky):
                            with self.assertRaises(type(factory())) as caught:
                                promoter.allocate(fixture.request())
                        self.assertNotIsInstance(caught.exception, promote.InterruptedResponse)

    def test_uncorroborated_404_and_malformed_transport_json_do_not_quarantine(self):
        fixture = make_fixture()
        sha = fake_commit("missing-tag-object")
        for mode in ("uncorroborated_404", "corroborated_404", "malformed_transport_json"):
            with self.subTest(mode=mode):
                transport = FakeGitHubTransport()
                state = {"active": True, "repo_blocked": True}

                def hook(stage, info, *rest, mode=mode, state=state):
                    if stage != "before" or info["method"] != "GET":
                        return None
                    if "/git/tags/" in info["path"] and "/matching-refs/" not in info["path"]:
                        if not state["active"]:
                            return None
                        state["active"] = False
                        if mode == "malformed_transport_json":
                            return promote.HttpResponse(
                                200, {"content-type": "text/html"}, b"<html>not json</html>"
                            )
                        return promote.HttpResponse(
                            404,
                            {"content-type": "application/json"},
                            b'{"message":"Not Found"}',
                        )
                    if (
                        mode == "uncorroborated_404"
                        and state["repo_blocked"]
                        and info["path"].endswith("/repos/example/plugin")
                    ):
                        state["repo_blocked"] = False
                        return promote.HttpResponse(
                            403,
                            {"content-type": "application/json"},
                            b'{"message":"Resource not accessible by integration"}',
                        )
                    return None

                transport.hook = hook
                client = promote.GitHubClient(transport, token="synthetic-token")
                if mode == "corroborated_404":
                    with self.assertRaises(promote.TagObjectNotFound):
                        client.get_git_tag(
                            "example/plugin", sha, corroborate_missing=True, expected_repository_id=1
                        )
                elif mode == "malformed_transport_json":
                    with self.assertRaises(promote.GitHubApiError) as caught:
                        client.get_git_tag("example/plugin", sha)
                    self.assertNotIsInstance(caught.exception, promote.TagObjectIdentityError)
                else:
                    with self.assertRaises(promote.GitHubNotFound) as caught:
                        client.get_git_tag(
                            "example/plugin", sha, corroborate_missing=True, expected_repository_id=1
                        )
                    self.assertNotIsInstance(caught.exception, promote.TagObjectNotFound)

        for mode in ("uncorroborated_404", "malformed_transport_json"):
            with self.subTest(promoter_mode=mode):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()
                state = {"lost": False}

                def hook(stage, info, *rest, mode=mode, state=state):
                    if (
                        not state["lost"]
                        and stage == "after"
                        and info["method"] == "POST"
                        and info["path"].endswith("/git/refs")
                    ):
                        state["lost"] = True
                        raise promote.TransportError("synthetic lost tag ref response")
                    if (
                        state["lost"]
                        and stage == "before"
                        and info["method"] == "GET"
                        and "/git/tags/" in info["path"]
                        and "/matching-refs/" not in info["path"]
                    ):
                        if mode == "malformed_transport_json":
                            return promote.HttpResponse(
                                200, {"content-type": "text/html"}, b"<html>not json</html>"
                            )
                        return promote.HttpResponse(
                            404,
                            {"content-type": "application/json"},
                            b'{"message":"Not Found"}',
                        )
                    if (
                        mode == "uncorroborated_404"
                        and state["lost"]
                        and stage == "before"
                        and info["method"] == "GET"
                        and info["path"].endswith("/repos/example/plugin")
                    ):
                        return promote.HttpResponse(
                            403,
                            {"content-type": "application/json"},
                            b'{"message":"Resource not accessible by integration"}',
                        )
                    return None

                transport.hook = hook
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority, full=False)
                    with self.assertRaises(promote.InterruptedResponse):
                        promoter.allocate(fixture.request())
                    ledger = store.open("example/plugin", 1)
                    self.assertNotIn(
                        "remote_ref_quarantined",
                        [record["event"] for record in ledger.history()],
                    )
                    self.assertEqual(ledger.read().ledger["entries"], [])
                    transport.hook = None
                    recovered = promoter.allocate(fixture.request())
                    self.assertEqual(recovered.action, "recovered")
                    self.assertEqual(recovered.state, "tagged")

    def test_tag_absence_corroboration_requires_exact_repo_id_and_allows_read_only(self):
        fixture = make_fixture()
        sha = fake_commit("missing-tag-object")
        for mode in ("wrong_id", "read_only"):
            with self.subTest(mode=mode):
                transport = FakeGitHubTransport()
                if mode == "wrong_id":
                    transport.repository_id = 999
                else:
                    transport.repository_permissions["push"] = False
                state = {"active": True}

                def hook(stage, info, *rest, state=state):
                    if (
                        state["active"]
                        and stage == "before"
                        and info["method"] == "GET"
                        and "/git/tags/" in info["path"]
                        and "/matching-refs/" not in info["path"]
                    ):
                        state["active"] = False
                        return promote.HttpResponse(
                            404,
                            {"content-type": "application/json"},
                            b'{"message":"Not Found"}',
                        )
                    return None

                transport.hook = hook
                client = promote.GitHubClient(transport, token="synthetic-token")
                if mode == "wrong_id":
                    with self.assertRaises(promote.GitHubNotFound) as caught:
                        client.get_git_tag(
                            "example/plugin", sha, corroborate_missing=True, expected_repository_id=1
                        )
                    self.assertNotIsInstance(caught.exception, promote.TagObjectNotFound)
                else:
                    with self.assertRaises(promote.TagObjectNotFound):
                        client.get_git_tag(
                            "example/plugin", sha, corroborate_missing=True, expected_repository_id=1
                        )

        # A recreated repository sharing the name but a different id must not quarantine a lost-response ref.
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        state = {"lost": False, "tag_404": False, "tag_unavailable": True}

        def promoter_hook(stage, info, *rest):
            if (
                not state["lost"]
                and stage == "after"
                and info["method"] == "POST"
                and info["path"].endswith("/git/refs")
            ):
                state["lost"] = True
                raise promote.TransportError("synthetic lost tag ref response")
            if (
                state["lost"]
                and stage == "before"
                and info["method"] == "GET"
                and "/git/tags/" in info["path"]
                and "/matching-refs/" not in info["path"]
            ):
                if state["tag_unavailable"]:
                    return promote.HttpResponse(
                        503,
                        {"content-type": "application/json"},
                        b'{"message":"synthetic unavailable"}',
                    )
                if state["tag_404"]:
                    return promote.HttpResponse(
                        404,
                        {"content-type": "application/json"},
                        b'{"message":"Not Found"}',
                    )
            return None

        transport.hook = promoter_hook
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority, full=False)
            with self.assertRaises(promote.InterruptedResponse):
                promoter.allocate(fixture.request())
            ledger = store.open("example/plugin", 1)
            transport.repository_id = 999
            state["tag_unavailable"] = False
            state["tag_404"] = True
            with self.assertRaises(promote.PromotionError):
                promoter.allocate(fixture.request())
            self.assertNotIn(
                "remote_ref_quarantined",
                [record["event"] for record in ledger.history()],
            )
            self.assertEqual(ledger.read().ledger["entries"], [])
            transport.hook = None
            transport.repository_id = 1
            recovered = promoter.allocate(fixture.request())
            self.assertEqual(recovered.action, "recovered")
            self.assertEqual(recovered.state, "tagged")

    def test_create_tag_object_lost_response_confirmed_conflicts_not_downgraded(self):
        for label in ("remote_ref", "tag_drift", "ledger_conflict", "ledger_corrupt"):
            with self.subTest(label=label):
                fixture = make_fixture()
                transport = FakeGitHubTransport()
                authority = FakeAuthority()

                def hook(stage, info, *rest):
                    if (
                        stage == "after"
                        and info["method"] == "POST"
                        and info["path"].endswith("/git/tags")
                    ):
                        raise promote.TransportError("synthetic lost tag object response")
                    return None

                transport.hook = hook
                with tempfile.TemporaryDirectory() as directory:
                    store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
                    promoter = make_promoter(store, transport, authority, full=False)
                    original = promoter._observed_remote_refs
                    calls = {"count": 0}

                    def error_factory():
                        if label == "remote_ref":
                            return promote.RemoteRefIdentityError(0, "synthetic ref conflict")
                        if label == "tag_drift":
                            return promote.TagDriftError("beta-v0.0.0", "synthetic drift")
                        if label == "ledger_conflict":
                            return promote.LedgerConflict("synthetic ledger conflict")
                        return promote.LedgerCorrupt("synthetic ledger corruption")

                    def flaky(*args, **kwargs):
                        calls["count"] += 1
                        if calls["count"] == 3:
                            raise error_factory()
                        return original(*args, **kwargs)

                    with mock.patch.object(promoter, "_observed_remote_refs", side_effect=flaky):
                        if label == "remote_ref":
                            with self.assertRaises(promote.ReconciliationError) as caught:
                                promoter.allocate(fixture.request())
                        else:
                            with self.assertRaises(type(error_factory())) as caught:
                                promoter.allocate(fixture.request())
                    self.assertNotIsInstance(caught.exception, promote.InterruptedResponse)
                    ledger = store.open("example/plugin", 1)
                    if label == "remote_ref":
                        self.assertIn(
                            "remote_ref_quarantined",
                            [record["event"] for record in ledger.history()],
                        )
                    self.assertEqual(transport.refs, {})

    def test_expected_tag_object_identity_error_preserved_and_quarantined(self):
        fixture = make_fixture()
        transport = FakeGitHubTransport()
        tag_sha = transport.add_annotated_tag("beta-v0.0.0", fixture.bundle["commit"])
        transport.tag_objects[tag_sha].pop("tagger")
        client = promote.GitHubClient(transport, token="synthetic-token")
        observation = client.observe_beta_remote_refs(
            "example/plugin",
            expected_entries={
                "beta-v0.0.0": {
                    "tag_object": tag_sha,
                    "commit": fixture.bundle["commit"],
                }
            },
            expected_repository_id=1,
        )
        outcome = observation.expected_outcomes["beta-v0.0.0"]
        self.assertEqual(outcome.kind, "inconclusive")
        self.assertIsInstance(outcome.error, promote.TagObjectIdentityError)

        fixture = make_fixture()
        transport = FakeGitHubTransport()
        authority = FakeAuthority()
        with tempfile.TemporaryDirectory() as directory:
            store = promote.PromotionStore(directory, clock=lambda: FIXED_TIME)
            promoter = make_promoter(store, transport, authority)
            promoter.promote(fixture.request())
            ledger = store.open("example/plugin", 1)
            entry_before = ledger.read().ledger["entries"][0]
            expected_sha = entry_before["tag_object"]
            state = {"active": True}

            def hook(stage, info, *rest):
                if (
                    state["active"]
                    and stage == "before"
                    and info["method"] == "GET"
                    and info["path"].endswith(f"/git/tags/{expected_sha}")
                ):
                    state["active"] = False
                    tag_object = copy.deepcopy(transport.tag_objects[expected_sha])
                    tag_object.pop("tagger")
                    return promote.HttpResponse(
                        200,
                        {"content-type": "application/json"},
                        json.dumps(tag_object).encode("utf-8"),
                    )
                return None

            transport.hook = hook
            with self.assertRaises(promote.ReconciliationError):
                promoter.promote(fixture.request())
            self.assertIn(
                "remote_ref_quarantined",
                [record["event"] for record in ledger.history()],
            )
            transport.hook = None
            with self.assertRaises(promote.QuarantineError):
                promoter.promote(fixture.request())


class AdapterAndWorkflowTests(unittest.TestCase):
    def test_load_bundle_directory_and_workflow_request_reject_unsafe_entries(self):
        fixture = make_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact_dir = root / "release"
            artifact_dir.mkdir()
            for name, content in fixture.files.items():
                (artifact_dir / name).write_bytes(content)
            bundle_path = root / "bundle.json"
            bundle_path.write_text(json.dumps(fixture.bundle), encoding="utf-8")
            request = promote.workflow_request(
                bundle_path,
                artifact_dir,
                repository_id=1,
                tag_message="workflow adapter",
                as_of=AS_OF,
            )
            self.assertEqual(request.files, fixture.files)
            self.assertEqual(request.bundle, fixture.bundle)
            self.assertEqual(request.tag, "beta-v0.0.0")
            (artifact_dir / "extra.txt").write_text("extra", encoding="utf-8")
            with self.assertRaises(promote.ValidationError):
                promote.workflow_request(bundle_path, artifact_dir, repository_id=1, as_of=AS_OF)
            (artifact_dir / "extra.txt").unlink()
            saved = (artifact_dir / "conformance.json").read_bytes()
            (artifact_dir / "conformance.json").unlink()
            (artifact_dir / "conformance.json").symlink_to(artifact_dir / "SHA256SUMS")
            with self.assertRaises(promote.ValidationError):
                promote.workflow_request(bundle_path, artifact_dir, repository_id=1, as_of=AS_OF)
            (artifact_dir / "conformance.json").unlink()
            (artifact_dir / "conformance.json").write_bytes(saved)
            nested = artifact_dir / "nested"
            nested.mkdir()
            with self.assertRaises(promote.ValidationError):
                promote.workflow_request(bundle_path, artifact_dir, repository_id=1, as_of=AS_OF)
            nested.rmdir()
            tampered = (artifact_dir / "conformance.json").read_bytes() + b"x"
            (artifact_dir / "conformance.json").write_bytes(tampered)
            with self.assertRaises(promote.BundleIntegrityError):
                promote.workflow_request(bundle_path, artifact_dir, repository_id=1, as_of=AS_OF)

    def test_shared_workflow_keeps_shared_validator_and_disabled_publication_gate(self):
        import check as check_script
        import yaml

        root = Path(__file__).resolve().parents[1]
        workflow_text = (root / ".github" / "workflows" / "reusable-release.yml").read_text(encoding="utf-8")
        workflow = yaml.safe_load(workflow_text)
        protocol_text = (root / "scripts" / "release_protocol.py").read_text(encoding="utf-8")
        self.assertEqual(check_script.release_protocol_embedding(workflow, protocol_text), [])
        self.assertEqual(check_script.release_workflow_failures(workflow), [])
        self.assertIn("RELEASE_PROTOCOL_CHUNK_01", workflow_text)
        self.assertIn("Publication is disabled", workflow_text)
        self.assertIn("#31", workflow_text)
        self.assertNotIn("gh release create", workflow_text)
        self.assertNotIn("contents: write", workflow_text)


if __name__ == "__main__":
    unittest.main()

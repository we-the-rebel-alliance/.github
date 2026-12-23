#!/usr/bin/env python3
"""Tests for the operator-controlled release canary plan, simulation and verifier."""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_canary as canary  # noqa: E402
import release_protocol as protocol  # noqa: E402

FIXED_NOW = "2026-12-22T12:00:00Z"
FIXED_PIN = "a" * 40
TOTAL_CONTROLS = sum(len(controls) for controls in canary.SCENARIOS.values())


def copy_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def edit_json(path: Path, mutator) -> None:
    value = copy_json(path)
    mutator(value)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


class PlanValidation(unittest.TestCase):
    def setUp(self):
        self.plan = canary.make_plan(FIXED_NOW, FIXED_PIN)

    def test_the_plan_has_public_private_disposable_canaries_and_separate_authority(self):
        plan = canary.validate_plan(self.plan)
        visibilities = {target["visibility"] for target in plan["targets"]}
        self.assertEqual(visibilities, {"public", "private"})
        self.assertTrue(all(target["disposable"] and not target["product"] for target in plan["targets"]))
        self.assertNotEqual(plan["authority"]["granted_by"], plan["authority"]["grantee"])
        self.assertEqual(plan["authority"]["approved_workflow_commit"], FIXED_PIN)
        self.assertEqual(plan["evidence"]["classification"], "restricted")
        for scenario, controls in canary.SCENARIOS.items():
            kinds = {item["kind"] for item in controls.values()}
            self.assertEqual(kinds, {"pass", "fail"}, scenario)

    def test_a_product_repository_target_is_rejected(self):
        bad = copy.deepcopy(self.plan)
        bad["targets"][0]["repository"] = "canary-lab/product-example"
        bad["targets"][0]["product"] = True
        with self.assertRaisesRegex(canary.CanaryProblem, "disposable canary"):
            canary.validate_plan(bad)

    def test_both_public_and_private_targets_are_required(self):
        bad = copy.deepcopy(self.plan)
        bad["targets"] = [bad["targets"][0]]
        with self.assertRaisesRegex(canary.CanaryProblem, "at least"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["targets"][1]["visibility"] = "public"
        bad["targets"][1]["runner"] = "boxd-public"
        with self.assertRaisesRegex(canary.CanaryProblem, "both public and private"):
            canary.validate_plan(bad)

    def test_a_mismatched_runner_is_rejected(self):
        bad = copy.deepcopy(self.plan)
        bad["targets"][0]["runner"] = "boxd"
        with self.assertRaisesRegex(canary.CanaryProblem, "boxd-public"):
            canary.validate_plan(bad)

    def test_unknown_schema_kind_and_fields_are_rejected(self):
        for mutate in (
            lambda plan: plan.update({"schema": 2}),
            lambda plan: plan.update({"kind": "other"}),
            lambda plan: plan.update({"extra": True}),
            lambda plan: plan["central_workflow"].update({"commit": "short"}),
        ):
            bad = copy.deepcopy(self.plan)
            mutate(bad)
            with self.assertRaises(canary.CanaryProblem):
                canary.validate_plan(bad)

    def test_authority_must_be_separate_pinned_scoped_and_bounded(self):
        bad = copy.deepcopy(self.plan)
        bad["authority"]["grantee"] = bad["authority"]["granted_by"]
        with self.assertRaisesRegex(canary.CanaryProblem, "separate authority"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["authority"]["approved_workflow_commit"] = "b" * 40
        with self.assertRaisesRegex(canary.CanaryProblem, "approved workflow commit"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["authority"]["targets"] = ["canary-lab/canary-public"]
        with self.assertRaisesRegex(canary.CanaryProblem, "exactly the canary plan targets"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["authority"]["expires_at"] = "2027-01-22T12:00:00Z"
        with self.assertRaisesRegex(canary.CanaryProblem, "bounded authority window"):
            canary.validate_plan(bad)

    def test_authority_grantor_and_grantee_are_bound_to_owner_and_operator_identities(self):
        bad = copy.deepcopy(self.plan)
        bad["authority"]["granted_by"] = "owner:someone-else"
        with self.assertRaisesRegex(canary.CanaryProblem, "approved owner or delegate"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["authority"]["granted_by"] = "owner:someone-else"
        bad["authority"]["grantee"] = "operator:someone-else"
        with self.assertRaisesRegex(canary.CanaryProblem, "approved owner or delegate"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["authority"]["grantee"] = "operator:someone-else"
        with self.assertRaisesRegex(canary.CanaryProblem, "plan operator identity"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["policy"]["operator"] = bad["policy"]["approved_owners"][0]
        with self.assertRaisesRegex(canary.CanaryProblem, "operator must be separate"):
            canary.validate_plan(bad)

    def test_unknown_scenario_set_is_rejected(self):
        bad = copy.deepcopy(self.plan)
        bad["scenarios"] = bad["scenarios"][:-1]
        with self.assertRaisesRegex(canary.CanaryProblem, "closed canary scenario set"):
            canary.validate_plan(bad)

    def test_evidence_must_be_restricted_with_retention(self):
        bad = copy.deepcopy(self.plan)
        bad["evidence"]["classification"] = "public"
        with self.assertRaisesRegex(canary.CanaryProblem, "restricted evidence"):
            canary.validate_plan(bad)
        bad = copy.deepcopy(self.plan)
        bad["evidence"]["retention_days"] = 0
        with self.assertRaisesRegex(canary.CanaryProblem, "retention_days"):
            canary.validate_plan(bad)


class LedgerEvidenceFailClosed(unittest.TestCase):
    def test_ledger_requires_explicit_stored_digests(self):
        book = canary.LedgerBook("canary-lab/canary-public")
        tag_object = "b" * 40
        commit = "a" * 40
        with self.assertRaisesRegex(canary.CanaryProblem, "bundle_digest"):
            book.add_entry("beta-v0.0.0", "0.0.0-beta", commit, tag_object)
        with self.assertRaisesRegex(canary.CanaryProblem, "bundle_digest"):
            book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", commit, tag_object,
                bundle_digest=None, approval_digest="c" * 64,
            )
        with self.assertRaisesRegex(canary.CanaryProblem, "approval_digest"):
            book.add_entry(
                "beta-v0.0.0", "0.0.0-beta", commit, tag_object,
                bundle_digest="d" * 64, approval_digest=None,
            )
        patch = book.add_entry(
            "beta-v0.0.0", "0.0.0-beta", commit, tag_object,
            bundle_digest="d" * 64, approval_digest="c" * 64,
        )
        book.set_state(patch, "staged", None)
        book.set_state(patch, "published", 101)
        with self.assertRaisesRegex(canary.CanaryProblem, "publication receipt digest"):
            book.set_state(patch, "verified", 101, verification_digest="e" * 64)
        with self.assertRaisesRegex(canary.CanaryProblem, "verification digest"):
            book.set_state(patch, "verified", 101, publication_receipt_digest="f" * 64)
        book.set_state(
            patch, "verified", 101,
            publication_receipt_digest="f" * 64, verification_digest="e" * 64,
        )
        self.assertEqual(book.document["entries"][0]["state"], "verified")


class RealReleaseContractInputs(unittest.TestCase):
    def test_the_canary_uses_the_real_positive_vectors_and_validators(self):
        templates = canary.positive_templates()
        release_case = templates["release/plugin-valid"]
        bundle_case = templates["bundle/signed-valid"]
        receipt_case = templates["receipt/verified-valid"]
        inventory_case = templates["inventory/valid"]
        protocol.validate_inventory(inventory_case["document"])
        protocol.validate_release(
            release_case["document"], inventory=release_case["context"]["inventory"], as_of="2026-12-22"
        )
        protocol.validate_bundle(bundle_case["document"], as_of="2026-12-22")
        protocol.validate_receipt(
            receipt_case["document"], bundle=receipt_case["context"]["bundle"], as_of="2026-12-22"
        )
        self.assertTrue(protocol.publication_gates()["#30"]["complete"])
        for issue in ("#31", "#32", "#33", "#34"):
            self.assertFalse(protocol.publication_gates()[issue]["complete"])
        with self.assertRaisesRegex(protocol.Problem, "#31"):
            protocol.validate_publication_preconditions(
                release_case["document"],
                release_case["context"]["inventory"],
                bundle_case["document"],
                as_of="2026-12-22",
            )

    def test_the_canary_has_no_automatic_effect_path_or_publication_enablement(self):
        source = (Path(__file__).resolve().parent / "release_canary.py").read_text(encoding="utf-8")
        for forbidden in ("import urllib", "import requests", "import http.client", "import socket", "gh ", "--clobber"):
            self.assertNotIn(forbidden, source)
        workflows = Path(__file__).resolve().parents[1] / ".github" / "workflows"
        for path in sorted(workflows.glob("*.yml")):
            self.assertNotIn("release_canary", path.read_text(encoding="utf-8"), path.name)
        release = (workflows / "reusable-release.yml").read_text(encoding="utf-8")
        self.assertIn("Publication is disabled", release)
        self.assertIn("Refuse publication until the remaining release gates are complete", release)


class MinisignPrerequisite(unittest.TestCase):
    def test_missing_minisign_fails_instead_of_skipping(self):
        with mock.patch.dict(os.environ, {"PATH": "", "RELEASE_CANARY_MINISIGN": "", "MINISIGN": ""}):
            self.assertIsNone(canary.find_minisign())
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "run"
            with mock.patch.object(canary, "find_minisign", return_value=None):
                with self.assertRaisesRegex(canary.CanaryProblem, "minisign is required"):
                    canary.run_synthetic_canary(target, FIXED_NOW)


class SyntheticRunFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.minisign = canary.find_minisign()
        if cls.minisign is None:
            raise AssertionError(
                "minisign is a required test prerequisite; #31 owns installing it in CI and these tests must fail"
            )
        cls.temporary = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temporary.name) / "run"
        canary.run_synthetic_canary(cls.base, FIXED_NOW, cls.minisign)
        cls.base_report = canary.verify_run(cls.base, cls.minisign)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def fresh_run(self) -> tuple[tempfile.TemporaryDirectory, Path]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        target = Path(temporary.name) / "run"
        shutil.copytree(self.base, target)
        return temporary, target

    def test_every_required_control_passes_and_synthetic_evidence_never_claims_production_qualification(self):
        report = canary.verify_run(self.base, self.minisign)
        self.assertEqual(report["status"], "complete", report["gaps"])
        self.assertTrue(report["valid"])
        self.assertEqual(report["gaps"], [])
        self.assertEqual(report["qualification"], "not-claimed")
        self.assertEqual(len(report["verified_controls"]), TOTAL_CONTROLS)
        self.assertEqual(len(report["cases"]), TOTAL_CONTROLS)
        self.assertTrue(all(item["status"] == "verified" for item in report["cases"]))
        self.assertTrue(report["publication_disabled"])
        self.assertFalse(report["publication_gates"]["#34"]["complete"])
        for scenario, controls in canary.SCENARIOS.items():
            self.assertEqual(set(report["coverage"][scenario]), set(controls))
            self.assertTrue(all(value == "verified" for value in report["coverage"][scenario].values()))

    def test_relabelling_synthetic_evidence_as_operator_recorded_stays_blocked(self):
        _, run = self.fresh_run()
        edit_json(run / "run.json", lambda doc: doc.update({"evidence_class": "operator-recorded"}))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["qualification"], "blocked")
        self.assertFalse(report["valid"])
        self.assertTrue(any("trusted external verifier" in gap for gap in report["gaps"]), report["gaps"])
        _, run2 = self.fresh_run()
        edit_json(
            run2 / "run.json",
            lambda doc: doc.update({"evidence_class": "operator-recorded", "self_asserted": True}),
        )
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertEqual(report2["qualification"], "blocked")
        self.assertTrue(any("closed run schema" in gap for gap in report2["gaps"]))
        _, run3 = self.fresh_run()
        relative = "cases/signing/pass-valid-signature"
        edit_json(run3 / "run.json", lambda doc: doc["cases"].remove(relative))
        shutil.rmtree(run3 / relative)
        blocked = canary.verify_run(run3, self.minisign)
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(blocked["qualification"], "blocked")
        self.assertTrue(any("missing case for signing/pass-valid-signature" in gap for gap in blocked["gaps"]))

    def test_a_missing_case_is_an_evidence_gap(self):
        _, run = self.fresh_run()
        relative = "cases/mirror/fail-mirror-collision"
        edit_json(run / "run.json", lambda doc: doc["cases"].remove(relative))
        shutil.rmtree(run / relative)
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["coverage"]["mirror"]["fail-mirror-collision"], "missing")
        self.assertTrue(any("no verified fail or quarantine control" in gap for gap in report["gaps"]))

    def test_duplicate_and_unlisted_cases_are_evidence_gaps(self):
        _, run = self.fresh_run()
        relative = "cases/approval/pass-current-approval"
        edit_json(run / "run.json", lambda doc: doc["cases"].append(relative))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("duplicated" in gap or "duplicate case" in gap for gap in report["gaps"]))
        self.assertEqual(report["coverage"]["approval"]["pass-current-approval"], "duplicate")
        _, run2 = self.fresh_run()
        shutil.copytree(run2 / "cases/signing/pass-valid-signature", run2 / "cases/extra/unlisted")
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("unlisted case directory" in gap for gap in report2["gaps"]))

    def test_recorded_observations_must_match_the_store(self):
        _, run = self.fresh_run()
        case = run / "cases/counter/pass-next-patch/case.json"
        edit_json(case, lambda doc: doc["observations"].update({"release_count": 99}))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("recorded observations differ" in gap for gap in report["gaps"]))
        _, run2 = self.fresh_run()
        case2 = run2 / "cases/exception/pass-bounded-exception/case.json"
        edit_json(case2, lambda doc: doc.pop("observations"))
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("observations are missing" in gap for gap in report2["gaps"]))

    def test_missing_evidence_policy_or_pin_is_a_gap(self):
        _, run = self.fresh_run()
        edit_json(run / "run.json", lambda doc: doc["evidence"].update({"classification": "public"}))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("restricted" in gap for gap in report["gaps"]))
        _, run2 = self.fresh_run()
        edit_json(run2 / "run.json", lambda doc: doc.update({"central_workflow_pin": "b" * 40}))
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("central_workflow_pin" in gap for gap in report2["gaps"]))
        _, run3 = self.fresh_run()
        edit_json(run3 / "run.json", lambda doc: doc.update({"started_at": "2026-12-21T12:00:00Z"}))
        report3 = canary.verify_run(run3, self.minisign)
        self.assertEqual(report3["status"], "blocked")
        self.assertTrue(any("authority" in gap for gap in report3["gaps"]))

    def test_expired_authority_and_wrong_target_are_evidence_gaps(self):
        _, run = self.fresh_run()
        case = run / "cases/canary-targets/pass-private-signed/case.json"
        edit_json(
            case,
            lambda doc: doc["request"].update(
                {"repository": "canary-lab/product-example", "product": True, "visibility": "public"}
            ),
        )
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("not an approved disposable canary target" in gap for gap in report["gaps"]))
        _, run2 = self.fresh_run()
        edit_json(
            run2 / "run.json",
            lambda doc: doc["plan"]["authority"].update({"expires_at": "2026-12-22T12:05:00Z"}),
        )
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("authority" in gap for gap in report2["gaps"]))

    def test_tampered_release_bytes_and_ledger_are_detected(self):
        _, run = self.fresh_run()
        asset = run / "cases/canary-targets/pass-public-signed/store/releases/beta-v0.0.0/assets/conformance.json"
        asset.write_bytes(b"tampered\n")
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("differ" in gap or "digest" in gap for gap in report["gaps"]))
        _, run2 = self.fresh_run()
        ledger_path = run2 / "cases/canary-targets/pass-public-signed/store/ledger.json"
        edit_json(ledger_path, lambda doc: doc["entries"][0].update({"state": "abandoned", "release_id": None}))
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("ledger" in gap for gap in report2["gaps"]))

    def test_fail_controls_verify_state_not_only_the_outcome_label(self):
        cases = [
            (
                "cases/publish-recovery/fail-bad-download-quarantine/store/releases/beta-v0.0.1/assets/conformance.json",
                None,
            ),
            ("cases/mirror/fail-mirror-collision/store/mirror/beta-v0.0.0/assets/conformance.json", None),
            ("cases/final-root-check/fail-last-root-check-fails/store/legacy/inventory-after.json", None),
        ]
        for relative, _ in cases:
            _, run = self.fresh_run()
            path = run / relative
            if "bad-download" in relative:
                # Restore the expected bytes from the seal so the expected corruption is missing.
                seal = copy_json(
                    run / "cases/publish-recovery/fail-bad-download-quarantine/store/tags/beta-v0.0.1/seal.json"
                )
                expected = next(item for item in seal["files"] if item["name"] == "conformance.json")
                # The staged asset has exactly those bytes; copy it onto the published release asset.
                staged = run / "cases/publish-recovery/fail-bad-download-quarantine/store/tags/beta-v0.0.1/assets/conformance.json"
                self.assertEqual(canary.sha256_file(staged), expected["sha256"])
                path.write_bytes(staged.read_bytes())
            elif "mirror" in relative:
                seal = copy_json(run / "cases/mirror/fail-mirror-collision/store/tags/beta-v0.0.0/seal.json")
                staged = run / "cases/mirror/fail-mirror-collision/store/tags/beta-v0.0.0/assets/conformance.json"
                path.write_bytes(staged.read_bytes())
                self.assertTrue(path.is_file())
                self.assertIsNotNone(seal)
            else:
                edit_json(path, lambda doc: doc["refs"].append("refs/tags/v0.0.11"))
            report = canary.verify_run(run, self.minisign)
            self.assertEqual(report["status"], "blocked", relative)
            self.assertTrue(report["gaps"], relative)

    def test_lost_approval_foreign_draft_and_resume_records_are_checked(self):
        _, run = self.fresh_run()
        approval = run / "cases/approval/fail-lost-approval/store/tags/beta-v0.0.0/approval.json"
        edit_json(approval, lambda doc: doc.update({"status": "current"}))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("lost approval" in gap for gap in report["gaps"]))
        _, run2 = self.fresh_run()
        draft = run2 / "cases/interrupted-upload/fail-foreign-draft/store/releases/beta-v0.0.0.json"
        edit_json(draft, lambda doc: doc.update({"owner_run": "run:canary-owned"}))
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("foreign-draft" in gap for gap in report2["gaps"]))
        _, run3 = self.fresh_run()
        resume = run3 / "cases/interrupted-upload/pass-resume-owned-draft/store/tags/beta-v0.0.0/resume.json"
        edit_json(resume, lambda doc: doc["uploaded_assets"].append(copy.deepcopy(doc["initial_assets"][0])))
        report3 = canary.verify_run(run3, self.minisign)
        self.assertEqual(report3["status"], "blocked")
        self.assertTrue(any("resume" in gap for gap in report3["gaps"]))

    def test_upstream_receipt_and_qualification_gaps_are_checked(self):
        _, run = self.fresh_run()
        receipt = run / "cases/upstream-receipt/fail-quarantined-upstream/store/dependencies/receipt.json"
        edit_json(receipt, lambda doc: doc.update({"state": "verified"}))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("quarantined upstream" in gap or "quarantined" in gap for gap in report["gaps"]))
        _, run2 = self.fresh_run()
        qualification = run2 / "cases/legacy-retirement/fail-retire-before-qualification/store/legacy/qualification.json"
        edit_json(
            qualification,
            lambda doc: doc["coverage"]["publish-recovery"]["fail-bad-download-quarantine"].update(
                {"status": "verified"}
            ),
        )
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("qualification" in gap or "retire" in gap for gap in report2["gaps"]))

    def test_retirement_requires_complete_verified_current_qualification(self):
        qualification_relative = "cases/legacy-retirement/pass-retire-after-qualification/store/legacy/qualification.json"
        mutations = [
            ("complete false", lambda doc: doc.update({"complete": False}), "not complete"),
            (
                "receipt state quarantined",
                lambda doc: doc["replacement"].update({"receipt_state": "quarantined"}),
                "not verified",
            ),
            (
                "stale qualification window",
                lambda doc: doc.update({"qualified_at": "2026-12-22T10:00:00Z", "expires_at": "2026-12-22T10:05:00Z"}),
                "stale",
            ),
            (
                "stale receipt digest",
                lambda doc: doc["replacement"].update({"receipt_sha256": "f" * 64}),
                "receipt digest is stale",
            ),
            (
                "coverage evidence digest differs",
                lambda doc: doc["coverage"]["counter"]["pass-next-patch"].update({"evidence_sha256": "f" * 64}),
                "evidence digest differs",
            ),
            (
                "coverage gap",
                lambda doc: doc["coverage"]["counter"]["pass-next-patch"].update({"status": "missing"}),
                "qualification gap",
            ),
            (
                "unknown field",
                lambda doc: doc.update({"self_asserted": True}),
                "closed schema",
            ),
        ]
        for name, mutate, expected_gap in mutations:
            with self.subTest(case=name):
                _, run = self.fresh_run()
                edit_json(run / qualification_relative, mutate)
                report = canary.verify_run(run, self.minisign)
                self.assertEqual(report["status"], "blocked")
                self.assertEqual(report["qualification"], "blocked")
                self.assertTrue(
                    any(expected_gap in gap for gap in report["gaps"]),
                    (expected_gap, report["gaps"]),
                )

    def test_authority_grantor_grantee_and_request_identities_are_bound(self):
        _, run = self.fresh_run()
        edit_json(
            run / "run.json",
            lambda doc: doc["plan"]["authority"].update({"granted_by": "owner:someone-else"}),
        )
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("approved owner or delegate" in gap for gap in report["gaps"]), report["gaps"])
        _, run2 = self.fresh_run()
        edit_json(
            run2 / "run.json",
            lambda doc: doc["plan"]["authority"].update({"grantee": "operator:someone-else"}),
        )
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("plan operator identity" in gap for gap in report2["gaps"]), report2["gaps"])
        _, run3 = self.fresh_run()
        edit_json(
            run3 / "cases/approval/pass-current-approval/case.json",
            lambda doc: doc["request"]["identities"].update({"owner": "owner:someone-else"}),
        )
        report3 = canary.verify_run(run3, self.minisign)
        self.assertEqual(report3["status"], "blocked")
        self.assertTrue(any("owner identity differs" in gap for gap in report3["gaps"]), report3["gaps"])
        _, run4 = self.fresh_run()
        edit_json(
            run4 / "cases/approval/pass-current-approval/case.json",
            lambda doc: doc["request"]["identities"].update({"operator": "operator:someone-else"}),
        )
        report4 = canary.verify_run(run4, self.minisign)
        self.assertEqual(report4["status"], "blocked")
        self.assertTrue(any("operator identity differs" in gap for gap in report4["gaps"]), report4["gaps"])

    def test_real_nine_to_ten_counter_is_exercised_and_verified(self):
        report = canary.verify_run(self.base, self.minisign)
        self.assertIn("counter/pass-nine-to-ten", report["verified_controls"])
        case = self.base / "cases/counter/pass-nine-to-ten/case.json"
        doc = copy_json(case)
        self.assertEqual(doc["request"]["tag"], "beta-v0.0.10")
        self.assertEqual(doc["request"]["version"], "0.0.10-beta")
        tags = copy_json(case.parent / "store" / "tags" / "beta-v0.0.10" / "seal.json")
        self.assertEqual(tags["tag"], "beta-v0.0.10")
        self.assertEqual(tags["version"], "0.0.10-beta")
        ledger = copy_json(case.parent / "store" / "ledger.json")
        self.assertEqual([entry["patch"] for entry in ledger["entries"]], list(range(11)))
        self.assertEqual(ledger["entries"][9]["tag"], "beta-v0.0.9")
        self.assertEqual(ledger["entries"][9]["version"], "0.0.9-beta")
        self.assertEqual(ledger["entries"][10]["tag"], "beta-v0.0.10")
        self.assertEqual(ledger["entries"][10]["version"], "0.0.10-beta")

    def test_synthetic_bundles_join_required_categories_canonical_bytes_and_receipts(self):
        case_dir = self.base / "cases/signing/pass-valid-signature"
        tag_dir = case_dir / "store" / "tags" / "beta-v0.0.0"
        inventory = copy_json(case_dir / "store" / "inventory.json")
        manifest = copy_json(tag_dir / "manifest.json")
        seal = copy_json(tag_dir / "seal.json")
        receipt = copy_json(tag_dir / "receipt.json")
        release_bytes = (tag_dir / "assets" / "release.json").read_bytes()
        self.assertEqual(release_bytes, canary.protocol.canonical_release_bytes(manifest))
        self.assertEqual(canary.sha256_bytes(release_bytes), seal["release_manifest_sha256"])
        self.assertEqual(release_bytes, (tag_dir / "manifest.json").read_bytes())
        categories = {check["category"] for check in manifest["checks"]}
        for required in canary.protocol.PROFILE_POLICIES["plugin"]["required_checks"]:
            self.assertIn(required, categories)
        canary.protocol.validate_release(manifest, inventory=inventory, as_of="2026-12-22")
        canary.protocol.validate_bundle(seal, as_of="2026-12-22")
        canary.protocol.validate_release_against_bundle(manifest, seal, as_of="2026-12-22")
        canary.protocol.validate_verified_receipt(receipt, bundle=seal, as_of="2026-12-22")
        self.assertEqual(receipt["bundle_digest"], canary.protocol.bundle_digest(receipt["assets"]))
        self.assertEqual(receipt["bundle_digest"], seal["bundle_digest"])
        self.assertEqual(receipt["manifest_sha256"], seal["release_manifest_sha256"])
        self.assertEqual(
            {(item["name"], item["bytes"], item["sha256"]) for item in receipt["assets"]},
            {(item["name"], item["bytes"], item["sha256"]) for item in seal["files"]},
        )
        dependency_dir = self.base / "cases/upstream-receipt/pass-matching-receipt/store/dependencies"
        lock = copy_json(dependency_dir / "lock.json")
        dependency_receipt = copy_json(dependency_dir / "receipt.json")
        canary.protocol.validate_dependency_receipts([lock], [dependency_receipt])

    def test_rejection_outcomes_must_name_and_pass_their_executed_gate(self):
        _, run = self.fresh_run()
        case = run / "cases/mirror/fail-mirror-collision/case.json"
        edit_json(case, lambda doc: doc["outcome"].update({"reason": "written directly"}))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("reason differs" in gap or "gate" in gap for gap in report["gaps"]), report["gaps"])
        _, run2 = self.fresh_run()
        case2 = run2 / "cases/counter/fail-malformed-counter/case.json"
        edit_json(case2, lambda doc: doc["outcome"].update({"gate": "fake-gate"}))
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("gate 'fake-gate'" in gap for gap in report2["gaps"]), report2["gaps"])

    def test_pending_outcomes_are_unverified_and_cannot_count_toward_qualification(self):
        _, run = self.fresh_run()
        with mock.patch.dict(canary.PENDING_GATES, {"mirror/fail-mirror-collision": "pending #33 gate"}):
            report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["qualification"], "blocked")
        self.assertIn("mirror/fail-mirror-collision", report["pending_controls"])
        self.assertNotIn("mirror/fail-mirror-collision", report["verified_controls"])
        self.assertEqual(report["coverage"]["mirror"]["fail-mirror-collision"], "unverified")

    def test_moved_retirement_cases_and_noncanonical_run_index_are_blocked(self):
        _, run = self.fresh_run()
        source = run / "cases/legacy-retirement/pass-retire-after-qualification"
        target = run / "cases/legacy-retirement/moved-pass"
        shutil.move(source, target)
        edit_json(
            run / "run.json",
            lambda doc: doc["cases"].__setitem__(
                doc["cases"].index("cases/legacy-retirement/pass-retire-after-qualification"),
                "cases/legacy-retirement/moved-pass",
            ),
        )
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["qualification"], "blocked")
        self.assertTrue(any("canonical" in gap for gap in report["gaps"]), report["gaps"])
        self.assertTrue(any("moved-pass" in gap for gap in report["gaps"]), report["gaps"])

        _, run2 = self.fresh_run()
        shutil.move(
            run2 / "cases/legacy-retirement/fail-retire-before-qualification",
            run2 / "cases/mirror/retire-copy",
        )
        edit_json(
            run2 / "run.json",
            lambda doc: doc["cases"].__setitem__(
                doc["cases"].index("cases/legacy-retirement/fail-retire-before-qualification"),
                "cases/mirror/retire-copy",
            ),
        )
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("canonical case directory" in gap for gap in report2["gaps"]), report2["gaps"])
        self.assertTrue(
            any("mandatory qualification coverage cross-check failed" in gap for gap in report2["gaps"]),
            report2["gaps"],
        )

        _, run3 = self.fresh_run()
        (run3 / "cases/legacy-retirement/pass-retire-after-qualification/store/legacy/qualification.json").unlink()
        report3 = canary.verify_run(run3, self.minisign)
        self.assertEqual(report3["status"], "blocked")
        self.assertTrue(
            any("mandatory qualification coverage cross-check failed" in gap for gap in report3["gaps"]),
            report3["gaps"],
        )

    def test_retirement_requires_exact_replacement_commit_and_rederived_coverage_digests(self):
        qualification_relative = "cases/legacy-retirement/pass-retire-after-qualification/store/legacy/qualification.json"
        _, run = self.fresh_run()
        edit_json(run / qualification_relative, lambda doc: doc["replacement"].update({"commit": "f" * 40}))
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["qualification"], "blocked")
        self.assertTrue(
            any("commit" in gap and ("stale" in gap or "differs" in gap) for gap in report["gaps"]),
            report["gaps"],
        )

        _, run2 = self.fresh_run()
        qualification_path = run2 / qualification_relative
        edit_json(
            qualification_path,
            lambda doc: doc["coverage"]["counter"]["pass-next-patch"].update({"evidence_sha256": "f" * 64}),
        )
        case_dir = run2 / "cases/legacy-retirement/pass-retire-after-qualification"
        case_at = copy_json(case_dir / "case.json")["at"]
        route_before = (case_dir / "store/legacy/routes.json").read_bytes()
        decision = canary.evaluate_legacy_retirement(case_dir, case_at, minisign=self.minisign)
        self.assertFalse(decision["allowed"])
        self.assertTrue(
            any("independently rederived" in reason for reason in decision["reasons"]),
            decision["reasons"],
        )
        self.assertEqual((case_dir / "store/legacy/routes.json").read_bytes(), route_before)
        report2 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(any("evidence digest differs" in gap for gap in report2["gaps"]), report2["gaps"])

        _, run3 = self.fresh_run()
        case_dir3 = run3 / "cases/legacy-retirement/pass-retire-after-qualification"
        qualification = copy_json(case_dir3 / "store/legacy/qualification.json")
        qualification["replacement"]["commit"] = "f" * 40
        shutil.rmtree(case_dir3 / "store/legacy")
        canary.seed_legacy_state(case_dir3, qualification)
        seeded_state = {
            name: (case_dir3 / "store/legacy" / name).read_bytes()
            for name in (
                "inventory-before.json",
                "inventory-after.json",
                "routes-before.json",
                "routes.json",
            )
        }
        with self.assertRaisesRegex(canary.CanaryProblem, "refused without mutation"):
            canary.write_legacy(
                case_dir3,
                at=case_at,
                qualification=qualification,
                minisign=self.minisign,
            )
        for name, content in seeded_state.items():
            self.assertEqual(
                (case_dir3 / "store/legacy" / name).read_bytes(),
                content,
                name,
            )
        self.assertFalse((case_dir3 / "store/legacy/retirement-attempt.json").exists())

    def test_legacy_routes_inventory_and_refusals_prove_exact_transitions(self):
        pass_legacy = "cases/legacy-retirement/pass-retire-after-qualification/store/legacy"
        fail_legacy = "cases/legacy-retirement/fail-retire-before-qualification/store/legacy"
        mutations = [
            (
                pass_legacy,
                lambda root: (
                    (root / pass_legacy / "inventory-before.json").unlink(),
                    (root / pass_legacy / "inventory-after.json").unlink(),
                ),
                "inventory-before is missing",
            ),
            (
                pass_legacy,
                lambda root: (root / pass_legacy / "routes-before.json").unlink(),
                "route documents are missing",
            ),
            (
                pass_legacy,
                lambda root: edit_json(
                    root / pass_legacy / "routes-before.json",
                    lambda doc: doc["routes"][0].update({"id": "other-route"}),
                ),
                "route-before is not",
            ),
            (
                pass_legacy,
                lambda root: edit_json(
                    root / pass_legacy / "routes-before.json",
                    lambda doc: doc["routes"][0].update({"status": "retired", "retired_at": "2026-12-22T12:10:00Z"}),
                ),
                "route-before is not",
            ),
            (
                pass_legacy,
                lambda root: edit_json(
                    root / pass_legacy / "routes.json",
                    lambda doc: doc["routes"][0].update({"status": "active"}),
                ),
                "active to retired",
            ),
            (
                fail_legacy,
                lambda root: edit_json(
                    root / fail_legacy / "routes.json",
                    lambda doc: doc["routes"][0].update({"status": "retired", "retired_at": "2026-12-22T12:10:00Z"}),
                ),
                "refused retirement mutated",
            ),
            (
                fail_legacy,
                lambda root: (root / fail_legacy / "retirement-attempt.json").unlink(),
                "retirement refusal attempt is not recorded",
            ),
            (
                fail_legacy,
                lambda root: edit_json(
                    root / fail_legacy / "inventory-after.json",
                    lambda doc: doc["refs"].append("refs/tags/v0.0.11"),
                ),
                "inventory-after differs",
            ),
        ]
        for label, mutate, expected in mutations:
            with self.subTest(case=label):
                _, run = self.fresh_run()
                mutate(run)
                report = canary.verify_run(run, self.minisign)
                self.assertEqual(report["status"], "blocked")
                self.assertTrue(
                    any(expected in gap for gap in report["gaps"]),
                    (expected, report["gaps"]),
                )

    def test_approval_binds_operator_dependencies_policy_and_current_checks(self):
        approval_relative = "cases/approval/pass-current-approval/store/tags/beta-v0.0.0/approval.json"
        mutations = [
            ("operator", approval_relative, lambda doc: doc.update({"operator": "operator:other"}), "operator"),
            (
                "checks",
                approval_relative,
                lambda doc: doc["checks"][0].update({"run_id": 999}),
                "candidate checks",
            ),
            (
                "policy",
                approval_relative,
                lambda doc: doc["policy"]["trusted_check_issuers"].append("other-issuer"),
                "canary policy",
            ),
            (
                "dependencies",
                "cases/upstream-receipt/pass-matching-receipt/store/tags/beta-v0.0.0/approval.json",
                lambda doc: doc["dependencies"].update({"repositories": []}),
                "dependency set",
            ),
            (
                "inventory dependencies",
                "cases/upstream-receipt/pass-matching-receipt/store/inventory.json",
                lambda doc: doc["repositories"][0]["repository_dependencies"].append("canary-lab/canary-extra"),
                "dependency set",
            ),
        ]
        for label, relative, mutate, expected in mutations:
            with self.subTest(case=label):
                _, run = self.fresh_run()
                edit_json(run / relative, mutate)
                report = canary.verify_run(run, self.minisign)
                self.assertEqual(report["status"], "blocked")
                self.assertEqual(report["qualification"], "blocked")
                self.assertTrue(
                    any(expected in gap for gap in report["gaps"]),
                    (expected, report["gaps"]),
                )
        _, run = self.fresh_run()
        edit_json(
            run / "run.json",
            lambda doc: doc["plan"]["policy"]["trusted_check_issuers"].append("other-issuer"),
        )
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("canary policy" in gap for gap in report["gaps"]), report["gaps"])

    def test_duplicate_extra_and_missing_evidence_exercise_independent_gates(self):
        self.assertEqual(
            set(canary.SCENARIOS["evidence"]),
            {"pass-complete-evidence", "fail-incomplete-evidence", "fail-duplicate-file", "fail-extra-file"},
        )
        report = canary.verify_run(self.base, self.minisign)
        for control in canary.SCENARIOS["evidence"]:
            self.assertIn(f"evidence/{control}", report["verified_controls"])
        complete_manifest = (
            self.base / "cases/evidence/pass-complete-evidence/store/tags/beta-v0.0.0/manifest.json"
        )
        complete_seal = self.base / "cases/evidence/pass-complete-evidence/store/tags/beta-v0.0.0/seal.json"
        for control, expected_gap in (
            ("fail-incomplete-evidence", "missing evidence file"),
            ("fail-duplicate-file", "duplicate evidence file"),
            ("fail-extra-file", "extra sealed evidence file"),
        ):
            with self.subTest(control=control):
                _, run = self.fresh_run()
                attempt = run / "cases/evidence" / control / "store/attempts/beta-v0.0.0"
                shutil.copyfile(complete_manifest, attempt / "manifest.json")
                if control == "fail-extra-file":
                    shutil.copyfile(complete_seal, attempt / "seal.json")
                report = canary.verify_run(run, self.minisign)
                self.assertEqual(report["status"], "blocked")
                self.assertTrue(
                    any(expected_gap in gap and "unexpectedly accepted" in gap for gap in report["gaps"]),
                    (control, report["gaps"]),
                )

    def test_retirement_independently_verifies_prerequisite_evidence_before_retirement(self):
        _, run = self.fresh_run()
        asset = run / "cases/counter/pass-next-patch/store/releases/beta-v0.0.1/assets/conformance.json"
        asset.write_bytes(b"tampered prerequisite evidence\n")
        pass_dir = run / "cases/legacy-retirement/pass-retire-after-qualification"
        case_at = copy_json(pass_dir / "case.json")["at"]
        route_before = (pass_dir / "store/legacy/routes.json").read_bytes()
        decision = canary.evaluate_legacy_retirement(
            pass_dir, case_at, minisign=self.minisign
        )
        self.assertFalse(decision["allowed"])
        self.assertTrue(
            any("not independently verified before retirement" in reason for reason in decision["reasons"]),
            decision["reasons"],
        )
        self.assertEqual((pass_dir / "store/legacy/routes.json").read_bytes(), route_before)
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")

        _, run2 = self.fresh_run()
        prerequisite = run2 / "cases/counter/pass-next-patch/case.json"
        edit_json(
            prerequisite,
            lambda doc: doc["observations"].update({"release_count": 99}),
        )
        forged_digest = canary.canonical_digest(copy_json(prerequisite))
        edit_json(
            run2 / "cases/legacy-retirement/pass-retire-after-qualification/store/legacy/qualification.json",
            lambda doc: doc["coverage"]["counter"]["pass-next-patch"].update(
                {"evidence_sha256": forged_digest}
            ),
        )
        pass_dir2 = run2 / "cases/legacy-retirement/pass-retire-after-qualification"
        decision2 = canary.evaluate_legacy_retirement(
            pass_dir2, case_at, minisign=self.minisign
        )
        self.assertFalse(decision2["allowed"])
        self.assertTrue(
            any("not independently verified before retirement" in reason for reason in decision2["reasons"]),
            decision2["reasons"],
        )

        _, run3 = self.fresh_run()
        run_doc3 = copy_json(run3 / "run.json")
        plan3 = canary.validate_plan(run_doc3["plan"])
        prerequisite_dir = run3 / "cases/counter/pass-next-patch"
        stale_result = canary.verify_case(
            prerequisite_dir,
            "cases/counter/pass-next-patch",
            plan3,
            run_doc3,
            self.minisign,
        )
        self.assertEqual(stale_result["status"], "verified")
        changed_asset = (
            prerequisite_dir / "store/releases/beta-v0.0.1/assets/conformance.json"
        )
        changed_asset.write_bytes(b"changed stored asset after earlier pass\n")
        pass_dir3 = run3 / "cases/legacy-retirement/pass-retire-after-qualification"
        route_before3 = (pass_dir3 / "store/legacy/routes.json").read_bytes()
        decision3 = canary.evaluate_legacy_retirement(
            pass_dir3,
            case_at,
            minisign=self.minisign,
            verified_cache={"cases/counter/pass-next-patch": stale_result},
        )
        self.assertFalse(decision3["allowed"])
        self.assertTrue(
            any("not independently verified before retirement" in reason for reason in decision3["reasons"]),
            decision3["reasons"],
        )
        self.assertEqual((pass_dir3 / "store/legacy/routes.json").read_bytes(), route_before3)

    def test_seed_reads_existing_state_and_refusal_preserves_it(self):
        custom_inventory = {
            "schema": "canary-legacy-inventory.v1",
            "refs": ["refs/tags/v0.0.8"],
            "releases": ["v0.0.8"],
        }
        route = {
            "id": canary.LEGACY_ROUTE_ID,
            "status": "active",
            "replacement": "beta-v0.0.0",
        }
        _, run = self.fresh_run()
        fail_dir = run / "cases/legacy-retirement/fail-retire-before-qualification"
        fail_qualification = copy_json(fail_dir / "store/legacy/qualification.json")
        case_at = copy_json(fail_dir / "case.json")["at"]
        shutil.rmtree(fail_dir / "store/legacy")
        canary.seed_legacy_state(
            fail_dir, fail_qualification, inventory=custom_inventory, route=route
        )
        seeded = {
            name: (fail_dir / "store/legacy" / name).read_bytes()
            for name in (
                "qualification.json",
                "inventory-before.json",
                "inventory-after.json",
                "routes-before.json",
                "routes.json",
            )
        }
        result = canary.write_legacy(
            fail_dir,
            at=case_at,
            qualification=fail_qualification,
            minisign=self.minisign,
        )
        self.assertFalse(result["decision"]["allowed"])
        for name, content in seeded.items():
            self.assertEqual((fail_dir / "store/legacy" / name).read_bytes(), content, name)
        attempt = copy_json(fail_dir / "store/legacy/retirement-attempt.json")
        self.assertEqual(attempt["outcome"], "rejected")
        self.assertEqual(attempt["reason"], "; ".join(result["decision"]["reasons"]))
        edit_json(
            fail_dir / "case.json",
            lambda doc: doc.update({"observations": canary.observe_case(fail_dir)}),
        )
        fail_report = canary.verify_run(run, self.minisign)
        self.assertEqual(fail_report["status"], "complete", fail_report["gaps"])

        _, run2 = self.fresh_run()
        pass_dir = run2 / "cases/legacy-retirement/pass-retire-after-qualification"
        pass_qualification = copy_json(pass_dir / "store/legacy/qualification.json")
        shutil.rmtree(pass_dir / "store/legacy")
        canary.seed_legacy_state(
            pass_dir, pass_qualification, inventory=custom_inventory, route=route
        )
        inventory_before = (pass_dir / "store/legacy/inventory-before.json").read_bytes()
        inventory_after = (pass_dir / "store/legacy/inventory-after.json").read_bytes()
        routes_before = (pass_dir / "store/legacy/routes-before.json").read_bytes()
        result2 = canary.write_legacy(
            pass_dir,
            at=case_at,
            qualification=pass_qualification,
            minisign=self.minisign,
        )
        self.assertTrue(result2["decision"]["allowed"])
        self.assertEqual((pass_dir / "store/legacy/inventory-before.json").read_bytes(), inventory_before)
        self.assertEqual((pass_dir / "store/legacy/inventory-after.json").read_bytes(), inventory_after)
        self.assertEqual((pass_dir / "store/legacy/routes-before.json").read_bytes(), routes_before)
        retired = copy_json(pass_dir / "store/legacy/routes.json")
        self.assertEqual(retired["routes"][0]["status"], "retired")
        self.assertEqual(retired["routes"][0]["id"], canary.LEGACY_ROUTE_ID)
        self.assertEqual(retired["routes"][0]["replacement"], "beta-v0.0.0")
        self.assertEqual(retired["routes"][0]["retired_at"], case_at)
        edit_json(
            pass_dir / "case.json",
            lambda doc: doc.update({"observations": canary.observe_case(pass_dir)}),
        )
        pass_report = canary.verify_run(run2, self.minisign)
        self.assertEqual(pass_report["status"], "complete", pass_report["gaps"])

    def test_extra_file_proof_shows_actual_extra_entry_and_separates_missing_changed(self):
        report = canary.verify_run(self.base, self.minisign)
        self.assertIn("evidence/fail-extra-file", report["verified_controls"])
        extra_case = self.base / "cases/evidence/fail-extra-file"
        reason = copy_json(extra_case / "case.json")["outcome"]["reason"]
        seal = copy_json(extra_case / "store/attempts/beta-v0.0.0/seal.json")
        extra_entry = next(item for item in seal["files"] if item["name"] == "unexpected.txt")
        self.assertIn("extra payload entries: unexpected.txt", reason)
        self.assertIn(str(extra_entry["bytes"]), reason)
        self.assertIn(extra_entry["sha256"], reason)
        canonical_expected = sorted(
            canary.default_payloads(
                "canary-lab/canary-public", "beta-v0.0.0", "0.0.0-beta"
            ).keys()
        )
        inventory = copy_json(extra_case / "store/inventory.json")
        for control, expected_kind in (
            ("fail-incomplete-evidence", "missing"),
            ("fail-duplicate-file", "duplicate"),
            ("fail-extra-file", "extra"),
        ):
            case_dir = self.base / "cases/evidence" / control
            attempt = case_dir / "store/attempts/beta-v0.0.0"
            differences = canary.payload_set_differences(
                copy_json(case_dir / "store/inventory.json"),
                copy_json(attempt / "manifest.json"),
                copy_json(attempt / "seal.json"),
                attempt / "assets",
            )
            self.assertEqual(differences["expected"], canonical_expected)
            if expected_kind == "missing":
                self.assertIn("conformance.json", differences["missing"])
                self.assertEqual(differences["changed"], {})
                self.assertEqual(differences["extra"], {})
                self.assertEqual(differences["duplicate"], [])
            elif expected_kind == "duplicate":
                self.assertTrue(differences["duplicate"])
                self.assertEqual(differences["missing"], [])
                self.assertEqual(differences["changed"], {})
                self.assertEqual(differences["extra"], {})
            else:
                self.assertEqual(sorted(differences["extra"]), ["unexpected.txt"])
                self.assertEqual(differences["missing"], [])
                self.assertEqual(differences["changed"], {})
                self.assertEqual(differences["duplicate"], [])
                extra_detail = differences["extra"]["unexpected.txt"]
                self.assertIsNone(extra_detail["manifest"])
                self.assertEqual(extra_detail["seal"]["sha256"], extra_entry["sha256"])
                self.assertEqual(extra_detail["actual_asset"]["sha256"], extra_entry["sha256"])
        inventory_entry = inventory["repositories"][0]
        if "outputs" in inventory_entry:
            self.assertTrue(inventory_entry["outputs"])
        else:
            self.assertTrue(inventory_entry["required_files"])

        _, run = self.fresh_run()
        extra_asset = run / "cases/evidence/fail-extra-file/store/attempts/beta-v0.0.0/assets/unexpected.txt"
        extra_asset.write_bytes(b"different unexpected bytes\n")
        report2 = canary.verify_run(run, self.minisign)
        self.assertEqual(report2["status"], "blocked")
        self.assertTrue(
            any("actual extra entry does not match" in gap for gap in report2["gaps"]),
            report2["gaps"],
        )

        _, run2 = self.fresh_run()
        expected_asset = run2 / "cases/evidence/fail-extra-file/store/attempts/beta-v0.0.0/assets/conformance.json"
        expected_asset.write_bytes(b"changed expected payload bytes\n")
        report3 = canary.verify_run(run2, self.minisign)
        self.assertEqual(report3["status"], "blocked")
        self.assertTrue(
            any("changed payload entries: conformance.json" in gap for gap in report3["gaps"]),
            report3["gaps"],
        )

    def test_a_planted_private_key_is_an_evidence_gap(self):
        _, run = self.fresh_run()
        (run / "cases/signing/pass-valid-signature/store/keys/release.key").write_text(
            "untrusted comment: minisign secret key\n", encoding="utf-8"
        )
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("secret key material" in gap for gap in report["gaps"]))

    def test_separate_canary_authority_and_identities_are_required_in_cases(self):
        _, run = self.fresh_run()
        case = run / "cases/approval/pass-current-approval/case.json"
        edit_json(
            case,
            lambda doc: doc["request"]["identities"].update({"publish": doc["request"]["identities"]["build"]}),
        )
        report = canary.verify_run(run, self.minisign)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(any("separate" in gap for gap in report["gaps"]))


if __name__ == "__main__":
    unittest.main()

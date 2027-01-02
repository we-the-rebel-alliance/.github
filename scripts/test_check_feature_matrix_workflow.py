#!/usr/bin/env python3
"""Tests for the reusable check_matrix workflow step and its PR-base binding."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "reusable-repository-check-v2.yml"
CHECKER = ROOT / "scripts" / "check-feature-matrix.py"

UNIVERSAL = "universal-audit.features/v1"
BASE_SHA = "a" * 40


def load_workflow() -> dict:
    return yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))


def workflow_steps(workflow: dict) -> list[dict]:
    steps: list[dict] = []
    for job in workflow["jobs"].values():
        for step in job.get("steps") or []:
            if isinstance(step, dict):
                steps.append(step)
    return steps


def step_named(workflow: dict, name: str) -> dict:
    for step in workflow_steps(workflow):
        if step.get("name") == name:
            return step
    raise AssertionError(f"workflow has no step named {name!r}")


def run_step(name: str, *, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    workflow = load_workflow()
    script = step_named(workflow, name)["run"]
    merged = dict(os.environ)
    merged.update(env)
    return subprocess.run(
        ["bash", "-c", script],
        cwd=str(cwd),
        env=merged,
        capture_output=True,
        text=True,
    )


def _matrix(features: list[dict], next_id: int) -> dict:
    return {"schema": UNIVERSAL, "next_id": next_id, "features": features}


def _feature(fid: int, key: str) -> dict:
    return {
        "id": fid,
        "key": key,
        "title": f"Feature {key}",
        "status": "Active",
        "witnesses": [{"kind": "file", "path": "src/core.py"}],
    }


class WorkflowStructureTests(unittest.TestCase):
    def test_inputs_keep_existing_defaults_and_add_opt_in_check_matrix(self) -> None:
        workflow = load_workflow()
        triggers = workflow.get("on", workflow.get(True))
        self.assertEqual(set(triggers), {"workflow_call"})
        inputs = triggers["workflow_call"]["inputs"]
        self.assertEqual(inputs["kind"]["default"], "")
        self.assertIs(inputs["own-names"]["default"], False)
        self.assertIs(inputs["check_site_assets"]["default"], False)
        self.assertIs(inputs["check_llms"]["default"], False)
        self.assertIs(inputs["check_openapi_parity"]["default"], False)
        self.assertEqual(inputs["openapi_spec"]["default"], "")
        self.assertIs(inputs["check_matrix"]["required"], False)
        self.assertEqual(inputs["check_matrix"]["type"], "boolean")
        self.assertIs(inputs["check_matrix"]["default"], False)
        self.assertTrue(inputs["check_matrix"]["description"].strip())
        self.assertIs(inputs["matrix_path"]["required"], False)
        self.assertEqual(inputs["matrix_path"]["type"], "string")
        self.assertEqual(inputs["matrix_path"]["default"], "features.json")
        self.assertTrue(inputs["matrix_path"]["description"].strip())
        self.assertEqual(workflow["permissions"], {"contents": "read"})

    def test_matrix_steps_are_opt_in_and_bind_the_base_through_checkout_data(self) -> None:
        workflow = load_workflow()
        names = [step.get("name") for step in workflow_steps(workflow)]
        for name in ("Resolve Feature Matrix base", "Check out Feature Matrix base", "Feature Matrix continuity"):
            self.assertIn(name, names)
        resolve = step_named(workflow, "Resolve Feature Matrix base")
        checkout = step_named(workflow, "Check out Feature Matrix base")
        cont = step_named(workflow, "Feature Matrix continuity")
        self.assertLess(names.index("Validate scripts_ref pin"), names.index("Fetch organisation checker"))
        self.assertLess(names.index("Resolve Feature Matrix base"), names.index("Check out Feature Matrix base"))
        self.assertLess(names.index("Check out Feature Matrix base"), names.index("Feature Matrix continuity"))
        self.assertEqual(resolve.get("if"), "inputs.check_matrix")
        self.assertEqual(cont.get("if"), "inputs.check_matrix")
        self.assertIn("inputs.check_matrix", str(checkout.get("if")))
        self.assertIn("steps.matrix_base.outputs.sha", str(checkout.get("if")))
        self.assertEqual(checkout["uses"], "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1")
        self.assertEqual(checkout["with"]["ref"], "${{ steps.matrix_base.outputs.sha }}")
        self.assertEqual(checkout["with"]["path"], ".matrix-base")
        self.assertIs(checkout["with"]["persist-credentials"], False)
        self.assertEqual(checkout["with"]["fetch-depth"], 1)
        self.assertEqual(resolve["env"]["PR_BASE_SHA"], "${{ github.event.pull_request.base.sha }}")
        self.assertEqual(resolve["env"]["MERGE_GROUP_BASE_SHA"], "${{ github.event.merge_group.base_sha }}")
        self.assertEqual(resolve["env"]["PUSH_BEFORE_SHA"], "${{ github.event.before }}")
        self.assertNotIn("inputs.matrix_path", cont["run"])
        self.assertEqual(cont["env"]["MATRIX_PATH"], "${{ inputs.matrix_path }}")
        self.assertIn("python3 -I -B .org-github/scripts/check-feature-matrix.py", cont["run"])

    def test_existing_optional_checks_are_unchanged(self) -> None:
        workflow = load_workflow()
        job = workflow["jobs"]["repo-check"]
        self.assertEqual(job["runs-on"], "${{ inputs.runner }}")
        self.assertEqual(job["steps"][0]["with"]["fetch-depth"], "${{ inputs.check_openapi_parity && '0' || '1' }}")
        self.assertEqual(step_named(workflow, "Run repository standards check")["env"]["REPO_KIND"], "${{ inputs.kind }}")
        self.assertEqual(step_named(workflow, "OpenAPI operation parity against the latest release")["if"], "inputs.check_openapi_parity")
        self.assertEqual(step_named(workflow, "The site publishes a valid llms.txt")["if"], "inputs.check_llms")

    def test_docs_name_the_check_and_the_base_binding(self) -> None:
        reference = (ROOT / "docs" / "reference" / "reusable-workflows.md").read_text(encoding="utf-8")
        for needle in (
            "check_matrix",
            "matrix_path",
            "pull request base",
            ".matrix-base",
            "check-feature-matrix.py",
            "universal-audit.features/v1",
            "artifacts.feature-matrix/v1",
            "witness",
        ):
            self.assertIn(needle, reference)
        security = (ROOT / "docs" / "development" / "security.md").read_text(encoding="utf-8")
        for needle in ("check_matrix", "matrix_path", "check-feature-matrix.py", "caller input", "base"):
            self.assertIn(needle, security)
        architecture = (ROOT / "docs" / "development" / "architecture.md").read_text(encoding="utf-8")
        self.assertIn("check_matrix", architecture)
        self.assertIn("check-feature-matrix.py", architecture)
        ci = (ROOT / "docs" / "development" / "ci.md").read_text(encoding="utf-8")
        self.assertIn("check-feature-matrix.py", ci)
        llms = (ROOT / "docs" / "llms.txt").read_text(encoding="utf-8")
        for needle in ("check_matrix", "check-feature-matrix.py", "test_check_feature_matrix.py"):
            self.assertIn(needle, llms)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("check_matrix", changelog)


class BaseResolutionTests(unittest.TestCase):
    def _resolve(self, env: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], str]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            output = root / "github-output"
            output.write_text("", encoding="utf-8")
            merged = {
                "EVENT_NAME": "",
                "PR_BASE_SHA": "",
                "MERGE_GROUP_BASE_SHA": "",
                "PUSH_BEFORE_SHA": "",
                "GITHUB_OUTPUT": str(output),
            }
            merged.update(env)
            result = run_step("Resolve Feature Matrix base", cwd=root, env=merged)
            return result, output.read_text(encoding="utf-8")

    def test_pull_request_and_merge_group_require_a_valid_base_sha(self) -> None:
        result, content = self._resolve({"EVENT_NAME": "pull_request", "PR_BASE_SHA": BASE_SHA})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(content, f"sha={BASE_SHA}\n")
        result, content = self._resolve({"EVENT_NAME": "merge_group", "MERGE_GROUP_BASE_SHA": "b" * 40})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(content, f"sha={'b' * 40}\n")
        for event, env in (
            ("pull_request", {"EVENT_NAME": "pull_request", "PR_BASE_SHA": ""}),
            ("merge_group", {"EVENT_NAME": "merge_group", "MERGE_GROUP_BASE_SHA": ""}),
            ("pull_request bad", {"EVENT_NAME": "pull_request", "PR_BASE_SHA": "A" * 40}),
            ("pull_request short", {"EVENT_NAME": "pull_request", "PR_BASE_SHA": "a" * 39}),
            ("pull_request newline", {"EVENT_NAME": "pull_request", "PR_BASE_SHA": BASE_SHA + "\n"}),
        ):
            with self.subTest(case=event):
                result, content = self._resolve(env)
                self.assertNotEqual(result.returncode, 0, content)
                self.assertEqual(content, "")

    def test_push_uses_before_when_present_and_allows_empty_on_first_push(self) -> None:
        result, content = self._resolve({"EVENT_NAME": "push", "PUSH_BEFORE_SHA": BASE_SHA})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(content, f"sha={BASE_SHA}\n")
        result, content = self._resolve({
            "EVENT_NAME": "push",
            "PUSH_BEFORE_SHA": "0" * 40,
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(content, "sha=\n")
        result, content = self._resolve({"EVENT_NAME": "workflow_dispatch"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(content, "sha=\n")
        result, content = self._resolve({"EVENT_NAME": "push", "PUSH_BEFORE_SHA": "not-a-sha"})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(content, "")


class CheckerInvocationTests(unittest.TestCase):
    def _stub_repo(self, root: Path) -> tuple[Path, Path]:
        repo = root / "repo"
        (repo / ".org-github" / "scripts").mkdir(parents=True)
        stub = repo / ".org-github" / "scripts" / "check-feature-matrix.py"
        stub.write_text(
            "import json, os, sys\n"
            "open(os.environ['ARGV_OUT'], 'w', encoding='utf-8').write(json.dumps(sys.argv[1:]))\n",
            encoding="utf-8",
        )
        return repo, root / "argv.json"

    def test_run_step_passes_base_root_only_when_base_sha_is_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, argv_out = self._stub_repo(root)
            env = {
                "MATRIX_PATH": "features.json",
                "BASE_SHA": BASE_SHA,
                "ARGV_OUT": str(argv_out),
            }
            result = run_step("Feature Matrix continuity", cwd=repo, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(argv_out.read_text(encoding="utf-8")),
                ["--root", ".", "--matrix=features.json", "--base-root", ".matrix-base"],
            )
            env["BASE_SHA"] = ""
            result = run_step("Feature Matrix continuity", cwd=repo, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(argv_out.read_text(encoding="utf-8")),
                ["--root", ".", "--matrix=features.json"],
            )

    def test_caller_matrix_path_is_data_and_not_executed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, argv_out = self._stub_repo(root)
            sneaky = "$(touch pwned)features.json"
            result = run_step(
                "Feature Matrix continuity",
                cwd=repo,
                env={"MATRIX_PATH": sneaky, "BASE_SHA": "", "ARGV_OUT": str(argv_out)},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(argv_out.read_text(encoding="utf-8")),
                ["--root", ".", f"--matrix={sneaky}"],
            )
            self.assertFalse((repo / "pwned").exists())

    def test_run_step_with_real_checker_rejects_regression_and_bad_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            base = repo / ".matrix-base"
            (repo / ".org-github" / "scripts").mkdir(parents=True)
            shutil.copy2(CHECKER, repo / ".org-github" / "scripts" / "check-feature-matrix.py")
            for target in (repo, base):
                (target / "src").mkdir(parents=True)
                (target / "src" / "core.py").write_text("def core():\n    return 1\n", encoding="utf-8")
            base_matrix = _matrix([_feature(1, "F-1"), _feature(2, "F-2")], 3)
            head_matrix = _matrix([_feature(1, "F-1")], 3)
            (base / "features.json").write_text(json.dumps(base_matrix), encoding="utf-8")
            (repo / "features.json").write_text(json.dumps(head_matrix), encoding="utf-8")
            env = {"MATRIX_PATH": "features.json", "BASE_SHA": BASE_SHA}
            result = run_step("Feature Matrix continuity", cwd=repo, env=env)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("feature_deleted", result.stderr)

            (repo / "features.json").write_text(json.dumps(base_matrix), encoding="utf-8")
            result = run_step("Feature Matrix continuity", cwd=repo, env=env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("compared with base", result.stdout)

            result = run_step(
                "Feature Matrix continuity",
                cwd=repo,
                env={"MATRIX_PATH": "../outside.json", "BASE_SHA": BASE_SHA},
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("matrix path", result.stderr)


if __name__ == "__main__":
    unittest.main()

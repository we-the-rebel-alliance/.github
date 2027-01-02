#!/usr/bin/env python3
"""Tests for the reusable OpenAPI parity workflow and its named-surface contract."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "reusable-openapi-parity.yml"
CHECKER = ROOT / "scripts" / "check-openapi-parity.py"
PIN = "1d5cdcc4ce63e6419b3a53ed2f0ce13aa1f173d1"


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


def git(repo: Path, *args: str, env: dict[str, str] | None = None) -> None:
    merged = dict(os.environ)
    merged.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    if env:
        merged.update(env)
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        env=merged,
        capture_output=True,
        text=True,
    )


def prepare_repo(root: Path) -> Path:
    repo = root / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / ".org-github" / "scripts").mkdir(parents=True)
    shutil.copy2(CHECKER, repo / ".org-github" / "scripts" / "check-openapi-parity.py")
    return repo


def write_surfaces_file(runner_temp: Path, *paths: str) -> None:
    (runner_temp / "openapi-surfaces.txt").write_text("\n".join(paths) + "\n", encoding="utf-8")


class WorkflowStructureTests(unittest.TestCase):
    def test_workflow_call_contract_and_inputs(self) -> None:
        workflow = load_workflow()
        triggers = workflow.get("on", workflow.get(True))
        self.assertEqual(set(triggers), {"workflow_call"})
        call = triggers["workflow_call"]
        self.assertNotIn("secrets", call)
        inputs = call["inputs"]
        for name in ("runner", "scripts_ref", "surfaces"):
            with self.subTest(input=name):
                self.assertIs(inputs[name]["required"], True)
                self.assertEqual(inputs[name]["type"], "string")
                self.assertTrue(inputs[name]["description"].strip())
        self.assertEqual(inputs["base"]["default"], "")
        self.assertEqual(inputs["tag_pattern"]["default"], "v*")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(
            workflow["env"]["NODE_EXTRA_CA_CERTS"],
            "/etc/ssl/certs/ca-certificates.crt",
        )
        self.assertNotIn("${{ secrets.", WORKFLOW_PATH.read_text(encoding="utf-8"))

    def test_single_job_uses_caller_runner_and_pinned_actions(self) -> None:
        workflow = load_workflow()
        self.assertEqual(set(workflow["jobs"]), {"openapi-parity"})
        job = workflow["jobs"]["openapi-parity"]
        self.assertEqual(job["runs-on"], "${{ inputs.runner }}")
        checkout = [
            step
            for step in workflow_steps(workflow)
            if str(step.get("uses", "")).startswith("actions/checkout@")
        ]
        self.assertGreaterEqual(len(checkout), 2)
        for step in checkout:
            uses = step["uses"]
            self.assertRegex(uses, r"@[0-9a-f]{40}$")
            self.assertIs(step["with"].get("persist-credentials"), False)
        self.assertIs(job["steps"][0]["with"].get("persist-credentials"), False)
        self.assertEqual(job["steps"][0]["with"].get("fetch-depth"), 0)

        fetch = step_named(workflow, "Fetch organisation checker")
        self.assertEqual(fetch["with"]["repository"], "we-the-rebel-alliance/.github")
        self.assertEqual(fetch["with"]["ref"], "${{ inputs.scripts_ref }}")
        self.assertEqual(fetch["with"]["path"], ".org-github")
        self.assertEqual(fetch["with"]["sparse-checkout"], "scripts")

    def test_validation_runs_before_checker_checkout_and_checker_is_shared(self) -> None:
        workflow = load_workflow()
        names = [step.get("name") for step in workflow_steps(workflow)]
        self.assertLess(names.index("Validate scripts_ref pin"), names.index("Fetch organisation checker"))
        self.assertLess(names.index("Validate named HTTP surfaces"), names.index("Fetch organisation checker"))
        self.assertLess(names.index("Fetch organisation checker"), names.index("OpenAPI operation parity"))
        run = step_named(workflow, "OpenAPI operation parity")["run"]
        self.assertIn(".org-github/scripts/check-openapi-parity.py", run)
        self.assertIn("--check", run)
        self.assertIn('args+=(--spec "$spec")', run)
        self.assertIn("--base", run)
        self.assertIn("--tag-pattern", run)
        self.assertNotIn("|| true", run)
        self.assertNotIn("--diff", run)

    def test_docs_and_llms_name_the_workflow(self) -> None:
        page = (ROOT / "docs" / "reference" / "reusable-workflows.md").read_text(encoding="utf-8")
        self.assertIn("reusable-openapi-parity.yml@", page)
        self.assertIn("scripts_ref", page)
        self.assertIn("surfaces", page)
        self.assertIn("name=path", page)
        llms = (ROOT / "docs" / "llms.txt").read_text(encoding="utf-8")
        self.assertIn("reusable-openapi-parity.yml", llms)
        self.assertTrue(WORKFLOW_PATH.exists())


class ScriptsRefTests(unittest.TestCase):
    def test_valid_pin_passes_and_bad_pins_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cwd = Path(td)
            ok = run_step("Validate scripts_ref pin", cwd=cwd, env={"SCRIPTS_REF": PIN})
            self.assertEqual(ok.returncode, 0, ok.stderr)
            for value in ("", "a" * 39, "A" * 40, "g" * 40, PIN + "\n", PIN + " "):
                with self.subTest(value=repr(value)):
                    result = run_step("Validate scripts_ref pin", cwd=cwd, env={"SCRIPTS_REF": value})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("40-character lowercase hex commit SHA", result.stderr)


class SurfaceValidationTests(unittest.TestCase):
    def test_named_surfaces_are_preserved_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            runner_temp = Path(td)
            surfaces = (
                "# explicit named HTTP surfaces\n"
                "relay=specs/relay.openapi.json\n"
                "\n"
                "messagingd=specs/messagingd.v1.yaml\n"
            )
            result = run_step(
                "Validate named HTTP surfaces",
                cwd=runner_temp,
                env={"SURFACES": surfaces, "RUNNER_TEMP": str(runner_temp)},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("surface relay: specs/relay.openapi.json", result.stdout)
            self.assertIn("surface messagingd: specs/messagingd.v1.yaml", result.stdout)
            self.assertEqual(
                (runner_temp / "openapi-surfaces.txt").read_text(encoding="utf-8").splitlines(),
                ["specs/relay.openapi.json", "specs/messagingd.v1.yaml"],
            )

    def test_malformed_or_ambiguous_surfaces_fail_closed(self) -> None:
        cases = {
            "empty": "",
            "comments only": "# nothing here\n\n",
            "no equals": "relay\n",
            "empty name": "=specs/relay.json\n",
            "bad name": "relay api=specs/relay.json\n",
            "empty path": "relay=\n",
            "absolute path": "relay=/specs/relay.json\n",
            "leading dash path": "relay=-specs/relay.json\n",
            "parent segment": "relay=../relay.json\n",
            "empty segment": "relay=specs//relay.json\n",
            "duplicate name": "relay=a.json\nrelay=b.json\n",
            "duplicate path": "relay=a.json\nmessagingd=a.json\n",
            "malformed later line": "relay=a.json\nnot a surface\n",
        }
        for label, surfaces in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                runner_temp = Path(td)
                result = run_step(
                    "Validate named HTTP surfaces",
                    cwd=runner_temp,
                    env={"SURFACES": surfaces, "RUNNER_TEMP": str(runner_temp)},
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse((runner_temp / "openapi-surfaces.txt").exists())


class CheckerInvocationTests(unittest.TestCase):
    def test_final_step_passes_one_spec_per_surface_and_optional_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner_temp = root / "runner"
            runner_temp.mkdir()
            repo = prepare_repo(root)
            stub = repo / ".org-github" / "scripts" / "check-openapi-parity.py"
            stub.write_text(
                "import json, os, sys\n"
                "open(os.environ['ARGV_OUT'], 'w', encoding='utf-8').write(json.dumps(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            write_surfaces_file(runner_temp, "specs/relay.json", "specs/messagingd.json")
            argv_out = root / "argv.json"
            env = {
                "RUNNER_TEMP": str(runner_temp),
                "ARGV_OUT": str(argv_out),
                "OPENAPI_BASE": "",
                "OPENAPI_TAG_PATTERN": "v*",
            }
            result = run_step("OpenAPI operation parity", cwd=repo, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(argv_out.read_text(encoding="utf-8")),
                [
                    "--root",
                    ".",
                    "--check",
                    "--spec",
                    "specs/relay.json",
                    "--spec",
                    "specs/messagingd.json",
                    "--tag-pattern=v*",
                ],
            )

            env.update({"OPENAPI_BASE": "v1.2.3", "OPENAPI_TAG_PATTERN": ""})
            result = run_step("OpenAPI operation parity", cwd=repo, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(argv_out.read_text(encoding="utf-8")),
                [
                    "--root",
                    ".",
                    "--check",
                    "--spec",
                    "specs/relay.json",
                    "--spec",
                    "specs/messagingd.json",
                    "--base=v1.2.3",
                ],
            )

    def test_final_step_rejects_multiline_refs_and_missing_surface_list(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner_temp = root / "runner"
            runner_temp.mkdir()
            repo = prepare_repo(root)
            write_surfaces_file(runner_temp, "a.json")
            result = run_step(
                "OpenAPI operation parity",
                cwd=repo,
                env={
                    "RUNNER_TEMP": str(runner_temp),
                    "OPENAPI_BASE": "v1\nv2",
                    "OPENAPI_TAG_PATTERN": "v*",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("single-line", result.stderr)
            result = run_step(
                "OpenAPI operation parity",
                cwd=repo,
                env={
                    "RUNNER_TEMP": str(runner_temp),
                    "OPENAPI_BASE": "-base",
                    "OPENAPI_TAG_PATTERN": "v*",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must not start with -", result.stderr)
            result = run_step(
                "OpenAPI operation parity",
                cwd=repo,
                env={
                    "RUNNER_TEMP": str(runner_temp),
                    "OPENAPI_BASE": "",
                    "OPENAPI_TAG_PATTERN": "-v*",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must not start with -", result.stderr)
            (runner_temp / "openapi-surfaces.txt").unlink()
            result = run_step(
                "OpenAPI operation parity",
                cwd=repo,
                env={"RUNNER_TEMP": str(runner_temp), "OPENAPI_BASE": "", "OPENAPI_TAG_PATTERN": "v*"},
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("no validated OpenAPI surfaces", result.stderr)

    def test_multi_surface_removal_is_not_hidden_by_another_surface(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner_temp = root / "runner"
            runner_temp.mkdir()
            repo = prepare_repo(root)
            (repo / "a.json").write_text(
                '{"paths":{"/shared":{"get":{}},"/a":{"get":{}}}}',
                encoding="utf-8",
            )
            (repo / "b.json").write_text(
                '{"paths":{"/shared":{"get":{}}}}',
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "initial")
            git(repo, "tag", "v1")
            (repo / "a.json").write_text('{"paths":{"/a":{"get":{}}}}', encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "remove shared from a")
            write_surfaces_file(runner_temp, "a.json", "b.json")
            env = {
                "RUNNER_TEMP": str(runner_temp),
                "OPENAPI_BASE": "",
                "OPENAPI_TAG_PATTERN": "v*",
            }
            result = run_step("OpenAPI operation parity", cwd=repo, env=env)
            self.assertNotEqual(result.returncode, 0)
            combined = result.stdout + result.stderr
            self.assertIn("a.json:GET /shared", combined)
            self.assertNotIn("b.json:GET /shared", combined)

            (repo / "parity").mkdir()
            (repo / "parity" / "openapi-removals.tsv").write_text(
                "kind\tname\twhy\tapproved_by\tdate\n"
                "openapi\ta.json:GET /shared\tretired\tMaintainer\t2027-01-02\n",
                encoding="utf-8",
            )
            result = run_step("OpenAPI operation parity", cwd=repo, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("approved removals=1", result.stdout)

    def test_latest_tag_missing_a_surface_fails_instead_of_using_an_older_tag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner_temp = root / "runner"
            runner_temp.mkdir()
            repo = prepare_repo(root)
            (repo / "a.json").write_text('{"paths":{"/old":{"get":{}}}}', encoding="utf-8")
            (repo / "b.json").write_text('{"paths":{"/b":{"get":{}}}}', encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "release one")
            git(repo, "tag", "v1")
            (repo / "a.json").write_text(
                '{"paths":{"/old":{"get":{}},"/new":{"get":{}}}}',
                encoding="utf-8",
            )
            (repo / "b.json").unlink()
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "release two drops b")
            git(repo, "tag", "v2")
            (repo / "a.json").write_text('{"paths":{"/old":{"get":{}}}}', encoding="utf-8")
            (repo / "b.json").write_text('{"paths":{"/b":{"get":{}}}}', encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "current has both surfaces")
            write_surfaces_file(runner_temp, "a.json", "b.json")
            result = run_step(
                "OpenAPI operation parity",
                cwd=repo,
                env={
                    "RUNNER_TEMP": str(runner_temp),
                    "OPENAPI_BASE": "",
                    "OPENAPI_TAG_PATTERN": "v*",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("latest matching tag v2 does not contain b.json", result.stderr)

    def test_missing_baseline_and_unknown_ref_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runner_temp = root / "runner"
            runner_temp.mkdir()
            repo = prepare_repo(root)
            (repo / "a.json").write_text('{"paths":{"/a":{"get":{}}}}', encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "initial")
            write_surfaces_file(runner_temp, "a.json")

            result = run_step(
                "OpenAPI operation parity",
                cwd=repo,
                env={
                    "RUNNER_TEMP": str(runner_temp),
                    "OPENAPI_BASE": "",
                    "OPENAPI_TAG_PATTERN": "v*",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pass --base REF", result.stderr)

            result = run_step(
                "OpenAPI operation parity",
                cwd=repo,
                env={
                    "RUNNER_TEMP": str(runner_temp),
                    "OPENAPI_BASE": "refs/heads/missing-baseline",
                    "OPENAPI_TAG_PATTERN": "v*",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Git lookup failed", result.stderr)


if __name__ == "__main__":
    unittest.main()

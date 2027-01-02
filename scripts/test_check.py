#!/usr/bin/env python3
"""Tests for the checks scripts/check.py runs.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'
"""

from __future__ import annotations

import copy
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml


sys.path.insert(0, str(Path(__file__).resolve().parent))

import check  # noqa: E402


class ActionPins(unittest.TestCase):
    def test_a_pinned_action_with_a_version_passes(self):
        text = "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        self.assertEqual(check.action_pin_failures(text), [])

    def test_a_tag_fails(self):
        text = "      - uses: actions/checkout@v4\n"
        problems = check.action_pin_failures(text)
        self.assertEqual(len(problems), 1)
        self.assertIn("40-character commit SHA", problems[0])

    def test_a_short_sha_fails(self):
        text = "      - uses: actions/checkout@3d3c42e # v7.0.1\n"
        self.assertTrue(check.action_pin_failures(text))

    def test_a_pin_without_a_version_comment_fails(self):
        text = "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        problems = check.action_pin_failures(text)
        self.assertEqual(len(problems), 1)
        self.assertIn("version comment", problems[0])

    def test_a_local_workflow_is_not_pinned(self):
        text = "    uses: ./.github/workflows/reusable-docs.yml\n"
        self.assertEqual(check.action_pin_failures(text), [])


class Codeowners(unittest.TestCase):
    def test_the_maintainers_rule_passes(self):
        self.assertEqual(check.codeowners_failures("* @we-the-rebel-alliance/maintainers\n"), [])

    def test_the_old_rebels_team_fails(self):
        self.assertTrue(check.codeowners_failures("* @we-the-rebel-alliance/rebels\n"))

    def test_the_old_temporary_owner_fails(self):
        self.assertTrue(check.codeowners_failures("* @joe-broadhead\n"))

    def test_a_comment_fails(self):
        text = "# The maintainers review every file.\n* @we-the-rebel-alliance/maintainers\n"
        self.assertTrue(check.codeowners_failures(text))

    def test_a_missing_newline_fails(self):
        self.assertTrue(check.codeowners_failures("* @we-the-rebel-alliance/maintainers"))


class CallingCi(unittest.TestCase):
    def test_a_job_named_ci_that_calls_a_reusable_workflow_fails(self):
        workflow = yaml.safe_load(
            "jobs:\n"
            "  ci:\n"
            "    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-plugin-ci.yml"
            "@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        )
        problems = check.calling_ci_failures(workflow)
        self.assertEqual(len(problems), 1)
        self.assertIn("ci / <job>", problems[0])

    def test_a_plugin_caller_with_a_plain_ci_job_passes(self):
        workflow = yaml.safe_load(
            "jobs:\n"
            "  plugin:\n"
            "    uses: we-the-rebel-alliance/.github/.github/workflows/reusable-plugin-ci.yml"
            "@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            "  ci:\n"
            "    if: always()\n"
            "    needs: [plugin]\n"
            "    runs-on: boxd-public\n"
            "    steps:\n"
            '      - run: test "${{ needs.plugin.result }}" = success\n'
        )
        self.assertEqual(check.calling_ci_failures(workflow), [])

    def test_a_ci_job_with_no_uses_passes(self):
        workflow = yaml.safe_load("jobs:\n  ci:\n    runs-on: boxd-public\n    steps:\n      - run: true\n")
        self.assertEqual(check.calling_ci_failures(workflow), [])


class CaCertificate(unittest.TestCase):
    """A workflow that runs a JavaScript action on our runners carries the CA bundle, because they intercept TLS.

    The failure it prevents is in the run, not in the file: `actions/configure-pages` fails with
    `SELF_SIGNED_CERT_IN_CHAIN` on a runner whose Node trusts only its bundled roots.
    """

    ENV = "env:\n  NODE_EXTRA_CA_CERTS: /etc/ssl/certs/ca-certificates.crt\n"

    def workflow(self, env: str = "", action: str = "actions/configure-pages@45bfe0192ca1faeb007ade9deae92b16b8254a0d"):
        return yaml.safe_load(
            f"{env}jobs:\n  build:\n    runs-on: boxd-public\n    steps:\n      - uses: {action} # v6.0.0\n"
        )

    def test_the_ca_bundle_passes(self):
        self.assertEqual(check.ca_certificate_failures(self.workflow(self.ENV)), [])

    def test_no_ca_bundle_fails(self):
        problems = check.ca_certificate_failures(self.workflow())
        self.assertEqual(len(problems), 1)
        self.assertIn("NODE_EXTRA_CA_CERTS", problems[0])
        self.assertIn("/etc/ssl/certs/ca-certificates.crt", problems[0])
        self.assertIn("job build", problems[0])

    def test_a_job_level_ca_bundle_passes(self):
        workflow = yaml.safe_load(
            "jobs:\n"
            "  build:\n"
            "    runs-on: boxd-public\n"
            "    env:\n"
            "      NODE_EXTRA_CA_CERTS: /etc/ssl/certs/ca-certificates.crt\n"
            "    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        )
        self.assertEqual(check.ca_certificate_failures(workflow), [])

    def test_one_job_without_the_ca_bundle_fails(self):
        """A workflow with no top-level env needs it on every job that runs an action, not just the first."""
        workflow = yaml.safe_load(
            "jobs:\n"
            "  build:\n"
            "    runs-on: boxd-public\n"
            "    env:\n"
            "      NODE_EXTRA_CA_CERTS: /etc/ssl/certs/ca-certificates.crt\n"
            "    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
            "  deploy:\n"
            "    runs-on: boxd-public\n"
            "    steps:\n"
            "      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346 # v5.0.1\n"
        )
        problems = check.ca_certificate_failures(workflow)
        self.assertEqual(len(problems), 1)
        self.assertIn("job deploy", problems[0])

    def test_another_path_fails(self):
        env = "env:\n  NODE_EXTRA_CA_CERTS: /tmp/extra.pem\n"
        self.assertTrue(check.ca_certificate_failures(self.workflow(env)))

    def test_a_workflow_that_calls_another_workflow_needs_no_ca_bundle(self):
        workflow = yaml.safe_load(
            "jobs:\n  actionlint:\n    uses: ./.github/workflows/reusable-actionlint.yml\n"
            "    with:\n      runner: boxd-public\n"
        )
        self.assertEqual(check.ca_certificate_failures(workflow), [])

    def test_a_workflow_with_only_run_steps_needs_no_ca_bundle(self):
        workflow = yaml.safe_load("jobs:\n  total:\n    runs-on: boxd-public\n    steps:\n      - run: true\n")
        self.assertEqual(check.ca_certificate_failures(workflow), [])

    def test_every_real_workflow_that_runs_an_action_passes(self):
        for path in sorted(check.WORKFLOWS.glob("*.yml")):
            with self.subTest(workflow=path.name):
                self.assertEqual(check.ca_certificate_failures(check.load_yaml(path)), [])

    def test_the_real_docs_workflow_carries_the_ca_bundle(self):
        """The task's own failure: this repository's Pages build runs configure-pages on boxd-public."""
        workflow = check.load_yaml(check.WORKFLOWS / "docs.yml")
        self.assertEqual(workflow["env"]["NODE_EXTRA_CA_CERTS"], check.CA_BUNDLE)
        self.assertEqual(check.ca_certificate_failures(workflow), [])


class TearPrivateGit(unittest.TestCase):
    """`private-git-repo` and `private-git-ssh-key` are optional, pinned and cleaned up, and no gate weakens.

    The fixture mirrors `reusable-tear.yml`: the two optional call values, the checkout, the setup step that writes
    the key and maps the repository's https URL to ssh, the gate, and the cleanup that always runs.
    """

    INPUT = (
        "  workflow_call:\n"
        "    inputs:\n"
        "      runner:\n"
        "        required: true\n"
        "        type: string\n"
        "      private-git-repo:\n"
        "        description: A private Cargo git dependency, owner/name.\n"
        "        required: false\n"
        "        type: string\n"
        '        default: ""\n'
        "    secrets:\n"
        "      private-git-ssh-key:\n"
        "        description: A read-only deploy key for private-git-repo.\n"
        "        required: false\n"
    )

    SETUP = (
        "      - name: Configure read-only SSH for a private Cargo git dependency\n"
        "        env:\n"
        "          PRIVATE_GIT_REPO: ${{ inputs.private-git-repo }}\n"
        "          PRIVATE_GIT_SSH_KEY: ${{ secrets.private-git-ssh-key }}\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          if [ -z "$PRIVATE_GIT_REPO" ] && [ -z "$PRIVATE_GIT_SSH_KEY" ]; then\n'
        "            exit 0\n"
        "          fi\n"
        '          if [ -z "$PRIVATE_GIT_REPO" ] || [ -z "$PRIVATE_GIT_SSH_KEY" ]; then\n'
        "            exit 1\n"
        "          fi\n"
        '          if ! [[ "$PRIVATE_GIT_REPO" =~ ^we-the-rebel-alliance/[A-Za-z0-9._-]+$ ]]; then\n'
        "            exit 1\n"
        "          fi\n"
        '          key_file="${RUNNER_TEMP}/private-git-ro.key"\n'
        '          known_hosts="${RUNNER_TEMP}/private-git-known-hosts"\n'
        "          printf '%s\\n' \"$PRIVATE_GIT_SSH_KEY\" > \"$key_file\"\n"
        '          chmod 0600 "$key_file"\n'
        "          printf '%s\\n' \"github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\" > \"$known_hosts\"\n"
        '          chmod 0644 "$known_hosts"\n'
        '          echo "PRIVATE_GIT_REPO_NAME=${PRIVATE_GIT_REPO}" >> "$GITHUB_ENV"\n'
        '          git config --global url."ssh://git@github.com/${PRIVATE_GIT_REPO}".insteadOf '
        '"https://github.com/${PRIVATE_GIT_REPO}"\n'
        '          echo "GIT_SSH_COMMAND=ssh -i ${key_file} -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes '
        '-o UserKnownHostsFile=${known_hosts}" >> "$GITHUB_ENV"\n'
        '          echo "CARGO_NET_GIT_FETCH_WITH_CLI=true" >> "$GITHUB_ENV"\n'
    )

    STEPS = (
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        "        with:\n"
        "          persist-credentials: false\n"
        + SETUP +
        "      - name: Run pull-request Tear gate\n"
        "        env:\n"
        "          PROVE_COMMAND: ./tear/prove.sh\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          cargo fmt --manifest-path "$manifest" -- --check\n'
        '          cargo clippy --manifest-path "$manifest" --locked --all-targets -- -D warnings\n'
        '          cargo build --manifest-path "$manifest" --locked\n'
        '          "$TEAR_BIN" test "$TEAR_TARGET" --runs "$SMOKE_RUNS"\n'
        '          bash -eo pipefail -c "$PROVE_COMMAND"\n'
        "          git diff --exit-code\n"
        "      - name: Remove temporary private git deploy key\n"
        "        if: always()\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          rm -f "${RUNNER_TEMP}/private-git-ro.key" "${RUNNER_TEMP}/private-git-known-hosts"\n'
        '          if [ -n "${PRIVATE_GIT_REPO_NAME:-}" ]; then\n'
        '            git config --global --remove-section '
        '"url.ssh://git@github.com/${PRIVATE_GIT_REPO_NAME}" || true\n'
        "          fi\n"
    )

    def workflow(self, call: str = None, steps: str = None):
        return yaml.safe_load(
            f"on:\n{self.INPUT if call is None else call}"
            "permissions:\n  contents: read\n"
            f"jobs:\n  tear:\n    runs-on: ${{{{ inputs.runner }}}}\n    steps:\n"
            f"{self.STEPS if steps is None else steps}"
        )

    def problems(self, call: str = None, steps: str = None) -> list[str]:
        return check.tear_private_git_failures(self.workflow(call, steps))

    def test_the_optional_inputs_with_cleanup_pass(self):
        self.assertEqual(self.problems(), [])

    def test_a_missing_input_fails(self):
        call = self.INPUT.split("      private-git-repo:")[0] + "    secrets:" + self.INPUT.split("    secrets:")[1]
        self.assertNotIn("private-git-repo:", call)
        self.assertTrue(any("no private-git-repo input" in problem for problem in self.problems(call=call)))

    def test_a_missing_secret_fails(self):
        call = self.INPUT.split("    secrets:")[0]
        self.assertTrue(any("no private-git-ssh-key secret" in problem for problem in self.problems(call=call)))

    def test_a_required_input_fails(self):
        call = self.INPUT.replace(
            "      private-git-repo:\n"
            "        description: A private Cargo git dependency, owner/name.\n"
            "        required: false\n",
            "      private-git-repo:\n"
            "        description: A private Cargo git dependency, owner/name.\n"
            "        required: true\n",
        )
        self.assertNotEqual(call, self.INPUT)
        self.assertTrue(any("not optional" in problem for problem in self.problems(call=call)))

    def test_a_default_that_is_not_empty_fails(self):
        call = self.INPUT.replace('default: ""', 'default: "we-the-rebel-alliance/speech"')
        self.assertTrue(any("does not default to empty" in problem for problem in self.problems(call=call)))

    def test_dropping_the_pattern_fails(self):
        steps = self.STEPS.replace("^we-the-rebel-alliance/[A-Za-z0-9._-]+$", ".*")
        self.assertTrue(any("pinned owner pattern" in problem for problem in self.problems(steps=steps)))

    def test_dropping_the_fail_closed_branch_fails(self):
        steps = self.STEPS.replace(
            '          if [ -z "$PRIVATE_GIT_REPO" ] || [ -z "$PRIVATE_GIT_SSH_KEY" ]; then\n'
            "            exit 1\n"
            "          fi\n",
            "",
        )
        self.assertTrue(any("fail when only one" in problem for problem in self.problems(steps=steps)))

    def test_dropping_the_pinned_host_key_fails(self):
        steps = self.STEPS.replace("AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", "AAAA")
        self.assertTrue(any("host key" in problem for problem in self.problems(steps=steps)))

    def test_dropping_a_strict_ssh_option_fails(self):
        for option in ("IdentitiesOnly=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile="):
            steps = self.STEPS.replace(f" -o {option}", "")
            self.assertTrue(
                any(option in problem for problem in self.problems(steps=steps)),
                f"dropping {option} was not caught",
            )

    def test_dropping_the_cargo_git_cli_switch_fails(self):
        steps = self.STEPS.replace(
            '          echo "CARGO_NET_GIT_FETCH_WITH_CLI=true" >> "$GITHUB_ENV"\n',
            "",
        )
        self.assertTrue(any("git CLI" in problem for problem in self.problems(steps=steps)))

    def test_dropping_the_key_mode_fails(self):
        steps = self.STEPS.replace('          chmod 0600 "$key_file"\n', "")
        self.assertTrue(any("0600" in problem for problem in self.problems(steps=steps)))

    def test_a_cleanup_that_does_not_always_run_fails(self):
        steps = self.STEPS.replace(
            "      - name: Remove temporary private git deploy key\n        if: always()\n",
            "      - name: Remove temporary private git deploy key\n",
        )
        self.assertTrue(any("if: always()" in problem for problem in self.problems(steps=steps)))

    def test_a_cleanup_that_keeps_the_mapping_fails(self):
        steps = self.STEPS.replace(
            '            git config --global --remove-section "url.ssh://git@github.com/${PRIVATE_GIT_REPO_NAME}" || true\n',
            "",
        )
        self.assertTrue(any("insteadOf" in problem for problem in self.problems(steps=steps)))

    def test_a_removed_fmt_gate_fails(self):
        steps = self.STEPS.replace('          cargo fmt --manifest-path "$manifest" -- --check\n', "")
        self.assertTrue(any("cargo fmt" in problem for problem in self.problems(steps=steps)))

    def test_a_removed_clippy_warnings_gate_fails(self):
        steps = self.STEPS.replace(" -- -D warnings", "")
        self.assertTrue(any("-D warnings" in problem for problem in self.problems(steps=steps)))

    def test_a_removed_locked_build_fails(self):
        steps = self.STEPS.replace('          cargo build --manifest-path "$manifest" --locked\n', "")
        self.assertTrue(any("--locked" in problem for problem in self.problems(steps=steps)))

    def test_a_removed_diff_gate_fails(self):
        steps = self.STEPS.replace("          git diff --exit-code\n", "")
        self.assertTrue(any("git diff --exit-code" in problem for problem in self.problems(steps=steps)))

    def test_an_interpolated_input_fails(self):
        steps = self.STEPS.replace(
            '          key_file="${RUNNER_TEMP}/private-git-ro.key"\n',
            '          echo ${{ inputs.private-git-repo }} > /dev/null\n'
            '          key_file="${RUNNER_TEMP}/private-git-ro.key"\n',
        )
        self.assertTrue(any("interpolates" in problem for problem in self.problems(steps=steps)))

    def test_a_write_permission_fails(self):
        text = (
            "on:\n" + self.INPUT +
            "permissions:\n  contents: write\n"
            "jobs:\n  tear:\n    runs-on: boxd\n    steps:\n" + self.STEPS
        )
        workflow = yaml.safe_load(text)
        self.assertTrue(any("contents: read" in problem for problem in check.tear_private_git_failures(workflow)))

    def test_a_checkout_that_persists_credentials_fails(self):
        steps = self.STEPS.replace("          persist-credentials: false\n", "")
        self.assertTrue(any("persists credentials" in problem for problem in self.problems(steps=steps)))

    def test_the_two_real_workflows_pass(self):
        for filename in ("reusable-tear.yml", "reusable-tear-nightly.yml"):
            with self.subTest(workflow=filename):
                workflow = check.load_yaml(check.WORKFLOWS / filename)
                self.assertEqual(check.tear_private_git_failures(workflow), [])


class NightlyUpload(unittest.TestCase):
    """A full artifact quota must not turn a clean nightly exploration red, and a Tear failure still must."""

    def setUp(self):
        self.workflow = check.load_yaml(check.WORKFLOWS / "reusable-tear-nightly.yml")
        self.steps = check.steps(self.workflow)

    def step(self, name):
        return next(step for step in self.steps if step.get("name") == name)

    def test_only_the_upload_may_fail_without_failing_the_run(self):
        tolerated = [step.get("name") for step in self.steps if step.get("continue-on-error")]
        self.assertEqual(tolerated, ["Upload nightly Tear reports"])
        self.assertFalse(any(job.get("continue-on-error") for job in self.workflow["jobs"].values()))
        exploration = self.step("Run per-test nightly exploration")["run"].rstrip()
        self.assertTrue(exploration.endswith('\npython3 "$runner" "${args[@]}"'), "the exploration's exit code is the step's")

    def test_an_earlier_night_s_reports_are_removed_before_the_build(self):
        names = [step.get("name") for step in self.steps]
        removal = names.index("Remove the reports that the cache restored")
        self.assertLess(names.index("Restore Rust Tear build cache"), removal)
        self.assertLess(removal, names.index("Build harness"))
        self.assertIn("rm -rf target/tear", self.steps[removal]["run"])

    def test_a_failed_upload_keeps_the_report_in_the_summary(self):
        upload = self.step("Upload nightly Tear reports")
        keep = self.step("Keep the merged report in the run summary when the upload failed")
        self.assertEqual(keep["if"], "${{ always() && steps.%s.outcome == 'failure' }}" % upload["id"])
        self.assertIn("GITHUB_STEP_SUMMARY", keep["run"])

    def test_a_tear_failure_still_files_an_issue(self):
        self.assertTrue(self.step("File deduplicated failure issues")["if"].startswith("${{ failure() &&"))


class Triggers(unittest.TestCase):
    def test_workflow_call_is_found_under_the_boolean_on_key(self):
        workflow = yaml.safe_load(
            "on:\n"
            "  workflow_call:\n"
            "    inputs:\n"
            "      runner:\n"
            "        required: true\n"
            "        type: string\n"
        )
        call = check.trigger(workflow, "workflow_call")
        self.assertIsInstance(call, dict)
        self.assertEqual(call["inputs"]["runner"]["type"], "string")


class PluginRelease(unittest.TestCase):
    """`extra-artifact` is optional, its files join the sums, and no release is rewritten.

    The fixture mirrors `reusable-plugin-release.yml`: the pack step, the download of the named artifact, the collision
    step that guards an existing file with `release/$name`, and the one sums writer.
    """

    INPUT = (
        "  workflow_call:\n"
        "    inputs:\n"
        "      runner:\n"
        "        required: true\n"
        "        type: string\n"
        "      extra-artifact:\n"
        "        description: A workflow artifact whose files join the Release by bare name.\n"
        "        required: false\n"
        "        type: string\n"
        '        default: ""\n'
    )

    STEPS = (
        "      - name: The conformance report, from the committed dist/\n"
        "        run: |\n"
        "          mkdir -p release\n"
        "          npx --no-install plugin-kit check --json > release/conformance.json\n"
        "      - name: Pack the package\n"
        "        run: |\n"
        "          mv \"$RUNNER_TEMP/pack\"/*.tgz release/\n"
        "      - name: The extra artifact's files join the release\n"
        "        if: ${{ inputs.extra-artifact != '' }}\n"
        "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n"
        "        with:\n"
        "          name: ${{ inputs.extra-artifact }}\n"
        "          path: ${{ runner.temp }}/extra\n"
        "      - name: No extra file takes a name the release already has\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        "          while IFS= read -r name; do\n"
        "            case \"$name\" in\n"
        "              conformance.json|SHA256SUMS|SHA256SUMS.minisig|release.json)\n"
        "                exit 1\n"
        "                ;;\n"
        "            esac\n"
        "            if [ -e \"release/$name\" ]; then\n"
        "              exit 1\n"
        "            fi\n"
        "          done < \"$RUNNER_TEMP/extra-names\"\n"
        "      - name: The sums, by bare filename\n"
        "        run: (cd release && sha256sum -- * > SHA256SUMS)\n"
    )

    def workflow(self, call: str, steps: str):
        return yaml.safe_load(f"on:\n{call}jobs:\n  build:\n    steps:\n{steps}")

    def problems(self, call: str = None, steps: str = None) -> list[str]:
        return check.plugin_release_failures(
            self.workflow(self.INPUT if call is None else call, self.STEPS if steps is None else steps)
        )

    def test_every_packed_file_can_be_read(self):
        """The pack step of the real workflow, run on a checkout with modes for its owner only."""
        workflow = check.load_yaml(check.WORKFLOWS / "reusable-plugin-release.yml")
        steps = [step for job in workflow["jobs"].values() for step in job.get("steps", [])]
        pack = next(step["run"] for step in steps if step.get("name") == "Pack the package")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "pack").mkdir()
            repo = root / "repo"
            (repo / "dist").mkdir(parents=True)
            (repo / "release").mkdir()
            (repo / "package.json").write_text('{"name": "example", "version": "0.0.0", "files": ["dist"]}')
            (repo / "dist" / "a file.js").write_text("export {}\n")
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
            for path in (repo / "package.json", repo / "dist" / "a file.js"):
                path.chmod(0o600)
            environment = {**os.environ, "RUNNER_TEMP": str(root)}
            subprocess.run(["bash", "-c", pack], cwd=repo, env=environment, check=True, capture_output=True)
            with tarfile.open(next((repo / "release").glob("*.tgz"))) as package:
                modes = {member.name: member.mode & 0o444 for member in package.getmembers()}
        self.assertEqual(modes, {"package/package.json": 0o444, "package/dist/a file.js": 0o444})

    def test_the_optional_input_with_one_sums_writer_passes(self):
        self.assertEqual(self.problems(), [])

    def test_a_missing_input_fails(self):
        call = self.INPUT.split("      extra-artifact:")[0]
        self.assertTrue(any("no extra-artifact input" in problem for problem in self.problems(call=call)))

    def test_a_required_input_fails(self):
        call = self.INPUT.replace("        required: false\n", "        required: true\n")
        self.assertTrue(any("not optional" in problem for problem in self.problems(call=call)))

    def test_an_input_that_is_not_a_string_fails(self):
        call = self.INPUT.replace('        type: string\n        default: ""', "        type: boolean\n        default: false")
        self.assertTrue(any("not a string" in problem for problem in self.problems(call=call)))

    def test_a_default_that_is_not_empty_fails(self):
        call = self.INPUT.replace('default: ""', 'default: "native-files"')
        self.assertTrue(any("does not default to empty" in problem for problem in self.problems(call=call)))

    def test_a_step_that_does_not_download_the_named_artifact_fails(self):
        steps = self.STEPS.replace("name: ${{ inputs.extra-artifact }}", "name: native-files")
        self.assertTrue(any("no step downloads inputs.extra-artifact" in problem for problem in self.problems(steps=steps)))

    def test_a_download_with_no_path_fails(self):
        steps = self.STEPS.replace("          path: ${{ runner.temp }}/extra\n", "")
        self.assertTrue(any("names no path" in problem for problem in self.problems(steps=steps)))

    def test_dropping_the_existing_file_guard_fails(self):
        """The packed .tgz is only protected by `release/$name`; without it the step disappears."""
        steps = self.STEPS.replace(
            '            if [ -e "release/$name" ]; then\n'
            "              exit 1\n"
            "            fi\n",
            "",
        )
        self.assertNotIn('release/$name', steps)
        self.assertTrue(any("release/$name" in problem for problem in self.problems(steps=steps)))

    def test_each_collision_name_is_required_in_the_collision_step(self):
        for name in ("conformance.json", "SHA256SUMS.minisig", "release.json"):
            steps = self.STEPS.replace(f"{name}|", "").replace(f"|{name}", "")
            self.assertTrue(
                any(name in problem for problem in self.problems(steps=steps)),
                f"dropping {name} from the collision step was not caught",
            )
        # SHA256SUMS is the sum's own name and appears in the pack and sums steps too, so only the collision step can
        # prove it is guarded: drop it from the case and leave every other mention alone.
        steps = self.STEPS.replace("conformance.json|SHA256SUMS|", "conformance.json|")
        self.assertTrue(any("SHA256SUMS" in problem for problem in self.problems(steps=steps)))

    def test_a_collision_name_in_another_step_or_a_comment_does_not_count(self):
        steps = self.STEPS.replace("conformance.json|SHA256SUMS|SHA256SUMS.minisig|release.json", "other.json")
        steps += "      - run: echo conformance.json SHA256SUMS release.json SHA256SUMS.minisig\n"
        problems = self.problems(steps=steps)
        for name in ("conformance.json", "SHA256SUMS", "release.json", "SHA256SUMS.minisig"):
            self.assertTrue(any(name in problem for problem in problems), f"{name} was accepted from another step")

    def test_a_collision_name_in_a_comment_does_not_count(self):
        steps = self.STEPS.replace("conformance.json|SHA256SUMS|SHA256SUMS.minisig|release.json", "other.json")
        steps = steps.replace(
            "          set -euo pipefail\n",
            "          set -euo pipefail\n          # conformance.json SHA256SUMS release.json SHA256SUMS.minisig\n",
        )
        problems = self.problems(steps=steps)
        self.assertTrue(any("conformance.json" in problem for problem in problems))

    def test_a_commented_clobber_passes_and_an_active_one_fails(self):
        commented = self.STEPS + "      - run: |\n          # gh release upload v1 SHA256SUMS --clobber\n          true\n"
        self.assertEqual(self.problems(steps=commented), [])
        active = self.STEPS + "      - run: gh release upload v1 SHA256SUMS --clobber\n"
        self.assertTrue(any("--clobber" in problem for problem in self.problems(steps=active)))

    def test_a_second_sums_writer_fails(self):
        steps = self.STEPS + "      - run: (cd release && sha256sum -- * > SHA256SUMS)\n"
        self.assertTrue(any("not once" in problem for problem in self.problems(steps=steps)))

    def test_the_real_workflow_passes(self):
        workflow = check.load_yaml(check.WORKFLOWS / "reusable-plugin-release.yml")
        self.assertEqual(check.plugin_release_failures(workflow), [])


class ReleaseControlPlane(unittest.TestCase):
    """The disabled beta workflow is a read-only fail-closed guard with no publishing code or authority."""

    def workflow(self):
        return check.load_yaml(check.WORKFLOWS / "reusable-release.yml")

    def call(self, workflow):
        return workflow.get("on", workflow.get(True))["workflow_call"]

    def test_the_real_workflow_passes(self):
        self.assertEqual(check.release_workflow_failures(self.workflow()), [])

    def test_the_workflow_has_no_publish_job_and_only_a_guard(self):
        workflow = self.workflow()
        self.assertEqual(set(workflow["jobs"]), {"guard"})
        self.assertNotIn("secrets", self.call(workflow))
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(workflow["jobs"]["guard"]["permissions"], {"contents": "read"})

    def test_adding_a_publish_job_fails(self):
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["publish"] = {
            "runs-on": "${{ inputs.runner }}",
            "permissions": {"contents": "write"},
            "steps": [{"run": "gh release create beta-v0.0.0 --draft"}],
        }
        problems = check.release_workflow_failures(workflow)
        self.assertTrue(any("only the read-only guard job" in problem for problem in problems), problems)

    def test_write_permission_or_secret_access_fails(self):
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["permissions"]["contents"] = "write"
        self.assertTrue(any("contents: read only" in problem for problem in check.release_workflow_failures(workflow)))
        workflow = copy.deepcopy(self.workflow())
        workflow["permissions"]["contents"] = "write"
        self.assertTrue(any("contents: read only" in problem for problem in check.release_workflow_failures(workflow)))
        workflow = copy.deepcopy(self.workflow())
        self.call(workflow)["secrets"] = {"RELEASE_MINISIGN_KEY": {"required": False}}
        self.assertTrue(any("secrets block" in problem for problem in check.release_workflow_failures(workflow)))
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["steps"].append(
            {"run": "echo ${{ secrets.RELEASE_MINISIGN_KEY }}"}
        )
        self.assertTrue(any("secret expression" in problem for problem in check.release_workflow_failures(workflow)))

    def test_publishing_cleanup_signing_and_upload_code_is_forbidden(self):
        for snippet, expected in (
            ("gh release delete beta-v0.0.0 --yes", "gh release"),
            ("gh release upload beta-v0.0.0 release/* --clobber", "--clobber"),
            ("minisign -S -m SHA256SUMS", "minisign"),
            ("npm ci --ignore-scripts", "npm ci"),
            ("sha256sum release/* > SHA256SUMS", "sha256sum"),
        ):
            with self.subTest(snippet=snippet):
                workflow = copy.deepcopy(self.workflow())
                workflow["jobs"]["guard"]["steps"][-1]["run"] += f"\n{snippet}\n"
                problems = check.release_workflow_failures(workflow)
                self.assertTrue(any(expected in problem for problem in problems), problems)
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["steps"].append(
            {"uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2"}
        )
        problems = check.release_workflow_failures(workflow)
        self.assertTrue(any("unexpected action" in problem or "upload or download" in problem for problem in problems), problems)

    def test_steps_must_not_follow_the_disabled_publication_gate(self):
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["steps"].append({"run": "echo after"})
        problems = check.release_workflow_failures(workflow)
        self.assertTrue(any("not the last step" in problem for problem in problems), problems)
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["steps"].insert(-1, {"run": "npm pack"})
        problems = check.release_workflow_failures(workflow)
        self.assertTrue(any("unexpected run step" in problem for problem in problems), problems)

    def test_publication_gate_must_be_explicit_and_unconditional(self):
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["steps"][-1]["if"] = "false"
        self.assertTrue(any("skipped condition" in problem for problem in check.release_workflow_failures(workflow)))
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["steps"][-1]["run"] = 'python3 "$RUNNER_TEMP/release_protocol.py" publication || true\n'
        self.assertTrue(any("bypass" in problem or "publication gate" in problem for problem in check.release_workflow_failures(workflow)))
        workflow = copy.deepcopy(self.workflow())
        workflow["jobs"]["guard"]["steps"][-1]["run"] = "true\n"
        self.assertTrue(any("publication gate" in problem for problem in check.release_workflow_failures(workflow)))

    def test_a_workflow_without_the_protocol_gate_fails(self):
        workflow = copy.deepcopy(self.workflow())
        for step in workflow["jobs"]["guard"]["steps"]:
            if isinstance(step.get("run"), str):
                step["run"] = step["run"].replace("release_protocol.py", "other.py")
        self.assertTrue(any("release_protocol.py" in problem for problem in check.release_workflow_failures(workflow)))

    def test_a_workflow_without_the_repository_lock_fails(self):
        workflow = copy.deepcopy(self.workflow())
        workflow["concurrency"]["cancel-in-progress"] = True
        self.assertTrue(any("non-cancelling" in problem for problem in check.release_workflow_failures(workflow)))

    def test_the_inline_validator_must_match_the_shared_script(self):
        workflow = copy.deepcopy(self.workflow())
        changed = False
        for step in workflow["jobs"]["guard"]["steps"]:
            if isinstance(step.get("run"), str) and "RELEASE_PROTOCOL_CHUNK_" in step["run"]:
                updated = step["run"].replace("def beta_patch(tag: str) -> int:", "def beta_patch(tag: str) -> int:  # changed")
                if updated != step["run"]:
                    step["run"] = updated
                    changed = True
                    break
        self.assertTrue(changed)
        self.assertTrue(any("differs from scripts/release_protocol.py" in problem for problem in check.release_workflow_failures(workflow)))

    def test_chunks_must_be_ordered_and_reassemble_exactly(self):
        workflow = copy.deepcopy(self.workflow())
        steps = workflow["jobs"]["guard"]["steps"]
        chunk_indices = [
            index
            for index, step in enumerate(steps)
            if isinstance(step.get("run"), str) and "RELEASE_PROTOCOL_CHUNK_" in step["run"]
        ]
        steps[chunk_indices[0]], steps[chunk_indices[1]] = steps[chunk_indices[1]], steps[chunk_indices[0]]
        self.assertTrue(any("out of execution order" in problem for problem in check.release_workflow_failures(workflow)))

    def test_a_missing_truncate_step_fails(self):
        workflow = copy.deepcopy(self.workflow())
        steps = workflow["jobs"]["guard"]["steps"]
        workflow["jobs"]["guard"]["steps"] = [
            step for step in steps if not (isinstance(step.get("run"), str) and ': > "$RUNNER_TEMP/release_protocol.py"' in step["run"])
        ]
        self.assertTrue(any("truncates the release protocol gate file" in problem for problem in check.release_workflow_failures(workflow)))

    def test_an_oversized_validator_chunk_fails(self):
        workflow = copy.deepcopy(self.workflow())
        for step in workflow["jobs"]["guard"]["steps"]:
            if isinstance(step.get("run"), str) and "RELEASE_PROTOCOL_CHUNK_01" in step["run"]:
                step["run"] = step["run"].replace("\nRELEASE_PROTOCOL_CHUNK_01\n", "\n" + ("#" * 7000) + "\nRELEASE_PROTOCOL_CHUNK_01\n")
                break
        problems = check.release_workflow_failures(workflow)
        self.assertTrue(any("bounded step size" in problem for problem in problems), problems)

    def test_every_validator_chunk_step_is_small(self):
        workflow = self.workflow()
        for step in workflow["jobs"]["guard"]["steps"]:
            if isinstance(step.get("run"), str) and "RELEASE_PROTOCOL_CHUNK_" in step["run"]:
                self.assertLessEqual(len(step["run"].encode("utf-8")), check.MAX_VALIDATOR_STEP_BYTES)
                self.assertLessEqual(len(step["run"].encode("utf-8")), 7000)

    def test_the_validator_is_split_into_multiple_chunks(self):
        workflow = self.workflow()
        chunks = [
            step
            for step in workflow["jobs"]["guard"]["steps"]
            if isinstance(step.get("run"), str) and "RELEASE_PROTOCOL_CHUNK_" in step["run"]
        ]
        self.assertGreater(len(chunks), 1)
        source = (Path(__file__).resolve().parent / "release_protocol.py").read_text(encoding="utf-8")
        self.assertEqual(check.release_protocol_embedding(workflow, source), [])


class ReleaseStagingExample(unittest.TestCase):
    """The uninstalled staging example is safe and carries no callable elevated path."""

    def example_path(self) -> Path:
        return check.ROOT / "examples" / "release-staging.yml"

    def text(self) -> str:
        return self.example_path().read_text(encoding="utf-8")

    def workflow(self):
        return yaml.safe_load(self.text())

    def problems(self, workflow=None, text: str | None = None) -> list[str]:
        return check.staging_example_failures(self.workflow() if workflow is None else workflow, self.text() if text is None else text)

    def test_the_real_example_passes_and_no_callable_staging_workflow_is_installed(self):
        self.assertEqual(self.problems(), [])
        self.assertFalse((check.WORKFLOWS / "reusable-release-staging.yml").exists())

    def test_a_callable_or_elevated_example_fails(self):
        workflow = self.workflow()
        trigger_key = "on" if "on" in workflow else True
        workflow[trigger_key]["workflow_call"] = {}
        self.assertTrue(any("callable" in problem for problem in self.problems(workflow=workflow)))
        workflow = self.workflow()
        workflow["jobs"]["build"]["environment"] = "release-seal"
        self.assertTrue(any("environment" in problem for problem in self.problems(workflow=workflow)))
        workflow = self.workflow()
        workflow["jobs"]["build"]["permissions"]["contents"] = "write"
        self.assertTrue(any("contents: read alone" in problem for problem in self.problems(workflow=workflow)))
        self.assertTrue(any("secrets" in problem for problem in self.problems(text=self.text() + "\n# secrets.X\n")) )
        self.assertTrue(any("secrets" in problem for problem in self.problems(text=self.text() + "\n# secrets.RELEASE\n")))
        workflow = self.workflow()
        workflow["jobs"]["build"]["steps"][0]["with"]["persist-credentials"] = True
        self.assertTrue(any("persist" in problem or "persists" in problem for problem in self.problems(workflow=workflow)))
        workflow = self.workflow()
        del workflow["jobs"]["build"]["steps"][0]["with"]["persist-credentials"]
        self.assertTrue(any("persists" in problem for problem in self.problems(workflow=workflow)))

    def test_example_requires_clean_staged_and_unstaged_tree_and_pinned_actions(self):
        text = self.text().replace("git diff --cached --exit-code", "true")
        self.assertTrue(any("staged and unstaged" in problem for problem in self.problems(text=text)))
        text = self.text().replace(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
            "actions/checkout@v4",
        )
        self.assertTrue(any("40-character commit SHA" in problem for problem in self.problems(text=text)))

    def test_ci_installs_pinned_minisign_before_the_seal_tests(self):
        text = (check.ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("minisign_0.11-1_amd64.deb", text)
        self.assertIn("854c5f9dddaa99a02915f8cacd41e03442cb6cda25f7bbc53c0a3d297bcd064f", text)
        self.assertIn("minisign 0.11", text)
        self.assertLess(text.index("Install the pinned minisign requirement"), text.index("test_*.py"))


class WorkflowCountsAndScanners(unittest.TestCase):
    """The shared branch keeps thirteen reusable workflows and documents the stronger site scanners."""

    def test_reusable_workflow_list_matches_the_workflow_directory(self):
        on_disk = sorted(
            path.name
            for path in check.WORKFLOWS.glob("reusable-*.yml")
        )
        self.assertEqual(len(check.REUSABLE_WORKFLOWS), 13)
        self.assertEqual(sorted(check.REUSABLE_WORKFLOWS), on_disk)
        self.assertIn("reusable-openapi-parity.yml", check.REUSABLE_WORKFLOWS)
        ci_text = (check.WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("thirteen reusable workflows", ci_text)
        mkdocs_text = (check.ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        self.assertEqual(mkdocs_text.count("      - Architecture:"), 1)
        self.assertEqual(mkdocs_text.count("      - Security:"), 1)

    def test_v2_uses_the_llms_link_checker_and_docs_describe_both_scanners(self):
        workflow = (check.WORKFLOWS / "reusable-repository-check-v2.yml").read_text(encoding="utf-8")
        self.assertIn(".org-github/scripts/check-llms.py", workflow)
        self.assertIn(".org-github/scripts/check-site-assets.py", workflow)
        docs = {
            relative: (check.ROOT / relative).read_text(encoding="utf-8")
            for relative in (
                "docs/development/architecture.md",
                "docs/development/security.md",
                "docs/reference/reusable-workflows.md",
                "docs/development/ci.md",
            )
        }
        for relative, text in docs.items():
            with self.subTest(document=relative):
                self.assertIn("check-llms.py", text)
                self.assertIn("check-site-assets.py", text)
        reference = docs["docs/reference/reusable-workflows.md"]
        self.assertIn("directory indexes", reference)
        self.assertIn("subdirectory mount point", reference)
        self.assertIn("without the `openapi:` prefix", reference)
        self.assertIn("known legacy pin", reference)

    def _llms_step_script(self) -> str:
        workflow = yaml.safe_load(
            (check.WORKFLOWS / "reusable-repository-check-v2.yml").read_text(encoding="utf-8")
        )
        for job in workflow["jobs"].values():
            for step in job.get("steps") or []:
                if isinstance(step, dict) and step.get("name") == "The site publishes a valid llms.txt":
                    return step["run"]
        raise AssertionError("llms step is missing")

    def test_v2_legacy_pin_warns_and_keeps_the_old_nonempty_llms_check(self):
        script = self._llms_step_script()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            site = root / "site"
            site.mkdir()
            env = {
                **os.environ,
                "RUNNER_TEMP": str(root),
                "SCRIPTS_REF": "1d5cdcc4ce63e6419b3a53ed2f0ce13aa1f173d1",
            }
            missing = subprocess.run(
                ["bash", "-c", script], cwd=root, env=env, text=True, capture_output=True
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("::warning::", missing.stdout)
            self.assertIn("predates scripts/check-llms.py", missing.stdout)
            (site / "llms.txt").write_text("- [Broken](missing/)\n", encoding="utf-8")
            legacy = subprocess.run(
                ["bash", "-c", script], cwd=root, env=env, text=True, capture_output=True
            )
            self.assertEqual(legacy.returncode, 0, legacy.stderr)
            self.assertIn("::warning::", legacy.stdout)

    def test_v2_unrecognized_pin_fails_closed_without_the_llms_checker(self):
        script = self._llms_step_script()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            site = root / "site"
            site.mkdir()
            (site / "llms.txt").write_text("- [Broken](missing/)\n", encoding="utf-8")
            env = {
                **os.environ,
                "RUNNER_TEMP": str(root),
                "SCRIPTS_REF": "a" * 40,
            }
            missing = subprocess.run(
                ["bash", "-c", script], cwd=root, env=env, text=True, capture_output=True
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("does not contain scripts/check-llms.py", missing.stderr)
            checker = root / ".org-github" / "scripts" / "check-llms.py"
            checker.parent.mkdir(parents=True)
            called = root / "called.txt"
            checker.write_text(
                "import os, sys\n"
                "open(os.environ['CALLED_OUT'], 'w', encoding='utf-8').write(' '.join(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            env["CALLED_OUT"] = str(called)
            ok = subprocess.run(
                ["bash", "-c", script], cwd=root, env=env, text=True, capture_output=True
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn(str(site), called.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

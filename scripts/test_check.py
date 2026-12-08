#!/usr/bin/env python3
"""Tests for the checks scripts/check.py runs.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'
"""

from __future__ import annotations

import sys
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


if __name__ == "__main__":
    unittest.main()

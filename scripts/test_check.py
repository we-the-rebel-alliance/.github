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

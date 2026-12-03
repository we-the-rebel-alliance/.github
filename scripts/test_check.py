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


if __name__ == "__main__":
    unittest.main()

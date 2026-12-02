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
    def test_the_team_rule_passes(self):
        self.assertEqual(check.codeowners_failures("* @we-the-rebel-alliance/rebels\n"), [])

    def test_the_temporary_owner_passes(self):
        self.assertEqual(check.codeowners_failures("* @joe-broadhead\n"), [])

    def test_a_person_fails(self):
        problems = check.codeowners_failures("* @someone\n")
        self.assertTrue(any("organisation's teams" in problem for problem in problems))

    def test_another_first_rule_fails(self):
        problems = check.codeowners_failures("docs/ @we-the-rebel-alliance/rebels\n* @we-the-rebel-alliance/rebels\n")
        self.assertTrue(any("does not start with" in problem for problem in problems))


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

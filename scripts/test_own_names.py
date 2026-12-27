#!/usr/bin/env python3
"""scripts/own-names plants names of its own and proves that it finds them."""
import pathlib
import subprocess
import sys
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "own-names"


class OwnNamesTests(unittest.TestCase):
    def test_self_test(self):
        done = subprocess.run([sys.executable, str(SCRIPT), "--self-test"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()

"""Run documented examples against the installed package."""

import doctest
import re
import subprocess
import sys
import unittest
from pathlib import Path

from cryptolab.symmetric import modes

ROOT = Path(__file__).resolve().parents[1]


class ExampleTests(unittest.TestCase):
    def test_readme(self):
        source = (ROOT / "README.md").read_text(encoding="utf-8")
        examples = re.findall(r"```python\n(.*?)```", source, re.DOTALL)
        self.assertTrue(examples)
        for index, example in enumerate(examples, 1):
            with self.subTest(example=index):
                subprocess.run([sys.executable, "-I", "-c", example], check=True)

    def test_scripts(self):
        scripts = sorted((ROOT / "examples").glob("*.py"))
        self.assertTrue(scripts)
        for script in scripts:
            with self.subTest(script=script.name):
                subprocess.run([sys.executable, "-I", str(script)], check=True)

    def test_padding_docstring(self):
        result = doctest.testmod(modes)
        self.assertGreater(result.attempted, 0)
        self.assertEqual(result.failed, 0)

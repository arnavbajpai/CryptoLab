import unittest
from importlib.metadata import version
from importlib.resources import files

import cryptolab


class InstallationTests(unittest.TestCase):
    def test_metadata(self):
        self.assertEqual(version("cryptolab"), cryptolab.__version__)
        self.assertTrue(files("cryptolab").joinpath("py.typed").is_file())

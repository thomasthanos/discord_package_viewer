"""End-to-end smoke test: generate the viewer from the fake package and
check that the output is well-formed (JSON parses, every script compiles)."""
import json
import unittest

from tests.helpers import JSON_BLOCK_RE, PLAIN_SCRIPT_RE, generated_html, node_check


class SmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html, cls.log, cls.info, cls.out = generated_html()

    def test_output_written(self):
        self.assertIn("<!DOCTYPE html>", self.html)
        self.assertIn("DONE!", self.log)

    def test_json_blocks_parse(self):
        blocks = JSON_BLOCK_RE.findall(self.html)
        self.assertGreater(len(blocks), 5)
        for bid, body in blocks:
            with self.subTest(block=bid):
                json.loads(body)

    def test_scripts_compile(self):
        scripts = PLAIN_SCRIPT_RE.findall(self.html)
        self.assertTrue(scripts)
        for i, src in enumerate(scripts):
            res = node_check(src)
            if res == "skip":
                self.skipTest("node not installed")
            with self.subTest(script=i):
                self.assertIsNone(res, res)


if __name__ == "__main__":
    unittest.main()

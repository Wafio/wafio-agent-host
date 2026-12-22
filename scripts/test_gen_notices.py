#!/usr/bin/env python3
"""Tests of the parts of gen-notices.py that need no cargo: which files it copies and what it prints."""
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("gen_notices", os.path.join(HERE, "gen-notices.py"))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)


class Notices(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def crate(self, name, **files):
        base = self.root / name
        for rel, text in {"Cargo.toml": "", **files}.items():
            (base / rel).parent.mkdir(parents=True, exist_ok=True)
            (base / rel).write_text(text)
        return {"name": name, "version": "1.0.0", "license": "MIT", "manifest_path": str(base / "Cargo.toml")}

    def test_licence_files(self):
        files = {"LICENSE-MIT": "m", "NOTICE": "n", "c/v2/LICENSE": "v", "LICENSES/bsd.txt": "b",
                 "src/license.rs": "code", "tests/LICENSE": "fixture"}
        self.assertEqual(gen.licence_files(self.crate("a", **files)), ["LICENSE-MIT", "LICENSES/bsd.txt", "NOTICE", "c/v2/LICENSE"])

    def test_one_text_for_two_crates_and_a_missing_one(self):
        crates = [self.crate("a", LICENSE="same"), self.crate("b", LICENSE="same"), self.crate("c")]
        out, missing = gen.render(crates, sibling={})
        self.assertIn("Used by: a 1.0.0 (LICENSE); b 1.0.0 (LICENSE)", out)
        self.assertEqual(out.count("\nsame\n"), 1)
        self.assertEqual([c["name"] for c in missing], ["c"])

    def test_a_sibling_lends_its_text(self):
        crates = [self.crate("a", LICENSE="lent"), self.crate("a-macros")]
        out, missing = gen.render(crates, sibling={"a-macros": "a"})
        self.assertIn("a-macros 1.0.0 (text of a, LICENSE)", out)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()

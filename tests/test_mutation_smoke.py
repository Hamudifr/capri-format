"""Anchor guard for tooling/mutation_smoke.py.

The full smoke (baseline + 8 mutant runs) is a manual/CI-step command,
not part of discover. This fast test keeps it honest between runs:
every mutant's exact source text must still occur exactly once in
capri_sdk.py, so an SDK refactor cannot silently turn the smoke into
a no-op that mutates nothing and reports all-killed.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "mutation_smoke", ROOT / "tooling" / "mutation_smoke.py")
smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke)


class MutationAnchors(unittest.TestCase):
    def test_every_mutant_anchor_occurs_exactly_once(self):
        src = (ROOT / "capri_sdk.py").read_text()
        for name, old, new in smoke.MUTANTS:
            self.assertEqual(src.count(old), 1,
                             f"{name}: anchor count != 1, update mutant")
            self.assertNotEqual(old, new, f"{name}: mutant is a no-op")

    def test_mutant_names_unique(self):
        names = [m[0] for m in smoke.MUTANTS]
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()

import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "benchmarks", "evals"))
import harness as h

class TestEvals(unittest.TestCase):
    def test_arms(self):
        capri, md, meta, tasks = h.build()
        self.assertEqual(len(tasks), 40)
        self.assertEqual({t["cat"] for t in tasks},
                         {"expired_trap","distractor","supersession","multi_constraint"})
        cap = h.run_arm("capri_slice", capri, md, tasks)
        noexp = h.run_arm("capri_slice_no_expiry", capri, md, tasks)
        traps = lambda rows: sum(r["stale_violation"] for r in rows if r["cat"]=="expired_trap")
        self.assertEqual(traps(cap), 0)
        self.assertGreater(traps(noexp), 0)
        self.assertGreater(sum(r["passed"] for r in cap),
                           sum(r["passed"] for r in noexp))
        meta_rows = h.run_arm("markdown_meta_rag", capri, md, tasks, meta)
        self.assertEqual(sum(r["passed"] for r in meta_rows),
                         sum(r["passed"] for r in cap))  # same metadata ties

if __name__ == "__main__":
    unittest.main()

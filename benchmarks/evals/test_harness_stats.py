"""Regression tests for harness statistics (p precision, discordant
counts, cluster bootstrap by domain).

The bug these pin: mcnemar rounded p to 4dp, so the 23/0 discordant
split (exact p = 2/2**23 = 2.38e-07) was reported as p=0.0, and only
one discordant direction was counted.
"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h


def rows(spec, domain="d1"):
    """spec: list of (id, passed) or (id, passed, domain)."""
    out = []
    for item in spec:
        rid, passed = item[0], item[1]
        dom = item[2] if len(item) > 2 else domain
        out.append(dict(id=rid, passed=passed, domain=dom))
    return out


class TestMcNemarPrecision(unittest.TestCase):
    def test_tiny_p_not_rounded_to_zero(self):
        capri = rows([(f"t{i}", True) for i in range(23)])
        other = rows([(f"t{i}", False) for i in range(23)])
        m = h.mcnemar(capri, other)
        self.assertAlmostEqual(m["p"], 2 / 2**23, places=15)
        self.assertNotEqual(m["p"], 0.0)
        self.assertEqual(m["p_display"], "<0.0001")
        self.assertEqual(m["p_scientific"], "2.384e-07")
        self.assertEqual((m["capri_only"], m["other_only"], m["discordant"]),
                         (23, 0, 23))

    def test_both_discordant_directions_and_concordant_cells(self):
        # 9 capri-only, 1 other-only, 5 both-pass, 5 both-fail.
        spec_a = ([(f"c{i}", True) for i in range(9)] + [("o0", False)]
                  + [(f"p{i}", True) for i in range(5)]
                  + [(f"f{i}", False) for i in range(5)])
        spec_b = ([(f"c{i}", False) for i in range(9)] + [("o0", True)]
                  + [(f"p{i}", True) for i in range(5)]
                  + [(f"f{i}", False) for i in range(5)])
        m = h.mcnemar(rows(spec_a), rows(spec_b))
        self.assertEqual((m["n_pairs"], m["both_pass"], m["capri_only"],
                          m["other_only"], m["both_fail"], m["discordant"]),
                         (20, 5, 9, 1, 5, 10))
        # exact: 2 * (C(10,0) + C(10,1)) / 2**10 = 22/1024
        self.assertAlmostEqual(m["p"], 22 / 1024, places=15)
        self.assertEqual(m["p_display"], "0.0215")

    def test_no_discordant_pairs_keeps_all_count_keys(self):
        same = rows([("a", True), ("b", False)])
        m = h.mcnemar(same, rows([("a", True), ("b", False)]))
        self.assertEqual(m["p"], 1.0)
        self.assertEqual(m["p_display"], "1.0000")
        self.assertEqual((m["capri_only"], m["other_only"], m["discordant"]),
                         (0, 0, 0))

    def test_format_p_boundaries(self):
        self.assertEqual(h.format_p(0.00009999), "<0.0001")
        self.assertEqual(h.format_p(0.0001), "0.0001")
        self.assertEqual(h.format_p(0.5), "0.5000")
        with self.assertRaises(ValueError):
            h.format_p(1.5)

    def test_misaligned_pairs_rejected(self):
        with self.assertRaises(ValueError):
            h.mcnemar(rows([("a", True)]), rows([("b", False)]))
        with self.assertRaises(ValueError):
            h.mcnemar(rows([("a", True)]), rows([("a", True), ("b", True)]))


class TestClusterBootstrap(unittest.TestCase):
    def test_resamples_whole_domains(self):
        # Domain A: capri wins all 4. Domain B: tie. Resampling 2 whole
        # domains can only give diffs 0, 0.5 or 1 -- a task-level iid
        # resample would produce intermediate values and a narrower CI.
        capri = rows([(f"a{i}", True, "A") for i in range(4)]
                     + [(f"b{i}", True, "B") for i in range(4)])
        other = rows([(f"a{i}", False, "A") for i in range(4)]
                     + [(f"b{i}", True, "B") for i in range(4)])
        lo, hi = h.cluster_bootstrap_diff(capri, other, iters=2000)
        self.assertEqual((lo, hi), (0.0, 1.0))

    def test_deterministic_for_fixed_seed(self):
        capri = rows([(f"t{i}", i % 3 != 0, f"d{i % 5}") for i in range(20)])
        other = rows([(f"t{i}", i % 4 != 0, f"d{i % 5}") for i in range(20)])
        self.assertEqual(h.cluster_bootstrap_diff(capri, other),
                         h.cluster_bootstrap_diff(capri, other))

    def test_missing_domain_fails_closed(self):
        capri = [dict(id="a", passed=True)]  # no domain key
        other = [dict(id="a", passed=False)]
        with self.assertRaises(ValueError):
            h.cluster_bootstrap_diff(capri, other)


class TestHarnessEndToEndStats(unittest.TestCase):
    def test_domains_and_headline_stats(self):
        capri_text, md, meta, tasks = h.build()
        self.assertEqual(len(tasks), 40)
        by_domain = {}
        for t in tasks:
            by_domain.setdefault(t["domain"], []).append(t)
        self.assertEqual(len(by_domain), 10)
        self.assertTrue(all(len(v) == 4 for v in by_domain.values()))

        cap = h.run_arm("capri_slice", capri_text, md, tasks)
        full = h.run_arm("markdown_full", capri_text, md, tasks)
        self.assertTrue(all(r["domain"] for r in cap + full))

        m = h.mcnemar(cap, full)
        self.assertGreater(m["p"], 0.0)          # was reported as 0.0
        self.assertLess(m["p"], 0.0001)
        self.assertEqual(m["p_display"], "<0.0001")
        self.assertEqual(m["capri_only"] + m["other_only"], m["discordant"])
        self.assertEqual(m["both_pass"] + m["discordant"] + m["both_fail"], 40)

        lo, hi = h.cluster_bootstrap_diff(cap, full)
        point = (sum(r["passed"] for r in cap)
                 - sum(r["passed"] for r in full)) / 40
        self.assertLessEqual(lo, point)
        self.assertLessEqual(point, hi)


if __name__ == "__main__":
    unittest.main()

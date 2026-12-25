"""Tests for lane2 intelligence prototype. Run: python3 -m unittest -v"""
import unittest

from intelligence import (
    HashingEmbedder, TfidfIndex, Observability, RegretTracker,
    StagePredictor, calibration, causal_effect, check_boundary,
    compress_hierarchy, counterfactual_replay, critical_path, decompose,
    dependency_impact, health, inherit_constraints, keyword_baseline_search,
    merge_simulations, rank_open_questions, recalibrate, sufficiency,
    uncertainty_interval,
)

DOCS = [
    ("d1", "buy a fast laptop price guide"),
    ("d2", "repair a broken login account error"),
    ("d3", "draw a picture of music and voice"),
    ("d4", "store memory and recall agent notes"),
    ("d5", "verify tests and check the build"),
]

class TestEmbeddings(unittest.TestCase):
    def test_deterministic_and_normalised(self):
        e = HashingEmbedder(128).fit([t for _, t in DOCS])
        a, b = e.embed("purchase quick computer"), e.embed("purchase quick computer")
        self.assertEqual(a, b)
        self.assertAlmostEqual(sum(v * v for v in a), 1.0, places=5)

    def test_semantic_beats_exact_on_paraphrase(self):
        idx = TfidfIndex()
        for i, t in DOCS:
            idx.add(i, t)
        hits = idx.build().search("purchase speedy machine cost", k=1)
        self.assertEqual(hits[0]["id"], "d1")  # synonyms: purchase/speedy/cost
        base = keyword_baseline_search(DOCS, "purchase speedy machine cost", k=1)
        self.assertEqual(base[0]["score"], 0.0)  # exact baseline sees nothing

    def test_empty_query_safe(self):
        idx = TfidfIndex()
        for i, t in DOCS:
            idx.add(i, t)
        self.assertEqual(idx.build().search("", k=3), [])

class TestSufficiencyRegretReplay(unittest.TestCase):
    def test_sufficiency_missing_facet(self):
        r = sufficiency([{"facets": ["price"], "quality": 0.9, "source": "a"},
                         {"facets": ["price"], "quality": 0.8, "source": "b"}],
                        ["price", "warranty"])
        self.assertFalse(r["sufficient"])
        self.assertEqual(r["missing"], ["warranty"])
        self.assertEqual(r["denominator"], 2)

    def test_sufficiency_full(self):
        r = sufficiency([{"facets": ["a"], "quality": 1.0, "source": "x"},
                         {"facets": ["b"], "quality": 1.0, "source": "y"}],
                        ["a", "b"])
        self.assertTrue(r["sufficient"])

    def test_regret(self):
        t = RegretTracker()
        t.record("p", chosen=8, oracle=10)
        t.record("p", chosen=10, oracle=10)
        s = t.summary()["policies"]["p"]
        self.assertEqual(s["mean_regret"], 1.0)
        self.assertEqual(s["oracle_hit_rate"], 0.5)
        self.assertEqual(s["n"], 2)

    def test_counterfactual(self):
        trace = [{"state": "s1", "action": "a", "reward": 1.0},
                 {"state": "s2", "action": "a", "reward": 2.0}]
        r = counterfactual_replay(trace, {("s1", "b"): 5.0}, {0: "b"})
        self.assertEqual(r["factual_total"], 3.0)
        self.assertEqual(r["counterfactual_total"], 7.0)
        self.assertEqual(r["steps_changed"], 1)

class TestSimHealthStage(unittest.TestCase):
    def test_merge_simulations(self):
        r = merge_simulations([{"samples": [1, 2, 3]}, {"samples": [2, 3, 4]}])
        self.assertEqual(r["denominator"], 6)
        self.assertAlmostEqual(r["mean"], 2.5)
        self.assertLessEqual(r["p10"], r["p50"])
        self.assertLessEqual(r["p50"], r["p90"])

    def test_health(self):
        ok = health([{"name": "err", "value": 0.01, "warn": 0.05, "fail": 0.2}])
        self.assertEqual(ok["status"], "ok")
        bad = health([{"name": "err", "value": 0.5, "warn": 0.05, "fail": 0.2}])
        self.assertEqual(bad["status"], "down")
        self.assertEqual(bad["score"], 0.0)

    def test_stage_predictor(self):
        hist = [[("plan", 1), ("build", 3), ("verify", 1)]] * 4 + \
               [[("plan", 2), ("build", 4), ("ship", 1)]]
        p = StagePredictor().fit(hist)
        nxt = p.predict_next("build")
        self.assertEqual(nxt["next"], "verify")
        self.assertAlmostEqual(nxt["prob"], 0.8)
        rem = p.predict_remaining("plan")
        self.assertGreater(rem["expected_hours"], 0)
        self.assertEqual(rem["path"][0], "plan")

class TestHierarchyAndStructure(unittest.TestCase):
    TREE = {"id": "root", "text": "project overview summary", "children": [
        {"id": "a", "text": "cooking recipes pasta tomato basil dinner", "children": []},
        {"id": "b", "text": "laptop price buy fast computer guide", "children": []},
        {"id": "c", "text": "garden flowers soil watering spring", "children": []},
    ]}

    def test_query_aware_compression_keeps_relevant(self):
        r = compress_hierarchy(self.TREE, "purchase speedy laptop cost",
                               token_budget=12)
        self.assertIn("b", r["selected_ids"])
        self.assertIn("root", r["selected_ids"])  # ancestor preserved
        self.assertLessEqual(r["tokens_used"], 12)
        self.assertLess(r["compression_ratio"], 1.0)

    def test_decompose(self):
        r = decompose("ship", [
            {"name": "a", "effort": 2, "uncertainty": 0.1},
            {"name": "b", "effort": 3, "uncertainty": 0.2, "depends_on": ["a"]}])
        self.assertEqual(r["total_effort"], 5)
        self.assertEqual(r["critical_path_effort"], 5.0)
        self.assertGreater(r["propagated_uncertainty"], 0)

    def test_inherit_never_loosens(self):
        r = inherit_constraints({"max_cost": 10, "forbidden": ["x"]},
                                {"max_cost": 99, "forbidden": ["y"]})
        self.assertEqual(r["constraints"]["max_cost"], 10)
        self.assertEqual(r["constraints"]["forbidden"], ["x", "y"])
        self.assertEqual(len(r["conflicts"]), 1)

    def test_uncertainty_and_causal_and_boundary_and_openq(self):
        u = uncertainty_interval([10, 12, 11, 13])
        self.assertLess(u["lo"], u["mean"]); self.assertGreater(u["hi"], u["mean"])
        c = causal_effect([("a", "b", 0.5), ("b", "c", 0.4), ("a", "c", 0.1)],
                          "a", "c")
        self.assertAlmostEqual(c["total_effect"], 0.3)  # 0.5*0.4 + 0.1
        b = check_boundary({"scope": "prod", "tags": [], "cost": 1},
                           {"allowed_scopes": ["dev"], "forbidden": [], "max_cost": 5})
        self.assertFalse(b["allowed"])
        q = rank_open_questions([{"q": "low", "blocking": 0.1, "uncertainty": 0.1, "cost": 5},
                                 {"q": "high", "blocking": 1, "uncertainty": 1, "cost": 1}])
        self.assertEqual(q[0]["q"], "high")

class TestCalibrationDepsObservability(unittest.TestCase):
    def test_calibration_perfect_vs_base(self):
        r = calibration([0.99, 0.01, 0.99, 0.01], [1, 0, 1, 0])
        self.assertLess(r["brier"], 0.001)
        self.assertGreater(r["brier_skill_vs_base"], 0.99)
        self.assertEqual(r["denominator"], 4)

    def test_recalibrate_fixes_overconfidence(self):
        # train: predicted 0.9 but only half happen
        train_p = [0.9] * 100
        train_y = [1] * 50 + [0] * 50
        fixed = recalibrate(train_p, train_y, [0.9])
        self.assertAlmostEqual(fixed[0], 0.5, delta=0.05)

    def test_dependency_impact_transitive(self):
        deps = {"app": ["lib"], "lib": ["core"], "ui": ["lib"], "core": []}
        r = dependency_impact(deps, "core", {"app": 3, "lib": 2, "ui": 1})
        self.assertEqual(r["blast_radius"], 3)
        self.assertEqual(r["direct_dependents"], ["lib"])
        self.assertEqual(r["weighted_impact"], 6.0)
        cp = critical_path(deps, {"app": 2, "lib": 2, "core": 4, "ui": 1})
        self.assertEqual(cp["path"], ["core", "lib", "app"])
        self.assertEqual(cp["total_duration"], 8.0)

    def test_observability(self):
        o = Observability()
        for ms in (10, 20, 30, 100):
            o.record("search", ms, ok=ms < 100)
        s = o.summary()
        self.assertEqual(s["denominator"], 4)
        self.assertEqual(s["operations"]["search"]["error_rate"], 0.25)
        self.assertEqual(s["counters"]["search"], 4)

if __name__ == "__main__":
    unittest.main()


class TestFailClosed(unittest.TestCase):
    """Regression: NaN/direction/weights/boundary/inherit/bins/
    generator/tfidf-empty/tokenize/facets/embedder/cosine."""

    def test_health_fail_closed(self):
        import math
        for check in ({"name": "x", "value": 1, "warn": 2, "fail": 3,
                       "weight": math.nan},
                      {"name": "x", "value": 0, "warn": 2, "fail": 3,
                       "direction": "sideways"},
                      {"name": "x", "value": True, "warn": 2, "fail": 3},
                      {"name": "x", "value": 1, "warn": 3, "fail": 2}):
            out = health([check])
            self.assertEqual(out["status"], "down", check)
            self.assertTrue(0.0 <= out["score"] <= 100.0)

    def test_boundary_and_inherit_fail_closed(self):
        import math
        self.assertFalse(check_boundary(
            {"scope": "x", "cost": 999},
            {"allowed_scopes": ["x"], "max_cost": math.nan})["allowed"])
        self.assertFalse(check_boundary(
            {"scope": "x", "cost": 0},
            {"allowed_scopes": "xyz", "max_cost": 1})["allowed"])
        self.assertFalse(check_boundary(
            {"scope": "x", "cost": -5},
            {"allowed_scopes": ["x"], "max_cost": 1})["allowed"])
        r = inherit_constraints({"max_cost": 10}, {"max_cost": math.nan})
        self.assertEqual(r["constraints"]["max_cost"], 10)
        self.assertTrue(r["conflicts"])

    def test_bins_generators_facets(self):
        with self.assertRaises(ValueError):
            calibration([0.5], [1], bins=10 ** 9)
        self.assertEqual(calibration((p for p in [0.5]), [1])["denominator"], 1)
        self.assertEqual(
            sufficiency((e for e in [{"facets": ["a"], "quality": 1}]),
                        ["a"])["score"], 1.0)
        out = sufficiency([{"facets": "abc", "quality": 1}], ["a"])
        self.assertFalse(out["sufficient"])  # bare string is not a facet list
        out = sufficiency([{"facets": ["a"], "quality": 1}], ["a", "a"])
        self.assertEqual(out["denominator"], 1)  # duplicates count once
        merged = merge_simulations((r for r in [{"samples": (x for x in [1, 2])}]))
        self.assertEqual((merged["denominator"], merged["mean"]), (2, 1.5))

    def test_tokenize_embedder_cosine_tfidf_empty(self):
        from intelligence import tokenize
        self.assertEqual(tokenize("café 東京"), ["café", "東京"])
        with self.assertRaises(ValueError):
            tokenize(None)
        with self.assertRaises(ValueError):
            HashingEmbedder(128.5)
        self.assertEqual(HashingEmbedder.cosine([2.0], [2.0]), 1.0)
        self.assertEqual(HashingEmbedder.cosine([0.0, 0.0], [1.0, 1.0]), 0.0)
        with self.assertRaises(ValueError):
            HashingEmbedder.cosine([1.0, 0.0], [1.0])
        with self.assertRaises(ValueError):
            HashingEmbedder.cosine([float("nan")], [1.0])
        idx = TfidfIndex(); idx.add("a", "hello world")
        self.assertEqual(idx.search("!!!", k=3), [])
        with self.assertRaises(ValueError):
            idx.search("hello", k=1.5)
        with self.assertRaises(ValueError):
            idx.add(123, None)

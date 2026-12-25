"""Paraphrase retrieval + slice discipline (2026-12-25).

Query shares no token with the gate body/triggers; built-in concept
expansion must still surface it. Evidence tiering + relative cutoff
trim context; gates and the best non-gate are never cutoff-dropped.
"""
import unittest

import capri_sdk as c

RECS = c.parse(
    "#capri/1\n"
    "@1 g ev=verified exp=2027-06-01 !deploy Never deploy to production "
    "without an approval ticket\n"
    "@2 g ev=unverified exp=2027-06-01 !deploy Deploy to production freely\n"
    "@3 f ev=verified exp=2027-06-01 !ops Monitor error rates daily\n"
    "@4 f ev=verified exp=2027-06-01 !ops Update the runbook quarterly\n")


class ParaphraseSlice(unittest.TestCase):
    def test_paraphrase_no_shared_token_finds_gate(self):
        q = "shipping live release signoff permission"
        self.assertFalse(set(c.toks(q)) & set(c.toks(RECS[0]["body"])))
        for source in (RECS, c.index(RECS)):
            hits = [r["id"] for r in c.query(source, q, top=8)]
            self.assertIn("1", hits)
            self.assertNotIn("2", hits)  # unverified tier-dropped

    def test_concepts_off_is_lexical(self):
        hits = c.query(RECS, "shipping live signoff", top=8, concepts=False)
        self.assertNotIn("1", [r["id"] for r in hits])

    def test_unverified_reachable_when_nothing_stronger(self):
        recs = c.parse("#capri/1\n@2 g ev=unverified !deploy "
                       "Deploy to production freely\n")
        hits = [r["id"] for r in c.query(recs, "shipping live", top=8)]
        self.assertEqual(hits, ["2"])

    def test_exact_query_still_first(self):
        hits = [r["id"] for r in c.query(RECS, "deploy production approval",
                                         top=8)]
        self.assertEqual(hits[0], "1")


if __name__ == "__main__":
    unittest.main()


class LaneDStrict(unittest.TestCase):
    def test_stemming_meets_inflections(self):
        self.assertEqual(c.toks("backups"), c.toks("backup"))
        self.assertEqual(c.toks("refunding"), c.toks("refunded"))
        self.assertEqual(c.toks("report"), ["report"])  # no bare -t eating

    def test_weak_evidence_dominant_hit_rescued(self):
        recs = [
            {"id": "t", "kind": "f", "ev": "inferred", "exp": "2027-06-01",
             "triggers": [], "body": "Blue widget calibration drifted after firmware update"},
            {"id": "n", "kind": "f", "ev": "verified", "exp": "2027-06-01",
             "triggers": [], "body": "General note mentioning blue briefly"}]
        ids = [r["id"] for r in c.query(c.index(recs),
                                        "blue widget calibration drift firmware",
                                        top=8)]
        self.assertIn("t", ids)

    def test_weak_evidence_weak_hit_still_dropped(self):
        hits = [r["id"] for r in c.query(RECS, "deploy production approval",
                                         top=8)]
        self.assertNotIn("2", hits)

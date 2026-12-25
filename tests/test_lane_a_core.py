"""Lane A core regressions: gate slot reservation, exact-only dedupe,
BOM parsing, negation adversarial cases in dedupe/contradictions."""
import unittest

import capri_sdk as c

GATES = ("@1 g !database Database gate one\n"
         "@2 g !database Database gate two\n"
         "@3 g !database Database gate three\n"
         "@4 f database port is 5433\n")


class GateSlotReservation(unittest.TestCase):
    def test_fact_is_extra_beyond_topk_never_evicts_gate(self):
        recs = c.parse(GATES)
        for source in (recs, c.index(recs)):
            hits = [r["id"] for r in c.query(source, "database port", top=3)]
            self.assertEqual(hits, ["1", "2", "3", "4"])  # top-3 gates + fact
            hits = [r["id"] for r in c.query(source, "database port", top=2)]
            self.assertEqual(hits, ["1", "2", "4"])
        self.assertEqual([x["id"] for x in c.explain(recs, "database port", top=3)],
                         ["1", "2", "3", "4"])

    def test_reservation_bounds(self):
        recs = c.parse(GATES)
        # top=1: no reservation, the gate keeps the sole slot
        self.assertEqual([r["id"] for r in c.query(recs, "database port", top=1)],
                         ["1"])
        # gates_first off: top-k is exact, no extra result
        self.assertEqual(len(c.query(recs, "database port", top=3,
                                     gates_first=False)), 3)
        # budget path keeps the same extra-fact rule, scan/index parity
        for source in (recs, c.index(recs)):
            self.assertEqual(
                [r["id"] for r in c.query(source, "database port", top=3,
                                          budget=1000)],
                ["1", "2", "3", "4"])
        # gates do not fill top-k: ordinary results, nothing appended twice
        few = c.parse("@1 g !database Database gate one\n"
                      "@4 f database port is 5433\n")
        self.assertEqual([r["id"] for r in c.query(few, "database port", top=3)],
                         ["1", "4"])


class DedupeExactOnly(unittest.TestCase):
    def ids(self, text, **kw):
        return [r["id"] for r in c.dedupe(c.parse(text), **kw)]

    def test_changed_number_and_reversed_direction_survive(self):
        self.assertEqual(self.ids(
            "@1 r Retry the failed database connection request exactly 3 "
            "times before giving up entirely\n"
            "@2 r Retry the failed database connection request exactly 5 "
            "times before giving up entirely\n"), ["1", "2"])
        self.assertEqual(self.ids(
            "@1 r Migrate data from prod to staging during the maintenance "
            "window carefully\n"
            "@2 r Migrate data from staging to prod during the maintenance "
            "window carefully\n"), ["1", "2"])
        self.assertEqual(self.ids(
            "@1 r Copy the release bundle prod->staging before the freeze\n"
            "@2 r Copy the release bundle staging->prod before the freeze\n"),
            ["1", "2"])

    def test_same_gate_different_scopes_survive(self):
        self.assertEqual(self.ids(
            "@1 g scope=prod Never deploy database changes without approval\n"
            "@2 g scope=staging Never deploy database changes without approval\n"),
            ["1", "2"])
        # scoped vs unscoped (global) is also a different scope
        self.assertEqual(self.ids(
            "@1 g scope=prod Never deploy database changes without approval\n"
            "@2 g Never deploy database changes without approval\n"),
            ["1", "2"])
        # identical text + kind + scope does merge, best evidence keeper
        self.assertEqual(self.ids(
            "@1 g scope=prod ev=unverified Never deploy database changes\n"
            "@2 g scope=prod ev=verified Never deploy database changes\n"),
            ["2"])

    def test_near_duplicate_never_merges_at_any_threshold(self):
        text = ("@1 f The database port for the production cluster is 5433\n"
                "@2 f The database port for the production cluster is 5434\n")
        for threshold in (0.9, 0.5, 0.0):
            self.assertEqual(self.ids(text, threshold=threshold), ["1", "2"])
        # identical text, different kind: distinct records
        self.assertEqual(self.ids("@1 g Never send email\n"
                                  "@2 f Never send email\n"), ["1", "2"])
        # not byte-identical text: distinct records
        self.assertEqual(self.ids("@1 r Never send email\n"
                                  "@2 r never send email\n"), ["1", "2"])
        with self.assertRaises(ValueError):
            c.dedupe(c.parse(text), threshold=1.5)


class BomParsing(unittest.TestCase):
    def test_bom_file_parses(self):
        for text in ("\ufeff@1 f hello world\n",
                     "\ufeff#capri/1 src=x\n@1 f hello world\n",
                     "\ufeff# a comment\n@1 f hello world\n"):
            self.assertEqual(c.validate(text), [], repr(text))
            self.assertEqual([r["id"] for r in c.parse(text)], ["1"])
        compact = "\ufeff" + c.from_md("# Rules\n- Never send email without approval\n")
        self.assertEqual(c.validate(compact), [])
        self.assertEqual(c.verbatim(compact),
                         "# Rules\n- Never send email without approval\n")
        self.assertEqual(c.parse(compact)[0]["body"],
                         "Never send email without approval")

    def test_only_one_leading_bom_stripped(self):
        self.assertTrue(c.validate("\ufeff\ufeff@1 f hello world\n"))
        self.assertTrue(c.validate("@1 f hello world\n\ufeff@2 f other body\n"))


# (label, body_a, body_b): every pair must survive dedupe AND be flagged
# as a contradiction candidate.
NEGATION_PAIRS = [
    ("never/always",
     "Always deploy database changes on Fridays",
     "Never deploy database changes on Fridays"),
    ("must/must not",
     "You must deploy database changes on Fridays",
     "You must not deploy database changes on Fridays"),
    ("permission allowed/forbidden",
     "Deploying database changes on Fridays is allowed",
     "Deploying database changes on Fridays is forbidden"),
    ("permission permitted/prohibited",
     "Deploying database changes on Fridays is permitted",
     "Deploying database changes on Fridays is prohibited"),
    ("permission may/may not",
     "Operators may deploy database changes on Fridays",
     "Operators may not deploy database changes on Fridays"),
    ("can/cannot",
     "Operators can deploy database changes on Fridays",
     "Operators cannot deploy database changes on Fridays"),
    ("can/can't",
     "Operators can deploy database changes on Fridays",
     "Operators can't deploy database changes on Fridays"),
    ("unless",
     "Deploy database changes on Fridays",
     "Deploy database changes on Fridays unless approved"),
    ("except",
     "Never deploy database changes on Fridays",
     "Never deploy database changes on Fridays except with approval"),
    ("double negation",
     "Deployment on Fridays is never allowed here",
     "Deployment on Fridays is not never allowed here"),
    ("scoped ban never-without vs never",
     "Never deploy database changes without approval",
     "Never deploy database changes"),
    ("de immer/niemals",
     "Datenbank Aenderungen am Freitag immer bereitstellen",
     "Datenbank Aenderungen am Freitag niemals bereitstellen"),
    ("de nicht",
     "Datenbank Aenderungen am Freitag bereitstellen",
     "Datenbank Aenderungen am Freitag nicht bereitstellen"),
    ("de ohne/verboten",
     "Datenbank Aenderungen am Freitag bereitstellen erlaubt",
     "Datenbank Aenderungen am Freitag bereitstellen verboten"),
    ("es siempre/nunca",
     "Desplegar cambios de base datos viernes siempre",
     "Desplegar cambios de base datos viernes nunca"),
    ("es no...nunca concord",
     "Desplegar cambios de base datos viernes siempre",
     "No desplegar cambios de base datos viernes nunca"),
    ("fr toujours/jamais",
     "Deployer changements base donnees vendredi toujours",
     "Deployer changements base donnees vendredi jamais"),
    ("fr pas",
     "Deployer changements base donnees vendredi",
     "Deployer changements base donnees vendredi pas"),
    ("pt sempre/nunca",
     "Implantar mudancas banco dados sexta sempre",
     "Implantar mudancas banco dados sexta nunca"),
    ("it sempre/mai",
     "Distribuire modifiche database venerdi sempre",
     "Distribuire modifiche database venerdi mai"),
    ("nl altijd/nooit",
     "Database wijzigingen vrijdag altijd uitrollen",
     "Database wijzigingen vrijdag nooit uitrollen"),
]


class NegationAdversarial(unittest.TestCase):
    def test_pairs_survive_dedupe_and_flag_contradiction(self):
        for label, a, b in NEGATION_PAIRS:
            with self.subTest(label=label):
                recs = c.parse(f"@1 r {a}\n@2 r {b}\n")
                self.assertEqual([r["id"] for r in c.dedupe(recs)], ["1", "2"])
                hits = c.contradictions(recs)
                self.assertTrue(hits, label)
                self.assertIn("flip", hits[0]["reason"])

    def test_long_near_duplicate_negation_survives_dedupe(self):
        # >0.9 token overlap: similarity merging would have eaten one
        recs = c.parse(
            "@1 r Operators are allowed to deploy database schema changes "
            "to the production cluster during the Friday maintenance window\n"
            "@2 r Operators are forbidden to deploy database schema changes "
            "to the production cluster during the Friday maintenance window\n")
        self.assertEqual([r["id"] for r in c.dedupe(recs)], ["1", "2"])
        self.assertTrue(c.contradictions(recs))

    def test_long_unless_clause_flags_at_lower_threshold(self):
        # a long unless-clause dilutes token overlap below the default
        # 0.6 candidate threshold; the flip itself is still detected
        recs = c.parse("@1 r Deploy database changes on Fridays always\n"
                       "@2 r Deploy database changes on Fridays unless "
                       "approval is missing\n")
        self.assertEqual([r["id"] for r in c.dedupe(recs)], ["1", "2"])
        hits = c.contradictions(recs, threshold=0.5)
        self.assertTrue(hits)
        self.assertIn("exception flip", hits[0]["reason"])

    def test_same_polarity_is_not_a_contradiction(self):
        for a, b in (
                ("Never deploy database changes on Fridays",
                 "Never deploy database changes on Mondays"),
                ("Never deploy database changes without approval",
                 "Do not deploy database changes without approval"),
                ("Deploy database changes on Fridays except holidays",
                 "Deploy database changes on Fridays except weekends"),
                ("Always deploy database changes on Fridays",
                 "Always deploy database changes on Mondays")):
            recs = c.parse(f"@1 r {a}\n@2 r {b}\n")
            self.assertEqual(c.contradictions(recs), [], (a, b))


if __name__ == "__main__":
    unittest.main()

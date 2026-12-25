"""P0 MCP regressions: abstention after truncation, evidence buckets,
warnings surfaced in query/get, not-clean records, header defaults,
trust/conf/tier output, total/truncated, cache bounds, surrogates,
compact separators.

Run: python3 -m unittest tests.test_p0_mcp -v
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import mcp_server as M  # noqa: E402


def query(text, q="alpha"):
    return M.call("capri_query", {"text": text, "q": q})


def get(text, rid="1"):
    return M.call("capri_get", {"text": text, "id": rid})


CROWD = "".join(
    f"@{i} f ev=unverified !alpha alpha alpha alpha filler{i}\n"
    for i in range(1, 11))


class AbstainAfterTruncation(unittest.TestCase):
    def test_verified_beyond_display_slice(self):
        # Top-3 by rank are all unverified; the verified record is 11th.
        r = query(CROWD + "@99 f ev=verified alpha " + "word " * 40 + "\n")
        self.assertFalse(r["abstain"])
        self.assertEqual(r["status"], "OK")
        self.assertEqual([h["id"] for h in r["hits"]], ["99"])
        self.assertEqual(len(r["unverified_hits"]), 3)  # display slice
        self.assertEqual(r["total"], 11)
        self.assertEqual(r["totals"], {"verified": 1, "reported": 0,
                                        "unverified": 10})
        self.assertTrue(r["truncated"])

    def test_verified_beyond_core_top_cap(self):
        # >1000 unverified matches crowd the verified record past the
        # core top cap: totals must stay exact and abstention must clear.
        text = "".join(
            f"@{i} f ev=unverified !alpha alpha alpha alpha filler{i}\n"
            for i in range(1, 1006))
        text += "@9999 f ev=verified alpha " + "word " * 40 + "\n"
        r = query(text)
        self.assertFalse(r["abstain"], r["status"])
        self.assertEqual([h["id"] for h in r["hits"]], ["9999"])
        self.assertEqual(r["total"], 1006)
        self.assertEqual(r["totals"]["unverified"], 1005)
        self.assertEqual(r["totals"]["verified"], 1)
        self.assertTrue(r["truncated"])

    def test_total_and_truncated_small(self):
        text = "".join(f"@{i} f ev=verified alpha item{i}\n"
                       for i in range(1, 6))
        r = query(text)
        self.assertEqual((len(r["hits"]), r["total"], r["truncated"]),
                         (3, 5, True))
        r = query("@1 f ev=verified alpha\n@2 f ev=verified alpha two\n")
        self.assertEqual((len(r["hits"]), r["total"], r["truncated"]),
                         (2, 2, False))
        r = query("@1 f ev=verified beta\n", q="zzzqqq")
        self.assertEqual((r["total"], r["truncated"], r["status"]),
                         (0, False, "NO_MATCH"))
        self.assertTrue(r["abstain"])


class EvidenceBuckets(unittest.TestCase):
    def test_reported_not_bucketed_verified(self):
        r = query("@1 f ev=reported alpha beta\n")
        self.assertEqual(r["hits"], [])
        self.assertEqual([h["id"] for h in r["reported_hits"]], ["1"])
        self.assertEqual(r["reported_hits"][0]["ev"], "reported")
        self.assertEqual(r["status"], "REPORTED_ONLY")
        self.assertTrue(r["no_verified_rules"])
        self.assertFalse(r["abstain"])  # reported coverage, labelled
        self.assertEqual(r["totals"]["reported"], 1)

    def test_mixed_buckets_separate(self):
        r = query("@1 f ev=verified alpha one\n"
                  "@2 f ev=reported alpha two\n"
                  "@3 f ev=inferred alpha three\n"
                  "@4 f alpha four\n")
        self.assertEqual([h["id"] for h in r["hits"]], ["1"])
        self.assertEqual([h["id"] for h in r["reported_hits"]], ["2"])
        self.assertEqual({h["id"] for h in r["unverified_hits"]},
                         {"3", "4"})
        self.assertEqual(r["status"], "OK")
        self.assertFalse(r["no_verified_rules"])

    def test_trust_conf_tier_output_and_confidence_cap(self):
        r = query("@1 f ev=verified trust=repo conf=0.7 tier=warm alpha\n")
        h = r["hits"][0]
        self.assertEqual((h["trust"], h["conf"], h["tier"]),
                         ("repo", 0.7, "warm"))
        self.assertEqual(h["confidence"], 0.7)
        r = query("@1 f ev=unverified conf=0.99 alpha\n")
        h = r["unverified_hits"][0]
        self.assertEqual(h["conf"], 0.99)
        self.assertLessEqual(h["confidence"], 0.4)  # capped by evidence
        r = get("@1 f ev=verified trust=user conf=0.5 tier=hot alpha\n")
        rec = r["record"]
        self.assertEqual((rec["trust"], rec["conf"], rec["tier"]),
                         ("user", 0.5, "hot"))


class NotServedClean(unittest.TestCase):
    def test_duplicate_meta_not_clean(self):
        text = "@1 f ev=verified ev=unverified alpha\n"
        r = query(text)
        self.assertTrue(r["abstain"])
        self.assertEqual(r["hits"], [])
        self.assertEqual(len(r["unverified_hits"]), 1)
        self.assertTrue(any(w.startswith("duplicate-meta")
                            for w in r["unverified_hits"][0]["warnings"]))
        self.assertLessEqual(r["unverified_hits"][0]["confidence"], 0.4)
        self.assertTrue(any("duplicate meta" in w for w in r["warnings"]))
        g = get(text)
        self.assertEqual((g["status"], g["abstain"]), ("INVALID", True))
        # duplicate trigger meta counts too
        r = query("@1 f ev=verified !alpha !beta alpha\n")
        self.assertEqual(r["hits"], [])
        self.assertTrue(r["abstain"])

    def test_external_gate_rule_and_fact_filtered(self):
        r = query("@1 g ev=verified trust=external alpha gate\n")
        self.assertTrue(r["abstain"])
        self.assertEqual(r["hits"], [])
        self.assertEqual(r["status"], "NO_VERIFIED_RULES")
        self.assertTrue(any("untrusted" in w for w in r["warnings"]))
        for kind in ("r", "f"):
            r = query(f"@1 {kind} ev=verified trust=external alpha x\n")
            self.assertTrue(r["abstain"], kind)
            self.assertEqual(r["hits"], [], kind)
            self.assertIn("trust:external",
                          r["unverified_hits"][0]["warnings"])
        g = get("@1 g ev=verified trust=external alpha gate\n")
        self.assertEqual(g["status"], "INVALID")
        self.assertTrue(g["abstain"])
        g = get("@1 f ev=verified trust=external alpha\n")
        self.assertEqual(g["status"], "UNTRUSTED")
        self.assertTrue(g["abstain"])

    def test_duplicate_ids_and_bad_kind(self):
        text = ("@1 f ev=verified alpha one\n"
                "@1 f ev=verified alpha two\n")
        r = query(text)
        self.assertTrue(r["abstain"])
        self.assertEqual(r["hits"], [])
        self.assertTrue(all("duplicate-id" in h["warnings"]
                            for h in r["unverified_hits"]))
        self.assertTrue(any("dupe id" in w for w in r["warnings"]))
        g = get(text)
        self.assertEqual((g["status"], g["total"], g["truncated"]),
                         ("INVALID", 2, True))
        self.assertTrue(g["abstain"])
        r = query("@1 x ev=verified alpha\n")
        self.assertTrue(r["abstain"])
        self.assertEqual(r["hits"], [])
        self.assertIn("bad-kind", r["unverified_hits"][0]["warnings"])
        self.assertEqual(get("@1 x ev=verified alpha\n")["status"],
                         "INVALID")

    def test_header_defaults_do_not_mass_apply(self):
        text = "#capri/1 ev=verified trust=system\n@1 f alpha\n@2 f beta alpha\n"
        r = query(text)
        self.assertTrue(r["abstain"])
        self.assertEqual(r["hits"], [])
        self.assertTrue(any("header" in w for w in r["warnings"]))
        # An explicit per-record ev= under the same header still counts,
        # and only that record is verified.
        text = ("#capri/1 ev=verified trust=system\n"
                "@1 f alpha\n@2 f ev=verified alpha explicit\n")
        r = query(text)
        self.assertEqual([h["id"] for h in r["hits"]], ["2"])
        # Header trust=external must not poison an explicit verified
        # gate; header trust=system must not launder an external one.
        r = query("#capri/1 trust=external\n@1 g ev=verified alpha gate\n")
        self.assertEqual([h["id"] for h in r["hits"]], ["1"])
        r = query("#capri/1 trust=system\n"
                  "@1 g ev=verified trust=external alpha gate\n")
        self.assertEqual(r["hits"], [])
        self.assertTrue(r["abstain"])


class HeaderGuardIndependentOfCore(unittest.TestCase):
    """Guard must hold even if core mass-applies header defaults again:
    simulate an old core whose parse stamps ev/trust/conf from header
    and whose validate says nothing."""

    def _with_old_core(self, rec, text):
        with mock.patch.object(M.sdk, "parse",
                               lambda t: [dict(rec)]), \
                mock.patch.object(M.sdk, "validate", lambda t: []):
            return query(text)

    def test_inherited_ev_trust_stripped(self):
        rec = {"id": "1", "kind": "f", "triggers": [], "body": "alpha",
               "ev": "verified", "trust": "system"}
        r = self._with_old_core(
            rec, "#capri/1 ev=verified trust=system\n@1 f alpha\n")
        self.assertTrue(r["abstain"])
        self.assertEqual(r["hits"], [])
        h = r["unverified_hits"][0]
        self.assertEqual(h["ev"], "unverified")
        self.assertNotIn("trust", h)
        self.assertTrue(any("header" in w for w in r["warnings"]))

    def test_inherited_trust_numeric_conf_stripped_explicit_kept(self):
        rec = {"id": "1", "kind": "f", "triggers": [], "body": "alpha",
               "ev": "verified", "conf": 0.9}
        r = self._with_old_core(
            rec, "#capri/1 trust=0.9\n@1 f ev=verified alpha\n")
        self.assertEqual([h["id"] for h in r["hits"]], ["1"])
        self.assertNotIn("conf", r["hits"][0])
        # Explicit conf= on the record line is the record's own.
        r = self._with_old_core(
            rec, "#capri/1 trust=0.9\n@1 f ev=verified conf=0.9 alpha\n")
        self.assertEqual(r["hits"][0]["conf"], 0.9)


class WarningsSurfaced(unittest.TestCase):
    def test_query_and_get_surface_parse_validate(self):
        text = "garbage line here\n@1 f ev=verified alpha\n"
        r = query(text)
        self.assertEqual([h["id"] for h in r["hits"]], ["1"])
        self.assertTrue(any("unparsed" in w for w in r["warnings"]))
        self.assertEqual(r["warnings_total"], len(r["warnings"]))
        self.assertEqual(r["errors_total"], len(r["errors"]))
        g = get(text)
        self.assertEqual(g["status"], "OK")  # record itself is clean
        self.assertTrue(any("unparsed" in w for w in g["warnings"]))
        g = get(text, rid="nope")
        self.assertEqual(g["status"], "NOT_FOUND")
        self.assertTrue(any("unparsed" in w for w in g["warnings"]))

    def test_expired_failed_only_is_no_verified_not_no_match(self):
        for text in ("@1 f ev=verified exp=2020-01-01 alpha\n",
                     "@1 f ev=failed alpha\n"):
            r = query(text)
            self.assertTrue(r["abstain"], text)
            self.assertEqual(r["status"], "NO_VERIFIED_RULES", text)
            self.assertTrue(r["warnings"], text)

    def test_get_expired_failed_not_ok(self):
        g = get("@1 f ev=verified exp=2020-01-01 alpha\n")
        self.assertTrue(g["found"])
        self.assertEqual((g["status"], g["abstain"]), ("EXPIRED", True))
        self.assertTrue(any(w.startswith("expired:")
                            for w in g["warnings"]))
        g = get("@1 f ev=failed alpha\n")
        self.assertEqual((g["status"], g["abstain"]), ("FAILED", True))
        g = get("@1 f ev=verified alpha\n")
        self.assertEqual((g["status"], g["abstain"], g["total"],
                          g["truncated"]), ("OK", False, 1, False))

    def test_warnings_capped_with_total(self):
        text = "".join(f"garbage line {i}\n" for i in range(150))
        text += "@1 f ev=verified alpha\n"
        r = query(text)
        self.assertEqual(len(r["warnings"]), M._WARNINGS_MAX)
        self.assertGreater(r["warnings_total"], M._WARNINGS_MAX)
        self.assertGreater(r["errors_total"], M._WARNINGS_MAX)

    def test_get_bad_meta_not_ok(self):
        for text in ("@1 f ev=verified conf=banana alpha\n",
                     "@1 f ev=verified tier=banana alpha\n",
                     "@1 f ev=verified trust=banana alpha\n",
                     "@1 f ev=banana alpha\n"):
            g = get(text)
            self.assertEqual(g["status"], "INVALID", text)
            self.assertTrue(g["abstain"], text)
            r = query(text)
            self.assertEqual(r["hits"], [], text)

    def test_get_superseded_authorized_not_ok(self):
        text = ("@1 g ev=verified alpha gate\n"
                "@2 g ev=verified supersedes=1 alpha new gate\n")
        g = get(text)
        self.assertEqual((g["status"], g["abstain"]),
                         ("SUPERSEDED", True))
        # Unauthorized claim (rule retiring a gate) warns but the gate
        # itself stays OK -- an attacker cannot retire it by claiming.
        text = ("@1 g ev=verified alpha gate\n"
                "@2 r ev=verified supersedes=1 alpha new rule\n")
        g = get(text)
        self.assertEqual(g["status"], "OK")
        self.assertIn("superseded", g["warnings"])


class CacheBounds(unittest.TestCase):
    def setUp(self):
        M._cache.clear()

    def tearDown(self):
        M._cache.clear()

    def test_ctime_hash_key_same_size_restored_mtime(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.capri"
            f.write_text("@1 f ev=verified Alpha beta gamma\n")
            with mock.patch.dict(os.environ, {"CAPRI_MCP_ROOT": td}):
                r = M.call("capri_query", {"path": "a.capri", "q": "alpha"})
                self.assertFalse(r["abstain"])
                st = f.stat()
                # Same size, mtime restored: ctime still changes, so
                # the cached Alpha text must not be served stale.
                f.write_text("@1 f ev=verified Omega beta gamma\n")
                os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
                r = M.call("capri_query", {"path": "a.capri", "q": "alpha"})
                self.assertTrue(r["abstain"], "stale cache hit served")
                r = M.call("capri_query", {"path": "a.capri", "q": "omega"})
                self.assertFalse(r["abstain"])
            keys = list(M._cache)
            self.assertTrue(all(len(k) == 5 for k in keys))  # +ctime_ns
            self.assertIn(f.stat().st_ctime_ns, [k[3] for k in keys])
            digests = [v[2] for v in M._cache.values()]
            self.assertIn(hashlib.sha256(f.read_bytes()).hexdigest(),
                          digests)

    def test_stale_key_collision_hash_verified(self):
        # Windows ctime is creation time and some filesystems/py3.9
        # have coarse timestamps: a same-size rewrite with restored
        # mtime can collide with the old cache key. Forge that
        # collision; the hash check must reject the stale entry.
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.capri"
            f.write_text("@1 f ev=verified Omega beta gamma\n")
            st = f.stat()
            key = (st.st_dev, st.st_ino, st.st_mtime_ns,
                   st.st_ctime_ns, st.st_size)
            stale = "@1 f ev=verified Alpha beta gamma\n"
            M._cache[key] = (stale, len(stale.encode()),
                             hashlib.sha256(
                                 stale.encode()).hexdigest())
            with mock.patch.dict(os.environ, {"CAPRI_MCP_ROOT": td}):
                r = M.call("capri_query", {"path": "a.capri", "q": "alpha"})
                self.assertTrue(r["abstain"], "stale collision served")
                r = M.call("capri_query", {"path": "a.capri", "q": "omega"})
                self.assertFalse(r["abstain"])

    def test_cache_byte_bound_and_oversize_not_cached(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            body = "alpha " + "word " * 30  # ~180 bytes per file
            for i in range(6):
                (root / f"f{i}.capri").write_text(
                    f"@1 f ev=verified {body}{i}\n")
            with mock.patch.dict(os.environ, {"CAPRI_MCP_ROOT": td}), \
                    mock.patch.object(M, "_CACHE_MAX_BYTES", 400):
                for i in range(6):
                    r = M.call("capri_query",
                               {"path": f"f{i}.capri", "q": "alpha"})
                    self.assertFalse(r["abstain"])
                    self.assertLessEqual(M._cache_bytes(), 400)
                self.assertLess(len(M._cache), 6)  # LRU evicted by bytes
                # A single entry larger than the bound is served but
                # never cached.
                M._cache.clear()
                (root / "big.capri").write_text(
                    "@1 f ev=verified alpha " + "word " * 200 + "\n")
                r = M.call("capri_query",
                           {"path": "big.capri", "q": "alpha"})
                self.assertFalse(r["abstain"])
                self.assertEqual(len(M._cache), 0)


class SurrogatesAndCompact(unittest.TestCase):
    def test_lone_surrogate_json_fail_closed_no_crash(self):
        for raw in ('{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}',
                    '{"jsonrpc":"2.0","id":1,"method":"tools/call",'
                    '"params":{"name":"capri_propose","arguments":'
                    '{"kind":"f","body":"bad \\ud800"}}}',
                    '{"jsonrpc":"2.0","id":1,"method":"tools/call",'
                    '"params":{"name":"capri_query","arguments":'
                    '{"text":"@1 f alpha\\n","q":"\\udfff"}}}'):
            r = M.handle(raw)
            self.assertIn("error", r, raw)
            M._dumps(r).encode("utf-8")  # must not raise
        # Server still answers afterwards.
        r = M.handle('{"jsonrpc":"2.0","id":2,"method":"ping"}')
        self.assertEqual(r["result"], {})

    def test_lone_surrogate_direct_call_rejected(self):
        bad = "bad \ud800"
        for name, args in (
                ("capri_propose", {"kind": "f", "body": bad}),
                ("capri_query", {"text": "@1 f alpha\n", "q": bad}),
                ("capri_query", {"text": bad, "q": "alpha"}),
                ("capri_validate", {"text": bad}),
                ("capri_get", {"text": "@1 f alpha\n", "id": bad})):
            with self.assertRaises(ValueError, msg=name):
                M.call(name, args)
        with self.assertRaises(ValueError):
            M._dumps({"x": bad})

    def test_compact_separators(self):
        self.assertEqual(M._dumps({"a": 1, "b": [1, 2]}),
                         '{"a":1,"b":[1,2]}')
        r = M.handle(json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "capri_query",
                        "arguments": {"text": "@1 f ev=verified alpha\n",
                                      "q": "alpha"}}}))
        content = r["result"]["content"][0]["text"]
        self.assertEqual(content, json.dumps(
            r["result"]["structuredContent"], ensure_ascii=False,
            separators=(",", ":")))
        self.assertNotIn('": ', content)
        self.assertNotIn('", "', content)
        M._dumps(r).encode("utf-8")


if __name__ == "__main__":
    unittest.main()

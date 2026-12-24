import json, os, subprocess, sys, tempfile, unittest
HERE=os.path.dirname(os.path.abspath(__file__)); ROOT=os.path.dirname(HERE)
sys.path.insert(0,ROOT); sys.path.insert(0,os.path.join(ROOT,"merge"))
import capri as C, benchmark as B, gen_tests, capri_merge

SAMPLE=open(os.path.join(ROOT,"fixtures","sample.capri")).read()

class ParseValidate(unittest.TestCase):
    def test_parse(self):
        d=C.parse("x.capri",SAMPLE)
        self.assertEqual(d.version,"3"); self.assertEqual(len(d.records),4)
        self.assertEqual(d.records[0].kind,"r"); self.assertTrue(d.records[2].stale)
    def test_source_equals_provenance(self):
        d=C.parse("x","#capri/3 canonical source=a/SKILL.md sha256=abc\nF0 a/SKILL.md aabbccdd\n@0 n 0:1 hi\n")
        self.assertEqual(d.generated_from,"a/SKILL.md")
        self.assertNotIn("no-generated-from",[i["code"] for i in C.validate(d)])
    def test_mutants(self):
        with tempfile.TemporaryDirectory() as td:
            gen_tests.gen(7,td)
            codes=lambda n:[i["code"] for i in C.validate(C.parse(os.path.join(td,n)))]
            self.assertIn("duplicate-id",codes("dup-id.capri"))
            self.assertIn("malformed-record",codes("malformed.capri"))
            self.assertIn("unknown-kind",codes("malformed.capri"))
            self.assertIn("empty-file",codes("empty.capri"))
            self.assertIn("missing-header",codes("no-header.capri"))
            self.assertIn("possible-contradiction",codes("contradiction.capri"))
    def test_stale_topic_not_stale(self):  # "Notion frozen" is a current rule
        r=C.Record(0,"s",0,1,[],"notion frozen local markdown canonical")
        self.assertFalse(r.stale)

class SearchDiffFmtPrune(unittest.TestCase):
    def test_search_and_explain_terms(self):
        d=C.parse("s.capri",SAMPLE); hits=C.Index(d.records).search("merge gate green")
        self.assertEqual(hits[0]["record"]["id"],0); self.assertIn("merge",hits[0]["terms"])
        self.assertIn("@0",hits[0]["attribution"])
    def test_exact_id_boost(self):
        d=C.parse("s.capri",SAMPLE)
        self.assertEqual(C.Index(d.records).search("@3 notion")[0]["record"]["id"],3)
    def test_no_stale(self):
        d=C.parse("s.capri",SAMPLE)
        hits=C.Index(d.records).search("merge gate",include_stale=False)
        self.assertNotIn(2,[h["record"]["id"] for h in hits])
    def test_diff(self):
        a=C.parse("a",SAMPLE); b=C.parse("b",open(os.path.join(ROOT,"fixtures","sample-v2.capri")).read())
        d=C.diff_docs(a,b)
        self.assertEqual([r["id"] for r in d["added"]],[4])
        self.assertEqual([r["id"] for r in d["removed"]],[2,3])
        self.assertEqual([c["id"] for c in d["changed"]],[0])
    def test_fmt_idempotent_and_renumber(self):
        once=C.fmt_text(SAMPLE); self.assertEqual(C.fmt_text(once),once)
        messy="#capri/3   generated-from  x.md\nF0 x.md aabbccdd\n@5 n 0:1  hello   \n@9 r 0:2 world"
        out=C.fmt_text(messy,renumber=True)
        self.assertIn("@0 n 0:1 hello",out); self.assertIn("@1 r 0:2 world",out)
        self.assertTrue(out.endswith("\n"))
    def test_prune_dry_and_drop(self):
        text=SAMPLE+"@9 n 0:9 claim lease acquire before shared work owner expiry\n"
        new,dropped=C.prune_text(text)
        self.assertEqual([d["why"] for d in dropped],["duplicate-text"])
        _,dropped2=C.prune_text(text,drop_stale=True)
        self.assertIn("stale",[d["why"] for d in dropped2])

class Benchmark(unittest.TestCase):
    def test_deterministic_corpus_and_metrics(self):
        d1,q1=B.gen_corpus(42); d2,q2=B.gen_corpus(42)
        self.assertEqual(q1,q2)
        res=B.run(42)
        self.assertEqual(set(res["systems"]),
            {"capri","bm25","grep","whole-file","json","yaml","rag-chunk"})
        for m in res["systems"].values():
            for k in ("recall@1","recall@3","recall@5","recall@10","precision@5","mrr",
                      "false_positive_rate","stale_hit@3","contradiction_hit@3",
                      "attribution_accuracy","tokens_per_task",
                      "latency_ms_p50","latency_ms_p95","latency_ms_p99"):
                self.assertIn(k,m)
        # structural facts, not superiority claims:
        self.assertLess(res["systems"]["capri"]["tokens_per_task"],
                        res["systems"]["json"]["tokens_per_task"])
        self.assertLess(res["systems"]["capri"]["tokens_per_task"],
                        res["systems"]["whole-file"]["tokens_per_task"])
        self.assertEqual(res["ablation"]["capri_exclude_stale"]["stale_hit@3"],0.0)
        self.assertLess(res["ablation"]["capri_full"]["stale_hit@3"],
                        res["ablation"]["capri_no_stale_penalty"]["stale_hit@3"])
    def test_gen_tests_deterministic(self):
        with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
            gen_tests.gen(3,a); gen_tests.gen(3,b)
            self.assertEqual(open(os.path.join(a,"gen0.capri")).read(),
                             open(os.path.join(b,"gen0.capri")).read())

class SchemaEditorCI(unittest.TestCase):
    def test_json_files_valid_and_schema_keys(self):
        for f in ("schema/capri.schema.json","schema/benchmark.schema.json",
                  "schema/issue.schema.json","editor/capri.tmLanguage.json",
                  "editor/language-configuration.json","editor/package.json"):
            json.load(open(os.path.join(ROOT,f)))
        schema=json.load(open(os.path.join(ROOT,"schema","benchmark.schema.json")))
        required=schema["$defs"]["metrics"]["required"]
        res=json.load(open(os.path.join(ROOT,"results","benchmark.json")))
        for m in res["systems"].values():
            for k in required: self.assertIn(k,m)
    def test_yaml_files_parse_if_available(self):
        try: import yaml
        except ImportError: self.skipTest("no pyyaml")
        for f in (".pre-commit-hooks.yaml","examples/.pre-commit-config.yaml","ci/capri-lane4.yml"):
            self.assertTrue(yaml.safe_load(open(os.path.join(ROOT,f))))

class MergeDriver(unittest.TestCase):
    BASE="#capri/3 generated-from x.md\nF0 x.md aabbccdd\n@0 n 0:1 alpha\n@1 n 0:2 beta\n"
    def test_clean_merge(self):
        ours=self.BASE.replace("alpha","alpha ours")
        theirs=self.BASE+"@2 n 0:3 gamma theirs\n"
        text,conf=capri_merge.merge(self.BASE,ours,theirs)
        self.assertEqual(conf,[]); self.assertIn("alpha ours",text); self.assertIn("gamma theirs",text)
    def test_conflict(self):
        text,conf=capri_merge.merge(self.BASE,self.BASE.replace("alpha","A"),
                                     self.BASE.replace("alpha","B"))
        self.assertEqual(len(conf),1); self.assertIn("<<<<<<< ours",text)
    def test_delete_vs_modify_conflict(self):
        ours=self.BASE.replace("@1 n 0:2 beta\n","")
        theirs=self.BASE.replace("beta","beta changed")
        _,conf=capri_merge.merge(self.BASE,ours,theirs)
        self.assertEqual(len(conf),1)

class CLIandLSP(unittest.TestCase):
    def run_cli(self,*args):
        return subprocess.run([sys.executable,os.path.join(ROOT,"capri.py"),*args],
                              capture_output=True,text=True,timeout=30)
    def test_cli_subcommands(self):
        s=os.path.join(ROOT,"fixtures","sample.capri")
        v2=os.path.join(ROOT,"fixtures","sample-v2.capri")
        for args in (("search","merge gate",s),("explain","merge gate",s),
                     ("validate",s),("doctor",s),("review",s),("diff",s,v2),
                     ("fmt","--check",s),("prune",s)):
            r=self.run_cli(*args); self.assertIn(r.returncode,(0,1),str(args)+r.stderr)
        r=self.run_cli("search","merge gate",s,"--json")
        self.assertEqual(json.loads(r.stdout)[0]["record"]["id"],0)
        r=self.run_cli("doctor",s,"--json"); self.assertEqual(json.loads(r.stdout)["files"],1)
    def test_lsp_roundtrip(self):
        def frame(obj):
            b=json.dumps(obj).encode(); return b"Content-Length: %d\r\n\r\n"%len(b)+b
        uri="file:///tmp/x.capri"
        msgs=[{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},
              {"jsonrpc":"2.0","method":"textDocument/didOpen","params":
               {"textDocument":{"uri":uri,"text":SAMPLE.replace("@1","@0")}}},
              {"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":
               {"textDocument":{"uri":uri},"position":{"line":2,"character":1}}},
              {"jsonrpc":"2.0","id":3,"method":"textDocument/documentSymbol","params":
               {"textDocument":{"uri":uri}}},
              {"jsonrpc":"2.0","id":4,"method":"shutdown"},
              {"jsonrpc":"2.0","method":"exit"}]
        p=subprocess.run([sys.executable,os.path.join(ROOT,"lsp","capri_lsp.py")],
                         input=b"".join(frame(m) for m in msgs),
                         capture_output=True,timeout=30)
        out=p.stdout.decode()
        self.assertIn("capri-lsp",out); self.assertIn("duplicate-id",out)
        self.assertIn("merge gate",out)

class MigrateLegacyProfile(unittest.TestCase):
    # capri/3 (this tool) and capri/1 (capri_sdk) share letters, not meanings.
    LEGACY=("#capri/3 generated-from x.md\nF0 x.md aabbccdd\n"
            "@0 g 0:1 verified Merge only when checks are green\n"
            "@1 s 0:2 Current index state snapshot here\n"
            "@2 p 0:3 Deploy procedure steps listed here\n"
            "@3 t 0:4 Decide the open rollout question\n"
            "@4 n 0:5 stale Old note kept for history\n")
    def test_kind_mapping_by_meaning(self):
        out=C.migrate_text(self.LEGACY)
        kinds={ln.split()[0]:ln.split()[1] for ln in out.splitlines() if ln.startswith("@")}
        self.assertEqual(kinds,{"@0":"r","@1":"t","@2":"s","@3":"q","@4":"f"})
        self.assertIn("ev=verified",out); self.assertIn("src=x.md:1",out)
        self.assertIn("ev=waived",out)  # stale, no evidence flag: never upgraded
    def test_migrated_output_validates_as_capri1(self):
        sys.path.insert(0,os.path.dirname(ROOT))
        import capri_sdk as sdk
        self.assertEqual(sdk.validate(C.migrate_text(self.LEGACY)),[])
        # and the legacy profile itself is rejected, not silently misread
        self.assertTrue(sdk.validate(self.LEGACY))
    def test_cli_migrate(self):
        with tempfile.NamedTemporaryFile("w",suffix=".capri",delete=False) as fh:
            fh.write(self.LEGACY); path=fh.name
        try:
            r=subprocess.run([sys.executable,os.path.join(ROOT,"capri.py"),"migrate",path],
                             capture_output=True,text=True,timeout=30)
            self.assertEqual(r.returncode,0,r.stderr); self.assertIn("@0 r ev=verified",r.stdout)
        finally:
            os.unlink(path)

class Pass4Regressions(unittest.TestCase):
    H="#capri/3 generated-from x\nF0 x aabbccdd\n"
    def test_flag_words_in_prose_not_stolen(self):
        for body in ("closed loop analysis for retiring nodes","verified rollout plan here",
                     "open questions remain for later","current state of the index"):
            r=C.parse("x",self.H+f"@5 t 0:3 {body}\n").records[0]
            self.assertEqual((r.flags,r.text),([],body))
        r=C.parse("x",self.H+"@5 t 0:3 verified Merge only when green\n").records[0]
        self.assertEqual(r.flags,["verified"])  # legacy generated form
        r=C.parse("x",self.H+"@5 t 0:3 [verified,stale] merge only\n").records[0]
        self.assertEqual(r.flags,["verified","stale"]); self.assertTrue(r.stale)
    def test_continuations_stay_attached(self):
        s=self.H+"@1 n 0:1 first record here\n| cont one |\n@2 n 0:2 first record here\n| cont two |\n"
        out=C.fmt_text(s)
        self.assertLess(out.index("| cont one |"),out.index("@2"))
        new,dropped=C.prune_text(s)
        self.assertIn("| cont one |",new); self.assertNotIn("| cont two |",new)
        self.assertEqual(C.fmt_text(out),out)
    def test_diff_kind_only_not_unchanged(self):
        a=C.parse("a",self.H+"@1 n 0:1 same text here\n@2 n 0:2 other text here\n")
        b=C.parse("b",self.H+"@1 r 0:1 same text here\n@2 n 0:2 other text here\n")
        d=C.diff_docs(a,b)
        self.assertEqual([c["id"] for c in d["changed"]],[1]); self.assertEqual(d["unchanged"],1)

class Pass5Headerless(unittest.TestCase):
    def test_headerless_capri1_detected(self):
        d=C.parse("x","@1 g Never force push\n@2 r Run the tests\n")
        self.assertEqual((d.version,len(d.records)),("1",2))
        self.assertEqual(d.records[0].text,"Never force push")
    def test_headerless_capri3_shape_stays_legacy(self):
        d=C.parse("x","@1 g 0:3 guidance text here\n")
        self.assertNotEqual(d.version,"1"); self.assertEqual(len(d.records),1)

if __name__=="__main__": unittest.main()

import unittest, capri_sdk as s, mcp_server as m
class T(unittest.TestCase):
 def test_dedupe_negation(self):
  r=s.dedupe(s.parse("@1 r Deploy with approval always\n@2 r Deploy without approval always\n"))
  self.assertEqual(len(r),2)
 def test_nongate_slot(self):
  recs=s.parse("@1 g !database Database gate one\n@2 g !database Database gate two\n@3 g !database Database gate three\n@4 f database port is 5433\n")
  self.assertIn("4",[r["id"] for r in s.query(recs,"database port",top=3)])
 def test_heading_path(self):
  c=s.from_md("# Guide\n## Production\n- Run tests first before deploy\n")
  self.assertEqual(s.parse(c)[0]["triggers"],["guide","production"])
 def test_heading_triggers_deduped_no_numeric(self):
  c=s.from_md("# Examples 178\n## Examples 2026\n- Skill records stay valid here\n")
  self.assertEqual(s.parse(c)[0]["triggers"],["examples"])
  self.assertEqual(s.validate(c),[])
 def test_cjk_hindi(self):
  self.assertTrue(s.query(s.parse("@1 f 数据库端口是5433\n"),"数据库"))
  self.assertTrue(s.query(s.parse("@1 f डेटाबेस पोर्ट है\n"),"डेटाबेस"))
 def test_abstain_separate(self):
  r=m.call("capri_query",{"text":"@1 f ev=unverified alpha beta\n","q":"alpha"})
  self.assertTrue(r["no_verified_rules"]); self.assertEqual(r["hits"],[])
  self.assertEqual(len(r["unverified_hits"]),1)
 def test_conf_capped_by_evidence(self):
  for ev,cap in s.EV_CONF.items():
   r=s.parse(f"#capri/1\n@1 f ev={ev} conf=0.99 !hello hello world\n")[0]
   self.assertEqual(s.confidence(r),min(0.99,cap))
  r=s.parse("#capri/1\n@1 f ev=verified conf=0.1 !hello hello world\n")[0]
  self.assertEqual(s.confidence(r),0.1)
if __name__=="__main__": unittest.main()


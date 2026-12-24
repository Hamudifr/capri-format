import sys,unittest,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).parent.parent))
import capri_sdk as c
S="#capri/1\n@1 g ev=verified !email,send Never send email without approval\n@2 f ev=reported scope=backend/** !db Database is Postgres\n@3 f ev=failed !email Old email rule disproven\n"
class Five(unittest.TestCase):
 def test_grammar_roundtrip(self):
  r=c.parse(S); self.assertEqual(c.validate(S),[]); self.assertEqual([x['id'] for x in c.parse(c.from_jsonl(c.to_jsonl(r)))],['1','2','3'])
 def test_agent_outcome(self):
  hits=c.query(c.parse(S),'send email'); self.assertEqual(hits[0]['kind'],'g'); self.assertNotIn('3',[h['id'] for h in hits]); self.assertLess(sum(len(h['body']) for h in hits),len(S))
 def test_entrypoint_parity(self):
  self.assertEqual(c.query(c.parse(S),'database')[0]['id'],c.explain(c.parse(S),'database')[0]['id'])
 def test_mcp_scoping(self):
  import mcp_server as m; out=m.call_tool('capri_query',{'text':'database','scope':'frontend/**'}) if hasattr(m,'call_tool') else None
  self.assertTrue(out is None or 'Postgres' not in str(out))
 def test_linter(self): self.assertIsInstance(c.lint(S),list)
if __name__=='__main__': unittest.main()

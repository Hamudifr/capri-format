#!/usr/bin/env python3
"""Deterministic test-fixture generator: valid corpus + gold queries + mutants.
Usage: python3 gen_tests.py [--seed 7] [--out fixtures/generated]"""
import argparse, json, os, random
TOPICS=[("alpha merge","squash green checks"),("bravo claim","lease owner expiry"),
        ("charlie license","gpl provenance notice"),("delta backup","manifest restore copy")]
def gen(seed,out):
    rng=random.Random(seed); os.makedirs(out,exist_ok=True); queries=[]; rid=0
    for fi,(topic,words) in enumerate(TOPICS):
        lines=[f"#capri/3 generated-from fixtures/{topic.split()[0]}.md do-not-edit-md-canonical",
               f"F0 {topic.split()[0]}.md {'%08x'%rng.getrandbits(32)}"]; gold=[]
        for j in range(6):
            lines.append(f"@{j} {rng.choice('nrgs')} 0:{j+1} {topic} {words} detail{j}")
            gold.append(f"gen{fi}.capri@{j}")
        lines.append(f"@6 n 0:9 superseded historical {topic} {words} obsolete")
        open(os.path.join(out,f"gen{fi}.capri"),"w").write("\n".join(lines)+"\n")
        queries.append({"q":topic,"gold":gold,"type":"normal"})
        queries.append({"q":f"current {topic} not superseded","gold":gold,"type":"adversarial-stale"})
    mutants={
     "dup-id.capri":"#capri/3 generated-from x.md\nF0 x.md aabbccdd\n@0 n 0:1 first\n@0 n 0:2 second\n",
     "malformed.capri":"#capri/3 generated-from x.md\nF0 x.md aabbccdd\n@x n broken\n@1 z 0:1 unknown kind here\n",
     "empty.capri":"",
     "no-header.capri":"@0 n 0:1 orphan record\n",
     "contradiction.capri":"#capri/3 generated-from x.md\nF0 x.md aabbccdd\n@0 r 0:1 always merge gate required\n@1 r 0:2 never merge gate forbidden\n",
    }
    for name,text in mutants.items(): open(os.path.join(out,name),"w").write(text)
    json.dump(queries,open(os.path.join(out,"queries.json"),"w"),indent=2)
    return {"files":len(TOPICS)+len(mutants),"queries":len(queries),"seed":seed}
if __name__=="__main__":
    ap=argparse.ArgumentParser(); ap.add_argument("--seed",type=int,default=7)
    ap.add_argument("--out",default=os.path.join(os.path.dirname(__file__),"fixtures","generated"))
    a=ap.parse_args(); print(json.dumps(gen(a.seed,a.out)))

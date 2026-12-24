"""Demo: schema validation catches broken records before an agent trusts them."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from capri_sdk import validate

good = "@1 g ev=verified !email,send Never send without approval\n"
bad = ("@1 x ev=verified !a Unknown kind\n"
       "@1 g ev=verified !b Duplicate id\n"
       "@2 g ev=maybe !c Unknown evidence level\n"
       "@3 g ev=verified exp=soon !d Bad expiry format\n")
print("good file:", validate(good) or "valid")
print("bad file errors:")
for e in validate(bad):
    print("  -", e)

"""Demo: expiring records get flagged instead of silently going stale."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from capri_sdk import validate

text = ("@1 f ev=reported exp=2027-01-01 !status Old status snapshot\n"
        "@2 f ev=verified !rule A durable rule with no expiry\n")
print("errors today:", validate(text) or "none")
print("errors on 2027-06-01:", validate(text, today="2027-06-01"))

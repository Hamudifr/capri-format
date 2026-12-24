"""Demo: bring existing notes in, take records back out."""
import os, sys, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from capri_sdk import from_md, from_json, parse, to_json

notes = "# Release notes\n- Selftest passes before shipping\n- Benchmark numbers include denominators\n"
print("notes -> .capri:")
print(from_md(notes, "notes"))
print("json -> .capri:")
print(from_json({"rule": "Ask before sending", "fact": "Query returns small slices"}))
print("records -> json:")
print(to_json(parse(from_md(notes, "notes")))[:220], "...")

# Adoption path
1. Generated index: build .capri records from existing documents
   (done at scale: 3,874 files indexed).
2. SDK vendoring: one stdlib file `capri_sdk.py`; any agent runtime
   embeds parse/validate/query/convert.
3. Agent-native authoring: agents write .capri records directly,
   with evidence/expiry labels at birth.
4. Runtime surfacing: task-start trigger audit over .capri records.
5. Spec proposal: publish SPEC + conformance tests; adoption by other
   runtimes is earned through use.

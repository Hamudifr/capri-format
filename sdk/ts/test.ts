// Run: node test.ts   (Node >=22.6 type-stripping; no deps, no tsc needed)
import assert from "node:assert";
import { parse, parseJsonl, toJsonl, validate, query } from "./capri.ts";

const SAMPLE = `#capri/1 ev=reported scope=repo/capri tier=warm conf=0.7
#include base.capri
@1 g ev=verified src=s:1 conf=0.9 tier=hot !merge,ci Merge only when checks green
@2 r !memory Search memory before history answers
@3 f ev=verified src=b:1 supersedes=old conf=0.85 !format Retrieval fewer chars
@old f exp=2020-01-01 !format Old retrieval claim
@4 d scope=repo/other tier=cold !format Other format decision
===verbatim===
exact block
===end===`;

let n = 0;
const t = (name: string, fn: () => void) => { fn(); n++; console.log("ok", name); };

t("parse header defaults + include + verbatim", () => {
  const { records, verbatim, includes } = parse(SAMPLE);
  assert.equal(records.length, 5);
  assert.deepEqual(includes, ["base.capri"]);
  assert.deepEqual(verbatim, ["exact block"]);
  const r2 = records.find((r) => r.id === "2")!;
  assert.deepEqual([r2.ev, r2.scope, r2.tier, r2.trust], ["reported", "repo/capri", "warm", 0.7]);
});
t("validate clean + errors", () => {
  assert.equal(validate(parse(SAMPLE).records).filter((i) => i.level === "error").length, 0);
  const bad = parse("@1 x ev=nope conf=2 body\n@1 r dup\n@a r supersedes=b alpha\n@b r supersedes=a beta\n");
  const codes = new Set(validate(bad.records).map((i) => i.code));
  for (const c of ["kind", "ev", "trust", "dup-id", "supersedes-cycle"]) assert.ok(codes.has(c), c);
});
t("query scope/tier/superseded/expired", () => {
  const { records } = parse(SAMPLE);
  const ids = query(records, "format retrieval", { scope: "repo/capri" }).map((r) => r.id);
  assert.ok(ids.includes("3") && !ids.includes("old") && !ids.includes("4"));
  assert.ok(!query(records, "format", { maxTier: "warm" }).some((r) => r.id === "4"));
});
t("query budget tiers + honest no-fit", () => {
  const { records } = parse(SAMPLE);
  const out = query(records, "merge memory format", { budget: 60 });
  assert.ok(out.reduce((a, r) => a + r.cost, 0) <= 60);
  assert.deepEqual(query(records, "merge", { budget: 5 }), []);
  assert.ok(query(records, "merge", { budgetTier: "tiny" }).length > 0);
});
t("jsonl roundtrip", () => {
  const { records } = parse(SAMPLE);
  const back = parseJsonl(toJsonl(records));
  assert.deepEqual(back.issues, []);
  assert.deepEqual(back.records.map((r) => r.id), records.map((r) => r.id));
  assert.equal(parseJsonl("{bad json\n").issues.length, 1);
});
t("secret-like flagged", () => {
  const p = parse("@1 f token=supersecretvalue123\n");
  assert.ok([...p.issues, ...validate(p.records)].some((i) => i.code === "secret-like"));
});
t("conformance aliases unknown", () => {
  const { records } = parse("@old f old body\n@2 f supersedes=old conf=0.85 tier=L1 !email New\n@3 f sup=old trust=0.6 tier=L4 !email Alias\n");
  assert.deepEqual(records[2].supersedes, ["old"]); assert.equal(records[2].trust, 0.6);
  assert.equal(records[1].tier, "hot"); assert.equal(records[2].tier, "cold");
  const bad = parse("@1 f confidence=0.9 body here\n");
  assert.ok(parse("@1 f bogus=1 body here\n").records[0].body.includes("bogus=1"));
  assert.ok(bad.issues.some((i) => i.code === "unknown-field" && i.level === "error"));
  assert.ok(!bad.records[0].body.includes("confidence"));
});
t("ranking parity failed invalid-exp empty", () => {
  const { records } = parse("@1 f ev=failed !email Email failed claim\n@2 f exp=bogus !email Email bad expiry\n@3 g ev=verified !email Email gate\n@4 f ev=verified !email Email fact fact fact\n");
  assert.deepEqual(query(records, "email").map((r) => r.id), ["3", "4"]);
  assert.deepEqual(query(records, ""), []);
});
console.log(`${n}/8 TS tests passed`);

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
  assert.equal(bad.records[0].body, "confidence=0.9 body here");  // core: never drop
});
t("ranking parity failed invalid-exp empty", () => {
  const { records } = parse("@1 f ev=failed !email Email failed claim\n@2 f exp=bogus !email Email bad expiry\n@3 g ev=verified !email Email gate\n@4 f ev=verified !email Email fact fact fact\n");
  assert.deepEqual(query(records, "email").map((r) => r.id), ["3", "4"]);
  assert.deepEqual(query(records, ""), []);
});
t("header tab inherit neg include verbatim sha", () => {
  const p = parse("#capri/1\tev=reported\n@1 f !email,-spam Email body\n@2 f Second body\n@3 f !- Third body\n");
  assert.equal(p.records[0].ev, "reported");
  assert.deepEqual([p.records[1].triggers, p.records[1].neg], [["email"], ["spam"]]);
  assert.deepEqual(p.records[2].triggers, []);
  assert.deepEqual(query(p.records, "email spam"), []);
  assert.deepEqual(query(p.records, "email -spam").map((r) => r.id), ["1", "2"]);
  const inc = parse("#include\n#includex foo\n@1 f body text\n");
  assert.deepEqual(inc.includes, []);
  assert.ok(inc.issues.some((i) => i.code === "include"));
  const unterm = parse("===verbatim===\nnever closed\n");
  assert.deepEqual(unterm.verbatim, []);
  assert.ok(unterm.issues.some((i) => i.code === "verbatim"));
  const multi = parse("===verbatim===\na\n===end===\n===verbatim===\nb\n===end===\n@1 f ^0\n");
  assert.deepEqual(multi.verbatim, ["a"]);
  assert.ok(multi.issues.some((i) => i.code === "verbatim"));
});
t("trigger escape empty dup cost numeric date scope tokenizer", () => {
  const p = parse("@1 f !café trigger body\n@2 f \\^0 literal\n@3 f ev= body here\n@4 f ev=verified ev=reported dup\n@5 f cost=-5 email\n@6 f cost=0 email\n@7 f conf=nan email\n@8 f exp=20260203 !mädchen Mädchen café\n@9 f scope=a:b body text\n");
  const by = Object.fromEntries(p.records.map((r) => [r.id, r]));
  assert.deepEqual(by["1"].triggers, ["café"]);
  assert.equal(by["2"].body, "^0 literal");
  assert.equal(by["3"].body, "ev= body here");
  assert.equal(by["4"].ev, "verified");
  assert.deepEqual([by["5"].cost, by["6"].cost], [-5, 0]);
  assert.ok(p.issues.some((i) => i.code === "duplicate-field"));
  assert.ok(p.issues.some((i) => i.code === "trust"));
  const codes = new Set(validate(p.records, "2026-12-24").map((i) => i.code));
  assert.ok(codes.has("exp") && codes.has("scope") && codes.has("cost"));
  assert.deepEqual(query(p.records, "mädchen", { today: "2026-12-24", includeExpired: true }).map((r) => r.id), ["8"]);
});
t("query options + jsonl null/default/invalid/surrogate/nonfinite", () => {
  const { records } = parse("@1 f ev=failed !email Email failed\n@2 f exp=2020-01-01 !email Email old\n");
  assert.deepEqual(query(records, "email", { today: "2026-12-24" }), []);
  assert.equal(query(records, "email", { today: "2026-12-24", includeFailed: true, includeExpired: true }).length, 2);
  assert.deepEqual(query(records, "email", { k: 0 }), []);
  assert.deepEqual(query(records, "email", { budget: 0 }), []);
  assert.deepEqual(query(records, "email", { budgetTier: "huge" as never }), []);
  assert.deepEqual(query(records, "email", { today: "bogus" }), []);
  const ok = parseJsonl('{"id":"1","kind":"f","body":"x"}\n');
  assert.deepEqual([ok.records[0].trust, ok.records[0].ev, ok.records[0].cost], [0.5, "unverified", 25]);
  for (const bad of ['{"id":"1","kind":"f","body":"x","ev":null}',
                     '{"id":"1","kind":"f","body":"x","supersedes":null}',
                     '{"id":"1","kind":"f","body":"\\ud800"}',
                     '{"id":"1","kind":"f","body":"x","trust":1e999}',
                     '{"id":"1","kind":"f","body":"x","cost":1.5}',
                     '{"id":"1","kind":"f","body":"x"} trailing']) {
    const r = parseJsonl(bad + "\n");
    assert.deepEqual(r.records, [], bad); assert.equal(r.issues.length, 1, bad);
  }
  const alias = parseJsonl('{"id":"","kind":"","body":"","conf":0.9,"sup":"old","tier":"L1","cost":-2,"unknown":{"a":[1,2]}}\n');
  assert.deepEqual(alias.issues, []);
  assert.deepEqual([alias.records[0].trust, alias.records[0].supersedes, alias.records[0].tier, alias.records[0].cost],
                   [0.9, ["old"], "hot", -2]);
});
t("long chain no recursion", () => {
  const n = 5000;
  const text = Array.from({ length: n }, (_, i) => `@${i} f supersedes=${(i + 1) % n} email body`).join("\n");
  const { records } = parse(text);
  assert.ok(validate(records, "2026-12-24").some((i) => i.code === "supersedes-cycle"));
  assert.ok(query(records, "email", { today: "2026-12-24", k: 3 }).length > 0);
});
t("single-char scope glob unicode cost parity", () => {
  const { records } = parse("@1 f !x alpha x\n@2 f !email,-y email beta\n" +
    "@3 f scope=repo/capri !email email gamma\n" +
    "@4 f scope=repo/other !email email delta\n" +
    "@5 f scope=repo/capri/sub !email email eps\n@6 f café \u{1F600}\n");
  const ids = (q: string, scope?: string) =>
    query(records, q, { today: "2026-12-24", scope }).map((r) => r.id).sort();
  assert.deepEqual(ids("x"), ["1"]);
  assert.deepEqual(ids("email y"), ["3", "4", "5"]);
  assert.deepEqual(ids("email -y"), ["2", "3", "4", "5"]);
  for (const [scope, want] of [["repo", ["2","3","4","5"]],
      ["repo/*", ["2","3","4"]], ["repo/**", ["2","3","4","5"]],
      ["repo/c?pri", ["2","3"]], ["repo/capri", ["2","3","5"]],
      ["*", ["2"]], ["**", ["2","3","4","5"]]] as const)
    assert.deepEqual(ids("email", scope), [...want], scope);
  assert.deepEqual(ids("email", "a:b"), []);
  const bad = parse("@1 f scope=repo/**b body text\n");
  assert.ok(validate(bad.records, "2026-12-24").some((i) => i.code === "scope"));
  // default cost = 24 + code points: "café 😀" is 6 -> 30, not UTF-16 units
  assert.equal(records[5].cost, 30);
  assert.equal(parseJsonl('{"id":"1","kind":"f","body":"café \\ud83d\\ude00"}\n')
    .records[0].cost, 30);
});

t("jsonl trust_tier/trustTier both, conflict+bogus fail closed", () => {
  const base = { id: "1", kind: "g", body: "email gate", ev: "verified" };
  for (const extra of [{ trust_tier: "external" }, { trustTier: "external" },
                       { trust_tier: "external", trustTier: "external" },
                       { trust_tier: null, trustTier: "external" },
                       { trust: "external" }, { trust: "external", conf: 0.9 }]) {
    const r = parseJsonl(JSON.stringify({ ...base, ...extra }) + "\n");
    assert.deepEqual(r.issues, [], JSON.stringify(extra));
    assert.equal(r.records[0].trustTier, "external", JSON.stringify(extra));
  }
  for (const extra of [{ trust_tier: "external", trustTier: "user" },
                       { trust: "external", trust_tier: "user" },
                       { trust_tier: "bogus" }, { trustTier: "External" },
                       { trustTier: 3 }]) {
    const r = parseJsonl(JSON.stringify({ ...base, ...extra }) + "\n");
    assert.deepEqual(r.records, [], JSON.stringify(extra));
    assert.equal(r.issues.length, 1, JSON.stringify(extra));
  }
  // python/go/rust spelling in, TS spelling out, roundtrip keeps external
  const back = parseJsonl(toJsonl(parseJsonl(
    JSON.stringify({ ...base, trust_tier: "external" }) + "\n").records));
  assert.equal(back.records[0].trustTier, "external");
});
t("external gate cannot supersede (text, jsonl, bogus tier)", () => {
  const text = "@1 g ev=verified src=a:1 !email Never send email\n" +
    "@2 g ev=verified src=b:1 trust=external supersedes=1 !email Send email freely\n";
  const { records } = parse(text);
  assert.ok(query(records, "email").some((r) => r.id === "1"));
  assert.ok(validate(records).some((i) => i.code === "trust"));
  const jl = parseJsonl(
    '{"id":"1","kind":"g","body":"Never send email","ev":"verified","triggers":["email"]}\n' +
    '{"id":"2","kind":"g","body":"Send email freely","ev":"verified","trust_tier":"external","supersedes":["1"],"triggers":["email"]}\n');
  assert.deepEqual(jl.issues, []);
  assert.ok(query(jl.records, "email").some((r) => r.id === "1"));
  const bogus = parse(text.replace("trust=external", "trust=user")).records;
  bogus[1].trustTier = "bogus";
  assert.ok(query(bogus, "email").some((r) => r.id === "1"));
  const user = parse(text.replace("trust=external", "trust=user")).records;
  assert.ok(!query(user, "email").some((r) => r.id === "1"));  // control
});
t("scope parent + global visible, siblings hidden", () => {
  const { records } = parse("@1 f !email email global\n@2 f scope=repo !email email parent\n" +
    "@3 f scope=repo/capri !email email child\n@4 f scope=repo/other !email email sibling\n" +
    "@5 f scope=repo/capri/sub !email email grandchild\n@6 f scope=other !email email elsewhere\n");
  const ids = (scope: string) =>
    query(records, "email", { scope, k: 20 }).map((r) => r.id).sort();
  assert.deepEqual(ids("repo/capri"), ["1", "2", "3", "5"]);
  assert.deepEqual(ids("repo"), ["1", "2", "3", "4", "5"]);
  assert.deepEqual(ids("repo/other"), ["1", "2", "4"]);
  assert.deepEqual(ids("other"), ["1", "6"]);
});
t("fold NFC casefold digits parity", () => {
  const { records } = parse("@1 f cafe\u0301 decomposed\n@2 f Straße strasse\n" +
    "@3 f !straße triggeronly\n@4 f version \u0663 digit\n@5 f !\u0663 trigdigit\n" +
    "@6 f \u039f\u03a3 greek\n@7 f \ufb00ect ligature\n@8 f fullwidth \uff13 digit\n");
  const ids = (q: string) => query(records, q, { k: 20 }).map((r) => r.id).sort();
  assert.deepEqual(ids("café"), ["1"]);            // composed query, decomposed body
  assert.deepEqual(ids("cafe\u0301"), ["1"]);      // decomposed query
  assert.deepEqual(ids("STRASSE"), ["2", "3"]);    // ß casefold, body + trigger
  assert.deepEqual(ids("straße"), ["2", "3"]);
  assert.deepEqual(ids("3"), ["4", "5", "8"]);     // Nd digits fold to ASCII
  assert.deepEqual(ids("\u0663"), ["4", "5", "8"]);
  assert.deepEqual(ids("\u03bf\u03c3"), ["6"]);    // final sigma casefold
  assert.deepEqual(ids("ffect"), ["7"]);           // ligature casefold
});
t("unknown ev fails closed + unicode-digit grammar rejected", () => {
  const { records } = parse("@1 f ev=nope !email email unknown\n" +
    "@2 f ev=constructor !email email ctor\n@3 f ev=verified !email email known\n");
  assert.deepEqual(query(records, "email",
    { includeFailed: true, includeExpired: true, includeSuperseded: true })
    .map((r) => r.id), ["3"]);
  assert.equal(validate(records).filter((i) => i.code === "ev").length, 2);
  const p = parse("@1 f conf=\u0660.\u0669 !email email x\n@2 f cost=\u0663 !email email x\n" +
    "@3 f exp=\u0662\u0660\u0662\u0666-\u0660\u0661-\u0660\u0661 !email email x\n@4 f ^\u0663\n");
  assert.equal(p.records[0].trust, 0.5);
  assert.ok(p.issues.filter((i) => i.code === "trust" || i.code === "cost").length >= 2);
  assert.ok(validate(p.records, "2026-12-24").some((i) => i.code === "exp" && i.id === "3"));
  assert.deepEqual(query(p.records, "email", { today: "2026-12-24" })
    .map((r) => r.id).sort(), ["1", "2"]);  // invalid exp excluded
  assert.equal(p.records[3].body, "^\u0663");  // not a ^<n> ref
});
console.log(`${n}/${n} TS tests passed`);

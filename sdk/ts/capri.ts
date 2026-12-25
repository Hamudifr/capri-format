// Capri micro-SDK (TypeScript, zero deps). MIT License, copyright (c) 2026 Hamudifr.
// .capri/1 + budget tiers / trust / supersedes / scope / JSONL / header defaults.
export type Tier = "hot" | "warm" | "cold";
export interface CapriRecord {
  id: string; kind: string; body: string; ev: string; exp?: string; src?: string;
  trust: number; scope: string; supersedes: string[]; tier: Tier; cost: number; rev?: string;
  triggers: string[]; line: number;
}
export interface Issue { level: "error" | "warn"; code: string; message: string; id?: string; line: number }
export interface QueryOpts {
  k?: number; budget?: number; budgetTier?: keyof typeof BUDGET_TIERS;
  scope?: string; maxTier?: Tier; includeSuperseded?: boolean; today?: string;
}
export const KINDS = new Set(["r", "g", "s", "t", "p", "f", "d", "q"]);
export const EVIDENCE: Record<string, number> = {
  verified: 1, reported: 0.8, inferred: 0.6, unverified: 0.4, waived: 0.2, failed: 0,
};
export const TIERS: Record<Tier, number> = { hot: 0, warm: 1, cold: 2 };
export const BUDGET_TIERS = { tiny: 500, small: 2000, medium: 8000, large: 32000 } as const;
const FIELDS = new Set(["ev", "exp", "src", "conf", "trust", "scope", "supersedes", "sup", "tier", "cost", "rev", "review"]);
const ALIAS: Record<string,string> = { sup: "supersedes", conf: "trust", review: "rev" };
const TIER_ALIAS: Record<string,string> = { L1: "hot", L2: "warm", L3: "warm", L4: "cold" };
const SECRET = /(AKIA[0-9A-Z]{16}|-----BEGIN|ghp_[A-Za-z0-9]{20,}|(api[_-]?key|secret|password|token)\s*[:=]\s*\S+)/i;
const STOP = new Set("the a an and or of to in is are for on with without when what how this that it be as at by from der die das und oder ist im am ein eine mit für von zu den dem des".split(" "));
const META_LIKE = new Set("confidence expires expiry evidence source trigger triggers priority prio author namespace supersede authority status sensitivity hash lang valid_until until token secret password api_key".split(" "));
export function validDate(s: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s); if (!m) return false;
  const [y, mo, d] = [+m[1], +m[2], +m[3]];
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}
const tokens = (s: string): string[] => (s.toLowerCase().match(/[^\W_]{2,}/gu) ?? []).filter((w) => !STOP.has(w));
const issue = (level: Issue["level"], code: string, message: string, id: string | undefined, line: number): Issue =>
  ({ level, code, message, id, line });

function applyKv(r: CapriRecord, kv: Record<string, string>, issues: Issue[], line: number): void {
  for (let [k, v] of Object.entries(kv)) {
    k = ALIAS[k] ?? k; if (k === "tier") v = TIER_ALIAS[v] ?? v;
    if (!FIELDS.has(k) && k !== "rev") { issues.push(issue("error", "unknown-field", `unknown field ${k}`, r.id, line)); if (SECRET.test(`${k}=${v}`)) issues.push(issue("warn", "secret-like", "field looks secret-like (redacted)", r.id, line)); }
    else if (k === "trust") { r.trust = Number(v); if (Number.isNaN(r.trust)) issues.push(issue("error", "trust", `bad trust ${v}`, r.id, line)); }
    else if (k === "cost") { r.cost = Number(v); if (Number.isNaN(r.cost)) issues.push(issue("error", "cost", `bad cost ${v}`, r.id, line)); }
    else if (k === "supersedes") r.supersedes = v.split(",").filter(Boolean);
    else (r as unknown as Record<string, unknown>)[k] = v;
  }
}

export function parse(text: string): { records: CapriRecord[]; verbatim: string[]; issues: Issue[]; includes: string[] } {
  const records: CapriRecord[] = [], verbatim: string[] = [], issues: Issue[] = [], includes: string[] = [];
  let defaults: Record<string, string> = {};
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const s = lines[i].trim(), ln = i + 1;
    if (!s) continue;
    if (s === "===verbatim===") {
      const block: string[] = [];
      while (++i < lines.length && lines[i].trim() !== "===end===") block.push(lines[i]);
      verbatim.push(block.join("\n")); continue;
    }
    if (s.startsWith("#capri/") && !/^#capri\/1(\s|$)/.test(s)) {
      issues.push(issue("error", "version", `unsupported format version ${s.split(/\s+/)[0]}`, undefined, ln));
      continue;
    }
    if (/^#capri\/1(\s|$)/.test(s) || s.startsWith("#defaults")) {
      for (const tok of s.split(/\s+/).slice(1)) {
        const eq = tok.indexOf("=");
        if (eq > 0 && !["eol", "sha"].includes(tok.slice(0, eq)))
          defaults[tok.slice(0, eq)] = tok.slice(eq + 1);  // defaults merge
      }
      continue;
    }
    if (s.startsWith("#include")) { includes.push(s.slice(8).trim().replace(/^"|"$/g, "")); continue; }
    if (s.startsWith("#")) continue;
    if (!s.startsWith("@")) { issues.push(issue("error", "parse", "line does not start with @", undefined, ln)); continue; }
    const toks = s.split(/\s+/);
    if (toks.length < 3) { issues.push(issue("error", "parse", "record needs @id kind body", undefined, ln)); continue; }
    const r: CapriRecord = { id: toks[0].slice(1), kind: toks[1], body: "", ev: "unverified",
      trust: 0.5, scope: "global", supersedes: [], tier: "warm", cost: 0, triggers: [], line: ln };
    applyKv(r, defaults, issues, ln);
    let j = 2;
    while (j < toks.length) {
      const tok = toks[j];
      if (tok.startsWith("\\") && /^(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=\S+$|^![\w\-,]+$/.test(tok.slice(1))) {
        toks[j] = tok.slice(1); break;  // escaped body token
      }
      if (tok === "!-" || /^![\w\-äöüß,]+$/.test(tok)) {
        r.triggers = tok === "!-" ? [] : tok.slice(1).split(",").filter(Boolean);
      } else if (/^[a-z][a-z0-9_]*=\S+$/.test(tok)) {
        const key = tok.split("=")[0];
        if (FIELDS.has(key) || META_LIKE.has(key)) {
          const eq = tok.indexOf("=");
          applyKv(r, { [tok.slice(0, eq)]: tok.slice(eq + 1) }, issues, ln);
        } else break;  // timeout=30 is body, as in core
      } else break;
      j++;
    }
    r.body = toks.slice(j).join(" ");
    if (!r.cost) r.cost = r.body.length + 24;
    records.push(r);
  }
  if (verbatim.length) {  // compact ^<n> refs resolve vs first block
    const vlines = verbatim[0].split("\n");
    for (const r of records) {
      const m = /^\^(\d+)$/.exec(r.body);
      if (m && +m[1] < vlines.length) {
        r.body = vlines[+m[1]].trim().replace(/^[-* ]+/, "").trim();
        r.cost = r.body.length + 24;
      }
    }
  }
  return { records, verbatim, issues, includes };
}

export function parseJsonl(text: string): { records: CapriRecord[]; issues: Issue[] } {
  const records: CapriRecord[] = [], issues: Issue[] = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    try {
      const d = JSON.parse(line) as Partial<CapriRecord>;
      if (!d || typeof d !== "object" || Array.isArray(d)) throw new Error("record must be an object");
      if (typeof d.id !== "string" || typeof d.kind !== "string" || typeof d.body !== "string")
        throw new Error("record missing id/kind/body strings");
      for (const f of ["ev", "exp", "src", "scope", "tier", "rev"] as const)
        if (d[f] !== undefined && d[f] !== null && typeof d[f] !== "string")
          throw new Error(`${f} must be a string or null`);
      for (const f of ["supersedes", "triggers"] as const)
        if (d[f] !== undefined && !(Array.isArray(d[f]) && d[f]!.every((x) => typeof x === "string")))
          throw new Error(`${f} must be a string array`);
      for (const f of ["trust", "cost"] as const)
        if (d[f] !== undefined && !(typeof d[f] === "number" && Number.isFinite(d[f])))
          throw new Error(`${f} must be a finite number`);
      records.push({ ev: "unverified", trust: 0.5, scope: "global", supersedes: [], tier: "warm",
        triggers: [], line: i + 1, ...d, cost: d.cost || (d.body.length + 24) } as CapriRecord);
    } catch (e) { issues.push(issue("error", "jsonl", String(e), undefined, i + 1)); }
  });
  return { records, issues };
}

export function toJsonl(records: CapriRecord[]): string {
  return records.map((r) => JSON.stringify(r)).join("\n") + "\n";
}

export function validate(records: CapriRecord[], today = new Date().toISOString().slice(0, 10)): Issue[] {
  const issues: Issue[] = [], seen = new Map<string, CapriRecord>();
  for (const r of records) {
    if (seen.has(r.id)) issues.push(issue("error", "dup-id", `duplicate id ${r.id}`, r.id, r.line));
    seen.set(r.id, r);
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(r.id)) issues.push(issue("error", "id", `bad id ${r.id}`, r.id, r.line));
    if (!KINDS.has(r.kind)) issues.push(issue("error", "kind", `unknown kind ${r.kind}`, r.id, r.line));
    if (!(r.ev in EVIDENCE)) issues.push(issue("error", "ev", `unknown evidence ${r.ev}`, r.id, r.line));
    if (!(r.tier in TIERS)) issues.push(issue("error", "tier", `unknown tier ${r.tier}`, r.id, r.line));
    if (!(r.trust >= 0 && r.trust <= 1)) issues.push(issue("error", "trust", "trust outside 0..1", r.id, r.line));
    if (!(r.cost > 0)) issues.push(issue("error", "cost", "cost must be > 0", r.id, r.line));
    if (!r.body.trim()) issues.push(issue("error", "body", "empty body", r.id, r.line));
    if (!/^[\w.:*\/-]+$/.test(r.scope)) issues.push(issue("error", "scope", `bad scope ${r.scope}`, r.id, r.line));
    if (r.exp) {
      if (!validDate(r.exp)) issues.push(issue("error", "exp", `bad exp ${r.exp}`, r.id, r.line));
      else if (r.exp < today) issues.push(issue("warn", "expired", `expired ${r.exp}`, r.id, r.line));
    }
    if (r.rev && !validDate(r.rev)) issues.push(issue("error", "rev", `bad rev ${r.rev}`, r.id, r.line));
    if (r.ev === "verified" && !r.src) issues.push(issue("warn", "src", "verified without src", r.id, r.line));
    if (SECRET.test(r.body)) issues.push(issue("warn", "secret-like", "body looks secret-like (redacted)", r.id, r.line));
    if (r.supersedes.includes(r.id)) issues.push(issue("error", "supersedes", "self-supersede", r.id, r.line));
    for (const t of r.supersedes)
      if (!records.some((x) => x.id === t))
        issues.push(issue("warn", "supersedes-missing", `supersedes unknown ${t}`, r.id, r.line));
  }
  // supersedes cycle (DFS)
  const state = new Map<string, number>();
  const visit = (n: string): void => {
    state.set(n, 1);
    for (const m of seen.get(n)?.supersedes ?? []) {
      if (!seen.has(m)) continue;
      if (state.get(m) === 1) issues.push(issue("error", "supersedes-cycle", `cycle via ${n}->${m}`, n, seen.get(n)?.line ?? 0));
      else if (!state.get(m)) visit(m);
    }
    state.set(n, 2);
  };
  for (const id of seen.keys()) if (!state.get(id)) visit(id);
  return issues;
}

export function query(records: CapriRecord[], q: string, opts: QueryOpts = {}):
    Array<CapriRecord & { score: number }> {
  const budget = opts.budget ?? BUDGET_TIERS[opts.budgetTier ?? "small"];
  const k = opts.k ?? 10, today = opts.today ?? new Date().toISOString().slice(0, 10);
  if (!(k > 0) || !(budget >= 0) || (opts.maxTier !== undefined && !(opts.maxTier in TIERS))) return [];
  const qt = tokens(q); if (!qt.length) return [];
  const byId = new Map(records.map((r) => [r.id, r]));
  const graph = new Map(records.map((r) => [r.id, r.supersedes.filter((t) => byId.has(t) && t !== r.id)]));
  const cyclic = new Set<string>();
  for (const start of graph.keys()) {
    const seen = new Set<string>(), stack = [...(graph.get(start) ?? [])];
    while (stack.length) {
      const cur = stack.pop()!;
      if (cur === start) { cyclic.add(start); break; }
      if (!seen.has(cur)) { seen.add(cur); stack.push(...(graph.get(cur) ?? [])); }
    }
  }
  const superseded = new Set(records
    .filter((r) => (r.ev === "verified" || r.ev === "reported")
      && !(r.exp && (!validDate(r.exp) || r.exp < today)))
    .flatMap((r) => r.supersedes.filter((t) => {
      const tgt = byId.get(t);
      return tgt && t !== r.id && !(cyclic.has(r.id) && cyclic.has(t))
        && (EVIDENCE[r.ev] ?? 0) >= (EVIDENCE[tgt.ev] ?? 0.4)
        && !( ["g", "r"].includes(tgt.kind) && r.kind !== tgt.kind)
        && (r.scope === "global" || ["global", r.scope].includes(tgt.scope))
        && !(r.scope !== "global" && tgt.scope === "global" && opts.scope !== r.scope);
    })));
  const df = new Map<string, number>(), docs = new Map<string, string[]>();
  for (const r of records) {
    const toks = [...tokens(r.body), ...r.triggers.map((t) => t.toLowerCase())];
    docs.set(r.id, toks);
    for (const t of new Set(toks)) df.set(t, (df.get(t) ?? 0) + 1);
  }
  const n = Math.max(records.length, 1), scored: Array<{ score: number; r: CapriRecord }> = [];
  for (const r of records) {
    if (TIERS[r.tier] > TIERS[opts.maxTier ?? "cold"]) continue;
    if (opts.scope && !(r.scope === opts.scope || r.scope.startsWith(opts.scope.replace(/\/$/, "") + "/") || r.scope === "global")) continue;
    if (!opts.includeSuperseded && superseded.has(r.id)) continue;
    if (r.ev === "failed") continue;
    if (r.exp && (!validDate(r.exp) || r.exp < today)) continue;
    const toks = docs.get(r.id) ?? []; let score = 0;
    for (const t of qt) {
      const tf = toks.filter((x) => x === t).length;
      if (tf) score += Math.log(1 + (n - (df.get(t) ?? 0) + 0.5) / ((df.get(t) ?? 0) + 0.5)) * tf / (tf + 1.2);
      if (r.triggers.some((x) => x.toLowerCase() === t)) score += 1.5;
    }
    if (score <= 0) continue;
    score *= (0.5 + 0.5 * r.trust) * (EVIDENCE[r.ev] ?? 0.4);
    score *= r.tier === "hot" ? 1.2 : r.tier === "cold" ? 0.7 : 1;
    scored.push({ score, r });
  }
  const picked: typeof scored = []; let used = 0;
  for (const s of [...scored].sort((a, b) => Number(a.r.kind !== "g") - Number(b.r.kind !== "g") || b.score / Math.max(1, b.r.cost) - a.score / Math.max(1, a.r.cost))) {
    if (picked.length >= k) break;
    if (used + s.r.cost > budget) continue;
    picked.push(s); used += s.r.cost;
  }
  return picked.sort((a, b) => Number(a.r.kind !== "g") - Number(b.r.kind !== "g") || b.score - a.score)
    .map(({ score, r }) => ({ ...r, score: Math.round(score * 1e4) / 1e4 }));
}

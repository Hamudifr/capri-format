// Capri micro-SDK (TypeScript, zero deps). MIT License, copyright (c) 2026 Hamudifr.
// .capri/1 + budget tiers / trust / supersedes / scope / JSONL / header defaults.
// Semantics mirror ../python and the core SDK where feasible: strict header
// (tab ok, first/once, eol/sha), compact trigger inheritance, negative
// triggers + query negation, escaped body tokens, byte-exact verbatim.
// Single-char terms/triggers match (stopwords excepted); matching folds
// NFC + casefold (ß->ss, ς->σ, ligatures) + Nd digits -> ASCII, mirroring
// ../python; scope is a glob (`*`/`?` within a segment, `**` across
// segments, concrete scope = prefix, parent + global records visible);
// default cost = 24 + body length in Unicode code points (not UTF-16 units).
export type Tier = "hot" | "warm" | "cold";
export interface CapriRecord {
  id: string; kind: string; body: string; ev: string; exp?: string; src?: string;
  trust: number; trustTier?: string; scope: string; supersedes: string[]; tier: Tier;
  cost: number; rev?: string; triggers: string[]; neg: string[]; line: number;
}
export interface Issue { level: "error" | "warn"; code: string; message: string; id?: string; line: number }
export interface QueryOpts {
  k?: number; budget?: number; budgetTier?: keyof typeof BUDGET_TIERS;
  scope?: string; maxTier?: Tier | "L1" | "L2" | "L3" | "L4";
  includeSuperseded?: boolean; includeExpired?: boolean; includeFailed?: boolean;
  today?: string;
}
export const KINDS = new Set(["r", "g", "s", "t", "p", "f", "d", "q"]);
export const EVIDENCE: Record<string, number> = {
  verified: 1, reported: 0.8, inferred: 0.6, unverified: 0.4, waived: 0.2, failed: 0,
};
export const TIERS: Record<Tier, number> = { hot: 0, warm: 1, cold: 2 };
export const BUDGET_TIERS = { tiny: 500, small: 2000, medium: 8000, large: 32000 } as const;
const MAX_TEXT = 10_000_000, MAX_LINE = 100_000, MAX_RECORDS = 100_000;
const TRUST_TIERS = new Set(["system", "repo", "user", "external"]);
const SECRET = /(AKIA[0-9A-Z]{16}|-----BEGIN|ghp_[A-Za-z0-9]{20,}|(api[_-]?key|secret|password|token)\s*[:=]\s*\S+)/i;
const STOP = new Set("the a an and or of to in is are for on with without when what how this that it be as at by from der die das und oder ist im am ein eine mit für von zu den dem des".split(" "));
const META_LIKE = new Set("confidence expires expiry evidence source trigger triggers priority prio author namespace supersede authority status sensitivity hash lang valid_until until".split(" "));
const TIER_ALIAS: Record<string, string> = { L1: "hot", L2: "warm", L3: "warm", L4: "cold" };
const HEADER_FIELDS = new Set(["src", "ev", "exp", "conf", "trust", "scope", "tier", "cost", "rev"]);
const FIELD_RE = /^(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=(\S+)$/;
const FIELDLIKE_RE = /^[a-z][a-z0-9_]*=\S+$/;
const TRIG_RE = /^!([\p{L}\p{N}_\-äöüß,]+|-)$/u;
const REF_RE = /^\^(\d+)$/;
const FLOAT_RE = /^-?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/;
const INT_RE = /^-?\d+$/;

export function validDate(s: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s); if (!m) return false;
  const [y, mo, d] = [+m[1], +m[2], +m[3]];
  if (y < 1 || mo < 1 || mo > 12 || d < 1) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  return d <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
}
// Matching fold (stored text/ids/scopes stay exact): NFC, casefold
// approximation of Python str.casefold (ß->ss, final sigma, ligatures,
// micro sign, long s; exotic Greek ypogegrammeni expansions not covered),
// Nd digits -> ASCII value (zero-starts table shared with ../python).
const ND_ZERO = [0x30,0x660,0x6f0,0x7c0,0x966,0x9e6,0xa66,0xae6,0xb66,0xbe6,
  0xc66,0xce6,0xd66,0xde6,0xe50,0xed0,0xf20,0x1040,0x1090,0x17e0,0x1810,
  0x1946,0x19d0,0x1a80,0x1a90,0x1b50,0x1bb0,0x1c40,0x1c50,0xa620,0xa8d0,
  0xa900,0xa9d0,0xa9f0,0xaa50,0xabf0,0xff10,0x104a0,0x10d30,0x11066,0x110f0,
  0x11136,0x111d0,0x112f0,0x11450,0x114d0,0x11650,0x116c0,0x11730,0x118e0,
  0x11950,0x11c50,0x11d50,0x11da0,0x11f50,0x16a60,0x16ac0,0x16b50,0x1d7ce,
  0x1d7d8,0x1d7e2,0x1d7ec,0x1d7f6,0x1e140,0x1e2f0,0x1e4f0,0x1e950,0x1fbf0];
const CASEFOLD_EXTRA: Record<string, string> = {
  "ß": "ss", "ς": "σ", "µ": "μ", "ſ": "s",
  "ﬀ": "ff", "ﬁ": "fi", "ﬂ": "fl", "ﬃ": "ffi", "ﬄ": "ffl", "ﬅ": "st", "ﬆ": "st",
};
export function fold(s: string): string {
  return s.normalize("NFC").toLowerCase()
    .replace(/[ßςµſﬀ-ﬆ]/g, (c) => CASEFOLD_EXTRA[c] ?? c)
    .normalize("NFC")
    .replace(/\p{Nd}/gu, (c) => {
      const cp = c.codePointAt(0)!;
      if (cp < 0x80) return c;
      for (const z of ND_ZERO) if (cp >= z && cp <= z + 9) return String(cp - z);
      return c;  // Nd added after the shared table: left exact, both SDKs
    });
}
const tokens = (s: string): string[] =>
  (fold(s).match(/[\p{L}\p{N}]+/gu) ?? []).filter((w) => !STOP.has(w));
// Default cost: 24 + body length in Unicode code points (not UTF-16 code
// units, not bytes, not grapheme clusters): "café \u{1F600}" = 6 -> 30.
const codePoints = (s: string): number => [...s].length;
const defaultCost = (body: string): number => codePoints(body) + 24;
// Scope glob (core parity): `/`-joined segments of letters/numbers/`_`/`.`/
// `-`/`*`/`?`; `**` only as a whole segment; no empty/`.`/`..` segment;
// <=200 code points, <=32 segments.
function validScope(s: string): boolean {
  if (!s || codePoints(s) > 200) return false;
  const segs = s.split("/");
  return segs.length <= 32 && segs.every((seg) => seg && seg !== "." &&
    seg !== ".." && (!seg.includes("**") || seg === "**") &&
    /^[\p{L}\p{N}_.*?-]+$/u.test(seg));
}
function segMatch(pat: string, seg: string): boolean {
  const p = [...pat], v = [...seg];  // code points: ? = one code point
  let dp = [true, ...v.map(() => false)];
  for (const pc of p) {
    const ndp = [dp[0] && pc === "*"];
    v.forEach((sc, j) => {
      ndp.push(pc === "*" ? dp[j + 1] || ndp[j]
                          : dp[j] && (pc === "?" || pc === sc));
    });
    dp = ndp;
  }
  return dp[v.length];
}
function segOverlap(pat: string, other: string): boolean {
  const p = [...pat], q = [...other];
  let dp = q.map((_, j) => q.slice(0, j + 1).every((c) => c === "*"));
  dp.unshift(true);
  p.forEach((pc, i) => {
    const ndp = [p.slice(0, i + 1).every((c) => c === "*")];
    q.forEach((qc, j) => {
      ndp.push(pc === "*" || qc === "*" ? dp[j + 1] || ndp[j]
        : dp[j] && (pc === "?" || qc === "?" || pc === qc));
    });
    dp = ndp;
  });
  return dp[q.length];
}
function scopeOverlap(a: string, b: string): boolean {
  if (!validScope(a) || !validScope(b)) return a === b;
  const p = a.split("/"), q = b.split("/");
  let dp = q.map((_, j) => q.slice(0, j + 1).every((s) => s === "**"));
  dp.unshift(true);
  p.forEach((ps, i) => {
    const ndp = [p.slice(0, i + 1).every((s) => s === "**")];
    q.forEach((qs, j) => {
      ndp.push(ps === "**" || qs === "**" ? dp[j + 1] || ndp[j]
                                          : dp[j] && segOverlap(ps, qs));
    });
    dp = ndp;
  });
  return dp[q.length];
}
function scopeCovers(pat: string, other: string): boolean {
  // Every concrete scope matching `other` also matches `pat`. A concrete
  // pat also covers descendants (legacy prefix); a glob covers exactly
  // what it matches (`repo/*` !cover `repo/capri/sub`, `repo/**` does).
  if (pat === "global") return true;
  if (!validScope(pat) || !validScope(other)) return pat === other;
  const p = pat.split("/");
  if (!pat.includes("*") && !pat.includes("?")) p.push("**");
  const q = other.split("/");
  let dp = p.map((_, i) => p.slice(i).every((s) => s === "**"));
  dp.push(true);
  for (let j = q.length - 1; j >= 0; j--) {
    const ndp = new Array<boolean>(p.length + 1).fill(false);
    for (let i = p.length - 1; i >= 0; i--) {
      if (p[i] === "**") ndp[i] = dp[i] || ndp[i + 1];
      else if (q[j] === "**") ndp[i] = false;
      else {
        const segOk = !q[j].includes("*") && !q[j].includes("?")
          ? segMatch(p[i], q[j]) : p[i] === "*" || p[i] === q[j];
        ndp[i] = segOk && dp[i + 1];
      }
    }
    dp = ndp;
  }
  return dp[0];
}
// Visible under a query scope: global always; a parent record scope
// (record `repo`, query `repo/capri`) applies to its descendants, and a
// descendant record is visible from its parent query (legacy prefix);
// glob record scopes match/overlap the query. Siblings stay hidden.
const scopeVisible = (queryScope: string, recordScope: string): boolean =>
  recordScope === "global" || scopeOverlap(recordScope, queryScope) ||
  scopeCovers(queryScope, recordScope) ||
  scopeCovers(recordScope, queryScope);
const issue = (level: Issue["level"], code: string, message: string,
               id: string | undefined, line: number): Issue => ({ level, code, message, id, line });

function needsEscape(tok: string): boolean {
  for (;;) {
    if (FIELD_RE.test(tok) || TRIG_RE.test(tok) || REF_RE.test(tok)) return true;
    if (FIELDLIKE_RE.test(tok) && META_LIKE.has(tok.split("=")[0])) return true;
    if (tok.startsWith("\\")) { tok = tok.slice(1); continue; }
    return false;
  }
}
function splitTriggers(parts: string[]): [string[], string[]] {
  const trig: string[] = [], neg: string[] = [];
  for (const p of parts) {
    if (!p) continue;
    if (p.startsWith("-") && p.length > 1) neg.push(p.slice(1));
    else if (p !== "-") trig.push(p);
  }
  return [trig, neg];
}
type FieldVal = string | number | string[];
function convertField(k: string, v: string, issues: Issue[],
                      id: string | undefined, line: number): [string, FieldVal] | null {
  if (k === "conf" || k === "trust") {
    if (k === "trust" && TRUST_TIERS.has(v)) return ["trustTier", v];
    if (!FLOAT_RE.test(v) || !Number.isFinite(Number(v))) {
      issues.push(issue("error", "trust", `bad trust ${v}`, id, line)); return null;
    }
    return ["trust", Number(v)];
  }
  if (k === "cost") {
    if (!INT_RE.test(v) || Math.abs(Number(v)) > 1e15) {
      issues.push(issue("error", "cost", `bad cost ${v}`, id, line)); return null;
    }
    return ["cost", Number(v)];
  }
  if (k === "supersedes" || k === "sup") {
    const parts = v.split(",");
    if (parts.includes(""))
      issues.push(issue("error", "supersedes", "empty supersedes entry", id, line));
    return ["supersedes", parts.filter(Boolean)];
  }
  if (k === "tier") return ["tier", Object.hasOwn(TIER_ALIAS, v) ? TIER_ALIAS[v] : v];
  if (k === "review") return ["rev", v];
  return [k, v];
}
function canonOf(k: string, v: string): string {
  if (k === "trust" && TRUST_TIERS.has(v)) return "trustTier";
  if (k === "conf" || k === "trust") return "trust";
  if (k === "sup" || k === "supersedes") return "supersedes";
  if (k === "rev" || k === "review") return "rev";
  return k;
}
function headerTokens(toks: string[], allowed: Set<string>, issues: Issue[], line: number):
    { defaults: Record<string, FieldVal>; eol?: number; sha?: string } {
  const defaults: Record<string, FieldVal> = {}, seen = new Set<string>();
  let eol: number | undefined, sha: string | undefined;
  for (const tok of toks) {
    const eq = tok.indexOf("=");
    if (eq < 0) { issues.push(issue("error", "header", `bad header token ${tok}`, undefined, line)); continue; }
    const k = tok.slice(0, eq), v = tok.slice(eq + 1);
    if (seen.has(k)) { issues.push(issue("error", "header", `duplicate header field ${k}`, undefined, line)); continue; }
    seen.add(k);
    if (!v) { issues.push(issue("error", "header", `empty header field ${k}`, undefined, line)); continue; }
    if (k === "eol" && allowed.has("eol")) {
      if (v === "0" || v === "1") eol = Number(v);
      else issues.push(issue("error", "header", `bad eol ${v}`, undefined, line));
      continue;
    }
    if (k === "sha" && allowed.has("sha")) {
      if (/^[0-9a-f]{12}$/.test(v)) sha = v;
      else issues.push(issue("error", "header", `bad sha ${v}`, undefined, line));
      continue;
    }
    if (!allowed.has(k)) {
      issues.push(issue("error", "header", `bad header field ${k}`, undefined, line)); continue;
    }
    const cv = convertField(k, v, issues, undefined, line);
    if (cv) defaults[cv[0]] = cv[1];
  }
  return { defaults, eol, sha };
}

// SHA-256 (FIPS 180-4), pure TS so the header sha= drift check needs no deps.
function sha256Hex(text: string): string {
  const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const bytes = new TextEncoder().encode(text);
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  padded.set(bytes); padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32));
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const w = new Uint32Array(64), rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >>> 3);
      const s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
    }
    const add = [a,b,c,d,e,f,g,h];
    for (let i = 0; i < 8; i++) H[i] = (H[i] + add[i]) >>> 0;
  }
  return H.map((x) => x.toString(16).padStart(8, "0")).join("");
}

export function parse(text: string): { records: CapriRecord[]; verbatim: string[]; issues: Issue[]; includes: string[] } {
  const records: CapriRecord[] = [], verbatim: string[] = [], issues: Issue[] = [], includes: string[] = [];
  if (text.length > MAX_TEXT) {
    issues.push(issue("error", "limit", `input too large > ${MAX_TEXT} chars`, undefined, 0));
    return { records, verbatim, issues, includes };
  }
  let defaults: Record<string, FieldVal> = {};
  let compact = false, headerSeen = false, eol = 0, hsha: string | undefined;
  let prevTrig: string[] = [], prevNeg: string[] = [];
  let verb: string[] | null = null, verbDiscard = false, verbDone = false;
  let limitReported = false;
  const costExplicit: boolean[] = [];
  const lines = text.split("\n");  // \n only: CRLF stays byte-exact in verbatim
  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx], ln = idx + 1;
    if (raw.length > MAX_LINE) {
      issues.push(issue("error", "limit", `line too large > ${MAX_LINE} chars`, undefined, ln));
      if (verb === null) continue;
    }
    if (verb !== null) {
      if (raw === "===end===" || raw === "===end===\r") {
        if (!verbDiscard) { verbatim.push(verb.join("\n") + (eol ? "\n" : "")); verbDone = true; }
        verb = null; continue;
      }
      verb.push(/^\\+===end===\r?$/.test(raw) ? raw.slice(1) : raw);
      continue;
    }
    if (raw === "===verbatim===" || raw === "===verbatim===\r") {
      verb = []; verbDiscard = verbDone;
      if (verbDone) issues.push(issue("error", "verbatim", "multiple verbatim blocks", undefined, ln));
      continue;
    }
    const s = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (/^#capri\/1(\s|$)/.test(s)) {
      if (records.length || verbDone) {
        issues.push(issue("error", "header", "misplaced header", undefined, ln)); continue;
      }
      if (headerSeen) {
        issues.push(issue("error", "header", "duplicate header", undefined, ln)); continue;
      }
      headerSeen = compact = true;
      const h = headerTokens(s.split(/\s+/).slice(1),
        new Set([...HEADER_FIELDS, "eol", "sha"]), issues, ln);
      defaults = { ...defaults, ...h.defaults };
      if (h.eol !== undefined) eol = h.eol;
      if (h.sha !== undefined) hsha = h.sha;
      continue;
    }
    if (s.startsWith("#capri/")) {
      issues.push(issue("error", "version",
        `unsupported format version ${s.split(/\s+/)[0]}`, undefined, ln));
      continue;
    }
    if (/^#defaults(\s|$)/.test(s)) {
      const h = headerTokens(s.split(/\s+/).slice(1),
        new Set([...HEADER_FIELDS, "supersedes", "sup"]), issues, ln);
      defaults = { ...defaults, ...h.defaults };
      continue;
    }
    if (/^#include(\s|$)/.test(s)) {
      let rest = s.slice(8).trim();
      if (rest.length >= 2 && rest.startsWith('"') && rest.endsWith('"'))
        rest = rest.slice(1, -1);
      if (rest) includes.push(rest);
      else issues.push(issue("error", "include", "empty #include", undefined, ln));
      continue;
    }
    if (!s.trim() || s.startsWith("#")) continue;
    const m = /^@(\S+)\s+([a-z])\s+(.*)$/.exec(s);
    if (!m) { issues.push(issue("error", "parse", "unparsed line", undefined, ln)); continue; }
    const [, rid, kind, rest] = m;
    const explicit: Record<string, FieldVal> = {}, seen = new Set<string>();
    let trigSeen = false, trig: string[] = [], neg: string[] = [], pos = 0;
    for (const tm of rest.matchAll(/\S+/g)) {
      const tok = tm[0], start = tm.index;
      if (tok.startsWith("\\") && needsEscape(tok.slice(1))) { pos = start + 1; break; }
      const fm = FIELD_RE.exec(tok);
      if (fm) {
        const canon = canonOf(fm[1], fm[2]);
        if (seen.has(canon))
          issues.push(issue("error", "duplicate-field", `duplicate meta ${canon}`, rid, ln));
        else {
          seen.add(canon);
          const cv = convertField(fm[1], fm[2], issues, rid, ln);
          if (cv) explicit[cv[0]] = cv[1];
        }
      } else if (FIELDLIKE_RE.test(tok) && META_LIKE.has(tok.split("=")[0])) {
        issues.push(issue("error", "unknown-field", `unknown field ${tok.split("=")[0]}`, rid, ln));
        if (SECRET.test(tok))
          issues.push(issue("warn", "secret-like", "field looks secret-like (redacted)", rid, ln));
        pos = start; break;  // never silently drop the token from the body
      } else if (FIELDLIKE_RE.test(tok)) { pos = start; break; }
      else if (TRIG_RE.test(tok)) {
        if (trigSeen)
          issues.push(issue("error", "duplicate-field", "duplicate meta !", rid, ln));
        else {
          trigSeen = true;
          [trig, neg] = tok === "!-" ? [[], []] : splitTriggers(tok.slice(1).split(","));
        }
      } else { pos = start; break; }
      pos = start + tok.length;
    }
    const body = rest.slice(pos).trim();
    const r: CapriRecord = { id: rid, kind, body, ev: "unverified", trust: 0.5,
      scope: "global", supersedes: [], tier: "warm", cost: 0, triggers: [], neg: [], line: ln };
    for (const [k, v] of Object.entries(defaults))
      (r as unknown as Record<string, unknown>)[k] = Array.isArray(v) ? [...v] : v;
    for (const [k, v] of Object.entries(explicit))
      (r as unknown as Record<string, unknown>)[k] = v;
    if (trigSeen) { r.triggers = trig; r.neg = neg; prevTrig = [...trig]; prevNeg = [...neg]; }
    else if (compact) { r.triggers = [...prevTrig]; r.neg = [...prevNeg]; }
    const explicitCost = "cost" in explicit || "cost" in defaults;
    if (!explicitCost) r.cost = defaultCost(body);
    if (records.length >= MAX_RECORDS) {
      if (!limitReported) {
        limitReported = true;
        issues.push(issue("error", "limit", "too many records", undefined, ln));
      }
      continue;
    }
    records.push(r); costExplicit.push(explicitCost);
  }
  if (verb !== null)
    issues.push(issue("error", "verbatim", "unterminated verbatim block", undefined, 0));
  if (hsha && (!verbatim.length || sha256Hex(verbatim[0]).slice(0, 12) !== hsha))
    issues.push(issue("error", "src-drift", "verbatim hash mismatch", undefined, 0));
  if (verbatim.length) {
    let vlines = verbatim[0].split("\n");
    if (eol && vlines[vlines.length - 1] === "") vlines = vlines.slice(0, -1);
    records.forEach((r, i) => {
      const m = REF_RE.exec(r.body);
      if (m && m[1].length <= 9 && +m[1] < vlines.length) {
        r.body = vlines[+m[1]].trim().replace(/^[-* ]+/, "").trim();
        if (!costExplicit[i]) r.cost = defaultCost(r.body);
      }
    });
  }
  return { records, verbatim, issues, includes };
}

function checkSurrogates(obj: unknown): void {
  if (typeof obj === "string") {
    for (let i = 0; i < obj.length; i++) {
      const c = obj.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const n = obj.charCodeAt(i + 1);
        if (!(n >= 0xdc00 && n <= 0xdfff)) throw new Error("lone surrogate in JSON string");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error("lone surrogate in JSON string");
    }
  } else if (Array.isArray(obj)) obj.forEach(checkSurrogates);
  else if (obj && typeof obj === "object")
    for (const [k, v] of Object.entries(obj)) { checkSurrogates(k); checkSurrogates(v); }
}

export function parseJsonl(text: string): { records: CapriRecord[]; issues: Issue[] } {
  const records: CapriRecord[] = [], issues: Issue[] = [];
  if (text.length > MAX_TEXT) {
    issues.push(issue("error", "limit", `input too large > ${MAX_TEXT} chars`, undefined, 0));
    return { records, issues };
  }
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    if (line.length > MAX_LINE) {
      issues.push(issue("error", "limit", "line too large", undefined, i + 1)); continue;
    }
    try {
      const d = JSON.parse(line) as Record<string, unknown>;
      checkSurrogates(d);
      if (!d || typeof d !== "object" || Array.isArray(d))
        throw new Error("record must be an object");
      // aliases: conf wins over numeric trust; sup/review; trust=<keyword>;
      // trust_tier (python/go/rust spelling) and trustTier (TS) both read.
      // Conflicting spellings, or an unknown tier, fail closed (issue,
      // record dropped): silently dropping `external` would let an
      // untrusted gate supersede.
      const tierVals = [d.trustTier, d.trust_tier]
        .filter((v) => v !== undefined && v !== null);
      if (tierVals.length > 1 && tierVals[0] !== tierVals[1])
        throw new Error("conflicting trustTier/trust_tier");
      if (tierVals.length) d.trustTier = tierVals[0];
      delete d.trust_tier;
      if ("conf" in d) {
        if (typeof d.trust === "string") {
          if (d.trustTier !== undefined && d.trustTier !== d.trust)
            throw new Error("conflicting trust/trustTier");
          d.trustTier = d.trust;
        }
        d.trust = d.conf;
      }
      if ("sup" in d && !("supersedes" in d)) d.supersedes = d.sup;
      if ("review" in d && !("rev" in d)) d.rev = d.review;
      if (typeof d.trust === "string") {
        if (!TRUST_TIERS.has(d.trust)) throw new Error(`bad trust ${d.trust}`);
        if (d.trustTier !== undefined && d.trustTier !== d.trust)
          throw new Error("conflicting trust/trustTier");
        d.trustTier = d.trust;
        delete d.trust;
      }
      if (d.trustTier !== undefined && d.trustTier !== null &&
          (typeof d.trustTier !== "string" || !TRUST_TIERS.has(d.trustTier)))
        throw new Error(`bad trust tier ${String(d.trustTier)}`);
      for (const f of ["id", "kind", "body"])
        if (typeof d[f] !== "string") throw new Error(`${f} must be a string`);
      for (const f of ["ev", "scope", "tier"])
        if (f in d && typeof d[f] !== "string") throw new Error(`${f} must be a string`);
      for (const f of ["exp", "src", "rev", "trustTier"])
        if (d[f] !== undefined && d[f] !== null && typeof d[f] !== "string")
          throw new Error(`${f} must be a string or null`);
      const strList = (f: string): string[] | undefined => {
        if (!(f in d)) return undefined;
        const v = d[f];
        if (typeof v === "string") return v.split(",").filter(Boolean);
        if (Array.isArray(v) && v.every((x) => typeof x === "string")) return [...v];
        throw new Error(`${f} must be a list of strings`);
      };
      const supersedes = strList("supersedes"), triggersIn = strList("triggers"),
            negIn = strList("neg");
      if ("trust" in d && !(typeof d.trust === "number" && Number.isFinite(d.trust)))
        throw new Error("trust must be a finite number");
      if ("cost" in d && !(typeof d.cost === "number" && Number.isInteger(d.cost) && Math.abs(d.cost) <= 1e15))
        throw new Error("cost must be an integer");
      if ("line" in d && !(typeof d.line === "number" && Number.isInteger(d.line) && d.line >= 0))
        throw new Error("line must be a non-negative integer");
      const [trig, negFromTrig] = splitTriggers(triggersIn ?? []);
      const body = d.body as string;
      const r: CapriRecord = {
        id: d.id as string, kind: d.kind as string, body,
        ev: (d.ev as string) ?? "unverified",
        trust: (d.trust as number) ?? 0.5,
        scope: (d.scope as string) ?? "global",
        supersedes: supersedes ?? [],
        tier: ((typeof d.tier === "string" && Object.hasOwn(TIER_ALIAS, d.tier)
          ? TIER_ALIAS[d.tier] : d.tier) ?? "warm") as Tier,
        cost: "cost" in d ? (d.cost as number) : defaultCost(body),
        triggers: trig,
        neg: [...(negIn ?? []).map((x) => x.startsWith("-") && x.length > 1 ? x.slice(1) : x),
              ...negFromTrig],
        line: i + 1,
      };
      if (d.exp != null) r.exp = d.exp as string;
      if (d.src != null) r.src = d.src as string;
      if (d.rev != null) r.rev = d.rev as string;
      if (d.trustTier != null) r.trustTier = d.trustTier as string;
      if (records.length >= MAX_RECORDS) {
        issues.push(issue("error", "limit", "too many records", undefined, i + 1));
        break;
      }
      records.push(r);
    } catch (e) { issues.push(issue("error", "jsonl", String(e), undefined, i + 1)); }
  }
  return { records, issues };
}

export function toJsonl(records: CapriRecord[]): string {
  return records.map((r) => {
    if (!Number.isFinite(r.trust)) throw new Error("trust must be finite to serialize");
    if (!Number.isInteger(r.cost)) throw new Error("cost must be an integer to serialize");
    checkSurrogates(r);
    return JSON.stringify({
      id: r.id, kind: r.kind, body: r.body, ev: r.ev,
      exp: r.exp ?? null, src: r.src ?? null, rev: r.rev ?? null,
      trust: r.trust, trustTier: r.trustTier ?? null, scope: r.scope,
      supersedes: r.supersedes, tier: r.tier, cost: r.cost,
      triggers: r.triggers, neg: r.neg, line: r.line,
    });
  }).join("\n") + "\n";
}

function graphOf(records: CapriRecord[]): Map<string, string[]> {
  const ids = new Set(records.map((r) => r.id));
  const graph = new Map<string, string[]>([...ids].map((i) => [i, []]));
  const seenEdges = new Set<string>();
  for (const r of records)
    for (const t of r.supersedes) {
      const key = r.id + "\0" + t;
      if (ids.has(t) && t !== r.id && !seenEdges.has(key)) {
        seenEdges.add(key);
        graph.get(r.id)!.push(t);
      }
    }
  return graph;
}
function cyclicNodes(graph: Map<string, string[]>): Set<string> {
  // Iterative Kosaraju, O(N+E): nodes in an SCC of size > 1.
  const visited = new Set<string>(), order: string[] = [];
  for (const start of graph.keys()) {
    if (visited.has(start)) continue;
    visited.add(start);
    const stack: Array<[string, number]> = [[start, 0]];
    while (stack.length) {
      const [node, i] = stack[stack.length - 1];
      const edges = graph.get(node)!;
      if (i < edges.length) {
        stack[stack.length - 1] = [node, i + 1];
        if (!visited.has(edges[i])) { visited.add(edges[i]); stack.push([edges[i], 0]); }
      } else { order.push(node); stack.pop(); }
    }
  }
  const rev = new Map<string, string[]>([...graph.keys()].map((i) => [i, []]));
  for (const [a, bs] of graph) for (const b of bs) rev.get(b)!.push(a);
  const cyclic = new Set<string>(), assigned = new Set<string>();
  for (let oi = order.length - 1; oi >= 0; oi--) {
    const start = order[oi];
    if (assigned.has(start)) continue;
    const comp: string[] = [], stack = [start];
    assigned.add(start);
    while (stack.length) {
      const node = stack.pop()!;
      comp.push(node);
      for (const nxt of rev.get(node)!)
        if (!assigned.has(nxt)) { assigned.add(nxt); stack.push(nxt); }
    }
    if (comp.length > 1) comp.forEach((c) => cyclic.add(c));
  }
  return cyclic;
}

export function validate(records: CapriRecord[],
                         today = new Date().toISOString().slice(0, 10)): Issue[] {
  const issues: Issue[] = [], seen = new Set<string>(), ids = new Set(records.map((r) => r.id));
  for (const r of records) {
    if (seen.has(r.id)) issues.push(issue("error", "dup-id", `duplicate id ${r.id}`, r.id, r.line));
    seen.add(r.id);
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(r.id))
      issues.push(issue("error", "id", `bad id ${r.id}`, r.id, r.line));
    if (!KINDS.has(r.kind)) issues.push(issue("error", "kind", `unknown kind ${r.kind}`, r.id, r.line));
    if (!Object.hasOwn(EVIDENCE, r.ev)) issues.push(issue("error", "ev", `unknown evidence ${r.ev}`, r.id, r.line));
    if (!Object.hasOwn(TIERS, r.tier)) issues.push(issue("error", "tier", `unknown tier ${r.tier}`, r.id, r.line));
    if (!(Number.isFinite(r.trust) && r.trust >= 0 && r.trust <= 1))
      issues.push(issue("error", "trust", "trust outside 0..1", r.id, r.line));
    if (r.trustTier !== undefined && !TRUST_TIERS.has(r.trustTier))
      issues.push(issue("error", "trust", `bad trust tier ${r.trustTier}`, r.id, r.line));
    if (r.trustTier === "external" && (r.kind === "g" || r.kind === "r"))
      issues.push(issue("error", "trust", "untrusted policy", r.id, r.line));
    if (!(Number.isInteger(r.cost) && r.cost > 0))
      issues.push(issue("error", "cost", "cost must be > 0", r.id, r.line));
    if (REF_RE.test(r.body)) issues.push(issue("error", "ref", `bad ref ${r.body}`, r.id, r.line));
    else if (!r.body.trim()) issues.push(issue("error", "body", "empty body", r.id, r.line));
    if (!validScope(r.scope))
      issues.push(issue("error", "scope", `bad scope ${r.scope}`, r.id, r.line));
    if (r.exp) {
      if (!validDate(r.exp)) issues.push(issue("error", "exp", `bad exp ${r.exp}`, r.id, r.line));
      else if (r.exp < today) issues.push(issue("warn", "expired", `expired ${r.exp}`, r.id, r.line));
    }
    if (r.rev && !validDate(r.rev))
      issues.push(issue("error", "rev", `bad rev ${r.rev}`, r.id, r.line));
    if (r.ev === "verified" && !r.src)
      issues.push(issue("warn", "src", "verified without src", r.id, r.line));
    if (SECRET.test(r.body))
      issues.push(issue("warn", "secret-like", "body looks secret-like (redacted)", r.id, r.line));
    for (const t of r.supersedes) {
      if (!t) issues.push(issue("error", "supersedes", "empty supersedes entry", r.id, r.line));
      else if (t === r.id) issues.push(issue("error", "supersedes", "self-supersede", r.id, r.line));
      else if (!ids.has(t))
        issues.push(issue("warn", "supersedes-missing", `supersedes unknown ${t}`, r.id, r.line));
    }
    for (const t of [...r.triggers, ...(r.neg ?? [])])
      if (!/^[\p{L}\p{N}_\-äöüß]+$/u.test(t))
        issues.push(issue("error", "trigger", `bad trigger ${t}`, r.id, r.line));
  }
  // Supersedes cycles: iterative DFS, one issue per back edge, O(N+E).
  const graph = graphOf(records);
  const lineOf = new Map<string, number>();
  for (const r of records) if (!lineOf.has(r.id)) lineOf.set(r.id, r.line);
  const color = new Map<string, number>();
  for (const start of graph.keys()) {
    if (color.get(start)) continue;
    color.set(start, 1);
    const path = [start], pathPos = new Map([[start, 0]]),
          stack: Array<[string, number]> = [[start, 0]];
    while (stack.length) {
      const [node, i] = stack[stack.length - 1];
      const edges = graph.get(node)!;
      if (i < edges.length) {
        stack[stack.length - 1] = [node, i + 1];
        const nxt = edges[i];
        if (color.get(nxt) === 1) {
          const cyc = [...path.slice(pathPos.get(nxt)), nxt];
          issues.push(issue("error", "supersedes-cycle", `cycle: ${cyc.join("->")}`,
                            node, lineOf.get(node) ?? 0));
        } else if (!color.get(nxt)) {
          color.set(nxt, 1); pathPos.set(nxt, path.length);
          path.push(nxt); stack.push([nxt, 0]);
        }
      } else { color.set(node, 2); path.pop(); pathPos.delete(node); stack.pop(); }
    }
  }
  return issues;
}

export function query(records: CapriRecord[], q: string, opts: QueryOpts = {}):
    Array<CapriRecord & { score: number }> {
  const k = opts.k ?? 10;
  if (!Number.isInteger(k) || k < 0) return [];
  if (opts.budget !== undefined && !(Number.isInteger(opts.budget) && opts.budget >= 0))
    return [];
  if (opts.budgetTier !== undefined && !Object.hasOwn(BUDGET_TIERS, opts.budgetTier)) return [];
  const budget = opts.budget ?? BUDGET_TIERS[opts.budgetTier ?? "small"];
  const maxTierName = (opts.maxTier && Object.hasOwn(TIER_ALIAS, opts.maxTier)
    ? TIER_ALIAS[opts.maxTier] : opts.maxTier) ?? "cold";
  if (!Object.hasOwn(TIERS, maxTierName)) return [];
  const maxTier = TIERS[maxTierName as Tier];
  const today = opts.today ?? new Date().toISOString().slice(0, 10);
  if (!validDate(today)) return [];
  const scope = opts.scope ? opts.scope.replace(/\/+$/, "") || undefined : undefined;
  if (scope !== undefined && !validScope(scope)) return [];
  if (k === 0 || budget === 0) return [];
  const negq = new Set([...fold(q).matchAll(/(?:^|\s)-([\p{L}\p{N}]+)/gu)]
    .map((m) => m[1]).filter((w) => !STOP.has(w)));
  const qt = [...new Set(tokens(q).filter((t) => !negq.has(t)))];
  if (!qt.length) return [];
  const qset = new Set(qt);
  const byId = new Map(records.map((r) => [r.id, r]));
  const cyclic = cyclicNodes(graphOf(records));
  const superseded = new Set<string>();
  if (!opts.includeSuperseded) {
    for (const r of records) {
      if (r.ev !== "verified" && r.ev !== "reported") continue;
      // external (or unknown/bogus) trust tier never retires a record,
      // gates included; only system/repo/user/absent may supersede.
      if (r.trustTier !== undefined && r.trustTier !== null &&
          !["system", "repo", "user"].includes(r.trustTier)) continue;
      if (r.exp && (!validDate(r.exp) || r.exp < today)) continue;
      for (const t of r.supersedes) {
        const tgt = byId.get(t);
        if (!tgt || t === r.id) continue;
        if (cyclic.has(r.id) && cyclic.has(t)) continue;
        if ((EVIDENCE[r.ev] ?? 0) <
            (Object.hasOwn(EVIDENCE, tgt.ev) ? EVIDENCE[tgt.ev] : 0)) continue;
        if ((tgt.kind === "g" || tgt.kind === "r") && r.kind !== tgt.kind) continue;
        if (r.scope !== "global" && tgt.scope !== "global" &&
            !scopeCovers(r.scope, tgt.scope)) continue;
        if (r.scope !== "global" && tgt.scope === "global" &&
            !(scope && scopeCovers(r.scope, scope))) continue;
        superseded.add(t);
      }
    }
  }
  const df = new Map<string, number>();
  const docs = records.map((r) => {
    const counts = new Map<string, number>();
    for (const t of tokens(r.body)) counts.set(t, (counts.get(t) ?? 0) + 1);
    const trigParts = new Set(r.triggers.flatMap(
      (t) => fold(t).split("-").filter((p) => p)));
    const negParts = new Set((r.neg ?? []).flatMap(
      (t) => fold(t).split("-").filter((p) => p)));
    for (const t of new Set([...counts.keys(), ...trigParts]))
      df.set(t, (df.get(t) ?? 0) + 1);
    return { counts, trigParts, negParts };
  });
  const n = Math.max(records.length, 1);
  const scored: Array<{ score: number; idx: number; r: CapriRecord }> = [];
  records.forEach((r, idx) => {
    if (!Object.hasOwn(TIERS, r.tier) || TIERS[r.tier] > maxTier) return;
    if (scope && !scopeVisible(scope, r.scope)) return;
    if (superseded.has(r.id)) return;
    if (!Object.hasOwn(EVIDENCE, r.ev)) return;  // unknown ev fails closed, no opt-in
    if (r.ev === "failed" && !opts.includeFailed) return;
    if (!opts.includeExpired && r.exp && (!validDate(r.exp) || r.exp < today)) return;
    const { counts, trigParts, negParts } = docs[idx];
    if ([...negParts].some((t) => qset.has(t))) return;
    if ([...negq].some((t) => counts.has(t) || trigParts.has(t))) return;
    let score = 0;
    for (const t of qt) {
      const tf = counts.get(t) ?? 0;
      if (tf) {
        const d = df.get(t) ?? 0;
        score += Math.log(1 + (n - d + 0.5) / (d + 0.5)) * tf / (tf + 1.2);
      }
      if (trigParts.has(t)) score += 1.5;
    }
    if (score <= 0) return;
    const trust = Number.isFinite(r.trust) ? Math.min(1, Math.max(0, r.trust)) : 0.5;
    score *= (0.5 + 0.5 * trust) * (EVIDENCE[r.ev] ?? 0);
    score *= r.tier === "hot" ? 1.2 : r.tier === "cold" ? 0.7 : 1;
    scored.push({ score, idx, r });
  });
  const eff = (r: CapriRecord) => Number.isInteger(r.cost) ? Math.max(r.cost, 1) : 1;
  const picked: typeof scored = [];
  let used = 0;
  for (const s of [...scored].sort((a, b) =>
      Number(a.r.kind !== "g") - Number(b.r.kind !== "g") ||
      b.score / eff(b.r) - a.score / eff(a.r) || a.idx - b.idx)) {
    if (picked.length >= k) break;
    if (used + eff(s.r) > budget) continue;
    picked.push(s); used += eff(s.r);
  }
  return picked
    .sort((a, b) => Number(a.r.kind !== "g") - Number(b.r.kind !== "g") ||
                    b.score - a.score || a.idx - b.idx)
    .map(({ score, r }) => ({ ...r, score: Math.round(score * 1e4) / 1e4 }));
}

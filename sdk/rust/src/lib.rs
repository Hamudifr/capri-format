//! Capri micro-SDK (Rust, std only, zero dependencies).
//! MIT License, copyright (c) 2026 Hamudifr.
//! Semantics mirror ../python, ../ts, ../go and the core SDK where
//! feasible: strict header (tab ok, first/once, eol/sha), compact trigger
//! inheritance, negative triggers + query negation, escaped body tokens,
//! byte-exact verbatim, `#include` listing (resolution is the caller's job).
//! Single-char terms/triggers match (stopwords excepted); scope is a glob
//! (`*`/`?` within a segment, `**` across segments, concrete scope = prefix);
//! default cost = 24 + body length in Unicode code points (not bytes).

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub id: String,
    pub kind: String,
    pub body: String,
    pub ev: String,
    pub exp: Option<String>,
    pub src: Option<String>,
    pub trust: f64,
    pub trust_tier: Option<String>,
    pub scope: String,
    pub supersedes: Vec<String>,
    pub tier: String,
    pub cost: i64,
    pub triggers: Vec<String>,
    pub neg: Vec<String>,
    pub rev: Option<String>,
    pub line: usize,
}

impl Default for Record {
    fn default() -> Self {
        Record {
            id: String::new(), kind: String::new(), body: String::new(),
            ev: "unverified".into(), exp: None, src: None, trust: 0.5,
            trust_tier: None, scope: "global".into(), supersedes: Vec::new(),
            tier: "warm".into(), cost: 0, triggers: Vec::new(), neg: Vec::new(),
            rev: None, line: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Issue {
    pub level: &'static str, // "error" | "warn"
    pub code: &'static str,
    pub message: String,
    pub id: Option<String>,
    pub line: usize,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub records: Vec<Record>,
    pub verbatim: Vec<String>,
    pub issues: Vec<Issue>,
    pub includes: Vec<String>,
}

pub fn evidence_weight(ev: &str) -> Option<f64> {
    Some(match ev {
        "verified" => 1.0, "reported" => 0.8, "inferred" => 0.6,
        "unverified" => 0.4, "waived" => 0.2, "failed" => 0.0,
        _ => return None,
    })
}

pub fn tier_rank(tier: &str) -> Option<usize> {
    Some(match tier { "hot" => 0, "warm" => 1, "cold" => 2, _ => return None })
}

pub fn budget_tier(name: &str) -> Option<usize> {
    Some(match name {
        "tiny" => 500, "small" => 2000, "medium" => 8000, "large" => 32000,
        _ => return None,
    })
}

/// Default cost: 24 + body length in Unicode code points (not UTF-8 bytes,
/// not UTF-16 units, not grapheme clusters): "café \u{1F600}" = 6 -> 30.
/// `chars()` yields scalar values, i.e. code points for valid UTF-8.
fn default_cost(body: &str) -> i64 {
    body.chars().count() as i64 + 24
}

/// Scope glob shape (core parity): `/`-joined segments of alphanumeric/
/// `_`/`.`/`-`/`*`/`?`; `**` only as a whole segment; no empty/`.`/`..`
/// segment; <=200 code points, <=32 segments.
fn valid_scope(s: &str) -> bool {
    if s.is_empty() || s.chars().count() > 200 {
        return false;
    }
    let segs: Vec<&str> = s.split('/').collect();
    segs.len() <= 32 && segs.iter().all(|seg| {
        !seg.is_empty() && *seg != "." && *seg != ".."
            && (!seg.contains("**") || *seg == "**")
            && seg.chars().all(|c| c.is_alphanumeric() || "_.*?-".contains(c))
    })
}

fn seg_match(pat: &str, seg: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let v: Vec<char> = seg.chars().collect(); // code points: ? = one
    let mut dp = vec![false; v.len() + 1];
    dp[0] = true;
    for pc in p {
        let mut ndp = vec![false; v.len() + 1];
        ndp[0] = dp[0] && pc == '*';
        for (j, sc) in v.iter().enumerate() {
            ndp[j + 1] = if pc == '*' {
                dp[j + 1] || ndp[j]
            } else {
                dp[j] && (pc == '?' || pc == *sc)
            };
        }
        dp = ndp;
    }
    dp[v.len()]
}

fn seg_overlap(pat: &str, other: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let q: Vec<char> = other.chars().collect();
    let mut dp = vec![false; q.len() + 1];
    dp[0] = true;
    for j in 0..q.len() {
        dp[j + 1] = dp[j] && q[j] == '*';
    }
    for (i, pc) in p.iter().enumerate() {
        let mut ndp = vec![false; q.len() + 1];
        ndp[0] = p[..=i].iter().all(|c| *c == '*');
        for (j, qc) in q.iter().enumerate() {
            ndp[j + 1] = if *pc == '*' || *qc == '*' {
                dp[j + 1] || ndp[j]
            } else {
                dp[j] && (*pc == '?' || *qc == '?' || pc == qc)
            };
        }
        dp = ndp;
    }
    dp[q.len()]
}

fn scope_overlap(a: &str, b: &str) -> bool {
    if !valid_scope(a) || !valid_scope(b) {
        return a == b;
    }
    let p: Vec<&str> = a.split('/').collect();
    let q: Vec<&str> = b.split('/').collect();
    let mut dp = vec![false; q.len() + 1];
    dp[0] = true;
    for j in 0..q.len() {
        dp[j + 1] = dp[j] && q[j] == "**";
    }
    for (i, ps) in p.iter().enumerate() {
        let mut ndp = vec![false; q.len() + 1];
        ndp[0] = p[..=i].iter().all(|seg| *seg == "**");
        for (j, qs) in q.iter().enumerate() {
            ndp[j + 1] = if *ps == "**" || *qs == "**" {
                dp[j + 1] || ndp[j]
            } else {
                dp[j] && seg_overlap(ps, qs)
            };
        }
        dp = ndp;
    }
    dp[q.len()]
}

/// Every concrete scope matching `other` also matches `pat`. A concrete
/// pat also covers descendants (legacy prefix); a glob covers exactly
/// what it matches (`repo/*` does not cover `repo/capri/sub`).
fn scope_covers(pat: &str, other: &str) -> bool {
    if pat == "global" {
        return true;
    }
    if !valid_scope(pat) || !valid_scope(other) {
        return pat == other;
    }
    let mut p: Vec<&str> = pat.split('/').collect();
    if !pat.contains('*') && !pat.contains('?') {
        p.push("**");
    }
    let q: Vec<&str> = other.split('/').collect();
    let mut dp = vec![false; p.len() + 1];
    dp[p.len()] = true;
    for i in (0..p.len()).rev() {
        dp[i] = dp[i + 1] && p[i] == "**";
    }
    for j in (0..q.len()).rev() {
        let mut ndp = vec![false; p.len() + 1];
        for i in (0..p.len()).rev() {
            ndp[i] = if p[i] == "**" {
                dp[i] || ndp[i + 1]
            } else if q[j] == "**" {
                false
            } else {
                let seg_ok = if !q[j].contains('*') && !q[j].contains('?') {
                    seg_match(p[i], q[j])
                } else {
                    p[i] == "*" || p[i] == q[j]
                };
                seg_ok && dp[i + 1]
            };
        }
        dp = ndp;
    }
    dp[0]
}

fn scope_visible(query_scope: &str, record_scope: &str) -> bool {
    record_scope == "global" || scope_overlap(record_scope, query_scope)
        || scope_covers(query_scope, record_scope)
}

const MAX_TEXT: usize = 10_000_000;
const MAX_LINE: usize = 100_000;
const MAX_RECORDS: usize = 100_000;
const META_LIKE: [&str; 19] = ["confidence", "expires", "expiry", "evidence",
    "source", "trigger", "triggers", "priority", "prio", "author", "namespace",
    "supersede", "authority", "status", "sensitivity", "hash", "lang",
    "valid_until", "until"];
const HEADER_FIELDS: [&str; 9] = ["src", "ev", "exp", "conf", "trust", "scope",
    "tier", "cost", "rev"];

fn issue(level: &'static str, code: &'static str, msg: String, id: Option<&str>, line: usize) -> Issue {
    Issue { level, code, message: msg, id: id.map(str::to_string), line }
}

fn is_trust_tier(v: &str) -> bool {
    matches!(v, "system" | "repo" | "user" | "external")
}

fn tier_alias(v: &str) -> &str {
    match v { "L1" => "hot", "L2" | "L3" => "warm", "L4" => "cold", x => x }
}

fn strict_float(s: &str) -> Option<f64> {
    // -?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?  and finite
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && b[i] == b'-' { i += 1; }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() { i += 1; }
    let int_digits = i - int_start;
    let mut frac_digits = 0;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let fs = i;
        while i < b.len() && b[i].is_ascii_digit() { i += 1; }
        frac_digits = i - fs;
    }
    if int_digits == 0 && frac_digits == 0 { return None; }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') { i += 1; }
        let es = i;
        while i < b.len() && b[i].is_ascii_digit() { i += 1; }
        if i == es { return None; }
    }
    if i != b.len() { return None; }
    s.parse::<f64>().ok().filter(|f| f.is_finite())
}

fn strict_int(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn is_field_token(tok: &str) -> Option<(&str, &str)> {
    let (k, v) = tok.split_once('=')?;
    if v.is_empty() || v.chars().any(char::is_whitespace) { return None; }
    match k {
        "ev" | "exp" | "src" | "conf" | "trust" | "scope" | "sup"
        | "supersedes" | "rev" | "review" | "tier" | "cost" => Some((k, v)),
        _ => None,
    }
}

fn is_fieldlike(tok: &str) -> bool {
    match tok.split_once('=') {
        Some((k, v)) => !v.is_empty()
            && k.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        None => false,
    }
}

fn is_trigger_token(tok: &str) -> bool {
    if tok == "!-" { return true; }
    match tok.strip_prefix('!') {
        Some(inner) => !inner.is_empty() && inner.chars().all(|c|
            c.is_alphanumeric() || c == '_' || c == '-' || c == ','
            || "äöüß".contains(c)),
        None => false,
    }
}

fn is_ref(tok: &str) -> bool {
    tok.strip_prefix('^').is_some_and(|d|
        !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))
}

fn needs_escape(tok: &str) -> bool {
    let mut tok = tok;
    loop {
        if is_field_token(tok).is_some() || is_trigger_token(tok) || is_ref(tok) {
            return true;
        }
        if is_fieldlike(tok) {
            if let Some((k, _)) = tok.split_once('=') {
                if META_LIKE.contains(&k) { return true; }
            }
        }
        match tok.strip_prefix('\\') {
            Some(rest) => tok = rest,
            None => return false,
        }
    }
}

fn split_triggers(parts: &[&str]) -> (Vec<String>, Vec<String>) {
    let (mut trig, mut neg) = (Vec::new(), Vec::new());
    for p in parts {
        if p.is_empty() {
            continue;
        } else if p.len() > 1 && p.starts_with('-') {
            neg.push(p[1..].to_string());
        } else if *p != "-" {
            trig.push(p.to_string());
        }
    }
    (trig, neg)
}

#[derive(Debug, Clone)]
enum FieldVal { Str(String), Float(f64), Int(i64), List(Vec<String>) }

fn convert_field(k: &str, v: &str, issues: &mut Vec<Issue>,
                 id: Option<&str>, line: usize) -> Option<(String, FieldVal)> {
    match k {
        "conf" | "trust" => {
            if k == "trust" && is_trust_tier(v) {
                return Some(("trust_tier".into(), FieldVal::Str(v.into())));
            }
            match strict_float(v) {
                Some(f) => Some(("trust".into(), FieldVal::Float(f))),
                None => {
                    issues.push(issue("error", "trust", format!("bad trust {v}"), id, line));
                    None
                }
            }
        }
        "cost" => match strict_int(v).filter(|n| n.unsigned_abs() <= 1_000_000_000_000_000) {
            Some(n) => Some(("cost".into(), FieldVal::Int(n))),
            None => {
                issues.push(issue("error", "cost", format!("bad cost {v}"), id, line));
                None
            }
        },
        "supersedes" | "sup" => {
            let parts: Vec<&str> = v.split(',').collect();
            if parts.contains(&"") {
                issues.push(issue("error", "supersedes",
                                  "empty supersedes entry".into(), id, line));
            }
            Some(("supersedes".into(), FieldVal::List(
                parts.iter().filter(|x| !x.is_empty()).map(|x| x.to_string()).collect())))
        }
        "tier" => Some(("tier".into(), FieldVal::Str(tier_alias(v).into()))),
        "review" => Some(("rev".into(), FieldVal::Str(v.into()))),
        _ => Some((k.into(), FieldVal::Str(v.into()))),
    }
}

fn canon_of(k: &str, v: &str) -> &'static str {
    match k {
        "trust" if is_trust_tier(v) => "trust_tier",
        "conf" | "trust" => "trust",
        "sup" | "supersedes" => "supersedes",
        "rev" | "review" => "rev",
        "ev" => "ev", "exp" => "exp", "src" => "src", "scope" => "scope",
        "tier" => "tier", "cost" => "cost",
        _ => "unknown",
    }
}

fn apply_field(r: &mut Record, k: &str, v: &FieldVal) {
    match (k, v) {
        ("ev", FieldVal::Str(s)) => r.ev = s.clone(),
        ("exp", FieldVal::Str(s)) => r.exp = Some(s.clone()),
        ("src", FieldVal::Str(s)) => r.src = Some(s.clone()),
        ("scope", FieldVal::Str(s)) => r.scope = s.clone(),
        ("tier", FieldVal::Str(s)) => r.tier = s.clone(),
        ("rev", FieldVal::Str(s)) => r.rev = Some(s.clone()),
        ("trust_tier", FieldVal::Str(s)) => r.trust_tier = Some(s.clone()),
        ("trust", FieldVal::Float(f)) => r.trust = *f,
        ("cost", FieldVal::Int(n)) => r.cost = *n,
        ("supersedes", FieldVal::List(l)) => r.supersedes = l.clone(),
        _ => {}
    }
}

fn header_tokens(toks: &[&str], allowed: &[&str], issues: &mut Vec<Issue>, line: usize)
    -> (HashMap<String, FieldVal>, Option<usize>, Option<String>)
{
    let mut defaults = HashMap::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let (mut eol, mut sha) = (None, None);
    for tok in toks {
        let Some((k, v)) = tok.split_once('=') else {
            issues.push(issue("error", "header", format!("bad header token {tok}"), None, line));
            continue;
        };
        if !seen.insert(k) {
            issues.push(issue("error", "header", format!("duplicate header field {k}"), None, line));
            continue;
        }
        if v.is_empty() {
            issues.push(issue("error", "header", format!("empty header field {k}"), None, line));
            continue;
        }
        if k == "eol" && allowed.contains(&"eol") {
            match v {
                "0" => eol = Some(0),
                "1" => eol = Some(1),
                _ => issues.push(issue("error", "header", format!("bad eol {v}"), None, line)),
            }
            continue;
        }
        if k == "sha" && allowed.contains(&"sha") {
            if v.len() == 12 && v.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
                sha = Some(v.to_string());
            } else {
                issues.push(issue("error", "header", format!("bad sha {v}"), None, line));
            }
            continue;
        }
        if !allowed.contains(&k) {
            issues.push(issue("error", "header", format!("bad header field {k}"), None, line));
            continue;
        }
        if let Some((ck, cv)) = convert_field(k, v, issues, None, line) {
            defaults.insert(ck, cv);
        }
    }
    (defaults, eol, sha)
}

fn directive(s: &str, name: &str) -> bool {
    s == name || s.strip_prefix(name)
        .is_some_and(|rest| rest.chars().next().is_some_and(char::is_whitespace))
}

// SHA-256 (FIPS 180-4), std only, for the header sha= drift check.
fn sha256_hex(text: &str) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let bytes = text.as_bytes();
    let bit_len = (bytes.len() as u64) * 8;
    let mut msg = bytes.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                           0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch)
                .wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// Parse .capri text. `#include` lines are listed, not resolved.
pub fn parse(text: &str) -> Parsed {
    let mut out = Parsed::default();
    if text.len() > MAX_TEXT {
        out.issues.push(issue("error", "limit", "input too large".into(), None, 0));
        return out;
    }
    let mut defaults: HashMap<String, FieldVal> = HashMap::new();
    let (mut compact, mut header_seen) = (false, false);
    let (mut eol, mut hsha) = (0usize, None::<String>);
    let (mut prev_trig, mut prev_neg): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut verb: Option<Vec<String>> = None;
    let (mut verb_discard, mut verb_done) = (false, false);
    let mut limit_reported = false;
    let mut cost_explicit: Vec<bool> = Vec::new();
    for (idx, raw) in text.split('\n').enumerate() {
        let ln = idx + 1;
        if raw.len() > MAX_LINE {
            out.issues.push(issue("error", "limit", "line too large".into(), None, ln));
            if verb.is_none() { continue; }
        }
        if verb.is_some() {
            if raw == "===end===" || raw == "===end===\r" {
                let block = verb.take().unwrap();
                if !verb_discard {
                    let mut text = block.join("\n");
                    if eol == 1 { text.push('\n'); }
                    out.verbatim.push(text);
                    verb_done = true;
                }
                continue;
            }
            let stripped = raw.trim_start_matches('\\');
            let line = if raw.starts_with('\\')
                && (stripped == "===end===" || stripped == "===end===\r") {
                raw[1..].to_string()
            } else {
                raw.to_string()
            };
            verb.as_mut().unwrap().push(line);
            continue;
        }
        if raw == "===verbatim===" || raw == "===verbatim===\r" {
            verb_discard = verb_done;
            if verb_done {
                out.issues.push(issue("error", "verbatim",
                                      "multiple verbatim blocks".into(), None, ln));
            }
            verb = Some(Vec::new());
            continue;
        }
        let s = raw.strip_suffix('\r').unwrap_or(raw);
        if directive(s, "#capri/1") {
            if !out.records.is_empty() || verb_done {
                out.issues.push(issue("error", "header", "misplaced header".into(), None, ln));
                continue;
            }
            if header_seen {
                out.issues.push(issue("error", "header", "duplicate header".into(), None, ln));
                continue;
            }
            header_seen = true;
            compact = true;
            let mut allowed: Vec<&str> = HEADER_FIELDS.to_vec();
            allowed.extend(["eol", "sha"]);
            let toks: Vec<&str> = s.split_whitespace().skip(1).collect();
            let (d, e, h) = header_tokens(&toks, &allowed, &mut out.issues, ln);
            defaults.extend(d);
            if let Some(e) = e { eol = e; }
            if h.is_some() { hsha = h; }
            continue;
        }
        if s.starts_with("#capri/") {
            out.issues.push(issue("error", "version",
                format!("unsupported format version {}",
                        s.split_whitespace().next().unwrap_or("")), None, ln));
            continue;
        }
        if directive(s, "#defaults") {
            let mut allowed: Vec<&str> = HEADER_FIELDS.to_vec();
            allowed.extend(["supersedes", "sup"]);
            let toks: Vec<&str> = s.split_whitespace().skip(1).collect();
            let (d, _, _) = header_tokens(&toks, &allowed, &mut out.issues, ln);
            defaults.extend(d);
            continue;
        }
        if directive(s, "#include") {
            let mut rest = s["#include".len()..].trim();
            if rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"') {
                rest = &rest[1..rest.len() - 1];
            }
            if rest.is_empty() {
                out.issues.push(issue("error", "include", "empty #include".into(), None, ln));
            } else {
                out.includes.push(rest.to_string());
            }
            continue;
        }
        if s.trim().is_empty() || s.starts_with('#') {
            continue;
        }
        // Record line: @<id> <kind> <rest>, kind a single lowercase letter.
        let Some((rid, kind, rest)) = parse_record_head(s) else {
            out.issues.push(issue("error", "parse", "unparsed line".into(), None, ln));
            continue;
        };
        let mut explicit: HashMap<String, FieldVal> = HashMap::new();
        let mut seen: HashSet<&str> = HashSet::new();
        let mut trig_seen = false;
        let (mut trig, mut neg): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
        let mut pos = 0usize;
        for (start, tok) in token_spans(rest) {
            if tok.starts_with('\\') && needs_escape(&tok[1..]) {
                pos = start + 1;
                break;
            }
            if let Some((k, v)) = is_field_token(tok) {
                let canon = canon_of(k, v);
                if !seen.insert(canon) {
                    out.issues.push(issue("error", "duplicate-field",
                        format!("duplicate meta {canon}"), Some(rid), ln));
                } else if let Some((ck, cv)) =
                    convert_field(k, v, &mut out.issues, Some(rid), ln) {
                    explicit.insert(ck, cv);
                }
            } else if is_fieldlike(tok)
                && META_LIKE.contains(&tok.split('=').next().unwrap_or(""))
            {
                let k = tok.split('=').next().unwrap_or("");
                out.issues.push(issue("error", "unknown-field",
                    format!("unknown field {k}"), Some(rid), ln));
                if secret_like(tok) {
                    out.issues.push(issue("warn", "secret-like",
                        "field looks secret-like (redacted)".into(), Some(rid), ln));
                }
                pos = start;
                break;
            } else if is_fieldlike(tok) {
                pos = start;
                break;
            } else if is_trigger_token(tok) {
                if trig_seen {
                    out.issues.push(issue("error", "duplicate-field",
                        "duplicate meta !".into(), Some(rid), ln));
                } else {
                    trig_seen = true;
                    if tok == "!-" {
                        trig = Vec::new();
                        neg = Vec::new();
                    } else {
                        let parts: Vec<&str> = tok[1..].split(',').collect();
                        (trig, neg) = split_triggers(&parts);
                    }
                }
            } else {
                pos = start;
                break;
            }
            pos = start + tok.len();
        }
        let body = rest[pos..].trim().to_string();
        let mut r = Record { id: rid.to_string(), kind: kind.to_string(),
                             body, line: ln, ..Default::default() };
        for (k, v) in &defaults { apply_field(&mut r, k, v); }
        for (k, v) in &explicit { apply_field(&mut r, k, v); }
        if trig_seen {
            r.triggers = trig.clone();
            r.neg = neg.clone();
            prev_trig = trig;
            prev_neg = neg;
        } else if compact {
            r.triggers = prev_trig.clone();
            r.neg = prev_neg.clone();
        }
        let explicit_cost = explicit.contains_key("cost") || defaults.contains_key("cost");
        if !explicit_cost {
            r.cost = default_cost(&r.body);
        }
        if out.records.len() >= MAX_RECORDS {
            if !limit_reported {
                limit_reported = true;
                out.issues.push(issue("error", "limit", "too many records".into(), None, ln));
            }
            continue;
        }
        out.records.push(r);
        cost_explicit.push(explicit_cost);
    }
    if verb.is_some() {
        out.issues.push(issue("error", "verbatim",
                              "unterminated verbatim block".into(), None, 0));
    }
    if let Some(h) = &hsha {
        let ok = out.verbatim.first()
            .is_some_and(|v| sha256_hex(v)[..12] == *h);
        if !ok {
            out.issues.push(issue("error", "src-drift",
                                  "verbatim hash mismatch".into(), None, 0));
        }
    }
    if let Some(first) = out.verbatim.first().cloned() {
        let mut vlines: Vec<&str> = first.split('\n').collect();
        if eol == 1 && vlines.last() == Some(&"") {
            vlines.pop();
        }
        for (i, r) in out.records.iter_mut().enumerate() {
            if let Some(digits) = r.body.strip_prefix('^') {
                if digits.len() <= 9
                    && digits.bytes().all(|c| c.is_ascii_digit()) && !digits.is_empty()
                {
                    if let Ok(n) = digits.parse::<usize>() {
                        if n < vlines.len() {
                            r.body = vlines[n].trim()
                                .trim_start_matches(['-', '*', ' '])
                                .trim().to_string();
                            if !cost_explicit[i] {
                                r.cost = default_cost(&r.body);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn parse_record_head(s: &str) -> Option<(&str, &str, &str)> {
    let rest = s.strip_prefix('@')?;
    let id_end = rest.find(char::is_whitespace)?;
    if id_end == 0 { return None; }
    let (rid, after_id) = (&rest[..id_end], rest[id_end..].trim_start());
    let mut chars = after_id.char_indices();
    let (_, kind_char) = chars.next()?;
    if !kind_char.is_ascii_lowercase() { return None; }
    let (kind_end, sep) = chars.next()?;
    if !sep.is_whitespace() { return None; }
    Some((rid, &after_id[..kind_end], &after_id[kind_end + sep.len_utf8()..]))
}

fn token_spans(s: &str) -> Vec<(usize, &str)> {
    let mut spans = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in s.char_indices() {
        if c.is_whitespace() {
            if let Some(st) = start.take() {
                spans.push((st, &s[st..i]));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(st) = start {
        spans.push((st, &s[st..]));
    }
    spans
}

// ---- JSONL: strict JSON values, flat record objects ----

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn to_jsonl(records: &[Record]) -> String {
    let mut out = String::new();
    for r in records {
        let arr = |v: &[String]| v.iter().map(|x| format!("\"{}\"", json_escape(x)))
            .collect::<Vec<_>>().join(",");
        let opt = |v: &Option<String>| match v {
            Some(x) => format!("\"{}\"", json_escape(x)),
            None => "null".to_string(),
        };
        // Non-finite trust has no JSON representation; emit null (which
        // parse_jsonl rejects) rather than invalid JSON.
        let trust = if r.trust.is_finite() { r.trust.to_string() } else { "null".into() };
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"kind\":\"{}\",\"body\":\"{}\",\"ev\":\"{}\",\"exp\":{},\"src\":{},\"rev\":{},\"trust\":{},\"trust_tier\":{},\"scope\":\"{}\",\"supersedes\":[{}],\"tier\":\"{}\",\"cost\":{},\"triggers\":[{}],\"neg\":[{}],\"line\":{}}}\n",
            json_escape(&r.id), json_escape(&r.kind), json_escape(&r.body),
            json_escape(&r.ev), opt(&r.exp), opt(&r.src), opt(&r.rev),
            trust, opt(&r.trust_tier), json_escape(&r.scope), arr(&r.supersedes),
            json_escape(&r.tier), r.cost, arr(&r.triggers), arr(&r.neg), r.line));
    }
    out
}

enum JsonVal {
    Str(String),
    Num(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
    Bool,
    Null,
}

struct JsonParser { chars: Vec<char>, pos: usize }
impl JsonParser {
    fn ws(&mut self) {
        while self.pos < self.chars.len()
            && matches!(self.chars[self.pos], ' ' | '\t' | '\n' | '\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<char> { self.chars.get(self.pos).copied() }
    fn expect(&mut self, c: char) -> Result<(), String> {
        self.ws();
        if self.peek() == Some(c) { self.pos += 1; Ok(()) }
        else { Err(format!("expected {c}")) }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.chars.len() { return Err("bad \\u".into()); }
        let hex: String = self.chars[self.pos..self.pos + 4].iter().collect();
        self.pos += 4;
        u32::from_str_radix(&hex, 16).map_err(|_| "bad \\u".to_string())
    }
    fn string(&mut self) -> Result<String, String> {
        self.ws();
        if self.peek() != Some('"') { return Err("expected string".into()); }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = self.peek().ok_or("bad escape")?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'), '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'), 'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{0008}'), 'f' => out.push('\u{000c}'),
                        'u' => {
                            let n = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&n) {
                                // high surrogate: a low one must follow
                                if self.peek() == Some('\\')
                                    && self.chars.get(self.pos + 1) == Some(&'u') {
                                    self.pos += 2;
                                    let m = self.hex4()?;
                                    if !(0xDC00..=0xDFFF).contains(&m) {
                                        return Err("lone surrogate".into());
                                    }
                                    let cp = 0x10000 + ((n - 0xD800) << 10) + (m - 0xDC00);
                                    out.push(char::from_u32(cp).ok_or("bad \\u")?);
                                } else {
                                    return Err("lone surrogate".into());
                                }
                            } else if (0xDC00..=0xDFFF).contains(&n) {
                                return Err("lone surrogate".into());
                            } else {
                                out.push(char::from_u32(n).ok_or("bad \\u")?);
                            }
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                c if (c as u32) < 0x20 => return Err("control char in string".into()),
                c => out.push(c),
            }
        }
    }
    fn number(&mut self) -> Result<JsonVal, String> {
        // Strict JSON number grammar: -?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?
        let start = self.pos;
        if self.peek() == Some('-') { self.pos += 1; }
        match self.peek() {
            Some('0') => { self.pos += 1; }
            Some(c) if c.is_ascii_digit() => {
                while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.pos += 1; }
            }
            _ => return Err("bad number".into()),
        }
        if self.peek() == Some('.') {
            self.pos += 1;
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err("bad number".into());
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.pos += 1; }
        }
        if matches!(self.peek(), Some('e') | Some('E')) {
            self.pos += 1;
            if matches!(self.peek(), Some('+') | Some('-')) { self.pos += 1; }
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err("bad number".into());
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.pos += 1; }
        }
        Ok(JsonVal::Num(self.chars[start..self.pos].iter().collect()))
    }
    fn literal(&mut self, word: &str, val: JsonVal) -> Result<JsonVal, String> {
        for expected in word.chars() {
            if self.peek() != Some(expected) { return Err("bad literal".into()); }
            self.pos += 1;
        }
        Ok(val)
    }
    fn value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 100 { return Err("JSON nested too deep".into()); }
        self.ws();
        match self.peek() {
            Some('"') => Ok(JsonVal::Str(self.string()?)),
            Some('[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(']') { self.pos += 1; return Ok(JsonVal::Arr(items)); }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek() {
                        Some(',') => { self.pos += 1; }
                        Some(']') => { self.pos += 1; break; }
                        _ => return Err("bad array".into()),
                    }
                }
                Ok(JsonVal::Arr(items))
            }
            Some('{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.ws();
                if self.peek() == Some('}') { self.pos += 1; return Ok(JsonVal::Obj(pairs)); }
                loop {
                    let key = self.string()?;
                    self.expect(':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    self.ws();
                    match self.peek() {
                        Some(',') => { self.pos += 1; }
                        Some('}') => { self.pos += 1; break; }
                        _ => return Err("bad object".into()),
                    }
                }
                Ok(JsonVal::Obj(pairs))
            }
            Some('t') => self.literal("true", JsonVal::Bool),
            Some('f') => self.literal("false", JsonVal::Bool),
            Some('n') => self.literal("null", JsonVal::Null),
            Some('-') => self.number(),
            Some(c) if c.is_ascii_digit() => self.number(),
            _ => Err("bad value".into()),
        }
    }
}

pub fn parse_jsonl(text: &str) -> (Vec<Record>, Vec<Issue>) {
    let (mut records, mut issues) = (Vec::new(), Vec::new());
    if text.len() > MAX_TEXT {
        issues.push(issue("error", "limit", "input too large".into(), None, 0));
        return (records, issues);
    }
    for (i, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() { continue; }
        if line.len() > MAX_LINE {
            issues.push(issue("error", "limit", "line too large".into(), None, i + 1));
            continue;
        }
        match parse_json_record(line) {
            Ok(mut r) => {
                r.line = i + 1;
                if records.len() >= MAX_RECORDS {
                    issues.push(issue("error", "limit", "too many records".into(), None, i + 1));
                    break;
                }
                records.push(r);
            }
            Err(e) => issues.push(issue("error", "jsonl", e, None, i + 1)),
        }
    }
    (records, issues)
}

fn parse_json_record(line: &str) -> Result<Record, String> {
    let mut p = JsonParser { chars: line.chars().collect(), pos: 0 };
    let val = p.value(0)?;
    p.ws();
    if p.pos != p.chars.len() { return Err("trailing data after record".into()); }
    let JsonVal::Obj(pairs) = val else {
        return Err("record must be an object".into());
    };
    // Last duplicate key wins, as in the other SDKs.
    let mut map: HashMap<String, JsonVal> = HashMap::new();
    for (k, v) in pairs { map.insert(k, v); }
    if let Some(v) = map.remove("conf") {
        if let Some(JsonVal::Str(s)) = map.get("trust") {
            let s = s.clone();
            map.entry("trust_tier".into()).or_insert(JsonVal::Str(s));
        }
        map.insert("trust".into(), v);
    }
    if let Some(v) = map.remove("sup") {
        map.entry("supersedes".into()).or_insert(v);
    }
    if let Some(v) = map.remove("review") {
        map.entry("rev".into()).or_insert(v);
    }
    let mut r = Record::default();
    let req_str = |map: &HashMap<String, JsonVal>, f: &str| -> Result<String, String> {
        match map.get(f) {
            Some(JsonVal::Str(s)) => Ok(s.clone()),
            _ => Err(format!("{f} must be a string")),
        }
    };
    r.id = req_str(&map, "id")?;
    r.kind = req_str(&map, "kind")?;
    r.body = req_str(&map, "body")?;
    let opt_str = |map: &HashMap<String, JsonVal>, f: &str|
        -> Result<Option<String>, String> {
        match map.get(f) {
            None => Ok(None),
            Some(JsonVal::Str(s)) => Ok(Some(s.clone())),
            _ => Err(format!("{f} must be a string")),
        }
    };
    let nullable_str = |map: &HashMap<String, JsonVal>, f: &str|
        -> Result<Option<String>, String> {
        match map.get(f) {
            None | Some(JsonVal::Null) => Ok(None),
            Some(JsonVal::Str(s)) => Ok(Some(s.clone())),
            _ => Err(format!("{f} must be a string or null")),
        }
    };
    if let Some(v) = opt_str(&map, "ev")? { r.ev = v; }
    if let Some(v) = opt_str(&map, "scope")? { r.scope = v; }
    if let Some(v) = opt_str(&map, "tier")? { r.tier = tier_alias(&v).to_string(); }
    r.exp = nullable_str(&map, "exp")?;
    r.src = nullable_str(&map, "src")?;
    r.rev = nullable_str(&map, "rev")?;
    r.trust_tier = nullable_str(&map, "trust_tier")?;
    match map.get("trust") {
        None => {}
        Some(JsonVal::Str(s)) => {
            if !is_trust_tier(s) { return Err(format!("bad trust {s}")); }
            if r.trust_tier.is_none() { r.trust_tier = Some(s.clone()); }
        }
        Some(JsonVal::Num(raw)) => {
            let f: f64 = raw.parse().map_err(|_| "bad trust".to_string())?;
            if !f.is_finite() { return Err("trust must be a finite number".into()); }
            r.trust = f;
        }
        _ => return Err("trust must be a finite number".into()),
    }
    let mut cost_present = false;
    match map.get("cost") {
        None => {}
        Some(JsonVal::Num(raw)) => {
            cost_present = true;
            if let Ok(n) = raw.parse::<i64>()
                .ok().filter(|n| n.unsigned_abs() <= 1_000_000_000_000_000)
                .ok_or_else(|| "cost must be an integer".to_string()) {
                r.cost = n;
            } else {
                let f: f64 = raw.parse().map_err(|_| "bad cost".to_string())?;
                if !f.is_finite() || f.fract() != 0.0 || f.abs() > 1e15 {
                    return Err("cost must be an integer".into());
                }
                r.cost = f as i64;
            }
        }
        _ => return Err("cost must be an integer".into()),
    }
    match map.get("line") {
        None => {}
        Some(JsonVal::Num(raw)) => {
            let valid = match raw.parse::<i64>() {
                Ok(n) => n >= 0,
                Err(_) => raw.parse::<f64>()
                    .is_ok_and(|f| f >= 0.0 && f.fract() == 0.0 && f <= 1e15),
            };
            if !valid { return Err("line must be a non-negative integer".into()); }
        }
        _ => return Err("line must be a non-negative integer".into()),
    }
    let str_list = |map: &HashMap<String, JsonVal>, f: &str|
        -> Result<Vec<String>, String> {
        match map.get(f) {
            None => Ok(Vec::new()),
            Some(JsonVal::Str(s)) => Ok(s.split(',')
                .filter(|x| !x.is_empty()).map(str::to_string).collect()),
            Some(JsonVal::Arr(items)) => {
                let mut out = Vec::new();
                for item in items {
                    match item {
                        JsonVal::Str(s) => out.push(s.clone()),
                        _ => return Err(format!("{f} must be a list of strings")),
                    }
                }
                Ok(out)
            }
            _ => Err(format!("{f} must be a list of strings")),
        }
    };
    r.supersedes = str_list(&map, "supersedes")?;
    let trig_in = str_list(&map, "triggers")?;
    let trig_refs: Vec<&str> = trig_in.iter().map(String::as_str).collect();
    let (trig, neg_from_trig) = split_triggers(&trig_refs);
    r.triggers = trig;
    r.neg = str_list(&map, "neg")?.into_iter()
        .map(|x| if x.len() > 1 && x.starts_with('-') { x[1..].to_string() } else { x })
        .collect();
    r.neg.extend(neg_from_trig);
    if !cost_present {
        r.cost = default_cost(&r.body);
    }
    Ok(r)
}

// ---- validate ----

fn secret_like(body: &str) -> bool {
    let lower = body.to_lowercase();
    body.contains("-----BEGIN")
        || body.split_whitespace().any(|w| w.starts_with("AKIA") && w.len() >= 20)
        || body.split_whitespace().any(|w| w.starts_with("ghp_") && w.len() >= 24)
        || ["api_key", "api-key", "apikey", "secret", "password", "token"].iter()
            .any(|k| lower.contains(&format!("{k}=")) || lower.contains(&format!("{k}:")))
}

fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if s.len() != 10 || b[4] != b'-' || b[7] != b'-'
        || !s.chars().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return false;
    }
    let (y, m, d): (i64, u32, u32) = (s[0..4].parse().unwrap_or(0),
        s[5..7].parse().unwrap_or(0), s[8..10].parse().unwrap_or(0));
    if y < 1 || !(1..=12).contains(&m) || d == 0 { return false; }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][(m - 1) as usize];
    d <= dim
}

fn today_utc() -> String {
    // Days since epoch -> civil date (Howard Hinnant's algorithm), std only.
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64).unwrap_or(0);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn graph_of(records: &[Record]) -> HashMap<String, Vec<String>> {
    let ids: HashSet<&str> = records.iter().map(|r| r.id.as_str()).collect();
    let mut graph: HashMap<String, Vec<String>> =
        ids.iter().map(|i| (i.to_string(), Vec::new())).collect();
    let mut seen_edges: HashSet<(&str, &str)> = HashSet::new();
    for r in records {
        for t in &r.supersedes {
            if ids.contains(t.as_str()) && t != &r.id
                && seen_edges.insert((r.id.as_str(), t.as_str())) {
                graph.get_mut(&r.id).unwrap().push(t.clone());
            }
        }
    }
    graph
}

/// Nodes in a supersedes SCC of size > 1. Iterative Kosaraju, O(N+E).
fn cyclic_nodes(graph: &HashMap<String, Vec<String>>) -> HashSet<String> {
    let mut visited: HashSet<&str> = HashSet::new();
    let mut order: Vec<&str> = Vec::new();
    for start in graph.keys() {
        if visited.contains(start.as_str()) { continue; }
        visited.insert(start);
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        while let Some(&(node, i)) = stack.last() {
            if i < graph[node].len() {
                let nxt = graph[node][i].as_str();
                stack.last_mut().unwrap().1 += 1;
                if visited.insert(nxt) {
                    stack.push((nxt, 0));
                }
            } else {
                order.push(node);
                stack.pop();
            }
        }
    }
    let mut rev: HashMap<&str, Vec<&str>> =
        graph.keys().map(|k| (k.as_str(), Vec::new())).collect();
    for (a, bs) in graph {
        for b in bs {
            rev.get_mut(b.as_str()).unwrap().push(a);
        }
    }
    let mut cyclic = HashSet::new();
    let mut assigned: HashSet<&str> = HashSet::new();
    for start in order.iter().rev() {
        if assigned.contains(start) { continue; }
        let mut comp = Vec::new();
        let mut stack = vec![*start];
        assigned.insert(start);
        while let Some(node) = stack.pop() {
            comp.push(node);
            for nxt in &rev[node] {
                if assigned.insert(nxt) {
                    stack.push(nxt);
                }
            }
        }
        if comp.len() > 1 {
            cyclic.extend(comp.iter().map(|s| s.to_string()));
        }
    }
    cyclic
}

/// Validate records; `today` is YYYY-MM-DD.
pub fn validate(records: &[Record], today: &str) -> Vec<Issue> {
    let mut issues = Vec::new();
    let ids: HashSet<&str> = records.iter().map(|r| r.id.as_str()).collect();
    let mut seen: HashSet<&str> = HashSet::new();
    for r in records {
        let mut add = |level, code, msg: String, issues: &mut Vec<Issue>| {
            issues.push(issue(level, code, msg, Some(&r.id), r.line));
        };
        if !seen.insert(r.id.as_str()) {
            add("error", "dup-id", format!("duplicate id {}", r.id), &mut issues);
        }
        if r.id.is_empty()
            || !r.id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
            || !r.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            add("error", "id", format!("bad id {}", r.id), &mut issues);
        }
        if r.kind.len() != 1 || !"rgstpfdq".contains(&r.kind) {
            add("error", "kind", format!("unknown kind {}", r.kind), &mut issues);
        }
        if evidence_weight(&r.ev).is_none() {
            add("error", "ev", format!("unknown evidence {}", r.ev), &mut issues);
        }
        if tier_rank(&r.tier).is_none() {
            add("error", "tier", format!("unknown tier {}", r.tier), &mut issues);
        }
        if !r.trust.is_finite() || !(0.0..=1.0).contains(&r.trust) {
            add("error", "trust", "trust outside 0..1".into(), &mut issues);
        }
        if let Some(tt) = &r.trust_tier {
            if !is_trust_tier(tt) {
                add("error", "trust", format!("bad trust tier {tt}"), &mut issues);
            }
        }
        if r.trust_tier.as_deref() == Some("external")
            && (r.kind == "g" || r.kind == "r") {
            add("error", "trust", "untrusted policy".into(), &mut issues);
        }
        if r.cost <= 0 {
            add("error", "cost", "cost must be > 0".into(), &mut issues);
        }
        if is_ref(&r.body) {
            add("error", "ref", format!("bad ref {}", r.body), &mut issues);
        } else if r.body.trim().is_empty() {
            add("error", "body", "empty body".into(), &mut issues);
        }
        if !valid_scope(&r.scope) {
            add("error", "scope", format!("bad scope {}", r.scope), &mut issues);
        }
        if let Some(exp) = &r.exp {
            if !valid_date(exp) {
                add("error", "exp", format!("bad exp {exp}"), &mut issues);
            } else if exp.as_str() < today {
                add("warn", "expired", format!("expired {exp}"), &mut issues);
            }
        }
        if let Some(rev) = &r.rev {
            if !valid_date(rev) {
                add("error", "rev", format!("bad rev {rev}"), &mut issues);
            }
        }
        if r.ev == "verified" && r.src.is_none() {
            add("warn", "src", "verified without src".into(), &mut issues);
        }
        if secret_like(&r.body) {
            add("warn", "secret-like", "body looks secret-like (redacted)".into(), &mut issues);
        }
        for t in &r.supersedes {
            if t.is_empty() {
                add("error", "supersedes", "empty supersedes entry".into(), &mut issues);
            } else if t == &r.id {
                add("error", "supersedes", "self-supersede".into(), &mut issues);
            } else if !ids.contains(t.as_str()) {
                add("warn", "supersedes-missing",
                    format!("supersedes unknown {t}"), &mut issues);
            }
        }
        for t in r.triggers.iter().chain(r.neg.iter()) {
            if t.is_empty() || !t.chars().all(|c|
                c.is_alphanumeric() || c == '_' || c == '-' || "äöüß".contains(c)) {
                add("error", "trigger", format!("bad trigger {t}"), &mut issues);
            }
        }
    }
    // Supersedes cycles: iterative DFS, one issue per back edge, O(N+E).
    let graph = graph_of(records);
    let mut line_of: HashMap<&str, usize> = HashMap::new();
    for r in records {
        line_of.entry(r.id.as_str()).or_insert(r.line);
    }
    let mut color: HashMap<&str, u8> = HashMap::new();
    for start in graph.keys() {
        if color.contains_key(start.as_str()) { continue; }
        color.insert(start, 1);
        let mut path: Vec<&str> = vec![start];
        let mut path_pos: HashMap<&str, usize> = HashMap::from([(start.as_str(), 0)]);
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        while let Some(&(node, i)) = stack.last() {
            if i < graph[node].len() {
                let nxt = graph[node][i].as_str();
                stack.last_mut().unwrap().1 += 1;
                match color.get(nxt) {
                    Some(1) => {
                        let from = path_pos[nxt];
                        let mut cyc: Vec<&str> = path[from..].to_vec();
                        cyc.push(nxt);
                        issues.push(issue("error", "supersedes-cycle",
                            format!("cycle: {}", cyc.join("->")),
                            Some(node), line_of[node]));
                    }
                    None => {
                        color.insert(nxt, 1);
                        path_pos.insert(nxt, path.len());
                        path.push(nxt);
                        stack.push((nxt, 0));
                    }
                    _ => {}
                }
            } else {
                color.insert(node, 2);
                path.pop();
                path_pos.remove(node);
                stack.pop();
            }
        }
    }
    issues
}

// ---- query ----

#[derive(Debug, Clone)]
pub struct QueryOpts {
    pub k: usize,
    pub budget: Option<usize>,
    pub budget_tier: String,
    pub scope: Option<String>,
    pub max_tier: String,
    pub include_superseded: bool,
    pub include_expired: bool,
    pub include_failed: bool,
    pub today: String,
}

impl Default for QueryOpts {
    fn default() -> Self {
        QueryOpts { k: 10, budget: None, budget_tier: "small".into(), scope: None,
                    max_tier: "cold".into(), include_superseded: false,
                    include_expired: false, include_failed: false,
                    today: today_utc() }
    }
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub record: Record,
    pub score: f64,
}

fn tokens(s: &str) -> Vec<String> {
    const STOP: [&str; 42] = ["the","a","an","and","or","of","to","in","is","are",
        "for","on","with","without","when","what","how","this","that","it","be","as",
        "at","by","from","der","die","das","und","oder","ist","im","am","ein","eine",
        "mit","für","von","zu","den","dem","des"];
    s.to_lowercase().split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty() && !STOP.contains(t))
        .map(str::to_string).collect()
}

fn trigger_parts(list: &[String]) -> HashSet<String> {
    list.iter()
        .flat_map(|t| t.to_lowercase().split('-')
            .filter(|p| !p.is_empty())
            .map(str::to_string).collect::<Vec<_>>())
        .collect()
}

/// BM25-lite + trigger boost, packed by score/cost into the budget.
/// Invalid options return no hits.
pub fn query(records: &[Record], q: &str, opts: &QueryOpts) -> Vec<Hit> {
    if opts.k == 0 || budget_tier(&opts.budget_tier).is_none() {
        return Vec::new();
    }
    let budget = opts.budget
        .unwrap_or_else(|| budget_tier(&opts.budget_tier).unwrap_or(2000));
    if budget == 0 || !valid_date(&opts.today) {
        return Vec::new();
    }
    let Some(max_tier) = tier_rank(tier_alias(&opts.max_tier)) else {
        return Vec::new();
    };
    let scope: Option<String> = opts.scope.as_ref()
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());
    if scope.as_deref().is_some_and(|s| !valid_scope(s)) {
        return Vec::new();
    }
    // Query negation: -term excludes records mentioning term.
    let lower_q = q.to_lowercase();
    let mut negq: HashSet<String> = HashSet::new();
    for tok in lower_q.split_whitespace() {
        if let Some(term) = tok.strip_prefix('-') {
            let run: String = term.chars()
                .take_while(|c| c.is_alphanumeric()).collect();
            for t in tokens(&run) {
                negq.insert(t);
            }
        }
    }
    let mut qt: Vec<String> = Vec::new();
    let mut qt_seen: HashSet<String> = HashSet::new();
    for t in tokens(q) {
        if !negq.contains(&t) && qt_seen.insert(t.clone()) {
            qt.push(t);
        }
    }
    if qt.is_empty() {
        return Vec::new();
    }
    let qset: HashSet<&str> = qt.iter().map(String::as_str).collect();
    let by_id: HashMap<&str, &Record> =
        records.iter().map(|r| (r.id.as_str(), r)).collect();
    let cyclic = cyclic_nodes(&graph_of(records));
    let mut superseded: HashSet<&str> = HashSet::new();
    if !opts.include_superseded {
        for r in records {
            if r.ev != "verified" && r.ev != "reported" { continue; }
            if r.trust_tier.as_deref() == Some("external") { continue; }
            if let Some(exp) = &r.exp {
                if !valid_date(exp) || exp.as_str() < opts.today.as_str() { continue; }
            }
            for t in &r.supersedes {
                let Some(tgt) = by_id.get(t.as_str()) else { continue };
                if t == &r.id { continue; }
                if cyclic.contains(&r.id) && cyclic.contains(t) { continue; }
                if evidence_weight(&r.ev).unwrap_or(0.0)
                    < evidence_weight(&tgt.ev).unwrap_or(0.4) { continue; }
                if (tgt.kind == "g" || tgt.kind == "r") && r.kind != tgt.kind { continue; }
                if r.scope != "global" && tgt.scope != "global"
                    && !scope_covers(&r.scope, &tgt.scope) {
                    continue;
                }
                if r.scope != "global" && tgt.scope == "global"
                    && !scope.as_deref().is_some_and(|s| scope_covers(&r.scope, s)) {
                    continue;
                }
                superseded.insert(t.as_str());
            }
        }
    }
    struct Doc {
        counts: HashMap<String, usize>,
        trig_parts: HashSet<String>,
        neg_parts: HashSet<String>,
    }
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut docs: Vec<Doc> = Vec::with_capacity(records.len());
    for r in records {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for t in tokens(&r.body) {
            *counts.entry(t).or_insert(0) += 1;
        }
        let doc = Doc { counts, trig_parts: trigger_parts(&r.triggers),
                        neg_parts: trigger_parts(&r.neg) };
        let uniq: HashSet<&String> = doc.counts.keys()
            .chain(doc.trig_parts.iter()).collect();
        for t in uniq {
            *df.entry(t.clone()).or_insert(0) += 1;
        }
        docs.push(doc);
    }
    let n = records.len().max(1) as f64;
    let mut scored: Vec<(f64, usize, &Record)> = Vec::new();
    for (idx, r) in records.iter().enumerate() {
        if tier_rank(&r.tier).unwrap_or(1) > max_tier {
            continue;
        }
        if let Some(scope) = &scope {
            if !scope_visible(scope, &r.scope) {
                continue;
            }
        }
        if superseded.contains(r.id.as_str()) {
            continue;
        }
        if r.ev == "failed" && !opts.include_failed {
            continue;
        }
        if !opts.include_expired {
            if let Some(exp) = &r.exp {
                if !valid_date(exp) || exp.as_str() < opts.today.as_str() {
                    continue;
                }
            }
        }
        let doc = &docs[idx];
        if doc.neg_parts.iter().any(|t| qset.contains(t.as_str())) {
            continue;
        }
        if negq.iter().any(|t| doc.counts.contains_key(t)
                           || doc.trig_parts.contains(t)) {
            continue;
        }
        let mut score = 0.0;
        for t in &qt {
            if let Some(tf) = doc.counts.get(t) {
                let tf = *tf as f64;
                let d = *df.get(t).unwrap_or(&0) as f64;
                score += (1.0 + (n - d + 0.5) / (d + 0.5)).ln() * tf / (tf + 1.2);
            }
            if doc.trig_parts.contains(t) {
                score += 1.5;
            }
        }
        if score <= 0.0 {
            continue;
        }
        let trust = if r.trust.is_finite() {
            r.trust.clamp(0.0, 1.0)
        } else {
            0.5
        };
        score *= (0.5 + 0.5 * trust) * evidence_weight(&r.ev).unwrap_or(0.4);
        score *= match r.tier.as_str() { "hot" => 1.2, "cold" => 0.7, _ => 1.0 };
        scored.push((score, idx, r));
    }
    let eff = |r: &Record| r.cost.max(1) as f64;
    scored.sort_by(|a, b| {
        (a.2.kind != "g").cmp(&(b.2.kind != "g"))
            .then((b.0 / eff(b.2)).partial_cmp(&(a.0 / eff(a.2)))
                .unwrap_or(std::cmp::Ordering::Equal))
            .then(a.1.cmp(&b.1))
    });
    let (mut picked, mut used) = (Vec::new(), 0i64);
    for (score, idx, r) in scored {
        if picked.len() >= opts.k {
            break;
        }
        let cost = r.cost.max(1);
        if used + cost > i64::try_from(budget).unwrap_or(i64::MAX) {
            continue;
        }
        used += cost;
        picked.push((score, idx, r));
    }
    picked.sort_by(|a, b| {
        (a.2.kind != "g").cmp(&(b.2.kind != "g"))
            .then(b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal))
            .then(a.1.cmp(&b.1))
    });
    picked.into_iter()
        .map(|(score, _, r)| Hit { record: r.clone(),
                                   score: (score * 1e4).round() / 1e4 })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "#capri/1 ev=reported scope=repo/capri tier=warm conf=0.7\n\
        #include base.capri\n\
        @1 g ev=verified src=s:1 conf=0.9 tier=hot !merge,ci Merge only when checks green\n\
        @2 r !memory Search memory before history answers\n\
        @3 f ev=verified src=b:1 supersedes=old conf=0.85 !format Retrieval fewer chars\n\
        @old f exp=2020-01-01 !format Old retrieval claim\n\
        @4 d scope=repo/other tier=cold !format Other format decision\n\
        ===verbatim===\nexact block\n===end===\n";

    fn opts() -> QueryOpts {
        QueryOpts { today: "2026-12-24".into(), ..Default::default() }
    }

    #[test]
    fn parse_defaults_include_verbatim() {
        let p = parse(SAMPLE);
        assert_eq!(p.records.len(), 5);
        assert_eq!(p.includes, vec!["base.capri"]);
        assert_eq!(p.verbatim, vec!["exact block"]);
        let r2 = p.records.iter().find(|r| r.id == "2").unwrap();
        assert_eq!((r2.ev.as_str(), r2.scope.as_str(), r2.trust), ("reported", "repo/capri", 0.7));
    }

    #[test]
    fn validate_clean_and_errors() {
        assert!(validate(&parse(SAMPLE).records, "2026-12-24")
            .iter().all(|i| i.level != "error"));
        let bad = parse("@1 x ev=nope conf=2 body\n@1 r dup\n@a r supersedes=b alpha\n@b r supersedes=a beta\n");
        let codes: HashSet<&str> = validate(&bad.records, "2026-12-24")
            .iter().map(|i| i.code).collect();
        for c in ["kind", "ev", "trust", "dup-id", "supersedes-cycle"] {
            assert!(codes.contains(c), "missing {c}");
        }
    }

    #[test]
    fn query_scope_tier_superseded_budget() {
        let recs = parse(SAMPLE).records;
        let ids: HashSet<String> = query(&recs, "format retrieval",
            &QueryOpts { scope: Some("repo/capri".into()), ..opts() })
            .iter().map(|h| h.record.id.clone()).collect();
        assert!(ids.contains("3") && !ids.contains("old") && !ids.contains("4"));
        assert!(!query(&recs, "format", &QueryOpts { max_tier: "warm".into(), ..opts() })
            .iter().any(|h| h.record.id == "4"));
        let used: i64 = query(&recs, "merge memory format",
            &QueryOpts { budget: Some(60), ..opts() }).iter().map(|h| h.record.cost).sum();
        assert!(used <= 60);
        assert!(query(&recs, "merge", &QueryOpts { budget: Some(5), ..opts() }).is_empty());
        assert!(!query(&recs, "merge", &QueryOpts { budget_tier: "tiny".into(), ..opts() }).is_empty());
    }

    #[test]
    fn jsonl_roundtrip() {
        let recs = parse(SAMPLE).records;
        let (back, issues) = parse_jsonl(&to_jsonl(&recs));
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(back.len(), recs.len());
        assert_eq!(back[0].id, "1");
        assert_eq!(parse_jsonl("{bad json\n").1.len(), 1);
    }

    #[test]
    fn secret_like_flagged() {
        let p = parse("@1 f token=supersecretvalue123\n");
        assert!(p.issues.iter().chain(validate(&p.records, "2026-12-24").iter()).any(|i| i.code == "secret-like"));
    }

    #[test]
    fn conformance_aliases_unknown() {
        let p = parse("@old f old body\n@2 f supersedes=old conf=0.85 tier=L1 !email New\n@3 f sup=old trust=0.6 tier=L4 !email Alias\n");
        assert_eq!(p.records.len(), 3);
        assert_eq!(p.records[2].supersedes, vec!["old"]);
        assert_eq!(p.records[2].trust, 0.6);
        assert_eq!((p.records[1].tier.as_str(), p.records[2].tier.as_str()), ("hot", "cold"));
        let bad = parse("@1 f confidence=0.9 body here\n");
        assert!(bad.issues.iter().any(|i| i.code == "unknown-field" && i.level == "error"));
        assert_eq!(bad.records[0].body, "confidence=0.9 body here");
    }

    #[test]
    fn verbatim_unterminated_and_escape() {
        let p = parse("===verbatim===\nnever closed\n");
        assert!(p.issues.iter().any(|i| i.code == "verbatim" && i.level == "error"));
        let p = parse("===verbatim===\n\\\\===end===\nreal\n===end===\n");
        assert!(p.issues.is_empty(), "{:?}", p.issues);
        assert_eq!(p.verbatim, vec!["\\===end===\nreal"]);
    }

    #[test]
    fn ranking_parity_failed_invalid_exp_empty() {
        let recs = parse("@1 f ev=failed !email Email failed claim\n@2 f exp=bogus !email Email bad expiry\n@3 g ev=verified !email Email gate\n@4 f ev=verified !email Email fact fact fact\n").records;
        let hits = query(&recs, "email", &opts());
        assert_eq!(hits.iter().map(|h| h.record.id.as_str()).collect::<Vec<_>>(), vec!["3", "4"]);
        assert!(query(&recs, "", &opts()).is_empty());
    }

    #[test]
    fn header_tab_inherit_neg_include_verbatim() {
        let p = parse("#capri/1\tev=reported\n@1 f !email,-spam Email body\n@2 f Second body\n@3 f !- Third body\n");
        assert_eq!(p.records[0].ev, "reported");
        assert_eq!(p.records[1].triggers, vec!["email"]);
        assert_eq!(p.records[1].neg, vec!["spam"]);
        assert!(p.records[2].triggers.is_empty());
        assert!(query(&p.records, "email spam", &opts()).is_empty());
        assert_eq!(query(&p.records, "email -spam", &opts()).len(), 2);
        let inc = parse("#include\n#includex foo\n@1 f body text\n");
        assert!(inc.includes.is_empty());
        assert!(inc.issues.iter().any(|i| i.code == "include"));
        let unterm = parse("===verbatim===\nnever closed\n");
        assert!(unterm.verbatim.is_empty());
        let multi = parse("===verbatim===\na\n===end===\n===verbatim===\nb\n===end===\n@1 f ^0\n");
        assert_eq!(multi.verbatim, vec!["a"]);
    }

    #[test]
    fn trigger_escape_empty_dup_cost_numeric_date_scope() {
        let p = parse("@1 f !café trigger body\n@2 f \\^0 literal\n@3 f ev= body here\n@4 f ev=verified ev=reported dup\n@5 f cost=-5 email\n@6 f cost=0 email\n@7 f conf=nan email\n@8 f exp=20260203 !mädchen Mädchen café\n@9 f scope=a:b body text\n");
        let by: HashMap<&str, &Record> =
            p.records.iter().map(|r| (r.id.as_str(), r)).collect();
        assert_eq!(by["1"].triggers, vec!["café"]);
        assert_eq!(by["2"].body, "^0 literal");
        assert_eq!(by["3"].body, "ev= body here");
        assert_eq!(by["4"].ev, "verified");
        assert_eq!((by["5"].cost, by["6"].cost), (-5, 0));
        let codes: HashSet<&str> = p.issues.iter()
            .chain(validate(&p.records, "2026-12-24").iter())
            .map(|i| i.code).collect();
        for c in ["duplicate-field", "trust", "exp", "scope", "cost"] {
            assert!(codes.contains(c), "missing {c}");
        }
        let hits = query(&p.records, "mädchen",
            &QueryOpts { include_expired: true, ..opts() });
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].record.id, "8");
    }

    #[test]
    fn query_options_jsonl_null_default_invalid_surrogate() {
        let recs = parse("@1 f ev=failed !email Email failed\n@2 f exp=2020-01-01 !email Email old\n").records;
        assert!(query(&recs, "email", &opts()).is_empty());
        assert_eq!(query(&recs, "email", &QueryOpts {
            include_failed: true, include_expired: true, ..opts() }).len(), 2);
        assert!(query(&recs, "email", &QueryOpts { k: 0, ..opts() }).is_empty());
        assert!(query(&recs, "email",
            &QueryOpts { budget: Some(0), ..opts() }).is_empty());
        assert!(query(&recs, "email",
            &QueryOpts { budget_tier: "huge".into(), ..opts() }).is_empty());
        assert!(query(&recs, "email",
            &QueryOpts { today: "bogus".into(), ..opts() }).is_empty());
        let (ok, iss) = parse_jsonl("{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\"}\n");
        assert!(iss.is_empty());
        assert_eq!((ok[0].trust, ok[0].ev.as_str(), ok[0].cost),
                   (0.5, "unverified", 25));
        for bad in [
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"ev\":null}",
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"supersedes\":null}",
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"\\ud800\"}",
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"\\u12\"}",
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"trust\":1e999}",
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"cost\":1.5}",
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\"} trailing",
        ] {
            let (recs, iss) = parse_jsonl(&format!("{bad}\n"));
            assert!(recs.is_empty() && iss.len() == 1, "{bad}: {iss:?}");
        }
        let (alias, iss) = parse_jsonl(
            "{\"id\":\"\",\"kind\":\"\",\"body\":\"\",\"conf\":0.9,\"sup\":\"old\",\"tier\":\"L1\",\"cost\":-2,\"unknown\":{\"a\":[1,2]}}\n");
        assert!(iss.is_empty(), "{iss:?}");
        assert_eq!((alias[0].trust, alias[0].tier.as_str(), alias[0].cost),
                   (0.9, "hot", -2));
        assert_eq!(alias[0].supersedes, vec!["old"]);
        let (pair, iss) = parse_jsonl(
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"\\ud83d\\ude00\"}\n");
        assert!(iss.is_empty());
        assert_eq!(pair[0].body, "\u{1f600}");
    }

    #[test]
    fn long_chain_no_recursion() {
        let n = 5000;
        let text: String = (0..n)
            .map(|i| format!("@{i} f supersedes={} email body\n", (i + 1) % n))
            .collect();
        let recs = parse(&text).records;
        assert!(validate(&recs, "2026-12-24").iter()
            .any(|i| i.code == "supersedes-cycle"));
        assert!(!query(&recs, "email",
            &QueryOpts { k: 3, ..opts() }).is_empty());
    }

    #[test]
    fn single_char_scope_glob_unicode_cost() {
        let recs = parse("@1 f !x alpha x\n@2 f !email,-y email beta\n\
            @3 f scope=repo/capri !email email gamma\n\
            @4 f scope=repo/other !email email delta\n\
            @5 f scope=repo/capri/sub !email email eps\n\
            @6 f café \u{1f600}\n").records;
        let ids = |q: &str, scope: Option<&str>| {
            let mut v: Vec<String> = query(&recs, q, &QueryOpts {
                scope: scope.map(str::to_string), ..opts() })
                .iter().map(|h| h.record.id.clone()).collect();
            v.sort();
            v
        };
        assert_eq!(ids("x", None), vec!["1"]);
        assert_eq!(ids("email y", None), vec!["3", "4", "5"]);
        assert_eq!(ids("email -y", None), vec!["2", "3", "4", "5"]);
        for (scope, want) in [("repo", vec!["2", "3", "4", "5"]),
                ("repo/*", vec!["2", "3", "4"]),
                ("repo/**", vec!["2", "3", "4", "5"]),
                ("repo/c?pri", vec!["2", "3"]),
                ("repo/capri", vec!["2", "3", "5"]),
                ("*", vec!["2"]), ("**", vec!["2", "3", "4", "5"])] {
            assert_eq!(ids("email", Some(scope)), want, "scope {scope}");
        }
        assert!(ids("email", Some("a:b")).is_empty());
        let bad = parse("@1 f scope=repo/**b body text\n");
        assert!(validate(&bad.records, "2026-12-24").iter()
            .any(|i| i.code == "scope"));
        // default cost = 24 + code points: "café 😀" is 6 -> 30, not bytes
        assert_eq!(recs[5].cost, 30);
        let (jr, iss) = parse_jsonl(
            "{\"id\":\"1\",\"kind\":\"f\",\"body\":\"café \\ud83d\\ude00\"}\n");
        assert!(iss.is_empty(), "{iss:?}");
        assert_eq!(jr[0].cost, 30);
    }
}

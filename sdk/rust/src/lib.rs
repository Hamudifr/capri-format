//! Capri micro-SDK (Rust, std only, zero dependencies).
//! MIT License, copyright (c) 2026 Hamudifr.
//! Semantics mirror ../python, ../ts, ../go: header defaults, `#include`
//! listing (resolution is the caller's job), budget tiers, trust,
//! supersedes, scope, JSONL (flat-object codec, hand-rolled).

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
    pub scope: String,
    pub supersedes: Vec<String>,
    pub tier: String,
    pub cost: usize,
    pub triggers: Vec<String>,
    pub rev: Option<String>,
    pub line: usize,
}

impl Default for Record {
    fn default() -> Self {
        Record {
            id: String::new(), kind: String::new(), body: String::new(),
            ev: "unverified".into(), exp: None, src: None, trust: 0.5,
            scope: "global".into(), supersedes: Vec::new(), tier: "warm".into(),
            cost: 0, triggers: Vec::new(), rev: None, line: 0,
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


fn issue(level: &'static str, code: &'static str, msg: String, id: Option<&str>, line: usize) -> Issue {
    Issue { level, code, message: msg, id: id.map(str::to_string), line }
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect()
}

fn apply_kv(r: &mut Record, kv: &[(String, String)], issues: &mut Vec<Issue>, line: usize) {
    for (k0, v0) in kv {
        let k = match k0.as_str() { "sup" => "supersedes", "conf" => "trust", "review" => "rev", x => x };
        let v = if k == "tier" { match v0.as_str() { "L1" => "hot", "L2"|"L3" => "warm", "L4" => "cold", x => x } } else { v0.as_str() };
        let v = &v.to_string();
        match k {
            "ev" => r.ev = v.clone(),
            "exp" => r.exp = Some(v.clone()),
            "src" => r.src = Some(v.clone()),
            "scope" => r.scope = v.clone(),
            "tier" => r.tier = v.clone(),
            "supersedes" => r.supersedes = split_csv(v),
            "trust" => match v.parse::<f64>() {
                Ok(f) => r.trust = f,
                Err(_) => issues.push(issue("error", "trust", format!("bad trust {v}"), Some(&r.id.clone()), line)),
            },
            "cost" => match v.parse::<usize>() {
                Ok(n) => r.cost = n,
                Err(_) => issues.push(issue("error", "cost", format!("bad cost {v}"), Some(&r.id.clone()), line)),
            },
            "rev" => r.rev = Some(v.clone()),
            _ => { issues.push(issue("error", "unknown-field", format!("unknown field {k}"), Some(&r.id.clone()), line));
                   if ["token","secret","password","api_key","api-key"].contains(&k) { issues.push(issue("warn", "secret-like", "field looks secret-like (redacted)".into(), Some(&r.id.clone()), line)); } },
        }
    }
}

/// Parse .capri text. `#include` lines are listed, not resolved.
pub fn parse(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut defaults: Vec<(String, String)> = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let s = lines[i].trim();
        let ln = i + 1;
        i += 1;
        if s.is_empty() {
            continue;
        } else if s == "===verbatim===" {
            let mut block: Vec<String> = Vec::new();
            let mut terminated = false;
            while i < lines.len() {
                let t = lines[i].trim();
                if t == "===end===" { terminated = true; i += 1; break; }
                // \===end=== escape: strip exactly one backslash (as Python)
                if t.starts_with('\\') && t.trim_start_matches('\\') == "===end===" {
                    block.push(lines[i].replacen('\\', "", 1));
                } else {
                    block.push(lines[i].to_string());
                }
                i += 1;
            }
            if !terminated {
                out.issues.push(issue("error", "verbatim", "unterminated verbatim block".into(), None, ln));
            }
            out.verbatim.push(block.join("\n"));
        } else if s.starts_with("#capri/") && s != "#capri/1" && !s.starts_with("#capri/1 ") {
            out.issues.push(issue("error", "version",
                format!("unsupported format version {}", s.split_whitespace().next().unwrap_or("")), None, ln));
        } else if s == "#capri/1" || s.starts_with("#capri/1 ") || s.starts_with("#defaults") {
            for tok in s.split_whitespace().skip(1) {
                if let Some((k, v)) = tok.split_once('=') {
                    if k != "eol" && k != "sha" {  // defaults merge
                        defaults.retain(|(dk, _)| dk != k);
                        defaults.push((k.to_string(), v.to_string()));
                    }
                }
            }
        } else if let Some(rest) = s.strip_prefix("#include") {
            out.includes.push(rest.trim().trim_matches('"').to_string());
        } else if s.starts_with('#') {
            continue;
        } else if !s.starts_with('@') {
            out.issues.push(issue("error", "parse", "line does not start with @".into(), None, ln));
        } else {
            let toks: Vec<&str> = s.split_whitespace().collect();
            if toks.len() < 3 {
                out.issues.push(issue("error", "parse", "record needs @id kind body".into(), None, ln));
                continue;
            }
            let mut r = Record { id: toks[0][1..].to_string(), kind: toks[1].to_string(), line: ln, ..Default::default() };
            apply_kv(&mut r, &defaults.clone(), &mut out.issues, ln);
            let mut j = 2;
            while j < toks.len() {
                let tok = toks[j];
                if let Some(trig) = tok.strip_prefix('!') {
                    r.triggers = split_csv(trig);
                } else if let Some((k, v)) = tok.split_once('=') {
                    if k.is_empty() || !k.chars().next().unwrap().is_ascii_lowercase() || !k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') { break; }
                    const FIELDS: [&str; 12] = ["ev","exp","src","conf","trust","scope","supersedes","sup","tier","cost","rev","review"];
                    const META_LIKE: [&str; 23] = ["confidence","expires","expiry","evidence","source","trigger","triggers","priority","prio","author","namespace","supersede","authority","status","sensitivity","hash","lang","valid_until","until","token","secret","password","api_key"];
                    if !FIELDS.contains(&k) && !META_LIKE.contains(&k) { break; } // timeout=30 is body
                    apply_kv(&mut r, &[(k.to_string(), v.to_string())], &mut out.issues, ln);
                } else {
                    break;
                }
                j += 1;
            }
            r.body = toks[j..].join(" ");
            if r.cost == 0 {
                r.cost = r.body.len() + 24;
            }
            out.records.push(r);
        }
    }
    if let Some(first) = out.verbatim.first().cloned() {
        let vlines: Vec<&str> = first.split('\n').collect();
        for r in out.records.iter_mut() {
            if let Some(n) = r.body.strip_prefix('^').and_then(|x| x.parse::<usize>().ok()) {
                if n < vlines.len() && r.body == format!("^{n}") {
                    r.body = vlines[n].trim().trim_start_matches(['-', '*', ' ']).trim().to_string();
                    r.cost = r.body.len() + 24;
                }
            }
        }
    }
    out
}

// ---- JSONL: flat objects only (string / number / string-array values) ----

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\"),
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
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"kind\":\"{}\",\"body\":\"{}\",\"ev\":\"{}\",\"exp\":{},\"src\":{},\"rev\":{},\"trust\":{},\"scope\":\"{}\",\"supersedes\":[{}],\"tier\":\"{}\",\"cost\":{},\"triggers\":[{}],\"line\":{}}}\n",
            json_escape(&r.id), json_escape(&r.kind), json_escape(&r.body),
            json_escape(&r.ev), opt(&r.exp), opt(&r.src), opt(&r.rev),
            r.trust, json_escape(&r.scope), arr(&r.supersedes),
            json_escape(&r.tier), r.cost, arr(&r.triggers), r.line));
    }
    out
}

struct JsonParser<'a> { chars: Vec<char>, pos: usize, _src: &'a str }
impl<'a> JsonParser<'a> {
    fn ws(&mut self) { while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() { self.pos += 1; } }
    fn peek(&self) -> Option<char> { self.chars.get(self.pos).copied() }
    fn expect(&mut self, c: char) -> Result<(), String> {
        self.ws();
        if self.peek() == Some(c) { self.pos += 1; Ok(()) } else { Err(format!("expected {c}")) }
    }
    fn string(&mut self) -> Result<String, String> {
        self.ws();
        if self.peek() != Some('"') { return Err("expected string".into()); }
        self.pos += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = self.peek().ok_or("bad escape")?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'), '\\' => out.push('\\'), '/' => out.push('/'),
                        'n' => out.push('\n'), 'r' => out.push('\r'), 't' => out.push('\t'),
                        'b' => out.push('\u{0008}'), 'f' => out.push('\u{000c}'),
                        'u' => {
                            let hex: String = self.chars[self.pos..self.pos + 4].iter().collect();
                            self.pos += 4;
                            let n = u32::from_str_radix(&hex, 16).map_err(|_| "bad \\u")?;
                            out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                c => out.push(c),
            }
        }
        Err("unterminated string".into())
    }
    fn value(&mut self) -> Result<JsonVal, String> {
        self.ws();
        match self.peek() {
            Some('"') => Ok(JsonVal::Str(self.string()?)),
            Some('[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(']') { self.pos += 1; return Ok(JsonVal::Arr(items)); }
                loop {
                    items.push(self.string()?);
                    self.ws();
                    match self.peek() {
                        Some(',') => { self.pos += 1; }
                        Some(']') => { self.pos += 1; break; }
                        _ => return Err("bad array".into()),
                    }
                }
                Ok(JsonVal::Arr(items))
            }
            Some(_) => {
                let start = self.pos;
                while self.pos < self.chars.len()
                    && !matches!(self.chars[self.pos], ',' | '}' | ']' | ' ' | '\t') {
                    self.pos += 1;
                }
                let raw: String = self.chars[start..self.pos].iter().collect();
                if raw == "null" { Ok(JsonVal::Null) }
                else { raw.parse::<f64>().map(JsonVal::Num).map_err(|_| format!("bad value {raw}")) }
            }
            None => Err("unexpected eof".into()),
        }
    }
}

enum JsonVal { Str(String), Num(f64), Arr(Vec<String>), Null }

pub fn parse_jsonl(text: &str) -> (Vec<Record>, Vec<Issue>) {
    let (mut records, mut issues) = (Vec::new(), Vec::new());
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() { continue; }
        match parse_json_record(line) {
            Ok(mut r) => {
                if r.cost == 0 { r.cost = r.body.len() + 24; }
                r.line = i + 1;
                records.push(r);
            }
            Err(e) => issues.push(issue("error", "jsonl", e, None, i + 1)),
        }
    }
    (records, issues)
}

fn parse_json_record(line: &str) -> Result<Record, String> {
    let mut p = JsonParser { chars: line.chars().collect(), pos: 0, _src: line };
    let mut r = Record::default();
    p.expect('{')?;
    loop {
        p.ws();
        if p.peek() == Some('}') { p.pos += 1; break; }
        let key = p.string()?;
        p.expect(':')?;
        match (key.as_str(), p.value()?) {
            ("id", JsonVal::Str(v)) => r.id = v,
            ("kind", JsonVal::Str(v)) => r.kind = v,
            ("body", JsonVal::Str(v)) => r.body = v,
            ("ev", JsonVal::Str(v)) => r.ev = v,
            ("exp", JsonVal::Str(v)) => r.exp = Some(v),
            ("exp", JsonVal::Null) => r.exp = None,
            ("src", JsonVal::Str(v)) => r.src = Some(v),
            ("src", JsonVal::Null) => r.src = None,
            ("rev", JsonVal::Str(v)) => r.rev = Some(v),
            ("rev", JsonVal::Null) => r.rev = None,
            ("scope", JsonVal::Str(v)) => r.scope = v,
            ("tier", JsonVal::Str(v)) => r.tier = v,
            ("trust", JsonVal::Num(v)) if v.is_finite() => r.trust = v,
            ("cost", JsonVal::Num(v)) if v >= 0.0 && v.fract() == 0.0 => r.cost = v as usize,
            ("line", JsonVal::Num(v)) => r.line = v as usize,
            ("supersedes", JsonVal::Arr(v)) => r.supersedes = v,
            ("triggers", JsonVal::Arr(v)) => r.triggers = v,
            ("id"|"kind"|"body"|"ev"|"exp"|"src"|"rev"|"scope"|"tier"|"trust"|"cost"|"supersedes"|"triggers", _) =>
                return Err(format!("field {key} has wrong type")),
            _ => {} // unknown fields ignored
        }
        p.ws();
        match p.peek() {
            Some(',') => { p.pos += 1; }
            Some('}') => { p.pos += 1; break; }
            _ => return Err("bad object".into()),
        }
    }
    if r.id.is_empty() || r.kind.is_empty() || r.body.is_empty() {
        return Err("record missing id/kind/body".into());
    }
    Ok(r)
}

// ---- validate ----

fn secret_like(body: &str) -> bool {
    let lower = body.to_lowercase();
    body.contains("-----BEGIN")
        || (body.len() >= 20 && body.split_whitespace().any(|w| w.starts_with("AKIA") && w.len() >= 20))
        || body.split_whitespace().any(|w| w.starts_with("ghp_") && w.len() >= 24)
        || ["api_key", "api-key", "apikey", "secret", "password", "token"].iter()
            .any(|k| lower.contains(&format!("{k}=")) || lower.contains(&format!("{k}:")))
}

fn valid_exp(exp: &str) -> bool {
    let b = exp.as_bytes();
    if exp.len() != 10 || b[4] != b'-' || b[7] != b'-'
        || !exp.chars().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return false;
    }
    let (y, m, d): (i64, u32, u32) = (exp[0..4].parse().unwrap_or(0),
        exp[5..7].parse().unwrap_or(0), exp[8..10].parse().unwrap_or(0));
    if !(1..=12).contains(&m) || d == 0 { return false; }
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

/// Validate records; `today` is YYYY-MM-DD.
pub fn validate(records: &[Record], today: &str) -> Vec<Issue> {
    let mut issues = Vec::new();
    let mut seen: HashMap<&str, &Record> = HashMap::new();
    for r in records {
        let mut add = |level, code, msg: String, issues: &mut Vec<Issue>| {
            issues.push(issue(level, code, msg, Some(&r.id), r.line));
        };
        if seen.insert(&r.id, r).is_some() {
            add("error", "dup-id", format!("duplicate id {}", r.id), &mut issues);
        }
        if r.id.is_empty() || !r.id.chars().next().unwrap().is_ascii_alphanumeric()
            || !r.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            add("error", "id", format!("bad id {}", r.id), &mut issues);
        }
        if !"rgstpfdq".contains(&r.kind) || r.kind.len() != 1 {
            add("error", "kind", format!("unknown kind {}", r.kind), &mut issues);
        }
        if evidence_weight(&r.ev).is_none() {
            add("error", "ev", format!("unknown evidence {}", r.ev), &mut issues);
        }
        if tier_rank(&r.tier).is_none() {
            add("error", "tier", format!("unknown tier {}", r.tier), &mut issues);
        }
        if !(0.0..=1.0).contains(&r.trust) {
            add("error", "trust", "trust outside 0..1".into(), &mut issues);
        }
        if r.cost == 0 {
            add("error", "cost", "cost must be > 0".into(), &mut issues);
        }
        if r.body.trim().is_empty() {
            add("error", "body", "empty body".into(), &mut issues);
        }
        if r.scope.is_empty() || !r.scope.chars().all(|c| c.is_alphanumeric() || "_.:/*-".contains(c)) {
            add("error", "scope", format!("bad scope {}", r.scope), &mut issues);
        }
        if let Some(exp) = &r.exp {
            if !valid_exp(exp) {
                add("error", "exp", format!("bad exp {exp}"), &mut issues);
            } else if exp.as_str() < today {
                add("warn", "expired", format!("expired {exp}"), &mut issues);
            }
        }
        if let Some(rev) = &r.rev {
            if !valid_exp(rev) {
                add("error", "rev", format!("bad rev {rev}"), &mut issues);
            }
        }
        if r.ev == "verified" && r.src.is_none() {
            add("warn", "src", "verified without src".into(), &mut issues);
        }
        if secret_like(&r.body) {
            add("warn", "secret-like", "body looks secret-like (redacted)".into(), &mut issues);
        }
        if r.supersedes.contains(&r.id) {
            add("error", "supersedes", "self-supersede".into(), &mut issues);
        }
    }
    for r in records {
        for t in &r.supersedes {
            if !seen.contains_key(t.as_str()) {
                issues.push(issue("warn", "supersedes-missing",
                    format!("supersedes unknown {t}"), Some(&r.id), r.line));
            }
        }
    }
    fn visit<'a>(n: &'a str, seen: &HashMap<&'a str, &'a Record>,
                 state: &mut HashMap<&'a str, u8>, issues: &mut Vec<Issue>) {
        state.insert(n, 1);
        if let Some(r) = seen.get(n) {
            for m in &r.supersedes {
                if let Some((&mk, _)) = seen.get_key_value(m.as_str()) {
                    match state.get(mk) {
                        Some(1) => issues.push(issue("error", "supersedes-cycle",
                            format!("cycle via {n}->{m}"), Some(n), r.line)),
                        None => visit(mk, seen, state, issues),
                        _ => {}
                    }
                }
            }
        }
        state.insert(n, 2);
    }
    let mut state: HashMap<&str, u8> = HashMap::new();
    let ids: Vec<&str> = seen.keys().copied().collect();
    for id in ids {
        if !state.contains_key(id) {
            visit(id, &seen, &mut state, &mut issues);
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
    pub today: String,
}

impl Default for QueryOpts {
    fn default() -> Self {
        QueryOpts { k: 10, budget: None, budget_tier: "small".into(), scope: None,
                    max_tier: "cold".into(), include_superseded: false,
                    today: today_utc() } // real UTC today; expired excluded by default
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
    s.to_lowercase().split(|c: char| !(c.is_alphanumeric() && c != '_'))
        .filter(|t| t.chars().count() >= 2 && !STOP.contains(t))
        .map(str::to_string).collect()
}

/// BM25-lite + trigger boost, packed by score/cost into the budget.
pub fn query(records: &[Record], q: &str, opts: &QueryOpts) -> Vec<Hit> {
    let budget = opts.budget
        .or_else(|| budget_tier(&opts.budget_tier))
        .unwrap_or(2000);
    let max_tier = tier_rank(&opts.max_tier).unwrap_or(2);
    let qt = tokens(q);
    if qt.is_empty() {
        return Vec::new();
    }
    if opts.k == 0 || (opts.max_tier != "hot" && opts.max_tier != "warm" && opts.max_tier != "cold") {
        return Vec::new();
    }
    let by_id: HashMap<&str, &Record> = records.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut cyclic: HashSet<&str> = HashSet::new();
    for r in records {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = r.supersedes.iter().map(String::as_str).collect();
        while let Some(cur) = stack.pop() {
            if cur == r.id { cyclic.insert(r.id.as_str()); break; }
            if seen.insert(cur) {
                if let Some(tgt) = by_id.get(cur) {
                    stack.extend(tgt.supersedes.iter().map(String::as_str));
                }
            }
        }
    }
    let mut superseded: HashSet<&str> = HashSet::new();
    for r in records {
        if r.ev != "verified" && r.ev != "reported" { continue; }
        if let Some(exp) = &r.exp {
            if !valid_exp(exp) || exp.as_str() < opts.today.as_str() { continue; }
        }
        for t in &r.supersedes {
            let Some(tgt) = by_id.get(t.as_str()) else { continue };
            if t == &r.id || (cyclic.contains(r.id.as_str()) && cyclic.contains(t.as_str())) { continue; }
            if evidence_weight(&r.ev).unwrap_or(0.0) < evidence_weight(&tgt.ev).unwrap_or(0.4) { continue; }
            if (tgt.kind == "g" || tgt.kind == "r") && r.kind != tgt.kind { continue; }
            if r.scope != "global" && tgt.scope != "global" && tgt.scope != r.scope { continue; }
            if r.scope != "global" && tgt.scope == "global"
                && opts.scope.as_deref() != Some(r.scope.as_str()) { continue; }
            superseded.insert(t.as_str());
        }
    }
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut docs: HashMap<&str, Vec<String>> = HashMap::new();
    for r in records {
        let mut toks = tokens(&r.body);
        toks.extend(r.triggers.iter().map(|t| t.to_lowercase()));
        for t in toks.iter().collect::<HashSet<_>>() {
            *df.entry(t.clone()).or_insert(0) += 1;
        }
        docs.insert(&r.id, toks);
    }
    let n = records.len().max(1) as f64;
    let mut scored: Vec<(f64, &Record)> = Vec::new();
    for r in records {
        if tier_rank(&r.tier).unwrap_or(1) > max_tier {
            continue;
        }
        if let Some(scope) = &opts.scope {
            let prefix = format!("{}/", scope.trim_end_matches('/'));
            if !(r.scope == *scope || r.scope.starts_with(&prefix) || r.scope == "global") {
                continue;
            }
        }
        if !opts.include_superseded && superseded.contains(r.id.as_str()) {
            continue;
        }
        if r.ev == "failed" {
            continue;
        }
        if let Some(exp) = &r.exp {
            if !valid_exp(exp) || exp.as_str() < opts.today.as_str() {
                continue;
            }
        }
        let toks = &docs[r.id.as_str()];
        let mut score = 0.0;
        for t in &qt {
            let tf = toks.iter().filter(|x| *x == t).count() as f64;
            if tf > 0.0 {
                let d = *df.get(t).unwrap_or(&0) as f64;
                score += (1.0 + (n - d + 0.5) / (d + 0.5)).ln() * tf / (tf + 1.2);
            }
            if r.triggers.iter().any(|x| x.to_lowercase() == *t) {
                score += 1.5;
            }
        }
        if score <= 0.0 {
            continue;
        }
        score *= (0.5 + 0.5 * r.trust) * evidence_weight(&r.ev).unwrap_or(0.4);
        score *= match r.tier.as_str() { "hot" => 1.2, "cold" => 0.7, _ => 1.0 };
        scored.push((score, r));
    }
    scored.sort_by(|a, b| {
        (a.1.kind != "g").cmp(&(b.1.kind != "g")).then(
            (b.0 / b.1.cost.max(1) as f64).partial_cmp(&(a.0 / a.1.cost.max(1) as f64))
                .unwrap_or(std::cmp::Ordering::Equal))
    });
    let (mut picked, mut used) = (Vec::new(), 0usize);
    for (score, r) in scored {
        if picked.len() >= opts.k {
            break;
        }
        if used + r.cost > budget {
            continue;
        }
        used += r.cost;
        picked.push((score, r));
    }
    picked.sort_by(|a, b| (a.1.kind != "g").cmp(&(b.1.kind != "g")).then(b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal)));
    picked.into_iter()
        .map(|(score, r)| Hit { record: r.clone(), score: (score * 1e4).round() / 1e4 })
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
        let used: usize = query(&recs, "merge memory format",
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
        assert_eq!(bad.records[0].body, "body here");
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
}

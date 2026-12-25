// Package capri is a micro-SDK for .capri/1 records.
// MIT License, copyright (c) 2026 Hamudifr. Stdlib only, no network.
//
// Semantics mirror ../python, ../ts and the core SDK where feasible: strict
// header (tab ok, first/once, eol/sha), compact trigger inheritance,
// negative triggers + query negation, escaped body tokens, byte-exact
// verbatim, #include listing (resolution is the caller's job in Go).
// Single-char terms/triggers match (stopwords excepted); scope is a glob
// (`*`/`?` within a segment, `**` across segments, concrete scope = prefix);
// default cost = 24 + body length in Unicode code points (not bytes).
package capri

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Record struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Body       string   `json:"body"`
	Ev         string   `json:"ev"`
	Exp        string   `json:"exp,omitempty"`
	Src        string   `json:"src,omitempty"`
	Trust      float64  `json:"trust"`
	TrustTier  string   `json:"trust_tier,omitempty"`
	Scope      string   `json:"scope"`
	Supersedes []string `json:"supersedes"`
	Tier       string   `json:"tier"`
	Cost       int      `json:"cost"`
	Rev        string   `json:"rev,omitempty"`
	Triggers   []string `json:"triggers"`
	Neg        []string `json:"neg"`
	Line       int      `json:"line"`
}

type Issue struct {
	Level   string `json:"level"` // error | warn
	Code    string `json:"code"`
	Message string `json:"message"`
	ID      string `json:"id,omitempty"`
	Line    int    `json:"line"`
}

type Parsed struct {
	Records  []Record
	Verbatim []string
	Issues   []Issue
	Includes []string
}

const (
	maxText    = 10_000_000
	maxLine    = 100_000
	maxRecords = 100_000
)

var (
	Kinds       = map[string]bool{"r": true, "g": true, "s": true, "t": true, "p": true, "f": true, "d": true, "q": true}
	Evidence    = map[string]float64{"verified": 1, "reported": 0.8, "inferred": 0.6, "unverified": 0.4, "waived": 0.2, "failed": 0}
	Tiers       = map[string]int{"hot": 0, "warm": 1, "cold": 2}
	BudgetTiers = map[string]int{"tiny": 500, "small": 2000, "medium": 8000, "large": 32000}
	trustTiers  = map[string]bool{"system": true, "repo": true, "user": true, "external": true}
	tierAlias   = map[string]string{"L1": "hot", "L2": "warm", "L3": "warm", "L4": "cold"}
	metaLike    = map[string]bool{"confidence": true, "expires": true, "expiry": true, "evidence": true, "source": true, "trigger": true, "triggers": true, "priority": true, "prio": true, "author": true, "namespace": true, "supersede": true, "authority": true, "status": true, "sensitivity": true, "hash": true, "lang": true, "valid_until": true, "until": true}
	stopwords   = map[string]bool{"the": true, "a": true, "an": true, "and": true, "or": true, "of": true, "to": true, "in": true, "is": true, "are": true, "for": true, "on": true, "with": true, "without": true, "when": true, "what": true, "how": true, "this": true, "that": true, "it": true, "be": true, "as": true, "at": true, "by": true, "from": true, "der": true, "die": true, "das": true, "und": true, "oder": true, "ist": true, "im": true, "am": true, "ein": true, "eine": true, "mit": true, "für": true, "von": true, "zu": true, "den": true, "dem": true, "des": true}
	recRe       = regexp.MustCompile(`^@(\S+)\s+([a-z])\s+(.*)$`)
	fieldRe     = regexp.MustCompile(`^(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=(\S+)$`)
	fieldLikeRe = regexp.MustCompile(`^[a-z][a-z0-9_]*=\S+$`)
	trigRe      = regexp.MustCompile(`^!([\p{L}\p{N}_\-äöüß,]+|-)$`)
	trigValRe   = regexp.MustCompile(`^[\p{L}\p{N}_\-äöüß]+$`)
	refRe       = regexp.MustCompile(`^\^(\d+)$`)
	floatRe     = regexp.MustCompile(`^-?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)
	intRe       = regexp.MustCompile(`^-?\d+$`)
	secretRe    = regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16}|-----BEGIN|ghp_[A-Za-z0-9]{20,}|(api[_-]?key|secret|password|token)\s*[:=]\s*\S+)`)
	tokenRe     = regexp.MustCompile(`[\p{L}\p{N}]+`)
	negQueryRe  = regexp.MustCompile(`(?:^|\s)-([\p{L}\p{N}]+)`)
	idRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	scopeSegRe  = regexp.MustCompile(`^[\p{L}\p{N}_.*?-]+$`)
	dateRe      = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})$`)
	shaRe       = regexp.MustCompile(`^[0-9a-f]{12}$`)
	verbEscRe   = regexp.MustCompile(`^\\+===end===\r?$`)
	tokRe       = regexp.MustCompile(`\S+`)
)

func tokens(s string) []string {
	var out []string
	for _, t := range tokenRe.FindAllString(strings.ToLower(s), -1) {
		if !stopwords[t] {
			out = append(out, t)
		}
	}
	return out
}

// defaultCost: 24 + body length in Unicode code points (not UTF-8 bytes,
// not UTF-16 units, not grapheme clusters): "café \U0001F600" = 6 -> 30.
func defaultCost(body string) int {
	return utf8.RuneCountInString(body) + 24
}

// validScope: scope glob shape (core parity): `/`-joined segments of
// letters/numbers/`_`/`.`/`-`/`*`/`?`; `**` only as a whole segment; no
// empty/`.`/`..` segment; <=200 code points, <=32 segments.
func validScope(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > 200 {
		return false
	}
	segs := strings.Split(s, "/")
	if len(segs) > 32 {
		return false
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." ||
			(strings.Contains(seg, "**") && seg != "**") ||
			!scopeSegRe.MatchString(seg) {
			return false
		}
	}
	return true
}

func segMatch(pat, seg string) bool {
	p, v := []rune(pat), []rune(seg) // code points: ? = one code point
	dp := make([]bool, len(v)+1)
	dp[0] = true
	for _, pc := range p {
		ndp := make([]bool, len(v)+1)
		ndp[0] = dp[0] && pc == '*'
		for j, sc := range v {
			if pc == '*' {
				ndp[j+1] = dp[j+1] || ndp[j]
			} else {
				ndp[j+1] = dp[j] && (pc == '?' || pc == sc)
			}
		}
		dp = ndp
	}
	return dp[len(v)]
}

func segOverlap(pat, other string) bool {
	p, q := []rune(pat), []rune(other)
	dp := make([]bool, len(q)+1)
	dp[0] = true
	for j := range q {
		dp[j+1] = dp[j] && q[j] == '*'
	}
	for i, pc := range p {
		ndp := make([]bool, len(q)+1)
		ndp[0] = true
		for _, c := range p[:i+1] {
			ndp[0] = ndp[0] && c == '*'
		}
		for j, qc := range q {
			if pc == '*' || qc == '*' {
				ndp[j+1] = dp[j+1] || ndp[j]
			} else {
				ndp[j+1] = dp[j] && (pc == '?' || qc == '?' || pc == qc)
			}
		}
		dp = ndp
	}
	return dp[len(q)]
}

func scopeOverlap(a, b string) bool {
	if !validScope(a) || !validScope(b) {
		return a == b
	}
	p, q := strings.Split(a, "/"), strings.Split(b, "/")
	dp := make([]bool, len(q)+1)
	dp[0] = true
	for j := range q {
		dp[j+1] = dp[j] && q[j] == "**"
	}
	for i, ps := range p {
		ndp := make([]bool, len(q)+1)
		ndp[0] = true
		for _, seg := range p[:i+1] {
			ndp[0] = ndp[0] && seg == "**"
		}
		for j, qs := range q {
			if ps == "**" || qs == "**" {
				ndp[j+1] = dp[j+1] || ndp[j]
			} else {
				ndp[j+1] = dp[j] && segOverlap(ps, qs)
			}
		}
		dp = ndp
	}
	return dp[len(q)]
}

// scopeCovers: every concrete scope matching other also matches pat. A
// concrete pat also covers descendants (legacy prefix); a glob covers
// exactly what it matches (`repo/*` does not cover `repo/capri/sub`).
func scopeCovers(pat, other string) bool {
	if pat == "global" {
		return true
	}
	if !validScope(pat) || !validScope(other) {
		return pat == other
	}
	p := strings.Split(pat, "/")
	if !strings.ContainsAny(pat, "*?") {
		p = append(p, "**")
	}
	q := strings.Split(other, "/")
	dp := make([]bool, len(p)+1)
	dp[len(p)] = true
	for i := len(p) - 1; i >= 0; i-- {
		dp[i] = dp[i+1] && p[i] == "**"
	}
	for j := len(q) - 1; j >= 0; j-- {
		ndp := make([]bool, len(p)+1)
		for i := len(p) - 1; i >= 0; i-- {
			switch {
			case p[i] == "**":
				ndp[i] = dp[i] || ndp[i+1]
			case q[j] == "**":
				ndp[i] = false
			default:
				segOK := false
				if !strings.ContainsAny(q[j], "*?") {
					segOK = segMatch(p[i], q[j])
				} else {
					segOK = p[i] == "*" || p[i] == q[j]
				}
				ndp[i] = segOK && dp[i+1]
			}
		}
		dp = ndp
	}
	return dp[0]
}

func scopeVisible(queryScope, recordScope string) bool {
	return recordScope == "global" || scopeOverlap(recordScope, queryScope) ||
		scopeCovers(queryScope, recordScope)
}

func validDate(s string) bool {
	m := dateRe.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	y, _ := strconv.Atoi(m[1])
	mo, _ := strconv.Atoi(m[2])
	d, _ := strconv.Atoi(m[3])
	if y < 1 || mo < 1 || mo > 12 || d < 1 {
		return false
	}
	leap := (y%4 == 0 && y%100 != 0) || y%400 == 0
	dim := []int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if leap {
		dim[1] = 29
	}
	return d <= dim[mo-1]
}

func needsEscape(tok string) bool {
	for {
		if fieldRe.MatchString(tok) || trigRe.MatchString(tok) || refRe.MatchString(tok) {
			return true
		}
		if fieldLikeRe.MatchString(tok) && metaLike[strings.SplitN(tok, "=", 2)[0]] {
			return true
		}
		if strings.HasPrefix(tok, `\`) {
			tok = tok[1:]
			continue
		}
		return false
	}
}

func splitTriggers(parts []string) (trig, neg []string) {
	trig, neg = []string{}, []string{}
	for _, p := range parts {
		switch {
		case p == "":
		case strings.HasPrefix(p, "-") && len(p) > 1:
			neg = append(neg, p[1:])
		case p != "-":
			trig = append(trig, p)
		}
	}
	return trig, neg
}

// convertField returns the canonical key and typed value, or "" after
// recording an issue. Values are string, float64, int, or []string.
func convertField(k, v string, issues *[]Issue, id string, line int) (string, interface{}) {
	switch k {
	case "conf", "trust":
		if k == "trust" && trustTiers[v] {
			return "trust_tier", v
		}
		if !floatRe.MatchString(v) {
			*issues = append(*issues, Issue{"error", "trust", "bad trust " + v, id, line})
			return "", nil
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			*issues = append(*issues, Issue{"error", "trust", "bad trust " + v, id, line})
			return "", nil
		}
		return "trust", f
	case "cost":
		if !intRe.MatchString(v) {
			*issues = append(*issues, Issue{"error", "cost", "bad cost " + v, id, line})
			return "", nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n > 1_000_000_000_000_000 || n < -1_000_000_000_000_000 {
			*issues = append(*issues, Issue{"error", "cost", "bad cost " + v, id, line})
			return "", nil
		}
		return "cost", n
	case "supersedes", "sup":
		parts := strings.Split(v, ",")
		var out []string
		for _, p := range parts {
			if p == "" {
				*issues = append(*issues, Issue{"error", "supersedes", "empty supersedes entry", id, line})
			} else {
				out = append(out, p)
			}
		}
		if out == nil {
			out = []string{}
		}
		return "supersedes", out
	case "tier":
		if a, ok := tierAlias[v]; ok {
			return "tier", a
		}
		return "tier", v
	case "review":
		return "rev", v
	default:
		return k, v
	}
}

func canonOf(k, v string) string {
	switch {
	case k == "trust" && trustTiers[v]:
		return "trust_tier"
	case k == "conf" || k == "trust":
		return "trust"
	case k == "sup" || k == "supersedes":
		return "supersedes"
	case k == "rev" || k == "review":
		return "rev"
	default:
		return k
	}
}

func applyField(r *Record, k string, v interface{}) {
	switch k {
	case "ev":
		r.Ev = v.(string)
	case "exp":
		r.Exp = v.(string)
	case "src":
		r.Src = v.(string)
	case "scope":
		r.Scope = v.(string)
	case "tier":
		r.Tier = v.(string)
	case "rev":
		r.Rev = v.(string)
	case "trust_tier":
		r.TrustTier = v.(string)
	case "trust":
		r.Trust = v.(float64)
	case "cost":
		r.Cost = v.(int)
	case "supersedes":
		r.Supersedes = append([]string{}, v.([]string)...)
	}
}

var headerFields = map[string]bool{"src": true, "ev": true, "exp": true, "conf": true, "trust": true, "scope": true, "tier": true, "cost": true, "rev": true}

func headerTokens(toks []string, allowed map[string]bool, issues *[]Issue, line int) (map[string]interface{}, int, string, bool, bool) {
	defaults := map[string]interface{}{}
	seen := map[string]bool{}
	eol, sha := 0, ""
	hasEol, hasSha := false, false
	for _, tok := range toks {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			*issues = append(*issues, Issue{"error", "header", "bad header token " + tok, "", line})
			continue
		}
		if seen[k] {
			*issues = append(*issues, Issue{"error", "header", "duplicate header field " + k, "", line})
			continue
		}
		seen[k] = true
		if v == "" {
			*issues = append(*issues, Issue{"error", "header", "empty header field " + k, "", line})
			continue
		}
		if k == "eol" && allowed["eol"] {
			if v == "0" || v == "1" {
				eol, _ = strconv.Atoi(v)
				hasEol = true
			} else {
				*issues = append(*issues, Issue{"error", "header", "bad eol " + v, "", line})
			}
			continue
		}
		if k == "sha" && allowed["sha"] {
			if shaRe.MatchString(v) {
				sha, hasSha = v, true
			} else {
				*issues = append(*issues, Issue{"error", "header", "bad sha " + v, "", line})
			}
			continue
		}
		if !allowed[k] {
			*issues = append(*issues, Issue{"error", "header", "bad header field " + k, "", line})
			continue
		}
		if ck, cv := convertField(k, v, issues, "", line); ck != "" {
			defaults[ck] = cv
		}
	}
	return defaults, eol, sha, hasEol, hasSha
}

// Parse parses .capri text. #include lines are listed, not resolved.
func Parse(text string) Parsed {
	var out Parsed
	if len(text) > maxText {
		out.Issues = append(out.Issues, Issue{"error", "limit", "input too large", "", 0})
		return out
	}
	defaults := map[string]interface{}{}
	compact, headerSeen := false, false
	eol, hsha := 0, ""
	var prevTrig, prevNeg []string
	var verb []string
	verbActive, verbDiscard, verbDone := false, false, false
	limitReported := false
	var costExplicit []bool
	lines := strings.Split(text, "\n") // \n only: CRLF stays byte-exact in verbatim
	for idx, raw := range lines {
		ln := idx + 1
		if len(raw) > maxLine {
			out.Issues = append(out.Issues, Issue{"error", "limit", "line too large", "", ln})
			if !verbActive {
				continue
			}
		}
		if verbActive {
			if raw == "===end===" || raw == "===end===\r" {
				if !verbDiscard {
					block := strings.Join(verb, "\n")
					if eol == 1 {
						block += "\n"
					}
					out.Verbatim = append(out.Verbatim, block)
					verbDone = true
				}
				verb, verbActive = nil, false
				continue
			}
			if verbEscRe.MatchString(raw) {
				verb = append(verb, raw[1:])
			} else {
				verb = append(verb, raw)
			}
			continue
		}
		if raw == "===verbatim===" || raw == "===verbatim===\r" {
			verb, verbActive, verbDiscard = []string{}, true, verbDone
			if verbDone {
				out.Issues = append(out.Issues, Issue{"error", "verbatim", "multiple verbatim blocks", "", ln})
			}
			continue
		}
		s := strings.TrimSuffix(raw, "\r")
		switch {
		case s == "#capri/1" || strings.HasPrefix(s, "#capri/1 ") || strings.HasPrefix(s, "#capri/1\t"):
			if len(out.Records) > 0 || verbDone {
				out.Issues = append(out.Issues, Issue{"error", "header", "misplaced header", "", ln})
				continue
			}
			if headerSeen {
				out.Issues = append(out.Issues, Issue{"error", "header", "duplicate header", "", ln})
				continue
			}
			headerSeen, compact = true, true
			allowed := map[string]bool{"eol": true, "sha": true}
			for k := range headerFields {
				allowed[k] = true
			}
			d, e, h, hasEol, hasSha := headerTokens(strings.Fields(s)[1:], allowed, &out.Issues, ln)
			for k, v := range d {
				defaults[k] = v
			}
			if hasEol {
				eol = e
			}
			if hasSha {
				hsha = h
			}
		case strings.HasPrefix(s, "#capri/"):
			out.Issues = append(out.Issues, Issue{"error", "version", "unsupported format version " + strings.Fields(s)[0], "", ln})
		case s == "#defaults" || strings.HasPrefix(s, "#defaults ") || strings.HasPrefix(s, "#defaults\t"):
			allowed := map[string]bool{"supersedes": true, "sup": true}
			for k := range headerFields {
				allowed[k] = true
			}
			d, _, _, _, _ := headerTokens(strings.Fields(s)[1:], allowed, &out.Issues, ln)
			for k, v := range d {
				defaults[k] = v
			}
		case s == "#include" || strings.HasPrefix(s, "#include ") || strings.HasPrefix(s, "#include\t"):
			rest := strings.TrimSpace(s[len("#include"):])
			if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
				rest = rest[1 : len(rest)-1]
			}
			if rest != "" {
				out.Includes = append(out.Includes, rest)
			} else {
				out.Issues = append(out.Issues, Issue{"error", "include", "empty #include", "", ln})
			}
		case strings.TrimSpace(s) == "" || strings.HasPrefix(s, "#"):
			continue
		default:
			m := recRe.FindStringSubmatch(s)
			if m == nil {
				out.Issues = append(out.Issues, Issue{"error", "parse", "unparsed line", "", ln})
				continue
			}
			rid, kind, rest := m[1], m[2], m[3]
			explicit := map[string]interface{}{}
			seen := map[string]bool{}
			trigSeen := false
			var trig, neg []string
			pos := 0
			for _, loc := range tokRe.FindAllStringIndex(rest, -1) {
				tok := rest[loc[0]:loc[1]]
				if strings.HasPrefix(tok, `\`) && needsEscape(tok[1:]) {
					pos = loc[0] + 1
					break
				}
				if fm := fieldRe.FindStringSubmatch(tok); fm != nil {
					canon := canonOf(fm[1], fm[2])
					if seen[canon] {
						out.Issues = append(out.Issues, Issue{"error", "duplicate-field", "duplicate meta " + canon, rid, ln})
					} else {
						seen[canon] = true
						if ck, cv := convertField(fm[1], fm[2], &out.Issues, rid, ln); ck != "" {
							explicit[ck] = cv
						}
					}
				} else if fieldLikeRe.MatchString(tok) && metaLike[strings.SplitN(tok, "=", 2)[0]] {
					out.Issues = append(out.Issues, Issue{"error", "unknown-field", "unknown field " + strings.SplitN(tok, "=", 2)[0], rid, ln})
					if secretRe.MatchString(tok) {
						out.Issues = append(out.Issues, Issue{"warn", "secret-like", "field looks secret-like (redacted)", rid, ln})
					}
					pos = loc[0]
					break
				} else if fieldLikeRe.MatchString(tok) {
					pos = loc[0]
					break
				} else if trigRe.MatchString(tok) {
					if trigSeen {
						out.Issues = append(out.Issues, Issue{"error", "duplicate-field", "duplicate meta !", rid, ln})
					} else {
						trigSeen = true
						if tok == "!-" {
							trig, neg = []string{}, []string{}
						} else {
							trig, neg = splitTriggers(strings.Split(tok[1:], ","))
						}
					}
				} else {
					pos = loc[0]
					break
				}
				pos = loc[1]
			}
			body := strings.TrimSpace(rest[pos:])
			r := Record{ID: rid, Kind: kind, Body: body, Ev: "unverified", Trust: 0.5,
				Scope: "global", Supersedes: []string{}, Tier: "warm",
				Triggers: []string{}, Neg: []string{}, Line: ln}
			for k, v := range defaults {
				applyField(&r, k, v)
			}
			for k, v := range explicit {
				applyField(&r, k, v)
			}
			if trigSeen {
				r.Triggers, r.Neg = trig, neg
				prevTrig = append([]string{}, trig...)
				prevNeg = append([]string{}, neg...)
			} else if compact {
				r.Triggers = append([]string{}, prevTrig...)
				r.Neg = append([]string{}, prevNeg...)
			}
			_, costInExplicit := explicit["cost"]
			_, costInDefaults := defaults["cost"]
			explicitCost := costInExplicit || costInDefaults
			if !explicitCost {
				r.Cost = defaultCost(body)
			}
			if len(out.Records) >= maxRecords {
				if !limitReported {
					limitReported = true
					out.Issues = append(out.Issues, Issue{"error", "limit", "too many records", "", ln})
				}
				continue
			}
			out.Records = append(out.Records, r)
			costExplicit = append(costExplicit, explicitCost)
		}
	}
	if verbActive {
		out.Issues = append(out.Issues, Issue{"error", "verbatim", "unterminated verbatim block", "", 0})
	}
	if hsha != "" {
		ok := false
		if len(out.Verbatim) > 0 {
			sum := sha256.Sum256([]byte(out.Verbatim[0]))
			ok = hex.EncodeToString(sum[:])[:12] == hsha
		}
		if !ok {
			out.Issues = append(out.Issues, Issue{"error", "src-drift", "verbatim hash mismatch", "", 0})
		}
	}
	if len(out.Verbatim) > 0 {
		vlines := strings.Split(out.Verbatim[0], "\n")
		if eol == 1 && len(vlines) > 0 && vlines[len(vlines)-1] == "" {
			vlines = vlines[:len(vlines)-1]
		}
		for i := range out.Records {
			m := refRe.FindStringSubmatch(out.Records[i].Body)
			if m == nil || len(m[1]) > 9 {
				continue
			}
			if n, err := strconv.Atoi(m[1]); err == nil && n < len(vlines) {
				out.Records[i].Body = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(vlines[n]), "-* "))
				if !costExplicit[i] {
					out.Records[i].Cost = defaultCost(out.Records[i].Body)
				}
			}
		}
	}
	return out
}

// loneSurrogate reports whether a JSON line contains a \u escape that is
// not part of a valid surrogate pair (Go's decoder would silently replace
// it with U+FFFD; the other SDKs reject it).
func loneSurrogate(line string) bool {
	inStr := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if !inStr {
			if c == '"' {
				inStr = true
			}
			continue
		}
		switch c {
		case '"':
			inStr = false
		case '\\':
			if i+1 >= len(line) {
				return false
			}
			if line[i+1] != 'u' {
				i++
				continue
			}
			if i+5 >= len(line) {
				return false // malformed; the JSON decoder reports it
			}
			n, err := strconv.ParseUint(line[i+2:i+6], 16, 32)
			if err != nil {
				return false
			}
			i += 5
			if n >= 0xD800 && n <= 0xDBFF {
				// must be followed immediately by \uDC00-\uDFFF
				if i+6 < len(line) && line[i+1] == '\\' && line[i+2] == 'u' {
					m, err := strconv.ParseUint(line[i+3:i+7], 16, 32)
					if err == nil && m >= 0xDC00 && m <= 0xDFFF {
						i += 6
						continue
					}
				}
				return true
			}
			if n >= 0xDC00 && n <= 0xDFFF {
				return true
			}
		}
	}
	return false
}

func ParseJSONL(text string) ([]Record, []Issue) {
	var records []Record
	var issues []Issue
	if len(text) > maxText {
		return nil, []Issue{{"error", "limit", "input too large", "", 0}}
	}
	for i, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		ln := i + 1
		if len(line) > maxLine {
			issues = append(issues, Issue{"error", "limit", "line too large", "", ln})
			continue
		}
		if loneSurrogate(line) {
			issues = append(issues, Issue{"error", "jsonl", "lone surrogate in JSON string", "", ln})
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var raw map[string]interface{}
		if err := dec.Decode(&raw); err != nil || raw == nil {
			issues = append(issues, Issue{"error", "jsonl", "record must be a JSON object", "", ln})
			continue
		}
		var extra interface{}
		if err := dec.Decode(&extra); err != io.EOF {
			issues = append(issues, Issue{"error", "jsonl", "trailing data after record", "", ln})
			continue
		}
		// aliases: conf wins over numeric trust; sup/review; trust=<keyword>
		if v, ok := raw["conf"]; ok {
			if s, isStr := raw["trust"].(string); isStr {
				if _, has := raw["trust_tier"]; !has {
					raw["trust_tier"] = s
				}
			}
			raw["trust"] = v
		}
		if v, ok := raw["sup"]; ok {
			if _, has := raw["supersedes"]; !has {
				raw["supersedes"] = v
			}
		}
		if v, ok := raw["review"]; ok {
			if _, has := raw["rev"]; !has {
				raw["rev"] = v
			}
		}
		r := Record{Ev: "unverified", Trust: 0.5, Scope: "global", Tier: "warm",
			Supersedes: []string{}, Triggers: []string{}, Neg: []string{}, Line: ln}
		bad := ""
		reqStr := func(f string) string {
			v, ok := raw[f].(string)
			if !ok {
				bad = f + " must be a string"
			}
			return v
		}
		optStr := func(f string, dst *string) {
			v, present := raw[f]
			if !present {
				return
			}
			s, ok := v.(string)
			if !ok {
				bad = f + " must be a string"
				return
			}
			*dst = s
		}
		nullableStr := func(f string, dst *string) {
			v, present := raw[f]
			if !present || v == nil {
				return
			}
			s, ok := v.(string)
			if !ok {
				bad = f + " must be a string or null"
				return
			}
			*dst = s
		}
		strList := func(f string) []string {
			v, present := raw[f]
			if !present {
				return nil
			}
			if s, ok := v.(string); ok {
				var out []string
				for _, x := range strings.Split(s, ",") {
					if x != "" {
						out = append(out, x)
					}
				}
				if out == nil {
					out = []string{}
				}
				return out
			}
			arr, ok := v.([]interface{})
			if !ok {
				bad = f + " must be a list of strings"
				return nil
			}
			out := []string{}
			for _, x := range arr {
				s, ok := x.(string)
				if !ok {
					bad = f + " must be a list of strings"
					return nil
				}
				out = append(out, s)
			}
			return out
		}
		r.ID, r.Kind, r.Body = reqStr("id"), reqStr("kind"), reqStr("body")
		optStr("ev", &r.Ev)
		optStr("scope", &r.Scope)
		optStr("tier", &r.Tier)
		if a, ok := tierAlias[r.Tier]; ok {
			r.Tier = a
		}
		nullableStr("exp", &r.Exp)
		nullableStr("src", &r.Src)
		nullableStr("rev", &r.Rev)
		nullableStr("trust_tier", &r.TrustTier)
		if v, present := raw["trust"]; present {
			if s, ok := v.(string); ok {
				if !trustTiers[s] {
					bad = "bad trust " + s
				} else if r.TrustTier == "" {
					r.TrustTier = s
				}
			} else if num, ok := v.(json.Number); ok {
				f, err := strconv.ParseFloat(num.String(), 64)
				if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
					bad = "trust must be a finite number"
				} else {
					r.Trust = f
				}
			} else {
				bad = "trust must be a finite number"
			}
		}
		costPresent := false
		if v, present := raw["cost"]; present {
			costPresent = true
			num, ok := v.(json.Number)
			if !ok {
				bad = "cost must be an integer"
			} else if n, err := strconv.ParseInt(num.String(), 10, 64); err == nil &&
				n <= 1_000_000_000_000_000 && n >= -1_000_000_000_000_000 {
				r.Cost = int(n)
			} else if f, err := strconv.ParseFloat(num.String(), 64); err == nil &&
				!math.IsInf(f, 0) && f == math.Trunc(f) && math.Abs(f) <= 1e15 {
				r.Cost = int(f)
			} else {
				bad = "cost must be an integer"
			}
		}
		if v, present := raw["line"]; present {
			num, ok := v.(json.Number)
			valid := false
			if ok {
				if n, err := strconv.ParseInt(num.String(), 10, 64); err == nil && n >= 0 {
					valid = true
				} else if f, err := strconv.ParseFloat(num.String(), 64); err == nil &&
					f >= 0 && f == math.Trunc(f) && f <= 1e15 {
					valid = true
				}
			}
			if !valid {
				bad = "line must be a non-negative integer"
			}
		}
		if v := strList("supersedes"); v != nil {
			r.Supersedes = v
		}
		trig, negFromTrig := splitTriggers(strList("triggers"))
		r.Triggers = trig
		for _, x := range strList("neg") {
			if strings.HasPrefix(x, "-") && len(x) > 1 {
				x = x[1:]
			}
			r.Neg = append(r.Neg, x)
		}
		r.Neg = append(r.Neg, negFromTrig...)
		if bad != "" {
			issues = append(issues, Issue{"error", "jsonl", bad, "", ln})
			continue
		}
		if !costPresent {
			r.Cost = defaultCost(r.Body)
		}
		if len(records) >= maxRecords {
			issues = append(issues, Issue{"error", "limit", "too many records", "", ln})
			break
		}
		records = append(records, r)
	}
	return records, issues
}

func ToJSONL(records []Record) (string, error) {
	var b strings.Builder
	for _, r := range records {
		if r.Supersedes == nil {
			r.Supersedes = []string{}
		}
		if r.Triggers == nil {
			r.Triggers = []string{}
		}
		if r.Neg == nil {
			r.Neg = []string{}
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return "", err
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func graphOf(records []Record) map[string][]string {
	ids := map[string]bool{}
	for _, r := range records {
		ids[r.ID] = true
	}
	graph := map[string][]string{}
	for id := range ids {
		graph[id] = nil
	}
	seenEdges := map[[2]string]bool{}
	for _, r := range records {
		for _, t := range r.Supersedes {
			key := [2]string{r.ID, t}
			if ids[t] && t != r.ID && !seenEdges[key] {
				seenEdges[key] = true
				graph[r.ID] = append(graph[r.ID], t)
			}
		}
	}
	return graph
}

// cyclicNodes: nodes in a supersedes SCC of size > 1. Iterative Kosaraju.
func cyclicNodes(graph map[string][]string) map[string]bool {
	visited := map[string]bool{}
	var order []string
	type frame struct {
		node string
		i    int
	}
	for start := range graph {
		if visited[start] {
			continue
		}
		visited[start] = true
		stack := []frame{{start, 0}}
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.i < len(graph[top.node]) {
				nxt := graph[top.node][top.i]
				top.i++
				if !visited[nxt] {
					visited[nxt] = true
					stack = append(stack, frame{nxt, 0})
				}
			} else {
				order = append(order, top.node)
				stack = stack[:len(stack)-1]
			}
		}
	}
	rev := map[string][]string{}
	for a, bs := range graph {
		for _, b := range bs {
			rev[b] = append(rev[b], a)
		}
	}
	cyclic := map[string]bool{}
	assigned := map[string]bool{}
	for oi := len(order) - 1; oi >= 0; oi-- {
		start := order[oi]
		if assigned[start] {
			continue
		}
		var comp []string
		stack := []string{start}
		assigned[start] = true
		for len(stack) > 0 {
			node := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			comp = append(comp, node)
			for _, nxt := range rev[node] {
				if !assigned[nxt] {
					assigned[nxt] = true
					stack = append(stack, nxt)
				}
			}
		}
		if len(comp) > 1 {
			for _, c := range comp {
				cyclic[c] = true
			}
		}
	}
	return cyclic
}

// Validate checks records; today is YYYY-MM-DD (empty = real today).
func Validate(records []Record, today string) []Issue {
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}
	var issues []Issue
	seen := map[string]bool{}
	ids := map[string]bool{}
	for _, r := range records {
		ids[r.ID] = true
	}
	for i := range records {
		r := &records[i]
		add := func(level, code, msg string) {
			issues = append(issues, Issue{level, code, msg, r.ID, r.Line})
		}
		if seen[r.ID] {
			add("error", "dup-id", "duplicate id "+r.ID)
		}
		seen[r.ID] = true
		if !idRe.MatchString(r.ID) {
			add("error", "id", "bad id "+r.ID)
		}
		if !Kinds[r.Kind] {
			add("error", "kind", "unknown kind "+r.Kind)
		}
		if _, ok := Evidence[r.Ev]; !ok {
			add("error", "ev", "unknown evidence "+r.Ev)
		}
		if _, ok := Tiers[r.Tier]; !ok {
			add("error", "tier", "unknown tier "+r.Tier)
		}
		if math.IsNaN(r.Trust) || math.IsInf(r.Trust, 0) || r.Trust < 0 || r.Trust > 1 {
			add("error", "trust", "trust outside 0..1")
		}
		if r.TrustTier != "" && !trustTiers[r.TrustTier] {
			add("error", "trust", "bad trust tier "+r.TrustTier)
		}
		if r.TrustTier == "external" && (r.Kind == "g" || r.Kind == "r") {
			add("error", "trust", "untrusted policy")
		}
		if r.Cost <= 0 {
			add("error", "cost", "cost must be > 0")
		}
		if refRe.MatchString(r.Body) {
			add("error", "ref", "bad ref "+r.Body)
		} else if strings.TrimSpace(r.Body) == "" {
			add("error", "body", "empty body")
		}
		if !validScope(r.Scope) {
			add("error", "scope", "bad scope "+r.Scope)
		}
		if r.Exp != "" {
			if !validDate(r.Exp) {
				add("error", "exp", "bad exp "+r.Exp)
			} else if r.Exp < today {
				add("warn", "expired", "expired "+r.Exp)
			}
		}
		if r.Rev != "" && !validDate(r.Rev) {
			add("error", "rev", "bad rev "+r.Rev)
		}
		if r.Ev == "verified" && r.Src == "" {
			add("warn", "src", "verified without src")
		}
		if secretRe.MatchString(r.Body) {
			add("warn", "secret-like", "body looks secret-like (redacted)")
		}
		for _, t := range r.Supersedes {
			switch {
			case t == "":
				add("error", "supersedes", "empty supersedes entry")
			case t == r.ID:
				add("error", "supersedes", "self-supersede")
			case !ids[t]:
				add("warn", "supersedes-missing", "supersedes unknown "+t)
			}
		}
		for _, t := range append(append([]string{}, r.Triggers...), r.Neg...) {
			if !trigValRe.MatchString(t) {
				add("error", "trigger", "bad trigger "+t)
			}
		}
	}
	// Supersedes cycles: iterative DFS, one issue per back edge, O(N+E).
	graph := graphOf(records)
	lineOf := map[string]int{}
	for _, r := range records {
		if _, ok := lineOf[r.ID]; !ok {
			lineOf[r.ID] = r.Line
		}
	}
	color := map[string]int{}
	type frame struct {
		node string
		i    int
	}
	for start := range graph {
		if color[start] != 0 {
			continue
		}
		color[start] = 1
		path := []string{start}
		pathPos := map[string]int{start: 0}
		stack := []frame{{start, 0}}
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.i < len(graph[top.node]) {
				nxt := graph[top.node][top.i]
				top.i++
				if color[nxt] == 1 {
					cyc := append(append([]string{}, path[pathPos[nxt]:]...), nxt)
					issues = append(issues, Issue{"error", "supersedes-cycle",
						"cycle: " + strings.Join(cyc, "->"), top.node, lineOf[top.node]})
				} else if color[nxt] == 0 {
					color[nxt] = 1
					pathPos[nxt] = len(path)
					path = append(path, nxt)
					stack = append(stack, frame{nxt, 0})
				}
			} else {
				color[top.node] = 2
				path = path[:len(path)-1]
				delete(pathPos, top.node)
				stack = stack[:len(stack)-1]
			}
		}
	}
	return issues
}

type QueryOpts struct {
	K                 int  // 0 => 10 unless HasK
	HasK              bool // distinguish explicit K=0
	Budget            int  // chars; 0 => BudgetTier unless HasBudget
	HasBudget         bool // distinguish explicit Budget=0
	BudgetTier        string
	Scope             string
	MaxTier           string
	IncludeSuperseded bool
	IncludeExpired    bool
	IncludeFailed     bool
	Today             string
}

type Hit struct {
	Record
	Score float64 `json:"score"`
}

// Query ranks by BM25-lite + trigger boost, packed by score/cost into budget.
// Invalid options return no hits.
func Query(records []Record, q string, opts QueryOpts) []Hit {
	k := opts.K
	if k == 0 && !opts.HasK {
		k = 10
	}
	if k < 0 {
		return nil
	}
	if opts.BudgetTier != "" {
		if _, ok := BudgetTiers[opts.BudgetTier]; !ok {
			return nil
		}
	}
	budget := opts.Budget
	if budget == 0 && !opts.HasBudget {
		budget = BudgetTiers[opts.BudgetTier]
		if budget == 0 {
			budget = BudgetTiers["small"]
		}
	}
	if budget < 0 {
		return nil
	}
	maxTierName := opts.MaxTier
	if a, ok := tierAlias[maxTierName]; ok {
		maxTierName = a
	}
	maxTier := 2
	if maxTierName != "" {
		v, ok := Tiers[maxTierName]
		if !ok {
			return nil
		}
		maxTier = v
	}
	today := opts.Today
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}
	if !validDate(today) {
		return nil
	}
	scope := strings.TrimRight(opts.Scope, "/")
	if scope != "" && !validScope(scope) {
		return nil
	}
	if k == 0 || budget == 0 {
		return nil
	}
	negq := map[string]bool{}
	for _, m := range negQueryRe.FindAllStringSubmatch(strings.ToLower(q), -1) {
		if !stopwords[m[1]] {
			negq[m[1]] = true
		}
	}
	var qt []string
	qtSet := map[string]bool{}
	for _, t := range tokens(q) {
		if !negq[t] && !qtSet[t] {
			qtSet[t] = true
			qt = append(qt, t)
		}
	}
	if len(qt) == 0 {
		return nil
	}
	byID := map[string]*Record{}
	for i := range records {
		byID[records[i].ID] = &records[i]
	}
	cyclic := cyclicNodes(graphOf(records))
	superseded := map[string]bool{}
	if !opts.IncludeSuperseded {
		for _, r := range records {
			if r.Ev != "verified" && r.Ev != "reported" {
				continue
			}
			if r.TrustTier == "external" {
				continue
			}
			if r.Exp != "" && (!validDate(r.Exp) || r.Exp < today) {
				continue
			}
			for _, t := range r.Supersedes {
				tgt, ok := byID[t]
				if !ok || t == r.ID || (cyclic[r.ID] && cyclic[t]) {
					continue
				}
				tgtEv, ok := Evidence[tgt.Ev]
				if !ok {
					tgtEv = 0.4
				}
				if Evidence[r.Ev] < tgtEv {
					continue
				}
				if (tgt.Kind == "g" || tgt.Kind == "r") && r.Kind != tgt.Kind {
					continue
				}
				if r.Scope != "global" && tgt.Scope != "global" &&
					!scopeCovers(r.Scope, tgt.Scope) {
					continue
				}
				if r.Scope != "global" && tgt.Scope == "global" &&
					!(scope != "" && scopeCovers(r.Scope, scope)) {
					continue
				}
				superseded[t] = true
			}
		}
	}
	type doc struct {
		counts    map[string]int
		trigParts map[string]bool
		negParts  map[string]bool
	}
	df := map[string]int{}
	docs := make([]doc, len(records))
	parts := func(list []string) map[string]bool {
		out := map[string]bool{}
		for _, t := range list {
			for _, p := range strings.Split(strings.ToLower(t), "-") {
				if p != "" {
					out[p] = true
				}
			}
		}
		return out
	}
	for i, r := range records {
		counts := map[string]int{}
		for _, t := range tokens(r.Body) {
			counts[t]++
		}
		d := doc{counts, parts(r.Triggers), parts(r.Neg)}
		docs[i] = d
		uniq := map[string]bool{}
		for t := range counts {
			uniq[t] = true
		}
		for t := range d.trigParts {
			uniq[t] = true
		}
		for t := range uniq {
			df[t]++
		}
	}
	n := float64(max(len(records), 1))
	type scored struct {
		score float64
		idx   int
		r     Record
	}
	var all []scored
	for i, r := range records {
		tierRank, ok := Tiers[r.Tier]
		if !ok {
			tierRank = 1
		}
		if tierRank > maxTier {
			continue
		}
		if scope != "" && !scopeVisible(scope, r.Scope) {
			continue
		}
		if superseded[r.ID] {
			continue
		}
		if r.Ev == "failed" && !opts.IncludeFailed {
			continue
		}
		if !opts.IncludeExpired && r.Exp != "" && (!validDate(r.Exp) || r.Exp < today) {
			continue
		}
		d := docs[i]
		excluded := false
		for t := range d.negParts {
			if qtSet[t] {
				excluded = true
			}
		}
		for t := range negq {
			if d.counts[t] > 0 || d.trigParts[t] {
				excluded = true
			}
		}
		if excluded {
			continue
		}
		score := 0.0
		for _, t := range qt {
			if tf := d.counts[t]; tf > 0 {
				dd := float64(df[t])
				score += math.Log(1+(n-dd+0.5)/(dd+0.5)) * float64(tf) / (float64(tf) + 1.2)
			}
			if d.trigParts[t] {
				score += 1.5
			}
		}
		if score <= 0 {
			continue
		}
		ev, ok := Evidence[r.Ev]
		if !ok {
			ev = 0.4
		}
		trust := r.Trust
		if math.IsNaN(trust) || math.IsInf(trust, 0) {
			trust = 0.5
		}
		trust = math.Min(1, math.Max(0, trust))
		score *= (0.5 + 0.5*trust) * ev
		switch r.Tier {
		case "hot":
			score *= 1.2
		case "cold":
			score *= 0.7
		}
		all = append(all, scored{score, i, r})
	}
	eff := func(r Record) int { return max(r.Cost, 1) }
	sort.Slice(all, func(a, b int) bool {
		if (all[a].r.Kind == "g") != (all[b].r.Kind == "g") {
			return all[a].r.Kind == "g"
		}
		da := all[a].score / float64(eff(all[a].r))
		db := all[b].score / float64(eff(all[b].r))
		if da != db {
			return da > db
		}
		return all[a].idx < all[b].idx
	})
	var picked []scored
	used := 0
	for _, s := range all {
		if len(picked) >= k {
			break
		}
		if used+eff(s.r) > budget {
			continue
		}
		picked = append(picked, s)
		used += eff(s.r)
	}
	sort.Slice(picked, func(a, b int) bool {
		if (picked[a].r.Kind == "g") != (picked[b].r.Kind == "g") {
			return picked[a].r.Kind == "g"
		}
		if picked[a].score != picked[b].score {
			return picked[a].score > picked[b].score
		}
		return picked[a].idx < picked[b].idx
	})
	hits := make([]Hit, len(picked))
	for i, s := range picked {
		hits[i] = Hit{s.r, math.Round(s.score*1e4) / 1e4}
	}
	return hits
}


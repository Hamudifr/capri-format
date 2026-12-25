// Package capri is a micro-SDK for .capri/1 records.
// MIT License, copyright (c) 2026 Hamudifr. Stdlib only, no network.
//
// Semantics mirror ../python and ../ts: header defaults, #include listing
// (resolution is the caller's job in Go), budget tiers, trust, supersedes,
// scope, JSONL.
package capri

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Record struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Body       string   `json:"body"`
	Ev         string   `json:"ev"`
	Exp        string   `json:"exp,omitempty"`
	Src        string   `json:"src,omitempty"`
	Trust      float64  `json:"trust"`
	Scope      string   `json:"scope"`
	Supersedes []string `json:"supersedes"`
	Tier       string   `json:"tier"`
	Cost       int      `json:"cost"`
	Rev        string   `json:"rev,omitempty"`
	Triggers   []string `json:"triggers"`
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

var (
	Kinds       = map[string]bool{"r": true, "g": true, "s": true, "t": true, "p": true, "f": true, "d": true, "q": true}
	Evidence    = map[string]float64{"verified": 1, "reported": 0.8, "inferred": 0.6, "unverified": 0.4, "waived": 0.2, "failed": 0}
	Tiers       = map[string]int{"hot": 0, "warm": 1, "cold": 2}
	BudgetTiers = map[string]int{"tiny": 500, "small": 2000, "medium": 8000, "large": 32000}
	fields      = map[string]bool{"ev": true, "exp": true, "src": true, "conf": true, "trust": true, "scope": true, "supersedes": true, "sup": true, "tier": true, "cost": true, "rev": true, "review": true}
	fieldRe     = regexp.MustCompile(`^[a-z][a-z0-9_]*=\S+$`)
	secretRe    = regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16}|-----BEGIN|ghp_[A-Za-z0-9]{20,}|(api[_-]?key|secret|password|token)\s*[:=]\s*\S+)`)
	tokenRe     = regexp.MustCompile(`[\p{L}\p{N}]{2,}`)
	idRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	metaLike    = map[string]bool{"confidence": true, "expires": true, "expiry": true, "evidence": true, "source": true, "trigger": true, "triggers": true, "priority": true, "prio": true, "author": true, "namespace": true, "supersede": true, "authority": true, "status": true, "sensitivity": true, "hash": true, "lang": true, "valid_until": true, "until": true, "token": true, "secret": true, "password": true, "api_key": true}
	stopwords   = map[string]bool{"the": true, "a": true, "an": true, "and": true, "or": true, "of": true, "to": true, "in": true, "is": true, "are": true, "for": true, "on": true, "with": true, "without": true, "when": true, "what": true, "how": true, "this": true, "that": true, "it": true, "be": true, "as": true, "at": true, "by": true, "from": true, "der": true, "die": true, "das": true, "und": true, "oder": true, "ist": true, "im": true, "am": true, "ein": true, "eine": true, "mit": true, "für": true, "von": true, "zu": true, "den": true, "dem": true, "des": true}
	scopeRe     = regexp.MustCompile(`^[\w.:/*-]+$`)
	expRe       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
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

func validDate(s string) bool {
	if !expRe.MatchString(s) {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func applyKV(r *Record, kv map[string]string, issues *[]Issue, line int) {
	for k, v := range kv {
		if k == "sup" { k = "supersedes" }
		if k == "conf" { k = "trust" }
		if k == "review" { k = "rev" }
		if k == "tier" { v = map[string]string{"L1":"hot","L2":"warm","L3":"warm","L4":"cold"}[v]; if v == "" { v = kv["tier"] } }
		switch {
		case !fields[k] && k != "rev":
			*issues = append(*issues, Issue{"error", "unknown-field", "unknown field " + k, r.ID, line})
			if secretRe.MatchString(k + "=" + v) { *issues = append(*issues, Issue{"warn", "secret-like", "field looks secret-like (redacted)", r.ID, line}) }
		case k == "trust":
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				*issues = append(*issues, Issue{"error", "trust", "bad trust " + v, r.ID, line})
			} else {
				r.Trust = f
			}
		case k == "cost":
			n, err := strconv.Atoi(v)
			if err != nil {
				*issues = append(*issues, Issue{"error", "cost", "bad cost " + v, r.ID, line})
			} else {
				r.Cost = n
			}
		case k == "supersedes":
			r.Supersedes = splitCSV(v)
		case k == "ev":
			r.Ev = v
		case k == "exp":
			r.Exp = v
		case k == "src":
			r.Src = v
		case k == "scope":
			r.Scope = v
		case k == "tier":
			r.Tier = v
		case k == "rev":
			r.Rev = v
		}
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

// Parse parses .capri text. #include lines are listed, not resolved.
func Parse(text string) Parsed {
	var out Parsed
	defaults := map[string]string{}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		s := strings.TrimSpace(lines[i])
		ln := i + 1
		switch {
		case s == "":
			continue
		case s == "===verbatim===":
			var block []string
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "===end==="; i++ {
				block = append(block, lines[i])
			}
			out.Verbatim = append(out.Verbatim, strings.Join(block, "\n"))
		case strings.HasPrefix(s, "#capri/") && s != "#capri/1" && !strings.HasPrefix(s, "#capri/1 "):
			out.Issues = append(out.Issues, Issue{"error", "version", "unsupported format version " + strings.Fields(s)[0], "", ln})
		case s == "#capri/1" || strings.HasPrefix(s, "#capri/1 ") || strings.HasPrefix(s, "#defaults"):
			for _, tok := range strings.Fields(s)[1:] {
				if k, v, ok := strings.Cut(tok, "="); ok && k != "eol" && k != "sha" {
					defaults[k] = v // defaults merge
				}
			}
		case strings.HasPrefix(s, "#include"):
			out.Includes = append(out.Includes, strings.Trim(strings.TrimSpace(s[len("#include"):]), `"`))
		case strings.HasPrefix(s, "#"):
			continue
		case !strings.HasPrefix(s, "@"):
			out.Issues = append(out.Issues, Issue{"error", "parse", "line does not start with @", "", ln})
		default:
			toks := strings.Fields(s)
			if len(toks) < 3 {
				out.Issues = append(out.Issues, Issue{"error", "parse", "record needs @id kind body", "", ln})
				continue
			}
			r := Record{ID: toks[0][1:], Kind: toks[1], Ev: "unverified", Trust: 0.5,
				Scope: "global", Tier: "warm", Line: ln}
			applyKV(&r, defaults, &out.Issues, ln)
			j := 2
			for j < len(toks) {
				tok := toks[j]
				if strings.HasPrefix(tok, "\\") && fieldRe.MatchString(tok[1:]) && fields[strings.SplitN(tok[1:], "=", 2)[0]] {
					toks[j] = tok[1:]
					break // escaped body token
				}
				if tok == "!-" {
					r.Triggers = nil
				} else if strings.HasPrefix(tok, "!") {
					r.Triggers = splitCSV(tok[1:])
				} else if k, v, ok := strings.Cut(tok, "="); ok && fieldRe.MatchString(tok) && (fields[k] || metaLike[k]) {
					applyKV(&r, map[string]string{k: v}, &out.Issues, ln)
				} else {
					break // timeout=30 is body, as in core
				}
				j++
			}
			r.Body = strings.Join(toks[j:], " ")
			if r.Cost == 0 {
				r.Cost = len(r.Body) + 24
			}
			out.Records = append(out.Records, r)
		}
	}
	if len(out.Verbatim) > 0 { // compact ^<n> refs resolve vs first block
		vlines := strings.Split(out.Verbatim[0], "\n")
		for i := range out.Records {
			body := out.Records[i].Body
			if strings.HasPrefix(body, "^") {
				if n, err := strconv.Atoi(body[1:]); err == nil && n >= 0 && n < len(vlines) {
					out.Records[i].Body = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(vlines[n]), "-* "))
					out.Records[i].Cost = len(out.Records[i].Body) + 24
				}
			}
		}
	}
	return out
}

func ParseJSONL(text string) ([]Record, []Issue) {
	var records []Record
	var issues []Issue
	for i, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &raw); err != nil || raw == nil {
			issues = append(issues, Issue{"error", "jsonl", "record must be a JSON object", "", i + 1})
			continue
		}
		badType := false
		for _, f := range []string{"id", "kind", "body", "ev", "exp", "src", "scope", "tier", "rev"} {
			if v, ok := raw[f]; ok && string(v) != "null" {
				var str string
				if json.Unmarshal(v, &str) != nil {
					badType = true
				}
			}
		}
		if badType {
			issues = append(issues, Issue{"error", "jsonl", "string field has non-string value", "", i + 1})
			continue
		}
		var r Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			issues = append(issues, Issue{"error", "jsonl", err.Error(), "", i + 1})
			continue
		}
		if r.ID == "" || r.Kind == "" || r.Body == "" {
			issues = append(issues, Issue{"error", "jsonl", "record missing id/kind/body", "", i + 1})
			continue
		}
		if r.Ev == "" {
			r.Ev = "unverified"
		}
		if r.Scope == "" {
			r.Scope = "global"
		}
		if r.Tier == "" {
			r.Tier = "warm"
		}
		if r.Cost == 0 {
			r.Cost = len(r.Body) + 24
		}
		r.Line = i + 1
		records = append(records, r)
	}
	return records, issues
}

func ToJSONL(records []Record) (string, error) {
	var b strings.Builder
	for _, r := range records {
		raw, err := json.Marshal(r)
		if err != nil {
			return "", err
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// Validate checks records; today is YYYY-MM-DD (empty = real today).
func Validate(records []Record, today string) []Issue {
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}
	var issues []Issue
	seen := map[string]*Record{}
	add := func(level, code, msg string, r *Record) {
		issues = append(issues, Issue{level, code, msg, r.ID, r.Line})
	}
	for i := range records {
		r := &records[i]
		if _, dup := seen[r.ID]; dup {
			add("error", "dup-id", "duplicate id "+r.ID, r)
		}
		seen[r.ID] = r
		if !idRe.MatchString(r.ID) {
			add("error", "id", "bad id "+r.ID, r)
		}
		if !Kinds[r.Kind] {
			add("error", "kind", "unknown kind "+r.Kind, r)
		}
		if _, ok := Evidence[r.Ev]; !ok {
			add("error", "ev", "unknown evidence "+r.Ev, r)
		}
		if _, ok := Tiers[r.Tier]; !ok {
			add("error", "tier", "unknown tier "+r.Tier, r)
		}
		if math.IsNaN(r.Trust) || r.Trust < 0 || r.Trust > 1 {
			add("error", "trust", "trust outside 0..1", r)
		}
		if r.Cost <= 0 {
			add("error", "cost", "cost must be > 0", r)
		}
		if strings.TrimSpace(r.Body) == "" {
			add("error", "body", "empty body", r)
		}
		if !scopeRe.MatchString(r.Scope) {
			add("error", "scope", "bad scope "+r.Scope, r)
		}
		if r.Exp != "" {
			if !validDate(r.Exp) {
				add("error", "exp", "bad exp "+r.Exp, r)
			} else if r.Exp < today {
				add("warn", "expired", "expired "+r.Exp, r)
			}
		}
		if r.Rev != "" && !validDate(r.Rev) {
			add("error", "rev", "bad rev "+r.Rev, r)
		}
		if r.Ev == "verified" && r.Src == "" {
			add("warn", "src", "verified without src", r)
		}
		if secretRe.MatchString(r.Body) {
			add("warn", "secret-like", "body looks secret-like (redacted)", r)
		}
		for _, t := range r.Supersedes {
			if t == r.ID {
				add("error", "supersedes", "self-supersede", r)
			}
		}
	}
	for i := range records {
		r := &records[i]
		for _, t := range r.Supersedes {
			if _, ok := seen[t]; !ok {
				add("warn", "supersedes-missing", "supersedes unknown "+t, r)
			}
		}
	}
	state := map[string]int{}
	var visit func(string)
	visit = func(n string) {
		state[n] = 1
		for _, m := range seen[n].Supersedes {
			if _, ok := seen[m]; !ok {
				continue
			}
			if state[m] == 1 {
				add("error", "supersedes-cycle", fmt.Sprintf("cycle via %s->%s", n, m), seen[n])
			} else if state[m] == 0 {
				visit(m)
			}
		}
		state[n] = 2
	}
	for id := range seen {
		if state[id] == 0 {
			visit(id)
		}
	}
	return issues
}

type QueryOpts struct {
	K                 int
	Budget            int // chars; 0 => BudgetTier
	BudgetTier        string
	Scope             string
	MaxTier           string
	IncludeSuperseded bool
	Today             string
}

type Hit struct {
	Record
	Score float64 `json:"score"`
}

// Query ranks by BM25-lite + trigger boost, packed by score/cost into budget.
func Query(records []Record, q string, opts QueryOpts) []Hit {
	budget := opts.Budget
	if budget == 0 {
		budget = BudgetTiers[opts.BudgetTier]
		if budget == 0 {
			budget = BudgetTiers["small"]
		}
	}
	k := opts.K
	if k == 0 {
		k = 10
	}
	if k < 0 || budget < 0 {
		return nil
	}
	if opts.MaxTier != "" {
		if _, ok := Tiers[opts.MaxTier]; !ok {
			return nil
		}
	}
	maxTier := 2
	if v, ok := Tiers[opts.MaxTier]; ok {
		maxTier = v
	}
	today := opts.Today
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}
	qt := tokens(q)
	if len(qt) == 0 {
		return nil
	}
	byID := map[string]*Record{}
	for i := range records {
		byID[records[i].ID] = &records[i]
	}
	cyclic := map[string]bool{}
	for _, r := range records {
		seen := map[string]bool{}
		stack := append([]string{}, r.Supersedes...)
		for len(stack) > 0 {
			cur := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if cur == r.ID {
				cyclic[r.ID] = true
				break
			}
			if !seen[cur] {
				seen[cur] = true
				if tgt, ok := byID[cur]; ok {
					stack = append(stack, tgt.Supersedes...)
				}
			}
		}
	}
	superseded := map[string]bool{}
	for _, r := range records {
		if r.Ev != "verified" && r.Ev != "reported" {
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
			if Evidence[r.Ev] < Evidence[tgt.Ev] {
				continue
			}
			if (tgt.Kind == "g" || tgt.Kind == "r") && r.Kind != tgt.Kind {
				continue
			}
			if r.Scope != "global" && tgt.Scope != "global" && tgt.Scope != r.Scope {
				continue
			}
			if r.Scope != "global" && tgt.Scope == "global" && opts.Scope != r.Scope {
				continue
			}
			superseded[t] = true
		}
	}
	df := map[string]int{}
	docs := map[string][]string{}
	for _, r := range records {
		toks := tokens(r.Body)
		for _, t := range r.Triggers {
			toks = append(toks, strings.ToLower(t))
		}
		docs[r.ID] = toks
		uniq := map[string]bool{}
		for _, t := range toks {
			if !uniq[t] {
				uniq[t] = true
				df[t]++
			}
		}
	}
	n := float64(max(len(records), 1))
	type scored struct {
		score float64
		r     Record
	}
	var all []scored
	for _, r := range records {
		if Tiers[r.Tier] > maxTier {
			continue
		}
		if opts.Scope != "" && r.Scope != opts.Scope &&
			!strings.HasPrefix(r.Scope, strings.TrimSuffix(opts.Scope, "/")+"/") &&
			r.Scope != "global" {
			continue
		}
		if !opts.IncludeSuperseded && superseded[r.ID] {
			continue
		}
		if r.Ev == "failed" {
			continue
		}
		if r.Exp != "" && (!validDate(r.Exp) || r.Exp < today) {
			continue
		}
		score := 0.0
		for _, t := range qt {
			tf := 0
			for _, x := range docs[r.ID] {
				if x == t {
					tf++
				}
			}
			if tf > 0 {
				d := float64(df[t])
				score += math.Log(1+(n-d+0.5)/(d+0.5)) * float64(tf) / (float64(tf) + 1.2)
			}
			for _, trig := range r.Triggers {
				if strings.ToLower(trig) == t {
					score += 1.5
				}
			}
		}
		if score <= 0 {
			continue
		}
		ev, ok := Evidence[r.Ev]
		if !ok {
			ev = 0.4
		}
		score *= (0.5 + 0.5*r.Trust) * ev
		switch r.Tier {
		case "hot":
			score *= 1.2
		case "cold":
			score *= 0.7
		}
		all = append(all, scored{score, r})
	}
	sort.Slice(all, func(a, b int) bool {
		if (all[a].r.Kind == "g") != (all[b].r.Kind == "g") {
			return all[a].r.Kind == "g"
		}
		return all[a].score/float64(max(all[a].r.Cost, 1)) > all[b].score/float64(max(all[b].r.Cost, 1))
	})
	var picked []scored
	used := 0
	for _, s := range all {
		if len(picked) >= k {
			break
		}
		if used+s.r.Cost > budget {
			continue
		}
		picked = append(picked, s)
		used += s.r.Cost
	}
	sort.Slice(picked, func(a, b int) bool {
		if (picked[a].r.Kind == "g") != (picked[b].r.Kind == "g") {
			return picked[a].r.Kind == "g"
		}
		return picked[a].score > picked[b].score
	})
	hits := make([]Hit, len(picked))
	for i, s := range picked {
		hits[i] = Hit{s.r, math.Round(s.score*1e4) / 1e4}
	}
	return hits
}

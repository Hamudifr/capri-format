package capri

import "testing"

const sample = "#capri/1 ev=reported scope=repo/capri tier=warm conf=0.7\n" +
	"#include base.capri\n" +
	"@1 g ev=verified src=s:1 conf=0.9 tier=hot !merge,ci Merge only when checks green\n" +
	"@2 r !memory Search memory before history answers\n" +
	"@3 f ev=verified src=b:1 supersedes=old conf=0.85 !format Retrieval fewer chars\n" +
	"@old f exp=2020-01-01 !format Old retrieval claim\n" +
	"@4 d scope=repo/other tier=cold !format Other format decision\n" +
	"===verbatim===\nexact block\n===end===\n"

func ids(hits []Hit) map[string]bool {
	m := map[string]bool{}
	for _, h := range hits {
		m[h.ID] = true
	}
	return m
}

func TestParseDefaultsIncludeVerbatim(t *testing.T) {
	p := Parse(sample)
	if len(p.Records) != 5 || len(p.Includes) != 1 || p.Includes[0] != "base.capri" {
		t.Fatalf("records=%d includes=%v", len(p.Records), p.Includes)
	}
	if len(p.Verbatim) != 1 || p.Verbatim[0] != "exact block" {
		t.Fatalf("verbatim=%q", p.Verbatim)
	}
	for _, r := range p.Records {
		if r.ID == "2" && (r.Ev != "reported" || r.Scope != "repo/capri" || r.Trust != 0.7) {
			t.Fatalf("defaults not applied: %+v", r)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, i := range Validate(Parse(sample).Records, "2026-12-24") {
		if i.Level == "error" {
			t.Fatalf("unexpected error: %+v", i)
		}
	}
	bad := Parse("@1 x ev=nope conf=2 body\n@1 r dup\n@a r supersedes=b alpha\n@b r supersedes=a beta\n")
	codes := map[string]bool{}
	for _, i := range Validate(bad.Records, "2026-12-24") {
		codes[i.Code] = true
	}
	for _, c := range []string{"kind", "ev", "trust", "dup-id", "supersedes-cycle"} {
		if !codes[c] {
			t.Errorf("missing code %s in %v", c, codes)
		}
	}
}

func TestQueryScopeTierSupersededBudget(t *testing.T) {
	recs := Parse(sample).Records
	got := ids(Query(recs, "format retrieval", QueryOpts{Scope: "repo/capri", Today: "2026-12-24"}))
	if !got["3"] || got["old"] || got["4"] {
		t.Fatalf("scope/superseded wrong: %v", got)
	}
	if ids(Query(recs, "format", QueryOpts{MaxTier: "warm", Today: "2026-12-24"}))["4"] {
		t.Fatal("cold record leaked past maxTier=warm")
	}
	used := 0
	for _, h := range Query(recs, "merge memory format", QueryOpts{Budget: 60, Today: "2026-12-24"}) {
		used += h.Cost
	}
	if used > 60 {
		t.Fatalf("budget exceeded: %d", used)
	}
	if len(Query(recs, "merge", QueryOpts{Budget: 5, Today: "2026-12-24"})) != 0 {
		t.Fatal("expected honest no-fit empty result")
	}
	if len(Query(recs, "merge", QueryOpts{BudgetTier: "tiny", Today: "2026-12-24"})) == 0 {
		t.Fatal("tiny budget tier should fit the merge record")
	}
}

func TestJSONLRoundtrip(t *testing.T) {
	recs := Parse(sample).Records
	s, err := ToJSONL(recs)
	if err != nil {
		t.Fatal(err)
	}
	back, issues := ParseJSONL(s)
	if len(issues) != 0 || len(back) != len(recs) || back[0].ID != "1" {
		t.Fatalf("roundtrip: %d records, issues=%v", len(back), issues)
	}
	if _, iss := ParseJSONL("{bad json\n"); len(iss) != 1 {
		t.Fatalf("expected 1 jsonl issue, got %v", iss)
	}
}

func TestSecretLike(t *testing.T) {
	found := false
	pp := Parse("@1 f token=supersecretvalue123\n")
	for _, i := range append(pp.Issues, Validate(pp.Records, "2026-12-24")...) {
		if i.Code == "secret-like" {
			found = true
		}
	}
	if !found {
		t.Fatal("secret-like not flagged")
	}
}

func TestConformanceAliasesUnknown(t *testing.T) {
	p := Parse("@old f old body\n@2 f supersedes=old conf=0.85 tier=L1 !email New\n@3 f sup=old trust=0.6 tier=L4 !email Alias\n")
	if len(p.Records) != 3 || p.Records[2].Supersedes[0] != "old" || p.Records[2].Trust != 0.6 { t.Fatalf("alias parse %+v", p.Records) }
	if p.Records[1].Tier != "hot" || p.Records[2].Tier != "cold" { t.Fatalf("tier alias %+v", p.Records) }
	bad := Parse("@1 f confidence=0.9 body here\n")
	found := false
	for _, i := range bad.Issues { if i.Code == "unknown-field" && i.Level == "error" { found = true } }
	if !found || bad.Records[0].Body != "confidence=0.9 body here" { t.Fatalf("unknown field %+v", bad) }
}

func TestRankingParityFailedInvalidExpEmpty(t *testing.T) {
	recs := Parse("@1 f ev=failed !email Email failed claim\n@2 f exp=bogus !email Email bad expiry\n@3 g ev=verified !email Email gate\n@4 f ev=verified !email Email fact fact fact\n").Records
	hits := Query(recs, "email", QueryOpts{Today: "2026-12-24"})
	if len(hits) != 2 || hits[0].Record.ID != "3" || hits[1].Record.ID != "4" { t.Fatalf("ranking %+v", hits) }
	if len(Query(recs, "", QueryOpts{Today: "2026-12-24"})) != 0 { t.Fatal("empty query must return no hits") }
}

func TestHeaderTabInheritNegIncludeVerbatim(t *testing.T) {
	p := Parse("#capri/1\tev=reported\n@1 f !email,-spam Email body\n@2 f Second body\n@3 f !- Third body\n")
	if p.Records[0].Ev != "reported" || len(p.Records[1].Triggers) != 1 ||
		p.Records[1].Triggers[0] != "email" || len(p.Records[1].Neg) != 1 ||
		p.Records[1].Neg[0] != "spam" || len(p.Records[2].Triggers) != 0 {
		t.Fatalf("inherit/neg %+v", p.Records)
	}
	if len(Query(p.Records, "email spam", QueryOpts{Today: "2026-12-24"})) != 0 {
		t.Fatal("negative trigger must suppress")
	}
	if len(Query(p.Records, "email -spam", QueryOpts{Today: "2026-12-24"})) != 2 {
		t.Fatal("query negation must not suppress neg-trigger records")
	}
	inc := Parse("#include\n#includex foo\n@1 f body text\n")
	if len(inc.Includes) != 0 || len(inc.Issues) != 1 || inc.Issues[0].Code != "include" {
		t.Fatalf("include %+v", inc)
	}
	unterm := Parse("===verbatim===\nnever closed\n")
	if len(unterm.Verbatim) != 0 || len(unterm.Issues) != 1 {
		t.Fatalf("unterminated %+v", unterm)
	}
	multi := Parse("===verbatim===\na\n===end===\n===verbatim===\nb\n===end===\n@1 f ^0\n")
	if len(multi.Verbatim) != 1 || multi.Verbatim[0] != "a" {
		t.Fatalf("multiple verbatim %+v", multi)
	}
}

func TestTriggerEscapeEmptyDupCostNumericDateScope(t *testing.T) {
	p := Parse("@1 f !café trigger body\n@2 f \\^0 literal\n@3 f ev= body here\n" +
		"@4 f ev=verified ev=reported dup\n@5 f cost=-5 email\n@6 f cost=0 email\n" +
		"@7 f conf=nan email\n@8 f exp=20260203 !mädchen Mädchen café\n@9 f scope=a:b body text\n")
	by := map[string]Record{}
	for _, r := range p.Records {
		by[r.ID] = r
	}
	if len(by["1"].Triggers) != 1 || by["1"].Triggers[0] != "café" ||
		by["2"].Body != "^0 literal" || by["3"].Body != "ev= body here" ||
		by["4"].Ev != "verified" || by["5"].Cost != -5 || by["6"].Cost != 0 {
		t.Fatalf("parse %+v issues=%v", by, p.Issues)
	}
	codes := map[string]bool{}
	for _, i := range append(p.Issues, Validate(p.Records, "2026-12-24")...) {
		codes[i.Code] = true
	}
	for _, c := range []string{"duplicate-field", "trust", "exp", "scope", "cost"} {
		if !codes[c] {
			t.Errorf("missing code %s in %v", c, codes)
		}
	}
	hits := Query(p.Records, "mädchen", QueryOpts{Today: "2026-12-24", IncludeExpired: true})
	if len(hits) != 1 || hits[0].ID != "8" {
		t.Fatalf("tokenizer %+v", hits)
	}
}

func TestQueryOptionsJSONL(t *testing.T) {
	recs := Parse("@1 f ev=failed !email Email failed\n@2 f exp=2020-01-01 !email Email old\n").Records
	if len(Query(recs, "email", QueryOpts{Today: "2026-12-24"})) != 0 {
		t.Fatal("failed/expired must be excluded")
	}
	if len(Query(recs, "email", QueryOpts{Today: "2026-12-24", IncludeFailed: true, IncludeExpired: true})) != 2 {
		t.Fatal("include flags must include")
	}
	if len(Query(recs, "email", QueryOpts{K: 0, HasK: true})) != 0 ||
		len(Query(recs, "email", QueryOpts{Budget: 0, HasBudget: true})) != 0 ||
		len(Query(recs, "email", QueryOpts{BudgetTier: "huge"})) != 0 ||
		len(Query(recs, "email", QueryOpts{Today: "bogus"})) != 0 {
		t.Fatal("invalid/zero options must return no hits")
	}
	ok, iss := ParseJSONL("{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\"}\n")
	if len(iss) != 0 || ok[0].Trust != 0.5 || ok[0].Ev != "unverified" || ok[0].Cost != 25 {
		t.Fatalf("jsonl defaults %+v %v", ok, iss)
	}
	for _, bad := range []string{
		"{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"ev\":null}",
		"{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"supersedes\":null}",
		"{\"id\":\"1\",\"kind\":\"f\",\"body\":\"\\ud800\"}",
		"{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"trust\":1e999}",
		"{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"cost\":1.5}",
		"{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\"} trailing",
	} {
		recs, iss := ParseJSONL(bad + "\n")
		if len(recs) != 0 || len(iss) != 1 {
			t.Errorf("jsonl bad %s -> %+v %v", bad, recs, iss)
		}
	}
	alias, iss := ParseJSONL("{\"id\":\"\",\"kind\":\"\",\"body\":\"\",\"conf\":0.9,\"sup\":\"old\",\"tier\":\"L1\",\"cost\":-2,\"unknown\":{\"a\":[1,2]}}\n")
	if len(iss) != 0 || alias[0].Trust != 0.9 || alias[0].Supersedes[0] != "old" ||
		alias[0].Tier != "hot" || alias[0].Cost != -2 {
		t.Fatalf("jsonl alias %+v %v", alias, iss)
	}
}

func TestLongChainNoRecursion(t *testing.T) {
	n := 5000
	text := ""
	for i := 0; i < n; i++ {
		text += "@" + itoa(i) + " f supersedes=" + itoa((i+1)%n) + " email body\n"
	}
	recs := Parse(text).Records
	found := false
	for _, i := range Validate(recs, "2026-12-24") {
		if i.Code == "supersedes-cycle" {
			found = true
		}
	}
	if !found || len(Query(recs, "email", QueryOpts{Today: "2026-12-24", K: 3})) == 0 {
		t.Fatal("long cycle chain must validate and query")
	}
}

func TestSingleCharScopeGlobUnicodeCost(t *testing.T) {
	recs := Parse("@1 f !x alpha x\n@2 f !email,-y email beta\n" +
		"@3 f scope=repo/capri !email email gamma\n" +
		"@4 f scope=repo/other !email email delta\n" +
		"@5 f scope=repo/capri/sub !email email eps\n" +
		"@6 f café \U0001F600\n").Records
	sortedIDs := func(q, scope string) []string {
		var out []string
		for _, h := range Query(recs, q, QueryOpts{Today: "2026-12-24", Scope: scope}) {
			out = append(out, h.ID)
		}
		for i := 0; i < len(out); i++ {
			for j := i + 1; j < len(out); j++ {
				if out[j] < out[i] {
					out[i], out[j] = out[j], out[i]
				}
			}
		}
		return out
	}
	eq := func(got, want []string, what string) {
		if len(got) != len(want) {
			t.Fatalf("%s: got %v want %v", what, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: got %v want %v", what, got, want)
			}
		}
	}
	eq(sortedIDs("x", ""), []string{"1"}, "single-char")
	eq(sortedIDs("email y", ""), []string{"3", "4", "5"}, "neg trigger")
	eq(sortedIDs("email -y", ""), []string{"2", "3", "4", "5"}, "query neg")
	for scope, want := range map[string][]string{
		"repo": {"2", "3", "4", "5"}, "repo/*": {"2", "3", "4"},
		"repo/**": {"2", "3", "4", "5"}, "repo/c?pri": {"2", "3"},
		"repo/capri": {"2", "3", "5"}, "*": {"2"}, "**": {"2", "3", "4", "5"},
	} {
		eq(sortedIDs("email", scope), want, "scope "+scope)
	}
	if len(sortedIDs("email", "a:b")) != 0 {
		t.Fatal("invalid scope query must return no hits")
	}
	bad := Parse("@1 f scope=repo/**b body text\n")
	found := false
	for _, i := range Validate(bad.Records, "2026-12-24") {
		if i.Code == "scope" {
			found = true
		}
	}
	if !found {
		t.Fatal("scope=repo/**b must be a validate error")
	}
	// default cost = 24 + code points: "café 😀" is 6 -> 30, not bytes
	if recs[5].Cost != 30 {
		t.Fatalf("unicode default cost = %d, want 30", recs[5].Cost)
	}
	jr, iss := ParseJSONL("{\"id\":\"1\",\"kind\":\"f\",\"body\":\"café \\ud83d\\ude00\"}\n")
	if len(iss) != 0 || jr[0].Cost != 30 {
		t.Fatalf("jsonl unicode cost %+v %v", jr, iss)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

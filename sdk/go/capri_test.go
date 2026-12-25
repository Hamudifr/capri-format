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
	if !found || bad.Records[0].Body != "body here" { t.Fatalf("unknown field %+v", bad) }
}

func TestRankingParityFailedInvalidExpEmpty(t *testing.T) {
	recs := Parse("@1 f ev=failed !email Email failed claim\n@2 f exp=bogus !email Email bad expiry\n@3 g ev=verified !email Email gate\n@4 f ev=verified !email Email fact fact fact\n").Records
	hits := Query(recs, "email", QueryOpts{Today: "2026-12-24"})
	if len(hits) != 2 || hits[0].Record.ID != "3" || hits[1].Record.ID != "4" { t.Fatalf("ranking %+v", hits) }
	if len(Query(recs, "", QueryOpts{Today: "2026-12-24"})) != 0 { t.Fatal("empty query must return no hits") }
}

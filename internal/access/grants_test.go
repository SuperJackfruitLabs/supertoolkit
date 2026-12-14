package access

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/treatytest"
)

const casesPath = "fixtures/http/accounts/plane.v1.cases.json"

func TestParseResponseAcceptsEveryTreatyValidCase(t *testing.T) {
	c := treatytest.LoadCases(t, casesPath, "listAccessGrants", "200")
	for _, v := range c.Valid {
		if _, err := ParseResponse(v.Body); err != nil {
			t.Errorf("valid case %q refused: %v", v.Name, err)
		}
	}
}

func TestParseResponseRejectsEveryInvalidCase(t *testing.T) {
	c := treatytest.LoadCases(t, casesPath, "listAccessGrants", "200")
	for _, v := range c.Invalid {
		if _, err := ParseResponse(v.Body); err == nil {
			t.Errorf("invalid case %q accepted", v.Name)
		}
	}
}

func TestParseResponseReadsTheFirstValidCase(t *testing.T) {
	c := treatytest.LoadCases(t, casesPath, "listAccessGrants", "200")
	var body json.RawMessage
	for _, v := range c.Valid {
		if v.Name == "an active principal with a post grant, an expiring grant and a forge account" {
			body = v.Body
		}
	}
	s, err := ParseResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	p := s.Principals["prn_4f1c2a9e8b7d6c5a4e3f"]
	if s.PolicyVersion != 7 || p.Status != "active" || p.Accounts["forge"] != "coder-kai" || len(p.Grants) != 2 {
		t.Fatalf("parsed %+v", s)
	}
	if g := p.Grants[1]; g.ExpiresAt == nil || g.Verbs[1] != "publish" || g.Source != "grant:jan-review" {
		t.Fatalf("grant %+v", g)
	}
}

func TestParseResponseRefusesWhatTheSchemaWouldNot(t *testing.T) {
	pr := func(id string, n int) string {
		out := ""
		for i := 0; i < n; i++ {
			if i > 0 {
				out += ","
			}
			out += `{"principal":"` + id + `","status":"unknown","accounts":{},"grants":[]}`
		}
		return out
	}
	wrap := func(ps string) []byte {
		return []byte(`{"policyVersion":1,"generatedAt":"2026-12-13T09:30:00Z","principals":[` + ps + `]}`)
	}
	if _, err := ParseResponse(wrap(pr("prn_ABCDEF", 1))); err == nil {
		t.Error("a malformed principal id was accepted")
	}
	if _, err := ParseResponse(wrap(pr("prn_aaaaaaaaaaaaaaaaaaaa", 201))); err == nil {
		t.Error("201 principals were accepted")
	}
	if _, err := ParseResponse([]byte(`{"policyVersion":1,"principals":[]}`)); err == nil {
		t.Error("a missing generatedAt was accepted")
	}
	if _, err := ParseResponse([]byte(`not json`)); err == nil {
		t.Error("garbage was accepted")
	}
}

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func active(gs ...Grant) Principal {
	return Principal{ID: "prn_aaaaaaaaaaaaaaaaaaaa", Status: "active", Grants: gs}
}

func grant(system, resource string, verbs ...Verb) Grant {
	return Grant{System: system, Resource: resource, Verbs: verbs, Source: "post:engineering"}
}

func TestAllowsNesting(t *testing.T) {
	p := active(grant("forge", "acme/*", "propose"))
	for v, want := range map[Verb]bool{"read": true, "comment": true, "propose": true, "publish": false, "admin": false} {
		if _, ok := p.Allows("forge", "acme/web", v, false, now); ok != want {
			t.Errorf("propose grant, verb %s: got %v want %v", v, ok, want)
		}
	}
	if _, ok := active(grant("forge", "acme/*", "publish")).Allows("forge", "acme/web", "read", false, now); ok {
		t.Error("publish implied read")
	}
	if _, ok := active(grant("forge", "acme/*", "admin")).Allows("forge", "acme/web", "publish", false, now); ok {
		t.Error("admin implied publish")
	}
}

func TestAllowsResourceMatching(t *testing.T) {
	w := active(grant("forge", "acme/*", "read"))
	for repo, want := range map[string]bool{"acme/web": true, "acmex/web": false, "acme": false, "ACME/Web": true} {
		if _, ok := w.Allows("forge", repo, "read", false, now); ok != want {
			t.Errorf("acme/* on %q: got %v want %v", repo, ok, want)
		}
	}
	e := active(grant("forge", "acme/web", "read"))
	if _, ok := e.Allows("forge", "ACME/Web", "read", false, now); !ok {
		t.Error("exact grant is case-sensitive")
	}
	if _, ok := e.Allows("forge", "acme/api", "read", false, now); ok {
		t.Error("exact grant matched another repo")
	}
	if _, ok := w.Allows("forge", "acme/web", "read", true, now); ok {
		t.Error("wildcard matched a closed repo")
	}
	if _, ok := e.Allows("forge", "acme/web", "read", true, now); !ok {
		t.Error("exact grant refused on a closed repo")
	}
	if _, ok := active(grant("forge", "ACME/*", "read")).Allows("forge", "acme/web", "read", false, now); !ok {
		t.Error("wildcard owner is case-sensitive")
	}
}

func TestAllowsExpiry(t *testing.T) {
	at := func(d time.Duration) *time.Time { x := now.Add(d); return &x }
	for name, tc := range map[string]struct {
		exp  *time.Time
		want bool
	}{"now": {at(0), false}, "past": {at(-time.Hour), false}, "future": {at(time.Second), true}, "never": {nil, true}} {
		g := grant("forge", "acme/*", "read")
		g.ExpiresAt = tc.exp
		if _, ok := active(g).Allows("forge", "acme/web", "read", false, now); ok != tc.want {
			t.Errorf("%s: got %v want %v", name, ok, tc.want)
		}
	}
}

func TestAllowsStatus(t *testing.T) {
	for _, s := range []string{"suspended", "unknown", ""} {
		p := active(grant("forge", "acme/*", "admin"))
		p.Status = s
		if _, ok := p.Allows("forge", "acme/web", "read", false, now); ok {
			t.Errorf("status %q allowed", s)
		}
	}
}

func TestAllowsSystem(t *testing.T) {
	if _, ok := active(grant("github", "acme/*", "read")).Allows("forge", "acme/web", "read", false, now); ok {
		t.Error("a github grant allowed on forge")
	}
}

func TestAllowsReturnsSource(t *testing.T) {
	a := grant("forge", "acme/*", "read")
	a.Source = "post:design"
	b := grant("forge", "acme/*", "propose")
	b.Source = "post:engineering"
	src, ok := active(a, b).Allows("forge", "acme/web", "comment", false, now)
	if !ok || src != "post:engineering" {
		t.Fatalf("got %q %v", src, ok)
	}
}

func TestImplied(t *testing.T) {
	if got := Implied("propose"); len(got) != 3 {
		t.Errorf("propose implies %v", got)
	}
	if got := Implied("admin"); len(got) != 1 || got[0] != "admin" {
		t.Errorf("admin implies %v", got)
	}
	if got := Implied("bogus"); got != nil {
		t.Errorf("bogus implies %v", got)
	}
}

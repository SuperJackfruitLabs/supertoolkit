package doctor

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
)

func TestAccessCheckReportsVersionAndAge(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 12, 0, time.UTC)
	c := accessCheck(func() (accessReply, error) {
		return accessReply{Configured: true, Status: access.Status{Loaded: true, PolicyVersion: 7, RefreshedAt: now.Add(-12 * time.Second)}}, nil
	}, now)
	if !c.ok || c.warn || strings.TrimSpace(c.String()) != "✓ access: policy version 7, refreshed 12s ago" {
		t.Fatalf("check = %q (%+v)", c.String(), c)
	}
}

func TestAccessCheckSaysWhyItIsNotLoaded(t *testing.T) {
	now := time.Now()
	cases := map[string]struct {
		fetch func() (accessReply, error)
		want  string
	}{
		"no daemon": {func() (accessReply, error) { return accessReply{}, errors.New("dial unix /x: connect: no such file") }, "access: not loaded (no daemon answered: dial unix"},
		"no block":  {func() (accessReply, error) { return accessReply{}, nil }, "access: not loaded (the running daemon has no access: block; run `stk reload`)"},
		"failing": {func() (accessReply, error) {
			return accessReply{Configured: true, Status: access.Status{LastError: "access grants: accounts answered 503"}}, nil
		}, "access: not loaded (access grants: accounts answered 503)"},
		"first load": {func() (accessReply, error) { return accessReply{Configured: true}, nil }, "access: not loaded (the first refresh has not finished)"},
	}
	for name, c := range cases {
		got := accessCheck(c.fetch, now)
		if got.ok || !got.warn || !strings.Contains(got.String(), c.want) {
			t.Errorf("%s: check = %q", name, got.String())
		}
	}
}

// Grants that loaded while the agents-closed list did not are in force with every owner/* grant
// paused: doctor says so, with the reason, instead of a plain tick.
func TestAccessCheckReportsAPausedClosedList(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 12, 0, time.UTC)
	c := accessCheck(func() (accessReply, error) {
		return accessReply{Configured: true, Status: access.Status{Loaded: true, PolicyVersion: 7, RefreshedAt: now.Add(-12 * time.Second),
			ClosedError: "closed repositories: page 1: the forge answered 401"}}, nil
	}, now)
	want := "access: policy version 7, refreshed 12s ago; wildcard grants paused: closed-repo list unavailable (closed repositories: page 1: the forge answered 401)"
	if c.ok || !c.warn || !strings.Contains(c.String(), want) {
		t.Fatalf("check = %q, want a warning containing %q", c.String(), want)
	}
}

// With no shared credential for the governed service the agents-closed list cannot be read, so
// doctor's advice says what that costs and what the credential must be able to see.
func TestMissingCredentialAdviceOnAGovernedService(t *testing.T) {
	plain := missingCredentialAdvice("forge", false, false)
	if plain != "missing — run `stk connect forge`" {
		t.Fatalf("ungoverned advice = %q", plain)
	}
	got := missingCredentialAdvice("forge", false, true)
	for _, want := range []string{"stk connect forge", "agents-closed", "owner/*", "every repository"} {
		if !strings.Contains(got, want) {
			t.Fatalf("governed advice = %q, want it to contain %q", got, want)
		}
	}
}

// A governed service with no shared credential works for the agents that have their own: doctor
// says how many do and that each reads the agents-closed list, and warns while any served agent
// has none, since that agent is refused on every request. With none it is the missing advice.
func TestGovernedServiceWithoutSharedCredential(t *testing.T) {
	const a, b = "prn_aaaaaaaaaaaaaaaaaaaa", "prn_bbbbbbbbbbbbbbbbbbbb"
	has := func(slots ...string) func(string) bool {
		return func(s string) bool {
			for _, x := range slots {
				if x == s {
					return true
				}
			}
			return false
		}
	}
	none := governedNoSharedCheck("forge", []string{b, a}, has(), false)
	if none.ok || !strings.Contains(none.note, "missing") {
		t.Fatalf("no slots: check = %q, want the missing-credential advice", none.String())
	}
	one := governedNoSharedCheck("forge", []string{b, a}, has("forge@"+b), false)
	for _, want := range []string{"1 of 2", "access:no-credential", a, "agents-closed", "each agent's own credential"} {
		if one.ok || !one.warn || !strings.Contains(one.note, want) {
			t.Fatalf("one slot: check = %q (%+v), want a warning containing %q", one.String(), one, want)
		}
	}
	both := governedNoSharedCheck("forge", []string{b, a}, has("forge@"+a, "forge@"+b), false)
	if !both.ok || both.warn || !strings.Contains(both.note, "2 of 2") || !strings.Contains(both.note, "each agent's own credential") {
		t.Fatalf("two slots: check = %q, want ok", both.String())
	}
}

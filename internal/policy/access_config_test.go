package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/rules"
)

const (
	prnA = "prn_0123456789abcdef0123"
	prnB = "prn_fedcba9876543210fedc"
)

const accessBlock = `
access:
  accounts: https://accounts.example.test
  principals: [` + prnA + `, ` + prnB + `]
`

const governedForge = `
services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    system: forge
`

func TestAccessBlockParsesWithDefaults(t *testing.T) {
	cfg, err := Load(write(t, accessBlock+governedForge))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Access()
	if a == nil || a.Accounts != "https://accounts.example.test" || len(a.Principals) != 2 {
		t.Fatalf("Access() = %+v", a)
	}
	if a.Refresh != 60*time.Second || a.MaxAge != 15*time.Minute || a.Requests {
		t.Errorf("defaults = %s, %s, requests %v", a.Refresh, a.MaxAge, a.Requests)
	}
	svc, _ := cfg.Service("forge")
	if svc.System() != "forge" {
		t.Errorf("System() = %q", svc.System())
	}
}

func TestAccessBlockDurationsAndLoopback(t *testing.T) {
	cfg, err := Load(write(t, `
access:
  accounts: http://127.0.0.1:8788
  principals: [`+prnA+`]
  refresh: 10s
  max_age: 2m
  requests: true
`))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Access()
	if a.Refresh != 10*time.Second || a.MaxAge != 2*time.Minute || !a.Requests {
		t.Errorf("durations = %s, %s, requests %v", a.Refresh, a.MaxAge, a.Requests)
	}
}

func TestNoAccessBlockIsNil(t *testing.T) {
	cfg, err := Load(write(t, forgeYAML))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Access() != nil {
		t.Error("Access() is not nil without a block")
	}
	svc, _ := cfg.Service("forge-main")
	if svc.System() != "" {
		t.Errorf("System() = %q", svc.System())
	}
}

func manyPrincipals(n int) string {
	var b []string
	for i := 0; i < n; i++ {
		b = append(b, "prn_"+strings.Repeat("0", 16)+string("0123456789abcdef"[i/256%16])+string("0123456789abcdef"[i/16%16])+string("0123456789abcdef"[i%16])+"0")
	}
	return strings.Join(b, ", ")
}

func TestAccessConfigRefusals(t *testing.T) {
	ok := "access:\n  accounts: https://accounts.example.test\n  principals: [" + prnA + "]\n"
	cases := []struct{ name, yaml, want string }{
		{"http accounts", "access:\n  accounts: http://accounts.example.test\n  principals: [" + prnA + "]\n", "must be https"},
		{"http other loopback", "access:\n  accounts: http://localhost:1\n  principals: [" + prnA + "]\n", "must be https"},
		{"no accounts", "access:\n  principals: [" + prnA + "]\n", "accounts is required"},
		{"no principals", "access:\n  accounts: https://accounts.example.test\n", "principals is required"},
		{"too many", "access:\n  accounts: https://accounts.example.test\n  principals: [" + manyPrincipals(201) + "]\n", "at most 200"},
		{"malformed", "access:\n  accounts: https://accounts.example.test\n  principals: [prn_XYZ]\n", "not a principal id"},
		{"uppercase", "access:\n  accounts: https://accounts.example.test\n  principals: [PRN_0123456789abcdef0123]\n", "not a principal id"},
		{"duplicate", "access:\n  accounts: https://accounts.example.test\n  principals: [" + prnA + ", " + prnA + "]\n", "listed twice"},
		{"max_age below refresh", ok + "  refresh: 5m\n  max_age: 1m\n", "shorter than refresh"},
		{"negative refresh", ok + "  refresh: -5s\n", "must be positive"},
		{"bad duration", ok + "  max_age: soon\n", "not a duration"},
		{"system without access", governedForge, "needs an access: block"},
		{"system with repositories", ok + governedForge + "    repositories: [acme/web]\n", "remove repositories"},
		{"system on builtin", ok + "services:\n  github:\n    system: forge\n", "only to a `kind: forge`"},
		{"unknown system", ok + strings.Replace(governedForge, "system: forge", "system: wiki", 1), "unknown system"},
		{"service named access", ok + "services:\n  access:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n    repositories: [acme/web]\n", "cannot be named \"access\""},
		{"service name with @", ok + "services:\n  forge@prn_0123456789abcdef0123:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n    repositories: [acme/web]\n", "contains @"},
		{"second governed", ok + governedForge + "  forge2:\n    kind: forge\n    provider: forgejo\n    host: forge2.example.test\n    system: forge\n", `"forge" and "forge2" are both governed`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(write(t, c.yaml))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
		})
	}
}

// A governed service still applies its preset, but grants decide the repository:
// the repositories list does not bind {owner}/{repo}.
func TestGovernedServiceSkipsTheRepositoryBinding(t *testing.T) {
	cfg, err := Load(write(t, accessBlock+governedForge))
	if err != nil {
		t.Fatal(err)
	}
	svc, _ := cfg.Service("forge")
	get := func(path string) bool {
		return svc.Rules().Evaluate(svc.APIPrefix(), rules.Request{Method: "GET", EscapedPath: path}).Allowed
	}
	if !get("/api/v1/repos/acme/web/issues") {
		t.Error("read preset did not allow an issue read on an unlisted repository")
	}
	if svc.Rules().Evaluate(svc.APIPrefix(), rules.Request{Method: "DELETE", EscapedPath: "/api/v1/repos/acme/web"}).Allowed {
		t.Error("the preset's limits were lost: DELETE allowed")
	}
	// The same service without system: stays bound to its list.
	bound, err := Load(write(t, strings.Replace(governedForge, "    system: forge\n", "    repositories: [acme/other]\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := bound.Service("forge")
	if b.Rules().Evaluate(b.APIPrefix(), rules.Request{Method: "GET", EscapedPath: "/api/v1/repos/acme/web/issues"}).Allowed {
		t.Error("an ungoverned service allowed a repository outside its list")
	}
}

package setup

import (
	"strings"
	"testing"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/clitest"
)

const (
	agentPrn     = "prn_0123456789abcdef0123"
	agentValue   = "forge_agent_own_ZZ_fake"
	governedYAML = `
access:
  accounts: https://accounts.example.test
  principals: [` + agentPrn + `]
services:
  forge-main:
    kind: forge
    provider: forgejo
    host: forge.example.test
    env_var: FORGEJO_TOKEN
    system: forge
    preset: issues
  plain:
    kind: forge
    provider: forgejo
    host: plain.example.test
    env_var: PLAIN_TOKEN
    repositories: [acme/web]
    preset: read
`
)

func TestConnectPrincipalStoresTheAgentsOwnSlot(t *testing.T) {
	home := accessEnv(t, governedYAML)
	var err error
	out := clitest.WithStdin(t, agentValue+"\n", func() {
		err = Connect([]string{"forge-main", "--principal", agentPrn})
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, agentValue) || !strings.Contains(out, "for "+agentPrn) {
		t.Errorf("output = %q", out)
	}
	store := clitest.OpenTestStore(t, home)
	if got, err := store.Get("forge-main@" + agentPrn); err != nil || got != agentValue {
		t.Fatalf("slot = %q, %v", got, err)
	}
	if store.Has("forge-main") {
		t.Fatal("connect --principal wrote the shared slot")
	}
}

func TestConnectPrincipalIsRefusedOutsideAGovernedService(t *testing.T) {
	for name, args := range map[string][]string{
		"not governed":   {"plain", "--principal", agentPrn},
		"not listed":     {"forge-main", "--principal", "prn_ffffffffffffffffffff"},
		"malformed":      {"forge-main", "--principal", "prn_abc"},
		"no value":       {"forge-main", "--principal"},
		"twice":          {"forge-main", "--principal", agentPrn, "--principal", agentPrn},
		"device":         {"forge-main", "--device", "--principal", agentPrn},
		"accounts":       {"access", "--principal", agentPrn},
		"unknown":        {"nosuch", "--principal", agentPrn},
		"built-in alone": {"github", "--principal", agentPrn},
	} {
		t.Run(name, func(t *testing.T) {
			home := accessEnv(t, governedYAML)
			var err error
			clitest.WithStdin(t, agentValue+"\n", func() { err = Connect(args) })
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), agentValue) {
				t.Fatalf("the error carries the credential: %v", err)
			}
			store := clitest.OpenTestStore(t, home)
			for _, k := range []string{"plain", "forge-main", "plain@" + agentPrn, "forge-main@" + agentPrn} {
				if store.Has(k) {
					t.Fatalf("%s was stored", k)
				}
			}
		})
	}
}

func TestHandoverOpenPrincipalStoresTheAgentsOwnSlot(t *testing.T) {
	home := accessEnv(t, governedYAML)
	key := publicKey(t)
	var err error
	env := strings.TrimSpace(clitest.WithStdin(t, agentValue+"\n", func() {
		err = Handover([]string{"seal", "forge-main", "--to", key, "--stdin"})
	}))
	if err != nil {
		t.Fatal(err)
	}
	out := clitest.WithStdin(t, env+"\n", func() {
		err = Handover([]string{"open", "forge-main", "--principal", agentPrn})
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, agentValue) {
		t.Errorf("open printed the credential: %q", out)
	}
	store := clitest.OpenTestStore(t, home)
	if got, err := store.Get("forge-main@" + agentPrn); err != nil || got != agentValue {
		t.Fatalf("slot = %q, %v", got, err)
	}
	if store.Has("forge-main") {
		t.Fatal("open --principal wrote the shared slot")
	}

	clitest.WithStdin(t, env+"\n", func() {
		err = Handover([]string{"open", "plain", "--principal", agentPrn})
	})
	if err == nil || !strings.Contains(err.Error(), "not governed") {
		t.Fatalf("open --principal on an ungoverned service: %v", err)
	}
}

// A per-agent slot is read as a plain token, never refreshed or exchanged: material that is
// anything else (a refresh token beside the token, an App's fields) would expire into 502s, so
// connect and handover open refuse it and store nothing.
func TestPrincipalSlotsTakeOnlyAPlainToken(t *testing.T) {
	const material = "token=" + agentValue + "\nrefresh_token=refresh_ZZ_fake\nclient_id=client_ZZ_fake\n"
	t.Run("connect", func(t *testing.T) {
		home := accessEnv(t, governedYAML)
		var err error
		clitest.WithStdin(t, material, func() { err = Connect([]string{"forge-main", "--principal", agentPrn}) })
		if err == nil || !strings.Contains(err.Error(), "plain token") || strings.Contains(err.Error(), agentValue) {
			t.Fatalf("err = %v, want a refusal naming the plain token", err)
		}
		if clitest.OpenTestStore(t, home).Has("forge-main@" + agentPrn) {
			t.Fatal("the slot was written")
		}
	})
	t.Run("handover open", func(t *testing.T) {
		home := accessEnv(t, governedYAML)
		key := publicKey(t)
		var err error
		env := strings.TrimSpace(clitest.WithStdin(t, material, func() {
			err = Handover([]string{"seal", "forge-main", "--to", key, "--stdin"})
		}))
		if err != nil {
			t.Fatal(err)
		}
		clitest.WithStdin(t, env+"\n", func() {
			err = Handover([]string{"open", "forge-main", "--principal", agentPrn})
		})
		if err == nil || !strings.Contains(err.Error(), "plain token") || strings.Contains(err.Error(), agentValue) {
			t.Fatalf("err = %v, want a refusal naming the plain token", err)
		}
		if clitest.OpenTestStore(t, home).Has("forge-main@" + agentPrn) {
			t.Fatal("the slot was written")
		}
	})
}

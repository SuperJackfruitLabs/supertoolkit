package secrets

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

const (
	agentA = "prn_aaaaaaaaaaaaaaaaaaaa"
	agentB = "prn_bbbbbbbbbbbbbbbbbbbb"
)

// An agent's own credential wins for a governed service; an agent without one gets the shared
// credential; an ungoverned service never reads a per-agent slot.
func TestSecretSourcePrefersTheAgentsOwnSlotForAGovernedService(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "supertoolkit.yaml")
	body := `workspace: test
access:
  accounts: https://accounts.example.test
  principals: [` + agentA + `, ` + agentB + `]
services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    system: forge
    preset: read
  plain:
    kind: forge
    provider: forgejo
    host: plain.example.test
    repositories: [acme/web]
    preset: read
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	store, err := credential.OpenStore(filepath.Join(dir, "state"), "passphrase")
	if err != nil {
		t.Fatal(err)
	}
	slotA, _ := credential.PrincipalSlot("forge", agentA)
	plainA, _ := credential.PrincipalSlot("plain", agentA)
	for k, v := range map[string]string{"forge": "shared", slotA: "own-a", "plain": "plain-shared", plainA: "plain-own-a"} {
		if err := store.Put(k, v); err != nil {
			t.Fatal(err)
		}
	}
	src := SecretSource(cfg, store, NewAcquirers(cfg, store, http.DefaultClient))
	for _, c := range []struct{ service, principal, want string }{
		{"forge", agentA, "own-a"},
		{"forge", agentB, "shared"},
		{"forge", "", "shared"},
		{"plain", agentA, "plain-shared"},
		{"plain", "", "plain-shared"},
	} {
		got, err := src(c.service, c.principal)
		if err != nil || got != c.want {
			t.Errorf("src(%q, %q) = %q, %v; want %q", c.service, c.principal, got, err, c.want)
		}
	}
	if _, err := src("forge", "prn_bad"); err == nil {
		t.Error("a malformed principal was accepted")
	}
}

// With no shared credential stored, an agent with no slot of its own on a governed service has
// none: the source says so with broker.ErrNoCredential, which the broker refuses as
// access:no-credential. An agent with a slot still gets it; an ungoverned service's missing
// credential is an ordinary error.
func TestSecretSourceNoSharedCredential(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "supertoolkit.yaml")
	body := `workspace: test
access:
  accounts: https://accounts.example.test
  principals: [` + agentA + `, ` + agentB + `]
services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    system: forge
    preset: read
  plain:
    kind: forge
    provider: forgejo
    host: plain.example.test
    repositories: [acme/web]
    preset: read
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	store, err := credential.OpenStore(filepath.Join(dir, "state"), "passphrase")
	if err != nil {
		t.Fatal(err)
	}
	slotA, _ := credential.PrincipalSlot("forge", agentA)
	if err := store.Put(slotA, "own-a"); err != nil {
		t.Fatal(err)
	}
	src := SecretSource(cfg, store, NewAcquirers(cfg, store, http.DefaultClient))
	if got, err := src("forge", agentA); err != nil || got != "own-a" {
		t.Fatalf("src(forge, A) = %q, %v; want own-a", got, err)
	}
	if _, err := src("forge", agentB); !errors.Is(err, broker.ErrNoCredential) {
		t.Fatalf("src(forge, B) error = %v, want broker.ErrNoCredential", err)
	}
	if _, err := src("forge", ""); err == nil || errors.Is(err, broker.ErrNoCredential) {
		t.Fatalf("src(forge, \"\") error = %v, want an ordinary missing-credential error", err)
	}
	if _, err := src("plain", agentA); err == nil || errors.Is(err, broker.ErrNoCredential) {
		t.Fatalf("src(plain, A) error = %v, want an ordinary missing-credential error", err)
	}
}

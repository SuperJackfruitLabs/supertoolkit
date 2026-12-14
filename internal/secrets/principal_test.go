package secrets

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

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

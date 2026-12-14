package doctor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

type fakeStore struct{ secrets map[string]string }

func (f fakeStore) Get(name string) (string, error) {
	s, ok := f.secrets[name]
	if !ok {
		return "", fmt.Errorf("no credential for %q", name)
	}
	return s, nil
}

// The leak check is the product's promise expressed as a test, so it must
// actually detect a leak rather than always reporting success.
func TestLeakCheckDetectsACredentialInTheEnvironment(t *testing.T) {
	const secret = "ghp_leaked_into_the_environment"
	t.Setenv("STK_LEAK_CANARY", secret)

	got := leakCheckAgainst(
		[]string{"github"},
		fakeStore{secrets: map[string]string{"github": secret}},
		os.Environ(),
	)
	if got.ok {
		t.Fatalf("leak check passed while %s held the credential: %+v", "STK_LEAK_CANARY", got)
	}
	if !strings.Contains(got.note, "STK_LEAK_CANARY") {
		t.Errorf("note = %q, want it to name the variable holding the credential", got.note)
	}
}

func TestLeakCheckPassesWhenNothingHoldsTheCredential(t *testing.T) {
	got := leakCheckAgainst(
		[]string{"github"},
		fakeStore{secrets: map[string]string{"github": "ghp_safely_in_the_broker"}},
		[]string{"PATH=/usr/bin", "GH_TOKEN=stk:ref:github:v1"},
	)
	if !got.ok {
		t.Fatalf("leak check failed with no credential present: %+v", got)
	}
}

func TestLeakCheckIsHonestWithNoCredentialsStored(t *testing.T) {
	got := leakCheckAgainst([]string{"github"}, fakeStore{secrets: nil}, []string{"PATH=/usr/bin"})
	if !got.ok {
		t.Fatalf("want a pass when nothing is stored, got %+v", got)
	}
	if !strings.Contains(got.note, "no credentials") {
		t.Errorf("note = %q, want it to say nothing is stored rather than implying a proof", got.note)
	}
}

// The leak check covers every slot a credential can sit in: each service's, the accounts
// credential and each agent's own credential on the governed service.
func TestLeakSlotsCoverTheAccountsCredentialAndEveryAgentSlot(t *testing.T) {
	p := filepath.Join(t.TempDir(), "supertoolkit.yaml")
	body := "workspace: test\naccess:\n  accounts: https://accounts.example.test\n" +
		"  principals: [prn_0123456789abcdef0123, prn_fedcba9876543210fedc]\n" +
		"services:\n  forge:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n    system: forge\n    preset: read\n" +
		"  plain:\n    kind: forge\n    provider: forgejo\n    host: plain.example.test\n    repositories: [acme/web]\n    preset: read\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(leakSlots(cfg), ",")
	want := "forge,plain,access,forge@prn_0123456789abcdef0123,forge@prn_fedcba9876543210fedc"
	if got != want {
		t.Fatalf("slots = %s, want %s", got, want)
	}
	const own = "forge_agent_own_ZZ_fake"
	c := leakCheckAgainst(leakSlots(cfg), fakeStore{secrets: map[string]string{"forge@prn_fedcba9876543210fedc": own}},
		[]string{"PATH=/usr/bin", "LEAKED=" + own})
	if c.ok || !strings.Contains(c.note, "LEAKED") {
		t.Fatalf("an agent's own credential in the environment passed: %+v", c)
	}
	c = leakCheckAgainst(leakSlots(cfg), fakeStore{secrets: map[string]string{"access": "svc_fake:not-real"}},
		[]string{"PATH=/usr/bin", "LEAKED=svc_fake:not-real"})
	if c.ok || !strings.Contains(c.note, "LEAKED") {
		t.Fatalf("the accounts credential in the environment passed: %+v", c)
	}
}

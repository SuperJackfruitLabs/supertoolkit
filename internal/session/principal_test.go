package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

const agent = "prn_0123456789abcdef0123"

func governedConfig(t *testing.T) *policy.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "supertoolkit.yaml")
	body := `workspace: test
access:
  accounts: https://accounts.example.test
  principals: [` + agent + `]
services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    env_var: FORGE_TOKEN
    system: forge
    preset: read
  plain:
    kind: forge
    provider: forgejo
    host: plain.example.test
    env_var: PLAIN_TOKEN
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
	return cfg
}

func envOf(kvs []string) map[string]string {
	m := map[string]string{}
	for _, kv := range kvs {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestChildEnvAsGivesGovernedServicesTheAgentsPlaceholder(t *testing.T) {
	cfg := governedConfig(t)
	got := envOf(ChildEnvAs(nil, cfg, "http://127.0.0.1:1", "/ca.pem", agent))
	if got["FORGE_TOKEN"] != "stk:ref:forge:v1:"+agent {
		t.Errorf("FORGE_TOKEN = %q, want the agent's placeholder", got["FORGE_TOKEN"])
	}
	if got["PLAIN_TOKEN"] != broker.Placeholder("plain") {
		t.Errorf("PLAIN_TOKEN = %q, want the plain placeholder", got["PLAIN_TOKEN"])
	}
	plain := envOf(ChildEnvFrom(nil, cfg, "http://127.0.0.1:1", "/ca.pem"))
	if plain["FORGE_TOKEN"] != broker.Placeholder("forge") {
		t.Errorf("without a principal FORGE_TOKEN = %q, want the plain placeholder", plain["FORGE_TOKEN"])
	}
}

package livepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

const (
	accessYAML = "access:\n  accounts: https://accounts.example.test\n  principals: [prn_0123456789abcdef0123]\n"
	ungoverned = "services:\n  forge:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n    repositories: [acme/web]\n"
	governed   = "services:\n  forge:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n    system: forge\n"
)

func reloadTo(t *testing.T, before, after string) Result {
	t.Helper()
	p := filepath.Join(t.TempDir(), "supertoolkit.yaml")
	if err := os.WriteFile(p, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(after), 0o600); err != nil {
		t.Fatal(err)
	}
	return NewReloader(p, Static(cfg), nil, nil).Reload()
}

func TestReloadReportsAChangedSystem(t *testing.T) {
	res := reloadTo(t, accessYAML+ungoverned, accessYAML+governed)
	if !res.OK || len(res.Changed) != 1 || res.Changed[0] != "forge" {
		t.Fatalf("result = %+v", res)
	}
}

func TestReloadReportsAChangedAccessBlock(t *testing.T) {
	res := reloadTo(t, accessYAML+governed, strings.Replace(accessYAML, "accounts.example.test", "accounts.example.test/x", 1)+governed)
	if !res.OK || !res.AccessChanged || !strings.Contains(res.Summary(), "access block changed") {
		t.Fatalf("result = %+v, summary %q", res, res.Summary())
	}
	same := reloadTo(t, accessYAML+governed, accessYAML+governed)
	if same.AccessChanged || !strings.Contains(same.Summary(), "no service changed") {
		t.Fatalf("unchanged file reported a change: %+v", same)
	}
}

package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/clitest"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

const svcCred = "svc_0123456789abcdef0123:ZZ-fake-secret-ZZ"

const withAccess = `
access:
  accounts: https://accounts.example.test
  principals: [prn_0123456789abcdef0123]
` + clitest.ForgeConfig

func accessEnv(t *testing.T, yaml string) string {
	home := clitest.ForgeEnv(t)
	cfg := filepath.Join(t.TempDir(), "supertoolkit.yaml")
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STK_CONFIG", cfg)
	return home
}

func TestConnectAccessStoresTheCredentialAndPrintsNothingOfIt(t *testing.T) {
	home := accessEnv(t, withAccess)
	var err error
	out := clitest.WithStdin(t, svcCred+"\n", func() { err = Connect([]string{"access"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "ZZ-fake-secret-ZZ") || strings.Contains(out, "svc_0123") {
		t.Errorf("connect printed the credential: %q", out)
	}
	m, err := clitest.OpenTestStore(t, home).Material(policy.AccessCredential)
	if err != nil || m["token"] != svcCred {
		t.Errorf("stored = %v, %v", m.Fields(), err)
	}
}

func TestConnectAccessWithoutABlockIsRefused(t *testing.T) {
	home := clitest.ForgeEnv(t)
	var err error
	clitest.WithStdin(t, svcCred+"\n", func() { err = Connect([]string{"access"}) })
	if err == nil || !strings.Contains(err.Error(), "no `access:` block") {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(home, "access.cred")); serr == nil {
		t.Error("a credential was stored")
	}
}

func TestConnectAccessRefusesAWrongShapeWithoutEchoingIt(t *testing.T) {
	accessEnv(t, withAccess)
	var err error
	clitest.WithStdin(t, "ghp_not_an_accounts_credential\n", func() { err = Connect([]string{"access"}) })
	if err == nil || strings.Contains(err.Error(), "ghp_not") {
		t.Fatalf("err = %v", err)
	}
}

func TestHandoverOpenAccessStoresAndPrintsNothingOfIt(t *testing.T) {
	home := accessEnv(t, withAccess)
	key := publicKey(t)
	var err error
	env := strings.TrimSpace(clitest.WithStdin(t, svcCred+"\n", func() {
		err = Handover([]string{"seal", "forge-main", "--to", key, "--stdin"})
	}))
	if err != nil {
		t.Fatal(err)
	}
	// An envelope for forge-main holds the same single `token` field.
	out := clitest.WithStdin(t, env+"\n", func() { err = Handover([]string{"open", "access"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "ZZ-fake-secret-ZZ") {
		t.Errorf("open printed the credential: %q", out)
	}
	m, err := clitest.OpenTestStore(t, home).Material(policy.AccessCredential)
	if err != nil || m["token"] != svcCred {
		t.Errorf("stored = %v, %v", m.Fields(), err)
	}
}

func TestHandoverOpenAccessWithoutABlockIsRefused(t *testing.T) {
	clitest.ForgeEnv(t)
	key := publicKey(t)
	var err error
	env := strings.TrimSpace(clitest.WithStdin(t, svcCred+"\n", func() {
		err = Handover([]string{"seal", "forge-main", "--to", key, "--stdin"})
	}))
	if err != nil {
		t.Fatal(err)
	}
	clitest.WithStdin(t, env+"\n", func() { err = Handover([]string{"open", "access"}) })
	if err == nil || !strings.Contains(err.Error(), "no `access:` block") {
		t.Fatalf("err = %v", err)
	}
}

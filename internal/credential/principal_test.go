package credential

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

const testPrincipal = "prn_0123456789abcdef0123"

func TestPrincipalSlotNamesOneAgentsCredential(t *testing.T) {
	slot, err := PrincipalSlot("forge", testPrincipal)
	if err != nil || slot != "forge@"+testPrincipal {
		t.Fatalf("PrincipalSlot = %q, %v", slot, err)
	}
	for _, c := range []struct{ service, principal string }{
		{"forge", ""}, {"forge", "prn_abc"}, {"forge", "prn_0123456789ABCDEF0123"}, {"forge", "../prn_0123456789abcdef0123"},
		{"", testPrincipal}, {"a@b", testPrincipal}, {"a/b", testPrincipal},
	} {
		if _, err := PrincipalSlot(c.service, c.principal); err == nil {
			t.Fatalf("PrincipalSlot(%q, %q) accepted", c.service, c.principal)
		}
	}
}

// The agent's slot sits beside the shared one: its own file, read back as itself, and neither
// replaces the other.
func TestPrincipalSlotIsStoredBesideTheShared(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir, "passphrase")
	if err != nil {
		t.Fatal(err)
	}
	slot, _ := PrincipalSlot("forge", testPrincipal)
	if err := s.Put("forge", "shared-token"); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(slot, "own-token"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "forge@"+testPrincipal+".cred")); err != nil {
		t.Fatalf("the slot's file: %v", err)
	}
	if got, _ := s.Get("forge"); got != "shared-token" {
		t.Fatalf("shared = %q", got)
	}
	if got, _ := s.Get(slot); got != "own-token" {
		t.Fatalf("slot = %q", got)
	}
	if err := s.Revoke(slot); err != nil {
		t.Fatal(err)
	}
	if s.Has(slot) || !s.Has("forge") {
		t.Fatal("revoking the slot must leave the shared credential alone")
	}
}

// The slot is sealed under its own name: the shared file copied into it does not open.
func TestASharedCredentialCannotBeMovedIntoASlot(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir, "passphrase")
	if err != nil {
		t.Fatal(err)
	}
	slot, _ := PrincipalSlot("forge", testPrincipal)
	if err := s.Put("forge", "shared-token"); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	raw, err := root.ReadFile("forge.cred")
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(slot+".cred", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(slot); err == nil {
		t.Fatalf("a shared credential opened as the slot: %q", got)
	}
}

func TestForgetCachedTokensCoversEveryAgentsSlot(t *testing.T) {
	s, err := OpenStore(t.TempDir(), "passphrase")
	if err != nil {
		t.Fatal(err)
	}
	slot, _ := PrincipalSlot("forge", testPrincipal)
	other, _ := PrincipalSlot("forge", "prn_ffffffffffffffffffff")
	for _, k := range []string{"forge", slot, slot + ".scope-0123456789abcdef", other, "forgeother", "forgeother@" + testPrincipal} {
		if err := s.CacheToken(k, "t", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	left := func() []string {
		ents, _ := os.ReadDir(s.cacheDir())
		var out []string
		for _, e := range ents {
			if filepath.Ext(e.Name()) == ".tok" {
				out = append(out, e.Name())
			}
		}
		sort.Strings(out)
		return out
	}
	if err := s.ForgetCachedTokens(other); err != nil {
		t.Fatal(err)
	}
	if got := left(); len(got) != 5 {
		t.Fatalf("forgetting one slot left %v", got)
	}
	if err := s.ForgetCachedTokens("forge"); err != nil {
		t.Fatal(err)
	}
	got := left()
	if len(got) != 2 || got[0] != "forgeother.tok" || got[1] != "forgeother@"+testPrincipal+".tok" {
		t.Fatalf("after forgetting forge: %v", got)
	}
}

// Exists tells "not stored" apart from a store it cannot look in: only a missing file is
// (false, nil); any other stat error is returned, never read as not stored.
func TestStoreExistsSeparatesMissingFromUnreadable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenStore(dir, "passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Exists("forge"); ok || err != nil {
		t.Fatalf("Exists(missing) = %v, %v; want false, nil", ok, err)
	}
	if err := s.Put("forge", "tok"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Exists("forge"); !ok || err != nil {
		t.Fatalf("Exists(stored) = %v, %v; want true, nil", ok, err)
	}
	// The store directory replaced by a file: a stat inside it fails with ENOTDIR, as root too.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Exists("forge"); ok || err == nil {
		t.Fatalf("Exists(unreadable) = %v, %v; want an error", ok, err)
	}
}

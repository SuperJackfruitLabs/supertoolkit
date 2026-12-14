package session

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/clitest"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

const fakeSvc = "svc_fake-credential-value"

// accounts is a fake accounts service that counts the requests it gets.
type accounts struct {
	mu    sync.Mutex
	hits  int
	auth  string
	query []string
	srv   *httptest.Server
}

func newAccounts(t *testing.T) *accounts {
	t.Helper()
	a := &accounts{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.hits++
		a.auth = r.Header.Get("Authorization")
		a.query = r.URL.Query()["principal"]
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		// A fixed answer for the two principals the tests use; any other asked about is unknown.
		_, _ = w.Write([]byte(`{"policyVersion":7,"generatedAt":"2026-12-14T10:00:00Z","principals":[` +
			`{"principal":"` + agent + `","status":"active","accounts":{},"grants":[]},` +
			`{"principal":"prn_fedcba9876543210fedc","status":"active","accounts":{},"grants":[]}]}`))
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *accounts) count() int { a.mu.Lock(); defer a.mu.Unlock(); return a.hits }

func (a *accounts) waitFor(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if a.count() >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("accounts saw %d requests, want at least %d", a.count(), n)
}

func accessPolicy(url, principals string) string {
	return "workspace: test\naccess:\n  accounts: " + url + "\n  principals: [" + principals + "]\n  refresh: 50ms\n  max_age: 1m\n" +
		"services:\n  forge:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n    env_var: FORGE_TOKEN\n    system: forge\n    preset: read\n"
}

// refusingUpstream never reaches a network: the closed-repository read fails at once.
func refusingUpstream() *http.Transport {
	return &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no network in tests")
	}}
}

func startWithAccess(t *testing.T, config string, withCredential bool, logf func(string)) (*Session, *policy.Config) {
	t.Helper()
	clitest.Rig(t, config)
	cfg, store, dir, err := localstate.LoadForRun()
	if err != nil {
		t.Fatal(err)
	}
	if withCredential {
		if err := store.Put(policy.AccessCredential, fakeSvc); err != nil {
			t.Fatal(err)
		}
	}
	sess, err := StartWith(cfg, store, dir, Options{Upstream: refusingUpstream(), Logf: logf})
	if err != nil {
		t.Fatal(err)
	}
	return sess, cfg
}

func refresherRunning() bool {
	buf := make([]byte, 1<<20)
	return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "access.(*Cache).run")
}

func TestSessionRefreshesGrantsUntilItStops(t *testing.T) {
	acc := newAccounts(t)
	sess, _ := startWithAccess(t, accessPolicy(acc.srv.URL, agent), true, func(string) {})
	acc.waitFor(t, 3) // the first refresh, then the ticker: one refresher, running
	acc.mu.Lock()
	if acc.auth != "Bearer "+fakeSvc || len(acc.query) != 1 || acc.query[0] != agent {
		t.Fatalf("accounts saw auth %q principals %v", acc.auth, acc.query)
	}
	acc.mu.Unlock()
	if !sess.Access.Status().Loaded || sess.Access.Status().PolicyVersion != 7 {
		t.Fatalf("status = %+v", sess.Access.Status())
	}
	sess.Stop()
	if refresherRunning() {
		t.Fatal("a refresher goroutine outlived Stop")
	}
	n := acc.count()
	time.Sleep(200 * time.Millisecond) // four refresh intervals
	if acc.count() != n {
		t.Fatalf("accounts was asked %d more times after Stop", acc.count()-n)
	}
}

func TestSessionWithoutAnAccessBlockStartsNoRefresher(t *testing.T) {
	sess, _ := startWithAccess(t, "workspace: test\nservices:\n  github:\n    scopes: []\n", false, func(string) {})
	defer sess.Stop()
	if refresherRunning() || sess.Access != nil {
		t.Fatal("a refresher was started with no access: block")
	}
}

func TestAMissingAccessCredentialIsReportedOnceAndNeverPanics(t *testing.T) {
	acc := newAccounts(t)
	var mu sync.Mutex
	var lines []string
	sess, _ := startWithAccess(t, accessPolicy(acc.srv.URL, agent), false, func(s string) {
		mu.Lock()
		lines = append(lines, s)
		mu.Unlock()
	})
	defer sess.Stop()
	time.Sleep(300 * time.Millisecond) // six refresh attempts
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 1 || !strings.Contains(lines[0], "credential is unavailable") {
		t.Fatalf("log lines = %q, want one naming the missing credential", lines)
	}
	if acc.count() != 0 || sess.Access.Status().Loaded || sess.Access.Status().LastError == "" {
		t.Fatalf("hits %d, status %+v", acc.count(), sess.Access.Status())
	}
}

func TestApplyAccessReplacesTheCacheOnlyWhenTheBlockChanged(t *testing.T) {
	acc := newAccounts(t)
	sess, _ := startWithAccess(t, accessPolicy(acc.srv.URL, agent), true, func(string) {})
	defer sess.Stop()
	acc.waitFor(t, 1)
	before := sess.Access.Cache()

	same, err := policy.Load(localstate.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.ApplyAccess(same); err != nil {
		t.Fatal(err)
	}
	if sess.Access.Cache() != before {
		t.Fatal("an unchanged access: block replaced the cache")
	}

	other := "prn_fedcba9876543210fedc"
	if err := os.WriteFile(localstate.ConfigPath(), []byte(accessPolicy(acc.srv.URL, agent+", "+other)), 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := policy.Load(localstate.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.ApplyAccess(next); err != nil {
		t.Fatal(err)
	}
	if sess.Access.Cache() == before {
		t.Fatal("a changed principals list kept the old cache")
	}
	if !sess.Access.Known(other) || !sess.Access.Status().Loaded {
		t.Fatalf("the new cache is not warm: known %v status %+v", sess.Access.Known(other), sess.Access.Status())
	}
	acc.mu.Lock()
	defer acc.mu.Unlock()
	if len(acc.query) != 2 {
		t.Fatalf("accounts was last asked about %v, want both principals", acc.query)
	}
}

package serve

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/clitest"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/livepolicy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/session"
)

const (
	agentA = "prn_0123456789abcdef0123"
	agentB = "prn_fedcba9876543210fedc"
)

func accessConfig(url string, principals ...string) string {
	return "workspace: test\naccess:\n  accounts: " + url + "\n  principals: [" + strings.Join(principals, ", ") + "]\n  refresh: 1h\n  max_age: 2h\n" +
		"services:\n  forge:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n    env_var: FORGE_TOKEN\n    system: forge\n    preset: read\n"
}

type fakeAccounts struct {
	mu    sync.Mutex
	hits  int
	query []string
	srv   *httptest.Server
}

func newFakeAccounts(t *testing.T) *fakeAccounts {
	t.Helper()
	f := &fakeAccounts{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits++
		f.query = r.URL.Query()["principal"]
		f.mu.Unlock()
		var rows []string
		for _, p := range f.query {
			rows = append(rows, fmt.Sprintf(`{"principal":%q,"status":"active","accounts":{},"grants":[]}`, p))
		}
		fmt.Fprintf(w, `{"policyVersion":9,"generatedAt":"2026-12-14T10:00:00Z","principals":[%s]}`, strings.Join(rows, ","))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAccounts) seen() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits, append([]string(nil), f.query...)
}

func startAccessServe(t *testing.T, config string) (*session.Session, *livepolicy.Reloader) {
	return startAccessServeLog(t, config, func(string) {})
}

func startAccessServeLog(t *testing.T, config string, logf func(string)) (*session.Session, *livepolicy.Reloader) {
	t.Helper()
	clitest.Rig(t, config)
	cfg, store, dir, err := localstate.LoadForRun()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(policy.AccessCredential, "svc_fake-credential-value"); err != nil {
		t.Fatal(err)
	}
	live := livepolicy.New(cfg, store, &http.Client{Timeout: 5 * time.Second})
	sess, err := session.StartWith(cfg, store, dir, session.Options{Live: live, Logf: logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sess.Stop)
	return sess, sess.NewReloader(localstate.ConfigPath(), live, store)
}

func waitHits(t *testing.T, f *fakeAccounts, n int) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if h, _ := f.seen(); h >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h, _ := f.seen()
	t.Fatalf("accounts saw %d requests, want %d", h, n)
}

func TestServeStartsOneRefresherAndStopsItOnShutdown(t *testing.T) {
	acc := newFakeAccounts(t)
	sess, _ := startAccessServe(t, accessConfig(acc.srv.URL, agentA))
	waitHits(t, acc, 1)
	buf := make([]byte, 1<<20)
	stacks := string(buf[:runtime.Stack(buf, true)])
	if n := strings.Count(stacks, "access.(*Cache).run"); n != 1 {
		t.Fatalf("%d refreshers running, want exactly one", n)
	}
	sess.Stop()
	stacks = string(buf[:runtime.Stack(buf, true)])
	if strings.Contains(stacks, "access.(*Cache).run") {
		t.Fatal("the refresher outlived shutdown")
	}
}

func TestReloadWithChangedPrincipalsRefreshesAtOnce(t *testing.T) {
	acc := newFakeAccounts(t)
	sess, rl := startAccessServe(t, accessConfig(acc.srv.URL, agentA))
	waitHits(t, acc, 1) // refresh is 1h: only a reload can cause the next request
	before := sess.Access.Cache()

	writeConfig(t, accessConfig(acc.srv.URL, agentA))
	if res := rl.Reload(); !res.OK || res.AccessChanged {
		t.Fatalf("unchanged reload = %+v", res)
	}
	if sess.Access.Cache() != before {
		t.Fatal("an unchanged access: block replaced the cache")
	}
	if h, _ := acc.seen(); h != 1 {
		t.Fatalf("an unchanged reload caused %d requests", h)
	}

	writeConfig(t, accessConfig(acc.srv.URL, agentA, agentB))
	res := rl.Reload()
	if !res.OK || !res.AccessChanged {
		t.Fatalf("changed reload = %+v", res)
	}
	h, q := acc.seen() // no waiting: the reload itself loaded the new principals
	if h != 2 || len(q) != 2 {
		t.Fatalf("after the reload accounts saw %d requests, last for %v", h, q)
	}
	if sess.Access.Cache() == before || !sess.Access.Known(agentB) {
		t.Fatal("the cache was not replaced")
	}
}

func TestReloadWhoseGrantsDoNotLoadSaysSoOnceAndKeepsRefusing(t *testing.T) {
	good := newFakeAccounts(t)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(bad.Close)
	var mu sync.Mutex
	var lines []string
	sess, rl := startAccessServeLog(t, accessConfig(good.srv.URL, agentA), func(m string) {
		mu.Lock()
		lines = append(lines, m)
		mu.Unlock()
	})
	waitHits(t, good, 1)

	writeConfig(t, accessConfig(bad.URL, agentA))
	res := rl.Reload()
	if !res.OK || !res.AccessChanged || !strings.Contains(res.AccessError, "accounts answered 503") {
		t.Fatalf("reload = %+v", res)
	}
	if !strings.Contains(res.Summary(), "access grants did not load: access grants: accounts answered 503") {
		t.Fatalf("summary = %q", res.Summary())
	}
	if d := sess.Access.Decide(agentA, "forge", "acme/web", "read"); d.Allow || d.Rule != "access:not-loaded" {
		t.Fatalf("decision = %+v, want access:not-loaded", d)
	}
	mu.Lock()
	defer mu.Unlock()
	// The node holds no shared forge credential, so the first load also reported the paused
	// closed list; the failed reload's own line appears exactly once, saying nothing loaded.
	var failed []string
	for _, l := range lines {
		if strings.Contains(l, "accounts answered 503") {
			failed = append(failed, l)
		}
	}
	if len(failed) != 1 || !strings.Contains(failed[0], "did not load") {
		t.Fatalf("log lines = %q, want exactly one saying the grants did not load", lines)
	}
	for _, m := range append(lines, res.AccessError, res.Summary()) {
		if strings.Contains(m, "svc_fake-credential-value") {
			t.Fatalf("the credential leaked into %q", m)
		}
	}
}

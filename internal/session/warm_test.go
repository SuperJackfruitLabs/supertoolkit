package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/clitest"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

// `stk run` loads the grants before it runs the child: a request made the moment StartWith
// returns is decided by the loaded grants, not refused as access:not-loaded. Accounts answers
// slowly, so a load left to the background would not have finished.
func TestRunLoadsTheGrantsBeforeTheChildsFirstRequest(t *testing.T) {
	accounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"policyVersion":9,"generatedAt":"2026-12-14T10:00:00Z","principals":[`+
			`{"principal":"`+agent+`","status":"active","accounts":{},"grants":[`+
			`{"system":"forge","resource":"acme/web","verbs":["read"],"expiresAt":null,"source":"post:readers"}]}]}`)
	}))
	t.Cleanup(accounts.Close)

	var mu sync.Mutex
	var forgeHits []string
	forge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/repos/search") {
			_, _ = io.WriteString(w, `{"ok":true,"data":[]}`)
			return
		}
		mu.Lock()
		forgeHits = append(forgeHits, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, `{"ok":"yes"}`)
	}))
	t.Cleanup(forge.Close)
	upstream := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // a local test forge
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, forge.Listener.Addr().String())
		},
	}

	clitest.Rig(t, accessPolicy(accounts.URL, agent))
	cfg, store, dir, err := localstate.LoadForRun()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(policy.AccessCredential, fakeSvc); err != nil {
		t.Fatal(err)
	}
	if err := store.Put("forge", "forge_shared_fake_0001"); err != nil {
		t.Fatal(err)
	}
	sess, err := StartWith(cfg, store, dir, Options{Upstream: upstream, Principal: agent, WarmAccess: true, Logf: func(string) {}})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Stop()

	pem, err := os.ReadFile(sess.CAPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	pu, _ := url.Parse("http://" + sess.Addr)
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}}
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://forge.example.test/api/v1/repos/acme/web", nil)
	req.Header.Set("Authorization", "Bearer "+broker.PlaceholderFor("forge", agent))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the first request = %d %q, want it decided by the loaded grants", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(forgeHits) != 1 || !strings.Contains(forgeHits[0], "Bearer forge_shared_fake_0001") {
		t.Fatalf("the forge saw %v, want one request with the shared credential", forgeHits)
	}
}

// A warm load that fails does not stop `stk run`: the reason is reported once and the child runs,
// its governed requests refused as access:not-loaded until a refresh works.
func TestRunStartsWhenTheGrantsDoNotLoad(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	clitest.Rig(t, accessPolicy("http://127.0.0.1:1", agent))
	cfg, store, dir, err := localstate.LoadForRun()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(policy.AccessCredential, fakeSvc); err != nil {
		t.Fatal(err)
	}
	sess, err := StartWith(cfg, store, dir, Options{Upstream: refusingUpstream(), WarmAccess: true,
		Logf: func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }})
	if err != nil {
		t.Fatalf("a failed warm load must not stop the session: %v", err)
	}
	defer sess.Stop()
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 1 || !strings.Contains(lines[0], "did not load") || strings.Contains(lines[0], fakeSvc) {
		t.Fatalf("log lines = %q, want one saying the grants did not load", lines)
	}
	if d := sess.Access.Decide(agent, "forge", "acme/web", "read"); d.Rule != "access:not-loaded" {
		t.Fatalf("decision = %+v, want access:not-loaded", d)
	}
}

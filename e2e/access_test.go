// Per-agent access end to end: a real access cache reading a fake accounts service, a broker in
// front of a fake TLS forge, and a real curl child holding only the environment
// `stk run --principal` gives it. What the forge received is the evidence.
package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/secrets"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/session"
)

const (
	e2eAgent      = "prn_0123456789abcdef0123"
	e2eAgentWire  = "forge_e2e_agent_own_credential"
	e2eSharedWire = "forge_e2e_shared_credential"
)

// e2eGrants: propose on acme/* (closed repositories excluded) and, exactly, on acme/vault.
var e2eGrants = fmt.Sprintf(`{"policyVersion":3,"generatedAt":"2026-12-14T10:00:00Z","principals":[
{"principal":%q,"status":"active","accounts":{},"grants":[
{"system":"forge","resource":"acme/*","verbs":["propose"],"expiresAt":null,"source":"post:engineering"},
{"system":"forge","resource":"acme/vault","verbs":["propose"],"expiresAt":null,"source":"post:vault-keepers"}]}]}`, e2eAgent)

type accessE2E struct {
	cfg       *policy.Config
	childVars []string
	broker    *broker.Broker
	forge     *forgeSeen
	clock     *atomic.Int64
	cache     *access.Cache
	accounts  *httptest.Server
}

func newAccessE2E(t *testing.T) *accessE2E {
	t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	accounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, e2eGrants)
	}))
	t.Cleanup(accounts.Close)

	// The fake forge: the topic search marks acme/vault and acme/locked closed (and
	// acme/later only with a longer topic); every other request is recorded and answered.
	provCA, err := broker.NewCA("e2e access forge CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got := &forgeSeen{}
	forge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/repos/search" {
			data := []map[string]any{}
			if r.URL.Query().Get("page") == "1" {
				data = []map[string]any{
					{"full_name": "acme/vault", "topics": []string{"agents-closed"}},
					{"full_name": "acme/locked", "topics": []string{"agents-closed"}},
					{"full_name": "acme/later", "topics": []string{"agents-closed-later"}},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
			return
		}
		body, _ := io.ReadAll(r.Body)
		got.add(hit{r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)})
		_ = json.NewEncoder(w).Encode(map[string]string{"ok": "yes"})
	})
	provLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	leaf := mustLeaf(t, provCA, "forge.example.test")
	provSrv := &http.Server{Handler: forge, TLSConfig: &tls.Config{Certificates: []tls.Certificate{leaf}}, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = provSrv.ServeTLS(provLn, "", "") }()
	t.Cleanup(func() { _ = provSrv.Close() })
	upstream := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: provCA.Pool(), MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "forge.example.test:") {
				addr = provLn.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "supertoolkit.yaml")
	yaml := "workspace: e2e\naccess:\n  accounts: " + accounts.URL + "\n  principals: [" + e2eAgent + "]\n  max_age: 15m\n" +
		"services:\n  forge-main:\n    kind: forge\n    provider: forgejo\n    host: forge.example.test\n" +
		"    scheme: token\n    env_var: FORGEJO_TOKEN\n    system: forge\n    preset: maintain\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := credential.OpenStore(filepath.Join(dir, "state"), "e2e passphrase")
	if err != nil {
		t.Fatal(err)
	}
	slot, err := credential.PrincipalSlot("forge-main", e2eAgent)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put("forge-main", e2eSharedWire); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(slot, e2eAgentWire); err != nil {
		t.Fatal(err)
	}
	src := secrets.SecretSource(cfg, store, secrets.NewAcquirers(cfg, store, http.DefaultClient))

	clock := &atomic.Int64{}
	clock.Store(time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC).UnixNano())
	svc, _ := cfg.Service("forge-main")
	a := cfg.Access()
	cache := access.NewCache(access.Options{
		BaseURL: a.Accounts, Principals: a.Principals, Refresh: a.Refresh, MaxAge: a.MaxAge,
		Credential: func() (string, error) { return "svc_e2e:not-a-real-secret", nil },
		Closed: func(ctx context.Context) (map[string]bool, error) {
			return broker.ForgeClosedRepos(ctx, svc, src, a.Principals, &http.Client{Transport: upstream})
		},
		Now: func() time.Time { return time.Unix(0, clock.Load()) },
	})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	ca, err := broker.NewCA("e2e access broker CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPath, err := ca.WriteCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := broker.New(broker.Options{Config: cfg, CA: ca, Secrets: src, Access: cache, Upstream: upstream})
	if err != nil {
		t.Fatal(err)
	}
	proxyLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.Serve(proxyLn) }()
	t.Cleanup(func() { _ = proxyLn.Close() })

	// Exactly what `stk run --principal` hands a child, over a bare PATH.
	vars := session.ChildEnvAs([]string{"PATH=" + os.Getenv("PATH")}, cfg, "http://"+proxyLn.Addr().String(), caPath, e2eAgent)
	for _, kv := range vars {
		if strings.Contains(kv, e2eAgentWire) || strings.Contains(kv, e2eSharedWire) {
			t.Fatalf("the child's environment carries a credential: %s", strings.SplitN(kv, "=", 2)[0])
		}
	}
	return &accessE2E{cfg: cfg, childVars: vars, broker: b, forge: got, clock: clock, cache: cache, accounts: accounts}
}

// curl runs a real curl child that authenticates with whatever FORGEJO_TOKEN its environment
// holds, and returns the http status and body.
func (e *accessE2E) curl(t *testing.T, method, path string) (string, string) {
	t.Helper()
	script := `curl -s -m 20 -w '\n%{http_code}' -X "$1" -H "Authorization: token $FORGEJO_TOKEN" ` +
		`-H 'Content-Type: application/json' ${3:+--data-binary "$3"} "https://forge.example.test$2"`
	data := "{}"
	if method == http.MethodGet {
		data = ""
	}
	cmd := exec.CommandContext(context.Background(), "sh", "-c", script, "sh", method, path, data)
	cmd.Env = e.childVars
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("curl %s %s: %v (%q)", method, path, err, out)
	}
	text := strings.TrimSpace(string(out))
	body, status := "", text
	if i := strings.LastIndex(text, "\n"); i >= 0 {
		body, status = text[:i], text[i+1:]
	}
	return status, body
}

func TestAccessE2EAgentThroughTheBroker(t *testing.T) {
	e := newAccessE2E(t)
	if v := envValue(e.childVars, "FORGEJO_TOKEN"); v != broker.PlaceholderFor("forge-main", e2eAgent) {
		t.Fatalf("FORGEJO_TOKEN = %q, want the agent's placeholder", v)
	}

	// Opening a pull request: propose on acme/*.
	if st, body := e.curl(t, "POST", "/api/v1/repos/acme/web/pulls"); st != "200" {
		t.Fatalf("PR creation = %s %q, want 200", st, body)
	}
	if h := e.forge.last(); e.forge.count() != 1 || h.Path != "/api/v1/repos/acme/web/pulls" || h.Auth != "token "+e2eAgentWire {
		t.Fatalf("the forge saw %+v, want the PR creation with the agent's own credential", h)
	}

	// Merging: the preset allows it, the grants (propose) do not.
	if st, body := e.curl(t, "POST", "/api/v1/repos/acme/web/pulls/1/merge"); st != "403" || !strings.Contains(body, "rule access:no-grant (") {
		t.Fatalf("merge = %s %q, want 403 access:no-grant", st, body)
	}
	// A closed repository is out of the acme/* grant, read included.
	for _, m := range []string{"POST", "GET"} {
		path := "/api/v1/repos/acme/locked/pulls"
		if st, body := e.curl(t, m, path); st != "403" || !strings.Contains(body, "rule access:no-grant (") {
			t.Fatalf("%s on a closed repository = %s %q, want 403 access:no-grant", m, st, body)
		}
	}
	if e.forge.count() != 1 {
		t.Fatalf("the forge received %d requests, want only the allowed one", e.forge.count())
	}
	// A longer topic does not close a repository.
	if st, body := e.curl(t, "POST", "/api/v1/repos/acme/later/pulls"); st != "200" {
		t.Fatalf("acme/later = %s %q, want 200: agents-closed-later is not agents-closed", st, body)
	}
	// An exact grant reaches a closed repository.
	if st, body := e.curl(t, "POST", "/api/v1/repos/acme/vault/pulls"); st != "200" {
		t.Fatalf("exact grant on a closed repository = %s %q, want 200", st, body)
	}
	if e.forge.count() != 3 || e.forge.last().Path != "/api/v1/repos/acme/vault/pulls" {
		t.Fatalf("the forge saw %d requests, last %+v", e.forge.count(), e.forge.last())
	}

	recs := e.broker.Audit()
	last := recs[len(recs)-1]
	// The grants' decision sits beside the local rule that allowed the request.
	if last.Principal != e2eAgent || last.PolicyVersion != 3 || last.AccessRule != "access:post:vault-keepers" ||
		last.Rule == "" || strings.HasPrefix(last.Rule, "access:") {
		t.Fatalf("record = %+v", last)
	}
	for _, r := range recs {
		for _, v := range []string{r.Status, r.AuthzFP, r.Rule, r.AccessRule, r.Path, r.Injected} {
			if strings.Contains(v, e2eAgentWire) || strings.Contains(v, e2eSharedWire) {
				t.Fatal("an audit record carries a credential")
			}
		}
	}
}

// Accounts stops answering and the grants age past max_age: reads still pass, writes do not.
func TestAccessE2EStaleGrantsAllowOnlyRead(t *testing.T) {
	e := newAccessE2E(t)
	e.accounts.Close()
	if err := e.cache.Refresh(context.Background()); err == nil {
		t.Fatal("a refresh against a stopped accounts service succeeded")
	}
	e.clock.Add(int64(16 * time.Minute))

	if st, body := e.curl(t, "GET", "/api/v1/repos/acme/web/pulls"); st != "200" {
		t.Fatalf("stale GET = %s %q, want 200", st, body)
	}
	if st, body := e.curl(t, "POST", "/api/v1/repos/acme/web/pulls"); st != "403" || !strings.Contains(body, "rule access:stale (") {
		t.Fatalf("stale POST = %s %q, want 403 access:stale", st, body)
	}
	if e.forge.count() != 1 || e.forge.last().Method != "GET" {
		t.Fatalf("the forge saw %d requests, last %+v; want only the GET", e.forge.count(), e.forge.last())
	}
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

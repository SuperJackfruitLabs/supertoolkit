package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	prnA   = "prn_aaaaaaaaaaaaaaaaaaaa"
	prnB   = "prn_bbbbbbbbbbbbbbbbbbbb"
	prnOff = "prn_cccccccccccccccccccc"
	fakeSv = "svc_fake-credential-value"
)

// grantsBody is a valid listAccessGrants body: prnA holds propose on acme/web via a post, prnB is
// suspended, and prnOff (not configured on the node in most tests) is active with read.
func grantsBody(version int, grants string) string {
	return fmt.Sprintf(`{"policyVersion":%d,"generatedAt":"2026-12-14T10:00:00Z","principals":[
{"principal":%q,"status":"active","accounts":{"forge":"agent-a"},"grants":[%s]},
{"principal":%q,"status":"suspended","accounts":{},"grants":[]},
{"principal":%q,"status":"active","accounts":{},"grants":[{"system":"forge","resource":"acme/web","verbs":["read"],"expiresAt":null,"source":"post:engineering"}]}]}`,
		version, prnA, grants, prnB, prnOff)
}

const proposeWeb = `{"system":"forge","resource":"acme/web","verbs":["propose"],"expiresAt":null,"source":"post:engineering"}`

type fakeAccounts struct {
	mu     sync.Mutex
	status int
	body   string
	hits   int
	query  []string
	auth   string
	path   string
	method string
	srv    *httptest.Server
}

func newFake(t *testing.T, body string) *fakeAccounts {
	t.Helper()
	f := &fakeAccounts{status: 200, body: body}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		f.query = r.URL.Query()["principal"]
		f.auth = r.Header.Get("Authorization")
		f.path, f.method = r.URL.Path, r.Method
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAccounts) set(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testCache(f *fakeAccounts, clk *clock, mut func(*Options)) *Cache {
	o := Options{
		BaseURL:    f.srv.URL,
		Credential: func() (string, error) { return fakeSv, nil },
		Principals: []string{prnA, prnB},
		Now:        clk.now,
	}
	if mut != nil {
		mut(&o)
	}
	return NewCache(o)
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)} }

func TestDecideBeforeFirstLoadRefuses(t *testing.T) {
	f := newFake(t, grantsBody(3, proposeWeb))
	c := testCache(f, newClock(), nil)
	d := c.Decide(prnA, "forge", "acme/web", Read)
	if d.Allow || d.Rule != "access:not-loaded" {
		t.Fatalf("got %+v", d)
	}
	if id := c.Identity(prnA); id.Allow || id.Rule != "access:not-loaded" {
		t.Fatalf("identity %+v", id)
	}
}

func TestDecideAfterLoad(t *testing.T) {
	f := newFake(t, grantsBody(3, proposeWeb))
	c := testCache(f, newClock(), nil)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := c.Decide(prnA, "forge", "acme/web", Propose)
	if !d.Allow || d.Rule != "access:post:engineering" || d.PolicyVersion != 3 {
		t.Fatalf("got %+v", d)
	}
	if d := c.Decide(prnA, "forge", "acme/other", Read); d.Allow || d.Rule != "access:no-grant" || d.PolicyVersion != 3 {
		t.Fatalf("no-grant: %+v", d)
	}
	if d := c.Decide(prnB, "forge", "acme/web", Read); d.Allow || d.Rule != "access:suspended" {
		t.Fatalf("suspended: %+v", d)
	}
	if d := c.Decide(prnA, "forge", "ACME/Web", Propose); !d.Allow {
		t.Fatalf("case-insensitive: %+v", d)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.method != "GET" || f.path != "/api/access/grants" || f.auth != "Bearer "+fakeSv {
		t.Fatalf("request %s %s auth=%q", f.method, f.path, f.auth)
	}
	if len(f.query) != 2 || f.query[0] != prnA || f.query[1] != prnB {
		t.Fatalf("query %v", f.query)
	}
}

func TestUnconfiguredPrincipalRefused(t *testing.T) {
	f := newFake(t, grantsBody(1, proposeWeb))
	c := testCache(f, newClock(), nil)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.Known(prnOff) || !c.Known(prnA) {
		t.Fatal("Known wrong")
	}
	d := c.Decide(prnOff, "forge", "acme/web", Read)
	if d.Allow || d.Rule != "access:unknown-principal" {
		t.Fatalf("got %+v", d)
	}
	if d := c.Decide("prn_dddddddddddddddddddd", "forge", "acme/web", Read); d.Allow || d.Rule != "access:unknown-principal" {
		t.Fatalf("absent: %+v", d)
	}
}

func TestMissingFromSnapshotIsUnknown(t *testing.T) {
	f := newFake(t, grantsBody(1, proposeWeb))
	c := testCache(f, newClock(), func(o *Options) { o.Principals = []string{prnA, "prn_eeeeeeeeeeeeeeeeeeee"} })
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := c.Decide("prn_eeeeeeeeeeeeeeeeeeee", "forge", "acme/web", Read); d.Allow || d.Rule != "access:unknown-principal" {
		t.Fatalf("got %+v", d)
	}
}

func TestOutageKeepsLastSnapshot(t *testing.T) {
	f := newFake(t, grantsBody(3, proposeWeb))
	clk := newClock()
	c := testCache(f, clk, nil)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.set(503, "")
	clk.add(time.Minute)
	err := c.Refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("want a 503 error, got %v", err)
	}
	if d := c.Decide(prnA, "forge", "acme/web", Propose); !d.Allow || d.PolicyVersion != 3 {
		t.Fatalf("got %+v", d)
	}
}

func TestStaleAllowsOnlyRead(t *testing.T) {
	f := newFake(t, grantsBody(3, proposeWeb))
	clk := newClock()
	c := testCache(f, clk, nil)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.set(503, "")
	clk.add(16 * time.Minute)
	_ = c.Refresh(context.Background())
	if d := c.Decide(prnA, "forge", "acme/web", Read); !d.Allow {
		t.Fatalf("read: %+v", d)
	}
	if d := c.Decide(prnA, "forge", "acme/web", Propose); d.Allow || d.Rule != "access:stale" {
		t.Fatalf("propose: %+v", d)
	}
}

func TestRecoveryClearsStale(t *testing.T) {
	f := newFake(t, grantsBody(3, proposeWeb))
	clk := newClock()
	c := testCache(f, clk, nil)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	clk.add(16 * time.Minute)
	if d := c.Decide(prnA, "forge", "acme/web", Propose); d.Rule != "access:stale" {
		t.Fatalf("not stale: %+v", d)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := c.Decide(prnA, "forge", "acme/web", Propose); !d.Allow {
		t.Fatalf("after recovery: %+v", d)
	}
}

func TestClosedLookupFailureClosesEverything(t *testing.T) {
	star := `{"system":"forge","resource":"acme/*","verbs":["read"],"expiresAt":null,"source":"post:engineering"}`
	exact := `{"system":"forge","resource":"acme/web","verbs":["read"],"expiresAt":null,"source":"post:engineering"}`
	f := newFake(t, grantsBody(1, star))
	c := testCache(f, newClock(), func(o *Options) {
		o.Closed = func(context.Context) (map[string]bool, error) { return nil, errors.New("forge down") }
	})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("closed failure must not fail the refresh: %v", err)
	}
	if d := c.Decide(prnA, "forge", "acme/web", Read); d.Allow || d.Rule != "access:no-grant" {
		t.Fatalf("star: %+v", d)
	}
	f.set(200, grantsBody(1, star+","+exact))
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := c.Decide(prnA, "forge", "acme/web", Read); !d.Allow {
		t.Fatalf("exact: %+v", d)
	}
}

func TestClosedSetAppliesToStarGrants(t *testing.T) {
	star := `{"system":"forge","resource":"acme/*","verbs":["read"],"expiresAt":null,"source":"post:engineering"}`
	f := newFake(t, grantsBody(1, star))
	c := testCache(f, newClock(), func(o *Options) {
		o.Closed = func(context.Context) (map[string]bool, error) { return map[string]bool{"acme/secret": true}, nil }
	})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := c.Decide(prnA, "forge", "Acme/Secret", Read); d.Allow {
		t.Fatalf("closed repo allowed: %+v", d)
	}
	if d := c.Decide(prnA, "forge", "acme/web", Read); !d.Allow {
		t.Fatalf("open repo refused: %+v", d)
	}
}

func TestRedirectAndOversizeRefused(t *testing.T) {
	target := newFake(t, grantsBody(1, proposeWeb))
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL+"/api/access/grants", http.StatusFound)
	}))
	defer redir.Close()
	c := NewCache(Options{BaseURL: redir.URL, Credential: func() (string, error) { return fakeSv, nil }, Principals: []string{prnA}})
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("redirect followed")
	}
	target.mu.Lock()
	hits := target.hits
	target.mu.Unlock()
	if hits != 0 {
		t.Fatalf("redirect target was reached %d times", hits)
	}
	big := newFake(t, `{"pad":"`+strings.Repeat("x", 2<<20)+`"}`)
	c = testCache(big, newClock(), nil)
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("oversize body accepted")
	}
	if d := c.Decide(prnA, "forge", "acme/web", Read); d.Rule != "access:not-loaded" {
		t.Fatalf("got %+v", d)
	}
}

func TestCredentialNeverInErrors(t *testing.T) {
	check := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: want an error", name)
		}
		if strings.Contains(err.Error(), "svc_") {
			t.Fatalf("%s: credential in %q", name, err)
		}
	}
	f := newFake(t, "not json")
	c := testCache(f, newClock(), nil)
	check("bad body", c.Refresh(context.Background()))
	f.set(401, fakeSv)
	check("401", c.Refresh(context.Background()))
	c = testCache(f, newClock(), func(o *Options) {
		o.Credential = func() (string, error) { return "", errors.New("sealed store said " + fakeSv) }
	})
	check("credential error", c.Refresh(context.Background()))
	c = testCache(f, newClock(), func(o *Options) { o.BaseURL = "http://" + fakeSv + "@evil.example.test" })
	check("bad url", c.Refresh(context.Background()))
}

func TestInvalidOptionsAreRefreshErrors(t *testing.T) {
	f := newFake(t, grantsBody(1, proposeWeb))
	for name, mut := range map[string]func(*Options){
		"http url":         func(o *Options) { o.BaseURL = "http://accounts.example.test" },
		"empty url":        func(o *Options) { o.BaseURL = "" },
		"no principals":    func(o *Options) { o.Principals = nil },
		"201 principals":   func(o *Options) { o.Principals = make([]string, 201) },
		"nil credential":   func(o *Options) { o.Credential = nil },
		"empty credential": func(o *Options) { o.Credential = func() (string, error) { return "", nil } },
	} {
		c := testCache(f, newClock(), mut)
		if err := c.Refresh(context.Background()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hits != 0 {
		t.Fatalf("invalid options reached the server %d times", f.hits)
	}
}

func TestIdentity(t *testing.T) {
	f := newFake(t, grantsBody(4, proposeWeb))
	c := testCache(f, newClock(), nil)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := c.Identity(prnA); !d.Allow || d.Rule != "access:identity" || d.PolicyVersion != 4 {
		t.Fatalf("active: %+v", d)
	}
	if d := c.Identity(prnB); d.Allow || d.Rule != "access:suspended" {
		t.Fatalf("suspended: %+v", d)
	}
	if d := c.Identity(prnOff); d.Allow || d.Rule != "access:unknown-principal" {
		t.Fatalf("unconfigured: %+v", d)
	}
}

func TestRunRefreshesUntilCancelled(t *testing.T) {
	f := newFake(t, grantsBody(1, proposeWeb))
	c := testCache(f, newClock(), func(o *Options) { o.Refresh = 10 * time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		h := f.hits
		f.mu.Unlock()
		if h >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run did not refresh repeatedly")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if d := c.Decide(prnA, "forge", "acme/web", Propose); !d.Allow {
		t.Fatalf("got %+v", d)
	}
}

// Account is the principal's account on a system, from the last snapshot; "" whenever the
// principal is not an active, configured one or has none there.
func TestAccountFromSnapshot(t *testing.T) {
	f := newFake(t, strings.Replace(grantsBody(3, proposeWeb), `"accounts":{"forge":"agent-a"}`, `"accounts":{"forge":"coder-kai"}`, 1))
	c := testCache(f, newClock(), nil)
	if got := c.Account(prnA, "forge"); got != "" {
		t.Fatalf("before the first load Account = %q, want none", got)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, principal, system, want string }{
		{"active", prnA, "forge", "coder-kai"},
		{"unknown system", prnA, "github", ""},
		{"suspended", prnB, "forge", ""},
		{"not configured on this node", prnOff, "forge", ""},
		{"no principal", "", "forge", ""},
	} {
		if got := c.Account(tc.principal, tc.system); got != tc.want {
			t.Errorf("%s: Account = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := NewLive().Account(prnA, "forge"); got != "" {
		t.Errorf("an empty Live: Account = %q, want none", got)
	}
}

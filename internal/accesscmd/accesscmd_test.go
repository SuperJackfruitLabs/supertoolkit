package accesscmd

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	prnA     = "prn_aaaaaaaaaaaaaaaaaaaa"
	prnB     = "prn_bbbbbbbbbbbbbbbbbbbb"
	acr      = "acr_0123456789abcdef"
	proxyKey = "proxy-key-not-a-secret"
)

// fakeBroker is an HTTPS proxy that answers stk.invalid itself, as the broker does: it records
// what each request carried and answers with the handler a test sets.
type fakeBroker struct {
	mu       sync.Mutex
	posts    []map[string]any
	auths    []string
	proxyOK  []bool
	paths    []string
	answer   func(method, path string) (int, string)
	certFile string
	url      string
}

func newFakeBroker(t *testing.T) *fakeBroker {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stk.invalid"},
		DNSNames: []string{"stk.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeBroker{certFile: filepath.Join(t.TempDir(), "ca.pem")}
	if err := os.WriteFile(f.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost {
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			f.posts = append(f.posts, m)
		}
		answer := f.answer
		f.mu.Unlock()
		code, body := answer(r.Method, r.URL.Path)
		if strings.HasPrefix(body, "{") {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	})
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serveConn(c, cert, inner)
		}
	}()
	f.url = "http://stk:" + proxyKey + "@" + ln.Addr().String()
	return f
}

func (f *fakeBroker) serveConn(c net.Conn, cert tls.Certificate, h http.Handler) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect || req.Host != "stk.invalid:443" {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	f.mu.Lock()
	f.proxyOK = append(f.proxyOK, req.Header.Get("Proxy-Authorization") != "")
	f.mu.Unlock()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	_ = (&http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}).Serve(&oneConn{c: tc})
}

// oneConn is a listener that yields one connection and then waits until it closes.
type oneConn struct {
	c    net.Conn
	once sync.Once
	done chan struct{}
	mu   sync.Mutex
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.done == nil {
		l.done = make(chan struct{})
	}
	l.mu.Unlock()
	var out net.Conn
	l.once.Do(func() { out = &closeConn{Conn: l.c, done: l.done} })
	if out != nil {
		return out, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }

type closeConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *closeConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func (f *fakeBroker) env(principals ...string) []string {
	env := []string{"HTTPS_PROXY=" + f.url, "SSL_CERT_FILE=" + f.certFile, "HOME=/nonexistent", "OTHER=stk:ref:plain:v1"}
	for i, p := range principals {
		env = append(env, "TOKEN_"+string(rune('A'+i))+"=stk:ref:forge:v1:"+p)
	}
	return env
}

func request(status string) string {
	extra := `"decidedAt":null,"decidedBy":null,"grant":null,"refusal":null`
	switch status {
	case "approved":
		extra = `"decidedAt":"2026-12-16T11:00:00Z","decidedBy":{"principalId":"prn_eeeeeeeeeeeeeeeeeeee","label":"An owner"},` +
			`"grant":{"id":"g-1","expiresAt":"2026-12-17T11:00:00Z"},"refusal":null`
	case "denied":
		extra = `"decidedAt":"2026-12-16T11:00:00Z","decidedBy":{"principalId":"prn_eeeeeeeeeeeeeeeeeeee","label":"An owner"},"grant":null,"refusal":null`
	case "refused":
		extra = `"decidedAt":"2026-12-16T11:00:00Z","decidedBy":{"principalId":"prn_eeeeeeeeeeeeeeeeeeee","label":"An owner"},"grant":null,"refusal":"the decider is not a workspace owner"`
	}
	return `{"id":"` + acr + `","principal":"` + prnA + `","system":"forge","resource":"acme/web","verbs":["comment","propose"],` +
		`"reason":"r","card":"c","durationHours":24,"status":"` + status + `","hostedOn":"superpipeline",` +
		`"decideBy":"2026-12-17T10:00:00Z","createdAt":"2026-12-16T10:00:00Z",` + extra + `}`
}

type result struct {
	code           int
	stdout, stderr string
}

func runCLI(t *testing.T, env []string, args ...string) result {
	t.Helper()
	var out, errw strings.Builder
	code := run(args, env, &out, &errw, 10*time.Millisecond)
	return result{code, out.String(), errw.String()}
}

var askArgs = []string{"request", "--resource", "acme/web", "--verb", "propose", "--verb", "comment",
	"--reason", "the card needs a pull request", "--card", "brd_1/crd_2", "--for", "24h"}

func TestRequestPrintsEachStatus(t *testing.T) {
	for status, want := range map[string]struct {
		code int
		line string
	}{
		"pending":  {3, "pending " + acr + " — a person must decide by 2026-12-17T10:00:00Z; nothing has changed yet\n"},
		"approved": {0, "approved " + acr + " — comment, propose on acme/web until 2026-12-17T11:00:00Z; this broker applies it within a minute, the forge within five\n"},
		"denied":   {4, "denied " + acr + " by An owner\n"},
		"expired":  {4, "expired " + acr + " — nobody decided; ask again only if the card still needs it\n"},
		"refused":  {4, "refused " + acr + " — the decider is not a workspace owner\n"},
	} {
		t.Run(status, func(t *testing.T) {
			f := newFakeBroker(t)
			f.answer = func(string, string) (int, string) { return 200, request(status) }
			r := runCLI(t, f.env(prnA), askArgs...)
			if r.code != want.code || r.stdout != want.line {
				t.Fatalf("got %d %q (stderr %q), want %d %q", r.code, r.stdout, r.stderr, want.code, want.line)
			}
		})
	}
}

func TestRequestSendsWhatWasAskedWithThePlaceholder(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 201, request("pending") }
	runCLI(t, f.env(prnA), askArgs...)
	if len(f.posts) != 1 || len(f.auths) != 1 || f.auths[0] != "Bearer stk:ref:forge:v1:"+prnA || !f.proxyOK[0] {
		t.Fatalf("broker saw %v with %v (proxy auth %v)", f.posts, f.auths, f.proxyOK)
	}
	p := f.posts[0]
	if p["resource"] != "acme/web" || p["system"] != "forge" || p["reason"] != "the card needs a pull request" ||
		p["card"] != "brd_1/crd_2" || p["durationHours"] != float64(24) || p["principal"] != nil {
		t.Fatalf("body = %v", p)
	}
	if v, _ := p["verbs"].([]any); len(v) != 2 || v[0] != "comment" || v[1] != "propose" {
		t.Fatalf("verbs = %v, want sorted", p["verbs"])
	}
}

func TestRequestKeyIsStableAcrossRuns(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 200, request("pending") }
	runCLI(t, f.env(prnA), askArgs...)
	// The same ask with its flags reordered: accounts sees the same body, so the key must match.
	reordered := []string{"request", "--verb", "comment", "--verb", "propose", "--resource", "acme/web",
		"--reason", "the card needs a pull request", "--card", "brd_1/crd_2", "--for", "24h"}
	runCLI(t, f.env(prnA), reordered...)
	runCLI(t, f.env(prnA), "request", "--resource", "acme/web", "--verb", "read", "--reason", "x", "--card", "brd_1/crd_2", "--for", "1h")
	k := func(i int) string { s, _ := f.posts[i]["requestKey"].(string); return s }
	if len(f.posts) != 3 || !strings.HasPrefix(k(0), "cli-") || len(k(0)) != 36 {
		t.Fatalf("keys = %v", f.posts)
	}
	if k(0) != k(1) {
		t.Fatalf("the same ask had two keys: %s, %s", k(0), k(1))
	}
	if k(0) == k(2) {
		t.Fatal("a different ask had the same key")
	}
}

// accounts replays a key only for the same system, resource (any case), verbs, reason, card
// and duration, and answers a conflict when a reused key carries a different body. So a
// changed reason or duration is a new ask with a new key, never a reused one.
func TestRequestKeyChangesWithReasonAndDuration(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 200, request("pending") }
	ask := func(reason, hours string) {
		runCLI(t, f.env(prnA), "request", "--resource", "acme/web", "--verb", "read",
			"--reason", reason, "--card", "brd_1/crd_2", "--for", hours)
	}
	ask("x", "1h")
	ask("y", "1h")
	ask("x", "2h")
	k := func(i int) string { s, _ := f.posts[i]["requestKey"].(string); return s }
	if len(f.posts) != 3 {
		t.Fatalf("posts = %v", f.posts)
	}
	if k(0) == k(1) {
		t.Fatal("a different reason kept the key: accounts would answer a conflict")
	}
	if k(0) == k(2) {
		t.Fatal("a different duration kept the key: accounts would answer a conflict")
	}
}

func TestRequestWaitReturnsOnApproval(t *testing.T) {
	f := newFakeBroker(t)
	var mu sync.Mutex
	reads := 0
	f.answer = func(method, path string) (int, string) {
		if method == http.MethodPost {
			return 201, request("pending")
		}
		mu.Lock()
		defer mu.Unlock()
		reads++
		if reads < 3 {
			return 200, request("pending")
		}
		return 200, request("approved")
	}
	r := runCLI(t, f.env(prnA), append(askArgs, "--wait")...)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "approved "+acr) || reads != 3 {
		t.Fatalf("got %d %q after %d reads", r.code, r.stdout, reads)
	}
	if last := f.paths[len(f.paths)-1]; last != "GET /v1/access/requests/"+acr {
		t.Fatalf("polled %q", last)
	}
}

func TestRequestWaitStopsAtTheTimeout(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 200, request("pending") }
	r := runCLI(t, f.env(prnA), append(askArgs, "--wait", "--timeout", "50ms")...)
	if r.code != 3 || !strings.HasPrefix(r.stdout, "pending "+acr) {
		t.Fatalf("got %d %q %q", r.code, r.stdout, r.stderr)
	}
}

func TestRequestAlreadyGranted(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) {
		return 409, `{"error":"already_granted","grant":{"source":"grant:acr-1","expiresAt":"2026-12-18T00:00:00Z"}}`
	}
	if r := runCLI(t, f.env(prnA), askArgs...); r.code != 0 || r.stdout != "already granted (grant:acr-1, until 2026-12-18T00:00:00Z)\n" {
		t.Fatalf("got %d %q %q", r.code, r.stdout, r.stderr)
	}
	f.answer = func(string, string) (int, string) {
		return 409, `{"error":"already_granted","grant":{"source":"post:engineering","expiresAt":null}}`
	}
	if r := runCLI(t, f.env(prnA), askArgs...); r.code != 0 || r.stdout != "already granted (post:engineering, no expiry)\n" {
		t.Fatalf("got %d %q %q", r.code, r.stdout, r.stderr)
	}
}

func TestRefusalsAndErrors(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) {
		return 403, "supertoolkit denied this request: rule access:requests-off (off). Nothing was sent.\n"
	}
	if r := runCLI(t, f.env(prnA), askArgs...); r.code != 4 || !strings.Contains(r.stderr, "rule access:requests-off") {
		t.Fatalf("broker refusal: %d %q", r.code, r.stderr)
	}
	f.answer = func(string, string) (int, string) { return 422, `{"error":"verb_not_grantable"}` }
	if r := runCLI(t, f.env(prnA), askArgs...); r.code != 4 || !strings.Contains(r.stderr, "verb_not_grantable") {
		t.Fatalf("accounts refusal: %d %q", r.code, r.stderr)
	}
	f.answer = func(string, string) (int, string) { return 502, "supertoolkit: accounts gave no usable answer" }
	if r := runCLI(t, f.env(prnA), askArgs...); r.code != 2 {
		t.Fatalf("bad gateway: %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, f.env(prnA), "status", "acr_1"); r.code != 2 {
		t.Fatalf("bad id: %d", r.code)
	}
	if r := runCLI(t, f.env(prnA), "request", "--resource", "acme/*", "--verb", "read", "--reason", "x", "--card", "c", "--for", "1h"); r.code != 2 {
		t.Fatalf("wildcard: %d", r.code)
	}
	if r := runCLI(t, f.env(prnA), "request", "--resource", "acme/web", "--verb", "read", "--reason", "x", "--card", "c", "--for", "721h"); r.code != 2 {
		t.Fatalf("too long: %d", r.code)
	}
	if strings.Contains(strings.Join(f.paths, ""), "acme/*") {
		t.Fatal("a refused argument reached the broker")
	}
}

func TestNoPlaceholderOrTwoPrincipals(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 200, request("pending") }
	r := runCLI(t, f.env(), askArgs...)
	if r.code != 2 || r.stderr != "stk access: no per-agent placeholder in the environment; load the broker settings first\n" {
		t.Fatalf("no placeholder: %d %q", r.code, r.stderr)
	}
	r = runCLI(t, f.env(prnA, prnB), askArgs...)
	if r.code != 2 || !strings.Contains(r.stderr, prnA) || !strings.Contains(r.stderr, prnB) {
		t.Fatalf("two principals: %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, f.env(prnA, prnA), askArgs...); r.code != 3 {
		t.Fatalf("one principal twice: %d %q", r.code, r.stderr)
	}
	if len(f.posts) != 1 {
		t.Fatalf("broker saw %d requests, want only the last run's", len(f.posts))
	}
}

func TestStatusAndJSON(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 200, request("approved") }
	r := runCLI(t, f.env(prnA), "status", acr)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "approved "+acr) || f.paths[0] != "GET /v1/access/requests/"+acr {
		t.Fatalf("status: %d %q %v", r.code, r.stdout, f.paths)
	}
	r = runCLI(t, f.env(prnA), "status", acr, "--json")
	if r.code != 0 || r.stdout != request("approved")+"\n" {
		t.Fatalf("status --json: %d %q", r.code, r.stdout)
	}
	f.answer = func(string, string) (int, string) { return 404, `{"error":"not_found"}` }
	if r := runCLI(t, f.env(prnA), "status", acr); r.code != 2 || !strings.Contains(r.stderr, "not_found") {
		t.Fatalf("status 404: %d %q", r.code, r.stderr)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"request"}, {"request", "--verb", "write"}, {"status"}, {"status", acr, "extra"},
		{"request", "--resource", "acme/web", "--verb", "read", "--reason", "x", "--card", "c", "--for", "3"}} {
		if r := runCLI(t, nil, args...); r.code != 2 || r.stderr == "" {
			t.Fatalf("%v: %d %q", args, r.code, r.stderr)
		}
	}
}

func TestNoProxyFailsClosed(t *testing.T) {
	r := runCLI(t, []string{"TOKEN=stk:ref:forge:v1:" + prnA}, askArgs...)
	if r.code != 2 || !strings.Contains(r.stderr, "HTTPS_PROXY") {
		t.Fatalf("got %d %q", r.code, r.stderr)
	}
}

func TestRequestKeyIgnoresTheResourcesCaseButTheBodyKeepsIt(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 200, request("pending") }
	runCLI(t, f.env(prnA), askArgs...)
	upper := append([]string(nil), askArgs...)
	upper[2] = "Acme/Web"
	runCLI(t, f.env(prnA), upper...)
	if len(f.posts) != 2 || f.posts[0]["requestKey"] != f.posts[1]["requestKey"] {
		t.Fatalf("keys = %v, %v: one repository in two cases is one ask", f.posts[0]["requestKey"], f.posts[1]["requestKey"])
	}
	if f.posts[1]["resource"] != "Acme/Web" {
		t.Fatalf("resource sent = %v, want the agent's own case", f.posts[1]["resource"])
	}
}

func TestPublishAndAdminAreNeverAskedOfForgeOrGitHub(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) { return 201, request("pending") }
	for _, c := range [][2]string{{"forge", "publish"}, {"forge", "admin"}, {"github", "publish"}, {"github", "admin"}} {
		r := runCLI(t, f.env(prnA), "request", "--system", c[0], "--resource", "acme/web", "--verb", "read", "--verb", c[1],
			"--reason", "x", "--card", "c", "--for", "1h")
		if r.code != 2 || !strings.Contains(r.stderr, "never granted") {
			t.Fatalf("%s %s: %d %q", c[0], c[1], r.code, r.stderr)
		}
	}
	if len(f.posts) != 0 {
		t.Fatalf("the broker was asked %d times", len(f.posts))
	}
	if r := runCLI(t, f.env(prnA), "request", "--system", "registry", "--resource", "acme/web", "--verb", "publish",
		"--reason", "x", "--card", "c", "--for", "1h"); r.code != 3 || len(f.posts) != 1 {
		t.Fatalf("publish on another system: %d %q", r.code, r.stderr)
	}
}

func TestApprovedWithNoExpirySaysNoUntil(t *testing.T) {
	f := newFakeBroker(t)
	noGrant := strings.Replace(request("approved"), `"grant":{"id":"g-1","expiresAt":"2026-12-17T11:00:00Z"}`, `"grant":null`, 1)
	f.answer = func(string, string) (int, string) { return 200, noGrant }
	r := runCLI(t, f.env(prnA), "status", acr)
	want := "approved " + acr + " — comment, propose on acme/web; this broker applies it within a minute, the forge within five\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("got %d %q, want %q", r.code, r.stdout, want)
	}
}

func TestAnUnknownStatusIsAnError(t *testing.T) {
	f := newFakeBroker(t)
	f.answer = func(string, string) (int, string) {
		return 200, strings.Replace(request("pending"), `"status":"pending"`, `"status":"maybe"`, 1)
	}
	if r := runCLI(t, f.env(prnA), "status", acr); r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "not an access request") {
		t.Fatalf("got %d %q %q", r.code, r.stdout, r.stderr)
	}
}

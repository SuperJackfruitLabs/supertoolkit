package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/rules"
)

// Principals of the access fixture. prnOwn has a credential of its own, prnShared has none, prnRead
// holds read only; prnStranger is in no access block.
const (
	prnOwn      = "prn_aaaaaaaaaaaaaaaaaaaa"
	prnShared   = "prn_bbbbbbbbbbbbbbbbbbbb"
	prnRead     = "prn_cccccccccccccccccccc"
	prnStranger = "prn_dddddddddddddddddddd"

	sharedFake = "forge_shared_credential_0001"
	ownFake    = "forge_own_credential_aaaa"
	plainFake  = "plain_credential_0002"
)

// accessGrants is the fake accounts' answer: propose on acme/* for prnOwn and prnShared, read on
// acme/* for prnRead. Only prnOwn has a forge account (coder-kai).
var accessGrants = fmt.Sprintf(`{"policyVersion":7,"generatedAt":"2026-12-14T10:00:00Z","principals":[
{"principal":%q,"status":"active","accounts":{"forge":"coder-kai"},"grants":[{"system":"forge","resource":"acme/*","verbs":["propose"],"expiresAt":null,"source":"post:engineering"}]},
{"principal":%q,"status":"active","accounts":{},"grants":[{"system":"forge","resource":"acme/*","verbs":["propose"],"expiresAt":null,"source":"post:engineering"}]},
{"principal":%q,"status":"active","accounts":{},"grants":[{"system":"forge","resource":"acme/*","verbs":["read"],"expiresAt":null,"source":"post:readers"}]}]}`,
	prnOwn, prnShared, prnRead)

// governedPolicy is a governed forge (preset maintain, plus a DELETE rule and five repository-less
// reads so a request with no verb passes the local rules) beside an ordinary forge on another host.
func governedPolicy(accounts, preset string) string {
	return `workspace: test
access:
  accounts: ` + accounts + `
  principals: [` + prnOwn + `, ` + prnShared + `, ` + prnRead + `]
services:
  forge:
    kind: forge
    provider: forgejo
    host: forge.example.test
    scheme: bearer
    env_var: FORGE_TOKEN
    system: forge
    preset: ` + preset + `
    rules:
      - allow: "DELETE /repos/{owner}/{repo}"
      - allow: "GET /repos/search"
      - allow: "GET /orgs/{org}/repos"
      - allow: "GET /repositories/{id}"
      - allow: "GET /notifications"
      - allow: "GET /{owner}/{repo}/info/refs"
  plain:
    kind: forge
    provider: forgejo
    host: plain.example.test
    scheme: bearer
    env_var: PLAIN_TOKEN
    repositories: [acme/web]
    preset: read
`
}

// upstreamHit is one request the fake forge received.
type upstreamHit struct{ Host, Method, Path, Auth, Query, Body string }

type accessRig struct {
	broker *Broker
	client *http.Client
	ca     *CA    // the broker's CA, which a client trusts
	addr   string // the broker's listen address (host:port)
	mu     sync.Mutex
	hits   []upstreamHit
	// srcCalls are the (service, principal) pairs the secret source was asked for.
	srcCalls []string
	// forge, when set, answers a request first; it returns false to leave it to the default.
	forge func(http.ResponseWriter, *http.Request) bool
	// secretErr, when set, is what the secret source answers every read with.
	secretErr error
	// secrets are the stored credentials by slot: "forge" is the shared one, "forge@<prn>" an
	// agent's own.
	secrets map[string]string
}

// dropShared removes the governed forge's shared credential: an agent with no slot of its own
// then has none, which the source answers with credential.ErrNoCredential.
func (r *accessRig) dropShared() {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.secrets, "forge")
}

func (r *accessRig) upstream() []upstreamHit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]upstreamHit(nil), r.hits...)
}

func (r *accessRig) sources() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.srcCalls...)
}

// newAccessRig builds a broker over governedPolicy with a real access.Cache loaded from a fake
// accounts server. withAccess false leaves Options.Access nil.
func newAccessRig(t *testing.T, preset string, withAccess bool) *accessRig {
	t.Helper()
	return newAccessRigGit(t, preset, withAccess, false)
}

// newAccessRigGit is newAccessRig with `git: true` on the governed forge when git is set.
func newAccessRigGit(t *testing.T, preset string, withAccess, git bool) *accessRig {
	t.Helper()
	keys := ""
	if git {
		keys = "    git: true\n"
	}
	return newAccessRigWith(t, preset, withAccess, keys)
}

// newAccessRigWith is newAccessRig with keys (whole YAML lines) added to the governed forge.
func newAccessRigWith(t *testing.T, preset string, withAccess bool, keys string) *accessRig {
	t.Helper()
	accounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, accessGrants)
	}))
	t.Cleanup(accounts.Close)
	pol := strings.Replace(governedPolicy(accounts.URL, preset), "    system: forge\n", "    system: forge\n"+keys, 1)
	cfg := loadCfg(t, pol)

	rig := &accessRig{}
	providerCA, err := NewCA("access provider CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	prov := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rig.mu.Lock()
			body, _ := io.ReadAll(r.Body)
			rig.hits = append(rig.hits, upstreamHit{r.Host, r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"), r.URL.RawQuery, string(body)})
			forge := rig.forge
			rig.mu.Unlock()
			// The forge handler reads the body again, framed as the broker forwarded it.
			r.Body = io.NopCloser(bytes.NewReader(body))
			if forge != nil && forge(w, r) {
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"ok": "yes"})
		}),
		TLSConfig: &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return providerCA.leafFor(h.ServerName)
		}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	provLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = prov.ServeTLS(provLn, "", "") }()
	t.Cleanup(func() { _ = prov.Close() })

	rig.secrets = map[string]string{"forge": sharedFake, "forge@" + prnOwn: ownFake, "plain": plainFake}
	opts := Options{
		Config: cfg,
		Secrets: func(service, principal string) (string, error) {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			rig.srcCalls = append(rig.srcCalls, service+"|"+principal)
			if rig.secretErr != nil {
				return "", rig.secretErr
			}
			if s, ok := rig.secrets[service+"@"+principal]; ok && principal != "" {
				return s, nil
			}
			if s, ok := rig.secrets[service]; ok {
				return s, nil
			}
			if service == "forge" && principal != "" {
				return "", fmt.Errorf("%s: %w", service, credential.ErrNoCredential)
			}
			return "", fmt.Errorf("no credential for %s", service)
		},
		Upstream: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: providerCA.Pool(), MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, provLn.Addr().String())
			},
		},
	}
	if withAccess {
		a := cfg.Access()
		cache := access.NewCache(access.Options{
			BaseURL: a.Accounts, Principals: a.Principals,
			Credential: func() (string, error) { return "svc_fake:not-a-real-secret", nil },
		})
		if err := cache.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		opts.Access = cache
	}
	opts.CA, err = NewCA("access broker CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close() })
	pu, _ := url.Parse("http://" + ln.Addr().String())
	rig.broker = b
	rig.ca = opts.CA
	rig.addr = ln.Addr().String()
	rig.client = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: opts.CA.Pool(), MinVersion: tls.VersionTLS12},
	}}
	return rig
}

// send makes one request with authorization "Bearer <placeholder>" and returns status and body.
func (r *accessRig) send(t *testing.T, method, host, path, placeholder string) (int, string) {
	t.Helper()
	return r.sendWith(t, method, host, path, placeholder, nil)
}

// sendWith is send with extra request headers.
func (r *accessRig) sendWith(t *testing.T, method, host, path, placeholder string, extra map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, "https://"+host+path, strings.NewReader(gitBody(method, path)))
	req.Header.Set("Authorization", "Bearer "+placeholder)
	for k, v := range extra {
		req.Header[k] = []string{v}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// gitBody is the body a test request carries: git's probe for a receive-pack POST, which the
// broker forwards with no ref to decide, and nothing otherwise.
func gitBody(method, path string) string {
	if method == "POST" && strings.HasSuffix(path, "/git-receive-pack") {
		return "0000"
	}
	return ""
}

// gitRefused asserts a discovery refused in git's protocol: 200 with an ERR line naming rule,
// nothing sent upstream, no credential read and the refusal recorded.
func (r *accessRig) gitRefused(t *testing.T, status int, body, rule string) {
	t.Helper()
	if status != http.StatusOK || !strings.Contains(body, "ERR "+rule+": ") {
		t.Fatalf("got %d %q, want an advertisement refusal by %s", status, body, rule)
	}
	if hits := r.upstream(); len(hits) != 0 {
		t.Fatalf("the forge received %+v for a refused request", hits)
	}
	if calls := r.sources(); len(calls) != 0 {
		t.Fatalf("the secret source was read (%v) for a refused request", calls)
	}
	if rec := r.lastRecord(t); rec.Rule != rule || !strings.HasPrefix(rec.Status, "403 denied: "+rule) {
		t.Fatalf("record = %+v, want a refusal by %s", rec, rule)
	}
}

func (r *accessRig) lastRecord(t *testing.T) Record {
	t.Helper()
	recs := r.broker.Audit()
	if len(recs) == 0 {
		t.Fatal("no audit record")
	}
	return recs[len(recs)-1]
}

// refused asserts a 403 naming rule, that the upstream saw nothing, and that no credential was read.
func (r *accessRig) refused(t *testing.T, status int, body, rule string) {
	t.Helper()
	if status != http.StatusForbidden || !strings.Contains(body, "rule "+rule+" (") || !strings.HasSuffix(strings.TrimSpace(body), "Nothing was sent.") {
		t.Fatalf("got %d %q, want 403 by rule %s", status, body, rule)
	}
	if hits := r.upstream(); len(hits) != 0 {
		t.Fatalf("the forge received %+v for a refused request", hits)
	}
	if calls := r.sources(); len(calls) != 0 {
		t.Fatalf("the secret source was read (%v) for a refused request", calls)
	}
	if rec := r.lastRecord(t); rec.Rule != rule || !strings.HasPrefix(rec.Status, "403") {
		t.Fatalf("record = %+v, want a 403 by %s", rec, rule)
	}
}

func TestGovernedForwardsWithThePrincipalsOwnCredential(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/pulls", PlaceholderFor("forge", prnOwn))
	if st != 200 {
		t.Fatalf("POST pulls = %d %q, want 200", st, body)
	}
	hits := r.upstream()
	if len(hits) != 1 || hits[0].Auth != "Bearer "+ownFake {
		t.Fatalf("the forge saw %+v, want one request with the principal's own credential", hits)
	}
	if calls := r.sources(); len(calls) != 1 || calls[0] != "forge|"+prnOwn {
		t.Fatalf("secret source calls = %v, want one for forge as %s", calls, prnOwn)
	}
	rec := r.lastRecord(t)
	if rec.Principal != prnOwn || rec.PolicyVersion != 7 || rec.AccessRule != "access:post:engineering" {
		t.Fatalf("record = %+v, want principal %s, policy version 7 and the access rule", rec, prnOwn)
	}
	// The local rule that allowed it stays beside the access decision.
	if rec.Rule == "" || strings.HasPrefix(rec.Rule, "access:") {
		t.Fatalf("record rule = %q, want the local rule that allowed the request", rec.Rule)
	}
	for _, v := range []string{rec.Status, rec.AuthzFP, rec.Injected, rec.Rule, rec.Path} {
		if strings.Contains(v, ownFake) {
			t.Fatal("the record carries the credential")
		}
	}
}

func TestGovernedFallsBackToTheSharedCredential(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/pulls", PlaceholderFor("forge", prnShared))
	if st != 200 {
		t.Fatalf("POST pulls = %d %q, want 200", st, body)
	}
	if hits := r.upstream(); len(hits) != 1 || hits[0].Auth != "Bearer "+sharedFake {
		t.Fatalf("the forge saw %+v, want the shared credential", hits)
	}
	if rec := r.lastRecord(t); rec.Principal != prnShared || rec.PolicyVersion != 7 {
		t.Fatalf("record = %+v", rec)
	}
}

func TestGovernedRefusesABarePlaceholder(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", Placeholder("forge"))
	r.refused(t, st, body, "access:no-principal")
}

func TestGovernedRefusesAMalformedOrForeignPlaceholder(t *testing.T) {
	for name, ph := range map[string]string{
		"short suffix":     Placeholder("forge") + ":prn_abc",
		"upper hex":        Placeholder("forge") + ":prn_AAAAAAAAAAAAAAAAAAAA",
		"not a principal":  Placeholder("forge") + ":someone",
		"another service":  PlaceholderFor("plain", prnOwn),
		"trailing garbage": PlaceholderFor("forge", prnOwn) + "x",
	} {
		t.Run(name, func(t *testing.T) {
			r := newAccessRig(t, "maintain", true)
			st, body := r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", ph)
			r.refused(t, st, body, "access:no-principal")
		})
	}
}

func TestGovernedNamesAPlaceholderForAnotherService(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", PlaceholderFor("plain", prnOwn))
	r.refused(t, st, body, "access:no-principal")
	if !strings.Contains(body, "another service") || strings.Contains(body, "names no agent") {
		t.Fatalf("body = %q, want it to say the placeholder is for another service", body)
	}
}

func TestGovernedRefusesAnUnknownPrincipalWithoutTouchingACredential(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", PlaceholderFor("forge", prnStranger))
	r.refused(t, st, body, "access:unknown-principal")
	if rec := r.lastRecord(t); rec.Principal != prnStranger || rec.PolicyVersion != 7 {
		t.Fatalf("record = %+v, want the claimed principal and the policy version", rec)
	}
}

func TestGovernedReadOnlyPrincipalReadsButCannotPropose(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/pulls", PlaceholderFor("forge", prnRead))
	r.refused(t, st, body, "access:no-grant")
	if rec := r.lastRecord(t); rec.Principal != prnRead || rec.PolicyVersion != 7 {
		t.Fatalf("record = %+v", rec)
	}
	st, body = r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web/pulls", PlaceholderFor("forge", prnRead))
	if st != 200 {
		t.Fatalf("GET pulls = %d %q, want 200", st, body)
	}
	if hits := r.upstream(); len(hits) != 1 || hits[0].Auth != "Bearer "+sharedFake {
		t.Fatalf("the forge saw %+v", hits)
	}
}

func TestGovernedGrantsNeverWidenThePreset(t *testing.T) {
	r := newAccessRig(t, "read", true)
	st, body := r.send(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/pulls", PlaceholderFor("forge", prnOwn))
	r.refused(t, st, body, rules.IDDefaultDeny)
	if rec := r.lastRecord(t); rec.Principal != prnOwn || rec.PolicyVersion != 7 {
		t.Fatalf("a local deny's record = %+v, want the principal and policy version too", rec)
	}
}

func TestGovernedMergeIsRefusedByGrantsAfterThePresetAllowsIt(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/pulls/3/merge", PlaceholderFor("forge", prnOwn))
	r.refused(t, st, body, "access:no-grant")
}

func TestGovernedRequestWithNoVerbIsRefused(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "DELETE", "forge.example.test", "/api/v1/repos/acme/web", PlaceholderFor("forge", prnOwn))
	r.refused(t, st, body, "access:no-verb")
}

func TestGovernedIdentityRequest(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "GET", "forge.example.test", "/api/v1/user", PlaceholderFor("forge", prnShared))
	if st != 200 {
		t.Fatalf("GET /user = %d %q, want 200", st, body)
	}
	if rec := r.lastRecord(t); rec.AccessRule != "access:identity" || rec.Principal != prnShared ||
		rec.Rule == "" || strings.HasPrefix(rec.Rule, "access:") {
		t.Fatalf("record = %+v, want access:identity beside the local rule", rec)
	}

	r = newAccessRig(t, "maintain", true)
	st, body = r.send(t, "GET", "forge.example.test", "/api/v1/user", PlaceholderFor("forge", prnStranger))
	r.refused(t, st, body, "access:unknown-principal")
}

// A repository-less request is decided by identity only on the explicit list: anything else could
// read across repositories, so it has no verb even when an operator rule allows it locally.
func TestGovernedRepositoryLessReadsBeyondIdentityAreRefused(t *testing.T) {
	for _, path := range []string{
		"/api/v1/repos/search", "/api/v1/orgs/acme/repos", "/api/v1/repositories/1", "/api/v1/notifications",
	} {
		t.Run(path, func(t *testing.T) {
			r := newAccessRig(t, "maintain", true)
			st, body := r.send(t, "GET", "forge.example.test", path, PlaceholderFor("forge", prnOwn))
			r.refused(t, st, body, "access:no-verb")
			if rec := r.lastRecord(t); rec.AccessRule != "access:no-verb" {
				t.Fatalf("record = %+v, want the access rule kept", rec)
			}
		})
	}
	// Git's smart HTTP discovery names a repository in a shape no verb reads: never identity, even
	// inside the API prefix with a local rule that allows it.
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "GET", "forge.example.test", "/api/v1/acme/web.git/info/refs", PlaceholderFor("forge", prnOwn))
	r.refused(t, st, body, "access:no-verb")
}

// Forgejo and Gitea act as another user on a Sudo header; a governed service refuses it before
// any credential is read, whatever the case of the header name.
func TestGovernedRefusesSudo(t *testing.T) {
	for _, name := range []string{"Sudo", "sudo", "SUDO"} {
		t.Run(name, func(t *testing.T) {
			r := newAccessRig(t, "maintain", true)
			st, body := r.sendWith(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", PlaceholderFor("forge", prnOwn),
				map[string]string{name: "someone-else"})
			r.refused(t, st, body, "access:sudo")
		})
	}
	// The same header on a service that is not governed is the operator's rules' business.
	r := newAccessRig(t, "maintain", true)
	st, body := r.sendWith(t, "GET", "plain.example.test", "/api/v1/repos/acme/web", Placeholder("plain"),
		map[string]string{"Sudo": "someone-else"})
	if st != 200 {
		t.Fatalf("plain with Sudo = %d %q, want 200", st, body)
	}
}

func TestGovernedWithoutAnAccessDeciderFailsClosed(t *testing.T) {
	r := newAccessRig(t, "maintain", false)
	st, body := r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", PlaceholderFor("forge", prnOwn))
	r.refused(t, st, body, "access:not-configured")
}

func TestNonGovernedServiceIgnoresThePrincipal(t *testing.T) {
	for _, ph := range []string{Placeholder("plain"), PlaceholderFor("plain", prnOwn), PlaceholderFor("plain", prnStranger)} {
		t.Run(ph, func(t *testing.T) {
			r := newAccessRig(t, "maintain", true)
			st, body := r.send(t, "GET", "plain.example.test", "/api/v1/repos/acme/web", ph)
			if st != 200 {
				t.Fatalf("GET = %d %q, want 200", st, body)
			}
			if hits := r.upstream(); len(hits) != 1 || hits[0].Auth != "Bearer "+plainFake {
				t.Fatalf("the forge saw %+v, want the service's credential", hits)
			}
			if calls := r.sources(); len(calls) != 1 || calls[0] != "plain|" {
				t.Fatalf("secret source calls = %v, want the shared slot only", calls)
			}
			rec := r.lastRecord(t)
			if rec.Principal != "" || rec.PolicyVersion != 0 || rec.Rule != "preset:read#2" {
				t.Fatalf("record = %+v, want no principal and the preset's rule", rec)
			}
		})
	}
}

func TestParsePlaceholderRoundTrips(t *testing.T) {
	for _, c := range []struct{ service, principal string }{
		{"forge", prnOwn}, {"forge-main", ""}, {"a.b_c", prnRead},
	} {
		for _, scheme := range []string{"Bearer ", "token ", ""} {
			s, p, ok := ParsePlaceholder(scheme + PlaceholderFor(c.service, c.principal))
			if !ok || s != c.service || p != c.principal {
				t.Fatalf("ParsePlaceholder(%q) = %q, %q, %v", scheme+PlaceholderFor(c.service, c.principal), s, p, ok)
			}
		}
	}
	if PlaceholderFor("forge", "") != Placeholder("forge") {
		t.Fatal("PlaceholderFor with no principal must be the plain placeholder")
	}
	if got := PlaceholderFor("forge", prnOwn); got != "stk:ref:forge:v1:"+prnOwn {
		t.Fatalf("PlaceholderFor = %q", got)
	}
	for _, bad := range []string{
		"", "Bearer", "Bearer x", "Bearer stk:ref:", "Bearer stk:ref::v1",
		"Bearer stk:ref:forge:v1:prn_abc", "Bearer stk:ref:forge:v1:prn_aaaaaaaaaaaaaaaaaaaaa",
		"Bearer stk:ref:forge:v1:prn_AAAAAAAAAAAAAAAAAAAA", "Bearer stk:ref:forge:v1:prn_gggggggggggggggggggg",
		"Bearer stk:ref:forge:v1:usr_aaaaaaaaaaaaaaaaaaaa", "Bearer stk:ref:forge:v2", "Bearer stk:ref:forge:v1:",
		"Bearer stk:ref:forge:v1:" + prnOwn + " extra",
	} {
		if _, _, ok := ParsePlaceholder(bad); ok {
			t.Fatalf("ParsePlaceholder(%q) ok, want refused", bad)
		}
	}
}

// The closed-repo set comes from the forge's topic search, every page, keeping only repos whose
// topics contain exactly agents-closed.
func TestForgeClosedReposReadsEveryPageAndExactTopics(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	type repo struct {
		FullName string   `json:"full_name"`
		Topics   []string `json:"topics"`
	}
	var pages []string
	var auths []string
	var served []int
	var mu sync.Mutex
	page1 := []repo{{"Acme/Secret", []string{"agents-closed"}}, {"acme/later", []string{"agents-closed-later"}}}
	for i := 0; i < 48; i++ {
		page1 = append(page1, repo{fmt.Sprintf("acme/r%d", i), []string{"misc"}})
	}
	page2 := []repo{{"other/vault", []string{"x", "agents-closed"}}}
	client := forgeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		pages = append(pages, r.URL.Path+"?"+r.URL.RawQuery)
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		data := []repo{}
		switch r.URL.Query().Get("page") {
		case "1":
			data = page1
		case "2":
			data = page2
		}
		mu.Lock()
		served = append(served, len(data))
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
	}))
	src := func(service, principal string) (string, error) {
		if service != "forge" || principal != "" {
			t.Errorf("source asked for %q/%q, want the shared forge slot", service, principal)
		}
		return sharedFake, nil
	}
	closed, err := ForgeClosedRepos(context.Background(), svc, src, nil, client)
	if err != nil {
		t.Fatal(err)
	}
	if len(closed) != 2 || !closed["acme/secret"] || !closed["other/vault"] || closed["acme/later"] {
		t.Fatalf("closed = %v, want acme/secret and other/vault only", closed)
	}
	if len(pages) != 3 || !strings.HasPrefix(pages[0], "/api/v1/repos/search?") ||
		!strings.Contains(pages[0], "q=agents-closed") || !strings.Contains(pages[0], "topic=true") ||
		!strings.Contains(pages[0], "limit=50") || !strings.Contains(pages[1], "page=2") {
		t.Fatalf("pages = %v", pages)
	}
	if len(served) != 3 || served[2] != 0 || !strings.Contains(pages[2], "page=3") {
		t.Fatalf("pages served %v (%v): the read must end on an empty page", served, pages)
	}
	for _, a := range auths {
		if a != "Bearer "+sharedFake {
			t.Fatalf("authorization = %q, want the shared credential in the service's scheme", a)
		}
	}
}

func TestForgeClosedReposFailsOnARedirectOrABadAnswer(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	src := func(string, string) (string, error) { return sharedFake, nil }
	for name, h := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example.test/", http.StatusFound)
		},
		"500":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"not json": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") },
		"oversize": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"ok":true,"data":[`+strings.Repeat(" ", 3<<20)+`]}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int64
			client := forgeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); h(w, r) }))
			if _, err := ForgeClosedRepos(context.Background(), svc, src, nil, client); err == nil {
				t.Fatal("want an error")
			}
			if hits.Load() != 1 {
				t.Fatalf("the forge was asked %d times, want once (a redirect is not followed)", hits.Load())
			}
		})
	}
	failing := func(string, string) (string, error) { return "", fmt.Errorf("none") }
	if _, err := ForgeClosedRepos(context.Background(), svc, failing, nil, http.DefaultClient); err == nil {
		t.Fatal("want an error when the shared credential is missing")
	}
}

// closedForge answers the repository search by the request's Authorization: closed[auth] are the
// repositories marked agents-closed for that credential, failing[auth] answer 500. It records each
// request's Authorization.
func closedForge(t *testing.T, closed map[string][]string, failing map[string]bool) (*http.Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var auths []string
	client := forgeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Header.Get("Authorization")
		mu.Lock()
		auths = append(auths, a)
		mu.Unlock()
		if failing[a] {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		data := []map[string]any{}
		if r.URL.Query().Get("page") == "1" {
			for _, name := range closed[a] {
				data = append(data, map[string]any{"full_name": name, "topics": []string{"agents-closed"}})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
	}))
	return client, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), auths...)
	}
}

// slotSource is a secret source over stored slots ("" is the shared credential) as the real source
// answers for a governed service: a slot that is not stored, with no shared one stored, is
// credential.ErrNoCredential; broken slots fail to read with an ordinary error.
func slotSource(slots map[string]string, broken map[string]bool, asked *[]string) SecretSource {
	return func(service, principal string) (string, error) {
		*asked = append(*asked, principal)
		if broken[principal] {
			return "", errors.New("the store is locked")
		}
		if s, ok := slots[principal]; ok && service == "forge" {
			return s, nil
		}
		if shared, ok := slots[""]; ok {
			return shared, nil
		}
		return "", fmt.Errorf("%s: %w", service, credential.ErrNoCredential)
	}
}

// With no shared credential, the closed list is read with every served agent's own credential and
// is the union of what each can see; an agent with no credential of its own is skipped.
func TestClosedReposWithPrincipalCredential(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	client, auths := closedForge(t, map[string][]string{
		"Bearer forge_b_own": {"acme/b-secret", "acme/both"},
		"Bearer forge_c_own": {"Acme/C-Secret", "acme/both"},
	}, nil)
	var asked []string
	src := slotSource(map[string]string{prnShared: "forge_b_own", prnRead: "forge_c_own"}, nil, &asked)
	closed, err := ForgeClosedRepos(context.Background(), svc, src, []string{prnRead, prnShared, prnOwn}, client)
	if err != nil {
		t.Fatal(err)
	}
	if len(closed) != 3 || !closed["acme/b-secret"] || !closed["acme/c-secret"] || !closed["acme/both"] {
		t.Fatalf("closed = %v, want the union of both agents' lists", closed)
	}
	if strings.Join(asked, ",") != ","+prnOwn+","+prnShared+","+prnRead {
		t.Fatalf("source asked for %q, want the shared slot, then every agent by id", asked)
	}
	seen := map[string]bool{}
	for _, a := range auths() {
		seen[a] = true
	}
	if len(seen) != 2 || !seen["Bearer forge_b_own"] || !seen["Bearer forge_c_own"] {
		t.Fatalf("authorizations = %v, want each agent's own credential", seen)
	}
}

// One agent's read failing, or one agent's credential failing to read, fails the whole list.
func TestClosedReposOneAgentFailingFailsAll(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	slots := map[string]string{prnShared: "forge_b_own", prnRead: "forge_c_own"}

	client, _ := closedForge(t, map[string][]string{"Bearer forge_b_own": {"acme/b-secret"}}, map[string]bool{"Bearer forge_c_own": true})
	var asked []string
	if closed, err := ForgeClosedRepos(context.Background(), svc, slotSource(slots, nil, &asked), []string{prnShared, prnRead}, client); err == nil {
		t.Fatalf("closed = %v, want an error when one agent's read fails", closed)
	}

	client, auths := closedForge(t, nil, nil)
	asked = nil
	if closed, err := ForgeClosedRepos(context.Background(), svc, slotSource(slots, map[string]bool{prnRead: true}, &asked), []string{prnShared, prnRead}, client); err == nil {
		t.Fatalf("closed = %v, want an error when one agent's credential cannot be read", closed)
	}
	if len(auths()) != 0 {
		t.Fatalf("the forge was asked %d times though a credential could not be read", len(auths()))
	}
}

// With no shared credential and no agent's own, the list is an error, which the access cache
// reads as every repository closed; the forge is never asked.
func TestClosedReposNoCredentialAllClosed(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	client, auths := closedForge(t, nil, nil)
	for _, principals := range [][]string{nil, {prnOwn, prnShared}} {
		var asked []string
		if closed, err := ForgeClosedRepos(context.Background(), svc, slotSource(nil, nil, &asked), principals, client); err == nil {
			t.Fatalf("principals %v: closed = %v, want an error", principals, closed)
		}
		if len(asked) != len(principals)+1 {
			t.Fatalf("principals %v: source asked %q", principals, asked)
		}
	}
	if len(auths()) != 0 {
		t.Fatalf("the forge was asked %d times with no credential", len(auths()))
	}
}

// A stored shared credential reads the list alone: no agent's own is read.
func TestSharedStillPreferred(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	client, auths := closedForge(t, nil, nil)
	var asked []string
	src := slotSource(map[string]string{"": sharedFake, prnOwn: ownFake}, nil, &asked)
	if _, err := ForgeClosedRepos(context.Background(), svc, src, []string{prnOwn}, client); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "" {
		t.Fatalf("source asked for %q, want the shared slot only", asked)
	}
	if a := auths(); len(a) == 0 || a[0] != "Bearer "+sharedFake {
		t.Fatalf("authorization = %q, want the shared credential", a)
	}
}

// A stored shared credential that cannot be read is an error: the list is never read with an
// agent's own credential instead, and the forge is never asked.
func TestClosedReposSharedUnreadableNoFallback(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	client, auths := closedForge(t, nil, nil)
	var asked []string
	src := slotSource(map[string]string{prnOwn: ownFake}, map[string]bool{"": true}, &asked)
	if closed, err := ForgeClosedRepos(context.Background(), svc, src, []string{prnOwn}, client); err == nil {
		t.Fatalf("closed = %v, want an error", closed)
	}
	if len(asked) != 1 || asked[0] != "" {
		t.Fatalf("source asked for %q, want the shared slot only", asked)
	}
	if len(auths()) != 0 {
		t.Fatalf("the forge was asked %d times", len(auths()))
	}
}

// forgeTLS serves h as forge.example.test with a certificate from a test CA, and returns a client
// that trusts that CA and dials the server for every host.
func forgeTLS(t *testing.T, h http.Handler) *http.Client {
	t.Helper()
	ca, err := NewCA("closed repos forge CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return ca.leafFor(hello.ServerName)
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}}
}

// A forge whose MAX_RESPONSE_ITEMS is below the requested limit answers 30 per page: a short page
// is not the last one, and a closed repository on page 2 still counts.
func TestForgeClosedReposPagesUntilAnEmptyPage(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	src := func(string, string) (string, error) { return sharedFake, nil }
	// X-Total-Count never ends the read: a forge claiming 0, or fewer than it serves, must not
	// hide page 2.
	for _, total := range []string{"", "0", "10", "60"} {
		t.Run("x-total-count="+total, func(t *testing.T) {
			var asked []string
			var mu sync.Mutex
			client := forgeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				page := r.URL.Query().Get("page")
				mu.Lock()
				asked = append(asked, page)
				mu.Unlock()
				data := []map[string]any{}
				if page == "1" || page == "2" {
					for i := 0; i < 30; i++ {
						data = append(data, map[string]any{"full_name": fmt.Sprintf("acme/p%s-%d", page, i), "topics": []string{}})
					}
				}
				if page == "2" {
					data[17] = map[string]any{"full_name": "acme/Deep", "topics": []string{"agents-closed"}}
				}
				if total != "" {
					w.Header().Set("X-Total-Count", total)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
			}))
			closed, err := ForgeClosedRepos(context.Background(), svc, src, nil, client)
			if err != nil {
				t.Fatal(err)
			}
			if len(closed) != 1 || !closed["acme/deep"] {
				t.Fatalf("closed = %v, want acme/deep from page 2", closed)
			}
			if len(asked) != 3 || asked[2] != "3" {
				t.Fatalf("pages asked = %v, want 1, 2 and the empty page 3", asked)
			}
		})
	}
}

// A forge that never runs out of pages is an error, which the cache treats as every repository
// closed: never a partial list taken as complete.
func TestForgeClosedReposPageCapIsAnError(t *testing.T) {
	cfg := loadCfg(t, governedPolicy("https://accounts.example.test", "read"))
	svc, _ := cfg.Service("forge")
	src := func(string, string) (string, error) { return sharedFake, nil }
	var hits atomic.Int64
	client := forgeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": []map[string]any{
			{"full_name": "acme/r" + r.URL.Query().Get("page"), "topics": []string{}}}})
	}))
	if closed, err := ForgeClosedRepos(context.Background(), svc, src, nil, client); err == nil {
		t.Fatalf("want an error past the page cap, got %d repositories", len(closed))
	}
	if hits.Load() != 100 {
		t.Fatalf("pages asked = %d, want the cap of 100", hits.Load())
	}
}

// With git: true, git's smart HTTP outside the API prefix is decided by the agent's grants: a
// fetch needs read and a push needs propose, from its first request on.
func TestGitPathsDecidedByGrants(t *testing.T) {
	const (
		advUp   = "/acme/web.git/info/refs?service=git-upload-pack"
		advRecv = "/acme/web.git/info/refs?service=git-receive-pack"
		upload  = "/acme/web.git/git-upload-pack"
		receive = "/acme/web.git/git-receive-pack"
	)
	type call struct{ method, path string }
	fetches := []call{{"GET", advUp}, {"POST", upload}}
	pushes := []call{{"GET", advRecv}, {"POST", receive}}

	for _, c := range fetches {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnRead))
		if st != 200 {
			t.Fatalf("read %s %s = %d %q, want 200", c.method, c.path, st, body)
		}
		hits := r.upstream()
		want, query, _ := strings.Cut(c.path, "?")
		if len(hits) != 1 || hits[0].Method != c.method || hits[0].Path != want || hits[0].Query != query {
			t.Fatalf("upstream = %+v, want %s %s", hits, c.method, c.path)
		}
		if rec := r.lastRecord(t); rec.Principal != prnRead || rec.Rule != rules.IDGit || rec.PolicyVersion != 7 {
			t.Fatalf("record = %+v, want the git rule, the principal and the policy version", rec)
		}
	}
	for _, c := range pushes {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnRead))
		// A refused discovery answers in git's protocol; a refused POST with 403.
		if c.method == "GET" {
			r.gitRefused(t, st, body, "access:no-grant")
		} else {
			r.refused(t, st, body, "access:no-grant")
		}
	}
	for _, c := range append(fetches, pushes...) {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnOwn))
		if st != 200 || len(r.upstream()) != 1 {
			t.Fatalf("propose %s %s = %d %q (upstream %+v), want 200 forwarded", c.method, c.path, st, body, r.upstream())
		}
	}
}

// Without git: true a governed service keeps refusing git: outside the API prefix by the local
// rules, inside it by grants (TestGovernedRepositoryLessReadsBeyondIdentityAreRefused).
func TestGitPathsRefusedWithoutGitKey(t *testing.T) {
	for _, c := range []struct{ method, path string }{
		{"GET", "/acme/web.git/info/refs?service=git-upload-pack"},
		{"POST", "/acme/web.git/git-receive-pack"},
	} {
		r := newAccessRig(t, "maintain", true)
		st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnOwn))
		r.refused(t, st, body, rules.IDOutsidePrefix)
	}
}

// git: true exempts only git's smart HTTP outside the API prefix from the local rules. Every other
// path is decided as before: the rest of the site is outside the prefix, and a git-shaped path
// inside the prefix is an API request.
func TestGitPathsSkipLocalRules(t *testing.T) {
	for _, c := range []struct{ method, path string }{
		{"GET", "/acme/web.git/info/refs?service=git-upload-pack"},
		{"POST", "/acme/web/git-upload-pack"},
		{"GET", "/acme/web/info/refs?service=git-receive-pack"},
		{"POST", "/acme/web.git/git-receive-pack"},
	} {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnOwn))
		if st != 200 {
			t.Fatalf("%s %s = %d %q, want 200", c.method, c.path, st, body)
		}
	}
	for _, c := range []struct{ method, path, rule string }{
		{"GET", "/acme/web.git/info/refs", rules.IDOutsidePrefix},
		{"GET", "/acme/web.git/HEAD", rules.IDOutsidePrefix},
		{"GET", "/acme/web.git/objects/info/packs", rules.IDOutsidePrefix},
		{"GET", "/acme/web.git/info/refs?service=git-upload-pack&service=git-receive-pack", rules.IDOutsidePrefix},
		{"PUT", "/acme/web.git/git-receive-pack", rules.IDOutsidePrefix},
		{"GET", "/explore/repos", rules.IDOutsidePrefix},
		{"POST", "/acme/web/settings", rules.IDOutsidePrefix},
		// Inside the API prefix a git-shaped request is an API request: a local rule allows this
		// discovery, and no grant can decide it.
		{"GET", "/api/v1/acme/web.git/info/refs?service=git-upload-pack", "access:no-verb"},
		{"POST", "/api/v1/acme/web.git/git-upload-pack", rules.IDDefaultDeny},
	} {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			r := newAccessRigGit(t, "pull-requests", true, true)
			st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnOwn))
			r.refused(t, st, body, c.rule)
		})
	}
	// A method override is never decided by the request line, git or not.
	r := newAccessRigGit(t, "pull-requests", true, true)
	st, body := r.sendWith(t, "GET", "forge.example.test", "/acme/web.git/info/refs?service=git-upload-pack",
		PlaceholderFor("forge", prnOwn), map[string]string{"X-HTTP-Method-Override": "DELETE"})
	r.gitRefused(t, st, body, rules.IDMethodOverride)
}

// A forge service with no rule set is refused before git is considered: git: true never turns a
// missing rule set into no restriction.
func TestGitOnAForgeWithoutARuleSetIsRefused(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	svc, _ := r.broker.Config().Service("forge")
	policy.DropRulesForTest(svc)
	st, body := r.send(t, "GET", "forge.example.test", "/acme/web.git/info/refs?service=git-upload-pack", PlaceholderFor("forge", prnOwn))
	r.gitRefused(t, st, body, rules.IDNoRuleSet)
}

// Grants never widen the local rules: under a preset that cannot write, a git push (its discovery
// and its POST) is refused before the grants are asked, even for an agent that may propose. A
// fetch is unaffected.
func TestGitPushRefusedByReadPreset(t *testing.T) {
	for _, preset := range []string{"read", "issues", "none"} {
		for _, c := range []struct{ method, path string }{
			{"GET", "/acme/web.git/info/refs?service=git-receive-pack"},
			{"POST", "/acme/web.git/git-receive-pack"},
		} {
			r := newAccessRigGit(t, preset, true, true)
			st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnOwn))
			if c.method == "GET" {
				r.gitRefused(t, st, body, rules.IDGitPushPreset)
			} else {
				r.refused(t, st, body, rules.IDGitPushPreset)
			}
		}
		for _, c := range []struct{ method, path string }{
			{"GET", "/acme/web.git/info/refs?service=git-upload-pack"},
			{"POST", "/acme/web.git/git-upload-pack"},
		} {
			r := newAccessRigGit(t, preset, true, true)
			st, body := r.send(t, c.method, "forge.example.test", c.path, PlaceholderFor("forge", prnOwn))
			if st != 200 || len(r.upstream()) != 1 {
				t.Fatalf("%s: fetch %s %s = %d %q, want 200 forwarded", preset, c.method, c.path, st, body)
			}
		}
	}
}

// do sends one request with authorization set to auth (none when auth is "") and returns the
// status, the response headers and the body.
func (r *accessRig) do(t *testing.T, method, host, path, auth string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, "https://"+host+path, strings.NewReader(gitBody(method, path)))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(body)
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// gitCalls are git's four smart-HTTP requests.
var gitCalls = []struct{ method, path string }{
	{"GET", "/acme/web.git/info/refs?service=git-upload-pack"},
	{"POST", "/acme/web.git/git-upload-pack"},
	{"GET", "/acme/web.git/info/refs?service=git-receive-pack"},
	{"POST", "/acme/web.git/git-receive-pack"},
}

// gitForwardedAs asserts one forwarded request carrying want, and that the record does not hold
// the credential.
func (r *accessRig) gitForwardedAs(t *testing.T, st int, body, want, secret string) {
	t.Helper()
	if st != 200 {
		t.Fatalf("got %d %q, want 200", st, body)
	}
	if hits := r.upstream(); len(hits) != 1 || hits[0].Auth != want {
		t.Fatalf("the forge saw %+v, want one request with %q", hits, want)
	}
	rec := r.lastRecord(t)
	for _, v := range []string{rec.Status, rec.AuthzFP, rec.Injected, rec.Rule, rec.Path} {
		if strings.Contains(v, secret) {
			t.Fatal("the record carries the credential")
		}
	}
	if rec.Injected == "" {
		t.Fatalf("record = %+v, want where the credential was injected", rec)
	}
}

// Git authenticates with Basic: the agent's own credential goes as the password, and its forge
// account as the user, whatever scheme the API uses.
func TestGitInjectsBasicWithLogin(t *testing.T) {
	for _, c := range gitCalls {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, _, body := r.do(t, c.method, "forge.example.test", c.path, "Bearer "+PlaceholderFor("forge", prnOwn))
		r.gitForwardedAs(t, st, body, basicAuth("coder-kai", ownFake), ownFake)
		if calls := r.sources(); len(calls) != 1 || calls[0] != "forge|"+prnOwn {
			t.Fatalf("secret source calls = %v, want one for forge as %s", calls, prnOwn)
		}
	}
}

// git sends what a credential helper gives it as Basic: the placeholder as the password.
func TestGitAcceptsPlaceholderAsBasicPassword(t *testing.T) {
	for _, c := range gitCalls {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, _, body := r.do(t, c.method, "forge.example.test", c.path, basicAuth("x", PlaceholderFor("forge", prnOwn)))
		r.gitForwardedAs(t, st, body, basicAuth("coder-kai", ownFake), ownFake)
	}
}

// With no forge account the user is "stk"; the forge authenticates by the token.
func TestGitBasicUserWithoutAccount(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	st, _, body := r.do(t, "GET", "forge.example.test", "/acme/web.git/info/refs?service=git-upload-pack",
		"Bearer "+PlaceholderFor("forge", prnShared))
	r.gitForwardedAs(t, st, body, basicAuth("stk", sharedFake), sharedFake)
}

// git sends no credential until challenged: a git request with none gets 401 and a Basic
// challenge, nothing forwarded and no credential read. Any other request with none is refused.
func TestGitNoAuthorizationGetsChallenge(t *testing.T) {
	for _, c := range gitCalls {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, hdr, body := r.do(t, c.method, "forge.example.test", c.path, "")
		if st != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") != `Basic realm="supertoolkit"` {
			t.Fatalf("%s %s = %d %v %q, want 401 with a Basic challenge", c.method, c.path, st, hdr, body)
		}
		if len(r.upstream()) != 0 || len(r.sources()) != 0 {
			t.Fatalf("upstream %+v sources %v, want nothing sent and no credential read", r.upstream(), r.sources())
		}
		if rec := r.lastRecord(t); rec.Rule != RuleAccessNoPrincipal || !strings.HasPrefix(rec.Status, "401") || rec.PolicyVersion != 7 {
			t.Fatalf("record = %+v, want a 401 by %s", rec, RuleAccessNoPrincipal)
		}
		if r.broker.Stats().Denied != 1 {
			t.Fatalf("stats %+v, want one denial", r.broker.Stats())
		}
	}
	r := newAccessRigGit(t, "pull-requests", true, true)
	st, hdr, body := r.do(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", "")
	if hdr.Get("WWW-Authenticate") != "" {
		t.Fatalf("an API request was challenged: %v", hdr)
	}
	r.refused(t, st, body, RuleAccessNoPrincipal)
}

// API requests on a git service keep the scheme the service is configured with.
func TestAPIInjectionUnchanged(t *testing.T) {
	for scheme, want := range map[string]string{"bearer": "Bearer " + ownFake, "token": "token " + ownFake} {
		r := newAccessRigGit(t, "pull-requests", true, true)
		if scheme != "bearer" {
			cfg := loadCfg(t, strings.Replace(strings.Replace(governedPolicy(r.broker.Config().Access().Accounts, "pull-requests"),
				"    system: forge\n", "    system: forge\n    git: true\n", 1), "scheme: bearer\n    env_var: FORGE_TOKEN", "scheme: token\n    env_var: FORGE_TOKEN", 1))
			if err := r.broker.Reload(cfg); err != nil {
				t.Fatal(err)
			}
		}
		st, _, body := r.do(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/pulls", "Bearer "+PlaceholderFor("forge", prnOwn))
		r.gitForwardedAs(t, st, body, want, ownFake)
	}
}

// A forge account that cannot stand as a Basic user is replaced by "stk", never sent mangled.
func TestGitUser(t *testing.T) {
	for in, want := range map[string]string{"coder-kai": "coder-kai", "": "stk", "a:b": "stk", "a b": "stk", "a\nb": "stk", "a\x7fb": "stk"} {
		if got := gitUser(in); got != want {
			t.Errorf("gitUser(%q) = %q, want %q", in, got, want)
		}
	}
}

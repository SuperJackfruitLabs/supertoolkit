package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/catalog"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

// builtinRig is a broker for one built-in service whose upstream is a local stand-in for every
// host. Requests are handed to forward directly, as an intercepted tunnel would hand them.
type builtinRig struct {
	b            *Broker
	svc          *policy.Service
	providerHits atomic.Int64
	secretCalls  atomic.Int64
}

func newBuiltinRig(t *testing.T, service, capabilities string) *builtinRig {
	t.Helper()
	r := &builtinRig{}
	prov := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.providerHits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(prov.Close)
	body := "workspace: test\nservices:\n  " + service + ":\n    scopes: []\n" + capabilities
	path := filepath.Join(t.TempDir(), "supertoolkit.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := NewCA("test broker CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// The stand-in answers for every host: the upstream dials it whatever the name, and checks
	// its certificate under the one name the test server's certificate carries.
	addr := prov.Listener.Addr().String()
	pool := x509.NewCertPool()
	pool.AddCert(prov.Certificate())
	up := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	t.Cleanup(up.CloseIdleConnections)
	r.b, err = New(Options{
		Config: cfg, CA: ca, Upstream: up,
		Secrets: func(string, string) (string, error) { r.secretCalls.Add(1); return theSecret, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r.svc, _ = cfg.Service(service)
	return r
}

// send forwards one request and returns the status and the body.
func (r *builtinRig) send(method, host, target string, header map[string]string) (int, string) {
	req := httptest.NewRequestWithContext(context.Background(), method, "https://"+host+target, nil)
	req.Header.Set("Authorization", "Bearer "+Placeholder(r.svc.Name))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.b.forward(w, req, host, "http/1.1", r.svc.Name)
	return w.Code, w.Body.String()
}

var templateParam = regexp.MustCompile(`\{[^}]+\}`)

// concrete fills a capability's path template with a plain value.
func concrete(template string) string { return templateParam.ReplaceAllString(template, "v1") }

func capabilityHost(e *catalog.Entry, c catalog.Capability) string {
	if c.Host != "" {
		return c.Host
	}
	return e.Host
}

// proxiedBuiltins are the built-in services an agent can reach through the proxy.
func proxiedBuiltins(t *testing.T) []*catalog.Entry {
	t.Helper()
	var out []*catalog.Entry
	for _, name := range catalog.Names() {
		e, _ := catalog.Lookup(name)
		if e.NativeOnly {
			continue
		}
		out = append(out, e)
	}
	if len(out) < 8 {
		t.Fatalf("only %d proxied built-ins found; the catalogue lookup is broken", len(out))
	}
	return out
}

// Every capability of every built-in service, under every policy word and under none, gets on the
// proxy the decision its policy states: only `agent` reaches the provider, and a request that is
// refused never causes the credential to be read.
func TestBuiltinCapabilityPolicyHoldsOnTheProxy(t *testing.T) {
	reads, writes := 0, 0
	for _, e := range proxiedBuiltins(t) {
		for _, c := range e.Capabilities {
			if c.Kind == catalog.Read {
				reads++
			} else {
				writes++
			}
			defaultAllowed := c.Kind == catalog.Read
			cases := []struct {
				rule    string
				allowed bool
				ruleID  string
			}{
				{"", defaultAllowed, map[bool]string{true: RuleCapabilityAgent, false: RuleCapabilityApproval}[defaultAllowed] + c.Name},
				{"approval", false, RuleCapabilityApproval + c.Name},
				{"deny", false, RuleCapabilityDeny + c.Name},
				{"agent", true, RuleCapabilityAgent + c.Name},
			}
			for _, tc := range cases {
				label := tc.rule
				if label == "" {
					label = "no rule"
				}
				kind := "write"
				if c.Kind == catalog.Read {
					kind = "read"
				}
				t.Run(fmt.Sprintf("%s/%s %s/%s", e.Name, kind, c.Name, label), func(t *testing.T) {
					caps := ""
					if tc.rule != "" {
						caps = "    capabilities:\n      " + c.Name + ": " + tc.rule + "\n"
					}
					r := newBuiltinRig(t, e.Name, caps)
					code, body := r.send(c.Method, capabilityHost(e, c), concrete(c.Path), nil)
					recs := r.b.Audit()
					if len(recs) != 1 || recs[0].Rule != tc.ruleID {
						t.Fatalf("audit = %+v, want one record decided by %s", recs, tc.ruleID)
					}
					if tc.allowed {
						// Where the credential lands depends on the service's scheme, which the
						// injection tests cover; here the evidence is that it was read once.
						if code != 200 {
							t.Fatalf("%s %s: %d %q, want it forwarded", c.Method, c.Path, code, body)
						}
						if r.secretCalls.Load() != 1 || r.providerHits.Load() != 1 || r.b.Stats().Denied != 0 {
							t.Errorf("secrets %d provider %d stats %+v, want one of each and no denial",
								r.secretCalls.Load(), r.providerHits.Load(), r.b.Stats())
						}
						return
					}
					if code != http.StatusForbidden || !strings.Contains(body, "rule "+tc.ruleID+" (") || !strings.Contains(body, "Nothing was sent.") {
						t.Fatalf("%s %s: %d %q, want 403 naming %s", c.Method, c.Path, code, body, tc.ruleID)
					}
					if strings.Contains(body, theSecret) || r.secretCalls.Load() != 0 || r.providerHits.Load() != 0 {
						t.Errorf("secrets %d provider %d: a refused request must read no credential and reach nothing",
							r.secretCalls.Load(), r.providerHits.Load())
					}
					if st := r.b.Stats(); st.Denied != 1 || st.Swap != 0 {
						t.Errorf("Stats() = %+v, want Denied 1 and no swap", st)
					}
					if recs[0].Status != "403 denied: "+tc.ruleID || recs[0].Injected != "" {
						t.Errorf("record = %+v", recs[0])
					}
				})
			}
		}
	}
	if reads == 0 || writes == 0 {
		t.Fatalf("exercised %d reads and %d writes; both kinds must be covered", reads, writes)
	}
}

// A request the catalogue does not name is an unknown effect, treated as a write whatever its
// method: it needs approval, so the proxy refuses it and reads no credential.
func TestBuiltinUnclassifiedRequestNeedsApproval(t *testing.T) {
	for _, e := range proxiedBuiltins(t) {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
			t.Run(e.Name+"/"+method, func(t *testing.T) {
				r := newBuiltinRig(t, e.Name, "")
				code, body := r.send(method, e.Host, "/stk-test/not-in-the-catalogue", nil)
				if code != http.StatusForbidden || (method != "HEAD" && !strings.Contains(body, RuleUnclassified)) {
					t.Fatalf("%s: %d %q, want 403 %s", method, code, body, RuleUnclassified)
				}
				if r.secretCalls.Load() != 0 || r.providerHits.Load() != 0 {
					t.Errorf("secrets %d provider %d, want none", r.secretCalls.Load(), r.providerHits.Load())
				}
				if recs := r.b.Audit(); len(recs) != 1 || recs[0].Rule != RuleUnclassified {
					t.Errorf("audit = %+v", recs)
				}
			})
		}
	}
}

// The shapes that could pass a write off as a capability the agent may call.
func TestBuiltinCapabilityMatchingIsStrict(t *testing.T) {
	cases := []struct {
		name, service, method, host, target string
		header                              map[string]string
		ruleID                              string
	}{
		{"method override on a read", "github", "GET", "api.github.com", "/user",
			map[string]string{"X-HTTP-Method-Override": "DELETE"}, "builtin:method-override"},
		{"encoded slash", "github", "GET", "api.github.com", "/user%2Frepos", nil, RuleUnclassified},
		{"dot segment", "x", "GET", "api.x.com", "/2/tweets/..", nil, RuleUnclassified},
		{"doubled slash", "github", "GET", "api.github.com", "//user", nil, RuleUnclassified},
		{"read path, write method", "github", "DELETE", "api.github.com", "/user", nil, RuleUnclassified},
		{"another action on the read's path", "aws-sts", "GET", "sts.amazonaws.com", "/?Action=AssumeRole&Version=2011-06-15", nil, RuleUnclassified},
		{"a second action beside the read's", "aws-sts", "GET", "sts.amazonaws.com",
			"/?Action=GetCallerIdentity&Version=2011-06-15&Action=AssumeRole", nil, RuleUnclassified},
		{"a capability's path on another of the service's hosts", "google", "GET", "sheets.googleapis.com", "/drive/v3/files", nil, RuleUnclassified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newBuiltinRig(t, tc.service, "")
			code, body := r.send(tc.method, tc.host, tc.target, tc.header)
			if code != http.StatusForbidden || !strings.Contains(body, "rule "+tc.ruleID+" (") {
				t.Fatalf("%d %q, want 403 by %s", code, body, tc.ruleID)
			}
			if r.secretCalls.Load() != 0 || r.providerHits.Load() != 0 {
				t.Errorf("secrets %d provider %d, want none", r.secretCalls.Load(), r.providerHits.Load())
			}
		})
	}
}

// A forge service is decided by its rules. One that reaches the proxy without a rule set is
// refused: no rules is never read as no restriction.
func TestForgeServiceWithoutARuleSetIsRefused(t *testing.T) {
	f := newFixture(t, forgeAt(""))
	svc, _ := f.broker.Config().Service("forge-main")
	policy.DropRulesForTest(svc)
	req := httptest.NewRequestWithContext(context.Background(), "GET", "https://api.github.com/repos/acme/widgets/issues", nil)
	w := httptest.NewRecorder()
	f.broker.forward(w, req, "api.github.com", "http/1.1", "forge-main")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "rule builtin:no-rule-set (") {
		t.Fatalf("%d %q, want 403 by builtin:no-rule-set", w.Code, w.Body.String())
	}
	if f.providerHits.Load() != 0 || f.secretCalls.Load() != 0 || f.broker.Stats().Denied != 1 {
		t.Errorf("provider %d secrets %d stats %+v, want nothing sent and one denial",
			f.providerHits.Load(), f.secretCalls.Load(), f.broker.Stats())
	}
}

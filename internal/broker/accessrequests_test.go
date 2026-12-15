package broker

import (
	"context"
	"crypto/tls"
	"encoding/json"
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
)

const (
	acrOwn     = "acr_0123456789abcdef"
	requestCrd = "svc_fake:request-credential"
)

func ownRequest(status string) string {
	extra := `"decidedAt":null,"decidedBy":null,"grant":null`
	if status == "approved" {
		extra = `"decidedAt":"2026-12-16T11:00:00Z","decidedBy":{"principalId":"prn_eeeeeeeeeeeeeeeeeeee","label":"An owner"},` +
			`"grant":{"id":"acr-0123456789abcdef","expiresAt":"2026-12-17T11:00:00Z"}`
	}
	return `{"id":"` + acrOwn + `","principal":"` + prnOwn + `","system":"forge","resource":"acme/web","verbs":["propose"],` +
		`"reason":"the card needs it","card":"brd_1/crd_2","durationHours":24,"status":"` + status + `","hostedOn":"superpipeline",` +
		`"decideBy":"2026-12-17T10:00:00Z","createdAt":"2026-12-16T10:00:00Z",` + extra + `,"refusal":null}`
}

// requestsAccounts is accounts with the grants route and the two access-request routes. The one
// request it holds, acrOwn, is prnOwn's; any other principal reading it gets 404.
type requestsAccounts struct {
	mu        sync.Mutex
	grants    atomic.Int64
	created   []map[string]any
	auth      []string
	reads     int
	ownStatus string
}

func (a *requestsAccounts) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/api/access/grants" {
		a.grants.Add(1)
		_, _ = io.WriteString(w, accessGrants)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.auth = append(a.auth, r.Header.Get("Authorization"))
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/access/requests":
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		a.created = append(a.created, m)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, strings.Replace(ownRequest("pending"), prnOwn, m["principal"].(string), 1))
	case r.Method == http.MethodGet && r.URL.Path == "/api/access/requests/"+acrOwn:
		a.reads++
		if r.URL.Query().Get("principal") != prnOwn {
			w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
			return
		}
		_, _ = io.WriteString(w, ownRequest(a.ownStatus))
	default:
		w.WriteHeader(http.StatusTeapot)
	}
}

func (a *requestsAccounts) calls() ([]map[string]any, []string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]map[string]any(nil), a.created...), append([]string(nil), a.auth...), a.reads
}

type requestsRig struct {
	clockMu  sync.Mutex
	now      time.Time
	broker   *Broker
	client   *http.Client
	accounts *requestsAccounts
	dials    atomic.Int64
}

// newRequestsRig builds a broker over governedPolicy whose access: block sets requests as given,
// with a live grants cache and requester over a fake accounts. block false drops the access:
// block and the governed service, leaving the plain forge only.
func newRequestsRig(t *testing.T, requests, block bool) *requestsRig {
	t.Helper()
	rig := &requestsRig{accounts: &requestsAccounts{ownStatus: "pending"}, now: time.Unix(1_000_000, 0)}
	srv := httptest.NewServer(http.HandlerFunc(rig.accounts.handler))
	t.Cleanup(srv.Close)
	policyText := governedPolicy(srv.URL, "maintain")
	if requests {
		policyText = strings.Replace(policyText, "  principals:", "  requests: true\n  principals:", 1)
	}
	if !block {
		policyText = "workspace: test\nservices:\n" + policyText[strings.Index(policyText, "  plain:"):]
	}
	cfg := loadCfg(t, policyText)
	ca, err := NewCA("requests broker CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	count := func(ctx context.Context, network, addr string) (net.Conn, error) {
		rig.dials.Add(1)
		return nil, &net.OpError{Op: "dial", Net: network, Err: io.EOF}
	}
	opts := Options{Config: cfg, CA: ca, Dial: count,
		Secrets:  func(string, string) (string, error) { return sharedFake, nil },
		Upstream: &http.Transport{DialContext: count},
	}
	if block {
		live := access.NewLive()
		a := cfg.Access()
		if err := live.Replace(context.Background(), access.Options{BaseURL: a.Accounts, Principals: a.Principals,
			Refresh: time.Hour, Now: rig.clock, Credential: func() (string, error) { return requestCrd, nil }}, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(live.Stop)
		opts.Access, opts.Requests = live, live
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
	rig.client = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12},
	}}
	return rig
}

func (r *requestsRig) clock() time.Time {
	r.clockMu.Lock()
	defer r.clockMu.Unlock()
	return r.now
}

func (r *requestsRig) advance(d time.Duration) {
	r.clockMu.Lock()
	defer r.clockMu.Unlock()
	r.now = r.now.Add(d)
}

func (r *requestsRig) do(t *testing.T, method, path, placeholder, body string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, "https://"+RequestsHost+path, strings.NewReader(body))
	if placeholder != "" {
		req.Header.Set("Authorization", "Bearer "+placeholder)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(out)
}

func (r *requestsRig) last(t *testing.T) Record {
	t.Helper()
	recs := r.broker.Audit()
	if len(recs) == 0 {
		t.Fatal("no audit record")
	}
	return recs[len(recs)-1]
}

const askJSON = `{"requestKey":"cli-0123","system":"forge","resource":"acme/web","verbs":["propose"],` +
	`"reason":"the card needs it","card":"brd_1/crd_2","durationHours":24}`

func TestAccessRequestReachesAccountsAsThePlaceholdersAgent(t *testing.T) {
	r := newRequestsRig(t, true, true)
	st, _, body := r.do(t, "POST", "/v1/access/requests", PlaceholderFor("forge", prnOwn), askJSON)
	if st != 201 || !strings.Contains(body, acrOwn) {
		t.Fatalf("POST = %d %q, want accounts' 201", st, body)
	}
	created, auth, _ := r.accounts.calls()
	if len(created) != 1 || created[0]["principal"] != prnOwn || created[0]["resource"] != "acme/web" {
		t.Fatalf("accounts was sent %v", created)
	}
	if len(auth) != 1 || auth[0] != "Bearer "+requestCrd {
		t.Fatalf("accounts saw authorization %v, want the access credential", auth)
	}
	rec := r.last(t)
	if rec.Kind != KindAccessRequest || rec.Principal != prnOwn || rec.RequestID != acrOwn || rec.Status != "201 pending" {
		t.Fatalf("record = %+v", rec)
	}
	if strings.Contains(rec.Status+rec.Path+rec.Rule, "card needs") {
		t.Fatal("the record carries the reason")
	}
	if r.dials.Load() != 0 {
		t.Fatal("the broker dialled out for its own host")
	}
}

func TestAccessRequestBodyPrincipalIsReplaced(t *testing.T) {
	r := newRequestsRig(t, true, true)
	claim := strings.Replace(askJSON, `{`, `{"principal":"`+prnShared+`",`, 1)
	st, _, body := r.do(t, "POST", "/v1/access/requests", PlaceholderFor("forge", prnOwn), claim)
	if st != 201 {
		t.Fatalf("POST = %d %q", st, body)
	}
	if created, _, _ := r.accounts.calls(); len(created) != 1 || created[0]["principal"] != prnOwn {
		t.Fatalf("accounts was sent %v, want the placeholder's principal, not the body's", created)
	}
}

func TestAccessRequestRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		requests    bool
		placeholder string
		rule        string
	}{
		"unknown principal":        {true, PlaceholderFor("forge", prnStranger), RuleAccessUnknown},
		"plain placeholder":        {true, Placeholder("forge"), RuleAccessNoPrincipal},
		"no placeholder":           {true, "", RuleAccessNoPrincipal},
		"ungoverned service":       {true, PlaceholderFor("plain", prnOwn), RuleAccessNoPrincipal},
		"requests off":             {false, PlaceholderFor("forge", prnOwn), RuleAccessRequestsOff},
		"requests off, no subject": {false, "", RuleAccessRequestsOff},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRequestsRig(t, c.requests, true)
			st, _, body := r.do(t, "POST", "/v1/access/requests", c.placeholder, askJSON)
			if st != 403 || !strings.Contains(body, "rule "+c.rule+" (") || !strings.HasSuffix(strings.TrimSpace(body), "Nothing was sent.") {
				t.Fatalf("POST = %d %q, want 403 by %s", st, body, c.rule)
			}
			if created, auth, _ := r.accounts.calls(); len(created) != 0 || len(auth) != 0 {
				t.Fatalf("accounts was called: %v %v", created, auth)
			}
			if rec := r.last(t); rec.Kind != KindAccessRequest || rec.Rule != c.rule {
				t.Fatalf("record = %+v", rec)
			}
		})
	}
}

func TestAccessRequestStatusOfAnotherAgentsRequestIsAccounts404(t *testing.T) {
	r := newRequestsRig(t, true, true)
	st, h, body := r.do(t, "GET", "/v1/access/requests/"+acrOwn, PlaceholderFor("forge", prnShared), "")
	if st != 404 || body != `{"error":"not_found"}` || h.Get("Content-Type") != "application/problem+json; charset=utf-8" {
		t.Fatalf("GET = %d %q (%s), want accounts' 404 and its Content-Type unchanged", st, body, h.Get("Content-Type"))
	}
	if _, _, reads := r.accounts.calls(); reads != 1 {
		t.Fatalf("accounts reads = %d", reads)
	}
	if rec := r.last(t); rec.Principal != prnShared || rec.Status != "404 not_found" {
		t.Fatalf("record = %+v", rec)
	}
	st, _, body = r.do(t, "GET", "/v1/access/requests/"+acrOwn, PlaceholderFor("forge", prnOwn), "")
	if st != 200 || body != ownRequest("pending") {
		t.Fatalf("GET own = %d %q", st, body)
	}
}

func TestAccessRequestApprovedReadRefreshesGrantsOnce(t *testing.T) {
	r := newRequestsRig(t, true, true)
	before := r.accounts.grants.Load()
	st, _, _ := r.do(t, "GET", "/v1/access/requests/"+acrOwn, PlaceholderFor("forge", prnOwn), "")
	if st != 200 {
		t.Fatal(st)
	}
	time.Sleep(150 * time.Millisecond)
	if n := r.accounts.grants.Load(); n != before {
		t.Fatalf("a pending read loaded grants (%d → %d)", before, n)
	}
	r.accounts.mu.Lock()
	r.accounts.ownStatus = "approved"
	r.accounts.mu.Unlock()
	r.advance(access.ApprovalFloor + time.Second)
	// Many reads of the approval within the floor: one extra load between them.
	for i := 0; i < 5; i++ {
		st, _, _ = r.do(t, "GET", "/v1/access/requests/"+acrOwn, PlaceholderFor("forge", prnOwn), "")
		if st != 200 {
			t.Fatal(st)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.accounts.grants.Load() != before+1 {
		if time.Now().After(deadline) {
			t.Fatalf("grants loads = %d, want %d", r.accounts.grants.Load(), before+1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if n := r.accounts.grants.Load(); n != before+1 {
		t.Fatalf("grants loads = %d, want exactly one extra", n)
	}
}

func TestAccessRequestApprovedReadInsideTheFloorLoadsNothing(t *testing.T) {
	r := newRequestsRig(t, true, true)
	r.accounts.mu.Lock()
	r.accounts.ownStatus = "approved"
	r.accounts.mu.Unlock()
	before := r.accounts.grants.Load()
	if st, _, _ := r.do(t, "GET", "/v1/access/requests/"+acrOwn, PlaceholderFor("forge", prnOwn), ""); st != 200 {
		t.Fatal(st)
	}
	time.Sleep(150 * time.Millisecond)
	if n := r.accounts.grants.Load(); n != before {
		t.Fatalf("an approval read right after a load loaded grants again (%d → %d)", before, n)
	}
}

func TestAccessRequestHostIsMatchedInAnySpelling(t *testing.T) {
	r := newRequestsRig(t, true, true)
	for _, h := range []string{"STK.INVALID", "Stk.Invalid", "stk.invalid."} {
		req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://"+h+"/v1/access/requests", strings.NewReader(askJSON))
		req.Header.Set("Authorization", "Bearer "+PlaceholderFor("forge", prnOwn))
		resp, err := r.client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 201 {
			t.Fatalf("%s = %d, want the broker's own answer", h, resp.StatusCode)
		}
	}
	if r.dials.Load() != 0 {
		t.Fatalf("the broker dialled %d times for a spelling of its own host", r.dials.Load())
	}
}

func TestAccessRequestHostAnswersNothingElse(t *testing.T) {
	r := newRequestsRig(t, true, true)
	for _, c := range [][2]string{
		{"GET", "/"}, {"GET", "/v1/access/requests"}, {"POST", "/v1/access/requests/" + acrOwn},
		{"GET", "/v1/access/requests/acr_123"}, {"DELETE", "/v1/access/requests/" + acrOwn},
		{"GET", "/v1/access/requests/" + acrOwn + "/x"}, {"GET", "/api/v1/repos/acme/web"},
	} {
		st, _, body := r.do(t, c[0], c[1], PlaceholderFor("forge", prnOwn), "")
		if st != 404 {
			t.Fatalf("%s %s = %d %q, want 404", c[0], c[1], st, body)
		}
	}
	if created, auth, _ := r.accounts.calls(); len(created) != 0 || len(auth) != 0 {
		t.Fatalf("accounts was called: %v %v", created, auth)
	}
	if r.dials.Load() != 0 {
		t.Fatalf("the broker dialled %d times for its own host", r.dials.Load())
	}
}

func TestAccessRequestBadBodyIsRefusedBeforeAccounts(t *testing.T) {
	r := newRequestsRig(t, true, true)
	st, _, body := r.do(t, "POST", "/v1/access/requests", PlaceholderFor("forge", prnOwn), "not json")
	if st != 400 {
		t.Fatalf("POST = %d %q, want 400", st, body)
	}
	if created, _, _ := r.accounts.calls(); len(created) != 0 {
		t.Fatal("accounts was sent a bad body")
	}
}

func TestWithoutAnAccessBlockTheRequestsHostIsAnyOtherHost(t *testing.T) {
	r := newRequestsRig(t, false, false)
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://"+RequestsHost+"/v1/access/requests", strings.NewReader(askJSON))
	if resp, err := r.client.Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("got %d, want the tunnel to fail", resp.StatusCode)
	}
	if r.dials.Load() != 1 {
		t.Fatalf("dials = %d, want the host tunnelled as before", r.dials.Load())
	}
	if rec := r.last(t); rec.Kind != KindTunnel || rec.Host != RequestsHost {
		t.Fatalf("record = %+v, want the tunnel record", rec)
	}
}

func TestNoGrantRefusalSaysHowToAsk(t *testing.T) {
	r := newAccessRig(t, "maintain", true)
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://forge.example.test/api/v1/repos/acme/web/pulls", strings.NewReader(""))
	req.Header.Set("Authorization", "Bearer "+PlaceholderFor("forge", prnRead))
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "rule access:no-grant (no grant gives propose on acme/web; ask with stk access request)") {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	if h := resp.Header.Get(HeaderAccessRequest); h != "system=forge; resource=acme/web; verb=propose" {
		t.Fatalf("%s = %q", HeaderAccessRequest, h)
	}
	// Any other refusal carries no such header.
	req, _ = http.NewRequestWithContext(context.Background(), "GET", "https://forge.example.test/api/v1/repos/acme/web", nil)
	req.Header.Set("Authorization", "Bearer "+Placeholder("forge"))
	resp2, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 403 || resp2.Header.Get(HeaderAccessRequest) != "" {
		t.Fatalf("no-principal refusal = %d with %q", resp2.StatusCode, resp2.Header.Get(HeaderAccessRequest))
	}
}

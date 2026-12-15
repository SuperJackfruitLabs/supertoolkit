package access

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const acrID = "acr_0123456789abcdef"

func pendingRequest(principal string) string {
	return `{"id":"` + acrID + `","principal":"` + principal + `","system":"forge","resource":"acme/web",
"verbs":["propose"],"reason":"the card needs a pull request","card":"brd_1/crd_2","durationHours":24,
"status":"pending","hostedOn":"superpipeline","decideBy":"2026-12-17T10:00:00Z","createdAt":"2026-12-16T10:00:00Z",
"decidedAt":null,"decidedBy":null,"grant":null,"refusal":null}`
}

// requestsFake is accounts' access-request routes: it records what it was sent and answers with
// the status and body set.
type requestsFake struct {
	mu     sync.Mutex
	status int
	body   string
	hits   int
	method string
	path   string
	query  string
	auth   string
	sent   map[string]any
	srv    *httptest.Server
}

func newRequestsFake(t *testing.T, status int, body string) *requestsFake {
	t.Helper()
	f := &requestsFake{status: status, body: body}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		f.method, f.path, f.query, f.auth = r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization")
		f.sent = nil
		_ = json.NewDecoder(r.Body).Decode(&f.sent)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *requestsFake) opts(cred string) Options {
	return Options{BaseURL: f.srv.URL, Principals: []string{prnA},
		Credential: func() (string, error) { return cred, nil }}
}

func askBody() RequestBody {
	return RequestBody{RequestKey: "cli-0123", System: "forge", Resource: "acme/web", Verbs: []string{"propose"},
		Reason: "the card needs a pull request", Card: "brd_1/crd_2", DurationHours: 24}
}

func TestCreateRequestSendsThePrincipalWithTheAccessCredential(t *testing.T) {
	f := newRequestsFake(t, 201, pendingRequest(prnA))
	body := askBody()
	body.Principal = prnB // a claim the caller does not get to make
	req, code, err := CreateRequest(context.Background(), f.opts(fakeSv), prnA, body)
	if err != nil || code != 201 {
		t.Fatalf("CreateRequest = %d, %v", code, err)
	}
	if req.ID != acrID || req.Status != StatusPending || req.Principal != prnA || string(req.Raw) != pendingRequest(prnA) {
		t.Fatalf("request = %+v", req)
	}
	if f.method != "POST" || f.path != "/api/access/requests" || f.auth != "Bearer "+fakeSv {
		t.Fatalf("accounts saw %s %s with %q", f.method, f.path, f.auth)
	}
	if f.sent["principal"] != prnA {
		t.Fatalf("accounts was sent principal %v, want %s", f.sent["principal"], prnA)
	}
	for _, k := range []string{"requestKey", "system", "resource", "verbs", "reason", "card", "durationHours"} {
		if _, ok := f.sent[k]; !ok {
			t.Fatalf("accounts was not sent %s: %v", k, f.sent)
		}
	}
}

func TestCreateRequestPassesAnErrorAnswerThrough(t *testing.T) {
	const answer = `{"error":"already_granted","grant":{"source":"post:engineering","expiresAt":null}}`
	f := newRequestsFake(t, 409, answer)
	req, code, err := CreateRequest(context.Background(), f.opts(fakeSv), prnA, askBody())
	if err != nil || code != 409 || string(req.Raw) != answer || req.ID != "" {
		t.Fatalf("CreateRequest = %+v, %d, %v; want accounts' 409 and body as sent", req, code, err)
	}
}

func TestGetRequestAsksForThePrincipalsOwnRequest(t *testing.T) {
	f := newRequestsFake(t, 200, pendingRequest(prnA))
	req, code, err := GetRequest(context.Background(), f.opts(fakeSv), prnA, acrID)
	if err != nil || code != 200 || req.ID != acrID {
		t.Fatalf("GetRequest = %+v, %d, %v", req, code, err)
	}
	if f.method != "GET" || f.path != "/api/access/requests/"+acrID || f.query != "principal="+prnA {
		t.Fatalf("accounts saw %s %s?%s", f.method, f.path, f.query)
	}
	f.status, f.body = 404, `{"error":"not_found"}`
	req, code, err = GetRequest(context.Background(), f.opts(fakeSv), prnA, acrID)
	if err != nil || code != 404 || string(req.Raw) != `{"error":"not_found"}` {
		t.Fatalf("GetRequest of another agent's request = %+v, %d, %v; want accounts' 404 unchanged", req, code, err)
	}
}

func TestRequestsRefuseBadInputBeforeAnyCall(t *testing.T) {
	f := newRequestsFake(t, 200, pendingRequest(prnA))
	if _, _, err := GetRequest(context.Background(), f.opts(fakeSv), prnA, "acr_123"); err == nil {
		t.Fatal("a malformed request id was asked for")
	}
	if _, _, err := GetRequest(context.Background(), f.opts(fakeSv), "prn_x", acrID); err == nil {
		t.Fatal("a malformed principal was asked for")
	}
	if _, _, err := CreateRequest(context.Background(), f.opts(""), prnA, askBody()); err == nil {
		t.Fatal("no credential, yet a request was sent")
	}
	if f.hits != 0 {
		t.Fatalf("accounts was called %d times", f.hits)
	}
}

func TestRequestsRefuseAnAnswerForAnotherPrincipalOrMalformed(t *testing.T) {
	for name, body := range map[string]string{
		"another principal": pendingRequest(prnB),
		"bad id":            strings.Replace(pendingRequest(prnA), acrID, "acr_1", 1),
		"bad status":        strings.Replace(pendingRequest(prnA), `"pending"`, `"maybe"`, 1),
		"not json":          "<html>",
	} {
		t.Run(name, func(t *testing.T) {
			f := newRequestsFake(t, 200, body)
			if _, _, err := GetRequest(context.Background(), f.opts(fakeSv), prnA, acrID); err == nil {
				t.Fatal("a bad answer was accepted")
			}
		})
	}
}

func TestRequestErrorsNeverCarryTheCredential(t *testing.T) {
	o := Options{BaseURL: "http://127.0.0.1:1", Principals: []string{prnA},
		Credential: func() (string, error) { return fakeSv, nil }}
	_, _, err := CreateRequest(context.Background(), o, prnA, askBody())
	if err == nil || strings.Contains(err.Error(), fakeSv) {
		t.Fatalf("err = %v", err)
	}
	f := newRequestsFake(t, 200, `{"id":"`+fakeSv+`"}`)
	_, _, err = GetRequest(context.Background(), f.opts(fakeSv), prnA, acrID)
	if err == nil || strings.Contains(err.Error(), fakeSv) {
		t.Fatalf("err = %v", err)
	}
}

func TestRefreshSoonCoalescesIntoOneExtraLoad(t *testing.T) {
	var loads atomic.Int64
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if loads.Add(1) == 2 {
			<-gate // hold the first extra load so the next asks arrive while it runs
		}
		_, _ = w.Write([]byte(grantsBody(3, proposeWeb)))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		select {
		case <-gate:
		default:
			close(gate)
		}
	})
	l := NewLive()
	defer l.Stop()
	err := l.Replace(context.Background(), Options{BaseURL: srv.URL, Principals: []string{prnA}, Refresh: time.Hour,
		Credential: func() (string, error) { return fakeSv, nil }}, true)
	if err != nil || loads.Load() != 1 {
		t.Fatalf("warm load: %v, %d loads", err, loads.Load())
	}
	l.RefreshSoon()
	waitFor(t, func() bool { return loads.Load() == 2 })
	for i := 0; i < 5; i++ {
		l.RefreshSoon() // one load is running: these coalesce into one more
	}
	close(gate)
	waitFor(t, func() bool { return loads.Load() == 3 })
	time.Sleep(100 * time.Millisecond)
	if n := loads.Load(); n != 3 {
		t.Fatalf("%d loads, want 3: five asks during one load are one more load", n)
	}
	NewLive().RefreshSoon() // with no cache installed it does nothing
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// approvalRig is a Live over a grants server that counts loads, on a clock the test moves. prnA
// holds the individual grant g-held.
func approvalRig(t *testing.T) (*Live, *clock, *atomic.Int64) {
	t.Helper()
	var loads atomic.Int64
	held := `{"system":"forge","resource":"acme/web","verbs":["read"],"expiresAt":"2030-01-01T00:00:00Z","source":"grant:g-held"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		loads.Add(1)
		_, _ = w.Write([]byte(grantsBody(3, held)))
	}))
	t.Cleanup(srv.Close)
	clk := &clock{t: time.Unix(1_000_000, 0)}
	l := NewLive()
	t.Cleanup(l.Stop)
	if err := l.Replace(context.Background(), Options{BaseURL: srv.URL, Principals: []string{prnA}, Refresh: time.Hour,
		Now: clk.now, Credential: func() (string, error) { return fakeSv, nil }}, true); err != nil {
		t.Fatal(err)
	}
	return l, clk, &loads
}

func TestApplyApprovalWaitsOutTheFloor(t *testing.T) {
	l, clk, loads := approvalRig(t)
	clk.add(ApprovalFloor - time.Second)
	if l.ApplyApproval(prnA, "g-new") {
		t.Fatal("an approval asked for a load inside the floor after the last load")
	}
	clk.add(2 * time.Second)
	if !l.ApplyApproval(prnA, "g-new") {
		t.Fatal("an approval past the floor did not ask for a load")
	}
	waitFor(t, func() bool { return loads.Load() == 2 })
}

func TestManyApprovalsWithinTheFloorCauseAtMostOneLoad(t *testing.T) {
	l, clk, loads := approvalRig(t)
	clk.add(ApprovalFloor + time.Second)
	var wg sync.WaitGroup
	var asked atomic.Int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.ApplyApproval(prnA, "g-new") {
				asked.Add(1)
			}
		}()
	}
	wg.Wait()
	clk.add(ApprovalFloor - time.Second) // still within the floor of the first ask
	for i := 0; i < 20; i++ {
		if l.ApplyApproval(prnA, "g-new") {
			asked.Add(1)
		}
	}
	waitFor(t, func() bool { return loads.Load() >= 2 })
	time.Sleep(100 * time.Millisecond)
	if asked.Load() != 1 || loads.Load() != 2 {
		t.Fatalf("%d asks and %d loads for 40 approvals within the floor, want 1 and 2", asked.Load(), loads.Load())
	}
}

func TestApplyApprovalSkipsAGrantAlreadyHeld(t *testing.T) {
	l, clk, loads := approvalRig(t)
	clk.add(time.Hour)
	if l.ApplyApproval(prnA, "g-held") {
		t.Fatal("asked for a load for a grant the snapshot already holds")
	}
	time.Sleep(50 * time.Millisecond)
	if loads.Load() != 1 {
		t.Fatalf("%d loads", loads.Load())
	}
	if NewLive().ApplyApproval(prnA, "g-new") {
		t.Fatal("a Live with no cache asked for a load")
	}
}

func TestRequestsKeepAccountsContentType(t *testing.T) {
	f := newRequestsFake(t, 200, pendingRequest(prnA))
	req, _, err := GetRequest(context.Background(), f.opts(fakeSv), prnA, acrID)
	if err != nil || req.ContentType != "application/json" {
		t.Fatalf("ContentType = %q, %v", req.ContentType, err)
	}
	f.status, f.body = 409, `{"error":"already_granted"}`
	req, _, _ = CreateRequest(context.Background(), f.opts(fakeSv), prnA, askBody())
	if req.ContentType != "application/json" {
		t.Fatalf("an error answer's ContentType = %q", req.ContentType)
	}
}

// A Live's requests go over the cache's own client, the one its grants loads use (with its
// redirect refusal and timeout), not a client built per call.
func TestLiveRequestsUseTheCachesClient(t *testing.T) {
	f := newRequestsFake(t, 200, pendingRequest(prnA))
	l := NewLive()
	t.Cleanup(l.Stop)
	if err := l.Replace(context.Background(), f.opts(fakeSv), false); err != nil {
		t.Fatal(err)
	}
	o, err := l.requestOptions()
	if err != nil || o.HTTP == nil || o.HTTP != l.Cache().client {
		t.Fatalf("request options use %p, want the cache's client %p (%v)", o.HTTP, l.Cache().client, err)
	}
	if _, err := NewLive().requestOptions(); err == nil {
		t.Fatal("a Live with no cache gave request options")
	}
}

package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFailureGateLogsFirstChangeAndThenOncePerTenIntervals(t *testing.T) {
	now := time.Unix(1000, 0)
	g := newFailureGate(time.Minute, func() time.Time { return now })
	boom := errors.New("accounts answered 500")
	if !g.failed(boom) {
		t.Fatal("the first failure was not reported")
	}
	for i := 0; i < 9; i++ {
		now = now.Add(time.Minute)
		if g.failed(boom) {
			t.Fatalf("repeat failure %d was reported inside ten intervals", i+1)
		}
	}
	now = now.Add(time.Minute)
	if !g.failed(boom) {
		t.Fatal("the failure was not repeated after ten intervals")
	}
	if !g.failed(errors.New("accounts answered 503")) {
		t.Fatal("a different failure was swallowed")
	}
	if !g.recovered() || g.recovered() {
		t.Fatal("recovery must be reported once, after a failure")
	}
	if !g.failed(boom) {
		t.Fatal("a failure after recovery was swallowed")
	}
}

func TestRunReportsFailureThenRecovery(t *testing.T) {
	f := newFake(t, "not json")
	f.set(500, "")
	errs, rec := make(chan error, 8), make(chan struct{}, 8)
	c := NewCache(Options{BaseURL: f.srv.URL, Credential: func() (string, error) { return fakeSv, nil },
		Principals: []string{prnA}, Refresh: 10 * time.Millisecond,
		OnError: func(e error) { errs <- e }, OnRecover: func() { rec <- struct{}{} }})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	select {
	case e := <-errs:
		if got := e.Error(); got == "" || strings.Contains(got, fakeSv) {
			t.Fatalf("error = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no failure reported")
	}
	f.set(200, grantsBody(3, proposeWeb))
	select {
	case <-rec:
	case <-time.After(2 * time.Second):
		t.Fatal("no recovery reported")
	}
	if st := c.Status(); !st.Loaded || st.PolicyVersion != 3 || st.LastError != "" {
		t.Fatalf("status = %+v", st)
	}
}

func TestStatusNeverCarriesTheCredential(t *testing.T) {
	f := newFake(t, "x")
	f.set(500, "")
	c := NewCache(Options{BaseURL: f.srv.URL, Credential: func() (string, error) { return fakeSv, nil }, Principals: []string{prnA}})
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("want a failure")
	}
	st := c.Status()
	if st.Loaded || st.LastError == "" || strings.Contains(st.LastError, fakeSv) {
		t.Fatalf("status = %+v", st)
	}
}

func TestLiveReplaceStopsTheOldRefresherAndStopEndsTheNew(t *testing.T) {
	f := newFake(t, grantsBody(4, proposeWeb))
	l := NewLive()
	opts := func(p string) Options {
		return Options{BaseURL: f.srv.URL, Credential: func() (string, error) { return fakeSv, nil },
			Principals: []string{p}, Refresh: 10 * time.Millisecond}
	}
	if d := l.Decide(prnA, "forge", "acme/web", Read); d.Rule != "access:not-configured" || l.Known(prnA) || l.Configured() {
		t.Fatalf("an empty Live decided %+v", d)
	}
	ctx := context.Background()
	_ = l.Replace(ctx, opts(prnA), false)
	first := l.Cache()
	if err := l.Replace(ctx, opts(prnB), true); err != nil {
		t.Fatal(err)
	}
	if l.Cache() == first || !l.Known(prnB) || l.Known(prnA) {
		t.Fatal("Replace did not swap the cache")
	}
	if !l.Status().Loaded {
		t.Fatal("a warm Replace returned before the first load")
	}
	l.Stop()
	f.mu.Lock()
	n := f.hits
	f.mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hits != n {
		t.Fatalf("%d refreshes after Stop", f.hits-n)
	}
}

func TestAFailedWarmLoadIsReportedOnceAndSeedsTheThrottle(t *testing.T) {
	f := newFake(t, "x")
	f.set(503, "")
	var mu sync.Mutex
	var got []error
	l := NewLive()
	// A frozen clock: the throttle's ten-interval window never passes, however slow the host, so
	// every repeat of the warm failure is held back.
	frozen := time.Unix(1000, 0)
	err := l.Replace(context.Background(), Options{BaseURL: f.srv.URL, Credential: func() (string, error) { return fakeSv, nil },
		Principals: []string{prnA}, Refresh: 10 * time.Millisecond, Now: func() time.Time { return frozen },
		OnError: func(e error) { mu.Lock(); got = append(got, e); mu.Unlock() }}, true)
	if err == nil || strings.Contains(err.Error(), fakeSv) {
		t.Fatalf("Replace error = %v", err)
	}
	time.Sleep(100 * time.Millisecond) // about ten identical failures from the ticker
	l.Stop()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Error() != err.Error() {
		t.Fatalf("OnError calls = %v, want exactly the warm failure", got)
	}
	if !l.Configured() || l.Status().Loaded {
		t.Fatal("the new cache should be installed with nothing loaded")
	}
}

// A closed-repo list that cannot be read pauses every owner/* grant: that is reported through
// OnError under the same throttle as a refresh failure, shown in Status, and cleared (with
// OnRecover) once the list reads again.
func TestAClosedListFailureIsReportedAndShownInStatus(t *testing.T) {
	f := newFake(t, grantsBody(4, proposeWeb))
	var mu sync.Mutex
	failing := true
	var errs []error
	recovered := make(chan struct{}, 4)
	l := NewLive()
	err := l.Replace(context.Background(), Options{BaseURL: f.srv.URL, Credential: func() (string, error) { return fakeSv, nil },
		Principals: []string{prnA}, Refresh: 20 * time.Millisecond,
		Closed: func(context.Context) (map[string]bool, error) {
			mu.Lock()
			defer mu.Unlock()
			if failing {
				return nil, errors.New("closed repositories: the forge answered 401")
			}
			return nil, nil
		},
		OnError:   func(e error) { mu.Lock(); errs = append(errs, e); mu.Unlock() },
		OnRecover: func() { recovered <- struct{}{} }}, true)
	defer l.Stop()
	if err != nil {
		t.Fatalf("the grants loaded, so the warm load must not fail: %v", err)
	}
	st := l.Status()
	if !st.Loaded || !strings.Contains(st.ClosedError, "the forge answered 401") || st.LastError != "" {
		t.Fatalf("status = %+v, want loaded with the closed-list reason", st)
	}
	time.Sleep(100 * time.Millisecond) // five identical failures from the ticker, inside the window
	mu.Lock()
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "the forge answered 401") || !strings.Contains(errs[0].Error(), "owner/*") {
		mu.Unlock()
		t.Fatalf("OnError calls = %v, want one naming the paused owner/* grants and the reason", errs)
	}
	failing = false
	mu.Unlock()
	select {
	case <-recovered:
	case <-time.After(2 * time.Second):
		t.Fatal("no recovery reported once the closed list read again")
	}
	if st := l.Status(); st.ClosedError != "" {
		t.Fatalf("status = %+v, want the closed error cleared", st)
	}
}

// While a changed principals list loads, the old cache keeps deciding only for the principals
// both lists name: a removed one is refused at once, an added one until the new cache loads.
func TestReplaceNarrowsTheOldPrincipalsDuringTheWarmLoad(t *testing.T) {
	body := grantsBody(4, proposeWeb)
	release := make(chan struct{})
	var blocking atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if blocking.Load() {
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	opts := func(ps ...string) Options {
		return Options{BaseURL: srv.URL, Credential: func() (string, error) { return fakeSv, nil },
			Principals: ps, Refresh: time.Hour}
	}
	l := NewLive()
	if err := l.Replace(context.Background(), opts(prnA, prnOff), true); err != nil {
		t.Fatal(err)
	}
	defer l.Stop()
	var once sync.Once
	rel := func() { once.Do(func() { close(release) }) }
	defer rel() // before Stop, which waits for a blocked Replace
	if d := l.Decide(prnOff, "forge", "acme/web", Read); !d.Allow {
		t.Fatalf("before the reload prnOff = %+v", d)
	}
	blocking.Store(true)
	done := make(chan error, 1)
	go func() { done <- l.Replace(context.Background(), opts(prnA, prnB), true) }()
	deadline := time.Now().Add(2 * time.Second)
	for l.Known(prnOff) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if d := l.Decide(prnOff, "forge", "acme/web", Read); d.Allow || d.Rule != "access:unknown-principal" {
		t.Fatalf("a removed principal during the warm load = %+v, want access:unknown-principal", d)
	}
	if d := l.Identity(prnB); d.Allow || d.Rule != "access:unknown-principal" {
		t.Fatalf("an added principal during the warm load = %+v, want access:unknown-principal", d)
	}
	if d := l.Decide(prnA, "forge", "acme/web", Read); !d.Allow {
		t.Fatalf("a principal in both lists during the warm load = %+v, want the old grants", d)
	}
	rel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !l.Known(prnB) || l.Known(prnOff) {
		t.Fatal("the new cache is not in force")
	}
}

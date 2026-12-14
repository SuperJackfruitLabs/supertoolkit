package access

import (
	"context"
	"errors"
	"strings"
	"sync"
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
	err := l.Replace(context.Background(), Options{BaseURL: f.srv.URL, Credential: func() (string, error) { return fakeSv, nil },
		Principals: []string{prnA}, Refresh: 10 * time.Millisecond,
		OnError: func(e error) { mu.Lock(); got = append(got, e); mu.Unlock() }}, true)
	if err == nil || strings.Contains(err.Error(), fakeSv) {
		t.Fatalf("Replace error = %v", err)
	}
	time.Sleep(100 * time.Millisecond) // ten identical failures from the ticker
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

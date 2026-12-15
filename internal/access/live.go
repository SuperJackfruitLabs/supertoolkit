package access

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// failureGate decides which refresh failures are worth a log line: the first, a different one,
// and then at most one per ten refresh intervals, so a long outage does not flood. It also says
// when a success ends a run of failures.
type failureGate struct {
	every   time.Duration
	now     func() time.Time
	failing bool
	last    string
	at      time.Time
}

func newFailureGate(refresh time.Duration, now func() time.Time) *failureGate {
	return &failureGate{every: 10 * refresh, now: now}
}

func (g *failureGate) failed(err error) bool {
	msg, t := err.Error(), g.now()
	report := !g.failing || msg != g.last || t.Sub(g.at) >= g.every
	g.failing = true
	if report {
		g.last, g.at = msg, t
	}
	return report
}

func (g *failureGate) recovered() bool {
	was := g.failing
	g.failing, g.last = false, ""
	return was
}

const warmTimeout = 15 * time.Second

// Live holds the cache a running process decides with, so it can be replaced when the policy's
// `access:` block changes. It satisfies the broker's decider and refuses everything with
// access:not-configured while no cache is installed.
type Live struct {
	mu     sync.Mutex // one Replace or Stop at a time
	cur    atomic.Pointer[Cache]
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewLive returns a Live with no cache.
func NewLive() *Live { return &Live{} }

// Replace stops the current refresher, builds a cache from o and starts refreshing it until ctx
// ends or Replace or Stop is called again. With warm set the first refresh is made before the
// new cache is swapped in; otherwise the first refresh happens in the background. While a warm
// load runs, the old cache decides only for the principals o also lists: one o removes is
// refused at once, one o adds is refused until the new cache is in. A failed warm load is
// returned (it carries no credential) and reported through OnError, as is a warm load whose
// closed list could not be read (not returned: the grants loaded), and that report seeds the
// refresher's throttle so the same failure is not logged again within the window. The new cache
// is installed either way.
func (l *Live) Replace(ctx context.Context, o Options, warm bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
	if old := l.cur.Load(); old != nil {
		old.narrow(o.Principals)
	}
	c := NewCache(o)
	gate := newFailureGate(c.o.Refresh, c.o.Now)
	var warmErr error
	if warm {
		wctx, cancel := context.WithTimeout(ctx, warmTimeout)
		warmErr = c.Refresh(wctx)
		cancel()
	}
	l.cur.Store(c)
	// Reported once the new cache is in, so OnError sees its status, not the old one's.
	if report := c.outcome(warmErr); warm && report != nil && gate.failed(report) && c.o.OnError != nil {
		c.o.OnError(report)
	}
	rctx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		c.run(rctx, !warm, gate)
	}()
	return warmErr
}

// Clear stops the refresher and removes the cache.
func (l *Live) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
	l.cur.Store(nil)
}

// Stop ends the refresher and waits for it. The cache stays installed.
func (l *Live) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
}

func (l *Live) stopLocked() {
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
	l.wg.Wait()
}

// Cache is the installed cache, nil when none is.
func (l *Live) Cache() *Cache { return l.cur.Load() }

// Configured reports whether a cache is installed.
func (l *Live) Configured() bool { return l.cur.Load() != nil }

// Status is the installed cache's status; the zero Status when none is.
func (l *Live) Status() Status {
	if c := l.cur.Load(); c != nil {
		return c.Status()
	}
	return Status{}
}

// Known reports whether principal is configured on this node.
func (l *Live) Known(principal string) bool {
	c := l.cur.Load()
	return c != nil && c.Known(principal)
}

var notConfigured = Decision{Rule: "access:not-configured", Reason: "this node has no access grants configured"}

// Decide delegates to the installed cache.
func (l *Live) Decide(principal, system, repo string, verb Verb) Decision {
	if c := l.cur.Load(); c != nil {
		return c.Decide(principal, system, repo, verb)
	}
	return notConfigured
}

// Identity delegates to the installed cache.
func (l *Live) Identity(principal string) Decision {
	if c := l.cur.Load(); c != nil {
		return c.Identity(principal)
	}
	return notConfigured
}

// Account delegates to the installed cache; "" when none is.
func (l *Live) Account(principal, system string) string {
	if c := l.cur.Load(); c != nil {
		return c.Account(principal, system)
	}
	return ""
}

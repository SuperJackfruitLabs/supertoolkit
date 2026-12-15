package access

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// RuleNoGrant is the refusal of a request no grant covers: the one an agent can ask to have
// lifted with `stk access request`.
const RuleNoGrant = "access:no-grant"

const (
	defaultRefresh = 60 * time.Second
	defaultMaxAge  = 15 * time.Minute
	maxBody        = 1 << 20
)

// Options configures a Cache. Zero Refresh, MaxAge, Now and HTTP take their defaults.
type Options struct {
	BaseURL    string                 // accounts, https only (http allowed for 127.0.0.1 in tests)
	Credential func() (string, error) // the svc_ bearer, read from the store per refresh
	Principals []string               // this node's agents, 1..MaxPrincipals
	// Closed returns the repos the forge marks agents-closed, keyed by lowercased owner/repo. An
	// error closes every repo for that snapshot (reported as a ClosedListError); nil means
	// nothing is closed.
	Closed          func(ctx context.Context) (map[string]bool, error)
	Refresh, MaxAge time.Duration
	Now             func() time.Time
	HTTP            *http.Client // when nil: redirects refused
	// OnError and OnRecover report Run's refresh outcomes, throttled (see failureGate): OnError
	// on the first failure, when the failure changes and then at most once per ten refresh
	// intervals; OnRecover on the first success after one. A refresh whose grants loaded but
	// whose closed list did not is a failure here too, as a *ClosedListError. The error carries
	// no credential. Either may be nil. Neither is called from a direct Refresh.
	OnError   func(error)
	OnRecover func()
}

// Decision is the cache's answer. Rule is an access:* id; PolicyVersion is the snapshot's, 0
// before the first load.
type Decision struct {
	Allow         bool
	Rule, Reason  string
	PolicyVersion int
}

type loaded struct {
	snap      Snapshot
	closed    map[string]bool
	closedAll bool
	at        time.Time
}

// Cache holds the last good grants snapshot, the closed-repo set and the time of the last
// successful refresh, swapped together under one atomic pointer.
type Cache struct {
	o Options
	// known is this node's principals; a reload may narrow it while a replacement loads.
	known  atomic.Pointer[map[string]bool]
	client *http.Client
	cur    atomic.Pointer[loaded]
	// lastErr is the message of the most recent failed refresh, "" after a success.
	lastErr atomic.Pointer[string]
	// closedErr is why the closed list could not be read at the last successful refresh.
	closedErr atomic.Pointer[string]
	// soon carries RefreshSoon's ask to the refresher; one ask waits at most.
	soon chan struct{}
	// lastAsk is when ApplyApproval last asked for a load (UnixNano by o.Now), 0 before the first.
	lastAsk atomic.Int64
}

// ClosedListError is a refresh whose grants loaded but whose agents-closed list could not be
// read: every repository counts as closed, so every owner/* grant is paused until it reads.
type ClosedListError struct{ Reason string }

func (e *ClosedListError) Error() string {
	return "access grants: the agents-closed list could not be read, so owner/* grants are paused and only exact grants pass: " + e.Reason
}

// NewCache builds a Cache. An invalid option is reported by Refresh, never by a panic.
func NewCache(o Options) *Cache {
	if o.Refresh <= 0 {
		o.Refresh = defaultRefresh
	}
	if o.MaxAge <= 0 {
		o.MaxAge = defaultMaxAge
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	c := &Cache{o: o, client: o.HTTP, soon: make(chan struct{}, 1)}
	known := map[string]bool{}
	for _, p := range o.Principals {
		known[p] = true
	}
	c.known.Store(&known)
	if c.client == nil {
		c.client = &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return c
}

// Known reports whether principal is configured on this node.
func (c *Cache) Known(principal string) bool { return (*c.known.Load())[principal] }

// narrow keeps only the principals that are also in keep: a removed principal is refused from
// now on, and one keep adds is not known here at all.
func (c *Cache) narrow(keep []string) {
	old := *c.known.Load()
	next := map[string]bool{}
	for _, p := range keep {
		if old[p] {
			next[p] = true
		}
	}
	c.known.Store(&next)
}

// outcome is what a refresh means to the throttle: its own error, or, when the grants loaded,
// a closed list that could not be read.
func (c *Cache) outcome(err error) error {
	if err != nil {
		return err
	}
	if e := c.closedErr.Load(); e != nil {
		return &ClosedListError{Reason: *e}
	}
	return nil
}

// Run refreshes now, then every Refresh, until ctx ends. A failed refresh keeps the last snapshot
// and is reported through OnError, throttled.
func (c *Cache) Run(ctx context.Context) {
	c.run(ctx, true, newFailureGate(c.o.Refresh, c.o.Now))
}

// run is Run, optionally skipping the first refresh when the caller has just made one.
func (c *Cache) run(ctx context.Context, first bool, gate *failureGate) {
	step := func() {
		err := c.outcome(c.Refresh(ctx))
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if gate.failed(err) && c.o.OnError != nil {
				c.o.OnError(err)
			}
		} else if gate.recovered() && c.o.OnRecover != nil {
			c.o.OnRecover()
		}
	}
	if first {
		step()
	}
	t := time.NewTicker(c.o.Refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			step()
		case <-c.soon:
			step()
		}
	}
}

// Status is what the cache can say about itself, with no secret in it.
type Status struct {
	Loaded        bool      `json:"loaded"`
	PolicyVersion int       `json:"policy_version,omitempty"`
	RefreshedAt   time.Time `json:"refreshed_at,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	// ClosedError says why the forge's agents-closed list could not be read at the last load:
	// every owner/* grant is paused until it can. "" when it was read.
	ClosedError string `json:"closed_error,omitempty"`
}

// Status reports the last successful refresh and, when the latest attempt failed, why.
func (c *Cache) Status() Status {
	var st Status
	if l := c.cur.Load(); l != nil {
		st.Loaded, st.PolicyVersion, st.RefreshedAt = true, l.snap.PolicyVersion, l.at
	}
	if e := c.lastErr.Load(); e != nil {
		st.LastError = *e
	}
	if e := c.closedErr.Load(); e != nil {
		st.ClosedError = *e
	}
	return st
}

func (c *Cache) endpoint() (string, error) {
	base, err := accountsBase(c.o.BaseURL)
	if err != nil {
		return "", errors.New("access grants: " + err.Error())
	}
	n := len(c.o.Principals)
	if n < 1 || n > MaxPrincipals {
		return "", fmt.Errorf("access grants: %d principals configured, want 1 to %d", n, MaxPrincipals)
	}
	q := url.Values{}
	for _, p := range c.o.Principals {
		q.Add("principal", p)
	}
	return base + "/api/access/grants?" + q.Encode(), nil
}

// Refresh loads the grants once. On any failure the last good snapshot stays in force.
func (c *Cache) Refresh(ctx context.Context) error {
	err := c.refresh(ctx)
	if err != nil {
		msg := err.Error()
		c.lastErr.Store(&msg)
	} else {
		c.lastErr.Store(nil)
	}
	return err
}

func (c *Cache) refresh(ctx context.Context) error {
	endpoint, err := c.endpoint()
	if err != nil {
		return err
	}
	if c.o.Credential == nil {
		return errors.New("access grants: no credential source")
	}
	cred, err := c.o.Credential()
	if err != nil || cred == "" {
		return errors.New("access grants: the accounts credential is unavailable")
	}
	snap, err := c.fetch(ctx, endpoint, cred)
	if err != nil {
		return err
	}
	l := &loaded{snap: snap, closed: map[string]bool{}}
	var closedErr *string
	if c.o.Closed != nil {
		m, cerr := c.o.Closed(ctx)
		if cerr != nil {
			l.closedAll = true
			msg := scrub(cerr.Error(), cred)
			closedErr = &msg
		}
		for k, v := range m {
			l.closed[strings.ToLower(k)] = v
		}
	}
	l.at = c.o.Now()
	c.cur.Store(l)
	c.closedErr.Store(closedErr)
	return nil
}

func (c *Cache) fetch(ctx context.Context, endpoint, cred string) (Snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Snapshot{}, errors.New("access grants: request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+cred)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Snapshot{}, fmt.Errorf("access grants: request failed: %s", scrub(err.Error(), cred))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("access grants: accounts answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Snapshot{}, errors.New("access grants: the body could not be read")
	}
	if len(body) > maxBody {
		return Snapshot{}, errors.New("access grants: the body is over 1 MiB")
	}
	snap, err := ParseResponse(body)
	if err != nil {
		return Snapshot{}, errors.New(scrub(err.Error(), cred))
	}
	return snap, nil
}

func scrub(s, cred string) string {
	if cred == "" {
		return s
	}
	return strings.ReplaceAll(s, cred, "[redacted]")
}

func deny(rule, reason string, version int) Decision {
	return Decision{Rule: rule, Reason: reason, PolicyVersion: version}
}

// check applies the checks every decision shares and returns the principal's record.
func (c *Cache) check(principal string) (*loaded, Principal, *Decision) {
	l := c.cur.Load()
	if l == nil {
		d := deny("access:not-loaded", "no grants have been loaded yet", 0)
		return nil, Principal{}, &d
	}
	v := l.snap.PolicyVersion
	if !c.Known(principal) {
		d := deny("access:unknown-principal", "the principal is not configured on this node", v)
		return l, Principal{}, &d
	}
	p, ok := l.snap.Principals[principal]
	if !ok || p.Status == "unknown" {
		d := deny("access:unknown-principal", "accounts does not know the principal", v)
		return l, Principal{}, &d
	}
	if p.Status != "active" {
		d := deny("access:suspended", "the principal is suspended", v)
		return l, Principal{}, &d
	}
	return l, p, nil
}

// Identity decides a request that names no repository: any active, configured principal passes.
func (c *Cache) Identity(principal string) Decision {
	l, _, d := c.check(principal)
	if d != nil {
		return *d
	}
	return Decision{Allow: true, Rule: "access:identity", Reason: "the principal is active", PolicyVersion: l.snap.PolicyVersion}
}

// Decide says whether principal holds verb on system/repo. It fails closed: grants not loaded,
// an unknown or suspended principal, or no matching grant refuse; grants older than MaxAge
// still allow read and nothing else.
func (c *Cache) Decide(principal, system, repo string, verb Verb) Decision {
	l, p, d := c.check(principal)
	if d != nil {
		return *d
	}
	now := c.o.Now()
	v := l.snap.PolicyVersion
	if verb != Read && now.Sub(l.at) > c.o.MaxAge {
		return deny("access:stale", "the grants are older than the allowed age; only read is allowed", v)
	}
	closed := l.closedAll || l.closed[strings.ToLower(repo)]
	if src, ok := p.Allows(system, repo, verb, closed, now); ok {
		return Decision{Allow: true, Rule: "access:" + src, Reason: "a grant allows " + string(verb), PolicyVersion: v}
	}
	return deny(RuleNoGrant, "no grant gives "+string(verb)+" on "+repo+"; ask with stk access request", v)
}

// Account is principal's account on system from the last snapshot: "" before the first load, for
// a principal that is not configured here or not active, and when it has none on that system.
func (c *Cache) Account(principal, system string) string {
	_, p, d := c.check(principal)
	if d != nil {
		return ""
	}
	return p.Accounts[system]
}

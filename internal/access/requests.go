package access

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Access request statuses, as accounts reports them.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
	StatusRefused  = "refused"
)

// RequestID is an access request's id: acr_ and 16 lowercase hex digits.
var RequestID = regexp.MustCompile(`^acr_[0-9a-f]{16}$`)

// RequestBody is what an agent asks for (treaty: CreateAccessRequest). Principal is always the
// one CreateRequest is given: whatever a caller put there is replaced.
type RequestBody struct {
	Principal     string   `json:"principal,omitempty"`
	RequestKey    string   `json:"requestKey"`
	System        string   `json:"system"`
	Resource      string   `json:"resource"`
	Verbs         []string `json:"verbs"`
	Reason        string   `json:"reason"`
	Card          string   `json:"card"`
	DurationHours int      `json:"durationHours"`
}

// DecidedBy is the person who decided a request.
type DecidedBy struct {
	PrincipalID string `json:"principalId"`
	Label       string `json:"label"`
}

// RequestGrant is the grant an approval wrote.
type RequestGrant struct {
	ID        string `json:"id"`
	ExpiresAt string `json:"expiresAt"`
}

// Request is one access request as accounts describes it (treaty: AccessRequest). Raw is the
// body exactly as accounts answered and ContentType its Content-Type, for a caller that passes
// the answer on; for an answer other than 200 or 201 they are the only fields set.
type Request struct {
	ID            string        `json:"id"`
	Principal     string        `json:"principal"`
	System        string        `json:"system"`
	Resource      string        `json:"resource"`
	Verbs         []string      `json:"verbs"`
	Reason        string        `json:"reason"`
	Card          string        `json:"card"`
	DurationHours int           `json:"durationHours"`
	Status        string        `json:"status"`
	HostedOn      string        `json:"hostedOn"`
	DecideBy      string        `json:"decideBy"`
	CreatedAt     string        `json:"createdAt"`
	DecidedAt     *string       `json:"decidedAt"`
	DecidedBy     *DecidedBy    `json:"decidedBy"`
	Grant         *RequestGrant `json:"grant"`
	Refusal       *string       `json:"refusal"`
	Raw           []byte        `json:"-"`
	ContentType   string        `json:"-"`
}

// CreateRequest asks accounts for access on principal's behalf (createAccessRequest), with the
// `access` credential read from o.Credential at this call. body.Principal is replaced by
// principal. Accounts' answer is returned as it came, its status code beside it: a 200 or 201 is
// parsed into the Request, any other code leaves only Raw set. err is a transport failure or an
// answer that is not an access request for principal, and never carries the credential.
func CreateRequest(ctx context.Context, o Options, principal string, body RequestBody) (Request, int, error) {
	if !principalID.MatchString(principal) {
		return Request{}, 0, errors.New("access requests: the principal is not a principal id")
	}
	body.Principal = principal
	raw, err := json.Marshal(body)
	if err != nil {
		return Request{}, 0, errors.New("access requests: the body could not be encoded")
	}
	return callAccounts(ctx, o, http.MethodPost, "/api/access/requests", principal, raw)
}

// GetRequest reads one of principal's requests (getAccessRequest). Accounts answers 404 for a
// request another principal made, and that answer is returned unchanged.
func GetRequest(ctx context.Context, o Options, principal, id string) (Request, int, error) {
	if !principalID.MatchString(principal) {
		return Request{}, 0, errors.New("access requests: the principal is not a principal id")
	}
	if !RequestID.MatchString(id) {
		return Request{}, 0, errors.New("access requests: the request id is not acr_ and 16 hex digits")
	}
	path := "/api/access/requests/" + id + "?" + url.Values{"principal": {principal}}.Encode()
	r, code, err := callAccounts(ctx, o, http.MethodGet, path, principal, nil)
	if err == nil && r.ID != "" && r.ID != id {
		return Request{}, 0, errors.New("access requests: accounts answered with another request")
	}
	return r, code, err
}

// accountsBase checks the accounts address as the cache does and returns it with no trailing /.
func accountsBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("base url is not valid")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "127.0.0.1") {
		return "", errors.New("base url must be https")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func callAccounts(ctx context.Context, o Options, method, path, principal string, body []byte) (Request, int, error) {
	base, err := accountsBase(o.BaseURL)
	if err != nil {
		return Request{}, 0, errors.New("access requests: " + err.Error())
	}
	if o.Credential == nil {
		return Request{}, 0, errors.New("access requests: no credential source")
	}
	cred, err := o.Credential()
	if err != nil || cred == "" {
		return Request{}, 0, errors.New("access requests: the accounts credential is unavailable")
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return Request{}, 0, errors.New("access requests: request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+cred)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := o.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Request{}, 0, fmt.Errorf("access requests: request failed: %s", scrub(err.Error(), cred))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return Request{}, 0, errors.New("access requests: the answer could not be read or is over 1 MiB")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return Request{Raw: raw, ContentType: resp.Header.Get("Content-Type")}, resp.StatusCode, nil
	}
	var r Request
	if err := json.Unmarshal(raw, &r); err != nil {
		return Request{}, 0, errors.New("access requests: accounts answered with a body that is not an access request")
	}
	if !RequestID.MatchString(r.ID) || r.Principal != principal || !knownStatus(r.Status) {
		return Request{}, 0, errors.New("access requests: accounts answered with an access request that is malformed or not this principal's")
	}
	r.Raw, r.ContentType = raw, resp.Header.Get("Content-Type")
	return r, resp.StatusCode, nil
}

func knownStatus(s string) bool {
	switch s {
	case StatusPending, StatusApproved, StatusDenied, StatusExpired, StatusRefused:
		return true
	}
	return false
}

// CreateRequest is CreateRequest with the options and HTTP client of the installed cache.
func (l *Live) CreateRequest(ctx context.Context, principal string, body RequestBody) (Request, int, error) {
	o, err := l.requestOptions()
	if err != nil {
		return Request{}, 0, err
	}
	return CreateRequest(ctx, o, principal, body)
}

// GetRequest is GetRequest with the options and HTTP client of the installed cache.
func (l *Live) GetRequest(ctx context.Context, principal, id string) (Request, int, error) {
	o, err := l.requestOptions()
	if err != nil {
		return Request{}, 0, err
	}
	return GetRequest(ctx, o, principal, id)
}

// requestOptions are the installed cache's options with its own client, so a request reuses the
// connections and redirect refusal the grants loads use.
func (l *Live) requestOptions() (Options, error) {
	c := l.cur.Load()
	if c == nil {
		return Options{}, errors.New("access requests: this node has no access block")
	}
	o := c.o
	o.HTTP = c.client
	return o, nil
}

// RefreshSoon asks the installed cache's refresher for a load now, beside its schedule. Asks
// that arrive while one is waiting or running coalesce into one more load; with no cache, or
// no refresher running, it does nothing.
func (l *Live) RefreshSoon() {
	if c := l.cur.Load(); c != nil {
		c.RefreshSoon()
	}
}

// ApprovalFloor is the least time between two grant loads an approval asks for: a burst of
// approved reads costs accounts at most one extra load, and the regular refresh covers the rest.
const ApprovalFloor = 10 * time.Second

// ApplyApproval follows an approved request whose grant is grantID ("" when accounts named none):
// when principal's grants already hold it nothing happens; otherwise the installed cache is asked
// to load now, unless the last load, or the last load an approval asked for, is younger than
// ApprovalFloor. It reports whether a load was asked for.
func (l *Live) ApplyApproval(principal, grantID string) bool {
	c := l.cur.Load()
	return c != nil && c.applyApproval(principal, grantID)
}

func (c *Cache) applyApproval(principal, grantID string) bool {
	now := c.o.Now()
	if l := c.cur.Load(); l != nil {
		if grantID != "" && l.snap.holds(principal, "grant:"+grantID) {
			return false
		}
		if now.Sub(l.at) < ApprovalFloor {
			return false
		}
	}
	for {
		last := c.lastAsk.Load()
		if last != 0 && now.Sub(time.Unix(0, last)) < ApprovalFloor {
			return false
		}
		if c.lastAsk.CompareAndSwap(last, now.UnixNano()) {
			break
		}
	}
	c.RefreshSoon()
	return true
}

// holds reports whether principal has a grant from source in this snapshot.
func (s Snapshot) holds(principal, source string) bool {
	for _, g := range s.Principals[principal].Grants {
		if g.Source == source {
			return true
		}
	}
	return false
}

// RefreshSoon asks Run for a load now. At most one ask waits; Run makes one load at a time.
func (c *Cache) RefreshSoon() {
	select {
	case c.soon <- struct{}{}:
	default:
	}
}

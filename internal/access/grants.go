// Package access is the grant model: what the accounts service says each agent may do on the
// outside systems (forge, github), as listAccessGrants publishes it, and the one rule that
// decides whether a principal holds a verb on a repository. It does no I/O; a cache, the verb
// of a request and the broker's wiring live in other packages.
package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Verb is what a grant lets a principal do. Verbs nest: propose includes comment includes read.
// publish and admin include nothing.
type Verb string

const (
	Read    Verb = "read"
	Comment Verb = "comment"
	Propose Verb = "propose"
	Publish Verb = "publish"
	Admin   Verb = "admin"
)

// MaxPrincipals is the endpoint's cap: one response carries at most this many principals.
const MaxPrincipals = 200

// Grant is one entry of a principal's reach. Resource is an exact "owner/repo" or "owner/*".
type Grant struct {
	System, Resource string
	Verbs            []Verb
	ExpiresAt        *time.Time
	Source           string
}

// Principal is one agent as accounts describes it. Status is active, suspended or unknown;
// only an active principal has grants or accounts.
type Principal struct {
	ID, Status string
	Accounts   map[string]string
	Grants     []Grant
}

// Snapshot is one listAccessGrants answer. PolicyVersion is 0 when the workspace has no policy.
type Snapshot struct {
	PolicyVersion int
	GeneratedAt   time.Time
	Principals    map[string]Principal
}

var (
	principalID = regexp.MustCompile(`^prn_[0-9a-f]{20}$`)
	systemName  = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	sourceName  = regexp.MustCompile(`^(post|grant):[a-z][a-z0-9-]{0,62}$`)
	utcTime     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$`)
)

type wireResponse struct {
	PolicyVersion *int             `json:"policyVersion"`
	GeneratedAt   *string          `json:"generatedAt"`
	Principals    *[]wirePrincipal `json:"principals"`
}

type wirePrincipal struct {
	Principal *string            `json:"principal"`
	Status    *string            `json:"status"`
	Accounts  map[string]*string `json:"accounts"`
	Grants    *[]wireGrant       `json:"grants"`
}

type wireGrant struct {
	System    *string         `json:"system"`
	Resource  *string         `json:"resource"`
	Verbs     *[]string       `json:"verbs"`
	ExpiresAt json.RawMessage `json:"expiresAt"`
	Source    *string         `json:"source"`
}

// ParseResponse reads the 200 body of listAccessGrants, refusing what treaty's schema refuses:
// an unknown verb, a missing field, a malformed principal id, a resource with a stray `*`, more
// than MaxPrincipals principals, grants or accounts on a principal that is not active.
func ParseResponse(body []byte) (Snapshot, error) {
	var w wireResponse
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&w); err != nil {
		return Snapshot{}, fmt.Errorf("access grants: %w", err)
	}
	if w.GeneratedAt == nil || !utcTime.MatchString(*w.GeneratedAt) {
		return Snapshot{}, errors.New("access grants: generatedAt missing or not UTC")
	}
	gen, err := time.Parse(time.RFC3339Nano, *w.GeneratedAt)
	if err != nil {
		return Snapshot{}, fmt.Errorf("access grants: generatedAt: %w", err)
	}
	if w.Principals == nil {
		return Snapshot{}, errors.New("access grants: principals missing")
	}
	if len(*w.Principals) > MaxPrincipals {
		return Snapshot{}, fmt.Errorf("access grants: %d principals, more than %d", len(*w.Principals), MaxPrincipals)
	}
	s := Snapshot{GeneratedAt: gen, Principals: make(map[string]Principal, len(*w.Principals))}
	if w.PolicyVersion != nil {
		s.PolicyVersion = *w.PolicyVersion
	}
	for i := range *w.Principals {
		p, err := convertPrincipal((*w.Principals)[i])
		if err != nil {
			return Snapshot{}, err
		}
		s.Principals[p.ID] = p
	}
	return s, nil
}

func convertPrincipal(w wirePrincipal) (Principal, error) {
	if w.Principal == nil || !principalID.MatchString(*w.Principal) {
		return Principal{}, errors.New("access grants: a principal id is missing or malformed")
	}
	id := *w.Principal
	if w.Status == nil || w.Grants == nil || w.Accounts == nil {
		return Principal{}, fmt.Errorf("access grants: %s: a field is missing", id)
	}
	p := Principal{ID: id, Status: *w.Status, Accounts: map[string]string{}}
	switch p.Status {
	case "active":
	case "suspended", "unknown":
		if len(*w.Grants) > 0 || len(w.Accounts) > 0 {
			return Principal{}, fmt.Errorf("access grants: %s: %s with grants or accounts", id, p.Status)
		}
	default:
		return Principal{}, fmt.Errorf("access grants: %s: status %q", id, p.Status)
	}
	for sys, acct := range w.Accounts {
		if !validSystem(sys) || acct == nil || *acct == "" || len(*acct) > 128 {
			return Principal{}, fmt.Errorf("access grants: %s: bad account entry %q", id, sys)
		}
		p.Accounts[sys] = *acct
	}
	for _, wg := range *w.Grants {
		g, err := convertGrant(wg)
		if err != nil {
			return Principal{}, fmt.Errorf("access grants: %s: %w", id, err)
		}
		p.Grants = append(p.Grants, g)
	}
	return p, nil
}

func validSystem(s string) bool { return len(s) >= 1 && len(s) <= 64 && systemName.MatchString(s) }

func convertGrant(w wireGrant) (Grant, error) {
	if w.System == nil || w.Resource == nil || w.Verbs == nil || len(w.ExpiresAt) == 0 || w.Source == nil {
		return Grant{}, errors.New("a grant field is missing")
	}
	g := Grant{System: *w.System, Resource: *w.Resource, Source: *w.Source}
	if !validSystem(g.System) {
		return Grant{}, fmt.Errorf("system %q", g.System)
	}
	if !validResource(g.Resource) {
		return Grant{}, fmt.Errorf("resource %q", g.Resource)
	}
	if !sourceName.MatchString(g.Source) {
		return Grant{}, fmt.Errorf("source %q", g.Source)
	}
	if n := len(*w.Verbs); n < 1 || n > 5 {
		return Grant{}, fmt.Errorf("%d verbs", n)
	}
	seen := map[Verb]bool{}
	for _, v := range *w.Verbs {
		if Implied(Verb(v)) == nil || seen[Verb(v)] {
			return Grant{}, fmt.Errorf("verb %q unknown or repeated", v)
		}
		seen[Verb(v)] = true
		g.Verbs = append(g.Verbs, Verb(v))
	}
	if string(w.ExpiresAt) != "null" {
		var e string
		if err := json.Unmarshal(w.ExpiresAt, &e); err != nil {
			return Grant{}, fmt.Errorf("expiresAt: %w", err)
		}
		if !utcTime.MatchString(e) {
			return Grant{}, fmt.Errorf("expiresAt %q is not UTC", e)
		}
		t, err := time.Parse(time.RFC3339Nano, e)
		if err != nil {
			return Grant{}, fmt.Errorf("expiresAt: %w", err)
		}
		g.ExpiresAt = &t
	} else if strings.HasPrefix(g.Source, "grant:") {
		return Grant{}, errors.New("an individual grant with no expiry")
	}
	return g, nil
}

// validResource is treaty's `^[^*]+(\/\*)?$` within 512 bytes.
func validResource(r string) bool {
	if len(r) == 0 || len(r) > 512 {
		return false
	}
	return !strings.Contains(strings.TrimSuffix(r, "/*"), "*") && strings.TrimSuffix(r, "/*") != ""
}

// Implied lists the verbs v includes, v first; nil for a string that is not a verb.
func Implied(v Verb) []Verb {
	switch v {
	case Read:
		return []Verb{Read}
	case Comment:
		return []Verb{Comment, Read}
	case Propose:
		return []Verb{Propose, Comment, Read}
	case Publish, Admin:
		return []Verb{v}
	}
	return nil
}

func (g Grant) holds(want Verb) bool {
	for _, have := range g.Verbs {
		for _, v := range Implied(have) {
			if v == want {
				return true
			}
		}
	}
	return false
}

// matches applies the contract's rule: an exact owner/repo always matches; owner/* matches every
// repo of owner except a closed one. Both compare case-insensitively.
func (g Grant) matches(repo string, closed bool) bool {
	if owner, ok := strings.CutSuffix(g.Resource, "/*"); ok {
		o, _, found := strings.Cut(repo, "/")
		return found && !closed && strings.EqualFold(o, owner) && strings.Count(repo, "/") == 1
	}
	return strings.EqualFold(g.Resource, repo)
}

// Allows reports whether p holds verb on system/repo at now, and the Source of the grant that
// allows it. closed is the repo's agents-closed mark. Only an active principal is allowed
// anything; an expired grant (ExpiresAt <= now) never allows.
func (p Principal) Allows(system, repo string, verb Verb, closed bool, now time.Time) (source string, ok bool) {
	if p.Status != "active" {
		return "", false
	}
	for _, g := range p.Grants {
		if g.System != system || (g.ExpiresAt != nil && !g.ExpiresAt.After(now)) {
			continue
		}
		if g.holds(verb) && g.matches(repo, closed) {
			return g.Source, true
		}
	}
	return "", false
}

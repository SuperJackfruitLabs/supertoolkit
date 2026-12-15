package policy

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// AccessCredential is the store key of the accounts `svc_` credential. It is
// reserved: a service cannot be named "access".
const AccessCredential = "access"

// SystemForge is the one system a service can be governed as.
const SystemForge = "forge"

const (
	maxPrincipals  = 200
	defaultRefresh = 60 * time.Second
	defaultMaxAge  = 15 * time.Minute
)

var principalID = regexp.MustCompile(`^prn_[0-9a-f]{20}$`)

// Access is the `access:` block: where the per-agent grants are read from and
// for which principals.
type Access struct {
	Accounts   string
	Principals []string
	Refresh    time.Duration
	MaxAge     time.Duration
	// Requests lets this node's agents ask accounts for access through the broker
	// (`stk access request`); off unless set.
	Requests bool
}

// accessFile mirrors the on-disk `access:` block.
type accessFile struct {
	Accounts   string   `yaml:"accounts"`
	Principals []string `yaml:"principals"`
	Refresh    string   `yaml:"refresh"`
	MaxAge     string   `yaml:"max_age"`
	Requests   bool     `yaml:"requests"`
}

// Access is the parsed `access:` block, nil when the file has none.
func (c *Config) Access() *Access {
	if c.access == nil {
		return nil
	}
	a := *c.access
	a.Principals = append([]string(nil), a.Principals...)
	return &a
}

// System is the access system a service is governed by, "" when it is not.
func (s Service) System() string { return s.system }

func buildAccess(af *accessFile) (*Access, error) {
	if af == nil {
		return nil, nil
	}
	if err := checkAccountsURL(af.Accounts); err != nil {
		return nil, err
	}
	n := len(af.Principals)
	if n == 0 {
		return nil, fmt.Errorf("access: principals is required: name at least one principal (prn_ and 20 hex digits)")
	}
	if n > maxPrincipals {
		return nil, fmt.Errorf("access: %d principals, at most %d allowed", n, maxPrincipals)
	}
	seen := map[string]bool{}
	for _, p := range af.Principals {
		if !principalID.MatchString(p) {
			return nil, fmt.Errorf("access: principal %q is not a principal id: want prn_ followed by 20 lowercase hex digits", p)
		}
		if seen[p] {
			return nil, fmt.Errorf("access: principal %q is listed twice", p)
		}
		seen[p] = true
	}
	refresh, err := accessDuration("refresh", af.Refresh, defaultRefresh)
	if err != nil {
		return nil, err
	}
	maxAge, err := accessDuration("max_age", af.MaxAge, defaultMaxAge)
	if err != nil {
		return nil, err
	}
	if maxAge < refresh {
		return nil, fmt.Errorf("access: max_age %s is shorter than refresh %s: grants would age out before they are refreshed", maxAge, refresh)
	}
	return &Access{
		Accounts: strings.TrimRight(af.Accounts, "/"), Principals: append([]string(nil), af.Principals...),
		Refresh: refresh, MaxAge: maxAge, Requests: af.Requests,
	}, nil
}

// accessDuration reads a Go duration. Absent or zero means the default; a
// negative or unreadable one is refused.
func accessDuration(key, v string, def time.Duration) (time.Duration, error) {
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("access: %s %q is not a duration such as 60s or 15m", key, v)
	}
	if d < 0 {
		return 0, fmt.Errorf("access: %s %s must be positive", key, v)
	}
	if d == 0 {
		return def, nil
	}
	return d, nil
}

// checkAccountsURL wants https, or plain http only for the loopback address a
// local test double listens on.
func checkAccountsURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("access: accounts is required: the https address of the accounts service")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("access: accounts %q is not a URL", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("access: accounts %q must be a plain address with no credentials, query or fragment", raw)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && u.Hostname() == "127.0.0.1":
		return nil
	}
	return fmt.Errorf("access: accounts %q must be https (plain http is accepted only for http://127.0.0.1)", raw)
}

// checkSystem validates one service's `system:` against what the service is.
func checkSystem(name, kind, system string, repos int, hasAccess bool) error {
	switch {
	case system != SystemForge:
		return fmt.Errorf("service %q: unknown system %q: want %s", name, system, SystemForge)
	case kind != "forge":
		return fmt.Errorf("service %q: system applies only to a `kind: forge` service", name)
	case !hasAccess:
		return fmt.Errorf("service %q: system needs an access: block in the policy file to read grants from", name)
	case repos > 0:
		return fmt.Errorf("service %q: a service with system set takes its repositories from grants: remove repositories", name)
	}
	return nil
}

// checkSystems refuses a second governed service for one system.
func checkSystems(path string, cfg *Config) error {
	by := map[string]string{}
	for _, name := range cfg.Services() {
		s := cfg.services[name]
		if s.system == "" {
			continue
		}
		if other, taken := by[s.system]; taken {
			return fmt.Errorf("%s: services %q and %q are both governed as system %q: at most one service per system", path, other, name, s.system)
		}
		by[s.system] = name
	}
	return nil
}

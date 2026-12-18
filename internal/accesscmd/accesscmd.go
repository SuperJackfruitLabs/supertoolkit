// Package accesscmd is `stk access request` and `stk access status`: an agent asks accounts for
// access, and reads the answer, through the broker in front of it. The broker names the agent
// from its placeholder and holds the only accounts credential; this command holds none.
package accesscmd

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
)

// Exit codes.
const (
	ExitGranted = 0 // approved, or already granted
	ExitUsage   = 2 // usage, environment or transport
	ExitPending = 3 // a person has not decided yet
	ExitNo      = 4 // denied, expired or refused
)

const (
	host         = "stk.invalid"
	requestsPath = "/v1/access/requests"
	pollEvery    = 5 * time.Second
	usageText    = `usage: stk access request --resource <owner/repo> --verb <v> [--verb <v>] --reason <text> --card <ref> --for <N>h
                          [--system forge] [--wait] [--timeout 10m] [--json]
       stk access status <acr_id> [--json]`
)

var (
	placeholder = regexp.MustCompile(`^stk:ref:[a-z0-9-]+:v1:(prn_[0-9a-f]{20})$`)
	systemName  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	verbs       = map[string]bool{"read": true, "comment": true, "propose": true, "publish": true, "admin": true}
)

// caVars are the variables the broker gives a child for its CA, in the order they are tried.
var caVars = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}

// Command runs `stk access <args>` and returns its exit code.
func Command(args []string) int {
	return run(args, os.Environ(), os.Stdout, os.Stderr, pollEvery)
}

type failure struct {
	code int
	msg  string
}

func (f *failure) Error() string { return f.msg }

func fail(code int, format string, a ...any) error {
	return &failure{code: code, msg: fmt.Sprintf(format, a...)}
}

func run(args, env []string, out, errw io.Writer, poll time.Duration) int {
	code, err := dispatch(args, env, out, poll)
	if err != nil {
		var f *failure
		if !errors.As(err, &f) {
			f = &failure{code: ExitUsage, msg: err.Error()}
		}
		fmt.Fprintln(errw, "stk access: "+f.msg)
		return f.code
	}
	return code
}

func dispatch(args, env []string, out io.Writer, poll time.Duration) (int, error) {
	if len(args) == 0 {
		return 0, fail(ExitUsage, "%s", usageText)
	}
	switch args[0] {
	case "request":
		a, err := parseRequest(args[1:])
		if err != nil {
			return 0, err
		}
		c, err := newClient(env)
		if err != nil {
			return 0, err
		}
		return a.do(c, out, poll)
	case "status":
		id, asJSON, err := parseStatus(args[1:])
		if err != nil {
			return 0, err
		}
		c, err := newClient(env)
		if err != nil {
			return 0, err
		}
		r, err := c.get(id)
		if err != nil {
			return 0, err
		}
		return report(out, r, asJSON), nil
	}
	return 0, fail(ExitUsage, "unknown subcommand %q\n%s", args[0], usageText)
}

type ask struct {
	system, resource, reason, card string
	verbs                          []string
	hours                          int
	wait, asJSON                   bool
	timeout                        time.Duration
}

func parseRequest(args []string) (*ask, error) {
	a := &ask{system: "forge", timeout: 10 * time.Minute}
	for i := 0; i < len(args); i++ {
		name, val, hasVal := strings.Cut(args[i], "=")
		takes := func() (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fail(ExitUsage, "%s needs a value\n%s", name, usageText)
			}
			i++
			return args[i], nil
		}
		var err error
		switch name {
		case "--resource":
			a.resource, err = takes()
		case "--verb":
			var v string
			if v, err = takes(); err == nil {
				a.verbs = append(a.verbs, v)
			}
		case "--reason":
			a.reason, err = takes()
		case "--card":
			a.card, err = takes()
		case "--system":
			a.system, err = takes()
		case "--for":
			var v string
			if v, err = takes(); err == nil {
				n, cut := strings.CutSuffix(v, "h")
				if a.hours, err = strconv.Atoi(n); !cut || err != nil {
					err = fail(ExitUsage, "--for %q: want whole hours, such as 24h", v)
				}
			}
		case "--timeout":
			var v string
			if v, err = takes(); err == nil {
				if a.timeout, err = time.ParseDuration(v); err != nil || a.timeout <= 0 {
					err = fail(ExitUsage, "--timeout %q: want a duration such as 10m", v)
				}
			}
		case "--wait":
			a.wait = true
		case "--json":
			a.asJSON = true
		default:
			return nil, fail(ExitUsage, "unknown argument %q\n%s", args[i], usageText)
		}
		if err != nil {
			return nil, err
		}
	}
	return a, a.check()
}

func (a *ask) check() error {
	switch {
	case a.resource == "" || len(a.verbs) == 0 || a.reason == "" || a.card == "" || a.hours == 0:
		return fail(ExitUsage, "--resource, --verb, --reason, --card and --for are required\n%s", usageText)
	case strings.Contains(a.resource, "*") || strings.Count(a.resource, "/") != 1 || strings.HasPrefix(a.resource, "/") || strings.HasSuffix(a.resource, "/"):
		return fail(ExitUsage, "--resource %q: name one repository as owner/repo; a wildcard is never requestable", a.resource)
	case !systemName.MatchString(a.system):
		return fail(ExitUsage, "--system %q is not a system name", a.system)
	case a.hours < 1 || a.hours > 720:
		return fail(ExitUsage, "--for %dh: want 1h to 720h", a.hours)
	case len(a.reason) > 500 || len(a.card) > 200:
		return fail(ExitUsage, "--reason is at most 500 characters and --card at most 200")
	}
	seen := map[string]bool{}
	for _, v := range a.verbs {
		if !verbs[v] {
			return fail(ExitUsage, "--verb %q: want read, comment, propose, publish or admin", v)
		}
		if (v == "publish" || v == "admin") && (a.system == "forge" || a.system == "github") {
			return fail(ExitUsage, "--verb %s is never granted on %s: a person does that in the forge itself", v, a.system)
		}
		seen[v] = true
	}
	a.verbs = a.verbs[:0]
	for v := range seen {
		a.verbs = append(a.verbs, v)
	}
	sort.Strings(a.verbs)
	return nil
}

// requestKey makes a repeated command the same request: the agent, what it asks for and the card.
// The resource is lowercased here only, as accounts compares repositories; the body keeps the
// agent's spelling.
func requestKey(principal string, a *ask) string {
	// The fields accounts compares when it replays a key; any other difference is a conflict there.
	parts := []string{principal, a.system, strings.ToLower(a.resource), strings.Join(a.verbs, ","), a.reason, a.card,
		strconv.Itoa(a.hours)}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "cli-" + hex.EncodeToString(sum[:])[:32]
}

func (a *ask) do(c *client, out io.Writer, poll time.Duration) (int, error) {
	body, _ := json.Marshal(access.RequestBody{RequestKey: requestKey(c.principal, a), System: a.system,
		Resource: a.resource, Verbs: a.verbs, Reason: a.reason, Card: a.card, DurationHours: a.hours})
	r, err := c.call(http.MethodPost, requestsPath, body)
	if err != nil {
		return 0, err
	}
	deadline := time.Now().Add(a.timeout)
	for a.wait && r.Status == access.StatusPending && time.Now().Before(deadline) {
		time.Sleep(min(poll, time.Until(deadline)))
		if r, err = c.get(r.ID); err != nil {
			return 0, err
		}
	}
	return report(out, r, a.asJSON), nil
}

func parseStatus(args []string) (string, bool, error) {
	id, asJSON := "", false
	for _, a := range args {
		switch {
		case a == "--json":
			asJSON = true
		case id == "" && !strings.HasPrefix(a, "-"):
			id = a
		default:
			return "", false, fail(ExitUsage, "unknown argument %q\n%s", a, usageText)
		}
	}
	if !access.RequestID.MatchString(id) {
		return "", false, fail(ExitUsage, "want a request id, acr_ and 16 hex digits\n%s", usageText)
	}
	return id, asJSON, nil
}

// answer is accounts' answer: a request, or already_granted.
type answer struct {
	access.Request
	granted *grantHeld
}

type grantHeld struct {
	Source    string  `json:"source"`
	ExpiresAt *string `json:"expiresAt"`
}

// report prints one line, or the body with --json, and returns the exit code.
func report(out io.Writer, a answer, asJSON bool) int {
	if asJSON {
		fmt.Fprintln(out, strings.TrimSpace(string(a.Raw)))
	}
	if a.granted != nil {
		until := "no expiry"
		if a.granted.ExpiresAt != nil {
			until = "until " + *a.granted.ExpiresAt
		}
		if !asJSON {
			fmt.Fprintf(out, "already granted (%s, %s)\n", a.granted.Source, until)
		}
		return ExitGranted
	}
	line, code := describe(a.Request)
	if !asJSON {
		fmt.Fprintln(out, line)
	}
	return code
}

func describe(r access.Request) (string, int) {
	switch r.Status {
	case access.StatusPending:
		return fmt.Sprintf("pending %s — a person must decide by %s; nothing has changed yet", r.ID, r.DecideBy), ExitPending
	case access.StatusApproved:
		until := ""
		if r.Grant != nil && r.Grant.ExpiresAt != "" {
			until = " until " + r.Grant.ExpiresAt
		}
		return fmt.Sprintf("approved %s — %s on %s%s; this broker applies it within a minute, the forge within five",
			r.ID, strings.Join(r.Verbs, ", "), r.Resource, until), ExitGranted
	case access.StatusDenied:
		by := "a person"
		if r.DecidedBy != nil {
			by = r.DecidedBy.Label
		}
		return fmt.Sprintf("denied %s by %s", r.ID, by), ExitNo
	case access.StatusExpired:
		return fmt.Sprintf("expired %s — nobody decided; ask again only if the card still needs it", r.ID), ExitNo
	}
	refusal := ""
	if r.Refusal != nil {
		refusal = *r.Refusal
	}
	return fmt.Sprintf("refused %s — %s", r.ID, refusal), ExitNo
}

func knownStatus(s string) bool {
	switch s {
	case access.StatusPending, access.StatusApproved, access.StatusDenied, access.StatusExpired, access.StatusRefused:
		return true
	}
	return false
}

// client reaches the broker's own host through the proxy the environment names.
type client struct {
	http        *http.Client
	principal   string
	placeholder string
	proxyKey    string
}

func lookup(env []string, name string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}

func newClient(env []string) (*client, error) {
	c := &client{}
	found := map[string]string{}
	for _, kv := range env {
		_, v, _ := strings.Cut(kv, "=")
		if m := placeholder.FindStringSubmatch(v); m != nil {
			if _, dup := found[m[1]]; !dup {
				found[m[1]] = v
			}
		}
	}
	switch len(found) {
	case 0:
		return nil, fail(ExitUsage, "no per-agent placeholder in the environment; load the broker settings first")
	case 1:
		for p, v := range found {
			c.principal, c.placeholder = p, v
		}
	default:
		names := make([]string, 0, len(found))
		for p := range found {
			names = append(names, p)
		}
		sort.Strings(names)
		return nil, fail(ExitUsage, "the environment names more than one agent (%s); run as one", strings.Join(names, ", "))
	}
	raw := lookup(env, "HTTPS_PROXY")
	if raw == "" {
		raw = lookup(env, "https_proxy")
	}
	proxy, err := url.Parse(raw)
	if raw == "" || err != nil || proxy.Host == "" {
		// Never a direct connection: the broker is the only way to accounts.
		return nil, fail(ExitUsage, "no usable HTTPS_PROXY in the environment; load the broker settings first")
	}
	if pw, ok := proxy.User.Password(); ok {
		c.proxyKey = pw
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	for _, name := range caVars {
		if path := lookup(env, name); path != "" {
			pem, err := os.ReadFile(path) //nolint:gosec // the CA file the broker named
			if err != nil {
				return nil, fail(ExitUsage, "%s: the broker's CA could not be read", name)
			}
			pool, perr := x509.SystemCertPool()
			if perr != nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fail(ExitUsage, "%s holds no certificate", name)
			}
			tlsConf.RootCAs = pool
			break
		}
	}
	c.http = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxy), TLSClientConfig: tlsConf, ForceAttemptHTTP2: true}}
	return c, nil
}

func (c *client) get(id string) (answer, error) {
	return c.call(http.MethodGet, requestsPath+"/"+id, nil)
}

func (c *client) call(method, path string, body []byte) (answer, error) {
	var rd io.Reader
	if body != nil {
		rd = strings.NewReader(string(body))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+host+path, rd)
	if err != nil {
		return answer{}, fail(ExitUsage, "the request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+c.placeholder)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		msg := err.Error()
		if c.proxyKey != "" {
			msg = strings.ReplaceAll(msg, c.proxyKey, "***")
		}
		return answer{}, fail(ExitUsage, "the broker could not be reached: %s", msg)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return answer{}, fail(ExitUsage, "the answer could not be read")
	}
	return decode(resp.StatusCode, raw)
}

// decode reads the broker's answer: a request, already_granted, or a refusal and its exit code.
func decode(code int, raw []byte) (answer, error) {
	if code == http.StatusOK || code == http.StatusCreated {
		var r access.Request
		if json.Unmarshal(raw, &r) != nil || !access.RequestID.MatchString(r.ID) || !knownStatus(r.Status) {
			return answer{}, fail(ExitUsage, "the answer is not an access request")
		}
		r.Raw = raw
		return answer{Request: r}, nil
	}
	var e struct {
		Error string     `json:"error"`
		Grant *grantHeld `json:"grant"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error == "already_granted" && e.Grant != nil {
		return answer{Request: access.Request{Raw: raw}, granted: e.Grant}, nil
	}
	text := strings.TrimSpace(string(raw))
	if e.Error != "" {
		text = e.Error
	}
	if len(text) > 300 {
		text = text[:300]
	}
	switch code {
	case http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		return answer{}, fail(ExitNo, "refused (%d): %s", code, text)
	}
	return answer{}, fail(ExitUsage, "%d: %s", code, text)
}

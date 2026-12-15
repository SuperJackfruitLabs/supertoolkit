// Package broker runs the egress proxy that owns credentials.
//
// Clients reach it with HTTPS_PROXY and a placeholder where their token would
// be. For hosts named in policy the broker terminates TLS, substitutes the real
// credential, and forwards upstream. Every other host is tunnelled with CONNECT
// and never opened.
package broker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/catalog"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/egress"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/rules"
)

// SecretSource hands the broker a credential for one service. It is the only
// inbound path for a secret, and it is never exposed to a caller. principal is
// "" for the shared credential; for a service governed by grants it names the
// agent, whose own credential is used when it has one, the shared one otherwise.
type SecretSource func(service, principal string) (string, error)

// Stats are the broker's own counters. They are the authoritative record of what
// happened: a client's status code cannot distinguish a bypass from a bad
// credential, so assertions belong here.
type Stats struct {
	Intercept, Tunnel, Swap, H2, H1, Refused, Denied int64
}

// Record is one audited effect. It carries fingerprints, never a secret.
type Record struct {
	When     time.Time
	Service  string
	Host     string
	Method   string
	Path     string
	Proto    string
	Injected string
	AuthzFP  string
	Status   string
	// Rule names the rule that decided the request: the local rule that denied or allowed it, or,
	// on a service governed by grants, the access rule that refused it.
	Rule string
	// Refs are a push's refs as each was decided, "<ref> allow" or "<ref> <rule id>".
	Refs []string
	// Labels are the service's operator-set audit labels, from the same
	// policy snapshot that decided the request.
	Labels map[string]string
	// Kind is "" for a brokered service request, KindEgress for a request to a
	// host outside policy that egress decided, KindTunnel for one tunnelled
	// with no egress to decide it.
	Kind string
	// Addr is the address actually dialled for an egress decision: the
	// evidence that what was decided is what was connected to.
	Addr string
	// Principal is the agent a request to a service governed by grants named,
	// and PolicyVersion the version of the grants that decided it.
	Principal     string
	PolicyVersion int
	// AccessRule is the grants' decision (access:<source>, access:identity or the refusal's id)
	// for a request the local rules allowed on a governed service; Rule keeps the local rule.
	AccessRule string
}

// Record kinds.
const (
	KindEgress = "egress"
	KindTunnel = "tunnel"
)

// Broker is the egress proxy.
type Broker struct {
	// snap is the policy in force: the config and the host map built from it,
	// replaced whole by Reload and never mutated. See snapshot.
	snap atomic.Pointer[snapshot]
	// extra are Options.Intercept, re-applied on every Reload.
	extra []string
	ca    *CA
	src   SecretSource
	log   *slog.Logger

	// upstream talks to the real provider. Injectable so tests can point it at
	// a local server and trust a test CA.
	upstream *http.Transport
	// dial opens tunnels for hosts outside policy. Injectable for the same reason.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// resolve looks up a host outside policy for an egress decision.
	resolve egress.Resolver

	intercept, tunnel, swap, h2, h1, refused, denied atomic.Int64

	auditMu sync.Mutex
	audit   []Record

	observer Observer
	// access decides services governed by grants; nil is standalone.
	access AccessDecider

	// proxyKey gates use of the broker. Never logged, recorded or returned.
	proxyKey string
	// identityKey is the secret each fronted server's own proxy credential is derived from. It
	// is never the proxy key and never leaves the broker: a client holding it could mint any
	// identity.
	identityKey []byte
}

// Options configure a broker. Only cfg, ca and src are required.
type Options struct {
	Config   *policy.Config
	CA       *CA
	Secrets  SecretSource
	Logger   *slog.Logger
	Upstream *http.Transport
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	// Resolve looks hostnames up for egress decisions; nil is the system
	// resolver. Injectable so tests can make a name resolve anywhere.
	Resolve egress.Resolver
	// Intercept are extra hostnames to terminate TLS for, beyond the ones the
	// configured services declare. They are mapped to the first configured
	// service, so its placement and auth scheme apply.
	//
	// This exists for `stk doctor --probe`, which must drive a real request
	// through a real broker at a hostname that can never resolve — a .invalid
	// name, so that a client failing DNS proves it bypassed the proxy. Every
	// other caller leaves it empty, and the set of intercepted hosts stays
	// exactly what policy declares.
	Intercept []string
	// Observer receives every effect for durable recording. It is an interface
	// rather than a *ledger.Ledger so the broker owns no storage decision and
	// its tests need no filesystem: the mapping from a wire record to an audit
	// entry happens at the edge, where the catalogue is already in hand.
	Observer Observer
	// ProxyKey, when set, is required from every caller as
	// Proxy-Authorization: Basic base64("stk:"+key). It gates use of the
	// broker only: it is not a service credential, never unlocks a secret, and
	// is never logged or recorded. Empty means no authentication.
	ProxyKey string
	// IdentityKey is the secret the per-server proxy credentials are derived from
	// (ServerProxyKey). It must be one no client is ever given, and so never the proxy key.
	// Empty means a random one for this broker's lifetime: a server's credential then stops
	// working when the broker restarts.
	IdentityKey string
	// Access decides requests to a service governed by grants (`system:`): the
	// agent the placeholder names, and its grants. Nil is standalone, today's
	// behaviour; a governed service is then refused, never forwarded.
	Access AccessDecider
}

// ProxyURL is the proxy address a caller uses when ProxyKey is set.
func ProxyURL(addr, key string) string {
	return (&url.URL{Scheme: "http", User: url.UserPassword("stk", key), Host: addr}).String()
}

// Observer is told about each effect as it completes.
//
// It is called on the request path, so an implementation that blocks delays a
// request. Writing one append-only line does not; anything slower should buffer.
type Observer interface {
	Observe(Record)
}

// New builds a broker.
func New(o Options) (*Broker, error) {
	if o.Config == nil || o.CA == nil || o.Secrets == nil {
		return nil, fmt.Errorf("broker: Config, CA and Secrets are all required")
	}
	b := &Broker{
		ca: o.CA, src: o.Secrets,
		log:      o.Logger,
		observer: o.Observer,
		access:   o.Access,
		proxyKey: o.ProxyKey,
		upstream: o.Upstream,
		dial:     o.Dial,
		resolve:  o.Resolve,
		extra:    append([]string(nil), o.Intercept...),
	}
	if b.log == nil {
		b.log = slog.New(slog.DiscardHandler)
	}
	b.identityKey = []byte(o.IdentityKey)
	if len(b.identityKey) == 0 {
		b.identityKey = make([]byte, 32)
		if _, err := rand.Read(b.identityKey); err != nil {
			return nil, fmt.Errorf("broker: no identity key: %w", err)
		}
	}
	if b.upstream == nil {
		b.upstream = &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	if b.dial == nil {
		d := &net.Dialer{Timeout: 15 * time.Second}
		b.dial = d.DialContext
	}
	if b.resolve == nil {
		b.resolve = egress.DefaultResolver
	}
	snap, err := b.build(o.Config)
	if err != nil {
		return nil, err
	}
	b.snap.Store(snap)
	return b, nil
}

// snapshot is one policy, immutable once stored. A request reads it once and
// decides everything — which service, its rules, its labels — from that one
// value, so a reload can never give a single request a mix of two policies.
type snapshot struct {
	cfg    *policy.Config
	byHost map[string]*policy.Service
	routes map[string][]*policy.Service
	// extra are the Options.Intercept hosts, which stand in for a service's own host.
	extra map[string]bool
}

// catalogHost is the host svc's capabilities are matched against for a request to host: host
// itself, or the service's primary host when host is an extra intercepted name standing in for it.
func (s *snapshot) catalogHost(svc *policy.Service, host string) string {
	if s.extra[host] {
		return svc.Entry().Host
	}
	return host
}

// build makes a snapshot from cfg, including the extra intercepted hosts.
func (b *Broker) build(cfg *policy.Config) (*snapshot, error) {
	s := &snapshot{cfg: cfg, byHost: map[string]*policy.Service{}, routes: map[string][]*policy.Service{}}
	for _, name := range cfg.Services() {
		svc, _ := cfg.Service(name)
		// Native-only credentials must never enter any agent-facing route.
		if svc.NativeOnly() {
			continue
		}
		for _, h := range svc.Entry().Hosts() {
			for _, existing := range s.routes[h] {
				for _, left := range existing.Entry().Capabilities {
					for _, right := range svc.Entry().Capabilities {
						if strings.EqualFold(left.Method, right.Method) && left.Path == right.Path {
							return nil, fmt.Errorf("broker: services %s and %s ambiguously share %s %s on %s", existing.Name, svc.Name, left.Method, left.Path, h)
						}
					}
				}
			}
			s.routes[h] = append(s.routes[h], svc)
			if len(s.routes[h]) == 1 {
				s.byHost[h] = svc
			} else {
				s.byHost[h] = nil
			}
		}
	}
	if len(b.extra) > 0 {
		names := cfg.Services()
		if len(names) == 0 {
			return nil, fmt.Errorf("broker: Intercept needs at least one configured service to borrow a scheme from")
		}
		svc, _ := cfg.Service(names[0])
		s.extra = map[string]bool{}
		for _, h := range b.extra {
			s.extra[h] = true
			s.byHost[h] = svc
			s.routes[h] = []*policy.Service{svc}
		}
	}
	return s, nil
}

// Reload replaces the policy without a restart. cfg must already be fully
// validated (policy.Load); a nil cfg, or one the broker cannot build a host
// map from, is refused and nothing changes.
//
// Semantics, chosen so a reload reaches long-lived tunnels:
//   - Which hosts are intercepted is decided when a CONNECT arrives, from the
//     policy current then. A host whose service was removed is tunnelled blind
//     on its next CONNECT.
//   - Everything else is decided per request, from the policy current when the
//     request arrives: an HTTP/2 or keep-alive tunnel opened before a reload
//     enforces the new rules on its next request. A request already in flight
//     keeps the policy it started with.
//   - A request on a tunnel whose host no longer maps to the service it was
//     opened for is refused with 403; it is never forwarded under another
//     service's credential or without rules.
func (b *Broker) Reload(cfg *policy.Config) error {
	if cfg == nil {
		return fmt.Errorf("broker: Reload needs a config")
	}
	snap, err := b.build(cfg)
	if err != nil {
		return err
	}
	b.snap.Store(snap)
	return nil
}

// UpstreamClient is an HTTP client over the transport the broker talks to providers with, so a
// caller reaching a provider outside the proxy path trusts the same roots the broker does.
func (b *Broker) UpstreamClient() *http.Client {
	return &http.Client{Transport: b.upstream, Timeout: 30 * time.Second}
}

// Stats snapshots the counters.
func (b *Broker) Stats() Stats {
	return Stats{
		Intercept: b.intercept.Load(), Tunnel: b.tunnel.Load(), Swap: b.swap.Load(),
		H2: b.h2.Load(), H1: b.h1.Load(), Refused: b.refused.Load(),
		Denied: b.denied.Load(),
	}
}

// Audit returns the audited effects, oldest first.
func (b *Broker) Audit() []Record {
	b.auditMu.Lock()
	defer b.auditMu.Unlock()
	return append([]Record(nil), b.audit...)
}

func (b *Broker) record(r Record) {
	b.auditMu.Lock()
	b.audit = append(b.audit, r)
	b.auditMu.Unlock()
	if b.observer != nil {
		b.observer.Observe(r)
	}
}

// isUpgrade reports whether this request asks to leave HTTP behind.
//
// Both headers are checked because either alone is meaningless: RFC 9110
// requires Connection to list Upgrade, and a request naming a protocol without
// it is not an upgrade request.
func isUpgrade(r *http.Request) bool {
	if r.Header.Get("Upgrade") == "" {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func fingerprint(s string) string {
	if s == "" {
		return "(absent)"
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}

// Serve accepts proxy connections until the listener closes.
func (b *Broker) Serve(ln net.Listener) error {
	srv := &http.Server{Handler: http.HandlerFunc(b.handle)}
	return srv.Serve(ln)
}

// IdentityUser is the proxy user name that carries no identity. A caller that
// speaks for a fronted server uses IdentityUser+"+"+server with that server's
// own credential (ServerProxyKey), so the broker can decide that server's egress.
const IdentityUser = "stk"

// ProxyURLFor is ProxyURL for a caller that speaks for server: key is that
// server's own credential, from ServerProxyKey, never the proxy key.
func ProxyURLFor(addr, key, server string) string {
	user := IdentityUser
	if server != "" {
		user += "+" + server
	}
	return (&url.URL{Scheme: "http", User: url.UserPassword(user, key), Host: addr}).String()
}

// ServerProxyKey is the proxy credential of one fronted server: the only password the broker
// accepts for the user IdentityUser+"+"+server. It is derived from a secret no client holds, so
// it cannot be computed from the proxy key or from another server's credential, and it is good
// for that one name. Like the proxy key it gates use of the broker and unlocks no secret. Only
// whoever starts the server for the operator may be given it.
func (b *Broker) ServerProxyKey(server string) string {
	mac := hmac.New(sha256.New, b.identityKey)
	mac.Write([]byte("stk proxy identity v1\x00" + server))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// authorized reports whether r may use the proxy, and the identity it speaks
// for. Only the Proxy-Authorization header is consulted; a key anywhere else
// does not count.
//
// The identity selects whose egress decides a host outside policy, so it is
// never taken from the user name alone. A caller is a server only when it
// presents that server's own credential and policy still declares the server:
// the proxy key, another server's credential, or no credential at all is
// refused for a named identity, whether or not this broker demands a proxy
// key. A caller naming none gets the workspace's egress.
func (b *Broker) authorized(r *http.Request, cfg *policy.Config) (bool, string) {
	user, key, ok := proxyCreds(r)
	if ok {
		if server, named := strings.CutPrefix(user, IdentityUser+"+"); named {
			// Compared before the name is looked up, and in constant time, so neither
			// the credential nor which servers exist can be learned from a refusal.
			match := subtle.ConstantTimeCompare([]byte(key), []byte(b.ServerProxyKey(server))) == 1
			if _, declared := cfg.Server(server); !match || !declared || server == "" {
				return false, ""
			}
			return true, server
		}
		if user != IdentityUser {
			ok = false
		}
	}
	if b.proxyKey == "" {
		return true, ""
	}
	if !ok {
		return false, ""
	}
	return subtle.ConstantTimeCompare([]byte(key), []byte(b.proxyKey)) == 1, ""
}

func proxyCreds(r *http.Request) (user, key string, ok bool) {
	scheme, enc, ok := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(raw), ":")
}

func (b *Broker) handle(w http.ResponseWriter, r *http.Request) {
	// Judged before anything else: an unauthenticated caller is never hijacked,
	// dialled, tunnelled or intercepted, whatever its method.
	// The policy is read once: the identity, the interception and the egress
	// decisions are all made from here.
	snap := b.snap.Load()
	authed, ident := b.authorized(r, snap.cfg)
	if !authed {
		b.refused.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="stk"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect {
		// Plain http:// through the proxy is accepted only where an egress
		// says so, and is then decided exactly like a tunnel.
		if r.URL.IsAbs() && strings.EqualFold(r.URL.Scheme, "http") {
			if pol := snap.cfg.EgressFor(ident); pol != nil {
				if !pol.AllowsScheme("http") {
					b.refuseEgress(w, Record{When: time.Now(), Service: egressService(ident), Host: r.URL.Hostname(),
						Method: r.Method, Path: r.URL.Path, Kind: KindEgress}, "egress:scheme", "plain http is not allowed for this egress")
					return
				}
				b.egressPlain(w, r, pol, ident)
				return
			}
		}
		// The broker is a proxy, not an API. There is deliberately no endpoint
		// here that could return a credential.
		b.refused.Add(1)
		http.Error(w, "supertoolkit broker speaks CONNECT only", http.StatusBadRequest)
		return
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	svc, inPolicy := snap.byHost[host]
	if !inPolicy {
		if pol := snap.cfg.EgressFor(ident); pol != nil {
			// Decided before the tunnel is established, so a refusal reaches
			// nothing.
			b.egressConnect(w, r, pol, ident)
			return
		}
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy requires a hijackable connection", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	if !inPolicy {
		// No egress applies, so this host is passed through unopened, as it
		// always was — but no longer unrecorded.
		b.tunnel.Add(1)
		b.log.Debug("tunnelling a host outside policy", "host", host)
		b.record(Record{When: time.Now(), Service: egressService(ident), Host: host, Method: http.MethodConnect,
			Kind: KindTunnel, Status: "tunnelled, not decided"})
		b.blindTunnel(r.Context(), client, r.Host)
		return
	}
	b.intercept.Add(1)
	svcName := ""
	if svc != nil {
		svcName = svc.Name
	}
	b.interceptTLS(client, host, svcName)
}

// blindTunnel copies bytes without looking at them. A host outside policy is
// never decrypted, which keeps interception's blast radius equal to the
// configured service list.
func (b *Broker) blindTunnel(ctx context.Context, client net.Conn, hostport string) {
	up, err := b.dial(ctx, "tcp", hostport)
	if err != nil {
		b.log.Debug("tunnel dial failed", "target", hostport, "error", err)
		return
	}
	defer up.Close()
	done := make(chan struct{})
	// A tunnel's copy ends when either side closes; how it ended is nothing to act on.
	go func() { _, _ = io.Copy(up, client); close(done) }()
	_, _ = io.Copy(client, up)
	<-done
}

// interceptTLS serves the requests of one intercepted tunnel. It holds the
// service's name, not its policy: each request looks its policy up afresh.
func (b *Broker) interceptTLS(client net.Conn, host, svcName string) {
	leaf, err := b.ca.leafFor(host)
	if err != nil {
		b.log.Error("could not mint a leaf", "host", host, "error", err)
		return
	}
	tc := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		// The client refused our CA. This is the loud failure mode, and it is
		// the safe one: nothing proceeded.
		b.log.Warn("client refused the broker certificate", "host", host, "error", err)
		return
	}
	defer tc.Close()

	proto := tc.ConnectionState().NegotiatedProtocol
	if proto == "" {
		proto = "http/1.1"
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.forward(w, r, host, proto, svcName)
	})
	if proto == "h2" {
		b.h2.Add(1)
		(&http2.Server{}).ServeConn(tc, &http2.ServeConnOpts{Handler: h})
		return
	}
	b.h1.Add(1)
	// A one-connection server returns when its connection closes; that is its end, not a fault.
	_ = (&http.Server{Handler: h}).Serve(newSingleConnListener(tc))
}

func serviceForRequest(services []*policy.Service, method, path string) (*policy.Service, bool) {
	var matched *policy.Service
	for _, svc := range services {
		for _, capability := range svc.Entry().Capabilities {
			if strings.EqualFold(capability.Method, method) && routePathMatches(capability.Path, path) {
				if matched != nil && matched != svc {
					return nil, false
				}
				matched = svc
			}
		}
	}
	return matched, matched != nil
}

func routePathMatches(pattern, path string) bool {
	left := strings.Split(strings.Trim(pattern, "/"), "/")
	right := strings.Split(strings.Trim(path, "/"), "/")
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if right[i] == "." || right[i] == ".." {
			return false
		}
		if strings.HasPrefix(left[i], "{") && strings.HasSuffix(left[i], "}") {
			if right[i] == "" {
				return false
			}
			continue
		}
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func hasDotPathSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func routeRestricted(svc *policy.Service) bool {
	return svc != nil && svc.NativeOnly()
}

func (b *Broker) forward(w http.ResponseWriter, r *http.Request, host, proto, svcName string) {
	// The one read of the policy for this request. Everything below — which
	// service credential, its rules and labels — comes from this snapshot.
	snap := b.snap.Load()
	svc, ok := snap.byHost[host]
	if ok && (svc == nil || routeRestricted(svc)) {
		svc, ok = serviceForRequest(snap.routes[host], r.Method, r.URL.Path)
		if r.URL.RawPath != "" || hasDotPathSegment(r.URL.Path) {
			svc, ok = nil, false
		}
	}
	if !ok || svc == nil || (svcName != "" && svc.Name != svcName) {
		// The tunnel was opened for a service a reload has since removed or
		// moved. Its credential and rules no longer apply here, so nothing is
		// sent; a fresh CONNECT gets whatever the current policy says.
		b.refused.Add(1)
		b.record(Record{When: time.Now(), Service: svcName, Host: host, Method: r.Method, Path: r.URL.Path, Proto: proto,
			Status: "403 service no longer brokered"})
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "supertoolkit: %s is no longer brokered for this host after a policy reload. Nothing was sent; reconnect.\n", svcName)
		return
	}
	rec := Record{When: time.Now(), Service: svc.Name, Host: host, Method: r.Method, Path: r.URL.Path, Proto: proto,
		Labels: svc.Labels()}

	// A protocol upgrade cannot survive this path. Forwarding through a
	// round-trip into a ResponseWriter gives no way to hand the raw connection
	// to the client, so a WebSocket handshake would appear to succeed and then
	// hang — which reads as the provider's fault and is the most expensive kind
	// of wrong answer. Saying so is cheap and the alternative is a day of
	// someone else's debugging.
	if isUpgrade(r) {
		rec.Status = "501 upgrade not brokered"
		b.record(rec)
		b.log.Warn("refusing a protocol upgrade on an intercepted host", "host", host, "upgrade", r.Header.Get("Upgrade"))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotImplemented)
		fmt.Fprintf(w, `supertoolkit cannot broker a %s upgrade to %s.

The credential is substituted on an HTTP request, and an upgraded connection
carries no further HTTP requests to substitute into. Nothing was sent.

Tunnel the host instead of brokering it: remove %s from the services in
your supertoolkit.yaml, and the broker will pass its traffic through
unopened. The connection will work and will carry whatever credential the
client itself holds — which is the trade this product otherwise avoids.

See docs/limitations.md.
`, r.Header.Get("Upgrade"), host, svc.Name)
		return
	}

	// Policy is decided before the secret is fetched: a request it does not allow never causes
	// the credential to be read, let alone sent. A forge service is decided by its rules, and a
	// forge service without a rule set is refused, never forwarded. Every other service is
	// decided by its capability policy, so `approval` and `deny` hold on this path too.
	// A service governed by grants first needs a configured agent named in its placeholder; no
	// credential is read for any other.
	// git sends no credential until it is challenged, so a git request with none is answered with
	// a Basic challenge rather than refused: the credential helper then supplies the placeholder.
	principal, governed := "", svc.System() != ""
	gitRepo, _, gitService, isGit := gitRequest(r, svc)
	// A refused git discovery is answered in git's protocol, so git shows the agent the rule;
	// every other refusal is a 403.
	deny := func(id, reason string) {
		if isGit && r.Method == http.MethodGet {
			b.refuseDiscovery(w, rec, gitService, id, reason)
			return
		}
		b.refuse(w, rec, id, reason)
	}
	if governed {
		if d, sudo := accessSudo(r); sudo {
			deny(d.Rule, d.Reason)
			return
		}
		p, d, ok := b.accessIdentify(r, svc)
		principal, rec.Principal, rec.PolicyVersion = p, p, d.PolicyVersion
		if !ok {
			if isGit && d.Rule == RuleAccessNoPrincipal && r.Header.Get("Authorization") == "" {
				b.challenge(w, rec, d.Rule)
				return
			}
			deny(d.Rule, d.Reason)
			return
		}
	}
	var id, reason string
	var allowed bool
	if svc.Entry().Forge != nil {
		id, reason, allowed = b.decide(r, svc.Rules(), svc)
	} else {
		id, reason, allowed = decideBuiltin(r, svc, snap.catalogHost(svc, host))
	}
	// The rule that allowed a request is evidence too, not only a denial's. On a governed service
	// it stays beside the grants' decision (AccessRule), unless the grants refuse.
	rec.Rule = id
	if !allowed {
		deny(id, reason)
		return
	}
	// Then the agent's grants, which can only narrow what the local rules allowed.
	if governed {
		d := b.accessDecide(r, svc, principal)
		rec.AccessRule, rec.PolicyVersion = d.Rule, d.PolicyVersion
		if !d.Allow {
			deny(d.Rule, d.Reason)
			return
		}
	}

	// The credential is read at most once: for a push's branch reads and for the request itself.
	var secret string
	var secretErr error
	secretRead := false
	readSecret := func() (string, error) {
		if !secretRead {
			secretRead = true
			secret, secretErr = b.src(svc.Name, principal)
		}
		return secret, secretErr
	}
	// A push is decided ref by ref before any of it reaches the forge. A fetch body is never read.
	if isGit && gitService == "git-receive-pack" && r.Method == http.MethodPost {
		if !b.checkPush(w, r, &rec, svc, gitRepo, principal, readSecret) {
			return
		}
	}

	// The secret source reads the caller's shared policy holder, not this
	// request's snapshot: in `stk serve` a reload stores the broker snapshot
	// and then the holder, so a request in flight across a reload can see one
	// policy here and another in the source. The rules above were already
	// decided from this request's snapshot, so a request those rules deny never
	// reaches this line. The only effect of the window is that the source may
	// not know svc.Name (just added, or just removed) or may hold its new
	// acquirer: the result is "no credential" (502) or a provider error, never
	// a credential for a request the new rules deny.
	entry := svc.Entry()
	// A service with no credential (auth: none) is brokered for its rules and
	// its audit record only: the secret source is never consulted and nothing
	// is injected, so the request goes upstream exactly as the client sent it.
	if entry.Auth != catalog.AuthNone {
		secret, err := readSecret()
		if errors.Is(err, credential.ErrNoCredential) {
			deny(RuleAccessNoCredential, noCredentialReason)
			return
		}
		if err != nil {
			b.noCredential(w, rec, svc, err)
			return
		}
		if governed && isGit {
			// git authenticates with Basic whatever the API's scheme: the agent's forge account as
			// the user (the forge authenticates by the token, so "stk" stands in when there is
			// none), its credential as the password. The placeholder was already checked to name
			// this agent for this service.
			credential.ReplaceBasic(r, gitUser(b.access.Account(principal, svc.System())), secret)
			b.swap.Add(1)
			rec.Injected = "authorization: basic (git)"
		} else if where, ok := credential.Inject(r, Placeholder(svc.Name), secret, entry.Placement, entry.Field); ok {
			b.swap.Add(1)
			rec.Injected = where
		}
	}
	rec.AuthzFP = fingerprint(r.Header.Get("Authorization"))

	out := r.Clone(r.Context())
	out.URL.Scheme = "https"
	out.URL.Host = host
	out.Host = host
	out.RequestURI = ""
	// Let the upstream negotiate its own encoding; we re-stream the body.
	out.Header.Del("Accept-Encoding")

	resp, err := b.upstream.RoundTrip(out)
	if err != nil {
		rec.Status = "upstream error"
		b.record(rec)
		b.log.Warn("upstream failed", "host", host, "error", err)
		http.Error(w, "supertoolkit: upstream unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	rec.Status = resp.Status
	b.record(rec)

	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	// Trailers must be announced before WriteHeader. Go's client moves the
	// announced names into resp.Trailer and does not leave them in resp.Header,
	// so the announce list is rebuilt from there. gRPC carries its status in a
	// trailer, so dropping these breaks gRPC silently.
	if names := trailerNames(resp.Trailer); len(names) > 0 {
		w.Header().Set("Trailer", strings.Join(names, ", "))
	}
	w.WriteHeader(resp.StatusCode)

	// Stream rather than buffer, so server-sent events and chunked responses
	// reach the client as they arrive.
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
	for k, vs := range resp.Trailer {
		for _, v := range vs {
			w.Header().Set(k, v)
		}
	}
}

// refuse records and answers a denied request: 403, the rule and its reason, nothing sent.
func (b *Broker) refuse(w http.ResponseWriter, rec Record, id, reason string) {
	b.denied.Add(1)
	rec.Rule = id
	rec.Status = "403 denied: " + id
	b.record(rec)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, "supertoolkit denied this request: rule %s (%s). Nothing was sent.\n", id, reason)
}

// GraphQLRuleID names the built-in deny on a forge's GraphQL endpoint.
const GraphQLRuleID = "builtin:graphql"

// decide evaluates r against set. Any failure is a deny. When the body is read
// for evaluation, r.Body is replaced so that forwarding sends the same bytes.
func (b *Broker) decide(r *http.Request, set *rules.Set, svc *policy.Service) (id, reason string, ok bool) {
	// No rule set is never read as no restriction, for git as for the API.
	if set == nil {
		return rules.IDNoRuleSet, rules.ReasonNoRuleSet, false
	}
	escaped := r.URL.EscapedPath()
	full, err := rules.NormalizePath(escaped)
	if err != nil {
		return rules.IDBadPath, rules.ReasonBadPath, false
	}
	// Git's smart HTTP on a service with `git: true` is left to the agent's grants (accessDecide),
	// which decide it by repository and verb; the local rules cover the API, and the path lies
	// outside it. A method override is refused here as Evaluate would. The body is not read.
	if _, verb, _, git := gitRequest(r, svc); git {
		if rules.HasMethodOverride(r.Header) {
			return rules.IDMethodOverride, rules.ReasonMethodOverride, false
		}
		// Grants never widen the local rules: a push needs a preset that writes.
		if access.Verb(verb) != access.Read && !presetWrites(svc.Entry().Forge.Preset) {
			return rules.IDGitPushPreset, rules.ReasonGitPushPreset, false
		}
		return rules.IDGit, rules.ReasonAllowed, true
	}
	// GraphQL is one endpoint carrying every operation, so path rules cannot
	// govern it. No allow rule reopens it; only allow_graphql does.
	if !svc.AllowGraphQL() {
		if p, in := rules.StripPrefix(svc.APIPrefix(), full); in {
			lp := strings.ToLower(p)
			if lp == "/graphql" || strings.HasPrefix(lp, "/graphql/") {
				return GraphQLRuleID, "graphql", false
			}
		}
	}
	req := rules.Request{
		Method: r.Method, EscapedPath: escaped, Header: r.Header,
		ContentType: r.Header.Get("Content-Type"),
	}
	// git's smart HTTP starts a push with a GET of info/refs naming the
	// receive-pack service, and only then POSTs git-receive-pack. Rules match
	// paths, not query strings, so that GET would pass as a fetch's. Decide it
	// as the push it begins: under the rule for POST .../git-receive-pack, so a
	// denied push is refused at its first request rather than wherever the
	// provider happens to stop it.
	if r.Method == http.MethodGet && strings.HasSuffix(escaped, "/info/refs") &&
		r.URL.Query().Get("service") == "git-receive-pack" {
		req.Method = http.MethodPost
		req.EscapedPath = strings.TrimSuffix(escaped, "/info/refs") + "/git-receive-pack"
		return evaluate(set, svc, req)
	}
	if carriesBody(r.Method) && r.Body != nil && r.Body != http.NoBody {
		buf, err := io.ReadAll(io.LimitReader(r.Body, rules.MaxBody+1))
		// Restore the body exactly: the bytes read, then the rest unread.
		r.Body = readCloser{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
		if err != nil {
			return rules.IDDefaultDeny, "body unreadable", false
		}
		if len(buf) > rules.MaxBody {
			buf, req.BodyTruncated = buf[:rules.MaxBody], true
		}
		req.Body = buf
	}
	return evaluate(set, svc, req)
}

// noCredential answers a request whose credential could not be read: 502, recorded with the
// reason, nothing sent.
func (b *Broker) noCredential(w http.ResponseWriter, rec Record, svc *policy.Service, err error) {
	rec.Status = "no credential: " + err.Error()
	b.record(rec)
	http.Error(w, "supertoolkit: no credential for "+svc.Name, http.StatusBadGateway)
}

// presetWrites reports whether a forge preset allows changes to a repository. Only the presets
// named here do; any other, known or not, refuses a git push.
func presetWrites(preset string) bool {
	return preset == "pull-requests" || preset == "maintain"
}

func evaluate(set *rules.Set, svc *policy.Service, req rules.Request) (id, reason string, ok bool) {
	d := set.Evaluate(svc.APIPrefix(), req)
	return d.RuleID, d.Reason, d.Allowed
}

func carriesBody(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// readCloser reads from a restored stream and closes the original body.
type readCloser struct {
	io.Reader
	io.Closer
}

func trailerNames(t http.Header) []string {
	if len(t) == 0 {
		return nil
	}
	out := make([]string, 0, len(t))
	for k := range t {
		out = append(out, k)
	}
	return out
}

// Config is the policy currently in force.
func (b *Broker) Config() *policy.Config { return b.snap.Load().cfg }

package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/audit"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/livepolicy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/secrets"
)

// Session is a running broker plus the environment a child needs to reach it.
type Session struct {
	Broker *broker.Broker
	Env    []string
	Stop   func()
	// ChildEnvFor builds the environment for one fronted server: the same
	// proxy and CA as any other child, with that server's placeholder.
	ChildEnvFor func(server string) []string
	// Addr is where the proxy listens.
	Addr string
	// CAPath is the broker CA's certificate, which a child must trust.
	CAPath string
	// Access holds the grants the broker decides governed services with; nil when the session
	// started with no access: block and no reload to add one (stk run).
	Access *access.Live

	accessCancel context.CancelFunc
	accessCtx    context.Context
	accessOpts   func(*policy.Config) access.Options
	built        *policy.Access // the access: block the installed cache was built for
}

// Options are the choices `stk serve --proxy-listen` adds. The zero value is
// what `stk run` has always done: a random loopback port and no key.
type Options struct {
	// Listen is a loopback host:port; empty means 127.0.0.1:0.
	Listen string
	// Key, when set, is demanded of every proxy client.
	Key string
	// Live, when set, is the shared policy holder (stk serve).
	Live *livepolicy.Config
	// Upstream, when set, is the broker's transport to providers (tests point it at a local server).
	Upstream *http.Transport
	// Logf receives one line per access-grant refresh problem or recovery; nil writes them to
	// stderr. Lines never carry a credential.
	Logf func(string)
	// Principal, when set, is the one agent the child acts for: services
	// governed by grants get that agent's placeholder (`stk run --principal`).
	Principal string
	// WarmAccess loads the grants once before StartWith returns (up to 15 seconds), so the
	// child's first request is decided by them (`stk run`). A load that fails is reported
	// through Logf and the session starts anyway: governed requests are then refused as
	// access:not-loaded until a refresh works.
	WarmAccess bool
}

// Start brings up a broker on a loopback port.
//
// Phase 0 starts one per `stk run` rather than running a daemon. The long-lived
// daemon on a Unix socket, with its own OS user, is Phase 1 — this is enough to
// prove the invariant and avoids inventing lifecycle management first.
func Start(cfg *policy.Config, store *credential.Store, dir string) (*Session, error) {
	return StartWith(cfg, store, dir, Options{})
}

// StartWith is Start with a chosen listen address and proxy key.
func StartWith(cfg *policy.Config, store *credential.Store, dir string, o Options) (*Session, error) {
	// One CA per install, not per session: a fresh one here overwrote the
	// certificate every other session and `stk init` had told clients to trust.
	ca, err := broker.LoadOrCreateCA(dir, "supertoolkit local CA", 365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	caPath, err := ca.WriteCert(dir)
	if err != nil {
		return nil, err
	}
	// Every brokered effect is recorded durably, so `stk audit` and the web UI
	// can answer what happened after this process is gone.
	live := o.Live
	if live == nil {
		live = livepolicy.New(cfg, store, &http.Client{Timeout: 60 * time.Second})
	}
	obs, err := audit.NewObserverLive(live, dir, "run")
	if err != nil {
		return nil, err
	}
	// Kept in the state directory beside the proxy key, and never given to a client: each
	// fronted server's own proxy credential is derived from it.
	identityKey, err := localstate.LoadOrCreateProxyIdentityKey(dir)
	if err != nil {
		return nil, err
	}
	// The grants a governed service is decided by. A running serve always has the holder, so a
	// reload that adds an access: block reaches a broker started without one; `stk run` has it
	// only when its policy names one, and a policy with none is byte-for-byte what it was.
	var accessLive *access.Live
	var decider broker.AccessDecider
	var requester broker.AccessRequester
	if cfg.Access() != nil || o.Live != nil {
		accessLive = access.NewLive()
		decider, requester = accessLive, accessLive
	}
	b, err := broker.New(broker.Options{
		Config: cfg, CA: ca, Access: decider, Requests: requester, Upstream: o.Upstream,
		// The only inbound path for a secret, and the one place every scheme
		// is dispatched: two of them acquire a short-lived token first. It
		// reads the policy in force per call, so a reload reaches it.
		Secrets: func(service, principal string) (string, error) {
			st := live.State()
			return secrets.SecretSource(st.Cfg, store, st.Acqs)(service, principal)
		},
		Observer: obs,
		ProxyKey: o.Key, IdentityKey: identityKey,
	})
	if err != nil {
		return nil, err
	}
	listen := o.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", listen)
	if err != nil {
		return nil, err
	}
	// It serves until Stop closes the listener; that ending is the only error it returns.
	go func() { _ = b.Serve(ln) }()

	proxy := "http://" + ln.Addr().String()
	if o.Key != "" {
		proxy = broker.ProxyURL(ln.Addr().String(), o.Key)
	}
	env := ChildEnvAs(broker.OSEnv(), cfg, proxy, caPath, o.Principal)
	forServer := func(name string) []string {
		srv, ok := live.Config().Server(name)
		if !ok {
			return env
		}
		ph := map[string]string{}
		if srv.EnvVar != "" {
			ph[srv.EnvVar] = broker.Placeholder(name)
		}
		return broker.ChildEnv(broker.OSEnv(), proxy, caPath, ph, srv.Env)
	}
	sess := &Session{Broker: b, Env: env, ChildEnvFor: forServer, Addr: ln.Addr().String(), CAPath: caPath, Access: accessLive}
	sess.Stop = func() {
		ln.Close()
		if accessLive != nil {
			sess.stopAccess()
		}
	}
	if accessLive != nil {
		sess.startAccess(live, store, o.Logf, cfg, o.WarmAccess)
	}
	return sess, nil
}

// ChildEnv builds the environment for a command run under `stk run`, using the
// shared implementation so the placeholder, proxy and CA rules cannot drift
// from the ones a fronted MCP server gets.
func ChildEnv(cfg *policy.Config, proxyURL, caPath string) []string {
	return ChildEnvFrom(broker.OSEnv(), cfg, proxyURL, caPath)
}

// ChildEnvFrom is childEnv over a chosen base. `stk env` passes nil so that it
// prints only what the broker sets, not the parent's environment.
func ChildEnvFrom(base []string, cfg *policy.Config, proxyURL, caPath string) []string {
	return ChildEnvAs(base, cfg, proxyURL, caPath, "")
}

// ChildEnvAs is ChildEnvFrom for one agent: a service governed by grants gets
// principal's placeholder (stk:ref:<service>:v1:<principal>), every other
// service its plain one. An empty principal is ChildEnvFrom.
func ChildEnvAs(base []string, cfg *policy.Config, proxyURL, caPath, principal string) []string {
	placeholders := map[string]string{}
	for _, name := range cfg.Services() {
		svc, _ := cfg.Service(name)
		if svc.NativeOnly() {
			continue
		}
		if v := svc.Entry().EnvVar; v != "" {
			placeholders[v] = broker.Placeholder(name)
			if svc.System() != "" {
				placeholders[v] = broker.PlaceholderFor(name, principal)
			}
		}
	}
	for _, name := range cfg.Servers() {
		srv, _ := cfg.Server(name)
		if srv.EnvVar != "" {
			placeholders[srv.EnvVar] = broker.Placeholder(name)
		}
	}
	return broker.ChildEnv(base, proxyURL, caPath, placeholders, nil)
}

func Command(args []string) error {
	principal := ""
	if len(args) > 0 && args[0] == localstate.PrincipalFlag {
		if len(args) < 2 {
			return fmt.Errorf("%s takes one principal id (prn_ and 20 lowercase hex digits)", localstate.PrincipalFlag)
		}
		principal, args = args[1], args[2:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: stk run [--principal <id>] -- <command> [args...]")
	}
	cfg, store, dir, err := localstate.LoadForRun()
	if err != nil {
		return err
	}
	if principal != "" {
		if err := localstate.CheckPrincipal(cfg, principal); err != nil {
			return err
		}
	}
	// The grants load before the child runs, so its first request to a governed service is
	// decided by them rather than refused as access:not-loaded.
	sess, err := StartWith(cfg, store, dir, Options{Principal: principal, WarmAccess: true})
	if err != nil {
		return err
	}
	defer sess.Stop()

	bin, err := exec.LookPath(args[0])
	if err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	cmd := exec.CommandContext(context.Background(), bin, args[1:]...)
	cmd.Env = sess.Env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Dir, _ = os.Getwd()

	runErr := cmd.Run()

	st := sess.Broker.Stats()
	if st.Intercept == 0 && st.Tunnel == 0 {
		fmt.Fprintf(os.Stderr, "\nstk: warning — %s made no request through the broker.\n", filepath.Base(bin))
		fmt.Fprintf(os.Stderr, "     Some clients ignore proxy settings entirely. Run `stk doctor`.\n")
	}
	if runErr != nil {
		// Run returns an *exec.ExitError itself, never wrapped, so errors.As matches the same.
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			os.Exit(ee.ExitCode())
		}
		return runErr
	}
	return nil
}

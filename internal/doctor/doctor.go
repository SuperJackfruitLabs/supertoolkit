package doctor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/catalog"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/secrets"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/session"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/webui"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/mcp"
)

// check is one line of doctor output.
type check struct {
	ok    bool
	warn  bool
	label string
	note  string
}

func (c check) String() string {
	mark := "✓"
	if c.warn {
		mark = "!"
	}
	if !c.ok && !c.warn {
		mark = "✗"
	}
	s := fmt.Sprintf("  %s %s", mark, c.label)
	if c.note != "" {
		s += "  " + c.note
	}
	return s
}

// doctorChecks runs every check and returns them, so a test can assert on the
// results rather than on printed text.
func doctorChecks() []check {
	var out []check

	dir, err := localstate.Home()
	if err != nil {
		return []check{{label: "local state directory", note: err.Error()}}
	}

	if fi, err := os.Stat(dir); err == nil {
		perm := fi.Mode().Perm()
		out = append(out, check{ok: perm == 0o700, label: "local state directory",
			note: fmt.Sprintf("%s mode %o", dir, perm)})
	} else {
		out = append(out, check{label: "local state directory", note: "missing — run `stk init`"})
	}

	cfg, store, _, err := localstate.LoadForRun()
	if err != nil {
		out = append(out, check{label: "policy file", note: err.Error()})
		return out
	}
	out = append(out, check{ok: true, label: "policy file",
		note: fmt.Sprintf("%s · %d service(s)", localstate.ConfigPath(), len(cfg.Services()))})

	for _, name := range cfg.Services() {
		svc, _ := cfg.Service(name)
		// What the stored credential actually does, not what the catalogue
		// expected it to be.
		auth := secrets.EffectiveAuth(svc.Entry(), store, name)
		note := auth.String()
		if svc.Entry().Auth == catalog.AuthNone {
			out = append(out, check{ok: true, label: "credential for " + name, note: note + " — " + auth.Reassurance()})
			continue
		}
		if !store.Has(name) && svc.System() != "" && cfg.Access() != nil {
			out = append(out, governedNoSharedCheck(name, cfg.Access().Principals, store.Has, svc.Device().Supported()))
			continue
		}
		if !store.Has(name) {
			// On a machine with no browser, `stk connect` means pasting a
			// token by hand — the habit this product exists to replace. Where
			// the headless path is available, name it here, because doctor is
			// where someone looks when a service is not working yet.
			advice := missingCredentialAdvice(name, svc.Device().Supported(), svc.System() != "")
			out = append(out, check{label: "credential for " + name, note: advice})
			continue
		}
		note += " — " + auth.Reassurance()
		out = append(out, check{ok: true, label: "credential for " + name, note: note})
	}

	// NO_PROXY is a confirmed bypass: a client that honours it goes straight
	// past the broker and returns a plausible result.
	np := os.Getenv("NO_PROXY") + os.Getenv("no_proxy")
	out = append(out, check{ok: np == "", warn: np != "", label: "NO_PROXY is unset",
		note: map[bool]string{true: "", false: "set to " + np + " — a confirmed bypass; stk run clears it for children"}[np == ""]})

	// Report where the store key really comes from, since that is how well
	// protected the credentials actually are.
	if dir2, err := localstate.Home(); err == nil {
		if _, src, err := credential.StoreKey(dir2); err == nil {
			weak := src == credential.KeyFromFile
			note := string(src)
			if weak {
				note += " — anything that can read one file can read the other; an OS keychain is not wired on this platform"
			}
			out = append(out, check{ok: !weak, warn: weak, label: "credential store key", note: note})
		}
	}

	// Platform-specific CA trust, measured by spiking rather than assumed.
	if runtime.GOOS == "darwin" {
		out = append(out, check{warn: true, label: "CA trust for Go binaries",
			note: "macOS Go programs ignore SSL_CERT_FILE and read the keychain; add the CA there for tools like gh"})
	} else {
		out = append(out, check{ok: true, label: "CA trust", note: "SSL_CERT_FILE covers Go, curl, Python and Node here"})
	}

	// The four meta-tools, asserted rather than assumed, since the whole point
	// is that the catalogue never reaches an agent's context.
	out = append(out, check{ok: len(mcp.ToolNames) == 4, label: "meta-tools",
		note: fmt.Sprintf("%d exposed to agents: %s", len(mcp.ToolNames), strings.Join(mcp.ToolNames, ", "))})

	if n := len(cfg.Profiles()); n > 0 {
		out = append(out, check{ok: true, label: "profiles", note: fmt.Sprintf("%d declared: %s", n, strings.Join(cfg.Profiles(), ", "))})
	} else {
		out = append(out, check{ok: true, label: "profiles", note: "none declared, so every caller sees what policy allows"})
	}

	// Is a daemon up?
	if d, err := localstate.Home(); err == nil {
		sock := localstate.SocketPath(d)
		if fi, serr := os.Stat(sock); serr == nil {
			out = append(out, check{ok: fi.Mode().Perm() == 0o600, label: "daemon socket",
				note: fmt.Sprintf("%s mode %o", sock, fi.Mode().Perm())})
		} else {
			out = append(out, check{ok: true, label: "daemon socket", note: "not running; `stk run` works without it"})
		}
	}

	if cfg.Access() != nil {
		out = append(out, accessCheck(daemonAccessStatus, time.Now()))
	}

	// The leak check: the invariant, asserted rather than claimed.
	out = append(out, leakCheck(cfg, store))
	return out
}

// missingCredentialAdvice is doctor's note for a service with no stored credential.
func missingCredentialAdvice(name string, device, governed bool) string {
	advice := "missing — run `stk connect " + name + "`"
	if device {
		advice += " or `stk connect " + name + " --device` with no browser here"
	}
	if governed {
		// The agents-closed list is read with the shared credential, or without one with each
		// served agent's own, so with neither every owner/* grant stays paused, and with one that
		// cannot see a private repository that repository is never closed.
		advice += "; the agents-closed list is read with it (or, without it, with each agent's own credential)," +
			" so owner/* grants stay paused until one is stored, and it must be able to see every repository of each governed owner"
	}
	return advice
}

// governedNoSharedCheck is the credential line of a governed service with no shared credential.
// The agents with their own still work, and the agents-closed list is read with each of their
// credentials; it warns while any served agent has none, since that agent is refused on every
// request (access:no-credential). With none at all it is the missing advice.
func governedNoSharedCheck(name string, principals []string, has func(string) bool, device bool) check {
	sorted := append([]string(nil), principals...)
	sort.Strings(sorted)
	var without []string
	for _, p := range sorted {
		if slot, err := credential.PrincipalSlot(name, p); err != nil || !has(slot) {
			without = append(without, p)
		}
	}
	label := "credential for " + name
	own := len(principals) - len(without)
	if own == 0 {
		return check{label: label, note: missingCredentialAdvice(name, device, true)}
	}
	note := fmt.Sprintf("no shared credential; %d of %d agents have their own; the agents-closed list is read with"+
		" each agent's own credential", own, len(principals))
	if len(without) == 0 {
		return check{ok: true, label: label, note: note}
	}
	return check{warn: true, label: label, note: note + "; refused on every request as access:no-credential until" +
		" one is stored: " + strings.Join(without, ", ") + " (`stk connect " + name + " --principal <prn_…>`)"}
}

// leakCheck confirms no real credential is reachable from the environment a
// brokered child would run with. It is the product's promise, as a test.
func leakCheck(cfg *policy.Config, store secretGetter) check {
	return leakCheckAgainst(leakSlots(cfg), store, childEnvForLeakCheck())
}

// leakSlots are the store keys the leak check reads: every service's, then, with an access:
// block, the accounts credential and each listed agent's own slot on each governed service.
func leakSlots(cfg *policy.Config) []string {
	slots := cfg.Services()
	a := cfg.Access()
	if a == nil {
		return slots
	}
	slots = append(slots, policy.AccessCredential)
	for _, name := range cfg.Services() {
		if svc, ok := cfg.Service(name); !ok || svc.System() == "" {
			continue
		}
		for _, p := range a.Principals {
			if slot, err := credential.PrincipalSlot(name, p); err == nil {
				slots = append(slots, slot)
			}
		}
	}
	return slots
}

type secretGetter interface{ Get(string) (string, error) }

// leakCheckAgainst takes the environment explicitly so it can be tested against
// one that really does hold a credential. A check that cannot fail is not a
// check.
func leakCheckAgainst(slots []string, store secretGetter, env []string) check {
	var secrets []string
	for _, name := range slots {
		if s, err := store.Get(name); err == nil && s != "" {
			secrets = append(secrets, s)
		}
	}
	if len(secrets) == 0 {
		return check{ok: true, label: "leak check", note: "no credentials stored yet, so nothing is proven"}
	}
	for _, kv := range env {
		for _, s := range secrets {
			if strings.Contains(kv, s) {
				name := kv
				if i := indexByte(kv, '='); i >= 0 {
					name = kv[:i]
				}
				return check{label: "leak check", note: "a credential is present in " + name}
			}
		}
	}
	return check{ok: true, label: "leak check",
		note: fmt.Sprintf("no credential reachable from a child's environment (%d checked)", len(secrets))}
}

func childEnvForLeakCheck() []string {
	cfg, _, dir, err := localstate.LoadForRun()
	if err != nil {
		return os.Environ()
	}
	return session.ChildEnv(cfg, "http://127.0.0.1:0", dir+"/ca.pem")
}

func Command(args []string) error { return runDoctor(args, os.Stdout) }

// probeCurl proves the path end to end if curl is available, because a
// configuration that looks right and does not work is the thing doctor exists
// to catch.
func probeCurl() check {
	if _, err := exec.LookPath("curl"); err != nil {
		return check{}
	}
	cfg, store, dir, err := localstate.LoadForRun()
	if err != nil {
		return check{}
	}
	sess, err := session.Start(cfg, store, dir)
	if err != nil {
		return check{label: "live probe", note: err.Error()}
	}
	defer sess.Stop()

	cmd := exec.CommandContext(context.Background(), "curl", "-s", "-o", "/dev/null", "-m", "10", "https://example.com/")
	cmd.Env = sess.Env
	_ = cmd.Run()
	st := sess.Broker.Stats()
	if st.Tunnel == 0 && st.Intercept == 0 {
		return check{label: "live probe", note: "curl did not reach the broker — check HTTPS_PROXY handling"}
	}
	return check{ok: true, label: "live probe",
		note: fmt.Sprintf("curl reached the broker (%d tunnelled, %d intercepted)", st.Tunnel, st.Intercept)}
}

var _ = broker.Placeholder

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// UIChecks are the doctor checks, in the shape the status screen shows.
func UIChecks(cfg *policy.Config, store *credential.Store, dir string) []webui.Check {
	out := []webui.Check{}
	for _, c := range doctorChecks() {
		state := "bad"
		if c.ok {
			state = "ok"
		} else if c.warn {
			state = "warn"
		}
		out = append(out, webui.Check{Label: c.label, State: state, Detail: c.note})
	}
	return out
}

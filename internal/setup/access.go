package setup

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/catalog"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/handover"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

// accessField is the one field of the stored accounts credential.
const accessField = "token"

// requireAccessBlock refuses to store the accounts credential for a policy that
// has nowhere to use it: a credential no `access:` block reads would sit sealed
// and unused.
func requireAccessBlock() error {
	cfg, err := policy.Load(localstate.ConfigPath())
	if err != nil {
		return fmt.Errorf("the accounts credential belongs to the `access:` block, and the policy file could not be read: %w", err)
	}
	if cfg.Access() == nil {
		return fmt.Errorf("the policy file has no `access:` block, so there is nothing for an accounts credential to be used by: add one first")
	}
	return nil
}

// accessMaterial reads the credential the accounts service issued
// (`svc_…:<secret>`). The error never repeats the value.
func accessMaterial(raw string) (credential.Material, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil, fmt.Errorf("nothing was supplied on stdin")
	}
	if strings.Contains(v, "=") && strings.HasPrefix(v, accessField+"=") {
		v = strings.TrimSpace(strings.TrimPrefix(v, accessField+"="))
	}
	id, secret, ok := strings.Cut(v, ":")
	if !ok || !strings.HasPrefix(id, "svc_") || secret == "" || strings.ContainsAny(v, " \t\r\n") {
		return nil, fmt.Errorf("that is not an accounts credential: want one value shaped svc_…:<secret>")
	}
	return credential.Material{accessField: v}, nil
}

// putAccessCredential seals the accounts credential under the reserved key.
func putAccessCredential(dir string, m credential.Material) error {
	pass, _, err := credential.StoreKey(dir)
	if err != nil {
		return err
	}
	store, err := credential.OpenStore(dir, pass)
	if err != nil {
		return err
	}
	return store.PutMaterial(policy.AccessCredential, m)
}

// connectAccess is `stk connect access`: the credential comes from stdin, and
// nothing printed carries it.
func connectAccess(in io.Reader, out io.Writer) error {
	if err := requireAccessBlock(); err != nil {
		return err
	}
	dir, err := localstate.Home()
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	m, err := accessMaterial(string(raw))
	if err != nil {
		return err
	}
	if err := putAccessCredential(dir, m); err != nil {
		return err
	}
	fmt.Fprintf(out, "  %s connected: the accounts credential, sealed in %s\n", policy.AccessCredential, dir)
	fmt.Fprintf(out, "  never in %s\n", localstate.ConfigPath())
	return nil
}

// openAccess stores the accounts credential from an opened hand-over envelope.
func openAccess(m credential.Material, dir string) error {
	if err := requireAccessBlock(); err != nil {
		return err
	}
	v, ok := m[accessField]
	if !ok || len(m) != 1 {
		return fmt.Errorf("the envelope opened, but it does not hold a single %s field", accessField)
	}
	am, err := accessMaterial(v)
	if err != nil {
		return fmt.Errorf("the envelope opened, but %w", err)
	}
	return putAccessCredential(dir, am)
}

// handoverOpenAccess is `stk handover open access`: it reads the envelope from
// stdin and prints only that the credential was stored.
func handoverOpenAccess(kp *handover.Keypair, dir string, asJSON bool) error {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	m, err := kp.Open(strings.TrimSpace(string(raw)))
	if err != nil {
		return err
	}
	if err := openAccess(m, dir); err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"service": policy.AccessCredential, "stored": true})
	}
	fmt.Printf("  %s connected from a sealed envelope: the accounts credential\n", policy.AccessCredential)
	fmt.Printf("  now delete it where it was sealed: it still exists there.\n")
	return nil
}

// plainTokenSlot refuses, for a per-agent slot, anything but one plain token. The broker reads
// that slot as it is and never refreshes, exchanges or signs with it, so an OAuth grant, a
// refresh token or an App's key stored there would expire or never work, and each request would
// end in a 502. auth is the service's declared scheme; m may be nil when only auth is checked.
func plainTokenSlot(name string, auth catalog.Auth, m credential.Material) error {
	why := fmt.Errorf("a per-agent credential for %s must be one plain token (the agent's own personal access token), read as it is: it is never refreshed or exchanged", name)
	if auth != catalog.AuthToken {
		return why
	}
	if m == nil {
		return nil
	}
	fields := m.Fields()
	tok := m.Token()
	if len(fields) != 1 || fields[0] != credential.FieldToken || tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return why
	}
	return nil
}

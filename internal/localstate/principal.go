package localstate

import (
	"fmt"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

// PrincipalFlag is the flag that names one agent: connect, handover open, revoke, run and env.
const PrincipalFlag = "--principal"

// CutPrincipal removes `--principal <id>` from args and returns what is left and the id ("" when
// the flag is absent). The flag given twice, or with no value, is an error. The id is not
// validated here; GovernedSlot and credential.PrincipalSlot do that.
func CutPrincipal(args []string) (rest []string, principal string, err error) {
	seen := false
	for i := 0; i < len(args); i++ {
		if args[i] != PrincipalFlag {
			rest = append(rest, args[i])
			continue
		}
		if seen || i+1 >= len(args) {
			return nil, "", fmt.Errorf("%s takes one principal id (prn_ and 20 lowercase hex digits)", PrincipalFlag)
		}
		seen = true
		principal = args[i+1]
		i++
	}
	return rest, principal, nil
}

// CheckPrincipal refuses a principal the policy's `access:` block does not list: no broker would
// ever use a credential or a placeholder for it.
func CheckPrincipal(cfg *policy.Config, principal string) error {
	a := cfg.Access()
	if a == nil {
		return fmt.Errorf("%s needs an `access:` block in the policy file that lists the principal", PrincipalFlag)
	}
	for _, p := range a.Principals {
		if p == principal {
			return nil
		}
	}
	return fmt.Errorf("principal %q is not listed in the policy file's `access:` principals", principal)
}

// GovernedSlot is the store key of principal's own credential for service, which must be a
// service governed by grants (`system:` set) and principal one the `access:` block lists. A
// credential for any other service is shared by every agent, so it has no per-agent slot.
func GovernedSlot(service, principal string) (string, error) {
	cfg, err := policy.Load(ConfigPath())
	if err != nil {
		return "", fmt.Errorf("a per-agent credential needs the policy file: %w", err)
	}
	svc, ok := cfg.Service(service)
	if !ok || svc.System() == "" {
		return "", fmt.Errorf("%s is not governed by grants (no `system:` in the policy file), so it has no per-agent credential: leave out %s", service, PrincipalFlag)
	}
	if err := CheckPrincipal(cfg, principal); err != nil {
		return "", err
	}
	return credential.PrincipalSlot(service, principal)
}

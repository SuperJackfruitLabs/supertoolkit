package broker

import (
	"net/http"
	"strings"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/rules"
)

// Rule ids for a built-in service's capability policy on the proxy path. Each names the policy
// word that decided and, where the request is a capability, the capability.
const (
	RuleCapabilityAgent    = "policy:agent/"
	RuleCapabilityApproval = "policy:approval/"
	RuleCapabilityDeny     = "policy:deny/"
	// RuleUnclassified decides a request the catalogue does not name. An unknown effect is
	// treated as a write, so it needs approval, whatever its method: several providers perform
	// writes on GET.
	RuleUnclassified = "policy:approval/unclassified"
)

const (
	reasonApproval = "needs approval, and the proxy cannot hold a request for a decision: ask for it by name through stk's MCP tools, where an operator decides"
	reasonDeny     = "denied by policy"
)

// decideBuiltin applies a built-in service's capability policy to one proxied request: the same
// decision `stk mcp` makes for the capability by name. Only `agent` lets the request through.
// `approval` is refused here because nothing on this path can wait for a person; `deny` is
// refused everywhere.
//
// host is the catalogue host the request is for. The body is never read.
func decideBuiltin(r *http.Request, svc *policy.Service, host string) (id, reason string, ok bool) {
	for k := range r.Header {
		for _, h := range rules.OverrideHeaders() {
			if strings.EqualFold(k, h) {
				return rules.IDMethodOverride, rules.ReasonMethodOverride, false
			}
		}
	}
	path := r.URL.Path
	// A path a provider could read differently from how it was matched names no capability.
	if r.URL.RawPath != "" || hasDotPathSegment(path) || strings.Contains(path, "//") {
		return RuleUnclassified, reasonApproval, false
	}
	caps := svc.Entry().CapabilitiesForRequest(r.Method, host, path, r.URL.Query())
	if len(caps) == 0 {
		return RuleUnclassified, reasonApproval, false
	}
	// Should two capabilities ever share a shape, the stricter one decides.
	name, action := caps[0].Name, svc.Policy(caps[0].Name)
	for _, c := range caps[1:] {
		a := svc.Policy(c.Name)
		if a == policy.ActionDeny || (a == policy.ActionApproval && action == policy.ActionAgent) {
			name, action = c.Name, a
		}
		if action == policy.ActionDeny {
			break
		}
	}
	switch action {
	case policy.ActionAgent:
		return RuleCapabilityAgent + name, "", true
	case policy.ActionDeny:
		return RuleCapabilityDeny + name, reasonDeny, false
	default:
		return RuleCapabilityApproval + name, reasonApproval, false
	}
}

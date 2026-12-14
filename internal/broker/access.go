package broker

import (
	"net/http"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/rules"
)

// AccessDecider answers for the grants of the agents this broker serves. *access.Cache is the
// one implementation; tests may supply another.
type AccessDecider interface {
	// Known reports whether principal is configured on this node.
	Known(principal string) bool
	// Decide says whether principal holds verb on system/repo.
	Decide(principal, system, repo string, verb access.Verb) access.Decision
	// Identity decides a request that names no repository.
	Identity(principal string) access.Decision
}

var _ AccessDecider = (*access.Cache)(nil)

// Rule ids of the broker's own access refusals. The cache's decisions carry their own access:* ids.
const (
	RuleAccessNotConfigured = "access:not-configured"
	RuleAccessNoPrincipal   = "access:no-principal"
	RuleAccessUnknown       = "access:unknown-principal"
	RuleAccessNoVerb        = "access:no-verb"
	RuleAccessSudo          = "access:sudo"
)

// accessSudo refuses a request to a governed service that asks the forge to act as another user
// (Forgejo's and Gitea's Sudo header): the grants decide for the agent in the placeholder, and a
// credential that may act as anyone would carry the request out as someone else. Header names
// are canonicalised, so every spelling of Sudo is caught.
func accessSudo(r *http.Request) (access.Decision, bool) {
	if _, ok := r.Header["Sudo"]; !ok {
		return access.Decision{}, false
	}
	return access.Decision{Rule: RuleAccessSudo,
		Reason: "a Sudo header asks the forge to act as another user, which no grant allows"}, true
}

// accessIdentify runs first for a service governed by grants, before the local rules and before
// any credential is read: the decider must be wired, the placeholder must name an agent of this
// service, and the agent must be configured here. It returns the agent ("" when none was named)
// and, when ok is false, the refusal. PolicyVersion is the grants' in every case.
func (b *Broker) accessIdentify(r *http.Request, svc *policy.Service) (string, access.Decision, bool) {
	if b.access == nil {
		return "", access.Decision{Rule: RuleAccessNotConfigured,
			Reason: "this service is governed by grants and the broker has no grants to decide with"}, false
	}
	service, principal, ok := ParsePlaceholder(r.Header.Get("Authorization"))
	if ok && service != svc.Name {
		return "", access.Decision{
			Rule:          RuleAccessNoPrincipal,
			Reason:        "the placeholder is for another service: use this service's, which `stk run --principal` or `stk env --principal` gives",
			PolicyVersion: b.access.Identity("").PolicyVersion,
		}, false
	}
	if !ok || principal == "" {
		return "", access.Decision{
			Rule:          RuleAccessNoPrincipal,
			Reason:        "the placeholder names no agent: use the one `stk run --principal` or `stk env --principal` gives",
			PolicyVersion: b.access.Identity("").PolicyVersion,
		}, false
	}
	version := b.access.Identity(principal).PolicyVersion
	if !b.access.Known(principal) {
		return principal, access.Decision{Rule: RuleAccessUnknown,
			Reason: "the principal is not configured on this node", PolicyVersion: version}, false
	}
	return principal, access.Decision{Allow: true, PolicyVersion: version}, true
}

// accessDecide runs after the local rules allowed the request: grants never widen them. A
// repository request is decided by the agent's grants for its verb; one of the identity reads
// (rules.ForgeIdentity: GET /user, GET /version) only needs an active agent; anything else names
// no repository a grant could bound, so it has no verb and is refused.
func (b *Broker) accessDecide(r *http.Request, svc *policy.Service, principal string) access.Decision {
	escaped := r.URL.EscapedPath()
	if repo, verb, ok := rules.ForgeVerb(svc.APIPrefix(), r.Method, escaped); ok {
		return b.access.Decide(principal, svc.System(), repo, access.Verb(verb))
	}
	if rules.ForgeIdentity(svc.APIPrefix(), r.Method, escaped) {
		return b.access.Identity(principal)
	}
	return access.Decision{Rule: RuleAccessNoVerb, Reason: "no grant can decide this request: it names no repository verb",
		PolicyVersion: b.access.Identity(principal).PolicyVersion}
}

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
	// Account is principal's account on system, "" when unknown, not loaded or not active.
	Account(principal, system string) string
}

var _ AccessDecider = (*access.Cache)(nil)

// Rule ids of the broker's own access refusals. The cache's decisions carry their own access:* ids.
const (
	RuleAccessNotConfigured = "access:not-configured"
	RuleAccessNoPrincipal   = "access:no-principal"
	RuleAccessUnknown       = "access:unknown-principal"
	RuleAccessNoVerb        = "access:no-verb"
	RuleAccessSudo          = "access:sudo"
	// RuleAccessNoCredential refuses an allowed request by an agent with no credential of its own
	// on a service with no shared one (credential.ErrNoCredential): nothing can be sent for it.
	RuleAccessNoCredential = "access:no-credential"
)

// noCredentialReason is the reason given with RuleAccessNoCredential.
const noCredentialReason = "this agent has no credential of its own here and the service has no shared one"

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

// accessDecide runs after the local rules allowed the request: grants never widen them. Git's
// smart HTTP on a service with `git: true` is decided by the grants for its repository and verb
// (a fetch is read, a push propose). A repository request is decided by the agent's grants for
// its verb; one of the identity reads (rules.ForgeIdentity: GET /user, GET /version) only needs
// an active agent; anything else names no repository a grant could bound, so it has no verb and
// is refused. ask is the HeaderAccessRequest value when no grant covers the repository verb, ""
// otherwise.
func (b *Broker) accessDecide(r *http.Request, svc *policy.Service, principal string) (d access.Decision, ask string) {
	escaped := r.URL.EscapedPath()
	repo, verb, _, ok := gitRequest(r, svc)
	if !ok {
		repo, verb, ok = rules.ForgeVerb(svc.APIPrefix(), r.Method, escaped)
	}
	if ok {
		d = b.access.Decide(principal, svc.System(), repo, access.Verb(verb))
		if !d.Allow && d.Rule == access.RuleNoGrant {
			ask = askHeader(svc.System(), repo, verb)
		}
		return d, ask
	}
	if rules.ForgeIdentity(svc.APIPrefix(), r.Method, escaped) {
		return b.access.Identity(principal), ""
	}
	return access.Decision{Rule: RuleAccessNoVerb, Reason: "no grant can decide this request: it names no repository verb",
		PolicyVersion: b.access.Identity(principal).PolicyVersion}, ""
}

// gitRequest reports the repository, verb and git service of a git smart-HTTP request that svc
// carries: svc says `git: true` and the request is one of git's smart-HTTP shapes outside its API
// prefix.
func gitRequest(r *http.Request, svc *policy.Service) (repo, verb, service string, ok bool) {
	if !svc.Git() {
		return "", "", "", false
	}
	return rules.ForgeGitRequest(svc.APIPrefix(), r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
}

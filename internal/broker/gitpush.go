package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/catalog"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

// Rule ids of a push decided ref by ref.
const (
	RuleGitTag              = "access:git-tag"
	RuleGitRef              = "access:git-ref"
	RuleGitBranchName       = "access:git-branch-name"
	RuleGitDelete           = "access:git-delete"
	RuleGitProtected        = "access:git-protected"
	RuleGitCommandsTooLong  = "access:git-commands-too-long"
	RuleGitForgeUnreachable = "access:git-forge-unreachable"
	RuleGitEncoding         = "access:git-encoding"
	RuleGitPin              = "access:git-pin"
)

// RefSet is the set of rules a push is decided by.
type RefSet int

const (
	// RefSetAgent is the agent's own: rules 1–7 of DecidePush.
	RefSetAgent RefSet = iota
	// RefSetBench is RefSetAgent plus SuperBench's bookkeeping refs, for any principal:
	//
	//  B1. refs/heads/superbench/checkpoints/<32 lower-case hex> may be created and updated, never
	//      deleted (access:git-delete); rule 6 applies to it;
	//  B2. refs/tags/superbench/pins/<32 hex>/<32 hex>/<member> may only be created (old all
	//      zeros, new not): anything else is refused (access:git-pin). It is not read from the
	//      forge. <member> is [a-z0-9][a-z0-9_-]{0,63}.
	//
	// B1 and B2 are decided before rules 1–5; every other ref is decided by them as for an agent.
	RefSetBench
)

// RefSetFor is the ref set a service's `git_refs` names; ok is false for a value it does not know.
func RefSetFor(gitRefs string) (RefSet, bool) {
	switch gitRefs {
	case "":
		return RefSetAgent, true
	case catalog.GitRefsBench:
		return RefSetBench, true
	}
	return 0, false
}

// RefDecision is the decision on one ref of a push. Rule and Reason are set when Allow is false.
type RefDecision struct {
	Ref, Rule, Reason string
	Allow             bool
}

// BranchState is what the forge says of a branch: whether it exists and, if so, whether the
// caller may push to it (branch protection).
type BranchState struct{ Exists, CanPush bool }

// DecidePush decides each ref of a push by an agent whose forge account is login:
//
//  1. refs/tags/** is refused (access:git-tag);
//  2. anything else outside refs/heads/, or a name git would not accept, is refused (access:git-ref);
//  3. refs/heads/<login>/** may be created, updated, forced and deleted;
//  4. refs/heads/card/** may be created and updated, never deleted (access:git-delete);
//  5. any other branch is refused (access:git-branch-name);
//  6. a branch allowed by 3–4 that exists on the forge needs the forge to let the caller push
//     to it (access:git-protected); a forge that cannot say is a refusal
//     (access:git-forge-unreachable). branch is asked only when rules 1–5 refused no ref;
//  7. one refused ref refuses the push: ok is true only when every ref is allowed.
//
// A login that is empty, that cannot stand as a Basic user, that names a path or that is "stk"
// (the Basic user that stands in for none) or "card" gives no own namespace.
func DecidePush(login string, updates []RefUpdate, branch func(name string) (BranchState, error)) (refs []RefDecision, ok bool) {
	return DecidePushWith(RefSetAgent, login, updates, branch)
}

// DecidePushWith is DecidePush under the ref set set. A set it does not know refuses every ref
// (access:git-ref) without asking the forge.
func DecidePushWith(set RefSet, login string, updates []RefUpdate, branch func(name string) (BranchState, error)) (refs []RefDecision, ok bool) {
	own := ""
	if usableLogin(login) {
		own = login
	}
	refs = make([]RefDecision, len(updates))
	ok = true
	for i, u := range updates {
		switch set {
		case RefSetAgent:
			refs[i] = decideRef(own, u)
		case RefSetBench:
			var bench bool
			if refs[i], bench = decideBenchRef(u); !bench {
				refs[i] = decideRef(own, u)
			}
		default:
			refs[i] = RefDecision{Ref: u.Ref, Rule: RuleGitRef, Reason: "this service's ref set is unknown"}
		}
		ok = ok && refs[i].Allow
	}
	if !ok {
		return refs, false
	}
	for i, u := range updates {
		// Only a branch is read from the forge: a pin tag (B2) is decided by its shape alone.
		name, isBranch := strings.CutPrefix(u.Ref, "refs/heads/")
		if !isBranch {
			continue
		}
		st, err := branch(name)
		switch {
		case err != nil:
			refs[i] = RefDecision{Ref: u.Ref, Rule: RuleGitForgeUnreachable, Reason: "the forge could not say whether this branch is protected"}
		case st.Exists && !st.CanPush:
			refs[i] = RefDecision{Ref: u.Ref, Rule: RuleGitProtected, Reason: "the forge protects this branch from this account"}
		}
		ok = ok && refs[i].Allow
	}
	return refs, ok
}

// decideRef applies rules 1–5 to one ref.
func decideRef(own string, u RefUpdate) RefDecision {
	refuse := func(rule, reason string) RefDecision { return RefDecision{Ref: u.Ref, Rule: rule, Reason: reason} }
	if strings.HasPrefix(u.Ref, "refs/tags/") {
		return refuse(RuleGitTag, "a tag cannot be pushed")
	}
	branch, isBranch := strings.CutPrefix(u.Ref, "refs/heads/")
	if !isBranch || branch == "" || !validRefName(u.Ref) {
		return refuse(RuleGitRef, "only a branch under refs/heads/ can be pushed")
	}
	if first, rest, nested := strings.Cut(branch, "/"); own != "" && nested && rest != "" && asciiEqualFold(first, own) {
		return RefDecision{Ref: u.Ref, Allow: true}
	}
	if rest, card := strings.CutPrefix(branch, "card/"); card && rest != "" {
		if isZeroOID(u.New) {
			return refuse(RuleGitDelete, "a card branch cannot be deleted")
		}
		return RefDecision{Ref: u.Ref, Allow: true}
	}
	where := "push to card/…"
	if own != "" {
		where = "push to " + own + "/… or card/…"
	}
	return refuse(RuleGitBranchName, where)
}

// Prefixes of SuperBench's bookkeeping refs.
const (
	benchCheckpointPrefix = "refs/heads/superbench/checkpoints/"
	benchPinPrefix        = "refs/tags/superbench/pins/"
)

// decideBenchRef applies B1 and B2 to one ref; bench is false for a ref of neither shape, which
// the agent's rules then decide.
func decideBenchRef(u RefUpdate) (d RefDecision, bench bool) {
	if id, ok := strings.CutPrefix(u.Ref, benchCheckpointPrefix); ok && isBenchID(id) {
		if isZeroOID(u.New) {
			return RefDecision{Ref: u.Ref, Rule: RuleGitDelete, Reason: "a checkpoint branch cannot be deleted"}, true
		}
		return RefDecision{Ref: u.Ref, Allow: true}, true
	}
	if rest, ok := strings.CutPrefix(u.Ref, benchPinPrefix); ok {
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && isBenchID(parts[0]) && isBenchID(parts[1]) && isPinMember(parts[2]) {
			if !isZeroOID(u.Old) || isZeroOID(u.New) {
				return RefDecision{Ref: u.Ref, Rule: RuleGitPin, Reason: "a pin tag can only be created"}, true
			}
			return RefDecision{Ref: u.Ref, Allow: true}, true
		}
	}
	// A superbench/... ref of neither shape falls to the agent's rules, rule 3 included: no forge
	// login may be "superbench" under the workspace's rules, so none owns that namespace.
	return RefDecision{}, false
}

// isBenchID reports 32 lower-case hex digits: a bench id or a pin's generation.
func isBenchID(s string) bool { return len(s) == 32 && isLowerHex(s) }

// isPinMember reports a pin's member name: [a-z0-9][a-z0-9_-]{0,63}.
func isPinMember(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		lowerOrDigit := ('a' <= c && c <= 'z') || ('0' <= c && c <= '9')
		if !lowerOrDigit && (i == 0 || (c != '_' && c != '-')) {
			return false
		}
	}
	return true
}

// asciiEqualFold is strings.EqualFold with ASCII case folding only: a Unicode fold (the Kelvin
// sign for k, the long s for s) never makes another name match a login.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// usableLogin reports whether login can name an own namespace.
func usableLogin(login string) bool {
	return login != "" && gitUser(login) == login && !strings.Contains(login, "/") &&
		!strings.EqualFold(login, "stk") && !strings.EqualFold(login, "card")
}

// validRefName is git's check_refname_format, conservatively: a name it refuses is refused here
// before a prefix is matched against it.
func validRefName(ref string) bool {
	if ref == "@" || strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") ||
		strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.Contains(ref, "//") {
		return false
	}
	for _, c := range ref {
		if c < 0x20 || (c >= 0x7f && c <= 0x9f) || strings.ContainsRune(" ~^:?*[\\", c) {
			return false
		}
	}
	for _, part := range strings.Split(ref, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

// branchMaxBody caps the forge's answer about one branch.
const branchMaxBody = 1 << 20

// forgeBranch asks the forge about one branch of repo (owner/name) with the caller's own Basic
// credential, through the broker's upstream client: 200 is an existing branch and whether the
// caller may push to it, 404 no branch, anything else an error.
func (b *Broker) forgeBranch(ctx context.Context, svc *policy.Service, repo, user, secret, name string) (BranchState, error) {
	owner, repoName, _ := strings.Cut(repo, "/")
	base := strings.TrimRight(svc.APIPrefix(), "/") + "/repos/"
	u := url.URL{Scheme: "https", Host: svc.Entry().Host,
		Path:    base + owner + "/" + repoName + "/branches/" + name,
		RawPath: base + url.PathEscape(owner) + "/" + url.PathEscape(repoName) + "/branches/" + url.PathEscape(name)}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return BranchState{}, errors.New("the branch request could not be built")
	}
	req.Header.Set("Accept", "application/json")
	credential.ReplaceBasic(req, user, secret)
	client := &http.Client{Transport: b.upstream, Timeout: branchReadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return BranchState{}, errors.New("the forge could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return BranchState{}, nil
	case http.StatusOK:
	default:
		return BranchState{}, fmt.Errorf("the forge answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, branchMaxBody+1))
	if err != nil || len(body) > branchMaxBody {
		return BranchState{}, errors.New("the branch answer was unreadable or too large")
	}
	var br struct {
		UserCanPush bool `json:"user_can_push"`
	}
	if err := json.Unmarshal(body, &br); err != nil {
		return BranchState{}, errors.New("the answer is not a branch")
	}
	return BranchState{Exists: true, CanPush: br.UserCanPush}, nil
}

// branchReadTimeout bounds one branch read; pushBranchBudget bounds all of one push's branch
// reads together, so a slow forge cannot hold a push for 256 times the first. Variables only so a
// test can shorten them.
var (
	branchReadTimeout = 30 * time.Second
	pushBranchBudget  = 60 * time.Second
)

// maxPushRefs is the most ref updates one push may carry.
const maxPushRefs = 256

// pushDrainLimit bounds how much of a refused push's pack is read and discarded before the answer,
// so the client is not cut off mid-upload before it can read why.
const pushDrainLimit = 64 << 20

// checkPush decides a receive-pack POST ref by ref before anything is forwarded. It returns true
// when the push may go on, with r.Body restored to the bytes the client sent; otherwise it has
// answered and recorded the refusal. secret reads the caller's credential once, for the branch
// reads and the push itself.
func (b *Broker) checkPush(w http.ResponseWriter, r *http.Request, rec *Record, svc *policy.Service, repo, principal string, secret func() (string, error)) bool {
	if len(r.Header.Values("Content-Encoding")) > 0 {
		drainPush(r)
		b.refuse(w, *rec, RuleGitEncoding, "push bodies must not be content-encoded")
		return false
	}
	if r.Body == nil {
		b.refuse(w, *rec, RuleGitRef, "the push carries no command list")
		return false
	}
	rest := r.Body
	updates, caps, read, err := ParsePushCommands(rest, pushCommandsLimit)
	r.Body = readCloser{io.MultiReader(bytes.NewReader(read), rest), rest}
	if err != nil {
		drainPush(r)
		if errors.Is(err, ErrCommandsTooLong) {
			b.refuse(w, *rec, RuleGitCommandsTooLong, "the push's command list is longer than 1 MiB")
		} else {
			b.refuse(w, *rec, RuleGitRef, "the push's command list could not be read")
		}
		return false
	}
	if len(updates) > maxPushRefs {
		drainPush(r)
		b.refuse(w, *rec, RuleGitCommandsTooLong, fmt.Sprintf("a push may update at most %d refs", maxPushRefs))
		return false
	}
	// A push with no commands is git's probe only when nothing follows the flush.
	if len(updates) == 0 {
		var one [1]byte
		if n, _ := io.ReadFull(rest, one[:]); n > 0 {
			drainPush(r)
			b.refuse(w, *rec, RuleGitRef, "a push with no ref update carries nothing after it")
			return false
		}
	}
	account := b.access.Account(principal, svc.System())
	ctx, cancel := context.WithTimeout(r.Context(), pushBranchBudget)
	defer cancel()
	// A credential that cannot be read is answered as for any request, not as a forge failure.
	var credErr error
	set, known := RefSetFor(svc.GitRefs())
	if !known {
		// A loaded policy never carries one; an unknown set is refused, never read as another.
		set = RefSet(-1)
	}
	refs, ok := DecidePushWith(set, account, updates, func(name string) (BranchState, error) {
		s, err := secret()
		if err != nil {
			credErr = err
			return BranchState{}, err
		}
		return b.forgeBranch(ctx, svc, repo, gitUser(account), s, name)
	})
	// An allowed push is sent with the credential next, so an agent with none is refused here, in
	// git's protocol, like a ref; a push with no ref update (git's probe) is left to the request.
	if credErr == nil && ok && len(refs) > 0 && svc.Entry().Auth != catalog.AuthNone {
		_, credErr = secret()
	}
	if errors.Is(credErr, credential.ErrNoCredential) {
		for i := range refs {
			refs[i] = RefDecision{Ref: refs[i].Ref, Rule: RuleAccessNoCredential, Reason: noCredentialReason}
		}
		ok = false
	} else if credErr != nil {
		drainPush(r)
		b.noCredential(w, *rec, svc, credErr)
		return false
	}
	rec.Refs = make([]string, len(refs))
	first := ""
	for i, d := range refs {
		rec.Refs[i] = d.Ref + " allow"
		if !d.Allow {
			rec.Refs[i] = d.Ref + " " + d.Rule
			if first == "" {
				first = d.Rule
			}
		}
	}
	if ok {
		return true
	}
	drainPush(r)
	b.denied.Add(1)
	rec.Rule = first
	rec.Status = "403 denied: " + first + " (answered in git's protocol)"
	b.record(*rec)
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ReceivePackRefusal(caps, refs))
	return false
}

// refuseDiscovery answers a refused GET info/refs?service=… in git's protocol, so git prints the
// rule; the refusal is recorded as any other.
func (b *Broker) refuseDiscovery(w http.ResponseWriter, rec Record, service, id, reason string) {
	b.denied.Add(1)
	rec.Rule = id
	rec.Status = "403 denied: " + id + " (answered in git's protocol)"
	b.record(rec)
	w.Header().Set("Content-Type", "application/x-"+service+"-advertisement")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(AdvertisementRefusal(service, id, reason))
}

// drainPush reads and discards what is left of a refused push, up to pushDrainLimit.
func drainPush(r *http.Request) {
	if r.Body != nil {
		_, _ = io.CopyN(io.Discard, r.Body, pushDrainLimit)
	}
}

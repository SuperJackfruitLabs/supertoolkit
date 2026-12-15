package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/rules"
)

// branchesOf answers a branch read from a fixed table: absent names do not exist, err fails all.
func branchesOf(m map[string]BranchState, err error, asked *[]string) func(string) (BranchState, error) {
	return func(name string) (BranchState, error) {
		if asked != nil {
			*asked = append(*asked, name)
		}
		if err != nil {
			return BranchState{}, err
		}
		return m[name], nil
	}
}

// decidePushCase is one ref of a push by coder-kai and the rule expected to decide it.
type decidePushCase struct {
	name     string
	old, new string
	ref      string
	branches map[string]BranchState
	readErr  error
	rule     string // "" is allowed
}

var openBranches = map[string]BranchState{
	"coder-kai/old": {Exists: true, CanPush: true},
	"card/card_1":   {Exists: true, CanPush: true},
	"card/locked":   {Exists: true, CanPush: false},
}

// agentPushCases is the agent's ref policy (rules 1–7), which the agent ref set keeps exactly.
func agentPushCases() []decidePushCase {
	open := openBranches
	return []decidePushCase{
		{"own create", zeroOID, oidA, "refs/heads/coder-kai/x", open, nil, ""},
		{"own update or force", oidA, oidB, "refs/heads/coder-kai/old", open, nil, ""},
		{"own delete", oidA, zeroOID, "refs/heads/coder-kai/old", open, nil, ""},
		{"own, other case", zeroOID, oidA, "refs/heads/Coder-Kai/x", open, nil, ""},
		{"own name without a slash", zeroOID, oidA, "refs/heads/coder-kai", open, nil, "access:git-branch-name"},
		{"card create", zeroOID, oidA, "refs/heads/card/card_2", open, nil, ""},
		{"card update", oidA, oidB, "refs/heads/card/card_1", open, nil, ""},
		{"card delete", oidA, zeroOID, "refs/heads/card/card_1", open, nil, "access:git-delete"},
		{"card itself", zeroOID, oidA, "refs/heads/card", open, nil, "access:git-branch-name"},
		{"main", oidA, oidB, "refs/heads/main", open, nil, "access:git-branch-name"},
		{"another login", zeroOID, oidA, "refs/heads/coder-bob/x", open, nil, "access:git-branch-name"},
		{"tag", zeroOID, oidA, "refs/tags/v1", open, nil, "access:git-tag"},
		{"notes", zeroOID, oidA, "refs/notes/x", open, nil, "access:git-ref"},
		{"bare name", zeroOID, oidA, "main", open, nil, "access:git-ref"},
		{"dot-dot", zeroOID, oidA, "refs/heads/coder-kai/../main", open, nil, "access:git-ref"},
		{"trailing slash", zeroOID, oidA, "refs/heads/card/", open, nil, "access:git-ref"},
		{"lock suffix", zeroOID, oidA, "refs/heads/coder-kai/x.lock", open, nil, "access:git-ref"},
		{"control byte", zeroOID, oidA, "refs/heads/coder-kai/a\x01b", open, nil, "access:git-ref"},
		{"protected card", oidA, oidB, "refs/heads/card/locked", open, nil, "access:git-protected"},
		{"forge unreachable", oidA, oidB, "refs/heads/card/card_1", open, errors.New("down"), "access:git-forge-unreachable"},
		{"Kelvin sign is not k", zeroOID, oidA, "refs/heads/\u212aoder-kai/x", open, nil, "access:git-branch-name"},
		{"C1 control", zeroOID, oidA, "refs/heads/coder-kai/a\u0085b", open, nil, "access:git-ref"},
		{"C1 control CSI", zeroOID, oidA, "refs/heads/card/a\u009bb", open, nil, "access:git-ref"},
	}
}

// checkDecision runs one case through decide and checks the rule that decided it.
func checkDecision(t *testing.T, c decidePushCase, decide func([]RefUpdate, func(string) (BranchState, error)) ([]RefDecision, bool)) {
	t.Helper()
	refs, ok := decide([]RefUpdate{{c.old, c.new, c.ref}}, branchesOf(c.branches, c.readErr, nil))
	if len(refs) != 1 || refs[0].Ref != c.ref {
		t.Fatalf("refs = %+v", refs)
	}
	if c.rule == "" {
		if !ok || !refs[0].Allow || refs[0].Rule != "" {
			t.Fatalf("got %+v ok=%v, want allowed", refs[0], ok)
		}
		return
	}
	if ok || refs[0].Allow || refs[0].Rule != c.rule || refs[0].Reason == "" {
		t.Fatalf("got %+v ok=%v, want refused by %s", refs[0], ok, c.rule)
	}
}

func TestDecidePush(t *testing.T) {
	for _, c := range agentPushCases() {
		t.Run(c.name, func(t *testing.T) {
			checkDecision(t, c, func(u []RefUpdate, br func(string) (BranchState, error)) ([]RefDecision, bool) {
				return DecidePush("coder-kai", u, br)
			})
		})
	}
}

// Bench bookkeeping refs: a checkpoint branch id and a pin's bench id and generation are 32
// lower-case hex digits.
const (
	benchID   = "0123456789abcdef0123456789abcdef"
	benchGen  = "fedcba9876543210fedcba9876543210"
	benchCP   = "refs/heads/superbench/checkpoints/" + benchID
	benchPin  = "refs/tags/superbench/pins/" + benchID + "/" + benchGen + "/web"
	benchPins = "refs/tags/superbench/pins/" + benchID + "/" + benchGen + "/"
)

// The agent ref set is the 5a policy exactly: every 5a case decides the same, and the bench
// bookkeeping refs are refused as any other tag or branch.
func TestDecidePushAgentUnchanged(t *testing.T) {
	cases := append(agentPushCases(),
		decidePushCase{"pin is a tag", zeroOID, oidA, benchPin, nil, nil, "access:git-tag"},
		decidePushCase{"checkpoint is another branch", zeroOID, oidA, benchCP, nil, nil, "access:git-branch-name"},
	)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			checkDecision(t, c, func(u []RefUpdate, br func(string) (BranchState, error)) ([]RefDecision, bool) {
				return DecidePushWith(RefSetAgent, "coder-kai", u, br)
			})
			checkDecision(t, c, func(u []RefUpdate, br func(string) (BranchState, error)) ([]RefDecision, bool) {
				return DecidePush("coder-kai", u, br)
			})
		})
	}
}

// The bench ref set adds SuperBench's checkpoint branch (created and updated, never deleted) and
// its pin tags (created only) to the agent's rules, for any principal.
func TestDecidePushBench(t *testing.T) {
	open := map[string]BranchState{
		"superbench/checkpoints/" + benchID:                 {Exists: true, CanPush: true},
		"superbench/checkpoints/" + strings.Repeat("9", 32): {Exists: true, CanPush: false},
		"card/c1": {Exists: true, CanPush: true},
	}
	cases := []decidePushCase{
		{"checkpoint create", zeroOID, oidA, "refs/heads/superbench/checkpoints/" + strings.Repeat("a", 32), open, nil, ""},
		{"checkpoint update", oidA, oidB, benchCP, open, nil, ""},
		{"checkpoint delete", oidA, zeroOID, benchCP, open, nil, "access:git-delete"},
		{"checkpoint not hex", zeroOID, oidA, "refs/heads/superbench/checkpoints/xyz", open, nil, "access:git-branch-name"},
		{"checkpoint upper-case hex", zeroOID, oidA, "refs/heads/superbench/checkpoints/" + strings.ToUpper(benchID), open, nil, "access:git-branch-name"},
		{"checkpoint 31 digits", zeroOID, oidA, "refs/heads/superbench/checkpoints/" + benchID[:31], open, nil, "access:git-branch-name"},
		{"checkpoint nested", zeroOID, oidA, benchCP + "/x", open, nil, "access:git-branch-name"},
		{"checkpoints itself", zeroOID, oidA, "refs/heads/superbench/checkpoints", open, nil, "access:git-branch-name"},
		{"other superbench branch", zeroOID, oidA, "refs/heads/superbench/x", open, nil, "access:git-branch-name"},
		{"checkpoint protected", oidA, oidB, "refs/heads/superbench/checkpoints/" + strings.Repeat("9", 32), open, nil, "access:git-protected"},
		{"checkpoint forge unreachable", oidA, oidB, benchCP, open, errors.New("down"), "access:git-forge-unreachable"},
		{"pin create", zeroOID, oidA, benchPin, open, nil, ""},
		{"pin create, member with _ and -", zeroOID, oidA, benchPins + "a_b-1", open, nil, ""},
		{"pin create, 64-byte member", zeroOID, oidA, benchPins + "a" + strings.Repeat("b", 63), open, nil, ""},
		{"pin update", oidA, oidB, benchPin, open, nil, "access:git-pin"},
		{"pin delete", oidA, zeroOID, benchPin, open, nil, "access:git-pin"},
		{"pin with no member", zeroOID, oidA, "refs/tags/superbench/pins/" + benchID + "/" + benchGen, open, nil, "access:git-tag"},
		{"pin with an empty member", zeroOID, oidA, benchPins, open, nil, "access:git-tag"},
		{"pin with upper-case hex", zeroOID, oidA, "refs/tags/superbench/pins/" + strings.ToUpper(benchID) + "/" + benchGen + "/web", open, nil, "access:git-tag"},
		{"pin with a short generation", zeroOID, oidA, "refs/tags/superbench/pins/" + benchID + "/" + benchGen[:31] + "/web", open, nil, "access:git-tag"},
		{"pin member starting with -", zeroOID, oidA, benchPins + "-x", open, nil, "access:git-tag"},
		{"pin member with upper case", zeroOID, oidA, benchPins + "Web", open, nil, "access:git-tag"},
		{"pin member of 65 bytes", zeroOID, oidA, benchPins + "a" + strings.Repeat("b", 64), open, nil, "access:git-tag"},
		{"pin nested deeper", zeroOID, oidA, benchPin + "/x", open, nil, "access:git-tag"},
		{"another tag", zeroOID, oidA, "refs/tags/v1", open, nil, "access:git-tag"},
		{"card still allowed", oidA, oidB, "refs/heads/card/c1", open, nil, ""},
		{"card delete still refused", oidA, zeroOID, "refs/heads/card/c1", open, nil, "access:git-delete"},
		{"own still allowed", zeroOID, oidA, "refs/heads/coder-kai/x", open, nil, ""},
		{"main still refused", oidA, oidB, "refs/heads/main", open, nil, "access:git-branch-name"},
		{"notes still refused", zeroOID, oidA, "refs/notes/x", open, nil, "access:git-ref"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			checkDecision(t, c, func(u []RefUpdate, br func(string) (BranchState, error)) ([]RefDecision, bool) {
				return DecidePushWith(RefSetBench, "coder-kai", u, br)
			})
		})
	}
	// Any principal may push them, with or without a forge account.
	for _, login := range []string{"", "stk", "superbench"} {
		refs, ok := DecidePushWith(RefSetBench, login, []RefUpdate{{zeroOID, oidA, benchPin}, {oidA, oidB, benchCP}}, branchesOf(open, nil, nil))
		if !ok {
			t.Fatalf("login %q: %+v, want both allowed", login, refs)
		}
		refs, _ = DecidePushWith(RefSetBench, login, []RefUpdate{{oidA, zeroOID, benchCP}}, branchesOf(open, nil, nil))
		if refs[0].Rule != "access:git-delete" {
			t.Fatalf("login %q: checkpoint delete = %+v, want access:git-delete", login, refs)
		}
	}
	// A pin is never read from the forge; a checkpoint branch is.
	var asked []string
	if _, ok := DecidePushWith(RefSetBench, "coder-kai", []RefUpdate{{zeroOID, oidA, benchPin}, {oidA, oidB, benchCP}}, branchesOf(open, nil, &asked)); !ok {
		t.Fatal("pin and checkpoint refused")
	}
	if strings.Join(asked, ",") != "superbench/checkpoints/"+benchID {
		t.Fatalf("branch reads %v, want the checkpoint branch only", asked)
	}
	// The reason says what a pin allows.
	refs, _ := DecidePushWith(RefSetBench, "coder-kai", []RefUpdate{{oidA, oidB, benchPin}}, branchesOf(open, nil, nil))
	if refs[0].Reason != "a pin tag can only be created" {
		t.Fatalf("reason = %q", refs[0].Reason)
	}
}

// A ref set the broker does not know refuses every ref: it never falls back to another set.
func TestDecidePushUnknownRefSetRefuses(t *testing.T) {
	var asked []string
	refs, ok := DecidePushWith(RefSet(99), "coder-kai", []RefUpdate{{zeroOID, oidA, "refs/heads/card/c1"}}, branchesOf(nil, nil, &asked))
	if ok || refs[0].Allow || refs[0].Rule != "access:git-ref" || len(asked) != 0 {
		t.Fatalf("refs = %+v ok=%v asked=%v, want refused by access:git-ref with no branch read", refs, ok, asked)
	}
}

// The own namespace is matched with ASCII case folding only: a Unicode fold (Kelvin sign for k,
// long s for s) never makes another name the agent's.
func TestDecidePushOwnMatchIsASCII(t *testing.T) {
	for login, ref := range map[string]string{"kai": "refs/heads/\u212aai/x", "skip": "refs/heads/\u017fkip/x"} {
		refs, ok := DecidePush(login, []RefUpdate{{zeroOID, oidA, ref}}, branchesOf(nil, nil, nil))
		if ok || refs[0].Rule != "access:git-branch-name" {
			t.Fatalf("login %q, %q = %+v, want access:git-branch-name", login, ref, refs)
		}
	}
	if refs, ok := DecidePush("kai", []RefUpdate{{zeroOID, oidA, "refs/heads/KAI/x"}}, branchesOf(nil, nil, nil)); !ok {
		t.Fatalf("ASCII case folding lost: %+v", refs)
	}
}

// The branch-name refusal tells the agent where it may push.
func TestDecidePushBranchNameReason(t *testing.T) {
	refs, _ := DecidePush("coder-kai", []RefUpdate{{zeroOID, oidA, "refs/heads/main"}}, branchesOf(nil, nil, nil))
	if refs[0].Reason != "push to coder-kai/… or card/…" {
		t.Fatalf("reason = %q", refs[0].Reason)
	}
}

// One refused ref refuses the whole push; the allowed one is reported cancelled, and the forge is
// not asked about branches once the push is refused.
func TestDecidePushOneRefusalRefusesAll(t *testing.T) {
	var asked []string
	refs, ok := DecidePush("coder-kai", []RefUpdate{
		{zeroOID, oidA, "refs/heads/coder-kai/x"},
		{zeroOID, oidA, "refs/tags/v1"},
	}, branchesOf(nil, nil, &asked))
	if ok || len(refs) != 2 {
		t.Fatalf("refs = %+v ok=%v, want refused", refs, ok)
	}
	if !refs[0].Allow || refs[1].Rule != "access:git-tag" {
		t.Fatalf("refs = %+v, want the own branch allowed but cancelled and the tag refused", refs)
	}
	if len(asked) != 0 {
		t.Fatalf("branch reads %v for a refused push", asked)
	}
	if string(ReceivePackRefusal(nil, refs)) == "" {
		t.Fatal("no report")
	}
}

// Only branches the policy allows are read from the forge, and every one of them is.
func TestDecidePushReadsAllowedBranchesOnly(t *testing.T) {
	var asked []string
	_, ok := DecidePush("coder-kai", []RefUpdate{
		{zeroOID, oidA, "refs/heads/coder-kai/x"},
		{oidA, oidB, "refs/heads/card/card_1"},
	}, branchesOf(nil, nil, &asked))
	if !ok || strings.Join(asked, ",") != "coder-kai/x,card/card_1" {
		t.Fatalf("ok=%v asked=%v", ok, asked)
	}
}

// With no usable forge account there is no own namespace: "stk", which stands in for the Basic
// user, is never one, and neither is a login gitUser would refuse or one that names card.
func TestDecidePushNoLogin(t *testing.T) {
	for _, login := range []string{"", "stk", "STK", "a b", "a:b", "a\u0085b", "a\u2028b", "a/b", "card"} {
		refs, ok := DecidePush(login, []RefUpdate{
			{zeroOID, oidA, "refs/heads/x/y"},
			{zeroOID, oidA, "refs/heads/stk/y"},
			{zeroOID, oidA, "refs/heads/" + login + "/y"},
		}, branchesOf(nil, nil, nil))
		if ok {
			t.Fatalf("login %q: push allowed: %+v", login, refs)
		}
		for _, d := range refs {
			// card/y is a card branch whatever the login; the card login gives nothing more.
			if d.Allow && d.Ref != "refs/heads/card/y" {
				t.Fatalf("login %q: %s allowed as own", login, d.Ref)
			}
		}
		refs, ok = DecidePush(login, []RefUpdate{{zeroOID, oidA, "refs/heads/card/card_1"}}, branchesOf(nil, nil, nil))
		if !ok || !refs[0].Allow {
			t.Fatalf("login %q: card branch = %+v, want allowed", login, refs)
		}
		refs, _ = DecidePush(login, []RefUpdate{{oidA, zeroOID, "refs/heads/card/card_1"}}, branchesOf(nil, nil, nil))
		if refs[0].Rule != "access:git-delete" {
			t.Fatalf("login %q: card delete = %+v, want access:git-delete", login, refs)
		}
	}
}

// The probe and an empty command list decide nothing and refuse nothing.
func TestDecidePushNoUpdates(t *testing.T) {
	if refs, ok := DecidePush("coder-kai", nil, branchesOf(nil, errors.New("never asked"), nil)); !ok || len(refs) != 0 {
		t.Fatalf("refs = %+v ok=%v", refs, ok)
	}
}

func TestGitUserRefusesUnicodeControlAndSpace(t *testing.T) {
	for _, in := range []string{"a\u0085b", "a\u00a0b", "a\u2028b", "a\u3000b", "\u200b" + "\u0009"} {
		if got := gitUser(in); got != "stk" {
			t.Errorf("gitUser(%q) = %q, want stk", in, got)
		}
	}
	if gitUser("rakésh") != "rakésh" {
		t.Error("a printable non-ASCII login was refused")
	}
}

// --- through the broker ---

// push sends a receive-pack POST for acme/web as prnOwn with body and extra headers.
func (r *accessRig) push(t *testing.T, principal, body string, extra map[string]string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://forge.example.test/acme/web.git/git-receive-pack", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+PlaceholderFor("forge", principal))
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

// branchReads answers the fake forge's branch API from states (absent → 404), or with status
// when it is not 0.
func (r *accessRig) branchReads(states map[string]bool, status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forge = func(w http.ResponseWriter, req *http.Request) bool {
		const prefix = "/api/v1/repos/acme/web/branches/"
		if !strings.HasPrefix(req.URL.EscapedPath(), prefix) {
			return false
		}
		if status != 0 {
			w.WriteHeader(status)
			return true
		}
		canPush, ok := states[strings.TrimPrefix(req.URL.Path, prefix)]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "x", "user_can_push": canPush})
		return true
	}
}

const pushPack = "PACK\x00\x00\x00\x02\x00\x00\x00\x00pack-bytes"

func pushBody(lines ...string) string {
	var b strings.Builder
	for i, l := range lines {
		if i == 0 {
			l += "\x00report-status side-band-64k"
		}
		b.WriteString(pkt(l + "\n"))
	}
	return b.String() + "0000" + pushPack
}

func TestGitPushOwnBranchForwardedWhole(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	r.branchReads(map[string]bool{}, 0)
	body := pushBody(zeroOID+" "+oidA+" refs/heads/coder-kai/x", oidA+" "+oidB+" refs/heads/card/card_1")
	st, _, resp := r.push(t, prnOwn, body, nil)
	if st != 200 {
		t.Fatalf("got %d %q", st, resp)
	}
	hits := r.upstream()
	if len(hits) != 3 {
		t.Fatalf("forge saw %+v, want two branch reads and the push", hits)
	}
	for _, h := range hits[:2] {
		if h.Method != "GET" || h.Auth != basicAuth("coder-kai", ownFake) {
			t.Fatalf("branch read %+v, want GET with the agent's own Basic credential", h)
		}
	}
	if hits[0].Path != "/api/v1/repos/acme/web/branches/coder-kai%2Fx" || hits[1].Path != "/api/v1/repos/acme/web/branches/card%2Fcard_1" {
		t.Fatalf("branch reads %q %q", hits[0].Path, hits[1].Path)
	}
	if hits[2].Path != "/acme/web.git/git-receive-pack" || hits[2].Body != body || hits[2].Auth != basicAuth("coder-kai", ownFake) {
		t.Fatalf("push = %+v, want the body forwarded byte for byte", hits[2])
	}
	if calls := r.sources(); len(calls) != 1 {
		t.Fatalf("secret source read %v, want once", calls)
	}
	rec := r.lastRecord(t)
	if strings.Join(rec.Refs, ",") != "refs/heads/coder-kai/x allow,refs/heads/card/card_1 allow" || rec.Rule != "builtin:git" {
		t.Fatalf("record = %+v", rec)
	}
}

// pushRefused asserts a refusal in git's protocol: 200, report-status naming the rule, the push
// never forwarded.
func (r *accessRig) pushRefused(t *testing.T, st int, hdr http.Header, resp, rule string, branchReads int) Record {
	t.Helper()
	if st != 200 || hdr.Get("Content-Type") != "application/x-git-receive-pack-result" || !strings.Contains(resp, "ng ") || !strings.Contains(resp, " "+rule+": ") {
		t.Fatalf("got %d %v %q, want a report-status refusal by %s", st, hdr, resp, rule)
	}
	hits := r.upstream()
	if len(hits) != branchReads {
		t.Fatalf("forge saw %+v, want %d branch reads and no push", hits, branchReads)
	}
	for _, h := range hits {
		if h.Method != "GET" {
			t.Fatalf("forge saw %+v for a refused push", h)
		}
	}
	rec := r.lastRecord(t)
	if rec.Rule != rule || !strings.HasPrefix(rec.Status, "403 denied: "+rule) || len(rec.Refs) == 0 {
		t.Fatalf("record = %+v, want a refusal by %s with refs", rec, rule)
	}
	if r.broker.Stats().Denied != 1 {
		t.Fatalf("stats %+v, want one denial", r.broker.Stats())
	}
	return rec
}

func TestGitPushTagRefusedWithoutReadingTheCredential(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	r.branchReads(map[string]bool{}, 0)
	st, hdr, resp := r.push(t, prnOwn, pushBody(zeroOID+" "+oidA+" refs/heads/coder-kai/x", zeroOID+" "+oidA+" refs/tags/v1"), nil)
	rec := r.pushRefused(t, st, hdr, resp, "access:git-tag", 0)
	if strings.Join(rec.Refs, ",") != "refs/heads/coder-kai/x allow,refs/tags/v1 access:git-tag" {
		t.Fatalf("refs = %q", rec.Refs)
	}
	if !strings.Contains(resp, "ng refs/heads/coder-kai/x refused with the rest of this push") {
		t.Fatalf("report %q does not name the cancelled ref", resp)
	}
	if calls := r.sources(); len(calls) != 0 {
		t.Fatalf("secret source read %v for a push the policy refused", calls)
	}
}

func TestGitPushProtectedBranchRefused(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	r.branchReads(map[string]bool{"card/locked": false}, 0)
	st, hdr, resp := r.push(t, prnOwn, pushBody(oidA+" "+oidB+" refs/heads/card/locked"), nil)
	r.pushRefused(t, st, hdr, resp, "access:git-protected", 1)
}

func TestGitPushForgeUnreachableRefused(t *testing.T) {
	for _, status := range []int{500, 401, 302} {
		r := newAccessRigGit(t, "pull-requests", true, true)
		r.branchReads(nil, status)
		st, hdr, resp := r.push(t, prnOwn, pushBody(zeroOID+" "+oidA+" refs/heads/coder-kai/x"), nil)
		r.pushRefused(t, st, hdr, resp, "access:git-forge-unreachable", 1)
	}
}

// A credential that cannot be read for the branch reads is answered as the API answers it (502,
// no credential), not as a forge failure, and nothing reaches the forge.
func TestGitPushCredentialUnreadable(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	r.mu.Lock()
	r.secretErr = errors.New("the store is locked")
	r.mu.Unlock()
	st, _, resp := r.push(t, prnOwn, pushBody(zeroOID+" "+oidA+" refs/heads/coder-kai/x"), nil)
	if st != http.StatusBadGateway || !strings.Contains(resp, "no credential for forge") {
		t.Fatalf("got %d %q, want 502 no credential", st, resp)
	}
	if hits := r.upstream(); len(hits) != 0 {
		t.Fatalf("the forge saw %+v, want nothing", hits)
	}
	if rec := r.lastRecord(t); !strings.HasPrefix(rec.Status, "no credential: ") || strings.HasPrefix(rec.Rule, "access:git-") {
		t.Fatalf("record %+v, want the no-credential status", rec)
	}
}

// All of one push's branch reads share one deadline: a slow forge across many refs is refused as
// unreachable once it is spent, not after one full read timeout per ref.
func TestGitPushBranchReadsShareOneDeadline(t *testing.T) {
	saved := pushBranchBudget
	pushBranchBudget = 300 * time.Millisecond
	t.Cleanup(func() { pushBranchBudget = saved })
	r := newAccessRigGit(t, "pull-requests", true, true)
	r.mu.Lock()
	r.forge = func(w http.ResponseWriter, req *http.Request) bool {
		if !strings.Contains(req.URL.Path, "/branches/") {
			return false
		}
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(http.StatusNotFound)
		return true
	}
	r.mu.Unlock()
	var lines []string
	for i := 0; i < 10; i++ {
		lines = append(lines, fmt.Sprintf("%s %s refs/heads/coder-kai/b%d", zeroOID, oidA, i))
	}
	start := time.Now()
	st, hdr, resp := r.push(t, prnOwn, pushBody(lines...), nil)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the push took %v, want it refused within the budget", elapsed)
	}
	if st != 200 || !strings.Contains(resp, "access:git-forge-unreachable") || hdr.Get("Content-Type") != "application/x-git-receive-pack-result" {
		t.Fatalf("got %d %q, want refused as access:git-forge-unreachable", st, resp)
	}
	for _, h := range r.upstream() {
		if h.Method == http.MethodPost {
			t.Fatalf("the push reached the forge: %+v", h)
		}
	}
}

// A branch answer that is not JSON is not a branch.
func TestGitPushBranchAnswerUnreadableRefused(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	r.mu.Lock()
	r.forge = func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method != "GET" {
			return false
		}
		_, _ = io.WriteString(w, "<html>")
		return true
	}
	r.mu.Unlock()
	st, hdr, resp := r.push(t, prnOwn, pushBody(zeroOID+" "+oidA+" refs/heads/coder-kai/x"), nil)
	r.pushRefused(t, st, hdr, resp, "access:git-forge-unreachable", 1)
}

func TestGitPushPlainReportWithoutSideband(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	body := pkt(zeroOID+" "+oidA+" refs/heads/main\x00report-status\n") + "0000" + pushPack
	st, hdr, resp := r.push(t, prnOwn, body, nil)
	r.pushRefused(t, st, hdr, resp, "access:git-branch-name", 0)
	if !strings.HasPrefix(resp, pkt("unpack ok\n")) {
		t.Fatalf("report %q, want plain report-status", resp)
	}
}

// More than 256 refs in one push is refused before any credential read or forge call.
func TestGitPushTooManyRefsRefused(t *testing.T) {
	lines := func(n int) []string {
		var l []string
		for i := 0; i < n; i++ {
			l = append(l, fmt.Sprintf("%s %s refs/heads/coder-kai/b%03d", zeroOID, oidA, i))
		}
		return l
	}
	r := newAccessRigGit(t, "pull-requests", true, true)
	st, _, resp := r.push(t, prnOwn, pushBody(lines(257)...), nil)
	r.refused(t, st, resp, "access:git-commands-too-long")

	r = newAccessRigGit(t, "pull-requests", true, true)
	r.branchReads(map[string]bool{}, 0)
	st, _, resp = r.push(t, prnOwn, pushBody(lines(256)...), nil)
	if hits := r.upstream(); st != 200 || len(hits) != 257 || hits[256].Method != "POST" {
		t.Fatalf("256 refs: got %d %q with %d forge requests, want 256 branch reads and the push", st, resp, len(hits))
	}
}

// A push with no commands is git's probe only when nothing follows the flush.
func TestGitPushProbeWithTrailingBytesRefused(t *testing.T) {
	for _, body := range []string{"0000" + pushPack, "0000x", pkt("shallow "+oidB+"\n") + "0000" + pushPack} {
		r := newAccessRigGit(t, "pull-requests", true, true)
		st, _, resp := r.push(t, prnOwn, body, nil)
		r.refused(t, st, resp, "access:git-ref")
	}
}

// An agent with no forge account has no own namespace: "stk", the Basic user standing in for it,
// is not one; card/** still works, read with that user.
func TestGitPushWithoutAccount(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	st, hdr, resp := r.push(t, prnShared, pushBody(zeroOID+" "+oidA+" refs/heads/stk/x"), nil)
	r.pushRefused(t, st, hdr, resp, "access:git-branch-name", 0)

	r = newAccessRigGit(t, "pull-requests", true, true)
	r.branchReads(map[string]bool{}, 0)
	body := pushBody(zeroOID + " " + oidA + " refs/heads/card/x")
	st, _, resp = r.push(t, prnShared, body, nil)
	hits := r.upstream()
	if st != 200 || len(hits) != 2 || hits[0].Auth != basicAuth("stk", sharedFake) || hits[1].Body != body {
		t.Fatalf("card push without an account: got %d %q, forge saw %+v", st, resp, hits)
	}
}

// git's probe before a large push is forwarded untouched, with no branch read.
func TestGitPushProbeForwarded(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	st, _, resp := r.push(t, prnOwn, "0000", nil)
	if hits := r.upstream(); st != 200 || len(hits) != 1 || hits[0].Body != "0000" || hits[0].Method != "POST" {
		t.Fatalf("got %d %q, forge saw %+v, want the probe forwarded", st, resp, hits)
	}
}

// Anything the broker cannot read is refused and never forwarded.
func TestGitPushUnreadableRefused(t *testing.T) {
	long := strings.Repeat(pkt(oidA+" "+oidB+" refs/heads/coder-kai/"+strings.Repeat("x", 900)+"\n"), (1<<20)/990+2) + "0000"
	for _, c := range []struct {
		name, body string
		extra      map[string]string
		rule       string
	}{
		{"malformed", "zzzz", nil, "access:git-ref"},
		{"empty", "", nil, "access:git-ref"},
		{"signed push", pkt("push-cert\x00report-status\n") + "0000", nil, "access:git-ref"},
		{"too long", long, nil, "access:git-commands-too-long"},
		{"gzip", pushBody(zeroOID + " " + oidA + " refs/heads/coder-kai/x"), map[string]string{"Content-Encoding": "gzip"}, "access:git-encoding"},
		{"identity encoding", pushBody(zeroOID + " " + oidA + " refs/heads/coder-kai/x"), map[string]string{"Content-Encoding": "identity"}, "access:git-encoding"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newAccessRigGit(t, "pull-requests", true, true)
			st, _, resp := r.push(t, prnOwn, c.body, c.extra)
			r.refused(t, st, resp, c.rule)
		})
	}
}

// A fetch body is never parsed: an encoded one is forwarded as sent.
func TestGitFetchBodyNotParsed(t *testing.T) {
	r := newAccessRigGit(t, "pull-requests", true, true)
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://forge.example.test/acme/web.git/git-upload-pack", strings.NewReader("\x1f\x8bnot-really-gzip"))
	req.Header.Set("Authorization", "Bearer "+PlaceholderFor("forge", prnOwn))
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hits := r.upstream(); resp.StatusCode != 200 || len(hits) != 1 || hits[0].Body != "\x1f\x8bnot-really-gzip" {
		t.Fatalf("got %d, forge saw %+v", resp.StatusCode, hits)
	}
}

// A refused discovery on a git service answers in git's protocol, so git prints the rule; the
// audit still records the refusal.
func TestGitDiscoveryRefusalsAnswerInGitProtocol(t *testing.T) {
	for _, c := range []struct {
		name, preset, principal, service, rule string
		extra                                  map[string]string
	}{
		{"no grant", "pull-requests", prnRead, "git-receive-pack", "access:no-grant", nil},
		{"read preset", "read", prnOwn, "git-receive-pack", "builtin:git-push-preset", nil},
		{"unknown principal", "pull-requests", prnStranger, "git-upload-pack", RuleAccessUnknown, nil},
		{"method override", "pull-requests", prnOwn, "git-upload-pack", rules.IDMethodOverride, map[string]string{"X-HTTP-Method-Override": "DELETE"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newAccessRigGit(t, c.preset, true, true)
			req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://forge.example.test/acme/web.git/info/refs?service="+c.service, nil)
			req.Header.Set("Authorization", "Bearer "+PlaceholderFor("forge", c.principal))
			for k, v := range c.extra {
				req.Header.Set(k, v)
			}
			resp, err := r.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			head := pkt("# service="+c.service+"\n") + "0000"
			if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/x-"+c.service+"-advertisement" ||
				!strings.HasPrefix(string(b), head) || !strings.HasPrefix(string(b)[len(head)+4:], "ERR "+c.rule+": ") {
				t.Fatalf("got %d %v %q, want an advertisement refusal by %s", resp.StatusCode, resp.Header, b, c.rule)
			}
			if len(r.upstream()) != 0 || len(r.sources()) != 0 {
				t.Fatal("a refused discovery reached the forge or read a credential")
			}
			if rec := r.lastRecord(t); rec.Rule != c.rule || !strings.HasPrefix(rec.Status, "403 denied: "+c.rule) {
				t.Fatalf("record = %+v, want a refusal by %s", rec, c.rule)
			}
		})
	}
}

// benchKeys makes the governed forge a bench service.
const benchKeys = "    git: true\n    git_refs: bench\n"

// Through the broker, a bench service forwards a pin create and a checkpoint push, reading only
// the checkpoint branch from the forge; a service without git_refs refuses the pin as a tag.
func TestGitPushBenchRefsThroughBroker(t *testing.T) {
	r := newAccessRigWith(t, "pull-requests", true, benchKeys)
	r.branchReads(map[string]bool{}, 0)
	body := pushBody(zeroOID+" "+oidA+" "+benchPin, zeroOID+" "+oidA+" "+benchCP, oidA+" "+oidB+" refs/heads/card/c1")
	st, _, resp := r.push(t, prnOwn, body, nil)
	hits := r.upstream()
	if st != 200 || len(hits) != 3 || hits[2].Method != "POST" || hits[2].Body != body {
		t.Fatalf("got %d %q, forge saw %+v, want two branch reads and the push", st, resp, hits)
	}
	if hits[0].Path != "/api/v1/repos/acme/web/branches/superbench%2Fcheckpoints%2F"+benchID || hits[1].Path != "/api/v1/repos/acme/web/branches/card%2Fc1" {
		t.Fatalf("branch reads %q %q", hits[0].Path, hits[1].Path)
	}
	if rec := r.lastRecord(t); strings.Join(rec.Refs, ",") != benchPin+" allow,"+benchCP+" allow,refs/heads/card/c1 allow" {
		t.Fatalf("record refs = %q", rec.Refs)
	}

	r = newAccessRigWith(t, "pull-requests", true, benchKeys)
	st, hdr, resp := r.push(t, prnOwn, pushBody(oidA+" "+oidB+" "+benchPin), nil)
	r.pushRefused(t, st, hdr, resp, "access:git-pin", 0)

	r = newAccessRigGit(t, "pull-requests", true, true)
	st, hdr, resp = r.push(t, prnOwn, pushBody(zeroOID+" "+oidA+" "+benchPin), nil)
	r.pushRefused(t, st, hdr, resp, "access:git-tag", 0)
}

// noCredentialRefused asserts a request refused as access:no-credential: never forwarded, never a
// 502, recorded with the rule.
func (r *accessRig) noCredentialRefused(t *testing.T, st int, resp string) {
	t.Helper()
	if st == http.StatusBadGateway || !strings.Contains(resp, "access:no-credential") {
		t.Fatalf("got %d %q, want a refusal by access:no-credential", st, resp)
	}
	if hits := r.upstream(); len(hits) != 0 {
		t.Fatalf("the forge received %+v for an agent with no credential", hits)
	}
	if rec := r.lastRecord(t); rec.Rule != "access:no-credential" || !strings.HasPrefix(rec.Status, "403 denied: access:no-credential") {
		t.Fatalf("record = %+v, want a refusal by access:no-credential", rec)
	}
}

// On a service with no shared credential, an agent with no credential of its own is refused as
// access:no-credential, in git's protocol on git's paths; an agent with its own still works.
func TestNoSlotNoSharedRefused(t *testing.T) {
	t.Run("api", func(t *testing.T) {
		r := newAccessRigGit(t, "pull-requests", true, true)
		r.dropShared()
		st, body := r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", PlaceholderFor("forge", prnShared))
		if st != http.StatusForbidden || !strings.Contains(body, "rule access:no-credential (") {
			t.Fatalf("got %d %q, want 403 by access:no-credential", st, body)
		}
		r.noCredentialRefused(t, st, body)
		st, body = r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web", PlaceholderFor("forge", prnOwn))
		if hits := r.upstream(); st != 200 || len(hits) != 1 || hits[0].Auth != "Bearer "+ownFake {
			t.Fatalf("agent with its own credential: got %d %q, forge saw %+v", st, body, hits)
		}
	})
	t.Run("git discovery", func(t *testing.T) {
		for _, service := range []string{"git-upload-pack", "git-receive-pack"} {
			r := newAccessRigGit(t, "pull-requests", true, true)
			r.dropShared()
			req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://forge.example.test/acme/web.git/info/refs?service="+service, nil)
			req.Header.Set("Authorization", "Bearer "+PlaceholderFor("forge", prnShared))
			resp, err := r.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/x-"+service+"-advertisement" || !strings.Contains(string(b), "ERR access:no-credential: ") {
				t.Fatalf("%s: got %d %v %q, want an advertisement refusal", service, resp.StatusCode, resp.Header, b)
			}
			r.noCredentialRefused(t, resp.StatusCode, string(b))
		}
	})
	t.Run("git push", func(t *testing.T) {
		// A branch push reads the credential for the forge's branch read; a pin push reads none
		// there, and is refused before it is forwarded.
		for _, line := range []string{zeroOID + " " + oidA + " refs/heads/card/x", zeroOID + " " + oidA + " " + benchPin} {
			r := newAccessRigWith(t, "pull-requests", true, benchKeys)
			r.dropShared()
			st, hdr, resp := r.push(t, prnShared, pushBody(line), nil)
			if st != 200 || hdr.Get("Content-Type") != "application/x-git-receive-pack-result" || !strings.Contains(resp, " access:no-credential: ") {
				t.Fatalf("%s: got %d %v %q, want a report-status refusal", line, st, hdr, resp)
			}
			r.noCredentialRefused(t, st, resp)
			if rec := r.lastRecord(t); len(rec.Refs) != 1 || !strings.HasSuffix(rec.Refs[0], " access:no-credential") {
				t.Fatalf("record refs = %q", rec.Refs)
			}
		}
	})
}

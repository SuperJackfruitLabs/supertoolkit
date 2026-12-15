package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cgi" //nolint:gosec // G504 is Go < 1.6.3 only; the fake forge runs git http-backend as CGI
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The real git binary through the broker, against a fake forge: git http-backend (as CGI) serves
// the git paths of acme/web.git and a small handler answers the forge's branch API from the same
// bare repository. Every git command runs with a temporary HOME, no system config and no prompt.

// gitE2E is one broker with a git-enabled governed forge in front of a real bare repository.
type gitE2E struct {
	rig     *accessRig
	gitBin  string
	home    string
	caFile  string
	bare    string // GIT_PROJECT_ROOT/acme/web.git
	scratch string
}

const gitE2EURL = "https://forge.example.test/acme/web.git"

// newGitE2E seeds acme/web.git with main and card/locked (one commit) and puts it behind the
// broker. The fake forge refuses any request that does not carry coder-kai's own credential.
func newGitE2E(t *testing.T) *gitE2E {
	t.Helper()
	return newGitE2EWith(t, "    git: true\n")
}

// newGitE2EWith is newGitE2E with keys (whole YAML lines, git: true among them) on the forge.
func newGitE2EWith(t *testing.T, keys string) *gitE2E {
	t.Helper()
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not on PATH")
	}
	e := &gitE2E{rig: newAccessRigWith(t, "pull-requests", true, keys), gitBin: gitBin, scratch: t.TempDir()}
	e.home = filepath.Join(e.scratch, "home")
	root := filepath.Join(e.scratch, "forge")
	e.bare = filepath.Join(root, "acme", "web.git")
	for _, d := range []string{e.home, filepath.Dir(e.bare)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	execPath := strings.TrimSpace(e.mustGit(t, "", "--exec-path"))
	backend := filepath.Join(execPath, "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skipf("git http-backend is not at %s", backend)
	}
	e.caFile, err = e.rig.ca.WriteCert(e.scratch)
	if err != nil {
		t.Fatal(err)
	}

	seed := filepath.Join(e.scratch, "seed")
	e.mustGit(t, "", "init", "-q", "-b", "main", seed)
	e.write(t, seed, "README", "acme/web\n")
	e.mustGit(t, seed, "add", "README")
	e.mustGit(t, seed, "commit", "-q", "-m", "first")
	e.mustGit(t, "", "clone", "-q", "--bare", seed, e.bare)
	e.mustGit(t, e.bare, "branch", "card/locked", "main")
	e.mustGit(t, e.bare, "config", "http.receivepack", "true")

	backendHandler := &cgi.Handler{Path: backend, Root: "/", Env: append(e.baseEnv(),
		"GIT_PROJECT_ROOT="+root, "GIT_HTTP_EXPORT_ALL=1")}
	want := basicAuth("coder-kai", ownFake)
	e.rig.mu.Lock()
	e.rig.forge = func(w http.ResponseWriter, req *http.Request) bool {
		if got := req.Header.Get("Authorization"); got != want {
			t.Errorf("the forge got %s %s with Authorization %q, want coder-kai's own Basic credential", req.Method, req.URL.Path, got)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		const branches = "/api/v1/repos/acme/web/branches/"
		if name, ok := strings.CutPrefix(req.URL.Path, branches); ok && req.Method == http.MethodGet {
			// req.URL.Path is decoded: card%2Flocked is card/locked, as Forgejo reads it.
			if _, err := e.git(t, e.bare, nil, "rev-parse", "-q", "--verify", "refs/heads/"+name); err != nil {
				w.WriteHeader(http.StatusNotFound)
				return true
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"name": name, "user_can_push": name != "card/locked"})
			return true
		}
		if strings.HasPrefix(req.URL.Path, "/api/") {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		// git's CGI backend refuses a chunked body, so it gets the body with its length known.
		body, err := io.ReadAll(req.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		req.Body, req.ContentLength, req.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
		backendHandler.ServeHTTP(w, req)
		return true
	}
	e.rig.mu.Unlock()
	return e
}

// baseEnv is the hermetic environment every git command starts from.
func (e *gitE2E) baseEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + e.home, "LANG=C", "LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=",
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.test",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.test",
	}
}

// clientEnv is baseEnv for a git that talks to the forge through the broker as principal.
func (e *gitE2E) clientEnv(principal string) []string {
	return append(e.baseEnv(),
		"HTTPS_PROXY=http://"+e.rig.addr, "GIT_SSL_CAINFO="+e.caFile,
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: Bearer "+PlaceholderFor("forge", principal))
}

// git runs git in dir (none when empty) with env (baseEnv when nil) and returns its stderr.
func (e *gitE2E) git(t *testing.T, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	if env == nil {
		env = e.baseEnv()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.gitBin, args...) //nolint:gosec // the test's own git with fixed arguments
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String() + stderr.String(), err
}

// mustGit is git with baseEnv that fails the test on an error and returns the output.
func (e *gitE2E) mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := e.git(t, dir, nil, args...)
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// as runs git through the broker as principal; it fails the test when ok and git disagree, and
// returns what git printed.
func (e *gitE2E) as(t *testing.T, principal, dir string, ok bool, args ...string) string {
	t.Helper()
	out, err := e.git(t, dir, e.clientEnv(principal), args...)
	if ok && err != nil {
		t.Fatalf("git %s through the broker: %v\n%s", strings.Join(args, " "), err, out)
	}
	if !ok && err == nil {
		t.Fatalf("git %s through the broker succeeded, want a refusal\n%s", strings.Join(args, " "), out)
	}
	t.Logf("git %s:\n%s", strings.Join(args, " "), out)
	return out
}

func (e *gitE2E) write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// clone clones acme/web as coder-kai into a new directory and returns it.
func (e *gitE2E) clone(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "web")
	e.as(t, prnOwn, "", true, "clone", "-q", gitE2EURL, dir)
	return dir
}

// commit writes name with body in dir and commits it.
func (e *gitE2E) commit(t *testing.T, dir, name, body string) string {
	t.Helper()
	e.write(t, dir, name, body)
	e.mustGit(t, dir, "add", name)
	e.mustGit(t, dir, "commit", "-q", "-m", "change "+name)
	return strings.TrimSpace(e.mustGit(t, dir, "rev-parse", "HEAD"))
}

// forgeRef is the forge's value of ref, or "" when it has none.
func (e *gitE2E) forgeRef(t *testing.T, ref string) string {
	t.Helper()
	out, err := e.git(t, e.bare, nil, "rev-parse", "-q", "--verify", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// receivePackPOSTs counts the push requests the forge received, the probe included.
func (e *gitE2E) receivePackPOSTs() (pushes, probes int) {
	for _, h := range e.rig.upstream() {
		if h.Method == http.MethodPost && strings.HasSuffix(h.Path, "/git-receive-pack") {
			if h.Body == "0000" {
				probes++
			} else {
				pushes++
			}
		}
	}
	return pushes, probes
}

// refusedBy asserts git printed rule and the broker's own audit recorded the refusal by it.
func (e *gitE2E) refusedBy(t *testing.T, out, rule string) {
	t.Helper()
	if !strings.Contains(out, rule) {
		t.Fatalf("git printed %q, want the rule %s", out, rule)
	}
	if rec := e.rig.lastRecord(t); rec.Rule != rule || !strings.HasPrefix(rec.Status, "403 denied: "+rule) {
		t.Fatalf("audit record %+v, want a refusal by %s", rec, rule)
	}
}

// randomFile is n bytes of incompressible content.
func randomFile(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGitCloneWithRead(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	if got, want := strings.TrimSpace(e.mustGit(t, dir, "rev-parse", "HEAD")), e.forgeRef(t, "refs/heads/main"); got != want || want == "" {
		t.Fatalf("clone HEAD %q, forge main %q", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "README")); err != nil || string(b) != "acme/web\n" {
		t.Fatalf("README = %q, %v", b, err)
	}
}

func TestGitPushOwnBranch(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	e.mustGit(t, dir, "checkout", "-q", "-b", "coder-kai/feature")
	head := e.commit(t, dir, "a.txt", "one\n")
	e.as(t, prnOwn, dir, true, "push", "-q", "origin", "coder-kai/feature")
	if got := e.forgeRef(t, "refs/heads/coder-kai/feature"); got != head {
		t.Fatalf("forge coder-kai/feature = %q, want %q", got, head)
	}

	e.mustGit(t, dir, "commit", "-q", "--amend", "-m", "rewritten")
	rewritten := strings.TrimSpace(e.mustGit(t, dir, "rev-parse", "HEAD"))
	e.as(t, prnOwn, dir, true, "push", "-q", "--force", "origin", "coder-kai/feature")
	if got := e.forgeRef(t, "refs/heads/coder-kai/feature"); got != rewritten || got == head {
		t.Fatalf("forge coder-kai/feature = %q after the forced push, want %q", got, rewritten)
	}
}

func TestGitPushCardBranch(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	e.mustGit(t, dir, "checkout", "-q", "-b", "card/card_1")
	head := e.commit(t, dir, "b.txt", "card\n")
	e.as(t, prnOwn, dir, true, "push", "-q", "origin", "card/card_1")
	if got := e.forgeRef(t, "refs/heads/card/card_1"); got != head {
		t.Fatalf("forge card/card_1 = %q, want %q", got, head)
	}
}

func TestGitPushTagRefused(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	e.mustGit(t, dir, "tag", "v1")
	out := e.as(t, prnOwn, dir, false, "push", "origin", "v1")
	e.refusedBy(t, out, "access:git-tag")
	if tags := strings.TrimSpace(e.mustGit(t, e.bare, "tag", "-l")); tags != "" {
		t.Fatalf("the forge has tags %q after a refused push", tags)
	}
	if pushes, _ := e.receivePackPOSTs(); pushes != 0 {
		t.Fatalf("the forge received %d pushes", pushes)
	}
}

func TestGitPushProtectedRefused(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	before := e.forgeRef(t, "refs/heads/card/locked")
	e.mustGit(t, dir, "checkout", "-q", "card/locked")
	e.commit(t, dir, "c.txt", "locked\n")
	out := e.as(t, prnOwn, dir, false, "push", "origin", "card/locked")
	e.refusedBy(t, out, "access:git-protected")
	if got := e.forgeRef(t, "refs/heads/card/locked"); got != before {
		t.Fatalf("forge card/locked moved to %q", got)
	}
	read := false
	for _, h := range e.rig.upstream() {
		read = read || h.Path == "/api/v1/repos/acme/web/branches/card%2Flocked"
	}
	if !read {
		t.Fatalf("the forge was never asked about card%%2Flocked: %+v", e.rig.upstream())
	}
	if pushes, _ := e.receivePackPOSTs(); pushes != 0 {
		t.Fatalf("the forge received %d pushes", pushes)
	}
}

// A principal that holds read only is refused at discovery, before git sends anything.
func TestGitPushWithoutProposeRefused(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	e.mustGit(t, dir, "checkout", "-q", "-b", "coder-kai/reader")
	e.commit(t, dir, "d.txt", "read only\n")
	hitsBefore := len(e.rig.upstream())
	out := e.as(t, prnRead, dir, false, "push", "origin", "coder-kai/reader")
	e.refusedBy(t, out, "access:no-grant")
	if hits := e.rig.upstream(); len(hits) != hitsBefore {
		t.Fatalf("the forge received %+v for a refused discovery", hits[hitsBefore:])
	}
	if got := e.forgeRef(t, "refs/heads/coder-kai/reader"); got != "" {
		t.Fatalf("forge coder-kai/reader = %q", got)
	}
}

// A push larger than http.postBuffer is sent chunked after git's "0000" probe; both pass.
func TestGitLargePush(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	e.mustGit(t, dir, "checkout", "-q", "-b", "coder-kai/big")
	head := e.commit(t, dir, "big.bin", randomFile(t, 2<<20))
	e.as(t, prnOwn, dir, true, "push", "-q", "origin", "coder-kai/big")
	if got := e.forgeRef(t, "refs/heads/coder-kai/big"); got != head {
		t.Fatalf("forge coder-kai/big = %q, want %q", got, head)
	}
	if pushes, probes := e.receivePackPOSTs(); pushes != 1 || probes != 1 {
		t.Fatalf("the forge received %d pushes and %d probes, want one of each", pushes, probes)
	}
}

// A refused push larger than http.postBuffer still shows git the rule: the broker reads the
// chunked pack to its end before it answers.
func TestGitLargePushRefused(t *testing.T) {
	e := newGitE2E(t)
	dir := e.clone(t)
	before := e.forgeRef(t, "refs/heads/main")
	e.commit(t, dir, "big.bin", randomFile(t, 2<<20))
	out := e.as(t, prnOwn, dir, false, "push", "origin", "main")
	e.refusedBy(t, out, "access:git-branch-name")
	if got := e.forgeRef(t, "refs/heads/main"); got != before {
		t.Fatalf("forge main moved to %q", got)
	}
	if pushes, _ := e.receivePackPOSTs(); pushes != 0 {
		t.Fatalf("the forge received %d pushes", pushes)
	}
}

// A bench service lets real git push a card branch, create a pin tag and create and update the
// checkpoint branch. A pin that exists is never moved: git refuses to replace it, a forced push is
// refused by the broker, and a create of it (old = zero) that reaches the forge is refused there.
func TestGitBenchCheckpoint(t *testing.T) {
	e := newGitE2EWith(t, benchKeys)
	dir := e.clone(t)
	e.mustGit(t, dir, "checkout", "-q", "-b", "card/c1")
	first := e.commit(t, dir, "card.txt", "one\n")
	e.as(t, prnOwn, dir, true, "push", "-q", "origin", "card/c1")
	e.mustGit(t, dir, "tag", strings.TrimPrefix(benchPin, "refs/tags/"), first)
	e.as(t, prnOwn, dir, true, "push", "-q", "origin", benchPin)
	e.as(t, prnOwn, dir, true, "push", "-q", "origin", "HEAD:"+benchCP)
	second := e.commit(t, dir, "card.txt", "two\n")
	e.as(t, prnOwn, dir, true, "push", "-q", "origin", "HEAD:"+benchCP)
	for ref, want := range map[string]string{"refs/heads/card/c1": first, benchPin: first, benchCP: second} {
		if got := e.forgeRef(t, ref); got != want {
			t.Fatalf("forge %s = %q, want %q", ref, got, want)
		}
	}

	// git itself will not replace an existing tag.
	pushesBefore, _ := e.receivePackPOSTs()
	e.mustGit(t, dir, "tag", "-f", strings.TrimPrefix(benchPin, "refs/tags/"), second)
	e.as(t, prnOwn, dir, false, "push", "origin", benchPin)
	if pushes, _ := e.receivePackPOSTs(); pushes != pushesBefore {
		t.Fatalf("git sent a push to replace an existing tag")
	}
	// Forced, it is an update, which the broker refuses.
	out := e.as(t, prnOwn, dir, false, "push", "--force", "origin", benchPin)
	e.refusedBy(t, out, "access:git-pin")
	// A create of the existing pin (old = zero), as a retried checkpoint might send, is allowed by
	// the broker and refused by the forge.
	report := e.rawPush(t, prnOwn, zeroOID+" "+second+" "+benchPin)
	if !strings.Contains(report, "ng "+benchPin) {
		t.Fatalf("the forge answered %q, want the pin refused", report)
	}
	if rec := e.rig.lastRecord(t); strings.Join(rec.Refs, ",") != benchPin+" allow" {
		t.Fatalf("record refs = %q, want the create allowed by the broker", rec.Refs)
	}
	if got := e.forgeRef(t, benchPin); got != first {
		t.Fatalf("forge pin = %q after the refused replacements, want %q", got, first)
	}

	e.mustGit(t, dir, "tag", "v1")
	out = e.as(t, prnOwn, dir, false, "push", "origin", "v1")
	e.refusedBy(t, out, "access:git-tag")
	if got := e.forgeRef(t, "refs/tags/v1"); got != "" {
		t.Fatalf("forge v1 = %q after a refused push", got)
	}
}

// rawPush sends one receive-pack command with an empty pack through the broker as principal and
// returns the forge's report.
func (e *gitE2E) rawPush(t *testing.T, principal, command string) string {
	t.Helper()
	pack, err := e.git(t, e.bare, nil, "pack-objects", "-q", "--stdout")
	if err != nil || !strings.HasPrefix(pack, "PACK") {
		t.Fatalf("empty pack: %v %q", err, pack)
	}
	body := pkt(command+"\x00report-status\n") + "0000" + pack
	req, _ := http.NewRequestWithContext(context.Background(), "POST", gitE2EURL+"/git-receive-pack", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+PlaceholderFor("forge", principal))
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	resp, err := e.rig.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("raw push: %d %q", resp.StatusCode, b)
	}
	return string(b)
}

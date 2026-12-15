package audit

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/clitest"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/ledger"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

func auditRig(t *testing.T) (Observer, string) {
	t.Helper()
	clitest.Rig(t, "workspace: test\nservices:\n  github:\n    scopes: []\n")
	dir, err := localstate.Home()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(os.Getenv("STK_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := NewObserver(cfg, dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	return obs, dir
}

func TestObserveRecordsTheDenyingRule(t *testing.T) {
	obs, dir := auditRig(t)
	obs.Observe(clitest.DeniedRecord("preset:issues#2"))
	es := clitest.ReadLedger(t, dir)
	if len(es) != 1 {
		t.Fatalf("entries = %d", len(es))
	}
	e := es[0]
	if e.Rule != "preset:issues#2" || e.Capability != "(denied)" || e.Policy != "deny" {
		t.Errorf("entry = %+v", e)
	}
	if strings.Contains(e.Credential, "sha256:") {
		t.Errorf("a denied request has no credential fingerprint: %q", e.Credential)
	}
}

func TestAuditJSONIncludesRule(t *testing.T) {
	obs, _ := auditRig(t)
	obs.Observe(clitest.DeniedRecord("builtin:default-deny"))
	out := clitest.CaptureStdout(t, func() {
		if err := Command([]string{"--json"}); err != nil {
			t.Error(err)
		}
	})
	var got []map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(got) != 1 || got[0]["rule"] != "builtin:default-deny" {
		t.Errorf("json = %s", out)
	}
}

func TestAuditTextShowsTheRuleForDeniedRows(t *testing.T) {
	obs, _ := auditRig(t)
	obs.Observe(clitest.DeniedRecord("user#1"))
	out := clitest.CaptureStdout(t, func() {
		if err := Command(nil); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "user#1") || !strings.Contains(out, "(denied)") {
		t.Errorf("text view lacks the rule:\n%s", out)
	}
}

func TestAuditNeverContainsTheSecretOnADeniedRequest(t *testing.T) {
	const secret = "forge_denied_real_secret_9f8e7d"
	clitest.Rig(t, "workspace: test\n")
	dir, _ := localstate.Home()
	cfgPath := filepath.Join(dir, "forge.yaml")
	yaml := "workspace: test\nservices:\n  forge-main:\n    kind: forge\n    provider: forgejo\n" +
		"    host: forge.example.test\n    scheme: bearer\n    env_var: FORGEJO_TOKEN\n" +
		"    repositories: [o/r]\n    preset: read\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := NewObserver(cfg, dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	var fetched atomic.Int64
	ca, err := broker.NewCA("denied test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, err := broker.New(broker.Options{
		Config: cfg, CA: ca, Observer: obs,
		Secrets: func(string, string) (string, error) { fetched.Add(1); return secret, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go b.Serve(ln)
	defer ln.Close()
	proxy, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxy),
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool()},
	}}
	req, _ := http.NewRequest("DELETE", "https://forge.example.test/api/v1/repos/o/r", nil)
	req.Header.Set("Authorization", "Bearer "+broker.Placeholder("forge-main"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if n := fetched.Load(); n != 0 {
		t.Fatalf("the secret source was called %d time(s) for a denied request", n)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "sha256:") {
		t.Fatalf("ledger holds a secret or credential fingerprint:\n%s", raw)
	}
	es := clitest.ReadLedger(t, dir)
	if len(es) != 1 {
		t.Fatalf("entries = %d, want 1", len(es))
	}
	if e := es[0]; e.Rule == "" || e.Capability != "(denied)" || e.Policy != "deny" || e.Outcome != "403 denied: "+e.Rule {
		t.Errorf("entry = %+v", e)
	}
}

func TestOldLedgerLinesWithoutRuleStillRead(t *testing.T) {
	dir := t.TempDir()
	line := `{"when":"2026-01-01T00:00:00Z","service":"github","capability":"read","method":"GET","path":"/user","host":"api.github.com","policy":"agent","outcome":"200"}` + "\n"
	if err := os.WriteFile(dir+"/audit.log", []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	led, _ := ledger.Open(dir)
	es, err := led.Read(5)
	if err != nil || len(es) != 1 || es[0].Rule != "" || es[0].Capability != "read" {
		t.Fatalf("es=%+v err=%v", es, err)
	}
}

const evilPath = "/repos/o/r/\x1b[2Jevil\nfake-line\u009b"

func TestObserveStoresNoControlBytesInPath(t *testing.T) {
	obs, dir := auditRig(t)
	rec := clitest.DeniedRecord("user#1")
	rec.Path = evilPath
	obs.Observe(rec)
	led, _ := ledger.Open(dir)
	raw, err := os.ReadFile(led.Path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(raw), "\x1b\u009b") || strings.Count(string(raw), "\n") != 1 {
		t.Errorf("ledger holds raw control bytes: %q", raw)
	}
	if es := clitest.ReadLedger(t, dir); len(es) != 1 || !strings.Contains(es[0].Path, `\x1b[2Jevil\x0afake-line`) {
		t.Errorf("path = %+v", es)
	}
}

func TestAuditTextEscapesControlCharsInEveryField(t *testing.T) {
	_, dir := auditRig(t)
	led, _ := ledger.Open(dir)
	bad := "a\x1b[2Jb\nc"
	if err := led.Append(ledger.Entry{When: time.Now(), Service: "github", Host: bad,
		Method: bad, Path: bad, Outcome: bad, Rule: bad, Capability: "x", Policy: "deny"}); err != nil {
		t.Fatal(err)
	}
	out := clitest.CaptureStdout(t, func() {
		if err := Command(nil); err != nil {
			t.Error(err)
		}
	})
	if strings.ContainsRune(out, 0x1b) || strings.Contains(out, "\nc") {
		t.Errorf("raw control bytes reached the terminal: %q", out)
	}
	if strings.Count(out, `\x1b[2J`) < 4 {
		t.Errorf("fields not escaped: %q", out)
	}
}

func TestAuditJSONStaysValidWithEscapedPath(t *testing.T) {
	obs, _ := auditRig(t)
	rec := clitest.DeniedRecord("user#1")
	rec.Path = evilPath
	obs.Observe(rec)
	out := clitest.CaptureStdout(t, func() { _ = Command([]string{"--json"}) })
	var got []map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got) != 1 {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestEscapeControlLeavesNormalPathsAlone(t *testing.T) {
	for _, s := range []string{"/repos/o/r/issues?x=1", "/café/ü", ""} {
		if got := EscapeControl(s); got != s {
			t.Errorf("escapeControl(%q) = %q", s, got)
		}
	}
}

func TestObserveCarriesThePrincipalAndPolicyVersion(t *testing.T) {
	obs, dir := auditRig(t)
	rec := clitest.DeniedRecord("access:no-grant")
	rec.Principal, rec.PolicyVersion = "prn_0123456789abcdef0123", 7
	obs.Observe(rec)
	obs.Observe(clitest.DeniedRecord("preset:issues#2"))
	es := clitest.ReadLedger(t, dir)
	if len(es) != 2 {
		t.Fatalf("entries = %d", len(es))
	}
	// Newest first.
	if es[1].Principal != "prn_0123456789abcdef0123" || es[1].PolicyVersion != 7 || es[1].Rule != "access:no-grant" {
		t.Errorf("governed entry = %+v", es[1])
	}
	if es[0].Principal != "" || es[0].PolicyVersion != 0 {
		t.Errorf("ungoverned entry = %+v", es[0])
	}
}

// A permitted governed request keeps the local rule that allowed it beside the grants' decision.
func TestObserveKeepsTheLocalRuleBesideTheAccessRule(t *testing.T) {
	obs, dir := auditRig(t)
	rec := clitest.DeniedRecord("preset:maintain#3")
	rec.Status = "200 OK"
	rec.Principal, rec.PolicyVersion, rec.AccessRule = "prn_0123456789abcdef0123", 7, "access:post:engineering"
	obs.Observe(rec)
	obs.Observe(clitest.DeniedRecord("preset:issues#2"))
	es := clitest.ReadLedger(t, dir)
	if len(es) != 2 {
		t.Fatalf("entries = %d", len(es))
	}
	if es[1].Rule != "preset:maintain#3" || es[1].AccessRule != "access:post:engineering" {
		t.Errorf("governed entry = %+v, want the local rule and the access rule", es[1])
	}
	if es[0].AccessRule != "" {
		t.Errorf("ungoverned entry = %+v", es[0])
	}
}

// A push decided ref by ref keeps each ref's decision on its row, escaped like every other field.
func TestObserveCarriesTheRefsOfAPush(t *testing.T) {
	obs, dir := auditRig(t)
	rec := clitest.DeniedRecord("access:git-tag")
	rec.Refs = []string{"refs/heads/coder-kai/x allow", "refs/tags/v1 access:git-tag", "refs/heads/a\x1bb access:git-ref"}
	obs.Observe(rec)
	es := clitest.ReadLedger(t, dir)
	if len(es) != 1 || len(es[0].Refs) != 3 || es[0].Refs[1] != "refs/tags/v1 access:git-tag" || es[0].Refs[2] != `refs/heads/a\x1bb access:git-ref` {
		t.Fatalf("entries = %+v", es)
	}
	out := clitest.CaptureStdout(t, func() {
		if err := Command(nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "refs: refs/heads/coder-kai/x allow, refs/tags/v1 access:git-tag") {
		t.Fatalf("text output does not list the refs:\n%s", out)
	}
}

// An access request's row names the request and its outcome, never a service credential.
func TestObserveRecordsAnAccessRequest(t *testing.T) {
	obs, dir := auditRig(t)
	obs.Observe(broker.Record{When: time.Now(), Host: broker.RequestsHost, Method: "POST", Path: "/v1/access/requests",
		Kind: broker.KindAccessRequest, Principal: "prn_0123456789abcdef0123", RequestID: "acr_0123456789abcdef", Status: "201 pending"})
	es := clitest.ReadLedger(t, dir)
	if len(es) != 1 {
		t.Fatalf("entries = %d", len(es))
	}
	e := es[0]
	if e.Capability != "(access request)" || e.RequestID != "acr_0123456789abcdef" || e.Principal != "prn_0123456789abcdef0123" ||
		e.Outcome != "201 pending" || e.Credential != "" || e.Policy != "" {
		t.Fatalf("entry = %+v", e)
	}
}

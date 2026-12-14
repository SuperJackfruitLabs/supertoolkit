package ledger

import (
	"os"
	"strings"
	"testing"
)

// A row for a governed request names the agent and the grants' policy version; any other row
// carries neither key, so old readers see the shape they always did.
func TestPrincipalAndPolicyVersionRoundTripAndStayOutOfOtherRows(t *testing.T) {
	l, _ := Open(t.TempDir())
	if err := l.Append(Entry{Service: "forge", Principal: "prn_0123456789abcdef0123", PolicyVersion: 7, Rule: "preset:maintain#3", AccessRule: "access:post:engineering"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(Entry{Service: "github"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(l.Path())
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if !strings.Contains(lines[0], `"principal":"prn_0123456789abcdef0123"`) || !strings.Contains(lines[0], `"policy_version":7`) {
		t.Errorf("governed row: %s", lines[0])
	}
	if !strings.Contains(lines[0], `"rule":"preset:maintain#3"`) || !strings.Contains(lines[0], `"access_rule":"access:post:engineering"`) {
		t.Errorf("governed row lost a rule: %s", lines[0])
	}
	if strings.Contains(lines[1], "principal") || strings.Contains(lines[1], "policy_version") || strings.Contains(lines[1], "access_rule") {
		t.Errorf("an ungoverned row carries the keys: %s", lines[1])
	}
	es, err := l.Read(10)
	if err != nil || len(es) != 2 || es[1].Principal != "prn_0123456789abcdef0123" || es[1].PolicyVersion != 7 {
		t.Fatalf("Read = %+v, %v", es, err)
	}
}

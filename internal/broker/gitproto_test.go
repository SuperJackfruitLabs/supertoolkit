package broker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// pkt frames s as one pkt-line.
func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

const (
	zeroOID = "0000000000000000000000000000000000000000"
	oidA    = "1111111111111111111111111111111111111111"
	oidB    = "2222222222222222222222222222222222222222"
)

func TestParsePushCommandsOne(t *testing.T) {
	body := pkt(zeroOID+" "+oidA+" refs/heads/coder-kai/x\x00report-status side-band-64k agent=git/2.47\n") + "0000"
	updates, caps, read, err := ParsePushCommands(strings.NewReader(body), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(updates) != 1 || updates[0] != (RefUpdate{Old: zeroOID, New: oidA, Ref: "refs/heads/coder-kai/x"}) {
		t.Fatalf("updates = %+v", updates)
	}
	if strings.Join(caps, ",") != "report-status,side-band-64k,agent=git/2.47" {
		t.Fatalf("caps = %q", caps)
	}
	if string(read) != body {
		t.Fatalf("read = %q, want the whole command list", read)
	}
}

func TestParsePushCommandsMany(t *testing.T) {
	body := pkt(zeroOID+" "+oidA+" refs/heads/a/1\x00report-status\n") +
		pkt(oidA+" "+oidB+" refs/heads/a/2\n") +
		pkt(oidB+" "+zeroOID+" refs/heads/a/3") + "0000"
	updates, caps, _, err := ParsePushCommands(strings.NewReader(body), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	want := []RefUpdate{{zeroOID, oidA, "refs/heads/a/1"}, {oidA, oidB, "refs/heads/a/2"}, {oidB, zeroOID, "refs/heads/a/3"}}
	if len(updates) != 3 {
		t.Fatalf("updates = %+v", updates)
	}
	for i := range want {
		if updates[i] != want[i] {
			t.Fatalf("updates[%d] = %+v, want %+v", i, updates[i], want[i])
		}
	}
	if len(caps) != 1 || caps[0] != "report-status" {
		t.Fatalf("caps = %q", caps)
	}
	// Capabilities belong on the first line only: a NUL on a later line is not a command.
	bad := pkt(zeroOID+" "+oidA+" refs/heads/a/1\x00report-status\n") + pkt(oidA+" "+oidB+" refs/heads/a/2\x00side-band\n") + "0000"
	if _, _, _, err := ParsePushCommands(strings.NewReader(bad), 1<<20); err == nil {
		t.Fatal("capabilities on a later line were accepted")
	}
}

// git's probe before a large push is a lone flush: no commands and no error.
func TestParsePushCommandsProbe(t *testing.T) {
	updates, caps, read, err := ParsePushCommands(strings.NewReader("0000"), 1<<20)
	if err != nil || len(updates) != 0 || len(caps) != 0 || string(read) != "0000" {
		t.Fatalf("probe = %+v %q %q %v, want nothing and no error", updates, caps, read, err)
	}
}

func TestParsePushCommandsTooLong(t *testing.T) {
	const limit = 1 << 20
	var b strings.Builder
	n := 0
	base := len(pkt(oidA + " " + oidB + " refs/heads/a/\n"))
	for i := 0; limit+1-n >= 2*(base+6); i++ {
		line := pkt(fmt.Sprintf("%s %s refs/heads/a/%06d\n", oidA, oidB, i))
		b.WriteString(line)
		n += len(line)
	}
	// The last line takes up exactly what is left, so the command list is limit+1 bytes.
	last := pkt(oidA + " " + oidB + " refs/heads/a/" + strings.Repeat("x", limit+1-n-base) + "\n")
	b.WriteString(last)
	n += len(last)
	if n != limit+1 {
		t.Fatalf("fixture is %d bytes, want %d", n, limit+1)
	}
	b.WriteString("0000")
	_, _, _, err := ParsePushCommands(strings.NewReader(b.String()), limit)
	if !errors.Is(err, ErrCommandsTooLong) {
		t.Fatalf("err = %v, want ErrCommandsTooLong", err)
	}
	// One byte less is accepted.
	if _, _, _, err := ParsePushCommands(strings.NewReader(b.String()), limit+1); err != nil {
		t.Fatalf("a command list of exactly the limit: %v", err)
	}
}

func TestParsePushCommandsBadPktLine(t *testing.T) {
	for name, body := range map[string]string{
		"non-hex length":   "00zz" + zeroOID,
		"short length":     "0003",
		"delim packet":     "0001",
		"truncated":        pkt(zeroOID + " " + oidA + " refs/heads/a/1\n")[:20],
		"no flush":         pkt(zeroOID + " " + oidA + " refs/heads/a/1\n"),
		"empty body":       "",
		"not a command":    pkt("push-cert\x00report-status\n") + "0000",
		"short oid":        pkt("1234 "+oidA+" refs/heads/a/1\n") + "0000",
		"upper-case oid":   pkt(strings.ToUpper("abcdef1111111111111111111111111111111111")+" "+oidA+" refs/heads/a/1\n") + "0000",
		"mixed oid length": pkt(zeroOID+" "+oidA+"11111111111111111111111 refs/heads/a/1\n") + "0000",
		"no ref":           pkt(zeroOID+" "+oidA+" \n") + "0000",
		"over max pkt":     "fff1" + strings.Repeat("a", 0xfff1-4) + "0000",
	} {
		if _, _, _, err := ParsePushCommands(strings.NewReader(body), 1<<20); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A shallow clone announces its shallow commits before the commands; they update no ref.
func TestParsePushCommandsSkipsShallow(t *testing.T) {
	body := pkt("shallow "+oidB+"\n") + pkt(zeroOID+" "+oidA+" refs/heads/a/1\x00report-status\n") + "0000"
	updates, caps, _, err := ParsePushCommands(strings.NewReader(body), 1<<20)
	if err != nil || len(updates) != 1 || updates[0].Ref != "refs/heads/a/1" || len(caps) != 1 {
		t.Fatalf("got %+v %q %v", updates, caps, err)
	}
}

func TestParsePushCommandsRestoresBody(t *testing.T) {
	cmds := pkt(zeroOID+" "+oidA+" refs/heads/a/1\x00report-status\n") + "0000"
	pack := "PACK\x00\x00\x00\x02\x00\x00\x00\x01rest-of-the-pack"
	body := strings.NewReader(cmds + pack)
	_, _, read, err := ParsePushCommands(body, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if string(read) != cmds {
		t.Fatalf("read = %q, want only the command list", read)
	}
	joined, _ := io.ReadAll(io.MultiReader(bytes.NewReader(read), body))
	if string(joined) != cmds+pack {
		t.Fatalf("rejoined = %q", joined)
	}
}

func TestReceivePackRefusalPlain(t *testing.T) {
	refs := []RefDecision{{Ref: "refs/tags/v1", Rule: "access:git-tag", Reason: "a tag cannot be pushed"}}
	want := pkt("unpack ok\n") + pkt("ng refs/tags/v1 access:git-tag: a tag cannot be pushed\n") + "0000"
	if got := string(ReceivePackRefusal([]string{"report-status"}, refs)); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestReceivePackRefusalSideband(t *testing.T) {
	refs := []RefDecision{{Ref: "refs/tags/v1", Rule: "access:git-tag", Reason: "a tag cannot be pushed"}}
	inner := pkt("unpack ok\n") + pkt("ng refs/tags/v1 access:git-tag: a tag cannot be pushed\n") + "0000"
	want := pkt("\x01"+inner) + "0000"
	for _, sb := range []string{"side-band-64k", "side-band"} {
		if got := string(ReceivePackRefusal([]string{"report-status", sb}, refs)); got != want {
			t.Fatalf("%s: got %q, want %q", sb, got, want)
		}
	}
}

// Allowed refs refused with the rest of the push say so; a long report is split into side-band
// packets git can read.
func TestReceivePackRefusalCancelledAndChunked(t *testing.T) {
	refs := []RefDecision{
		{Ref: "refs/heads/coder-kai/x", Allow: true},
		{Ref: "refs/heads/main", Rule: "access:git-branch-name", Reason: "push to coder-kai/… or card/…"},
	}
	plain := string(ReceivePackRefusal(nil, refs))
	if !strings.Contains(plain, pkt("ng refs/heads/coder-kai/x refused with the rest of this push\n")) {
		t.Fatalf("got %q, want the allowed ref reported as cancelled", plain)
	}
	var many []RefDecision
	for i := 0; i < 50; i++ {
		many = append(many, RefDecision{Ref: fmt.Sprintf("refs/tags/v%03d", i), Rule: "access:git-tag", Reason: "a tag cannot be pushed"})
	}
	out := ReceivePackRefusal([]string{"side-band"}, many)
	inner := ReceivePackRefusal(nil, many)
	var got []byte
	rest := out
	for {
		var n int
		if _, err := fmt.Sscanf(string(rest[:4]), "%04x", &n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			rest = rest[4:]
			break
		}
		if n > 1000 || rest[4] != 1 {
			t.Fatalf("side-band packet of %d bytes on band %d", n, rest[4])
		}
		got = append(got, rest[5:n]...)
		rest = rest[n:]
	}
	if len(rest) != 0 || !bytes.Equal(got, inner) {
		t.Fatalf("side-band payload differs from the report (%d left)", len(rest))
	}
}

func TestAdvertisementRefusal(t *testing.T) {
	want := pkt("# service=git-receive-pack\n") + "0000" + pkt("ERR access:no-grant: no grant allows this\n")
	if got := string(AdvertisementRefusal("git-receive-pack", "access:no-grant", "no grant allows this")); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Every control character, C1 included, is replaced in a report line.
func TestPrintableReplacesEveryControl(t *testing.T) {
	if got := printable("a\x00b\x1bc\x7fd\u0085e\u009bf"); got != "a?b?c?d?e?f" {
		t.Fatalf("printable = %q", got)
	}
}

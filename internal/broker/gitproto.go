package broker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
)

// Git's wire format, as much of it as the broker reads and writes: the command list at the head
// of a push (receive-pack request), the report a push is answered with, and the refusal of a
// discovery. Everything else of a git request passes through unread.

// pushCommandsLimit is how many bytes of a push's command list the broker reads.
const pushCommandsLimit = 1 << 20

// maxPktLen is the largest pkt-line git sends or accepts, its 4-byte header included.
const maxPktLen = 65520

// ErrCommandsTooLong is a push whose command list does not end within the limit.
var ErrCommandsTooLong = errors.New("the push's command list is longer than the broker reads")

// RefUpdate is one command of a push: move Ref from Old to New. An all-zero Old creates the ref,
// an all-zero New deletes it.
type RefUpdate struct{ Old, New, Ref string }

// ParsePushCommands reads a receive-pack request's command list: pkt-lines up to the first flush.
// read is every byte consumed, so the caller can restore the body with
// io.MultiReader(bytes.NewReader(read), body). A lone flush (git's probe before a large push)
// yields no updates and no error. Capabilities are taken from the first command only; shallow
// lines before the commands are skipped. Anything else, including a signed push's certificate,
// is an error: the broker refuses what it cannot read.
func ParsePushCommands(body io.Reader, limit int) (updates []RefUpdate, caps []string, read []byte, err error) {
	var buf bytes.Buffer
	total := 0
	for {
		head := make([]byte, 4)
		if _, err := io.ReadFull(body, head); err != nil {
			return nil, nil, buf.Bytes(), errors.New("the push ended before its command list did")
		}
		buf.Write(head)
		n, err := strconv.ParseUint(string(head), 16, 16)
		if err != nil || !isLowerHex(string(head)) {
			return nil, nil, buf.Bytes(), errors.New("a pkt-line length is not hexadecimal")
		}
		if n == 0 {
			return updates, caps, buf.Bytes(), nil
		}
		if n < 4 || n > maxPktLen {
			return nil, nil, buf.Bytes(), fmt.Errorf("a pkt-line of length %d is not a command", n)
		}
		total += int(n)
		if total > limit {
			return nil, nil, buf.Bytes(), ErrCommandsTooLong
		}
		payload := make([]byte, n-4)
		if _, err := io.ReadFull(body, payload); err != nil {
			return nil, nil, buf.Bytes(), errors.New("the push ended inside a pkt-line")
		}
		buf.Write(payload)
		line := strings.TrimSuffix(string(payload), "\n")
		if rest, ok := strings.CutPrefix(line, "shallow "); ok && len(updates) == 0 && isOID(rest) {
			continue
		}
		cmd, capList, hasCaps := strings.Cut(line, "\x00")
		if hasCaps && len(updates) > 0 {
			return nil, nil, buf.Bytes(), errors.New("capabilities after the first command")
		}
		u, ok := parseCommand(cmd)
		if !ok {
			return nil, nil, buf.Bytes(), errors.New("a line of the command list is not a ref update")
		}
		if hasCaps {
			caps = strings.Fields(capList)
		}
		updates = append(updates, u)
	}
}

// parseCommand reads "<old> <new> <ref>": two object ids of the same length and a ref name.
func parseCommand(line string) (RefUpdate, bool) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 || !isOID(parts[0]) || !isOID(parts[1]) || len(parts[0]) != len(parts[1]) || parts[2] == "" {
		return RefUpdate{}, false
	}
	return RefUpdate{Old: parts[0], New: parts[1], Ref: parts[2]}, true
}

// isOID reports a lower-case hex object id, SHA-1 or SHA-256.
func isOID(s string) bool {
	return (len(s) == 40 || len(s) == 64) && isLowerHex(s)
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isZeroOID reports the all-zero id git uses for a ref that does not exist.
func isZeroOID(s string) bool { return strings.Trim(s, "0") == "" }

// pktLine frames payload as one pkt-line.
func pktLine(b *bytes.Buffer, payload string) {
	fmt.Fprintf(b, "%04x", len(payload)+4)
	b.WriteString(payload)
}

// cancelledReason is what a ref the policy allowed is told when another ref refused the push.
const cancelledReason = "refused with the rest of this push"

// ReceivePackRefusal is the report-status answer to a refused push: "unpack ok", then one "ng"
// per ref with the rule and its reason (a ref that was allowed is reported refused with the
// rest), then a flush. When caps asked for side-band the report goes on channel 1, split into
// packets the client accepts, followed by a flush. It is sent with 200 and
// application/x-git-receive-pack-result, so git prints each ref's rule.
func ReceivePackRefusal(caps []string, refs []RefDecision) []byte {
	var report bytes.Buffer
	pktLine(&report, "unpack ok\n")
	for _, d := range refs {
		msg := cancelledReason
		if !d.Allow {
			msg = d.Rule + ": " + d.Reason
		}
		pktLine(&report, "ng "+printable(d.Ref)+" "+printable(msg)+"\n")
	}
	report.WriteString("0000")

	band := 0
	for _, c := range caps {
		switch c {
		case "side-band-64k":
			band = maxPktLen
		case "side-band":
			if band == 0 {
				band = 1000
			}
		}
	}
	if band == 0 {
		return report.Bytes()
	}
	var out bytes.Buffer
	data := report.Bytes()
	for len(data) > 0 {
		n := min(len(data), band-5)
		pktLine(&out, "\x01"+string(data[:n]))
		data = data[n:]
	}
	out.WriteString("0000")
	return out.Bytes()
}

// AdvertisementRefusal answers a refused discovery (GET info/refs?service=…) the way a git server
// does: the service line, a flush and an ERR line, which git prints as "remote error". It is sent
// with 200 and application/x-<service>-advertisement.
func AdvertisementRefusal(service, rule, reason string) []byte {
	var b bytes.Buffer
	pktLine(&b, "# service="+service+"\n")
	b.WriteString("0000")
	pktLine(&b, "ERR "+printable(rule+": "+reason)+"\n")
	return b.Bytes()
}

// printable replaces control characters (C0, DEL and C1), which would break a pkt-line report or
// a terminal, with '?'.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

package broker

import (
	"fmt"
	"net/http"
	"strings"
	"unicode"
)

// challenge answers a git request that carries no credential: 401 with a Basic challenge, so git
// asks its credential helper and retries. It is recorded as a refusal by id; nothing is sent.
func (b *Broker) challenge(w http.ResponseWriter, rec Record, id string) {
	b.denied.Add(1)
	rec.Rule = id
	rec.Status = "401 challenged: " + id
	b.record(rec)
	w.Header().Set("WWW-Authenticate", `Basic realm="supertoolkit"`)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprintf(w, "supertoolkit: rule %s (git sent no credential: give the placeholder `stk run --principal` or `stk env --principal` gives as the password). Nothing was sent.\n", id)
}

// gitUser is the Basic user for a git request: the agent's forge account, or "stk" when it has
// none or one that cannot stand as a Basic user.
func gitUser(account string) string {
	if account == "" || strings.ContainsFunc(account, func(c rune) bool {
		return c == ':' || c <= ' ' || c == 0x7f || unicode.IsControl(c) || unicode.IsSpace(c) || unicode.Is(unicode.Cf, c)
	}) {
		return "stk"
	}
	return account
}

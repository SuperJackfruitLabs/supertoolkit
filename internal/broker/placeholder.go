package broker

import (
	"encoding/base64"
	"regexp"
	"strings"
)

const (
	placeholderPrefix  = "stk:ref:"
	placeholderVersion = ":v1"
)

// principalID is an accounts principal id: prn_ and 20 lowercase hex digits.
var principalID = regexp.MustCompile(`^prn_[0-9a-f]{20}$`)

// Placeholder is the worthless stand-in a client carries instead of a
// credential. It is safe for an agent to read: it means nothing off this host.
func Placeholder(service string) string { return placeholderPrefix + service + placeholderVersion }

// PlaceholderFor is the placeholder one agent carries for a service governed by grants:
// "stk:ref:<service>:v1:<principal>". It names the agent, never a credential, and is as worthless
// off this host as the plain one. An empty principal gives the plain placeholder.
func PlaceholderFor(service, principal string) string {
	if principal == "" {
		return Placeholder(service)
	}
	return Placeholder(service) + ":" + principal
}

// ParsePlaceholder reads the placeholder out of an Authorization header value: "<scheme>
// <placeholder>", a bare placeholder, or Basic credentials whose password is one. principal is ""
// for a plain placeholder. ok is false when the value is not a placeholder, or its suffix is not
// a principal id (prn_ and 20 lowercase hex digits), so a malformed agent never reads as none.
func ParsePlaceholder(header string) (service, principal string, ok bool) {
	v := strings.TrimSpace(header)
	if scheme, rest, found := strings.Cut(v, " "); found {
		v = strings.TrimSpace(rest)
		if strings.EqualFold(scheme, "Basic") {
			raw, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return "", "", false
			}
			_, v, found = strings.Cut(string(raw), ":")
			if !found {
				return "", "", false
			}
		}
	}
	rest, found := strings.CutPrefix(v, placeholderPrefix)
	if !found || strings.ContainsAny(rest, " \t\r\n") {
		return "", "", false
	}
	if s, plain := strings.CutSuffix(rest, placeholderVersion); plain {
		return s, "", s != ""
	}
	i := strings.LastIndex(rest, placeholderVersion+":")
	if i <= 0 {
		return "", "", false
	}
	service, principal = rest[:i], rest[i+len(placeholderVersion)+1:]
	if !principalID.MatchString(principal) {
		return "", "", false
	}
	return service, principal, true
}

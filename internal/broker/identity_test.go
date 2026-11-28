package broker

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Two servers with different egress, and a workspace egress that differs from both.
const twoServers = `
workspace: t
egress:
  preset: public-only
servers:
  fetch:
    command: mcp-server-fetch
    network: host
    egress:
      preset: none
  strict:
    command: mcp-server-strict
    network: host
    egress:
      hosts: []
  plain:
    command: mcp-server-plain
    network: host
    host: plain.example
    env_var: PLAIN_TOKEN
`

func identityRequest(user, key string, send bool) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodConnect, "http://x", nil)
	if send {
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+key)))
	}
	return r
}

// The identity that selects an egress is bound to a credential the broker minted for that one
// server. Naming a server is not enough: the proxy key, another server's credential, a guess or
// nothing at all is refused, with a proxy key demanded and without.
func TestServerIdentityNeedsThatServersOwnCredential(t *testing.T) {
	const proxyKey = "the-workspace-proxy-key"
	for _, keyed := range []bool{true, false} {
		f := newEgressFixture(t, twoServers)
		mode := "keyless"
		if keyed {
			f.b.proxyKey = proxyKey
			mode = "keyed"
		}
		fetch, strict := f.b.ServerProxyKey("fetch"), f.b.ServerProxyKey("strict")
		if fetch == strict || fetch == "" || fetch == proxyKey {
			t.Fatalf("server credentials are not distinct: %q %q", fetch, strict)
		}
		cases := []struct {
			name, user, key string
			send            bool
			ok              bool
			ident           string
		}{
			{"fetch with its own credential", "stk+fetch", fetch, true, true, "fetch"},
			{"strict with its own credential", "stk+strict", strict, true, true, "strict"},
			{"a server with no egress of its own", "stk+plain", f.b.ServerProxyKey("plain"), true, true, "plain"},
			{"strict's credential under fetch's name", "stk+fetch", strict, true, false, ""},
			{"fetch's credential under strict's name", "stk+strict", fetch, true, false, ""},
			{"the proxy key under a server's name", "stk+fetch", proxyKey, true, false, ""},
			{"a server's name with no password", "stk+fetch", "", true, false, ""},
			{"a prefix of the credential", "stk+fetch", fetch[:len(fetch)-1], true, false, ""},
			{"a server policy does not declare", "stk+ghost", f.b.ServerProxyKey("ghost"), true, false, ""},
			{"an empty server name", "stk+", f.b.ServerProxyKey(""), true, false, ""},
			{"the proxy key as the workspace", "stk", proxyKey, true, true, ""},
			// Shedding an identity is only possible where no proxy key is demanded at all.
			{"a server's credential as the workspace", "stk", strict, true, !keyed, ""},
			{"no credential", "", "", false, !keyed, ""},
		}
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				ok, ident := f.b.authorized(identityRequest(tc.user, tc.key, tc.send), f.b.Config())
				if ok != tc.ok || ident != tc.ident {
					t.Fatalf("authorized = %v, %q; want %v, %q", ok, ident, tc.ok, tc.ident)
				}
			})
		}
	}
}

// Two brokers never accept each other's server credentials, and one with a stored identity key
// mints the same credential again after a restart.
func TestServerCredentialsComeFromTheIdentityKey(t *testing.T) {
	a, b := newEgressFixture(t, twoServers).b, newEgressFixture(t, twoServers).b
	if a.ServerProxyKey("fetch") == b.ServerProxyKey("fetch") {
		t.Fatal("two brokers minted the same credential")
	}
	a.identityKey, b.identityKey = []byte("one stored key"), []byte("one stored key")
	if a.ServerProxyKey("fetch") != b.ServerProxyKey("fetch") {
		t.Fatal("the same identity key minted two credentials")
	}
}

// connectAs sends one CONNECT to the live proxy and returns the status line.
func connectAs(t *testing.T, f *egressFixture, user, key, target string) string {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", f.proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + key))
	if _, err := c.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: Basic " + auth + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

// On the wire: a server whose egress refuses a loopback address cannot reach it by presenting
// its credential under the name of a server whose egress would allow it. The request is refused
// before anything is decided, dialled or recorded as that other server.
func TestCrossIdentityCredentialIsRefusedOnTheWire(t *testing.T) {
	f := newEgressFixture(t, twoServers)
	fetch, strict := f.b.ServerProxyKey("fetch"), f.b.ServerProxyKey("strict")

	// Control: fetch's own credential reaches the loopback service (its egress is `none`).
	if got := connectAs(t, f, "stk+fetch", fetch, f.secretAddr); !strings.Contains(got, " 200 ") {
		t.Fatalf("control: fetch with its own credential got %q, want 200", got)
	}
	// Control: strict's own credential is decided by strict's egress, which lists no host.
	if got := connectAs(t, f, "stk+strict", strict, f.secretAddr); !strings.Contains(got, " 403 ") {
		t.Fatalf("control: strict with its own credential got %q, want 403", got)
	}
	before, refused := len(f.b.Audit()), f.b.Stats().Refused

	if got := connectAs(t, f, "stk+fetch", strict, f.secretAddr); !strings.Contains(got, " 407 ") {
		t.Fatalf("strict's credential under fetch's name got %q, want 407", got)
	}
	if got := len(f.b.Audit()); got != before {
		t.Errorf("a refused identity was recorded as a decision: %+v", f.b.Audit()[before:])
	}
	if got := f.b.Stats().Refused; got != refused+1 {
		t.Errorf("Refused = %d, want %d", got, refused+1)
	}
}

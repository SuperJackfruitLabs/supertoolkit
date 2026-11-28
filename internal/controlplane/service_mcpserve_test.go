package controlplane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/daemon"
)

const twoFrontedServers = `workspace: test
servers:
  fetch:
    command: mcp-server-fetch
    network: host
    egress: { preset: public-only }
  strict:
    command: mcp-server-strict
    network: host
    egress: { hosts: [] }
`

// mcp.spec hands a server the proxy credential minted for that server, and nothing that speaks
// for another: each server gets its own, asked for by its own name.
func TestSpecCarriesThatServersOwnProxyCredential(t *testing.T) {
	svc, dir := newTestServiceDir(t, twoFrontedServers)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, []byte("public"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc.ProxyAddr, svc.CAPath = "127.0.0.1:1", ca
	svc.ServerProxyKey = func(server string) string { return "minted-for-" + server }

	for _, server := range []string{"fetch", "strict"} {
		params, _ := json.Marshal(MCPServeParams{Server: server})
		resp := svc.Handle(os.Getuid(), daemon.Request{Method: "mcp.spec", Params: params})
		if resp.Error != "" {
			t.Fatalf("%s: %s", server, resp.Error)
		}
		var spec ServeSpec
		if err := json.Unmarshal(resp.Result, &spec); err != nil {
			t.Fatal(err)
		}
		if spec.ProxyKey != "minted-for-"+server {
			t.Errorf("%s: proxy credential %q, want the one minted for %s", server, spec.ProxyKey, server)
		}
	}
}

// Without a minter there is no credential to give, so no spec is given either: a child is never
// started with a name and no credential behind it.
func TestSpecIsRefusedWithoutACredentialMinter(t *testing.T) {
	svc, dir := newTestServiceDir(t, twoFrontedServers)
	svc.ProxyAddr, svc.CAPath = "127.0.0.1:1", filepath.Join(dir, "ca.pem")
	params, _ := json.Marshal(MCPServeParams{Server: "fetch"})
	if resp := svc.Handle(os.Getuid(), daemon.Request{Method: "mcp.spec", Params: params}); resp.Error == "" {
		t.Fatalf("mcp.spec answered without a minter: %s", resp.Result)
	}
}

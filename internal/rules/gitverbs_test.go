package rules

import "testing"

func TestForgeGitVerb(t *testing.T) {
	const up, rp = "service=git-upload-pack", "service=git-receive-pack"
	rows := []struct {
		name, method, path, query string
		repo, verb, service       string
		ok                        bool
	}{
		{"advertise read", "GET", "/Acme/Web.git/info/refs", up, "acme/web", "read", "git-upload-pack", true},
		{"advertise propose no suffix", "GET", "/acme/web/info/refs", rp, "acme/web", "propose", "git-receive-pack", true},
		{"upload pack", "POST", "/acme/web.git/git-upload-pack", "", "acme/web", "read", "git-upload-pack", true},
		{"receive pack", "POST", "/acme/web.git/git-receive-pack", "", "acme/web", "propose", "git-receive-pack", true},
		{"dumb refs", "GET", "/acme/web.git/info/refs", "", "", "", "", false},
		{"unknown service", "GET", "/acme/web.git/info/refs", "service=git-other", "", "", "", false},
		{"bad query", "GET", "/acme/web.git/info/refs", "service=%zz", "", "", "", false},
		{"dumb HEAD", "GET", "/acme/web.git/HEAD", "", "", "", "", false},
		{"dumb packs", "GET", "/acme/web.git/objects/info/packs", "", "", "", "", false},
		{"post refs", "POST", "/acme/web.git/info/refs", up, "", "", "", false},
		{"put receive", "PUT", "/acme/web.git/git-receive-pack", "", "", "", "", false},
		{"api path", "GET", "/api/v1/repos/acme/web", "", "", "", "", false},
		{"nested repo", "POST", "/acme/sub/web.git/git-receive-pack", "", "", "", "", false},
		{"dotdot owner", "POST", "/acme/%2e%2e/git-receive-pack", "", "", "", "", false},
		{"empty owner", "POST", "//web.git/git-receive-pack", "", "", "", "", false},
		{"empty name", "POST", "/acme/.git/git-receive-pack", "", "", "", "", false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			repo, verb, svc, ok := ForgeGitVerb(r.method, r.path, r.query)
			if repo != r.repo || verb != r.verb || svc != r.service || ok != r.ok {
				t.Fatalf("got (%q,%q,%q,%v), want (%q,%q,%q,%v)", repo, verb, svc, ok, r.repo, r.verb, r.service, r.ok)
			}
		})
	}
}

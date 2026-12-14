package rules

import (
	"strings"
	"testing"
)

func TestForgeVerb(t *testing.T) {
	const b = "/api/v1/repos/acme/web"
	rows := []struct {
		name, prefix, method, path string
		repo, verb                 string
		ok                         bool
	}{
		{"get repo", "/api/v1", "GET", b, "acme/web", "read", true},
		{"get pulls", "/api/v1", "GET", b + "/pulls", "acme/web", "read", true},
		{"head", "/api/v1", "HEAD", b + "/pulls", "acme/web", "read", true},
		{"issue comment", "/api/v1", "POST", b + "/issues/7/comments", "acme/web", "comment", true},
		{"edit comment", "/api/v1", "PATCH", b + "/issues/comments/9", "acme/web", "comment", true},
		{"review", "/api/v1", "POST", b + "/pulls/3/reviews", "acme/web", "comment", true},
		{"new issue", "/api/v1", "POST", b + "/issues", "acme/web", "propose", true},
		{"edit issue", "/api/v1", "PATCH", b + "/issues/7", "acme/web", "propose", true},
		{"labels post", "/api/v1", "POST", b + "/issues/7/labels", "acme/web", "propose", true},
		{"labels put", "/api/v1", "PUT", b + "/issues/7/labels", "acme/web", "propose", true},
		{"new pr", "/api/v1", "POST", b + "/pulls", "acme/web", "propose", true},
		{"edit pr", "/api/v1", "PATCH", b + "/pulls/3", "acme/web", "propose", true},
		{"reviewers", "/api/v1", "POST", b + "/pulls/3/requested_reviewers", "acme/web", "propose", true},
		{"merge post", "/api/v1", "POST", b + "/pulls/3/merge", "acme/web", "publish", true},
		{"merge put", "/api/v1", "PUT", b + "/pulls/3/merge", "acme/web", "publish", true},
		{"new release", "/api/v1", "POST", b + "/releases", "acme/web", "publish", true},
		{"edit release", "/api/v1", "PATCH", b + "/releases/2", "acme/web", "publish", true},
		{"repo label", "/api/v1", "POST", b + "/labels", "acme/web", "admin", true},
		{"other write", "/api/v1", "PUT", b + "/collaborators/x", "acme/web", "admin", true},
		{"patch repo", "/api/v1", "PATCH", b, "acme/web", "admin", true},
		{"case and .git", "/api/v1", "GET", "/api/v1/repos/ACME/Web.git", "acme/web", "read", true},
		{"empty prefix", "", "GET", "/repos/acme/web/pulls", "acme/web", "read", true},
		{"user", "/api/v1", "GET", "/api/v1/user", "", "", false},
		{"delete", "/api/v1", "DELETE", b + "/issues/7", "", "", false},
		{"delete repo", "/api/v1", "DELETE", b, "", "", false},
		{"options", "/api/v1", "OPTIONS", b, "", "", false},
		{"lowercase method", "/api/v1", "get", b, "", "", false},
		{"outside prefix", "/api/v1", "GET", "/repos/acme/web", "", "", false},
		{"prefix lookalike", "/api/v1", "GET", "/api/v1x/repos/acme/web", "", "", false},
		{"dot segment", "/api/v1", "GET", b + "/../x", "", "", false},
		{"encoded slash", "/api/v1", "GET", b + "/a%2fb", "", "", false},
		{"no repo name", "/api/v1", "GET", "/api/v1/repos/acme", "", "", false},
		{"bare .git", "/api/v1", "GET", "/api/v1/repos/acme/.git", "", "", false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			repo, verb, ok := ForgeVerb(r.prefix, r.method, r.path)
			if repo != r.repo || verb != r.verb || ok != r.ok {
				t.Fatalf("got (%q,%q,%v) want (%q,%q,%v)", repo, verb, ok, r.repo, r.verb, r.ok)
			}
		})
	}
}

// Every preset rule must map to a verb, so a preset never allows a request
// the grants cannot classify.
func TestForgeVerbCoversPresets(t *testing.T) {
	for _, prov := range []string{"forgejo", "gitea", "github"} {
		for _, r := range mustPreset(t, prov, "maintain") {
			if r.Pattern == "/user" {
				continue
			}
			p := strings.NewReplacer("{owner}", "acme", "{repo}", "web", "**", "x/y", "*", "7").Replace(r.Pattern)
			if _, _, ok := ForgeVerb("", r.Method, p); !ok {
				t.Errorf("%s %s %s has no verb", prov, r.Method, p)
			}
		}
	}
}

func TestForgeIdentityIsAnExplicitList(t *testing.T) {
	rows := []struct {
		prefix, method, path string
		want                 bool
	}{
		{"/api/v1", "GET", "/api/v1/user", true},
		{"/api/v1", "HEAD", "/api/v1/user", true},
		{"/api/v1", "GET", "/api/v1/version", true},
		{"", "GET", "/user", true},
		{"/api/v1", "POST", "/api/v1/user", false},
		{"/api/v1", "GET", "/user", false},
		{"/api/v1", "GET", "/api/v1/user/repos", false},
		{"/api/v1", "GET", "/api/v1/users/someone", false},
		{"/api/v1", "GET", "/api/v1/repos/search", false},
		{"/api/v1", "GET", "/api/v1/orgs/acme/repos", false},
		{"/api/v1", "GET", "/api/v1/repositories/1", false},
		{"/api/v1", "GET", "/api/v1/notifications", false},
		{"", "GET", "/search/code", false},
		{"", "GET", "/acme/web.git/info/refs", false},
		{"/api/v1", "GET", "/api/v1/%2e%2e/user", false},
	}
	for _, r := range rows {
		if got := ForgeIdentity(r.prefix, r.method, r.path); got != r.want {
			t.Errorf("ForgeIdentity(%q, %s, %q) = %v, want %v", r.prefix, r.method, r.path, got, r.want)
		}
	}
}

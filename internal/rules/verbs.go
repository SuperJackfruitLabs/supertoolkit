package rules

import "strings"

// Access verbs, as plain strings so that this package stays dependency-free.
const (
	VerbRead    = "read"
	VerbComment = "comment"
	VerbPropose = "propose"
	VerbPublish = "publish"
	VerbAdmin   = "admin"
)

// verbRows maps a write request on a repository to its verb. A write that
// matches no row is admin. The merge row is listed for both POST (forgejo,
// gitea) and PUT (github) regardless of the provider.
var verbRows = []struct{ method, pattern, verb string }{
	{"POST", repoBase + "/issues/*/comments", VerbComment},
	{"PATCH", repoBase + "/issues/comments/*", VerbComment},
	{"POST", repoBase + "/pulls/*/reviews", VerbComment},

	{"POST", repoBase + "/issues", VerbPropose},
	{"PATCH", repoBase + "/issues/*", VerbPropose},
	{"POST", repoBase + "/issues/*/labels", VerbPropose},
	{"PUT", repoBase + "/issues/*/labels", VerbPropose},
	{"POST", repoBase + "/pulls", VerbPropose},
	{"PATCH", repoBase + "/pulls/*", VerbPropose},
	{"POST", repoBase + "/pulls/*/requested_reviewers", VerbPropose},

	{"POST", repoBase + "/pulls/*/merge", VerbPublish},
	{"PUT", repoBase + "/pulls/*/merge", VerbPublish},
	{"POST", repoBase + "/releases", VerbPublish},
	{"PATCH", repoBase + "/releases/*", VerbPublish},
}

// ForgeVerb maps a forge API request to the repository it touches and the
// access verb it needs. prefix is the API prefix ("/api/v1", or "" for
// github.com style). path is the escaped request path without the query.
// ok is false when the request has no verb (no repository, DELETE, an
// unknown method, a path outside the prefix or one NormalizePath refuses);
// the caller must then refuse it.
func ForgeVerb(prefix, method, path string) (repo string, verb string, ok bool) {
	full, err := NormalizePath(path)
	if err != nil {
		return "", "", false
	}
	p, in := StripPrefix(prefix, full)
	if !in {
		return "", "", false
	}
	vars := map[string]string{}
	if !MatchPath(repoBase, p, vars) && !MatchPath(repoBase+"/**", p, vars) {
		return "", "", false
	}
	repo = strings.ToLower(vars["owner"]) + "/" +
		strings.TrimSuffix(strings.ToLower(vars["repo"]), ".git")
	if vars["owner"] == "" || strings.TrimSuffix(strings.ToLower(vars["repo"]), ".git") == "" {
		return "", "", false
	}
	switch method {
	case "GET", "HEAD":
		return repo, VerbRead, true
	case "POST", "PUT", "PATCH":
		for _, r := range verbRows {
			if r.method == method && MatchPath(r.pattern, p, nil) {
				return repo, r.verb, true
			}
		}
		return repo, VerbAdmin, true
	}
	return "", "", false
}

// identityPaths are the only repository-less requests a grant-governed service decides by the
// agent's identity alone: who the credential is, and which forge answers. Every other request
// that names no repository (a search, an organisation's or a user's repositories, notifications,
// a repository by numeric id) can read across repositories, so no grant can bound it.
var identityPaths = map[string]bool{"/user": true, "/version": true}

// ForgeIdentity reports whether a request is one of the identity reads: a GET or HEAD whose
// normalised path, inside prefix, is exactly /user or /version.
func ForgeIdentity(prefix, method, path string) bool {
	if method != "GET" && method != "HEAD" {
		return false
	}
	full, err := NormalizePath(path)
	if err != nil {
		return false
	}
	p, in := StripPrefix(prefix, full)
	return in && identityPaths[p]
}

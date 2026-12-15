package rules

import (
	"net/url"
	"strings"
)

// IDGit names what let a git smart-HTTP request past the local rules: a service with `git: true`
// leaves it to the agent's grants.
const IDGit = "builtin:git"

// IDGitPushPreset refuses a git push on a service whose preset cannot write (read, issues,
// none): a grant never widens the local rules, and those presets allow no change to a repository.
const IDGitPushPreset = "builtin:git-push-preset"

// ReasonGitPushPreset is the reason IDGitPushPreset gives.
const ReasonGitPushPreset = "git push needs preset pull-requests or maintain"

const (
	gitUploadPack  = "git-upload-pack"
	gitReceivePack = "git-receive-pack"
)

// gitServiceVerb maps a git smart-HTTP service to the verb it needs: fetching
// is a read, pushing is a propose (the push lands on a branch, never on main).
var gitServiceVerb = map[string]string{
	gitUploadPack:  VerbRead,
	gitReceivePack: VerbPropose,
}

// ForgeGitVerb maps a git smart-HTTP request to the repository it touches, the
// access verb it needs and the git service it speaks. escapedPath is
// r.URL.EscapedPath() and rawQuery the raw URL query. Only the two smart-HTTP
// shapes are accepted: GET <repo>[.git]/info/refs?service=<svc> and
// POST <repo>[.git]/<svc>, where <repo> is exactly owner/name. ok is false for
// anything else (dumb protocol, other methods, nested paths, a path
// NormalizePath refuses); the caller must then refuse it.
func ForgeGitVerb(method, escapedPath, rawQuery string) (repo string, verb string, service string, ok bool) {
	full, err := NormalizePath(escapedPath)
	if err != nil {
		return "", "", "", false
	}
	segs := strings.Split(strings.TrimPrefix(full, "/"), "/")
	var owner, name string
	switch {
	case method == "GET" && len(segs) == 4 && segs[2] == "info" && segs[3] == "refs":
		q, qerr := url.ParseQuery(rawQuery)
		// One service only: a repeated one could be read one way here and another upstream.
		if qerr != nil || len(q["service"]) != 1 {
			return "", "", "", false
		}
		service = q.Get("service")
	case method == "POST" && len(segs) == 3 && (segs[2] == gitUploadPack || segs[2] == gitReceivePack):
		service = segs[2]
	default:
		return "", "", "", false
	}
	verb, known := gitServiceVerb[service]
	if !known {
		return "", "", "", false
	}
	owner = strings.ToLower(segs[0])
	name = strings.TrimSuffix(strings.ToLower(segs[1]), ".git")
	if owner == "" || name == "" || owner == "." || owner == ".." || name == "." || name == ".." {
		return "", "", "", false
	}
	return owner + "/" + name, verb, service, true
}

// ForgeGitRequest is ForgeGitVerb for a request outside prefix, the service's api_prefix. A
// request inside the prefix is an API request whatever its shape, so it is never git; with an
// empty or "/" prefix nothing is outside it, and nothing is git.
func ForgeGitRequest(prefix, method, escapedPath, rawQuery string) (repo, verb, service string, ok bool) {
	full, err := NormalizePath(escapedPath)
	if err != nil {
		return "", "", "", false
	}
	if _, inside := StripPrefix(prefix, full); inside {
		return "", "", "", false
	}
	return ForgeGitVerb(method, escapedPath, rawQuery)
}

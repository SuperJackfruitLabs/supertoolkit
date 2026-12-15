package rules

import (
	"net/url"
	"strings"
)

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
		if qerr != nil {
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

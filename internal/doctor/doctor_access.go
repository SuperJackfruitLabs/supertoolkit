package doctor

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/localstate"
)

// accessReply is the daemon's answer to access.status: when the grants last loaded and which
// policy version they were, never the credential or a grant.
type accessReply struct {
	access.Status
	Configured bool `json:"configured"`
}

// daemonAccessStatus asks the running `stk serve`, which holds the grants cache.
func daemonAccessStatus() (accessReply, error) {
	var r accessReply
	dir, err := localstate.Home()
	if err != nil {
		return r, err
	}
	c, err := localstate.DialDaemon(dir)
	if err != nil {
		return r, err
	}
	defer c.Close()
	raw, err := c.Call("access.status", nil, "")
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(raw, &r)
}

// accessCheck is the one doctor line for an `access:` block: the policy version in force and how
// long ago it loaded, or why none has. The reason is secret-free by construction.
func accessCheck(fetch func() (accessReply, error), now time.Time) check {
	notLoaded := func(why string) check {
		return check{warn: true, label: "access: not loaded (" + why + ")"}
	}
	r, err := fetch()
	switch {
	case err != nil:
		return notLoaded("no daemon answered: " + err.Error())
	case !r.Configured:
		return notLoaded("the running daemon has no access: block; run `stk reload`")
	case !r.Loaded && r.LastError != "":
		return notLoaded(r.LastError)
	case !r.Loaded:
		return notLoaded("the first refresh has not finished")
	}
	age := now.Sub(r.RefreshedAt).Round(time.Second)
	if age < 0 {
		age = 0
	}
	label := fmt.Sprintf("access: policy version %d, refreshed %s ago", r.PolicyVersion, age)
	if r.ClosedError != "" {
		// The grants are in force, but with every repository counted as closed only exact
		// grants pass.
		return check{warn: true, label: label + "; wildcard grants paused: closed-repo list unavailable (" + r.ClosedError + ")"}
	}
	return check{ok: true, label: label}
}

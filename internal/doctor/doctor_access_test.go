package doctor

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
)

func TestAccessCheckReportsVersionAndAge(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 12, 0, time.UTC)
	c := accessCheck(func() (accessReply, error) {
		return accessReply{Configured: true, Status: access.Status{Loaded: true, PolicyVersion: 7, RefreshedAt: now.Add(-12 * time.Second)}}, nil
	}, now)
	if !c.ok || c.warn || strings.TrimSpace(c.String()) != "✓ access: policy version 7, refreshed 12s ago" {
		t.Fatalf("check = %q (%+v)", c.String(), c)
	}
}

func TestAccessCheckSaysWhyItIsNotLoaded(t *testing.T) {
	now := time.Now()
	cases := map[string]struct {
		fetch func() (accessReply, error)
		want  string
	}{
		"no daemon": {func() (accessReply, error) { return accessReply{}, errors.New("dial unix /x: connect: no such file") }, "access: not loaded (no daemon answered: dial unix"},
		"no block":  {func() (accessReply, error) { return accessReply{}, nil }, "access: not loaded (the running daemon has no access: block; run `stk reload`)"},
		"failing": {func() (accessReply, error) {
			return accessReply{Configured: true, Status: access.Status{LastError: "access grants: accounts answered 503"}}, nil
		}, "access: not loaded (access grants: accounts answered 503)"},
		"first load": {func() (accessReply, error) { return accessReply{Configured: true}, nil }, "access: not loaded (the first refresh has not finished)"},
	}
	for name, c := range cases {
		got := accessCheck(c.fetch, now)
		if got.ok || !got.warn || !strings.Contains(got.String(), c.want) {
			t.Errorf("%s: check = %q", name, got.String())
		}
	}
}

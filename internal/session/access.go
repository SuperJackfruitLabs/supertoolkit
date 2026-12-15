package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/broker"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/livepolicy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/secrets"
)

// startAccess starts the grants refresher for cfg's access: block, if it has one. It ends with
// the session (Stop) and never earlier than that on its own. With warm set the first load is made
// before it returns (up to 15 seconds); a failure is logged and the session goes on, refusing
// governed requests as access:not-loaded until a refresh works.
func (s *Session) startAccess(live *livepolicy.Config, store *credential.Store, logf func(string), cfg *policy.Config, warm bool) {
	if logf == nil {
		logf = func(m string) { fmt.Fprintln(os.Stderr, "  "+m) }
	}
	s.accessCtx, s.accessCancel = context.WithCancel(context.Background())
	s.accessOpts = func(c *policy.Config) access.Options {
		a := c.Access()
		return access.Options{
			BaseURL:    a.Accounts,
			Principals: a.Principals,
			Refresh:    a.Refresh,
			MaxAge:     a.MaxAge,
			// Read at each refresh, so `stk connect access` takes effect without a restart. A
			// missing one is a refresh error, which keeps whatever grants were loaded.
			Credential: func() (string, error) { return store.Get(policy.AccessCredential) },
			// The governed service is read from the policy in force each time, so a reload that
			// moves its host reaches the next refresh without replacing the cache.
			Closed: func(ctx context.Context) (map[string]bool, error) {
				st := live.State()
				svc, ok := governedService(st.Cfg)
				if !ok {
					return nil, errors.New("no governed service")
				}
				var principals []string
				if a := st.Cfg.Access(); a != nil {
					principals = a.Principals
				}
				return broker.ForgeClosedRepos(ctx, svc, secrets.SecretSource(st.Cfg, store, st.Acqs), principals, s.Broker.UpstreamClient())
			},
			OnError: func(err error) {
				var closed *access.ClosedListError
				switch {
				case errors.As(err, &closed):
					logf(err.Error())
				case !s.Access.Status().Loaded:
					logf("access grants did not load, so requests to the governed service are refused until a refresh works: " + err.Error())
				default:
					logf("access grants: refresh failed, the grants in force stay (reads only once they are stale): " + err.Error())
				}
			},
			OnRecover: func() { logf("access grants: refreshed again") },
		}
	}
	if cfg.Access() != nil {
		// A failing first load is reported through OnError, warm or not, so the returned error
		// adds nothing here.
		_ = s.Access.Replace(s.accessCtx, s.accessOpts(cfg), warm)
		s.built = cfg.Access()
	}
}

func governedService(cfg *policy.Config) (*policy.Service, bool) {
	for _, name := range cfg.Services() {
		if svc, ok := cfg.Service(name); ok && svc.System() != "" {
			return svc, true
		}
	}
	return nil, false
}

func (s *Session) stopAccess() {
	s.accessCancel()
	s.Access.Stop()
}

// ApplyAccess follows a reloaded policy. When its access: block differs from the one the running
// cache was built for, the cache is replaced: the old refresher stops, a new one is built for the
// new accounts address, principals and ages, loaded once before it is swapped in, and started.
// When the block is unchanged the cache is kept as it is. A policy with no access: block removes
// the cache.
func (s *Session) ApplyAccess(next *policy.Config) error {
	if s.Access == nil || s.accessOpts == nil {
		return nil
	}
	a := next.Access()
	if a == nil {
		s.Access.Clear()
		s.built = nil
		return nil
	}
	if s.Access.Configured() && reflect.DeepEqual(s.built, a) {
		return nil
	}
	err := s.Access.Replace(s.accessCtx, s.accessOpts(next), true)
	s.built = a
	return err
}

// NewReloader is livepolicy.NewReloader wired to this session's grants, so a reload that changes
// the access: block replaces the cache.
func (s *Session) NewReloader(path string, live *livepolicy.Config, store *credential.Store) *livepolicy.Reloader {
	rl := livepolicy.NewReloader(path, live, s.Broker, store)
	rl.OnAccessChange = s.ApplyAccess
	return rl
}

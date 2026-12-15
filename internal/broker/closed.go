package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/catalog"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/credential"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

const (
	// ClosedTopic is the repository topic that keeps a repository out of an owner/* grant.
	ClosedTopic     = "agents-closed"
	closedPageLimit = 50
	closedMaxPages  = 100
	closedMaxBody   = 2 << 20
)

// closedPage is the part of a Forgejo/Gitea repository search answer that is read.
type closedPage struct {
	OK   *bool `json:"ok"`
	Data *[]struct {
		FullName string   `json:"full_name"`
		Topics   []string `json:"topics"`
	} `json:"data"`
}

// ForgeClosedRepos reads the repositories the forge marks with the agents-closed topic, keyed by
// lowercased owner/name. It asks the forge's topic search in the service's own scheme, through
// upstream (the broker's client, never the proxy path), refusing redirects and capping each body.
//
// It reads with the service's shared credential when one is stored, and with that alone: a stored
// one that cannot be read is an error. With no shared credential stored (the source answers
// credential.ErrNoCredential), it reads once with each of principals that has a credential of its
// own and takes the union, so a repository closed to any of them is closed; a credential or a read
// that fails fails the whole list. With no credential at all it is an error.
//
// A forge clamps the page size to its own maximum and its X-Total-Count is not trusted, so the
// read stops only at an empty page. Past closedMaxPages it is an error, never a partial list.
//
// The search also matches longer topics (agents-closed-later), so only a repository whose topics
// contain exactly agents-closed counts. Any failure is an error, which the access cache treats as
// every repository closed.
func ForgeClosedRepos(ctx context.Context, svc *policy.Service, src SecretSource, principals []string, upstream *http.Client) (map[string]bool, error) {
	creds := []string{""}
	if svc.Entry().Auth != catalog.AuthNone {
		var err error
		if creds, err = closedCredentials(svc.Name, src, principals); err != nil {
			return nil, fmt.Errorf("closed repositories: %w", err)
		}
	}
	client := &http.Client{Timeout: 30 * time.Second}
	if upstream != nil {
		c := *upstream
		client = &c
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	closed := map[string]bool{}
	for _, secret := range creds {
		if err := closedList(ctx, client, svc, secret, closed); err != nil {
			return nil, err
		}
	}
	return closed, nil
}

// closedList reads every page of the list with one credential into closed.
func closedList(ctx context.Context, client *http.Client, svc *policy.Service, secret string, closed map[string]bool) error {
	for page := 1; page <= closedMaxPages; page++ {
		n, err := closedRequest(ctx, client, svc, secret, page, closed)
		if err != nil {
			return fmt.Errorf("closed repositories: page %d: %w", page, err)
		}
		if n == 0 {
			return nil
		}
	}
	return fmt.Errorf("closed repositories: more than %d pages", closedMaxPages)
}

// closedCredentials are the credentials the closed list is read with: the shared one when it is
// stored, otherwise every principal's own, by id. Every credential is read before the forge is asked.
func closedCredentials(service string, src SecretSource, principals []string) ([]string, error) {
	s, err := src(service, "")
	if err == nil {
		return []string{s}, nil
	}
	if !errors.Is(err, credential.ErrNoCredential) {
		return nil, fmt.Errorf("the shared credential for %s could not be read", service)
	}
	sorted := append([]string(nil), principals...)
	sort.Strings(sorted)
	var out []string
	for _, p := range sorted {
		s, err := src(service, p)
		switch {
		case err == nil:
			out = append(out, s)
		case errors.Is(err, credential.ErrNoCredential):
		default:
			return nil, fmt.Errorf("the credential of %s for %s could not be read", p, service)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no credential for %s, shared or any served agent's", service)
	}
	return out, nil
}

// closedRequest reads one page into closed and returns how many repositories it listed.
func closedRequest(ctx context.Context, client *http.Client, svc *policy.Service, secret string, page int, closed map[string]bool) (int, error) {
	entry := svc.Entry()
	q := url.Values{"q": {ClosedTopic}, "topic": {"true"}, "limit": {strconv.Itoa(closedPageLimit)}, "page": {strconv.Itoa(page)}}
	u := url.URL{Scheme: "https", Host: entry.Host, Path: strings.TrimRight(svc.APIPrefix(), "/") + "/repos/search", RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, errors.New("the request could not be built")
	}
	req.Header.Set("Accept", "application/json")
	if entry.Auth != catalog.AuthNone {
		req.Header.Set("Authorization", "Bearer "+Placeholder(svc.Name))
		if _, ok := credential.Inject(req, Placeholder(svc.Name), secret, entry.Placement, entry.Field); !ok {
			return 0, errors.New("the credential could not be placed")
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		// The URL carries no credential, but the transport's words are not repeated either.
		return 0, errors.New("the forge could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the forge answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, closedMaxBody+1))
	if err != nil || len(body) > closedMaxBody {
		return 0, errors.New("the answer was unreadable or too large")
	}
	var p closedPage
	if err := json.Unmarshal(body, &p); err != nil || p.Data == nil || (p.OK != nil && !*p.OK) {
		return 0, errors.New("the answer is not a repository search")
	}
	for _, repo := range *p.Data {
		for _, topic := range repo.Topics {
			if topic == ClosedTopic && strings.Count(repo.FullName, "/") == 1 {
				closed[strings.ToLower(repo.FullName)] = true
			}
		}
	}
	return len(*p.Data), nil
}

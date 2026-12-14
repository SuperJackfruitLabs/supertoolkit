package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
// lowercased owner/name. It asks the forge's topic search, every page, with the service's shared
// credential in the service's own scheme, through upstream (the broker's client, never the proxy
// path), refusing redirects and capping each body. A forge clamps the page size to its own
// maximum, so a short page is not the last: paging stops at an empty page, or once X-Total-Count
// says every repository has been read. Past closedMaxPages it is an error, never a partial list. The search also matches longer topics
// (agents-closed-later), so only a repository whose topics contain exactly agents-closed counts.
// Any failure is an error, which the access cache treats as every repository closed.
func ForgeClosedRepos(ctx context.Context, svc *policy.Service, src SecretSource, upstream *http.Client) (map[string]bool, error) {
	entry := svc.Entry()
	secret := ""
	if entry.Auth != catalog.AuthNone {
		s, err := src(svc.Name, "")
		if err != nil {
			return nil, fmt.Errorf("closed repositories: no credential for %s", svc.Name)
		}
		secret = s
	}
	client := &http.Client{Timeout: 30 * time.Second}
	if upstream != nil {
		c := *upstream
		client = &c
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	closed := map[string]bool{}
	seen := 0
	for page := 1; page <= closedMaxPages; page++ {
		n, total, err := closedRequest(ctx, client, svc, secret, page, closed)
		if err != nil {
			return nil, fmt.Errorf("closed repositories: page %d: %w", page, err)
		}
		seen += n
		if n == 0 || (total >= 0 && seen >= total) {
			return closed, nil
		}
	}
	return nil, fmt.Errorf("closed repositories: more than %d pages", closedMaxPages)
}

// closedRequest reads one page into closed and returns how many repositories it listed and the
// forge's X-Total-Count, -1 when absent or unreadable.
func closedRequest(ctx context.Context, client *http.Client, svc *policy.Service, secret string, page int, closed map[string]bool) (n, total int, err error) {
	entry := svc.Entry()
	q := url.Values{"q": {ClosedTopic}, "topic": {"true"}, "limit": {strconv.Itoa(closedPageLimit)}, "page": {strconv.Itoa(page)}}
	u := url.URL{Scheme: "https", Host: entry.Host, Path: strings.TrimRight(svc.APIPrefix(), "/") + "/repos/search", RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, -1, errors.New("the request could not be built")
	}
	req.Header.Set("Accept", "application/json")
	if entry.Auth != catalog.AuthNone {
		req.Header.Set("Authorization", "Bearer "+Placeholder(svc.Name))
		if _, ok := credential.Inject(req, Placeholder(svc.Name), secret, entry.Placement, entry.Field); !ok {
			return 0, -1, errors.New("the credential could not be placed")
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		// The URL carries no credential, but the transport's words are not repeated either.
		return 0, -1, errors.New("the forge could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, -1, fmt.Errorf("the forge answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, closedMaxBody+1))
	if err != nil || len(body) > closedMaxBody {
		return 0, -1, errors.New("the answer was unreadable or too large")
	}
	var p closedPage
	if err := json.Unmarshal(body, &p); err != nil || p.Data == nil || (p.OK != nil && !*p.OK) {
		return 0, -1, errors.New("the answer is not a repository search")
	}
	for _, repo := range *p.Data {
		for _, topic := range repo.Topics {
			if topic == ClosedTopic && strings.Count(repo.FullName, "/") == 1 {
				closed[strings.ToLower(repo.FullName)] = true
			}
		}
	}
	total = -1
	if v, cerr := strconv.Atoi(resp.Header.Get("X-Total-Count")); cerr == nil && v >= 0 {
		total = v
	}
	return len(*p.Data), total, nil
}

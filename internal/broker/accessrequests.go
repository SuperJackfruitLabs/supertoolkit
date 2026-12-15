package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/policy"
)

// RequestsHost is the host the broker answers itself, where an agent asks for access: it is in
// .invalid, so it never resolves and is never forwarded. The broker serves it only when the
// policy has an access: block; without one it is any other host outside policy.
const RequestsHost = "stk.invalid"

// KindAccessRequest is the Record kind of a call to RequestsHost.
const KindAccessRequest = "access-request"

// RuleAccessRequestsOff refuses an access request on a node whose access: block does not set
// `requests: true`.
const RuleAccessRequestsOff = "access:requests-off"

// HeaderAccessRequest rides on an access:no-grant refusal and names what to ask for:
// "system=<system>; resource=<owner/repo>; verb=<verb>".
const HeaderAccessRequest = "X-Stk-Access-Request"

const (
	requestsPath   = "/v1/access/requests"
	maxRequestBody = 64 << 10
	requestTimeout = 30 * time.Second
)

// AccessRequester forwards an agent's access request to accounts with the node's credential.
// *access.Live is the one implementation.
type AccessRequester interface {
	CreateRequest(ctx context.Context, principal string, body access.RequestBody) (access.Request, int, error)
	GetRequest(ctx context.Context, principal, id string) (access.Request, int, error)
	// ApplyApproval follows an approved request: it reloads the grants now unless they already
	// hold grantID, never more often than access.ApprovalFloor.
	ApplyApproval(principal, grantID string) bool
}

var _ AccessRequester = (*access.Live)(nil)

// isRequestsHost reports whether host names RequestsHost: in any case, with or without the
// trailing dot of a fully qualified name, so no spelling of it reaches the tunnel path.
func isRequestsHost(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), RequestsHost)
}

// askHeader is HeaderAccessRequest's value for a refused repository verb.
func askHeader(system, repo, verb string) string {
	return "system=" + system + "; resource=" + repo + "; verb=" + verb
}

// serveRequestsHost accepts a CONNECT to RequestsHost and answers its requests itself: nothing
// is dialled and the name is never resolved.
func (b *Broker) serveRequestsHost(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy requires a hijackable connection", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	b.serveTLS(client, RequestsHost, b.accessRequest)
}

// requestsRoute matches the two routes: POST requestsPath (create) and GET requestsPath/{acr_id}.
func requestsRoute(r *http.Request) (id string, ok bool) {
	if r.URL.RawPath != "" {
		return "", false
	}
	if r.URL.Path == requestsPath {
		return "", r.Method == http.MethodPost
	}
	id, found := strings.CutPrefix(r.URL.Path, requestsPath+"/")
	return id, found && r.Method == http.MethodGet && access.RequestID.MatchString(id)
}

// accessRequest answers one request to RequestsHost. The agent is named only by the placeholder
// of a governed service in its Authorization header, and must be configured on this node; the
// body's principal, if any, is replaced. Accounts' answer is passed back as it came.
func (b *Broker) accessRequest(w http.ResponseWriter, r *http.Request, proto string) {
	rec := Record{When: time.Now(), Host: RequestsHost, Method: r.Method, Path: r.URL.Path, Proto: proto, Kind: KindAccessRequest}
	id, ok := requestsRoute(r)
	if !ok {
		rec.Status = "404 not found"
		b.record(rec)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "supertoolkit: %s answers POST %s and GET %s/{acr_id} only. Nothing was sent.\n", RequestsHost, requestsPath, requestsPath)
		return
	}
	cfg := b.snap.Load().cfg
	if a := cfg.Access(); a == nil || !a.Requests {
		b.refuse(w, rec, RuleAccessRequestsOff, "this node's access block does not enable access requests (requests: true)")
		return
	}
	principal, d, ok := b.requestPrincipal(r, cfg)
	rec.Principal, rec.PolicyVersion = principal, d.PolicyVersion
	if !ok {
		b.refuse(w, rec, d.Rule, d.Reason)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	var answer access.Request
	var code int
	var err error
	if id == "" {
		var body access.RequestBody
		raw, rerr := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
		if rerr != nil || len(raw) > maxRequestBody || json.Unmarshal(raw, &body) != nil {
			rec.Status = "400 bad body"
			b.record(rec)
			http.Error(w, "supertoolkit: the body is not an access request (JSON, at most 64 KiB). Nothing was sent.", http.StatusBadRequest)
			return
		}
		answer, code, err = b.requests.CreateRequest(ctx, principal, body)
	} else {
		answer, code, err = b.requests.GetRequest(ctx, principal, id)
	}
	if err != nil {
		rec.Status = "502 accounts: " + err.Error()
		b.record(rec)
		http.Error(w, "supertoolkit: accounts gave no usable answer ("+err.Error()+")", http.StatusBadGateway)
		return
	}
	rec.RequestID, rec.Status = answer.ID, fmt.Sprintf("%d %s", code, outcome(answer))
	b.record(rec)
	if answer.Status == access.StatusApproved {
		grantID := ""
		if answer.Grant != nil {
			grantID = answer.Grant.ID
		}
		b.requests.ApplyApproval(principal, grantID)
	}
	// Accounts' own Content-Type, as it sent it; JSON when it named none.
	ct := answer.ContentType
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(code)
	_, _ = w.Write(answer.Raw)
}

// outcome is what the audit records of accounts' answer: the request's status or the error code.
func outcome(a access.Request) string {
	if a.Status != "" {
		return a.Status
	}
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(a.Raw, &e) == nil && e.Error != "" && len(e.Error) <= 64 {
		return e.Error
	}
	return "answered"
}

// requestPrincipal names the agent asking: the principal of a governed service's placeholder,
// configured on this node.
func (b *Broker) requestPrincipal(r *http.Request, cfg *policy.Config) (string, access.Decision, bool) {
	if b.access == nil || b.requests == nil {
		return "", access.Decision{Rule: RuleAccessNotConfigured, Reason: "this broker has no access grants to ask with"}, false
	}
	version := b.access.Identity("").PolicyVersion
	service, principal, ok := ParsePlaceholder(r.Header.Get("Authorization"))
	svc, found := cfg.Service(service)
	if !ok || principal == "" || !found || svc.System() == "" {
		return "", access.Decision{Rule: RuleAccessNoPrincipal, PolicyVersion: version,
			Reason: "the placeholder names no agent of a service governed by grants: send the one `stk run --principal` or `stk env --principal` gives"}, false
	}
	if !b.access.Known(principal) {
		return principal, access.Decision{Rule: RuleAccessUnknown, Reason: "the principal is not configured on this node", PolicyVersion: version}, false
	}
	return principal, access.Decision{Allow: true, PolicyVersion: version}, true
}

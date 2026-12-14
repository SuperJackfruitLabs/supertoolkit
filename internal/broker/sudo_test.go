package broker

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

// sendBody makes one request with a body and a content type, as the agent's placeholder.
func (r *accessRig) sendBody(t *testing.T, method, host, path, placeholder, contentType, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, "https://"+host+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+placeholder)
	req.Header.Set("Content-Type", contentType)
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func multipartBody(t *testing.T, field, value string) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("title", "x"); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField(field, value); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), buf.String()
}

// Forgejo and Gitea read a sudo form value (the query, or a form body) before the Sudo header,
// so a governed service refuses each of them, in any case, before any credential is read.
func TestGovernedRefusesSudoInTheQueryAndTheForm(t *testing.T) {
	const web = "/api/v1/repos/acme/web"
	for _, path := range []string{web + "?sudo=x", web + "?SUDO=x", web + "?a=1&Sudo=", web + "?sudo", web + "?a=1&a=2&sUdO=x&sudo=y", web + "?%73udo=x"} {
		t.Run("query "+path, func(t *testing.T) {
			r := newAccessRig(t, "maintain", true)
			st, body := r.send(t, "GET", "forge.example.test", path, PlaceholderFor("forge", prnOwn))
			r.refused(t, st, body, "access:sudo")
		})
	}
	issues := web + "/issues"
	ct, mp := multipartBody(t, "SUDO", "admin")
	oversize := "title=" + strings.Repeat("a", 70<<10)
	for name, c := range map[string]struct{ ct, body string }{
		"form":           {"application/x-www-form-urlencoded", "title=x&sudo=admin"},
		"form charset":   {"Application/X-WWW-Form-Urlencoded; charset=utf-8", "Sudo=admin&title=x"},
		"multipart":      {ct, mp},
		"oversize form":  {"application/x-www-form-urlencoded", oversize},
		"oversize multi": {"multipart/form-data; boundary=x", oversize},
	} {
		t.Run(name, func(t *testing.T) {
			r := newAccessRig(t, "maintain", true)
			st, body := r.sendBody(t, "POST", "forge.example.test", issues, PlaceholderFor("forge", prnOwn), c.ct, c.body)
			r.refused(t, st, body, "access:sudo")
		})
	}
}

func TestSudoCheckLeavesOtherRequestsAlone(t *testing.T) {
	// A governed request with another query, and a form body without sudo, still go out, the body
	// byte for byte.
	r := newAccessRig(t, "maintain", true)
	st, body := r.send(t, "GET", "forge.example.test", "/api/v1/repos/acme/web/issues?state=open&pseudo=1", PlaceholderFor("forge", prnOwn))
	if st != 200 {
		t.Fatalf("a governed request with a query = %d %q, want 200", st, body)
	}
	const form = "title=x&body=sudo%3Dnot-a-key"
	st, body = r.sendBody(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/issues", PlaceholderFor("forge", prnOwn),
		"application/x-www-form-urlencoded", form)
	if st != 200 {
		t.Fatalf("a governed form without sudo = %d %q, want 200", st, body)
	}
	// JSON is not a form: a "sudo" key in it is the forge's business, not a form value.
	st, body = r.sendBody(t, "POST", "forge.example.test", "/api/v1/repos/acme/web/issues", PlaceholderFor("forge", prnOwn),
		"application/json", `{"title":"x","sudo":"admin"}`)
	if st != 200 {
		t.Fatalf("a governed JSON body = %d %q, want 200", st, body)
	}
	hits := r.upstream()
	if len(hits) != 3 || hits[1].Body != form || hits[0].Query != "state=open&pseudo=1" {
		t.Fatalf("the forge saw %+v", hits)
	}

	// An ungoverned service is the operator's rules' business.
	p := newAccessRig(t, "maintain", true)
	st, body = p.send(t, "GET", "plain.example.test", "/api/v1/repos/acme/web?sudo=admin", Placeholder("plain"))
	if st != 200 {
		t.Fatalf("plain with ?sudo = %d %q, want 200", st, body)
	}
}

package broker

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/SuperJackfruitLabs/supertoolkit/internal/access"
	"github.com/SuperJackfruitLabs/supertoolkit/internal/rules"
)

const sudoKey = "sudo"

// accessSudo refuses a request to a governed service that asks the forge to act as another user.
// Forgejo and Gitea read a sudo form value first (the query string, or a form-encoded or
// multipart body) and fall back to the Sudo header, so all three are refused, the key in any
// case and with any value, empty included. The grants decide for the agent in the placeholder,
// and a credential that may act as anyone would carry the request out as someone else.
//
// A form body is read within rules.MaxBody and restored exactly, as the rules engine does; a form
// body too large to read, or one that cannot be parsed, is refused (fail closed). A JSON body
// is not a form value and is left alone.
func accessSudo(r *http.Request) (access.Decision, bool) {
	refuse := func(why string) (access.Decision, bool) {
		return access.Decision{Rule: RuleAccessSudo, Reason: why}, true
	}
	// Header names are canonicalised, so every spelling of Sudo lands on this key.
	if _, ok := r.Header["Sudo"]; ok {
		return refuse("a Sudo header asks the forge to act as another user, which no grant allows")
	}
	if formHasSudo(r.URL.RawQuery) {
		return refuse("a sudo query parameter asks the forge to act as another user, which no grant allows")
	}
	found, err := bodyHasSudo(r)
	switch {
	case err != nil:
		return refuse("a form body could not be checked for a sudo field: " + err.Error())
	case found:
		return refuse("a sudo form field asks the forge to act as another user, which no grant allows")
	}
	return access.Decision{}, false
}

// formHasSudo reports whether URL-encoded form data has a sudo key, in any case. It splits on
// both & and ; and unescapes each key, so no spelling a forge's parser might accept slips by.
func formHasSudo(raw string) bool {
	for _, pair := range strings.FieldsFunc(raw, func(c rune) bool { return c == '&' || c == ';' }) {
		key, _, _ := strings.Cut(pair, "=")
		if k, err := url.QueryUnescape(key); err == nil {
			key = k
		}
		if strings.EqualFold(strings.TrimSpace(key), sudoKey) {
			return true
		}
	}
	return false
}

// bodyHasSudo reads a form-encoded or multipart body, restores it byte for byte, and reports
// whether it carries a sudo field. Any other body is not read.
func bodyHasSudo(r *http.Request) (bool, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return false, nil
	}
	ct := r.Header.Get("Content-Type")
	media, params, err := mime.ParseMediaType(ct)
	if err != nil {
		if strings.Contains(strings.ToLower(ct), "form") {
			return false, errors.New("its content type does not parse")
		}
		return false, nil
	}
	if media != "application/x-www-form-urlencoded" && media != "multipart/form-data" {
		return false, nil
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, rules.MaxBody+1))
	// Restore the body exactly: the bytes read, then the rest unread.
	r.Body = readCloser{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
	if err != nil {
		return false, errors.New("it could not be read")
	}
	if len(buf) > rules.MaxBody {
		return false, errors.New("it is larger than the broker inspects")
	}
	if media == "application/x-www-form-urlencoded" {
		return formHasSudo(string(buf)), nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return false, errors.New("its multipart boundary is missing")
	}
	mr := multipart.NewReader(bytes.NewReader(buf), boundary)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, errors.New("its multipart parts do not parse")
		}
		if strings.EqualFold(part.FormName(), sudoKey) {
			return true, nil
		}
	}
}

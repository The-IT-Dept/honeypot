package accounts

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is as much of Google's cloud as the key of the service account opens, which is little: a token, and no
// project that it may do anything in.

// googleToken is what the key is exchanged for.
func googleToken(m *identity.Machine) string {
	return "ya29.c." + world.Token(m.Seed, "web/gcp", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 180)
}

// GoogleAssertion reports whether a request for a token is from the service account whose key lies about.
func GoogleAssertion(m *identity.Machine, body []byte) bool {
	form, err := url.ParseQuery(string(body[:min(len(body), 64<<10)]))
	if err != nil {
		return false
	}
	p := strings.Split(form.Get("assertion"), ".")
	if len(p) != 3 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	mail, _ := world.GoogleAccount(m)
	return err == nil && parse(b)["iss"] == mail
}

func (v *Visitor) google(host string, q *http.Request, _ []byte) Answer {
	mail, project := world.GoogleAccount(v.M)
	say := func(code int, x O) Answer {
		return Answer{Code: code, Head: []string{v.date(), "Content-Type: application/json; charset=UTF-8", "Vary: Origin", "Server: ESF", "X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN"}, Body: []byte(prettyFormat.JSON(plain(x, nil)) + "\n")}
	}
	if host == "oauth2.googleapis.com" && q.URL.Path == "/token" {
		v.call("google", "token", mail, Bait, "ok")
		return say(200, O{"access_token", googleToken(v.M), "expires_in", 3599, "token_type", "Bearer"})
	}
	if host == "oauth2.googleapis.com" || host == "www.googleapis.com" && strings.Contains(q.URL.Path, "tokeninfo") {
		v.call("google", "tokeninfo", mail, Bait, "ok")
		return say(200, O{"azp", "1" + v.M.Seed.Digits("web/gcp/client", 20), "aud", "1" + v.M.Seed.Digits("web/gcp/client", 20), "scope", "https://www.googleapis.com/auth/cloud-platform", "exp", itoa(v.Now.Add(time.Hour).Unix()), "expires_in", "3540", "email", mail, "email_verified", "true", "access_type", "online"})
	}
	v.call("google", q.Method+" "+host+q.URL.Path, mail, Bait, "PERMISSION_DENIED")
	what, on := "resourcemanager.projects.get", "projects/"+project
	switch strings.SplitN(host, ".", 2)[0] {
	case "storage":
		s := mail + " does not have storage.buckets.list access to the Google Cloud project. Permission 'storage.buckets.list' denied on resource (or it may not exist)."
		return say(403, O{"error", O{"code", 403, "message", s, "errors", A{O{"message", s, "domain", "global", "reason", "forbidden"}}}})
	case "compute":
		what = "compute.instances.list"
	case "iam":
		what = "iam.serviceAccounts.list"
	}
	return say(403, O{"error", O{"code", 403, "message", "Permission '" + what + "' denied on resource '//cloudresourcemanager.googleapis.com/" + on + "' (or it may not exist).", "status", "PERMISSION_DENIED"}})
}

var prettyFormat = web.Format{Comma: ",", Colon: ": ", Indent: "  "}

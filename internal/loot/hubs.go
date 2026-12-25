package loot

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// hub is a service that most come to for what it has for everybody, and some to try a key.
type hub struct {
	says place
	asks func(path string, head http.Header) bool // it is about a key
}

// shows is a request with a key.
func shows(_ string, head http.Header) bool {
	return head.Get("Authorization") != "" || head.Get("Private-Token") != "" || head.Get("Job-Token") != ""
}

// hubOf is the one at a host.
func hubOf(host string) *hub {
	if h := hubs[host]; h != nil {
		return h
	}
	if amazon.MatchString(host) {
		return cloud
	}
	return nil
}

var (
	amazon = regexp.MustCompile(`^(?:email|sts|iam|sns|ec2)(?:\.[a-z0-9-]+)?\.amazonaws\.com$`)
	keyID  = regexp.MustCompile(`Credential=([A-Za-z0-9]{1,128})/`)
	// cloud is Amazon, where a request without a key gets its own refusal from there.
	cloud = &hub{asks: func(_ string, head http.Header) bool { return strings.HasPrefix(head.Get("Authorization"), "AWS4-") }, says: func(v *Visit, r *req) (Answer, bool) {
		id := ""
		if m := keyID.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
			id = m[1]
		}
		service, _, _ := strings.Cut(r.host, ".")
		v.Tried("aws", service+":"+cmpOr(short(r.get("Action")), r.Method+" "+r.URL.Path), id, "InvalidClientTokenId")
		id = v.uuid("aws")
		if strings.HasPrefix(r.URL.Path, "/v2/") {
			return v.json(web.Compact, 403, O{"message", "The security token included in the request is invalid."}, "x-amzn-ErrorType: UnrecognizedClientException", "x-amzn-RequestId: "+id), true
		}
		return Answer{Code: 403, Head: []string{"x-amzn-RequestId: " + id, "Content-Type: text/xml", v.date()}, Body: []byte("<ErrorResponse xmlns=\"http://ses.amazonaws.com/doc/2010-12-01/\">\n  <Error>\n    <Type>Sender</Type>\n    <Code>InvalidClientTokenId</Code>\n    <Message>The security token included in the request is invalid.</Message>\n  </Error>\n  <RequestId>" + id + "</RequestId>\n</ErrorResponse>\n")}, true
	}}
)

// hubs are those services, with what they say to a key that they do not know. Ours are answered before.
var hubs = map[string]*hub{
	"api.github.com": {asks: shows, says: func(v *Visit, r *req) (Answer, bool) {
		v.Tried("github", r.Method+" "+r.URL.Path, r.key(), "Bad credentials")
		return v.json(web.Format{Comma: ",", Colon: ": ", Indent: "  "}, 401, O{"message", "Bad credentials", "documentation_url", "https://docs.github.com/rest", "status", "401"}, "Server: github.com", "X-GitHub-Media-Type: github.v3; format=json", "x-ratelimit-limit: 60", "x-ratelimit-remaining: 57", "x-ratelimit-resource: core", "X-GitHub-Request-Id: "+strings.ToUpper(v.hex("github", 4)+":"+v.hex("github/2", 6)+":"+v.hex("github/3", 7)+":"+v.hex("github/4", 7)+":"+v.hex("github/5", 8))), true
	}},
	"gitlab.com": {asks: func(path string, head http.Header) bool {
		return strings.HasPrefix(path, "/api/v4/") && (shows(path, head) || path == "/api/v4/user")
	}, says: func(v *Visit, r *req) (Answer, bool) {
		if k := r.key("Private-Token", "Job-Token"); k != "" {
			v.Tried("gitlab", r.Method+" "+r.URL.Path, k, "401 Unauthorized")
		}
		return v.json(web.Compact, 401, O{"message", "401 Unauthorized"}, "Server: cloudflare", "x-request-id: "+v.hex("gitlab", 32)), true
	}},
	"registry.npmjs.org": {asks: func(path string, head http.Header) bool {
		return shows(path, head) || path == "/-/whoami" || strings.HasPrefix(path, "/-/npm/v1/")
	}, says: func(v *Visit, r *req) (Answer, bool) {
		if k := r.key(); k != "" {
			v.Tried("npm", r.Method+" "+r.URL.Path, k, "401 Unauthorized")
		}
		return v.json(web.Compact, 401, O{}, "Server: cloudflare", "www-authenticate: Bearer, Basic", "npm-notice: ERROR: you must be logged in"), true
	}},
	"hub.docker.com": {asks: func(path string, head http.Header) bool {
		return shows(path, head) || strings.HasPrefix(path, "/v2/users/login") || strings.HasPrefix(path, "/v2/auth/")
	}, says: func(v *Visit, r *req) (Answer, bool) {
		k := cmpOr(r.get("password"), r.get("secret"), r.key())
		if k == "" {
			return v.json(web.Compact, 400, O{"username", A{"This field is required."}, "password", A{"This field is required."}}, "Server: cloudflare"), true
		}
		v.Asked("docker hub", "login as "+short(cmpOr(r.get("username"), r.get("identifier"), "nobody")), k, 0, "Incorrect authentication credentials")
		return v.json(web.Compact, 401, O{"detail", "Incorrect authentication credentials"}, "Server: cloudflare", "x-trace-id: "+v.hex("docker", 32)), true
	}},
}

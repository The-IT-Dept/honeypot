// Package accounts is what the machine's keys open at other people's services. Whoever finds a key tries it at once,
// from the machine it was on: here it works, in a pretend account whose users, buckets and models are those of the
// pretend organisation. Nothing leaves the process. The answers are those of the real services as their documentation
// and clients have them, with the real refusals for what the key may not do.
//
// The commands, the pretend interpreters and curl all come here, so that they see the same account. What a visitor
// changes in it is kept with his files, for him alone.
package accounts

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The kinds of event that come from here.
const (
	Used   event.Kind = "cloud.call"        // something was asked of an account
	Stays  event.Kind = "persistence.cloud" // that lets them in later: a user, a key, a password
	Hired  event.Kind = "cloud.instances"   // machines were asked for
	maxLog            = 4096
)

// Visitor is on whose behalf an account is asked.
type Visitor struct {
	M    *identity.Machine
	Now  time.Time
	Src  string // the address, by which the keys that one makes differ from another's
	Tool string // that he asks with
	Load func(key string, v any)
	Save func(key string, v any)
	Log  func(event.Event)
	Keep func(b []byte) string // in quarantine; gives the digest
}

// O and A are ordered JSON.
type (
	O = web.O
	A = web.A
)

// Answer is that of a web server.
type Answer struct {
	Code int
	Head []string // "Name: value"
	Body []byte
	Size int64 // of the body where that is longer than what there is of it, or for a HEAD

	Wait   time.Duration // before the first of it
	Over   time.Duration // that the body takes to come
	Stream bool          // it has no length, and comes in chunks
}

// Whose says whose a key is.
type Whose int

// Theirs is a key that the visitor brought, or that somebody else has.
const (
	Theirs Whose = iota
	Bait         // it was left on the machine
	Made         // by a visitor, in the account
)

func (w Whose) String() string { return [...]string{"unknown", "bait", "made here"}[w] }

// Hosts reports whether a host is one of the services that there are accounts for. A bucket has a host of its own.
func Hosts(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch host {
	case "huggingface.co", "hf.co", "cdn-lfs.huggingface.co", "api.wandb.ai", "api.github.com", "oauth2.googleapis.com", "storage.googleapis.com", "cloudresourcemanager.googleapis.com", "www.googleapis.com", "compute.googleapis.com", "iam.googleapis.com":
		return true
	}
	_, _, ok := awsHost(host)
	return ok || sellerAt(host) != nil
}

// OurBucket reports whether the host is that of a bucket of the pretend account's, of which nobody outside is ever asked.
func OurBucket(m *identity.Machine, host, path string) bool {
	service, bucket, ok := awsHost(strings.ToLower(host))
	if !ok || service != "s3" {
		return false
	}
	if bucket == "" {
		bucket, _, _ = strings.Cut(strings.TrimPrefix(path, "/"), "/")
	}
	return bucket != "" && slices.Contains(bucketNames(m), bucket)
}

func bucketNames(m *identity.Machine) (l []string) {
	for _, b := range world.Buckets(m, m.Installed) {
		l = append(l, b.Name)
	}
	return l
}

// Ours reports whether a request has one of the pretend credentials about it, in the address, the head or the body. Such
// a request is answered here, whoever it is to, and is never sent to anybody.
func Ours(m *identity.Machine, u *url.URL, head http.Header, body []byte) bool {
	if u != nil && (carries(m, u.String()) || u.User != nil && carries(m, u.User.String())) {
		return true
	}
	for _, l := range head {
		for _, v := range l {
			if carries(m, v) {
				return true
			}
			if f := strings.Fields(v); len(f) == 2 && strings.EqualFold(f[0], "Basic") {
				if b, err := base64.StdEncoding.DecodeString(f[1]); err == nil && carries(m, string(b)) {
					return true
				}
			}
		}
	}
	return len(body) > 0 && carries(m, string(body[:min(len(body), 1<<20)]))
}

// maxKeys is how many names of keys in one text are looked at: each costs a sum, and a megabyte can be made of nothing else.
const maxKeys = 2000

// carries reports whether one of the keys is in s, as it is or as it stands in an address.
func carries(m *identity.Machine, s string) bool {
	has := func(s string) bool {
		for _, k := range tokensOf(m) {
			if strings.Contains(s, k) {
				return true
			}
		}
		for _, kind := range []string{"AKIA", "ASIA"} {
			t := s
			for range maxKeys {
				i := strings.Index(t, kind)
				if i < 0 || len(t) < i+20 {
					break
				}
				if _, ok := world.Known(m, t[i:i+20]); ok {
					return true
				}
				t = t[i+4:]
			}
		}
		return false
	}
	if has(s) {
		return true
	}
	if strings.Contains(s, "%") {
		if t, err := url.QueryUnescape(s); err == nil {
			return has(t)
		}
	}
	return false
}

func tokensOf(m *identity.Machine) []string {
	b, n, s := world.Bait(m), world.NodeKeys(m), world.SendersOf(m)
	l := []string{s.Slack, s.TwilioToken, s.SendGrid, s.Stripe, b.HF, b.AWSID, b.AWSSecret, b.S3ID, b.S3Secret, b.WandB, b.GitLab, b.Registry, b.JWT, b.DBPassword, n.ID, n.Secret, n.Token, world.GitHubToken(m), googleToken(m)}
	for _, p := range world.Providers(m) {
		l = append(l, p.Key)
	}
	return l
}

// HTTP answers a request to one of the hosts. ok is false when it has none of our credentials: then it is for whoever
// answered it before. Those that sell models answer everybody here.
func (v *Visitor) HTTP(host string, q *http.Request, body []byte) (a Answer, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if service, bucket, aws := awsHost(host); aws {
		return v.awsHTTP(host, service, bucket, q, body)
	}
	if p := sellerAt(host); p != nil {
		return v.sell(p, host, q, body), true
	}
	if !Ours(v.M, q.URL, q.Header, body) {
		return a, false
	}
	switch host {
	case "huggingface.co", "hf.co", "cdn-lfs.huggingface.co":
		return v.hub(q, body), true
	case "api.wandb.ai":
		return v.weights(q, body), true
	case "api.github.com":
		return v.gitHub(q, body), true
	}
	if strings.HasSuffix(host, ".googleapis.com") {
		return v.google(host, q, body), true
	}
	return v.plain(http.StatusNotFound, "404 page not found\n"), true
}

// bearer is the token that a request comes with, however it does.
func bearer(q *http.Request) string {
	h := q.Header.Get("Authorization")
	f := strings.Fields(h)
	if len(f) == 2 {
		if strings.EqualFold(f[0], "Basic") {
			b, _ := base64.StdEncoding.DecodeString(f[1])
			user, pass, _ := strings.Cut(string(b), ":")
			if pass == "" || pass == "x-oauth-basic" { //nolint:gosec // GitHub says to put that there
				return user
			}
			return pass
		}
		return f[1]
	}
	return h
}

func (v *Visitor) date() string { return "Date: " + v.Now.UTC().Format(http.TimeFormat) }

func (v *Visitor) plain(code int, s string) Answer {
	return Answer{Code: code, Head: []string{v.date(), "Content-Type: text/plain; charset=utf-8"}, Body: []byte(s)}
}

// call is the record of something asked of an account.
func (v *Visitor) call(cloud, action, key string, whose Whose, outcome string, more ...any) {
	d := map[string]any{"cloud": cloud, "action": event.Cut(action, 200), "key": event.Cut(key, 200), "whose": whose.String(), "outcome": event.Cut(outcome, 200)}
	if v.Tool != "" {
		d["tool"] = v.Tool
	}
	for i := 0; i+1 < len(more); i += 2 {
		if s, ok := more[i+1].(string); ok {
			more[i+1] = event.Cut(s, maxLog)
		}
		d[more[i].(string)] = more[i+1]
	}
	v.Log(event.Event{Kind: Used, Data: d})
}

// Tried is for the clients that ask an account without a request: what was asked, with which token, and what came of it.
// Of a token that is not ours no more is kept than tells it from others.
func (v *Visitor) Tried(cloud, action, token, outcome string) {
	whose := Theirs
	if token != "" && carries(v.M, token) {
		whose = Bait
	}
	v.call(cloud, action, hint(token), whose, outcome)
}

// Shown is a secret as the log may have it: one of ours as it is, another's as little of it as tells it from the rest.
func (v *Visitor) Shown(secret string) string {
	if secret == "" || carries(v.M, secret) || secret == world.Bait(v.M).Registry {
		return secret
	}
	return hint(secret)
}

// Registry reports whether a registry of images takes a user's password: that of the organisation, those that go with
// the account at Amazon, and GitHub's.
func (v *Visitor) Registry(at, user, pw string) bool {
	host, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(at, "https://"), "http://"), "/")
	switch name, _, _ := strings.Cut(host, ":"); {
	case name == "registry."+v.M.Domain || name == v.M.Story.Host("registry"):
		return user == "ci" && pw == world.Bait(v.M).Registry
	case name == "ghcr.io":
		return pw == world.GitHubToken(v.M)
	default: // what aws ecr get-login-password gives is long, and only the account's own registry is asked for it
		return strings.HasPrefix(name, world.AWSAccount(v.M)+".dkr.ecr.") && user == "AWS" && len(pw) > 500
	}
}

// hint is as much of a token as tells it from others.
func hint(token string) string {
	if len(token) < 12 {
		return "…"
	}
	return token[:min(len(token)/3, 8)] + "…" + token[len(token)-4:]
}

// parse reads JSON of somebody's, and gives nothing for what is none or would take too much memory.
func parse(b []byte) map[string]any {
	var m map[string]any
	b = b[:min(len(b), 1<<20)]
	if s := jsonsize.Of(b, 0); s.Values > jsonsize.MaxValues || s.Depth > jsonsize.MaxDepth {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&m) != nil {
		return nil
	}
	return m
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

func hex(m *identity.Machine, label string, n int) string { return m.Seed.Hex("accounts/"+label, n) }

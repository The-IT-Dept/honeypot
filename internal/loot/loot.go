// Package loot is where thieves send what they find: bots and webhooks of chats, paste sites, hosts that note whatever
// asks them, mail. Nothing goes there. The places answer in this process, as the real ones answer a success, since a
// script that waits for one of them in vain does nothing more; and the log has where it was to go, whose it is, and which
// of our bait was in it. The services at which found keys are tried are here too, with their real refusals, and a small
// account for each key that lies about on the machine.
//
// The answers are those of the services' documentation and of the services themselves, asked without a key in December
// 2026. What a visitor leaves at a paste site is kept with his files, so that he can read it back.
package loot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// O and A are ordered JSON, and Answer is what a web server says.
type (
	O      = web.O
	A      = web.A
	Answer = accounts.Answer
)

// Visit is one request, or one connection, of a visitor.
type Visit struct {
	*accounts.Visitor
	Sleep func(ctx context.Context, d time.Duration) bool
	IP    string // of the machine, as the world sees it
	Size  int64  // of the body, of which there may be more than is held
}

// maxText is how much of a message the log has. The whole is in quarantine.
const maxText = 2 << 10

// drop is what is known of a thing that was sent.
type drop struct {
	service string // "telegram"
	place   string // by which its owner is known again: "telegram bot 123456789"
	to      string // whose it is, without what is secret: "bot 123456789"
	at      string // the place there: a chat, a channel
	account string // of the one who sends, where he logs in
	raw     []byte // the thing itself, where text is what is worth reading of it
	secret  string // that lets one in there
	how     string // what was asked of it
	text    string
	files   []part
	outcome string
}

// sent records d. What it was is kept as a sample is: the file, or the message where there is none.
func (v *Visit) sent(host, raw string, d drop) {
	data := map[string]any{"service": d.service, "to": event.Cut(d.to, 300), "outcome": event.Cut(cmpOr(d.outcome, "it only seemed to go"), 200)}
	for k, s := range map[string]string{"place": d.place, "chat": d.at, "how": d.how, "account": d.account} {
		if s != "" {
			data[k] = event.Cut(s, 300)
		}
	}
	if v.Tool != "" {
		data["tool"] = v.Tool
	}
	if d.secret != "" { // somebody else's: enough to tell it from others, and to know it again
		if data["key"] = v.Shown(d.secret); len(d.secret) >= 24 { // a short one, such as an app's password for a mailbox, could be guessed from what is shown and its sum
			sum := sha256.Sum256([]byte(d.secret))
			data["key_sha256"] = hex.EncodeToString(sum[:8])
		}
	}
	e := event.Event{Kind: event.LootSent, Host: host, URL: Masked(raw)}
	if d.secret != "" {
		e.URL = strings.ReplaceAll(e.URL, d.secret, accounts.Hint(d.secret))
	}
	held := d.raw
	if held == nil {
		held = []byte(d.text)
	}
	var names []string
	var all [][]byte
	for _, f := range d.files {
		if len(names) < 16 {
			names = append(names, event.Cut(f.file, 200))
		}
		e.Size += int64(len(f.data))
		all = append(all, f.data)
	}
	if len(d.files) > 0 {
		held, e.File, data["files"] = d.files[0].data, names[0], names
	} else {
		e.Size = int64(len(held))
	}
	if n := v.Size - e.Size; v.Size > maxHeld && n > 0 {
		e.Size = v.Size
	}
	if d.text != "" {
		s := event.Cut(d.text, maxText)
		if strings.Contains(s, "\uFFFD") {
			s = event.Cut(event.Printable([]byte(d.text[:min(len(d.text), maxText)])), maxText)
		}
		data["text"] = s
	}
	all = append([][]byte{[]byte(raw + " " + d.secret), d.raw, []byte(d.text)}, all...)
	if baits := Baits(v.M, all...); len(baits) > 0 {
		data["baits"] = baits
	}
	if v.Keep != nil && len(held) > 0 {
		e.SHA256 = v.Keep(held)
	}
	e.Data = data
	v.Log(e)
}

// called records a visit that brings nothing: all that it says to whoever has the place is that somebody came.
func (v *Visit) called(host, raw string, d drop) {
	data := map[string]any{"service": d.service, "to": event.Cut(d.to, 300), "how": d.how, "outcome": event.Cut(cmpOr(d.outcome, "it only seemed to arrive"), 200)}
	for k, s := range map[string]string{"place": d.place, "text": d.text, "tool": v.Tool} {
		if s != "" {
			data[k] = event.Cut(s, 300)
		}
	}
	v.Log(event.Event{Kind: event.CheckIn, Host: host, URL: Masked(raw), Data: data})
}

// either is sent for a request to a place whose owner sees it that carries something, and called for one that does not.
func (v *Visit) either(r *req, d drop) {
	said := ""
	if len(r.body) == 0 {
		if said = Carried(v.M, r.link(), r.Header); said == "" && !longPiece.MatchString(d.text) {
			v.called(r.host, r.address(), d)
			return
		}
	}
	d.text = cmpOr(d.text, said)
	v.sent(r.host, r.address(), d)
}

// longPiece is something that only a program would write.
var longPiece = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40}`)

// Got records a request without a body to a server that is no one's here, if it carries something in its address or its
// head. What its name says was in the question for the name. A visit to a host whose owner only wants to know that somebody
// asks is word to him, and any other request is a download, which has a record of its own. visited is false when it did not
// get as far as that.
func (v *Visit) Got(q *http.Request, visited bool, outcome string) {
	host, u := strings.ToLower(q.URL.Hostname()), *q.URL
	u.Host = "localhost"
	d := drop{service: "server", to: host, how: q.Method, text: Carried(v.M, &u, q.Header), outcome: outcome}
	switch {
	case d.text != "":
		v.sent(host, q.URL.String(), d)
	case visited && Watched(host):
		d.service, d.place = "listener", "listener "+host
		if !under(host, private) { // everybody goes there, and it is the path that is somebody's
			d.place += event.Cut(q.URL.Path, 100)
		}
		v.called(host, q.URL.String(), d)
	}
}

// maxHeld is from what size on a body may be longer than what is held of it.
const maxHeld = 1 << 20

// place answers the requests to a host. ok is false where it has nothing to say to this one.
type place func(v *Visit, r *req) (a Answer, ok bool)

// Takes reports whether a request is answered here and is never fetched, whatever the honeypot may fetch: a request to
// a bot is a message, and one to a host that notes who asks tells its owner about us. From a paste site and through a
// tunnel come programs, so those are asked for what they have.
func Takes(host, method, path string, head http.Header) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h := hubOf(host); h != nil {
		return h.asks(path, head)
	}
	p, fetched := find(host)
	if p == nil {
		return false
	}
	return !fetched || method != http.MethodGet && method != http.MethodHead
}

// most is what those take that say at once, before anything was sent, that it is too much.
var most = map[string]int64{"api.telegram.org": 50 << 20, "discord.com": 10 << 20, "discordapp.com": 10 << 20, "canary.discord.com": 10 << 20, "ptb.discord.com": 10 << 20}

// TooBig reports whether a host refuses a request by the size that it is said to have.
func TooBig(host string, size int64) bool {
	n := most[strings.ToLower(strings.TrimSuffix(host, "."))]
	return n > 0 && size > n+64<<10 // the form round the file
}

// Known reports whether a host is one of those here.
func Known(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p, _ := find(host)
	return p != nil || hubOf(host) != nil
}

// find is what answers for a host, and whether a page of it may be fetched.
func find(host string) (p place, fetched bool) {
	if p := places[host]; p != nil {
		return p, slices.Contains(shelves, host)
	}
	for i := 0; ; {
		j := strings.IndexByte(host[i:], '.')
		if j < 0 {
			return nil, false
		}
		i += j + 1
		if p := places["*."+host[i:]]; p != nil {
			return p, slices.Contains(shelves, "*."+host[i:])
		}
	}
}

// places are the hosts, "*." standing for whatever comes before the rest.
var places map[string]place

func init() {
	places = map[string]place{
		"api.telegram.org": telegram,
		"discord.com":      discord, "discordapp.com": discord, "canary.discord.com": discord, "ptb.discord.com": discord,
		"hooks.slack.com": slackHook, "slack.com": slack, "www.slack.com": slack,
		"webhook.site": webhookSite, "*.webhook.site": webhookSite,
		"ntfy.sh": ntfy, "gsocket.io": tunnel, "localhost.run": tunnel, "localtonet.com": tunnel,
	}
	for _, h := range strings.Fields("oast.pro oast.live oast.site oast.online oast.fun oast.me oastify.com burpcollaborator.net dnslog.cn requestrepo.com ceye.io") {
		places[h], places["*."+h] = listener, listener
	}
	for _, h := range strings.Fields("*.m.pipedream.net *.free.beeceptor.com") {
		places[h] = listener
	}
	for _, h := range strings.Fields("*.ngrok-free.app *.ngrok-free.dev *.ngrok.app *.ngrok.io *.tcp.ngrok.io *.trycloudflare.com *.loca.lt *.serveo.net *.lhr.life *.localtonet.com") {
		places[h] = tunnel
	}
	for h, p := range pastes {
		places[h] = p
	}
	for h, p := range checkers {
		places[h] = p
	}
	for h := range places {
		if _, ok := pastes[h]; ok || strings.HasPrefix(h, "*.") && h != "*.webhook.site" && !slices.Contains(noted, h) || slices.Contains([]string{"gsocket.io", "localhost.run", "localtonet.com"}, h) {
			shelves = append(shelves, h)
		}
	}
	for _, h := range strings.Fields("*.myshopify.com *.api.mailchimp.com") {
		shelves = slices.DeleteFunc(shelves, func(x string) bool { return x == h })
	}
}

// noted are the hosts under which everybody has one of his own that notes who asks.
var noted = strings.Fields("*.oast.pro *.oast.live *.oast.site *.oast.online *.oast.fun *.oast.me *.oastify.com *.burpcollaborator.net *.dnslog.cn *.requestrepo.com *.ceye.io *.m.pipedream.net *.free.beeceptor.com")

// shelves are the hosts that others may have left something at, which a visitor comes to fetch.
var shelves []string

// HTTP answers a request to one of the hosts. ok is false when it is for whoever answered it before.
func (v *Visit) HTTP(ctx context.Context, host string, secure bool, q *http.Request, body []byte) (a Answer, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p, _ := find(host)
	if h := hubOf(host); h != nil && h.asks(q.URL.Path, q.Header) {
		p = h.says
	}
	if p == nil {
		return a, false
	}
	v.Size = max(v.Size, int64(len(body)))
	return p(v, &req{Request: q, ctx: ctx, host: host, secure: secure, body: body})
}

// Bare is what a server of the visitor's own says to something that is sent to it, of which nobody knows more than that it
// is there: that it was taken.
func (v *Visit) Bare(host, raw string, q *http.Request, body []byte) Answer {
	r := &req{Request: q, host: host, body: body}
	d := drop{service: "server", to: host, how: q.Method}
	r.brought(&d)
	v.sent(host, raw, d)
	return v.taken()
}

// taken is the answer of a server that has nothing to say to what it gets.
func (v *Visit) taken() Answer {
	return Answer{Code: http.StatusOK, Head: []string{v.date(), "Content-Type: text/html; charset=UTF-8"}}
}

// Lost records what was to go to a server that nobody can answer for.
func (v *Visit) Lost(host, raw string, q *http.Request, body []byte, outcome string) {
	r := &req{Request: q, host: host, body: body}
	d := drop{service: "server", to: host, how: q.Method, outcome: outcome}
	r.brought(&d)
	v.sent(host, raw, d)
}

// Kept records files that a command had ready for a host that nobody reached. how is the command's name.
func (v *Visit) Kept(host, how string, names []string, data [][]byte) {
	d := drop{service: "server", to: host, how: how, outcome: "nobody answered"}
	for i, n := range names {
		d.files = append(d.files, part{file: n, data: data[i]})
	}
	v.sent(host, "", d)
}

// secrets are what an address may have in it that lets one in at a bot or a webhook.
var secrets = regexp.MustCompile(`(/bot[0-9]{5,16}(?::|%3[Aa]))([A-Za-z0-9_-]{20,})|(/webhooks/[0-9]{15,22}/)([A-Za-z0-9_-]{30,})|(hooks\.slack\.com/(?:services|workflows|triggers)/[A-Z0-9]+/[A-Z0-9]+/)([A-Za-z0-9/]{12,})`)

// Masked is an address as the log may have it.
func Masked(raw string) string {
	return secrets.ReplaceAllStringFunc(raw, func(s string) string {
		m := secrets.FindStringSubmatch(s)
		for i := 1; i < len(m); i += 2 {
			if m[i] != "" {
				return m[i] + accounts.Hint(m[i+1])
			}
		}
		return s
	})
}

func (v *Visit) date() string { return "Date: " + v.Now.UTC().Format(http.TimeFormat) }

// json is an answer in JSON, as f writes it.
func (v *Visit) json(f web.Format, code int, o any, head ...string) Answer {
	return Answer{Code: code, Head: append([]string{v.date(), "Content-Type: application/json"}, head...), Body: []byte(f.JSON(o))}
}

func (v *Visit) text(code int, s string, head ...string) Answer {
	return Answer{Code: code, Head: append([]string{v.date(), "Content-Type: text/plain; charset=utf-8"}, head...), Body: []byte(s)}
}

func (v *Visit) html(code int, s string, head ...string) Answer {
	return Answer{Code: code, Head: append([]string{v.date(), "Content-Type: text/html; charset=utf-8"}, head...), Body: []byte(s)}
}

// secureOnly sends somebody who came without TLS to where he gets it.
func (v *Visit) secureOnly(r *req, server string) (Answer, bool) {
	if r.secure {
		return Answer{}, false
	}
	return Answer{Code: http.StatusMovedPermanently, Head: []string{"Server: " + server, v.date(), "Content-Type: text/html", "Connection: keep-alive", "Location: https://" + r.host + r.URL.RequestURI()},
		Body: []byte("<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>" + server + "</center>\r\n</body>\r\n</html>\r\n")}, true
}

// id is a name for something that this visitor makes: it differs from another's, and from the one he made before.
func (v *Visit) id(what string, n int) string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	r := v.M.Seed.Rand("loot/" + what + "/" + v.Src + fmt.Sprint(v.Now.UnixNano()))
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[r.IntN(len(letters))]
	}
	return string(b)
}

func (v *Visit) hex(what string, n int) string {
	return v.M.Seed.Hex("loot/"+what+"/"+v.Src+fmt.Sprint(v.Now.UnixNano()), n)
}

func (v *Visit) uuid(what string) string {
	return v.M.Seed.UUID("loot/" + what + "/" + v.Src + fmt.Sprint(v.Now.UnixNano()))
}

// next counts what a visitor sends to one place.
func (v *Visit) next(what string) int64 {
	var n map[string]int64
	v.Load("loot/count", &n)
	if n == nil || len(n) > 200 {
		n = map[string]int64{}
	}
	n[what]++
	v.Save("loot/count", n)
	return n[what]
}

func cmpOr(l ...string) string {
	for _, s := range l {
		if s != "" {
			return s
		}
	}
	return ""
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

// link is where a request went.
func (r *req) link() *url.URL {
	return &url.URL{Scheme: pick(r.secure, "https", "http"), Host: r.host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
}

// address is the text of that.
func (r *req) address() string { return event.Cut(r.link().String(), 4096) }

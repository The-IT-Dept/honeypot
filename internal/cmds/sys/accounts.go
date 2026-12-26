package sys

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// This file is where the programs here meet internal/accounts: what the keys that lie about the machine open at other
// people's services. A request with one of them is answered in this process, whoever sends it, and nothing of it leaves.

// maxSent is how much of a request to such a service is looked at. An upload may be larger, and is taken for as long.
const maxSent = 8 << 20

// visits is p's visitor at the pretend accounts.
func visits(p *shell.Proc, tool string) *accounts.Visitor {
	v := &accounts.Visitor{M: box.Outside(p.Deps).Machine, Now: p.Now(), Tool: tool,
		Load: func(k string, x any) { load(p, "account/"+k, x) }, Save: func(k string, x any) { store(p, "account/"+k, x) },
		Log: func(e event.Event) { record(p, e) }}
	if p.Sess != nil {
		v.Src = p.Sess.Src.Addr().String()
	}
	if q := p.Deps.Quarantine; q != nil {
		var src netip.Addr
		if p.Sess != nil {
			src = p.Sess.Src.Addr()
		}
		v.Keep = func(b []byte) string { sum, _ := q.PutFor(src, b); return sum }
	}
	return v
}

// headerOf reads the lines of a request's header.
func headerOf(lines []string) http.Header {
	h := http.Header{}
	for _, l := range lines {
		if k, v, ok := strings.Cut(l, ":"); ok {
			h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	return h
}

// destined says of a request whether it is for one of the pretend accounts, and whether it may be fetched. One with a key of
// ours in its head is not, whoever it is to; one that has it in what it sends is not when it is to a service that the
// key could be for.
func destined(p *shell.Proc, u *url.URL, head http.Header, body []byte) (here, fetch bool) {
	m := box.Outside(p.Deps).Machine
	host := u.Hostname()
	switch {
	case accounts.Seller(host) != "": // whoever's key it is, and if there is none
		return true, false
	case !accounts.Hosts(host):
		return false, !accounts.Ours(m, u, head, nil)
	case accounts.Ours(m, u, head, body), accounts.OurBucket(m, host, u.Path), strings.EqualFold(host, "oauth2.googleapis.com") && accounts.GoogleAssertion(m, body):
		return true, false
	}
	return false, true
}

// masked leaves in a head what the log may have of it: a key that somebody brought from elsewhere is not kept whole.
func masked(p *shell.Proc, head map[string]string) {
	v := visits(p, "")
	for k, s := range head {
		how, key, ok := strings.Cut(s, " ")
		switch strings.ToLower(k) {
		case "authorization":
			if !ok {
				how, key = "", how
			}
			if !strings.HasPrefix(how, "AWS4-") { // which has the name of the key and a sum
				head[k] = strings.TrimPrefix(how+" "+v.Shown(key), " ")
			}
		case "x-api-key", "private-token", "x-goog-api-key", "api-key", "xi-api-key":
			head[k] = v.Shown(s)
		}
	}
}

// atAccount puts r to a pretend account. The answer comes over a connection like any other, so that all that a client
// says of one is there to be said.
func atAccount(ctx context.Context, p *shell.Proc, r request) (a reply, e netErr) {
	at, ok := r.fixed, true
	if !at.IsValid() {
		at, ok = lookup(p, r.host)
	}
	seller := accounts.Seller(r.host) != ""
	if !ok || p.Sess == nil || locate(p, at) != outside || !seller && !names.Reaches(p.Deps, at, r.port) {
		return a, noName
	}
	a.at = at
	if (len(r.files) > 0 && loot.Known(r.host) || r.more > 0) && !loot.TooBig(r.host, int64(r.length())) && !sendOff(ctx, p, r) {
		return a, timedOut
	}
	if !pause(ctx, p, wayTo(p, at, r.u)) {
		return a, timedOut
	}
	join := func() (net.Conn, error) {
		return svc.JoinLocal(ctx, p.Sess, uint16(r.port), "outside", &site{p: p, at: at, port: r.port, asked: true, whole: int64(r.length())}) //nolint:gosec // it was checked when it was read
	}
	c, err := join()
	// He has as many under way as he may. Outside, that is no reason to be turned away.
	for i := 0; err != nil && i < 300 && seller; i++ {
		if !p.Sleep(ctx, 200*time.Millisecond) {
			break
		}
		c, err = join()
	}
	if err != nil {
		return a, timedOut
	}
	a, e = ask(ctx, p, c, r.here())
	a.at = at
	return a, e
}

// wayTo is how long the server at the address has a client wait: as many times there and back as it takes to connect, to agree
// on the keys and to ask, each as long as a ping.
func wayTo(p *shell.Proc, at netip.Addr, u *url.URL) time.Duration {
	n := 2.0
	if u != nil && u.Scheme == "https" {
		n = 3
	}
	return time.Duration(n * rtt(p, at, 0) * float64(time.Millisecond))
}

// account answers q where a pretend account does. The body is as much of it as was kept.
func (s *site) account(host string, q *http.Request, body []byte) (page, bool) {
	a, ok := visits(s.p, clip(agentOf(q), 100)).HTTP(host, q, body)
	if !ok {
		return page{}, false
	}
	return pageOf(a), true
}

func pageOf(a accounts.Answer) page {
	return page{status: fmt.Sprintf("%d %s", a.Code, http.StatusText(a.Code)), head: a.Head, body: string(a.Body), size: a.Size, wait: a.Wait, over: a.Over, stream: a.Stream}
}

// agentOf is the program that a request says it is from.
func agentOf(q *http.Request) string {
	name, _, _ := strings.Cut(q.UserAgent(), "/")
	return strings.ToLower(name)
}

// lend gives the start of a file to somebody who sends it somewhere. It is held for him until done, and one with many at
// work waits here for his own others, so ask for it when the time on the way is over and not before.
func lend(ctx context.Context, p *shell.Proc, file string) (b []byte, size int64, done func(), err error) {
	done = func() {}
	f, err := p.FS.Open(file)
	if err != nil {
		return nil, 0, done, err
	}
	n := min(f.Size(), maxSent)
	done, ok := roomFor(ctx, p, n)
	if !ok {
		return nil, f.Size(), done, context.Canceled
	}
	b = make([]byte, n)
	k, _ := io.ReadFull(f, b)
	return b[:k], f.Size(), done, nil
}

// roomFor holds n bytes for somebody until done, and waits for his others to let go of theirs. Without ok he is at his
// end.
func roomFor(ctx context.Context, p *shell.Proc, n int64) (done func(), ok bool) {
	h := budget.From(ctx)
	for i := 0; h.Charge(n) != nil; i++ {
		if i == 200 && !shell.Charge(ctx, n) || !p.Sleep(ctx, 100*time.Millisecond) {
			return func() {}, false
		} else if i == 200 {
			break
		}
	}
	return func() { h.Release(n) }, true
}

// pageReply is a page as ask reads it, for one that no connection is made for.
func pageReply(g page, method string) (a reply) {
	raw := g.wire(method)
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	a.raw = head + "\r\n\r\n"
	w, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: method})
	if err != nil {
		return a
	}
	defer func() { _ = w.Body.Close() }()
	a.code, a.ctype, a.header, a.sized = w.StatusCode, w.Header.Get("Content-Type"), w.Header, true
	_, a.reason, _ = strings.Cut(w.Status, " ")
	a.body = readAll(w.Body, maxBody)
	return a
}

// signLike signs r as curl does for --aws-sigv4, which how is the value of: the names of the scheme, the region and the
// service, of which the last two are taken from the host when they are not there.
func signLike(p *shell.Proc, r *request, how, user string) {
	f := append(strings.Split(clip(how, 200), ":"), "", "", "")
	region, service := f[2], f[3]
	if l := strings.Split(r.host, "."); service == "" && len(l) > 1 {
		if service = l[0]; region == "" {
			region = l[1]
		}
	}
	id, secret, _ := strings.Cut(user, ":")
	when := p.Now().UTC().Format("20060102T150405Z")
	r.lines = slices.DeleteFunc(r.lines, func(l string) bool { return strings.HasPrefix(l, "Authorization: ") })
	more, sum := []string{"X-Amz-Date: " + when}, accounts.Digest([]byte(r.body))
	if service == "s3" {
		more = append(more, "x-amz-content-sha256: "+sum)
	}
	h := headerOf(append(slices.Clone(r.lines), more...))
	h.Set("Host", r.u.Host)
	var names []string
	for k := range h {
		if k = strings.ToLower(k); k == "host" || strings.HasPrefix(k, "x-") || k == "content-type" {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	path := r.u.EscapedPath()
	if service != "s3" {
		path = accounts.Escape(path)
	}
	sig := accounts.Sign(secret, when, region, service, r.method, path, r.u.RawQuery, names, func(k string) string { return strings.Join(h.Values(k), ",") }, sum)
	r.lines = slices.Insert(r.lines, 1, append([]string{"Authorization: AWS4-HMAC-SHA256 Credential=" + id + "/" + when[:8] + "/" + region + "/" + service + "/aws4_request, SignedHeaders=" + strings.Join(names, ";") + ", Signature=" + sig}, more...)...)
}

// keepLogin writes what docker keeps of a login, or takes it out when there is no user.
func keepLogin(p *shell.Proc, at, user, pw string) {
	file := p.User.Home + "/.docker/config.json"
	b, _ := p.FS.ReadFile(file)
	all := map[string]any{}
	if json.Unmarshal(b[:min(len(b), 64<<10)], &all) != nil || all == nil {
		all = map[string]any{}
	}
	auths, _ := all["auths"].(map[string]any)
	if auths == nil {
		auths = map[string]any{}
	}
	if user == "" {
		if _, had := auths[at]; !had {
			return
		}
		delete(auths, at)
	} else {
		auths[at] = map[string]any{"auth": base64.StdEncoding.EncodeToString([]byte(user + ":" + pw))}
	}
	all["auths"] = auths
	b, _ = json.MarshalIndent(all, "", "\t")
	_ = p.FS.MkdirAll(p.User.Home+"/.docker", 0o700)
	_ = p.FS.WriteFile(file, append(b, '\n'), 0o600)
	if user != "" {
		warn(p, "\nWARNING! Your credentials are stored unencrypted in '%s'.\nConfigure a credential helper to remove this warning. See\nhttps://docs.docker.com/go/credential-store/\n", file)
		put(p, "Login Succeeded\n")
	}
}

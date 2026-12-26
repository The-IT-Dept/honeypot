package sys

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// This file is what a client finds at the well-known web servers that names.Reaches lets it through to: the package
// mirrors, the registries and the code hosts, which git, pip, apt and docker get their things from. Nothing is sent to
// them. The heads are as those servers wrote them in December 2026. What they keep on other hosts, such as the files of
// a release, is behind a redirect to one that nothing gets through to, so there is no file here that is not theirs.

// joinFar is join for an address in the outside world.
func joinFar(ctx context.Context, p *shell.Proc, a netip.Addr, port int) (net.Conn, netErr) {
	if p.Sess == nil {
		return nil, timedOut
	}
	if f := fate(p, a, port); f != names.Open {
		return nil, pick(f == names.Refused, refused, timedOut)
	}
	if _, ok := names.Pool(p.Deps, p.Sess.Src.Addr(), a, port); ok || port == 22 { // where a miner stays, or a login
		ctx = svc.At(ctx, svc.Place{Machine: p.Sess.Machine(), Long: true})
	}
	c, err := svc.JoinLocal(ctx, p.Sess, uint16(port), "outside", &site{p: p, at: a, port: port, asked: ctx.Value(clientKey{}) != nil})
	if err != nil {
		return nil, timedOut
	}
	return c, fine
}

// clientKey is in the context of a client that has asked for what it wants, and recorded it, before it connects.
type clientKey struct{}

// site is a server in the outside world: a well-known one, or one that the honeypot has fetched from.
type site struct {
	p    *shell.Proc
	at   netip.Addr
	port int
	name string // that TLS asked for

	secret bool       // it speaks TLS
	meant  string     // the name that somebody went by who only gave the address, where that is known
	pool   *pool.Pool // that is there too

	asked bool  // by a client that came for it before: see clientKey
	whole int64 // how long what is sent is, where the client did not send all of it
}

func (s *site) Serve(ctx context.Context, c *svc.Conn) {
	s.talk(ctx, c)
}

func (s *site) talk(ctx context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if s.port == 53 || s.port == 853 {
		_, _ = io.CopyN(io.Discard, c, 4096)
		return
	}
	if s.port == 22 && s.p.Sess != nil {
		s.shut(ctx, c)
		return
	}
	if s.p.Sess != nil {
		if x, ok := names.Pool(s.p.Deps, s.p.Sess.Src.Addr(), s.at, s.port); ok && s.port != 80 {
			s.mine(ctx, c, x)
			return
		}
	}
	if !s.plain(ctx, c) {
		s.web(ctx, c)
	}
}

// web serves HTTP, with TLS or without.
func (s *site) web(ctx context.Context, c net.Conn) {
	head, in, out, done, ok := s.secured(ctx, c)
	if !ok || s.port == 443 && !s.secret { // somebody who does not speak TLS is hung up on
		return
	}
	defer done()
	s.pages(ctx, c, head, in, out)
}

// pages answers the requests that come in, of which head bounds the length. c is the connection that they come by.
func (s *site) pages(ctx context.Context, c net.Conn, head *headed, in *bufio.Reader, out net.Conn) {
	for n := range 20 {
		_ = c.SetDeadline(time.Now().Add(time.Minute)) // a model may have taken some of the last one
		head.left = maxRequestHead
		for range 8 { // an empty line before a request is none
			if b, err := in.Peek(1); err == nil && (b[0] == '\r' || b[0] == '\n') {
				_, _ = in.Discard(1)
			}
		}
		if b, err := in.Peek(4); n == 0 && err == nil && s.strange() && !isVerb(b) {
			head.left = 1 << 30
			s.scraps(in)
			return
		}
		q, err := http.ReadRequest(in)
		head.left = 1 << 30
		if err != nil {
			if !errors.Is(err, io.EOF) {
				_, _ = io.WriteString(out, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}
			return
		}
		body, size, done := lent(ctx, q)
		g := s.reply(ctx, q, body, size)
		done()
		if g.status == "" {
			return
		}
		s.send(ctx, out, g, q.Method)
		rest := g.size - int64(len(g.body))
		if rest > 0 && rest <= 2*maxSent && q.Method != http.MethodHead { // what somebody left there, of which only the head was kept
			if _, err := io.CopyN(out, zeros{}, rest); err == nil {
				rest = 0
			}
		}
		if q.Close || rest > 0 && q.Method != http.MethodHead {
			return
		}
	}
}

// maxRequestHead is what the head of a request may be, which these servers bound as well.
const maxRequestHead = 64 << 10

// headed is a reader that somebody may only read so much of at a time: left is set anew before each head.
type headed struct {
	r    io.Reader
	left int
}

func (h *headed) Read(b []byte) (int, error) {
	if h.left <= 0 {
		return 0, errors.New("too long a head")
	}
	n, err := h.r.Read(b[:min(len(b), h.left)])
	h.left -= n
	return n, err
}

// zeros is an end of nothing.
type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

// ahead is a connection of which something was read already.
type ahead struct {
	net.Conn
	r io.Reader
}

func (a *ahead) Read(b []byte) (int, error) { return a.r.Read(b) }

// host is the server that a request is for: the one TLS was asked for, the one in the request, or the first that has the
// address.
func (s *site) host(asked string) string {
	if h, _, err := net.SplitHostPort(asked); err == nil {
		asked = h
	}
	return cmpOr(s.name, strings.ToLower(asked))
}

// page is an answer. The length goes where the head has an empty line, or after it, unless the answer comes in chunks.
type page struct {
	status string // "200 OK"
	head   []string
	body   string
	chunks bool
	size   int64 // of the body, where that is longer than what there is of it to send

	wait, over time.Duration // before the first of it, and until the last
	stream     bool          // it comes in as many chunks as it has events
}

func (g page) wire(method string) string {
	size := fmt.Sprintf("Content-Length: %d", max(g.size, int64(len(g.body))))
	body, head := g.body, g.head
	said := slices.Contains(head, "Transfer-Encoding: chunked")
	if g.chunks || g.stream || said {
		size, body = "Transfer-Encoding: chunked", ""
		for i := 0; i < len(g.body); i += 16 << 10 {
			part := g.body[i:min(len(g.body), i+16<<10)]
			body += fmt.Sprintf("%x\r\n%s\r\n", len(part), part)
		}
		body += "0\r\n\r\n"
	}
	i := slices.Index(head, "")
	if i < 0 {
		i = len(head)
	}
	rest := head[min(i+1, len(head)):]
	if head = head[:i:i]; !strings.HasPrefix(g.status, "204") && !said {
		head = append(head, size)
	}
	head = append(head, rest...)
	return "HTTP/1.1 " + g.status + "\r\n" + strings.Join(head, "\r\n") + "\r\n\r\n" + pick(method == http.MethodHead, "", body)
}

const apacheUbuntu = "Apache/2.4.52 (Ubuntu)"

// answer is what the server says to q. One that is not well known is there because something was fetched from it, and says
// what the honeypot gets from it now.
func (s *site) answer(ctx context.Context, q *http.Request) page {
	host, secure := s.host(q.Host), s.port == 443
	date := "Date: " + s.p.Now().UTC().Format(http.TimeFormat)
	if names.Site(host) == "" {
		if s.p.Deps.Fetch != nil && s.asked && q.ContentLength == 0 && (q.Method == http.MethodGet || q.Method == http.MethodHead) {
			u := url.URL{Scheme: pick(secure || s.name != "", "https", "http"), Host: q.Host, Path: q.URL.Path, RawQuery: q.URL.RawQuery}
			if _, fetch := bound(s.p, q.Method, &u, q.Header, nil); !fetch {
			} else if a, _, _ := fromOutside(ctx, s.p, http.MethodGet, &u); a.code != 0 {
				return page{status: fmt.Sprintf("%d %s", a.code, http.StatusText(a.code)), head: []string{date, "Content-Type: " + cmpOr(a.ctype, "application/octet-stream")}, body: string(a.body)}
			}
		}
		if a, ok := visits(s.p, "").Stranger(host, q, nil); ok {
			return pageOf(a)
		}
		if f, ok := s.p.Deps.Fetch.(interface{ Reached(netip.AddrPort) bool }); !ok || s.pool != nil || !f.Reached(netip.AddrPortFrom(s.at, uint16(s.port))) { //nolint:gosec // a port
			return s.dull(host, date)
		}
		return page{status: "404 Not Found", head: []string{date, "Content-Type: text/html"}}
	}
	id := func(n int) string { return randomHex(n) }
	path := q.URL.Path
	part := strings.Split(strings.Trim(path, "/"), "/")
	apache := func(status, why string) page {
		title := strings.TrimSpace(status[4:])
		return page{status: status, head: []string{date, "Server: " + apacheUbuntu, "Content-Type: text/html; charset=iso-8859-1"},
			body: "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>" + status + "</title>\n</head><body>\n<h1>" + title + "</h1>\n<p>" + why + "</p>\n<hr>\n<address>" + apacheUbuntu + fmt.Sprintf(" Server at %s Port %d</address>\n</body></html>\n", host, s.port)}
	}
	moved := func(server, to string) page { // to TLS, as the balancers in front of them do it
		return page{status: "301 Moved Permanently", head: []string{"Server: " + server, date, "Content-Type: text/html", "Connection: keep-alive", "Location: " + to + q.URL.RequestURI()},
			body: "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n" + pick(server == "awselb/2.0", "", "<hr><center>"+server+"</center>\r\n") + "</body>\r\n</html>\r\n"}
	}
	registry := func(realm, service, version string, more ...string) page {
		if !strings.HasPrefix(path, "/v2") {
			return page{status: "404 Not Found", head: append([]string{date, "Content-Type: text/plain; charset=utf-8", "docker-distribution-api-version: " + version, "x-content-type-options: nosniff"}, more...), body: "404 page not found\n"}
		}
		scope := ""
		if len(part) > 3 { // of the image it asks about
			scope = ",scope=\"repository:" + strings.Join(part[1:len(part)-2], "/") + ":pull\""
		}
		return page{status: "401 Unauthorized", head: append([]string{date, "Content-Type: application/json", "docker-distribution-api-version: " + version, "www-authenticate: Bearer realm=\"" + realm + "\",service=\"" + service + "\"" + scope}, more...),
			body: "{\"errors\":[{\"code\":\"UNAUTHORIZED\",\"message\":\"authentication required\",\"detail\":null}]}\n"}
	}
	fastly := func(g page) page {
		pop := strings.ToUpper(s.p.Deps.Machine.Story.Site.Code)
		now := s.p.Now()
		g.head = append(g.head, "Accept-Ranges: bytes", date, fmt.Sprintf("X-Served-By: cache-%s10%03d-%s", strings.ToLower(pop), 100+now.Nanosecond()%90, pop), "X-Cache: HIT", "X-Cache-Hits: "+fmt.Sprint(now.Nanosecond()/7919%40), fmt.Sprintf("X-Timer: S%d.%06d,VS0,VE1", now.Unix(), now.Nanosecond()/1000))
		return g
	}
	switch host {
	case "1.1.1.1", "1.0.0.1", "one.one.one.one":
		if !secure || host != "one.one.one.one" {
			return moved("cloudflare", "https://one.one.one.one")
		}
	case "8.8.8.8", "8.8.4.4", "dns.google":
		if host != "dns.google" || path == "/" && !secure {
			return page{status: "302 Found", head: []string{"X-Content-Type-Options: nosniff", "Location: https://dns.google/", date, "Content-Type: text/html; charset=UTF-8", "Server: HTTP server (unknown)", "X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN"},
				body: "<HTML><HEAD><meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<TITLE>302 Moved</TITLE></HEAD><BODY>\n<H1>302 Moved</H1>\nThe document has moved\n<A HREF=\"https://dns.google/\">here</A>.\r\n</BODY></HTML>\r\n"}
		}
	case "github.com", "www.github.com":
		return github(s, q, host, date, part)
	case "gitlab.com":
		if !secure {
			return moved("cloudflare", "https://gitlab.com")
		}
		if len(part) > 1 {
			return page{status: "302 Found", head: []string{date, "Content-Type: text/html; charset=utf-8", "Location: https://gitlab.com/users/sign_in", "Cache-Control: no-cache", "Server: cloudflare", "x-request-id: " + id(16)}, body: "<html><body>You are being <a href=\"https://gitlab.com/users/sign_in\">redirected</a>.</body></html>"}
		}
		return page{status: "301 Moved Permanently", head: []string{date, "Content-Type: text/html; charset=utf-8", "Connection: keep-alive", "Location: https://about.gitlab.com/", "CF-Cache-Status: BYPASS", "Cache-Control: no-store", "Server: cloudflare", "ratelimit-limit: 500", "x-frame-options: SAMEORIGIN", "x-request-id: " + id(16)}, body: "<html><body>You are being <a href=\"https://about.gitlab.com/\">redirected</a>.</body></html>"}
	case "archive.ubuntu.com", "security.ubuntu.com", "us.archive.ubuntu.com", "ports.ubuntu.com":
		if n := len(part); n == 4 && part[1] == "dists" && (part[3] == "InRelease" || part[3] == "Release") {
			return s.release(part[2], part[3], date)
		}
		if path == "/" || path == "/ubuntu" || path == "/ubuntu/" {
			return apache("403 Forbidden", "You don't have permission to access this resource.")
		}
		return apache("404 Not Found", "The requested URL was not found on this server.")
	case "deb.debian.org", "security.debian.org":
		if path == "/" && host == "deb.debian.org" {
			return fastly(page{status: "200 OK", head: []string{"Connection: keep-alive", "Server: Apache", "X-Content-Type-Options: nosniff", "X-Frame-Options: sameorigin", "Last-Modified: Fri, 01 Sep 2023 16:12:16 GMT", "Content-Type: text/html", "Via: 1.1 varnish"},
				body: "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2//EN\">\n<HTML>\n<HEAD>\n   <TITLE>Debian mirrors backed by Fastly CDN</TITLE>\n</HEAD>\n<BODY>\n\n<H1>Debian mirrors backed by Fastly CDN</H1>\n\n<p>\nThis is <code>deb.debian.org</code>.\n</BODY>\n</HTML>\n"})
		}
		if path == "/" {
			return fastly(page{status: "302 Found", head: []string{"Connection: keep-alive", "Server: Apache", "Location: https://www.debian.org/security/", "Content-Type: text/html; charset=iso-8859-1", "Via: 1.1 varnish"}})
		}
		return fastly(page{status: "404 Not Found", head: []string{"Connection: keep-alive", "Server: Apache", "X-Content-Type-Options: nosniff", "Content-Type: text/html; charset=iso-8859-1", "Via: 1.1 varnish"},
			body: "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n<address>Apache Server at " + host + fmt.Sprintf(" Port %d</address>\n</body></html>\n", s.port)})
	case "pypi.org", "pypi.python.org", "files.pythonhosted.org":
		return fastly(pypi(s, host, secure, part))
	case "registry-1.docker.io", "docker.io", "hub.docker.com", "nvcr.io", "quay.io":
		if !secure {
			return moved(pick(host == "hub.docker.com", "cloudflare", "awselb/2.0"), "https://"+host+":443")
		}
		switch host {
		case "docker.io":
			return page{status: "302 Found", head: []string{date, "Connection: keep-alive", "Location: https://www.docker.com/"}}
		case "hub.docker.com":
			return page{status: "200 OK", chunks: true, head: []string{date, "Content-Type: text/html; charset=utf-8", "Connection: keep-alive", "x-frame-options: deny", "x-trace-id: " + id(16), "Cache-Control: no-store", "Server: cloudflare"}, body: "<!DOCTYPE html><html lang=\"en\"><head><meta charSet=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/><title>Docker Hub Container Image Library | App Containerization</title></head><body><div id=\"root\"></div></body></html>\n"}
		case "nvcr.io":
			return registry("https://nvcr.io/token", "registry", "registry/2.0", "x-content-type-options: nosniff", "server: istio-envoy")
		case "quay.io":
			return page{status: "401 Unauthorized", head: []string{date, "Content-Type: text/html; charset=utf-8", "Connection: keep-alive", "Server: nginx", "Www-Authenticate: Bearer realm=\"https://quay.io/v2/auth\",service=\"quay.io\"", "Docker-Distribution-Api-Version: registry/2.0"}, body: "true"}
		}
		return registry("https://auth.docker.io/token", "registry.docker.io", "registry/2.0", "strict-transport-security: max-age=31536000")
	case "index.docker.io":
		return page{status: "301 Moved Permanently", head: []string{date, "Content-Type: text/html; charset=utf-8", "Connection: keep-alive", "Location: https://hub.docker.com/"}, body: "<a href=\"https://hub.docker.com/\">Moved Permanently</a>.\n\n"}
	case "auth.docker.io":
		if path != "/token" {
			return page{status: "404 Not Found", head: []string{date, "Content-Type: text/plain; charset=utf-8", "Connection: keep-alive", "Server: cloudflare"}, body: "404 page not found\n"}
		}
		b := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		now := s.p.Now().UTC()
		token := b(`{"alg":"RS256","typ":"JWT","kid":"`+id(10)+`"}`) + "." + b(fmt.Sprintf(`{"access":[],"aud":%q,"exp":%d,"iat":%d,"iss":"auth.docker.io","jti":"dckr_jti_%s","nbf":%[2]d,"sub":""}`, clip(q.URL.Query().Get("service"), 100), now.Unix()+300, now.Unix(), id(12))) + "." + b(id(128))
		return page{status: "200 OK", chunks: true, head: []string{date, "Content-Type: application/json", "Connection: keep-alive", "x-trace-id: " + id(16), "strict-transport-security: max-age=31536000", "Server: cloudflare"}, body: fmt.Sprintf("{\"token\":%q,\"access_token\":%[1]q,\"expires_in\":300,\"issued_at\":%q}\n", token, now.Format(time.RFC3339Nano))}
	case "ghcr.io":
		if !secure {
			return page{status: "301 Moved Permanently", head: []string{"Location: https://ghcr.io" + q.URL.RequestURI()}}
		}
		return page{status: "401 Unauthorized", head: []string{"Content-Type: application/json", "docker-distribution-api-version: registry/2.0", "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload", "www-authenticate: Bearer realm=\"https://ghcr.io/token\",service=\"ghcr.io\",scope=\"repository:user/image:pull\"", date, "Server: github.com", "X-GitHub-Request-Id: " + githubID()},
			body: "{\"errors\":[{\"code\":\"UNAUTHORIZED\",\"message\":\"authentication required\"}]}\n"}
	case "registry.k8s.io":
		return page{status: "401 Unauthorized", head: []string{"content-type: text/plain; charset=utf-8", "docker-distribution-api-version: registry/2.0", "www-authenticate: Bearer realm=\"https://registry.k8s.io/token\",service=\"registry.k8s.io\"", "x-content-type-options: nosniff", "x-request-id: " + id(16), "date: " + date[6:], "server: Google Frontend", "via: 1.1 google"}, body: "authentication required\n"}
	case "gcr.io":
		return page{status: "401 Unauthorized", head: []string{"Content-Type: application/json; charset=utf-8", "Docker-Distribution-Api-Version: registry/2.0", "Server: Docker Registry", "Vary: Accept-Encoding", "Www-Authenticate: Bearer realm=\"https://gcr.io/v2/token\",service=gcr.io", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "X-Xss-Protection: 0", date}, body: "{\"errors\":[{\"code\":\"UNAUTHORIZED\",\"message\":\"not authenticated: No credential was supplied.\"}]}\n"}
	case "mcr.microsoft.com":
		return page{status: "200 OK", head: []string{"Content-Type: application/json; charset=utf-8", "Docker-Distribution-Api-Version: registry/2.0", "Strict-Transport-Security: max-age=31536000; includeSubDomains", "X-Content-Type-Options: nosniff", "X-Cache: CONFIG_NOCACHE", date}, body: "{}"}
	case "public.ecr.aws":
		return registry("https://public.ecr.aws/token/", "public.ecr.aws", "registry/2.0")
	case "registry.npmjs.org":
		return page{status: "200 OK", head: []string{date, "Content-Type: application/json", "Connection: keep-alive", "Cache-Control: public, immutable, max-age=31557600", "Server: cloudflare"}, body: "{}"}
	case "download.docker.com":
		if !secure {
			return moved("CloudFront", "https://"+host)
		}
		if path == "/" {
			return page{status: "200 OK", head: []string{"Content-Type: text/html; charset=utf-8", "Connection: keep-alive", "Server: AmazonS3", date, "X-Cache: Hit from cloudfront"}, body: "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"UTF-8\">\n<title>Index of /</title>\n</head>\n<body>\n<h1>Index of /</h1>\n<hr>\n<pre>\n<a href=\"linux\">linux/</a>\n<a href=\"mac\">mac/</a>\n<a href=\"win\">win/</a>\n</pre><hr></body></html>\n"}
		}
		return noSuchKey(date, strings.TrimPrefix(path, "/"))
	case "repo.download.nvidia.com":
		if !secure {
			return page{status: "301 Moved Permanently", head: []string{"Server: AkamaiGHost", "Location: https://" + host + q.URL.RequestURI(), date, "Connection: keep-alive"}}
		}
		return noSuchKey(date, "origin"+path)
	case "huggingface.co", "hf.co":
		return hub(s, q, host, secure, date, part)
	case "example.com":
		return page{status: "200 OK", chunks: true, head: []string{date, "Content-Type: text/html; charset=utf-8", "Connection: keep-alive", "Server: cloudflare", "Allow: GET, HEAD", "Accept-Ranges: bytes", "cf-cache-status: HIT"}, body: "<!doctype html><html lang=en><head><meta charset=utf-8><link rel=icon href=data:,><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>Example Domain</title></head><body><h1>Example Domain</h1><p>This domain is for use in documentation examples without needing permission.<p><a href=https://iana.org/domains/example>Learn more</a></body></html>\n"}
	case "connectivity-check.ubuntu.com":
		return page{status: "204 No Content", head: []string{"x-networkmanager-status: online"}}
	case "google.com":
		to := pick(secure, "https", "http") + "://www.google.com/"
		return page{status: "301 Moved Permanently", head: []string{"Location: " + to, "Content-Type: text/html; charset=UTF-8", date, "Expires: " + s.p.Now().UTC().Add(30*24*time.Hour).Format(http.TimeFormat), "Cache-Control: public, max-age=2592000", "Server: gws", "X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN"},
			body: "<HTML><HEAD><meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<TITLE>301 Moved</TITLE></HEAD><BODY>\n<H1>301 Moved</H1>\nThe document has moved\n<A HREF=\"" + to + "\">here</A>.\r\n</BODY></HTML>\r\n"}
	case "www.google.com":
		return page{status: "200 OK", chunks: true, head: []string{date, "Expires: -1", "Cache-Control: private, max-age=0", "Content-Type: text/html; charset=ISO-8859-1", "Server: gws", "X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN"},
			body: "<!doctype html><html itemscope=\"\" itemtype=\"http://schema.org/WebPage\" lang=\"en\"><head><meta content=\"text/html; charset=UTF-8\" http-equiv=\"Content-Type\"><title>Google</title></head><body><form action=\"/search\" name=\"f\"><input name=\"q\" title=\"Google Search\"><input name=\"btnG\" type=\"submit\" value=\"Google Search\"></form></body></html>"}
	}
	return page{status: "404 Not Found", head: []string{date, "Content-Type: text/plain; charset=utf-8", "Connection: keep-alive"}, body: "404 page not found\n"}
}

func noSuchKey(date, key string) page {
	return page{status: "404 Not Found", head: []string{"Content-Type: application/xml", "Connection: keep-alive", "Server: AmazonS3", date}, body: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message><Key>" + (&url.URL{Path: key}).EscapedPath() + "</Key><RequestId>" + strings.ToUpper(randomHex(8)) + "</RequestId></Error>"}
}

// github sends on what it keeps elsewhere, and has a page for the rest.
func github(s *site, q *http.Request, host, date string, part []string) page {
	if s.port != 443 || host != "github.com" {
		return page{status: "301 Moved Permanently", head: []string{"Location: https://github.com" + q.URL.RequestURI()}}
	}
	policy := []string{"Strict-Transport-Security: max-age=31536000; includeSubdomains; preload", "X-Frame-Options: deny", "X-Content-Type-Options: nosniff", "X-XSS-Protection: 0", "Referrer-Policy: no-referrer-when-downgrade"}
	send := func(to string) page {
		return page{status: "302 Found", head: append(append([]string{date, "Content-Type: text/html; charset=utf-8", "Location: " + to, "Cache-Control: no-cache"}, policy...), "Server: github.com", "X-GitHub-Request-Id: "+githubID())}
	}
	at := func(i int) string { return append(part, "", "", "", "", "")[i] }
	repo, m := "https://github.com/"+at(0)+"/"+at(1), s.p.Deps.Machine
	switch at(2) {
	case "releases":
		if at(3) == "download" && len(part) > 5 {
			until := s.p.Now().UTC().Add(time.Hour).Format("2006-01-02T15%3A04%3A05Z")
			return send(fmt.Sprintf("https://release-assets.githubusercontent.com/github-production-release-asset/%d/%s?sp=r&sv=2018-11-09&sr=b&spr=https&se=%s&rscd=attachment%%3B+filename%%3D%s&rsct=application%%2Foctet-stream&skv=2018-11-09&sig=%s%%3D&response-content-disposition=attachment%%3B%%20filename%%3D%[4]s&response-content-type=application%%2Foctet-stream",
				10_000_000+m.Seed.Int("github/id/"+repo, 900_000_000), m.Seed.UUID("github/asset/"+q.URL.Path), until, url.QueryEscape(part[len(part)-1]), url.QueryEscape(strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(randomHex(16))), "="))))
		}
		if at(3) == "latest" {
			return send(repo + "/releases")
		}
	case "archive":
		return send("https://codeload.github.com/" + at(0) + "/" + at(1) + "/" + pick(strings.HasSuffix(q.URL.Path, ".zip"), "zip/", "tar.gz/") + strings.TrimSuffix(strings.TrimSuffix(strings.Join(part[3:], "/"), ".zip"), ".tar.gz"))
	case "raw":
		return send("https://raw.githubusercontent.com/" + at(0) + "/" + at(1) + "/" + strings.Join(part[3:], "/"))
	}
	title := "GitHub"
	if at(1) != "" {
		title = "GitHub - " + at(0) + "/" + strings.TrimSuffix(at(1), ".git")
	} else if at(0) != "" {
		title = at(0) + " · GitHub"
	}
	title = strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;").Replace(title)
	return page{status: "200 OK", chunks: true, head: append(append([]string{date, "Content-Type: text/html; charset=utf-8", "Vary: X-PJAX, X-PJAX-Container, Turbo-Visit, Turbo-Frame, X-Requested-With, X-GitHub-Client-Version, Accept-Encoding, Accept, X-Requested-With", "ETag: W/\"" + randomHex(16) + "\"", "Cache-Control: max-age=0, private, must-revalidate"}, policy...), "Server: github.com", "Accept-Ranges: bytes", "X-GitHub-Request-Id: "+githubID()),
		body: "\n\n\n\n\n\n\n<!DOCTYPE html>\n<html\n  lang=\"en\"\n  \n  data-color-mode=\"auto\" data-light-theme=\"light\" data-dark-theme=\"dark\"\n  data-a11y-animated-images=\"system\" data-a11y-link-underlines=\"true\"\n  >\n\n  <head>\n    <meta charset=\"utf-8\">\n  <link rel=\"dns-prefetch\" href=\"https://github.githubassets.com\">\n  <link rel=\"dns-prefetch\" href=\"https://avatars.githubusercontent.com\">\n  <title>" + title + "</title>\n  </head>\n\n  <body>\n  </body>\n</html>\n\n"}
}

// pypi has an index page for each package, with the release that pip here installs.
func pypi(s *site, host string, secure bool, part []string) page {
	switch {
	case host == "files.pythonhosted.org" && !secure:
		return page{status: "403 SSL is required", head: []string{"Connection: close", "Server: Varnish", "Content-Type: text/plain; charset=UTF-8"}, body: "SSL is required."}
	case host == "files.pythonhosted.org":
		return page{status: "404 Not Found", head: []string{"Connection: close", "Server: Varnish", "Content-Type: text/plain; charset=UTF-8", "X-Content-Type-Options: nosniff"}, body: "Not found."}
	case host == "pypi.python.org" || !secure:
		return page{status: "301 Moved Permanently", head: []string{"Connection: close", "Server: Varnish", "Retry-After: 0", "Location: https://pypi.org/" + strings.Join(part, "/")}}
	}
	head := []string{"Connection: keep-alive", "cache-control: max-age=600, public", "server: gunicorn", "access-control-allow-origin: *", "x-pypi-last-serial: " + fmt.Sprint(20_000_000+s.p.Deps.Machine.Seed.Int("pypi/serial/"+strings.Join(part, "/"), 6_000_000)), "referrer-policy: origin-when-cross-origin"}
	name := ""
	if len(part) > 1 {
		name = strings.ToLower(part[1])
	}
	ok := goodName.MatchString(name)
	switch {
	case part[0] == "simple" && ok:
		v, sum := wheelVersion(s.p, name), func(what string) string { return s.p.Deps.Machine.Seed.Hex("pypi/"+name+"/"+what, 64) }
		file := strings.ReplaceAll(name, "-", "_") + "-" + v
		body := "<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"1.4\">\n<meta name=\"pypi:project-status\" content=\"active\">    <title>Links for " + name + "</title>\n  </head>\n  <body>\n    <h1>Links for " + name + "</h1>\n"
		for _, f := range []string{file + "-py3-none-any.whl", file + ".tar.gz"} {
			h := sum("path/" + f)
			body += fmt.Sprintf("<a href=\"https://files.pythonhosted.org/packages/%s/%s/%s/%s#sha256=%s\" >%[4]s</a><br />\n", h[:2], h[2:4], h[4:], f, sum(f))
		}
		return page{status: "200 OK", head: append(head, "Content-Type: text/html"), body: body + "</body>\n</html>\n<!--SERIAL " + fmt.Sprint(20_000_000+s.p.Deps.Machine.Seed.Int("pypi/serial/"+strings.Join(part, "/"), 6_000_000)) + "-->"}
	case part[0] == "pypi" && ok && part[len(part)-1] == "json":
		return page{status: "200 OK", head: append(head, "content-type: application/json"), body: fmt.Sprintf("{\"info\":{\"name\":%q,\"version\":%q,\"yanked\":false,\"yanked_reason\":null},\"last_serial\":%d,\"vulnerabilities\":[]}", name, wheelVersion(s.p, name), 20_000_000+s.p.Deps.Machine.Seed.Int("pypi/serial/"+strings.Join(part, "/"), 6_000_000))}
	}
	title := "PyPI · The Python Package Index"
	if part[0] == "project" && ok {
		title = name + " · PyPI"
	}
	return page{status: "200 OK", head: append(head, "content-type: text/html; charset=UTF-8"), body: "<!DOCTYPE html>\n<html lang=\"en\" dir=\"ltr\">\n  <head>\n    <meta charset=\"utf-8\">\n    <meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n    <title>" + title + "</title>\n  </head>\n  <body>\n  </body>\n</html>\n"}
}

// hub is Hugging Face, which takes no token of ours and keeps the files on another host.
func hub(s *site, q *http.Request, host string, secure bool, date string, part []string) page {
	if host == "hf.co" {
		return page{status: "307 Temporary Redirect", head: []string{"Server: nginx", date, "Content-Type: text/html", "Connection: keep-alive", "Location: https://huggingface.co" + q.URL.RequestURI()}, body: "<html>\r\n<head><title>307 Temporary Redirect</title></head>\r\n<body>\r\n<center><h1>307 Temporary Redirect</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"}
	}
	if !secure {
		return page{status: "301 Moved Permanently", head: []string{"Server: CloudFront", date, "Content-Type: text/html", "Connection: keep-alive", "Location: https://huggingface.co" + q.URL.RequestURI()}, body: "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>CloudFront</center>\r\n</body>\r\n</html>\r\n"}
	}
	pop := strings.ToUpper(s.p.Deps.Machine.Story.Site.Code)
	x := randomHex(12)
	head := func(kind string, more ...string) []string {
		return slices.Concat([]string{"Content-Type: " + kind, "Connection: keep-alive", date, "X-Powered-By: huggingface-moon", fmt.Sprintf("X-Request-Id: Root=1-%08x-%s", s.p.Now().Unix(), x), "cross-origin-opener-policy: same-origin", "Referrer-Policy: strict-origin-when-cross-origin"}, more,
			[]string{"X-Cache: Miss from cloudfront", "Via: 1.1 " + randomHex(16) + ".cloudfront.net (CloudFront)", "X-Amz-Cf-Pop: " + pop + "62-P1"})
	}
	i := slices.Index(part, "resolve")
	switch {
	case part[0] == "api" && len(part) > 1 && part[1] == "whoami-v2":
		return page{status: "401 Unauthorized", head: head("application/json; charset=utf-8", "X-Error-Message: Invalid username or password.", "WWW-Authenticate: Bearer realm=\"Authentication required\", charset=\"UTF-8\""), body: "{\"error\":\"Invalid username or password.\"}"}
	case part[0] == "api":
		return page{status: "401 Unauthorized", head: head("application/json; charset=utf-8", "X-Error-Message: Invalid username or password."), body: "{\"error\":\"Invalid username or password.\"}"}
	case i > 0 && len(part) > i+2:
		seed, repo := s.p.Deps.Machine.Seed, strings.Join(part[:i], "/")
		sum, file := seed.Hex("hf/file/"+q.URL.Path, 64), part[len(part)-1]
		to := "https://cas-bridge.xethub.hf.co/xet-bridge-us/" + seed.Hex("hf/repo/"+repo, 24) + "/" + sum + "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Content-Sha256=UNSIGNED-PAYLOAD&X-Amz-Expires=3600&X-Amz-Signature=" + randomHex(32) + "&response-content-disposition=inline%3B+filename%3D%22" + url.QueryEscape(file) + "%22%3B&x-id=GetObject"
		return page{status: "302 Found", head: head("text/plain; charset=utf-8", "Location: "+to, "X-Repo-Commit: "+seed.Hex("hf/commit/"+repo, 40), "Accept-Ranges: bytes", "X-Linked-ETag: \""+sum+"\""), body: "Found. Redirecting to " + to}
	}
	return page{status: "200 OK", head: head("text/html; charset=utf-8"), body: "<!doctype html>\n<html class=\"\">\n\t<head>\n\t\t<meta charset=\"utf-8\" />\n\t\t<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, user-scalable=no\" />\n\t\t<title>" + pick(part[0] == "", "Hugging Face – The AI community building the future.", (&url.URL{Path: strings.Join(part, "/")}).EscapedPath()+" · Hugging Face") + "</title>\n\t</head>\n\t<body>\n\t</body>\n</html>\n"}
}

// release is the signed list of what a release of Ubuntu's has. The sums are not the real ones, and nobody here checks.
func (s *site) release(suite, file, date string) page {
	name, pocket, _ := strings.Cut(suite, "-")
	version := map[string]string{"noble": "24.04", "jammy": "22.04", "focal": "20.04", "questing": "25.10", "resolute": "26.04"}[name]
	if version == "" || !slices.Contains([]string{"", "updates", "security", "backports"}, pocket) {
		return page{status: "404 Not Found", head: []string{date, "Server: " + apacheUbuntu, "Content-Type: text/html; charset=iso-8859-1"}, body: "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n</body></html>\n"}
	}
	at := time.Date(2024, 4, 25, 15, 10, 33, 0, time.UTC)
	if pocket != "" || name != "noble" {
		at = s.p.Now().UTC().Truncate(6 * time.Hour).Add(time.Duration(s.p.Deps.Machine.Seed.Int("apt/at/"+suite, 3000)) * time.Second)
	}
	var b strings.Builder
	if file == "InRelease" {
		b.WriteString("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n")
	}
	fmt.Fprintf(&b, "Origin: Ubuntu\nLabel: Ubuntu\nSuite: %s\nVersion: %s\nCodename: %s\nDate: %s\nArchitectures: amd64 arm64 armhf i386 ppc64el riscv64 s390x\nComponents: main restricted universe multiverse\nDescription: Ubuntu %s%s %[2]s\n", suite, version, name, at.Format("Mon, _2 Jan 2006 15:04:05 UTC"), strings.ToUpper(name[:1]), name[1:])
	for _, kind := range []struct {
		title string
		n     int
	}{{"MD5Sum", 32}, {"SHA1", 40}, {"SHA256", 64}} {
		b.WriteString(kind.title + ":\n")
		for _, part := range []string{"main", "restricted", "universe", "multiverse"} {
			for _, arch := range []string{"amd64", "arm64", "armhf", "i386", "ppc64el", "riscv64", "s390x"} {
				for _, end := range []string{"Packages", "Packages.gz", "Packages.xz", "Release"} {
					f := part + "/binary-" + arch + "/" + end
					h := sha256.Sum256([]byte(suite + at.String() + kind.title + f))
					fmt.Fprintf(&b, " %s %16d %s\n", hex.EncodeToString(h[:])[:kind.n], 90+int(h[0])<<12+int(h[1])<<4, f)
				}
			}
		}
	}
	b.WriteString("Acquire-By-Hash: yes\n")
	if file == "InRelease" {
		b.WriteString("-----BEGIN PGP SIGNATURE-----\n\n")
		raw := ""
		for i := range 17 { // the 549 bytes of a key of 4096 bits
			h := sha256.Sum256([]byte(fmt.Sprint(s.p.Deps.Machine.Seed.Hex("apt/sig/"+suite, 64), i)))
			raw += string(h[:])
		}
		sig := base64.StdEncoding.EncodeToString([]byte("\x89\x02\x33\x04\x01\x01\x0a" + raw))
		for i := 0; i < len(sig); i += 64 {
			b.WriteString(sig[i:min(len(sig), i+64)] + "\n")
		}
		b.WriteString("-----END PGP SIGNATURE-----\n")
	}
	return page{status: "200 OK", head: []string{date, "Server: " + apacheUbuntu, "Last-Modified: " + at.Add(48*time.Second).Format(http.TimeFormat), fmt.Sprintf("ETag: \"%x-%x\"", b.Len(), at.UnixMicro()), "Accept-Ranges: bytes", "Cache-Control: max-age=0, proxy-revalidate, s-maxage=3300"}, body: b.String()}
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func githubID() string {
	s := strings.ToUpper(randomHex(16))
	return s[:4] + ":" + s[4:10] + ":" + s[10:17] + ":" + s[17:24] + ":" + s[24:]
}

// issuerOf is the authority that signed a server's certificate, and the root which that is under.
func issuerOf(host string) (issuer pkix.Name, root string) {
	name := func(c, o, cn string) pkix.Name {
		return pkix.Name{Country: []string{c}, Organization: []string{o}, CommonName: cn}
	}
	if strings.HasSuffix(host, ".amazonaws.com") {
		host = "public.ecr.aws"
	}
	if issuer, root, _ = signedBy(host); root != "" {
		return issuer, root
	}
	switch host {
	case "github.com", "www.github.com", "gitlab.com", "ghcr.io", "api.github.com":
		return name("GB", "Sectigo Limited", "Sectigo Public Server Authentication CA DV E36"), "Sectigo Public Server Authentication Root E46"
	case "pypi.org", "files.pythonhosted.org", "pypi.python.org":
		return name("BE", "GlobalSign nv-sa", "GlobalSign Atlas R46 DV TLS CA 2026 Q4"), "GlobalSign Root R46"
	case "google.com", "www.google.com", "registry.k8s.io", "gcr.io", "registry.npmjs.org", "api.wandb.ai", "oauth2.googleapis.com", "storage.googleapis.com":
		return name("US", "Google Trust Services", "WR2"), "GTS Root R1"
	case "repo.download.nvidia.com":
		return name("US", "DigiCert Inc", "DigiCert Global G3 TLS ECC SHA384 2020 CA1"), "DigiCert Global Root G3"
	case "huggingface.co", "hf.co", "nvcr.io", "quay.io", "registry-1.docker.io", "index.docker.io", "docker.io", "download.docker.com", "public.ecr.aws":
		return name("US", "Amazon", "Amazon RSA 2048 M01"), "Amazon Root CA 1"
	}
	return name("US", "Let's Encrypt", "YR2"), "ISRG Root X1"
}

var issued struct {
	sync.Mutex
	m map[string]*tls.Certificate
}

// certificateOf makes a certificate for a well-known host, once. No client outside of this process ever sees it, and it
// is signed by nobody that anybody trusts: the pretend clients go by the names in it.
func certificateOf(host string, now time.Time) (*tls.Certificate, error) {
	issued.Lock()
	defer issued.Unlock()
	keep := names.Listed(host) || accounts.Seller(host) != "" && len(issued.m) < 500 // there is no saying how many others there are
	if c := issued.m[host]; c != nil && now.Before(c.Leaf.NotAfter) && now.After(c.Leaf.NotBefore) {
		return c, nil
	}
	issuer, root := issuerOf(host)
	_, _, name := signedBy(host)
	h := sha256.Sum256([]byte(host))
	since := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -10-int(h[0])%50).Add(time.Duration(h[1]) * 337 * time.Second)
	ca := &x509.Certificate{SerialNumber: serialOf(), Subject: issuer, Issuer: rootOf(root), SignatureAlgorithm: above(issuer.CommonName), NotBefore: since.AddDate(-1, 0, 0), NotAfter: since.AddDate(3, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: serialOf(), Subject: pkix.Name{CommonName: cmpOr(name, host)}, DNSNames: []string{host, "*." + host}, NotBefore: since, NotAfter: since.AddDate(0, 0, 90), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	top, key, err := issuerKeys(issuer.CommonName)
	if err != nil {
		return nil, err
	}
	one, err := x509.CreateCertificate(rand.Reader, ca, &x509.Certificate{Subject: ca.Issuer}, top.Public(), top)
	if err != nil {
		return nil, err
	}
	two, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), top)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{two, one}, PrivateKey: key}
	if c.Leaf, err = x509.ParseCertificate(two); err != nil {
		return nil, err
	}
	if issued.m == nil {
		issued.m = map[string]*tls.Certificate{}
	}
	if keep {
		issued.m[host] = c
	}
	return c, nil
}

func serialOf() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

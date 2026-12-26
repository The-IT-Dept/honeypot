package sys

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(wget, "wget")
}

// maxURLs is how many addresses one curl or wget will take.
const maxURLs = 32

// request is what curl and wget ask for.
type request struct {
	raw          string // as typed
	u            *url.URL
	host         string
	port         int
	method, body string
	agent, file  string
	unix         string        // a Unix socket instead of the network
	connect      time.Duration // give up connecting after this; 0 for never
	whole        time.Duration // give up altogether
	lines        []string      // the header
	insecure     bool          // any certificate will do
	cafile       string        // where the authorities are that the client was given
	roots        []byte        // what is in it
	pair         []byte        // its own certificate and key
	via          *url.URL      // the proxy
	socks        *url.URL      // or one that carries anything
	six          bool          // localhost is ::1 if anything listens there, whatever /etc/hosts says
	again        bool          // the same once more, after no answer
	first        bool          // curl was told to do without HTTP/2
	fixed        netip.Addr    // where the client was told that the host is
	sending
	tick func(done, all int64, took time.Duration) // told how far that is; may be nil
}

// netErr is how a transfer failed before there was an answer.
type netErr int

const (
	fine netErr = iota
	noName
	refused
	unreachable // the kernel gave up
	timedOut    // the client gave up
	reset
	empty      // the server hung up without a word
	notTLS     // it does not speak TLS
	distrusted // its certificate is no good
	noTunnel   // the proxy would not have it
	noSocks    // nor one for SOCKS: doubt says why
)

// parseURL reads what a client takes for an address, adding the scheme it assumes.
func parseURL(s string) (*url.URL, int, error) {
	if len(s) > 8192 {
		return nil, 0, errors.New("URL too long")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	s = strings.Map(func(r rune) rune { // clients are not as strict as net/url
		if r <= ' ' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" && u.Scheme != "file" {
		return nil, 0, errors.New("malformed URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	port := map[string]int{"http": 80, "https": 443, "ftp": 21, "ftps": 990}[u.Scheme]
	if v := u.Port(); v != "" {
		if port, err = strconv.Atoi(v); err != nil || port < 0 || port > 65535 {
			return nil, 0, errors.New("port number was not a decimal number between 0 and 65535")
		}
	}
	return u, port, nil
}

// perform answers r and records it. Only an address in the outside world is ever fetched, by the honeypot's Fetcher and
// if that agrees; without one the network fails. took is how long the client was kept waiting for the failure.
func perform(ctx context.Context, p *shell.Proc, r request) (a reply, e netErr, took time.Duration) {
	if r.unix != "" {
		c, err := joinUnix(ctx, p, r.unix)
		if err != nil {
			return a, refused, 0
		}
		a, e = ask(ctx, p, c, r.here())
		return a, e, 0
	}
	ctx = context.WithValue(ctx, clientKey{}, true)
	outcome, sum, size := "answered here", "", int64(0)
	tried := "not fetched" // or by which rule not
	defer func() {
		if r.again && a.code == 0 { // the first try is in the log
			return
		}
		tool := self(p)
		record(p, event.Event{Kind: event.Download, URL: loot.Masked(r.raw), Method: r.method, Host: r.host, UserAgent: r.agent, File: r.file, SHA256: sum, Size: size,
			Data: map[string]any{"outcome": outcome, "tool": tool, "args": clip(loot.Masked(clip(strings.Join(p.Args, " "), 16<<10)), 4096)}})
	}()
	if r.socks != nil {
		start := p.Now()
		c, addr, e := r.bySocks(ctx, p, &a)
		if e != fine {
			outcome = pick(e == noSocks, "the proxy refused", "no proxy")
			return a, e, max(p.Now().Sub(start), time.Millisecond)
		}
		if addr.IsValid() && locate(p, addr) != outside {
			a, e = ask(ctx, p, c, r.here())
			a.at = addr
			return a, e, p.Now().Sub(start)
		}
		_ = c.Close() // what is outside looks the same whichever of the machines asks
	}
	held := r.via == nil && r.socks == nil && walled(p, r.host, r.port)
	if x, ok := firstLook(p, r.method, r.u, r.agent); ok && !held {
		pause(ctx, p, 90*time.Millisecond)
		return x, fine, 0
	}
	if x, ok := k8sRelease(p, r.u); ok && !held {
		size = int64(x.came())
		pause(ctx, p, 400*time.Millisecond)
		if r.method == http.MethodHead {
			x.body, x.program = nil, nil
		}
		return x, fine, 0
	}
	start := p.Now()
	account, fetch := bound(p, r.method, r.u, headerOf(r.lines), []byte(r.body))
	if fetch = fetch && !held; account && !held {
		most, cancel := ctx, func() {}
		if r.whole > 0 {
			most, cancel = context.WithTimeout(ctx, r.whole)
		}
		a, e = atAccount(most, p, r)
		late := most.Err() != nil && ctx.Err() == nil
		if cancel(); e == fine || late || accounts.Seller(r.host) != "" { // it had asked, and did not wait for the answer
			size = int64(len(a.body))
			if e != fine && accounts.Seller(r.host) == "" {
				outcome = "it broke off"
			}
			return a, pick(late && e != fine, timedOut, e), p.Now().Sub(start)
		} else if e != noName {
			outcome = "it broke off"
			return a, e, p.Now().Sub(start)
		}
		e = fine
	}
	addr, ok := found(ctx, p, r)
	if r.six && strings.EqualFold(r.host, "localhost") {
		if _, up := socketAt(p, netip.IPv6Loopback(), r.port, false); up {
			addr = netip.IPv6Loopback()
		}
	}
	if !ok && r.via == nil { // the proxy looks for the others
		outcome = "no such name"
		if !r.again {
			unnamed(p, self(p), r.method, r.u, headerOf(r.lines), []byte(r.body), int64(r.length()))
		}
		if r.socks != nil { // whose ssh has said yes before it looked for the name
			return a, empty, 0
		}
		d := patience(p, r.host, r.connect)
		pause(ctx, p, d)
		return a, noName, d
	}
	if addr.String() == "169.254.169.254" {
		tag(p, "cloud-metadata")
		if p.Deps.Machine.Story.AllBait() {
			q := &http.Request{Method: r.method, URL: r.u, Host: r.host, Header: headerOf(r.lines)}
			a, _ := accounts.Metadata(p.Deps.Machine, p.Now(), r.host, q)
			return pageReply(pageOf(a), r.method), fine, 0
		}
	}
	at, port := addr, r.port
	if r.via != nil {
		port, _ = strconv.Atoi(r.via.Port())
		if at, e = reach(ctx, p, r.via.Hostname(), port, r.connect); e != fine {
			outcome = "no proxy"
			return a, e, pick(e == refused, time.Millisecond, goneAfter)
		}
	}
	start = p.Now()
	if fetch && locate(p, addr) == outside && (r.via == nil || locate(p, at) == neighbour) { // the proxy gets out as far as the honeypot does
		if a, sum, outcome = fromOutside(ctx, p, r.method, r.u); a.code != 0 {
			size = int64(len(a.body))
			if len(r.files) > 0 && r.method != http.MethodGet {
				sendOff(ctx, p, r)
				a = thanks(r.method, a)
			}
			a = handed(p, self(p), r.method, r.u, headerOf(r.lines), []byte(r.body), int64(r.length()), true, a)
			return a, fine, p.Now().Sub(start)
		}
		tried = outcome
	} else if !fetch && p.Deps.Fetch != nil {
		tried = moreThanAsked
	}
	if r.via == nil {
		_, e = reach(ctx, p, at.String(), port, r.connect)
		took = p.Now().Sub(start)
	}
	switch e {
	case fine:
		c, e := join(ctx, p, at, port)
		if e == fine && r.via != nil && r.u.Scheme == "https" {
			if a.code = tunnel(ctx, p, c, r); a.code/100 != 2 {
				_ = c.Close()
				outcome = "the proxy refused"
				return a, noTunnel, 0
			}
		}
		if e == fine {
			var cancel context.CancelFunc = func() {}
			if r.whole > 0 {
				ctx, cancel = context.WithTimeout(ctx, r.whole)
			}
			defer cancel()
			if locate(p, at) == outside {
				outcome = insteadOf(tried, "answered here")
			}
			a, e = ask(ctx, p, c, r.here())
			took = p.Now().Sub(start)
		} else {
			outcome = insteadOf(tried, "refused")
		}
		a.at = addr
		return a, e, took
	case refused:
		outcome = insteadOf(tried, "refused")
	}
	if outcome == "answered here" {
		outcome = tried
	}
	if locate(p, addr) == outside && !r.again {
		handed(p, self(p), r.method, r.u, headerOf(r.lines), []byte(r.body), int64(r.length()), false, a)
	}
	return a, e, took
}

// bySocks connects to where r goes by way of its proxy.
func (r request) bySocks(ctx context.Context, p *shell.Proc, a *reply) (net.Conn, netip.Addr, netErr) {
	addr, _ := found(ctx, p, r)
	port, _ := strconv.Atoi(r.socks.Port())
	at, e := reach(ctx, p, r.socks.Hostname(), port, r.connect)
	if e != fine {
		return nil, addr, e
	}
	c, e := join(ctx, p, at, port)
	if e != fine {
		return nil, addr, e
	}
	if a.doubt = throughSocks(ctx, p, c, r.socks, r.host, addr, r.port, r.connect); a.doubt != "" {
		_ = c.Close()
		return nil, addr, pick(a.doubt == socksSilent, timedOut, noSocks)
	}
	return c, addr, fine
}

// moreThanAsked is said of a request that no Fetcher is asked about.
const moreThanAsked = "not fetched: it brings something, or has something of ours in it"

// insteadOf is an outcome that somebody saw where a rule kept a download from being made, which says so too.
func insteadOf(tried, seen string) string {
	if strings.HasPrefix(tried, "not fetched: ") {
		return seen + ", " + tried
	}
	return seen
}

// fromOutside fetches what an address in the outside world has, if the honeypot may: what the visitor sees is what came,
// be it that there is no such file. A question for the head alone fetches the whole, which is most likely asked for next
// and then is here. Without an answer the code is 0.
func fromOutside(ctx context.Context, p *shell.Proc, method string, u *url.URL) (a reply, sum, outcome string) {
	f := p.Deps.Fetch
	if f == nil || p.Sess == nil {
		return a, "", "not fetched"
	}
	back := shell.Idle(ctx)
	b, ctype, err := f.Fetch(ctx, p.Sess.Src.Addr(), u.String())
	back()
	if err != nil {
		var no interface{ Code() int }
		if errors.As(err, &no) {
			return reply{code: no.Code(), ctype: "text/html"}, "", svc.NotFetched(err)
		}
		return a, "", svc.NotFetched(err)
	}
	if p.Deps.Quarantine != nil {
		sum, _ = p.Deps.Quarantine.PutFor(p.Sess.Src.Addr(), b)
	}
	a = reply{code: 200, ctype: ctype, body: b, size: len(b)}
	if method == http.MethodHead {
		a.body = nil
	}
	return a, sum, "fetched"
}

// found is the address that a request goes to. A name that the resolver cannot answer for is learnt by fetching from
// it, where that is allowed: the download would come next anyway.
func found(ctx context.Context, p *shell.Proc, r request) (netip.Addr, bool) {
	if r.fixed.IsValid() {
		return r.fixed, true
	}
	a, err := resolve(p, r.host)
	if _, fetch := bound(p, r.method, r.u, headerOf(r.lines), []byte(r.body)); fetch && errors.Is(err, names.ErrUnreachable) && p.Deps.Fetch != nil && p.Sess != nil {
		back := shell.Idle(ctx)
		_, _, _ = p.Deps.Fetch.Fetch(ctx, p.Sess.Src.Addr(), r.u.String())
		back()
		a, err = resolve(p, r.host)
	}
	return a.First(), err == nil
}

// saveAll is save for an answer of which only the start was kept, or came: the file is as long as the server said it is,
// in the second case after about the time that so much takes.
func (a reply) saveAll(ctx context.Context, p *shell.Proc, file string, b []byte) error {
	switch {
	case a.huge > 0:
		return keepSized(p, file, b, int64(len(b)-len(a.body))+a.huge)
	case a.rest == 0:
		return a.keep(p, file, b)
	}
	pause(ctx, p, min(time.Duration(float64(a.rest)/1.1e8*float64(time.Second)), 9*time.Second))
	return keepSized(p, file, b, int64(len(b)+a.rest))
}

// more prints what comes after the body that was kept.
func (a reply) more(ctx context.Context, p *shell.Proc) bool {
	if a.huge == 0 {
		return true
	}
	f := vfs.Sized(a.body, a.huge)
	b := make([]byte, 64<<10)
	for off := int64(len(a.body)); off < a.huge && ctx.Err() == nil; {
		n, _ := f.ReadAt(b, off)
		if _, err := p.Stdout.Write(b[:n]); err != nil {
			return false
		}
		off += int64(n)
	}
	return ctx.Err() == nil
}

// save writes a download where the client was told to.
func save(p *shell.Proc, file string, b []byte) error {
	err := p.FS.WriteFile(p.Path(file), b, 0o644)
	if at, e := p.FS.Resolve(p.Path(file)); e == nil {
		p.FS.Overlay().Recorded(at) // with the download, or it is ours
	}
	return err
}

const wgetUsage = "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options."

func wget(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("O:,output-document q,quiet c,continue P:,directory-prefix t:,tries T:,timeout no-check-certificate U:,user-agent b,background o:,output-file a:,append-output i:,input-file nc,no-clobber N,timestamping r,recursive l:,level np,no-parent nv,no-verbose nd,no-directories nH,no-host-directories v,verbose d,debug S,server-response spider header: post-data: post-file: method: body-data: body-file: http-user: http-password: user: password: connect-timeout: read-timeout: dns-timeout: w:,wait waitretry: retry-connrefused limit-rate: no-proxy no-cache no-cookies load-cookies: save-cookies: keep-session-cookies referer: content-disposition trust-server-names max-redirect: A:,accept R:,reject D:,domains e:,execute m,mirror k,convert-links p,page-requisites E,adjust-extension H,span-hosts x,force-directories 4,inet4-only 6,inet6-only no-hsts show-progress progress: secure-protocol: ca-certificate: certificate: private-key: no-dns-cache no-config prefer-family: bind-address: restrict-file-names: unlink h,help V,version random-wait no-glob passive-ftp no-passive-ftp ftp-user: ftp-password: Q:,quota cut-dirs: protocol-directories tries-on: report-speed: https-only", wgetArgs(p.Args))
	switch {
	case bad != "":
		warn(p, "wget: %s '%s'\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
		return 2
	case o.has("V"):
		put(p, "GNU Wget 1.21.4 built on linux-gnu.\n\n-cares +digest -gpgme +https +ipv6 +iri +large-file -metalink +nls \n+ntlm +opie +psl +ssl/openssl \n\nCopyright (C) 2015 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later\n<http://www.gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n")
		return 0
	case o.has("h"):
		put(p, "GNU Wget 1.21.4, a non-interactive network retriever.\nUsage: wget [OPTION]... [URL]...\n\nMandatory arguments to long options are mandatory for short options too.\n\nStartup:\n  -V,  --version                   display the version of Wget and exit\n  -h,  --help                      print this help\n  -b,  --background                go to background after startup\n  -e,  --execute=COMMAND           execute a `.wgetrc'-style command\n\nLogging and input file:\n  -o,  --output-file=FILE          log messages to FILE\n  -q,  --quiet                     quiet (no output)\n  -i,  --input-file=FILE           download URLs found in local or external FILE\n\nDownload:\n  -t,  --tries=NUMBER              set number of retries to NUMBER (0 unlimits)\n  -O,  --output-document=FILE      write documents to FILE\n  -c,  --continue                  resume getting a partially-downloaded file\n  -T,  --timeout=SECONDS           set all timeout values to SECONDS\n\nHTTPS (SSL/TLS) options:\n       --no-check-certificate      don't validate the server's certificate\n\nEmail bug reports, questions, discussions to <bug-wget@gnu.org>\nand/or open issues at https://savannah.gnu.org/bugs/?func=additem&group=wget.\n")
		return 0
	}
	urls := o.args
	if f := o.get("i", ""); f != "" {
		b, err := p.FS.ReadFile(p.Path(f))
		if f == "-" {
			b, err = io.ReadAll(io.LimitReader(p.Stdin, 64<<10))
		}
		if err != nil {
			warn(p, "%s: No such file or directory\nNo URLs found in %[1]s.", clip(f, 4096))
			return 1
		}
		urls = append(urls, strings.Fields(clip(string(b), 64<<10))...)
	}
	if len(urls) == 0 {
		warn(p, "%s", wgetUsage)
		return 1
	}
	log := p.Stderr
	if o.has("b") {
		say(p, "Continuing in background, pid %d.\n%s", p.PID+1, pick(o.has("O") && o.has("q") || o.has("o"), "", "Output will be written to ‘wget-log’.\n"))
	}
	if o.has("q", "b", "o", "a") {
		log = io.Discard
	}
	status := 0
	for _, raw := range urls[:min(len(urls), maxURLs)] {
		if ctx.Err() != nil {
			return 130
		}
		if s := wgetOne(ctx, p, o, raw, log); s != 0 {
			status = s
		}
	}
	return status
}

// wgetArgs turns wget's two-letter options (-nc, -nv, -np, -nH, -nd) into long ones.
func wgetArgs(args []string) []string {
	out := slices.Clone(args)
	for i, a := range out {
		if len(a) == 3 && a[:2] == "-n" {
			out[i] = "-" + a
		}
	}
	return out
}

func wgetOne(ctx context.Context, p *shell.Proc, o *opts, raw string, log io.Writer) int {
	note := func(f string, a ...any) { _, _ = fmt.Fprintf(log, f, a...) }
	brief := o.has("nv")
	stamp := func() string { return p.Now().UTC().Format("2006-01-02 15:04:05") }
	if scheme, _, ok := strings.Cut(raw, "://"); ok && !slices.Contains([]string{"http", "https", "ftp", "ftps"}, strings.ToLower(scheme)) {
		note("%s: Unsupported scheme ‘%s’.\n", clip(raw, 4096), clip(scheme, 40))
		return 1
	}
	u, port, err := parseURL(raw)
	if err != nil {
		note("%s: %s.\n", clip(raw, 4096), pick(strings.Contains(err.Error(), "port"), "Bad port number", "Invalid host name"))
		return 1
	}
	out, stdout := o.get("O", ""), false
	if out == "-" {
		out, stdout = "", true
	} else if out == "" {
		if out = path.Base(u.Path); out == "/" || out == "." || strings.HasSuffix(u.Path, "/") {
			out = "index.html"
		}
		if u.RawQuery != "" {
			out += "?" + u.RawQuery
		}
		out = path.Join(o.get("P", ""), clip(out, 236))
		if exists(p, out) && !o.has("c", "N") {
			if o.has("nc") {
				note("File ‘%s’ already there; not retrieving.\n\n", out)
				return 0
			}
			for i := 1; i < 1000; i++ {
				if n := fmt.Sprintf("%s.%d", out, i); !exists(p, n) {
					out = n
					break
				}
			}
		}
	} else if err := save(p, out, nil); err != nil { // wget opens -O before it asks
		note("%s: %s\n", clip(out, 4096), vfs.Errno(err))
		return 1
	}
	secs := func(k string) time.Duration {
		v, err := strconv.ParseFloat(o.get(k, "0"), 64)
		if err != nil || !(v > 0) {
			return 0
		}
		return time.Duration(min(v, 3600) * float64(time.Second))
	}
	if u.Path == "" {
		u.Path = "/"
	}
	r := request{raw: clip(raw, 8192), u: u, host: u.Hostname(), port: port, method: "GET", agent: clip(o.get("U", "Wget/1.21.4"), 1024), file: out, body: clip(o.get("post-data", o.get("body-data", "")), maxPost), connect: secs("T"), whole: secs("read-timeout"), insecure: o.has("no-check-certificate"), roots: pemFile(p, o.get("ca-certificate", "")), pair: append(pemFile(p, o.get("certificate", "")), pemFile(p, o.get("private-key", ""))...)}
	if c := secs("connect-timeout"); c > 0 {
		r.connect = c
	}
	r.via = proxyFor(p, "", u)
	if o.has("post-data", "post-file") {
		r.method = "POST"
	} else if o.has("spider") {
		r.method = "HEAD"
	}
	r.method = clip(strings.ToUpper(strings.Join(strings.Fields(o.get("method", r.method)), "")), 32)
	if f := cmp.Or(o.get("post-file", ""), o.get("body-file", "")); f != "" {
		r.sending.whole = accounts.Seller(r.host) != ""
		done, ok := roomFor(ctx, p, bodySize(p, &opts{seq: [][2]string{{"T", f}}}, r.most()))
		if !ok {
			return 137
		}
		defer done()
		b, err := r.attach(p, f)
		if err != nil {
			note("BODY data file ‘%s’ missing: %s\n", clip(f, 4096), vfs.Errno(err))
			return 3
		}
		r.body = b
	}
	if o.has("spider") && !brief {
		note("Spider mode enabled. Check if remote file exists.\n")
	}
	user := cmp.Or(o.get("user", ""), o.get("http-user", ""), u.User.Username())
	login, asked := false, ""
	hops, limit := 0, o.num("max-redirect", 20, 0, 1000)
again:
	r.lines = wgetHeader(o, r, pick(login, user+":"+o.get("password", o.get("http-password", "")), ""))
	if !brief {
		note("--%s--  %s\n", stamp(), u)
	}
	addr, ok := found(ctx, p, r)
	literal := ok && addr.String() == strings.Trim(r.host, "[]")
	target := fmt.Sprintf("%s:%d", r.host, port)
	if !literal && r.via == nil {
		target = fmt.Sprintf("%s (%s)|%s|:%d", r.host, r.host, addr, port)
		if !brief && r.host != asked {
			asked = r.host
			note("Resolving %s (%s)... ", r.host, r.host)
			note("%s", pick(ok, addr.String()+"\n", "failed: "+unresolved(p, r.host)+".\n"))
		}
	}
	if r.via != nil {
		ok, target = true, r.via.Host
	}
	if ok && !brief {
		note("Connecting to %s... ", target)
	}
	tries := o.num("t", 20, 0, 1<<20)
	if _, busy := p.Stderr.(interface{ Under() io.Writer }); busy { // busybox gives up at once
		tries = 1
	}
	var a reply
	var e netErr
	connected := "connected.\n"
	for n := 1; ; n++ {
		a, e, _ = perform(ctx, p, r)
		if ctx.Err() != nil {
			return 130
		}
		if e == distrusted || e == fine && a.doubt != "" && !brief {
			name := pick(e == fine, "WARNING", "ERROR")
			if note("%s", connected); a.doubt != "name" {
				note("%s: cannot verify %s's certificate, issued by ‘%s’:\n  %s\n", name, r.host, a.tls.PeerCertificates[0].Issuer, map[string]string{"self-signed certificate": "Self-signed certificate encountered.", "certificate has expired": "Issued certificate has expired."}[a.doubt]+pick(strings.HasPrefix(a.doubt, "unable"), "Unable to locally verify the issuer's authority.", ""))
			}
			if a.tls.PeerCertificates[0].VerifyHostname(strings.Trim(r.host, "[]")) != nil {
				if x := a.tls.PeerCertificates[0]; len(x.DNSNames)+len(x.IPAddresses) > 0 {
					note("    %s: no certificate subject alternative name matches\n\trequested host name ‘%s’.\n", name, r.host)
				} else {
					note("    %s: certificate common name ‘%s’ doesn't match requested host name ‘%s’.\n", name, x.Subject.CommonName, r.host)
				}
			}
			connected = ""
		}
		if e != timedOut && e != reset && e != empty || n >= 3 || tries > 0 && n >= tries { // three is what anybody waits for
			break
		}
		r.again = true
		if !brief {
			note("%s\nRetrying.\n\n", pick(e == timedOut, "failed: Connection timed out.", "connected.\nHTTP request sent, awaiting response... "+pick(e == empty, "No data received.", "Read error (Connection reset by peer) in headers.")))
			if !pause(ctx, p, time.Duration(n)*time.Second) {
				return 130
			}
			note("--%s--  (try:%2d)  %s\nConnecting to %s... ", stamp(), n+1, u, target)
		}
	}
	switch e {
	case fine:
	case noName:
		note("wget: unable to resolve host address ‘%s’\n", r.host)
		return 4
	case refused:
		note("failed: Connection refused.\n")
		return 4
	case unreachable:
		note("failed: No route to host.\n")
		return 4
	case timedOut:
		note("failed: Connection timed out.\nGiving up.\n\n")
		return 4
	case empty:
		note("connected.\nHTTP request sent, awaiting response... No data received.\nGiving up.\n\n")
		return 4
	case notTLS:
		note("connected.\nOpenSSL: error:0A00010B:SSL routines::wrong version number\nUnable to establish SSL connection.\n")
		return 4
	case distrusted:
		note("To connect to %s insecurely, use `--no-check-certificate'.\n", r.host)
		return 5
	case noTunnel:
		note("connected.\nProxy tunneling failed: %sUnable to establish SSL connection.\n", http.StatusText(a.code))
		return 4
	case reset:
		if u.Scheme == "https" {
			note("connected.\nUnable to establish SSL connection.\n")
			return 4
		}
		note("connected.\nHTTP request sent, awaiting response... Read error (Connection reset by peer) in headers.\nGiving up.\n\n")
		return 4
	}
	if !brief {
		note("%sHTTP request sent, awaiting response... ", connected)
		switch {
		case o.has("S"):
			note("\n  %s\n", strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(a.head(p, false), "\r", "")), "\n", "\n  "))
		case a.old:
			note("200 No headers, assuming HTTP/0.9\n")
		default:
			note("%d %s\n", a.code, a.status())
		}
	}
	if to := a.header.Get("Location"); a.code/100 == 3 && a.code != 304 && to != "" {
		note("Location: %s [following]\n", clip(to, 4096))
		next, err := r.u.Parse(to)
		if err != nil || next.Scheme != "http" && next.Scheme != "https" {
			note("%s: Unsupported scheme.\n", clip(to, 4096))
			return 1
		}
		if hops++; hops > limit {
			note("%d redirections exceeded.\n", limit)
			return 8
		}
		if next.Path == "" {
			next.Path = "/"
		}
		_, port, _ = parseURL(next.String())
		u, r.u, r.host, r.port, r.raw = next, next, next.Hostname(), port, clip(next.String(), 8192)
		if r.method == "POST" && a.code < 307 {
			r.method, r.body, r.sending = "GET", "", sending{}
		}
		goto again
	}
	if a.code == 401 && user != "" && !login && strings.HasPrefix(a.header.Get("WWW-Authenticate"), "Basic") {
		login = true
		if !brief {
			note("Authentication selected: %s\n", clip(a.header.Get("WWW-Authenticate"), 500))
		}
		goto again
	}
	switch {
	case a.code == 401:
		note("\nUsername/Password Authentication Failed.\n")
		return 6
	case a.code >= 400 && o.has("spider"):
		note("Remote file does not exist -- broken link!!!\n\n")
		return 8
	case a.code >= 400:
		note("%s ERROR %d: %s.\n\n", stamp(), a.code, a.status())
		return 8
	}
	n, known := a.length()
	ctype := strings.TrimSpace(strings.SplitN(a.ctype, ";", 2)[0])
	size := pick(known, strconv.Itoa(n), "unspecified")
	if n >= 1024 && known {
		size += " (" + human(int64(n)) + ")"
	}
	if ctype != "" {
		size += " [" + ctype + "]"
	}
	if !brief {
		note("Length: %s\n", size)
	}
	if o.has("spider") {
		note("%s", pick(ctype == "text/html", "Remote file exists and could contain further links,\nbut recursion is disabled -- not retrieving.\n\n", "Remote file exists.\n\n"))
		return 0
	}
	if stdout {
		if !brief {
			note("Saving to: ‘STDOUT’\n%s", pick(p.IsTTY(2), "\n", ""))
		}
		if !put(p, string(a.body)) || !a.more(ctx, p) {
			return 3
		}
	} else {
		if d := o.get("P", ""); d != "" {
			_ = p.FS.MkdirAll(p.Path(d), 0o755)
		}
		if err := a.saveAll(ctx, p, out, a.body); err != nil {
			note("%s: %s\n\nCannot write to ‘%[1]s’ (%[2]s).\n", out, vfs.Errno(err))
			return 3
		}
		if !brief {
			note("Saving to: ‘%s’\n\n", out)
		}
	}
	name := pick(stdout, "-", out)
	took, tick := 0.02, "0.02s"
	if a.rest > 0 {
		took = float64(n) / 1.1e8
		tick = pick(took < 60, fmt.Sprintf("%.2gs", took), fmt.Sprintf("%dm %ds", int(took)/60, int(took)%60))
	} else if a.at.IsValid() { // it came from this machine
		took, tick = 0.0000011+float64(n)/2.1e9, "0s"
	}
	rate := wgetRate(float64(n) / took)
	total := pick(known, fmt.Sprintf("%d/%d", n, n), strconv.Itoa(n))
	switch {
	case brief:
		note("%s URL:%s [%s] -> \"%s\" [%d]\n", stamp(), u, total, name, hops+1)
		return 0
	case p.IsTTY(2):
		note("\r%-20s%s %7s  --.-KB/s    in %-6s \n\n", clip(path.Base(name), 19), pick(known, "100%[===================>]", "    [ <=>                ]"), human(int64(n)), tick)
	default:
		for k := 0; k == 0 || k < n && k < 64*50<<10; k += 50 << 10 {
			dots := min(50, (n-k+1023)/1024)
			var b strings.Builder
			for i := range 50 {
				if i%10 == 0 {
					b.WriteByte(' ')
				}
				b.WriteByte(pick(i < dots, byte('.'), ' '))
			}
			short := strings.NewReplacer(" ", "", "B/s", "").Replace(rate)
			if last := k+50<<10 >= n; last {
				short += "=" + tick
			}
			note("%6dK%s %s %4s\n", k>>10, b.String(), pick(known, fmt.Sprintf("%3d%%", min(100, (k+50<<10)*100/max(n, 1))), "    "), short)
		}
		note("\n")
	}
	note("%s (%s) - %s [%s]\n\n", stamp(), rate, pick(stdout, "written to stdout", "‘"+out+"’ saved"), total)
	return 0
}

// wgetRate is a speed as wget writes it: three digits and a unit.
func wgetRate(v float64) string {
	units := []string{"B/s", "KB/s", "MB/s", "GB/s"}
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf(pick(v >= 99.95, "%.0f ", pick(v >= 9.995, "%.1f ", "%.2f ")), v) + units[i]
}

// wgetHeader is the header wget sends, in its order.
func wgetHeader(o *opts, r request, login string) []string {
	l := []string{"Host: " + r.u.Host, "User-Agent: " + r.agent, "Accept: */*", "Accept-Encoding: identity", "Connection: Keep-Alive"}
	if v := o.get("referer", ""); v != "" {
		l = slices.Insert(l, 1, "Referer: "+clip(v, 4096))
	}
	if login != "" {
		l = slices.Insert(l, len(l)-1, "Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(clip(login, 4096))))
	}
	if r.body != "" || r.method == "POST" {
		l = append(l, "Content-Type: application/x-www-form-urlencoded", "Content-Length: "+strconv.Itoa(r.length()))
	}
	for _, h := range o.all("header") {
		k, _, ok := strings.Cut(clip(h, 8192), ":")
		if !ok {
			continue
		}
		at := slices.IndexFunc(l, func(x string) bool {
			return len(x) > len(k) && x[len(k)] == ':' && strings.EqualFold(x[:len(k)], k)
		})
		if at < 0 {
			at, l = len(l), append(l, "")
		}
		l[at] = strings.NewReplacer("\r", "", "\n", "").Replace(clip(h, 8192))
	}
	return l
}

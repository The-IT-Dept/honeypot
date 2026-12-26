package sys

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { bin(curl, "curl") }

const curlSpec = "mail-from: mail-rcpt: mail-auth: mail-rcpt-allowfails ssl ssl-reqd login-options: crlf o:,output O,remote-name J,remote-header-name s,silent S,show-error L,location k,insecure f,fail X:,request H:,header d:,data,data-ascii data-raw: data-binary: data-urlencode: json: F:,form form-string: " +
	"A:,user-agent e:,referer b:,cookie c:,cookie-jar u:,user U:,proxy-user x:,proxy m:,max-time connect-timeout: I,head i,include v,verbose w:,write-out retry: retry-delay: retry-max-time: retry-connrefused retry-all-errors G,get T:,upload-file r:,range C:,continue-at " +
	"z:,time-cond 4,ipv4 6,ipv6 g,globoff n,netrc N,no-buffer q,disable K:,config D:,dump-header E:,cert key: cacert: capath: compressed create-dirs output-dir: url: fail-with-body fail-early resolve: connect-to: interface: limit-rate: max-redirs: " +
	"socks5: socks5-hostname: socks4: socks4a: preproxy: proto: proto-default: proto-redir: tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 http1.1 http1.0,0 http2 http2-prior-knowledge http3 1,one 2,two 3,three help h V,version Z,parallel #,progress-bar no-progress-meter unix-socket: abstract-unix-socket: " +
	"doh-url: doh-insecure dns-servers: ciphers: tls-max: a,append l,list-only B,use-ascii j,junk-session-cookies p,proxytunnel P:,ftp-port Q:,quote R,remote-time t:,telnet-option y:,speed-time Y:,speed-limit keepalive-time: no-keepalive no-alpn no-sessionid path-as-is stderr: trace: trace-ascii: trace-time ssl ssl-reqd ssl-no-revoke basic digest ntlm negotiate anyauth oauth2-bearer: aws-sigv4: location-trusted post301 post302 post303 raw remote-name-all tcp-nodelay tcp-fastopen tr-encoding variable: noproxy: haproxy-protocol max-filesize: rate: remove-on-error skip-existing no-clobber etag-save: etag-compare: styled-output"

const curlHelp = "Usage: curl [options...] <url>\n -d, --data <data>          HTTP POST data\n -f, --fail                 Fail fast with no output on HTTP errors\n -h, --help <category>      Get help for commands\n -i, --include              Include response headers in output\n -o, --output <file>        Write to file instead of stdout\n -O, --remote-name          Write output to file named as remote file\n -s, --silent               Silent mode\n -T, --upload-file <file>   Transfer local FILE to destination\n -u, --user <user:password> Server user and password\n -A, --user-agent <name>    Send User-Agent <name> to server\n -v, --verbose              Make the operation more talkative\n -V, --version              Show version number and quit\n\nThis is not the full help, this menu is stripped into categories.\nUse \"--help category\" to get an overview of all categories.\nFor all options use the manual or \"--help all\".\n"

// curlVersion is that of the machine's own, or of the one that apk brings.
func curlVersion(p *shell.Proc) string {
	if box.Of(p.Deps) != nil && exists(p, "/etc/alpine-release") {
		return "8.24.0"
	}
	return "8.5.0"
}

func curl(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt(curlSpec, p.Args)
	switch {
	case bad != "":
		warn(p, "curl: option %s: %s\ncurl: try 'curl --help' or 'curl --manual' for more information", clip(bad, 200), pick(len(bad) > 1 && len(p.Args) > 0 && p.Args[len(p.Args)-1] == bad && strings.Contains(curlSpec, strings.TrimLeft(bad, "-")+":"), "requires parameter", "is unknown"))
		return 2
	case o.has("V") && curlVersion(p) != "8.5.0":
		put(p, "curl "+curlVersion(p)+" (x86_64-alpine-linux-musl) libcurl/8.24.0 OpenSSL/3.5.10 zlib/1.4 brotli/1.2.1 zstd/1.6.0 c-ares/1.34.9 libidn2/2.3.8 libpsl/0.21.5 nghttp2/1.71.0\nRelease-Date: 2026-12-09\nProtocols: dict file ftp ftps gopher gophers http https imap imaps ipfs ipns mqtt mqtts pop3 pop3s rtsp smtp smtps telnet tftp ws wss\nFeatures: alt-svc AsynchDNS brotli HSTS HTTP2 HTTPS-proxy IDN IPv6 Largefile libz PSL SSL threadsafe TLS-SRP UnixSockets zstd\n")
		return 0
	case o.has("V"):
		put(p, "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 zstd/1.5.5 libidn2/2.3.7 libpsl/0.21.2 (+libidn2/2.3.7) libssh/0.10.6/openssl/zlib nghttp2/1.59.0 librtmp/2.3 OpenLDAP/2.6.7\nRelease-Date: 2023-12-06, security patched: 8.5.0-2ubuntu10.6\nProtocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp\nFeatures: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM PSL SPNEGO SSL threadsafe TLS-SRP UnixSockets zstd\n")
		return 0
	case o.has("help", "h"):
		put(p, curlHelp)
		return 0
	}
	urls := append(o.all("url"), o.args...)
	if len(urls) == 0 {
		if len(p.Args) > 0 {
			warn(p, "curl: (2) no URL specified")
		}
		warn(p, "curl: try 'curl --help' or 'curl --manual' for more information")
		return 2
	}
	outs := o.all("o")
	status := 0
	for i, raw := range urls[:min(len(urls), maxURLs)] {
		if ctx.Err() != nil {
			return 130
		}
		out := ""
		if i < len(outs) {
			out = outs[i]
		}
		if status = curlOne(ctx, p, o, raw, out); status != 0 && o.has("fail-early") {
			break
		}
	}
	return status
}

// meter is curl's progress table on standard error, and noProgress its first row.
const (
	meter      = "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n"
	noProgress = "\r  0     0    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0"
)

// bodySize is about how much of the files that a request sends will be held at once.
func bodySize(p *shell.Proc, o *opts, most int) (n int64) {
	for _, x := range o.seq {
		_, f, ok := strings.Cut(x[1], "@")
		if x[0] == "T" {
			f, ok = x[1], true
		}
		if i, err := p.FS.Stat(p.Path(f)); ok && err == nil {
			if i.Size == vfs.Measured {
				n += i.Len()
			}
			n = min(n+max(i.Size, 0), int64(most))
		}
	}
	return n
}

// curlBody is what -d, -F, -T and their like send. bad is the file that cannot be read.
func curlBody(p *shell.Proc, o *opts, s *sending) (body, ctype, bad string) {
	read := func(f string) (string, bool) {
		if f == "-" {
			return string(readAll(p.Stdin, int64(s.most()))), true
		}
		b, err := s.attach(p, f)
		return b, err == nil
	}
	var parts, form []string
	mark := strings.Repeat("-", 24) + p.Deps.Machine.Seed.Hex("curl/"+strconv.FormatInt(p.Now().UnixNano(), 10), 22)
	for _, x := range o.seq {
		k, v := x[0], x[1]
		switch k {
		case "d", "data-binary", "json":
			if f, ok := strings.CutPrefix(v, "@"); ok {
				if v, ok = read(f); !ok {
					return "", "", f
				}
				if k == "d" {
					v = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(v)
				}
			}
			if k == "json" {
				ctype = "application/json"
				if len(parts) > 0 {
					parts[len(parts)-1] += v
					continue
				}
			}
			parts = append(parts, v)
		case "data-raw":
			parts = append(parts, v)
		case "data-urlencode":
			n, val, ok := strings.Cut(v, "=")
			if !ok {
				n, val = "", v
			}
			if n != "" {
				n += "="
			}
			parts = append(parts, n+strings.ReplaceAll(url.QueryEscape(val), "+", "%20"))
		case "F", "form-string":
			n, val, _ := strings.Cut(v, "=")
			h := fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=%q", mark, n)
			if f, ok := strings.CutPrefix(val, "@"); ok && k == "F" {
				f, _, _ = strings.Cut(f, ";")
				if val, ok = read(f); !ok {
					return "", "", f
				}
				h += fmt.Sprintf("; filename=%q\r\nContent-Type: application/octet-stream", path.Base(f))
			}
			form = append(form, h+"\r\n\r\n"+val+"\r\n")
		}
	}
	if len(form) > 0 {
		body, ctype = strings.Join(form, "")+"--"+mark+"--\r\n", "multipart/form-data; boundary="+mark
	} else if len(parts) > 0 {
		body, ctype = strings.Join(parts, "&"), cmp.Or(ctype, "application/x-www-form-urlencoded")
	}
	if n := len(body) - s.most(); n > 0 {
		body, s.more = body[:s.most()], s.more+int64(n)
	}
	return body, ctype, ""
}

const maxPost = 1 << 20

// curlHeader is the header curl sends, in its order. An -H replaces the line it names, and one with no value takes it
// away.
func curlHeader(o *opts, r *request, ctype string) (l []string) {
	own := map[string]string{}
	var more []string
	for _, h := range o.all("H") {
		h = strings.NewReplacer("\r", "", "\n", "").Replace(clip(h, 8192))
		k, v, ok := strings.Cut(h, ":")
		if k = strings.ToLower(strings.TrimSpace(k)); !ok {
			if n, ok := strings.CutSuffix(h, ";"); ok {
				more = append(more, n+":")
			}
			continue
		}
		own[k] = strings.TrimSpace(v)
		if own[k] != "" && k != "host" && k != "user-agent" {
			more = append(more, h)
		}
	}
	add := func(k, v string) {
		if x, ok := own[strings.ToLower(k)]; ok && (k != "Host" && k != "User-Agent" || x == "") {
			return
		} else if ok {
			v = x
		}
		if v != "" {
			l = append(l, k+": "+v)
		}
	}
	add("Host", r.u.Host)
	if u := o.get("u", ""); u != "" {
		add("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(clip(u, 4096))))
	} else if t := o.get("oauth2-bearer", ""); t != "" {
		add("Authorization", "Bearer "+clip(t, 8192))
	}
	if v := o.get("r", ""); v != "" {
		add("Range", "bytes="+clip(v, 200))
	}
	if add("User-Agent", r.agent); own["user-agent"] != "" {
		r.agent = own["user-agent"]
	}
	add("Accept", pick(o.has("json"), "application/json", "*/*"))
	if o.has("compressed") {
		add("Accept-Encoding", "deflate, gzip, br, zstd")
	}
	add("Referer", clip(o.get("e", ""), 4096))
	if c := o.get("b", ""); strings.Contains(c, "=") {
		add("Cookie", clip(c, 8192))
	}
	l = append(l, more...)
	if r.body != "" || r.method == "POST" || r.method == "PUT" {
		add("Content-Length", strconv.Itoa(r.length()))
		add("Content-Type", ctype)
	}
	for i := range l {
		l[i] = strings.NewReplacer("\r", "", "\n", "").Replace(l[i])
	}
	return l
}

// curlFlags are the options that shape how curl reports.
type curlFlags struct{ quiet, bar, rows, verbose, data bool }

func curlOne(ctx context.Context, p *shell.Proc, o *opts, raw, out string) int {
	at := p.Now()
	var r request
	var a reply
	hops := 0
	quiet := o.has("s")
	complain := func(code int, f string, x ...any) int {
		if !quiet || o.has("S") {
			warn(p, "curl: (%d) "+f, append([]any{code}, x...)...)
		}
		if w := o.get("w", ""); w != "" {
			writeOut(p, w, raw, a, r, a.came(), code, hops, p.Now().Sub(at))
		}
		return code
	}
	if scheme, _, ok := strings.Cut(raw, "://"); ok && !slices.Contains([]string{"http", "https", "ftp", "ftps", "file", "tftp", "sftp", "scp", "smtp", "smtps", "telnet", "dict", "gopher", "ldap", "smb"}, strings.ToLower(scheme)) {
		return complain(1, "Protocol \"%s\" not supported or disabled in libcurl", clip(scheme, 40))
	}
	u, port, err := parseURL(raw)
	if err != nil {
		return complain(3, "URL rejected: %s", pick(strings.Contains(err.Error(), "port"), "Port number was not a decimal number between 0 and 65535", "Malformed input to a URL function"))
	}
	if u.Scheme == "smtp" || u.Scheme == "smtps" {
		return curlMail(ctx, p, o, u, complain)
	}
	if o.has("O", "remote-name-all") && out == "" {
		if out = path.Base(u.Path); out == "/" || out == "." {
			return complain(23, "Failed to extract a filename from the URL to use for storage!")
		}
	}
	if d := o.get("output-dir", ""); d != "" && out != "" && out != "-" {
		out = path.Join(d, out)
	}
	if u.Scheme == "file" {
		b, err := p.FS.ReadFile(u.Path)
		if err != nil {
			return complain(37, "Couldn't open file %s", clip(u.Path, 4096))
		}
		if out != "" && out != "-" {
			if save(p, out, b) != nil {
				return complain(23, "Failure writing output to destination")
			}
			return 0
		}
		put(p, string(b))
		return 0
	}
	secs := func(k string) time.Duration {
		v, err := strconv.ParseFloat(o.get(k, "0"), 64)
		if err != nil || !(v > 0) {
			return 0
		}
		return time.Duration(min(v, 3600) * float64(time.Second))
	}
	r = request{raw: clip(raw, 8192), u: u, host: u.Hostname(), port: port, method: "GET", agent: clip(o.get("A", "curl/"+curlVersion(p)), 1024), file: out, unix: o.get("unix-socket", ""), insecure: o.has("k"), roots: pemFile(p, o.get("cacert", "")), cafile: o.get("cacert", ""), pair: append(pemFile(p, o.get("E", "")), pemFile(p, o.get("key", ""))...), six: !o.has("4"), first: o.has("http1.1", "http1.0", "0"), whole: secs("m"), connect: secs("connect-timeout")}
	r.sending.whole = accounts.Seller(r.host) != ""
	done, ok := roomFor(ctx, p, bodySize(p, o, r.most()))
	if !ok {
		return 137
	}
	defer done()
	body, ctype, bad := curlBody(p, o, &r.sending)
	if bad != "" {
		return complain(26, "Failed to open/read local data from file/application")
	}
	switch {
	case o.has("G") && body != "":
		u.RawQuery = strings.TrimPrefix(u.RawQuery+"&"+strings.ReplaceAll(body, " ", "%20"), "&")
	case ctype != "":
		r.method, r.body = "POST", body
	}
	if o.has("I") {
		r.method = "HEAD"
	}
	if f := o.get("T", ""); f != "" {
		b, err := "", error(nil)
		if f == "-" || f == "." {
			b = string(readAll(p.Stdin, maxPost))
		} else {
			b, err = r.attach(p, f)
		}
		if err != nil {
			return complain(26, "Failed to open/read local data from file/application")
		}
		r.method, r.body, ctype = "PUT", b, ""
		if strings.HasSuffix(u.Path, "/") {
			u.Path += path.Base(f)
		}
	}
	r.method = clip(strings.ToUpper(strings.Join(strings.Fields(o.get("X", r.method)), "")), 32)
	whole := r.whole > 0 && (r.connect == 0 || r.whole < r.connect)
	if whole {
		r.connect = r.whole
	}
	v := curlFlags{quiet: quiet, bar: !quiet && (out != "" && out != "-" || !p.IsTTY(1)) && !o.has("no-progress-meter"), verbose: o.has("v")}
	v.rows, v.data = v.bar && !o.has("#"), v.verbose && (out != "" && out != "-" || !p.IsTTY(1))
	note := func(f string, x ...any) {
		if v.verbose {
			warn(p, f, x...)
		}
	}
	row := func(s string) {
		if v.rows {
			_, _ = io.WriteString(p.Stderr, s)
		}
	}
	if len(r.files) > 0 && v.rows {
		r.tick = func(done, all int64, took time.Duration) { row(curlRow(done, all, took)) }
	}

	heads, limit := "", o.num("max-redirs", 50, -1, 1000)
	for ; ; hops++ {
		r.lines = curlHeader(o, &r, ctype)
		if v := o.get("aws-sigv4", ""); v != "" {
			signLike(p, &r, v, o.get("u", ""))
		}
		if r.via, r.socks = nil, socksOf(p, o, r.u); r.socks == nil {
			r.via = proxyFor(p, o.get("x", ""), r.u)
		}
		if r.fixed, r.port = whereTold(p, o, r.host, r.port); hops == 0 {
			for _, l := range toldOf(o) {
				note("%s", l)
			}
		}
		addr, ok := found(ctx, p, r)
		host, port := r.host, r.port // what it connects to
		by := r.proxy()
		if by != nil {
			host = by.Hostname()
			port, _ = strconv.Atoi(by.Port())
			addr, ok = lookup(p, host)
		}
		if r.fixed.IsValid() && !strings.EqualFold(r.fixed.String(), host) && o.has("resolve") {
			note("* Hostname %s was found in DNS cache", host)
		} else if ok && v.verbose && hops == 0 && r.unix == "" && addr.String() != strings.Trim(host, "[]") {
			six, four := addresses(p, host, addr)
			note("* Host %s:%d was resolved.\n* IPv6: %s\n* IPv4: %s", host, port, pick(strings.EqualFold(host, "localhost"), "::1", six), four)
		}
		if hops == 0 {
			row(meter + noProgress)
		}
		var e netErr
		var took time.Duration
		a, e, took = perform(ctx, p, r)
		if ctx.Err() != nil {
			return 130
		}
		if a.tls != nil && !r.first && (accounts.Seller(r.host) != "" || slices.Contains(secondly, r.host)) {
			a.second()
		}
		if v.verbose {
			curlTrace(p, v, r, a, e, addr, ok, hops, int(took.Milliseconds()))
		}
		if e != fine {
			if e == unreachable || e == timedOut || e == reset {
				row(fmt.Sprintf("\r  0     0    0     0    0     0      0      0 --:--:--  0:00:%02d --:--:--     0", int(took.Seconds())%60))
			} else if e != noName && !v.verbose {
				row(noProgress)
			}
			if e != noName && (v.rows && !v.verbose) {
				row("\n")
			}
			ms := int(took.Milliseconds())
			switch e {
			case noName:
				return complain(pick(by != nil, 5, 6), "Could not resolve %s: %s", pick(by != nil, "proxy", "host"), host)
			case noSocks:
				return complain(97, "%s", a.doubt)
			case noTunnel:
				return complain(56, "CONNECT tunnel failed, response %d", a.code)
			case timedOut:
				if whole && a.at.IsValid() {
					return complain(28, "Operation timed out after %d milliseconds with 0 bytes received", ms)
				} else if whole {
					return complain(28, "Connection timed out after %d milliseconds", ms)
				}
				if r.connect == 0 || r.connect > took { // it was the kernel that gave up
					return complain(28, "Failed to connect to %s port %d after %d ms: Couldn't connect to server", host, port, ms)
				}
				return complain(28, "Failed to connect to %s port %d after %d ms: Timeout was reached", host, port, ms)
			case reset:
				if r.u.Scheme == "https" {
					return complain(35, "OpenSSL SSL_connect: Connection reset by peer in connection to %s:%d ", r.host, r.port)
				}
				return complain(56, "Recv failure: Connection reset by peer")
			case empty:
				return complain(52, "Empty reply from server")
			case notTLS:
				return complain(35, "OpenSSL/3.0.13: error:0A00010B:SSL routines::wrong version number")
			case distrusted:
				const more = "\nMore details here: https://curl.se/docs/sslcerts.html\n\ncurl failed to verify the legitimacy of the server and therefore could not\nestablish a secure connection to it. To learn more about this situation and\nhow to fix it, please visit the web page mentioned above."
				if a.doubt == "name" {
					return complain(60, "SSL: no alternative certificate subject name matches target host name '%s'"+more, r.host)
				}
				return complain(60, "SSL certificate problem: %s"+more, a.doubt)
			}
			if r.unix != "" {
				return complain(7, "Failed to connect to %s port %d after 0 ms: Couldn't connect to server", r.host, r.port)
			}
			return complain(7, "Failed to connect to %s port %d after %d ms: Couldn't connect to server", host, port, ms)
		}
		if a.old {
			row(noProgress + "\n")
			return complain(1, "Received HTTP/0.9 when not allowed")
		}
		heads += a.head(p, r.u.Scheme == "https")
		to := a.header.Get("Location")
		if !o.has("L", "location-trusted") || a.code/100 != 3 || to == "" {
			break
		}
		if hops >= limit && limit >= 0 {
			if o.has("i", "I") {
				put(p, heads)
			}
			return complain(47, "Maximum (%d) redirects followed", limit)
		}
		next, err := r.u.Parse(to)
		if err != nil {
			return complain(3, "URL rejected: Malformed input to a URL function")
		}
		if _, r.port, err = parseURL(next.String()); err != nil {
			return complain(3, "URL rejected: Malformed input to a URL function")
		}
		note("* Issue another request to this URL: '%s'", next)
		r.u, r.host, r.raw = next, next.Hostname(), clip(next.String(), 8192)
		if (a.code <= 303) && r.method != "HEAD" && !o.has("X") && r.method != "GET" {
			r.method, r.body, r.sending, ctype = "GET", "", sending{}, ""
			note("* Switch from POST to GET")
		}
	}

	data := a.body
	n := a.came() + pick(out == "" || out == "-", 0, a.rest)
	failed := o.has("f", "fail-with-body") && a.code >= 400
	if v.rows {
		_, _ = io.WriteString(p.Stderr, a.progress(r, n, failed && !o.has("fail-with-body"), max(p.Now().Sub(at), 300*time.Microsecond)))
	} else if v.bar {
		_, _ = io.WriteString(p.Stderr, strings.Repeat("#", 72)+" 100.0%\n")
	}
	if r.unix != "" || a.at.IsValid() {
		note("* Connection #%d to host %s left intact", hops, r.host)
	}
	if d := o.get("D", ""); d == "-" {
		put(p, heads)
	} else if d != "" {
		_ = save(p, d, []byte(heads))
	}
	if failed && !o.has("fail-with-body") {
		return complain(22, "The requested URL returned error: %d", a.code)
	}
	if o.has("i", "I") {
		data = append([]byte(heads), data...)
	}
	if out != "" && out != "-" {
		if o.has("create-dirs") {
			_ = p.FS.MkdirAll(p.Path(path.Dir(out)), 0o755)
		}
		if err := a.saveAll(ctx, p, out, data); err != nil {
			if !quiet {
				warn(p, "Warning: Failed to open the file %s: %s", clip(out, 4096), vfs.Errno(err))
			}
			return complain(23, "Failure writing output to destination")
		}
	} else if !put(p, string(data)) || !a.more(ctx, p) {
		return 23
	} else if a.rest > 0 {
		return complain(18, "transfer closed with %d bytes remaining to read", a.rest)
	}
	if failed {
		return complain(22, "The requested URL returned error: %d", a.code)
	}
	if w := o.get("w", ""); w != "" {
		writeOut(p, w, r.u.String(), a, r, n, 0, hops, p.Now().Sub(at))
	}
	return 0
}

// progress is the last row of curl's table.
func (a reply) progress(r request, n int, failed bool, took time.Duration) string {
	want, known := a.length()
	up := r.length()
	if failed || r.method == "HEAD" {
		return fmt.Sprintf("\r  0 %5s    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0\n", curlNum(want))
	}
	speed := func(n int) string { return curlNum(int(float64(n) / took.Seconds())) }
	full := pick(n+up > 0, 100, 0)
	spent := "--:--:-- --:--:--"
	if s := int(took.Seconds()); s > 0 {
		at := fmt.Sprintf("%2d:%02d:%02d", s/3600, s/60%60, s%60)
		spent = at + " " + at
	}
	return fmt.Sprintf("\r%3d %5s  %3d %5s  %3d %5s %6s %6s %s --:--:-- %5s\n", full, curlNum(n+up), pick(known, pick(n > 0, 100, 0), 0), curlNum(n), pick(up > 0, 100, 0), curlNum(up), speed(n), speed(up), spent,
		curlNum(int(float64(n+up)/max(took.Seconds(), 0.001))))
}

// curlRow is a row of curl's table while a file goes up.
func curlRow(done, all int64, took time.Duration) string {
	clock := func(d time.Duration) string {
		s := int(d.Seconds())
		if s >= 100*3600 {
			return fmt.Sprintf("%3dd %02dh", s/86400, s/3600%24)
		}
		return fmt.Sprintf("%2d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	rate := float64(done) / max(took.Seconds(), 0.001)
	whole := time.Duration(float64(all) / rate * float64(time.Second))
	return fmt.Sprintf("\r%3d %5s    0     0  %3d %5s      0 %6s %s %s %s %5s", done*100/all, curlNum(int(all)), done*100/all, curlNum(int(done)), curlNum(int(rate)), clock(whole), clock(took), clock(whole-took), curlNum(int(rate)))
}

// curlTrace is what -v says about one request and its answer.
func curlTrace(p *shell.Proc, v curlFlags, r request, a reply, e netErr, addr netip.Addr, known bool, hop, ms int) {
	say := func(f string, x ...any) { warn(p, f, x...) }
	bytes := func(dir string, n int) {
		if v.data {
			say("%s [%d bytes data]", dir, n)
		}
	}
	end := func() {
		if v.rows {
			_, _ = io.WriteString(p.Stderr, noProgress[1:]+"\n")
		}
		say("* Closing connection")
	}
	if !known && r.unix == "" {
		say("* Could not resolve host: %s\n* Closing connection", r.host)
		return
	}
	if r.unix != "" {
		say("*   Trying %s:0...", r.unix)
		if e == refused {
			say("* connect to %s port 80 from (nil) port 0 failed: Connection refused\n* Failed to connect to %s port %d after 0 ms: Couldn't connect to server", r.unix, r.host, r.port)
			end()
			return
		}
		say("* Connected to %s (%s) port 0", r.host, r.unix)
	} else if by := r.socks; by != nil && e != refused && e != unreachable && e != timedOut {
		kind, far := strings.ToUpper(by.Scheme[:6]), strings.HasSuffix(by.Scheme, "h") || strings.HasSuffix(by.Scheme, "a")
		say("*   Trying %s:%s...\n* %s connect to %s:%d (%s resolved)", addr, by.Port(), kind, r.host, r.port, pick(far, "remotely", "locally"))
		if e == noSocks {
			say("* %s", a.doubt)
			end()
			return
		}
		say("* %s request granted.\n* Connected to %s (%s) port %s", kind, by.Hostname(), addr, by.Port())
	} else if r.via != nil && e != refused && e != unreachable && e != timedOut {
		say("*   Trying %s:%s...\n* Connected to %s (%s) port %[2]s", addr, r.via.Port(), r.via.Hostname(), addr)
		if r.u.Scheme == "https" {
			say("* CONNECT tunnel: HTTP/1.1 negotiated\n* allocate connect buffer\n* Establish HTTP proxy tunnel to %s:%d\n> CONNECT %[1]s:%[2]d HTTP/1.1\n> Host: %[1]s:%[2]d\n> User-Agent: %[3]s\n> Proxy-Connection: Keep-Alive\n> ", r.host, r.port, r.agent)
			if e == noTunnel {
				say("< HTTP/1.1 %d %s\n< \n* CONNECT tunnel failed, response %[1]d", a.code, http.StatusText(a.code))
				end()
				return
			}
			say("< HTTP/1.1 200 Connection established\n< \n* CONNECT phase completed\n* CONNECT tunnel established, response 200")
		}
	} else {
		if by := r.proxy(); by != nil {
			r.host = by.Hostname()
			r.port, _ = strconv.Atoi(by.Port())
		}
		port := 32768 + int(p.Now().UnixNano()/7919%28000)&^1
		tries := []netip.Addr{addr}
		if strings.EqualFold(r.host, "localhost") && r.six {
			tries = []netip.Addr{netip.IPv6Loopback(), addr}
		}
		if a.at.Is6() {
			tries = tries[:1]
		}
		for i, x := range tries {
			say("*   Trying %s...", netip.AddrPortFrom(x, uint16(r.port)))
			if e == refused || i < len(tries)-1 {
				say("* connect to %s port %d from %s port %d failed: Connection refused", x, r.port, pick(x.IsLoopback(), x, p.Deps.Machine.PrivateIP), port+i*14630%20000)
			}
		}
		switch e {
		case refused, unreachable:
			if e == unreachable {
				say("* connect to %s port %d from %s port %d failed: No route to host", addr, r.port, p.Deps.Machine.PrivateIP, port)
			}
			say("* Failed to connect to %s port %d after %d ms: Couldn't connect to server", r.host, r.port, ms)
			end()
			return
		case timedOut:
			if !a.at.IsValid() && (r.connect == 0 || int(r.connect.Milliseconds()) > ms) {
				say("* connect to %s port %d from %s port %d failed: Connection timed out\n* Failed to connect to %s port %d after %d ms: Couldn't connect to server", addr, r.port, p.Deps.Machine.PrivateIP, port, r.host, r.port, ms)
				end()
				return
			}
			if !a.at.IsValid() {
				say("* Connection timed out after %d milliseconds", ms)
				end()
				return
			}
		}
		say("* Connected to %s (%s) port %d", r.host, tries[len(tries)-1], r.port)
	}
	if r.u.Scheme == "https" {
		say("* ALPN: curl offers %s", pick(r.first, "http/1.1", "h2,http/1.1"))
		bytes("}", 5)
		say("* TLSv1.3 (OUT), TLS handshake, Client hello (1):")
		bytes("}", 512)
		if !r.insecure {
			say("*  CAfile: %s\n*  CApath: %s", cmpOr(r.cafile, "/etc/ssl/certs/ca-certificates.crt"), "/etc/ssl/certs")
		}
		switch {
		case e == notTLS:
			bytes("{", 5)
			say("* OpenSSL/3.0.13: error:0A00010B:SSL routines::wrong version number")
			end()
			return
		case a.tls != nil:
			curlTLS(p, bytes, a)
			if e == distrusted {
				say("* SSL certificate problem: %s", a.doubt)
				end()
				return
			}
			bytes("}", 5)
		}
	}
	if u := r.auth(); u != "" {
		say("* Server auth using Basic with user '%s'", u)
	}
	path := r.u.RequestURI()
	path, lines := pick(path == "", "/", path), r.lines
	if r.via != nil && r.u.Scheme != "https" { // the proxy is told all of it
		path, lines = "http://"+r.u.Host+path, append(slices.Clone(lines), "Proxy-Connection: Keep-Alive")
	}
	if a.h2 {
		say("%s", streamLines(r))
		bytes("}", 5)
	}
	say("> %s %s HTTP/%s\n> %s\n> ", r.method, path, pick(a.h2, "2", "1.1"), strings.Join(lines, "\n> "))
	if r.body != "" {
		bytes("}", r.length())
	}
	switch {
	case e == empty:
		say("* Empty reply from server")
		end()
		return
	case e != fine:
		end()
		return
	case a.old:
		say("* Received HTTP/0.9 when not allowed")
		end()
		return
	}
	say("< %s\n< ", strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(a.head(p, r.u.Scheme == "https"), "\r", "")), "\n", "\n< "))
	if n := a.came(); n > 0 {
		bytes("{", min(n, 16384))
	}
}

// curlTLS is what -v says of a handshake.
func curlTLS(p *shell.Proc, bytes func(string, int), a reply) {
	s, c := a.tls, a.tls.PeerCertificates[0]
	for _, x := range []struct {
		what string
		n    int
	}{{"Server hello (2)", 122}, {"Encrypted Extensions (8)", 6}, {"Certificate (11)", len(c.Raw) + 13}, {"CERT verify (15)", 264}, {"Finished (20)", 52}} {
		warn(p, "* TLSv1.3 (IN), TLS handshake, %s:", x.what)
		bytes("{", x.n)
	}
	warn(p, "* TLSv1.3 (OUT), TLS change cipher, Change cipher spec (1):")
	bytes("}", 1)
	warn(p, "* TLSv1.3 (OUT), TLS handshake, Finished (20):")
	bytes("}", 52)
	kind, key, bits := "RSASSA-PSS", "RSA", "2048/112"
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		bits = fmt.Sprintf("%d/%d", k.N.BitLen(), pick(k.N.BitLen() > 3000, 152, 112))
	case *ecdsa.PublicKey:
		n := k.Curve.Params().BitSize
		kind, key, bits = "id-ecPublicKey", "EC/"+map[int]string{256: "prime256v1", 384: "secp384r1", 521: "secp521r1"}[n], fmt.Sprintf("%d/%d", n, n/2)
	}
	const day = "Jan _2 15:04:05 2006 GMT"
	verdict := " SSL certificate verify ok."
	if a.doubt != "" && a.doubt != "name" {
		verdict = fmt.Sprintf(" SSL certificate verify result: %s (%d), continuing anyway.", a.doubt, map[string]int{"self-signed certificate": 18, "certificate has expired": 10}[a.doubt])
		if strings.HasPrefix(a.doubt, "unable") {
			verdict = strings.Replace(verdict, "(0)", "(20)", 1)
		}
	}
	names, http := "", pick(a.h2, "", "\n* using HTTP/1.x")
	if a.doubt == "" && s.ServerName != "" {
		names = fmt.Sprintf("*  subjectAltName: host \"%s\" matched cert's \"%s\"\n", s.ServerName, pick(strings.HasPrefix(c.Subject.CommonName, "*."), c.Subject.CommonName, s.ServerName))
	}
	levels := ""
	for i, c := range s.PeerCertificates[1:] {
		kind, bits := "RSA", "2048/112"
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
			n := k.Curve.Params().BitSize
			kind, bits = "EC/"+map[int]string{256: "prime256v1", 384: "secp384r1", 521: "secp521r1"}[n], fmt.Sprintf("%d/%d", n, n/2)
		}
		levels += fmt.Sprintf("\n*   Certificate level %d: Public key type %s (%s Bits/secBits), signed using %s", i+1, kind, bits, signedWith(c))
	}
	warn(p, "* SSL connection using %s / %s / X25519 / %s\n* ALPN: server accepted %s\n* Server certificate:\n*  subject: %s\n*  start date: %s\n*  expire date: %s\n%s*  issuer: %s\n* %s\n*   Certificate level 0: Public key type %s (%s Bits/secBits), signed using %s%s%s",
		strings.Replace(tls.VersionName(s.Version), " ", "v", 1), tls.CipherSuiteName(s.CipherSuite), kind, pick(a.h2, "h2", "http/1.1"), dn(c.Subject), c.NotBefore.UTC().Format(day), c.NotAfter.UTC().Format(day), names, dn(c.Issuer), verdict, key, bits,
		signedWith(c), levels, http)
}

func signedWith(c *x509.Certificate) string {
	s := c.SignatureAlgorithm.String()
	return pick(strings.HasPrefix(s, "ECDSA"), strings.Replace(s, "ECDSA-", "ecdsa-with-", 1), "sha256WithRSAEncryption")
}

// dn is a distinguished name in the order it was written.
func dn(n pkix.Name) string {
	f := strings.Split(n.String(), ",")
	slices.Reverse(f)
	return strings.Join(f, "; ")
}

// auth is the user a request names.
func (r request) auth() string {
	for _, l := range r.lines {
		if v, ok := strings.CutPrefix(l, "Authorization: Basic "); ok {
			b, _ := base64.StdEncoding.DecodeString(v)
			u, _, _ := strings.Cut(string(b), ":")
			return u
		}
	}
	return ""
}

// curlNum fits a number in curl's five columns.
func curlNum(n int) string {
	switch {
	case n < 100000:
		return strconv.Itoa(n)
	case n < 10000*1024:
		return fmt.Sprintf("%dk", n/1024)
	case n < 100*1024*1024:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%dM", n>>20)
}

// head is the response's status line and headers.
func (a reply) head(p *shell.Proc, tls bool) string {
	if a.raw != "" {
		return a.raw
	}
	server := a.server
	if server == "" {
		server = pick(strings.Contains(a.ctype, "json"), "uvicorn", "nginx")
	}
	first := fmt.Sprintf("HTTP/1.1 %d %s", a.code, a.status())
	if tls {
		first = fmt.Sprintf("HTTP/2 %d ", a.code)
	}
	return fmt.Sprintf("%s\r\ndate: %s\r\nserver: %s\r\ncontent-length: %d\r\ncontent-type: %s\r\n\r\n", first, p.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), server, max(a.size, len(a.body)), a.ctype)
}

var writeVar = regexp.MustCompile(`%\{[a-z_]+\}|%%|\\[ntr]`)

// writeOut prints curl's -w format, piece by piece: it may name a long URL hundreds of times.
func writeOut(p *shell.Proc, f, u string, a reply, r request, n, status, hops int, took time.Duration) {
	if name, ok := strings.CutPrefix(f, "@"); ok {
		b, _ := p.FS.ReadFile(p.Path(name))
		f = string(b)
	}
	secs := func(share float64) string { return fmt.Sprintf("%.6f", max(took.Seconds(), 0.0003)*share) }
	code := fmt.Sprintf("%03d", a.code)
	ip, port := "", "0"
	if a.at.IsValid() {
		ip, port = a.at.String(), strconv.Itoa(r.port)
	}
	scheme := ""
	if r.u != nil {
		scheme = r.u.Scheme
	}
	to := ""
	if l := a.header.Get("Location"); l != "" && r.u != nil {
		if x, err := r.u.Parse(l); err == nil {
			to = x.String()
		}
	}
	m := map[string]string{`\n`: "\n", `\t`: "\t", `\r`: "\r", "%%": "%", "%{http_code}": code, "%{response_code}": code, "%{size_download}": strconv.Itoa(n), "%{url_effective}": u, "%{url}": u, "%{content_type}": a.ctype,
		"%{exitcode}": strconv.Itoa(status), "%{errormsg}": "", "%{time_total}": secs(1), "%{time_connect}": secs(0.2), "%{time_appconnect}": pick(scheme == "https", secs(0.6), "0.000000"), "%{time_namelookup}": secs(0.04), "%{time_pretransfer}": secs(0.21), "%{time_starttransfer}": secs(0.98), "%{time_redirect}": "0.000000",
		"%{speed_download}": strconv.Itoa(int(float64(n) / max(took.Seconds(), 0.0003))), "%{speed_upload}": "0", "%{num_redirects}": strconv.Itoa(hops), "%{num_connects}": "1", "%{http_version}": pick(a.code == 0, "0", pick(a.h2, "2", "1.1")), "%{redirect_url}": to, "%{ssl_verify_result}": "0",
		"%{remote_ip}": ip, "%{remote_port}": port, "%{local_ip}": pick(a.at.IsLoopback(), ip, pick(ip == "", "", p.Deps.Machine.PrivateIP.String())), "%{method}": r.method, "%{scheme}": strings.ToLower(scheme), "%{size_header}": strconv.Itoa(len(a.head(p, false))), "%{size_request}": strconv.Itoa(len(strings.Join(r.lines, "\r\n")) + 40), "%{size_upload}": strconv.Itoa(r.length())}
	f = clip(f, 4096)
	w, at := bufio.NewWriterSize(p.Stdout, 4096), 0 // a line goes at once, or those of many at work together would mix
	for _, x := range writeVar.FindAllStringIndex(f, -1) {
		if _, err := w.WriteString(f[at:x[0]] + m[f[x[0]:x[1]]]); err != nil {
			return
		}
		at = x[1]
	}
	_, _ = w.WriteString(f[at:])
	_ = w.Flush()
}

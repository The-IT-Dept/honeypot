package sys

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(curl, "curl")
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
		if r.unix == "/var/run/docker.sock" || r.unix == "/run/docker.sock" {
			return dockerSocket(p, r.method, r.u), fine, 0
		}
		return a, refused, 0
	}
	outcome, sum, size := "answered here", "", int64(0)
	defer func() {
		tool := self(p)
		record(p, event.Event{Kind: event.Download, URL: r.raw, Method: r.method, Host: r.host, UserAgent: r.agent, File: r.file, SHA256: sum, Size: size,
			Data: map[string]any{"outcome": outcome, "tool": tool, "args": clip(strings.Join(p.Args, " "), 4096)}})
	}()
	if x, ok := whatIsMyIP(p, r.u); ok {
		pause(ctx, p, 90*time.Millisecond)
		return x, fine, 0
	}
	addr, ok := lookup(p, r.host)
	if !ok {
		outcome = "no such name"
		pause(ctx, p, 60*time.Millisecond)
		return a, noName, 60 * time.Millisecond
	}
	if addr.String() == "169.254.169.254" {
		tag(p, "cloud-metadata")
		return metadata(p, r.method, r.u), fine, 0
	}
	w := locate(p, addr)
	switch w {
	case here:
		if x, up := local(p, r.method, r.u, r.port, r.body); up {
			return x, fine, 0
		}
		outcome = "refused"
		return a, refused, 0
	case neighbour:
		outcome = "refused"
		return a, refused, time.Millisecond
	case outside:
		if f := p.Deps.Fetch; f != nil && r.method != "HEAD" && p.Sess != nil {
			b, ctype, err := f.Fetch(ctx, p.Sess.Src.Addr(), r.u.String())
			if err == nil {
				outcome, size = "fetched", int64(len(b))
				if p.Deps.Quarantine != nil {
					sum, _ = p.Deps.Quarantine.Put(b)
				}
				return reply{code: 200, ctype: ctype, body: b}, fine, 0
			}
			if !errors.Is(err, svc.ErrFetchRefused) {
				outcome = "failed: " + clip(err.Error(), 200)
			}
		}
	}
	if outcome == "answered here" {
		outcome = "not fetched"
	}
	// Each host fails in one way, however often it is tried.
	s := p.Deps.Machine.Seed
	if w == outside && s.Int("fail/"+strings.ToLower(r.host), 5) == 0 {
		took = time.Duration(180+s.Int("fail/ms/"+r.host, 200)) * time.Millisecond
		pause(ctx, p, took)
		return a, reset, took
	}
	took, e = time.Duration(3040+s.Int(fmt.Sprintf("fail/ms/%s/%d", r.host, p.Now().UnixNano()), 60))*time.Millisecond, unreachable
	if r.connect > 0 && r.connect < took {
		took, e = r.connect+time.Millisecond, timedOut
	}
	pause(ctx, p, took)
	return a, e, took
}

// save writes a download where the client was told to.
func save(p *shell.Proc, file string, b []byte) error {
	return p.FS.WriteFile(p.Path(file), b, 0o644)
}

const curlSpec = "o:,output O,remote-name J,remote-header-name s,silent S,show-error L,location k,insecure f,fail X:,request H:,header d:,data,data-raw,data-ascii,data-binary,data-urlencode,json F:,form,form-string " +
	"A:,user-agent e:,referer b:,cookie c:,cookie-jar u:,user U:,proxy-user x:,proxy m:,max-time connect-timeout: I,head i,include v,verbose w:,write-out retry: retry-delay: retry-max-time: retry-connrefused retry-all-errors G,get T:,upload-file r:,range C:,continue-at " +
	"z:,time-cond 4,ipv4 6,ipv6 g,globoff n,netrc N,no-buffer q,disable K:,config D:,dump-header E:,cert key: cacert: capath: compressed create-dirs output-dir: url: fail-with-body fail-early resolve: connect-to: interface: limit-rate: max-redirs: " +
	"socks5: socks5-hostname: socks4: socks4a: preproxy: proto: proto-default: proto-redir: tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 http1.1 http1.0,0 http2 http2-prior-knowledge http3 1,one 2,two 3,three help h V,version Z,parallel #,progress-bar no-progress-meter unix-socket: abstract-unix-socket: " +
	"doh-url: doh-insecure dns-servers: ciphers: tls-max: a,append l,list-only B,use-ascii j,junk-session-cookies p,proxytunnel P:,ftp-port Q:,quote R,remote-time t:,telnet-option y:,speed-time Y:,speed-limit keepalive-time: no-keepalive no-alpn no-sessionid path-as-is stderr: trace: trace-ascii: trace-time ssl ssl-reqd ssl-no-revoke basic digest ntlm negotiate anyauth oauth2-bearer: aws-sigv4: location-trusted post301 post302 post303 raw remote-name-all tcp-nodelay tcp-fastopen tr-encoding variable: noproxy: haproxy-protocol max-filesize: rate: remove-on-error skip-existing no-clobber etag-save: etag-compare: styled-output"

const curlHelp = "Usage: curl [options...] <url>\n -d, --data <data>          HTTP POST data\n -f, --fail                 Fail fast with no output on HTTP errors\n -h, --help <category>      Get help for commands\n -i, --include              Include response headers in output\n -o, --output <file>        Write to file instead of stdout\n -O, --remote-name          Write output to file named as remote file\n -s, --silent               Silent mode\n -T, --upload-file <file>   Transfer local FILE to destination\n -u, --user <user:password> Server user and password\n -A, --user-agent <name>    Send User-Agent <name> to server\n -v, --verbose              Make the operation more talkative\n -V, --version              Show version number and quit\n\nThis is not the full help, this menu is stripped into categories.\nUse \"--help category\" to get an overview of all categories.\nFor all options use the manual or \"--help all\".\n"

func curl(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt(curlSpec, p.Args)
	switch {
	case bad != "":
		warn(p, "curl: option %s: %s\ncurl: try 'curl --help' or 'curl --manual' for more information", clip(bad, 200), pick(len(bad) > 1 && len(p.Args) > 0 && p.Args[len(p.Args)-1] == bad && strings.Contains(curlSpec, strings.TrimLeft(bad, "-")+":"), "requires parameter", "is unknown"))
		return 2
	case o.has("V"):
		put(p, "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 zstd/1.5.5 libidn2/2.3.7 libpsl/0.21.2 (+libidn2/2.3.7) libssh/0.10.6/openssl/zlib nghttp2/1.59.0 librtmp/2.3 OpenLDAP/2.6.7\nRelease-Date: 2023-12-06, security patched: 8.5.0-2ubuntu10.6\nProtocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp\nFeatures: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM PSL SPNEGO SSL threadsafe TLS-SRP UnixSockets zstd\n")
		return 0
	case o.has("help", "h"):
		put(p, curlHelp)
		return 0
	}
	urls := append(o.all("url"), o.args...)
	if len(urls) == 0 {
		warn(p, "curl: (2) no URL specified\ncurl: try 'curl --help' or 'curl --manual' for more information")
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

// meter is curl's progress table on standard error.
const meter = "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n"

func curlOne(ctx context.Context, p *shell.Proc, o *opts, raw, out string) int {
	quiet := o.has("s")
	complain := func(code int, f string, a ...any) int {
		if !quiet || o.has("S") {
			warn(p, "curl: (%d) "+f, append([]any{code}, a...)...)
		}
		if w := o.get("w", ""); w != "" {
			put(p, writeOut(w, raw, reply{}, 0, code))
		}
		return code
	}
	if scheme, _, ok := strings.Cut(raw, "://"); ok && !slices.Contains([]string{"http", "https", "ftp", "ftps", "file", "tftp", "sftp", "scp", "telnet", "dict", "gopher", "ldap", "smb"}, strings.ToLower(scheme)) {
		return complain(1, "Protocol \"%s\" not supported", clip(scheme, 40))
	}
	u, port, err := parseURL(raw)
	if err != nil {
		return complain(3, "URL rejected: %s", pick(strings.Contains(err.Error(), "port"), "Port number was not a decimal number between 0 and 65535", "Malformed input to a URL function"))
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
	r := request{raw: clip(raw, 8192), u: u, host: u.Hostname(), port: port, method: "GET", agent: o.get("A", "curl/8.5.0"), file: out, unix: o.get("unix-socket", "")}
	if d := o.all("d"); len(d) > 0 && !o.has("G") {
		r.method, r.body = "POST", clip(strings.Join(d, "&"), 64<<10)
	} else if o.has("F") {
		r.method, r.body = "POST", clip(strings.Join(o.all("F"), "&"), 64<<10)
	}
	if o.has("I") {
		r.method = "HEAD"
	}
	upload := o.get("T", "")
	if upload != "" {
		b, err := p.FS.ReadFile(p.Path(upload))
		if err != nil && upload != "-" {
			return complain(26, "Failed to open/read local data from file/application")
		}
		r.method, r.body = "PUT", string(b[:min(len(b), 64<<10)])
	}
	r.method = clip(strings.ToUpper(o.get("X", r.method)), 32)
	for _, h := range o.all("H") {
		if k, v, ok := strings.Cut(h, ":"); ok && strings.EqualFold(k, "user-agent") {
			r.agent = clip(strings.TrimSpace(v), 1024)
		}
	}
	secs := func(k string) time.Duration {
		v, err := strconv.ParseFloat(o.get(k, "0"), 64)
		if err != nil || !(v > 0) {
			return 0
		}
		return time.Duration(min(v, 3600) * float64(time.Second))
	}
	whole := secs("m")
	if r.connect = secs("connect-timeout"); whole > 0 && (r.connect == 0 || whole < r.connect) {
		r.connect = whole
	} else {
		whole = 0
	}
	bar := !quiet && (out != "" && out != "-" || !p.IsTTY(1)) && !o.has("no-progress-meter")
	if bar && !o.has("#") {
		_, _ = io.WriteString(p.Stderr, meter+"\r  0     0    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0")
	}
	at := p.Now()
	a, e, took := perform(ctx, p, r)
	if ctx.Err() != nil {
		return 130
	}
	addr, _ := lookup(p, r.host)
	if o.has("v") {
		if e == noName {
			warn(p, "* Could not resolve host: %s\n* Closing connection", r.host)
		} else {
			warn(p, "*   Trying %s:%d...", addr, port)
		}
	}
	if e != fine {
		if bar && !o.has("#") {
			if took > time.Second {
				_, _ = io.WriteString(p.Stderr, fmt.Sprintf("\r  0     0    0     0    0     0      0      0 --:--:--  0:00:%02d --:--:--     0", int(took.Seconds())%60))
			}
			_, _ = io.WriteString(p.Stderr, "\n")
		}
		ms := int(took.Milliseconds())
		switch {
		case e == noName:
			return complain(6, "Could not resolve host: %s", r.host)
		case e == timedOut && whole > 0:
			return complain(28, "Connection timed out after %d milliseconds", ms)
		case e == timedOut:
			return complain(28, "Failed to connect to %s port %d after %d ms: Timeout was reached", r.host, port, ms)
		case e == reset && u.Scheme == "https":
			return complain(35, "OpenSSL SSL_connect: Connection reset by peer in connection to %s:%d ", r.host, port)
		case e == reset:
			return complain(56, "Recv failure: Connection reset by peer")
		case r.unix != "":
			return complain(7, "Failed to connect to %s port %d after 0 ms: Couldn't connect to server", r.host, port)
		}
		return complain(7, "Failed to connect to %s port %d after %d ms: Couldn't connect to server", r.host, port, ms)
	}
	head := a.head(p, u.Scheme == "https")
	if o.has("v") {
		warn(p, "* Connected to %s (%s) port %d\n> %s %s HTTP/1.1\n> Host: %s\n> User-Agent: %s\n> Accept: */*\n> ", r.host, addr, port, r.method, pick(u.RequestURI() == "", "/", u.RequestURI()), u.Host, r.agent)
		warn(p, "< %s\n< ", strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(head, "\r", "")), "\n", "\n< "))
	}
	body := a.body
	n := len(body)
	if r.method == "HEAD" {
		body, n = nil, 0
	}
	if bar && !o.has("#") {
		speed := int(float64(n) / max(0.02, p.Now().Sub(at).Seconds()))
		_, _ = io.WriteString(p.Stderr, fmt.Sprintf("\r%3d %5s  %3d %5s    0     0 %6s      0 --:--:-- --:--:-- --:--:-- %5s\n", pick(n > 0, 100, 0), curlNum(n), pick(n > 0, 100, 0), curlNum(n), curlNum(speed), curlNum(speed)))
	} else if bar {
		_, _ = io.WriteString(p.Stderr, strings.Repeat("#", 72)+" 100.0%\n")
	}
	if o.has("f", "fail-with-body") && a.code >= 400 {
		if o.has("fail-with-body") {
			put(p, string(body))
		}
		return complain(22, "The requested URL returned error: %d", a.code)
	}
	if o.has("i", "I") {
		body = append([]byte(head), body...)
	}
	if d := o.get("D", ""); d != "" {
		if d == "-" {
			put(p, head)
		} else {
			_ = save(p, d, []byte(head))
		}
	}
	if out != "" && out != "-" {
		if o.has("create-dirs") {
			_ = p.FS.MkdirAll(p.Path(path.Dir(out)), 0o755)
		}
		if err := save(p, out, body); err != nil {
			if !quiet {
				warn(p, "Warning: Failed to open the file %s: %s", clip(out, 4096), vfs.Errno(err))
			}
			return complain(23, "Failure writing output to destination")
		}
	} else if !put(p, string(body)) {
		return 23
	}
	if w := o.get("w", ""); w != "" {
		put(p, writeOut(w, u.String(), a, n, 0))
	}
	return 0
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
	server := a.server
	if server == "" {
		server = pick(strings.Contains(a.ctype, "json"), "uvicorn", "nginx")
	}
	first := fmt.Sprintf("HTTP/1.1 %d %s", a.code, a.status())
	if tls {
		first = fmt.Sprintf("HTTP/2 %d ", a.code)
	}
	return fmt.Sprintf("%s\r\ndate: %s\r\nserver: %s\r\ncontent-length: %d\r\ncontent-type: %s\r\n\r\n", first, p.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), server, len(a.body), a.ctype)
}

// writeOut expands curl's -w format.
func writeOut(f, u string, a reply, n, status int) string {
	return strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\r`, "\r", "%{http_code}", fmt.Sprintf("%03d", a.code), "%{response_code}", fmt.Sprintf("%03d", a.code), "%{size_download}", strconv.Itoa(n), "%{url_effective}", u, "%{url}", u,
		"%{content_type}", a.ctype, "%{exitcode}", strconv.Itoa(status), "%{time_total}", "0.091244", "%{time_connect}", "0.021877", "%{time_namelookup}", "0.004120", "%{time_starttransfer}", "0.090911", "%{speed_download}", strconv.Itoa(n*11), "%{num_redirects}", "0", "%{http_version}", "1.1", "%{redirect_url}", "", "%{ssl_verify_result}", "0", "%%", "%").Replace(clip(f, 4096))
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
	r := request{raw: clip(raw, 8192), u: u, host: u.Hostname(), port: port, method: "GET", agent: clip(o.get("U", "Wget/1.21.4"), 1024), file: out, body: clip(o.get("post-data", ""), 64<<10), connect: secs("T")}
	if c := secs("connect-timeout"); c > 0 {
		r.connect = c
	}
	if o.has("post-data", "post-file") {
		r.method = "POST"
	} else if o.has("spider") {
		r.method = "HEAD"
	}
	r.method = clip(strings.ToUpper(o.get("method", r.method)), 32)
	if !brief {
		note("--%s--  %s\n", stamp(), u)
	}
	addr, ok := lookup(p, r.host)
	literal := ok && addr.String() == strings.Trim(r.host, "[]")
	target := fmt.Sprintf("%s:%d", r.host, port)
	if !literal {
		target = fmt.Sprintf("%s (%s)|%s|:%d", r.host, r.host, addr, port)
		if !brief {
			note("Resolving %s (%s)... ", r.host, r.host)
			note("%s", pick(ok, addr.String()+"\n", "failed: "+pick(strings.Contains(r.host, "."), "Name or service not known", "Temporary failure in name resolution")+".\n"))
		}
	}
	if ok && !brief {
		note("Connecting to %s... ", target)
	}
	tries := o.num("t", 20, 0, 1<<20)
	var a reply
	var e netErr
	for n := 1; ; n++ {
		a, e, _ = perform(ctx, p, r)
		if ctx.Err() != nil {
			return 130
		}
		if e != timedOut && e != reset || n >= 3 || tries > 0 && n >= tries { // three is what anybody waits for
			break
		}
		if !brief {
			note("%s\nRetrying.\n\n", pick(e == timedOut, "failed: Connection timed out.", "connected.\nHTTP request sent, awaiting response... Read error (Connection reset by peer) in headers."))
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
	case reset:
		if u.Scheme == "https" {
			note("connected.\nUnable to establish SSL connection.\n")
			return 4
		}
		note("connected.\nHTTP request sent, awaiting response... Read error (Connection reset by peer) in headers.\nGiving up.\n\n")
		return 4
	}
	if !brief {
		note("connected.\nHTTP request sent, awaiting response... %d %s\n", a.code, a.status())
		if o.has("S") {
			note("  %s\n", strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(a.head(p, false), "\r", "")), "\n", "\n  "))
		}
	}
	if a.code >= 400 {
		note("%s ERROR %d: %s.\n\n", stamp(), a.code, a.status())
		return 8
	}
	n := len(a.body)
	ctype := strings.SplitN(a.ctype, ";", 2)[0]
	size := strconv.Itoa(n)
	if n >= 1024 {
		size += " (" + human(int64(n)) + ")"
	}
	if !brief {
		note("Length: %s [%s]\n", size, ctype)
	}
	if o.has("spider") {
		note("Remote file exists.\n\n")
		return 0
	}
	if stdout {
		if !brief {
			note("Saving to: ‘STDOUT’\n\n")
		}
		if !put(p, string(a.body)) {
			return 3
		}
	} else {
		if d := o.get("P", ""); d != "" {
			_ = p.FS.MkdirAll(p.Path(d), 0o755)
		}
		if err := save(p, out, a.body); err != nil {
			note("%s: %s\n\nCannot write to ‘%[1]s’ (%[2]s).\n", out, vfs.Errno(err))
			return 3
		}
		if !brief {
			note("Saving to: ‘%s’\n\n", out)
		}
	}
	name := pick(stdout, "-", out)
	speed := float64(n)/0.02/(1<<20) + 0.4
	switch {
	case brief:
		note("%s URL:%s [%d/%[3]d] -> \"%s\" [1]\n", stamp(), u, n, name)
		return 0
	case p.IsTTY(2):
		note("%-20s100%%[===================>] %7s  --.-KB/s    in 0.02s   \n\n", clip(path.Base(name), 19), human(int64(n)))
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
			note("%6dK%s %3d%% %4.1fM=0.02s\n", k>>10, b.String(), min(100, (k+50<<10)*100/max(n, 1)), speed)
		}
		note("\n")
	}
	note("%s (%.1f MB/s) - %s [%d/%[4]d]\n\n", stamp(), speed, pick(stdout, "written to stdout", "‘"+out+"’ saved"), n)
	return 0
}

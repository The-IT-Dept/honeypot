package web

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
)

// Where a rule looks.
const (
	inPath = 1 << iota // as sent, and decoded once and twice
	inBody
	inHeaders // every value but the cookie's and the user agent's too
	inAgent
	anywhere = inPath | inBody | inHeaders
)

// attack is the kind of event that says what a request was up to.
const attack event.Kind = "http.attack"

// rules name the classes of attack seen every day. A match only labels the request; what it is answered is decided by
// its path.
var rules = []struct {
	tag   string
	where int
	re    *regexp.Regexp
}{
	{"log4shell", anywhere, regexp.MustCompile(`(?i)\$\{(?:jndi|(?:lower|upper|env|sys|date|main|base64|:)[:-]|[^}]{0,40}\$\{)`)},
	{"traversal", inPath | inBody, regexp.MustCompile(`(?i)(?:\.\.|%2e%2e|\.%2e|%2e\.|%c0%ae)(?:/|\\|%2f|%5c|%252f|%c0%af)|/etc/(?:passwd|shadow)|/proc/self/|win\.ini|php://filter`)},
	{"sqli", inPath | inBody, regexp.MustCompile(`(?i)\bunion\b[\s(+]+(?:all[\s+]+)?select\b|\b(?:sleep|benchmark|pg_sleep|updatexml|extractvalue)\s*\(|waitfor\s+delay|information_schema|xp_cmdshell|['"]\s*(?:or|and)\s+['"]?\d+['"]?\s*=`)},
	{"command-injection", anywhere, regexp.MustCompile("(?i)(?:[;|&`\n]|\\$\\(|\\$\\{IFS\\})\\s*(?:/bin/|/usr/bin/)?(?:wget|curl|cat|id|uname|busybox|sh|bash|nc|ncat|chmod|cd|rm|ping|tftp|ftpget|echo|whoami|ls|python3?|perl|nslookup|killall)(?:[\\s;|&`)<>]|\\$\\{IFS\\}|$)")},
	{"shellshock", inHeaders, regexp.MustCompile(`\(\)\s*\{[^}]*\}\s*;`)},
	{"ssrf", inPath | inBody, regexp.MustCompile(`(?i)169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|latest/meta-data|serviceaccount/token|gopher://`)},
	{"php-injection", inPath | inBody, regexp.MustCompile(`(?i)allow_url_include|auto_prepend_file|call_user_func_array|think\\+app|<\?php|<\?=|php://input|data://text/plain`)},
	{"xxe", inBody, regexp.MustCompile(`(?i)<!ENTITY\s`)},
	{"xss", inPath | inBody, regexp.MustCompile(`(?i)<script[\s>]|onerror\s*=|javascript:`)},
	{"template-injection", inPath | inBody, regexp.MustCompile(`(?i)\{\{.{0,40}[*_].{0,40}\}\}|%\{[^}]*(?:#|@java|ognl)|class\.module\.classLoader|T\(java\.lang|freemarker\.template`)},
	{"deserialisation", anywhere, regexp.MustCompile(`rO0AB[A-Z]|\xac\xed\x00\x05|O:\d+:"[A-Za-z_\\]+":\d+:\{|AAEAAAD/////`)},
	{"react2shell", inBody, regexp.MustCompile(`(?i)NEXT_REDIRECT|child_process|"\$1:__proto__|constructor:constructor`)},
	{"webshell", inPath, regexp.MustCompile(`(?i)/(?:c99|r57|wso|b374k|alfa|shell|cmd|webshell|indoxploit|mini|up|upl|uploader|x|xx|about|wp-conflg|radio|chosen|bypass|filemanager|fm|k|moon|lock360|ws\d*|1337|\d)\.(?:php\d?|phtml|jspx?|aspx?|ashx)$|/\.well-known/[^?]*\.php`)},
	{"secrets", inPath, regexp.MustCompile(`(?i)/\.(?:env|git|aws|ssh|svn|hg|npmrc|docker|kube|azure|claude|cursor|mcp|openclaw|vscode)|/(?:id_rsa|credentials|wp-config|terraform\.tf|config\.json|secrets?\.)|/@fs/|heapdump`)},
	{"wordpress", inPath, regexp.MustCompile(`(?i)/(?:wp-(?:login|admin|content|includes|json|config|cron)|xmlrpc\.php|wlwmanifest)`)},
	{"router", inPath, regexp.MustCompile(`(?i)^/(?:boaform|GponForm|goform|HNAP1|setup\.cgi|cgi-bin/luci|SDK/webLanguage|device\.rsp|evox|picsdesc|ctrlt|tmUnblock\.cgi|currentsetting\.htm|board\.cgi)`)},
	{"worm", anywhere | inAgent, regexp.MustCompile(`(?i)mozi\.[am]|/bin/busybox|\b(?:mirai|gafgyt|hajime|zerobot|rondo|redtail)\b|Hello,? World`)},
	{"scanner", inAgent, regexp.MustCompile(`(?i)zgrab|masscan|nmap|nuclei|nikto|sqlmap|gobuster|dirbuster|dirsearch|feroxbuster|\bffuf|wpscan|censys|shodan|expanse|palo ?alto|leakix|l9explore|l9tcpid|netsystemsresearch|internet-?measurement|odin\b|onyphe|binaryedge|shadowserver|modat|visionheight|cypex|httpx\b|fasthttp|go-http-client|python-requests|aiohttp|libredtail|custom-asynchttpclient|curl/|wget/`)},
}

const scanMax = 64 << 10 // of each part of a request

var callback = regexp.MustCompile(`(?i)(?:ldaps?|rmi|dns|iiop|https?|ftp|tftp)://[^\s"'<>|;)}\\]{4,300}`)

// inspect labels the request with the rules it matches, tags the session with them, and records the labels with the
// addresses it wanted visited.
func (q *req) inspect() []string {
	raw := q.r.RequestURI[:min(len(q.r.RequestURI), scanMax)]
	once, twice := unescape(raw), unescape(unescape(raw))
	target := raw + "\n" + once + "\n" + twice
	body := string(httpx.Body(q.r)[:min(len(httpx.Body(q.r)), scanMax)])
	if strings.Contains(q.r.Header.Get("Content-Type"), "urlencoded") {
		body += "\n" + unescape(body)
	}
	var hs strings.Builder
	for k, l := range q.r.Header {
		if k != "User-Agent" && hs.Len() < scanMax {
			hs.WriteString(strings.Join(l, "\n") + "\n")
		}
	}
	agent := q.r.UserAgent()
	headers := hs.String() + agent
	var tags []string
	for _, r := range rules {
		if r.where&inPath != 0 && r.re.MatchString(target) || r.where&inBody != 0 && body != "" && r.re.MatchString(body) ||
			r.where&inHeaders != 0 && r.re.MatchString(headers) || r.where&inAgent != 0 && r.re.MatchString(agent) {
			tags = append(tags, r.tag)
		}
	}
	if len(tags) == 0 {
		return nil
	}
	sess := httpx.Conn(q.r).Sess
	for _, t := range tags {
		sess.Tag(t)
	}
	if len(tags) == 1 && tags[0] == "scanner" {
		return tags // the session says so already
	}
	e := event.Event{Kind: attack, Method: q.r.Method, Host: q.r.Host, Path: q.r.RequestURI, UserAgent: agent, Tags: tags}
	var urls []string
	for _, u := range callback.FindAllString(once+"\n"+body+"\n"+headers, 16) {
		if !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	if len(urls) > 0 {
		e.Data = map[string]any{"urls": urls}
	}
	sess.Log(e)
	return tags
}

// unescape decodes %XX where it is well formed and leaves the rest alone.
func unescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b = append(b, ' ')
		case s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			b = append(b, s[i])
		}
	}
	return string(b)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c&0xf + 9
}

// hole is a known flaw of a known page: the field a command goes in, and the command line the page makes of it.
type hole struct {
	path  *regexp.Regexp
	field string // names, separated by commas; "?" is the whole query
	line  string // %s is the field
	open  bool   // the field is meant to hold a command, or goes to the shell in any case
	how   func(string) string
}

var holes = []hole{
	{path: regexp.MustCompile(`^/cgi-bin/luci/;stok=[^/]*/locale$`), field: "country", line: "echo %s"},                               // CVE-2023-1389
	{path: regexp.MustCompile(`^/GponForm/diag_Form$`), field: "dest_host", line: "ping -c 1 %s"},                                     // CVE-2018-10562
	{path: regexp.MustCompile(`^/boaform/(?:admin/)?form(?:Ping6?|Tracert)$`), field: "target_addr,targetAddr", line: "ping -c 1 %s"}, // CVE-2020-8958 and its like
	{path: regexp.MustCompile(`^/setup\.cgi$`), field: "cmd", line: "%s", open: true},                                                 // Netgear DGN
	{path: regexp.MustCompile(`^/device\.rsp$`), field: "mdc", line: "%s", open: true},                                                // CVE-2024-3721
	{path: regexp.MustCompile(`^/cgi-bin/nas_sharing\.cgi$`), field: "system", line: "%s", open: true, how: fromBase64},               // CVE-2024-3273
	{path: regexp.MustCompile(`^/shell$`), field: "?", line: "%s", open: true},                                                        // JAWS DVR
	{path: regexp.MustCompile(`^/board\.cgi$`), field: "cmd", line: "%s", open: true},                                                 // Vacron NVR
	{path: regexp.MustCompile(`^/diagnostics$`), field: "host", line: "ping -c 2 -W 1 %s 2>&1", open: true},                           // our own
	{path: regexp.MustCompile(`^/(?:ping|diag|diagnostic|tools/ping)\.(?:php|cgi)$`), field: "ip,host,target,addr", line: "ping -c 2 -W 1 %s 2>&1", open: true},
}

func fromBase64(s string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimRight(strings.ReplaceAll(s, " ", "+"), "=") + strings.Repeat("=", (4-len(strings.TrimRight(s, "="))%4)%4))
	if err != nil {
		return ""
	}
	return string(b)
}

var (
	bash     = regexp.MustCompile(`^\(\)\s*\{[^}]*\}\s*;?\s*`)
	execSync = regexp.MustCompile("execSync\\(\\s*(?:'((?:[^'\\\\]|\\\\.)*)'|\"((?:[^\"\\\\]|\\\\.)*)\"|`([^`]*)`)")
	javaExec = regexp.MustCompile(`(?s)exec\(\s*java\.lang\.Runtime\.getRuntime\(\)\s*,\s*(?:'|&apos;|"|&quot;)(.*?)(?:'|&apos;|"|&quot;)\s*\)`)
	cgiShell = regexp.MustCompile(`(?i)^/cgi-bin/(?:(?:\.|%2e|%%32%65){2}/)+(?:usr/)?bin/(?:ba|da)?sh$`)
)

// exploit answers a request that uses a known flaw at the path that has it. It reports whether it did.
func (q *req) exploit(tags []string) bool {
	p := q.r.URL.Path
	raw, _, _ := strings.Cut(q.r.RequestURI, "?")
	body := string(httpx.Body(q.r))
	has := func(t string) bool { return slices.Contains(tags, t) }
	switch {
	case cgiShell.MatchString(unescape(raw)) || cgiShell.MatchString(raw): // CVE-2021-41773
		if body == "" {
			q.fail(http.StatusForbidden)
			return true
		}
		q.cgi(q.run(body))
		return true
	case has("shellshock") && strings.HasPrefix(p, "/cgi-bin/"):
		for _, l := range q.r.Header {
			for _, v := range l {
				if m := bash.FindString(v); m != "" {
					q.cgi(q.run(v[len(m):]))
					return true
				}
			}
		}
	case strings.HasSuffix(p, "/eval-stdin.php") && strings.Contains(p, "phpunit/"): // CVE-2017-9841
		q.php(body)
		return true
	case has("php-injection") && strings.Contains(unescape(q.r.URL.RawQuery), "auto_prepend_file"): // CVE-2024-4577, CVE-2012-1823
		if strings.Contains(unescape(unescape(q.r.URL.RawQuery)), "php://input") {
			q.php(body)
			return true
		}
	case has("php-injection") && q.thinkPHP():
		return true
	case has("react2shell") && q.r.Method == http.MethodPost && q.r.Header.Get("Next-Action") != "": // CVE-2025-55182
		q.reactServer(body)
		return true
	case strings.HasPrefix(p, "/geoserver/") && javaExec.MatchString(unescape(q.r.URL.RawQuery)+"\n"+body): // CVE-2024-36401
		q.run(unquoteXML(javaExec.FindStringSubmatch(unescape(q.r.URL.RawQuery) + "\n" + body)[1]))
		q.dynamic(http.StatusBadRequest, "application/xml", `<?xml version="1.0" encoding="UTF-8"?><ows:ExceptionReport xmlns:ows="http://www.opengis.net/ows/1.1" version="2.0.0"><ows:Exception exceptionCode="NoApplicableCode"><ows:ExceptionText>java.lang.ClassCastException: class java.lang.ProcessImpl cannot be cast to class org.opengis.feature.type.AttributeDescriptor</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`)
		return true
	}
	for i := range holes {
		if h := &holes[i]; h.path.MatchString(p) && q.inject(h) {
			return true
		}
	}
	return q.readFile(p)
}

// inject runs what was put in a hole. A page that has a proper use as well is left to its own handler for that.
func (q *req) inject(h *hole) bool {
	v := ""
	if h.field == "?" {
		v = unescape(q.r.URL.RawQuery)
	} else {
		v = q.get(strings.Split(h.field, ",")...)
	}
	if h.how != nil {
		v = h.how(v)
	}
	if v == "" || !h.open && !strings.ContainsAny(v, "`;|&$\n") {
		return false
	}
	out := q.run(strings.Replace(h.line, "%s", v, 1))
	if q.r.URL.Path == "/diagnostics" {
		q.page("diagnostics.html", map[string]any{"Host": v, "Output": out})
		return true
	}
	q.html(out)
	return true
}

// cgi sends a CGI program's output: headers up to a blank line, then the body. Output with no headers at all, as
// "cat /etc/passwd" alone gives, is an error to a real server too.
func (q *req) cgi(out string) {
	head, body, ok := strings.Cut(out, "\n\n")
	if strings.HasPrefix(out, "\n") {
		head, body, ok = "", out[1:], true
	}
	ctype := "text/plain"
	for _, l := range strings.Split(head, "\n") {
		k, v, colon := strings.Cut(l, ":")
		if l != "" && !colon {
			ok = false
			break
		}
		if strings.EqualFold(k, "Content-Type") {
			ctype = strings.TrimSpace(v)
		}
	}
	if !ok {
		q.fail(http.StatusBadGateway)
		return
	}
	q.dynamic(http.StatusOK, ctype, body)
}

// reactServer answers the public exploit for React's server components, which has the output sent back in a redirect.
func (q *req) reactServer(body string) {
	m := execSync.FindStringSubmatch(strings.ReplaceAll(body, `\"`, `"`))
	if m == nil {
		q.dynamic(http.StatusInternalServerError, "text/x-component", "0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"development\"}\n1:E{\"digest\":\"2971658870\"}\n", "Vary", "RSC, Next-Router-State-Tree, Next-Router-Prefetch, Next-Router-Segment-Prefetch")
		return
	}
	out := strings.TrimSpace(q.run(strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(m[1] + m[2] + m[3])))
	q.send(http.StatusSeeOther, "text/x-component", nil, "x-action-redirect", "/login?a="+url.QueryEscape(out[:min(len(out), 6000)])+";push", "Cache-Control", "no-store, must-revalidate")
}

func unquoteXML(s string) string {
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&").Replace(s)
}

// Pages with a parameter that names a file, and those parameters.
var (
	includer = regexp.MustCompile(`^/(?:index|download|view|page|file|show|read|include|static|get|image|main|content|template)\.(?:php|jsp|asp|aspx|cgi)$|^/(?:download|view|file|files/download|static|image|api/v1/files|wp-admin/admin-ajax\.php|wp-content/plugins/[A-Za-z0-9_-]+/(?:[A-Za-z0-9_-]+/)*(?:download|filedownload|file)\.php)$`)
	includes = []string{"file", "path", "page", "include", "template", "filename", "document", "doc", "folder", "view", "download", "load", "read", "img", "url", "name", "lang"}
)

// readFile answers a path traversal with the file it leads to on the pretend machine, as far as the web server's user
// may read it. A path that begins by climbing is nginx's to refuse, and an unknown parameter of the front page is no
// flaw of anything: a server that falls for everything is a trap, and scanners check for that.
func (q *req) readFile(p string) bool {
	name := ""
	switch {
	case strings.HasPrefix(p, "/@fs/"): // the Vite development server
		name = unescape(strings.TrimPrefix(p, "/@fs"))
		if name == "/.env" || strings.HasPrefix(name, "/.env.") || strings.HasPrefix(name, "/..") && strings.Contains(name, "/.env") && !strings.Contains(name, "/root/") {
			name = "/var/www/html/.env"
		}
	case climbs(unescape(p)):
		p = unescape(p)
		name = p[strings.LastIndex(p, "..")+2:] // however far up it went, it arrived at the root
	case includer.MatchString(p):
		v := q.get(includes...)
		if v == "" || !strings.HasPrefix(v, "/") && !strings.Contains(v, "../") && !strings.HasPrefix(v, "file:///") && !strings.HasPrefix(v, "php://filter/") {
			return false
		}
		if f, ok := strings.CutPrefix(v, "php://filter/"); ok {
			_, name, _ = strings.Cut(f, "resource=")
			b, ok := q.disk(name)
			if ok && strings.Contains(f, "base64-encode") {
				b = []byte(base64.StdEncoding.EncodeToString(b))
			}
			q.html(string(b))
			return true
		}
		name = strings.TrimPrefix(v, "file://")
		if i := strings.LastIndex(name, "../"); i >= 0 {
			name = name[i+2:]
		}
	default:
		return false
	}
	b, ok := q.disk(name)
	if !ok {
		q.fail(http.StatusNotFound)
		return true
	}
	q.dynamic(http.StatusOK, "text/plain", string(b))
	return true
}

// climbs reports whether p leaves the root from a directory inside it.
func climbs(p string) bool {
	_, ok := clean(p)
	return !ok && strings.Contains(p, "/..") && !strings.HasPrefix(p, "/..")
}

// disk reads a file of the pretend machine as this source sees it, with the web server's rights.
func (q *req) disk(name string) ([]byte, bool) {
	name, _, _ = strings.Cut(name, "\x00")
	if !strings.HasPrefix(name, "/") {
		name = "/var/www/html/" + name
	}
	q.webroot()
	b, err := q.fs(33).ReadFile(name)
	return b, err == nil && len(b) <= 4<<20
}

// ssrf is a page that fetches a URL for its user. It fetches nothing: it knows the cloud metadata services, which is
// what it is used to reach, and to everything else there is no route.
func (q *req) ssrf() {
	target := q.get("url", "uri", "path", "dest", "u", "target", "link", "src")
	if target == "" {
		q.dynamic(http.StatusBadRequest, "application/json", `{"error":"url is required"}`)
		return
	}
	httpx.Log(q.r, event.Event{Kind: event.Download, URL: target, UserAgent: q.r.UserAgent(), Data: map[string]any{"outcome": "answered here", "tool": "web"}})
	body, ok := metadata(q.s.m, target)
	if !ok {
		q.fail(http.StatusBadGateway)
		return
	}
	q.dynamic(http.StatusOK, "text/plain", body)
}

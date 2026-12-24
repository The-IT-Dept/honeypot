package web

import (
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

// rules name the classes of attack seen every day. A match only labels the request; what it is answered depends on
// whether the program it is meant for is here.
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
func (q *req) inspect() {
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
		return
	}
	sess := httpx.Conn(q.r).Sess
	for _, t := range tags {
		sess.Tag(t)
	}
	if len(tags) == 1 && tags[0] == "scanner" {
		return // the session says so already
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

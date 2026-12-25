package web

import (
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/rxsize"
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
	re    *rxsize.Quick
}{
	{"log4shell", anywhere, rxsize.MustQuick(`(?i)\$\{(?:jndi|(?:lower|upper|env|sys|date|main|base64|:)[:-]|[^}]{0,40}\$\{)`)},
	{"traversal", inPath | inBody, rxsize.MustQuick(`(?i)(?:\.\.|%2e%2e|\.%2e|%2e\.|%c0%ae)(?:/|\\|%2f|%5c|%252f|%c0%af)|/etc/(?:passwd|shadow)|/proc/self/|win\.ini|php://filter`)},
	{"sqli", inPath | inBody, rxsize.MustQuick(`(?i)\bunion\b[\s(+]+(?:all[\s+]+)?select\b|\b(?:sleep|benchmark|pg_sleep|updatexml|extractvalue)\s*\(|waitfor\s+delay|information_schema|xp_cmdshell|['"]\s*(?:or|and)\s+['"]?\d+['"]?\s*=`)},
	{"command-injection", anywhere, rxsize.MustQuick("(?i)(?:[;|&`\n]|\\$\\(|\\$\\{IFS\\})\\s*(?:/bin/|/usr/bin/)?(?:wget|curl|cat|id|uname|busybox|sh|bash|nc|ncat|chmod|cd|rm|ping|tftp|ftpget|echo|whoami|ls|python3?|perl|nslookup|killall)(?:[\\s;|&`)<>]|\\$\\{IFS\\}|$)")},
	{"shellshock", inHeaders, rxsize.MustQuick(`\(\)\s*\{[^}]*\}\s*;`)},
	{"ssrf", inPath | inBody, rxsize.MustQuick(`(?i)169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|latest/meta-data|serviceaccount/token|gopher://`)},
	{"php-injection", inPath | inBody, rxsize.MustQuick(`(?i)allow_url_include|auto_prepend_file|call_user_func_array|think\\+app|<\?php|<\?=|php://input|data://text/plain`)},
	{"xxe", inBody, rxsize.MustQuick(`(?i)<!ENTITY\s`)},
	{"xss", inPath | inBody, rxsize.MustQuick(`(?i)<script[\s>]|onerror\s*=|javascript:`)},
	{"template-injection", inPath | inBody, rxsize.MustQuick(`(?i)\{\{.{0,40}[*_].{0,40}\}\}|%\{[^}]*(?:#|@java|ognl)|class\.module\.classLoader|T\(java\.lang|freemarker\.template`)},
	{"deserialisation", anywhere, rxsize.MustQuick(`rO0AB[A-Z]|\xac\xed\x00\x05|O:\d+:"[A-Za-z_\\]+":\d+:\{|AAEAAAD/////`)},
	{"node-injection", inPath | inBody, rxsize.MustQuick(`(?i)child_process|constructor:constructor|mainModule\.require|__proto__`)},
	{"webshell", inPath, rxsize.MustQuick(`(?i)/(?:c99|r57|wso|b374k|alfa|shell|cmd|webshell|indoxploit|mini|up|upl|uploader|x|xx|about|wp-conflg|radio|chosen|bypass|filemanager|fm|k|moon|lock360|ws\d*|1337|\d)\.(?:php\d?|phtml|jspx?|aspx?|ashx)$|/\.well-known/[^?]*\.php`)},
	{"secrets", inPath, rxsize.MustQuick(`(?i)/\.(?:env|git|aws|ssh|svn|hg|npmrc|docker|kube|azure|claude|cursor|mcp|openclaw|vscode)|/(?:id_rsa|credentials|wp-config|terraform\.tf|config\.json|secrets?\.)|/@fs/|heapdump`)},
	{"wordpress", inPath, rxsize.MustQuick(`(?i)/(?:wp-(?:login|admin|content|includes|json|config|cron)|xmlrpc\.php|wlwmanifest)`)},
	{"router", inPath, rxsize.MustQuick(`(?i)^/(?:boaform|GponForm|goform|HNAP1|setup\.cgi|cgi-bin/luci|SDK/webLanguage|device\.rsp|evox|picsdesc|ctrlt|tmUnblock\.cgi|currentsetting\.htm|board\.cgi)`)},
	{"worm", anywhere | inAgent, rxsize.MustQuick(`(?i)mozi\.[am]|/bin/busybox|\b(?:mirai|gafgyt|hajime|zerobot|rondo|redtail)\b|Hello,? World`)},
	{"scanner", inAgent, rxsize.MustQuick(`(?i)zgrab|masscan|nmap|nuclei|nikto|sqlmap|gobuster|dirbuster|dirsearch|feroxbuster|\bffuf|wpscan|censys|shodan|expanse|palo ?alto|leakix|l9explore|l9tcpid|netsystemsresearch|internet-?measurement|odin\b|onyphe|binaryedge|shadowserver|modat|visionheight|cypex|httpx\b|fasthttp|go-http-client|python-requests|aiohttp|libredtail|custom-asynchttpclient|curl/|wget/`)},
}

const scanMax = 64 << 10 // of each part of a request

var callback = regexp.MustCompile(`(?i)(?:ldaps?|rmi|dns|iiop|https?|ftp|tftp)://[^\s"'` + "`" + `<>|;)}\\]{4,300}`)

// form is a body that is one, whatever its header says: a worm sends none, or a wrong one.
var form = regexp.MustCompile(`^[\w.%\[\]-]+=`)

// inspect labels the request with the rules it matches and the exploits it is, tags the session with them, and records
// the labels with the addresses it wanted visited.
func (q *req) inspect() {
	raw := q.r.RequestURI[:min(len(q.r.RequestURI), scanMax)]
	once := httpx.Unescape(raw)
	target := raw + "\n" + once + "\n" + httpx.Unescape(once)
	body := string(httpx.Body(q.r)[:min(len(httpx.Body(q.r)), scanMax)])
	// An address ends where its field does, so the fields are searched one by one.
	at, query, _ := strings.Cut(raw, "?")
	said := []string{httpx.Unescape(at)}
	add := func(v url.Values) {
		for _, k := range slices.Sorted(maps.Keys(v)) {
			said = append(append(said, k), v[k]...)
		}
	}
	add(httpx.Fields(query))
	if form.MatchString(body) {
		add(httpx.Fields(body))
		body += "\n" + httpx.Unescape(body)
	} else {
		said = append(said, strings.ReplaceAll(body, `\/`, "/")) // as JSON may have it
	}
	var hs strings.Builder
	for _, k := range slices.Sorted(maps.Keys(q.r.Header)) {
		if k != "User-Agent" && hs.Len() < scanMax {
			hs.WriteString(k + ": " + strings.Join(q.r.Header[k], "\n") + "\n")
		}
	}
	agent := q.r.UserAgent()
	headers := hs.String() + agent
	var tags []string
	inTarget, inBodies, inHead, inName := rxsize.In(target), rxsize.In(body), rxsize.In(headers), rxsize.In(agent)
	for _, r := range rules {
		if r.where&inPath != 0 && r.re.Match(inTarget) || r.where&inBody != 0 && body != "" && r.re.Match(inBodies) ||
			r.where&inHeaders != 0 && r.re.Match(inHead) || r.where&inAgent != 0 && r.re.Match(inName) {
			tags = append(tags, r.tag)
		}
	}
	asked := rxsize.In(q.r.Method + " " + strings.ReplaceAll(target, "\n/", "\n"+q.r.Method+" /"))
	var all rxsize.Text
	for _, x := range exploits {
		if !x.path.Match(asked) {
			continue
		}
		if x.with != nil && all == (rxsize.Text{}) {
			all = rxsize.In(target + "\n" + headers + "\n" + body)
		}
		if x.with == nil || x.with.Match(all) {
			tags = append(tags, tagged(x.name)...)
			q.marks = append(q.marks, tagged(x.name)...)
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
	for _, u := range callback.FindAllString(plainly(strings.Join(append(said, headers), "\n")), 16) {
		if !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	if len(urls) > 0 {
		e.Data = map[string]any{"urls": urls}
	}
	sess.Log(e)
}

// lookup is one of Log4j's that only says what is in it, which hides a word from whoever looks for that: ${lower:j},
// ${::-j}, ${env:NOSUCH:-j}.
var lookup = regexp.MustCompile(`(?i)\$\{(?:(?:lower|upper|date):([^${}:]*)|[^${}]*?:-([^${}]*))\}`)

// plainly is text with those taken out as Log4j does it, the inner ones first.
func plainly(s string) string {
	for range 8 {
		t := lookup.ReplaceAllString(s, "$1$2")
		if t == s {
			break
		}
		s = t
	}
	return s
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

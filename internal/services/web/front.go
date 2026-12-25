package web

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/world"
)

// program is one that answers for a name of its own, at every path of it. It is on another machine, so that Caddy hands
// on what it says of itself, and what it does not have it says in its own words.
type program struct {
	head  []string // names and values that are in every answer
	ctype string   // of its pages, if not htmlType
	php   bool     // what a visitor put into the web root runs
	icon  []byte
	css   [2]string         // how the address of its style sheet ends, and which of ours is there
	first func(q *req) bool // what does not go by the path alone
	exact map[string]func(*req)
	under map[string]func(*req) // by directory
	none  func(q *req)
}

func (p *program) answer(q *req) {
	q.by, q.head, q.ctype = world.Away, p.head, p.ctype
	at, ok := httpx.CleanPath(q.r.URL.Path)
	if q.path = at; !ok {
		q.path = "/" + strings.TrimLeft(q.r.URL.Path, "/")
	}
	switch {
	case p.php && strings.HasSuffix(q.path, ".php") && q.uploaded():
	case p.css[0] != "" && strings.HasSuffix(q.path, p.css[0]):
		p.dressed(q)
	case p.first != nil && p.first(q):
	case p.exact[q.path] != nil:
		p.exact[q.path](q)
	case q.path == "/favicon.ico" && p.icon != nil:
		q.send(http.StatusOK, "image/x-icon", p.icon)
	default:
		for i := len(q.path) - 1; i > 0; i-- { // the longest first
			if h := p.under[q.path[:i+1]]; h != nil && q.path[i] == '/' {
				h(q)
				return
			}
		}
		p.none(q)
	}
}

// dressed gives the style sheet. It is a short one of ours, with its rules in an order that is only this install's.
func (p *program) dressed(q *req) {
	b, _ := pages.ReadFile("pages/" + p.css[1] + ".css")
	rules := strings.Split(strings.TrimSpace(string(b)), "\n")
	m := q.s.m
	m.Seed.Rand("web/css/"+p.css[1]).Shuffle(len(rules), func(i, j int) { rules[i], rules[j] = rules[j], rules[i] })
	body := strings.Join(rules, "")
	if p.php {
		q.head = q.head[:2:2]
	}
	q.send(http.StatusOK, "text/css", []byte(body), "Last-Modified", deployed(m).UTC().Format(http.TimeFormat), "ETag", fmt.Sprintf(`"%x-%x"`, len(body), deployed(m).UnixMicro()), "Accept-Ranges", "bytes")
}

// always puts what the program says in every answer before the rest. nginx has a name of its own in place of Server.
func (q *req) always(more []string) []string {
	if q.head == nil {
		return more
	}
	more = append(slices.Clone(q.head), more...)
	for i := 0; i+1 < len(more) && !q.s.caddy; i += 2 {
		if more[i] == "Server" {
			return slices.Delete(more, i, i+2)
		}
	}
	return more
}

func (s *site) program(name string) *program {
	s.made.Do(func() { s.programs = s.allPrograms() })
	return s.programs[name]
}

// allPrograms are those that a name can lead to.
func (s *site) allPrograms() map[string]*program {
	return map[string]*program{
		"whm": s.hosting("WHM"), "cpanel": s.hosting("cPanel"), "roundcube": s.roundcube(), "gitlab": s.gitlab(), "confluence": s.confluence(), "jira": s.jira(), "keycloak": s.keycloak(),
		"ivanti": s.ivanti(), "citrix": s.citrix(), "globalprotect": s.globalProtect(), "nextcloud": s.cloud(false), "owncloud": s.cloud(true), "zabbix": s.zabbix(), "phpmyadmin": s.pmaOwn(), "adminer": s.adminer(),
	}
}

// broke records that somebody used a hole of a program, for those whose requests do not say so by themselves.
func (q *req) broke(name string) {
	sess := httpx.Conn(q.r).Sess
	sess.Tag(name)
	sess.Log(event.Event{Kind: attack, Method: q.r.Method, Host: q.r.Host, Path: q.r.RequestURI, UserAgent: q.r.UserAgent(), Tags: []string{name}})
}

// apache is the head of a PHP application on Debian, in its image or not.
func (s *site) apache(of, php string) []string {
	last := map[string][]string{"7.4": {"33"}, "8.1": {"33", "32", "31", "30"}, "8.2": {"29", "28", "27", "26", "24"}}[php]
	return []string{"Server", "Apache/2.4.62 (Debian)", "X-Powered-By", "PHP/" + php + "." + s.m.Pick("web/php/"+of, last...)}
}

// apacheNone is how Apache says that something is not there.
func apacheNone(q *req) {
	q.head = q.head[:2:2] // PHP was not asked
	q.dynamic(http.StatusNotFound, "text/html; charset=iso-8859-1", "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n<address>Apache/2.4.62 (Debian) Server at "+htmlText.Replace(hostOf(q.r))+" Port 80</address>\n</body></html>\n")
}

var htmlText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")

// drawn is a small icon: a shape of 8 by 8 points in white, each row a byte, on a colour. The programs' own are theirs.
// The colour is a little different in each install, or a search for the picture would find them all.
func (s *site) drawn(colour uint32, shape uint64) []byte {
	const n = 16
	for i := range 3 {
		colour ^= uint32(s.m.Seed.Int(fmt.Sprintf("web/icon/%x/%d", shape, i), 8)) << (8 * i) //nolint:gosec // three bits
	}
	var b bytes.Buffer
	w := func(v ...any) {
		for _, x := range v {
			_ = binary.Write(&b, binary.LittleEndian, x)
		}
	}
	const size = 40 + n*n*4 + n*4
	w(uint16(0), uint16(1), uint16(1), uint8(n), uint8(n), uint16(0), uint16(1), uint16(32), uint32(size), uint32(22))
	w(uint32(40), int32(n), int32(2*n), uint16(1), uint16(32), uint32(0), uint32(n*n*4), [4]uint32{})
	for y := n - 1; y >= 0; y-- { // from the bottom up
		for x := range n {
			if shape>>(63-uint(y/2*8+x/2))&1 == 1 {
				w(uint32(0xffffffff))
			} else {
				w(0xff000000 | colour)
			}
		}
	}
	w([n]uint32{}) // nothing is masked
	return b.Bytes()
}

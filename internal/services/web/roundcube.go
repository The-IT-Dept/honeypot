package web

import (
	"cmp"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/world"
)

// roundcubeGadget is the object that ends in a command: what an upload is called goes into the session, where a name that
// starts with an exclamation mark makes PHP read the rest of it as more of the session (CVE-2025-49113).
var roundcubeGadget = regexp.MustCompile(`_gpgconf(?:"|\\22)?;[sS]:\d{1,6}:"((?:[^"\\]|\\.)*)`)

var hexEscape = regexp.MustCompile(`\\([0-9a-fA-F]{2})`)

// roundcube is the webmail of the organisation. In the mailboxes are the letters that IMAP has.
func (s *site) roundcube() *program {
	version := s.m.Pick("web/roundcube", "1.6.10", "1.6.9", "1.6.7", "1.5.9", "1.6.6")
	number := func() int { // as its scripts have it: 10610
		var a, b, c int
		_, _ = fmt.Sscanf(version, "%d.%d.%d", &a, &b, &c)
		return a*10000 + b*100 + c
	}()
	const page = "text/html; charset=UTF-8"
	more := []string{"Cache-Control", "private, no-cache, no-store, must-revalidate, post-check=0, pre-check=0", "Content-Language", "en", "X-DNS-Prefetch-Control", "off", "X-Frame-Options", "sameorigin"}
	token := func(q *req) string { return s.m.Seed.Hex("web/roundcube/token/"+q.source(), 32) }
	data := func(q *req) map[string]any {
		return map[string]any{"Version": version, "Number": template.JS(strconv.Itoa(number)), //nolint:gosec // digits
			"Token": token(q), "Title": s.m.Story.Called("Webmail"), "User": q.get("_user")}
	}
	index := func(q *req) {
		v := httpx.Query(q.r)
		task, action := cmp.Or(v.Get("_task"), "mail"), cmp.Or(q.get("_action"), "list")
		in, user := q.signedIn("roundcube_sessid"), q.noted("roundcube user")
		if task == "logout" {
			in = false
		}
		if q.r.Method == http.MethodPost && q.get("_action") == "login" || q.get("_user") != "" && !in {
			user, pass := q.get("_user"), q.get("_pass")
			name, _, _ := strings.Cut(user, "@")
			if ok := q.enter(name, pass); !ok {
				d := data(q)
				d["Failed"] = true
				q.pageAs(http.StatusUnauthorized, "roundcube.html", d, more...)
				return
			}
			q.note("roundcube user", name)
			q.redirect("./?_task=mail&_token="+token(q), append(slices.Clone(more), "Set-Cookie", "roundcube_sessid="+s.seal("roundcube_sessid", 26)+"; path=/"+q.secure()+"; HttpOnly", "Set-Cookie", "roundcube_sessauth="+event.NewID()+event.NewID()[:6]+"; path=/"+q.secure()+"; HttpOnly")...)
			return
		}
		if !in {
			q.page("roundcube.html", data(q), append(slices.Clone(more), "Set-Cookie", "roundcube_sessid="+event.NewID()+event.NewID()[:10]+"; path=/"+q.secure()+"; HttpOnly")...)
			return
		}
		user = cmp.Or(user, s.k.person)
		letters := world.Letters(s.m, user)
		d := data(q)
		d["In"], d["Name"], d["Address"] = true, user, user+"@"+s.m.Domain
		type row struct {
			UID int
			world.Letter
		}
		var rows []row
		for i, l := range slices.Backward(letters) { // the newest first
			rows = append(rows, row{i + 1, l})
		}
		d["Letters"] = rows
		switch {
		case action == "upload":
			q.roundcubeUpload(more)
			return
		case v.Get("_uid") != "":
			n, _ := strconv.Atoi(v.Get("_uid"))
			if n < 1 || n > len(letters) {
				q.dynamic(http.StatusNotFound, page, "<h1>SERVICE CURRENTLY NOT AVAILABLE!</h1>", more...)
				return
			}
			l := letters[n-1]
			if action == "viewsource" {
				q.dynamic(http.StatusOK, "text/plain; charset=UTF-8", l.Head+l.Body, more...)
				return
			}
			d["Letter"] = l
		case v.Get("_remote") != "":
			var b strings.Builder
			for i, l := range slices.Backward(letters) {
				fmt.Fprintf(&b, "this.add_message_row(%d,%s,{\"seen\":1},false);\n", i+1, toJSON(map[string]string{"subject": html.EscapeString(l.Subject), "fromto": html.EscapeString(l.From[1]), "date": l.At.Format("2006-01-02 15:04"), "size": strconv.Itoa(len(l.Head)+len(l.Body)) + " B"}))
			}
			q.dynamic(http.StatusOK, "application/json; charset=UTF-8", toJSON(map[string]any{"action": action, "unlock": 0, "env": map[string]any{"messagecount": len(letters), "pagecount": 1, "exists": len(letters)}, "exec": b.String()}), more...)
			return
		}
		q.page("roundcube.html", d, more...)
	}
	text := func(b string) func(*req) {
		return func(q *req) { q.head = q.head[:2:2]; q.send(http.StatusOK, "", []byte(b)) }
	}
	return &program{head: s.apache("roundcube", "8.1"), php: true, css: [2]string{"/skins/elastic/styles/styles.min.css", "roundcube"}, icon: s.drawn(0x37beff, 0x18_3c_7e_ff_81_a5_99_ff), none: apacheNone, exact: map[string]func(*req){"/": index, "/index.php": index,
		"/CHANGELOG.md": text("# Changelog Roundcube Webmail\n\n## Release " + version + "\n"), "/README.md": text("Roundcube Webmail\n=================\n[roundcube.net](https://roundcube.net)\n"),
		"/program/js/app.min.js": func(q *req) {
			q.send(http.StatusOK, "application/javascript", []byte("/* Roundcube Webmail "+version+" */\n"))
		}}}
}

// roundcubeUpload takes a file for a contact or an identity. The one that is named after an object runs what is in it,
// and says nothing of what that printed.
func (q *req) roundcubeUpload(more []string) {
	said := []string{httpx.Unescape(q.r.URL.RawQuery)}
	files := q.sent()
	for _, f := range files {
		said = append(said, f.name)
	}
	for _, v := range said {
		if m := roundcubeGadget.FindStringSubmatch(v); m != nil {
			cmd := hexEscape.ReplaceAllStringFunc(m[1], func(s string) string { return string([]byte{unhex(s[1])<<4 | unhex(s[2])}) })
			q.run(strings.TrimSuffix(strings.TrimSpace(cmd), "#"))
			break
		}
	}
	name := ""
	if len(files) > 0 {
		name = path.Base(files[0].name)
	}
	q.dynamic(http.StatusOK, "text/html; charset=UTF-8", "<!DOCTYPE html>\n<html lang=\"en\">\n<head><title></title></head>\n<body>\n<script>\nif (window.parent && parent.rcmail) parent.rcmail.iframe_loaded("+toJSON(map[string]any{"action": "upload", "exec": "this.add2attachment_list(\"rcmfile1\"," + toJSON(map[string]string{"name": html.EscapeString(name[:min(len(name), 100)])}) + ");\n"})+");\n</script>\n</body>\n</html>", more...)
}

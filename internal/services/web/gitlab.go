package web

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/story"
)

// djvuCommand is what a picture's note makes the reader of it run (CVE-2021-22204, by which CVE-2021-22205).
var djvuCommand = regexp.MustCompile("(?s)qx\\s*(?:\\{(.*?)\\}|\\((.*?)\\)|/(.*?)/)|`([^`]+)`|system\\s*\\(\\s*['\"](.*?)['\"]\\s*\\)")

// gitlab is where the organisation keeps its code: what is cloned from it is the repository that the site was deployed
// from. The release has the uploads that anybody may make, whose pictures run commands.
func (s *site) gitlab() *program {
	version, revision := s.m.Pick("web/gitlab", "13.9.3-ee", "13.10.2-ee", "13.8.6-ee", "13.7.7-ee"), s.m.Seed.Hex("web/gitlab/rev", 11)
	const cookie = "_gitlab_session"
	project := s.m.Story.Name(story.Repository, "web")
	if !strings.Contains(project, "/") {
		project = s.m.Story.Team + "/" + project
	}
	id := 10 + s.m.Seed.Int("web/pypirc", 90) // the one that .pypirc names
	csrf := func() string { b := make([]byte, 64); _, _ = rand.Read(b); return base64.StdEncoding.EncodeToString(b) }
	data := func(q *req) map[string]any {
		return map[string]any{"Token": csrf(), "Project": project, "Name": path.Base(project), "At": deployed(s.m).UTC(), "Host": hostOf(q.r), "Version": version, "Revision": revision, "Path": q.path}
	}
	fresh := func(q *req) []string {
		return []string{"Cache-Control", "max-age=0, private, must-revalidate", "Set-Cookie", cookie + "=" + s.seal("none", 32) + "; path=/; expires=" + time.Now().UTC().Add(2*time.Hour).Format(http.TimeFormat) + "; HttpOnly"}
	}
	in := func(q *req) bool {
		return q.signedIn(cookie)
	}
	token := func(q *req) bool { // or by a session
		t := cmpString(q.r.Header.Get("Private-Token"), q.get("private_token"), strings.TrimPrefix(q.r.Header.Get("Authorization"), "Bearer "))
		if t == "" {
			return in(q)
		}
		ok := t == s.k.GitLab
		q.offered("private-token", t, ok)
		return ok
	}
	signIn := func(q *req) {
		d := data(q)
		if q.r.Method == http.MethodPost {
			user := q.get("user[login]", "username")
			if q.enter(user, q.get("user[password]", "password"), "root") {
				q.note("gitlab user", user)
				q.redirect(q.origin()+"/", "Set-Cookie", q.session(cookie, 32))
				return
			}
			d["Failed"] = true
		}
		q.page("gitlab.html", d, fresh(q)...)
	}
	ourProject := func(q *req) map[string]any {
		return map[string]any{"id": id, "description": "", "name": path.Base(project), "path": path.Base(project), "path_with_namespace": project, "default_branch": "main", "visibility": "public", "ssh_url_to_repo": "git@" + hostOf(q.r) + ":" + project + ".git", "http_url_to_repo": q.origin() + "/" + project + ".git", "web_url": q.origin() + "/" + project, "star_count": 0, "forks_count": 0, "last_activity_at": deployed(s.m).UTC().Format("2006-01-02T15:04:05.000Z")}
	}
	api := func(q *req) {
		no := func(code int, m string) { q.dynamic(code, "application/json", `{"message":"`+m+`"}`) }
		at, ok := strings.TrimPrefix(q.path, "/api/v4"), token(q)
		one := fmt.Sprintf("/projects/%d", id)
		switch {
		case at == "/projects":
			q.json(toJSON([]any{ourProject(q)}), "X-Total", "1", "X-Page", "1", "X-Per-Page", "20")
		case at == one || at == "/projects/"+project:
			q.json(toJSON(ourProject(q)))
		case at == one+"/repository/tree":
			var l []any
			for _, n := range sorted(s.repo().work) {
				if !strings.Contains(n, "/") {
					l = append(l, map[string]string{"id": s.m.Seed.Hex("web/gitlab/blob/"+n, 40), "name": n, "type": "blob", "path": n, "mode": "100644"})
				}
			}
			q.json(toJSON(l))
		case !ok:
			no(http.StatusUnauthorized, "401 Unauthorized")
		case at == "/version":
			q.json(`{"version":"` + version + `","revision":"` + revision + `"}`)
		case at == "/user":
			q.json(toJSON(map[string]any{"id": 2, "username": s.k.person, "name": s.k.person, "state": "active", "email": s.k.person + "@" + s.m.Domain, "is_admin": false}))
		case at == "/users":
			var l []any
			for i, u := range append([]string{"root"}, s.staff...) {
				l = append(l, map[string]any{"id": i + 1, "username": u, "name": u, "state": "active", "web_url": q.origin() + "/" + u})
			}
			q.json(toJSON(l))
		case at == one+"/variables":
			q.json(toJSON([]any{map[string]any{"variable_type": "env_var", "key": "REGISTRY_PASSWORD", "value": s.k.Registry, "protected": false, "masked": true, "environment_scope": "*"}}))
		case at == "/groups" || at == "/runners" || at == "/personal_access_tokens":
			q.json("[]")
		default:
			no(http.StatusNotFound, "404 Not Found")
		}
	}
	upload := func(q *req) { // the picture is read before anybody asks who sent it
		for _, f := range q.sent() {
			if m := djvuCommand.FindSubmatch(f.data[:min(len(f.data), 256<<10)]); m != nil && bytes.Contains(f.data[:min(len(f.data), 4096)], []byte("AT&TFORM")) {
				for _, c := range m[1:] {
					if len(c) > 0 {
						_, _ = q.runAs("git", string(c))
						break
					}
				}
			}
		}
		q.dynamic(http.StatusUnprocessableEntity, "text/html; charset=utf-8", "<!DOCTYPE html>\n<html>\n<head>\n  <meta content=\"width=device-width, initial-scale=1, maximum-scale=1\" name=\"viewport\">\n  <title>The change you requested was rejected (422)</title>\n</head>\n<body>\n  <h1>\n    422\n  </h1>\n  <div class=\"container\">\n    <h3>The change you requested was rejected.</h3>\n    <hr />\n    <p>Make sure you have access to the thing you tried to change.</p>\n    <p>Please contact your GitLab administrator if you think this is a mistake.</p>\n    <a href=\"javascript:history.back()\" class=\"js-go-back go-back\">Go back</a>\n  </div>\n</body>\n</html>\n")
	}
	page := func(kind string) func(*req) {
		return func(q *req) {
			d := data(q)
			d[kind], d["In"], d["Files"] = true, in(q), sorted(s.repo().work)
			q.pageAs(map[bool]int{true: http.StatusNotFound, false: http.StatusOK}[kind == "Missing"], "gitlab.html", d, fresh(q)[:2]...)
		}
	}
	p := &program{ctype: "text/html; charset=utf-8", head: []string{"Server", "nginx", "X-Content-Type-Options", "nosniff", "X-Frame-Options", "DENY", "X-Xss-Protection", "1; mode=block", "X-Ua-Compatible", "IE=edge", "Referrer-Policy", "strict-origin-when-cross-origin"}, css: [2]string{".css", "gitlab"}, icon: s.drawn(0xfc6d26, 0x42_42_e7_ff_7e_3c_18_00),
		exact: map[string]func(*req){
			"/": func(q *req) {
				if !in(q) {
					q.redirect(q.origin()+"/users/sign_in", fresh(q)...)
					return
				}
				page("Explore")(q)
			},
			"/users/sign_in": signIn, "/explore": page("Explore"), "/explore/projects": page("Explore"), "/public": page("Explore"), "/" + project: page("One"), "/uploads/user": upload, "/uploads/personal_snippet": upload,
			"/users/password/new": page("Forgot"), "/users/sign_up": func(q *req) { q.redirect(q.origin() + "/users/sign_in") },
			"/users/password": func(q *req) { // the address may be a list, and the second in it gets the letter too (CVE-2023-7028)
				var to []string
				for k, v := range q.values() {
					if strings.HasPrefix(k, "user[email]") {
						to = append(to, v...)
					}
				}
				if slices.Sort(to); len(to) > 0 {
					httpx.Log(q.r, event.Event{Kind: event.Login, User: event.Cut(strings.Join(to, ","), 300), Path: q.path, Data: map[string]any{"accepted": false, "method": "reset"}})
				}
				q.redirect(q.origin()+"/users/sign_in", fresh(q)...)
			},
			"/robots.txt": func(q *req) {
				q.send(http.StatusOK, "text/plain", []byte("User-Agent: *\nDisallow: /autocomplete/users\nDisallow: /search\nDisallow: /admin\nDisallow: /profile\nDisallow: /dashboard\nDisallow: /users\nDisallow: /api/v*\nDisallow: /help\nDisallow: /s/\n"))
			},
			"/-/health": func(q *req) { q.fail(http.StatusNotFound) },
			"/-/manifest.json": func(q *req) {
				q.json(`{"name":"GitLab","short_name":"GitLab","start_url":"/explore","display":"browser","orientation":"any","background_color":"#fff","theme_color":"#e24329"}`)
			},
		}, under: map[string]func(*req){"/api/v4/": api, "/uploads/": upload}, none: page("Missing")}
	p.first = func(q *req) bool { return q.cloned(project) }
	return p
}

// cloned serves the repository in the old way, file by file, which git falls back to when a server knows no other.
func (q *req) cloned(project string) bool {
	rest, ok := strings.CutPrefix(q.path, "/"+project+".git/")
	if !ok {
		return false
	}
	r := q.s.repo()
	b, there := r.dotGit[rest]
	ctype := "application/octet-stream"
	if rest == "info/refs" {
		there, ctype = true, "text/plain; charset=utf-8"
		b = nil
		for _, k := range sorted(r.dotGit) {
			if strings.HasPrefix(k, "refs/heads/") {
				b = append(b, strings.TrimSpace(string(r.dotGit[k]))+"\t"+k+"\n"...)
			}
		}
	}
	if !there || !strings.HasPrefix(rest, "objects/") && rest != "HEAD" && rest != "info/refs" {
		q.dynamic(http.StatusNotFound, "text/plain; charset=utf-8", "Not Found\n")
		return true
	}
	q.send(http.StatusOK, ctype, b, "Cache-Control", "no-cache")
	return true
}

func cmpString(l ...string) string {
	for _, s := range l {
		if s != "" {
			return s
		}
	}
	return ""
}

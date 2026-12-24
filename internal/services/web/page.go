package web

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/the-it-dept/honeypot/internal/world"
)

//go:embed pages
var pages embed.FS

var tmpl = template.Must(template.New("").ParseFS(pages, "pages/*.html"))

// page renders one of the embedded pages.
func (q *req) page(name string, data map[string]any, more ...string) {
	q.pageAs(http.StatusOK, name, data, more...)
}

func (q *req) pageAs(code int, name string, data map[string]any, more ...string) {
	if data == nil {
		data = map[string]any{}
	}
	data["M"], data["Own"], data["Port"] = q.s.m, q.s.own, q.port
	if data["PageTitle"] == nil {
		data["PageTitle"] = q.s.own.Title
	}
	if st := q.s.m.Story; st.HasOn("nextjs", q.port) {
		data["Scripts"] = q.s.chunks()
		more = append(more, "X-Powered-By", "Next.js")
	} else if st.HasOn("vite", q.port) {
		data["Module"] = "/@vite/client"
	}
	var b strings.Builder
	if err := tmpl.ExecuteTemplate(&b, name, data); err != nil {
		q.s.d.Log.Error("web page", "page", name, "error", err)
		q.fail(http.StatusBadGateway)
		return
	}
	q.dynamic(code, "text/html; charset=UTF-8", b.String(), more...)
}

// origin is the site's own address as this client knows it.
func (q *req) origin() string {
	scheme := "http"
	if q.r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + q.r.Host
}

func (q *req) token(label string, n int) string {
	return world.Token(q.s.m.Seed, "web/"+label, letters, n)
}

// toJSON is for replies whose values may hold what the client sent.
func toJSON(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// signInScript is a small script of our own in place of a product's bundle: it draws the form that the bundle would,
// and sends it where that sends it.
func signInScript(title, to, user, pass string, asJSON bool) string {
	send := "new URLSearchParams(d)"
	head := ""
	if asJSON {
		send, head = "JSON.stringify(Object.fromEntries(d))", `headers:{"Content-Type":"application/json"},`
	}
	return fmt.Sprintf(`document.addEventListener("DOMContentLoaded",function(){var b=document.createElement("form");b.style.cssText="max-width:320px;margin:15vh auto;font-family:sans-serif";b.innerHTML='<h2>%s</h2><p><input name=%s placeholder=Username></p><p><input name=%s type=password placeholder=Password></p><p><button>Log in</button></p><p></p>';b.onsubmit=function(e){e.preventDefault();var d=new FormData(b);fetch(%q,{method:"POST",%sbody:%s}).then(function(r){if(r.ok)location.reload();else b.lastChild.textContent="Invalid username or password"})};document.body.appendChild(b)});`, title, user, pass, to, head, send)
}

package web

import (
	"cmp"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/httpx"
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
	data["M"], data["Port"] = q.s.m, q.port
	b, ok := q.rendered(name, data)
	if !ok {
		return
	}
	defer q.holding(len(b))()
	q.dynamic(code, cmp.Or(q.ctype, htmlType), b, more...)
}

// htmlType is what most programs say a page is. Those that say it another way have a type of their own.
const htmlType = "text/html; charset=UTF-8"

// longest is how much a page may be: what is shown of a request's own text, five times as long once it is escaped.
const longest = 12 << 20

// rendered is a template with data in it. If it cannot be had, that has been answered: a page says what it was sent, and
// what a database has, so it takes the memory for that from the visitor.
func (q *req) rendered(name string, data any) (string, bool) {
	b := budget.NewText(q.r.Context(), longest, nil)
	err := tmpl.ExecuteTemplate(b, name, data)
	switch {
	case err == nil:
		return b.String(), true
	case b.Err() != nil:
		q.w.Abort(err)
	default:
		q.s.d.Log.Error("web page", "page", name, "error", err)
		q.fail(http.StatusBadGateway)
	}
	return "", false
}

// holding keeps the account of an answer of n bytes until back is called, for a client who reads slowly makes us
// keep it. Without room for it nothing is held, and the connection ends.
func (q *req) holding(n int) (back func()) {
	c := httpx.Conn(q.r)
	if n <= 64<<10 || c == nil {
		return func() {}
	}
	n *= 2 // as text, and as what is written
	if err := c.Hold.Charge(int64(n)); err != nil {
		q.w.Abort(err)
		return func() {}
	}
	return func() { c.Hold.Release(int64(n)) }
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
	return q.s.token(label, n)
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

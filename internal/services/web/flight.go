package web

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What a browser sends to a server function of React's: fields with numbers for names, each of them JSON, whose strings
// may point into the other fields. "$1:a:b" is the member b of the member a of field 1. React went along the members
// without asking whether they were the object's own, so that "$1:constructor:constructor" was the function that makes
// functions, and an object that says it is a chunk of React's own was taken for one, with a script in its _response
// (CVE-2025-55182).
type flight struct {
	fields map[string]string
	values map[string]any
	left   int // steps along pointers
}

func (q *req) flight() *flight {
	f := &flight{fields: map[string]string{}, values: map[string]any{}, left: 200}
	b := httpx.Body(q.r)
	if t, _, _ := mime.ParseMediaType(q.r.Header.Get("Content-Type")); strings.HasPrefix(t, "multipart/") {
		for k, v := range q.values() {
			// Some send fields for bound arguments: 1_$ACTION_0:0.
			if i := strings.LastIndexByte(k, ':'); strings.Contains(k, "$ACTION_") && i > 0 {
				k = k[i+1:]
			}
			if _, err := strconv.Atoi(k); err == nil && len(v) > 0 {
				f.fields[k] = narrow(v[0])
			}
		}
	} else {
		f.fields["0"] = string(b)
	}
	for k, s := range f.fields {
		var v any
		if jsonsize.Decode(q.r.Context(), []byte(s), &v) == nil {
			f.values[k] = v
		}
	}
	return f
}

// narrow is a field that was sent as UTF-16, which hides it from filters. The parser of the forms goes by what the part
// says of itself; here the text shows it, for no JSON begins with a letter and a zero.
func narrow(s string) string {
	if len(s) < 4 || len(s)%2 != 0 || s[1] != 0 || s[3] != 0 {
		return s
	}
	u := make([]uint16, len(s)/2)
	for i := range u {
		u[i] = uint16(s[2*i]) | uint16(s[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// script is what field 0 wants run: the _prefix of a chunk that somebody made up. broken is set if a pointer goes
// through something that is not there, which is an error and how scanners ask without running anything.
func (f *flight) script() (src string, broken bool) {
	for _, k := range sorted(f.values) {
		if s, ok := f.prefix(f.values[k], 0); ok {
			return s, false
		}
	}
	return "", f.broken(f.values["0"], 0)
}

func (f *flight) prefix(v any, depth int) (string, bool) {
	if f.left--; depth > 12 || f.left < 0 {
		return "", false
	}
	switch v := v.(type) {
	case map[string]any:
		if r, ok := v["_response"]; ok {
			if m, ok := f.follow(r).(map[string]any); ok {
				if s, ok := f.follow(m["_prefix"]).(string); ok && s != "" {
					return s, true
				}
			}
		}
		for _, k := range sorted(v) {
			if s, ok := f.prefix(v[k], depth+1); ok {
				return s, true
			}
		}
	case []any:
		for _, w := range v {
			if s, ok := f.prefix(w, depth+1); ok {
				return s, true
			}
		}
	}
	return "", false
}

// follow is what a string that points somewhere points to.
func (f *flight) follow(v any) any {
	for range 8 {
		s, ok := v.(string)
		if !ok || !strings.HasPrefix(s, "$") {
			return v
		}
		if strings.HasPrefix(s, "$$") {
			return s[1:]
		}
		path := strings.Split(strings.TrimLeft(s, "$@"), ":")
		to, ok := f.values[path[0]]
		if !ok {
			return v
		}
		for _, k := range path[1:] {
			m, _ := to.(map[string]any)
			to = m[k]
		}
		v = to
	}
	return nil
}

func (f *flight) broken(v any, depth int) bool {
	if f.left--; depth > 12 || f.left < 0 {
		return false
	}
	switch v := v.(type) {
	case map[string]any:
		for _, w := range v {
			if f.broken(w, depth+1) {
				return true
			}
		}
	case []any:
		for _, w := range v {
			if f.broken(w, depth+1) {
				return true
			}
		}
	case string:
		path := strings.Split(strings.TrimPrefix(strings.TrimPrefix(v, "$"), "@"), ":")
		to, ok := f.values[path[0]]
		if !strings.HasPrefix(v, "$") || !ok || len(path) < 3 {
			return false
		}
		for _, k := range path[1 : len(path)-1] { // the last may be missing
			m, isMap := to.(map[string]any)
			if to = m[k]; to == nil && (!isMap || k != "constructor" && k != "__proto__" && k != "toString" && k != "hasOwnProperty") {
				return true
			} else if to == nil {
				return false // what every object has
			}
		}
	}
	return false
}

// middle is the program that a Next.js site has in front of its pages, which sends those who are not signed in away.
// A header with its own name in it five times made Next.js think it had been there already (CVE-2025-29927).
func (q *req) middle() bool {
	h := q.r.Header.Get("X-Middleware-Subrequest")
	if h == "" || !nextSkips(world.NextVersion(q.s.m)) {
		return false
	}
	for _, name := range []string{"middleware", "src/middleware"} {
		n := 0
		for _, w := range strings.Split(h, ":") {
			if w == name {
				n++
			}
		}
		if n >= 5 {
			return true
		}
	}
	return false
}

// nextSkips reports whether a release has that hole: 15.2.3 closed it.
func nextSkips(v string) bool {
	return strings.HasPrefix(v, "15.0.") || strings.HasPrefix(v, "15.1.") || v == "15.2.0" || v == "15.2.1" || v == "15.2.2"
}

// jsDisk is the file system as a script of Node's sees it.
type jsDisk struct{ q *req }

func (d jsDisk) Stat(p string) (size int64, dir, ok bool) {
	d.q.webroot()
	i, err := d.q.fs(33).Stat(p)
	if err != nil {
		return 0, false, false
	}
	return i.Len(), i.Mode.IsDir(), true
}

func (d jsDisk) List(p string) (names []string, ok bool) {
	d.q.webroot()
	l, err := d.q.fs(33).ReadDir(p)
	for _, i := range l[:min(len(l), 2000)] {
		names = append(names, path.Base(i.Path))
	}
	return names, err == nil
}

func (d jsDisk) Writable(p string) bool {
	d.q.webroot()
	i, err := d.q.fs(33).Stat(p)
	if err != nil || !i.Mode.IsDir() {
		return err == nil && d.q.fs(33).MayWrite(p, true) == nil
	}
	return i.Mode&0o002 != 0 || i.UID == 33 && i.Mode&0o200 != 0 || i.GID == 33 && i.Mode&0o020 != 0
}

func (d jsDisk) Append(p string, b []byte) bool {
	d.q.webroot()
	d.q.keep(p, b)
	return d.q.fs(33).AppendFile(p, b, 0o644) == nil
}

func (d jsDisk) Remove(p string) bool { return d.q.fs(33).RemoveAll(p) == nil }
func (d jsDisk) Mkdir(p string) bool  { d.q.webroot(); return d.q.fs(33).MkdirAll(p, 0o755) == nil }
func (d jsDisk) Chmod(p string, mode int) bool {
	return d.q.fs(33).Chmod(p, fs.FileMode(mode)&fs.ModePerm) == nil //nolint:gosec // nine bits of it
}

// away sends somebody who is not signed in to where they can be. In Next.js the middleware does that, and says so to
// the site's own scripts in a header.
func (q *req) away() {
	if !q.s.m.Story.HasOn("nextjs", q.port) || q.s.m.Story.AllBait() {
		q.redirect("/login")
		return
	}
	if q.r.Header.Get("X-Nextjs-Data") != "" {
		q.send(http.StatusOK, "", nil, "x-nextjs-redirect", "/login", "x-middleware-cache", "no-cache", "X-Powered-By", "Next.js")
		return
	}
	q.send(http.StatusTemporaryRedirect, "", []byte("/login"), "Location", "/login")
}

package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	root    = "/var/www/html"
	uploads = root + "/uploads"
)

// fs is the pretend machine's file system as this source sees it, for a user.
func (q *req) fs(uid int) *vfs.FS {
	return q.s.d.Homes.For(shell.HomeKey(httpx.Conn(q.r).Sess.Src.Addr())).As(uid, uid)
}

// parts calls f for each part of a multipart body, up to 32 of them.
func (q *req) parts(f func(p *multipart.Part, data []byte)) {
	t, params, err := mime.ParseMediaType(q.r.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(t, "multipart/") || params["boundary"] == "" {
		return
	}
	mr := multipart.NewReader(bytes.NewReader(httpx.Body(q.r)), params["boundary"])
	for range 32 {
		p, err := mr.NextRawPart() // raw: nothing is decoded
		if err != nil {
			return
		}
		b, err := io.ReadAll(p) // of a body that is in memory and bounded already
		if err != nil {
			return
		}
		f(p, b)
	}
}

// body adds the fields of the request's body to v.
func (q *req) body(v url.Values) {
	b := httpx.Body(q.r)
	if len(b) == 0 {
		return
	}
	add := func(k, s string) {
		if len(v) < 1000 {
			v.Add(k, s)
		}
	}
	switch ct := q.r.Header.Get("Content-Type"); {
	case strings.HasPrefix(ct, "multipart/"):
		q.parts(func(p *multipart.Part, data []byte) {
			if p.FileName() == "" {
				add(p.FormName(), string(data))
			}
		})
	case b[0] == '{':
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return
		}
		for k, x := range m {
			switch x := x.(type) {
			case string:
				add(k, x)
			case float64, bool:
				add(k, fmt.Sprint(x))
			case map[string]any: // {"user":{"name":…}}
				for k, y := range x {
					if s, ok := y.(string); ok {
						add(k, s)
					}
				}
			}
		}
	default:
		f, _ := url.ParseQuery(string(b[:min(len(b), 256<<10)]))
		for k, l := range f {
			for _, s := range l {
				add(k, s)
			}
		}
	}
}

// capture keeps the files in a request, whatever its path: attackers upload to pages that are not there too.
func (q *req) capture() {
	switch q.r.Method {
	case http.MethodPost:
		q.parts(func(p *multipart.Part, data []byte) {
			if p.FileName() != "" {
				q.keep(p.FileName(), data)
			}
		})
	case http.MethodPut:
		if b := httpx.Body(q.r); len(b) > 0 {
			q.keep(q.r.URL.Path, b)
		}
	}
}

func (q *req) keep(name string, data []byte) {
	sum, _ := q.s.d.Quarantine.Put(data)
	httpx.Conn(q.r).Sess.Tag("upload")
	httpx.Log(q.r, event.Event{Kind: event.FileUpload, File: name, SHA256: sum, Size: int64(len(data)), Path: q.r.URL.Path, UserAgent: q.r.UserAgent()})
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._ -]{0,99}$`)

// store puts the uploaded files in the web root this source sees, and returns their names.
func (q *req) store() (names []string) {
	q.webroot()
	fs := q.fs(33)
	q.parts(func(p *multipart.Part, data []byte) {
		n := path.Base(strings.ReplaceAll(p.FileName(), `\`, "/"))
		if plainName.MatchString(n) && fs.WriteFile(uploads+"/"+n, data, 0o644) == nil {
			names = append(names, n)
		}
	})
	return names
}

// webroot gives the web server a root in the file system of this source, which the pretend machine does not come with.
func (q *req) webroot() {
	fs := q.fs(0)
	if _, err := fs.Stat(uploads); err == nil || fs.MkdirAll(uploads, 0o755) != nil {
		return
	}
	for _, n := range []string{"/.env", "/robots.txt", "/config.json", "/.gitignore", "/docker-compose.yml"} {
		if f := q.s.files[n]; f != nil && fs.WriteFile(root+n, f.body, 0o644) == nil {
			_ = fs.Chtimes(root+n, f.mtime)
		}
	}
	at := q.s.files["/.env"].mtime
	for _, p := range []string{root + "/.env", root + "/config.json", uploads, root} {
		_ = fs.Chown(p, 33, 33)
		_ = fs.Chtimes(p, at)
	}
}

// uploaded serves a file this source uploaded before, or wrote with a command. PHP runs, so a web shell works.
func (q *req) uploaded() bool {
	fs := q.fs(33)
	i, err := fs.Stat(root + q.path)
	if err != nil || !i.Mode.IsRegular() || i.UID != 33 || strings.HasPrefix(path.Base(q.path), ".") {
		return false
	}
	b, err := fs.ReadFile(root + q.path)
	if err != nil {
		return false
	}
	if strings.HasPrefix(path.Ext(q.path), ".ph") {
		q.php(string(b))
		return true
	}
	if q.r.Method == http.MethodPost {
		return false
	}
	q.static(&file{body: b, mtime: i.MTime})
	return true
}

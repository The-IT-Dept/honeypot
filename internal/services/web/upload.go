package web

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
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
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

const root = "/var/www/html"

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
		if jsonsize.Decode(q.r.Context(), b, &m) != nil {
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
		f := httpx.Fields(string(b[:min(len(b), 256<<10)]))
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
			if size, sum := httpx.Sample(q.r); sum != "" { // the rest is in the quarantine already
				q.uploadedAs(q.r.URL.Path, sum, size)
				return
			}
			q.keep(q.r.URL.Path, b)
		}
	}
}

func (q *req) keep(name string, data []byte) {
	if q.kept++; q.kept > 64 {
		return
	}
	sum, _ := q.s.d.Quarantine.Put(data)
	q.uploadedAs(name, sum, int64(len(data)))
}

func (q *req) uploadedAs(name, sum string, size int64) {
	httpx.Conn(q.r).Sess.Tag("upload")
	httpx.Log(q.r, event.Event{Kind: event.FileUpload, File: name, SHA256: sum, Size: size, Path: q.r.URL.Path, UserAgent: q.r.UserAgent()})
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._ -]{0,99}$`)

// store puts the uploaded files in a directory of the web root this source sees, and returns their names.
func (q *req) store(dir string) (names []string) {
	q.webroot()
	fs := q.fs(33)
	if fs.MkdirAll(dir, 0o755) != nil {
		return nil
	}
	q.parts(func(p *multipart.Part, data []byte) {
		n := path.Base(strings.ReplaceAll(p.FileName(), `\`, "/"))
		if plainName.MatchString(n) && fs.WriteFile(dir+"/"+n, data, 0o644) == nil {
			names = append(names, n)
		}
	})
	return names
}

// sent are the files in the request.
func (q *req) sent() (l []sentFile) {
	q.parts(func(p *multipart.Part, data []byte) {
		if p.FileName() != "" {
			l = append(l, sentFile{p.FileName(), data})
		}
	})
	return l
}

type sentFile struct {
	name string
	data []byte
}

var url64 = base64.URLEncoding.WithPadding(base64.NoPadding)

// put writes a file somewhere below the web root for a program with that right, making the directories.
func (q *req) put(p string, data []byte) bool {
	q.webroot()
	fs := q.fs(33)
	return strings.HasPrefix(p, "/") && fs.MkdirAll(path.Dir(p), 0o755) == nil && fs.WriteFile(p, data, 0o644) == nil
}

const (
	maxUnpacked = 16 << 20 // of one archive
	maxEntries  = 400
)

// unpack puts what is in a zip file, which a WAR is too, in a directory, and returns the names.
func (q *req) unpack(data []byte, dir string) (names []string, ok bool) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > maxEntries {
		return nil, false
	}
	left := int64(maxUnpacked)
	for _, f := range z.File {
		n := path.Clean("/" + strings.ReplaceAll(f.Name, `\`, "/"))
		if strings.HasSuffix(f.Name, "/") || n == "/" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return names, false
		}
		b, err := io.ReadAll(io.LimitReader(r, left+1))
		_ = r.Close()
		if left -= int64(len(b)); err != nil || left < 0 || !q.put(dir+n, b) {
			return names, false
		}
		names = append(names, n[1:])
	}
	return names, true
}

// webroot gives the web server a root in the file system of this source, which the pretend machine does not come with.
func (q *req) webroot() {
	fs := q.fs(0)
	dirs := append([]string{q.s.uploads()}, q.s.k.dirs...)
	if _, err := fs.Stat(root); err == nil {
		if _, err = fs.Stat(dirs[0]); err == nil {
			return
		}
	}
	for _, d := range dirs {
		if fs.MkdirAll(d, 0o755) != nil {
			return
		}
	}
	at := q.s.files["/.env"].mtime
	for n, f := range q.s.files {
		if f.place&main != 0 && strings.Count(n, "/") == 1 && len(f.body) < 64<<10 && !strings.HasPrefix(n, "/wp-config") && fs.WriteFile(root+n, f.body, 0o644) == nil {
			_ = fs.Chown(root+n, 33, 33)
			_ = fs.Chtimes(root+n, f.mtime)
		}
	}
	if q.s.k.wordpress {
		_ = fs.WriteFile(root+"/wp-config.php", []byte(q.s.k.wpConfig(q.s.m)), 0o640)
		dirs = append(dirs, root+"/wp-config.php")
	}
	for _, d := range dirs {
		for ; len(d) >= len(root); d = path.Dir(d) {
			_ = fs.Chown(d, 33, 33)
			_ = fs.Chtimes(d, at)
		}
	}
}

// uploaded serves a file this source uploaded before, or wrote with a command. PHP runs, so a web shell works.
func (q *req) uploaded() bool {
	at := root + q.path
	if _, bait := q.s.files[q.path]; bait || strings.HasPrefix(path.Base(q.path), ".") {
		return false
	}
	fs := q.fs(33)
	i, err := fs.Stat(at)
	if err != nil || !i.Mode.IsRegular() || strings.HasPrefix(q.path, "/wp-config") {
		return false
	}
	if i.Node == fs.Overlay().Original(i.Path) && (strings.HasSuffix(at, ".php") || placeOf(q.port) != main || strings.HasPrefix(q.path, "/wp-")) { // a program's own, which its product answers for
		return false
	}
	b, err := fs.ReadFile(at)
	if err != nil {
		return false
	}
	switch ext := strings.ToLower(path.Ext(q.path)); {
	case strings.HasPrefix(ext, ".ph"):
		q.by = world.PHP
		q.script(at, string(b))
		return true
	case strings.HasPrefix(ext, ".jsp") && q.s.k.java:
		q.jsp(string(b))
		return true
	case q.r.Method == http.MethodPost:
		return false
	}
	q.static(&file{body: b, mtime: i.MTime})
	return true
}

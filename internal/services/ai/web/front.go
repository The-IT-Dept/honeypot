package web

import (
	"archive/zip"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The real products draw their pages with megabytes of script, in files named after a hash of what is in them. So a file
// of such a name is either the real one or, as from a server whose build lost it, not there at all: anything else is the
// same few kilobytes on every install, and one request finds it. The real ones of the products that let us pass them on
// are in the archives; an operator adds others by recording them (deploy/capture-fronts.sh). The icons are here because
// search engines know products by them.
//
//go:embed front
var frontFiles embed.FS

func frontFile(name string) string {
	b, err := frontFiles.ReadFile("front/" + name)
	if err != nil {
		panic(err) // a name in our own code
	}
	return string(b)
}

// archives are the files of several archives, which are apart so that a new release of one product is not the others' too.
type archives []*zip.Reader

func (a archives) Open(name string) (f fs.File, err error) {
	for _, z := range a {
		if f, err = z.Open(name); err == nil {
			break
		}
	}
	return f, err //nolint:wrapcheck // zip's own is a PathError
}

var realFiles = sync.OnceValue(func() fs.FS {
	var a archives
	for _, name := range []string{"real.zip", "jupyterlab.zip", "litellm.zip", "openwebui.zip", "inspector.zip", "openclaw.zip"} {
		f, err := frontFiles.Open("front/" + name)
		if err != nil {
			panic(err) // a name in our own code
		}
		i, err := f.Stat()
		if err != nil {
			panic(err)
		}
		z, err := zip.NewReader(f.(io.ReaderAt), i.Size()) // from the program itself: a copy would be ten megabytes
		if err != nil {
			panic(err) // a file of our own
		}
		a = append(a, z)
	}
	return a
})

// Recorded is a document of a real release that a handler sends, as opposed to a file that asset serves.
func Recorded(name string) string {
	b, err := fs.ReadFile(realFiles(), "spec/"+name)
	if err != nil {
		panic(err) // a name in our own code
	}
	return string(b)
}

// biggest is the largest file served: an operator may have recorded more than is wise.
const biggest = 32 << 20

// asset serves a file of the product's front end if there is one of that path, and reports whether it did. Files lie by
// product, version and path, and those that all versions have under "all".
func (a *App) asset(r *Req) bool { return a.front(r, strings.TrimPrefix(r.URL.Path, "/")) }

// Front serves the file of the product's front end that a handler names, a page as a rule, if there is one.
func (r *Req) Front(name string) bool { return r.App.front(r, name) }

func (a *App) front(r *Req, p string) bool {
	if a.Front == "" || r.Method != http.MethodGet && r.Method != http.MethodHead || !fs.ValidPath(p) || p == "." {
		return false
	}
	product, _, _ := strings.Cut(a.Front, "/")
	minor := a.Front[:max(strings.LastIndexByte(a.Front, '.'), 0)] // whose releases may share their files
	for _, at := range []struct {
		fs  fs.FS
		dir string
	}{{a.Deps.Fronts, a.Front}, {realFiles(), a.Front}, {realFiles(), minor}, {realFiles(), product + "/all"}} {
		if at.fs == nil {
			continue
		}
		f, err := at.fs.Open(at.dir + "/" + p)
		if err != nil {
			continue
		}
		st, err := f.Stat()
		if err == nil && st.Mode().IsRegular() && st.Size() <= biggest {
			a.sendFile(r, p, st.Size(), f)
		} else {
			err = fs.ErrNotExist
		}
		_ = f.Close()
		if err == nil {
			return true
		}
	}
	return false
}

func (a *App) sendFile(r *Req, name string, size int64, f io.Reader) {
	from, to := int64(0), size
	if a.Style.FileHead != nil {
		a.Style.FileHead(r, name, size)
	}
	if !r.W.Has("Accept-Ranges") { // which has its place among them
		r.W.Set("Accept-Ranges", "bytes")
	}
	code := http.StatusOK
	if x, y, ok := span(r.Header.Get("Range"), size); ok {
		from, to, code = x, y, http.StatusPartialContent
		r.W.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to-1, size))
	}
	r.W.WriteHeader(code)
	r.W.Set("Content-Type", r.App.Style.fileType(name))
	r.W.Set("Content-Length", strconv.FormatInt(to-from, 10))
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.CopyN(io.Discard, f, from); err == nil {
		_, _ = io.CopyBuffer(struct{ io.Writer }{r.W}, io.LimitReader(f, to-from), make([]byte, 32<<10))
	}
}

// span reads a Range header with a single range in it, of a file of n bytes.
func span(h string, n int64) (from, to int64, ok bool) {
	a, b, found := strings.Cut(strings.TrimPrefix(h, "bytes="), "-")
	if !found || !strings.HasPrefix(h, "bytes=") {
		return 0, 0, false
	}
	to = n
	var err error
	if a == "" {
		from, err = strconv.ParseInt(b, 10, 64)
		from = max(0, n-from)
	} else if from, err = strconv.ParseInt(a, 10, 64); err == nil && b != "" {
		to, err = strconv.ParseInt(b, 10, 64)
		to = min(to+1, n)
	}
	return from, to, err == nil && from >= 0 && from < to
}

var bundles = sync.OnceValue(func() map[string][]string {
	m := map[string][]string{}
	for l := range strings.Lines(frontFile("bundles.txt")) {
		f := strings.Fields(l)
		m[f[0]+" "+f[1]] = f[2:]
	}
	return m
})

// Bundle lists the scripts and style sheets that a release of a product has, in the order its page names them. They are the same everywhere, so they are in a table and not from the seed.
func Bundle(product, version string) []string {
	l := bundles()[product+" "+version]
	if l == nil {
		panic("web: no bundle of " + product + " " + version)
	}
	return l
}

// Tags writes the names of a bundle into a page: script and style are the tags, with a % where the name goes.
func Tags(files []string, script, style string) string {
	var b strings.Builder
	for _, f := range files {
		t := script
		if strings.HasSuffix(f, ".css") {
			t = style
		}
		b.WriteString(strings.ReplaceAll(t, "%", f))
	}
	return b.String()
}

// Asset is one of the embedded files.
func Asset(name string) string { return frontFile(name) }

// Icon serves one of the embedded icons, with the type of the file that it is and not of the name it has here.
func Icon(at, name string) Route { return file(at, name, frontFile(name)) }

// File serves a file that a page names, with the type that its product gives it.
func File(at, text string) Route { return file(at, at, text) }

func file(at, name, text string) Route {
	return On("GET", at, func(r *Req) { r.File(name, text) })
}

// File answers with a file that a handler made, with the type that the product gives one of that name.
func (r *Req) File(name, text string) {
	r.App.sendFile(r, name, int64(len(text)), strings.NewReader(text))
}

// fileType is the content type of a file by its name.
func (s *Style) fileType(name string) string {
	ext := path.Ext(name)
	if i := slices.IndexFunc(s.Types, func(t [2]string) bool { return t[0] == ext }); i >= 0 {
		return s.Types[i][1]
	}
	switch ext {
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".ico":
		return "image/x-icon"
	}
	return mime.TypeByExtension(ext)
}

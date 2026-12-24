package web

import (
	"embed"
	"encoding/binary"
	"mime"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The real products draw their pages with megabytes of script. Ours is a small one that stands under the same name: it
// draws the product's sign-in form, sends what is typed to the product's own API, and then lists what that gives. The
// icons are the real ones where their licence allows it, because search engines know products by them.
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

// Front is a product's page in a browser.
type Front struct {
	Title, Heading string // of the start page, and of the form if not the same
	Colour         string
	Dark           bool
	// Login is where the form goes, and Body what it sends, with {user} and {pass} in it. Without Login nobody has to
	// sign in. Token is where in the answer the bearer token is, if there is one. If Key is set the product wants only a
	// token in a header of that name, and Login is a page that needs it.
	Login, Token, Key string
	Body              O
	User, Pass        string // labels
	Button            string
	Wrong             string // what a refused password gives; "" for the answer's own message
	Check             string // answers 200 to somebody who has signed in
	Headers           O      // the API wants them
	Tabs              []Tab
}

// Tab is a page that lists what an API gives: the rows at At in the answer, by their keys Cols. With Term it is a
// terminal: that path makes one, and Path is where its socket is. With Ask it is a box for a prompt: Ask, with {user} in
// it, is posted to Path, and what is at At in the answer is shown.
type Tab struct {
	Name, Path, At, Term string
	Cols                 []string
	Ask                  O
}

// script is the page's program.
func (f Front) script() string {
	tabs := A{}
	for _, t := range f.Tabs {
		o := O{"name", t.Name, "path", t.Path, "at", t.At, "term", t.Term}
		if t.Cols != nil {
			o = append(o, "cols", t.Cols)
		}
		if t.Ask != nil {
			o = append(o, "ask", t.Ask)
		}
		tabs = append(tabs, o)
	}
	c := O{"title", f.Title, "heading", f.Heading, "colour", f.Colour, "dark", f.Dark, "login", f.Login, "token", f.Token, "key", f.Key, "body", f.Body, "user", f.User, "pass", f.Pass, "button", f.Button, "wrong", f.Wrong, "check", f.Check, "headers", f.Headers, "tabs", tabs}
	return strings.NewReplacer("CONFIG", Compact.JSON(c), "STYLE", Compact.JSON(frontFile("front.css"))).Replace(frontFile("front.js"))
}

var bundles = sync.OnceValue(func() map[string][]string {
	m := map[string][]string{}
	for l := range strings.Lines(frontFile("bundles.txt")) {
		f := strings.Fields(l)
		m[f[0]+" "+f[1]] = f[2:]
	}
	return m
})

// Bundle lists the scripts and style sheets that a release of a product has, in the order its page names them. The main
// one has a star. They are the same everywhere, so they are in a table and not from the seed.
func Bundle(product, version string) []string {
	l := bundles()[product+" "+version]
	if l == nil {
		l = bundles()[product+" *"]
	}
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
		b.WriteString(strings.ReplaceAll(t, "%", strings.TrimPrefix(f, "*")))
	}
	return b.String()
}

// Assets serves a bundle under prefix. The main script is f.
func Assets(prefix string, files []string, f Front) (l []Route) {
	main := f.script()
	for _, n := range files {
		text := chunk(n)
		if strings.HasPrefix(n, "*") {
			text = main
		}
		l = append(l, File(prefix+strings.TrimPrefix(n, "*"), text))
	}
	return l
}

var chunkID = regexp.MustCompile(`^(?:chunk\.)?(\d+)\.`)

// chunk is a file that is there because the page names it: a style sheet with nothing in it that would show, or a script
// that defines no module.
func chunk(name string) string {
	if strings.HasSuffix(name, ".css") {
		return ":root{color-scheme:light dark}\n"
	}
	if m := chunkID.FindStringSubmatch(path.Base(name)); m != nil {
		return "\"use strict\";(self.webpackChunk=self.webpackChunk||[]).push([[" + m[1] + "],{}]);\n"
	}
	return "\"use strict\";\n"
}

// Icon serves one of the embedded icons, with the type of the file that it is and not of the name it has here.
func Icon(at, name string) Route { return file(at, name, frontFile(name)) }

// BlankIcon is a plain icon of one colour, where the page names one and the licence of the real one does not let us have
// it.
func BlankIcon(at string, rgb uint32) Route {
	const side = 16
	b := []byte{0, 0, 1, 0, 1, 0, side, side, 0, 0, 1, 0, 32, 0, 0, 0, 0, 0, 22, 0, 0, 0}
	image := []byte{40, 0, 0, 0, side, 0, 0, 0, 2 * side, 0, 0, 0, 1, 0, 32, 0}
	image = append(image, make([]byte, 24)...)
	for range side * side {
		image = append(image, byte(rgb), byte(rgb>>8), byte(rgb>>16), 255) //nolint:gosec // its bytes one by one
	}
	image = append(image, make([]byte, side*4)...) // the mask
	binary.LittleEndian.PutUint32(b[14:], uint32(len(image)))
	return File(at, string(append(b, image...)))
}

// File serves a file that a page names, with the type that its product gives it.
func File(at, text string) Route { return file(at, at, text) }

func file(at, name, text string) Route {
	return On("GET", at, func(r *Req) {
		r.W.Set("Accept-Ranges", "bytes")
		r.W.Send(200, r.App.Style.fileType(name), text)
	})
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

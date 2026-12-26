package loot

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// req is a request, with what it brings however it does.
type req struct {
	*http.Request
	ctx    context.Context
	host   string
	secure bool
	body   []byte

	read  bool
	parts []part // of a form with files
	form  url.Values
	obj   map[string]any // JSON
}

// part is a field of a form with files, or a file.
type part struct {
	name, file, ctype string
	data              []byte
}

const maxParts = 64

func (r *req) parse() {
	if r.read {
		return
	}
	r.read = true
	kind, opt, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case strings.HasPrefix(kind, "multipart/"):
		r.parts = parts(r.body, opt["boundary"])
	case strings.HasSuffix(kind, "json"), len(r.body) > 0 && r.body[0] == '{': // many forget to say so
		if r.obj = accounts.Parse(r.body); r.obj != nil {
			return
		}
		fallthrough
	case kind == "application/x-www-form-urlencoded":
		if len(r.body) <= 1<<20 && bytes.Count(r.body, []byte("&")) < 1000 {
			r.form, _ = url.ParseQuery(string(r.body))
		}
	}
}

// parts are those of a form. They are pieces of b.
func parts(b []byte, boundary string) (l []part) {
	if boundary == "" {
		return nil
	}
	mark := []byte("--" + boundary)
	_, b, ok := bytes.Cut(b, mark)
	for mark = append([]byte("\r\n"), mark...); ok && len(l) < maxParts && !bytes.HasPrefix(b, []byte("--")); {
		var one []byte
		one, b, ok = bytes.Cut(b, mark) // what was cut short is its last part's
		head, data, _ := bytes.Cut(one, []byte("\r\n\r\n"))
		x := part{data: data}
		for h := range strings.SplitSeq(string(head[:min(len(head), 4096)]), "\r\n") {
			k, s, _ := strings.Cut(h, ":")
			switch strings.ToLower(k) {
			case "content-disposition":
				_, o, err := mime.ParseMediaType(strings.TrimSpace(s))
				if err == nil {
					x.name, x.file = o["name"], o["filename"]
				}
			case "content-type":
				x.ctype = strings.TrimSpace(s)
			}
		}
		l = append(l, x)
	}
	return l
}

// get is what a request says for a name, in its address or in what it sends.
func (r *req) get(name string) string {
	r.parse()
	if s := r.URL.Query().Get(name); s != "" {
		return s
	}
	if s := r.form.Get(name); s != "" {
		return s
	}
	for _, x := range r.parts {
		if x.name == name && x.file == "" {
			return string(x.data[:min(len(x.data), 1<<20)])
		}
	}
	return text(r.obj[name])
}

// text is a value of JSON as a form would have it.
func text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return pick(t, "true", "false")
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// files are those that a request brings.
func (r *req) files() (l []part) {
	r.parse()
	for _, x := range r.parts {
		if x.file != "" {
			l = append(l, x)
		}
	}
	return l
}

// brought puts into d what a request brings: the files, and in words the rest, or the address if it is all there is. A
// body that is one thing stays where it is, since it may be long and many come at once.
func (r *req) brought(d *drop) {
	d.files = r.files()
	if len(r.parts) == 0 {
		if d.raw = r.body; len(d.raw) == 0 {
			d.raw, d.text = nil, r.URL.RawQuery
		} else {
			d.text = start(d.raw)
		}
		return
	}
	var b strings.Builder
	for _, x := range r.parts {
		if x.file == "" && b.Len() < 1<<20 {
			b.WriteString(x.name + "=" + string(x.data[:min(len(x.data), 1<<20)]) + "\n")
		}
	}
	d.text = b.String()
}

// start is as much of a text as the log could have of it.
func start(b []byte) string { return string(b[:min(len(b), 4*maxText)]) }

// How deep a thing may be wrapped, and how much is unwrapped altogether of what comes with one request.
const (
	maxDeep  = 5
	maxPeels = 24
	maxPeel  = 4 << 20
)

// Baits are the names of our credentials in what somebody sends, be it packed or in base 64 or hexadecimal digits: what
// was stolen is seldom sent as it was. The first of the pieces are looked into most.
func Baits(m *identity.Machine, pieces ...[]byte) []string {
	l := ledger(m)
	var out []string
	left, peels := maxPeel, maxPeels
	var look func(b []byte, deep int)
	look = func(b []byte, deep int) {
		out = append(out, l.In(b)...)
		if deep == maxDeep || len(b) == 0 || left <= 0 {
			return
		}
		if b = b[:min(len(b), left)]; deep == 0 {
			left -= min(len(b), 4<<10) // it was read anyway, but many small ones cost something too
		}
		for _, x := range peel(b, &peels) {
			left -= len(x)
			look(x, deep+1)
		}
	}
	for _, b := range pieces {
		look(b, 0)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Hides reports whether an address has a credential of ours wrapped up in its name or its path: whoever asks for it, or
// only for its name, hands that over.
func Hides(m *identity.Machine, address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	pieces := append(strings.Split(u.Hostname(), "."), strings.Split(u.Path, "/")...)
	for _, whole := range []string{strings.ReplaceAll(u.Hostname(), ".", ""), strings.ReplaceAll(u.Path, "/", "")} { // a long one goes in several
		for i := range min(4, len(whole)) { // nobody says where it begins
			end := len(whole)
			if (end-i)%4 == 1 { // which no base 64 is long
				end--
			}
			pieces = append(pieces, whole[i:end])
		}
	}
	return slices.ContainsFunc(pieces, func(s string) bool { return len(s) >= 40 && len(Baits(m, []byte(s))) > 0 })
}

// peel is what is in b, if b is a wrapping of something. Each that it opens is taken off peels.
func peel(b []byte, peels *int) (l [][]byte) {
	defer func() { *peels -= len(l) }()
	if *peels <= 0 {
		return nil
	}
	if x := bait.Unpack(b); len(x) > 0 {
		return [][]byte{x}
	}
	if len(b) > 512 && bytes.HasPrefix(b[257:], []byte("ustar")) {
		for t := tar.NewReader(bytes.NewReader(b)); len(l) < 1; { // the text of the files is there as it is, only what is packed inside is not
			h, err := t.Next()
			if err != nil {
				break
			}
			if x, _ := io.ReadAll(io.LimitReader(t, 1<<20)); len(x) > 2 && h.Typeflag == tar.TypeReg && (x[0] == 0x1f || x[0] == 'P') {
				l = append(l, x)
			}
		}
		return l
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return nil
	}
	if len(b) <= 1<<20 && bytes.IndexByte(b, '%') >= 0 {
		if s, err := url.QueryUnescape(string(b)); err == nil && s != string(b) {
			l = append(l, []byte(s))
		}
	}
	if len(b) > 1<<20 {
		return l
	}
	if bytes.Contains(b, []byte("=3D")) || bytes.Contains(b, []byte("=\r\n")) || bytes.Contains(b, []byte("=\n")) { // as mail has it
		if x, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b))); len(x) > 0 {
			l = append(l, x)
		}
	}
	for _, w := range runs(b) {
		if x, err := hex.DecodeString(string(w)); err == nil {
			l = append(l, x)
			continue
		}
		s := strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(string(w)), "=")
		if x, err := base64.RawStdEncoding.DecodeString(s); err == nil {
			l = append(l, x)
		}
	}
	return l
}

// runs are the longest pieces of a text that may be base 64 or hexadecimal digits, across the lines that programs break
// them into.
func runs(b []byte) (l [][]byte) {
	const few = 4
	digit := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_' || c == '='
	}
	var run []byte
	line := 0 // digits in this line
	end := func() {
		if len(run) >= 40 {
			l = append(l, run)
			slices.SortStableFunc(l, func(a, b []byte) int { return len(b) - len(a) })
			l = l[:min(len(l), few)]
		}
		run, line = nil, 0
	}
	for i, c := range b {
		switch {
		case digit(c):
			run = append(run, c)
			line++
			if c == '=' && (i+1 == len(b) || !digit(b[i+1]) && b[i+1] != '\n' && b[i+1] != '\r') {
				end()
			}
		case (c == '\n' || c == '\r') && (line == 0 || line >= 60):
			line = 0
		default:
			end()
		}
	}
	end()
	return l
}

// ledgers are what finds the bait of each machine that this process plays, of which there are a few.
var ledgers struct {
	sync.Mutex
	by map[string]*book
}

// book is what is ours of one machine.
type book struct {
	*bait.Ledger
	about *about
}

func ledger(m *identity.Machine) *book {
	ledgers.Lock()
	defer ledgers.Unlock()
	m = world.Home(m) // a visitor may come from one of its neighbours first
	k := string(m.Seed)
	if l := ledgers.by[k]; l != nil {
		return l
	}
	if ledgers.by == nil || len(ledgers.by) >= 16 {
		ledgers.by = map[string]*book{}
	}
	l := &book{bait.New(bait.Of(m)), aboutOf(m)}
	ledgers.by[k] = l
	return l
}

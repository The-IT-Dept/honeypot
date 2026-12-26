package winshell

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/base64"
	"io"
	"regexp"
	"strings"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// A script that uses something this PowerShell does not know may hide what it is after from it. So what such a line held
// is searched when it is over: for base64, for what that unpacks to, and for addresses.

const (
	maxFound = 16 // texts and blobs, of one line
	maxLayer = 4  // blobs inside one another
	maxLinks = 16
)

// traces is what a line's scripts leave to search.
type traces struct {
	odd   bool // there was something unknown, or something failed
	texts []string
	blobs [][]byte
	links map[string]bool // that were asked for
	seen  []string        // addresses that were put together from pieces
}

func (t *traces) text(s string) {
	if len(t.texts) < maxFound && len(strings.TrimSpace(s)) >= 16 {
		t.texts = append(t.texts, s)
	}
}

func (t *traces) blob(b []byte) {
	if len(t.blobs) < maxFound && len(b) >= 64 {
		t.blobs = append(t.blobs, b)
	}
}

// used forgets a blob that has been recorded in another way.
func (r *psRun) used(b []byte) {
	if len(b) == 0 {
		return
	}
	l := r.b.blobs
	for i, x := range l {
		if &x[0] == &b[0] {
			r.b.blobs = append(l[:i:i], l[i+1:]...)
			return
		}
	}
}

// link notes an address that a script came by.
func (t *traces) link(s string) {
	if len(s) < 2048 && len(t.seen) < maxLinks && len(s) > 10 && (strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "ftp://")) && !strings.ContainsAny(s, " \r\n") {
		t.seen = append(t.seen, s)
	}
}

var (
	base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)
	linkText  = regexp.MustCompile("(?i)\\b(?:https?|ftp|tftp)://[^\\s\"'`()<>,;|\\\\{}]{4,1000}")
)

// salvage searches what a line left.
func (s *Shell) salvage(ctx context.Context, t *traces) {
	if !t.odd {
		return
	}
	known := map[string]bool{}
	for _, x := range t.texts {
		known[strings.TrimSpace(x)] = true
	}
	n := 0
	var search func(x string, depth int)
	unpack := func(b []byte, depth int) {
		if b = inflated(b); len(b) < 8 || n >= maxFound {
			return
		}
		if x, ok := readable(b); ok {
			if x = strings.TrimSpace(x); !known[x] {
				known[x] = true
				n++
				s.top.scriptEvent(x, "decoded", "")
				search(x, depth+1)
			}
			return
		}
		if len(b) < 64 || known[string(b[:64])] {
			return
		}
		known[string(b[:64])] = true
		n++
		sum, saved := s.d.Quarantine.Put(b)
		s.log(event.Event{Kind: event.Payload, SHA256: sum, Size: int64(len(b)), Data: map[string]any{"via": "decoded from a script", "saved": saved}})
	}
	link := func(x string) {
		if x = strings.TrimRight(x, ".])"); !t.links[x] && len(t.links) < maxLinks {
			t.asked(x)
			s.note(ctx, x)
		}
	}
	search = func(x string, depth int) {
		for _, m := range linkText.FindAllString(x, maxLinks) {
			link(m)
		}
		if depth >= maxLayer {
			return
		}
		for _, m := range base64Run.FindAllString(x, maxFound) {
			b, err := base64.StdEncoding.DecodeString(m)
			if err != nil {
				b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(m, "=")[:len(strings.TrimRight(m, "="))&^3])
			}
			if err == nil {
				unpack(b, depth)
			}
		}
	}
	for _, x := range t.seen {
		link(x)
	}
	for _, b := range t.blobs {
		unpack(b, 0)
	}
	for _, x := range t.texts {
		search(x, 0)
	}
}

// asked notes a link that has been recorded.
func (t *traces) asked(link string) {
	if t.links == nil {
		t.links = map[string]bool{}
	}
	if len(t.links) < 4*maxLinks {
		t.links[link] = true
	}
}

// note records an address that was found and not asked for, and gets what is there if the honeypot may.
func (s *Shell) note(ctx context.Context, link string) {
	e := event.Event{Kind: event.Download, URL: loot.Masked(link), Method: "GET", Data: map[string]any{"tool": "script", "outcome": "not fetched", "found": true}}
	e.Host = hostOf(link)
	if s.d.Fetch != nil && strings.HasPrefix(strings.ToLower(link), "http") {
		if b, _, err := s.d.Fetch.Fetch(ctx, s.sess.Src.Addr(), link); err == nil {
			e.Data["outcome"] = "fetched"
			e.Size = int64(len(b))
			e.SHA256, _ = s.d.Quarantine.Put(b)
		} else {
			e.Data["outcome"] = svc.NotFetched(err)
		}
	}
	s.log(e)
}

// inflated unpacks what gzip, zlib or deflate made, and returns anything else as it is.
func inflated(b []byte) []byte {
	var z io.Reader
	switch {
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		g, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return b
		}
		z = g
	case len(b) > 2 && b[0] == 0x78 && (int(b[0])<<8|int(b[1]))%31 == 0:
		z = flate.NewReader(bytes.NewReader(b[2:]))
	default:
		if _, ok := readable(b); ok || bytes.HasPrefix(b, []byte("MZ")) {
			return b
		}
		z = flate.NewReader(bytes.NewReader(b))
	}
	out, err := io.ReadAll(io.LimitReader(z, maxText))
	if len(out) < 16 || err != nil && len(out) < 4096 {
		return b
	}
	return out
}

// readable is b as text, if it is text: in UTF-16 or in something like ASCII.
func readable(b []byte) (string, bool) {
	s := decodeText(b)
	bad := 0
	for _, c := range s {
		if c == unicode.ReplacementChar || c < ' ' && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	return s, s != "" && bad*50 <= len(s) && strings.IndexFunc(s, unicode.IsLetter) >= 0
}

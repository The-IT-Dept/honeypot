package bait

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// ways are the kinds of event in which a visitor says something, and how to say so.
var ways = map[event.Kind]string{event.Login: "a login", event.Command: "a command", event.HTTPRequest: "a web request", "http.attack": "a web request", event.Prompt: "a prompt",
	event.Download: "a download", event.Forward: "a tunnel", event.Payload: "raw bytes", event.FileUpload: "the name of a file", "shell.script": "a script", "script.run": "a script"}

// ours is Data that says what we said, not they.
var ours = []string{"output", "reply", "replies_others", "thought"}

// maxLooked is how much of an event is looked through.
const maxLooked = 64 << 10

// Watch looks for the credentials in what a visitor said, and returns an event for each that came back and was not told
// of lately. The credential itself is not in it.
func (l *Ledger) Watch(e *event.Event) (out []event.Event) {
	way := ways[e.Kind]
	if l == nil || way == "" || !e.SrcIP.IsValid() {
		return nil
	}
	left := maxLooked
	var names []string
	look := func(s string) {
		s = s[:min(len(s), left)]
		left -= len(s)
		names = in(&l.find, s, names)
	}
	for _, s := range []string{e.Password, e.User, e.Command, e.URL, e.Path, e.UserAgent, e.File} {
		look(s)
	}
	for k, v := range e.Data {
		if !slices.Contains(ours, k) {
			each(v, 0, look)
		}
	}
	if e.Kind == event.Login {
		if n := l.KeyOf(e.Key); n != "" {
			names = append(names, n)
		}
	}
	if e.Within == "" || e.Kind == "shell.script" || e.Kind == "script.run" { // he has said it himself, so he had it
		l.said(names, e.SrcIP)
	}
	slices.Sort(names) // the order of a map is another one every time
	now := e.Time
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, n := range names {
		if strings.HasPrefix(n, Paper) {
			continue
		}
		u, ok := l.used(n, e.Service, e.SrcIP, now, e.Within)
		if !ok {
			continue
		}
		d := map[string]any{"bait": n, "in": way, "shown_to": u.N, "sure": u.Sure()}
		if u.Session != "" {
			d["taken_by"], d["taken_session"], d["taken_service"], d["taken_where"] = u.From.String(), u.Session, u.Service, u.Where
			d["taken_at"], d["after_s"], d["why"] = u.At.UTC().Format(time.RFC3339), int64(u.After/time.Second), u.How
		} else if u.How == byFile {
			d["why"], d["taken_where"] = u.How, u.Where
		}
		out = append(out, event.Event{Time: now, Kind: event.BaitUsed, Service: e.Service, Machine: e.Machine, Host: e.Host, Persona: e.Persona, Session: e.Session, SrcIP: e.SrcIP, SrcPort: e.SrcPort, DstPort: e.DstPort,
			Proto: e.Proto, Unverified: e.Unverified, User: e.User, Client: e.Client, Tags: []string{"bait"}, Data: d})
	}
	return out
}

// Said notes the credentials in what a visitor types, before it is run: if one of them is used by what he runs, he had
// it already.
func (l *Ledger) Said(text string, from netip.Addr) {
	if l != nil {
		l.said(l.In([]byte(text[:min(len(text), maxLooked)])), from)
	}
}

func (l *Ledger) said(names []string, from netip.Addr) {
	if len(names) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.typed) >= maxTold {
		clear(l.typed)
	}
	for _, n := range names {
		l.typed[use{name: n, from: source.Of(from)}] = true
	}
}

// each calls f with every text in a value of Data.
func each(v any, depth int, f func(string)) {
	switch v := v.(type) {
	case string:
		f(v)
	case []byte:
		f(string(v[:min(len(v), maxLooked)]))
	case []string:
		for _, s := range v {
			f(s)
		}
	case map[string]string:
		for _, s := range v {
			f(s)
		}
	case []any:
		for _, x := range v[:min(len(v), 100)] {
			if depth < 4 {
				each(x, depth+1, f)
			}
		}
	case map[string]any:
		for _, x := range v {
			if depth < 4 {
				each(x, depth+1, f)
			}
		}
	}
}

// maxUnpacked is how much Unpack gives.
const maxUnpacked = 1 << 20

// Unpack gives the text in a packed file of ours, for one who takes it home whole: gzip, zip, or an object of Git.
func Unpack(b []byte) []byte {
	var r io.Reader
	var err error
	switch {
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		r, err = gzip.NewReader(bytes.NewReader(b))
	case len(b) > 2 && b[0] == 0x78 && (int(b[0])<<8|int(b[1]))%31 == 0:
		r, err = zlib.NewReader(bytes.NewReader(b))
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return nil
		}
		var out []byte
		for _, f := range z.File {
			if x, err := f.Open(); err == nil {
				t, _ := io.ReadAll(io.LimitReader(x, int64(maxUnpacked-len(out))))
				_ = x.Close()
				out = append(out, t...)
			}
		}
		return out
	}
	if r == nil || err != nil {
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(r, maxUnpacked))
	return out
}

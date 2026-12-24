package admin

import (
	"bytes"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/record"
	"github.com/the-it-dept/honeypot/internal/store"
)

//go:embed pages/*.html
var pageFiles embed.FS

var pages = parsePages()

func parsePages() map[string]*template.Template {
	funcs := template.FuncMap{
		"show":  store.Show, // against text that reorders or hides what is next to it; html/template does the rest
		"line":  store.Line,
		"more":  store.Details,
		"clock": func(t time.Time) string { return t.UTC().Format("15:04:05") },
		"date":  func(t time.Time) string { return t.UTC().Format("2 Jan 15:04") },
		"stamp": func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"num":   num[uint64],
		"link":  func(to, value string) string { return to + url.QueryEscape(value) },
		"count": num[int],
		"size":  size,
		"bar": func(n uint64, l []store.Item) uint64 {
			if len(l) == 0 || l[0].N == 0 {
				return 0
			}
			return max(100*n/l[0].N, 1)
		},
	}
	out := map[string]*template.Template{}
	for _, n := range []string{"overview", "live", "sessions", "session", "lists", "samples", "sample", "login"} {
		out[n] = template.Must(template.New("layout.html").Funcs(funcs).ParseFS(pageFiles, "pages/layout.html", "pages/"+n+".html"))
	}
	return out
}

// num writes a number with its thousands apart.
func num[T int | int64 | uint64](n T) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "\u2009" + s[i:]
	}
	return s
}

func size(n int64) string {
	switch {
	case n >= 10<<20:
		return fmt.Sprintf("%d MB", n>>20)
	case n >= 10<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

type frame struct {
	Page   string
	Sensor string
	Active int
	Now    time.Time
	Token  bool
	Full   bool // the disk is
	D      any
}

func (s *Server) show(w http.ResponseWriter, status int, page string, d any) {
	f := frame{Page: page, Sensor: s.o.Sensor, Now: time.Now(), Token: s.o.Token != "", D: d}
	if page != "login" { // which tells a stranger nothing
		f.Active, f.Full = s.o.Active(), s.o.EventLog.Full()
	} else {
		f.Sensor = ""
	}
	if l, ok := d.(lists); ok {
		f.Page = l.Page
	}
	var b bytes.Buffer
	if err := pages[page].Execute(&b, f); err != nil {
		s.o.Log.Error("a dashboard page", "page", page, "error", err)
		http.Error(w, "The page could not be made. The log says why.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

// chart is one row of bars: 24 hours of one thing.
type chart struct {
	Title string
	Total uint64
	Max   uint64
	Bars  []bar
}

type bar struct {
	X, Y, H int
	N       uint64
	Hour    string
}

const (
	barStep   = 20
	barHeight = 64
)

func newChart(title string, v store.View, kinds ...event.Kind) chart {
	c := chart{Title: title}
	n := make([]uint64, len(v.Hours))
	for i, h := range v.Hours {
		for k, x := range h.Counts.Kinds {
			for _, want := range kinds {
				if k == string(want) || strings.HasSuffix(string(want), ".") && strings.HasPrefix(k, string(want)) {
					n[i] += x
				}
			}
		}
		c.Total += n[i]
		c.Max = max(c.Max, n[i])
	}
	for i, h := range v.Hours {
		b := bar{X: i * barStep, N: n[i], Hour: h.Start.Format("15:04")}
		if n[i] > 0 {
			b.H = max(int(n[i]*barHeight/c.Max), 2)
		}
		b.Y = barHeight - b.H
		c.Bars = append(c.Bars, b)
	}
	return c
}

type list struct {
	Title string
	Items []store.Item
	Link  string // where a value leads, before the value itself
}

func (s *Server) overview(w http.ResponseWriter, _ *http.Request) {
	v := s.o.Stats.View(10)
	busy := s.o.Recent.Sessions(func(x *store.Session) bool { return x.Rank == 2 })
	s.show(w, http.StatusOK, "overview", map[string]any{
		"View": v,
		"Charts": []chart{newChart("connections", v, event.ConnOpen), newChart("logins", v, event.Login),
			newChart("commands", v, event.Command), newChart("web requests", v, event.HTTPRequest)},
		"Networks": v.Day.Networks(),
		"Lists": []list{
			{Title: "services", Items: store.Sorted(v.Day.Services)[:min(10, len(v.Day.Services))], Link: "/sessions?service="},
			{Title: "sources", Items: v.Day.List("sources", 10), Link: "/sessions?q="},
			{Title: "user name / password", Items: v.Day.List("pairs", 10)},
			{Title: "commands", Items: v.Day.List("commands", 10)},
			{Title: "web paths", Items: v.Day.List("paths", 10)},
			{Title: "tags", Items: v.Day.List("tags", 10), Link: "/sessions?q="},
		},
		"Sessions": busy[:min(12, len(busy))],
	})
}

type lists struct {
	Page  string
	All   bool
	Since time.Time
	Lists []list
}

func (s *Server) lists(w http.ResponseWriter, r *http.Request, page string, names ...string) {
	const n = 40
	v := s.o.Stats.View(n)
	d := lists{Page: page, All: r.FormValue("range") == "all", Since: v.Since}
	from := v.Day
	if d.All {
		from = v.All
	}
	title := map[string]string{"pairs": "user name / password", "users": "user names", "passwords": "passwords", "keys": "SSH keys", "commands": "commands",
		"prompts": "prompts", "urls": "downloads asked for", "paths": "web paths", "agents": "user agents", "clients": "clients", "hassh": "SSH fingerprints (HASSH)",
		"targets": "tunnels asked for", "names": "DNS names"}
	for _, k := range names {
		d.Lists = append(d.Lists, list{Title: title[k], Items: from.List(k, n)})
	}
	s.show(w, http.StatusOK, "lists", d)
}

func (s *Server) credentials(w http.ResponseWriter, r *http.Request) {
	s.lists(w, r, "credentials", "pairs", "users", "passwords", "keys", "clients", "hassh")
}

func (s *Server) commands(w http.ResponseWriter, r *http.Request) {
	s.lists(w, r, "commands", "commands", "urls", "paths", "agents", "prompts", "targets", "names")
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	q, service, all := r.FormValue("q"), r.FormValue("service"), r.FormValue("all") != ""
	low := strings.ToLower(strings.TrimSpace(q))
	l := s.o.Recent.Sessions(func(x *store.Session) bool {
		if service != "" && x.Service != service || !all && low == "" && x.Rank == 0 {
			return false
		}
		if low == "" {
			return true
		}
		for _, f := range append([]string{x.ID, x.Source, x.User, x.Password, x.Client, x.Persona, x.Service, x.Line}, x.Tags...) {
			if strings.Contains(strings.ToLower(f), low) {
				return true
			}
		}
		return strings.HasSuffix(low, "/64") && x.Source != "" && inNet(x.Source, low)
	})
	seen := map[string]uint64{}
	for _, x := range s.o.Recent.Sessions(nil) {
		seen[x.Service]++
	}
	services := store.Sorted(seen)
	slices.SortFunc(services, func(a, b store.Item) int { return strings.Compare(a.Key, b.Key) })
	const most = 300
	s.show(w, http.StatusOK, "sessions", map[string]any{"Q": q, "Service": service, "All": all, "Services": services, "N": len(l), "List": l[:min(most, len(l))],
		"Cut": len(l) > most})
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	x, ev, ok := s.o.Recent.Session(id)
	var casts []string
	all, _ := s.o.Recordings.List()
	for _, c := range all {
		if c.ID == id || strings.HasPrefix(c.ID, id+"-") {
			casts = append(casts, c.ID)
		}
	}
	slices.Sort(casts)
	if !ok && len(casts) == 0 {
		http.Error(w, "This session is no longer in memory. On the server, honeypot sessions "+event.Safe(event.Cut(id, 64))+" finds it in the logs.", http.StatusNotFound)
		return
	}
	s.show(w, http.StatusOK, "session", map[string]any{"ID": id, "Held": ok, "S": x, "Events": ev, "Missing": x.Events - len(ev), "Casts": casts,
		"Took": x.Last.Sub(x.Start).Round(100 * time.Millisecond)})
}

// recording sends a recording to the player as JSON, cleaned of everything but text, colours and cursor movement.
func (s *Server) recording(w http.ResponseWriter, r *http.Request) {
	f, err := s.o.Recordings.Open(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	h, events, err := record.Read(f)
	if err != nil {
		http.Error(w, "The recording cannot be read.", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	if enc.Encode(record.Header{Version: 2, Width: h.Width, Height: h.Height, Timestamp: h.Timestamp}) != nil {
		return
	}
	var clean record.Filter
	for e, err := range events {
		if err != nil {
			return // still being written, or damaged: what came before is worth showing
		}
		switch e.Kind {
		case "o":
			e.Data = clean.Clean(e.Data)
		case "r", "m":
		default: // what was typed is in the output too, unless it was a password, which is in the events
			continue
		}
		if enc.Encode(e) != nil {
			return
		}
	}
}

type sampleRow struct {
	store.Sample
	Kept bool
}

func validSum(s string) bool {
	return len(s) == 64 && !strings.ContainsFunc(s, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

func (s *Server) samples(w http.ResponseWriter, _ *http.Request) {
	kept := map[string]fs.DirEntry{}
	files, _ := fs.ReadDir(s.o.Samples, ".")
	for _, f := range files {
		if validSum(f.Name()) {
			kept[f.Name()] = f
		}
	}
	var l []sampleRow
	for _, x := range s.o.Stats.Samples() {
		_, ok := kept[x.SHA256]
		l = append(l, sampleRow{x, ok})
		delete(kept, x.SHA256)
	}
	for n, f := range kept { // from before the counts began, or a body too dull to have been counted
		if i, err := f.Info(); err == nil {
			l = append(l, sampleRow{store.Sample{SHA256: n, Size: i.Size(), First: i.ModTime(), Last: i.ModTime()}, true})
		}
	}
	slices.SortStableFunc(l, func(a, b sampleRow) int { return b.Last.Compare(a.Last) })
	const most = 500
	s.show(w, http.StatusOK, "samples", map[string]any{"N": len(l), "List": l[:min(most, len(l))], "Cut": len(l) > most})
}

// open returns the first n bytes of a sample.
func (s *Server) open(sum string, n int64) (b []byte, total int64, err error) {
	if !validSum(sum) {
		return nil, 0, fs.ErrNotExist
	}
	f, err := s.o.Samples.Open(sum)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	i, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	b, err = io.ReadAll(io.LimitReader(f, n))
	return b, i.Size(), err
}

func (s *Server) sample(w http.ResponseWriter, r *http.Request) {
	sum := r.PathValue("sum")
	b, total, err := s.open(sum, 16<<10)
	var about *store.Sample
	for _, x := range s.o.Stats.Samples() {
		if x.SHA256 == sum {
			about = &x
		}
	}
	if err != nil && about == nil {
		http.NotFound(w, r)
		return
	}
	s.show(w, http.StatusOK, "sample", map[string]any{"Sum": sum, "About": about, "Kept": err == nil, "Total": total, "Hex": hex.Dump(b), "Cut": total > int64(len(b))})
}

const maxHex = 1 << 20

// sampleHex is a sample as a hex dump, which no computer will run by accident and no virus scanner will take away.
func (s *Server) sampleHex(w http.ResponseWriter, r *http.Request) {
	sum := r.PathValue("sum")
	b, total, err := s.open(sum, maxHex)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+sum+`.hex.txt"`)
	d := hex.Dumper(w)
	_, err = d.Write(b)
	if err = errors.Join(err, d.Close()); err == nil && total > maxHex {
		_, _ = fmt.Fprintf(w, "... and %d bytes more\n", total-maxHex)
	}
}

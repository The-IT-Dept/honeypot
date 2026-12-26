package admin

import (
	"bytes"
	"context"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/record"
	"github.com/the-it-dept/honeypot/internal/report"
	"github.com/the-it-dept/honeypot/internal/store"
)

//go:embed pages/*.html
var pageFiles embed.FS

var pages = parsePages()

func parsePages() map[string]*template.Template {
	funcs := template.FuncMap{
		"show": store.Show, // against text that reorders or hides what is next to it; html/template does the rest
		"text": func(s string) string { // show, with its lines apart
			l := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
			for i := range l {
				l[i] = store.Show(l[i])
			}
			return strings.Join(l, "\n")
		},
		"line":  store.Line,
		"more":  store.Details,
		"clock": func(t time.Time) string { return t.UTC().Format("15:04:05") },
		"date":  func(t time.Time) string { return t.UTC().Format("2 Jan 15:04") },
		"stamp": func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"num":   num[uint64],
		"times": func(i store.Item) string {
			if i.Err > 0 { // nobody knows better than that
				return num(i.Low()) + "\u2013" + num(i.N)
			}
			return num(i.N)
		},
		"find": find,
		// What of an event others are likely to share.
		"likely": func(e event.Event) string {
			switch e.Kind {
			case event.Command, event.Prompt:
				return e.Command
			case event.HTTPRequest, "http.attack":
				return e.Path
			case event.Download:
				return e.URL
			case event.LootSent, event.CheckIn:
				if s, _ := e.Data["place"].(string); s != "" {
					return s
				}
				return e.Host
			case event.Login:
				if e.Key == "" {
					return e.Password
				}
			}
			return e.Key
		},
		"count": num[int],
		"size":  size,
		"bar": func(n uint64, l []store.Item) uint64 {
			if len(l) == 0 || l[0].Low() == 0 {
				return 0
			}
			return min(max(100*n/l[0].Low(), 1), 100)
		},
	}
	funcs["place"], funcs["did"] = report.StagePlace, report.StageDid
	funcs["kind"] = report.KindTitle
	funcs["said"] = report.SaidLine
	funcs["trim"] = strings.TrimSuffix
	out := map[string]*template.Template{}
	for _, n := range []string{"overview", "live", "sessions", "session", "visit", "lists", "prompts", "samples", "sample", "campaigns", "campaign", "party", "new", "visitors", "login"} {
		out[n] = template.Must(template.New("layout.html").Funcs(funcs).ParseFS(pageFiles, "pages/layout.html", "pages/"+n+".html"))
	}
	return out
}

// find is the page of the sessions that have a text in them. One that a list has cut is looked for by what is left.
func find(text string) string {
	text = strings.TrimSuffix(text, "…[cut]")
	return "/sessions?" + url.Values{"q": {strings.TrimSuffix(text, "/32")}}.Encode()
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
	Missed int  // samples not kept
	D      any
}

func (s *Server) show(w http.ResponseWriter, status int, page string, d any) {
	f := frame{Page: page, Sensor: s.o.Sensor, Now: time.Now(), Token: s.o.Token != "", D: d}
	if page != "login" { // which tells a stranger nothing
		f.Active, f.Full = s.o.Active(), s.o.EventLog.Full()
		f.Missed = int(min(s.o.Quarantine.Refused(), 1<<40)) //nolint:gosec // it fits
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
	To    string // where a value leads, before the value itself; empty for the sessions that have it in them
}

// Link is where a value leads.
func (l list) Link(value string) string {
	if l.To != "" {
		return l.To + url.QueryEscape(value)
	}
	return find(value)
}

// tale is a party of the story, for the first page.
type tale struct {
	evidence.Party
	Headline string
	Rows     []report.Row
	Casts    []string // sessions that have a recording
}

// tell is the story of the last day: those that got somewhere, and a line for each of those that did not. It is put
// together at most every ten seconds, however many look.
func (s *Server) tell() (l []tale, quiet []string, more int) {
	if s.o.Journal == nil {
		return nil, nil, 0
	}
	s.telling.Lock()
	defer s.telling.Unlock()
	if time.Since(s.told) > 10*time.Second {
		s.story, s.told = s.o.Journal.Tell(time.Now().Add(-24*time.Hour), 8), time.Now()
	}
	for _, x := range s.story.Parties {
		if report.Quiet(x) {
			quiet = append(quiet, report.QuietLine(x))
			continue
		}
		l = append(l, s.tale(x))
	}
	return l, quiet, s.story.More["acted"] + s.story.More["entered"]
}

// tale is a party with all that is known of it from elsewhere.
func (s *Server) tale(x evidence.Party) tale {
	s.o.Evidence.Judge(&x)
	t := tale{Party: x, Headline: report.Headline(x), Rows: report.Rows(x)}
	for _, id := range x.Sessions {
		if t.Campaign == "" {
			t.Campaign = s.o.Evidence.Of(id)
		}
		if len(t.Casts) < 5 && len(s.o.Recordings.Of(id)) > 0 {
			t.Casts = append(t.Casts, id)
		}
	}
	return t
}

// party is all that one visitor did, over every service and from every address, as one story.
func (s *Server) party(w http.ResponseWriter, r *http.Request) {
	if s.o.Journal != nil {
		if x, ok := s.o.Journal.One(r.PathValue("id")); ok {
			s.show(w, http.StatusOK, "party", s.tale(x))
			return
		}
	}
	http.Error(w, "There is no such visitor, or it was here longer ago than the story goes back.", http.StatusNotFound)
}

func (s *Server) overview(w http.ResponseWriter, _ *http.Request) {
	v := s.o.Stats.View(10)
	busy, _ := s.o.Index.Search(store.Query{Rank: store.Acted, Limit: 12})
	day := time.Now().Add(-24 * time.Hour)
	visits, who := s.o.Evidence.Visits(day)
	fresh := s.o.Evidence.New(day, 5)
	story, quiet, more := s.tell()
	s.show(w, http.StatusOK, "overview", map[string]any{
		"Story": story, "Quiet": quiet, "More": more,
		"View": v,
		"Charts": []chart{newChart("connections", v, event.ConnOpen), newChart("logins", v, event.Login),
			newChart("commands", v, event.Command), newChart("web requests", v, event.HTTPRequest)},
		"Networks": v.Day.Networks(),
		"Lists": []list{
			{Title: "services", Items: store.Sorted(v.Day.Services)[:min(10, len(v.Day.Services))], To: "/sessions?service="},
			{Title: "sources", Items: v.Day.List("sources", 10)},
			{Title: "user name / password", Items: v.Day.List("pairs", 10)},
			{Title: "commands", Items: v.Day.List("commands", 10)},
			{Title: "web paths", Items: v.Day.List("paths", 10)},
			{Title: "tags", Items: v.Day.List("tags", 10)},
		},
		"Sessions": busy,
		"New":      fresh[:min(16, len(fresh))], "Known": s.o.Evidence.Since(), "Young": s.o.Evidence.Since().After(day), "Visits": notScripts(visits, 10), "Who": who,
	})
}

// notScripts are the first n visits of somebody, or something, that thinks.
func notScripts(l []evidence.Visit, n int) (out []evidence.Visit) {
	for _, v := range l {
		if v.Who != evidence.Program && len(out) < n {
			out = append(out, v)
		}
	}
	return out
}

// past is how far back a page of evidence goes: a day, or all there is.
func past(r *http.Request) (since time.Time, all bool) {
	if r.FormValue("range") == "all" {
		return time.Time{}, true
	}
	return time.Now().Add(-24 * time.Hour), false
}

func (s *Server) news(w http.ResponseWriter, r *http.Request) {
	since, all := past(r)
	s.show(w, http.StatusOK, "new", map[string]any{"New": s.o.Evidence.New(since, 100), "Known": s.o.Evidence.Since(), "Young": s.o.Evidence.Since().After(since), "All": all})
}

func (s *Server) visitors(w http.ResponseWriter, r *http.Request) {
	since, all := past(r)
	l, who := s.o.Evidence.Visits(since)
	scripts := r.FormValue("scripts") != ""
	if !scripts {
		l = notScripts(l, 500)
	}
	s.show(w, http.StatusOK, "visitors", map[string]any{"Visits": l[:min(500, len(l))], "Who": who, "All": all, "Scripts": scripts})
}

func (s *Server) campaigns(w http.ResponseWriter, r *http.Request) {
	since, all := past(r)
	l := s.o.Evidence.Campaigns(since)
	s.show(w, http.StatusOK, "campaigns", map[string]any{"List": l[:min(500, len(l))], "N": len(l), "All": all})
}

func (s *Server) campaign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.o.Evidence.Campaign(r.PathValue("id"))
	if !ok {
		http.Error(w, "There is no such campaign, or it has been joined to another.", http.StatusNotFound)
		return
	}
	var l []store.Session
	for _, id := range slices.Backward(c.Latest) {
		if len(l) == 20 {
			break
		}
		if x, held := s.o.Index.Find(id); held {
			l = append(l, x)
		}
	}
	slices.Reverse(c.From)
	s.show(w, http.StatusOK, "campaign", map[string]any{"C": c, "Sessions": l})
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
		"prompts": "prompts", "models": "models asked for", "urls": "downloads asked for", "paths": "web paths", "agents": "user agents", "clients": "clients", "hassh": "SSH fingerprints (HASSH)",
		"targets": "tunnels asked for", "loot": "where loot was to go", "pools": "mining pools and wallets", "names": "DNS names"}
	for _, k := range names {
		d.Lists = append(d.Lists, list{Title: title[k], Items: from.List(k, n)})
	}
	s.show(w, http.StatusOK, "lists", d)
}

func (s *Server) credentials(w http.ResponseWriter, r *http.Request) {
	s.lists(w, r, "credentials", "pairs", "users", "passwords", "keys", "clients", "hassh")
}

func (s *Server) commands(w http.ResponseWriter, r *http.Request) {
	s.lists(w, r, "commands", "commands", "urls", "paths", "agents", "prompts", "models", "targets", "loot", "pools", "names")
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	q := store.Query{Text: r.FormValue("q"), Service: r.FormValue("service"), Machine: r.FormValue("machine"), From: r.FormValue("from"), Interactive: r.FormValue("interactive") != "", Before: before(r), Past: r.FormValue("past")}
	all := r.FormValue("all") != ""
	if !all && strings.TrimSpace(q.Text) == "" && q.From == "" {
		q.Rank = store.Asked
	}
	l, more := s.o.Index.Search(q)
	v := url.Values{"q": {q.Text}, "service": {q.Service}}
	for k, x := range map[string]string{"machine": q.Machine, "from": q.From} {
		if x != "" {
			v.Set(k, x)
		}
	}
	for k, on := range map[string]bool{"all": all, "interactive": q.Interactive} {
		if on {
			v.Set(k, "1")
		}
	}
	older := ""
	if more {
		v.Set("before", strconv.FormatInt(l[len(l)-1].Last.UnixNano(), 10))
		v.Set("past", l[len(l)-1].ID)
		older = "/sessions?" + v.Encode()
	}
	s.show(w, http.StatusOK, "sessions", map[string]any{"Q": q, "All": all, "Machines": s.o.Machines, "Services": s.o.Stats.Services(), "N": len(l), "List": l, "Older": older})
}

const (
	maxShown = 1000 // events of a session, from its beginning, and as many from its end
	maxRead  = 20 * time.Second
)

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	id := event.Cut(r.PathValue("id"), 64)
	x, ev, ok := s.o.Recent.Session(id)
	if !ok || len(ev) < x.Events { // it is no longer in memory, or not all of it
		if y, held := s.o.Index.Find(id); held {
			ctx, stop := context.WithTimeout(r.Context(), maxRead)
			defer stop()
			var all []event.Event
			err := store.ScanSession(ctx, s.o.Events, id, y.Start, y.Last, func(e event.Event) error { all = append(all, e); return nil })
			if err == nil && len(all) > len(ev) {
				ev = all
				store.InOrder(ev)
			}
			if x.Events < y.Events {
				x = y
			}
			ok = true
		}
	}
	missing := x.Events - len(ev)
	if len(ev) > 2*maxShown {
		missing += len(ev) - 2*maxShown
		ev = slices.Delete(ev, maxShown, len(ev)-maxShown)
	}
	casts := s.o.Recordings.Of(id)
	if !ok && len(casts) == 0 {
		http.Error(w, "There is no such session, or it is older than what is kept.", http.StatusNotFound)
		return
	}
	v, judged := s.o.Evidence.Visit(id)
	party := ""
	if s.o.Journal != nil {
		party = s.o.Journal.Of(id)
	}
	opened, more := s.o.Index.Search(store.Query{From: id, Limit: 20})
	slices.Reverse(opened)
	s.show(w, http.StatusOK, "session", map[string]any{"Opened": opened, "MoreOpened": more, "Party": party, "Visit": v, "Judged": judged, "Campaign": s.o.Evidence.Of(id), "ID": id, "Held": ok, "S": x, "Events": ev, "Missing": missing, "Casts": casts,
		"Took": x.Last.Sub(x.Start).Round(100 * time.Millisecond)})
}

// visit is all that the source of a session did in one go, on every machine and over every service, in order of time.
func (s *Server) visit(w http.ResponseWriter, r *http.Request) {
	id := event.Cut(r.PathValue("id"), 64)
	x, _, ok := s.o.Recent.Session(id)
	if !ok {
		x, ok = s.o.Index.Find(id)
	}
	if !ok {
		http.Error(w, "There is no such session, or it is older than what is kept.", http.StatusNotFound)
		return
	}
	s.reading.Lock() // it reads whole files, so there is one at a time
	defer s.reading.Unlock()
	ctx, stop := context.WithTimeout(r.Context(), maxRead)
	defer stop()
	l, more, err := store.ScanVisit(ctx, s.o.Events, id, x.Start, x.Last, 2*maxShown)
	if err != nil && len(l) == 0 {
		http.Error(w, "The log could not be read in time. Try it on the server: honeypot sessions -visit "+id, http.StatusServiceUnavailable)
		return
	}
	s.show(w, http.StatusOK, "visit", map[string]any{"ID": id, "Source": x.Source, "Events": l, "More": more || err != nil})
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

// prompt is what somebody asked a pretend model.
type prompt struct {
	event.Event
	Model         string
	Reply, Lacked string // what it said, or why there is nothing
	About         []note // the rest, in order
}

type note struct{ Name, Text string }

// newPrompt takes what it shows out of room, which is what the page has left for the details of all its prompts.
func newPrompt(e event.Event, room *int) prompt {
	p := prompt{Event: e}
	p.Model, _ = e.Data["model"].(string)
	if asked, ok := e.Data["asked_model"].(string); ok && asked != "" {
		p.Model = asked
	}
	why, _ := e.Data["outcome"].(string)
	called, _ := e.Data["called"].(string)
	text, had := e.Data["reply"].(string)
	switch {
	case text != "":
		p.Reply = text
		*room -= min(*room, len(text))
	case called != "":
		p.Reply = called
	case had:
		p.Lacked = "an empty answer"
	case strings.HasPrefix(why, "answered") || why == "asked for a tool": // by an older version
		p.Lacked = "the answer was not kept"
	case why != "":
		p.Lacked = "no answer: " + why
	}
	for _, k := range slices.Sorted(maps.Keys(e.Data)) {
		if k == "model" || k == "asked_model" || k == "reply" {
			continue
		}
		var text string
		switch v := e.Data[k].(type) {
		case string:
			text = v
		case []any: // a conversation, or the names of tools
			var l []string
			for _, x := range v {
				l = append(l, fmt.Sprint(x))
			}
			text = strings.Join(l, "\n")
		case map[string]any: // the whole request
			var b strings.Builder
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(v)
			text = b.String()
		default:
			text = fmt.Sprint(v)
		}
		if most := min(*room, 64<<10); len(text) > most {
			text = fmt.Sprintf("%s\n[%d bytes more, in the directory prompts of the state directory]", strings.ToValidUTF8(text[:most], ""), len(text)-most)
		}
		*room -= min(*room, len(text))
		p.About = append(p.About, note{k, text})
	}
	return p
}

func (s *Server) prompts(w http.ResponseWriter, r *http.Request) {
	const n = 100
	q := r.FormValue("q")
	l, more := s.o.Prompts.Latest(q, before(r), n)
	out := make([]prompt, len(l))
	room := 2 << 20
	for i, e := range l {
		out[i] = newPrompt(e, &room)
	}
	older := ""
	if more {
		older = "/prompts?" + url.Values{"q": {q}, "before": {strconv.FormatInt(l[len(l)-1].Time.UnixNano(), 10)}}.Encode()
	}
	s.show(w, http.StatusOK, "prompts", map[string]any{"Q": q, "List": out, "Older": older})
}

// before is the time that a page of older things goes back from.
func before(r *http.Request) time.Time {
	if ns, err := strconv.ParseInt(r.FormValue("before"), 10, 64); err == nil && ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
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

// Package report reads the event logs back for operators: totals, sessions, and a live view. Everything it prints for
// people has been made safe for a terminal.
package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/store"
)

// Since reads a point in time: "24h" or "7d" ago, a date, or a full time. Empty is the beginning.
func Since(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if d, err := strconv.Atoi(n); err == nil && d >= 0 && d < 36500 {
			return now.AddDate(0, 0, -d), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	for _, l := range []string{time.DateOnly, "2006-01-02T15:04", time.RFC3339} {
		if t, err := time.Parse(l, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a time: use 24h, 7d, 2026-12-24 or 2026-12-24T15:04:05Z", s)
}

// Summary is the report as JSON.
type Summary struct {
	Since      time.Time               `json:"since"` // of the first event counted
	Until      time.Time               `json:"until"`
	Events     uint64                  `json:"events"`
	Networks   int                     `json:"networks"`
	Unreadable int                     `json:"unreadable_lines,omitempty"`
	Story      *evidence.Story         `json:"story,omitempty"`
	Kinds      []store.Item            `json:"kinds"`
	Services   []store.Item            `json:"services"`
	Days       []store.Item            `json:"days"`
	Top        map[string][]store.Item `json:"top"`
	Samples    []store.Sample          `json:"samples"`
	// What Add puts in.
	Known     time.Time           `json:"known_since,omitzero"` // when this sensor began to know what is new to it
	New       []evidence.Sight    `json:"new,omitempty"`
	Campaigns []evidence.Campaign `json:"campaigns,omitempty"`
	Who       map[string]int      `json:"who,omitempty"`
	Visitors  []evidence.Visit    `json:"visitors,omitempty"` // that were not scripts

	// Recorded gives the recordings of a session, for the text of the story. It may be nil.
	Recorded func(session string) []string `json:"-"`
}

// Summarise counts the events in dir since a time that match, with the top values of each list. j, which may be nil, is
// given the same events, and tells the story of them.
func Summarise(ctx context.Context, dir string, since time.Time, f store.Filter, top int, j *evidence.Journal) (*Summary, error) {
	st := store.NewStats(max(10*top, 5000))
	days := map[string]uint64{}
	x := &Summary{Top: map[string][]store.Item{}}
	bad, err := store.Scan(ctx, dir, since, func(e event.Event) error {
		if !f.Match(&e) {
			return nil
		}
		st.Write(e)
		if j != nil {
			j.Write(e)
		}
		days[e.Time.UTC().Format(time.DateOnly)] += store.Weight(e)
		if e.Time.After(x.Until) {
			x.Until = e.Time
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	v := st.View(top)
	x.Since, x.Events, x.Networks, x.Unreadable = v.Since, v.All.Events, v.All.Networks(), bad
	x.Kinds, x.Services = store.Sorted(v.All.Kinds), store.Sorted(v.All.Services)
	x.Days = store.Sorted(days)
	slices.SortFunc(x.Days, func(a, b store.Item) int { return strings.Compare(a.Key, b.Key) })
	for _, l := range store.Lists {
		if got := v.All.List(l, top); len(got) > 0 {
			x.Top[l] = got
		}
	}
	x.Samples = st.Samples()
	if j != nil {
		t := j.Tell(since, top)
		x.Story = &t
	}
	return x, nil
}

var titles = map[string]string{"sources": "Sources", "users": "User names", "passwords": "Passwords", "pairs": "User names and passwords",
	"keys": "SSH keys", "commands": "Commands", "prompts": "Prompts", "models": "Models asked for", "urls": "Downloads asked for", "paths": "HTTP paths", "agents": "User agents",
	"clients": "Clients", "hassh": "SSH client fingerprints (HASSH)", "targets": "Tunnels asked for", "loot": "Where loot was to go", "pools": "Mining pools and wallets", "names": "DNS names", "tags": "Tags"}

// Title is a list's name for people.
func Title(list string) string { return titles[list] }

// JSON writes v so that it is safe to look at in a terminal too.
func JSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(store.EscapeJSON(b), '\n'))
	return err
}

// Text writes the report for people.
func (x *Summary) Text(w io.Writer, top int) error {
	p := &printer{w: w}
	if x.Events == 0 {
		p.f("No events.\n")
		return p.err
	}
	p.f("%s to %s\n%d events from about %d networks\n", x.Since.UTC().Format("2006-01-02 15:04"), x.Until.UTC().Format("2006-01-02 15:04 UTC"), x.Events, x.Networks)
	if x.Unreadable > 0 {
		p.f("%d lines could not be read\n", x.Unreadable)
	}
	if x.Story != nil {
		of := x.Recorded
		if of == nil {
			of = func(string) []string { return nil }
		}
		if p.err == nil {
			p.err = Tell(w, x.Story, of)
		}
	}
	x.evidence(p)
	p.list("Days", x.Days)
	p.list("Services", x.Services)
	p.list("Kinds of event", x.Kinds)
	for _, l := range store.Lists {
		p.list(Title(l), x.Top[l])
	}
	if len(x.Samples) > 0 {
		p.f("\nFiles\n")
		for _, s := range x.Samples[:min(top, len(x.Samples))] {
			p.f("  %8d  %s  %d bytes  %s  %s  %s\n", s.N, store.Show(s.SHA256), s.Size, s.First.UTC().Format("2006-01-02 15:04"), store.Show(s.Service), store.Show(s.File+" "+s.URL))
		}
	}
	return p.err
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) f(format string, a ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, a...)
	}
}

func (p *printer) list(title string, l []store.Item) {
	if len(l) == 0 {
		return
	}
	p.f("\n%s\n", title)
	for _, i := range l {
		n := strconv.FormatUint(i.Low(), 10)
		if i.Err > 0 { // nobody knows better than that
			n += "-" + strconv.FormatUint(i.N, 10)
		}
		p.f("  %8s  %s\n", n, store.Show(i.Key))
	}
}

// Sessions prints the sessions in dir since a time that did more than connect, or all of them, and of which an event
// matches: the latest n, oldest first. It tells note how many there are.
func Sessions(ctx context.Context, w, note io.Writer, dir string, since time.Time, f store.Filter, n int, all, asJSON bool) error {
	rank := store.Asked
	if all {
		rank = store.Connected
	}
	r := store.NewRoll(f, rank, n)
	if _, err := store.Scan(ctx, dir, since, func(e event.Event) error { r.Write(e); return nil }); err != nil {
		return err
	}
	l, total := r.Latest()
	if asJSON {
		if l == nil {
			l = []store.Session{}
		}
		if err := JSON(w, l); err != nil {
			return err
		}
	}
	p := &printer{w: w}
	for i := len(l) - 1; i >= 0 && !asJSON; i-- {
		s := l[i]
		if s.Unverified {
			s.Line = strings.TrimSpace(s.Line + "  (the source may be forged)")
		}
		if w := s.Where(); w != "" {
			s.Line = strings.TrimSpace(w + ": " + s.Line)
		}
		p.f("%s  %s  %-14s %-39s %4d events  %s\n", s.ID, s.Start.UTC().Format("2006-01-02 15:04:05"), store.Show(s.Service), s.Source, s.Events, s.Line)
	}
	if p.err == nil {
		_, p.err = fmt.Fprintf(note, "%d of %d sessions\n", len(l), total)
	}
	return p.err
}

// ErrNoSession means no event has the session asked for.
var ErrNoSession = errors.New("no such session in the logs")

// Session prints the events of one session since a time, in the order in which they happened.
func Session(ctx context.Context, w io.Writer, dir string, since time.Time, id string, asJSON bool) error {
	var l []event.Event
	if err := store.ScanSession(ctx, dir, id, since, time.Time{}, func(e event.Event) error { l = append(l, e); return nil }); err != nil {
		return err
	}
	if len(l) == 0 {
		return ErrNoSession
	}
	store.InOrder(l)
	p := &printer{w: w}
	var opened []event.Event
	if !asJSON {
		if err := store.ScanOpened(ctx, dir, id, l[0].Time.Add(-time.Minute), time.Time{}, func(e event.Event) error {
			if len(opened) < maxOpened {
				opened = append(opened, e)
			}
			return nil
		}); err != nil {
			return err
		}
		p.site(l, opened)
	}
	return p.events(l, asJSON)
}

// maxOpened is how many of the sessions that were opened from one are named with it.
const maxOpened = 100

// site says which session one was opened from, and which from it, if there are any.
func (p *printer) site(l, opened []event.Event) {
	from := ""
	for _, e := range l {
		if s, ok := e.Data["from_session"].(string); ok && e.Kind == event.ConnOpen {
			from = s
		}
	}
	if from == "" && len(opened) == 0 {
		return
	}
	if from != "" {
		p.f("Opened from session %s\n", store.Show(from))
	}
	for i, e := range opened {
		if i == 0 {
			p.f("Sessions opened from this one\n")
		}
		on := "the same machine"
		if e.Machine != "" {
			on = e.Machine
		}
		p.f("  %s  %s  %-14s on %s\n", store.Show(e.Session), e.Time.UTC().Format("2006-01-02 15:04:05"), store.Show(e.Service), store.Show(on))
	}
	p.f("The whole visit: honeypot sessions -visit %s\n\n", store.Show(l[0].Session))
}

// Visit prints all that the source of a session did in one go, on every machine and over every service, in the order in
// which it happened: at most so many events, which it tells note.
func Visit(ctx context.Context, w, note io.Writer, dir string, since time.Time, id string, most int, asJSON bool) error {
	l, more, err := store.ScanVisit(ctx, dir, id, since, time.Time{}, most)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		return ErrNoSession
	}
	p := &printer{w: w}
	if err := p.events(l, asJSON); err != nil {
		return err
	}
	of := map[string]bool{}
	for _, e := range l {
		of[e.Session] = e.Session != ""
	}
	s := fmt.Sprintf("%d events of %d sessions", len(l), len(of))
	if more {
		s += ", and there are more: ask for them with -n"
	}
	_, err = fmt.Fprintln(note, s)
	return err
}

func (p *printer) events(l []event.Event, asJSON bool) error {
	for _, e := range l {
		if asJSON {
			p.f("%s", store.Encode(e))
			continue
		}
		p.f("%s\n", Line(e))
		if d := store.Details(e); d != "" && e.Kind != event.ConnClose {
			p.f("%33s%s\n", "", d)
		}
	}
	return p.err
}

// Line is an event as tail shows it.
func Line(e event.Event) string {
	src := "-"
	if e.SrcIP.IsValid() {
		src = e.SrcIP.String()
	}
	what := store.Line(e)
	if e.Machine != "" {
		what = "on " + store.Show(e.Machine) + ": " + what
	}
	return fmt.Sprintf("%s  %-15s  %-10s %-14s %s", e.Time.UTC().Format("01-02 15:04:05"), src, store.Show(e.Service), store.Show(string(e.Kind)), what)
}

// Tail prints the last n events and then new ones that match, until ctx ends.
func Tail(ctx context.Context, w io.Writer, dir string, n int, f store.Filter, asJSON bool) error {
	return store.Follow(ctx, dir, n, f.Match, func(e event.Event) error {
		if asJSON {
			_, err := w.Write(store.Encode(e))
			return err
		}
		_, err := fmt.Fprintln(w, Line(e))
		return err
	})
}

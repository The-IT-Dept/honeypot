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
	Kinds      []store.Item            `json:"kinds"`
	Services   []store.Item            `json:"services"`
	Days       []store.Item            `json:"days"`
	Top        map[string][]store.Item `json:"top"`
	Samples    []store.Sample          `json:"samples"`
}

// Summarise counts the logs in dir since a time, with the top values of each list.
func Summarise(ctx context.Context, dir string, since time.Time, top int) (*Summary, error) {
	st := store.NewStats(max(10*top, 5000))
	days := map[string]uint64{}
	x := &Summary{Top: map[string][]store.Item{}}
	bad, err := store.Scan(ctx, dir, since, func(e event.Event) error {
		st.Write(e)
		days[e.Time.UTC().Format(time.DateOnly)]++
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
	return x, nil
}

var titles = map[string]string{"sources": "Sources", "users": "User names", "passwords": "Passwords", "pairs": "User names and passwords",
	"keys": "SSH keys", "commands": "Commands", "prompts": "Prompts", "urls": "Downloads asked for", "paths": "HTTP paths", "agents": "User agents",
	"clients": "Clients", "hassh": "SSH client fingerprints (HASSH)", "targets": "Tunnels asked for", "names": "DNS names", "tags": "Tags"}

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
		about := " "
		if i.Err > 0 {
			about = "~" // no more than this
		}
		p.f("  %s%7d  %s\n", about, i.N, store.Show(i.Key))
	}
}

// Sessions prints the sessions in dir since a time that did more than connect, the latest n of them, oldest first.
func Sessions(ctx context.Context, w io.Writer, dir string, since time.Time, n int, all, asJSON bool) error {
	r := store.NewRecent()
	if _, err := store.Scan(ctx, dir, since, func(e event.Event) error { r.Write(e); return nil }); err != nil {
		return err
	}
	l := r.Sessions(func(s *store.Session) bool { return all || s.Rank > 0 })
	l = l[:min(n, len(l))]
	if asJSON {
		return JSON(w, l)
	}
	p := &printer{w: w}
	for i := len(l) - 1; i >= 0; i-- {
		s := l[i]
		p.f("%s  %s  %-14s %-39s %4d events  %s\n", s.ID, s.Start.UTC().Format("2006-01-02 15:04:05"), store.Show(s.Service), s.Source, s.Events, s.Line)
	}
	return p.err
}

// ErrNoSession means no event has the session asked for.
var ErrNoSession = errors.New("no such session in the logs")

// Session prints every event of one session.
func Session(ctx context.Context, w io.Writer, dir string, since time.Time, id string, asJSON bool) error {
	p := &printer{w: w}
	n := 0
	_, err := store.Scan(ctx, dir, since, func(e event.Event) error {
		if e.Session != id {
			return nil
		}
		n++
		if asJSON {
			p.f("%s", store.Encode(e))
		} else {
			p.f("%s\n", Line(e))
			if d := store.Details(e); d != "" && e.Kind != event.ConnClose {
				p.f("%33s%s\n", "", d)
			}
		}
		return p.err
	})
	if err == nil && n == 0 {
		err = ErrNoSession
	}
	return err
}

// Line is an event as tail shows it.
func Line(e event.Event) string {
	src := "-"
	if e.SrcIP.IsValid() {
		src = e.SrcIP.String()
	}
	return fmt.Sprintf("%s  %-15s  %-10s %-14s %s", e.Time.UTC().Format("01-02 15:04:05"), src, store.Show(e.Service), store.Show(string(e.Kind)), store.Line(e))
}

// Tail prints the last n events and then new ones, until ctx ends. Empty filters match everything; a kind matches the
// ones below it too: "persistence" is all of persistence.*.
func Tail(ctx context.Context, w io.Writer, dir string, n int, service, kind string, asJSON bool) error {
	return store.Follow(ctx, dir, n, func(e event.Event) error {
		if service != "" && e.Service != service || kind != "" && string(e.Kind) != kind && !strings.HasPrefix(string(e.Kind), kind+".") {
			return nil
		}
		if asJSON {
			_, err := w.Write(store.Encode(e))
			return err
		}
		_, err := fmt.Fprintln(w, Line(e))
		return err
	})
}

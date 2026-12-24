package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/store"
)

func logs(t *testing.T, ev ...event.Event) string {
	t.Helper()
	dir := t.TempDir()
	l, err := store.OpenLog(store.Options{Dir: dir, MinFree: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev {
		e.Normalize()
		l.Write(e)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

const nasty = "\x1b]0;owned\a\u202eecho \x9b31m"

func attack(session string, at time.Time) []event.Event {
	src := netip.MustParseAddr("198.51.100.7")
	base := event.Event{Time: at, Session: session, Service: "ssh", SrcIP: src, DstPort: 22}
	mk := func(k event.Kind, f func(*event.Event)) event.Event { e := base; e.Kind = k; f(&e); return e }
	return []event.Event{
		mk(event.ConnOpen, func(*event.Event) {}),
		mk(event.Login, func(e *event.Event) {
			e.User, e.Password, e.Data = "root", nasty, map[string]any{"accepted": true}
		}),
		mk(event.Command, func(e *event.Event) { e.Command = "uname -a; " + nasty }),
		mk(event.FileUpload, func(e *event.Event) { e.File, e.SHA256, e.Size = "/tmp/"+nasty, strings.Repeat("ab", 32), 99 }),
		mk(event.ConnClose, func(e *event.Event) { e.Tags = []string{"miner"} }),
	}
}

func TestReportCountsAndIsSafeToPrint(t *testing.T) {
	now := time.Now()
	dir := logs(t, append(attack("old", now.Add(-72*time.Hour)), attack("new", now)...)...)
	x, err := Summarise(t.Context(), dir, now.Add(-24*time.Hour), 5)
	if err != nil {
		t.Fatal(err)
	}
	if x.Events != 5 || x.Networks != 1 || x.Top["users"][0].Key != "root" || x.Samples[0].Size != 99 || x.Top["tags"][0].Key != "miner" {
		t.Fatalf("%+v", x)
	}
	var text, js bytes.Buffer
	if err := errors.Join(x.Text(&text, 5), JSON(&js, x)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{text.String(), js.String()} {
		if l := strings.ReplaceAll(s, "\n", ""); event.Safe(l) != l {
			t.Fatalf("unsafe for a terminal: %q", s)
		}
	}
	if !strings.Contains(text.String(), "root / ") || !strings.Contains(text.String(), "5 events from about 1 networks") {
		t.Fatal(text.String())
	}
	var back Summary
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || !strings.HasPrefix(back.Top["passwords"][0].Key, "\x1b]0;") {
		t.Fatalf("JSON must keep what was really sent: %v %+v", err, back.Top["passwords"])
	}
	if x, err = Summarise(t.Context(), dir, time.Time{}, 5); err != nil || x.Events != 10 || len(x.Days) != 2 {
		t.Fatalf("%v %+v", err, x)
	}
}

func TestSessions(t *testing.T) {
	now := time.Now()
	dir := logs(t, append(attack("aaaa", now), event.Event{Kind: event.ConnOpen, Session: "bbbb", Service: "ssh"})...)
	var b bytes.Buffer
	if err := Sessions(t.Context(), &b, dir, time.Time{}, 10, false, false); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); !strings.HasPrefix(s, "aaaa") || strings.Count(s, "\n") != 1 || strings.ContainsAny(s, "\x1b\u202e") {
		t.Fatalf("%q", s)
	}
	b.Reset()
	if err := Session(t.Context(), &b, dir, time.Time{}, "aaaa", false); err != nil || !strings.Contains(b.String(), "uname -a") || strings.ContainsAny(b.String(), "\x1b\u202e") {
		t.Fatalf("%v %q", err, b.String())
	}
	if err := Session(t.Context(), &b, dir, time.Time{}, "cccc", false); !errors.Is(err, ErrNoSession) {
		t.Fatal(err)
	}
}

func TestTailFilters(t *testing.T) {
	dir := logs(t, append(attack("a", time.Now()), event.Event{Kind: "persistence.cron", Service: "ssh", File: "x"})...)
	for _, c := range []struct {
		service, kind string
		n             int
	}{{"", "", 6}, {"ssh", "login", 1}, {"http", "", 0}, {"", "persistence", 1}} {
		var b bytes.Buffer
		ctx, cancel := contextFor(t, 50*time.Millisecond)
		if err := Tail(ctx, &b, dir, 100, c.service, c.kind, false); err != nil {
			t.Fatal(err)
		}
		cancel()
		if n := strings.Count(b.String(), "\n"); n != c.n {
			t.Errorf("%v: %d lines: %q", c, n, b.String())
		}
	}
}

func TestSince(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]string{"24h": "2026-12-23T12:00:00Z", "7d": "2026-12-17T12:00:00Z", "2026-12-01": "2026-12-01T00:00:00Z", "2026-12-01T10:30": "2026-12-01T10:30:00Z", "": "0001-01-01T00:00:00Z"} {
		if got, err := Since(in, now); err != nil || got.Format(time.RFC3339) != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"yesterday", "-5h", "-3d", "999999d", "2026-13-01"} {
		if _, err := Since(in, now); err == nil {
			t.Errorf("%q was taken", in)
		}
	}
}

func FuzzSince(f *testing.F) {
	f.Add("7d")
	f.Fuzz(func(t *testing.T, s string) {
		now := time.Now()
		if got, err := Since(s, now); err == nil && got.Year() > 9999 {
			t.Fatal(fmt.Sprint(s, got))
		}
	})
}

func contextFor(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(t.Context(), d)
}

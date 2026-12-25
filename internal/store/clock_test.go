package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func init() { wall.need = 0 } // the tests of what goes by its age do not wait

func TestClock(t *testing.T) {
	boot := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	set := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	c := clock{need: 10 * time.Minute, from: boot}
	for _, x := range []struct {
		now  time.Time
		up   time.Duration
		want bool
	}{{boot.Add(9 * time.Minute), 9 * time.Minute, false}, {boot.Add(10 * time.Minute), 10 * time.Minute, true}, {set, 11 * time.Minute, false},
		{set.Add(9 * time.Minute), 20 * time.Minute, false}, {set.Add(10*time.Minute + time.Second), 21 * time.Minute, true}, {boot, 22 * time.Minute, false}} {
		if c.steady(x.now, x.up) != x.want {
			t.Errorf("at %v, %v after the start", x.now, x.up)
		}
	}
}

// A file that a clock a year ahead has begun is left as soon as the clock is right, and hides nothing.
func TestAClockThatWasAhead(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	line := func(session string, at time.Time) event.Event {
		return event.Event{Kind: event.Command, Session: session, Time: at, Command: session}
	}
	ahead := File{Day: now.AddDate(1, 0, 0).Format(day), N: 1}
	b := append(Encode(line("then", now.AddDate(1, 0, 0))), Encode(line("astray", now.Add(-time.Second)))...)
	if err := os.WriteFile(filepath.Join(dir, ahead.Name()), b, 0o600); err != nil {
		t.Fatal(err)
	}
	l := openLog(t, Options{Dir: dir})
	l.Write(line("now", now))
	if l.name.Day != now.Format(day) {
		t.Fatalf("it writes to %s", l.name.Name())
	}
	l.mu.Lock() // the clock is put right while it runs
	_ = l.shut()
	l.name = File{Day: ahead.Day, N: 2} // the first may be compressed by now, and is not written to again
	_ = l.open()
	l.mu.Unlock()
	l.Write(line("again", now))
	if l.name.Day != now.Format(day) || l.name.N != 2 {
		t.Errorf("it goes on writing to %s", l.name.Name())
	}
	_ = l.Close()
	for _, id := range []string{"astray", "now", "again"} {
		n := 0
		if err := ScanSession(t.Context(), dir, id, now.Add(-time.Minute), now.Add(time.Minute), func(event.Event) error { n++; return nil }); err != nil || n != 1 {
			t.Errorf("%s: %d events, %v", id, n, err)
		}
	}
	files, _ := some(dir, false)
	if n := len(files); n != 4 || files[3].Day != now.Format(day) || files[0].Day != ahead.Day {
		t.Errorf("%v", files)
	}
}

// Even if the clock is wrong and seems steady, only a day goes at a time.
func TestAgeCostsADayAtATime(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"2026-01-01", "2026-01-02", "2026-01-03"} {
		if err := os.WriteFile(filepath.Join(dir, File{Day: d, N: 1, Gz: true}.Name()), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := openLog(t, Options{Dir: dir, Age: time.Hour})
	l.Prune()
	l.zip.Lock()
	files, _, _ := l.finished()
	l.zip.Unlock()
	if len(files) == 0 || files[len(files)-1].Day != "2026-01-03" {
		t.Errorf("%v", files)
	}
}

func TestWhatWasRunningIsKnownAfterwards(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir})
	e := event.Event{Kind: event.Command, Session: "s", Time: time.Now().UTC(), Command: "true"}
	for range slots + 10 {
		l.Begin(e)()
	}
	e.Command = "a bomb " + string(make([]byte, 20_000))
	l.Begin(e)
	e.Command = "sleep"
	l.Begin(e)()
	// The process is killed: nobody closes anything.
	again := openLog(t, Options{Dir: dir})
	left := again.Unfinished()
	if len(left) != 1 || left[0].Command[:6] != "a bomb" || left[0].Session != "s" || left[0].Data["unfinished"] != true {
		t.Fatalf("%+v", left)
	}
	_ = again.Close()
	if left := openLog(t, Options{Dir: dir}).Unfinished(); len(left) != 0 {
		t.Errorf("told twice: %v", left)
	}
}

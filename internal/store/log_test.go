package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func command(s string) event.Event {
	e := event.Event{Kind: event.Command, Service: "ssh", Session: "abc", Command: s}
	e.Normalize()
	return e
}

func openLog(t *testing.T, o Options) *Log {
	t.Helper()
	if o.MinFree == 0 {
		o.MinFree = 1
	}
	l, err := OpenLog(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func readAll(t *testing.T, dir string) (cmds []string, bad int) {
	t.Helper()
	bad, err := Scan(t.Context(), dir, time.Time{}, func(e event.Event) error { cmds = append(cmds, e.Command); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return cmds, bad
}

func TestLogRotatesCompressesAndReadsBackInOrder(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir, MaxFile: 2000, MaxTotal: 10 << 20})
	for i := range 100 {
		l.Write(command(fmt.Sprint("echo ", i)))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := Files(dir)
	gz := 0
	for _, f := range files {
		if f.Gz {
			gz++
		}
		if i, err := os.Stat(filepath.Join(dir, f.Name())); err != nil || i.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f.Name(), i.Mode(), err)
		}
	}
	// Those still waiting to be compressed at the end are done at the next start.
	l = openLog(t, Options{Dir: dir, MaxFile: 2000, MaxTotal: 10 << 20})
	for i := 0; i < 100; i++ {
		if files, _ = Files(dir); files[0].Gz && files[len(files)-2].Gz {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = l.Close()
	if len(files) < 5 || !files[len(files)-2].Gz || files[len(files)-1].Gz {
		t.Fatalf("files %+v, %d compressed at once", files, gz)
	}
	got, bad := readAll(t, dir)
	if len(got) != 100 || bad != 0 {
		t.Fatalf("%d events and %d bad lines", len(got), bad)
	}
	for i, c := range got {
		if c != fmt.Sprint("echo ", i) {
			t.Fatalf("event %d is %q", i, c)
		}
	}
}

func TestLogStaysUnderItsLimitAndKeepsTheNewest(t *testing.T) {
	dir := t.TempDir()
	const limit = 200 << 10
	l := openLog(t, Options{Dir: dir, MaxFile: 20 << 10, MaxTotal: limit})
	for i := range 3000 {
		l.Write(command(fmt.Sprintf("%d %x", i, event.NewID()+event.NewID()+event.NewID()+event.NewID())))
		if i%100 == 0 {
			var total int64
			files, _ := Files(dir)
			for _, f := range files {
				total += f.Size
			}
			if total > limit {
				t.Fatalf("%d bytes on disk after %d events, over the limit of %d", total, i, limit)
			}
		}
	}
	_ = l.Close()
	got, _ := readAll(t, dir)
	if len(got) == 0 || len(got) == 3000 || !strings.HasPrefix(got[len(got)-1], "2999 ") {
		t.Fatalf("%d events left", len(got))
	}
}

func TestLogStopsOnAFullDiskAndGoesOnAfterwards(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir, MinFree: 1000})
	var mu sync.Mutex
	room := uint64(10)
	l.mu.Lock()
	l.free = func(string) (uint64, error) { mu.Lock(); defer mu.Unlock(); return room, nil }
	l.check()
	l.mu.Unlock()
	l.Write(command("lost"))
	if _, lost := l.Counts(); lost != 1 || !l.Full() {
		t.Fatalf("lost %d, full %v", lost, l.Full())
	}
	mu.Lock()
	room = 5000
	mu.Unlock()
	for i := 0; l.Full() && i < 300; i++ {
		time.Sleep(10 * time.Millisecond) // the tick notices
	}
	l.Write(command("kept"))
	_ = l.Close()
	if got, _ := readAll(t, dir); len(got) != 1 || got[0] != "kept" {
		t.Fatalf("got %q", got)
	}
}

func TestLogFlushesEachSecond(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir})
	l.Write(command("now"))
	for range 300 {
		if got, _ := readAll(t, dir); len(got) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("nothing on disk after three seconds")
}

func TestLogSurvivesHalfALine(t *testing.T) {
	dir := t.TempDir()
	f := File{Day: time.Now().UTC().Format(day), N: 1}
	good := Encode(command("first"))
	if err := os.WriteFile(filepath.Join(dir, f.Name()), append(good, `{"event":"comm`...), 0o600); err != nil {
		t.Fatal(err)
	}
	l := openLog(t, Options{Dir: dir})
	l.Write(command("second"))
	_ = l.Close()
	if got, bad := readAll(t, dir); len(got) != 2 || got[1] != "second" || bad != 1 {
		t.Fatalf("got %q and %d bad", got, bad)
	}
}

func TestReopenAfterTheFileIsMoved(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir})
	l.Write(command("before"))
	files, _ := Files(dir)
	from := filepath.Join(dir, files[0].Name())
	if err := os.Rename(from, from+".old"); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	l.Write(command("after"))
	_ = l.Close()
	if got, _ := readAll(t, dir); len(got) != 1 || got[0] != "after" {
		t.Fatalf("got %q", got)
	}
	if b, _ := os.ReadFile(from + ".old"); !bytes.Contains(b, []byte("before")) {
		t.Fatalf("the moved file holds %q", b)
	}
}

func TestEncodeIsOneSafeLineWhateverItIsGiven(t *testing.T) {
	e := command("\x1b]0;x\a\u009b31m \u202e\U000e0041 <b>&\nnext\x7f \xff")
	e.Data = map[string]any{"bad": math.NaN()}
	b := Encode(e)
	if bytes.Count(b, []byte("\n")) != 1 || bytes.ContainsFunc(b, hidden) || bytes.ContainsRune(b, 0x1b) {
		t.Fatalf("%q", b)
	}
	var back event.Event
	if err := json.Unmarshal(b, &back); err != nil || back.Command != e.Command || back.Data["error"] == nil {
		t.Fatalf("%v: %+v", err, back)
	}
}

func TestScanSkipsDamage(t *testing.T) {
	dir := t.TempDir()
	write := func(day string, gz bool, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, File{Day: day, N: 1, Gz: gz}.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("2026-01-01", true, []byte("not gzip"))
	write("2026-01-02", false, bytes.Join([][]byte{bytes.Repeat([]byte("A"), 5<<20), []byte("[]"), []byte("{}"), Encode(command("fine"))}, []byte("\n")))
	write("2026-01-03", true, []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3})
	_ = os.WriteFile(filepath.Join(dir, "events-../../etc.jsonl"[:7]+"x.jsonl"), nil, 0o600)
	got, bad := readAll(t, dir)
	if len(got) != 1 || got[0] != "fine" || bad != 5 {
		t.Fatalf("got %q, %d bad", got, bad)
	}
}

func TestScanStopsWhenTold(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir})
	for range 10 {
		l.Write(command("x"))
	}
	_ = l.Close()
	n := 0
	if _, err := Scan(t.Context(), dir, time.Time{}, func(event.Event) error { n++; return Stop }); err != nil || n != 1 {
		t.Fatalf("%d events, %v", n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Scan(ctx, dir, time.Time{}, func(event.Event) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestFollowAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir, MaxFile: 3000})
	for i := range 5 {
		l.Write(command(fmt.Sprint(i)))
	}
	_ = l.Reopen() // flushes
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	seen := make(chan string, 100)
	done := make(chan error, 1)
	go func() {
		done <- Follow(ctx, dir, 2, func(e event.Event) error { seen <- e.Command; return nil })
	}()
	next := func(want string) {
		t.Helper()
		select {
		case got := <-seen:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("nothing came, waiting for %q", want)
		}
	}
	next("3")
	next("4")
	for i := range 30 {
		l.Write(command(fmt.Sprint("new ", i)))
		if i%10 == 9 {
			_ = l.Reopen()
			for k := i - 9; k <= i; k++ {
				next(fmt.Sprint("new ", k))
			}
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func FuzzEscapeJSON(f *testing.F) {
	f.Add("\u009b\u202e\U000e0001\x7f\\\"\n")
	f.Fuzz(func(t *testing.T, s string) {
		b, err := json.Marshal(s)
		if err != nil {
			t.Skip()
		}
		var want, got string
		_ = json.Unmarshal(b, &want)
		out := EscapeJSON(b)
		if err := json.Unmarshal(out, &got); err != nil || got != want {
			t.Fatalf("%q became %q: %v", want, got, err)
		}
		if bytes.ContainsFunc(out, hidden) {
			t.Fatalf("%q still holds a hidden character", out)
		}
	})
}

func FuzzLines(f *testing.F) {
	f.Add([]byte("a\nbb\n\nc"), 3)
	f.Fuzz(func(t *testing.T, b []byte, size int) {
		var got []byte
		_, rest, err := lines(bufio.NewReaderSize(io.LimitReader(bytes.NewReader(b), int64(len(b))), 16), func(l []byte) error {
			if bytes.IndexByte(l, '\n') != len(l)-1 {
				t.Fatalf("a line %q", l)
			}
			got = append(got, l...)
			return nil
		})
		if err != nil || !bytes.Equal(append(got, rest...), b) {
			t.Fatalf("%q became %q and %q: %v", b, got, rest, err)
		}
	})
}

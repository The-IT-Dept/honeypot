package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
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
	files, _ := some(dir, false)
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
		if files, _ = some(dir, false); files[0].Gz && files[len(files)-2].Gz {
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
	var gap, last event.Event
	if _, err := Scan(t.Context(), dir, time.Time{}, func(e event.Event) error { gap, last = last, e; return nil }); err != nil {
		t.Fatal(err)
	}
	if last.Command != "kept" || gap.Kind != event.Internal || gap.Data["lost"] != 1.0 || gap.Data["from"] == nil {
		t.Fatalf("got %+v, %+v", gap, last)
	}
}

func since(kind event.Kind, addr string, i int, pad string) event.Event {
	e := event.Event{Kind: kind, SrcIP: netip.MustParseAddr(addr), Command: fmt.Sprint(i), Data: map[string]any{"pad": pad}}
	e.Normalize()
	return e
}

// What somebody did outlasts what anybody can send, and one source cannot fill the log.
func TestNoiseDoesNotPushOutWhatMatters(t *testing.T) {
	dir := t.TempDir()
	const limit = 1 << 20
	l := openLog(t, Options{Dir: dir, MaxTotal: limit})
	for i := range 3 {
		l.Write(since(event.Command, "198.51.100.1", i, ""))
	}
	pad := strings.Repeat("noise ", 100)
	noise := func() string {
		b := make([]byte, 300)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	alone := since(event.HTTPRequest, "198.51.100.9", 0, pad)
	for i := range 40_000 {
		l.Write(since(event.HTTPRequest, "198.51.100.9", i, pad))
	}
	if _, sampled := alone.Data["sampled"]; sampled {
		t.Error("the caller's event was changed")
	}
	var had, marked int
	_ = l.Reopen()
	_, _ = Scan(t.Context(), dir, time.Time{}, func(e event.Event) error {
		if e.Kind == event.HTTPRequest {
			had++
			if e.Data["sampled"] != nil {
				marked++
			}
		}
		return nil
	})
	if had > 600 || marked < 350 || l.Sampled() < 35_000 {
		t.Errorf("%d events of one source, %d of them for others, %d left out", had, marked, l.Sampled())
	}
	for i := range 6000 { // many sources, each within its share
		l.Write(since(event.HTTPRequest, fmt.Sprintf("203.0.113.%d", i%200), i, noise()))
		if i%200 == 0 {
			time.Sleep(3 * time.Millisecond) // as fast as a disk is
		}
	}
	_ = l.Close()
	var cmds []string
	_, _ = Scan(t.Context(), dir, time.Time{}, func(e event.Event) error {
		if e.Kind == event.Command {
			cmds = append(cmds, e.Command)
		}
		return nil
	})
	if !slices.Equal(cmds, []string{"0", "1", "2"}) {
		t.Errorf("commands left: %q", cmds)
	}
	files, _ := Files(dir)
	var total int64
	kept := 0
	for _, f := range files {
		if total += f.Size; f.Kept {
			kept++
		}
	}
	if total > limit || kept == 0 {
		t.Errorf("%d bytes, %d files cut down", total, kept)
	}
}

// A nearly full disk costs the log its noise before it costs anything new.
func TestLogMakesRoom(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir, MaxFile: 2000, MinFree: 1000})
	for i := range 30 {
		l.Write(since(event.HTTPRequest, "198.51.100.9", i, "x"))
	}
	l.Write(since(event.Login, "198.51.100.1", 1, ""))
	for i := range 30 {
		l.Write(since(event.HTTPRequest, "198.51.100.9", i, "x"))
	}
	l.mu.Lock()
	l.free = func(string) (uint64, error) { return 1050, nil }
	l.check()
	full := l.full
	l.mu.Unlock()
	files, _ := some(dir, false)
	for i := 0; len(files) > 2 && i < 300; i++ {
		time.Sleep(10 * time.Millisecond)
		files, _ = some(dir, false)
	}
	_ = l.Close()
	logins := 0
	_, _ = Scan(t.Context(), dir, time.Time{}, func(e event.Event) error {
		if e.Kind == event.Login {
			logins++
		}
		return nil
	})
	if full || len(files) != 2 || !files[0].Kept || files[1].Kept || logins != 1 {
		t.Errorf("full %t, %+v, %d logins", full, files, logins)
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
	files, _ := some(dir, false)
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

// A file is compressed as soon as the next one is begun, which may be while somebody reads the ones before it.
func TestScanFollowsAFileThatIsCompressedMeanwhile(t *testing.T) {
	dir := t.TempDir()
	d := time.Now().UTC().Format(day)
	at := func(n int, ext string) string {
		return filepath.Join(dir, fmt.Sprintf("%s%s-%04d%s", prefix, d, n, ext))
	}
	for n := 1; n <= 3; n++ {
		if err := os.WriteFile(at(n, plain), Encode(command(fmt.Sprint("echo ", n))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := &Log{o: Options{Dir: dir}, stop: make(chan struct{})}
	var got []string
	bad, err := Scan(t.Context(), dir, time.Time{}, func(e event.Event) error {
		if len(got) == 0 {
			l.compress(File{Day: d, N: 2})
			if _, err := os.Stat(at(2, plain)); err == nil {
				t.Error("the file is still there")
			}
		}
		got = append(got, e.Command)
		return nil
	})
	if err != nil || bad != 0 || !slices.Equal(got, []string{"echo 1", "echo 2", "echo 3"}) {
		t.Errorf("%q, %d bad, %v", got, bad, err)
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
		done <- Follow(ctx, dir, 2, nil, func(e event.Event) error { seen <- e.Command; return nil })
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

func TestOldLogsGo(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().UTC().Add(-91 * 24 * time.Hour).Format(day)
	for _, n := range []string{"events-" + old + "-0001.kept.jsonl.gz", "events-" + old + "-0002.jsonl", "events-" + time.Now().UTC().Add(-80*24*time.Hour).Format(day) + "-0001.jsonl"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := openLog(t, Options{Dir: dir, Age: 90 * 24 * time.Hour})
	_ = l.Close()
	files, _ := some(dir, false)
	for _, f := range files {
		if f.Day <= old {
			t.Errorf("%s is still there", f.Name())
		}
	}
	if len(files) != 2 {
		t.Errorf("%d files", len(files))
	}
}

// A session is read from the few files that can hold it, and none of its events is missed.
func TestScanSession(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 1, 20, 0, 0, 0, time.UTC)
	for i := 0; i < 600; i += 14 { // one a minute, some in the file of the day after theirs
		var b []byte
		for j := range 14 {
			e := in(fmt.Sprint("s", (i+j)/20), event.Command, event.Event{Command: "x"})
			e.Time = base.Add(time.Duration(i+j) * time.Minute)
			b = append(b, Encode(e)...)
		}
		f := File{Day: base.Add(time.Duration(i+13) * time.Minute).Format(day), N: i + 1}
		if err := os.WriteFile(filepath.Join(dir, f.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := some(dir, false)
	if len(files) < 20 {
		t.Fatalf("only %d files", len(files))
	}
	for _, n := range []int{0, 7, 29} {
		from := base.Add(time.Duration(n*20) * time.Minute)
		for _, span := range [][2]time.Time{{}, {from, from.Add(19 * time.Minute)}} {
			got := 0
			if err := ScanSession(t.Context(), dir, fmt.Sprint("s", n), span[0], span[1], func(event.Event) error { got++; return nil }); err != nil || got != 20 {
				t.Errorf("session %d in %v: %d events, %v", n, span, got, err)
			}
		}
	}
}

// With no room for more files the current one is still written to, and the dashboard says that something is wrong.
func TestNoRoomForMoreFiles(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir, MaxFile: 1})
	l.mu.Lock()
	l.free = func(string) (uint64, error) { return 0, nil }
	l.check()
	l.mu.Unlock()
	l.Write(command("one"))
	l.Write(command("two"))
	if _, lost := l.Counts(); lost != 0 || !l.Full() {
		t.Errorf("lost %d, full %v", lost, l.Full())
	}
	_ = l.Close()
	if got, _ := readAll(t, dir); len(got) != 2 {
		t.Errorf("got %q", got)
	}
}

func TestZerosOfAPowerCut(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, File{Day: today(), N: 1}.Name())
	if err := os.WriteFile(name, append(append(Encode(command("before")), "{\"half"...), make([]byte, 100_000)...), 0o600); err != nil {
		t.Fatal(err)
	}
	l := openLog(t, Options{Dir: dir})
	l.Write(command("after"))
	_ = l.Close()
	if b, _ := os.ReadFile(name); bytes.IndexByte(b, 0) >= 0 {
		t.Error("the zeros are still there")
	}
	if got, bad := readAll(t, dir); len(got) != 2 || bad != 1 {
		t.Errorf("got %q and %d bad lines", got, bad)
	}
}

// However many sources came before, a new one gets its commands in the log.
func TestManySourcesBeforeANewOne(t *testing.T) {
	var s shares
	from := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) }
	greedy := netip.MustParseAddr("192.0.2.1")
	s.charge(greedy, 5000)
	for i := range maxSeen + 1000 {
		s.charge(from(i), int64(i%7))
	}
	if len(s.m) > maxSeen || s.had(greedy) != 5000 {
		t.Errorf("%d sources are kept, and the greedy one had %d", len(s.m), s.had(greedy))
	}
	if !s.admit(&event.Event{Kind: event.ConnOpen, SrcIP: netip.MustParseAddr("192.0.2.77")}, 1000) {
		t.Error("nothing of a new source is written")
	}
	s.m[source.Wide(greedy)].bytes = 1500
	in := func(kind event.Kind, session string) (n int) {
		for range 1000 {
			if s.admit(&event.Event{Kind: kind, SrcIP: greedy, Session: session}, 1000) {
				n++
			}
		}
		return n
	}
	if n := in(event.Command, "a"); n != 1000 {
		t.Errorf("%d of 1000 commands", n)
	}
	if n := in(event.HTTPRequest, "b"); n < first || n > 3*first {
		t.Errorf("%d of 1000 requests in a session", n)
	}
}

// What a file has from before the time that is asked for costs nothing if the next was begun before then too.
func TestScanLeavesOutFinishedFiles(t *testing.T) {
	noon := time.Now().UTC().Truncate(24 * time.Hour).Add(-12 * time.Hour)
	for _, c := range []struct {
		name  string
		begun []int // the minutes after noon
		bad   int
		want  string
	}{
		{"in order", []int{0, 60, 120, 180}, 2, "/120.1 /180.0 /180.1"}, // one line of each that was read cannot be
		{"after the clock was put back", []int{0, 150, 60, 180}, 4, "/150.0 /150.1 /180.0 /180.1"},
	} {
		dir := t.TempDir()
		for i, m := range c.begun {
			var b []byte
			for k := range 2 {
				line := Encode(event.Event{Time: noon.Add(time.Duration(m+20*k) * time.Minute), Kind: event.Command, Command: fmt.Sprintf("/%d.%d", m, k)})
				b = append(b, bytes.Repeat(line, 30)...) // so many are looked at to see when it was begun
			}
			b = append(b, noon.Add(time.Duration(m)*time.Minute).Format("not JSON at 15:04\n")...)
			if err := os.WriteFile(filepath.Join(dir, File{Day: noon.Format(day), N: i + 1}.Name()), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var got []string
		bad, err := Scan(t.Context(), dir, noon.Add(130*time.Minute), func(e event.Event) error { got = append(got, e.Command); return nil })
		if s := strings.Join(slices.Compact(got), " "); err != nil || bad != c.bad || s != c.want {
			t.Errorf("%s: %q, %d lines bad, %v; want %q, %d", c.name, s, bad, err, c.want, c.bad)
		}
	}
}

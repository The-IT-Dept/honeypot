package record

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func events(t *testing.T, d *Dir, id string) (Header, []Event) {
	t.Helper()
	f, err := d.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h, seq, err := Read(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []Event
	for e, err := range seq {
		if err != nil {
			t.Fatal(err)
		}
		if len(out) > 0 && e.Time < out[len(out)-1].Time {
			t.Errorf("time goes back to %v", e.Time)
		}
		out = append(out, e)
	}
	return h, out
}

func TestRecording(t *testing.T) {
	d := &Dir{Path: filepath.Join(t.TempDir(), "rec")}
	r := d.Start("abc123", 100, 40)
	r.Output([]byte("root@host:~# "))
	r.Input([]byte("ls\r"))
	r.Output([]byte("caf\xc3")) // a character split between two writes
	r.Output([]byte("\xa9 \xff!\r\n"))
	r.Resize(120, 50)
	r.Close()
	r.Close()
	r.Output([]byte("late"))
	h, ev := events(t, d, "abc123")
	if h.Width != 100 || h.Height != 40 || h.Title != "abc123" || h.Timestamp == 0 {
		t.Errorf("%+v", h)
	}
	got := ""
	for _, e := range ev {
		got += e.Kind + ":" + e.Data + "|"
	}
	if got != "o:root@host:~# |i:ls\r|o:caf|o:é \uFFFD!\r\n|r:120x50|" {
		t.Errorf("%q", got)
	}
	r2 := d.Start("abc123", 0, -1)
	r2.Close()
	if h, _ := events(t, d, "abc123-2"); h.Width != 80 || h.Height != 24 {
		t.Errorf("%+v", h)
	}
}

func TestHide(t *testing.T) {
	d := &Dir{Path: t.TempDir(), Hide: func(s string) string { return strings.ReplaceAll(s, "secret", "s…") }}
	r := d.Start("abc", 80, 24)
	r.Input([]byte("a secret\r"))
	r.Output([]byte("a secret\r\n"))
	r.Close()
	if _, ev := events(t, d, "abc"); len(ev) != 2 || strings.Contains(ev[0].Data+ev[1].Data, "secret") {
		t.Errorf("%+v", ev)
	}
}

func TestLimits(t *testing.T) {
	d := &Dir{Path: t.TempDir(), Quota: 100_000, MaxFile: 30_000}
	for _, id := range []string{"a1", "a2", "a3", "a4", "a5", "a6"} {
		r := d.Start(id, 80, 24)
		for range 1000 {
			r.Output(bytes.Repeat([]byte("x"), 1000))
		}
		r.Close()
		old := time.Now().Add(-time.Hour)
		if id == "a1" {
			_ = os.Chtimes(filepath.Join(d.Path, "a1.cast"), old, old)
		}
	}
	l, _ := d.List()
	total := int64(0)
	for _, i := range l {
		total += i.Size
		if i.Size > 33_000 {
			t.Errorf("%s has %d bytes", i.ID, i.Size)
		}
		if i.ID == "a1" {
			t.Error("the oldest should have gone first")
		}
	}
	if total > 100_000 || len(l) < 2 {
		t.Errorf("%d bytes in %d files", total, len(l))
	}
	if _, ev := events(t, d, "a6"); ev[len(ev)-1].Kind != "m" {
		t.Error("nothing says the recording was cut short")
	}
}

func TestConcurrentUse(t *testing.T) {
	d := &Dir{Path: t.TempDir()}
	r := d.Start("s", 80, 24)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				r.Output([]byte("out"))
				r.Input([]byte("in"))
				r.Resize(90, 30)
			}
		})
	}
	wg.Wait()
	r.Close()
	if _, ev := events(t, d, "s"); len(ev) != 8*600 {
		t.Errorf("%d events", len(ev))
	}
}

func TestIDsAreNotPaths(t *testing.T) {
	d := &Dir{Path: t.TempDir()}
	for _, id := range []string{"", "../x", "a/b", ".", "a\x00b", strings.Repeat("a", 65)} {
		if _, err := d.Open(id); err == nil {
			t.Errorf("opened %q", id)
		}
		d.Start(id, 80, 24).Output([]byte("x"))
	}
	if l, _ := os.ReadDir(d.Path); len(l) != 0 {
		t.Errorf("%v", l)
	}
	if i, _ := (&Dir{Path: filepath.Join(d.Path, "missing")}).List(); i != nil {
		t.Error("a missing directory has no recordings")
	}
}

func TestReadRefusesRubbish(t *testing.T) {
	for _, s := range []string{"", "x", "{}", `{"version":3}`, `{"version":2}` + strings.Repeat(" ", 2<<20)} {
		if _, _, err := Read(strings.NewReader(s)); err == nil {
			t.Errorf("%.20q was taken", s)
		}
	}
	_, seq, err := Read(strings.NewReader("{\"version\":2}\n[1,\"o\",\"a\"]\n[1,2]\n[2,\"o\",\"b\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	n, bad := 0, 0
	for _, err := range seq {
		if n++; err != nil {
			bad++
		}
	}
	if n != 2 || bad != 1 {
		t.Errorf("%d events, %d errors", n, bad)
	}
}

func TestEventJSON(t *testing.T) {
	if b, _ := json.Marshal(Event{1.5, "o", "<b>"}); string(b) != `[1.5,"o","\u003cb\u003e"]` {
		t.Errorf("%s", b)
	}
}

func TestFilter(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[1;32mroot\x1b[0m# \x1b[K\r\n": "\x1b[1;32mroot\x1b[0m# \x1b[K\r\n",
		"\x1b[2J\x1b[10;5Hx\x1b[?25l":       "\x1b[2J\x1b[10;5Hx\x1b[?25l",
		"a\x1b]0;title\x07b":                "ab",
		"a\x1b]52;c;ZXZpbA==\x1b\\b":        "ab", // clipboard
		"a\x1bP$q\"p\x1b\\b":                "ab",
		"a\x1b[6nb\x1b[cb\x1b[>cb":          "abbb", // questions
		"a\x1b[21tb\x1b[?1003hb":            "abb",  // title report, mouse
		"a\u009b31mb\u009d0;x\u009cb":       "a31mb0;xb",
		"a\x07\x05\x0e\x7fb":                "ab",
		"\x1bcx\x1b#8y":                     "x8y",
		"\x1b[99999999bx\x1b[999999999Ax":   "xx",
		"\u202egpj.exe":                     `\u{202e}gpj.exe`,
		"\x1b(0lqk\x1b(B":                   "\x1b(0lqk\x1b(B",
		"\x1b[38;5;1\x1b[31mx":              "\x1b[31mx",
	} {
		var whole, split Filter
		if got := whole.Clean(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
		got := ""
		for _, r := range in {
			got += split.Clean(string(r))
		}
		if got != want {
			t.Errorf("%q one character at a time: %q, want %q", in, got, want)
		}
	}
	var f Filter
	f.Clean("\x1b]0;" + strings.Repeat("x", maxString))
	if got := f.Clean("back"); !strings.HasSuffix(got, "back") {
		t.Error("a string sequence with no end hides everything after it")
	}
}

func TestPlay(t *testing.T) {
	in := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hi\"]\n[0.2,\"i\",\"secret\"]\n[999,\"o\",\" there\\u001b[6n\"]\n"
	var b bytes.Buffer
	start := time.Now()
	if err := Play(context.Background(), &b, strings.NewReader(in), 4, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "hi there\x1b[0m") || time.Since(start) > raced.Limit(2*time.Second) {
		t.Errorf("%q after %v", b.String(), time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Play(ctx, io.Discard, strings.NewReader(in), 1, time.Hour); err == nil {
		t.Error("it cannot be stopped")
	}
}

func FuzzFilter(f *testing.F) {
	f.Add("\x1b[1;32mx\x1b]0;a\x07\u009b6n")
	f.Fuzz(func(t *testing.T, s string) {
		var fl Filter
		out := fl.Clean(s)
		if !utf8.ValidString(out) {
			t.Fatalf("%q gave invalid text %q", s, out)
		}
		// What is left must pass unchanged: nothing dangerous was put together from the pieces.
		var again Filter
		if twice := again.Clean(out); twice != out {
			t.Fatalf("%q became %q, then %q", s, out, twice)
		}
		for _, bad := range []string{"\x1b]", "\x1bP", "\x1b_", "\x1b^", "\x1bX", "\x1bc", "\x07"} {
			if strings.Contains(out, bad) {
				t.Fatalf("%q let %q through", s, bad)
			}
		}
	})
}

func FuzzRead(f *testing.F) {
	f.Add("{\"version\":2}\n[1,\"o\",\"a\"]\n")
	f.Fuzz(func(t *testing.T, s string) {
		_, seq, err := Read(strings.NewReader(s))
		if err != nil {
			return
		}
		for range seq {
		}
	})
}

// A disk that is nearly full costs old recordings, not new ones.
func TestRecordingsMakeRoomOnTheDisk(t *testing.T) {
	left := uint64(10 << 30)
	d := &Dir{Path: t.TempDir(), Quota: 80_000}
	d.free = func(string) (uint64, error) { return left, nil }
	tape := func(id string) {
		r := d.Start(id, 80, 24)
		r.Output([]byte(strings.Repeat("x", 10_000)))
		r.Close()
	}
	for i := range 6 {
		tape(fmt.Sprint("old", i))
		time.Sleep(2 * time.Millisecond)
	}
	left = quarantine.MinFree + quarantine.Spare - 20_000
	tape("new")
	l, _ := d.List()
	if len(l) == 0 || len(l) > 5 || l[0].ID != "new" || l[0].Size < 10_000 {
		t.Errorf("%+v", l)
	}
	left = quarantine.MinFree - 1
	tape("last")
	if l, _ := d.List(); l[0].ID == "last" && l[0].Size > 0 {
		t.Error("the log's own room was taken")
	}
}

func TestOldRecordingsGo(t *testing.T) {
	defer func(n int) { maxFiles = n }(maxFiles)
	maxFiles = 40
	d := &Dir{Path: t.TempDir()}
	for i := range 60 {
		r := d.Start(fmt.Sprint("s", i), 80, 24)
		r.Output([]byte("x"))
		r.Close()
		at := time.Now().Add(time.Duration(i-1000) * time.Hour)
		_ = os.Chtimes(filepath.Join(d.Path, fmt.Sprint("s", i, suffix)), at, at)
	}
	l, _ := d.List()
	if len(l) > maxFiles || l[0].ID != "s59" || len(d.Of("s0")) != 0 {
		t.Errorf("%d are left, the latest is %s", len(l), l[0].ID)
	}
	d.Forget(time.Now().Add(-951*time.Hour + time.Minute))
	if l, _ = d.List(); len(l) != 10 || d.files != 10 {
		t.Errorf("%d are left, %d counted", len(l), d.files)
	}
	for range 3 {
		d.Start("many", 80, 24).Close()
	}
	if got := fmt.Sprint(d.Of("many")); got != "[many many-2 many-3]" || d.Of("../x") != nil {
		t.Error(got)
	}
}

func TestARecordingKnowsItsMachine(t *testing.T) {
	d := &Dir{Path: t.TempDir()}
	d.Start("a", 80, 24).Close()
	d.StartOn("gpu-2", "b", 80, 24).Close()
	if a, b, c := d.Machine("a"), d.Machine("b"), d.Machine("../x"); a != "" || b != "gpu-2" || c != "" {
		t.Errorf("%q, %q, %q", a, b, c)
	}
}

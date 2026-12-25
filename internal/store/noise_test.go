package store

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// at is an event some seconds after the start of the hour before this one.
func at(sec int, kind event.Kind, with event.Event) event.Event {
	with.Kind, with.Time = kind, time.Now().UTC().Truncate(time.Hour).Add(time.Duration(sec-3600)*time.Second)
	with.SrcIP = netip.AddrFrom4([4]byte{192, 0, 2, byte(sec)})
	with.Normalize()
	return with
}

func TestWhatIsNoise(t *testing.T) {
	for _, x := range []struct {
		e    event.Event
		want bool
	}{
		{event.Event{Kind: event.DNSQuery, Host: "a.example.com"}, true},
		{event.Event{Kind: event.DNSQuery, Host: "a.example.com", Data: map[string]any{"tool": "curl"}}, false},
		{event.Event{Kind: event.ConnOpen}, true},
		{event.Event{Kind: event.ConnClose}, true},
		{event.Event{Kind: event.ConnClose, Tags: []string{"scanner"}}, true},
		{event.Event{Kind: event.ConnClose, Tags: []string{"miner", "scanner"}}, false},
		{event.Event{Kind: "tls.hello"}, true},
		{event.Event{Kind: event.HTTPRequest, Method: "GET", Path: "/", Tags: []string{"scanner"}}, true},
		{event.Event{Kind: event.HTTPRequest, Method: "GET", Path: "/" + strings.Repeat("a", 400)}, false},
		{event.Event{Kind: event.HTTPRequest, Method: "GET", Path: "/", User: "admin", Password: "admin"}, false},
		{event.Event{Kind: event.HTTPRequest, Method: "GET", Path: "/", Tags: []string{"exploit"}}, false},
		{event.Event{Kind: event.HTTPRequest, Method: "POST", Path: "/"}, false},
		{event.Event{Kind: event.HTTPRequest, Method: "GET", Path: "/", Data: map[string]any{"body": "x"}}, false},
		{event.Event{Kind: "http.attack", Method: "GET", Path: "/"}, false},
		{event.Event{Kind: event.Login}, false},
		{event.Event{Kind: "ssh.kex"}, false},
	} {
		if got := x.e.Noise(); got != x.want {
			t.Errorf("%s %s %q %v %v: %v", x.e.Kind, x.e.Method, x.e.Path, x.e.Tags, x.e.Data, got)
		}
	}
}

// The noise has files of its own, and whoever reads the log sees one row of events all the same.
func TestTheNoiseIsApart(t *testing.T) {
	dir := t.TempDir()
	for run := range 2 { // the second goes on with the files of the first
		l := openLog(t, Options{Dir: dir})
		for i := range 10 {
			kind := event.DNSQuery
			if i%3 == 0 {
				kind = event.Command
			}
			l.Write(at(run*10+i, kind, event.Event{Command: fmt.Sprint(run*10 + i), Session: "abc"}))
		}
		if n, _ := l.Counts(); n != 10 {
			t.Errorf("%d written", n)
		}
		_ = l.Close()
	}
	if files, _ := Files(dir); len(files) != 2 || files[0].Noise || !files[1].Noise {
		t.Fatalf("%+v", files)
	}
	got, bad := readAll(t, dir)
	want := []string{}
	for i := range 20 {
		want = append(want, fmt.Sprint(i))
	}
	if !slices.Equal(got, want) || bad != 0 {
		t.Errorf("%q, %d bad", got, bad)
	}
	var deeds []string
	if _, err := ScanDeeds(t.Context(), dir, time.Time{}, func(e event.Event) error { deeds = append(deeds, e.Command); return nil }); err != nil || !slices.Equal(deeds, []string{"0", "3", "6", "9", "10", "13", "16", "19"}) {
		t.Errorf("%q %v", deeds, err)
	}
	n := 0
	if err := ScanSession(t.Context(), dir, "abc", time.Time{}, time.Time{}, func(event.Event) error { n++; return nil }); err != nil || n != 20 {
		t.Errorf("%d events of the session, %v", n, err)
	}
	r := NewRecent()
	if err := r.Fill(t.Context(), dir, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for i, e := range r.Events(100) {
		if e.Command != fmt.Sprint(i) {
			t.Errorf("event %d is %s", i, e.Command)
		}
	}
	got = nil
	_ = Follow(t.Context(), dir, 5, nil, func(e event.Event) error {
		if got = append(got, e.Command); len(got) == 5 {
			return errors.New("enough")
		}
		return nil
	})
	if !slices.Equal(got, []string{"15", "16", "17", "18", "19"}) {
		t.Errorf("the last five are %q", got)
	}
}

// An older version had everything in one file.
func TestALogOfAnOlderVersion(t *testing.T) {
	dir := t.TempDir()
	var b []byte
	for i, k := range []event.Kind{event.ConnOpen, event.DNSQuery, event.Login, event.ConnClose} {
		b = append(b, Encode(at(i, k, event.Event{Command: fmt.Sprint(i)}))...)
	}
	if err := os.WriteFile(filepath.Join(dir, File{Day: today(), N: 1}.Name()), b, 0o600); err != nil {
		t.Fatal(err)
	}
	l := openLog(t, Options{Dir: dir})
	l.Write(at(5, event.DNSQuery, event.Event{Command: "5"}))
	_ = l.Close()
	if got, _ := readAll(t, dir); !slices.Equal(got, []string{"0", "1", "2", "3", "5"}) {
		t.Errorf("%q", got)
	}
	var deeds []string
	_, _ = ScanDeeds(t.Context(), dir, time.Time{}, func(e event.Event) error { deeds = append(deeds, e.Command); return nil })
	if !slices.Equal(deeds, []string{"2"}) {
		t.Errorf("%q", deeds)
	}
}

// However much is asked of the name server, what somebody did stays whole.
func TestAFloodOfNoiseTakesNothingFromTheRest(t *testing.T) {
	dir := t.TempDir()
	const limit = 1 << 20
	l := openLog(t, Options{Dir: dir, MaxTotal: limit})
	for i := range 20_000 {
		if i%200 == 0 {
			l.Write(at(i/200, "http.attack", event.Event{Path: "/x"}))
		}
		e := at(i%250, event.DNSQuery, event.Event{Host: event.NewID() + event.NewID() + event.NewID() + ".example.com"})
		e.SrcIP = netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		l.Write(e)
	}
	_ = l.Close()
	attacks, asked := 0, 0
	_, _ = Scan(t.Context(), dir, time.Time{}, func(e event.Event) error {
		switch e.Kind {
		case "http.attack":
			attacks++
		case event.DNSQuery:
			asked++
		}
		return nil
	})
	if attacks != 100 || asked == 0 || asked == 20_000 {
		t.Errorf("%d of 100 attacks and %d of 20000 questions are left", attacks, asked)
	}
	var noise, all int64
	files, _ := Files(dir)
	for _, f := range files {
		if all += f.Size; f.Noise {
			noise += f.Size
		}
	}
	if noise > limit/4 || all > limit {
		t.Errorf("%d bytes of noise, %d in all", noise, all)
	}
}

// When the disk is short the noise stops first, and its past makes room.
func TestTheNoiseMakesRoomFirst(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir, MaxFile: 2000, MinFree: 1000})
	for i := range 60 {
		l.Write(at(i, event.DNSQuery, event.Event{Host: "a.example.com"}))
		l.Write(at(i, event.Command, event.Event{Command: "id"}))
	}
	before, _ := some(dir, false)
	for _, l := range []*Log{l, l.noise} {
		l.mu.Lock()
		l.free = func(string) (uint64, error) { return 1200, nil }
		l.check()
		l.mu.Unlock()
	}
	var files []File
	for range 300 {
		if files, _ = some(dir, true); len(files) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	l.Write(at(61, event.DNSQuery, event.Event{Host: "a.example.com"}))
	l.Write(at(61, event.Command, event.Event{Command: "last"}))
	if _, lost := l.Counts(); lost != 1 || l.Full() || len(files) != 1 {
		t.Errorf("%d lost, full %t, %d files of noise", lost, l.Full(), len(files))
	}
	_ = l.Close()
	if after, _ := some(dir, false); len(after) < len(before) {
		t.Errorf("%d files of the rest, of %d", len(after), len(before))
	}
	if got, _ := readAll(t, dir); !slices.Contains(got, "last") {
		t.Error("the last command is not there")
	}
}

// Whoever fetches a file with a password in it has only looked, as thousands do; who comes back with it has not.
func TestWhereBaitRanks(t *testing.T) {
	for k, want := range map[event.Kind]int{event.BaitTaken: Asked, event.BaitUsed: Settled, event.RansomNote: Settled, "http.attack": Asked} {
		if got := rank(&event.Event{Kind: k}); got != want {
			t.Errorf("%s: %d", k, got)
		}
	}
}

package quarantine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func TestPut(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "q"), MaxFile: 100, Quota: 150}
	sum, ok := s.Put([]byte("hello"))
	if !ok || sum != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatal(sum, ok)
	}
	if i, err := os.Stat(filepath.Join(s.Dir, sum)); err != nil || i.Mode().Perm() != 0o400 {
		t.Error(i, err)
	}
	for name, c := range map[string]struct {
		body string
		want bool
	}{"nothing": {"", false}, "too large": {strings.Repeat("a", 101), false}, "another": {strings.Repeat("b", 100), true}, "again": {strings.Repeat("b", 100), true}} {
		if _, ok := s.Put([]byte(c.body)); ok != c.want {
			t.Errorf("%s: %v", name, ok)
		}
	}
	if _, ok := s.Put([]byte(strings.Repeat("c", 90))); !ok || s.used > 150 {
		t.Errorf("the oldest did not make room: %d", s.used)
	}
	if sum, ok := (*Store)(nil).Put([]byte("hello")); ok || !strings.HasPrefix(sum, "2cf24d") {
		t.Error("no store: only a hash")
	}
}

// The disk is never filled, whatever the quota says.
func TestDiskIsNeverFilled(t *testing.T) {
	left := uint64(MinFree + Spare + 10)
	s := &Store{Dir: t.TempDir(), free: func(string) (uint64, error) { return left, nil }}
	if _, ok := s.Put([]byte("0123456789")); !ok {
		t.Error("there was room for 10")
	}
	if _, ok := s.Put([]byte("0123456789a")); ok || s.Refused() != 1 {
		t.Error("there was no room for 11")
	}
	left = 0
	if _, ok := s.Put([]byte("x")); ok {
		t.Error("the disk is full")
	}
	s.free = func(string) (uint64, error) { return 0, errors.New("no such call") }
	if _, ok := s.Put([]byte("y")); !ok {
		t.Error("a disk that cannot be asked")
	}
	if n, err := Free(s.Dir); err != nil || n == 0 {
		t.Error(n, err)
	}
}

// from tells of a sample, and returns whether the event still says that it was saved.
func from(s *Store, kind event.Kind, addr, body string) bool {
	sum, saved := s.Put([]byte(body))
	e := event.Event{Kind: kind, SrcIP: netip.MustParseAddr(addr), SHA256: sum, Data: map[string]any{"saved": saved}}
	s.Note(&e)
	return e.Data["saved"] == true
}

func has(s *Store, body string) bool {
	h := sha256.Sum256([]byte(body))
	_, err := os.Lstat(filepath.Join(s.Dir, hex.EncodeToString(h[:])))
	return err == nil
}

// Whoever fills the store with junk pushes out junk, and not much of it.
func TestOneSourceCannotFillTheStore(t *testing.T) {
	s := &Store{Dir: t.TempDir(), MaxFile: 1 << 10, Quota: 100 << 10}
	junk := func(i int) string { return fmt.Sprintf("%01000d", i) }
	kept := 0
	for i := range 100 {
		if from(s, event.FileUpload, "198.51.100.1", junk(i)) {
			kept++
		}
	}
	if kept != 12 || s.used != 12_000 || s.Refused() != 88 { // an eighth of the quota
		t.Errorf("%d kept, %d bytes, %d refused", kept, s.used, s.Refused())
	}
	if !from(s, event.FileUpload, "198.51.100.2", "a real one") {
		t.Error("another source has no share")
	}
	for i := range 2 * dayFiles {
		from(s, event.FileUpload, "198.51.100.3", fmt.Sprint(i))
	}
	if n := s.shares[netip.MustParsePrefix("198.51.100.3/32")].files; n != dayFiles {
		t.Errorf("%d files from one source", n)
	}
}

func TestWhatIsWorthLeastGoesFirst(t *testing.T) {
	big := func(c string) string { return strings.Repeat(c, large-1) + "." }
	s := &Store{Dir: t.TempDir(), Quota: 4*large + 100}
	from(s, event.FileUpload, "198.51.100.1", "small")
	from(s, shell, "198.51.100.1", big("a")) // it was run
	from(s, event.FileUpload, "198.51.100.1", big("b"))
	from(s, event.FileUpload, "198.51.100.2", big("b")) // two have it
	from(s, event.FileUpload, "198.51.100.3", big("c"))
	from(s, event.FileUpload, "198.51.100.4", big("d"))
	from(s, event.FileUpload, "198.51.100.5", big("e"))
	if has(s, big("c")) || !has(s, big("a")) || !has(s, big("b")) || !has(s, "small") || !has(s, big("e")) {
		t.Error("the wrong one went")
	}
	// The next start knows which are worth keeping.
	s = &Store{Dir: s.Dir, Quota: s.Quota}
	from(s, event.FileUpload, "198.51.100.6", big("f"))
	from(s, event.FileUpload, "198.51.100.7", big("g"))
	if !has(s, big("a")) || !has(s, big("b")) || !has(s, big("g")) {
		t.Error("what was worth keeping is gone")
	}
	// A disk that something else has filled costs nothing, since that would not help.
	left := uint64(0)
	s.free = func(string) (uint64, error) { return left, nil }
	if from(s, event.FileUpload, "198.51.100.8", big("h")) || !has(s, big("g")) {
		t.Error("on a full disk")
	}
	left = MinFree + Spare + large/2
	s.free = func(string) (uint64, error) { left += large / 4; return left, nil }
	if from(s, event.FileUpload, "198.51.100.8", big("h")); has(s, big("g")) || !has(s, big("a")) || !has(s, big("b")) {
		t.Error("on a disk that is nearly full")
	}
}

const shell event.Kind = "malware.run"

func TestForget(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	old, _ := s.Put([]byte("old"))
	back, _ := s.Put([]byte("came again"))
	for _, n := range []string{old, back} {
		at := time.Now().Add(-100 * 24 * time.Hour)
		if err := os.Chtimes(filepath.Join(s.Dir, n), at, at); err != nil {
			t.Fatal(err)
		}
	}
	s = &Store{Dir: s.Dir}
	s.Put([]byte("came again"))
	s.Forget(time.Now().Add(-90 * 24 * time.Hour))
	s = &Store{Dir: s.Dir}
	s.Forget(time.Now().Add(-90 * 24 * time.Hour))
	if l, _ := os.ReadDir(s.Dir); len(l) != 1 || l[0].Name() != back {
		t.Errorf("%v", l)
	}
}

func TestLargeSamplesAreHashedWhole(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	for _, n := range []int{0, 1, step, step + 1, 3*step + 7} {
		b := bytes.Repeat([]byte("xyz"), n)[:n]
		h := sha256.Sum256(b)
		if sum, saved := s.Put(b); sum != hex.EncodeToString(h[:]) || saved != (n > 0) {
			t.Errorf("%d bytes: %s %v", n, sum, saved)
		}
	}
	if sum, saved := s.Put(make([]byte, 2*step)); sum == "" || saved {
		t.Error("what fills a disk is kept")
	}
}

// A power cut leaves files that are empty or half there. The next one to bring the same puts that right.
func TestDamageIsRepaired(t *testing.T) {
	dir, body := t.TempDir(), []byte(strings.Repeat("malware ", 1000))
	s := &Store{Dir: dir}
	sum, _ := s.Put(body)
	p := filepath.Join(dir, sum)
	damage := func(b []byte) {
		t.Helper()
		if err := errors.Join(os.Remove(p), os.WriteFile(p, b, 0o400)); err != nil {
			t.Fatal(err)
		}
	}
	for name, put := range map[string]func(){
		"at once":        func() { s.Put(body) },
		"piece by piece": func() { w := s.Stream(); _, _ = w.Write(body); w.Close() },
	} {
		for _, b := range [][]byte{nil, body[:100]} {
			damage(b)
			if put(); s.used != int64(len(body)) {
				t.Errorf("%s: %d bytes are counted", name, s.used)
			}
			if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, body) {
				t.Errorf("%s: %d bytes, %v", name, len(got), err)
			}
		}
	}
	damage(nil)
	s = &Store{Dir: dir}
	s.Forget(time.Time{})
	if _, err := os.Lstat(p); err == nil {
		t.Error("an empty sample is still there after a start")
	}
	if l, _ := os.ReadDir(dir); len(l) != 0 {
		t.Errorf("left over: %v", l)
	}
}

func TestFilesLeft(t *testing.T) {
	for _, c := range []struct {
		all, free uint64
		want      bool
	}{{0, 0, true}, {524_288, 400_000, true}, {524_288, 999, false}, {524_288, 0, false}, {300, 7, true}, {300, 6, false}} {
		if filesLeft(c.all, c.free) != c.want {
			t.Errorf("%d of %d", c.free, c.all)
		}
	}
}

func TestWhoWaitsStandsAside(t *testing.T) {
	src, told := netip.MustParseAddr("198.51.100.1"), make(chan netip.Addr, 1)
	s := &Store{Dir: t.TempDir(), Aside: func(a netip.Addr) { told <- a }}
	b := bytes.Repeat([]byte("xyz"), step)
	s.PutFor(src, b)
	if len(told) > 0 {
		t.Error("told of nobody who waits")
	}
	s.big.Lock()
	done := make(chan struct{})
	go func() { s.PutFor(src, b); close(done) }()
	if got := <-told; got != src {
		t.Error(got)
	}
	s.beside.Add(maxBeside) // others wait with as much as may be held so
	late := make(chan struct{})
	go func() { s.PutFor(src, b); close(late) }()
	for s.beside.Load() < maxBeside+2*int64(len(b)) {
		time.Sleep(time.Millisecond)
	}
	s.big.Unlock()
	<-done
	<-late
	if len(told) > 0 {
		t.Error("nobody bounds what those hold who wait")
	}
}

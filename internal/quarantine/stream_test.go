package quarantine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStream(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "q"), MaxFile: 100, Quota: 150}
	send := func(pieces ...string) (string, int64, bool) {
		w := s.Stream()
		for _, p := range pieces {
			if n, err := w.Write([]byte(p)); n != len(p) || err != nil {
				t.Fatal(n, err)
			}
		}
		return w.Close()
	}
	sum, n, ok := send("he", "llo")
	if sum != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || n != 5 || !ok {
		t.Fatal(sum, n, ok)
	}
	if b, err := os.ReadFile(filepath.Join(s.Dir, sum)); err != nil || string(b) != "hello" {
		t.Errorf("%q %v", b, err)
	}
	if i, err := os.Stat(filepath.Join(s.Dir, sum)); err != nil || i.Mode().Perm() != 0o400 {
		t.Error(i, err)
	}
	if again, ok := s.Put([]byte("hello")); again != sum || !ok {
		t.Error("Put does not know what came as a stream")
	}
	if _, _, ok := send("hello"); !ok || s.used != 5 {
		t.Errorf("the same again: %t, %d bytes counted", ok, s.used)
	}
	// Too large: all of it is hashed, and nothing is left behind.
	if long, n, ok := send(strings.Repeat("a", 90), strings.Repeat("a", 90)); ok || n != 180 || long == "" || s.used != 5 {
		t.Errorf("%d %t, %d counted", n, ok, s.used)
	}
	send(strings.Repeat("b", 100))
	if _, _, ok := send(strings.Repeat("c", 90)); !ok || s.used != 90 {
		t.Errorf("the oldest did not make room: %t, %d counted", ok, s.used)
	}
	if l, _ := os.ReadDir(s.Dir); len(l) != 1 {
		t.Errorf("%d files", len(l))
	}
	if sum, n, ok := (*Store)(nil).Stream().Close(); ok || n != 0 || sum == "" {
		t.Error("no store")
	}
	// What was arriving when the process ended is not a sample.
	s.Stream()
	next := &Store{Dir: s.Dir}
	next.Put([]byte("x"))
	if l, _ := filepath.Glob(filepath.Join(s.Dir, partial+"*")); len(l) != 0 || next.used != 91 {
		t.Errorf("%v, %d counted", l, next.used)
	}
}

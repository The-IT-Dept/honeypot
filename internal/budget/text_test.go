package budget

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestTextIsChargedBeforeItGrows(t *testing.T) {
	a := New(Options{PerSource: 1 << 20, Total: 2 << 20})
	ctx, h := a.Open(t.Context(), one)
	defer h.Close()
	x := NewText(ctx, 10<<20, nil)
	for x.Err() == nil {
		_, _ = x.WriteString(strings.Repeat("a", 1000))
		if held, _ := a.Used(one); x.Len() > pocket && x.Err() == nil && held < int64(x.Len()) {
			t.Fatalf("%d bytes, %d charged", x.Len(), held)
		}
	}
	if !errors.Is(x.Err(), ErrSpent) || x.Len() < 200<<10 || x.Len() > 1<<20 {
		t.Errorf("%d bytes, %v", x.Len(), x.Err())
	}
	if held, _ := a.Used(one); held != 0 {
		t.Errorf("%d are charged after the end", held)
	}
	if _, err := x.WriteString("a"); err == nil || x.WriteByte('a') == nil {
		t.Error("it goes on after it stopped")
	}
	y := NewText(ctx, 100_000, nil)
	y.Repeat("ab", 40_000)
	if s := y.String(); len(s) != 80_000 || y.Err() != nil {
		t.Errorf("%d, %v", len(s), y.Err())
	}
	if held, _ := a.Used(one); held != 0 {
		t.Errorf("%d are charged after String", held)
	}
}

func TestTextStopsAtItsLimit(t *testing.T) {
	for name, f := range map[string]func(*Text){
		"string": func(x *Text) { _, _ = x.WriteString(strings.Repeat("a", 200)) },
		"bytes":  func(x *Text) { _, _ = x.Write(make([]byte, 200)) },
		"repeat": func(x *Text) { x.Repeat("ab", 1<<62) },
		"room":   func(x *Text) { x.Room(-1) },
	} {
		x := NewText(nil, 100, nil) //nolint:staticcheck // what a test of an interpreter has
		_, _ = x.WriteString("before")
		if f(x); !errors.Is(x.Err(), ErrLong) || x.String() != "before" {
			t.Errorf("%s: %v, %d bytes", name, x.Err(), x.Len())
		}
	}
	x := NewText(nil, 5, nil) //nolint:staticcheck // see above
	if _, err := strings.NewReplacer("a", "bbb").WriteString(x, strings.Repeat("a", 1<<20)); err == nil || x.Len() > 5 {
		t.Errorf("%v, %d bytes", err, x.Len())
	}
}

func TestTextStopsWithItsContext(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	died := error(nil)
	x := NewText(ctx, 1<<30, func(err error) { died = err })
	for i := 0; x.Err() == nil; i++ {
		if i == 100 {
			stop()
		}
		x.Repeat("a", 1000)
	}
	if !errors.Is(died, context.Canceled) || x.Len() > 100_000+breath {
		t.Errorf("%v after %d bytes", died, x.Len())
	}
}

func TestReplaced(t *testing.T) {
	for _, c := range []struct {
		s, old, new string
		n           int
	}{{"abcabc", "a", "xyz", -1}, {"abcabc", "a", "", -1}, {"abcabc", "", "-", -1}, {"aaaa", "aa", "b", 1}, {"é€", "", "zz", -1}, {"abc", "x", "yyyy", -1}} {
		if n, s := Replaced(c.s, c.old, c.new, c.n), strings.Replace(c.s, c.old, c.new, c.n); n != len(s) {
			t.Errorf("%+v: %d, want %d", c, n, len(s))
		}
	}
	if n := Replaced(strings.Repeat("a", 1<<20), "a", strings.Repeat("b", 1<<20), -1); n != 1<<40 {
		t.Error(n)
	}
}

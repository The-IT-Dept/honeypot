package jsonsize

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/budget"
)

func TestOf(t *testing.T) {
	for in, want := range map[string]Size{ // without Laid, which FuzzLaid checks
		`1`:                        {0, 1, 0},
		`[1, "a\"]", {"b": null}]`: {2, 6, 0},
		`{}`:                       {1, 1, 0},
		strings.Repeat("[", 1000):  {1000, 1000, 0},
	} {
		got := Of([]byte(in), 2)
		got.Laid = 0
		if got != want {
			t.Errorf("%.40s: %+v, want %+v", in, got, want)
		}
	}
}

// FuzzLaid compares it with what json.Indent really makes.
func FuzzLaid(f *testing.F) {
	for _, s := range []string{`{"a":[1,2,{"b":[]}],"c":"x\"y"}`, `[[[[[]]]]]`, `[true,-1.5e3 , "é\\"]`, `[[[[[[`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		b = bytes.TrimSpace(b)
		s := Of(b, 4)
		if !json.Valid(b) || s.Depth > 100 {
			return
		}
		var out bytes.Buffer
		if err := json.Indent(&out, b, "", "    "); err != nil {
			t.Fatal(err)
		}
		empty := int64(bytes.Count(out.Bytes(), []byte("{}"))+bytes.Count(out.Bytes(), []byte("[]"))) * int64(2+4*2*s.Depth+4)
		if n := int64(out.Len()); s.Laid < n || s.Laid > n+empty+int64(strings.Count(out.String(), " ")) {
			t.Fatalf("%q takes %d bytes, not %d", b, n, s.Laid)
		}
		n := 0
		d := json.NewDecoder(bytes.NewReader(b))
		for d.UseNumber(); ; n++ {
			tok, err := d.Token()
			if err != nil {
				break
			}
			if tok == json.Delim(']') || tok == json.Delim('}') {
				n--
			}
		}
		if s.Values != n {
			t.Fatalf("%q has %d values, not %d", b, n, s.Values)
		}
	})
}

func TestDecodeRefuses(t *testing.T) {
	for in, want := range map[string]error{
		`{"model":"x","n":1}`:                             nil,
		"[" + strings.Repeat("0,", MaxValues-2) + "0]":    nil,
		"[" + strings.Repeat(`{"":0},`, 600_000) + "0]":   ErrTooMuch,
		strings.Repeat("[", 65) + strings.Repeat("]", 65): ErrTooMuch,
		`["` + strings.Repeat("x", 11<<20) + `"]`:         ErrTooMuch, // than the source may have
	} {
		a := budget.New(budget.Options{PerSource: 10 << 20, Total: 100 << 20, Limit: 1 << 30})
		ctx, hold := a.Open(t.Context(), netip.MustParseAddr("192.0.2.1"))
		var v any
		if err := Decode(ctx, []byte(in), &v); !errors.Is(err, want) {
			t.Errorf("%.30s: %v, want %v", in, err, want)
		}
		hold.Close()
	}
}

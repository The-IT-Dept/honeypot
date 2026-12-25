package jq

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func FuzzJQ(f *testing.F) {
	b, err := os.ReadFile("../testdata/jq.txt")
	if err != nil {
		f.Fatal(err)
	}
	for _, c := range strings.Split(string(b), "\n--- ")[1:] {
		line, _, _ := strings.Cut(c, "\n")
		f.Add(line, `[1,{"a":"b","c":[null,true]},"x",1.5e3]`)
	}
	f.Fuzz(func(t *testing.T, src, in string) {
		if len(src) > 2000 || len(in) > 2000 {
			return
		}
		if v, ok := Parse(in); ok { // what is written can be read again
			s := string(Style{}.Append(nil, v))
			if w, ok := Parse(s); !ok || string(Style{}.Append(nil, w)) != s {
				t.Fatalf("%q was written as %q, which reads as something else", in, s)
			}
		}
		p, bad := Compile(src, nil)
		if bad != "" {
			return
		}
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		n := 0
		p.Run(ctx, &Env{Now: time.Now, Zone: time.UTC, Get: func() []string { return nil }, Debug: func(string) {}, Unsure: func(string) {},
			Input: func() (any, bool, string) { return nil, false, "" }, Place: func() (any, int) { return nil, 0 }}, nil, func(any) error {
			if n++; n > 1000 {
				return context.Canceled
			}
			return nil
		})
	})
}

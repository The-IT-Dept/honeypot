package pgdump

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

func small() *Archive {
	return &Archive{DB: "shop", At: time.Date(2026, 3, 2, 1, 0, 9, 0, time.UTC), Server: "16.4", By: "16.4", Entries: []Entry{
		{Section: Pre, Tag: "ENCODING", Desc: "ENCODING", Def: "SET client_encoding = 'UTF8';\n"},
		{Section: Pre, Table: 1259, OID: 16390, Tag: "t", Desc: "TABLE", Schema: "public", Owner: "me", Method: "heap", Def: "CREATE TABLE public.t (\n    a integer\n);\n"},
		{Section: Data, OID: 16390, Tag: "t", Desc: "TABLE DATA", Schema: "public", Owner: "me", Needs: []int{2}, Copy: "COPY public.t (a) FROM stdin;\n", Rows: []byte(strings.Repeat("7\n", 40_000) + "\\.\n\n\n")},
	}}
}

func TestReadsWhatItWrites(t *testing.T) {
	r := bytes.NewReader(small().Bytes())
	a, err := Read(r)
	if err != nil {
		t.Fatal(err)
	}
	if l := a.List(); !strings.Contains(l, "; Archive created at 2026-03-02 01:00:09 UTC\n;     dbname: shop\n;     TOC Entries: 3\n;     Compression: gzip\n") || !strings.HasSuffix(l, ";\n2; 1259 16390 TABLE public t me\n3; 0 16390 TABLE DATA public t me\n") {
		t.Error(l)
	}
	var b strings.Builder
	if err := a.Script(&b, r, true, true, 1<<20); err != nil || strings.Count(b.String(), "\n7") != 40_000 || !strings.Contains(b.String(), "ALTER TABLE public.t OWNER TO me;\n") {
		t.Errorf("%v: %.900s", err, b.String())
	}
}

// Whatever a visitor calls an archive is refused, or read in little memory.
func TestBrokenArchives(t *testing.T) {
	whole := small().Bytes()
	for n := range min(len(whole), 900) {
		r := bytes.NewReader(whole[:n])
		if a, err := Read(r); err == nil {
			if err = a.Script(&strings.Builder{}, r, true, true, 1<<20); err == nil {
				t.Errorf("the first %d bytes of %d are enough", n, len(whole))
			}
		} else if n > 10 && !errors.Is(err, ErrShort) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := range min(len(whole), 900) {
		b := bytes.Clone(whole)
		b[i] ^= 0xff
		r := bytes.NewReader(b)
		if a, err := Read(r); err == nil {
			_ = a.Script(&strings.Builder{}, r, true, true, 1<<20)
		}
	}
	runtime.ReadMemStats(&after)
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 900 { // a megabyte each
		t.Errorf("they took %d MB", mb)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(small().Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		if a, err := Read(r); err == nil {
			_ = a.List()
			_ = a.Script(&strings.Builder{}, r, true, true, 1<<20)
		}
	})
}

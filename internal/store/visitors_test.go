package store

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVisitors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "visitors")
	v := &Visitors{Dir: dir}
	v.OnSave(func() { v.Save("redis", "198.51.100.7", []byte("one")) })
	if b := v.Load("redis", "198.51.100.7"); b != nil {
		t.Errorf("%q before anything was kept", b)
	}
	v.Flush()
	v.Save("redis", "../../../etc/x", []byte("two"))
	v = &Visitors{Dir: dir}
	if b := v.Load("redis", "198.51.100.7"); string(b) != "one" {
		t.Errorf("%q", b)
	}
	if b := v.Load("redis", "../../../etc/x"); string(b) != "two" {
		t.Errorf("%q", b)
	}
	if b := v.Load("mysql", "198.51.100.7"); b != nil {
		t.Errorf("another service has %q", b)
	}
	l, err := os.ReadDir(dir)
	if err != nil || len(l) != 2 {
		t.Fatalf("%v %v", l, err)
	}
	for _, e := range l {
		if i, _ := e.Info(); i.Mode().Perm() != 0o600 || strings.Contains(e.Name(), "198") {
			t.Errorf("%s has mode %v", e.Name(), i.Mode())
		}
	}
}

// Damaged and old files are as if they were not there.
func TestVisitorsDamaged(t *testing.T) {
	v := &Visitors{Dir: t.TempDir()}
	v.Save("a", "x", bytes.Repeat([]byte("state"), 1000))
	p := v.path("a", "x")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, b[:len(b)/2], []byte("not gzip at all")} {
		if err := os.WriteFile(p, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := v.Load("a", "x"); got != nil {
			t.Errorf("%d bytes of a damaged file", len(got))
		}
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-90 * 24 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	if v.Load("a", "x") != nil {
		t.Error("it is three months old")
	}
	(&Visitors{Dir: v.Dir}).Save("a", "y", []byte("z"))
	if _, err := os.Stat(p); err == nil {
		t.Error("the old file is still there")
	}
}

// Small files fill the table of files long before they fill the disk.
func TestVisitorsNumber(t *testing.T) {
	v := &Visitors{Dir: t.TempDir(), Files: 50}
	for i := range 400 {
		v.Save("a", fmt.Sprint(i), []byte(fmt.Sprint(i)))
		v.Save("a", fmt.Sprint(i), []byte(fmt.Sprint(i, "again")))
	}
	l, _ := os.ReadDir(v.Dir)
	if n := len(l); n > 50 || n < 40 || n != v.files || v.used != int64(n)*block {
		t.Errorf("%d files, and it thinks %d of %d bytes", n, v.files, v.used)
	}
	if v.Load("a", "399") == nil {
		t.Error("the newest is gone")
	}
}

func TestVisitorsQuota(t *testing.T) {
	v := &Visitors{Dir: t.TempDir(), Quota: 1 << 20}
	b := make([]byte, 100<<10)
	for i := range 40 {
		_, _ = rand.Read(b)
		v.Save("a", fmt.Sprint(i), b)
	}
	var sum int64
	l, _ := os.ReadDir(v.Dir)
	for _, e := range l {
		i, _ := e.Info()
		sum += onDisk(i.Size())
	}
	if sum > 1<<20 || sum != v.used || len(l) < 5 {
		t.Errorf("%d bytes in %d files, and it thinks %d", sum, len(l), v.used)
	}
	if v.Load("a", "39") == nil {
		t.Error("the newest is gone")
	}
}

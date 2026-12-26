package vfs

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// The names that Moved has yet to tell count as memory of the source's, of files that are gone too, and are counted again
// when they come back from the disk.
func TestMovedIsCounted(t *testing.T) {
	b := NewTree(time.Now())
	b.Dir("/data", 0o755, time.Now())
	b.Freeze()
	o := NewOverlay(b, DefaultLimits)
	o.Watch("/data")
	f, before := o.As(0, 0), o.Bytes()
	for i := range 100 {
		p := "/data/" + strings.Repeat("x", 100+i)
		if err := errors.Join(f.WriteFile(p, nil, 0o644), f.Remove(p)); err != nil {
			t.Fatal(err)
		}
	}
	held := o.Bytes()
	if held < before+100*100 {
		t.Errorf("%d bytes for 100 names", held-before)
	}
	again := NewOverlay(b, DefaultLimits)
	var kept bytes.Buffer
	s, _ := o.snapshot()
	_ = s.write(&kept)
	again.fill(&kept)
	if n := again.Bytes(); n < held-before {
		t.Errorf("%d bytes after a restart, not %d", n, held-before)
	}
	if n := len(o.Moved()); n != 100 || o.Bytes() > before+1000 { // the directory has a new time
		t.Errorf("%d names, and %d bytes stay", n, o.Bytes()-before)
	}
}

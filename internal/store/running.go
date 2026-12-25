package store

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"

	"github.com/the-it-dept/honeypot/internal/event"
)

// running is a file of what has begun and is not over: when something a visitor typed is the end of the process, it is
// the last thing one wants to know. A record is written over when its turn is past, so that this costs one write each,
// and what has been written outlives the process.
type running struct {
	mu   sync.Mutex
	f    *os.File
	free []int64
}

const (
	runningFile = "running"
	slot        = 16 << 10
	slots       = 256 // at a time; what is begun beyond that is only in the log when it is over
)

// openRunning returns what was going on when the last process ended.
func openRunning(dir string) (r *running, left []event.Event) {
	r = &running{}
	f, err := os.OpenFile(filepath.Join(dir, runningFile), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // one of our own
	if err != nil {
		return r, nil
	}
	b := make([]byte, slots*slot)
	n, _ := f.ReadAt(b, 0)
	for at := 0; at < n; at += slot {
		line, _, ok := bytes.Cut(b[at:min(at+slot, n)], []byte("\n"))
		if !ok || line[0] == 0 {
			continue
		}
		if e, ok := decode(line); ok {
			if e.Data == nil {
				e.Data = map[string]any{}
			}
			e.Data["unfinished"] = true
			left = append(left, e)
		}
	}
	_ = f.Truncate(0)
	r.f = f
	for i := range int64(slots) {
		r.free = append(r.free, i*slot)
	}
	return r, left
}

// begin notes e until the function it returns is called.
func (r *running) begin(e event.Event) (end func()) {
	b := Encode(e)
	for most := slot / 2; len(b) > slot && most > 64; most /= 2 {
		b = Encode(e.Short(most))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.free) == 0 || len(b) > slot {
		return func() {}
	}
	at := r.free[len(r.free)-1]
	r.free = r.free[:len(r.free)-1]
	_, _ = r.f.WriteAt(b, at)
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		_, _ = r.f.WriteAt([]byte{0}, at)
		r.free = append(r.free, at)
	}
}

func (r *running) close() {
	if r.f != nil {
		_ = r.f.Close()
	}
}

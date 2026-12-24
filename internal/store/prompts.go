package store

import (
	"bytes"
	"maps"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Prompts is an event.Sink that keeps what people ask the pretend models in a log of its own, as the same lines the
// event log has: "prompts-000001.jsonl" and so on. They are few, long, worth reading in a row, and worth keeping for
// longer than the noise round them.
type Prompts struct {
	mu     sync.Mutex
	t      tape
	shares shares
	full   func() bool
}

// OpenPrompts opens the directory, making it if need be. Its files have max bytes in all; those older than age go, if
// that is not 0. Nothing is written while full reports true.
func OpenPrompts(dir string, max int64, age time.Duration, full func() bool) (*Prompts, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := &Prompts{full: full, t: tape{dir: dir, name: "prompts", max: max, age: age, when: func(line []byte) time.Time { e, _ := decode(line); return e.Time }}}
	return p, p.t.load()
}

// Write implements event.Sink.
func (p *Prompts) Write(e event.Event) {
	if e.Kind != event.Prompt || p.full != nil && p.full() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.shares.admit(&e, p.t.max/16) {
		return
	}
	if e.Whole != nil {
		if e.Data = maps.Clone(e.Data); e.Data == nil { // the other sinks have the same map
			e.Data = map[string]any{}
		}
		e.Data["request"] = e.Whole
		if e.Data["messages"] != nil {
			delete(e.Data, "conversation") // which is cut, and the request has it
		}
	}
	b := Encode(e)
	p.shares.charge(e.SrcIP, int64(len(b)))
	if p.t.write(b, e.Time) == nil {
		_ = p.t.flush() // they are rare enough, and the page shows them at once
	}
}

// Forget removes the files that are too old. Call it now and then: when nobody writes, nothing else does.
func (p *Prompts) Forget() { p.mu.Lock(); p.t.prune(); p.mu.Unlock() }

// Close ends it.
func (p *Prompts) Close() error { p.mu.Lock(); defer p.mu.Unlock(); return p.t.close() }

// maxLatest is how much of the log one call of Latest returns: a prompt with its request may be a megabyte.
const maxLatest = 8 << 20

// Latest returns the prompts from before a time that have a text anywhere in them, latest first, and whether there are
// more: at most n, and fewer when they are long. No time and no text match everything.
func (p *Prompts) Latest(text string, before time.Time, n int) (out []event.Event, more bool) {
	f := Filter{Text: strings.TrimSpace(text)}
	raw := inside(strings.ToLower(f.Text))
	p.mu.Lock()
	l := p.t.reels()
	p.mu.Unlock()
	var buf []byte
	size := 0
	for _, r := range l {
		if len(out) > n || size > maxLatest {
			break
		}
		if !before.IsZero() && r.first.After(before.Add(quiet)) {
			continue
		}
		buf = r.read(buf)
		upwards(buf, func(line []byte) bool {
			if len(raw) > 0 && !bytes.Contains(bytes.ToLower(line), raw) {
				return true
			}
			if e, ok := decode(line); ok && (before.IsZero() || e.Time.Before(before)) && f.Match(&e) {
				out = append(out, e)
				size += len(line)
			}
			return len(out) <= n && size <= maxLatest
		})
	}
	if len(out) > n {
		return out[:n], true
	}
	return out, size > maxLatest
}

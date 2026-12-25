package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// feed reads a row of files ahead of whoever wants their events. Parsing is nearly all of the work, so each processor
// does some of it: the lines go out in batches, and come back in the order in which they stood.
type feed struct {
	c   chan *batch
	cur *batch
	at  int // in cur
	bad int // lines that could not be read, so far
}

// batch is some lines, and what they say once done is closed.
type batch struct {
	raw  []byte
	ends []int // of the lines in raw
	out  []event.Event
	bad  int
	done chan struct{}
}

const (
	batchBytes = 128 << 10
	batchLines = 512
)

// newFeed begins to read. since is only a hint here: lines from long before it are passed over.
func newFeed(ctx context.Context, dir string, files []File, since time.Time, want func([]byte) bool) *feed {
	n := min(runtime.GOMAXPROCS(0), 8)
	f := &feed{c: make(chan *batch, n)}
	work := make(chan *batch, n)
	early := ""
	if !since.IsZero() {
		early = since.UTC().Format("2006-01-02T15:04:05")
	}
	for range n {
		go func() {
			for b := range work {
				b.parse()
			}
		}()
	}
	go func() {
		defer close(f.c)
		defer close(work)
		b := &batch{done: make(chan struct{})}
		send := func() bool {
			if len(b.ends) == 0 && b.bad == 0 {
				return true
			}
			x := b
			b = &batch{done: make(chan struct{})}
			select {
			case f.c <- x:
			case <-ctx.Done():
				return false
			}
			work <- x // never blocks for long: whoever parses waits for nobody
			return true
		}
		for _, x := range files {
			n, err := eachLine(ctx, filepath.Join(dir, x.Name()), x.Gz, func(line []byte) error {
				if early != "" && before(line, early) || want != nil && !want(line) {
					return nil
				}
				b.raw = append(b.raw, line...)
				b.ends = append(b.ends, len(b.raw))
				if len(b.raw) >= batchBytes || len(b.ends) >= batchLines {
					if !send() {
						return ctx.Err()
					}
				}
				return nil
			})
			b.bad += n
			if err != nil {
				return
			}
		}
		send()
	}()
	return f
}

// before reports whether an event is older than a time in the form of its first field. What has another form is not.
func before(line []byte, t string) bool {
	rest, _ := bytes.CutPrefix(line, []byte(`{"@timestamp":"`))
	at, _, ok := bytes.Cut(rest, []byte(`"`))
	return ok && len(at) > len(t) && at[len(at)-1] == 'Z' && string(at[:len(t)]) < t
}

func (b *batch) parse() {
	defer close(b.done)
	b.out = make([]event.Event, 0, len(b.ends))
	at := 0
	for _, end := range b.ends {
		if e, ok := decode(b.raw[at:end]); ok {
			b.out = append(b.out, e)
		} else {
			b.bad++
		}
		at = end
	}
	b.raw, b.ends = nil, nil
}

// next is the next event, or nil after the last. It stays the next one until it is taken.
func (f *feed) next() *event.Event {
	for f.cur == nil || f.at >= len(f.cur.out) {
		b, ok := <-f.c
		if !ok {
			f.cur = nil
			return nil
		}
		<-b.done
		f.cur, f.at = b, 0
		f.bad += b.bad
	}
	return &f.cur.out[f.at]
}

// close ends the reading, whether or not everything was read.
func (f *feed) close(stop func()) {
	stop()
	for range f.c { //nolint:revive // so that nobody is left waiting to send
	}
}

// eachLine calls f with each line of a file. bad is 1 if the rest of it could not be read, and more for lines that were too
// long. Half a line at the end is one still being written, and is passed on only if it is whole after all.
func eachLine(ctx context.Context, path string, gz bool, f func([]byte) error) (bad int, err error) {
	h, r, ok := openFile(path, gz)
	if !ok {
		return 1, nil
	}
	defer func() { _ = h.Close() }()
	var stop error
	each := func(b []byte) error {
		if stop = ctx.Err(); stop == nil {
			stop = f(b)
		}
		return stop
	}
	bad, rest, err := lines(bufio.NewReaderSize(r, 64<<10), each)
	if err == nil && len(rest) > 0 {
		if _, whole := decode(rest); whole {
			err = each(rest)
		}
	}
	if err != nil && stop == nil {
		bad++
	}
	return bad, stop
}

// openFile opens a file of the log, which may have been compressed since it was listed, or removed.
func openFile(path string, gz bool) (*os.File, io.Reader, bool) {
	h, err := os.Open(path)                                                               //nolint:gosec // the operator's own
	if base, ok := strings.CutSuffix(path, plain); ok && errors.Is(err, fs.ErrNotExist) { // compressed since it was listed
		gz = true
		h, err = os.Open(base + gzipped) //nolint:gosec // the operator's own
	}
	if err != nil {
		return nil, nil, false
	}
	if !gz {
		return h, h, true
	}
	z, err := gzip.NewReader(h)
	if err != nil {
		_ = h.Close()
		return nil, nil, false
	}
	return h, z, true
}

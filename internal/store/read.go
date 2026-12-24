package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

const maxLine = 1 << 20 // an event is far shorter

// lines calls f with each line of r, and counts the ones that were too long to hold. A last line without its end is
// returned instead: more of it may be on the way.
func lines(r *bufio.Reader, f func([]byte) error) (long int, rest []byte, err error) {
	var b []byte
	skip := false
	for {
		p, err := r.ReadSlice('\n')
		if !skip {
			b = append(b, p...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if len(b) > maxLine {
				skip, b = true, b[:0]
			}
			continue
		case errors.Is(err, io.EOF):
			return long, b, nil
		case err != nil:
			return long, nil, err
		case skip:
			long++
		default:
			if err := f(b); err != nil {
				return long, nil, err
			}
		}
		b, skip = b[:0], false
	}
}

func decode(line []byte) (e event.Event, ok bool) {
	err := json.Unmarshal(line, &e)
	return e, err == nil && e.Kind != ""
}

// Scan reads the events in dir since a time, oldest first, a line at a time. It returns how many lines it could not
// read; a damaged file costs only its own rest.
func Scan(ctx context.Context, dir string, since time.Time, f func(event.Event) error) (bad int, err error) {
	files, err := Files(dir)
	if err != nil {
		return 0, err
	}
	for _, x := range files {
		if x.Day < since.UTC().Format(day) {
			continue
		}
		n, err := scanFile(ctx, filepath.Join(dir, x.Name()), x.Gz, 0, func(e event.Event) error {
			if e.Time.Before(since) {
				return nil
			}
			return f(e)
		})
		bad += n
		if err != nil {
			return bad, err
		}
	}
	return bad, nil
}

// Stop ends a Scan early, without an error.
var Stop = errors.New("stop") //nolint:staticcheck // it is no failure, like fs.SkipAll

func scanFile(ctx context.Context, path string, gz bool, last int64, f func(event.Event) error) (bad int, err error) {
	h, err := os.Open(path) //nolint:gosec // the operator's own
	if err != nil {
		return 1, nil // compressed or removed since it was listed
	}
	defer func() { _ = h.Close() }()
	var r io.Reader = h
	if gz {
		z, err := gzip.NewReader(h)
		if err != nil {
			return 1, nil
		}
		r = z
	} else if i, err := h.Stat(); err == nil && last > 0 && i.Size() > last {
		if _, err := h.Seek(-last, io.SeekEnd); err != nil {
			return 1, nil
		}
	}
	var stop error
	each := func(b []byte) error {
		if stop = ctx.Err(); stop != nil {
			return stop
		}
		e, ok := decode(b)
		if !ok {
			bad++
			return nil
		}
		stop = f(e)
		return stop
	}
	long, rest, err := lines(bufio.NewReaderSize(r, 64<<10), each)
	bad += long
	if n := bad; err == nil && len(rest) > 0 {
		_ = each(rest)
		bad = n // half a line is one still being written
	}
	switch {
	case errors.Is(stop, Stop):
		return bad, nil
	case stop != nil:
		return bad, stop
	case err != nil:
		bad++
	}
	return bad, nil
}

// Follow calls f with the last n events and then with each new one, until ctx ends.
func Follow(ctx context.Context, dir string, n int, f func(event.Event) error) error {
	files, err := Files(dir)
	if err != nil {
		return err
	}
	const back = 32 << 20 // enough of the past for any screen
	var last []event.Event
	keep := func(e event.Event) error {
		if last = append(last, e); len(last) > 2*n {
			last = append(last[:0], last[len(last)-n:]...)
		}
		return nil
	}
	var cur File
	if k := len(files); k > 0 {
		cur = files[k-1]
		for _, x := range files[max(0, k-2):] {
			if n > 0 && (x != cur || cur.Gz) {
				if _, err := scanFile(ctx, filepath.Join(dir, x.Name()), x.Gz, back, keep); err != nil {
					return err
				}
			}
		}
	}
	h := &tail{}
	defer h.close()
	if cur.Day != "" && !cur.Gz {
		h.open(filepath.Join(dir, cur.Name()), back)
		if err := h.read(keep); err != nil {
			return err
		}
	}
	for _, e := range last[max(0, len(last)-n):] {
		if err := f(e); err != nil {
			return err
		}
	}
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		files, err := Files(dir) // before reading, so that a file is read to its end after its successor is there
		if err != nil {
			return err
		}
		if err := h.read(f); err != nil {
			return err
		}
		for _, x := range files {
			if !x.Gz && (cur.Day == "" || x.base() > cur.base()) {
				cur = x
				h.open(filepath.Join(dir, x.Name()), 0)
				if err := h.read(f); err != nil {
					return err
				}
			}
		}
	}
}

// tail reads a file that is still being written.
type tail struct {
	h    *os.File
	held []byte // the start of a line
}

func (t *tail) close() {
	if t.h != nil {
		_ = t.h.Close()
	}
}

// open begins at the start of a file, or back bytes before its end if that is given and it is longer.
func (t *tail) open(path string, back int64) {
	t.close()
	t.held = nil
	t.h, _ = os.Open(path) //nolint:gosec // the operator's own
	if t.h == nil || back == 0 {
		return
	}
	if i, err := t.h.Stat(); err == nil && i.Size() > back {
		_, _ = t.h.Seek(-back, io.SeekEnd)
	}
}

func (t *tail) read(f func(event.Event) error) error {
	if t.h == nil {
		return nil
	}
	_, rest, err := lines(bufio.NewReaderSize(io.MultiReader(bytes.NewReader(t.held), t.h), 64<<10), func(b []byte) error {
		if e, ok := decode(b); ok {
			return f(e)
		}
		return nil
	})
	t.held = append([]byte(nil), rest...)
	if len(t.held) > maxLine {
		t.held = nil
	}
	return err
}

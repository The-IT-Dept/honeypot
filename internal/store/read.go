package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		n, err := scanFile(ctx, filepath.Join(dir, x.Name()), x.Gz, 0, nil, func(e event.Event) error {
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

// ScanSession reads the events of one session as they were written. If it is known when that was, from and to save
// reading the files of other times.
func ScanSession(ctx context.Context, dir, id string, from, to time.Time, f func(event.Event) error) error {
	files, err := Files(dir)
	if err != nil {
		return err
	}
	var ahead []File // what a clock ahead of its time began goes on with what was written after it was put right
	now := today()
	files = slices.DeleteFunc(files, func(x File) bool {
		if x.Day > now {
			ahead = append(ahead, x)
		}
		return x.Day > now || x.Day < from.UTC().Format(day) || !to.IsZero() && x.Day > to.Add(time.Hour).UTC().Format(day)
	})
	if !from.IsZero() { // a file goes on until the next begins
		const about = time.Minute
		first, end := 0, len(files)
		for i, x := range files {
			early, late := begun(ctx, filepath.Join(dir, x.Name()), x.Gz)
			switch {
			case early.IsZero():
			case late.Before(from.Add(-about)):
				first = i
			case !to.IsZero() && early.After(to.Add(about)):
				end = min(end, i)
			}
		}
		files = files[first:end]
	}
	files = append(ahead, files...)
	want := []byte(`"session":"` + id + `"`)
	for _, x := range files {
		if _, err := scanFile(ctx, filepath.Join(dir, x.Name()), x.Gz, 0, want, func(e event.Event) error {
			if e.Session != id {
				return nil
			}
			return f(e)
		}); err != nil {
			return err
		}
	}
	return nil
}

// begun is when a file was begun, at the earliest and at the latest. An event may be written long after it happened, but
// there is always one among the first that was not.
func begun(ctx context.Context, path string, gz bool) (early, late time.Time) {
	n := 0
	_, _ = scanFile(ctx, path, gz, 0, nil, func(e event.Event) error {
		if n++; n == 1 {
			early = e.Time
		}
		if e.Time.After(late) {
			late = e.Time
		}
		if n == 30 {
			return Stop
		}
		return nil
	})
	return early, late
}

// scanFile reads the lines of a file, or of its last bytes if last is not 0, that hold want, which is a glance at each
// where parsing all would take long.
func scanFile(ctx context.Context, path string, gz bool, last int64, want []byte, f func(event.Event) error) (bad int, err error) {
	h, err := os.Open(path)                                                               //nolint:gosec // the operator's own
	if base, ok := strings.CutSuffix(path, plain); ok && errors.Is(err, fs.ErrNotExist) { // compressed since it was listed
		gz = true
		h, err = os.Open(base + gzipped) //nolint:gosec // the operator's own
	}
	if err != nil {
		return 1, nil // removed since it was listed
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
		if !bytes.Contains(b, want) {
			return nil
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

// Follow calls f with the last n events that match and then with each new one that does, until ctx ends.
func Follow(ctx context.Context, dir string, n int, match func(*event.Event) bool, each func(event.Event) error) error {
	f := func(e event.Event) error {
		if match != nil && !match(&e) {
			return nil
		}
		return each(e)
	}
	files, err := Files(dir)
	if err != nil {
		return err
	}
	const back = 32 << 20 // enough of the past for any screen
	var last []event.Event
	keep := func(e event.Event) error {
		if match != nil && !match(&e) {
			return nil
		}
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
				if _, err := scanFile(ctx, filepath.Join(dir, x.Name()), x.Gz, back, nil, keep); err != nil {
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
		at := slices.IndexFunc(files, func(x File) bool { return x.base() == cur.base() })
		for _, x := range files[at+1:] {
			if !x.Gz && (cur.Day == "" || at >= 0 || x.base() > cur.base()) {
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

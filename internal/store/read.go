package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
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

// Scan reads the events in dir since a time, oldest first. It returns how many lines it could not read; a damaged file
// costs only its own rest.
func Scan(ctx context.Context, dir string, since time.Time, f func(event.Event) error) (bad int, err error) {
	files, err := Files(dir)
	if err != nil {
		return 0, err
	}
	return scan(ctx, dir, files, since, nil, f)
}

// ScanDeeds is Scan without what event.Noise names. Of a log that older versions wrote it leaves out most of that.
func ScanDeeds(ctx context.Context, dir string, since time.Time, f func(event.Event) error) (bad int, err error) {
	files, err := some(dir, false)
	if err != nil {
		return 0, err
	}
	return scan(ctx, dir, files, since, func(line []byte) bool {
		switch kindOf(line) {
		case event.DNSQuery:
			return bytes.Contains(line, []byte(`"tool":"`))
		case event.ConnOpen:
			return bytes.Contains(line, []byte(`"from_session":"`))
		case event.ConnRefused, "tls.hello", "tls.failed":
			return false
		}
		return true
	}, func(e event.Event) error {
		if e.Noise() {
			return nil
		}
		return f(e)
	})
}

// scan reads files side by side, those of the noise and the rest, and calls f with their events by time. want, if there is
// one, is a glance at a line that saves parsing it.
func scan(ctx context.Context, dir string, files []File, since time.Time, want func([]byte) bool, f func(event.Event) error) (bad int, err error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	files = slices.DeleteFunc(files, func(x File) bool { return x.Day < since.UTC().Format(day) })
	var rows [2]*feed
	for i := range rows {
		row := slices.DeleteFunc(slices.Clone(files), func(x File) bool { return x.Noise != (i == 1) })
		if !since.IsZero() {
			row = within(ctx, dir, row, since, time.Time{})
		}
		rows[i] = newFeed(ctx, dir, row, since, want)
		defer rows[i].close(stop)
	}
	for {
		first, e := rows[0], rows[0].next()
		if n := rows[1].next(); e == nil || n != nil && n.Time.Before(e.Time) {
			first, e = rows[1], n
		}
		if e == nil {
			break
		}
		first.at++
		if err := ctx.Err(); err != nil {
			return rows[0].bad + rows[1].bad, err
		}
		if e.Time.Before(since) {
			continue
		}
		if err := f(*e); err != nil {
			if errors.Is(err, Stop) {
				err = nil
			}
			return rows[0].bad + rows[1].bad, err
		}
	}
	return rows[0].bad + rows[1].bad, ctx.Err()
}

// Stop ends a Scan early, without an error.
var Stop = errors.New("stop") //nolint:staticcheck // it is no failure, like fs.SkipAll

// ScanSession reads the events of one session: what it did as that was written, and then its connections and other
// noise. If it is known when that was, from and to save reading the files of other times.
func ScanSession(ctx context.Context, dir, id string, from, to time.Time, f func(event.Event) error) error {
	files, err := Files(dir)
	if err != nil {
		return err
	}
	for _, noise := range []bool{false, true} {
		of := slices.DeleteFunc(slices.Clone(files), func(x File) bool { return x.Noise != noise })
		if err := scanFor(ctx, dir, of, []byte(`"session":"`+id+`"`), from, to, func(e event.Event) error {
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

// within leaves out of a row of files those of before a time and, unless to is zero, of after one. A file goes on until the
// next begins.
func within(ctx context.Context, dir string, files []File, from, to time.Time) []File {
	const about = time.Minute
	first, end, past := 0, len(files), true
	for i, x := range files {
		early, late := begun(ctx, filepath.Join(dir, x.Name()), x.Gz)
		if early.IsZero() {
			continue
		}
		if past = past && late.Before(from.Add(-about)); past { // not after one of a clock that was put back
			first = i
		} else if !to.IsZero() && early.After(to.Add(about)) {
			end = min(end, i)
		} else if to.IsZero() {
			break
		}
	}
	return files[first:end]
}

// scanFor reads the lines that hold want, in the files of a time.
func scanFor(ctx context.Context, dir string, files []File, want []byte, from, to time.Time, f func(event.Event) error) error {
	var ahead []File // what a clock ahead of its time began goes on with what was written after it was put right
	now := today()
	files = slices.DeleteFunc(files, func(x File) bool {
		if x.Day > now {
			ahead = append(ahead, x)
		}
		return x.Day > now || x.Day < from.UTC().Format(day) || !to.IsZero() && x.Day > to.Add(time.Hour).UTC().Format(day)
	})
	if !from.IsZero() {
		files = within(ctx, dir, files, from, to)
	}
	files = append(ahead, files...)
	for _, x := range files {
		if _, err := scanFile(ctx, filepath.Join(dir, x.Name()), x.Gz, 0, want, f); err != nil {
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
	h, r, ok := openFile(path, gz)
	if !ok {
		return 1, nil
	}
	defer func() { _ = h.Close() }()
	if i, err := h.Stat(); err == nil && r == io.Reader(h) && last > 0 && i.Size() > last {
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
	var got []event.Event // of both rows of files, to be put in order
	keep := func(e event.Event) error {
		if match == nil || match(&e) {
			got = append(got, e)
		}
		return nil
	}
	out := func(most int) error {
		InOrder(got)
		for _, e := range got[max(0, len(got)-most):] {
			if err := each(e); err != nil {
				return err
			}
		}
		clear(got)
		got = got[:0]
		return nil
	}
	rows := [2]*row{{}, {noise: true}}
	for _, x := range rows {
		had := len(got)
		if err := x.begin(ctx, dir, n, func(e event.Event) error {
			_ = keep(e)
			if len(got)-had > 2*n {
				got = append(got[:had], got[len(got)-n:]...)
			}
			return nil
		}); err != nil {
			return err
		}
		defer x.h.close()
	}
	if err := out(n); err != nil {
		return err
	}
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		for _, x := range rows {
			if err := x.more(dir, func(e event.Event) error {
				if len(got) >= 10_000 { // more than anybody will wait for to see in order
					if err := out(len(got)); err != nil {
						return err
					}
				}
				return keep(e)
			}); err != nil {
				return err
			}
		}
		if err := out(len(got)); err != nil {
			return err
		}
	}
}

// row is a row of files that is followed: the noise, or the rest.
type row struct {
	noise bool
	cur   File
	h     tail
}

// begin reads the end of what there is.
func (r *row) begin(ctx context.Context, dir string, n int, f func(event.Event) error) error {
	const back = 32 << 20 // enough of the past for any screen
	files, err := some(dir, r.noise)
	if err != nil {
		return err
	}
	if k := len(files); k > 0 {
		r.cur = files[k-1]
		for _, x := range files[max(0, k-2):] {
			if n > 0 && (x != r.cur || r.cur.Gz) {
				if _, err := scanFile(ctx, filepath.Join(dir, x.Name()), x.Gz, back, nil, f); err != nil {
					return err
				}
			}
		}
	}
	if r.cur.Day != "" && !r.cur.Gz {
		r.h.open(filepath.Join(dir, r.cur.Name()), back)
		return r.h.read(f)
	}
	return nil
}

// more reads what is new.
func (r *row) more(dir string, f func(event.Event) error) error {
	files, err := some(dir, r.noise) // before reading, so that a file is read to its end after its successor is there
	if err != nil {
		return err
	}
	if err := r.h.read(f); err != nil {
		return err
	}
	at := slices.IndexFunc(files, func(x File) bool { return x.base() == r.cur.base() })
	for _, x := range files[at+1:] {
		if !x.Gz && (r.cur.Day == "" || at >= 0 || x.base() > r.cur.base()) {
			r.cur = x
			r.h.open(filepath.Join(dir, x.Name()), 0)
			if err := r.h.read(f); err != nil {
				return err
			}
		}
	}
	return nil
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

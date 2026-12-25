package store

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// tape is a row of files of lines, written at one end and read from it: "sessions-000001.jsonl" and so on. The oldest
// files go when there is too much, or when all in them is too old. Whoever has one guards it with a lock.
type tape struct {
	dir, name string
	max       int64         // bytes in all; no file is more than a sixteenth of it
	age       time.Duration // 0 means for ever
	when      func(line []byte) time.Time

	f    *os.File // nil after a failure, until the next write
	w    *bufio.Writer
	segs []segment // oldest first; the last is the one being written
	size int64     // of all
}

type segment struct {
	n           int
	size        int64
	first, last time.Time // of the lines in it
}

const (
	segmentSize = 8 << 20
	tapeSuffix  = ".jsonl"
)

func (t *tape) path(n int) string {
	return filepath.Join(t.dir, fmt.Sprintf("%s-%06d%s", t.name, n, tapeSuffix))
}

// load finds the files there are. The directory is there.
func (t *tape) load() error {
	l, err := os.ReadDir(t.dir)
	if err != nil {
		return err
	}
	for _, e := range l {
		var n int
		info, err := e.Info()
		if _, e2 := fmt.Sscanf(e.Name(), t.name+"-%d"+tapeSuffix, &n); e2 != nil || err != nil || e.Name() != filepath.Base(t.path(n)) || !info.Mode().IsRegular() {
			continue
		}
		s := segment{n: n, size: info.Size()}
		s.first, s.last = t.span(s, info.ModTime())
		t.segs, t.size = append(t.segs, s), t.size+s.size
	}
	slices.SortFunc(t.segs, func(a, b segment) int { return a.n - b.n })
	if len(t.segs) == 0 {
		t.segs = []segment{{n: 1}}
	}
	t.prune()
	if err := t.open(); err != nil && !errors.Is(err, syscall.ENOSPC) { // on a full disk each write tries again
		return err
	}
	return nil
}

// span finds the times of a file in its first and last line.
func (t *tape) span(s segment, or time.Time) (first, last time.Time) {
	f, err := os.Open(t.path(s.n))
	if err != nil {
		return or, or
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, 256<<10) // longer than any line
	n, _ := io.ReadFull(f, b)
	head, _, _ := bytes.Cut(b[:n], []byte("\n"))
	first = t.when(head)
	n, _ = f.ReadAt(b, max(0, s.size-int64(len(b))))
	tail := bytes.TrimRight(b[:n], "\n")
	if last = t.when(tail[bytes.LastIndexByte(tail, '\n')+1:]); last.IsZero() {
		last = or
	}
	return first, last
}

// open goes on with the last file.
func (t *tape) open() error {
	s := &t.segs[len(t.segs)-1]
	f, err := os.OpenFile(t.path(s.n), os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	t.f, t.w = f, bufio.NewWriterSize(f, 64<<10)
	var last [1]byte
	if s.size > 0 {
		if _, err := f.ReadAt(last[:], s.size-1); err == nil && last[0] != '\n' { // half a line, from a crash
			_, _ = t.w.WriteString("\n")
			s.size, t.size = s.size+1, t.size+1
		}
	}
	return nil
}

// write adds a line, which ends in a newline. There is a new file each day, so that whole ones can go by their age.
func (t *tape) write(line []byte, at time.Time) error {
	s := &t.segs[len(t.segs)-1]
	if s.size > 0 && (s.size+int64(len(line)) > min(segmentSize, max(t.max/16, 1)) || !s.first.IsZero() && s.first.UTC().Format(day) != at.UTC().Format(day)) {
		if err := t.close(); err != nil {
			return err
		}
		t.segs = append(t.segs, segment{n: s.n + 1})
		t.prune()
	}
	if t.f == nil {
		if err := t.open(); err != nil {
			return err
		}
	}
	if _, err := t.w.Write(line); err != nil {
		_ = t.f.Close()
		t.f = nil
		return err
	}
	s = &t.segs[len(t.segs)-1]
	if s.first.IsZero() {
		s.first = at
	}
	s.last = at
	s.size, t.size = s.size+int64(len(line)), t.size+int64(len(line))
	return nil
}

// prune removes the oldest files while there is too much, and all that are too old. The one being written may be too
// old as well, when nobody comes.
func (t *tape) prune() {
	for {
		old := t.segs[0]
		if (t.size <= t.max || len(t.segs) == 1) && (t.age <= 0 || old.size == 0 || !Steady() || time.Since(old.last) <= t.age) {
			return
		}
		if len(t.segs) == 1 {
			_ = t.close()
		}
		if err := os.Remove(t.path(old.n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return
		}
		t.size -= old.size
		if t.segs = t.segs[1:]; len(t.segs) == 0 {
			t.segs = []segment{{n: old.n + 1}}
		}
	}
}

func (t *tape) flush() error {
	if t.f == nil {
		return nil
	}
	err := t.w.Flush()
	if err != nil {
		_ = t.f.Close()
		t.f = nil
	}
	return err
}

func (t *tape) close() error {
	if t.f == nil {
		return nil
	}
	err := errors.Join(t.w.Flush(), t.f.Close())
	t.f = nil
	return err
}

// reel is a file of a tape as it was at one moment, to be read without the lock.
type reel struct {
	path string
	segment
}

// reels lists the files, latest first, with everything written in them.
func (t *tape) reels() (l []reel) {
	_ = t.flush()
	for _, s := range slices.Backward(t.segs) {
		l = append(l, reel{t.path(s.n), s})
	}
	return l
}

// read returns what a file holds, in buf if it is large enough. A file that has gone since is empty.
func (r reel) read(buf []byte) []byte {
	f, err := os.Open(r.path)
	if err != nil {
		return buf[:0]
	}
	defer func() { _ = f.Close() }()
	if int64(cap(buf)) < r.size {
		buf = make([]byte, r.size)
	}
	n, _ := io.ReadFull(f, buf[:r.size])
	return buf[:n]
}

// upwards calls f with the lines of b, last first, until it returns false.
func upwards(b []byte, f func(line []byte) bool) {
	for len(b) > 0 {
		b = bytes.TrimSuffix(b, []byte("\n"))
		i := bytes.LastIndexByte(b, '\n') + 1
		if !f(b[i:]) {
			return
		}
		b = b[:i]
	}
}

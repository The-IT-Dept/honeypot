// Package store keeps what the honeypot records: JSON Lines on disk under a size limit, counts for the dashboard and
// the reports, and the latest events and sessions in memory. All of it is bounded, however much arrives.
package store

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Options configure a Log.
type Options struct {
	Dir      string
	MaxTotal int64  // bytes of all files together; the oldest go first. 0 means 8 GiB
	MaxFile  int64  // bytes in one file before the next is begun. 0 means 64 MiB, or an eighth of MaxTotal if less
	MinFree  uint64 // nothing is written while the disk has less room than this. 0 means 1 GiB
	Log      *slog.Logger
}

// Log is an event.Sink that writes JSON Lines. There is a new file each day and whenever one is full, and those that
// are finished are compressed.
type Log struct {
	o    Options
	free func(dir string) (uint64, error)

	mu      sync.Mutex
	f       *os.File // nil after a failed write, until the next tick
	w       *bufio.Writer
	name    File
	size    int64
	full    bool // the disk is
	lost    uint64
	written uint64
	closed  bool
	stop    chan struct{}
	wg      sync.WaitGroup
	zip     sync.Mutex // one file is compressed at a time
}

const day = "2006-01-02"

// OpenLog opens the directory, making it if need be, and carries on with today's last file.
func OpenLog(o Options) (*Log, error) {
	if o.MaxTotal <= 0 {
		o.MaxTotal = 8 << 30
	}
	if o.MaxFile <= 0 {
		o.MaxFile = 64 << 20
	}
	o.MaxFile = min(o.MaxFile, max(o.MaxTotal/8, 1))
	if o.MinFree == 0 {
		o.MinFree = 1 << 30
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{o: o, free: freeSpace, stop: make(chan struct{})}
	files, err := Files(o.Dir)
	if err != nil {
		return nil, err
	}
	l.name = File{Day: time.Now().UTC().Format(day), N: 1}
	if n := len(files); n > 0 && files[n-1].Day >= l.name.Day {
		l.name = files[n-1]
		if l.name.Gz {
			l.name = l.name.next()
		}
	}
	l.check()
	if err := l.open(); err != nil {
		return nil, err
	}
	for _, f := range files {
		if !f.Gz && f.base() != l.name.base() { // left over from a crash
			l.wg.Go(func() { l.compress(f) })
		}
	}
	l.prune()
	l.wg.Go(l.tick)
	return l, nil
}

func freeSpace(dir string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return s.Bavail * uint64(s.Bsize), nil //nolint:unconvert // its type differs between systems
}

// open begins or continues the current file. The caller holds the lock, or nobody else has l yet.
func (l *Log) open() error {
	f, err := os.OpenFile(filepath.Join(l.o.Dir, l.name.base()+plain), os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	i, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	l.f, l.size, l.w = f, i.Size(), bufio.NewWriterSize(f, 64<<10)
	var last [1]byte
	if l.size > 0 {
		if _, err := f.ReadAt(last[:], l.size-1); err == nil && last[0] != '\n' { // half a line, from a crash or a full disk
			_, _ = l.w.WriteString("\n")
			l.size++
		}
	}
	return nil
}

// shut finishes with the current file. The caller holds the lock.
func (l *Log) shut() error {
	if l.f == nil {
		return nil
	}
	err := errors.Join(l.w.Flush(), l.f.Sync(), l.f.Close())
	l.f = nil
	return err
}

// tick flushes each second and looks at the disk.
func (l *Log) tick() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
		}
		l.mu.Lock()
		l.check()
		var err error
		if l.f != nil {
			err = l.w.Flush()
		}
		if err != nil {
			l.failed(err)
		}
		if l.f == nil && !l.closed {
			if err := l.open(); err != nil {
				l.o.Log.Error("opening the event log", "error", err)
			}
		}
		l.mu.Unlock()
	}
}

// check stops writing on a nearly full disk, and starts again when there is a little more room than it takes to stop.
func (l *Log) check() {
	n, err := l.free(l.o.Dir)
	if err != nil {
		return
	}
	switch {
	case !l.full && n < l.o.MinFree:
		l.full = true
		l.o.Log.Error("the disk is nearly full: events are counted but not written", "free", n, "need", l.o.MinFree)
	case l.full && n > l.o.MinFree+l.o.MinFree/16:
		l.full = false
		l.o.Log.Info("the disk has room again: events are written", "free", n, "lost", l.lost)
	}
}

func (l *Log) failed(err error) {
	l.o.Log.Error("writing the event log", "error", err)
	_ = l.f.Close()
	l.f = nil
}

// Write implements event.Sink.
func (l *Log) Write(e event.Event) {
	b := Encode(e)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if l.full {
		l.lost++
		return
	}
	if d := e.Time.UTC().Format(day); d > l.name.Day && d <= time.Now().UTC().Format(day) {
		l.rotate(File{Day: d, N: 1})
	} else if l.size > 0 && l.size+int64(len(b)) > l.o.MaxFile {
		l.rotate(l.name.next())
	}
	if l.f == nil {
		l.lost++
		return
	}
	if _, err := l.w.Write(b); err != nil {
		l.failed(err)
		l.lost++
		return
	}
	l.size += int64(len(b))
	l.written++
}

func (l *Log) rotate(next File) {
	old := l.name
	if err := l.shut(); err != nil {
		l.o.Log.Error("finishing an event log", "file", old.base(), "error", err)
	}
	l.name = next
	if err := l.open(); err != nil {
		l.o.Log.Error("opening the event log", "error", err)
	}
	l.wg.Go(func() {
		l.compress(old)
		l.mu.Lock()
		defer l.mu.Unlock()
		l.prune()
	})
}

// prune removes the oldest files until there is room for the current one to fill up. The caller holds the lock.
func (l *Log) prune() {
	files, err := Files(l.o.Dir)
	if err != nil {
		return
	}
	var total int64
	for _, f := range files {
		if f.base() != l.name.base() {
			total += f.Size
		}
	}
	for _, f := range files {
		if total <= l.o.MaxTotal-2*l.o.MaxFile { // the current file, and one being compressed
			return
		}
		if f.base() != l.name.base() && os.Remove(filepath.Join(l.o.Dir, f.Name())) == nil {
			total -= f.Size
		}
	}
}

// compress replaces a finished file with a gzip of it. A half-made one is thrown away and made again at the next start.
func (l *Log) compress(f File) {
	l.zip.Lock()
	defer l.zip.Unlock()
	from := filepath.Join(l.o.Dir, f.base()+plain)
	to := filepath.Join(l.o.Dir, f.base()+zipped)
	err := func() error {
		in, err := os.Open(from) //nolint:gosec // one of our own
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.OpenFile(to+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // the same
		if err != nil {
			return err
		}
		z := gzip.NewWriter(out)
		_, err = io.Copy(z, &stoppable{in, l.stop})
		return errors.Join(err, z.Close(), out.Sync(), out.Close())
	}()
	if err == nil {
		err = os.Rename(to+".tmp", to)
	}
	if err != nil {
		_ = os.Remove(to + ".tmp")
		if !errors.Is(err, errStopped) && !errors.Is(err, fs.ErrNotExist) {
			l.o.Log.Warn("compressing an event log", "file", from, "error", err)
		}
		return
	}
	_ = os.Remove(from)
}

var errStopped = errors.New("stopped")

type stoppable struct {
	r    io.Reader
	stop chan struct{}
}

func (s *stoppable) Read(p []byte) (int, error) {
	select {
	case <-s.stop:
		return 0, errStopped
	default:
		return s.r.Read(p)
	}
}

// Reopen closes the current file and opens it again by name, for use after something else has moved it away.
func (l *Log) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	return errors.Join(l.shut(), l.open())
}

// Full reports whether writing has stopped for want of disk space.
func (l *Log) Full() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.full }

// Counts returns how many events were written, and how many could not be.
func (l *Log) Counts() (written, lost uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.written, l.lost
}

// Close writes everything out and stops.
func (l *Log) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.stop)
	err := l.shut()
	l.mu.Unlock()
	l.wg.Wait()
	return err
}

// Encode returns an event as a line of JSON. Beyond what JSON asks for it escapes the control and formatting
// characters that a terminal would obey, so that a log is safe to page through.
func Encode(e event.Event) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	// The passwords attackers try are what the log is for.
	if err := enc.Encode(e); err != nil { //nolint:gosec // a service put something in Data that JSON has no form for
		b.Reset()
		e.Data = map[string]any{"error": "data not kept: " + err.Error()}
		if err := enc.Encode(e); err != nil { //nolint:gosec // see above
			return nil
		}
	}
	return EscapeJSON(b.Bytes())
}

// EscapeJSON writes those characters as \u escapes. In valid JSON they occur only inside strings.
func EscapeJSON(b []byte) []byte {
	if !bytes.ContainsFunc(b, hidden) {
		return b
	}
	out := make([]byte, 0, len(b)+64)
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		switch {
		case !hidden(r):
			out = append(out, b[:n]...)
		case r > 0xffff:
			r -= 0x10000
			out = fmt.Appendf(out, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		b = b[n:]
	}
	return out
}

func hidden(r rune) bool { return r >= 0x7f && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) }

// File is one of the log's files.
type File struct {
	Day  string // "2026-12-24", in UTC
	N    int    // 1 for the day's first
	Gz   bool
	Size int64
}

const (
	prefix = "events-"
	plain  = ".jsonl"
	zipped = ".jsonl.gz"
)

func (f File) base() string { return fmt.Sprintf("%s%s-%04d", prefix, f.Day, f.N) }
func (f File) next() File   { return File{Day: f.Day, N: f.N + 1} }

// Name is the file's name in its directory.
func (f File) Name() string {
	if f.Gz {
		return f.base() + zipped
	}
	return f.base() + plain
}

// Files lists the log files in dir, oldest first.
func Files(dir string) ([]File, error) {
	l, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []File
	for _, e := range l {
		var f File
		s, ok := strings.CutPrefix(e.Name(), prefix)
		if s, f.Gz = strings.CutSuffix(s, zipped); !f.Gz {
			s = strings.TrimSuffix(s, plain)
		}
		if !ok || len(s) < len(day)+2 {
			continue
		}
		f.Day = s[:len(day)]
		_, err := time.Parse(day, f.Day)
		if _, e := fmt.Sscanf(s[len(day):], "-%d", &f.N); err != nil || e != nil {
			continue
		}
		i, err := e.Info()
		if f.Name() != e.Name() || err != nil || !i.Mode().IsRegular() {
			continue
		}
		f.Size = i.Size()
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b File) int {
		p := 1
		if a.Gz {
			p = -1
		}
		return cmp.Or(cmp.Compare(a.Day, b.Day), cmp.Compare(a.N, b.N), p)
	})
	// A file and its gzip are both there for a moment. The gzip has its name only when it is whole.
	return slices.CompactFunc(out, func(a, b File) bool { return a.base() == b.base() }), nil
}

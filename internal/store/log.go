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
	"github.com/the-it-dept/honeypot/internal/quarantine"
)

// Options configure a Log.
type Options struct {
	Dir      string
	MaxTotal int64         // bytes of all files together; the oldest go first. 0 means 8 GiB
	MaxFile  int64         // bytes in one file before the next is begun. 0 means 64 MiB, or an eighth of MaxTotal if less
	Age      time.Duration // files go when all in them is older than this. 0 means never
	MinFree  uint64        // nothing is written while the disk has less room than this. 0 means 1 GiB
	Log      *slog.Logger
}

// Log is an event.Sink that writes JSON Lines. There is a new file each day and whenever one is full, and those that
// are finished are compressed. When there are too many, the oldest are cut down to what nobody would want to lose.
type Log struct {
	o    Options
	free func(dir string) (uint64, error)

	mu      sync.Mutex
	f       *os.File // nil after a failed write, until the next tick
	w       *bufio.Writer
	name    File
	size    int64
	full    bool // the disk is
	tight   bool // no more files fit on it, but the current one may still grow
	lost    uint64
	gap     gap
	synced  time.Time
	dirty   bool // something was written since then
	running *running
	left    []event.Event
	written uint64
	closed  bool
	shares  shares
	yielded time.Time // when finished files were last cut down for want of disk space
	stop    chan struct{}
	wg      sync.WaitGroup
	tidy    sync.Mutex // held from one file's end until it is packed and there is room again
	zip     sync.Mutex // guards the finished files: one is worked on at a time
}

// gap is a stretch of time whose events could not be written.
type gap struct {
	from   time.Time // zero if there is none
	lost   uint64    // in all, when it began
	sensor string
}

const (
	day      = "2006-01-02"
	syncEach = 5 * time.Second // the most of the log that a power cut may cost
)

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
		o.MinFree = quarantine.MinFree
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{o: o, free: quarantine.Free, stop: make(chan struct{})}
	files, err := Files(o.Dir)
	if err != nil {
		return nil, err
	}
	l.name = File{Day: today(), N: 1}
	if n := len(files); n > 0 && files[n-1].Day == l.name.Day {
		l.name = files[n-1]
		if l.name.Gz {
			l.name = l.name.next()
		}
	}
	l.running, l.left = openRunning(o.Dir)
	l.check()
	if err := l.open(); errors.Is(err, syscall.ENOSPC) { // it answers all the same, and tries again
		o.Log.Error("opening the event log", "error", err)
	} else if err != nil {
		return nil, err
	}
	for _, f := range files {
		if !f.Gz && f.base() != l.name.base() { // left over from a crash
			l.wg.Go(func() { l.compress(f) })
		}
	}
	l.wg.Go(l.Prune)
	l.wg.Go(l.tick)
	return l, nil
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
	l.f, l.size, l.w = f, whole(f, i.Size()), bufio.NewWriterSize(f, 64<<10)
	var last [1]byte
	if l.size > 0 {
		if _, err := f.ReadAt(last[:], l.size-1); err == nil && last[0] != '\n' { // half a line, from a crash or a full disk
			_, _ = l.w.WriteString("\n")
			l.size++
		}
	}
	return nil
}

// whole cuts off the zeros that a power cut leaves where the last lines were to be, and returns the length.
func whole(f *os.File, size int64) int64 {
	b, n := make([]byte, 64<<10), size
	for n > 0 {
		p := b[:min(n, int64(len(b)))]
		if _, err := f.ReadAt(p, n-int64(len(p))); err != nil {
			return size
		}
		kept := len(bytes.TrimRight(p, "\x00"))
		if n -= int64(len(p) - kept); kept > 0 {
			break
		}
	}
	if n < size && f.Truncate(n) != nil {
		return size
	}
	return n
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

// Flush implements event.Flusher: what is written is with the operating system, which outlives this process.
func (l *Log) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil && !l.closed {
		if err := l.w.Flush(); err != nil {
			l.failed(err)
		}
	}
}

// Begin implements event.Beginner.
func (l *Log) Begin(e event.Event) (end func()) { return l.running.begin(e) }

// Unfinished returns what was going on when the last process ended, if it was cut short.
func (l *Log) Unfinished() []event.Event { return l.left }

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
		if l.closed {
			l.mu.Unlock()
			return
		}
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
		l.explain()
		f := l.f
		if !l.dirty || time.Since(l.synced) < syncEach {
			f = nil
		} else {
			l.synced, l.dirty = time.Now(), false
		}
		l.mu.Unlock()
		if f != nil {
			_ = f.Sync() // without the lock, for it may take long; if the file is closed by now, that synced it
		}
	}
}

// explain writes an event about those that could not be written, once there is room again. The caller holds the lock.
func (l *Log) explain() {
	if l.gap.from.IsZero() || l.full || l.f == nil {
		return
	}
	now := time.Now().UTC()
	b := Encode(event.Event{Time: now, Kind: event.Internal, Sensor: l.gap.sensor, Tags: []string{"gap"},
		Data: map[string]any{"message": "events were not recorded: the disk was full, or could not be written", "from": l.gap.from, "to": now, "lost": l.lost - l.gap.lost}})
	if _, err := l.w.Write(b); err != nil {
		l.failed(err)
		return
	}
	l.size += int64(len(b))
	l.gap = gap{}
}

// lose counts an event that cannot be written. The caller holds the lock.
func (l *Log) lose(e *event.Event) {
	if l.gap.from.IsZero() {
		l.gap = gap{from: e.Time, lost: l.lost, sensor: e.Sensor}
	}
	l.lost++
}

// check stops writing on a nearly full disk, and starts again when there is a little more room than it takes to stop.
// Before that it makes room from the log's own past.
func (l *Log) check() {
	n, err := l.free(l.o.Dir)
	if err != nil {
		return
	}
	if n < l.o.MinFree+l.o.MinFree/16 && time.Since(l.yielded) > time.Minute {
		l.yielded = time.Now()
		l.wg.Go(l.yield)
	}
	l.tight = n == 0 && l.f != nil
	switch {
	case !l.full && n < l.o.MinFree && !l.tight:
		l.full = true
		l.o.Log.Error("the disk is nearly full: events are counted but not written", "free", n, "need", l.o.MinFree)
	case l.full && n > l.o.MinFree+l.o.MinFree/32:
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
	if !l.shares.admit(&e, min(share, l.o.MaxTotal/20)) {
		return
	}
	b := Encode(e)
	l.shares.charge(e.SrcIP, int64(len(b)))
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if l.full {
		l.lose(&e)
		return
	}
	next, full := l.next(e, len(b))
	for full && !l.tidy.TryLock() { // events come faster than old ones can be packed: they wait, rather than that any go
		l.mu.Unlock()
		l.tidy.Lock()
		l.tidy.Unlock() //nolint:staticcheck // only the wait matters
		l.mu.Lock()
		if l.closed {
			return
		}
		next, full = l.next(e, len(b))
	}
	if full {
		l.rotate(next)
	}
	if l.explain(); l.f == nil {
		l.lose(&e)
		return
	}
	if _, err := l.w.Write(b); err != nil {
		l.failed(err)
		l.lose(&e)
		return
	}
	l.dirty = true
	l.size += int64(len(b))
	l.written++
}

// next is the file that n bytes for e belong in, if it is another than the current one. The caller holds the lock.
func (l *Log) next(e event.Event, n int) (File, bool) {
	if l.tight {
		return l.name, false
	}
	now := today()
	if d := e.Time.UTC().Format(day); d > l.name.Day && d <= now {
		return l.fresh(d), true
	}
	if l.name.Day > now { // the clock was ahead when it was begun
		return l.fresh(now), true
	}
	return l.name.next(), l.size > 0 && l.size+int64(n) > l.o.MaxFile
}

// fresh is the first name of a day that is not taken, for a clock that was put right may come to one twice.
func (l *Log) fresh(d string) File {
	next := File{Day: d, N: 1}
	files, _ := Files(l.o.Dir)
	for _, f := range files {
		if f.Day == d {
			next.N = max(next.N, f.N+1)
		}
	}
	return next
}

// rotate begins the next file and packs the current one, after which it lets go of tidy. The caller holds both.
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
		defer l.tidy.Unlock()
		l.compress(old)
		l.Prune()
	})
}

// Prune removes the files of the oldest day, if that is too old. Then it cuts the oldest files down until there is room
// for the current one to fill up, and removes the oldest of what that leaves.
func (l *Log) Prune() {
	l.zip.Lock()
	defer l.zip.Unlock()
	files, whole, cut := l.finished()
	if l.o.Age > 0 && Steady() {
		limit := time.Now().Add(-l.o.Age).UTC().Format(day)
		for _, f := range files {
			if f.Day < limit && f.Day == files[0].Day { // one day at a time, should the clock be wrong after all
				_ = os.Remove(filepath.Join(l.o.Dir, f.Name()))
			}
		}
		files, whole, cut = l.finished()
	}
	most := l.o.MaxTotal / 16 // for what is cut down
	for _, f := range files {
		if whole <= l.o.MaxTotal-most-2*l.o.MaxFile { // the current file, and one being compressed
			break
		}
		if !f.Kept {
			whole -= f.Size
			cut += l.distil(f)
		}
	}
	files, _, cut = l.finished()
	for _, f := range files {
		if f.Kept && cut > most && os.Remove(filepath.Join(l.o.Dir, f.Name())) == nil {
			cut -= f.Size
		}
	}
}

// yield cuts files down for as long as the disk is nearly full. What nobody would want to lose stays, since it may be
// something else that fills the disk.
func (l *Log) yield() {
	l.zip.Lock()
	defer l.zip.Unlock()
	files, _, _ := l.finished()
	for _, f := range files {
		if n, err := l.free(l.o.Dir); err != nil || n > l.o.MinFree+l.o.MinFree/10 {
			return
		}
		if !f.Kept {
			l.distil(f)
		}
	}
}

// finished lists all but the current file, and adds up the whole ones and those cut down.
func (l *Log) finished() (files []File, whole, cut int64) {
	all, err := Files(l.o.Dir)
	if err != nil {
		return nil, 0, 0
	}
	l.mu.Lock()
	cur := l.name.base()
	l.mu.Unlock()
	for _, f := range all {
		switch {
		case f.base() == cur:
			continue
		case f.Kept:
			cut += f.Size
		default:
			whole += f.Size
		}
		files = append(files, f)
	}
	return files, whole, cut
}

// distil replaces a finished file with one of only the events worth keeping, and returns its size. If that cannot be
// written, for want of space, the file goes all the same. The caller holds zip.
func (l *Log) distil(f File) int64 {
	from := filepath.Join(l.o.Dir, f.Name())
	in, err := os.Open(from) //nolint:gosec // one of our own
	if err != nil {
		return 0
	}
	defer func() { _ = in.Close() }()
	var r io.Reader = &stoppable{in, l.stop}
	if f.Gz {
		if r, err = gzip.NewReader(r); errors.Is(err, errStopped) {
			return 0
		}
	}
	n := 0
	k := File{Day: f.Day, N: f.N, Gz: true, Kept: true}
	to := filepath.Join(l.o.Dir, k.Name())
	if err == nil {
		err = l.zipped(to, func(z io.Writer) error {
			_, _, err := lines(bufio.NewReaderSize(r, 64<<10), func(b []byte) error {
				if !lasting(b) {
					return nil
				}
				n++
				_, err := z.Write(b)
				return err
			})
			if errors.Is(err, gzip.ErrChecksum) || errors.Is(err, io.ErrUnexpectedEOF) { // damaged: the rest is lost
				err = nil
			}
			return err
		})
	}
	if errors.Is(err, errStopped) {
		return 0
	}
	if n == 0 || err != nil {
		_ = os.Remove(to)
	}
	_ = os.Remove(from)
	if i, err := os.Stat(to); err == nil {
		return i.Size()
	}
	return 0
}

// lasting reports whether a line is of an event that is kept when the rest goes: what somebody did, not that they were
// there. Its kind is one of the first fields, before anything that an attacker wrote.
func lasting(line []byte) bool {
	_, rest, _ := bytes.Cut(line[:min(len(line), 256)], []byte(`"event":"`))
	k, _, ok := bytes.Cut(rest, []byte(`"`))
	kind := event.Kind(k)
	return ok && (kind.Weighty() || kind == event.Command || kind == event.Prompt)
}

// zipped writes a gzip file, which has its name only once it is whole.
func (l *Log) zipped(to string, fill func(io.Writer) error) error {
	out, err := os.OpenFile(to+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // one of our own
	if err != nil {
		return err
	}
	z := gzip.NewWriter(out)
	err = errors.Join(fill(z), z.Close(), out.Sync(), out.Close())
	if err == nil {
		err = os.Rename(to+".tmp", to)
	}
	if err != nil {
		_ = os.Remove(to + ".tmp")
	}
	return err
}

// compress replaces a finished file with a gzip of it. A half-made one is thrown away and made again at the next start.
func (l *Log) compress(f File) {
	l.zip.Lock()
	defer l.zip.Unlock()
	from := filepath.Join(l.o.Dir, f.base()+plain)
	in, err := os.Open(from) //nolint:gosec // one of our own
	if err == nil {
		err = l.zipped(filepath.Join(l.o.Dir, f.base()+gzipped), func(z io.Writer) error {
			_, err := io.Copy(z, &stoppable{in, l.stop})
			return err
		})
		_ = in.Close()
	}
	if err != nil {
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

// Full reports whether writing has stopped for want of disk space, or will when the current file ends.
func (l *Log) Full() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.full || l.tight }

// Counts returns how many events were written, and how many could not be.
func (l *Log) Counts() (written, lost uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.written, l.lost
}

// Sampled returns how many events were left out because their source had had its share of the day.
func (l *Log) Sampled() uint64 { return l.shares.out() }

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
	l.running.close()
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
	Kept bool // cut down to what is worth keeping
	Size int64
}

const (
	prefix  = "events-"
	plain   = ".jsonl"
	gzipped = ".jsonl.gz"
	cutDown = ".kept"
)

func (f File) base() string { return fmt.Sprintf("%s%s-%04d", prefix, f.Day, f.N) }
func (f File) next() File   { return File{Day: f.Day, N: f.N + 1} }

// Name is the file's name in its directory.
func (f File) Name() string {
	s := f.base()
	if f.Kept {
		s += cutDown
	}
	if f.Gz {
		return s + gzipped
	}
	return s + plain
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
		if s, f.Gz = strings.CutSuffix(s, gzipped); !f.Gz {
			s = strings.TrimSuffix(s, plain)
		}
		s, f.Kept = strings.CutSuffix(s, cutDown)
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
	now := today()
	turn := func(f File) string { // one that a clock ahead of its time began was left when it was put right, for those of today
		if f.Day > now {
			return now
		}
		return f.Day + "-"
	}
	slices.SortFunc(out, func(a, b File) int {
		form := func(f File) int {
			switch {
			case f.Kept:
				return 2
			case f.Gz:
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(turn(a), turn(b)), cmp.Compare(a.Day, b.Day), cmp.Compare(a.N, b.N), form(a)-form(b))
	})
	// A file and what replaces it are both there for a moment. A gzip has its name only when it is whole.
	return slices.CompactFunc(out, func(a, b File) bool { return a.base() == b.base() }), nil
}

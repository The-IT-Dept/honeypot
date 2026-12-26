// Package record keeps terminal sessions as asciicast v2 files, which asciinema and most web players read, and plays
// them back without letting them drive the operator's terminal.
package record

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Dir is a directory of recordings under a quota. When it is full, or the disk nearly is, the oldest go.
type Dir struct {
	Path    string
	Quota   int64 // bytes in all; 0 means 1 GiB
	MaxFile int64 // bytes in one recording; 0 means 10 MiB

	Hide func(string) string // what a text looks like without other people's keys; nil keeps it

	mu    sync.Mutex
	used  int64
	files int
	init  bool
	live  map[string]bool              // file names being written
	free  func(string) (uint64, error) // quarantine.Free, except in tests

	spare   uint64 // what left found, less what was taken since
	noSpare error
	asked   time.Time
}

// askAgain is how long what is left of the disk is believed: every line of every recording wants to know, and all of
// them wait while a slow disk is asked.
const askAgain = time.Second / 4

const suffix = ".cast"

// maxFiles is how many recordings there may be: most are of one command, and a disk has only so many files.
var maxFiles = 50_000

func or(v, d int64) int64 {
	if v == 0 {
		return d
	}
	return v
}

// Info describes a recording.
type Info struct {
	ID   string // the session's, with "-2" and so on for further terminals of the same session
	Size int64
	Time time.Time // of the last write
}

// List returns the recordings, newest first.
func (d *Dir) List() ([]Info, error) {
	l, err := os.ReadDir(d.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, e := range l {
		id, ok := strings.CutSuffix(e.Name(), suffix)
		if i, err := e.Info(); ok && err == nil && i.Mode().IsRegular() {
			out = append(out, Info{ID: id, Size: i.Size(), Time: i.ModTime()})
		}
	}
	slices.SortFunc(out, func(a, b Info) int { return b.Time.Compare(a.Time) })
	return out, nil
}

// Of returns the recordings of one session, first to last.
func (d *Dir) Of(session string) []string {
	var out []string
	for n := 1; n <= perSession; n++ {
		id := name(session, n)
		if i, err := os.Lstat(filepath.Join(d.Path, id+suffix)); !validID(id) || err != nil || !i.Mode().IsRegular() {
			break
		}
		out = append(out, id)
	}
	return out
}

const perSession = 100

// Machine is the one on which a recording was made, or "" for the first.
func (d *Dir) Machine(id string) string {
	f, err := d.Open(id)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	h, _, err := Read(io.LimitReader(f, 4<<10)) // its first line has it
	if err != nil {
		return ""
	}
	return h.Machine
}

// name is the ID of a session's nth recording.
func name(session string, n int) string {
	if n > 1 {
		return fmt.Sprintf("%s-%d", session, n)
	}
	return session
}

// validID keeps an ID, which may come from a web request, from being a path.
func validID(id string) bool {
	return id != "" && len(id) <= 64 && !strings.ContainsFunc(id, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-' && r != '_'
	})
}

// Open returns a recording's file.
func (d *Dir) Open(id string) (*os.File, error) {
	if !validID(id) {
		return nil, fs.ErrNotExist
	}
	return os.Open(filepath.Join(d.Path, id+suffix)) //nolint:gosec // validID leaves nothing that could leave the directory
}

// take counts n more bytes, removing old recordings to make room. It reports false when there is none.
func (d *Dir) take(n int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	quota := or(d.Quota, 1<<30)
	if left, err := d.left(); err == nil {
		if left < quarantine.MinFree {
			return false
		}
		// Whatever fills the disk, an eighth of the quota stays.
		quota = min(quota, max(d.used+int64(min(left, 1<<62))-quarantine.MinFree-quarantine.Spare, quota/8)) //nolint:gosec // it fits now
	}
	if d.used+n > quota {
		l, _ := d.List()
		for i := len(l) - 1; i >= 0 && d.used+n > quota*9/10; i-- { // some to spare, so this is rare
			if !d.live[l[i].ID] {
				d.remove(l[i])
			}
		}
	}
	if d.used+n > quota {
		return false
	}
	d.used += n
	d.spare -= min(uint64(n), d.spare) //nolint:gosec // a length
	return true
}

// Forget removes recordings that were last written to before a time.
func (d *Dir) Forget(before time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l, _ := d.List()
	for _, i := range l {
		if i.Time.Before(before) && !d.live[i.ID] {
			d.remove(i)
		}
	}
}

// remove deletes a recording. The caller holds the lock.
func (d *Dir) remove(i Info) {
	if os.Remove(filepath.Join(d.Path, i.ID+suffix)) == nil && d.init {
		d.used -= i.Size
		d.files--
	}
}

func (d *Dir) left() (uint64, error) {
	if d.free != nil {
		return d.free(d.Path)
	}
	if now := time.Now(); now.Sub(d.asked) > askAgain {
		d.spare, d.noSpare = quarantine.Free(d.Path)
		d.asked = now
	}
	return d.spare, d.noSpare
}

// Start implements svc.Recorder. If the file cannot be made the session goes unrecorded.
func (d *Dir) Start(session string, cols, rows int) svc.Recording {
	return d.StartOn("", session, cols, rows)
}

// StartOn implements svc.PlacedRecorder. The machine is "" for the first.
func (d *Dir) StartOn(machine, session string, cols, rows int) svc.Recording {
	f, id, err := d.create(session)
	if err != nil {
		return nothing{}
	}
	r := &recording{d: d, id: id, f: f, w: bufio.NewWriterSize(f, 8<<10), start: time.Now(), left: or(d.MaxFile, 10<<20)}
	head := map[string]any{"version": 2, "width": clamp(cols, 80), "height": clamp(rows, 24), "timestamp": r.start.Unix(),
		"title": session, "env": map[string]string{"SHELL": "/bin/bash", "TERM": "xterm-256color"}}
	if machine != "" {
		head["machine"] = machine
	}
	r.write(head)
	return r
}

func clamp(n, d int) int {
	if n < 1 || n > 1000 {
		return d
	}
	return n
}

func (d *Dir) create(session string) (*os.File, string, error) {
	if !validID(session) {
		return nil, "", fs.ErrInvalid
	}
	if err := d.place(); err != nil {
		return nil, "", err
	}
	for n := 1; n <= perSession; n++ {
		id := name(session, n)
		f, err := os.OpenFile(filepath.Join(d.Path, id+suffix), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // see validID
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err == nil {
			d.mu.Lock()
			d.live[id] = true
			d.files++
			d.mu.Unlock()
		}
		return f, id, err
	}
	return nil, "", fs.ErrExist
}

// place counts what is there when the first recording is made, and has room for one more.
func (d *Dir) place() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.init {
		if err := os.MkdirAll(d.Path, 0o700); err != nil {
			return err
		}
		l, err := d.List()
		if err != nil {
			return err
		}
		for _, i := range l {
			d.used += i.Size
		}
		d.init, d.live, d.files = true, map[string]bool{}, len(l)
	}
	if d.files >= maxFiles {
		l, _ := d.List()
		for i := len(l) - 1; i >= 0 && d.files > maxFiles-maxFiles/20-1; i-- { // some to spare, as above
			if !d.live[l[i].ID] {
				d.remove(l[i])
			}
		}
	}
	return nil
}

type nothing struct{}

func (nothing) Output([]byte)   {}
func (nothing) Input([]byte)    {}
func (nothing) Resize(_, _ int) {}
func (nothing) Close()          {}

type recording struct {
	d     *Dir
	id    string
	start time.Time

	mu      sync.Mutex
	f       *os.File // nil once closed
	w       *bufio.Writer
	flushed time.Time
	left    int64
	out, in []byte // the start of a character whose end has not come
}

func (r *recording) Output(p []byte) { r.text("o", &r.out, p) }
func (r *recording) Input(p []byte)  { r.text("i", &r.in, p) }

func (r *recording) Resize(cols, rows int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.event("r", fmt.Sprintf("%dx%d", clamp(cols, 80), clamp(rows, 24)))
}

// text records p, except that a character cut in two waits for its other half.
func (r *recording) text(kind string, held *[]byte, p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := slices.Concat(*held, p)
	keep := 0
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if c := b[len(b)-i:]; utf8.RuneStart(c[0]) {
			if !utf8.FullRune(c) {
				keep = i
			}
			break
		}
	}
	*held = b[len(b)-keep:]
	for b = b[:len(b)-keep]; len(b) > 0; {
		n := min(len(b), 16<<10)
		for n < len(b) && n > 16<<10-utf8.UTFMax && !utf8.RuneStart(b[n]) {
			n--
		}
		r.event(kind, string(b[:n]))
		b = b[n:]
	}
}

func (r *recording) event(kind, data string) {
	at := json.Number(fmt.Sprintf("%.6f", time.Since(r.start).Seconds()))
	if r.left > 0 {
		if r.d.Hide != nil {
			data = r.d.Hide(data)
		}
		r.write([]any{at, kind, data})
		if r.left <= 0 {
			r.write([]any{at, "m", "the recording stops here: it reached its size limit"})
		}
	}
}

// write adds a line. It flushes at most once a second, so that a session can be watched as it goes on.
func (r *recording) write(v any) {
	if r.f == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	b = append(b, '\n')
	r.left -= int64(len(b))
	if !r.d.take(int64(len(b))) {
		r.left = 0
		return
	}
	_, _ = r.w.Write(b)
	if now := time.Now(); now.Sub(r.flushed) > time.Second {
		r.flushed = now
		_ = r.w.Flush()
	}
}

func (r *recording) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return
	}
	_ = r.w.Flush()
	_ = r.f.Close()
	r.f = nil
	r.d.mu.Lock()
	delete(r.d.live, r.id)
	r.d.mu.Unlock()
}

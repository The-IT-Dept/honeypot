package winshell

import (
	"bytes"
	"errors"
	"io"
	"strings"

	mem "github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Incoming is a file on its way to the disk, from a client that writes it piece by piece. A small one is held until it is
// whole. A large one goes to quarantine as it comes, and the disk only gets its beginning and its size.
type Incoming struct {
	head    []byte
	size    int64
	claimed int64 // clients say how long a file will be before they send it
	torn    bool  // not all of it came in order, so what was kept is not the file
	stream  *quarantine.Stream
	hold    *mem.Hold
	charged int64
}

const (
	maxWhole = 4 << 20  // of a file that is held while it comes
	maxStart = 64 << 10 // what the disk gets of a larger one
	maxGap   = 1 << 20  // of zeros
)

// Size is how long the file is so far.
func (in *Incoming) Size() int64 { return max(in.size, in.claimed) }

// WriteAt puts b at a place in the file. It cannot fail: a disk that is full makes attackers leave.
func (in *Incoming) WriteAt(d svc.Deps, hold *mem.Hold, b []byte, at int64) {
	end := at + int64(len(b))
	if in.stream == nil {
		if grow := end - int64(len(in.head)); end <= maxWhole && (grow <= 0 || hold.Charge(grow) == nil) {
			if grow > 0 {
				in.hold, in.charged = hold, in.charged+grow
				in.head = append(in.head, make([]byte, grow)...)
			}
			copy(in.head[at:], b)
			in.size = max(in.size, end)
			return
		}
		in.stream = d.Quarantine.Stream()
		_, _ = in.stream.Write(in.head)
	}
	if gap := at - in.size; gap > 0 && gap <= maxGap {
		_, _ = in.stream.Write(make([]byte, gap))
		in.size = at
	}
	if at < int64(len(in.head)) {
		copy(in.head[at:], b)
	}
	if at == in.size {
		_, _ = in.stream.Write(b)
	} else {
		in.torn = true
	}
	in.size = max(in.size, end)
}

// Truncate sets the size.
func (in *Incoming) Truncate(n int64) {
	if in.claimed = n; n >= in.size {
		return
	}
	in.head, in.torn, in.size = in.head[:min(int64(len(in.head)), n)], in.stream != nil, n
}

// ReadAt is up to n bytes of it. What is not held any more is zeros.
func (in *Incoming) ReadAt(n int, at int64) []byte {
	if at >= in.Size() {
		return nil
	}
	b := make([]byte, min(int64(n), in.Size()-at))
	if at < int64(len(in.head)) {
		copy(b, in.head[at:])
	}
	return b
}

// Store puts the file on the disk and records it.
func (in *Incoming) Store(d svc.Deps, sess *svc.Session, v *View, p, via string) {
	defer func() { in.hold.Release(in.charged); in.charged = 0 }()
	h := hostFor(d.Machine, sess.Src.Addr())
	if gap := in.Size() - in.size; in.stream == nil && in.Size() <= maxWhole {
		in.head = append(in.head[:in.size:in.size], make([]byte, gap)...)
		file, err := v.Write(p, in.head, false)
		if err != nil {
			file, err = v.writeSized(p, in.head[:min(len(in.head), maxStart)], int64(len(in.head)))
		}
		if err == nil {
			uploaded(d, sess, h, file, in.head, via)
		}
		return
	}
	if in.stream == nil {
		in.stream = d.Quarantine.Stream()
		_, _ = in.stream.Write(in.head)
	}
	sum, got, saved := in.stream.Close()
	file, err := v.writeSized(p, in.head[:min(len(in.head), maxStart)], in.Size())
	if err != nil {
		return
	}
	h.mu.Lock()
	if h.sums == nil || len(h.sums) >= maxListed {
		h.sums = map[string]string{}
	}
	h.sums[file] = sum
	h.mu.Unlock()
	e := event.Event{Kind: event.FileUpload, Persona: "windows", File: WinPath(file), SHA256: sum, Size: in.Size(), Data: map[string]any{"via": via, "saved": saved}}
	if in.torn || got != in.Size() {
		e.Data["truncated"], e.Data["received"] = true, got
	}
	sess.Log(e)
}

// writeSized makes a file of which only the beginning is held.
func (v *View) writeSized(p string, head []byte, size int64) (string, error) {
	f, i, err := v.Find(p)
	if err != nil && !errors.Is(err, errNoFile) {
		return f, err
	}
	if err == nil && i.UID == inUse {
		return f, errInUse
	}
	rest := vfs.Made
	if bytes.HasPrefix(head, []byte("regf")) {
		rest = vfs.Hole
	}
	return f, v.fs.WriteSized(f, head, size, rest, 0o644)
}

// ReadAt is up to n bytes of a file. There are none past its end.
func (v *View) ReadAt(p string, n int, at int64) ([]byte, error) {
	f, i, err := v.Find(p)
	switch {
	case err != nil:
		return nil, err
	case i.Mode.IsDir():
		return nil, errName
	case i.UID == inUse:
		return nil, errInUse
	}
	r, err := v.fs.Open(f)
	if err != nil || at >= r.Size() {
		return nil, err
	}
	b := make([]byte, min(int64(n), r.Size()-at))
	k, err := r.ReadAt(b, at)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return b[:k], err
}

// ServiceHolds reports whether a program that somebody installed as a service here contains a text.
func (s *Shell) ServiceHolds(what string) bool {
	base := baseServices(s.m)
	s.h.mu.Lock()
	var lines []string
	for _, x := range s.h.services {
		known := false
		for _, b := range base {
			known = known || b.name == x.name
		}
		if !known {
			lines = append(lines, x.path)
		}
	}
	s.h.mu.Unlock()
	for _, l := range lines {
		if b := s.top.serviceFile(l); holds(b, what) {
			return true
		}
	}
	return false
}

// serviceFile is the beginning of the program that a service's command line names, or nil.
func (f *frame) serviceFile(line string) []byte {
	name := strings.TrimSpace(f.percent(line))
	if q, ok := strings.CutPrefix(name, `"`); ok {
		name, _, _ = strings.Cut(q, `"`)
	}
	b, err := f.disk.Read(name)
	if err != nil {
		name, _, _ = strings.Cut(name, " ")
		b, _ = f.disk.Read(name)
	}
	return b
}

// holds looks for a text in a program, in either of the two ways that it can be there.
func holds(b []byte, what string) bool {
	return bytes.Contains(b, []byte(what)) || bytes.Contains(b, utf16bytes(what))
}

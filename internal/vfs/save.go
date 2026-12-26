package vfs

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
)

// What a visitor did to the files outlives the process: an overlay is written to the state directory now and then, and
// before it is dropped to make room, and read back when its visitor returns. What is read back is what an attacker
// wrote, and may be damaged besides, so it is checked as if it had come over the network.

// Keeper stores the overlays of a Homes under their keys.
type Keeper interface {
	Load(key string) []byte // nil if there is none
	Save(key string, b []byte)
}

// Drawer is a Keeper that takes an overlay and gives it back piece by piece, so that one of tens of megabytes is never
// in memory a second time.
type Drawer interface {
	// Write has put write what is to be kept under key, twice if need be, and reports whether it is.
	Write(key string, put func(io.Writer) error) (kept bool)
	Read(key string) io.ReadCloser // nil if there is none
}

// Keep has h load overlays from k and save them to it, piece by piece if k is a Drawer too. Call it before the first For.
func (h *Homes) Keep(k Keeper) { h.keeper = k }

// Save writes every overlay that has changed since the last time.
func (h *Homes) Save() {
	if h.keeper == nil {
		return
	}
	h.mu.Lock()
	all := maps.Clone(h.m)
	h.mu.Unlock()
	for k, o := range all {
		h.save(k, o, false)
	}
}

// save writes an overlay if it has changed, and reports whether what it holds is kept. Whoever is about to let go of it is to
// be sure: what was written once may have made room for others since.
func (h *Homes) save(key string, o *Overlay, sure bool) bool {
	if h.keeper == nil {
		return false
	}
	o.put.Lock()
	defer o.put.Unlock()
	if o.away.Load() {
		return true
	}
	rev := o.rev.Load() // before it is looked at: what changes meanwhile is for the next time
	if o.saved.Load() == rev && (!sure || !o.stored || h.has(key)) {
		return true
	}
	s, ok := o.snapshot()
	if !ok { // it was put away just now, and what is kept of it is all of it
		return true
	}
	switch d, ok := h.keeper.(Drawer); {
	case len(s.l) == 0 && s.last == nil && !o.stored: // there is nothing, and has never been
	case ok:
		if !d.Write(key, s.write) {
			return false
		}
	default:
		var b bytes.Buffer
		if s.write(&b) != nil {
			return false
		}
		h.keeper.Save(key, b.Bytes())
	}
	o.stored = true
	o.saved.Store(rev)
	return true
}

// has reports whether anything is kept under a key.
func (h *Homes) has(key string) bool {
	d, ok := h.keeper.(Drawer)
	if !ok {
		return len(h.keeper.Load(key)) > 0
	}
	r := d.Read(key)
	if r == nil {
		return false
	}
	_ = r.Close()
	return true
}

// fill reads back what was kept of an overlay. The caller holds its lock.
func (h *Homes) fill(key string, o *Overlay) {
	if d, ok := h.keeper.(Drawer); ok {
		if r := d.Read(key); r != nil {
			o.stored = true
			o.fill(r)
			_ = r.Close()
		}
	} else if b := h.keeper.Load(key); len(b) > 0 {
		o.stored = true
		o.fill(bytes.NewReader(b))
	}
}

// kept is one entry of an overlay. Names are bytes, because an attacker's need not be UTF-8.
type kept struct {
	Path     []byte
	Gone     bool        `json:",omitempty"` // it is deleted
	Same     bool        `json:",omitempty"` // its content is what the machine has there
	Quiet    bool        `json:",omitempty"`
	Link     []byte      `json:",omitempty"` // it is another name of the file at this path
	Mode     fs.FileMode `json:",omitempty"`
	UID, GID int         `json:",omitempty"`
	MTime    [2]int64    // seconds and nanoseconds, since a visitor may set any
	Stamps   [3]Stamp    // read, changed, made
	Times    [4]int64    `json:",omitzero"` // the same four in nanoseconds: how it used to be written
	Data     []byte      `json:",omitempty"`
	Tail     []byte      `json:",omitempty"`
	Target   []byte      `json:",omitempty"`
	Size     int64       `json:",omitempty"`
	Rest     Rest        `json:",omitempty"`
	Body     []keptPart  `json:",omitempty"`
	Attr     Attr        `json:",omitempty"`
	Ino      uint64      `json:",omitempty"`

	N, T int64 `json:",omitempty"` // how long Data and Tail are that follow, where they are not in here

	State  map[string][]byte `json:",omitempty"` // of the overlay, in an entry without a path
	Boot   int64             `json:",omitempty"`
	Down   int64             `json:",omitempty"`
	Shared [][]byte          `json:",omitempty"` // what Moved has to say
	Moved  []string          `json:",omitempty"` // the same: how it used to be written
}

func nanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromNanos(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// What is kept begins with this. Then come entries: the length of a kept as JSON, that, and its Data and Tail as they are.
// It used to be a list of kept in JSON, which is still read.
const keptMagic = "\x00files 1\n"

// maxKept is the longest description of a file, or of the state that is not files.
const maxKept = 32 << 20

// snapshot is an overlay at one moment. Nodes do not change, so it can be written while the visitor goes on.
type snapshot struct {
	l    []item
	last *kept // the state that is not files
	at   time.Time
}

type item struct {
	p     string
	n     *Node  // nil: it is deleted
	link  string // the first name of the same file
	same  bool   // it has the content of the machine's
	quiet bool
}

func (o *Overlay) snapshot() (s snapshot, ok bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.away.Load() {
		return s, false
	}
	s.at = time.Now()
	paths := make([]string, 0, len(o.files))
	for p, f := range o.files {
		if f == nil || !f.far && !f.n.more().derived { // which are made anew
			paths = append(paths, p)
		}
	}
	slices.Sort(paths) // a directory before what is in it
	first := map[*inode]string{}
	s.l = make([]item, 0, len(paths))
	for _, p := range paths {
		f := o.files[p]
		if f == nil {
			s.l = append(s.l, item{p: p})
			continue
		}
		x := item{p: p, n: f.n, quiet: f.quiet}
		if at, ok := first[f]; ok {
			x.link = at
		} else {
			b := o.base().nodes[p]
			first[f], x.same = p, b != nil && (Same(b, f.n) || b.Gen != nil && f.n.Gen != nil)
		}
		s.l = append(s.l, x)
	}
	if len(o.state) > 0 || !o.boot.IsZero() || len(o.moved) > 0 {
		s.last = &kept{State: maps.Clone(o.state), Boot: nanos(o.boot), Down: nanos(o.down)}
		for _, m := range slices.Sorted(maps.Keys(o.moved)) {
			s.last.Shared = append(s.last.Shared, []byte(m))
		}
	}
	return s, true
}

// write puts a snapshot down.
func (s snapshot) write(w io.Writer) error {
	b := bufio.NewWriterSize(w, 32<<10)
	_, _ = b.WriteString(keptMagic)
	put := func(k kept, data, tail []byte) error {
		k.N, k.T = int64(len(data)), int64(len(tail))
		j, err := json.Marshal(k)
		if err != nil {
			return err
		}
		_, _ = b.Write(binary.AppendUvarint(nil, uint64(len(j))))
		_, _ = b.Write(j)
		_, _ = b.Write(data)
		_, err = b.Write(tail) // which remembers the first error
		return err
	}
	for _, x := range s.l {
		k, n := kept{Path: []byte(x.p)}, x.n
		var data, tail []byte
		switch {
		case n == nil:
			k.Gone = true
		case x.link != "":
			k.Link = []byte(x.link)
		default:
			k.Quiet, k.Mode, k.UID, k.GID, k.Target, k.Rest, k.Attr, k.Ino = x.quiet, n.Mode, n.UID, n.GID, []byte(n.Target), n.Rest, n.Attr, n.Ino
			k.MTime, k.Stamps = [2]int64{n.MTime.Unix(), int64(n.MTime.Nanosecond())}, [3]Stamp{n.ATime, n.CTime, n.BTime}
			if x.same {
				k.Same = true
			} else if n.Gen != nil { // it was moved: what it says now is what it says from now on
				data = n.Gen(s.at)
			} else {
				data, tail, k.Body, k.Size = n.Data, n.Tail(), n.Body.kept(), n.Size
			}
		}
		if err := put(k, data, tail); err != nil {
			return err
		}
	}
	if s.last != nil {
		if err := put(*s.last, nil, nil); err != nil {
			return err
		}
	}
	return b.Flush()
}

// kinds are the types of file that a visitor can make.
const kinds = fs.ModeDir | fs.ModeSymlink | fs.ModeDevice | fs.ModeCharDevice | fs.ModeNamedPipe | fs.ModeSocket

// fill adds to an overlay what write has put down. The caller holds the lock.
func (o *Overlay) fill(r io.Reader) {
	b := bufio.NewReaderSize(r, 32<<10)
	switch head, err := b.Peek(1); {
	case err != nil:
	case head[0] == '[':
		var list []kept
		if json.NewDecoder(b).Decode(&list) != nil {
			return
		}
		sort.SliceStable(list, func(i, j int) bool { return string(list[i].Path) < string(list[j].Path) }) // a directory before what is in it
		for _, k := range list {
			o.take(k)
		}
	default:
		if head, err := b.Peek(len(keptMagic)); err != nil || string(head) != keptMagic {
			return
		}
		_, _ = b.Discard(len(keptMagic))
		var j bytes.Buffer
		for {
			n, err := binary.ReadUvarint(b)
			if err != nil || n > maxKept {
				return
			}
			var k kept
			j.Reset()
			if m, err := io.CopyN(&j, b, int64(n)); err != nil || m != int64(n) || json.Unmarshal(j.Bytes(), &k) != nil || k.N < 0 || k.T < 0 { //nolint:gosec // bounded above
				return
			}
			if k.N > o.lim.Bytes || k.T > o.lim.Bytes || !o.room(1, k.N+k.T) { // the others may be smaller
				if _, err := io.CopyN(io.Discard, b, k.N); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, b, k.T); err != nil {
					return
				}
				continue
			}
			for _, x := range []struct {
				b *[]byte
				n int64
			}{{&k.Data, k.N}, {&k.Tail, k.T}} {
				if x.n > 0 {
					*x.b = make([]byte, x.n)
					if _, err := io.ReadFull(b, *x.b); err != nil {
						return
					}
				}
			}
			o.take(k)
		}
	}
}

// take puts one entry of what was kept in its place, if it can have been there. The caller holds the lock.
func (o *Overlay) take(k kept) {
	p := string(k.Path)
	if p == "" {
		for name, v := range k.State {
			if _, ok := o.state[name]; !ok && len(v) <= MaxState && len(o.state) < maxStates && o.room(0, int64(len(v))) {
				if o.state == nil {
					o.state = map[string][]byte{}
				}
				o.state[name] = v
				o.charge(int64(len(v)))
			}
		}
		o.down, o.boot = fromNanos(k.Down), fromNanos(k.Boot)
		for _, m := range k.Shared {
			k.Moved = append(k.Moved, string(m))
		}
		for _, m := range k.Moved[:min(len(k.Moved), maxMoved)] {
			if len(m) <= 4095 && o.room(0, entryCost+int64(len(m))) {
				o.remember(m)
			}
		}
		return
	}
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" && (k.Gone || !k.Mode.IsDir()) || len(p) > 4095 || strings.ContainsRune(p, 0) || o.files[p] != nil {
		return
	}
	base := o.base().nodes[p]
	if k.Gone { // its directory may be too, and must not have it again when somebody makes a new one
		if base != nil && o.room(1, 0) {
			o.note(p, nil)
		}
		return
	}
	if up := o.get(path.Dir(p)); up == nil || !up.Mode.IsDir() || !o.room(1, int64(len(k.Data)+len(k.Tail)+len(k.Target))) {
		return
	}
	if len(k.Link) > 0 {
		if f := o.files[string(k.Link)]; f != nil && !f.n.Mode.IsDir() {
			f.names++
			o.note(p, f)
		}
		return
	}
	if k.Times != [4]int64{} {
		at := fromNanos(k.Times[0])
		k.MTime = [2]int64{at.Unix(), int64(at.Nanosecond())}
		for i := range k.Stamps {
			k.Stamps[i] = StampOf(fromNanos(k.Times[i+1]))
		}
	}
	n := &Node{Mode: k.Mode & (kinds | fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky), UID: k.UID, GID: k.GID, MTime: time.Unix(k.MTime[0], k.MTime[1]).UTC(),
		ATime: k.Stamps[0], CTime: k.Stamps[1], BTime: k.Stamps[2], Data: k.Data, Target: string(k.Target), Size: max(k.Size, 0), Rest: min(k.Rest, Hole), Attr: k.Attr, Ino: k.Ino}
	if len(k.Tail) > 0 {
		n.More = &More{Tail: k.Tail}
	}
	if k.Same {
		if base == nil || base.Mode.Type() != n.Mode.Type() {
			return
		}
		n.Data, n.More, n.Gen, n.Size, n.Rest, n.Target, n.Body = base.Data, base.More, base.Gen, base.Size, base.Rest, base.Target, base.Body
	} else if len(k.Body) > 0 {
		if n.Body = o.base().body(k.Body); n.Body == nil || n.Body.size < n.Size-int64(len(n.Tail())) {
			n.Body = nil
		}
	}
	if n.Size > 0 && n.Size < int64(len(n.Data)+len(n.Tail())) || n.Size > o.lim.Disk {
		n.Size = 0
	}
	f := &inode{n: n, names: 1, quiet: k.Quiet && n.Mode.IsDir()}
	if !k.Same {
		f.held = content(n)
	}
	o.note(p, f)
	o.charge(f.held)
	if in := Mount(p); memory(in) || in == "/proc" || in == "/sys" {
		o.mem = max(o.mem, min(n.Ino, 1<<40))
	} else {
		o.disk = max(o.disk, min(n.Ino, 1<<40))
	}
}

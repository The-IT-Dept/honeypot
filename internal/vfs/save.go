package vfs

import (
	"encoding/json"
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

// Keep has h load overlays from k and save them to it. Call it before the first For.
func (h *Homes) Keep(k Keeper) { h.keeper = k }

// Save writes every overlay that has been used since the last time.
func (h *Homes) Save() {
	if h.keeper == nil {
		return
	}
	h.mu.Lock()
	all := make(map[string]*Overlay, len(h.m))
	for k, o := range h.m {
		all[k] = o
	}
	h.mu.Unlock()
	for k, o := range all {
		h.save(k, o)
	}
}

func (h *Homes) save(key string, o *Overlay) {
	if used := o.used.Load(); h.keeper != nil && !o.away.Load() && o.saved.Swap(used) != used {
		if b := o.export(); b != nil {
			h.keeper.Save(key, b)
		}
	}
}

// restore fills an empty overlay from what was kept, if anything was.
func (h *Homes) restore(key string, o *Overlay) {
	if h.keeper == nil {
		return
	}
	if b := h.keeper.Load(key); len(b) > 0 {
		o.restore(b)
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
	Times    [4]int64    // modified, read, changed, made
	Data     []byte      `json:",omitempty"`
	Tail     []byte      `json:",omitempty"`
	Target   []byte      `json:",omitempty"`
	Size     int64       `json:",omitempty"`
	Rest     Rest        `json:",omitempty"`
	Body     []keptPart  `json:",omitempty"`
	Attr     Attr        `json:",omitempty"`
	Ino      uint64      `json:",omitempty"`

	State map[string][]byte `json:",omitempty"` // of the overlay, in an entry without a path
	Boot  int64             `json:",omitempty"`
	Down  int64             `json:",omitempty"`
	Moved []string          `json:",omitempty"`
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

func (o *Overlay) export() []byte {
	o.mu.RLock()
	list := make([]kept, 0, len(o.files))
	first := map[*inode]string{}
	paths := make([]string, 0, len(o.files))
	for p, f := range o.files {
		if f != nil && f.far {
			continue
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		f := o.files[p]
		if f == nil {
			list = append(list, kept{Path: []byte(p), Gone: true})
			continue
		}
		if f.n.derived { // it is made anew
			continue
		}
		if at, ok := first[f]; ok {
			list = append(list, kept{Path: []byte(p), Link: []byte(at)})
			continue
		}
		first[f] = p
		n := f.n
		k := kept{Path: []byte(p), Quiet: f.quiet, Mode: n.Mode, UID: n.UID, GID: n.GID, Times: [4]int64{nanos(n.MTime), nanos(n.ATime), nanos(n.CTime), nanos(n.BTime)},
			Target: []byte(n.Target), Size: n.Size, Rest: n.Rest, Attr: n.Attr, Ino: n.Ino}
		if b := o.base.nodes[p]; b != nil && (Same(b, n) || b.Gen != nil && n.Gen != nil) {
			k.Same, k.Size = true, 0
		} else if k.Data, k.Tail, k.Body = n.Data, n.Tail, n.Body.kept(); n.Gen != nil { // it was moved: what it says now is what it says from now on
			k.Data, k.Size = n.Gen(time.Now()), 0
		}
		list = append(list, k)
	}
	if len(o.state) > 0 || !o.boot.IsZero() || len(o.moved) > 0 {
		list = append(list, kept{State: o.state, Boot: nanos(o.boot), Down: nanos(o.down), Moved: slices.Sorted(maps.Keys(o.moved))})
	}
	b, err := json.Marshal(list) // under the lock, which State's callers take to change it
	o.mu.RUnlock()
	if len(list) == 0 {
		return nil
	}
	if err != nil {
		return nil
	}
	return b
}

// kinds are the types of file that a visitor can make.
const kinds = fs.ModeDir | fs.ModeSymlink | fs.ModeDevice | fs.ModeCharDevice | fs.ModeNamedPipe | fs.ModeSocket

func (o *Overlay) restore(b []byte) {
	var list []kept
	if json.Unmarshal(b, &list) != nil {
		return
	}
	sort.SliceStable(list, func(i, j int) bool { return string(list[i].Path) < string(list[j].Path) }) // a directory before what is in it
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, k := range list {
		p := string(k.Path)
		if p == "" {
			for name, v := range k.State {
				if len(v) <= MaxState && len(o.state) < maxStates && o.room(0, int64(len(v))) {
					if o.state == nil {
						o.state = map[string][]byte{}
					}
					o.state[name] = v
					o.charge(int64(len(v)))
				}
			}
			o.down, o.boot = fromNanos(k.Down), fromNanos(k.Boot)
			for _, m := range k.Moved[:min(len(k.Moved), maxMoved)] {
				if len(m) <= 4095 && o.room(0, entryCost+int64(len(m))) {
					o.remember(m)
				}
			}
			continue
		}
		if !path.IsAbs(p) || path.Clean(p) != p || p == "/" && (k.Gone || !k.Mode.IsDir()) || len(p) > 4095 || strings.ContainsRune(p, 0) || o.files[p] != nil {
			continue
		}
		base := o.base.nodes[p]
		if up := o.get(path.Dir(p)); up == nil || !up.Mode.IsDir() || !o.room(1, int64(len(k.Data)+len(k.Tail)+len(k.Target))) {
			continue
		}
		if k.Gone {
			if base != nil {
				o.note(p, nil)
			}
			continue
		}
		if len(k.Link) > 0 {
			if f := o.files[string(k.Link)]; f != nil && !f.n.Mode.IsDir() {
				f.names++
				o.note(p, f)
			}
			continue
		}
		n := &Node{Mode: k.Mode & (kinds | fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky), UID: k.UID, GID: k.GID, MTime: fromNanos(k.Times[0]), ATime: fromNanos(k.Times[1]),
			CTime: fromNanos(k.Times[2]), BTime: fromNanos(k.Times[3]), Data: k.Data, Tail: k.Tail, Target: string(k.Target), Size: max(k.Size, 0), Rest: min(k.Rest, Hole), Attr: k.Attr, Ino: k.Ino}
		if k.Same {
			if base == nil || base.Mode.Type() != n.Mode.Type() {
				continue
			}
			n.Data, n.Tail, n.Gen, n.Size, n.Rest, n.Target, n.Body = base.Data, base.Tail, base.Gen, base.Size, base.Rest, base.Target, base.Body
		} else if len(k.Body) > 0 {
			if n.Body = o.base.body(k.Body); n.Body == nil || n.Body.size < n.Size-int64(len(n.Tail)) {
				n.Body = nil
			}
		}
		if n.Size > 0 && n.Size < content(n) || n.Size > o.lim.Disk {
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
}

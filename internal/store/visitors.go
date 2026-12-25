package store

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/quarantine"
)

// Visitors keeps what each source has changed in the pretend machine and its services: a compressed file for each kind
// of state and source. It is what makes the machine the same one to somebody who comes back after a restart. All of it
// is what attackers wrote, so it is bounded in size, number and age, and never trusted.
type Visitors struct {
	Dir   string
	Quota int64         // of all files; 0 means 512 MiB
	Files int           // how many of them; 0 means 50,000
	Age   time.Duration // files not written for longer are removed; 0 means 60 days

	mu    sync.Mutex
	had   map[string][32]byte // what is in the files written or read by this process, to skip what has not changed
	used  int64
	files int
	ready bool

	hooks  []func()
	saving sync.Mutex
}

// A small file takes a block of the disk and one of the files it has room for, of which a small disk runs out first.
const (
	maxKept = 50_000
	block   = 4 << 10
)

func onDisk(n int64) int64 { return (n + block - 1) / block * block }

// maxState is the most that one source's state of one kind may be, unpacked.
const maxState = 96 << 20

// path has no part of what a visitor chose.
func (v *Visitors) path(kind, source string) string {
	h := sha256.Sum256([]byte(source))
	return filepath.Join(v.Dir, kind+"-"+hex.EncodeToString(h[:16])+".gz")
}

// OnSave implements svc.Memory.
func (v *Visitors) OnSave(save func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.hooks = append(v.hooks, save)
}

// Flush has everybody save. Call it now and then, and once when the last connection has ended.
func (v *Visitors) Flush() {
	v.saving.Lock()
	defer v.saving.Unlock()
	v.mu.Lock()
	hooks := slices.Clone(v.hooks)
	v.mu.Unlock()
	for _, f := range hooks {
		f()
	}
}

// Load implements svc.Memory.
func (v *Visitors) Load(kind, source string) []byte {
	p := v.path(kind, source)
	f, err := os.Open(p) //nolint:gosec // the name is a hash
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	if i, err := f.Stat(); err != nil || !i.Mode().IsRegular() || time.Since(i.ModTime()) > cmp.Or(v.Age, 60*24*time.Hour) {
		return nil
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(z, maxState+1))
	if err != nil || len(b) > maxState { // cut short by a crash, or not ours
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.remember(p, sha256.Sum256(b))
	return b
}

// remember notes what a file holds. The caller holds mu.
func (v *Visitors) remember(p string, sum [32]byte) {
	if v.had == nil || len(v.had) > 20_000 {
		v.had = map[string][32]byte{}
	}
	v.had[p] = sum
}

// Save implements svc.Memory. What cannot be saved is lost at the next restart, and that is all.
func (v *Visitors) Save(kind, source string, b []byte) {
	if len(b) > maxState {
		return
	}
	p, sum := v.path(kind, source), sha256.Sum256(b)
	v.mu.Lock()
	same := v.had[p] == sum
	v.mu.Unlock()
	if same {
		return
	}
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, gzip.BestSpeed)
	_, _ = w.Write(b)
	_ = w.Close()

	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.start() {
		return
	}
	size, quota := onDisk(int64(z.Len())), cmp.Or(v.Quota, 512<<20)
	was := func() (int64, int) {
		if i, err := os.Lstat(p); err == nil {
			return onDisk(i.Size()), 1
		}
		return 0, 0
	}
	old, there := was()
	if v.used+size-old > quota || v.files+1-there > cmp.Or(v.Files, maxKept) {
		if v.prune(size); v.used+size > quota {
			return
		}
		old, there = was()
	}
	if free, err := quarantine.Free(v.Dir); err == nil && free < quarantine.MinFree {
		return
	}
	if os.WriteFile(p+".new", z.Bytes(), 0o600) != nil || os.Rename(p+".new", p) != nil {
		_ = os.Remove(p + ".new")
		return
	}
	v.used += size - old
	v.files += 1 - there
	v.remember(p, sum)
}

// Forget removes the files that are too old.
func (v *Visitors) Forget() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.start() {
		v.prune(0)
	}
}

// start makes the directory, removes what is too old and counts the rest, the first time. The caller holds mu.
func (v *Visitors) start() bool {
	if v.ready {
		return true
	}
	if os.MkdirAll(v.Dir, 0o700) != nil {
		return false
	}
	v.ready = true
	v.prune(0)
	return true
}

// prune removes files that are too old, and then the oldest until one more of need bytes fits. The caller holds mu.
func (v *Visitors) prune(need int64) {
	l, err := os.ReadDir(v.Dir)
	if err != nil {
		return
	}
	type file struct {
		p    string
		size int64
		at   time.Time
	}
	var all []file
	v.used = 0
	aged := Steady()
	for _, e := range l {
		p := filepath.Join(v.Dir, e.Name())
		i, err := e.Info()
		if err != nil || !i.Mode().IsRegular() {
			continue
		}
		if strings.HasSuffix(p, ".new") || aged && time.Since(i.ModTime()) > cmp.Or(v.Age, 60*24*time.Hour) {
			_ = os.Remove(p)
			continue
		}
		all = append(all, file{p, onDisk(i.Size()), i.ModTime()})
		v.used += onDisk(i.Size())
	}
	slices.SortFunc(all, func(a, b file) int { return a.at.Compare(b.at) })
	most, quota := cmp.Or(v.Files, maxKept), cmp.Or(v.Quota, 512<<20)
	if need > 0 && (v.used+need > quota || len(all) >= most) { // with some to spare, so that this is rare
		quota, most = quota-quota/10, most-most/10
	}
	for ; len(all) > 0 && need > 0 && (v.used+need > quota || len(all) >= most); all = all[1:] {
		if os.Remove(all[0].p) == nil {
			v.used -= all[0].size
			delete(v.had, all[0].p)
		}
	}
	v.files = len(all)
}

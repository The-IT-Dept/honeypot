package store

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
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

	writing sync.Mutex   // held by Write
	z       *gzip.Writer // which that uses again
	part    string       // the file that it has begun, and that Save has, under mu
	fresh   string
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
	r := v.Read(kind, source)
	if r == nil {
		return nil
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(r)
	if err != nil { // cut short by a crash, or not ours
		return nil
	}
	return b
}

var errTooMuch = errors.New("more than is kept of one source")

// Read implements svc.Files.
func (v *Visitors) Read(kind, source string) io.ReadCloser {
	p := v.path(kind, source)
	f, err := os.Open(p) //nolint:gosec // the name is a hash
	if err != nil {
		return nil
	}
	if i, err := f.Stat(); err == nil && i.Mode().IsRegular() && time.Since(i.ModTime()) <= cmp.Or(v.Age, 60*24*time.Hour) {
		if z, err := gzip.NewReader(f); err == nil {
			return &reader{v: v, p: p, f: f, z: z, sum: sha256.New()}
		}
	}
	_ = f.Close()
	return nil
}

type reader struct {
	v   *Visitors
	p   string
	f   *os.File
	z   *gzip.Reader
	sum hash.Hash
	n   int64
}

func (r *reader) Read(b []byte) (int, error) {
	n, err := r.z.Read(b)
	_, _ = r.sum.Write(b[:n])
	if r.n += int64(n); r.n > maxState {
		return n, errTooMuch
	}
	if errors.Is(err, io.EOF) {
		r.v.mu.Lock()
		r.v.remember(r.p, [32]byte(r.sum.Sum(nil)))
		r.v.mu.Unlock()
	}
	return n, err
}

func (r *reader) Close() error { return r.f.Close() }

// limited fails when more than n bytes are written to it.
type limited struct {
	w io.Writer
	n int64
}

func (l *limited) Write(b []byte) (int, error) {
	if l.n -= int64(len(b)); l.n < 0 {
		return 0, errTooMuch
	}
	return l.w.Write(b)
}

// Write implements svc.Files. What put writes goes to the disk as it comes: first it is only counted and compared, for
// most of what is saved has not changed.
func (v *Visitors) Write(kind, source string, put func(io.Writer) error) (kept bool) {
	v.writing.Lock() // one at a time: each takes what a compressor needs
	defer v.writing.Unlock()
	h := sha256.New()
	if put(&limited{h, maxState}) != nil {
		return false
	}
	p, sum := v.path(kind, source), [32]byte(h.Sum(nil))
	v.mu.Lock()
	same, ready := v.had[p] == sum, v.start()
	if v.part = p + ".part"; same {
		_, err := os.Lstat(p)
		same = err == nil
	}
	v.mu.Unlock()
	if same || !ready {
		return same
	}
	if free, err := quarantine.Free(v.Dir); err == nil && free < quarantine.MinFree {
		return false
	}
	f, err := os.OpenFile(p+".part", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // the name is a hash
	if err != nil {
		return false
	}
	defer func() {
		if !kept {
			_ = os.Remove(p + ".part")
		}
	}()
	if v.z == nil {
		v.z, _ = gzip.NewWriterLevel(f, gzip.BestSpeed)
	} else {
		v.z.Reset(f)
	}
	err = errors.Join(put(&limited{v.z, maxState}), v.z.Close())
	if v.z.Reset(io.Discard); err != nil {
		_ = f.Close()
		return false
	}
	i, err := f.Stat()
	if errors.Join(err, f.Close()) != nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.place(p+".part", p, i.Size(), sum)
}

// place makes room for a file of size bytes and has it take the place of what p held. The caller holds mu.
func (v *Visitors) place(from, p string, size int64, sum [32]byte) bool {
	size = onDisk(size)
	quota := cmp.Or(v.Quota, 512<<20)
	was := func() (int64, int) {
		if i, err := os.Lstat(p); err == nil {
			return onDisk(i.Size()), 1
		}
		return 0, 0
	}
	old, there := was()
	if v.used+size-old > quota || v.files+1-there > cmp.Or(v.Files, maxKept) {
		if v.prune(size); v.used+size > quota {
			return false
		}
		old, there = was()
	}
	if os.Rename(from, p) != nil {
		return false
	}
	v.used += size - old
	v.files += 1 - there
	v.remember(p, sum)
	return true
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
	if free, err := quarantine.Free(v.Dir); err == nil && free < quarantine.MinFree {
		return
	}
	v.fresh = p + ".new"
	if os.WriteFile(p+".new", z.Bytes(), 0o600) != nil || !v.place(p+".new", p, int64(z.Len()), sum) {
		_ = os.Remove(p + ".new")
	}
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
		if p == v.part || p == v.fresh {
			continue
		}
		if strings.HasSuffix(p, ".new") || strings.HasSuffix(p, ".part") || aged && time.Since(i.ModTime()) > cmp.Or(v.Age, 60*24*time.Hour) {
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

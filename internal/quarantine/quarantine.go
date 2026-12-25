// Package quarantine keeps the files attackers leave, named by their SHA-256. They are written without execute bits,
// under a total quota and only while the disk has room, and nothing here ever opens, unpacks or runs one. When there is
// no room, what is worth least goes first.
package quarantine

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// Store is a directory of samples. The zero Dir keeps nothing and only hashes.
type Store struct {
	Dir     string
	MaxFile int64 // 0 means 16 MiB
	Quota   int64 // 0 means 2 GiB
	// Aside, if set, is told that a program of src is about to be kept waiting: budget.Turns.Aside.
	Aside func(src netip.Addr)

	big     sync.Mutex // one large sample at a time: hundreds that end at once would take the processor from everybody
	beside  atomic.Int64
	mu      sync.Mutex
	used    int64
	init    bool
	kept    map[string]*sample // by hash
	shares  map[netip.Prefix]*share
	day     string
	refused uint64
	free    func(string) (uint64, error) // Free, except in tests
}

// sample is what is known of a file.
type sample struct {
	size  int64
	at    time.Time
	from  netip.Prefix // who brought it first; not known of those from before the start
	old   bool         // it was here before the start
	worth bool         // somebody ran it, or two sources had it: these go last
}

// share is what one source brought today.
type share struct {
	bytes int64
	files int
}

// What one source may add in a day, so that junk from one place cannot push out what others leave, and how many files
// there may be in all.
const (
	dayBytes = 64 << 20
	dayFiles = 200
	maxFiles = 50_000
	large    = 1 << 20
	worth    = 0o440 // the mode of a sample worth keeping, which is how that outlives a restart
)

// MinFree is how much of the disk is left alone: the log needs room, and so does the machine.
const MinFree = 1 << 30

// Spare is what samples and recordings leave of the disk beyond that, for the log: it stops last.
const Spare = MinFree / 8

// fewFiles is how many files more a disk must have room for, or a fiftieth of all if that is less. On a small disk
// that many small files fill, no other can be made although there is space: the next day's log is one of them.
const fewFiles = 1000

// Free is the space left on the disk that dir is on: none, if there is none for more files.
func Free(dir string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, err
	}
	if !filesLeft(uint64(s.Files), uint64(s.Ffree)) { //nolint:unconvert // their types differ between systems
		return 0, nil
	}
	return s.Bavail * uint64(s.Bsize), nil //nolint:unconvert // its type differs between systems
}

// filesLeft is false when nearly all of the files that a disk has room for are used. A file system that makes room as
// it goes says that it has none at all.
func filesLeft(all, free uint64) bool { return all == 0 || free >= min(fewFiles, all/50+1) }

// maxBeside is how much those may hold together who wait for the samples of others without a place among the programs.
const maxBeside = 32 << 20

// Put stores b if there is room and returns its hash. saved is false when it was only hashed. The event that tells of
// the sample goes to Note, which says whose it is.
func (s *Store) Put(b []byte) (sum string, saved bool) { return s.PutFor(netip.Addr{}, b) }

// PutFor is Put for a program of src: if it has to wait for the samples of others, another program runs meanwhile.
func (s *Store) PutFor(src netip.Addr, b []byte) (sum string, saved bool) {
	if s != nil && len(b) > step {
		if !s.big.TryLock() {
			n := int64(len(b)) // is held as long as it waits, so not everybody may wait beside the others
			if beside := s.beside.Add(n) <= maxBeside; beside && s.Aside != nil && src.IsValid() {
				s.Aside(src)
			}
			s.big.Lock()
			s.beside.Add(-n)
		}
		defer s.big.Unlock()
	}
	sum = digest(b)
	if s == nil || s.Dir == "" || len(b) == 0 || len(b) > step && uniform(b) {
		return sum, false
	}
	n := int64(len(b))
	if s.has(sum, n) {
		return sum, true
	}
	if n > or(s.MaxFile, 16<<20) || !s.take(n) {
		s.refuse()
		return sum, false
	}
	f, err := os.CreateTemp(s.Dir, partial)
	if err == nil {
		_, err = f.Write(b)
		err = errors.Join(err, s.place(f, sum))
	}
	s.placed(sum, n, err == nil)
	return sum, err == nil
}

// has reports whether a sample is here already, whole. One that is not is what a crash left of it, and is written again.
func (s *Store) has(sum string, n int64) bool {
	i, err := os.Lstat(filepath.Join(s.Dir, sum))
	if err != nil || i.Size() != n {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready() == nil {
		s.again(sum)
	}
	return true
}

// take makes room for n bytes and counts them.
func (s *Store) take(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready() != nil || !s.fit(n) {
		return false
	}
	s.used += n
	return true
}

func (s *Store) refuse() { s.mu.Lock(); s.refused++; s.mu.Unlock() }

// place gives a file that is whole its name, in such a way that after a power cut there is all of it or nothing.
func (s *Store) place(f *os.File, sum string) error {
	err := errors.Join(f.Chmod(0o400), f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(s.Dir, sum))
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	if d, err := os.Open(s.Dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// placed begins the record of a sample whose n bytes are counted already, or gives those back.
func (s *Store) placed(sum string, n int64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		s.used -= n
		return
	}
	if x := s.kept[sum]; x != nil { // what it was written over
		s.used -= x.size
	}
	s.kept[sum] = &sample{size: n, at: time.Now()}
}

// uniform reports whether all of b is one byte, as of what tries how fast the disk is or fills it. Nobody has to see it.
func uniform(b []byte) bool { return bytes.Equal(b[1:], b[:len(b)-1]) }

// step is how much is hashed before others have the processor.
const step = 256 << 10

// digest stands aside every so often: Go would let it go on for 10 ms, and whoever logs in waits for each such stretch.
func digest(b []byte) string {
	h := sha256.New()
	for c := range slices.Chunk(b, step) {
		_, _ = h.Write(c)
		if len(b) > step {
			runtime.Gosched()
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// again notes that a sample has come once more. Its file says so too, but once a day is enough. The caller holds the
// lock.
func (s *Store) again(sum string) {
	if x := s.kept[sum]; x != nil && time.Since(x.at) > 24*time.Hour {
		x.at = time.Now()
		_ = os.Chtimes(filepath.Join(s.Dir, sum), x.at, x.at)
	}
}

// Note learns from an event which source has the sample it names, and whether it was run. If that source has had its
// share of today, a new sample is not kept, and the event then says so.
func (s *Store) Note(e *event.Event) {
	if s == nil || s.Dir == "" || e.SHA256 == "" || !e.SrcIP.IsValid() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.kept[e.SHA256]
	if x == nil {
		return
	}
	k := source.Wide(e.SrcIP)
	run := e.Kind == "script.run" || e.Kind == "shell.script" || strings.HasPrefix(string(e.Kind), "malware.")
	switch {
	case x.from.IsValid():
		run = run || x.from != k
	case x.old:
		x.from = k
	default:
		x.from = k
		if !s.charge(k, x.size) {
			s.remove(e.SHA256)
			s.refused++
			if e.Data["saved"] == true {
				e.Data = maps.Clone(e.Data)
				e.Data["saved"] = false
			}
			return
		}
	}
	if run && !x.worth {
		x.worth = true
		_ = os.Chmod(filepath.Join(s.Dir, e.SHA256), worth) //nolint:gosec // still nobody may write or run it
	}
}

// charge takes n bytes of what k may bring today. The caller holds the lock.
func (s *Store) charge(k netip.Prefix, n int64) bool {
	if d := time.Now().UTC().Format(time.DateOnly); d != s.day {
		s.day, s.shares = d, map[netip.Prefix]*share{}
	}
	x := s.shares[k]
	if x == nil {
		if len(s.shares) >= 100_000 {
			return false
		}
		x = &share{}
		s.shares[k] = x
	}
	// A quota for a small disk is shared the same way.
	if x.files >= dayFiles || x.bytes+n > max(min(dayBytes, or(s.Quota, 2<<30)/8), or(s.MaxFile, 16<<20)) {
		return false
	}
	x.files++
	x.bytes += n
	return true
}

// fit makes room for n bytes, at the cost of samples that are worth less: the large ones that one source had and nobody
// ran, the oldest first, then the small ones, and last those worth keeping, which a full disk does not cost. The caller
// holds the lock.
func (s *Store) fit(n int64) bool {
	quota := or(s.Quota, 2<<30)
	over, many, short := s.used+n-quota, len(s.kept)+1-maxFiles, s.short(n)
	if over <= 0 && many <= 0 && short <= 0 {
		return true
	}
	if n > quota {
		return false
	}
	least := s.used
	for _, x := range s.kept {
		if x.worth {
			least -= x.size
		}
	}
	if short > least { // something else fills the disk
		return false
	}
	// With some to spare, so that this is rare.
	if over > 0 {
		over += quota / 20
	}
	if many > 0 {
		many += maxFiles / 20
	}
	if short > 0 {
		short += MinFree / 32
	}
	for _, sum := range slices.SortedFunc(maps.Keys(s.kept), func(a, b string) int {
		x, y := s.kept[a], s.kept[b]
		return cmp.Or(no(x.worth)-no(y.worth), no(x.size < large)-no(y.size < large), x.at.Compare(y.at))
	}) {
		x := s.kept[sum]
		if over <= 0 && many <= 0 && (short <= 0 || x.worth) || !s.remove(sum) {
			break
		}
		over, many, short = over-x.size, many-1, short-x.size
	}
	return s.used+n <= quota && s.short(n) <= 0
}

func no(b bool) int {
	if b {
		return 1
	}
	return 0
}

// remove deletes a sample, or notes that somebody else has. The caller holds the lock.
func (s *Store) remove(sum string) bool {
	if err := os.Remove(filepath.Join(s.Dir, sum)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	s.used -= s.kept[sum].size
	delete(s.kept, sum)
	return true
}

// Forget removes samples that were last brought before a time.
func (s *Store) Forget(before time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Dir == "" || s.ready() != nil {
		return
	}
	for sum, x := range s.kept {
		if x.at.Before(before) {
			s.remove(sum)
		}
	}
}

// Refused returns how many samples were not kept for want of room, or because their source had had its share.
func (s *Store) Refused() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refused
}

// ready makes the directory and counts what is in it, the first time. The caller holds the lock.
func (s *Store) ready() error {
	if s.init {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	l, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	s.kept = make(map[string]*sample, len(l))
	for _, d := range l {
		if strings.HasPrefix(d.Name(), partial) { // it was arriving when the last process ended
			_ = os.Remove(filepath.Join(s.Dir, d.Name()))
		} else if i, err := d.Info(); err == nil && i.Size() == 0 { // what a power cut left of it
			_ = os.Remove(filepath.Join(s.Dir, d.Name()))
		} else if err == nil && i.Mode().IsRegular() {
			s.used += i.Size()
			s.kept[d.Name()] = &sample{size: i.Size(), at: i.ModTime(), old: true, worth: i.Mode().Perm() == worth}
		}
	}
	s.init = true
	return nil
}

// short is how much the disk lacks to take n bytes more. The caller holds the lock.
func (s *Store) short(n int64) int64 {
	free := s.free
	if free == nil {
		free = Free
	}
	left, err := free(s.Dir)
	if err != nil { // a disk that cannot be asked is no reason to lose samples: the quota holds
		return 0
	}
	return MinFree + Spare + n - int64(min(left, 1<<62)) //nolint:gosec // it fits now
}

func or(v, d int64) int64 {
	if v == 0 {
		return d
	}
	return v
}

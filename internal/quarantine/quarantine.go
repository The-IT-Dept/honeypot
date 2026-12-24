// Package quarantine keeps the files attackers leave, named by their SHA-256. They are written without execute bits,
// under a total quota and only while the disk has room, and nothing here ever opens, unpacks or runs one. When there is
// no room, what is worth least goes first.
package quarantine

import (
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

	big     sync.Mutex // one large sample at a time: hundreds that end at once would take the processor from everybody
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

// Free is the space left on the disk that dir is on.
func Free(dir string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return s.Bavail * uint64(s.Bsize), nil //nolint:unconvert // its type differs between systems
}

// Put stores b if there is room and returns its hash. saved is false when it was only hashed. The event that tells of
// the sample goes to Note, which says whose it is.
func (s *Store) Put(b []byte) (sum string, saved bool) {
	if s != nil && len(b) > step {
		s.big.Lock()
		defer s.big.Unlock()
	}
	sum = digest(b)
	if s == nil || s.Dir == "" || len(b) == 0 {
		return sum, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready() != nil {
		return sum, false
	}
	p, n := filepath.Join(s.Dir, sum), int64(len(b))
	if _, err := os.Lstat(p); err == nil {
		s.again(sum)
		return sum, true
	}
	if n > or(s.MaxFile, 16<<20) || !s.fit(n) {
		s.refused++
		return sum, false
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400) //nolint:gosec // the name is a hash
	if err != nil {
		return sum, false
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(p)
		return sum, false
	}
	s.used += n
	s.add(sum, n)
	return sum, true
}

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

// add begins the record of a sample that is counted already. The caller holds the lock.
func (s *Store) add(sum string, n int64) {
	delete(s.kept, sum)
	s.kept[sum] = &sample{size: n, at: time.Now()}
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
		} else if i, err := d.Info(); err == nil && i.Mode().IsRegular() {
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

package wire

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

const (
	maxSources = 256
	perSource  = 1 << 20
	allSources = 128 << 20 // for every service's state together
)

var stored atomic.Int64

// Quota is what one source has stored in one service. Add is safe for concurrent use.
type Quota struct {
	mu   sync.Mutex
	n    int64
	gone bool
}

// Add takes d more bytes, or gives back -d. It reports false, and takes nothing, when there is no room.
func (q *Quota) Add(d int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := int64(d)
	if q.gone {
		return n <= 0
	}
	if n > 0 && (q.n+n > perSource || stored.Load()+n > allSources) {
		return false
	}
	n = max(n, -q.n)
	q.n += n
	stored.Add(n)
	return true
}

func (q *Quota) drop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	stored.Add(-q.n)
	q.n, q.gone = 0, true
}

// Sources keeps a T for each source address, so that what an attacker did is still there when they come back. The least
// recently seen is forgotten when there are too many.
type Sources[T any] struct {
	New func(q *Quota) T
	mu  sync.Mutex
	m   map[string]*source[T]
}

type source[T any] struct {
	v    T
	q    Quota
	used time.Time
}

// For returns the state of the source at a.
func (s *Sources[T]) For(a netip.Addr) T {
	key := shell.HomeKey(a)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.m[key]; e != nil {
		e.used = time.Now()
		return e.v
	}
	if s.m == nil {
		s.m = map[string]*source[T]{}
	}
	if len(s.m) >= maxSources {
		var old string
		for k, e := range s.m {
			if old == "" || e.used.Before(s.m[old].used) {
				old = k
			}
		}
		s.m[old].q.drop()
		delete(s.m, old)
	}
	e := &source[T]{used: time.Now()}
	e.v = s.New(&e.q)
	s.m[key] = e
	return e.v
}

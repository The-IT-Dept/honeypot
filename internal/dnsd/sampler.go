package dnsd

import (
	"net/netip"
	"sync"
	"time"
)

// sampler keeps one source from filling the log: its first queries each minute are recorded, then one in a hundred.
type sampler struct {
	mu    sync.Mutex
	since time.Time
	seen  map[netip.Prefix]int
	rest  int // queries from sources there was no room to count
}

const (
	always  = 20
	oneIn   = 100
	sources = 10_000
)

// keep returns how many queries the one now seen stands for in the log: 1, oneIn, or 0 if it is not to be recorded.
func (s *sampler) keep(src netip.Prefix) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := time.Now(); now.Sub(s.since) > time.Minute || s.seen == nil {
		s.since, s.seen, s.rest = now, map[netip.Prefix]int{}, 0
	}
	n, known := s.seen[src]
	if !known && len(s.seen) >= sources {
		s.rest++
		n = always + s.rest
	} else {
		n++
		s.seen[src] = n
	}
	switch {
	case n <= always:
		return 1
	case (n-always)%oneIn == 0:
		return oneIn
	}
	return 0
}

package dnsd

import (
	"net/netip"
	"sync"
	"time"
)

// sampler keeps one source from filling the log: its first queries each minute are recorded, then one in a hundred, which
// says how many it stands for.
type sampler struct {
	mu    sync.Mutex
	since time.Time
	seen  map[netip.Prefix]*tally
	rest  tally // of the sources there was no room to count
}

type tally struct {
	n    int // this minute
	owed int // that no record stands for yet
}

const (
	always  = 20
	oneIn   = 100
	sources = 10_000
)

// keep returns how many queries the one now seen stands for in the log, or 0 if it is not to be recorded. It is weight of
// them itself: 0 if the runner has it stand for none.
func (s *sampler) keep(src netip.Prefix, weight int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := time.Now(); now.Sub(s.since) > time.Minute || s.seen == nil {
		last := s.seen
		s.since, s.seen, s.rest.n = now, map[netip.Prefix]*tally{}, 0
		for k, t := range last {
			if t.n > 0 && t.owed > 0 { // its next record is for these too
				s.seen[k] = &tally{owed: t.owed}
			}
		}
	}
	t := s.seen[src]
	switch {
	case t != nil:
	case len(s.seen) >= sources:
		t = &s.rest
		t.n = max(t.n, always)
	default:
		t = &tally{}
		s.seen[src] = t
	}
	t.n++
	t.owed += weight
	if weight == 0 || t.n > always && t.owed < oneIn {
		return 0
	}
	n := t.owed
	t.owed = 0
	return n
}

package store

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// shares counts what each source has had written today, so that one that never stops does not push everybody else's
// events out of the log.
type shares struct {
	mu   sync.Mutex
	day  string
	m    map[netip.Prefix]*had
	left uint64
}

type had struct {
	bytes    int64
	after    int            // events since it had its share
	sessions map[string]int // the events of those that began since then
}

const (
	share   = 200 << 20
	oneIn   = 100     // events of a source that has had its share are written once in this many
	maxSeen = 100_000 // sources told apart
	first   = 50      // events of a session that are written all the same, for they say who came and what for
)

// of returns k's record. The caller holds the lock.
func (s *shares) of(a netip.Addr) *had {
	if d := time.Now().UTC().Format(day); d != s.day {
		s.day, s.m = d, map[netip.Prefix]*had{}
	}
	k := source.Wide(a)
	if s.m[k] == nil {
		if len(s.m) >= maxSeen {
			s.forget()
		}
		s.m[k] = &had{}
	}
	return s.m[k]
}

// forget makes room for new sources at the cost of the quarter that had least: they lose nothing by beginning again.
func (s *shares) forget() {
	sizes := make([]int64, 0, len(s.m))
	for _, h := range s.m {
		sizes = append(sizes, h.bytes)
	}
	slices.Sort(sizes)
	least := sizes[len(sizes)/4]
	for k, h := range s.m {
		if h.bytes <= least && len(s.m) > maxSeen*3/4 {
			delete(s.m, k)
		}
	}
}

// admit reports whether to write e, of whose source at most most bytes are written in a day, and as much again of what
// nobody would want to lose. An event that stands for others says so.
func (s *shares) admit(e *event.Event, most int64) bool {
	if !e.SrcIP.IsValid() {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.of(e.SrcIP)
	if h.bytes < most || h.bytes < 2*most && (e.Kind.Weighty() || e.Kind == event.Command || h.fresh(e.Session)) {
		return true
	}
	if h.after++; h.after%oneIn != 1 {
		s.left++
		return false
	}
	if e.Data = maps.Clone(e.Data); e.Data == nil { // the other sinks have the same map
		e.Data = map[string]any{}
	}
	n, _ := e.Data["sampled"].(int) // it may stand for others already
	e.Data["sampled"] = max(n, 1) * oneIn
	return true
}

// fresh reports whether e is one of the first events of its session, as far as is remembered.
func (h *had) fresh(session string) bool {
	if session == "" {
		return false
	}
	if h.sessions == nil || len(h.sessions) >= 1000 {
		h.sessions = map[string]int{}
	}
	h.sessions[session]++
	return h.sessions[session] <= first
}

// had is how many bytes a source has had today.
func (s *shares) had(a netip.Addr) int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.of(a).bytes }

func (s *shares) charge(a netip.Addr, n int64) {
	if a.IsValid() {
		s.mu.Lock()
		s.of(a).bytes += n
		s.mu.Unlock()
	}
}

func (s *shares) out() uint64 { s.mu.Lock(); defer s.mu.Unlock(); return s.left }

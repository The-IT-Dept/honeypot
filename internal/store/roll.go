package store

import (
	"container/heap"
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Roll counts all the sessions of a log that match, and keeps the latest. It holds a summary of those that may still go
// on, and no events, so that a log of any length can be read with it.
type Roll struct {
	filter Filter
	rank   int
	keep   int
	m      map[string]*rolled
	best   latest
	n      int
	now    time.Time // in the log
	swept  time.Time
}

type rolled struct {
	Session
	hit bool // an event of it matched the filter
}

// NewRoll keeps the latest n sessions of a rank or better, of which an event matches f.
func NewRoll(f Filter, rank, n int) *Roll {
	return &Roll{filter: f, rank: rank, keep: n, m: map[string]*rolled{}}
}

// Write implements event.Sink.
func (r *Roll) Write(e event.Event) {
	if e.Session == "" {
		return
	}
	if e.Time.After(r.now) {
		r.now = e.Time
	}
	if len(r.m) > 50_000 && r.now.Sub(r.swept) > time.Minute {
		r.swept = r.now
		r.sweep(false)
	}
	s := r.m[e.Session]
	if s == nil {
		s = &rolled{Session: *begin(&e)}
		r.m[e.Session] = s
	}
	s.take(&e)
	s.hit = s.hit || r.filter.Match(&e)
}

// sweep takes in the sessions that are over: closed for a while, since an event may come late, or silent for long.
func (r *Roll) sweep(all bool) {
	for id, s := range r.m {
		silent := r.now.Sub(s.Last)
		if !all && silent < time.Minute || !all && s.Open && silent < quiet {
			continue
		}
		delete(r.m, id)
		if !s.hit || s.Rank < r.rank {
			continue
		}
		r.n++
		if heap.Push(&r.best, &s.Session); len(r.best) > r.keep {
			heap.Pop(&r.best)
		}
	}
}

// Latest returns the sessions, latest first, and how many matched in all. Call it once, at the end.
func (r *Roll) Latest() (l []Session, n int) {
	r.sweep(true)
	for _, s := range r.best {
		l = append(l, *s)
	}
	slices.SortFunc(l, func(a, b Session) int { return b.Last.Compare(a.Last) })
	return l, r.n
}

type latest []*Session

func (h latest) Len() int           { return len(h) }
func (h latest) Less(i, j int) bool { return h[i].Last.Before(h[j].Last) }
func (h latest) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *latest) Push(x any)        { *h = append(*h, x.(*Session)) }
func (h *latest) Pop() any          { l := *h; s := l[len(l)-1]; *h = l[:len(l)-1]; return s }

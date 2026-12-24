package source

import (
	"net/netip"
	"sync"
	"time"
)

// Rate is a token bucket for each source, bounded in size. It is safe for concurrent use.
type Rate struct {
	per, burst float64
	mu         sync.Mutex
	m          map[netip.Prefix]*bucket
	swept      time.Time
}

type bucket struct {
	n    float64
	last time.Time
}

const maxBuckets = 100_000

// NewRate lets each source have burst at once and per a second after that.
func NewRate(per, burst float64) *Rate {
	return &Rate{per: per, burst: burst, m: map[netip.Prefix]*bucket{}, swept: time.Now()}
}

// find returns k's bucket, filled up to now, or nil when there are too many. The caller holds the lock.
func (r *Rate) find(k netip.Prefix, now time.Time) *bucket {
	full := time.Duration(r.burst / r.per * float64(time.Second))
	if now.Sub(r.swept) > time.Minute || len(r.m) > maxBuckets/2 && now.Sub(r.swept) > time.Second {
		r.swept = now
		for k, b := range r.m {
			if now.Sub(b.last) > full { // the same as a new one
				delete(r.m, k)
			}
		}
	}
	b := r.m[k]
	if b == nil {
		if len(r.m) >= maxBuckets { // a flood of forged sources: nobody new for now
			return nil
		}
		b = &bucket{n: r.burst, last: now}
		r.m[k] = b
	}
	b.n = min(r.burst, b.n+now.Sub(b.last).Seconds()*r.per)
	b.last = now
	return b
}

// Allow takes one, if there is one.
func (r *Rate) Allow(k netip.Prefix) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.find(k, time.Now())
	if b == nil || b.n < 1 {
		return false
	}
	b.n--
	return true
}

// Take takes n whether they are there or not, and says how long it will be until the source is out of debt: 0 if it is
// in none. The debt never grows past most.
func (r *Rate) Take(k netip.Prefix, n float64, most time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.find(k, time.Now())
	if b == nil {
		return most
	}
	b.n = max(b.n-n, -r.per*most.Seconds())
	if b.n >= 0 {
		return 0
	}
	return time.Duration(-b.n / r.per * float64(time.Second))
}

// Left says how much of its burst k has left: 1 for one that has taken nothing of late, and 0 or less for one that has
// taken it all.
func (r *Rate) Left(k netip.Prefix) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.find(k, time.Now()); b != nil {
		return b.n / r.burst
	}
	return 0
}

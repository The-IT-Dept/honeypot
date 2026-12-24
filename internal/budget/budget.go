// Package budget keeps attackers from filling the memory. Whoever holds what an attacker can make grow (shell
// variables, pipes, uploads, files kept in memory) charges it here first. There is a limit for one source and one for
// all together, and if the process grows past what it may have regardless, the biggest holder is told to stop. Turns does
// the same for the processor.
package budget

import (
	"context"
	"errors"
	"io"
	"math"
	"net/netip"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

var (
	// ErrSpent is what Charge returns when there is no room.
	ErrSpent = errors.New("memory budget spent")
	// ErrReclaimed is the cause of the end of the context of a holder that was told to stop.
	ErrReclaimed = errors.New("memory taken back")
)

// Options are the limits in bytes. What is zero follows the process's memory limit.
type Options struct {
	PerSource, Total int64
	Limit            int64 // of the process; past three quarters of it Watch acts
}

const (
	// unlimited is taken for the limit where GOMEMLIMIT says none: that of a machine with 1600 MB.
	unlimited = 1100 << 20
	// perWide is how many times a source's share the network round it may have: an IPv6 /48 holds 65536 sources, and all
	// of them can be one party.
	perWide = 3
	// giveWay is how long a charge waits for a holder that was told to stop to let go.
	giveWay = 2 * time.Second
)

// Account counts what is held. It is safe for concurrent use. A nil Account has no limits.
type Account struct {
	o     Options
	mu    sync.Mutex
	all   int64
	from  map[netip.Prefix]int64 // by source
	wide  map[netip.Prefix]int64 // by the network round it
	open  map[*Hold]struct{}
	freed chan struct{} // closed, and made anew, when something is given back
	turns *Turns
}

// Hold is what one conversation or command has charged.
type Hold struct {
	a          *Account
	from, wide netip.Prefix
	n          int64
	loose      atomic.Int64
	closed     bool
	stop       context.CancelCauseFunc
}

// New makes an Account. By default a source may hold a twenty-fifth of the memory limit and all of them a third: 44 MB
// and 370 MB of 1100 MB. The rest is for the honeypot itself, for the files attackers leave, and for garbage.
func New(o Options) *Account {
	if o.Limit == 0 {
		if o.Limit = debug.SetMemoryLimit(-1); o.Limit == math.MaxInt64 {
			o.Limit = unlimited
		}
	}
	if o.Total == 0 {
		o.Total = o.Limit / 3
	}
	if o.PerSource == 0 {
		o.PerSource = o.Limit / 25
	}
	return &Account{o: o, from: map[netip.Prefix]int64{}, wide: map[netip.Prefix]int64{}, open: map[*Hold]struct{}{}, freed: make(chan struct{}),
		turns: NewTurns(0, 0)}
}

// Turns is how the same sources share the processor.
func (a *Account) Turns() *Turns {
	if a == nil {
		return nil
	}
	return a.turns
}

type holdKey struct{}

// Open begins a holding for src, which From finds in the context it returns. The context ends when ctx does, or with
// ErrReclaimed as its cause when the memory is needed; then stop and close the holding. Close it in any case.
func (a *Account) Open(ctx context.Context, src netip.Addr) (context.Context, *Hold) {
	ctx, stop := context.WithCancelCause(ctx)
	h := &Hold{a: a, from: source.Of(src), wide: source.Wide(src), stop: stop}
	if a != nil {
		a.mu.Lock()
		a.open[h] = struct{}{}
		a.mu.Unlock()
	}
	return context.WithValue(ctx, holdKey{}, h), h
}

// From is the holding of whatever ctx was made for: the connection, or a command in it. It may be nil, which has no
// limits.
func From(ctx context.Context) *Hold { h, _ := ctx.Value(holdKey{}).(*Hold); return h }

// Account is what h charges to, for a holding of something that h's owner starts.
func (h *Hold) Account() *Account {
	if h == nil {
		return nil
	}
	return h.a
}

// Charge takes n bytes, or nothing and returns ErrSpent. Call it before allocating. When everything is taken it makes
// room at the cost of whoever has most, if this source has less than its even share, and waits a moment for that: do not
// hold a lock that others need.
func (h *Hold) Charge(n int64) error {
	if h == nil || h.a == nil || n == 0 {
		return nil
	}
	a := h.a
	var end <-chan time.Time
	a.mu.Lock()
	defer a.mu.Unlock()
	for {
		if n < 0 || h.closed || n > a.o.PerSource-a.from[h.from] || n > perWide*a.o.PerSource-a.wide[h.wide] {
			return ErrSpent
		}
		if n <= a.o.Total-a.all {
			break
		}
		parties := int64(len(a.wide))
		if a.wide[h.wide] == 0 {
			parties++
		}
		if a.wide[h.wide]+n > a.o.Total/parties {
			return ErrSpent
		}
		if end == nil {
			t := time.NewTimer(giveWay)
			defer t.Stop()
			end = t.C
		}
		a.reclaim(func(h *Hold) int64 { return h.n })
		freed := a.freed
		a.mu.Unlock()
		select {
		case <-freed:
			a.mu.Lock()
		case <-end:
			a.mu.Lock()
			return ErrSpent
		}
	}
	h.n += n
	a.all += n
	a.from[h.from] += n
	a.wide[h.wide] += n
	return nil
}

// Loose notes bytes that were taken in without a charge. They do not count, but when memory is short whoever has taken
// in most is the first suspect.
func (h *Hold) Loose(n int64) {
	if h != nil {
		h.loose.Add(n)
	}
}

// Release gives n bytes back, but never more than were taken.
func (h *Hold) Release(n int64) {
	if h == nil || h.a == nil || n <= 0 {
		return
	}
	h.a.mu.Lock()
	h.a.release(h, n)
	h.a.mu.Unlock()
}

func (a *Account) release(h *Hold, n int64) {
	if n = min(n, h.n); n == 0 {
		return
	}
	h.n -= n
	a.all -= n
	if a.from[h.from] -= n; a.from[h.from] <= 0 {
		delete(a.from, h.from)
	}
	if a.wide[h.wide] -= n; a.wide[h.wide] <= 0 {
		delete(a.wide, h.wide)
	}
	close(a.freed)
	a.freed = make(chan struct{})
}

// Close gives everything back and ends the context.
func (h *Hold) Close() {
	if h == nil {
		return
	}
	h.stop(context.Canceled)
	if a := h.a; a != nil {
		a.mu.Lock()
		a.release(h, h.n)
		h.closed = true
		delete(a.open, h)
		a.mu.Unlock()
	}
}

// ReadAll reads r to its end, at most most bytes of it, charging them as they come. With ErrSpent it returns what there
// was room for. The bytes stay charged: release len(b) when they are done with, or close the holding.
func (h *Hold) ReadAll(r io.Reader, most int64) (b []byte, err error) {
	for int64(len(b)) < most {
		if len(b) == cap(b) {
			size := min(max(2*int64(cap(b)), 4<<10), most)
			if err := h.Charge(size - int64(cap(b))); err != nil {
				return b, err
			}
			grown := make([]byte, len(b), size)
			copy(grown, b)
			b = grown
		}
		n, err := r.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if err != nil {
			h.Release(int64(cap(b) - len(b)))
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return b, err
		}
	}
	return b, nil
}

// Used is what src holds, and what everybody does.
func (a *Account) Used(src netip.Addr) (one, all int64) {
	if a == nil {
		return 0, 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.from[source.Of(src)], a.all
}

// Watch looks at the memory of the process until ctx ends, and stops the biggest holder when it nears the limit. The
// account cannot know of everything, so this is what is left when it was wrong. told, if given, hears of each.
func (a *Account) Watch(ctx context.Context, told func(from netip.Prefix, held int64)) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for quiet := 0; ; {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if quiet > 0 { // what was stopped last needs a moment to let go
			if quiet--; quiet > 0 {
				continue
			}
			runtime.GC() // or its memory would still count, and the next would be stopped for it
		}
		if inUse() < a.o.Limit/4*3 {
			continue
		}
		if from, n := a.Reclaim(); n > 0 {
			quiet = 2
			if told != nil {
				told(from, n)
			}
		}
	}
}

// Reclaim ends the context of the largest holding of the source that holds most, and says how much that was: 0 if there
// is nothing to end. What was taken in without a charge counts here.
func (a *Account) Reclaim() (from netip.Prefix, held int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reclaim(func(h *Hold) int64 { return h.n + h.loose.Load() })
}

func (a *Account) reclaim(size func(*Hold) int64) (from netip.Prefix, held int64) {
	sum := map[netip.Prefix]int64{}
	for h := range a.open {
		sum[h.wide] += size(h)
	}
	most := int64(0)
	for k, n := range sum {
		if n > most {
			from, most = k, n
		}
	}
	var big *Hold
	for h := range a.open {
		if n := size(h); h.wide == from && n > held {
			big, held = h, n
		}
	}
	if big == nil {
		return from, 0
	}
	big.stop(ErrReclaimed)
	delete(a.open, big) // so that the next one is another; its bytes count until it is closed
	return big.from, held
}

// inUse is what the process cannot do without: the objects that the last collection found alive, and all that is not
// heap. Garbage does not count, since the runtime clears it away before it reaches the limit.
func inUse() int64 {
	s := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/heap/free:bytes"}, {Name: "/memory/classes/heap/unused:bytes"}}
	metrics.Read(s)
	n := int64(0)
	for i, x := range s {
		v := int64(x.Value.Uint64()) //nolint:gosec // far below the limit of an int64
		if i > 1 {
			v = -v
		}
		n += v
	}
	return n
}

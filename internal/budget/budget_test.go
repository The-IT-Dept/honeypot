package budget

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var (
	one = netip.MustParseAddr("198.51.100.7")
	two = netip.MustParseAddr("198.51.100.8")
)

func TestLimits(t *testing.T) {
	a := New(Options{PerSource: 100, Total: 150})
	_, x := a.Open(t.Context(), one)
	_, y := a.Open(t.Context(), one)
	_, z := a.Open(t.Context(), two)
	if x.Charge(60) != nil || !errors.Is(y.Charge(41), ErrSpent) || y.Charge(40) != nil {
		t.Error("one source")
	}
	if z.Charge(51) == nil || z.Charge(50) != nil || z.Charge(1) == nil {
		t.Error("in total")
	}
	if x.Charge(-1) == nil || x.Charge(1<<62) == nil {
		t.Error("nonsense was charged")
	}
	x.Release(1 << 40) // no more than was taken
	if n, all := a.Used(one); n != 40 || all != 90 {
		t.Errorf("%d of %d", n, all)
	}
	y.Close()
	y.Close()
	z.Close()
	if n, all := a.Used(one); n != 0 || all != 0 || len(a.from) != 0 || y.Charge(1) == nil {
		t.Errorf("%d of %d are left", n, all)
	}
}

// When everything is taken, a source with less than its even share gets room at the cost of the biggest.
func TestTheBiggestGivesWay(t *testing.T) {
	a := New(Options{PerSource: 100, Total: 100})
	big, g := a.Open(t.Context(), one)
	_, h := a.Open(t.Context(), two)
	defer h.Close()
	if g.Charge(100) != nil {
		t.Fatal("no room")
	}
	context.AfterFunc(big, g.Close)
	if err := h.Charge(51); !errors.Is(err, ErrSpent) || big.Err() != nil {
		t.Errorf("more than an even share: %v, %v", err, big.Err())
	}
	if err := h.Charge(40); err != nil || !errors.Is(context.Cause(big), ErrReclaimed) {
		t.Errorf("%v, %v", err, context.Cause(big))
	}
	if n, all := a.Used(two); n != 40 || all != 40 {
		t.Errorf("%d of %d", n, all)
	}
}

func TestOnePartyWithManyIPv6Networks(t *testing.T) {
	a := New(Options{PerSource: 100, Total: 1000})
	ok := 0
	for i := range byte(10) {
		_, h := a.Open(t.Context(), netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, 1, 0, i, 15: 1}))
		if h.Charge(100) == nil {
			ok++
		}
	}
	if ok != perWide {
		t.Errorf("a /48 has the shares of %d sources", ok)
	}
}

func TestReadAll(t *testing.T) {
	a := New(Options{PerSource: 100_000, Total: 1 << 20})
	ctx, h := a.Open(t.Context(), one)
	defer h.Close()
	if From(ctx) != h || From(t.Context()) != nil {
		t.Error("the context has another holding")
	}
	in := bytes.Repeat([]byte("abc"), 10_000)
	b, err := h.ReadAll(bytes.NewReader(in), 1<<20)
	if n, _ := a.Used(one); err != nil || !bytes.Equal(b, in) || n != int64(len(in)) {
		t.Errorf("%d bytes, %d charged, %v", len(b), n, err)
	}
	h.Release(int64(len(b)))
	if b, err := h.ReadAll(bytes.NewReader(in), 5000); err != nil || len(b) != 5000 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	h.Release(5000)
	if b, err := h.ReadAll(io.LimitReader(zero{}, 1<<30), 1<<30); !errors.Is(err, ErrSpent) || len(b) == 0 || len(b) > 100_000 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	var none *Hold
	if b, err := none.ReadAll(bytes.NewReader(in), 1<<20); err != nil || len(b) != len(in) {
		t.Errorf("without a limit: %d bytes, %v", len(b), err)
	}
}

type zero struct{}

func (zero) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestDefaultsFollowTheMemoryLimit(t *testing.T) {
	if a := New(Options{Limit: 1200 << 20}); a.o.PerSource != 48<<20 || a.o.Total != 400<<20 {
		t.Errorf("%+v", a.o)
	}
	if a := New(Options{}); a.o.Limit <= 0 || a.o.PerSource <= 0 {
		t.Errorf("%+v", a.o)
	}
}

func TestTheBiggestHolderIsStopped(t *testing.T) {
	a := New(Options{PerSource: 100, Total: 1000, Limit: 1}) // past any limit at once
	small, h := a.Open(t.Context(), one)
	defer h.Close()
	big, g := a.Open(t.Context(), two)
	defer g.Close()
	_, _ = h.Charge(5), g.Charge(20)
	g.Loose(30)
	ctx, stop := context.WithCancel(t.Context())
	var told []int64
	var wg sync.WaitGroup
	wg.Go(func() { a.Watch(ctx, func(_ netip.Prefix, n int64) { told = append(told, n) }) })
	select {
	case <-big.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("nobody was stopped")
	}
	if !errors.Is(context.Cause(big), ErrReclaimed) || small.Err() != nil {
		t.Errorf("%v, %v", context.Cause(big), small.Err())
	}
	stop()
	wg.Wait()
	if len(told) != 1 || told[0] != 50 {
		t.Errorf("told of %v", told)
	}
}

// What is alive counts, and what is garbage does not.
func TestInUse(t *testing.T) {
	before := inUse()
	for range 50 {
		_ = make([]byte, 1<<20)
	}
	if n := inUse() - before; before <= 0 || n > 40<<20 {
		t.Errorf("%d, and %d of garbage", before, n)
	}
}

func TestNone(t *testing.T) {
	var a *Account
	ctx, h := a.Open(t.Context(), one)
	if h.Charge(1<<60) != nil {
		t.Error("a limit")
	}
	h.Release(1)
	if h.Close(); ctx.Err() == nil {
		t.Error("the context goes on")
	}
}

package budget

import (
	"context"
	"errors"
	"net/netip"
	"runtime/debug"
	"testing"
	"time"
)

// What everybody may hold is, in all, what may be alive.
func TestTheSharesFit(t *testing.T) {
	const itself = 22 // see Share
	if n := itself + Programs + Files + Boxes + States; n != 75 {
		t.Errorf("%d hundredths of the limit may be alive", n)
	}
	l := newLedger(1000<<20, nil)
	if l.most > 750<<20 || l.most < 749<<20 {
		t.Errorf("the ledger lets %d be alive", l.most)
	}
}

func TestPress(t *testing.T) {
	defer near.Store(false)
	was := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(was)
	const mb = 1 << 20
	var idle, hard []int64
	var told []Pressed
	p := &Press{Idle: func(n int64) int64 { idle = append(idle, n/mb); return 0 }, Hard: func(n int64) int64 { hard = append(hard, n/mb); return 0 }, Told: func(s Pressed) { told = append(told, s) }}
	now := time.Now()
	look := func(after time.Duration, s sight) {
		now = now.Add(after)
		s.live, s.used, s.most = s.live*mb, s.used*mb, s.most*mb
		p.look(now, 1000*mb, s)
	}
	expect := func(what string, i, h, n int, short bool) {
		t.Helper()
		if len(idle) != i || len(hard) != h || len(told) != n || near.Load() != short {
			t.Errorf("%s: idle %v, hard %v, told %d times, short %v", what, idle, hard, len(told), near.Load())
		}
	}
	h, sess := New(Options{PerSource: 100 * mb, Total: 200 * mb}), netip.MustParseAddr("192.0.2.1")
	_, hold := h.Open(context.Background(), sess)
	defer hold.Close()

	look(0, sight{live: 400})
	expect("at rest", 0, 0, 0, false)
	look(3*time.Second, sight{live: 560})
	expect("half", 1, 0, 0, false)
	if idle[0] < 50 || idle[0] > 70 {
		t.Errorf("%d MB for 60 too many", idle[0])
	}
	look(3*time.Second, sight{live: 400, used: 850, most: 1000}) // the kernel's count is another
	expect("half by the kernel's count", 2, 0, 0, false)
	if err := hold.Charge(large); err != nil {
		t.Error(err)
	}
	look(3*time.Second, sight{live: 700})
	expect("near", 2, 1, 1, true)
	if err := hold.Charge(large); !errors.Is(err, ErrSpent) {
		t.Errorf("a large charge while memory is short: %v", err)
	}
	if err := hold.Charge(large / 4); err != nil {
		t.Error("a small one", err)
	}
	for range 4 {
		look(3*time.Second, sight{live: 640})
	}
	expect("still, but not all the time", 2, 1, 1, true)
	look(3*time.Second, sight{live: 640})
	expect("still, after a while", 2, 2, 1, true)
	look(3*time.Second, sight{live: 590})
	expect("over", 3, 2, 2, false)
	if !told[1].Over || told[0].Over {
		t.Error("told the wrong way round")
	}
	look(20*time.Second, sight{live: 300, used: 920, most: 1000})
	expect("near by the kernel's count, soon after", 3, 3, 2, true)
	look(3*time.Second, sight{live: 300, used: 500, most: 1000})
	expect("over again, without a word", 3, 3, 2, false)

	// Collections that take the processor are a sign too. Where there is room they get more of it, and not for ever.
	look(20*time.Second, sight{live: 450, gc: 0.4, used: 700, most: 1450})
	expect("once is nothing", 3, 3, 2, false)
	look(3*time.Second, sight{live: 450, gc: 0.4, used: 700, most: 1450})
	expect("twice", 3, 4, 2, true)
	for range 20 {
		look(3*time.Second, sight{live: 450, gc: 0.4, used: 700, most: 1450})
	}
	if n := debug.SetMemoryLimit(-1) / mb; n != 1200 {
		t.Errorf("the limit is %d MB then", n)
	}
	look(3*time.Second, sight{live: 450, used: 700, most: 1450})
	if n := debug.SetMemoryLimit(-1) / mb; n != 1000 || near.Load() {
		t.Errorf("and %d MB after", n)
	}
}

// The numbers of the runtime are what they are taken for.
func TestPressSees(t *testing.T) {
	p := &Press{Kernel: func() (int64, int64) { return 1, 2 }}
	p.see()
	block := make([]byte, 100<<20)
	for i := range block {
		block[i] = 1
	}
	before := p.see()
	debug.FreeOSMemory()
	s := p.see()
	if s.live < 100<<20 || s.live > 400<<20 || s.idle < 0 || s.gc < 0 || s.gc > 1 || s.used != 1 || s.most != 2 || before.live > s.live+50<<20 {
		t.Errorf("%+v", s)
	}
	block[0]++

	// On a slow core a collection takes longer than the time between two looks, which is no reason to think that it is over.
	p.gc, p.since = 0.5, 0
	if s := p.see(); s.gc != 0.5 {
		t.Errorf("%v of the processor for collections, until the next is over", s.gc)
	}
	for range maxStale {
		s = p.see()
	}
	if s.gc != 0 {
		t.Errorf("%v though there has been none for long", s.gc)
	}
}

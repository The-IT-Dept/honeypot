package pace

import (
	"net/netip"
	"testing"
	"time"
)

// clock is time that passes only when somebody waits.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func test(o Options) (*Pace, *clock) {
	c := &clock{time.Unix(1e9, 0)}
	p := New(o)
	p.now = c.now
	return p, c
}

func from(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// send has some connections of one source each send n bytes in turns, and says how long that took.
func send(p *Pace, c *clock, who netip.Prefix, conns int, n int64) time.Duration {
	const piece = 16 << 10
	start := c.t
	at := make([]time.Time, conns)
	for sent := int64(0); sent < n; sent += piece {
		first := 0
		for i := range at {
			if at[i].Before(at[first]) {
				first = i
			}
		}
		if at[first].After(c.t) {
			c.t = at[first]
		}
		at[first] = c.t.Add(p.Take(who, piece, false))
	}
	return c.t.Sub(start)
}

func TestTheFirstBytesAreFastAndThenItFalls(t *testing.T) {
	p, c := test(Options{Fast: 9 << 20, Source: 1 << 20, Total: 4 << 20, SourceDay: 100 << 30, TotalDay: 200 << 30})
	a := from("192.0.2.1/32")
	if d := send(p, c, a, 1, 8<<20); d != 0 {
		t.Errorf("the first 8 MB took %v", d)
	}
	last := time.Duration(0)
	for i := range 6 { // each piece takes longer than the one before, and none much longer
		d := send(p, c, a, 1, 8<<20)
		if d <= last || i > 0 && d > 3*last {
			t.Errorf("piece %d took %v after %v", i, d, last)
		}
		last = d
	}
	send(p, c, a, 1, 64<<20)
	if d := send(p, c, a, 1, 64<<20); d < 64*time.Second || d > 107*time.Second {
		t.Errorf("64 MB at no more than 1 MB/s took %v", d)
	}
	c.t = c.t.Add(5 * time.Hour)
	if d := send(p, c, a, 1, 7<<20); d != 0 {
		t.Errorf("after five hours the first bytes took %v", d)
	}
}

func TestConnectionsOfASourceShareItsRate(t *testing.T) {
	o := Options{Fast: 1 << 20, Source: 1 << 20, Total: 64 << 20}
	p, c := test(o)
	one := send(p, c, from("192.0.2.1/32"), 1, 128<<20)
	p, c = test(o)
	many := send(p, c, from("192.0.2.1/32"), 16, 128<<20)
	if many < one*9/10 || many > one*11/10 {
		t.Errorf("one connection took %v and sixteen %v", one, many)
	}
}

func TestSourcesShareTheTotal(t *testing.T) {
	p, c := test(Options{Fast: 1 << 20, Source: 4 << 20, Total: 4 << 20})
	who := []netip.Prefix{from("192.0.2.1/32"), from("192.0.2.2/32"), from("192.0.2.3/32"), from("192.0.2.4/32")}
	at, sent := make([]time.Time, len(who)), make([]int64, len(who))
	end := c.t.Add(5 * time.Minute)
	for c.t.Before(end) {
		first := 0
		for i := range at {
			if at[i].Before(at[first]) {
				first = i
			}
		}
		if at[first].After(c.t) {
			c.t = at[first]
		}
		at[first] = c.t.Add(p.Take(who[first], 16<<10, false))
		sent[first] += 16 << 10
	}
	total := int64(0)
	for i, n := range sent {
		total += n
		if n < sent[0]*8/10 || n > sent[0]*12/10 {
			t.Errorf("source %d got %d bytes and the first %d", i, n, sent[0])
		}
	}
	if rate := float64(total) / 300; rate > 5.5*(1<<20) {
		t.Errorf("all together got %.0f bytes a second", rate)
	}
}

// A day's budget is spread over the day, and what comes after it still moves.
func TestTheBudgetOfADay(t *testing.T) {
	o := Options{Fast: 1 << 20, Source: 4 << 20, Total: 8 << 20, SourceDay: 1 << 30, TotalDay: 2 << 30}
	p, c := test(o)
	a := from("192.0.2.1/32")
	first := send(p, c, a, 4, o.SourceDay)
	if first > 6*time.Hour {
		t.Errorf("the budget itself took %v", first)
	}
	if d := send(p, c, a, 4, o.SourceDay/2); d < 10*time.Hour || d > 14*time.Hour {
		t.Errorf("half as much again took %v", d)
	}
	if d := p.Take(a, 16<<10, true); d != 0 {
		t.Errorf("a line of text had to wait %v", d)
	}
	longest := time.Duration(0)
	for range 16 {
		longest = max(longest, p.Take(a, 16<<10, false))
	}
	if longest > time.Minute {
		t.Errorf("one of sixteen connections would wait %v for its next piece", longest)
	}
}

func TestNobodyIsRefusedWhenThereAreTooMany(t *testing.T) {
	p, _ := test(Options{Fast: 1 << 20})
	for i := range maxLanes + 100 {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		p.Take(netip.PrefixFrom(a, 32), 2<<20, false)
	}
	if n := len(p.from); n > maxLanes+1 {
		t.Errorf("%d sources are held", n)
	}
	var none *Pace
	if none.Take(netip.Prefix{}, 1, false) != 0 || none.Sent() != 0 {
		t.Error("a nil pace held somebody back")
	}
}

// Hundreds of short connections are no way round the pace, and those who talk between big files need not wait.
func TestShortConnectionsArePacedToo(t *testing.T) {
	p, c := test(Options{Source: 3_000_000, Total: 6_000_000})
	a := from("192.0.2.1/32")
	send(p, c, a, 8, 200<<20)
	free := 0
	for range 600 { // a minute of ten new ones a second
		c.t = c.t.Add(time.Second / 10)
		for f := p.Flow(a); f.ready(piece); free += piece {
		}
	}
	if free > easySource+60*60_000 {
		t.Errorf("%d bytes went round it in a minute", free)
	}
	f := p.Flow(from("192.0.2.2/32"))
	if !f.ready(piece) {
		t.Error("somebody else has to wait for it")
	}
}

// However many sources there are, no more goes out than the owner has said, but for a burst at the beginning.
func TestManySourcesArePaced(t *testing.T) {
	o := Options{Source: 3_000_000, Total: 6_000_000}
	p, c := test(o)
	type conn struct {
		at time.Time
		f  *Flow
	}
	all := make([]conn, 1000)
	for i := range all {
		all[i] = conn{c.t, p.Flow(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32))}
	}
	run := func(d time.Duration) float64 {
		had := p.sent
		for end := c.t.Add(d); c.t.Before(end); c.t = c.t.Add(100 * time.Millisecond) {
			for i := range all {
				for !all[i].at.After(c.t) {
					at := c.t.Add(p.Take(all[i].f.from, piece, all[i].f.ready(piece)))
					if at.Equal(c.t) {
						at = at.Add(time.Millisecond) // what the network takes
					}
					all[i].at = at
				}
			}
		}
		return float64(p.sent-had) / d.Seconds()
	}
	run(time.Minute)
	if rate := run(time.Minute); rate > 1.2*float64(o.Total) {
		t.Errorf("a thousand sources get %.0f bytes a second", rate)
	}
	if got := p.sent; got > 1_200_000_000 {
		t.Errorf("they got %d bytes in two minutes", got)
	}
}

func TestTheRateIsNotEven(t *testing.T) {
	low, high := 1.0, 0.0
	now := time.Unix(1e9, 0)
	last := wobble(7, now)
	for range 40_000 {
		now = now.Add(100 * time.Millisecond)
		v := wobble(7, now)
		if v < 0.59 || v > 1 || v-last > 0.03 || last-v > 0.03 {
			t.Fatalf("%.3f after %.3f", v, last)
		}
		low, high, last = min(low, v), max(high, v), v
	}
	if high-low < 0.15 {
		t.Errorf("between %.2f and %.2f", low, high)
	}
	if a, b := New(Options{Seed: 1}), New(Options{Seed: 2}); a.o.Fast == b.o.Fast || wobble(1, now) == wobble(2, now) {
		t.Error("two machines slow down at the same byte, or alike")
	}
}

// A thief who has used up the day's bytes leaves some for others to look round with.
func TestAVisitorAfterTheThief(t *testing.T) {
	p, c := test(Options{SourceDay: 1 << 30, TotalDay: 1 << 30})
	send(p, c, from("192.0.2.1/32"), 16, 1<<30)
	f := p.Flow(from("192.0.2.2/32"))
	for i := range 3 {
		if !f.ready(piece) {
			t.Fatalf("piece %d of a login has to wait", i)
		}
	}
}

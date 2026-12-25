package cc

import (
	_ "embed"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// CUDA is what a program for a GPU has before its own text, once nvcc has made C of it. The kernels run here, one thread
// after the other; the card is told what the program has of it.
//
//go:embed lib/cuda.h
var CUDA string

// cards is what a program has of the GPUs, by the numbers that CUDA shows it.
type cards struct {
	seen  []int // which they are on the machine
	until [mostCards]time.Time
	held  [mostCards]int64 // bytes; -1 for one without a context
}

const mostCards = 16

func (t *thread) cards() *cards {
	m := t.m
	if m.cards == nil {
		seen := box.Visible(m.os.Sh)
		m.cards = &cards{seen: seen[:min(len(seen), mostCards)]}
		for i := range m.cards.held {
			m.cards.held[i] = -1
		}
	}
	return m.cards
}

// tell says to the machine what the program has.
func (c *cards) tell(p *shell.Proc) {
	var l []shell.Grip
	now := time.Now()
	for i, n := range c.held {
		if n >= 0 {
			g := shell.Grip{GPU: c.seen[i], MiB: 516 + int(n>>20)}
			if c.until[i].After(now) {
				g.Load, g.From, g.Until = 100, now, c.until[i]
			}
			l = append(l, g)
		}
	}
	box.Hold(p, l)
}

func init() {
	def("__cudaAsk", func(t *thread, a []int64) int64 {
		c, m := t.cards(), t.m.os.Sh.Deps.Machine
		if a[1] == 0 {
			return int64(len(c.seen))
		}
		if a[0] < 0 || int(a[0]) >= len(c.seen) {
			return 0
		}
		x := world.AcceleratorOf(m)
		all := int64(m.GPUMemMiB-x.Kept) << 20
		switch a[1] {
		case 1:
			return all
		case 2:
			return max(0, all-int64(box.Cards(t.m.os.Sh, time.Now())[c.seen[a[0]]].MemUsedMiB)<<20)
		case 3:
			return int64(x.Units)
		case 4:
			return int64(x.Minor)
		case 5:
			return int64(x.MaxMHz)
		case 6:
			return int64(x.MemMHz)
		case 7:
			return world.Bus(m.GPUs[c.seen[a[0]]].BusID)
		case 8:
			return int64(x.BusBits)
		case 9:
			return int64(x.CacheMiB) << 20
		case 10:
			return int64(x.Host)
		}
		return int64(x.Memory)
	})
	def("__cudaText", func(t *thread, a []int64) int64 {
		c, m := t.cards(), t.m.os.Sh.Deps.Machine
		if a[0] < 0 || int(a[0]) >= len(c.seen) {
			return 0
		}
		s := m.GPUName + "\x00"
		if a[1] == 1 {
			s = string(world.UUIDBytes(m.GPUs[c.seen[a[0]]].UUID))
		}
		t.m.write(ptr(a[2]), []byte(s[:min(len(s), int(a[3]))]))
		return 0
	})
	def("__cudaHold", func(t *thread, a []int64) int64 {
		if c := t.cards(); a[0] >= 0 && int(a[0]) < len(c.seen) {
			c.held[a[0]] = a[1]
			c.tell(t.m.os.Sh)
		}
		return 0
	})
	def("__cudaRun", func(t *thread, a []int64) int64 {
		c := t.cards()
		if a[0] < 0 || int(a[0]) >= len(c.seen) {
			return 0
		}
		i, now := a[0], time.Now()
		busy := c.until[i].After(now)
		if !busy {
			c.until[i] = now
		}
		d := time.Duration(min(max(a[1], 0), int64(time.Minute)))
		c.until[i] = c.until[i].Add(d)
		if c.held[i] < 0 {
			c.held[i] = 0
			c.tell(t.m.os.Sh)
		} else if d > 20*time.Millisecond {
			c.tell(t.m.os.Sh)
		}
		if left := c.until[i].Sub(now); a[2] != 0 && left > 0 || left > 2*time.Second {
			t.nap(left)
		}
		return 0
	})
}

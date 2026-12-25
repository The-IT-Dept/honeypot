package telemetry

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

var start = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

func machines() map[string]*identity.Machine {
	m := map[string]*identity.Machine{}
	for _, model := range []string{"b200", "b300"} {
		m[model] = identity.New(identity.Seed("telemetry"), model, netip.MustParseAddr("203.0.113.10"), start)
	}
	return m
}

// A reading outside what the card can do, or one that never moves, gives the machine away.
func TestReadingsAreBelievable(t *testing.T) {
	for name, m := range machines() {
		moved := false
		first := Read(m, start)
		for i := range 400 {
			now := start.Add(time.Duration(i) * 17 * time.Second)
			l := Read(m, now)
			if !reflect.DeepEqual(l, Read(m, now)) {
				t.Fatalf("%s: two readings at one moment differ", name)
			}
			if len(l) != 8 {
				t.Fatalf("%s: %d GPUs", name, len(l))
			}
			for k, g := range l {
				if g.UtilPct < 0 || g.UtilPct > 100 || g.MemUsedMiB <= 0 || g.MemUsedMiB > m.GPUMemMiB || g.PowerW < 50 || g.PowerW > float64(m.GPUPowerW)*1.02 || g.TempC < 20 || g.TempC > 90 {
					t.Fatalf("%s: %v GPU %d: %+v", name, now, k, g)
				}
				moved = moved || g.PowerW != first[k].PowerW
			}
		}
		if !moved {
			t.Errorf("%s: the power never changes", name)
		}
		for _, g := range Idle(m, start) {
			if g.UtilPct != 0 || g.MemUsedMiB > 1000 {
				t.Errorf("%s: idle GPU %+v", name, g)
			}
		}
	}
}

func TestCountersOnlyGrow(t *testing.T) {
	for name, m := range machines() {
		var last int64
		var idle [2]int64
		for i := range 500 {
			now := start.Add(time.Duration(i) * 700 * time.Millisecond)
			if n := Counter(m, "rx", 1500, now); n < last {
				t.Fatalf("%s: a counter went from %d to %d", name, last, n)
			} else {
				last = n
			}
			for k, cpu := range []int{0, m.CPUs - 1} {
				u, s, id := CPUTicks(m, cpu, now)
				if u < 0 || s < 0 || id < idle[k] {
					t.Fatalf("%s: processor %d idle went from %d to %d", name, cpu, idle[k], id)
				}
				idle[k] = id
			}
		}
	}
}

func TestMemoryAddsUp(t *testing.T) {
	for name, m := range machines() {
		for i := range 200 {
			x := MemoryAt(m, start.Add(time.Duration(i)*13*time.Minute))
			if x.Free <= 0 || x.Used() <= 0 || x.Free+x.BuffCache() > x.Total || x.Available > x.Total || x.Available < x.Free {
				t.Fatalf("%s: %+v", name, x)
			}
		}
		if j := JobOf(m); !j.Start.After(m.Boot) || !j.Start.Before(start) || j.PID < 300 {
			t.Errorf("%s: job %+v, boot %v", name, j, m.Boot)
		}
	}
}

// Shortly after a start the longer averages are still low.
func TestLoadStartsFromNothing(t *testing.T) {
	m := machines()["b300"]
	l := LoadAt(m, m.Boot.Add(2*time.Minute))
	if l[0] < 2*l[1] || l[1] < 2*l[2] {
		t.Errorf("two minutes after the start the load is %.2f", l)
	}
}

// What two cards, or two installs, have in common must not follow from a formula: the memory's share of the time is no
// fixed part of the GPU's, the clocks move, and energy fits the power that was drawn.
func TestReadingsFollowNoFormula(t *testing.T) {
	ratios, clocks := map[int]bool{}, map[int]bool{}
	for i := range 20 {
		m := identity.New(identity.Seed{byte(i), 7}, "", netip.Addr{}, start)
		for k := range 6 {
			now := start.Add(time.Duration(k) * 41 * time.Second)
			for _, g := range Read(m, now) {
				ratios[100*g.MemUtilPct/max(1, g.UtilPct)], clocks[g.SMClockMHz] = true, true
				if g.SMClockMHz%15 != 0 || g.SMClockMHz < 1200 || g.SMClockMHz > 1965 || g.MemUtilPct > g.UtilPct {
					t.Fatalf("%+v", g)
				}
			}
		}
		for _, g := range Read(m, start)[:1] {
			mean := float64(Energy(m, g.Index, start.Add(time.Hour))-Energy(m, g.Index, start)) / 3600 / 1000
			if mean < 0.4*g.PowerW || mean > 2*g.PowerW {
				t.Errorf("GPU 0 draws %.0f W, and its counter grew by %.0f W for an hour", g.PowerW, mean)
			}
		}
	}
	if len(ratios) < 25 || len(clocks) < 12 {
		t.Errorf("%d ratios of memory to GPU use and %d clocks over 20 installs", len(ratios), len(clocks))
	}
}

// Two counters of an install keep no ratio, and one counter has another pace in each install.
func TestCountersHaveTheirOwnPace(t *testing.T) {
	rates := map[int64]bool{}
	for i := range 20 {
		m := identity.New(identity.Seed{byte(i), 9}, "", netip.Addr{}, start)
		now := start.Add(time.Hour)
		rates[Counter(m, "rx", 61000, now)/int64(now.Sub(m.Boot).Seconds())] = true
	}
	if len(rates) < 20 {
		t.Errorf("%d rates in 20 installs", len(rates))
	}
}

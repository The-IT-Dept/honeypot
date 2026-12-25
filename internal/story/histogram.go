package story

import (
	"math"
	"strconv"
)

// Histogram spreads n observations over buckets with the given upper bounds: below is how many there were up to each
// bound, sum what they add up to. Their values lie about mean, the wider the greater spread is (1 is what latencies
// have). The shape is the install's own and moves a little as n grows, so that no two readings are in proportion, while
// no bucket ever loses an observation.
func (s *Story) Histogram(label string, bounds []float64, mean, spread float64, n int64) (below []int64, sum float64) {
	if n <= 0 {
		return make([]int64, len(bounds)), 0
	}
	mu := math.Log(mean) - spread*spread/2
	mass := make([]float64, len(bounds)+1)
	last, total := 0.0, 0.0
	for i := range mass {
		at := 1.0
		if i < len(bounds) {
			at = 0.5 * math.Erfc((mu-math.Log(max(bounds[i], 1e-12)))/spread/math.Sqrt2)
		}
		mass[i] = max(0, at-last) * math.Pow(1.6, 2*s.unit("bucket/"+strconv.Itoa(i)+"/"+label)-1)
		last = at
		total += mass[i]
	}
	below = make([]int64, len(bounds))
	x, before, up := float64(n), int64(0), 0.0
	for i := range mass {
		mass[i] /= total
		up += mass[i]
		c := n
		if i < len(bounds) {
			sway := 0.0
			if next := mass[i+1] / total; next > 0 { // moves observations over the bound, fewer than come to either side of it
				for k, period := range []float64{41, 977, 23011, 610007} {
					f := 2 * math.Pi / (period * (0.5 + s.unit("tempo/"+strconv.Itoa(k)+label)))
					p := 2 * math.Pi * s.unit("sway/"+strconv.Itoa(k)+"/"+strconv.Itoa(i)+label)
					sway += 0.1 / f * (math.Sin(f*x+p) - math.Sin(p))
				}
				sway *= min(mass[i], next)
			}
			c = max(before, min(n, int64(up*x+sway+0.5)))
			below[i] = c
		}
		lo, hi := 0.0, 0.0
		if i > 0 {
			lo = bounds[i-1]
		}
		if hi = lo * 1.9; i < len(bounds) {
			hi = bounds[i]
		}
		sum += float64(c-before) * (lo + (hi-lo)*(0.3+0.4*s.unit("inside/"+strconv.Itoa(i)+label)))
		before = c
	}
	return below, sum
}

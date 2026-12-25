package story_test

import (
	"testing"
)

func TestHistogram(t *testing.T) {
	var bounds []float64
	for i := range 14 {
		bounds = append(bounds, 0.001*float64(int(1)<<i))
	}
	one, two := of(1), of(2)
	last, lastSum := make([]int64, len(bounds)), 0.0
	for n := int64(1); n < 40_000_000; n += 1 + n/3 {
		below, sum := one.Histogram("x", bounds, 0.2, 1, n)
		for i, v := range below {
			if v < last[i] || i > 0 && v < below[i-1] || v > n {
				t.Fatalf("after %d: bucket %d holds %d, had %d", n, i, v, last[i])
			}
		}
		if sum < lastSum || sum > float64(n) || n > 100 && sum < 0.05*float64(n) {
			t.Fatalf("after %d: the sum is %v, was %v", n, sum, lastSum)
		}
		last, lastSum = below, sum
	}
	a, _ := one.Histogram("x", bounds, 0.2, 1, 1_000_000)
	b, _ := two.Histogram("x", bounds, 0.2, 1, 1_000_000)
	c, _ := one.Histogram("x", bounds, 0.2, 1, 2_000_000)
	same := 0
	for i := range bounds {
		if a[i] > 1000 && a[i] == b[i] || a[i] > 1000 && a[i] < 999_000 && 2*a[i] == c[i] {
			same++
		}
	}
	if same > 0 {
		t.Errorf("%d buckets are in proportion", same)
	}
}

package httpx

import "testing"

func TestSpan(t *testing.T) {
	for h, want := range map[string][3]int64{"": {0, 100, 1}, "bytes=0-": {0, 100, 1}, "bytes=10-19": {10, 10, 1}, "bytes=90-500": {90, 10, 1}, "bytes=-7": {93, 7, 1}, "bytes=-700": {0, 100, 1},
		"bytes=100-": {0, 0, 0}, "bytes=5-2": {0, 100, 1}, "bytes=0-1,5-6": {0, 100, 1}, "lines=1-2": {0, 100, 1}, "bytes=x-": {0, 100, 1}} {
		from, n, ok := span(h, 100)
		if from != want[0] || n != want[1] || ok != (want[2] == 1) {
			t.Errorf("%q: %d, %d, %v", h, from, n, ok)
		}
	}
}

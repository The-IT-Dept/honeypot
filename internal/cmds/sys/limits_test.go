package sys

import (
	"runtime"
	"testing"
)

// TestDeepJSON has the programs that lay JSON out read what grows with the square of its depth.
func TestDeepJSON(t *testing.T) {
	b := newSeat(t)
	for script, want := range map[string]string{
		`printf '[%.0s' {1..9000} > /tmp/j; printf ']%.0s' {1..9000} >> /tmp/j; jq . /tmp/j; echo $?`:        "jq: parse error: Exceeds depth limit for parsing at line 1, column 257\n5\n",
		`printf '\n{"a":%.0s' {1..300} > /tmp/k; jq . < /tmp/k; echo $?`:                                     "jq: parse error: Exceeds depth limit for parsing at line 258, column 1\n5\n",
		`printf '[%.0s' {1..256} > /tmp/j; printf ']%.0s' {1..256} >> /tmp/j; jq . /tmp/j | wc -l`:           "511\n",
		`{ head -c 4000000 /dev/zero | tr '\0' '[' | jq .; echo ${PIPESTATUS[2]}; } 2>&1`:                    "jq: parse error: Exceeds depth limit for parsing at line 1, column 257\n5\n",
		`(printf '[%.0s' {1..250}; yes 1, | head -n 500000; echo 1; printf ']%.0s' {1..250}) | jq . | wc -l`: "0\n",
	} {
		if got := b.run(script); got != want {
			t.Errorf("%s: %q, want %q", script, got, want)
		}
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if m.Sys > 700<<20 {
		t.Errorf("it took %d MB", m.Sys>>20)
	}
}

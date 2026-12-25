package sys

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// TestDeepJSON has the programs that lay JSON out read what grows with the square of its depth.
func TestDeepJSON(t *testing.T) {
	b := newSeat(t)
	taken := func() uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.Sys - m.HeapReleased
	}
	debug.FreeOSMemory() // what the tests before this one left is not its doing
	before := taken()
	// The collector lets a heap double: with what the other tests keep it is to add no more than it would to a small one.
	defer debug.SetGCPercent(debug.SetGCPercent(int(min(100, 100*(100<<20)/(before+1)))))
	for script, want := range map[string]string{
		`printf '[%.0s' {1..9000} > /tmp/j; printf ']%.0s' {1..9000} >> /tmp/j; jq . /tmp/j; echo $?`:        "jq: parse error: Exceeds depth limit for parsing at line 1, column 257\n5\n",
		`printf '\n{"a":%.0s' {1..300} > /tmp/k; jq . < /tmp/k; echo $?`:                                     "jq: parse error: Exceeds depth limit for parsing at line 258, column 1\n5\n",
		`printf '[%.0s' {1..256} > /tmp/j; printf ']%.0s' {1..256} >> /tmp/j; jq . /tmp/j | wc -l`:           "511\n",
		`{ head -c 4000000 /dev/zero | tr '\0' '[' | jq .; echo ${PIPESTATUS[2]}; } 2>&1`:                    "jq: parse error: Exceeds depth limit for parsing at line 1, column 257\n5\n",
		`(printf '[%.0s' {1..250}; yes 1, | head -n 500000; echo 1; printf ']%.0s' {1..250}) | jq . | wc -l`: "500501\n",
	} {
		if raced.On && strings.Contains(script, "500000") {
			continue // it takes more of the processor than one line may
		}
		if got := b.run(script); got != want {
			t.Errorf("%s: %q, want %q", script, got, want)
		}
	}
	if after := taken(); after > before+300<<20 {
		t.Errorf("it took %d MB", (after-before)>>20)
	}
}

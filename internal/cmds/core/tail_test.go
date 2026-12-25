package core

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
)

// The end of a stream is the same whatever its length, and what came before it is not kept.
func TestTailKeepsTheEnd(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 3000 {
		var b strings.Builder
		for range r.IntN(12) {
			b.WriteString(strings.Repeat("x", r.IntN(3)) + strings.Repeat("\n", r.IntN(3)))
		}
		in, n := b.String(), r.IntN(6)
		lines := strings.SplitAfter(in, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if at := lastLines([]byte(in), int64(n), '\n'); in[at:] != strings.Join(lines[max(0, len(lines)-n):], "") {
			t.Errorf("%d: the last %d lines of %q: %q", i, n, in, in[at:])
		}
	}
	long := strings.Repeat("a line of thirty-two characters\n", 1<<20) + "the end"
	for args, want := range map[string]string{"-n 1": "the end", "-n 2": "a line of thirty-two characters\nthe end", "-c 3": "end", "-n 0": "", "-c 0": ""} {
		if out, e, st := testkit.Run("tail", long, strings.Fields(args)...); out != want || st != 0 {
			t.Errorf("tail %s: %d, %s, %.80q", args, st, e, out)
		}
	}
}

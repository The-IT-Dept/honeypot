package groovy

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestAskedFirst(t *testing.T) {
	asked.First(t, map[string]string{
		"calls.go": "all that a script makes is counted by hold before it is made, 32 MB for one script",
		"eval.go":  "all that a script makes is counted by hold before it is made, 32 MB for one script",
		"parse.go": "of a script's own text, which is at most 128 KB",
	})
}

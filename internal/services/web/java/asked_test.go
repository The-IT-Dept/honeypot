package java

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestAskedFirst(t *testing.T) {
	asked.First(t, map[string]string{
		"java.go": "nothing is evaluated: a source is at most 128 KB, a value named in another is broken off at twice that, and a page stops at 4 MB",
	})
}

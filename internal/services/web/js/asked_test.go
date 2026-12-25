package js

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestAskedFirst(t *testing.T) {
	asked.First(t, map[string]string{
		"js.go": "a string is at most 1 MB and all that a script makes 8, each counted by text or grow: one copy too many is small",
	})
}

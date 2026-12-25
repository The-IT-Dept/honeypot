package lua

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestAskedFirst(t *testing.T) {
	asked.First(t, map[string]string{
		"lib.go":     "all that a script makes is counted against its Bytes, 16 MB, a piece at a time or before it is made",
		"pattern.go": "all that a script makes is counted against its Bytes, 16 MB, one match at a time",
		"parse.go":   "of the script's own text, which is counted before it is read",
		"sort":       "as long as the table, which was paid for",
	})
}

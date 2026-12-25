package awk

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestMemoryIsAskedFor(t *testing.T) {
	const (
		source = "it is part of the program, which has a limit"
		fault  = "one message, with one string of the program in it, and then it ends"
	)
	asked.First(t, map[string]string{
		"var bytes.Buffer":           "print charges for what it writes there",
		"assignText strings.Builder": "as long as an argument of the command",
		"join strings.Join":          "after sized",
		"part strings.Clone":         "less than half of a string that was charged",
		"splitText strings.SplitN":   "at most maxFields",
		"mapASCII []byte":            "after sized",
		"key make":                   source,
		"call make":                  source,
		"sortedKeys make":            "charged where it is called",
		"str strings.Builder":        source,
		"regex strings.ReplaceAll":   source,
		"Run fmt.Sprintf":            fault,
		"compile strings.ToLower":    "one letter",
		"fail fmt.Sprintf":           fault,
		"trouble fmt.Sprintf":        fault,
	})
}

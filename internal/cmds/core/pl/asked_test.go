package pl

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestMemoryIsAskedFor(t *testing.T) {
	const short = "a name, a number or a letter"
	asked.First(t, map[string]string{
		"parse.go":                 "of the source of the program, which has a limit, and each node of it asks",
		"var strings.Builder":      "of a file: put charges for what it writes there",
		"New strings.Fields":       "a constant",
		"loop fmt.Sprintf":         "one message with the name of a file, which is an argument",
		"readLine fmt.Sprintf":     "the same",
		"die":                      "after sized",
		"sh strings.Fields":        "of the first maxLine bytes",
		"num strings.ToLower":      "of three letters",
		"assign make":              "charged just before",
		"times slices.Repeat":      "lent just before",
		"binary strings.Repeat":    "charged just before",
		"compile":                  "of a pattern of a megabyte at most",
		"keep make":                "as many as a pattern has groups",
		"translate":                "of the source of the program",
		"sprintf strings.Repeat":   "a width, of 64 KB at most",
		"stmt slices.Clone":        "charged just before",
		"foreach slices.Clone":     "lent just before",
		"assignList slices.Clone":  "charged by the same function",
		"eval slices.Clone":        "lent just before",
		"successor":                "whoever calls it charges for it",
		"fn slices.Clone":          "lent just before",
		"plain slices.Clone":       "lent just before",
		"plain []byte":             "after sized, lent just before, or a few bytes",
		"unpack []byte":            "after sized",
		"method strings.ToLower":   short,
		"fn slices.Concat":         "charged just before",
		"plain fmt.Sprintf":        short,
		"plain strings.ToUpper":    "after sized",
		"plain strings.ToLower":    "after sized",
		"plain strings.ReplaceAll": "of 4 KB",
		"reading fmt.Sprintf":      short,
		"dump strings.Repeat":      "200 at most",
		"dump strings.NewReplacer": "it writes to a budget.Text",
		"plain EncodeToString":     "of a hash, or 57 bytes",
		"plain DecodeString":       "after sized",
		"pack DecodeString":        "after sized",
		"unpack EncodeToString":    "after sized",
	})
}

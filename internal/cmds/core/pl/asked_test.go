package pl

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestMemoryIsAskedFor(t *testing.T) {
	const (
		first  = "charge or sized is asked just before"
		small  = "a name, a number, an address or a constant"
		cut    = "after a cut to some bytes"
		source = "of the source of the program, which has a limit, and each node of it asks"
		whole  = "split has looked, and asked for as much again"
	)
	asked.First(t, map[string]string{
		"parse.go":                source,
		"noMemory":                small,
		"part":                    first,
		"placeBegin":              "names of files",
		"successor":               "whoever calls it charges for it",
		"quote.go":                source,
		"word.go":                 source,
		"re.go":                   "of a pattern, which regex limits, or as many as it has groups",
		"fork.go":                 whole,
		"pattern":                 source,
		"fn":                      small,
		"unary":                   source,
		"number":                  source,
		"wrapped":                 source,
		"begin":                   small,
		"now":                     "the variables of a file, each of which its source has",
		"captured":                first,
		"mods.go":                 small,
		"value":                   "a name, or a pattern, which regex limits",
		"text":                    first,
		"memory":                  first,
		"open":                    first,
		"write":                   first,
		"readLine":                "the separator, which is short or found once",
		"expand":                  "of a pattern of a few hundred bytes",
		"mapBytes":                first,
		"keys":                    first,
		"cells":                   first,
		"oct":                     cut,
		"reverse":                 first,
		"say":                     first,
		"missing":                 "one message, for the operator",
		"vecSet":                  first,
		"search1":                 first,
		"opQr":                    first,
		"opTr":                    first,
		"digests":                 "a hash, or a key after sized",
		"strptime":                cut,
		"fromUTF16":               "two bytes",
		"ask":                     first,
		"init EncodeToString":     "57 bytes at a time",
		"init []byte":             "57 bytes at a time",
		"init strings.ToLower":    cut,
		"init strings.ReplaceAll": cut,
		"socket":                  cut,
		"posix":                   "after sized, or a cut to some bytes",
		"resize":                  first,
		"opSlice":                 first,
		"opHashSlice":             first,
		"opKVSlice":               first,
		"opListSlice":             first,
		"refill":                  first,
		"appendTo":                first,
		"opInv":                   first,
		"init make":               first,
		"times":                   first,
		"spawn":                   first,
		"unpackAddr":              "four bytes or sixteen",
		"seek":                    first,
		"atEnd":                   "a line that readLine asked for",
		"fileFuncs":               first,
		"users":                   "a line of a file, in sixteen parts at most",
		"group2":                  "a line of a file",
		"procFuncs":               "after sized, or a cut to some bytes",
		"sprintf":                 "of digits and dots, or a number",
		"unpackFrom":              first,
		"arguments":               first,
		"keep":                    first,
		"start":                   "enter, which comes next, asks",
		"taken":                   "what is on the stack, which asked",
	})
}

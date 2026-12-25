package cc

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestMemoryIsAskedFor(t *testing.T) {
	const (
		ours   = "a constant of ours"
		path   = "a path, of which maxName is read"
		paid   = "after it was charged"
		proc   = "a file of /proc, which is ours"
		number = "of a number"
		word   = "of a word of the source, of which none is longer than maxWord"
	)
	asked.First(t, map[string]string{
		"literal []byte":            paid,
		"fork":                      "bulk has been charged, which is all of this",
		"twin":                      "fork has charged for bulk, which is all of this",
		"slab []byte":               "a page at most",
		"puts []byte":               "a piece at a time",
		"send []byte":               "a piece at a time",
		"print []byte":              "a piece at a time",
		"snippet []byte":            "a line of at most maxLine letters",
		"init []byte":               path,
		"primary []byte":            "no copy, but what range reads",
		"unknownType slices.Sorted": ours,
		"candidates slices.Sorted":  "of the macros, each of which is charged and far larger",
		"seed slices.Clone":         "31 numbers",
		"list slices.Clone":         "a few words for each descriptor that an epoll watches, of 1024 at most",
		// where the memory is charged, once for each kind
		"room make":            paid,
		"buffer make":          paid,
		"more make":            paid,
		"text strings.Builder": paid,
		"longer make":          paid,
		"grow make":            paid,
		"push make":            paid,
		"line make":            paid,
		"fill make":            "list has counted the arguments",
		"copied make":          "fork has charged for the whole child",
		"call make":            "four bytes for each argument, whose nodes are charged and far larger",
		"order make":           "eight bytes for each stream, which are charged and far larger",

		"var strings.Fields":          ours,
		"var strings.Split":           ours,
		"init strings.Fields":         ours + ", and files of /proc, which are too",
		"defs strings.Fields":         ours,
		"narrow":                      ours,
		"cpuid strings.Split":         ours,
		"binary make":                 "a function of its own of that name",
		"mask make":                   "an address",
		"predefine strconv.Quote":     path,
		"bundle strconv.Quote":        path,
		"Read strings.ReplaceAll":     path,
		"init strings.NewReplacer":    path,
		"header1 fmt.Sprint":          "a header of ours",
		"worded":                      word,
		"lowered":                     word,
		"instructions":                word,
		"assembly strings.Join":       word,
		"blanks":                      "in a line of at most maxLine letters",
		"realAt strings.ToLower":      "eight letters",
		"wholeNumber strings.ToLower": "eight letters",
		"format strings.ToUpper":      number,
		"realText strings.ToUpper":    number + ", of maxDigits digits",
		"start slices.Concat":         "the arguments and the environment, of which the kernel takes maxArgs",
		"show strings.SplitN":         "of 64 KB",
		"own":                         "of maxShown lines",
		"up strings.Fields":           proc,
		"init slices.Concat":          "a directory, whose weight is charged a line before",
	})
}

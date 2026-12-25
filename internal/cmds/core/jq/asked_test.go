package jq

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestMemoryIsAskedFor(t *testing.T) {
	const (
		call    = "call makes room for twice what a function is given"
		room    = "after room for it"
		program = "of the text of the program, which has a limit"
		message = "one error, with one string in it, which whoever catches it is charged for"
		number  = "of a number, of 64 KB at most"
	)
	asked.First(t, map[string]string{
		"parse.go":                     program,
		"str strings.Replace":          "a constant",
		"init make":                    call,
		"init strings.ReplaceAll":      "the flags of a pattern",
		"concat strings.Builder":       call,
		"keys make":                    call,
		"ordered make":                 call,
		"groups make":                  call,
		"format strings.NewReplacer":   "it writes to a budget.Text",
		"format strings.ToValidUTF8":   room,
		"asPerl":                       "of a pattern of 256 KB at most",
		"strftime strings.Builder":     "of a format of 4 KB at most",
		"strptime strings.NewReplacer": "of a format of 4 KB at most",
		"clip fmt.Sprintf":             number,
		"fails fmt.Sprintf":            message,
		"call make":                    program,
		"set make":                     room,
		"set slices.Concat":            room,
		"del slices.Concat":            "less than what is there already",
		"binary strings.Repeat":        room,
		"split make":                   room,
		"Value fmt.Sprintf":            message,
		"parseNumber strings.ToLower":  "of what was read, and charged",
		"format []byte":                room,
		"get slices.Clone":             room,
		"delpaths slices.Clone":        room,
		"with slices.Clone":            "whoever calls it makes room",
		"clone slices.Clone":           "whoever calls it makes room",
		"sorted slices.Clone":          "the names of an object, which are a tenth of it, and gone at once",
		"Stream slices.Clone":          "as long as a value is deep, 10000 at most",
		"canonical strings.Repeat":     "five at most",
		"unquote make":                 "Value counts three bytes for each it reads",
		"part strings.Clone":           "less than half of what it is part of",
		"clone make":                   "whoever calls it makes room",
		"formatNumber strings.Replace": number,
		"formatNumber strings.Repeat":  number,
		"Hues strings.SplitN":          "nine at most",
		"format EncodeToString":        room,
		"format DecodeString":          call,
	})
}

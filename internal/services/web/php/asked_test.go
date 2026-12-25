package php

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

const (
	aName   = "of the name of a function, a class or a constant, or of a word of the source"
	charged = "charged in the line above it"
	fixed_  = "of what is written here, not of a visitor's"
	source  = "source charges for a program several times its length, before it is read"
)

func TestAskedFirst(t *testing.T) {
	asked.First(t, map[string]string{
		"lex.go": source, "parse.go": source,
		"lower": "at most 300 bytes", "init": fixed_, "swapped": fixed_,
		"printR": "as wide as the array is deep, which is 16", "dump": "as wide as the array is deep, which is 64", "export": "as wide as the array is deep, which is 64", "json": "as wide as the array is deep, which is 64",
		"format":                   "fills no more than 65536 places, and what is made of a string goes into a budget.Text",
		"position strings.ToLower": charged, "replacer strings.ToLower": charged, "replacer strings.ReplaceAll": charged, "stripTags": "through text1, which has charged for it", "decode64": "through text1, or a stretch of a budget.Text",
		"aesCrypt": "charged before the first copy", "fixed": "32 bytes at most", "randomBytes": "65536 at most", "percent": "through text1, or of a path", "Query": "of the request's line and form, or charged by parse_str", "field": "one name of these",
		"plains": "the arguments of one call", "apply": "the arguments of one call", "enter fmt.Sprintf": aName, "constant": aName, "sorted": fixed_, "page strings.Builder": "what is printed: print stops at maxOut",
		"load strings.FieldsFunc": "the name of a filter", "account": "eight fields of a line", "process strings.Fields": "a command line, which was charged", "copy": "dup charges for it", "values": "as long as the list it is of, and gone at once", "bytes": "assignOp charges for it when it grows",
		"var strings.Builder": "stripslashes: through text1; the output: print stops at maxOut", "var strings.NewReplacer": fixed_ + "; strtr writes to a budget.Text", "var strings.Fields": fixed_ + "; and the first line of /proc", "var strings.Repeat": charged + "; array_slice: a byte for each value",
		"var strings.ToLower": "strcasecmp lends; one letter; ParseUint reads no more than 64 digits", "var strings.ToUpper": "one letter", "var strings.ReplaceAll": "4096 bytes at a time", "var strings.SplitAfter": charged, "var strings.Join": "the words of a command, each of which was charged",
		"var []byte": "through text1, lent just before, or a few thousand bytes", "folded": "through text1", "eval []byte": "lent just before", "stepped": charged, "bitwise": "lent where it is called", "closure": charged,
		"saveSession": "of a budget.Text", "load []byte": "lent just before, or what a command said and was charged",
		"sum": "of a hash", "pack DecodeString": charged, "var EncodeToString": "a few thousand bytes at a time", "var DecodeString": charged, "var url.QueryEscape": "4096 bytes at a time",
	})
}

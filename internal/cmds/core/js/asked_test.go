package js

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestMemoryIsAskedFor(t *testing.T) {
	const (
		first  = "charge or sized is asked just before"
		after  = "what comes next asks for it"
		small  = "a name, a number, an address or a constant"
		cut    = "after a cut to some bytes"
		source = "of the source of the program, which has a limit, and each node of it asks"
		trace  = "a trace, which has two hundred lines at most, or is cut to some"
		file   = "a line of a file of ours"
	)
	asked.First(t, map[string]string{
		"lex.go": source, "parse.go": source, "places.go": trace, "comp.go": small,
		"wait": "those who wait for connections, which have a limit", "strings": "a list that is there, and array asks", "functions": first, "items": first, "arrays": first,
		"fixed": small, "thousands": "the digits of a number, whose text asked", "grouped": small, "upper": first, "memory": first,
		"encoding": "twelve bytes at most", "encode": first, "unbase64": first, "decoded": first, "bytes": after, "buffers": first, "coders": first, "escapeURI": first, "unescapeURI": first,
		"number": small, "units": first, "fromUnits": first, "piece": first, "join": first, "clean": "of a text with halves of pairs, as much again",
		"hashNamed": small, "cipherNamed": small, "ciphers": first, "pbkdf2": small, "scrypt": first, "newCipher": first, "add": first, "end": "a block, or after sized", "deflate": first,
		"parseDate": "two hundred bytes at most", "isoText": small, "locale": small, "iterators": "a function", "inner": small, "sockets": file, "machine": file, "meminfo": file, "process": small,
		"quote": "of a text that asked for three times itself, or a name", "prim": first, "value": first, "hexed": "fifty bytes, or what the caller asked for", "problem": trace, "lines": first, "group": "one number each, of six at least, for texts that asked",
		"fail": "forty bytes", "text": "charge, or a piece of a text that asked", "stringify": small, "request": first, "visited": small, "missing": trace, "paths": "sixty-four at most", "notExported": source,
		"proxies": "what is on the stack, which asked", "headOf": small, "match": "one for each group of a pattern, and charge comes next", "noMemory": small, "preload": trace, "minor": small, "write": "32 KB at a time",
		"texts": first, "collate": first, "newRegex": small, "show": "a pattern, which has a limit", "drop": "as many as there were", "keys": first, "enter": first, "building": "what is on the stack, which asked", "spin": first,
		"trace": trace, "uncaught": trace, "unknown": cut, "web": "what is on the stack, which asked", "clone": first, "consoles": first, "table": first, "var": "constants of ours",
		"parseURL": first, "apart": first, "dots": "parseURL has asked for it", "hostOf": "parseURL has asked for it", "urls": trace,
	})
}

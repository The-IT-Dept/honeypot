package shell

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

// The expansions: what a word may become. A value is at most maxValue, a megabyte, and what the words of a statement are
// made of is asked for by lend before there is a list of them.
func TestExpansionsAskFirst(t *testing.T) {
	const (
		value = "a copy of one value, of a megabyte at most, which is gone or counted as the word or the variable it becomes"
		few   = "of what is written here, or of a name"
		store = "as many as an array has, whose elements the shell has charged for"
		word  = "of the source, which is charged"
	)
	asked.In(t, []string{"expand.go", "glob.go", "pattern.go", "arith.go", "read.go", "vars.go", "declare.go"}, map[string]string{
		"text strings.Builder": value, "pattern strings.Builder": value, "escapePattern": value, "recase": value, "encodeRaw": value, "encodeBytes": value, "decodeRaw": value, "unescapePattern": value,
		"cmdSubst": "at most maxValue is read", "list strings.Join": "lent just before", "setArgs": "charged by the same function",
		"param make": store, "transform make": store, "transform strings.Join": store, "transform strings.ToUpper": value, "transform strings.ToLower": value, "fields slices.Clone": word,
		"glob strings.Split": "of a path of 4096 bytes at most", "braces make": "as long as the list that expand has asked for", "expand make": "asked for just before", "sequence": "of the ends of a range: twenty digits",
		"number":    "of a number in the source of an expression",
		"readChars": "a character of the terminal", "builtinMapfile": value, "builtinPrintf": "of p.out, which is at most maxValue", "real": value, "directive": "of a number, no wider than pad lets it", "pad": "no wider than maxValue, or printf fails", "integer": "no wider than maxValue, or printf fails",
		"float": "a precision that directive has cut", "hexFloat": "a precision that directive has cut", "strftime": few,
		"elements": store, "keys": store, "hash": "the name of one element", "clone": "as many as the shell has variables, which are charged", "applyAttrs": value, "names": "the names of the variables", "exports": "the names of the variables", "dynamic": few, "flags": few,
		"setElem": store, "arrayValue": store, "asList": store, "own": store, "set make": store, "unset make": store, "declareBuiltin": "as many as the command has arguments", "settle": "the words of one command, of which each is lent", "declareAll": few, "declareOne": few,
		"showVar": store, "show": store, "showVars": store, "declareFunctions": word, "quoteSingle": value, "quoteDouble": value, "quoteBackslash": value, "quoteANSI": value, "ansiC": value,
	})
}

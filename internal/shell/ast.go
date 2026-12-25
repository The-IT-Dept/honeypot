package shell

import "sync/atomic"

// The syntax tree. Words keep their source text, because bash's messages, its job list and "type f" all show it. Forks
// of a shell run the same tree at the same time, so nothing in it changes once it is made, but for the two pointers.

// word is one word of a command. parts is its meaning, src how it is shown.
type word struct {
	src    string
	parts  []part
	quoted bool                    // some of it is quoted, so it is no keyword and no alias
	assign *assign                 // the word read as an assignment, when it is an operand of declare and its relatives
	split  atomic.Pointer[[]*word] // what brace expansion makes of it, once that has been asked
}

// part is a piece of a word: lit, quoted, dquote, *param, *cmdSub, *arithSub or *procSub.
type part any

type (
	lit    string // unquoted text
	quoted string // text that means itself: '…', $'…' or \x
	dquote []part // "…"

	// param is $x or ${…}.
	param struct {
		src      string // as typed, for "bad substitution"
		name     string
		index    *word // ${x[index]}; its text is @ or * for all elements
		indirect bool  // ${!x}
		names    byte  // * or @: ${!prefix*}
		length   bool  // ${#x}
		op       string
		arg      *word // what follows op: a word, a pattern, or an offset
		repl     *word // the replacement of ${x/pattern/repl}, or the length of ${x:offset:length}
		bad      bool
	}

	// cmdSub is $(…) or `…`. Text in backquotes is parsed only when it is run, as in bash.
	cmdSub struct {
		list []*stmt
		src  string
		back bool
		line int
		read atomic.Pointer[[]*stmt] // what the text in backquotes says, once it has been run
	}

	arithSub struct {
		expr *word
		old  bool // $[…]
	}

	procSub struct {
		line int // that src begins on
		list []*stmt
		src  string
		out  bool // >(…)
	}
)

// assign is name=value, name[index]=value or name=(elements).
type assign struct {
	name   string
	index  *word
	add    bool // +=
	value  *word
	array  bool
	elems  []elem
	src    string
	quoted bool // the value came from a word that expansion made, and is taken as it is
	text   string
}

// elem is an element of a compound assignment.
type elem struct {
	index *word
	add   bool
	value *word
}

// stmt is a command with its redirections.
type stmt struct {
	cmd    command
	redirs []*redir
	line   int
	bg     bool // followed by &
	nl     bool // followed by a line feed
}

type command any

type (
	simple struct {
		assigns []*assign
		words   []*word
	}
	braced   struct{ list []*stmt }
	subshell struct{ list []*stmt }
	// both is a && b or a || b.
	both struct {
		x, y *stmt
		or   bool
	}
	pipeline struct {
		stages      []*stmt
		negated     bool
		timed       bool
		posix       bool // time -p
		negatedOnly bool // a "!" or "time" with nothing after it
	}
	ifCmd struct {
		cond, then []*stmt
		alt        []*stmt // the else branch; an elif is an ifCmd alone in it
	}
	whileCmd struct {
		cond, body []*stmt
		until      bool
	}
	forCmd struct {
		name   string
		words  []*word
		in     bool
		choose bool // select
		body   []*stmt
		line   int
	}
	cforCmd struct {
		init, cond, post *word
		body             []*stmt
		line             int
	}
	caseCmd struct {
		word  *word
		items []caseItem
	}
	caseItem struct {
		pats []*word
		body []*stmt
		op   string // ;; ;& or ;;&
	}
	funcDef struct {
		name string
		body *stmt
		size int
	}
	arithCmd struct{ expr *word }
	condCmd  struct{ x *cond }
	coproc   struct {
		name string
		body *stmt
	}
)

// cond is a term of [[ … ]].
type cond struct {
	op   string // && || ! ( or a test; "" for a word alone
	x, y *cond
	a, b *word
}

// redir is one redirection.
type redir struct {
	op    string
	fd    int    // -1 when none was given
	fdVar string // {name}>file
	word  *word
	doc   *hereDoc
	line  int
}

// hereDoc is the text of << and <<-.
type hereDoc struct {
	body string
	end  string
	raw  bool // the delimiter was quoted: nothing in it is expanded
}

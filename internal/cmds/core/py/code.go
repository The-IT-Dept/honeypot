package py

import (
	"fmt"
	"slices"
	"strings"
	"sync"
)

type op uint8

// The instructions. They do what CPython's of the same names do.
const (
	opNop op = iota
	opPopTop
	opCopy
	opSwap
	opPushNull
	opLoadConst
	opLoadFast
	opStoreFast
	opDeleteFast
	opLoadName
	opStoreName
	opDeleteName
	opLoadGlobal // arg is the name twice, and 1 to push a NULL first
	opStoreGlobal
	opDeleteGlobal
	opLoadDeref
	opStoreDeref
	opDeleteDeref
	opLoadClassDeref
	opLoadClosure
	opMakeCell
	opLoadAttr // the same, with 1 for a method that is about to be called
	opStoreAttr
	opDeleteAttr
	opSubscr
	opStoreSubscr
	opDeleteSubscr
	opNeg
	opPos
	opInvert
	opNot
	opBinary
	opCompare
	opIs
	opContains
	opJump
	opJumpFalse
	opJumpTrue
	opJumpNone
	opJumpNotNone
	opFalseOrPop
	opTrueOrPop
	opGetIter
	opForIter
	opBuildTuple
	opBuildList
	opBuildSet
	opBuildMap
	opBuildString
	opBuildSlice
	opListAppend
	opSetAdd
	opMapAdd
	opListExtend
	opSetUpdate
	opDictUpdate
	opDictMerge
	opListToTuple
	opFormat
	opUnpack
	opUnpackEx
	opKwNames
	opCall
	opCallEx
	opMakeFunction
	opReturn
	opYield
	opYieldFrom
	opGetAwaitable
	opYieldFromIter
	opGetAiter
	opGetAnext
	opEndAsyncFor
	opBeforeWith
	opBeforeAsyncWith
	opWithExcept
	opPushExc
	opPopExcept
	opReraise
	opExcMatch
	opEgMatch
	opRaise
	opAssertionError
	opBuildClass
	opImport
	opImportFrom
	opImportStar
	opPrintExpr
	opAnnotations
	opMatchClass
	opMatchMapping
	opMatchSequence
	opMatchKeys
	opMatchRest
	opGetLen
	opStopIterErr // what a generator lets out of StopIteration
	opEgFinish
	opTypeVar
	opIncompatible // something this package does not know
)

type instr struct {
	op  op
	h   int16 // the handler, from 1
	arg int32
	pos int32
}

type handler struct {
	to    int32
	depth int32
}

// Flags of a Code, numbered as CPython does.
const (
	flagStar      = 4
	flagKw        = 8
	flagGenerator = 0x20
	flagCoroutine = 0x80
	flagAsyncGen  = 0x200
)

// source is a file, or a string, that a program came from.
type source struct {
	name   string
	text   string
	lib    bool    // it is the library's, whose text can be shown always
	shown  bool    // the text can be read from the file
	bare   bool    // it was given to eval, or is a line at the prompt: errors show it without a line's end
	inner  bool    // it stands for what CPython has in C, which no traceback shows
	frozen bool    // it is in the program python3 itself, which has no text
	warns  *warned // or nil, when nobody wants to know
	t      *Thread // that compiles it, or nil once that is done
	mark
}

// cost counts n bytes that the compiler is about to make. Those of the library stay in what all programs share.
func (s *source) cost(n int) {
	if s.t == nil {
		return
	}
	if s.t.step(1 + n/512); !s.lib {
		s.t.charge(n)
	}
}

// look counts n names, or bytes, that the compiler goes through.
func (s *source) look(n int) {
	if s.t != nil {
		s.t.step(n / 64)
	}
}

// warned is what the compiler has doubts about.
type warned struct {
	l []warning
}

type warning struct {
	line int
	text string
}

func (w *warned) add(line int, format string, a ...any) {
	if w == nil || len(w.l) >= 100 {
		return
	}
	if x := (warning{line, fmt.Sprintf(format, a...)}); !slices.Contains(w.l, x) {
		w.l = append(w.l, x)
	}
}

// line is one of its lines, from 1.
func (s *source) line(n int) string {
	if n < 1 {
		return ""
	}
	return strings.TrimSuffix(lineOf(s.text, n), "\r")
}

func lineOf(s string, n int) string {
	for ; n > 1; n-- {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			return ""
		}
		s = s[i+1:]
	}
	s, _, _ = strings.Cut(s, "\n")
	return s
}

// Code is a function or a module, ready to run.
type Code struct {
	name, qual string
	src        *source
	first      int
	flags      int
	argc       int // the parameters that can be given by position
	posOnly    int
	kwonly     int
	params     int      // all of them, with * and **
	vars       []string // locals, then cells, then free ones
	nlocals    int
	nfree      int
	ins        []instr
	hs         []handler
	consts     []Value
	names      []string
	kws        [][]string
	poss       []place
	doc        Value
	hidden     bool // not shown in a traceback: a comprehension
	class      bool
	cellParams bool

	once *sync.Once // set along with late, so that a copy shares it
	late func()     // makes the rest
	mark
}

func (c *Code) ready() *Code {
	if c.once != nil {
		c.once.Do(c.late)
	}
	return c
}

package shell

import (
	"context"
	"strings"
	"time"
)

// Quicken shortens the waits that only make the shell feel real.
func Quicken() {
	slowPause, connectWait, launchPause = 0, 10*time.Millisecond, time.Millisecond
	forkWait, lingerWait, stayWait = 10*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond
}

// Spent reports how much of its budgets a shell has used.
func (s *Shell) Spent() (vars, out int64, stages int) {
	return s.lim.vars.Load(), s.lim.out.Load(), len(s.lim.stages)
}

const (
	MaxVars   = maxVars
	MaxOutput = maxOutput
)

var CellWidth = cellWidth

// Edit gives keys to a line editor and returns the line when they run out. ok is false when they ended the line, or
// ran out in the middle of a search or a list. Bytes that are no character join up on the screen, so they are left out.
func Edit(ctx context.Context, s *Shell, prompt, keys string) (redraw func(), ok bool) {
	s.tty.eof = true
	s.tty.edit = 1
	s.tty.keyed([]byte(keys))
	s.login.prompting(false)
	e := newEditor(ctx, s.login, prompt, []string{"first", "a much longer second entry that will wrap at least once", "三番目\nlines"})
	e.anew()
	end := e.loop()
	return e.anew, end == endGone && e.message == "" && e.pic.rows != nil && !strings.ContainsFunc(string(e.buf), isRaw) && !s.lim.spent()
}

// SyntaxError parses src and prints what is wrong with it.
func (s *Shell) SyntaxError(src string, dash bool) {
	r := s.login
	r.dash = dash
	p := r.parser(src, 1)
	for {
		l, done, err := p.next()
		if err != nil {
			r.syntaxError(p, err)
		}
		for _, st := range l { // what is shown must mean the same
			_ = showStmt(st)
			_ = showFunc("f", st)
		}
		if done || err != nil {
			break
		}
	}
	_, _ = r.unfinished(src)
	r.flow = flowNone
}

// Bang expands history references.
func Bang(line string, history ...string) (string, bool, string) {
	x := (&runner{sh: &Shell{history: history}}).bang(line)
	return x.line, x.changed, x.bad
}

// Pieces runs the small parsers on hostile text.
func Pieces(a, b string) {
	unescape(a, escapeEcho, nil)
	unescape(a, escapeFormat, nil)
	ansiC(a)
	quoteTrace(a)
	quoteANSI(a)
	quoteBackslash(a)
	joinLines(a)
	textWidth(a)
	historyWords(a)
	escapeWord(a)
	strftime(a, time.Unix(0, 0))
	symbolicMask(a, 0o22)
	signal(a)
	magnitude(a)
	posixRegex(a, true)
	_ = userName(a)
	m := matcher{extglob: len(b)%2 == 0, fold: len(b)%3 == 0, work: 1 << 16}
	m.match(a, b)
	decodeRaw(encodeRaw(a))
}

// Worked is how long the shell has run, as its limits count it.
func (s *Shell) Worked() time.Duration { return time.Duration(s.lim.work.Load()) }

// MaxCalls is maxCalls.
const MaxCalls = maxCalls

// Answers has y listen as if process pid were it.
func (p *Proc) Answers(pid int, y *Play) { p.answers(pid, y) }

// End ends y.
func (y *Play) End() { y.over(sigKILL) }

// Ears is how many listeners are held for the visitor, those that are over among them.
func (p *Proc) Ears() int {
	ears.Lock()
	defer ears.Unlock()
	return len(ears.of[p.overlay()])
}

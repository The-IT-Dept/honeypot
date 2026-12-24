package shell

import (
	"context"
	"strings"
	"time"
)

// Quicken shortens the waits that only make the shell feel real.
func Quicken() {
	slowPause, connectWait, launchPause = 0, 10*time.Millisecond, time.Millisecond
	forkWait, lingerWait = 10*time.Millisecond, 200*time.Millisecond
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
// ran out in the middle of a search.
func Edit(ctx context.Context, s *Shell, prompt, keys string) (redraw func(), ok bool) {
	s.tty.keys, s.tty.eof = []byte(keys), true
	defer s.tty.editing()()
	s.login.prompting()
	e := &editor{r: s.login, ctx: ctx, prompt: prompt, lead: promptWidth(prompt), edits: map[int]string{},
		history: []string{"first", "a much longer second entry that will wrap at least once", "三番目\nlines"}}
	e.hist = len(e.history)
	e.show(prompt)
	end := e.loop()
	return func() {
		f := *e
		f.shown, f.at, f.stale = nil, 0, true
		f.show(prompt)
		f.refresh()
	}, end == endGone && e.lead == promptWidth(prompt) && !s.lim.spent()
}

// SyntaxError parses src and prints what is wrong with it.
func (s *Shell) SyntaxError(src string, dash bool) {
	r := s.login
	r.dash = dash
	src = r.encode(src)
	if _, err := r.parser().Parse(strings.NewReader(src), ""); err != nil {
		r.syntaxError(src, err)
	}
	if dash {
		_ = r.posix(src)
	}
	_, _ = r.unfinished(src)
	r.flow = flowNone
}

// Bang expands history references.
func Bang(line string, history ...string) (string, bool, string) {
	return (&Shell{history: history}).bang(line)
}

// Pieces runs the small parsers on hostile text.
func Pieces(a, b string) {
	unescape(a, true)
	unescape(a, false)
	quote(a)
	quoteANSI(a)
	joinLines(a)
	promptWidth(a)
	escapeWord(a)
	strftime(a, time.Unix(0, 0))
	symbolicMask(a, 0o22)
	signal(a)
	_ = userName(a)
	_ = braceEnd(a, len(b)%(len(a)+1))
	decodeRaw(encodeRaw(a))
}

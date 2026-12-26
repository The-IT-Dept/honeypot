package core

import (
	"bytes"
	"context"
	_ "embed"
	"io"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// nodeSQL are the databases of node:sqlite. SQLite there is that of our Python, which is started for the first of them and
// lives as long as the program.
type nodeSQL struct {
	ctx context.Context
	p   *shell.Proc
	in  *py.Interp
	os  *unix.Proc
	out bytes.Buffer
}

//go:embed node_sql.py
var nodeSQLSource string

const maxRows = 16 << 20 // bytes of one answer

const noRoom = `{"error":"out of memory","code":7}`

func (s *nodeSQL) ask(_ context.Context, request string) string {
	src := "_answer(" + pyQuote(request) + ")"
	q := *s.p
	q.Stdout, q.Stderr = capped{&s.out}, io.Discard
	o := pyOptions(&q, py.Options{Argv: []string{""}, Bare: true})
	o.Exec = nil
	if s.in != nil {
		s.os.Move(s.ctx, &q)
		s.in.Move(o)
	} else {
		s.os = unix.New(s.ctx, &q)
		s.in = py.New(s.os, o)
		src = nodeSQLSource + "\n" + src
	}
	if budget.From(s.ctx).Charge(int64(len(src))) != nil {
		return noRoom
	}
	defer budget.From(s.ctx).Release(int64(len(src)))
	s.out.Reset()
	_, bad, spent := s.in.Cell(src, "sqlite", nil, nil)
	if bad != nil || spent || s.out.Len() >= maxRows {
		return noRoom
	}
	return s.out.String()
}

func (s *nodeSQL) end() {
	if s.os != nil {
		s.in.Unwaited()
		s.os.End()
	}
}

// capped is a buffer that takes no more than an answer may have.
type capped struct{ b *bytes.Buffer }

func (c capped) Write(b []byte) (int, error) {
	if n := maxRows - c.b.Len(); n > 0 {
		_, _ = c.b.Write(b[:min(len(b), n)])
	}
	return len(b), nil
}

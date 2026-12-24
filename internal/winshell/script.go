package winshell

import (
	"context"
	"strings"
	"time"
)

// Object is something a script returned, for a client that shows it by itself. A value in it is nil, a string, bool,
// int64, float64 or time.Time, a []any of these, or another Object.
type Object struct {
	Class string
	Text  string // what it is as a string
	Names []string
	Vals  []any
}

// Fault is an error a script came upon.
type Fault struct {
	Message  string
	Who      string // the command at fault
	Category string // "ObjectNotFound: (foo:String) [], CommandNotFoundException"
	ID       string
}

// Sink takes what a script returns and its errors, instead of the text that a console would show.
type Sink struct {
	Value func(v any)
	Fault func(f Fault)
}

// Script runs a script in PowerShell as Run does, but gives what it returns to a sink. Without a Value there, results come
// as text all the same. What programs print always does.
func (s *Shell) Script(ctx context.Context, src string, to Sink) int {
	s.sink = &to
	defer func() { s.sink = nil }()
	return s.Run(ctx, src)
}

// sunk reports whether a script's results go to the sink: only if nothing else takes them.
func (r *psRun) sunk() bool { return r.sink != nil && r.out == r.Shell.out }

// export turns a value of a script's into one for a sink.
func (r *psRun) export(v any, depth int) any {
	switch t := v.(type) {
	case nil, string, bool, int64, float64, time.Time:
		return t
	case []any:
		var l []any
		for _, x := range t[:min(len(t), 4096)] {
			r.tick()
			l = append(l, r.export(x, depth+1))
		}
		return l
	case *object:
		o := Object{Class: t.class, Text: r.str(t)}
		if depth > 1 {
			return o.Text
		}
		for _, p := range t.props {
			if !strings.HasPrefix(p.name, "_") {
				o.Names, o.Vals = append(o.Names, p.name), append(o.Vals, r.export(p.val, depth+1))
			}
		}
		return o
	}
	return r.str(v)
}

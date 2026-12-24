package shell

import (
	"context"
	"strings"
)

// readScript runs commands from f as they come, as a shell does whose input is a pipe: a command that reads standard
// input gets the lines after its own. For the login's shell each command is a line with a budget and a record of its
// own; for any other the whole script is recorded at the end.
func (r *runner) readScript(ctx context.Context, f *file) {
	top := r == r.sh.login
	var kept strings.Builder
	g := gatherer{r: r}
	run := func(src string) bool {
		if strings.TrimSpace(src) == "" {
			return true
		}
		base := r.base
		r.base = r.line
		if top {
			r.sh.line(ctx, r, src, func(ctx context.Context) { r.program(ctx, src) })
		} else {
			r.program(ctx, src)
		}
		r.base = base
		if r.flow == flowDiscard {
			r.flow = flowNone
		}
		return r.flow == flowNone && ctx.Err() == nil && (!top || !r.sh.lim.spent())
	}
	lines := 0
	for {
		line, eof := r.nextLine(ctx, f)
		if !top && kept.Len() < maxValue {
			kept.WriteString(line)
			if !eof {
				kept.WriteByte('\n')
			}
		}
		if ctx.Err() != nil {
			break
		}
		if eof {
			if line != "" {
				g.buf.WriteString(line)
			}
			if g.buf.Len() > 0 {
				r.line = lines
				run(g.take())
			}
			break
		}
		if !g.add(line + "\n") {
			continue
		}
		src := g.take()
		r.line = lines
		ok := run(src)
		lines += strings.Count(src, "\n")
		if !ok {
			break
		}
	}
	if !top {
		r.recordScript("stdin", kept.String())
		return
	}
	r.sh.line(ctx, r, "", r.exitTrap)
}

// nextLine reads a line of the script without touching what follows it.
func (r *runner) nextLine(ctx context.Context, f *file) (string, bool) {
	t := task{ctx: ctx, b: r.b}
	if r == r.sh.login {
		t.b = nil // nothing is running between lines
	}
	var out []byte
	var b [1]byte
	for {
		n, err := f.read(t, b[:])
		if n == 1 {
			if b[0] == '\n' {
				return string(out), false
			}
			if len(out) < maxSource {
				out = append(out, b[0])
			}
			continue
		}
		if err != nil {
			return string(out), true
		}
	}
}

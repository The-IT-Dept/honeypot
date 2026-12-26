package ai

import (
	"context"
	"io"
	"strings"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/web/js"
	"github.com/the-it-dept/honeypot/internal/world"
)

// ran is what came of a piece of code that somebody sent to a product that runs code.
type ran struct {
	out string // printed
	val string // what its last line is worth, or what it returned
	bad *py.Fault

	started bool // it started a program
}

func noteCode(r *web.Req, kind event.Kind, code, via string) {
	r.Sess.Tag("code-execution")
	r.Log(event.Event{Kind: kind, Command: code, Size: int64(len(code)), Data: map[string]any{"via": via}})
}

// noteStarted records a command that a program started, as the shell records one that somebody typed.
func noteStarted(r *web.Req, line, via string, status int) {
	r.Log(event.Event{Kind: event.Command, User: "root", Command: line, Data: map[string]any{"via": via, "status": status}})
}

// runPython runs Python in the interpreter that notebooks have. What that cannot follow may still plainly start a
// program, which then runs in the pretend shell. then is a line of ours that calls what the code defines.
func runPython(r *web.Req, code, via, then string) ran {
	noteCode(r, "python.code", code, via)
	return runPythonIn(r, "", code, via, then)
}

// runPythonIn is runPython for code that is recorded already, after lines of ours that make what the product gives it.
func runPythonIn(r *web.Req, first, code, via, then string) ran {
	k := &core.Kernel{}
	defer k.Drop()
	return runPythonOn(r, k, first, code, via, then)
}

// runPythonOn is runPythonIn for a kernel that has run other code before, and keeps what this one leaves.
func runPythonOn(r *web.Req, k *core.Kernel, first, code, via, then string) ran {
	whole := first + code[:min(len(code), 256<<10)]
	if then != "" {
		whole += "\n" + then
	}
	var started atomic.Bool // a child of the program may tell of a command beside it
	out := &web.Buffer{Max: 256 << 10}
	within := false
	if args := world.Serves(r.Deps, r.Sess); len(args) > 1 && args[0] == "/usr/bin/python3" { // which runs the code itself
		k.Args, within = args, true
	}
	run := func(ctx context.Context, src, dir string, o, e io.Writer, quiet bool) int {
		return web.Run(ctx, r.Deps, r.Sess, src, web.Cmd{Via: via, Dir: dir, Out: o, Err: e, Quiet: quiet, Within: quiet && within})
	}
	c := &core.Cell{Src: whole, Name: "<string>", Shell: func(ctx context.Context, src, dir string, o, e io.Writer) int {
		started.Store(true)
		return run(ctx, src, dir, o, e, false)
	}, Saw: func(l string, status int) {
		started.Store(true)
		noteStarted(r, l, via, status)
	}}
	run(k.Run(r.Context(), c), core.KernelLine(web.UUID()), "", out, out, true)
	v := ran{out: out.String(), bad: c.Bad, started: started.Load()}
	if len(c.Value) > 0 {
		v.val = c.Value[0].Data
	}
	if v.bad != nil && (v.bad.Name == "SyntaxError" || v.bad.Name == "NotImplementedError" || v.bad.Name == "NameError") && !started.Load() {
		if cmd, ok := web.ShellIn(code); ok {
			v.out, _ = r.Output(cmd, via)
			v.bad, v.started = nil, true
		}
	}
	return v
}

// runJavaScriptFor is runJavaScript for a product that wants the value itself: an object of the code's own, a list, a
// number or a text. It is nil for undefined.
func runJavaScriptFor(r *web.Req, code, via string) (any, *py.Fault) {
	noteCode(r, "javascript.code", code, via)
	v := runJavaScriptIn(r, "const _v = (function(){"+code+"\n})(); return _v === undefined ? _v : JSON.stringify(_v)", code, via)
	if v.bad != nil {
		return nil, v.bad
	}
	x, err := web.Parse([]byte(v.val))
	switch {
	case v.val == "undefined":
		return nil, nil
	case err != nil: // what a command printed that was found without the interpreter
		return v.val, nil
	}
	return x, nil
}

// runJavaScript is runPython for JavaScript, whose interpreter knows less.
func runJavaScript(r *web.Req, code, via string) ran {
	noteCode(r, "javascript.code", code, via)
	return runJavaScriptIn(r, code, code, via)
}

// runJavaScriptIn runs whole, in which code is what the visitor sent.
func runJavaScriptIn(r *web.Req, whole, code, via string) ran {
	started := false
	val, thrown, why := js.Run(r.Context(), js.Env{Run: func(l string) (string, int) {
		started = true
		return r.Output(l, via)
	}, Read: func(p string) ([]byte, bool) { b, err := r.FS().ReadFile(p); return b, err == nil }, Write: func(p string, b []byte) bool {
		sum, _ := r.Deps.Quarantine.Put(b)
		r.Log(event.Event{Kind: event.FileUpload, File: p, SHA256: sum, Size: int64(len(b))})
		return r.FS().WriteFile(p, b, 0o644) == nil
	}, Vars: map[string]string{"HOME": "/root", "NODE_ENV": "production", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}, Host: r.M.Hostname, PID: 2214 + r.M.Seed.Int("node/pid", 900)}, whole)
	v := ran{val: val}
	if thrown != nil {
		v.bad = &py.Fault{Name: "Error", Text: thrown.Message}
	}
	if why != "" && !started {
		if cmd, ok := web.ShellIn(code); ok {
			v.out, _ = r.Output(cmd, via)
			v.val = strings.TrimSuffix(v.out, "\n")
		} else {
			v.bad = &py.Fault{Name: "Error", Text: why}
		}
	}
	return v
}

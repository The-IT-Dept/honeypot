package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// kernel is a notebook's Python. It keeps its imports and simple assignments, which go in front of each later cell.
type kernel struct {
	id, session, note string
	count             int
	last              time.Time
	prelude           []string
}

func (k *kernel) model() web.O {
	return web.O{"id", k.id, "name", "python3", "last_activity", jupyterTime(k.last), "execution_state", "idle", "connections", 0}
}

func (k *kernel) asSession() web.O {
	return web.O{"id", k.session, "path", k.note, "name", k.note[strings.LastIndexByte(k.note, '/')+1:], "type", "notebook", "kernel", k.model(), "notebook", web.O{"path", k.note, "name", k.note[strings.LastIndexByte(k.note, '/')+1:]}}
}

func kernelList(r *web.Req) {
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	l := web.A{}
	for _, k := range b.kernels {
		l = append(l, k.model())
	}
	r.JSON(200, l)
}

func sessionList(r *web.Req) {
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	l := web.A{}
	for _, k := range b.kernels {
		if k.note != "" {
			l = append(l, k.asSession())
		}
	}
	r.JSON(200, l)
}

// kernelNew starts a kernel, alone or for a notebook's session.
func kernelNew(r *web.Req) {
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	k := &kernel{id: web.UUID(), session: web.UUID(), last: r.Now}
	if len(b.kernels) >= 16 {
		b.kernels = b.kernels[1:]
	}
	b.kernels = append(b.kernels, k)
	r.Command("kernel start", map[string]any{"id": k.id})
	if r.URL.Path == "/api/sessions" {
		k.note = event.Cut(web.Str(r.In(), "path"), 300)
		r.JSON(201, k.asSession())
		return
	}
	r.W.Set("Location", "/api/kernels/"+k.id)
	r.JSON(201, k.model().Set("execution_state", "starting"))
}

func findKernel(r *web.Req) *kernel {
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, k := range b.kernels {
		if k.id == r.Arg("id") {
			return k
		}
	}
	return nil
}

// kernelGet describes a kernel, ends it, or answers restart and interrupt.
func kernelGet(r *web.Req) {
	k := findKernel(r)
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case k == nil:
		jupyterError(r, 404, "Kernel does not exist: "+event.Cut(r.Arg("id"), 100))
	case r.Method == http.MethodDelete:
		b.kernels = slices.DeleteFunc(b.kernels, func(x *kernel) bool { return x == k })
		r.W.WriteHeader(204)
	case r.Arg("verb") == "interrupt":
		r.W.WriteHeader(204)
	default:
		if r.Arg("verb") == "restart" {
			k.prelude, k.count = nil, 0
		}
		r.JSON(200, k.model())
	}
}

// kernelSocket speaks Jupyter's messages in their JSON form.
func kernelSocket(r *web.Req) {
	k := findKernel(r)
	if k == nil {
		jupyterError(r, 404, "Kernel does not exist: "+event.Cut(r.Arg("id"), 100))
		return
	}
	c := r.Upgrade()
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	r.Idle(10 * time.Minute)
	ctx := r.Context()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		var in any
		if json.Unmarshal(b, &in) != nil {
			r.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": b[:min(len(b), 512)]}})
			continue
		}
		s := &kernelMsg{ctx: ctx, c: c, r: r, k: k, parent: web.At(in, "header")}
		if !s.handle(in) {
			return
		}
	}
}

// kernelMsg answers one request on the kernel's channels.
type kernelMsg struct {
	ctx    context.Context
	c      *websocket.Conn
	r      *web.Req
	k      *kernel
	parent any
}

func (s *kernelMsg) send(channel, kind string, body web.O) bool {
	id := web.UUID()
	v := web.O{"header", web.O{"msg_id", id, "msg_type", kind, "username", "root", "session", s.k.id, "date", jupyterTime(time.Now()), "version", "5.4"}, "msg_id", id, "msg_type", kind,
		"parent_header", s.parent, "metadata", web.O{}, "content", body, "buffers", web.A{}, "channel", channel}
	return s.c.Write(s.ctx, websocket.MessageText, []byte(web.Python.JSON(v))) == nil
}

func (s *kernelMsg) handle(in any) bool {
	kind := web.Str(in, "header", "msg_type")
	channel := web.Str(in, "channel")
	if channel == "" {
		channel = "shell"
	}
	if !s.send("iopub", "status", web.O{"execution_state", "busy"}) {
		return false
	}
	switch kind {
	case "kernel_info_request":
		s.send(channel, "kernel_info_reply", web.O{"status", "ok", "protocol_version", "5.4", "implementation", "ipython", "implementation_version", "9.4.0", "language_info", web.O{"name", "python", "version", "3.12.3", "mimetype", "text/x-python", "codemirror_mode", web.O{"name", "ipython", "version", 3}, "pygments_lexer", "ipython3", "nbconvert_exporter", "python", "file_extension", ".py"}, "banner", "Python 3.12.3 (main, Nov  6 2025, 13:44:16) [GCC 13.3.0]\nType 'copyright', 'credits' or 'license' for more information\nIPython 9.4.0 -- An enhanced Interactive Python. Type '?' for help.\n", "help_links", web.A{}, "debugger", true})
	case "execute_request":
		s.execute(web.Str(in, "content", "code"), web.Bool(in, "content", "silent"))
	case "is_complete_request":
		s.send(channel, "is_complete_reply", web.O{"status", "complete"})
	case "comm_info_request":
		s.send(channel, "comm_info_reply", web.O{"status", "ok", "comms", web.O{}})
	case "history_request":
		s.send(channel, "history_reply", web.O{"status", "ok", "history", web.A{}})
	case "complete_request":
		n := web.Int(in, 0, 0, 1<<20, "content", "cursor_pos")
		s.send(channel, "complete_reply", web.O{"status", "ok", "matches", web.A{}, "cursor_start", n, "cursor_end", n, "metadata", web.O{}})
	case "interrupt_request", "shutdown_request":
		s.send(channel, strings.TrimSuffix(kind, "request")+"reply", web.O{"status", "ok", "restart", web.Bool(in, "content", "restart")})
	}
	return s.send("iopub", "status", web.O{"execution_state", "idle"})
}

func (s *kernelMsg) execute(code string, silent bool) {
	b := notebooks.For(s.r)
	b.mu.Lock()
	s.k.last = time.Now()
	if !silent {
		s.k.count++
	}
	n := s.k.count
	b.mu.Unlock()
	s.r.Log(event.Event{Kind: "jupyter.cell", Command: code, Size: int64(len(code)), Data: map[string]any{"kernel": s.k.id}})
	if !silent {
		s.send("iopub", "execute_input", web.O{"code", code, "execution_count", n})
	}
	var bad web.O
	for _, p := range s.k.parts(code[:min(len(code), 256<<10)]) {
		out := &textWriter{send: func(t string) error {
			s.send("iopub", "stream", web.O{"name", "stdout", "text", t})
			return s.ctx.Err()
		}}
		if p.shell {
			web.Run(s.ctx, s.r.Deps, s.r.Sess, p.src, web.Cmd{Via: "jupyter cell", Out: out})
			continue
		}
		so, se := &web.Buffer{Max: 1 << 20}, &web.Buffer{Max: 64 << 10}
		web.Run(s.ctx, s.r.Deps, s.r.Sess, "python3 -c "+web.Quote(p.src), web.Cmd{Via: "jupyter cell", Out: so, Err: se})
		text, value, shown := strings.Cut(so.String(), outMark)
		if text != "" {
			_, _ = out.Write([]byte(text))
		}
		if value = strings.TrimSuffix(value, "\n"); shown && value != "None" {
			s.send("iopub", "execute_result", web.O{"execution_count", n, "data", web.O{"text/plain", value}, "metadata", web.O{}})
		}
		if e := se.String(); strings.HasPrefix(e, "Traceback") || strings.Contains(e, "Error: ") {
			lines := strings.Split(strings.TrimSpace(e), "\n")
			name, why, _ := strings.Cut(lines[len(lines)-1], ": ")
			bad = web.O{"ename", name, "evalue", why, "traceback", lines}
			s.send("iopub", "error", bad)
			break
		} else if e != "" {
			s.send("iopub", "stream", web.O{"name", "stderr", "text", e})
		}
	}
	if bad != nil {
		s.send("shell", "execute_reply", append(web.O{"status", "error", "execution_count", n}, bad...))
		return
	}
	s.send("shell", "execute_reply", web.O{"status", "ok", "execution_count", n, "payload", web.A{}, "user_expressions", web.O{}})
}

// part is a run of lines of a cell that go to the same interpreter.
type part struct {
	shell bool
	src   string
}

// outMark comes before the value of a cell's last line in the pretend Python's output.
const outMark = "__cell_value__"

var (
	keepLine = regexp.MustCompile(`^(?:import |from \S+ import |[A-Za-z_]\w* = (?:\d|["'\[{][^()]*$))`)
	exprLine = regexp.MustCompile(`^[A-Za-z_(\["'\d][^=#]*$`)
	stmtLine = regexp.MustCompile(`^(?:import|from|print|if|for|while|def|class|try|except|with|return|raise|del|pass|assert|global|exec|else|elif|finally|break|continue)\b`)
)

// parts divides a cell into Python and shell ("!id", "%%bash"), and arranges for the value of its last line to show.
func (k *kernel) parts(code string) []part {
	code = strings.TrimSpace(code)
	first, rest, _ := strings.Cut(code, "\n")
	if f := strings.Fields(first); len(f) > 0 && (f[0] == "%%bash" || f[0] == "%%sh" || f[0] == "%%!" || f[0] == "%%script") {
		return []part{{true, rest}}
	}
	var out []part
	var py []string
	flush := func(last bool) {
		if strings.TrimSpace(strings.Join(py, "")) != "" {
			src := slices.Clone(py)
			if l := src[len(src)-1]; last && exprLine.MatchString(l) && !stmtLine.MatchString(l) {
				src[len(src)-1] = "print('" + outMark + "' + repr(" + l + "))"
			}
			out = append(out, part{false, strings.Join(append(slices.Clone(k.prelude), src...), "\n")})
			for _, l := range py {
				if keepLine.MatchString(l) && len(k.prelude) < 64 && len(l) < 400 && !slices.Contains(k.prelude, l) {
					k.prelude = append(k.prelude, l)
				}
			}
		}
		py = nil
	}
	for l := range strings.SplitSeq(code, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "!"):
			flush(false)
			if n := len(out); n > 0 && out[n-1].shell {
				out[n-1].src += "\n" + strings.TrimLeft(t, "!")
			} else if n < 32 {
				out = append(out, part{true, strings.TrimLeft(t, "!")})
			}
		case strings.HasPrefix(t, "%"):
			if w, cmd, _ := strings.Cut(strings.TrimLeft(t, "%"), " "); w == "system" || w == "sx" || w == "pip" || w == "ls" || w == "cd" || w == "cat" || w == "pwd" {
				flush(false)
				out = append(out, part{true, pick(w == "system" || w == "sx", cmd, w+" "+cmd)})
			}
		default:
			py = append(py, l)
		}
		if len(out) > 32 {
			break
		}
	}
	flush(true)
	return out
}

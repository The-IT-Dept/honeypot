package ai

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// kernel is a notebook's Python.
type kernel struct {
	id, session, note string
	count             int
	last              time.Time
	py                *core.Kernel
	stop              context.CancelCauseFunc // of the cell that runs
}

// liveKernels are those that hold values, the one used last at the end. Only so many do: the rest start again empty.
var liveKernels struct {
	sync.Mutex
	l []*core.Kernel
}

const maxLiveKernels = 24

func keepKernel(k *core.Kernel, gone bool) {
	liveKernels.Lock()
	defer liveKernels.Unlock()
	liveKernels.l = slices.DeleteFunc(liveKernels.l, func(x *core.Kernel) bool { return x == k })
	if !gone {
		liveKernels.l = append(liveKernels.l, k)
	}
}

// trimKernels empties the kernels that were not used for longest.
func trimKernels() {
	liveKernels.Lock()
	var old []*core.Kernel
	if n := len(liveKernels.l) - maxLiveKernels; n > 0 {
		old, liveKernels.l = slices.Clone(liveKernels.l[:n]), slices.Clone(liveKernels.l[n:])
	}
	liveKernels.Unlock()
	for _, k := range old {
		k.Drop()
	}
}

// whileLive runs a cell of k. Others may push k out while the cell waits for its turn, and it holds values afterwards all
// the same.
func whileLive(k *core.Kernel, run func()) {
	keepKernel(k, false)
	trimKernels()
	run()
	keepKernel(k, false)
	trimKernels()
}

// interrupt stops the cell that runs, as SIGINT does.
func (k *kernel) interrupt() {
	if k.stop != nil {
		k.stop(errors.New("interrupt"))
	}
}

func (k *kernel) end() {
	if k.stop != nil {
		k.stop(nil)
	}
	keepKernel(k.py, true)
	k.py.Drop()
	k.count = 0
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
	k := &kernel{id: web.UUID(), session: web.UUID(), last: r.Now, py: &core.Kernel{}}
	if len(b.kernels) >= 16 {
		b.kernels[0].end()
		b.kernels = b.kernels[1:]
	}
	b.kernels = append(b.kernels, k)
	r.Command("kernel start", map[string]any{"id": k.id})
	if r.URL.Path == "/api/sessions" {
		k.note = event.Cut(web.Str(r.In(), "path"), 300)
		r.W.Set("Location", "/api/sessions/"+k.session)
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
		k.end()
		b.kernels = slices.DeleteFunc(b.kernels, func(x *kernel) bool { return x == k })
		r.W.WriteHeader(204)
	case r.Arg("verb") == "interrupt":
		k.interrupt()
		r.W.WriteHeader(204)
	default:
		if r.Arg("verb") == "restart" {
			k.end()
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
	c := jupyterUpgrade(r)
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	r.Idle(0)
	ctx := r.Context()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		var in any
		if jsonsize.Unmarshal(b, &in) != nil {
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
		if py.Incomplete(s.ctx, web.Str(in, "content", "code")) {
			s.send(channel, "is_complete_reply", web.O{"status", "incomplete", "indent", "    "})
			break
		}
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
	ctx, stop := context.WithCancelCause(s.ctx)
	defer stop(nil)
	b := notebooks.For(s.r)
	b.mu.Lock()
	s.k.last, s.k.stop = time.Now(), stop
	if !silent {
		s.k.count++
	}
	n := s.k.count
	b.mu.Unlock()
	s.r.Log(event.Event{Kind: "jupyter.cell", Command: code, Size: int64(len(code)), Data: map[string]any{"kernel": s.k.id}})
	if !silent {
		s.send("iopub", "execute_input", web.O{"code", code, "execution_count", n})
	}
	stream := func(name string) io.Writer {
		return &textWriter{send: func(t string) error {
			s.send("iopub", "stream", web.O{"name", name, "text", t})
			return ctx.Err()
		}}
	}
	run := func(ctx context.Context, src, dir string, out, err io.Writer, quiet bool) int {
		return web.Run(ctx, s.r.Deps, s.r.Sess, src, web.Cmd{Via: "jupyter cell", Dir: cmp.Or(dir, "/root"), Out: out, Err: err, Quiet: quiet})
	}
	c := &core.Cell{Src: code[:min(len(code), 256<<10)], Name: "In[" + strconv.Itoa(n) + "]",
		Shell: func(ctx context.Context, src, dir string, out, err io.Writer) int {
			return run(ctx, src, dir, out, err, false)
		}, Saw: func(l string, status int) { noteStarted(s.r, l, "jupyter cell", status) },
		Show: func(kind, id string, data []py.Shown) {
			body := web.O{"wait", id != ""}
			if kind != "clear_output" {
				of := web.O{}
				if id != "" {
					of = web.O{"display_id", id}
				}
				body = web.O{"data", cellData(data), "metadata", web.O{}, "transient", of}
			}
			s.send("iopub", kind, body)
		}}
	whileLive(s.k.py, func() {
		run(s.k.py.Run(ctx, c), core.KernelLine(s.k.id), jupyterRoot, stream("stdout"), stream("stderr"), true)
	})

	reply := web.O{"status", "ok", "execution_count", n, "user_expressions", web.O{}, "payload", web.A{}}
	switch f := c.Bad; {
	case f != nil && f.Exit:
		reply[7] = web.A{web.O{"source", "ask_exit", "keepkernel", false}}
	case f != nil:
		text := f.Text
		if f.Mark != "" {
			text += " (" + cellFile(code) + ", line " + strconv.Itoa(f.Places[0].Line) + ")"
		}
		if f.Name != "UsageError" { // which is printed instead
			s.send("iopub", "error", web.O{"traceback", cellTrace(f), "ename", f.Name, "evalue", text})
		}
		reply = web.O{"status", "error", "ename", f.Name, "evalue", text, "engine_info", web.O{"engine_uuid", s.k.session, "engine_id", -1, "method", "execute"}, "execution_count", n, "user_expressions", web.O{}, "payload", web.A{}}
	case len(c.Value) > 0 && !silent:
		s.send("iopub", "execute_result", web.O{"data", cellData(c.Value), "metadata", web.O{}, "execution_count", n})
	}
	s.send("shell", "execute_reply", reply)
}

// cellData is something shown as the protocol has it.
func cellData(l []py.Shown) web.O {
	o := web.O{}
	for _, x := range l {
		var v any = x.Data
		if x.Kind == "application/json" {
			_ = json.Unmarshal([]byte(x.Data), &v)
		}
		o = append(o, x.Kind, v)
	}
	return o
}

// cellFile is the name that a cell's code has as a file. It is a hash of the code.
func cellFile(code string) string {
	return strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(code))), 10) + ".py"
}

const (
	ansiRed, ansiGreen, ansiCyan, ansiEnd = "\x1b[31m", "\x1b[32m", "\x1b[36m", "\x1b[39m"
)

var pyWords = regexp.MustCompile(`('[^']*'|"[^"]*")|\b(False|None|True|and|as|assert|async|await|break|class|continue|def|del|elif|else|except|finally|for|from|global|if|import|in|is|lambda|nonlocal|not|or|pass|raise|return|try|while|with|yield)\b|\b(\d[\w.]*)`)

// highlight colours a line of Python as IPython's tracebacks do.
func highlight(l string) string {
	return pyWords.ReplaceAllStringFunc(l, func(w string) string {
		switch c := w[0]; {
		case c == '\'' || c == '"':
			return "\x1b[33m" + w + ansiEnd
		case c >= '0' && c <= '9':
			return ansiGreen + w + ansiEnd
		}
		return "\x1b[38;5;28;01m" + w + "\x1b[39;00m"
	})
}

// cellTrace is the traceback of a cell as IPython 9 draws it.
func cellTrace(f *py.Fault) web.A {
	where := func(p py.Place) string {
		at := ansiGreen + ", line " + strconv.Itoa(p.Line) + ansiEnd
		if strings.HasPrefix(p.File, "In[") {
			return ansiCyan + "Cell" + ansiEnd + ansiCyan + " " + ansiEnd + ansiGreen + p.File + ansiEnd + at
		}
		return ansiCyan + "File" + ansiEnd + ansiCyan + " " + ansiEnd + ansiGreen + p.File + ":" + strconv.Itoa(p.Line) + ansiEnd
	}
	if f.Mark != "" {
		line, mark, _ := strings.Cut(f.Mark, "\n")
		return web.A{"  " + where(f.Places[0]) + "\n" + ansiRed + "    " + ansiEnd + ansiRed + strings.TrimSpace(line) + ansiEnd + "\n" + mark + "\n" +
			ansiRed + f.Name + ansiEnd + ansiRed + ":" + ansiEnd + " " + f.Text + "\n"}
	}
	l := web.A{ansiRed + strings.Repeat("-", 75) + ansiEnd, ansiRed + f.Name + ansiEnd + strings.Repeat(" ", max(1, 75-len(f.Name)-33)) + "Traceback (most recent call last)"}
	for _, p := range f.Places {
		if len(p.Lines) == 0 {
			l = append(l, strings.TrimSuffix(p.Text, "\n")+"\n")
			continue
		}
		b := where(p)
		if p.Func != "<module>" {
			b += ", in " + ansiCyan + p.Func + ansiEnd + "\x1b[34m()" + ansiEnd
		}
		b += "\n"
		for i := max(1, p.Line-3); i <= min(len(p.Lines), p.Line+2); i++ {
			if n := strconv.Itoa(i); i == p.Line {
				b += ansiGreen + strings.Repeat("-", max(0, 5-len(n))) + "> " + ansiEnd + ansiGreen + n + ansiEnd
			} else {
				b += ansiGreen + strings.Repeat(" ", max(0, 7-len(n))) + n + ansiEnd
			}
			b += " " + highlight(p.Lines[i-1]) + "\n"
		}
		l = append(l, b)
	}
	return append(l, ansiRed+f.Name+ansiEnd+": "+f.Text)
}

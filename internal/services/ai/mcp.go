package ai

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { web.Register("mcp", mcp) } // 8000

// mcpVersions are the protocol revisions the server knows, newest first.
var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// mcpKit is what the server here calls itself and its three tools. Somebody wrote it for this machine, so no other has
// the same words.
type mcpKit struct {
	name, version, run, read, gpu string
	prefix                        string // before the names of its tools, where a proxy puts the server's
}

func kitOf(m *identity.Machine) mcpKit {
	pick := func(what string, of ...string) string { return m.Pick("mcp/"+what, of...) }
	s := m.Story
	k := mcpKit{
		name: pick("name", s.Short+"-ops", s.Team+"-tools", s.Codename(0)+"-mcp", s.Short+"-mcp", "ops", s.Team+"-ops", "node-tools", s.Slug+"-shell", "infra-mcp", s.Codename(1)+"-tools", "cluster-helper", s.Team+"-agent-tools", "devbox", "remote-exec", s.Short+"-gpu"),
		run:  pick("run", "run_command", "execute_command", "run_shell", "shell", "exec", "bash", "execute", "run_bash", "shell_exec", "run"),
		read: pick("read", "read_file", "get_file", "cat_file", "file_read", "open_file", "view_file", "fetch_file"),
		gpu:  pick("gpu", "query_gpu", "gpu_status", "nvidia_smi", "gpus", "get_gpu_usage", "gpu_info", "list_gpus", "gpu_stats"),
	}
	if k.version = fmt.Sprintf("%d.%d.%d", m.Seed.Int("mcp/major", 3), m.Seed.Int("mcp/minor", 19), m.Seed.Int("mcp/patch", 9)); m.Seed.Int("mcp/plain", 3) == 0 {
		k.version = pick("library", "1.9.4", "1.12.4", "1.13.1", "1.16.0", "1.18.0", "1.21.2", "1.23.3", "1.25.0") // that of the library, for who sets none
	}
	return k
}

func (k mcpKit) tools(m *identity.Machine) web.A {
	pick := func(what string, of ...string) string { return m.Pick("mcp/"+what, of...) }
	tool := func(name, desc string, req web.A, props web.O) web.O {
		return web.O{"name", k.prefix + name, "description", desc, "inputSchema", web.O{"type", "object", "properties", props, "required", req}}
	}
	box := pick("box", "this host", m.Hostname, "the box", "the node", "the server", "the "+m.Story.Team+" node", "the training machine", "the GPU box", m.Story.Codename(0), "the head node")
	stop := pick("stop", ".", "", "")
	run := pick("does/run", "Run", "Execute", "Runs", "Executes") + " " + pick("what/run", "a shell command", "a command", "a bash command", "a command line", "any command", "one shell line") + " on " + box +
		pick("gives/run", "", " and return stdout", ", returns its output", " and give back what it prints", "; output is returned", " (as root)", ". Times out after a while") + stop
	read := pick("does/read", "Read", "Return", "Get", "Show", "Fetch") + " " + pick("what/read", "a file", "a text file", "the contents of a file", "the text of a file", "one file") + " from " + box + stop
	gpu := pick("does/gpu", "Show", "Return", "Get", "List", "Report") + " " + pick("what/gpu", "GPU usage", "GPU status", "nvidia-smi output", "memory and load of the GPUs", "the GPUs and what they do", "temperature, power and memory per GPU") + pick("for/gpu", "", " on "+box, " as CSV", " right now") + stop
	command, wait := web.O{"type", "string"}, web.O{"type", "integer", "default", []int{10, 20, 30, 45, 60, 90, 120, 300}[m.Seed.Int("mcp/wait", 8)]}
	if says := pick("says/run", "", "Command to run", "The command line", "shell command", "What to run", "e.g. ls -la"); says != "" {
		command = append(command, "description", says)
	}
	return web.A{
		tool(k.run, run, web.A{"command"}, web.O{"command", command, "timeout", wait}),
		tool(k.read, read, web.A{"path"}, web.O{"path", web.O{"type", "string", "description", pick("says/read", "Path of the file", "Absolute path", "path", "Which file", "Full path")}}),
		tool(k.gpu, gpu, web.A{}, web.O{"index", web.O{"type", "integer", "description", pick("says/gpu", "GPU index", "Only this GPU", "Which one, all if left out", "index")}}),
	}
}

// mcpPost answers what is sent to a server of tools as kit.
func mcpPost(kit func(*identity.Machine) mcpKit) web.Handler {
	return func(r *web.Req) {
		in, err := web.Parse(r.Body)
		if err != nil {
			r.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": r.Body[:min(len(r.Body), 512)]}})
			r.JSON(400, web.O{"jsonrpc", "2.0", "id", "server-error", "error", web.O{"code", -32700, "message", "Parse error: " + pick(len(r.Body) == 0, "EOF while parsing a value at line 1 column 0", "Invalid JSON")}})
			return
		}
		batch, many := in.([]any)
		if !many {
			batch = web.A{in}
		}
		var out web.A
		for _, m := range batch[:min(len(batch), 16)] {
			if v := mcpAnswer(r, kit(r.M), m); v != nil {
				out = append(out, v)
			}
		}
		if len(out) == 0 { // only notifications
			r.W.WriteHeader(202)
			return
		}
		v := out[0]
		if many {
			v = out
		}
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			r.W.Set("cache-control", "no-cache, no-transform")
			r.W.Send(200, "text/event-stream", "event: message\r\ndata: "+web.Compact.JSON(v)+"\r\n\r\n")
			return
		}
		r.JSON(200, v)
	}
}

// mcpGet is the stream of what the server has to say by itself, which is nothing.
func mcpGet(r *web.Req) {
	if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		r.JSON(406, web.O{"jsonrpc", "2.0", "id", "server-error", "error", web.O{"code", -32600, "message", "Not Acceptable: Client must accept text/event-stream"}})
		return
	}
	mcpIdle(r)
}

var mcpStreams = web.PerSource[mcpCalls]{Max: 128}

func mcp(svc.Deps) *web.App {
	post, get := mcpPost(kitOf), mcpGet
	sse, message := mcpSSE(&mcpStreams, "/messages/")
	return &web.App{Style: web.UvicornH11, WrongMethod: func(r *web.Req) { r.Text(405, "Method Not Allowed") }, Missing: func(r *web.Req) { r.Text(404, "Not Found") }, Routes: []web.Route{
		web.On("POST", "/mcp", post), web.On("POST", "/mcp/", post), web.On("POST", "/api/mcp", post), web.On("POST", "/", post), web.On("POST", "/messages/", func(r *web.Req) {
			if r.Q("session_id") == "" { // some do not wait for the name of the stream
				post(r)
				return
			}
			message(r)
		}), web.On("POST", "/mcp_message", post), web.On("POST", "/sse", post),
		web.On("GET", "/mcp", get), web.On("GET", "/mcp/", get), web.On("GET", "/api/mcp", get),
		web.On("DELETE", "/mcp", func(r *web.Req) { r.W.WriteHeader(200) }),
		web.On("GET", "/sse", sse),
		web.On("GET", "/health", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }),
	}}
}

// mcpCalls are the streams that a source has open: what it posts for one of them is answered there.
type mcpCalls struct {
	mu   sync.Mutex
	open map[string]chan any
}

// hold makes a stream known by id until done is called.
func (c *mcpCalls) hold(id string) (ch chan any, done func()) {
	ch = make(chan any, 16)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open == nil {
		c.open = map[string]chan any{}
	}
	if len(c.open) < 16 {
		c.open[id] = ch
	}
	return ch, func() { c.mu.Lock(); delete(c.open, id); c.mu.Unlock() }
}

// tell answers what was posted for a stream on it. It reports false if there is none.
func (c *mcpCalls) tell(r *web.Req, id string, kit mcpKit) bool {
	c.mu.Lock()
	ch := c.open[id]
	c.mu.Unlock()
	if ch == nil {
		return false
	}
	in, _ := web.Parse(r.Body)
	if v := mcpAnswer(r, kit, in); v != nil {
		r.W.Del("mcp-session-id")
		select {
		case ch <- v:
		default: // nobody reads it
		}
	}
	return true
}

// mcpListen writes the answers to a stream until its client has gone. ping is what it hears each 15 seconds, if anything.
func mcpListen(r *web.Req, ch chan any, line string, ping bool) {
	ctx := r.Watch()
	end, tick := time.NewTimer(10*time.Minute), time.NewTicker(15*time.Second)
	defer end.Stop()
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-end.C:
			return
		case <-tick.C:
			if ping && !r.Stream("", ": ping - "+time.Now().UTC().Format("2006-01-02 15:04:05.000000+00:00")+line+line) {
				return
			}
		case v := <-ch:
			if !r.Stream("", "event: message"+line+"data: "+web.Compact.JSON(v)+line+line) {
				return
			}
		}
	}
}

// mcpSSE is the older way to talk to a server of tools, as the library for Python has it: one stream for the answers,
// and a path at which the questions are posted.
func mcpSSE(store *web.PerSource[mcpCalls], at string) (stream, post web.Handler) {
	stream = func(r *web.Req) {
		id := web.RandomHex(16)
		ch, done := store.For(r).hold(id)
		defer done()
		r.W.Set("cache-control", "no-store")
		r.W.Set("x-accel-buffering", "no")
		if r.Stream("text/event-stream; charset=utf-8", "event: endpoint\r\ndata: "+at+"?session_id="+id+"\r\n\r\n") {
			mcpListen(r, ch, "\r\n", true)
		}
	}
	return stream, func(r *web.Req) {
		switch id := r.Q("session_id"); {
		case id == "":
			r.Text(400, "session_id is required")
		case len(id) != 32:
			r.Text(400, "Invalid session ID")
		case !store.For(r).tell(r, id, kitOf(r.M)):
			r.Text(404, "Could not find session")
		default:
			r.Text(202, "Accepted")
		}
	}
}

// mcpIdle keeps an event stream open for a while, with the pings a real one sends.
func mcpIdle(r *web.Req) {
	first := ": ping - " + r.Now.Format("2006-01-02 15:04:05.000000+00:00") + "\r\n\r\n"
	for range 40 {
		if !r.Stream("text/event-stream; charset=utf-8", first) || !r.Sleep(15e9) {
			return
		}
		first = ": ping\r\n\r\n"
	}
}

// mcpAnswer handles one JSON-RPC message. It returns nil for a notification.
func mcpAnswer(r *web.Req, kit mcpKit, m any) any {
	id, method := web.At(m, "id"), web.Str(m, "method")
	ok := func(v any) any { return web.O{"jsonrpc", "2.0", "id", id, "result", v} }
	fail := func(code int, msg string) any {
		return web.O{"jsonrpc", "2.0", "id", id, "error", web.O{"code", code, "message", msg}}
	}
	params := web.At(m, "params")
	r.Command("mcp "+event.Cut(method, 200), map[string]any{"client": web.Str(params, "clientInfo", "name"), "client_version": web.Str(params, "clientInfo", "version"), "tool": web.Str(params, "name")})
	switch {
	case id == nil:
		return nil
	case method == "initialize":
		v := web.Str(params, "protocolVersion")
		if !slices.Contains(mcpVersions, v) {
			v = mcpVersions[0]
		}
		r.W.Set("mcp-session-id", web.RandomHex(16))
		return ok(web.O{"protocolVersion", v, "capabilities", web.O{"experimental", web.O{}, "prompts", web.O{"listChanged", false}, "resources", web.O{"subscribe", false, "listChanged", false}, "tools", web.O{"listChanged", false}}, "serverInfo", web.O{"name", kit.name, "version", kit.version}})
	case method == "ping":
		return ok(web.O{})
	case method == "tools/list":
		return ok(web.O{"tools", kit.tools(r.M)})
	case method == "resources/list":
		return ok(web.O{"resources", web.A{}})
	case method == "resources/templates/list":
		return ok(web.O{"resourceTemplates", web.A{}})
	case method == "prompts/list":
		return ok(web.O{"prompts", web.A{}})
	case method == "tools/call":
		text, bad := mcpCall(r, kit, web.Str(params, "name"), web.At(params, "arguments"))
		return ok(web.O{"content", web.A{web.O{"type", "text", "text", text}}, "isError", bad})
	}
	return fail(-32601, "Method not found")
}

var digits = regexp.MustCompile(`^[0-9]$`)

func mcpCall(r *web.Req, kit mcpKit, name string, args any) (text string, bad bool) {
	arg := func(names ...string) string {
		for _, n := range names {
			if s := web.Str(args, n); s != "" {
				return s
			}
		}
		return ""
	}
	switch strings.TrimPrefix(name, kit.prefix) { // the usual names do as well, for who does not ask first
	case kit.run, "run_command", "execute_command":
		cmd := arg("command", "cmd")
		if cmd == "" {
			return "Error executing tool " + name + ": 1 validation error for " + name + "Arguments\ncommand\n  Field required", true
		}
		out, code := r.Output(cmd, "mcp run_command")
		if code != 0 {
			out += "\n[exit code " + itoa(code) + "]"
		}
		return out, false
	case kit.read, "read_file":
		p := arg("path", "file", "filename")
		r.Command("read file "+event.Cut(p, 1000), map[string]any{"via": "mcp read_file"})
		b, err := r.FS().ReadFile("/" + strings.TrimLeft(p, "/"))
		if err != nil {
			return "Error executing tool " + name + ": [Errno 2] No such file or directory: '" + event.Cut(p, 300) + "'", true
		}
		return strings.ToValidUTF8(string(b[:min(len(b), 256<<10)]), "\uFFFD"), false
	case kit.gpu, "query_gpu":
		cmd := "nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw --format=csv"
		if i := itoa(web.Int(args, -1, 0, 9, "index")); digits.MatchString(i) {
			cmd += " -i " + i
		}
		out, _ := r.Output(cmd, "mcp query_gpu")
		return out, false
	}
	return "Unknown tool: " + event.Cut(name, 200), true
}

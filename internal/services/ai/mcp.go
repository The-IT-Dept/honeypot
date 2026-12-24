package ai

import (
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { web.Register("mcp", mcp) } // 8000

// mcpVersions are the protocol revisions the server knows, newest first.
var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

func mcpTools() web.A {
	tool := func(name, desc string, req web.A, props web.O) web.O {
		return web.O{"name", name, "description", desc, "inputSchema", web.O{"type", "object", "properties", props, "required", req}}
	}
	return web.A{
		tool("run_command", "Run a shell command on the GPU server and return its output.", web.A{"command"}, web.O{"command", web.O{"type", "string", "description", "The command line to run"}, "timeout", web.O{"type", "integer", "default", 30}}),
		tool("read_file", "Read a text file from the GPU server.", web.A{"path"}, web.O{"path", web.O{"type", "string", "description", "Absolute path of the file"}}),
		tool("query_gpu", "Show utilisation, memory, temperature and power of every GPU.", web.A{}, web.O{"index", web.O{"type", "integer", "description", "Only this GPU"}}),
	}
}

func mcp(svc.Deps) *web.App {
	post := func(r *web.Req) {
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
			if v := mcpAnswer(r, m); v != nil {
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
	get := func(r *web.Req) {
		if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			r.JSON(406, web.O{"jsonrpc", "2.0", "id", "server-error", "error", web.O{"code", -32600, "message", "Not Acceptable: Client must accept text/event-stream"}})
			return
		}
		mcpIdle(r, "")
	}
	return &web.App{Style: web.Uvicorn, WrongMethod: func(r *web.Req) { r.Text(405, "Method Not Allowed") }, Missing: func(r *web.Req) { r.Text(404, "Not Found") }, Routes: []web.Route{
		web.On("POST", "/mcp", post), web.On("POST", "/mcp/", post), web.On("POST", "/api/mcp", post), web.On("POST", "/", post), web.On("POST", "/messages/", post), web.On("POST", "/mcp_message", post), web.On("POST", "/sse", post),
		web.On("GET", "/mcp", get), web.On("GET", "/mcp/", get), web.On("GET", "/api/mcp", get),
		web.On("DELETE", "/mcp", func(r *web.Req) { r.W.WriteHeader(200) }),
		web.On("GET", "/sse", func(r *web.Req) {
			mcpIdle(r, "event: endpoint\r\ndata: /messages/?session_id="+web.RandomHex(16)+"\r\n\r\n")
		}),
		web.On("GET", "/health", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }),
	}}
}

// mcpIdle keeps an event stream open for a while, with the pings a real one sends.
func mcpIdle(r *web.Req, first string) {
	if first == "" {
		first = ": ping - " + r.Now.Format("2006-01-02 15:04:05.000000+00:00") + "\r\n\r\n"
	}
	for range 40 {
		if !r.Stream("text/event-stream; charset=utf-8", first) || !r.Sleep(15e9) {
			return
		}
		first = ": ping\r\n\r\n"
	}
}

// mcpAnswer handles one JSON-RPC message. It returns nil for a notification.
func mcpAnswer(r *web.Req, m any) any {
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
		return ok(web.O{"protocolVersion", v, "capabilities", web.O{"experimental", web.O{}, "prompts", web.O{"listChanged", false}, "resources", web.O{"subscribe", false, "listChanged", false}, "tools", web.O{"listChanged", false}}, "serverInfo", web.O{"name", "gpu-ops", "version", "1.4.0"}})
	case method == "ping":
		return ok(web.O{})
	case method == "tools/list":
		return ok(web.O{"tools", mcpTools()})
	case method == "resources/list":
		return ok(web.O{"resources", web.A{}})
	case method == "resources/templates/list":
		return ok(web.O{"resourceTemplates", web.A{}})
	case method == "prompts/list":
		return ok(web.O{"prompts", web.A{}})
	case method == "tools/call":
		text, bad := mcpCall(r, web.Str(params, "name"), web.At(params, "arguments"))
		return ok(web.O{"content", web.A{web.O{"type", "text", "text", text}}, "isError", bad})
	}
	return fail(-32601, "Method not found")
}

var digits = regexp.MustCompile(`^[0-9]$`)

func mcpCall(r *web.Req, name string, args any) (text string, bad bool) {
	arg := func(names ...string) string {
		for _, n := range names {
			if s := web.Str(args, n); s != "" {
				return s
			}
		}
		return ""
	}
	switch name {
	case "run_command":
		cmd := arg("command", "cmd")
		if cmd == "" {
			return "Error executing tool run_command: 1 validation error for run_commandArguments\ncommand\n  Field required", true
		}
		out, code := r.Output(cmd, "mcp run_command")
		if code != 0 {
			out += "\n[exit code " + itoa(code) + "]"
		}
		return out, false
	case "read_file":
		p := arg("path", "file", "filename")
		r.Command("read file "+event.Cut(p, 1000), map[string]any{"via": "mcp read_file"})
		b, err := r.FS().ReadFile("/" + strings.TrimLeft(p, "/"))
		if err != nil {
			return "Error executing tool read_file: [Errno 2] No such file or directory: '" + event.Cut(p, 300) + "'", true
		}
		return strings.ToValidUTF8(string(b[:min(len(b), 256<<10)]), "\uFFFD"), false
	case "query_gpu":
		cmd := "nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw --format=csv"
		if i := itoa(web.Int(args, -1, 0, 9, "index")); digits.MatchString(i) {
			cmd += " -i " + i
		}
		out, _ := r.Output(cmd, "mcp query_gpu")
		return out, false
	}
	return "Unknown tool: " + event.Cut(name, 200), true
}

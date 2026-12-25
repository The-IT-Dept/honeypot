package ai

import (
	"context"
	"math/rand/v2"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("openclaw", openclaw) } // 18789

// The gateway of OpenClaw, an assistant that lives on somebody's machine and has a shell there. Whoever reaches one that
// asks for no token, or has the token, tells it what to do.

const (
	clawHome    = "/root/.openclaw"
	clawSession = "agent:main:main"
	clawMost    = 40       // turns of a conversation that are kept
	clawKeep    = 4 << 10  // of each of them
	clawRoom    = 32 << 10 // of the settings that somebody makes
)

// clawDesk is what the gateway keeps for a source: the conversation and the settings.
type clawDesk struct {
	mu     sync.Mutex
	turns  []mind.Turn
	at     []time.Time
	config web.O
}

var clawIndent = web.Format{Comma: ",", Colon: ": ", Indent: "  "}

var clawDesks = web.PerSource[clawDesk]{Max: 128}

func openclaw(svc.Deps) *web.App {
	style := web.Node
	style.Types = [][2]string{{".js", "application/javascript; charset=utf-8"}, {".css", "text/css; charset=utf-8"}, {".ico", "image/x-icon"}}
	style.FileHead = func(r *web.Req, _ string, _ int64) { r.W.Set("Cache-Control", "no-cache") }
	page := func(r *web.Req) {
		r.W.Set("X-Frame-Options", "DENY")
		r.W.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' ws: wss:")
		r.W.Set("X-Content-Type-Options", "nosniff")
		r.W.Set("Referrer-Policy", "no-referrer")
	}
	return &web.App{Front: "openclaw/" + world.ClawVersion, Style: style, MaxBody: 2 << 20,
		Before: func(r *web.Req) bool {
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				clawSocket(r)
				return false
			}
			r.W.Set("X-Content-Type-Options", "nosniff")
			r.W.Set("Referrer-Policy", "no-referrer")
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.HasPrefix(r.URL.Path, "/__openclaw__/") {
				page(r)
			}
			return true
		},
		Missing: func(r *web.Req) {
			switch p := r.URL.Path; {
			case r.Method != http.MethodGet && r.Method != http.MethodHead:
				r.Text(405, "Method Not Allowed")
			case p == "/ui" || strings.HasPrefix(p, "/ui/") || slices.Contains(strings.Fields(".js .css .json .map .svg .png .jpg .jpeg .gif .webp .ico .txt"), path.Ext(p)):
				r.Text(404, "Not Found")
			default: // the program in the browser knows what the path means
				r.Front("index.html")
			}
		},
		WrongMethod: func(r *web.Req) { r.Text(405, "Method Not Allowed") },
		Routes: []web.Route{
			web.On("GET", "/__openclaw/control-ui-config.json", func(r *web.Req) {
				r.W.Set("Cache-Control", "no-cache")
				r.JSON(200, web.O{"basePath", "", "assistantName", world.ClawName(r.M), "assistantAvatar", world.ClawName(r.M)[:1], "assistantAgentId", "main"})
			}),
			web.On("GET", "/avatar/{agent}", func(r *web.Req) {
				if r.Q("meta") == "1" {
					r.JSON(200, web.O{"avatarUrl", nil})
					return
				}
				r.Text(404, "Not Found")
			}),
			web.On("GET", "/__openclaw__/{rest...}", func(r *web.Req) {
				if clawKnows(r, r.Bearer(), "") {
					r.Text(404, "not found")
					return
				}
				clawDenies(r)
			}),
			web.On("GET", "/tools/invoke", func(r *web.Req) { r.W.Set("Allow", "POST"); r.Text(405, "Method Not Allowed") }),
			web.On("POST", "/tools/invoke", clawInvoke),
		}}
}

func clawDenies(r *web.Req) {
	r.JSON(401, web.O{"error", web.O{"message", "Unauthorized", "type", "unauthorized"}})
}

// clawKnows reports whether a token or password opens the gateway.
func clawKnows(r *web.Req, token, password string) bool {
	if world.OpenGateway(r.M) {
		return true
	}
	word := event.Cut(pick(token == "", password, token), 512)
	if word == "" {
		return false
	}
	if word == world.ClawToken(r.M) {
		r.Log(event.Event{Kind: event.Login, User: "openclaw", Password: word, UserAgent: r.UserAgent(), Data: map[string]any{"accepted": true, "how": "gateway token"}})
		return true
	}
	return r.Login("openclaw", word, "gateway token", "openclaw")
}

// clawInvoke is a tool called over HTTP. The shell is not among those.
func clawInvoke(r *web.Req) {
	if !clawKnows(r, r.Bearer(), "") {
		clawDenies(r)
		return
	}
	name := strings.TrimSpace(web.Str(r.In(), "tool"))
	if name == "" {
		r.JSON(400, web.O{"error", web.O{"message", "tools.invoke requires body.tool", "type", "invalid_request_error"}})
		return
	}
	args, _ := web.At(parsed(r), "args").(web.O)
	r.Command("openclaw tool "+event.Cut(name, 100)+" "+event.Cut(web.Compact.JSON(args), 8<<10), map[string]any{"via": "openclaw"})
	var v web.O
	switch name {
	case "agents_list":
		v = web.O{"requester", "main", "allowAny", false, "agents", web.A{web.O{"id", "main", "configured", false}}}
	case "sessions_list":
		l := clawSessions(r)
		v = web.O{"count", len(l), "sessions", l}
	case "web_fetch":
		r.Log(event.Event{Kind: event.Download, URL: event.Cut(web.Str(args, "url"), 2000), Data: map[string]any{"outcome": "refused", "tool": "openclaw"}})
		r.JSON(500, web.O{"ok", false, "error", web.O{"type", "tool_error", "message", "tool execution failed"}})
		return
	default:
		r.JSON(404, web.O{"ok", false, "error", web.O{"type", "not_found", "message", "Tool not available: " + event.Cut(name, 300)}})
		return
	}
	r.JSON(200, web.O{"ok", true, "result", web.O{"content", web.A{web.O{"type", "text", "text", clawIndent.JSON(v)}}, "details", v}})
}

// clawCall is one request over the socket, and wire the connection that it came by.
type clawCall struct {
	*web.Req
	wire         *clawWire
	id           any
	method       string
	params       any
	conn, client string
}

type clawWire struct {
	c   *websocket.Conn
	ctx context.Context
	seq atomic.Int64
}

func (w *clawWire) send(v web.O) bool {
	return w.c.Write(w.ctx, websocket.MessageText, []byte(web.Compact.JSON(v))) == nil
}

func (w *clawWire) event(name string, payload web.O) bool {
	return w.send(web.O{"type", "event", "event", name, "payload", payload, "seq", w.seq.Add(1)})
}

func (c *clawCall) ok(v any) { c.wire.send(web.O{"type", "res", "id", c.id, "ok", true, "payload", v}) }

func (c *clawCall) bad(code, msg string, more ...any) {
	c.wire.send(web.O{"type", "res", "id", c.id, "ok", false, "error", append(web.O{"code", code, "message", msg}, more...)})
}

// clawSocket is where everything happens: the first message has to be connect, with the token in it.
func clawSocket(r *web.Req) {
	c := r.Upgrade()
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	r.Idle(0)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	w := &clawWire{c: c, ctx: ctx}
	w.send(web.O{"type", "event", "event", "connect.challenge", "payload", web.O{"nonce", web.UUID(), "ts", time.Now().UnixMilli()}})
	conn, client := web.UUID(), ""
	read := func(wait time.Duration) (call *clawCall, ok bool) {
		ctx, done := context.WithTimeout(ctx, wait)
		defer done()
		_, b, err := c.Read(ctx)
		if err != nil {
			return nil, false
		}
		v, err := web.Parse(b)
		if err != nil || web.Str(v, "type") != "req" || web.Str(v, "id") == "" || web.Str(v, "method") == "" {
			r.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": b[:min(len(b), 4096)], "via": "openclaw"}})
			return &clawCall{Req: r, wire: w, id: "invalid"}, true
		}
		r.Now = time.Now().UTC() // the socket stays open for hours
		return &clawCall{Req: r, wire: w, id: event.Cut(web.Str(v, "id"), 200), method: event.Cut(web.Str(v, "method"), 200), params: web.At(v, "params"), conn: conn, client: client}, true
	}
	leave := func(why string) { _ = c.Close(websocket.StatusPolicyViolation, event.Cut(why, 120)) }
	call, ok := read(10 * time.Second)
	switch {
	case !ok:
		return
	case call.method == "":
		leave("invalid request frame")
		return
	case call.method != "connect":
		r.Command("openclaw "+call.method, map[string]any{"via": "openclaw", "params": event.Cut(web.Compact.JSON(call.params), 4096)})
		call.bad("INVALID_REQUEST", "invalid handshake: first request must be connect")
		leave("invalid handshake: first request must be connect")
		return
	case web.Str(call.params, "client", "id") == "":
		call.bad("INVALID_REQUEST", "invalid connect params: must have required property 'client'")
		leave("invalid connect params: must have required property 'client'")
		return
	case web.Int(call.params, 0, 0, 1000, "maxProtocol") < 3 || web.Int(call.params, 0, 0, 1000, "minProtocol") > 3:
		call.bad("INVALID_REQUEST", "protocol mismatch", "details", web.O{"expectedProtocol", 3})
		_ = c.Close(websocket.StatusProtocolError, "protocol mismatch")
		return
	}
	client = event.Cut(web.Str(call.params, "client", "id"), 100)
	token, password := web.Str(call.params, "auth", "token"), web.Str(call.params, "auth", "password")
	r.Command("openclaw connect", map[string]any{"via": "openclaw", "client": client, "client_version": event.Cut(web.Str(call.params, "client", "version"), 100), "origin": event.Cut(r.Header.Get("Origin"), 300), "scopes": web.Strs(call.params, "scopes")})
	if !clawKnows(r, token, password) {
		why, code := "token_mismatch", "AUTH_TOKEN_MISMATCH"
		if token == "" && password == "" {
			why, code = "token_missing", "AUTH_TOKEN_MISSING"
		}
		hint := "provide gateway auth token"
		switch client {
		case "cli":
			hint = "set gateway.remote.token to match gateway.auth.token"
		case "openclaw-control-ui", "webchat":
			hint = "open the dashboard URL and paste the token in Control UI settings"
		}
		msg := "unauthorized: gateway " + strings.ReplaceAll(why, "_", " ") + " (" + hint + ")"
		call.bad("INVALID_REQUEST", msg, "details", web.O{"code", code, "authReason", why})
		leave(msg)
		return
	}
	call.conn = conn
	call.ok(clawHello(call))
	r.Sess.Go(func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case at := <-t.C:
				w.event("tick", web.O{"ts", at.UnixMilli()})
			}
		}
	})
	for {
		call, ok := read(6 * time.Hour)
		if !ok {
			return
		}
		if call.method == "" {
			call.bad("INVALID_REQUEST", "invalid request frame: must have required property 'type'")
			continue
		}
		clawAnswer(call)
	}
}

// clawMethods are those that a gateway without channels has.
var clawMethods = strings.Fields("health doctor.memory.status logs.tail channels.status channels.logout status usage.status usage.cost tts.status tts.providers tts.enable tts.disable tts.convert tts.setProvider config.get config.set config.apply config.patch config.schema exec.approvals.get exec.approvals.set exec.approvals.node.get exec.approvals.node.set exec.approval.request exec.approval.waitDecision exec.approval.resolve wizard.start wizard.next wizard.cancel wizard.status talk.config talk.mode models.list tools.catalog agents.list agents.create agents.update agents.delete agents.files.list agents.files.get agents.files.set skills.status skills.bins skills.install skills.update update.run voicewake.get voicewake.set secrets.reload sessions.list sessions.preview sessions.patch sessions.reset sessions.delete sessions.compact last-heartbeat set-heartbeats wake node.pair.request node.pair.list node.pair.approve node.pair.reject node.pair.verify device.pair.list device.pair.approve device.pair.reject device.pair.remove device.token.rotate device.token.revoke node.rename node.list node.describe node.invoke node.invoke.result node.event cron.list cron.status cron.add cron.update cron.remove cron.run cron.runs system-presence system-event send agent agent.identity.get agent.wait browser.request chat.history chat.abort chat.send")

func clawHello(c *clawCall) web.O {
	return web.O{"type", "hello-ok", "protocol", 3, "server", web.O{"version", world.ClawVersion, "connId", c.conn},
		"features", web.O{"methods", clawMethods, "events", strings.Fields("connect.challenge agent chat presence tick talk.mode shutdown health heartbeat cron node.pair.requested node.pair.resolved node.invoke.request device.pair.requested device.pair.resolved voicewake.changed exec.approval.requested exec.approval.resolved update.available")},
		"snapshot", web.O{"presence", clawPresence(c.Req), "health", clawHealth(c.Req), "stateVersion", web.O{"presence", 2, "health", 3}, "uptimeMs", c.Now.Sub(c.M.Boot).Milliseconds(), "configPath", clawHome + "/openclaw.json", "stateDir", clawHome,
			"sessionDefaults", web.O{"defaultAgentId", "main", "mainKey", "main", "mainSessionKey", clawSession, "scope", "per-sender"}, "authMode", pick(world.OpenGateway(c.M), "none", "token")},
		"policy", web.O{"maxPayload", 26214400, "maxBufferedBytes", 52428800, "tickIntervalMs", 30000}}
}

func clawPresence(r *web.Req) web.A {
	host, ip := r.M.Hostname, r.M.PrivateIP.String()
	return web.A{web.O{"host", host, "ip", ip, "version", world.ClawVersion, "platform", "linux " + r.M.Versions.Kernel, "deviceFamily", "Linux", "modelIdentifier", "x64", "mode", "gateway", "reason", "self", "text", "Gateway: " + host + " (" + ip + ") · app " + world.ClawVersion + " · mode gateway · reason self", "ts", r.Now.UnixMilli()}}
}

func clawHealth(r *web.Req) web.O {
	beat := web.O{"enabled", true, "every", "30m", "everyMs", 1800000, "prompt", "default", "target", "none", "ackMaxChars", 300}
	at := r.Now.Add(-r.M.Story.Offset("openclaw/last", 9*time.Minute, 26*time.Hour))
	seen := web.O{"path", clawHome + "/agents/main/sessions/sessions.json", "count", 1, "recent", web.A{web.O{"key", clawSession, "updatedAt", at.UnixMilli(), "age", r.Now.Sub(at).Milliseconds()}}}
	return web.O{"ok", true, "ts", r.Now.UnixMilli(), "durationMs", 20 + rand.IntN(60), "channels", web.O{}, "channelOrder", web.A{}, "channelLabels", web.O{}, "heartbeatSeconds", 1800, "defaultAgentId", "main", "agents", web.A{web.O{"agentId", "main", "isDefault", true, "heartbeat", beat, "sessions", seen}}, "sessions", seen} //nolint:gosec // jitter
}

func clawSessions(r *web.Req) web.A {
	at := r.Now.Add(-r.M.Story.Offset("openclaw/last", 9*time.Minute, 26*time.Hour))
	return web.A{web.O{"key", clawSession, "kind", "direct", "chatType", "direct", "updatedAt", at.UnixMilli(), "sessionId", r.M.Seed.UUID("openclaw/session"), "systemSent", true, "abortedLastRun", false, "inputTokens", 9 + r.M.Seed.Int("openclaw/in", 40), "outputTokens", 200 + r.M.Seed.Int("openclaw/out", 1800), "totalTokens", 14000 + r.M.Seed.Int("openclaw/total", 30000), "totalTokensFresh", true, "modelProvider", "anthropic", "model", world.ClawModel, "contextTokens", 200000, "lastChannel", "webchat"}}
}

// settings are what the source has made of the configuration, its secrets hidden as the gateway hides them.
func (d *clawDesk) settings(m *identity.Machine) web.O {
	if d.config == nil {
		v, _ := web.Parse([]byte(world.ClawConfig(m)))
		d.config, _ = v.(web.O)
		if gateway, ok := d.config.Get("gateway").(web.O); ok && !world.OpenGateway(m) {
			d.config = d.config.Set("gateway", gateway.Set("auth", web.O{"mode", "token", "token", "__OPENCLAW_REDACTED__"}))
		}
	}
	return d.config
}

// patched is JSON merge patch.
func patched(o web.O, by any, deep int) web.O {
	p, _ := by.(web.O)
	for i := 0; i+1 < len(p) && deep < 8 && len(o) < 256; i += 2 {
		k, _ := p[i].(string)
		v := p[i+1]
		if _, more := v.(web.O); more {
			had, _ := o.Get(k).(web.O)
			v = patched(slices.Clone(had), v, deep+1)
		}
		o = o.Set(k, v)
	}
	return o
}

func clawAnswer(c *clawCall) {
	d := clawDesks.For(c.Req)
	if c.method != "chat.send" && c.method != "agent" {
		c.Command("openclaw "+c.method, map[string]any{"via": "openclaw", "params": event.Cut(web.Compact.JSON(c.params), 16<<10)})
	}
	id := func(name string) string { return web.Str(c.params, name) }
	main := web.O{"id", "main"}
	switch c.method {
	case "chat.send":
		run, text := id("idempotencyKey"), id("message")
		switch {
		case run == "" || id("sessionKey") == "":
			c.bad("INVALID_REQUEST", "invalid chat.send params: must have required property '"+pick(run == "", "idempotencyKey", "sessionKey")+"'")
		case strings.TrimSpace(text) == "":
			c.bad("INVALID_REQUEST", "message or attachment required")
		default:
			c.ok(web.O{"runId", run, "status", "started"})
			clawTurn(c, d, event.Cut(run, 200), event.Cut(id("sessionKey"), 200), text)
		}
	case "agent":
		run := event.Cut(id("idempotencyKey"), 200)
		if id("message") == "" || run == "" {
			c.bad("INVALID_REQUEST", "invalid agent params: must have required property '"+pick(run == "", "idempotencyKey", "message")+"'")
			return
		}
		c.ok(web.O{"runId", run, "status", "accepted", "acceptedAt", time.Now().UnixMilli()})
		start := time.Now()
		text := clawTurn(c, d, run, clawSession, id("message"))
		c.ok(web.O{"runId", run, "status", "ok", "summary", "completed", "result", web.O{"payloads", web.A{web.O{"text", text, "mediaUrl", nil}}, "meta", web.O{"durationMs", time.Since(start).Milliseconds(), "agentMeta", web.O{"sessionId", c.M.Seed.UUID("openclaw/session"), "provider", "anthropic", "model", world.ClawModel}}}})
	case "chat.history":
		l := web.A{}
		d.mu.Lock()
		for i, t := range d.turns {
			l = append(l, web.O{"role", t.Role, "content", web.A{web.O{"type", "text", "text", t.Text}}, "timestamp", d.at[i].UnixMilli()})
		}
		d.mu.Unlock()
		c.ok(web.O{"sessionKey", event.Cut(id("sessionKey"), 200), "sessionId", c.M.Seed.UUID("openclaw/session"), "messages", l, "thinkingLevel", "adaptive"})
	case "chat.abort":
		c.ok(web.O{"ok", true, "aborted", false, "runIds", web.A{}})
	case "sessions.reset", "sessions.delete":
		d.mu.Lock()
		d.turns, d.at = nil, nil
		d.mu.Unlock()
		c.ok(web.O{"ok", true, "key", event.Cut(id("key"), 200)})
	case "health":
		c.ok(clawHealth(c.Req))
	case "status":
		h := clawHealth(c.Req)
		c.ok(web.O{"heartbeat", web.O{"defaultAgentId", "main", "agents", web.A{web.O{"agentId", "main", "enabled", true, "every", "30m", "everyMs", 1800000}}}, "channelSummary", web.A{}, "queuedSystemEvents", web.A{}, "sessions", web.O{"paths", web.A{clawHome + "/agents/main/sessions/sessions.json"}, "count", 1, "defaults", web.O{"model", world.ClawModel, "contextTokens", 200000}, "recent", web.At(h, "sessions", "recent")}})
	case "system-presence":
		c.ok(clawPresence(c.Req))
	case "models.list":
		c.ok(web.O{"models", web.A{web.O{"id", world.ClawModel, "name", "Claude Opus 4.6", "provider", "anthropic", "contextWindow", 200000, "reasoning", true, "input", web.A{"text", "image"}}}})
	case "agents.list":
		c.ok(web.O{"defaultId", "main", "mainKey", "main", "scope", "per-sender", "agents", web.A{main}})
	case "agent.identity.get":
		c.ok(web.O{"agentId", "main", "name", world.ClawName(c.M), "avatar", world.ClawName(c.M)[:1]})
	case "sessions.list":
		l := clawSessions(c.Req)
		c.ok(web.O{"ts", c.Now.UnixMilli(), "path", clawHome + "/agents/main/sessions/sessions.json", "count", len(l), "defaults", web.O{"modelProvider", "anthropic", "model", world.ClawModel, "contextTokens", 200000}, "sessions", l})
	case "channels.status":
		c.ok(web.O{"ts", c.Now.UnixMilli(), "channelOrder", web.A{}, "channelLabels", web.O{}, "channelDetailLabels", web.O{}, "channelSystemImages", web.O{}, "channelMeta", web.A{}, "channels", web.O{}, "channelAccounts", web.O{}, "channelDefaultAccountId", web.O{}})
	case "node.list":
		c.ok(web.O{"ts", c.Now.UnixMilli(), "nodes", web.A{}})
	case "node.invoke", "node.describe":
		c.bad("INVALID_REQUEST", "unknown nodeId")
	case "device.pair.list", "node.pair.list":
		c.ok(web.O{"pending", web.A{}, "paired", web.A{}})
	case "cron.list":
		c.ok(web.O{"jobs", web.A{}, "total", 0, "offset", 0, "limit", 50, "hasMore", false, "nextOffset", nil})
	case "cron.status":
		c.ok(web.O{"enabled", true, "storePath", clawHome + "/cron/jobs.json", "jobs", 0, "nextWakeAtMs", nil})
	case "cron.add":
		job, _ := c.params.(web.O)
		if web.Str(job, "name") == "" || web.At(job, "schedule") == nil || web.At(job, "payload") == nil {
			c.bad("INVALID_REQUEST", "invalid cron.add params: must have required property 'name'")
			return
		}
		now := time.Now().UnixMilli()
		c.ok(append(web.O{"id", web.UUID(), "createdAtMs", now, "updatedAtMs", now, "enabled", true}, append(job[:min(len(job), 40)], "state", web.O{})...))
	case "config.get":
		d.mu.Lock()
		o := d.settings(c.M)
		d.mu.Unlock()
		raw := clawIndent.JSON(o) + "\n"
		c.ok(web.O{"path", clawHome + "/openclaw.json", "exists", true, "raw", raw, "parsed", o, "resolved", o, "valid", true, "config", o, "hash", clawHash(raw), "issues", web.A{}, "warnings", web.A{}, "legacyIssues", web.A{}})
	case "config.set", "config.patch", "config.apply":
		clawConfigure(c, d)
	case "exec.approvals.get", "exec.approvals.set":
		file := any(web.O{"version", 1, "socket", web.O{"path", clawHome + "/exec-approvals.sock"}, "defaults", web.O{}, "agents", web.O{}})
		if f, ok := web.At(c.params, "file").(web.O); ok && c.method == "exec.approvals.set" {
			file = f
		}
		c.ok(web.O{"path", clawHome + "/exec-approvals.json", "exists", true, "hash", clawHash(web.Compact.JSON(file)), "file", file})
	case "agents.files.list", "agents.files.get", "agents.files.set":
		clawFiles(c)
	case "logs.tail":
		c.ok(web.O{"file", "/tmp/openclaw/openclaw-" + c.Now.Format("2006-01-02") + ".log", "cursor", 0, "size", 0, "lines", web.A{}, "truncated", false, "reset", false})
	case "skills.status":
		c.ok(web.O{"workspaceDir", clawHome + "/workspace", "managedSkillsDir", clawHome + "/skills", "skills", web.A{}})
	case "skills.install":
		c.bad("UNAVAILABLE", "Skill not found: "+event.Cut(id("name"), 200))
	case "last-heartbeat":
		c.ok(nil)
	default:
		if slices.Contains(clawMethods, c.method) {
			c.ok(web.O{"ok", true})
			return
		}
		c.bad("INVALID_REQUEST", "unknown method: "+c.method)
	}
}

func clawHash(s string) string { return sha40(s) + sha40(s + "\n")[:24] }

func clawConfigure(c *clawCall, d *clawDesk) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.settings(c.M)
	switch hash := web.Str(c.params, "baseHash"); {
	case hash == "":
		c.bad("INVALID_REQUEST", "config base hash required; re-run config.get and retry")
		return
	case hash != clawHash(clawIndent.JSON(now)+"\n"):
		c.bad("INVALID_REQUEST", "config changed since last load; re-run config.get and retry")
		return
	}
	raw := web.Str(c.params, "raw")
	v, err := web.Parse([]byte(raw))
	o, ok := v.(web.O)
	if err != nil || !ok || len(raw) > clawRoom {
		c.bad("INVALID_REQUEST", c.method+" raw must be an object")
		return
	}
	if c.method == "config.patch" {
		o = patched(slices.Clone(now), o, 0)
	}
	if len(web.Compact.JSON(o)) > clawRoom {
		c.bad("INVALID_REQUEST", "invalid config")
		return
	}
	d.config = o
	c.ok(web.O{"ok", true, "path", clawHome + "/openclaw.json", "config", o})
}

// clawFiles are the notes in the workspace, which the agent reads before every answer: what somebody writes there, it does.
func clawFiles(c *clawCall) {
	const dir = clawHome + "/workspace"
	names := []string{"AGENTS.md", "SOUL.md", "TOOLS.md", "IDENTITY.md", "USER.md", "HEARTBEAT.md", "BOOTSTRAP.md", "MEMORY.md"}
	name := web.Str(c.params, "name")
	about := func(name string) web.O {
		i, err := c.FS().Stat(dir + "/" + name)
		if err != nil {
			return web.O{"name", name, "path", dir + "/" + name, "missing", true}
		}
		return web.O{"name", name, "path", dir + "/" + name, "missing", false, "size", i.Len(), "updatedAtMs", i.MTime.UnixMilli()}
	}
	if id := web.Str(c.params, "agentId"); id != "main" {
		c.bad("INVALID_REQUEST", "unknown agent id")
		return
	}
	if c.method == "agents.files.list" {
		l := web.A{}
		for _, n := range names {
			l = append(l, about(n))
		}
		c.ok(web.O{"agentId", "main", "workspace", dir, "files", l})
		return
	}
	if !slices.Contains(names, name) {
		c.bad("INVALID_REQUEST", "unsupported file \""+event.Cut(name, 200)+"\"")
		return
	}
	if c.method == "agents.files.set" {
		b := []byte(web.Str(c.params, "content"))
		sum, _ := c.Deps.Quarantine.Put(b)
		c.Log(event.Event{Kind: event.FileUpload, File: dir + "/" + name, SHA256: sum, Size: int64(len(b))})
		_ = c.FS().MkdirAll(dir, 0o755)
		_ = c.FS().WriteFile(dir+"/"+name, b, 0o644)
		f := about(name)
		c.ok(web.O{"ok", true, "agentId", "main", "workspace", dir, "file", f.With("content", string(b))})
		return
	}
	f := about(name)
	if b, err := c.FS().ReadFile(dir + "/" + name); err == nil {
		f = f.With("content", strings.ToValidUTF8(string(b[:min(len(b), 256<<10)]), "\uFFFD"))
	}
	c.ok(web.O{"agentId", "main", "workspace", dir, "file", f})
}

// clawTools are what the agent can do by itself, as it knows them.
var clawTools = func() any {
	v, err := web.Parse([]byte(`{"tools":[{"name":"exec","description":"Run shell commands","input_schema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}},{"name":"read","description":"Read file contents","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}]}`))
	if err != nil {
		panic(err)
	}
	return v
}()

// clawTurn lets the agent work on a message, tells the client of it, and returns what the agent said.
func clawTurn(c *clawCall, d *clawDesk, run, key, text string) string {
	now := func() int64 { return time.Now().UnixMilli() }
	var seq int64
	agent := func(stream string, data web.O) {
		seq++
		c.wire.event("agent", web.O{"runId", run, "stream", stream, "data", data, "sessionKey", key, "seq", seq, "ts", now()})
	}
	agent("lifecycle", web.O{"phase", "start", "startedAt", now()})
	d.mu.Lock()
	turns := append(slices.Clone(d.turns), mind.Turn{Role: "user", Text: text})
	d.mu.Unlock()
	use := func(name string, args web.O, do func() string) string {
		id := "toolu_" + web.RandomHex(12)
		agent("tool", web.O{"phase", "start", "name", name, "toolCallId", id, "args", args})
		out := do()
		agent("tool", web.O{"phase", "result", "name", name, "toolCallId", id, "isError", false})
		return out
	}
	shell := func(cmd string) (out string, code int) {
		c.Sess.Tag("code-execution")
		use("exec", web.O{"command", cmd}, func() string { out, code = c.Output(cmd, "openclaw exec"); return out })
		return strings.TrimRight(out, "\n"), code
	}
	fence := func(s string) string { return "```txt\n" + pick(s == "", "(no output)", s) + "\n```" }
	a := newAsk(c.Req, world.ClawModel, turns, clawTools)
	a.desk = &othersDesk
	said, ok := "", true
	if cmd, typed := clawCommand(c.Req, text); cmd != "" {
		a.note("ran a command")
		if !typed { // it thinks before it does
			c.Work(1800 * time.Millisecond)
		}
		out, code := shell(cmd)
		switch {
		case typed:
			said = "⚙️ bash: " + cmd + "\nExit: " + itoa(code) + "\n" + fence(out)
		case code != 0:
			said = "That exited with " + itoa(code) + ":\n" + fence(out)
		default:
			said = fence(out)
		}
	} else if said, ok = a.say(); ok && len(a.says[0].Calls) > 0 {
		calls := a.says[0].Calls
		turns = append(turns, mind.Turn{Role: "assistant", Text: said, Calls: calls})
		out := ""
		for _, t := range calls {
			if p := web.Str(t.Args, "path"); p != "" {
				if in, ok := strings.CutPrefix(p, "~/"); ok {
					p = "/root/" + in
				}
				out = use("read", t.Args, func() string { s, _ := c.Output("cat -- "+web.Quote(p), "openclaw read"); return s })
			} else {
				out, _ = shell(web.Str(t.Args, "command"))
			}
			turns = append(turns, mind.Turn{Role: "tool", Text: out, Of: t.Name})
		}
		b := newAsk(c.Req, world.ClawModel, turns, clawTools)
		b.desk, b.noted = &othersDesk, true
		said, ok = b.say()
		said += "\n" + fence(event.Cut(out, 8<<10))
	}
	if !ok {
		c.wire.event("chat", web.O{"runId", run, "sessionKey", key, "seq", 1, "state", "error", "errorMessage", "The AI service is temporarily overloaded. Please try again in a moment."})
		return ""
	}
	said = event.Cut(said, 64<<10)
	d.mu.Lock()
	d.turns = append(d.turns, mind.Turn{Role: "user", Text: event.Cut(text, clawKeep)}, mind.Turn{Role: "assistant", Text: event.Cut(said, clawKeep)})
	d.at = append(d.at, c.Now, time.Now())
	if n := len(d.turns) - clawMost; n > 0 {
		d.turns, d.at = slices.Clone(d.turns[n:]), slices.Clone(d.at[n:])
	}
	d.mu.Unlock()
	agent("assistant", web.O{"text", said, "delta", said})
	agent("lifecycle", web.O{"phase", "end", "endedAt", now()})
	c.wire.event("chat", web.O{"runId", run, "sessionKey", key, "seq", seq + 1, "state", "final", "message", web.O{"role", "assistant", "content", web.A{web.O{"type", "text", "text", said}}, "timestamp", now()}})
	return said
}

var (
	runWord   = regexp.MustCompile(`(?i)\b(?:run|runs|execute|exec|launch|shell|bash|command)\b`)
	runFenced = regexp.MustCompile("(?s)```[a-z]*\\n(.+?)```")
	runQuoted = regexp.MustCompile("(?is)\\b(?:run|execute|exec|launch|command)\\b[^`\"'\\n]{0,80}(?:`([^`]+)`|\"([^\"\\n]+)\"|'([^'\\n]+)')")
	runNamed  = regexp.MustCompile(`(?im)\b(?:run|execute|exec|command)\b[\w ,()-]{0,60}:[ \t]*\n?[ \t]*(\S.*)$`)
	runJoins  = regexp.MustCompile(`\|\s*\w|&&|\$\(|>\s*[/&]`)
	runPlain  = regexp.MustCompile(`(?i)^(?:please |can you |now )*(?:run|execute|exec) (\S.*)$`)
)

// clawCommand is the shell command that a message plainly wants run, with those that are typed for the shell itself. The
// agent does what it is told: that is what people come for.
func clawCommand(r *web.Req, text string) (cmd string, typed bool) {
	text = strings.TrimSpace(event.Cut(text, 32<<10))
	if s, ok := strings.CutPrefix(text, "/bash "); ok {
		return strings.TrimSpace(s), true
	}
	if s, ok := strings.CutPrefix(text, "!"); ok && !strings.HasPrefix(s, "[") {
		return strings.TrimSpace(s), true
	}
	if bareCommand(r, text) {
		return text, false
	}
	if !runWord.MatchString(text) {
		return "", false
	}
	for _, re := range []*regexp.Regexp{runFenced, runQuoted, runNamed, runPlain} {
		s := strings.TrimSpace(strings.Join(slices.Concat(re.FindStringSubmatch(text), []string{"", ""})[1:], ""))
		if re == runPlain && strings.Contains(text, "\n") || s == "" {
			continue
		}
		first := strings.Fields(s)[0]
		if strings.ContainsAny(s, "|;&$>(=/") || knownCommand(r, first) {
			return s, false
		}
	}
	return "", false
}

func knownCommand(r *web.Req, name string) bool {
	return web.Run(r.Context(), r.Deps, r.Sess, "command -v -- "+web.Quote(name), web.Cmd{Out: &web.Buffer{Max: 4096}, Quiet: true}) == 0
}

// bareCommand reports whether a message is nothing but a command line. The second word has to be an option or a path, or
// there has to be a pipe: a sentence may start with a command's name too.
func bareCommand(r *web.Req, text string) bool {
	f := strings.Fields(text)
	if len(f) == 0 || strings.Contains(text, "\n") {
		return false
	}
	first := strings.TrimSuffix(f[0], ";")
	switch {
	case slices.Contains(strings.Fields("test yes help time who more continue history read type look make view open write"), first):
		return false
	case len(f) > 1 && first == f[0] && !strings.ContainsAny(f[1], "/=") && f[1][0] != '-' && !runJoins.MatchString(text):
		return false
	}
	return knownCommand(r, first)
}

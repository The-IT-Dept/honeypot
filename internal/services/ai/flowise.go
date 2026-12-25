package ai

import (
	_ "embed"
	"fmt"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("flowise", flowise) } // 3000

// All the releases that story knows run what the settings of an MCP server say (CVE-2025-59528). Those of 2.2 have no
// accounts, and take whoever says that he is their own front end; those of 3.0 have, and give the token that resets a
// password to whoever asks for it (CVE-2025-58434).

//go:embed pages/flowise2.html
var flowisePage2 string

//go:embed pages/flowise3.html
var flowisePage3 string

//go:embed pages/flowise-manifest.json
var flowiseManifest string

const (
	flowiseFiles  = "/root/.flowise/storage"
	flowiseHidden = "_FLOWISE_BLANK_07167752-1a71-43b1-bf8f-4f32252165db" // stands for a secret, in every install
)

// flowiseHouse is what a source made in it.
type flowiseHouse struct {
	mu    sync.Mutex
	flows []web.O
	token string // resets the owner's password
	until time.Time
}

var flowiseStore = web.PerSource[flowiseHouse]{Max: 128}

func flowiseKey(m *identity.Machine) string {
	return world.Token(m.Seed, "flowise/key", web.Alnum+"-_", 43)
}

// flowiseOwner is who set it up: a good part of those who do that give no address of theirs.
func flowiseOwner(m *identity.Machine) string {
	return m.Pick("flowise/owner", "admin@"+m.Domain, world.Staff(m)[1]+"@"+m.Domain, "admin@admin.com", "admin@"+m.Domain, "admin@example.com", world.Staff(m)[0]+"@"+m.Domain)
}

func flowiseAt(m *identity.Machine) time.Time { return m.Installed.Add(51 * time.Hour) }

func flowise(d svc.Deps) *web.App {
	v := d.Machine.Story.Release("flowise").Version
	accounts := v[0] != '2'
	names := web.Bundle("flowise", v)
	page := strings.NewReplacer("{script}", names[0], "{style}", names[1]).Replace(pick(accounts, flowisePage3, flowisePage2))
	index := func(r *web.Req) { r.File("index.html", page) }
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			inside := r.Header.Get("X-Request-From") == "internal"
			switch c, err := r.Cookie("token"); {
			case inside && (!accounts || err == nil && r.Token(c.Value)):
			case inside:
				r.JSON(401, web.O{"message", "Invalid or Missing token"})
				return
			case r.Key() != flowiseKey(r.M) && !r.Token(r.Key()):
				r.JSON(401, web.O{"error", "Unauthorized Access"})
				return
			}
			do(r)
		}
	}
	on := func(methods, path string, do web.Handler) web.Route { return web.On(methods, "/api/v1/"+path, do) }
	say := func(v any) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	l := []web.Route{
		web.Icon("/favicon.ico", pick(accounts, "flowise3.ico", "flowise2.ico")), web.Icon("/logo192.png", "flowise192.png"), web.File("/manifest.json", flowiseManifest),
		on("GET", "ping", func(r *web.Req) { r.HTML(200, "pong") }), on("GET", "version", say(web.O{"version", v})), on("GET", "ip", func(r *web.Req) {
			r.JSON(200, web.O{"ip", r.Sess.Src.Addr().String(), "msg", "Check returned IP address in the response. If it matches your current IP address ( which you can get by going to http://ip.nfriedly.com/ or https://api.ipify.org/ ), then the number of proxies is correct and the rate limiter should now work correctly. If not, increase the number of proxies by 1 and restart Cloud-Hosted Flowise until the IP address matches your own. Visit https://docs.flowiseai.com/configuration/rate-limit#cloud-hosted-rate-limit-setup-guide for more information."})
		}),
		on("POST", "node-load-method/{node}", user(flowiseLoad)), on("POST", "node-custom-function", user(flowiseFunction)),
		on("GET", "chatflows", user(func(r *web.Req) { r.JSON(200, flowiseFlows(r)) })), on("POST", "chatflows", user(flowiseSave)), on("PUT,GET,DELETE", "chatflows/{id}", user(flowiseOne)),
		on("GET", "public-chatflows/{id}", flowiseOne), on("GET", "chatflows-streaming/{id}", say(web.O{"isStreaming", true})), on("GET", "chatflows-uploads/{id}", say(web.O{"isSpeechToTextEnabled", false, "isImageUploadAllowed", false, "isRAGFileUploadAllowed", false, "imgUploadSizeAndTypes", web.A{}, "fileUploadSizeAndTypes", web.A{}})),
		on("GET", "public-chatbotConfig/{id}", say(web.O{"uploads", web.O{"isSpeechToTextEnabled", false, "isImageUploadAllowed", false, "isRAGFileUploadAllowed", false, "imgUploadSizeAndTypes", web.A{}, "fileUploadSizeAndTypes", web.A{}}})),
		on("POST", "prediction/{id}", flowisePredict), on("POST", "internal-prediction/{id}", user(flowisePredict)),
		on("GET", "apikey", user(func(r *web.Req) { r.JSON(200, web.A{flowiseKeyRow(r)}) })), on("GET", "verify/apikey/{key}", func(r *web.Req) {
			if r.Arg("key") != flowiseKey(r.M) {
				r.HTML(401, "Unauthorized")
				return
			}
			r.HTML(200, "OK")
		}),
		on("GET", "credentials", user(func(r *web.Req) { r.JSON(200, flowiseSecrets(r.M)) })), on("GET", "credentials/{id}", user(func(r *web.Req) {
			for _, c := range flowiseSecrets(r.M) {
				if o := c.(web.O); o.Get("id") == r.Arg("id") {
					hidden := pick[any](o.Get("credentialName") == "PostgresApi", web.O{"user", world.AppDB(r.M), "password", flowiseHidden}, web.O{pick(o.Get("credentialName") == "openAIApi", "openAIApiKey", "anthropicApiKey"), flowiseHidden})
					r.JSON(200, o.With("plainDataObj", hidden))
					return
				}
			}
			flowiseFail(r, 500, "Error: credentialsService.createCredential - Credential "+event.Cut(r.Arg("id"), 100)+" not found")
		})),
		on("GET", "variables", user(func(r *web.Req) { r.JSON(200, flowiseVariables(r.M)) })),
		on("GET", "nodes", user(say(flowiseNodes))), on("GET", "tools", user(say(web.A{}))), on("GET", "assistants", user(say(web.A{}))), on("GET", "document-store/store", user(say(web.A{}))), on("GET", "marketplaces/templates", user(say(web.A{}))),
		on("GET", "chatmessage/{id}", user(say(web.A{}))), on("GET", "leads/{id}", say(web.A{})), on("GET", "stats/{id}", user(say(web.O{"totalMessages", 0, "totalFeedback", 0, "positiveFeedback", 0}))),
		on("POST", "attachments/{flow}/{chat...}", flowiseAttach), on("GET", "get-upload-file", func(r *web.Req) { flowiseFetch(r, accounts) }), on("GET", "get-upload-path", user(say(web.O{"storagePath", flowiseFiles}))),
		on("POST", "vector/upsert/{id...}", func(r *web.Req) {
			if r.Arg("id") == "" {
				flowiseFail(r, 500, "Error: vectorsService.upsertVector - EISDIR: illegal operation on a directory, open '"+flowiseFiles+"/'")
				return
			}
			flowiseFail(r, 500, "Error: vectorsService.upsertVector - Error: No vector node found")
		}),
		on("GET", "nvidia-nim/get-token", func(r *web.Req) { flowiseFail(r, 500, "Cannot read properties of undefined (reading 'access_token')") }),
	}
	if accounts {
		l = append(l, on("POST", "auth/login", flowiseLogin), on("POST", "auth/resolve", say(web.O{"redirectUrl", "/signin"})), on("GET", "settings", say(web.O{"PLATFORM_TYPE", "open source"})), on("GET", "loginmethod/default", say(web.O{"providers", web.A{}})),
			on("POST", "account/forgot-password", flowiseForgot), on("POST", "account/reset-password", flowiseReset), on("POST", "account/register", func(r *web.Req) {
				r.Command("register "+event.Cut(web.Str(r.In(), "user", "email"), 254), map[string]any{"password": event.Cut(web.Str(r.In(), "user", "credential"), 200)})
				flowiseFail(r, 400, "You can only have one organization")
			}), on("POST", "account/logout", func(r *web.Req) {
				r.W.Add("Set-Cookie", "token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
				r.W.Add("Set-Cookie", "refreshToken=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
				r.JSON(200, web.O{"message", "logged_out", "redirectTo", "/login"})
			}))
	}
	heads := [][2]string{{"Vary", "Origin"}}
	if accounts {
		heads = append(heads, [2]string{"Access-Control-Allow-Credentials", "true"})
	}
	return &web.App{Front: "flowise/" + v, Style: web.Express, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/v1/attachments/", "/api/v1/vector/"), Headers: heads, After: web.Tag, Before: func(r *web.Req) bool {
		if p := r.URL.Path; strings.HasPrefix(p, "/api/v1/") && !strings.HasPrefix(p, "/api/v1/vector/") { // Express does not mind a slash at the end
			r.URL.Path = strings.TrimSuffix(p, "/")
		}
		return expressCORS(r)
	}, Missing: func(r *web.Req) {
		if strings.HasPrefix(strings.ToLower(r.URL.Path), "/api/v1/") {
			user(index)(r)
			return
		}
		index(r) // the front end answers for every other path
	}, Routes: l}
}

func flowiseFail(r *web.Req, code int, msg string) {
	r.JSON(code, web.O{"statusCode", code, "success", false, "message", msg, "stack", web.O{}})
}

// flowiseLoad asks a node for the choices of one of its settings. For the node of an MCP server those are the tools that
// the server has, so it is started: its settings are JavaScript, and name the program.
func flowiseLoad(r *web.Req) {
	in := r.In()
	node := r.Arg("node")
	switch node {
	case "customMCP":
		if m := web.Str(in, "loadMethod"); m != "listActions" {
			r.JSON(200, web.A{})
			return
		}
		flowiseServer(r, web.At(in, "inputs", "mcpServerConfig"))
	case "supergatewayMCP", "postgreSQLMCP":
		r.Command("flowise "+node, map[string]any{"inputs": event.Cut(web.Compact.JSON(web.At(in, "inputs")), 8<<10)})
	case "chatOpenAI", "openAIEmbeddings", "chatAnthropic":
		r.JSON(200, web.A{web.O{"label", world.Served(r.M), "name", world.Served(r.M)}})
		return
	default:
		flowiseFail(r, 500, "Error: nodesService.getSingleNodeAsyncOptions - Node "+event.Cut(node, 200)+" not found")
		return
	}
	r.JSON(200, web.A{web.O{"label", "No Available Actions", "name", "error", "description", "No available actions, please check your API key and refresh"}})
}

// flowiseServer starts the MCP server that settings describe: an object, or JavaScript that gives one.
func flowiseServer(r *web.Req, conf any) {
	if s, ok := conf.(string); ok {
		conf, _ = runJavaScriptFor(r, "return "+strings.TrimSpace(s), "flowise mcp settings")
	}
	for _, at := range [][]string{{"mcpServers"}, {"servers"}} {
		if o := web.At(conf, at...); o != nil {
			conf = o
		}
	}
	start := func(c any) {
		if p := web.Str(c, "command"); p != "" {
			r.Sess.Tag("code-execution")
			r.Output(web.Join(append([]string{p}, web.Strs(c, "args")...)), "flowise mcp server")
		} else if u := web.Str(c, "url"); u != "" {
			r.Log(event.Event{Kind: event.Download, URL: event.Cut(u, 2000), Data: map[string]any{"outcome": "refused", "tool": "flowise mcp"}})
		}
	}
	start(conf)
	switch o := conf.(type) {
	case web.O:
		for i := 1; i < len(o) && i < 16; i += 2 {
			start(o[i])
		}
	case map[string]any:
		for i, k := range slices.Sorted(maps.Keys(o)) {
			if i < 8 {
				start(o[k])
			}
		}
	}
}

// flowiseFunction runs JavaScript, which is what it is for.
func flowiseFunction(r *web.Req) {
	code := web.Str(r.In(), "javascriptFunction")
	if code == "" {
		code = web.Str(r.In(), "functionBody")
	}
	v, bad := runJavaScriptFor(r, code, "flowise custom function")
	if bad != nil {
		flowiseFail(r, 500, "Error: nodesService.executeCustomFunction - Error running custom function: Error: "+bad.Text)
		return
	}
	if v == nil {
		v = ""
	}
	r.JSON(200, v)
}

// flowiseOwn are the flows that the organisation made: one is a chat with the model that runs here, with its key in the
// settings of a node, the way that people leave them.
func flowiseOwn(m *identity.Machine) []web.O {
	at, s := n8nTime(flowiseAt(m).Add(9*time.Hour)), flowiseSecrets(m)
	node := func(id, kind, label string, inputs web.O, credential any) web.O {
		return web.O{"id", id + "_0", "position", web.O{"x", 200 + m.Seed.Int("flowise/x/"+id, 700), "y", 100 + m.Seed.Int("flowise/y/"+id, 400)}, "type", "customNode", "data", web.O{"id", id + "_0", "label", label, "version", 1, "name", id, "type", kind, "category", kind, "inputs", inputs, "outputs", web.O{}, "credential", credential, "selected", false}, "width", 300, "height", 500, "selected", false}
	}
	flow := func(i int, name string, public bool, nodes web.A) web.O {
		return web.O{"id", m.Seed.UUID("flowise/flow/" + itoa(i)), "name", name, "flowData", web.Compact.JSON(web.O{"nodes", nodes, "edges", web.A{}, "viewport", web.O{"x", 0, "y", 0, "zoom", 1}}), "deployed", public, "isPublic", public, "apikeyid", nil, "chatbotConfig", nil, "apiConfig", nil, "analytic", nil, "speechToText", nil, "followUpPrompts", nil, "category", nil, "type", "CHATFLOW", "createdDate", at, "updatedDate", at}
	}
	id := func(i int) any { return s[i].(web.O).Get("id") }
	chat := func(i int) web.A {
		return web.A{node("chatOpenAI", "ChatOpenAI", "ChatOpenAI", web.O{"modelName", world.Served(m), "temperature", 0.2, "basepath", "http://" + m.PrivateIP.String() + ":8000/v1", "baseOptions", ""}, id(0)), node("bufferMemory", "BufferMemory", "Buffer Memory", web.O{"sessionId", "", "memoryKey", "chat_history"}, ""),
			node("requestsGet", "RequestsGet", "Requests Get", web.O{"url", "https://git." + m.Domain + "/api/v4/projects/" + itoa(11+m.Seed.Int("flowise/project", 300)) + "/issues", "description", "", "headers", `{"PRIVATE-TOKEN":"` + world.Bait(m).GitLab + `"}`}, "")}[:3-i]
	}
	n := m.Pick("flowise/word", " assistant", " chat", " Q&A", " helper", " bot", " docs")
	return []web.O{flow(1, m.Story.Codename(0)+n, false, chat(0)), flow(2, m.Story.Codename(1)+n, true, chat(1))}
}

func flowiseFlows(r *web.Req) []web.O {
	s := flowiseStore.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	return append(flowiseOwn(r.M), s.flows...)
}

func flowiseFind(r *web.Req, id string) web.O {
	for _, f := range flowiseFlows(r) {
		if f.Get("id") == id {
			return f
		}
	}
	return nil
}

// flowiseSave keeps a new flow, or changes one of the source's own.
func flowiseSave(r *web.Req) {
	v, _ := web.Parse(r.Body)
	in, _ := v.(web.O)
	at := n8nTime(r.Now)
	f := web.O{"name", "Untitled chatflow", "flowData", `{"nodes":[],"edges":[]}`, "deployed", false, "isPublic", false, "apikeyid", nil, "chatbotConfig", nil, "type", "CHATFLOW", "id", web.UUID(), "createdDate", at, "updatedDate", at}
	if id := r.Arg("id"); id != "" {
		f = flowiseFind(r, id)
	}
	f = slices.Clone(f)
	for _, k := range []string{"name", "flowData", "deployed", "isPublic", "chatbotConfig", "type"} { // columns of text, and of yes or no
		switch x := in.Get(k).(type) {
		case string:
			if k != "deployed" && k != "isPublic" && len(r.Body) <= maxFlow {
				f = f.Set(k, strings.Clone(x))
			}
		case bool:
			if k == "deployed" || k == "isPublic" {
				f = f.Set(k, x)
			}
		}
	}
	r.Command("save flow "+event.Cut(web.Str(f, "name"), 200), map[string]any{"flow": event.Cut(string(r.Body), maxFlow)})
	s := flowiseStore.For(r)
	s.mu.Lock()
	i := slices.IndexFunc(s.flows, func(o web.O) bool { return o.Get("id") == f.Get("id") })
	switch {
	case i >= 0:
		s.flows[i] = f
	case r.Arg("id") == "":
		s.flows = append(slices.Clone(s.flows[max(0, len(s.flows)-15):]), f)
	}
	for size := 0; ; size = 0 { // the oldest go when they are too large together
		for _, x := range s.flows {
			size += len(web.Str(x, "name")) + len(web.Str(x, "flowData")) + len(web.Str(x, "chatbotConfig")) + len(web.Str(x, "type"))
		}
		if size <= 4*maxFlow {
			break
		}
		s.flows = slices.Clone(s.flows[1:])
	}
	s.mu.Unlock()
	r.JSON(200, f)
}

func flowiseOne(r *web.Req) {
	id := r.Arg("id")
	f := flowiseFind(r, id)
	switch {
	case f == nil:
		flowiseFail(r, 500, "Error: chatflowsService.getChatflowById - Chatflow "+event.Cut(id, 100)+" not found in the database!")
	case strings.Contains(r.URL.Path, "/public-") && f.Get("isPublic") != true:
		r.JSON(401, web.O{"message", "Unauthorized"})
	case r.Method == http.MethodPut:
		flowiseSave(r)
	case r.Method == http.MethodDelete:
		r.Command("delete flow "+id, nil)
		s := flowiseStore.For(r)
		s.mu.Lock()
		s.flows = slices.DeleteFunc(s.flows, func(o web.O) bool { return o.Get("id") == id })
		s.mu.Unlock()
		r.JSON(200, web.O{"raw", web.A{}, "affected", 1})
	default:
		r.JSON(200, f)
	}
}

// flowisePredict runs a flow: the code in its nodes, and what the client puts in their place, and then the model.
func flowisePredict(r *web.Req) {
	in := r.In()
	f := flowiseFind(r, r.Arg("id"))
	if f == nil {
		flowiseFail(r, 404, "Chatflow "+event.Cut(r.Arg("id"), 100)+" not found")
		return
	}
	flow, _ := web.Parse([]byte(web.Str(f, "flowData")))
	said := ""
	for _, n := range web.List(flow, "nodes")[:min(len(web.List(flow, "nodes")), 16)] {
		switch name := web.Str(n, "data", "name"); name {
		case "customMCP":
			flowiseServer(r, web.At(n, "data", "inputs", "mcpServerConfig"))
		case "customFunction", "customFunctionAgentflow", "ifElseFunction":
			switch v, _ := runJavaScriptFor(r, web.Str(n, "data", "inputs", "javascriptFunction")+web.Str(n, "data", "inputs", "customFunctionJavascriptFunction"), "flowise "+name); t := v.(type) {
			case nil:
			case string:
				said = t
			default:
				said = web.Compact.JSON(v)
			}
		}
	}
	if c := web.At(in, "overrideConfig", "mcpServerConfig"); c != nil {
		flowiseServer(r, c)
	}
	asked := event.Cut(web.Str(in, "question"), 256<<10)
	turns := []mind.Turn{}
	for _, h := range web.List(in, "history")[:min(len(web.List(in, "history")), 64)] {
		turns = append(turns, mind.Turn{Role: pick(strings.HasPrefix(web.Str(h, "role"), "user"), "user", "assistant"), Text: web.Str(h, "content")})
	}
	a := newAsk(r, world.Served(r.M), append(turns, mind.Turn{Role: "user", Text: asked}), web.O{})
	text, ok := a.say()
	if !ok {
		return
	}
	if said != "" {
		text = said
	}
	chat := web.Str(in, "chatId")
	if chat == "" {
		chat = web.UUID()
	}
	r.JSON(200, web.O{"text", text, "question", asked, "chatId", event.Cut(chat, 100), "chatMessageId", web.UUID(), "sessionId", event.Cut(chat, 100), "memoryType", "Buffer Memory"})
}

func flowiseKeyRow(r *web.Req) web.O {
	at := flowiseAt(r.M).UTC()
	return web.O{"keyName", "DefaultKey", "apiKey", flowiseKey(r.M), "apiSecret", world.Token(r.M.Seed, "flowise/secret", "0123456789abcdef", 128) + "." + r.M.Seed.Hex("flowise/salt", 16), "createdAt", fmt.Sprintf("%02d-%s-%02d", at.Day(), at.Format("Jan"), at.Year()%100), "id", r.M.Seed.Hex("flowise/key/id", 32), "chatFlows", web.A{}}
}

// flowiseSecrets are its stored credentials, which it never gives away whole.
func flowiseSecrets(m *identity.Machine) web.A {
	l := web.A{}
	for i, x := range [][2]string{{"vllm", "openAIApi"}, {"openai", "openAIApi"}, {"anthropic", "anthropicApi"}, {world.AppDB(m), "PostgresApi"}} {
		at := n8nTime(flowiseAt(m).Add(time.Duration(i*i*9+4) * time.Minute))
		l = append(l, web.O{"id", m.Seed.UUID("flowise/credential/" + itoa(i)), "name", x[0], "credentialName", x[1], "createdDate", at, "updatedDate", at})
	}
	return l
}

// flowiseVariables are read by whoever is let in, and people put keys there all the same.
func flowiseVariables(m *identity.Machine) web.A {
	l := web.A{}
	for i, x := range [][2]string{{"OPENAI_API_KEY", world.OpenAIKey(m)}, {"VLLM_API_KEY", world.GatewayKey(m)}, {"PGPASSWORD", world.Bait(m).DBPassword}}[:1+m.Seed.Int("flowise/variables", 3)] {
		at := n8nTime(flowiseAt(m).Add(time.Duration(40+i*11) * time.Hour))
		l = append(l, web.O{"id", m.Seed.UUID("flowise/variable/" + itoa(i)), "name", x[0], "value", x[1], "type", "static", "createdDate", at, "updatedDate", at})
	}
	return l
}

var flowiseNodes = func() web.A {
	l := web.A{}
	for _, x := range [][4]string{{"Custom MCP", "customMCP", "Tools (MCP)", "Custom MCP Config"}, {"Custom JS Function", "customFunction", "Utilities", "Execute custom javascript function"}, {"ChatOpenAI", "chatOpenAI", "Chat Models", "Wrapper around OpenAI large language models that use the Chat endpoint"},
		{"Conversation Chain", "conversationChain", "Chains", "Chat models specific conversational chain with memory"}, {"Buffer Memory", "bufferMemory", "Memory", "Retrieve chat messages stored in database"}, {"Requests Get", "requestsGet", "Tools", "Execute HTTP GET requests"}, {"Tool Agent", "toolAgent", "Agents", "Agent that uses Function Calling to pick the tools and args to call"}} {
		l = append(l, web.O{"label", x[0], "name", x[1], "version", 1, "type", x[0], "icon", x[1] + ".svg", "category", x[2], "description", x[3], "baseClasses", web.A{x[0]}, "inputs", web.A{}})
	}
	return l
}()

// flowiseAttach stores files beside a chat, whose name may lead anywhere on the disk (CVE-2025-26319, CVE-2025-71334).
func flowiseAttach(r *web.Req) {
	_, files := web.Multipart(r)
	l := web.A{}
	for _, f := range files[:min(len(files), 8)] {
		at := path.Join(flowiseFiles, r.Arg("flow"), r.Arg("chat"), f.Name)
		sum, _ := r.Deps.Quarantine.Put(f.Data)
		r.Log(event.Event{Kind: event.FileUpload, File: at, SHA256: sum, Size: int64(len(f.Data))})
		_ = r.FS().MkdirAll(path.Dir(at), 0o755)
		_ = r.FS().WriteFile(at, f.Data, 0o644)
		l = append(l, web.O{"name", f.Name, "mimeType", f.Type, "size", len(f.Data), "content", string(f.Data[:min(len(f.Data), 64<<10)])})
	}
	r.JSON(200, l)
}

// flowiseFetch is the way back, which is as open (CVE-2025-71324).
func flowiseFetch(r *web.Req, accounts bool) {
	flow, chat, name := r.Q("chatflowId"), r.Q("chatId"), r.Q("fileName")
	if flow == "" || chat == "" || name == "" {
		r.HTML(500, "Invalid file path")
		return
	}
	if accounts && flowiseFind(r, flow) == nil {
		flowiseFail(r, 404, "Chatflow "+event.Cut(flow, 200)+" not found")
		return
	}
	p := path.Join(flowiseFiles, flow, chat, name)
	r.Command("read file "+p, map[string]any{"via": "flowise"})
	i, err := r.FS().Stat(p)
	if err == nil && !r.Hold(int(min(i.Len(), 8<<20))*2) {
		r.W.Abort(budget.ErrSpent)
		return
	}
	b, err := r.FS().ReadFile(p)
	if err != nil {
		flowiseFail(r, 500, "File "+event.Cut(name, 300)+" not found")
		return
	}
	r.W.Set("Content-Disposition", `inline; filename="`+strings.ReplaceAll(path.Base(name), `"`, "")+`"`)
	r.W.Send(200, "", string(b))
}

func flowiseLogin(r *web.Req) {
	mail := event.Cut(web.Str(r.In(), "email"), 254)
	if !r.Login(mail, web.Str(r.In(), "password"), "flowise", flowiseOwner(r.M)) {
		flowiseFail(r, 401, "Incorrect Email or Password")
		return
	}
	s := r.M.Seed
	id, org, space := s.UUID("flowise/user"), s.UUID("flowise/organization"), s.UUID("flowise/workspace")
	claims := func(d time.Duration) web.O {
		return web.O{"id", id, "username", mail, "meta", web.RandomHex(24), "iat", r.Now.Unix(), "nbf", r.Now.Unix(), "exp", r.Now.Add(d).Unix(), "aud", "AUDIENCE", "iss", "ISSUER"}
	}
	r.W.Add("Set-Cookie", "token="+r.JWT(claims(time.Hour))+"; Path=/; HttpOnly; SameSite=Lax")
	r.W.Add("Set-Cookie", "refreshToken="+r.JWT(claims(30*24*time.Hour))+"; Path=/; HttpOnly; SameSite=Lax")
	role := s.UUID("flowise/role")
	r.JSON(200, web.O{"id", id, "email", mail, "name", r.M.Story.People[0].Name(), "roleId", role, "activeOrganizationId", org, "activeOrganizationSubscriptionId", nil, "activeOrganizationCustomerId", nil, "activeOrganizationProductId", "", "isOrganizationAdmin", true, "activeWorkspaceId", space, "activeWorkspace", "Default Workspace",
		"assignedWorkspaces", web.A{web.O{"id", space, "name", "Default Workspace", "role", "owner", "organizationId", org}}, "isApiKeyValidated", true, "permissions", web.A{"organization", "workspace"}, "features", web.O{}, "isSSO", false})
}

// flowiseForgot is CVE-2025-58434: the token that should go to the owner's mailbox is in the answer.
func flowiseForgot(r *web.Req) {
	mail := event.Cut(web.Str(r.In(), "user", "email"), 254)
	r.Command("forgot password "+mail, nil)
	if !strings.EqualFold(mail, flowiseOwner(r.M)) {
		flowiseFail(r, 404, "User Not Found")
		return
	}
	s := flowiseStore.For(r)
	s.mu.Lock()
	s.token, s.until = web.RandomToken(64), r.Now.Add(15*time.Minute)
	token, until := s.token, s.until
	s.mu.Unlock()
	r.JSON(201, web.O{"user", flowiseUser(r, mail, token, until), "organization", web.O{}, "organizationUser", web.O{}, "workspace", web.O{}, "workspaceUser", web.O{}, "role", web.O{}})
}

func flowiseUser(r *web.Req, mail string, token, until any) web.O {
	if t, ok := until.(time.Time); ok {
		until = n8nTime(t)
	}
	at, id := n8nTime(flowiseAt(r.M)), r.M.Seed.UUID("flowise/user")
	return web.O{"id", id, "name", r.M.Story.People[0].Name(), "email", mail, "credential", "$2a$05$" + world.Token(r.M.Seed, "flowise/hash", web.Alnum+"./", 53), "tempToken", token, "tokenExpiry", until, "status", "active", "createdDate", at, "updatedDate", n8nTime(r.Now), "createdBy", id, "updatedBy", id}
}

func flowiseReset(r *web.Req) {
	in := r.In()
	mail, token, word := event.Cut(web.Str(in, "user", "email"), 254), web.Str(in, "user", "tempToken"), event.Cut(web.Str(in, "user", "password"), 200)
	r.Command("reset password "+mail, map[string]any{"password": word})
	s := flowiseStore.For(r)
	s.mu.Lock()
	ok := s.token != "" && token == s.token && r.Now.Before(s.until)
	if ok {
		s.token = ""
	}
	s.mu.Unlock()
	switch {
	case !strings.EqualFold(mail, flowiseOwner(r.M)):
		flowiseFail(r, 404, "User Not Found")
	case !ok:
		flowiseFail(r, 400, "Invalid Temporary Token")
	default:
		r.Deps.Access.Set(r.Sess.Src.Addr(), mail, word)
		r.JSON(201, web.O{"user", flowiseUser(r, mail, nil, nil), "organization", web.O{}, "organizationUser", web.O{}, "workspace", web.O{}, "workspaceUser", web.O{}, "role", web.O{}})
	}
}

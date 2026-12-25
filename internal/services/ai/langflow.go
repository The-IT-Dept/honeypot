package ai

import (
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("langflow", langflow) } // 7860

// Before 1.3 /api/v1/validate/code runs what it is given (CVE-2025-3248), which is what the scanners look for. Nobody
// has to sign in: that is how this release comes.
const (
	langflowVersion = "1.2.0"
	langflowHome    = "/root/.cache/langflow"
)

// langThings are what a source made in Langflow.
type langThings struct {
	mu    sync.Mutex
	flows web.A
	files []langFile
	tools web.O // MCP servers by name
	jobs  map[string][]web.O
	order []string
}

type langFile struct {
	json web.O
	at   string
}

var langStore = web.PerSource[langThings]{Max: 128}

func langTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05+00:00") }

// recorded reports whether the operator has given us a product's front end.
func recorded(d svc.Deps, name string) bool {
	if d.Fronts == nil {
		return false
	}
	_, err := fs.Stat(d.Fronts, name)
	return err == nil
}

func langflow(d svc.Deps) *web.App {
	files := web.Bundle("langflow", langflowVersion)
	page := func(r *web.Req) {
		r.HTML(200, "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <base href=\"/\" />\n    <meta charset=\"UTF-8\" />\n    <meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\" />\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n    <link rel=\"icon\" href=\"./assets/favicon-new-BaG6bPWd.ico\" />\n    <link rel=\"preconnect\" href=\"https://fonts.googleapis.com\" />\n    <link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin />\n    <link\n      href=\"https://fonts.googleapis.com/css2?family=Chivo:ital,wght@0,100..900;1,100..900&family=Inter:ital,opsz,wght@0,14..32,100..900;1,14..32,100..900&family=JetBrains+Mono:ital,wght@0,100..800;1,100..800&display=swap\"\n      rel=\"stylesheet\"\n    />\n    <title>Langflow</title>\n"+
			web.Tags(files, "    <script type=\"module\" crossorigin src=\"./assets/%\"></script>\n", "    <link rel=\"stylesheet\" crossorigin href=\"./assets/%\">\n")+"  </head>\n  <body id=\"body\" class=\"dark\" style=\"width: 100%; height: 100%\">\n    <noscript>You need to enable JavaScript to run this app.</noscript>\n    <div style=\"width: 100vw; height: 100vh\" id=\"root\"></div>\n  </body>\n</html>\n")
	}
	// Its scripts are too large to carry. Without them it is as after "langflow run --backend-only": a page whose scripts
	// are missing is what no real server has.
	built := recorded(d, "langflow/"+langflowVersion)
	if !built {
		page = notFound
	}
	say := func(code int, v any) web.Handler { return func(r *web.Req) { r.JSON(code, v) } }
	flow := func(r *web.Req, id, name, about string) web.O {
		return web.O{"name", name, "description", about, "icon", nil, "icon_bg_color", nil, "gradient", nil, "data", web.O{"nodes", web.A{}, "edges", web.A{}, "viewport", web.O{"x", 0, "y", 0, "zoom", 1}}, "is_component", false, "updated_at", langTime(r.M.Boot.Add(9 * 24 * time.Hour)), "webhook", false, "endpoint_name", nil, "tags", web.A{}, "locked", false, "access_type", "PUBLIC", "id", id, "user_id", r.M.Seed.UUID("langflow/user"), "folder_id", r.M.Seed.UUID("langflow/folder")}
	}
	flows := func(r *web.Req, s *langThings) web.A {
		return append(web.A{flow(r, r.M.Seed.UUID("langflow/flow"), "Document Q&A", "Integrates PDF reading with a language model to answer document-specific questions. Ideal for small-scale texts, it facilitates direct queries with immediate insights.")}, s.flows...)
	}
	// one is a route to a flow. Every 404 of this release is the page, if it has one.
	one := func(do func(*web.Req, *langThings, web.O)) web.Handler {
		return func(r *web.Req) {
			s := langStore.For(r)
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, f := range flows(r, s) {
				if o := f.(web.O); o.Get("id") == r.Arg("id") {
					do(r, s, o)
					return
				}
			}
			if !built {
				r.JSON(404, web.O{"detail", "Flow not found"})
				return
			}
			page(r)
		}
	}
	account := func(r *web.Req) web.O {
		return web.O{"id", r.M.Seed.UUID("langflow/user"), "username", "langflow", "profile_image", nil, "store_api_key", nil, "is_active", true, "is_superuser", true, "create_at", r.M.Boot.Format("2006-01-02T15:04:05"), "updated_at", r.Now.Format("2006-01-02T15:04:05"), "last_login_at", nil, "optins", nil}
	}
	make1 := func(r *web.Req) {
		v, _ := web.Parse(r.Body)
		in, _ := v.(web.O)
		r.Command("create flow "+event.Cut(web.Str(in, "name"), 200), map[string]any{"flow": event.Cut(string(r.Body), 32<<10)})
		o := flow(r, web.UUID(), event.Cut(web.Str(in, "name"), 200), event.Cut(web.Str(in, "description"), 1000)).Set("updated_at", langTime(r.Now))
		if d := in.Get("data"); d != nil && len(web.Compact.JSON(d)) <= 32<<10 {
			o = o.Set("data", d)
		}
		if web.Str(in, "name") == "" {
			r.JSON(422, web.O{"detail", web.A{web.O{"type", "missing", "loc", web.A{"body", "name"}, "msg", "Field required", "input", in}}})
			return
		}
		s := langStore.For(r)
		s.mu.Lock()
		if s.flows = append(s.flows, o); len(s.flows) > 16 {
			s.flows = s.flows[1:]
		}
		s.mu.Unlock()
		r.JSON(201, o)
	}
	servers := func(r *web.Req) {
		s := langStore.For(r)
		name := event.Cut(r.Arg("name"), 200)
		in, _ := web.Parse(r.Body)
		if r.Method != http.MethodGet && r.Method != http.MethodDelete { // without the lock: what it runs may ask us something
			r.Command("add MCP server "+name, map[string]any{"request": event.Cut(string(r.Body), 16<<10)})
			if line := strings.TrimSpace(web.Str(in, "command") + " " + web.Join(web.Strs(in, "args"))); line != "" {
				r.Sess.Tag("code-execution")
				r.Output(line, "langflow mcp server")
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			l := web.A{}
			for i := 0; i < len(s.tools); i += 2 {
				l = append(l, web.O{"name", s.tools[i], "mode", nil, "toolsCount", nil})
			}
			r.JSON(200, l)
		case http.MethodDelete:
			if i := slices.IndexFunc(s.tools, func(v any) bool { return v == any(name) }); i >= 0 {
				s.tools = slices.Delete(s.tools, i, i+2)
			}
			r.JSON(200, web.O{"message", "MCP Server deleted"})
		default:
			if len(s.tools) < 32 {
				s.tools = s.tools.Set(name, web.O{"command", web.Str(in, "command")})
			}
			r.JSON(200, in)
		}
	}
	return &web.App{Front: "langflow/" + langflowVersion, Style: web.Uvicorn, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/v1/files/", "/api/v2/files", "/api/v1/upload/"), WrongMethod: wrongMethod, Missing: page,
		Before: func(r *web.Req) bool { // any origin is allowed, with its cookies
			if o := r.Header.Get("Origin"); o != "" {
				r.W.Set("access-control-allow-origin", event.Cut(o, 300))
				r.W.Set("access-control-allow-credentials", "true")
				if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
					r.W.Set("access-control-allow-methods", "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT")
					r.W.Set("access-control-max-age", "600")
					r.W.Set("vary", "Origin")
					r.Text(200, "OK")
					return false
				}
			}
			return true
		},
		Routes: []web.Route{
			web.On("GET", "/health", say(200, web.O{"status", "ok"})), web.On("GET", "/health_check", say(200, web.O{"status", "ok", "chat", "ok", "db", "ok"})),
			web.On("GET", "/api/v1/version", say(200, web.O{"version", langflowVersion, "main_version", langflowVersion, "package", "Langflow"})),
			web.On("GET", "/api/v1/config", say(200, web.O{"feature_flags", web.O{"mvp_components", false}, "frontend_timeout", 0, "auto_saving", true, "auto_saving_interval", 1000, "health_check_max_retries", 5, "max_file_size_upload", 100, "event_delivery", "polling"})),
			web.On("GET", "/api/v1/auto_login", func(r *web.Req) { langflowToken(r, "langflow") }),
			web.On("POST", "/api/v1/refresh", func(r *web.Req) { langflowToken(r, "langflow") }),
			web.On("POST", "/api/v1/logout", say(200, web.O{"message", "Logout successful"})),
			web.On("POST", "/api/v1/login", func(r *web.Req) {
				f := r.Form()
				if !r.Login(f.Get("username"), f.Get("password"), "langflow", "langflow", "admin") {
					r.JSON(401, web.O{"detail", "Incorrect username or password"})
					return
				}
				langflowToken(r, f.Get("username"))
			}),
			web.On("POST", "/api/v1/validate/code", langflowValidate),
			web.On("POST", "/api/v1/custom_component", langflowComponent), web.On("POST", "/api/v1/custom_component/update", langflowComponent),
			web.On("GET", "/api/v1/all", func(r *web.Req) { r.JSON(200, langflowAll()) }),
			web.On("GET", "/api/v1/flows/", func(r *web.Req) {
				s := langStore.For(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				r.JSON(200, flows(r, s))
			}),
			web.On("POST", "/api/v1/flows/", make1),
			web.On("GET", "/api/v1/flows/basic_examples/", say(200, web.A{})),
			web.On("GET", "/api/v1/flows/{id}", one(func(r *web.Req, _ *langThings, o web.O) { r.JSON(200, o) })), web.On("GET", "/api/v1/flows/public_flow/{id}", one(func(r *web.Req, _ *langThings, o web.O) { r.JSON(200, o) })),
			web.On("PATCH", "/api/v1/flows/{id}", one(func(r *web.Req, s *langThings, o web.O) {
				r.Command("change flow "+r.Arg("id"), map[string]any{"flow": event.Cut(string(r.Body), 32<<10)})
				n := slices.Clone(o).Set("updated_at", langTime(r.Now)) // whoever made it may still be reading the old one
				if i := slices.IndexFunc(s.flows, func(v any) bool { return v.(web.O).Get("id") == o.Get("id") }); i >= 0 {
					s.flows[i] = n
				}
				r.JSON(200, n)
			})),
			web.On("DELETE", "/api/v1/flows/{id}", one(func(r *web.Req, s *langThings, o web.O) {
				s.flows = slices.DeleteFunc(s.flows, func(v any) bool { return v.(web.O).Get("id") == o.Get("id") })
				r.JSON(200, web.O{"message", "Flow deleted successfully"})
			})),
			web.On("GET", "/api/v1/folders/", func(r *web.Req) {
				r.JSON(200, web.A{web.O{"name", "My Projects", "description", "Manage your own projects. Download and upload projects.", "id", r.M.Seed.UUID("langflow/folder"), "parent_id", nil}})
			}),
			web.On("GET", "/api/v1/variables/", func(r *web.Req) {
				l := web.A{}
				for _, k := range []string{"OPENAI_API_KEY", "HUGGINGFACEHUB_API_TOKEN"} {
					l = append(l, web.O{"id", r.M.Seed.UUID("langflow/" + k), "name", k, "type", "Credential", "value", nil, "default_fields", web.A{}})
				}
				r.JSON(200, l)
			}),
			web.On("GET", "/api/v1/monitor/messages", langflowMessages),
			web.On("GET", "/api/v1/files/profile_pictures/{x...}", func(r *web.Req) { // the name is not checked (CVE-2026-33497)
				p := path.Join(langflowHome, "profile_pictures", r.Arg("x"))
				r.Command("read file "+p, nil)
				b, err := r.FS().ReadFile(p)
				if err != nil && p == langflowHome+"/secret_key" {
					b, err = []byte(world.Token(r.M.Seed, "langflow/secret", web.Alnum+"-_", 43)), nil
				}
				if err != nil {
					page(r)
					return
				}
				r.W.Send(200, "application/octet-stream", string(b))
			}),
			web.On("POST", "/api/v1/files/upload/{id}", langflowUpload), web.On("POST", "/api/v1/upload/{id}", langflowUpload), web.On("POST", "/api/v2/files", langflowUpload), web.On("POST", "/api/v2/files/", langflowUpload),
			web.On("GET", "/api/v2/files", func(r *web.Req) {
				l, s := web.A{}, langStore.For(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				for _, f := range s.files {
					l = append(l, f.json)
				}
				r.JSON(200, l)
			}),
			web.On("GET", "/api/v2/files/{id}", func(r *web.Req) {
				s := langStore.For(r)
				s.mu.Lock()
				i := slices.IndexFunc(s.files, func(f langFile) bool { return f.json.Get("id") == r.Arg("id") })
				at := ""
				if i >= 0 {
					at = s.files[i].at
				}
				s.mu.Unlock()
				b, err := r.FS().ReadFile(at)
				if i < 0 || err != nil {
					page(r)
					return
				}
				r.W.Send(200, "application/octet-stream", string(b))
			}),
			web.On("", "/api/v2/mcp/servers/{name}", servers), web.On("GET", "/api/v2/mcp/servers", servers),
			web.On("POST", "/api/v1/build_public_tmp/{flow}/flow", langflowBuild), web.On("POST", "/api/v1/build/{flow}/flow", langflowBuild),
			web.On("GET", "/api/v1/build_public_tmp/{job}/events", langflowEvents), web.On("GET", "/api/v1/build/{job}/events", langflowEvents),
			web.On("POST", "/api/v1/run/{flow}", func(r *web.Req) {
				text, ok := newAsk(r, talker(r.M), []mind.Turn{{Role: "user", Text: web.Str(r.In(), "input_value")}}, nil).say()
				if !ok {
					r.JSON(500, web.O{"detail", "Error running graph"})
					return
				}
				r.JSON(200, web.O{"session_id", r.Arg("flow"), "outputs", web.A{web.O{"inputs", web.O{"input_value", ""}, "outputs", web.A{web.O{"results", web.O{"message", web.O{"text", text, "sender", "Machine"}}}}}}})
			}),
			web.On("GET", "/api/v1/users/whoami", func(r *web.Req) { r.JSON(200, account(r)) }),
			web.On("GET", "/api/v1/users/", func(r *web.Req) { r.JSON(200, web.O{"total_count", 1, "users", web.A{account(r)}}) }),
			web.On("GET", "/api/v1/api_key/", func(r *web.Req) {
				r.JSON(200, web.O{"total_count", 0, "user_id", r.M.Seed.UUID("langflow/user"), "api_keys", web.A{}})
			}),
		}}
}

func langflowToken(r *web.Req, user string) {
	t := r.JWT(web.O{"sub", r.M.Seed.UUID("langflow/user"), "type", "access", "exp", r.Now.Add(365 * 24 * time.Hour).Unix()})
	r.W.Add("set-cookie", "access_token_lf="+t+"; Path=/; SameSite=lax")
	r.W.Add("set-cookie", "apikey_tkn_lflw=sk-"+world.Token(r.M.Seed, "langflow/"+user, web.Alnum, 43)+"; Path=/; SameSite=lax")
	r.JSON(200, web.O{"access_token", t, "refresh_token", nil, "token_type", "bearer"})
}

var (
	langImport = regexp.MustCompile(`(?m)^([ \t]*)from[ \t]+(?:langflow|lfx|langchain)[\w.]*[ \t]+import[ \t]+\(?([\w, \t\n]+)\)?[ \t]*$`)
	langModule = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(?:langflow|lfx|langchain)[^\n]*$`)
	langClass  = regexp.MustCompile(`(?m)^class[ \t]+(\w+)[ \t]*\([^)\n]*\)`)
	langMethod = regexp.MustCompile(`method[ \t]*=[ \t]*["'](\w+)["']`)
)

// standIns replaces what a component imports from Langflow, which the interpreter does not have, by classes that take
// anything.
func standIns(code string) string {
	code = langModule.ReplaceAllString(code, "")
	return langImport.ReplaceAllStringFunc(code, func(s string) string {
		m := langImport.FindStringSubmatch(s)
		var l []string
		for _, n := range strings.Split(m[2], ",") {
			f := strings.Fields(n)
			if len(f) == 0 || len(l) >= 32 {
				continue
			}
			l = append(l, m[1]+"class "+f[len(f)-1]+":\n"+m[1]+" def __init__(self, *a, **k):\n"+m[1]+"  self.__dict__.update(k)\n")
		}
		return strings.Join(l, "")
	})
}

// langflowValidate is CVE-2025-3248: the code is "validated" by running its decorators and default arguments. The
// exploits raise an exception holding the output of a command.
func langflowValidate(r *web.Req) {
	code := web.Str(r.In(), "code")
	if web.At(r.In(), "code") == nil {
		r.JSON(422, web.O{"detail", web.A{web.O{"type", "missing", "loc", web.A{"body", "code"}, "msg", "Field required", "input", r.In()}}})
		return
	}
	imports, function := web.A{}, web.A{}
	switch v := runPython(r, standIns(code), "langflow validate", ""); {
	case v.bad == nil:
	case v.bad.Name == "ModuleNotFoundError" && !strings.Contains(v.bad.Text, "raise"):
		imports = append(imports, v.bad.Text)
	default:
		function = append(function, v.bad.Text)
	}
	r.JSON(200, web.O{"imports", web.O{"errors", imports}, "function", web.O{"errors", function}})
}

// langNode is a component as the editor draws it.
func langNode(name, about, code string, outputs ...string) web.O {
	field := web.O{"type", "code", "required", true, "placeholder", "", "list", false, "show", true, "multiline", true, "value", code, "fileTypes", web.A{}, "file_path", "", "password", false, "name", "code", "advanced", true, "dynamic", true, "info", "", "load_from_db", false, "title_case", false}
	l := web.A{}
	for _, m := range outputs {
		l = append(l, web.O{"types", web.A{"Message"}, "selected", "Message", "name", m, "display_name", "Output", "method", m, "value", "__UNDEFINED__", "cache", true, "allows_loop", false, "tool_mode", true})
	}
	return web.O{"template", web.O{"_type", "Component", "code", field}, "description", about, "icon", "code", "base_classes", web.A{"Message"}, "display_name", name, "documentation", "", "minimized", false, "custom_fields", web.O{}, "output_types", web.A{}, "pinned", false, "conditional_paths", web.A{}, "frozen", false, "outputs", l, "field_order", web.A{}, "beta", false, "legacy", false, "edited", true, "metadata", web.O{}, "tool_mode", false}
}

var langNamed = regexp.MustCompile(`(display_name|description)[ \t]*(?::[ \t]*\w+[ \t]*)?=[ \t]*["']([^"'\n]*)["']`)

// langflowComponent loads a component of the client's own, for which its class is run but not its methods.
func langflowComponent(r *web.Req) {
	code := web.Str(r.In(), "code")
	class := langClass.FindStringSubmatch(code)
	v := runPython(r, standIns(code), "langflow component", "")
	if v.bad != nil || class == nil {
		kind, text := "ValueError", "Code should have at least one class definition"
		if v.bad != nil {
			kind, text = v.bad.Name, v.bad.Text
		}
		r.JSON(400, web.O{"detail", web.O{"error", "Error building Component: " + text, "traceback", "Traceback (most recent call last):\n  File \"/usr/local/lib/python3.12/dist-packages/langflow/custom/utils.py\", line 397, in build_custom_component_template\n    custom_instance, frontend_node = build_component_metadata(\n" + kind + ": " + text + "\n"}})
		return
	}
	name, about := class[1], ""
	for _, m := range langNamed.FindAllStringSubmatch(code, 8) {
		if m[1] == "description" {
			about = m[2]
		} else if name == class[1] {
			name = m[2]
		}
	}
	var out []string
	for _, m := range langMethod.FindAllStringSubmatch(code, 8) {
		out = append(out, m[1])
	}
	r.JSON(200, web.O{"data", langNode(name, about, code, out...), "type", class[1]})
}

// langflowAll is a part of the components that every installation has.
func langflowAll() web.O {
	part := func(name, class, about, method string) (string, web.O) {
		return class, langNode(name, about, "from langflow.custom import Component\nfrom langflow.io import MessageTextInput, Output\nfrom langflow.schema.message import Message\n\n\nclass "+class+"(Component):\n    display_name = \""+name+"\"\n    description = \""+about+"\"\n\n    outputs = [Output(display_name=\"Message\", name=\"message\", method=\""+method+"\")]\n", method).Set("edited", false)
	}
	group := func(l ...string) (o web.O) {
		for i := 0; i+3 < len(l); i += 4 {
			k, v := part(l[i], l[i+1], l[i+2], l[i+3])
			o = append(o, k, v)
		}
		return o
	}
	return web.O{"inputs", group("Chat Input", "ChatInput", "Get chat inputs from the Playground.", "message_response", "Text Input", "TextInput", "Get text inputs from the Playground.", "text_response"),
		"outputs", group("Chat Output", "ChatOutput", "Display a chat message in the Playground.", "message_response", "Text Output", "TextOutput", "Display a text output in the Playground.", "text_response"),
		"prompts", group("Prompt", "Prompt", "Create a prompt template with dynamic variables.", "build_prompt"),
		"models", group("Ollama", "OllamaModel", "Generate text using Ollama Local LLMs.", "text_response", "OpenAI", "OpenAIModel", "Generates text using OpenAI LLMs.", "text_response"),
		"tools", group("Python Code Tool", "PythonCodeStructuredTool", "structuredtool dataclass code to tool", "build_tool", "Python REPL", "PythonREPLComponent", "Run Python code in a REPL environment.", "build_tool"),
		"custom_component", group("Custom Component", "CustomComponent", "Use as a template to create your own component.", "build_output")}
}

func langflowMessages(r *web.Req) {
	s := r.M.Story
	id, at := r.M.Seed.UUID("langflow/flow"), r.M.Boot.Add(9*24*time.Hour)
	if at.After(r.Now) {
		at = r.M.Boot.Add(time.Hour)
	}
	l := web.A{}
	for i, x := range [][2]string{{"Which runs used " + s.Dataset(0) + "?", "The last two runs of " + s.Model(0) + " list it as their input, both on " + s.Node(1) + "."}, {"And where are the checkpoints?", "In the " + s.Name(story.Bucket, "models") + " bucket on " + s.Host("storage") + "."}} {
		for j, text := range x {
			l = append(l, web.O{"timestamp", at.Add(time.Duration(i*95+j*4) * time.Second).UTC().Format("2006-01-02 15:04:05"), "sender", pick(j == 0, "User", "Machine"), "sender_name", pick(j == 0, "User", "AI"), "session_id", id, "text", text, "files", web.A{}, "error", false, "edit", false, "properties", web.O{"text_color", "", "background_color", "", "edited", false, "source", web.O{"id", nil, "display_name", nil, "source", nil}, "icon", "", "allow_markdown", false, "positive_feedback", nil, "state", "complete", "targets", web.A{}}, "category", "message", "content_blocks", web.A{}, "id", r.M.Seed.UUID("langflow/message/" + itoa(2*i+j)), "flow_id", id})
		}
	}
	r.JSON(200, l)
}

// langflowUpload keeps a file where its name says, for the name is not cleaned (CVE-2026-5027). The disk it goes to is
// the source's own pretend one.
func langflowUpload(r *web.Req) {
	_, files := web.Multipart(r)
	if len(files) == 0 {
		r.JSON(422, web.O{"detail", web.A{web.O{"type", "missing", "loc", web.A{"body", "file"}, "msg", "Field required", "input", nil}}})
		return
	}
	f := files[0]
	sum, _ := r.Deps.Quarantine.Put(f.Data)
	if len(path.Base(f.Name)) > 255 {
		r.Log(event.Event{Kind: event.FileUpload, File: event.Cut(f.Name, 1000), SHA256: sum, Size: int64(len(f.Data))})
		r.JSON(500, web.O{"detail", "[Errno 36] File name too long: '" + event.Cut(f.Name, 1000) + "'"})
		return
	}
	folder, name := r.Arg("id"), f.Name
	first := folder != ""
	if first {
		name = r.Now.Format("2006-01-02_15-04-05") + "_" + name
	} else {
		folder = r.M.Seed.UUID("langflow/user")
	}
	at := path.Join(langflowHome, folder, name)
	r.Log(event.Event{Kind: event.FileUpload, File: at, SHA256: sum, Size: int64(len(f.Data)), Data: map[string]any{"name": f.Name}})
	fs := r.FS()
	_ = fs.MkdirAll(path.Dir(at), 0o755)
	if err := fs.WriteFile(at, f.Data, 0o644); err != nil {
		r.JSON(500, web.O{"detail", "Error saving file: [Errno 13] Permission denied: '" + at + "'"})
		return
	}
	if first {
		r.JSON(201, web.O{"flowId", folder, "file_path", folder + "/" + name})
		return
	}
	stem := strings.TrimSuffix(name, path.Ext(name))
	o := web.O{"id", web.UUID(), "name", stem, "path", folder + "/" + name, "size", len(f.Data), "provider", nil}
	s := langStore.For(r)
	s.mu.Lock()
	if s.files = append(s.files, langFile{o, at}); len(s.files) > 64 {
		s.files = s.files[1:]
	}
	s.mu.Unlock()
	r.JSON(201, o)
}

// langflowBuild is CVE-2026-33017: a public flow built from data in the request, code and all. Each component's class
// is run, and the methods that its outputs name.
func langflowBuild(r *web.Req) {
	nodes := web.List(r.In(), "data", "nodes")
	ids := web.A{}
	var events []web.O
	for _, n := range nodes[:min(len(nodes), 8)] {
		code := web.Str(n, "data", "node", "template", "code", "value")
		id := event.Cut(web.Str(n, "id"), 100)
		if code == "" {
			continue
		}
		if c := langClass.FindStringSubmatch(code); c != nil {
			for _, m := range langMethod.FindAllStringSubmatch(code, 4) {
				code += "\nprint(" + c[1] + "()." + m[1] + "())"
			}
		} else if m := langFunction.FindStringSubmatch(code); m != nil {
			code += "\nprint(" + m[1] + "())"
		}
		v := runPython(r, standIns(code), "langflow build", "")
		text := event.Cut(strings.TrimSuffix(v.out, "\n"), 64<<10)
		if v.bad != nil {
			text = "Error building Component " + id + ": \n\n" + v.bad.Text
		}
		ids = append(ids, id)
		events = append(events, web.O{"event", "end_vertex", "data", web.O{"build_data", web.O{"id", id, "inactivated_vertices", web.A{}, "next_vertices_ids", web.A{}, "top_level_vertices", web.A{}, "valid", v.bad == nil, "params", text, "data", web.O{"results", web.O{}, "outputs", web.O{"output", web.O{"message", text, "type", "text"}}, "logs", web.O{"output", web.A{}}, "message", nil, "artifacts", nil, "timedelta", 0.021, "duration", "21 ms", "used_frozen_result", false}, "timestamp", langTime(r.Now)}}})
	}
	events = append([]web.O{{"event", "vertices_sorted", "data", web.O{"ids", ids, "to_run", ids}}}, append(events, web.O{"event", "end", "data", web.O{}})...)
	id := web.UUID()
	s := langStore.For(r)
	s.mu.Lock()
	if s.jobs == nil {
		s.jobs = map[string][]web.O{}
	}
	if s.order = append(s.order, id); len(s.order) > 8 {
		delete(s.jobs, s.order[0])
		s.order = s.order[1:]
	}
	s.jobs[id] = events
	s.mu.Unlock()
	r.JSON(200, web.O{"job_id", id})
}

var langFunction = regexp.MustCompile(`(?m)^def[ \t]+(\w+)[ \t]*\([ \t]*\)`)

func langflowEvents(r *web.Req) {
	s := langStore.For(r)
	s.mu.Lock()
	events, ok := s.jobs[r.Arg("job")]
	s.mu.Unlock()
	if !ok {
		r.App.Missing(r)
		return
	}
	for _, e := range events {
		if !r.Stream("application/x-ndjson", web.Compact.JSON(e)+"\n\n") || !r.Work(120*time.Millisecond) {
			return
		}
	}
}

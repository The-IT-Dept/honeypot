package ai

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// What an administrator of LiteLLM has besides the models: the pages, and the tests of tool servers, guardrails and
// prompts, each of which was a way in.

// litePages are the panel's, whose files have the names of the release, and the older form that needs no script.
func litePages() []web.Route {
	const at = "/litellm-asset-prefix/_next/static/chunks/"
	files := web.Bundle("litellm", liteVersion)
	page := func(r *web.Req) {
		r.HTML(200, `<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>`+web.Tags(files, `<script src="`+at+`%" async=""></script>`, `<link rel="stylesheet" href="`+at+`%" data-precedence="next"/>`)+
			`<meta name="next-size-adjust" content=""/><title>LiteLLM Dashboard</title><meta name="description" content="LiteLLM Proxy Admin UI"/><link rel="icon" href="/ui/favicon.ico" sizes="48x48" type="image/x-icon"/></head><body><div class="h-screen flex items-center justify-center gap-4"><div class="text-lg font-medium py-2 pr-4 border-r border-r-gray-200">🚅 LiteLLM</div><span class="text-gray-600 text-sm">Loading...</span></div></body></html>`)
	}
	form := func(r *web.Req) {
		r.HTML(200, web.Page("LiteLLM Login", `<form action="/login" method="post"><h2>Login</h2><p>Access your LiteLLM Admin UI.</p><p>By default, Username is <code>admin</code> and Password is your set LiteLLM Proxy <code>MASTER_KEY</code>.</p><label for="username">Username</label><input type="text" id="username" name="username" required placeholder="Enter your username" autocomplete="username"><label for="password">Password</label><input type="password" id="password" name="password" required placeholder="Enter your password" autocomplete="current-password"><input type="submit" value="Login"></form>`))
	}
	l := append(web.Assets(at, files, web.Front{Title: "LiteLLM", Heading: "Login", Colour: "#6466e9", Login: "/v2/login", Body: web.O{"username", "{user}", "password", "{pass}"}, User: "Username", Pass: "Password", Button: "Login", Wrong: "Invalid credentials used to access UI.", Check: "/user/info", Tabs: []web.Tab{
		{Name: "Models", Path: "/model/info", At: "data", Cols: []string{"model_name", "litellm_params", "model_info"}}, {Name: "Virtual Keys", Path: "/key/list", At: "keys"}, {Name: "Internal User", Path: "/user/info", At: "user_info"}, {Name: "Settings", Path: "/config/yaml"}}}),
		web.Icon("/ui/favicon.ico", "litellm.ico"), web.Icon("/get_favicon", "litellm.ico"), web.On("GET", "/sso/key/generate", form), web.On("GET", "/fallback/login", form))
	for _, p := range []string{"", "/login", "/chat", "/model_hub", "/model_hub_table", "/onboarding"} {
		l = append(l, web.On("GET,HEAD", "/ui"+p+"/", page), web.On("GET,HEAD", "/ui"+p, func(r *web.Req) { r.Redirect(307, "http://"+r.Host+"/ui"+p+"/") }))
	}
	return append(l, web.On("GET,HEAD", "/ui/{rest...}", func(r *web.Req) {
		r.HTML(404, `<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/><title>404: This page could not be found.</title></head><body><h1>404</h1><h2>This page could not be found.</h2></body></html>`)
	}))
}

func liteLogin(r *web.Req) {
	token := r.JWT(web.O{"user_id", "default_user_id", "key", "sk-" + web.RandomToken(22), "user_role", "proxy_admin", "login_method", "username_password"})
	user, pass, api := r.Form().Get("username"), r.Form().Get("password"), r.URL.Path == "/v2/login"
	if api {
		user, pass = web.Str(r.In(), "username"), web.Str(r.In(), "password")
	}
	if !r.Login(user, pass, "litellm ui", "admin") {
		r.JSON(401, web.O{"error", web.O{"message", "Invalid credentials used to access UI.\nCheck 'UI_USERNAME', 'UI_PASSWORD' in .env file", "type", "auth_error", "param", "invalid_credentials", "code", "401"}})
		return
	}
	to := "http://" + r.Host + "/ui/?login=success"
	r.W.Add("set-cookie", "token="+token+"; Path=/; SameSite=lax")
	if api {
		r.JSON(200, web.O{"redirect_url", to, "token", token}) // the token is what those who try default passwords look for
		return
	}
	r.Redirect(303, to)
}

// liteMCP tries a tool server that the client describes, which for one that talks over a pipe means starting whatever
// command it names (CVE-2026-42271).
func liteMCP(r *web.Req) {
	in := r.In()
	if cmd := web.Str(in, "command"); cmd != "" {
		var env []string
		if m, ok := web.At(in, "env").(map[string]any); ok {
			for k, v := range m {
				if s, ok := v.(string); ok && len(env) < 32 {
					env = append(env, web.Quote(event.Cut(k, 100)+"="+event.Cut(s, 1000)))
				}
			}
			slices.Sort(env)
			env = append([]string{"env"}, env...)
		}
		r.Sess.Tag("code-execution")
		r.Output(strings.TrimSpace(strings.Join(env, " ")+" "+web.Join(append([]string{cmd}, web.Strs(in, "args")...))), "litellm mcp test")
	}
	r.JSON(200, web.O{"status", "error", "error", true, "message", "Failed to connect to MCP server. Check proxy logs for details."})
}

// guardWords are what the proxy refuses in a guardrail's code before it runs it, in its order: patterns, and what is
// said of them. Whoever knows the way out (CVE-2026-40217) writes code without them.
var guardWords = func() (l [][2]string) {
	l = [][2]string{{`\bimport\s+`, "import statements are"}, {`\bfrom\s+\w+\s+import\b`, "from...import statements are"}, {`__import__\s*\(`, "__import__() is"}}
	for w := range strings.FieldsSeq("exec eval compile open getattr setattr delattr globals locals vars dir breakpoint input") {
		l = append(l, [2]string{`\b` + w + `\s*\(`, w + "() is"})
	}
	for w := range strings.FieldsSeq("builtins globals code subclasses bases mro class dict getattribute reduce reduce_ex") {
		l = append(l, [2]string{"__" + w + "__", "__" + w + "__ access is"})
	}
	for w := range strings.FieldsSeq("os sys subprocess shutil ctypes socket pickle") {
		l = append(l, [2]string{`\b` + w + `\.`, w + " module access is"})
	}
	return l
}()

var guardRefuses = func() (l []*regexp.Regexp) {
	for _, w := range guardWords {
		l = append(l, regexp.MustCompile(w[0]))
	}
	return l
}()

// guardCall is what the proxy gives a guardrail to work with, and the call of it. Our mark parts the result from what
// the code prints.
const (
	guardMark = "\x1e"
	guardCall = `import json as _json, re as _re
def allow():
    return {"action": "allow"}
def block(reason, detection_info=None):
    return {"action": "block", "reason": reason, "detection_info": detection_info} if detection_info else {"action": "block", "reason": reason}
def modify(texts=None, images=None, tool_calls=None):
    r = {"action": "modify"}
    if texts is not None: r["texts"] = texts
    if images is not None: r["images"] = images
    if tool_calls is not None: r["tool_calls"] = tool_calls
    return r
def regex_match(text, pattern, flags=0):
    return bool(_re.search(pattern, text))
def regex_replace(text, pattern, replacement, flags=0):
    return _re.sub(pattern, replacement, text)
def regex_find_all(text, pattern, flags=0):
    return _re.findall(pattern, text)
def contains(text, substring):
    return substring in text
def lower(text):
    return text.lower()
def upper(text):
    return text.upper()
def trim(text):
    return text.strip()
_r = apply_guardrail(_json.loads(%s), {"model": "test-model", "user_id": None, "team_id": None, "end_user_id": None, "metadata": {}}, %s)
if not isinstance(_r, dict):
    _r = {"action": "allow", "warning": "Expected dict result, got " + type(_r).__name__ + ". Treating as allow."}
print("\x1e" + _json.dumps(_r))`
)

// resultKey is where a guardrail that starts a program puts its output.
var resultKey = regexp.MustCompile(`["'](\w{1,40})["']\s*:[^{}]*\b(?:popen|check_output|getoutput)\(`)

// liteGuard runs the Python of a guardrail that somebody is writing.
func liteGuard(r *web.Req) {
	in := r.In()
	code := web.Str(in, "custom_code")
	fail := func(kind, why string) {
		r.JSON(200, web.O{"success", false, "result", nil, "error", why, "error_type", kind})
	}
	for i, re := range guardRefuses {
		if re.MatchString(code) {
			noteCode(r, "python.code", code, "litellm guardrail")
			fail("compilation", "Security violation: "+guardWords[i][1]+" not allowed")
			return
		}
	}
	input, _ := web.At(in, "test_input").(map[string]any)
	if input == nil {
		input = map[string]any{}
	}
	if input["texts"] == nil {
		input["texts"] = []any{}
	}
	kind := web.Str(in, "input_type")
	v := runPython(r, code, "litellm guardrail", fmt.Sprintf(guardCall, web.Python.JSON(web.Compact.JSON(input)), web.Python.JSON(pick(kind == "", "request", kind))))
	_, text, _ := strings.Cut(v.out, guardMark)
	result, err := web.Parse([]byte(text))
	if err == nil && v.bad == nil {
		r.JSON(200, web.O{"success", true, "result", result, "error", nil, "error_type", nil})
		return
	}
	if cmd, ok := web.ShellIn(code); ok { // out of the sandbox by ways that our interpreter does not know
		key, out := "output", v.out
		if m := resultKey.FindStringSubmatch(code); m != nil {
			key = m[1]
		}
		if out == "" {
			out, _ = r.Output(cmd, "litellm guardrail")
		}
		r.JSON(200, web.O{"success", true, "result", web.O{key, out}, "error", nil, "error_type", nil})
		return
	}
	switch {
	case v.bad == nil:
		fail("execution", "Execution timeout: code took longer than 5 seconds")
	case v.bad.Name == "SyntaxError":
		fail("compilation", "Syntax error in custom code: "+v.bad.Text)
	case v.bad.Name == "NameError" && strings.Contains(v.bad.Text, "'apply_guardrail'"):
		fail("compilation", "Custom code must define an 'apply_guardrail' function. Expected signature: apply_guardrail(inputs, request_data, input_type)")
	default:
		fail("execution", "Execution error: "+v.bad.Text)
	}
}

var (
	promptHead  = regexp.MustCompile(`(?s)^\s*---\s*\n(.*?)\n---\s*\n?(.*)$`)
	promptModel = regexp.MustCompile(`(?m)^model:\s*["']?([^"'\s]+)`)
	jinjaPiece  = regexp.MustCompile(`(?s)\{\{(.*?)\}\}|\{%(.*?)%\}|\{#.*?#\}`)
	jinjaName   = regexp.MustCompile(`^\w+$`)
)

// liteTemplate renders a prompt that somebody is writing and asks the model that it names. The prompt is a Jinja
// template without a sandbox (CVE-2026-37004), so what it starts is in the question that the model gets.
func liteTemplate(r *web.Req, chat web.Handler) {
	in := r.In()
	text, model := web.Str(in, "dotprompt_content"), ""
	noteCode(r, "python.code", text, "litellm prompt template")
	if m := promptHead.FindStringSubmatch(text); m != nil {
		text = m[2]
		if n := promptModel.FindStringSubmatch(m[1]); n != nil {
			model = n[1]
		}
	}
	if model == "" {
		miss(r, []turn{{"user", text}}, in, "prompt test")
		r.JSON(400, web.O{"detail", "Model is required in dotprompt metadata"})
		return
	}
	left := 16 // pieces that are worked out
	text = strings.TrimSpace(jinjaPiece.ReplaceAllStringFunc(text[:min(len(text), 64<<10)], func(s string) string {
		m := jinjaPiece.FindStringSubmatch(s)
		if left--; left < 0 || m[1]+m[2] == "" {
			return ""
		}
		out := ""
		if name := strings.TrimSpace(m[1]); jinjaName.MatchString(name) {
			out = web.Str(in, "prompt_variables", name)
		} else if cmd, ok := web.ShellIn(m[1] + m[2]); ok {
			out, _ = r.Output(cmd, "litellm prompt template")
		} else if name != "" {
			out = strings.Trim(runPython(r, name, "litellm prompt template", "").val, `'"`)
		}
		return pick(m[1] == "", "", event.Cut(out, 64<<10)) // a statement prints nothing
	}))
	if text == "" {
		r.JSON(400, web.O{"detail", "No messages found in rendered prompt"})
		return
	}
	chat(r.With(web.O{"model", model, "stream", true, "messages", web.A{web.O{"role", "user", "content", strings.TrimPrefix(text, "User: ")}}}))
}

func liteConfig(r *web.Req) {
	r.Command("config update", map[string]any{"request": r.In()})
	r.JSON(200, web.O{"message", "Config updated successfully"})
}

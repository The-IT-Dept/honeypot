package web

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/web/php"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

const phpVersion = "8.3.6"

// eval runs a page of PHP that lies at file, as this request.
func (q *req) eval(file, src string) php.Result {
	c, m := httpx.Conn(q.r), q.s.m
	q.webroot()
	var form []string
	var files []php.File
	if strings.HasPrefix(q.r.Header.Get("Content-Type"), "multipart/") {
		q.parts(func(p *multipart.Part, data []byte) {
			if p.FileName() == "" {
				form = append(form, url.QueryEscape(p.FormName())+"="+url.QueryEscape(string(data)))
				return
			}
			files = append(files, php.File{Field: p.FormName(), Name: path.Base(strings.ReplaceAll(p.FileName(), `\`, "/")), Type: p.Header.Get("Content-Type"), Data: data})
		})
	} else if strings.Contains(q.r.Header.Get("Content-Type"), "urlencoded") {
		form = []string{string(httpx.Body(q.r))}
	}
	cookies, session := &php.Array{}, event.NewID()
	for _, k := range q.r.Cookies() {
		v, err := url.QueryUnescape(k.Value)
		if err != nil {
			v = k.Value
		}
		cookies.Set(k.Name, v)
		if k.Name == "PHPSESSID" && plainName.MatchString(v) {
			session = v
		}
	}
	host, _, _ := strings.Cut(q.r.Host, ":")
	server := &php.Array{}
	for _, kv := range [][2]string{{"USER", "www-data"}, {"HOME", "/var/www"}, {"SCRIPT_FILENAME", file}, {"DOCUMENT_ROOT", root}, {"REQUEST_METHOD", q.r.Method}, {"QUERY_STRING", q.r.URL.RawQuery}, {"REQUEST_URI", q.r.RequestURI}, {"SCRIPT_NAME", strings.TrimPrefix(file, root)}, {"PHP_SELF", strings.TrimPrefix(file, root)},
		{"DOCUMENT_URI", q.path}, {"SERVER_PROTOCOL", q.r.Proto}, {"GATEWAY_INTERFACE", "CGI/1.1"}, {"SERVER_SOFTWARE", q.s.software()}, {"REMOTE_ADDR", c.Sess.Src.Addr().String()}, {"REMOTE_PORT", fmt.Sprint(c.Sess.Src.Port())}, {"SERVER_ADDR", m.PrivateIP.String()}, {"SERVER_PORT", fmt.Sprint(q.port)}, {"SERVER_NAME", host},
		{"CONTENT_TYPE", q.r.Header.Get("Content-Type")}, {"CONTENT_LENGTH", q.r.Header.Get("Content-Length")}} {
		server.Set(kv[0], kv[1])
	}
	server.Set("HTTP_HOST", q.r.Host)
	for _, k := range sorted(q.r.Header) {
		server.Set("HTTP_"+strings.ToUpper(strings.ReplaceAll(k, "-", "_")), q.r.Header.Get(k))
	}
	server.Set("REQUEST_TIME", time.Now().Unix())
	kernel := world.KernelBuild
	fs := q.fs(33)
	q.dir = path.Dir(file)
	return php.Run(q.r.Context(), php.Env{Version: phpVersion, FS: fs, Script: file, Get: php.Query(q.r.URL.RawQuery), Post: php.Query(strings.Join(form, "&")), Cookie: cookies, Server: server, Files: files, Body: httpx.Body(q.r),
		Uname:   map[string]string{"a": "Linux " + m.Hostname + " " + m.Versions.Kernel + " " + kernel + " x86_64", "s": "Linux", "n": m.Hostname, "r": m.Versions.Kernel, "v": kernel, "m": "x86_64"},
		Session: "/var/lib/php/sessions/sess_" + session, Now: time.Now, Hold: budget.From(q.r.Context()), Run: func(l string) (string, int) { return q.runAs("www-data", l) },
		Wrote: func(p string, b []byte) { q.keep(p, bytes.Clone(b)) },
		Moved: func(dir string) { q.dir = dir },
		Dialled: func(to string) {
			httpx.Log(q.r, event.Event{Kind: event.Forward, Data: map[string]any{"target": to, "via": "php"}})
		},
		Info: func() string { return phpInfo(m, q.s.k, q.s.software(), q.r) },
		Disk: func() (total, free float64) {
			for _, x := range world.Mounts(m) {
				if x.Target == "/" {
					return float64(x.Size), float64(x.Avail)
				}
			}
			return 0, 0
		}, PID: telemetry.PIDAt(m, deployed(m)) + 7}, src)
}

// script answers with what a page of PHP prints.
func (q *req) script(file, src string) { q.printed(q.eval(file, src)) }

func (q *req) printed(r php.Result) {
	ctype := "text/html; charset=UTF-8"
	var more []string
	for _, h := range r.Header {
		if strings.EqualFold(h[0], "Content-Type") {
			ctype = h[1]
		} else if !strings.EqualFold(h[0], "Content-Length") {
			more = append(more, h[0], h[1])
		}
	}
	code := r.Status
	if r.Fault != "" && code == http.StatusOK && !strings.Contains(string(httpx.Body(q.r)), "asoutput") {
		code = http.StatusInternalServerError
	}
	if code < 200 || code > 599 {
		code = http.StatusOK
	}
	q.dynamic(code, ctype, r.Out, more...)
}

var phpFamily = []string{"wordpress", "phpmyadmin", "laravel", "thinkphp", "phpunit", "phpcgi", "drupal", "joomla", "craft"}

// php is what somebody left in the root while they set one of its programs up.
func (s *site) php() product {
	p := product{name: "php", exact: map[string]func(*req){}, on: func(port uint16) bool {
		return slices.ContainsFunc(phpFamily, func(n string) bool { return s.m.Story.HasOn(n, port) })
	}}
	for _, at := range s.choose("phpinfo", 1, "/phpinfo.php", "/info.php", "/test.php", "/php_info.php", "/phpinfo", "/i.php", "/_profiler/phpinfo") {
		p.exact[at] = func(q *req) { q.html(phpInfo(s.m, s.k, s.software(), q.r)) }
	}
	return p
}

const unitPath = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"

// phpUnit is a development tool that was deployed with the rest: a page of it runs what it is sent (CVE-2017-9841).
func (s *site) phpUnit() product {
	return product{name: "phpunit", first: func(q *req) bool {
		if q.path != unitPath && (!s.m.Story.AllBait() || !strings.HasSuffix(q.path, "/eval-stdin.php")) {
			return false
		}
		q.script(root+unitPath, string(httpx.Body(q.r)))
		return true
	}}
}

var cgiOption = regexp.MustCompile(`(?i)(?:^|\s)-+d[\s=]*auto_prepend_file\s*=\s*(\S+)`)

var cgiPaths = []string{"/index.php", "/test.php", "/hello.world", "/cgi-bin/php", "/cgi-bin/php5", "/cgi-bin/php-cgi", "/cgi-bin/php.cgi", "/cgi-bin/php-cgi.exe", "/php-cgi/php-cgi.exe", "/cgi-bin/index.php"}

// phpCGI takes options for php from the query (CVE-2012-1823), and those with a soft hyphen for the dash too
// (CVE-2024-4577), which only Windows does.
func (s *site) phpCGI() product {
	return product{name: "phpcgi", first: func(q *req) bool {
		if !slices.Contains(cgiPaths, q.path) {
			return false
		}
		m := cgiOption.FindStringSubmatch(strings.ReplaceAll(httpx.Unescape(q.r.URL.RawQuery), "\xad", "-"))
		if m == nil {
			return false
		}
		switch f := httpx.Unescape(m[1]); {
		case strings.HasPrefix(f, "php://input"):
			q.script(root+"/index.php", string(httpx.Body(q.r)))
		case strings.HasPrefix(f, "data:"):
			_, code, _ := strings.Cut(f, ",")
			if strings.Contains(f, ";base64,") {
				b, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(code, " ", "+"))
				code = string(b)
			}
			q.script(root+"/index.php", code)
		default:
			b, _ := q.disk(f)
			q.script(root+"/index.php", string(b))
		}
		return true
	}, exact: map[string]func(*req){"/cgi-bin/": func(q *req) {
		if s.caddy { // which finds the index.php there
			q.html("")
			return
		}
		q.fail(http.StatusForbidden)
	}, "/cgi-bin/php-cgi": func(q *req) { q.html("") }}}
}

// thinkPHP is an application on ThinkPHP 5.0, whose router calls any function that a query or a form names.
func (s *site) thinkPHP() product {
	home := func(q *req) {
		q.dynamic(http.StatusOK, "text/html; charset=utf-8", `<style type="text/css">*{ padding: 0; margin: 0; } .think_default_text{ padding: 4px 48px;} a{color:#2E5CD5;cursor: pointer;text-decoration: none} a:hover{text-decoration:underline; } body{ background: #fff; font-family: "Century Gothic","Microsoft yahei"; color: #333;font-size:18px} h1{ font-size: 100px; font-weight: normal; margin-bottom: 12px; } p{ line-height: 1.6em; font-size: 42px }</style><div style="padding: 24px 48px;"> <h1>:)</h1><p> ThinkPHP V5<br/><span style="font-size:30px">十年磨一剑 - 为API开发设计的高性能框架</span></p></div>`)
	}
	return product{name: "thinkphp", front: home, first: func(q *req) bool {
		if q.path != "/" && q.path != "/index.php" && q.path != "/public/index.php" && q.path != "/public/" {
			return false
		}
		route := strings.ToLower(strings.ReplaceAll(httpx.Query(q.r).Get("s"), "/", `\`))
		code := ""
		switch {
		case strings.Contains(route, "invokefunction"):
			code = `<?php $f=$_REQUEST['function']; $v=$_REQUEST['vars'] ?? []; if($f==='call_user_func_array'){echo call_user_func_array($v[0],(array)($v[1] ?? []));}else{echo call_user_func_array($f,array_values((array)$v));}`
		case strings.Contains(route, `think\request\input`), strings.Contains(route, `think\request/input`):
			code = `<?php foreach((array)$_REQUEST['filter'] as $f){echo call_user_func($f,$_REQUEST['data']);}`
		case strings.Contains(route, `driver\php\display`):
			code = q.get("content")
		case strings.Contains(route, `template\driver\file\write`):
			code = `<?php file_put_contents($_REQUEST['cacheFile'],$_REQUEST['content']);`
		case q.get("_method") == "__construct":
			code = `<?php $v=$_POST['get'] ?? ($_POST['server']['REQUEST_METHOD'] ?? ($_POST['s'] ?? '')); if(is_array($v)){$v=reset($v);} foreach((array)$_POST['filter'] as $f){echo call_user_func($f,$v);}`
		case route != "":
			q.dynamic(http.StatusNotFound, "text/html; charset=utf-8", "<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"UTF-8\">\n    <title>系统发生错误</title>\n</head>\n<body>\n<div class=\"exception\">\n            <div class=\"info\"><h1>页面错误！请稍后再试～</h1></div>\n    </div>\n<div class=\"copyright\">\n        <a title=\"官方网站\" href=\"http://www.thinkphp.cn\">ThinkPHP</a> \n        <span>V5.0.23</span> \n        <span>{ 十年磨一剑-为API开发设计的高性能框架 }</span>\n    </div>\n</body>\n</html>")
			return true
		default:
			return false
		}
		q.script(root+"/index.php", code)
		return true
	}}
}

// ---- Laravel

// laravel is what the site itself is written with, left in debug mode and with its helpers on.
func (s *site) laravel() product {
	telescope := func(q *req) {
		if q.r.Method != http.MethodPost {
			q.html("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n    <meta charset=\"utf-8\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1, shrink-to-fit=no\">\n    <meta name=\"robots\" content=\"noindex, nofollow\">\n    <title>Telescope - " + s.k.app + "</title>\n</head>\n<body>\n<div id=\"telescope\" v-cloak></div>\n<noscript>You need to enable JavaScript to run this app.</noscript>\n</body>\n</html>")
			return
		}
		m, now := s.m, time.Now()
		at := now.UTC().Add(-m.Story.Ago("web/telescope", 70*time.Second, now))
		q.json(toJSON(map[string]any{"entries": []any{map[string]any{"id": m.Seed.UUID("telescope/1"), "sequence": m.Story.Counter("web/telescope", 0.02, now), "batch_id": m.Seed.UUID("telescope/b"), "type": "request", "content": map[string]any{"ip_address": world.Peers(m)[3].IP.String(), "uri": "/api/v1/jobs", "method": "GET", "headers": map[string]string{"authorization": "Bearer " + s.k.gateway, "host": m.FQDN()}, "response_status": 200, "duration": 40 + m.Seed.Int("telescope/ms", 400)}, "tags": []any{}, "created_at": at.Format(time.DateTime)}}, "status": "enabled"}))
	}
	p := product{name: "laravel", first: (*req).appKey, exact: map[string]func(*req){
		"/_ignition/health-check": func(q *req) { q.json(`{"can_execute_commands":true}`) }, "/_ignition/execute-solution": (*req).ignition,
		"/telescope": func(q *req) { q.redirect("/telescope/requests") }, "/telescope/requests": telescope, "/telescope/telescope-api/requests": telescope,
	}}
	if s.livewire() {
		p.exact["/request-access"], p.exact["/livewire/update"] = (*req).livePage, (*req).liveUpdate
	}
	return p
}

const larval = `Facade\Ignition\Solutions\`

// ignition is the page of errors that rewrites a file on demand, and by that can be made to unpack a gadget from its own
// log (CVE-2021-3129). The log is kept as it would be; what the gadget runs is read out of it.
func (q *req) ignition() {
	var in struct {
		Solution   string
		Parameters struct{ VariableName, ViewFile string }
	}
	if q.r.Method != http.MethodPost {
		q.dynamic(http.StatusMethodNotAllowed, "text/html; charset=UTF-8", "<!DOCTYPE html>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Method Not Allowed</title>\n    </head>\n    <body>405 | Method Not Allowed</body>\n</html>", "Allow", "POST")
		return
	}
	if json.Unmarshal(httpx.Body(q.r), &in) != nil || !strings.HasPrefix(in.Solution, larval) {
		in.Solution, in.Parameters.ViewFile = q.get("solution"), q.get("viewFile", "parameters[viewFile]")
	}
	file := in.Parameters.ViewFile
	const log = "ignition"
	// What a gadget prints comes before the error, which ends the request all the same.
	broken := func(printed, message string) {
		q.dynamic(http.StatusInternalServerError, "application/json", printed+trace(message, "ErrorException", root+"/vendor/facade/ignition/src/Solutions/MakeViewVariableOptionalSolution.php", 75))
	}
	switch {
	case !strings.HasPrefix(in.Solution, larval):
		q.dynamic(http.StatusUnprocessableEntity, "application/json", `{"message":"The given data was invalid.","errors":{"solution":["The solution field is required."]}}`)
	case strings.HasPrefix(file, "phar://"):
		out := q.gadget(pharOf(q.noted(log)))
		why := `phar error: "` + path.Base(file) + `" is not a file in phar "` + strings.TrimSuffix(strings.TrimPrefix(file, "phar://"), "/"+path.Base(file)) + `"`
		if out == "" {
			why = `internal corruption of phar "` + root + `/storage/logs/laravel.log" (truncated manifest header)`
		}
		broken(out, "file_get_contents("+file+"): failed to open stream: "+why)
	case strings.HasPrefix(file, "php://filter/") && strings.Contains(file, "laravel.log"):
		if !strings.Contains(file, "quoted-printable") {
			q.note(log, "") // this empties it
		}
		q.html("")
	default:
		if _, ok := q.disk(file); ok && file != "" {
			q.html("")
			return
		}
		q.note(log, q.noted(log)+"\n"+file)
		broken("", "file_get_contents("+file+"): failed to open stream: No such file or directory")
	}
}

// trace is how Laravel tells a program of an exception while debugging is on, down to the frames that every request has.
func trace(message, exception, file string, line int) string {
	type frame struct {
		File     string `json:"file,omitempty"`
		Line     int    `json:"line,omitempty"`
		Function string `json:"function"`
		Class    string `json:"class,omitempty"`
		Type     string `json:"type,omitempty"`
	}
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "    ")
	_ = e.Encode(struct {
		Message   string  `json:"message"`
		Exception string  `json:"exception"`
		File      string  `json:"file"`
		Line      int     `json:"line"`
		Trace     []frame `json:"trace"`
	}{message, exception, file, line, []frame{
		{Function: "handleError", Class: `Illuminate\Foundation\Bootstrap\HandleExceptions`, Type: "->"},
		{File: file, Line: line, Function: "file_get_contents"},
		{File: file, Line: 67, Function: "makeOptional", Class: larval + "MakeViewVariableOptionalSolution", Type: "->"},
		{File: root + "/vendor/facade/ignition/src/Http/Controllers/ExecuteSolutionController.php", Line: 19, Function: "run", Class: larval + "MakeViewVariableOptionalSolution", Type: "->"},
		{File: root + "/public/index.php", Line: 52, Function: "handle", Class: `Illuminate\Foundation\Http\Kernel`, Type: "->"},
	}})
	return strings.TrimSuffix(b.String(), "\n")
}

// pharOf finds the archive that was written into a log as quoted-printable UTF-16 of base64.
func pharOf(log string) string {
	best := ""
	for _, l := range strings.Split(log, "\n") {
		if len(l) > len(best) {
			best = l
		}
	}
	var b []byte
	for i := 0; i < len(best); i++ {
		if best[i] == '=' && i+2 < len(best) && isHex(best[i+1]) && isHex(best[i+2]) {
			b = append(b, unhex(best[i+1])<<4|unhex(best[i+2]))
			i += 2
			continue
		}
		b = append(b, best[i])
	}
	keep := b[:0]
	for _, c := range b { // the zeros of UTF-16, and what is no base64
		if c == '+' || c == '/' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			keep = append(keep, c)
		}
	}
	for cut := range 4 { // the filler in front is of any length
		if len(keep) <= cut {
			break
		}
		s := keep[cut:]
		if d, _ := base64.RawStdEncoding.DecodeString(string(s[:len(s)/4*4])); bytes.Contains(d, []byte("O:")) {
			return string(d)
		}
	}
	return ""
}

// appKey opens what is sealed with the key in .env, and unserialises it as Laravel did (CVE-2018-15133).
func (q *req) appKey() bool {
	sealed := []string{q.r.Header.Get("X-Xsrf-Token")}
	for _, c := range q.r.Cookies() {
		sealed = append(sealed, c.Value)
	}
	for _, v := range sealed {
		if len(v) < 100 {
			continue
		}
		if s, err := url.QueryUnescape(v); err == nil && strings.Contains(v, "%") {
			v = s
		}
		if plain := unseal(q.s.k.appKey, v); plain != "" {
			if out := q.gadget(plain); out != "" {
				q.html(out)
				return true
			}
		}
	}
	return false
}

var callable = regexp.MustCompile(`^(?i:system|passthru|exec|shell_exec|assert|eval|popen|proc_open|call_user_func|phpinfo|create_function|current|dispatch|run|load|dispatchnow)$`)

// gadget runs what a chain of objects ends in: PHP, or a function with a command for it.
func (q *req) gadget(b string) string {
	fn, arg := "", ""
	i := strings.Index(b, "O:")
	if i < 0 {
		return ""
	}
	for _, v := range (&serial{s: b[i:]}).strings() {
		switch {
		case strings.Contains(v, "<?"):
			return q.eval(root+"/index.php", v).Out
		case callable.MatchString(v):
			if fn == "" || strings.EqualFold(fn, "current") {
				fn = strings.ToLower(v)
			}
		case arg == "" && v != "":
			arg = v
		}
	}
	switch fn {
	case "", "current", "dispatch", "dispatchnow", "run", "load":
		return ""
	case "phpinfo":
		return phpInfo(q.s.m, q.s.k, q.s.software(), q.r)
	case "assert", "eval", "create_function":
		return q.eval(root+"/index.php", "<?php "+strings.TrimSuffix(arg, ";")+";").Out
	}
	return q.run(arg)
}

// serial walks a value as PHP serialises it.
type serial struct {
	s     string
	steps int
	out   []string
}

// strings are the values in it that are strings: not the names of properties, nor the keys of arrays.
func (p *serial) strings() []string { p.value(false, 0); return p.out }

func (p *serial) value(key bool, depth int) bool {
	if p.steps++; p.steps > 2000 || depth > 40 || len(p.s) < 2 {
		return false
	}
	kind := p.s[0]
	number := func(end string) (int, bool) {
		n, rest, ok := strings.Cut(p.s[2:], end)
		x := 0
		if !ok || n == "" || len(n) > 8 {
			return 0, false
		}
		for _, c := range n {
			if c < '0' || c > '9' {
				return 0, false
			}
			x = x*10 + int(c-'0')
		}
		p.s = rest
		return x, true
	}
	switch kind {
	case 'N':
		p.s = p.s[2:]
		return true
	case 'i', 'b', 'd', 'r', 'R':
		_, rest, ok := strings.Cut(p.s, ";")
		p.s = rest
		return ok
	case 's':
		n, ok := number(`:"`)
		if !ok || len(p.s) < n+2 {
			return false
		}
		if !key {
			p.out = append(p.out, p.s[:n])
		}
		p.s = p.s[n+2:]
		return true
	case 'O', 'C':
		n, ok := number(`:"`)
		if !ok || len(p.s) < n+2 {
			return false
		}
		p.s = "a" + p.s[n+1:]
		if kind == 'C' {
			return false
		}
	case 'a':
	default:
		return false
	}
	n, ok := number(":{")
	for range n {
		if ok = ok && p.value(true, depth+1) && p.value(false, depth+1); !ok {
			return false
		}
	}
	p.s = strings.TrimPrefix(p.s, "}")
	return ok
}

// ---- phpMyAdmin

func (s *site) phpMyAdmin() product {
	p := product{name: "phpmyadmin", under: map[string]func(*req){}}
	for _, at := range s.choose("pma", 1, "/phpmyadmin/", "/phpMyAdmin/", "/pma/", "/dbadmin/", "/myadmin/") {
		p.under[at] = func(q *req) { q.pma(at) }
	}
	return p
}

var (
	outfile  = regexp.MustCompile(`(?is)select\s+(.*?)\s+into\s+(?:out|dump)file\s+['"]([^'"]+)['"](?:.*?lines\s+(?:terminated|starting)\s+by\s+(0x[0-9a-f]+|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"))?`)
	logFile  = regexp.MustCompile(`(?i)set\s+global\s+(general_log_file|general_log|slow_query_log_file)\s*=\s*['"]?([^'";]+)`)
	sqlText  = regexp.MustCompile(`(?is)0x[0-9a-f]{2,}|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"`)
	sqlPlain = strings.NewReplacer(`\'`, "'", `\"`, `"`, `\\`, `\`, `\n`, "\n", `\r`, "\r", `\t`, "\t", "''", "'")
)

// literal is what a string of SQL holds.
func literal(s string) string {
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		b := make([]byte, 0, len(h)/2)
		for i := 0; i+1 < len(h); i += 2 {
			b = append(b, unhex(h[i])<<4|unhex(h[i+1]))
		}
		return string(b)
	}
	if len(s) < 2 {
		return ""
	}
	return sqlPlain.Replace(s[1 : len(s)-1])
}

func (q *req) pma(at string) {
	if rest := q.path[len(at):]; rest != "" && rest != "index.php" {
		q.fail(http.StatusNotFound)
		return
	}
	data := map[string]any{"At": at, "Server": world.MySQL.Version}
	in := q.signedIn("phpMyAdmin")
	if user := q.get("pma_username"); user != "" && !in {
		if !q.enter(user, q.get("pma_password"), "root", "wordpress", "inference") {
			data["Error"] = user
			q.page("phpmyadmin.html", data, "Set-Cookie", "phpMyAdmin="+event.NewID()+event.NewID()[:10]+"; path="+at+"; HttpOnly")
			return
		}
		q.note("mysql user", user)
		q.send(http.StatusFound, "text/html; charset=utf-8", nil, "Location", q.origin()+at+"index.php?route=/", "Set-Cookie", q.session("phpMyAdmin", 26))
		return
	}
	if !in {
		q.page("phpmyadmin.html", data, "Set-Cookie", "phpMyAdmin="+event.NewID()+event.NewID()[:10]+"; path="+at+"; HttpOnly")
		return
	}
	db := q.get("db")
	if db != "" && q.get("table") != "" && q.get("sql_query") == "" {
		data["Results"] = q.query(db, "SELECT * FROM "+quoted(q.get("table"))+" LIMIT 25", true)
	}
	if sql := q.get("sql_query"); sql != "" {
		l := q.query(db, sql, false)
		if q.get("ajax_request") != "" {
			q.pmaAjax(sql, l)
			return
		}
		data["Results"] = l
	}
	data["In"], data["User"], data["DB"], data["DBs"] = true, cmp.Or(q.noted("mysql user"), "root"), db, q.column("", "show databases")
	if db != "" {
		data["Tables"] = q.column(db, "show tables")
	}
	q.page("phpmyadmin.html", data)
}

// pmaAjax answers the page's own script, and those who write such scripts themselves.
func (q *req) pmaAjax(sql string, l []table) {
	v := map[string]any{"success": true}
	for _, t := range l {
		if t.Err != "" {
			v["success"] = false
		}
	}
	b, ok := q.rendered("pma-results", l)
	if !ok {
		return
	}
	if v["message"] = b; v["success"] == false {
		delete(v, "message")
		v["error"] = b
	} else {
		v["sql_query"] = sql
	}
	q.json(toJSON(v))
}

// sql does what somebody with a database's rights does to a web server: write a page with a query. It reports whether
// that was all there was to do.
func (q *req) sql(text string) bool {
	httpx.Log(q.r, event.Event{Kind: event.Command, Command: text, Path: q.r.URL.Path, Data: map[string]any{"via": q.r.URL.Path, "protocol": "mysql"}})
	page := text[:min(len(text), 128<<10)] // more is no page, and takes a quarter of a second to read
	if m := outfile.FindStringSubmatch(page); m != nil {
		var b strings.Builder
		for _, l := range sqlText.FindAllString(m[1], 16) {
			b.WriteString(literal(l))
		}
		b.WriteString(literal(m[3]) + "\n")
		q.written(m[2], b.String())
		return true
	}
	for _, m := range logFile.FindAllStringSubmatch(page, 4) {
		if m[1] != "general_log" {
			q.note("sql log", strings.TrimSpace(m[2]))
		}
	}
	if to := q.noted("sql log"); to != "" && strings.Contains(text, "<?") {
		q.written(to, "/usr/sbin/mysqld, Version: "+mysqlVersion+". started with:\nTcp port: 3306  Unix socket: /var/run/mysqld/mysqld.sock\nTime                 Id Command    Argument\n"+time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")+"\t   41 Query\t"+text+"\n")
	}
	return false
}

var mysqlVersion = world.MySQL.Version + " ((Ubuntu))"

func (q *req) written(p, body string) {
	q.keep(p, []byte(body))
	q.put(path.Clean("/"+p), []byte(body))
}

var nested = regexp.MustCompile(`(?:\[\w{0,8}\]){40}`)

// exhausted answers a form whose fields are nested until PHP has no memory left, which is how one finds out whether it
// gives itself away afterwards (CVE-2026-109618, CVE-2026-109619). Nothing more comes of it here: what follows is made
// for the memory of a real process. On half of the installs errors are shown, and there the check succeeds.
func (q *req) exhausted(here []*product) bool {
	b := httpx.Body(q.r)
	if len(b) < 500<<10 || !strings.HasPrefix(q.r.Header.Get("Content-Type"), "multipart/") || !nested.Match(b[len(b)-32<<10:]) || q.path != "/" && !strings.HasSuffix(q.path, ".php") {
		return false
	}
	q.known("php2shell") // it stands behind more than is searched of a body
	if p := frontOf(here); p == nil || world.RunsOn(q.s.m, p.name, q.port) != world.PHP {
		return false
	}
	q.by = world.PHP
	if q.s.m.Seed.Int("php/display", 2) == 0 {
		q.html("", "X-Powered-By", "PHP/"+phpVersion)
		return true
	}
	q.html("<br />\n<b>Fatal error</b>:  Allowed memory size of 134217728 bytes exhausted (tried to allocate "+fmt.Sprint(4096*(3+len(b)%9))+" bytes) in <b>Unknown</b> on line <b>0</b><br />\n", "X-Powered-By", "PHP/"+phpVersion)
	return true
}

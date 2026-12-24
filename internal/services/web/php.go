package web

import (
	"crypto/md5"  //nolint:gosec // PHP's md5()
	"crypto/sha1" //nolint:gosec // PHP's sha1()
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/world"
)

const phpVersion = "8.3.6"

// php runs the little programs attackers send to a hole that takes PHP: a check that prints a sum or a hash, and the
// one-line shells that come after it. It is an interpreter for that much of the language and no more. Values are
// strings, there are no loops, and commands go to the pretend shell.
type php struct {
	q     *req
	vars  map[string]string
	out   strings.Builder
	steps int
	depth int
	ended bool
	err   string
}

const (
	phpSteps = 4000
	phpDepth = 40
	phpBytes = 1 << 20 // of output, and of any one string
)

// php answers with what src prints.
func (q *req) php(src string) {
	p := &php{q: q, vars: map[string]string{}}
	p.page(src)
	out := p.out.String()
	code := http.StatusOK
	if p.err != "" && out == "" {
		code = http.StatusInternalServerError // as PHP does when it has printed nothing and hides its errors
	}
	q.dynamic(code, "text/html; charset=UTF-8", out)
}

// page prints what is outside the tags and runs what is inside.
func (p *php) page(src string) {
	for src != "" && !p.done() {
		i := strings.Index(src, "<?")
		if i < 0 {
			p.print(src)
			return
		}
		p.print(src[:i])
		src = src[i+2:]
		code, rest, _ := strings.Cut(src, "?>")
		src = strings.TrimPrefix(rest, "\n")
		switch {
		case strings.HasPrefix(code, "="):
			code = "echo " + code[1:]
		case len(code) >= 3 && strings.EqualFold(code[:3], "php"):
			code = code[3:]
		}
		p.code(code)
	}
}

func (p *php) done() bool {
	return p.ended || p.err != "" || p.steps > phpSteps || p.q.r.Context().Err() != nil
}

func (p *php) print(s string) {
	p.out.WriteString(s[:min(len(s), max(0, phpBytes-p.out.Len()))])
}

func (p *php) fail(why string) {
	if p.err == "" {
		p.err = why
	}
}

// code runs statements.
func (p *php) code(src string) {
	if p.depth++; p.depth > phpDepth {
		p.fail("nesting")
	}
	defer func() { p.depth-- }()
	l := &lexer{src: src}
	l.next()
	for l.kind != end && !p.done() {
		p.statement(l, true)
	}
}

// statement runs one statement, or skips it when live is false.
func (p *php) statement(l *lexer, live bool) {
	if p.depth++; p.depth > phpDepth {
		p.fail("nesting")
	}
	defer func() { p.depth-- }()
	if p.steps++; p.done() {
		return
	}
	switch word := strings.ToLower(l.tok); {
	case l.is(";"):
		l.next()
	case l.is("{"):
		for l.next(); !l.is("}") && l.kind != end && !p.done(); {
			p.statement(l, live)
		}
		l.next()
	case word == "if" && l.kind == name:
		l.next()
		yes := p.expr(l, live) != ""
		p.statement(l, live && yes)
		if strings.EqualFold(l.tok, "else") && l.kind == name {
			l.next()
			p.statement(l, live && !yes)
		}
	case (word == "echo" || word == "print") && l.kind == name:
		for l.next(); ; l.next() {
			v := p.expr(l, live)
			if live {
				p.print(v)
			}
			if !l.is(",") || p.done() {
				return
			}
		}
	default:
		p.expr(l, live)
		if !l.is(";") && !l.is("}") && l.kind != end {
			p.fail("syntax")
		}
	}
}

// expr evaluates sums and joins; term, products. A false value is "".
func (p *php) expr(l *lexer, live bool) string {
	v := p.term(l, live)
	for l.kind == sign && !p.done() {
		op := l.tok
		switch op {
		case ".", "+", "-", "&&", "||", "??":
		default:
			return v
		}
		l.next()
		w := p.term(l, live && (op != "&&" || v != "") && (op != "||" || v == ""))
		switch op {
		case ".":
			if len(v)+len(w) > phpBytes {
				p.fail("memory")
				return ""
			}
			v += w
		case "+":
			v = strconv.FormatInt(number(v)+number(w), 10)
		case "-":
			v = strconv.FormatInt(number(v)-number(w), 10)
		case "&&":
			v = truth(v != "" && w != "")
		case "||":
			v = truth(v != "" || w != "")
		case "??":
			if v == "" {
				v = w
			}
		}
	}
	return v
}

func (p *php) term(l *lexer, live bool) string {
	v := p.unit(l, live)
	for l.kind == sign && (l.tok == "*" || l.tok == "%" || l.tok == "/") && !p.done() {
		op := l.tok
		l.next()
		w := p.unit(l, live)
		a, b := number(v), number(w)
		switch {
		case op == "*":
			v = strconv.FormatInt(a*b, 10)
		case b == 0:
			p.fail("division by zero")
		case op == "%":
			v = strconv.FormatInt(a%b, 10)
		default:
			v = strconv.FormatInt(a/b, 10)
		}
	}
	return v
}

func number(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }

func truth(b bool) string {
	if b {
		return "1"
	}
	return ""
}

func (p *php) unit(l *lexer, live bool) string {
	if p.depth++; p.depth > phpDepth {
		p.fail("nesting")
	}
	defer func() { p.depth-- }()
	if p.steps++; p.done() {
		return ""
	}
	tok, kind := l.tok, l.kind
	l.next()
	switch {
	case kind == text:
		return tok
	case kind == ticks:
		if live {
			return p.q.run(tok)
		}
		return ""
	case kind == quoted: // with variables in it
		return p.fill(tok)
	case kind == variable:
		return p.variable(l, tok, live)
	case kind == name:
		if l.is("(") {
			args := p.args(l, live)
			if live {
				return p.call(tok, args)
			}
			return ""
		}
		switch strings.ToLower(tok) {
		case "die", "exit":
			p.ended = p.ended || live
			return ""
		case "true":
			return "1"
		case "false", "null", "new", "return":
			return ""
		case "php_version":
			return phpVersion
		case "php_os", "php_os_family":
			return "Linux"
		case "php_eol":
			return "\n"
		case "directory_separator":
			return "/"
		}
		return tok
	case kind == end:
		return ""
	case tok == "(":
		v := p.expr(l, live)
		if l.is(")") {
			l.next()
		}
		return v
	case tok == "!":
		return truth(p.unit(l, live) == "")
	case tok == "@" || tok == "+" || tok == "&":
		return p.unit(l, live)
	case tok == "-":
		return strconv.FormatInt(-number(p.unit(l, live)), 10)
	}
	p.fail("syntax")
	return ""
}

func (p *php) args(l *lexer, live bool) (out []string) {
	for l.next(); l.kind != end && !p.done(); {
		if l.is(")") {
			l.next()
			return out
		}
		if l.is(",") {
			l.next()
			continue
		}
		out = append(out, p.expr(l, live))
	}
	return out
}

// variable reads $x, $_GET["x"] and an assignment to $x, and calls what $f("x") names.
func (p *php) variable(l *lexer, v string, live bool) string {
	switch {
	case l.is("["):
		l.next()
		k := p.expr(l, live)
		if l.is("]") {
			l.next()
		}
		val := p.outside(v, k)
		if l.is("(") { // $_GET[0]($_GET[1])
			args := p.args(l, live)
			if live {
				return p.call(val, args)
			}
		}
		return val
	case l.is("="):
		l.next()
		x := p.expr(l, live)
		if live && len(p.vars) < 200 {
			p.vars[v] = x
		}
		return x
	case l.is("("):
		args := p.args(l, live)
		if live {
			return p.call(p.vars[v], args)
		}
	}
	return p.vars[v]
}

// outside reads what came with the request.
func (p *php) outside(from, key string) string {
	r := p.q.r
	switch from {
	case "_GET":
		return r.URL.Query().Get(key)
	case "_POST", "_REQUEST":
		return p.q.get(key)
	case "_COOKIE":
		if c, err := r.Cookie(key); err == nil {
			return unescape(c.Value)
		}
	case "_SERVER":
		if h, ok := strings.CutPrefix(key, "HTTP_"); ok {
			return r.Header.Get(strings.ReplaceAll(h, "_", "-"))
		}
		return map[string]string{"REQUEST_METHOD": r.Method, "DOCUMENT_ROOT": root, "SERVER_SOFTWARE": "nginx/1.24.0", "REMOTE_ADDR": httpx.Conn(r).Sess.Src.Addr().String(), "QUERY_STRING": r.URL.RawQuery}[key]
	}
	return ""
}

// fill puts variables in a double-quoted string: $x and {$x}.
func (p *php) fill(s string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '$')
		if i < 0 || i+1 >= len(s) || !isName(s[i+1]) {
			return b.String() + s
		}
		j := i + 1
		for j < len(s) && isName(s[j]) {
			j++
		}
		b.WriteString(strings.TrimSuffix(s[:i], "{"))
		if b.Len()+len(p.vars[s[i+1:j]]) > phpBytes {
			p.fail("memory")
			return ""
		}
		b.WriteString(p.vars[s[i+1:j]])
		if i > 0 && s[i-1] == '{' && j < len(s) && s[j] == '}' {
			j++
		}
		s = s[j:]
	}
}

// call is the functions attackers use.
func (p *php) call(f string, args []string) string {
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	a := arg(0)
	switch strings.ToLower(strings.TrimPrefix(f, `\`)) {
	case "system", "passthru":
		out := p.q.run(a)
		p.print(out)
		return lastLine(out)
	case "exec":
		return lastLine(p.q.run(a))
	case "shell_exec", "popen", "proc_open":
		return p.q.run(a)
	case "fread", "stream_get_contents", "fgets", "trim", "stripslashes":
		return strings.TrimRight(a, " \t\r\n\x00")
	case "eval", "assert", "create_function":
		p.code(a)
	case "echo", "print", "print_r", "printf", "var_dump":
		p.print(a)
	case "die", "exit":
		p.print(a)
		p.ended = true
	case "md5":
		h := md5.Sum([]byte(a)) //nolint:gosec // it is what was asked for
		return hex.EncodeToString(h[:])
	case "sha1":
		h := sha1.Sum([]byte(a)) //nolint:gosec // it is what was asked for
		return hex.EncodeToString(h[:])
	case "base64_decode":
		b, err := base64.StdEncoding.DecodeString(a)
		if err != nil {
			b, _ = base64.RawStdEncoding.DecodeString(strings.TrimRight(a, "="))
		}
		return string(b)
	case "base64_encode":
		return base64.StdEncoding.EncodeToString([]byte(a[:min(len(a), phpBytes/2)]))
	case "hex2bin":
		b, _ := hex.DecodeString(a)
		return string(b)
	case "bin2hex":
		return hex.EncodeToString([]byte(a[:min(len(a), phpBytes/2)]))
	case "chr":
		return string([]byte{byte(number(a))})
	case "ord":
		if a != "" {
			return strconv.Itoa(int(a[0]))
		}
	case "strrev":
		b := []byte(a)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return string(b)
	case "str_rot13":
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return 'a' + (r-'a'+13)%26
			case r >= 'A' && r <= 'Z':
				return 'A' + (r-'A'+13)%26
			}
			return r
		}, a)
	case "strlen":
		return strconv.Itoa(len(a))
	case "strtolower":
		return strings.ToLower(a)
	case "strtoupper":
		return strings.ToUpper(a)
	case "urldecode", "rawurldecode":
		return unescape(a)
	case "isset", "function_exists", "is_callable":
		return truth(a != "")
	case "empty":
		return truth(a == "")
	case "phpinfo":
		p.print(phpinfo(p.q.s.m, p.q.r))
		return "1"
	case "phpversion":
		return phpVersion
	case "php_uname":
		m := p.q.s.m
		if a == "" || a == "a" {
			return "Linux " + m.Hostname + " " + m.Versions.Kernel + " " + world.KernelBuild + " x86_64"
		}
		return map[string]string{"s": "Linux", "n": m.Hostname, "r": m.Versions.Kernel, "v": world.KernelBuild, "m": "x86_64"}[a]
	case "getcwd":
		return root
	case "sys_get_temp_dir":
		return "/tmp"
	case "get_current_user", "whoami":
		return "www-data"
	case "getmyuid":
		return "33"
	case "file_get_contents", "readfile", "file", "highlight_file", "show_source":
		b := httpx.Body(p.q.r)
		if a != "php://input" {
			b, _ = p.q.disk(a) // a URL is not a file, so it is not there
		}
		if s := strings.ToLower(f); s != "file_get_contents" && s != "file" {
			p.print(string(b))
			return strconv.Itoa(len(b))
		}
		return string(b)
	case "file_put_contents", "fputs", "fwrite":
		p.q.keep(a, []byte(arg(1)))
		if !strings.HasPrefix(a, "/") {
			a = root + "/" + a
		}
		p.q.webroot()
		if p.q.fs(33).WriteFile(a, []byte(arg(1)), 0o644) != nil {
			return ""
		}
		return strconv.Itoa(len(arg(1)))
	case "file_exists", "is_file", "is_readable":
		_, ok := p.q.disk(a)
		return truth(ok)
	case "unlink":
		return truth(p.q.fs(33).Remove(a) == nil)
	case "call_user_func":
		if len(args) > 0 && !strings.HasPrefix(strings.ToLower(a), "call_user_func") {
			return p.call(a, args[1:])
		}
	case "error_reporting", "ini_set", "set_time_limit", "ignore_user_abort", "header", "flush", "ob_start", "ob_end_clean", "ob_flush", "fclose", "pclose", "sleep", "usleep", "chmod", "fopen", "array", "extract", "session_start", "http_response_code":
	default:
		p.fail("Call to undefined function " + f)
	}
	return ""
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\n")
	return s[strings.LastIndexByte(s, '\n')+1:]
}

// thinkPHP answers the exploits of ThinkPHP 5, which name a function and its arguments in the query.
func (q *req) thinkPHP() bool {
	if s := q.get("s"); !strings.Contains(s, "think") || !strings.Contains(strings.ToLower(s), "invokefunction") {
		return false
	}
	f, arg := q.get("vars[0]"), q.get("vars[1][]", "vars[1][0]", "vars[1]")
	if f == "" {
		return false
	}
	p := &php{q: q, vars: map[string]string{}}
	v := p.call(f, []string{arg, q.get("vars[1][1]")})
	q.html(p.out.String() + v)
	return true
}

// lexer splits PHP into tokens.
type lexer struct {
	src  string
	pos  int
	tok  string
	kind int
}

const (
	end = iota
	sign
	name
	variable
	text   // a string with nothing to fill in, or a number
	quoted // a double-quoted string
	ticks
)

func (l *lexer) is(s string) bool { return l.kind == sign && l.tok == s }

func isName(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

func (l *lexer) next() {
	s := l.src
	for l.pos < len(s) {
		switch c := s[l.pos]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			l.pos++
			continue
		case c == '#' || strings.HasPrefix(s[l.pos:], "//"):
			i := strings.IndexByte(s[l.pos:], '\n')
			if i < 0 {
				i = len(s) - l.pos
			}
			l.pos += i
			continue
		case strings.HasPrefix(s[l.pos:], "/*"):
			i := strings.Index(s[l.pos+2:], "*/")
			if i < 0 {
				l.pos = len(s)
				continue
			}
			l.pos += i + 4
			continue
		}
		break
	}
	if l.pos >= len(s) {
		l.tok, l.kind = "", end
		return
	}
	switch c := s[l.pos]; {
	case c == '\'' || c == '"' || c == '`':
		l.str(c)
	case c == '$' && l.pos+1 < len(s) && isName(s[l.pos+1]):
		l.pos++
		l.word(variable)
	case c >= '0' && c <= '9':
		l.word(text)
		if n, err := strconv.ParseInt(l.tok, 0, 64); err == nil {
			l.tok = strconv.FormatInt(n, 10)
		}
	case isName(c) || c == '\\':
		if c == '\\' {
			l.pos++
		}
		l.word(name)
		if l.tok == "" {
			l.tok, l.kind = `\`, sign
		}
	default:
		n := 1
		if two := s[l.pos:min(l.pos+2, len(s))]; two == "&&" || two == "||" || two == "??" {
			n = 2
		}
		l.tok, l.kind = s[l.pos:l.pos+n], sign
		l.pos += n
	}
}

func (l *lexer) word(kind int) {
	i := l.pos
	for l.pos < len(l.src) && isName(l.src[l.pos]) {
		l.pos++
	}
	l.tok, l.kind = l.src[i:l.pos], kind
}

// str reads a string that closes with mark.
func (l *lexer) str(mark byte) {
	var b strings.Builder
	l.pos++
	for l.pos < len(l.src) && l.src[l.pos] != mark {
		c := l.src[l.pos]
		if c == '\\' && l.pos+1 < len(l.src) {
			l.pos++
			n := l.src[l.pos]
			switch {
			case n == mark || n == '\\':
				c = n
			case mark == '"' && n == 'n':
				c = '\n'
			case mark == '"' && n == 't':
				c = '\t'
			case mark == '"' && n == 'r':
				c = '\r'
			case mark == '"' && n == '$':
				c = '$'
			case mark == '"' && n == 'x' && l.pos+2 < len(l.src) && isHex(l.src[l.pos+1]) && isHex(l.src[l.pos+2]):
				c = unhex(l.src[l.pos+1])<<4 | unhex(l.src[l.pos+2])
				l.pos += 2
			default:
				b.WriteByte('\\')
				c = n
			}
		}
		b.WriteByte(c)
		l.pos++
	}
	l.pos++
	l.tok = b.String()
	switch {
	case mark == '`':
		l.kind = ticks
	case mark == '"' && strings.Contains(l.tok, "$"):
		l.kind = quoted
	default:
		l.kind = text
	}
	if l.pos > len(l.src) {
		l.pos = len(l.src)
	}
}

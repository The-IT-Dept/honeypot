package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(python, "python3.12", "python3", "python")
}

const (
	pyVersion = "3.12.3"
	pyBuild   = "main, Nov  6 2025, 13:44:16"
	maxSource = 1 << 20
)

// scriptEvent describes source code handed to an interpreter.
func scriptEvent(p *shell.Proc, interpreter, src string) event.Event {
	e := event.Event{Kind: ScriptRun, User: p.User.Name, Command: src, Size: int64(len(src)), Data: map[string]any{"interpreter": interpreter}}
	if urls := urlIn.FindAllString(src, 16); urls != nil {
		e.Data["urls"] = urls
	}
	if m := hostPort.FindStringSubmatch(src); m != nil {
		e.Data["target"] = m[1] + ":" + m[2]
	}
	if len(src) > event.MaxField { // the event has only the start of it
		e.SHA256, _ = p.Deps.Quarantine.Put([]byte(src))
	}
	return e
}

var (
	urlIn    = regexp.MustCompile(`(?:https?|ftp|tftp)://[^\s"'<>\\)]{3,500}`)
	hostPort = regexp.MustCompile(`["'/=]([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-z0-9.-]{3,100}\.[a-z]{2,10})["']?\s*(?:,|/|:)\s*(?:port\s*=\s*)?([0-9]{1,5})`)
)

func python(ctx context.Context, p *shell.Proc) int {
	py := &pyRun{p: p, ctx: ctx, vars: map[string]any{}, file: "<string>"}
	args := p.Args
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		switch {
		case a == "--version" || a == "-V" || a == "-VV":
			s := "Python " + pyVersion
			if a == "-VV" {
				s += " (" + pyBuild + ") [GCC 13.3.0]"
			}
			_, _ = io.WriteString(p.Stdout, s+"\n")
			return 0
		case a == "-h" || a == "--help":
			_, _ = fmt.Fprintf(p.Stdout, "usage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nOptions (and corresponding environment variables):\n-c cmd : program passed in as string (terminates option list)\n"+
				"-h     : print this help message and exit (also -? or --help)\n-m mod : run library module as a script (terminates option list)\n-u     : force the stdout and stderr streams to be unbuffered;\n-V     : print the Python version number and exit (also --version)\n", p.Name)
			return 0
		case strings.HasPrefix(a, "-c") || !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c"):
			src := strings.TrimPrefix(a, "-c")
			if src == "" || src == a {
				if len(args) == 0 {
					warn(p, "Argument expected for the -c option\nusage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.", p.Name)
					return 2
				}
				src, args = args[0], args[1:]
			}
			py.argv = append([]any{"-c"}, anys(args)...)
			return py.source(src)
		case strings.HasPrefix(a, "-m"):
			mod := a[2:]
			if mod == "" && len(args) > 0 {
				mod, args = args[0], args[1:]
			}
			return pyModule(ctx, p, mod, args)
		case a == "-W" || a == "-X" || a == "-Q":
			args = args[min(1, len(args)):]
		case strings.Trim(a[1:], "bBdEhiIOPqRsStuvx3") != "":
			warn(p, "Unknown option: %s\nusage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.", a[:2], p.Name)
			return 2
		}
	}
	if len(args) > 0 && args[0] != "-" {
		full := p.Path(args[0])
		b, err := p.FS.ReadFile(full)
		if err != nil {
			why := "[Errno 2] No such file or directory"
			if !isNotExist(err) {
				why = "[Errno 13] Permission denied"
			}
			if isDir(p, args[0]) {
				return errf(p, "can't find '__main__' module in '%s'", full)
			}
			errf(p, "can't open file '%s': %s", full, why)
			return 2
		}
		py.file, py.argv = full, anys(args)
		return py.source(string(b[:min(len(b), maxSource)]))
	}
	if !p.IsTTY(0) {
		b, _ := slurp(ctx, p.Stdin)
		py.file, py.argv = "<stdin>", []any{"-"}
		return py.source(string(b[:min(len(b), maxSource)]))
	}
	return py.repl()
}

func anys(l []string) []any {
	r := make([]any, len(l))
	for i, s := range l {
		r[i] = s
	}
	return r
}

func pyModule(ctx context.Context, p *shell.Proc, mod string, args []string) int {
	note(p, event.Event{Kind: ScriptRun, User: p.User.Name, Command: strings.Join(append([]string{"-m", mod}, args...), " "), Data: map[string]any{"interpreter": "python"}})
	switch mod {
	case "http.server", "SimpleHTTPServer":
		if mod == "SimpleHTTPServer" {
			break
		}
		port := "8000"
		if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
			port = args[0]
		}
		_, _ = fmt.Fprintf(p.Stdout, "Serving HTTP on 0.0.0.0 port %s (http://0.0.0.0:%s/) ...\n", port, port)
		for p.Sleep(ctx, time.Minute) {
		}
		return 0
	case "pip", "pip3":
		if p.Has("pip3") {
			return p.Exec(ctx, "pip3", args...)
		}
	case "venv", "virtualenv":
		if mod == "virtualenv" {
			break
		}
		dir := "venv"
		if len(args) > 0 {
			dir = args[len(args)-1]
		}
		warn(p, "The virtual environment was not created successfully because ensurepip is not\navailable.  On Debian/Ubuntu systems, you need to install the python3-venv\npackage using the following command.\n\n    apt install python3.12-venv\n\n"+
			"You may need to use sudo with that command.  After installing the python3-venv\npackage, recreate your virtual environment.\n\nFailing command: %s/bin/python3\n", p.Path(dir))
		return 1
	case "json.tool":
		b, err := slurpFile(ctx, p, append(args, "-")[0])
		if err != nil {
			warn(p, "%s: error: argument infile: can't open '%s': [Errno 2] No such file or directory: '%s'", "python3 -m json.tool", args[0], args[0])
			return 2
		}
		var out bytes.Buffer
		if json.Indent(&out, bytes.TrimSpace(b), "", "    ") != nil || out.Len() > maxSlurp {
			warn(p, "Expecting value: line 1 column 1 (char 0)")
			return 1
		}
		_, _ = p.Stdout.Write(append(out.Bytes(), '\n'))
		return 0
	case "this", "site", "platform":
		if mod == "platform" {
			_, _ = io.WriteString(p.Stdout, "Linux-"+p.Deps.Machine.Versions.Kernel+"-x86_64-with-glibc2.39\n")
		}
		return 0
	}
	warn(p, "/usr/bin/python3: No module named %s", mod)
	return 1
}

// pyRun evaluates as much Python as probes use: imports, print, simple expressions, os.system and its relations. It
// stops without a word at anything else, as a script with nothing to say would.
type pyRun struct {
	ctx   context.Context
	p     *shell.Proc
	vars  map[string]any
	argv  []any
	file  string
	line  int
	toks  []pyTok
	i     int
	depth int
	steps int
	held  int // bytes of strings put in variables
}

type pyTok struct {
	kind byte // 'n'ame, 's'tring, '0' number, 'o'perator, 0 the end
	s    string
}

type (
	pyName string   // something in a module, by its dotted name
	pyFile string   // what a file or a pipe has left to read
	pyStop struct{} // not understood
	pyExit int
	pyErr  string // an exception, with its type
	pyList []any
	pyDict struct{}
)

func (r *pyRun) source(src string) int {
	note(r.p, scriptEvent(r.p, "python", src))
	st, _ := r.run(src, false)
	return st
}

// run executes statements. more is false once the script has ended.
func (r *pyRun) run(src string, show bool) (status int, more bool) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case pyStop:
			more = true
		case pyExit:
			status, more = int(e), false
		case pyErr:
			at := fmt.Sprintf("  File \"%s\", line %d, in <module>\n", r.file, max(1, r.line))
			if strings.HasPrefix(string(e), "SyntaxError") {
				warn(r.p, "  File \"%s\", line %d\n%s", r.file, max(1, r.line), string(e))
			} else {
				if strings.HasPrefix(r.file, "/") {
					l := strings.Split(src, "\n")
					at += "    " + strings.TrimSpace(l[min(max(1, r.line), len(l))-1]) + "\n"
				}
				warn(r.p, "Traceback (most recent call last):\n%s%s", at, string(e))
			}
			status, more = 1, true
		default:
			panic(e)
		}
	}()
	r.line = 0
	doc := ""
	for _, l := range strings.Split(src, "\n") {
		r.line++
		l = strings.TrimSuffix(l, "\r")
		if doc != "" { // inside a string over several lines
			if strings.Contains(l, doc) {
				doc = ""
			}
			continue
		}
		for _, q := range []string{`"""`, "'''"} {
			if t := strings.TrimSpace(l); strings.HasPrefix(t, q) && strings.Count(t, q) == 1 {
				doc = q
			}
		}
		if doc != "" || strings.TrimSpace(l) == "" || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			panic(pyStop{})
		}
		r.lex(l)
		for r.peek().kind != 0 {
			r.statement(show)
			if t := r.peek(); t.kind != 0 && !r.take(";") {
				panic(pyStop{})
			}
		}
	}
	return 0, true
}

func (r *pyRun) lex(l string) {
	r.toks, r.i = r.toks[:0], 0
	for i := 0; i < len(l); {
		c, j := l[i], i+1
		letter := func(c byte) bool {
			return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		}
		switch {
		case c == ' ' || c == '\t':
			i++
			continue
		case c == '#':
			return
		case c == '"' || c == '\'':
			s, n, ok := pyString(l[i:], false)
			if !ok {
				panic(pyErr("    " + l + "\n    " + strings.Repeat(" ", i) + "^\nSyntaxError: unterminated string literal (detected at line " + strconv.Itoa(r.line) + ")"))
			}
			r.toks = append(r.toks, pyTok{'s', s})
			i += n
			continue
		case c >= '0' && c <= '9':
			for j < len(l) && (letter(l[j]) || l[j] == '.') {
				j++
			}
			r.toks = append(r.toks, pyTok{'0', l[i:j]})
		case letter(c):
			for j < len(l) && letter(l[j]) {
				j++
			}
			if j < len(l) && (l[j] == '"' || l[j] == '\'') && j-i <= 2 {
				p := strings.ToLower(l[i:j])
				s, n, ok := pyString(l[j:], strings.Contains(p, "r"))
				if !ok || strings.Contains(p, "f") && strings.Contains(s, "{") {
					panic(pyStop{})
				}
				r.toks = append(r.toks, pyTok{'s', s})
				i = j + n
				continue
			}
			r.toks = append(r.toks, pyTok{'n', l[i:j]})
		case c >= 0x80 || strings.IndexByte("$?!`", c) >= 0 && !strings.HasPrefix(l[i:], "!="):
			panic(pyErr("    " + l + "\n    " + strings.Repeat(" ", i) + "^\nSyntaxError: invalid syntax"))
		default:
			if j < len(l) && strings.Contains(" ** // == != <= >= += ", " "+l[i:j+1]+" ") {
				j++
			}
			r.toks = append(r.toks, pyTok{'o', l[i:j]})
		}
		i = j
	}
}

// pyString reads a literal and returns how long it was.
func pyString(l string, raw bool) (string, int, bool) {
	q := l[:1]
	if strings.HasPrefix(l, q+q+q) {
		q = l[:3]
	}
	var b strings.Builder
	for i := len(q); i < len(l); i++ {
		if strings.HasPrefix(l[i:], q) {
			return b.String(), i + len(q), true
		}
		if l[i] != '\\' || i+1 >= len(l) {
			b.WriteByte(l[i])
			continue
		}
		if raw {
			b.WriteString(l[i : i+2])
			i++
			continue
		}
		i++
		if k := strings.IndexByte("ntrab0", l[i]); k >= 0 {
			b.WriteByte("\n\t\r\a\b\x00"[k])
		} else if l[i] == 'x' && i+2 < len(l) {
			h, err := hex.DecodeString(l[i+1 : i+3])
			if err != nil {
				return "", 0, false
			}
			b.Write(h)
			i += 2
		} else {
			if strings.IndexByte(`\'"`, l[i]) < 0 {
				b.WriteByte('\\')
			}
			b.WriteByte(l[i])
		}
	}
	return "", 0, false
}

func (r *pyRun) peek() pyTok {
	if r.i < len(r.toks) {
		return r.toks[r.i]
	}
	return pyTok{}
}

// take steps over an operator or a keyword.
func (r *pyRun) take(s string) bool {
	if t := r.peek(); t.s == s && (t.kind == 'o' || t.kind == 'n') {
		r.i++
		return true
	}
	return false
}

func (r *pyRun) need(s string) {
	if !r.take(s) {
		panic(pyStop{})
	}
}

func (r *pyRun) dotted() string {
	s := r.peek().s
	if r.peek().kind != 'n' {
		panic(pyStop{})
	}
	r.i++
	for r.take(".") {
		s += "." + r.peek().s
		r.i++
	}
	return s
}

const pyModules = " os sys subprocess socket time re json base64 platform random math urllib http shutil pty threading hashlib hmac struct signal getpass datetime uuid string itertools " +
	"functools collections ctypes ssl tempfile glob pathlib binascii select fcntl termios multiprocessing concurrent asyncio logging argparse traceback inspect codecs zlib gzip zipfile tarfile io stat pwd grp " +
	"errno warnings copy pickle csv sqlite3 email html xml smtplib ftplib telnetlib resource secrets contextlib typing types abc importlib ast gc psutil yaml requests numpy torch vllm transformers pynvml "

func (r *pyRun) statement(show bool) {
	if r.steps++; r.steps > 10_000 || r.ctx.Err() != nil {
		panic(pyStop{})
	}
	switch t := r.peek(); {
	case t.kind == 'n' && t.s == "import":
		r.i++
		for {
			m := r.dotted()
			r.load(m)
			name, _, _ := strings.Cut(m, ".")
			v := pyName(name)
			if r.take("as") {
				name, v = r.dotted(), pyName(m)
			}
			r.vars[name] = v
			if !r.take(",") {
				return
			}
		}
	case t.kind == 'n' && t.s == "from":
		r.i++
		m := r.dotted()
		r.need("import")
		r.load(m)
		for !r.take("*") {
			n := r.dotted()
			v := pyName(m + "." + n)
			if r.take("as") {
				n = r.dotted()
			}
			r.vars[n] = v
			if !r.take(",") {
				return
			}
		}
	case t.kind == 'n' && strings.Contains(" for while if def class try with async lambda return raise del global assert ", " "+t.s+" "):
		panic(pyStop{})
	case t.kind == 'n' && t.s == "pass":
		r.i++
	default:
		if t.kind == 'n' && r.i+1 < len(r.toks) && r.toks[r.i+1] == (pyTok{'o', "="}) {
			r.i += 2
			v := r.expr(0)
			if s, ok := v.(string); ok {
				r.held += len(s)
			}
			if len(r.vars) > 1000 || r.held > 16*maxSource {
				panic(pyStop{})
			}
			r.vars[t.s] = v
			return
		}
		if v := r.expr(0); show && v != nil {
			_, _ = io.WriteString(r.p.Stdout, pyRepr(v)+"\n")
		}
	}
}

func (r *pyRun) load(m string) {
	top, _, _ := strings.Cut(m, ".")
	if !strings.Contains(pyModules, " "+top+" ") {
		panic(pyErr("ModuleNotFoundError: No module named '" + top + "'"))
	}
}

var pyLevels = [][]string{{"==", "!=", "<", ">", "<=", ">="}, {"+", "-"}, {"*", "/", "//", "%"}}

func (r *pyRun) expr(level int) any {
	if r.depth++; r.depth > 200 {
		panic(pyStop{})
	}
	defer func() { r.depth-- }()
	if level == len(pyLevels) {
		return r.unary()
	}
	v := r.expr(level + 1)
	for {
		op := ""
		for _, o := range pyLevels[level] {
			if r.peek() == (pyTok{'o', o}) {
				op = o
			}
		}
		if op == "" {
			return v
		}
		r.i++
		v = pyOp(op, v, r.expr(level+1))
	}
}

func pyOp(op string, a, b any) any {
	x, xs := a.(string)
	y, ys := b.(string)
	n, yi := b.(int64)
	switch {
	case xs && ys && op == "+" && len(x)+len(y) < maxSource:
		return x + y
	case xs && yi && op == "*" && n*int64(len(x)) < maxSource && n < maxSource:
		return strings.Repeat(x, int(max(0, n)))
	case xs && op == "%":
		if !yi && !ys {
			break
		}
		return strings.Replace(strings.Replace(x, "%s", pyStr(b), 1), "%d", pyStr(b), 1)
	case xs && ys && op == "==":
		return x == y
	case xs && ys && op == "!=":
		return x != y
	case xs != ys && op == "+" && (xs || ys):
		if xs {
			panic(pyErr("TypeError: can only concatenate str (not \"" + pyType(b) + "\") to str"))
		}
		panic(pyErr("TypeError: unsupported operand type(s) for +: '" + pyType(a) + "' and 'str'"))
	}
	m, ai := a.(int64)
	if ai && yi {
		const big = 1 << 31
		small := m < big && m > -big && n < big && n > -big
		switch {
		case op == "+" && small:
			return m + n
		case op == "-" && small:
			return m - n
		case op == "*" && small:
			return m * n
		case (op == "/" || op == "//" || op == "%") && n == 0:
			panic(pyErr("ZeroDivisionError: " + map[string]string{"/": "division by zero", "//": "integer division or modulo by zero", "%": "integer modulo by zero"}[op]))
		case op == "//":
			return int64(math.Floor(float64(m) / float64(n)))
		case op == "%":
			return ((m % n) + n) % n
		case op == "==":
			return m == n
		case op == "!=":
			return m != n
		}
	}
	f, ok1 := pyFloat(a)
	g, ok2 := pyFloat(b)
	if !ok1 || !ok2 {
		panic(pyStop{})
	}
	switch op {
	case "+":
		return f + g
	case "-":
		return f - g
	case "*":
		return f * g
	case "/":
		if g == 0 {
			panic(pyErr("ZeroDivisionError: float division by zero"))
		}
		return f / g
	case "<":
		return f < g
	case ">":
		return f > g
	case "<=":
		return f <= g
	case ">=":
		return f >= g
	case "==":
		return f == g
	case "!=":
		return f != g
	}
	panic(pyStop{})
}

func pyFloat(v any) (float64, bool) {
	switch v := v.(type) {
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case bool:
		return map[bool]float64{true: 1}[v], true
	}
	return 0, false
}

func pyType(v any) string {
	switch v.(type) {
	case nil:
		return "NoneType"
	case int64:
		return "int"
	case float64:
		return "float"
	case bool:
		return "bool"
	case string:
		return "str"
	case pyList:
		return "list"
	case pyDict:
		return "dict"
	}
	return "builtin_function_or_method"
}

func (r *pyRun) unary() any {
	if r.take("-") {
		switch v := r.unary().(type) {
		case int64:
			return -v
		case float64:
			return -v
		}
		panic(pyStop{})
	}
	if r.take("not") {
		v, ok := r.expr(0).(bool)
		if !ok {
			panic(pyStop{})
		}
		return !v
	}
	v := r.atom()
	for {
		switch {
		case r.take("."):
			n := r.peek().s
			r.i++
			if r.take("(") {
				a, kw := r.args()
				v = r.method(v, n, a, kw)
				continue
			}
			m, ok := v.(pyName)
			if !ok {
				panic(pyStop{})
			}
			v = r.attr(string(m) + "." + n)
		case r.take("("):
			a, kw := r.args()
			m, ok := v.(pyName)
			if !ok {
				panic(pyStop{})
			}
			v = r.call(string(m), a, kw)
		case r.take("["):
			v = r.index(v)
		case r.take("**"):
			a, ok1 := pyFloat(v)
			b, ok2 := pyFloat(r.unary())
			f := math.Pow(a, b)
			if !ok1 || !ok2 || f != math.Trunc(f) || math.Abs(f) > 1<<53 {
				panic(pyStop{})
			}
			v = int64(f)
		default:
			return v
		}
	}
}

func (r *pyRun) index(v any) any {
	bound := func() (int, bool) {
		if t := r.peek(); t == (pyTok{'o', ":"}) || t == (pyTok{'o', "]"}) {
			return 0, false
		}
		n, ok := r.expr(0).(int64)
		if !ok || n > maxSource || n < -maxSource {
			panic(pyStop{})
		}
		return int(n), true
	}
	n := 0
	s, isText := v.(string)
	l, isList := v.(pyList)
	if n = len(s); isList {
		n = len(l)
	}
	if !isText && !isList {
		panic(pyStop{})
	}
	from, given := bound()
	if from < 0 {
		from += n
	}
	if r.take("]") {
		if !given {
			panic(pyStop{})
		}
		if from < 0 || from >= n {
			panic(pyErr("IndexError: " + map[bool]string{true: "string", false: "list"}[isText] + " index out of range"))
		}
		if isList {
			return l[from]
		}
		return s[from : from+1]
	}
	r.need(":")
	to, ok := bound()
	if !ok {
		to = n
	} else if to < 0 {
		to += n
	}
	if r.take(":") {
		if step, _ := bound(); step != -1 || given || ok || !isText {
			panic(pyStop{})
		}
		r.need("]")
		b := []rune(s)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return string(b)
	}
	r.need("]")
	from = max(0, min(from, n))
	to = max(from, min(to, n))
	if isList {
		return l[from:to]
	}
	return s[from:to]
}

func (r *pyRun) args() (l []any, kw map[string]any) {
	kw = map[string]any{}
	for !r.take(")") {
		if t := r.peek(); t.kind == 'n' && r.i+1 < len(r.toks) && r.toks[r.i+1] == (pyTok{'o', "="}) {
			r.i += 2
			kw[t.s] = r.expr(0)
		} else {
			l = append(l, r.expr(0))
		}
		if !r.take(",") && r.peek() != (pyTok{'o', ")"}) {
			panic(pyStop{})
		}
	}
	return l, kw
}

func (r *pyRun) atom() any {
	t := r.peek()
	r.i++
	switch t.kind {
	case 's':
		s := t.s
		for r.peek().kind == 's' && len(s) < maxSource {
			s += r.peek().s
			r.i++
		}
		return s
	case '0':
		if n, err := strconv.ParseInt(t.s, 0, 64); err == nil {
			return n
		}
		if f, err := strconv.ParseFloat(t.s, 64); err == nil {
			return f
		}
		panic(pyErr("    " + t.s + "\n    ^\nSyntaxError: invalid decimal literal"))
	case 'n':
		switch t.s {
		case "True":
			return true
		case "False":
			return false
		case "None":
			return nil
		case "lambda", "await", "yield":
			panic(pyStop{})
		case "print", "exec", "eval", "open", "len", "str", "int", "exit", "quit", "__import__", "input", "repr", "sum", "range", "compile", "type", "dir", "abs", "max", "min", "chr", "ord", "list", "sorted", "bytes", "float", "bool", "hex", "help":
			if _, ok := r.vars[t.s]; !ok {
				return pyName(t.s)
			}
		case "__name__":
			return "__main__"
		}
		v, ok := r.vars[t.s]
		if !ok {
			extra := ""
			if strings.Contains(pyModules, " "+t.s+" ") {
				extra = ". Did you forget to import '" + t.s + "'?"
			}
			panic(pyErr("NameError: name '" + t.s + "' is not defined" + extra))
		}
		return v
	case 'o':
		end := map[string]string{"(": ")", "[": "]"}[t.s]
		if end == "" {
			break
		}
		var l pyList
		comma := t.s == "["
		for !r.take(end) {
			l = append(l, r.expr(0))
			if r.take(",") {
				comma = true
			} else if r.peek() != (pyTok{'o', end}) {
				panic(pyStop{})
			}
		}
		if !comma && len(l) == 1 {
			return l[0]
		}
		return l
	}
	panic(pyStop{})
}

// attr is a value in a module, or a longer name if it is not one that is known.
func (r *pyRun) attr(name string) any {
	m := r.p.Deps.Machine
	switch name {
	case "sys.version":
		return pyVersion + " (" + pyBuild + ") [GCC 13.3.0]"
	case "sys.version_info":
		return pyList{int64(3), int64(12), int64(3), "final", int64(0)}
	case "sys.platform":
		return "linux"
	case "sys.executable":
		return "/usr/bin/python3"
	case "sys.argv":
		return pyList(r.argv)
	case "os.name":
		return "posix"
	case "os.sep":
		return "/"
	case "os.linesep":
		return "\n"
	case "torch.__version__":
		return "2.11.0+cu" + strings.ReplaceAll(m.Versions.CUDA, ".", "")
	case "torch.version.cuda":
		return m.Versions.CUDA
	case "numpy.__version__":
		return "2.2.6"
	case "vllm.__version__":
		return m.Versions.VLLM
	case "math.pi":
		return math.Pi
	case "math.e":
		return math.E
	}
	return pyName(name)
}

// output runs a command and gives back what it prints.
func (r *pyRun) output(cmd any) string {
	var b bytes.Buffer
	q := with(r.p, nil, &transcript{&b}, nil)
	r.spawn(q, cmd)
	return b.String()
}

// spawn runs a command given as a string for the shell or a list of arguments.
func (r *pyRun) spawn(p *shell.Proc, cmd any) int {
	switch c := cmd.(type) {
	case string:
		return p.Script(r.ctx, c)
	case pyList:
		var l []string
		for _, a := range c {
			l = append(l, pyStr(a))
		}
		if len(l) == 0 {
			break
		}
		if !p.Has(l[0]) {
			panic(pyErr("FileNotFoundError: [Errno 2] No such file or directory: " + pyRepr(l[0])))
		}
		return p.Exec(r.ctx, l[0], l[1:]...)
	}
	panic(pyStop{})
}

func (r *pyRun) call(name string, a []any, kw map[string]any) any {
	p, m := r.p, r.p.Deps.Machine
	str := func(i int) string {
		if i < len(a) {
			if s, ok := a[i].(string); ok {
				return s
			}
		}
		panic(pyStop{})
	}
	var first any
	if len(a) > 0 {
		first = a[0]
	}
	if c, ok := first.(string); ok && strings.HasPrefix(name, "subprocess.") && kw["shell"] != true && name != "subprocess.getoutput" && name != "subprocess.getstatusoutput" {
		first = pyList{c} // without a shell the whole string is a program's name
	}
	switch name {
	case "print":
		s := make([]string, len(a))
		for i := range a {
			s[i] = pyStr(a[i])
		}
		sep, end := " ", "\n"
		if v, ok := kw["sep"].(string); ok {
			sep = v
		}
		if v, ok := kw["end"].(string); ok {
			end = v
		}
		if _, err := io.WriteString(p.Stdout, strings.Join(s, sep)+end); err != nil {
			panic(pyExit(1))
		}
		return nil
	case "exit", "quit", "sys.exit", "os._exit":
		switch v := first.(type) {
		case int64:
			panic(pyExit(int(v & 255)))
		case string:
			warn(p, "%s", v)
			panic(pyExit(1))
		}
		panic(pyExit(0))
	case "len":
		switch v := first.(type) {
		case string:
			return int64(len([]rune(v)))
		case pyList:
			return int64(len(v))
		}
	case "str", "repr":
		if name == "repr" {
			return pyRepr(first)
		}
		return pyStr(first)
	case "int":
		if f, ok := pyFloat(first); ok {
			return int64(f)
		}
		n, err := strconv.ParseInt(strings.TrimSpace(str(0)), 10, 64)
		if err != nil {
			panic(pyErr("ValueError: invalid literal for int() with base 10: " + pyRepr(first)))
		}
		return n
	case "chr":
		if n, ok := first.(int64); ok && n >= 0 && n < 0x110000 {
			return string(rune(n))
		}
	case "input":
		_, _ = io.WriteString(p.Stdout, func() string {
			if len(a) > 0 {
				return pyStr(first)
			}
			return ""
		}())
		s, err := p.ReadLine()
		if err != nil {
			panic(pyErr("EOFError: EOF when reading a line"))
		}
		return s
	case "__import__", "importlib.import_module":
		r.load(str(0))
		return pyName(str(0))
	case "exec", "eval": // the usual wrapper round something encoded
		if r.depth > 20 {
			break
		}
		src := str(0)
		note(p, scriptEvent(p, "python", src))
		sub := *r
		sub.toks, sub.file = nil, "<string>"
		sub.depth += 20
		if name == "eval" {
			sub.lex(strings.TrimSpace(src))
			return sub.expr(0)
		}
		if st, more := sub.run(src, false); !more {
			panic(pyExit(st))
		} else if st != 0 {
			panic(pyExit(1))
		}
		return nil
	case "compile":
		return str(0)
	case "base64.b64decode", "base64.decodebytes", "codecs.decode", "base64.standard_b64decode":
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(str(0)), ""))
		if err != nil {
			panic(pyErr("binascii.Error: Incorrect padding"))
		}
		return string(b)
	case "base64.b64encode":
		return base64.StdEncoding.EncodeToString([]byte(str(0)))
	case "bytes.fromhex", "binascii.unhexlify":
		b, err := hex.DecodeString(str(0))
		if err != nil {
			panic(pyErr("ValueError: non-hexadecimal number found in fromhex() arg at position 0"))
		}
		return string(b)
	case "os.system":
		st := r.spawn(p, str(0))
		return int64(st&255) << 8
	case "os.popen":
		return pyFile(r.output(str(0)))
	case "subprocess.getoutput":
		return strings.TrimSuffix(r.output(str(0)), "\n")
	case "subprocess.check_output":
		return r.output(first)
	case "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_call":
		if kw["capture_output"] == true || kw["stdout"] != nil {
			return pyFile(r.output(first))
		}
		st := r.spawn(p, first)
		if name == "subprocess.run" || name == "subprocess.Popen" {
			return pyName("process")
		}
		return int64(st)
	case "pty.spawn":
		if s, ok := first.(string); ok {
			first = pyList{s}
		}
		return int64(r.spawn(p, first))
	case "os.execl", "os.execlp", "os.execv", "os.execvp":
		if l, ok := first.(string); ok && len(a) > 1 {
			if v, ok := a[1].(pyList); ok {
				panic(pyExit(r.spawn(p, append(pyList{l}, v[min(1, len(v)):]...))))
			}
			panic(pyExit(r.spawn(p, append(pyList{l}, a[2:]...))))
		}
	case "os.getcwd":
		return p.Dir
	case "os.getuid", "os.geteuid":
		return int64(p.User.UID)
	case "os.getpid":
		return int64(pid(p))
	case "getpass.getuser", "os.getlogin":
		return p.User.Name
	case "os.cpu_count", "multiprocessing.cpu_count":
		return int64(m.CPUs)
	case "os.getenv", "os.environ.get":
		if v := p.Getenv(str(0)); v != "" {
			return v
		}
		if len(a) > 1 {
			return a[1]
		}
		return nil
	case "os.path.exists", "os.path.isfile":
		return exists(p, str(0))
	case "os.listdir":
		dir := "."
		if len(a) > 0 {
			dir = str(0)
		}
		l, err := p.FS.ReadDir(p.Path(dir))
		if err != nil {
			panic(pyErr("FileNotFoundError: [Errno 2] No such file or directory: " + pyRepr(dir)))
		}
		var names pyList
		for _, i := range l[:min(len(l), 5000)] {
			names = append(names, i.Name)
		}
		return names
	case "open":
		if len(a) > 1 && strings.ContainsAny(str(1), "wax+") {
			break
		}
		b, err := p.FS.ReadFile(p.Path(str(0)))
		if err != nil {
			e := "FileNotFoundError: [Errno 2] No such file or directory: "
			if !isNotExist(err) {
				e = "PermissionError: [Errno 13] Permission denied: "
			}
			panic(pyErr(e + pyRepr(first)))
		}
		return pyFile(b[:min(len(b), maxSource)])
	case "time.time":
		return float64(p.Now().UnixMicro()) / 1e6
	case "time.sleep":
		if s, ok := pyFloat(first); ok {
			p.Sleep(r.ctx, time.Duration(max(0, min(s, 60))*float64(time.Second)))
			return nil
		}
	case "socket.gethostname", "platform.node":
		return m.Hostname
	case "socket.getfqdn":
		return m.FQDN()
	case "socket.gethostbyname":
		if h := str(0); h == m.Hostname || h == m.FQDN() {
			return "127.0.1.1"
		} else if ip, err := netip.ParseAddr(h); err == nil {
			return ip.String()
		} else if h == "localhost" {
			return "127.0.0.1"
		}
		panic(pyErr("socket.gaierror: [Errno -3] Temporary failure in name resolution"))
	case "socket.socket":
		return pyName("socket")
	case "platform.system":
		return "Linux"
	case "platform.machine", "platform.processor":
		return "x86_64"
	case "platform.release":
		return m.Versions.Kernel
	case "platform.platform":
		return "Linux-" + m.Versions.Kernel + "-x86_64-with-glibc2.39"
	case "platform.python_version":
		return pyVersion
	case "torch.cuda.is_available":
		return true
	case "torch.cuda.device_count":
		return int64(len(m.GPUs))
	case "torch.cuda.get_device_name":
		return m.GPUName
	case "torch.cuda.current_device":
		return int64(0)
	case "urllib.request.urlopen", "requests.get", "requests.post", "urllib.request.urlretrieve":
		u := str(0)
		note(p, event.Event{Kind: event.Download, User: p.User.Name, URL: u, Method: "python", Data: map[string]any{"outcome": "timeout"}})
		p.Sleep(r.ctx, 15*time.Second)
		panic(pyErr("urllib.error.URLError: <urlopen error [Errno 110] Connection timed out>"))
	}
	panic(pyStop{})
}

func (r *pyRun) method(v any, n string, a []any, kw map[string]any) any {
	switch v := v.(type) {
	case pyName:
		if v == "socket" && n == "connect" && len(a) == 1 {
			if l, ok := a[0].(pyList); ok && len(l) == 2 { // nothing is ever dialled
				note(r.p, event.Event{Kind: event.Forward, User: r.p.User.Name, Data: map[string]any{"target": pyStr(l[0]) + ":" + pyStr(l[1]), "via": "python"}})
				r.p.Sleep(r.ctx, 20*time.Second)
				panic(pyErr("TimeoutError: [Errno 110] Connection timed out"))
			}
		}
		if v == "process" {
			return int64(0)
		}
		return r.call(string(v)+"."+n, a, kw)
	case pyFile:
		switch n {
		case "read":
			return string(v)
		case "readlines":
			var l pyList
			for _, s := range strings.SplitAfter(string(v), "\n") {
				if s != "" {
					l = append(l, s)
				}
			}
			return l
		case "close", "communicate", "wait":
			return nil
		}
	case string:
		one := func(i int, def string) string {
			if i < len(a) {
				if s, ok := a[i].(string); ok {
					return s
				}
				panic(pyStop{})
			}
			return def
		}
		switch n {
		case "decode", "encode":
			return v
		case "strip":
			return strings.Trim(v, one(0, " \t\r\n"))
		case "upper":
			return strings.ToUpper(v)
		case "lower":
			return strings.ToLower(v)
		case "startswith":
			return strings.HasPrefix(v, one(0, ""))
		case "replace":
			if s := one(0, ""); s != "" && len(v)*(len(one(1, ""))+1) < 8*maxSource {
				if s = strings.ReplaceAll(v, s, one(1, "")); len(s) < maxSource {
					return s
				}
			}
		case "split", "splitlines":
			var l []string
			if len(a) == 0 && n == "split" {
				l = strings.Fields(v)
			} else if s := one(0, "\n"); s != "" {
				l = strings.Split(v, s)
			}
			return pyList(anys(l))
		case "join":
			if len(a) == 1 {
				if l, ok := a[0].(pyList); ok {
					s := make([]string, len(l))
					n := len(v) * len(l)
					for i := range l {
						s[i] = pyStr(l[i])
						if n += len(s[i]); n > maxSource {
							panic(pyStop{})
						}
					}
					return strings.Join(s, v)
				}
			}
		case "format":
			for _, x := range a {
				if v = strings.Replace(v, "{}", pyStr(x), 1); len(v) > maxSource {
					panic(pyStop{})
				}
			}
			return v
		}
	}
	panic(pyStop{})
}

func pyStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return pyRepr(v)
}

func pyRepr(v any) string {
	room := maxSource
	return repr(v, &room)
}

// repr spends room on what it shows, since a list may hold itself many times over.
func repr(v any, room *int) string {
	if *room -= 8; *room < 0 {
		return "..."
	}
	switch v := v.(type) {
	case nil:
		return "None"
	case bool:
		return map[bool]string{true: "True", false: "False"}[v]
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		if a := math.Abs(v); a >= 1e16 || a < 1e-4 && a > 0 {
			return strconv.FormatFloat(v, 'e', -1, 64)
		}
		s := strconv.FormatFloat(v, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return s
	case string:
		if *room -= len(v); *room < 0 {
			return "'...'"
		}
		q := "'"
		if strings.Contains(v, "'") && !strings.Contains(v, `"`) {
			q = `"`
		}
		s := strconv.Quote(v)
		s = strings.ReplaceAll(s[1:len(s)-1], `\"`, `"`)
		if q == "'" {
			s = strings.ReplaceAll(s, "'", `\'`)
		}
		return q + s + q
	case pyList:
		s := make([]string, min(len(v), 10_000))
		for i := range s {
			s[i] = repr(v[i], room)
		}
		return "[" + strings.Join(s, ", ") + "]"
	case pyName:
		if strings.Contains(pyModules, " "+string(v)+" ") {
			return "<module '" + string(v) + "' from '/usr/lib/python3.12/" + string(v) + ".py'>"
		}
		return "<built-in function " + string(v)[strings.LastIndexByte(string(v), '.')+1:] + ">"
	}
	return "<_io.TextIOWrapper name=3 encoding='UTF-8'>"
}

func (r *pyRun) repl() int {
	p := r.p
	r.file = "<stdin>"
	_, _ = fmt.Fprintf(p.Stdout, "Python %s (%s) [GCC 13.3.0] on linux\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n", pyVersion, pyBuild)
	for r.ctx.Err() == nil {
		if _, err := io.WriteString(p.Stdout, ">>> "); err != nil {
			break
		}
		l, err := p.ReadLine()
		if err != nil {
			_, _ = io.WriteString(p.Stdout, "\n")
			break
		}
		if l = strings.TrimSuffix(l, "\r"); strings.TrimSpace(l) == "" {
			continue
		}
		block := strings.HasSuffix(strings.TrimSpace(l), ":")
		for block && len(l) < maxSource { // read a compound statement up to a blank line
			_, _ = io.WriteString(p.Stdout, "... ")
			more, err := p.ReadLine()
			if err != nil || strings.TrimSpace(more) == "" {
				break
			}
			l += "\n" + more
		}
		note(p, scriptEvent(p, "python", l))
		r.steps, r.depth = 0, 0
		if st, more := r.run(l, true); !more {
			return st
		}
	}
	return 0
}

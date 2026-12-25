package php

import (
	"bytes"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

func dir(p string) string { return path.Dir(p) }

// special are the functions that need the variables of whoever calls them.
func (m *vm) special(low string, l []*node, f *frame) (v any, ok bool) {
	arg := func(i int) any {
		if i < len(l) {
			return m.eval(l[i], f)
		}
		return nil
	}
	switch low {
	case "eval", "assert":
		v := arg(0)
		if s, ok := v.(string); ok && s != "" {
			if low == "assert" { // an expression, with or without its semicolon
				s = "return " + strings.TrimPrefix(strings.TrimSpace(s), "return ") + ";"
			}
			return m.source(s, &frame{vars: f.vars, this: f.this, in: f.in, name: f.name, args: f.args}, true), true
		}
		return truth(v), true
	case "create_function":
		p := &parser{lexer: lexer{src: "function(" + m.str(arg(0)) + "){" + m.str(arg(1)) + "}", code: true}, step: m.step}
		m.charge(len(p.src) * 8)
		p.next()
		return m.eval(p.expr(0), f), true
	case "compact":
		out := &Array{}
		for i := range l {
			names := []any{arg(i)}
			if a, ok := names[0].(*Array); ok {
				names = a.values()
			}
			for _, n := range names {
				if s := f.vars[str(n)]; s != nil {
					out.Set(n, share(s.get()))
				}
			}
		}
		return out, true
	case "extract":
		a, _ := arg(0).(*Array)
		if a == nil {
			return int64(0), true
		}
		a.each(func(k, v any) bool {
			if s, ok := k.(string); ok && s != "this" && m.super[s] == nil {
				m.slot(s, f).set(share(v))
			}
			return true
		})
		return int64(a.len()), true
	case "get_defined_vars":
		out := &Array{}
		for _, n := range sorted(f.vars) {
			out.Set(n, share(f.vars[n].get()))
		}
		return out, true
	case "func_get_args":
		return NewArray(f.args...), true
	case "func_num_args":
		return int64(len(f.args)), true
	case "func_get_arg":
		if i := integer(arg(0)); i >= 0 && i < int64(len(f.args)) {
			return f.args[i], true
		}
		return false, true
	case "define":
		m.charge(128)
		m.consts[m.str(arg(0))] = arg(1)
		return true, true
	case "defined":
		_, ok := m.consts[m.str(arg(0))]
		return ok, true
	case "constant":
		s := m.str(arg(0))
		if c, name, ok := strings.Cut(s, "::"); ok {
			return m.classConst(&node{s: c, v: name}, f), true
		}
		return m.constant(s, f), true
	case "function_exists", "is_callable":
		v := arg(0)
		if s, ok := v.(string); ok && !strings.Contains(s, "::") {
			s = lower(strings.TrimPrefix(s, `\`))
			return m.funcs[s] != nil || functions[s] != nil || strings.Contains(" assert compact extract define call_user_func call_user_func_array register_shutdown_function ", " "+s+" "), true
		}
		fn, _, _ := m.callable(v)
		return fn != nil, true
	case "class_exists", "interface_exists":
		s := lower(m.str(arg(0)))
		_, known := builtin[s]
		return known || m.classes[s] != nil, true
	case "method_exists":
		v := arg(0)
		if o, ok := v.(*object); ok {
			return m.method(o.class, m.str(arg(1))) != nil, true
		}
		return m.method(m.class(m.str(v), f), m.str(arg(1))) != nil, true
	case "get_class":
		if o, ok := arg(0).(*object); ok {
			return o.class.name, true
		}
		return false, true
	case "get_object_vars":
		if o, ok := arg(0).(*object); ok {
			return m.dup(o.props), true
		}
		return nil, true
	case "call_user_func", "forward_static_call":
		if len(l) == 0 {
			return nil, true
		}
		return m.callValue(arg(0), l[1:], f), true
	case "call_user_func_array", "forward_static_call_array":
		to := arg(0)
		a, _ := arg(1).(*Array)
		if a == nil {
			return nil, true
		}
		return m.apply(to, a.values()...), true
	case "register_shutdown_function":
		to := arg(0)
		if len(m.at) < 8 {
			m.at = append(m.at, func() { m.apply(to) })
		}
		return nil, true
	case "session_start":
		m.session = true
		if b, err := m.FS.ReadFile(m.Session); err == nil {
			u := &reader{m: m, s: string(b)}
			if v, ok := u.value(0); ok {
				if a, ok := v.(*Array); ok {
					m.super["_SESSION"].set(a)
				}
			}
		}
		return true, true
	}
	return nil, false
}

func (m *vm) saveSession() {
	if a, ok := m.super["_SESSION"].get().(*Array); ok {
		b := m.build()
		m.serialize(b, a, 0)
		_ = m.FS.WriteFile(m.Session, []byte(b.String()), 0o600)
	}
}

// sent is $_FILES. The files wait under the names PHP gives them until they are moved.
func (m *vm) sent() *Array {
	out := &Array{}
	for i, f := range m.Files {
		if i == 20 {
			break
		}
		p := "/tmp/php"
		for range 6 {
			c := m.rand(62)
			p += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[c : c+1]
		}
		m.temp[p] = f.Data
		name, many := strings.CutSuffix(f.Field, "[]")
		e := &Array{}
		if old, ok := out.get(name); ok && many {
			e = old.(*Array)
		}
		for _, x := range []struct {
			k string
			v any
		}{{"name", f.Name}, {"full_path", f.Name}, {"type", f.Type}, {"tmp_name", p}, {"error", int64(0)}, {"size", int64(len(f.Data))}} {
			if !many {
				e.Set(x.k, x.v)
				continue
			}
			l, ok := e.get(x.k)
			if !ok {
				l = &Array{}
				e.Set(x.k, l)
			}
			l.(*Array).push(x.v)
		}
		out.Set(name, e)
	}
	return out
}

func (m *vm) abs(p string) string {
	p, _, _ = strings.Cut(strings.TrimPrefix(p, "file://"), "\x00")
	return vfs.Abs(m.cwd, p)
}

func (m *vm) shell(line string) string {
	out, _ := m.Run(line)
	return m.text(out)
}

var shellMarks = strings.NewReplacer("'", `'\''`)

func (m *vm) shellQuote(s string) string {
	t := m.build()
	_ = t.WriteByte('\'')
	_, _ = shellMarks.WriteString(t, s)
	_ = t.WriteByte('\'')
	return m.text(t.String())
}

// load reads what a file function is given: a file, a stream of PHP's own, or an address, which the shell's curl asks.
func (m *vm) load(p string) ([]byte, bool) {
	low := lower(p)
	switch {
	case m.temp[p] != nil:
		return m.temp[p], true
	case low == "php://input":
		return m.Body, true
	case strings.HasPrefix(low, "php://filter/"):
		how, name, _ := strings.Cut(p[13:], "resource=")
		b, ok := m.load(name)
		for _, f := range strings.FieldsFunc(how, func(c rune) bool { return c == '/' || c == '|' || c == '=' }) {
			back := m.lend(2 * len(b))
			switch lower(f) {
			case "convert.base64-encode":
				b = []byte(str(functions["base64_encode"](m, args{string(b)})))
			case "convert.base64-decode":
				b = []byte(str(functions["base64_decode"](m, args{string(b)})))
			case "string.rot13":
				b = []byte(str(functions["str_rot13"](m, args{string(b)})))
			}
			back()
		}
		return b, ok
	case strings.HasPrefix(low, "php://"):
		return nil, true
	case strings.HasPrefix(low, "data:"):
		head, body, ok := strings.Cut(p[5:], ",")
		defer m.lend(2 * len(body))()
		if strings.HasSuffix(head, ";base64") {
			b, _ := decode64(percent(body))
			return b, ok
		}
		return []byte(percent(body)), ok
	case strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "ftp://"):
		out, status := m.Run("curl -fsSL -- " + m.shellQuote(p))
		return []byte(m.text(out)), status == 0
	}
	i, err := m.FS.Stat(m.abs(p))
	if err != nil || !i.Mode.IsRegular() || i.Len() > maxString {
		return nil, false
	}
	m.charge(int(i.Len()))
	b, err := m.FS.ReadFile(m.abs(p))
	return b, err == nil
}

// save writes a file, or adds to it.
func (m *vm) save(p string, b []byte, add bool) bool {
	if low := lower(p); low == "php://output" || low == "php://stdout" {
		m.print(string(b))
		return true
	}
	p = m.abs(p)
	var err error
	if add {
		err = m.FS.AppendFile(p, b, 0o644)
	} else {
		err = m.FS.WriteFile(p, b, 0o644)
	}
	if err != nil {
		return false
	}
	m.Wrote(p, b)
	return true
}

func (m *vm) include(p, how string, f *frame) any {
	at := m.abs(p)
	if strings.HasSuffix(how, "_once") && m.loaded[at] {
		return true
	}
	b, ok := m.load(p)
	if !ok {
		if strings.HasPrefix(how, "require") {
			panic(fatal{"Failed opening required '" + p + "'"})
		}
		return false
	}
	m.loaded[at] = true
	if v := m.source(string(b), f, false); v != nil {
		return v
	}
	return int64(1)
}

// stream is an open file, a pipe of a process or a request of curl.
type stream struct {
	id     int64
	name   string // of the file
	data   []byte
	pos    int
	out    []byte // written and not yet saved
	add    bool
	writes bool
	fresh  bool // the file is to be made anew
	closed bool
	from   func() string // makes data when it is first read
	dir    []string
	set    map[int64]any // of curl
}

func (m *vm) open(s *stream) *stream {
	if len(m.streams) > 200 {
		panic(fatal{"Too many open files"})
	}
	s.id = m.id()
	m.streams = append(m.streams, s)
	return s
}

func (s *stream) fill() {
	if s.from != nil {
		s.data, s.from = append(s.data, s.from()...), nil
	}
}

func (m *vm) close(s *stream) {
	if s.closed {
		return
	}
	s.closed = true
	if s.writes && s.name != "" && (len(s.out) > 0 || s.fresh) {
		m.save(s.name, s.out, s.add || !s.fresh)
	}
}

func streamOf(a args, i int) *stream {
	if s, ok := a.any(i).(*stream); ok && !s.closed {
		return s
	}
	return nil
}

// process starts a command that is given its input before its output is asked for.
func (m *vm) process(line string) (in, out *stream) {
	in = m.open(&stream{writes: true})
	out = m.open(&stream{from: func() string {
		text := line
		if len(in.out) > 0 {
			if fields := strings.Fields(line); len(fields) > 0 && strings.HasSuffix(path.Base(fields[0]), "sh") && !strings.Contains(line, " -c") {
				text = string(in.out)
			} else {
				text = "printf %s " + m.shellQuote(string(in.out)) + " | " + line
			}
		}
		return m.shell(text)
	}})
	return in, out
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\n")
	return strings.TrimRight(s[strings.LastIndexByte(s, '\n')+1:], blanks)
}

var systemFuncs = map[string]builtinFunc{
	"system": func(m *vm, a args) any {
		out, status := m.Run(a.str(0))
		m.print(m.text(out))
		a.set(1, int64(status))
		return lastLine(out)
	},
	"passthru": func(m *vm, a args) any {
		out, status := m.Run(a.str(0))
		m.print(m.text(out))
		a.set(1, int64(status))
		return nil
	},
	"exec": func(m *vm, a args) any {
		out, status := m.Run(a.str(0))
		m.text(out)
		if len(a) > 1 {
			l := &Array{}
			if old, ok := a.any(1).(*Array); ok {
				l = m.dup(old)
			}
			if out != "" {
				for s := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
					m.charge(64)
					l.push(strings.TrimRight(s, blanks))
				}
			}
			a.set(1, l)
		}
		a.set(2, int64(status))
		return lastLine(out)
	},
	"shell_exec": func(m *vm, a args) any {
		if s := m.shell(a.str(0)); s != "" {
			return s
		}
		return nil
	},
	"popen": func(m *vm, a args) any {
		in, out := m.process(a.str(0))
		if strings.HasPrefix(a.str(1), "w") {
			in.from = func() string { out.fill(); m.print(string(out.data)); return "" }
			return in
		}
		return out
	},
	"pclose": func(m *vm, a args) any {
		if s := streamOf(a, 0); s != nil {
			s.fill()
			m.close(s)
		}
		return int64(0)
	},
	"proc_open": func(m *vm, a args) any {
		line := a.str(0)
		if l, ok := a.any(0).(*Array); ok {
			var words []string
			for _, w := range l.values() {
				words = append(words, m.shellQuote(m.str(w)))
			}
			line = strings.Join(words, " ")
		}
		in, out := m.process(line)
		failed := m.open(&stream{})
		pipes := &Array{}
		a.arr(1).each(func(k, _ any) bool {
			switch k {
			case int64(0):
				pipes.Set(k, in)
			case int64(1):
				pipes.Set(k, out)
			default:
				pipes.Set(k, failed)
			}
			return pipes.len() < 16
		})
		a.set(2, pipes)
		return m.open(&stream{from: func() string { out.fill(); return "" }})
	},
	"proc_close": func(m *vm, a args) any {
		if s := streamOf(a, 0); s != nil {
			s.fill()
			m.close(s)
		}
		return int64(0)
	},
	"proc_get_status": func(_ *vm, a args) any {
		out := &Array{}
		out.Set("command", "")
		out.Set("running", false)
		out.Set("exitcode", int64(0))
		return out
	},
	"php_uname": func(m *vm, a args) any {
		if v, ok := m.Uname[a.str(0)]; ok {
			return v
		}
		return m.Uname["a"]
	},
	"phpversion":          func(m *vm, _ args) any { return m.Version },
	"php_sapi_name":       func(*vm, args) any { return "fpm-fcgi" },
	"zend_version":        func(*vm, args) any { return "4.3.6" },
	"php_ini_loaded_file": func(*vm, args) any { return "/etc/php/8.3/fpm/php.ini" },
	"get_current_user":    func(*vm, args) any { return "www-data" },
	"getmyuid":            func(*vm, args) any { return int64(33) },
	"getmypid":            func(m *vm, _ args) any { return int64(m.PID) },
	"posix_getpwuid":      func(m *vm, a args) any { return m.account(a.int(0, 33), "/etc/passwd") },
	"posix_getgrgid":      func(m *vm, a args) any { return m.account(a.int(0, 33), "/etc/group") },
	"posix_uname": func(m *vm, _ args) any {
		return FromMap([]string{"sysname", "nodename", "release", "version", "machine"}, func(s string) any {
			return m.Uname[map[string]string{"sysname": "s", "nodename": "n", "release": "r", "version": "v", "machine": "m"}[s]]
		})
	},
	"gethostname":      func(m *vm, _ args) any { return m.Uname["n"] },
	"gethostbyname":    func(_ *vm, a args) any { return a.str(0) },
	"sys_get_temp_dir": func(*vm, args) any { return "/tmp" },
	"sys_getloadavg": func(m *vm, _ args) any {
		b, _ := m.load("/proc/loadavg")
		l := strings.Fields(string(b) + " 0 0 0")
		return NewArray(float(l[0]), float(l[1]), float(l[2]))
	},
	"memory_get_usage":      func(m *vm, _ args) any { return 400000 + m.made },
	"memory_get_peak_usage": func(m *vm, _ args) any { return 460000 + m.made },
	"getenv": func(_ *vm, a args) any {
		if len(a) == 0 {
			return &Array{}
		}
		if v := map[string]string{"USER": "www-data", "HOME": "/var/www", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}[a.str(0)]; v != "" {
			return v
		}
		return false
	},
	"putenv": func(*vm, args) any { return true },
	"ini_get": func(_ *vm, a args) any {
		return map[string]string{"memory_limit": "128M", "max_execution_time": "30", "upload_max_filesize": "2M", "post_max_size": "8M", "allow_url_fopen": "1", "file_uploads": "1", "allow_url_include": "1"}[a.str(0)]
	},
	"ini_set":               func(*vm, args) any { return "" },
	"ini_restore":           func(*vm, args) any { return nil },
	"get_cfg_var":           func(*vm, args) any { return false },
	"extension_loaded":      func(_ *vm, a args) any { return strings.Contains(extensions, " "+lower(a.str(0))+" ") },
	"get_loaded_extensions": func(m *vm, _ args) any { return m.list(strings.Fields(extensions)) },
	"get_magic_quotes_gpc":  func(*vm, args) any { return false },
	"time":                  func(m *vm, _ args) any { return m.Now().Unix() },
	"microtime": func(m *vm, a args) any {
		t := m.Now()
		if truth(a.any(0)) {
			return float64(t.UnixMicro()) / 1e6
		}
		return "0." + str(int64(10000000 + t.Nanosecond()/100))[1:] + "0 " + str(t.Unix())
	},
	"hrtime": func(m *vm, _ args) any { return m.Now().UnixNano() },
	"date":   date, "gmdate": date,
	"date_default_timezone_get": func(*vm, args) any { return "UTC" },
	"strtotime": func(m *vm, a args) any {
		for _, f := range []string{time.DateTime, time.DateOnly, "2006-01-02 15:04", time.RFC3339, time.RFC1123Z, time.RFC1123} {
			if t, err := time.Parse(f, start(strings.TrimSpace(a.str(0)))); err == nil {
				return t.Unix()
			}
		}
		if s := lower(a.str(0)); s == "now" || s == "" {
			return m.Now().Unix()
		}
		return false
	},
	"mktime": func(m *vm, _ args) any { return m.Now().Unix() },
	"fsockopen": func(m *vm, a args) any {
		host := a.str(0)
		if p := a.str(1); p != "" {
			host += ":" + p
		}
		m.Dialled(host[:min(len(host), 300)]) // the longest name has 253 characters
		a.set(2, int64(110))
		a.set(3, "Connection timed out")
		return false
	},
	"curl_init": func(m *vm, a args) any { return m.open(&stream{set: map[int64]any{10002: a.str(0)}}) },
	"curl_setopt": func(_ *vm, a args) any {
		if s := streamOf(a, 0); s != nil && s.set != nil && len(s.set) < 100 {
			s.set[a.int(1, 0)] = a.any(2)
		}
		return true
	},
	"curl_setopt_array": func(_ *vm, a args) any {
		if s := streamOf(a, 0); s != nil && s.set != nil {
			a.arr(1).each(func(k, v any) bool { s.set[integer(k)] = v; return len(s.set) < 100 })
		}
		return true
	},
	"curl_exec": func(m *vm, a args) any {
		s := streamOf(a, 0)
		if s == nil || s.set == nil {
			return false
		}
		line := "curl -sL"
		if v := s.set[10015]; v != nil && typeName(v) == "string" {
			line += " --data-raw " + m.shellQuote(str(v))
		}
		out, status := m.Run(line + " -- " + m.shellQuote(str(s.set[10002])))
		if status != 0 {
			return false
		}
		if truth(s.set[19913]) {
			return m.text(out)
		}
		if f, ok := s.set[10001].(*stream); ok {
			f.out = append(f.out, m.text(out)...)
		} else {
			m.print(m.text(out))
		}
		return true
	},
	"curl_getinfo": func(*vm, args) any { return int64(200) },
	"curl_errno":   func(*vm, args) any { return int64(0) },
}

// extensions are those of a plain php-fpm of Ubuntu with curl, mbstring and zip.
const extensions = " core date libxml openssl pcre zlib filter hash json random reflection spl session standard sodium cgi-fcgi curl mbstring zip ctype exif ffi fileinfo ftp gettext iconv pdo phar posix readline shmop sockets sysvmsg sysvsem sysvshm tokenizer "

// account is a line of /etc/passwd or /etc/group.
func (m *vm) account(id int64, file string) any {
	b, _ := m.load(file)
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.SplitN(l, ":", 8); len(f) > 3 && integer(f[2]) == id {
			out := &Array{}
			out.Set("name", f[0])
			out.Set("passwd", "x")
			if len(f) < 7 {
				out.Set("gid", id)
				return out
			}
			for i, k := range []string{"uid", "gid", "gecos", "dir", "shell"} {
				if i < 2 {
					out.Set(k, integer(f[2+i]))
				} else {
					out.Set(k, f[2+i])
				}
			}
			return out
		}
	}
	return false
}

func stat(f func(vfs.Info) any) builtinFunc {
	return func(m *vm, a args) any {
		if b := m.temp[a.str(0)]; b != nil {
			return f(vfs.Info{Node: &vfs.Node{Mode: 0o600, UID: 33, GID: 33, MTime: m.Now(), Data: b}})
		}
		i, err := m.FS.Stat(m.abs(a.str(0)))
		if err != nil || a.str(0) == "" {
			return false
		}
		return f(i)
	}
}

func done(f func(m *vm, a args) error) builtinFunc {
	return func(m *vm, a args) any { return f(m, a) == nil }
}

func unixMode(i vfs.Info) int64 {
	t := int64(0o100000)
	switch {
	case i.Mode.IsDir():
		t = 0o040000
	case i.Mode&fs.ModeSymlink != 0:
		t = 0o120000
	case i.Mode&fs.ModeCharDevice != 0:
		t = 0o020000
	case i.Mode&fs.ModeDevice != 0:
		t = 0o060000
	}
	for bit, m := range map[fs.FileMode]int64{fs.ModeSetuid: 0o4000, fs.ModeSetgid: 0o2000, fs.ModeSticky: 0o1000} {
		if i.Mode&bit != 0 {
			t |= m
		}
	}
	return t | int64(i.Mode.Perm())
}

func (m *vm) names(p string) ([]string, bool) {
	l, err := m.FS.ReadDir(m.abs(p))
	if err != nil {
		return nil, false
	}
	m.charge(len(l) * 64)
	out := []string{".", ".."}
	for _, i := range l {
		out = append(out, i.Name)
	}
	return out, true
}

var fileFuncs = map[string]builtinFunc{
	"file_get_contents": func(m *vm, a args) any {
		if b, ok := m.load(a.str(0)); ok {
			s := string(b)
			if at := a.int(3, 0); at > 0 {
				s = s[min(at, int64(len(s))):]
			}
			if n := a.int(4, -1); n >= 0 {
				s = s[:min(n, int64(len(s)))]
			}
			return m.text(s)
		}
		return false
	},
	"readfile": func(m *vm, a args) any {
		if b, ok := m.load(a.str(0)); ok {
			m.print(string(b))
			return int64(len(b))
		}
		return false
	},
	"highlight_file": func(m *vm, a args) any {
		if b, ok := m.load(a.str(0)); ok {
			m.print(`<code><span style="color: #000000">` + "\n")
			m.print(functions["htmlspecialchars"](m, args{string(b)}).(string))
			m.print("\n</span>\n</code>")
			return true
		}
		return false
	},
	"file": func(m *vm, a args) any {
		b, ok := m.load(a.str(0))
		if !ok {
			return false
		}
		m.charge(len(b) + 16*bytes.Count(b, []byte{'\n'}))
		l := strings.SplitAfter(string(b), "\n")
		if l[len(l)-1] == "" {
			l = l[:len(l)-1]
		}
		how := a.int(1, 0)
		kept := l[:0]
		for _, s := range l {
			if how&2 != 0 {
				s = strings.TrimRight(s, "\r\n")
			}
			if s != "" || how&4 == 0 {
				kept = append(kept, s)
			}
		}
		return m.list(kept)
	},
	"file_put_contents": func(m *vm, a args) any {
		s := ""
		switch v := a.any(1).(type) {
		case *Array:
			b := m.build()
			for _, x := range v.values() {
				_, _ = b.WriteString(m.str(x))
			}
			s = b.String()
		case *stream:
			v.fill()
			s = string(v.data[v.pos:])
		default:
			s = m.str(v)
		}
		m.charge(len(s)) // once for the copy, and the file system counts its own
		if !m.save(a.str(0), []byte(s), a.int(2, 0)&8 != 0) {
			return false
		}
		return int64(len(s))
	},
	"fopen": func(m *vm, a args) any {
		p, mode := a.str(0), a.str(1)
		s := &stream{name: p, writes: strings.ContainsAny(mode, "waxc+"), add: strings.HasPrefix(mode, "a"), fresh: strings.ContainsAny(mode[:min(1, len(mode))], "wx")}
		if low := lower(p); low == "php://memory" || strings.HasPrefix(low, "php://temp") {
			s.name = ""
			return m.open(s)
		}
		if !s.fresh {
			b, ok := m.load(p)
			if !ok && !s.add {
				return false
			}
			s.data = b
		}
		if s.writes && !strings.HasPrefix(p, "php://") {
			at := m.abs(p)
			if m.FS.MayWrite(at, s.add) != nil {
				return false
			}
			if s.fresh && m.FS.WriteFile(at, nil, 0o644) != nil {
				return false
			}
		}
		return m.open(s)
	},
	"tmpfile": func(m *vm, _ args) any { return m.open(&stream{writes: true}) },
	"fwrite": func(m *vm, a args) any {
		s := streamOf(a, 0)
		if s == nil || !s.writes {
			return false
		}
		t := m.str(a.any(1))
		if n := a.int(2, -1); n >= 0 {
			t = t[:min(n, int64(len(t)))]
		}
		if len(s.out)+len(t) > maxString {
			return false
		}
		m.charge(len(t))
		s.out = append(s.out, t...)
		if s.name == "" {
			s.data = append(s.data, t...)
			s.pos = len(s.data)
		}
		return int64(len(t))
	},
	"fclose": func(m *vm, a args) any {
		s := streamOf(a, 0)
		if s == nil {
			return false
		}
		m.close(s)
		return true
	},
	"fread": func(m *vm, a args) any {
		return m.take(a, func([]byte) int { return int(max(0, min(a.int(1, 0), maxString))) })
	},
	"fgets": func(m *vm, a args) any {
		return m.takeSome(a, func(b []byte) int {
			if i := strings.IndexByte(string(b), '\n'); i >= 0 {
				return i + 1
			}
			return len(b)
		})
	},
	"fgetc":        func(m *vm, a args) any { return m.takeSome(a, func([]byte) int { return 1 }) },
	"fpassthrough": func(m *vm, a args) any { return m.take(a, func(b []byte) int { return len(b) }) },
	"fpassthru": func(m *vm, a args) any {
		s := m.take(a, func(b []byte) int { return len(b) })
		m.print(str(s))
		return int64(len(str(s)))
	},
	"feof": func(_ *vm, a args) any {
		s := streamOf(a, 0)
		if s == nil {
			return true
		}
		s.fill()
		return s.pos >= len(s.data)
	},
	"ftell": func(_ *vm, a args) any {
		if s := streamOf(a, 0); s != nil {
			return int64(s.pos)
		}
		return false
	},
	"fseek": func(_ *vm, a args) any {
		if s := streamOf(a, 0); s != nil {
			at := a.int(1, 0)
			switch a.int(2, 0) {
			case 1:
				at += int64(s.pos)
			case 2:
				at += int64(len(s.data))
			}
			s.pos = int(max(0, min(at, int64(len(s.data)))))
			return int64(0)
		}
		return int64(-1)
	},
	"rewind": func(_ *vm, a args) any {
		if s := streamOf(a, 0); s != nil {
			s.pos = 0
		}
		return true
	},
	"stream_copy_to_stream": func(m *vm, a args) any {
		from, to := streamOf(a, 0), streamOf(a, 1)
		if from == nil || to == nil {
			return false
		}
		from.fill()
		to.out = append(to.out, m.text(string(from.data[from.pos:]))...)
		return int64(len(from.data) - from.pos)
	},
	"stream_get_meta_data": func(_ *vm, a args) any {
		out := &Array{}
		if s := streamOf(a, 0); s != nil {
			out.Set("uri", s.name)
		}
		return out
	},
	"stream_select": func(*vm, args) any { return int64(1) },

	"file_exists": func(m *vm, a args) any { return stat(func(vfs.Info) any { return true })(m, a) },
	"is_file":     stat(func(i vfs.Info) any { return i.Mode.IsRegular() }), "is_dir": stat(func(i vfs.Info) any { return i.Mode.IsDir() }),
	"is_link": func(m *vm, a args) any {
		i, err := m.FS.Lstat(m.abs(a.str(0)))
		return err == nil && i.Mode&fs.ModeSymlink != 0
	},
	"is_readable": func(m *vm, a args) any {
		i, err := m.FS.Stat(m.abs(a.str(0)))
		if err != nil {
			return false
		}
		if i.Mode.IsDir() {
			_, err = m.FS.ReadDir(m.abs(a.str(0)))
			return err == nil
		}
		return allowed(i, 4)
	},
	"is_writable":   func(m *vm, a args) any { i, err := m.FS.Stat(m.abs(a.str(0))); return err == nil && allowed(i, 2) },
	"is_executable": func(m *vm, a args) any { i, err := m.FS.Stat(m.abs(a.str(0))); return err == nil && allowed(i, 1) },
	"filesize":      stat(func(i vfs.Info) any { return i.Len() }),
	"filemtime":     stat(func(i vfs.Info) any { return i.MTime.Unix() }), "fileatime": stat(func(i vfs.Info) any { return i.Accessed().Unix() }), "filectime": stat(func(i vfs.Info) any { return i.Changed().Unix() }),
	"fileperms": stat(func(i vfs.Info) any { return unixMode(i) }), "fileowner": stat(func(i vfs.Info) any { return int64(i.UID) }), "filegroup": stat(func(i vfs.Info) any { return int64(i.GID) }),
	"filetype": stat(func(i vfs.Info) any {
		if i.Mode.IsDir() {
			return "dir"
		}
		return "file"
	}),
	"stat": stat(func(i vfs.Info) any {
		out := &Array{}
		for _, p := range []struct {
			k string
			v int64
		}{{"mode", unixMode(i)}, {"uid", int64(i.UID)}, {"gid", int64(i.GID)}, {"size", i.Len()}, {"atime", i.Accessed().Unix()}, {"mtime", i.MTime.Unix()}, {"ctime", i.Changed().Unix()}} {
			out.Set(p.k, p.v)
		}
		return out
	}),
	"scandir": func(m *vm, a args) any {
		if l, ok := m.names(a.str(0)); ok {
			return m.list(l)
		}
		return false
	},
	"opendir": func(m *vm, a args) any {
		if l, ok := m.names(a.str(0)); ok {
			return m.open(&stream{dir: l})
		}
		return false
	},
	"readdir": func(_ *vm, a args) any {
		if s := streamOf(a, 0); s != nil && s.pos < len(s.dir) {
			s.pos++
			return s.dir[s.pos-1]
		}
		return false
	},
	"rewinddir": func(_ *vm, a args) any {
		if s := streamOf(a, 0); s != nil {
			s.pos = 0
		}
		return nil
	},
	"closedir": func(m *vm, a args) any {
		if s := streamOf(a, 0); s != nil {
			m.close(s)
		}
		return nil
	},
	"glob": func(m *vm, a args) any {
		p := a.str(0)
		d := path.Dir(p)
		l, _ := m.names(d)
		var out []string
		for _, n := range l {
			if ok, _ := path.Match(path.Base(p), n); ok && n != "." && n != ".." && (n[0] != '.' || strings.HasPrefix(path.Base(p), ".")) {
				if strings.Contains(p, "/") {
					n = strings.TrimSuffix(d, "/") + "/" + n
				}
				out = append(out, n)
			}
		}
		return m.list(out)
	},
	"mkdir": done(func(m *vm, a args) error {
		if truth(a.any(2)) {
			return m.FS.MkdirAll(m.abs(a.str(0)), 0o755)
		}
		return m.FS.Mkdir(m.abs(a.str(0)), 0o755)
	}),
	"rmdir":   done(func(m *vm, a args) error { return m.FS.Remove(m.abs(a.str(0))) }),
	"unlink":  done(func(m *vm, a args) error { return m.FS.Remove(m.abs(a.str(0))) }),
	"rename":  done(func(m *vm, a args) error { return m.FS.Rename(m.abs(a.str(0)), m.abs(a.str(1))) }),
	"symlink": done(func(m *vm, a args) error { return m.FS.Symlink(a.str(0), m.abs(a.str(1))) }),
	"link":    done(func(m *vm, a args) error { return m.FS.Link(m.abs(a.str(0)), m.abs(a.str(1))) }),
	"chmod":   done(func(m *vm, a args) error { return m.FS.Chmod(m.abs(a.str(0)), fs.FileMode(a.int(1, 0o644)&0o777)) }),
	"touch": func(m *vm, a args) any {
		p, at := m.abs(a.str(0)), m.Now()
		if len(a) > 1 {
			at = time.Unix(a.int(1, 0), 0)
		}
		if _, err := m.FS.Stat(p); err != nil && !m.save(p, nil, false) {
			return false
		}
		return m.FS.Chtimes(p, at) == nil
	},
	"copy": func(m *vm, a args) any {
		b, ok := m.load(a.str(0))
		return ok && m.save(a.str(1), b, false)
	},
	"move_uploaded_file": func(m *vm, a args) any {
		b, ok := m.temp[a.str(0)]
		if !ok || !m.save(a.str(1), b, false) {
			return false
		}
		delete(m.temp, a.str(0))
		return true
	},
	"is_uploaded_file": func(m *vm, a args) any { _, ok := m.temp[a.str(0)]; return ok },
	"tempnam": func(m *vm, a args) any {
		p := strings.TrimSuffix(a.str(0), "/") + "/" + a.str(1) + str(functions["uniqid"](m, nil))[7:]
		if !m.save(p, nil, false) {
			return false
		}
		return p
	},
	"realpath": func(m *vm, a args) any {
		if p, err := m.FS.Resolve(m.abs(a.str(0))); err == nil {
			if _, err := m.FS.Stat(p); err == nil {
				return p
			}
		}
		return false
	},
	"readlink": func(m *vm, a args) any {
		if i, err := m.FS.Lstat(m.abs(a.str(0))); err == nil && i.Mode&fs.ModeSymlink != 0 {
			return i.Target
		}
		return false
	},
	"basename": func(_ *vm, a args) any {
		if b := path.Base(a.str(0)); a.str(0) != "" && b != "/" {
			if t := strings.TrimSuffix(b, a.str(1)); t != "" {
				return t
			}
			return b
		}
		return ""
	},
	"dirname": func(_ *vm, a args) any {
		p := a.str(0)
		for range max(1, min(a.int(1, 1), 64)) {
			p = path.Dir(p)
		}
		return p
	},
	"pathinfo": func(_ *vm, a args) any {
		p := a.str(0)
		out := &Array{}
		out.Set("dirname", path.Dir(p))
		out.Set("basename", path.Base(p))
		if e := path.Ext(p); e != "" {
			out.Set("extension", e[1:])
		}
		out.Set("filename", strings.TrimSuffix(path.Base(p), path.Ext(p)))
		if how := a.int(1, 0); how != 0 {
			v, _ := out.get(map[int64]string{1: "dirname", 2: "basename", 4: "extension", 8: "filename"}[how])
			return str(v)
		}
		return out
	},
	"getcwd": func(m *vm, _ args) any { return m.cwd },
	"chdir": func(m *vm, a args) any {
		p := m.abs(a.str(0))
		i, err := m.FS.Stat(p)
		if err != nil || !i.Mode.IsDir() {
			return false
		}
		if m.cwd = p; m.Moved != nil {
			m.Moved(p)
		}
		return true
	},
	"disk_free_space":  func(m *vm, _ args) any { _, free := m.Disk(); return free },
	"disk_total_space": func(m *vm, _ args) any { total, _ := m.Disk(); return total },
}

// allowed reports whether www-data may do that to a file: 4 read, 2 write, 1 run.
func allowed(i vfs.Info, what fs.FileMode) bool {
	switch {
	case i.UID == 33:
		what <<= 6
	case i.GID == 33:
		what <<= 3
	}
	return i.Mode&what != 0
}

// take reads from a stream as many bytes as n says of those left.
func (m *vm) take(a args, n func([]byte) int) any {
	s := streamOf(a, 0)
	if s == nil {
		return false
	}
	s.fill()
	left := s.data[s.pos:]
	k := min(n(left), len(left))
	s.pos += k
	return m.text(string(left[:k]))
}

// takeSome is take that says false at the end.
func (m *vm) takeSome(a args, n func([]byte) int) any {
	if s := streamOf(a, 0); s != nil {
		if s.fill(); s.pos >= len(s.data) {
			return false
		}
	}
	return m.take(a, n)
}

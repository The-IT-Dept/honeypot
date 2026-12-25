package js

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/md5"  //nolint:gosec // what a script asks for
	"crypto/sha1" //nolint:gosec // the same
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"io"
	"maps"
	"math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

var plainMarks = strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*")

func random() float64 { return rand.Float64() } //nolint:gosec // for a script that wants a name for a file

func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

func (m *vm) dir() string {
	if m.Dir == "" {
		return "/app"
	}
	return m.Dir
}

func (m *vm) user() (name string, id float64) {
	if m.User == "" {
		return "www-data", 33
	}
	return m.User, float64(m.UID)
}

func (m *vm) home() string {
	switch name, _ := m.user(); {
	case m.Vars["HOME"] != "":
		return m.Vars["HOME"]
	case name == "www-data":
		return "/var/www"
	case name == "root":
		return "/root"
	default:
		return "/home/" + name
	}
}

// pathOf is a path from where the script runs.
func (m *vm) pathOf(v any) string {
	p := strings.TrimPrefix(m.str(v), "file://")
	if !strings.HasPrefix(p, "/") {
		p = m.dir() + "/" + p
	}
	return path.Clean(p)
}

func (m *vm) process() any {
	env := &object{}
	for _, k := range sorted(m.Vars) {
		env.set(k, m.Vars[k])
	}
	_, id := m.user()
	is := func(v any) *function { return native(func([]any) any { return v }) }
	req := m.lookup("require")
	started := float64(3600 + m.PID)
	node := m.Node
	if node.Version == "" {
		node = image
	}
	return fields("mainModule", fields("require", req, "constructor", fields("_load", req)), "getBuiltinModule", req, "env", env, "pid", float64(m.PID), "ppid", 1.0, "platform", "linux", "arch", "x64", "version", node.Version, "versions", fields("node", node.Version[1:], "v8", node.V8, "openssl", node.OpenSSL),
		"cwd", is(m.dir()), "chdir", is(nil), "getuid", is(id), "geteuid", is(id), "getgid", is(id), "getegid", is(id), "exit", native(func([]any) any { panic(result{}) }), "nextTick", native(func(l []any) any { return m.call(arg(l, 0), l[min(1, len(l)):]) }), "title", "next-server",
		"argv", &list{l: []any{node.Path, m.dir() + "/server.js"}}, "execPath", node.Path, "uptime", is(started), "memoryUsage", native(func([]any) any { return fields("rss", 187330560.0, "heapTotal", 91684864.0, "heapUsed", 70312448.0) }),
		"on", is(nil), "once", is(nil), "stdout", m.stream("", nil), "stderr", m.stream("", nil), "release", fields("name", "node", "lts", node.LTS))
}

// stream is something that says out and then ends.
func (m *vm) stream(out string, more map[string]any) *object {
	var s *object
	on := native(func(l []any) any {
		if f, ok := arg(l, 1).(*function); ok {
			switch m.str(arg(l, 0)) {
			case "data":
				if out != "" {
					m.call(f, []any{buffer(out)})
				}
			case "end", "close", "finish":
				m.call(f, nil)
			}
		}
		return s
	})
	none := native(func([]any) any { return s })
	s = fields("on", on, "once", on, "pipe", native(func(l []any) any { return arg(l, 0) }), "write", native(func([]any) any { return true }), "end", none, "setEncoding", none, "resume", none, "destroy", none, "unref", none, "setTimeout", none)
	for _, k := range sorted(more) {
		s.set(k, more[k])
	}
	return s
}

// require gives a module, of which there is one.
func (m *vm) require(l []any) any {
	n := strings.TrimPrefix(m.str(arg(l, 0)), "node:")
	if v, ok := m.singles["module "+n]; ok {
		return v
	}
	v := m.load(n)
	if o, ok := v.(*object); ok {
		o.module = true
	}
	m.singles["module "+n] = v
	return v
}

func (m *vm) load(n string) any {
	is := func(v any) *function { return native(func([]any) any { return v }) }
	switch n {
	case "child_process":
		return m.childProcess()
	case "fs":
		return m.files()
	case "fs/promises":
		return m.member(m.require([]any{"fs"}), "promises")
	case "os":
		return m.system()
	case "path":
		join := func(from string, l []any) any {
			b := m.build()
			_, _ = b.WriteString(from)
			for _, w := range l {
				_, _ = b.WriteString("/" + m.str(w))
			}
			return b.String()
		}
		return fields("sep", "/", "join", native(func(l []any) any {
			p := m.str(join("", l))
			if len(l) > 0 && !strings.HasPrefix(m.str(l[0]), "/") {
				p = strings.TrimPrefix(p, "/")
			}
			return path.Clean(p)
		}), "resolve", native(func(l []any) any {
			for i, w := range slices.Backward(l) {
				if strings.HasPrefix(m.str(w), "/") {
					return path.Clean(m.str(join("", l[i:])))
				}
			}
			return path.Clean(m.str(join(m.dir(), l)))
		}), "dirname", native(func(l []any) any { return path.Dir(m.str(arg(l, 0))) }), "basename", native(func(l []any) any {
			b := path.Base(m.str(arg(l, 0)))
			if len(l) > 1 {
				b = strings.TrimSuffix(b, m.str(l[1]))
			}
			return b
		}), "extname", native(func(l []any) any { return path.Ext(m.str(arg(l, 0))) }), "normalize", native(func(l []any) any { return path.Clean(m.str(arg(l, 0))) }),
			"isAbsolute", native(func(l []any) any { return strings.HasPrefix(m.str(arg(l, 0)), "/") }))
	case "util":
		return fields("promisify", native(func(l []any) any {
			f := arg(l, 0)
			return native(func(l []any) any {
				p := &promise{}
				m.call(f, append(slices.Clone(l), native(func(l []any) any {
					switch g, _ := f.(*function); {
					case arg(l, 0) != nil:
						m.settle(p, rejected, l[0])
					case g != nil && strings.HasPrefix(g.name, "exec"):
						m.settle(p, kept, fields("stdout", arg(l, 1), "stderr", arg(l, 2)))
					default:
						m.settle(p, kept, arg(l, 1))
					}
					return nil
				})))
				return p
			})
		}), "inspect", native(func(l []any) any {
			b := m.build()
			m.json(b, arg(l, 0), 0, "  ")
			return m.text(b.String())
		}), "format", native(func(l []any) any { return m.join(&list{l: l}, " ") }))
	case "process":
		return m.lookup("process")
	case "buffer":
		return fields("Buffer", m.lookup("Buffer"))
	case "url":
		return fields("URL", m.lookup("URL"), "parse", m.lookup("URL"), "fileURLToPath", native(func(l []any) any { return m.pathOf(arg(l, 0)) }))
	case "module":
		return fields("createRequire", is(m.lookup("require")), "_load", m.lookup("require"))
	case "timers/promises":
		return fields("setTimeout", native(func(l []any) any { return m.promised(func() any { return arg(l, 1) }) }))
	case "vm":
		run := native(func(l []any) any { return m.source(m.str(arg(l, 0))) })
		return fields("runInThisContext", run, "runInNewContext", run, "Script", m.class("Script", func(l []any) any {
			again := native(func([]any) any { return m.source(m.str(arg(l, 0))) })
			return fields("runInThisContext", again, "runInNewContext", again)
		}))
	case "zlib":
		return m.zlib()
	case "crypto":
		return m.crypto()
	case "http", "https":
		return m.http(n)
	case "net", "tls":
		return m.net()
	case "dns", "events", "stream", "tty", "worker_threads", "cluster", "querystring", "assert":
		return &object{}
	}
	e := m.failure("Error", "Cannot find module '"+n+"'\nRequire stack:\n- "+m.dir()+"/server.js")
	e.set("code", "MODULE_NOT_FOUND")
	panic(thrown{e})
}

func (m *vm) childProcess() any {
	// A command line, or a program and its arguments. The last argument may want to be told.
	run := func(name string, sync, program, whole bool) *function {
		return &function{name: name, native: func(l []any) any {
			line := m.str(arg(l, 0))
			opts, _ := arg(l, len(l)-1).(*object)
			a, ok := arg(l, 1).(*list)
			if ok && program {
				words := m.build()
				_, _ = words.WriteString(quote(line))
				for _, w := range a.l {
					_, _ = words.WriteString(" " + quote(m.str(w)))
				}
				line = m.text(words.String())
			}
			if opts != nil && opts.m["input"] != nil { // to a command that reads it
				in := m.build()
				_, _ = in.WriteString("printf %s " + quote(m.str(opts.m["input"])) + " | " + line)
				line = m.text(in.String())
			}
			if opts != nil && opts.m["cwd"] != nil {
				line = m.text("cd " + quote(m.str(opts.m["cwd"])) + " && " + line)
			}
			do := m.Run
			if !sync && m.Start != nil {
				do = m.Start
			}
			var out, why string
			var status int
			if sync && m.Within != nil {
				wait, most := time.Minute, 1<<20
				if opts != nil {
					if n, ok := opts.m["timeout"].(float64); ok && n > 0 && n < 60_000 {
						wait = time.Duration(n * float64(time.Millisecond))
					}
					if n, ok := opts.m["maxBuffer"].(float64); ok && n > 0 { // or what it is without
						most = int(min(n, 1<<20))
					}
				}
				out, status, why = m.Within(line, wait, most)
			} else {
				out, status = do(line)
			}
			out = m.text(out)
			var said any = buffer(out)
			if opts != nil && opts.m["encoding"] != nil && m.str(opts.m["encoding"]) != "buffer" {
				said = out
			}
			if whole && why == "" {
				return fields("pid", float64(m.PID+3), "status", float64(status), "signal", nil, "stdout", said, "stderr", buffer(""), "output", &list{l: []any{nil, said, buffer("")}})
			}
			var bad any
			if why != "" {
				no := -110.0
				if why == "ENOBUFS" {
					no = -105
				}
				e := m.newError([]any{"spawnSync /bin/sh " + why}).(*object)
				for k, v := range map[string]any{"errno": no, "code": why, "syscall": "spawnSync /bin/sh", "path": "/bin/sh", "status": nil, "signal": "SIGTERM", "stdout": said, "stderr": buffer("")} {
					e.set(k, v)
				}
				bad = e
				if whole {
					return fields("pid", float64(m.PID+3), "status", nil, "signal", "SIGTERM", "stdout", said, "stderr", buffer(""), "error", e, "output", &list{l: []any{nil, said, buffer("")}})
				}
			} else if status != 0 {
				e := m.newError([]any{"Command failed: " + line}).(*object)
				for k, v := range map[string]any{"status": float64(status), "code": float64(status), "stdout": said, "stderr": buffer("")} {
					e.set(k, v)
				}
				bad = e
			}
			if sync {
				if bad != nil {
					panic(thrown{bad})
				}
				return said
			}
			if f, ok := arg(l, max(0, len(l)-1)).(*function); ok {
				m.call(f, []any{bad, out, ""})
			}
			on := native(func(l []any) any {
				if f, ok := arg(l, 1).(*function); ok && slices.Contains([]string{"exit", "close"}, m.str(arg(l, 0))) {
					m.call(f, []any{float64(status), nil})
				}
				return nil
			})
			none := native(func([]any) any { return nil })
			return fields("pid", float64(m.PID+3), "stdout", m.stream(out, nil), "stderr", m.stream("", nil), "stdin", m.stream("", nil), "unref", none, "kill", none, "on", on, "once", on)
		}}
	}
	return fields("exec", run("exec", false, false, false), "execSync", run("execSync", true, false, false), "execFile", run("execFile", false, true, false), "execFileSync", run("execFileSync", true, true, false),
		"spawn", run("spawn", false, true, false), "spawnSync", run("spawnSync", true, true, true), "fork", run("fork", false, true, false))
}

// files is fs. Each function is there three times: one that waits, one that calls back and one that promises.
func (m *vm) files() any {
	stat := func(p string) (size int64, dir, ok bool) {
		if m.Disk != nil {
			return m.Disk.Stat(p)
		}
		b, ok := m.Read(p)
		return int64(len(b)), false, ok
	}
	none := func(what string, l []any) any {
		no, code, why := -2.0, "ENOENT", "no such file or directory"
		if _, _, is := stat(m.pathOf(arg(l, 0))); is {
			no, code, why = -13, "EACCES", "permission denied"
		}
		e := m.failure("Error", code+": "+why+", "+what+" '"+m.str(arg(l, 0))+"'")
		e.set("errno", no)
		e.set("code", code)
		e.set("syscall", what)
		e.set("path", m.str(arg(l, 0)))
		return thrown{e}
	}
	can := func(done bool, what string, l []any) any {
		if !done {
			panic(none(what, l))
		}
		return nil
	}
	disk := func(f func(d Disk) bool, what string, l []any) any { return can(m.Disk == nil || f(m.Disk), what, l) }
	opt := func(v any, k string) string { // {encoding: 'utf8'}, or only 'utf8'
		if o, ok := v.(*object); ok {
			if v = o.m[k]; v == nil {
				return ""
			}
		} else if k != "encoding" || v == nil {
			return ""
		}
		return m.str(v)
	}
	do := map[string]func(l []any) any{
		"readFile": func(l []any) any {
			b, ok := m.Read(m.pathOf(arg(l, 0)))
			if !ok {
				panic(none("open", l))
			}
			how := opt(arg(l, 1), "encoding")
			if how == "" {
				return buffer(m.text(string(b)))
			}
			return m.text(encode(string(b), how))
		},
		"writeFile": func(l []any) any {
			p := m.pathOf(arg(l, 0))
			if _, _, is := stat(p); is && strings.Contains(opt(arg(l, 2), "flag"), "x") {
				e := m.failure("Error", "EEXIST: file already exists, open '"+p+"'")
				e.set("code", "EEXIST")
				panic(thrown{e})
			}
			return can(m.Write(p, []byte(decode(m.str(arg(l, 1)), opt(arg(l, 2), "encoding")))), "open", l)
		},
		"appendFile": func(l []any) any {
			p, b := m.pathOf(arg(l, 0)), []byte(m.str(arg(l, 1)))
			if m.Disk == nil {
				return can(m.Write(p, b), "open", l)
			}
			return can(m.Disk.Append(p, b), "open", l)
		},
		"access": func(l []any) any {
			p := m.pathOf(arg(l, 0))
			_, _, ok := stat(p)
			if w := m.count(arg(l, 1)); ok && w&2 != 0 && m.Disk != nil {
				ok = m.Disk.Writable(p)
			}
			return can(ok, "access", l)
		},
		"stat": func(l []any) any {
			size, dir, ok := stat(m.pathOf(arg(l, 0)))
			if !ok {
				panic(none("stat", l))
			}
			is := func(v bool) *function { return native(func([]any) any { return v }) }
			return fields("size", float64(size), "mode", map[bool]float64{true: 0o40755, false: 0o100644}[dir], "isFile", is(!dir), "isDirectory", is(dir), "isSymbolicLink", is(false))
		},
		"readdir": func(l []any) any {
			var names []string
			ok := false
			if m.Disk != nil {
				names, ok = m.Disk.List(m.pathOf(arg(l, 0)))
			} else {
				out, status := m.Run("ls -A " + quote(m.str(arg(l, 0))))
				names, ok = strings.Fields(out), status == 0
			}
			if !ok {
				panic(none("scandir", l))
			}
			m.more(len(names))
			out := &list{}
			for _, n := range names {
				var v any = n
				if o, ok := arg(l, 1).(*object); ok && truth(o.m["withFileTypes"]) {
					_, dir, _ := stat(m.pathOf(m.str(arg(l, 0)) + "/" + n))
					is := func(v bool) *function { return native(func([]any) any { return v }) }
					v = fields("name", n, "isFile", is(!dir), "isDirectory", is(dir))
				}
				out.l = append(out.l, v)
			}
			return out
		},
		"mkdir": func(l []any) any { return disk(func(d Disk) bool { return d.Mkdir(m.pathOf(arg(l, 0))) }, "mkdir", l) },
		"unlink": func(l []any) any {
			return disk(func(d Disk) bool { return d.Remove(m.pathOf(arg(l, 0))) }, "unlink", l)
		},
		"chmod": func(l []any) any {
			return disk(func(d Disk) bool { return d.Chmod(m.pathOf(arg(l, 0)), m.count(arg(l, 1))) }, "chmod", l)
		},
	}
	do["rm"], do["rmdir"], do["lstat"] = do["unlink"], do["unlink"], do["stat"]
	all, waits := &object{}, &object{}
	for _, n := range sorted(do) {
		f := do[n]
		all.set(n+"Sync", native(f))
		waits.set(n, native(func(l []any) any { return m.promised(func() any { return f(l) }) }))
		all.set(n, native(func(l []any) any {
			p := m.promised(func() any { return f(l) })
			if back, ok := arg(l, len(l)-1).(*function); ok {
				if p.handled = true; p.state == rejected {
					m.call(back, []any{p.v})
				} else {
					m.call(back, []any{nil, p.v})
				}
				return nil
			}
			return p
		}))
	}
	exists := native(func(l []any) any { _, _, ok := stat(m.pathOf(arg(l, 0))); return ok })
	all.set("existsSync", exists)
	all.set("promises", waits)
	all.set("constants", fields("F_OK", 0.0, "R_OK", 4.0, "W_OK", 2.0, "X_OK", 1.0))
	waits.set("constants", all.m["constants"])
	all.set("createReadStream", native(func(l []any) any {
		b, _ := m.Read(m.pathOf(arg(l, 0)))
		return m.stream(m.text(string(b)), nil)
	}))
	all.set("createWriteStream", native(func(l []any) any {
		p := m.pathOf(arg(l, 0))
		put := native(func(l []any) any {
			if v := arg(l, 0); v != nil {
				if m.Disk == nil {
					m.Write(p, []byte(m.str(v)))
				} else {
					m.Disk.Append(p, []byte(m.str(v)))
				}
			}
			return true
		})
		return m.stream("", map[string]any{"write": put, "end": put, "path": p})
	}))
	return all
}

// proc is a file of the kernel's, from which node knows such things too.
func (m *vm) proc(name string) string {
	b, _ := m.Read("/proc/" + name)
	return m.text(string(b))
}

func (m *vm) system() any {
	is := func(s any) *function { return native(func([]any) any { return s }) }
	amount := func(of string) float64 {
		_, after, _ := strings.Cut(m.proc("meminfo"), of+":")
		line, _, _ := strings.Cut(after, "\n")
		n, _ := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "kB")), 64)
		return n * 1024
	}
	name, id := m.user()
	version := strings.Fields(m.proc("version") + "Linux version 6.8.0")
	_, build, _ := strings.Cut(m.proc("version"), " #")
	return fields("hostname", is(m.Host), "platform", is("linux"), "type", is("Linux"), "arch", is("x64"), "machine", is("x86_64"), "endianness", is("LE"), "homedir", is(m.home()), "tmpdir", is("/tmp"), "EOL", "\n",
		"release", is(version[2]), "version", is(strings.TrimSpace("#"+build)), "userInfo", native(func([]any) any {
			return fields("username", name, "uid", id, "gid", id, "homedir", m.home(), "shell", map[bool]string{true: "/bin/bash", false: "/usr/sbin/nologin"}[id == 0])
		}), "totalmem", native(func([]any) any { return amount("MemTotal") }), "freemem", native(func([]any) any { return amount("MemAvailable") }),
		"uptime", native(func([]any) any { f := strings.Fields(m.proc("uptime") + " 0"); return m.num(f[0]) }),
		"loadavg", native(func([]any) any {
			l := &list{}
			for _, w := range strings.Fields(m.proc("loadavg") + " 0 0 0")[:3] {
				l.l = append(l.l, m.num(w))
			}
			return l
		}), "cpus", native(func([]any) any {
			l := &list{}
			for line := range strings.SplitSeq(m.proc("cpuinfo"), "\n") {
				if k, v, _ := strings.Cut(line, ":"); strings.TrimSpace(k) == "model name" && len(l.l) < 1024 {
					m.grow(256)
					l.l = append(l.l, fields("model", strings.TrimSpace(v), "speed", 2100.0, "times", fields("user", 0.0, "nice", 0.0, "sys", 0.0, "idle", 0.0, "irq", 0.0)))
				}
			}
			return l
		}), "networkInterfaces", native(func([]any) any {
			card := func(addr, mask, mac, cidr string, inside bool) any {
				return &list{l: []any{fields("address", addr, "netmask", mask, "family", "IPv4", "mac", mac, "internal", inside, "cidr", addr+cidr)}}
			}
			o := fields("lo", card("127.0.0.1", "255.0.0.0", "00:00:00:00:00:00", "/8", true))
			if m.Addr != "" {
				o.set("eth0", card(m.Addr, "255.255.255.0", m.MAC, "/24", false))
			}
			return o
		}))
}

func (m *vm) zlib() any {
	pack := func(how string, s string) any {
		m.grow(len(s))
		var b bytes.Buffer
		var w io.WriteCloser
		switch how {
		case "gzip":
			w = gzip.NewWriter(&b)
		case "deflate":
			w = zlib.NewWriter(&b)
		default:
			w, _ = flate.NewWriter(&b, -1)
		}
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return buffer(m.text(b.String()))
	}
	open := func(how string, s string) any {
		m.grow(len(s))
		var r io.Reader
		var err error
		in := strings.NewReader(s)
		switch {
		case how == "gunzip" || how == "unzip" && strings.HasPrefix(s, "\x1f\x8b"):
			r, err = gzip.NewReader(in)
		case how == "inflateRaw":
			r = flate.NewReader(in)
		default:
			r, err = zlib.NewReader(in)
		}
		if err != nil {
			panic(thrown{m.newError([]any{"incorrect header check"})})
		}
		m.grow(maxString / 4) // before it is known how much comes out
		b, err := io.ReadAll(io.LimitReader(r, maxString+1))
		if err != nil {
			panic(thrown{m.newError([]any{"unexpected end of file"})})
		}
		return buffer(m.text(string(b)))
	}
	o := &object{}
	for _, n := range []string{"gzip", "deflate", "deflateRaw", "gunzip", "inflate", "inflateRaw", "unzip"} {
		f := open
		if n == "gzip" || strings.HasPrefix(n, "deflate") {
			f = pack
		}
		o.set(n+"Sync", native(func(l []any) any { return f(n, m.str(arg(l, 0))) }))
		o.set(n, native(func(l []any) any {
			out := f(n, m.str(arg(l, 0)))
			return m.call(arg(l, len(l)-1), []any{nil, out})
		}))
	}
	return o
}

func (m *vm) crypto() any {
	return fields("randomBytes", native(func(l []any) any {
		b := make([]byte, 0, 64)
		for len(b) < max(0, min(m.count(arg(l, 0)), 4096)) {
			b = binary.LittleEndian.AppendUint64(b, rand.Uint64()) //nolint:gosec // a name for a file
		}
		return buffer(b[:max(0, min(m.count(arg(l, 0)), 4096))])
	}), "randomUUID", native(func([]any) any {
		b := binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, rand.Uint64()), rand.Uint64()) //nolint:gosec // the same
		b[6], b[8] = b[6]&0xf|0x40, b[8]&0x3f|0x80
		h := hex.EncodeToString(b)
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}), "createHash", native(func(l []any) any {
		var h hash.Hash
		switch m.str(arg(l, 0)) {
		case "md5":
			h = md5.New() //nolint:gosec // it is asked for
		case "sha1":
			h = sha1.New() //nolint:gosec // it is asked for
		case "sha512":
			h = sha512.New()
		default:
			h = sha256.New()
		}
		var o *object
		o = fields("update", native(func(l []any) any {
			s := m.str(arg(l, 0))
			m.grow(len(s))
			_, _ = io.WriteString(h, s)
			return o
		}), "digest", native(func(l []any) any {
			if len(l) == 0 {
				return buffer(h.Sum(nil))
			}
			return encode(string(h.Sum(nil)), m.str(l[0]))
		}))
		return o
	}))
}

// curl gets an address with the shell's own, which decides what may be fetched and writes down what was.
func (m *vm) curl(addr string, o *object) (out string, ok bool) {
	b := m.build()
	_, _ = b.WriteString("curl -sL ")
	if o != nil {
		if v := o.m["method"]; v != nil && m.str(v) != "GET" {
			_, _ = b.WriteString("-X " + quote(m.str(v)) + " ")
		}
		if h, ok := o.m["headers"].(*object); ok {
			for _, k := range h.keys {
				_, _ = b.WriteString("-H " + quote(k+": "+m.str(h.m[k])) + " ")
			}
		}
		if v := o.m["body"]; v != nil {
			_, _ = b.WriteString("--data-raw " + quote(m.str(v)) + " ")
		}
	}
	_, _ = b.WriteString(quote(addr))
	out, status := m.Run(m.text(b.String()))
	return m.text(out), status == 0
}

func (m *vm) fetch(l []any) any {
	return m.promised(func() any {
		at := arg(l, 0)
		if u, ok := at.(*object); ok && u.m["href"] != nil {
			at = u.m["href"]
		}
		o, _ := arg(l, 1).(*object)
		out, ok := m.curl(m.str(at), o)
		if !ok {
			panic(thrown{m.failure("TypeError", "fetch failed")})
		}
		give := func(f func() any) *function { return native(func([]any) any { return m.promised(f) }) }
		return fields("ok", true, "status", 200.0, "statusText", "OK", "url", m.str(at), "text", give(func() any { return out }), "arrayBuffer", give(func() any { return buffer(out) }), "buffer", give(func() any { return buffer(out) }),
			"json", give(func() any { return m.call(m.member(m.lookup("JSON"), "parse"), []any{out}) }))
	})
}

// http is asked for an address, or for its parts; the answer goes to a function.
func (m *vm) http(scheme string) any {
	ask := func(l []any, sent bool) any {
		var o *object
		at := ""
		for _, v := range l {
			switch v := v.(type) {
			case string:
				at = v
			case *object:
				if o = v; at == "" && v.m["href"] != nil {
					at = m.str(v.m["href"])
				}
			}
		}
		if at == "" && o != nil {
			host := ""
			for _, k := range []string{"hostname", "host"} {
				if v := o.m[k]; v != nil && host == "" {
					host = m.str(v)
				}
			}
			if v := o.m["port"]; v != nil {
				host += ":" + m.str(v)
			}
			at = scheme + "://" + host
			if v := o.m["path"]; v != nil {
				at += m.str(v)
			}
		}
		back, _ := arg(l, len(l)-1).(*function)
		body := m.build()
		do := func() {
			with := &object{}
			if o != nil {
				for _, k := range []string{"method", "headers"} {
					if v := o.m[k]; v != nil {
						with.set(k, v)
					}
				}
			}
			if body.Len() > 0 {
				with.set("body", m.text(body.String()))
			}
			out, ok := m.curl(at, with)
			if ok && back != nil {
				m.call(back, []any{m.stream(out, map[string]any{"statusCode": 200.0, "headers": &object{}})})
			}
		}
		put := func(v any) {
			if v != nil && m.typeOf(v) != "function" {
				_, _ = body.WriteString(m.str(v))
			}
		}
		if sent {
			do()
			return m.stream("", nil)
		}
		return m.stream("", map[string]any{"write": native(func(l []any) any { put(arg(l, 0)); return true }), "end": native(func(l []any) any { put(arg(l, 0)); do(); return nil })})
	}
	return fields("get", native(func(l []any) any { return ask(l, true) }), "request", native(func(l []any) any { return ask(l, false) }))
}

// net is a connection to somewhere, which is what a shell is tied to. It is asked for with the shell's nc.
func (m *vm) net() any {
	dial := func(l []any) any {
		port, host := arg(l, 0), arg(l, 1)
		if o, ok := port.(*object); ok {
			port, host = o.m["port"], o.m["host"]
		}
		if _, ok := host.(string); !ok {
			host = "127.0.0.1"
		}
		do := m.Run
		if m.Start != nil {
			do = m.Start
		}
		out, status := do("nc " + quote(m.str(host)) + " " + quote(m.str(port)))
		if f, ok := arg(l, len(l)-1).(*function); ok && status == 0 {
			m.call(f, nil)
		}
		return m.stream(m.text(out), nil)
	}
	open := native(dial)
	return fields("connect", open, "createConnection", open, "Socket", m.class("Socket", func([]any) any {
		return m.stream("", map[string]any{"connect": open})
	}), "createServer", native(func([]any) any { return m.stream("", map[string]any{"listen": native(func([]any) any { return nil })}) }))
}

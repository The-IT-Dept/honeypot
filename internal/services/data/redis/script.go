package redis

import (
	"context"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/data/redis/lua"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	scriptSteps = 2_000_000
	scriptBytes = 16 << 20
)

func eval(x *conn, ctx context.Context, a []string) {
	n, ok := x.whole(a[2])
	switch {
	case !ok:
		return
	case n > len(a)-3:
		x.o.fail("ERR Number of keys can't be greater than number of args")
		return
	case n < 0:
		x.o.fail("ERR Number of keys can't be negative")
		return
	}
	src := a[1]
	if a[0] == "evalsha" {
		if src, ok = x.st.scripts[strings.ToLower(a[1])]; !ok {
			x.o.fail("NOSCRIPT No matching script. Please use EVAL.")
			return
		}
	} else {
		wire.Keep(x.d, x.c.Sess, src, "redis EVAL")
	}
	s, sum, ok := x.compile(src)
	if !ok {
		return
	}
	if x.c.Hold.Charge(scriptBytes) != nil {
		x.o.fail(full)
		return
	}
	defer x.c.Hold.Release(scriptBytes)
	vm := lua.New(scriptSteps, scriptBytes)
	x.library(ctx, vm)
	strs := func(l []string) *lua.Table {
		v := make([]any, len(l))
		for i, s := range l {
			v[i] = s
		}
		return lua.List(v...)
	}
	vm.Globals.Set("KEYS", strs(a[3:3+n]))
	vm.Globals.Set("ARGV", strs(a[3+n:]))
	was, o := x.inside, x.o
	x.inside, x.lua = true, true
	v, err := vm.Run(s)
	x.inside, x.lua, x.o = was, false, o
	if err == nil {
		x.answer(v, 0)
		return
	}
	wire.Note(x.c.Sess, "redis.script_failed", "script", src, "error", err.Error())
	if errors.Is(err, lua.Killed) { // the real one goes on until somebody stops it
		x.free(func() { wire.Sleep(ctx, 5*time.Second) })
	}
	m := "@err_handler_def:8: err_handler_def:8: attempt to concatenate local 'err' (a table value)"
	if e, ok := err.(*lua.Error); ok { //nolint:errorlint // it is never wrapped
		switch v := e.Value.(type) {
		case string:
			if m = v; !strings.HasPrefix(v, "@enable_strict_lua:") {
				m = "@user_script:" + strconv.Itoa(max(vm.Line(), 1)) + ": " + v
			}
		case nil:
			m = strings.Replace(m, "table", "nil", 1)
		}
	}
	x.o.fail("ERR Error running script (call to f_" + sum + "): " + m)
}

// compile reads a script and remembers it, or tells the client what is wrong with it.
func (x *conn) compile(src string) (s *lua.Script, sum string, ok bool) {
	s, err := lua.Compile(src)
	if err != nil {
		wire.Note(x.c.Sess, "redis.script_failed", "script", src, "error", err.Error())
		x.o.fail("ERR Error compiling script (new function): " + err.Error())
		return nil, "", false
	}
	return s, x.st.remember(src), true
}

func script(x *conn, _ context.Context, a []string) {
	switch sub := strings.ToLower(a[1]); {
	case sub == "load" && len(a) == 3:
		wire.Keep(x.d, x.c.Sess, a[2], "redis SCRIPT LOAD")
		if _, sum, ok := x.compile(a[2]); ok {
			x.o.bulk(sum)
		}
	case sub == "exists":
		x.o.array(len(a) - 2)
		for _, s := range a[2:] {
			n := 0
			if _, ok := x.st.scripts[strings.ToLower(s)]; ok {
				n = 1
			}
			x.o.int(n)
		}
	case sub == "flush" && len(a) == 2:
		for _, s := range x.st.scripts {
			x.st.q.Add(-len(s) - 64)
		}
		x.st.scripts = map[string]string{}
		x.o.ok()
	case sub == "kill" && len(a) == 2:
		x.o.fail("NOTBUSY No scripts in execution right now.")
	case sub == "debug" && len(a) == 3:
		x.o.ok()
	default:
		x.unknown(a, "SCRIPT HELP.")
	}
}

// answer turns what a script returned into a reply.
func (x *conn) answer(v any, depth int) {
	switch v := v.(type) {
	case string:
		x.o.bulk(v)
	case float64:
		x.o.int(int(v))
	case bool:
		if v {
			x.o.int(1)
		} else {
			x.o.null()
		}
	case *lua.Table:
		if e, ok := v.Get("err").(string); ok {
			x.o.fail(e)
			return
		}
		if s, ok := v.Get("ok").(string); ok {
			x.o.simple(wire.OneLine(s, 1024))
			return
		}
		if depth > 200 {
			x.o.fail("ERR reached lua stack limit")
			return
		}
		x.o.array(v.Len())
		for i := 1; i <= v.Len() && !x.o.over; i++ {
			x.answer(v.Get(float64(i)), depth+1)
		}
	default:
		x.o.null()
	}
}

// parse turns a reply into a value for a script, and returns the rest.
func parse(b string) (v any, rest string) {
	l, b, _ := strings.Cut(b, "\r\n")
	if l == "" {
		return false, b
	}
	n, _ := strconv.Atoi(l[1:])
	switch l[0] {
	case ':':
		return float64(n), b
	case '+', '-':
		t := &lua.Table{}
		t.Set(map[byte]string{'+': "ok", '-': "err"}[l[0]], l[1:])
		return t, b
	case '$':
		if n < 0 || n+2 > len(b) {
			return false, b
		}
		return b[:n], b[n+2:]
	case '*':
		if n < 0 {
			return false, b
		}
		t := &lua.Table{}
		for i := range n {
			var v any
			v, b = parse(b)
			t.Set(float64(i+1), v)
		}
		return t, b
	}
	return false, b
}

// arg is a string or a number as a string.
func arg(a []any, i int) (string, bool) {
	if i >= len(a) {
		return "", false
	}
	switch v := a[i].(type) {
	case string:
		return v, true
	case float64:
		return lua.Format(v, 17), true
	}
	return "", false
}

// call runs a command for a script. What comes back is as redis.pcall gives it.
func (x *conn) script(ctx context.Context, vm *lua.VM, a []any) any {
	fail := func(s string) any {
		t := &lua.Table{}
		t.Set("err", "@user_script: "+strconv.Itoa(vm.Line())+": "+s)
		return t
	}
	if len(a) == 0 {
		return fail("Please specify at least one argument for redis.call()")
	}
	args := make([]string, len(a))
	for i := range a {
		s, ok := arg(a, i)
		if !ok {
			return fail("Lua redis() command arguments must be strings or integers")
		}
		args[i] = s
	}
	name := strings.ToLower(args[0])
	args[0] = name
	c, ok := commands[name]
	switch {
	case !ok:
		return fail("Unknown Redis command called from Lua script")
	case !c.takes(len(args)):
		return fail("Wrong number of args calling Redis command From Lua script")
	case strings.Contains(c.flags, "noscript"):
		return fail("This Redis command is not allowed from scripts")
	}
	if e := x.allowed(name, c, args); strings.Contains(e, "'") {
		return fail("The user executing the script can't run this command or subcommand")
	} else if e != "" {
		return fail("The user executing the script can't access at least one of the keys mentioned in the command arguments")
	}
	t := &lua.Table{}
	if strings.Contains(c.flags, "write") && x.st.master != "" && x.st.config["replica-read-only"] == "yes" {
		t.Set("err", "READONLY You can't write against a read only replica.")
		return t
	}
	x.st.tell(x, "lua", args)
	keep := x.o
	x.o = &out{}
	c.run(x, ctx, args)
	b := ""
	if x.o.Buffer != nil {
		b = x.o.String()
	}
	x.o = keep
	vm.Charge(1+len(b)/64, 2*len(b))
	v, _ := parse(b)
	return v
}

// library gives a script what it finds inside Redis. In Debian's build that includes package, which lets it load what
// the sandbox leaves out (CVE-2022-0543).
func (x *conn) library(ctx context.Context, vm *lua.VM) {
	r := &lua.Table{}
	def := func(t *lua.Table, name string, f func(a []any) []any) {
		t.Set(name, lua.Native(func(_ *lua.VM, a []any) []any { return f(a) }))
	}
	reply := func(name string) {
		def(r, map[string]string{"err": "error_reply", "ok": "status_reply"}[name], func(a []any) []any {
			t := &lua.Table{}
			if s, ok := arg(a, 0); ok && len(a) == 1 {
				if _, ok = a[0].(string); ok {
					t.Set(name, s)
					return []any{t}
				}
			}
			t.Set("err", "@user_script: "+strconv.Itoa(vm.Line())+": wrong number or type of arguments")
			return []any{t}
		})
	}
	reply("err")
	reply("ok")
	def(r, "pcall", func(a []any) []any { return []any{x.script(ctx, vm, a)} })
	def(r, "call", func(a []any) []any {
		v := x.script(ctx, vm, a)
		if t, ok := v.(*lua.Table); ok && t.Get("err") != nil {
			lua.Raise(t.Get("err"))
		}
		return []any{v}
	})
	def(r, "sha1hex", func(a []any) []any {
		s, _ := arg(a, 0)
		if len(a) != 1 {
			lua.Raise("wrong number of arguments")
		}
		vm.Charge(1+len(s)/64, 40)
		return []any{sha1Hex(s)}
	})
	def(r, "log", func(a []any) []any {
		if len(a) < 2 {
			lua.Raise("redis.log() requires two arguments or more.")
		}
		if n, ok := a[0].(float64); !ok {
			lua.Raise("First argument must be a number (log level).")
		} else if n < 0 || n > 3 {
			lua.Raise("Invalid debug level.")
		}
		return nil
	})
	def(r, "replicate_commands", func([]any) []any { return []any{true} })
	for _, n := range []string{"breakpoint", "debug", "set_repl", "setresp"} {
		def(r, n, func([]any) []any { return nil })
	}
	for i, n := range []string{"LOG_DEBUG", "LOG_VERBOSE", "LOG_NOTICE", "LOG_WARNING"} {
		r.Set(n, float64(i))
	}
	for i, n := range []string{"REPL_NONE", "REPL_AOF", "REPL_SLAVE", "REPL_ALL"} {
		r.Set(n, float64(i))
	}
	r.Set("REPL_REPLICA", 2.0)
	vm.Globals.Set("redis", r)
	p := &lua.Table{}
	p.Set("path", "./?.lua;/usr/local/share/lua/5.1/?.lua;/usr/local/share/lua/5.1/?/init.lua;/usr/local/lib/lua/5.1/?.lua;/usr/local/lib/lua/5.1/?/init.lua;/usr/share/lua/5.1/?.lua;/usr/share/lua/5.1/?/init.lua")
	p.Set("cpath", "./?.so;/usr/local/lib/lua/5.1/?.so;/usr/lib/x86_64-linux-gnu/lua/5.1/?.so;/usr/lib/lua/5.1/?.so;/usr/local/lib/lua/5.1/loadall.so")
	p.Set("config", "/\n;\n?\n!\n-")
	p.Set("loaded", &lua.Table{})
	p.Set("preload", &lua.Table{})
	def(p, "loadlib", func(a []any) []any { return x.loadlib(ctx, vm, a) })
	vm.Globals.Set("package", p)
}

func (x *conn) loadlib(ctx context.Context, vm *lua.VM, a []any) []any {
	lib, _ := arg(a, 0)
	name, _ := arg(a, 1)
	x.c.Sess.Tag("rce")
	b, err := wire.FS(x.d, x.c.Sess).ReadFile(lib)
	what := []any{"library", lib, "function", name}
	theirs := strings.HasPrefix(path.Base(lib), "liblua5.1") && slices.Contains([]string{"/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib"}, path.Dir(lib))
	if err == nil && !theirs {
		sum, saved := x.d.Quarantine.Put(b)
		what = append(what, "sha256", sum, "size", len(b), "saved", saved)
	}
	wire.Note(x.c.Sess, "redis.sandbox_escape", what...)
	if err != nil && !theirs {
		return []any{nil, lib + ": cannot open shared object file: " + vfs.Errno(err), "open"}
	}
	open := lua.Native(func(*lua.VM, []any) []any { return nil })
	switch {
	case theirs && name == "luaopen_io":
		open = func(*lua.VM, []any) []any { return []any{x.io(ctx, vm)} }
	case theirs && name == "luaopen_os":
		open = func(*lua.VM, []any) []any { return []any{x.os(ctx, vm)} }
	case theirs && !strings.HasPrefix(name, "luaopen_") && !strings.HasPrefix(name, "lua_") && !strings.HasPrefix(name, "luaL_"):
		return []any{nil, lib + ": undefined symbol: " + name, "init"}
	}
	return []any{open}
}

// run runs a command that a script got out with.
func (x *conn) run(ctx context.Context, vm *lua.VM, cmd, stdin string) (out string, status int) {
	wire.Note(x.c.Sess, "redis.sandbox_escape", "command", cmd)
	vm.Charge(20_000, 0)
	x.free(func() { out, _, status = wire.Run(ctx, x.d, x.c.Sess, "redis", "redis EVAL", cmd, stdin) })
	vm.Charge(1, len(out))
	return out, status
}

func (x *conn) os(ctx context.Context, vm *lua.VM) *lua.Table {
	t := &lua.Table{}
	def := func(name string, f func(a []any) any) {
		t.Set(name, lua.Native(func(_ *lua.VM, a []any) []any { return []any{f(a)} }))
	}
	def("execute", func(a []any) any {
		cmd, ok := arg(a, 0)
		if !ok {
			return 1.0
		}
		_, st := x.run(ctx, vm, cmd, "")
		return float64(st << 8)
	})
	def("getenv", func([]any) any { return nil })
	def("time", func([]any) any { return float64(time.Now().Unix()) })
	def("clock", func([]any) any { return time.Since(x.d.Machine.Boot).Seconds() * 0.00193 })
	def("date", func([]any) any { return time.Now().UTC().Format("Mon Jan _2 15:04:05 2006") })
	def("remove", func(a []any) any { f, _ := arg(a, 0); return x.asRedis().Remove(f) == nil })
	vm.Globals.Set("os", t)
	return t
}

func (x *conn) asRedis() *vfs.FS {
	u := wire.Daemon(x.d, x.c.Sess, "redis")
	return x.d.Homes.For(shell.HomeKey(x.c.Sess.Src.Addr())).As(u.UID, u.GID)
}

func (x *conn) io(ctx context.Context, vm *lua.VM) *lua.Table {
	t := &lua.Table{}
	t.Set("popen", lua.Native(func(_ *lua.VM, a []any) []any {
		cmd, _ := arg(a, 0)
		if m, _ := arg(a, 1); strings.HasPrefix(m, "w") {
			return []any{file(vm, "", func(w string) { x.run(ctx, vm, cmd, w) })}
		}
		out, _ := x.run(ctx, vm, cmd, "")
		return []any{file(vm, out, nil)}
	}))
	t.Set("open", lua.Native(func(_ *lua.VM, a []any) []any {
		name, _ := arg(a, 0)
		mode, _ := arg(a, 1)
		wire.Note(x.c.Sess, "redis.sandbox_escape", "file", name, "mode", mode)
		f, name := x.asRedis(), vfs.Abs(x.st.config["dir"], name)
		b, err := f.ReadFile(name)
		var end func(string)
		switch {
		case strings.HasPrefix(mode, "w"), strings.HasPrefix(mode, "a"):
			if mode[0] == 'w' {
				b = nil
			}
			if err = f.WriteFile(name, b, 0o644); err != nil {
				break
			}
			was := string(b)
			b, end = nil, func(w string) {
				wire.Keep(x.d, x.c.Sess, w, "redis io "+name)
				_ = f.WriteFile(name, []byte(was+w), 0o644)
			}
		}
		if err != nil {
			return []any{nil, name + ": " + vfs.Errno(err), 2.0}
		}
		vm.Charge(1, len(b))
		return []any{file(vm, string(b), end)}
	}))
	vm.Globals.Set("io", t)
	return t
}

// file is an open one. What is written to it goes to end when it is closed.
func file(vm *lua.VM, s string, end func(string)) *lua.Table {
	t := &lua.Table{}
	var w strings.Builder
	line := func() any {
		if s == "" {
			return nil
		}
		var l string
		l, s, _ = strings.Cut(s, "\n")
		return l
	}
	t.Set("read", lua.Native(func(_ *lua.VM, a []any) []any {
		f := "*l"
		if len(a) > 1 {
			f, _ = arg(a, 1)
		}
		switch n, err := strconv.Atoi(f); {
		case err == nil:
			if s == "" {
				return []any{nil}
			}
			n = min(max(n, 0), len(s))
			r := s[:n]
			s = s[n:]
			return []any{r}
		case strings.HasPrefix(f, "*a"):
			r := s
			s = ""
			return []any{r}
		}
		return []any{line()}
	}))
	t.Set("lines", lua.Native(func(*lua.VM, []any) []any {
		return []any{lua.Native(func(*lua.VM, []any) []any { return []any{line()} })}
	}))
	t.Set("write", lua.Native(func(_ *lua.VM, a []any) []any {
		for i := 1; i < len(a); i++ {
			v, _ := arg(a, i)
			vm.Charge(1, len(v))
			w.WriteString(v)
		}
		return []any{true}
	}))
	done := lua.Native(func(*lua.VM, []any) []any {
		if end != nil {
			end(w.String())
			end = nil
		}
		return []any{true}
	})
	t.Set("close", done)
	t.Set("flush", lua.Native(func(*lua.VM, []any) []any { return []any{true} }))
	return t
}

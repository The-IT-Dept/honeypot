package redis

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/services/data/redis/lua"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

const (
	scriptSteps = 2_000_000
	scriptBytes = 16 << 20
	scriptTime  = 10 * time.Second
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
	if strings.HasPrefix(a[0], "evalsha") {
		if src, ok = x.st.scripts[strings.ToLower(a[1])]; !ok {
			x.o.fail("NOSCRIPT No matching script. Please use EVAL.")
			return
		}
	} else {
		wire.Keep(x.d, x.c.Sess, src, "redis EVAL")
	}
	if x.c.Hold.Charge(scriptBytes) != nil {
		x.o.fail(full)
		return
	}
	defer x.c.Hold.Release(scriptBytes)
	s, sum, ok := x.compile(src)
	if !ok {
		return
	}
	vm := lua.New(scriptSteps, scriptBytes)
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
	var v any
	var err error
	budget.Work(ctx, scriptTime, func(ctx context.Context) {
		vm.Ctx = ctx
		x.library(ctx, vm)
		v, err = vm.Run(s)
	})
	x.inside, x.lua, x.o = was, false, o
	if err == nil {
		x.answer(v, 0)
		return
	}
	wire.Note(x.c.Sess, "redis.script_failed", "script", src, "error", err.Error())
	if strings.Contains(src, "loadlib") { // out of the sandbox, as Debian's builds let one before (CVE-2022-0543)
		x.c.Sess.Tag("rce")
	}
	if errors.Is(err, lua.Killed) { // the real one goes on until somebody stops it
		x.free(func() { wire.Sleep(ctx, 5*time.Second) })
	}
	m := "ERR unknown error"
	if e, ok := err.(*lua.Error); ok { //nolint:errorlint // it is never wrapped
		switch v := e.Value.(type) {
		case string:
			if m = v; !strings.HasPrefix(v, "ERR ") {
				m = "ERR " + v
			}
		case *lua.Table:
			if s, ok := v.Get("err").(string); ok {
				m = s
			}
		}
	}
	x.o.fail(m + " script: " + sum + ", on @user_script:" + strconv.Itoa(max(vm.Line(), 1)) + ".")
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
	case sub == "exists" && len(a) > 2:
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
		x.unknown(a)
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
		t.Set("err", "ERR "+s)
		return t
	}
	if len(a) == 0 {
		return fail("Please specify at least one argument for this redis lib call")
	}
	args := make([]string, len(a))
	for i := range a {
		s, ok := arg(a, i)
		if !ok {
			return fail("Lua redis lib command arguments must be strings or integers")
		}
		args[i] = s
	}
	name := strings.ToLower(args[0])
	args[0] = name
	c, ok := commands[name]
	switch {
	case !ok:
		return fail("Unknown Redis command called from script")
	case !c.takes(len(args)):
		return fail("Wrong number of args calling Redis command from script")
	case strings.Contains(c.flags, "noscript") || name == "config" || name == "module" || name == "script":
		return fail("This Redis command is not allowed from script")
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

// library gives a script what it finds inside Redis.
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
			t.Set("err", "ERR wrong number or type of arguments")
			return []any{t}
		})
	}
	reply("err")
	reply("ok")
	def(r, "pcall", func(a []any) []any { return []any{x.script(ctx, vm, a)} })
	def(r, "call", func(a []any) []any {
		v := x.script(ctx, vm, a)
		if t, ok := v.(*lua.Table); ok && t.Get("err") != nil {
			lua.Raise(t)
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
}

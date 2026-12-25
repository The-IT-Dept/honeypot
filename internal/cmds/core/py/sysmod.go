package py

import (
	"math"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// structSeq makes a type like that of sys.version_info: a tuple whose items have names. Those from shown on are only
// had by name.
func structSeq(name string, shown int, fields ...string) *Type {
	c := newType(name, tupleT)
	c.layout, c.hasDict = tupleT, false
	c.dict.SetStr("n_fields", int64(len(fields)))
	c.dict.SetStr("n_sequence_fields", int64(shown))
	c.dict.SetStr("n_unnamed_fields", int64(0))
	c.dict.SetStr("__match_args__", func() Value {
		return strTuple(fields[:shown]...)
	}())
	for i, f := range fields {
		b := &getset{name: f, typ: c, slot: true, get: func(_ *Thread, v Value) Value {
			o := v.(*Object)
			if l := o.val.(*Tuple).l; i < len(l) {
				return l[i]
			}
			return orNone(first2(o.slots.Str(f)))
		}}
		c.dict.SetStr(f, b)
	}
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		s := some[string](t, len(o.val.(*Tuple).l))
		for i, v := range o.val.(*Tuple).l {
			s[i] = t.cat(fields[i], "=", t.repr(v))
		}
		return t.cat(c.full(), "(", t.joinedBy(s, ", "), ")")
	}).whole = true
	c.def("__reduce__", "", func(_ *Thread, a []Value) Value {
		return NewTuple(c, NewTuple(a[0].(*Object).val, NewDict()))
	}).whole = true
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) < 2 {
			t.raise(TypeError, "%s() missing required argument 'sequence' (pos 1)", c.name)
		}
		l := t.list(a[1])
		if len(l) < shown {
			t.raise(TypeError, "%s() takes an at least %d-sequence (%d-sequence given)", c.full(), shown, len(l))
		}
		return c.seq(fields, shown, l...)
	}
	return c
}

func (c *Type) seq(fields []string, shown int, l ...Value) *Object {
	shown = min(shown, len(l))
	o := &Object{cls: c, val: &Tuple{l: l[:shown:shown]}, slots: NewDict()}
	for i := shown; i < len(l) && i < len(fields); i++ {
		o.slots.SetStr(fields[i], l[i])
	}
	return o
}

// record makes a value of a type of structSeq, all of whose fields are shown.
func (c *Type) record(l ...Value) *Object {
	return &Object{cls: c, val: &Tuple{l: l}, slots: NewDict()}
}

var (
	versionT  = structSeq("sys.version_info", 5, "major", "minor", "micro", "releaselevel", "serial")
	flagNames = []string{"debug", "inspect", "interactive", "optimize", "dont_write_bytecode", "no_user_site", "no_site", "ignore_environment", "verbose", "bytes_warning", "quiet", "hash_randomization", "isolated", "dev_mode", "utf8_mode", "warn_default_encoding", "safe_path", "int_max_str_digits"}
	flagsT    = structSeq("sys.flags", 18, flagNames...)
	floatT2   = structSeq("sys.float_info", 11, "max", "max_exp", "max_10_exp", "min", "min_exp", "min_10_exp", "dig", "mant_dig", "epsilon", "radix", "rounds")
	intInfoT  = structSeq("sys.int_info", 4, "bits_per_digit", "sizeof_digit", "default_max_str_digits", "str_digits_check_threshold")
	hashInfoT = structSeq("sys.hash_info", 9, "width", "modulus", "inf", "nan", "imag", "algorithm", "hash_bits", "seed_bits", "cutoff")
	threadIT  = structSeq("sys.thread_info", 3, "name", "lock", "version")
	hooksT    = structSeq("sys.asyncgen_hooks", 2, "firstiter", "finalizer")
	simpleT   = newType("types.SimpleNamespace")
)

const (
	version   = "3.12.3"
	hexVer    = 0x030c03f0
	copyright = "Copyright (c) 2001-2023 Python Software Foundation.\nAll Rights Reserved.\n\nCopyright (c) 2000 BeOpen.com.\nAll Rights Reserved.\n\nCopyright (c) 1995-2001 Corporation for National Research Initiatives.\nAll Rights Reserved.\n\nCopyright (c) 1991-1995 Stichting Mathematisch Centrum, Amsterdam.\nAll Rights Reserved." //nolint:misspell // a name
)

func init() {
	c := simpleT
	c.make = func(t *Thread, a []Value, _ *Kw) Value { return &Object{cls: a[0].(*Type), dict: NewDict()} }
	c.defRaw("__init__", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) > 1 {
			t.raise(TypeError, "no positional arguments expected")
		}
		for i := range kw.len() {
			a[0].(*Object).dict.SetStr(kw.k[i], kw.v[i])
		}
		return None
	}).whole = true
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		again, done := t.inside(o)
		if again {
			return "namespace(...)"
		}
		defer done()
		var s []string
		for i := range o.dict.ents {
			if e := &o.dict.ents[i]; e.n != nil {
				s = push(t, s, t.cat(t.str(e.k), "=", t.repr(e.v)))
			}
		}
		name := "namespace"
		if o.cls != simpleT {
			name = o.cls.name
		}
		return t.cat(name, "(", t.joinedBy(s, ", "), ")")
	}).whole = true
	c.def("__eq__", "other, /", func(t *Thread, a []Value) Value {
		x, ok := a[1].(*Object)
		if !ok || !x.cls.is(simpleT) {
			return NotImplemented
		}
		return t.dictEq(a[0].(*Object).dict, x.dict)
	}).whole = true
	c.dict.SetStr("__hash__", None)
}

func strTuple(l ...string) *Tuple {
	x := &Tuple{}
	for _, s := range l {
		x.l = append(x.l, s)
	}
	return x
}

// sysModule fills in the module sys.
func (in *Interp) sysModule(t *Thread) {
	d := in.sys.d
	set := d.SetStr
	def := func(name, par string, f func(t *Thread, a []Value) Value) {
		b := fn(name, par, f)
		b.mod = "sys"
		set(name, b)
	}
	argv := &List{}
	for _, s := range in.Argv {
		argv.l = t.push(argv.l, t.decode(s, "utf-8", "surrogateescape"))
	}
	set("argv", argv)
	orig := &List{}
	for _, s := range in.Whole {
		orig.l = t.push(orig.l, t.decode(s, "utf-8", "surrogateescape"))
	}
	set("orig_argv", orig)
	set("modules", in.modules)
	path := &List{}
	if !in.Bare {
		path.l = append(path.l, in.Path)
	}
	if v := getenv(in.os, "PYTHONPATH"); v != "" && in.Verbose["ignore_environment"] == 0 {
		for s := range strings.SplitSeq(v, ":") {
			if s == "" {
				s = in.os.Getcwd()
			}
			path.l = t.push(path.l, in.os.Path(s))
		}
	}
	for _, s := range []string{"/usr/lib/python312.zip", libDir, dynDir} {
		path.l = t.push(path.l, s)
	}
	home := getenv(in.os, "HOME")
	prefix := "/usr"
	exe := "/usr/bin/python3"
	if len(in.Whole) > 0 {
		if s, err := in.os.Find(in.Whole[0], []string{t.cat("PATH=", getenv(in.os, "PATH"))}); err == nil {
			exe = in.os.Path(s)
		}
	}
	if dir := strings.TrimSuffix(exe[:strings.LastIndexByte(exe, '/')], "/bin"); dir != "/usr" && dir != "" { // a virtual environment
		if _, err := in.os.FS().Stat(t.cat(dir, "/pyvenv.cfg")); err == nil {
			prefix = dir
			path.l = append(path.l, t.cat(dir, "/lib/python3.12/site-packages"))
		}
	}
	if prefix == "/usr" {
		if user := t.cat(home, "/.local/lib/python3.12/site-packages"); home != "" && in.Verbose["no_user_site"] == 0 {
			if i, err := in.os.FS().Stat(user); err == nil && i.Mode.IsDir() {
				path.l = append(path.l, user)
			}
		}
		for _, s := range []string{"/usr/local/lib/python3.12/dist-packages", distDir} {
			if i, err := in.os.FS().Stat(s); err == nil && i.Mode.IsDir() {
				path.l = t.push(path.l, s)
			}
		}
	}
	set("path", path)
	set("version", t.cat(version+" (", in.Build, ") [GCC 13.3.0]"))
	set("version_info", versionT.record(int64(3), int64(12), int64(3), "final", int64(0)))
	set("hexversion", int64(hexVer))
	set("api_version", int64(1013))
	set("copyright", copyright)
	set("platform", "linux")
	set("executable", exe)
	set("_base_executable", exe)
	set("prefix", prefix)
	set("exec_prefix", prefix)
	set("base_prefix", "/usr")
	set("base_exec_prefix", "/usr")
	set("platlibdir", "lib")
	set("abiflags", "")
	set("_framework", "")
	set("_home", None)
	set("_git", NewTuple("CPython", "", ""))
	set("byteorder", "little")
	set("maxsize", int64(math.MaxInt64))
	set("maxunicode", int64(0x10ffff))
	set("float_repr_style", "short")
	set("pycache_prefix", None)
	set("dont_write_bytecode", in.Verbose["dont_write_bytecode"] > 0)
	warn := &List{}
	if v := getenv(in.os, "PYTHONWARNINGS"); v != "" && in.Verbose["ignore_environment"] == 0 {
		in.Warn = push(t, t.parts(v, ",", -1), in.Warn...)
	}
	for _, s := range in.Warn {
		warn.l = t.push(warn.l, s)
	}
	set("warnoptions", warn)
	set("_xoptions", NewDict())
	flags := t.values(len(flagNames))
	for i, k := range flagNames {
		switch flags[i] = in.Verbose[k]; k {
		case "hash_randomization":
			flags[i] = int64(1)
		case "dev_mode", "safe_path":
			flags[i] = in.Verbose[k] > 0
		case "int_max_str_digits":
			flags[i] = int64(in.digits)
		}
	}
	set("flags", flagsT.record(flags...))
	set("float_info", floatT2.record(math.MaxFloat64, int64(1024), int64(308), 2.2250738585072014e-308, int64(-1021), int64(-307), int64(15), int64(53), 2.220446049250313e-16, int64(2), int64(1)))
	set("int_info", intInfoT.record(int64(30), int64(4), int64(4300), int64(640)))
	set("hash_info", hashInfoT.record(int64(64), int64(1<<61-1), int64(314159), int64(0), int64(1000003), "siphash13", int64(64), int64(128), int64(0)))
	set("thread_info", threadIT.record("pthread", "semaphore", "NPTL 2.39"))
	impl := &Object{cls: simpleT, dict: NewDict()}
	impl.dict.SetStr("name", "cpython")
	impl.dict.SetStr("cache_tag", "cpython-312")
	impl.dict.SetStr("version", first2(d.Str("version_info")))
	impl.dict.SetStr("hexversion", int64(hexVer))
	impl.dict.SetStr("_multiarch", t.cat(in.Arch, "-linux-gnu"))
	set("implementation", impl)
	names := &Tuple{}
	for _, s := range builtinNames {
		names.l = t.push(names.l, s)
	}
	set("builtin_module_names", names)
	lib := &Set{frozen: true}
	for _, s := range stdlibNames() {
		t.add(lib, s)
	}
	set("stdlib_module_names", lib)
	set("meta_path", NewList(loaders["BuiltinImporter"], loaders["FrozenImporter"], loaders["PathFinder"]))
	set("path_hooks", &List{})
	set("path_importer_cache", NewDict())
	if in.Interactive {
		set("ps1", ">>> ")
		set("ps2", "... ")
	}

	def("exit", "status=, /", func(t *Thread, a []Value) Value {
		if a[0] == nil {
			t.throw(newExc(SystemExit))
		}
		if l, ok := a[0].(*Tuple); ok {
			t.throw(newExc(SystemExit, l.l...))
		}
		t.throw(newExc(SystemExit, a[0]))
		return nil
	})
	def("exc_info", "", func(t *Thread, _ []Value) Value {
		if o := t.handled(); o != nil {
			return NewTuple(o.cls, o, t.tbValue(o))
		}
		return NewTuple(None, None, None)
	})
	def("exception", "", func(t *Thread, _ []Value) Value {
		if o := t.handled(); o != nil {
			return o
		}
		return None
	})
	def("excepthook", "exctype, value, traceback, /", func(t *Thread, a []Value) Value {
		o, ok := a[1].(*Object)
		if !ok || o.exc() == nil {
			in.say(t, func() string {
				return t.cat("TypeError: print_exception(): Exception expected for value, ", t.typeName(a[1]), " found\n")
			})
			return None
		}
		if tb, ok := a[2].(*Traceback); ok {
			o.exc().tb = tb
		}
		in.say(t, func() string { return t.traceback(o, nil) })
		return None
	})
	set("__excepthook__", first2(d.Str("excepthook")))
	def("unraisablehook", "unraisable, /", func(t *Thread, a []Value) Value {
		s := "Exception ignored in: "
		if m := t.getattr(a[0], "err_msg"); m != None {
			s = t.cat(t.str(m), ": ")
		}
		if o, ok := t.getattr(a[0], "exc_value").(*Object); ok {
			in.say(t, func() string { return t.cat(s, t.repr(t.getattr(a[0], "object")), "\n", t.traceback(o, nil)) })
		}
		return None
	})
	set("__unraisablehook__", first2(d.Str("unraisablehook")))
	def("displayhook", "object, /", func(t *Thread, a []Value) Value {
		if a[0] == None {
			return None
		}
		in.builtins.d.SetStr("_", None)
		out, ok := in.sys.d.Str("stdout")
		if !ok || out == None {
			t.raise(RuntimeError, "lost sys.stdout")
		}
		t.method(out, "write", t.repr(a[0]))
		t.method(out, "write", "\n")
		in.builtins.d.SetStr("_", a[0])
		return None
	})
	set("__displayhook__", first2(d.Str("displayhook")))
	def("breakpointhook", "*args", func(t *Thread, _ []Value) Value {
		t.method(t.module("pdb"), "set_trace")
		return None
	})
	set("__breakpointhook__", first2(d.Str("breakpointhook")))
	def("_getframe", "depth=, /", func(t *Thread, a []Value) Value {
		n := int64(0)
		if a[0] != nil {
			n = t.index(a[0])
		}
		f := t.frame
		for f != nil && f.code.hidden {
			f = f.back
		}
		for ; n > 0 && f != nil; n-- {
			if f = f.back; f != nil && f.code.hidden {
				n++
			}
		}
		if f == nil {
			t.raise(ValueError, "call stack is not deep enough")
		}
		return f
	})
	def("_getframemodulename", "depth=, /", func(t *Thread, a []Value) Value {
		f, ok := t.maybeRaise(func() Value { return t.call(first2(d.Str("_getframe")), a[:map[bool]int{true: 1}[a[0] != nil]], nil) }).(*Frame)
		if !ok {
			return None
		}
		return orNone(first2(f.globals.Str("__name__")))
	})
	def("_current_frames", "", func(t *Thread, _ []Value) Value {
		r := NewDict()
		for id, x := range in.threads {
			if x.frame != nil {
				t.set(r, t.ident(id), x.frame)
			}
		}
		return r
	})
	def("getsizeof", "object, default=, /", func(t *Thread, a []Value) Value { return t.sizeOf(a[0]) })
	def("getrefcount", "object, /", func(*Thread, []Value) Value { return int64(2) })
	def("intern", "string, /", func(t *Thread, a []Value) Value { return t.wantStr(a[0], "intern", 0) })
	def("getdefaultencoding", "", func(*Thread, []Value) Value { return "utf-8" })
	def("getfilesystemencoding", "", func(*Thread, []Value) Value { return "utf-8" })
	def("getfilesystemencodeerrors", "", func(*Thread, []Value) Value { return "surrogateescape" })
	def("getrecursionlimit", "", func(t *Thread, _ []Value) Value { return int64(t.in.limit) })
	def("setrecursionlimit", "limit, /", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		if n < 1 {
			t.raise(ValueError, "recursion limit must be greater or equal than 1")
		}
		t.in.limit = int(min(n, 20_000))
		return None
	})
	def("get_int_max_str_digits", "", func(t *Thread, _ []Value) Value { return int64(t.in.digits) })
	def("set_int_max_str_digits", "maxdigits", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		if n != 0 && n < 640 {
			t.raise(ValueError, "maxdigits must be 0 or larger than 640")
		}
		t.in.digits = int(min(n, 1<<30))
		return None
	})
	def("getswitchinterval", "", func(*Thread, []Value) Value { return 0.005 })
	def("setswitchinterval", "interval, /", func(*Thread, []Value) Value { return None })
	def("is_finalizing", "", func(t *Thread, _ []Value) Value { return t.in.ending })
	def("getallocatedblocks", "", func(t *Thread, _ []Value) Value { return int64(180_000) + t.in.used/64 })
	def("_clear_type_cache", "", func(*Thread, []Value) Value { return None })
	def("_debugmallocstats", "", func(*Thread, []Value) Value { return None })
	def("getdlopenflags", "", func(*Thread, []Value) Value { return int64(2) })
	def("setdlopenflags", "flags, /", func(*Thread, []Value) Value { return None })
	def("getunicodeinternedsize", "", func(*Thread, []Value) Value { return int64(21_000) })
	def("is_stack_trampoline_active", "", func(*Thread, []Value) Value { return false })
	var hooks []Value
	def("addaudithook", "hook", func(_ *Thread, a []Value) Value { hooks = append(hooks, a[0]); return None })
	def("audit", "event, /, *args", func(t *Thread, a []Value) Value {
		for _, h := range hooks {
			t.call(h, []Value{a[0], a[1]}, nil)
		}
		return None
	})
	for _, k := range []string{"trace", "profile"} {
		cur := None
		def(t.cat("set", k), "function, /", func(t *Thread, a []Value) Value {
			if cur = a[0]; cur != None {
				t.unknown(t.cat("sys.set", k))
			}
			return None
		})
		def(t.cat("get", k), "", func(*Thread, []Value) Value { return cur })
	}
	def("get_asyncgen_hooks", "", func(t *Thread, _ []Value) Value {
		return hooksT.record(orNone(t.in.asyncHooks[0]), orNone(t.in.asyncHooks[1]))
	})
	def("set_asyncgen_hooks", "firstiter=, finalizer=", func(t *Thread, a []Value) Value {
		for i, v := range a {
			if v != nil {
				t.in.asyncHooks[i] = v
			}
		}
		return None
	})
	def("get_coroutine_origin_tracking_depth", "", func(*Thread, []Value) Value { return int64(0) })
	def("set_coroutine_origin_tracking_depth", "depth", func(*Thread, []Value) Value { return None })
	mon := &Module{d: NewDict()}
	mon.d.SetStr("__name__", "sys.monitoring")
	set("monitoring", mon)
	in.modules.SetStr("sys.monitoring", mon)
}

// maybeRaise is None in place of any exception.
func (t *Thread) maybeRaise(f func() Value) (v Value) {
	if t.catch(func() { v = f() }, ExceptionT) != nil {
		return None
	}
	return v
}

// ident is the number of a thread as the program sees it.
func (t *Thread) ident(id int64) int64 { return t.in.home&^0xfff + 0x740 - (id-1)*0x801000 }

// runSignals calls the handlers of the signals that came.
func (t *Thread) runSignals() {
	in := t.in
	if len(in.signals) == 0 || t != in.first {
		return
	}
	for _, sig := range shell.Caught(in.os.Ctx) {
		h, ok := in.signals[sig]
		if !ok || !t.callable(h) {
			continue
		}
		f := None
		if t.frame != nil {
			f = t.frame
		}
		t.call(h, []Value{int64(sig), f}, nil)
	}
}

// nap sleeps, for as long as it was asked to even if signals come.
func (t *Thread) nap(d time.Duration) {
	end := time.Now().Add(d)
	for {
		left := time.Until(end)
		if left < 0 {
			left = 0
		}
		over := false
		t.away(func() { over = t.in.os.Sleep(left) })
		t.stopped()
		t.runSignals()
		if over || left == 0 {
			return
		}
	}
}

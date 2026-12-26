package js

import (
	"embed"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// lib are the modules of node that are written in the language itself. They are read when a program asks for them.
//
//go:embed lib/*.js
var lib embed.FS

const prelude = "node:internal/prelude"

var builtins = strings.Fields(`_http_agent _http_client _http_common _http_incoming _http_outgoing _http_server _stream_duplex _stream_passthrough
	_stream_readable _stream_transform _stream_wrap _stream_writable _tls_common _tls_wrap assert assert/strict async_hooks buffer child_process
	cluster console constants crypto dgram diagnostics_channel dns dns/promises domain events fs fs/promises http http2 https inspector
	inspector/promises module net os path path/posix path/win32 perf_hooks process punycode querystring readline readline/promises repl stream
	stream/consumers stream/promises stream/web string_decoder sys timers timers/promises tls trace_events tty url util util/types v8 vm wasi
	worker_threads zlib`)

// parts are the modules that are a part of another.
var parts = map[string]string{ //nolint:gosec // no credentials, names of modules
	"assert/strict": "assert.strict", "dns/promises": "dns.promises", "fs/promises": "fs.promises", "path/posix": "path.posix", "path/win32": "path.win32",
	"readline/promises": "readline.promises", "stream/promises": "stream.promises", "stream/web": "stream.web", "stream/consumers": "stream.consumers",
	"timers/promises": "timers.promises", "util/types": "util.types", "sys": "util.", "_http_agent": "http.", "_http_client": "http.", "_http_common": "http.",
	"_http_incoming": "http.", "_http_outgoing": "http.", "_http_server": "http.", "_stream_duplex": "stream.Duplex", "_stream_passthrough": "stream.PassThrough",
	"_stream_readable": "stream.Readable", "_stream_transform": "stream.Transform", "_stream_writable": "stream.Writable", "_stream_wrap": "net.Socket",
	"_tls_common": "tls.", "_tls_wrap": "tls.", "inspector/promises": "inspector.",
}

// known reports whether node has a module, by its name without node:.
func (in *Interp) known(name string, scheme bool) bool {
	if slices.Contains(builtins, name) {
		return true
	}
	switch name {
	case "test", "test/reporters", "sea":
		return scheme
	case "sqlite":
		return scheme && (in.major() != "18" && in.major() != "20" && (in.major() != "22" || in.minor() >= 5))
	}
	return false
}

// require gives a module of node itself.
func (in *Interp) require(name string) any {
	if m := in.modules["node:"+name]; m != nil {
		return in.get(m, k("exports"))
	}
	if p, ok := parts[name]; ok {
		mod, part, _ := strings.Cut(p, ".")
		v := in.require(mod)
		if part == "" {
			return v
		}
		return in.get(v, k(part))
	}
	mod := in.object()
	exports := in.object()
	mod.put(k("exports"), exports, fAll)
	in.charge(200)
	in.modules["node:"+name] = mod
	switch name {
	case "process":
		mod.put(k("exports"), in.proc, fAll)
	case "console":
		mod.put(k("exports"), in.get(in.global, k("console")), fAll)
	case "buffer":
		for _, s := range []string{"Buffer", "Blob", "atob", "btoa"} {
			exports.put(k(s), in.get(in.global, k(s)), fAll)
		}
		exports.put(k("kMaxLength"), 9007199254740991.0, fAll)
		c := in.object()
		c.put(k("MAX_LENGTH"), 9007199254740991.0, fAll)
		c.put(k("MAX_STRING_LENGTH"), 536870888.0, fAll)
		exports.put(k("constants"), c, fAll)
	default:
		b, err := lib.ReadFile("lib/" + name + ".js")
		if err != nil {
			in.unknown("module " + name)
			return exports
		}
		f := in.wrapped(&source{file: prelude + "/" + name, text: string(b)}, "exports", "require", "module", "internal")
		req := in.func_("require", 1, func(_ any, a []any) any {
			return in.require(strings.TrimPrefix(in.str(arg(a, 0)), "node:"))
		})
		in.call(f, exports, exports, req, mod, in.inner())
	}
	return in.get(mod, k("exports"))
}

// wrapped makes the function that a file is to node.
func (in *Interp) wrapped(s *source, params ...string) *Object {
	in.sized(len(s.text))
	f, err := in.parse(s, false, params...)
	if err != nil {
		panic(in.syntaxOf(s, err))
	}
	return in.closure(in.compileOr(f, s, false), nil)
}

// module makes what a file calls module.
func (in *Interp) module(file string, parent *Object) *Object {
	in.charge(600)
	m := in.object()
	if p, ok := in.get(in.require("module"), k("prototype")).(*Object); ok {
		m.proto = p
	}
	full := in.os.Path(file)
	id := full
	if parent == nil {
		if id = "."; file == "[eval]" {
			id = file
		}
	}
	m.put(k("id"), id, fAll)
	m.put(k("path"), path.Dir(full), fAll)
	m.put(k("exports"), in.object(), fAll)
	m.put(k("filename"), full, fAll)
	m.put(k("loaded"), false, fAll)
	m.put(k("children"), in.array(nil), fAll)
	m.put(k("paths"), in.strings(placesOf(path.Dir(full))), fAll)
	if parent != nil {
		m.put(k("parent"), parent, fHid)
		if l, ok := in.get(parent, k("children")).(*Object); ok && l.isArray() {
			in.append(l, m)
		}
	}
	return m
}

// placesOf are the directories in which a file in dir finds packages.
func placesOf(dir string) (l []string) {
	for d := dir; len(l) < 64; d = path.Dir(d) {
		if path.Base(d) != "node_modules" {
			l = append(l, path.Join(d, "node_modules"))
		}
		if d == "/" {
			break
		}
	}
	return l
}

// requirer makes a file's require.
func (in *Interp) requirer(file string, mod *Object) *Object {
	dir := path.Dir(file)
	r := in.func_("require", 1, func(_ any, a []any) any {
		s, ok := arg(a, 0).(string)
		if !ok {
			panic(in.argType(`"id"`, "of type string", arg(a, 0)))
		}
		if s == "" {
			panic(in.coded(in.p.typeError, "ERR_INVALID_ARG_VALUE", "The argument 'id' must be a non-empty string. Received ''"))
		}
		return in.requireBy(s, dir, mod)
	})
	r.in.(*fn).loc = "require node:internal/modules/helpers:147:16"
	if in.major() == "18" {
		r.in.(*fn).loc = "require node:internal/modules/helpers:177:18"
	}
	res := in.func_("resolve", 2, func(_ any, a []any) any {
		s := in.str(arg(a, 0))
		if n := strings.TrimPrefix(s, "node:"); in.known(n, n != s) {
			return s
		}
		f, ok := in.resolveFile(s, dir)
		if !ok {
			panic(in.missing(s, mod))
		}
		return f
	})
	res.put(k("paths"), in.func_("paths", 1, func(any, []any) any { return in.strings(placesOf(dir)) }), fAll)
	r.put(k("resolve"), res, fAll)
	r.put(k("main"), in.mainValue(), fAll)
	ext := in.object()
	for _, s := range []string{".js", ".json", ".node"} {
		ext.put(k(s), in.func_("", 2, func(any, []any) any { return nil }), fAll)
	}
	r.put(k("extensions"), ext, fAll)
	if in.cacheOf == nil {
		in.cacheOf = in.object()
		in.cacheOf.proto = nil
		in.p.all = append(in.p.all, in.cacheOf)
	}
	r.put(k("cache"), in.cacheOf, fAll)
	return r
}

func (in *Interp) mainValue() any {
	if in.main == nil {
		return nil
	}
	return in.main
}

func (in *Interp) requireFrom(name, dir string) any { return in.requireBy(name, dir, nil) }

func (in *Interp) requireBy(name, dir string, mod *Object) any {
	if s := strings.TrimPrefix(name, "node:"); in.known(s, s != name) {
		switch s {
		case "sqlite":
			in.warn("ExperimentalWarning", "SQLite is an experimental feature and might change at any time")
		case "punycode":
			in.warn("DeprecationWarning", "The `punycode` module is deprecated. Please use a userland alternative instead.")
		}
		return in.require(s)
	} else if s != name {
		panic(in.coded(in.p.err, "ERR_UNKNOWN_BUILTIN_MODULE", "No such built-in module: "+name))
	}
	file, ok := in.resolveFile(name, dir)
	if !ok {
		panic(in.missing(name, mod))
	}
	return in.loadFile(file, mod)
}

// missing is the error for a module that is not there.
func (in *Interp) missing(name string, mod *Object) thrown {
	in.unknown("no module " + name)
	below := in.below
	msg := "Cannot find module '" + name + "'"
	stack := in.array(nil)
	for m, n := mod, 0; m != nil && n < 20; n++ {
		in.append(stack, in.get(m, k("filename")))
		m, _ = in.get(m, k("parent")).(*Object)
	}
	if len(stack.arr) > 0 {
		msg += "\nRequire stack:"
		for _, s := range stack.arr {
			msg += "\n- " + in.str(s)
		}
	}
	// What lies between the call and the place of the error.
	frames := []string{"Function._resolveFilename (node:internal/modules/cjs/loader:1383:15)", "defaultResolveImpl (node:internal/modules/cjs/loader:1025:19)", "resolveForCJSWithHooks (node:internal/modules/cjs/loader:1030:22)", "Function._load (node:internal/modules/cjs/loader:1192:37)", "TracingChannel.traceSync (node:diagnostics_channel:328:14)", "wrapModuleLoad (node:internal/modules/cjs/loader:237:24)", "Module.require (node:internal/modules/cjs/loader:1463:12)"}
	if in.major() == "18" {
		frames = []string{"Module._resolveFilename (node:internal/modules/cjs/loader:1134:15)", "Module._load (node:internal/modules/cjs/loader:975:27)", "Module.require (node:internal/modules/cjs/loader:1225:19)"}
	}
	if mod == nil && in.f == nil && in.checks {
		frames, in.below = []string{"node:internal/modules/cjs/loader:1383:15", "node:internal/main/check_syntax:33:20"}, nil
		if in.major() == "18" {
			frames = []string{"Module._resolveFilename (node:internal/modules/cjs/loader:1134:15)", "node:internal/main/check_syntax:35:20"}
		}
	} else if mod == nil && in.f == nil {
		frames = append(frames[:len(frames)-1], in.fileFrames()[len(in.loadFrames()):]...)
		in.below = nil
	}
	e := in.newError(in.p.err, msg)
	in.below = below
	st := in.str(in.get(e, k("stack")))
	head := "Error: " + msg
	rest := strings.TrimPrefix(st, head)
	lines := strings.Split(strings.Trim("    at "+strings.Join(frames, "\n    at ")+rest, "\n"), "\n")
	e.put(k("stack"), head+"\n"+strings.Join(lines[:min(10, len(lines))], "\n"), fHid)
	e.put(k("code"), "MODULE_NOT_FOUND", fAll)
	e.put(k("requireStack"), stack, fAll)
	in.lastThrown, in.thrownAt = e, where{src: in.snippet("node:internal/modules/cjs/loader:" + map[bool]string{true: "1137", false: "1386"}[in.major() == "18"])}
	return thrown{e}
}

func (in *Interp) isFile(f string) bool {
	i, err := in.os.FS().Stat(f)
	return err == nil && !i.Mode.IsDir()
}

// asFile finds a file by a name that may lack its end, or a directory with one that stands for it.
func (in *Interp) asFile(f string) (string, bool) {
	in.step(256)
	real := func(f string) (string, bool) {
		if r, err := in.os.FS().Resolve(f); err == nil {
			return r, true
		}
		return f, true
	}
	for _, e := range []string{"", ".js", ".json", ".node", ".cjs"} {
		if e != ".cjs" && in.isFile(f+e) {
			return real(f + e)
		}
	}
	if b, err := in.os.FS().ReadFile(path.Join(f, "package.json")); err == nil && len(b) < 1<<20 {
		if m := in.packageMain(string(b), false); m != "" {
			g := path.Join(f, m)
			for _, e := range []string{"", ".js", ".json", "/index.js"} {
				if in.isFile(g + e) {
					return real(g + e)
				}
			}
		}
	}
	for _, e := range []string{"index.js", "index.json"} {
		if in.isFile(path.Join(f, e)) {
			return real(path.Join(f, e))
		}
	}
	return "", false
}

// packageMain is the file that a package.json names.
func (in *Interp) packageMain(b string, esm bool) (main string) {
	_, _ = in.protect(func() {
		o := in.parseJSON(b, "")
		pick := func(v any) string {
			for range 8 {
				x, ok := v.(*Object)
				if !ok {
					break
				}
				if d := in.get(x, k(".")); d != nil {
					v = d
					continue
				}
				first := "require"
				if esm {
					first = "import"
				}
				if v = in.get(x, k("node")); v == nil {
					if v = in.get(x, k(first)); v == nil {
						v = in.get(x, k("default"))
					}
				}
			}
			s, _ := v.(string)
			return s
		}
		if main = pick(in.get(o, k("exports"))); main == "" {
			main = pick(in.get(o, k("main")))
		}
	})
	return main
}

func (in *Interp) resolveFile(name, dir string) (string, bool) {
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") || name == "." || name == ".." {
		if !strings.HasPrefix(name, "/") {
			name = path.Join(dir, name)
		}
		return in.asFile(path.Clean(name))
	}
	for _, d := range append(placesOf(dir), in.paths()...) {
		if f, ok := in.asFile(path.Join(d, name)); ok {
			return f, true
		}
	}
	return "", false
}

// paths are the directories for packages that every program looks into last.
func (in *Interp) paths() (l []string) {
	for _, d := range strings.SplitN(in.Sh.Getenv("NODE_PATH"), ":", 64) {
		if d != "" && len(l) < 64 {
			l = append(l, d)
		}
	}
	return append(l, path.Join(in.Sh.Getenv("HOME"), ".node_modules"), path.Join(in.Sh.Getenv("HOME"), ".node_libraries"), "/usr/lib/node")
}

const maxSource = 2 << 20

// Script finds the file that node runs for a name, which may lack its end.
func Script(f *vfs.FS, name string) string {
	for _, e := range []string{"", ".js", ".json", ".node", "/index.js"} {
		if i, err := f.Stat(name + e); err == nil && !i.Mode.IsDir() {
			return i.Path
		}
	}
	return ""
}

func (in *Interp) readSource(file string) string {
	i, err := in.os.FS().Stat(file)
	if err == nil && i.Len() > maxSource {
		panic(outOfMemory{})
	}
	b, err := in.os.FS().ReadFile(file)
	if err != nil {
		panic(in.errno(err, "open", file, ""))
	}
	in.sized(len(b))
	s := strings.TrimPrefix(clean(string(b)), "\ufeff")
	if strings.HasPrefix(s, "#!") { // node takes it for a comment
		s = "//" + s[2:]
	}
	return s
}

// isModule reports whether a file is one with import and export.
func (in *Interp) isModule(file string) bool {
	if strings.HasSuffix(file, ".mjs") || strings.HasSuffix(file, ".mts") {
		return true
	}
	if strings.HasSuffix(file, ".cjs") || strings.HasSuffix(file, ".json") {
		return false
	}
	yes := false
	for d := path.Dir(file); ; d = path.Dir(d) {
		if b, err := in.os.FS().ReadFile(path.Join(d, "package.json")); err == nil && len(b) < 1<<20 {
			_, _ = in.protect(func() { yes = in.get(in.parseJSON(string(b), ""), k("type")) == "module" })
			return yes
		}
		if d == "/" || path.Base(d) == "node_modules" {
			return false
		}
	}
}

// loadFile gives what a file exports, and runs it the first time.
func (in *Interp) loadFile(file string, parent *Object) any {
	if in.cacheOf != nil {
		if m, ok := in.get(in.cacheOf, k(file)).(*Object); ok {
			return in.get(m, k("exports"))
		}
	}
	in.deep()
	defer func() { in.nest-- }()
	if strings.HasSuffix(file, ".node") {
		in.unknown("addon " + path.Base(file))
		e := in.coded(in.p.err, "ERR_DLOPEN_FAILED", file+": cannot open shared object file: No such file or directory")
		e.v.(*Object).put(k("stack"), "Error: "+in.str(in.get(e.v, k("message"))), fHid)
		panic(e)
	}
	if in.isModule(file) {
		if in.f == nil {
			in.below = in.moduleFrames(false)
		}
		return in.load(file, in.readSource(file))
	}
	mod := in.module(file, parent)
	req := in.requirer(file, mod)
	in.set(in.get(req, k("cache")), k(file), mod)
	text := in.readSource(file)
	if strings.HasSuffix(file, ".json") {
		err, bad := in.protect(func() { mod.put(k("exports"), in.parseJSON(text, ""), fAll) })
		if bad {
			if o, ok := err.(*Object); ok {
				o.put(k("message"), file+": "+in.str(in.get(o, k("message"))), fHid)
			}
			panic(thrown{err})
		}
		return in.get(mod, k("exports"))
	}
	s := &source{file: file, text: text}
	if parent == nil && in.made.text == "" {
		in.made = s
	}
	f, bad := in.parse(s, false, "exports", "require", "module", "__filename", "__dirname")
	if bad != nil && bad.module && in.detects() {
		in.remove(in.cacheOf, k(file))
		if in.f == nil {
			in.below = in.moduleFrames(false)
		}
		return in.load(file, text)
	}
	if bad != nil {
		in.remove(in.cacheOf, k(file))
		panic(in.badFile(s, bad))
	}
	if in.main == nil && parent == nil {
		in.main = mod
		req.put(k("main"), mod, fAll)
	}
	exports := in.get(mod, k("exports"))
	good := false
	defer func() {
		if !good && in.cacheOf != nil {
			in.cacheOf.drop1(k(file))
		}
	}()
	in.call(in.closure(in.compileOr(f, s, false), nil), exports, exports, req, mod, file, path.Dir(file))
	good = true
	mod.put(k("loaded"), true, fAll)
	return in.get(mod, k("exports"))
}

func (o *Object) drop1(k key) {
	if i := o.find(k); i >= 0 {
		o.drop(i)
	}
}

// badFile is the error for a file that is not in the language.
func (in *Interp) badFile(s *source, bad *syntax) thrown {
	if bad.module && !in.detects() {
		in.print(2, "(node:"+strconv.Itoa(in.Sh.PID)+") Warning: To load an ES module, set \"type\": \"module\" in the package.json or use the .mjs extension.\n(Use `node --trace-warnings ...` to show where the warning was created)\n")
	}
	below := in.below
	in.below = append([]string{}, in.fileFrames()...)
	first := []string{"wrapSafe (node:internal/modules/cjs/loader:1638:18)", "Module._compile (node:internal/modules/cjs/loader:1680:20)"}
	if in.major() == "18" {
		first = []string{"internalCompileFunction (node:internal/vm:73:18)", "wrapSafe (node:internal/modules/cjs/loader:1274:20)", "Module._compile (node:internal/modules/cjs/loader:1320:27)"}
	}
	in.below = append(first, in.below[1:]...)
	f := in.f
	in.f = nil
	e := in.syntaxOf(s, bad)
	in.f, in.below = f, below
	return e
}

// Modules of the language.

type unit struct {
	ns   *Object
	done bool
	wait *Object // its promise, while something in it waits
	err  any
	bad  bool
}

// load gives the names of a module of the language, and runs it the first time.
func (in *Interp) load(file, text string) *Object {
	if u := in.units[file]; u != nil {
		if u.bad {
			panic(thrown{u.err})
		}
		return u.ns
	}
	s := &source{file: "file://" + file, text: text}
	if in.made.text == "" || file == in.script {
		in.made = s
	}
	f, bad := in.parse(s, true)
	if bad != nil {
		below := in.below
		in.below = []string{"compileSourceTextModule (node:internal/modules/esm/utils:344:16)", "ModuleLoader.moduleStrategy (node:internal/modules/esm/translators:103:18)", "#translate (node:internal/modules/esm/loader:534:12)", "ModuleLoader.loadAndTranslate (node:internal/modules/esm/loader:581:27)", "async ModuleJob._link (node:internal/modules/esm/module_job:116:19)"}
		if in.major() == "18" {
			in.below = []string{"ModuleLoader.moduleStrategy (node:internal/modules/esm/translators:152:18)", "ModuleLoader.moduleProvider (node:internal/modules/esm/loader:298:14)", "async link (node:internal/modules/esm/module_job:67:21)"}
		}
		e := in.syntaxOf(s, bad)
		in.below = below
		panic(e)
	}
	ns := in.object()
	ns.proto, ns.class = nil, "Module"
	ns.put(key{y: in.p.tag}, "Module", 0)
	in.charge(300)
	u := &unit{ns: ns}
	in.units[file] = u
	in.hold(ns)
	p, _ := in.call(in.closure(in.compileOr(f, s, false), nil), nil).(*Object)
	u.wait = p
	for { // what it waits for is waited for here, as nobody may see its names before
		_, q := in.isPromise(p)
		if q == nil || q.state == kept {
			break
		}
		if q.state == broken {
			q.heard = true
			u.err, u.bad = q.v, true
			panic(thrown{q.v})
		}
		if !in.turn() {
			in.flush()
			in.print(2, "Warning: Detected unsettled top-level await at "+s.file+":1\n"+firstLine(text)+"\n^\n\n\n")
			panic(exits{13})
		}
	}
	u.done = true
	slices.SortStableFunc(ns.props, func(a, b prop) int { return strings.Compare(a.k.s, b.k.s) })
	if ns.index != nil {
		for i := range ns.props {
			ns.index[ns.props[i].k] = int32(i) //nolint:gosec // few
		}
	}
	return ns
}

func firstLine(s string) string { l, _, _ := strings.Cut(s, "\n"); return l }

// turn does what is due while a module waits, and reports whether there was anything.
func (in *Interp) turn() bool {
	in.below = nil
	if len(in.jobs)+len(in.ticksNext) > 0 {
		in.drain()
		return true
	}
	if in.idle() {
		return false
	}
	in.round()
	return true
}

func (in *Interp) moduleFrames(text bool) []string {
	if in.major() == "18" {
		return []string{"ModuleJob.run (node:internal/modules/esm/module_job:195:25)", "async ModuleLoader.import (node:internal/modules/esm/loader:336:24)", "async loadESM (node:internal/process/esm_loader:34:7)", "async handleMainPromise (node:internal/modules/run_main:106:12)"}
	}
	l := []string{"ModuleJob.run (node:internal/modules/esm/module_job:343:25)"}
	if text {
		l = append(l, "async onImport.tracePromise.__proto__ (node:internal/modules/esm/loader:272:26)", "async ModuleLoader.executeModuleJob (node:internal/modules/esm/loader:268:20)")
	} else {
		l = append(l, "async onImport.tracePromise.__proto__ (node:internal/modules/esm/loader:665:26)")
	}
	return append(l, "async asyncRunEntryPointWithESMLoader (node:internal/modules/run_main:117:5)")
}

// notExported is the error for a name that a module does not have.
func (in *Interp) notExported(name, from string, f *frame) thrown {
	at, _, _ := strings.Cut(in.placeOf(f), "\n")
	below := in.below
	making := []string{"ModuleJob._instantiate (node:internal/modules/esm/module_job:226:21)", "async ModuleJob.run (node:internal/modules/esm/module_job:335:5)"}
	if in.major() == "18" {
		making = []string{"ModuleJob._instantiate (node:internal/modules/esm/module_job:123:21)", "async ModuleJob.run (node:internal/modules/esm/module_job:191:5)"}
	}
	in.below = append(making, in.moduleFrames(strings.Contains(at, "/[eval1]"))[1:]...)
	in.f = nil
	e := in.fail(in.p.syntaxError, "The requested module '"+from+"' does not provide an export named '"+name+"'")
	in.f, in.below = f, below
	l, col, text := f.c.src.line(int(f.c.ins[f.pc-1].at))
	in.emitted = [3]any{e.v, nil, f.c.src.file + ":" + strconv.Itoa(l) + "\n" + text + "\n" + spaces(col-1) + strings.Repeat("^", len(name))}
	in.linked = true
	return e
}

// runModule runs the program as a module.
func (in *Interp) runModule(s *source, file string) {
	in.below = in.moduleFrames(strings.HasSuffix(file, "/[eval1]"))
	in.script = file
	if err, bad := in.protect(func() { in.load(file, s.text) }); bad {
		in.uncaught(err, false)
	}
}

func (in *Interp) exports(f *frame) *Object {
	if u := in.units[strings.TrimPrefix(f.c.src.file, "file://")]; u != nil {
		return u.ns
	}
	return in.object()
}

func (in *Interp) meta(file string) any {
	f := strings.TrimPrefix(file, "file://")
	o := in.object()
	o.proto = nil
	if in.major() != "18" {
		o.put(k("dirname"), path.Dir(f), fAll)
		o.put(k("filename"), f, fAll)
		o.put(k("main"), f == in.script, fAll)
	}
	o.put(k("resolve"), in.func_("resolve", 1, func(_ any, a []any) any {
		g, ok := in.resolveFile(in.str(arg(a, 0)), path.Dir(f))
		if !ok {
			return "file://" + path.Join(path.Dir(f), in.str(arg(a, 0)))
		}
		return "file://" + g
	}), fAll)
	o.put(k("url"), "file://"+f, fAll)
	return o
}

// importNow gives the names of what an import declaration names.
func (in *Interp) importNow(name, from string) *Object {
	from = strings.TrimPrefix(from, "file://")
	names := func(v any) *Object {
		ns := in.object()
		ns.proto, ns.class = nil, "Module"
		ns.put(key{y: in.p.tag}, "Module", 0)
		if o, ok := v.(*Object); ok {
			for _, q := range in.keys(o, false, false) {
				in.charge(80)
				ns.put(q, in.get(o, q), fEnum|fWrite)
			}
		}
		ns.put(k("default"), v, fEnum|fWrite)
		if in.function(ns) == nil {
			ns.put(k("module.exports"), v, fEnum|fWrite)
		}
		return ns
	}
	if s := strings.TrimPrefix(name, "node:"); in.known(s, s != name) {
		if ns := in.modules["names:"+s]; ns != nil {
			return ns
		}
		ns := names(in.requireBy(name, "/", nil))
		ns.drop1(k("module.exports"))
		in.modules["names:"+s] = ns
		return ns
	}
	name = strings.TrimPrefix(name, "file://")
	if strings.HasPrefix(name, "http:") || strings.HasPrefix(name, "https:") {
		panic(in.coded(in.p.err, "ERR_UNSUPPORTED_ESM_URL_SCHEME", "Only URLs with a scheme in: file, data, and node are supported by the default ESM loader. Received protocol '"+name[:strings.IndexByte(name, ':')+1]+"'"))
	}
	near := strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../")
	file, ok := "", false
	if near {
		file = name
		if name[0] == '.' {
			file = path.Join(path.Dir(from), name)
		}
		ok = in.isFile(file)
	} else {
		file, ok = in.resolveFile(name, path.Dir(from))
	}
	if !ok {
		in.unknown("no module " + name)
		what := "package '" + name + "'"
		if near {
			what = "module '" + file + "'"
		}
		below := in.below
		in.below = []string{"finalizeResolution (node:internal/modules/esm/resolve:274:11)", "moduleResolve (node:internal/modules/esm/resolve:" + map[bool]string{true: "859:10", false: "853:18"}[near] + ")", "defaultResolve (node:internal/modules/esm/resolve:983:11)", "#cachedDefaultResolve (node:internal/modules/esm/loader:731:20)", "ModuleLoader.resolve (node:internal/modules/esm/loader:708:38)", "ModuleLoader.getModuleJobForImport (node:internal/modules/esm/loader:310:38)", "ModuleJob._link (node:internal/modules/esm/module_job:182:49)"}
		at := "node:internal/modules/esm/resolve:274"
		if !near {
			in.below = append([]string{"Object.getPackageJSONURL (node:internal/modules/package_json_reader:314:9)", "packageResolve (node:internal/modules/esm/resolve:767:81)"}, in.below[1:]...)
			at = "node:internal/modules/package_json_reader:314"
		}
		if in.major() == "18" {
			at = "node:internal/errors:496"
			in.below = []string{"new NodeError (node:internal/errors:405:5)", "finalizeResolution (node:internal/modules/esm/resolve:327:11)", "moduleResolve (node:internal/modules/esm/resolve:980:10)", "defaultResolve (node:internal/modules/esm/resolve:1193:11)", "ModuleLoader.defaultResolve (node:internal/modules/esm/loader:403:12)", "ModuleLoader.resolve (node:internal/modules/esm/loader:372:25)", "ModuleLoader.getModuleJob (node:internal/modules/esm/loader:249:38)", "ModuleWrap.<anonymous> (node:internal/modules/esm/module_job:76:39)", "link (node:internal/modules/esm/module_job:75:36)"}
			if !near {
				in.below[1], in.below[2] = "packageResolve (node:internal/modules/esm/resolve:916:9)", "moduleResolve (node:internal/modules/esm/resolve:973:20)"
			}
		}
		f, nats := in.f, in.nats
		in.f, in.nats = nil, nil
		e := in.coded(in.p.err, "ERR_MODULE_NOT_FOUND", "Cannot find "+what+" imported from "+from)
		in.f, in.nats, in.below = f, nats, below
		if near {
			e.v.(*Object).put(k("url"), "file://"+file, fAll)
		}
		in.lastThrown, in.thrownAt = e.v, where{src: in.snippet(at)}
		panic(e)
	}
	if in.isModule(file) {
		return in.load(file, in.readSource(file))
	}
	v := in.loadFile(file, nil)
	if o, ok := v.(*Object); ok && o.class == "Module" {
		return o
	}
	return names(v)
}

// importLater is import().
func (in *Interp) importLater(v any, from string) any {
	p := in.promise()
	if !strings.HasPrefix(from, "/") && !strings.HasPrefix(from, "file:") {
		from = path.Join(in.os.Getcwd(), from)
	}
	in.hold(p)
	in.later(job{f: in.func_("", 0, func(any, []any) any {
		var ns *Object
		if err, bad := in.protect(func() { ns = in.importNow(in.str(v), from) }); bad {
			in.settle(p, broken, err)
		} else {
			in.settle(p, kept, ns)
		}
		return nil
	}), a: []any{p}})
	in.release(1)
	return p
}

// Errors of the system.

// errno is the error that node makes of one of the system.
func (in *Interp) errno(err error, call, name, to string) thrown {
	n := unix.Number(unix.Err(err))
	code, text := nameOf(n)
	msg := code + ": " + text + ", " + call
	if name != "" {
		msg += " '" + name + "'"
	}
	if to != "" {
		msg += " -> '" + to + "'"
	}
	o := in.newError(in.p.err, msg)
	o.put(k("errno"), float64(-n), fAll)
	if in.major() == "18" {
		o.put(k("syscall"), call, fAll)
		o.put(k("code"), code, fAll)
	} else {
		o.put(k("code"), code, fAll)
		o.put(k("syscall"), call, fAll)
	}
	if name != "" {
		o.put(k("path"), name, fAll)
	}
	if to != "" {
		o.put(k("dest"), to, fAll)
	}
	return thrown{o}
}

// Processes that the program started.

type child struct {
	pid  int
	then any
	free bool
}

// reap tells the program of a child that has ended.
func (in *Interp) reap() bool {
	for i, c := range in.kids {
		got, status, sig, err := in.os.Wait(c.pid, true)
		if err == nil && got == 0 {
			continue
		}
		in.kids = slices.Delete(in.kids, i, i+1)
		in.waited = 0
		var name any = null
		if sig != 0 {
			name = signalName(sig)
		}
		in.top(func() { in.call(c.then, nil, float64(status), name) })
		in.drain()
		return true
	}
	return false
}

var signals = strings.Fields("SIGHUP SIGINT SIGQUIT SIGILL SIGTRAP SIGABRT SIGBUS SIGFPE SIGKILL SIGUSR1 SIGSEGV SIGUSR2 SIGPIPE SIGALRM SIGTERM SIGSTKFLT SIGCHLD SIGCONT SIGSTOP SIGTSTP SIGTTIN SIGTTOU SIGURG SIGXCPU SIGXFSZ SIGVTALRM SIGPROF SIGWINCH SIGIO SIGPWR SIGSYS")

func signalName(n int) string {
	if n > 0 && n <= len(signals) {
		return signals[n-1]
	}
	return strconv.Itoa(n)
}

func (in *Interp) signalOf(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	if v == nil {
		return 15
	}
	if i := slices.Index(signals, in.str(v)); i >= 0 {
		return i + 1
	}
	panic(in.coded(in.p.typeError, "ERR_UNKNOWN_SIGNAL", "Unknown signal: "+in.str(v)))
}

package py

import (
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/cmds/core/py/lib"
)

const (
	libDir  = "/usr/lib/python3.12"
	dynDir  = libDir + "/lib-dynload"
	distDir = "/usr/lib/python3/dist-packages"
)

// stdlib reports whether a name is one of the modules that come with Python.
func stdlib(name string) bool { return slices.Contains(stdlibNames(), name) }

var stdlibNames = sync.OnceValue(func() []string {
	s, _ := lib.File("own/stdlib.txt")
	return strings.Fields(s)
})

// native is a module of Go's.
type native struct {
	name string
	d    *Dict
	init func(t *Thread, d *Dict)
}

var natives = map[string]*native{}

// library makes a module of Go's. init may add what belongs to one program only.
func library(name string, init func(t *Thread, d *Dict)) *native {
	n := natives[name]
	if n == nil {
		n = &native{name: name, d: NewDict()}
		natives[name] = n
	}
	if init != nil {
		n.init = init
	}
	return n
}

func (n *native) fn(name, par string, f func(t *Thread, a []Value) Value) {
	b := fn(name, par, f)
	b.mod = n.name
	n.d.SetStr(name, b)
}

func (n *native) raw(name string, f func(t *Thread, a []Value, kw *Kw) Value) {
	b := rawFn(name, f)
	b.mod = n.name
	n.d.SetStr(name, b)
}

func (n *native) set(name string, v Value) { n.d.SetStr(name, v) }

func (n *native) ints(m map[string]int64) {
	for _, k := range sortedKeys(m) {
		n.d.SetStr(k, m[k])
	}
}

func sortedKeys(m map[string]int64) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

// builtinNames are the modules that are in the program python3 itself, and so come before all of sys.path.
var builtinNames = []string{
	"_abc", "_ast", "_bisect", "_blake2", "_codecs", "_collections", "_csv", "_datetime", "_elementtree", "_functools", "_heapq", "_imp", "_io", "_locale", "_md5", "_opcode", "_operator", "_pickle", "_posixsubprocess", "_random", "_sha1", "_sha2", "_sha3",
	"_signal", "_socket", "_sre", "_stat", "_statistics", "_string", "_struct", "_symtable", "_thread", "_tokenize", "_tracemalloc", "_typing", "_warnings", "_weakref", "array", "atexit", "binascii", "builtins", "cmath", "errno", "faulthandler", "fcntl", "gc", "grp",
	"itertools", "marshal", "math", "posix", "pwd", "pyexpat", "select", "spwd", "sys", "syslog", "time", "unicodedata", "xxsubtype", "zlib",
}

func isPackage(m *Module) bool { _, ok := m.d.Str("__path__"); return ok }

// module is a module by name, which is there.
func (t *Thread) module(name string) *Module {
	if m, ok := t.in.modules.Str(name); ok {
		if x, ok := m.(*Module); ok {
			return x
		}
	}
	m, ok := t.importAll(name).(*Module)
	if !ok {
		t.raise(ImportError, "module %s is not one", name)
	}
	return m
}

func (t *Thread) noModule(name, also string) {
	top, _, _ := strings.Cut(name, ".")
	private := top == "_gdbm" || top == "_dbm" || top == "_curses" || top == "_curses_panel" || top == "_lsprof"
	if private || (t.frame == nil || !t.frame.code.src.lib) && stdlib(top) && top != "tkinter" && top != "idlelib" && top != "ensurepip" && top != "lib2to3" && top != "_tkinter" || top != name && t.installed(top) {
		t.unknown(t.cat("module ", name))
	}
	o := newExc(ModuleNotFoundError, t.cat("No module named ", t.quote(name), also))
	o.exc().put("name", name)
	t.throw(o)
}

// installed reports whether a module that is there came with pip or apt: what it lacks is what this package lacks.
func (t *Thread) installed(top string) bool {
	m, _ := t.in.modules.Str(top)
	x, ok := m.(*Module)
	if !ok {
		return false
	}
	f, _ := x.d.Str("__file__")
	s, _ := f.(string)
	return strings.Contains(s, "-packages/")
}

var unheard = []string{"_cell", "_mind", "_notebook", "_num", "_raylet"}

// importAll imports a.b.c and returns c.
func (t *Thread) importAll(name string) Value {
	t.step(len(name) / 64)
	if slices.Contains(unheard, name) { // no program has heard of these
		if t.frame != nil && !t.frame.code.src.lib {
			t.noModule(name, "")
		}
		return t.innerModule(name)
	}
	if m, ok := t.in.modules.Str(name); ok {
		if m == None {
			o := newExc(ModuleNotFoundError, t.cat("import of ", name, " halted; None in sys.modules"))
			o.exc().put("name", name)
			t.throw(o)
		}
		if x, ok := m.(*Module); ok && x.busy != nil && x.busy != t {
			t.waitFor(func() bool { return x.busy == nil })
			t.nest("")
			m = t.importAll(name)
			t.depth -= nested
		}
		return m
	}
	parent, leaf, sub := name, "", false
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		parent, leaf, sub = name[:i], name[i+1:], true
	}
	where := t.sysPath()
	var up Value
	if sub {
		t.nest("")
		up = t.importAll(parent)
		t.depth -= nested
		if m, ok := t.in.modules.Str(name); ok {
			return m
		}
		p := t.attr(up, "__path__")
		if p == nil {
			t.noModule(name, t.cat("; ", t.quote(parent), " is not a package"))
		}
		where = nil
		for _, v := range t.list(p) {
			if s, ok := base(v).(string); ok {
				where = push(t, where, s)
			}
		}
	} else {
		leaf = name
	}
	t.nest("")
	m := t.find(name, leaf, where, sub)
	t.depth -= nested
	if sub {
		if u, ok := up.(*Module); ok {
			u.d.SetStr(leaf, m)
		} else {
			t.setattr(up, leaf, m)
		}
	}
	return m
}

func (t *Thread) sysPath() []string {
	var out []string
	if p, ok := t.in.sys.d.Str("path"); ok {
		if l, ok := base(p).(*List); ok {
			for _, v := range l.l {
				if s, ok := base(v).(string); ok {
					out = push(t, out, s)
				}
			}
		}
	}
	return out
}

func (t *Thread) find(name, leaf string, where []string, sub bool) Value {
	if m := t.ownFinders(name, where, sub); m != nil {
		return m
	}
	if !sub && (slices.Contains(builtinNames, name) || name == "_frozen_importlib" || name == "_frozen_importlib_external") {
		if m := t.nativeModule(name, "built-in"); m != nil {
			return m
		}
	}
	for _, dir := range where {
		if dir == "" {
			dir = t.in.os.Getcwd()
		}
		if s, ok := strings.CutPrefix(dir, libDir); ok && (s == "" || s[0] == '/') {
			if dir == dynDir {
				if m := t.nativeModule(name, t.cat(dynDir+"/", name, ".cpython-312-", t.in.Arch, "-linux-gnu.so")); m != nil {
					return m
				}
				continue
			}
			if m := t.fromLib(name, strings.TrimPrefix(t.cat(s, "/", leaf), "/"), t.cat(libDir, s, "/", leaf), sub); m != nil {
				return m
			}
			if s != "" && !libHas(strings.TrimPrefix(s, "/")) {
				if m := t.fromFiles(name, dir, leaf); m != nil {
					return m
				}
			}
			continue
		}
		if m := t.fromFiles(name, dir, leaf); m != nil {
			return m
		}
	}
	if sub && natives[name] != nil && len(where) > 0 {
		return t.nativeModule(name, t.cat(where[0], "/", leaf, ".cpython-312-", t.in.Arch, "-linux-gnu.so"))
	}
	if f := t.space(name, leaf, where); f != nil {
		return f
	}
	t.noModule(name, "")
	return nil
}

func libHas(dir string) bool { return lib.Has(dir + "/__init__.py") }

// ownFinders asks what the program has put on sys.meta_path itself.
func (t *Thread) ownFinders(name string, where []string, sub bool) Value {
	l, ok := t.in.sys.d.Str("meta_path")
	if !ok {
		return nil
	}
	p, ok := l.(*List)
	if !ok {
		return nil
	}
	for _, f := range t.clone(p.l) {
		if c, ok := f.(*Type); ok && c.builtin {
			continue
		}
		in := None
		if sub {
			in = t.strs(where)
		}
		find := t.attr(f, "find_spec")
		if find == nil {
			continue
		}
		spec := t.call(find, []Value{name, in, None}, nil)
		if spec == None {
			continue
		}
		return t.method(t.module("_frozen_importlib"), "_load", spec)
	}
	return nil
}

// innerModule is one that sys.modules does not have.
func (t *Thread) innerModule(name string) Value {
	in := t.in
	if in.inner[name] == nil {
		if in.inner == nil {
			in.inner = map[string]Value{}
		}
		in.inner[name] = t.nativeModule(name, "built-in")
		in.modules.DelStr(t, name)
	}
	return in.inner[name]
}

func (t *Thread) nativeModule(name, origin string) Value {
	n := natives[name]
	if n == nil {
		if s, ok := lib.File(t.cat("own/", name, ".py")); ok {
			return t.exec1(name, &source{name: t.cat(libDir+"/", name, ".py"), text: s, lib: true, inner: true}, origin, "", nil)
		}
		return nil
	}
	m := &Module{d: t.owned(n.d)}
	t.introduce(m, name, origin, nil)
	t.in.modules.SetStr(name, m)
	if n.init != nil {
		n.init(t, m.d)
	}
	return m
}

// owned is a copy of a module's names for one program, with what a program may change in them copied as well: all programs
// have the same modules of Go's.
func (t *Thread) owned(d *Dict) *Dict {
	c := t.copyOf(d)
	for i := range c.ents {
		switch x := c.ents[i].v.(type) {
		case *Dict:
			c.ents[i].v = t.owned(x)
		case *List:
			c.ents[i].v = &List{l: clone(t, x.l)}
		case *Module:
			c.ents[i].v = &Module{d: t.owned(x.d)}
		}
	}
	return c
}

// introduce sets the names that every module has.
func (t *Thread) introduce(m *Module, name, origin string, where []string) {
	m.d.SetStr("__name__", name)
	if _, ok := m.d.Str("__doc__"); !ok {
		m.d.SetStr("__doc__", None)
	}
	pkg := name
	if where == nil {
		pkg = name[:max(0, strings.LastIndexByte(name, '.'))]
	}
	m.d.SetStr("__package__", pkg)
	spec := &Object{cls: specT, dict: NewDict()}
	loader := Value(loaders["BuiltinImporter"])
	if strings.HasPrefix(origin, "/") {
		kind := loaders["SourceFileLoader"]
		if strings.HasSuffix(origin, ".so") {
			kind = loaders["ExtensionFileLoader"]
		}
		l := &Object{cls: kind, dict: NewDict()}
		l.dict.SetStr("name", name)
		l.dict.SetStr("path", origin)
		loader = l
		m.d.SetStr("__file__", origin)
		if strings.HasSuffix(origin, ".py") {
			m.d.SetStr("__cached__", cached(origin))
			spec.dict.SetStr("cached", cached(origin))
		}
	}
	m.d.SetStr("__loader__", loader)
	spec.dict.SetStr("name", name)
	spec.dict.SetStr("loader", loader)
	spec.dict.SetStr("origin", origin)
	spec.dict.SetStr("loader_state", None)
	spec.dict.SetStr("submodule_search_locations", None)
	spec.dict.SetStr("_set_fileattr", strings.HasPrefix(origin, "/"))
	if where != nil {
		m.d.SetStr("__path__", t.strs(where))
		spec.dict.SetStr("submodule_search_locations", t.strs(where))
	}
	m.d.SetStr("__spec__", spec)
}

func cached(file string) string {
	dir, name := path.Split(file)
	return dir + "__pycache__/" + strings.TrimSuffix(name, ".py") + ".cpython-312.pyc"
}

// ready are the modules of the library that some program has imported, compiled.
var ready sync.Map // of *Code by the name of the file

func (t *Thread) fromLib(name, file, shown string, _ bool) Value {
	pkg := false
	f := t.cat(file, ".py")
	if lib.Has(t.cat(file, "/__init__.py")) {
		pkg = true
		f = t.cat(file, "/__init__.py")
	} else if !lib.Has(f) {
		return nil
	}
	var where []string
	if pkg {
		where = []string{shown}
		shown += "/__init__.py"
	} else {
		shown += ".py"
	}
	if own := t.cat("own/", f); lib.Has(own) { // written anew here
		f = own
	}
	src := &source{name: shown, lib: true}
	if frozen[name] {
		src.name, src.frozen = t.cat("<frozen ", name, ">"), true
	}
	return t.exec1(name, src, shown, f, where)
}

// frozen are the modules whose code is in python3 itself, which a traceback shows.
var frozen = map[string]bool{"abc": true, "codecs": true, "io": true, "_collections_abc": true, "_sitebuiltins": true, "genericpath": true, "ntpath": true, "posixpath": true, "os": true, "site": true, "stat": true, "importlib.util": true, "importlib.machinery": true, "runpy": true, "zipimport": true}

// exec1 runs a module and puts it into sys.modules. A file of the library is compiled only once.
func (t *Thread) exec1(name string, src *source, origin, file string, where []string) Value {
	m := &Module{d: NewDict(), busy: t}
	t.introduce(m, name, origin, where)
	m.d.SetStr("__builtins__", t.in.builtins.d)
	t.in.modules.SetStr(name, m)
	done := false
	defer func() {
		if m.busy = nil; !done {
			t.in.modules.DelStr(t, name)
		}
	}()
	var c *Code
	if file != "" {
		if x, ok := ready.Load(file); ok {
			c, _ = x.(*Code)
		} else {
			src.text, _ = lib.File(file)
		}
	}
	if c == nil {
		if src.lib && file == "" {
			file = t.cat("own:", name)
			if x, ok := ready.Load(file); ok {
				c, _ = x.(*Code)
			}
		}
		if c == nil {
			t.parsing(src, func() { c = compile(src, "exec") })
			if src.lib {
				ready.Store(file, c)
			}
		}
	}
	f := t.newFrame(&Function{name: c.name, qual: c.qual, code: c, globals: m.d}, nil, nil)
	f.names = m.d
	t.run(f)
	if done = true; name == "shutil" && src.lib {
		pours(m)
	}
	if x, ok := t.in.modules.Str(name); ok { // it may have put something else there
		return x
	}
	return m
}

// putByPip reports whether a directory is what pip leaves of a package, which it puts elsewhere with --target.
func (t *Thread) putByPip(dir string) bool {
	i, err := t.in.os.FS().Stat(t.cat(dir, "/__init__.py"))
	if err != nil || !i.Mode.IsRegular() || i.Size > 80 {
		return false
	}
	b, err := t.readFile(t.cat(dir, "/__init__.py"))
	return err == nil && strings.HasPrefix(string(b), "__version__ = \"") && strings.Count(string(b), "\n") == 1
}

// fromFiles looks for a module among the files of the machine.
func (t *Thread) fromFiles(name, dir, leaf string) Value {
	os := t.in.os
	p := t.cat(strings.TrimSuffix(dir, "/"), "/", leaf)
	if p[0] != '/' {
		p = path.Join(os.Getcwd(), p)
	}
	isDir := func(p string) bool { i, err := os.FS().Stat(p); return err == nil && i.Mode.IsDir() }
	isFile := func(p string) bool { i, err := os.FS().Stat(p); return err == nil && i.Mode.IsRegular() }
	if isDir(p) || isFile(t.cat(p, ".py")) { // one that this package has the real source of, or its own
		rel := t.replaced(name, ".", "/", -1)
		for _, base := range []string{t.cat("dist/", rel), t.cat("own/dist/", rel)} {
			if !strings.Contains(p, "-packages/") && !t.putByPip(p) { // the visitor's own, of the same name
				break
			}
			if lib.Has(t.cat(base, "/__init__.py")) && isDir(p) {
				return t.exec1(name, &source{name: t.cat(p, "/__init__.py"), lib: true}, t.cat(p, "/__init__.py"), t.cat(base, "/__init__.py"), []string{p})
			}
			if lib.Has(t.cat(base, ".py")) && isDir(p) {
				return t.exec1(name, &source{name: t.cat(p, "/__init__.py"), lib: true}, t.cat(p, "/__init__.py"), t.cat(base, ".py"), []string{p})
			}
			if lib.Has(t.cat(base, ".py")) && strings.HasSuffix(dir, t.cat("-packages", strings.TrimSuffix("/"+rel, "/"+leaf))) {
				return t.exec1(name, &source{name: t.cat(p, ".py"), lib: true}, t.cat(p, ".py"), t.cat(base, ".py"), nil)
			}
		}
	}
	if isDir(p) && isFile(t.cat(p, "/__init__.py")) {
		return t.fromFile(name, t.cat(p, "/__init__.py"), []string{p})
	}
	if isFile(t.cat(p, ".py")) {
		return t.fromFile(name, t.cat(p, ".py"), nil)
	}
	rel := t.replaced(name, ".", "/", -1) // a part of a package whose files are not laid out
	for _, base := range []string{t.cat("dist/", rel), t.cat("own/dist/", rel)} {
		if !strings.Contains(name, ".") || !strings.HasSuffix(p, rel) {
			break
		}
		if lib.Has(t.cat(base, "/__init__.py")) {
			return t.exec1(name, &source{name: t.cat(p, "/__init__.py"), lib: true}, t.cat(p, "/__init__.py"), t.cat(base, "/__init__.py"), []string{p})
		}
		if lib.Has(t.cat(base, ".py")) {
			return t.exec1(name, &source{name: t.cat(p, ".py"), lib: true}, t.cat(p, ".py"), t.cat(base, ".py"), nil)
		}
	}
	return nil
}

func (t *Thread) fromFile(name, file string, where []string) Value {
	b, err := t.readFile(file)
	t.check(err, file)
	return t.exec1(name, &source{name: file, text: t.sourceText(t.copied(b), file), shown: true}, file, "", where)
}

// sourceText is the text of a program, of which the first lines may say how it is encoded.
func (t *Thread) sourceText(s, name string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	enc := "utf-8"
	for i, l := range t.parts(s, "\n", 3) {
		if i > 1 || !strings.HasPrefix(strings.TrimLeft(l, " \t\f"), "#") {
			break
		}
		if _, r, ok := strings.Cut(l, "coding"); ok && r != "" && (r[0] == ':' || r[0] == '=') {
			r = strings.TrimLeft(r[1:], " \t")
			n := 0
			for n < len(r) && (letter(r[n]) || digit(r[n]) || r[n] == '-' || r[n] == '.') {
				n++
			}
			if n > 0 {
				enc = r[:n]
			}
			break
		}
	}
	var out string
	if codecName(enc) == "utf_8" {
		n := 1
		for i := 0; i < len(s); {
			if s[i] < 0x80 {
				if s[i] == '\n' {
					n++
				}
				i++
				continue
			}
			if r, w := firstRune(s[i:]); w > 1 && (r < 0xd800 || r > 0xdfff) {
				i += w
				continue
			}
			t.throw(newExc(SyntaxError, t.sprintf("Non-UTF-8 code starting with '\\x%02x' in file %s on line %d, but no encoding declared; see https://peps.python.org/pep-0263/ for details", s[i], name, n), NewTuple(name, int64(n), int64(0), None, int64(n), int64(0))))
		}
		return t.replaced(s, "\r\n", "\n", -1)
	}
	if t.catch(func() { out = t.decode(s, enc, "strict") }, LookupError) != nil {
		t.throw(newExc(SyntaxError, t.cat("unknown encoding: ", enc), NewTuple(name, int64(0), int64(0), None, int64(0), int64(0))))
	}
	return t.replaced(out, "\r\n", "\n", -1)
}

// space makes a namespace package of the directories without an __init__.py.
func (t *Thread) space(name, leaf string, where []string) Value {
	var l []string
	for _, dir := range where {
		if dir == "" {
			dir = t.in.os.Getcwd()
		}
		p := t.cat(strings.TrimSuffix(dir, "/"), "/", leaf)
		if i, err := t.in.os.FS().Stat(p); err == nil && i.Mode&fs.ModeDir != 0 {
			l = push(t, l, p)
		}
	}
	if l == nil {
		return nil
	}
	m := &Module{d: NewDict()}
	t.introduce(m, name, "namespace", l)
	m.d.SetStr("__loader__", None)
	if s, ok := m.d.Str("__spec__"); ok {
		s.(*Object).dict.SetStr("origin", None)
		s.(*Object).dict.SetStr("loader", None)
	}
	t.in.modules.SetStr(name, m)
	return m
}

var specT = newType("_frozen_importlib.ModuleSpec")

// loaders are the classes behind __loader__ and sys.meta_path.
var loaders = map[string]*Type{}

func init() {
	specT.attr("parent", func(t *Thread, v Value) Value {
		o := v.(*Object)
		name := t.str(orNone(first2(o.dict.Str("name"))))
		if w, ok := o.dict.Str("submodule_search_locations"); ok && w != None {
			return name
		}
		return name[:max(0, strings.LastIndexByte(name, '.'))]
	})
	specT.attr("has_location", func(t *Thread, v Value) Value { return first2(v.(*Object).dict.Str("_set_fileattr")) == true })
	specT.make = func(t *Thread, a []Value, kw *Kw) Value {
		o := &Object{cls: specT, dict: NewDict()}
		b := fn("ModuleSpec", "cls, name, loader, *, origin=, loader_state=, is_package=", nil).bind(t, a, kw, 1)
		o.dict.SetStr("name", b[1])
		o.dict.SetStr("loader", b[2])
		o.dict.SetStr("origin", orNone(b[3]))
		o.dict.SetStr("loader_state", orNone(b[4]))
		o.dict.SetStr("submodule_search_locations", None)
		if b[5] != nil && t.truth(b[5]) {
			o.dict.SetStr("submodule_search_locations", &List{})
		}
		o.dict.SetStr("_set_fileattr", false)
		o.dict.SetStr("cached", None)
		return o
	}
	specT.def("__repr__", "", func(t *Thread, a []Value) Value {
		d := a[0].(*Object).dict
		s := t.cat("ModuleSpec(name=", t.repr(first2(d.Str("name"))), ", loader=", t.repr(first2(d.Str("loader"))))
		if o := first2(d.Str("origin")); o != nil && o != None {
			s += t.cat(", origin=", t.repr(o))
		}
		if o := first2(d.Str("submodule_search_locations")); o != nil && o != None {
			s += t.cat(", submodule_search_locations=", t.repr(o))
		}
		return t.cat(s, ")")
	})
	for _, s := range []string{"BuiltinImporter", "FrozenImporter"} {
		loaders[s] = newType("_frozen_importlib." + s)
	}
	for _, s := range []string{"PathFinder", "SourceFileLoader", "SourcelessFileLoader", "ExtensionFileLoader", "NamespaceLoader"} {
		loaders[s] = newType("_frozen_importlib_external." + s)
	}
	for _, s := range []string{"BuiltinImporter", "FrozenImporter", "PathFinder"} {
		loaders[s].static("find_spec", "fullname, path=, target=", func(t *Thread, a []Value) Value {
			if s != "PathFinder" {
				return None
			}
			return t.method(t.module("_frozen_importlib"), "_find_native", a[0], orNone(a[1]))
		})
		loaders[s].static("invalidate_caches", "", func(*Thread, []Value) Value { return None })
		if s == "PathFinder" {
			loaders[s].static("find_distributions", "context=", func(t *Thread, a []Value) Value {
				t.importAll("importlib.metadata")
				var in []Value
				if a[0] != nil {
					in = t.push(in, a[0])
				}
				return t.method(t.getattr(t.module("importlib.metadata"), "MetadataPathFinder"), "find_distributions", in...)
			})
		}
	}
	for _, s := range []string{"SourceFileLoader", "SourcelessFileLoader", "ExtensionFileLoader"} {
		c := loaders[s]
		c.def("__init__", "fullname, path", func(_ *Thread, a []Value) Value {
			o := a[0].(*Object)
			o.dict.SetStr("name", a[1])
			o.dict.SetStr("path", a[2])
			return None
		})
		c.make = func(t *Thread, a []Value, _ *Kw) Value { return t.alloc(a[0].(*Type), nil) }
		where := func(a []Value) string { s, _ := first2(a[0].(*Object).dict.Str("path")).(string); return s }
		c.def("get_filename", "name=, /", func(_ *Thread, a []Value) Value { return where(a) })
		c.def("is_package", "fullname, /", func(_ *Thread, a []Value) Value { return strings.HasSuffix(where(a), "/__init__.py") })
		c.def("create_module", "spec, /", func(*Thread, []Value) Value { return None })
		c.def("get_data", "path, /", func(t *Thread, a []Value) Value {
			if s, ok := libText(t.fsText(a[1])); ok {
				return Bytes(s)
			}
			b, err := t.readFile(t.fsText(a[1]))
			t.check(err, a[1])
			return Bytes(t.copied(b))
		})
		c.def("get_source", "fullname=, /", func(t *Thread, a []Value) Value {
			if strings.HasSuffix(where(a), ".so") {
				return None
			}
			if s, ok := libText(where(a)); ok {
				return s
			}
			b, err := t.readFile(where(a))
			if err != nil {
				t.raise(ImportError, "source not available through get_data()")
			}
			return t.sourceText(t.copied(b), where(a))
		})
		c.def("get_code", "fullname, /", func(t *Thread, a []Value) Value {
			if _, rel, ok := strings.Cut(where(a), "/dist-packages/"); ok { // python -m
				if s, ok := lib.File("own/dist/" + rel); ok {
					src := &source{name: where(a), text: s, lib: true}
					var c *Code
					t.parsing(src, func() { c = compile(src, "exec") })
					return c
				}
			}
			return t.compileText(t.str(t.method(a[0], "get_source")), where(a), "exec")
		})
		c.def("exec_module", "module, /", func(t *Thread, a []Value) Value {
			m, ok := base(a[1]).(*Module)
			if !ok {
				t.raise(TypeError, "exec_module() argument must be a module")
			}
			s := t.str(t.method(a[0], "get_source"))
			src := &source{name: where(a), text: s, shown: true}
			var c *Code
			t.parsing(src, func() { c = compile(src, "exec") })
			t.runCode(c, m.d, nil)
			return None
		})
	}
	library("builtins", nil)
	library("_frozen_importlib", func(t *Thread, d *Dict) {
		src, _ := lib.File("own/_bootstrap.py")
		s := &source{name: "<frozen importlib._bootstrap>", text: src, lib: true}
		for k, c := range loaders {
			d.SetStr(k, c)
		}
		d.SetStr("ModuleSpec", specT)
		var c *Code
		t.parsing(s, func() { c = compile(s, "exec") })
		f := t.newFrame(&Function{name: c.name, qual: c.qual, code: c, globals: d}, nil, nil)
		f.names = d
		t.run(f)
	}).fn("_import", "name, /", func(t *Thread, a []Value) Value { return t.importAll(t.str(a[0])) })
	natives["_frozen_importlib_external"] = natives["_frozen_importlib"]
	natives["_frozen_importlib"].fn("_locate", "name, path, /", func(t *Thread, a []Value) Value {
		return t.locate(t.str(a[0]), a[1])
	})
}

func first2(v Value, ok bool) Value {
	if !ok {
		return nil
	}
	return v
}

// libText is the text of a file below /usr/lib/python3.12 or among the packages this has the source of.
func libText(p string) (string, bool) {
	if s, ok := strings.CutPrefix(p, libDir+"/"); ok {
		return lib.File(s)
	}
	if _, s, ok := strings.Cut(p, "/dist-packages/"); ok {
		return lib.File("dist/" + s)
	}
	return "", false
}

// locate finds out where a module would come from: its file, and whether that is a package.
func (t *Thread) locate(name string, in Value) Value {
	leaf := name[strings.LastIndexByte(name, '.')+1:]
	where := t.sysPath()
	if in != None {
		where = nil
		for _, v := range t.list(in) {
			where = push(t, where, t.str(v))
		}
	}
	if slices.Contains(builtinNames, name) {
		return NewTuple("built-in", false)
	}
	for _, dir := range where {
		if dir == "" {
			dir = t.in.os.Getcwd()
		}
		p := t.cat(strings.TrimSuffix(dir, "/"), "/", leaf)
		if rel, ok := strings.CutPrefix(p, libDir+"/"); ok {
			if lib.Has(t.cat(rel, "/__init__.py")) {
				return NewTuple(t.cat(p, "/__init__.py"), true)
			}
			if lib.Has(t.cat(rel, ".py")) {
				return NewTuple(t.cat(p, ".py"), false)
			}
			if dir == dynDir && natives[name] != nil {
				return NewTuple(t.cat(p, ".cpython-312-", t.in.Arch, "-linux-gnu.so"), false)
			}
		}
		for i, q := range []string{t.cat(p, "/__init__.py"), t.cat(p, ".py")} {
			if x, err := t.in.os.FS().Stat(q); err == nil && x.Mode.IsRegular() {
				return NewTuple(q, i == 0)
			}
		}
		if rel := t.replaced(name, ".", "/", -1); rel != leaf && strings.HasSuffix(p, t.cat("/dist-packages/", rel)) { // a part of a package whose files are not laid out
			if lib.Has(t.cat("own/dist/", rel, "/__init__.py")) {
				return NewTuple(t.cat(p, "/__init__.py"), true)
			}
			if lib.Has(t.cat("own/dist/", rel, ".py")) {
				return NewTuple(t.cat(p, ".py"), false)
			}
		}
		if lib.Has(t.cat("dist/", leaf, "/__init__.py")) || lib.Has(t.cat("own/dist/", leaf, "/__init__.py")) {
			if x, err := t.in.os.FS().Stat(p); err == nil && x.Mode.IsDir() {
				return NewTuple(t.cat(p, "/__init__.py"), true)
			}
		}
	}
	return None
}

// packageOf is the package that a relative import starts from.
func (t *Thread) packageOf(g *Dict) string {
	if p, ok := g.Str("__package__"); ok && p != None {
		if s, ok := base(p).(string); ok {
			return s
		}
	}
	name := t.str(orNone(first2(g.Str("__name__"))))
	if _, ok := g.Str("__path__"); ok {
		return name
	}
	return name[:max(0, strings.LastIndexByte(name, '.'))]
}

func (t *Thread) importName(name, pkg string, from Value, level int) Value {
	if level > 0 {
		if pkg == "" {
			t.raise(ImportError, "attempted relative import with no known parent package")
		}
		for range level - 1 {
			i := strings.LastIndexByte(pkg, '.')
			if i < 0 {
				t.raise(ImportError, "attempted relative import beyond top-level package")
			}
			pkg = pkg[:i]
		}
		if name == "" {
			name = pkg
		} else {
			name = t.cat(pkg, ".", name)
		}
	} else if name == "" {
		t.raise(ValueError, "Empty module name")
	}
	m := t.importAll(name)
	if from == None || !t.truth(from) {
		if level > 0 {
			return m
		}
		if i := strings.IndexByte(name, '.'); i >= 0 {
			return t.importAll(name[:i])
		}
		return m
	}
	if x, ok := m.(*Module); ok && isPackage(x) {
		for _, v := range t.list(from) {
			s, _ := base(v).(string)
			if s == "*" {
				if all, ok := x.d.Str("__all__"); ok {
					for _, y := range t.list(all) {
						t.child(x, name, t.str(y))
					}
				}
				continue
			}
			t.child(x, name, s)
		}
	}
	return m
}

// child imports a module of a package that from ... import names, if it is no attribute.
func (t *Thread) child(m *Module, name, leaf string) {
	if t.attr(m, leaf) != nil {
		return
	}
	full := t.cat(name, ".", leaf)
	if o := t.catch(func() { t.importAll(full) }, ModuleNotFoundError); o != nil && o.exc().f["name"] != full {
		panic(&pyErr{o})
	}
}

func (t *Thread) importOp(f *Frame, name string, from, level Value) Value {
	n := int(t.index(level))
	pkg := ""
	if n > 0 {
		pkg = t.packageOf(f.globals)
	}
	if h, ok := f.builtin.Str("__import__"); !ok {
		t.raise(ImportError, "__import__ not found")
	} else if h != basics["__import__"] {
		return t.call(h, []Value{name, f.globals, t.localsOf(f), from, level}, nil)
	}
	return t.importName(name, pkg, from, n)
}

func (t *Thread) importFrom(m Value, name string) Value {
	if v := t.attr(m, name); v != nil {
		return v
	}
	mod, where := "<unknown module name>", "unknown location"
	if n := t.attr(m, "__name__"); n != nil {
		mod = t.str(n)
	}
	if v, ok := t.in.modules.Str(t.cat(mod, ".", name)); ok {
		return v
	}
	half := false
	if x, ok := m.(*Module); ok {
		half = x.busy != nil
		if f, ok := x.d.Str("__file__"); ok {
			where = t.str(f)
		}
	}
	if top, _, _ := strings.Cut(mod, "."); !t.frame.code.src.lib && (stdlib(top) || t.installed(top)) {
		t.unknown(t.cat("name ", mod, ".", name))
	}
	s := t.cat("cannot import name ", t.quote(name), " from ", t.quote(mod), " (", where, ")")
	if half {
		s = t.cat("cannot import name ", t.quote(name), " from partially initialized module ", t.quote(mod), " (most likely due to a circular import) (", where, ")")
	}
	o := newExc(ImportError, s)
	o.exc().put("name", mod)
	o.exc().put("path", where)
	o.exc().put("name_from", name)
	t.throw(o)
	return nil
}

func (t *Thread) importStar(f *Frame, m Value) {
	var names []Value
	if all := t.attr(m, "__all__"); all != nil {
		names = t.list(all)
	} else {
		for _, k := range t.list(t.method(t.getattr(m, "__dict__"), "keys")) {
			if s, ok := k.(string); ok && !strings.HasPrefix(s, "_") {
				names = t.push(names, s)
			}
		}
	}
	for _, n := range names {
		s := t.str(n)
		v := t.attr(m, s)
		if v == nil {
			t.raise(AttributeError, "module %s has no attribute %s", t.quote(t.str(t.getattr(m, "__name__"))), t.quote(s))
		}
		f.names.SetStr(s, v)
	}
}

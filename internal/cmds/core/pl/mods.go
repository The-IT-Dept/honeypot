package pl

import (
	"embed"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The modules are short ones of our own that do what the real ones do for programs that use them, not copies of those.
// What Perl cannot say, or would be slow in it, is a function in Go.
//
//go:embed lib
var library embed.FS

type native = func(in *Interp, a []any, want byte) any

// natives and constants are what a package gets when its module is loaded, by its name.
var (
	natives   = map[string]map[string]native{}
	constants = map[string]map[string]any{}
	// with a prototype, calls of them are read as Perl reads them
	nativeProtos = map[string]string{}
)

// others are modules that a real one has, but not this one.
const others = " Math::BigInt Math::BigFloat Math::Complex Math::Trig Benchmark Net::FTP Net::SMTP Net::POP3 Net::Ping Tie::File Tie::Hash Tie::Array Tie::Scalar DB_File SDBM_File Sys::Syslog IO::Zlib IO::Poll Thread::Queue Safe Opcode B B::Deparse Unicode::Normalize Archive::Tar CPAN Test::More Term::ReadLine Pod::Usage Digest IPC::Cmd IPC::SysV Hash::Util Text::Abbrev Text::Balanced SelfLoader AutoLoader FindBin::Real PerlIO::scalar PerlIO::encoding attributes Attribute::Handlers fields bignum "

const libDir = "/usr/share/perl/5.38/"

func protos(s string) {
	for f := range strings.FieldsSeq(s) {
		name, p, _ := strings.Cut(f, "=")
		nativeProtos[name] = p
	}
}

// libs has the packages that are there without a module.
func (in *Interp) libs() {
	in.natives("Exporter")
	in.natives("UNIVERSAL")
	in.natives("Internals")
	in.natives("utf8")
	in.natives("version")
	in.natives("Regexp")
	in.natives("PerlIO")
}

var listed sync.Map

// listOf has the names of all functions and constants that a package gets from here, but its own ones.
func listOf(pkg string) lst {
	if l, ok := listed.Load(pkg); ok {
		return l.(lst)
	}
	var names []string
	for n := range natives[pkg] {
		names = append(names, n)
	}
	for n := range constants[pkg] {
		names = append(names, n)
	}
	slices.Sort(names)
	var l lst
	for _, n := range names {
		if n[0] != '_' || n == "_exit" || strings.HasPrefix(n, "_SC_") {
			l = append(l, n)
		}
	}
	listed.Store(pkg, l)
	return l
}

// natives gives a package its functions.
func (in *Interp) natives(pkg string) {
	in.glob(pkg + "::_names").cv = &code{name: "_names", pkg: pkg, native: func(*Interp, []any, byte) any { return listOf(pkg) }}
	in.charge(320 * (len(natives[pkg]) + len(constants[pkg])))
	for name, f := range natives[pkg] {
		full := pkg + "::" + name
		in.glob(full).cv = &code{name: name, pkg: pkg, native: f}
		if p, ok := nativeProtos[full]; ok {
			in.proto(full, p)
		}
	}
	for name, v := range constants[pkg] {
		in.glob(pkg + "::" + name).cv = &code{name: name, pkg: pkg, constant: true, value: v}
		in.proto(pkg+"::"+name, "")
	}
}

func (in *Interp) proto(full, p string) {
	if in.protos == nil {
		in.protos = map[string]string{}
	}
	in.protos[full] = p
}

// source finds what require is to load: a file of the program's, or one of ours, whose name is without a path.
func (in *Interp) source(name string) (src, file string, found bool) {
	read := func(path string) bool {
		i, err := in.os.FS().Stat(in.os.Path(path))
		if err != nil || !i.Mode.IsRegular() {
			return false
		}
		if i.Len() > maxText {
			panic(outOfMemory{})
		}
		in.sized(int(i.Len()))
		b, err := in.os.FS().ReadFile(in.os.Path(path))
		if err != nil {
			return false
		}
		in.sized(len(b))
		src, file = string(b), path
		return true
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") {
		return src, name, read(name)
	}
	ours := func() bool {
		b, err := fs.ReadFile(library, "lib/"+name)
		if err != nil {
			pkg := packageOf(name)
			if natives[pkg] == nil && constants[pkg] == nil {
				if strings.Contains(others, " "+pkg+" ") {
					panic(giveUp{"module " + pkg})
				}
				return false
			}
		}
		in.charge(len(b))
		in.natives(packageOf(name))
		src, file = string(b)+"\n;1;", libDir+name
		return true
	}
	asked := false
	for _, c := range in.glob("main::INC").array().l {
		if c == nil {
			continue
		}
		dir := in.str(in.get(c))
		if std := strings.Contains(" "+inc+" ", " "+dir+" "); std && !asked {
			if asked = true; ours() {
				return src, file, true
			}
		}
		if read(dir + "/" + name) {
			return src, file, true
		}
	}
	return "", "", false
}

// ours says whether a file is one of the modules that come from here.
func ours(file string) bool {
	name, ok := strings.CutPrefix(file, libDir)
	if !ok {
		return false
	}
	_, err := fs.Stat(library, "lib/"+name)
	return err == nil
}

func packageOf(file string) string {
	return strings.ReplaceAll(strings.TrimSuffix(file, ".pm"), "/", "::")
}

func (in *Interp) loaded() *hash { return in.glob("main::INC").hash() }

func (in *Interp) cannotLocate(name string) {
	hint := ""
	if m, ok := strings.CutSuffix(name, ".pm"); ok {
		hint = " (you may need to install the " + strings.ReplaceAll(m, "/", "::") + " module)"
	}
	l := make([]string, 0, 16)
	for _, c := range in.glob("main::INC").array().l {
		in.charge(16)
		l = append(l, in.str(c))
	}
	in.errn = 2
	in.die("Can't locate " + name + " in @INC" + hint + " (@INC entries checked: " + in.join(anys(l), " ") + ")")
}

func anys(l []string) []any {
	out := make([]any, 0, 16)
	for _, s := range l {
		out = append(out, s)
	}
	return out
}

// unit reads a file that the program asks for. A mistake in it ends whoever asks.
func (in *Interp) unit(src, file string) (*proto, *fnState) {
	p := in.parser(src, file, "main")
	p.state = true
	var prog *proto
	depth := len(in.frames)
	before, fixed := in.parsed, in.fixed
	in.parsed = min(in.parsed, maxNodes*3/4)
	msg := in.trying(func() { prog = in.compile(p, p.program()) })
	in.parsed = before + (in.parsed-before)/8
	in.fixed = fixed // what is left of it is the instructions, which weigh counts
	if msg != nil {
		for len(in.frames) > depth {
			in.dropFrame()
			in.done = false
		}
		if s, ok := msg.(string); ok {
			msg = s + "Compilation failed in require" + in.where()
		}
		panic(&died{msg})
	}
	return prog, p.fn
}

// require loads a file once. Go code waits for it.
func (in *Interp) require(name string) any {
	if c := in.loaded().find(name); c != nil {
		if in.get(c) == nil {
			in.die("Attempt to reload " + name + " aborted.\nCompilation failed in require")
		}
		return int64(1)
	}
	src, file, ok := in.source(name)
	if !ok {
		in.cannotLocate(name)
	}
	in.errn = 0
	in.loaded().put(name, &cell{v: file})
	in.charge(len(name) + 200)
	done := false
	defer func() {
		if !done {
			in.loaded().put(name, &cell{})
		}
	}()
	prog, fn := in.unit(src, file)
	n := len(in.stack)
	in.nested(func() {
		f := in.enterUnit(prog, fn, wScalar)
		f.nested, f.require, f.args = true, name, nil
	})
	done = true
	l := in.taken(n)
	if len(l) == 0 {
		return int64(1)
	}
	return in.plain(l[0])
}

// requires is require with whatever the program gives it.
func (in *Interp) requires(v any) any {
	v = in.plain(v)
	switch n := v.(type) {
	case int64, float64:
		if in.float(n) > 5.038002 {
			in.die("Perl v" + strconv.FormatFloat(in.float(n), 'f', -1, 64) + " required--this is only v5.38.2, stopped")
		}
		return int64(1)
	}
	name := in.str(v)
	if name == "" {
		in.die("Missing or undefined argument to require")
	}
	if len(name) > 1 && name[0] < 32 { // a v-string
		return int64(1)
	}
	return in.require(name)
}

// dofile runs a file each time it is asked.
func (in *Interp) dofile(name string, want byte) any {
	src, file, ok := in.source(name)
	if !ok {
		in.errn = 2
		return nil
	}
	in.loaded().put(name, &cell{v: file})
	in.charge(len(name) + 200)
	at := in.at.scalar()
	in.set(at, "")
	var prog *proto
	var fn *fnState
	if msg := in.trying(func() { prog, fn = in.unit(src, file) }); msg != nil {
		in.set(at, msg)
		return nil
	}
	out := any(nil)
	n, depth := len(in.stack), len(in.frames)
	nest, held := in.nest, in.held
	if msg := in.trying(func() {
		in.nested(func() { in.enterUnit(prog, fn, want).nested = true })
		out = lst(in.taken(n))
	}); msg != nil {
		for len(in.frames) > depth {
			in.dropFrame()
		}
		in.done, in.nest, in.held = false, nest, held
		in.set(at, msg)
		return nil
	}
	return out
}

// use is what is left of a use or a no when the module is not one of the parser's own.
func (in *Interp) use(p *parser, on bool, name string, args []any, given bool) {
	in.begin(p, func() {
		in.require(strings.ReplaceAll(name, "::", "/") + ".pm")
		if given && len(args) == 0 {
			return
		}
		what := "import"
		if !on {
			what = "unimport"
		}
		if c := in.method(name, what); c != nil {
			in.call(c, append([]any{name}, args...), wVoid)
		}
	})
}

// give a package something of another one: names as Exporter has them.
func (in *Interp) importFrom(pkg, to, name string) bool {
	sigil, bare := byte('&'), name
	if !word(name[0]) {
		sigil, bare = name[0], name[1:]
	}
	in.step(4)
	from := in.globs[pkg+"::"+bare]
	dst := in.glob(to + "::" + bare)
	switch sigil {
	case '&':
		if from == nil || from.cv == nil {
			return false
		}
		dst.cv = from.cv
		if p, ok := in.protos[pkg+"::"+bare]; ok {
			in.proto(to+"::"+bare, p)
		}
	case '$':
		dst.sv = in.glob(pkg + "::" + bare).scalar()
	case '@':
		dst.av = in.glob(pkg + "::" + bare).array()
	case '%':
		dst.hv = in.glob(pkg + "::" + bare).hash()
	case '*':
		*dst = *in.glob(pkg + "::" + bare)
		dst.pkg, dst.name = to, bare
		for _, s := range "$@%&" {
			in.export(to, string(s), bare)
		}
	default:
		return false
	}
	in.export(to, string([]byte{sigil}), bare)
	return true
}

// names is a list of a package as texts: its @EXPORT, for one.
func (in *Interp) names(full string) []string {
	g := in.globs[full]
	if g == nil || g.av == nil {
		return nil
	}
	in.charge(16 * len(g.av.l))
	l := make([]string, 0, 16)
	for _, c := range g.av.l {
		if s := in.str(c); s != "" {
			l = append(l, s)
		}
	}
	return l
}

func (in *Interp) exporter(pkg, to string, args []any) {
	all := in.names(pkg + "::EXPORT")
	list := all
	if len(args) > 0 {
		allowed := append(in.names(pkg+"::EXPORT_OK"), all...)
		in.charge(16 * len(allowed))
		for i, s := range allowed {
			allowed[i] = strings.TrimPrefix(s, "&")
		}
		list = nil
		bad := false
		for i, a := range args {
			s := in.str(a)
			if s == "" {
				continue
			}
			drop := s[0] == '!'
			if drop {
				s = s[1:]
				if i == 0 {
					list = slices.Clone(all[:min(len(all), maxExports)])
				}
			}
			var part []string
			switch {
			case s == ":DEFAULT":
				part = all
			case strings.HasPrefix(s, ":"):
				tags := in.globs[pkg+"::EXPORT_TAGS"]
				var l *arr
				if tags != nil && tags.hv != nil {
					l, _ = in.key(tags.hv, s[1:]).(*arr)
				}
				if l == nil {
					in.say("\"" + s[1:] + "\" is not defined in %" + pkg + "::EXPORT_TAGS\n")
					bad = true
					continue
				}
				in.charge(16 * len(l.l))
				for _, x := range l.l {
					part = append(part, in.str(x))
				}
			case strings.HasPrefix(s, "/"):
				re := in.regex(strings.Trim(s, "/"), "")
				for _, x := range allowed {
					if in.search1(re, x, 0) {
						part = append(part, x)
					}
				}
			case s[0] >= '0' && s[0] <= '9': // a version
				continue
			default:
				s = strings.TrimPrefix(s, "&")
				if !drop && !slices.Contains(allowed, s) {
					in.say("\"" + s + "\" is not exported by the " + pkg + " module\n")
					bad = true
					continue
				}
				part = []string{s}
			}
			if drop {
				list = slices.DeleteFunc(list, func(s string) bool { return slices.Contains(part, s) })
				continue
			}
			in.charge(16 * len(part))
			list = append(list, part...)
		}
		if bad {
			in.die("Can't continue after import errors")
		}
	}
	for _, s := range list {
		if s = strings.TrimPrefix(s, "&"); s != "" && !in.importFrom(pkg, to, s) && word(s[0]) {
			in.glob(to + "::" + s).cv = in.declare(pkg + "::" + s) // its text may come later
			in.export(to, "&", s)
		}
	}
}

const maxExports = 2000

func init() {
	natives["Exporter"] = map[string]native{
		"import": func(in *Interp, a []any, _ byte) any {
			pkg := in.str(arg(a, 0))
			to, level := in.f.pkg, in.int(in.glob("Exporter::ExportLevel").scalar())
			for i := len(in.frames) - 1; level > 0 && i > 0; i-- {
				if level--; level == 0 {
					to = in.frames[i-1].pkg
				}
			}
			if pkg == "Exporter" { // use Exporter 'import'
				for _, v := range a[1:] {
					if in.str(v) == "import" {
						in.glob(to + "::import").cv = in.sub("Exporter::import")
					}
				}
				return lst{}
			}
			in.exporter(pkg, to, a[min(1, len(a)):])
			return lst{}
		},
		"export_to_level": func(in *Interp, a []any, _ byte) any {
			level := in.int(arg(a, 1))
			to := in.f.pkg
			for i := len(in.frames) - 1; level > 0 && i > 0; i-- {
				if in.frames[i].discard {
					continue
				}
				level--
				to = in.frames[i-1].pkg
			}
			in.exporter(in.str(arg(a, 0)), to, a[min(3, len(a)):])
			return lst{}
		},
		"export_ok_tags": func(in *Interp, a []any, _ byte) any { return in.tagged(a, "EXPORT_OK") },
		"export_tags":    func(in *Interp, a []any, _ byte) any { return in.tagged(a, "EXPORT") },
	}
	natives["Exporter::Heavy"] = natives["Exporter"]
	natives["constant"] = map[string]native{"import": func(in *Interp, a []any, _ byte) any {
		if len(a) < 2 {
			return lst{}
		}
		set := func(name string, v any) {
			full := in.f.pkg + "::" + name
			in.glob(full).cv = &code{name: name, pkg: in.f.pkg, constant: true, value: v}
			in.export(in.f.pkg, "&", name)
			in.proto(full, "")
		}
		if h, ok := in.plain(a[1]).(*hash); ok {
			for _, e := range h.ents {
				if e.c != nil {
					set(e.k, in.get(e.c))
				}
			}
			return lst{}
		}
		name := in.str(a[1])
		if name == "" || !word(name[0]) || digit(name[0]) {
			in.die("Constant name '" + name + "' has invalid characters")
		}
		switch len(a) {
		case 2:
			set(name, lst{})
		case 3:
			set(name, in.plain(a[2]))
		default:
			l := make(lst, 0, 8)
			for _, v := range a[2:] {
				l = append(l, in.plain(v))
			}
			set(name, l)
		}
		return lst{}
	}}
	inherit := func(base bool) native {
		return func(in *Interp, a []any, _ byte) any {
			pkg := in.f.pkg
			norequire := false
			for _, v := range a[min(1, len(a)):] {
				s := in.str(v)
				if s == "-norequire" {
					norequire = true
					continue
				}
				if !norequire && (!base || !in.known(s)) {
					in.require(strings.ReplaceAll(s, "::", "/") + ".pm")
				}
				isa := in.glob(pkg + "::ISA").array()
				in.charge(72)
				isa.l = append(isa.l, &cell{v: s})
			}
			return lst{}
		}
	}
	natives["parent"] = map[string]native{"import": inherit(false)}
	natives["base"] = map[string]native{"import": inherit(true)}
	natives["overload"] = map[string]native{
		"import": func(in *Interp, a []any, _ byte) any {
			if in.over == nil {
				in.over = map[string]map[string]any{}
			}
			m := in.over[in.f.pkg]
			if m == nil {
				m = map[string]any{}
				in.over[in.f.pkg] = m
			}
			for i := 1; i+1 < len(a); i += 2 {
				in.charge(100)
				m[in.str(a[i])] = in.plain(a[i+1])
			}
			return lst{}
		},
		"unimport": func(in *Interp, _ []any, _ byte) any { delete(in.over, in.f.pkg); return lst{} },
		"StrVal":   func(in *Interp, a []any, _ byte) any { return in.plainText(arg(a, 0)) },
		"Overloaded": func(in *Interp, a []any, _ byte) any {
			p := blessed(in.plain(arg(a, 0)))
			if p == "" {
				p = in.str(arg(a, 0))
			}
			return boolean(in.search(p, 0, func(p string) bool { return in.over[p] != nil }))
		},
		"Method": func(in *Interp, a []any, _ byte) any {
			p := blessed(in.plain(arg(a, 0)))
			if c := in.overloaded(p, in.str(arg(a, 1))); c != nil {
				return c
			}
			return nil
		},
	}
	of := func(in *Interp, v any) string {
		v = in.plain(v)
		if p := blessed(v); p != "" {
			return p
		}
		if isRef(v) {
			return kind(v)
		}
		return in.str(v)
	}
	natives["UNIVERSAL"] = map[string]native{
		"isa": func(in *Interp, a []any, _ byte) any {
			p, what := of(in, arg(a, 0)), in.str(arg(a, 1))
			return boolean(p != "" && in.isa(p, what) || kind(in.plain(arg(a, 0))) == what && what != "")
		},
		"DOES": func(in *Interp, a []any, _ byte) any { return boolean(in.isa(of(in, arg(a, 0)), in.str(arg(a, 1)))) },
		"can": func(in *Interp, a []any, _ byte) any {
			p := of(in, arg(a, 0))
			if p == "" || isRef(in.plain(arg(a, 0))) && blessed(in.plain(arg(a, 0))) == "" {
				return ""
			}
			if c := in.method(p, in.str(arg(a, 1))); c != nil {
				return c
			}
			return ""
		},
		"VERSION": func(in *Interp, a []any, _ byte) any {
			p := of(in, arg(a, 0))
			var v any
			if g := in.globs[p+"::VERSION"]; g != nil {
				v = in.get(g.scalar())
			}
			if len(a) > 1 && versionOf(in.str(a[1])) > versionOf(in.str(v)) {
				in.die(p + " version " + in.str(a[1]) + " required--this is only version " + in.str(v))
			}
			return v
		},
	}
}

func (in *Interp) tagged(a []any, to string) any {
	pkg := in.f.pkg
	tags := in.glob(pkg + "::EXPORT_TAGS").hash()
	l := in.glob(pkg + "::" + to).array()
	if len(a) == 0 {
		for _, e := range tags.ents {
			in.charge(16)
			a = append(a, e.k)
		}
	}
	for _, v := range a {
		if t, ok := in.key(tags, in.str(v)).(*arr); ok {
			in.charge(8 * len(t.l))
			l.l = append(l.l, t.l...)
		}
	}
	return lst{}
}

// plainText is a value without what a package makes of it as text.
func (in *Interp) plainText(v any) string {
	if v = in.plain(v); isRef(v) {
		return in.address(v)
	}
	return in.str(v)
}

// key is what a hash has under a name, or nil.
func (in *Interp) key(h *hash, k string) any {
	if c := h.find(k); c != nil {
		return in.get(c)
	}
	return nil
}

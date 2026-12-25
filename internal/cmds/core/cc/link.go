package cc

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Program is one that can run.
type Program struct {
	fns    []*fn
	datas  []*data // that begin with a value: first those that are only read
	text   int64   // where they begin
	split  int64   // where those begin that can be written
	size   int64   // with what is zero at the start
	rel    []fixup
	own    int64   // memory of each thread
	tls    []*data // what it starts with
	entry  int64
	ending int64
	weight int // of all this in memory
}

// fixup is an address in the image that depends on where the program is.
type fixup struct {
	at  int64
	to  int64
	far bool
}

const textAt = 0x1000

// at is the function at an address in the program.
func (x *Program) at(off uint64) (*fn, int) {
	if i := (off - textAt) / 16; off >= textAt && i < uint64(len(x.fns)) && off%16 == 0 {
		return x.fns[i], int(i)
	}
	return nil, -1
}

func (x *Program) native(off uint64) int {
	if i := off / 16; i < uint64(len(natives)) && off%16 == 0 {
		return int(i)
	}
	return -1
}

// Source is what a compiler is given.
type Source struct {
	Name string
	Text string
}

// Compile says how gcc was called, and what it can read.
type Compile struct {
	Open                              func(name string) (string, bool)
	Dirs                              []string
	Defines                           []string // as directives
	UTF8                              bool
	Quiet, All, Extra, Strict, Strong bool // -w -Wall -Wextra -Werror -O1 or more
	Pedantic                          bool
	Narrow                            bool // -m32, for which there is no library
	Now                               time.Time
	Ctx                               context.Context // whose holding the memory is charged to, and with which the work ends
	Unknown                           func(what string)
}

// Unit is a source that has been read, as an object file has it.
type Unit struct {
	Text string // the source with the headers it includes, which can be read again anywhere
	Says string // the messages
	Bad  bool   // there is no object
	Big  bool   // because it is too large
	Gone bool   // because nobody waits for it any more
	Key  string // of the caller's, to tell of
	u    *unit
}

// Read compiles one source.
func (c *Compile) Read(s Source) (r Unit) {
	d := newDiag(c.Ctx)
	d.utf8, d.quiet, d.all, d.extra, d.strict, d.hard, d.pedantic = c.UTF8, c.Quiet, c.All, c.Extra, c.Strict, c.Strong, c.Pedantic
	p := &parser{prep: &prep{diag: d, open: c.Open, dirs: c.Dirs, once: map[string]bool{}, now: c.Now, main: s.Name, unread: c.Unknown, narrow: c.Narrow}, unit: &unit{name: s.Name, texts: map[string]*sym{}}, lack: c.Unknown}
	defer func() {
		switch e := recover(); e {
		case nil:
		case any(stopped{}):
			r.Bad = true
		case any(errTooLarge):
			r.Bad, r.Big = true, true
		case any(gone{}):
			r.Bad, r.Gone = true, true
		default:
			panic(e)
		}
		if r.Says = d.messages(); d.errors > 0 {
			r.Bad = true
		}
		if r.Bad {
			r.u, r.Text = nil, ""
		}
		d.done(len(r.Text) + r.u.weight())
		if strings.Contains(r.Says, "fatal error: ") {
			r.Says += "compilation terminated.\n"
		} else if d.strict && d.warnings > 0 {
			r.Bad = true
			r.Says += "cc1: all warnings being treated as errors\n"
		}
	}()
	p.predefine(c.Defines)
	p.enter(s.Name, s.Text, false, place{})
	id := len(p.files) - 1
	p.scopes = []*scope{outermost()}
	p.advance()
	p.program()
	b := p.text(2 * maxText)
	for i, d := range c.Defines { // from the command line
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(d)
	}
	b.WriteString("\n# 1 \"" + strings.ReplaceAll(s.Name, `"`, "") + "\"\n")
	p.bundle(id, b)
	r.Text = p.kept(b)
	if d.errors == 0 {
		for _, f := range p.unit.fns {
			compile(d.toll, f, p.lack)
		}
	}
	r.u = p.unit
	return r
}

// weight is about how much memory a unit takes.
func (u *unit) weight() (n int) {
	if u == nil {
		return 0
	}
	n = 4 << 10 // its tables
	for _, f := range u.fns {
		n += f.weight()
	}
	for _, s := range u.datas {
		n += 512 + len(s.data.b) + 48*len(s.data.rel)
	}
	return n
}

func (f *fn) weight() int {
	n := 1024 + stepSize*len(f.code)
	for _, m := range f.jumps {
		n += jumpSize * len(m)
	}
	return n
}

// outermost has the types that need no declaration.
func outermost() *scope {
	s := &scope{names: map[string]*sym{}, tags: map[string]*typ{}}
	for n, t := range map[string]*typ{"__int128_t": wideT, "__uint128_t": uwideT, "_Float128": ldoubleT, "__float128": ldoubleT, "_Float64": doubleT, "_Float32": floatT} {
		s.names[n] = &sym{name: n, what: isType, t: t, global: true, fixed: true}
	}
	return s
}

// maxOut is how much of that there may be.
const maxOut = 16 << 20

// Tokens is what gcc -E prints. big is true if it was too much.
func (c *Compile) Tokens(s Source) (out, says string, ok, big bool) {
	d := newDiag(c.Ctx)
	d.utf8, d.quiet = c.UTF8, c.Quiet
	p := &prep{diag: d, open: c.Open, dirs: c.Dirs, once: map[string]bool{}, now: c.Now, main: s.Name, unread: c.Unknown, narrow: c.Narrow}
	b := p.text(maxOut)
	defer func() {
		switch e := recover(); e {
		case nil, any(stopped{}):
		case any(gone{}):
			return
		case any(errTooLarge):
			big = true
			return
		default:
			panic(e)
		}
		d.done(b.Len())
		if out, says, ok = b.String(), d.messages(), d.errors == 0; strings.Contains(says, "fatal error: ") {
			says += "compilation terminated.\n"
		}
	}()
	p.predefine(c.Defines)
	fmt.Fprintf(b, "# 0 %q\n# 0 \"<built-in>\"\n# 0 \"<command-line>\"\n# 1 \"/usr/include/stdc-predef.h\" 1 3 4\n# 0 \"<command-line>\" 2\n# 1 %q\n", s.Name, s.Name)
	p.enter(s.Name, s.Text, false, place{})
	at := place{file: int32(len(p.files) - 1), line: 1}
	for {
		t := p.next()
		if t.kind == eof {
			break
		}
		if t.at.file != at.file || t.at.line != at.line {
			if t.at.file == at.file && t.at.line > at.line && t.at.line-at.line < 8 {
				b.Repeat("\n", int(t.at.line-at.line))
			} else {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				fmt.Fprintf(b, "# %d %q\n", t.at.line, p.nameOf(t.at))
			}
			if at = t.at; at.col > 1 {
				b.Repeat(" ", min(int(at.col)-1, 200))
			}
		} else if t.space {
			b.WriteByte(' ')
		}
		b.WriteString(t.s)
	}
	b.WriteByte('\n')
	p.take(b.Len()) // the caller has it for a while
	return
}

// Again reads what Read made of a source.
func Again(ctx context.Context, text string) Unit {
	c := &Compile{Quiet: true, Ctx: ctx}
	return c.Read(Source{Name: "a.c", Text: text})
}

// Missing is a name that nothing defines.
type Missing struct {
	Name, File, In, Key string
	At                  int64
	Fixed               bool   // from data that is only read
	Math                bool   // -lm has it, or the like
	Says                string // it is there, but the linker warns of it
}

// Twice is one that two files define.
type Twice struct{ Name, File, First, Key, FirstKey string }

// Link puts units together. libs are the names of -l. An error says that it was too much, or that nobody waits for it.
func Link(ctx context.Context, units []Unit, libs []string, shared bool) (x *Program, missing []Missing, twice []Twice, err error) {
	o := newToll(ctx, func(err error) { panic(broken{err}) })
	defer func() {
		switch e := recover().(type) {
		case nil:
		case broken:
			x, missing, twice, err = nil, nil, nil, e.error
		default:
			panic(e)
		}
		o.done(0) // what stays is part of the units
	}()
	x = &Program{}
	names := map[string]*sym{}
	from := map[string]*unit{}
	keys := map[*unit]string{}
	var all []*unit
	for _, u := range units {
		all = append(all, u.u)
		keys[u.u] = u.Key
	}
	have := map[string]bool{"": true}
	for _, l := range libs {
		have[l] = true
	}
	define := func(u *unit) {
		for n, s := range u.names {
			o.take(nodeSize)
			if (s.fn == nil && s.data == nil) || s.static {
				continue
			}
			if old := names[n]; old != nil && u.name != libName {
				if len(twice) == maxTold {
					continue
				}
				twice = append(twice, Twice{n, u.name, from[n].name, keys[u], keys[from[n]]})
				continue
			} else if old != nil {
				continue
			}
			names[n], from[n] = s, u
		}
	}
	for _, u := range all {
		define(u)
	}
	found := map[*sym]target{}
	var own bool
	var resolve func(s *sym) (target, bool)
	index := map[*fn]int64{}
	resolve = func(s *sym) (target, bool) {
		if t, ok := found[s]; ok {
			return t, true
		}
		d := s
		if s.fn == nil && s.data == nil {
			if d = names[s.name]; d == nil {
				name := strings.TrimPrefix(s.name, "__builtin_")
				for _, n := range []string{s.name, name} {
					if i, ok := nativeAt[n]; ok && have[natives[i].lib] {
						t := target{n: int64(i), kind: 'n'}
						found[s] = t
						return t, true
					}
				}
				if !own {
					own = true
					l := library()
					define(l)
					all = append(all, l)
					return resolve(s)
				}
				return target{}, false
			}
		}
		t := target{s: d, kind: 'd'}
		if d.fn != nil {
			i, ok := index[d.fn]
			if !ok {
				i = int64(len(x.fns))
				index[d.fn] = i
				x.fns = append(x.fns, d.fn)
			}
			t = target{n: i, kind: 'f'}
		}
		found[s] = t
		return t, true
	}
	for _, u := range all {
		for _, f := range u.fns {
			_, _ = resolve(f.s)
		}
	}
	start, _ := resolve(&sym{name: "__start"})
	end, _ := resolve(&sym{name: "exit"})
	// everything that is reached
	datas := []*sym{}
	seen := map[*sym]bool{}
	var reach func(l []reloc, in *fn, file *unit)
	ro := false
	add := func(s *sym, file *unit) {
		t, ok := resolve(s)
		if ok && t.kind == 'd' && !seen[t.s] {
			seen[t.s] = true
			o.take(nodeSize) // with the depth that this may go to
			datas = append(datas, t.s)
			ro = t.s.data.fixed
			reach(t.s.data.rel, nil, file)
		}
	}
	var risky []Missing
	reach = func(l []reloc, in *fn, file *unit) {
		for _, r := range l {
			o.step(20)
			if says := riskOf(r.s.name); says != "" && len(risky) < maxTold && file.name != libName && in != nil {
				risky = append(risky, Missing{Name: r.s.name, File: file.name, Key: keys[file], In: in.s.name, At: r.at * 5, Says: says})
			}
			// a call of fabs is one instruction, its address is in libm
			if _, ok := resolve(r.s); !ok || in == nil && !have["m"] && strings.HasPrefix(r.s.name, "fabs") && r.s.fn == nil {
				if len(missing) < 100 {
					_, other := nativeAt[r.s.name]
					m := Missing{Name: r.s.name, File: file.name, Key: keys[file], At: r.at * 5, Math: other, Fixed: ro}
					if in != nil {
						m.In = in.s.name
					}
					missing = append(missing, m)
				}
				continue
			}
			add(r.s, file)
		}
	}
	user := map[*fn]*unit{}
	for _, u := range all {
		for _, f := range u.fns {
			user[f] = u
		}
		if u.name != libName {
			for _, s := range u.datas {
				add(s, u)
			}
		}
	}
	for i := 0; i < len(x.fns); i++ {
		f := x.fns[i]
		if user[f].name == libName && f.s.name == "__start" {
			for _, r := range f.rel {
				if r.s.name == "main" {
					if _, ok := resolve(r.s); !ok && !shared {
						missing = append([]Missing{{Name: "main", In: "_start"}}, missing...)
					}
				} else {
					add(r.s, user[f])
				}
			}
			continue
		}
		reach(f.rel, f, user[f])
	}
	first := map[string]int{}
	for i, u := range all {
		first[keys[u]] = i
	}
	slices.SortStableFunc(missing, func(a, b Missing) int { // each object in turn, its code before its data
		return cmp.Or(cmp.Compare(first[a.Key]+int(flag(a.File != "")), first[b.Key]+int(flag(b.File != ""))), cmp.Compare(flag(a.In == ""), flag(b.In == "")))
	})
	if len(missing) > 0 || len(twice) > 0 || shared {
		return nil, append(risky, missing...), twice, nil
	}
	at := up(textAt+int64(len(x.fns))*16, pageSize)
	x.text = at
	for _, fixed := range []bool{true, false} {
		if !fixed {
			at = up(at, pageSize)
			x.split = at
		}
		for _, zero := range []bool{false, true} {
			for _, s := range datas {
				d := s.data
				if (d.fixed && len(d.rel) == 0) != fixed || (d.b == nil && len(d.rel) == 0) != zero {
					continue
				}
				if s.thread {
					continue
				}
				at = up(at, max(d.align, 1))
				d.at = at
				if at += max(d.size, 1); d.b != nil {
					x.datas = append(x.datas, d)
				}
				x.weight += len(d.b)
			}
		}
	}
	x.size = at
	for _, s := range datas {
		if d := s.data; s.thread {
			x.own = up(x.own, max(d.align, 1))
			d.at = x.own
			if x.own += d.size; d.b != nil {
				x.tls = append(x.tls, d)
			}
			x.weight += len(d.b)
		}
	}
	offset := func(t target) (int64, bool) {
		switch t.kind {
		case 'n':
			return t.n * 16, true
		case 'f':
			return textAt + t.n*16, false
		}
		return t.s.data.at, false
	}
	for _, s := range datas {
		for _, r := range s.data.rel {
			t, _ := resolve(r.s)
			to, far := offset(t)
			o.take(32)
			x.rel = append(x.rel, fixup{at: s.data.at + r.at, to: to + r.add, far: far})
		}
	}
	for _, f := range x.fns {
		if x.weight += f.weight(); f.done {
			continue
		}
		f.done = true
		for _, r := range f.rel {
			t, ok := resolve(r.s)
			in := &f.code[r.at]
			if !ok {
				*in = ins{op: opTrap}
				continue
			}
			if in.op == opCall {
				if in.imm = t.n; t.kind == 'n' {
					in.op = opLib
				}
				continue
			}
			to, far := offset(t)
			in.imm = to + r.add
			in.sh = pick[uint8](far, 1, 0)
		}
	}
	x.entry, x.ending = start.n, end.n
	return x, risky, nil, nil
}

// maxTold is how much the linker says of one kind.
const maxTold = 1000

type broken struct{ error }

// riskOf is what the linker says of a function that nobody should call.
func riskOf(name string) string {
	switch name {
	case "gets":
		return "the `gets' function is dangerous and should not be used."
	case "mktemp":
		return "the use of `mktemp' is dangerous, better use `mkstemp' or `mkdtemp'"
	case "tmpnam", "tempnam", "tmpnam_r":
		return "the use of `" + name + "' is dangerous, better use `mkstemp'"
	}
	return ""
}

// Name is a symbol of an object.
type Name struct {
	Name                   string
	Func, Defined, Private bool
	Zero, Fixed            bool // of data
	Size                   int64
}

// Names are the symbols that nm lists: what a unit defines, and what it takes from elsewhere.
func (u Unit) Names() (l []Name) {
	if u.u == nil {
		return nil
	}
	seen := map[*sym]bool{}
	add := func(s *sym) {
		if seen[s] || s.name == "" || strings.HasPrefix(s.name, "__builtin_") && s.fn == nil {
			return
		}
		seen[s] = true
		n := Name{Name: s.name, Func: s.what == isFunc, Defined: s.fn != nil || s.data != nil, Private: s.static}
		if s.fn != nil {
			n.Size = int64(len(s.fn.code)) * 5
		} else if s.data != nil {
			n.Size, n.Zero, n.Fixed = s.data.size, s.data.b == nil && len(s.data.rel) == 0, s.data.fixed
		}
		l = append(l, n)
	}
	for _, f := range u.u.fns {
		add(f.s)
		for _, r := range f.rel {
			add(r.s)
		}
	}
	for _, s := range u.u.datas {
		add(s)
		for _, r := range s.data.rel {
			add(r.s)
		}
	}
	return l
}

type target struct {
	kind byte // n for one of ours, f for a function, d for data
	n    int64
	s    *sym
}

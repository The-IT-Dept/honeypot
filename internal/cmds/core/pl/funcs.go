package pl

import (
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// builtin is one of Perl's own functions. Its spec has a letter for each argument, those after ; may be missing: S a
// scalar, _ one that is $_ if it is missing, A an array, H a hash or an array, C a variable, F a file handle, L all that
// follows, and M the same as variables.
type builtin struct {
	spec    string
	f       func(in *Interp, a []any, want byte) any
	special func(c *compiler, n *node, w byte)
	lib     string
}

// least is how many arguments it has to have.
func (b *builtin) least() int {
	if i := strings.IndexByte(b.spec, ';'); i >= 0 {
		return i
	}
	return len(strings.TrimRight(b.spec, "LM_"))
}

// filled is a with an undef for each argument that it has to have and lacks, as open(@x) does. Perl compiles no such thing.
func (b *builtin) filled(a []any) []any {
	n := b.least()
	if n < len(b.spec) && b.spec[n] == '_' {
		n++
	}
	for len(a) < n {
		a = append(a, nil)
	}
	return a
}

var builtins map[string]*builtin

func opFn(in *Interp, i *ins) {
	var l []any
	if i.a < 0 {
		l = in.keep(in.list())
	} else {
		n := len(in.stack) - i.a
		l = in.keep(in.stack[n:])
		clear(in.stack[n:])
		in.stack = in.stack[:n]
	}
	want := in.want(i.b)
	in.fname = i.s
	b := i.x.(*builtin)
	in.give(b.f(in, b.filled(l), want), want)
}

func opHandleName(in *Interp, i *ins) { in.name = i.s }

// arg is argument i, or nil.
func arg(a []any, i int) any {
	if i < len(a) {
		return a[i]
	}
	return nil
}

func (in *Interp) ok(err error) any {
	if err != nil {
		in.errno(unix.Err(err))
		return ""
	}
	return int64(1)
}

// each file of a list, and how many went well.
func (in *Interp) count(l []any, f func(name string) error) any {
	n := int64(0)
	for _, v := range l {
		in.step(20)
		if err := f(in.os.Path(in.str(v))); err != nil {
			in.errno(unix.Err(err))
		} else {
			n++
		}
	}
	return n
}

func text(f func(in *Interp, s string) string) func(in *Interp, a []any, want byte) any {
	return func(in *Interp, a []any, _ byte) any {
		s := in.str(a[0])
		in.step(len(s) / 64)
		return f(in, s)
	}
}

func number(f func(x float64) float64) func(in *Interp, a []any, want byte) any {
	return func(in *Interp, a []any, _ byte) any { return whole(f(in.float(a[0]))) }
}

func (in *Interp) random() uint64 { // splitmix64
	in.rnd += 0x9e3779b97f4a7c15
	z := in.rnd
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

func mapBytes(in *Interp, s string, f func(c byte) byte) string {
	in.sized(len(s))
	b := []byte(s)
	for i, c := range b {
		b[i] = f(c)
	}
	return string(b)
}

func upper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 32
	}
	return c
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// deadly is what die and warn do with their arguments.
func (in *Interp) message(a []any, none string) any {
	if len(a) == 1 && isRef(in.plain(a[0])) {
		return in.plain(a[0])
	}
	s := in.join(a, "")
	if s == "" {
		old := in.get(in.at.scalar())
		if isRef(old) && none == "Died" {
			return old
		}
		if s = in.str(old); s == "" {
			s = none
		} else if none == "Died" {
			s += "\t...propagated"
		} else {
			s += "\t...caught"
		}
	}
	if !strings.HasSuffix(s, "\n") {
		s += in.where()
	}
	return s
}

func (in *Interp) throw(v any) {
	if !in.warning {
		if c, ok := in.handler("__DIE__").(*code); ok {
			in.warning = true
			func() {
				defer func() { in.warning = false }()
				in.call(c, []any{v}, wVoid)
			}()
		}
	}
	panic(&died{v})
}

func (in *Interp) broken2(t time.Time, want byte) any {
	if want != wList {
		return t.Format("Mon Jan _2 15:04:05 2006")
	}
	dst := int64(0)
	if t.IsDST() {
		dst = 1
	}
	return lst{int64(t.Second()), int64(t.Minute()), int64(t.Hour()), int64(t.Day()), int64(t.Month()) - 1, int64(t.Year()) - 1900, int64(t.Weekday()), int64(t.YearDay()) - 1, dst}
}

func (in *Interp) moment(a []any) time.Time {
	if len(a) == 0 || in.plain(a[0]) == nil && len(a) == 0 {
		return in.Now()
	}
	return time.Unix(max(-1<<40, min(in.int(a[0]), 1<<40)), 0)
}

func (in *Interp) keys(v any, k, val bool, want byte) any {
	switch h := v.(type) {
	case *hash:
		if h.iter = 0; want != wList {
			return int64(h.live)
		}
		in.charge(40 * h.live)
		in.step(len(h.ents) / 8)
		l := make(lst, 0, h.live)
		for _, e := range h.ents {
			if e.c == nil {
				continue
			}
			if k {
				l = append(l, e.k)
			}
			if val {
				l = append(l, e.c)
			}
		}
		return l
	case *arr:
		if h.iter = 0; want != wList {
			return int64(len(h.l))
		}
		in.charge(40 * len(h.l))
		l := make(lst, 0, len(h.l))
		for i := range h.l {
			if k {
				l = append(l, int64(i))
			} else {
				l = append(l, in.elem(h, i))
			}
		}
		return l
	}
	return nil
}

func (in *Interp) shift(a *arr, end bool) any {
	if len(a.l) == 0 {
		return nil
	}
	i := 0
	if end {
		i = len(a.l) - 1
	}
	c := a.l[i]
	a.l[i] = nil
	if end {
		a.l = a.l[:i]
	} else {
		a.l = a.l[1:]
	}
	if len(a.l) == 0 {
		a.l = nil
	}
	if c == nil {
		return nil
	}
	return in.get(c)
}

func (in *Interp) cells(l []any) []*cell {
	in.charge(64 * len(l))
	n := make([]*cell, len(l))
	for i, v := range l {
		n[i] = &cell{v: in.plain(v)}
	}
	return n
}

func (in *Interp) splice(a *arr, args []any, want byte) any {
	size := int64(len(a.l))
	from := int64(0)
	if len(args) > 0 {
		if from = in.int(args[0]); from < 0 {
			if from += size; from < 0 {
				in.die("Modification of non-creatable array value attempted, subscript " + in.str(args[0]))
			}
		}
		from = min(from, size)
	}
	n := size - from
	if len(args) > 1 && in.plain(args[1]) != nil {
		if n = in.int(args[1]); n < 0 {
			n = max(0, size-from+n)
		}
		n = min(n, size-from)
	}
	out := make(lst, 0, 8)
	in.charge(16 * int(n))
	for _, c := range a.l[from : from+n] {
		if c == nil {
			out = append(out, nil)
		} else {
			out = append(out, in.get(c))
		}
	}
	var put []*cell
	if len(args) > 2 {
		put = in.cells(args[2:])
	}
	in.charge(8 * (len(put) + 1))
	in.step(len(a.l) / 64)
	a.l = slices.Replace(a.l, int(from), int(from+n), put...)
	if want != wList && len(out) == 0 {
		return nil
	}
	return out
}

// chomp takes the end of a line off, and chop the last character.
func (in *Interp) chomp(l []any, chop bool) any {
	n, last := int64(0), ""
	rs := in.get(in.glob("main::/").scalar())
	sep := in.str(rs)
	for _, v := range l {
		c, ok := v.(*cell)
		if !ok || in.get(c) == nil {
			continue
		}
		s := in.str(in.get(c))
		switch {
		case chop:
			if s != "" {
				last = s[len(s)-1:]
				in.set(c, s[:len(s)-1])
			}
		case rs == nil:
		case sep == "":
			if t := strings.TrimRight(s, "\n"); t != s {
				n += int64(len(s) - len(t))
				in.set(c, t)
			}
		default:
			if t, ok := strings.CutSuffix(s, sep); ok {
				n += int64(len(sep))
				in.set(c, t)
			}
		}
	}
	if chop {
		return last
	}
	return n
}

func (in *Interp) substr(a []any) any {
	s := in.str(a[0])
	var n any
	if len(a) > 2 {
		n = in.plain(a[2])
	}
	lo, hi, ok := span(len(s), in.int(a[1]), n, in)
	if !ok {
		return nil
	}
	if len(a) > 3 {
		c, is := a[0].(*cell)
		if !is {
			in.die("Can't modify constant item in substr")
		}
		r := in.str(a[3])
		in.sized(len(s) + len(r))
		in.set(c, s[:lo]+r+s[hi:])
	}
	return in.part(s, lo, hi)
}

func (in *Interp) index(a []any, last bool) any {
	s, t := in.str(a[0]), in.str(a[1])
	in.step(len(s) / 256)
	if last {
		end := len(s)
		if len(a) > 2 {
			end = int(max(0, min(in.int(a[2]), int64(len(s)))))
		}
		if len(a) > 2 && in.int(a[2]) < 0 && t != "" {
			return int64(-1)
		}
		return int64(strings.LastIndex(s[:min(len(s), end+len(t))], t))
	}
	from := 0
	if len(a) > 2 {
		from = int(max(0, min(in.int(a[2]), int64(len(s)))))
	}
	if i := strings.Index(s[from:], t); i >= 0 {
		return int64(from + i)
	}
	return int64(-1)
}

// oct reads what oct and hex do, base 0 for either as the text says.
func oct(s string, base int) any {
	s = strings.TrimSpace(s)
	t := strings.ToLower(strings.ReplaceAll(s[:min(len(s), 200)], "_", ""))
	switch {
	case strings.HasPrefix(t, "0x"):
		base, t = 16, t[2:]
	case strings.HasPrefix(t, "x"):
		base, t = 16, t[1:]
	case base == 16:
	case strings.HasPrefix(t, "0b"):
		base, t = 2, t[2:]
	case strings.HasPrefix(t, "b"):
		base, t = 2, t[1:]
	default:
		base, t = 8, strings.TrimPrefix(strings.TrimPrefix(t, "0"), "o")
	}
	all := "0123456789abcdef"[:base]
	i := 0
	for i < len(t) && strings.IndexByte(all, t[i]) >= 0 {
		i++
	}
	n, err := strconv.ParseUint("0"+t[:i], base, 64)
	if err != nil {
		f := 0.0
		for _, c := range []byte(t[:i]) {
			f = f*float64(base) + float64(strings.IndexByte(all, c))
		}
		return f
	}
	return unsigned(n)
}

func (in *Interp) reverse(a []any, want byte) any {
	if want != wList {
		if len(a) == 0 {
			a = []any{in.get(in.glob("main::_").scalar())}
		}
		s := in.join(a, "")
		in.sized(len(s))
		b := []byte(s)
		slices.Reverse(b)
		return string(b)
	}
	slices.Reverse(a)
	return lst(a)
}

func (in *Interp) caller(a []any, want byte) any {
	n := int64(0)
	if len(a) > 0 {
		n = in.int(a[0])
	}
	for i := len(in.frames) - 1; i > 0; i-- {
		f := in.frames[i]
		if f.discard {
			continue
		}
		if n > 0 {
			n--
			continue
		}
		by := in.frames[i-1]
		if want != wList {
			return by.pkg
		}
		l := lst{by.pkg, by.p.file, int64(by.line)}
		if len(a) > 0 {
			name := "(eval)"
			if f.sub != nil {
				if name = f.sub.pkg + "::" + f.sub.name; f.sub.name == "" {
					name = f.sub.pkg + "::__ANON__"
				}
			}
			l = append(l, name, boolean(f.args != nil), map[byte]any{wVoid: nil, wScalar: "", wList: int64(1)}[f.want])
		}
		return l
	}
	if want != wList {
		return nil
	}
	return lst{}
}

func (in *Interp) perm(v any) fs.FileMode { return unix.FileMode(in.int(v)) }

func init() {
	quiet := func(v any) func(*Interp, []any, byte) any { return func(*Interp, []any, byte) any { return v } }
	builtins = map[string]*builtin{
		"length": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			v := in.plain(a[0])
			if v == nil {
				return nil
			}
			return int64(len(in.str(v)))
		}},
		"lc": {spec: "_", f: text(func(in *Interp, s string) string { return mapBytes(in, s, lower) })},
		"fc": {spec: "_", f: text(func(in *Interp, s string) string { return mapBytes(in, s, lower) })},
		"uc": {spec: "_", f: text(func(in *Interp, s string) string { return mapBytes(in, s, upper) })},
		"ucfirst": {spec: "_", f: text(func(in *Interp, s string) string {
			if s == "" {
				return s
			}
			in.sized(len(s))
			return string([]byte{upper(s[0])}) + s[1:]
		})},
		"lcfirst": {spec: "_", f: text(func(in *Interp, s string) string {
			if s == "" {
				return s
			}
			in.sized(len(s))
			return string([]byte{lower(s[0])}) + s[1:]
		})},
		"quotemeta": {spec: "_", f: text(func(in *Interp, s string) string {
			b := in.build()
			for i := range len(s) {
				if !word(s[i]) {
					_ = b.WriteByte('\\')
				}
				_ = b.WriteByte(s[i])
			}
			return in.built(b)
		})},
		"chr": {spec: "_", f: func(in *Interp, a []any, _ byte) any { return string(chr(in.int(a[0]))) }},
		"ord": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			if s := in.str(a[0]); s != "" {
				return int64(s[0])
			}
			return int64(0)
		}},
		"hex":    {spec: "_", f: func(in *Interp, a []any, _ byte) any { return oct(in.str(a[0]), 16) }},
		"oct":    {spec: "_", f: func(in *Interp, a []any, _ byte) any { return oct(in.str(a[0]), 0) }},
		"index":  {spec: "SS;S", f: func(in *Interp, a []any, _ byte) any { return in.index(a, false) }},
		"rindex": {spec: "SS;S", f: func(in *Interp, a []any, _ byte) any { return in.index(a, true) }},
		"substr": {spec: "CS;SS", f: func(in *Interp, a []any, _ byte) any { return in.substr(a) }, special: substrCall},
		"sprintf": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			if len(a) == 0 {
				return ""
			}
			return in.sprintf(in.str(a[0]), a[1:])
		}},
		"join":    {spec: "SL", f: func(in *Interp, a []any, _ byte) any { return in.join(a[1:], in.str(a[0])) }},
		"reverse": {spec: "L", f: func(in *Interp, a []any, want byte) any { return in.reverse(a, want) }},
		"chomp":   {spec: "M", f: func(in *Interp, a []any, _ byte) any { return in.chomp(a, false) }},
		"chop":    {spec: "M", f: func(in *Interp, a []any, _ byte) any { return in.chomp(a, true) }},
		"split": {spec: "SSS", special: splitCall, lib: "-", f: func(in *Interp, a []any, want byte) any {
			limit := int64(0)
			if len(a) > 2 {
				limit = in.int(a[2])
			}
			var p *prog
			awk := false
			switch v := in.plain(a[0]).(type) {
			case *regex:
				p = v.p
			case *prog:
				p = v
			default:
				if s := in.str(v); s == " " {
					p, awk = in.regex(`\s+`, ""), true
				} else {
					p = in.regex(s, "")
				}
			}
			if p.src == "^" {
				p = in.regex("^", "m")
			}
			l := in.splitUp(p, in.str(a[1]), limit, awk)
			if want != wList {
				return int64(len(l))
			}
			return lst(l)
		}},
		"pack": {spec: "SL", f: func(in *Interp, a []any, _ byte) any { return in.pack(in.str(a[0]), a[1:]) }},
		"unpack": {spec: "S_", f: func(in *Interp, a []any, want byte) any {
			l := in.unpack(in.str(a[0]), in.str(a[1]))
			if want != wList && len(l) > 0 {
				return l[0]
			}
			return lst(l)
		}},
		"crypt": {spec: "SS", f: func(in *Interp, a []any, _ byte) any {
			h, ok := unix.Crypt(in.os.Ctx, in.str(a[0]), in.str(a[1]))
			if !ok {
				return nil
			}
			return h
		}},
		"vec": {spec: "SSS", f: func(in *Interp, a []any, _ byte) any { return in.vec(in.str(a[0]), in.int(a[1]), in.int(a[2])) }},
		"pos": {spec: ";C", f: func(in *Interp, a []any, _ byte) any {
			c := in.glob("main::_").scalar()
			if len(a) > 0 {
				c, _ = a[0].(*cell)
			}
			if c == nil || c.x == nil || c.x.pos == 0 {
				return nil
			}
			return int64(c.x.pos - 1)
		}},
		"study": {spec: "_", f: quiet(int64(1))},
		"lock":  {spec: "S", f: quiet(int64(1))},
		"abs": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			if n, ok := in.num(a[0]).(int64); ok && n != math.MinInt64 {
				return max(n, -n)
			}
			if n, _, ok := size(in.num(a[0])); ok {
				return unsigned(n)
			}
			return math.Abs(in.float(a[0]))
		}},
		"int": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			switch n := in.num(a[0]).(type) {
			case float64:
				if n, neg, ok := size(math.Trunc(n)); ok && !neg {
					return unsigned(n)
				} else if ok {
					return -int64(n) //nolint:gosec // it fits
				}
				return math.Trunc(n)
			default:
				return n
			}
		}},
		"sqrt": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			x := in.float(a[0])
			if x < 0 {
				in.die("Can't take sqrt of " + fmtNum(x))
			}
			return whole(math.Sqrt(x))
		}},
		"log": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			x := in.float(a[0])
			if x <= 0 {
				in.die("Can't take log of " + fmtNum(x))
			}
			return whole(libm.Log(x))
		}},
		"exp": {spec: "_", f: number(libm.Exp)}, "sin": {spec: "_", f: number(libm.Sin)}, "cos": {spec: "_", f: number(libm.Cos)},
		"atan2": {spec: "SS", f: func(in *Interp, a []any, _ byte) any { return whole(libm.Atan2(in.float(a[0]), in.float(a[1]))) }},
		"rand": {spec: ";S", f: func(in *Interp, a []any, _ byte) any {
			n := 1.0
			if len(a) > 0 {
				if n = in.float(a[0]); n == 0 {
					n = 1
				}
			}
			return n * float64(in.random()>>11) / (1 << 53)
		}},
		"srand": {spec: ";S", f: func(in *Interp, a []any, _ byte) any {
			n := in.random() >> 32
			if len(a) > 0 {
				n = in.bits(a[0])
			}
			in.rnd = n
			return unsigned(n)
		}},
		"push": {spec: "AL", f: func(in *Interp, a []any, _ byte) any {
			l := a[0].(*arr)
			if len(l.l) > maxSlots {
				panic(outOfMemory{})
			}
			l.l = append(l.l, in.cells(a[1:])...)
			return int64(len(l.l))
		}},
		"unshift": {spec: "AL", f: func(in *Interp, a []any, _ byte) any {
			l := a[0].(*arr)
			in.charge(8 * len(l.l))
			l.l = append(in.cells(a[1:]), l.l...)
			return int64(len(l.l))
		}},
		"pop":    {spec: ";A", special: shiftCall, f: func(in *Interp, a []any, _ byte) any { return in.shift(a[0].(*arr), true) }},
		"shift":  {spec: ";A", special: shiftCall, f: func(in *Interp, a []any, _ byte) any { return in.shift(a[0].(*arr), false) }},
		"splice": {spec: "AL", f: func(in *Interp, a []any, want byte) any { return in.splice(a[0].(*arr), a[1:], want) }},
		"keys":   {spec: "H", f: func(in *Interp, a []any, want byte) any { return in.keys(a[0], true, false, want) }},
		"values": {spec: "H", f: func(in *Interp, a []any, want byte) any { return in.keys(a[0], false, true, want) }},
		"each": {spec: "H", f: func(in *Interp, a []any, want byte) any {
			h, ok := a[0].(*hash)
			if l, is := a[0].(*arr); is {
				if l.iter >= len(l.l) {
					l.iter = 0
					return lst{}
				}
				i := l.iter
				if l.iter++; want != wList {
					return int64(i)
				}
				if l.l[i] == nil {
					in.charge(48)
					l.l[i] = &cell{}
				}
				return lst{int64(i), l.l[i]}
			}
			if !ok {
				in.die("Type of argument to each on reference must be unblessed hashref or arrayref")
			}
			e := h.next()
			if e == nil {
				return lst{}
			}
			if want != wList {
				return e.k
			}
			return lst{e.k, e.c}
		}},
		"wantarray": {spec: "", f: func(in *Interp, _ []any, _ byte) any {
			return map[byte]any{wVoid: nil, wScalar: int64(0), wList: int64(1)}[in.f.want]
		}},
		"bless": {spec: "S;S", f: func(in *Interp, a []any, _ byte) any {
			pkg := in.f.pkg
			if len(a) > 1 {
				if pkg = in.str(a[1]); pkg == "" {
					pkg = "main"
				}
			}
			in.glob(pkg + "::") // there is such a package from now on
			switch v := a[0].(type) {
			case *arr:
				v.pkg = pkg
			case *hash:
				v.pkg = pkg
			case *code:
				v.bless = pkg
			case *glob:
				v.bless = pkg
			case *regex:
				r := *v
				r.bless = pkg
				return &r
			case sref:
				if v.c.x == nil {
					v.c.x = &extra{}
				}
				v.c.x.pkg = pkg
			default:
				in.die("Can't bless non-reference value")
			}
			return a[0]
		}},
		"ref": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			v := in.plain(a[0])
			if b := blessed(v); b != "" {
				return b
			}
			return kind(v)
		}},
		"caller":  {spec: ";S", f: func(in *Interp, a []any, want byte) any { return in.caller(a, want) }},
		"defined": {spec: "_", special: definedCall},
		"exists":  {spec: "S", special: existsCall},
		"delete":  {spec: "S", special: deleteCall},
		"undef":   {spec: ";S", special: undefCall},
		"scalar":  {spec: "S", special: func(c *compiler, n *node, w byte) { c.expr(n.a[0], wScalar); c.one(w) }},
		"prototype": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			name := ""
			if c, ok := in.plain(a[0]).(*code); ok {
				name = c.pkg + "::" + c.name
			} else {
				name = qualify(strings.TrimPrefix(in.str(a[0]), "&"), in.f.pkg)
			}
			if p, ok := in.protos[name]; ok {
				return p
			}
			return nil
		}},
		"die": {spec: "L", f: func(in *Interp, a []any, _ byte) any { in.throw(in.message(a, "Died")); return nil }},
		"warn": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			in.warn(in.str(in.message(a, "Warning: something's wrong")))
			return int64(1)
		}},
		"exit": {spec: ";S", f: func(in *Interp, a []any, _ byte) any {
			n := int64(0)
			if len(a) > 0 {
				n = in.int(a[0])
			}
			panic(leave{int(n & 255)})
		}},
		"time":  {spec: "", f: func(in *Interp, _ []any, _ byte) any { return in.Now().Unix() }},
		"times": {spec: "", f: func(*Interp, []any, byte) any { return lst{0.02, 0.0, int64(0), int64(0)} }},
		"localtime": {spec: ";S", f: func(in *Interp, a []any, want byte) any {
			return in.broken2(in.moment(a).In(in.Now().Location()), want)
		}},
		"gmtime": {spec: ";S", f: func(in *Interp, a []any, want byte) any { return in.broken2(in.moment(a).UTC(), want) }},
		"sleep": {spec: ";S", f: func(in *Interp, a []any, _ byte) any {
			if len(a) == 0 {
				return int64(in.sleep(0, true).Seconds())
			}
			d := in.int(a[0])
			if d < 0 {
				in.errn = 22
				return int64(0)
			}
			return int64(in.sleep(time.Duration(min(d, 1<<31))*time.Second, false).Seconds() + 0.5)
		}},
		"alarm": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			return int64(in.setAlarm(time.Duration(max(0, min(in.int(a[0]), 1<<31)))*time.Second).Seconds() + 0.999)
		}},
		"require":  {spec: "_", f: func(in *Interp, a []any, _ byte) any { return in.requires(a[0]) }},
		"dofile":   {spec: "S", f: func(in *Interp, a []any, want byte) any { return in.dofile(in.str(a[0]), want) }},
		"tie":      {spec: "CL", f: func(*Interp, []any, byte) any { panic(giveUp{"tie"}) }},
		"untie":    {spec: "C", f: quiet(int64(1))},
		"tied":     {spec: "C", f: quiet(nil)},
		"reset":    {spec: ";S", f: quiet(int64(1))},
		"formline": {spec: "SL", f: func(*Interp, []any, byte) any { panic(giveUp{"formline"}) }},
		"syscall":  {spec: "L", f: func(in *Interp, a []any, _ byte) any { return in.syscall(a) }},
	}
	for _, more := range []map[string]*builtin{fileFuncs(), procFuncs()} {
		for k, b := range more {
			builtins[k] = b
		}
	}
}

// syscall is for the few that programs without the right module make by number.
func (in *Interp) syscall(a []any) any {
	if len(a) == 0 {
		return int64(-1)
	}
	switch in.int(a[0]) {
	case 39:
		return int64(in.Sh.PID)
	case 102, 107:
		return int64(in.Sh.User.UID)
	case 112:
		return in.ok(in.os.Setsid())
	case 157: // prctl
		if in.int(arg(a, 1)) == 15 {
			s, _, _ := strings.Cut(in.str(arg(a, 2)), "\x00")
			in.Sh.Rename(in.os.Ctx, s, nil)
		}
		return int64(0)
	}
	in.missing("syscall " + in.str(a[0]))
	in.errn = 38
	return int64(-1)
}

// Functions whose arguments are not just values.

func substrCall(c *compiler, n *node, w byte) {
	if len(n.a) < 2 {
		panic(&syntax{text: "Not enough arguments for substr at " + c.p.file + " line " + strconv.Itoa(n.line) + ", near \"substr\""})
	}
	if len(n.a) > 3 {
		c.lval(n.a[0])
	} else {
		c.expr(n.a[0], wScalar)
	}
	for _, x := range n.a[1:] {
		c.expr(x, wScalar)
	}
	i := c.put(opFn)
	i.x, i.a, i.b = builtins["substr"], len(n.a), int(w)
}

func splitCall(c *compiler, n *node, w byte) {
	b := builtins["split"]
	switch {
	case len(n.a) == 0:
		c.x(opConst, " ")
	case n.a[0].k == "match" && n.a[0].a[0] == nil:
		m := c.pattern(n.a[0], n.a[0].a[1])
		if m.prog != nil {
			c.x(opConst, m.prog)
		} else {
			c.regexOf(n.a[0].a[1], m)
			c.x(opQr, m)
		}
	default:
		c.expr(n.a[0], wScalar)
	}
	if len(n.a) > 1 {
		c.expr(n.a[1], wScalar)
	} else {
		c.s(opVar, "main::_")
	}
	argc := 2
	if len(n.a) > 2 {
		c.expr(n.a[2], wScalar)
		argc = 3
	}
	i := c.put(opFn)
	i.x, i.a, i.b = b, argc, int(w)
}

func shiftCall(c *compiler, n *node, w byte) {
	switch {
	case len(n.a) > 0:
		if k := n.a[0].k; k != "@" && k != "@*" && k != "my" && k != "paren" {
			panic(&syntax{text: "Experimental " + n.s + " on scalar is now forbidden at " + c.p.file + " line " + strconv.Itoa(n.line) + "."})
		}
		c.arr(n.a[0], true)
	case c.p.fn.once && (c.p.fn.outer == nil):
		c.s(opGlobArr, "main::ARGV")
	default:
		c.put(opArgs)
	}
	i := c.put(opFn)
	i.x, i.a, i.b = builtins[n.s], 1, int(w)
}

func opDefined(in *Interp, i *ins) {
	switch i.a {
	case 1:
		c := in.sub(i.s)
		in.push(boolean(c != nil && !c.forward))
		return
	case 2: // defined &$name
		v := in.value()
		c, ok := v.(*code)
		if !ok && v != nil && !isRef(v) {
			c = in.sub(qualify(strings.TrimPrefix(in.str(v), "&"), i.s))
		}
		in.push(boolean(c != nil && !c.forward))
		return
	}
	in.push(boolean(in.value() != nil))
}

func definedCall(c *compiler, n *node, w byte) {
	var x *node
	if len(n.a) > 0 {
		x = n.a[0]
		for x.k == "paren" && len(x.a[0].a) == 1 {
			x = x.a[0].a[0]
		}
	}
	switch {
	case x == nil:
		c.s(opVar, "main::_")
	case x.k == "call" && x.i == 1 && x.a[0] == nil:
		i := c.put(opDefined)
		i.a, i.s = 1, x.s
		c.one(w)
		return
	case x.k == "callref" && x.i == 1 && x.a[1] == nil:
		c.expr(x.a[0], wScalar)
		i := c.put(opDefined)
		i.a, i.s = 2, c.pr.pkg
		c.one(w)
		return
	case x.k == "@" || x.k == "@*" || x.k == "%" || x.k == "%*":
		c.expr(x, wScalar)
		c.put(opNot)
		c.put(opNot)
		c.one(w)
		return
	default:
		c.expr(x, wScalar)
	}
	c.put(opDefined)
	c.one(w)
}

func opExists(in *Interp, i *ins) {
	switch i.a {
	case 'h':
		k := in.str(in.pop())
		in.push(boolean(in.pop().(*hash).find(k) != nil))
	case 'a':
		k := in.int(in.pop())
		a := in.pop().(*arr)
		if k < 0 {
			k += int64(len(a.l))
		}
		in.push(boolean(k >= 0 && k < int64(len(a.l)) && a.l[k] != nil))
	default:
		in.push(boolean(in.sub(i.s) != nil))
	}
}

func existsCall(c *compiler, n *node, w byte) {
	x := n.a[0]
	i := (*ins)(nil)
	switch x.k {
	case "hel":
		c.hash(x.a[0], true)
		c.expr(x.a[1], wScalar)
		i = c.put(opExists)
		i.a = 'h'
	case "el":
		c.arr(x.a[0], true)
		c.expr(x.a[1], wScalar)
		i = c.put(opExists)
		i.a = 'a'
	case "call":
		c.put(opExists).s = x.s
	default:
		panic(&syntax{text: "exists argument is not a HASH or ARRAY element or a subroutine at " + c.p.file + " line " + strconv.Itoa(n.line) + "."})
	}
	c.one(w)
}

func opDelete(in *Interp, i *ins) {
	want := in.want(i.b)
	switch i.a {
	case 'h':
		k := in.str(in.pop())
		in.give(in.hashDelete(in.pop().(*hash), k), want)
	case 'a':
		k := in.int(in.pop())
		a := in.pop().(*arr)
		if k < 0 {
			k += int64(len(a.l))
		}
		if k < 0 || k >= int64(len(a.l)) {
			in.give(nil, want)
			return
		}
		if k == int64(len(a.l))-1 {
			in.give(in.shift(a, true), want)
			return
		}
		c := a.l[k]
		if a.l[k] = nil; c == nil {
			in.give(nil, want)
			return
		}
		in.give(in.get(c), want)
	default:
		l := in.keep(in.list())
		h := in.pop().(*hash)
		for j, k := range l {
			l[j] = in.hashDelete(h, in.str(k))
		}
		in.give(lst(l), want)
	}
}

func deleteCall(c *compiler, n *node, w byte) {
	x := n.a[0]
	if x.k == "local" {
		c.localize(x.a[0])
		x = x.a[0]
	}
	var i *ins
	switch x.k {
	case "hel":
		c.hash(x.a[0], true)
		c.expr(x.a[1], wScalar)
		i = c.put(opDelete)
		i.a = 'h'
	case "el":
		c.arr(x.a[0], true)
		c.expr(x.a[1], wScalar)
		i = c.put(opDelete)
		i.a = 'a'
	case "hslice":
		c.hash(x.a[0], true)
		c.put(opMark)
		c.expr(x.a[1], wList)
		i = c.put(opDelete)
	default:
		panic(&syntax{text: "delete argument is not a HASH or ARRAY element or slice at " + c.p.file + " line " + strconv.Itoa(n.line) + "."})
	}
	i.b = int(w)
}

func opUndef(in *Interp, i *ins) {
	switch v := in.pop().(type) {
	case *arr:
		v.l = nil
	case *hash:
		for _, e := range v.ents {
			if v.sig && e.c != nil {
				in.handle(e.k, nil)
			}
		}
		v.clear()
	case *cell:
		in.set(v, nil)
	case *code:
		v.forward = true
	case globVal:
		if v.g.io != nil {
			in.close(v.g.io)
		}
		v.g.io, v.g.cv = nil, nil
	}
	in.give(nil, in.want(i.b))
}

func undefCall(c *compiler, n *node, w byte) {
	if len(n.a) == 0 {
		if w != wVoid {
			c.x(opConst, nil)
		}
		return
	}
	switch x := n.a[0]; x.k {
	case "@", "@*":
		c.arr(x, true)
	case "%", "%*":
		c.hash(x, true)
	case "call":
		c.s(opSub, x.s)
	case "*", "**":
		c.expr(x, wScalar)
	default:
		c.lval(x)
	}
	c.put(opUndef).b = int(w)
}

// vec is a number of n bits out of a string, the one numbered at.
func (in *Interp) vec(s string, at, n int64) any {
	if n < 1 || n > 64 || n&(n-1) != 0 {
		in.die("Illegal number of bits in vec")
	}
	if at < 0 || at > 1<<34 {
		return int64(0)
	}
	v := uint64(0)
	if n < 8 {
		if i := at * n / 8; i < int64(len(s)) {
			v = uint64(s[i]) >> (at * n % 8) & (1<<n - 1)
		}
		return int64(v) //nolint:gosec // it is small
	}
	for i := at * n / 8; i < (at+1)*n/8; i++ {
		if v <<= 8; i < int64(len(s)) {
			v |= uint64(s[i])
		}
	}
	return unsigned(v)
}

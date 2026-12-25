package pl

import (
	"crypto/md5"  //nolint:gosec // Digest::MD5
	"crypto/sha1" //nolint:gosec // Digest::SHA
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
)

// inputs are the files <> reads: those named as arguments, or the standard input.
func (in *Interp) inputs() {
	if in.Inputs != nil {
		return
	}
	a := in.get("@ARGV").(*arr)
	for _, f := range a.l {
		in.Inputs = append(in.Inputs, in.str(f))
	}
	if a.l = nil; in.Inputs == nil {
		in.Inputs = []string{"-"}
	}
}

// handle is the file a <...> or a print is about.
func (in *Interp) handle(n *node) *file {
	switch {
	case n.k == "read" && len(n.a) > 0, n.k == "$", n.k == "el", n.k == "hel", n.k == "block":
		x := n
		if n.k == "read" {
			x = n.a[0]
		}
		v := in.scalar(x)
		if c, ok := v.(*cell); ok {
			v = c.v
		}
		if f, ok := v.(*file); ok {
			return f
		}
		return in.files[in.str(v)]
	case n.k == "read" && (n.s == "" || n.s == "ARGV"):
		return nil
	case n.k == "c", n.k == "word":
		return in.files[in.str(n.v)]
	}
	if f := in.files[n.s]; f != nil {
		return f
	}
	return &file{std: -1}
}

// readLine reads up to $/, from f or from what <> stands for.
func (in *Interp) readLine(f *file) (string, bool) {
	if f == nil {
		in.inputs()
		for {
			if in.source == nil {
				if len(in.Inputs) == 0 {
					return "", false
				}
				name := in.Inputs[0]
				if in.Inputs = in.Inputs[1:]; name == "-" {
					in.source = in.files["STDIN"]
				} else {
					s, err := in.Read(name)
					if err != nil {
						_ = in.Err(fmt.Sprintf("Can't open %s: %s%s.\n", name, in.errText(err), map[bool]string{false: fmt.Sprintf(" at %s line %d", in.file, in.line)}[in.loops]))
						continue
					}
					in.charge(len(s))
					in.source = &file{name: name, data: s, std: -1, open: true}
				}
				in.get("$ARGV").(*cell).v = name
			}
			if l, ok := in.readLine(in.source); ok {
				return l, true
			}
			in.source = nil
		}
	}
	if !f.open || f.out && f.std < 0 {
		return "", false
	}
	sep := in.get("$/").(*cell).v
	c := in.get("$.").(*cell)
	in.last = f
	if f.std == 0 && !f.eof && f.data == "" {
		if sep == nil || in.str(sep) != "\n" { // all of it
			b := in.build()
			for {
				l, err := in.In()
				if err != nil {
					break
				}
				_, _ = b.WriteString(l)
			}
			f.data, f.eof = in.built(b), true
		} else {
			l, err := in.In()
			if err != nil {
				f.eof = true
				return "", false
			}
			in.charge(len(l))
			f.line++
			c.v = int64(f.line)
			return l, true
		}
	}
	if f.data == "" {
		return "", false
	}
	n := len(f.data)
	if sep != nil {
		s := in.str(sep)
		if s == "" {
			s = "\n\n"
		}
		if i := strings.Index(f.data, s); i >= 0 {
			n = i + len(s)
		}
	}
	l := f.data[:n]
	f.data = f.data[n:]
	f.line++
	c.v = int64(f.line)
	in.charge(len(l))
	return l, true
}

func (in *Interp) close(f *file) bool {
	if f == nil || !f.open {
		return false
	}
	if f.std >= 0 {
		return true
	}
	f.open = false
	if f == in.last {
		in.get("$.").(*cell).v = int64(0)
	}
	s := f.held.String()
	f.held.Reset()
	switch {
	case f.pipe != "":
		_ = in.flush()
		_, st := in.Do([]string{f.pipe, s}, in.changed(), true, false)
		in.get("$?").(*cell).v = int64(st << 8)
	case f.out && s != "":
		_ = in.Save(f.path, s, true)
	}
	return true
}

// settle writes what files hold, before anybody else looks at them.
func (in *Interp) settle() {
	_ = in.flush()
	for _, f := range in.files {
		if f.open && f.out && f.pipe == "" && f.held.Len() > 0 {
			_ = in.Save(f.path, f.held.String(), true)
			f.held.Reset()
		}
	}
}

func (in *Interp) output(n *node) any {
	args := in.eval(n.a[1], true)
	if len(n.a[1].a) == 0 && n.a[1].k == "list" {
		args = one(in.get("$_").(*cell).v)
	}
	f := in.files["STDOUT"]
	if n.a[0] != nil {
		f = in.handle(n.a[0])
	}
	ok := f != nil && f.open
	b := in.build()
	if put := func() {
		if s := b.String(); ok {
			ok = in.put(f, s)
		}
		b = in.build()
	}; n.s == "printf" {
		if len(args) > 0 {
			_, _ = b.WriteString(in.sprintf(in.str(args[0]), args[1:]))
		}
		put()
	} else {
		sep, end := in.str(in.get("$,").(*cell).v), "\n"
		if n.s != "say" {
			end = in.str(in.get("$\\").(*cell).v)
		}
		for i, v := range args {
			if in.step(1); i > 0 {
				_, _ = b.WriteString(sep)
			}
			if _, _ = b.WriteString(in.str(v)); b.Len() > 64<<10 { // not all of a long list at once
				put()
			}
		}
		_, _ = b.WriteString(end)
		put()
	}
	if !ok {
		return ""
	}
	return int64(1)
}

// put writes s to f.
func (in *Interp) put(f *file, s string) bool {
	switch f.std {
	case 1:
		in.print(s)
	case 2:
		return in.Err(s) == nil
	default:
		if !f.out {
			return false
		}
		in.charge(2 * len(s)) // it doubles as it grows
		if f.held.WriteString(s); f.held.Len() > 64<<10 && f.pipe == "" {
			_ = in.Save(f.path, f.held.String(), true)
			f.held.Reset()
		}
	}
	return true
}

func (in *Interp) sprintf(f string, args []any) string {
	b := in.build()
	arg := func() any {
		if len(args) == 0 {
			return nil
		}
		v := args[0]
		args = args[1:]
		return v
	}
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			_ = b.WriteByte(f[i])
			continue
		}
		if strings.HasPrefix(f[i:], "%v") || strings.HasPrefix(f[i:], "%*v") {
			panic(giveUp{})
		}
		s, n := cfmt.Parse(f[i+1:])
		if n == 0 {
			_ = b.WriteByte('%')
			continue
		}
		if in.step(4); s.StarWidth {
			s.SetWidth(in.int(arg()))
		}
		if s.StarPrec {
			s.SetPrec(in.int(arg()))
		}
		switch s.Verb {
		case '%':
			_ = b.WriteByte('%')
		case 'd', 'i', 'u', 'x', 'X', 'o':
			_, _ = b.WriteString(s.Int(in.int(arg())))
		case 'b', 'B':
			t := strconv.FormatUint(uint64(in.int(arg())), 2)
			if strings.Contains(s.Flags, "#") && t != "0" {
				t = "0b" + t
			}
			if strings.Contains(s.Flags, "0") && len(t) < s.Width {
				t = strings.Repeat("0", s.Width-len(t)) + t
			}
			_, _ = b.WriteString(s.Str(t))
		case 'e', 'E', 'f', 'F', 'g', 'G':
			_, _ = b.WriteString(s.Float(in.float(arg())))
		case 's':
			_, _ = b.WriteString(s.Str(in.str(arg())))
		case 'c':
			_, _ = b.WriteString(s.Str(string(rune(in.int(arg())))))
		default:
			_, _ = b.WriteString(f[i : i+n+1])
		}
		i += n
	}
	return in.built(b)
}

// each runs sort, map, grep and first.
func (in *Interp) each(n *node, list bool) []any {
	l := in.eval(n.a[1], true)
	by := func(all bool) []any {
		if n.a[0].k == "block" {
			return in.block(n.a[0], all)
		}
		return in.eval(n.a[0], all)
	}
	if n.s == "sort" {
		less := func(x, y any) int {
			s, t := in.str(x), in.str(y)
			in.step(1 + min(len(s), len(t))/256)
			return strings.Compare(s, t)
		}
		if n.a[0] != nil {
			a, b := in.get("$a").(*cell), in.get("$b").(*cell)
			less = func(x, y any) int {
				a.v, b.v = x, y
				v := by(false)
				return int(max(-1, min(1, in.int(nth(v, max(0, len(v)-1))))))
			}
		}
		in.lend(16 * len(l))
		slices.SortStableFunc(l, less)
		if !list {
			return one(int64(len(l)))
		}
		return l
	}
	src := n.a[1]
	for src.k == "list" && len(src.a) == 1 {
		src = src.a[0]
	}
	var from *arr
	if src.k == "@" || src.k == "@*" {
		from = in.array(src)
	}
	c := in.get("$_").(*cell)
	old := c.v
	defer func() { c.v = old }()
	var out []any
	for i, v := range l {
		c.v = v
		r := by(n.s == "map")
		if from != nil && i < len(from.l) {
			from.l[i] = c.v
		}
		if n.s == "map" {
			out = append(out, r...)
		} else if len(r) > 0 && in.truth(r[len(r)-1]) {
			if out = append(out, v); n.s == "first" {
				return out
			}
		}
		in.lend(16 * (1 + len(r)))
	}
	if !list {
		return one(int64(len(out)))
	}
	return out
}

func (in *Interp) open(n *node) []any {
	if len(n.a) < 2 {
		panic(giveUp{})
	}
	var l []string
	for _, x := range n.a[1:] {
		for _, v := range in.eval(x, true) {
			if _, ok := v.(*cell); ok {
				panic(giveUp{}) // a file in memory
			}
			l = append(l, in.str(v))
		}
	}
	mode, name := "<", strings.TrimSpace(append(l, "")[0])
	if len(l) >= 2 {
		mode, name = strings.TrimSpace(l[0]), l[1]
		for _, w := range l[2:] {
			name = in.concat(name, " ", w)
		}
		mode, _, _ = strings.Cut(mode, ":")
		mode = strings.TrimSpace(mode)
	} else {
		for _, m := range []string{"+<", "+>", ">>", ">&", "<&", ">", "<", "|"} {
			if strings.HasPrefix(name, m) {
				mode, name = m, strings.TrimSpace(name[len(m):])
				break
			}
		}
		if mode == "|" {
			mode = "|-"
		} else if strings.HasSuffix(name, "|") {
			mode, name = "-|", strings.TrimSuffix(name, "|")
		}
	}
	f := &file{name: name, std: -1, open: true, path: name}
	in.settle()
	switch mode {
	case "<", "+<":
		s, err := in.Read(name)
		if err != nil {
			return in.failed(err)
		}
		in.charge(len(s))
		f.data = s
	case ">", ">>", "+>":
		f.out = true
		if name == "-" {
			f.std = 1
			break
		}
		if err := in.Save(name, "", mode == ">>"); err != nil {
			return in.failed(err)
		}
	case "-|":
		_ = in.flush()
		s, _ := in.sh(name, true)
		in.charge(len(s))
		f.data = s
	case "|-":
		f.out, f.pipe = true, name
	case ">&", "<&", ">&=", "<&=": // a copy of another
		o := in.files[strings.TrimPrefix(strings.TrimSpace(name), "=")]
		if o == nil {
			return one(int64(1))
		}
		f = o
	default:
		in.die("Unknown open() mode '%s'", mode)
	}
	if len(in.files) > 500 {
		return in.failed(syscall.ENOSPC)
	}
	x := n.a[0]
	switch x.k {
	case "word", "c", "fh":
		k := x.s
		if x.k != "fh" {
			k = in.str(x.v)
		}
		if old := in.files[k]; old != nil && old.std < 0 {
			in.close(old)
		}
		in.files[k] = f
	default:
		if v := in.scalar(x); v != nil && x.k == "$" {
			if old, ok := v.(*file); ok {
				in.close(old)
			}
		}
		in.assign(x, f)
		in.files[fmt.Sprintf(" %p", f)] = f
	}
	in.get("$!").(*cell).v = fault{25, "Inappropriate ioctl for device"} // what looking for a terminal leaves there
	return one(int64(in.PID + 1))
}

// span is the part of a string substr is about.
func (in *Interp) span(n *node, size int) (from, to int) {
	i := in.int(in.scalar(n.a[1]))
	if i < 0 {
		i = max(0, i+int64(size))
	}
	from = int(min(i, int64(size)))
	to = size
	if len(n.a) > 2 {
		if v := in.scalar(n.a[2]); v != nil {
			k := in.int(v)
			if k < 0 {
				to = max(from, size+int(max(k, -int64(size))))
			} else {
				to = from + int(min(k, int64(size-from)))
			}
		}
	}
	return from, to
}

func (in *Interp) method(n *node, list bool) []any {
	on := in.scalar(n.a[0])
	var args []any
	if len(n.a) > 1 {
		args = in.eval(n.a[1], true)
	}
	name := in.str(on)
	switch {
	case n.s == "new" && strings.HasPrefix(name, "IO::Socket"):
		h := map[string]string{}
		for i := 0; i+1 < len(args); i += 2 {
			h[strings.ToLower(in.str(args[i]))] = in.str(args[i+1])
		}
		if len(args) == 1 {
			h["peeraddr"] = in.str(args[0])
		}
		addr, port := h["peeraddr"]+h["peerhost"], h["peerport"]
		if addr == "" {
			panic(giveUp{})
		}
		if a, p, ok := strings.Cut(addr, ":"); ok {
			addr, port = a, p
		}
		err := in.Dial(addr, port)
		in.step(1024)
		in.failed(err)
		in.get("$@").(*cell).v = "IO::Socket::INET: connect: " + in.errText(err)
		return one(nil)
	case n.s == "autoflush":
		return one(int64(1))
	}
	if f, ok := on.(*file); ok {
		switch n.s {
		case "close":
			return one(boolean(in.close(f)))
		case "print", "say", "printf":
			v := []any{f}
			return one(in.output(&node{k: "print", s: n.s, a: []*node{{k: "block", a: []*node{{k: "values", v: v}}}, {k: "values", v: args}}}))
		case "getline":
			if l, ok := in.readLine(f); ok {
				return one(l)
			}
			return one(nil)
		}
	}
	if o, ok := on.(*object); ok || in.subs[n.s] != nil {
		if c := in.subs[n.s]; c != nil {
			return in.call(c, append([]any{on}, args...), list)
		}
		in.die("Can't locate object method \"%s\" via package \"%s\"", n.s, o.class)
	}
	if on == nil {
		in.die("Can't call method \"%s\" on an undefined value", n.s)
	}
	if name != "" && kind(on) == "" && !strings.Contains(modules, " "+name+" ") {
		in.die("Can't locate object method \"%s\" via package \"%s\" (perhaps you forgot to load \"%s\"?)", n.s, name, name)
	}
	panic(giveUp{})
}

func (in *Interp) fn(n *node, list bool) []any {
	// First those that are about a variable, not about its value.
	arg := func(i int) *node {
		if i < len(n.a) {
			return n.a[i]
		}
		return &node{k: "$", s: "_"}
	}
	switch n.s {
	case "open":
		return in.open(n)
	case "push", "unshift":
		a := in.array(arg(0))
		var l []any
		for _, x := range n.a[1:] {
			l = append(l, in.eval(x, true)...)
		}
		in.charge(16 * len(l))
		if n.s == "push" {
			a.l = append(a.l, l...)
		} else {
			in.lend(16 * len(a.l))
			a.l = slices.Concat(l, a.l)
		}
		return one(int64(len(a.l)))
	case "shift", "pop":
		var a *arr
		if len(n.a) > 0 {
			a = in.array(n.a[0])
		} else if _, ok := in.global.vars["@_"]; ok {
			a = in.get("@_").(*arr)
		} else {
			a = in.get("@ARGV").(*arr)
		}
		if len(a.l) == 0 {
			return one(nil)
		}
		v := a.l[0]
		if n.s == "shift" {
			a.l = a.l[1:]
		} else {
			v = a.l[len(a.l)-1]
			a.l = a.l[:len(a.l)-1]
		}
		return one(v)
	case "splice":
		a := in.array(arg(0))
		from, to := 0, len(a.l)
		if len(n.a) > 1 {
			from, to = in.span(&node{a: n.a[:min(3, len(n.a))]}, len(a.l))
		}
		var with []any
		for _, x := range n.a[min(3, len(n.a)):] {
			with = append(with, in.eval(x, true)...)
		}
		in.charge(16 * len(with))
		in.lend(32 * len(a.l))
		out := slices.Clone(a.l[from:to])
		a.l = slices.Concat(a.l[:from], with, a.l[to:])
		return out
	case "keys", "values", "each":
		x := arg(0)
		if x.k == "@" || x.k == "@*" {
			a := in.array(x)
			if in.lend(24 * len(a.l)); n.s == "values" {
				return slices.Clone(a.l)
			}
			var l []any
			for i := range a.l {
				in.step(1)
				l = append(l, int64(i))
			}
			return l
		}
		h := in.hashOf(x)
		if n.s == "each" {
			if h.at >= len(h.keys) {
				h.at = 0
				return nil
			}
			k := h.keys[h.at]
			h.at++
			return []any{k, h.m[k]}
		}
		if h.at = 0; !list {
			return one(int64(len(h.keys)))
		}
		in.lend(32 * len(h.keys))
		var l []any
		for _, k := range h.keys {
			if in.step(1); n.s == "keys" {
				l = append(l, k)
			} else {
				l = append(l, h.m[k])
			}
		}
		return l
	case "exists", "delete", "defined":
		return in.about(n, arg(0))
	case "undef":
		if len(n.a) > 0 {
			switch x := n.a[0]; x.k {
			case "@", "@*", "%", "%*":
				in.assignList(x, nil)
			default:
				in.assign(x, nil)
			}
		}
		return one(nil)
	case "chomp", "chop":
		x := arg(0)
		cut := func(s string) string {
			if n.s == "chop" {
				return s[:max(0, len(s)-1)]
			}
			return strings.TrimSuffix(s, in.str(in.get("$/").(*cell).v))
		}
		if isList(x) && x.k != "paren" || x.k == "paren" && isList(x.a[0]) && x.a[0].k != "list" {
			a := in.array(x)
			for i, v := range a.l {
				a.l[i] = cut(in.str(v))
			}
			return one(int64(len(a.l)))
		}
		for (x.k == "paren" || x.k == "list") && len(x.a) == 1 {
			x = x.a[0]
		}
		if x.k == "assign" || x.k == "my" && x.v != true {
			in.eval(x, false)
			for (x.k == "assign" || x.k == "my" || x.k == "paren") && len(x.a) > 0 {
				x = x.a[0]
			}
		}
		if isList(x) {
			a := in.array(x)
			for i, v := range a.l {
				a.l[i] = cut(in.str(v))
			}
			return one(int64(len(a.l)))
		}
		v := in.scalar(x)
		s := in.str(v)
		if t := cut(s); t != s {
			in.assign(x, t)
			return one(int64(1))
		}
		return one(int64(0))
	case "scalar":
		return one(in.scalar(arg(0)))
	case "wantarray":
		return one(boolean(in.list1))
	case "close", "eof", "fileno", "binmode", "select":
		if len(n.a) == 0 {
			if n.s == "eof" {
				return one(boolean(in.source == nil && len(in.Inputs) == 0 || in.source != nil && in.source.data == "" && in.source.std < 0))
			}
			return one("main::STDOUT")
		}
		if n.s == "select" && len(n.a) == 4 {
			t := in.float(in.scalar(n.a[3]))
			_ = in.flush()
			in.Sleep(time.Duration(min(max(t, 0), 1e6) * float64(time.Second)))
			in.step(1024)
			return one(int64(0))
		}
		f := in.handle(n.a[0])
		switch n.s {
		case "close":
			return one(boolean(in.close(f)))
		case "eof":
			return one(boolean(f == nil || f.data == "" && (f.std != 0 || f.eof)))
		case "fileno":
			if f == nil {
				return one(nil)
			}
			return one(int64(map[bool]int{true: f.std, false: 3}[f.std >= 0]))
		}
		return one("main::STDOUT")
	case "substr":
		s := in.str(in.scalar(arg(0)))
		if len(n.a) < 2 {
			in.die("Not enough arguments for substr")
		}
		from, to := in.span(n, len(s))
		if len(n.a) > 3 {
			in.assign(n.a[0], in.concat(s[:from], in.str(in.scalar(n.a[3])), s[to:]))
		}
		return one(s[from:to])
	case "split":
		return in.splitUp(n, list)
	case "read", "sysread":
		f := in.handle(n.a[0])
		if len(n.a) < 3 || f == nil {
			return one(nil)
		}
		if f.std == 0 && f.data == "" {
			if l, ok := in.readLine(f); ok {
				f.data = l
			}
		}
		k := int(min(max(in.int(in.scalar(n.a[2])), 0), int64(len(f.data))))
		in.assign(n.a[1], f.data[:k])
		f.data = f.data[k:]
		return one(int64(k))
	case "syswrite":
		return one(in.output(&node{k: "print", s: "print", a: []*node{n.a[0], {k: "list", a: n.a[1:2]}}}))
	case "opendir", "readdir", "closedir":
		return in.dirs(n, list)
	case "socket":
		if len(n.a) > 0 {
			f := &file{name: "socket", std: -1, open: true}
			if x := n.a[0]; x.k == "word" || x.k == "c" {
				in.files[in.str(x.v)] = f
			} else {
				in.assign(x, f)
			}
		}
		return one(int64(1))
	}
	var l []any
	for _, x := range n.a {
		single := strings.Contains(unaries+" index rindex atan2 rename ", " "+n.s+" ")
		if l = append(l, in.eval(x, !single)...); single && len(l) == 0 {
			l = one(nil)
		}
	}
	if len(n.a) == 0 && strings.Contains(" lc uc lcfirst ucfirst length chr ord int hex oct abs sqrt log exp sin cos quotemeta ", " "+n.s+" ") {
		l = one(in.get("$_").(*cell).v)
	}
	return in.plain(n.s, l, list)
}

func (in *Interp) about(n, x *node) []any {
	switch x.k {
	case "el":
		a, i := in.array(x.a[0]), in.int(in.scalar(x.a[1]))
		if i < 0 {
			i += int64(len(a.l))
		}
		has := i >= 0 && i < int64(len(a.l))
		switch n.s {
		case "defined":
			return one(boolean(has && a.l[i] != nil))
		case "exists":
			return one(boolean(has))
		}
		if !has {
			return one(nil)
		}
		v := a.l[i]
		if a.l[i] = nil; int(i) == len(a.l)-1 {
			a.l = a.l[:i]
		}
		return one(v)
	case "hel":
		h, k := in.hashOf(x.a[0]), in.str(in.scalar(x.a[1]))
		v, has := h.m[k]
		switch n.s {
		case "defined":
			return one(boolean(v != nil))
		case "exists":
			return one(boolean(has))
		}
		in.step(len(h.keys) / 1024)
		return one(h.del(k))
	case "hslice":
		h := in.hashOf(x.a[0])
		var l []any
		for _, k := range in.eval(x.a[1], true) {
			in.step(1 + len(h.keys)/1024)
			l = append(l, h.del(in.str(k)))
		}
		return l
	case "call":
		return one(boolean(in.subs[x.s] != nil))
	case "@", "@*":
		return one(boolean(len(in.array(x).l) > 0))
	}
	return one(boolean(in.scalar(x) != nil))
}

func (in *Interp) splitUp(n *node, list bool) []any {
	s, most := "", 0
	if len(n.a) > 1 {
		s = in.str(in.scalar(n.a[1]))
	} else {
		s = in.str(in.get("$_").(*cell).v)
	}
	if len(n.a) > 2 {
		most = int(min(max(in.int(in.scalar(n.a[2])), -1), 1<<20))
	}
	var re *rx.Regexp
	pat := " "
	if len(n.a) > 0 {
		if x := n.a[0]; x.k == "match" {
			v := in.scalar(x.a[1])
			if r, ok := v.(*regex); ok {
				re = r.re
			} else if pat = in.str(v); pat == " " {
				pat = "[ ]"
			}
			if re == nil {
				re = in.compile(pat, x.v.(*pattern).flags)
			}
		} else if v := in.scalar(x); v != nil {
			if r, ok := v.(*regex); ok {
				re = r.re
			} else {
				pat = in.str(v)
			}
		}
	}
	if re == nil {
		if pat == " " {
			s = strings.TrimLeft(s, " \t\n\r\f")
			pat = `\s+`
		}
		re = in.compile(pat, "")
	}
	var l []any
	at := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, 1<<18) {
		if most > 0 && len(l) >= most-1 {
			break
		}
		if m[1] == m[0] && (m[0] == 0 || m[0] >= len(s)) || m[1] == 0 {
			continue
		}
		l = append(l, s[at:m[0]])
		for i := 2; i+1 < len(m); i += 2 {
			if m[i] >= 0 {
				l = append(l, s[m[i]:m[i+1]])
			} else {
				l = append(l, nil)
			}
		}
		at = m[1]
		in.charge(16 + 8*len(m))
	}
	if s != "" {
		l = append(l, s[at:])
	}
	for most == 0 && len(l) > 0 && in.str(l[len(l)-1]) == "" {
		l = l[:len(l)-1]
	}
	if !list {
		return one(int64(len(l)))
	}
	return l
}

func (in *Interp) dirs(n *node, list bool) []any {
	if len(n.a) == 0 {
		return one(nil)
	}
	var f *file
	if n.s == "opendir" {
		if len(n.a) < 2 {
			return one(nil)
		}
		l, err := in.List(in.str(in.scalar(n.a[1])))
		if err != nil {
			return in.failed(err)
		}
		in.charge(32 * len(l))
		f = &file{std: -1, open: true, dir: append([]string{".", ".."}, l...)}
		if x := n.a[0]; x.k == "word" || x.k == "c" {
			in.files[in.str(x.v)] = f
		} else {
			in.assign(x, f)
		}
		return one(int64(1))
	}
	if f = in.handle(n.a[0]); f == nil || n.s == "closedir" {
		return one(int64(1))
	}
	if list {
		var l []any
		for _, d := range f.dir {
			l = append(l, d)
		}
		f.dir = nil
		return l
	}
	if len(f.dir) == 0 {
		return one(nil)
	}
	d := f.dir[0]
	f.dir = f.dir[1:]
	return one(d)
}

func (in *Interp) command(l []any) (words []string) {
	in.lend(16 * len(l))
	for _, v := range l {
		words = append(words, in.str(v))
	}
	return words
}

// plain has the functions that only want values.
func (in *Interp) plain(name string, l []any, list bool) []any {
	at := func(i int) any {
		if i < len(l) {
			return l[i]
		}
		return nil
	}
	s := in.str(at(0))
	f := func() float64 { return in.float(at(0)) }
	if !strings.Contains(" length ref bless chr ord ", " "+name+" ") {
		in.touch(len(s))
	}
	did := func(op string) []any { // on each file
		ok := int64(0)
		in.settle()
		for _, v := range l {
			if err := in.File(op, []string{in.str(v)}); err != nil {
				in.failed(err)
			} else {
				ok++
			}
		}
		return one(ok)
	}
	switch name {
	case "sprintf":
		return one(in.sprintf(s, l[min(1, len(l)):]))
	case "system", "exec":
		in.settle()
		if len(l) == 0 {
			return one(int64(-1))
		}
		st := 0
		if w := in.command(l); len(w) == 1 {
			_, st = in.sh(w[0], false)
		} else {
			_, st = in.Do(w, in.changed(), false, false)
			if in.step(1024); st == 127 {
				in.get("$!").(*cell).v = fault{2, "No such file or directory"}
				in.get("$?").(*cell).v = int64(-1)
			}
		}
		if in.get("$?").(*cell).v == int64(-1) && st == 127 {
			return one(map[bool]any{true: int64(0), false: int64(-1)}[name == "exec"])
		}
		if name == "exec" {
			in.held = nil
			panic(leave{st})
		}
		in.get("$?").(*cell).v = int64(st << 8)
		return one(int64(st << 8))
	case "die":
		if len(l) == 1 && kind(l[0]) != "" {
			panic(&died{l[0]})
		}
		t := in.join(l, "")
		if t == "" {
			t = "Died"
		}
		if !strings.HasSuffix(t, "\n") {
			t = in.concat(t, fmt.Sprintf(" at %s line %d%s.\n", in.file, in.line, in.reading()), "")
		}
		panic(&died{t})
	case "warn", "carp":
		t := in.join(l, "")
		if t == "" {
			t = "Warning: something's wrong"
		}
		if !strings.HasSuffix(t, "\n") {
			t = in.concat(t, fmt.Sprintf(" at %s line %d%s.\n", in.file, in.line, in.reading()), "")
		}
		_ = in.Err(t)
		return one(int64(1))
	case "exit":
		panic(leave{int(in.int(at(0)) & 255)})
	case "join":
		return one(in.join(l[min(1, len(l)):], s))
	case "reverse":
		if list {
			slices.Reverse(l)
			return l
		}
		t := in.join(l, "")
		in.sized(len(t))
		b := []byte(t)
		slices.Reverse(b)
		return one(string(b))
	case "length":
		if at(0) == nil {
			return one(nil)
		}
		return one(int64(len(s)))
	case "uc":
		in.sized(len(s))
		return one(strings.ToUpper(s))
	case "lc", "fc":
		in.sized(len(s))
		return one(strings.ToLower(s))
	case "ucfirst":
		return one(in.concat(strings.ToUpper(s[:min(1, len(s))]), s[min(1, len(s)):], ""))
	case "lcfirst":
		return one(in.concat(strings.ToLower(s[:min(1, len(s))]), s[min(1, len(s)):], ""))
	case "ord":
		if s == "" {
			return one(int64(0))
		}
		return one(int64(s[0]))
	case "chr":
		if n := in.int(at(0)); n < 256 {
			return one(string([]byte{byte(max(0, n))}))
		}
		return one(string(rune(in.int(at(0)))))
	case "hex", "oct":
		t := strings.TrimSpace(s)
		t = strings.ReplaceAll(strings.ToLower(t[:min(len(t), 4<<10)]), "_", "")
		base := 8
		if b, ok := strings.CutPrefix(t, "0x"); ok || name == "hex" {
			t, base = b, 16
		} else if b, ok := strings.CutPrefix(t, "0b"); ok {
			t, base = b, 2
		}
		n, _ := strconv.ParseUint(t, base, 63)
		return one(int64(n))
	case "int":
		if v, ok := in.num(at(0)).(float64); ok {
			return one(whole(math.Trunc(v)))
		}
		return one(in.num(at(0)))
	case "abs":
		return one(whole(math.Abs(f())))
	case "sqrt":
		if f() < 0 {
			in.die("Can't take sqrt of %s", in.str(at(0)))
		}
		return one(whole(math.Sqrt(f())))
	case "log":
		if f() <= 0 {
			in.die("Can't take log of %s", in.str(at(0)))
		}
		return one(whole(libm.Log(f())))
	case "exp":
		return one(whole(libm.Exp(f())))
	case "sin":
		return one(whole(libm.Sin(f())))
	case "cos":
		return one(whole(libm.Cos(f())))
	case "atan2":
		return one(whole(libm.Atan2(f(), in.float(at(1)))))
	case "floor":
		return one(whole(math.Floor(f())))
	case "ceil":
		return one(whole(math.Ceil(f())))
	case "rand":
		n := f()
		if n == 0 {
			n = 1
		}
		in.rnd++
		return one(rand.New(rand.NewPCG(in.rnd, uint64(in.Now().UnixNano()))).Float64() * n) //nolint:gosec // rand is not for secrets
	case "srand":
		return one(int64(42))
	case "time":
		return one(in.Now().Unix())
	case "times":
		return []any{0.02, 0.0, 0.0, 0.0}
	case "localtime", "gmtime":
		t := in.Now().UTC()
		if len(l) > 0 {
			t = time.Unix(in.int(at(0)), 0).UTC()
		}
		if !list {
			return one(t.Format("Mon Jan _2 15:04:05 2006"))
		}
		return []any{int64(t.Second()), int64(t.Minute()), int64(t.Hour()), int64(t.Day()), int64(t.Month() - 1), int64(t.Year() - 1900), int64(t.Weekday()), int64(t.YearDay() - 1), int64(0)}
	case "strftime":
		if len(l) < 7 {
			panic(giveUp{})
		}
		n := func(i int) int { return int(min(max(in.int(at(i)), -4000), 4000)) }
		return one(cfmt.Time(s, time.Date(n(6)+1900, time.Month(n(5)+1), n(4), n(3), n(2), n(1), 0, time.UTC)))
	case "sleep", "usleep":
		_ = in.flush()
		t := f()
		if name == "usleep" {
			t /= 1e6
		}
		in.Sleep(time.Duration(min(max(t, 0), 1e7) * float64(time.Second)))
		in.step(1024)
		return one(in.int(at(0)))
	case "index", "rindex":
		t := in.str(at(1))
		if len(l) > 2 {
			i := int(min(max(in.int(at(2)), 0), int64(len(s))))
			if name == "rindex" {
				return one(int64(strings.LastIndex(s[:min(len(s), i+len(t))], t)))
			}
			if j := strings.Index(s[i:], t); j >= 0 {
				return one(int64(i + j))
			}
			return one(int64(-1))
		}
		if name == "rindex" {
			return one(int64(strings.LastIndex(s, t)))
		}
		return one(int64(strings.Index(s, t)))
	case "ref":
		return one(kind(at(0)))
	case "bless":
		class := "main"
		if len(l) > 1 {
			class = in.str(at(1))
		}
		return one(&object{at(0), class})
	case "quotemeta":
		b := in.build()
		for i := range len(s) {
			if !word(s[i]) && s[i] < 0x80 {
				_ = b.WriteByte('\\')
			}
			_ = b.WriteByte(s[i])
		}
		return one(in.built(b))
	case "unlink", "rmdir":
		return did(name)
	case "mkdir", "chdir", "mkpath", "rmtree":
		in.settle()
		if err := in.File(name, []string{s}); err != nil {
			return in.failed(err)
		}
		return one(int64(1))
	case "rename", "move", "copy", "symlink", "link":
		in.settle()
		if err := in.File(name, []string{s, in.str(at(1))}); err != nil {
			return in.failed(err)
		}
		return one(int64(1))
	case "chmod", "chown", "utime", "kill":
		k := min(1, len(l))
		if name == "chown" || name == "utime" {
			k = min(2, len(l))
		}
		mode := strconv.FormatInt(in.int(at(0)), 8)
		if name == "kill" {
			mode = s
		}
		ok := int64(0)
		for _, v := range l[k:] {
			if err := in.File(name, []string{mode, in.str(v)}); err != nil {
				in.failed(err)
			} else {
				ok++
			}
		}
		return one(ok)
	case "readlink":
		return one(nil)
	case "glob":
		var r []any
		for w := range strings.FieldsSeq(s) {
			for _, g := range in.Glob(w) {
				in.charge(32)
				r = append(r, g)
			}
		}
		return r
	case "stat", "lstat":
		v := in.Test('S', s)
		if v == nil {
			return nil
		}
		return v.([]any)
	case "fork":
		return one(int64(in.PID + 1))
	case "wait", "waitpid":
		return one(int64(-1))
	case "getppid":
		return one(int64(in.PID - 1))
	case "umask":
		return one(int64(0o22))
	case "alarm", "binmode", "study", "lock", "setsid", "setsockopt", "shutdown", "utf8", "pos", "caller":
		if name == "caller" || name == "pos" {
			panic(giveUp{})
		}
		return one(int64(0))
	case "hostname":
		return one(in.Name)
	case "getcwd", "cwd":
		return one(in.Dir())
	case "basename":
		in.sized(len(s))
		return one(path.Base(s))
	case "dirname":
		in.sized(len(s))
		return one(path.Dir(s))
	case "getlogin":
		return one("root")
	case "PF_INET", "AF_INET":
		return one(int64(2))
	case "SOCK_STREAM", "SOL_SOCKET":
		return one(int64(1))
	case "SOCK_DGRAM", "SO_REUSEADDR":
		return one(int64(2))
	case "SOMAXCONN":
		return one(int64(4096))
	case "INADDR_ANY":
		return one("\x00\x00\x00\x00")
	case "getprotobyname":
		return one(map[string]int64{"tcp": 6, "udp": 17, "icmp": 1}[s])
	case "inet_aton", "gethostbyname":
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			b := a.As4()
			return one(string(b[:]))
		}
		if s == "localhost" {
			return one("\x7f\x00\x00\x01")
		}
		return one(nil)
	case "inet_ntoa":
		if a, ok := netip.AddrFromSlice([]byte(s)); ok && a.Is4() {
			return one(a.String())
		}
		in.die("Bad arg length for Socket::inet_ntoa, length is %d, should be 4", len(s))
	case "sockaddr_in", "pack_sockaddr_in":
		if len(in.str(at(1))) != 4 {
			in.die("Bad arg length for Socket::pack_sockaddr_in, length is %d, should be 4", len(in.str(at(1))))
		}
		b := []byte{2, 0}
		b = binary.BigEndian.AppendUint16(b, uint16(in.int(at(0))))
		return one(string(b) + in.str(at(1)) + "\x00\x00\x00\x00\x00\x00\x00\x00")
	case "connect":
		a := in.str(at(1))
		if len(a) != 16 {
			in.die("Not enough arguments for connect")
		}
		ip, _ := netip.AddrFromSlice([]byte(a[4:8]))
		err := in.Dial(ip.String(), strconv.Itoa(int(a[2])<<8|int(a[3])))
		in.step(1024)
		return in.failed(err)
	case "encode_base64":
		end := "\n"
		if len(l) > 1 {
			end = in.str(at(1))
		}
		b := in.build()
		for len(s) > 0 {
			n := min(57, len(s))
			_, _ = b.WriteString(base64.StdEncoding.EncodeToString([]byte(s[:n])))
			_, _ = b.WriteString(end)
			s = s[n:]
		}
		return one(in.built(b))
	case "decode_base64":
		t := in.mapped(s, func(r rune) rune {
			if r == '+' || r == '/' || r < 0x80 && word(byte(r)) && r != '_' {
				return r
			}
			return -1
		})
		in.sized(len(t))
		b, _ := base64.RawStdEncoding.DecodeString(t)
		return one(string(b))
	case "md5_hex":
		in.lend(len(s))
		h := md5.Sum([]byte(s)) //nolint:gosec // see above
		return one(hex.EncodeToString(h[:]))
	case "sha1_hex":
		in.lend(len(s))
		h := sha1.Sum([]byte(s)) //nolint:gosec // see above
		return one(hex.EncodeToString(h[:]))
	case "sha256_hex":
		in.lend(len(s))
		h := sha256.Sum256([]byte(s))
		return one(hex.EncodeToString(h[:]))
	case "sum", "max", "min":
		if len(l) == 0 {
			return one(nil)
		}
		v := in.num(l[0])
		for _, x := range l[1:] {
			if in.step(1); name == "sum" {
				v = in.binary("+", v, x)
			} else if (in.float(x) > in.float(v)) == (name == "max") {
				v = in.num(x)
			}
		}
		return one(v)
	case "uniq":
		in.lend(64 * len(l))
		seen := map[string]bool{}
		return slices.DeleteFunc(slices.Clone(l), func(v any) bool { k := in.str(v); in.step(1 + len(k)/256); d := seen[k]; seen[k] = true; return d })
	case "pack":
		return one(in.pack(s, l[min(1, len(l)):]))
	case "unpack":
		return in.unpack(s, in.str(at(1)))
	case "Dumper":
		b := in.build()
		for i, v := range l {
			_, _ = b.WriteString("$VAR" + strconv.Itoa(i+1) + " = ")
			in.dump(b, v, 8)
			_, _ = b.WriteString(";\n")
		}
		return one(in.built(b))
	}
	panic(giveUp{})
}

// reading is what die adds when a file has been read from.
func (in *Interp) reading() string {
	n, ok := in.get("$.").(*cell).v.(int64)
	if !ok || n == 0 || in.last == nil || !in.last.open {
		return ""
	}
	name := "<>"
	for k, f := range in.files {
		if f == in.last && f != in.source {
			if name = "<" + k + ">"; k[0] == ' ' {
				name = "<$f>"
			}
		}
	}
	return fmt.Sprintf(", %s line %d", name, n)
}

func (in *Interp) dump(b *budget.Text, v any, pad int) {
	defer in.deeper()()
	in.step(4)
	say := func(l ...string) {
		for _, s := range l {
			_, _ = b.WriteString(s)
		}
	}
	sp := strings.Repeat(" ", min(pad, 200))
	switch v := v.(type) {
	case nil:
		say("undef")
	case int64:
		say(in.str(v))
	case *arr:
		if len(v.l) == 0 {
			say("[]")
			return
		}
		sep := "[\n"
		for _, x := range v.l {
			say(sep, sp, "  ")
			in.dump(b, x, pad+2)
			sep = ",\n"
		}
		say("\n", sp, "]")
	case *hash:
		if len(v.keys) == 0 {
			say("{}")
			return
		}
		sep := "{\n"
		for _, k := range v.keys {
			say(sep, sp, "  '", k, "' => ")
			in.dump(b, v.m[k], pad+6+len(k))
			sep = ",\n"
		}
		say("\n", sp, "}")
	case *cell:
		say(`\`)
		in.dump(b, v.v, pad+2)
	case *code:
		say(`sub { "DUMMY" }`)
	default:
		say("'")
		_, _ = strings.NewReplacer(`\`, `\\`, "'", `\'`).WriteString(b, in.str(v))
		say("'")
	}
}

// template reads the next letter and count of a template for pack; -1 is a star.
func (in *Interp) template(t string) (letter byte, count int, given bool, rest string) {
	t = strings.TrimLeft(t, " \t\n")
	if t == "" {
		return 0, 0, false, ""
	}
	letter, count = t[0], 1
	i := 1
	if i < len(t) && (t[i] == '<' || t[i] == '>' || t[i] == '!') {
		panic(giveUp{})
	}
	if i < len(t) && t[i] == '*' {
		return letter, -1, true, t[i+1:]
	}
	j := i
	for j < len(t) && digit(t[j]) {
		j++
	}
	if j > i {
		count, _ = strconv.Atoi(t[i:min(j, i+7)])
		given = true
	}
	return letter, count, given, t[j:]
}

var widths = map[byte]int{'c': 1, 'C': 1, 's': 2, 'S': 2, 'v': 2, 'n': 2, 'l': 4, 'L': 4, 'V': 4, 'N': 4, 'i': 4, 'I': 4, 'q': 8, 'Q': 8, 'j': 8, 'J': 8}

func (in *Interp) pack(t string, l []any) string {
	b := in.build()
	next := func() any {
		if len(l) == 0 {
			return nil
		}
		v := l[0]
		l = l[1:]
		return v
	}
	for {
		c, n, _, rest := in.template(t)
		if c == 0 {
			break
		}
		t = rest
		in.step(4)
		switch c {
		case 'a', 'A', 'Z':
			s := in.str(next())
			if n < 0 {
				n = len(s) + map[bool]int{true: 1}[c == 'Z']
			}
			pad := byte(0)
			if c == 'A' {
				pad = ' '
			}
			if c == 'Z' {
				s = s[:max(0, min(len(s), n-1))]
			}
			s = s[:min(len(s), n)]
			_, _ = b.WriteString(s)
			b.Repeat(string([]byte{pad}), n-len(s))
		case 'H':
			s := in.str(next())
			if n >= 0 && n < len(s) {
				s = s[:n]
			}
			if len(s)%2 == 1 {
				s = in.concat(s, "0", "")
			}
			in.sized(len(s) / 2)
			h, _ := hex.DecodeString(s)
			_, _ = b.Write(h)
		case 'x':
			b.Repeat("\x00", n)
		case 'w', 'U', 'W':
			for ; n != 0 && (n > 0 || len(l) > 0); n-- {
				in.step(1)
				_, _ = b.WriteString(string(rune(in.int(next()))))
			}
		default:
			w := widths[c]
			if w == 0 {
				in.die("Invalid type '%c' in pack", c)
			}
			for ; n != 0 && (n > 0 || len(l) > 0); n-- {
				in.step(1)
				var x [8]byte
				if v := uint64(in.int(next())); c == 'n' || c == 'N' {
					binary.BigEndian.PutUint64(x[:], v)
					_, _ = b.Write(x[8-w:])
				} else {
					binary.LittleEndian.PutUint64(x[:], v)
					_, _ = b.Write(x[:w])
				}
			}
		}
	}
	return in.built(b)
}

func (in *Interp) unpack(t, s string) (l []any) {
	for {
		c, n, _, rest := in.template(t)
		if c == 0 {
			return l
		}
		t = rest
		in.charge(16)
		switch c {
		case 'a', 'A', 'Z':
			if n < 0 || n > len(s) {
				n = len(s)
			}
			v := s[:n]
			if s = s[n:]; c == 'A' {
				v = strings.TrimRight(v, " \x00\n")
			} else if c == 'Z' {
				v, _, _ = strings.Cut(v, "\x00")
			}
			l = append(l, v)
		case 'H':
			if n < 0 || n > 2*len(s) {
				n = 2 * len(s)
			}
			in.sized(n + 1)
			l = append(l, hex.EncodeToString([]byte(s[:(n+1)/2]))[:n])
			s = s[(n+1)/2:]
		case 'B', 'b':
			b := in.build()
			if n < 0 || n > 8*len(s) {
				n = 8 * len(s)
			}
			for i := range n {
				bit := s[i/8] >> (7 - i%8) & 1
				if c == 'b' {
					bit = s[i/8] >> (i % 8) & 1
				}
				_ = b.WriteByte('0' + bit)
			}
			s = s[(n+7)/8:]
			l = append(l, in.built(b))
		case 'x':
			s = s[min(max(n, 0), len(s)):]
		default:
			w := widths[c]
			if w == 0 {
				panic(giveUp{})
			}
			for ; n != 0 && len(s) >= w; n-- {
				var x [8]byte
				if c == 'n' || c == 'N' {
					copy(x[8-w:], s[:w])
					l = append(l, int64(binary.BigEndian.Uint64(x[:])))
				} else {
					copy(x[:], s[:w])
					v := int64(binary.LittleEndian.Uint64(x[:]))
					if c == 'c' || c == 's' || c == 'l' || c == 'i' {
						v = v << (64 - 8*w) >> (64 - 8*w)
					}
					l = append(l, v)
				}
				s = s[w:]
				in.charge(16)
			}
		}
	}
}

// join puts the text of values together, and charges for it as it grows.
func (in *Interp) join(l []any, sep string) string {
	b := in.build()
	for i, v := range l {
		if in.step(1); i > 0 {
			_, _ = b.WriteString(sep)
		}
		_, _ = b.WriteString(in.str(v))
	}
	return in.built(b)
}

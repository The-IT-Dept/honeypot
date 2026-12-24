package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(xxd, "xxd")
	bin(hexdump, "hexdump", "hd")
	bin(od, "od")
	bin(stringsCmd, "strings")
}

// number reads 16, 0x10, 010 and GNU suffixes.
func number(s string) (int64, bool) {
	if n, err := strconv.ParseInt(s, 0, 64); err == nil && n >= 0 {
		return n, true
	}
	return size(s)
}

func shown(b []byte) string {
	c := bytes.Clone(b)
	for i := range c {
		if c[i] < 32 || c[i] > 126 {
			c[i] = '.'
		}
	}
	return string(c)
}

// chain reads several files as one.
func chain(ctx context.Context, p *shell.Proc, names []string, some *bool) (io.Reader, int) {
	var rs []io.Reader
	st := inputs(ctx, p, names, func(_ string, r io.Reader) bool { rs, *some = append(rs, r), true; return true })
	return &quit{ctx, io.MultiReader(rs...)}, st
}

// dumpRows feeds f a row at a time, replacing repeats with one "*". It returns the offset it ended at.
func dumpRows(o *out, r io.Reader, at int64, width int, all bool, f func(at int64, b []byte)) int64 {
	buf, last := make([]byte, width), []byte(nil)
	starred := false
	for o.ok {
		n, err := io.ReadFull(r, buf)
		if n == 0 {
			break
		}
		if !all && n == width && bytes.Equal(buf, last) {
			if !starred {
				o.s("*\n")
				starred = true
			}
		} else {
			f(at, buf[:n])
			last = append(last[:0], buf[:n]...)
			starred = false
		}
		at += int64(n)
		if err != nil {
			break
		}
	}
	return at
}

// charName is a byte as od -c shows it.
func charName(c byte, printable bool) string {
	if i := strings.IndexByte("\x00\a\b\t\n\v\f\r", c); i >= 0 && !printable {
		return []string{`\0`, `\a`, `\b`, `\t`, `\n`, `\v`, `\f`, `\r`}[i]
	}
	if c < 32 || c > 126 {
		return fmt.Sprintf("%03o", c)
	}
	return string(rune(c))
}

func asciiName(c byte) string {
	if c == 127 {
		return "del"
	}
	if c > 32 {
		return string(rune(c))
	}
	return strings.Fields("nul soh stx etx eot enq ack bel bs ht nl vt ff cr so si dle dc1 dc2 dc3 dc4 nak syn etb can em sub esc fs gs rs us sp")[c]
}

// ebcdic is the text of the bytes from 0x40 on in the character set of old mainframes.
const ebcdic = " ...........<(+|&.........!$*);.-/.........,%_>?.........`:#@'=\"" +
	".abcdefghi.......jklmnopqr.......~stuvwxyz......................" +
	"{ABCDEFGHI......}JKLMNOPQR......\\.STUVWXYZ......0123456789......"

// xxdFlags are what the options of xxd come to.
type xxdFlags struct {
	plain, reverse, ebcdic, bits, include, upper, little, capital, skipNul, decimal bool

	colour      string
	name        string
	cols, group int
	limit       int64
	skip, off   int64
	fromEnd     bool
}

// xxdOptions reads the options, which have long names with one dash too: -ps, -len 10.
func xxdOptions(p *shell.Proc) (f xxdFlags, args []string, status int, ok bool) {
	f = xxdFlags{group: -1, limit: math.MaxInt64, colour: "auto"}
	usage := func(w io.Writer, st int) (xxdFlags, []string, int, bool) {
		_, _ = io.WriteString(w, usageText(p))
		return f, nil, st, false
	}
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		if len(a) < 2 || a[0] != '-' {
			args = append(args, a)
			continue
		}
		if a == "--" {
			args = append(args, p.Args[i+1:]...)
			break
		}
		if a = a[1:]; a[0] == '-' {
			a = a[1:]
		}
		missing := false
		value := func(names ...string) string {
			for _, n := range names {
				if a == n {
					if i++; i < len(p.Args) {
						return p.Args[i]
					}
					missing = true
					return ""
				}
			}
			return a[1:]
		}
		num := func(s string) int64 {
			j := 0
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || strings.HasPrefix(s, "0x") && j < 18 && strings.IndexByte("xabcdefABCDEF", s[j]) >= 0) {
				j++
			}
			n, _ := strconv.ParseInt(s[:j], 0, 64)
			return n
		}
		switch {
		case strings.HasPrefix(a, "a"):
			f.skipNul = true
		case strings.HasPrefix(a, "b"):
			f.bits = true
		case a == "e":
			f.little = true
		case strings.HasPrefix(a, "E"):
			f.ebcdic = true
		case strings.HasPrefix(a, "u"):
			f.upper = true
		case strings.HasPrefix(a, "p"):
			f.plain = true
		case strings.HasPrefix(a, "i"):
			f.include = true
		case a == "C" || strings.HasPrefix(a, "cap"):
			f.capital = true
		case strings.HasPrefix(a, "d"):
			f.decimal = true
		case strings.HasPrefix(a, "r"):
			f.reverse = true
		case strings.HasPrefix(a, "v"):
			warn(p, "xxd 2023-10-25 by Juergen Weigert et al.")
			return f, nil, 0, false
		case strings.HasPrefix(a, "h"):
			return usage(p.Stderr, 0)
		case strings.HasPrefix(a, "c"):
			f.cols = int(min(num(value("c", "cols")), 1<<20))
		case strings.HasPrefix(a, "g"):
			f.group = int(min(num(value("g", "group", "groupsize")), 1<<20))
		case strings.HasPrefix(a, "l"):
			f.limit = num(value("l", "len"))
		case strings.HasPrefix(a, "o"):
			f.off = num(value("o", "off"))
		case strings.HasPrefix(a, "n"):
			f.name = value("n", "name")
		case strings.HasPrefix(a, "R"):
			if f.colour = value("R"); f.colour != "always" && f.colour != "never" && f.colour != "auto" {
				return usage(p.Stderr, 1)
			}
		case strings.HasPrefix(a, "s"):
			v := strings.TrimLeft(value("s", "seek", "skip"), "+")
			if v, f.fromEnd = strings.CutPrefix(v, "-"); f.fromEnd && num(v) == 0 {
				f.fromEnd = false
			}
			f.skip = num(v)
		default:
			return usage(p.Stderr, 1)
		}
		if missing {
			return usage(p.Stderr, 1)
		}
	}
	if len(args) > 2 {
		return usage(p.Stderr, 1)
	}
	return f, args, 0, true
}

func xxd(ctx context.Context, p *shell.Proc) int {
	f, args, st, ok := xxdOptions(p)
	if !ok {
		return st
	}
	switch most := 256; {
	case f.cols == 0:
		f.cols = map[bool]int{true: 30, false: 16}[f.plain]
		if f.bits && !f.plain {
			f.cols = 6
		}
		if f.include {
			f.cols = 12
		}
	case !f.plain && f.cols > most:
		warn(p, "xxd: invalid number of columns (max. %d).", most)
		return 1
	}
	if f.group < 0 {
		f.group = 2
		if f.bits {
			f.group = 1
		} else if f.little {
			f.group = 4
		}
	}
	if f.group == 0 || f.group > f.cols {
		f.group = f.cols
	}
	if f.little && f.group&(f.group-1) != 0 {
		warn(p, "xxd: number of octets per group must be a power of 2 with -e.")
		return 1
	}
	name := append(args, "-")[0]
	r, err := open(ctx, p, name)
	if err != nil {
		if isDir(p, name) {
			warn(p, "xxd: Is a directory")
		} else {
			warn(p, "xxd: %s: %s", name, errno(err))
		}
		return 2
	}
	if f.fromEnd && !f.reverse {
		i, ok := stdinFile(p)
		if name != "-" {
			i, err = p.FS.Stat(loc(p, name))
			ok = err == nil
		}
		if !ok || i.Len() < f.skip {
			warn(p, "xxd: Sorry, cannot seek.")
			return 4
		}
		f.skip = i.Len() - f.skip
	}
	o := stdout(p)
	if len(args) < 2 {
		defer o.flush()
		return f.dump(ctx, p, &quit{ctx, r}, o, name)
	}
	if err := p.FS.MayWrite(loc(p, args[1]), false); err != nil {
		warn(p, "xxd: %s: %s", args[1], errno(err))
		return 3
	}
	var file bytes.Buffer
	o = &out{b: newBounded(ctx, &file), ok: true}
	st = f.dump(ctx, p, &quit{ctx, r}, o, name)
	o.flush()
	if err := drop(p, args[1], file.Bytes(), umasked); err != nil {
		warn(p, "xxd: %s: %s", args[1], errno(err))
		return 3
	}
	return st
}

func (f *xxdFlags) dump(ctx context.Context, p *shell.Proc, r io.Reader, o *out, name string) int {
	if f.reverse {
		return f.back(ctx, p, r, o)
	}
	if n, _ := io.CopyN(io.Discard, r, f.skip); n < f.skip && name == "-" {
		warn(p, "xxd: Sorry, cannot seek.")
		return 4
	}
	r = io.LimitReader(r, f.limit)
	hexes := "%02x"
	if f.upper {
		hexes = "%02X"
	}
	switch {
	case f.include:
		f.source(r, o, name)
		return 0
	case f.plain:
		buf := make([]byte, min(f.cols, 1<<16))
		for o.ok {
			n, err := io.ReadFull(r, buf)
			if s := hex.EncodeToString(buf[:n]); n > 0 && f.upper {
				o.s(strings.ToUpper(s), "\n")
			} else if n > 0 {
				o.s(s, "\n")
			}
			if err != nil {
				break
			}
		}
		return 0
	}
	colour := f.colour == "always" || f.colour == "auto" && p.IsTTY(1) && p.Getenv("NO_COLOR") == ""
	digits := 2
	if f.bits {
		digits, hexes = 8, "%08b"
	}
	text := shown
	if f.ebcdic {
		text = func(b []byte) string {
			t := make([]byte, len(b))
			for i, c := range b {
				if t[i] = '.'; c >= 0x40 {
					t[i] = ebcdic[c-0x40]
				}
			}
			return string(t)
		}
	}
	ink := func(c byte, s string) string {
		n := 31
		switch {
		case c == 0:
			n = 37
		case c == 0xff:
			n = 34
		case c == '\t' || c == '\n' || c == '\r':
			n = 33
		case c >= ' ' && c < 0x7f:
			n = 32
		}
		return fmt.Sprintf("\x1b[1;%dm%s\x1b[0m", n, s)
	}
	wide := digits*f.group + 1
	textAt := (wide*f.cols-1)/f.group + 2
	if f.little {
		textAt++
	}
	line := func(at int64, b []byte) string {
		var s strings.Builder
		if f.decimal {
			fmt.Fprintf(&s, "%08d: ", at)
		} else {
			fmt.Fprintf(&s, "%08x: ", at)
		}
		w, missing, gap := 0, f.cols-len(b), 0 // gap: missing bytes with others after them, as -e has
		for i := range f.cols {
			j := i
			if f.little {
				j = i ^ (f.group - 1)
			}
			if j >= len(b) {
				if i&^(f.group-1) < len(b) {
					gap++
				}
				continue
			}
			if to := wide * i / f.group; colour && gap > 0 && w < to {
				s.WriteString(strings.Repeat(" ", max(0, to-w-digits*gap)) + strings.Repeat(ink(1, " "), gap) + strings.Repeat(" ", gap))
				missing, gap, w = missing-gap, 0, to
			}
			for ; w < wide*i/f.group; w++ {
				s.WriteByte(' ')
			}
			if x := fmt.Sprintf(hexes, b[j]); colour && !f.bits {
				s.WriteString(ink(b[j], x))
			} else {
				s.WriteString(x)
			}
			w += digits
		}
		if colour && !f.bits && missing > 0 {
			end := " "
			if f.little {
				end = "  "
			}
			s.WriteString(strings.Repeat(" ", max(0, textAt-w-missing-len(end))))
			s.WriteString(strings.Repeat(ink(1, " "), missing) + end)
		} else {
			s.WriteString(strings.Repeat(" ", max(0, textAt-w)))
		}
		if !colour {
			s.WriteString(text(b))
		} else {
			for i := range b {
				s.WriteString(ink(b[i], text(b[i:i+1])))
			}
		}
		return s.String() + "\n"
	}
	buf := make([]byte, f.cols)
	nul, held := 0, "" // the rows of nothing but zeros in a row, and the last of them
	drain := func() {
		if nul > 2 {
			o.s("*\n")
		}
		if nul > 1 {
			o.s(held)
		}
	}
	for at := f.skip; o.ok; {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			s := line(at+f.off, buf[:n])
			if f.skipNul && len(bytes.Trim(buf[:n], "\x00")) == 0 {
				if nul++; nul == 1 {
					o.s(s)
				}
				held = s
			} else {
				if nul == 2 {
					o.s(held)
				} else if nul > 2 {
					o.s("*\n")
				}
				nul = 0
				o.s(s)
			}
		}
		at += int64(n)
		if err != nil {
			break
		}
	}
	drain()
	return 0
}

// source writes the bytes as C.
func (f *xxdFlags) source(r io.Reader, o *out, name string) {
	id := or(f.name, name)
	hexes, size := "0x%02x", "_len"
	if f.upper {
		hexes = "0X%02X"
	}
	named := f.name != "" || name != "-"
	if named {
		id = strings.Map(func(r rune) rune {
			if r < 0x80 && isAlnum(byte(r)) {
				return r
			}
			return '_'
		}, id)
		if id[0] >= '0' && id[0] <= '9' {
			id = "__" + id
		}
		if f.capital {
			id, size = strings.ToUpper(id), "_LEN"
		}
		o.s("unsigned char ", id, "[] = {\n")
	}
	b := bufio.NewReader(r)
	total := 0
	for ; o.ok; total++ {
		c, err := b.ReadByte()
		if err != nil {
			break
		}
		switch {
		case total == 0:
			o.s("  ")
		case total%f.cols == 0:
			o.s(",\n  ")
		default:
			o.s(", ")
		}
		o.f(hexes, c)
	}
	if total > 0 {
		o.s("\n")
	}
	if named {
		o.f("};\nunsigned int %s%s = %d;\n", id, size, total)
	}
}

// back turns a dump into bytes again.
func (f *xxdFlags) back(ctx context.Context, p *shell.Proc, r io.Reader, o *out) int {
	digit := func(c byte) int {
		if c|0x20 < 'a' && (c < '0' || c > '9') {
			return -1
		}
		return strings.IndexByte("0123456789abcdef", c|0x20)
	}
	if f.plain {
		hi, junk, some := -1, 0, false // junk: characters in a row which are no digits
		b := bufio.NewReader(&quit{ctx, r})
		for o.ok {
			c, err := b.ReadByte()
			if err != nil {
				break
			}
			switch d := digit(c); {
			case c == '\n':
				some, junk = false, 0
			case d < 0:
				if c > ' ' {
					hi = -1
					junk++
				}
			case some && junk > 1: // what follows is not part of the dump
			case hi < 0:
				hi, junk, some = d, 0, true
			default:
				o.w([]byte{byte(hi<<4 | d)}) //nolint:gosec // two digits
				hi, junk = -1, 0
			}
		}
		return 0
	}
	at, zero := int64(0), make([]byte, 4096)
	l := newLines(ctx, r, o)
	for b, _, ok := l.next(); ok; b, _, ok = l.next() {
		to := int64(0)
		b = bytes.TrimLeft(b, " \t")
		n := 0
		for n < len(b) && n < 15 && digit(b[n]) >= 0 {
			to = to<<4 | int64(digit(b[n]))
			n++
		}
		if n == 0 || n == len(b) {
			continue
		}
		b = bytes.TrimLeft(b[n:], ":")
		if to += f.skip; f.fromEnd {
			to -= 2 * f.skip
		}
		if to < at {
			o.flush()
			warn(p, "xxd: Sorry, cannot seek backwards.")
			return 5
		}
		if to-at > maxSlurp {
			return 5
		}
		for at < to && o.ok {
			k := min(to-at, int64(len(zero)))
			o.w(zero[:k])
			at += k
		}
		hi, blanks, first := -1, 0, true
		for _, c := range b {
			d := digit(c)
			if d < 0 {
				if blanks++; c > ' ' || blanks > 1 && !first {
					break
				}
				continue
			}
			first, blanks = false, 0
			if hi < 0 {
				hi = d
				continue
			}
			o.w([]byte{byte(hi<<4 | d)}) //nolint:gosec // two digits
			at++
			hi = -1
		}
	}
	return 0
}

// odKind is one of the formats od shows each row in.
type odKind struct {
	verb byte
	size int
	text bool // the characters follow, >like this<
}

func (k odKind) width() int {
	n := map[int]int{1: 0, 2: 1, 4: 2, 8: 3}[k.size]
	switch k.verb {
	case 'o':
		return []int{3, 6, 11, 22}[n]
	case 'x':
		return k.size * 2
	case 'u':
		return []int{3, 5, 10, 20}[n]
	case 'd':
		return []int{4, 6, 11, 20}[n]
	case 'f':
		return []int{0, 0, 15, 24}[n]
	}
	return 3
}

// odTypes reads a -t: a letter, a size in bytes or by the name of a C type, and z.
func odTypes(p *shell.Proc, val string) (kinds []odKind, ok bool) {
	for s := val; s != ""; {
		k := odKind{verb: s[0], size: 4}
		s = s[1:]
		if strings.IndexByte("acdfoux", k.verb) < 0 {
			errf(p, "invalid character '%c' in type string %s", k.verb, curly(val))
			return nil, false
		}
		sizes := map[byte]int{'C': 1, 'S': 2, 'I': 4, 'L': 8}
		if k.verb == 'f' {
			k.size, sizes = 8, map[byte]int{'F': 4, 'D': 8, 'L': 16}
		}
		if k.verb == 'a' || k.verb == 'c' {
			k.size, sizes = 1, nil
		}
		n := len(s) - len(strings.TrimLeft(s, "0123456789"))
		switch {
		case sizes == nil:
		case n > 0:
			k.size, _ = strconv.Atoi(s[:n])
			s = s[n:]
		case s != "" && sizes[s[0]] > 0:
			k.size = sizes[s[0]]
			s = s[1:]
		}
		if k.size != 1 && k.size != 2 && k.size != 4 && k.size != 8 || k.verb == 'f' && k.size < 4 {
			errf(p, "invalid type string %s;\nthis system doesn't provide a %d-byte %s type", curly(val), k.size, map[bool]string{true: "floating point", false: "integral"}[k.verb == 'f'])
			return nil, false
		}
		if rest, z := strings.CutPrefix(s, "z"); z {
			s, k.text = rest, true
		}
		if kinds = append(kinds, k); len(kinds) > 100 {
			return nil, false
		}
	}
	return kinds, true
}

func od(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "A:,address-radix j:,skip-bytes N:,read-bytes S:,strings t:,format v,output-duplicates w?,width? a b c d f h i l o s x ,endian:", 1)
	if f == nil {
		return st
	}
	radix := f.get("A", "o")
	if radix != "o" && radix != "d" && radix != "x" && radix != "n" {
		return errf(p, "invalid output address radix '%.1s'; it must be one character from [doxn]", radix)
	}
	var kinds []odKind
	for _, x := range f.seq {
		if x.key == "t" {
			k, ok := odTypes(p, x.val)
			if !ok {
				return 1
			}
			kinds = append(kinds, k...)
		} else if k, ok := map[string]odKind{"a": {'a', 1, false}, "b": {'o', 1, false}, "c": {'c', 1, false}, "d": {'u', 2, false}, "f": {'f', 4, false}, "h": {'x', 2, false}, "i": {'d', 4, false},
			"l": {'d', 8, false}, "o": {'o', 2, false}, "s": {'d', 2, false}, "x": {'x', 2, false}}[x.key]; ok {
			kinds = append(kinds, k)
		}
	}
	if kinds == nil {
		kinds = []odKind{{'o', 2, false}}
	}
	bad := func(o string) int { return errf(p, "invalid -%s argument '%s'", o, f.get(o, "")) }
	skip, ok := number(f.get("j", "0"))
	if !ok {
		return bad("j")
	}
	limit := int64(math.MaxInt64)
	if f.has("N") {
		if limit, ok = number(f.get("N", "")); !ok {
			return bad("N")
		}
	}
	if n := len(f.args); n > 0 && n < 3 && !f.has("A", "j", "N", "t", "v") { // an offset may follow the name
		if s := f.args[n-1]; s[:min(1, len(s))] == "+" || n == 2 {
			if v, err := strconv.ParseUint(strings.TrimPrefix(s, "+"), 8, 62); err == nil {
				skip, f.args = int64(v), f.args[:n-1]
			}
		}
	}
	width := 16
	if f.has("w") {
		if v := f.get("w", ""); v == "" {
			width = 32
		} else if n, ok := number(v); !ok || n < 1 || n > 4096 {
			return bad("w")
		} else {
			width = int(n)
		}
	}
	unit := 1
	for _, k := range kinds {
		unit = max(unit, k.size)
	}
	if width%unit != 0 {
		errf(p, "warning: invalid width %d; using %d instead", width, unit)
		width = unit
	}
	some := false
	r, st := chain(ctx, p, f.args, &some)
	if !some {
		return st
	}
	if n, _ := io.CopyN(io.Discard, r, skip); n < skip {
		return errf(p, "cannot skip past end of combined input")
	}
	r = io.LimitReader(r, limit)
	o := stdout(p)
	defer o.flush()
	addr := func(at int64) string {
		switch radix {
		case "d":
			return fmt.Sprintf("%07d", at)
		case "x":
			return fmt.Sprintf("%06x", at)
		case "n":
			return ""
		}
		return fmt.Sprintf("%07o", at)
	}
	if f.has("S") {
		least, ok := number(or(f.get("S", ""), "3"))
		if !ok {
			return bad("S")
		}
		var run []byte
		b := bufio.NewReader(r)
		for at := skip; o.ok; at++ {
			c, err := b.ReadByte()
			if err != nil {
				break
			}
			switch {
			case c >= ' ' && c < 0x7f:
				if len(run) < maxLine {
					run = append(run, c)
				}
				continue
			case c == 0 && int64(len(run)) >= least:
				if a := addr(at - int64(len(run))); a != "" {
					o.s(a, " ")
				}
				o.w(run)
				o.s("\n")
			}
			run = run[:0]
		}
		return st
	}
	// The columns of several formats line up under the widest.
	per := 0.0
	for _, k := range kinds {
		per = max(per, float64(k.width()+1)/float64(k.size))
	}
	order, ok := choice(p, f, "endian", "--endian", "little big")
	if !ok {
		return 1
	}
	big := order == "big"
	end := dumpRows(o, r, skip, width, f.has("v"), func(at int64, b []byte) {
		for n, k := range kinds {
			head := addr(at)
			if n > 0 {
				head = strings.Repeat(" ", len(head))
			}
			o.s(head)
			w := int(math.Ceil(per * float64(k.size)))
			for i := 0; i < len(b); i += k.size {
				var v uint64
				for j := k.size - 1; j >= 0; j-- {
					at := i + j
					if big {
						at = i + k.size - 1 - j
					}
					if v <<= 8; at < len(b) {
						v |= uint64(b[at])
					}
				}
				o.f("%*s", w, k.show(v, b[i]))
			}
			if k.text {
				for i := len(b); i < width; i += k.size {
					o.f("%*s", w, "")
				}
				o.s("  >", shown(b), "<")
			}
			o.s("\n")
		}
	})
	if a := addr(end); a != "" {
		o.s(a, "\n")
	}
	return st
}

func (k odKind) show(v uint64, c byte) string {
	switch k.verb {
	case 'o', 'x':
		return fmt.Sprintf("%0*"+string(k.verb), k.width(), v)
	case 'u':
		return strconv.FormatUint(v, 10)
	case 'd':
		shift := 64 - 8*k.size
		return strconv.FormatInt(int64(v<<shift)>>shift, 10) //nolint:gosec // the bits as they are
	case 'f': // with as few digits as tell it from its neighbours
		x, bits, least := math.Float64frombits(v), 64, 15
		if k.size == 4 {
			x, bits, least = float64(math.Float32frombits(uint32(v))), 32, 6 //nolint:gosec // four bytes
		}
		switch {
		case x != x:
			return map[bool]string{true: "-nan", false: "nan"}[math.Signbit(x)]
		case math.IsInf(x, 0):
			return map[bool]string{true: "-inf", false: "inf"}[x < 0]
		}
		if x != 0 && math.Abs(x) < map[int]float64{32: 0x1p-126, 64: 0x1p-1022}[bits] { // the smallest have fewer digits
			least = 1
		}
		short := strconv.FormatFloat(x, 'e', -1, bits)
		digits := len(strings.TrimLeft(strings.Replace(short[:strings.IndexByte(short, 'e')], ".", "", 1), "-"))
		return cfmt.Spec{Prec: max(least, digits), Verb: 'g'}.Float(x)
	case 'a':
		return asciiName(c & 0x7f)
	}
	return charName(c, false)
}

func stringsCmd(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	for i, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && a[1] >= '0' && a[1] <= '9' && (i == 0 || len(args[i-1]) != 2 || strings.IndexByte("netsT", args[i-1][1]) < 0) {
			args[i] = "-n" + a[1:]
		}
	}
	f, st := parseArgs(p, "a,all d,data n:,bytes t:,radix o e:,encoding f,print-file-name w,include-all-whitespace s:,output-separator T:,target U:,unicode", 1, args)
	if f == nil {
		return st
	}
	usage := func() int {
		_, _ = io.WriteString(p.Stderr, usageText(p))
		return 1
	}
	least, err := strconv.ParseInt(f.get("n", "4"), 0, 32)
	switch {
	case err != nil:
		return errf(p, "invalid integer argument %s", f.get("n", ""))
	case least < 0:
		return errf(p, "minimum string length is too big: %d", least)
	case least == 0:
		return errf(p, "minimum string length is too small: 0")
	}
	radix := f.get("t", "")
	if f.last("t", "o") == "o" {
		radix = "o"
	}
	verb := map[string]string{"": "", "x": "%7x ", "d": "%7d ", "o": "%7o "}[radix]
	if radix != "" && verb == "" {
		return usage()
	}
	size, big := 1, false
	switch f.get("e", "s") {
	case "s", "S":
	case "l", "b":
		size, big = 2, f.get("e", "") == "b"
	case "L", "B":
		size, big = 4, f.get("e", "") == "B"
	default:
		return usage()
	}
	high := f.get("e", "") == "S"
	o := stdout(p)
	defer o.flush()
	status := 0
	names := slices.DeleteFunc(slices.Clone(f.args), func(s string) bool { return s == "-" }) // which means -a here
	switch {
	case len(f.args) == 0:
		names = []string{"-"}
	case len(names) == 0:
		return usage()
	}
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			switch o.flush(); {
			case isDir(p, name):
				errf(p, "Warning: '%s' is a directory", name)
			case isNotExist(err):
				errf(p, "'%s': No such file", name)
			default:
				errf(p, "%s: %s", name, errno(err))
			}
			status = 1
			continue
		}
		b := bufio.NewReader(&quit{ctx, r})
		var run []byte
		n := 0 // characters, of which run keeps the first
		at, start := int64(0), int64(0)
		flush := func() {
			if n >= int(least) {
				if f.has("f") {
					o.s(name, ": ")
				}
				if verb != "" {
					o.f(verb, start)
				}
				o.w(run)
				o.s(f.get("s", "\n"))
			}
			run, n = run[:0], 0
		}
		unit := make([]byte, size)
		for o.ok {
			k, err := io.ReadFull(b, unit)
			at += int64(k)
			if err != nil {
				break
			}
			c := unit[0]
			if big {
				c = unit[size-1]
			}
			wide := 0
			for _, x := range unit {
				if x != 0 {
					wide++
				}
			}
			if wide <= 1 && (wide == 0 || c != 0) && (c == '\t' || c >= ' ' && c < 0x7f || high && c >= 0x80 || f.has("w") && c >= 9 && c <= 13) {
				if n == 0 {
					start = at - int64(size)
				}
				if n++; len(run) < maxLine {
					run = append(run, c)
				}
				continue
			}
			flush()
			if size > 1 && k == size { // it may start at any byte
				for range size - 1 {
					if b.UnreadByte() == nil {
						at--
					}
					break
				}
			}
		}
		flush()
	}
	return status
}

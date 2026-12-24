package core

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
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

// xxd takes long names with one dash: -ps, -len 10.
func xxd(ctx context.Context, p *shell.Proc) int {
	var args []string
	plain, reverse, bits, include, upper, little := false, false, false, false, false, false
	cols, group := 0, -1
	limit, skip := int64(math.MaxInt64), int64(0)
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		if len(a) < 2 || a[0] != '-' {
			args = append(args, a)
			continue
		}
		a = strings.TrimLeft(a, "-")
		value := func() int64 {
			v := ""
			if n := strings.IndexAny(a, "0123456789"); n > 0 {
				v = a[n:]
			} else if i++; i < len(p.Args) {
				v = p.Args[i]
			}
			n, _ := number(strings.TrimLeft(v, "+-"))
			return n
		}
		switch {
		case strings.HasPrefix(a, "p"):
			plain = true
		case a == "r" || a == "revert":
			reverse = true
		case a == "rp" || a == "pr":
			plain, reverse = true, true
		case strings.HasPrefix(a, "b"):
			bits = true
		case strings.HasPrefix(a, "i"):
			include = true
		case strings.HasPrefix(a, "u"):
			upper = true
		case a == "e":
			little = true
		case strings.HasPrefix(a, "c"):
			cols = int(min(value(), 256))
		case strings.HasPrefix(a, "g"):
			group = int(min(value(), 256))
		case strings.HasPrefix(a, "l"):
			limit = value()
		case strings.HasPrefix(a, "s"):
			skip = value()
		case strings.HasPrefix(a, "v"):
			warn(p, "xxd 2023-10-25 by Juergen Weigert et al.")
			return 0
		default:
			warn(p, "Usage:\n       xxd [options] [infile [outfile]]\n    or\n       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]")
			return 1
		}
	}
	name := "-"
	if len(args) > 0 {
		name = args[0]
	}
	r, err := open(ctx, p, name)
	if err != nil {
		warn(p, "xxd: %s: %s", name, errno(err))
		return 2
	}
	_, _ = io.CopyN(io.Discard, &quit{ctx, r}, skip)
	r = io.LimitReader(&quit{ctx, r}, limit)
	o := stdout(p)
	var file bytes.Buffer
	if len(args) > 1 {
		o = &out{b: newBounded(&file), ok: true}
	}
	defer func() {
		o.flush()
		if len(args) > 1 {
			if err := drop(p, args[1], file.Bytes(), 0o644); err != nil {
				warn(p, "xxd: %s: %s", args[1], errno(err))
			}
		}
	}()
	if reverse {
		unhex(ctx, r, o, plain)
		return 0
	}
	if cols == 0 {
		cols = 16
		if plain {
			cols = 30
		} else if bits {
			cols = 6
		} else if include {
			cols = 12
		}
	}
	if group < 0 {
		group = 2
		if bits {
			group = 1
		} else if little {
			group = 4
		}
	}
	if group == 0 {
		group = cols
	}
	digits := func(b byte) string {
		if bits {
			return fmt.Sprintf("%08b", b)
		}
		if upper {
			return fmt.Sprintf("%02X", b)
		}
		return fmt.Sprintf("%02x", b)
	}
	id := ""
	if include && name != "-" {
		id = strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' || r|0x20 >= 'a' && r|0x20 <= 'z' {
				return r
			}
			return '_'
		}, name)
		o.s("unsigned char ", id, "[] = {\n")
	}
	buf := make([]byte, cols)
	at := skip
	total := 0
	for o.ok {
		n, err := io.ReadFull(r, buf)
		if n == 0 {
			break
		}
		b := buf[:n]
		switch {
		case plain:
			o.s(hex.EncodeToString(b), "\n")
		case include:
			for i, c := range b {
				if i == 0 {
					if total > 0 {
						o.s(",\n")
					}
					o.s("  0x", digits(c))
				} else {
					o.s(", 0x", digits(c))
				}
				total++
			}
		default:
			o.f("%08x: ", at)
			w := 0
			for i := range cols {
				j := i
				if little {
					j = i/group*group + group - 1 - i%group
				}
				s := strings.Repeat(" ", len(digits(0)))
				if j < n {
					s = digits(b[j])
				}
				o.s(s)
				if i%group == group-1 || i == cols-1 {
					o.s(" ")
				}
				w++
			}
			o.s(" ", shown(b), "\n")
		}
		at += int64(n)
		if err != nil {
			break
		}
	}
	if include && total > 0 {
		o.s("\n")
	}
	if id != "" {
		o.f("};\nunsigned int %s_len = %d;\n", id, total)
	}
	return 0
}

// unhex turns a dump back into bytes.
func unhex(ctx context.Context, r io.Reader, o *out, plain bool) {
	l := newLines(ctx, r, o)
	digit := func(c byte) int { return strings.IndexByte("0123456789abcdef", c|0x20) }
	for b, _, ok := l.next(); ok; b, _, ok = l.next() {
		if !plain {
			_, rest, found := bytes.Cut(b, []byte(":"))
			if !found {
				continue
			}
			if i := bytes.Index(rest, []byte("  ")); i > 0 {
				rest = rest[:i]
			}
			b = rest
		}
		hi := -1
		for _, c := range b {
			d := digit(c)
			if c < '0' || d < 0 {
				continue
			}
			if hi < 0 {
				hi = d
				continue
			}
			o.w([]byte{byte(hi<<4 | d)})
			hi = -1
		}
	}
}

// chain reads several files as one.
func chain(ctx context.Context, p *shell.Proc, names []string) (io.Reader, int) {
	var rs []io.Reader
	st := inputs(ctx, p, names, func(_ string, r io.Reader) bool { rs = append(rs, r); return true })
	return &quit{ctx, io.MultiReader(rs...)}, st
}

func hexdump(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "C,canonical b,one-byte-octal c,one-byte-char d,two-bytes-decimal o,two-bytes-octal x,two-bytes-hex e:,format f:,format-file L,color? n:,length s:,skip v,no-squeezing", 1)
	if f == nil {
		return st
	}
	r, st := chain(ctx, p, f.args)
	skip, _ := number(f.get("s", "0"))
	limit := int64(math.MaxInt64)
	if v := f.get("n", ""); v != "" {
		n, ok := number(v)
		if !ok {
			return errf(p, "failed to parse length: '%s': Invalid argument", v)
		}
		limit = n
	}
	_, _ = io.CopyN(io.Discard, r, skip)
	r = io.LimitReader(r, limit)
	o := stdout(p)
	defer o.flush()
	if v := f.get("e", ""); v != "" {
		return hexFormat(p, r, o, v)
	}
	canon := f.has("C") || base(p) == "hd"
	mode := f.last("b", "c", "d", "o", "x")
	row := func(at int64, b []byte) {
		if canon {
			o.f("%08x", at)
			for i := range 16 {
				if i%8 == 0 {
					o.s(" ")
				}
				if i < len(b) {
					o.f(" %02x", b[i])
				} else {
					o.s("   ")
				}
			}
			o.s("  |", shown(b), "|\n")
			return
		}
		o.f("%07x", at)
		switch mode {
		case "b":
			for _, c := range b {
				o.f(" %03o", c)
			}
			o.s(strings.Repeat("    ", 16-len(b)))
		case "c":
			for _, c := range b {
				o.f(" %3s", charName(c, false))
			}
			o.s(strings.Repeat("    ", 16-len(b)))
		default:
			verb := map[string]string{"d": "   %05d", "o": "  %06o", "x": "    %04x", "": " %04x"}[mode]
			for i := 0; i < 16; i += 2 {
				if i >= len(b) {
					o.s(strings.Repeat(" ", len(fmt.Sprintf(verb, 0))))
					continue
				}
				v := int(b[i])
				if i+1 < len(b) {
					v |= int(b[i+1]) << 8
				}
				o.f(verb, v)
			}
		}
		o.s("\n")
	}
	end := dumpRows(o, r, skip, 16, f.has("v"), row)
	if end > skip || canon && end > 0 {
		if canon {
			o.f("%08x\n", end)
		} else {
			o.f("%07x\n", end)
		}
	}
	return st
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

// hexFormat is hexdump -e: units of "count/size "format"" applied over and over.
func hexFormat(p *shell.Proc, r io.Reader, o *out, spec string) int {
	type unit struct {
		count, size int
		format      string
	}
	var units []unit
	for s := strings.TrimSpace(spec); s != ""; s = strings.TrimSpace(s) {
		q := strings.IndexByte(s, '"')
		if q < 0 {
			return errf(p, "bad format {%s}", spec)
		}
		e := strings.IndexByte(s[q+1:], '"')
		if e < 0 {
			return errf(p, "bad format {%s}", spec)
		}
		u := unit{1, 1, s[q+1 : q+1+e]}
		a, b, _ := strings.Cut(strings.TrimSpace(s[:q]), "/")
		if n, err := strconv.Atoi(a); err == nil && n > 0 {
			u.count = min(n, 4096)
		}
		if n, err := strconv.Atoi(b); err == nil && (n == 1 || n == 2 || n == 4 || n == 8) {
			u.size = n
		}
		units = append(units, u)
		s = s[q+e+2:]
	}
	for o.ok {
		for _, u := range units {
			for range u.count {
				b := make([]byte, u.size)
				uses := strings.Contains(strings.ReplaceAll(u.format, "%%", ""), "%")
				if uses {
					if n, err := io.ReadFull(r, b); err != nil && n == 0 {
						return 0
					}
				}
				var v uint64
				for i := len(b) - 1; i >= 0; i-- {
					v = v<<8 | uint64(b[i])
				}
				for i := 0; i < len(u.format); i++ {
					switch c := u.format[i]; {
					case c == '\\' && i+1 < len(u.format):
						x, n := trChar(u.format[i:])
						o.w([]byte{x})
						i += n - 1
					case c == '%':
						sp, n := cfmt.Parse(u.format[i+1:])
						if n == 0 {
							return errf(p, "bad format {%s}", spec)
						}
						i += n
						if strings.HasPrefix(u.format[i:], "_") { // %_p, %_c
							i++
							o.s(shown(b[:1]))
							continue
						}
						if sp.Verb == '_' && i+1 < len(u.format) {
							i++
							o.s(shown(b[:1]))
							continue
						}
						if sp.Verb == 'c' || sp.Verb == 's' {
							o.w(b)
						} else {
							o.s(sp.Int(int64(v)))
						}
					default:
						o.w([]byte{c})
					}
				}
			}
		}
	}
	return 0
}

func od(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "A:,address-radix j:,skip-bytes N:,read-bytes S:,strings t:,format v,output-duplicates w?,width? a b c d f h i l o s x ,endian:", 1)
	if f == nil {
		return st
	}
	type kind struct {
		verb byte
		size int
	}
	var kinds []kind
	for _, x := range f.seq {
		switch x.key {
		case "t":
			s := x.val
			for s != "" {
				k := kind{s[0], 4}
				s = s[1:]
				if strings.IndexByte("acdfoux", k.verb) < 0 {
					return errf(p, "invalid character '%c' in type string %s", k.verb, curly(x.val))
				}
				n := len(s) - len(strings.TrimLeft(s, "0123456789"))
				switch {
				case n > 0:
					k.size, _ = strconv.Atoi(s[:n])
					s = s[n:]
				case s != "" && strings.IndexByte("CSIL", s[0]) >= 0:
					k.size = map[byte]int{'C': 1, 'S': 2, 'I': 4, 'L': 8}[s[0]]
					s = s[1:]
				}
				if k.verb == 'a' || k.verb == 'c' {
					k.size = 1
				}
				if k.size != 1 && k.size != 2 && k.size != 4 && k.size != 8 {
					return errf(p, "invalid type string %s", curly(x.val))
				}
				kinds = append(kinds, k)
				s = strings.TrimPrefix(s, "z")
			}
		case "a", "b", "c", "d", "h", "i", "l", "o", "s", "x":
			kinds = append(kinds, map[string]kind{"a": {'a', 1}, "b": {'o', 1}, "c": {'c', 1}, "d": {'u', 2}, "h": {'x', 2}, "i": {'d', 4}, "l": {'d', 8},
				"o": {'o', 2}, "s": {'d', 2}, "x": {'x', 2}}[x.key])
		}
	}
	if kinds == nil {
		kinds = []kind{{'o', 2}}
	}
	width := 16
	if v := f.get("w", ""); v != "" {
		n, ok := number(v)
		if !ok || n < 1 || n > 4096 {
			return errf(p, "invalid -w argument '%s'", v)
		}
		width = int(n)
	} else if f.has("w") {
		width = 32
	}
	r, st := chain(ctx, p, f.args)
	skip, ok1 := number(f.get("j", "0"))
	limit, ok2 := number(f.get("N", "9223372036854775807"))
	if !ok1 || !ok2 {
		return errf(p, "invalid argument '%s'", f.get("N", f.get("j", "")))
	}
	_, _ = io.CopyN(io.Discard, r, skip)
	r = io.LimitReader(r, limit)
	o := stdout(p)
	defer o.flush()
	addr := func(at int64) string {
		switch f.get("A", "o") {
		case "d":
			return fmt.Sprintf("%07d", at)
		case "x":
			return fmt.Sprintf("%06x", at)
		case "n":
			return ""
		}
		return fmt.Sprintf("%07o", at)
	}
	// The columns of several formats line up under the widest.
	cell := func(k kind) int {
		switch k.verb {
		case 'o':
			return []int{0, 3, 6, 0, 11, 0, 0, 0, 22}[k.size]
		case 'x':
			return k.size * 2
		case 'u':
			return []int{0, 3, 5, 0, 10, 0, 0, 0, 20}[k.size]
		case 'd':
			return []int{0, 4, 6, 0, 11, 0, 0, 0, 20}[k.size]
		case 'f':
			return []int{0, 0, 0, 0, 15, 0, 0, 0, 24}[k.size]
		}
		return 3
	}
	per := 0.0
	for _, k := range kinds {
		per = max(per, float64(cell(k)+1)/float64(k.size))
	}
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
					v <<= 8
					if i+j < len(b) {
						v |= uint64(b[i+j])
					}
				}
				s := ""
				switch k.verb {
				case 'o', 'x':
					s = fmt.Sprintf("%0*"+string(k.verb), cell(k), v)
				case 'u':
					s = strconv.FormatUint(v, 10)
				case 'd':
					shift := 64 - 8*k.size
					s = strconv.FormatInt(int64(v<<shift)>>shift, 10)
				case 'f':
					if k.size == 4 {
						s = strconv.FormatFloat(float64(math.Float32frombits(uint32(v))), 'g', 7, 32)
					} else {
						s = strconv.FormatFloat(math.Float64frombits(v), 'g', 16, 64)
					}
				case 'a':
					s = asciiName(b[i] & 0x7f)
				case 'c':
					s = charName(b[i], false)
				}
				o.f("%*s", w, s)
			}
			o.s("\n")
		}
	})
	if a := addr(end); a != "" {
		o.s(a, "\n")
	}
	return st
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

func stringsCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,all d,data n:,bytes t:,radix o e:,encoding f,print-file-name w s:", 1)
	if f == nil {
		return st
	}
	least, err := strconv.Atoi(f.get("n", "4"))
	if err != nil || least < 1 {
		return errf(p, "invalid minimum string length %s", f.get("n", ""))
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			o.flush()
			if errors.Is(err, io.EOF) || isNotExist(err) {
				warn(p, "strings: '%s': No such file", name)
			} else {
				warn(p, "strings: %s: %s", name, errno(err))
			}
			status = 1
			continue
		}
		buf := make([]byte, 32<<10)
		var run []byte
		at := int64(0)
		flush := func() {
			if len(run) >= least {
				if f.has("f") {
					o.s(name, ": ")
				}
				if t := f.get("t", ""); t != "" {
					o.f("%7"+map[string]string{"x": "x", "d": "d", "o": "o"}[t[:1]]+" ", at-int64(len(run)))
				}
				o.w(run)
				o.s("\n")
			}
			run = run[:0]
		}
		if t := f.get("t", "x"); t == "" || strings.IndexByte("xdo", t[0]) < 0 {
			return errf(p, "invalid argument to -t")
		}
		for ctx.Err() == nil && o.ok {
			n, err := r.Read(buf)
			for _, c := range buf[:n] {
				if c == '\t' || c >= 32 && c < 127 {
					if len(run) < maxLine {
						run = append(run, c)
					}
				} else {
					flush()
				}
				at++
			}
			if err != nil {
				break
			}
		}
		flush()
	}
	return status
}

package pl

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
)

func (in *Interp) sprintf(f string, args []any) string {
	b := in.build()
	next := 0
	arg := func() any {
		if next >= len(args) {
			return nil
		}
		next++
		return in.plain(args[next-1])
	}
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			j := strings.IndexByte(f[i:], '%')
			if j < 0 {
				j = len(f) - i
			}
			_, _ = b.WriteString(f[i : i+j])
			i += j - 1
			continue
		}
		spec := f[i+1:]
		skip := 0
		if j := 0; len(spec) > 0 && digit(spec[0]) { // %2$s
			for j < len(spec) && digit(spec[j]) {
				j++
			}
			if j < len(spec) && spec[j] == '$' {
				n, _ := strconv.Atoi(spec[:j])
				next = max(n-1, 0)
				spec, skip = spec[j+1:], j+1
			}
		}
		if v := strings.TrimLeft(spec, "0#+- "); strings.HasPrefix(v, "v") && !strings.HasPrefix(v, "vd") { // %v02x: each byte so
			flags := spec[:len(spec)-len(v)]
			each, n := cfmt.Parse(flags + v[1:])
			if n > 0 && !each.StarWidth && !each.StarPrec && strings.IndexByte("dixXobBu", each.Verb) >= 0 {
				for k, c := range []byte(in.str(arg())) {
					if k > 0 {
						_ = b.WriteByte('.')
					}
					_, _ = b.WriteString(in.sprintf("%"+(flags + v[1:])[:n], []any{int64(c)}))
				}
				i += n + 1 + skip
				continue
			}
		} else if strings.HasPrefix(v, "vd") {
			t := in.str(arg())
			if len(t) > 1 && t[0] == 'v' && digit(t[1]) { // $^V, which is an object in a real one
				_, _ = b.WriteString(t[1:])
				t = ""
			}
			for k, c := range []byte(t) {
				if k > 0 {
					_ = b.WriteByte('.')
				}
				_, _ = b.WriteString(strconv.Itoa(int(c)))
			}
			i += len(spec) - len(v) + 2 + skip
			continue
		}
		s, n := cfmt.Parse(spec)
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
		case 'd', 'i':
			v := arg()
			if x, ok := in.num(v).(float64); ok && (math.IsInf(x, 0) || math.IsNaN(x)) {
				_, _ = b.WriteString(s.Str(strings.Replace(fmtNum(x), "Inf", "-1", 1)))
			} else if u, ok := in.num(v).(uint64); ok {
				_, _ = b.WriteString(s.Str(strconv.FormatUint(u, 10)))
			} else {
				_, _ = b.WriteString(s.Int(in.int(v)))
			}
		case 'u', 'x', 'X', 'o':
			_, _ = b.WriteString(s.Int(int64(in.bits(arg())))) //nolint:gosec // it is printed without a sign
		case 'b', 'B':
			t := strconv.FormatUint(in.bits(arg()), 2)
			if s.Prec > len(t) {
				t = strings.Repeat("0", min(s.Prec, 1024)-len(t)) + t
			}
			if strings.Contains(s.Flags, "#") && t != "0" {
				t = "0b" + t
			}
			if strings.Contains(s.Flags, "0") && !strings.Contains(s.Flags, "-") && len(t) < s.Width {
				t = strings.Repeat("0", min(s.Width, 1<<16)-len(t)) + t
			}
			s.Prec = -1
			_, _ = b.WriteString(s.Str(t))
		case 'e', 'E', 'f', 'F', 'g', 'G', 'a', 'A':
			x := in.float(arg())
			if math.IsInf(x, 0) || math.IsNaN(x) {
				_, _ = b.WriteString(s.Str(fmtNum(x)))
				break
			}
			_, _ = b.WriteString(s.Float(x))
		case 's':
			_, _ = b.WriteString(s.Str(in.str(arg())))
		case 'c':
			_, _ = b.WriteString(s.Str(string(chr(in.int(arg())))))
		default:
			_, _ = b.WriteString(f[i : i+n+1+skip])
		}
		i += n + skip
	}
	return in.built(b)
}

// packing is one letter of a template for pack: how many of it, -1 for a star.
type packing struct {
	c      byte
	n      int
	given  bool
	big    bool
	group  string
	length *packing // for a/b, which writes the length of the second as the first
}

var widths = map[byte]int{'c': 1, 'C': 1, 's': 2, 'S': 2, 'v': 2, 'n': 2, 'l': 4, 'L': 4, 'V': 4, 'N': 4, 'i': 4, 'I': 4, 'q': 8, 'Q': 8, 'j': 8, 'J': 8, 'f': 4, 'd': 8, 'F': 8, 'p': 8, 'P': 8}

// template reads the next letter of one.
func (in *Interp) template(t, what string) (p packing, rest string) {
	for {
		t = strings.TrimLeft(t, " \t\n\r")
		if t == "" || t[0] != '#' {
			break
		}
		_, t, _ = strings.Cut(t, "\n")
	}
	if t == "" {
		return p, ""
	}
	p.c, p.n = t[0], 1
	i := 1
	if p.c == '(' {
		depth := 1
		for i < len(t) && depth > 0 {
			switch t[i] {
			case '(':
				depth++
			case ')':
				depth--
			}
			i++
		}
		if depth > 0 {
			in.die("No group ending character ')' found in template")
		}
		p.group = t[1 : i-1]
	} else if strings.IndexByte("aAZbBhHcCWsSlLqQjJfdFDpPiInNvVuUwxX@.", p.c) < 0 {
		in.die("Invalid type '" + string([]byte{p.c}) + "' in " + what)
	}
	for ; i < len(t) && (t[i] == '<' || t[i] == '>' || t[i] == '!'); i++ {
		if t[i] == '>' {
			p.big = true
		}
		if t[i] == '!' {
			if p.c == 'l' || p.c == 'L' {
				p.c += 'q' - 'l'
			}
		}
	}
	switch {
	case i < len(t) && t[i] == '*':
		p.n, p.given = -1, true
		i++
	case i < len(t) && t[i] == '[':
		j := strings.IndexByte(t[i:], ']')
		if j < 0 {
			in.die("No group ending character ']' found in template")
		}
		p.n, _ = strconv.Atoi(t[i+1 : i+min(j, 9)])
		p.given = true
		i += j + 1
	case i < len(t) && digit(t[i]):
		j := i
		for j < len(t) && digit(t[j]) {
			j++
		}
		p.n, _ = strconv.Atoi(t[i:min(j, i+8)])
		p.given = true
		i = j
	}
	if t = strings.TrimLeft(t[i:], " "); strings.HasPrefix(t, "/") {
		q, rest := in.template(t[1:], what)
		n := p
		q.length = &n
		return q, rest
	}
	return p, t
}

func (in *Interp) pack(t string, l []any) string {
	b := in.build()
	in.packTo(b, t, &l, 0)
	return in.built(b)
}

func (in *Interp) packTo(b *budget.Text, t string, l *[]any, depth int) {
	next := func() any {
		if len(*l) == 0 {
			return nil
		}
		v := in.plain((*l)[0])
		*l = (*l)[1:]
		return v
	}
	if depth > 20 {
		in.die("Too deeply nested ()-groups in pack")
	}
	for {
		var p packing
		if p, t = in.template(t, "pack"); p.c == 0 {
			return
		}
		in.step(4)
		n := p.n
		if p.length != nil { // the string, or as many of the list
			var s string
			count := 0
			if strings.IndexByte("aAZ", p.c) >= 0 {
				s = in.str(next())
				if n > 0 && p.given {
					s = s[:min(len(s), n)]
				}
				if p.c == 'Z' {
					s += "\x00"
				}
				count = len(s)
			} else {
				if n < 0 || n > len(*l) {
					n = len(*l)
				}
				count = n
				part := (*l)[:n]
				*l = (*l)[n:]
				if p.c == '(' {
					s = in.pack("("+p.group+")*", part)
				} else {
					s = in.pack(string([]byte{p.c})+strconv.Itoa(n), part)
				}
			}
			c := []any{int64(count)}
			in.packTo(b, string([]byte{p.length.c})+map[bool]string{true: ">"}[p.length.big]+map[bool]string{true: "*"}[p.length.n < 0]+map[bool]string{true: strconv.Itoa(p.length.n)}[p.length.given && p.length.n > 0], &c, depth+1)
			_, _ = b.WriteString(s)
			continue
		}
		switch p.c {
		case '(':
			for ; n != 0 && (n > 0 || len(*l) > 0); n-- {
				in.packTo(b, p.group, l, depth+1)
			}
		case 'a', 'A', 'Z':
			s := in.str(next())
			if n < 0 {
				if n = len(s); p.c == 'Z' {
					n++
				}
			}
			if n > maxText {
				panic(outOfMemory{})
			}
			pad := "\x00"
			if p.c == 'A' {
				pad = " "
			}
			if p.c == 'Z' {
				s = s[:max(0, min(len(s), n-1))]
			}
			s = s[:min(len(s), n)]
			_, _ = b.WriteString(s)
			b.Repeat(pad, n-len(s))
		case 'H', 'h':
			s := in.str(next())
			if n < 0 || !p.given {
				if n < 0 {
					n = len(s)
				}
			}
			s = s[:min(n, len(s))]
			for k := 0; k < len(s); k += 2 {
				hi, lo := nibble(s[k]), byte(0)
				if k+1 < len(s) {
					lo = nibble(s[k+1])
				}
				if p.c == 'h' {
					hi, lo = lo, hi
				}
				_ = b.WriteByte(hi<<4 | lo)
			}
			b.Repeat("\x00", min((n+1)/2, maxText)-(len(s)+1)/2)
		case 'B', 'b':
			s := in.str(next())
			if n < 0 {
				n = len(s)
			}
			s = s[:min(n, len(s))]
			for k := 0; k < len(s); k += 8 {
				var c byte
				for j := range 8 {
					if k+j < len(s) && s[k+j]&1 == 1 {
						if p.c == 'B' {
							c |= 0x80 >> j
						} else {
							c |= 1 << j
						}
					}
				}
				_ = b.WriteByte(c)
			}
		case 'x':
			b.Repeat("\x00", min(max(n, 0), maxText+1))
		case 'X', '.':
			panic(giveUp{"pack " + string([]byte{p.c})})
		case '@':
			b.Repeat("\x00", min(max(n-b.Len(), 0), maxText+1))
		case 'U', 'W':
			for ; n != 0 && (n > 0 || len(*l) > 0); n-- {
				in.step(1)
				v := in.int(next())
				if p.c == 'U' && v > 127 {
					_, _ = b.WriteRune(rune(v)) //nolint:gosec // WriteRune knows what to do with a bad one
				} else {
					_, _ = b.Write(chr(v))
				}
			}
		case 'w':
			for ; n != 0 && (n > 0 || len(*l) > 0); n-- {
				v := in.bits(next())
				var x []byte
				for x = []byte{byte(v & 0x7f)}; v > 0x7f; {
					v >>= 7
					x = append([]byte{byte(v&0x7f) | 0x80}, x...)
				}
				_, _ = b.Write(x)
			}
		case 'u':
			s := in.str(next())
			for len(s) > 0 {
				k := min(45, len(s))
				_, _ = b.WriteString(uuline(s[:k]))
				s = s[k:]
			}
		default:
			w := widths[p.c]
			for ; n != 0 && (n > 0 || len(*l) > 0); n-- {
				in.step(1)
				var x [8]byte
				var v uint64
				switch p.c {
				case 'f':
					v = uint64(math.Float32bits(float32(in.float(next()))))
				case 'd', 'F':
					v = math.Float64bits(in.float(next()))
				default:
					y := in.num(next())
					if f, ok := y.(float64); ok && f < 0 {
						y = in.int(f)
					}
					v = in.bits(y)
				}
				if p.big || p.c == 'n' || p.c == 'N' {
					binary.BigEndian.PutUint64(x[:], v)
					_, _ = b.Write(x[8-w:])
				} else {
					binary.LittleEndian.PutUint64(x[:], v)
					_, _ = b.Write(x[:w])
				}
			}
		}
	}
}

func nibble(c byte) byte {
	if digit(c) {
		return c - '0'
	}
	return (c&7 + 9) & 15
}

func uuline(s string) string {
	b := make([]byte, 0, 64)
	enc := func(c byte) byte {
		if c == 0 {
			return '`'
		}
		return c + 32
	}
	b = append(b, enc(byte(len(s))))
	for i := 0; i < len(s); i += 3 {
		var x [3]byte
		copy(x[:], s[i:])
		b = append(b, enc(x[0]>>2), enc(x[0]&3<<4|x[1]>>4), enc(x[1]&15<<2|x[2]>>6), enc(x[2]&63))
	}
	return string(append(b, '\n'))
}

func (in *Interp) uudecode(s string) string {
	b := in.build()
	for l := range strings.SplitSeq(s, "\n") {
		if l == "" || l[0] < 32 || l[0] > 96 {
			continue
		}
		n := int(l[0]-32) & 63
		l = l[1:]
		for i := 0; n > 0; i += 4 {
			var x [4]byte
			for k := range x {
				if i+k < len(l) {
					x[k] = (l[i+k] - 32) & 63
				}
			}
			out := []byte{x[0]<<2 | x[1]>>4, x[1]<<4 | x[2]>>2, x[2]<<6 | x[3]}
			_, _ = b.Write(out[:min(3, n)])
			n -= 3
		}
	}
	return in.built(b)
}

func (in *Interp) unpack(t, s string) []any {
	all := s
	l, _ := in.unpackFrom(t, s, &all, 0)
	return l
}

func (in *Interp) unpackFrom(t, s string, whole *string, depth int) (l []any, rest string) {
	if depth > 20 {
		in.die("Too deeply nested ()-groups in unpack")
	}
	sum := 0
	for {
		if t = strings.TrimLeft(t, " \t\n"); strings.HasPrefix(t, "%") { // a checksum
			j := 1
			for j < len(t) && digit(t[j]) {
				j++
			}
			if sum, _ = strconv.Atoi(t[1:j]); j == 1 {
				sum = 16
			}
			t = t[j:]
		}
		var p packing
		if p, t = in.template(t, "unpack"); p.c == 0 {
			return l, s
		}
		in.charge(24)
		n := p.n
		if p.length != nil {
			var c []any
			c, s = in.unpackFrom(string([]byte{p.length.c})+map[bool]string{true: "*"}[p.length.n < 0]+map[bool]string{true: strconv.Itoa(p.length.n)}[p.length.given && p.length.n > 0], s, whole, depth+1)
			n = 0
			if len(c) > 0 {
				n = int(max(0, min(in.int(c[0]), maxSlots)))
			}
			p.given = true
		}
		from := len(l)
		switch p.c {
		case '(':
			for ; n != 0 && (n > 0 || len(s) > 0); n-- {
				before := len(s)
				var x []any
				x, s = in.unpackFrom(p.group, s, whole, depth+1)
				l = append(l, x...)
				if len(s) == before {
					break
				}
			}
		case 'a', 'A', 'Z':
			if n < 0 || n > len(s) {
				n = len(s)
			}
			v := in.part(s, 0, n)
			if p.c == 'Z' && p.n < 0 {
				if i := strings.IndexByte(v, 0); i >= 0 {
					n = i + 1
				}
			}
			s = s[n:]
			switch p.c {
			case 'A':
				v = strings.TrimRight(v, " \x00\n\t\r")
			case 'Z':
				v, _, _ = strings.Cut(v, "\x00")
			}
			l = append(l, v)
		case 'H', 'h':
			if n < 0 || n > 2*len(s) {
				n = 2 * len(s)
			}
			in.sized(n + 1)
			b := []byte(s[:(n+1)/2])
			if p.c == 'h' {
				for i, c := range b {
					b[i] = c<<4 | c>>4
				}
			}
			l = append(l, hex.EncodeToString(b)[:n])
			s = s[(n+1)/2:]
		case 'B', 'b':
			b := in.build()
			if n < 0 || n > 8*len(s) {
				n = 8 * len(s)
			}
			ones := 0
			for i := range n {
				bit := s[i/8] >> (7 - i%8) & 1
				if p.c == 'b' {
					bit = s[i/8] >> (i % 8) & 1
				}
				ones += int(bit)
				_ = b.WriteByte('0' + bit)
			}
			s = s[(n+7)/8:]
			if v := in.built(b); sum > 0 {
				l = append(l, int64(ones))
				sum = 0
			} else {
				l = append(l, v)
			}
			continue
		case 'x':
			if n < 0 {
				n = len(s)
			}
			if n > len(s) {
				in.die("'x' outside of string in unpack")
			}
			s = s[n:]
		case 'X':
			at := len(*whole) - len(s) - max(n, 0)
			if at < 0 {
				in.die("'X' outside of string in unpack")
			}
			s = (*whole)[at:]
		case '@':
			if n < 0 || n > len(*whole) {
				in.die("'@' outside of string in unpack")
			}
			s = (*whole)[n:]
		case 'U', 'W':
			r := []rune{}
			for _, c := range s[:min(len(s), 4*max(n, 0)+map[bool]int{true: len(s)}[n < 0])] {
				if n == 0 {
					break
				}
				n--
				in.charge(24)
				r = append(r, c)
				l = append(l, int64(c))
			}
			s = s[min(len(s), len(string(r))):]
		case 'w':
			for ; n != 0 && len(s) > 0; n-- {
				v := uint64(0)
				for len(s) > 0 {
					c := s[0]
					s = s[1:]
					if v = v<<7 | uint64(c&0x7f); c < 0x80 {
						break
					}
				}
				l = append(l, unsigned(v))
			}
		case 'u':
			l = append(l, in.uudecode(s))
			s = ""
		default:
			w := widths[p.c]
			for ; n != 0 && len(s) >= w; n-- {
				var x [8]byte
				var v uint64
				if p.big || p.c == 'n' || p.c == 'N' {
					copy(x[8-w:], s[:w])
					v = binary.BigEndian.Uint64(x[:])
				} else {
					copy(x[:], s[:w])
					v = binary.LittleEndian.Uint64(x[:])
				}
				s = s[w:]
				in.charge(24)
				switch p.c {
				case 'f':
					l = append(l, whole64(float64(math.Float32frombits(uint32(v)))))
				case 'd', 'F':
					l = append(l, whole64(math.Float64frombits(v)))
				case 'c', 's', 'l', 'i', 'q', 'j':
					l = append(l, int64(v<<(64-8*w))>>(64-8*w)) //nolint:gosec // that is what gives it its sign
				default:
					l = append(l, unsigned(v))
				}
			}
		}
		if sum > 0 {
			t := uint64(0)
			for _, v := range l[from:] {
				t += in.bits(v)
			}
			if sum < 64 {
				t &= 1<<sum - 1
			}
			l = append(l[:from], unsigned(t))
			sum = 0
		}
	}
}

func whole64(f float64) any { return whole(f) }

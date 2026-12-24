package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// hexPart is a piece of a hexdump format: text, or a conversion of size bytes.
type hexPart struct {
	text string
	spec cfmt.Spec
	size int
	kind byte // 0 for text, 'a' address, 'c' and 'u' character names, 'p' printable, 's' text, 'n' number, 'f' floating point
}

// hexUnit is "reps/size "format"".
type hexUnit struct {
	reps, size int
	set        bool // reps was given
	parts      []hexPart
}

// The formats of the options, as the manual page gives them.
var hexModes = map[string][]string{
	"C": {`"%08.8_ax  " 8/1 "%02x " "  " 8/1 "%02x "`, `"  |" 16/1 "%_p" "|\n"`},
	"b": {`"%07.7_ax " 16/1 "%03o " "\n"`},
	"c": {`"%07.7_ax " 16/1 "%3_c " "\n"`},
	"d": {`"%07.7_ax " 8/2 "  %05u " "\n"`},
	"o": {`"%07.7_ax " 8/2 " %06o " "\n"`},
	"x": {`"%07.7_ax " 8/2 "   %04x " "\n"`},
	"":  {`"%07.7_ax " 8/2 "%04x " "\n"`},
}

func hexdump(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "C,canonical b,one-byte-octal c,one-byte-char d,two-bytes-decimal o,two-bytes-octal x,two-bytes-hex e:,format f:,format-file L,color? n:,length s:,skip v,no-squeezing", 1)
	if f == nil {
		return st
	}
	bad := func(what, s string) int { return errf(p, "failed to parse %s: '%s': Invalid argument", what, s) }
	skip, ok := number(f.get("s", "0"))
	if !ok {
		return bad("offset", f.get("s", ""))
	}
	limit := int64(math.MaxInt64)
	if f.has("n") {
		if limit, ok = number(f.get("n", "")); !ok {
			return bad("length", f.get("n", ""))
		}
	}
	var formats [][]hexUnit
	var end []hexPart // what follows the data: the address it ends at
	add := func(spec string) bool {
		if strings.TrimSpace(spec) == "" || strings.HasPrefix(strings.TrimSpace(spec), "#") {
			return true
		}
		u, last, why := parseHex(spec)
		if why != "" {
			errf(p, "%s", why)
			return false
		}
		if last != nil {
			end = last
		}
		formats = append(formats, u)
		return true
	}
	mode := func(m string) {
		w := 7
		if m == "C" {
			w = 8
		}
		end = []hexPart{{kind: 'a', spec: cfmt.Spec{Prec: w, Verb: 'x'}}, {text: "\n"}}
		for _, s := range hexModes[m] {
			add(s)
		}
	}
	if base(p) == "hd" {
		mode("C")
	}
	for _, x := range f.seq {
		switch x.key {
		case "C", "b", "c", "d", "o", "x":
			mode(x.key)
		case "e":
			if !add(x.val) {
				return 1
			}
		case "f":
			b, err := slurpFile(ctx, p, x.val)
			if err != nil {
				return errf(p, "%s: %s", x.val, errno(err))
			}
			for _, l := range strings.Split(string(b), "\n") {
				if !add(l) {
					return 1
				}
			}
		}
	}
	if len(formats) == 0 {
		mode("")
	}
	var rs []io.Reader
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	status, dirs := 0, false
	for _, n := range names {
		r, err := open(ctx, p, n)
		if err != nil {
			dirs = dirs || isDir(p, n) // which opens, and then cannot be read
			status = errf(p, "%s: %s", n, errno(err))
			continue
		}
		rs = append(rs, r)
	}
	if len(rs) == 0 && !dirs {
		return errf(p, "all input file arguments failed")
	}
	r := io.Reader(&quit{ctx, io.MultiReader(rs...)})
	at, _ := io.CopyN(io.Discard, r, skip)
	r = io.LimitReader(r, limit)

	width := 1
	for _, u := range formats {
		width = max(width, hexSize(u))
	}
	for _, u := range formats { // a last unit without a count takes what is left of the row
		if l := &u[len(u)-1]; !l.set && l.size > 0 {
			l.reps += (width - hexSize(u)) / l.size
		}
	}
	o := stdout(p)
	defer o.flush()
	at = dumpRows(o, r, at, width, f.has("v"), func(at int64, b []byte) {
		row := make([]byte, width)
		copy(row, b)
		for _, u := range formats {
			hexRow(o, u, at, row, len(b))
		}
	})
	for _, x := range end {
		if at == 0 {
			break
		}
		if o.s(x.text); x.kind == 'a' {
			o.s(x.spec.Int(at))
		}
	}
	return status
}

func hexSize(units []hexUnit) (n int) {
	for _, u := range units {
		n += u.reps * u.size
	}
	return n
}

// parseHex reads a format. last is the part of it for the address after the data.
func parseHex(spec string) (units []hexUnit, last []hexPart, why string) {
	bad := "bad format {" + spec + "}"
	total := 0
	for s := strings.TrimSpace(spec); s != ""; s = strings.TrimSpace(s) {
		u := hexUnit{reps: 1}
		q := strings.IndexByte(s, '"')
		if q < 0 {
			return nil, nil, bad
		}
		reps, size, slash := strings.Cut(strings.TrimSpace(s[:q]), "/")
		if reps = strings.TrimSpace(reps); reps != "" {
			n, err := strconv.Atoi(reps)
			if err != nil || n < 0 {
				return nil, nil, bad
			}
			u.reps, u.set = min(n, 4096), true
		}
		if size = strings.TrimSpace(size); slash && size != "" {
			n, err := strconv.Atoi(size)
			if err != nil || n < 0 || n > 4096 {
				return nil, nil, bad
			}
			u.size = n
		}
		s = s[q+1:]
		e := 0
		for e < len(s) && s[e] != '"' {
			if s[e] == '\\' {
				e++
			}
			e++
		}
		if e >= len(s) {
			return nil, nil, bad
		}
		text := s[:e]
		s = s[e+1:]
		var end []hexPart
		if u.parts, end, why = hexParts(text, u.size); why != "" {
			return nil, nil, why
		}
		if end != nil {
			last = end
			continue
		}
		if u.size == 0 {
			for _, x := range u.parts {
				u.size += x.size
			}
		}
		if total += max(1, u.size) * max(1, u.reps); total > 64<<10 || len(units) > 1000 {
			return nil, nil, bad
		}
		units = append(units, u)
	}
	if len(units) == 0 {
		units = []hexUnit{{reps: 1}}
	}
	return units, last, ""
}

// hexParts splits the text of a unit. size is what each conversion takes, or 0 for its own default.
func hexParts(text string, size int) (parts []hexPart, last []hexPart, why string) {
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			parts = append(parts, hexPart{text: b.String()})
			b.Reset()
		}
	}
	conversions, end := 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\' && i+1 < len(text):
			x, n := trChar(text[i:])
			b.WriteByte(x)
			i += n - 1
		case c == '%' && i+1 < len(text) && text[i+1] == '%':
			b.WriteByte('%')
			i++
		case c == '%':
			flush()
			sp, n := cfmt.Parse(text[i+1:])
			if n == 0 {
				return nil, nil, "bad conversion character %"
			}
			i += n
			x := hexPart{spec: sp, size: size}
			verb := string(sp.Verb)
			switch sp.Verb {
			case '_':
				i++
				next := byte(0)
				if i < len(text) {
					next = text[i]
				}
				switch verb += string(next); next {
				case 'a', 'A':
					i++
					if i >= len(text) || strings.IndexByte("dox", text[i]) < 0 {
						return nil, nil, "bad conversion character %" + verb
					}
					x.spec.Verb, x.size, x.kind = text[i], 0, 'a'
					end = end || next == 'A'
				case 'c', 'u', 'p':
					x.size, x.kind = 1, next
				default:
					return nil, nil, "bad conversion character %" + verb
				}
			case 'c':
				if x.kind = 'p' - 1; size == 0 {
					x.size = 1
				}
			case 'd', 'i', 'o', 'u', 'x', 'X':
				if x.kind = 'n'; size == 0 {
					x.size = 4
				}
				if x.size != 1 && x.size != 2 && x.size != 4 && x.size != 8 {
					return nil, nil, "bad byte count for conversion character " + verb
				}
			case 'e', 'E', 'f', 'g', 'G':
				if x.kind = 'f'; size == 0 {
					x.size = 8
				}
				if x.size != 4 && x.size != 8 {
					return nil, nil, "bad byte count for conversion character " + verb
				}
			case 's':
				if x.kind = 's'; size == 0 {
					if x.size = min(sp.Prec, 4096); sp.Prec < 0 {
						return nil, nil, "%s requires a precision or a byte count"
					}
				}
			default:
				return nil, nil, "bad conversion character %" + verb
			}
			if x.kind != 'a' {
				conversions++
			}
			parts = append(parts, x)
		default:
			b.WriteByte(c)
		}
	}
	flush()
	if size > 0 && conversions > 1 {
		return nil, nil, "byte count with multiple conversion characters"
	}
	if end {
		return nil, parts, ""
	}
	return parts, nil, ""
}

// hexRow prints one row by one format. have is how much of b came from the input: what is past it is left blank.
func hexRow(o *out, units []hexUnit, at int64, b []byte, have int) {
	i := 0
	for _, u := range units {
		for n := range u.reps {
			for k, x := range u.parts {
				if x.kind == 0 {
					s := x.text
					if u.reps > 1 && n == u.reps-1 && k == len(u.parts)-1 {
						s = strings.TrimRight(s, " \t\n")
					}
					o.s(s)
					continue
				}
				if i >= have && have < len(b) {
					o.s(strings.Repeat(" ", x.spec.Width))
					i += x.size
					continue
				}
				v := b[min(i, len(b)):min(i+x.size, len(b))]
				i += x.size
				var n uint64
				for j := min(len(v), 8) - 1; j >= 0; j-- {
					n = n<<8 | uint64(v[j])
				}
				sp := x.spec
				switch x.kind {
				case 'a':
					o.s(sp.Int(at + int64(i)))
				case 'n':
					signed := int64(n)
					if sp.Verb == 'd' || sp.Verb == 'i' {
						shift := 64 - 8*x.size
						signed = int64(n<<shift) >> shift
					}
					o.s(sp.Int(signed))
				case 'f':
					if x.size == 4 {
						o.s(sp.Float(float64(math.Float32frombits(uint32(n)))))
					} else {
						o.s(sp.Float(math.Float64frombits(n)))
					}
				case 's':
					if j := bytes.IndexByte(v, 0); j >= 0 {
						v = v[:j]
					}
					o.s(sp.Str(string(v)))
				default:
					s := ""
					if len(v) > 0 {
						switch s = string(v[:1]); x.kind {
						case 'p':
							s = shown(v[:1])
						case 'c':
							s = charName(v[0], false)
						case 'u':
							if s = charName(v[0], false); v[0] >= 0x7f {
								s = fmt.Sprintf("%02x", v[0])
							} else if v[0] < ' ' {
								s = strings.Fields("nul soh stx etx eot enq ack bel bs ht lf vt ff cr so si dle dc1 dc2 dc3 dc4 nak syn etb can em sub esc fs gs rs us")[v[0]]
							}
						}
					}
					sp.Prec = -1
					o.s(sp.Str(s))
				}
			}
		}
	}
}

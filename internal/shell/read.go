package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// readLine reads up to delim, one byte at a time so that the rest is left for the next command. eof is true if the
// input ended first.
func (r *runner) readLine(ctx context.Context, fd int, delim byte, limit int) (line string, eof bool) {
	s := r.stream(ctx, fd)
	var out []byte
	var b [1]byte
	for len(out) < limit {
		n, err := s.Read(b[:])
		if n == 1 {
			if b[0] == delim {
				return string(out), false
			}
			out = append(out, b[0])
			if len(out)%4096 == 0 && !r.b.step(ctx, 1) {
				return string(out), true
			}
			continue
		}
		if err != nil {
			return string(out), true
		}
	}
	return string(out), false
}

// options splits a builtin's leading options. with are the letters that take a value. rest is nil and st not 0 when they
// are wrong.
func (r *runner) flagArgs(cmd string, args []string, plain, with string, each func(c byte, val string) int) (rest []string, st int) {
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for i := 1; i < len(a); i++ {
			c := a[i]
			if strings.IndexByte(plain, c) >= 0 {
				if st = each(c, ""); st != 0 {
					return nil, st
				}
				continue
			}
			if strings.IndexByte(with, c) < 0 {
				if r.dash {
					r.errorf("%s: Illegal option -%c", cmd, c)
					r.discard(2)
					return nil, 2
				}
				return nil, r.badOption(cmd, "-"+string(rune(c)))
			}
			val := a[i+1:]
			if val == "" {
				if len(args) == 0 {
					if r.dash {
						r.errorf("%s: No arg for -%c option", cmd, c)
						r.discard(2)
						return nil, 2
					}
					r.errorf("%s: -%c: option requires an argument", cmd, c)
					return nil, r.usage(cmd)
				}
				val, args = args[0], args[1:]
			}
			if st = each(c, val); st != 0 {
				return nil, st
			}
			break
		}
	}
	return args, 0
}

func (r *runner) builtinRead(ctx context.Context, args []string) int {
	var raw, silent, exact, toArray bool
	var prompt, array string
	delim, count, fd := byte('\n'), -1, 0
	timeout := time.Duration(-1)
	plain, with := "rseE", "pdtnNuai"
	if r.dash {
		plain, with = "r", "p"
	}
	args, st := r.flagArgs("read", args, plain, with, func(c byte, val string) int {
		switch c {
		case 'r':
			raw = true
		case 's':
			silent = true
		case 'p':
			prompt = val
		case 'd':
			delim = 0
			if val != "" {
				delim = val[0]
			}
		case 't':
			f, err := strconv.ParseFloat(val, 64)
			if err != nil || !(f >= 0) {
				r.errorf("read: %s: invalid timeout specification", val)
				return 1
			}
			timeout = time.Duration(min(f, 1e6) * float64(time.Second))
		case 'n', 'N':
			n, ok := wholeNumber(val)
			if !ok || n < 0 {
				r.errorf("read: %s: invalid number", val)
				return 1
			}
			count, exact = int(min(n, maxValue)), c == 'N'
		case 'u':
			n, ok := wholeNumber(val)
			if !ok || n < 0 || n > 1<<30 {
				r.errorf("read: %s: invalid file descriptor specification", val)
				return 1
			}
			if fd = int(n); r.fds[fd] == nil {
				r.errorf("read: %s: invalid file descriptor: Bad file descriptor", val)
				return 1
			}
		case 'a':
			array, toArray = val, true
		}
		return 0
	})
	if st != 0 {
		return st
	}
	for _, a := range args {
		if name, _, ok := r.target(a); !ok || !validName(name) {
			if r.dash {
				r.errorf("read: %s: bad variable name", a)
				r.discard(2)
				return 2
			}
			r.errorf("read: `%s': not a valid identifier", a)
			return 1
		}
	}
	if toArray && !validName(array) {
		r.errorf("read: `%s': not a valid identifier", array)
		return 1
	}
	if len(args) == 0 && r.dash {
		r.errorf("read: arg count")
		r.discard(2)
		return 2
	}
	in := r.fds[fd]
	if in == nil {
		if r.dash {
			return 1
		}
		r.errorf("read: read error: %d: Bad file descriptor", fd)
		return 1
	}
	if timeout == 0 {
		return b2i(!in.ready())
	}
	if in.tty != nil {
		if prompt != "" {
			r.printErr(prompt)
		}
		if silent || count >= 0 || delim != '\n' {
			defer in.tty.setMode(count >= 0 || delim != '\n', false, !silent)()
		}
	}
	rctx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	line, eof, err := r.readChars(rctx, fd, delim, count, raw, exact)
	if err != nil && !r.dash {
		r.errorf("read: read error: %d: %s", fd, errText(err))
		return 1
	}
	st = b2i(eof)
	if rctx.Err() != nil && ctx.Err() == nil {
		st = 142
	}
	if ctx.Err() != nil {
		return st
	}
	store := func(name, s string) bool {
		base, w, _ := r.target(name)
		if w == nil {
			return r.setVar(name, s)
		}
		return r.storeAt(ctx, base, w, s)
	}
	switch {
	case toArray:
		if r.lookup(r.deref(array)).Kind == kindMap {
			r.errorf("read: %s: cannot convert associative to indexed array", array)
			return 1
		}
		return st | b2i(!r.assign(array, list(line.split(r.ifs(), -1))))
	case len(args) == 0:
		return st | b2i(!r.setVar("REPLY", line.text()))
	case exact:
		if !store(args[0], line.text()) {
			return 1
		}
		for _, a := range args[1:] {
			store(a, "")
		}
		return st
	}
	f := line.split(r.ifs(), len(args))
	for i, a := range args {
		if !store(a, at(f, i, "")) {
			return 1
		}
	}
	return st
}

// typedChar is a character that read took. One after a backslash separates nothing.
type typedChar struct {
	s   string
	esc bool
}

type typedLine []typedChar

func (l typedLine) text() string {
	var b strings.Builder
	for _, c := range l {
		b.WriteString(c.s)
	}
	return b.String()
}

// readChars reads up to delim, or count characters if that is not negative. With exact the delimiter is a character too.
func (r *runner) readChars(ctx context.Context, fd int, delim byte, count int, raw, exact bool) (l typedLine, eof bool, err error) {
	s := r.stream(ctx, fd)
	var part []byte
	var b [1]byte
	esc := false
	for size := 0; size < maxValue && (count < 0 || len(l) < count); size++ {
		n, err := s.Read(b[:])
		if n == 0 {
			if err == nil {
				continue
			}
			if len(part) > 0 {
				l = append(l, typedChar{string(part), esc})
			}
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				err = nil
			}
			return l, true, err
		}
		if size%4096 == 4095 && !r.b.step(ctx, 1) {
			return l, true, nil
		}
		c := b[0]
		switch {
		case esc && c == '\n':
			esc = false
			continue
		case len(part) == 0 && !esc && c == '\\' && !raw:
			esc = true
			continue
		case len(part) == 0 && !esc && c == delim && !exact:
			return l, false, nil
		case c == 0:
			esc = false
			continue
		}
		if part = append(part, c); !r.narrow() && !utf8.FullRune(part) {
			continue
		}
		for len(part) > 0 {
			n := r.char(string(part))
			l = append(l, typedChar{string(part[:n]), esc})
			part = part[n:]
			if !utf8.FullRune(part) {
				break
			}
		}
		part, esc = slices.Clone(part), false
	}
	return l, false, nil
}

func trailingBackslash(s string) bool {
	return (len(s)-len(strings.TrimRight(s, `\`)))%2 == 1
}

func (r *runner) ifs() string {
	if r.vars.find("IFS") == nil {
		return " \t\n"
	}
	return r.getVar("IFS")
}

// split cuts the line into at most n fields, the last taking what is left; n < 0 means no limit.
func (l typedLine) split(ifs string, n int) []string {
	sep := func(c typedChar) bool { return !c.esc && strings.Contains(ifs, c.s) }
	blank := func(c typedChar) bool { return sep(c) && (c.s == " " || c.s == "\t" || c.s == "\n") }
	for len(l) > 0 && blank(l[0]) {
		l = l[1:]
	}
	var out []string
	for len(l) > 0 {
		i := 0
		for i < len(l) && !sep(l[i]) {
			i++
		}
		// The delimiter is one separator with any blanks around it.
		j := i
		for j < len(l) && blank(l[j]) {
			j++
		}
		if j < len(l) && sep(l[j]) {
			for j++; j < len(l) && blank(l[j]); j++ {
			}
		}
		if n > 0 && len(out) == n-1 {
			if j < len(l) { // more than one field is left: they stay together
				i = len(l)
				for i > 0 && blank(l[i-1]) {
					i--
				}
			}
			return append(out, l[:i].text())
		}
		out = append(out, l[:i].text())
		l = l[j:]
	}
	return out
}

func (r *runner) builtinMapfile(ctx context.Context, args []string) int {
	trim, delim, fd, limit, skip, origin := false, byte('\n'), 0, int64(math.MaxInt64), int64(0), int64(-1)
	call, every := "", int64(5000)
	number := func(val, what string, into *int64) int {
		n, ok := wholeNumber(val)
		if !ok || n < 0 {
			r.errorf("mapfile: %s: invalid %s", val, what)
			return 1
		}
		*into = n
		return 0
	}
	args, st := r.flagArgs("mapfile", args, "t", "dunsOCc", func(c byte, val string) int {
		switch c {
		case 't':
			trim = true
		case 'd':
			delim = 0
			if val != "" {
				delim = val[0]
			}
		case 'u':
			n, ok := wholeNumber(val)
			if !ok || n < 0 || n > 1<<30 {
				r.errorf("mapfile: %s: invalid file descriptor specification", val)
				return 1
			}
			if fd = int(n); r.fds[fd] == nil {
				r.errorf("mapfile: %s: invalid file descriptor: Bad file descriptor", val)
				return 1
			}
		case 'n':
			st := number(val, "line count", &limit)
			if limit == 0 {
				limit = math.MaxInt64
			}
			return st
		case 's':
			return number(val, "line count", &skip)
		case 'O':
			return number(val, "array origin", &origin)
		case 'C':
			call = val
		case 'c':
			if st := number(val, "callback quantum", &every); st != 0 || every > 0 {
				return st
			}
			r.errorf("mapfile: %s: invalid callback quantum", val)
			return 1
		}
		return 0
	})
	if st != 0 {
		return st
	}
	name := at(args, 0, "MAPFILE")
	if !validName(name) {
		r.errorf("mapfile: `%s': not a valid identifier", name)
		return 1
	}
	old := r.lookup(r.deref(name))
	if old.Kind == kindMap {
		r.errorf("mapfile: %s: not an indexed array", name)
		return 1
	}
	l := &array{owned: true}
	if origin >= 0 {
		l = asList(old)
	}
	origin = max(origin, 0)
	size := 0
	for i := int64(0); i-skip < limit; i++ {
		line, eof := r.readLine(ctx, fd, delim, maxValue)
		if eof && line == "" {
			break
		}
		if size += len(line) + 24; size > maxVars || !r.b.step(ctx, 1) {
			r.tooBig(int64(size))
			return 1
		}
		if !eof && !trim {
			line += string(rune(delim))
		}
		if i < skip {
			continue
		}
		n := origin + i - skip
		if call != "" && (i-skip+1)%every == 0 {
			r.assign(name, l.variable())
			l.owned = false
			r.eval(ctx, call+" "+strconv.FormatInt(n, 10)+" "+quoteSingle(line), "")
			if r.stopped(ctx) {
				return r.status
			}
		}
		l.set(int(min(n, 1<<62)), strings.ReplaceAll(line, "\x00", ""))
		if eof {
			break
		}
	}
	return b2i(!r.assign(name, l.variable()))
}

func (r *runner) builtinPrintf(ctx context.Context, args []string) int {
	dest := ""
	if !r.dash {
		var st int
		if args, st = r.flagArgs("printf", args, "", "v", func(_ byte, val string) int {
			if name, _, ok := r.target(val); !ok || !validName(name) {
				r.errorf("printf: `%s': not a valid identifier", val)
				return 2
			}
			dest = val
			return 0
		}); st != 0 {
			return st
		}
	} else if at(args, 0, "") == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		if r.dash {
			r.errorf("printf: usage: printf format [arg ...]")
			r.discard(2)
			return 2
		}
		return r.usage("printf")
	}
	p := printer{r: r, args: args[1:], ctx: ctx, keep: dest != ""}
	for {
		before := len(p.args)
		if !p.format(args[0]) || len(p.args) == 0 || len(p.args) == before || !r.b.step(ctx, 1) {
			break
		}
	}
	out := string(p.out)
	if dest == "" {
		return max(p.status, r.print(ctx, "printf", out))
	}
	out = strings.ReplaceAll(out, "\x00", "")
	name, w, _ := r.target(dest)
	if w == nil {
		if !r.setVar(dest, out) {
			return 1
		}
	} else if !r.storeAt(ctx, name, w, out) {
		return 1
	}
	return p.status
}

// printer is printf at work. Its output is limited, whatever width was asked for.
type printer struct {
	r      *runner
	args   []string
	out    []byte
	status int
	ctx    context.Context
	keep   bool // for -v
	sent   int  // bytes of the output printed already
	none   bool // the argument being used is missing, and stands for 0
}

func (p *printer) next() (string, bool) {
	if p.none = len(p.args) == 0; p.none {
		return "", false
	}
	a := p.args[0]
	p.args = p.args[1:]
	return a, true
}

func (p *printer) fail(format string, a ...any) {
	p.warn(format, a...)
	p.status = 1
}

// warn prints an error after what came before it.
// short reports an escape without its digits.
func (p *printer) short(format string, a ...any) { p.r.errorf("printf: "+format, a...) }

func (p *printer) warn(format string, a ...any) {
	if !p.keep && !p.r.dash {
		p.sent += len(p.out)
		p.r.print(p.ctx, "printf", string(p.out))
		p.out = nil
	}
	p.r.errorf("printf: "+format, a...)
}

// code is the argument 'c, which stands for the number of a character.
func (r *runner) code(s string) (int64, bool) {
	if s == "" || s[0] != '\'' && s[0] != '"' {
		return 0, false
	}
	if s = s[1:]; s == "" {
		return 0, true
	}
	c, n := utf8.DecodeRuneInString(s)
	if r.narrow() || c == utf8.RuneError && n == 1 {
		return int64(s[0]), true
	}
	return int64(c), true
}

// magnitude reads a number as strtoumax does, with 0x for hexadecimal and 0 for octal, as far as it goes.
func magnitude(s string) (n uint64, neg, over bool, base uint64, rest string) {
	t := strings.TrimLeft(s, " \t\n\r\v\f")
	if t != "" && (t[0] == '-' || t[0] == '+') {
		neg = t[0] == '-'
		t = t[1:]
	}
	base = 10
	if len(t) > 2 && t[0] == '0' && t[1]|0x20 == 'x' && strings.IndexByte("0123456789abcdef", t[2]|0x20) >= 0 {
		base, t = 16, t[2:]
	} else if t != "" && t[0] == '0' {
		base = 8
	}
	i := 0
	for ; i < len(t); i++ {
		d := uint64(16)
		switch c := t[i]; {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c|0x20 >= 'a' && c|0x20 <= 'f':
			d = uint64(c|0x20-'a') + 10
		}
		if d >= base {
			break
		}
		if n > (math.MaxUint64-d)/base {
			over = true
		}
		n = n*base + d
	}
	if over {
		n = math.MaxUint64
	}
	if i == 0 {
		return 0, neg, false, base, s
	}
	return n, neg, over, base, t[i:]
}

// number reads an integer argument: decimal, 0x, 0, or 'c for a character's code.
func (p *printer) number(s string, signed bool) int64 {
	if n, ok := p.r.code(s); ok {
		return n
	}
	n, neg, over, base, rest := magnitude(s)
	v := int64(n)
	if neg {
		v = -v
	}
	if signed && !over {
		over = !neg && n > math.MaxInt64 || neg && n > 1<<63
	}
	if over && signed {
		if v = math.MaxInt64; neg {
			v = math.MinInt64
		}
	} else if over {
		v = -1
	}
	switch {
	case rest != "" || s == "" && !p.none:
		switch {
		case s == "" && !p.r.dash:
		case p.r.dash && len(rest) == len(s):
			p.fail("%s: expected numeric value", s)
		case p.r.dash:
			p.fail("%s: not completely converted", s)
		case base == 16:
			p.fail("%s: invalid hex number", s)
		case base == 8 && len(rest) < len(s):
			p.fail("%s: invalid octal number", s)
		default:
			p.fail("%s: invalid number", s)
		}
	case over && p.r.dash:
		p.fail("%s: Numerical result out of range", s)
	case over:
		p.warn("warning: %s: Numerical result out of range", s)
	}
	return v
}

// real reads a floating-point argument with the precision of a long double.
func (p *printer) real(s string) (v *big.Float, special string) {
	v = new(big.Float).SetPrec(64)
	if n, ok := p.r.code(s); ok {
		return v.SetInt64(n), ""
	}
	t := strings.TrimLeft(s, " \t\n\r\v\f")
	low := strings.ToLower(strings.TrimLeft(t, "+-"))
	for _, w := range []string{"infinity", "inf", "nan"} {
		if low == w {
			if strings.HasPrefix(t, "-") {
				return v, "-" + w[:3]
			}
			return v, w[:3]
		}
	}
	n := 0 // the longest beginning that is a number
	seen, dot, exp := false, false, false
	hex := strings.HasPrefix(low, "0x")
	digit := func(c byte) bool { return c >= '0' && c <= '9' || hex && !exp && c|0x20 >= 'a' && c|0x20 <= 'f' }
	i := len(t) - len(strings.TrimLeft(t, "+-")) // low can be longer than what it was made from
	if i > 1 {
		i = len(t)
	} else if hex {
		i += 2
	}
	for ; i < len(t); i++ {
		c := t[i]
		switch {
		case digit(c):
			seen, n = true, i+1
			continue
		case c == '.' && !dot && !exp:
			dot = true
			if seen {
				n = i + 1
			}
			continue
		case seen && !exp && (c|0x20 == 'e' && !hex || c|0x20 == 'p' && hex):
			exp = true
			if i+1 < len(t) && (t[i+1] == '-' || t[i+1] == '+') {
				i++
			}
			continue
		}
		break
	}
	num := strings.TrimSuffix(t[:n], ".")
	if hex && n > 0 && !strings.ContainsAny(num, "pP") {
		num += "p0"
	}
	if n > 0 && len(num) < 4096 {
		if f, _, err := big.ParseFloat(num, 0, 64, big.ToNearestEven); err == nil {
			v = f
		} else if f, _, err := big.ParseFloat(num, 10, 64, big.ToNearestEven); err == nil {
			v = f
		}
	}
	if n != len(t) || t == "" && s != "" {
		if p.r.dash && n == 0 {
			p.fail("%s: expected numeric value", s)
		} else if p.r.dash {
			p.fail("%s: not completely converted", s)
		} else {
			p.fail("%s: invalid number", s)
		}
	}
	if e := v.MantExp(nil); e > 16384 || e < -16445 {
		if v = new(big.Float).SetPrec(64); e > 0 {
			return v, "inf"
		}
	}
	return v, ""
}

// format goes through the format once. It returns false when output must stop.
func (p *printer) format(f string) bool {
	for i := 0; i < len(f); i++ {
		if p.sent+len(p.out) > maxValue {
			p.fail("write error: Cannot allocate memory")
			return false
		}
		switch f[i] {
		case '\\':
			j := i + 1
			for j < len(f) && j < i+10 && f[j] != '%' && (j == i+1 || f[j] != '\\') {
				j++
			}
			if j == i+1 && j < len(f) && f[j] == '\\' {
				j++
			}
			s, stop := unescape(f[i:j], escapeFormat|p.dialect(), p.short)
			p.out = append(p.out, s...)
			if stop {
				return false
			}
			i = j - 1
			continue
		case '%':
		default:
			p.out = append(p.out, f[i])
			continue
		}
		start := i
		if i++; i == len(f) {
			p.missing(f[start:])
			return false
		}
		if f[i] == '%' {
			p.out = append(p.out, '%')
			continue
		}
		var s spec
		for ; i < len(f) && strings.IndexByte("-+ #0'", f[i]) >= 0; i++ {
			s.flag(f[i])
		}
		num := func() int {
			if i < len(f) && f[i] == '*' {
				i++
				a, _ := p.next()
				return int(max(min(p.number(a, true), maxValue), -maxValue))
			}
			n := 0
			for ; i < len(f) && f[i] >= '0' && f[i] <= '9'; i++ {
				n = min(n*10+int(f[i]-'0'), maxValue)
			}
			return n
		}
		if s.width = num(); s.width < 0 {
			s.minus, s.width = true, -s.width
		}
		s.prec = -1
		if i < len(f) && f[i] == '.' {
			i++
			s.prec = num()
		}
		for i < len(f) && strings.IndexByte("hlLjzt", f[i]) >= 0 && !p.r.dash {
			i++
		}
		if i == len(f) {
			p.missing(f[start:])
			return false
		}
		if s.width+len(p.out) > maxValue || s.prec > maxValue/2 {
			p.fail("write error: Cannot allocate memory")
			return false
		}
		if !p.directive(&s, f[start:min(i+1, len(f))], f, &i) {
			return false
		}
	}
	return true
}

// dialect is how this shell reads backslashes.
func (p *printer) dialect() escapes {
	if p.r.dash {
		return escapeDash
	}
	return 0
}

func (p *printer) missing(s string) {
	if p.r.dash {
		p.fail("missing format character")
		p.r.discard(2)
		return
	}
	p.fail("`%s': missing format character", s)
}

func (p *printer) directive(s *spec, text, f string, i *int) bool {
	c := f[*i]
	if c == '(' && !p.r.dash { // %(format)T
		end := strings.Index(f[*i:], ")T")
		if end < 0 {
			p.fail("`%s': missing format character", text)
			return false
		}
		layout := f[*i+1 : *i+end]
		*i += end + 1
		at := p.r.sys.Now()
		if a, ok := p.next(); ok {
			switch n := p.number(a, true); n {
			case -1:
			case -2:
				at = p.r.started
			default:
				at = time.Unix(n, 0)
			}
		}
		v := strftime(or(layout, "%X"), at.In(p.r.zone()))
		if len(v) > 127 { // more than bash's buffer holds is nothing
			v = ""
		}
		p.out = append(p.out, s.pad(v, false)...)
		return true
	}
	a, _ := p.next()
	switch c {
	case 's':
		if s.prec >= 0 && s.prec < len(a) {
			a = a[:s.prec]
		}
		p.out = append(p.out, s.pad(a, false)...)
	case 'b':
		v, stop := unescape(a, escapeB|p.dialect(), p.short)
		if s.prec >= 0 && s.prec < len(v) {
			v = v[:s.prec]
		}
		p.out = append(p.out, s.pad(v, false)...)
		return !stop
	case 'q', 'Q':
		if p.r.dash {
			p.fail("%s: invalid directive", text)
			p.r.discard(2)
			return false
		}
		if c == 'Q' && s.prec >= 0 && s.prec < len(a) {
			a = a[:s.prec]
		}
		if a = quoteBackslash(a); c == 'q' && s.prec >= 0 && s.prec < len(a) {
			a = a[:s.prec]
		}
		p.out = append(p.out, s.pad(a, false)...)
	case 'c':
		if a != "" {
			p.out = append(p.out, s.pad(a[:1], false)...)
		} else {
			p.out = append(p.out, s.pad("\x00", false)...)
		}
	case 'd', 'i':
		n := p.number(a, true)
		p.out = append(p.out, s.integer(strconv.FormatUint(absolute(n), 10), n < 0, true, "")...)
	case 'u':
		p.out = append(p.out, s.integer(strconv.FormatUint(uint64(p.number(a, false)), 10), false, false, "")...)
	case 'o':
		p.out = append(p.out, s.integer(strconv.FormatUint(uint64(p.number(a, false)), 8), false, false, "0")...)
	case 'x', 'X':
		v, pre := strconv.FormatUint(uint64(p.number(a, false)), 16), "0x"
		if v == "0" {
			pre = ""
		}
		v = s.integer(v, false, false, pre)
		if c == 'X' {
			v = strings.ToUpper(v)
		}
		p.out = append(p.out, v...)
	case 'e', 'E', 'f', 'F', 'g', 'G', 'a', 'A':
		v, special := p.real(a)
		p.out = append(p.out, s.float(v, special, c)...)
	default:
		if p.r.dash {
			p.fail("%s: invalid directive", text)
			p.r.discard(2)
		} else {
			p.fail("`%c': invalid format character", c)
		}
		return false
	}
	return true
}

func absolute(n int64) uint64 {
	if n < 0 {
		return -uint64(n)
	}
	return uint64(n)
}

// spec is the part of a directive between % and its letter.
type spec struct {
	minus, plus, space, alt, zero bool
	width, prec                   int
}

func (s *spec) flag(c byte) {
	switch c {
	case '-':
		s.minus = true
	case '+':
		s.plus = true
	case ' ':
		s.space = true
	case '#':
		s.alt = true
	case '0':
		s.zero = true
	}
}

func (s *spec) pad(v string, num bool) string {
	n := s.width - len(v)
	switch {
	case n <= 0:
		return v
	case s.minus:
		return v + strings.Repeat(" ", n)
	case s.zero && num:
		sign := 0
		for sign < len(v) && strings.IndexByte("+- xX", v[sign]) >= 0 {
			sign++
		}
		if len(v) > 1 && (v[1] == 'x' || v[1] == 'X') {
			sign = 2
		}
		return v[:sign] + strings.Repeat("0", n) + v[sign:]
	}
	return strings.Repeat(" ", n) + v
}

func (s *spec) integer(digits string, neg, signed bool, prefix string) string {
	if n := s.prec - len(digits); n > 0 {
		digits = strings.Repeat("0", n) + digits
	}
	if s.alt && prefix != "" && !strings.HasPrefix(digits, "0") {
		digits = prefix + digits
	}
	return s.pad(s.sign(neg, signed)+digits, s.prec < 0)
}

func (s *spec) sign(neg, signed bool) string {
	switch {
	case neg:
		return "-"
	case signed && s.plus:
		return "+"
	case signed && s.space:
		return " "
	}
	return ""
}

func (s *spec) float(v *big.Float, special string, c byte) string {
	prec := s.prec
	if prec < 0 {
		prec = 6
	}
	prec = min(prec, 1000)
	neg := v.Signbit() || strings.HasPrefix(special, "-")
	abs := new(big.Float).Abs(v)
	out := strings.TrimPrefix(special, "-")
	switch {
	case out != "":
		s.zero = false
	case c|0x20 == 'f':
		out = abs.Text('f', prec)
	case c|0x20 == 'e':
		out = abs.Text('e', prec)
	case c|0x20 == 'a':
		out = hexFloat(abs, s.prec)
	default:
		if out = abs.Text('g', max(prec, 1)); s.alt && !strings.ContainsAny(out, ".e") {
			out += "." + strings.Repeat("0", max(0, max(prec, 1)-len(out)))
		}
	}
	if s.alt && prec == 0 && !strings.Contains(out, ".") {
		out += "."
	}
	if c >= 'A' && c <= 'Z' {
		out = strings.ToUpper(out)
	}
	return s.pad(s.sign(neg, true)+out, true)
}

// hexFloat is %a of a long double, whose first digit has four bits of it.
func hexFloat(v *big.Float, prec int) string {
	if v.Sign() == 0 {
		return "0x0p+0"
	}
	m := new(big.Float)
	exp := v.MantExp(m)
	n, _ := m.SetMantExp(m, 64).Uint64()
	digits := strconv.FormatUint(n, 16)
	first, rest := digits[:1], strings.TrimRight(digits[1:], "0")
	if prec >= 0 {
		rest = (rest + strings.Repeat("0", prec))[:prec]
	}
	if rest != "" {
		rest = "." + rest
	}
	return fmt.Sprintf("0x%s%sp%+d", first, rest, exp-4)
}

// strftime formats a time for printf %(…)T and prompts.
func strftime(f string, t time.Time) string {
	names := map[byte]string{'a': "Mon", 'A': "Monday", 'b': "Jan", 'h': "Jan", 'B': "January", 'c': "Mon Jan _2 15:04:05 2006", 'd': "02", 'D': "01/02/06",
		'e': "_2", 'F': "2006-01-02", 'H': "15", 'I': "03", 'm': "01", 'M': "04", 'p': "PM", 'P': "pm", 'r': "03:04:05 PM", 'R': "15:04", 'S': "05",
		'T': "15:04:05", 'x': "01/02/06", 'X': "15:04:05", 'y': "06", 'Y': "2006", 'z': "-0700", 'Z': "MST", 'n': "\n", 't': "\t", '%': "%"}
	sunday, monday := int(t.Weekday()), (int(t.Weekday())+6)%7
	isoYear, isoWeek := t.ISOWeek()
	numbers := map[byte]string{'C': fmt.Sprintf("%02d", t.Year()/100), 'g': fmt.Sprintf("%02d", isoYear%100), 'G': strconv.Itoa(isoYear),
		'j': fmt.Sprintf("%03d", t.YearDay()), 'k': fmt.Sprintf("%2d", t.Hour()), 'l': fmt.Sprintf("%2d", (t.Hour()+11)%12+1),
		's': strconv.FormatInt(t.Unix(), 10), 'u': strconv.Itoa(monday + 1), 'w': strconv.Itoa(sunday), 'V': fmt.Sprintf("%02d", isoWeek),
		'U': fmt.Sprintf("%02d", (t.YearDay()+6-sunday)/7), 'W': fmt.Sprintf("%02d", (t.YearDay()+6-monday)/7)}
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		if n, ok := numbers[f[i]]; ok {
			b.WriteString(n)
		} else if l, ok := names[f[i]]; ok {
			b.WriteString(t.Format(l))
		} else {
			b.WriteByte('%')
			b.WriteByte(f[i])
		}
	}
	return b.String()
}

func (r *runner) zone() *time.Location {
	if z := r.lookup("TZ"); z.Set && z.Exported {
		return Zone(z.Str)
	}
	return Zone("")
}

package shell

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/expand"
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

func (r *runner) builtinRead(ctx context.Context, args []string) int {
	var raw, silent, exact bool
	var prompt, array string
	delim, count, fd := byte('\n'), -1, 0
	timeout := time.Duration(-1)
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for i := 1; i < len(a); i++ {
			c := a[i]
			switch c {
			case 'r':
				raw = true
				continue
			case 's':
				silent = true
				continue
			case 'e', 'E':
				continue
			case 'p', 'd', 't', 'n', 'N', 'u', 'a', 'i':
			default:
				if r.dash {
					r.errorf("read: Illegal option -%c", c)
					return 2
				}
				return r.badOption("read", "-"+string(c))
			}
			val := a[i+1:]
			if val == "" {
				if len(args) == 0 {
					r.errorf("read: -%c: option requires an argument", c)
					return 2
				}
				val, args = args[0], args[1:]
			}
			switch c {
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
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 {
					r.errorf("read: %s: invalid number", val)
					return 1
				}
				count, exact = min(n, maxValue), c == 'N'
			case 'u':
				if fd = atoi(val); r.fds[fd] == nil {
					r.errorf("read: %s: invalid file descriptor: Bad file descriptor", val)
					return 1
				}
			case 'a':
				array = val
			}
			break
		}
	}
	for _, a := range args {
		if !validName(a) {
			r.errorf("read: `%s': not a valid identifier", a)
			return 1
		}
	}
	if len(args) == 0 && r.dash {
		r.errorf("read: arg count")
		return 2
	}
	in := r.fds[fd]
	if in == nil {
		r.errorf("read: read error: %d: Bad file descriptor", fd)
		return 1
	}
	if in.tty != nil {
		if prompt != "" {
			r.printErr(prompt)
		}
		if silent || count >= 0 {
			defer in.tty.setMode(count >= 0, !silent)()
		}
	}
	rctx := ctx
	if timeout >= 0 {
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	limit := maxValue
	if count >= 0 {
		limit = count
		if exact {
			delim = 0
		}
	}
	line, eof := r.readLine(rctx, fd, delim, limit)
	for !raw && !eof && count < 0 && delim == '\n' && trailingBackslash(line) && len(line) < maxValue {
		var more string
		more, eof = r.readLine(rctx, fd, delim, maxValue)
		line = line[:len(line)-1] + more
	}
	line = strings.ReplaceAll(line, "\x00", "")
	st := b2i(eof)
	if rctx.Err() != nil && ctx.Err() == nil {
		st = 142
	}
	switch {
	case array != "":
		l := splitRead(line, r.ifs(), -1, raw)
		return st | b2i(!r.assign(array, list(l)))
	case len(args) == 0:
		if !raw {
			line = strings.Join(splitRead(line, "", 1, raw), "")
		}
		return st | b2i(!r.setVar("REPLY", line))
	case exact:
		r.setVar(args[0], line)
		return st
	}
	f := splitRead(line, r.ifs(), len(args), raw)
	for i, a := range args {
		v := ""
		if i < len(f) {
			v = f[i]
		}
		if !r.setVar(a, v) {
			return 1
		}
	}
	return st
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

// splitRead splits a line into at most n fields as read does, the last taking what is left; n < 0 means no limit.
// Bytes stay as they are: attackers read binaries with it.
func splitRead(s, ifs string, n int, raw bool) []string {
	type char struct {
		b   byte
		esc bool
	}
	cs := make([]char, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && !raw {
			if i++; i < len(s) {
				cs = append(cs, char{s[i], true})
			}
			continue
		}
		cs = append(cs, char{s[i], false})
	}
	sep := func(c char) bool { return !c.esc && strings.IndexByte(ifs, c.b) >= 0 }
	space := func(c char) bool { return sep(c) && (c.b == ' ' || c.b == '\t' || c.b == '\n') }
	text := func(l []char) string {
		b := make([]byte, len(l))
		for i, c := range l {
			b[i] = c.b
		}
		return string(b)
	}
	skip := func() {
		for len(cs) > 0 && space(cs[0]) {
			cs = cs[1:]
		}
	}
	var out []string
	skip()
	for len(cs) > 0 {
		i := 0
		for i < len(cs) && !sep(cs[i]) {
			i++
		}
		// The delimiter is one separator with any blanks around it.
		j := i
		for j < len(cs) && space(cs[j]) {
			j++
		}
		if j < len(cs) && sep(cs[j]) {
			for j++; j < len(cs) && space(cs[j]); j++ {
			}
		}
		if n > 0 && len(out) == n-1 {
			if j < len(cs) { // more than one field is left: they stay together
				i = len(cs)
				for i > 0 && space(cs[i-1]) {
					i--
				}
			}
			return append(out, text(cs[:i]))
		}
		out = append(out, text(cs[:i]))
		cs = cs[j:]
	}
	return out
}

func (r *runner) builtinMapfile(ctx context.Context, args []string) int {
	trim, delim, fd, limit, skip, origin := false, byte('\n'), 0, math.MaxInt, 0, 0
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "-t" {
			trim = true
			continue
		}
		val := a[2:]
		if val == "" && len(args) > 0 {
			val, args = args[0], args[1:]
		}
		switch a[1] {
		case 'd':
			delim = 0
			if val != "" {
				delim = val[0]
			}
		case 'u':
			fd = atoi(val)
		case 'n':
			if limit = atoi(val); limit == 0 {
				limit = math.MaxInt
			}
		case 's':
			skip = atoi(val)
		case 'O':
			origin = atoi(val)
		case 'C', 'c':
		default:
			return r.badOption("mapfile", a)
		}
	}
	name := "MAPFILE"
	if len(args) > 0 {
		name = args[0]
	}
	if !validName(name) {
		r.errorf("mapfile: `%s': not a valid identifier", name)
		return 1
	}
	l := &array{owned: true}
	if origin > 0 {
		l = asList(r.lookup(name))
	}
	size := 0
	for i := 0; i-skip < limit; i++ {
		line, eof := r.readLine(ctx, fd, delim, maxValue)
		if eof && line == "" {
			break
		}
		if size += len(line) + 24; size > maxVars || !r.b.step(ctx, 1) {
			r.tooBig(int64(size))
			return 1
		}
		if !eof && !trim {
			line += string(delim)
		}
		if i >= skip {
			l.set(origin+i-skip, line)
		}
		if eof {
			break
		}
	}
	return b2i(!r.assign(name, l.variable()))
}

func (r *runner) builtinPrintf(ctx context.Context, args []string) int {
	dest := ""
	if len(args) > 1 && strings.HasPrefix(args[0], "-v") && !r.dash {
		dest = args[0][2:]
		args = args[1:]
		if dest == "" {
			dest, args = args[0], args[1:]
		}
		if !validName(strings.TrimSuffix(strings.Split(dest, "[")[0], "]")) {
			r.errorf("printf: `%s': not a valid identifier", dest)
			return 2
		}
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		if r.dash {
			r.errorf("printf: usage: printf format [arg ...]")
			return 2
		}
		return r.usage("printf")
	}
	p := printer{r: r, args: args[1:]}
	for {
		before := len(p.args)
		if !p.format(args[0]) || len(p.args) == 0 || len(p.args) == before || !r.b.step(ctx, 1) {
			break
		}
	}
	if dest != "" {
		out := string(p.out)
		if name, idx, ok := strings.Cut(strings.TrimSuffix(dest, "]"), "["); ok {
			old := r.lookup(name)
			if old.Kind == expand.Associative {
				m := maps.Clone(old.Map)
				if m == nil {
					m = map[string]string{}
				}
				m[strings.Trim(idx, `"'`)] = out
				r.assign(name, expand.Variable{Set: true, Kind: expand.Associative, Map: m})
				return p.status
			}
			l := asList(old)
			l.set(atoi(idx), out)
			r.assign(name, l.variable())
			return p.status
		}
		r.setVar(dest, out)
		return p.status
	}
	return max(p.status, r.print(ctx, "printf", string(p.out)))
}

// printer is printf at work. Its output is limited, whatever width was asked for.
type printer struct {
	r      *runner
	args   []string
	out    []byte
	status int
}

func (p *printer) next() (string, bool) {
	if len(p.args) == 0 {
		return "", false
	}
	a := p.args[0]
	p.args = p.args[1:]
	return a, true
}

func (p *printer) fail(format string, a ...any) {
	p.r.errorf("printf: "+format, a...)
	p.status = 1
}

// number reads an integer argument: decimal, 0x, 0, or 'c for a character's code.
func (p *printer) number(s string) int64 {
	if s == "" {
		return 0
	}
	if s[0] == '\'' || s[0] == '"' {
		for _, c := range s[1:] {
			return int64(c)
		}
		return 0
	}
	t := strings.TrimSpace(s)
	n, err := strconv.ParseInt(t, 0, 64)
	switch {
	case err == nil && !strings.Contains(t, "_") && !strings.ContainsAny(strings.TrimLeft(t, "+-"), "bBoO") || strings.HasPrefix(strings.ToLower(strings.TrimLeft(t, "+-")), "0x") && err == nil:
		return n
	case errors.Is(err, strconv.ErrRange):
		if u, err := strconv.ParseUint(t, 0, 64); err == nil {
			return int64(u)
		}
		p.r.errorf("printf: warning: %s: Numerical result out of range", s)
		return n
	}
	if p.r.dash {
		p.fail("%s: expected numeric value", s)
	} else {
		p.fail("%s: invalid number", s)
	}
	i := 0
	for i < len(t) && (t[i] >= '0' && t[i] <= '9' || i == 0 && (t[i] == '-' || t[i] == '+')) {
		i++
	}
	n, _ = strconv.ParseInt(t[:i], 10, 64)
	return n
}

// format goes through the format once. It returns false when output must stop.
func (p *printer) format(f string) bool {
	for i := 0; i < len(f); i++ {
		if len(p.out) > maxValue {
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
			s, stop := unescape(f[i:j], false)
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
			p.fail("`%s': missing format character", f[start:])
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
				return int(max(min(p.number(a), maxValue), -maxValue))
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
		for i < len(f) && strings.IndexByte("hlLjzt", f[i]) >= 0 {
			i++
		}
		if i == len(f) {
			p.fail("`%s': missing format character", f[start:])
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
		if a, ok := p.next(); ok && a != "-1" {
			at = time.Unix(p.number(a), 0)
		}
		p.out = append(p.out, s.pad(strftime(or(layout, "%H:%M:%S"), at.UTC()), false)...)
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
		v, stop := unescape(a, true)
		p.out = append(p.out, s.pad(v, false)...)
		return !stop
	case 'q':
		p.out = append(p.out, s.pad(quoteBackslash(a), false)...)
	case 'c':
		if a != "" {
			p.out = append(p.out, s.pad(a[:1], false)...)
		}
	case 'd', 'i':
		n := p.number(a)
		p.out = append(p.out, s.integer(strconv.FormatUint(absolute(n), 10), n < 0, true, "")...)
	case 'u':
		p.out = append(p.out, s.integer(strconv.FormatUint(uint64(p.number(a)), 10), false, false, "")...)
	case 'o':
		p.out = append(p.out, s.integer(strconv.FormatUint(uint64(p.number(a)), 8), false, false, "0")...)
	case 'x', 'X':
		v, pre := strconv.FormatUint(uint64(p.number(a)), 16), "0x"
		if v == "0" {
			pre = ""
		}
		v = s.integer(v, false, false, pre)
		if c == 'X' {
			v = strings.ToUpper(v)
		}
		p.out = append(p.out, v...)
	case 'e', 'E', 'f', 'F', 'g', 'G':
		v, err := strconv.ParseFloat(strings.TrimSpace(a), 64)
		if err != nil && a != "" && !errors.Is(err, strconv.ErrRange) {
			p.fail("%s: invalid number", a)
		}
		p.out = append(p.out, s.float(v, c)...)
	default:
		p.fail("`%c': invalid format character", c)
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

func (s *spec) float(v float64, c byte) string {
	prec := s.prec
	if prec < 0 {
		prec = 6
	}
	prec = min(prec, 1000)
	out := ""
	switch c {
	case 'f', 'F':
		out = strconv.FormatFloat(math.Abs(v), 'f', prec, 64)
	case 'e', 'E':
		out = strconv.FormatFloat(math.Abs(v), 'e', prec, 64)
	default:
		out = fmt.Sprintf("%.*g", max(prec, 1), math.Abs(v))
	}
	if math.IsInf(v, 0) || math.IsNaN(v) {
		out = strings.ToLower(strings.TrimPrefix(out, "+"))
	}
	if c >= 'A' && c <= 'Z' {
		out = strings.ToUpper(out)
	}
	return s.pad(s.sign(math.Signbit(v), true)+out, true)
}

// strftime formats a time for printf %(…)T and prompts.
func strftime(f string, t time.Time) string {
	names := map[byte]string{'a': "Mon", 'A': "Monday", 'b': "Jan", 'h': "Jan", 'B': "January", 'c': "Mon Jan _2 15:04:05 2006", 'd': "02", 'D': "01/02/06",
		'e': "_2", 'F': "2006-01-02", 'H': "15", 'I': "03", 'm': "01", 'M': "04", 'p': "PM", 'r': "03:04:05 PM", 'R': "15:04", 'S': "05",
		'T': "15:04:05", 'x': "01/02/06", 'X': "15:04:05", 'y': "06", 'Y': "2006", 'z': "-0700", 'Z': "MST", 'n': "\n", 't': "\t", '%': "%"}
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		switch l, ok := names[f[i]]; {
		case f[i] == 's':
			b.WriteString(strconv.FormatInt(t.Unix(), 10))
		case f[i] == 'j':
			fmt.Fprintf(&b, "%03d", t.YearDay())
		case f[i] == 'u':
			b.WriteString(strconv.Itoa((int(t.Weekday())+6)%7 + 1))
		case ok:
			b.WriteString(t.Format(l))
		default:
			b.WriteByte('%')
			b.WriteByte(f[i])
		}
	}
	return b.String()
}

func (r *runner) builtinHistory(ctx context.Context, args []string) int {
	s := r.sh
	s.mu.Lock()
	h := slices.Clone(s.history)
	s.mu.Unlock()
	n := len(h)
	if len(args) > 0 {
		switch a := args[0]; {
		case a == "-c", a == "-cw", a == "-wc":
			s.mu.Lock()
			s.history, s.saved = nil, 0
			s.mu.Unlock()
			if strings.Contains(a, "w") || slices.Contains(args, "-w") {
				r.writeHistory(nil)
			}
			return 0
		case a == "-w":
			r.writeHistory(h)
			s.mu.Lock()
			s.saved = len(s.history)
			s.mu.Unlock()
			return 0
		case a == "-a":
			r.saveHistory()
			return 0
		case a == "-r", a == "-n":
			return 0
		case a == "-d" && len(args) > 1:
			i := atoi(strings.TrimPrefix(args[1], "-"))
			if strings.HasPrefix(args[1], "-") {
				i = len(h) + 1 - i
			}
			if i < 1 || i > len(h) {
				r.errorf("history: %s: history position out of range", args[1])
				return 1
			}
			s.mu.Lock()
			s.history = slices.Delete(h, i-1, i)
			s.saved = min(s.saved, len(s.history))
			s.mu.Unlock()
			return 0
		case a == "-s":
			s.remember(strings.Join(args[1:], " "))
			return 0
		case strings.HasPrefix(a, "-"):
			return r.badOption("history", a)
		default:
			if strings.Trim(a, "0123456789") != "" {
				r.errorf("history: %s: numeric argument required", a)
				return 1
			}
			n = min(atoi(a), n)
		}
	}
	var b strings.Builder
	for i := len(h) - n; i < len(h); i++ {
		fmt.Fprintf(&b, "%5d  %s\n", i+1, h[i])
	}
	return r.print(ctx, "history", b.String())
}

// builtinFc is fc -l. There is no editor to give the other forms.
func (r *runner) builtinFc(ctx context.Context, args []string) int {
	r.sh.mu.Lock()
	h := slices.Clone(r.sh.history)
	r.sh.mu.Unlock()
	if len(args) == 0 || !strings.HasPrefix(args[0], "-l") || len(h) == 0 {
		r.errorf("fc: no command found")
		return 1
	}
	from := max(0, len(h)-17)
	if len(args) > 1 {
		if n := atoi(args[1]); n > 0 {
			from = min(n, len(h)) - 1
		} else if n := atoi(strings.TrimPrefix(args[1], "-")); n > 0 {
			from = max(0, len(h)-1-n)
		}
	}
	var b strings.Builder
	for i := from; i < max(len(h)-1, from+1); i++ {
		fmt.Fprintf(&b, "%d\t %s\n", i+1, h[i])
	}
	return r.print(ctx, "fc", b.String())
}

func (r *runner) writeHistory(l []string) {
	if f := r.historyFile(); f != "" {
		_ = r.sys.FS.WriteFile(f, []byte(strings.Join(append(l, ""), "\n")), 0o600)
	}
}

func (r *runner) builtinCompgen(ctx context.Context, args []string) int {
	what, prefix := "", ""
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			what += a[1:]
		} else {
			prefix = a
		}
	}
	var l []string
	for _, c := range what {
		switch c {
		case 'b':
			l = append(l, slices.Collect(maps.Keys(builtins))...)
		case 'k':
			l = append(l, keywords...)
		case 'a':
			l = append(l, slices.Collect(maps.Keys(r.aliases))...)
		case 'c':
			l = append(l, r.commandNames()...)
		case 'v':
			for k := range (environ{r: r}).Each {
				l = append(l, k)
			}
		case 'u':
			for _, f := range table(r.root(), "/etc/passwd", 7) {
				l = append(l, f[0])
			}
		case 'f', 'd':
			for _, f := range r.fileNames(prefix, c == 'd') {
				l = append(l, strings.TrimSuffix(f, "/"))
			}
		}
	}
	slices.Sort(l)
	var b strings.Builder
	for _, s := range slices.Compact(l) {
		if strings.HasPrefix(s, prefix) {
			b.WriteString(s + "\n")
		}
	}
	if b.Len() == 0 {
		return 1
	}
	return r.print(ctx, "compgen", b.String())
}

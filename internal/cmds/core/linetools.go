package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// wholeNumber reads an option that has to be a whole number of at least least, and complains with what if it is not.
func wholeNumber(p *shell.Proc, f *flags, key, def, what string, least int64) (int64, bool) {
	s := f.get(key, def)
	n, err := strconv.ParseInt(s, 10, 64)
	switch {
	case errors.Is(err, strconv.ErrRange):
		errf(p, "invalid %s: %s: Value too large for defined data type", what, curly(s))
	case err != nil:
		errf(p, "invalid %s: %s", what, curly(s))
	case n < least:
		errf(p, "invalid %s: %s: Numerical result out of range", what, curly(s))
	default:
		return n, true
	}
	return 0, false
}

func tac(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,before r,regex s:,separator", 1)
	if f == nil {
		return st
	}
	sep := f.get("s", "\n")
	if sep == "" {
		sep = "\x00"
	}
	var re *rx.Regexp
	if f.has("r") {
		var err error
		if re, err = rx.Compile(sep, rx.Basic, rx.Options{}); err != nil {
			return errf(p, "Invalid regular expression")
		}
	}
	o := stdout(p)
	defer o.flush()
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	status := 0
	for _, name := range names {
		b, err := slurpFile(ctx, p, name)
		switch {
		case errors.Is(err, syscall.EISDIR):
			status = errf(p, "%s: read error: %s", quoteName(name), errno(err))
			continue
		case err != nil:
			status = errf(p, "failed to open %s for reading: %s", quote(name), errno(err))
			continue
		}
		cuts := []int{0} // where each piece starts
		cut := func(i, j int) {
			if f.has("b") {
				j = i
			}
			if j > 0 && j < len(b) {
				cuts = append(cuts, j)
			}
		}
		if re != nil {
			for _, m := range re.FindAllSubmatchIndex(b, -1) {
				if m[1] > m[0] {
					cut(m[0], m[1])
				}
			}
		} else {
			for at := 0; ; {
				k := bytes.Index(b[at:], []byte(sep))
				if k < 0 {
					break
				}
				cut(at+k, at+k+len(sep))
				at += k + len(sep)
			}
		}
		end := len(b)
		for _, i := range slices.Backward(cuts) {
			o.w(b[i:end])
			end = i
		}
	}
	return status
}

func nl(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b:,body-numbering w:,number-width s:,number-separator v:,starting-line-number i:,line-increment n:,number-format h:,header-numbering f:,footer-numbering p,no-renumber l:,join-blank-lines d:,section-delimiter", 1)
	if f == nil {
		return st
	}
	type style struct {
		how byte
		re  *rx.Regexp
	}
	var styles [3]style
	wrong := false
	for i, x := range []struct{ key, def, what string }{{"h", "n", "header"}, {"b", "t", "body"}, {"f", "n", "footer"}} {
		s := f.get(x.key, x.def)
		switch {
		case s == "a" || s == "t" || s == "n":
			styles[i].how = s[0]
		case strings.HasPrefix(s, "p"):
			re, err := rx.Compile(s[1:], rx.Basic, rx.Options{})
			if err != nil {
				return errf(p, "Invalid regular expression")
			}
			styles[i] = style{'p', re}
		default:
			errf(p, "invalid %s numbering style: %s", x.what, curly(s))
			wrong = true
		}
	}
	start, ok1 := wholeNumber(p, f, "v", "1", "starting line number", -1<<62)
	inc, ok2 := wholeNumber(p, f, "i", "1", "line number increment", -1<<62)
	blanks, ok3 := wholeNumber(p, f, "l", "1", "line number of blank lines", 1)
	width, ok4 := wholeNumber(p, f, "w", "6", "line number field width", 1)
	verb := map[string]string{"ln": "%-*d", "rz": "%0*d", "rn": "%*d"}[f.get("n", "rn")]
	if verb == "" {
		errf(p, "invalid line numbering format: %s", curly(f.get("n", "")))
		wrong = true
	}
	if wrong {
		return mistake(p, 1)
	}
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return 1
	}
	w := int(min(width, 1000))
	sep, mark := f.get("s", "\t"), f.get("d", `\:`)
	if len(mark) == 1 {
		mark += ":"
	}
	o := stdout(p)
	defer o.flush()
	n, now, empty := start, styles[1], int64(0)
	return inputs(ctx, p, f.args, func(_ string, r io.Reader) bool {
		l := newLines(ctx, r, o)
		for b, _, ok := l.next(); ok; b, _, ok = l.next() {
			if mark != "" && len(b) > 0 && len(b)%len(mark) == 0 && len(b)/len(mark) <= 3 && string(b) == strings.Repeat(mark, len(b)/len(mark)) {
				now = styles[3-len(b)/len(mark)]
				if !f.has("p") {
					n = start
				}
				o.s("\n")
				continue
			}
			put := now.how == 't' && len(b) > 0 || now.how == 'p' && now.re.Match(b)
			if now.how == 'a' {
				if put = true; len(b) == 0 {
					if empty++; empty < blanks {
						put = false
					} else {
						empty = 0
					}
				}
			}
			if len(b) > 0 {
				empty = 0
			}
			if put {
				o.f(verb, w, n)
				o.s(sep)
				n += inc
			} else {
				o.s(strings.Repeat(" ", w+len(sep)))
			}
			o.w(b)
			o.s("\n")
		}
		return o.ok
	})
}

// legacyCount turns "-5" into "-n 5" where a tool still takes it.
func legacyCount(p *shell.Proc) ([]string, bool) {
	args := p.Args
	tail := base(p) == "tail"
	if len(args) == 0 || len(args[0]) < 2 || args[0][0] != '-' && (!tail || args[0][0] != '+') || args[0][1] < '0' || args[0][1] > '9' {
		return args, true
	}
	a := args[0][1:]
	i := 0
	for i < len(a) && a[i] >= '0' && a[i] <= '9' {
		i++
	}
	n := a[:i]
	if tail && len(args) > 2 { // more than one file, and it is not that form
		if args[0][0] == '+' {
			return args, true
		}
		errf(p, "option used in invalid context -- %s", a[:1])
		return nil, false
	}
	if args[0][0] == '+' {
		n = "+" + n
	}
	out := []string{"-n", n}
	for _, c := range a[i:] {
		switch {
		case c == 'c' || c == 'b':
			if out[0] = "-c"; c == 'b' {
				out[1] += "b"
			}
		case c == 'l' && tail:
		case c == 'f' && tail:
			out = append(out, "-f")
		case !tail && strings.ContainsRune("qvz", c):
			out = append(out, "-"+string(c))
		case !tail && strings.ContainsRune("km", c):
			out[0], out[1] = "-c", out[1]+string(c)
		case tail:
			errf(p, "option used in invalid context -- %s", a[:1])
			return nil, false
		default:
			errf(p, "invalid trailing option -- %c", c)
			mistake(p, 1)
			return nil, false
		}
	}
	return append(out, args[1:]...), true
}

// amount is the -n or -c of head and tail.
func amount(p *shell.Proc, arg, what, sign string) (int64, bool) {
	digits := strings.TrimLeft(arg, sign)
	n, ok := size(digits)
	if !ok || len(arg)-len(digits) > 1 || digits == "" || digits[0] < '0' || digits[0] > '9' {
		errf(p, "invalid number of %s: %s", what, curly(arg))
		return 0, false
	}
	if n == 1<<63-1 && len(digits) > 18 {
		errf(p, "invalid number of %s: %s: Value too large for defined data type", what, curly(arg))
		return 0, false
	}
	return n, true
}

func head(ctx context.Context, p *shell.Proc) int {
	args, ok := legacyCount(p)
	if !ok {
		return 1
	}
	f, st := parseArgs(p, "n:,lines c:,bytes q,quiet,silent v,verbose z,zero-terminated", 1, args)
	if f == nil {
		return st
	}
	bytesMode := f.last("n", "c") == "c"
	arg := f.get("n", "10")
	what := "lines"
	if bytesMode {
		arg, what = f.get("c", ""), "bytes"
	}
	n, ok := amount(p, arg, what, "-")
	if !ok {
		return 1
	}
	butLast := strings.HasPrefix(arg, "-")
	delim := byte('\n')
	if f.has("z") {
		delim = 0
	}
	o := stdout(p)
	defer o.flush()
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	title := titler(o, f, names)
	status := 0
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			if errors.Is(err, syscall.EISDIR) {
				title(name)
			}
			o.flush()
			status = cannotRead(p, name, err)
			continue
		}
		title(name)
		switch {
		case butLast && bytesMode && isBig(r):
			d, _ := bigFile(r)
			d.end = max(d.at, d.end-n)
			if !copyOut(ctx, o, d) {
				return 1
			}
		case butLast:
			b, err := slurp(ctx, r)
			if err != nil {
				return errf(p, "%s: %s", name, errno(err))
			}
			if bytesMode {
				o.w(b[:max(0, int64(len(b))-n)])
			} else {
				l := cutAfter(b, delim)
				o.w(bytes.Join(l[:max(0, int64(len(l))-n)], nil))
			}
		case bytesMode:
			if !copyOut(ctx, o, io.LimitReader(r, n)) {
				return 1
			}
		default:
			l := newLines(ctx, r, o)
			l.delim = delim
			for i := int64(0); i < n; {
				b, ended, ok := l.next()
				if !ok {
					break
				}
				o.w(b)
				if ended {
					o.w([]byte{l.delim})
					i++
				}
			}
			l.done()
		}
		if !o.ok {
			return 1
		}
	}
	return status
}

// cutAfter splits after each delimiter, and has no empty piece at the end.
func cutAfter(b []byte, delim byte) [][]byte {
	l := bytes.SplitAfter(b, []byte{delim})
	if n := len(l); len(l[n-1]) == 0 {
		l = l[:n-1]
	}
	return l
}

// cannotRead is how head and tail complain about a file.
func cannotRead(p *shell.Proc, name string, err error) int {
	if errors.Is(err, syscall.EISDIR) {
		return errf(p, "error reading %s: Is a directory", quote(name))
	}
	return errf(p, "cannot open %s for reading: %s", quote(name), errno(err))
}

// titler prints "==> file <==" headers the way head and tail do.
func titler(o *out, f *flags, names []string) func(string) {
	show := len(names) > 1 || f.has("v")
	if f.last("q", "v") == "q" {
		show = false
	}
	first := true
	return func(name string) {
		if !show {
			return
		}
		if name == "-" {
			name = "standard input"
		}
		if !first {
			o.s("\n")
		}
		first = false
		o.s("==> ", name, " <==\n")
	}
}

func tail(ctx context.Context, p *shell.Proc) int {
	args, ok := legacyCount(p)
	if !ok {
		return 1
	}
	f, st := parseArgs(p, "n:,lines c:,bytes q,quiet,silent v,verbose f,follow? F s:,sleep-interval z,zero-terminated ,retry ,pid: ,max-unchanged-stats:", 1, args)
	if f == nil {
		return st
	}
	bytesMode := f.last("n", "c") == "c"
	arg, what := f.get("n", "10"), "lines"
	if bytesMode {
		arg, what = f.get("c", ""), "bytes"
	}
	n, ok := amount(p, arg, what, "+-")
	if !ok {
		return 1
	}
	follow, byName := f.has("f", "F"), f.has("F")
	if how := f.get("f", ""); how != "" {
		if how, ok = argMatch(p, "--follow", how, [][]string{{"descriptor"}, {"name"}}); !ok {
			return 1
		}
		byName = byName || how == "name"
	}
	if s := f.get("pid", "0"); strings.Trim(s, "0123456789") != "" || s == "" {
		return errf(p, "invalid PID: %s", curly(s))
	}
	every := time.Second
	if s := f.get("s", ""); f.has("s") {
		x, err := strconv.ParseFloat(s, 64)
		if err != nil || x < 0 {
			return errf(p, "invalid number of seconds: %s", curly(s))
		}
		every = time.Duration(max(0.1, min(x, 3600)) * float64(time.Second))
	}
	retry := f.has("F", "retry")
	if f.has("retry") && !follow {
		errf(p, "warning: --retry ignored; --retry is useful only when following")
	}
	delim := byte('\n')
	if f.has("z") {
		delim = 0
	}
	fromStart := strings.HasPrefix(arg, "+")
	o := stdout(p)
	defer o.flush()
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	title := titler(o, f, names)
	status := 0
	type followed struct {
		name string
		at   int64 // -1 while there is no such file
		ino  uint64
	}
	var watch []*followed
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			if errors.Is(err, syscall.EISDIR) {
				title(name)
			}
			o.flush()
			if status = cannotRead(p, name, err); retry {
				watch = append(watch, &followed{name: name, at: -1})
			}
			continue
		}
		title(name)
		switch {
		case fromStart && bytesMode:
			passOver(r, max(0, n-1))
			copyOut(ctx, o, r)
		case bytesMode && isBig(r):
			d, _ := bigFile(r)
			d.at = max(d.at, d.end-n)
			copyOut(ctx, o, d)
		case fromStart:
			l := newLines(ctx, r, o)
			l.delim = delim
			for i := int64(1); ; {
				b, ended, ok := l.next()
				if !ok {
					break
				}
				if i >= n {
					if o.w(b); ended {
						o.w([]byte{delim})
					}
				}
				if ended {
					i++
				}
			}
		default:
			if d, ok := bigFile(r); ok {
				d.at = max(d.at, d.end-tooBig)
			}
			start := func(b []byte) int { return lastLines(b, n, delim) }
			if bytesMode {
				start = func(b []byte) int { return int(max(0, int64(len(b))-n)) }
			}
			if b := lastBytes(ctx, r, start); n > 0 {
				o.w(b[start(b):])
			}
		}
		if i, err := p.FS.Stat(loc(p, name)); err == nil && name != "-" {
			watch = append(watch, &followed{name, i.Len(), i.Ino})
		}
	}
	o.flush()
	if !follow {
		return status
	}
	if len(watch) == 0 {
		if names[0] != "-" {
			errf(p, "no files remaining")
		}
		return status
	}
	shown := watch[len(watch)-1]
	for o.ok && p.Sleep(ctx, every) {
		for _, w := range watch {
			i, err := p.FS.Stat(loc(p, w.name))
			if err != nil {
				if w.at >= 0 && byName {
					errf(p, "%s has become inaccessible: %s", quote(w.name), errno(err))
					w.at = -1
				}
				continue
			}
			size := i.Len()
			switch {
			case w.at < 0:
				errf(p, "%s has appeared;  following new file", quote(w.name))
				w.at, w.ino = 0, i.Ino
			case byName && i.Ino != w.ino:
				errf(p, "%s has been replaced;  following new file", quote(w.name))
				w.at, w.ino = 0, i.Ino
			case size < w.at:
				errf(p, "%s: file truncated", w.name)
				w.at = 0
			}
			if size == w.at {
				continue
			}
			b, err := p.FS.ReadFile(loc(p, w.name))
			if err != nil || int64(len(b)) < w.at {
				continue
			}
			if w != shown {
				title(w.name)
				shown = w
			}
			o.w(b[w.at:])
			o.flush()
			w.at = int64(len(b))
		}
	}
	return status
}

// lastBytes reads all of r and keeps its end: what start says the last lines or bytes begin at, and what has come since.
func lastBytes(ctx context.Context, r io.Reader, start func(b []byte) int) []byte {
	var b []byte
	buf := make([]byte, 32<<10)
	trim := 256 << 10
	for ctx.Err() == nil {
		n, err := r.Read(buf)
		if len(b)+n > cap(b) && !shell.Charge(ctx, int64(cap(b)+n)) {
			return nil
		}
		if b = append(b, buf[:n]...); len(b) > trim {
			b = append(b[:0], b[start(b):]...)
			trim = max(trim, 2*len(b))
		}
		if len(b) > maxSlurp {
			b = append(b[:0], b[len(b)-maxSlurp/2:]...)
		}
		if err != nil {
			break
		}
	}
	return b
}

// lastLines is where the last n lines of b begin. The one that b ends in may go on.
func lastLines(b []byte, n int64, delim byte) int {
	at := len(b)
	if n == 0 {
		return at
	}
	if at > 0 && b[at-1] == delim {
		at--
	}
	for ; n > 0; n-- {
		if at = bytes.LastIndexByte(b[:at], delim); at < 0 {
			return 0
		}
	}
	return at + 1
}

func wc(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c,bytes l,lines w,words m,chars L,max-line-length ,files0-from: ,total: ,debug", 1)
	if f == nil {
		return st
	}
	type counts struct{ l, w, m, c, max int64 }
	all := !f.has("c", "l", "w", "m", "L")
	when := "auto"
	if f.has("total") {
		var ok bool
		if when, ok = argMatch(p, "--total", f.get("total", ""), [][]string{{"auto"}, {"always"}, {"only"}, {"never"}}); !ok {
			return 1
		}
	}
	var total counts
	type row struct {
		counts
		name string
	}
	var rows []row
	status := 0
	names := f.args
	if f.has("files0-from") {
		if len(names) > 0 {
			errf(p, "extra operand %s", quote(names[0]))
			warn(p, "file operands cannot be combined with --files0-from")
			return mistake(p, 1)
		}
		from := f.get("files0-from", "")
		b, err := slurpFile(ctx, p, from)
		if err != nil {
			return errf(p, "cannot open %s for reading: %s", quote(from), errno(err))
		}
		names = strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	}
	stdin := len(names) == 0
	if stdin {
		names = []string{"-"}
	}
	regular, sizes := true, int64(0)
	for _, name := range names {
		if name == "" {
			status = errf(p, "invalid zero-length file name")
			continue
		}
		r, err := open(ctx, p, name)
		if err != nil {
			status = errf(p, "%s: %s", quoteName(name), errno(err))
			if isDir(p, name) {
				rows = append(rows, row{name: name})
				regular = false
			}
			continue
		}
		i, ok := stdinFile(p)
		if name != "-" {
			i, err = p.FS.Stat(loc(p, name))
			ok = err == nil && i.Mode.IsRegular()
		}
		if regular = regular && ok; ok && !pseudo(i.Path) { // the kernel's own files are of no size
			sizes += i.Len()
		}
		var c counts
		var width int64
		inWord := false
		var chunk [32 << 10]byte
		for ctx.Err() == nil {
			n, err := r.Read(chunk[:])
			c.c += int64(n)
			for _, b := range chunk[:n] {
				if b&0xc0 != 0x80 {
					c.m++
					if b >= ' ' && b != 0x7f {
						width++
					}
				}
				switch {
				case b == '\n' || b == '\r' || b == '\f':
					if b == '\n' {
						c.l++
					}
					c.max = max(c.max, width)
					width, inWord = 0, false
				case b == ' ' || b >= '\t' && b <= '\r':
					if b == '\t' {
						width += 8 - width%8
					}
					inWord = false
				case !inWord:
					inWord = true
					c.w++
				}
			}
			if err != nil {
				break
			}
		}
		c.max = max(c.max, width)
		rows = append(rows, row{c, name})
		total.l, total.w, total.m, total.c = total.l+c.l, total.w+c.w, total.m+c.m, total.c+c.c
		total.max = max(total.max, c.max)
	}
	// Columns are as wide as the total size of the files; for a pipe, 7, unless there is only one number to print.
	width := 1
	cols := 3
	if !all {
		cols = 0
		for _, k := range []string{"c", "l", "w", "m", "L"} {
			if f.has(k) {
				cols++
			}
		}
	}
	if regular {
		width = len(strconv.FormatInt(sizes, 10))
	} else if cols > 1 || len(names) > 1 {
		width = 7
	}
	if f.has("files0-from") {
		if _, ok := stdinFile(p); f.get("files0-from", "") == "-" && !ok {
			width = 1 // names from a pipe are not known before they are counted
		}
	}
	if isBusybox(ctx) {
		width = 9
	}
	if cols == 1 && (len(names) == 1 || isBusybox(ctx)) {
		width = 1
	}
	switch {
	case when == "only":
		rows, width, stdin = []row{{total, ""}}, 1, true
	case when == "always" || when == "auto" && len(names) > 1:
		rows = append(rows, row{total, "total"})
	}
	o := stdout(p)
	defer o.flush()
	for _, r := range rows {
		sep := ""
		for _, c := range []struct {
			on bool
			n  int64
		}{{all || f.has("l"), r.l}, {all || f.has("w"), r.w}, {f.has("m"), r.m}, {all || f.has("c"), r.c}, {f.has("L"), r.max}} {
			if c.on {
				o.f("%s%*d", sep, width, c.n)
				sep = " "
			}
		}
		if !stdin || r.name == "total" {
			o.s(" ", quoteLine(r.name))
		}
		o.s("\n")
	}
	return status
}

// quoteLine quotes a name only if it would break the line it stands in.
func quoteLine(s string) string {
	if strings.Contains(s, "\n") {
		return quoteName(s)
	}
	return s
}

func cut(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b:,bytes c:,characters f:,fields d:,delimiter s,only-delimited n ,complement ,output-delimiter: z,zero-terminated", 1)
	if f == nil {
		return st
	}
	bad := func(m string) int {
		errf(p, "%s", m)
		return mistake(p, 1)
	}
	lists := 0
	for _, k := range []string{"b", "c", "f"} {
		lists += len(f.all(k))
	}
	mode := f.last("b", "c", "f")
	switch {
	case lists > 1:
		return bad("only one list may be specified")
	case mode == "":
		return bad("you must specify a list of bytes, characters, or fields")
	}
	d := f.get("d", "\t")
	if utf8.RuneCountInString(d) > 1 {
		return bad("the delimiter must be a single character")
	}
	if f.has("d") && mode != "f" {
		return bad("an input delimiter may be specified only when operating on fields")
	}
	if f.has("s") && mode != "f" {
		return bad("suppressing non-delimited lines makes sense\n\tonly when operating on fields")
	}
	list, msg := ranges(f.get(mode, ""))
	if msg != "" {
		if mode != "f" {
			msg = strings.NewReplacer("fields are", "byte/character positions are", "field value", "byte/character position", "field number", "byte/character offset").Replace(msg)
		}
		return bad(msg)
	}
	if d == "" {
		d = "\x00"
	}
	od := f.get("output-delimiter", d)
	not := f.has("complement")
	if not {
		var rest []span
		at := 1
		for _, r := range list {
			if r.lo > at {
				rest = append(rest, span{at, r.lo - 1})
			}
			at = max(at, r.hi+1)
		}
		list = rest
		if at < 1<<30 {
			list = append(list, span{at, 1 << 30})
		}
	}
	o := stdout(p)
	defer o.flush()
	return inputs(ctx, p, f.args, func(_ string, r io.Reader) bool {
		l := newLines(ctx, r, o)
		if f.has("z") {
			l.delim = 0
		}
		for b, _, ok := l.next(); ok; b, _, ok = l.next() {
			if mode != "f" {
				for i, r := range list {
					if r.lo > len(b) {
						break
					}
					if i > 0 && f.has("output-delimiter") {
						o.s(od)
					}
					o.w(b[r.lo-1 : min(r.hi, len(b))])
				}
			} else if s := string(b); !strings.Contains(s, d) {
				if f.has("s") {
					continue
				}
				o.s(s)
			} else {
				first := true
				for i, x := range strings.Split(s, d) {
					if inRanges(list, i+1) {
						if !first {
							o.s(od)
						}
						o.s(x)
						first = false
					}
				}
			}
			o.w([]byte{l.delim})
		}
		return o.ok
	})
}

// tabStops are where a tab leads. After the last of a list comes every multiple of every, counted from from.
type tabStops struct {
	list        []int
	from, every int
}

func parseTabs(p *shell.Proc, all []string) (t tabStops, ok bool) {
	for _, s := range all {
		for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			digits := strings.TrimLeft(x, "/+")
			n, err := strconv.Atoi(digits)
			switch {
			case errors.Is(err, strconv.ErrRange):
				errf(p, "tab stop is too large %s", curly(digits))
				return t, false
			case err != nil:
				errf(p, "tab size contains invalid character(s): %s", curly(strings.TrimLeft(x, "0123456789/+")))
				return t, false
			case n == 0:
				errf(p, "tab size cannot be 0")
				return t, false
			case x[0] == '/':
				t.every = n
			case x[0] == '+':
				if t.every = n; len(t.list) > 0 {
					t.from = t.list[len(t.list)-1]
				}
			case len(t.list) > 0 && n <= t.list[len(t.list)-1]:
				errf(p, "tab sizes must be ascending")
				return t, false
			case len(t.list) < 10_000:
				t.list = append(t.list, n)
			}
		}
	}
	switch {
	case len(t.list) == 0 && t.every == 0:
		t.every = 8
	case len(t.list) == 1 && t.every == 0:
		t.list, t.every = nil, t.list[0]
	}
	return t, true
}

// next is the first stop after a column. ok is false past the last one.
func (t *tabStops) next(col int) (stop int, ok bool) {
	for _, s := range t.list {
		if s > col {
			return s, true
		}
	}
	if t.every == 0 {
		return col + 1, false
	}
	return col + t.every - (col-t.from)%t.every, true
}

// oldTabs turns "-4" into "-t 4".
func oldTabs(args []string) []string {
	out := slices.Clone(args)
	for i, a := range out {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && a[1] >= '0' && a[1] <= '9' {
			out[i] = "-t" + a[1:]
		}
	}
	return out
}

func expand(ctx context.Context, p *shell.Proc) int {
	f, st := parseArgs(p, "t:,tabs i,initial", 1, oldTabs(p.Args))
	if f == nil {
		return st
	}
	t, ok := parseTabs(p, f.all("t"))
	if !ok {
		return 1
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		var b strings.Builder
		col := 0
		for i, r := range s {
			if b.Len() > 4*maxLine {
				break
			}
			switch r {
			case '\t':
				stop, _ := t.next(col)
				b.WriteString(strings.Repeat(" ", min(stop-col, maxLine)))
				col = stop
				continue
			case '\b':
				col = max(0, col-1)
			default:
				col++
			}
			if f.has("i") && r != ' ' {
				b.WriteString(s[i:])
				return b.String()
			}
			b.WriteRune(r)
		}
		return b.String()
	})
}

func unexpand(ctx context.Context, p *shell.Proc) int {
	f, st := parseArgs(p, "t:,tabs a,all ,first-only", 1, oldTabs(p.Args))
	if f == nil {
		return st
	}
	t, ok := parseTabs(p, f.all("t"))
	if !ok {
		return 1
	}
	all := f.has("a", "t") && !f.has("first-only")
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		var b strings.Builder
		col := 0
		for i := 0; i < len(s); {
			j, end, tabs := i, col, false
			for ; j < len(s) && (s[j] == ' ' || s[j] == '\t'); j++ {
				if s[j] == '\t' {
					end, _ = t.next(end)
					tabs = true
				} else {
					end++
				}
			}
			if j > i {
				if j-i > 1 || tabs {
					for {
						stop, ok := t.next(col)
						if !ok || stop > end {
							break
						}
						b.WriteByte('\t')
						col = stop
					}
				}
				b.WriteString(strings.Repeat(" ", min(max(0, end-col), maxLine)))
				i, col = j, end
				continue
			}
			if !all {
				b.WriteString(s[i:])
				break
			}
			if s[i] == '\b' {
				col = max(0, col-1)
			} else {
				col++
			}
			b.WriteByte(s[i])
			i++
		}
		return b.String()
	})
}

func fold(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	for i, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && a[1] >= '0' && a[1] <= '9' {
			args[i] = "-w" + a[1:]
		}
	}
	f, st := parseArgs(p, "w:,width s,spaces b,bytes", 1, args)
	if f == nil {
		return st
	}
	width, ok := wholeNumber(p, f, "w", "80", "number of columns", 1)
	if !ok {
		return 1
	}
	w := int(min(width, 1<<30))
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		var b strings.Builder
		step := func(col int, c byte) int {
			switch {
			case f.has("b"):
				return col + 1
			case c == '\b':
				return max(0, col-1)
			case c == '\r':
				return 0
			case c == '\t':
				return col + 8 - col%8
			}
			return col + 1
		}
		start, col := 0, 0
		for i := 0; i < len(s); i++ {
			next := step(col, s[i])
			if next <= w {
				col = next
				continue
			}
			at := i
			if f.has("s") {
				if j := strings.LastIndexAny(s[start:i], " \t"); j >= 0 {
					at = start + j + 1
				}
			}
			if at == start { // one character wider than the line
				col = next
				continue
			}
			b.WriteString(s[start:at])
			b.WriteByte('\n')
			start, col = at, 0
			i = at - 1
		}
		return b.String() + s[start:]
	})
}

func paste(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d:,delimiters s,serial z,zero-terminated", 1)
	if f == nil {
		return st
	}
	var d []string
	list := []rune(f.get("d", "\t"))
	for i := 0; i < len(list); i++ {
		if list[i] != '\\' {
			d = append(d, string(list[i]))
			continue
		}
		if i++; i == len(list) {
			return errf(p, "delimiter list ends with an unescaped backslash: %s", string(list))
		}
		if to, ok := map[rune]string{'0': "", 'b': "\b", 'f': "\f", 'n': "\n", 'r': "\r", 't': "\t", 'v': "\v"}[list[i]]; ok {
			d = append(d, to)
		} else {
			d = append(d, string(list[i]))
		}
	}
	if len(d) == 0 {
		d = []string{""}
	}
	end := "\n"
	if f.has("z") {
		end = "\x00"
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	stdin := newLines(ctx, p.Stdin, o)
	stdin.delim = end[0]
	var in []*lines
	for _, n := range names {
		if n == "-" {
			in = append(in, stdin)
			continue
		}
		r, err := openFile(ctx, p, n)
		if err != nil {
			o.flush()
			status = errf(p, "%s: %s", n, errno(err))
			switch {
			case errors.Is(err, syscall.EISDIR):
				in = append(in, newLines(ctx, empty(), o))
			case !f.has("s"):
				return status
			}
			continue
		}
		l := newLines(ctx, r, o)
		l.delim = end[0]
		in = append(in, l)
	}
	if f.has("s") {
		for _, l := range in {
			for i := 0; ; i++ {
				b, _, ok := l.next()
				if !ok {
					break
				}
				if i > 0 {
					o.s(d[(i-1)%len(d)])
				}
				o.w(b)
			}
			o.s(end)
		}
		return status
	}
	for o.ok {
		row, any := make([]string, len(in)), false
		for i, l := range in {
			b, _, ok := l.next()
			row[i] = string(b)
			any = any || ok
		}
		if !any {
			break
		}
		for i, s := range row {
			if i > 0 {
				o.s(d[(i-1)%len(d)])
			}
			o.s(s)
		}
		o.s(end)
	}
	return status
}

// sorted is one of the files of join or comm. Both need their input in order, and say so when it is not, but only once
// they have met a line without a partner, unless they were told to look or not to.
type sorted struct {
	lines []string
	at    int
	key   func(string) string
	less  func(a, b string) int
	wrong bool
	tell  func(n int, line string) // says that line n is out of order
}

func (s *sorted) more() bool { return s.at < len(s.lines) }

// step goes to the next line. It reports false if that one is out of order and the check is on.
func (s *sorted) step(check bool) bool {
	s.at++
	if check && !s.wrong && s.more() && s.less(s.key(s.lines[s.at-1]), s.key(s.lines[s.at])) > 0 {
		s.wrong = true
		s.tell(s.at+1, s.lines[s.at])
		return false
	}
	return true
}

func join(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "1: 2: j: t: a: v: e: o: i,ignore-case ,check-order ,nocheck-order ,header z,zero-terminated", 1)
	if f == nil {
		return st
	}
	key := [2]int{0, 0}
	setKey := func(i int, s string) bool {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			errf(p, "invalid field number: %s", curly(s))
			return false
		}
		if key[i] != 0 && key[i] != n {
			errf(p, "incompatible join fields %d, %d", key[i]-1, n-1)
			return false
		}
		key[i] = n
		return true
	}
	var alone [2]bool
	matched := true
	type column struct{ file, field int } // file 0 is the key
	var format []column
	auto := false
	for _, x := range f.seq {
		switch x.key {
		case "1", "2":
			if !setKey(int(x.key[0]-'1'), x.val) {
				return 1
			}
		case "a", "v":
			if x.val != "1" && x.val != "2" {
				return errf(p, "invalid field number: %s", curly(x.val))
			}
			alone[x.val[0]-'1'] = true
			matched = matched && x.key == "a"
		case "o":
			if x.val == "auto" {
				auto = true
				continue
			}
			for _, c := range strings.FieldsFunc(x.val, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				file, field, dot := strings.Cut(c, ".")
				n, err := strconv.Atoi(field)
				switch {
				case c == "0":
					format = append(format, column{})
					continue
				case c[0] == '0' || c[0] != '1' && c[0] != '2':
					if c[0] == '0' {
						return errf(p, "invalid field specifier: %s", curly(c))
					}
					return errf(p, "invalid file number in field spec: %s", curly(c))
				case !dot || len(file) != 1:
					return errf(p, "invalid field specifier: %s", curly(c))
				case err != nil || n < 1:
					return errf(p, "invalid field number: %s", curly(field))
				}
				if len(format) < 10_000 {
					format = append(format, column{int(file[0] - '0'), n})
				}
			}
		}
	}
	for _, n := range f.all("j") {
		if !setKey(0, n) || !setKey(1, n) {
			return 1
		}
	}
	key[0], key[1] = max(key[0], 1), max(key[1], 1)
	sep := f.get("t", "")
	switch {
	case sep == `\0`:
		sep = "\x00"
	case utf8.RuneCountInString(sep) > 1:
		return errf(p, "multi-character tab %s", curly(sep))
	case f.has("t") && sep == "":
		sep = "\n" // the whole line is the key
	}
	if len(f.args) > 2 {
		errf(p, "extra operand %s", quote(f.args[2]))
		return mistake(p, 1)
	}
	if !operands(p, f, 2, 2) {
		return 1
	}
	if f.args[0] == "-" && f.args[1] == "-" {
		return errf(p, "both files cannot be standard input: No such file or directory")
	}
	end := "\n"
	if f.has("z") {
		end = "\x00"
	}
	split := func(s string) []string {
		if sep == "" {
			return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
		}
		return strings.Split(s, sep)
	}
	at := func(r []string, n int) string {
		if n >= 1 && n <= len(r) {
			return r[n-1]
		}
		return ""
	}
	var in [2]*sorted
	coll := collate(p)
	for i := range in {
		l, st := readAllLines(ctx, p, f.args[i:i+1], end[0])
		if st != 0 {
			return 1
		}
		in[i] = &sorted{lines: l, key: func(s string) string {
			k := at(split(s), key[i])
			if f.has("i") {
				k = strings.ToLower(k)
			}
			return k
		}, less: coll, tell: func(n int, line string) {
			errf(p, "%s:%d: is not sorted: %s", f.args[i], n, line)
		}}
	}
	od := sep
	if od == "" || od == "\n" {
		od = " "
	}
	width := [2]int{}
	if auto {
		for i := range in {
			if in[i].more() {
				width[i] = len(split(in[i].lines[0]))
			}
		}
	}
	o := stdout(p)
	defer o.flush()
	put := func(a, b *string) {
		var r [2][]string
		k := ""
		for i, s := range []*string{a, b} {
			if s != nil {
				r[i] = split(*s)
				if k == "" {
					k = at(r[i], key[i])
				}
			}
		}
		var row []string
		field := func(s string) {
			row = append(row, or(s, f.get("e", "")))
		}
		switch {
		case format != nil:
			for _, c := range format {
				if c.file == 0 {
					field(k)
				} else {
					field(at(r[c.file-1], c.field))
				}
			}
		default:
			field(k)
			for i := range r {
				n := len(r[i])
				if auto {
					n = width[i]
				}
				for j := 1; j <= n; j++ {
					if j != key[i] {
						field(at(r[i], j))
					}
				}
			}
		}
		o.s(strings.Join(row, od), end)
	}
	a, b := in[0], in[1]
	if f.has("header") && (a.more() || b.more()) {
		var x, y *string
		if a.more() {
			x = &a.lines[0]
		}
		if b.more() {
			y = &b.lines[0]
		}
		put(x, y)
		a.at, b.at = a.at+1, b.at+1
	}
	always, never, lonely := f.has("check-order"), f.has("nocheck-order"), false
	step := func(s *sorted) bool {
		return s.step(always || lonely && !never) || !always
	}
	for a.more() && b.more() && o.ok && ctx.Err() == nil {
		k := a.key(a.lines[a.at])
		switch c := coll(k, b.key(b.lines[b.at])); {
		case c < 0:
			if alone[0] {
				put(&a.lines[a.at], nil)
			}
			if !step(a) {
				return 1
			}
			lonely = true
		case c > 0:
			if alone[1] {
				put(nil, &b.lines[b.at])
			}
			if !step(b) {
				return 1
			}
			lonely = true
		default:
			i, j := a.at, b.at
			for a.more() && coll(a.key(a.lines[a.at]), k) == 0 {
				if !step(a) {
					return 1
				}
			}
			for b.more() && coll(b.key(b.lines[b.at]), k) == 0 {
				if !step(b) {
					return 1
				}
			}
			for x := i; matched && x < a.at && o.ok; x++ {
				for y := j; y < b.at && o.ok; y++ {
					put(&a.lines[x], &b.lines[y])
				}
			}
		}
	}
	for i, s := range in {
		for s.more() && o.ok && ctx.Err() == nil {
			if lonely = true; alone[i] {
				if i == 0 {
					put(&s.lines[s.at], nil)
				} else {
					put(nil, &s.lines[s.at])
				}
			}
			if !step(s) {
				return 1
			}
			if s.wrong && !alone[i] {
				break
			}
		}
	}
	if a.wrong || b.wrong {
		return errf(p, "input is not in sorted order")
	}
	return 0
}

func comm(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "1 2 3 ,check-order ,nocheck-order ,output-delimiter: ,total z,zero-terminated", 1)
	if f == nil {
		return st
	}
	d := f.get("output-delimiter", "\t")
	for _, x := range f.all("output-delimiter") {
		if x != d {
			return errf(p, "multiple output delimiters specified")
		}
	}
	if !operands(p, f, 2, 2) {
		return 1
	}
	if d == "" {
		d = "\x00"
	}
	end := "\n"
	if f.has("z") {
		end = "\x00"
	}
	o := stdout(p)
	defer o.flush()
	var in [2]*sorted
	coll := collate(p)
	for i := range in {
		l, st := readAllLines(ctx, p, f.args[i:i+1], end[0])
		if st != 0 {
			return 1
		}
		in[i] = &sorted{lines: l, key: func(s string) string { return s }, less: coll, tell: func(int, string) {
			errf(p, "file %d is not in sorted order", i+1)
		}}
	}
	var count [3]int
	put := func(col int, s string) {
		if count[col-1]++; f.has(strconv.Itoa(col)) {
			return
		}
		for c := 1; c < col; c++ {
			if !f.has(strconv.Itoa(c)) {
				o.s(d)
			}
		}
		o.s(s, end)
	}
	a, b := in[0], in[1]
	always, never, lonely := f.has("check-order"), f.has("nocheck-order"), false
	step := func(s *sorted) bool {
		return s.step(always || lonely && !never) || !always
	}
	for (a.more() || b.more()) && o.ok && ctx.Err() == nil {
		c := 0
		switch {
		case !b.more():
			c = -1
		case !a.more():
			c = 1
		default:
			c = coll(a.lines[a.at], b.lines[b.at])
		}
		lonely = lonely || c != 0
		var ok bool
		switch {
		case c < 0:
			put(1, a.lines[a.at])
			ok = step(a)
		case c > 0:
			put(2, b.lines[b.at])
			ok = step(b)
		default:
			put(3, a.lines[a.at])
			ok = step(a) && step(b)
		}
		if !ok {
			return 1
		}
	}
	if f.has("total") {
		o.f("%d%s%d%s%d%stotal%s", count[0], d, count[1], d, count[2], d, end)
	}
	if a.wrong || b.wrong {
		return errf(p, "input is not in sorted order")
	}
	return 0
}

package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(cat, "cat")
	bin(tac, "tac")
	bin(nl, "nl")
	bin(head, "head")
	bin(tail, "tail")
	bin(wc, "wc")
	bin(sortCmd, "sort")
	bin(uniq, "uniq")
	bin(cut, "cut")
	bin(tr, "tr")
	bin(rev, "rev")
	bin(fold, "fold")
	bin(fmtCmd, "fmt")
	bin(expand, "expand")
	bin(unexpand, "unexpand")
	bin(column, "column")
	bin(paste, "paste")
	bin(join, "join")
	bin(comm, "comm")
	bin(shuf, "shuf")
	bin(tee, "tee")
	bin(split, "split")
}

func cat(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "A,show-all b,number-nonblank e E,show-ends n,number s,squeeze-blank t T,show-tabs u v,show-nonprinting", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	ends := f.has("A", "e", "E")
	tabs := f.has("A", "t", "T")
	visible := f.has("A", "e", "t", "v")
	number, nonblank, squeeze := f.has("n", "b"), f.has("b"), f.has("s")
	n, blanks, fresh := 0, 0, true
	status := 0
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			o.flush()
			status = errf(p, "%s: %s", quoteName(name), errno(err))
			continue
		}
		if !ends && !tabs && !visible && !number && !squeeze {
			if !copyOut(ctx, o, r) {
				return 1
			}
			continue
		}
		l := newLines(ctx, r, o)
		for {
			b, ended, ok := l.next()
			if !ok {
				break
			}
			if len(b) == 0 && ended && fresh {
				if blanks++; squeeze && blanks > 1 {
					continue
				}
			} else {
				blanks = 0
			}
			if number && fresh && (!nonblank || len(b) > 0) {
				n++
				o.f("%6d\t", n)
			}
			if visible || tabs {
				b = showBytes(b, visible, tabs)
			}
			o.w(b)
			if ended {
				if ends {
					o.s("$")
				}
				o.s("\n")
			}
			fresh = ended
		}
		if !o.ok {
			return 1
		}
	}
	return status
}

// copyOut streams r, passing on each piece as it comes.
func copyOut(ctx context.Context, o *out, r io.Reader) bool {
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
		n, err := r.Read(buf)
		if n > 0 && (!o.w(buf[:n]) || !o.flush()) {
			return false
		}
		if err != nil {
			break
		}
	}
	return o.ok
}

// showBytes is cat -v: ^X for control characters and M- for the high half.
func showBytes(b []byte, visible, tabs bool) []byte {
	var o bytes.Buffer
	for _, c := range b {
		if c == '\t' {
			if tabs {
				o.WriteString("^I")
			} else {
				o.WriteByte(c)
			}
			continue
		}
		if !visible {
			o.WriteByte(c)
			continue
		}
		if c >= 0x80 {
			o.WriteString("M-")
			c -= 0x80
		}
		switch {
		case c < 0x20:
			o.WriteByte('^')
			o.WriteByte(c + '@')
		case c == 0x7f:
			o.WriteString("^?")
		default:
			o.WriteByte(c)
		}
	}
	return o.Bytes()
}

func splitKeep(b []byte) [][]byte {
	l := bytes.SplitAfter(b, []byte("\n"))
	if n := len(l); n > 0 && len(l[n-1]) == 0 {
		l = l[:n-1]
	}
	return l
}

func tac(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,before r,regex s:,separator", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	st = inputs(ctx, p, f.args, func(name string, r io.Reader) bool {
		b, err := slurp(ctx, r)
		if err != nil {
			status = errf(p, "%s: read error: %s", name, errno(err))
			return true
		}
		l := splitKeep(b)
		for i := len(l) - 1; i >= 0; i-- {
			o.w(l[i])
		}
		return o.ok
	})
	return max(status, st)
}

func nl(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b:,body-numbering w:,number-width s:,number-separator v:,starting-line-number i:,line-increment n:,number-format h:,header-numbering f:,footer-numbering p,no-renumber", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	w, _ := strconv.Atoi(f.get("w", "6"))
	w = max(1, min(w, 100))
	n, _ := strconv.ParseInt(f.get("v", "1"), 10, 64)
	inc, _ := strconv.ParseInt(f.get("i", "1"), 10, 64)
	sep, body := f.get("s", "\t"), f.get("b", "t")
	verb := map[string]string{"ln": "%-*d", "rz": "%0*d"}[f.get("n", "")]
	if verb == "" {
		verb = "%*d"
	}
	return inputs(ctx, p, f.args, func(_ string, r io.Reader) bool {
		l := newLines(ctx, r, o)
		for b, _, ok := l.next(); ok; b, _, ok = l.next() {
			if body == "a" || body == "t" && len(b) > 0 {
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
func legacyCount(args []string) []string {
	if len(args) == 0 || len(args[0]) < 2 || args[0][0] != '-' || args[0][1] < '0' || args[0][1] > '9' {
		return args
	}
	a := args[0][1:]
	i := 0
	for i < len(a) && a[i] >= '0' && a[i] <= '9' {
		i++
	}
	out := []string{"-n", a[:i]}
	switch a[i:] {
	case "":
	case "c":
		out[0] = "-c"
	case "f":
		out = append(out, "-f")
	default:
		return args
	}
	return append(out, args[1:]...)
}

func head(ctx context.Context, p *shell.Proc) int {
	f, st := parseArgs(p, "n:,lines c:,bytes q,quiet,silent v,verbose z,zero-terminated", 1, legacyCount(p.Args))
	if f == nil {
		return st
	}
	bytesMode := f.last("n", "c") == "c"
	arg := f.get("n", "10")
	what := "lines"
	if bytesMode {
		arg, what = f.get("c", ""), "bytes"
	}
	n, ok := size(strings.TrimPrefix(arg, "-"))
	if !ok {
		return errf(p, "invalid number of %s: %s", what, curly(arg))
	}
	butLast := strings.HasPrefix(arg, "-")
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
			o.flush()
			status = cannotRead(p, name, err)
			continue
		}
		title(name)
		switch {
		case butLast:
			b, err := slurp(ctx, r)
			if err != nil {
				return errf(p, "%s: %s", name, errno(err))
			}
			if bytesMode {
				o.w(b[:max(0, int64(len(b))-n)])
			} else {
				l := splitKeep(b)
				o.w(bytes.Join(l[:max(0, int64(len(l))-n)], nil))
			}
		case bytesMode:
			if !copyOut(ctx, o, io.LimitReader(r, n)) {
				return 1
			}
		default:
			l := newLines(ctx, r, o)
			if f.has("z") {
				l.delim = 0
			}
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
		}
		if !o.ok {
			return 1
		}
	}
	return status
}

// cannotRead is how head and tail complain about a file.
func cannotRead(p *shell.Proc, name string, err error) int {
	if errors.Is(err, syscall.EISDIR) {
		return errf(p, "error reading '%s': Is a directory", name)
	}
	return errf(p, "cannot open '%s' for reading: %s", name, errno(err))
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
	f, st := parseArgs(p, "n:,lines c:,bytes q,quiet,silent v,verbose f,follow? F s:,sleep-interval z,zero-terminated ,retry ,pid:", 1, legacyCount(p.Args))
	if f == nil {
		return st
	}
	bytesMode := f.last("n", "c") == "c"
	arg, what := f.get("n", "10"), "lines"
	if bytesMode {
		arg, what = f.get("c", ""), "bytes"
	}
	n, ok := size(strings.TrimLeft(arg, "+-"))
	if !ok {
		return errf(p, "invalid number of %s: %s", what, curly(arg))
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
		at   int64
	}
	var watch []followed
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			o.flush()
			status = cannotRead(p, name, err)
			continue
		}
		title(name)
		if fromStart {
			if bytesMode {
				_, _ = io.CopyN(io.Discard, r, n-1)
				copyOut(ctx, o, r)
			} else {
				l := newLines(ctx, r, o)
				for i := int64(1); ; {
					b, ended, ok := l.next()
					if !ok {
						break
					}
					if i >= n {
						o.w(b)
						if ended {
							o.s("\n")
						}
					}
					if ended {
						i++
					}
				}
			}
		} else {
			b := lastBytes(ctx, r)
			switch {
			case bytesMode:
				o.w(b[max(0, int64(len(b))-n):])
			case n > 0:
				l := splitKeep(b)
				o.w(bytes.Join(l[max(0, int64(len(l))-n):], nil))
			}
		}
		if i, err := p.FS.Stat(p.Path(name)); err == nil && name != "-" {
			watch = append(watch, followed{name, int64(len(i.Data))})
		}
	}
	o.flush()
	if !f.has("f", "F") || len(watch) == 0 {
		return status
	}
	for o.ok && p.Sleep(ctx, time.Second) {
		for i := range watch {
			b, err := p.FS.ReadFile(p.Path(watch[i].name))
			switch size := int64(len(b)); {
			case err != nil || size == watch[i].at:
			case size < watch[i].at:
				warn(p, "%s: %s: file truncated", p.Name, watch[i].name)
				watch[i].at = 0
				fallthrough
			default:
				o.w(b[watch[i].at:])
				o.flush()
				watch[i].at = size
			}
		}
	}
	return status
}

// lastBytes keeps the end of a stream, at most maxSlurp of it.
func lastBytes(ctx context.Context, r io.Reader) []byte {
	var b []byte
	var chunk [32 << 10]byte
	for ctx.Err() == nil {
		n, err := r.Read(chunk[:])
		b = append(b, chunk[:n]...)
		if len(b) > 2*maxSlurp {
			b = append(b[:0], b[len(b)-maxSlurp:]...)
		}
		if err != nil {
			break
		}
	}
	return b
}

func wc(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c,bytes l,lines w,words m,chars L,max-line-length ,files0-from: ,total:", 1)
	if f == nil {
		return st
	}
	type counts struct{ l, w, m, c, max int64 }
	all := !f.has("c", "l", "w", "m", "L")
	var total counts
	type row struct {
		counts
		name string
	}
	var rows []row
	status := 0
	names := f.args
	stdin := len(names) == 0
	if stdin {
		names = []string{"-"}
	}
	regular := true
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			status = errf(p, "%s: %s", quoteName(name), errno(err))
			if isDir(p, name) {
				rows = append(rows, row{name: name})
			}
			continue
		}
		if name == "-" {
			regular = false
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
					width++
				}
				switch {
				case b == '\n':
					c.l++
					c.max = max(c.max, width-1)
					width, inWord = 0, false
				case b == ' ' || b >= '\t' && b <= '\r':
					if b == '\t' {
						width += 7 - (width-1)%8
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
	if len(names) > 1 {
		rows = append(rows, row{total, "total"})
	}
	// Columns are as wide as the total size of the files; for a pipe, 7, unless there is only one number to print.
	width := 1
	cols := len(uniqueKeys(f))
	if all {
		cols = 3
	}
	if regular {
		width = len(strconv.FormatInt(total.c, 10))
	} else if cols > 1 || len(names) > 1 {
		width = 7
	}
	if len(names) == 1 && cols == 1 {
		width = 1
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
		if !stdin {
			o.s(" ", r.name)
		}
		o.s("\n")
	}
	return status
}

func uniqueKeys(f *flags) map[string]bool {
	m := map[string]bool{}
	for _, o := range f.seq {
		m[o.key] = true
	}
	return m
}

// readAllLines gathers the lines of several files, for the commands that need them all at once.
func readAllLines(ctx context.Context, p *shell.Proc, names []string, delim byte) (l []string, status int) {
	total := 0
	status = inputs(ctx, p, names, func(name string, r io.Reader) bool {
		b, err := slurp(ctx, r)
		if total += len(b); err != nil || total > maxSlurp {
			status = errf(p, "write failed: /tmp/%s%s: No space left on device", base(p), "Vq3K9a")
			return false
		}
		if len(b) == 0 {
			return true
		}
		s := strings.TrimSuffix(string(b), string(rune(delim)))
		l = append(l, strings.Split(s, string(rune(delim)))...)
		return true
	})
	return l, status
}

type sortKey struct {
	f1, c1, f2, c2 int
	num, rev, fold bool
	human, ver     bool
	general, dict  bool
	month, blank   bool
	coll           func(a, b string) int
}

func (k *sortKey) flags(s string) bool {
	for _, c := range s {
		switch c {
		case 'n':
			k.num = true
		case 'r':
			k.rev = true
		case 'f':
			k.fold = true
		case 'h':
			k.human = true
		case 'V':
			k.ver = true
		case 'g':
			k.general = true
		case 'd':
			k.dict = true
		case 'M':
			k.month = true
		case 'b':
			k.blank = true
		case 'i':
		default:
			return false
		}
	}
	return true
}

func parseKey(s string) (sortKey, bool) {
	k := sortKey{}
	part := func(s string) (f, c int, rest string) {
		n := func() int {
			i := 0
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			v, _ := strconv.Atoi(s[:min(i, 9)])
			s = s[i:]
			return v
		}
		f = n()
		if strings.HasPrefix(s, ".") {
			s = s[1:]
			c = n()
		}
		return f, c, s
	}
	from, to, has := strings.Cut(s, ",")
	var rest string
	k.f1, k.c1, rest = part(from)
	ok := k.f1 > 0 && k.flags(rest)
	if has {
		k.f2, k.c2, rest = part(to)
		ok = ok && k.flags(rest)
	}
	return k, ok
}

// extract returns the part of a line a key names. Without -t a field starts at the blanks before it.
func (k *sortKey) extract(s, sep string) string {
	if k.f1 == 0 {
		return s
	}
	field := func(n int) (start, end int) { // of field n, from 1
		i := 0
		for f := 1; ; f++ {
			start = i
			if sep != "" {
				if j := strings.Index(s[i:], sep); j >= 0 {
					end = i + j
				} else {
					end = len(s)
				}
				i = min(end+len(sep), len(s))
			} else {
				for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
					i++
				}
				for i < len(s) && s[i] != ' ' && s[i] != '\t' {
					i++
				}
				end = i
			}
			if f == n {
				return start, end
			}
			if end == len(s) {
				return len(s), len(s)
			}
		}
	}
	a, _ := field(k.f1)
	if k.blank || k.c1 > 0 && k.blank {
		for a < len(s) && (s[a] == ' ' || s[a] == '\t') {
			a++
		}
	}
	a = min(a+max(k.c1-1, 0), len(s))
	b := len(s)
	if k.f2 > 0 {
		st, end := field(k.f2)
		b = end
		if k.c2 > 0 {
			b = min(st+k.c2, len(s))
		}
	}
	return s[a:max(a, b)]
}

func leadingNum(s string) float64 {
	s = strings.TrimLeft(s, " \t")
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	f, _ := strconv.ParseFloat(s[:i], 64)
	return f
}

func humanNum(s string) float64 {
	s = strings.TrimLeft(s, " \t")
	f := leadingNum(s)
	rest := strings.TrimLeft(s, "-.0123456789")
	if rest != "" {
		if e := strings.IndexByte("KMGTPE", rest[0]&^0x20); e >= 0 {
			for ; e >= 0; e-- {
				f *= 1024
			}
		}
	}
	return f
}

func (k *sortKey) compare(a, b string) int {
	c := 0
	switch {
	case k.num, k.human, k.general:
		x, y := leadingNum(a), leadingNum(b)
		if k.human {
			x, y = humanNum(a), humanNum(b)
		}
		if k.general {
			x, _ = strconv.ParseFloat(strings.TrimSpace(a), 64)
			y, _ = strconv.ParseFloat(strings.TrimSpace(b), 64)
		}
		switch {
		case x < y:
			c = -1
		case x > y:
			c = 1
		}
	case k.ver:
		c = versionCompare(a, b)
	case k.month:
		c = month(a) - month(b)
	default:
		if k.dict {
			clean := func(r rune) rune {
				if r == ' ' || r == '\t' || r >= '0' && r <= '9' || r|0x20 >= 'a' && r|0x20 <= 'z' {
					return r
				}
				return -1
			}
			a, b = strings.Map(clean, a), strings.Map(clean, b)
		}
		if k.fold {
			a, b = strings.ToUpper(a), strings.ToUpper(b)
		}
		c = k.coll(a, b)
	}
	if k.rev {
		c = -c
	}
	return c
}

func month(s string) int {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) < 3 {
		return 0
	}
	i := strings.Index("JANFEBMARAPRMAYJUNJULAUGSEPOCTNOVDEC", s[:3])
	if i%3 != 0 {
		return 0
	}
	return i/3 + 1
}

// versionCompare orders runs of digits by value: file9 before file10.
func versionCompare(a, b string) int {
	digits := func(s string) int {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i
	}
	for a != "" && b != "" {
		if x, y := digits(a), digits(b); x > 0 && y > 0 {
			m, n := strings.TrimLeft(a[:x], "0"), strings.TrimLeft(b[:y], "0")
			if len(m) != len(n) {
				return len(m) - len(n)
			}
			if c := strings.Compare(m, n); c != 0 {
				return c
			}
			a, b = a[x:], b[y:]
			continue
		}
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		a, b = a[1:], b[1:]
	}
	return len(a) - len(b)
}

func sortCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "n,numeric-sort r,reverse f,ignore-case h,human-numeric-sort V,version-sort g,general-numeric-sort d,dictionary-order M,month-sort b,ignore-leading-blanks i,ignore-nonprinting R,random-sort u,unique c,check? C s,stable m,merge z,zero-terminated k:,key t:,field-separator o:,output S:,buffer-size T:,temporary-directory ,parallel: ,sort:", 2)
	if f == nil {
		return st
	}
	var def sortKey
	for _, x := range f.seq {
		if len(x.key) == 1 && strings.Contains("nrfhVgdMbi", x.key) {
			def.flags(x.key)
		}
	}
	switch f.get("sort", "") {
	case "numeric":
		def.num = true
	case "human-numeric":
		def.human = true
	case "version":
		def.ver = true
	case "general-numeric":
		def.general = true
	case "month":
		def.month = true
	case "random":
		f.seq = append(f.seq, opt{"R", ""})
	}
	sep := f.get("t", "")
	if sep == `\0` {
		sep = "\x00"
	} else if len(sep) > 1 {
		errf(p, "multi-character tab %s", curly(sep))
		return 2
	}
	var keys []sortKey
	for _, s := range f.all("k") {
		k, ok := parseKey(s)
		if !ok {
			errf(p, "invalid number at field start: invalid count at start of %s", curly(s))
			return 2
		}
		if !strings.ContainsAny(s, "nrfhVgdMbi") { // it takes the global flags if it has none
			r := def
			r.f1, r.c1, r.f2, r.c2 = k.f1, k.c1, k.f2, k.c2
			k = r
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		keys = []sortKey{def}
	}
	delim := byte('\n')
	if f.has("z") {
		delim = 0
	}
	for _, n := range f.args {
		if _, err := open(ctx, p, n); err != nil && !isDir(p, n) {
			errf(p, "cannot read: %s: %s", quoteName(n), errno(err))
			return 2
		}
	}
	l, st := readAllLines(ctx, p, f.args, delim)
	if st != 0 {
		return 2
	}
	coll := collate(p)
	for i := range keys {
		keys[i].coll = coll
	}
	cmp := func(a, b string) int {
		for i := range keys {
			if c := keys[i].compare(keys[i].extract(a, sep), keys[i].extract(b, sep)); c != 0 {
				return c
			}
		}
		return 0
	}
	if f.has("c", "C") {
		for i := 1; i < len(l); i++ {
			if c := cmp(l[i-1], l[i]); c > 0 || c == 0 && f.has("u") {
				if f.has("c") {
					name := "-"
					if len(f.args) > 0 {
						name = f.args[0]
					}
					errf(p, "%s:%d: disorder: %s", name, i+1, l[i])
				}
				return 1
			}
		}
		return 0
	}
	if f.has("R") {
		rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] }) //nolint:gosec // sort -R
	} else {
		sort.SliceStable(l, func(i, j int) bool {
			c := cmp(l[i], l[j])
			if c == 0 && !f.has("s", "u") {
				if c = coll(l[i], l[j]); def.rev {
					c = -c
				}
			}
			return c < 0
		})
	}
	var b strings.Builder
	o := stdout(p)
	defer o.flush()
	last := -1
	for i, s := range l {
		if f.has("u") && last >= 0 && cmp(l[last], s) == 0 {
			continue
		}
		last = i
		if f.has("o") {
			b.WriteString(s)
			b.WriteByte(delim)
		} else if !o.s(s, string(rune(delim))) {
			return 2
		}
	}
	if name := f.get("o", ""); name != "" {
		if err := save(p, name, []byte(b.String()), 0o644, false); err != nil {
			errf(p, "open failed: %s: %s", name, errno(err))
			return 2
		}
	}
	return 0
}

func uniq(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c,count d,repeated D,all-repeated? u,unique i,ignore-case f:,skip-fields s:,skip-chars w:,check-chars z,zero-terminated", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 0, 2) {
		return 1
	}
	in := "-"
	if len(f.args) > 0 {
		in = f.args[0]
	}
	r, err := open(ctx, p, in)
	if err != nil {
		return errf(p, "%s: %s", in, errno(err))
	}
	o := stdout(p)
	defer o.flush()
	var file bytes.Buffer
	toFile := len(f.args) > 1 && f.args[1] != "-"
	skipF, _ := strconv.Atoi(f.get("f", "0"))
	skipC, _ := strconv.Atoi(f.get("s", "0"))
	width, err := strconv.Atoi(f.get("w", ""))
	if err != nil {
		width = 1 << 30
	}
	key := func(s string) string {
		for i := 0; i < skipF && s != ""; i++ {
			s = strings.TrimLeft(s, " \t")
			s = s[len(s)-len(strings.TrimLeft(s, " \t")):]
			if j := strings.IndexAny(s, " \t"); j >= 0 {
				s = s[j:]
			} else {
				s = ""
			}
		}
		s = s[min(max(skipC, 0), len(s)):]
		s = s[:min(max(width, 0), len(s))]
		if f.has("i") {
			s = strings.ToLower(s)
		}
		return s
	}
	n := 0
	prev := ""
	emit := func() {
		if n == 0 || f.has("d") && n < 2 || f.has("u") && n > 1 || f.has("D") {
			return
		}
		s := prev + "\n"
		if f.has("c") {
			s = fmt.Sprintf("%7d %s", n, s)
		}
		if toFile {
			if file.Len()+len(s) <= maxSlurp {
				file.WriteString(s)
			}
			return
		}
		o.s(s)
	}
	l := newLines(ctx, r, o)
	for b, _, ok := l.next(); ok; b, _, ok = l.next() {
		s := string(b)
		if n > 0 && key(s) == key(prev) {
			if n++; f.has("D") {
				if n == 2 {
					o.s(prev, "\n")
				}
				o.s(s, "\n")
			}
			continue
		}
		emit()
		prev, n = s, 1
	}
	emit()
	if toFile {
		if err := save(p, f.args[1], file.Bytes(), 0o644, false); err != nil {
			return errf(p, "%s: %s", f.args[1], errno(err))
		}
	}
	return 0
}

type span struct{ lo, hi int }

// ranges reads cut's lists: 1,3-5,7-.
func ranges(s string) ([]span, string) {
	var l []span
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		a, b, dash := strings.Cut(part, "-")
		x, y := 1, 1<<30
		var e1, e2 error
		if a != "" {
			x, e1 = strconv.Atoi(a)
		}
		if b != "" {
			y, e2 = strconv.Atoi(b)
		}
		if !dash {
			y = x
		}
		switch {
		case e1 != nil || e2 != nil:
			return nil, "invalid field value " + curly(part)
		case a == "" && b == "":
			return nil, "invalid range with no endpoint: " + part
		case x < 1:
			return nil, "fields are numbered from 1"
		case y < x:
			return nil, "invalid decreasing range"
		}
		l = append(l, span{x, y})
	}
	if l == nil {
		return nil, "fields are numbered from 1"
	}
	sort.Slice(l, func(i, j int) bool { return l[i].lo < l[j].lo })
	return l, ""
}

func inRanges(l []span, n int) bool {
	for _, r := range l {
		if n >= r.lo && n <= r.hi {
			return true
		}
	}
	return false
}

func cut(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b:,bytes c:,characters f:,fields d:,delimiter s,only-delimited n ,complement ,output-delimiter: z,zero-terminated", 1)
	if f == nil {
		return st
	}
	bad := func(m string) int {
		errf(p, "%s", m)
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	mode := f.last("b", "c", "f")
	if mode == "" {
		return bad("you must specify a list of bytes, characters, or fields")
	}
	if f.has("d") && mode != "f" {
		return bad("an input delimiter may be specified only when operating on fields")
	}
	list, msg := ranges(f.get(mode, ""))
	if msg != "" {
		if mode != "f" {
			msg = strings.NewReplacer("fields are", "byte/character positions are", "field value", "byte or character position").Replace(msg)
		}
		return bad(msg)
	}
	d := f.get("d", "\t")
	if d == "" {
		d = "\x00"
	}
	if utf8.RuneCountInString(d) > 1 {
		return bad("the delimiter must be a single character")
	}
	od := f.get("output-delimiter", d)
	not := f.has("complement")
	o := stdout(p)
	defer o.flush()
	return inputs(ctx, p, f.args, func(_ string, r io.Reader) bool {
		l := newLines(ctx, r, o)
		if f.has("z") {
			l.delim = 0
		}
		for b, _, ok := l.next(); ok; b, _, ok = l.next() {
			if mode != "f" {
				start, first := -1, true
				for i := 0; i <= len(b); i++ {
					in := i < len(b) && inRanges(list, i+1) != not
					if in && start < 0 {
						start = i
					}
					if !in && start >= 0 {
						if f.has("output-delimiter") && !first {
							o.s(od)
						}
						o.w(b[start:i])
						start, first = -1, false
					}
				}
			} else if s := string(b); !strings.Contains(s, d) {
				if f.has("s") {
					continue
				}
				o.s(s)
			} else {
				first := true
				for i, x := range strings.Split(s, d) {
					if inRanges(list, i+1) != not {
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

// trSet expands a tr set: ranges, classes and escapes. length pads "[x*]" repeats.
func trSet(s string) ([]byte, string) {
	var b []byte
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "[:") {
			if j := strings.Index(s[i:], ":]"); j > 0 {
				name := s[i+2 : i+j]
				n := len(b)
				for c := range 256 {
					if inClass(name, byte(c)) {
						b = append(b, byte(c))
					}
				}
				if len(b) == n {
					return nil, "invalid character class " + curly(name)
				}
				i += j + 2
				continue
			}
		}
		if strings.HasPrefix(s[i:], "[=") && i+4 < len(s) && s[i+3:i+5] == "=]" {
			b = append(b, s[i+2])
			i += 5
			continue
		}
		if s[i] == '[' && i+3 < len(s) && s[i+2] == '*' {
			if j := strings.IndexByte(s[i:], ']'); j > 0 {
				n, _ := strconv.Atoi(s[i+3 : i+j])
				if n <= 0 || n > 256 {
					n = 256
				}
				b = append(b, bytes.Repeat([]byte{s[i+1]}, n)...)
				i += j + 1
				continue
			}
		}
		c, n := trChar(s[i:])
		i += n
		if i+1 < len(s) && s[i] == '-' {
			hi, n := trChar(s[i+1:])
			if hi < c {
				return nil, fmt.Sprintf("range-endpoints of '%s-%s' are in reverse collating sequence order", string(rune(c)), string(rune(hi)))
			}
			for x := int(c); x <= int(hi); x++ {
				b = append(b, byte(x))
			}
			i += 1 + n
			continue
		}
		b = append(b, c)
		if len(b) > 1<<16 {
			break
		}
	}
	return b, ""
}

func trChar(s string) (byte, int) {
	if s[0] != '\\' || len(s) == 1 {
		return s[0], 1
	}
	if i := strings.IndexByte(`\abfnrtv`, s[1]); i >= 0 {
		return "\\\a\b\f\n\r\t\v"[i], 2
	}
	n := 1
	for n < 4 && n < len(s) && s[n] >= '0' && s[n] <= '7' {
		n++
	}
	if n > 1 {
		v, _ := strconv.ParseUint(s[1:n], 8, 16)
		return byte(v), n
	}
	return s[1], 2
}

func inClass(name string, c byte) bool {
	lower, upper, digit := c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9'
	switch name {
	case "lower":
		return lower
	case "upper":
		return upper
	case "digit":
		return digit
	case "alpha":
		return lower || upper
	case "alnum":
		return lower || upper || digit
	case "space":
		return c == ' ' || c >= 9 && c <= 13
	case "blank":
		return c == ' ' || c == '\t'
	case "cntrl":
		return c < 32 || c == 127
	case "print":
		return c >= 32 && c < 127
	case "graph":
		return c > 32 && c < 127
	case "punct":
		return c > 32 && c < 127 && !lower && !upper && !digit
	case "xdigit":
		return digit || c|0x20 >= 'a' && c|0x20 <= 'f'
	}
	return false
}

func tr(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+c,C,complement d,delete s,squeeze-repeats t,truncate-set1", 1)
	if f == nil {
		return st
	}
	del, squeeze := f.has("d"), f.has("s")
	need := 2
	if del != squeeze {
		need = 1
	}
	switch {
	case len(f.args) == 0:
		errf(p, "missing operand")
	case len(f.args) < need:
		errf(p, "missing operand after %s", curly(f.args[0]))
		if del {
			warn(p, "Two strings must be given when both deleting and squeezing repeats.")
		} else {
			warn(p, "Two strings must be given when translating.")
		}
	case len(f.args) > 2 || del && !squeeze && len(f.args) > 1:
		errf(p, "extra operand %s", curly(f.args[len(f.args)-1]))
	default:
		need = 0
	}
	if need > 0 {
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	a, msg := trSet(f.args[0])
	var b []byte
	if msg == "" && len(f.args) > 1 {
		b, msg = trSet(f.args[1])
	}
	if msg != "" {
		return errf(p, "%s", msg)
	}
	if f.has("c") {
		var in [256]bool
		for _, c := range a {
			in[c] = true
		}
		a = a[:0:0]
		for c := range 256 {
			if !in[c] {
				a = append(a, byte(c))
			}
		}
	}
	var to [256]byte
	var kill, sq [256]bool
	for i := range to {
		to[i] = byte(i)
	}
	switch {
	case del:
		for _, c := range a {
			kill[c] = true
		}
		for _, c := range b {
			sq[c] = squeeze
		}
	case len(f.args) > 1:
		if len(b) == 0 {
			return errf(p, "when not truncating set1, string2 must be non-empty")
		}
		for i, c := range a {
			if i >= len(b) {
				if f.has("t") {
					break
				}
				to[c] = b[len(b)-1]
			} else {
				to[c] = b[i]
			}
		}
		for _, c := range b {
			sq[c] = squeeze
		}
	default:
		for _, c := range a {
			sq[c] = true
		}
	}
	o := stdout(p)
	defer o.flush()
	last := -1
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
		n, err := p.Stdin.Read(buf)
		w := buf[:0]
		for _, c := range buf[:n] {
			if kill[c] {
				continue
			}
			c = to[c]
			if sq[c] && last == int(c) {
				continue
			}
			last = int(c)
			w = append(w, c)
		}
		if !o.w(w) || !o.flush() {
			return 1
		}
		if err != nil {
			break
		}
	}
	return 0
}

// mapLines runs f over every line of the files.
func mapLines(ctx context.Context, p *shell.Proc, names []string, o *out, f func(s string) string) int {
	return inputs(ctx, p, names, func(_ string, r io.Reader) bool {
		l := newLines(ctx, r, o)
		for b, ended, ok := l.next(); ok; b, ended, ok = l.next() {
			o.s(f(string(b)))
			if ended {
				o.s("\n")
			}
		}
		return o.ok
	})
}

func rev(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "0,zero", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		r := []rune(s)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		return string(r)
	})
}

func fold(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "w:,width s,spaces b,bytes", 1)
	if f == nil {
		return st
	}
	w, err := strconv.Atoi(f.get("w", "80"))
	if err != nil || w < 1 {
		return errf(p, "invalid number of columns: %s", curly(f.get("w", "")))
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		var b strings.Builder
		for len(s) > w {
			at := w
			if f.has("s") {
				if i := strings.LastIndexByte(s[:w], ' '); i >= 0 {
					at = i + 1
				}
			}
			b.WriteString(s[:at])
			b.WriteByte('\n')
			s = s[at:]
		}
		return b.String() + s
	})
}

func fmtCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "w:,width s,split-only u,uniform-spacing c,crown-margin t,tagged-paragraph", 1)
	if f == nil {
		return st
	}
	w, err := strconv.Atoi(f.get("w", "75"))
	if err != nil || w < 1 || w > 2500 {
		return errf(p, "invalid width: %s", curly(f.get("w", "")))
	}
	goal := w * 187 / 200
	o := stdout(p)
	defer o.flush()
	var words []string
	flush := func() {
		n := 0
		for _, x := range words {
			if n > 0 && n+1+len(x) > goal {
				o.s("\n")
				n = 0
			}
			if n > 0 {
				o.s(" ")
				n++
			}
			o.s(x)
			n += len(x)
		}
		if len(words) > 0 {
			o.s("\n")
		}
		words = nil
	}
	total := 0
	st = inputs(ctx, p, f.args, func(_ string, r io.Reader) bool {
		l := newLines(ctx, r, o)
		for b, _, ok := l.next(); ok; b, _, ok = l.next() {
			ws := strings.Fields(string(b))
			if total += len(b); len(ws) == 0 || total > maxSlurp {
				flush()
				total = 0
				if len(ws) == 0 {
					o.s("\n")
				}
			}
			words = append(words, ws...)
		}
		return o.ok
	})
	flush()
	return st
}

func expand(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "t:,tabs i,initial", 1)
	if f == nil {
		return st
	}
	w, err := strconv.Atoi(f.get("t", "8"))
	if err != nil || w < 1 || w > 1024 {
		return errf(p, "tab size contains invalid character(s): %s", curly(f.get("t", "")))
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		var b strings.Builder
		col := 0
		for i := 0; i < len(s) && b.Len() < 4*maxLine; i++ {
			if s[i] != '\t' {
				b.WriteByte(s[i])
				col++
				continue
			}
			for next := col + w - col%w; col < next; col++ {
				b.WriteByte(' ')
			}
		}
		return b.String()
	})
}

func unexpand(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "t:,tabs a,all ,first-only", 1)
	if f == nil {
		return st
	}
	w, err := strconv.Atoi(f.get("t", "8"))
	if err != nil || w < 1 {
		return errf(p, "tab size contains invalid character(s): %s", curly(f.get("t", "")))
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		n := len(s) - len(strings.TrimLeft(s, " "))
		return strings.Repeat("\t", n/w) + strings.Repeat(" ", n%w) + s[n:]
	})
}

func column(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "t,table s:,separator o:,output-separator c:,output-width x,fillrows N:,table-columns n:,table-name J,json L,keep-empty-lines R:,table-right", 1)
	if f == nil {
		return st
	}
	l, st := readAllLines(ctx, p, f.args, '\n')
	if st != 0 {
		return st
	}
	o := stdout(p)
	defer o.flush()
	if f.has("t") {
		var rows [][]string
		if f.has("N") {
			rows = append(rows, strings.Split(f.get("N", ""), ","))
		}
		cells := 0
		for _, s := range l {
			if strings.TrimSpace(s) == "" {
				continue
			}
			var r []string
			if sep := f.get("s", ""); sep != "" {
				for {
					i := strings.IndexAny(s, sep)
					if i < 0 {
						break
					}
					r = append(r, strings.TrimSpace(s[:i]))
					s = s[i+1:]
				}
				r = append(r, strings.TrimSpace(s))
			} else {
				r = strings.Fields(s)
			}
			if cells += len(r); cells > 1<<20 {
				break
			}
			rows = append(rows, r)
		}
		var w []int
		for _, r := range rows {
			for i, c := range r {
				if i == len(w) {
					w = append(w, 0)
				}
				w[i] = max(w[i], utf8.RuneCountInString(c))
			}
		}
		sep := f.get("o", "  ")
		for _, r := range rows {
			for i, c := range r {
				o.s(c)
				if i < len(r)-1 {
					if !o.s(strings.Repeat(" ", w[i]-utf8.RuneCountInString(c)), sep) {
						return 1
					}
				}
			}
			o.s("\n")
		}
		return 0
	}
	width, _ := p.Size()
	if n, err := strconv.Atoi(f.get("c", "")); err == nil {
		width = n
	}
	var items []string
	for _, s := range l {
		if s != "" {
			items = append(items, s)
		}
	}
	grid(o, items, width, 8, f.has("x"))
	return 0
}

// grid lays items out in tab-stopped columns, filling down unless across is set.
func grid(o *out, items []string, width, tab int, across bool) {
	most := 0
	for _, s := range items {
		most = max(most, utf8.RuneCountInString(s))
	}
	w := (most/tab + 1) * tab
	cols := max(1, width/w)
	rows := (len(items) + cols - 1) / cols
	for r := range rows {
		for c := range cols {
			i := c*rows + r
			if across {
				i = r*cols + c
			}
			if i >= len(items) {
				break
			}
			next := i + rows
			if across {
				next = i + 1
			}
			o.s(items[i])
			if c < cols-1 && next < len(items) {
				n := utf8.RuneCountInString(items[i])
				o.s(strings.Repeat("\t", (w-n+tab-1)/tab))
			}
		}
		if !o.s("\n") {
			return
		}
	}
}

func paste(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d:,delimiters s,serial z,zero-terminated", 1)
	if f == nil {
		return st
	}
	d := []rune(strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\0`, "", `\\`, `\`).Replace(f.get("d", "\t")))
	delim := func(i int) string {
		if len(d) == 0 {
			return ""
		}
		return string(d[i%len(d)])
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	o := stdout(p)
	defer o.flush()
	stdin := newLines(ctx, p.Stdin, o)
	var in []*lines
	for _, n := range names {
		if n == "-" {
			in = append(in, stdin)
			continue
		}
		r, err := openFile(ctx, p, n)
		if err != nil {
			o.flush()
			return errf(p, "%s: %s", n, errno(err))
		}
		in = append(in, newLines(ctx, r, o))
	}
	if f.has("s") {
		for _, l := range in {
			for i := 0; ; i++ {
				b, _, ok := l.next()
				if !ok {
					break
				}
				if i > 0 {
					o.s(delim(i - 1))
				}
				o.w(b)
			}
			o.s("\n")
		}
		return 0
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
				o.s(delim(i - 1))
			}
			o.s(s)
		}
		o.s("\n")
	}
	return 0
}

func join(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "1: 2: j: t: a: v: e: o: i,ignore-case ,check-order ,nocheck-order ,header", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 2, 2) {
		return 1
	}
	field := func(k string) int {
		n, _ := strconv.Atoi(f.get(k, f.get("j", "1")))
		return max(n, 1)
	}
	sep := f.get("t", "")
	split := func(s string) []string {
		if sep == "" {
			return strings.Fields(s)
		}
		return strings.Split(s, sep)
	}
	at := func(r []string, n int) string {
		if n <= len(r) {
			return r[n-1]
		}
		return ""
	}
	a, st1 := readAllLines(ctx, p, f.args[:1], '\n')
	b, st2 := readAllLines(ctx, p, f.args[1:], '\n')
	if st1+st2 != 0 {
		return 1
	}
	j1, j2 := field("1"), field("2")
	byKey := map[string][][]string{}
	for _, s := range b {
		r := split(s)
		k := at(r, j2)
		byKey[k] = append(byKey[k], r)
	}
	od := sep
	if od == "" {
		od = " "
	}
	o := stdout(p)
	defer o.flush()
	others := func(r []string, n int) []string {
		var l []string
		for i, s := range r {
			if i != n-1 {
				l = append(l, s)
			}
		}
		return l
	}
	seen := map[string]bool{}
	only := f.get("v", "")
	for _, s := range a {
		if ctx.Err() != nil {
			break
		}
		r := split(s)
		k := at(r, j1)
		m := byKey[k]
		seen[k] = true
		if len(m) == 0 {
			if only == "1" || f.get("a", "") == "1" {
				o.s(strings.Join(append([]string{k}, others(r, j1)...), od), "\n")
			}
			continue
		}
		for _, x := range m {
			if only == "" && !o.s(strings.Join(append(append([]string{k}, others(r, j1)...), others(x, j2)...), od), "\n") {
				return 1
			}
		}
	}
	if only == "2" || f.get("a", "") == "2" {
		for _, s := range b {
			if r := split(s); !seen[at(r, j2)] {
				o.s(strings.Join(append([]string{at(r, j2)}, others(r, j2)...), od), "\n")
			}
		}
	}
	return 0
}

func comm(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "1 2 3 ,check-order ,nocheck-order ,output-delimiter: ,total z,zero-terminated", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 2, 2) {
		return 1
	}
	a, st1 := readAllLines(ctx, p, f.args[:1], '\n')
	b, st2 := readAllLines(ctx, p, f.args[1:], '\n')
	if st1+st2 != 0 {
		return 1
	}
	d := f.get("output-delimiter", "\t")
	o := stdout(p)
	defer o.flush()
	put := func(col int, s string) {
		if f.has(strconv.Itoa(col)) {
			return
		}
		for c := 1; c < col; c++ {
			if !f.has(strconv.Itoa(c)) {
				o.s(d)
			}
		}
		o.s(s, "\n")
	}
	for i, j := 0, 0; (i < len(a) || j < len(b)) && o.ok; {
		switch {
		case j == len(b) || i < len(a) && a[i] < b[j]:
			put(1, a[i])
			i++
		case i == len(a) || b[j] < a[i]:
			put(2, b[j])
			j++
		default:
			put(3, a[i])
			i++
			j++
		}
	}
	return 0
}

func shuf(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "n:,head-count e,echo i:,input-range r,repeat o:,output z,zero-terminated ,random-source:", 1)
	if f == nil {
		return st
	}
	n, ok := size(f.get("n", "9223372036854775807"))
	if !ok {
		return errf(p, "invalid line count: %s", curly(f.get("n", "")))
	}
	o := stdout(p)
	defer o.flush()
	if f.has("i") {
		a, b, _ := strings.Cut(f.get("i", ""), "-")
		lo, e1 := strconv.ParseInt(a, 10, 64)
		hi, e2 := strconv.ParseInt(b, 10, 64)
		if e1 != nil || e2 != nil || hi < lo || lo < 0 {
			return errf(p, "invalid input range: %s", curly(f.get("i", "")))
		}
		// A stride that shares no factor with the length visits every number once, in no memory.
		count := hi - lo + 1
		if count <= 0 {
			count = 1<<63 - 1
		}
		at, step := rand.Int64N(count), rand.Int64N(count)|1 //nolint:gosec // shuf
		for gcd(step, count) != 1 {
			step = rand.Int64N(count) | 1 //nolint:gosec // shuf
		}
		for i := int64(0); i < min(n, count) || f.has("r") && i < n; i++ {
			if f.has("r") {
				at = rand.Int64N(count) //nolint:gosec // shuf
			}
			if ctx.Err() != nil || !o.s(strconv.FormatInt(lo+at, 10), "\n") {
				break
			}
			if at += step; at >= count || at < 0 {
				at -= count
			}
		}
		return 0
	}
	l := f.args
	if !f.has("e") {
		if l, st = readAllLines(ctx, p, f.args, '\n'); st != 0 {
			return st
		}
	}
	if f.has("r") && len(l) > 0 {
		for i := int64(0); i < n && ctx.Err() == nil && o.s(l[rand.IntN(len(l))], "\n"); i++ { //nolint:gosec // shuf
		}
		return 0
	}
	l = append([]string(nil), l...)
	rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] }) //nolint:gosec // shuf
	for i := 0; i < len(l) && int64(i) < n; i++ {
		o.s(l[i], "\n")
	}
	return 0
}

func gcd(a, b int64) int64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func tee(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,append i,ignore-interrupts p ,output-error?", 1)
	if f == nil {
		return st
	}
	status := 0
	var names []string
	for _, n := range f.args {
		// An empty write now, so that a file it cannot open is reported before anything is read.
		if err := save(p, n, nil, 0o644, f.has("a")); err != nil {
			status = errf(p, "%s: %s", quoteName(n), errno(err))
			continue
		}
		names = append(names, n)
	}
	var all bytes.Buffer
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
		n, err := p.Stdin.Read(buf)
		if n > 0 {
			if _, werr := p.Stdout.Write(buf[:n]); werr != nil && len(names) == 0 {
				return 1
			}
			if len(names) > 0 {
				if all.Len()+n > maxSlurp {
					status = errf(p, "%s: No space left on device", names[0])
					break
				}
				all.Write(buf[:n])
			}
		}
		if err != nil {
			break
		}
	}
	for _, n := range names {
		if all.Len() == 0 {
			break
		}
		if err := save(p, n, all.Bytes(), 0o644, true); err != nil {
			status = errf(p, "%s: %s", quoteName(n), errno(err))
			continue
		}
		keep(p, n, all.Bytes())
	}
	return status
}

// maxPieces is how many files one split makes before the disk is "full".
const maxPieces = 2000

func split(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "l:,lines b:,bytes C:,line-bytes n:,number d,numeric-suffixes? x a:,suffix-length ,additional-suffix: ,verbose e", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 0, 2) {
		return 1
	}
	in, prefix := "-", "x"
	if len(f.args) > 0 {
		in = f.args[0]
	}
	if len(f.args) > 1 {
		prefix = f.args[1]
	}
	b, err := slurpFile(ctx, p, in)
	if err != nil {
		return errf(p, "cannot open '%s' for reading: %s", in, errno(err))
	}
	digits := "abcdefghijklmnopqrstuvwxyz"
	if f.has("d") {
		digits = "0123456789"
	} else if f.has("x") {
		digits = "0123456789abcdef"
	}
	alen, _ := strconv.Atoi(f.get("a", "0"))
	fixed := alen > 0
	alen = min(alen, 8)
	if !fixed {
		alen = 2
	}
	parts := int64(0)
	if f.last("l", "b", "n", "C") == "n" {
		n, ok := size(f.get("n", ""))
		if !ok || n < 1 {
			return errf(p, "invalid number of chunks: %s", curly(f.get("n", "")))
		}
		for w := int64(len(digits) * len(digits)); !fixed && w < n && alen < 8; w *= int64(len(digits)) {
			alen++
		}
		parts, fixed = n, true
	}
	// suffix names file i, or returns "" when there are no names left. Unless the length was given, names grow: yz is
	// followed by zaaa.
	suffix := func(i int) string {
		lead, w := "", alen
		for {
			room := 1
			for range w {
				room *= len(digits)
			}
			if !fixed {
				room -= room / len(digits)
			}
			if i < room {
				break
			}
			if fixed {
				return ""
			}
			i -= room
			lead += digits[len(digits)-1:]
			w++
		}
		s := make([]byte, w)
		for j := w - 1; j >= 0; j-- {
			s[j] = digits[i%len(digits)]
			i /= len(digits)
		}
		return lead + string(s) + f.get("additional-suffix", "")
	}
	i := 0
	put := func(part []byte) bool {
		name := suffix(i)
		if name == "" {
			errf(p, "output file suffixes exhausted")
			return false
		}
		name = prefix + name
		if i == maxPieces {
			errf(p, "%s: No space left on device", name)
			return false
		}
		if f.has("verbose") {
			_, _ = fmt.Fprintf(p.Stdout, "creating file '%s'\n", name)
		}
		if err := save(p, name, part, 0o644, false); err != nil {
			errf(p, "%s: %s", name, errno(err))
			return false
		}
		i++
		return ctx.Err() == nil
	}
	switch f.last("l", "b", "n", "C") {
	case "n":
		// Every file is made, even an empty one; the first few take the bytes left over.
		each, over := int64(len(b))/parts, int64(len(b))%parts
		for j := range parts {
			k := each
			if j < over {
				k++
			}
			if !put(b[:k]) {
				return 1
			}
			b = b[k:]
		}
	case "b", "C":
		n, ok := size(f.get("b", f.get("C", "")))
		if !ok || n < 1 {
			return errf(p, "invalid number of bytes: %s", curly(f.get("b", f.get("C", ""))))
		}
		for len(b) > 0 {
			k := min(n, int64(len(b)))
			if !put(b[:k]) {
				return 1
			}
			b = b[k:]
		}
	default:
		n, ok := size(f.get("l", "1000"))
		if !ok || n < 1 {
			return errf(p, "invalid number of lines: %s", curly(f.get("l", "")))
		}
		l := splitKeep(b)
		for len(l) > 0 {
			k := min(n, int64(len(l)))
			if !put(bytes.Join(l[:k], nil)) {
				return 1
			}
			l = l[k:]
		}
	}
	return 0
}

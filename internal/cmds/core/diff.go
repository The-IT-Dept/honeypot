package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(diff, "diff")
	bin(cmp, "cmp")
}

type differ struct {
	p     *shell.Proc
	f     *flags
	o     *out
	names int        // files compared, a bound on -r
	style string     // u, c, y, e, n, D or nothing for the normal format
	n     int        // lines of context
	width int        // of -y
	same  *rx.Regexp // -I: changes to such lines do not count
	title *rx.Regexp // -F and -p: the line that names a function
	head  string     // the options as given, for -r
	paint bool
	bare  bool // no times, as busybox has it
}

func diff(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "u U: ,unified? c C: ,context? q,brief r,recursive N,new-file i,ignore-case w,ignore-all-space b,ignore-space-change B,ignore-blank-lines Z,ignore-trailing-space E,ignore-tab-expansion "+
		"a,text s,report-identical-files t,expand-tabs T,initial-tab d,minimal p,show-c-function F:,show-function-line I:,ignore-matching-lines L:,label ,color? ,normal x:,exclude X:,exclude-from S:,starting-file "+
		"y,side-by-side W:,width ,left-column ,suppress-common-lines e,ed n,rcs D:,ifdef ,strip-trailing-cr ,no-dereference ,to-file: ,from-file: ,tabsize: ,speed-large-files ,ignore-file-name-case P,unidirectional-new-file l,paginate ,horizon-lines: ,palette:", 2)
	if f == nil {
		return st
	}
	d := &differ{p: p, f: f, o: stdout(p), n: -1, width: 130}
	defer d.o.flush()
	try := func() int {
		errf(p, "Try 'diff --help' for more information.")
		return 2
	}
	for _, o := range f.seq {
		style := ""
		switch o.key {
		case "u", "U", "c", "C", "unified", "context":
			style = o.key[:1]
			if o.key == "unified" || o.key == "context" || o.key == "U" || o.key == "C" {
				style = strings.ToLower(o.key[:1])
			}
			n := 3
			if o.val != "" {
				v, err := strconv.Atoi(o.val)
				if err != nil || v < 0 {
					errf(p, "invalid context length '%s'", o.val)
					return try()
				}
				n = v
			}
			d.n = max(d.n, n)
		case "y", "e", "n", "D":
			style = o.key
		case "normal":
			style = "normal"
		case "W":
			v, err := strconv.Atoi(o.val)
			if err != nil || v < 1 {
				errf(p, "invalid width '%s'", o.val)
				return try()
			}
			d.width = min(v, 1<<16)
		case "I", "F":
			re, err := rx.Compile(o.val, rx.Basic, rx.Options{})
			if err != nil {
				return errf(p, "%s: %s", o.val, err) + 1
			}
			if o.key == "I" {
				d.same = re
			} else {
				d.title = re
			}
		case "p":
			d.title, _ = rx.Compile("^[[:alpha:]$_]", rx.Basic, rx.Options{})
		case "color":
			v := o.val
			if v != "" && v != "always" && v != "never" && v != "auto" {
				errf(p, "invalid color '%s'", v)
				return try()
			}
			d.paint = v == "always" || v != "never" && p.IsTTY(1)
		}
		if style != "" {
			if d.style != "" && d.style != style && (d.style != "D" && style != "D") {
				errf(p, "conflicting output style options")
				return try()
			}
			d.style = style
		}
	}
	if d.style == "normal" {
		d.style = ""
	}
	if f.has("p", "F") && d.style == "" { // these ask for context
		d.style, d.n = "c", 3
	}
	if isBusybox(ctx) && d.style == "" {
		d.style, d.n, d.bare = "u", 3, true
	}
	names := f.args
	one := or(f.get("from-file", ""), f.get("to-file", ""))
	switch {
	case one != "" && len(names) > 0:
		status := 0
		for _, n := range names {
			a, b := one, n
			if f.has("to-file") {
				a, b = b, a
			}
			status = max(status, d.pair(ctx, a, b))
		}
		return status
	case len(names) > 2:
		errf(p, "extra operand '%s'", names[2])
		return try()
	case len(names) < 2:
		last := "diff"
		if len(p.Args) > 0 {
			last = p.Args[len(p.Args)-1]
		}
		errf(p, "missing operand after '%s'", last)
		return try()
	}
	// With -r each comparison is headed by the command that would make it: the options, in the order given.
	args := append([]string(nil), p.Args...)
	for k := 1; k >= 0; k-- {
		for i := len(args) - 1; i >= 0; i-- {
			if args[i] == names[k] {
				args = append(args[:i], args[i+1:]...)
				break
			}
		}
	}
	for _, a := range args {
		d.head += " " + shellQuote(a, true, false, true)
	}
	return d.pair(ctx, names[0], names[1])
}

// pair compares two files or directories, or a file with its namesake in a directory.
func (d *differ) pair(ctx context.Context, a, b string) int {
	da, db := isDir(d.p, a), isDir(d.p, b)
	_, e1 := d.p.FS.Stat(loc(d.p, a))
	_, e2 := d.p.FS.Stat(loc(d.p, b))
	switch {
	case e1 != nil && a != "-" || e2 != nil && b != "-":
	case da && db:
		return d.dirs(ctx, a, b)
	case da:
		a = strings.TrimSuffix(a, "/") + "/" + path.Base(b)
	case db:
		b = strings.TrimSuffix(b, "/") + "/" + path.Base(a)
	}
	return d.files(ctx, a, b, false)
}

func (d *differ) dirs(ctx context.Context, a, b string) int {
	la, e1 := d.p.FS.ReadDir(loc(d.p, a))
	lb, e2 := d.p.FS.ReadDir(loc(d.p, b))
	for i, err := range []error{e1, e2} {
		if err != nil {
			return errf(d.p, "%s: %s", d.f.args[i], errno(err)) + 1
		}
	}
	status := 0
	skips := d.f.all("x")
	for _, n := range d.f.all("X") {
		if b, err := slurpFile(ctx, d.p, n); err == nil {
			skips = append(skips, strings.Fields(string(b))...)
		} else {
			return errf(d.p, "%s: %s", n, errno(err)) + 1
		}
	}
	in := func(l []vfs.Info, i int) string {
		if i < len(l) {
			return l[i].Name
		}
		return "\xff"
	}
	join := func(dir, n string) string { return strings.TrimSuffix(dir, "/") + "/" + n }
	for i, j := 0, 0; (i < len(la) || j < len(lb)) && ctx.Err() == nil && d.o.ok; {
		if d.names++; d.names > maxWalk {
			break
		}
		x, y := in(la, i), in(lb, j)
		n := min(x, y)
		skip := anyMatch(skips, n) || n < d.f.get("S", "")
		s := 0
		switch {
		case x < y:
			i++
			if skip {
				continue
			}
			if d.f.has("N") && !isDir(d.p, join(a, n)) {
				s = d.files(ctx, join(a, n), join(b, n), true)
			} else {
				s = 1
				d.o.s("Only in ", a, ": ", n, "\n")
			}
		case y < x:
			j++
			if skip {
				continue
			}
			if d.f.has("N") && !isDir(d.p, join(b, n)) {
				s = d.files(ctx, join(a, n), join(b, n), true)
			} else {
				s = 1
				d.o.s("Only in ", b, ": ", n, "\n")
			}
		default:
			i++
			j++
			if skip {
				continue
			}
			da, db := isDir(d.p, join(a, n)), isDir(d.p, join(b, n))
			switch {
			case da && db && d.f.has("r"):
				s = d.dirs(ctx, join(a, n), join(b, n))
			case da && db:
				d.o.s("Common subdirectories: ", join(a, n), " and ", join(b, n), "\n")
			case da || db:
				kind := map[bool]string{true: "directory", false: "regular file"}
				d.o.f("File %s is a %s while file %s is a %s\n", join(a, n), kind[da], join(b, n), kind[db])
				s = 1
			default:
				s = d.files(ctx, join(a, n), join(b, n), true)
			}
		}
		status = max(status, s)
	}
	return status
}

func (d *differ) files(ctx context.Context, a, b string, inside bool) int {
	read := func(n string) ([]byte, bool) {
		c, err := slurpFile(ctx, d.p, n)
		if err != nil && (!isNotExist(err) || !d.f.has("N")) {
			d.o.flush()
			errf(d.p, "%s: %s", n, errno(err))
			return nil, false
		}
		return c, true
	}
	x, ok1 := read(a)
	y, ok2 := x, ok1
	if a != b {
		y, ok2 = read(b)
	}
	if !ok1 || !ok2 {
		return 2
	}
	if bytes.Equal(x, y) {
		if d.style == "y" {
			l := splitKeep(x)
			d.beside(ctx, l, l, nil)
		}
		if d.f.has("s") {
			d.o.s("Files ", a, " and ", b, " are identical\n")
		}
		return 0
	}
	if !d.f.has("a") && (bytes.IndexByte(x[:min(len(x), 32<<10)], 0) >= 0 || bytes.IndexByte(y[:min(len(y), 32<<10)], 0) >= 0) {
		if d.f.has("q") {
			d.o.s("Files ", a, " and ", b, " differ\n")
		} else {
			d.o.s("Binary files ", a, " and ", b, " differ\n")
		}
		return 1
	}
	la, lb := splitKeep(x), splitKeep(y)
	edits := d.drop(la, lb, slide(d.keys(la), d.keys(lb), compare(d.keys(la), d.keys(lb))))
	if len(edits) == 0 {
		if d.style == "y" {
			d.beside(ctx, la, lb, nil)
		}
		return 0
	}
	if d.f.has("q") {
		d.o.s("Files ", a, " and ", b, " differ\n")
		return 1
	}
	if inside && !d.f.has("q") {
		d.o.s(d.ink("1", "diff"+d.head+" "+quoteName(a)+" "+quoteName(b)), "\n")
	}
	d.show(ctx, a, b, la, lb, edits)
	return 1
}

// drop leaves out the changes that -B and -I ignore.
func (d *differ) drop(la, lb [][]byte, edits []edit) []edit {
	if d.same == nil && !d.f.has("B") {
		return edits
	}
	trivial := func(l [][]byte) bool {
		for _, x := range l {
			t := strings.TrimSuffix(string(x), "\n")
			blank := t == "" || d.f.has("w", "b", "Z") && strings.TrimSpace(t) == ""
			if (!d.f.has("B") || !blank) && (d.same == nil || !d.same.MatchString(t)) {
				return false
			}
		}
		return true
	}
	var l []edit
	for _, e := range edits {
		if !trivial(la[e.a1:e.a2]) || !trivial(lb[e.b1:e.b2]) {
			l = append(l, e)
		}
	}
	return l
}

func (d *differ) ink(c, s string) string {
	if !d.paint {
		return s
	}
	return "\x1b[" + c + "m" + s + "\x1b[0m"
}

func (d *differ) show(ctx context.Context, a, b string, la, lb [][]byte, edits []edit) {
	switch d.style {
	case "u", "c":
		d.context(a, b, la, lb, edits)
	case "y":
		d.beside(ctx, la, lb, edits)
	case "e":
		for i := len(edits) - 1; i >= 0; i-- {
			e := edits[i]
			switch {
			case e.a1 == e.a2:
				d.o.f("%da\n", e.a1)
			case e.b1 == e.b2:
				d.o.s(lineSpan(e.a1, e.a2), "d\n")
				continue
			default:
				d.o.s(lineSpan(e.a1, e.a2), "c\n")
			}
			dot := false
			for _, l := range lb[e.b1:e.b2] {
				if string(l) == ".\n" { // a lone dot would end the text
					d.o.s("..\n.\ns/.//\n")
					dot = true
					continue
				}
				if dot {
					d.o.s("a\n")
				}
				dot = false
				d.o.s(strings.TrimSuffix(string(l), "\n"), "\n")
			}
			if !dot {
				d.o.s(".\n")
			}
		}
	case "n":
		for _, e := range edits {
			if e.a1 < e.a2 {
				d.o.f("d%d %d\n", e.a1+1, e.a2-e.a1)
			}
			if e.b1 < e.b2 {
				d.o.f("a%d %d\n", e.a2, e.b2-e.b1)
				for _, l := range lb[e.b1:e.b2] {
					d.o.w(l)
				}
			}
		}
	case "D":
		name := d.f.get("D", "")
		at := 0
		plain := func(l [][]byte) {
			for _, x := range l {
				d.o.w(x)
			}
		}
		for _, e := range edits {
			plain(la[at:e.a1])
			at = e.a2
			switch {
			case e.a1 == e.a2:
				d.o.s("#ifdef ", name, "\n")
				plain(lb[e.b1:e.b2])
				d.o.s("#endif /* ", name, " */\n")
				continue
			case e.b1 == e.b2:
				d.o.s("#ifndef ", name, "\n")
				plain(la[e.a1:e.a2])
				d.o.s("#endif /* ! ", name, " */\n")
				continue
			}
			d.o.s("#ifndef ", name, "\n")
			plain(la[e.a1:e.a2])
			d.o.s("#else /* ", name, " */\n")
			plain(lb[e.b1:e.b2])
			d.o.s("#endif /* ", name, " */\n")
		}
		plain(la[at:])
	default:
		for _, e := range edits {
			op := "c"
			if e.a1 == e.a2 {
				op = "a"
			} else if e.b1 == e.b2 {
				op = "d"
			}
			d.o.s(d.ink("36", lineSpan(e.a1, e.a2)+op+lineSpan(e.b1, e.b2)), "\n")
			d.lines("< ", "31", la[e.a1:e.a2])
			if op == "c" {
				d.o.s("---\n")
			}
			d.lines("> ", "32", lb[e.b1:e.b2])
		}
	}
}

func (d *differ) lines(prefix, colour string, l [][]byte) {
	for _, b := range l {
		s := prefix + strings.TrimSuffix(string(b), "\n")
		if d.f.has("t") {
			s = prefix + spread(s[len(prefix):])
		} else if d.f.has("T") {
			s = strings.TrimSuffix(prefix, " ") + "\t" + s[len(prefix):]
		}
		if colour != "" {
			s = d.ink(colour, s)
		}
		d.o.s(s)
		if !bytes.HasSuffix(b, []byte("\n")) {
			d.o.s("\n\\ No newline at end of file")
		}
		if !d.o.s("\n") {
			return
		}
	}
}

// spread turns tabs into spaces.
func spread(s string) string {
	if !strings.Contains(s, "\t") {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == '\t' {
			k := 8 - n%8
			b.WriteString(strings.Repeat(" ", k))
			n += k
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// lineSpan is a range of lines as the normal format has it: 3 or 3,5, and the line before for an empty one.
func lineSpan(from, to int) string {
	if to <= from+1 {
		return strconv.Itoa(max(to, from))
	}
	return fmt.Sprintf("%d,%d", from+1, to)
}

// context writes the unified or the older context format.
func (d *differ) context(a, b string, la, lb [][]byte, edits []edit) {
	labels := d.f.all("L")
	marks := []string{"--- ", "+++ "}
	if d.style == "c" {
		marks = []string{"*** ", "--- "}
	}
	for i, name := range []string{a, b} {
		if i < len(labels) {
			d.o.s(d.ink("1", marks[i]+labels[i]), "\n")
			continue
		}
		at := now(d.p)
		if fi, err := d.p.FS.Stat(loc(d.p, name)); err == nil {
			at = fi.MTime.In(at.Location())
		} else if name != "-" {
			at = time.Unix(0, 0).In(at.Location())
		}
		text := marks[i] + quoteName(name)
		if !d.bare {
			text += "\t" + cfmt.Time("%Y-%m-%d %H:%M:%S.%N %z", at)
		}
		d.o.s(d.ink("1", text), "\n")
	}
	n := d.n
	last := 0
	for i := 0; i < len(edits) && d.o.ok; {
		j := i + 1
		for j < len(edits) && edits[j].a1-edits[j-1].a2 <= 2*n {
			j++
		}
		first, end := edits[i], edits[j-1]
		before, after := min(n, first.a1), min(n, len(la)-end.a2)
		title := ""
		if d.title != nil {
			for k := first.a1 - before - 1; k >= last; k-- {
				if t := strings.TrimSuffix(string(la[k]), "\n"); d.title.MatchString(t) {
					title = " " + t[:min(len(t), 40)]
					break
				}
			}
		}
		a1, a2, b1, b2 := first.a1-before, end.a2+after, first.b1-before, end.b2+after
		if d.style == "c" {
			d.old(la, lb, edits[i:j], a1, a2, b1, b2, title)
			i = j
			continue
		}
		count := func(from, to int) string {
			switch to - from {
			case 0:
				return strconv.Itoa(from) + ",0"
			case 1:
				return strconv.Itoa(from + 1)
			}
			return fmt.Sprintf("%d,%d", from+1, to-from)
		}
		d.o.s(d.ink("36", "@@ -"+count(a1, a2)+" +"+count(b1, b2)+" @@"), title, "\n")
		at := a1
		for _, e := range edits[i:j] {
			d.lines(" ", "", la[at:e.a1])
			d.lines("-", "31", la[e.a1:e.a2])
			d.lines("+", "32", lb[e.b1:e.b2])
			at = e.a2
		}
		d.lines(" ", "", la[at:a2])
		i = j
	}
}

// old writes one hunk of the context format: the lines before, then the lines after.
func (d *differ) old(la, lb [][]byte, edits []edit, a1, a2, b1, b2 int, title string) {
	d.o.s("***************", title, "\n")
	for side, x := range [][3]string{{"*** ", " ****", "- "}, {"--- ", " ----", "+ "}} {
		l, from, to, colour := la, a1, a2, "31"
		if side == 1 {
			l, from, to, colour = lb, b1, b2, "32"
		}
		d.o.s(d.ink("36", x[0]+lineSpan(from, to)+x[1]), "\n")
		some := false
		for _, e := range edits {
			some = some || side == 0 && e.a1 < e.a2 || side == 1 && e.b1 < e.b2
		}
		if !some {
			continue
		}
		at := from
		for _, e := range edits {
			s, t := e.a1, e.a2
			if side == 1 {
				s, t = e.b1, e.b2
			}
			mark := x[2]
			if e.a1 < e.a2 && e.b1 < e.b2 {
				mark = "! "
			}
			d.lines("  ", "", l[at:s])
			d.lines(mark, colour, l[s:t])
			at = t
		}
		d.lines("  ", "", l[at:to])
	}
}

// beside writes the two files next to each other.
func (d *differ) beside(ctx context.Context, la, lb [][]byte, edits []edit) {
	tab := 8
	if d.f.has("t") {
		tab = 1
	}
	off := (d.width + tab + 3) / (2 * tab) * tab
	half := max(0, min(off-3, d.width-off))
	if half == 0 {
		off = d.width
	}
	move := func(from, to int) int {
		if tab > 1 {
			for t := from + 8 - from%8; t <= to; t += 8 {
				d.o.s("\t")
				from = t
			}
		}
		if from < to {
			d.o.s(strings.Repeat(" ", to-from))
			from = to
		}
		return from
	}
	put := func(l []byte, indent int) int {
		in, at := 0, 0
		for _, r := range strings.TrimSuffix(string(l), "\n") {
			var w int
			switch {
			case r == '\t':
				w = 8 - in%8
				if in == at {
					if stop := at + w; tab == 1 {
						for ; at < min(stop, half); at++ {
							d.o.s(" ")
						}
					} else if stop < half {
						at = stop
						d.o.s("\t")
					}
				}
			case r < ' ' || r == 0x7f:
				w = 0
				if in < half {
					d.o.s(string(r))
				}
			default:
				if w = textWidth(string(r)); in+w <= half {
					d.o.s(string(r))
					at = in + w
				}
			}
			in += w
		}
		return indent + at
	}
	line := func(l []byte, sep byte, r []byte) {
		at, end := 0, false
		if l != nil {
			end = bytes.HasSuffix(l, []byte("\n"))
			at = put(l, 0)
		}
		if sep != ' ' {
			at = move(at, (half+off-1)/2) + 1
			if sep == '|' && end != bytes.HasSuffix(r, []byte("\n")) {
				sep = map[bool]byte{true: '/', false: '\\'}[end]
			}
			d.o.s(string(rune(sep)))
		}
		if r != nil {
			end = end || bytes.HasSuffix(r, []byte("\n"))
			if r[0] != '\n' {
				put(r, move(at, off))
			}
		}
		if end {
			d.o.s("\n")
		}
	}
	common := func(a, b [][]byte) {
		for i := range a {
			switch {
			case d.f.has("suppress-common-lines"):
				return
			case ctx.Err() != nil || !d.o.ok:
				return
			case d.f.has("left-column"):
				line(a[i], '(', nil)
			default:
				line(a[i], ' ', b[i])
			}
		}
	}
	x, y := 0, 0
	for _, e := range edits {
		common(la[x:e.a1], lb[y:e.b1])
		i, j := e.a1, e.b1
		for ; i < e.a2 && j < e.b2; i, j = i+1, j+1 {
			line(la[i], '|', lb[j])
		}
		for ; i < e.a2; i++ {
			line(la[i], '<', nil)
		}
		for ; j < e.b2; j++ {
			line(nil, '>', lb[j])
		}
		x, y = e.a2, e.b2
	}
	common(la[x:], lb[y:])
}

// keys are what the lines are compared by, once the options that ignore things have had their way.
func (d *differ) keys(l [][]byte) []string {
	k := make([]string, len(l))
	for i, b := range l {
		s := string(b)
		if d.f.has("i") {
			s = strings.ToLower(s)
		}
		if d.f.has("strip-trailing-cr") {
			s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
		}
		if d.f.has("w") {
			s = strings.Join(strings.Fields(s), "")
		} else if d.f.has("Z") && !d.f.has("b") {
			s = strings.TrimRight(s, " \t\r\n\v\f")
		} else if d.f.has("E") {
			s = spread(s)
		} else if d.f.has("b") {
			s = strings.TrimRight(s, " \t\r\n\v\f")
			lead := s != "" && (s[0] == ' ' || s[0] == '\t')
			if s = strings.Join(strings.Fields(s), " "); lead {
				s = " " + s
			}
		}
		k[i] = s
	}
	return k
}

// slide moves insertions and deletions that could stand in more than one place to the last of them, as GNU diff does.
func slide(a, b []string, edits []edit) []edit {
	var out []edit
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		endA, endB := len(a), len(b)
		if len(out) > 0 {
			endA, endB = out[len(out)-1].a1, out[len(out)-1].b1
		}
		for e.b1 == e.b2 && e.a2 < endA && a[e.a1] == a[e.a2] {
			e = edit{e.a1 + 1, e.a2 + 1, e.b1 + 1, e.b2 + 1}
		}
		for e.a1 == e.a2 && e.b2 < endB && b[e.b1] == b[e.b2] {
			e = edit{e.a1 + 1, e.a2 + 1, e.b1 + 1, e.b2 + 1}
		}
		if n := len(out) - 1; n >= 0 && e.a2 == endA && e.b2 == endB {
			out[n].a1, out[n].b1 = e.a1, e.b1
			continue
		}
		out = append(out, e)
	}
	slices.Reverse(out)
	return out
}

// edit replaces lines a1 to a2 with b1 to b2.
type edit struct{ a1, a2, b1, b2 int }

const maxEdits = 1500 // beyond this many differences the rest counts as one change

// compare finds the differences between two lists by Myers' method.
func compare(a, b []string) []edit {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	na, nb := len(a), len(b)
	for na > pre && nb > pre && a[na-1] == b[nb-1] {
		na--
		nb--
	}
	x, y := a[pre:na], b[pre:nb]
	if len(x) == 0 && len(y) == 0 {
		return nil
	}
	whole := []edit{{pre, na, pre, nb}}
	if len(x) == 0 || len(y) == 0 {
		return whole
	}
	n, m := len(x), len(y)
	v := make([]int32, 2*min(n+m, maxEdits)+3)
	mid := len(v) / 2
	var trail [][]int32
	found := false
	for d := 0; d <= min(n+m, maxEdits) && !found; d++ {
		trail = append(trail, append([]int32(nil), v[mid-d:mid+d+1]...))
		for k := -d; k <= d; k += 2 {
			var i int
			if k == -d || k != d && v[mid+k-1] < v[mid+k+1] {
				i = int(v[mid+k+1])
			} else {
				i = int(v[mid+k-1]) + 1
			}
			j := i - k
			for i < n && j < m && x[i] == y[j] {
				i++
				j++
			}
			v[mid+k] = int32(i)
			if i >= n && j >= m {
				found = true
				break
			}
		}
	}
	if !found {
		return whole
	}
	// Walk back, joining neighbouring insertions and deletions.
	var out []edit
	add := func(e edit) {
		if n := len(out); n > 0 && out[n-1].a1 == e.a2 && out[n-1].b1 == e.b2 {
			out[n-1].a1, out[n-1].b1 = e.a1, e.b1
			return
		}
		out = append(out, e)
	}
	i, j := n, m
	for d := len(trail) - 1; d > 0; d-- {
		w := trail[d]
		at := func(k int) int32 {
			if k < -d || k > d {
				return -1
			}
			return w[k+d]
		}
		k := i - j
		down := k == -d || k != d && at(k-1) < at(k+1)
		var pi int
		if down {
			pi = int(at(k + 1))
		} else {
			pi = int(at(k - 1))
		}
		pk := k - 1
		if down {
			pk = k + 1
		}
		pj := pi - pk
		if down {
			add(edit{pre + pi, pre + pi, pre + pj, pre + pj + 1})
		} else {
			add(edit{pre + pi, pre + pi + 1, pre + pj, pre + pj})
		}
		i, j = pi, pj
	}
	for l, r := 0, len(out)-1; l < r; l, r = l+1, r-1 {
		out[l], out[r] = out[r], out[l]
	}
	return out
}

func cmp(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "s,quiet,silent l,verbose b,print-bytes n:,bytes i:,ignore-initial v,version", 2)
	if f == nil {
		return st
	}
	if f.has("v") {
		return version(p)
	}
	if len(f.args) == 0 {
		errf(p, "missing operand after '%s'", p.Name)
		errf(p, "Try '%s --help' for more information.", p.Name)
		return 2
	}
	bad := func(what, v string) int {
		errf(p, "invalid %s value '%s'", what, v)
		errf(p, "Try '%s --help' for more information.", p.Name)
		return 2
	}
	names := append(append([]string(nil), f.args[:min(len(f.args), 2)]...), "-")[:2]
	skip := [2]string{f.get("i", "0"), f.get("i", "0")}
	if a, b, ok := strings.Cut(skip[0], ":"); ok {
		skip = [2]string{a, b}
	}
	if len(f.args) > 2 {
		copy(skip[:], f.args[2:])
	}
	for _, v := range skip {
		if _, ok := size(v); !ok {
			return bad("--ignore-initial", v)
		}
	}
	if len(f.args) > 4 {
		errf(p, "extra operand '%s'", f.args[4])
		errf(p, "Try '%s --help' for more information.", p.Name)
		return 2
	}
	if _, ok := size(f.get("n", "0")); !ok {
		return bad("--bytes", f.get("n", ""))
	}
	var rs [2]io.Reader
	for i, n := range names {
		r, err := open(ctx, p, n)
		if err != nil {
			if !f.has("s") {
				errf(p, "%s: %s", n, errno(err))
			}
			return 2
		}
		if v, ok := size(skip[i]); ok && v > 0 {
			_, _ = io.CopyN(io.Discard, &quit{ctx, r}, v)
		}
		rs[i] = &quit{ctx, r}
		if v, ok := size(f.get("n", "")); ok && f.has("n") {
			rs[i] = io.LimitReader(rs[i], v)
		}
	}
	o := stdout(p)
	defer o.flush()
	if names[0] == "-" && names[1] == "-" {
		return 0
	}
	most := int64(math.MaxInt64) // the last byte there can be, for the width of its number
	if v, ok := size(f.get("n", "")); ok && f.has("n") {
		most = v
	}
	for i, n := range names {
		if s, err := p.FS.Stat(loc(p, n)); n != "-" && err == nil && s.Mode.IsRegular() {
			v, _ := size(skip[i])
			most = min(most, max(0, s.Len()-v))
		}
	}
	wide := len(strconv.FormatInt(most, 10))
	caret := func(c byte) string {
		s := ""
		if c >= 0x80 {
			s, c = "M-", c-0x80
		}
		if c < ' ' || c == 0x7f {
			return s + "^" + string(c^0x40)
		}
		return s + string(c)
	}
	at, line, status := int64(0), int64(1), 0
	a, b := make([]byte, 32<<10), make([]byte, 32<<10)
	for o.ok {
		n, _ := io.ReadFull(rs[0], a)
		m, _ := io.ReadFull(rs[1], b)
		for i := range min(n, m) {
			at++
			if a[i] != b[i] {
				if f.has("s") {
					return 1
				}
				if !f.has("l") {
					o.f("%s %s differ: %s %d, line %d", names[0], names[1], map[bool]string{true: "char", false: "byte"}[isBusybox(ctx)], at, line)
					if f.has("b") {
						o.f(" is %3o %s %3o %s", a[i], caret(a[i]), b[i], caret(b[i]))
					}
					o.s("\n")
					return 1
				}
				if f.has("b") {
					o.f("%*d %3o %-4s %3o %s\n", wide, at, a[i], caret(a[i]), b[i], caret(b[i]))
				} else {
					o.f("%*d %3o %3o\n", wide, at, a[i], b[i])
				}
				status = 1
			}
			if a[i] == '\n' {
				line++
			}
		}
		if n != m {
			o.flush()
			short := names[0]
			if m < n {
				short = names[1]
			}
			switch {
			case f.has("s"):
			case min(n, m) == 0 && at == 0:
				errf(p, "EOF on %s which is empty", short)
			case f.has("l"):
				errf(p, "EOF on %s after byte %d", short, at)
			default:
				end := fmt.Sprintf("in line %d", line)
				if k := min(n, m); k > 0 && a[k-1] == '\n' {
					end = fmt.Sprintf("line %d", line-1)
				}
				errf(p, "EOF on %s after byte %d, %s", short, at, end)
			}
			return 1
		}
		if n < len(a) {
			return status
		}
	}
	return status
}

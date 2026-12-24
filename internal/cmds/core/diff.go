package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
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
	names int // files compared, a bound on -r
}

func diff(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "u U:,unified? c C:,context? q,brief r,recursive N,new-file i,ignore-case w,ignore-all-space b,ignore-space-change B,ignore-blank-lines "+
		"a,text s,report-identical-files t,expand-tabs d,minimal p,show-c-function L:,label ,color? ,normal x:,exclude ,strip-trailing-cr ,no-dereference", 2)
	if f == nil {
		return st
	}
	if len(f.args) != 2 {
		if len(f.args) > 2 {
			errf(p, "extra operand '%s'", f.args[2])
		} else if len(f.args) == 1 {
			errf(p, "missing operand after '%s'", f.args[0])
		} else {
			errf(p, "missing operand after 'diff'")
		}
		errf(p, "Try 'diff --help' for more information.")
		return 2
	}
	d := &differ{p: p, f: f, o: stdout(p)}
	defer d.o.flush()
	a, b := f.args[0], f.args[1]
	da, db := isDir(p, a), isDir(p, b)
	switch {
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
	la, e1 := d.p.FS.ReadDir(d.p.Path(a))
	lb, e2 := d.p.FS.ReadDir(d.p.Path(b))
	for i, err := range []error{e1, e2} {
		if err != nil {
			return errf(d.p, "%s: %s", d.f.args[i], errno(err)) + 1
		}
	}
	status := 0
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
		skip := false
		for _, g := range d.f.all("x") {
			m, _ := path.Match(g, n)
			skip = skip || m
		}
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
	y, ok2 := read(b)
	if !ok1 || !ok2 {
		return 2
	}
	if bytes.Equal(x, y) {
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
	edits := compare(d.keys(la), d.keys(lb))
	if len(edits) == 0 {
		return 0
	}
	if d.f.has("q") {
		d.o.s("Files ", a, " and ", b, " differ\n")
		return 1
	}
	if inside {
		d.o.s("diff")
		for _, o := range d.f.seq {
			if len(o.key) == 1 {
				d.o.s(" -", o.key, o.val)
			} else {
				d.o.s(" --", o.key)
			}
		}
		d.o.s(" ", quoteName(a), " ", quoteName(b), "\n")
	}
	n := -1
	for _, o := range d.f.seq {
		switch o.key {
		case "u", "c":
			n = max(n, 3)
		case "U", "C", "unified", "context":
			n = 3
			if v, err := strconv.Atoi(o.val); err == nil && v >= 0 {
				n = v
			}
		}
	}
	if n >= 0 {
		d.unified(a, b, la, lb, edits, n)
		return 1
	}
	for _, e := range edits {
		op := "c"
		if e.a1 == e.a2 {
			op = "a"
		} else if e.b1 == e.b2 {
			op = "d"
		}
		d.o.s(lineSpan(e.a1, e.a2), op, lineSpan(e.b1, e.b2), "\n")
		d.lines("< ", la[e.a1:e.a2])
		if op == "c" {
			d.o.s("---\n")
		}
		d.lines("> ", lb[e.b1:e.b2])
	}
	return 1
}

func (d *differ) lines(prefix string, l [][]byte) {
	for _, b := range l {
		d.o.s(prefix)
		d.o.w(b)
		if !bytes.HasSuffix(b, []byte("\n")) {
			d.o.s("\n\\ No newline at end of file\n")
		}
	}
}

// lineSpan is a range of lines as the normal format has it: 3 or 3,5, and the line before for an empty one.
func lineSpan(from, to int) string {
	if to <= from+1 {
		return strconv.Itoa(max(to, from))
	}
	return fmt.Sprintf("%d,%d", from+1, to)
}

func (d *differ) unified(a, b string, la, lb [][]byte, edits []edit, n int) {
	labels := d.f.all("L")
	for i, name := range []string{a, b} {
		mark := []string{"--- ", "+++ "}[i]
		if i < len(labels) {
			d.o.s(mark, labels[i], "\n")
			continue
		}
		at := now(d.p)
		if fi, err := d.p.FS.Stat(d.p.Path(name)); err == nil {
			at = fi.MTime.In(at.Location())
		} else if name != "-" {
			at = at.AddDate(1970-at.Year(), 0, 1-at.YearDay()).Truncate(24 * 3600e9)
		}
		d.o.s(mark, name, "\t", cfmt.Time("%Y-%m-%d %H:%M:%S.%N %z", at), "\n")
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
	for i := 0; i < len(edits) && d.o.ok; {
		j := i + 1
		for j < len(edits) && edits[j].a1-edits[j-1].a2 <= 2*n {
			j++
		}
		first, last := edits[i], edits[j-1]
		before, after := min(n, first.a1), min(n, len(la)-last.a2)
		d.o.s("@@ -", count(first.a1-before, last.a2+after), " +", count(first.b1-before, last.b2+after), " @@\n")
		at := first.a1 - before
		for _, e := range edits[i:j] {
			d.lines(" ", la[at:e.a1])
			d.lines("-", la[e.a1:e.a2])
			d.lines("+", lb[e.b1:e.b2])
			at = e.a2
		}
		d.lines(" ", la[at:last.a2+after])
		i = j
	}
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
	f, st := parse(p, "s,quiet,silent l,verbose b,print-bytes n:,bytes i:,ignore-initial", 2)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "missing operand after '%s'", p.Name)
		errf(p, "Try '%s --help' for more information.", p.Name)
		return 2
	}
	names := append(append([]string(nil), f.args[:min(len(f.args), 2)]...), "-")[:2]
	var rs [2]io.Reader
	for i, n := range names {
		r, err := open(ctx, p, n)
		if err != nil {
			if !f.has("s") {
				errf(p, "%s: %s", n, errno(err))
			}
			return 2
		}
		if v, ok := number(f.get("i", "0")); ok {
			_, _ = io.CopyN(io.Discard, &quit{ctx, r}, v)
		}
		rs[i] = &quit{ctx, r}
		if v, ok := number(f.get("n", "")); ok && f.has("n") {
			rs[i] = io.LimitReader(rs[i], v)
		}
	}
	o := stdout(p)
	defer o.flush()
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
					o.f("%s %s differ: byte %d, line %d", names[0], names[1], at, line)
					if f.has("b") {
						o.f(" is %3o %s %3o %s", a[i], shown(a[i:i+1]), b[i], shown(b[i:i+1]))
					}
					o.s("\n")
					return 1
				}
				o.f("%d %3o %3o\n", at, a[i], b[i])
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
			case at == 0:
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

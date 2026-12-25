package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/textdiff"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(renameUL, "rename.ul")
	bin(hardlink, "hardlink")
	bin(namei, "namei")
	bin(sdiff, "sdiff")
	bin(diff3, "diff3")
}

// renameUL is the rename of util-linux, which replaces plain text.
func renameUL(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "v,verbose s,symlink n,no-act a,all l,last o,no-overwrite i,interactive", 1)
	if f == nil {
		return st
	}
	if len(f.args) < 3 {
		errf(p, "not enough arguments")
		return mistake(p, 1)
	}
	o := stdout(p)
	defer o.flush()
	from, to := f.args[0], f.args[1]
	swap := func(s string) string {
		switch {
		case from == "":
			return to + s
		case f.has("a"):
			return strings.ReplaceAll(s, from, to)
		case f.has("l"):
			if i := strings.LastIndex(s, from); i >= 0 {
				return s[:i] + to + s[i+len(from):]
			}
			return s
		}
		return strings.Replace(s, from, to, 1)
	}
	done, failed := 0, 0
	for _, n := range f.args[2:] {
		if ctx.Err() != nil {
			return 130
		}
		i, err := p.FS.Lstat(loc(p, n))
		if err != nil {
			o.flush()
			errf(p, "%s: not accessible: %s", n, errno(err))
			failed++
			continue
		}
		if f.has("s") {
			if i.Mode&fs.ModeSymlink == 0 {
				errf(p, "%s: not a symbolic link", n)
				failed++
				continue
			}
			t := swap(i.Target)
			if t == i.Target || f.has("o") && exists(p, path.Join(path.Dir(loc(p, n)), t)) {
				continue
			}
			if f.has("v") {
				o.f("%s: `%s' -> `%s'\n", n, i.Target, t)
			}
			if !f.has("n") {
				_ = p.FS.Remove(loc(p, n))
				err = p.FS.Symlink(t, loc(p, n))
			}
		} else {
			dir, last := path.Split(n)
			t := dir + swap(last)
			if strings.Contains(from, "/") {
				t = swap(n)
			}
			if t == n || f.has("o") && exists(p, t) {
				continue
			}
			if f.has("v") {
				o.f("`%s' -> `%s'\n", n, t)
			}
			if !f.has("n") {
				if err = p.FS.Rename(loc(p, n), loc(p, t)); err != nil {
					o.flush()
					errf(p, "%s: rename to %s failed: %s", n, t, errno(err))
				}
			}
		}
		if err != nil {
			failed++
			continue
		}
		done++
	}
	switch {
	case failed > 0 && done > 0:
		return 2
	case failed > 0:
		return 1
	case done == 0:
		return 4
	}
	return 0
}

func hardlink(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b:,io-size c,content f,respect-name i:,include m,maximize M,minimize n,dry-run o,ignore-owner O,keep-oldest p,ignore-mode q,quiet r:,cache-size s:,minimum-size S:,maximum-size t,ignore-time v,verbose x:,exclude X,respect-xattrs y:,method ,reflink? ,skip-reflinks ,prioritize-trees ,respect-dir", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		return errf(p, "no directory or file specified")
	}
	o := stdout(p)
	defer o.flush()
	type file struct {
		path string
		i    vfs.Info
	}
	var files []file
	least, _ := size(f.get("s", "1"))
	add := func(i vfs.Info) bool {
		if i.Mode.IsRegular() && i.Len() >= least && len(files) < 20_000 {
			files = append(files, file{i.Path, i})
		}
		return ctx.Err() == nil
	}
	for _, n := range f.args {
		i, err := p.FS.Lstat(loc(p, n))
		if err != nil {
			errf(p, "cannot get realpath: %s: %s", n, errno(err))
			continue
		}
		if !i.Mode.IsDir() {
			add(i)
			continue
		}
		walk(ctx, p.FS, loc(p, n), func(i vfs.Info, _ int) bool { return add(i) })
	}
	started := p.Now()
	sums := map[string]file{}
	linked, compared, saved := 0, 0, int64(0)
	for _, x := range files {
		if ctx.Err() != nil {
			break
		}
		b, err := p.FS.ReadFile(x.path)
		if err != nil {
			continue
		}
		key := fmt.Sprintf("%x %d", sha256.Sum256(b), len(b))
		if !f.has("c") {
			if !f.has("o") {
				key += fmt.Sprint(" ", x.i.UID, x.i.GID)
			}
			if !f.has("p") {
				key += fmt.Sprint(" ", x.i.Mode)
			}
			if !f.has("t") {
				key += fmt.Sprint(" ", x.i.MTime.Unix())
			}
		}
		if f.has("f") {
			key += path.Base(x.path)
		}
		y, ok := sums[key]
		if !ok {
			sums[key] = x
			continue
		}
		if y.i.Ino == x.i.Ino {
			continue
		}
		compared++
		linked++
		saved += x.i.Len()
		if f.has("v") {
			o.f("%sLinking %s to %s (-%s)\n", map[bool]string{true: "[DryRun] "}[f.has("n")], y.path, x.path, human2(x.i.Len()))
		}
		if !f.has("n") {
			if err := p.FS.Remove(x.path); err == nil {
				_ = p.FS.Link(y.path, x.path)
			}
		}
	}
	if f.has("q") {
		return 0
	}
	mode := "real"
	if f.has("n") {
		mode = "dry-run"
	}
	took := p.Now().Sub(started).Seconds()
	o.f("%-26s%s\n%-26s%s\n%-26s%d\n%-26s%d files\n%-26s0 xattrs\n%-26s%d files\n%-26s%s\n%-26s%.6f seconds\n",
		"Mode:", mode, "Method:", f.get("y", "memcmp"), "Files:", len(files), "Linked:", linked, "Compared:", "Compared:", compared, "Saved:", human2(saved), "Duration:", took)
	return 0
}

// human2 is a size as util-linux writes it.
func human2(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " B"
	}
	v := float64(n)
	i := -1
	for ; v >= 1024 && i < 5; i++ {
		v /= 1024
	}
	return strings.TrimSuffix(strconv.FormatFloat(v, 'f', 1, 64), ".0") + " " + "KMGTPE"[i:i+1] + "iB"
}

func namei(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "x,mountpoints m,modes o,owners l,long n,nosymlinks v,vertical Z,context", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "pathname argument is missing")
		return mistake(p, 1)
	}
	o := stdout(p)
	defer o.flush()
	modes, owners, vertical := f.has("m", "l"), f.has("o", "l"), f.has("v", "l")
	users := loadIDs(p)
	status := 0
	for _, arg := range f.args {
		type entry struct {
			name, why string
			level     int
			i         vfs.Info
			mount     bool
		}
		var list []entry
		links := 0
		var step func(dir, name string, level int) (string, bool)
		step = func(dir, name string, level int) (string, bool) {
			at := dir
			if strings.HasPrefix(name, "/") {
				at = "/"
				i, _ := p.FS.Lstat("/")
				list = append(list, entry{name: "/", level: level, i: i, mount: true})
			}
			for _, c := range strings.Split(name, "/") {
				if c == "" {
					continue
				}
				next := path.Join(at, c)
				i, err := p.FS.Lstat(next)
				if err != nil {
					list = append(list, entry{name: c, why: errno(err), level: level})
					status = 1
					return at, false
				}
				list = append(list, entry{name: c, level: level, i: i, mount: vfs.Mount(next) == next})
				if i.Mode&fs.ModeSymlink != 0 && !f.has("n") {
					if links++; links > 20 {
						o.flush()
						errf(p, "%s: exceeded limit of symlinks", arg)
						status = 1
						return at, false
					}
					to, ok := step(at, i.Target, level+1)
					if !ok {
						return at, false
					}
					next = to
				}
				at = next
			}
			return at, true
		}
		step(p.Dir, arg, 0)
		wu, wg := 0, 0
		for _, e := range list {
			if e.why == "" {
				wu, wg = max(wu, len(users.user(e.i.UID))), max(wg, len(users.group(e.i.GID)))
			}
		}
		o.s("f: ", arg, "\n")
		for _, e := range list {
			indent := strings.Repeat("  ", e.level)
			blank := " "
			if vertical {
				indent, blank = "", ""
			}
			if e.why != "" {
				pad := 3
				if modes {
					pad = 11
				}
				if owners {
					pad += wu + wg + 2
				}
				o.s(blank, indent, strings.Repeat(" ", pad-1), " ", e.name, " - ", e.why, "\n")
				continue
			}
			kind := modeString(e.i.Mode)
			o.s(blank, indent)
			if modes {
				o.s(kind)
			} else if e.mount && f.has("x") && kind[0] == 'd' {
				o.s("D")
			} else {
				o.s(kind[:1])
			}
			if o.s(" "); owners {
				o.f("%-*s %-*s ", wu, users.user(e.i.UID), wg, users.group(e.i.GID))
			}
			if vertical {
				o.s(strings.Repeat("  ", e.level))
			}
			if o.s(e.name); kind[0] == 'l' {
				o.s(" -> ", e.i.Target)
			}
			o.s("\n")
		}
		if ctx.Err() != nil {
			return 130
		}
	}
	return status
}

// sdiff is diff side by side.
func sdiff(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "o:,output i,ignore-case E,ignore-tab-expansion Z,ignore-trailing-space b,ignore-space-change W,ignore-all-space B,ignore-blank-lines I:,ignore-matching-lines ,strip-trailing-cr a,text w:,width l,left-column s,suppress-common-lines t,expand-tabs ,tabsize: d,minimal H,speed-large-files ,diff-program:", 2)
	if f == nil {
		return st
	}
	switch {
	case len(f.args) < 2:
		errf(p, "missing operand after '%s'", append(slices.Clone(p.Args), p.Name)[max(0, len(p.Args)-1)])
		errf(p, "Try '%s --help' for more information.", p.Name)
		return 2
	case len(f.args) > 2:
		errf(p, "extra operand '%s'", f.args[2])
		errf(p, "Try '%s --help' for more information.", p.Name)
		return 2
	}
	args := []string{"-y"}
	for _, o := range []string{"i", "E", "Z", "b", "w", "B", "a", "t", "d"} {
		if from := map[string]string{"w": "W"}[o]; f.has(or(from, o)) {
			args = append(args, "-"+o)
		}
	}
	for o, long := range map[string]string{"l": "--left-column", "s": "--suppress-common-lines", "strip-trailing-cr": "--strip-trailing-cr"} {
		if f.has(o) {
			args = append(args, long)
		}
	}
	if f.has("w") {
		args = append(args, "-W", f.get("w", ""))
	}
	return child(p).Exec(ctx, "diff", append(args, "--", f.args[0], f.args[1])...)
}

// hunk3 is a place where three files differ. who is the file that stands alone, or -1 when all do.
type hunk3 struct {
	at  [3][2]int // first line and the one after the last, from 0
	who int
}

func diff3(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "A,show-all e,ed E,show-overlap 3,easy-only x,overlap-only X i m,merge a,text ,strip-trailing-cr T,initial-tab ,diff-program: L*,label:", 2)
	if f == nil {
		return st
	}
	if len(f.args) != 3 {
		if len(f.args) < 3 {
			errf(p, "missing operand after '%s'", append(slices.Clone(p.Args), p.Name)[max(0, len(p.Args)-1)])
		} else {
			errf(p, "extra operand '%s'", f.args[3])
		}
		errf(p, "Try '%s --help' for more information.", p.Name)
		return 2
	}
	var l [3][]string
	for i, n := range f.args {
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			warn(p, "diff: %s: %s", n, errno(err))
			return errf2as(p, 2, "subsidiary program 'diff' failed (exit status 2)")
		}
		for _, s := range splitKeep(b) {
			if len(s) > 0 {
				l[i] = append(l[i], string(s))
			}
		}
	}
	hunks := join3(ctx, l)
	o := stdout(p)
	defer o.flush()
	if f.has("m") {
		return merge3(o, f, l, hunks)
	}
	if f.has("A", "e", "E", "x", "X", "3") {
		return script3(o, f, l, hunks)
	}
	for _, h := range hunks {
		o.s("====")
		if h.who >= 0 {
			o.s(strconv.Itoa(h.who + 1))
		}
		o.s("\n")
		tab := "  "
		if f.has("T") {
			tab = "\t"
		}
		order := []int{0, 1, 2}
		if h.who == 1 {
			order = []int{0, 2, 1}
		}
		for _, i := range order {
			a, b := h.at[i][0], h.at[i][1]
			switch {
			case a == b:
				o.f("%d:%da\n", i+1, a)
			case b == a+1:
				o.f("%d:%dc\n", i+1, b)
			default:
				o.f("%d:%d,%dc\n", i+1, a+1, b)
			}
			if h.who >= 0 && i != h.who && i == min(3-h.who-i, i) { // its twin shows the lines
				continue
			}
			for _, s := range l[i][a:b] {
				o.s(tab, strings.TrimSuffix(s, "\n"), "\n")
			}
		}
	}
	return 0
}

func errf2as(p *shell.Proc, status int, format string, a ...any) int {
	errf(p, format, a...)
	return status
}

// join3 lines the differences of the first and third file against the second up.
func join3(ctx context.Context, l [3][]string) []hunk3 {
	rest := func() error { return budget.Rest(ctx) }
	one, two := textdiff.Compare(rest, l[1], l[0]), textdiff.Compare(rest, l[1], l[2])
	var out []hunk3
	var off [3]int // how far a line of the second file is from its place in the others
	for len(one) > 0 || len(two) > 0 {
		lo, hi := 1<<60, -1
		grow := func(e []edit, who int) ([]edit, bool) {
			if len(e) == 0 || hi >= 0 && e[0].A1 > hi {
				return e, false
			}
			lo, hi = min(lo, e[0].A1), max(hi, e[0].A2)
			off[who] += (e[0].B2 - e[0].B1) - (e[0].A2 - e[0].A1)
			return e[1:], true
		}
		was := off
		var d1, d2 bool
		if len(two) == 0 || len(one) > 0 && one[0].A1 <= two[0].A1 {
			one, d1 = grow(one, 0)
		} else {
			two, d2 = grow(two, 2)
		}
		for more := true; more; {
			var x, y bool
			one, x = grow(one, 0)
			two, y = grow(two, 2)
			d1, d2, more = d1 || x, d2 || y, x || y
		}
		h := hunk3{who: -1}
		h.at[1] = [2]int{lo, hi}
		h.at[0] = [2]int{lo + was[0], hi + off[0]}
		h.at[2] = [2]int{lo + was[2], hi + off[2]}
		switch {
		case !d2:
			h.who = 0
		case !d1:
			h.who = 2
		case slices.Equal(l[0][h.at[0][0]:h.at[0][1]], l[2][h.at[2][0]:h.at[2][1]]):
			h.who = 1
		}
		out = append(out, h)
	}
	return out
}

func label3(f *flags, i int) string {
	if n := f.all("L"); i < len(n) {
		return n[i]
	}
	return f.args[i]
}

func merge3(o *out, f *flags, l [3][]string, hunks []hunk3) int {
	at, status := 0, 0
	put := func(s []string) {
		for _, x := range s {
			o.s(x)
		}
	}
	all := !f.has("e", "E", "x", "X", "3")
	for _, h := range hunks {
		put(l[0][at:h.at[0][0]])
		at = h.at[0][1]
		mine, old, yours := l[0][h.at[0][0]:at], l[1][h.at[1][0]:h.at[1][1]], l[2][h.at[2][0]:h.at[2][1]]
		switch {
		case h.who == 0 || h.who == 1 && !all:
			put(mine)
		case h.who == 2:
			put(yours)
		case h.who == 1:
			o.s("<<<<<<< ", label3(f, 1), "\n")
			put(old)
			o.s("=======\n")
			put(yours)
			o.s(">>>>>>> ", label3(f, 2), "\n")
			status = 1
		case f.has("e", "3"):
			if f.has("3") {
				put(mine)
			} else {
				put(yours)
			}
		default:
			o.s("<<<<<<< ", label3(f, 0), "\n")
			put(mine)
			if all {
				o.s("||||||| ", label3(f, 1), "\n")
				put(old)
			}
			o.s("=======\n")
			put(yours)
			o.s(">>>>>>> ", label3(f, 2), "\n")
			status = 1
		}
	}
	put(l[0][at:])
	return status
}

// script3 is what ed needs to bring the changes from the second file to the third into the first.
func script3(o *out, f *flags, l [3][]string, hunks []hunk3) int {
	status := 0
	for _, h := range slices.Backward(hunks) {
		if h.who == 0 || h.who == 1 || f.has("x", "X") && h.who >= 0 || f.has("3") && h.who < 0 {
			continue
		}
		a, b := h.at[0][0], h.at[0][1]
		yours := l[2][h.at[2][0]:h.at[2][1]]
		if h.who < 0 && f.has("A", "E", "X") {
			status = 1
			o.f("%da\n", b)
			if f.has("A") {
				o.s("||||||| ", label3(f, 1), "\n", strings.Join(l[1][h.at[1][0]:h.at[1][1]], ""))
			}
			o.s("=======\n", strings.Join(yours, ""), ">>>>>>> ", label3(f, 2), "\n.\n")
			o.f("%da\n<<<<<<< %s\n.\n", a, label3(f, 0))
			continue
		}
		where := strconv.Itoa(a + 1)
		if b > a+1 {
			where += "," + strconv.Itoa(b)
		}
		switch {
		case len(yours) == 0:
			o.s(where, "d\n")
		case a == b:
			o.f("%da\n%s.\n", a, strings.Join(yours, ""))
		default:
			o.s(where, "c\n", strings.Join(yours, ""), ".\n")
		}
	}
	return status
}

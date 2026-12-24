package core

import (
	"context"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// attrNames has a letter for each of a file's ext4 attributes, by bit; "e" (extents) is set on every file.
const attrNames = "suSDiadAcBZXEjItTeCxFNPVm"

const lsattrColumns = 22

// attrsOf returns the attributes of a file, its symlinks followed.
func attrsOf(s *shell.Sys, full string) vfs.Attr {
	i, err := s.FS.Stat(full)
	if err != nil {
		return 0
	}
	return i.Attr
}

func init() {
	bin(chattr, "chattr")
	bin(lsattr, "lsattr")
}

func chattr(ctx context.Context, p *shell.Proc) int {
	var add, del vfs.Attr
	var set *vfs.Attr
	recurse, quiet, verbose, other := false, false, false, false
	usage := func() int {
		warn(p, "Usage: %s [-RVf] [-+=aAcCdDeijPsStTuFx] [-p project] [-v version] files...", p.Name)
		return 1
	}
	files := p.Args
options:
	for ; len(files) > 0; files = files[1:] {
		a := files[0]
		if a == "" || strings.IndexByte("+-=", a[0]) < 0 {
			break
		}
		var v vfs.Attr
		for _, c := range a[1:] {
			switch n := strings.IndexRune(attrNames, c); {
			case a[0] == '-' && c == 'R':
				recurse = true
			case a[0] == '-' && c == 'V':
				verbose = true
			case a[0] == '-' && c == 'f':
				quiet = true
			case a[0] == '-' && (c == 'v' || c == 'p'): // a number of its own, the next word
				if len(files) < 2 {
					return usage()
				}
				if _, err := strconv.ParseUint(files[1], 0, 32); err != nil {
					warn(p, "chattr: bad %s - %s\n", map[rune]string{'v': "version", 'p': "project"}[c], files[1])
					return usage()
				}
				other, files = true, files[1:]
				continue options
			case n >= 0:
				v |= 1 << n
			default:
				return usage()
			}
		}
		switch a[0] {
		case '+':
			add |= v
		case '-':
			del |= v
		case '=':
			set = &v
		}
	}
	switch {
	case len(files) == 0:
		return usage()
	case set != nil && add|del != 0:
		warn(p, "= is incompatible with - and +")
		return 1
	case add&del != 0:
		warn(p, "Can't both set and unset same flag.")
		return 1
	case set == nil && add|del == 0 && !other:
		warn(p, "Must use '-v', =, - or +")
		return 1
	}
	if verbose {
		warn(p, "chattr 1.47.0 (5-Feb-2023)")
	}
	status := 0
	apply := func(full, name string) {
		if !hasAttrs(p, full) {
			if !quiet {
				warn(p, "chattr: Operation not supported while reading flags on %s", name)
			}
			status = 1
			return
		}
		v := attrsOf(p.Sys, full)
		if set != nil {
			v = *set
		}
		if err := p.FS.SetAttr(full, (v|add)&^del&^(1<<strings.IndexByte(attrNames, 'e'))); err != nil {
			if !quiet {
				warn(p, "chattr: %s while setting flags on %s", errno(err), name)
			}
			status = 1
		}
	}
	for _, f := range files {
		full, err := p.FS.Resolve(loc(p, f))
		if err != nil {
			if !quiet {
				warn(p, "chattr: %s while trying to stat %s", errno(err), f)
			}
			status = 1
			continue
		}
		apply(full, f)
		if recurse {
			walk(ctx, p.FS, full, func(i vfs.Info, _ int) bool {
				if i.Path != full && i.Mode&fs.ModeSymlink == 0 {
					apply(i.Path, f+strings.TrimPrefix(i.Path, full))
				}
				return true
			})
		}
	}
	return status
}

// hasAttrs reports whether a file can have them: not what is no file or directory, and not the kernel's own.
func hasAttrs(p *shell.Proc, full string) bool {
	i, err := p.FS.Stat(full)
	return err == nil && (i.Mode.IsRegular() || i.Mode.IsDir()) && !pseudo(full)
}

func lsattr(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "R V a d l p v", 1)
	if f == nil {
		return st
	}
	if f.has("V") {
		warn(p, "lsattr 1.47.0 (5-Feb-2023)")
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	show := func(full, name string) {
		if !hasAttrs(p, full) {
			o.flush()
			warn(p, "lsattr: Operation not supported While reading flags on %s", name)
			status = 1
			return
		}
		v := attrsOf(p.Sys, full)
		b := make([]byte, lsattrColumns)
		for i := range b {
			b[i] = '-'
			if v&(1<<i) != 0 {
				b[i] = attrNames[i]
			}
		}
		b[14] = 'e'
		o.s(string(b), " ", name, "\n")
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"."}
	}
	var dir func(full, name string, depth int)
	dir = func(full, name string, depth int) {
		l, _ := p.FS.ReadDir(full)
		for _, i := range l {
			if strings.HasPrefix(i.Name, ".") && !f.has("a") || i.Mode&fs.ModeSymlink != 0 || ctx.Err() != nil {
				continue
			}
			n := strings.TrimSuffix(name, "/") + "/" + i.Name
			show(i.Path, n)
			if f.has("R") && i.Mode.IsDir() && depth < 64 {
				o.s("\n", n, ":\n")
				dir(i.Path, n, depth+1)
				o.s("\n")
			}
		}
	}
	for _, n := range names {
		i, err := p.FS.Stat(loc(p, n))
		if err != nil {
			o.flush()
			warn(p, "lsattr: %s while trying to stat %s", errno(err), n)
			status = 1
			continue
		}
		if i.Mode.IsDir() && !f.has("d") {
			dir(i.Path, n, 0)
		} else {
			show(i.Path, n)
		}
	}
	return status
}

// listDir reads a directory in the order the disk has it, oldest name first, which is what programs that do not sort show.
func listDir(fsys *vfs.FS, name string) ([]vfs.Info, error) {
	l, err := fsys.ReadDir(name)
	sort.SliceStable(l, func(i, j int) bool { return l[i].Ino < l[j].Ino })
	return l, err
}

// walk visits a tree, parents first, in the disk's order, until f returns false for a directory (which skips it) or the
// limits are reached. It reports whether it saw everything.
func walk(ctx context.Context, fsys *vfs.FS, root string, f func(i vfs.Info, depth int) bool) bool {
	i, err := fsys.Lstat(root)
	if err != nil {
		return false
	}
	left := maxWalk
	var visit func(i vfs.Info, depth int) bool
	visit = func(i vfs.Info, depth int) bool {
		if left--; left < 0 || ctx.Err() != nil || depth > 256 {
			return false
		}
		if !f(i, depth) || !i.Mode.IsDir() {
			return true
		}
		l, _ := listDir(fsys, i.Path)
		for _, k := range l {
			if !visit(k, depth+1) {
				return false
			}
		}
		return true
	}
	return visit(i, 0)
}

package core

import (
	"context"
	"io/fs"
	"path"
	"strings"
	"sync"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// attr is a file's ext4 attributes, as chattr sets them.
type attr uint32

// attrNames has a letter for each column lsattr prints; "e" (extents) is set on every file.
const attrNames = "suSDiadAcBZXEjItTeCxFNPVm"

const (
	attrImmutable attr = 1 << 4
	attrAppend    attr = 1 << 5
	lsattrColumns      = 22
)

// The file system has no room for attributes, so they are kept here for each source.
var attrs = struct {
	sync.Mutex
	m map[source]map[string]attr
}{m: map[source]map[string]attr{}}

type source struct {
	homes *vfs.Homes
	key   string
}

const (
	maxAttrSources = 4096
	maxAttrFiles   = 512
)

func sourceKey(s *shell.Sys) source {
	if s == nil || s.Sess == nil {
		return source{}
	}
	return source{s.Deps.Homes, shell.HomeKey(s.Sess.Src.Addr())}
}

// attrsOf returns the attributes of a file, its symlinks followed.
func attrsOf(s *shell.Sys, full string) attr {
	attrs.Lock()
	m := attrs.m[sourceKey(s)]
	n := len(m)
	attrs.Unlock()
	if n == 0 {
		return 0
	}
	if r, err := s.FS.Resolve(full); err == nil {
		full = r
	}
	attrs.Lock()
	defer attrs.Unlock()
	return m[full]
}

func setAttrs(s *shell.Sys, full string, a attr) {
	k := sourceKey(s)
	attrs.Lock()
	defer attrs.Unlock()
	m := attrs.m[k]
	if a == 0 {
		delete(m, full)
		if len(m) == 0 {
			delete(attrs.m, k)
		}
		return
	}
	if m == nil {
		if len(attrs.m) >= maxAttrSources { // forget somebody; which one hardly matters
			for old := range attrs.m {
				delete(attrs.m, old)
				break
			}
		}
		m = map[string]attr{}
		attrs.m[k] = m
	}
	if _, ok := m[full]; ok || len(m) < maxAttrFiles {
		m[full] = a
	}
}

// Protected reports whether chattr has made a file one that may not be written (appending is allowed when app is set
// and the attribute is only +a). Redirections and SFTP should ask before they write.
func Protected(s *shell.Sys, full string, app bool) bool {
	a := attrsOf(s, full)
	if a == 0 && attrsOf(s, path.Dir(full))&attrImmutable != 0 {
		_, err := s.FS.Stat(full)
		return err != nil
	}
	return a&attrImmutable != 0 || a&attrAppend != 0 && !app
}

// sealed reports whether chattr +i on the directory keeps new files out of it.
func sealed(p *shell.Proc, full string) bool {
	return attrsOf(p.Sys, path.Dir(full))&attrImmutable != 0
}

// mayUnlink says whether a file may be removed or renamed as far as attributes go.
func mayUnlink(p *shell.Proc, full string) error {
	const either = attrImmutable | attrAppend
	if attrsOf(p.Sys, path.Dir(full))&either != 0 || lattrs(p, full)&either != 0 {
		return &fs.PathError{Op: "remove", Path: full, Err: syscall.EPERM}
	}
	return nil
}

// lattrs is attrsOf without following a symlink at the end.
func lattrs(p *shell.Proc, full string) attr {
	if i, err := p.FS.Lstat(full); err != nil || i.Mode&fs.ModeSymlink != 0 {
		return 0
	}
	return attrsOf(p.Sys, full)
}

func init() {
	bin(chattr, "chattr")
	bin(lsattr, "lsattr")
}

func chattr(ctx context.Context, p *shell.Proc) int {
	var add, del attr
	var set *attr
	recurse, quiet := false, false
	var files []string
	bad := false
	for i, a := range p.Args {
		if len(a) < 2 || strings.IndexByte("+-=", a[0]) < 0 {
			files = p.Args[i:]
			break
		}
		var v attr
		for _, c := range a[1:] {
			switch n := strings.IndexRune(attrNames, c); {
			case a[0] == '-' && c == 'R':
				recurse = true
			case a[0] == '-' && c == 'V':
			case a[0] == '-' && c == 'f':
				quiet = true
			case n >= 0:
				v |= 1 << n
			default:
				bad = true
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
	if bad || len(files) == 0 {
		warn(p, "Usage: %s [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...", p.Name)
		return 1
	}
	status := 0
	apply := func(full, name string) {
		if p.User.UID != 0 {
			if !quiet {
				warn(p, "chattr: Operation not permitted while setting flags on %s", name)
			}
			status = 1
			return
		}
		v := attrsOf(p.Sys, full)
		if set != nil {
			v = *set
		}
		setAttrs(p.Sys, full, (v|add)&^del&^(1<<strings.IndexByte(attrNames, 'e')))
	}
	for _, f := range files {
		full, err := p.FS.Resolve(p.Path(f))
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

func lsattr(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "R V a d l p v", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	show := func(full, name string) {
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
	status := 0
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
		i, err := p.FS.Stat(p.Path(n))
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

// walk visits a tree, parents first, in name order, until f returns false for a directory (which skips it) or the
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
		l, _ := fsys.ReadDir(i.Path)
		for _, k := range l {
			if !visit(k, depth+1) {
				return false
			}
		}
		return true
	}
	return visit(i, 0)
}

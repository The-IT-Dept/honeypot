package core

import (
	"context"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(func(ctx context.Context, p *shell.Proc) int { return owner(ctx, p, false) }, "chown")
	bin(func(ctx context.Context, p *shell.Proc) int { return owner(ctx, p, true) }, "chgrp")
}

// owners is a user and a group as USER:GROUP gives them. An ID of -1 leaves what there is, and the names are as written.
type owners struct {
	uid, gid    int
	user, group string
}

func (w owners) String() string {
	if w.gid < 0 && w.group == "" {
		return w.user
	}
	return w.user + ":" + w.group
}

// parseOwners reads USER[:[GROUP]].
func parseOwners(p *shell.Proc, spec string) (w owners, bad string) {
	w = owners{uid: -1, gid: -1}
	u, g, has := strings.Cut(spec, ":")
	if !has && strings.Contains(spec, ".") && lookupID(p, "/etc/passwd", spec) < 0 {
		if a, b, _ := strings.Cut(spec, "."); (a == "" || lookupID(p, "/etc/passwd", a) >= 0) && (b == "" || lookupID(p, "/etc/group", b) >= 0) {
			errf(p, "warning: '.' should be ':': %s", curly(spec))
			u, g, has = a, b, true
		}
	}
	if u != "" {
		if w.uid = lookupID(p, "/etc/passwd", u); w.uid < 0 {
			return w, "user"
		}
		w.user = u
		if has && g == "" {
			for _, l := range colonFile(p, "/etc/passwd") {
				if l[0] == u {
					w.gid, _ = strconv.Atoi(field(l, 3))
					w.group = loadIDs(p).group(w.gid)
				}
			}
			if w.gid < 0 {
				return w, "spec"
			}
		}
	}
	if g != "" {
		if w.gid = lookupID(p, "/etc/group", g); w.gid < 0 {
			return w, "group"
		}
		w.group = g
	}
	return w, ""
}

func owner(ctx context.Context, p *shell.Proc, group bool) int {
	f, st := parse(p, "R,recursive v,verbose c,changes f,silent,quiet h,no-dereference H L P ,dereference ,reference: ,from: ,preserve-root ,no-preserve-root", 1)
	if f == nil {
		return st
	}
	invalid := func(bad, spec string) int { return errf(p, "invalid %s: %s", bad, curly(spec)) }
	from := owners{uid: -1, gid: -1}
	if s := f.get("from", ""); s != "" {
		bad := ""
		if from, bad = parseOwners(p, s); bad != "" {
			return invalid(bad, s)
		}
	}
	names := loadIDs(p)
	var to owners
	files := f.args
	if ref := f.get("reference", ""); f.has("reference") {
		if !operands(p, f, 1, -1) {
			return 1
		}
		i, err := p.FS.Stat(loc(p, ref))
		if err != nil {
			return errf(p, "failed to get attributes of %s: %s", quote(ref), errno(err))
		}
		to = owners{-1, i.GID, "", names.group(i.GID)}
		if !group {
			to.uid, to.user = i.UID, names.user(i.UID)
		}
	} else {
		if !operands(p, f, 2, -1) {
			return 1
		}
		spec, bad := files[0], ""
		files = files[1:]
		if group {
			to = owners{-1, lookupID(p, "/etc/group", spec), "", spec}
			if spec == "" {
				to.gid = -1
			} else if to.gid < 0 {
				bad = "group"
			}
		} else {
			to, bad = parseOwners(p, spec)
		}
		if bad != "" {
			return invalid(bad, spec)
		}
	}
	what := "ownership"
	if group {
		what = "group"
	}
	status, left := 0, maxWalk
	set := func(i vfs.Info, name string) {
		if from.uid >= 0 && from.uid != i.UID || from.gid >= 0 && from.gid != i.GID {
			return
		}
		was := owners{i.UID, i.GID, names.user(i.UID), names.group(i.GID)}
		if to.uid < 0 && to.gid < 0 {
			was.user = ""
		}
		if to.gid < 0 {
			was.gid, was.group = -1, ""
		}
		show := func(w owners) string {
			if group {
				return w.group
			}
			return w.String()
		}
		changed := to.uid >= 0 && to.uid != i.UID || to.gid >= 0 && to.gid != i.GID
		if changed {
			if err := p.FS.Lchown(i.Path, to.uid, to.gid); err != nil {
				if status = 1; !f.has("f") {
					errf(p, "changing %s of %s: %s", what, quote(name), errno(err))
				}
				if f.has("v") {
					_, _ = fmt.Fprintf(p.Stdout, "failed to change %s of %s from %s to %s\n", what, quote(name), show(was), show(to))
				}
				return
			}
		}
		switch {
		case changed && f.has("v", "c"):
			_, _ = fmt.Fprintf(p.Stdout, "changed %s of %s from %s to %s\n", what, quote(name), show(was), show(to))
		case f.has("v"):
			_, _ = fmt.Fprintf(p.Stdout, "%s of %s retained as %s\n", what, quote(name), show(was))
		}
	}
	var visit func(i vfs.Info, name string, depth int)
	visit = func(i vfs.Info, name string, depth int) { // a directory comes after what is in it
		if left--; left < 0 || ctx.Err() != nil || depth > 256 {
			return
		}
		if f.has("R") && i.Mode.IsDir() {
			l, _ := listDir(p.FS, i.Path)
			for _, k := range l {
				if !pseudo(k.Path) {
					visit(k, strings.TrimSuffix(name, "/")+"/"+k.Name, depth+1)
				}
			}
		}
		set(i, name)
	}
	for _, n := range files {
		i, err := p.FS.Lstat(loc(p, n))
		if err != nil {
			if status = 1; !f.has("f") {
				errf(p, "cannot access %s: %s", quote(n), errno(err))
			}
			continue
		}
		if i.Mode&fs.ModeSymlink != 0 && !f.has("h") && (!f.has("R") || f.has("H", "L", "dereference")) {
			if i, err = p.FS.Stat(loc(p, n)); err != nil {
				if status = 1; !f.has("f") {
					errf(p, "cannot dereference %s: %s", quote(n), errno(err))
				}
				continue
			}
		}
		visit(i, n, 0)
	}
	return status
}

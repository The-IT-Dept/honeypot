package core

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(ln, "ln")
	bin(mkdir, "mkdir")
	bin(install, "install")
}

func ln(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "s,symbolic f,force n,no-dereference i,interactive b ,backup? v,verbose r,relative t:,target-directory T,no-target-directory L,logical P,physical S:,suffix d F,directory", 1)
	if f == nil {
		return st
	}
	back, ok := backupsOf(p, f)
	if !ok {
		return 1
	}
	if f.has("r") && !f.has("s") {
		return errf(p, "cannot do --relative without --symbolic")
	}
	if len(f.args) == 1 && !f.has("t", "T") {
		f.args = append(f.args, ".")
	}
	if t := f.get("t", ""); f.has("t") && !isDir(p, t) && len(f.args) > 0 {
		return errf(p, "failed to access %s: %s", quote(t), missing(p, t, "Not a directory"))
	}
	if f.has("n") && len(f.args) == 2 && !f.has("t") {
		if i, err := p.FS.Lstat(loc(p, f.args[1])); err == nil && i.Mode&fs.ModeSymlink != 0 {
			f.seq = append(f.seq, opt{"T", ""})
		}
	}
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	status, how := 0, f.last("f", "i")
	made := map[string]bool{}
	kind, arrow := "hard link", "=>"
	if f.has("s") {
		kind, arrow = "symbolic link", "->"
	}
	for _, s := range srcs {
		d := into(dest, s, dir)
		to, from := loc(p, d), loc(p, s)
		if !f.has("s") {
			i, err := p.FS.Lstat(from)
			if err == nil && f.has("L") {
				i, err = p.FS.Stat(from)
			}
			switch {
			case err != nil:
				status = errf(p, "failed to access %s: %s", quote(s), errno(err))
				continue
			case i.Mode.IsDir() && f.has("d", "F"):
				status = errf(p, "failed to create hard link %s => %s: Operation not permitted", quote(d), quote(s))
				continue
			case i.Mode.IsDir():
				status = errf(p, "%s: hard link not allowed for directory", quoteName(s))
				continue
			}
			from = i.Path
		}
		backup := ""
		old, oldErr := p.FS.Lstat(to)
		var err error
		if oldErr == nil && (how != "" || back.on) {
			i, sErr := p.FS.Lstat(from)
			switch {
			case old.Mode.IsDir():
				status = errf(p, "%s: cannot overwrite directory", quoteName(d))
				continue
			case made[to]:
				status = errf(p, "will not overwrite just-created %s with %s", quote(d), quote(s))
				continue
			case sErr == nil && i.Path == old.Path:
				status = errf(p, "%s and %s are the same file", quote(s), quote(d))
				continue
			case how == "i" && !confirm(p, "replace %s? ", quote(d)):
				status = 1
				continue
			}
			if back.on {
				backup, err = back.keep(p, d, to)
			} else {
				err = p.FS.Remove(to)
			}
			if err != nil {
				status = errf(p, "cannot %s %s: %s", map[bool]string{true: "backup", false: "remove"}[back.on], quote(d), errno(err))
				continue
			}
			oldErr = syscall.ENOENT
		}
		switch {
		case s == "" && f.has("s"), s == "/" && dir:
			err = syscall.ENOENT
		case oldErr == nil:
			err = syscall.EEXIST
		case strings.HasSuffix(d, "/") && d != "/":
			err = syscall.ENOENT
		case f.has("s"):
			t := s
			if f.has("r") {
				real, err := canonical(p, from, "m")
				if err != nil {
					real = from
				}
				t = relPath(path.Dir(to), real)
			}
			err = p.FS.Symlink(t, to)
		case vfs.Mount(from) != vfs.Mount(to):
			err = syscall.EXDEV
		default:
			err = p.FS.Link(from, to)
		}
		if err != nil {
			more := ""
			if s == "" || !f.has("s") && !errors.Is(err, syscall.EEXIST) {
				more = " " + arrow + " " + quote(s)
			}
			status = errf(p, "failed to create %s %s%s: %s", kind, quote(d), more, errno(err))
			continue
		}
		made[to] = true
		noteWrite(p, to)
		if f.has("v") {
			if backup != "" {
				backup = quote(backup) + " ~ "
			}
			_, _ = fmt.Fprintf(p.Stdout, "%s%s %s %s\n", backup, quote(d), arrow, quote(s))
		}
	}
	return status
}

// relPath is target as seen from dir.
func relPath(dir, target string) string {
	if dir == target {
		return "."
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '/' })
	}
	a, b := split(dir), split(target)
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	s := strings.Repeat("../", len(a)-i) + strings.Join(b[i:], "/")
	return strings.TrimSuffix(s, "/")
}

// ancestors makes the directories above name which are missing, calling made with each as the name has it. It returns the name
// it failed at.
func ancestors(p *shell.Proc, name string, made func(string)) (string, error) {
	end := strings.TrimRight(name, "/")
	for i := 1; i < len(end); i++ {
		if end[i] != '/' || end[i-1] == '/' {
			continue
		}
		up := end[:i]
		if i, err := p.FS.Stat(loc(p, up)); err == nil {
			if !i.Mode.IsDir() {
				return up, syscall.ENOTDIR
			}
			continue
		}
		mode := 0o777&^umask(p) | 0o300 // its owner can always use it
		if err := p.FS.Mkdir(loc(p, up), mode); err != nil {
			return up, err
		}
		made(up)
	}
	return "", nil
}

func mkdir(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "m:,mode p,parents v,verbose Z ,context?", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	mode := 0o777 &^ umask(p)
	if f.has("m") {
		v, ok := parseMode(f.get("m", ""), 0o777&^uint32(umask(p)), true, umask(p))
		if !ok {
			return errf(p, "invalid mode %s", curly(f.get("m", "")))
		}
		mode = fromOctal(v)
	}
	say := func(name string) {
		if f.has("v") {
			_, _ = fmt.Fprintf(p.Stdout, "%s: created directory %s\n", p.Name, quote(name))
		}
	}
	status := 0
	for _, d := range f.args {
		if f.has("p") && d != "" {
			if at, err := ancestors(p, d, say); err != nil {
				status = errf(p, "cannot create directory %s: %s", curly(at), errno(err))
				continue
			}
			if isDir(p, d) {
				continue
			}
		}
		full := loc(p, d)
		if d != "" {
			full = p.Path(d)
		}
		if err := p.FS.Mkdir(full, mode); err != nil {
			status = errf(p, "cannot create directory %s: %s", curly(d), errno(err))
			continue
		}
		if mode&^fs.ModePerm != 0 {
			_ = p.FS.Chmod(full, mode)
		}
		say(d)
	}
	return status
}

func install(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b ,backup? c C,compare d,directory D g:,group m:,mode o:,owner p,preserve-timestamps s,strip ,strip-program: S:,suffix t:,target-directory T,no-target-directory v,verbose Z ,context? ,debug", 1)
	if f == nil {
		return st
	}
	back, ok := backupsOf(p, f)
	if !ok {
		return 1
	}
	if f.has("t") && !f.has("D", "d") && len(f.args) > 0 {
		if t := f.get("t", ""); !isDir(p, t) {
			return errf(p, "failed to access %s: %s", quote(t), missing(p, t, "Not a directory"))
		}
	}
	mode, ok := parseMode(f.get("m", "755"), 0, false)
	if !ok {
		return errf(p, "invalid mode %s", curly(f.get("m", "")))
	}
	uid, gid := -1, -1
	if o := f.get("o", ""); f.has("o") {
		if uid = lookupID(p, "/etc/passwd", o); uid < 0 {
			return errf(p, "invalid user %s", quote(o))
		}
	}
	if g := f.get("g", ""); f.has("g") {
		if gid = lookupID(p, "/etc/group", g); gid < 0 {
			return errf(p, "invalid group %s", quote(g))
		}
	}
	finish := func(full string) error {
		if uid >= 0 || gid >= 0 {
			if err := p.FS.Chown(full, uid, gid); err != nil {
				return err
			}
		}
		return p.FS.Chmod(full, fromOctal(mode))
	}
	say := func(name string) {
		if f.has("v") {
			_, _ = fmt.Fprintf(p.Stdout, "%s: creating directory %s\n", p.Name, quote(name))
		}
	}
	status := 0
	if f.has("d") {
		if len(f.args) == 0 {
			errf(p, "missing file operand")
			return mistake(p, 1)
		}
		for _, d := range f.args {
			at, err := ancestors(p, d, say)
			if err == nil {
				if at = d; !isDir(p, d) {
					if err = p.FS.Mkdir(loc(p, d), 0o755); err == nil {
						say(d)
					}
				}
			}
			if err != nil {
				status = errf(p, "cannot create directory %s: %s", curly(at), errno(err))
				continue
			}
			if err := finish(loc(p, d)); err != nil {
				status = errf(p, "cannot change owner and permissions of %s: %s", quote(d), errno(err))
			}
		}
		return status
	}
	if f.has("D") && len(f.args) > 0 {
		d := ""
		if f.has("t") {
			d = strings.TrimRight(f.get("t", ""), "/") + "/x"
		} else if len(f.args) == 2 {
			d = f.args[1]
		}
		if at, err := ancestors(p, d, say); err != nil {
			return errf(p, "cannot create directory %s: %s", curly(at), errno(err))
		}
	}
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	for _, s := range srcs {
		i, err := p.FS.Stat(loc(p, s))
		if err != nil {
			status = errf(p, "cannot stat %s: %s", quote(s), errno(err))
			continue
		}
		if i.Mode.IsDir() {
			status = errf(p, "omitting directory %s", quote(s))
			continue
		}
		d, backup := into(dest, s, dir), ""
		to := loc(p, d)
		if old, err := p.FS.Lstat(to); err == nil {
			switch {
			case old.Mode.IsDir():
				status = errf(p, "cannot overwrite directory %s with non-directory", quote(d))
				continue
			case old.Path == i.Path:
				status = errf(p, "%s and %s are the same file", quote(s), quote(d))
				continue
			}
			if f.has("C") && old.Mode.IsRegular() && octal(old.Mode) == mode && (uid < 0 || uid == old.UID) && (gid < 0 || gid == old.GID) {
				a, _ := p.FS.ReadFile(i.Path)
				if b, err := p.FS.ReadFile(old.Path); err == nil && string(a) == string(b) {
					continue
				}
			}
			if back.on {
				backup, err = back.keep(p, d, to)
			} else if err = p.FS.Remove(to); err == nil && f.has("v") { // it replaces a file rather than writing into it
				_, _ = fmt.Fprintf(p.Stdout, "removed %s\n", quote(d))
			}
			if err != nil {
				status = errf(p, "cannot remove %s: %s", quote(d), errno(err))
				continue
			}
		}
		if err := copyFile(ctx, p, s, d, i); err != nil {
			status = errf(p, "cannot create regular file %s: %s", quote(d), errno(err))
			continue
		}
		if f.has("v") {
			if backup != "" {
				backup = " (backup: " + quote(backup) + ")"
			}
			_, _ = fmt.Fprintf(p.Stdout, "%s -> %s%s\n", quote(s), quote(d), backup)
		}
		if b, _ := p.FS.ReadFile(to); f.has("s") && !strings.HasPrefix(string(b), "\x7fELF") {
			_, _ = fmt.Fprintf(p.Stderr, "strip: %s: file format not recognized\n", d)
			status = errf(p, "strip process terminated abnormally")
			_ = p.FS.Remove(to)
			continue
		}
		if f.has("p") {
			_ = p.FS.SetTimes(to, i.ATime.Time(), i.MTime, true)
		}
		if err := finish(to); err != nil {
			status = errf(p, "cannot change ownership of %s: %s", quote(d), errno(err))
		}
	}
	return status
}

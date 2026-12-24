package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(touch, "touch")
	bin(chmod, "chmod")
	bin(readlink, "readlink")
	bin(realpath, "realpath")
	bin(basename, "basename")
	bin(dirname, "dirname")
	bin(mktemp, "mktemp")
	bin(truncate, "truncate")
	bin(syncCmd, "sync")
}

// describe names a file's type as rm and stat do.
func describe(i vfs.Info) string {
	switch m := i.Mode; {
	case m.IsDir():
		return "directory"
	case m&fs.ModeSymlink != 0:
		return "symbolic link"
	case m&fs.ModeCharDevice != 0:
		return "character special file"
	case m&fs.ModeDevice != 0:
		return "block special file"
	case m&fs.ModeNamedPipe != 0:
		return "fifo"
	case m&fs.ModeSocket != 0:
		return "socket"
	case i.Len() == 0:
		return "regular empty file"
	}
	return "regular file"
}

func touch(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "a c,no-create d:,date f h,no-dereference m r:,reference t: ,time:", 1)
	if f == nil {
		return st
	}
	at := p.Now()
	if v := f.get("d", ""); v != "" {
		t, ok := parseDate(v, now(p))
		if !ok {
			return errf(p, "invalid date format %s", curly(v))
		}
		at = t
	}
	if v := f.get("t", ""); v != "" {
		t, ok := parseStamp(v, now(p))
		if !ok {
			return errf(p, "invalid date format %s", curly(v))
		}
		at = t
	}
	if v := f.get("r", ""); v != "" {
		i, err := p.FS.Stat(loc(p, v))
		if err != nil {
			return errf(p, "failed to get attributes of %s: %s", quote(v), errno(err))
		}
		at = i.MTime
	}
	if len(f.args) == 0 {
		errf(p, "missing file operand")
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	when, ok := choice(p, f, "time", "--time", "atime,access,use mtime,modify")
	if !ok {
		return 1
	}
	status := 0
	for _, n := range f.args {
		full := loc(p, n)
		var err error
		if f.has("h") {
			if _, err = p.FS.Lstat(full); err != nil {
				if !f.has("c") {
					status = errf(p, "setting times of %s: %s", quote(n), errno(err))
				}
				continue
			}
		} else if !exists(p, n) {
			if f.has("c") {
				continue
			}
			err = save(p, n, nil, umasked, false)
		}
		if err == nil {
			atime, mtime := at, at
			switch a, m := f.has("a") || when == "atime", f.has("m") || when == "mtime"; {
			case a && !m:
				mtime = time.Time{}
			case m && !a:
				atime = time.Time{}
			}
			err = p.FS.SetTimes(full, atime, mtime, !f.has("h"))
		}
		if err != nil {
			status = errf(p, "cannot touch %s: %s", quote(n), errno(err))
		}
	}
	return status
}

// parseMode applies a mode, octal or symbolic, to an old one.
func parseMode(s string, old uint32, dir bool, umask ...fs.FileMode) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	if s[0] >= '0' && s[0] <= '7' {
		v, err := strconv.ParseUint(s, 8, 32)
		return uint32(v), err == nil && v <= 0o7777
	}
	m := old
	for _, part := range strings.Split(s, ",") {
		i := 0
		var who uint32
		for ; i < len(part) && strings.IndexByte("ugoa", part[i]) >= 0; i++ {
			who |= map[byte]uint32{'u': 0o4700, 'g': 0o2070, 'o': 0o1007, 'a': 0o7777}[part[i]]
		}
		mask := uint32(0)
		if who == 0 {
			if who, mask = 0o7777, 0o022; len(umask) > 0 {
				mask = uint32(umask[0])
			}
		}
		if i == len(part) {
			return 0, false
		}
		for i < len(part) {
			op := part[i]
			if op != '+' && op != '-' && op != '=' {
				return 0, false
			}
			var bits uint32
			for i++; i < len(part) && part[i] != '+' && part[i] != '-' && part[i] != '='; i++ {
				switch part[i] {
				case 'r':
					bits |= 0o444
				case 'w':
					bits |= 0o222
				case 'x':
					bits |= 0o111
				case 'X':
					if dir || m&0o111 != 0 {
						bits |= 0o111
					}
				case 's':
					bits |= 0o6000
				case 't':
					bits |= 0o1000
				case 'u':
					bits |= m >> 6 & 7 * 0o111
				case 'g':
					bits |= m >> 3 & 7 * 0o111
				case 'o':
					bits |= m & 7 * 0o111
				default:
					return 0, false
				}
			}
			bits &= who &^ mask
			switch op {
			case '+':
				m |= bits
			case '-':
				m &^= bits
			case '=':
				keep := ^who
				if dir {
					keep |= 0o6000
				}
				m = m&keep | bits
			}
		}
	}
	return m, true
}

func chmod(ctx context.Context, p *shell.Proc) int {
	// A mode may begin with '-': chmod -x file.
	args := append([]string(nil), p.Args...)
	mode, given := "", false
	for i, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "rwxXstugoa,+=-01234567") == "" {
			mode, given = a, true
			args = append(args[:i], args[i+1:]...)
			break
		}
	}
	f, st := parseArgs(p, "R,recursive v,verbose c,changes f,silent,quiet ,reference: ,preserve-root ,no-preserve-root", 1, args)
	if f == nil {
		return st
	}
	ref := f.get("reference", "")
	files := f.args
	if mode == "" && ref == "" {
		if len(files) == 0 {
			operands(p, f, 1, -1)
			return 1
		}
		mode, files = files[0], files[1:]
	}
	if len(files) == 0 {
		errf(p, "missing operand after %s", curly(mode))
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	if ref != "" {
		i, err := p.FS.Stat(loc(p, ref))
		if err != nil {
			return errf(p, "failed to get attributes of %s: %s", quote(ref), errno(err))
		}
		mode = strconv.FormatUint(uint64(octal(i.Mode)), 8)
	}
	if _, ok := parseMode(mode, 0, false); !ok {
		errf(p, "invalid mode: %s", curly(mode))
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	status, mask := 0, umask(p)
	set := func(i vfs.Info, name string) {
		m, _ := parseMode(mode, octal(i.Mode), i.Mode.IsDir(), mask)
		if mode[0] == '-' && given { // the umask had a say in what -rwx means, which is told
			if want, _ := parseMode("a"+mode, octal(i.Mode), i.Mode.IsDir()); m&^want != 0 {
				defer func() {
					status = errf(p, "%s: new permissions are %s, not %s", quoteName(name), modeString(fromOctal(m))[1:], modeString(fromOctal(want))[1:])
				}()
			}
		}
		if i.Mode.IsDir() && mode[0] >= '0' && mode[0] <= '7' && len(mode) < 5 {
			m |= octal(i.Mode) & 0o6000
		}
		was := octal(i.Mode)
		var err error
		if m != was || p.User.UID != 0 {
			err = p.FS.Chmod(i.Path, fromOctal(m))
		}
		if err != nil {
			status = 1
			if !f.has("f") {
				errf(p, "changing permissions of %s: %s", quote(name), errno(err))
			}
			return
		}
		show := func(m uint32) string { return fmt.Sprintf("%04o (%s)", m, modeString(fromOctal(m))[1:]) }
		switch {
		case m != was && f.has("v", "c"):
			_, _ = fmt.Fprintf(p.Stdout, "mode of %s changed from %s to %s\n", quote(name), show(was), show(m))
		case f.has("v"):
			_, _ = fmt.Fprintf(p.Stdout, "mode of %s retained as %s\n", quote(name), show(m))
		}
	}
	forEach(ctx, p, files, f.has("R"), func(i vfs.Info, name string, err error) {
		if err != nil {
			status = 1
			if _, e := p.FS.Lstat(loc(p, name)); f.has("f") {
			} else if e == nil {
				errf(p, "cannot operate on dangling symlink %s", quote(name))
			} else {
				errf(p, "cannot access %s: %s", quote(name), errno(err))
			}
			if f.has("v") {
				_, _ = fmt.Fprintf(p.Stdout, "%s could not be accessed\n", quote(name))
			}
			return
		}
		set(i, name)
	})
	return status
}

// forEach calls f for each file, and for everything under the directories when rec is set. Links found on the way
// down are left alone.
func forEach(ctx context.Context, p *shell.Proc, names []string, rec bool, f func(i vfs.Info, name string, err error)) {
	for _, n := range names {
		i, err := p.FS.Stat(loc(p, n))
		if err != nil || !rec || !i.Mode.IsDir() {
			f(i, n, err)
			continue
		}
		root := i.Path
		walk(ctx, p.FS, root, func(i vfs.Info, depth int) bool {
			if i.Mode&fs.ModeSymlink == 0 && (depth == 0 || !pseudo(i.Path)) {
				f(i, strings.TrimSuffix(n, "/")+strings.TrimPrefix(i.Path, root), nil)
			}
			return true
		})
	}
}

// lookupID finds a user or group by name or number, or returns -1.
func lookupID(p *shell.Proc, file, name string) int {
	for _, l := range colonFile(p, file) {
		if l[0] == name {
			if n, err := strconv.Atoi(field(l, 2)); err == nil {
				return n
			}
		}
	}
	if n, err := strconv.ParseUint(strings.TrimPrefix(name, "+"), 10, 32); err == nil && n < 1<<32-1 {
		return int(n)
	}
	if name == "root" {
		return 0
	}
	return -1
}

func readlink(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,canonicalize e,canonicalize-existing m,canonicalize-missing n,no-newline q,quiet s,silent v,verbose z,zero", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	status := 0
	o := stdout(p)
	defer o.flush()
	for _, n := range f.args {
		full := loc(p, n)
		var s string
		var err error
		switch {
		case full == "/proc/self/exe":
			s = selfExe(p)
		case full == "/proc/self/cwd":
			s = p.Dir
		case f.has("f", "e", "m"):
			mode := f.last("f", "e", "m")
			s, err = canonical(p, sought(p, n, mode), mode)
		default:
			var i vfs.Info
			if i, err = p.FS.Lstat(full); err == nil {
				if s = i.Target; i.Mode&fs.ModeSymlink == 0 {
					err = syscall.EINVAL
				}
			}
		}
		if err != nil {
			status = 1
			if f.has("v") {
				o.flush()
				errf(p, "%s: %s", quoteName(n), errno(err))
			}
			continue
		}
		switch o.s(s); {
		case f.has("n") && len(f.args) == 1:
		case f.has("z"):
			o.s("\x00")
		default:
			o.s("\n")
		}
	}
	return status
}

// sought is the path of an argument whose missing parts do not matter in mode "m", not even those before a "..".
func sought(p *shell.Proc, arg, mode string) string {
	full := loc(p, arg)
	if _, err := p.FS.Lstat(full); err != nil && mode == "m" && arg != "" {
		return p.Path(arg)
	}
	return full
}

// canonical follows every link. How much may be missing depends on mode: "f" the last component, "m" anything.
func canonical(p *shell.Proc, full, mode string) (string, error) {
	return canonicalAt(p, full, mode, 40)
}

func canonicalAt(p *shell.Proc, full, mode string, links int) (string, error) {
	s, err := p.FS.Resolve(full)
	if err == nil || mode == "e" || strings.HasSuffix(full, "\x00") {
		return s, err
	}
	dir := path.Dir(full)
	if dir == full || links <= 0 {
		return full, map[bool]error{true: err}[links <= 0]
	}
	if mode == "f" && !isDir(p, dir) {
		return "", err
	}
	up, uerr := canonicalAt(p, dir, mode, links)
	if uerr != nil {
		return "", uerr
	}
	last := path.Join(up, path.Base(full))
	if i, e := p.FS.Lstat(last); e == nil && i.Mode&fs.ModeSymlink != 0 { // it dangles: where it points is the answer
		return canonicalAt(p, vfs.Abs(up, i.Target), mode, links-1)
	}
	return last, nil
}

func realpath(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "e,canonicalize-existing m,canonicalize-missing L,logical P,physical q,quiet s,strip,no-symlinks z,zero ,relative-to: ,relative-base:", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	status := 0
	for _, n := range f.args {
		mode := f.last("e", "m")
		if mode == "" {
			mode = "f"
		}
		var s string
		var err error
		if f.has("s") && n != "" {
			s = p.Path(n)
		} else {
			s, err = canonical(p, sought(p, n, mode), mode)
		}
		if err != nil {
			if status = 1; !f.has("q") {
				errf(p, "%s: %s", quoteName(n), errno(err))
			}
			continue
		}
		if r := f.get("relative-to", ""); r != "" {
			s = relPath(loc(p, r), s)
		}
		_, _ = io.WriteString(p.Stdout, s+map[bool]string{true: "\x00", false: "\n"}[f.has("z")])
	}
	return status
}

func basename(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "+a,multiple s:,suffix z,zero", 1)
	if f == nil {
		return st
	}
	many := f.has("a", "s")
	if !operands(p, f, 1, map[bool]int{true: -1, false: 2}[many]) {
		return 1
	}
	suffix, names := f.get("s", ""), f.args
	if !many && len(names) == 2 {
		suffix, names = names[1], names[:1]
	}
	o := stdout(p)
	defer o.flush()
	for _, n := range names {
		b := path.Base(n)
		if n == "" {
			b = ""
		}
		if b != suffix {
			b = strings.TrimSuffix(b, suffix)
		}
		o.s(b, "\n")
	}
	return 0
}

func dirname(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "+z,zero", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	o := stdout(p)
	defer o.flush()
	for _, n := range f.args {
		s := strings.TrimRight(n, "/")
		switch i := strings.LastIndexByte(s, '/'); {
		case s == "" && n != "":
			s = "/"
		case i < 0:
			s = "."
		default:
			if s = strings.TrimRight(s[:i], "/"); s == "" {
				s = "/"
			}
		}
		o.s(s, "\n")
	}
	return 0
}

func randomName(n int) string {
	const c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = c[rand.IntN(len(c))] //nolint:gosec // a pretend file's name
	}
	return string(b)
}

func mktemp(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d,directory u,dry-run q,quiet p: ,tmpdir? t ,suffix:", 1)
	if f == nil {
		return st
	}
	args := f.args
	dir := p.Getenv("TMPDIR")
	if k := f.last("p", "tmpdir"); k != "" {
		dir = or(f.get(k, ""), dir)
	}
	if dir == "" {
		dir = "/tmp"
	}
	if len(args) > 1 {
		errf(p, "too many templates")
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	bad := func(format string, a ...any) int {
		if f.has("q") {
			return 1
		}
		return errf(p, format, a...)
	}
	t := dir + "/tmp.XXXXXXXXXX"
	if isBusybox(ctx) {
		t = dir + "/tmp.XXXXXX"
	}
	suffix := f.get("suffix", "")
	if len(args) == 1 {
		t = args[0]
		if f.has("suffix") && !strings.HasSuffix(t, "X") {
			return bad("with --suffix, template %s must end in X", curly(t))
		}
	}
	end := strings.LastIndexByte(t, 'X') + 1
	n := 0
	for n < end && t[end-1-n] == 'X' {
		n++
	}
	if suffix == "" {
		suffix = t[end:]
	}
	switch {
	case strings.Contains(suffix, "/"):
		return bad("invalid suffix %s, contains directory separator", curly(suffix))
	case n < 3:
		return bad("too few X's in template %s", curly(t))
	}
	if len(args) == 1 && f.has("t", "p", "tmpdir") {
		switch {
		case f.has("t") && strings.Contains(t, "/"):
			return bad("invalid template, %s, contains directory separator", curly(t))
		case t[0] == '/':
			return bad("invalid template, %s; with --tmpdir, it may not be absolute", curly(t))
		}
		if !strings.HasSuffix(dir, "/") {
			dir += "/"
		}
		t, end = dir+t, len(dir)+end
	}
	name := t[:end-n] + randomName(min(n, 64)) + suffix
	if !f.has("u") {
		var err error
		if f.has("d") {
			err = p.FS.Mkdir(loc(p, name), 0o700)
		} else {
			err = save(p, name, nil, 0o600, false)
		}
		if err != nil {
			kind := "file"
			if f.has("d") {
				kind = "directory"
			}
			if !f.has("q") {
				errf(p, "failed to create %s via template %s: %s", kind, curly(t), errno(err))
			}
			return 1
		}
	}
	_, _ = io.WriteString(p.Stdout, name+"\n")
	return 0
}

func truncate(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "s:,size c,no-create o,io-blocks r:,reference", 1)
	if f == nil {
		return st
	}
	v, ref := f.get("s", ""), f.get("r", "")
	full, op := v, byte(0)
	if v = strings.TrimLeft(v, " \t"); v != "" && strings.IndexByte("+-<>/%", v[0]) >= 0 {
		op, v = v[0], strings.TrimLeft(v[1:], " \t")
	}
	n, ok := size(v)
	switch {
	case f.has("s") && !ok:
		return errf(p, "Invalid number: %s", curly(v))
	case f.has("s") && n == math.MaxInt64:
		return errf(p, "Invalid number: %s: Value too large for defined data type", curly(full))
	case n == 0 && (op == '/' || op == '%'):
		return errf(p, "division by zero")
	}
	for _, c := range []struct {
		bad bool
		why string
	}{{!f.has("s", "r"), "you must specify either " + curly("--size") + " or " + curly("--reference")}, {f.has("r") && f.has("s") && op == 0, "you must specify a relative " + curly("--size") + " with " + curly("--reference")},
		{f.has("o") && !f.has("s"), curly("--io-blocks") + " was specified but " + curly("--size") + " was not"}, {len(f.args) == 0, "missing file operand"}} {
		if c.bad {
			errf(p, "%s", c.why)
			return mistake(p, 1)
		}
	}
	if f.has("o") {
		n = min(n, 1<<50) * 4096
	}
	base := int64(-1)
	if ref != "" {
		i, err := p.FS.Stat(loc(p, ref))
		if err != nil {
			return errf(p, "cannot stat %s: %s", quote(ref), errno(err))
		}
		if base = i.Len(); !f.has("s") {
			n = base
		}
	}
	status := 0
	for _, name := range f.args {
		var have int64
		i, err := p.FS.Stat(loc(p, name))
		if err == nil {
			if have = i.Len(); i.Mode.IsDir() {
				err = syscall.EISDIR
			}
		}
		if err != nil && (f.has("c") || !isNotExist(err)) {
			if !f.has("c") {
				status = errf(p, "cannot open %s for writing: %s", quote(name), errno(err))
			}
			continue
		}
		if base >= 0 {
			have = base
		}
		want := n
		switch op {
		case '+':
			want = have + min(n, 1<<62-have)
		case '-':
			want = have - n
		case '<':
			want = min(n, have)
		case '>':
			want = max(n, have)
		case '/':
			want = have / max(n, 1) * n
		case '%':
			want = (have + max(n, 1) - 1) / max(n, 1) * n
		}
		if err := p.FS.Truncate(loc(p, name), max(want, 0), false, 0o666&^umask(p)); err != nil {
			if isNotExist(err) || errors.Is(err, fs.ErrPermission) {
				status = errf(p, "cannot open %s for writing: %s", quote(name), errno(err))
			} else {
				status = errf(p, "failed to truncate %s at %d bytes: %s", quote(name), want, errno(err))
			}
		}
	}
	return status
}

func syncCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d,data f,file-system", 1)
	if f == nil {
		return st
	}
	p.Sleep(ctx, 15*time.Millisecond)
	for _, n := range f.args {
		if _, err := p.FS.Stat(loc(p, n)); err != nil {
			return errf(p, "error opening %s: %s", quote(n), errno(err))
		}
	}
	return 0
}

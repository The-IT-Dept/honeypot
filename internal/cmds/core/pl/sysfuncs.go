package pl

import (
	"errors"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

func truly(b bool) any { return boolean(b) }

// readInto is read and sysread: up to n bytes, put into a variable from a place on.
func (in *Interp) readInto(a []any, direct bool) any {
	f := in.fileOf(a[0])
	c, ok := a[1].(*cell)
	if f == nil || !ok || f.dir != "" {
		return nil
	}
	n := in.int(a[2])
	if n < 0 {
		in.die("Negative length")
	}
	n = min(n, maxText)
	var got string
	if direct && !f.mem {
		in.settle(false)
		b, err := in.os.Read(f.fd, int(n))
		if in.os.Ctx.Err() != nil {
			panic(gone{130})
		}
		if err != nil {
			in.errno(err)
			return nil
		}
		got, in.errn = string(b), 0
	} else {
		in.errn = 0
		for int64(len(f.buf)) < n && in.fill(f) {
		}
		got = f.take(int(min(n, int64(len(f.buf)))))
	}
	in.sized(len(got))
	old := ""
	if len(a) > 3 {
		at := in.int(a[3])
		if old = in.str(in.get(c)); at < 0 {
			at += int64(len(old))
		}
		if at < 0 {
			in.die("Offset outside string")
		}
		if at > int64(len(old)) {
			old += in.times("\x00", at-int64(len(old)))
		}
		old = old[:at]
	}
	in.sized(len(old) + len(got))
	in.set(c, old+got)
	return int64(len(got))
}

// place is where in the file the next byte comes from.
func (in *Interp) tell(f *file) int64 {
	in.flush(f)
	if f.mem {
		return 0
	}
	n, err := in.os.Seek(f.fd, 0, 1)
	if err != nil {
		in.errno(err)
		return -1
	}
	return n - int64(len(f.buf))
}

func (in *Interp) seek(f *file, to, whence int64) any {
	in.flush(f)
	if f.mem {
		if f.to != nil && whence == 0 {
			s := in.str(in.get(f.to))
			in.sized(len(s))
			f.buf = []byte(s[min(int64(len(s)), max(0, to)):])
		}
		return int64(1)
	}
	if whence == 1 {
		to -= int64(len(f.buf))
	}
	f.buf, f.eof = nil, false
	_, err := in.os.Seek(f.fd, to, int(whence))
	return in.ok(err)
}

func (in *Interp) atEnd(v any, all bool) any {
	var g *glob
	if v != nil {
		g = in.handleOf(v, false)
	} else if g = in.read; g == nil || all {
		g = in.argv
		if g.io == nil || g.io.closed {
			in.argvOpen()
			if len(in.argv.array().l) == 0 {
				return int64(1)
			}
			s, ok := in.nextArg()
			if !ok {
				return int64(1)
			}
			g.io.buf = append([]byte(s), g.io.buf...)
			g.io.lines--
		}
	}
	if g == nil || g.io == nil || g.io.closed || !g.io.r {
		return int64(1)
	}
	was := in.errn
	end := len(g.io.buf) == 0 && !in.fill(g.io)
	in.errn = was
	return truly(end)
}

func (in *Interp) openCall(a []any) any {
	g := in.handleOf(a[0], true)
	if g == nil {
		in.errn = 22
		return nil
	}
	ok := false
	in.forked = 0
	switch len(a) {
	case 1:
		ok = in.openText(g, in.str(in.get(g.scalar())))
	case 2:
		ok = in.openText(g, in.str(a[1]))
	default:
		ok = in.open(g, in.str(a[1]), a[2:])
	}
	if !ok {
		return nil
	}
	if in.forked > 0 {
		return int64(in.forked)
	}
	return int64(1)
}

func (in *Interp) dirOf(v any) *file {
	if f := in.fileOf(v); f != nil && f.dir != "" {
		return f
	}
	in.errn = 9
	return nil
}

func (in *Interp) opendir(a []any) any {
	g := in.handleOf(a[0], true)
	name := in.os.Path(in.str(a[1]))
	i, err := in.os.FS().Stat(name)
	if err == nil && !i.Mode.IsDir() {
		err = syscall.ENOTDIR
	}
	if err != nil || g == nil {
		return in.ok(err)
	}
	l, err := in.os.FS().ReadDir(name)
	if err != nil {
		return in.ok(err)
	}
	in.charge(24*len(l) + 200)
	f := &file{fd: -1, dir: i.Path, names: []string{".", ".."}}
	for _, x := range l {
		f.names = append(f.names, x.Name)
	}
	if g.io != nil && !g.io.closed && g.io.dir == "" { // one name for a file and a directory
		in.close(g.io)
	}
	g.io = f
	return int64(1)
}

func fileFuncs() map[string]*builtin {
	handle := func(f func(in *Interp, f *file, a []any) any) func(*Interp, []any, byte) any {
		return func(in *Interp, a []any, _ byte) any {
			x := in.fileOf(a[0])
			if x == nil {
				return nil
			}
			return f(in, x, a)
		}
	}
	dir := func(f func(in *Interp, f *file, a []any, want byte) any) func(*Interp, []any, byte) any {
		return func(in *Interp, a []any, want byte) any {
			x := in.dirOf(a[0])
			if x == nil {
				return nil
			}
			return f(in, x, a, want)
		}
	}
	pairs := func(f func(in *Interp, from, to string) error) func(*Interp, []any, byte) any {
		return func(in *Interp, a []any, _ byte) any { return in.ok(f(in, in.str(a[0]), in.os.Path(in.str(a[1])))) }
	}
	return map[string]*builtin{
		"open": {spec: "F;SL", f: func(in *Interp, a []any, _ byte) any { return in.openCall(a) }},
		"close": {spec: ";F", f: func(in *Interp, a []any, _ byte) any {
			g := in.out
			if len(a) > 0 {
				g = in.handleOf(a[0], false)
			}
			if g == nil || g.io == nil {
				in.errn = 9
				return ""
			}
			return truly(in.close(g.io))
		}},
		"binmode": {spec: "F;S", f: handle(func(in *Interp, f *file, a []any) any {
			f.crlf = strings.Contains(in.str(arg(a, 1)), "crlf")
			return int64(1)
		})},
		"fileno": {spec: "F", f: handle(func(_ *Interp, f *file, _ []any) any {
			if f.fd < 0 {
				return int64(-1)
			}
			return int64(f.fd)
		})},
		"eof": {spec: ";F", f: func(in *Interp, a []any, _ byte) any { return in.atEnd(arg(a, 0), in.fname == "eof()") }},
		"tell": {spec: ";F", f: func(in *Interp, a []any, _ byte) any {
			g := in.read
			if len(a) > 0 {
				g = in.handleOf(a[0], false)
			}
			if g == nil || g.io == nil || g.io.closed {
				in.errn = 9
				return int64(-1)
			}
			return in.tell(g.io)
		}},
		"seek":    {spec: "FSS", f: handle(func(in *Interp, f *file, a []any) any { return in.seek(f, in.int(a[1]), in.int(a[2])) })},
		"sysseek": {spec: "FSS", f: handle(func(in *Interp, f *file, a []any) any { return in.seek(f, in.int(a[1]), in.int(a[2])) })},
		"read":    {spec: "FCS;S", f: func(in *Interp, a []any, _ byte) any { return in.readInto(a, false) }},
		"sysread": {spec: "FCS;S", f: func(in *Interp, a []any, _ byte) any { return in.readInto(a, true) }},
		"syswrite": {spec: "FS;SS", f: handle(func(in *Interp, f *file, a []any) any {
			s := in.str(a[1])
			if len(a) > 3 {
				s = s[min(max(in.int(a[3]), 0), int64(len(s))):]
			}
			if len(a) > 2 && in.plain(a[2]) != nil {
				s = s[:min(max(in.int(a[2]), 0), int64(len(s)))]
			}
			if f.to != nil {
				in.appendTo(f.to, s)
				return int64(len(s))
			}
			in.sized(len(s))
			if !in.send(f, []byte(s)) {
				return nil
			}
			in.errn = 0
			return int64(len(s))
		})},
		"getc": {spec: ";F", f: func(in *Interp, a []any, _ byte) any {
			g := in.glob("main::STDIN")
			if len(a) > 0 {
				g = in.handleOf(a[0], false)
			}
			if g == nil || g.io == nil || len(g.io.buf) == 0 && !in.fill(g.io) {
				in.errn = 9
				return nil
			}
			return g.io.take(1)
		}},
		"readline": {spec: "F", f: func(in *Interp, a []any, want byte) any {
			g := in.handleOf(a[0], false)
			if g == nil {
				return lst{}
			}
			in.read = g
			next := in.nextArg
			if g == in.argv {
				in.argvOpen()
			} else {
				f := in.fileOf(g)
				if f == nil {
					return lst{}
				}
				next = func() (string, bool) { return in.readLine(f) }
			}
			in.lines(next, want)
			return pushed{}
		}},
		"truncate": {spec: "FS", f: func(in *Interp, a []any, _ byte) any {
			if g := in.handleOf(a[0], false); g != nil && g.io != nil && !g.io.closed {
				in.flush(g.io)
				return in.ok(in.os.Truncate(g.io.fd, in.int(a[1])))
			}
			return in.ok(in.os.FS().Truncate(in.os.Path(in.str(a[0])), in.int(a[1]), true, 0o644))
		}},
		"flock": {spec: "FS", f: handle(func(in *Interp, f *file, a []any) any {
			op := in.int(a[1])
			in.flush(f)
			for {
				err := in.os.Flock(f.fd, op&2 != 0, op&8 != 0)
				if !errors.Is(err, syscall.EAGAIN) || op&4 != 0 {
					return in.ok(err)
				}
				if !in.os.Sleep(50 * time.Millisecond) {
					in.step(1024)
					return in.ok(syscall.EINTR)
				}
			}
		})},
		"sysopen": {spec: "FSS;S", f: func(in *Interp, a []any, _ byte) any {
			g := in.handleOf(a[0], true)
			perm := fs.FileMode(0o666)
			if len(a) > 3 {
				perm = in.perm(a[3])
			}
			return truly(g != nil && in.openFile(g, in.str(a[1]), int(in.int(a[2])), perm, false))
		}},
		"pipe": {spec: "FF", f: func(in *Interp, a []any, _ byte) any {
			in.name = ""
			r, w := in.handleOf(a[0], true), in.handleOf(a[1], true)
			x, y, err := in.os.Pipe()
			if err != nil || r == nil || w == nil {
				return in.ok(err)
			}
			in.attach(r, &file{fd: x, r: true})
			in.attach(w, &file{fd: y, w: true})
			return int64(1)
		}},
		"select": {spec: ";FCCS", special: selectCall, f: func(in *Interp, a []any, _ byte) any {
			if len(a) > 1 {
				return in.selectBits(a)
			}
			old := in.out
			if len(a) == 1 {
				if g := in.handleOf(a[0], true); g != nil {
					in.out = g
				}
			}
			if old.name != "" && old.name[0] != '$' {
				return old.full()
			}
			return old
		}},
		"ioctl": {spec: "FSS", f: handle(func(in *Interp, _ *file, _ []any) any { in.errn = 25; return nil })},
		"fcntl": {spec: "FSS", f: handle(func(in *Interp, f *file, a []any) any {
			switch in.int(a[1]) {
			case 1:
				return int64(map[bool]int{true: 0, false: 1}[in.os.Kept(f.fd)])
			case 2:
				in.os.Keep(f.fd, in.int(a[2])&1 == 0)
			case 3:
				x, err := in.os.File(f.fd)
				if err != nil {
					return in.ok(err)
				}
				return "0 but true"[:map[bool]int{true: 10, false: 0}[x.Mode() == 0]] + map[bool]string{true: "", false: strconv.Itoa(x.Mode())}[x.Mode() == 0]
			case 4:
				_ = in.os.Block(f.fd, in.int(a[2])&unix.ONonblock == 0)
			}
			return "0 but true"
		})},
		"opendir": {spec: "FS", f: func(in *Interp, a []any, _ byte) any { return in.opendir(a) }},
		"readdir": {spec: "F", f: dir(func(in *Interp, f *file, _ []any, want byte) any {
			if want != wList {
				if f.at >= len(f.names) {
					return nil
				}
				f.at++
				return f.names[f.at-1]
			}
			in.charge(32 * (len(f.names) - f.at))
			var l lst
			for _, n := range f.names[f.at:] {
				l = append(l, n)
			}
			f.at = len(f.names)
			return l
		})},
		"closedir":  {spec: "F", f: dir(func(_ *Interp, f *file, _ []any, _ byte) any { f.closed = true; return int64(1) })},
		"rewinddir": {spec: "F", f: dir(func(_ *Interp, f *file, _ []any, _ byte) any { f.at = 0; return int64(1) })},
		"telldir":   {spec: "F", f: dir(func(_ *Interp, f *file, _ []any, _ byte) any { return int64(f.at) })},
		"seekdir": {spec: "FS", f: dir(func(in *Interp, f *file, a []any, _ byte) any {
			f.at = int(max(0, min(in.int(a[1]), int64(len(f.names)))))
			return int64(1)
		})},
		"unlink": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			if len(a) == 0 {
				a = []any{in.get(in.glob("main::_").scalar())}
			}
			return in.count(a, func(p string) error {
				if i, err := in.os.FS().Lstat(p); err == nil && i.Mode.IsDir() {
					return syscall.EISDIR
				}
				return in.os.FS().Remove(p)
			})
		}},
		"rename": {spec: "SS", f: pairs(func(in *Interp, from, to string) error {
			in.flushDirty()
			return in.os.FS().Rename(in.os.Path(from), to)
		})},
		"link":    {spec: "SS", f: pairs(func(in *Interp, from, to string) error { return in.os.FS().Link(in.os.Path(from), to) })},
		"symlink": {spec: "SS", f: pairs(func(in *Interp, from, to string) error { return in.os.FS().Symlink(from, to) })},
		"readlink": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			i, err := in.os.FS().Lstat(in.os.Path(in.str(a[0])))
			if err == nil && i.Mode&fs.ModeSymlink == 0 {
				err = syscall.EINVAL
			}
			if err != nil {
				in.errno(unix.Err(err))
				return nil
			}
			return i.Target
		}},
		"mkdir": {spec: "_;S", f: func(in *Interp, a []any, _ byte) any {
			perm := fs.FileMode(0o777)
			if len(a) > 1 {
				perm = in.perm(a[1])
			}
			return in.ok(in.os.FS().Mkdir(in.os.Path(strings.TrimRight(in.str(a[0]), "/")+map[bool]string{true: "/"}[in.str(a[0]) == "/"]), in.os.Mode(perm)))
		}},
		"rmdir": {spec: "_", f: func(in *Interp, a []any, _ byte) any {
			p := in.os.Path(in.str(a[0]))
			if i, err := in.os.FS().Lstat(p); err != nil {
				return in.ok(err)
			} else if !i.Mode.IsDir() {
				return in.ok(syscall.ENOTDIR)
			}
			if l, _ := in.os.FS().ReadDir(p); len(l) > 0 {
				return in.ok(syscall.ENOTEMPTY)
			}
			return in.ok(in.os.FS().Remove(p))
		}},
		"chdir": {spec: ";S", f: func(in *Interp, a []any, _ byte) any {
			name := in.str(arg(a, 0))
			if len(a) == 0 {
				if h := in.environs().find("HOME"); h != nil {
					name = in.str(in.get(h))
				}
			}
			if name == "" {
				in.errn = 2
				return ""
			}
			return in.ok(in.os.Chdir(name))
		}},
		"chroot": {spec: "_", f: func(in *Interp, _ []any, _ byte) any { in.errn = 1; return "" }},
		"umask": {spec: ";S", f: func(in *Interp, a []any, _ byte) any {
			old := in.os.Umask(0)
			if in.os.Umask(old); len(a) > 0 {
				in.os.Umask(fs.FileMode(in.int(a[0]) & 0o777)) //nolint:gosec // nine bits
			}
			return int64(old)
		}},
		"chmod": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			if len(a) == 0 {
				return int64(0)
			}
			m := in.perm(a[0])
			return in.count(a[1:], func(p string) error { return in.os.FS().Chmod(p, m) })
		}},
		"chown": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			if len(a) < 2 {
				return int64(0)
			}
			u, g := int(in.int(a[0])), int(in.int(a[1]))
			return in.count(a[2:], func(p string) error {
				if in.Sh.User.UID != 0 {
					return syscall.EPERM
				}
				return in.os.FS().Chown(p, u, g)
			})
		}},
		"utime": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			if len(a) < 2 {
				return int64(0)
			}
			at := func(v any) time.Time {
				if v = in.plain(v); v == nil {
					return in.Now()
				}
				return time.Unix(0, int64(max(-1e18, min(in.float(v)*1e9, 9e18))))
			}
			x, y := at(a[0]), at(a[1])
			in.flushDirty()
			return in.count(a[2:], func(p string) error { return in.os.FS().SetTimes(p, x, y, true) })
		}},
		"stat": {spec: "_", f: func(in *Interp, a []any, want byte) any {
			s := in.statOf(a[0], false)
			if want != wList {
				return truly(s.ok)
			}
			return in.statList(s)
		}},
		"lstat": {spec: "_", f: func(in *Interp, a []any, want byte) any {
			s := in.statOf(a[0], true)
			if want != wList {
				return truly(s.ok)
			}
			return in.statList(s)
		}},
		"glob": {spec: "_", f: func(in *Interp, a []any, want byte) any {
			if want == wList {
				return lst(in.globFiles(in.str(a[0])))
			}
			key := in.f.pc
			if in.globbing == nil {
				in.globbing = map[int][]any{}
			}
			l, ok := in.globbing[key]
			if !ok {
				l = in.globFiles(in.str(a[0]))
			}
			if len(l) == 0 {
				delete(in.globbing, key)
				return nil
			}
			in.globbing[key] = l[1:]
			return l[0]
		}},
	}
}

func selectCall(c *compiler, n *node, w byte) {
	switch len(n.a) {
	case 0, 1:
		if len(n.a) == 1 {
			c.expr(n.a[0], wScalar)
		}
	case 4:
		for i, x := range n.a {
			if i < 3 && simpleVar(x) || x.k == "my" {
				c.lval(x)
			} else if i < 3 && x.k == "assign" {
				c.assignTo(x, false)
			} else {
				c.expr(x, wScalar)
			}
		}
	default:
		panic(&syntax{text: "Not enough arguments for select system call at " + c.p.file + " line " + strconv.Itoa(n.line) + "."})
	}
	i := c.put(opFn)
	i.x, i.a, i.b = builtins["select"], len(n.a), int(w)
}

var (
	protocols = map[string]int64{"ip": 0, "icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "ipv6": 41, "gre": 47, "esp": 50, "sctp": 132}
	ports     = map[string]int64{"ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "time": 37, "whois": 43, "domain": 53, "tftp": 69, "finger": 79, "http": 80, "kerberos": 88, "pop3": 110, "sunrpc": 111, "auth": 113, "nntp": 119, "ntp": 123, "imap2": 143, "snmp": 161, "bgp": 179, "irc": 194, "ldap": 389, "https": 443, "microsoft-ds": 445, "syslog": 514, "submission": 587, "ircs-u": 6697, "imaps": 993, "pop3s": 995, "socks": 1080, "mysql": 3306, "postgresql": 5432, "ircd": 6667, "redis": 6379, "http-alt": 8080}
)

func byNumber(m map[string]int64, n int64) string {
	for k, v := range m {
		if v == n {
			return k
		}
	}
	return ""
}

func (in *Interp) signal(a []any) any {
	if len(a) == 0 {
		return int64(0)
	}
	name := in.str(a[0])
	group := false
	if strings.HasPrefix(name, "-") {
		name, group = name[1:], true
	}
	sig := signalOf(name)
	if sig < 0 {
		in.die("Unrecognized signal name \"" + name + "\"")
	}
	in.flushAll()
	n := int64(0)
	for _, v := range a[1:] {
		pid := int(in.int(v))
		if group {
			pid = -pid
		}
		if err := in.os.Kill(pid, sig); err != nil {
			in.errno(err)
		} else {
			n++
		}
	}
	in.step(1024) // it may have been this one
	return n
}

func (in *Interp) users(line func(f []string) bool, file string) []string {
	b, err := in.os.FS().ReadFile(file)
	if err != nil {
		return nil
	}
	in.charge(len(b))
	for l := range strings.SplitSeq(string(b[:min(len(b), 1<<20)]), "\n") {
		if f := strings.SplitN(l, ":", 16); len(f) > 3 && line(f) {
			return f
		}
	}
	return nil
}

func (in *Interp) user(want byte, name bool, line func(f []string) bool) any {
	f := in.users(line, "/etc/passwd")
	if len(f) < 7 {
		return lst{}
	}
	uid, gid := in.int(f[2]), in.int(f[3])
	if want != wList {
		if name {
			return uid
		}
		return f[0]
	}
	return lst{f[0], f[1], uid, gid, "", "", f[4], f[5], f[6]}
}

func (in *Interp) group2(want byte, name bool, line func(f []string) bool) any {
	f := in.users(line, "/etc/group")
	if f == nil {
		return lst{}
	}
	if want != wList {
		if name {
			return in.int(f[2])
		}
		return f[0]
	}
	return lst{f[0], f[1], in.int(f[2]), strings.ReplaceAll(f[3], ",", " ")}
}

func procFuncs() map[string]*builtin {
	sock := func(f func(in *Interp, f *file, a []any) any) func(*Interp, []any, byte) any {
		return func(in *Interp, a []any, _ byte) any {
			x := in.fileOf(a[0])
			if x == nil {
				return nil
			}
			in.flush(x)
			return f(in, x, a)
		}
	}
	return map[string]*builtin{
		"system": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			if len(a) == 0 {
				return int64(-1)
			}
			return in.system(a, "")
		}},
		"system{}": {spec: "SL", f: func(in *Interp, a []any, _ byte) any { return in.system(a[1:], in.str(a[0])) }},
		"exec{}":   {spec: "SL", f: func(in *Interp, a []any, _ byte) any { return in.exec(a[1:], in.str(a[0])) }},
		"exec": {spec: "L", f: func(in *Interp, a []any, _ byte) any {
			if len(a) == 0 {
				return ""
			}
			return in.exec(a, "")
		}},
		"fork": {spec: "", f: func(in *Interp, _ []any, want byte) any {
			pid, err := in.split(func(n *Interp) { n.give(int64(0), want) })
			if err != nil {
				in.errno(err)
				return nil
			}
			return int64(pid)
		}},
		"wait": {spec: "", f: func(in *Interp, _ []any, _ byte) any {
			pid, st := in.wait(-1, false)
			in.setStatus(st)
			return int64(pid)
		}},
		"waitpid": {spec: "SS", f: func(in *Interp, a []any, _ byte) any {
			pid, st := in.wait(int(in.int(a[0])), in.int(a[1])&1 != 0)
			in.setStatus(st)
			return int64(pid)
		}},
		"kill":    {spec: "L", f: func(in *Interp, a []any, _ byte) any { return in.signal(a) }},
		"getppid": {spec: "", f: func(in *Interp, _ []any, _ byte) any { return int64(in.os.Parent()) }},
		"getpgrp": {spec: ";S", f: func(in *Interp, a []any, _ byte) any {
			g, err := in.os.Group(int(in.int(arg(a, 0))))
			if err != nil {
				in.errno(err)
				return int64(-1)
			}
			return int64(g)
		}},
		"setpgrp": {spec: ";SS", f: func(in *Interp, a []any, _ byte) any {
			return in.ok(in.os.SetGroup(int(in.int(arg(a, 0))), int(in.int(arg(a, 1)))))
		}},
		"getpriority": {spec: "SS", f: func(*Interp, []any, byte) any { return int64(0) }},
		"setpriority": {spec: "SSS", f: func(*Interp, []any, byte) any { return int64(1) }},
		"getlogin":    {spec: "", f: func(in *Interp, _ []any, _ byte) any { return in.Sh.User.Name }},
		"getpwnam": {spec: "S", f: func(in *Interp, a []any, want byte) any {
			s := in.str(a[0])
			return in.user(want, true, func(f []string) bool { return f[0] == s })
		}},
		"getpwuid": {spec: "S", f: func(in *Interp, a []any, want byte) any {
			s := in.str(in.int(a[0]))
			return in.user(want, false, func(f []string) bool { return f[2] == s })
		}},
		"getgrnam": {spec: "S", f: func(in *Interp, a []any, want byte) any {
			s := in.str(a[0])
			return in.group2(want, true, func(f []string) bool { return f[0] == s })
		}},
		"getgrgid": {spec: "S", f: func(in *Interp, a []any, want byte) any {
			s := in.str(in.int(a[0]))
			return in.group2(want, false, func(f []string) bool { return f[2] == s })
		}},
		"getpwent": {spec: "", f: func(in *Interp, _ []any, want byte) any {
			n := in.pwent
			in.pwent++
			return in.user(want, false, func([]string) bool { n--; return n < 0 })
		}},
		"setpwent": {spec: "", f: func(in *Interp, _ []any, _ byte) any { in.pwent = 0; return int64(1) }},
		"endpwent": {spec: "", f: func(in *Interp, _ []any, _ byte) any { in.pwent = 0; return int64(1) }},
		"gethostbyname": {spec: "S", f: func(in *Interp, a []any, want byte) any {
			x, ok := in.lookup(in.str(a[0]))
			if !ok || !x.Is4() {
				return lst{}
			}
			b := x.As4()
			if want != wList {
				return string(b[:])
			}
			return lst{in.str(a[0]), "", int64(2), int64(4), string(b[:])}
		}},
		"gethostbyaddr": {spec: "SS", f: func(in *Interp, a []any, want byte) any {
			x, ok := netip.AddrFromSlice([]byte(in.str(a[0])[:min(16, len(in.str(a[0])))]))
			if !ok || !x.IsLoopback() {
				return lst{}
			}
			if want != wList {
				return "localhost"
			}
			return lst{"localhost", "", int64(2), int64(4), in.str(a[0])}
		}},
		"getprotobyname": {spec: "S", f: func(in *Interp, a []any, want byte) any {
			s := strings.ToLower(in.str(a[0])[:min(20, len(in.str(a[0])))])
			n, ok := protocols[s]
			if !ok {
				return lst{}
			}
			if want != wList {
				return n
			}
			return lst{s, strings.ToUpper(s), n}
		}},
		"getprotobynumber": {spec: "S", f: func(in *Interp, a []any, want byte) any {
			s := byNumber(protocols, in.int(a[0]))
			if want != wList || s == "" {
				return s
			}
			return lst{s, strings.ToUpper(s), in.int(a[0])}
		}},
		"getservbyname": {spec: "SS", f: func(in *Interp, a []any, want byte) any {
			n, ok := ports[in.str(a[0])]
			if !ok {
				return lst{}
			}
			if want != wList {
				return n
			}
			return lst{in.str(a[0]), "", n, in.str(a[1])}
		}},
		"getservbyport": {spec: "SS", f: func(in *Interp, a []any, want byte) any {
			s := byNumber(ports, in.int(a[0]))
			if s == "" {
				return lst{}
			}
			if want != wList {
				return s
			}
			return lst{s, "", in.int(a[0]), in.str(a[1])}
		}},
		"socket": {spec: "FSSS", f: func(in *Interp, a []any, _ byte) any {
			g := in.handleOf(a[0], true)
			return truly(g != nil && in.socket(g, int(in.int(a[1])), int(in.int(a[2]))))
		}},
		"socketpair": {spec: "FFSSS", f: func(in *Interp, a []any, _ byte) any {
			in.name = ""
			x, y := in.handleOf(a[0], true), in.handleOf(a[1], true)
			r, w, err := in.os.Pair()
			if err != nil || x == nil || y == nil {
				return in.ok(err)
			}
			in.attach(x, &file{fd: r, r: true, w: true})
			in.attach(y, &file{fd: w, r: true, w: true})
			return int64(1)
		}},
		"connect": {spec: "FS", f: sock(func(in *Interp, f *file, a []any) any { return truly(in.connect(f, in.str(a[1]))) })},
		"bind": {spec: "FS", f: sock(func(in *Interp, f *file, a []any) any {
			at, ok := unpackAddr(in.str(a[1]))
			if !ok {
				in.errn = 22
				return ""
			}
			return in.ok(in.os.Bind(f.fd, at))
		})},
		"listen": {spec: "FS", f: sock(func(in *Interp, f *file, a []any) any { return in.ok(in.os.Listen(f.fd, int(in.int(a[1])))) })},
		"accept": {spec: "FF", f: func(in *Interp, a []any, _ byte) any {
			in.name = ""
			g, f := in.handleOf(a[0], true), in.fileOf(a[1])
			if g == nil || f == nil {
				return ""
			}
			return in.accept(g, f)
		}},
		"shutdown": {spec: "FS", f: sock(func(in *Interp, f *file, a []any) any { return in.ok(in.os.Shutdown(f.fd, int(in.int(a[1])))) })},
		"send": {spec: "FSS;S", f: sock(func(in *Interp, f *file, a []any) any {
			s := in.str(a[1])
			n, err := 0, error(nil)
			if len(a) > 3 && in.str(a[3]) != "" {
				to, ok := unpackAddr(in.str(a[3]))
				if !ok {
					in.errn = 22
					return nil
				}
				in.reached(to.AddrPort)
				in.sized(len(s))
				n, err = in.os.SendTo(f.fd, []byte(s), to)
			} else {
				in.sized(len(s))
				n, err = in.os.Write(f.fd, []byte(s))
			}
			if in.step(20); err != nil {
				in.errno(err)
				return nil
			}
			return int64(n)
		})},
		"recv": {spec: "FCSS", f: sock(func(in *Interp, f *file, a []any) any {
			c, ok := a[1].(*cell)
			if !ok {
				return nil
			}
			in.settle(true)
			flags := in.int(a[3])
			b, err := in.os.Recv(f.fd, int(min(max(in.int(a[2]), 0), maxText)), flags&2 != 0, flags&0x40 != 0)
			if in.os.Ctx.Err() != nil {
				panic(gone{130})
			}
			if err != nil {
				in.errno(err)
				return nil
			}
			in.sized(len(b))
			in.set(c, string(b))
			from := in.os.From(f.fd)
			if !from.IsValid() {
				return ""
			}
			return packAddr(from)
		})},
		"setsockopt": {spec: "FSSS", f: sock(func(in *Interp, f *file, a []any) any {
			if o := in.int(a[2]); in.int(a[1]) == 1 && (o == 20 || o == 21) { // how long it may take
				if s := in.str(a[3]); len(s) >= 16 {
					sec, us := le64(s), le64(s[8:])
					_ = in.os.Limit(f.fd, time.Duration(min(sec, 1<<30))*time.Second+time.Duration(min(us, 1e6))*time.Microsecond, o == 21)
				}
			}
			return int64(1)
		})},
		"getsockopt": {spec: "FSS", f: sock(func(in *Interp, f *file, a []any) any {
			n := int64(0)
			if in.int(a[2]) == 4 {
				n = unix.Number(in.os.Failed(f.fd))
			}
			return string([]byte{byte(n), 0, 0, 0})
		})},
		"getsockname": {spec: "F", f: sock(func(in *Interp, f *file, _ []any) any {
			at, _, _, err := in.os.Names(f.fd)
			if err != nil {
				in.errno(err)
				return nil
			}
			return packAddr(at)
		})},
		"getpeername": {spec: "F", f: sock(func(in *Interp, f *file, _ []any) any {
			_, to, up, err := in.os.Names(f.fd)
			if err != nil || !up {
				in.errn = 107
				return nil
			}
			return packAddr(to)
		})},
	}
}

func le64(s string) int64 {
	n := int64(0)
	for i := 7; i >= 0; i-- {
		n = n<<8 | int64(s[i])
	}
	return n
}

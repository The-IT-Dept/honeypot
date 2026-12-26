package js

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// codes are the names of the numbers of errno, and what libuv says of them.
var codes = map[int64][2]string{
	1: {"EPERM", "operation not permitted"}, 2: {"ENOENT", "no such file or directory"}, 3: {"ESRCH", "no such process"}, 5: {"EIO", "i/o error"}, 7: {"E2BIG", "argument list too long"},
	8: {"ENOEXEC", "exec format error"}, 9: {"EBADF", "bad file descriptor"}, 11: {"EAGAIN", "resource temporarily unavailable"}, 12: {"ENOMEM", "not enough memory"}, 13: {"EACCES", "permission denied"},
	14: {"EFAULT", "bad address in system call argument"}, 16: {"EBUSY", "resource busy or locked"}, 17: {"EEXIST", "file already exists"}, 18: {"EXDEV", "cross-device link not permitted"}, 19: {"ENODEV", "no such device"},
	20: {"ENOTDIR", "not a directory"}, 21: {"EISDIR", "illegal operation on a directory"}, 22: {"EINVAL", "invalid argument"}, 24: {"EMFILE", "too many open files"}, 25: {"ENOTTY", "inappropriate ioctl for device"}, 26: {"ETXTBSY", "text file is busy"},
	27: {"EFBIG", "file too large"}, 28: {"ENOSPC", "no space left on device"}, 29: {"ESPIPE", "invalid seek"}, 30: {"EROFS", "read-only file system"}, 32: {"EPIPE", "broken pipe"}, 36: {"ENAMETOOLONG", "name too long"}, 39: {"ENOTEMPTY", "directory not empty"},
	40: {"ELOOP", "too many symbolic links encountered"}, 95: {"ENOTSUP", "operation not supported on socket"}, 98: {"EADDRINUSE", "address already in use"}, 99: {"EADDRNOTAVAIL", "address not available"}, 101: {"ENETUNREACH", "network is unreachable"},
	104: {"ECONNRESET", "connection reset by peer"}, 105: {"ENOBUFS", "no buffer space available"}, 110: {"ETIMEDOUT", "connection timed out"}, 111: {"ECONNREFUSED", "connection refused"}, 113: {"EHOSTUNREACH", "host is unreachable"},
}

func nameOf(n int64) (code, text string) {
	if c, ok := codes[n]; ok {
		return c[0], c[1]
	}
	return "Unknown system error " + strconv.FormatInt(-n, 10), "Unknown system error " + strconv.FormatInt(-n, 10)
}

// inner is what the modules that are written in the language have from this package.
func (in *Interp) inner() *Object {
	if in.innerOf != nil {
		return in.innerOf
	}
	o := in.object()
	o.proto = nil
	in.innerOf = o
	in.p.all = append(in.p.all, o)
	o.put(k("major"), in.num(in.major()), fAll)
	o.put(k("minor"), float64(in.minor()), fAll)
	in.methods(o, "-",
		m{"invalid", 3, func(_ any, a []any) any {
			return in.argType(in.str(arg(a, 0)), in.str(arg(a, 1)), arg(a, 2)).v
		}},
		m{"waiting", 1, func(_ any, a []any) any {
			b := in.build()
			n := 0
			if o, ok := arg(a, 0).(*Object); ok {
				in.waiting(o, func(s string) {
					if n++; n < 10 {
						_, _ = b.WriteString("\n    at " + s)
					}
				})
			}
			return in.built(b)
		}},
		m{"aged", 1, func(_ any, a []any) any { return in.aged(in.str(arg(a, 0))) }},
		m{"received", 1, func(_ any, a []any) any { return in.received(arg(a, 0)) }},
		m{"inspect", 2, func(_ any, a []any) any {
			x := in.inspector()
			x.options(arg(a, 1))
			return x.value(arg(a, 0), 0, false)
		}},
		m{"format", 2, func(_ any, a []any) any { return in.format(in.items(arg(a, 0)), truth(arg(a, 1))) }},
		m{"coded", 2, func(_ any, a []any) any {
			e, ok := arg(a, 0).(*Object)
			if !ok {
				return arg(a, 0)
			}
			code := in.str(arg(a, 1))
			e.put(k("code"), code, fAll)
			st := in.str(in.get(e, k("stack")))
			if n := in.str(in.get(e, k("name"))); strings.HasPrefix(st, n) {
				e.put(k("stack"), n+" ["+code+"]"+st[len(n):], fHid)
			}
			return e
		}},
		m{"callable", 2, func(_ any, a []any) any { return in.callableClass(arg(a, 0), arg(a, 1)) }},
		m{"restack", 2, func(_ any, a []any) any {
			if e, ok := arg(a, 0).(*Object); ok {
				skip, _ := arg(a, 1).(*Object)
				in.stack(e, skip)
			}
			return arg(a, 0)
		}},
		m{"encoding", 1, func(_ any, a []any) any { return in.encodingOf(arg(a, 0)) }},
		m{"errno", 3, func(_ any, a []any) any {
			var n int64
			code := in.str(arg(a, 0))
			for i, c := range codes {
				if c[0] == code {
					n = i
				}
			}
			call := in.str(arg(a, 1))
			msg := call + " " + code
			if arg(a, 2) != nil {
				msg = in.str(a[2])
			}
			e := in.newError(in.p.err, msg)
			if nullish(arg(a, 1)) {
				e.put(k("code"), code, fAll)
				return e
			}
			e.put(k("errno"), float64(-n), fAll)
			e.put(k("code"), code, fAll)
			e.put(k("syscall"), strings.SplitN(call, " ", 3)[0], fAll)
			if f := strings.SplitN(call, " ", 2); len(f) == 2 && (f[0] == "spawn" || f[0] == "spawnSync") {
				e.put(k("syscall"), call, fAll)
			}
			return e
		}},
		m{"errnoName", 1, func(_ any, a []any) any { c, _ := nameOf(int64(math.Abs(in.whole(arg(a, 0))))); return c }},
		m{"errnoText", 1, func(_ any, a []any) any { _, c := nameOf(int64(math.Abs(in.whole(arg(a, 0))))); return c }},
		m{"asyncStack", 2, func(_ any, a []any) any {
			e, ok := arg(a, 0).(*Object)
			if ok {
				e.put(k("stack"), in.headline(e)+in.aged("\n    at node:internal/deps/undici/undici:14900:13\n    at process.processTicksAndRejections (node:internal/process/task_queues:105:5)"), fHid)
			}
			return arg(a, 0)
		}},
		m{"deepEqual", 3, func(_ any, a []any) any {
			return in.deepEqual(arg(a, 0), arg(a, 1), truth(arg(a, 2)), map[[2]*Object]bool{})
		}},
		m{"requirer", 1, func(_ any, a []any) any { return in.requirer(in.os.Path(in.str(arg(a, 0))), nil) }},
		m{"requireAt", 2, func(_ any, a []any) any {
			return in.requireBy(in.str(arg(a, 1)), path.Dir(in.os.Path(in.str(arg(a, 0)))), nil)
		}},
		m{"within", 5, func(_ any, a []any) any {
			return in.over(in.str(arg(a, 0)), in.str(arg(a, 1)), arg(a, 2), arg(a, 3), in.items(arg(a, 4).(*Object)))
		}},
		m{"emitted", 2, func(_ any, a []any) any { // an 'error' event that nobody listens to
			if e, ok := arg(a, 0).(*Object); ok && arg(a, 2) != nil {
				in.emitted = [3]any{e, nil, a[2]}
				return e
			}
			at := "node:events:497"
			if arg(a, 1) == nil {
				at = "node:events:508"
			} else if e, ok := arg(a, 0).(*Object); ok {
				in.emitted = [3]any{e, a[1], nil}
			}
			if in.major() == "18" {
				at = map[string]string{"node:events:497": "node:events:495", "node:events:508": "node:events:506"}[at]
			}
			in.lastThrown, in.thrownAt = arg(a, 0), where{src: in.snippet(at)}
			return arg(a, 0)
		}},
		m{"childStack", 2, func(_ any, a []any) any {
			st := "\n    at genericNodeError (node:internal/errors:983:15)\n    at wrappedFn (node:internal/errors:537:14)\n    at ChildProcess.exithandler (node:child_process:417:12)\n    at ChildProcess.emit (node:events:519:28)\n    at maybeClose (node:internal/child_process:1101:16)\n    at Socket.<anonymous> (node:internal/child_process:456:11)\n    at Socket.emit (node:events:519:28)\n    at Pipe.<anonymous> (node:net:346:12)"
			if truth(arg(a, 1)) {
				st = "\n    at ChildProcess._handle.onexit (node:internal/child_process:285:19)\n    at onErrorNT (node:internal/child_process:483:16)\n    at process.processTicksAndRejections (node:internal/process/task_queues:90:21)"
			}
			if e, ok := arg(a, 0).(*Object); ok {
				e.put(k("stack"), in.headline(e)+in.aged(st), fHid)
			}
			return nil
		}},
		m{"around", 1, func(_ any, a []any) any { // what AsyncLocalStorage holds
			was := in.around
			if len(a) > 0 {
				in.around = a[0]
			}
			return was
		}},
		m{"catches", 1, func(_ any, a []any) any {
			name := in.str(arg(a, 0))
			if n := in.signalOf(name); n > 0 && n < 65 {
				if in.catches == nil {
					in.catches = map[int]string{}
				}
				in.catches[n] = name
				shell.Handle(in.os.Ctx, n, shell.SignalCatch)
			}
			return nil
		}},
		m{"callText", 0, func(any, []any) any { return in.callText() }},
		m{"kind", 1, func(_ any, a []any) any {
			o, ok := arg(a, 0).(*Object)
			if !ok {
				return ""
			}
			switch x := o.in.(type) {
			case *view:
				return viewKindName(x)
			case *abuf:
				return "ArrayBuffer"
			case *promise:
				return "Promise"
			case *table:
				return o.class
			case *fn:
				if x.c != nil && x.c.gen {
					return "GeneratorFunction"
				}
				if x.c != nil && x.c.async {
					return "AsyncFunction"
				}
				return "Function"
			}
			return o.class
		}},
	)
	in.files(o)
	in.sockets(o)
	in.children(o)
	in.machine(o)
	in.ciphers(o)
	return o
}

func viewKindName(x *view) string {
	if x.kind < 0 {
		return "DataView"
	}
	return viewNames[x.kind]
}

// callableClass is a class that may be called without new as well, for those who inherit as people did before there were classes.
func (in *Interp) callableClass(c, first any) any {
	o, ok := c.(*Object)
	if !ok || in.function(o) == nil {
		return c
	}
	f := in.function(o)
	w := in.func_(f.name, f.length, nil)
	g := w.in.(*fn)
	g.loc = "-"
	g.this = o // so that it is weighed
	g.native = func(this any, a []any) any {
		if t, ok := this.(*Object); ok && t != in.global && t.class != "Module" && callable(first) {
			in.call(first, t, a...)
			return t
		}
		return in.construct(o, a, o)
	}
	g.ctor = func(a []any, target *Object) any {
		if target == w {
			target = o
		}
		return in.construct(o, a, target)
	}
	w.proto = o.proto
	w.props = append(w.props, o.props...)
	proto := in.get(o, k("prototype"))
	w.put(k("prototype"), proto, 0)
	if p, ok := proto.(*Object); ok {
		p.put(kConstructor, w, fHid)
	}
	return w
}

// callText is the text of the call that is running in the program.
func (in *Interp) callText() string {
	for f := in.f; f != nil; f = f.up {
		if strings.HasPrefix(f.c.src.file, prelude) || f.pc == 0 {
			continue
		}
		at := int(f.c.ins[f.pc-1].at)
		t := f.c.src.text
		from, depth := at, 0
		for from > 0 && t[from-1] != '\n' && t[from-1] != ';' && at-from < 200 {
			from--
		}
		for i := at; i < len(t) && i < at+1000; i++ {
			switch t[i] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					return strings.TrimSpace(t[from : i+1])
				}
			}
		}
		return strings.TrimSpace(t[from:min(len(t), at+20)])
	}
	return ""
}

func (in *Interp) deepEqual(a, b any, strict bool, seen map[[2]*Object]bool) bool {
	in.step(8)
	x, ok := a.(*Object)
	y, ok2 := b.(*Object)
	if !ok || !ok2 {
		if strict {
			return alike(a, b, false)
		}
		return !ok && !ok2 && (in.equal(a, b) || a != a && b != b)
	}
	if x == y || seen[[2]*Object{x, y}] {
		return true
	}
	if x.class != y.class || strict && x.proto != y.proto || (in.function(x) != nil) {
		return false
	}
	in.deep()
	defer func() { in.nest-- }()
	in.charge(64)
	seen[[2]*Object{x, y}] = true
	switch p := x.in.(type) {
	case *view, *abuf:
		s, _ := bytesOf(x)
		t, _ := bytesOf(y)
		return bytes.Equal(s, t)
	case *date:
		q, ok := y.in.(*date)
		return ok && p.ms == q.ms
	case *regex:
		q, ok := y.in.(*regex)
		return ok && p.show() == q.show()
	case *table:
		q, ok := y.in.(*table)
		if !ok || len(p.m) != len(q.m) {
			return false
		}
		for i := range p.l {
			if p.l[i].gone {
				continue
			}
			j, ok := q.m[q.key(p.l[i].k)]
			if !ok {
				j = slices.IndexFunc(q.l, func(e entry) bool { return !e.gone && isObject(e.k) && in.deepEqual(p.l[i].k, e.k, strict, seen) })
			}
			if j < 0 || !in.deepEqual(p.l[i].v, q.l[j].v, strict, seen) {
				return false
			}
		}
		return true
	case string, float64, bool:
		if x.in != y.in {
			return false
		}
	}
	if x.class == "Error" && (in.str(in.get(x, k("message"))) != in.str(in.get(y, k("message"))) || in.str(in.get(x, k("name"))) != in.str(in.get(y, k("name")))) {
		return false
	}
	l, m := in.keys(x, false, strict), in.keys(y, false, strict)
	if len(l) != len(m) || len(x.arr) != len(y.arr) {
		return false
	}
	for _, q := range l {
		p, ok := in.own(y, q)
		if !ok || p.f&fEnum == 0 || !in.deepEqual(in.get(x, q), in.get(y, q), strict, seen) {
			return false
		}
	}
	return true
}

// files are the calls below the module fs. They throw what node throws.
func (in *Interp) files(o *Object) {
	x := in.object()
	o.put(k("fs"), x, fAll)
	name := func(v any) string { return in.str(v) }
	fail := func(err error, call, name, to string) {
		if err != nil {
			panic(in.errno(err, call, name, to))
		}
	}
	mode := func(v any, def fs.FileMode) fs.FileMode {
		switch y := v.(type) {
		case float64:
			return unix.FileMode(int64(y))
		case string:
			n, _ := strconv.ParseInt(y, 8, 32)
			return unix.FileMode(n)
		}
		return def
	}
	stat := func(i vfs.Info) any {
		dev, rdev := unix.Device(i)
		in.charge(400)
		at := func(t time.Time) any { return float64(t.UnixMicro()) / 1000 }
		a, c, b := i.ATime, i.CTime, i.BTime
		for _, t := range []*time.Time{&a, &c, &b} {
			if t.IsZero() {
				*t = i.MTime
			}
		}
		return in.array([]any{float64(dev), float64(unix.ModeBits(i.Mode)), float64(in.os.FS().Links(i)), float64(i.UID), float64(i.GID), float64(rdev), float64(i.Ino), float64(i.Len()), at(a), at(i.MTime), at(c), at(b)})
	}
	kindOf := func(m fs.FileMode) any { // UV_DIRENT_…
		switch {
		case m.IsDir():
			return 2.0
		case m&fs.ModeSymlink != 0:
			return 3.0
		case m&fs.ModeNamedPipe != 0:
			return 4.0
		case m&fs.ModeSocket != 0:
			return 5.0
		case m&fs.ModeCharDevice != 0:
			return 6.0
		case m&fs.ModeDevice != 0:
			return 7.0
		}
		return 1.0
	}
	path1 := func(a []any) (string, string) { s := name(arg(a, 0)); return s, in.os.Path(s) }
	in.methods(x, "-",
		m{"open", 3, func(_ any, a []any) any {
			s, _ := path1(a)
			fd, err := in.os.Open(s, in.int(arg(a, 1), 0), mode(arg(a, 2), 0o666))
			fail(err, "open", s, "")
			return float64(fd)
		}},
		m{"close", 1, func(_ any, a []any) any { fail(in.os.Close(in.int(arg(a, 0), -1)), "close", "", ""); return nil }},
		m{"read", 3, func(_ any, a []any) any {
			fd, n := in.int(arg(a, 0), -1), in.int(arg(a, 1), 0)
			n = max(0, min(n, 1<<20))
			if at, ok := arg(a, 2).(float64); ok && at >= 0 {
				was, err := in.os.Seek(fd, 0, 1)
				if err == nil {
					defer func() { _, _ = in.os.Seek(fd, was, 0) }()
					_, _ = in.os.Seek(fd, int64(at), 0)
				}
			}
			if in.flush(); in.os.Ctx.Err() != nil {
				panic(gone{130})
			}
			in.rest()
			b, err := in.os.Read(fd, n)
			if in.os.Ctx.Err() != nil {
				panic(gone{130})
			}
			if err != nil && !errors.Is(err, io.EOF) {
				fail(err, "read", "", "")
			}
			return in.buffer(b)
		}},
		m{"write", 3, func(_ any, a []any) any {
			fd := in.int(arg(a, 0), -1)
			b, _ := bytesOf(arg(a, 1))
			if at, ok := arg(a, 2).(float64); ok && at >= 0 {
				if was, err := in.os.Seek(fd, 0, 1); err == nil {
					defer func() { _, _ = in.os.Seek(fd, was, 0) }()
					_, _ = in.os.Seek(fd, int64(at), 0)
				}
			}
			if fd == 1 && len(in.out)+len(b) < 4096 && in.clock() < time.Second {
				in.out = append(in.out, b...)
				return float64(len(b))
			}
			in.flush()
			done := 0
			for done < len(b) {
				n, err := in.os.Write(fd, b[done:min(len(b), done+32<<10)])
				if in.os.Ctx.Err() != nil {
					panic(gone{130})
				}
				in.step(16)
				if err != nil {
					if done > 0 {
						break
					}
					fail(err, "write", "", "")
				}
				if n == 0 {
					break
				}
				done += n
			}
			return float64(done)
		}},
		m{"readFile", 1, func(_ any, a []any) any {
			s := name(arg(a, 0))
			i, err := in.os.FS().Stat(in.os.Path(s))
			if err == nil && i.Mode.IsDir() {
				panic(in.errno(syscall.EISDIR, "read", "", ""))
			}
			if err == nil && i.Len() > maxText {
				if i.Len() > 2<<30 {
					panic(in.coded(in.p.rangeError, "ERR_FS_FILE_TOO_LARGE", "File size ("+strconv.FormatInt(i.Len(), 10)+") is greater than 2 GiB"))
				}
				panic(outOfMemory{})
			}
			fd, err := in.os.Open(s, 0, 0)
			fail(err, "open", s, "")
			defer func() { _ = in.os.Close(fd) }()
			var all []byte
			for {
				b, err := in.os.Read(fd, 64<<10)
				if in.os.Ctx.Err() != nil {
					panic(gone{130})
				}
				in.sized(len(all) + len(b))
				in.making -= int64(len(all))
				if len(b) == 0 {
					if err != nil && !errors.Is(err, io.EOF) {
						fail(err, "read", "", "")
					}
					return in.buffer(all)
				}
				all = append(all, b...)
			}
		}},
		m{"stat", 3, func(_ any, a []any) any {
			call := name(arg(a, 1))
			if call == "fstat" {
				i, err := in.os.Stat(in.int(arg(a, 0), -1))
				fail(err, call, "", "")
				return stat(i)
			}
			s, p := path1(a)
			f := in.os.FS().Stat
			if call == "lstat" {
				f = in.os.FS().Lstat
			}
			i, err := f(p)
			if err != nil && truth(arg(a, 2)) {
				return nil
			}
			fail(err, call, s, "")
			return stat(i)
		}},
		m{"readdir", 1, func(_ any, a []any) any {
			s, p := path1(a)
			l, err := in.os.FS().ReadDir(p)
			fail(err, "scandir", s, "")
			r := in.array(nil)
			in.hold(r)
			for _, i := range l {
				in.append(r, in.array([]any{i.Name, kindOf(i.Mode)}))
			}
			in.release(1)
			return r
		}},
		m{"mkdir", 3, func(_ any, a []any) any {
			s, p := path1(a)
			md := in.os.Mode(mode(arg(a, 2), 0o777)) & fs.ModePerm
			if truth(arg(a, 1)) {
				first := ""
				for d := p; d != "/"; d = path.Dir(d) {
					if _, err := in.os.FS().Stat(d); err == nil {
						break
					}
					first = d
				}
				fail(in.os.FS().MkdirAll(p, md), "mkdir", s, "")
				if first == "" {
					return nil
				}
				return first
			}
			fail(in.os.FS().Mkdir(p, md), "mkdir", s, "")
			return nil
		}},
		m{"rmdir", 1, func(_ any, a []any) any {
			s, p := path1(a)
			i, err := in.os.FS().Lstat(p)
			fail(err, "rmdir", s, "")
			if !i.Mode.IsDir() {
				fail(syscall.ENOTDIR, "rmdir", s, "")
			}
			fail(in.os.FS().Remove(p), "rmdir", s, "")
			return nil
		}},
		m{"unlink", 1, func(_ any, a []any) any {
			s, p := path1(a)
			i, err := in.os.FS().Lstat(p)
			fail(err, "unlink", s, "")
			if i.Mode.IsDir() {
				fail(syscall.EISDIR, "unlink", s, "")
			}
			fail(in.os.FS().Remove(p), "unlink", s, "")
			return nil
		}},
		m{"rm", 1, func(_ any, a []any) any {
			s, p := path1(a)
			fail(in.os.FS().RemoveAll(p), "rm", s, "")
			return nil
		}},
		m{"rename", 2, func(_ any, a []any) any {
			s, p := path1(a)
			t := name(arg(a, 1))
			fail(in.os.FS().Rename(p, in.os.Path(t)), "rename", s, t)
			return nil
		}},
		m{"copy", 2, func(_ any, a []any) any {
			s, p := path1(a)
			t := name(arg(a, 1))
			i, err := in.os.FS().Stat(p)
			fail(err, "copyfile", s, t)
			if i.Mode.IsDir() {
				panic(in.errno(syscall.EISDIR, "copyfile", s, t))
			}
			to := in.os.Path(t)
			if d, err := in.os.FS().Stat(to); err == nil && d.Mode.IsDir() {
				panic(in.errno(syscall.EISDIR, "copyfile", s, t))
			}
			fail(in.os.FS().Copy(p, to, i.Mode.Perm()), "copyfile", s, t)
			return nil
		}},
		m{"symlink", 2, func(_ any, a []any) any {
			s, t := name(arg(a, 0)), name(arg(a, 1))
			fail(in.os.FS().Symlink(s, in.os.Path(t)), "symlink", s, t)
			return nil
		}},
		m{"link", 2, func(_ any, a []any) any {
			s, t := name(arg(a, 0)), name(arg(a, 1))
			fail(in.os.FS().Link(in.os.Path(s), in.os.Path(t)), "link", s, t)
			return nil
		}},
		m{"readlink", 1, func(_ any, a []any) any {
			s, p := path1(a)
			i, err := in.os.FS().Lstat(p)
			fail(err, "readlink", s, "")
			if i.Mode&fs.ModeSymlink == 0 {
				fail(syscall.EINVAL, "readlink", s, "")
			}
			return i.Target
		}},
		m{"realpath", 1, func(_ any, a []any) any {
			s, p := path1(a)
			_, err := in.os.FS().Stat(p)
			fail(err, "lstat", s, "")
			r, err := in.os.FS().Resolve(p)
			fail(err, "lstat", s, "")
			return r
		}},
		m{"chmod", 2, func(_ any, a []any) any {
			s, p := path1(a)
			fail(in.os.FS().Chmod(p, mode(arg(a, 1), 0)), "chmod", s, "")
			return nil
		}},
		m{"chown", 3, func(_ any, a []any) any {
			s, p := path1(a)
			fail(in.os.FS().Chown(p, in.int(arg(a, 1), -1), in.int(arg(a, 2), -1)), "chown", s, "")
			return nil
		}},
		m{"utimes", 3, func(_ any, a []any) any {
			s, p := path1(a)
			at := func(v any) time.Time {
				if o, ok := v.(*Object); ok {
					if d, ok := o.in.(*date); ok {
						return time.UnixMilli(int64(d.ms))
					}
				}
				return time.UnixMicro(int64(in.num(v) * 1e6))
			}
			fail(in.os.FS().SetTimes(p, at(arg(a, 1)), at(arg(a, 2)), true), "utime", s, "")
			return nil
		}},
		m{"truncate", 2, func(_ any, a []any) any {
			fail(in.os.Truncate(in.int(arg(a, 0), -1), int64(in.whole(arg(a, 1)))), "ftruncate", "", "")
			return nil
		}},
		m{"access", 2, func(_ any, a []any) any {
			s, p := path1(a)
			n := in.int(arg(a, 1), 0)
			_, err := in.os.FS().Stat(p)
			if err == nil && n&4 != 0 {
				err = in.os.FS().MayRead(p)
			}
			if err == nil && n&2 != 0 {
				err = in.os.FS().MayWrite(p, true)
			}
			if err == nil && n&1 != 0 && !in.os.FS().CanExec(p) {
				err = syscall.EACCES
			}
			fail(err, "access", s, "")
			return nil
		}},
		m{"space", 1, func(_ any, a []any) any {
			size, free := in.os.Space(in.os.Path(name(arg(a, 0))))
			return in.array([]any{float64(size), float64(free)})
		}},
	)
}

// Descriptors, sockets and web requests.

func (in *Interp) sockets(o *Object) {
	fdOf := func(a []any) int { return in.int(arg(a, 0), -1) }
	in.methods(o, "-",
		m{"onRead", 2, func(_ any, a []any) any {
			fd, f := fdOf(a), arg(a, 1)
			if !callable(f) {
				for _, w := range in.watched {
					if w.fd == fd {
						w.read, w.reads = nil, nil
					}
				}
				return nil
			}
			if fd < 0 {
				return nil
			}
			w := in.watch(fd, nil)
			_ = in.os.Block(fd, false)
			w.reads = f
			w.read = func() {
				b, err := in.os.Read(fd, 64<<10)
				in.charge(len(b))
				switch {
				case err == syscall.EAGAIN: //nolint:errorlint // those of unix are not wrapped
				case err != nil && !errors.Is(err, io.EOF):
					in.call(f, nil, nil, in.errno2(err, "read").v)
				case len(b) == 0:
					w.read, w.reads = nil, nil
					in.call(f, nil, null)
				default:
					in.call(f, nil, in.buffer(b))
				}
			}
			return nil
		}},
		m{"send", 3, func(_ any, a []any) any {
			fd := fdOf(a)
			b, _ := bytesOf(arg(a, 1))
			cb := arg(a, 2)
			in.flush()
			w := in.watch(fd, nil)
			_ = in.os.Block(fd, false)
			later := func(v ...any) {
				in.charge(80)
				in.ticksNext = append(in.ticksNext, job{f: cb, a: v, around: in.around})
			}
			push := func() bool {
				for len(b) > 0 {
					n, err := in.os.Write(fd, b[:min(len(b), 32<<10)])
					if err == syscall.EAGAIN || err == nil && n == 0 { //nolint:errorlint // as above
						return false
					}
					if err != nil {
						w.write, w.writes = nil, nil
						later(in.errno2(err, "write").v)
						return true
					}
					b = b[n:]
				}
				w.write, w.writes = nil, nil
				later(null)
				return true
			}
			if !push() {
				w.write, w.writes = func() { push() }, []any{cb, arg(a, 1)}
			}
			return nil
		}},
		m{"shutdown", 1, func(_ any, a []any) any { _ = in.os.Shutdown(fdOf(a), 1); return nil }},
		m{"close", 1, func(_ any, a []any) any {
			if fd := fdOf(a); fd >= 0 {
				in.unwatch(fd)
			}
			return nil
		}},
		m{"unref", 1, func(_ any, a []any) any {
			for _, w := range in.watched {
				if w.fd == fdOf(a) {
					w.free = true
				}
			}
			return nil
		}},
		m{"isIP", 1, func(_ any, a []any) any {
			at, err := netip.ParseAddr(in.str(arg(a, 0)))
			switch {
			case err != nil:
				return 0.0
			case at.Is4():
				return 4.0
			}
			return 6.0
		}},
		m{"lookup", 1, func(_ any, a []any) any {
			r := in.array(nil)
			for _, at := range in.lookup(in.str(arg(a, 0))) {
				x := in.object()
				x.put(k("address"), at.String(), fAll)
				x.put(k("family"), map[bool]any{true: 4.0, false: 6.0}[at.Is4()], fAll)
				in.append(r, x)
			}
			return r
		}},
		m{"servers", 0, func(any, []any) any {
			r := in.array(nil)
			b, _ := in.os.FS().ReadFile("/etc/resolv.conf")
			for l := range strings.Lines(string(b[:min(len(b), 4096)])) {
				if f := strings.Fields(l); len(f) > 1 && f[0] == "nameserver" {
					in.append(r, f[1])
				}
			}
			return r
		}},
		m{"connect", 4, func(_ any, a []any) any {
			in.connect(arg(a, 0), in.str(arg(a, 1)), in.int(arg(a, 2), 0), arg(a, 3))
			return nil
		}},
		m{"listen", 3, func(_ any, a []any) any {
			r := in.object()
			if p, ok := arg(a, 0).(string); ok {
				fd, err := in.os.Socket(unix.AFUnix, 1)
				if err == nil {
					if err = in.os.Bind(fd, unix.Addr{Path: in.os.Path(p)}); err == nil {
						err = in.os.Listen(fd, 511)
					}
				}
				if err != nil {
					panic(in.busy(err, p, 0))
				}
				r.put(k("fd"), float64(fd), fAll)
				r.put(k("address"), p, fAll)
				return r
			}
			host, port := in.str(arg(a, 1)), in.int(arg(a, 2), 0)
			at, err := netip.ParseAddr(host)
			if err != nil {
				l := in.lookup(host)
				if len(l) == 0 {
					panic(in.fail(in.p.err, "getaddrinfo ENOTFOUND "+host))
				}
				at = l[0]
			}
			fam, name := unix.AFInet6, "IPv6"
			if at.Is4() {
				fam, name = unix.AFInet, "IPv4"
			}
			fd, err := in.os.Socket(fam, 1)
			if err == nil {
				if err = in.os.Bind(fd, unix.Addr{AddrPort: netip.AddrPortFrom(at, uint16(port&0xffff))}); err == nil { //nolint:gosec // cut to size
					err = in.os.Listen(fd, 511)
				}
			}
			if err != nil {
				panic(in.busy(err, host, port))
			}
			here, _, _, _ := in.os.Names(fd)
			x := in.object()
			x.put(k("address"), at.String(), fAll)
			x.put(k("family"), name, fAll)
			x.put(k("port"), float64(here.Port()), fAll)
			r.put(k("fd"), float64(fd), fAll)
			r.put(k("address"), x, fAll)
			return r
		}},
		m{"onAccept", 2, func(_ any, a []any) any {
			fd, f := fdOf(a), arg(a, 1)
			w := in.watch(fd, nil)
			_ = in.os.Block(fd, false)
			w.reads = f
			w.read = func() {
				c, peer, err := in.os.Accept(fd)
				if err != nil {
					return
				}
				in.charge(2000)
				in.call(f, nil, float64(c), in.addrOf(c, peer))
			}
			return nil
		}},
		m{"request", 2, func(_ any, a []any) any { in.request(arg(a, 0), arg(a, 1)); return nil }},
	)
}

func (in *Interp) errno2(err error, call string) thrown {
	code, _ := nameOf(unix.Number(err))
	e := in.newError(in.p.err, call+" "+code)
	e.put(k("errno"), float64(-unix.Number(err)), fAll)
	e.put(k("code"), code, fAll)
	e.put(k("syscall"), call, fAll)
	return thrown{e}
}

func (in *Interp) busy(err error, host string, port int) thrown {
	code, text := nameOf(unix.Number(err))
	at := host
	if port > 0 {
		if at += ":" + strconv.Itoa(port); strings.Contains(host, ":") {
			at = host + ":" + strconv.Itoa(port)
		}
	}
	below := in.below
	in.below = nil
	e := in.newError(in.p.err, "listen "+code+": "+text+" "+at)
	in.below = below
	e.put(k("code"), code, fAll)
	e.put(k("errno"), float64(-unix.Number(err)), fAll)
	e.put(k("syscall"), "listen", fAll)
	e.put(k("address"), host, fAll)
	if port > 0 {
		e.put(k("port"), float64(port), fAll)
	}
	return thrown{e}
}

// lookup are the addresses of a host.
func (in *Interp) lookup(host string) []netip.Addr {
	if at, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{at}
	}
	in.flush()
	in.rest()
	l, err := in.os.Resolve("node", host)
	if in.os.Ctx.Err() != nil {
		panic(gone{130})
	}
	if err != nil {
		return nil
	}
	return l
}

func (in *Interp) addrOf(fd int, peer unix.Addr) *Object {
	here, there, _, _ := in.os.Names(fd)
	if peer.IsValid() {
		there = peer
	}
	x := in.object()
	if !there.IsValid() {
		return x
	}
	x.put(k("address"), there.Addr().String(), fAll)
	x.put(k("port"), float64(there.Port()), fAll)
	x.put(k("family"), map[bool]any{true: "IPv4", false: "IPv6"}[there.Addr().Is4()], fAll)
	x.put(k("localAddress"), here.Addr().String(), fAll)
	x.put(k("localPort"), float64(here.Port()), fAll)
	return x
}

// children are the calls below child_process.
func (in *Interp) children(o *Object) {
	listOf := func(v any) (l []string) {
		for _, s := range in.items(v) {
			l = append(l, in.str(s))
		}
		return l
	}
	// start starts a program. ends are what its parent has of its first three descriptors.
	start := func(a []any) (pid int, ends [3]int, code string) {
		in.flush()
		in.charge(4000)
		ends = [3]int{-1, -1, -1}
		p := unix.Program{File: in.str(arg(a, 0)), Argv: listOf(arg(a, 1)), Env: listOf(arg(a, 2)), Fds: map[int]int{}}
		if d, ok := arg(a, 3).(string); ok {
			p.Dir = d
		}
		var theirs []int
		for i, v := range in.items(arg(a, 4)) {
			switch {
			case v == "inherit":
				p.Fds[i] = i
			case v == "ignore":
			case v == "pipe" && i < 3:
				r, w, err := in.os.Pipe()
				if err != nil {
					code = "EMFILE"
					break
				}
				if i > 0 {
					r, w = w, r
				}
				p.Fds[i], ends[i] = r, w
				theirs = append(theirs, r)
			default:
				if f, ok := v.(float64); ok {
					p.Fds[i] = int(f)
				}
			}
		}
		if len(in.kids) > 200 {
			code = "EAGAIN"
		}
		if code == "" {
			var err error
			if pid, err = in.os.Start(p); err != nil {
				if in.os.Ctx.Err() != nil {
					panic(gone{130})
				}
				code, _ = nameOf(unix.Number(unix.Err(err)))
			}
		}
		for _, fd := range theirs {
			_ = in.os.Close(fd)
		}
		if code != "" {
			for i, fd := range ends {
				if fd >= 0 {
					_ = in.os.Close(fd)
				}
				ends[i] = -1
			}
		}
		return pid, ends, code
	}
	in.methods(o, "-",
		m{"spawn", 6, func(_ any, a []any) any {
			pid, ends, code := start(a)
			r := in.object()
			if code != "" {
				r.put(k("error"), code, fAll)
				return r
			}
			r.put(k("pid"), float64(pid), fAll)
			fds := in.array(nil)
			for _, fd := range ends {
				if fd < 0 {
					in.append(fds, nil)
				} else {
					in.append(fds, float64(fd))
				}
			}
			r.put(k("fds"), fds, fAll)
			return r
		}},
		m{"onExit", 2, func(_ any, a []any) any {
			in.kids = append(in.kids, &child{pid: in.int(arg(a, 0), -1), then: arg(a, 1)})
			return nil
		}},
		m{"forget", 1, func(_ any, a []any) any {
			for _, c := range in.kids {
				if float64(c.pid) == arg(a, 0) {
					c.free = true
				}
			}
			return nil
		}},
		m{"spawnSync", 9, func(_ any, a []any) any { return in.runNow(a, start) }},
	)
}

// runNow runs a program to its end.
func (in *Interp) runNow(a []any, start func([]any) (int, [3]int, string)) any {
	r := in.object()
	in.hold(r)
	defer in.release(1)
	pid, ends, code := start(a)
	if code != "" {
		r.put(k("error"), code, fAll)
		r.put(k("status"), null, fAll)
		r.put(k("signal"), null, fAll)
		r.put(k("output"), null, fAll)
		r.put(k("pid"), 0.0, fAll)
		return r
	}
	input, _ := bytesOf(arg(a, 5))
	limit := time.Duration(in.whole(arg(a, 6))) * time.Millisecond
	most := in.int(arg(a, 7), 1<<20)
	if most <= 0 || most > maxText {
		most = maxText
	}
	sig := in.signalOf(arg(a, 8))
	began := in.clock()
	var out [3][]byte
	for i, fd := range ends {
		if fd >= 0 {
			_ = in.os.Block(fd, false)
		}
		if i == 0 && fd >= 0 && len(input) == 0 {
			_ = in.os.Close(fd)
			ends[0] = -1
		}
	}
	for ends[0] >= 0 || ends[1] >= 0 || ends[2] >= 0 {
		var read, write []int
		for i, fd := range ends {
			if fd >= 0 && i > 0 {
				read = append(read, fd)
			}
		}
		if ends[0] >= 0 {
			write = append(write, ends[0])
		}
		wait := time.Duration(-1)
		if limit > 0 && code == "" {
			wait = max(0, limit-(in.clock()-began))
		}
		in.rest()
		rd, wr, err := in.os.Poll(read, write, wait)
		if in.os.Ctx.Err() != nil {
			panic(gone{130})
		}
		if err != nil {
			break
		}
		if limit > 0 && in.clock()-began >= limit && code == "" {
			code = "ETIMEDOUT"
			_ = in.os.Kill(pid, sig)
		}
		if len(wr) > 0 {
			n, err := in.os.Write(ends[0], input[:min(len(input), 32<<10)])
			input = input[max(0, n):]
			if len(input) == 0 || err != nil && err != syscall.EAGAIN { //nolint:errorlint // of unix
				_ = in.os.Close(ends[0])
				ends[0] = -1
			}
		}
		for i := 1; i < 3; i++ {
			if ends[i] < 0 || !slices.Contains(rd, ends[i]) {
				continue
			}
			b, err := in.os.Read(ends[i], 64<<10)
			if err == syscall.EAGAIN { //nolint:errorlint // of unix
				continue
			}
			if len(b) == 0 {
				_ = in.os.Close(ends[i])
				ends[i] = -1
				continue
			}
			if len(out[i])+len(b) > most && code == "" {
				code = "ENOBUFS"
				b = b[:most-len(out[i])]
				_ = in.os.Kill(pid, sig)
			}
			if len(out[i])+len(b) <= most {
				in.sized(len(b))
				out[i] = append(out[i], b...)
			}
		}
	}
	var status, by int
	for {
		wait := limit > 0 && code == ""
		got, s, g, err := in.os.Wait(pid, wait)
		if in.os.Ctx.Err() != nil {
			panic(gone{130})
		}
		if err != nil || got != 0 {
			status, by = s, g
			break
		}
		if in.clock()-began >= limit {
			code = "ETIMEDOUT"
			_ = in.os.Kill(pid, sig)
			continue
		}
		in.os.Sleep(10 * time.Millisecond)
	}
	if code != "" {
		r.put(k("error"), code, fAll)
	}
	if by != 0 {
		r.put(k("status"), null, fAll)
		r.put(k("signal"), signalName(by), fAll)
	} else {
		r.put(k("status"), float64(status), fAll)
		r.put(k("signal"), null, fAll)
	}
	l := in.array([]any{null})
	r.put(k("output"), l, fAll)
	for i, v := range in.items(arg(a, 4)) {
		switch {
		case i == 0 || i > 2:
		case v == "pipe":
			in.append(l, in.buffer(out[i]))
		default:
			in.append(l, null)
		}
	}
	r.put(k("pid"), float64(pid), fAll)
	return r
}

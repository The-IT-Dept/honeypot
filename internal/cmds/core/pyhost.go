package core

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// pyHost is what Python's modules see of the machine: its files, commands and cards.
type pyHost struct {
	ctx context.Context
	p   *shell.Proc
	env any      // os.environ, once it was asked for
	way []string // through the library to where a command is started, for a traceback
	saw func(line string, status int)
}

const pyModules = " os sys subprocess socket time re json base64 platform random math urllib http shutil pty threading hashlib hmac struct signal getpass datetime uuid string itertools " +
	"functools collections ctypes ssl tempfile glob pathlib binascii select fcntl termios multiprocessing concurrent asyncio logging argparse traceback inspect codecs zlib gzip zipfile tarfile io stat pwd grp " +
	"errno warnings copy pickle csv sqlite3 email html xml smtplib ftplib telnetlib resource secrets contextlib typing types abc importlib ast gc psutil yaml requests numpy torch vllm transformers pynvml " +
	"operator statistics decimal fractions textwrap queue heapq bisect array weakref enum dataclasses shlex locale unittest pdb timeit dis builtins readline curses tty socketserver ipaddress configparser optparse atexit sched calendar cmath numbers "

func newPython(ctx context.Context, p *shell.Proc, argv []string) *py.Interp {
	in := py.New((&pyHost{ctx: ctx, p: p}).host())
	in.Argv = argv
	return in
}

// host ties an interpreter to h's process and context.
func (h *pyHost) host() py.Host {
	ctx, p := h.ctx, h.p
	return py.Host{
		Ctx: ctx,
		Out: func(s string) error { _, err := io.WriteString(p.Stdout, s); return err },
		Err: func(s string) error { _, err := io.WriteString(p.Stderr, s); return err },
		In:  inputLines(p),
		Now: func() time.Time { return now(p) },
		Sleep: func(d time.Duration) bool {
			for ; d > time.Minute; d -= time.Minute {
				if !p.Sleep(ctx, time.Minute) {
					return false
				}
			}
			return p.Sleep(ctx, d)
		},
		TTY:    p.IsTTY,
		Held:   !p.IsTTY(1),
		Broken: func() bool { why := context.Cause(ctx); return why != nil && why.Error() == "interrupt" },
		Load: func(name string) (any, bool) {
			top, _, sub := strings.Cut(name, ".")
			if !hasWord(pyModules, top) || sub && !hasWord(pyParts, name) && !hasWord("torch transformers vllm numpy", top) {
				_, err := h.p.FS.Lstat(world.WheelDir + "/" + top + "/__init__.py") // what pip put there
				return pyModuleOf(name), err == nil && !sub && !strings.Contains(top, "/")
			}
			return pyModuleOf(name), true
		},
		Read: func(name string) (string, error) {
			b, err := h.p.FS.ReadFile(loc(h.p, name))
			return string(b[:min(len(b), 8<<20)]), err
		},
		Save: func(name, data string, end bool) error {
			if data == "" && !end {
				return save(h.p, name, nil, umasked, false)
			}
			return save(h.p, name, []byte(data), umasked, end)
		},
		Exec:    func(_ *py.Interp, src string) { note(p, scriptEvent(p, "python", src)) },
		Missing: h.attr,
	}
}

func pyModuleOf(name string) *py.Module {
	return &py.Module{Name: name, Get: func(string) (any, bool) { return nil, false }}
}

// pyParts are the modules inside others.
const pyParts = "os.path urllib.request urllib.parse urllib.error http.client http.server concurrent.futures xml.etree xml.etree.ElementTree email.mime importlib.util logging.handlers multiprocessing.pool " +
	"torch.cuda torch.version torch.nn torch.backends torch.backends.cuda torch.backends.cudnn torch.distributed requests.exceptions"

var pyNumbers = map[string]int64{
	"socket.AF_INET": 2, "socket.AF_INET6": 10, "socket.AF_UNIX": 1, "socket.SOCK_STREAM": 1, "socket.SOCK_DGRAM": 2, "socket.SOCK_RAW": 3, "socket.SOL_SOCKET": 1, "socket.SO_REUSEADDR": 2, "socket.IPPROTO_TCP": 6,
	"subprocess.PIPE": -1, "subprocess.STDOUT": -2, "subprocess.DEVNULL": -3, "os.O_RDONLY": 0, "os.O_WRONLY": 1, "os.O_RDWR": 2, "os.O_CREAT": 64, "os.F_OK": 0, "os.R_OK": 4, "os.W_OK": 2, "os.X_OK": 1,
	"signal.SIGTERM": 15, "signal.SIGKILL": 9, "signal.SIGINT": 2, "signal.SIGHUP": 1, "signal.SIGCHLD": 17, "errno.ENOENT": 2, "errno.EACCES": 13, "errno.ECONNREFUSED": 111, "os.P_NOWAIT": 1,
}

// pyErrors are the exceptions modules have, with the one each is under.
var pyErrors = map[string]string{
	"subprocess.CalledProcessError": "Exception", "subprocess.TimeoutExpired": "Exception", "socket.error": "OSError", "socket.timeout": "TimeoutError", "socket.gaierror": "OSError", "socket.herror": "OSError",
	"urllib.error.URLError": "OSError", "urllib.error.HTTPError": "OSError", "requests.exceptions.RequestException": "OSError", "requests.exceptions.ConnectionError": "OSError", "requests.exceptions.Timeout": "OSError", "shutil.Error": "OSError", "queue.Empty": "Exception",
}

func (h *pyHost) attr(in *py.Interp, m *py.Module, name string) (any, bool) {
	full := m.Name + "." + name
	v := h.p.Deps.Machine
	if name == "__version__" {
		if b, err := h.p.FS.ReadFile(world.WheelDir + "/" + m.Name + "/__init__.py"); err == nil && m.Name != "torch" {
			if _, x, ok := strings.Cut(string(b[:min(len(b), 4096)]), "__version__ = \""); ok {
				x, _, _ = strings.Cut(x, "\"")
				return x, true
			}
		}
	}
	switch full {
	case "sys.version":
		return pyVersion + " (" + pyBuild + ") [GCC 13.3.0]", true
	case "sys.version_info":
		return &py.Named{Name: "sys.version_info", Fields: []string{"major", "minor", "micro", "releaselevel", "serial"}, Tuple: py.Tuple{int64(3), int64(12), int64(3), "final", int64(0)}}, true
	case "sys.hexversion":
		return int64(0x030c03f0), true
	case "sys.executable":
		return "/usr/bin/python3", true
	case "os.name":
		return "posix", true
	case "os.sep":
		return "/", true
	case "os.linesep":
		return "\n", true
	case "os.devnull":
		return "/dev/null", true
	case "os.environ":
		if h.env != nil {
			return h.env, true
		}
		d := in.Call(must(in, "dict"), nil, nil)
		for _, kv := range h.p.Environ() {
			k, x, _ := strings.Cut(kv, "=")
			in.SetItem(d, k, x)
		}
		h.env = py.Environ(d)
		return h.env, true
	case "torch.__version__":
		return world.WheelVersion("torch") + "+cu" + strings.ReplaceAll(v.Versions.CUDA, ".", ""), true
	case "torch.version.cuda":
		return v.Versions.CUDA, true
	case "torch.backends.cudnn.enabled":
		return true, true
	case "requests.__version__":
		return "2.31.0", true
	case "yaml.__version__":
		return "6.0.1", true
	case "psutil.__version__":
		return "5.9.8", true
	case "vllm.__version__":
		return v.Versions.VLLM, true
	case "socket.error", "socket.timeout", "os.error":
		return in.Exception(map[string]string{"socket.timeout": "TimeoutError"}[full]+map[bool]string{true: "OSError"}[name == "error"], ""), true
	case "os.exit", "os.sleep", "sys.quit", "time.now", "torch.cuda.gpu_count", "os.shell", "datetime.now", "json.parse": // what people get wrong
		return nil, false
	}
	if n, ok := pyNumbers[full]; ok {
		return n, true
	}
	if up, ok := pyErrors[full]; ok {
		return in.Exception(full, up), true
	}
	if hasWord(pyParts, full) {
		return pyModuleOf(full), true
	}
	if strings.HasPrefix(name, "__") {
		return nil, false
	}
	return &py.Native{Name: name, F: func(c *py.Call) any { return h.call(full, c) }}, true
}

func must(in *py.Interp, name string) any {
	v, _ := in.Builtin(name)
	return v
}

// obj is an object with these attributes and methods.
func (h *pyHost) obj(in *py.Interp, class string, attrs map[string]any, methods map[string]func(c *py.Call) any) *py.Obj {
	mod, name := "", class
	if i := strings.LastIndexByte(class, '.'); i > 0 {
		mod, name = class[:i], class[i+1:]
	}
	o := &py.Obj{Cls: py.NewClass(mod, name), Attrs: attrs}
	if o.Attrs == nil {
		o.Attrs = map[string]any{}
	}
	for k, f := range methods {
		if strings.HasPrefix(k, "__") {
			o.Cls.Set(k, &py.Native{Name: k, F: f})
		} else {
			o.Attrs[k] = &py.Native{Name: k, F: f}
		}
	}
	o.Attrs["close"] = or1(o.Attrs["close"], &py.Native{Name: "close", F: func(*py.Call) any { return nil }})
	return o
}

func float(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}

func uuidText(b []byte) string {
	b = slices.Clone(b)
	b[6], b[8] = b[6]&0xf|0x40, b[8]&0x3f|0x80
	s := hex.EncodeToString(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

func or1(a, b any) any {
	if a != nil {
		return a
	}
	return b
}

// run is os.system, subprocess and the rest: a string for the shell, or a list of arguments.
func (h *pyHost) run(c *py.Call, p *shell.Proc, cmd any, inShell bool) int {
	st := h.start(c, p, cmd, inShell)
	if h.saw != nil {
		line, ok := cmd.(string)
		if !ok {
			var l []string
			for _, a := range c.In.All(cmd) {
				l = append(l, c.In.Str(a))
			}
			if line = strings.Join(l, " "); len(l) == 3 && l[1] == "-c" { // the shell's own form says more
				line = l[2]
			}
		}
		h.saw(line, st)
	}
	return st
}

func (h *pyHost) start(c *py.Call, p *shell.Proc, cmd any, inShell bool) int {
	c.In.FlushFiles()
	if h.env != nil { // what the program changed in its environment
		var l []string
		had := h.p.Environ()
		for _, k := range c.In.All(h.env) {
			if kv := c.In.Str(k) + "=" + c.In.Str(c.In.Item(h.env, k)); !slices.Contains(had, kv) {
				l = append(l, kv)
			}
		}
		if l != nil {
			q := child(p).With(l...)
			q.Stdin, q.Stdout, q.Stderr, q.Dir = p.Stdin, p.Stdout, p.Stderr, p.Dir
			p = q
		}
	}
	if s, ok := cmd.(string); ok && inShell {
		return child(p).Script(h.ctx, s)
	}
	var l []string
	if s, ok := cmd.(string); ok {
		l = []string{s} // without a shell the whole string is a program's name
	} else {
		for _, a := range c.In.All(cmd) {
			switch a.(type) {
			case string, py.Bytes:
			default:
				c.In.Raise("TypeError", "expected str, bytes or os.PathLike object, not %s", py.TypeName(a))
			}
			l = append(l, c.In.Str(a))
		}
		if len(l) == 1 && inShell {
			return child(p).Script(h.ctx, l[0])
		}
	}
	if len(l) == 0 {
		c.In.Raise("IndexError", "list index out of range")
	}
	if !p.Has(l[0]) {
		c.In.OSErr(syscall.ENOENT, l[0], h.way...)
	}
	return child(p).Exec(h.ctx, l[0], l[1:]...)
}

func (h *pyHost) output(c *py.Call, cmd any) string {
	var b bytes.Buffer
	h.run(c, with(h.p, nil, &transcript{&b}, nil), cmd, true)
	return b.String()
}

// subprocess runs a command for the functions of that module.
func (h *pyHost) subprocess(name string, c *py.Call) any {
	in := c.In
	cmd, ok := c.Arg(0, "args")
	if !ok {
		in.Raise("TypeError", "%s() missing 1 required positional argument: 'args'", name)
	}
	is := func(k string) bool { return c.K[k] == true }
	text := is("text") || is("universal_newlines") || c.K["encoding"] != nil
	mk := func(b *bytes.Buffer) any {
		if text {
			return b.String()
		}
		return py.Bytes(b.String())
	}
	var o, e bytes.Buffer
	q := with(h.p, empty(), nil, nil)
	piped := func(k string) bool { return c.K[k] == int64(-1) || is("capture_output") }
	keepOut := piped("stdout") || name == "check_output"
	keepErr := piped("stderr")
	if keepOut {
		q.Stdout = &transcript{&o}
	} else if c.K["stdout"] == int64(-3) {
		q.Stdout = io.Discard
	}
	switch {
	case keepErr:
		q.Stderr = &transcript{&e}
	case c.K["stderr"] == int64(-3):
		q.Stderr = io.Discard
	case c.K["stderr"] == int64(-2):
		q.Stderr = q.Stdout
	}
	if s, ok := c.K["input"]; ok {
		q.Stdin = strings.NewReader(in.Str(s))
		if b, ok := s.(py.Bytes); ok {
			q.Stdin = strings.NewReader(string(b))
		}
	} else if name != "Popen" && !piped("stdin") {
		q.Stdin = h.p.Stdin
	}
	if d, ok := c.K["cwd"].(string); ok {
		if !isDir(h.p, d) {
			in.OSErr(syscall.ENOENT, d)
		}
		q.Dir = loc(h.p, d)
	}
	const start = "|Popen(*popenargs, **kwargs)|"
	h.way = []string{"subprocess.py:1955:_execute_child\traise child_exception_type(errno_num, err_msg, err_filename)", "subprocess.py:1026:__init__\tself._execute_child(args, executable, preexec_fn, close_fds,"}
	out := "subprocess.py:466:check_output\treturn |run(*popenargs, stdout=PIPE, timeout=timeout, check=True,|"
	switch name {
	case "run":
		h.way = append(h.way, "subprocess.py:548:run\twith "+start+" as process:")
	case "check_output":
		h.way = append(h.way, "subprocess.py:548:run\twith "+start+" as process:", out)
	case "call":
		h.way = append(h.way, "subprocess.py:389:call\twith "+start+" as p:")
	case "check_call":
		h.way = append(h.way, "subprocess.py:389:call\twith "+start+" as p:", "subprocess.py:408:check_call\tretcode = |call(*popenargs, **kwargs)|")
	}
	st := int64(h.run(c, q, cmd, is("shell")))
	h.way = nil
	outV, errV := any(nil), any(nil)
	if keepOut {
		outV = mk(&o)
	}
	if keepErr {
		errV = mk(&e)
	}
	if st != 0 && (is("check") || strings.HasPrefix(name, "check_")) {
		x := in.Call(in.Exception("subprocess.CalledProcessError", "Exception"), []any{"Command " + in.Repr(cmd) + " returned non-zero exit status " + in.Repr(st) + "."}, nil).(*py.Obj)
		x.Attrs["returncode"], x.Attrs["cmd"], x.Attrs["output"], x.Attrs["stdout"], x.Attrs["stderr"] = st, cmd, outV, outV, errV
		switch failed := "subprocess.py:571:run\traise CalledProcessError(retcode, process.args,"; name {
		case "run":
			in.Within(x, failed)
		case "check_output":
			in.Within(x, failed, out)
		case "check_call":
			in.Within(x, "subprocess.py:413:check_call\traise CalledProcessError(retcode, cmd)")
		}
		in.Throw(x)
	}
	switch name {
	case "check_output":
		return outV
	case "call", "check_call":
		return st
	case "Popen":
		a := map[string]any{"args": cmd, "returncode": st, "pid": int64(pid(h.p) + 1), "stdout": nil, "stderr": nil, "stdin": nil}
		if keepOut {
			a["stdout"] = py.NewFile("3", o.String(), !text)
		}
		if keepErr {
			a["stderr"] = py.NewFile("5", e.String(), !text)
		}
		done := func(*py.Call) any { return st }
		nothing := func(*py.Call) any { return nil }
		return h.obj(in, "subprocess.Popen", a, map[string]func(*py.Call) any{"wait": done, "poll": done, "kill": nothing, "terminate": nothing,
			"communicate": func(*py.Call) any { return py.Tuple{outV, errV} }, "__enter__": func(c *py.Call) any { in.Stop(); return nil }})
	}
	s := "CompletedProcess(args=" + in.Repr(cmd) + ", returncode=" + in.Repr(st)
	if keepOut {
		s += ", stdout=" + in.Repr(outV)
	}
	if keepErr {
		s += ", stderr=" + in.Repr(errV)
	}
	return h.obj(in, "subprocess.CompletedProcess", map[string]any{"args": cmd, "returncode": st, "stdout": outV, "stderr": errV}, map[string]func(*py.Call) any{"__repr__": func(*py.Call) any { return s + ")" }})
}

func (h *pyHost) stat(c *py.Call, follow bool) any {
	name := c.Text(0)
	i, err := h.p.FS.Lstat(loc(h.p, name))
	if follow {
		i, err = h.p.FS.Stat(loc(h.p, name))
	}
	if err != nil {
		c.In.OSErr(err, name)
	}
	mode := int64(i.Mode.Perm())
	switch {
	case i.Mode.IsDir():
		mode |= 0o40000
	case i.Mode&fs.ModeSymlink != 0:
		mode |= 0o120000
	case i.Mode&fs.ModeCharDevice != 0:
		mode |= 0o20000
	case i.Mode&fs.ModeDevice != 0:
		mode |= 0o60000
	default:
		mode |= 0o100000
	}
	return &py.Named{Name: "os.stat_result", Fields: strings.Fields("st_mode st_ino st_dev st_nlink st_uid st_gid st_size st_atime st_mtime st_ctime"),
		Tuple: py.Tuple{mode, int64(i.Ino), int64(66306), int64(h.p.FS.Links(i)), int64(i.UID), int64(i.GID), i.Len(), i.Accessed().Unix(), i.MTime.Unix(), i.Changed().Unix()}}
}

func (h *pyHost) socket(in *py.Interp, kind int64) any {
	var wait time.Duration
	var open io.ReadWriteCloser // to a service of this machine
	target := func(c *py.Call) (host, port string) {
		l, ok := append(c.A, nil)[0].(py.Tuple)
		if !ok || len(l) < 2 {
			in.Raise("TypeError", "AF_INET address must be tuple, not %s", py.TypeName(append(c.A, nil)[0]))
		}
		return in.Str(l[0]), in.Str(l[1])
	}
	connect := func(c *py.Call) error { // nothing is ever dialled
		host, port := target(c)
		note(h.p, event.Event{Kind: event.Forward, User: h.p.User.Name, Data: map[string]any{"target": host + ":" + port, "via": "python"}})
		if a := h.address(in, host); a.IsLoopback() || a == h.p.Deps.Machine.PrivateIP {
			if kind == 2 {
				return nil
			}
			c, err := shell.Dial(h.ctx, h.p.Sys, "tcp", a.String(), port)
			if err != nil {
				return err
			}
			open = c
			context.AfterFunc(h.ctx, func() { _ = c.Close() })
			return nil
		}
		d := wait
		if d == 0 {
			d = 20 * time.Second
		}
		if !h.p.Sleep(h.ctx, d) {
			in.Cancelled()
		}
		return syscall.ETIMEDOUT
	}
	hold := func(*py.Call) any { // for somebody who will not come
		for h.p.Sleep(h.ctx, time.Minute) {
		}
		in.Cancelled()
		return nil
	}
	nothing := func(*py.Call) any { return nil }
	recv := func(c *py.Call) any {
		if open == nil {
			return hold(c)
		}
		if t, ok := open.(net.Conn); ok {
			end := time.Time{}
			if wait > 0 {
				end = time.Now().Add(wait)
			}
			_ = t.SetReadDeadline(end)
		}
		b := make([]byte, max(0, min(c.Int(0, 4096), 1<<20)))
		n, err := open.Read(b)
		if late := net.Error(nil); errors.As(err, &late) && late.Timeout() {
			in.Raise("TimeoutError", "timed out")
		}
		return py.Bytes(b[:n])
	}
	send := func(c *py.Call) any {
		s := c.Text(0)
		if open != nil {
			h.p.Sess.Go(func() { _, _ = io.WriteString(open, s) }) // it may be writing as well
		}
		return int64(len(s))
	}
	return h.obj(in, "socket.socket", map[string]any{"type": kind}, map[string]func(*py.Call) any{
		"connect": func(c *py.Call) any {
			if err := connect(c); err != nil && kind != 2 {
				if errors.Is(err, syscall.ETIMEDOUT) && wait > 0 {
					in.Raise("TimeoutError", "timed out")
				}
				in.OSErr(err, nil)
			}
			return nil
		},
		"connect_ex": func(c *py.Call) any {
			switch err := connect(c); {
			case err == nil:
				return int64(0)
			case errors.Is(err, syscall.ECONNREFUSED):
				return int64(111)
			}
			return int64(map[bool]int{true: 11, false: 110}[wait > 0])
		},
		"settimeout": func(c *py.Call) any {
			switch v := append(c.A, nil)[0].(type) {
			case int64:
				wait = time.Duration(max(0, min(v, 600))) * time.Second
			case float64:
				wait = time.Duration(max(0, min(v, 600)) * float64(time.Second))
			}
			return nil
		},
		"bind": nothing, "listen": nothing, "setsockopt": nothing, "shutdown": nothing, "setblocking": nothing, "accept": hold, "recv": recv, "recvfrom": hold,
		"send": send, "sendall": func(c *py.Call) any { send(c); return nil }, "sendto": func(c *py.Call) any { return int64(len(c.Text(0))) },
		"fileno":      func(*py.Call) any { return int64(3) },
		"getsockname": func(*py.Call) any { return py.Tuple{h.p.Deps.Machine.PrivateIP.String(), int64(41822)} },
		"__repr__": func(*py.Call) any {
			return "<socket.socket fd=3, family=2, type=" + in.Repr(kind) + ", proto=0, laddr=('0.0.0.0', 0)>"
		},
	})
}

// address is where a name leads, or the exception of one that leads nowhere.
func (h *pyHost) address(in *py.Interp, name string) netip.Addr {
	m := h.p.Deps.Machine
	switch name {
	case m.Hostname, m.FQDN():
		return netip.AddrFrom4([4]byte{127, 0, 1, 1})
	case "localhost":
		return netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	if a, err := netip.ParseAddr(name); err == nil {
		return a
	}
	a, err := names.Lookup(h.p.Deps, h.p.Sess, "python3", name)
	if err != nil {
		code, text := int64(-3), "Temporary failure in name resolution"
		if errors.Is(err, names.ErrNotFound) {
			code, text = -2, "Name or service not known"
		}
		in.Throw(in.Call(in.Exception("socket.gaierror", "OSError"), []any{code, text}, nil).(*py.Obj))
	}
	return a.First()
}

func (h *pyHost) call(name string, c *py.Call) any {
	p, m, in := h.p, h.p.Deps.Machine, c.In
	file := func(err error) any {
		if err != nil {
			in.OSErr(err, c.Text(0))
		}
		return nil
	}
	full := func(i int) string { return loc(p, c.Text(i)) }
	if f, ok := strings.CutPrefix(name, "os.path."); ok {
		return h.path(f, c)
	}
	switch name {
	case "os.system":
		return int64(h.run(c, p, c.Text(0), true)&255) << 8
	case "os.popen":
		f := py.NewFile("3", h.output(c, c.Text(0)), false)
		return f
	case "subprocess.getoutput":
		return strings.TrimSuffix(h.output(c, c.Text(0)), "\n")
	case "subprocess.getstatusoutput":
		var b bytes.Buffer
		st := h.run(c, with(p, nil, &transcript{&b}, nil), c.Text(0), true)
		return py.Tuple{int64(st), strings.TrimSuffix(b.String(), "\n")}
	case "urllib.request.Request":
		h := h.obj(in, name, map[string]any{"full_url": c.Text(0), "headers": in.Call(must(in, "dict"), nil, nil)}, map[string]func(*py.Call) any{"add_header": func(*py.Call) any { return nil }})
		return h
	case "subprocess.check_output", "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_call":
		return h.subprocess(strings.TrimPrefix(name, "subprocess."), c)
	case "pty.spawn":
		a, _ := c.Arg(0, "argv")
		return int64(h.run(c, p, a, false) << 8)
	case "os.execl", "os.execlp", "os.execle", "os.execv", "os.execvp", "os.execve":
		c.Need(name[3:], 2, 1000)
		l := c.A[1:]
		if strings.HasPrefix(name, "os.execv") {
			l = in.All(c.A[1])
		}
		in.Replace(h.run(c, p, py.Tuple(append([]any{c.A[0]}, l[min(1, len(l)):]...)), false))
	case "os._exit":
		in.Replace(int(c.Int(0, 0) & 255))
	case "os.fork":
		return int64(pid(p) + 1)
	case "os.setsid", "os.dup2", "os.close", "os.umask", "os.nice", "signal.signal", "signal.alarm", "os.putenv", "os.waitpid", "os.wait", "gc.collect", "warnings.filterwarnings", "warnings.simplefilter", "torch.cuda.empty_cache", "torch.manual_seed":
		return nil
	case "os.kill":
		return int64(child(p).Exec(h.ctx, "kill", "-"+in.Str(c.Int(1, 15)), in.Str(c.Int(0, 0))))
	case "os.getcwd":
		return p.Dir
	case "os.chdir":
		if !isDir(p, c.Text(0)) {
			return file(syscall.ENOENT)
		}
		q := *child(p)
		q.Dir = full(0)
		h.p = &q
		return nil
	case "os.getuid", "os.geteuid":
		return int64(p.User.UID)
	case "os.getgid", "os.getegid":
		return int64(p.User.GID)
	case "os.getpid":
		return int64(pid(p))
	case "os.getppid":
		return int64(pid(p) - 1)
	case "getpass.getuser", "os.getlogin":
		return p.User.Name
	case "getpass.getpass":
		_, _ = io.WriteString(p.Stderr, "Password: ")
		p.Terminal(false, false)
		s, _ := p.ReadLine()
		p.Terminal(false, true)
		_, _ = io.WriteString(p.Stderr, "\n")
		return s
	case "os.cpu_count", "multiprocessing.cpu_count":
		return int64(m.CPUs)
	case "os.getloadavg":
		var a, b, d float64
		if s, err := p.FS.ReadFile("/proc/loadavg"); err == nil {
			f := strings.Fields(string(s) + " 0 0 0")
			a, b, d = float(f[0]), float(f[1]), float(f[2])
		}
		return py.Tuple{a, b, d}
	case "os.urandom":
		b := make([]byte, max(0, min(c.Int(0, 0), 1<<20)))
		_, _ = noise().Read(b)
		return py.Bytes(b)
	case "os.getenv":
		if h.env != nil {
			return in.Call(in.Attr(h.env, "get"), c.A, c.K)
		}
		if v := p.Getenv(c.Text(0)); v != "" {
			return v
		}
		v, _ := c.Arg(1, "default")
		return v
	case "os.listdir", "os.scandir":
		dir := "."
		if len(c.A) > 0 {
			dir = c.Text(0)
		}
		l, err := listDir(p.FS, loc(p, dir))
		if err != nil {
			in.OSErr(err, dir)
		}
		r := &py.List{}
		for _, i := range l[:min(len(l), 20_000)] {
			r.L = append(r.L, i.Name)
		}
		return r
	case "os.walk":
		r := &py.List{}
		var walk func(dir string, depth int)
		walk = func(dir string, depth int) {
			l, err := listDir(p.FS, loc(p, dir))
			if err != nil || depth > 50 || len(r.L) > 5000 || h.ctx.Err() != nil {
				return
			}
			ds, fs := &py.List{}, &py.List{}
			for _, i := range l {
				if i.Mode.IsDir() {
					ds.L = append(ds.L, i.Name)
				} else {
					fs.L = append(fs.L, i.Name)
				}
			}
			r.L = append(r.L, py.Tuple{dir, ds, fs})
			for _, d := range ds.L {
				walk(strings.TrimSuffix(dir, "/")+"/"+d.(string), depth+1)
			}
		}
		walk(c.Text(0), 0)
		return r
	case "glob.glob", "glob.iglob":
		dir, pat := path.Split(c.Text(0))
		if strings.ContainsAny(dir, "*?[") {
			in.Stop()
		}
		l, _ := listDir(p.FS, loc(p, or(dir, ".")))
		r := &py.List{}
		for _, i := range l {
			if fnmatch(pat, i.Name, false) && (i.Name[0] != '.' || strings.HasPrefix(pat, ".")) {
				r.L = append(r.L, dir+i.Name)
			}
		}
		return r
	case "os.stat", "os.lstat":
		return h.stat(c, name == "os.stat")
	case "os.access":
		_, err := p.FS.Stat(full(0))
		return err == nil && (c.Int(1, 0)&1 == 0 || p.FS.CanExec(full(0)))
	case "os.mkdir":
		return file(p.FS.Mkdir(full(0), 0o755))
	case "os.makedirs":
		if _, err := p.FS.Stat(full(0)); err == nil {
			if c.K["exist_ok"] == true {
				return nil
			}
			return file(syscall.EEXIST)
		}
		return file(p.FS.MkdirAll(full(0), 0o755))
	case "os.remove", "os.unlink":
		if i, err := p.FS.Lstat(full(0)); err == nil && i.Mode.IsDir() {
			return file(syscall.EISDIR)
		}
		return file(p.FS.Remove(full(0)))
	case "os.rmdir":
		return file(p.FS.Remove(full(0)))
	case "shutil.rmtree":
		if _, err := p.FS.Lstat(full(0)); err != nil && c.K["ignore_errors"] != true {
			return file(err)
		}
		_ = p.FS.RemoveAll(full(0))
		return nil
	case "os.rename", "os.replace", "shutil.move":
		return file(p.FS.Rename(full(0), full(1)))
	case "shutil.copy", "shutil.copyfile", "shutil.copy2":
		b, err := p.FS.ReadFile(full(0))
		if err != nil {
			return file(err)
		}
		to := c.Text(1)
		if isDir(p, to) {
			to = strings.TrimSuffix(to, "/") + "/" + path.Base(c.Text(0))
		}
		if err := save(p, to, b, umasked, false); err != nil {
			in.OSErr(err, to)
		}
		return to
	case "os.chmod":
		return file(p.FS.Chmod(full(0), fs.FileMode(c.Int(1, 0)&0o777)))
	case "os.chown":
		return file(p.FS.Chown(full(0), int(c.Int(1, 0)), int(c.Int(2, 0))))
	case "os.symlink":
		return file(p.FS.Symlink(c.Text(0), full(1)))
	case "os.readlink":
		i, err := p.FS.Lstat(full(0))
		if err != nil {
			return file(err)
		}
		return i.Target
	case "shutil.which":
		for _, d := range strings.Split(p.Getenv("PATH"), ":") {
			if f := strings.TrimSuffix(d, "/") + "/" + c.Text(0); p.FS.CanExec(f) && !isDir(p, f) {
				return f
			}
		}
		return nil
	case "os.uname":
		return h.uname("posix.uname_result", "sysname nodename release version machine")
	case "platform.uname":
		return h.uname("uname_result", "system node release version machine")
	case "socket.gethostname", "platform.node":
		return m.Hostname
	case "socket.getfqdn":
		return m.FQDN()
	case "socket.gethostbyname":
		return h.address(in, c.Text(0)).String()
	case "socket.socket":
		k := c.Int(1, 1)
		return h.socket(in, k)
	case "socket.create_connection":
		s := h.socket(in, 1).(*py.Obj)
		if v, ok := c.Arg(1, "timeout"); ok {
			in.Call(s.Attrs["settimeout"], []any{v}, nil)
		}
		return in.Call(s.Attrs["connect"], c.A[:min(1, len(c.A))], nil)
	case "platform.system":
		return "Linux"
	case "platform.machine", "platform.processor":
		return "x86_64"
	case "platform.release":
		return m.Versions.Kernel
	case "platform.version":
		return world.KernelBuild
	case "platform.architecture":
		return py.Tuple{"64bit", "ELF"}
	case "platform.python_implementation":
		return "CPython"
	case "platform.platform":
		return "Linux-" + m.Versions.Kernel + "-x86_64-with-glibc2.39"
	case "platform.python_version":
		return pyVersion
	case "platform.libc_ver":
		return py.Tuple{"glibc", "2.39"}
	case "importlib.import_module":
		return in.Call(must(in, "__import__"), c.A, nil)
	case "codecs.decode":
		return in.Call(must(in, "str"), c.A, nil)
	case "uuid.uuid4", "uuid.uuid1":
		b := make([]byte, 16)
		_, _ = noise().Read(b)
		return h.obj(in, "uuid.UUID", nil, map[string]func(*py.Call) any{"__str__": func(*py.Call) any { return uuidText(b) }, "__repr__": func(*py.Call) any { return "UUID('" + uuidText(b) + "')" }})
	case "urllib.parse.quote", "urllib.parse.unquote", "urllib.parse.urlparse", "shlex.split":
		in.Stop()
	case "threading.Thread": // which is run when it is started
		t, _ := c.Arg(1, "target")
		return h.obj(in, "threading.Thread", map[string]any{"daemon": false}, map[string]func(*py.Call) any{"start": func(*py.Call) any {
			if t == nil {
				return nil
			}
			var a []any
			if v, ok := c.K["args"]; ok {
				a = slices.Clone(in.All(v))
			}
			in.Call(t, a, nil)
			return nil
		}, "join": func(*py.Call) any { return nil }})
	case "urllib.request.urlopen", "requests.get", "requests.post", "requests.request", "requests.head", "urllib.request.urlretrieve":
		return h.fetch(name, c)
	}
	if f, ok := strings.CutPrefix(name, "torch."); ok {
		return h.torch(f, c)
	}
	in.Stop()
	return nil
}

// fetch gets a URL the way curl does here, so that both see the same world.
func (h *pyHost) fetch(name string, c *py.Call) any {
	in := c.In
	u := c.Text(0)
	if name == "requests.request" {
		u = c.Text(1)
	}
	if o, ok := append(c.A, nil)[0].(*py.Obj); ok { // a urllib.request.Request
		u, _ = o.Attrs["full_url"].(string)
	}
	web := strings.HasPrefix(name, "requests")
	if !strings.Contains(u, "://") {
		if web {
			in.Raise("requests.exceptions.MissingSchema", "Invalid URL %s: No scheme supplied. Perhaps you meant https://%s?", in.Repr(u), u)
		}
		in.Raise("ValueError", "unknown url type: %s", in.Repr(u))
	}
	args := []string{"-s", "-i", "--max-time", "20"}
	switch {
	case !web:
		args = append(args, "-L", "-A", "Python-urllib/3.12")
	case name == "requests.head":
		args = append(args, "-I")
	default:
		args = append(args, "-L", "-A", "python-requests/2.31.0")
	}
	if name == "requests.post" {
		args = append(args, "-X", "POST")
		if s, ok := c.K["data"].(string); ok {
			args = append(args, "--data-binary", s)
		}
	}
	var b bytes.Buffer
	st := with(h.p, empty(), &transcript{&b}, io.Discard).Exec(h.ctx, "curl", append(args, "--", u)...)
	if h.ctx.Err() != nil {
		in.Cancelled()
	}
	if st != 0 {
		why := map[int]string{6: "[Errno -3] Temporary failure in name resolution", 7: "[Errno 111] Connection refused"}[st]
		if why == "" {
			why = "[Errno 110] Connection timed out"
		}
		if web {
			in.Raise("requests.exceptions.ConnectionError", "('Connection aborted.', %s)", why)
		}
		in.Raise("urllib.error.URLError", "<urlopen error %s>", why)
	}
	head, body, _ := strings.Cut(b.String(), "\r\n\r\n")
	for strings.HasPrefix(body, "HTTP/") {
		head, body, _ = strings.Cut(body, "\r\n\r\n")
	}
	line, _, _ := strings.Cut(head, "\r\n")
	_, line, _ = strings.Cut(line, " ")
	code, reason, _ := strings.Cut(line, " ")
	n, _ := strconv.ParseInt(code, 10, 32)
	if !web && n >= 400 {
		in.Raise("urllib.error.HTTPError", "HTTP Error %s: %s", code, reason)
	}
	if name == "urllib.request.urlretrieve" {
		to, ok := c.Arg(1, "filename")
		if !ok || to == nil {
			to = "/tmp/tmp" + randomName(8)
		}
		if err := save(h.p, in.Str(to), []byte(body), umasked, false); err != nil {
			in.OSErr(err, to)
		}
		return py.Tuple{to, nil}
	}
	if !web {
		f := py.NewFile(u, body, true)
		f.Code = n
		return f
	}
	return h.obj(in, "requests.models.Response", map[string]any{"status_code": n, "text": body, "content": py.Bytes(body), "ok": n < 400, "url": u, "reason": reason}, map[string]func(*py.Call) any{
		"__repr__": func(*py.Call) any { return "<Response [" + code + "]>" },
		"json": func(c *py.Call) any {
			m := in.Module("json")
			return in.Call(in.Attr(m, "loads"), []any{body}, nil)
		},
		"raise_for_status": func(*py.Call) any {
			if n >= 400 {
				in.Raise("requests.exceptions.HTTPError", "%s Client Error: %s for url: %s", code, reason, u)
			}
			return nil
		},
	})
}

func (h *pyHost) uname(name, fields string) any {
	m := h.p.Deps.Machine
	return &py.Named{Name: name, Fields: strings.Fields(fields), Tuple: py.Tuple{"Linux", m.Hostname, m.Versions.Kernel, world.KernelBuild, "x86_64"}}
}

// torch knows the cards of the machine, and nothing about tensors.
func (h *pyHost) torch(name string, c *py.Call) any {
	m, in := h.p.Deps.Machine, c.In
	card := func() int64 {
		i := int64(0)
		if v, ok := c.Arg(0, "device"); ok {
			if s, isText := v.(string); isText {
				c.A = []any{int64(float(strings.TrimPrefix(s, "cuda:")))}
			}
			i = c.Int(0, 0)
		}
		if i < 0 || i >= int64(len(m.GPUs)) {
			in.Raise("AssertionError", "Invalid device id")
		}
		return i
	}
	switch name {
	case "cuda.is_available":
		return true
	case "cuda.device_count":
		return int64(len(m.GPUs))
	case "cuda.get_device_name":
		card()
		return m.GPUName
	case "cuda.current_device", "cuda.memory_allocated", "cuda.memory_reserved", "cuda.max_memory_allocated":
		return int64(0)
	case "cuda.is_bf16_supported":
		return true
	case "cuda.get_device_properties":
		card()
		mem := int64(m.GPUMemMiB)
		return h.obj(in, "torch._C._CudaDeviceProperties", map[string]any{"name": m.GPUName, "total_memory": mem << 20}, map[string]func(*py.Call) any{"__repr__": func(*py.Call) any {
			return "_CudaDeviceProperties(name='" + m.GPUName + "', major=10, minor=" + map[bool]string{true: "3", false: "0"}[strings.Contains(m.GPUName, "B300")] + ", total_memory=" + in.Repr(mem) + "MB, multi_processor_count=160)"
		}})
	}
	in.Stop()
	return nil
}

func (h *pyHost) path(name string, c *py.Call) any {
	p := h.p
	switch name {
	case "join":
		s := c.Text(0)
		for i := range c.A[1:] {
			switch t := c.Text(i + 1); {
			case strings.HasPrefix(t, "/"):
				s = t
			case s == "" || strings.HasSuffix(s, "/"):
				s += t
			default:
				s += "/" + t
			}
		}
		return s
	case "basename":
		return c.Text(0)[strings.LastIndexByte(c.Text(0), '/')+1:]
	case "dirname":
		s := c.Text(0)[:strings.LastIndexByte(c.Text(0), '/')+1]
		if t := strings.TrimRight(s, "/"); t != "" {
			return t
		}
		return s
	case "split":
		return py.Tuple{h.path("dirname", c), h.path("basename", c)}
	case "splitext":
		s := c.Text(0)
		e := path.Ext(s)
		if b := path.Base(s); b == e {
			e = ""
		}
		return py.Tuple{s[:len(s)-len(e)], e}
	case "abspath", "normpath":
		if name == "normpath" {
			return path.Clean(c.Text(0))
		}
		return path.Clean(vfs.Abs(p.Dir, c.Text(0)))
	case "realpath":
		if s, err := p.FS.Resolve(loc(p, c.Text(0))); err == nil {
			return s
		}
		return path.Clean(vfs.Abs(p.Dir, c.Text(0)))
	case "isabs":
		return strings.HasPrefix(c.Text(0), "/")
	case "expanduser":
		if s := c.Text(0); s == "~" || strings.HasPrefix(s, "~/") {
			return p.Getenv("HOME") + s[1:]
		}
		return c.Text(0)
	case "getsize":
		return h.stat(c, true).(*py.Named).Tuple[6]
	case "getmtime":
		n, _ := h.stat(c, true).(*py.Named).Tuple[8].(int64)
		return float64(n)
	}
	i, err := p.FS.Stat(loc(p, c.Text(0)))
	switch name {
	case "exists":
		return err == nil
	case "isfile":
		return err == nil && i.Mode.IsRegular()
	case "isdir":
		return err == nil && i.Mode.IsDir()
	case "islink", "lexists":
		l, err := p.FS.Lstat(loc(p, c.Text(0)))
		return err == nil && (name == "lexists" || l.Mode&fs.ModeSymlink != 0)
	case "ismount":
		m := loc(p, c.Text(0))
		return m == "/" || m == "/proc" || m == "/sys" || m == "/dev"
	}
	c.In.Stop()
	return nil
}

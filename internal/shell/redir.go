package shell

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// redirect applies a command's redirections in order. undo must be called even after a failure: it puts the descriptors
// back, or with keep, for exec, leaves them. In a process that is there for this command alone nothing is put back, so
// that it does not hold the pipes it no longer uses: whoever reads them would wait for it.
func (r *runner) redirect(ctx context.Context, st *stmt) (undo func(keep bool), ok bool) {
	rs := st.redirs
	if len(rs) == 0 {
		return func(bool) {}, true
	}
	saved := map[int]*file{}
	set := func(fd int, f *file) {
		if _, seen := saved[fd]; !seen && st != r.only {
			saved[fd] = r.fds[fd]
			if saved[fd] != nil {
				saved[fd].dup()
			}
		}
		r.fds.set(fd, f)
	}
	undo = func(keep bool) {
		for fd, f := range saved {
			switch {
			case !keep:
				r.fds.set(fd, f)
			case f != nil:
				f.drop()
			}
		}
	}
	for _, rd := range rs {
		if !r.redirectOne(ctx, rd, set) {
			return undo, false
		}
	}
	return undo, true
}

func (r *runner) redirectOne(ctx context.Context, rd *redir, set func(int, *file)) bool {
	fd := rd.fd
	in := rd.op[0] == '<'
	if fd < 0 {
		fd = b2i(!in)
	}
	if rd.fdVar != "" {
		// A descriptor in a variable stays open after the command.
		set = r.fds.set
		if rd.word.src == "-" {
			s := r.getVar(rd.fdVar)
			if fd = atoi(s); s == "" {
				r.errorf("%s: ambiguous redirect", rd.fdVar)
				return false
			}
		} else {
			for fd = 10; r.fds[fd] != nil; fd++ {
			}
		}
	}
	if fd >= maxFD {
		r.errorf("%d: Bad file descriptor", fd)
		return false
	}
	f, both, ok := r.leads(ctx, rd, fd, in, set)
	if !ok {
		return false
	}
	set(fd, f)
	if both {
		set(2, f.dup())
	}
	return rd.fdVar == "" || rd.word.src == "-" || r.setVar(rd.fdVar, strconv.Itoa(fd))
}

// leads is what a descriptor is to become: nil to close it. both says that standard error goes there too.
func (r *runner) leads(ctx context.Context, rd *redir, fd int, in bool, set func(int, *file)) (f *file, both, ok bool) {
	switch rd.op {
	case "<<", "<<-":
		s := rd.doc.body
		if !rd.doc.raw {
			if s, ok = r.document(ctx, s); !ok {
				return nil, false, false
			}
		}
		return newFile(newContent([]byte(s))), false, true
	case "<<<":
		s, ok := r.literal(ctx, rd.word)
		return newFile(newContent([]byte(s + "\n"))), false, ok
	}
	var l []string
	if r.dash {
		s, ok := r.literal(ctx, rd.word)
		if !ok {
			return nil, false, false
		}
		l = []string{s}
	} else if l, ok = r.fields(ctx, []*word{rd.word}); !ok {
		return nil, false, false
	}
	if len(l) != 1 {
		r.errorf("%s: ambiguous redirect", rd.word.src)
		return nil, false, false
	}
	path, op := l[0], rd.op
	if op == "<&" || op == ">&" {
		if path == "-" {
			return nil, false, true
		}
		num, move := strings.CutSuffix(path, "-")
		if num != "" && strings.Trim(num, "0123456789") == "" {
			n := atoi(num)
			f := r.fds[n]
			if f == nil {
				said := rd.word.src
				switch {
				case move && said == path:
					said = num
				case move:
					said = strconv.Itoa(fd)
				case r.dash:
					said = num
				}
				if move && !r.dash && r.fds[fd] != nil {
					r.printErr(r.name + ": redirection error: cannot duplicate fd: Bad file descriptor\n")
				}
				r.errorf("%s: Bad file descriptor", said)
				return nil, false, false
			}
			f.dup()
			if move && n != fd {
				set(n, nil)
			}
			return f, false, true
		}
		if in || rd.fd >= 0 && rd.fd != 1 || r.dash {
			if r.dash {
				r.printErr(r.prefix() + "Syntax error: Bad fd number\n")
				r.discard(2)
			} else {
				r.errorf("%s: ambiguous redirect", rd.word.src)
			}
			return nil, false, false
		}
		op = "&>"
	}
	f, err := r.open(ctx, path, op)
	if err != nil {
		r.openErr(path, op, err)
		return nil, false, false
	}
	return f, op == "&>" || op == "&>>", true
}

func (r *runner) openErr(path, op string, err error) {
	if errors.Is(err, syscall.EINTR) { // it was killed while it waited for the other end of a named pipe
		return
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ETIMEDOUT) || errors.Is(err, syscall.ECONNREFUSED) {
		r.printErr(r.name + ": connect: " + errText(err) + "\n")
	}
	if errors.Is(err, errNoClobber) {
		if r.dash {
			r.errorf("cannot create %s: File exists", path)
		} else {
			r.errorf("%s: cannot overwrite existing file", path)
		}
		return
	}
	msg := errText(err)
	if !r.dash {
		r.errorf("%s: %s", path, msg)
		return
	}
	missing := errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR)
	if op == "<" {
		if missing {
			msg = "No such file"
		}
		r.errorf("cannot open %s: %s", path, msg)
		return
	}
	if missing {
		msg = "Directory nonexistent"
	}
	r.errorf("cannot create %s: %s", path, msg)
}

var errNoClobber = errors.New("cannot overwrite existing file")

// ErrNoHost is what Dial returns for a name that nobody has.
var ErrNoHost = errors.New("Name or service not known") //nolint:staticcheck // as bash words it

// open opens a file for a redirection.
func (r *runner) open(ctx context.Context, name, op string) (*file, error) {
	if !r.dash && (strings.HasPrefix(name, "/dev/tcp/") || strings.HasPrefix(name, "/dev/udp/")) {
		if host, port, ok := strings.Cut(name[9:], "/"); ok {
			return r.dial(ctx, name[5:8], host, port)
		} else if host != "" {
			return nil, syscall.ENOENT
		}
		return nil, syscall.EISDIR
	}
	if name == "" {
		return nil, syscall.ENOENT
	}
	path := vfs.Abs(r.dir, name)
	r.seen(path)
	if f, ok, err := r.deviceFile(path); ok {
		return f, err
	}
	if f, ok, err := r.named(ctx, path, op); ok {
		return f, err
	}
	if op == "<" {
		return r.openRead(ctx, path)
	}
	ufs := quiet(r.sys.FS)
	mode := fs.FileMode(0o666 &^ r.umask)
	i, err := ufs.Stat(path)
	exists := err == nil
	switch {
	case exists && (op == ">" || op == "&>") && r.opts.noclobber && i.Mode.IsRegular():
		return nil, errNoClobber
	case exists && (op == ">>" || op == "&>>" || op == "<>"):
		err = ufs.AppendFile(path, nil, mode)
	default:
		err = ufs.WriteFile(path, nil, mode)
	}
	if err != nil {
		return nil, err
	}
	if op == "<>" {
		if exists {
			path = i.Path
		}
		return newFile(&update{sys: r.sys, fs: ufs, path: path}), nil
	}
	o := &output{sys: r.sys, fs: ufs, path: path}
	if exists {
		o.path = i.Path
		o.size = int(min(i.Len(), 1<<30))
	}
	return newFile(o), nil
}

// openRead opens a file, or a directory, which fails only when it is read.
func (r *runner) openRead(ctx context.Context, path string) (*file, error) {
	ufs := *r.sys.FS
	ufs.Idle = task{ctx, r.b}.idle
	f, err := ufs.Open(path)
	if errors.Is(err, syscall.EISDIR) {
		return newFile(folder{path: path}), nil
	}
	if err != nil {
		return nil, err
	}
	c := newContent(nil)
	c.r, c.path = f, path
	if strings.HasPrefix(path, "/proc/self/") {
		c.self = r.sys
	}
	return newFile(c), nil
}

// folder is a directory that was opened.
type folder struct {
	noDevice
	path string
}

func (folder) read(task, []byte) (int, error) { return 0, syscall.EISDIR }

// dial is /dev/tcp and /dev/udp. A port of this machine is another part of the honeypot. Any other address is
// recorded, and nothing is ever sent there: the connection times out.
func (r *runner) dial(ctx context.Context, proto, host, port string) (*file, error) {
	if n := r.service(port, proto); n != "" {
		port = n
	} else {
		r.errorf("%s: Servname not supported for ai_socktype", port)
		return nil, syscall.EINVAL
	}
	wake := r.b.idle()
	c, err := Dial(ctx, r.sys, proto, host, port)
	wake()
	switch {
	case errors.Is(err, ErrNoHost):
		said := err.Error()
		if host != "" && !strings.Contains(host, ".") {
			said = "Temporary failure in name resolution"
		}
		r.errorf("%s: %s", host, said)
		return nil, syscall.EINVAL
	case err != nil:
		return nil, err
	case c != nil:
		return newFile(socket{c}), nil
	}
	r.sys.Sess.Tag("reverse-shell")
	r.log(event.Event{Kind: event.Forward, Host: host, Data: map[string]any{"target": net.JoinHostPort(host, port), "proto": proto,
		"via": "bash /dev/" + proto}})
	if proto == "udp" { // there is no handshake to fail
		return newFile(datagrams{}), nil
	}
	wait, err := Lost(r.sys, host)
	pause(ctx, r.b, wait)
	return nil, err
}

// service is the number of a port that may be given by name, or "".
func (r *runner) service(port, proto string) string {
	if strings.Trim(port, "0123456789") == "" {
		return or(port, "0")
	}
	b, _ := r.root().ReadFile("/etc/services")
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == port && strings.HasSuffix(f[1], "/"+proto) {
			return strings.TrimSuffix(f[1], "/"+proto)
		}
	}
	return map[string]string{"http": "80", "https": "443", "ssh": "22", "telnet": "23", "domain": "53", "ftp": "21", "smtp": "25"}[port]
}

// datagrams is a UDP socket nobody answers.
type datagrams struct{ noDevice }

func (datagrams) write(_ task, p []byte) (int, error) { return len(p), nil }
func (datagrams) read(t task, _ []byte) (int, error) {
	defer t.idle()()
	<-t.ctx.Done()
	return 0, context.Cause(t.ctx)
}

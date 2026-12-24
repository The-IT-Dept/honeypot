package shell

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"syscall"

	"mvdan.cc/sh/v3/syntax"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// redirect applies redirections in order. undo puts the descriptors back and must be called even after a failure;
// to keep them, as exec does, do not call it.
func (r *runner) redirect(ctx context.Context, rs []*syntax.Redirect) (undo func(), ok bool) {
	if len(rs) == 0 {
		return func() {}, true
	}
	saved := map[int]*file{}
	set := func(fd int, f *file) {
		if _, seen := saved[fd]; !seen {
			saved[fd] = r.fds[fd]
			if saved[fd] != nil {
				saved[fd].dup()
			}
		}
		r.fds.set(fd, f)
	}
	undo = func() {
		for fd, f := range saved {
			r.fds.set(fd, f)
		}
	}
	for _, rd := range rs {
		if !r.redirectOne(ctx, rd, set) {
			return undo, false
		}
	}
	return undo, true
}

func (r *runner) redirectOne(ctx context.Context, rd *syntax.Redirect, set func(int, *file)) bool {
	fd, in := 1, false
	switch rd.Op {
	case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		fd, in = 0, true
	}
	if rd.N != nil {
		if name, ok := strings.CutPrefix(rd.N.Value, "{"); ok {
			for fd = 10; r.fds[fd] != nil; fd++ {
			}
			if !r.setVar(strings.TrimSuffix(name, "}"), strconv.Itoa(fd)) {
				return false
			}
		} else if n, err := strconv.Atoi(rd.N.Value); err == nil {
			fd = n
		}
	}
	if fd >= maxFD {
		r.errorf("%d: Bad file descriptor", fd)
		return false
	}
	switch rd.Op {
	case syntax.Hdoc, syntax.DashHdoc:
		s, ok := r.hereDoc(ctx, rd)
		if ok {
			set(fd, newFile(newContent([]byte(s))))
		}
		return ok
	case syntax.WordHdoc:
		s, ok := r.literal(ctx, rd.Word)
		if ok {
			set(fd, newFile(newContent([]byte(s+"\n"))))
		}
		return ok
	}
	words, ok := r.fields(ctx, []*syntax.Word{rd.Word})
	if !ok {
		return false
	}
	if len(words) != 1 {
		r.errorf("%s: ambiguous redirect", or(r.text(rd.Word), "redirect"))
		return false
	}
	path := words[0]
	switch rd.Op {
	case syntax.DplIn, syntax.DplOut:
		num, move := strings.CutSuffix(path, "-")
		if path == "-" {
			set(fd, nil)
			return true
		}
		if n, err := strconv.Atoi(num); err == nil {
			f := r.fds[n]
			if f == nil {
				r.errorf("%d: Bad file descriptor", n)
				return false
			}
			set(fd, f.dup())
			if move && n != fd {
				set(n, nil)
			}
			return true
		}
		if in || rd.N != nil && fd != 1 {
			r.errorf("%s: ambiguous redirect", path)
			return false
		}
		rd = &syntax.Redirect{OpPos: rd.OpPos, Op: syntax.RdrAll} // >&file
	}
	f, err := r.open(ctx, path, rd.Op)
	if err != nil {
		r.openErr(path, rd.Op, err)
		return false
	}
	set(fd, f)
	if rd.Op == syntax.RdrAll || rd.Op == syntax.AppAll {
		set(2, f.dup())
	}
	return true
}

func (r *runner) openErr(path string, op syntax.RedirOperator, err error) {
	if errors.Is(err, errTimedOut) {
		r.printErr(r.name + ": connect: Connection timed out\n")
		r.errorf("%s: Connection timed out", path)
		return
	}
	if errors.Is(err, errNoClobber) {
		r.errorf("%s: cannot overwrite existing file", path)
		return
	}
	msg := errText(err)
	if !r.dash {
		r.errorf("%s: %s", path, msg)
		return
	}
	if op == syntax.RdrIn {
		if errors.Is(err, syscall.ENOENT) {
			msg = "No such file"
		}
		r.errorf("cannot open %s: %s", path, msg)
		return
	}
	if errors.Is(err, syscall.ENOENT) {
		msg = "Directory nonexistent"
	}
	r.errorf("cannot create %s: %s", path, msg)
}

var (
	errTimedOut  = errors.New("connect: timed out")
	errNoClobber = errors.New("cannot overwrite existing file")
)

// open opens a file for a redirection.
func (r *runner) open(ctx context.Context, name string, op syntax.RedirOperator) (*file, error) {
	if !r.dash && (strings.HasPrefix(name, "/dev/tcp/") || strings.HasPrefix(name, "/dev/udp/")) {
		if p := strings.Split(name, "/"); len(p) == 5 && p[3] != "" && p[4] != "" {
			return nil, r.dial(ctx, p[2], p[3], p[4])
		}
	}
	if name == "" {
		return nil, syscall.ENOENT
	}
	path := vfs.Abs(r.dir, name)
	if f, ok, err := r.deviceFile(path); ok {
		return f, err
	}
	ufs := r.sys.FS
	if op == syntax.RdrIn {
		b, err := ufs.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return newFile(newContent(b)), nil
	}
	mode := fs.FileMode(0o666 &^ r.umask)
	i, err := ufs.Stat(path)
	exists := err == nil
	switch {
	case exists && op == syntax.RdrOut && r.opts.noclobber && i.Mode.IsRegular():
		return nil, errNoClobber
	case exists && (op == syntax.AppOut || op == syntax.AppAll || op == syntax.RdrInOut):
		err = ufs.AppendFile(path, nil, mode)
	default:
		err = ufs.WriteFile(path, nil, mode)
	}
	if err != nil {
		return nil, err
	}
	o := &output{fs: ufs, path: path}
	if op == syntax.RdrInOut {
		b, _ := ufs.ReadFile(path)
		o.in = newContent(b)
	}
	if exists {
		o.size = int(min(i.Len(), 1<<30))
	}
	return newFile(o), nil
}

// dial is /dev/tcp and /dev/udp: the address is recorded, and the connection times out. Nothing is ever sent.
func (r *runner) dial(ctx context.Context, proto, host, port string) error {
	r.sys.Sess.Tag("reverse-shell")
	r.log(event.Event{Kind: event.Forward, Host: host, Data: map[string]any{"target": net.JoinHostPort(host, port), "proto": proto,
		"via": "bash /dev/" + proto}})
	pause(ctx, r.b, connectWait)
	return errTimedOut
}

func (r *runner) hereDoc(ctx context.Context, rd *syntax.Redirect) (string, bool) {
	if rd.Hdoc == nil {
		return "", true
	}
	if !rd.ClosePos.IsValid() && !r.dash {
		line := r.line
		r.line = r.base + max(int(rd.OpPos.Line()), strings.Count(strings.TrimRight(r.src, "\n"), "\n")+1)
		r.errorf("warning: here-document at line %d delimited by end-of-file (wanted `%s')", r.base+int(rd.OpPos.Line()), unquoteWord(rd.Word))
		r.line = line
	}
	w := rd.Hdoc
	if rd.Op == syntax.DashHdoc {
		w = &syntax.Word{Parts: make([]syntax.WordPart, len(rd.Hdoc.Parts))}
		start := true
		for i, p := range rd.Hdoc.Parts {
			if l, ok := p.(*syntax.Lit); ok {
				c := *l
				lines := strings.Split(c.Value, "\n")
				for j := range lines {
					if j > 0 || start {
						lines[j] = strings.TrimLeft(lines[j], "\t")
					}
				}
				c.Value = strings.Join(lines, "\n")
				p = &c
			}
			w.Parts[i], start = p, false
		}
	}
	if !quoted(rd.Word) {
		return r.document(ctx, w)
	}
	var b strings.Builder
	for _, p := range w.Parts {
		if l, ok := p.(*syntax.Lit); ok {
			b.WriteString(l.Value)
		}
	}
	return r.decode(b.String()), true
}

// quoted reports whether any part of a here-document's delimiter is quoted, which makes its body literal.
func quoted(w *syntax.Word) bool {
	for _, p := range w.Parts {
		if l, ok := p.(*syntax.Lit); !ok || strings.Contains(l.Value, `\`) {
			return true
		}
	}
	return false
}

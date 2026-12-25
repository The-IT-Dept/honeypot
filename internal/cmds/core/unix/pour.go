package unix

import (
	"context"
	"errors"
	"net"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// The files that visitors want most are the weights of models, of which only the size is real. A web server that they
// start sends one like any other file, a block at a time, and that would keep it busy for minutes. So the file itself
// goes into the connection, and its bytes are made when somebody takes them, or not at all.

// poured is the rest of a file on its way.
type poured struct {
	f        *vfs.File
	at, left int64
}

// pourInto reads from it. The caller holds the lock.
func (p *pipe) pourInto(b []byte, peek bool) int {
	n, _ := p.more.f.ReadAt(b[:min(int64(len(b)), p.more.left)], p.more.at)
	if !peek {
		p.pass(int64(n))
	}
	return n
}

func (p *pipe) pass(n int64) {
	p.more.at += n
	if p.more.left -= n; p.more.left <= 0 || n == 0 {
		p.more = nil
	}
	p.changed()
}

// ErrNotPoured is for what Pour does not do, so that it is copied as usual.
var ErrNotPoured = errors.New("not a file and a connection of the visitor's")

// Pour is sendfile(2) from off to the end of the file in. It returns when the other end has all of it.
func (p *Proc) Pour(out, in int, off int64) (int64, error) {
	f, err := p.File(in)
	if err != nil {
		return 0, err
	}
	s, err := p.sock(out)
	x, ok := f.kind.(*regular)
	if err != nil || !ok || s.typ != SockStream {
		return 0, ErrNotPoured
	}
	s.mu.Lock()
	to := s.out
	_, direct := s.conn.(near)
	s.mu.Unlock()
	x.mu.Lock()
	if err = x.look(); err != nil || !x.r || x.changed || to == nil || !direct {
		x.mu.Unlock()
		return 0, ErrNotPoured
	}
	src := &poured{f: x.f, at: off, left: x.f.Size() - off}
	n := src.left
	if n <= 0 {
		x.mu.Unlock()
		return 0, nil
	}
	x.off = off + n
	x.mu.Unlock()
	defer shell.Idle(p.Ctx)()
	put := false
	for {
		to.mu.Lock()
		switch {
		case to.broken || to.eof:
			to.mu.Unlock()
			return n - src.left, syscall.EPIPE
		case !put && to.more == nil:
			to.more, put = src, true
			to.changed()
		case put && to.more != src:
			to.mu.Unlock()
			return n, nil
		}
		wait := to.changes
		to.mu.Unlock()
		select {
		case <-wait:
		case <-p.Ctx.Done():
			to.mu.Lock()
			if to.more == src {
				to.more = nil
			}
			to.mu.Unlock()
			return n - src.left, p.Ctx.Err()
		}
	}
}

// Skip takes n bytes that a connection made by Near brings without looking at them, and says how many there were. ok is
// false for any other connection.
func Skip(ctx context.Context, c net.Conn, n int64) (done int64, ok bool) {
	x, ok := c.(near)
	if !ok {
		return 0, false
	}
	b := make([]byte, 64<<10)
	for done < n && ctx.Err() == nil {
		x.in.mu.Lock()
		if m := x.in.more; m != nil && len(x.in.buf) == 0 {
			k := min(n-done, m.left)
			x.in.pass(k)
			done += k
			x.in.mu.Unlock()
			continue
		}
		x.in.mu.Unlock()
		k, err := x.in.take(ctx, b[:min(int64(len(b)), n-done)], nil, false)
		if done += int64(k); err != nil {
			break
		}
	}
	return done, true
}

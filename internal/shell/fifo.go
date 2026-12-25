package shell

import (
	"context"
	"io/fs"
	"sync"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Named pipes. The shell that is opened to whoever calls, or that calls out, goes round in one more often than not:
//
//	mkfifo /tmp/f; cat /tmp/f | sh -i 2>&1 | nc -l 4444 > /tmp/f

// fifo is a named pipe that somebody has open.
type fifo struct {
	key              fifoKey
	p                *pipe
	readers, writers int
	reads, writes    int // how many have ever opened it so, for an open that waits for the other side
	turn             chan struct{}
}

type fifoKey struct {
	of   *vfs.Overlay
	path string
}

const maxFIFOs = 64 // of one source that are open

var fifos = struct {
	sync.Mutex
	m map[fifoKey]*fifo
	n map[*vfs.Overlay]int
}{m: map[fifoKey]*fifo{}, n: map[*vfs.Overlay]int{}}

// named opens a named pipe, waiting for the other side as the kernel does. ok is false when path is something else.
func (r *runner) named(ctx context.Context, path, op string) (f *file, ok bool, err error) {
	i, err := r.sys.FS.Stat(path)
	if err != nil || i.Mode&fs.ModeNamedPipe == 0 {
		return nil, false, nil //nolint:nilerr // whoever opens it finds out
	}
	read, write := op == "<" || op == "<>", op != "<"
	if write {
		if err := r.sys.FS.MayWrite(path, true); err != nil {
			return nil, true, err
		}
	}
	if read {
		if _, err := r.sys.FS.Open(path); err != nil {
			return nil, true, err
		}
	}
	k := fifoKey{r.sys.FS.Overlay(), i.Path}
	fifos.Lock()
	x := fifos.m[k]
	if x == nil {
		if fifos.n[k.of] >= maxFIFOs {
			fifos.Unlock()
			return nil, true, syscall.ENFILE
		}
		x = &fifo{key: k, p: newPipe(64 << 10), turn: make(chan struct{})}
		fifos.m[k] = x
		fifos.n[k.of]++
	}
	x.p.mu.Lock()
	if read {
		x.readers++
		x.reads++
		x.p.broken = false
	}
	if write {
		x.writers++
		x.writes++
		x.p.eof = false
	}
	x.p.mu.Unlock()
	close(x.turn)
	x.turn = make(chan struct{})
	end := namedEnd{x: x, r: read, w: write}
	for reads, writes := x.reads, x.writes; op != "<>" && (read && x.writers == 0 && x.writes == writes || write && x.readers == 0 && x.reads == reads); {
		turn := x.turn
		fifos.Unlock()
		back := r.task(ctx).idle()
		select {
		case <-turn:
		case <-ctx.Done():
		}
		if back(); ctx.Err() != nil {
			end.close()
			return nil, true, syscall.EINTR
		}
		fifos.Lock()
	}
	fifos.Unlock()
	return newFile(end), true, nil
}

// leaves notes a pipe that p closes at its end if it has not until then, or that it has.
func (p *process) leaves(f *file, open bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !open {
		delete(p.pipes, f)
		return
	}
	if p.pipes == nil {
		p.pipes = map[*file]bool{}
	}
	p.pipes[f] = true
}

type namedEnd struct {
	x    *fifo
	r, w bool
}

func (e namedEnd) read(t task, b []byte) (int, error) {
	if !e.r {
		return 0, syscall.EBADF
	}
	return e.x.p.read(t, b)
}

func (e namedEnd) write(t task, b []byte) (int, error) {
	if !e.w {
		return 0, syscall.EBADF
	}
	return e.x.p.write(t, b)
}

func (e namedEnd) close() {
	fifos.Lock()
	defer fifos.Unlock()
	if e.r {
		if e.x.readers--; e.x.readers == 0 {
			e.x.p.closeRead()
		}
	}
	if e.w {
		if e.x.writers--; e.x.writers == 0 {
			e.x.p.closeWrite()
		}
	}
	if k := e.x.key; e.x.readers == 0 && e.x.writers == 0 && fifos.m[k] == e.x {
		delete(fifos.m, k)
		if fifos.n[k.of]--; fifos.n[k.of] == 0 {
			delete(fifos.n, k.of)
		}
	}
}

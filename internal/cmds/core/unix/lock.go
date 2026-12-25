package unix

import (
	"sync"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// inode is a file of one visitor's.
type inode struct {
	fs  *vfs.FS
	ino uint64
}

// locks are the ones of flock(2). They belong to the open file, so they go when its last descriptor is closed.
var locks = struct {
	sync.Mutex
	held map[inode]map[*File]bool // true when nobody else may have it
	of   map[*File]inode
}{held: map[inode]map[*File]bool{}, of: map[*File]inode{}}

// Flock takes, or with free gives up, the lock of an open file. It does not wait: EAGAIN means that another has it.
func (p *Proc) Flock(fd int, alone, free bool) error {
	f, err := p.File(fd)
	if err != nil {
		return err
	}
	i, err := p.Stat(fd)
	if err != nil {
		return err
	}
	at := inode{p.FS(), i.Ino}
	locks.Lock()
	defer locks.Unlock()
	f.mu.Lock()
	gone := f.refs == 0
	f.mu.Unlock()
	if gone { // another thread has closed it meanwhile, and nobody would give the lock up
		return syscall.EBADF
	}
	if free {
		unlocked(f)
		return nil
	}
	for g, only := range locks.held[at] {
		if g != f && (alone || only) {
			return syscall.EAGAIN
		}
	}
	unlocked(f)
	if locks.held[at] == nil {
		locks.held[at] = map[*File]bool{}
	}
	locks.held[at][f], locks.of[f] = alone, at
	return nil
}

func unlocked(f *File) {
	if at, ok := locks.of[f]; ok {
		delete(locks.of, f)
		if delete(locks.held[at], f); len(locks.held[at]) == 0 {
			delete(locks.held, at)
		}
	}
}

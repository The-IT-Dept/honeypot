package cc

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"math"
	"math/bits"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// dir is what opendir gives.
type dir struct {
	l  []vfs.Info
	i  int
	at uint64
	fd int
}

func (d *dir) weight() int { return 512 + 300*len(d.l) }

// strings reads a list of texts that ends with 0, or as much of it as shows that it is too long.
func (m *memory) strings(p uint64) (l []string) {
	size := 0
	for ; p != 0 && size <= maxArgs; p += 8 {
		s := m.l64(p)
		if s == 0 {
			break
		}
		l = append(l, m.arg(s))
		size += len(l[len(l)-1]) + argSize
	}
	m.lend(2 * argSize * len(l))
	return l
}

// tooMany is true for what no program can be given.
func tooMany(l ...[]string) bool {
	size := 0
	for _, l := range l {
		for _, s := range l {
			if size += len(s) + argSize; size > maxArgs || len(s) >= maxArg {
				return true
			}
		}
	}
	return false
}

// What Linux takes: of one argument, and of all with the environment.
const (
	maxArg  = 128 << 10
	maxArgs = 2 << 20
	argSize = 9 // for one more, with where it is
)

// arg reads as much of an argument as shows that it is too long.
func (m *memory) arg(p uint64) string { return m.text(p, m.length(p, maxArg)) }

// become is exec: the program takes the place of this one.
func (t *thread) become(file string, argv, env []string, search bool) int64 {
	m := t.m
	if !search && !strings.Contains(file, "/") {
		file = "./" + file
	}
	if len(argv) == 0 {
		argv = []string{""}
	}
	file, err := m.os.Find(file, m.environ())
	if t.check(0, err) < 0 {
		return -1
	}
	if tooMany(argv, env) {
		return t.fail(syscall.E2BIG)
	}
	fds := m.os.Inherited()
	m.show()
	pid, err := m.os.Start(unix.Program{File: file, Argv: argv, Env: env, Fds: fds})
	if search && errors.Is(err, syscall.ENOEXEC) {
		pid, err = m.os.Start(unix.Program{File: "/bin/sh", Argv: append([]string{"sh", file}, argv[1:]...), Env: env, Fds: fds})
	}
	if t.check(0, err) < 0 {
		return -1
	}
	for _, fd := range m.os.Fds() { // the program has them now, and this one must not keep a pipe open
		_ = m.os.Close(fd)
	}
	m.quits() // nothing of this program is left
	m.areas, m.pages, m.streams, m.dirs, m.regs = nil, nil, map[uint64]*stream{}, nil, nil
	m.forget()
	var st, sig int
	for {
		_, st, sig, err = m.os.Wait(pid, false)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
		for _, s := range shell.Caught(m.ctx) {
			_ = m.os.Kill(pid, s)
		}
	}
	if err != nil {
		sig = 9
	}
	panic(ended{status: st, sig: sig})
}

func (t *thread) stat(p uint64, i vfs.Info, err error) int64 {
	if t.check(0, err) < 0 {
		return -1
	}
	m := t.m
	dev, rdev := unix.Device(i)
	links := 1
	if i.Path != "" {
		links = m.os.Sh.FS.Links(i)
	}
	m.fill(p, 144, 0)
	m.s64(p, uint64(dev))
	m.s64(p+8, i.Ino)
	m.s64(p+16, uint64(links))
	m.s32(p+24, int64(unix.ModeBits(i.Mode)))
	m.s32(p+28, int64(i.UID))
	m.s32(p+32, int64(i.GID))
	m.s64(p+40, uint64(rdev))
	m.s64(p+48, uint64(i.Len()))
	m.s64(p+56, 4096)
	m.s64(p+64, uint64(i.Blocks()))
	for k, x := range []time.Time{i.Accessed(), i.MTime, i.Changed()} {
		m.s64(p+72+uint64(16*k), uint64(x.Unix()))
		m.s64(p+80+uint64(16*k), uint64(x.Nanosecond()))
	}
	return 0
}

// from is a path that may be relative to an open directory.
func (t *thread) from(fd, p int64) string {
	s := t.m.name(ptr(p))
	if int32(fd) == -100 || strings.HasPrefix(s, "/") {
		return t.path(p)
	}
	return path.Join(t.m.os.PathOf(int(int32(fd))), s)
}

// waited is what wait has of an end.
func waited(status, sig int) int64 {
	if sig == 0 {
		return int64(status&255) << 8
	}
	if slices.Contains([]int{3, 4, 5, 6, 7, 8, 11, 24, 25, 31}, sig) { // those that leave a core
		sig |= 0x80
	}
	return int64(sig)
}

func (t *thread) wait(pid, st, opt int64) int64 {
	m := t.m
	var got, status, sig int
	var err error
	t.away(func() { got, status, sig, err = m.os.Wait(int(int32(pid)), opt&1 != 0) })
	if errors.Is(err, syscall.EINTR) {
		t.again = true
		return 0
	}
	if t.check(0, err) < 0 {
		return -1
	}
	if st != 0 && got > 0 {
		m.s32(ptr(st), waited(status, sig))
	}
	return int64(got)
}

// kept is a new descriptor, which programs that this one becomes have as well unless the flags say otherwise.
func (t *thread) kept(fd int, flags int64, err error) int64 {
	if err == nil {
		t.m.os.Keep(fd, flags&unix.OCloexec == 0)
	}
	return t.check(int64(fd), err)
}

func (t *thread) read(fd int, p uint64, n int64) int64 {
	var b []byte
	var err error
	want := int(min(max(n, 0), 1<<20))
	t.m.lend(want)
	t.away(func() { b, err = t.m.os.Read(fd, want) })
	if errors.Is(err, syscall.EINTR) {
		t.again = true
		return 0
	}
	if t.check(0, err) < 0 {
		return -1
	}
	t.m.write(p, b)
	return int64(len(b))
}

func (t *thread) writeTo(fd int, p uint64, n int64) int64 {
	b := t.m.read(p, uint64(min(max(n, 0), 1<<20)))
	var k int
	var err error
	t.away(func() { k, err = t.m.os.Write(fd, b) })
	if errors.Is(err, syscall.EPIPE) && t.m.caught[13].f == 0 {
		t.die(13)
	}
	return t.check(int64(k), err)
}

func (t *thread) nap(d time.Duration) (left time.Duration) {
	end := time.Now().Add(d)
	t.away(func() { t.m.os.Sleep(d) })
	return max(0, time.Until(end))
}

func (m *machine) spec(p uint64) time.Duration {
	return time.Duration(int64(m.l64(p)))*time.Second + time.Duration(int64(m.l64(p+8)))
}

func (t *thread) now() time.Time { return t.m.os.Sh.Now() }

func (t *thread) procStat() (user, sys time.Duration) {
	d := time.Since(t.m.born)
	return max(0, d-t.m.rested), d / 200
}

func init() {
	def("malloc valloc pvalloc", func(t *thread, a []int64) int64 {
		p := t.m.alloc(ptr(a[0]))
		if p == 0 {
			t.fail(syscall.ENOMEM)
		}
		return int64(p)
	})
	def("calloc", func(t *thread, a []int64) int64 {
		n, over := ptr(a[0])*ptr(a[1]), false
		if hi, _ := bits.Mul64(ptr(a[0]), ptr(a[1])); hi != 0 {
			over = true
		}
		p := uint64(0)
		if !over {
			p = t.m.alloc(n)
		}
		if p == 0 {
			t.fail(syscall.ENOMEM)
			return 0
		}
		t.m.fill(p, n, 0)
		return int64(p)
	})
	def("realloc", func(t *thread, a []int64) int64 {
		if _, ok := t.m.heap.sizes[ptr(a[0])]; !ok && a[0] != 0 {
			return t.abort("realloc(): invalid pointer")
		}
		if a[0] != 0 && a[1] == 0 {
			t.m.free(ptr(a[0]))
			return 0
		}
		p := t.m.realloc(ptr(a[0]), ptr(a[1]))
		if p == 0 {
			t.fail(syscall.ENOMEM)
		}
		return int64(p)
	})
	def("reallocarray", func(t *thread, a []int64) int64 { return int64(t.m.realloc(ptr(a[0]), ptr(a[1]*a[2]))) })
	def("free cfree", func(t *thread, a []int64) int64 {
		m := t.m
		if a[0] == 0 {
			return 0
		}
		if _, ok := m.heap.sizes[ptr(a[0])]; !ok {
			if m.heap.gone[ptr(a[0])] {
				return t.abort("free(): double free detected in tcache 2")
			}
			if a := m.area(ptr(a[0])); a == nil {
				panic(fault{ptr(0)})
			}
			return t.abort("free(): invalid pointer")
		}
		m.free(ptr(a[0]))
		return 0
	})
	aligned := func(t *thread, align, n uint64) uint64 {
		if align <= 16 {
			return t.m.alloc(n)
		}
		if n > 1<<46 || align > 1<<46 {
			t.fail(syscall.ENOMEM)
			return 0
		}
		t.m.purse.take(pieceSize)
		p := t.m.mapping((n+align+pageSize-1)&^(pageSize-1), 3, nil)
		p = (p + align - 1) &^ (align - 1)
		t.m.heap.sizes[p] = 0
		return p
	}
	def("aligned_alloc memalign", func(t *thread, a []int64) int64 { return int64(aligned(t, ptr(a[0]), ptr(a[1]))) })
	def("posix_memalign", func(t *thread, a []int64) int64 {
		if a[1] < 8 || a[1]&(a[1]-1) != 0 {
			return int64(syscall.EINVAL)
		}
		t.m.s64(ptr(a[0]), aligned(t, ptr(a[1]), ptr(a[2])))
		return 0
	})
	def("malloc_usable_size", func(t *thread, a []int64) int64 {
		return int64(max((t.m.heap.sizes[ptr(a[0])]+8+15)&^15, 32) - 8)
	})
	def("malloc_trim mallopt mlock munlock mlockall munlockall madvise posix_madvise posix_fadvise sync tzset sched_yield srandomdev", func(*thread, []int64) int64 { return 0 })
	def("alloca __builtin_alloca", func(t *thread, a []int64) int64 {
		n := uint64(up(a[0], 16))
		if t.fp < t.low+n {
			panic(fault{t.fp - n})
		}
		t.fp -= n
		return int64(t.fp)
	})
	def("sbrk", func(t *thread, a []int64) int64 {
		h := &t.m.heap
		old := h.end
		if end := uint64(int64(h.end) + a[0]); end < h.next || end > t.m.lib-1<<40 {
			return t.fail(syscall.ENOMEM)
		}
		h.end = uint64(int64(h.end) + a[0])
		t.m.area(h.at).end = (h.end + pageSize - 1) &^ (pageSize - 1)
		return int64(old)
	})
	def("mmap mmap64", func(t *thread, a []int64) int64 {
		m := t.m
		if a[1] <= 0 || !m.fits(ptr(a[1])) {
			return t.fail(pick(a[1] <= 0, syscall.EINVAL, syscall.ENOMEM))
		}
		n := (ptr(a[1]) + pageSize - 1) &^ (pageSize - 1)
		var group *common
		var file *vfs.File
		if a[3]&0x20 == 0 { // of a file
			i, err := m.os.Stat(int(int32(a[4])))
			if t.check(0, err) < 0 {
				return -1
			}
			if i.Mode.IsDir() {
				return t.fail(syscall.ENODEV)
			}
			if m.os.PathOf(int(int32(a[4]))) != "" {
				if file, err = m.os.FS().Open(m.os.PathOf(int(int32(a[4])))); t.check(0, err) < 0 {
					return -1
				}
			}
			if a[3]&1 != 0 && a[2]&2 != 0 {
				m.lacks("a file that is written through mmap")
			}
		} else if a[3]&1 != 0 {
			group = &common{pages: map[uint64]*page{}, users: map[*toll]int{}}
		}
		if a[2]&4 != 0 {
			m.lacks("memory with code that the program makes itself")
		}
		p := uint64(0)
		if a[3]&0x10 != 0 && a[0] != 0 {
			if p = ptr(a[0]); p%pageSize != 0 {
				return t.fail(syscall.EINVAL)
			}
			if p < 0x10000 && m.os.Sh.User.UID != 0 {
				return t.fail(syscall.EPERM)
			}
			m.unmap(p, n)
			m.areaAt(p, n, uint8(a[2]&7), group)
		} else {
			p = m.mapping(n, uint8(a[2]&7), group)
		}
		if file != nil && a[5] >= 0 {
			r := m.area(p)
			was := r.prot
			r.prot = 3
			b := m.buffer(piece)
			for at := int64(0); at < min(int64(n), file.Size()-a[5], maxMapped); at += piece {
				k, _ := file.ReadAt(b[:min(piece, int64(n)-at)], a[5]+at)
				m.place(p+uint64(at), b[:k])
			}
			r.prot = was
			m.forget()
		}
		return int64(p)
	})
	def("munmap", func(t *thread, a []int64) int64 {
		if a[0]%pageSize != 0 || a[1] <= 0 {
			return t.fail(syscall.EINVAL)
		}
		t.m.unmap(ptr(a[0]), (ptr(a[1])+pageSize-1)&^(pageSize-1))
		return 0
	})
	defs("mremap", 4, "", func(t *thread, a []int64) int64 {
		m := t.m
		r := m.area(ptr(a[0]))
		if r == nil {
			return t.fail(syscall.EFAULT)
		}
		n := (ptr(a[2]) + pageSize - 1) &^ (pageSize - 1)
		if n == 0 || !m.fits(n) {
			return t.fail(pick(n == 0, syscall.EINVAL, syscall.ENOMEM))
		}
		p := m.mapping(n, r.prot, nil)
		m.copy(p, ptr(a[0]), min(ptr(a[1]), n))
		m.unmap(ptr(a[0]), (ptr(a[1])+pageSize-1)&^(pageSize-1))
		return int64(p)
	})
	def("mprotect", func(t *thread, a []int64) int64 {
		m := t.m
		at, n := ptr(a[0]), (ptr(a[1])+pageSize-1)&^(pageSize-1)
		r := m.area(at)
		if at%pageSize != 0 {
			return t.fail(syscall.EINVAL)
		}
		if r == nil {
			return t.fail(syscall.ENOMEM)
		}
		if a[2]&4 != 0 {
			m.lacks("memory with code that the program makes itself")
		}
		old := *r
		end := min(at+n, old.end)
		var l []*area
		for _, x := range []area{{at: old.at, end: at, prot: old.prot}, {at: at, end: end, prot: uint8(a[2] & 7)}, {at: end, end: old.end, prot: old.prot}} {
			if x.end > x.at {
				x.name, x.shared, x.group = old.name, old.shared, old.group
				l = append(l, &x)
			}
		}
		m.purse.take(areaSize * len(l))
		m.purse.give(areaSize)
		m.work(len(m.areas))
		i := slices.Index(m.areas, r)
		m.areas = slices.Replace(m.areas, i, i+1, l...)
		m.forget()
		return 0
	})

	def("exit_group _exit _Exit", func(_ *thread, a []int64) int64 { panic(ended{status: int(a[0]) & 255}) })
	def("__flush", func(t *thread, _ []int64) int64 { t.flushEach(); return 0 })
	def("abort", func(t *thread, _ []int64) int64 { t.raised = true; panic(ended{sig: 6}) })
	def("__builtin_trap", func(t *thread, _ []int64) int64 { panic(ended{sig: 4}) })
	def("__assert_fail", func(t *thread, a []int64) int64 {
		m, w := t.m, t.m.build()
		w.add(m.short()+": ").from(ptr(a[1]), m.length(ptr(a[1]), all)).add(":"+strconv.FormatInt(a[2], 10)+": ").from(ptr(a[3]), m.length(ptr(a[3]), all))
		m.print(2, w.add(": Assertion `").from(ptr(a[0]), m.length(ptr(a[0]), all)).add("' failed.\n").str())
		t.raised = true
		panic(ended{sig: 6})
	})
	def("fork vfork", func(t *thread, _ []int64) int64 { return t.fork(nil) })
	pty := func(t *thread, a []int64, at int) (ours, theirs int, err error) { // at is where the name, the modes and the size are
		ours, theirs, err = t.m.os.Pty()
		if a[at] != 0 && err == nil {
			t.m.puts(ptr(a[at]), t.m.os.TTYName(ours))
		}
		if a[at+2] != 0 && err == nil {
			t.m.os.Window(ours, true, uint16(t.m.load(ptr(a[at+2])+2, 2)), uint16(t.m.load(ptr(a[at+2]), 2)))
		}
		return ours, theirs, err
	}
	def("openpty", func(t *thread, a []int64) int64 {
		ours, theirs, err := pty(t, a, 2)
		if err == nil {
			t.m.s32(ptr(a[0]), int64(ours))
			t.m.s32(ptr(a[1]), int64(theirs))
		}
		return t.check(0, err)
	})
	def("forkpty", func(t *thread, a []int64) int64 {
		ours, theirs, err := pty(t, a, 1)
		if t.check(0, err) < 0 {
			return -1
		}
		t.m.s32(ptr(a[0]), int64(ours))
		pid := t.fork(func(q *unix.Proc) {
			for i := range 3 {
				_ = q.Dup2(theirs, i, true)
			}
			_, _, _ = q.Close(ours), q.Close(theirs), q.Setsid()
		})
		_ = t.m.os.Close(theirs)
		return pid
	})
	def("login_tty", func(t *thread, a []int64) int64 {
		_ = t.m.os.Setsid()
		for i := range 3 {
			if err := t.m.os.Dup2(int(a[0]), i, true); err != nil {
				return t.check(0, err)
			}
		}
		if a[0] > 2 {
			_ = t.m.os.Close(int(a[0]))
		}
		return 0
	})
	def("wait", func(t *thread, a []int64) int64 { return t.wait(-1, a[0], 0) })
	def("waitpid wait4", func(t *thread, a []int64) int64 { return t.wait(a[0], a[1], a[2]) })
	def("wait3", func(t *thread, a []int64) int64 { return t.wait(-1, a[0], a[1]) })
	def("getpid", func(t *thread, _ []int64) int64 { return int64(t.m.os.Sh.PID) })
	def("getppid", func(t *thread, _ []int64) int64 { return int64(t.m.os.Parent()) })
	def("gettid", func(t *thread, _ []int64) int64 { return t.id })
	def("getpgrp getsid tcgetpgrp", func(t *thread, _ []int64) int64 { n, _ := t.m.os.Group(0); return int64(n) })
	def("getpgid", func(t *thread, a []int64) int64 {
		n, err := t.m.os.Group(int(int32(a[0])))
		return t.check(int64(n), err)
	})
	def("setsid", func(t *thread, _ []int64) int64 { return t.check(int64(t.m.os.Sh.PID), t.m.os.Setsid()) })
	def("setpgid", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.SetGroup(int(int32(a[0])), int(int32(a[1]))))
	})
	def("setpgrp", func(t *thread, _ []int64) int64 { return t.check(0, t.m.os.SetGroup(0, 0)) })
	def("tcsetpgrp", func(*thread, []int64) int64 { return 0 })
	def("getuid geteuid", func(t *thread, _ []int64) int64 { return int64(t.m.os.Sh.User.UID) })
	def("getgid getegid", func(t *thread, _ []int64) int64 { return int64(t.m.os.Sh.User.GID) })
	def("getresuid getresgid", func(t *thread, a []int64) int64 {
		for _, p := range a[:3] {
			t.m.s32(ptr(p), int64(t.m.os.Sh.User.UID))
		}
		return 0
	})
	def("setuid seteuid", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.SetUser(int(int32(a[0])), -1)) })
	def("setgid setegid", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.SetUser(-1, int(int32(a[0])))) })
	def("setreuid setresuid", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.SetUser(int(int32(a[1])), -1)) })
	def("setregid setresgid", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.SetUser(-1, int(int32(a[1])))) })
	root := func(t *thread) int64 {
		if t.m.os.Sh.User.UID != 0 {
			return t.fail(syscall.EPERM)
		}
		return 0
	}
	def("setgroups initgroups sethostname", func(t *thread, _ []int64) int64 { return root(t) })
	def("getgroups", func(t *thread, a []int64) int64 {
		if a[0] > 0 {
			t.m.s32(ptr(a[1]), int64(t.m.os.Sh.User.GID))
		}
		return 1
	})
	def("execve", func(t *thread, a []int64) int64 {
		return t.become(t.m.name(ptr(a[0])), t.m.strings(ptr(a[1])), t.m.strings(ptr(a[2])), false)
	})
	def("execv", func(t *thread, a []int64) int64 {
		return t.become(t.m.name(ptr(a[0])), t.m.strings(ptr(a[1])), t.m.environ(), false)
	})
	def("execvp", func(t *thread, a []int64) int64 {
		return t.become(t.m.name(ptr(a[0])), t.m.strings(ptr(a[1])), t.m.environ(), true)
	})
	def("execvpe", func(t *thread, a []int64) int64 {
		return t.become(t.m.name(ptr(a[0])), t.m.strings(ptr(a[1])), t.m.strings(ptr(a[2])), true)
	})
	def("fexecve", func(t *thread, a []int64) int64 {
		return t.become("/proc/self/fd/"+strconv.FormatInt(a[0], 10), t.m.strings(ptr(a[1])), t.m.strings(ptr(a[2])), false)
	})
	list := func(t *thread, a []int64) (l []string, end int64) {
		l = []string{t.m.arg(ptr(a[1]))}
		p := a[2]
		for size := len(l[0]); a[1] != 0 && size <= maxArgs; size += len(l[len(l)-1]) + argSize {
			s := t.m.l64(ptr(p))
			p += 8
			if s == 0 {
				break
			}
			l = append(l, t.m.arg(s))
		}
		return l, p
	}
	defs("execl", 2, "", func(t *thread, a []int64) int64 {
		l, _ := list(t, a)
		return t.become(t.m.name(ptr(a[0])), l, t.m.environ(), false)
	})
	defs("execlp", 2, "", func(t *thread, a []int64) int64 {
		l, _ := list(t, a)
		return t.become(t.m.name(ptr(a[0])), l, t.m.environ(), true)
	})
	defs("execle", 2, "", func(t *thread, a []int64) int64 {
		l, end := list(t, a)
		return t.become(t.m.name(ptr(a[0])), l, t.m.strings(t.m.l64(ptr(end))), false)
	})
	def("system", func(t *thread, a []int64) int64 {
		m := t.m
		if a[0] == 0 {
			return 1
		}
		m.show()
		what, env := m.arg(ptr(a[0])), m.environ()
		if tooMany(env, []string{what}) {
			return 127 << 8 // from the child that could not become a shell
		}
		pid, err := m.os.Start(unix.Program{File: "/bin/sh", Argv: []string{"sh", "-c", what}, Env: env, Fds: m.os.Inherited()})
		if t.check(0, err) < 0 {
			return -1
		}
		var st, sig int
		t.away(func() {
			for {
				_, st, sig, err = m.os.Wait(pid, false)
				if !errors.Is(err, syscall.EINTR) {
					return
				}
				time.Sleep(time.Millisecond)
			}
		})
		return waited(st, sig)
	})
	def("posix_spawn posix_spawnp", func(t *thread, a []int64) int64 {
		m := t.m
		m.show()
		argv, env := m.strings(ptr(a[4])), m.strings(ptr(a[5]))
		if tooMany(argv, env) {
			return int64(syscall.E2BIG)
		}
		pid, err := m.os.Start(unix.Program{File: m.name(ptr(a[1])), Argv: argv, Env: env, Fds: m.os.Inherited()})
		if err != nil {
			t.check(0, err)
			return m.l32(t.errno)
		}
		m.s32(ptr(a[0]), int64(pid))
		return 0
	})
	def("kill", func(t *thread, a []int64) int64 {
		if int(a[0]) == t.m.os.Sh.PID && a[1] != 0 {
			return t.raise(int(a[1]))
		}
		if a[0] < 0 {
			a[0] = -int64(int32(a[0]))
		}
		return t.check(0, t.m.os.Kill(int(int32(a[0])), int(int32(a[1]))))
	})
	def("killpg", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.Kill(int(int32(a[0])), int(int32(a[1]))))
	})
	def("raise", func(t *thread, a []int64) int64 { return t.raise(int(a[0])) })
	def("pthread_kill", func(t *thread, a []int64) int64 {
		if a[1] == 0 {
			return 0
		}
		return t.raise(int(a[1]))
	})
	def("tgkill", func(t *thread, a []int64) int64 { return t.raise(int(a[2])) })
	set := func(t *thread, sig int64, a action) int64 {
		m := t.m
		if sig < 1 || sig > 64 || sig == 9 || sig == 19 {
			return t.fail(syscall.EINVAL)
		}
		how := shell.SignalCatch
		if a.f <= 1 {
			how = int(a.f) // SIG_DFL and SIG_IGN are numbered as those are
		}
		if a.f == 0 {
			delete(m.caught, int(sig))
		} else {
			m.caught[int(sig)] = a
		}
		shell.Handle(m.outer, int(sig), how)
		return 0
	}
	def("signal sysv_signal bsd_signal", func(t *thread, a []int64) int64 {
		old := t.m.caught[int(a[0])].f
		if set(t, a[0], action{f: ptr(a[1]), flags: 0x10000000}) < 0 {
			return -1
		}
		return int64(old)
	})
	def("sigaction", func(t *thread, a []int64) int64 { // struct sigaction: handler, mask of 128 bytes, flags, restorer
		m := t.m
		old := m.caught[int(a[0])]
		if a[1] != 0 {
			if set(t, a[0], action{f: m.l64(ptr(a[1])), mask: m.l64(ptr(a[1]+8)) << 1, flags: m.l32(ptr(a[1] + 136))}) < 0 {
				return -1
			}
		}
		if a[2] != 0 {
			m.fill(ptr(a[2]), 152, 0)
			m.s64(ptr(a[2]), old.f)
			m.s64(ptr(a[2]+8), old.mask>>1)
			m.s32(ptr(a[2]+136), old.flags)
		}
		return 0
	})
	def("sigprocmask pthread_sigmask", func(t *thread, a []int64) int64 {
		m := t.m
		old := m.masked
		if a[1] != 0 {
			v := m.l64(ptr(a[1])) << 1
			switch a[0] {
			case 0:
				m.masked |= v
			case 1:
				m.masked &^= v
			default:
				m.masked = v
			}
			for sig := 1; sig < 32; sig++ { // what is held back has to be caught to be known of
				if m.masked&(1<<uint(sig)) != 0 && m.caught[sig].f == 0 {
					shell.Handle(m.outer, sig, shell.SignalCatch)
				}
			}
		}
		if a[2] != 0 {
			m.fill(ptr(a[2]), 128, 0)
			m.s64(ptr(a[2]), old>>1)
		}
		t.woken = true
		return 0
	})
	def("sigwait", func(t *thread, a []int64) int64 {
		m := t.m
		want := m.l64(ptr(a[0])) << 1
		for {
			for _, s := range shell.Caught(m.ctx) {
				m.held |= 1 << uint(s)
			}
			for sig := 1; sig < 64; sig++ {
				if m.held&want&(1<<uint(sig)) != 0 {
					m.held &^= 1 << uint(sig)
					m.s32(ptr(a[1]), int64(sig))
					return 0
				}
			}
			t.away(func() { m.os.Sleep(time.Hour) })
		}
	})
	def("pause", func(t *thread, _ []int64) int64 {
		t.away(func() { t.m.os.Sleep(1000 * time.Hour) })
		return t.fail(syscall.EINTR)
	})
	def("sigsuspend", func(t *thread, a []int64) int64 {
		t.m.masked = t.m.l64(ptr(a[0])) << 1
		t.away(func() { t.m.os.Sleep(1000 * time.Hour) })
		return t.fail(syscall.EINTR)
	})
	alarm := func(t *thread, d, every time.Duration) time.Duration {
		m := t.m
		left := time.Duration(0)
		if m.alarm != nil {
			m.alarm.Stop()
			left = max(0, time.Until(m.due))
			m.alarm = nil
		}
		if d > 0 {
			m.due = time.Now().Add(d)
			var ring func()
			ring = func() { // what a timer calls has nobody that recovers
				m.os.Sh.Sess.Go(func() {
					_ = m.os.Kill(m.os.Sh.PID, 14)
					m.mu.Lock()
					defer m.mu.Unlock()
					if every > 0 && !m.over && m.alarm != nil {
						m.alarm = time.AfterFunc(max(every, 5*time.Millisecond), ring)
					}
				})
			}
			m.alarm = time.AfterFunc(d, ring)
		}
		return left
	}
	def("alarm", func(t *thread, a []int64) int64 {
		return int64((alarm(t, time.Duration(a[0])*time.Second, 0) + time.Second - 1) / time.Second)
	})
	def("ualarm", func(t *thread, a []int64) int64 {
		return int64(alarm(t, time.Duration(a[0])*time.Microsecond, time.Duration(a[1])*time.Microsecond) / time.Microsecond)
	})
	def("setitimer", func(t *thread, a []int64) int64 {
		m := t.m
		at := func(p uint64) time.Duration {
			return time.Duration(int64(m.l64(p)))*time.Second + time.Duration(int64(m.l64(p+8)))*time.Microsecond
		}
		alarm(t, at(ptr(a[1]+16)), at(ptr(a[1])))
		return 0
	})

	def("sleep", func(t *thread, a []int64) int64 {
		return int64((t.nap(time.Duration(uint32(a[0]))*time.Second) + time.Second/2) / time.Second)
	})
	def("usleep", func(t *thread, a []int64) int64 {
		if t.nap(time.Duration(uint32(a[0]))*time.Microsecond) > 0 {
			return t.fail(syscall.EINTR)
		}
		return 0
	})
	def("nanosleep", func(t *thread, a []int64) int64 {
		left := t.nap(t.m.spec(ptr(a[0])))
		if a[1] != 0 {
			t.m.s64(ptr(a[1]), uint64(left/time.Second))
			t.m.s64(ptr(a[1]+8), uint64(left%time.Second))
		}
		if left > 0 {
			return t.fail(syscall.EINTR)
		}
		return 0
	})
	def("clock_nanosleep", func(t *thread, a []int64) int64 {
		d := t.m.spec(ptr(a[2]))
		if a[1] == 1 {
			if a[0] == 0 {
				d -= time.Duration(t.now().UnixNano())
			} else {
				d -= t.up()
			}
		}
		t.nap(d)
		return 0
	})
	def("time", func(t *thread, a []int64) int64 {
		s := t.now().Unix()
		if a[0] != 0 {
			t.m.s64(ptr(a[0]), uint64(s))
		}
		return s
	})
	def("gettimeofday", func(t *thread, a []int64) int64 {
		n := t.now()
		t.m.s64(ptr(a[0]), uint64(n.Unix()))
		t.m.s64(ptr(a[0]+8), uint64(n.Nanosecond()/1000))
		return 0
	})
	def("clock_gettime", func(t *thread, a []int64) int64 {
		d := time.Duration(0)
		switch a[0] {
		case 0, 5, 11:
			d = time.Duration(t.now().UnixNano())
		case 1, 4, 6, 7:
			d = t.up()
		case 2, 3:
			d, _ = t.procStat()
		default:
			return t.fail(syscall.EINVAL)
		}
		t.m.s64(ptr(a[1]), uint64(d/time.Second))
		t.m.s64(ptr(a[1]+8), uint64(d%time.Second))
		return 0
	})
	def("clock_getres", func(t *thread, a []int64) int64 {
		if a[1] != 0 {
			t.m.s64(ptr(a[1]), 0)
			t.m.s64(ptr(a[1]+8), 1)
		}
		return 0
	})
	def("clock_settime settimeofday adjtimex", func(t *thread, _ []int64) int64 { return root(t) })
	def("clock", func(t *thread, _ []int64) int64 { u, _ := t.procStat(); return int64(u / time.Microsecond) })
	def("times", func(t *thread, a []int64) int64 {
		u, s := t.procStat()
		for i, d := range []time.Duration{u, s, 0, 0} {
			t.m.s64(ptr(a[0])+uint64(8*i), uint64(d/(10*time.Millisecond)))
		}
		return int64(t.up() / (10 * time.Millisecond))
	})
	def("getrusage", func(t *thread, a []int64) int64 {
		u, s := t.procStat()
		t.m.fill(ptr(a[1]), 144, 0)
		for i, d := range []time.Duration{u, s} {
			t.m.s64(ptr(a[1])+uint64(16*i), uint64(d/time.Second))
			t.m.s64(ptr(a[1])+uint64(16*i)+8, uint64(d%time.Second/time.Microsecond))
		}
		t.m.s64(ptr(a[1])+32, uint64(1500+4*len(t.m.pages)))
		return 0
	})
	limits := map[int64][2]int64{3: {8 << 20, -1}, 7: {1024, 1048576}, 6: {8254321, 8254321}, 8: {8388608, 8388608}, 4: {0, -1}}
	def("getrlimit getrlimit64", func(t *thread, a []int64) int64 {
		l, ok := limits[a[0]]
		if !ok {
			l = [2]int64{-1, -1}
		}
		t.m.s64(ptr(a[1]), uint64(l[0]))
		t.m.s64(ptr(a[1]+8), uint64(l[1]))
		return 0
	})
	def("setrlimit setrlimit64 prlimit setpriority nice", func(*thread, []int64) int64 { return 0 })
	def("getpriority", func(*thread, []int64) int64 { return 0 })

	at := func(t *thread, a []int64, k int) int { return int(int32(a[k])) }
	open := func(t *thread, name string, flags, mode int64) int64 {
		var fd int
		var err error
		t.away(func() { fd, err = t.m.os.Open(name, int(int32(flags)), fs.FileMode(mode&0o7777)) })
		return t.kept(fd, flags, err)
	}
	defs("open open64", 2, "", func(t *thread, a []int64) int64 {
		mode := int64(0)
		if a[1]&0o100 != 0 || a[1]&0o20000000 != 0 {
			mode = int64(t.m.l64(ptr(a[2])))
		}
		return open(t, t.m.name(ptr(a[0])), a[1], mode)
	})
	defs("openat", 3, "", func(t *thread, a []int64) int64 {
		mode := int64(0)
		if a[2]&0o100 != 0 {
			mode = int64(t.m.l64(ptr(a[3])))
		}
		return open(t, t.from(a[0], a[1]), a[2], mode)
	})
	def("creat", func(t *thread, a []int64) int64 {
		return open(t, t.m.name(ptr(a[0])), unix.OCreat|unix.OTrunc|unix.OWronly, a[1])
	})
	def("read", func(t *thread, a []int64) int64 { return t.read(at(t, a, 0), ptr(a[1]), a[2]) })
	def("write", func(t *thread, a []int64) int64 { return t.writeTo(at(t, a, 0), ptr(a[1]), a[2]) })
	beside := func(f func(t *thread, a []int64) int64) func(t *thread, a []int64) int64 {
		return func(t *thread, a []int64) int64 { // pread and pwrite leave the place where it was
			fd := at(t, a, 0)
			old, err := t.m.os.Seek(fd, 0, 1)
			if t.check(0, err) < 0 {
				return -1
			}
			_, _ = t.m.os.Seek(fd, a[3], 0)
			r := f(t, a)
			_, _ = t.m.os.Seek(fd, old, 0)
			return r
		}
	}
	def("pread pread64", beside(func(t *thread, a []int64) int64 { return t.read(at(t, a, 0), ptr(a[1]), a[2]) }))
	def("pwrite pwrite64", beside(func(t *thread, a []int64) int64 { return t.writeTo(at(t, a, 0), ptr(a[1]), a[2]) }))
	def("readv", func(t *thread, a []int64) int64 {
		n := int64(0)
		for i := range min(a[2], 1024) {
			p, k := t.m.l64(ptr(a[1]+16*i)), int64(t.m.l64(ptr(a[1]+16*i+8)))
			r := t.read(at(t, a, 0), p, k)
			if r < 0 || t.again {
				return pick(n > 0, n, r)
			}
			if n += r; r < k {
				break
			}
		}
		return n
	})
	def("writev", func(t *thread, a []int64) int64 {
		n := int64(0)
		for i := range min(a[2], 1024) {
			r := t.writeTo(at(t, a, 0), t.m.l64(ptr(a[1]+16*i)), int64(t.m.l64(ptr(a[1]+16*i+8))))
			if r < 0 {
				return r
			}
			n += r
		}
		return n
	})
	def("sendfile", func(t *thread, a []int64) int64 {
		p := t.space(4000)
		n := int64(0)
		if a[2] != 0 {
			_, _ = t.m.os.Seek(at(t, a, 1), int64(t.m.l64(ptr(a[2]))), 0)
		}
		for n < a[3] {
			r := t.read(at(t, a, 1), p, min(4000, a[3]-n))
			if r <= 0 {
				break
			}
			if t.writeTo(at(t, a, 0), p, r) < 0 {
				return -1
			}
			n += r
		}
		if a[2] != 0 {
			t.m.s64(ptr(a[2]), t.m.l64(ptr(a[2]))+uint64(n))
		}
		return n
	})
	def("close", func(t *thread, a []int64) int64 {
		delete(t.m.polls, at(t, a, 0))
		return t.check(0, t.m.os.Close(at(t, a, 0)))
	})
	def("close_range closefrom", func(t *thread, a []int64) int64 {
		for _, fd := range t.m.os.Fds() {
			if fd >= at(t, a, 0) {
				_ = t.m.os.Close(fd)
			}
		}
		return 0
	})
	def("lseek lseek64", func(t *thread, a []int64) int64 {
		n, err := t.m.os.Seek(at(t, a, 0), a[1], at(t, a, 2))
		return t.check(n, err)
	})
	def("dup", func(t *thread, a []int64) int64 { n, err := t.m.os.Dup(at(t, a, 0), 0); return t.kept(n, 0, err) })
	def("dup2 dup3", func(t *thread, a []int64) int64 {
		return t.check(a[1], t.m.os.Dup2(at(t, a, 0), at(t, a, 1), a[2]&unix.OCloexec == 0))
	})
	defs("pipe pipe2", -1, "", func(t *thread, a []int64) int64 {
		r, w, err := t.m.os.Pipe()
		if t.check(0, err) < 0 {
			return -1
		}
		t.m.s32(ptr(a[0]), int64(r))
		t.m.s32(ptr(a[0]+4), int64(w))
		for _, fd := range []int{r, w} {
			t.m.os.Keep(fd, a[1]&unix.OCloexec == 0)
			if a[1]&unix.ONonblock != 0 {
				_ = t.m.os.Block(fd, false)
			}
		}
		return 0
	})
	defs("fcntl fcntl64", 2, "", func(t *thread, a []int64) int64 {
		o := t.m.os
		fd, v := at(t, a, 0), int64(0)
		if a[1] != 1 && a[1] != 3 {
			v = int64(t.m.l64(ptr(a[2])))
		}
		f, err := o.File(fd)
		if t.check(0, err) < 0 {
			return -1
		}
		switch a[1] {
		case 0, 1030:
			n, err := o.Dup(fd, int(v))
			return t.kept(n, pick[int64](a[1] == 0, 0, unix.OCloexec), err)
		case 1:
			return b2(!o.Kept(fd))
		case 2:
			o.Keep(fd, v&1 == 0)
		case 3:
			return int64(f.Mode())
		case 4:
			return t.check(0, o.Block(fd, v&unix.ONonblock == 0))
		}
		return 0
	})
	def("flock", func(t *thread, a []int64) int64 {
		var err error
		t.away(func() { err = t.m.os.Flock(at(t, a, 0), a[1]&2 != 0, a[1]&8 != 0) })
		return t.check(0, err)
	})
	def("lockf fsync fdatasync syncfs", func(t *thread, a []int64) int64 {
		_, err := t.m.os.File(at(t, a, 0))
		return t.check(0, err)
	})
	def("ftruncate", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.Truncate(at(t, a, 0), a[1])) })
	def("truncate", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Truncate(t.path(a[0]), a[1], false, 0o644))
	})
	def("fallocate posix_fallocate", func(t *thread, a []int64) int64 {
		n := a[1] + a[2]
		if t.m.x.native(0) < 0 {
			n = 0
		}
		i, err := t.m.os.Stat(at(t, a, 0))
		if err == nil && i.Len() < n {
			err = t.m.os.Truncate(at(t, a, 0), n)
		}
		return t.check(0, err)
	})
	def("isatty", func(t *thread, a []int64) int64 {
		if t.m.os.Isatty(at(t, a, 0)) {
			return 1
		}
		t.fail(syscall.ENOTTY)
		return 0
	})
	def("ttyname", func(t *thread, a []int64) int64 {
		if !t.m.os.Isatty(at(t, a, 0)) {
			t.fail(syscall.ENOTTY)
			return 0
		}
		return t.keep("tty", "/dev/pts/0")
	})
	def("stat stat64", func(t *thread, a []int64) int64 {
		i, err := t.m.os.FS().Stat(t.path(a[0]))
		return t.stat(ptr(a[1]), i, err)
	})
	def("lstat lstat64", func(t *thread, a []int64) int64 {
		i, err := t.m.os.FS().Lstat(t.path(a[0]))
		return t.stat(ptr(a[1]), i, err)
	})
	def("fstat fstat64", func(t *thread, a []int64) int64 {
		i, err := t.m.os.Stat(at(t, a, 0))
		return t.stat(ptr(a[1]), i, err)
	})
	def("fstatat newfstatat", func(t *thread, a []int64) int64 {
		f := t.m.os.FS().Stat
		if a[3]&0x100 != 0 {
			f = t.m.os.FS().Lstat
		}
		i, err := f(t.from(a[0], a[1]))
		return t.stat(ptr(a[2]), i, err)
	})
	access := func(t *thread, name string, mode int64) int64 {
		i, err := t.m.os.FS().Stat(name)
		if t.check(0, err) < 0 {
			return -1
		}
		u := t.m.os.Sh.User
		bit := uint32(i.Mode.Perm())
		switch {
		case u.UID == 0:
			if bit |= 0o6; bit&0o111 != 0 || i.Mode.IsDir() {
				bit |= 1
			}
		case i.UID == u.UID:
			bit >>= 6
		case i.GID == u.GID:
			bit >>= 3
		}
		if uint32(mode)&7&^bit != 0 {
			return t.fail(syscall.EACCES)
		}
		return 0
	}
	def("access euidaccess", func(t *thread, a []int64) int64 { return access(t, t.path(a[0]), a[1]) })
	def("faccessat", func(t *thread, a []int64) int64 { return access(t, t.from(a[0], a[1]), a[2]) })
	unlink := func(t *thread, name string, dir bool) int64 {
		i, err := t.m.os.FS().Lstat(name)
		if t.check(0, err) < 0 {
			return -1
		}
		if i.Mode.IsDir() != dir {
			return t.fail(pick(dir, syscall.ENOTDIR, syscall.EISDIR))
		}
		return t.check(0, t.m.os.FS().Remove(name))
	}
	def("unlink", func(t *thread, a []int64) int64 { return unlink(t, t.path(a[0]), false) })
	def("rmdir", func(t *thread, a []int64) int64 { return unlink(t, t.path(a[0]), true) })
	def("unlinkat", func(t *thread, a []int64) int64 { return unlink(t, t.from(a[0], a[1]), a[2]&0x200 != 0) })
	def("mkdir", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Mkdir(t.path(a[0]), t.m.os.Mode(unix.FileMode(a[1]))))
	})
	def("mkdirat", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Mkdir(t.from(a[0], a[1]), t.m.os.Mode(unix.FileMode(a[2]))))
	})
	def("rename", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.FS().Rename(t.path(a[0]), t.path(a[1]))) })
	def("renameat renameat2", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Rename(t.from(a[0], a[1]), t.from(a[2], a[3])))
	})
	def("link", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.FS().Link(t.path(a[0]), t.path(a[1]))) })
	def("symlink", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Symlink(t.m.name(ptr(a[0])), t.path(a[1])))
	})
	def("readlink", func(t *thread, a []int64) int64 {
		i, err := t.m.os.FS().Lstat(t.path(a[0]))
		if t.check(0, err) < 0 {
			return -1
		}
		if !isLink(i.Mode) {
			return t.fail(syscall.EINVAL)
		}
		b := []byte(i.Target)
		b = b[:min(int64(len(b)), a[2])]
		t.m.write(ptr(a[1]), b)
		return int64(len(b))
	})
	def("realpath", func(t *thread, a []int64) int64 {
		s, err := t.m.os.FS().Resolve(t.path(a[0]))
		if err == nil {
			_, err = t.m.os.FS().Stat(s)
		}
		if t.check(0, err) < 0 {
			return 0
		}
		if a[1] == 0 {
			a[1] = int64(t.m.alloc(uint64(len(s)) + 1))
		}
		t.m.puts(ptr(a[1]), s)
		return a[1]
	})
	def("chmod", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Chmod(t.path(a[0]), unix.FileMode(a[1])))
	})
	def("fchmod", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Chmod(t.m.os.PathOf(at(t, a, 0)), unix.FileMode(a[1])))
	})
	def("fchmodat", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Chmod(t.from(a[0], a[1]), unix.FileMode(a[2])))
	})
	def("chown", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Chown(t.path(a[0]), at(t, a, 1), at(t, a, 2)))
	})
	def("lchown", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Lchown(t.path(a[0]), at(t, a, 1), at(t, a, 2)))
	})
	def("fchown", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Chown(t.m.os.PathOf(at(t, a, 0)), at(t, a, 1), at(t, a, 2)))
	})
	def("mkfifo", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.FS().Mknod(t.path(a[0]), t.m.os.Mode(unix.FileMode(a[1]))|fs.ModeNamedPipe, 0, 0))
	})
	def("utime utimes utimensat futimens", func(t *thread, a []int64) int64 {
		_, err := t.m.os.FS().Stat(t.path(a[0]))
		return t.check(0, err)
	})
	def("umask", func(t *thread, a []int64) int64 { return int64(t.m.os.Umask(fs.FileMode(a[0] & 0o777))) })
	def("chdir", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.Chdir(t.m.name(ptr(a[0])))) })
	def("fchdir", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.Chdir(t.m.os.PathOf(at(t, a, 0)))) })
	def("chroot", func(t *thread, _ []int64) int64 {
		if root(t) < 0 {
			return -1
		}
		t.m.lacks("chroot")
		return 0
	})
	def("getcwd getwd", func(t *thread, a []int64) int64 {
		s := t.m.os.Getcwd()
		if a[0] == 0 {
			a[0] = int64(t.m.alloc(uint64(len(s)) + 1))
		} else if a[1] > 0 && int64(len(s)) >= a[1] {
			t.fail(syscall.ERANGE)
			return 0
		}
		t.m.puts(ptr(a[0]), s)
		return a[0]
	})
	def("get_current_dir_name", func(t *thread, _ []int64) int64 {
		s := t.m.os.Getcwd()
		p := t.m.alloc(uint64(len(s)) + 1)
		t.m.puts(p, s)
		return int64(p)
	})
	temp := func(t *thread, p int64) string {
		s := t.m.name(ptr(p))
		if !strings.HasSuffix(s, "XXXXXX") {
			t.fail(syscall.EINVAL)
			return ""
		}
		const set = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		b := []byte(s)
		for i := len(b) - 6; i < len(b); i++ {
			b[i] = set[t.m.seed.IntN(len(set))]
		}
		t.m.write(ptr(p), b)
		return string(b)
	}
	def("mkstemp mkostemp", func(t *thread, a []int64) int64 {
		if s := temp(t, a[0]); s != "" {
			return open(t, s, unix.ORdwr|unix.OCreat|unix.OExcl, 0o600)
		}
		return -1
	})
	def("mkdtemp", func(t *thread, a []int64) int64 {
		s := temp(t, a[0])
		if s == "" || t.check(0, t.m.os.FS().Mkdir(t.m.os.Path(s), 0o700)) < 0 {
			return 0
		}
		return a[0]
	})
	def("mktemp", func(t *thread, a []int64) int64 { temp(t, a[0]); return a[0] })
	def("tmpnam", func(t *thread, a []int64) int64 {
		s := "/tmp/file" + strconv.FormatUint(t.m.seed.Uint64(), 36)[:6]
		if a[0] == 0 {
			return t.keep("tmpnam", s)
		}
		t.m.puts(ptr(a[0]), s)
		return a[0]
	})
	opendir := func(t *thread, name string, fd int) int64 {
		i, err := t.m.os.FS().Stat(name)
		if t.check(0, err) < 0 {
			return 0
		}
		if !i.Mode.IsDir() {
			t.fail(syscall.ENOTDIR)
			return 0
		}
		l, err := t.m.os.FS().ReadDir(name)
		if t.check(0, err) < 0 {
			return 0
		}
		dot := i
		dot.Name = "."
		up1, _ := t.m.os.FS().Stat(path.Dir(name))
		up1.Name = ".."
		p := t.m.alloc(400)
		if t.m.dirs == nil {
			t.m.dirs = map[uint64]*dir{}
		}
		d := &dir{l: l, at: p, fd: fd}
		t.m.purse.take(d.weight() + 600) // and for two more
		d.l = slices.Concat([]vfs.Info{dot, up1}, l)
		t.m.dirs[p] = d
		return int64(p)
	}
	def("opendir", func(t *thread, a []int64) int64 { return opendir(t, t.path(a[0]), -1) })
	def("fdopendir", func(t *thread, a []int64) int64 { return opendir(t, t.m.os.PathOf(at(t, a, 0)), at(t, a, 0)) })
	def("readdir readdir64", func(t *thread, a []int64) int64 {
		d := t.m.dirs[ptr(a[0])]
		if d == nil {
			panic(fault{ptr(a[0])})
		}
		if d.i >= len(d.l) {
			return 0
		}
		i := d.l[d.i]
		d.i++
		p, m := d.at+16, t.m // struct dirent: ino, off, reclen, type, name
		m.s64(p, i.Ino)
		m.s64(p+8, uint64(d.i))
		name := i.Name[:min(len(i.Name), 255)]
		m.store(p+16, 2, uint64(19+len(name)+8)&^7)
		m.store(p+18, 1, uint64(unix.ModeBits(i.Mode)>>12))
		m.puts(p+19, name)
		return int64(p)
	})
	def("rewinddir", func(t *thread, a []int64) int64 {
		if d := t.m.dirs[ptr(a[0])]; d != nil {
			d.i = 0
		}
		return 0
	})
	def("dirfd", func(t *thread, a []int64) int64 {
		if d := t.m.dirs[ptr(a[0])]; d != nil {
			return int64(d.fd)
		}
		return -1
	})
	def("closedir", func(t *thread, a []int64) int64 {
		if d := t.m.dirs[ptr(a[0])]; d != nil {
			if t.m.purse.give(d.weight()); d.fd >= 0 {
				_ = t.m.os.Close(d.fd)
			}
		}
		delete(t.m.dirs, ptr(a[0]))
		t.m.free(ptr(a[0]))
		return 0
	})
	def("statvfs fstatvfs statfs fstatfs", func(t *thread, a []int64) int64 {
		m := t.m
		size, free := m.os.Space("/")
		m.fill(ptr(a[1]), 112, 0)
		for i, v := range []int64{4096, 4096, size / 4096, free / 4096, free / 4096, size / 16384, free / 16384, free / 16384} {
			m.s64(ptr(a[1])+uint64(8*i), uint64(v))
		}
		m.s64(ptr(a[1])+80, 255)
		return 0
	})
	def("mount umount umount2 pivot_root swapon swapoff reboot init_module delete_module finit_module iopl ioperm setns acct kexec_load", func(t *thread, _ []int64) int64 {
		if root(t) == 0 {
			t.m.lacks("mount, reboot, or another call for the kernel's owner")
			return t.fail(syscall.EPERM)
		}
		return -1
	})
	defs("ptrace", 1, "", func(t *thread, a []int64) int64 {
		if a[0] == 0 {
			return 0
		}
		t.m.lacks("ptrace")
		return t.fail(syscall.EPERM)
	})
	defs("prctl", 1, "", func(t *thread, a []int64) int64 {
		if a[0] == 15 { // PR_SET_NAME
			s := t.m.name(t.m.l64(ptr(a[1])))
			t.m.title = s[:min(len(s), 15)]
			t.m.os.Sh.Rename(t.m.outer, t.m.title, nil)
			return 0
		}
		if a[0] == 16 {
			s := t.m.title
			if s == "" {
				s = t.m.short()
			}
			t.m.puts(t.m.l64(ptr(a[1])), s[:min(len(s), 15)])
		}
		return 0
	})
	def("unshare", func(t *thread, _ []int64) int64 { return root(t) })
	def("personality", func(*thread, []int64) int64 { return 0 })

	def("uname", func(t *thread, a []int64) int64 {
		m := t.m.os.Sh.Deps.Machine
		for i, s := range []string{"Linux", t.m.os.Sh.Deps.Nodename(), m.Versions.Kernel, world.KernelBuild, "x86_64", "(none)"} {
			t.m.fill(ptr(a[0])+uint64(65*i), 65, 0)
			t.m.puts(ptr(a[0])+uint64(65*i), s[:min(len(s), 64)])
		}
		return 0
	})
	def("gethostname", func(t *thread, a []int64) int64 {
		s := t.m.os.Sh.Deps.Nodename()
		if int64(len(s)) >= a[1] {
			return t.fail(syscall.ENAMETOOLONG)
		}
		t.m.puts(ptr(a[0]), s)
		return 0
	})
	def("getdomainname", func(t *thread, a []int64) int64 { t.m.puts(ptr(a[0]), "(none)"); return 0 })
	def("getlogin", func(t *thread, _ []int64) int64 { return t.keep("login", t.m.os.Sh.User.Name) })
	def("getpagesize", func(*thread, []int64) int64 { return pageSize })
	number := func(t *thread, file, key string) int64 {
		b, _ := t.m.os.FS().ReadFile(file)
		for l := range strings.Lines(string(b)) {
			if v, ok := strings.CutPrefix(l, key); ok {
				n, _ := strconv.ParseInt(strings.Fields(strings.TrimLeft(v, ": \t") + " 0")[0], 10, 64)
				return n
			}
		}
		return 0
	}
	def("sysconf", func(t *thread, a []int64) int64 {
		switch a[0] {
		case 0:
			return 2097152
		case 2:
			return 100
		case 4:
			return 1024
		case 30:
			return pageSize
		case 83, 84:
			return int64(t.m.os.Sh.Deps.Machine.CPUs)
		case 85:
			return number(t, "/proc/meminfo", "MemTotal") / 4
		case 86:
			return number(t, "/proc/meminfo", "MemFree") / 4
		}
		return -1
	})
	def("get_nprocs get_nprocs_conf omp_get_num_procs omp_get_max_threads", func(t *thread, _ []int64) int64 { return int64(t.m.os.Sh.Deps.Machine.CPUs) })
	def("omp_get_thread_num omp_set_num_threads omp_in_parallel", func(*thread, []int64) int64 { return 0 })
	def("omp_get_num_threads", func(*thread, []int64) int64 { return 1 })
	def("omp_get_wtime", func(t *thread, _ []int64) int64 { return single(t.up().Seconds(), 0) })
	def("sysinfo", func(t *thread, a []int64) int64 {
		m, p := t.m, ptr(a[0])
		m.fill(p, 112, 0)
		m.s64(p, uint64(t.up()/time.Second))
		b, _ := m.os.FS().ReadFile("/proc/loadavg")
		for i, s := range strings.Fields(string(b) + " 0 0 0")[:3] {
			f, _ := strconv.ParseFloat(s, 64)
			m.s64(p+8+uint64(8*i), uint64(f*65536))
		}
		for i, k := range []string{"MemTotal", "MemFree", "Shmem", "Buffers", "SwapTotal", "SwapFree"} {
			m.s64(p+32+uint64(8*i), uint64(number(t, "/proc/meminfo", k)*1024))
		}
		m.store(p+80, 2, uint64(len(m.os.Sh.Procs.List())))
		m.s32(p+104, 1)
		return 0
	})
	def("getloadavg", func(t *thread, a []int64) int64 {
		b, _ := t.m.os.FS().ReadFile("/proc/loadavg")
		n := min(a[1], 3)
		for i, s := range strings.Fields(string(b) + " 0 0 0")[:max(n, 0)] {
			f, _ := strconv.ParseFloat(s, 64)
			t.m.s64(ptr(a[0])+uint64(8*i), math.Float64bits(f))
		}
		return n
	})
	def("sched_getcpu", func(t *thread, _ []int64) int64 { return int64(t.m.seed.IntN(max(t.m.os.Sh.Deps.Machine.CPUs, 1))) })
	def("sched_getaffinity", func(t *thread, a []int64) int64 {
		t.m.fill(ptr(a[2]), ptr(a[1]), 0)
		for i := range min(int64(t.m.os.Sh.Deps.Machine.CPUs), a[1]*8) {
			t.m.store(ptr(a[2]+i/8), 1, uint64(t.m.byte(ptr(a[2]+i/8)))|1<<(i%8))
		}
		return 0
	})
	def("sched_setaffinity sched_setscheduler", func(*thread, []int64) int64 { return 0 })
	def("getrandom", func(t *thread, a []int64) int64 {
		b := t.m.buffer(uint64(min(max(a[1], 0), 1<<20)))
		_, _ = rand.Read(b)
		t.m.write(ptr(a[0]), b)
		return int64(len(b))
	})
	def("getentropy", func(t *thread, a []int64) int64 {
		b := make([]byte, min(max(a[1], 0), 256))
		_, _ = rand.Read(b)
		t.m.write(ptr(a[0]), b)
		return 0
	})
	def("arc4random", func(t *thread, _ []int64) int64 { return int64(uint32(t.m.seed.Uint64())) })
	def("arc4random_uniform", func(t *thread, a []int64) int64 { return int64(t.m.seed.Uint64N(ptr(max(a[0], 1)))) })
	def("rand random", func(t *thread, _ []int64) int64 { return t.m.random.next() })
	def("srand srandom", func(t *thread, a []int64) int64 { t.m.random.seed(uint32(a[0])); return 0 })
	def("rand_r", func(t *thread, a []int64) int64 {
		s := uint32(t.m.load(ptr(a[0]), 4))
		step := func() uint32 { s = s*1103515245 + 12345; return s / 65536 }
		r := step() % 2048
		r = r<<10 ^ step()%1024
		r = r<<10 ^ step()%1024
		t.m.s32(ptr(a[0]), int64(s))
		return int64(r)
	})
	def("ttyname_r", func(t *thread, a []int64) int64 { t.m.puts(ptr(a[1]), "/dev/pts/0"); return 0 })
	defs("ioctl", 2, "", func(t *thread, a []int64) int64 {
		p := t.m.l64(ptr(a[2]))
		fd := at(t, a, 0)
		if _, err := t.m.os.File(fd); t.check(0, err) < 0 {
			return -1
		}
		switch uint32(a[1]) {
		case 0x5413: // TIOCGWINSZ
			if !t.m.os.Isatty(fd) {
				return t.fail(syscall.ENOTTY)
			}
			cols, rows := t.m.os.Sh.Size()
			t.m.store(p, 2, uint64(rows))
			t.m.store(p+2, 2, uint64(cols))
			t.m.s32(p+4, 0)
			return 0
		case 0x541b: // FIONREAD
			t.m.s32(p, 0)
			return 0
		case 0x5421: // FIONBIO
			return t.check(0, t.m.os.Block(fd, t.m.l32(p) == 0))
		case 0x540e, 0x5410, 0x5414:
			return 0
		}
		if uint32(a[1])>>8 == 0x89 {
			return t.device(uint32(a[1]), p)
		}
		if !t.m.os.Isatty(fd) {
			return t.fail(syscall.ENOTTY)
		}
		return t.fail(syscall.EINVAL)
	})
	def("tcgetattr", func(t *thread, a []int64) int64 {
		if !t.m.os.Isatty(at(t, a, 0)) {
			return t.fail(syscall.ENOTTY)
		}
		m, p := t.m, ptr(a[1])
		m.fill(p, 60, 0)
		for i, v := range []int64{0x4500, 5, 0xbf, 0x8a3b} {
			m.s32(p+uint64(4*i), v)
		}
		m.write(p+17, []byte("\x03\x1c\x7f\x15\x04\x00\x01\x00\x11\x13\x1a\x00\x12\x0f\x17\x16"))
		m.s32(p+52, 15)
		m.s32(p+56, 15)
		return 0
	})
	def("tcsetattr", func(t *thread, a []int64) int64 {
		if !t.m.os.Isatty(at(t, a, 0)) {
			return t.fail(syscall.ENOTTY)
		}
		l := t.m.l32(ptr(a[2] + 12))
		if t.m.untty != nil {
			t.m.untty()
			t.m.untty = nil
		}
		if l&2 == 0 || l&8 == 0 {
			t.m.untty = t.m.os.Sh.Terminal(l&2 == 0, l&8 != 0)
		}
		return 0
	})
	def("tcflush tcdrain tcflow tcsendbreak", func(*thread, []int64) int64 { return 0 })
	def("getpass", func(t *thread, a []int64) int64 {
		t.m.print(2, t.m.str(ptr(a[0])))
		quiet := t.m.os.Sh.Terminal(false, false)
		b := t.upTo(t.m.standard(0), '\n', 4096)
		if quiet != nil {
			quiet()
		}
		t.m.print(2, "\n")
		return t.keep("pass", strings.TrimSuffix(string(b), "\n"))
	})
	defs("crypt", -1, "crypt", func(t *thread, a []int64) int64 {
		pw, setting := t.m.text(ptr(a[0]), t.m.length(ptr(a[0]), maxSecret+1)), t.m.name(ptr(a[1]))
		if len(pw) > maxSecret {
			t.fail(syscall.ERANGE)
			return 0
		}
		var h string
		var ok bool
		t.away(func() { h, ok = unix.Crypt(t.m.ctx, pw, setting) })
		if !ok {
			t.fail(syscall.EINVAL)
		}
		return t.keep("crypt", h)
	})
	defs("syscall", 1, "", func(t *thread, a []int64) int64 {
		var b [11]int64
		for i := range 6 {
			b[i] = int64(t.m.l64(ptr(a[1]) + uint64(8*i)))
		}
		return t.kernel(a[0], b[:])
	})
	def("__asm", func(t *thread, a []int64) int64 {
		switch a[0] {
		case 1:
			t.asm = cpuid(t, uint32(a[1]), uint32(a[3]))
		case 2, 3:
			n := t.m.ticks()
			t.asm = [6]int64{int64(uint32(n)), 0, 0, int64(n >> 32)}
		case 4, 5:
			if a[0] == 5 { // the numbers of 32 bits
				t.m.lacks("int 0x80")
				t.asm = [6]int64{-38}
				return 0
			}
			r := t.kernel(a[1], []int64{a[6], a[5], a[4], 0, 0, 0, 0, 0, 0, 0, 0})
			if r == -1 {
				r = -t.m.l32(t.errno)
			}
			t.asm = [6]int64{r, a[2], a[3], a[4], a[5], a[6]}
		}
		return 0
	})
	def("__asmreg", func(t *thread, a []int64) int64 { return t.asm[a[0]&7%6] })
	def("__assembly", func(t *thread, _ []int64) int64 { t.die(4); return 0 })
	def("__cpuidex", func(t *thread, a []int64) int64 {
		r := cpuid(t, uint32(a[1]), uint32(a[2]))
		for i, v := range r[:4] {
			t.m.s32(ptr(a[0])+uint64(4*i), v)
		}
		return 0
	})
	def("__rdtsc", func(t *thread, _ []int64) int64 { return int64(t.m.ticks()) })
	def("__cpu_has", func(t *thread, a []int64) int64 {
		b, _ := t.m.os.FS().ReadFile("/proc/cpuinfo")
		w := strings.NewReplacer("sse4.1", "sse4_1", "sse4.2", "sse4_2", "avx512", "avx512").Replace(t.m.name(ptr(a[0])))
		return b2(strings.Contains(string(b[:min(len(b), 8192)]), " "+w+" ") || w == "intel" && strings.Contains(string(b[:min(len(b), 8192)]), "GenuineIntel"))
	})
	def("__swap", func(t *thread, a []int64) int64 {
		old := signed(t.m.load(ptr(a[0]), ptr(a[2])), a[2])
		t.m.store(ptr(a[0]), ptr(a[2]), uint64(a[1]))
		return old
	})
	def("__cas", func(t *thread, a []int64) int64 {
		old := signed(t.m.load(ptr(a[0]), ptr(a[3])), a[3])
		ok := old == signed(uint64(a[1]), a[3])
		if ok {
			t.m.store(ptr(a[0]), ptr(a[3]), uint64(a[2]))
		}
		return pick(a[4] != 0, b2(ok), old)
	})
	def("__casx", func(t *thread, a []int64) int64 {
		n := ptr(a[3])
		old := t.m.load(ptr(a[0]), n)
		if old == t.m.load(ptr(a[1]), n) {
			t.m.store(ptr(a[0]), n, uint64(a[2]))
			return 1
		}
		t.m.store(ptr(a[1]), n, old)
		return 0
	})
	def("__overflow", func(t *thread, a []int64) int64 {
		x := int128{lo: uint64(a[1])}
		if a[2] == 0 && a[1] < 0 {
			x.hi = math.MaxUint64
		}
		y := int128{lo: uint64(a[3])}
		if a[4] == 0 && a[3] < 0 {
			y.hi = math.MaxUint64
		}
		var r int128
		switch byte(a[0]) {
		case 'a':
			lo, c := bits.Add64(x.lo, y.lo, 0)
			hi, _ := bits.Add64(x.hi, y.hi, c)
			r = int128{hi, lo}
		case 's':
			lo, c := bits.Sub64(x.lo, y.lo, 0)
			hi, _ := bits.Sub64(x.hi, y.hi, c)
			r = int128{hi, lo}
		default:
			r.hi, r.lo = bits.Mul64(x.lo, y.lo)
			r.hi += x.hi*y.lo + x.lo*y.hi
		}
		n := ptr(a[6])
		t.m.store(ptr(a[5]), n, r.lo)
		back := int128{lo: t.m.load(ptr(a[5]), n)}
		if a[7] == 0 {
			if back.lo = uint64(signed(back.lo, a[6])); int64(back.lo) < 0 {
				back.hi = math.MaxUint64
			}
		}
		return b2(back != r)
	})
	def("__bswap16", func(_ *thread, a []int64) int64 { return int64(bits.ReverseBytes16(uint16(a[0]))) })
	def("__builtin_bswap32 htonl ntohl", func(_ *thread, a []int64) int64 { return int64(bits.ReverseBytes32(uint32(a[0]))) })
	def("__builtin_bswap64", func(_ *thread, a []int64) int64 { return int64(bits.ReverseBytes64(uint64(a[0]))) })
	def("htons ntohs", func(_ *thread, a []int64) int64 { return int64(bits.ReverseBytes16(uint16(a[0]))) })
	def("__builtin_popcount", func(_ *thread, a []int64) int64 { return int64(bits.OnesCount32(uint32(a[0]))) })
	def("__builtin_popcountl __builtin_popcountll", func(_ *thread, a []int64) int64 { return int64(bits.OnesCount64(uint64(a[0]))) })
	def("__builtin_clz", func(_ *thread, a []int64) int64 { return int64(bits.LeadingZeros32(uint32(a[0]))) })
	def("__builtin_clzl __builtin_clzll", func(_ *thread, a []int64) int64 { return int64(bits.LeadingZeros64(uint64(a[0]))) })
	def("__builtin_ctz", func(_ *thread, a []int64) int64 { return int64(bits.TrailingZeros32(uint32(a[0]))) })
	def("__builtin_ctzl __builtin_ctzll", func(_ *thread, a []int64) int64 { return int64(bits.TrailingZeros64(uint64(a[0]))) })
	def("__builtin_parity", func(_ *thread, a []int64) int64 { return int64(bits.OnesCount32(uint32(a[0])) & 1) })
	def("__builtin_parityl __builtin_parityll", func(_ *thread, a []int64) int64 { return int64(bits.OnesCount64(uint64(a[0])) & 1) })
	def("ffs", func(_ *thread, a []int64) int64 { return int64((bits.TrailingZeros32(uint32(a[0])) + 1) % 33) })
	def("ffsl ffsll", func(_ *thread, a []int64) int64 { return int64((bits.TrailingZeros64(uint64(a[0])) + 1) % 65) })
	def("abs", func(_ *thread, a []int64) int64 { return int64(int32(max(a[0], -a[0]))) })
	def("labs llabs imaxabs", func(_ *thread, a []int64) int64 { return max(a[0], -a[0]) })
	def("__builtin_return_address", func(t *thread, _ []int64) int64 { return int64(t.m.base) + textAt + 0x20 })
	def("__builtin_frame_address", func(t *thread, _ []int64) int64 { return int64(t.fp) })
	def("__setjmp", func(t *thread, a []int64) int64 {
		m := t.m
		m.s64(ptr(a[0]), uint64(len(t.frames)))
		m.s64(ptr(a[0]+8), uint64(t.frames[len(t.frames)-1].pc))
		m.s64(ptr(a[0]+16), t.fp)
		m.s64(ptr(a[0]+24), uint64(uint32(t.ret)))
		m.s64(ptr(a[0]+32), m.masked)
		return 0
	})
	def("longjmp _longjmp siglongjmp", func(t *thread, a []int64) int64 {
		m := t.m
		n, ret := m.l64(ptr(a[0])), int32(m.l64(ptr(a[0]+24)))
		if n == 0 || n > uint64(len(t.frames)) {
			return t.abort2("*** longjmp causes uninitialized stack frame ***: terminated")
		}
		t.frames = t.frames[:n]
		f := &t.frames[n-1]
		pc := m.l64(ptr(a[0] + 8))
		if pc >= uint64(len(f.f.code)) || int(ret) >= len(t.regs) {
			t.die(11)
		}
		f.pc, t.fp, m.masked = int32(pc), m.l64(ptr(a[0]+16)), m.l64(ptr(a[0]+32))
		if ret >= 0 {
			t.regs[ret] = pick(a[1] == 0, 1, int64(int32(a[1])))
		}
		t.leapt, t.ret = true, -1
		return 0
	})
	def("dlopen dlsym", func(t *thread, _ []int64) int64 { t.m.lacks("dlopen"); return 0 })
	def("dlclose", func(*thread, []int64) int64 { return 0 })
	def("dlerror", func(t *thread, _ []int64) int64 {
		return t.keep("dl", "cannot open shared object file: No such file or directory")
	})
	def("setlocale", func(t *thread, a []int64) int64 {
		return t.keep("locale", pick(a[1] == 0, "C", "C.UTF-8"))
	})
	def("backtrace", func(*thread, []int64) int64 { return 0 })
	def("memfd_create", func(t *thread, a []int64) int64 {
		name := "/dev/shm/.memfd" + strconv.FormatUint(t.m.seed.Uint64(), 36)
		fd := open(t, name, unix.ORdwr|unix.OCreat|unix.OExcl, 0o700)
		_ = t.m.os.FS().Chmod(name, 0o777)
		t.m.lacks("memfd_create " + t.m.name(ptr(a[0])))
		return fd
	})
}

func signed(v uint64, n int64) int64 {
	k := uint(64 - 8*n)
	return int64(v<<k) >> k
}

const (
	maxMapped = 8 << 20 // of a file that only claims its size
	maxSecret = 512     // as crypt of the C library
)

// abort is how the C library ends a program that has spoilt its memory.
func (t *thread) abort(why string) int64 { return t.abort2(why) }

func (t *thread) abort2(why string) int64 {
	t.m.print(2, why+"\n")
	panic(ended{sig: 6})
}

func (t *thread) raise(sig int) int64 {
	if sig < 0 || sig > 64 {
		return t.fail(syscall.EINVAL)
	}
	a := t.m.caught[sig]
	switch {
	case a.f == 1 || sig == 0:
	case a.f > 1 && t.m.masked&(1<<uint(sig)) != 0:
		t.m.held |= 1 << uint(sig)
	case a.f > 1:
		t.handle(sig, 0)
	case sig == 17 || sig == 23 || sig == 28 || sig == 18:
	default:
		panic(ended{sig: sig})
	}
	return 0
}

// up is how long the machine runs.
func (t *thread) up() time.Duration {
	b, _ := t.m.os.FS().ReadFile("/proc/uptime")
	f, _ := strconv.ParseFloat(strings.Fields(string(b) + " 0")[0], 64)
	if t.m.boot == 0 {
		t.m.boot, t.m.began = time.Duration(f*float64(time.Second)), time.Now()
	}
	return t.m.boot + time.Since(t.m.began)
}

func (m *machine) ticks() uint64 { return uint64(time.Now().UnixNano()) * 21 / 10 }

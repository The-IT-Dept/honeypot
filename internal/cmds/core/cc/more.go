package cc

import (
	"math"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func atoi(s string) (int, bool) { n, err := strconv.Atoi(s); return n, err == nil }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func errorText(n int64) string { return unix.Strerror(int64(int32(n))) }

func signalText(n int64) string {
	if s := unix.SignalTexts[n]; s != "" {
		return s
	}
	return "Unknown signal " + itoa(n)
}

// mathOf are the functions of libm.
var mathOf = map[string]func(a, b float64) float64{}

func init() {
	one := func(f func(float64) float64) func(a, b float64) float64 {
		return func(a, _ float64) float64 { return f(a) }
	}
	for n, f := range map[string]func(float64) float64{"sqrt": math.Sqrt, "sin": libm.Sin, "cos": libm.Cos, "tan": libm.Tan, "asin": libm.Asin, "acos": libm.Acos, "atan": libm.Atan, "sinh": libm.Sinh, "cosh": libm.Cosh, "tanh": libm.Tanh, "asinh": libm.Asinh, "acosh": libm.Acosh, "atanh": math.Atanh,
		"exp": libm.Exp, "exp2": libm.Exp2, "expm1": math.Expm1, "log": libm.Log, "log2": libm.Log2, "log10": libm.Log10, "log1p": math.Log1p, "floor": math.Floor, "ceil": math.Ceil, "trunc": math.Trunc, "round": math.Round, "rint": math.RoundToEven, "nearbyint": math.RoundToEven, "cbrt": libm.Cbrt, "erf": math.Erf, "erfc": math.Erfc, "tgamma": math.Gamma,
		"lgamma": func(x float64) float64 { v, _ := math.Lgamma(x); return v }, "exp10": func(x float64) float64 { return libm.Pow(10, x) }} {
		mathOf[n] = one(f)
	}
	for n, f := range map[string]func(a, b float64) float64{"pow": libm.Pow, "atan2": libm.Atan2, "hypot": libm.Hypot, "fmod": math.Mod, "remainder": math.Remainder, "copysign": math.Copysign, "fdim": math.Dim, "nextafter": math.Nextafter,
		"fmax": func(a, b float64) float64 {
			if math.IsNaN(a) || b > a {
				return b
			}
			return a
		}, "fmin": func(a, b float64) float64 {
			if math.IsNaN(a) || b < a {
				return b
			}
			return a
		}} {
		mathOf[n] = f
	}
	mathOf["fabs"] = one(math.Abs)
	for n, f := range mathOf {
		lib := "m"
		if n == "fabs" || n == "copysign" {
			lib = ""
		}
		defs(n+" "+n+"l", -1, lib, func(_ *thread, a []int64) int64 { return single(f(real(a[0]), real(a[1])), 0) })
		defs(n+"f", -1, lib, func(_ *thread, a []int64) int64 { return single(f(real(a[0]), real(a[1])), 1) })
	}
	three := func(name string, w uint8) {
		defs(name, -1, "m", func(_ *thread, a []int64) int64 { return single(math.FMA(real(a[0]), real(a[1]), real(a[2])), w) })
	}
	three("fma", 0)
	three("fmaf", 1)
	defs("ldexp scalbn scalbln ldexpl", -1, "", func(_ *thread, a []int64) int64 {
		return single(math.Ldexp(real(a[0]), int(max(min(a[1], 5000), -5000))), 0)
	})
	defs("ldexpf", -1, "", func(_ *thread, a []int64) int64 {
		return single(math.Ldexp(real(a[0]), int(max(min(a[1], 5000), -5000))), 1)
	})
	defs("frexp", -1, "", func(t *thread, a []int64) int64 {
		f, e := math.Frexp(real(a[0]))
		t.m.s32(ptr(a[1]), int64(e))
		return single(f, 0)
	})
	defs("modf", -1, "", func(t *thread, a []int64) int64 {
		i, f := math.Modf(real(a[0]))
		t.m.s64(ptr(a[1]), math.Float64bits(i))
		return single(f, 0)
	})
	defs("modff", -1, "", func(t *thread, a []int64) int64 {
		i, f := math.Modf(real(a[0]))
		t.m.store(ptr(a[1]), 4, uint64(math.Float32bits(float32(i))))
		return single(f, 1)
	})
	defs("lround llround lroundf llroundf", -1, "m", func(_ *thread, a []int64) int64 { return toInt(math.Round(real(a[0])), false) })
	defs("lrint llrint lrintf", -1, "m", func(_ *thread, a []int64) int64 { return toInt(math.RoundToEven(real(a[0])), false) })
	defs("ilogb", -1, "m", func(_ *thread, a []int64) int64 { return int64(math.Ilogb(real(a[0]))) })
	defs("logb", -1, "m", func(_ *thread, a []int64) int64 { return single(math.Logb(real(a[0])), 0) })
	defs("sincos", -1, "m", func(t *thread, a []int64) int64 {
		s, c := math.Sincos(real(a[0]))
		t.m.s64(ptr(a[1]), math.Float64bits(s))
		t.m.s64(ptr(a[2]), math.Float64bits(c))
		return 0
	})
	def("__builtin_isnan", func(_ *thread, a []int64) int64 { return b2(math.IsNaN(real(a[0]))) })
	def("__builtin_isinf __builtin_isinf_sign", func(_ *thread, a []int64) int64 {
		return b2(math.IsInf(real(a[0]), 1)) - b2(math.IsInf(real(a[0]), -1))
	})
	def("__builtin_isfinite __builtin_isnormal", func(_ *thread, a []int64) int64 { f := real(a[0]); return b2(!math.IsNaN(f) && !math.IsInf(f, 0)) })
	def("__builtin_signbit", func(_ *thread, a []int64) int64 { return b2(math.Signbit(real(a[0]))) })
}

// word waits for a change of a word in memory, as a futex does. It is false when the time is up.
func (t *thread) word(at uint64, limit time.Duration) bool {
	m := t.m
	c := make(chan struct{})
	m.waits[at] = append(m.waits[at], c)
	late := false
	t.away(func() {
		defer shell.Idle(m.ctx)()
		var end <-chan time.Time
		if limit >= 0 {
			x := time.NewTimer(limit)
			defer x.Stop()
			end = x.C
		}
		select {
		case <-c:
		case <-end:
			late = true
		case <-m.ctx.Done():
		case <-shell.Signalled(m.ctx):
		}
	})
	if late {
		l := m.waits[at]
		for i, x := range l {
			if x == c {
				m.waits[at] = append(l[:i:i], l[i+1:]...)
			}
		}
	}
	return !late
}

// wake lets n of those who wait for a word go on.
func (m *machine) wake(at uint64, n int) int64 {
	l := m.waits[at]
	k := min(n, len(l))
	for _, c := range l[:k] {
		close(c)
	}
	if m.waits[at] = l[k:]; len(m.waits[at]) == 0 {
		delete(m.waits, at)
	}
	return int64(k)
}

const maxThreads = 256

func (m *machine) until(p uint64) time.Duration {
	return max(0, m.spec(p)-time.Duration(m.os.Sh.Now().UnixNano()))
}

func init() {
	def("pthread_create", func(t *thread, a []int64) int64 {
		m := t.m
		if m.count >= maxThreads {
			return 11
		}
		f, _ := m.x.at(ptr(a[2]) - m.base)
		size := uint64(8 << 20)
		low := m.mapping(size, 3, nil)
		n := m.thread(low, low+size)
		m.lastID = max(m.lastID, int64(m.os.Sh.PID)) + 1
		n.id, n.self = m.lastID, low+size-0x940
		m.threads[n.id] = n
		m.s64(ptr(a[0]), n.self)
		if f == nil {
			m.lacks("a thread that begins in the C library")
			return 22
		}
		if a[1] != 0 && m.l32(ptr(a[1])) == 1 {
			n.joined = true // nobody waits for it
		}
		n.grow(int(f.regs) + 8)
		n.regs[1] = a[3]
		m.os.Sh.Thread(m.ctx, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if e := m.guard(func() {
				if m.over {
					panic(quit{})
				}
				n.push(f, 0, -1)
				n.run()
			}); e != nil {
				m.finish(e)
			}
			m.count--
			m.purse.give(threadSize)
			_ = m.guard(func() { m.unmap(low, size) })
			close(n.done)
			if n.joined {
				delete(m.threads, n.id)
			}
		})
		return 0
	})
	find := func(t *thread, self uint64) *thread {
		for _, x := range t.m.threads {
			if x.self == self {
				return x
			}
		}
		return nil
	}
	def("pthread_join", func(t *thread, a []int64) int64 {
		x := find(t, ptr(a[0]))
		switch {
		case x == nil:
			return 3
		case x == t:
			return 35
		case x.joined:
			return 22
		}
		x.joined = true
		t.away(func() {
			defer shell.Idle(t.m.ctx)()
			select {
			case <-x.done:
			case <-t.m.ctx.Done():
			}
		})
		if a[1] != 0 {
			t.m.s64(ptr(a[1]), uint64(x.result))
		}
		delete(t.m.threads, x.id)
		t.m.unmap(x.low, 8<<20)
		return 0
	})
	def("pthread_detach", func(t *thread, a []int64) int64 {
		if x := find(t, ptr(a[0])); x != nil {
			x.joined = true
		}
		return 0
	})
	def("pthread_exit", func(t *thread, a []int64) int64 { t.result = a[0]; panic(quit{}) })
	def("pthread_self", func(t *thread, _ []int64) int64 {
		if t.self == 0 {
			t.self = t.m.spare - 0x28c0
		}
		return int64(t.self)
	})
	def("pthread_equal", func(_ *thread, a []int64) int64 { return b2(a[0] == a[1]) })
	def("pthread_cancel", func(t *thread, a []int64) int64 {
		if find(t, ptr(a[0])) == nil {
			return 3
		}
		t.m.lacks("pthread_cancel")
		return 0
	})
	def("pthread_setname_np pthread_setcancelstate pthread_setcanceltype pthread_testcancel pthread_attr_init pthread_attr_destroy pthread_attr_setstacksize pthread_attr_setscope pthread_attr_setschedpolicy pthread_setaffinity_np pthread_mutexattr_init pthread_mutexattr_destroy pthread_mutexattr_setpshared pthread_condattr_init pthread_condattr_destroy pthread_condattr_setclock pthread_condattr_setpshared pthread_mutex_destroy pthread_cond_destroy pthread_rwlock_destroy pthread_spin_destroy sem_destroy pthread_atfork pthread_setschedparam pthread_barrier_destroy pthread_yield", func(*thread, []int64) int64 { return 0 })
	def("pthread_attr_setdetachstate", func(t *thread, a []int64) int64 { t.m.s32(ptr(a[0]), a[1]); return 0 })
	def("pthread_mutexattr_settype", func(t *thread, a []int64) int64 { t.m.s32(ptr(a[0]), a[1]); return 0 })
	// a mutex: how often it is held, by whom, and of which type
	def("pthread_mutex_init", func(t *thread, a []int64) int64 {
		t.m.fill(ptr(a[0]), 40, 0)
		if a[1] != 0 {
			t.m.s32(ptr(a[0]+16), t.m.l32(ptr(a[1])))
		}
		return 0
	})
	lock := func(t *thread, p uint64, limit time.Duration) int64 {
		m := t.m
		for m.l32(p) != 0 {
			if m.l32(p+8) == t.id {
				switch m.l32(p + 16) {
				case 1:
					m.s32(p, m.l32(p)+1)
					return 0
				case 2:
					return 35
				}
			}
			if limit == 0 {
				return 16
			}
			if !t.word(p, limit) {
				return 110
			}
		}
		m.s32(p, 1)
		m.s32(p+8, t.id)
		return 0
	}
	unlock := func(t *thread, p uint64) int64 {
		m := t.m
		n := m.l32(p)
		if n > 1 {
			m.s32(p, n-1)
			return 0
		}
		m.s32(p, 0)
		m.s32(p+8, 0)
		m.wake(p, 1)
		return 0
	}
	def("pthread_mutex_lock pthread_spin_lock", func(t *thread, a []int64) int64 { return lock(t, ptr(a[0]), -1) })
	def("pthread_mutex_trylock pthread_spin_trylock", func(t *thread, a []int64) int64 { return lock(t, ptr(a[0]), 0) })
	def("pthread_mutex_timedlock", func(t *thread, a []int64) int64 { return lock(t, ptr(a[0]), max(1, t.m.until(ptr(a[1])))) })
	def("pthread_mutex_unlock pthread_spin_unlock", func(t *thread, a []int64) int64 { return unlock(t, ptr(a[0])) })
	def("pthread_spin_init", func(t *thread, a []int64) int64 { t.m.s32(ptr(a[0]), 0); return 0 })
	def("pthread_cond_init", func(t *thread, a []int64) int64 { t.m.fill(ptr(a[0]), 48, 0); return 0 })
	def("pthread_cond_wait", func(t *thread, a []int64) int64 {
		n := t.m.l32(ptr(a[1]))
		t.m.s32(ptr(a[1]), 1)
		unlock(t, ptr(a[1]))
		t.word(ptr(a[0]), -1)
		lock(t, ptr(a[1]), -1)
		t.m.s32(ptr(a[1]), n)
		return 0
	})
	def("pthread_cond_timedwait", func(t *thread, a []int64) int64 {
		unlock(t, ptr(a[1]))
		ok := t.word(ptr(a[0]), t.m.until(ptr(a[2])))
		lock(t, ptr(a[1]), -1)
		return pick[int64](ok, 0, 110)
	})
	def("pthread_cond_signal", func(t *thread, a []int64) int64 { t.m.wake(ptr(a[0]), 1); return 0 })
	def("pthread_cond_broadcast", func(t *thread, a []int64) int64 { t.m.wake(ptr(a[0]), 1<<30); return 0 })
	// a lock for readers and writers: how many read, or -1
	def("pthread_rwlock_init", func(t *thread, a []int64) int64 { t.m.fill(ptr(a[0]), 56, 0); return 0 })
	def("pthread_rwlock_rdlock", func(t *thread, a []int64) int64 {
		for t.m.l32(ptr(a[0])) < 0 {
			t.word(ptr(a[0]), -1)
		}
		t.m.s32(ptr(a[0]), t.m.l32(ptr(a[0]))+1)
		return 0
	})
	def("pthread_rwlock_wrlock", func(t *thread, a []int64) int64 {
		for t.m.l32(ptr(a[0])) != 0 {
			t.word(ptr(a[0]), -1)
		}
		t.m.s32(ptr(a[0]), -1)
		return 0
	})
	def("pthread_rwlock_unlock", func(t *thread, a []int64) int64 {
		if n := t.m.l32(ptr(a[0])); n > 0 {
			t.m.s32(ptr(a[0]), n-1)
		} else {
			t.m.s32(ptr(a[0]), 0)
		}
		if t.m.l32(ptr(a[0])) == 0 {
			t.m.wake(ptr(a[0]), 1<<30)
		}
		return 0
	})
	def("pthread_barrier_init", func(t *thread, a []int64) int64 {
		t.m.fill(ptr(a[0]), 32, 0)
		t.m.s32(ptr(a[0]+4), a[2])
		return 0
	})
	def("pthread_barrier_wait", func(t *thread, a []int64) int64 {
		m, p := t.m, ptr(a[0])
		n, turn := m.l32(p)+1, m.l32(p+8)
		if m.s32(p, n); n >= m.l32(p+4) {
			m.s32(p, 0)
			m.s32(p+8, turn+1)
			m.wake(p, 1<<30)
			return -1
		}
		for m.l32(p+8) == turn {
			t.word(p, -1)
		}
		return 0
	})
	def("pthread_key_create", func(t *thread, a []int64) int64 {
		t.m.lastKey++
		t.m.s32(ptr(a[0]), t.m.lastKey-1)
		return 0
	})
	def("pthread_key_delete", func(*thread, []int64) int64 { return 0 })
	def("pthread_setspecific", func(t *thread, a []int64) int64 {
		if t.keys == nil {
			t.keys = map[int64]int64{}
		}
		if len(t.keys) < 1024 {
			t.m.purse.take(pieceSize)
			t.keys[a[0]] = a[1]
		}
		return 0
	})
	def("pthread_getspecific", func(t *thread, a []int64) int64 { return t.keys[a[0]] })
	def("sem_init", func(t *thread, a []int64) int64 {
		if t.m.s32(ptr(a[0]), a[2]); a[1] != 0 {
			t.m.lacks("a semaphore between processes")
		}
		return 0
	})
	take := func(t *thread, p uint64, limit time.Duration) int64 {
		for t.m.l32(p) <= 0 {
			if limit == 0 {
				return t.fail(syscall.EAGAIN)
			}
			step := limit
			if step < 0 || step > 50*time.Millisecond { // another process may have changed it
				step = 50 * time.Millisecond
			}
			if !t.word(p, step) && limit > 0 {
				if limit -= step; limit <= 0 {
					return t.fail(syscall.ETIMEDOUT)
				}
			}
			if len(t.m.caught) > 0 {
				t.woken = true
			}
		}
		t.m.s32(p, t.m.l32(p)-1)
		return 0
	}
	def("sem_wait", func(t *thread, a []int64) int64 { return take(t, ptr(a[0]), -1) })
	def("sem_trywait", func(t *thread, a []int64) int64 { return take(t, ptr(a[0]), 0) })
	def("sem_timedwait", func(t *thread, a []int64) int64 { return take(t, ptr(a[0]), max(1, t.m.until(ptr(a[1])))) })
	def("sem_post", func(t *thread, a []int64) int64 {
		t.m.s32(ptr(a[0]), t.m.l32(ptr(a[0]))+1)
		t.m.wake(ptr(a[0]), 1)
		return 0
	})
	def("sem_getvalue", func(t *thread, a []int64) int64 { t.m.s32(ptr(a[1]), t.m.l32(ptr(a[0]))); return 0 })
	defs("futex", 6, "", func(t *thread, a []int64) int64 {
		switch a[1] & 127 {
		case 0:
			if t.m.l32(ptr(a[0])) != int64(int32(a[2])) {
				return t.fail(syscall.EAGAIN)
			}
			limit := time.Duration(-1)
			if a[3] != 0 {
				limit = t.m.spec(ptr(a[3]))
			}
			if !t.word(ptr(a[0]), limit) {
				return t.fail(syscall.ETIMEDOUT)
			}
			return 0
		case 1:
			return t.m.wake(ptr(a[0]), int(a[2]))
		}
		return t.fail(syscall.ENOSYS)
	})
}

// numbers are those of the system calls of x86-64 that have a function here.
var numbers = map[int64]string{0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat", 6: "lstat", 7: "poll", 8: "lseek", 9: "mmap", 10: "mprotect", 11: "munmap", 17: "pread", 18: "pwrite", 19: "readv", 20: "writev", 21: "access", 22: "pipe", 23: "select", 24: "sched_yield", 28: "madvise", 32: "dup", 33: "dup2", 34: "pause", 35: "nanosleep", 37: "alarm", 39: "getpid", 40: "sendfile",
	41: "socket", 42: "connect", 43: "accept", 44: "sendto", 45: "recvfrom", 46: "sendmsg", 47: "recvmsg", 48: "shutdown", 49: "bind", 50: "listen", 51: "getsockname", 52: "getpeername", 53: "socketpair", 54: "setsockopt", 55: "getsockopt", 57: "fork", 58: "vfork", 59: "execve", 60: "_exit", 61: "wait4", 62: "kill", 63: "uname", 72: "fcntl", 73: "flock", 74: "fsync", 76: "truncate", 77: "ftruncate", 79: "getcwd", 80: "chdir", 81: "fchdir", 82: "rename", 83: "mkdir", 84: "rmdir", 85: "creat", 86: "link", 87: "unlink", 88: "symlink", 89: "readlink", 90: "chmod", 91: "fchmod", 92: "chown", 95: "umask", 96: "gettimeofday", 98: "getrusage", 99: "sysinfo", 100: "times", 101: "ptrace", 102: "getuid", 104: "getgid", 105: "setuid", 106: "setgid", 107: "geteuid", 108: "getegid", 110: "getppid", 112: "setsid", 113: "setreuid", 117: "setresuid", 137: "statfs", 157: "prctl", 161: "chroot", 162: "sync", 165: "mount", 166: "umount2", 169: "reboot", 175: "init_module", 186: "gettid", 201: "time", 202: "futex", 228: "clock_gettime", 230: "clock_nanosleep", 231: "exit_group", 234: "tgkill", 257: "openat", 258: "mkdirat", 263: "unlinkat", 272: "unshare", 281: "epoll_pwait", 232: "epoll_wait", 233: "epoll_ctl", 288: "accept4", 291: "epoll_create1", 292: "dup3", 293: "pipe2", 302: "prlimit", 308: "setns", 313: "finit_module", 318: "getrandom", 319: "memfd_create", 322: "execveat", 436: "close_range"}

// kernel makes a system call by its number.
func (t *thread) kernel(n int64, a []int64) int64 {
	name := numbers[n]
	i, ok := nativeAt[name]
	if !ok {
		t.m.lacks("system call " + itoa(n))
		return t.fail(syscall.ENOSYS)
	}
	if name == "getcwd" {
		if natives[i].f(t, a) == 0 {
			return -1
		}
		return int64(t.m.length(ptr(a[0]), all)) + 1
	}
	if f := natives[i].fixed; f >= 0 && f < 7 { // what follows is looked for in memory
		at := t.space(64)
		for k := f; k < 7; k++ {
			t.m.s64(at+uint64(8*(k-f)), uint64(a[k]))
		}
		a[f] = int64(at)
	}
	return natives[i].f(t, a)
}

// cpuid answers as the processor of the machine does.
func cpuid(t *thread, leaf, sub uint32) (r [6]int64) {
	b, _ := t.m.os.FS().ReadFile("/proc/cpuinfo")
	text := string(b[:min(len(b), 8192)])
	field := func(k string) string {
		for l := range strings.Lines(text) {
			if s, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(s) == k {
				return strings.TrimSpace(v)
			}
			if strings.TrimSpace(l) == "" {
				break
			}
		}
		return ""
	}
	four := func(s string, i int) int64 {
		v := int64(0)
		for k := range 4 {
			if i+k < len(s) {
				v |= int64(s[i+k]) << (8 * k)
			}
		}
		return v
	}
	num := func(k string) int64 { n, _ := strconv.ParseInt(field(k), 10, 64); return n }
	flags := " " + field("flags") + " "
	set := func(names string) (v int64) {
		for i, n := range strings.Split(names, ",") {
			if n != "" && strings.Contains(flags, " "+n+" ") {
				v |= 1 << i
			}
		}
		return v
	}
	switch {
	case leaf == 0:
		s := field("vendor_id")
		r = [6]int64{0x20, four(s, 0), four(s, 8), four(s, 4)}
	case leaf == 1:
		f, m := num("cpu family"), num("model")
		a := num("stepping") | (m&15)<<4 | (m>>4)<<16 | min(f, 15)<<8 | max(f-15, 0)<<20
		r = [6]int64{a, 0x00800800 | int64(t.m.seed.IntN(128))<<24,
			set("pni,pclmulqdq,dtes64,monitor,ds_cpl,vmx,smx,est,tm2,ssse3,,sdbg,fma,cx16,xtpr,pdcm,,pcid,dca,sse4_1,sse4_2,x2apic,movbe,popcnt,tsc_deadline_timer,aes,xsave,,avx,f16c,rdrand,hypervisor") | 1<<27,
			set("fpu,vme,de,pse,tsc,msr,pae,mce,cx8,apic,,sep,mtrr,pge,mca,cmov,pat,pse36,pn,clflush,,dts,acpi,mmx,fxsr,sse,sse2,ss,ht,tm,ia64,pbe")}
	case leaf == 7 && sub == 0:
		r[1] = set("fsgsbase,tsc_adjust,sgx,bmi1,hle,avx2,,smep,bmi2,erms,invpcid,rtm,cqm,,mpx,rdt_a,avx512f,avx512dq,rdseed,adx,smap,avx512ifma,,clflushopt,clwb,intel_pt,avx512pf,avx512er,avx512cd,sha_ni,avx512bw,avx512vl")
	case leaf == 0x80000000:
		r[0] = 0x80000008
	case leaf >= 0x80000002 && leaf <= 0x80000004:
		s, i := field("model name"), int(leaf-0x80000002)*16
		r = [6]int64{four(s, i), four(s, i+4), four(s, i+8), four(s, i+12)}
	}
	// a, b, c, d as the letters of the operands are ordered
	return r
}

package cc

import (
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
)

func (t *thread) zone() *time.Location {
	for _, e := range t.m.environ() {
		if z, ok := strings.CutPrefix(e, "TZ="); ok {
			if l, err := time.LoadLocation(strings.TrimPrefix(z, ":")); err == nil {
				return l
			}
			return time.UTC
		}
	}
	return t.m.os.Sh.Now().Location()
}

// putTime fills a struct tm.
func (t *thread) putTime(p uint64, v time.Time) {
	m := t.m
	for i, n := range []int{v.Second(), v.Minute(), v.Hour(), v.Day(), int(v.Month()) - 1, v.Year() - 1900, int(v.Weekday()), v.YearDay() - 1, int(flag(v.IsDST()))} {
		m.s32(p+uint64(4*i), int64(n))
	}
	z, off := v.Zone()
	if v.Location() == time.UTC && z == "UTC" && t.ret >= 0 {
		z = "GMT"
	}
	m.s64(p+40, uint64(off))
	m.s64(p+48, ptr(t.keep("zone "+z, z)))
}

func (t *thread) getTime(p uint64, z *time.Location) time.Time {
	n := func(i int) int { return int(t.m.l32(p + uint64(4*i))) }
	return time.Date(n(5)+1900, time.Month(n(4)+1), n(3), n(2), n(1), n(0), 0, z)
}

// strftime stops after most bytes, for a text that does not fit is not written at all.
func strftime(b *build, f string, v time.Time, zone string, most int) {
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.byte(f[i])
			continue
		}
		i++
		pad := byte(0)
		for ; i < len(f)-1 && strings.IndexByte("-_0^#EO", f[i]) >= 0; i++ {
			pad = f[i]
		}
		num := func(n, w int, by byte) {
			switch pad {
			case '-':
				w = 0
			case '_':
				by = ' '
			case '0':
				by = '0'
			}
			s := strconv.Itoa(n)
			b.pad(by, w-len(s))
			b.add(s)
		}
		h := (v.Hour()+11)%12 + 1
		year, week := v.ISOWeek()
		switch f[i] {
		case 'a':
			b.add(v.Format("Mon"))
		case 'A':
			b.add(v.Format("Monday"))
		case 'b', 'h':
			b.add(v.Format("Jan"))
		case 'B':
			b.add(v.Format("January"))
		case 'c':
			b.add(v.Format("Mon Jan _2 15:04:05 2006"))
		case 'C':
			num(v.Year()/100, 2, '0')
		case 'd':
			num(v.Day(), 2, '0')
		case 'D', 'x':
			b.add(v.Format("01/02/06"))
		case 'e':
			num(v.Day(), 2, ' ')
		case 'F':
			b.add(v.Format("2006-01-02"))
		case 'g':
			num(year%100, 2, '0')
		case 'G':
			num(year, 4, '0')
		case 'H':
			num(v.Hour(), 2, '0')
		case 'I':
			num(h, 2, '0')
		case 'j':
			num(v.YearDay(), 3, '0')
		case 'k':
			num(v.Hour(), 2, ' ')
		case 'l':
			num(h, 2, ' ')
		case 'm':
			num(int(v.Month()), 2, '0')
		case 'M':
			num(v.Minute(), 2, '0')
		case 'n':
			b.byte('\n')
		case 'p':
			b.add(v.Format("PM"))
		case 'P':
			b.add(v.Format("pm"))
		case 'r':
			b.add(v.Format("03:04:05 PM"))
		case 'R':
			b.add(v.Format("15:04"))
		case 's':
			b.add(itoa(v.Unix()))
		case 'S':
			num(v.Second(), 2, '0')
		case 't':
			b.byte('\t')
		case 'T', 'X':
			b.add(v.Format("15:04:05"))
		case 'u':
			num((int(v.Weekday())+6)%7+1, 1, '0')
		case 'U':
			num((v.YearDay()+6-int(v.Weekday()))/7, 2, '0')
		case 'V':
			num(week, 2, '0')
		case 'w':
			num(int(v.Weekday()), 1, '0')
		case 'W':
			num((v.YearDay()+6-(int(v.Weekday())+6)%7)/7, 2, '0')
		case 'y':
			num(v.Year()%100, 2, '0')
		case 'Y':
			num(v.Year(), 0, '0')
		case 'z':
			b.add(v.Format("-0700"))
		case 'Z':
			b.add(zone)
		case '%':
			b.byte('%')
		default:
			b.add("%" + f[i:i+1])
		}
		if b.m.work(256); len(b.b) > most {
			return
		}
	}
}

func init() {
	def("gmtime_r", func(t *thread, a []int64) int64 {
		t.putTime(ptr(a[1]), time.Unix(int64(t.m.l64(ptr(a[0]))), 0).UTC())
		return a[1]
	})
	def("localtime_r", func(t *thread, a []int64) int64 {
		t.putTime(ptr(a[1]), time.Unix(int64(t.m.l64(ptr(a[0]))), 0).In(t.zone()))
		if z := t.zone(); z == time.UTC {
			t.m.s64(ptr(a[1]+48), ptr(t.keep("zone UTC", "UTC")))
		}
		return a[1]
	})
	def("mktime", func(t *thread, a []int64) int64 {
		v := t.getTime(ptr(a[0]), t.zone())
		t.putTime(ptr(a[0]), v)
		return v.Unix()
	})
	def("timegm", func(t *thread, a []int64) int64 {
		v := t.getTime(ptr(a[0]), time.UTC)
		t.putTime(ptr(a[0]), v)
		return v.Unix()
	})
	def("strftime", func(t *thread, a []int64) int64 {
		m, p := t.m, ptr(a[3])
		off := int64(m.l64(p + 40))
		zone := ""
		if z := m.l64(p + 48); z != 0 {
			zone = m.str(z)
		}
		w := m.build()
		strftime(w, m.str(ptr(a[2])), t.getTime(p, time.FixedZone(zone, int(max(min(off, 86400), -86400)))), zone, int(max(min(a[1], maxPrint), 0)))
		if int64(len(w.b)) >= a[1] {
			return 0
		}
		m.write(ptr(a[0]), append(w.b, 0))
		return int64(len(w.b))
	})
	def("strptime", func(t *thread, a []int64) int64 {
		s, f := t.m.str(ptr(a[0])), t.m.str(ptr(a[1]))
		at, p := 0, ptr(a[2])
		set := func(i int, v int) { t.m.s32(p+uint64(4*i), int64(v)) }
		num := func(w int) (int, bool) {
			for at < len(s) && s[at] == ' ' {
				at++
			}
			n := at
			for n < len(s) && n-at < w && digit(s[n]) {
				n++
			}
			v, err := strconv.Atoi(s[at:n])
			at = n
			return v, err == nil
		}
		name := func(l string) (int, bool) {
			for i, w := range strings.Fields(l) {
				for _, w := range []string{w, w[:3]} {
					if len(s)-at >= len(w) && strings.EqualFold(s[at:at+len(w)], w) {
						at += len(w)
						return i, true
					}
				}
			}
			return 0, false
		}
		var read func(f string) bool
		read = func(f string) bool {
			for i := 0; i < len(f); i++ {
				t.m.work(256)
				if f[i] == ' ' {
					for at < len(s) && s[at] == ' ' {
						at++
					}
					continue
				}
				if f[i] != '%' || i+1 == len(f) {
					if at >= len(s) || s[at] != f[i] {
						return false
					}
					at++
					continue
				}
				i++
				var v int
				var ok bool
				switch f[i] {
				case 'T':
					ok = read("%H:%M:%S")
				case 'R':
					ok = read("%H:%M")
				case 'F':
					ok = read("%Y-%m-%d")
				case 'D':
					ok = read("%m/%d/%y")
				case 'Y':
					v, ok = num(4)
					set(5, v-1900)
				case 'y':
					if v, ok = num(2); v < 69 {
						v += 100
					}
					set(5, v)
				case 'm':
					v, ok = num(2)
					set(4, v-1)
				case 'd', 'e':
					v, ok = num(2)
					set(3, v)
				case 'H', 'k', 'I':
					v, ok = num(2)
					set(2, v)
				case 'M':
					v, ok = num(2)
					set(1, v)
				case 'S':
					v, ok = num(2)
					set(0, v)
				case 'b', 'B', 'h':
					v, ok = name("January February March April May June July August September October November December")
					set(4, v)
				case 'a', 'A':
					v, ok = name("Sunday Monday Tuesday Wednesday Thursday Friday Saturday")
					set(6, v)
				default:
					t.m.lacks("%" + f[i:i+1] + " of strptime")
				}
				if !ok {
					return false
				}
			}
			return true
		}
		if !read(f) {
			return 0
		}
		return a[0] + int64(at)
	})

	// regex_t: a number of the pattern, and re_nsub at 48
	def("regcomp", func(t *thread, a []int64) int64 {
		m := t.m
		syn := rx.Basic
		if a[2]&1 != 0 {
			syn = rx.Extended
		}
		if len(m.regs) >= 4096 {
			return 12
		}
		n := m.length(ptr(a[1]), maxPattern+1)
		size := min(4096+200*int(n), maxProgram)
		if _, many := m.lastOf(ptr(a[1]), n, '{'); many { // a few letters can come to thousands of steps
			size = maxProgram
		}
		m.purse.take(size)
		r, err := rx.Compile(m.text(ptr(a[1]), n), syn, rx.Options{Fold: a[2]&2 != 0, Multiline: a[2]&4 != 0, Groups: 99})
		if err != nil {
			m.purse.give(size)
			for i, s := range regTexts {
				if s == err.Error() {
					return int64(i)
				}
			}
			return 2
		}
		m.regs = append(m.regs, pattern{r, size})
		m.s64(ptr(a[0]), uint64(len(m.regs)))
		m.s64(ptr(a[0]+48), uint64(r.Groups))
		m.s32(ptr(a[0]+56), a[2])
		return 0
	})
	def("regexec", func(t *thread, a []int64) int64 {
		m := t.m
		n := m.l64(ptr(a[0]))
		if n == 0 || n > uint64(len(m.regs)) || m.regs[n-1].Regexp == nil {
			return 1
		}
		s := m.read(ptr(a[1]), m.length(ptr(a[1]), all))
		m.work(16 * len(s))
		at := m.regs[n-1].FindSubmatchIndex(s)
		if at == nil {
			return 1
		}
		if m.l32(ptr(a[0]+56))&8 == 0 {
			for i := range min(a[2], 1000) {
				x, y := int64(-1), int64(-1)
				if int(2*i) < len(at) {
					x, y = int64(at[2*i]), int64(at[2*i+1])
				}
				m.s32(ptr(a[3]+8*i), x)
				m.s32(ptr(a[3]+8*i+4), y)
			}
		}
		return 0
	})
	def("regfree", func(t *thread, a []int64) int64 {
		if n := t.m.l64(ptr(a[0])); n > 0 && n <= uint64(len(t.m.regs)) {
			t.m.purse.give(t.m.regs[n-1].size)
			t.m.regs[n-1] = pattern{}
		}
		return 0
	})
	def("regerror", func(t *thread, a []int64) int64 {
		s := "Unknown error"
		if a[0] >= 0 && a[0] < int64(len(regTexts)) {
			s = regTexts[a[0]]
		}
		if a[3] > 0 {
			t.m.puts(ptr(a[2]), s[:min(int64(len(s)), a[3]-1)])
		}
		return int64(len(s)) + 1
	})

	// What is not here says so as an old kernel would, and is written down.
	for _, n := range strings.Fields(`eventfd timerfd_create timerfd_settime timerfd_gettime signalfd inotify_init inotify_init1 inotify_add_watch inotify_rm_watch fanotify_init process_vm_readv process_vm_writev shm_open shm_unlink shmget shmdt shmctl semget semop semctl msgget msgsnd msgrcv msgctl mq_open mq_close
		splice vmsplice tee name_to_handle_at open_by_handle_at execveat clone waitid timer_create timer_delete timer_settime posix_openpt getpt grantpt unlockpt openpty forkpty setxattr getxattr listxattr removexattr sigaltstack siginterrupt sigpending getitimer sendmmsg ppoll pselect eventfd_read eventfd_write
		linkat symlinkat readlinkat mknod fchownat brk vhangup setfsuid setfsgid klogctl sem_open sem_close sem_unlink shmat sem_unlink ftok confstr backtrace_symbols backtrace_symbols_fd gethostid ptsname getauxval`) {
		if _, ok := nativeAt[n]; ok {
			continue
		}
		def(n, func(t *thread, _ []int64) int64 {
			t.m.lacks(n)
			t.fail(syscall.ENOSYS)
			switch n {
			case "backtrace_symbols", "ptsname", "sem_open", "getauxval", "backtrace_symbols_fd", "gethostid":
				return 0
			}
			return -1
		})
	}
	def("sigaltstack siginterrupt", func(*thread, []int64) int64 { return 0 })
	def("linkat", func(t *thread, a []int64) int64 { return again(t, "link", a[1], a[3]) })
	def("symlinkat", func(t *thread, a []int64) int64 { return again(t, "symlink", a[0], a[2]) })
	def("readlinkat", func(t *thread, a []int64) int64 { return again(t, "readlink", a[1], a[2], a[3]) })
	def("fchownat", func(t *thread, a []int64) int64 { return again(t, "chown", a[1], a[2], a[3]) })
	def("ppoll", func(t *thread, a []int64) int64 {
		wait := int64(-1)
		if a[2] != 0 {
			wait = int64(t.m.spec(ptr(a[2])) / time.Millisecond)
		}
		return again(t, "poll", a[0], a[1], wait)
	})
}

// again calls another function of the library.
func again(t *thread, name string, a ...int64) int64 {
	b := make([]int64, 8)
	copy(b, a)
	return natives[nativeAt[name]].f(t, b)
}

var regTexts = []string{"Success", "No match", "Invalid regular expression", "Invalid collation character", "Invalid character class name", "Trailing backslash", "Invalid back reference", "Unmatched [, [^, [:, [., or [=", "Unmatched ( or \\(", "Unmatched \\{", "Invalid content of \\{\\}", "Invalid range end", "Memory exhausted", "Invalid preceding regular expression", "Premature end of regular expression", "Regular expression too big", "Unmatched ) or \\)"}

// pattern is one that regcomp made, and what it was counted as.
type pattern struct {
	*rx.Regexp
	size int
}

const (
	maxPattern = 64 << 10
	maxProgram = 256 << 10 // of the largest that rx makes
)

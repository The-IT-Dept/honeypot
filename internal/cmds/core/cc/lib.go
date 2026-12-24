package cc

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strconv"
	"strings"
	"time"
)

// list is what a function was called with.
type list []val

func (a list) at(i int) val {
	if i >= len(a) { // called without what it needs
		panic(segv)
	}
	return a[i]
}

func (a list) int(i int) int64     { return a.at(i).as(tLong).i }
func (a list) str(i int) string    { return a.at(i).str() }
func (a list) float(i int) float64 { return a.at(i).float() }

// file is one that the program opened.
type file struct {
	name string
	data string // not read yet, or not written yet
	out  bool
	more bool // written to before: the rest goes at the end
	end  bool
	open bool
}

var library map[string]func(*frame, list) val

func init() { // the table's functions call each other
	of := func(f func(float64) float64) func(*frame, list) val {
		return func(_ *frame, a list) val { return val{f: f(a.float(0)), t: tDouble} }
	}
	same := func(n int64) func(*frame, list) val {
		return func(*frame, list) val { return integer(int(n)) }
	}
	letters := func(is func(c byte) bool) func(*frame, list) val {
		return func(_ *frame, a list) val { return yes(is(byte(a.int(0)))) }
	}
	class := func(s string) func(*frame, list) val {
		return letters(func(c byte) bool { return strings.IndexByte(s, c) >= 0 })
	}
	const upper, lower, nums = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
	run := func(f *frame, a list) val {
		var argv []string
		if a[1:].at(0).t.ptr == 2 { // execv
			for i := int64(0); a[1].cell(i).m != nil; i++ {
				argv = append(argv, quote(a[1].cell(i).str()))
			}
		} else {
			for _, x := range a[1:] {
				if x.m == nil {
					break
				}
				argv = append(argv, quote(x.str()))
			}
		}
		argv = append([]string{quote(a.str(0))}, argv[min(1, len(argv)):]...)
		st := f.System("exec " + strings.Join(argv, " "))
		if st == 127 || st == 126 {
			f.errno = integer(2)
			return integer(-1)
		}
		panic(exit(st))
	}
	library = map[string]func(*frame, list) val{
		"printf":  func(f *frame, a list) val { return f.print(1, f.format(a.str(0), a[1:])) },
		"fprintf": func(f *frame, a list) val { return f.print(a.int(0), f.format(a.str(1), a[2:])) },
		"dprintf": func(f *frame, a list) val { return f.print(a.int(0), f.format(a.str(1), a[2:])) },
		"puts":    func(f *frame, a list) val { return f.print(1, a.str(0)+"\n") },
		"fputs":   func(f *frame, a list) val { return f.print(a.int(1), a.str(0)) },
		"putchar": func(f *frame, a list) val { return f.print(1, string([]byte{byte(a.int(0))})) },
		"fputc":   func(f *frame, a list) val { return f.print(a.int(1), string([]byte{byte(a.int(0))})) },
		"perror": func(f *frame, a list) val {
			return f.print(2, a.str(0)+": "+problem(f.errno.i)+"\n")
		},
		"strerror": func(f *frame, a list) val { return f.text(problem(a.int(0))) },
		"write": func(f *frame, a list) val {
			n := max(0, a.int(2))
			b := make([]byte, 0, min(n, 1<<16))
			for i := range n {
				b = append(b, byte(a[1].cell(i).i))
			}
			f.print(a.int(0), string(b))
			return number64(n)
		},
		"fwrite": func(f *frame, a list) val {
			n := max(0, a.int(1)*a.int(2))
			b := make([]byte, 0, min(n, 1<<16))
			for i := range n {
				b = append(b, byte(a[0].cell(i).i))
			}
			f.print(a.int(3), string(b))
			return number64(a.int(2))
		},
		"sprintf":  func(f *frame, a list) val { return f.into(a, -1, f.format(a.str(1), a[2:])) },
		"snprintf": func(f *frame, a list) val { return f.into(a, a.int(1), f.format(a.str(2), a[3:])) },
		"fflush":   same(0), "setbuf": same(0), "setvbuf": same(0), "signal": same(0), "alarm": same(0), "close": same(0), "setlinebuf": same(0), "wait": same(-1), "prctl": same(0), "umask": same(18),
		"getuid": func(f *frame, _ list) val { return integer(f.UID) }, "geteuid": func(f *frame, _ list) val { return integer(f.UID) },
		"getgid": func(f *frame, _ list) val { return integer(f.GID) }, "getegid": func(f *frame, _ list) val { return integer(f.GID) },
		"getpid": func(f *frame, _ list) val { return integer(f.PID) }, "getppid": func(f *frame, _ list) val { return integer(f.PPID) },
		"getpagesize": same(4096),
		"sysconf": func(f *frame, a list) val {
			switch a.int(0) {
			case 83, 84:
				return number64(int64(f.CPUs))
			case 30:
				return number64(4096)
			}
			return number64(-1)
		},
		"get_nprocs": func(f *frame, _ list) val { return integer(f.CPUs) },
		"system": func(f *frame, a list) val {
			if a.at(0).m == nil {
				return integer(1)
			}
			return integer(f.System(a.str(0)) << 8)
		},
		"execl": run, "execlp": run, "execv": run, "execvp": run, "execve": func(f *frame, a list) val { return run(f, a[:2]) },
		"exit": func(_ *frame, a list) val { panic(exit(a.int(0))) }, "_exit": func(_ *frame, a list) val { panic(exit(a.int(0))) },
		"abort": func(*frame, list) val { panic(crash{"Aborted (core dumped)", 134}) },
		"sleep": func(f *frame, a list) val { return f.wait(time.Duration(a.int(0)) * time.Second) }, "usleep": func(f *frame, a list) val { return f.wait(time.Duration(a.int(0)) * time.Microsecond) },
		"time": func(f *frame, a list) val {
			t := number64(f.Now().Unix())
			if len(a) > 0 && a[0].m != nil {
				*a[0].cell(0) = t
			}
			return t
		},
		"clock":  func(f *frame, _ list) val { return number64(1200 + int64(f.steps)/60) },
		"getenv": func(f *frame, a list) val { return f.maybe(f.Getenv(a.str(0))) },
		"gethostname": func(f *frame, a list) val {
			return binary("*", f.into(a, a.int(1), f.Name), integer(0))
		},
		"malloc":  func(f *frame, a list) val { return f.malloc(a.int(0)) },
		"calloc":  func(f *frame, a list) val { return f.malloc(a.int(0) * max(1, a.int(1))) },
		"realloc": func(f *frame, a list) val { return f.again(a) },
		"free":    same(0),
		"strlen":  func(_ *frame, a list) val { return number64(int64(len(a.str(0)))) },
		"strcmp":  func(_ *frame, a list) val { return integer(strings.Compare(a.str(0), a.str(1))) },
		"strncmp": func(_ *frame, a list) val {
			n := max(0, a.int(2))
			x, y := a.str(0), a.str(1)
			return integer(strings.Compare(x[:min(int64(len(x)), n)], y[:min(int64(len(y)), n)]))
		},
		"strcpy": func(_ *frame, a list) val { a.at(0).put(a.str(1)); return a[0] },
		"strncpy": func(_ *frame, a list) val {
			s, n := a.str(1), a.int(2)
			for i := range n {
				*a[0].cell(i) = val{t: ctype{size: 1}}
				if i < int64(len(s)) {
					a[0].cell(i).i = int64(int8(s[i]))
				}
			}
			return a[0]
		},
		"strcat": func(_ *frame, a list) val {
			n := len(a.str(0))
			binary("+", a[0], integer(n)).put(a.str(1))
			return a[0]
		},
		"strdup": func(f *frame, a list) val { return f.text(a.str(0)) },
		"strchr": func(_ *frame, a list) val { return a.found(strings.IndexByte(a.str(0), byte(a.int(1)))) },
		"strrchr": func(_ *frame, a list) val {
			return a.found(strings.LastIndexByte(a.str(0), byte(a.int(1))))
		},
		"strstr": func(_ *frame, a list) val { return a.found(strings.Index(a.str(0), a.str(1))) },
		"memset": func(f *frame, a list) val {
			t := a.at(0).t.to()
			for i := range a.int(2) / int64(t.width()) {
				f.step()
				*a[0].cell(i) = val{i: a.int(1), t: t}.as(t)
			}
			return a[0]
		},
		"memcpy": func(f *frame, a list) val {
			for i := range a.int(2) / int64(a.at(0).t.to().width()) {
				f.step()
				*a[0].cell(i) = *a[1].cell(i)
			}
			return a[0]
		},
		"atoi": func(_ *frame, a list) val { return whole(a.str(0), 10).as(tInt) }, "atol": func(_ *frame, a list) val { return whole(a.str(0), 10) },
		"strtol": func(_ *frame, a list) val { return whole(a.str(0), int(a.int(2))) }, "strtoul": func(_ *frame, a list) val { return whole(a.str(0), int(a.int(2))) },
		"atof": func(_ *frame, a list) val {
			v, _ := strconv.ParseFloat(strings.TrimSpace(a.str(0)), 64)
			return val{f: v, t: tDouble}
		},
		"abs":  func(_ *frame, a list) val { return integer(int(max(a.int(0), -a.int(0)))) },
		"rand": func(f *frame, _ list) val { return integer(f.random()) }, "srand": func(f *frame, a list) val { f.seed = uint32(a.int(0)); return integer(0) },
		"sqrt": of(math.Sqrt), "sin": of(math.Sin), "cos": of(math.Cos), "tan": of(math.Tan), "exp": of(math.Exp), "log": of(math.Log), "log2": of(math.Log2), "log10": of(math.Log10), "fabs": of(math.Abs), "floor": of(math.Floor), "ceil": of(math.Ceil), "atan": of(math.Atan),
		"pow":     func(_ *frame, a list) val { return val{f: math.Pow(a.float(0), a.float(1)), t: tDouble} },
		"isdigit": class(nums), "isalpha": class(upper + lower), "isalnum": class(upper + lower + nums), "isupper": class(upper), "islower": class(lower), "isspace": class(" \t\n\r\v\f"),
		"toupper": func(_ *frame, a list) val {
			return integer(int(strings.ToUpper(string([]byte{byte(a.int(0)) & 127}))[0]))
		},
		"tolower": func(_ *frame, a list) val {
			return integer(int(strings.ToLower(string([]byte{byte(a.int(0)) & 127}))[0]))
		},
		"getchar": func(f *frame, _ list) val {
			s := f.line(0, 1)
			if s == "" {
				return integer(-1)
			}
			return integer(int(s[0]))
		},
		"fgetc": func(f *frame, a list) val {
			s := f.line(a.int(0), 1)
			if s == "" {
				return integer(-1)
			}
			return integer(int(s[0]))
		},
		"fgets": func(f *frame, a list) val {
			s := f.line(a.int(2), int(max(1, a.int(1))-1))
			if s == "" {
				return val{t: tText}
			}
			a[0].put(s)
			return a[0]
		},
		"feof":   func(f *frame, a list) val { x := f.file(a.int(0)); return yes(x == nil || x.end) },
		"fopen":  func(f *frame, a list) val { return f.open(a.str(0), a.str(1)) },
		"fclose": func(f *frame, a list) val { f.close(f.file(a.int(0))); return integer(0) },
		"setuid": identity(func(f *frame) int { return f.UID }), "setgid": identity(func(f *frame) int { return f.UID }), "seteuid": identity(func(f *frame) int { return f.UID }), "setegid": identity(func(f *frame) int { return f.UID }),
		"setreuid": identity(func(f *frame) int { return f.UID }), "setregid": identity(func(f *frame) int { return f.UID }), "setresuid": identity(func(f *frame) int { return f.UID }), "setresgid": identity(func(f *frame) int { return f.UID }),
	}
	library["putc"], library["getc"] = library["fputc"], library["fgetc"]
}

// identity is a change of who the program is: root may, and others only to what they are.
func identity(who func(*frame) int) func(*frame, list) val {
	return func(f *frame, a list) val {
		if uid := who(f); uid != 0 && a.int(0) != int64(uid) && a.int(0) != int64(f.GID) {
			f.errno = integer(1)
			return integer(-1)
		}
		return integer(0)
	}
}

func problem(n int64) string {
	return map[int64]string{0: "Success", 1: "Operation not permitted", 2: "No such file or directory", 12: "Cannot allocate memory", 13: "Permission denied"}[n]
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func whole(s string, base int) val {
	s = strings.TrimSpace(s)
	if base == 16 || base == 0 {
		if t := strings.TrimPrefix(strings.ToLower(s), "0x"); t != strings.ToLower(s) {
			s, base = t, 16
		}
	}
	if base == 0 {
		base = 10
	}
	for n := len(s); n > 0; n-- {
		if v, err := strconv.ParseInt(s[:n], base, 64); err == nil {
			return val{i: v, t: tLong}
		}
		if n > 24 {
			n = 24
		}
	}
	return val{t: tLong}
}

func (a list) found(i int) val {
	if i < 0 {
		return val{t: tText}
	}
	v := a[0]
	v.i += int64(i)
	return v
}

func (m *machine) maybe(s string) val {
	if s == "" {
		return val{t: tText}
	}
	return m.text(s)
}

func (m *machine) wait(d time.Duration) val {
	if !m.Sleep(max(0, min(d, 1000*time.Hour))) {
		panic(exit(130))
	}
	return integer(0)
}

func (m *machine) malloc(n int64) val {
	if n < 0 || n > 4*maxCells || m.cells+int(n) > 4*maxCells {
		m.errno = integer(12)
		return val{t: tText}
	}
	return val{m: m.room(int(max(n, 1)), tInt), t: tText}
}

func (f *frame) again(a list) val {
	v := f.malloc(a.int(1))
	if old := a.at(0); old.m != nil && v.m != nil {
		copy(v.m.v, old.m.v)
	}
	return v
}

// random is a generator with the range of the real one.
func (m *machine) random() int {
	m.seed = m.seed*1103515245 + 12345
	n := m.seed >> 16
	m.seed = m.seed*1103515245 + 12345
	return int((n<<16 | m.seed>>16) & (1<<31 - 1))
}

// into keeps a text of at most n bytes with its NUL, and returns how long it was.
func (f *frame) into(a list, n int64, s string) val {
	if n != 0 {
		t := s
		if n > 0 {
			t = s[:min(int64(len(s)), n-1)]
		}
		a.at(0).put(t)
	}
	return integer(len(s))
}

func (m *machine) print(fd int64, s string) val {
	var err error
	switch x := m.file(fd); {
	case fd == 1:
		err = m.Out(s)
	case fd == 2:
		err = m.Err(s)
	case x == nil || !x.out:
		return integer(-1)
	default:
		if x.data += s; len(x.data) > 64<<10 {
			m.save(x)
		}
	}
	if m.steps += len(s) / 16; err != nil {
		panic(exit(141))
	}
	if m.ctx.Err() != nil { // one of these may be as much work as a thousand steps
		panic(exit(130))
	}
	m.step()
	return integer(len(s))
}

func (m *machine) save(x *file) {
	if err := m.Write(x.name, x.data, x.more); err == nil {
		x.more = true
	}
	x.data = ""
}

const firstFile = 3

func (m *machine) file(fd int64) *file {
	if fd -= firstFile; fd < 0 || fd >= int64(len(m.files)) || !m.files[fd].open {
		return nil
	}
	return m.files[fd]
}

func (m *machine) open(name, mode string) val {
	x := &file{name: name, out: !strings.HasPrefix(mode, "r"), more: strings.HasPrefix(mode, "a"), open: true}
	var err error
	if x.out {
		err = m.Write(name, "", x.more)
	} else {
		x.data, err = m.Read(name)
	}
	if err != nil || len(m.files) > 200 {
		m.errno = integer(2)
		if errors.Is(err, fs.ErrPermission) {
			m.errno = integer(13)
		}
		return val{t: pointer(tLong)}
	}
	m.files = append(m.files, x)
	return val{i: int64(len(m.files) - 1 + firstFile), t: tLong}
}

func (m *machine) close(x *file) {
	if x != nil && x.open {
		if x.out && x.data != "" {
			m.save(x)
		}
		x.open, x.data = false, ""
	}
}

func (m *machine) closeAll() {
	for _, x := range m.files {
		m.close(x)
	}
}

// line reads at most n bytes of a line.
func (m *machine) line(fd int64, n int) string {
	m.step()
	x := m.file(fd)
	if fd == 0 {
		if x = &m.in; x.data == "" {
			x.data, _ = m.In()
		}
	}
	if x == nil {
		return ""
	}
	i := strings.IndexByte(x.data, '\n') + 1
	if i == 0 {
		i = len(x.data)
	}
	s := x.data[:min(i, max(n, 0))]
	x.data = x.data[len(s):]
	x.end = s == ""
	return s
}

// format is printf's.
func (f *frame) format(s string, a list) string {
	var b strings.Builder
	arg := func() val {
		if len(a) == 0 { // whatever was in the register
			return val{t: tInt}
		}
		v := a[0]
		a = a[1:]
		return v
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		spec, size := "%", uint8(4)
		for i++; i < len(s) && strings.IndexByte("-+ #0123456789.*'", s[i]) >= 0; i++ {
			switch s[i] {
			case '*':
				spec += strconv.FormatInt(arg().i, 10)
			case '\'':
			default:
				spec += s[i : i+1]
			}
		}
		for ; i < len(s) && strings.IndexByte("lhzjtLq", s[i]) >= 0; i++ {
			switch s[i] {
			case 'h':
				size /= 2
			default:
				size = 8
			}
		}
		if i >= len(s) {
			return b.String()
		}
		if wide(spec) {
			panic(segv)
		}
		switch c := s[i]; c {
		case '%':
			b.WriteByte('%')
		case 'd', 'i':
			fmt.Fprintf(&b, spec+"d", arg().as(ctype{size: max(size, 1)}).i)
		case 'u':
			fmt.Fprintf(&b, spec+"d", uint64(arg().as(ctype{size: max(size, 1), uns: true}).i))
		case 'x', 'X', 'o':
			fmt.Fprintf(&b, spec+string(c), uint64(arg().as(ctype{size: max(size, 1), uns: true}).i))
		case 'c':
			fmt.Fprintf(&b, strings.ReplaceAll(spec, "0", "")+"s", string([]byte{byte(arg().i)}))
		case 's':
			if v := arg(); v.m == nil && v.i == 0 {
				b.WriteString("(null)")
			} else {
				fmt.Fprintf(&b, spec+"s", v.str())
			}
		case 'p':
			if v := arg(); v.m == nil {
				b.WriteString("(nil)")
			} else {
				fmt.Fprintf(&b, "0x7ffd%08x", (f.PID*2654435761+int(v.i)*8)&0xffffffff)
			}
		case 'f', 'F', 'e', 'E', 'g', 'G':
			if v := arg().float(); c|0x20 == 'g' && !strings.Contains(spec, ".") {
				fmt.Fprintf(&b, spec+".6"+string(c), v)
			} else {
				fmt.Fprintf(&b, spec+string(c), v)
			}
		default:
			b.WriteString("%" + string(c))
		}
	}
	return b.String()
}

// wide tells whether a field is wider than anybody prints.
func wide(spec string) bool {
	n := 0
	for i := range len(spec) {
		if n = n*10 + int(spec[i]-'0'); spec[i] < '0' || spec[i] > '9' {
			n = 0
		}
		if n > 4096 {
			return true
		}
	}
	return false
}

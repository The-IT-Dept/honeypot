package cc

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
)

// native is a function that programs find in a library of the system. fixed is after how many arguments the rest is in
// memory, or -1; lib is the -l that it needs.
type native struct {
	name  string
	fixed int
	lib   string
	f     func(t *thread, a []int64) int64
}

var (
	natives  []native
	nativeAt = map[string]int{}
)

func def(name string, f func(t *thread, a []int64) int64) { defs(name, -1, "", f) }

func defs(name string, fixed int, lib string, f func(t *thread, a []int64) int64) {
	for _, n := range strings.Fields(name) {
		nativeAt[n] = len(natives)
		natives = append(natives, native{n, fixed, lib, f})
	}
}

func b2(b bool) int64 { return flag(b) }

func ptr(v int64) uint64 { return uint64(v) }

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// compare is strcmp and its like, up to most bytes.
func (m *memory) compare(a, b, most uint64, fold, text bool) int64 {
	for most > 0 {
		x := m.slab(a, most)
		y := m.slab(b, uint64(len(x)))
		x = x[:len(y)]
		m.work(len(y))
		if !text && bytes.Equal(x, y) {
			a, b, most = a+uint64(len(y)), b+uint64(len(y)), most-uint64(len(y))
			continue
		}
		for i, c := range x {
			d := y[i]
			if fold {
				c, d = lower(c), lower(d)
			}
			if c != d {
				return int64(c) - int64(d)
			}
			if text && c == 0 {
				return 0
			}
		}
		a, b, most = a+uint64(len(y)), b+uint64(len(y)), most-uint64(len(y))
	}
	return 0
}

func (m *memory) byte(a uint64) byte {
	if p := m.look(a); p != nil {
		return p[a&(pageSize-1)]
	}
	return byte(m.load(a, 1))
}

const all = 1 << 62

func init() {
	def("strlen", func(t *thread, a []int64) int64 { return int64(t.m.length(ptr(a[0]), all)) })
	def("strnlen", func(t *thread, a []int64) int64 { return int64(t.m.length(ptr(a[0]), ptr(a[1]))) })
	move := func(t *thread, a []int64) int64 {
		possible(a[2])
		t.m.copy(ptr(a[0]), ptr(a[1]), ptr(a[2]))
		return a[0]
	}
	def("memcpy memmove", move)
	def("mempcpy", func(t *thread, a []int64) int64 { return move(t, a) + a[2] })
	def("bcopy", func(t *thread, a []int64) int64 { t.m.copy(ptr(a[1]), ptr(a[0]), ptr(a[2])); return 0 })
	def("memset explicit_memset", func(t *thread, a []int64) int64 {
		possible(a[2])
		t.m.fill(ptr(a[0]), ptr(a[2]), byte(a[1]))
		return a[0]
	})
	def("bzero explicit_bzero", func(t *thread, a []int64) int64 { t.m.fill(ptr(a[0]), ptr(a[1]), 0); return 0 })
	def("memcmp bcmp", func(t *thread, a []int64) int64 {
		possible(a[2])
		return t.m.compare(ptr(a[0]), ptr(a[1]), ptr(a[2]), false, false)
	})
	def("strcmp strcoll", func(t *thread, a []int64) int64 { return t.m.compare(ptr(a[0]), ptr(a[1]), all, false, true) })
	def("strncmp", func(t *thread, a []int64) int64 {
		return t.m.compare(ptr(a[0]), ptr(a[1]), ptr(a[2]), false, true)
	})
	def("strcasecmp", func(t *thread, a []int64) int64 { return t.m.compare(ptr(a[0]), ptr(a[1]), all, true, true) })
	def("strncasecmp", func(t *thread, a []int64) int64 {
		return t.m.compare(ptr(a[0]), ptr(a[1]), ptr(a[2]), true, true)
	})
	def("strcpy", func(t *thread, a []int64) int64 {
		t.m.copy(ptr(a[0]), ptr(a[1]), t.m.length(ptr(a[1]), all)+1)
		return a[0]
	})
	def("stpcpy", func(t *thread, a []int64) int64 {
		n := t.m.length(ptr(a[1]), all)
		t.m.copy(ptr(a[0]), ptr(a[1]), n+1)
		return a[0] + int64(n)
	})
	def("strncpy", func(t *thread, a []int64) int64 {
		n := t.m.length(ptr(a[1]), ptr(a[2]))
		t.m.copy(ptr(a[0]), ptr(a[1]), n)
		t.m.fill(ptr(a[0])+n, ptr(a[2])-n, 0)
		return a[0]
	})
	def("strlcpy", func(t *thread, a []int64) int64 {
		n := t.m.length(ptr(a[1]), all)
		if a[2] > 0 {
			k := min(n, ptr(a[2])-1)
			t.m.copy(ptr(a[0]), ptr(a[1]), k)
			t.m.store(ptr(a[0])+k, 1, 0)
		}
		return int64(n)
	})
	def("strlcat", func(t *thread, a []int64) int64 {
		n, d := t.m.length(ptr(a[1]), all), t.m.length(ptr(a[0]), ptr(a[2]))
		if d < ptr(a[2]) {
			k := min(n, ptr(a[2])-d-1)
			t.m.copy(ptr(a[0])+d, ptr(a[1]), k)
			t.m.store(ptr(a[0])+d+k, 1, 0)
		}
		return int64(n + d)
	})
	def("strcat", func(t *thread, a []int64) int64 {
		t.m.copy(ptr(a[0])+t.m.length(ptr(a[0]), all), ptr(a[1]), t.m.length(ptr(a[1]), all)+1)
		return a[0]
	})
	def("strncat", func(t *thread, a []int64) int64 {
		at, n := ptr(a[0])+t.m.length(ptr(a[0]), all), t.m.length(ptr(a[1]), ptr(a[2]))
		t.m.copy(at, ptr(a[1]), n)
		t.m.store(at+n, 1, 0)
		return a[0]
	})
	find := func(t *thread, at uint64, n uint64, c byte) int64 {
		r := int64(0)
		t.m.each(at, n, false, func(b []byte) bool {
			if i := bytes.IndexByte(b, c); i >= 0 {
				r = int64(at) + int64(i)
				return false
			}
			at += uint64(len(b))
			return true
		})
		return r
	}
	def("memchr", func(t *thread, a []int64) int64 { return find(t, ptr(a[0]), ptr(a[2]), byte(a[1])) })
	def("rawmemchr", func(t *thread, a []int64) int64 { return find(t, ptr(a[0]), all, byte(a[1])) })
	def("memrchr", func(t *thread, a []int64) int64 {
		at, _ := t.m.lastOf(ptr(a[0]), ptr(a[2]), byte(a[1]))
		return int64(at)
	})
	def("strchr index", func(t *thread, a []int64) int64 {
		return find(t, ptr(a[0]), t.m.length(ptr(a[0]), all)+1, byte(a[1]))
	})
	def("strchrnul", func(t *thread, a []int64) int64 {
		n := t.m.length(ptr(a[0]), all)
		if r := find(t, ptr(a[0]), n+1, byte(a[1])); r != 0 {
			return r
		}
		return a[0] + int64(n)
	})
	def("strrchr rindex", func(t *thread, a []int64) int64 {
		at, _ := t.m.lastOf(ptr(a[0]), t.m.length(ptr(a[0]), all)+1, byte(a[1]))
		return int64(at)
	})
	def("strstr", func(t *thread, a []int64) int64 {
		at, _ := t.m.find(ptr(a[0]), t.m.length(ptr(a[0]), all), ptr(a[1]), t.m.length(ptr(a[1]), all), false)
		return int64(at)
	})
	def("strcasestr", func(t *thread, a []int64) int64 {
		at, _ := t.m.find(ptr(a[0]), t.m.length(ptr(a[0]), all), ptr(a[1]), t.m.length(ptr(a[1]), all), true)
		return int64(at)
	})
	def("memmem", func(t *thread, a []int64) int64 {
		at, _ := t.m.find(ptr(a[0]), ptr(a[1]), ptr(a[2]), ptr(a[3]), false)
		return int64(at)
	})
	span := func(in bool) func(t *thread, a []int64) int64 {
		return func(t *thread, a []int64) int64 {
			set := t.m.table(ptr(a[1]))
			set[0] = !in // the end is not of them
			n := int64(0)
			t.m.each(ptr(a[0]), all, false, func(b []byte) bool {
				for _, c := range b {
					if set[c] != in {
						return false
					}
					n++
				}
				return true
			})
			return n
		}
	}
	def("strspn", span(true))
	def("strcspn", span(false))
	def("strpbrk", func(t *thread, a []int64) int64 {
		n := span(false)(t, a)
		if t.m.byte(ptr(a[0]+n)) == 0 {
			return 0
		}
		return a[0] + n
	})
	def("strdup", func(t *thread, a []int64) int64 {
		n := t.m.length(ptr(a[0]), all) + 1
		p := t.m.alloc(n)
		t.m.copy(p, ptr(a[0]), n)
		return int64(p)
	})
	def("strndup", func(t *thread, a []int64) int64 {
		n := t.m.length(ptr(a[0]), ptr(a[1]))
		p := t.m.alloc(n + 1)
		t.m.copy(p, ptr(a[0]), n)
		t.m.store(p+n, 1, 0)
		return int64(p)
	})
	def("strerror strerror_l", func(t *thread, a []int64) int64 { return t.keep("strerror", errorText(a[0])) })
	def("strerror_r __xpg_strerror_r", func(t *thread, a []int64) int64 {
		s := errorText(a[1])
		if len(s) >= int(a[2]) {
			s = s[:max(0, a[2]-1)]
		}
		t.m.puts(ptr(a[0]), s)
		return a[0]
	})
	def("strsignal", func(t *thread, a []int64) int64 { return t.keep("strsignal", signalText(a[0])) })
	is := func(name string, f func(c byte) bool) {
		def(name, func(_ *thread, a []int64) int64 { return b2(a[0] >= 0 && a[0] < 256 && f(byte(a[0]))) })
	}
	lo := func(c byte) bool { return c >= 'a' && c <= 'z' }
	hi := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	is("isalpha", func(c byte) bool { return lo(c) || hi(c) })
	is("isdigit", digit)
	is("isalnum", func(c byte) bool { return lo(c) || hi(c) || digit(c) })
	is("isupper", hi)
	is("islower", lo)
	is("isspace", func(c byte) bool { return c == ' ' || c >= 9 && c <= 13 })
	is("isblank", func(c byte) bool { return c == ' ' || c == 9 })
	is("isprint", func(c byte) bool { return c >= 32 && c < 127 })
	is("isgraph", func(c byte) bool { return c > 32 && c < 127 })
	is("iscntrl", func(c byte) bool { return c < 32 || c == 127 })
	is("ispunct", func(c byte) bool { return c > 32 && c < 127 && !lo(c) && !hi(c) && !digit(c) })
	is("isxdigit", func(c byte) bool { return digit(c) || lower(c) >= 'a' && lower(c) <= 'f' })
	is("isascii", func(c byte) bool { return c < 128 })
	def("toupper", func(_ *thread, a []int64) int64 {
		if a[0] >= 'a' && a[0] <= 'z' {
			return a[0] - 32
		}
		return a[0]
	})
	def("tolower", func(_ *thread, a []int64) int64 {
		if a[0] >= 'A' && a[0] <= 'Z' {
			return a[0] + 32
		}
		return a[0]
	})
	def("atoi", func(t *thread, a []int64) int64 { v, _ := t.integer(ptr(a[0]), 10, false); return int64(int32(v)) })
	def("atol atoll", func(t *thread, a []int64) int64 { v, _ := t.integer(ptr(a[0]), 10, false); return v })
	strto := func(name string, u bool) {
		def(name, func(t *thread, a []int64) int64 {
			v, end := t.integer(ptr(a[0]), a[2], u)
			if a[1] != 0 {
				t.m.s64(ptr(a[1]), end)
			}
			return v
		})
	}
	strto("strtol strtoll strtoimax __isoc23_strtol __isoc23_strtoll", false)
	strto("strtoul strtoull strtoumax", true)
	real1 := func(t *thread, a []int64, w uint8) int64 {
		s := string(t.m.read(ptr(a[0]), t.m.length(ptr(a[0]), 4096)))
		f, n := realAt(s)
		if a[1] != 0 {
			t.m.s64(ptr(a[1]), ptr(a[0])+uint64(n))
		}
		return single(f, w)
	}
	def("strtod strtold", func(t *thread, a []int64) int64 { return real1(t, a, 0) })
	def("strtof", func(t *thread, a []int64) int64 { return real1(t, a, 1) })
	def("atof", func(t *thread, a []int64) int64 { return real1(t, []int64{a[0], 0}, 0) })
	def("wcslen", func(t *thread, a []int64) int64 {
		n := int64(0)
		for t.m.load(ptr(a[0]+4*n), 4) != 0 {
			t.m.work(16)
			n++
		}
		return n
	})
	def("mblen", func(t *thread, a []int64) int64 { return b2(a[0] != 0 && t.m.byte(ptr(a[0])) != 0) })
	def("mbstowcs", func(t *thread, a []int64) int64 {
		n := int64(0)
		for _, r := range t.m.str(ptr(a[1])) {
			if n >= a[2] {
				return n
			}
			t.m.s32(ptr(a[0]+4*n), int64(r))
			t.m.work(64)
			n++
		}
		if n < a[2] {
			t.m.s32(ptr(a[0]+4*n), 0)
		}
		return n
	})
}

// possible ends what asks for more than the address space.
func possible(n int64) {
	if n < 0 {
		panic(fault{0})
	}
}

// keep gives a text that lasts until the next of the same kind.
func (t *thread) keep(kind, s string) int64 {
	m := t.m
	if m.kept == nil {
		m.kept = map[string]uint64{}
	}
	p := m.kept[kind]
	if n := uint64(len(s)) + 1; p == 0 || m.heap.sizes[p] < n {
		p = m.alloc(max(n, 64))
		m.kept[kind] = p
	}
	m.puts(p, s)
	return int64(p)
}

func (t *thread) integer(at uint64, base int64, u bool) (v int64, end uint64) {
	m := t.m
	start := at
	for c := m.byte(at); c == ' ' || c >= 9 && c <= 13; c = m.byte(at) {
		m.work(16)
		at++
	}
	neg := false
	if c := m.byte(at); c == '-' || c == '+' {
		neg = c == '-'
		at++
	}
	if (base == 0 || base == 16) && m.byte(at) == '0' && m.byte(at+1)|0x20 == 'x' && strings.IndexByte("0123456789abcdef", lower(m.byte(at+2))) >= 0 {
		base = 16
		at += 2
	} else if base == 0 && m.byte(at) == '0' {
		base = 8
	} else if base == 0 {
		base = 10
	}
	n, some, large := uint64(0), false, false
	for {
		c := lower(m.byte(at))
		d := int64(99)
		if digit(c) {
			d = int64(c - '0')
		} else if c >= 'a' && c <= 'z' {
			d = int64(c-'a') + 10
		}
		if d >= base {
			break
		}
		if n > (math.MaxUint64-uint64(d))/uint64(base) {
			large = true
		}
		n = n*uint64(base) + uint64(d)
		some = true
		m.work(16)
		at++
	}
	if !some {
		return 0, start
	}
	if u {
		if large {
			t.fail(syscall.ERANGE)
			return -1, at
		}
	} else if large || !neg && n > math.MaxInt64 || neg && n > 1<<63 {
		t.fail(syscall.ERANGE)
		return pick[int64](neg, math.MinInt64, math.MaxInt64), at
	}
	if neg {
		return -int64(n), at
	}
	return int64(n), at
}

// realAt reads a number at the start of s, and says how much of it that was.
func realAt(s string) (float64, int) {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] >= 9 && s[i] <= 13) {
		i++
	}
	j := i
	if j < len(s) && (s[j] == '-' || s[j] == '+') {
		j++
	}
	low := strings.ToLower(s[j:min(len(s), j+8)])
	for _, w := range []string{"infinity", "inf", "nan"} {
		if strings.HasPrefix(low, w) {
			f, _ := strconv.ParseFloat(s[i:j]+w[:3], 64)
			return f, j + len(w)
		}
	}
	hex := strings.HasPrefix(low, "0x")
	digits := func() bool {
		some := false
		for ; j < len(s) && (digit(s[j]) || hex && lower(s[j]) >= 'a' && lower(s[j]) <= 'f'); j++ {
			some = true
		}
		return some
	}
	if hex {
		j += 2
	}
	some := digits()
	if j < len(s) && s[j] == '.' {
		j++
		some = digits() || some
	}
	if !some {
		return 0, 0
	}
	e := false
	if k := j; j < len(s) && (!hex && lower(s[j]) == 'e' || hex && lower(s[j]) == 'p') {
		if j++; j < len(s) && (s[j] == '-' || s[j] == '+') {
			j++
		}
		n := j
		for j < len(s) && digit(s[j]) {
			j++
		}
		if e = j > n; !e {
			j = k
		}
	}
	w := s[i:j]
	if hex && !e {
		w += "p0"
	}
	f, _ := strconv.ParseFloat(w, 64)
	return f, j
}

// format is what printf prints of the text at p. args is where the values are. It is for the rest of the call.
func (t *thread) format(p int64, args uint64) []byte {
	m := t.m
	f := m.str(ptr(p))
	out := m.build()
	next := func() int64 {
		v := m.l64(args)
		args += 8
		return int64(v)
	}
	first := args
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			j := strings.IndexByte(f[i:], '%')
			if j < 0 {
				j = len(f) - i
			}
			out.add(f[i : i+j])
			i += j - 1
			continue
		}
		if i++; i >= len(f) {
			break
		}
		m.work(256)
		start := i
		n := 0
		for n = i; n < len(f) && digit(f[n]); n++ {
		}
		if n < len(f) && f[n] == '$' && n > i {
			k, _ := strconv.Atoi(f[i:min(n, i+20)])
			args = first + uint64(8*(min(k, 100)-1))
			i = n + 1
		}
		var left, plus, blank, alt, zero, comma bool
	flags:
		for ; i < len(f); i++ {
			switch f[i] {
			case '-':
				left = true
			case '+':
				plus = true
			case ' ':
				blank = true
			case '#':
				alt = true
			case '0':
				zero = true
			case '\'':
				comma = true
			default:
				break flags
			}
		}
		number := func() int {
			if i < len(f) && f[i] == '*' {
				i++
				return int(int32(next()))
			}
			v := 0
			for ; i < len(f) && digit(f[i]); i++ {
				v = min(v*10+int(f[i]-'0'), 1<<30)
			}
			return v
		}
		width, prec := number(), -1
		if width < 0 {
			left, width = true, -width
		}
		if i < len(f) && f[i] == '.' {
			i++
			prec = number()
		}
		if width > maxPrint || prec > maxPrint {
			panic(outOfMemory{})
		}
		from := i
		for i < len(f) && strings.IndexByte("hlLqjzt", f[i]) >= 0 {
			i++
		}
		if i >= len(f) {
			out.add(f[start-1:])
			break
		}
		var c printed
		size := f[from:i]
		numeral := false
		switch k := f[i]; k {
		case '%':
			out.byte('%')
			continue
		case 'd', 'i', 'u', 'x', 'X', 'o', 'b':
			v := next()
			u := k != 'd' && k != 'i'
			switch size {
			case "":
				v = pick(u, int64(uint32(v)), int64(int32(v)))
			case "h":
				v = pick(u, int64(uint16(v)), int64(int16(v)))
			case "hh":
				v = pick(u, int64(uint8(v)), int64(int8(v)))
			}
			switch {
			case u:
				c.s = strconv.FormatUint(uint64(v), map[byte]int{'u': 10, 'x': 16, 'X': 16, 'o': 8, 'b': 2}[k])
				if k == 'X' {
					c.s = strings.ToUpper(c.s)
				}
			case v < 0:
				c.s, c.sign = strconv.FormatUint(uint64(-v), 10), "-"
			default:
				c.s = strconv.FormatInt(v, 10)
				if plus {
					c.sign = "+"
				} else if blank {
					c.sign = " "
				}
			}
			if v == 0 && prec == 0 {
				c.s = ""
			}
			if comma && k != 'x' {
				_ = comma
			}
			c.zeros = max(0, prec-len(c.s))
			if alt && v != 0 && (k == 'x' || k == 'X' || k == 'b') {
				c.sign = "0" + string(k)
			} else if alt && k == 'o' && c.zeros == 0 && !strings.HasPrefix(c.s, "0") {
				c.zeros = 1
			}
			numeral = prec < 0
		case 'c':
			v := next()
			if c.s = string([]byte{byte(v)}); size == "l" {
				c.s = string(utf8.AppendRune(nil, rune(v)))
			}
		case 's', 'S':
			p := ptr(next())
			switch {
			case p == 0:
				if c.s = "(null)"; prec >= 0 && prec < 6 {
					c.s = ""
				}
			case size == "l" || k == 'S':
				c.s = m.wide(p, prec)
			case prec >= 0:
				c.p, c.n = p, m.length(p, uint64(prec))
			default:
				c.p, c.n = p, m.length(p, all)
			}
		case 'p':
			if v := next(); v == 0 {
				c.s = "(nil)"
			} else {
				c.s = "0x" + strconv.FormatUint(uint64(v), 16)
			}
		case 'f', 'F', 'e', 'E', 'g', 'G', 'a', 'A':
			v := real(next())
			c.s, c.more, c.end = realText(v, k, prec, alt)
			if strings.HasPrefix(c.s, "-") {
				c.s, c.sign = c.s[1:], "-"
			} else if plus {
				c.sign = "+"
			} else if blank {
				c.sign = " "
			}
			numeral = !math.IsInf(v, 0) && !math.IsNaN(v)
		case 'n':
			p := ptr(next())
			m.store(p, map[string]uint64{"": 4, "h": 2, "hh": 1}[size]+pick[uint64](strings.Contains(size, "l"), 8, 0), uint64(len(out.b)))
			continue
		case 'm':
			c.s = errorText(m.l32(t.errno))
		default:
			out.add(f[start-1 : i+1])
			continue
		}
		out.convert(&c, width, left, zero && numeral)
	}
	return out.b
}

const maxPrint = 16 << 20

// realText is a number as printf writes it, in three parts: the second is how many zeros.
func realText(v float64, c byte, prec int, alt bool) (s string, zeros int, end string) {
	up := c < 'a'
	c |= 0x20
	if math.IsNaN(v) || math.IsInf(v, 0) {
		s = "inf"
		if math.IsNaN(v) {
			s = "nan"
		}
		if math.Signbit(v) {
			s = "-" + s
		}
		if up {
			s = strings.ToUpper(s)
		}
		return s, 0, ""
	}
	if prec > maxDigits { // the rest is zeros
		if zeros, prec = prec-maxDigits, maxDigits; c == 'g' && !alt {
			zeros = 0
		}
	}
	switch c {
	case 'a':
		s = strconv.FormatFloat(v, 'x', prec, 64)
		if i := strings.IndexByte(s, 'p'); i >= 0 && len(s) == i+4 && s[i+2] == '0' {
			s = s[:i+2] + s[i+3:]
		}
	case 'g':
		if prec < 0 {
			prec = 6
		} else if prec == 0 {
			prec = 1
		}
		e := strconv.FormatFloat(v, 'e', prec-1, 64)
		x, _ := strconv.Atoi(e[strings.IndexByte(e, 'e')+1:])
		if x < -4 || x >= prec {
			i := strings.IndexByte(e, 'e')
			if s = e[:i]; !alt && strings.Contains(s, ".") {
				s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
			}
			s += e[i:]
		} else if s = strconv.FormatFloat(v, 'f', prec-1-x, 64); !alt && strings.Contains(s, ".") {
			s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
		}
	default:
		if prec < 0 {
			prec = 6
		}
		if s = strconv.FormatFloat(v, c, prec, 64); alt && prec == 0 {
			s += "."
		}
	}
	if up {
		s = strings.ToUpper(s)
	}
	if i := strings.IndexAny(s, pick(c == 'a', "pP", "eE")); zeros > 0 && i > 0 {
		s, end = s[:i], s[i:]
	}
	return s, zeros, end
}

// maxDigits is more than any number has.
const maxDigits = 1100

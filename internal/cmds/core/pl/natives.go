package pl

import (
	"compress/gzip"
	"compress/zlib"
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // it is a program's
	"crypto/sha1" //nolint:gosec // as above
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	digest "hash"
	"io"
	"io/fs"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

func math1(f func(x float64) float64) native {
	return func(in *Interp, a []any, _ byte) any { return whole(f(in.float(arg(a, 0)))) }
}

func say1(f func(in *Interp, s string) any) native {
	return func(in *Interp, a []any, _ byte) any { return f(in, in.str(arg(a, 0))) }
}

// core is one of Perl's functions under the name that POSIX has for it.
func core(name string) native {
	return func(in *Interp, a []any, want byte) any {
		if len(a) == 0 && strings.HasPrefix(builtins[name].spec, "_") {
			a = []any{in.get(in.glob("main::_").scalar())}
		}
		return builtins[name].f(in, builtins[name].filled(a), want)
	}
}

// digests are those of Digest::MD5 and Digest::SHA, each as bytes, hex and base64.
func digests(to map[string]native, name string, sum func() digest.Hash, keyed bool) {
	total := func(in *Interp, h digest.Hash, l []any) []byte {
		for _, v := range l {
			s := in.str(v)
			in.step(len(s) / 64)
			_, _ = io.WriteString(h, s)
		}
		return h.Sum(nil)
	}
	for end, f := range map[string]func([]byte) any{"": func(b []byte) any { return string(b) }, "_hex": func(b []byte) any { return hex.EncodeToString(b) }, "_base64": func(b []byte) any { return base64.RawStdEncoding.EncodeToString(b) }} {
		to[name+end] = func(in *Interp, a []any, _ byte) any { return f(total(in, sum(), a)) }
		if keyed {
			to["hmac_"+name+end] = func(in *Interp, a []any, _ byte) any {
				key := ""
				if len(a) > 0 {
					key, a = in.str(a[len(a)-1]), a[:len(a)-1]
				}
				in.sized(len(key))
				return f(total(in, hmac.New(sum, []byte(key)), a))
			}
		}
	}
}

// strftime is that of the C library, in the locale C.
func (in *Interp) strftime(f string, t time.Time) string {
	b := in.build()
	in.timeTo(b, f, t, 0)
	return in.built(b)
}

type sink interface {
	WriteString(s string) (int, error)
	WriteByte(c byte) error
}

func (in *Interp) timeTo(b sink, f string, t time.Time, depth int) {
	two := func(n int, pad byte) string {
		s := strconv.Itoa(n)
		if n < 10 {
			return string([]byte{pad}) + s
		}
		return s
	}
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 >= len(f) {
			_ = b.WriteByte(f[i])
			continue
		}
		i++
		in.step(1)
		pad := byte('0')
		if (f[i] == '-' || f[i] == '_' || f[i] == 'E' || f[i] == 'O') && i+1 < len(f) {
			if f[i] == '_' {
				pad = ' '
			}
			i++
		}
		more := func(s string) {
			if depth < 2 {
				in.timeTo(b, s, t, depth+1)
			}
		}
		year, week := t.ISOWeek()
		h12 := (t.Hour()+11)%12 + 1
		s := ""
		switch f[i] {
		case 'Y':
			s = strconv.Itoa(t.Year())
		case 'C':
			s = two(t.Year()/100, '0')
		case 'y':
			s = two(t.Year()%100, '0')
		case 'm':
			s = two(int(t.Month()), pad)
		case 'd':
			s = two(t.Day(), pad)
		case 'e':
			s = two(t.Day(), ' ')
		case 'H':
			s = two(t.Hour(), pad)
		case 'k':
			s = two(t.Hour(), ' ')
		case 'I':
			s = two(h12, pad)
		case 'l':
			s = two(h12, ' ')
		case 'M':
			s = two(t.Minute(), pad)
		case 'S':
			s = two(t.Second(), pad)
		case 'p':
			s = t.Format("PM")
		case 'P':
			s = t.Format("pm")
		case 'a':
			s = t.Format("Mon")
		case 'A':
			s = t.Format("Monday")
		case 'b', 'h':
			s = t.Format("Jan")
		case 'B':
			s = t.Format("January")
		case 'j':
			s = t.Format("002")
		case 'u':
			s = strconv.Itoa((int(t.Weekday())+6)%7 + 1)
		case 'w':
			s = strconv.Itoa(int(t.Weekday()))
		case 'U':
			s = two((t.YearDay()+6-int(t.Weekday()))/7, '0')
		case 'W':
			s = two((t.YearDay()+6-(int(t.Weekday())+6)%7)/7, '0')
		case 'V':
			s = two(week, '0')
		case 'G':
			s = strconv.Itoa(year)
		case 'g':
			s = two(year%100, '0')
		case 's':
			s = strconv.FormatInt(t.Unix(), 10)
		case 'z':
			s = t.Format("-0700")
		case 'Z':
			s = t.Format("MST")
		case 'n':
			s = "\n"
		case 't':
			s = "\t"
		case '%':
			s = "%"
		case 'T', 'X':
			more("%H:%M:%S")
		case 'D', 'x':
			more("%m/%d/%y")
		case 'F':
			more("%Y-%m-%d")
		case 'R':
			more("%H:%M")
		case 'r':
			more("%I:%M:%S %p")
		case 'c':
			more("%a %b %e %H:%M:%S %Y")
		default:
			s = f[i-1 : i+1]
		}
		_, _ = b.WriteString(s)
	}
}

// strptime reads a time as a format has it.
func (in *Interp) strptime(s, f string) (t time.Time, ok bool) {
	y, mo, d, h, mi, sec := 1970, 1, 1, 0, 0, 0
	pm, off, zoned, yday := -1, 0, false, 0
	num := func(most int) int {
		s = strings.TrimLeft(s, " ")
		i := 0
		for i < len(s) && i < most && digit(s[i]) {
			i++
		}
		n, err := strconv.Atoi(s[:i])
		if err != nil {
			ok = false
			return 0
		}
		s = s[i:]
		return n
	}
	names := func(l ...string) int {
		for i, x := range l {
			for _, k := range []int{len(x), 3} {
				if k <= len(x) && len(s) >= k && strings.EqualFold(s[:k], x[:k]) {
					s = s[k:]
					return i
				}
			}
		}
		ok = false
		return 0
	}
	ok = true
	f = strings.NewReplacer("%T", "%H:%M:%S", "%D", "%m/%d/%y", "%F", "%Y-%m-%d", "%R", "%H:%M", "%r", "%I:%M:%S %p", "%c", "%a %b %e %H:%M:%S %Y").Replace(f[:min(len(f), 1024)])
	for i := 0; i < len(f) && ok; i++ {
		switch {
		case f[i] == ' ':
			s = strings.TrimLeft(s, " \t\n")
		case f[i] != '%' || i+1 == len(f):
			if s == "" || s[0] != f[i] {
				return t, false
			}
			s = s[1:]
		default:
			i++
			switch f[i] {
			case 'Y':
				y = num(4)
			case 'y':
				if y = num(2); y < 69 {
					y += 2000
				} else {
					y += 1900
				}
			case 'm':
				mo = num(2)
			case 'd', 'e':
				d = num(2)
			case 'H', 'k':
				h = num(2)
			case 'I', 'l':
				h = num(2) % 12
			case 'M':
				mi = num(2)
			case 'S':
				sec = num(2)
			case 'j':
				yday = num(3)
			case 'p', 'P':
				pm = names("AM ", "PM ") // two letters each, see names
				if !ok && len(s) >= 2 {
					ok = strings.EqualFold(s[:2], "am") || strings.EqualFold(s[:2], "pm")
					pm = map[bool]int{true: 1, false: 0}[s[0]|0x20 == 'p']
					s = s[2:]
				}
			case 'b', 'B', 'h':
				mo = 1 + names("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")
			case 'a', 'A':
				names("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")
			case 's':
				return time.Unix(int64(num(12)), 0).UTC(), ok
			case 'z':
				if len(s) < 5 {
					return t, false
				}
				neg := s[0] == '-'
				s = s[1:]
				a := num(2)
				s = strings.TrimPrefix(s, ":")
				if off = a*3600 + num(2)*60; neg {
					off = -off
				}
				zoned = true
			case 'Z':
				s = strings.TrimLeft(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
			case 'n', 't':
				s = strings.TrimLeft(s, " \t\n")
			case '%':
				s = strings.TrimPrefix(s, "%")
			}
		}
	}
	if pm == 1 {
		h += 12
	}
	if yday > 0 {
		mo, d = 1, yday
	}
	if !ok || mo < 1 || mo > 12 || d < 1 || yday == 0 && d > 31 || h > 24 || mi > 59 || sec > 61 {
		return t, false
	}
	t = time.Date(y, time.Month(mo), d, h, mi, sec, 0, time.UTC)
	if zoned {
		t = t.Add(-time.Duration(off) * time.Second)
	}
	return t, true
}

// moments are the nine numbers of localtime as a time, from number i on.
func (in *Interp) fields(a []any, i int, at *time.Location) time.Time {
	n := func(k int) int { return int(max(-1<<31, min(in.int(arg(a, i+k)), 1<<31))) }
	return time.Date(n(5)+1900, time.Month(n(4)+1), n(3), n(2), n(1), n(0), 0, at)
}

func (in *Interp) zone() *time.Location { return in.Now().Location() }

func same(ints map[string]int64) map[string]any {
	m := map[string]any{}
	for k, v := range ints {
		m[k] = v
	}
	return m
}

func (in *Interp) clock() float64 {
	t := in.Now()
	return float64(t.Unix()) + float64(t.Nanosecond()/1000)/1e6
}

func (in *Interp) seconds(v any) time.Duration {
	return time.Duration(max(0, min(in.float(v), 1<<31)) * 1e9)
}

// utf16 is a text of UTF-8 in that encoding, or back.
func (in *Interp) utf16(s string, o binary.ByteOrder) string {
	b := in.build()
	for _, r := range s {
		var x [4]byte
		if r > 0xffff {
			r -= 0x10000
			o.PutUint16(x[:], uint16(0xd800+r>>10))      //nolint:gosec // half of it
			o.PutUint16(x[2:], uint16(0xdc00+(r&0x3ff))) //nolint:gosec // the other
			_, _ = b.Write(x[:])
			continue
		}
		o.PutUint16(x[:], uint16(r)) //nolint:gosec // it is small
		_, _ = b.Write(x[:2])
	}
	return in.built(b)
}

func (in *Interp) fromUTF16(s string, o binary.ByteOrder) string {
	b := in.build()
	for ; len(s) >= 2; s = s[2:] {
		r := rune(o.Uint16([]byte(s[:2])))
		if r >= 0xd800 && r < 0xdc00 && len(s) >= 4 {
			r = 0x10000 + (r-0xd800)<<10 + rune(o.Uint16([]byte(s[2:4]))) - 0xdc00
			s = s[2:]
		}
		_, _ = b.WriteRune(r)
	}
	return in.built(b)
}

func (in *Interp) latin1(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	b := in.build()
	for i := range len(s) {
		_, _ = b.WriteRune(rune(s[i]))
	}
	return in.built(b)
}

// connectIn is connect with a time that it may take.
func (in *Interp) connectIn(f *file, to string, limit time.Duration) bool {
	if limit <= 0 {
		return in.connect(f, to)
	}
	a, ok := unpackAddr(to)
	if !ok {
		in.errn = 22
		return false
	}
	_ = in.os.Block(f.fd, false)
	defer func() { _ = in.os.Block(f.fd, true) }()
	err := in.os.Connect(f.fd, a)
	if err == syscall.EINPROGRESS { //nolint:errorlint // those of unix are not wrapped
		_, w, e := in.poll(nil, []int{f.fd}, limit)
		if err = e; err == nil && len(w) == 0 {
			err = syscall.ETIMEDOUT
		} else if err == nil {
			err = in.os.Failed(f.fd)
		}
	}
	if in.os.Ctx.Err() != nil {
		panic(gone{130})
	}
	if err != nil {
		in.errno(err)
		return false
	}
	return true
}

// ask is what HTTP::Tiny opens instead of a connection: the Host may know what the server says, and is told in any case.
func (in *Interp) ask(a []any) any {
	method, url, host, port := in.str(arg(a, 0)), in.str(arg(a, 1)), in.str(arg(a, 2)), in.int(arg(a, 3))
	limit := in.seconds(arg(a, 4))
	head := map[string]string{}
	if h, ok := in.plain(arg(a, 5)).(*hash); ok {
		for _, e := range h.ents {
			if e.c != nil && len(head) < 64 {
				in.charge(len(e.k) + 64)
				v := in.get(e.c)
				if l, ok := v.(*arr); ok {
					v = in.join(cellsOf(l), ", ")
				}
				head[e.k] = in.str(v)
			}
		}
	}
	var x unix.Answer
	body := in.str(arg(a, 6))
	in.sized(len(body))
	local := false
	if at, err := netip.ParseAddr(host); err == nil && at.IsLoopback() || host == "localhost" {
		local = true
	}
	in.settle(true)
	in.sized(len(body))
	if in.Fetch != nil && !local {
		x = in.Fetch(in.os.Ctx, method, url, head, []byte(body))
	}
	if strings.HasPrefix(url, "https:") {
		return nil
	}
	at, ok := x.At, x.At.IsValid()
	if !ok {
		if at, ok = in.lookup(host); !ok {
			return "Could not connect to '" + host + ":" + strconv.FormatInt(port, 10) + "': " + map[bool]string{true: "Name or service not known", false: "Temporary failure in name resolution"}[in.errn == 2]
		}
	}
	fam := unix.AFInet
	if !at.Is4() {
		fam = unix.AFInet6
	}
	in.charge(260)
	g := &glob{pkg: "main"}
	if !in.socket(g, fam, 1) {
		return "Could not connect to '" + host + "': " + in.errn.text()
	}
	to := unix.Addr{AddrPort: netip.AddrPortFrom(at, uint16(max(0, min(port, 65535))))} //nolint:gosec // it fits
	if x.Serve != nil && in.os.Carry(g.io.fd, to, x) == nil {
		return g
	}
	if !in.connectIn(g.io, packAddr(to), limit) {
		why := in.errn.text()
		in.close(g.io)
		return "Could not connect to '" + host + ":" + strconv.FormatInt(port, 10) + "': " + why
	}
	return g
}

func cellsOf(a *arr) []any {
	out := make([]any, 0, 8)
	for _, c := range a.l {
		out = append(out, c)
	}
	return out
}

func init() {
	natives["MIME::Base64"] = map[string]native{
		"encode_base64": func(in *Interp, a []any, _ byte) any {
			s, end := in.str(arg(a, 0)), "\n"
			if len(a) > 1 {
				end = in.str(a[1])
			}
			b := in.build()
			for len(s) > 0 {
				n := min(57, len(s))
				_, _ = b.WriteString(base64.StdEncoding.EncodeToString([]byte(s[:n])))
				_, _ = b.WriteString(end)
				s = s[n:]
			}
			return in.built(b)
		},
		"decode_base64": say1(func(in *Interp, s string) any {
			b := in.build()
			var q uint32
			n := 0
		each:
			for i := range len(s) {
				c := s[i]
				switch {
				case c >= 'A' && c <= 'Z':
					c -= 'A'
				case c >= 'a' && c <= 'z':
					c -= 'a' - 26
				case digit(c):
					c += 52 - '0'
				case c == '+':
					c = 62
				case c == '/':
					c = 63
				case c == '=':
					break each
				default:
					continue
				}
				q = q<<6 | uint32(c)
				if n++; n == 4 {
					_, _ = b.Write([]byte{byte(q >> 16), byte(q >> 8), byte(q)})
					q, n = 0, 0
				}
			}
			switch n {
			case 2:
				_ = b.WriteByte(byte(q >> 4))
			case 3:
				_, _ = b.Write([]byte{byte(q >> 10), byte(q >> 2)})
			}
			in.step(len(s) / 32)
			return in.built(b)
		}),
	}
	md := map[string]native{}
	digests(md, "md5", md5.New, false)
	natives["Digest::MD5"] = md
	sha := map[string]native{}
	for name, f := range map[string]func() digest.Hash{"sha1": sha1.New, "sha224": sha256.New224, "sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New} {
		digests(sha, name, f, true)
	}
	natives["Digest::SHA"] = sha

	natives["Sys::Hostname"] = map[string]native{"hostname": func(in *Interp, _ []any, _ byte) any { return in.Sh.Deps.Nodename() }}
	cwd := func(in *Interp, _ []any, _ byte) any { return in.os.Getcwd() }
	real := func(in *Interp, a []any, _ byte) any {
		name := "."
		if len(a) > 0 {
			name = in.str(a[0])
		}
		i, err := in.os.FS().Stat(in.os.Path(name))
		if err != nil {
			in.errno(unix.Err(err))
			return nil
		}
		return i.Path
	}
	natives["Cwd"] = map[string]native{"cwd": cwd, "getcwd": cwd, "fastcwd": cwd, "fastgetcwd": cwd, "abs_path": real, "realpath": real, "fast_abs_path": real}

	natives["List::Util"] = map[string]native{
		"sum": func(in *Interp, a []any, _ byte) any { return in.total(a, nil) }, "sum0": func(in *Interp, a []any, _ byte) any { return in.total(a, int64(0)) },
		"product": func(in *Interp, a []any, _ byte) any {
			n := any(int64(1))
			for _, v := range a {
				n = binaries["*"](in, n, v)
			}
			return n
		},
		"max": func(in *Interp, a []any, _ byte) any {
			return in.best(a, func(x, y any) bool { return in.compare(x, y) == 1 })
		},
		"min": func(in *Interp, a []any, _ byte) any {
			return in.best(a, func(x, y any) bool { return in.compare(x, y) == -1 })
		},
		"maxstr": func(in *Interp, a []any, _ byte) any {
			return in.best(a, func(x, y any) bool { return in.str(x) > in.str(y) })
		},
		"minstr": func(in *Interp, a []any, _ byte) any {
			return in.best(a, func(x, y any) bool { return in.str(x) < in.str(y) })
		},
		"shuffle": func(in *Interp, a []any, _ byte) any {
			for i := len(a) - 1; i > 0; i-- {
				j := int(in.random() % uint64(i+1)) //nolint:gosec // it is an index
				a[i], a[j] = a[j], a[i]
			}
			return lst(a)
		},
		"uniq":    unique(func(in *Interp, v any) string { return in.str(v) }),
		"uniqstr": unique(func(in *Interp, v any) string { return in.str(v) }),
		"uniqnum": unique(func(in *Interp, v any) string { return in.str(in.num(v)) }),
		"uniqint": unique(func(in *Interp, v any) string { return in.str(in.int(v)) }),
	}
	natives["Scalar::Util"] = map[string]native{
		"blessed": func(in *Interp, a []any, _ byte) any {
			v := in.plain(arg(a, 0))
			if b := blessed(v); b != "" {
				return b
			}
			if _, ok := v.(*regex); ok {
				return "Regexp"
			}
			return nil
		},
		"reftype": func(in *Interp, a []any, _ byte) any {
			if k := kind(in.plain(arg(a, 0))); k != "" {
				return k
			}
			return nil
		},
		"looks_like_number": func(in *Interp, a []any, _ byte) any {
			switch v := in.plain(arg(a, 0)).(type) {
			case nil:
				return ""
			case string:
				_, ok := parseNum(v)
				return boolean(ok)
			default:
				return boolean(!isRef(v))
			}
		},
		"refaddr": func(in *Interp, a []any, _ byte) any {
			if v := in.plain(arg(a, 0)); isRef(v) {
				return int64(in.place(v)) //nolint:gosec // it is small
			}
			return nil
		},
		"weaken": func(*Interp, []any, byte) any { return nil }, "unweaken": func(*Interp, []any, byte) any { return nil }, "isweak": func(*Interp, []any, byte) any { return "" },
		"dualvar":  func(in *Interp, a []any, _ byte) any { return in.plain(arg(a, 1)) },
		"readonly": func(*Interp, []any, byte) any { return int64(0) }, "tainted": func(*Interp, []any, byte) any { return "" },
		"openhandle": func(in *Interp, a []any, _ byte) any {
			if g := in.handleOf(arg(a, 0), false); g != nil && g.io != nil && !g.io.closed {
				return in.plain(a[0])
			}
			return nil
		},
	}
	natives["Time::Local"] = map[string]native{
		"timegm":    func(in *Interp, a []any, _ byte) any { return in.epoch(a, time.UTC) },
		"timelocal": func(in *Interp, a []any, _ byte) any { return in.epoch(a, in.zone()) },
	}
	for _, s := range []string{"timegm", "timelocal"} {
		for _, e := range []string{"_nocheck", "_modern", "_posix"} {
			natives["Time::Local"][s+e] = natives["Time::Local"][s]
		}
	}
	nap := func(unit float64) native {
		return func(in *Interp, a []any, _ byte) any {
			d := in.sleep(in.seconds(in.float(arg(a, 0))/unit), len(a) == 0)
			return whole(math.Round(d.Seconds()*1e6) / 1e6 * unit)
		}
	}
	natives["Time::HiRes"] = map[string]native{
		"time": func(in *Interp, _ []any, _ byte) any { return in.clock() }, "sleep": nap(1), "usleep": nap(1e6), "nanosleep": nap(1e9),
		"gettimeofday": func(in *Interp, _ []any, want byte) any {
			if want != wList {
				return in.clock()
			}
			t := in.Now()
			return lst{t.Unix(), int64(t.Nanosecond() / 1000)}
		},
		"alarm": func(in *Interp, a []any, _ byte) any { return in.setAlarm(in.seconds(arg(a, 0))).Seconds() },
		"ualarm": func(in *Interp, a []any, _ byte) any {
			return in.setAlarm(in.seconds(in.float(arg(a, 0))/1e6)).Seconds() * 1e6
		},
		"clock_gettime": func(in *Interp, a []any, _ byte) any {
			if in.int(arg(a, 0)) == 1 {
				return in.Up().Seconds()
			}
			return in.clock()
		},
		"clock": func(in *Interp, _ []any, _ byte) any { return float64(in.steps) / 5e7 },
	}
	constants["Time::HiRes"] = same(map[string]int64{"CLOCK_REALTIME": 0, "CLOCK_MONOTONIC": 1})
	natives["Time::Piece"] = map[string]native{
		"_strftime": func(in *Interp, a []any, _ byte) any {
			at := time.UTC
			if in.truth(arg(a, 2)) {
				at = in.zone()
			}
			return in.strftime(in.str(arg(a, 0)), in.moment(a[min(1, len(a)):]).In(at))
		},
		"_strptime": func(in *Interp, a []any, _ byte) any {
			t, ok := in.strptime(in.str(arg(a, 0)), in.str(arg(a, 1)))
			if !ok {
				in.die("Error parsing time")
			}
			return t.Unix()
		},
		"_offset": func(in *Interp, a []any, _ byte) any { _, n := in.moment(a).In(in.zone()).Zone(); return int64(n) },
		"_parts": func(in *Interp, a []any, _ byte) any {
			at := time.UTC
			if in.truth(arg(a, 1)) {
				at = in.zone()
			}
			return in.broken2(in.moment(a).In(at), wList)
		},
	}
	utf := func(in *Interp, a []any, _ byte) any { return in.latin1(in.str(arg(a, 0))) }
	code := func(back bool) native {
		return func(in *Interp, a []any, _ byte) any {
			name, s := strings.ToLower(in.str(arg(a, 0))[:min(20, len(in.str(arg(a, 0))))]), in.str(arg(a, 1))
			switch strings.ReplaceAll(name, "_", "-") {
			case "utf-8", "utf8", "utf-8-strict", "ascii", "us-ascii":
				if back {
					return s
				}
				return in.latin1(s)
			case "utf-16le", "ucs-2le":
				if back {
					return in.fromUTF16(s, binary.LittleEndian)
				}
				return in.utf16(s, binary.LittleEndian)
			case "utf-16be", "ucs-2be", "utf-16":
				if back {
					return in.fromUTF16(s, binary.BigEndian)
				}
				return in.utf16(s, binary.BigEndian)
			case "iso-8859-1", "latin1", "latin-1", "cp1252":
				if back {
					return in.latin1(s)
				}
				b := in.build()
				for _, r := range s {
					if r > 255 {
						r = '?'
					}
					_ = b.WriteByte(byte(r))
				}
				return in.built(b)
			}
			in.die("Unknown encoding '" + in.str(arg(a, 0)) + "'")
			return nil
		}
	}
	natives["Encode"] = map[string]native{
		"encode": code(false), "decode": code(true), "encode_utf8": utf, "is_utf8": func(*Interp, []any, byte) any { return "" },
		"decode_utf8": func(in *Interp, a []any, _ byte) any { return in.plain(arg(a, 0)) },
	}
	natives["utf8"] = map[string]native{
		"encode": func(in *Interp, a []any, _ byte) any {
			if c, ok := arg(a, 0).(*cell); ok {
				in.set(c, in.latin1(in.str(c)))
			}
			return lst{}
		},
		"decode": func(in *Interp, a []any, _ byte) any { return boolean(utf8.ValidString(in.str(arg(a, 0)))) }, "is_utf8": func(*Interp, []any, byte) any { return "" },
		"upgrade": func(in *Interp, a []any, _ byte) any { return int64(len(in.str(arg(a, 0)))) }, "downgrade": func(*Interp, []any, byte) any { return int64(1) },
		"valid": func(*Interp, []any, byte) any { return int64(1) },
	}
	natives["Internals"] = map[string]native{
		"SvREADONLY": func(*Interp, []any, byte) any { return "" },
		"known": func(in *Interp, a []any, _ byte) any { // for strict
			for _, v := range a[min(1, len(a)):] {
				if s := in.str(v); len(s) > 1 {
					in.export(in.str(a[0]), s[:1], s[1:])
				}
			}
			return lst{}
		},
	}
	natives["Carp"] = map[string]native{"_args": func(in *Interp, a []any, _ byte) any {
		n := int(in.int(arg(a, 0))) + 1
		if i := len(in.frames) - n; i > 0 && i < len(in.frames) && in.frames[i].args != nil {
			l := make(lst, 0, 8)
			for _, c := range in.frames[i].args.l {
				in.charge(16)
				v := in.plain(c)
				switch s := v.(type) {
				case nil:
					v = "undef"
				case string:
					if _, all := parseNum(s); !all {
						v = "\"" + s[:min(len(s), 64)] + "\""
					}
				}
				if l = append(l, v); len(l) == 8 {
					break
				}
			}
			return l
		}
		return lst{}
	}}
	natives["Compress::Zlib"] = map[string]native{
		"_deflate": func(in *Interp, a []any, _ byte) any {
			b := in.build()
			var w io.WriteCloser = zlib.NewWriter(b)
			if in.truth(arg(a, 1)) {
				w = gzip.NewWriter(b)
			}
			s := in.str(arg(a, 0))
			in.step(len(s) / 8)
			_, _ = io.WriteString(w, s)
			_ = w.Close()
			return in.built(b)
		},
		"_inflate": func(in *Interp, a []any, _ byte) any {
			var r io.Reader
			var err error
			if s := strings.NewReader(in.str(arg(a, 0))); in.truth(arg(a, 1)) {
				r, err = gzip.NewReader(s)
			} else {
				r, err = zlib.NewReader(s)
			}
			if err != nil {
				return nil
			}
			b := in.build()
			var part [4096]byte
			for {
				n, err := r.Read(part[:])
				in.step(n / 16)
				_, _ = b.Write(part[:n])
				if errors.Is(err, io.EOF) {
					return in.built(b)
				} else if err != nil {
					return nil
				}
			}
		},
	}
	natives["version"] = map[string]native{
		"parse": func(in *Interp, a []any, _ byte) any { return in.str(arg(a, 1)) },
		"new":   func(in *Interp, a []any, _ byte) any { return in.str(arg(a, 1)) },
	}
	natives["Regexp"] = map[string]native{}
	natives["PerlIO"] = map[string]native{"get_layers": func(*Interp, []any, byte) any { return lst{"unix", "perlio"} }}
	natives["Symbol"] = map[string]native{
		"gensym": func(in *Interp, _ []any, _ byte) any {
			in.charge(260)
			in.syms++
			return &glob{pkg: "Symbol", name: "GEN" + strconv.Itoa(in.syms-1)}
		},
		"qualify": func(in *Interp, a []any, _ byte) any {
			s := in.str(arg(a, 0))
			pkg := in.f.pkg
			if len(a) > 1 {
				pkg = in.str(a[1])
			}
			return qualify(s, pkg)
		},
		"qualify_to_ref": func(in *Interp, a []any, _ byte) any {
			if g, ok := in.plain(arg(a, 0)).(*glob); ok {
				return g
			}
			pkg := in.f.pkg
			if len(a) > 1 {
				pkg = in.str(a[1])
			}
			return in.glob(qualify(in.str(arg(a, 0)), pkg))
		},
	}
	natives["Data::Dumper"] = map[string]native{"_dump": func(in *Interp, a []any, _ byte) any { return in.dump(a) }}
	natives["JSON::PP"] = map[string]native{
		"_encode": func(in *Interp, a []any, _ byte) any { return in.toJSON(in.plain(arg(a, 0)), in.plain(arg(a, 1))) },
		"_decode": func(in *Interp, a []any, _ byte) any { return in.fromJSON(in.str(arg(a, 0)), in.plain(arg(a, 1))) },
	}
	natives["HTTP::Tiny"] = map[string]native{"_ask": func(in *Interp, a []any, _ byte) any { return in.ask(a) }}
	natives["Storable"] = map[string]native{"dclone": func(in *Interp, a []any, _ byte) any {
		in.charge(int(min(in.sizeOf(arg(a, 0)), maxMemory)))
		c := &copier{seen: map[any]any{}}
		v := c.v(in.plain(arg(a, 0)))
		c.rest()
		return v
	}}
	natives["IO::Handle"] = map[string]native{
		"blocking": func(in *Interp, a []any, _ byte) any {
			f := in.fileOf(arg(a, 0))
			if f == nil {
				return nil
			}
			was := int64(1)
			if f.slack {
				was = 0
			}
			if len(a) > 1 {
				f.slack = !in.truth(a[1])
				_ = in.os.Block(f.fd, !f.slack)
			}
			return was
		},
		"flush": func(in *Interp, a []any, _ byte) any {
			if f := in.fileOf(arg(a, 0)); f != nil {
				in.flush(f)
				return "0 but true"
			}
			return nil
		},
		"opened": func(in *Interp, a []any, _ byte) any {
			g := in.handleOf(arg(a, 0), false)
			return boolean(g != nil && g.io != nil && !g.io.closed)
		},
	}
	natives["IO::Socket"] = map[string]native{
		"_connect": func(in *Interp, a []any, _ byte) any {
			f := in.fileOf(arg(a, 0))
			return boolean(f != nil && in.connectIn(f, in.str(arg(a, 1)), in.seconds(arg(a, 2))))
		},
		"_wait": func(in *Interp, a []any, _ byte) any { // for somebody to accept
			f := in.fileOf(arg(a, 0))
			if f == nil {
				return ""
			}
			r, _, err := in.poll([]int{f.fd}, nil, in.seconds(arg(a, 1)))
			return boolean(err == nil && len(r) > 0)
		},
	}
	natives["IPC::Open3"] = map[string]native{"_spawn": func(in *Interp, a []any, _ byte) any {
		in.flushAll()
		fds := in.os.Inherited()
		for i := range 3 {
			fds[i] = int(in.int(arg(a, i)))
		}
		pid, err := in.spawn(in.texts(a[min(3, len(a)):]), "", len(a) == 4, fds)
		if err != nil {
			in.errno(err)
			return nil
		}
		return int64(pid)
	}}
	socket()
	posix()
}

func (in *Interp) sizeOf(v any) int64 {
	w := &weigher{walk: walks.Add(1)}
	w.add(in.plain(v))
	in.all(w)
	return w.n
}

func (in *Interp) epoch(a []any, at *time.Location) any {
	y := in.int(arg(a, 5))
	switch {
	case y >= 1000:
		y -= 1900
	case y < 100 && y >= 0:
		if y+2000 <= int64(in.Now().Year())+50 {
			y += 100
		}
	}
	if m := in.int(arg(a, 4)); m < 0 || m > 11 {
		in.die("Month '" + in.str(arg(a, 4)) + "' out of range 0..11")
	}
	if d := in.int(arg(a, 3)); d < 1 || d > 31 {
		in.die("Day '" + in.str(arg(a, 3)) + "' out of range 1..31")
	}
	return in.fields([]any{arg(a, 0), arg(a, 1), arg(a, 2), arg(a, 3), arg(a, 4), y}, 0, at).Unix()
}

func (in *Interp) total(a []any, none any) any {
	if len(a) == 0 {
		return none
	}
	n := any(int64(0))
	in.step(len(a) / 4)
	for _, v := range a {
		n = binaries["+"](in, n, v)
	}
	return n
}

func (in *Interp) best(a []any, better func(x, y any) bool) any {
	if len(a) == 0 {
		return nil
	}
	in.step(len(a) / 4)
	b := in.plain(a[0])
	for _, v := range a[1:] {
		if better(v, b) {
			b = in.plain(v)
		}
	}
	return b
}

func unique(key func(in *Interp, v any) string) native {
	return func(in *Interp, a []any, want byte) any {
		seen := map[string]bool{}
		var l lst
		for _, v := range a {
			k := key(in, v)
			if !seen[k] {
				in.charge(len(k) + 64)
				seen[k] = true
				l = append(l, in.plain(v))
			}
		}
		if want != wList {
			return int64(len(l))
		}
		return l
	}
}

// socket fills in Socket.
func socket() {
	addr := func(in *Interp, s string) any {
		if a, err := netip.ParseAddr(s); err == nil {
			if !a.Is4() {
				return nil
			}
			b := a.As4()
			return string(b[:])
		}
		if n, err := strconv.ParseUint(s, 0, 32); err == nil {
			return string(binary.BigEndian.AppendUint32(nil, uint32(n)))
		}
		if a, ok := in.lookup(s); ok && a.Is4() {
			b := a.As4()
			return string(b[:])
		}
		return nil
	}
	pack := func(in *Interp, port any, ip string) any {
		a, ok := netip.AddrFromSlice([]byte(ip[:min(len(ip), 17)]))
		if !ok {
			in.die("Bad arg length for Socket::pack_sockaddr_in, length is " + strconv.Itoa(len(ip)) + ", should be 4")
		}
		return packAddr(unix.Addr{AddrPort: netip.AddrPortFrom(a, uint16(in.int(port)))}) //nolint:gosec // cut off as in C
	}
	apart := func(in *Interp, s string, want byte) any {
		a, ok := unpackAddr(s)
		if !ok || a.Path != "" {
			in.die("Bad arg length for Socket::unpack_sockaddr_in, length is " + strconv.Itoa(len(s)) + ", should be 16")
		}
		ip := string(a.Addr().AsSlice())
		if want != wList {
			return ip
		}
		return lst{int64(a.Port()), ip}
	}
	in4 := func(in *Interp, a []any, want byte) any {
		if want == wList {
			if len(a) != 1 {
				in.die("usage:   (port,iaddr) = sockaddr_in(sin_sv)")
			}
			return apart(in, in.str(a[0]), want)
		}
		if len(a) != 2 {
			in.die("usage:   sin_sv = sockaddr_in(port,iaddr))")
		}
		return pack(in, a[0], in.str(a[1]))
	}
	in6 := func(in *Interp, a []any, _ byte) any { return pack(in, arg(a, 0), in.str(arg(a, 1))) }
	text := func(in *Interp, a []any, _ byte) any {
		s := in.str(arg(a, max(len(a)-1, 0)))
		x, ok := netip.AddrFromSlice([]byte(s[:min(len(s), 17)]))
		if !ok {
			in.die("Bad arg length for Socket::inet_ntoa, length is " + strconv.Itoa(len(s)) + ", should be 4")
		}
		return x.String()
	}
	un := func(in *Interp, a []any, want byte) any {
		s := in.str(arg(a, 0))
		if want == wList && len(s) == 110 {
			x, _ := unpackAddr(s)
			return x.Path
		}
		return packAddr(unix.Addr{Path: s[:min(len(s), 107)]})
	}
	natives["Socket"] = map[string]native{
		"inet_aton": say1(addr), "inet_ntoa": text, "inet_ntop": text,
		"inet_pton": func(in *Interp, a []any, _ byte) any {
			x, err := netip.ParseAddr(in.str(arg(a, 1)))
			if err != nil || x.Is4() != (in.int(arg(a, 0)) == 2) {
				return nil
			}
			return string(x.AsSlice())
		},
		"sockaddr_in": in4, "pack_sockaddr_in": in6, "sockaddr_in6": in4, "pack_sockaddr_in6": in6,
		"unpack_sockaddr_in":  func(in *Interp, a []any, want byte) any { return apart(in, in.str(arg(a, 0)), want) },
		"unpack_sockaddr_in6": func(in *Interp, a []any, want byte) any { return apart(in, in.str(arg(a, 0)), want) },
		"sockaddr_un":         un, "pack_sockaddr_un": un,
		"unpack_sockaddr_un": func(in *Interp, a []any, _ byte) any { x, _ := unpackAddr(in.str(arg(a, 0))); return x.Path },
		"sockaddr_family": func(in *Interp, a []any, _ byte) any {
			if s := in.str(arg(a, 0)); s != "" {
				return int64(s[0])
			}
			return nil
		},
		"getaddrinfo": func(in *Interp, a []any, _ byte) any {
			x, ok := in.lookup(in.str(arg(a, 0)))
			if !ok {
				return lst{"Name or service not known"}
			}
			port := in.int(arg(a, 1))
			if n, ok := ports[in.str(arg(a, 1))]; ok {
				port = n
			}
			in.charge(600)
			h := newHash()
			fam := int64(unix.AFInet)
			if !x.Is4() {
				fam = unix.AFInet6
			}
			h.put("family", &cell{v: fam})
			h.put("socktype", &cell{v: int64(1)})
			h.put("protocol", &cell{v: int64(6)})
			h.put("addr", &cell{v: pack(in, port, string(x.AsSlice()))})
			h.put("canonname", &cell{})
			return lst{"", h}
		},
		"getnameinfo": func(in *Interp, a []any, _ byte) any {
			x, ok := unpackAddr(in.str(arg(a, 0)))
			if !ok {
				return lst{"Address family not supported"}
			}
			return lst{"", x.Addr().String(), int64(x.Port())}
		},
	}
	c := same(map[string]int64{"AF_UNSPEC": 0, "PF_UNSPEC": 0, "AF_UNIX": 1, "PF_UNIX": 1, "AF_INET": 2, "PF_INET": 2, "AF_INET6": 10, "PF_INET6": 10, "AF_PACKET": 17, "PF_PACKET": 17,
		"SOCK_STREAM": 1, "SOCK_DGRAM": 2, "SOCK_RAW": 3, "SOCK_NONBLOCK": 2048, "SOCK_CLOEXEC": 524288, "SOL_SOCKET": 1, "SOMAXCONN": 4096, "SO_REUSEADDR": 2, "SO_TYPE": 3, "SO_ERROR": 4, "SO_BROADCAST": 6, "SO_SNDBUF": 7, "SO_RCVBUF": 8,
		"SO_KEEPALIVE": 9, "SO_LINGER": 13, "SO_REUSEPORT": 15, "SO_RCVTIMEO": 20, "SO_SNDTIMEO": 21, "IPPROTO_IP": 0, "IPPROTO_ICMP": 1, "IPPROTO_IGMP": 2, "IPPROTO_TCP": 6, "IPPROTO_UDP": 17, "IPPROTO_IPV6": 41, "IPPROTO_RAW": 255, "IPPROTO_ICMPV6": 58,
		"TCP_NODELAY": 1, "TCP_KEEPIDLE": 4, "TCP_KEEPINTVL": 5, "TCP_KEEPCNT": 6, "IP_TOS": 1, "IP_TTL": 2, "IP_HDRINCL": 3, "IPV6_V6ONLY": 26, "MSG_OOB": 1, "MSG_PEEK": 2, "MSG_DONTWAIT": 64, "MSG_WAITALL": 256, "MSG_NOSIGNAL": 16384,
		"SHUT_RD": 0, "SHUT_WR": 1, "SHUT_RDWR": 2, "AI_PASSIVE": 1, "AI_NUMERICHOST": 4, "NI_NUMERICHOST": 1, "NI_NUMERICSERV": 2, "NIx_NOSERV": 2})
	c["INADDR_ANY"], c["INADDR_LOOPBACK"], c["INADDR_NONE"], c["INADDR_BROADCAST"] = "\x00\x00\x00\x00", "\x7f\x00\x00\x01", "\xff\xff\xff\xff", "\xff\xff\xff\xff"
	c["IN6ADDR_ANY"], c["IN6ADDR_LOOPBACK"] = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
	c["CRLF"], c["CR"], c["LF"], c["$CRLF"] = "\r\n", "\r", "\n", "\r\n"
	constants["Socket"] = c
}

// errnos are the names of errors with their numbers on Linux.
var errnos = map[string]int64{"EPERM": 1, "ENOENT": 2, "ESRCH": 3, "EINTR": 4, "EIO": 5, "ENXIO": 6, "E2BIG": 7, "ENOEXEC": 8, "EBADF": 9, "ECHILD": 10, "EAGAIN": 11, "EWOULDBLOCK": 11, "ENOMEM": 12, "EACCES": 13, "EFAULT": 14, "EBUSY": 16, "EEXIST": 17, "EXDEV": 18,
	"ENODEV": 19, "ENOTDIR": 20, "EISDIR": 21, "EINVAL": 22, "ENFILE": 23, "EMFILE": 24, "ENOTTY": 25, "ETXTBSY": 26, "EFBIG": 27, "ENOSPC": 28, "ESPIPE": 29, "EROFS": 30, "EMLINK": 31, "EPIPE": 32, "EDOM": 33, "ERANGE": 34, "EDEADLK": 35, "ENAMETOOLONG": 36, "ENOSYS": 38,
	"ENOTEMPTY": 39, "ELOOP": 40, "EPROTO": 71, "ENOTSOCK": 88, "EDESTADDRREQ": 89, "EMSGSIZE": 90, "EPROTOTYPE": 91, "ENOPROTOOPT": 92, "EPROTONOSUPPORT": 93, "EOPNOTSUPP": 95, "EAFNOSUPPORT": 97, "EADDRINUSE": 98, "EADDRNOTAVAIL": 99, "ENETDOWN": 100, "ENETUNREACH": 101, "ECONNABORTED": 103, "ECONNRESET": 104,
	"ENOBUFS": 105, "EISCONN": 106, "ENOTCONN": 107, "ETIMEDOUT": 110, "ECONNREFUSED": 111, "EHOSTDOWN": 112, "EHOSTUNREACH": 113, "EALREADY": 114, "EINPROGRESS": 115}

// posix fills in POSIX, Fcntl and Errno.
func posix() {
	quiet := func(v any) native { return func(*Interp, []any, byte) any { return v } }
	fn := map[string]native{
		"floor": math1(math.Floor), "ceil": math1(math.Ceil), "round": math1(math.Round), "trunc": math1(math.Trunc), "tan": math1(func(x float64) float64 { return libm.Sin(x) / libm.Cos(x) }), "asin": math1(math.Asin), "acos": math1(math.Acos), "atan": math1(math.Atan), "sinh": math1(math.Sinh),
		"cosh": math1(math.Cosh), "tanh": math1(math.Tanh), "log10": math1(math.Log10), "log2": math1(math.Log2), "fabs": math1(math.Abs), "cbrt": math1(math.Cbrt), "lround": math1(math.Round),
		"fmod": func(in *Interp, a []any, _ byte) any {
			return whole(math.Mod(in.float(arg(a, 0)), in.float(arg(a, 1))))
		},
		"pow": func(in *Interp, a []any, _ byte) any {
			return whole(libm.Pow(in.float(arg(a, 0)), in.float(arg(a, 1))))
		},
		"fmax":  func(in *Interp, a []any, _ byte) any { return whole(max(in.float(arg(a, 0)), in.float(arg(a, 1)))) },
		"fmin":  func(in *Interp, a []any, _ byte) any { return whole(min(in.float(arg(a, 0)), in.float(arg(a, 1)))) },
		"isnan": func(in *Interp, a []any, _ byte) any { return boolean(math.IsNaN(in.float(arg(a, 0)))) },
		"isinf": func(in *Interp, a []any, _ byte) any { return boolean(math.IsInf(in.float(arg(a, 0)), 0)) },
		"modf": func(in *Interp, a []any, _ byte) any {
			i, f := math.Modf(in.float(arg(a, 0)))
			return lst{whole(f), whole(i)}
		},
		"toupper": say1(func(in *Interp, s string) any { return mapBytes(in, s, upper) }),
		"tolower": say1(func(in *Interp, s string) any { return mapBytes(in, s, lower) }),
		"strftime": func(in *Interp, a []any, _ byte) any {
			return in.strftime(in.str(arg(a, 0)), in.fields(a, 1, in.zone()))
		},
		"mktime": func(in *Interp, a []any, _ byte) any { return in.fields(a, 0, in.zone()).Unix() },
		"asctime": func(in *Interp, a []any, _ byte) any {
			return in.fields(a, 0, in.zone()).Format("Mon Jan _2 15:04:05 2006\n")
		},
		"ctime": func(in *Interp, a []any, _ byte) any {
			return in.moment(a).In(in.zone()).Format("Mon Jan _2 15:04:05 2006\n")
		},
		"tzname": func(in *Interp, _ []any, _ byte) any { z, _ := in.Now().Zone(); return lst{z, z} },
		"tzset":  quiet(nil), "setlocale": quiet("C"),
		"uname": func(in *Interp, _ []any, _ byte) any {
			return lst{"Linux", in.Sh.Deps.Nodename(), in.Release, in.Version, "x86_64"}
		},
		"getpid":  func(in *Interp, _ []any, _ byte) any { return int64(in.Sh.PID) },
		"getppid": func(in *Interp, _ []any, _ byte) any { return int64(in.os.Parent()) },
		"getuid":  func(in *Interp, _ []any, _ byte) any { return int64(in.Sh.User.UID) }, "geteuid": func(in *Interp, _ []any, _ byte) any { return int64(in.Sh.User.UID) },
		"getgid": func(in *Interp, _ []any, _ byte) any { return int64(in.Sh.User.GID) }, "getegid": func(in *Interp, _ []any, _ byte) any { return int64(in.Sh.User.GID) },
		"setuid": func(in *Interp, a []any, _ byte) any { return in.ok(in.os.SetUser(int(in.int(arg(a, 0))), -1)) },
		"setgid": func(in *Interp, a []any, _ byte) any { return in.ok(in.os.SetUser(-1, int(in.int(arg(a, 0))))) },
		"setsid": func(in *Interp, _ []any, _ byte) any {
			if err := in.os.Setsid(); err != nil {
				in.errno(err)
				return nil
			}
			return int64(in.Sh.PID)
		},
		"setpgid": core("setpgrp"), "getcwd": func(in *Interp, _ []any, _ byte) any { return in.os.Getcwd() },
		"_exit": func(in *Interp, a []any, _ byte) any { panic(gone{int(in.int(arg(a, 0)) & 255)}) },
		"abort": func(in *Interp, _ []any, _ byte) any { return in.signal([]any{int64(6), int64(in.Sh.PID)}) },
		"raise": func(in *Interp, a []any, _ byte) any { return in.signal([]any{arg(a, 0), int64(in.Sh.PID)}) },
		"pause": func(in *Interp, _ []any, _ byte) any { in.sleep(0, true); return nil },
		"nice":  quiet("0 but true"),
		"dup": func(in *Interp, a []any, _ byte) any {
			n, err := in.os.Dup(int(in.int(arg(a, 0))), 0)
			if err != nil {
				in.errno(err)
				return nil
			}
			return in.zero(int64(n))
		},
		"dup2": func(in *Interp, a []any, _ byte) any {
			to := in.int(arg(a, 1))
			in.flushAll()
			if err := in.os.Dup2(int(in.int(arg(a, 0))), int(to), to <= 2); err != nil {
				in.errno(err)
				return nil
			}
			return in.zero(to)
		},
		"close": func(in *Interp, a []any, _ byte) any {
			in.flushAll()
			if err := in.os.Close(int(in.int(arg(a, 0)))); err != nil {
				in.errno(err)
				return nil
			}
			return "0 but true"
		},
		"open": func(in *Interp, a []any, _ byte) any {
			perm := unix.FileMode(0o666)
			if len(a) > 2 {
				perm = in.perm(a[2])
			}
			n, err := in.os.Open(in.str(arg(a, 0)), int(in.int(arg(a, 1))), perm)
			if err != nil {
				in.errno(err)
				return nil
			}
			return in.zero(int64(n))
		},
		"read": func(in *Interp, a []any, _ byte) any {
			b, err := in.os.Read(int(in.int(arg(a, 0))), int(max(0, min(in.int(arg(a, 2)), maxText))))
			if in.os.Ctx.Err() != nil {
				panic(gone{130})
			}
			if err != nil {
				in.errno(err)
				return nil
			}
			in.sized(len(b))
			if c, ok := arg(a, 1).(*cell); ok {
				in.set(c, string(b))
			}
			return in.zero(int64(len(b)))
		},
		"write": func(in *Interp, a []any, _ byte) any {
			s := in.str(arg(a, 1))
			if len(a) > 2 {
				s = s[:max(0, min(int(in.int(a[2])), len(s)))]
			}
			in.sized(len(s))
			n, err := in.os.Write(int(in.int(arg(a, 0))), []byte(s))
			if err != nil {
				in.errno(err)
				return nil
			}
			return in.zero(int64(n))
		},
		"pipe": func(in *Interp, _ []any, _ byte) any {
			r, w, err := in.os.Pipe()
			if err != nil {
				return lst{}
			}
			return lst{int64(r), int64(w)}
		},
		"access": func(in *Interp, a []any, _ byte) any {
			_, err := in.os.FS().Stat(in.os.Path(in.str(arg(a, 0))))
			if err != nil {
				in.errno(unix.Err(err))
				return nil
			}
			return "0 but true"
		},
		"isatty": func(in *Interp, a []any, _ byte) any {
			v := in.plain(arg(a, 0))
			if n, ok := v.(int64); ok {
				return boolean(in.os.Isatty(int(n)))
			}
			f := in.fileOf(v)
			return boolean(f != nil && in.os.Isatty(f.fd))
		},
		"ttyname":  func(in *Interp, a []any, _ byte) any { return in.os.TTYName(int(in.int(arg(a, 0)))) },
		"ctermid":  quiet("/dev/tty"),
		"strerror": func(_ *Interp, a []any, _ byte) any { return unix.Strerror((&Interp{}).int(arg(a, 0))) },
		"errno":    func(in *Interp, _ []any, _ byte) any { return int64(in.errn) },
		"strtol": func(in *Interp, a []any, want byte) any {
			s, base := strings.TrimSpace(in.str(arg(a, 0))), 10
			if len(a) > 1 {
				base = int(in.int(a[1]))
			}
			neg := strings.HasPrefix(s, "-")
			s = strings.TrimLeft(s, "+-")
			low := strings.ToLower(s[:min(len(s), 80)])
			if (base == 0 || base == 16) && strings.HasPrefix(low, "0x") {
				base, low = 16, low[2:]
			} else if base == 0 && strings.HasPrefix(low, "0") {
				base = 8
			} else if base == 0 {
				base = 10
			}
			if base < 2 || base > 36 {
				in.errn = 22
				return nil
			}
			n, i := int64(0), 0
			for ; i < len(low); i++ {
				d := strings.IndexByte("0123456789abcdefghijklmnopqrstuvwxyz"[:base], low[i])
				if d < 0 {
					break
				}
				n = n*int64(base) + int64(d)
			}
			if neg {
				n = -n
			}
			if want == wList {
				return lst{n, int64(len(low) - i)}
			}
			return n
		},
		"strtod": func(in *Interp, a []any, _ byte) any { return in.num(in.str(arg(a, 0))) },
		"strstr": func(in *Interp, a []any, _ byte) any {
			return int64(strings.Index(in.str(arg(a, 0)), in.str(arg(a, 1))))
		},
		"sysconf": func(in *Interp, a []any, _ byte) any {
			switch in.int(arg(a, 0)) {
			case 30:
				return int64(4096)
			case 83, 84:
				return int64(in.CPUs)
			case 4:
				return int64(1024)
			case 2:
				return int64(100)
			}
			return nil
		},
		"times": func(in *Interp, _ []any, _ byte) any {
			return lst{int64(in.Up().Seconds() * 100), int64(2), int64(0), int64(0), int64(0)}
		},
		"clock":     func(in *Interp, _ []any, _ byte) any { return in.steps / 50 },
		"sigaction": sigaction, "sigprocmask": quiet(int64(1)), "sigsuspend": func(in *Interp, _ []any, _ byte) any { in.sleep(0, true); return nil },
		"WIFEXITED":   func(in *Interp, a []any, _ byte) any { return boolean(in.int(arg(a, 0))&127 == 0) },
		"WEXITSTATUS": func(in *Interp, a []any, _ byte) any { return in.int(arg(a, 0)) >> 8 & 255 },
		"WIFSIGNALED": func(in *Interp, a []any, _ byte) any { return boolean(in.int(arg(a, 0))&127 != 0) },
		"WTERMSIG":    func(in *Interp, a []any, _ byte) any { return in.int(arg(a, 0)) & 127 },
		"WIFSTOPPED":  quiet(""),
		"mkfifo": func(in *Interp, a []any, _ byte) any {
			return in.ok(in.os.FS().Mknod(in.os.Path(in.str(arg(a, 0))), in.perm(arg(a, 1))|fs.ModeNamedPipe, 0, 0))
		},
	}
	fn["printf"] = func(in *Interp, a []any, _ byte) any {
		if g := in.glob("main::STDOUT"); g.io != nil && len(a) > 0 {
			return boolean(in.write(g.io, in.sprintf(in.str(a[0]), a[1:])))
		}
		return ""
	}
	for _, s := range []string{"abs", "alarm", "atan2", "chdir", "chmod", "chown", "cos", "exit", "exp", "fork", "getc", "getpgrp", "gmtime", "kill", "link", "localtime", "log", "mkdir", "rename", "rmdir", "sin", "sleep", "sprintf", "sqrt", "stat", "system", "time", "umask", "unlink", "utime", "wait", "waitpid"} {
		fn[s] = core(s)
	}
	natives["POSIX"] = fn
	c := map[string]any{}
	for k, v := range errnos {
		c[k] = v
	}
	constants["Errno"] = same(errnos)
	for k, v := range signalNums {
		if k != "ZERO" && k != "CLD" {
			c["SIG"+k] = int64(v)
		}
	}
	for k, v := range map[string]any{"WNOHANG": int64(1), "WUNTRACED": int64(2), "EXIT_SUCCESS": int64(0), "EXIT_FAILURE": int64(1), "INT_MAX": int64(math.MaxInt32), "INT_MIN": int64(math.MinInt32), "UINT_MAX": int64(math.MaxUint32), "LONG_MAX": int64(math.MaxInt64), "LONG_MIN": int64(math.MinInt64), "DBL_MAX": math.MaxFloat64,
		"DBL_MIN": 0x1p-1022, "DBL_EPSILON": 0x1p-52, "RAND_MAX": int64(math.MaxInt32), "CHAR_BIT": int64(8), "PATH_MAX": int64(4096), "BUFSIZ": int64(8192), "EOF": int64(-1), "LC_ALL": int64(6), "LC_CTYPE": int64(0), "LC_NUMERIC": int64(1), "LC_TIME": int64(2), "SIG_BLOCK": int64(0), "SIG_UNBLOCK": int64(1), "SIG_SETMASK": int64(2),
		"SIG_DFL": int64(0), "SIG_IGN": int64(1), "SA_RESTART": int64(0x10000000), "SA_NOCLDSTOP": int64(1), "SA_NOCLDWAIT": int64(2), "_SC_PAGESIZE": int64(30), "_SC_CLK_TCK": int64(2), "_SC_OPEN_MAX": int64(4), "_SC_NPROCESSORS_CONF": int64(83), "_SC_NPROCESSORS_ONLN": int64(84), "STDIN_FILENO": int64(0), "STDOUT_FILENO": int64(1), "STDERR_FILENO": int64(2),
		"R_OK": int64(4), "W_OK": int64(2), "X_OK": int64(1), "F_OK": int64(0), "TCSANOW": int64(0), "ECHO": int64(8), "ICANON": int64(2), "FLT_MAX": float64(math.MaxFloat32), "CLOCKS_PER_SEC": int64(1000000), "CLK_TCK": int64(100)} {
		c[k] = v
	}
	f := map[string]int64{"O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_ACCMODE": 3, "O_CREAT": 64, "O_EXCL": 128, "O_NOCTTY": 256, "O_TRUNC": 512, "O_APPEND": 1024, "O_NONBLOCK": 2048, "O_NDELAY": 2048, "O_SYNC": 1052672, "O_NOFOLLOW": 131072, "O_CLOEXEC": 524288,
		"F_DUPFD": 0, "F_GETFD": 1, "F_SETFD": 2, "F_GETFL": 3, "F_SETFL": 4, "F_GETLK": 5, "F_SETLK": 6, "F_SETLKW": 7, "FD_CLOEXEC": 1, "LOCK_SH": 1, "LOCK_EX": 2, "LOCK_NB": 4, "LOCK_UN": 8, "SEEK_SET": 0, "SEEK_CUR": 1, "SEEK_END": 2,
		"S_IRUSR": 0o400, "S_IWUSR": 0o200, "S_IXUSR": 0o100, "S_IRWXU": 0o700, "S_IRGRP": 0o40, "S_IWGRP": 0o20, "S_IXGRP": 0o10, "S_IRWXG": 0o70, "S_IROTH": 4, "S_IWOTH": 2, "S_IXOTH": 1, "S_IRWXO": 7, "S_ISUID": 0o4000, "S_ISGID": 0o2000,
		"S_IFMT": 0o170000, "S_IFREG": 0o100000, "S_IFDIR": 0o40000, "S_IFLNK": 0o120000, "S_IFBLK": 0o60000, "S_IFCHR": 0o20000, "S_IFIFO": 0o10000, "S_IFSOCK": 0o140000}
	for k, v := range f {
		if !strings.HasPrefix(k, "LOCK_") {
			c[k] = v
		}
	}
	constants["POSIX"] = c
	constants["Fcntl"] = same(f)
	is := map[string]native{"S_IMODE": func(in *Interp, a []any, _ byte) any { return in.int(arg(a, 0)) & 0o7777 }}
	for k, v := range map[string]int64{"S_ISREG": 0o100000, "S_ISDIR": 0o40000, "S_ISLNK": 0o120000, "S_ISBLK": 0o60000, "S_ISCHR": 0o20000, "S_ISFIFO": 0o10000, "S_ISSOCK": 0o140000} {
		is[k] = func(in *Interp, a []any, _ byte) any { return boolean(in.int(arg(a, 0))&0o170000 == v) }
		fn[k] = is[k]
	}
	natives["Fcntl"] = is
	natives["POSIX::SigSet"] = map[string]native{}
	protos("POSIX::getpid= POSIX::setsid= List::Util::sum=@ List::Util::max=@ List::Util::min=@ List::Util::sum0=@ List::Util::shuffle=@ List::Util::uniq=@ Scalar::Util::blessed=$ Scalar::Util::reftype=$ Scalar::Util::looks_like_number=$ Scalar::Util::refaddr=$ Time::HiRes::time= Time::HiRes::sleep=;@ Socket::inet_aton=$ Socket::inet_ntoa=$")
}

// zero is a number as system calls have it, where 0 is no failure.
func (in *Interp) zero(n int64) any {
	if n == 0 {
		return "0 but true"
	}
	return n
}

// sigaction is %SIG by another way.
func sigaction(in *Interp, a []any, _ byte) any {
	n := int(in.int(arg(a, 0)))
	name := signalNames[n]
	h, ok := in.plain(arg(a, 1)).(*hash)
	if name == "" || n == 9 || n == 19 {
		in.errn = 22
		return nil
	}
	if ok {
		v := in.key(h, "HANDLER")
		if v == nil {
			v = "DEFAULT"
		}
		in.set(in.place1(in.sig, name), v)
	}
	return "0 but true"
}

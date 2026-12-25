package cc

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// address reads a struct sockaddr.
func (t *thread) address(p uint64, n int64) unix.Addr {
	m := t.m
	switch m.load(p, 2) {
	case unix.AFInet:
		b := m.read(p+4, 4)
		return unix.Addr{AddrPort: netip.AddrPortFrom(netip.AddrFrom4([4]byte(b)), binary.BigEndian.Uint16(m.read(p+2, 2)))}
	case unix.AFInet6:
		return unix.Addr{AddrPort: netip.AddrPortFrom(netip.AddrFrom16([16]byte(m.read(p+8, 16))).Unmap(), binary.BigEndian.Uint16(m.read(p+2, 2)))}
	case unix.AFUnix:
		b := m.read(p+2, uint64(max(min(n-2, 108), 0)))
		if len(b) > 0 && b[0] == 0 {
			return unix.Addr{Path: "\x00" + strings.TrimRight(string(b[1:]), "\x00")}
		}
		s, _, _ := strings.Cut(string(b), "\x00")
		return unix.Addr{Path: s}
	}
	return unix.Addr{}
}

// tell writes an address where the program wants it, and how long it is.
func (t *thread) tell(a unix.Addr, family int, p, size uint64) {
	if p == 0 {
		return
	}
	m := t.m
	b := sockaddr(a, family)
	if size != 0 {
		n := m.l32(size)
		m.s32(size, int64(len(b)))
		b = b[:max(0, min(n, int64(len(b))))]
	}
	m.write(p, b)
}

func sockaddr(a unix.Addr, family int) []byte {
	switch family {
	case unix.AFUnix:
		return append([]byte{1, 0}, a.Path+"\x00"...)
	case unix.AFInet6:
		b := make([]byte, 28)
		b[0] = 10
		binary.BigEndian.PutUint16(b[2:], a.Port())
		x := a.Addr()
		if !x.IsValid() {
			x = netip.IPv6Unspecified()
		}
		y := x.As16()
		copy(b[8:], y[:])
		return b
	}
	b := make([]byte, 16)
	b[0] = 2
	binary.BigEndian.PutUint16(b[2:], a.Port())
	if x := a.Addr().Unmap(); x.Is4() {
		y := x.As4()
		copy(b[4:], y[:])
	}
	return b
}

// polls is an epoll. A child has the same one as its parent, so what it watches has a lock of its own.
type polls struct {
	mu sync.Mutex
	l  []watched
}

type watched struct {
	fd           int
	events, data uint64
	file         *unix.File
}

// set does what epoll_ctl asks for: 1 adds, 2 removes and 3 changes.
func (e *polls) set(op int64, w watched) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	i := slices.IndexFunc(e.l, func(x watched) bool { return x.fd == w.fd })
	switch {
	case op == 1 && i >= 0:
		return syscall.EEXIST
	case op == 1:
		e.l = append(e.l, w)
	case i < 0:
		return syscall.ENOENT
	case op == 2:
		e.l = slices.Delete(e.l, i, i+1)
	default:
		e.l[i] = w
	}
	return nil
}

// list is what is watched now, which nobody else changes.
func (e *polls) list() []watched {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.l)
}

// hangup adds what poll says without being asked to what it was asked.
func (m *machine) hangup(fd int, want, got uint64) uint64 {
	if fd < 0 {
		return 0
	}
	more, in := m.os.Hangup(fd)
	if !in {
		got &^= 1
	}
	if want&0x2000 == 0 {
		more &^= 0x2000
	}
	return got | uint64(more)
}

func init() {
	fd := func(v int64) int { return int(int32(v)) }
	def("socket", func(t *thread, a []int64) int64 {
		n, err := t.m.os.Socket(int(a[0]), int(a[1]))
		return t.kept(n, a[1], err)
	})
	def("socketpair", func(t *thread, a []int64) int64 {
		x, y, err := t.m.os.Pair()
		if t.check(0, err) < 0 {
			return -1
		}
		t.m.s32(ptr(a[3]), int64(x))
		t.m.s32(ptr(a[3]+4), int64(y))
		return 0
	})
	def("connect", func(t *thread, a []int64) int64 {
		to := t.address(ptr(a[1]), a[2])
		var err error
		t.away(func() { err = t.m.os.Connect(fd(a[0]), to) })
		return t.check(0, err)
	})
	def("bind", func(t *thread, a []int64) int64 {
		return t.check(0, t.m.os.Bind(fd(a[0]), t.address(ptr(a[1]), a[2])))
	})
	def("listen", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.Listen(fd(a[0]), int(int32(a[1])))) })
	accept := func(t *thread, a []int64) int64 {
		family, _, _ := t.m.os.IsSocket(fd(a[0]))
		var n int
		var from unix.Addr
		var err error
		t.away(func() { n, from, err = t.m.os.Accept(fd(a[0])) })
		if errors.Is(err, syscall.EINTR) {
			t.again = true
			return 0
		}
		if t.check(0, err) < 0 {
			return -1
		}
		t.m.os.Keep(n, true)
		t.tell(from, family, ptr(a[1]), ptr(a[2]))
		return int64(n)
	}
	def("accept accept4", accept)
	recv := func(t *thread, s int, p uint64, n, flags int64) int64 {
		var b []byte
		var err error
		want := int(min(max(n, 0), 1<<20))
		t.m.lend(2 * want)
		t.away(func() {
			b, err = t.m.os.Recv(s, want, flags&2 != 0, flags&0x40 != 0)
			for flags&0x100 != 0 && err == nil && len(b) < want { // MSG_WAITALL
				var more []byte
				more, err = t.m.os.Recv(s, want-len(b), false, false)
				if len(more) == 0 {
					break
				}
				b = append(b, more...)
			}
		})
		if len(b) > 0 {
			err = nil
		}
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
	send := func(t *thread, s int, p uint64, n int64, to uint64, size int64) int64 {
		if to == 0 {
			return t.writeTo(s, p, n)
		}
		b := t.m.read(p, uint64(min(max(n, 0), 1<<20)))
		k, err := t.m.os.SendTo(s, b, t.address(to, size))
		return t.check(int64(k), err)
	}
	def("recv", func(t *thread, a []int64) int64 { return recv(t, fd(a[0]), ptr(a[1]), a[2], a[3]) })
	def("send", func(t *thread, a []int64) int64 { return send(t, fd(a[0]), ptr(a[1]), a[2], 0, 0) })
	def("sendto", func(t *thread, a []int64) int64 { return send(t, fd(a[0]), ptr(a[1]), a[2], ptr(a[4]), a[5]) })
	def("recvfrom", func(t *thread, a []int64) int64 {
		n := recv(t, fd(a[0]), ptr(a[1]), a[2], a[3])
		if n >= 0 && !t.again && a[4] != 0 {
			family, _, _ := t.m.os.IsSocket(fd(a[0]))
			t.tell(t.m.os.From(fd(a[0])), family, ptr(a[4]), ptr(a[5]))
		}
		return n
	})
	message := func(t *thread, p uint64) (parts [][2]int64, name uint64, size int64) { // struct msghdr
		m := t.m
		at := m.l64(p + 16)
		for i := range min(m.l64(p+24), 1024) {
			parts = append(parts, [2]int64{int64(m.l64(at + 16*i)), int64(m.l64(at + 16*i + 8))})
		}
		return parts, m.l64(p), m.l32(p + 8)
	}
	def("sendmsg", func(t *thread, a []int64) int64 {
		l, name, size := message(t, ptr(a[1]))
		w := t.m.build()
		for _, x := range l {
			w.from(ptr(x[0]), uint64(min(max(x[1], 0), int64(1<<20-len(w.b)))))
		}
		b := w.b
		p := t.m.alloc(uint64(len(b)) + 1)
		defer t.m.free(p)
		t.m.write(p, b)
		return send(t, fd(a[0]), p, int64(len(b)), name, size)
	})
	def("recvmsg", func(t *thread, a []int64) int64 {
		l, name, _ := message(t, ptr(a[1]))
		total := int64(0)
		for i, x := range l {
			n := recv(t, fd(a[0]), ptr(x[0]), x[1], pick[int64](i > 0, a[2]|0x40, a[2]))
			if n <= 0 || t.again {
				return pick(total > 0, total, n)
			}
			if total += n; n < x[1] {
				break
			}
		}
		if name != 0 {
			family, _, _ := t.m.os.IsSocket(fd(a[0]))
			t.tell(t.m.os.From(fd(a[0])), family, name, ptr(a[1]+8))
		}
		return total
	})
	def("shutdown", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.Shutdown(fd(a[0]), int(a[1]))) })
	names := func(peer bool) func(t *thread, a []int64) int64 {
		return func(t *thread, a []int64) int64 {
			at, to, on, err := t.m.os.Names(fd(a[0]))
			if t.check(0, err) < 0 {
				return -1
			}
			if peer && !on {
				return t.fail(syscall.ENOTCONN)
			}
			family, _, _ := t.m.os.IsSocket(fd(a[0]))
			t.tell(pick(peer, to, at), family, ptr(a[1]), ptr(a[2]))
			return 0
		}
	}
	def("getsockname", names(false))
	def("getpeername", names(true))
	def("setsockopt", func(t *thread, a []int64) int64 {
		if _, _, ok := t.m.os.IsSocket(fd(a[0])); !ok {
			return t.fail(syscall.ENOTSOCK)
		}
		if a[1] == 1 && (a[2] == 20 || a[2] == 21) && a[4] >= 16 {
			d := time.Duration(int64(t.m.l64(ptr(a[3]))))*time.Second + time.Duration(int64(t.m.l64(ptr(a[3]+8))))*time.Microsecond
			_ = t.m.os.Limit(fd(a[0]), d, a[2] == 21)
		}
		return 0
	})
	def("getsockopt", func(t *thread, a []int64) int64 {
		_, typ, ok := t.m.os.IsSocket(fd(a[0]))
		if !ok {
			return t.fail(syscall.ENOTSOCK)
		}
		v := int64(0)
		if a[1] == 1 {
			switch a[2] {
			case 3:
				v = int64(typ)
			case 4:
				if err := t.m.os.Failed(fd(a[0])); err != nil {
					v = unix.Number(err)
				}
			case 7:
				v = 16384
			case 8:
				v = 131072
			}
		}
		t.m.s32(ptr(a[3]), v)
		t.m.s32(ptr(a[4]), 4)
		return 0
	})
	wait := func(t *thread, r, w []int, d time.Duration) (a, b []int, err error) {
		t.away(func() { a, b, err = t.m.os.Poll(r, w, d) })
		return a, b, err
	}
	def("poll", func(t *thread, a []int64) int64 {
		m := t.m
		var r, w []int
		for i := range min(a[1], 1024) {
			p := ptr(a[0] + 8*i)
			f, e := int(m.l32(p)), m.load(p+4, 2)
			m.store(p+6, 2, 0)
			if f < 0 {
				continue
			}
			if _, err := m.os.File(f); err != nil {
				m.store(p+6, 2, 0x20)
				return 1
			}
			if e&3 != 0 {
				r = append(r, f)
			}
			if e&4 != 0 {
				w = append(w, f)
			}
		}
		x, y, err := wait(t, r, w, time.Duration(int32(a[2]))*time.Millisecond)
		if t.check(0, err) < 0 {
			return -1
		}
		n := int64(0)
		for i := range min(a[1], 1024) {
			p := ptr(a[0] + 8*i)
			f, e, got := int(m.l32(p)), m.load(p+4, 2), uint64(0)
			for _, g := range x {
				got |= pick(g == f, e&1, 0)
			}
			for _, g := range y {
				got |= pick(g == f, e&4, 0)
			}
			got = m.hangup(f, e, got)
			if m.store(p+6, 2, got); got != 0 {
				n++
			}
		}
		return n
	})
	def("select", func(t *thread, a []int64) int64 {
		m := t.m
		var l [2][]int
		for k := range 2 {
			if a[k+1] == 0 {
				continue
			}
			for f := range min(a[0], 1024) {
				if m.byte(ptr(a[k+1]+f/8))>>(f%8)&1 != 0 {
					l[k] = append(l[k], int(f))
				}
			}
		}
		d := time.Duration(-1)
		if a[4] != 0 {
			d = time.Duration(int64(m.l64(ptr(a[4]))))*time.Second + time.Duration(int64(m.l64(ptr(a[4]+8))))*time.Microsecond
		}
		began := time.Now()
		x, y, err := wait(t, l[0], l[1], d)
		if t.check(0, err) < 0 {
			return -1
		}
		if left := max(0, d-time.Since(began)); a[4] != 0 {
			m.s64(ptr(a[4]), uint64(left/time.Second))
			m.s64(ptr(a[4]+8), uint64(left%time.Second/time.Microsecond))
		}
		n := int64(0)
		for k, got := range [][]int{x, y, nil} {
			if a[k+1] == 0 {
				continue
			}
			m.fill(ptr(a[k+1]), uint64(up(a[0], 64)/8), 0)
			for _, f := range got {
				p := ptr(a[k+1]) + uint64(f/8)
				m.store(p, 1, uint64(m.byte(p))|1<<(f%8))
				n++
			}
		}
		return n
	})
	def("epoll_create epoll_create1", func(t *thread, a []int64) int64 {
		n, err := t.m.os.Hole("eventpoll")
		if t.kept(n, a[0], err) < 0 { // the size that the older one takes is never that large
			return -1
		}
		if t.m.polls == nil {
			t.m.polls = map[int]*polls{}
		}
		t.m.polls[n] = &polls{}
		return int64(n)
	})
	def("epoll_ctl", func(t *thread, a []int64) int64 {
		e, f := t.m.polls[fd(a[0])], fd(a[2])
		if e == nil {
			return t.fail(syscall.EBADF)
		}
		file, err := t.m.os.File(f)
		if t.check(0, err) < 0 {
			return -1
		}
		w := watched{fd: f, file: file}
		if a[1] != 2 {
			w.events, w.data = t.m.load(ptr(a[3]), 4), t.m.l64(ptr(a[3]+4))
		}
		return t.check(0, e.set(a[1], w))
	})
	def("epoll_wait epoll_pwait", func(t *thread, a []int64) int64 {
		m := t.m
		e := m.polls[fd(a[0])]
		if e == nil {
			return t.fail(syscall.EBADF)
		}
		var r, w []int
		for _, f := range e.list() {
			if g, err := m.os.File(f.fd); err != nil || g != f.file {
				continue // it was closed
			}
			if f.events&1 != 0 {
				r = append(r, f.fd)
			}
			if f.events&4 != 0 {
				w = append(w, f.fd)
			}
		}
		x, y, err := wait(t, r, w, time.Duration(int32(a[3]))*time.Millisecond)
		if t.check(0, err) < 0 {
			return -1
		}
		n := int64(0)
		for _, f := range e.list() {
			got := uint64(0)
			for _, g := range x {
				got |= pick[uint64](g == f.fd, 1, 0)
			}
			for _, g := range y {
				got |= pick[uint64](g == f.fd, 4, 0)
			}
			got = m.hangup(f.fd, f.events, got)
			if got != 0 && n < a[2] {
				m.store(ptr(a[1]+12*n), 4, got)
				m.s64(ptr(a[1]+12*n+4), f.data)
				n++
			}
		}
		return n
	})
	def("inet_addr", func(t *thread, a []int64) int64 {
		x, err := netip.ParseAddr(t.m.name(ptr(a[0])))
		if err != nil || !x.Is4() {
			return 0xffffffff
		}
		b := x.As4()
		return int64(binary.LittleEndian.Uint32(b[:]))
	})
	def("inet_aton", func(t *thread, a []int64) int64 {
		x, err := netip.ParseAddr(t.m.name(ptr(a[0])))
		if err != nil || !x.Is4() {
			return 0
		}
		b := x.As4()
		t.m.write(ptr(a[1]), b[:])
		return 1
	})
	def("inet_ntoa", func(t *thread, a []int64) int64 { // the struct is where a[0] says
		return t.keep("ntoa", netip.AddrFrom4([4]byte(t.m.read(ptr(a[0]), 4))).String())
	})
	def("inet_pton", func(t *thread, a []int64) int64 {
		x, err := netip.ParseAddr(t.m.name(ptr(a[1])))
		if a[0] != 2 && a[0] != 10 {
			return t.fail(syscall.EAFNOSUPPORT)
		}
		if err != nil || x.Is4() != (a[0] == 2) {
			return 0
		}
		t.m.write(ptr(a[2]), x.AsSlice())
		return 1
	})
	def("inet_ntop", func(t *thread, a []int64) int64 {
		x, _ := netip.AddrFromSlice(t.m.read(ptr(a[1]), pick[uint64](a[0] == 2, 4, 16)))
		s := x.String()
		if int64(len(s)) >= a[3] {
			t.fail(syscall.ENOSPC)
			return 0
		}
		t.m.puts(ptr(a[2]), s)
		return a[2]
	})
	services := map[string]uint16{"http": 80, "https": 443, "ssh": 22, "ftp": 21, "telnet": 23, "smtp": 25, "domain": 53, "ntp": 123, "ldap": 389, "mysql": 3306}
	// one struct addrinfo after the other: flags, family, socktype, protocol, addrlen, addr, canonname, next
	def("getaddrinfo", func(t *thread, a []int64) int64 {
		m := t.m
		name, service := "", ""
		if a[0] != 0 {
			name = m.name(ptr(a[0]))
		}
		if a[1] != 0 {
			service = m.name(ptr(a[1]))
		}
		var family, typ, flags int64
		if a[2] != 0 {
			flags, family, typ = m.l32(ptr(a[2])), m.l32(ptr(a[2]+4)), m.l32(ptr(a[2]+8))
		}
		if name == "" && service == "" {
			return -2
		}
		port, ok := services[service], true
		if port == 0 && service != "" {
			var n int
			n, ok = atoi(service)
			port = uint16(n)
		}
		if !ok {
			return -8
		}
		var l []netip.Addr
		var err error
		if name == "" {
			l = []netip.Addr{netip.MustParseAddr(pick(flags&1 != 0, "0.0.0.0", "127.0.0.1")), netip.MustParseAddr(pick(flags&1 != 0, "::", "::1"))}
		} else {
			t.away(func() { l, err = m.os.Resolve(m.short(), name) })
			if err != nil {
				if strings.Contains(err.Error(), "emporar") {
					return -3
				}
				return -2
			}
		}
		first, last := uint64(0), uint64(0)
		for _, x := range l {
			f := pick(x.Is4(), unix.AFInet, unix.AFInet6)
			if family != 0 && int64(f) != family {
				continue
			}
			for k, kind := range []int64{1, 2, 3} {
				if typ != 0 && typ != kind {
					continue
				}
				b := sockaddr(unix.Addr{AddrPort: netip.AddrPortFrom(x, port)}, f)
				p := m.alloc(48 + 32)
				m.fill(p, 80, 0)
				m.s32(p+4, int64(f))
				m.s32(p+8, kind)
				m.s32(p+12, []int64{6, 17, 0}[k])
				m.s32(p+16, int64(len(b)))
				m.s64(p+24, p+48)
				m.write(p+48, b)
				if first == 0 {
					if first = p; flags&2 != 0 {
						c := m.alloc(uint64(len(name)) + 1)
						m.puts(c, name)
						m.s64(p+32, c)
					}
				} else {
					m.s64(last+40, p)
				}
				last = p
			}
		}
		if first == 0 {
			return pick[int64](len(l) > 0, -9, -2)
		}
		m.s64(ptr(a[3]), first)
		return 0
	})
	def("freeaddrinfo", func(t *thread, a []int64) int64 {
		for p := ptr(a[0]); p != 0; {
			n := t.m.l64(p + 40)
			t.m.free(p)
			p = n
		}
		return 0
	})
	def("gai_strerror", func(t *thread, a []int64) int64 {
		s := map[int64]string{0: "Success", -1: "Bad value for ai_flags", -2: "Name or service not known", -3: "Temporary failure in name resolution", -4: "Non-recoverable failure in name resolution", -5: "No address associated with hostname", -6: "ai_family not supported", -7: "ai_socktype not supported", -8: "Servname not supported for ai_socktype", -9: "Address family for hostname not supported", -10: "Memory allocation failure", -11: "System error"}[int64(int32(a[0]))]
		return t.keep("gai", pick(s == "", "Unknown error", s))
	})
	def("gethostbyname", func(t *thread, a []int64) int64 {
		m := t.m
		name := m.name(ptr(a[0]))
		var l []netip.Addr
		var err error
		t.away(func() { l, err = m.os.Resolve(m.short(), name) })
		var four []netip.Addr
		for _, x := range l {
			if x.Is4() {
				four = append(four, x)
			}
		}
		if err != nil || len(four) == 0 {
			m.s32(t.errno+4, 1)
			return 0
		}
		// struct hostent: name, aliases, addrtype, length, addr_list
		n := uint64(len(four))
		p := m.alloc(40 + 8 + 8*(n+1) + 4*n + uint64(len(name)) + 1)
		list, at := p+48, p+48+8*(n+1)
		m.s64(p+40, 0)
		for i, x := range four {
			m.s64(list+uint64(8*i), at+uint64(4*i))
			m.write(at+uint64(4*i), x.AsSlice())
		}
		m.s64(list+8*n, 0)
		m.puts(at+4*n, name)
		m.s64(p, at+4*n)
		m.s64(p+8, p+40)
		m.s32(p+16, 2)
		m.s32(p+20, 4)
		m.s64(p+24, list)
		return int64(p)
	})
	def("__h_errno", func(t *thread, _ []int64) int64 { return int64(t.errno + 4) })
	def("__errno_location", func(t *thread, _ []int64) int64 { return int64(t.errno) })
	def("getnameinfo", func(t *thread, a []int64) int64 {
		x := t.address(ptr(a[0]), a[1])
		if a[2] != 0 {
			t.m.puts(ptr(a[2]), clipTo(x.Addr().String(), a[3]))
		}
		if a[4] != 0 {
			t.m.puts(ptr(a[4]), clipTo(itoa(int64(x.Port())), a[5]))
		}
		return 0
	})
	def("if_nametoindex", func(t *thread, a []int64) int64 {
		for i, n := range t.m.links() {
			if n == t.m.name(ptr(a[0])) {
				return int64(i + 1)
			}
		}
		t.fail(syscall.ENODEV)
		return 0
	})
	// struct ifaddrs: next, name, flags, addr, netmask, dstaddr, data
	def("getifaddrs", func(t *thread, a []int64) int64 {
		m := t.m
		last := ptr(a[0])
		m.s64(last, 0)
		for _, n := range m.links() {
			x := m.os.Interface(n)
			for _, q := range x.Addrs {
				p := m.alloc(56 + 28 + 28 + uint64(len(n)) + 1)
				m.fill(p, 112, 0)
				m.puts(p+112, n)
				m.s64(p+8, p+112)
				m.s32(p+16, pick[int64](n == "lo", 0x10049, 0x11043))
				f := pick(q.Addr().Is4(), unix.AFInet, unix.AFInet6)
				m.s64(p+24, p+56)
				m.write(p+56, sockaddr(unix.Addr{AddrPort: netip.AddrPortFrom(q.Addr(), 0)}, f))
				m.s64(p+32, p+84)
				m.write(p+84, sockaddr(unix.Addr{AddrPort: netip.AddrPortFrom(mask(q), 0)}, f))
				m.s64(last, p)
				last = p
			}
		}
		return 0
	})
	def("freeifaddrs", func(t *thread, a []int64) int64 {
		for p := ptr(a[0]); p != 0; {
			n := t.m.l64(p)
			t.m.free(p)
			p = n
		}
		return 0
	})
}

func mask(p netip.Prefix) netip.Addr {
	b := make([]byte, p.Addr().BitLen()/8)
	for i := range p.Bits() {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func (m *machine) links() (l []string) {
	b, _ := m.os.FS().ReadFile("/proc/net/dev")
	for x := range strings.Lines(string(b)) {
		if n, _, ok := strings.Cut(x, ":"); ok {
			l = append(l, strings.TrimSpace(n))
		}
	}
	return l
}

// device answers the ioctls about network interfaces, whose struct begins with a name of 16 bytes.
func (t *thread) device(what uint32, p uint64) int64 {
	m := t.m
	if what == 0x8912 { // SIOCGIFCONF
		n, at := m.l32(p), m.l64(p+8)
		k := uint64(0)
		for _, name := range m.links() {
			x := m.os.Interface(name)
			for _, q := range x.Addrs {
				if q.Addr().Is4() && int64(k)+40 <= n {
					m.fill(at+k, 40, 0)
					m.puts(at+k, clipTo(name, 16))
					m.write(at+k+16, sockaddr(unix.Addr{AddrPort: netip.AddrPortFrom(q.Addr(), 0)}, 2))
					k += 40
				}
			}
		}
		m.s32(p, int64(k))
		return 0
	}
	name, _, _ := strings.Cut(string(m.read(p, 16)), "\x00")
	index := 0
	for i, n := range m.links() {
		if n == name {
			index = i + 1
		}
	}
	if index == 0 {
		return t.fail(syscall.ENODEV)
	}
	x := m.os.Interface(name)
	four := netip.Prefix{}
	for _, q := range x.Addrs {
		if q.Addr().Is4() {
			four = q
			break
		}
	}
	addr := func(a netip.Addr) int64 {
		if !four.IsValid() {
			return t.fail(syscall.EADDRNOTAVAIL)
		}
		m.write(p+16, sockaddr(unix.Addr{AddrPort: netip.AddrPortFrom(a, 0)}, 2))
		return 0
	}
	switch what {
	case 0x8913:
		m.store(p+16, 2, pick[uint64](name == "lo", 0x49, 0x1043))
	case 0x8915:
		return addr(four.Addr())
	case 0x891b:
		if !four.IsValid() {
			return addr(four.Addr())
		}
		return addr(mask(four))
	case 0x8921:
		m.s32(p+16, int64(x.MTU))
	case 0x8933:
		m.s32(p+16, int64(index))
	case 0x8927:
		m.store(p+16, 2, pick[uint64](name == "lo", 772, 1))
		m.write(p+18, x.MAC)
	default:
		return t.fail(syscall.EPERM)
	}
	return 0
}

func clipTo(s string, n int64) string { return s[:max(0, min(int64(len(s)), n-1))] }

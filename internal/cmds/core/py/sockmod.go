package py

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/names"
)

// This file has the modules _socket and select. A socket reaches the pretend machine and its neighbours, and nothing else.

type sock struct {
	fd          int
	family, typ int64
	proto       int64
	limit       time.Duration // -1 is to wait
	opts        map[[2]int64]Value
	mind        runtime.Cleanup
}

var (
	sockT    = holding("_socket.socket")
	gaierror = newType("socket.gaierror", OSError)
	herror   = newType("socket.herror", OSError)
	pollT    = newType("select.poll")
	epollT   = newType("select.epoll")
)

func (*sock) pyType() *Type { return sockT }

func (s *sock) weight(w *weigher) int {
	for _, v := range s.opts {
		w.add(v)
	}
	return 160 + 80*len(s.opts)
}

// sockErr raises the error of a call on a socket, as a timeout if it has a limit.
func (s *sock) check(t *Thread, err error) {
	if err == syscall.EAGAIN && s.limit > 0 { //nolint:errorlint // of unix, which does not wrap
		t.throw(newExc(TimeoutError, "timed out"))
	}
	t.check(err)
}

// resolve finds the address of a name for a socket.
func (t *Thread) resolve(host string, family int64) []netip.Addr {
	switch host {
	case "":
		if family == unix.AFInet6 {
			return []netip.Addr{netip.IPv6Unspecified()}
		}
		return []netip.Addr{netip.IPv4Unspecified()}
	case "<broadcast>":
		return []netip.Addr{netip.MustParseAddr("255.255.255.255")}
	}
	var l []netip.Addr
	var err error
	t.away(func() { l, err = t.in.os.Resolve("python3", host) })
	if errors.Is(err, names.ErrNotFound) {
		t.throw(newExc(gaierror, int64(-2), "Name or service not known"))
	} else if err != nil {
		// a server that nobody here can name may be asked all the same
		if t.in.Fetch != nil {
			if t.far = t.asked(""); t.far.Serve != nil && t.far.At.IsValid() {
				return []netip.Addr{t.far.At}
			}
		}
		t.throw(newExc(gaierror, int64(-3), "Temporary failure in name resolution"))
	}
	var out []netip.Addr
	for _, a := range l {
		if family == 0 || family == unix.AFInet && a.Is4() || family == unix.AFInet6 && !a.Is4() {
			out = push(t, out, a)
		}
	}
	if len(out) == 0 {
		if family == unix.AFInet6 && len(l) > 0 {
			t.throw(newExc(gaierror, int64(-9), "Address family for hostname not supported"))
		}
		t.throw(newExc(gaierror, int64(-5), "No address associated with hostname"))
	}
	return out
}

func (s *sock) addr(t *Thread, v Value, what string) unix.Addr {
	if s.family == unix.AFUnix {
		if t.isBytes(v) {
			return unix.Addr{Path: t.copied(t.bytesOf(v))}
		}
		p := t.diskPath2(v)
		if len(p) > 107 {
			t.raise(OSError, "AF_UNIX path too long")
		}
		return unix.Addr{Path: p}
	}
	fam := map[int64]string{unix.AFInet: "AF_INET", unix.AFInet6: "AF_INET6"}[s.family]
	l, ok := v.(*Tuple)
	if !ok {
		t.raise(TypeError, "%s(): %s address must be tuple, not %s", what, fam, t.typeName(v))
	}
	if len(l.l) != 2 && (s.family != unix.AFInet6 || len(l.l) > 4 || len(l.l) < 2) {
		if s.family == unix.AFInet6 {
			t.raise(TypeError, "AF_INET6 address must be a tuple (host, port[, flowinfo[, scopeid]])")
		}
		t.raise(TypeError, "AF_INET address must be a pair (host, port)")
	}
	host := ""
	switch x := base(l.l[0]).(type) {
	case string:
		host = x
	case Bytes:
		host = string(x)
	default:
		t.raise(TypeError, "str, bytes or bytearray expected, not %s", t.typeName(x))
	}
	n := t.intOf(l.l[1])
	if n == nil {
		t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(l.l[1]))
	}
	port, ok := n.(int64)
	if !ok || port < 0 || port > 65535 {
		t.raise(OverflowError, "%s(): port must be 0-65535.", what)
	}
	return unix.Addr{AddrPort: netip.AddrPortFrom(t.resolve(host, s.family)[0], uint16(port))}
}

// diskPath2 is diskPath for the name of a socket, which may begin with a NUL.
func (t *Thread) diskPath2(v Value) string { return t.encode(t.fsText(v), "utf-8", "surrogateescape") }

func (s *sock) shown(a unix.Addr) Value {
	switch {
	case s.family == unix.AFUnix:
		return a.Path
	case !a.IsValid():
		if s.family == unix.AFInet6 {
			return NewTuple("::", int64(0), int64(0), int64(0))
		}
		return NewTuple("0.0.0.0", int64(0))
	case s.family == unix.AFInet6:
		return NewTuple(a.Addr().String(), int64(a.Port()), int64(0), int64(0))
	}
	return NewTuple(a.Addr().Unmap().String(), int64(a.Port()))
}

func (s *sock) set(t *Thread, d time.Duration) {
	s.limit = d
	_ = t.in.os.Block(s.fd, d != 0)
	_ = t.in.os.Limit(s.fd, max(d, 0), false)
	_ = t.in.os.Limit(s.fd, max(d, 0), true)
}

func (t *Thread) timeoutArg(v Value) time.Duration {
	if v == nil || v == None {
		return -1
	}
	f := t.float(v)
	if f < 0 {
		t.raise(ValueError, "Timeout value out of range")
	}
	return time.Duration(min(f, 1e9) * 1e9)
}

// again does something that may be broken off by a signal.
func (t *Thread) again(f func() error) (err error) {
	for {
		t.away(func() { err = f() })
		if err != syscall.EINTR { //nolint:errorlint // of unix, which does not wrap
			return err
		}
		t.stopped()
		t.runSignals()
	}
}

func (s *sock) recv(t *Thread, n, flags int64) []byte {
	if n < 0 {
		t.raise(ValueError, "negative buffersize in recv")
	}
	t.sized(int(min(n, 1<<20)))
	var b []byte
	from := s.fd // which another thread may close meanwhile
	s.check(t, t.again(func() (err error) {
		b, err = t.in.os.Recv(from, int(min(n, 1<<20)), flags&2 != 0, flags&0x40 != 0)
		return err
	}))
	if flags&0x100 != 0 { // MSG_WAITALL
		for int64(len(b)) < n {
			var c []byte
			s.check(t, t.again(func() (err error) {
				c, err = t.in.os.Recv(from, int(n)-len(b), false, false)
				return err
			}))
			if len(c) == 0 {
				break
			}
			b = push(t, b, c...)
		}
	}
	return b
}

func (s *sock) send(t *Thread, b []byte) int {
	fd := s.fd // which another thread may close meanwhile
	n, err := t.inPieces(b, func(p []byte) (k int, err error) {
		err = t.again(func() (err error) { k, err = t.in.os.Write(fd, p); return err })
		return k, err
	})
	s.check(t, err)
	return n
}

func init() {
	c := sockT
	c.make = func(*Thread, []Value, *Kw) Value { return &sock{fd: -1, limit: -1} }
	c.def("__init__", "family=, type=, proto=, fileno=", func(t *Thread, a []Value) Value {
		s := a[0].(*sock)
		num := func(v Value, def int64) int64 {
			if v == nil {
				return def
			}
			if n := t.index(v); n != -1 {
				return n
			}
			return def
		}
		s.family, s.typ, s.proto = num(a[1], 2), num(a[2], 1), num(a[3], 0)
		if a[4] != nil && a[4] != None {
			s.fd = int(t.index(a[4]))
			f, k, ok := t.in.os.IsSocket(s.fd)
			if !ok {
				t.check(syscall.ENOTSOCK)
			}
			if a[1] == nil || t.index(a[1]) == -1 {
				s.family = int64(f)
			}
			if a[2] == nil || t.index(a[2]) == -1 {
				s.typ = int64(k)
			}
			s.mind = loose(t.in.os, s, s.fd)
			return None
		}
		if s.family == 17 || s.family == 16 { // packets below IP, and netlink
			if s.family == 17 && t.in.os.Sh.User.UID != 0 {
				t.throw(osError(1))
			}
			t.unknown(t.cat("a socket of family ", formatInt(s.family)))
			t.throw(osError(97))
		}
		t.spare()
		fd, err := t.in.os.Socket(int(s.family), int(s.typ))
		t.check(err)
		s.fd, s.mind = fd, loose(t.in.os, s, fd)
		s.typ &= 0xf
		if t.in.sockLimit != 0 {
			s.set(t, t.in.sockLimit)
		}
		return None
	})
	self := func(v Value) *sock { return v.(*sock) }
	for _, k := range []string{"family", "type", "proto"} {
		c.attr(k, func(_ *Thread, v Value) Value {
			return map[string]int64{"family": self(v).family, "type": self(v).typ, "proto": self(v).proto}[k]
		})
	}
	c.attr("timeout", func(_ *Thread, v Value) Value {
		if d := self(v).limit; d >= 0 {
			return d.Seconds()
		}
		return None
	})
	c.def("fileno", "", func(_ *Thread, a []Value) Value { return int64(self(a[0]).fd) })
	c.def("detach", "", func(_ *Thread, a []Value) Value {
		s := self(a[0])
		n := s.fd
		s.fd = -1
		s.mind.Stop()
		return int64(n)
	})
	c.def("close", "", func(t *Thread, a []Value) Value {
		s := self(a[0])
		if n := s.fd; n >= 0 {
			s.fd = -1
			s.mind.Stop()
			t.check(t.in.os.Close(n))
		}
		return None
	})
	c.def("settimeout", "timeout, /", func(t *Thread, a []Value) Value { self(a[0]).set(t, t.timeoutArg(a[1])); return None })
	c.def("gettimeout", "", func(t *Thread, a []Value) Value { return t.getattr(a[0], "timeout") })
	c.def("setblocking", "flag, /", func(t *Thread, a []Value) Value {
		d := time.Duration(-1)
		if !t.truth(a[1]) {
			d = 0
		}
		self(a[0]).set(t, d)
		return None
	})
	c.def("getblocking", "", func(_ *Thread, a []Value) Value { return self(a[0]).limit != 0 })
	connect := func(t *Thread, a []Value) error {
		s := self(a[0])
		to := s.addr(t, a[1], "connect")
		if s.limit > 0 {
			_ = t.in.os.Limit(s.fd, s.limit, true)
		}
		if t.in.Fetch != nil && s.typ == 1 {
			host := to.Path
			if l, ok := a[1].(*Tuple); ok && len(l.l) > 1 {
				host = t.cat(t.str(l.l[0]), ":", t.str(l.l[1]))
			}
			if t.far.Serve == nil || t.far.At != to.Addr() {
				t.far = t.asked(host)
			}
			if a := t.far; a.Serve != nil {
				t.far = unix.Answer{}
				return t.in.os.Carry(s.fd, to, a)
			}
		}
		at := s.fd
		err := t.again(func() error { return t.in.os.Connect(at, to) })
		if err == syscall.ETIMEDOUT && s.limit > 0 { //nolint:errorlint // of unix, which does not wrap
			t.throw(newExc(TimeoutError, "timed out"))
		}
		return err
	}
	c.def("connect", "address, /", func(t *Thread, a []Value) Value { t.check(connect(t, a)); return None })
	c.def("connect_ex", "address, /", func(t *Thread, a []Value) Value {
		var err error
		if o := t.catch(func() { err = connect(t, a) }, TimeoutError); o != nil {
			return int64(11)
		}
		if err != nil {
			t.stopped()
			return errnoOf(err)
		}
		return int64(0)
	})
	c.def("bind", "address, /", func(t *Thread, a []Value) Value {
		s := self(a[0])
		t.sync()
		t.check(t.in.os.Bind(s.fd, s.addr(t, a[1], "bind")))
		return None
	})
	c.def("listen", "backlog=, /", func(t *Thread, a []Value) Value {
		n := 128
		if a[1] != nil {
			n = int(min(t.index(a[1]), 4096))
		}
		t.check(t.in.os.Listen(self(a[0]).fd, n))
		return None
	})
	c.def("_accept", "", func(t *Thread, a []Value) Value {
		s := self(a[0])
		var fd int
		var from unix.Addr
		t.sync()
		at := s.fd
		s.check(t, t.again(func() (err error) { fd, from, err = t.in.os.Accept(at); return err }))
		return NewTuple(int64(fd), s.shown(from))
	})
	c.def("recv", "bufsize, flags=, /", func(t *Thread, a []Value) Value {
		return Bytes(t.copied(self(a[0]).recv(t, t.index(a[1]), t.flag(a[2]))))
	})
	c.def("recvfrom", "bufsize, flags=, /", func(t *Thread, a []Value) Value {
		s := self(a[0])
		b := s.recv(t, t.index(a[1]), t.flag(a[2]))
		return NewTuple(Bytes(t.copied(b)), s.shown(t.in.os.From(s.fd)))
	})
	for _, name := range []string{"recv_into", "recvfrom_into"} {
		c.def(name, "buffer, nbytes=, flags=", func(t *Thread, a []Value) Value {
			s := self(a[0])
			to := t.writable(a[1])
			if n := t.flag(a[2]); n > 0 && int(n) < len(to.b) {
				to.b = to.b[:n]
			}
			n := int64(to.put(s.recv(t, int64(len(to.b)), t.flag(a[3]))))
			if name == "recv_into" {
				return n
			}
			return NewTuple(n, s.shown(t.in.os.From(s.fd)))
		})
	}
	c.def("recvmsg", "bufsize, ancbufsize=, flags=, /", func(t *Thread, a []Value) Value {
		return NewTuple(Bytes(t.copied(self(a[0]).recv(t, t.index(a[1]), t.flag(a[3])))), &List{}, int64(0), None)
	})
	c.def("send", "data, flags=, /", func(t *Thread, a []Value) Value { return int64(self(a[0]).send(t, t.bytesOf(a[1]))) })
	c.def("sendall", "data, flags=, /", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[1])
		for len(b) > 0 {
			b = b[self(a[0]).send(t, b):]
		}
		return None
	})
	c.def("sendmsg", "buffers, ancdata=, flags=, address=, /", func(t *Thread, a []Value) Value {
		var b []byte
		for _, x := range t.list(a[1]) {
			b = push(t, b, t.bytesOf(x)...)
		}
		return int64(self(a[0]).send(t, b))
	})
	c.def("sendto", "data, flags, address=, /", func(t *Thread, a []Value) Value {
		s := self(a[0])
		if a[3] == nil {
			a[3] = a[2]
		}
		b := t.bytesOf(a[1])
		to := s.addr(t, a[3], "sendto")
		if t.in.Fetch != nil {
			t.asked("udp " + to.String())
		}
		n, err := t.in.os.SendTo(s.fd, b, to)
		s.check(t, err)
		return int64(n)
	})
	c.def("shutdown", "how, /", func(t *Thread, a []Value) Value {
		t.check(t.in.os.Shutdown(self(a[0]).fd, int(t.index(a[1]))))
		return None
	})
	c.def("getsockname", "", func(t *Thread, a []Value) Value {
		at, _, _, err := t.in.os.Names(self(a[0]).fd)
		t.check(err)
		return self(a[0]).shown(at)
	})
	c.def("getpeername", "", func(t *Thread, a []Value) Value {
		_, peer, ok, err := t.in.os.Names(self(a[0]).fd)
		t.check(err)
		if !ok {
			t.throw(osError(107))
		}
		return self(a[0]).shown(peer)
	})
	c.def("setsockopt", "level, optname, value, optlen=, /", func(t *Thread, a []Value) Value {
		s := self(a[0])
		if s.fd < 0 {
			t.check(syscall.EBADF)
		}
		if s.opts == nil {
			s.opts = map[[2]int64]Value{}
		}
		k := [2]int64{t.index(a[1]), t.index(a[2])}
		if len(s.opts) < 100 {
			s.opts[k] = a[3]
		}
		if k[0] == 1 && (k[1] == 20 || k[1] == 21) && t.isBytes(a[3]) { // SO_RCVTIMEO, SO_SNDTIMEO
			if b := t.bytesOf(a[3]); len(b) == 16 {
				l := t.unpackStruct("=qq", b)
				d := time.Duration(l[0].(int64))*time.Second + time.Duration(l[1].(int64))*time.Microsecond
				_ = t.in.os.Limit(s.fd, d, k[1] == 21)
			}
		}
		return None
	})
	c.def("getsockopt", "level, optname, buflen=, /", func(t *Thread, a []Value) Value {
		s := self(a[0])
		if s.fd < 0 {
			t.check(syscall.EBADF)
		}
		k := [2]int64{t.index(a[1]), t.index(a[2])}
		var v Value = int64(0)
		switch {
		case k == [2]int64{1, 4}: // SO_ERROR
			if err := t.in.os.Failed(s.fd); err != nil {
				v = errnoOf(err)
			}
		case k == [2]int64{1, 3}:
			v = s.typ
		case k == [2]int64{1, 7}:
			v = int64(16384)
		case k == [2]int64{1, 8}:
			v = int64(131072)
		case s.opts[k] != nil:
			v = s.opts[k]
		}
		if a[3] != nil && t.index(a[3]) > 0 {
			if n, ok := v.(int64); ok {
				v = Bytes(t.packStruct("=i", []Value{n}))
			}
		}
		return v
	})
	c.def("ioctl", "*args", func(*Thread, []Value) Value { return None })

	m := library("_socket", nil)
	m.constants("_socket")
	m.set("socket", sockT)
	m.set("SocketType", sockT)
	m.set("error", OSError)
	m.set("timeout", TimeoutError)
	m.set("gaierror", gaierror)
	m.set("herror", herror)
	m.set("has_ipv6", true)
	m.set("CAPI", None)
	m.set("BDADDR_ANY", "00:00:00:00:00:00")
	m.set("BDADDR_LOCAL", "00:00:00:FF:FF:FF")
	m.fn("close", "fd, /", func(t *Thread, a []Value) Value { t.check(t.in.os.Close(int(t.index(a[0])))); return None })
	m.fn("dup", "fd, /", func(t *Thread, a []Value) Value {
		n, err := t.in.os.Dup(int(t.index(a[0])), 0)
		t.check(err)
		return int64(n)
	})
	m.fn("socketpair", "family=, type=, proto=, /", func(t *Thread, a []Value) Value {
		t.spare()
		x, y, err := t.in.os.Pair()
		t.check(err)
		mk := func(fd int) Value {
			s := &sock{fd: fd, family: 1, typ: 1, limit: -1}
			s.mind = loose(t.in.os, s, fd)
			return s
		}
		return NewTuple(mk(x), mk(y))
	})
	m.fn("getdefaulttimeout", "", func(t *Thread, _ []Value) Value {
		if d := t.in.sockLimit; d > 0 {
			return d.Seconds()
		}
		return None
	})
	m.fn("setdefaulttimeout", "timeout, /", func(t *Thread, a []Value) Value { t.in.sockLimit = t.timeoutArg(a[0]); return None })
	m.fn("gethostname", "", func(t *Thread, _ []Value) Value { return t.in.Kernel[1] })
	m.fn("sethostname", "name, /", func(t *Thread, _ []Value) Value {
		if t.in.os.Sh.User.UID != 0 {
			t.throw(osError(1))
		}
		return None
	})
	m.fn("gethostbyname", "hostname, /", func(t *Thread, a []Value) Value {
		return t.resolve(t.wantStr(a[0], "gethostbyname", 1), unix.AFInet)[0].String()
	})
	m.fn("gethostbyname_ex", "hostname, /", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, x := range t.resolve(t.str(a[0]), unix.AFInet) {
			l.l = t.push(l.l, x.String())
		}
		return NewTuple(a[0], &List{}, l)
	})
	reverse := func(t *Thread, a netip.Addr) string {
		if a.IsLoopback() {
			return "localhost"
		}
		b, _ := t.fileText("/etc/hosts")
		for l := range strings.Lines(b) {
			if f := t.fields(l); len(f) > 1 && f[0] == a.String() {
				return f[1]
			}
		}
		return names.Reverse(t.in.os.Sh.Deps, a)
	}
	m.fn("gethostbyaddr", "ip_address, /", func(t *Thread, a []Value) Value {
		x := t.resolve(t.str(a[0]), 0)[0]
		n := reverse(t, x)
		if n == "" {
			t.throw(newExc(herror, int64(1), "Unknown host"))
		}
		return NewTuple(n, &List{}, NewList(x.String()))
	})
	m.fn("getnameinfo", "sockaddr, flags, /", func(t *Thread, a []Value) Value {
		l := t.list(a[0])
		x := t.resolve(t.str(l[0]), 0)[0]
		flags := t.index(a[1])
		n, port := "", t.index(l[1])
		if flags&1 == 0 {
			n = reverse(t, x)
		}
		if n == "" {
			n = x.String()
		}
		s := formatInt(port)
		if flags&2 == 0 {
			if v, ok := services[port]; ok {
				s = v
			}
		}
		return NewTuple(n, s)
	})
	m.fn("getaddrinfo", "host, port, family=, type=, proto=, flags=", func(t *Thread, a []Value) Value {
		family, kind, proto, flags := t.flag(a[2]), t.flag(a[3]), t.flag(a[4]), t.flag(a[5])
		port := int64(0)
		switch x := base(orNone(a[1])).(type) {
		case string:
			n, err := strconv.ParseInt(x, 10, 32)
			if err != nil {
				for k, v := range services {
					if v == x {
						n, err = k, nil
					}
				}
			}
			if err != nil {
				t.throw(newExc(gaierror, int64(-8), "Servname not supported for ai_socktype"))
			}
			port = n
		case Bytes:
			port, _ = strconv.ParseInt(string(x), 10, 32)
		case noneT:
		default:
			port = t.index(x)
		}
		host := ""
		switch x := base(a[0]).(type) {
		case string:
			host = x
		case Bytes:
			host = string(x)
		case noneT:
			host = "127.0.0.1"
			if flags&1 != 0 {
				host = ""
			}
		}
		if a[0] != None && host == "" {
			t.throw(newExc(gaierror, int64(-2), "Name or service not known"))
		}
		if _, err := netip.ParseAddr(host); flags&4 != 0 && err != nil {
			t.throw(newExc(gaierror, int64(-2), "Name or service not known"))
		}
		out := &List{}
		for _, x := range t.resolve(host, family) {
			for _, k := range [][2]int64{{1, 6}, {2, 17}, {3, 0}} {
				if kind != 0 && k[0] != kind || proto != 0 && k[1] != proto {
					continue
				}
				f, to := int64(2), NewTuple(x.String(), port)
				if !x.Is4() {
					f, to = 10, NewTuple(x.String(), port, int64(0), int64(0))
				}
				out.l = t.push(out.l, NewTuple(f, k[0], k[1], "", to))
			}
		}
		return out
	})
	m.fn("getservbyname", "servicename, protocolname=, /", func(t *Thread, a []Value) Value {
		for k, v := range services {
			if v == a[0] {
				return k
			}
		}
		t.raise(OSError, "service/proto not found")
		return nil
	})
	m.fn("getservbyport", "port, protocolname=, /", func(t *Thread, a []Value) Value {
		if s, ok := services[t.index(a[0])]; ok {
			return s
		}
		t.raise(OSError, "port/proto not found")
		return nil
	})
	m.fn("getprotobyname", "protocolname, /", func(t *Thread, a []Value) Value {
		if n, ok := map[Value]int64{"ip": 0, "icmp": 1, "tcp": 6, "udp": 17, "ipv6-icmp": 58}[a[0]]; ok {
			return n
		}
		t.raise(OSError, "protocol not found")
		return nil
	})
	swap := func(name string, size int) {
		m.fn(name, "x, /", func(t *Thread, a []Value) Value {
			n := t.index(a[0])
			if n < 0 {
				t.raise(OverflowError, "%s: can't convert negative Python int to C %d-bit unsigned integer", name, size*8)
			}
			if n >= 1<<(8*size) {
				t.raise(OverflowError, "%s: Python int too large to convert to C %d-bit unsigned integer", name, size*8)
			}
			r := int64(0)
			for range size {
				r = r<<8 | n&0xff
				n >>= 8
			}
			return r
		})
	}
	swap("htons", 2)
	swap("ntohs", 2)
	swap("htonl", 4)
	swap("ntohl", 4)
	m.fn("inet_aton", "ip_addr, /", func(t *Thread, a []Value) Value {
		b, ok := inetAton(t.str(a[0]))
		if !ok {
			t.raise(OSError, "illegal IP address string passed to inet_aton")
		}
		return Bytes(t.copied(b))
	})
	m.fn("inet_ntoa", "packed_ip, /", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[0])
		if len(b) != 4 {
			t.raise(OSError, "packed IP wrong length")
		}
		return netip.AddrFrom4([4]byte(b)).String()
	})
	m.fn("inet_pton", "address_family, ip_string, /", func(t *Thread, a []Value) Value {
		x, err := netip.ParseAddr(t.str(a[1]))
		if f := t.index(a[0]); err != nil || f == 2 && !x.Is4() || f == 10 && x.Is4() {
			t.raise(OSError, "illegal IP address string passed to inet_pton")
		}
		return Bytes(t.copied(x.AsSlice()))
	})
	m.fn("inet_ntop", "address_family, packed_ip, /", func(t *Thread, a []Value) Value {
		x, ok := netip.AddrFromSlice(t.bytesOf(a[1]))
		if !ok || (t.index(a[0]) == 2) != x.Is4() {
			t.raise(ValueError, "invalid length of packed IP address string")
		}
		return x.String()
	})
	m.fn("CMSG_LEN", "length, /", func(t *Thread, a []Value) Value { return t.index(a[0]) + 16 })
	m.fn("CMSG_SPACE", "length, /", func(t *Thread, a []Value) Value { return (t.index(a[0])+7)&^7 + 16 })
	links := func(t *Thread) (l []string) {
		b, _ := t.fileText("/proc/net/dev")
		for x := range strings.Lines(b) {
			if n, _, ok := strings.Cut(x, ":"); ok {
				l = push(t, l, strings.TrimSpace(n))
			}
		}
		if l == nil {
			l = []string{"lo"}
		}
		return l
	}
	m.fn("if_nameindex", "", func(t *Thread, _ []Value) Value {
		out := &List{}
		for i, n := range links(t) {
			out.l = t.push(out.l, NewTuple(int64(i+1), n))
		}
		return out
	})
	m.fn("if_nametoindex", "oname, /", func(t *Thread, a []Value) Value {
		for i, n := range links(t) {
			if n == a[0] {
				return int64(i + 1)
			}
		}
		t.raise(OSError, "no interface with this name")
		return nil
	})
	m.fn("if_indextoname", "index, /", func(t *Thread, a []Value) Value {
		if l, i := links(t), t.index(a[0]); i > 0 && int(i) <= len(l) {
			return l[i-1]
		}
		t.throw(osError(6))
		return nil
	})
	selecting()
}

func (t *Thread) flag(v Value) int64 {
	if v == nil {
		return 0
	}
	return t.index(v)
}

// services are the ports that getservbyname knows, of /etc/services.
var services = map[int64]string{20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 69: "tftp", 79: "finger", 80: "http", 88: "kerberos", 110: "pop3", 111: "sunrpc", 113: "auth", 123: "ntp", 143: "imap2", 161: "snmp", 162: "snmp-trap", 179: "bgp", 389: "ldap", 443: "https", 445: "microsoft-ds", 465: "submissions", 514: "shell", 515: "printer", 546: "dhcpv6-client", 587: "submission", 631: "ipp", 636: "ldaps", 853: "domain-s", 873: "rsync", 989: "ftps-data", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "ms-sql-s", 1883: "mqtt", 2049: "nfs", 2181: "cisco-sccp", 3128: "http-proxy", 3306: "mysql", 3389: "ms-wbt-server", 3690: "svn", 5060: "sip", 5222: "xmpp-client", 5432: "postgresql", 5672: "amqp", 6379: "redis", 6443: "", 8080: "http-alt", 9418: "git", 11211: "memcached"}

// asked records an address that the program connects to, with the web request if that is what it is for.
func (t *Thread) asked(host string) unix.Answer {
	in := t.in
	for f := t.frame; f != nil; f = f.back {
		if !f.code.src.lib || (f.code.name != "_send_request" || !strings.HasSuffix(f.code.src.name, "/http/client.py")) && (f.code.name != "_make_request" || !strings.HasSuffix(f.code.src.name, "/urllib3/connectionpool.py")) {
			continue
		}
		v := func(name string) Value {
			for i, n := range f.code.vars {
				if n == name {
					x := f.locals[i]
					if c, ok := x.(*cell); ok {
						return c.v
					}
					return x
				}
			}
			return nil
		}
		method, _ := v("method").(string)
		u, _ := base(v("url")).(string)
		scheme := "http://"
		for g := t.frame; g != f && g != nil; g = g.back {
			if g.code.qual == "HTTPSConnection.connect" {
				scheme = "https://"
			}
		}
		if o, ok := t.selfOf(f).(*Object); ok && o.dict != nil {
			if h, ok := o.dict.Str("host"); ok {
				name := t.str(h)
				if n, ok := o.dict.Str("port"); ok && n != int64(80) && n != int64(443) {
					name = t.cat(name, ":", t.str(n))
				}
				if strings.HasPrefix(o.cls.name, "HTTPSConnection") {
					scheme = "https://"
				}
				if !strings.Contains(u, "://") {
					u = t.cat(scheme, name, u)
				}
			}
		}
		head := map[string]string{}
		t.catch(func() {
			t.eachItem(v("headers"), func(k, x Value) { head[t.str(k)] = t.str(x) })
		})
		var body []byte
		switch b := base(v("body")).(type) {
		case string:
			body = t.octets(b)
		case Bytes:
			body = t.octets(string(b))
		}
		return in.Fetch(in.os.Ctx, method, u, head, body)
	}
	if host != "" {
		return in.Fetch(in.os.Ctx, "", host, nil, nil)
	}
	return unix.Answer{}
}

func (p *poller) weight(*weigher) int { return 200 + 80*len(p.fds) }

type poller struct {
	fds  map[int]int64
	of   map[int]*unix.File // what the descriptors stood for: an epoll forgets what is closed
	list []int
	fd   int
	edge bool
	over bool
}

func (p *poller) pyType() *Type {
	if p.edge {
		return epollT
	}
	return pollT
}

// fdOf is the descriptor of a file, a socket or a number.
func (t *Thread) fdOf(v Value) int {
	if n := t.intOf(v); n != nil {
		fd := t.index(n)
		if fd < 0 {
			t.raise(ValueError, "file descriptor cannot be a negative integer (%d)", fd)
		}
		return int(fd)
	}
	f := t.attr(v, "fileno")
	if f == nil {
		t.raise(TypeError, "argument must be an int, or have a fileno() method.")
	}
	n := t.index(t.call(f, nil, nil))
	if n < 0 {
		t.raise(ValueError, "file descriptor cannot be a negative integer (%d)", n)
	}
	return int(n)
}

// poll waits for descriptors. What a file has read but not handed out does not count, as it does not for select(2).
func (t *Thread) poll(r, w []int, limit time.Duration) (rs, ws []int) {
	t.sync()
	end := time.Now().Add(limit)
	for {
		var err error
		t.away(func() { rs, ws, err = t.in.os.Poll(r, w, limit) })
		if err != syscall.EINTR { //nolint:errorlint // of unix, which does not wrap
			t.check(err)
			return rs, ws
		}
		t.stopped()
		t.runSignals()
		if limit >= 0 {
			limit = max(0, time.Until(end))
		}
	}
}

func selecting() {
	m := library("select", nil)
	m.constants("select")
	m.set("error", OSError)
	m.fn("select", "rlist, wlist, xlist, timeout=, /", func(t *Thread, a []Value) Value {
		limit := t.timeoutArg(a[3])
		var fds [2][]int
		var objs [2][]Value
		for i := range 2 {
			for _, v := range t.list(a[i]) {
				fds[i] = push(t, fds[i], t.fdOf(v))
				objs[i] = t.push(objs[i], v)
			}
		}
		t.list(a[2])
		r, w := t.poll(fds[0], fds[1], limit)
		out := [2]*List{{}, {}}
		for i, got := range [][]int{r, w} {
			for j, fd := range fds[i] {
				for _, g := range got {
					if g == fd {
						out[i].l = t.push(out[i].l, objs[i][j])
						break
					}
				}
			}
		}
		return NewTuple(out[0], out[1], &List{})
	})
	const in, out, all = 1, 4, 1 | 4
	for _, c := range []*Type{pollT, epollT} {
		self := func(v Value) *poller { return v.(*poller) }
		add := func(t *Thread, a []Value) Value {
			p, fd := self(a[0]), t.fdOf(a[1])
			f, err := t.in.os.File(fd)
			_, have := p.fds[fd]
			if c == epollT {
				t.check(err)
				if have && p.of[fd] == f {
					t.throw(osError(17))
				}
				p.of[fd] = f
			}
			if !have {
				t.charge(80)
				p.list = push(t, p.list, fd)
			}
			p.fds[fd] = all | 2
			if a[2] != nil {
				p.fds[fd] = t.index(a[2])
			}
			return None
		}
		c.def("register", "fd, eventmask=, /", add)
		c.def("modify", "fd, eventmask, /", func(t *Thread, a []Value) Value {
			p, fd := self(a[0]), t.fdOf(a[1])
			if _, ok := p.fds[fd]; !ok {
				t.throw(osError(2))
			}
			p.fds[fd] = t.index(a[2])
			return None
		})
		c.def("unregister", "fd, /", func(t *Thread, a []Value) Value {
			p, fd := self(a[0]), t.fdOf(a[1])
			if _, ok := p.fds[fd]; !ok {
				if c == pollT {
					t.throw(newExc(KeyError, int64(fd)))
				}
				t.throw(osError(2))
			}
			delete(p.fds, fd)
			for i, x := range p.list {
				if x == fd {
					p.list = push(t, p.list[:i:i], p.list[i+1:]...)
					break
				}
			}
			return None
		})
		wait := func(t *Thread, p *poller, limit time.Duration) Value {
			var r, w []int
			gone := &List{}
			for _, fd := range p.list {
				if f, err := t.in.os.File(fd); err != nil || c == epollT && f != p.of[fd] {
					if c == pollT {
						gone.l = t.push(gone.l, NewTuple(int64(fd), int64(0x20)))
					}
					continue
				}
				if p.fds[fd]&(in|2) != 0 {
					r = push(t, r, fd)
				}
				if p.fds[fd]&out != 0 {
					w = push(t, w, fd)
				}
			}
			if len(gone.l) > 0 {
				limit = 0
			}
			r, w = t.poll(r, w, limit)
			got := map[int]int64{}
			for _, fd := range r {
				got[fd] |= in
			}
			for _, fd := range w {
				got[fd] |= out
			}
			l := gone
			for _, fd := range p.list {
				if got[fd] != 0 {
					l.l = t.push(l.l, NewTuple(int64(fd), got[fd]))
				}
			}
			return l
		}
		c.def("poll", "timeout=, maxevents=", func(t *Thread, a []Value) Value {
			limit := time.Duration(-1)
			if a[1] != nil && a[1] != None {
				if f := t.float(a[1]); f >= 0 {
					if c == pollT {
						f /= 1000
					}
					limit = time.Duration(min(f, 1e9) * 1e9)
				}
			}
			return wait(t, self(a[0]), limit)
		})
	}
	over := func(t *Thread, a []Value) Value {
		if p := a[0].(*poller); !p.over {
			p.over = true
			_ = t.in.os.Close(p.fd)
		}
		return None
	}
	epollT.def("close", "", over)
	epollT.def("fileno", "", func(_ *Thread, a []Value) Value { return int64(a[0].(*poller).fd) })
	epollT.def("__enter__", "", func(_ *Thread, a []Value) Value { return a[0] })
	epollT.def("__exit__", "*args", over)
	epollT.attr("closed", func(_ *Thread, v Value) Value { return v.(*poller).over })
	m.fn("poll", "", func(t *Thread, _ []Value) Value { t.charge(200); return &poller{fds: map[int]int64{}} })
	epollT.make = func(t *Thread, _ []Value, _ *Kw) Value {
		fd, err := t.in.os.Hole("eventpoll")
		t.check(err)
		return &poller{fds: map[int]int64{}, of: map[int]*unix.File{}, fd: fd, edge: true}
	}
	m.set("epoll", epollT)
}

// inetAton reads an address as inet_aton(3) does: up to four numbers in C's notation, the last of which fills what is
// left, and anything after a blank.
func inetAton(s string) (b []byte, ok bool) {
	if i := strings.IndexAny(s, " \t\n\r\f\v"); i >= 0 {
		s = s[:i]
	}
	l := strings.SplitN(s, ".", 5)
	if len(l) > 4 || strings.ContainsAny(s, "_oOB") {
		return nil, false
	}
	x := uint64(0)
	for i, w := range l {
		n, err := strconv.ParseUint(w, 0, 32)
		if left := 8 * (5 - len(l)); err != nil || i < len(l)-1 && n > 255 || i == len(l)-1 && n >= 1<<left {
			return nil, false
		} else if i == len(l)-1 {
			x = x<<left | n
		} else {
			x = x<<8 | n
		}
	}
	return binary.BigEndian.AppendUint32(nil, uint32(x)), true
}

// pours has shutil.copyfileobj give a large file to a socket as a whole: see unix.Proc.Pour. What it was before does the
// rest.
func pours(m *Module) {
	was, _ := m.d.Str("copyfileobj")
	m.d.SetStr("copyfileobj", fn("copyfileobj", "fsrc, fdst, length=", func(t *Thread, a []Value) Value {
		if from, ok := base(a[0]).(*buffered); ok && from.file != nil && from.r && !from.closed {
			if to, ok := base(orNone(t.attr(a[1], "_sock"))).(*sock); ok {
				off := t.index(t.method(a[0], "tell"))
				if i, err := t.in.os.Stat(from.file.fd); err == nil && i.Len()-off > 1<<20 {
					t.sync()
					var err error
					if t.away(func() { _, err = t.in.os.Pour(to.fd, from.file.fd, off) }); !errors.Is(err, unix.ErrNotPoured) {
						from.in = nil
						t.check(err)
						return None
					}
				}
			}
		}
		if a[2] == nil {
			a = a[:2]
		}
		return t.call(was, a, nil)
	}))
}

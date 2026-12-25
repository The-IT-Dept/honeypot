package py

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/py/lib"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file is _ssl. Go's TLS runs over the pretend machine's sockets, or over the buffers that asyncio fills.

type sslContext struct {
	proto, options, flags, mode, least, most, hostFlags int64
	check                                               bool
	pool                                                *x509.CertPool
	roots                                               []*x509.Certificate
	certs                                               []tls.Certificate
	alpn                                                []string
	more                                                map[string]Value // attributes that only a program looks at
}

type sslConn struct {
	c      *tls.Conn
	wire   net.Conn
	bio    *bioWire // or nil
	server bool
	host   string
	owner  Value
	ctx    *Object
	done   bool
	verify *atomic.Pointer[error] // what is wrong with the certificate, which is found out without the lock
}

// fork gives a child the same connection, as it has the same socket.
func (s *sslConn) fork(c *copier) Value {
	n := *s
	return made(c, s, &n, func() { n.owner, n.ctx = c.v(s.owner), one(c, s.ctx) })
}

type memBIO struct {
	mu  sync.Mutex // what TLS does reads and writes here beside the program
	b   []byte
	eof bool
}

// take reads up to as much as fits in b.
func (m *memBIO) take(b []byte) (n int, eof bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n = copy(b, m.b)
	m.b = m.b[n:]
	return n, m.eof
}

// put adds b, unless there is too much already.
func (m *memBIO) put(b []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.b)+len(b) > maxText/4 {
		return false
	}
	m.b = append(m.b, b...)
	return true
}

func (m *memBIO) state() (n int, eof bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.b), m.eof
}

func (m *memBIO) end() { m.mu.Lock(); m.eof = true; m.mu.Unlock() }

func (m *memBIO) fork(c *copier) Value {
	m.mu.Lock()
	defer m.mu.Unlock()
	return made(c, m, &memBIO{b: slices.Clone(m.b), eof: m.eof}, nil)
}

var (
	sslError     = excType("ssl.SSLError", OSError)
	sslZero      = excType("ssl.SSLZeroReturnError", sslError)
	sslWantRead  = excType("ssl.SSLWantReadError", sslError)
	sslWantWrite = excType("ssl.SSLWantWriteError", sslError)
	sslSyscall   = excType("ssl.SSLSyscallError", sslError)
	sslEOF       = excType("ssl.SSLEOFError", sslError)
	sslCertError = excType("ssl.SSLCertVerificationError", sslError, "verify_code", "verify_message")
	sslContextT  = holding("_ssl._SSLContext")
	sslSocketT   = newType("_ssl._SSLSocket")
	memBioT      = newType("_ssl.MemoryBIO")
	certT        = newType("_ssl.Certificate")
	sslSessionT  = newType("_ssl.SSLSession")
)

func (*sslConn) pyType() *Type    { return sslSocketT }
func (*sslContext) pyType() *Type { return sslContextT }
func (*memBIO) pyType() *Type     { return memBioT }

func (m *memBIO) weight(*weigher) int { n, _ := m.state(); return n }
func (*sslConn) weight(*weigher) int  { return 64 << 10 }
func (x *sslContext) weight(w *weigher) int {
	for _, v := range x.more {
		w.add(v)
	}
	return 4096
}

// sslFail raises an error of OpenSSL's.
func (t *Thread) sslFail(c *Type, code int64, reason, text string) {
	o := newExc(c, code, t.cat("[SSL: ", reason, "] ", text, " (_ssl.c:1000)"))
	o.dict.SetStr("reason", reason)
	o.dict.SetStr("library", "SSL")
	t.throw(o)
}

// sockWire carries TLS over a socket of the pretend machine.
type sockWire struct {
	in *Interp
	fd int
}

type wireAddr struct{}

func (wireAddr) Network() string { return "tcp" }
func (wireAddr) String() string  { return "" }

func (w sockWire) Read(b []byte) (int, error) {
	d, err := w.in.os.Recv(w.fd, len(b), false, false)
	if err == nil && len(d) == 0 {
		return 0, io.EOF
	}
	return copy(b, d), err
}
func (w sockWire) Write(b []byte) (n int, err error) {
	for n < len(b) && err == nil {
		var k int
		k, err = w.in.os.Write(w.fd, b[n:])
		n += k
	}
	return n, err
}
func (sockWire) Close() error                     { return nil }
func (sockWire) LocalAddr() net.Addr              { return wireAddr{} }
func (sockWire) RemoteAddr() net.Addr             { return wireAddr{} }
func (sockWire) SetDeadline(time.Time) error      { return nil }
func (sockWire) SetReadDeadline(time.Time) error  { return nil }
func (sockWire) SetWriteDeadline(time.Time) error { return nil }

// bioWire carries TLS over two buffers. What TLS does runs beside the program, which goes on when it wants more input.
type bioWire struct {
	sockWire
	mu      sync.Mutex
	cond    *sync.Cond
	in, out *memBIO
	need    bool // TLS waits for input
	shut    bool
	job     bool // something runs
	n       int
	b       []byte
	err     error
}

func (w *bioWire) Read(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		n, eof := w.in.take(b)
		if n > 0 {
			w.need = false
			return n, nil
		}
		if w.shut || eof {
			return 0, io.EOF
		}
		w.need = true
		w.cond.Broadcast()
		w.cond.Wait()
	}
}

func (w *bioWire) Write(b []byte) (int, error) {
	if !w.out.put(b) {
		return 0, io.ErrShortBuffer
	}
	return len(b), nil
}

func (w *bioWire) stop() {
	w.mu.Lock()
	w.shut = true
	w.cond.Broadcast()
	w.mu.Unlock()
}

// do runs f, or goes on with what ran already, until it is over or wants input. over is whether it is over, with what
// it gave. A child of the program may ask as well.
func (w *bioWire) do(t *Thread, f func() (int, []byte, error)) (n int, b []byte, err error, over bool) { //nolint:revive,staticcheck // err is one of the results
	w.mu.Lock()
	defer w.mu.Unlock()
	if k, eof := w.in.state(); w.need && k == 0 && !eof {
		return 0, nil, nil, false
	}
	w.need = false
	if !w.job {
		w.job = true
		t.in.os.Sh.Thread(t.in.os.Ctx, func() {
			n, b, err := f()
			w.mu.Lock()
			w.job, w.n, w.b, w.err = false, n, b, err
			w.cond.Broadcast()
			w.mu.Unlock()
		})
	} else {
		w.cond.Broadcast()
	}
	defer shell.Idle(t.in.os.Ctx)()
	for w.job && !w.need {
		w.cond.Wait()
	}
	return w.n, w.b, w.err, !w.job
}

// sslErr turns an error of Go's TLS into the one OpenSSL would have.
func (s *sslConn) fail(t *Thread, err error, op string) {
	var rec tls.RecordHeaderError
	var alert tls.AlertError
	var op2 *net.OpError
	text := err.Error()
	switch {
	case s.verify.Load() != nil:
		wrong := *s.verify.Load()
		code, why := int64(20), "unable to get local issuer certificate"
		var host x509.HostnameError
		var bad x509.CertificateInvalidError
		switch {
		case errors.As(wrong, &host):
			code, why = 62, t.cat("Hostname mismatch, certificate is not valid for '", s.host, "'.")
			if net.ParseIP(s.host) != nil {
				code, why = 64, t.cat("IP address mismatch, certificate is not valid for '", s.host, "'.")
			}
		case errors.As(wrong, &bad) && bad.Reason == x509.Expired:
			code, why = 10, "certificate has expired"
		case strings.Contains(wrong.Error(), "self"):
			code, why = 18, "self-signed certificate"
		}
		o := newExc(sslCertError, int64(1), t.cat("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: ", why, " (_ssl.c:1000)"))
		for k, v := range map[string]Value{"reason": "CERTIFICATE_VERIFY_FAILED", "library": "SSL", "verify_code": code, "verify_message": why} {
			o.dict.SetStr(k, v)
		}
		t.throw(o)
	case errors.As(err, &rec):
		t.sslFail(sslError, 1, "WRONG_VERSION_NUMBER", "wrong version number")
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		if op == "read" {
			t.throw(newExc(sslEOF, int64(8), "EOF occurred in violation of protocol (_ssl.c:2580)"))
		}
		t.sslFail(sslEOF, 8, "UNEXPECTED_EOF_WHILE_READING", "EOF occurred in violation of protocol")
	case errors.As(err, &alert) || errors.As(err, &op2) && strings.HasPrefix(op2.Op, "remote"):
		t.sslFail(sslError, 1, "SSLV3_ALERT_HANDSHAKE_FAILURE", "sslv3 alert handshake failure")
	case strings.Contains(text, "protocol version"):
		t.sslFail(sslError, 1, "UNSUPPORTED_PROTOCOL", "unsupported protocol")
	}
	var no syscall.Errno
	if errors.As(err, &no) {
		if no == syscall.EAGAIN || no == syscall.ETIMEDOUT {
			t.throw(newExc(TimeoutError, t.cat("The ", op, " operation timed out")))
		}
		t.check(no)
	}
	t.sslFail(sslError, 1, "INTERNAL_ERROR", "internal error")
}

// run does something with the connection, which may take a while.
func (s *sslConn) run(t *Thread, op string, f func() (int, []byte, error)) (int, []byte) {
	var n int
	var b []byte
	var err error
	if w := s.bio; w != nil {
		over := false
		if n, b, err, over = w.do(t, f); !over {
			t.throw(newExc(sslWantRead, int64(2), "The operation did not complete (_ssl.c:2580)"))
		}
	} else {
		t.away(func() { n, b, err = f() })
		t.stopped()
		t.runSignals()
	}
	if err != nil && (op != "read" || len(b) == 0) {
		if op == "read" && errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.throw(newExc(sslZero, int64(6), "TLS/SSL connection has been closed (EOF) (_ssl.c:2580)"))
		}
		s.fail(t, err, op)
	}
	return n, b
}

func (s *sslConn) shake(t *Thread) {
	if s.done {
		return
	}
	s.run(t, "handshake", func() (int, []byte, error) { return 0, nil, s.c.Handshake() })
	s.done = true
}

var tlsVersions = map[int64]uint16{0x301: tls.VersionTLS10, 0x302: tls.VersionTLS11, 0x303: tls.VersionTLS12, 0x304: tls.VersionTLS13}

// systemRoots are the authorities that Ubuntu's certificates name.
var systemRoots = sync.OnceValues(func() (*x509.CertPool, []*x509.Certificate) {
	s, _ := lib.File("dist/certifi/cacert.pem")
	return pool([]byte(s))
})

func pool(b []byte) (*x509.CertPool, []*x509.Certificate) {
	p := x509.NewCertPool()
	var l []*x509.Certificate
	for {
		var k *pem.Block
		if k, b = pem.Decode(b); k == nil || len(l) > 2000 {
			return p, l
		}
		if c, err := x509.ParseCertificate(k.Bytes); err == nil && k.Type == "CERTIFICATE" {
			p.AddCert(c)
			l = append(l, c)
		}
	}
}

func (x *sslContext) wrap(t *Thread, self *Object, wire net.Conn, server bool, host Value) *sslConn {
	s := &sslConn{wire: wire, server: server, owner: None, ctx: self, verify: &atomic.Pointer[error]{}}
	if host != nil && host != None {
		s.host = t.str(host)
	}
	if x.check && s.host == "" && !server {
		t.raise(ValueError, "check_hostname requires server_hostname")
	}
	// What follows is looked at while the program goes on, which may change its context, and in its children.
	now, os, authorities, mode, check := t.in.Now, t.in.os, x.pool, x.mode, x.check
	conf := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // it is checked below, with the program's own authorities
		ServerName:         s.host, NextProtos: slices.Clone(x.alpn), Certificates: slices.Clone(x.certs), MinVersion: tlsVersions[x.least], MaxVersion: tlsVersions[x.most],
		Time: now,
	}
	if conf.MinVersion == 0 {
		conf.MinVersion = tls.VersionTLS10
	}
	conf.VerifyConnection = func(c tls.ConnectionState) error {
		if w, ok := wire.(sockWire); mode == 0 || len(c.PeerCertificates) == 0 || ok && os.Vouched(w.fd) {
			return nil
		}
		o := x509.VerifyOptions{Roots: authorities, Intermediates: x509.NewCertPool(), CurrentTime: now()}
		for _, y := range c.PeerCertificates[1:] {
			o.Intermediates.AddCert(y)
		}
		one := c.PeerCertificates[0]
		if o.Roots == nil {
			o.Roots = x509.NewCertPool()
		}
		_, err := one.Verify(o)
		if err != nil && bytes.Equal(one.RawIssuer, one.RawSubject) {
			err = errors.New("self-signed")
		}
		if err == nil && check {
			err = one.VerifyHostname(s.host)
		}
		if err != nil {
			s.verify.Store(&err)
		}
		return err
	}
	if server {
		if len(x.certs) == 0 {
			conf.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("no certificate") }
		}
		s.c = tls.Server(wire, conf)
	} else {
		s.c = tls.Client(wire, conf)
	}
	t.charge(64 << 10)
	return s
}

var cipherNames = strings.NewReplacer("TLS_", "", "_WITH_", "-", "AES_", "AES", "_", "-", "CHACHA20_POLY1305_SHA256", "CHACHA20-POLY1305")

func (t *Thread) rdns(names []string, l []string) Value {
	out := &Tuple{}
	for i, v := range l {
		if v != "" {
			out.l = t.push(out.l, t.pair(t.pair(names[i], v)))
		}
	}
	return out
}

// certDict is what getpeercert says of a certificate.
func (t *Thread) certDict(c *x509.Certificate) Value {
	d := NewDict()
	first := func(l []string) string {
		if len(l) > 0 {
			return l[0]
		}
		return ""
	}
	names := []string{"countryName", "stateOrProvinceName", "localityName", "organizationName", "organizationalUnitName", "commonName"}
	s, i := c.Subject, c.Issuer
	d.SetStr("subject", t.rdns(names, []string{first(s.Country), first(s.Province), first(s.Locality), first(s.Organization), first(s.OrganizationalUnit), s.CommonName}))
	d.SetStr("issuer", t.rdns(names, []string{first(i.Country), first(i.Province), first(i.Locality), first(i.Organization), first(i.OrganizationalUnit), i.CommonName}))
	d.SetStr("version", int64(c.Version))
	d.SetStr("serialNumber", t.sprintf("%X", c.SerialNumber.Bytes()))
	at := func(x time.Time) string { return x.UTC().Format("Jan _2 15:04:05 2006 GMT") }
	d.SetStr("notBefore", at(c.NotBefore))
	d.SetStr("notAfter", at(c.NotAfter))
	alt := &Tuple{}
	for _, n := range c.DNSNames {
		alt.l = t.push(alt.l, t.pair("DNS", n))
	}
	for _, n := range c.IPAddresses {
		alt.l = t.push(alt.l, t.pair("IP Address", n.String()))
	}
	if len(alt.l) > 0 {
		d.SetStr("subjectAltName", alt)
	}
	return d
}

func init() {
	m := library("_ssl", nil)
	m.constants("_ssl")
	for _, c := range []*Type{sslError, sslZero, sslWantRead, sslWantWrite, sslSyscall, sslEOF, sslCertError, sslContextT, sslSocketT, memBioT, certT, sslSessionT} {
		m.set(c.name, c)
	}
	sslError.dict.SetStr("reason", None)
	sslError.dict.SetStr("library", None)
	sslError.def("__str__", "", func(t *Thread, a []Value) Value {
		e, ok := a[0].(*Exc) // which is what it is here when nobody has caught it
		if !ok {
			e = a[0].(*Object).exc()
		}
		if len(e.args.l) > 1 {
			if s, ok := e.args.l[1].(string); ok {
				return s
			}
		}
		return t.str(e.args)
	})
	m.set("OPENSSL_VERSION", "OpenSSL 3.0.13 30 Jan 2024")
	m.set("OPENSSL_VERSION_INFO", NewTuple(int64(3), int64(0), int64(0), int64(13), int64(0)))
	m.set("_OPENSSL_API_VERSION", NewTuple(int64(3), int64(0), int64(0), int64(13), int64(0)))
	m.set("_DEFAULT_CIPHERS", "ALL:!COMPLEMENTOFDEFAULT:!eNULL")
	m.fn("RAND_status", "", func(*Thread, []Value) Value { return true })
	m.fn("RAND_add", "string, entropy, /", func(*Thread, []Value) Value { return None })
	m.fn("RAND_bytes", "n, /", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		if n < 0 {
			t.raise(ValueError, "num must be positive")
		}
		t.sized(int(n))
		b := t.zeros(int(min(n, maxOne+1)))
		unix.Random(b)
		return Bytes(t.copied(b))
	})
	m.fn("get_default_verify_paths", "", func(*Thread, []Value) Value {
		return NewTuple("SSL_CERT_FILE", "/usr/lib/ssl/cert.pem", "SSL_CERT_DIR", "/usr/lib/ssl/certs")
	})
	oids := [][4]any{{int64(129), "serverAuth", "TLS Web Server Authentication", "1.3.6.1.5.5.7.3.1"}, {int64(130), "clientAuth", "TLS Web Client Authentication", "1.3.6.1.5.5.7.3.2"}}
	m.fn("txt2obj", "txt, name=", func(t *Thread, a []Value) Value {
		for _, o := range oids {
			if s := t.str(a[0]); s == o[1] || s == o[2] || s == o[3] {
				return NewTuple(o[0], o[1], o[2], o[3])
			}
		}
		t.raise(ValueError, "unknown object '%s'", t.str(a[0]))
		return nil
	})
	m.fn("nid2obj", "nid, /", func(t *Thread, a []Value) Value {
		for _, o := range oids {
			if t.index(a[0]) == o[0] {
				return NewTuple(o[0], o[1], o[2], o[3])
			}
		}
		t.raise(ValueError, "unknown NID %d", t.index(a[0]))
		return nil
	})

	c := sslContextT
	x := func(v Value) *sslContext { return base(v).(*sslContext) }
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		p := int64(2)
		if len(a) > 1 {
			p = t.index(a[1])
		}
		k := &sslContext{proto: p, options: 2186412112 &^ 0x20000, flags: 32768, least: -2, most: -1, hostFlags: 4, more: map[string]Value{}}
		if p == 16 {
			k.mode, k.check = 2, true
		}
		return k
	}
	number := func(name string, at func(*sslContext) *int64) {
		c.attr(name, func(_ *Thread, v Value) Value { return *at(x(v)) }).set = func(t *Thread, v, n Value) { *at(x(v)) = t.index(n) }
	}
	number("options", func(k *sslContext) *int64 { return &k.options })
	number("verify_flags", func(k *sslContext) *int64 { return &k.flags })
	number("_host_flags", func(k *sslContext) *int64 { return &k.hostFlags })
	number("protocol", func(k *sslContext) *int64 { return &k.proto })
	number("minimum_version", func(k *sslContext) *int64 { return &k.least })
	number("maximum_version", func(k *sslContext) *int64 { return &k.most })
	c.attr("verify_mode", func(_ *Thread, v Value) Value { return x(v).mode }).set = func(t *Thread, v, n Value) {
		if x(v).check && t.index(n) == 0 {
			t.raise(ValueError, "Cannot set verify_mode to CERT_NONE when check_hostname is enabled.")
		}
		x(v).mode = t.index(n)
	}
	c.attr("check_hostname", func(_ *Thread, v Value) Value { return x(v).check }).set = func(t *Thread, v, n Value) {
		if x(v).check = t.truth(n); x(v).check && x(v).mode == 0 {
			x(v).mode = 2
		}
	}
	for name, start := range map[string]Value{"sni_callback": None, "_msg_callback": None, "keylog_filename": None, "post_handshake_auth": false, "num_tickets": int64(2)} {
		c.attr(name, func(_ *Thread, v Value) Value {
			if r, ok := x(v).more[name]; ok {
				return r
			}
			return start
		}).set = func(_ *Thread, v, n Value) { x(v).more[name] = n }
	}
	c.dict.SetStr("security_level", int64(2))
	c.def("set_ciphers", "cipherlist, /", func(t *Thread, a []Value) Value {
		if s := t.str(a[1]); s == "" || !strings.ContainsAny(s, "ABCDEHLMNRST") {
			o := newExc(sslError, "No cipher can be selected.")
			t.throw(o)
		}
		return None
	})
	c.def("get_ciphers", "", func(t *Thread, _ []Value) Value {
		l := &List{}
		for _, s := range strings.Fields("TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES256-GCM-SHA384 ECDHE-ECDSA-CHACHA20-POLY1305 ECDHE-RSA-CHACHA20-POLY1305 ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-RSA-AES128-GCM-SHA256 ECDHE-RSA-AES256-SHA ECDHE-RSA-AES128-SHA") {
			d := NewDict()
			d.SetStr("name", s)
			d.SetStr("protocol", map[bool]string{true: "TLSv1.3", false: "TLSv1.2"}[strings.HasPrefix(s, "TLS_")])
			l.l = t.push(l.l, d)
		}
		return l
	})
	c.def("_set_alpn_protocols", "protos, /", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[1])
		x(a[0]).alpn = nil
		for len(b) > 0 && len(b) > int(b[0]) {
			x(a[0]).alpn = push(t, x(a[0]).alpn, t.copied(b[1:1+b[0]]))
			b = b[1+b[0]:]
		}
		return None
	})
	for _, s := range []string{"load_dh_params", "set_ecdh_curve", "session_stats"} {
		c.def(s, "*args", func(*Thread, []Value) Value { return None })
	}
	c.def("load_cert_chain", "certfile, keyfile=, password=", func(t *Thread, a []Value) Value {
		cert := t.contents(a[1])
		key := cert
		if a[2] != nil && a[2] != None {
			key = t.contents(a[2])
		}
		p, err := tls.X509KeyPair(cert, key)
		if err != nil {
			if strings.Contains(err.Error(), "match") {
				t.sslFail(sslError, 185073780, "KEY_VALUES_MISMATCH", "key values mismatch")
			}
			t.throw(newExc(sslError, int64(524297), "[SSL] PEM lib (_ssl.c:3906)"))
		}
		x(a[0]).certs = append(x(a[0]).certs, p)
		return None
	})
	add := func(k *sslContext, l []*x509.Certificate) {
		if k.pool == nil {
			k.pool = x509.NewCertPool()
		} else {
			k.pool = k.pool.Clone()
		}
		for _, y := range l {
			k.pool.AddCert(y)
		}
		k.roots = append(slices.Clip(k.roots), l...)
	}
	c.def("load_verify_locations", "cafile=, capath=, cadata=", func(t *Thread, a []Value) Value {
		none := true
		for i, v := range a[1:] {
			if v == nil || v == None {
				continue
			}
			none = false
			if i == 1 {
				continue // a directory of links by their hashes, which adds nothing to what the system has
			}
			var b []byte
			if s, ok := base(v).(string); ok && i == 2 {
				b = t.octets(s)
			} else if i == 2 {
				b = t.bytesOf(v)
				if y, err := x509.ParseCertificates(b); err == nil {
					add(x(a[0]), y)
					continue
				}
			} else {
				b = t.contents(v)
			}
			_, l := pool(b)
			if len(l) == 0 {
				t.throw(newExc(sslError, int64(136), "[X509: NO_CERTIFICATE_OR_CRL_FOUND] no certificate or crl found (_ssl.c:4149)"))
			}
			add(x(a[0]), l)
		}
		if none {
			t.raise(TypeError, "cafile, capath and cadata cannot be all omitted")
		}
		return None
	})
	c.def("set_default_verify_paths", "", func(_ *Thread, a []Value) Value {
		_, l := systemRoots()
		add(x(a[0]), l)
		return None
	})
	c.def("cert_store_stats", "", func(_ *Thread, a []Value) Value {
		n := int64(len(x(a[0]).roots))
		return dictOfPairs("x509", n, "crl", int64(0), "x509_ca", n)
	})
	c.def("get_ca_certs", "binary_form=", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, y := range x(a[0]).roots {
			if a[1] != nil && t.truth(a[1]) {
				l.l = t.push(l.l, Bytes(t.copied(y.Raw)))
			} else {
				l.l = t.push(l.l, t.certDict(y))
			}
		}
		return l
	})
	c.def("_wrap_socket", "sock, server_side, server_hostname=, *, owner=, session=", func(t *Thread, a []Value) Value {
		k := base(a[1]).(*sock)
		_ = t.in.os.Limit(k.fd, max(0, k.limit), false)
		_ = t.in.os.Limit(k.fd, max(0, k.limit), true)
		s := x(a[0]).wrap(t, a[0].(*Object), sockWire{t.in, k.fd}, t.truth(a[2]), a[3])
		s.owner = orNone(a[4])
		return s
	}).whole = true
	c.def("_wrap_bio", "incoming, outgoing, server_side, server_hostname=, *, owner=, session=", func(t *Thread, a []Value) Value {
		w := &bioWire{in: a[1].(*memBIO), out: a[2].(*memBIO)}
		w.cond = sync.NewCond(&w.mu)
		t.in.closers = append(t.in.closers, w.stop)
		s := x(a[0]).wrap(t, a[0].(*Object), w, t.truth(a[3]), a[4])
		s.bio, s.owner = w, orNone(a[5])
		return s
	}).whole = true

	c = sslSocketT
	s := func(v Value) *sslConn { return v.(*sslConn) }
	c.def("do_handshake", "", func(t *Thread, a []Value) Value { s(a[0]).shake(t); return None })
	c.def("read", "len=, buffer=, /", func(t *Thread, a []Value) Value {
		k := s(a[0])
		k.shake(t)
		n := 1024
		var into room
		if a[1] != nil {
			n = int(min(t.index(a[1]), 1<<20))
		}
		if a[2] != nil {
			into = t.writable(a[2])
			if n <= 0 || n > len(into.b) {
				n = len(into.b)
			}
		}
		if n < 0 {
			t.raise(ValueError, "size should not be negative")
		}
		t.sized(n)
		n = min(n, 16<<10)  // no more comes at once than one record holds
		space := t.zeros(n) // here, as what follows runs without the lock
		_, b := k.run(t, "read", func() (int, []byte, error) {
			got, err := k.c.Read(space)
			return got, space[:got], err
		})
		if a[2] != nil {
			return int64(into.put(b))
		}
		return Bytes(t.copied(b))
	})
	c.def("write", "b, /", func(t *Thread, a []Value) Value {
		k, b := s(a[0]), t.together(t.bytesOf(a[1]))
		k.shake(t)
		n, _ := k.run(t, "write", func() (int, []byte, error) { n, err := k.c.Write(b); return n, nil, err })
		return int64(n)
	})
	c.def("pending", "", func(*Thread, []Value) Value { return int64(0) })
	c.def("shutdown", "", func(t *Thread, a []Value) Value {
		k := s(a[0])
		if k.done {
			t.away(func() { _ = k.c.CloseWrite() })
		}
		if k.bio != nil {
			k.bio.stop()
			return None
		}
		return k.owner
	})
	c.def("version", "", func(_ *Thread, a []Value) Value {
		if v := s(a[0]); v.done {
			return map[uint16]string{tls.VersionTLS10: "TLSv1", tls.VersionTLS11: "TLSv1.1", tls.VersionTLS12: "TLSv1.2", tls.VersionTLS13: "TLSv1.3"}[v.c.ConnectionState().Version]
		}
		return None
	})
	c.def("cipher", "", func(_ *Thread, a []Value) Value {
		k := s(a[0])
		if !k.done {
			return None
		}
		st := k.c.ConnectionState()
		name, bits := tls.CipherSuiteName(st.CipherSuite), int64(256)
		if strings.Contains(name, "_128_") {
			bits = 128
		}
		if st.Version == tls.VersionTLS13 {
			return NewTuple(name, "TLSv1.3", bits)
		}
		name = cipherNames.Replace(name)
		return NewTuple(name, "TLSv1.2", bits)
	})
	c.def("selected_alpn_protocol", "", func(_ *Thread, a []Value) Value {
		if p := s(a[0]).c.ConnectionState().NegotiatedProtocol; p != "" {
			return p
		}
		return None
	})
	for _, n := range []string{"compression", "shared_ciphers", "get_channel_binding", "verify_client_post_handshake"} {
		c.def(n, "*args", func(*Thread, []Value) Value { return None })
	}
	c.def("getpeercert", "der=, /", func(t *Thread, a []Value) Value {
		k := s(a[0])
		if !k.done {
			t.raise(ValueError, "handshake not done yet")
		}
		l := k.c.ConnectionState().PeerCertificates
		switch {
		case len(l) == 0:
			return None
		case a[1] != nil && t.truth(a[1]):
			return Bytes(t.copied(l[0].Raw))
		case x(k.ctx).mode == 0:
			return NewDict()
		}
		return t.certDict(l[0])
	})
	c.attr("context", func(_ *Thread, v Value) Value { return s(v).ctx }).set = func(_ *Thread, v, n Value) { s(v).ctx, _ = n.(*Object) }
	c.attr("owner", func(_ *Thread, v Value) Value { return s(v).owner }).set = func(_ *Thread, v, n Value) { s(v).owner = n }
	c.attr("server_side", func(_ *Thread, v Value) Value { return s(v).server })
	c.attr("server_hostname", func(_ *Thread, v Value) Value {
		if h := s(v).host; h != "" {
			return h
		}
		return None
	})
	c.attr("session", func(*Thread, Value) Value { return None }).set = func(*Thread, Value, Value) {}
	c.attr("session_reused", func(*Thread, Value) Value { return false })

	c = memBioT
	b := func(v Value) *memBIO { return v.(*memBIO) }
	c.make = func(*Thread, []Value, *Kw) Value { return &memBIO{} }
	c.def("read", "size=, /", func(t *Thread, a []Value) Value {
		k := b(a[0])
		n, _ := k.state()
		if a[1] != nil && t.index(a[1]) >= 0 {
			n = min(n, int(t.index(a[1])))
		}
		t.sized(n)
		r := t.zeros(n)
		n, _ = k.take(r)
		return Bytes(t.copied(r[:n]))
	})
	c.def("write", "b, /", func(t *Thread, a []Value) Value {
		d := t.bytesOf(a[1])
		n, _ := b(a[0]).state()
		if t.sized(n + len(d)); !b(a[0]).put(d) {
			t.raise(MemoryError, "")
		}
		return int64(len(d))
	})
	c.def("write_eof", "", func(_ *Thread, a []Value) Value { b(a[0]).end(); return None })
	c.attr("pending", func(_ *Thread, v Value) Value { n, _ := b(v).state(); return int64(n) })
	c.attr("eof", func(_ *Thread, v Value) Value { n, eof := b(v).state(); return eof && n == 0 })
	m.fn("_test_decode_cert", "path, /", func(t *Thread, a []Value) Value {
		_, l := pool(t.contents(a[0]))
		if len(l) == 0 {
			t.throw(newExc(sslError, "Error decoding PEM-encoded file"))
		}
		return t.certDict(l[0])
	})
}

// contents is the text of a file of the pretend machine.
func (t *Thread) contents(name Value) []byte {
	os := t.in.os
	path, _ := t.pathArg(name, nil)
	fd, err := os.Open(path, 0, 0)
	if err != nil {
		t.throw(osError(errnoOf(err)))
	}
	defer func() { _ = os.Close(fd) }()
	var b []byte
	for len(b) < 4<<20 {
		c, err := os.Read(fd, 64<<10)
		t.check(err)
		if len(c) == 0 {
			break
		}
		b = push(t, b, c...)
	}
	return b
}

func dictOfPairs(kv ...Value) *Dict {
	d := NewDict()
	for p := range slices.Chunk(kv, 2) {
		d.SetStr(p[0].(string), p[1])
	}
	return d
}

package js

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// goal is what a connection leads to, and what became of it. It is all that the goroutine of a request may touch, besides
// the descriptors: the values of the program belong to the program.
type goal struct {
	file, host string
	port       int
	to         unix.Addr
	fd         int
	err        error
	lost       bool // no such host
}

// find finds the address.
func (g *goal) find(os *unix.Proc, at netip.Addr) {
	g.fd = -1
	if g.file != "" {
		g.to.Path = os.Path(g.file)
		return
	}
	if !at.IsValid() {
		var err error
		if at, err = netip.ParseAddr(strings.Trim(g.host, "[]")); err != nil {
			l, err := os.Resolve("node", g.host)
			if err != nil || len(l) == 0 {
				g.lost = true
				return
			}
			at = l[0]
			if i := slices.IndexFunc(l, netip.Addr.Is4); i >= 0 {
				at = l[i]
			}
		}
	}
	g.to.AddrPort = netip.AddrPortFrom(at, uint16(max(0, min(g.port, 65535)))) //nolint:gosec // it fits
}

func (g *goal) socket(os *unix.Proc) {
	fam := unix.AFInet
	if g.file != "" {
		fam = unix.AFUnix
	} else if !g.to.Addr().Is4() {
		fam = unix.AFInet6
	}
	g.fd, g.err = os.Socket(fam, 1)
}

// wrong is the error for the program.
func (g *goal) wrong(in *Interp) *Object {
	if g.lost {
		e := in.newError(in.p.err, "getaddrinfo ENOTFOUND "+g.host)
		e.put(k("stack"), "Error: getaddrinfo ENOTFOUND "+g.host+"\n    at GetAddrInfoReqWrap."+map[bool]string{true: "onlookup", false: "onlookupall"}[in.major() == "18"]+" [as oncomplete] (node:dns:"+map[bool]string{true: "107:26", false: "122:26"}[in.major() == "18"]+")", fHid)
		e.put(k("errno"), -3008.0, fAll)
		e.put(k("code"), "ENOTFOUND", fAll)
		e.put(k("syscall"), "getaddrinfo", fAll)
		e.put(k("hostname"), g.host, fAll)
		return e
	}
	shown, class, place := g.file, "PipeConnectWrap", "node:net:1637:16"
	if in.major() == "18" {
		place = "node:net:1555:16"
	}
	if g.file == "" {
		shown, class = g.to.String(), "TCPConnectWrap"
	}
	n := unix.Number(g.err)
	code, _ := nameOf(n)
	e := in.newError(in.p.err, "connect "+code+" "+shown)
	e.put(k("stack"), "Error: connect "+code+" "+shown+"\n    at "+class+".afterConnect [as oncomplete] ("+place+")", fHid)
	e.put(k("errno"), float64(-n), fAll)
	e.put(k("code"), code, fAll)
	e.put(k("syscall"), "connect", fAll)
	if g.file != "" {
		e.put(k("address"), g.file, fAll)
		return e
	}
	e.put(k("address"), g.to.Addr().String(), fAll)
	e.put(k("port"), float64(g.to.Port()), fAll)
	return e
}

// connect is that of the module net: the program goes on meanwhile.
func (in *Interp) connect(file any, host string, port int, cb any) {
	in.flush()
	in.charge(1000)
	in.rest()
	g := &goal{host: host, port: port}
	if p, ok := file.(string); ok {
		g.file = p
	}
	g.find(in.os, netip.Addr{})
	if in.os.Ctx.Err() != nil {
		panic(gone{130})
	}
	if g.lost {
		in.call(cb, nil, g.wrong(in))
		return
	}
	made := func() { in.call(cb, nil, null, float64(g.fd), in.addrOf(g.fd, g.to)) }
	failed := func() {
		if in.unwatch(g.fd); g.fd < 0 {
			g.fd = 0
		}
		in.call(cb, nil, g.wrong(in))
	}
	if g.socket(in.os); g.err != nil {
		in.call(cb, nil, g.wrong(in))
		return
	}
	_ = in.os.Block(g.fd, false)
	switch g.err = in.os.Connect(g.fd, g.to); {
	case g.err == nil:
		made()
	case g.err != syscall.EINPROGRESS: //nolint:errorlint // those of unix are not wrapped
		failed()
	default:
		w := in.watch(g.fd, nil)
		w.writes = []any{cb}
		w.write = func() {
			w.write, w.writes = nil, nil
			if g.err = in.os.Failed(g.fd); g.err != nil {
				failed()
				return
			}
			made()
		}
	}
}

// wire is a descriptor of the program as a connection, for TLS and for net/http.
type wire struct {
	os    *unix.Proc
	fd    int
	left  int // bytes that may still come
	until time.Time
	now   func() time.Time
}

func (w *wire) wait(send bool) error {
	d := w.until.Sub(w.now())
	if d <= 0 {
		return syscall.ETIMEDOUT
	}
	return w.os.Limit(w.fd, d, send)
}

func (w *wire) Read(b []byte) (int, error) {
	if err := w.wait(false); err != nil {
		return 0, err
	}
	if w.left <= 0 {
		return 0, io.EOF
	}
	p, err := w.os.Read(w.fd, min(len(b), 64<<10))
	n := copy(b, p)
	w.left -= n
	if err == syscall.EAGAIN { //nolint:errorlint // those of unix are not wrapped
		return n, syscall.ETIMEDOUT
	}
	if n == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

func (w *wire) Write(b []byte) (int, error) {
	n := 0
	for n < len(b) {
		if err := w.wait(true); err != nil {
			return n, err
		}
		m, err := w.os.Write(w.fd, b[n:min(len(b), n+32<<10)])
		if n += m; err != nil {
			return n, err
		}
	}
	return n, nil
}
func (w *wire) Close() error                     { return w.os.Close(w.fd) }
func (w *wire) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (w *wire) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (w *wire) SetDeadline(time.Time) error      { return nil }
func (w *wire) SetReadDeadline(time.Time) error  { return nil }
func (w *wire) SetWriteDeadline(time.Time) error { return nil }

const maxAnswer = 16 << 20

// visit is a web request on its way.
type visit struct {
	goal
	secure, insecure bool
	method, url      string
	text             string // of the request
	head             map[string]string
	body             []byte
	local            bool
	limit, connect   time.Duration
	here             unix.Addr

	status int
	reason string
	order  [][2]string
	answer []byte
	taken  int64  // from the visitor's share for the answer
	cert   string // what is wrong with the certificate
	plain  bool   // the other side does not speak TLS
	late   bool
	broken bool
}

// request makes a web request and gives the whole answer to cb. The program goes on meanwhile: it may be the server too.
func (in *Interp) request(options, cb any) {
	get := func(s string) any { return in.get(options, k(s)) }
	v := &visit{secure: truth(get("secure")), insecure: truth(get("insecure")), method: in.str(get("method")), head: map[string]string{}}
	v.host, v.port, v.file = in.str(get("host")), in.int(get("port"), 80), in.str(get("socketPath"))
	path := in.str(get("path"))
	v.limit, v.connect = time.Duration(in.whole(get("limit")))*time.Millisecond, time.Duration(in.whole(get("connectLimit")))*time.Millisecond
	body, _ := bytesOf(get("body"))
	in.sized(2 * len(body))
	v.body = bytes.Clone(body)
	b := in.build()
	_, _ = b.WriteString(v.method + " " + path + " HTTP/1.1\r\n")
	for _, p := range in.items(get("headers")) {
		l := in.items(p)
		key, x := in.str(arg(l, 0)), in.str(arg(l, 1))
		_, _ = b.WriteString(key + ": " + x + "\r\n")
		if len(v.head) < 64 {
			v.head[key] = x
		}
	}
	_, _ = b.WriteString("\r\n")
	_, _ = b.Write(body)
	v.text = in.built(b)
	at, err := netip.ParseAddr(v.host)
	v.local = v.file != "" || v.host == "localhost" || err == nil && at.IsLoopback()
	name := v.host
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	v.url = map[bool]string{true: "https://", false: "http://"}[v.secure] + name
	if v.port != map[bool]int{true: 443, false: 80}[v.secure] {
		v.url += ":" + strconv.Itoa(v.port)
	}
	v.url += path
	if v.connect == 0 || v.limit > 0 && v.limit < v.connect {
		v.connect = v.limit
	}
	in.flush()
	r, w, err := in.os.Pipe()
	if err != nil || in.asking >= 256 {
		in.call(cb, nil, in.errno2(syscall.EMFILE, "socket").v)
		return
	}
	in.charge(8000)
	in.asking++
	x := in.watch(r, nil)
	x.reads = cb
	x.read = func() {
		in.asking--
		in.unwatch(r)
		in.visited(v, cb)
	}
	os, fetch, now := in.os, in.Fetch, in.Now
	in.Sh.Thread(in.os.Ctx, func() {
		defer func() { _ = os.Close(w) }()
		v.go_(os, fetch, now)
	})
}

// go_ makes the request, on a goroutine of its own.
func (v *visit) go_(os *unix.Proc, fetch func(context.Context, string, string, map[string]string, []byte) unix.Answer, now func() time.Time) {
	began := now()
	var x unix.Answer
	if fetch != nil && !v.local {
		x = fetch(os.Ctx, v.method, v.url, v.head, v.body)
	}
	if os.Ctx.Err() != nil {
		return
	}
	if v.find(os, x.At); v.lost {
		return
	}
	if v.socket(os); v.err != nil {
		return
	}
	defer func() { _ = os.Close(v.fd) }()
	if x.Serve != nil {
		v.err = os.Carry(v.fd, v.to, x)
	} else {
		if v.connect > 0 {
			_ = os.Limit(v.fd, v.connect, true)
		}
		v.err = os.Connect(v.fd, v.to)
	}
	if v.err != nil {
		v.late = v.limit > 0 && now().Sub(began) >= v.limit
		return
	}
	v.here, _, _, _ = os.Names(v.fd)
	w := &wire{os: os, fd: v.fd, left: maxAnswer + 64<<10, now: now, until: began.Add(300 * time.Second)} // what undici waits for headers
	if v.limit > 0 {
		w.until = began.Add(v.limit)
	}
	var c net.Conn = w
	fail := func(err error) {
		if v.broken = true; errors.Is(err, syscall.ETIMEDOUT) {
			v.late = true
		}
	}
	if v.secure && x.Serve == nil {
		t := tls.Client(w, &tls.Config{ServerName: v.host, InsecureSkipVerify: true, Time: now, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}) //nolint:gosec // what is wrong with a certificate is said below
		if err := t.HandshakeContext(os.Ctx); err != nil {
			var rec tls.RecordHeaderError
			if v.plain = errors.As(err, &rec); !v.plain {
				fail(err)
			}
			return
		}
		if l := t.ConnectionState().PeerCertificates; !v.insecure && len(l) > 0 {
			switch {
			case bytes.Equal(l[0].RawIssuer, l[0].RawSubject):
				v.cert = "DEPTH_ZERO_SELF_SIGNED_CERT"
			case len(l) > 1:
				v.cert = "SELF_SIGNED_CERT_IN_CHAIN"
			default:
				v.cert = "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
			}
			return
		}
		c = t
	}
	if _, err := io.WriteString(c, v.text); err != nil {
		fail(err)
		return
	}
	v.read(os.Ctx, c, fail)
}

func (v *visit) read(ctx context.Context, c io.Reader, fail func(error)) {
	// net/http does not say in which order the lines of the head were, and programs show that.
	br := bufio.NewReader(c)
	var top []byte
	for len(top) < 64<<10 {
		l, err := br.ReadSlice('\n')
		if top = append(top, l...); err != nil {
			break
		}
		s := strings.TrimRight(string(l), "\r\n")
		if s == "" && !bytes.HasPrefix(top, []byte("HTTP/1.1 100")) {
			break
		} else if s == "" {
			top = top[:0]
		}
		if key, x, ok := strings.Cut(s, ":"); ok && len(top) > len(l) {
			v.order = append(v.order, [2]string{key, strings.TrimSpace(x)})
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.MultiReader(bytes.NewReader(top), br)), &http.Request{Method: v.method})
	if err != nil {
		fail(err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	v.status = resp.StatusCode
	_, v.reason, _ = strings.Cut(resp.Status, " ")
	hold := budget.From(ctx)
	part := make([]byte, 32<<10)
	for len(v.answer) < maxAnswer {
		n, err := resp.Body.Read(part)
		if hold.Charge(int64(n)) != nil {
			fail(syscall.ENOMEM)
			return
		}
		v.taken += int64(n)
		v.answer = append(v.answer, part[:n]...)
		if err != nil {
			if errors.Is(err, syscall.ETIMEDOUT) {
				fail(err)
			}
			return
		}
	}
}

// visited tells the program what came of a request.
func (in *Interp) visited(v *visit, cb any) {
	budget.From(in.os.Ctx).Release(v.taken)
	if in.os.Ctx.Err() != nil {
		panic(gone{130})
	}
	made := func(msg, stack, code string) *Object {
		e := in.newError(in.p.err, msg)
		e.put(k("stack"), "Error: "+msg+"\n"+in.aged(stack), fHid)
		e.put(k("code"), code, fAll)
		return e
	}
	switch {
	case v.late:
		in.call(cb, nil, "timeout")
		return
	case v.lost || v.err != nil:
		in.call(cb, nil, v.wrong(in))
		return
	case v.plain:
		msg := strings.ToUpper(strconv.FormatUint(0x7c0000000000+in.random()%0xffffff*4096, 16)) + ":error:0A00010B:SSL routines:ssl3_get_record:wrong version number:../deps/openssl/openssl/ssl/record/ssl3_record.c:354:\n"
		e := in.newError(in.p.err, msg)
		e.put(k("stack"), "Error: "+msg, fHid)
		for _, p := range [][2]string{{"library", "SSL routines"}, {"function", "ssl3_get_record"}, {"reason", "wrong version number"}, {"code", "ERR_SSL_WRONG_VERSION_NUMBER"}} {
			e.put(k(p[0]), p[1], fAll)
		}
		in.call(cb, nil, e)
		return
	case v.cert != "":
		msg := map[string]string{"DEPTH_ZERO_SELF_SIGNED_CERT": "self-signed certificate", "SELF_SIGNED_CERT_IN_CHAIN": "self-signed certificate in certificate chain", "UNABLE_TO_VERIFY_LEAF_SIGNATURE": "unable to verify the first certificate"}[v.cert]
		if in.major() != "18" && in.major() != "20" && v.cert != "SELF_SIGNED_CERT_IN_CHAIN" {
			msg += "; if the root CA is installed locally, try running Node.js with --use-system-ca"
		}
		in.call(cb, nil, made(msg, "    at TLSSocket.onConnectSecure (node:_tls_wrap:1679:34)\n    at TLSSocket.emit (node:events:519:28)\n    at TLSSocket._finishInit (node:_tls_wrap:1078:8)\n    at ssl.onhandshakedone (node:_tls_wrap:864:12)", v.cert))
		return
	case v.broken:
		in.call(cb, nil, made("socket hang up", "    at Socket.socketOnEnd (node:_http_client:542:25)\n    at Socket.emit (node:events:531:35)\n    at endReadableNT (node:internal/streams/readable:1698:12)\n    at process.processTicksAndRejections (node:internal/process/task_queues:90:21)", "ECONNRESET"))
		return
	}
	r := in.object()
	in.hold(r)
	r.put(k("status"), float64(v.status), fAll)
	r.put(k("text"), clean(v.reason), fAll)
	h := in.array(nil)
	r.put(k("headers"), h, fAll)
	for _, p := range v.order {
		in.append(h, in.array([]any{clean(p[0]), clean(p[1])}))
	}
	in.sized(len(v.answer))
	r.put(k("body"), in.buffer(v.answer), fAll)
	at := in.object()
	if v.to.IsValid() {
		fam := map[bool]any{true: "IPv4", false: "IPv6"}[v.to.Addr().Is4()]
		at.put(k("address"), v.to.Addr().String(), fAll)
		at.put(k("port"), float64(v.to.Port()), fAll)
		at.put(k("family"), fam, fAll)
		at.put(k("localAddress"), v.here.Addr().String(), fAll)
		at.put(k("localPort"), float64(v.here.Port()), fAll)
	}
	r.put(k("at"), at, fAll)
	in.release(1)
	in.call(cb, nil, null, r)
}

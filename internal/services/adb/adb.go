// Package adb is a pretend Android device with its debug port open to the network, which botnets look for on 5555.
package adb

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/services/telnet/embedded"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { svc.Register("adb", New) }

// Connect is a client's first message: Client is what it says it is.
const Connect event.Kind = "adb.connect"

// The commands of the transport (AOSP adb.h).
const (
	cnxn = 0x4e584e43
	auth = 0x48545541
	open = 0x4e45504f
	okay = 0x59414b4f
	wrte = 0x45545257
	clse = 0x45534c43
	stls = 0x534c5453

	version  = 0x01000000
	maxData  = 4096
	maxFrame = 256 << 10

	maxStreams = 32
)

type service struct {
	d       svc.Deps
	android *embedded.Device
	banner  string
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	for k := range d.Options {
		return nil, fmt.Errorf("adb: %q is not an option", k)
	}
	return &service{d: d, android: newAndroid(d.Machine), banner: device(d.Machine)}, nil
}

type message struct {
	cmd, arg0, arg1 uint32
	data            []byte
}

var errFrame = errors.New("adb: not a message")

// readMessage reads one message. Its checksum is not checked, as new clients do not send one. When the header is not
// one, got has what came.
func readMessage(r io.Reader) (m message, got []byte, err error) {
	var h [24]byte
	if n, err := io.ReadFull(r, h[:]); err != nil {
		return m, h[:n], err
	}
	le := binary.LittleEndian
	n := le.Uint32(h[12:])
	m = message{cmd: le.Uint32(h[0:]), arg0: le.Uint32(h[4:]), arg1: le.Uint32(h[8:])}
	if le.Uint32(h[20:]) != m.cmd^0xffffffff || n > maxFrame {
		return m, h[:], errFrame
	}
	m.data = make([]byte, n)
	_, err = io.ReadFull(r, m.data)
	return m, nil, err
}

func (m message) bytes() []byte {
	sum := uint32(0)
	for _, b := range m.data {
		sum += uint32(b)
	}
	b := make([]byte, 0, 24+len(m.data))
	for _, v := range []uint32{m.cmd, m.arg0, m.arg1, uint32(len(m.data)), sum, m.cmd ^ 0xffffffff} { //nolint:gosec // at most maxFrame
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return append(b, m.data...)
}

// conn is one connection.
type conn struct {
	d       svc.Deps
	android *embedded.Device
	sess    *svc.Session
	banner  string
	watch   *capture.Watch
	user    shell.User
	most    int // the largest message the client takes
	hangUp  context.CancelFunc

	wmu sync.Mutex
	w   io.Writer

	mu      sync.Mutex
	streams map[uint32]*stream
	last    uint32
	wg      sync.WaitGroup
}

func (c *conn) send(m message) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.w.Write(m.bytes())
	return err
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, nc *svc.Conn) {
	nc.SetIdle(0)
	nc.Sess.SetPersona("android")
	d := s.android.Deps(s.d)
	c := &conn{d: d, android: s.android, banner: s.banner, sess: nc.Sess, w: nc, streams: map[uint32]*stream{}}
	m, got, err := readMessage(nc)
	if err != nil || m.cmd != cnxn {
		if len(got) > 0 || err == nil {
			nc.Sess.Tag("scanner")
			if err == nil {
				got = m.bytes()
			}
			nc.Sess.Log(event.Event{Kind: event.Payload, Size: int64(len(got)), Data: map[string]any{"raw": event.Printable(got)}})
		}
		return
	}
	nc.Sess.Log(event.Event{Kind: Connect, Client: strings.TrimRight(string(m.data), "\x00"), Data: map[string]any{"version": fmt.Sprintf("%08x", m.arg0), "max_data": m.arg1}})
	c.user = shell.Account(d, nc.Sess.Src.Addr(), s.android.User)
	if _, err := c.root().Stat(rooted); err == nil {
		c.user = shell.Account(d, nc.Sess.Src.Addr(), "root")
	}
	c.watch = capture.Start(d, nc.Sess)
	c.most = int(min(max(m.arg1, 64), 64<<10))
	if c.send(message{cnxn, version, maxData, []byte(c.banner)}) != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.hangUp = func() { _ = nc.Close() }
	for {
		m, got, err := readMessage(nc)
		if err != nil {
			if errors.Is(err, errFrame) {
				nc.Sess.Log(event.Event{Kind: event.Payload, Size: int64(len(got)), Data: map[string]any{"raw": event.Printable(got)}})
			}
			break
		}
		if !c.handle(ctx, m) {
			break
		}
	}
	c.mu.Lock()
	for _, st := range c.streams {
		st.hangUp()
	}
	c.mu.Unlock()
	done := make(chan struct{})
	c.sess.Go(func() { defer close(done); c.wg.Wait() })
	for range 2 { // a dropper that hangs up at once is still worth hearing out
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
		cancel()
	}
}

func (c *conn) handle(ctx context.Context, m message) bool {
	switch m.cmd {
	case cnxn:
		return c.send(message{cnxn, version, maxData, []byte(c.banner)}) == nil
	case open:
		return c.open(ctx, m.arg0, strings.TrimRight(string(m.data), "\x00"))
	case okay, wrte, clse:
		c.mu.Lock()
		st := c.streams[m.arg1]
		c.mu.Unlock()
		if st == nil || st.remote != m.arg0 && m.arg0 != 0 {
			if m.cmd == wrte {
				return c.send(message{clse, 0, m.arg0, nil}) == nil
			}
			return true
		}
		switch m.cmd {
		case okay:
			select {
			case st.acked <- struct{}{}:
			default:
			}
		case wrte:
			select {
			case st.in <- m.data:
			default: // it did not wait for our OKAY
				return false
			}
		case clse:
			st.hangUp()
		}
	}
	return true // auth and the rest: not needed here, and adbd does not mind them
}

// stream is one open service.
type stream struct {
	c             *conn
	local, remote uint32
	in            chan []byte
	acked         chan struct{}
	gone          chan struct{} // closed when the client is
	once          sync.Once
	have          []byte
	ctx           context.Context
}

func (s *stream) hangUp() { s.once.Do(func() { close(s.gone) }) }

// Read implements io.Reader. The client may send its next message once this one has been taken.
func (s *stream) Read(p []byte) (int, error) {
	for len(s.have) == 0 {
		select { // what came before the client left is still read
		case s.have = <-s.in:
		default:
			select {
			case s.have = <-s.in:
			case <-s.gone:
				return 0, io.EOF
			case <-s.ctx.Done():
				return 0, io.EOF
			}
		}
		_ = s.c.send(message{okay, s.local, s.remote, nil})
	}
	n := copy(p, s.have)
	s.have = s.have[n:]
	return n, nil
}

// Write implements io.Writer. Each message waits for the client to take it.
func (s *stream) Write(p []byte) (int, error) {
	for n := 0; n < len(p); {
		k := min(len(p)-n, s.c.most)
		if err := s.c.send(message{wrte, s.local, s.remote, p[n : n+k]}); err != nil {
			return n, err
		}
		n += k
		select {
		case <-s.acked:
			continue
		default:
		}
		t := time.NewTimer(30 * time.Second)
		select {
		case <-s.acked:
			t.Stop()
			continue
		case <-s.gone:
		case <-s.ctx.Done():
		case <-t.C:
		}
		t.Stop()
		return n, io.ErrClosedPipe
	}
	return len(p), nil
}

func (c *conn) open(ctx context.Context, remote uint32, name string) bool {
	run := c.service(name)
	c.mu.Lock()
	full := len(c.streams) >= maxStreams
	var st *stream
	if run != nil && !full && remote != 0 {
		c.last++
		st = &stream{c: c, local: c.last, remote: remote, in: make(chan []byte, 1), acked: make(chan struct{}, 1), gone: make(chan struct{}), ctx: ctx}
		c.streams[st.local] = st
	}
	c.mu.Unlock()
	if st == nil {
		return c.send(message{clse, 0, remote, nil}) == nil
	}
	if c.send(message{okay, st.local, remote, nil}) != nil {
		return false
	}
	c.wg.Add(1)
	c.sess.Go(func() {
		defer c.wg.Done()
		defer func() {
			_ = c.send(message{clse, st.local, remote, nil})
			c.mu.Lock()
			delete(c.streams, st.local)
			c.mu.Unlock()
		}()
		run(ctx, st)
	})
	return true
}

// service finds what runs for a name, or nil to refuse it.
func (c *conn) service(name string) func(context.Context, *stream) {
	kind, arg, _ := strings.Cut(name, ":")
	opts := strings.Split(kind, ",")
	say := func(text string) func(context.Context, *stream) {
		c.command(name, 0)
		return func(_ context.Context, s *stream) { _, _ = io.WriteString(s, text) }
	}
	switch opts[0] {
	case "shell", "exec":
		return func(ctx context.Context, s *stream) { c.shell(ctx, s, arg, opts[1:]) }
	case "sync":
		return c.sync
	case "root":
		if c.user.UID == 0 {
			return say("adbd is already running as root\n")
		}
		return c.restart(name, "restarting adbd as root\n", func() { _ = c.root().WriteFile(rooted, []byte("1"), 0o600) })
	case "unroot":
		if c.user.UID != 0 {
			return say("adbd not running as root\n")
		}
		return c.restart(name, "restarting adbd as non root\n", func() { _ = c.root().Remove(rooted) })
	case "remount":
		if c.user.UID != 0 {
			return say("Not running as root. Try \"adb root\" first.\n")
		}
		return say("remount succeeded\n")
	case "tcpip":
		return say("restarting in TCP mode port: " + event.Cut(arg, 16) + "\n")
	case "usb":
		return say("restarting in USB mode\n")
	case "disable-verity", "enable-verity":
		return say("Verity already " + strings.TrimSuffix(kind, "-verity") + "d on /system\n")
	case "reboot":
		return say("")
	case "tcp", "local", "localabstract", "localreserved", "localfilesystem", "dev", "jdwp", "reverse":
		c.sess.Log(event.Event{Kind: event.Forward, Data: map[string]any{"target": name, "type": "adb"}})
		return nil
	}
	c.command(name, 1)
	return nil
}

// root is the box's file system as its own daemons see it.
func (c *conn) root() *vfs.FS { return c.d.Homes.For(shell.HomeKey(c.sess.Src.Addr())).As(0, 0) }

// restart says why and hangs up, as adbd does when it changes who it is; the next connection finds it changed.
func (c *conn) restart(name, text string, change func()) func(context.Context, *stream) {
	c.command(name, 0)
	return func(_ context.Context, s *stream) {
		_, _ = io.WriteString(s, text)
		change()
		_ = c.send(message{clse, s.local, s.remote, nil})
		c.hangUp()
	}
}

func (c *conn) command(text string, status int) {
	c.sess.Log(event.Event{Kind: event.Command, User: c.user.Name, Command: text, Data: map[string]any{"via": "adb", "status": status}})
}

func (c *conn) shell(ctx context.Context, s *stream, cmd string, opts []string) {
	o := shell.Options{Deps: c.d, Sess: c.sess, TTY: cmd == "" && !slices.Contains(opts, "raw") || slices.Contains(opts, "pty"),
		Cols: 80, Rows: 24, Stdin: s, Stdout: s, Stderr: s, Env: map[string]string{}, Paced: true}
	v2 := slices.Contains(opts, "v2")
	var frames *framed
	if v2 {
		frames = &framed{s: s}
		o.Stdin, o.Stdout, o.Stderr = frames, frames.writer(idStdout), frames.writer(idStderr)
	}
	if o.TTY {
		in, out, rec := capture.Record(c.d, c.sess, o.Cols, o.Rows, o.Stdin, o.Stdout)
		defer rec.Close()
		o.Stdin, o.Stdout, o.Stderr = in, out, out
	} else {
		var end func()
		o.Stdout, o.Stderr, end = capture.Exec(c.d, c.sess, cmd, o.Stdout, o.Stderr)
		defer end()
	}
	if c.user.UID == 0 {
		o.User = "root"
		o.Env["PS1"] = board + ":$PWD # "
	}
	sh := c.android.New(o)
	if v2 {
		frames.onResize(sh.Resize)
	}
	status := 0
	if cmd == "" {
		status = sh.Interactive(ctx)
	} else {
		status = sh.Run(ctx, cmd)
	}
	if v2 {
		_, _ = frames.writer(idExit).Write([]byte{byte(status)})
	}
}

// The packets of the second version of the shell protocol.
const (
	idStdin  = 0
	idStdout = 1
	idStderr = 2
	idExit   = 3
	idClose  = 4
	idSize   = 5
)

type framed struct {
	s      *stream
	left   uint32 // of a stdin packet being read
	closed bool
	wmu    sync.Mutex
	mu     sync.Mutex
	resize func(cols, rows int)
}

func (f *framed) onResize(r func(cols, rows int)) { f.mu.Lock(); f.resize = r; f.mu.Unlock() }

// Read implements io.Reader over the client's stdin packets.
func (f *framed) Read(p []byte) (int, error) {
	for f.left == 0 {
		if f.closed {
			return 0, io.EOF
		}
		var h [5]byte
		if _, err := io.ReadFull(f.s, h[:]); err != nil {
			return 0, err
		}
		n := binary.LittleEndian.Uint32(h[1:])
		switch h[0] {
		case idStdin:
			f.left = n
			continue
		case idClose:
			f.closed = true
		case idSize:
			b, _ := io.ReadAll(io.LimitReader(f.s, int64(min(n, 64))))
			n -= uint32(len(b)) //nolint:gosec // at most n
			var rows, cols int
			f.mu.Lock()
			if k, _ := fmt.Sscanf(string(b), "%dx%d", &rows, &cols); k == 2 && f.resize != nil {
				f.resize(cols, rows)
			}
			f.mu.Unlock()
		}
		if _, err := io.CopyN(io.Discard, f.s, int64(n)); err != nil {
			return 0, err
		}
	}
	n, err := f.s.Read(p[:min(uint64(len(p)), uint64(f.left))])
	f.left -= uint32(n) //nolint:gosec // at most left
	return n, err
}

type frameWriter struct {
	f  *framed
	id byte
}

func (f *framed) writer(id byte) io.Writer { return frameWriter{f, id} }

func (w frameWriter) Write(p []byte) (int, error) {
	w.f.wmu.Lock()
	defer w.f.wmu.Unlock()
	for n := 0; n < len(p); {
		k := min(len(p)-n, max(w.f.s.c.most-5, 1))
		b := binary.LittleEndian.AppendUint32([]byte{w.id}, uint32(k)) //nolint:gosec // at most 64 KiB
		if _, err := w.f.s.Write(append(b, p[n:n+k]...)); err != nil {
			return n, err
		}
		n += k
	}
	return len(p), nil
}

func (c *conn) files() *vfs.FS {
	return c.d.Homes.For(shell.HomeKey(c.sess.Src.Addr())).As(c.user.UID, c.user.GID)
}

// syncLimits are those of adbd.
const (
	maxPath  = 1024
	maxChunk = 64 << 10
)

// sync copies files, as adb push and pull do.
func (c *conn) sync(ctx context.Context, s *stream) {
	f := c.files()
	le := binary.LittleEndian
	send := func(id string, nums ...uint32) error {
		b := []byte(id)
		for _, n := range nums {
			b = le.AppendUint32(b, n)
		}
		_, err := s.Write(b)
		return err
	}
	fail := func(msg string) error {
		_, err := s.Write(append(le.AppendUint32([]byte("FAIL"), uint32(len(msg))), msg...)) //nolint:gosec // a short text
		return err
	}
	for ctx.Err() == nil {
		id, n, err := syncHeader(s)
		if err != nil || id == "QUIT" {
			return
		}
		if n > maxPath {
			_ = fail("name too long")
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(s, b); err != nil {
			return
		}
		name := vfs.Abs("/", string(b))
		switch id {
		case "STAT":
			i, serr := f.Lstat(name)
			if serr != nil {
				err = send("STAT", 0, 0, 0)
				break
			}
			err = send("STAT", unixMode(i.Mode), uint32(i.Len()), uint32(i.MTime.Unix())) //nolint:gosec // the protocol's own limit
		case "LIST":
			l, _ := f.ReadDir(name)
			for _, i := range l {
				e := []byte("DENT")
				for _, v := range []uint32{unixMode(i.Mode), uint32(i.Len()), uint32(i.MTime.Unix()), uint32(len(i.Name))} { //nolint:gosec // the protocol's own limit
					e = le.AppendUint32(e, v)
				}
				if _, err = s.Write(append(e, i.Name...)); err != nil {
					return
				}
			}
			c.command("adb ls "+name, 0)
			err = send("DONE", 0, 0, 0, 0)
		case "RECV":
			data, rerr := f.Open(name)
			if rerr != nil {
				c.command("adb pull "+name, 1)
				err = fail(vfs.Errno(rerr))
				break
			}
			c.command("adb pull "+name, 0)
			b := make([]byte, 8+min(data.Size(), maxChunk))
			copy(b, "DATA")
			for at := int64(0); at < data.Size() && err == nil; {
				n, _ := data.ReadAt(b[8:], at)
				if n == 0 {
					break
				}
				le.PutUint32(b[4:], uint32(n)) //nolint:gosec // at most maxChunk
				_, err = s.Write(b[:8+n])
				c.sess.Sends(data, at, int64(n), "adb")
				at += int64(n)
			}
			if err == nil {
				err = send("DONE", 0)
			}
		case "SEND":
			err = c.receive(ctx, s, f, string(b), send, fail)
		default:
			_ = fail("unknown command " + event.Printable([]byte(id)))
			return
		}
		if err != nil {
			return
		}
	}
}

func syncHeader(r io.Reader) (id string, n uint32, err error) {
	var h [8]byte
	_, err = io.ReadFull(r, h[:])
	return string(h[:4]), binary.LittleEndian.Uint32(h[4:]), err
}

// receive takes a pushed file: "path,mode", then its data in pieces.
func (c *conn) receive(ctx context.Context, s *stream, f *vfs.FS, spec string, send func(string, ...uint32) error, fail func(string) error) error {
	name, mode := spec, uint64(0o644)
	if i := strings.LastIndexByte(spec, ','); i >= 0 {
		name = spec[:i]
		if m, err := strconv.ParseUint(spec[i+1:], 10, 32); err == nil {
			mode = m
		}
	}
	name = vfs.Abs("/", name)
	b := capture.NewBuffer(ctx)
	defer b.Close()
	var mtime uint32
	var err error
	for {
		var id string
		var n uint32
		if id, n, err = syncHeader(s); err != nil {
			break
		}
		if id == "DONE" {
			mtime = n
			break
		}
		if id != "DATA" || n > maxChunk {
			_ = fail("invalid data message")
			err = errFrame
			break
		}
		if _, err = io.CopyN(b, s, int64(n)); err != nil {
			break
		}
	}
	if _, got := b.Sum(); err != nil && got == 0 {
		return err
	}
	perm := fileMode(mode)
	werr := c.watch.Uploaded(f, name, b, perm, "adb")
	status := 0
	if werr != nil {
		status = 1
	}
	c.command("adb push "+name, status)
	if err != nil {
		return err
	}
	if werr != nil {
		return fail("couldn't create file: " + vfs.Errno(werr))
	}
	_ = f.Chmod(name, perm)
	_ = f.Chtimes(name, time.Unix(int64(mtime), 0))
	return send("OKAY", 0)
}

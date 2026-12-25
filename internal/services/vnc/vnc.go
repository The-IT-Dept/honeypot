// Package vnc is the desktop of the Windows machine over VNC. The first password opens it; on it is a command prompt that
// runs in winshell, so a client that types into it is answered.
package vnc

import (
	"context"
	"crypto/des" //nolint:gosec // VNC's login is DES
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

func init() { svc.Register("vnc", New) }

type server struct{ d svc.Deps }

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	for k := range d.Options {
		return nil, fmt.Errorf("vnc: there is no option %q", k)
	}
	return &server{d}, nil
}

const (
	maxEncodings = 1024
	maxPaste     = 256 << 10             // one clipboard
	maxTyped     = 4096                  // recorded at once
	maxStarts    = 20                    // windows, one after another
	maxRun       = 259                   // characters in the Run box
	user         = "vnc"                 // for whom the password is remembered: the protocol has no names
	between      = 40 * time.Millisecond // updates
)

// common are the passwords that nearly everybody tries, cut to the eight characters that VNC uses.
var common = strings.Fields("password 12345678 1234567 123456 12345 1234 123 1 0 00000000 000000 0000 11111111 111111 1111 88888888 888888 admin admin123 admin1 administ root vnc vnc123 vncpassw tightvnc ultravnc realvnc " +
	"passw0rd Passw0rd P@ssw0rd P@ssword Password pass pass123 qwerty qwerty12 qwertyui qwe123 1q2w3e4r 1qaz2wsx abc123 abcd1234 a1b2c3d4 letmein welcome Welcome1 server test test123 guest user secret changeme master " +
	"computer windows remote monitor support service default access 123123 123321 654321 666666 1234qwer asdf1234 zaq12wsx raspberr dragon iloveyou love oracle manager support1 123qwe pi kali toor FELDTECH Adm1n elux 000 admin12 12341234 hpinvent")

// answer is what a client that knows a password makes of a challenge.
func answer(challenge [16]byte, password string) (out [16]byte) {
	var key [8]byte
	copy(key[:], password)
	for i, b := range key {
		key[i] = bits.Reverse8(b)
	}
	c, err := des.NewCipher(key[:]) //nolint:gosec // VNC's login is DES
	if err != nil {
		return out
	}
	c.Encrypt(out[:8], challenge[:8])
	c.Encrypt(out[8:], challenge[8:])
	return out
}

// Serve implements svc.Service.
func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("windows")
	if !s.login(c) {
		return
	}
	var shared [1]byte
	if _, err := io.ReadFull(c, shared[:]); err != nil {
		return
	}
	m := s.d.Machine
	name := fmt.Sprintf("%s ( %s ) - service mode", strings.ToLower(m.WinHostname), m.WinIP)
	b := be.AppendUint16(be.AppendUint16(nil, width), height)
	b = append(b, own...)
	b = append(be.AppendUint32(b, uint32(len(name))), name...) //nolint:gosec // short
	if _, err := c.Write(b); err != nil {
		return
	}
	c.SetIdle(0)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	x := &conn{server: s, ctx: ctx, c: c, s: newScreen(), wants: make(chan struct{}, 1)}
	x.s.icons = []string{"Recycle Bin", "passwords.txt", m.Hostname + ".rdp"}
	x.format, _ = parseFormat(own)
	x.start()
	c.Sess.Go(func() { x.draw(); cancel(); _ = c.Close() })
	x.read()
	x.flush()
}

// own is the pixel format this server offers: 32 bits, red in the third byte.
var own = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}

// login goes from the greeting to the password's result.
func (s *server) login(c *svc.Conn) bool {
	if _, err := io.WriteString(c, "RFB 003.008\n"); err != nil {
		return false
	}
	var v [12]byte
	n, err := io.ReadFull(c, v[:])
	if err != nil || string(v[:6]) != "RFB 00" || v[7] != '.' || v[11] != '\n' {
		if n > 0 {
			c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": v[:n]}})
		}
		return false
	}
	old := string(v[8:11]) < "007"
	if old {
		if _, err := c.Write([]byte{0, 0, 0, 2}); err != nil {
			return false
		}
	} else {
		var kind [1]byte
		if _, err := c.Write([]byte{1, 2}); err != nil {
			return false
		}
		if _, err := io.ReadFull(c, kind[:]); err != nil {
			return false
		}
		if kind[0] != 2 { // some ask for no password at all, in case that is let through
			c.Sess.Log(event.Event{Kind: "vnc.security", Client: string(v[4:11]), Data: map[string]any{"type": kind[0]}})
			return false
		}
	}
	var challenge, response [16]byte
	_, _ = rand.Read(challenge[:])
	if _, err := c.Write(challenge[:]); err != nil {
		return false
	}
	if _, err := io.ReadFull(c, response[:]); err != nil {
		return false
	}
	pass, known, accepted := s.check(c.Sess.Src.Addr(), func(p string) bool { return answer(challenge, p) == response })
	e := event.Event{Kind: event.Login, Password: pass, Client: "RFB " + string(v[4:11]), Data: map[string]any{"accepted": accepted, "method": "vnc", "challenge": hex.EncodeToString(challenge[:]), "response": hex.EncodeToString(response[:])}}
	if known {
		e.Data["known"] = true
	}
	c.Sess.Log(e)
	if !accepted {
		b := []byte{0, 0, 0, 1}
		if string(v[8:11]) >= "008" { // since when a reason is given
			const why = "Authentication failed"
			b = append(append(b, 0, 0, 0, byte(len(why))), why...)
		}
		_, _ = c.Write(b)
		return false
	}
	_, err = c.Write([]byte{0, 0, 0, 0})
	return err == nil
}

// check finds the password that a response was made with, if it is a usual one, and says whether it opens the desktop.
func (s *server) check(src netip.Addr, match func(string) bool) (pass string, known, ok bool) {
	for _, p := range common {
		if p = p[:min(len(p), 8)]; match(p) {
			return p, true, s.d.Access.Password(src, user, p, true)
		}
	}
	pass, known, ok = s.d.Access.Prove(src, user, true, 1000, match)
	return pass[:min(len(pass), 8)], known, ok
}

// conn is a client that has the desktop.
type conn struct {
	*server
	ctx   context.Context //nolint:containedctx // one conn is one call of Serve
	c     *svc.Conn
	s     *screen
	wants chan struct{} // has room for one: the client has asked for something new

	mu       sync.Mutex
	format   format
	remap    bool // the client must be told the palette first
	encoding int32
	want     rect           // what it has asked for and not had
	whole    bool           // changed or not
	keys     *io.PipeWriter // to the program in the window, if there is one
	rec      svc.Recording

	// These belong to the reader.
	ctrl   bool
	alt    bool
	super  bool
	asking bool   // the Run box is open
	run    string // what is in it
	typed  []byte
	clip   []byte
	starts int
}

// start opens the window, with a new prompt in it.
func (x *conn) start() {
	if x.starts++; x.starts > maxStarts {
		return
	}
	in, w := io.Pipe()
	var rec svc.Recording
	if x.d.Recorder != nil {
		rec = x.d.Recorder.Start(x.c.Sess.ID, cols, rows)
	}
	x.mu.Lock()
	x.keys, x.rec = w, rec
	x.mu.Unlock()
	x.s.show(true)
	x.c.Sess.Go(func() {
		stop := context.AfterFunc(x.ctx, func() { _ = in.CloseWithError(x.ctx.Err()) })
		defer stop()
		defer func() {
			_ = in.Close()
			x.s.show(false)
			x.mu.Lock()
			x.keys, x.rec = nil, nil
			x.mu.Unlock()
			if rec != nil {
				rec.Close()
			}
		}()
		var out io.Writer = x.s
		if rec != nil {
			out = &recorded{x.s, rec}
		}
		winshell.New(shell.Options{Deps: x.d, Sess: x.c.Sess, User: "Administrator", TTY: true, Cols: cols, Rows: rows, Stdin: in, Stdout: out, Stderr: out}, false).Interactive(x.ctx)
	})
}

type recorded struct {
	s   *screen
	rec svc.Recording
}

func (r *recorded) Write(p []byte) (int, error) { r.rec.Output(p); return r.s.Write(p) }

// draw answers requests for the screen until the client goes.
func (x *conn) draw() {
	for {
		select {
		case <-x.ctx.Done():
			return
		case <-x.wants:
		case <-x.s.wake:
		}
		x.mu.Lock()
		want, whole, f, encoding, remap := x.want, x.whole, x.format, x.encoding, x.remap
		x.want, x.whole, x.remap = rect{}, false, false
		x.mu.Unlock()
		var p *picture
		var rects []rect
		if !want.empty() {
			p, rects = x.s.take(want, whole)
		}
		if len(rects) == 0 { // it hears when there is something
			x.mu.Lock()
			x.want, x.remap = x.want.or(want), x.remap || remap
			x.mu.Unlock()
			continue
		}
		if remap {
			if _, err := x.c.Write(colourMap()); err != nil {
				return
			}
		}
		if update(x.c, p, &f, encoding, rects) != nil {
			return
		}
		select {
		case <-x.ctx.Done():
			return
		case <-time.After(between):
		}
	}
}

// read takes the client's messages until it goes, or sends something that is not one.
func (x *conn) read() {
	var b [20]byte
	for {
		if _, err := io.ReadFull(x.c, b[:1]); err != nil {
			return
		}
		size := map[byte]int{0: 19, 2: 3, 3: 9, 4: 7, 5: 5, 6: 7}[b[0]]
		if size == 0 {
			x.c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"type": b[0]}})
			return
		}
		m := b[1:][:size]
		if _, err := io.ReadFull(x.c, m); err != nil {
			return
		}
		switch b[0] {
		case 0:
			f, err := parseFormat(m[3:])
			if err != nil {
				return
			}
			x.mu.Lock()
			x.format, x.remap = f, f.mapped
			x.mu.Unlock()
		case 2:
			if !x.encodings(int(be.Uint16(m[1:]))) {
				return
			}
		case 3:
			r := rect{int(be.Uint16(m[1:])), int(be.Uint16(m[3:])), int(be.Uint16(m[5:])), int(be.Uint16(m[7:]))}.and(rect{0, 0, width, height})
			x.mu.Lock()
			x.want, x.whole = x.want.or(r), x.whole || m[0] == 0
			x.mu.Unlock()
			select {
			case x.wants <- struct{}{}:
			default:
			}
		case 4:
			x.key(be.Uint32(m[3:]), m[0] != 0)
		case 6:
			if !x.paste(be.Uint32(m[3:])) {
				return
			}
		}
	}
}

// encodings picks the first that this server has too.
func (x *conn) encodings(n int) bool {
	if n > maxEncodings {
		return false
	}
	b := make([]byte, 4*n)
	if _, err := io.ReadFull(x.c, b); err != nil {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.encoding = encRaw
	for ; len(b) > 0; b = b[4:] {
		if be.Uint32(b) == encHextile {
			x.encoding = encHextile
			break
		}
	}
	return true
}

// paste keeps the client's clipboard, which often holds more than it meant to send.
func (x *conn) paste(n uint32) bool {
	if n > maxPaste { // or a length below zero, for an extension that was not offered
		return false
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(x.c, b); err != nil {
		return false
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	x.clip = []byte(string(r))
	if n > 0 {
		x.c.Sess.Log(event.Event{Kind: "vnc.clipboard", Size: int64(n), Data: map[string]any{"text": string(x.clip)}})
	}
	return true
}

// named are the keys that send something to a terminal, or say something about who is typing.
var named = map[uint32][2]string{
	0xff08: {"\x7f", "<BackSpace>"}, 0xff09: {"\t", "<Tab>"}, 0xff0d: {"\r", ""}, 0xff8d: {"\r", ""}, 0xff1b: {"\x1b", "<Esc>"}, 0xffff: {"\x1b[3~", "<Del>"},
	0xff50: {"\x1b[H", "<Home>"}, 0xff51: {"\x1b[D", "<Left>"}, 0xff52: {"\x1b[A", "<Up>"}, 0xff53: {"\x1b[C", "<Right>"}, 0xff54: {"\x1b[B", "<Down>"}, 0xff57: {"\x1b[F", "<End>"},
	0xffe9: {"", "<Alt>"}, 0xffea: {"", "<Alt>"}, 0xffeb: {"", "<Win>"}, 0xffec: {"", "<Win>"}, 0xffe7: {"", "<Win>"},
}

func (x *conn) key(k uint32, down bool) {
	if k == 0xffe3 || k == 0xffe4 {
		x.ctrl = down
		return
	}
	switch k {
	case 0xffe9, 0xffea:
		x.alt = down
	case 0xffeb, 0xffec, 0xffe7:
		x.super = down
	}
	if !down {
		return
	}
	n, special := named[k]
	send, note := n[0], n[1]
	switch {
	case special:
		if k == 0xff1b { // a terminal sends more after an escape, and this key has nothing more
			send = "\x15"
		}
	case k >= 0xffaa && k <= 0xffb9: // the numbers' own keys
		send = string(rune(k - 0xff80))
	case k >= ' ' && k <= 0xff && k != 0x7f:
		send = string(rune(k))
	case k > 0x01000000 && k <= 0x0110ffff && utf8.ValidRune(rune(k-0x01000000)): //nolint:gosec // in range
		send = string(rune(k - 0x01000000)) //nolint:gosec // in range
	default:
		return
	}
	if note == "" {
		note = send
	}
	if x.ctrl && len(send) == 1 && send[0]|0x20 >= 'a' && send[0]|0x20 <= 'z' {
		note = "<Ctrl-" + strings.ToUpper(send) + ">"
		if send = string(rune(send[0] & 0x1f)); send == "\x16" {
			send = string(x.clip)
		}
	}
	if (x.super || x.alt) && !special { // the desktop's, not the program's
		if x.typed = append(x.typed, note...); x.super && strings.EqualFold(send, "r") {
			x.asking, x.run = true, ""
			x.s.run(true, "")
		}
		return
	}
	if x.asking {
		if send != "\r" {
			x.typed = append(x.typed, note...)
		}
		x.typing(k, send)
		return
	}
	if x.typed = append(x.typed, note...); strings.HasSuffix(note, "\r") || len(x.typed) > maxTyped {
		x.flush()
	}
	x.mu.Lock()
	keys, rec := x.keys, x.rec
	x.mu.Unlock()
	if keys == nil {
		if k == 0xffeb || k == 0xffec || k == 0xffe7 || k == 0xff0d { // the way to open another
			x.start()
		}
		return
	}
	if rec != nil {
		rec.Input([]byte(send))
	}
	_, _ = io.WriteString(keys, send)
}

// typing takes a key for the Run box.
func (x *conn) typing(k uint32, send string) {
	switch {
	case k == 0xff1b:
		x.asking = false
	case k == 0xff08:
		x.run = x.run[:max(0, len(x.run)-1)]
	case send == "\r":
		x.asking = false
		x.s.run(false, "")
		if strings.TrimSpace(x.run) == "" {
			return
		}
		x.typed = append(x.typed, "\r"...)
		x.flush()
		if x.window() == nil {
			x.start()
		}
		if w := x.window(); w != nil { // on a line of its own, whatever was typed before
			_, _ = io.WriteString(w, "\x15"+x.run+"\r")
		}
		return
	default:
		for _, r := range send {
			if r >= ' ' && r != 0x7f && len(x.run) < maxRun {
				x.run += string(r)
			}
		}
	}
	x.s.run(x.asking, x.run)
}

// window is where the program in the window reads its keys, or nil.
func (x *conn) window() *io.PipeWriter {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.keys
}

// flush records what has been typed since the last line.
func (x *conn) flush() {
	if t := strings.TrimRight(string(x.typed), "\r"); t != "" {
		x.c.Sess.Log(event.Event{Kind: "vnc.keys", Data: map[string]any{"text": t}})
	}
	x.typed = x.typed[:0]
}

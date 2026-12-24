package rdp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// connect goes through the connection sequence up to the client's name and password.
func (s *server) connect(ctx context.Context, c *svc.Conn, asked uint32) {
	b, err := readTPKT(c)
	if err != nil {
		stray(c, b, err)
		return
	}
	if len(b) < 3 || b[1] != 0xf0 {
		stray(c, b, errors.New("not a data packet"))
		return
	}
	cl, ok := parseConnect(b[3:])
	if !ok {
		stray(c, b, errors.New("not an MCS connect"))
		return
	}
	c.Sess.Log(event.Event{Kind: "rdp.client", Host: cl.name, Client: fmt.Sprintf("build %d", cl.build), Data: map[string]any{
		"keyboard": fmt.Sprintf("0x%08x", cl.keyboard), "keyboard_name": keyboards[cl.keyboard&0xffff], "channels": cl.channels, "screen": fmt.Sprintf("%dx%d", cl.width, cl.height), "version": fmt.Sprintf("0x%08x", cl.version)}})
	for _, n := range cl.channels {
		if strings.EqualFold(n, "MS_T120") { // no client asks for this one; the exploit does
			c.Sess.Tag("bluekeep")
		}
	}
	if send(c, response(asked, len(cl.channels))) != nil {
		return
	}
	for range 64 {
		b, err := readTPKT(c)
		if err != nil || len(b) < 4 || b[1] != 0xf0 {
			stray(c, b, errors.New("not an MCS packet"))
			return
		}
		switch p := b[3:]; p[0] >> 2 {
		case 1: // erect domain
		case 10: // attach user
			err = send(c, []byte{0x2e, 0, 0, 6})
		case 14: // join a channel
			if len(p) < 5 {
				return
			}
			err = send(c, append([]byte{0x3e, 0}, p[1], p[2], p[3], p[4], p[3], p[4]))
		case 25: // data
			i, ok := parseInfo(p)
			if !ok {
				continue
			}
			user, known := access.Windows(i.user)
			good := s.d.Access.Password(c.Sess.Src.Addr(), user, i.password, known)
			c.Sess.Log(event.Event{Kind: event.Login, User: i.user, Password: i.password, Host: cl.name, Data: map[string]any{"accepted": good, "method": "rdp", "domain": i.domain,
				"client_address": i.address, "client_dir": i.dir, "timezone": i.zone, "start_program": i.program}})
			refuse(ctx, c)
			return
		default:
			return
		}
		if err != nil {
			return
		}
	}
}

func send(c *svc.Conn, b []byte) error { return writeTPKT(c, append([]byte{2, 0xf0, 0x80}, b...)) }

// client is what a client tells of itself before it logs in.
type client struct {
	version, build, keyboard uint32
	width, height            uint16
	name                     string
	channels                 []string
}

// parseConnect reads an MCS Connect-Initial with the GCC conference request inside it.
func parseConnect(b []byte) (cl client, ok bool) {
	if len(b) < 3 || b[0] != 0x7f || b[1] != 0x65 {
		return cl, false
	}
	_, b, _, ok = ntlm.Next(b[1:])
	if !ok {
		return cl, false
	}
	// Two selectors, a flag and three sets of limits, then the user data.
	var data []byte
	for range 7 {
		if _, data, b, ok = ntlm.Next(b); !ok {
			return cl, false
		}
	}
	i := bytes.Index(data, []byte("Duca"))
	if i < 0 {
		return cl, false
	}
	_, data, ok = perLength(data[i+4:])
	if !ok {
		return cl, false
	}
	for len(data) >= 4 {
		kind, n := binary.LittleEndian.Uint16(data), int(binary.LittleEndian.Uint16(data[2:]))
		if n < 4 || n > len(data) {
			break
		}
		v := data[4:n]
		data = data[n:]
		switch {
		case kind == 0xc001 && len(v) >= 52:
			cl.version, cl.width, cl.height = binary.LittleEndian.Uint32(v), binary.LittleEndian.Uint16(v[4:]), binary.LittleEndian.Uint16(v[6:])
			cl.keyboard, cl.build = binary.LittleEndian.Uint32(v[12:]), binary.LittleEndian.Uint32(v[16:])
			cl.name = wide(v[20:52])
		case kind == 0xc003 && len(v) >= 4:
			for v = v[4:]; len(v) >= 12 && len(cl.channels) < 31; v = v[12:] {
				cl.channels = append(cl.channels, strings.ToValidUTF8(string(bytes.TrimRight(v[:8], "\x00")), "\uFFFD"))
			}
		}
	}
	return cl, cl.version != 0
}

// perLength reads a length in packed encoding.
func perLength(b []byte) (n int, rest []byte, ok bool) {
	switch {
	case len(b) >= 1 && b[0] < 0x80:
		return int(b[0]), b[1:], true
	case len(b) >= 2:
		return int(b[0]&0x7f)<<8 | int(b[1]), b[2:], true
	}
	return 0, nil, false
}

// wide reads UTF-16 up to its first NUL.
func wide(b []byte) string {
	var u []uint16
	for ; len(b) >= 2; b = b[2:] {
		c := binary.LittleEndian.Uint16(b)
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// response accepts the conference, without encryption of its own: TLS has seen to that, or the client did not ask.
func response(asked uint32, channels int) []byte {
	le := binary.LittleEndian
	core := le.AppendUint32([]byte{1, 0x0c, 16, 0}, 0x00080011) // RDP 10.12
	core = le.AppendUint32(le.AppendUint32(core, asked), 0)
	sec := append([]byte{2, 0x0c, 12, 0}, make([]byte, 8)...)
	ids := make([]byte, 0, 64)
	for i := range channels {
		ids = le.AppendUint16(ids, uint16(1004+i)) //nolint:gosec // at most 31
	}
	if channels%2 == 1 {
		ids = append(ids, 0, 0)
	}
	network := le.AppendUint16([]byte{3, 0x0c}, uint16(8+len(ids)))                             //nolint:gosec // at most 31 channels
	network = append(le.AppendUint16(le.AppendUint16(network, 1003), uint16(channels)), ids...) //nolint:gosec // as above
	data := bytes.Join([][]byte{core, sec, network}, nil)
	// The length 0x2a in it is wrong, and what Windows says.
	gcc := []byte{0, 5, 0, 0x14, 0x7c, 0, 1, 0x2a, 0x14, 0x76, 0x0a, 1, 1, 0, 1, 0xc0, 0, 'M', 'c', 'D', 'n'}
	gcc = append(binary.BigEndian.AppendUint16(gcc, uint16(0x8000|len(data))), data...) //nolint:gosec // as above
	num := func(v ...byte) []byte { return ntlm.DER(2, v) }
	limits := ntlm.DER(0x30, num(0x22), num(3), num(0), num(1), num(0), num(1), num(0, 0xff, 0xf8), num(2))
	body := bytes.Join([][]byte{ntlm.DER(0x0a, []byte{0}), num(0), limits, ntlm.DER(4, gcc)}, nil)
	return append(binary.BigEndian.AppendUint16([]byte{0x7f, 0x66, 0x82}, uint16(len(body))), body...) //nolint:gosec // as above
}

// info is the Client Info PDU.
type info struct{ domain, user, password, program, address, dir, zone string }

func parseInfo(p []byte) (i info, ok bool) {
	if len(p) < 8 {
		return i, false
	}
	n, b, ok := perLength(p[6:])
	if !ok || n > len(b) || n < 22 || binary.LittleEndian.Uint16(b)&0x40 == 0 {
		return i, false
	}
	b = b[4:n]
	flags := binary.LittleEndian.Uint32(b[4:])
	unicode := flags&0x10 != 0
	at := 18
	take := func(n int) string {
		if at+n > len(b) {
			at = len(b)
			return ""
		}
		v := b[at:][:n]
		at += n
		if unicode {
			return wide(v)
		}
		return strings.ToValidUTF8(string(bytes.TrimRight(v, "\x00")), "\uFFFD")
	}
	nul := 1
	if unicode {
		nul = 2
	}
	var s [5]string
	for k := range s {
		s[k] = take(int(binary.LittleEndian.Uint16(b[8+2*k:])))
		at += nul
	}
	i = info{domain: s[0], user: s[1], password: s[2], program: s[3]}
	// What follows since RDP 5 is always Unicode: the client's own address, its program's directory, and its time zone.
	unicode = true
	size := func() int {
		if at+2 > len(b) {
			at = len(b)
			return 0
		}
		at += 2
		return int(binary.LittleEndian.Uint16(b[at-2:]))
	}
	size() // address family
	i.address = take(size())
	i.dir = take(size())
	at += 4 // bias
	i.zone = take(64)
	return i, true
}

// refuse lets the login pass and then says the user may not log on here, as a server does to somebody outside the
// Remote Desktop Users group.
func refuse(ctx context.Context, c *svc.Conn) {
	select {
	case <-time.After(700 * time.Millisecond): // a logon takes a moment
	case <-ctx.Done():
		return
	}
	data := func(b []byte) []byte {
		h := []byte{0x68, 0, 1, 3, 0xeb, 0x70}
		if len(b) < 0x80 {
			return append(append(h, byte(len(b))), b...)
		}
		return append(append(h, 0x80|byte(len(b)>>8), byte(len(b))), b...) //nolint:gosec // our own packets
	}
	// Licensing is over: the client is valid.
	if send(c, data([]byte{0x80, 0, 0, 0, 0xff, 3, 16, 0, 7, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0})) != nil {
		return
	}
	// Set Error Info: ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES.
	if send(c, data([]byte{22, 0, 0x17, 0, 0xea, 3, 0xea, 3, 1, 0, 0, 1, 4, 0, 0x2f, 0, 0, 0, 9, 0, 0, 0})) != nil {
		return
	}
	_ = send(c, []byte{0x21, 0x80}) // disconnect: user requested
}

// keyboards names the layouts seen most.
var keyboards = map[uint32]string{0x401: "Arabic", 0x404: "Chinese (Traditional)", 0x405: "Czech", 0x407: "German", 0x408: "Greek", 0x409: "US", 0x40a: "Spanish", 0x40c: "French", 0x40d: "Hebrew", 0x410: "Italian", 0x411: "Japanese",
	0x412: "Korean", 0x413: "Dutch", 0x415: "Polish", 0x416: "Portuguese (Brazil)", 0x418: "Romanian", 0x419: "Russian", 0x41e: "Thai", 0x41f: "Turkish", 0x420: "Urdu", 0x421: "Indonesian", 0x422: "Ukrainian", 0x423: "Belarusian",
	0x429: "Persian", 0x42a: "Vietnamese", 0x439: "Hindi", 0x43f: "Kazakh", 0x804: "Chinese (Simplified)", 0x809: "United Kingdom", 0x80a: "Spanish (Mexico)", 0x816: "Portuguese"}

// Package grpc answers gRPC calls over HTTP/2 without TLS, as far as the clients of the products that we pose as need
// it. Frames come and go in one loop, so a connection costs one goroutine and what it has buffered.
package grpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Preface is what a client of HTTP/2 says first.
const Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// The codes of gRPC that we use.
const (
	OK                 = 0
	Unknown            = 2
	InvalidArgument    = 3
	NotFound           = 5
	ResourceExhausted  = 8
	FailedPrecondition = 9
	OutOfRange         = 11
	Unimplemented      = 12
	Internal           = 13
	Unauthenticated    = 16
)

const (
	maxFrame   = 16 << 10
	maxHeaders = 32 << 10
	maxMessage = 2 << 20 // as etcd has it
	maxOpen    = 100
	maxStreams = 5000
	maxQueued  = 8 << 20
	window     = 65535
	silence    = 5 * time.Minute
)

// The types of frames, their flags, and the errors that end a connection or a stream.
const (
	fData, fHeaders, fReset, fSettings, fPing, fGoAway, fWindow, fContinuation = 0, 1, 3, 4, 6, 7, 8, 9

	endStream, ack, endHeaders, padded, priority = 1, 1, 4, 8, 0x20

	protocolError, flowError, sizeError, refused, tooMuch, badHeaders = 1, 3, 6, 7, 11, 9
)

// Handler takes a message of a call. One for a method with a single request gets one, and ends the call.
type Handler func(c *Call, msg []byte)

// Server is the methods of a product by their paths: "/etcdserverpb.KV/Range".
type Server struct {
	Methods map[string]Handler
	// Begun, if set, is told of every call, also of those for which there is no method.
	Begun func(c *Call)
}

// Call is one method that a client called.
type Call struct {
	Method string
	Meta   map[string]string // the headers, the first of each name

	id      uint32
	conn    *conn
	do      Handler
	in      []byte // of messages that are not whole
	credit  int64  // how much more the client takes
	eaten   int64  // what it sent since it was told that there is room
	begun   bool   // the first headers are out
	ended   bool   // nothing more comes from us but what is queued
	out     []byte
	trailer []byte
	next    func() []byte
	holds   int // what next keeps
}

// Send queues a message.
func (c *Call) Send(msg string) {
	if c.ended {
		return
	}
	c.start()
	c.out = binary.BigEndian.AppendUint32(append(c.out, 0), uint32(len(msg))) //nolint:gosec // ours, and never that long
	c.out = append(c.out, msg...)
	c.conn.queued += len(msg) + 5
}

// Stream sends the messages that next makes, one at a time as the client takes them, and then ends the call. next
// returns nil after the last, and holds that many bytes until then.
func (c *Call) Stream(holds int, next func() []byte) {
	if c.next == nil && !c.ended {
		c.next, c.holds = next, holds
		c.conn.queued += holds
	}
}

// End ends the call.
func (c *Call) End(code int, msg string) {
	if c.ended {
		return
	}
	c.ended = true
	h := []string{"grpc-status", fmt.Sprint(code), "grpc-message", escape(msg)}
	if !c.begun {
		c.conn.headers(c.id, true, append([]string{":status", "200", "content-type", "application/grpc"}, h...)...)
		c.conn.close(c)
		return
	}
	c.trailer = c.conn.encode(h...)
}

func (c *Call) start() {
	if !c.begun {
		c.begun = true
		c.conn.headers(c.id, false, ":status", "200", "content-type", "application/grpc")
	}
}

// escape puts a message in the form that a header can have.
func escape(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c < ' ' || c > '~' || c == '%' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

type conn struct {
	*Server
	r       *bufio.Reader
	w       *bufio.Writer
	enc     *hpack.Encoder
	encoded bytes.Buffer
	dec     *hpack.Decoder
	calls   map[uint32]*Call
	last    uint32
	n       int
	credit  int64 // for the whole connection
	initial int64 // for a new call
	eaten   int64
	held    int // bytes of messages that are not whole
	queued  int
	hold    *budget.Hold
	charged int
}

// fatal is an error of the client's that ends the connection.
type fatal struct {
	code uint32
	why  string
}

func (f fatal) Error() string { return f.why }

// Serve answers on c until the client goes. The client's Preface has been read.
func (s *Server) Serve(ctx context.Context, c *svc.Conn) {
	k := &conn{Server: s, r: bufio.NewReaderSize(c, 4096), w: bufio.NewWriterSize(c, 4096), calls: map[uint32]*Call{}, credit: window, initial: window, hold: c.Hold}
	defer func() { k.hold.Release(int64(k.charged)) }()
	k.enc = hpack.NewEncoder(&k.encoded)
	k.dec = hpack.NewDecoder(4096, nil)
	k.dec.SetMaxStringLength(maxHeaders)
	k.frame(fSettings, 0, 0, []byte{0, 5, 0, 0, maxFrame >> 8, 0}) // SETTINGS_MAX_FRAME_SIZE, as grpc-go begins
	c.SetIdle(silence)
	for ctx.Err() == nil {
		if k.w.Flush() != nil {
			return
		}
		if err := k.step(); err != nil {
			if f := (fatal{}); errors.As(err, &f) {
				b := binary.BigEndian.AppendUint32(nil, k.last)
				k.frame(fGoAway, 0, 0, append(binary.BigEndian.AppendUint32(b, f.code), f.why...))
				_ = k.w.Flush()
			}
			return
		}
		if !k.push() || !k.pay() {
			return
		}
	}
}

// pay charges what is held to the client's memory, in steps of 64 KiB, and reports whether there is room for it.
func (k *conn) pay() bool {
	n := (k.held + k.queued) >> 16 << 16
	if more := int64(n - k.charged); more < 0 {
		k.hold.Release(-more)
	} else if k.queued > 2*maxQueued || k.hold.Charge(more) != nil {
		return false
	}
	k.charged = n
	return true
}

func (k *conn) frame(kind, flags byte, id uint32, b []byte) {
	h := binary.BigEndian.AppendUint32(nil, uint32(len(b))<<8|uint32(kind)) //nolint:gosec // no frame is longer than maxFrame
	h = binary.BigEndian.AppendUint32(append(h, flags), id)
	_, _ = k.w.Write(h)
	_, _ = k.w.Write(b)
}

func (k *conn) encode(kv ...string) []byte {
	k.encoded.Reset()
	for i := 0; i+1 < len(kv); i += 2 {
		_ = k.enc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	return bytes.Clone(k.encoded.Bytes())
}

func (k *conn) headers(id uint32, last bool, kv ...string) {
	flags := byte(endHeaders)
	if last {
		flags |= endStream
	}
	k.frame(fHeaders, flags, id, k.encode(kv...))
}

func (k *conn) reset(id, code uint32) {
	k.frame(fReset, 0, id, binary.BigEndian.AppendUint32(nil, code))
}

func (k *conn) close(c *Call) {
	k.held -= len(c.in)
	k.queued -= len(c.out) + c.holds
	c.ended, c.in, c.out, c.next = true, nil, nil, nil
	delete(k.calls, c.id)
}

// read takes in a frame.
func (k *conn) read() (kind, flags byte, id uint32, b []byte, err error) {
	var h [9]byte
	if _, err = io.ReadFull(k.r, h[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(h[:4]) >> 8
	if n > maxFrame {
		return 0, 0, 0, nil, fatal{sizeError, "http2: frame too large"}
	}
	b = make([]byte, n)
	_, err = io.ReadFull(k.r, b)
	return h[3], h[4], binary.BigEndian.Uint32(h[5:]) &^ (1 << 31), b, err
}

// step takes in a frame and does what it says.
func (k *conn) step() error {
	kind, flags, id, b, err := k.read()
	if err != nil {
		return err
	}
	if flags&padded != 0 && (kind == fData || kind == fHeaders) {
		if len(b) == 0 || int(b[0]) >= len(b) {
			return fatal{protocolError, "pad size too large"}
		}
		b = b[1 : len(b)-int(b[0])]
	}
	switch kind {
	case fSettings:
		if flags&ack != 0 {
			return nil
		}
		for ; len(b) >= 6; b = b[6:] {
			if v := binary.BigEndian.Uint32(b[2:]); binary.BigEndian.Uint16(b) == 4 { // SETTINGS_INITIAL_WINDOW_SIZE
				if v > 1<<31-1 {
					return fatal{flowError, "window too large"}
				}
				for _, c := range k.calls {
					c.credit += int64(v) - k.initial
				}
				k.initial = int64(v)
			}
		}
		k.frame(fSettings, ack, 0, nil)
	case fPing:
		if flags&ack == 0 && len(b) == 8 {
			k.frame(fPing, ack, 0, b)
		}
	case fGoAway:
		return io.EOF
	case fWindow:
		if len(b) != 4 {
			return fatal{sizeError, "bad window update"}
		}
		n := int64(binary.BigEndian.Uint32(b) &^ (1 << 31))
		if id == 0 {
			if k.credit += n; k.credit > 1<<31-1 {
				return fatal{flowError, "window too large"}
			}
		} else if c := k.calls[id]; c != nil {
			if c.credit += n; c.credit > 1<<31-1 {
				k.reset(id, flowError)
				k.close(c)
			}
		}
	case fReset:
		if c := k.calls[id]; c != nil {
			k.close(c)
		}
	case fHeaders:
		if flags&priority != 0 {
			if len(b) < 5 {
				return fatal{protocolError, "bad priority"}
			}
			b = b[5:]
		}
		for more := flags; more&endHeaders == 0; {
			kind, next, of, rest, err := k.read()
			if err != nil {
				return err
			}
			if kind != fContinuation || of != id || len(b)+len(rest) > maxHeaders {
				return fatal{protocolError, "bad continuation"}
			}
			b, more = append(b, rest...), next
		}
		return k.begin(id, b, flags&endStream != 0)
	case fData:
		return k.data(id, b, len(b), flags&endStream != 0)
	case fContinuation:
		return fatal{protocolError, "unexpected continuation"}
	}
	return nil
}

// begin starts the call that a block of headers describes.
func (k *conn) begin(id uint32, block []byte, last bool) error {
	f, err := k.dec.DecodeFull(block)
	if err != nil {
		return fatal{badHeaders, "bad headers"}
	}
	if k.calls[id] != nil { // trailers, which no client of gRPC sends
		return nil
	}
	if id%2 == 0 || id <= k.last {
		return fatal{protocolError, "bad stream number"}
	}
	k.last = id
	if k.n++; k.n > maxStreams {
		return fatal{tooMuch, "too many streams"}
	}
	if len(k.calls) >= maxOpen || k.queued > maxQueued {
		k.reset(id, refused)
		return nil
	}
	c := &Call{Meta: map[string]string{}, id: id, conn: k, credit: k.initial}
	for _, h := range f {
		if _, ok := c.Meta[h.Name]; !ok && len(c.Meta) < 64 {
			c.Meta[h.Name] = h.Value
		}
	}
	c.Method = c.Meta[":path"]
	if k.Begun != nil {
		k.Begun(c)
	}
	k.calls[id] = c
	if t := c.Meta["content-type"]; t != "application/grpc" && !strings.HasPrefix(t, "application/grpc+") && !strings.HasPrefix(t, "application/grpc;") {
		k.headers(id, true, ":status", "415", "content-type", "application/grpc", "grpc-status", fmt.Sprint(InvalidArgument), "grpc-message", escape(fmt.Sprintf("invalid gRPC request content-type %q", t)))
		k.close(c)
		return nil
	}
	if c.do = k.Methods[c.Method]; c.do != nil {
		if last {
			c.End(OK, "")
		}
		return nil
	}
	service, method, ok := strings.Cut(strings.TrimPrefix(c.Method, "/"), "/")
	switch {
	case !ok:
		c.End(Unimplemented, fmt.Sprintf("malformed method name: %q", c.Method))
	case k.has(service):
		c.End(Unimplemented, "unknown method "+method+" for service "+service)
	default:
		c.End(Unimplemented, "unknown service "+service)
	}
	return nil
}

func (k *conn) has(service string) bool {
	for m := range k.Methods {
		if strings.HasPrefix(m, "/"+service+"/") {
			return true
		}
	}
	return false
}

// data takes in a part of a call's messages. all is what it counts for in the windows.
func (k *conn) data(id uint32, b []byte, all int, last bool) error {
	room := func(of *int64, id uint32, n int) {
		if *of += int64(n); *of >= window/4 {
			k.frame(fWindow, 0, id, binary.BigEndian.AppendUint32(nil, uint32(*of))) //nolint:gosec // less than two frames
			*of = 0
		}
	}
	room(&k.eaten, 0, all)
	c := k.calls[id]
	if c == nil {
		if id > k.last || id == 0 {
			return fatal{protocolError, "data for no stream"}
		}
		return nil
	}
	if c.ended {
		return nil
	}
	if !last {
		room(&c.eaten, id, all)
	}
	if k.held+len(b) > maxMessage+maxFrame {
		c.End(ResourceExhausted, fmt.Sprintf("grpc: received message larger than max (%d vs. %d)", maxMessage+1, maxMessage))
		return nil
	}
	c.in = append(c.in, b...)
	k.held += len(b)
	for len(c.in) >= 5 && !c.ended && k.calls[id] == c {
		n := binary.BigEndian.Uint32(c.in[1:])
		switch {
		case n > maxMessage:
			c.End(ResourceExhausted, fmt.Sprintf("grpc: received message larger than max (%d vs. %d)", n, maxMessage))
			return nil
		case c.in[0] != 0:
			c.End(Unimplemented, fmt.Sprintf("grpc: Decompressor is not installed for grpc-encoding %q", c.Meta["grpc-encoding"]))
			return nil
		case len(c.in) < int(n)+5:
			if last {
				c.End(Internal, "unexpected EOF")
			}
			return nil
		}
		msg := c.in[5 : 5+n]
		c.do(c, msg)
		if k.calls[id] == c {
			c.in = c.in[5+n:]
			k.held -= int(n) + 5
		}
	}
	if last && c.next == nil && !c.ended { // the client has nothing more to ask of a call that would go on
		c.End(OK, "")
	}
	return nil
}

// push sends what the client has room for.
func (k *conn) push() bool {
	for id, c := range k.calls {
		for {
			if len(c.out) == 0 && c.next != nil && !c.ended {
				if msg := c.next(); msg != nil {
					c.Send(string(msg))
				} else {
					c.next = nil
					c.End(OK, "")
				}
			}
			n := int(min(int64(len(c.out)), k.credit, c.credit, maxFrame))
			if n <= 0 {
				break
			}
			k.frame(fData, 0, id, c.out[:n])
			c.out = c.out[n:]
			k.queued -= n
			k.credit -= int64(n)
			c.credit -= int64(n)
			if k.w.Flush() != nil {
				return false
			}
		}
		if len(c.out) == 0 && c.trailer != nil {
			k.frame(fHeaders, endHeaders|endStream, id, c.trailer)
			k.close(c)
		}
	}
	return k.w.Flush() == nil
}

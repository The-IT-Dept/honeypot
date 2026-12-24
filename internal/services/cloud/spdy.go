package cloud

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"sync"
)

// spdy is the server's side of SPDY/3.1 as Kubernetes uses it to carry the streams of exec, attach and port-forward:
// the client opens every stream, with a few headers, and either side may end it. Nothing of its flow control is used by
// the clients in question, so none is here.
type spdy struct {
	w  io.Writer
	mu sync.Mutex
	z  *zlib.Writer
	h  bytes.Buffer // what z writes
}

// The frames that matter.
const (
	spdySyn       = 1
	spdySynReply  = 2
	spdyReset     = 3
	spdyPing      = 6
	spdyGoAway    = 7
	spdyFin       = 1
	spdyMost      = 1 << 20 // of a frame's length
	spdyMaxFields = 32
)

func newSPDY(w io.Writer) *spdy {
	c := &spdy{w: w}
	c.z, _ = zlib.NewWriterLevelDict(&c.h, zlib.BestCompression, []byte(spdyWords)) // fails only for a wrong level
	return c
}

func (c *spdy) control(kind uint16, flags byte, body []byte) error {
	b := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint16(b, 0x8003)
	binary.BigEndian.PutUint16(b[2:], kind)
	binary.BigEndian.PutUint32(b[4:], uint32(len(body))|uint32(flags)<<24) //nolint:gosec // short
	_, err := c.w.Write(append(b, body...))
	return err
}

// accept answers the opening of a stream, which has no headers of its own.
func (c *spdy) accept(id uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.h.Reset()
	_, _ = c.z.Write([]byte{0, 0, 0, 0})
	_ = c.z.Flush()
	return c.control(spdySynReply, 0, append(binary.BigEndian.AppendUint32(nil, id), c.h.Bytes()...))
}

// send writes to a stream, and ends our half of it if fin is set.
func (c *spdy) send(id uint32, p string, fin bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for first := true; first || len(p) > 0; first = false {
		n := min(len(p), 32<<10)
		b := binary.BigEndian.AppendUint32(make([]byte, 0, 8+n), id)
		flags := uint32(0)
		if fin && n == len(p) {
			flags = spdyFin << 24
		}
		b = binary.BigEndian.AppendUint32(b, uint32(n)|flags) //nolint:gosec // at most 32 KiB
		if _, err := c.w.Write(append(b, p[:n]...)); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

var errSPDY = errors.New("spdy: not what a client of ours sends")

// serve reads frames until the connection ends. opened is told of a new stream, and data of what arrives on one.
func (c *spdy) serve(r io.Reader, opened func(id uint32, h http.Header) error, data func(id uint32, p []byte, fin bool) error) error {
	block := &limited{} // the headers of all streams are one compressed text
	var names io.Reader
	head := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, head); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint32(head[4:]) & 0xffffff)
		if n > spdyMost {
			return errSPDY
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		fin := head[4]&spdyFin != 0
		if head[0]&0x80 == 0 {
			if err := data(binary.BigEndian.Uint32(head), body, fin); err != nil {
				return err
			}
			continue
		}
		switch binary.BigEndian.Uint16(head[2:]) {
		case spdySyn:
			if n < 10 {
				return errSPDY
			}
			block.b = body[10:]
			if names == nil {
				z, err := zlib.NewReaderDict(block, []byte(spdyWords))
				if err != nil {
					return err
				}
				names = z
			}
			h, err := spdyHeaders(names)
			if err != nil {
				return err
			}
			id := binary.BigEndian.Uint32(body) & 0x7fffffff
			if err = opened(id, h); err == nil && fin {
				err = data(id, nil, true)
			}
			if err != nil {
				return err
			}
		case spdyPing:
			c.mu.Lock()
			err := c.control(spdyPing, 0, body)
			c.mu.Unlock()
			if err != nil {
				return err
			}
		case spdyReset:
			if n >= 4 {
				if err := data(binary.BigEndian.Uint32(body)&0x7fffffff, nil, true); err != nil {
					return err
				}
			}
		case spdyGoAway:
			return io.EOF
		}
	}
}

// limited gives the decompressor one block at a time. It reads single bytes, so nothing of the next is taken early.
type limited struct{ b []byte }

func (l *limited) ReadByte() (byte, error) {
	if len(l.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	x := l.b[0]
	l.b = l.b[1:]
	return x, nil
}

func (l *limited) Read(p []byte) (int, error) {
	if len(l.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, l.b)
	l.b = l.b[n:]
	return n, nil
}

func spdyHeaders(r io.Reader) (http.Header, error) {
	left := 16 << 10
	number := func() (int, error) {
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint32(b[:]))
		if left -= n; left < 0 {
			return 0, errSPDY
		}
		return n, nil
	}
	word := func() (string, error) {
		n, err := number()
		if err != nil {
			return "", err
		}
		b := make([]byte, n)
		_, err = io.ReadFull(r, b)
		return string(b), err
	}
	n, err := number()
	if err != nil || n > spdyMaxFields {
		return nil, errors.Join(err, errSPDY)
	}
	h := http.Header{}
	for range n {
		k, err := word()
		if err != nil {
			return nil, err
		}
		v, err := word()
		if err != nil {
			return nil, err
		}
		h.Set(k, v)
	}
	return h, nil
}

// spdyWords is the text that both sides' compressors know beforehand. It is in the specification of SPDY/3.
const spdyWords = "" +
	"\x00\x00\x00\x07options\x00\x00\x00\x04head\x00\x00\x00\x04post\x00\x00\x00\x03put\x00\x00\x00\x06delete\x00\x00\x00\x05trace\x00\x00\x00\x06accept\x00\x00\x00\x0eaccept-ch" +
	"arset\x00\x00\x00\x0faccept-encoding\x00\x00\x00\x0faccept-language\x00\x00\x00\x0daccept-ranges\x00\x00\x00\x03age\x00\x00\x00\x05allow" +
	"\x00\x00\x00\x0dauthorization\x00\x00\x00\x0dcache-control\x00\x00\x00\x0aconnection\x00\x00\x00\x0ccontent-base\x00\x00\x00\x10content-" +
	"encoding\x00\x00\x00\x10content-language\x00\x00\x00\x0econtent-length\x00\x00\x00\x10content-location\x00\x00\x00\x0bconten" +
	"t-md5\x00\x00\x00\x0dcontent-range\x00\x00\x00\x0ccontent-type\x00\x00\x00\x04date\x00\x00\x00\x04etag\x00\x00\x00\x06expect\x00\x00\x00\x07expires\x00" +
	"\x00\x00\x04from\x00\x00\x00\x04host\x00\x00\x00\x08if-match\x00\x00\x00\x11if-modified-since\x00\x00\x00\x0dif-none-match\x00\x00\x00\x08if-rang" +
	"e\x00\x00\x00\x13if-unmodified-since\x00\x00\x00\x0dlast-modified\x00\x00\x00\x08location\x00\x00\x00\x0cmax-forwards\x00\x00\x00\x06pra" +
	"gma\x00\x00\x00\x12proxy-authenticate\x00\x00\x00\x13proxy-authorization\x00\x00\x00\x05range\x00\x00\x00\x07referer\x00\x00\x00\x0bretr" +
	"y-after\x00\x00\x00\x06server\x00\x00\x00\x02te\x00\x00\x00\x07trailer\x00\x00\x00\x11transfer-encoding\x00\x00\x00\x07upgrade\x00\x00\x00\x0auser-a" +
	"gent\x00\x00\x00\x04vary\x00\x00\x00\x03via\x00\x00\x00\x07warning\x00\x00\x00\x10www-authenticate\x00\x00\x00\x06method\x00\x00\x00\x03get\x00\x00\x00\x06statu" +
	"s\x00\x00\x00\x06200 OK\x00\x00\x00\x07version\x00\x00\x00\x08HTTP/1.1\x00\x00\x00\x03url\x00\x00\x00\x06public\x00\x00\x00\x0aset-cookie\x00\x00\x00\x0akeep-al" +
	"ive\x00\x00\x00\x06origin100101201202205206300302303304305306307402405406407408409410411" +
	"412413414415416417502504505203 Non-Authoritative Information204 No Content30" +
	"1 Moved Permanently400 Bad Request401 Unauthorized403 Forbidden404 Not Found" +
	"500 Internal Server Error501 Not Implemented503 Service UnavailableJan Feb M" +
	"ar Apr May Jun Jul Aug Sept Oct Nov Dec 00:00:00 Mon, Tue, Wed, Thu, Fri, Sa" +
	"t, Sun, GMTchunked,text/html,image/png,image/jpg,image/gif,application/xml,a" +
	"pplication/xhtml+xml,text/plain,text/javascript,publicprivatemax-age=gzip,de" +
	"flate,sdchcharset=utf-8charset=iso-8859-1,utf-,*,enq=0."

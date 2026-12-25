package ipmi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the protocol's
	"crypto/sha256"
	"io"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/services/bmc"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// inside takes a message of a session apart, and puts the answer together.
func (s *service) inside(p *svc.Packet, id uint32, kind byte, b []byte, n int) ([]byte, bool) {
	x := s.find(p, id)
	if x == nil {
		return nil, true
	}
	x.turn.Lock()
	defer x.turn.Unlock()
	if !x.up || x.old {
		return nil, true
	}
	signed, sealed := kind&0x40 != 0, kind&0x80 != 0
	if signed != (x.seal != 0) || sealed && x.cipher == 0 {
		return nil, true
	}
	if signed {
		size := x.tag()
		if len(b) < 12+n+2+size || !hmac.Equal(x.stamp(b[:len(b)-size]), b[len(b)-size:]) {
			return nil, true
		}
	}
	p.Known()
	m := b[12:][:n]
	if sealed {
		if m = x.unseal(m); m == nil {
			return nil, true
		}
	}
	switch kind & 0x3f {
	case 0:
		reply, ok := s.command(p, x, m)
		if reply == nil {
			return nil, ok
		}
		return x.wrap(0, reply), true
	case 1:
		if c := x.serial(); c != nil {
			if reply := c.takes(m); reply != nil {
				return x.wrap(1, reply), true
			}
		}
		return nil, true
	}
	return nil, false
}

func (x *session) serial() *console { x.mu.Lock(); defer x.mu.Unlock(); return x.sol }

// tag is how long the signature is.
func (x *session) tag() int {
	if x.seal == 4 {
		return 16
	}
	return 12
}

func (x *session) stamp(b []byte) []byte {
	f := sha1.New
	if x.seal == 4 {
		f = sha256.New
	}
	return sign(f, x.k1, b)[:x.tag()]
}

func (x *session) unseal(b []byte) []byte {
	if len(b) < 32 || len(b)%16 != 0 {
		return nil
	}
	c, err := aes.NewCipher(x.k2[:16])
	if err != nil {
		return nil
	}
	out := make([]byte, len(b)-16)
	cipher.NewCBCDecrypter(c, b[:16]).CryptBlocks(out, b[16:])
	pad := int(out[len(out)-1])
	if pad >= len(out) {
		return nil
	}
	return out[:len(out)-1-pad]
}

// wrap makes a message of what kind it is: encrypted and signed as the two sides agreed.
func (x *session) wrap(kind byte, m []byte) []byte {
	x.mu.Lock()
	x.seq++
	seq := x.seq
	x.mu.Unlock()
	if x.cipher != 0 {
		kind |= 0x80
		pad := (16 - (len(m)+1)%16) % 16
		b := make([]byte, 16, 16+len(m)+pad+1)
		_, _ = rand.Read(b)
		b = append(b, m...)
		for i := range pad {
			b = append(b, byte(i+1))
		}
		b = append(b, byte(pad))
		c, err := aes.NewCipher(x.k2[:16])
		if err != nil {
			return nil
		}
		cipher.NewCBCEncrypter(c, b[:16]).CryptBlocks(b[16:], b[16:])
		m = b
	}
	if x.seal != 0 {
		kind |= 0x40
	}
	out := le.AppendUint32([]byte{6, kind}, x.console)
	out = append(le.AppendUint16(le.AppendUint32(out, seq), uint16(len(m))), m...)
	if x.seal == 0 {
		return out
	}
	pad := byte(0)
	for (len(out)+2)%4 != 0 {
		out = append(out, 0xff)
		pad++
	}
	out = append(out, pad, 7)
	return append(out, x.stamp(out)...)
}

// console is the serial port over the network. Both sides number what they send and say what has arrived.
type console struct {
	x    *session
	send func([]byte)
	stop func()
	in   chan []byte

	mu   sync.Mutex
	seq  byte // of the last that was sent
	last byte // of the last that came, which may come again
	done chan struct{}
	acks chan byte
}

const (
	maxConsoles = 32 // for everybody together
	consoleLife = time.Hour
	piece       = 200 // bytes of output in one message
)

var consoles = make(chan struct{}, maxConsoles)

// starts opens the port for a session, or reports false when no other can be.
func (s *service) starts(p *svc.Packet, x *session) bool {
	select {
	case consoles <- struct{}{}:
	default:
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), consoleLife)
	ctx, hold := s.d.Budget.Open(ctx, p.Sess.Src.Addr())
	c := &console{x: x, send: p.Send, stop: cancel, in: make(chan []byte, 256), acks: make(chan byte, 4), done: make(chan struct{})}
	x.mu.Lock()
	x.sol = c
	x.mu.Unlock()
	seen := s.see(p)
	p.Sess.Go(func() {
		defer func() {
			cancel()
			hold.Close()
			close(c.done)
			<-consoles
		}()
		bmc.Console(budget.Alone(ctx), seen, p.Sess, struct {
			io.Reader
			io.Writer
		}{&keys{ctx: ctx, c: c}, out{ctx, c}})
	})
	return true
}

func (x *session) talks() bool {
	c := x.serial()
	if c == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

func (x *session) ends() {
	x.mu.Lock()
	c := x.sol
	x.sol = nil
	x.mu.Unlock()
	if c != nil {
		c.stop()
	}
}

// takes is what the client sends: keys, or that it has what was sent. The answer says that they have arrived.
func (c *console) takes(m []byte) []byte {
	if len(m) < 4 {
		return nil
	}
	seq, ack, data := m[0]&15, m[1]&15, m[4:]
	if ack != 0 {
		select {
		case c.acks <- ack:
		default:
		}
	}
	if seq == 0 {
		return nil
	}
	c.mu.Lock()
	again := seq == c.last
	c.last = seq
	c.mu.Unlock()
	if !again && len(data) > 0 {
		select {
		case c.in <- bytes.Clone(data):
		default: // as with a real port, what nobody reads is lost in the end
		}
	}
	return []byte{0, seq, byte(len(data)), 0}
}

// keys reads what the client types.
type keys struct {
	ctx  context.Context //nolint:containedctx // of the console, which a Reader has no other way to learn of
	c    *console
	rest []byte
}

func (k *keys) Read(p []byte) (int, error) {
	for len(k.rest) == 0 {
		select {
		case k.rest = <-k.c.in:
		case <-k.ctx.Done():
			return 0, io.EOF
		}
	}
	n := copy(p, k.rest)
	k.rest = k.rest[n:]
	return n, nil
}

// out sends what the server writes, and waits for each piece to arrive.
type out struct {
	ctx context.Context //nolint:containedctx // of the console, which a Writer has no other way to learn of
	c   *console
}

func (o out) Write(b []byte) (int, error) {
	n := 0
	for len(b) > 0 {
		k := min(len(b), piece)
		c := o.c
		c.mu.Lock()
		c.seq = c.seq%15 + 1
		seq := c.seq
		c.mu.Unlock()
		m := append([]byte{seq, 0, 0, 0}, b[:k]...)
		arrived := false
		for try := 0; try < 6 && !arrived; try++ {
			if c.send == nil {
				return n, io.ErrClosedPipe
			}
			c.send(append([]byte{6, 0, 0xff, 7}, c.x.wrap(1, m)...))
			t := time.NewTimer(700 * time.Millisecond)
		wait:
			for {
				select {
				case a := <-c.acks:
					if arrived = a == seq; arrived {
						break wait
					}
				case <-t.C:
					break wait
				case <-o.ctx.Done():
					t.Stop()
					return n, o.ctx.Err()
				}
			}
			t.Stop()
		}
		if !arrived {
			c.stop() // nobody is there
			return n, io.ErrClosedPipe
		}
		b, n = b[k:], n+k
	}
	return n, nil
}

package ssh

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// odd is an SSH client that sends whatever it is told to, in any order, and writes down what comes back. It knows one
// algorithm of each kind.
type odd struct {
	t   *testing.T
	nc  net.Conn
	in  chan []byte // packets, or text before the first of them; closed with the connection
	out *bytes.Buffer

	hello, version string
	theirs, ours   []byte // KEXINITs
	session, k, h  []byte
	priv           *ecdh.PrivateKey
	w              oddHalf
	r              oddHalf
	newR           chan oddHalf
	strict         bool
	start          time.Time
	gone           bool
	reset          bool // it ended with a reset, as it does when the server had not read everything
}

type oddHalf struct {
	s   cipher.Stream
	mac []byte
	seq uint32
}

const oddVersion = "SSH-2.0-odd"

var (
	oddKex  = "curve25519-sha256"
	oddInit = []string{oddKex, "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}
)

func str(l ...string) []byte {
	var b []byte
	for _, s := range l {
		b = appendString(b, s)
	}
	return b
}

func num(l ...uint32) []byte {
	var b []byte
	for _, n := range l {
		b = binary.BigEndian.AppendUint32(b, n)
	}
	return b
}

func msg(kind byte, parts ...[]byte) []byte {
	return append([]byte{kind}, bytes.Join(parts, nil)...)
}

func kexInit(lists []string, follows byte) []byte {
	return msg(20, make([]byte, 16), str(lists...), []byte{follows, 0, 0, 0, 0})
}

// newOdd connects and has the server's identification line.
func newOdd(t *testing.T, nc net.Conn) *odd {
	o := &odd{t: t, nc: nc, out: &bytes.Buffer{}, in: make(chan []byte, 1000), newR: make(chan oddHalf, 4), start: time.Now()}
	_ = nc.SetDeadline(time.Now().Add(40 * time.Second))
	r := bufio.NewReader(nc)
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	o.version = strings.TrimRight(line, "\r\n")
	go o.read(r)
	return o
}

// read hands on packets. What is no packet is given as it came, with a zero before it.
func (o *odd) read(r *bufio.Reader) {
	defer close(o.in)
	for {
		block := 16
		head, err := r.Peek(5)
		if err != nil || o.r.s == nil && (head[0] != 0 || head[1] != 0) {
			b, err := io.ReadAll(r)
			if b = bytes.TrimSuffix(b, []byte("\r\n")); len(b) > 0 { // which a reset may overtake
				o.in <- append([]byte{0}, b...)
			}
			o.reset = errors.Is(err, syscall.ECONNRESET)
			return
		}
		first := make([]byte, block)
		if o.r.s == nil {
			first = first[:8]
		}
		if _, err := io.ReadFull(r, first); err != nil {
			return
		}
		if o.r.s != nil {
			o.r.s.XORKeyStream(first, first)
		}
		n := int(binary.BigEndian.Uint32(first))
		if n > 1<<18 || n < len(first)-4 {
			o.in <- append([]byte{0}, "garbled"...)
			return
		}
		rest := make([]byte, n+4-len(first))
		if _, err := io.ReadFull(r, rest); err != nil {
			return
		}
		if o.r.s != nil {
			o.r.s.XORKeyStream(rest, rest)
			if _, err := io.ReadFull(r, make([]byte, 32)); err != nil {
				return
			}
		}
		p := append(first, rest...)[5:]
		p = p[:n-1-int(first[4])]
		if p[0] == 21 {
			o.r = <-o.newR
		}
		o.in <- p
	}
}

func (o *odd) raw(b []byte) { _, _ = o.nc.Write(b) }

func (o *odd) packet(p []byte) []byte {
	block := 8
	if o.w.s != nil {
		block = 16
	}
	pad := block - (5+len(p))%block
	if pad < 4 {
		pad += block
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(1+len(p)+pad))
	b = append(append(append(b, byte(pad)), p...), make([]byte, pad)...)
	return o.seal(b)
}

func (o *odd) seal(b []byte) []byte {
	if o.w.s != nil {
		m := hmac.New(sha256.New, o.w.mac)
		m.Write(num(o.w.seq))
		m.Write(b)
		o.w.s.XORKeyStream(b, b)
		b = m.Sum(b)
	}
	o.w.seq++
	return b
}

func (o *odd) send(l ...[]byte) {
	for _, p := range l {
		o.raw(o.packet(p))
	}
}

// next is the next packet, or nil at the end.
func (o *odd) next(limit time.Duration) (p []byte, ok bool) {
	select {
	case p, open := <-o.in:
		if !open {
			o.gone = true
			return nil, true
		}
		return p, true
	case <-time.After(limit):
		return nil, false
	}
}

// see writes down everything that comes until the server is quiet or gone. slow says that an answer takes its time.
func (o *odd) see(what string)  { o.watch(what, 700*time.Millisecond) }
func (o *odd) slow(what string) { o.watch(what, 6*time.Second) }

func (o *odd) watch(what string, first time.Duration) {
	at := time.Now()
	fmt.Fprintf(o.out, "> %s\n", what)
	for limit := first; !o.gone; limit = 250 * time.Millisecond {
		p, ok := o.next(limit)
		if !ok {
			return
		}
		late := ""
		if took := time.Since(at); took > time.Second {
			late = " (late)"
		}
		if o.gone {
			how := "closed"
			if o.reset {
				how = "reset"
			}
			fmt.Fprintf(o.out, "< %s%s\n", how, late)
			return
		}
		fmt.Fprintf(o.out, "< %s%s\n", describe(p), late)
	}
}

func describe(p []byte) string {
	if p[0] == 0 {
		return fmt.Sprintf("text %q", p[1:])
	}
	body := p[1:]
	switch p[0] {
	case 20:
		sum := sha256.Sum256(body[16:])
		return fmt.Sprintf("20 with lists that come to %x", sum[:4])
	case 31:
		if p, rest, ok := takeString(body); ok {
			if g, rest, ok := takeString(rest); ok && len(rest) == 0 && len(g) == 1 {
				return fmt.Sprintf("31 with a group of %d bits", new(big.Int).SetBytes(p).BitLen())
			}
		}
		return "31 of a key exchange"
	case 80:
		if name, rest, ok := takeString(body); ok && string(name) == "hostkeys-00@openssh.com" {
			n := 0
			for rest = rest[1:]; len(rest) > 0; n++ {
				_, rest, _ = takeString(rest)
			}
			return fmt.Sprintf("80 hostkeys-00@openssh.com with %d keys", n)
		}
	case 4: // on which line it found the key
		body = regexp.MustCompile(`_keys:\d+:`).ReplaceAll(body, []byte("_keys:N:"))
	case 81:
		if len(body) > 40 {
			return "81 with signatures"
		}
	case 1:
		if len(body) < 8 {
			break
		}
		text, _, _ := takeString(body[4:])
		return fmt.Sprintf("disconnect %d %q %q", binary.BigEndian.Uint32(body), text, body[8+len(text):])
	}
	return fmt.Sprintf("%d %q", p[0], body)
}

// greet sends the identification line.
func (o *odd) greet() *odd { o.hello = oddVersion; o.raw([]byte(oddVersion + "\r\n")); return o }

// want reads up to a packet of this kind, writing down nothing.
func (o *odd) want(kind byte) []byte {
	for {
		p, ok := o.next(10 * time.Second)
		if !ok || p == nil {
			o.t.Errorf("no message %d came", kind)
			o.gone = true
			return make([]byte, 64)
		}
		if p[0] == kind {
			return p
		}
	}
}

func (o *odd) offer(extra string) {
	l := append([]string{}, oddInit...)
	l[0] += extra
	o.strict = strings.Contains(extra, "kex-strict-c-v00@openssh.com")
	o.ours = kexInit(l, 0)
	o.send(o.ours)
}

func (o *odd) ecdhInit() []byte {
	o.priv, _ = ecdh.X25519().GenerateKey(rand.Reader)
	return msg(30, str(string(o.priv.PublicKey().Bytes())))
}

// finish reads the reply of a key exchange and makes the keys, which are used once NEWKEYS has been sent.
func (o *odd) finish() (next oddHalf) {
	if o.gone {
		return
	}
	reply := o.want(31)
	if o.gone {
		return
	}
	key, rest, _ := takeString(reply[1:])
	pub, _, _ := takeString(rest)
	point, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		o.t.Error(err)
		o.gone = true
		return
	}
	secret, _ := o.priv.ECDH(point)
	secret = bytes.TrimLeft(secret, "\x00")
	if secret[0] >= 0x80 {
		secret = append([]byte{0}, secret...)
	}
	o.k = str(string(secret))
	h := sha256.Sum256(append(str(o.hello, o.version, string(o.ours), string(o.theirs), string(key), string(o.priv.PublicKey().Bytes()), string(pub)), o.k...))
	if o.h = h[:]; o.session == nil {
		o.session = o.h
	}
	half := func(tag byte) oddHalf {
		derive := func(tag byte) []byte {
			s := sha256.Sum256(append(append(append(append([]byte{}, o.k...), o.h...), tag), o.session...))
			return s[:]
		}
		c, _ := aes.NewCipher(derive(tag + 2)[:16])
		return oddHalf{s: cipher.NewCTR(c, derive(tag)[:16]), mac: derive(tag + 4)}
	}
	o.newR <- half('B')
	return half('A')
}

func (o *odd) newKeys(h oddHalf) {
	o.send([]byte{21})
	if !o.strict {
		h.seq = o.w.seq
	}
	o.w = h
}

// exchange does a whole key exchange; extra is added to the methods offered.
func (o *odd) exchange(extra string) *odd {
	if o.session == nil {
		o.greet()
		o.theirs = o.want(20)
	}
	o.offer(extra)
	if o.session != nil {
		o.theirs = o.want(20)
	}
	o.send(o.ecdhInit())
	o.newKeys(o.finish())
	return o
}

func (o *odd) service() *odd {
	o.send(msg(5, str("ssh-userauth")))
	o.want(6)
	return o
}

func request(user, service, method string, rest ...[]byte) []byte {
	return msg(50, str(user, service, method), bytes.Join(rest, nil))
}

func passwordOf(user, pw string) []byte {
	return request(user, "ssh-connection", "password", []byte{0}, str(pw))
}

// login gets in as root.
func (o *odd) login() *odd {
	o.exchange("").service()
	o.send(passwordOf("root", oddPassword))
	o.want(52)
	o.want(80)
	return o
}

// oddKey is a key that the server knows (0), or one that it does not.
func oddKey(n byte) gossh.Signer {
	s, err := gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n + 7}, 32)))
	if err != nil {
		panic(err)
	}
	return s
}

func ask(user string, k gossh.Signer) []byte {
	return request(user, "ssh-connection", "publickey", []byte{0}, str(k.PublicKey().Type(), string(k.PublicKey().Marshal())))
}

func (o *odd) signed(user string, k gossh.Signer, spoil bool) []byte {
	p := request(user, "ssh-connection", "publickey", []byte{1}, str(k.PublicKey().Type(), string(k.PublicKey().Marshal())))
	sig, err := k.Sign(rand.Reader, append(str(string(o.session)), p...))
	if err != nil {
		panic(err)
	}
	if spoil {
		sig.Blob[3] ^= 1
	}
	return append(p, str(string(gossh.Marshal(sig)))...)
}

const oddPassword = "rootpw"

// open opens a channel and returns the server's number for it.
func (o *odd) open(kind string, mine uint32, rest ...[]byte) uint32 {
	o.send(msg(90, str(kind), num(mine, 1<<21, 1<<15), bytes.Join(rest, nil)))
	p := o.want(91)
	return binary.BigEndian.Uint32(p[5:])
}

func channelAsk(id uint32, name string, reply byte, rest ...[]byte) []byte {
	return msg(98, num(id), str(name), []byte{reply}, bytes.Join(rest, nil))
}

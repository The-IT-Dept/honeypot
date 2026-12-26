package ssh

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

var testKeys = sync.OnceValue(func() []gossh.Signer {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, d, _ := ed25519.GenerateKey(rand.Reader)
	var out []gossh.Signer
	for _, k := range []any{r, e, d} {
		s, err := gossh.NewSignerFromKey(k)
		if err != nil {
			panic(err)
		}
		out = append(out, s)
	}
	return out
})

func testConfig(t *testing.T) *ServerConfig {
	return &ServerConfig{Version: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", HostKeys: testKeys(),
		Methods: []string{"publickey", "password"}, MaxAuthTries: 6,
		Password: func(_ *Conn, p Password) error { return refuseUnless(p.Text == "yes") },
		Keyboard: func(_ *Conn, ask func(string, bool) (string, error)) error {
			_, err := ask("Password: ", false)
			return err
		},
		PublicKey: func(*Conn, string, []byte) error { return nil },
		Go: func(f func()) {
			go func() {
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("a goroutine panicked: %v", p)
					}
				}()
				f()
			}()
		},
		Panicked: func(v any, stack []byte) { t.Errorf("panic: %v\n%s", v, stack) }}
}

func refuseUnless(ok bool) error {
	if ok {
		return nil
	}
	return errors.New("refused")
}

// pair returns the two ends of a real connection.
func pair(t testing.TB) (client, server net.Conn) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if client, err = net.Dial("tcp", l.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if server, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	return
}

// echo serves one connection whose channels send back what they get, and whose exec requests end with status 3.
func echo(t *testing.T, cfg *ServerConfig) (net.Conn, <-chan error) {
	client, server := pair(t)
	return client, serve(server, cfg)
}

func serve(server net.Conn, cfg *ServerConfig) <-chan error {
	done := make(chan error, 1)
	go func() {
		c, err := NewServerConn(server, cfg)
		if err != nil {
			done <- err
			return
		}
		go func() {
			for r := range c.Requests {
				_ = r.Reply(false, nil)
			}
		}()
		for n := range c.Channels {
			ch, reqs, err := n.Accept()
			if err != nil {
				break
			}
			go func() {
				for r := range reqs {
					_ = ch.Start()
					_ = r.Reply(true, nil)
				}
			}()
			go func() {
				_, _ = io.Copy(ch, ch)
				_, _ = ch.Stderr().Write([]byte("done"))
				_ = ch.CloseWrite()
				_ = ch.SendRequest("exit-status", []byte{0, 0, 0, 3})
				_ = ch.Close()
			}()
		}
		done <- c.Wait()
	}()
	return done
}

func dial(t *testing.T, cfg *ServerConfig, cc *gossh.ClientConfig) (*gossh.Client, error) {
	nc, _ := echo(t, cfg)
	cc.HostKeyCallback = gossh.InsecureIgnoreHostKey()
	conn, chans, reqs, err := gossh.NewClientConn(nc, "", cc)
	if err != nil {
		return nil, err
	}
	return gossh.NewClient(conn, chans, reqs), nil
}

func roundTrip(t *testing.T, c *gossh.Client, size int) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, size)
	_, _ = rand.Read(data)
	var out, errb bytes.Buffer
	s.Stdin, s.Stdout, s.Stderr = bytes.NewReader(data), &out, &errb
	var ee *gossh.ExitError
	if err := s.Run("echo"); !errors.As(err, &ee) || ee.ExitStatus() != 3 {
		t.Fatalf("exit status: %v", err)
	}
	if !bytes.Equal(out.Bytes(), data) || errb.String() != "done" {
		t.Fatalf("sent %d bytes, got %d back and %q", size, out.Len(), errb.String())
	}
}

// Every combination the ordinary Go client can do. OpenSSH's client covers the rest, in the ssh service's tests.
func TestAlgorithms(t *testing.T) {
	kexes := append([]string{}, kexAlgos[1:]...)
	macs := []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"}
	run := func(kex, cipher, mac string) {
		t.Run(kex+"/"+cipher+"/"+mac, func(t *testing.T) {
			cc := &gossh.ClientConfig{User: "root", Auth: []gossh.AuthMethod{gossh.Password("yes")}}
			cc.KeyExchanges, cc.Ciphers, cc.MACs = []string{kex}, []string{cipher}, []string{mac}
			c, err := dial(t, testConfig(t), cc)
			if err != nil {
				if strings.Contains(kex, "group18") {
					t.Skip("the Go client has no group18")
				}
				t.Fatal(err)
			}
			for _, n := range []int{0, 1, 300, 100_000} {
				roundTrip(t, c, n)
			}
		})
	}
	for _, k := range kexes {
		run(k, "aes128-ctr", "hmac-sha2-256")
	}
	for _, c := range cipherAlgos {
		for _, m := range macs {
			run("curve25519-sha256", c, m)
		}
	}
}

// Each cipher and MAC against itself, which is all that can be done here for those the Go client lacks. Damage must be
// noticed.
func TestPacketCiphers(t *testing.T) {
	kr := &kexResult{h: []byte("hash"), k: []byte("key"), hash: 5 /* SHA-256 */, sessionID: []byte("hash")}
	for _, c := range cipherAlgos {
		for _, m := range macAlgos {
			for _, size := range []int{1, 7, 15, 16, 1023, 1024, 1025, 40_000} {
				w, err1 := newHalf(directionAlgorithms{cipher: c, mac: m}, kr, 'A')
				r, err2 := newHalf(directionAlgorithms{cipher: c, mac: m}, kr, 'A')
				if err1 != nil || err2 != nil {
					t.Fatal(err1, err2)
				}
				var wire bytes.Buffer
				p := bytes.Repeat([]byte{42}, size)
				for seq := range uint32(3) {
					if err := w.cipher.writeCipherPacket(seq, &wire, rand.Reader, p); err != nil {
						t.Fatal(err)
					}
					got, err := r.cipher.readCipherPacket(seq, &wire)
					if err != nil || !bytes.Equal(got, p) || wire.Len() != 0 {
						t.Fatalf("%s %s %d bytes, packet %d: %v", c, m, size, seq, err)
					}
				}
				_ = w.cipher.writeCipherPacket(3, &wire, rand.Reader, p)
				b := wire.Bytes()
				b[len(b)-1] ^= 1
				if _, err := r.cipher.readCipherPacket(3, bytes.NewReader(b)); err == nil {
					t.Fatalf("%s %s: a damaged packet was taken", c, m)
				}
			}
		}
	}
}

func readPlain(t *testing.T, r io.Reader) []byte {
	t.Helper()
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint32(h[:]))
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return b
}

// What a scanner sees before it logs in: the KEXINIT of OpenSSH 9.6p1, byte for byte apart from the cookie.
func TestKexInitLooksLikeOpenSSH(t *testing.T) {
	nc, _ := echo(t, testConfig(t))
	r := bufio.NewReader(nc)
	line, _ := r.ReadString('\n')
	if line != "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n" {
		t.Fatalf("banner %q", line)
	}
	_, _ = io.WriteString(nc, "SSH-2.0-probe\r\n")
	b := readPlain(t, r)
	if len(b) != 1116 || b[0] != 7 || b[1] != msgKexInit || !bytes.Equal(b[len(b)-7:], make([]byte, 7)) {
		t.Fatalf("packet of %d bytes, padding %d % x", len(b), b[0], b[len(b)-7:])
	}
	var m kexInitMsg
	if err := gossh.Unmarshal(b[1:len(b)-7], &m); err != nil {
		t.Fatal(err)
	}
	sum := md5.Sum([]byte(strings.Join([]string{strings.Join(m.KexAlgos, ","), strings.Join(m.CiphersServerClient, ","),
		strings.Join(m.MACsServerClient, ","), strings.Join(m.CompressionServerClient, ",")}, ";")))
	if got := hex.EncodeToString(sum[:]); got != "e42184b06d45385a906f0803d04c83da" {
		t.Errorf("hasshServer %s", got)
	}
	if got := strings.Join(m.ServerHostKeyAlgos, ","); got != "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519" {
		t.Errorf("host keys %s", got)
	}
}

func TestBadIdentification(t *testing.T) {
	const invalid, major = "Invalid SSH identification string.\r\n", "Protocol major versions differ.\r\n"
	for in, want := range map[string]string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n": invalid,
		"\r\n":                              invalid,
		"\x00\x00\x00\n":                    invalid,
		"SSH-1337-OpenSSH_9.0\r\n":          invalid,
		"SSH-2.0\r\n":                       invalid,
		"SSH-2.0-\r\n":                      invalid,
		"ssh-2.0-x\r\n":                     invalid,
		"SSH-1.5-x\r\n":                     major,
		"SSH-3.0-x\r\n":                     major,
		strings.Repeat("a", 8300):           invalid,
	} {
		// Without the reset that a TCP connection ends with, which may overtake the text.
		nc, server := pair(t)
		done := serve(struct{ net.Conn }{server}, testConfig(t))
		_, _ = io.WriteString(nc, in)
		b, _ := io.ReadAll(nc)
		if _, got, _ := strings.Cut(string(b), "\r\n"); got != want {
			t.Errorf("%.20q: %q, want %q", in, got, want)
		}
		var ie *IdentError
		if err := <-done; !errors.As(err, &ie) || !strings.HasPrefix(in, string(ie.Got)) && len(in) < 8000 {
			t.Errorf("%.20q: error %v", in, err)
		}
	}
	for _, in := range []string{"SSH-1.99-x\r\n", "SSH-2.0-" + strings.Repeat("x", 300) + "\n"} {
		nc, _ := echo(t, testConfig(t))
		_, _ = io.WriteString(nc, in)
		r := bufio.NewReader(nc)
		_, _ = r.ReadString('\n')
		if b := readPlain(t, r); b[1] != msgKexInit {
			t.Errorf("%.20q was refused", in)
		}
	}
}

// A scanner that sends a NUL, or a TLS hello, waits for the answer without ever ending the line.
func TestRefusedWithinTheLine(t *testing.T) {
	for _, in := range []string{"\x00", "SSH-2.0-\x00", "\x16\x03\x01\x00\xa5", "SSH-2.0-x\ry"} {
		nc, server := pair(t)
		done := serve(struct{ net.Conn }{server}, testConfig(t))
		_, _ = io.WriteString(nc, in)
		select {
		case err := <-done:
			var ie *IdentError
			if !errors.As(err, &ie) {
				t.Errorf("%q: error %v", in, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%q: still waiting for the rest of the line", in)
		}
	}
}

func TestModuli(t *testing.T) {
	size := 0
	for _, m := range moduliCounts {
		size += m.n * (1 + m.bits/8)
	}
	if size != len(moduli) {
		t.Fatalf("%d bytes of groups, counted %d", len(moduli), size)
	}
	for _, c := range []struct{ lo, want, hi, bits int }{
		{2048, 2048, 8192, 2048}, {2048, 3000, 8192, 3072}, {2048, 8192, 8192, 8192}, {2048, 8192, 5000, 4096},
		{2049, 2049, 2050, 2048}, {5000, 5000, 5500, 4096},
	} {
		seen := map[string]bool{}
		for range 20 {
			p, g, err := chooseGroup(rand.Reader, c.lo, c.want, c.hi)
			if err != nil || p.BitLen() != c.bits || p.Bit(0) == 0 || g.Sign() <= 0 {
				t.Fatalf("%v: %d bits, generator %v, error %v", c, p.BitLen(), g, err)
			}
			if len(seen) == 0 && !p.ProbablyPrime(0) {
				t.Errorf("%v: not a prime", c)
			}
			seen[p.String()] = true
		}
		if fixed := c.lo > 2048; (len(seen) == 1) != fixed {
			t.Errorf("%v: %d different groups", c, len(seen))
		}
	}
}

func TestBeforeKexInit(t *testing.T) {
	nc, _ := echo(t, testConfig(t))
	r := bufio.NewReader(nc)
	_, _ = r.ReadString('\n')
	_, _ = io.WriteString(nc, "SSH-2.0-probe\r\n")
	readPlain(t, r)
	c := plainPacketCipher()
	_ = c.writeCipherPacket(0, nc, rand.Reader, []byte{msgIgnore, 0, 0, 0, 0})
	_ = c.writeCipherPacket(0, nc, rand.Reader, []byte{msgNewKeys})
	_ = c.writeCipherPacket(0, nc, rand.Reader, gossh.Marshal(&serviceRequestMsg{serviceUserAuth}))
	for want := byte(1); want < 3; want++ {
		if b := readPlain(t, r); !bytes.Equal(b, append([]byte{6, msgUnimplemented, 0, 0, 0, want}, make([]byte, 6)...)) {
			t.Fatalf("% x", b)
		}
	}
	_ = c.writeCipherPacket(0, nc, rand.Reader, []byte{200})
	if b, _ := io.ReadAll(r); len(b) != 0 {
		t.Fatalf("an unknown message got % x", b)
	}
}

// A length that would allocate gigabytes, and a client whose algorithms we lack: both are closed without a word.
func TestHostileKex(t *testing.T) {
	var none bytes.Buffer
	_ = plainPacketCipher().writeCipherPacket(0, &none, rand.Reader, gossh.Marshal(&kexInitMsg{KexAlgos: []string{"x"}}))
	for name, in := range map[string][]byte{"huge length": {0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4, 5}, "nothing in common": none.Bytes(),
		"zero length": make([]byte, 64)} {
		nc, _ := echo(t, testConfig(t))
		_, _ = io.WriteString(nc, "SSH-2.0-probe\r\n")
		r := bufio.NewReader(nc)
		_, _ = r.ReadString('\n')
		readPlain(t, r)
		_, _ = nc.Write(in)
		if b, _ := io.ReadAll(r); len(b) != 0 {
			t.Errorf("%s: got % x", name, b)
		}
	}
}

func TestLogins(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	good, _ := gossh.NewSignerFromKey(key)
	for name, auth := range map[string]gossh.AuthMethod{
		"password": gossh.Password("yes"),
		"key":      gossh.PublicKeys(good),
		"rsa":      gossh.PublicKeys(testKeys()[0]),
		"ecdsa":    gossh.PublicKeys(testKeys()[1]),
	} {
		if _, err := dial(t, testConfig(t), &gossh.ClientConfig{User: "root", Auth: []gossh.AuthMethod{auth}}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	cfg := testConfig(t)
	cfg.Methods = append(cfg.Methods, "keyboard-interactive")
	if _, err := dial(t, cfg, &gossh.ClientConfig{User: "root", Auth: []gossh.AuthMethod{gossh.KeyboardInteractive(
		func(_, _ string, q []string, _ []bool) ([]string, error) { return make([]string, len(q)), nil })}}); err != nil {
		t.Errorf("keyboard-interactive: %v", err)
	}
	tries := 0
	_, err := dial(t, testConfig(t), &gossh.ClientConfig{User: "root", Auth: []gossh.AuthMethod{gossh.RetryableAuthMethod(
		gossh.PasswordCallback(func() (string, error) { tries++; return "no", nil }), 50)}})
	if err == nil || !strings.Contains(err.Error(), "Too many authentication failures") || tries != 6 {
		t.Errorf("after %d wrong passwords: %v", tries, err)
	}
}

// A panic in a callback, or in the handling of a packet, ends that connection and nothing else.
func TestPanicClosesOnlyThatConnection(t *testing.T) {
	cfg := testConfig(t)
	told := make(chan any, 1)
	cfg.Panicked = func(v any, _ []byte) { told <- v }
	cfg.ClientInit = func(ClientInit) { panic("boom") }
	nc, done := echo(t, cfg)
	if _, _, _, err := gossh.NewClientConn(nc, "", &gossh.ClientConfig{HostKeyCallback: gossh.InsecureIgnoreHostKey()}); err == nil {
		t.Error("the connection survived")
	}
	if err := <-done; err == nil || <-told != "boom" {
		t.Errorf("not reported: %v", err)
	}
}

// purse is a Memory with little in it.
type purse struct{ left atomic.Int64 }

func (p *purse) Charge(n int64) error {
	if p.left.Add(-n) < 0 {
		p.left.Add(n)
		return errors.New("empty")
	}
	return nil
}
func (p *purse) Release(n int64) { p.left.Add(n) }

// TestSessionsTakeNothingBeforeTheirProgram has a client send on sessions that run nothing, which would fill the memory
// if each took the two megabytes that others begin with.
func TestSessionsTakeNothingBeforeTheirProgram(t *testing.T) {
	cfg := testConfig(t)
	m := &purse{}
	m.left.Store(8 << 20)
	cfg.Memory = m
	c, err := dial(t, cfg, &gossh.ClientConfig{User: "x", Auth: []gossh.AuthMethod{gossh.Password("yes")}})
	if err != nil {
		t.Fatal(err)
	}
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go gossh.DiscardRequests(reqs)
	sent := make(chan error, 1)
	go func() { _, err := ch.Write(make([]byte, 3<<20)); _ = ch.CloseWrite(); sent <- err }()
	select {
	case <-sent:
		t.Fatal("it was taken")
	case <-time.After(200 * time.Millisecond):
	}
	if ok, err := ch.SendRequest("exec", true, gossh.Marshal(struct{ s string }{"cat"})); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if n, err := io.Copy(io.Discard, ch); n != 3<<20 || err != nil {
		t.Errorf("%d bytes came back, %v", n, err)
	}
	if err := <-sent; err != nil {
		t.Error(err)
	}
	if n := m.left.Load(); n != 8<<20 {
		t.Errorf("%d bytes are still charged", 8<<20-n)
	}
}

func TestAClientThatSendsTooMuchIsCutOff(t *testing.T) {
	defer func(d time.Duration) { memoryWait = d }(memoryWait)
	memoryWait = 100 * time.Millisecond
	cfg := testConfig(t)
	m := &purse{}
	m.left.Store(1 << 20)
	cfg.Memory = m
	c, err := dial(t, cfg, &gossh.ClientConfig{User: "x", Auth: []gossh.AuthMethod{gossh.Password("yes")}})
	if err != nil {
		t.Fatal(err)
	}
	ch, _, err := c.OpenChannel("tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ch.Write(make([]byte, 4<<20)); err == nil { // the client does not read what comes back
		err = c.Wait()
	}
	t.Log(err)
	if n := m.left.Load(); n < 0 {
		t.Errorf("%d bytes more than there were", -n)
	}
}

func TestSmallWritesDoNotPileUp(t *testing.T) {
	b := newBuffer()
	for range 1 << 20 {
		b.write([]byte{1})
	}
	n := 0
	for e := b.head; e != nil; e = e.next {
		n++
	}
	if n > 300 {
		t.Errorf("a megabyte sent one byte at a time takes %d elements", n)
	}
}

func FuzzPackets(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x0c\x06\x05"))
	f.Add([]byte("SSH-2.0-x\r\n\xff\xff\xff\xff"))
	var init bytes.Buffer
	init.WriteString("SSH-2.0-x\r\n")
	m := &kexInitMsg{KexAlgos: append(kexAlgos[1:], kexStrictClient, extInfoClient), ServerHostKeyAlgos: []string{"ssh-ed25519"},
		CiphersClientServer: cipherAlgos, CiphersServerClient: cipherAlgos, MACsClientServer: macAlgos, MACsServerClient: macAlgos,
		CompressionClientServer: compressionAlgos, CompressionServerClient: compressionAlgos}
	_ = plainPacketCipher().writeCipherPacket(0, &init, rand.Reader, gossh.Marshal(m))
	_ = plainPacketCipher().writeCipherPacket(1, &init, rand.Reader, gossh.Marshal(&kexECDHInitMsg{make([]byte, 32)}))
	f.Add(init.Bytes())
	f.Fuzz(func(t *testing.T, in []byte) {
		client, server := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, client) }()
		go func() { _, _ = client.Write(in); client.Close() }()
		cfg := testConfigFuzz(t)
		if _, err := NewServerConn(server, cfg); err == nil {
			t.Fatal("logged in without keys")
		}
	})
}

func testConfigFuzz(t *testing.T) *ServerConfig {
	c := testConfig(t)
	c.HostKeys = c.HostKeys[1:]
	return c
}

// A login bound to the host key names that key in the question whether a key would do as well, which is how libssh 0.12
// asks and OpenSSH's client does not.
func TestABoundLoginAsksFirst(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	mine, _ := gossh.NewSignerFromKey(key)
	cfg := testConfig(t)
	theirs := cfg.HostKeys[len(cfg.HostKeys)-1].PublicKey().Marshal()
	const bound = "publickey-hostbound-v00@openssh.com"
	for name, c := range map[string]struct {
		method, hostKey string
		ok              bool
	}{
		"plain": {"publickey", "", true}, "bound": {bound, string(theirs), true},
		"to another": {bound, string(mine.PublicKey().Marshal()), false}, "to none": {bound, "", false},
	} {
		client, server := pair(t)
		go io.Copy(io.Discard, client) //nolint:errcheck // until it is closed
		conn := &Conn{config: cfg, transport: &handshakeTransport{conn: newTransport(server, bufio.NewReader(server), rand.Reader),
			config: cfg, sessionID: []byte("a session"), writePacketsLeft: 9, writeBytesLeft: 1 << 20}}
		p := appendString(appendString([]byte{0}, "ssh-ed25519"), string(mine.PublicKey().Marshal()))
		if c.method == bound {
			p = appendString(p, c.hostKey)
		}
		var last keyAnswer
		req := &userAuthRequestMsg{User: "root", Service: "ssh-connection", Method: c.method, Payload: p}
		if _, answered, err := conn.publicKey(req, &last); answered != c.ok || (err == nil) != c.ok {
			t.Errorf("%s: the question: %v, %v", name, answered, err)
		}
		p[0] = 1
		data := append(appendString(nil, "a session"), msgUserAuthRequest)
		for _, s := range []string{req.User, req.Service, req.Method} {
			data = appendString(data, s)
		}
		sig, err := mine.Sign(rand.Reader, append(data, p...))
		if err != nil {
			t.Fatal(err)
		}
		req.Payload = appendString(p, string(gossh.Marshal(sig)))
		if done, _, err := conn.publicKey(req, &last); done != c.ok || (err == nil) != c.ok {
			t.Errorf("%s: the signature: %v, %v", name, done, err)
		}
		server.Close()
		client.Close()
	}
}

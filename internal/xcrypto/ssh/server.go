// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// ServerConfig says who the server is and who may log in. It must not change once in use.
type ServerConfig struct {
	// Version is the identification line, "SSH-2.0-…".
	Version string
	// HostKeys are offered in this order. OpenSSH's is RSA, ECDSA, Ed25519.
	HostKeys []gossh.Signer
	// Methods is the list of authentication methods a refused client is told of.
	Methods []string
	// MaxAuthTries is how many failures end the connection.
	MaxAuthTries int
	// Rand is crypto/rand's reader if nil.
	Rand io.Reader

	// Password, Keyboard and PublicKey decide a login: nil accepts it. PublicKey is asked once for each key, before the
	// client has proved that it holds it.
	Password  func(c *Conn, password string) error
	Keyboard  func(c *Conn, ask func(prompt string, echo bool) (string, error)) error
	PublicKey func(c *Conn, algo string, blob []byte) error

	// ClientInit, if set, is told what the client offered in its first key exchange.
	ClientInit func(ClientInit)
	// Go starts a goroutine. It must recover from a panic in f.
	Go func(f func())
	// Memory, if set, is charged for what the client has sent on its channels and nobody has read yet.
	Memory interface {
		Charge(n int64) error
		Release(n int64)
	}
	// Panicked, if set, is told of a panic while handling a packet. The connection it happened on is closed.
	Panicked func(value any, stack []byte)
}

// memoryWait is how long a client that has sent more than there is room for is made to wait before it is cut off.
var memoryWait = 10 * time.Second

func (c *ServerConfig) charge(n int) error {
	if c.Memory == nil {
		return nil
	}
	for end := time.Now().Add(memoryWait); ; time.Sleep(50 * time.Millisecond) {
		if err := c.Memory.Charge(int64(n)); err == nil || time.Now().After(end) {
			return err
		}
	}
}

func (c *ServerConfig) release(n int) {
	if c.Memory != nil && n > 0 {
		c.Memory.Release(int64(n))
	}
}

// guard runs f and turns a panic in it into an error, which ends the connection.
func (c *ServerConfig) guard(f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			if c.Panicked != nil {
				c.Panicked(p, debug.Stack())
			}
			err = fmt.Errorf("ssh: internal error: %v", p)
		}
	}()
	return f()
}

// ClientInit is a client's KEXINIT.
type ClientInit struct{ Kex, HostKeys, Ciphers, MACs, Compression, Languages []string }

func clientInit(m *kexInitMsg) ClientInit {
	return ClientInit{Kex: m.KexAlgos, HostKeys: m.ServerHostKeyAlgos, Ciphers: m.CiphersClientServer,
		MACs: m.MACsClientServer, Compression: m.CompressionClientServer, Languages: m.LanguagesClientServer}
}

// Conn is a connection whose client has logged in, or is about to.
type Conn struct {
	Channels <-chan NewChannel // both must be read until they close
	Requests <-chan *Request

	conn          net.Conn
	config        *ServerConfig
	transport     *handshakeTransport
	mux           *mux
	user          string
	clientVersion string
}

// User is the name the client logs in as.
func (c *Conn) User() string { return c.user }

// ClientVersion is the client's identification line.
func (c *Conn) ClientVersion() string { return c.clientVersion }

// SessionID is the hash of the first key exchange.
func (c *Conn) SessionID() []byte { return bytes.Clone(c.transport.sessionID) }

// Close drops the connection.
func (c *Conn) Close() error { return c.conn.Close() }

// Wait returns when the connection is over, with the reason.
func (c *Conn) Wait() error { <-c.mux.done; return c.mux.err }

// SendRequest sends a global request that wants no reply.
func (c *Conn) SendRequest(name string, payload []byte) error {
	return c.mux.send(globalRequestMsg{Type: name, Data: payload})
}

// Disconnect tells the client why, then drops the connection.
func (c *Conn) Disconnect(reason uint32, why string) error {
	_ = c.transport.writePacket(gossh.Marshal(&disconnectMsg{Reason: reason, Message: why}))
	return c.Close()
}

// NewServerConn does the key exchange and the login. When it fails the connection is closed. A first line that was not
// SSH gives an *IdentError.
func NewServerConn(nc net.Conn, config *ServerConfig) (*Conn, error) {
	cfg := *config
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	c := &Conn{conn: nc, config: &cfg}
	if err := c.handshake(); err != nil {
		_ = nc.Close()
		return nil, err
	}
	return c, nil
}

func (c *Conn) handshake() error {
	if len(c.config.HostKeys) == 0 || c.config.Go == nil {
		return errors.New("ssh: a server needs host keys and a way to start goroutines")
	}
	r := bufio.NewReader(c.conn)
	line, err := exchangeVersions(c.conn, r, c.config.Version)
	if err != nil {
		return err
	}
	c.clientVersion = string(line)
	// Whatever goroutine panics, the connection goes.
	start := func(f func()) {
		c.config.Go(func() {
			ok := false
			defer func() {
				if !ok {
					_ = c.conn.Close()
				}
			}()
			f()
			ok = true
		})
	}
	t, err := newHandshakeTransport(newTransport(c.conn, r, c.config.Rand), line, []byte(c.config.Version), c.config, start)
	if err != nil {
		return err
	}
	c.transport = t
	if err := t.waitSession(); err != nil {
		return err
	}
	p, err := t.readPacket()
	if err != nil {
		return err
	}
	// We offer ext-info-s, so a client may send EXT_INFO first.
	again := false
	if p[0] == msgExtInfo {
		again = bytes.Contains(p, []byte("ext-info-in-auth@openssh.com"))
		if p, err = t.readPacket(); err != nil {
			return err
		}
	}
	var req serviceRequestMsg
	if err := gossh.Unmarshal(p, &req); err != nil {
		return err
	}
	if req.Service != serviceUserAuth {
		return fmt.Errorf("ssh: requested service %q before authenticating", req.Service)
	}
	if err := t.writePacket(gossh.Marshal(&serviceAcceptMsg{serviceUserAuth})); err != nil {
		return err
	}
	if err := c.authenticate(again); err != nil {
		return err
	}
	c.mux = newMux(t, c.config, start)
	c.Channels, c.Requests = c.mux.incomingChannels, c.mux.incomingRequests
	return nil
}

var errTries = errors.New("ssh: too many authentication failures")

// maxAuthRequests ends a client that keeps asking about keys, which does not count as failing.
const maxAuthRequests = 128

func (c *Conn) authenticate(extInfoAgain bool) error {
	failures := 0
	var asked keyAnswer
	for n := 0; n < maxAuthRequests; n++ {
		p, err := c.transport.readPacket()
		if err != nil {
			return err
		}
		var req userAuthRequestMsg
		if err := gossh.Unmarshal(p, &req); err != nil {
			return err
		}
		if req.Service != serviceSSH {
			return fmt.Errorf("ssh: login for unknown service %q", req.Service)
		}
		if extInfoAgain {
			extInfoAgain = false
			if err := c.transport.writePacket(extInfo("server-sig-algs", strings.Join(sigAlgs, ","))); err != nil {
				return err
			}
		}
		c.user = req.User
		done, answered := false, false
		var refused error
		switch req.Method {
		case "password":
			refused, err = c.password(req.Payload)
			done = refused == nil
		case "keyboard-interactive":
			refused = c.config.Keyboard(c, c.ask)
			done = refused == nil
		case "publickey", "publickey-hostbound-v00@openssh.com":
			done, answered, err = c.publicKey(&req, &asked)
		}
		switch {
		case err != nil:
			return err
		case done:
			return c.transport.writePacket([]byte{msgUserAuthSuccess})
		case answered:
			continue
		}
		if req.Method != "none" {
			failures++
		}
		if failures >= c.config.MaxAuthTries {
			_ = c.transport.writePacket(gossh.Marshal(&disconnectMsg{Reason: 2, Message: "Too many authentication failures"}))
			return errTries
		}
		if err := c.transport.writePacket(gossh.Marshal(&userAuthFailureMsg{Methods: c.config.Methods})); err != nil {
			return err
		}
	}
	return errTries
}

// password asks the callback. err is for a message that does not parse.
func (c *Conn) password(p []byte) (refused, err error) {
	if len(p) < 1 {
		return nil, parseError(msgUserAuthRequest)
	}
	password, rest, ok := parseString(p[1:])
	if p[0] != 0 && ok { // a change of password, which has the new one too
		password, rest, ok = parseString(rest)
	}
	if !ok || len(rest) > 0 {
		return nil, parseError(msgUserAuthRequest)
	}
	return c.config.Password(c, string(password)), nil
}

// ask sends one prompt of keyboard-interactive.
func (c *Conn) ask(prompt string, echo bool) (string, error) {
	e := byte(0)
	if echo {
		e = 1
	}
	if err := c.transport.writePacket(gossh.Marshal(&userAuthInfoRequestMsg{NumPrompts: 1,
		Prompts: append(appendString(nil, prompt), e)})); err != nil {
		return "", err
	}
	p, err := c.transport.readPacket()
	if err != nil {
		return "", err
	}
	if p[0] != msgUserAuthInfoResponse {
		return "", unexpected(msgUserAuthInfoResponse, p[0])
	}
	n, rest, ok := parseUint32(p[1:])
	if !ok || n != 1 {
		return "", parseError(msgUserAuthInfoResponse)
	}
	answer, rest, ok := parseString(rest)
	if !ok || len(rest) > 0 {
		return "", parseError(msgUserAuthInfoResponse)
	}
	return string(answer), nil
}

// keyAnswer is the last answer the PublicKey callback gave, so that it is asked once for a key and not again when the
// signature comes.
type keyAnswer struct {
	user string
	blob []byte
	err  error
}

// publicKey handles a question about a key, or a signature made with one.
func (c *Conn) publicKey(req *userAuthRequestMsg, last *keyAnswer) (done, answered bool, err error) {
	bad := parseError(msgUserAuthRequest)
	p := req.Payload
	if len(p) < 1 {
		return false, false, bad
	}
	signed := p[0] != 0
	algoName, p, ok := parseString(p[1:])
	if !ok {
		return false, false, bad
	}
	blob, p, ok := parseString(p)
	if !ok {
		return false, false, bad
	}
	algo := string(algoName)
	if last.blob == nil || last.user != req.User || !bytes.Equal(last.blob, blob) {
		*last = keyAnswer{req.User, blob, c.config.PublicKey(c, algo, blob)}
	}
	switch {
	case last.err != nil:
		return false, false, nil //nolint:nilerr // a refusal is an answer, not a failure of the connection
	case !signed:
		if len(p) > 0 {
			return false, false, bad
		}
		return false, true, c.transport.writePacket(gossh.Marshal(&userAuthPubKeyOkMsg{Algo: algo, PubKey: blob}))
	}
	var hostKey []byte
	bound := req.Method != "publickey"
	if bound {
		if hostKey, p, ok = parseString(p); !ok {
			return false, false, bad
		}
	}
	raw, p, ok := parseString(p)
	if !ok || len(p) > 0 {
		return false, false, bad
	}
	return c.verify(req, algo, blob, hostKey, bound, raw), false, nil
}

// verify checks a signature over the login request (RFC 4252 section 7, and OpenSSH's PROTOCOL for the bound form).
func (c *Conn) verify(req *userAuthRequestMsg, algo string, blob, hostKey []byte, bound bool, raw []byte) bool {
	key, err := gossh.ParsePublicKey(blob)
	if err != nil {
		return false
	}
	var sig gossh.Signature
	if err := gossh.Unmarshal(raw, &sig); err != nil {
		return false
	}
	if bound && !slices.ContainsFunc(c.config.HostKeys, func(k gossh.Signer) bool {
		return bytes.Equal(k.PublicKey().Marshal(), hostKey)
	}) {
		return false
	}
	data := appendString(nil, string(c.transport.sessionID))
	data = append(data, msgUserAuthRequest)
	for _, s := range []string{req.User, req.Service, req.Method} {
		data = appendString(data, s)
	}
	data = appendString(append(data, 1), algo)
	data = appendString(data, string(blob))
	if bound {
		data = appendString(data, string(hostKey))
	}
	return key.Verify(data, &sig) == nil
}

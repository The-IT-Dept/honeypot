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
	Password  func(c *Conn, password Password) error
	Keyboard  func(c *Conn, ask func(prompt string, echo bool) (string, error)) error
	PublicKey func(c *Conn, algo string, blob []byte) error
	// Signed, if set, is told how a signature with the key that PublicKey accepted last turned out: only now is it known
	// whether the client gets in.
	Signed func(c *Conn, right bool)

	// Garbled, if set, is told of a password whose message ends the connection.
	Garbled func(c *Conn, password string)
	// Fault, if set, is told why we cut a client off that has not logged in, when something in its messages was to blame:
	// what was wrong, and the way to log in that it had asked for last.
	Fault func(c *Conn, why, method string)

	// Banner, if set, is what the client is told before its first attempt is answered.
	Banner func(user string) string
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
	user, service string
	method        string // asked for last
	keys          int
	clientVersion string
}

// Nowhere reports whether the client logs in to something else than SSH's own service: sshd refuses that whatever the
// password.
func (c *Conn) Nowhere() bool { return c.service != serviceSSH }

// Keys is how often a key was found to be one that would do, before and with the signature.
func (c *Conn) Keys() int { return c.keys }

// Debug sends a message that a client shows when it is asked to be verbose.
func (c *Conn) Debug(text string) error {
	return c.transport.writePacket(gossh.Marshal(&debugMsg{Message: text}))
}

// SignatureAlgorithms are those that a key may be used with.
func SignatureAlgorithms() []string { return slices.Clone(sigAlgs) }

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

// NewServerConn does the key exchange and the login. When it fails the connection is closed. A first line that was not
// SSH gives an *IdentError.
func NewServerConn(nc net.Conn, config *ServerConfig) (*Conn, error) {
	cfg := *config
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	c := &Conn{conn: nc, config: &cfg}
	err := c.handshake()
	if err != nil {
		if c.transport != nil {
			c.transport.last(err)
		}
		_ = nc.Close()
		if why := fault(err); why != "" && cfg.Fault != nil {
			cfg.Fault(c, why, c.method)
		}
	}
	if c.transport != nil {
		c.transport.free()
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// fault is what was wrong with what a client sent, or nothing if it left by itself, was no SSH client or had no more tries.
// All that this package finds wrong begins with its name, as do the errors of the one that it comes from.
func fault(err error) string {
	gone, stranger := (*disconnectMsg)(nil), (*IdentError)(nil)
	why, ours := strings.CutPrefix(err.Error(), "ssh: ")
	if !ours || errors.As(err, &gone) || errors.As(err, &stranger) || errors.Is(err, errTries) || errors.Is(err, errFailures) || strings.HasPrefix(why, "internal error") {
		return ""
	}
	return why
}

func (c *Conn) handshake() error {
	if len(c.config.HostKeys) == 0 || c.config.Go == nil {
		return errors.New("ssh: a server needs host keys and a way to start goroutines")
	}
	r := bufio.NewReader(c.conn)
	delay := func(on bool) {
		if l, ok := c.conn.(interface{ SetNoDelay(bool) error }); ok {
			_ = l.SetNoDelay(!on)
		}
	}
	delay(true) // sshd leaves that on, and so which part of a refusal still gets there depends on it
	line, err := exchangeVersions(c.conn, r, c.config.Version)
	if err != nil {
		if bad := (*IdentError)(nil); errors.As(err, &bad) && bad.Unread {
			if l, ok := c.conn.(interface{ SetLinger(int) error }); ok {
				_ = l.SetLinger(0) // closing is a reset then
			}
		}
		return err
	}
	delay(false)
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
	if err := c.authenticate(); err != nil {
		return err
	}
	t.free()
	c.mux = newMux(t, c.config, start)
	c.Channels, c.Requests = c.mux.incomingChannels, c.mux.incomingRequests
	return nil
}

var errTries = errors.New("ssh: too many authentication failures")

const errFailures = fatal("Too many authentication failures")

// maxAuthRequests ends a client that keeps asking about keys, which does not count as failing. maxEarly does the same
// for whatever else it sends before it has logged in.
const (
	maxAuthRequests = 128
	maxEarly        = 1024
)

// nextRequest reads up to the next attempt to log in. A client may ask for the service of logins as often as it
// likes, and some do before each attempt; attempts count once it has asked. What else comes is not known to a server
// that waits for a login.
func (c *Conn) nextRequest(began *bool, extInfoAgain *bool) (*userAuthRequestMsg, error) {
	t := c.transport
	for range maxEarly {
		p, err := t.readPacket()
		if err != nil {
			return nil, err
		}
		switch {
		case p[0] == msgServiceRequest:
			var req serviceRequestMsg
			if err := gossh.Unmarshal(p, &req); err != nil {
				return nil, err
			}
			if req.Service != serviceUserAuth {
				return nil, fatal("bad service request " + req.Service)
			}
			*began = true
			err = t.writePacket(gossh.Marshal(&serviceAcceptMsg{serviceUserAuth}))
		case p[0] == msgExtInfo && t.extInfo: // once
			t.extInfo = false
			if *extInfoAgain, err = wantsInfo(p); err != nil {
				return nil, err
			}
		case (p[0] == msgUserAuthInfoResponse || p[0] == msgGSSAPIComplete) && c.service != "":
			return nil, unexpected(msgUserAuthRequest, p[0]) // sshd has met these, and has nothing that awaits them
		case p[0] == msgUserAuthRequest && *began:
			var req userAuthRequestMsg
			if err := gossh.Unmarshal(p, &req); err != nil {
				return nil, err
			}
			if strings.ContainsRune(req.User+req.Service+req.Method, 0) {
				return nil, parseError(msgUserAuthRequest)
			}
			return &req, nil
		default:
			err = t.unimplemented()
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errTries
}

// wantsInfo reports whether a client's EXT_INFO asks for ours to be repeated once a user is known.
func wantsInfo(p []byte) (wants bool, err error) {
	n, rest, ok := parseUint32(p[1:])
	for ; ok && n > 0; n-- {
		var name []byte
		if name, rest, ok = parseString(rest); ok {
			wants = wants || string(name) == "ext-info-in-auth@openssh.com"
			_, rest, ok = parseString(rest)
		}
	}
	if !ok {
		return false, parseError(msgExtInfo)
	}
	return wants, nil
}

func (c *Conn) authenticate() error {
	failures := 0
	began, extInfoAgain := false, false
	var asked keyAnswer
	for n := range maxAuthRequests {
		req, err := c.nextRequest(&began, &extInfoAgain)
		if err != nil {
			return err
		}
		if extInfoAgain {
			extInfoAgain = false
			if err := c.transport.writePacket(extInfo("server-sig-algs", strings.Join(sigAlgs, ","))); err != nil {
				return err
			}
		}
		c.method = req.Method
		if n == 0 {
			c.user, c.service = req.User, req.Service
			if c.config.Banner != nil {
				if s := c.config.Banner(c.user); s != "" {
					if err := c.transport.writePacket(gossh.Marshal(&userAuthBannerMsg{Message: s})); err != nil {
						return err
					}
				}
			}
		} else if c.user != req.User || c.service != req.Service {
			return fatal(fmt.Sprintf("Change of username or service not allowed: (%s,%s) -> (%s,%s)", c.user, c.service, req.User, req.Service))
		}
		done, answered := false, false
		var refused error
		method := req.Method
		if method == "publickey-hostbound-v00@openssh.com" {
			method = "publickey"
		}
		if method != "publickey" { // what comes between makes a key a new question, or it gets in by the way that was tried last
			asked = keyAnswer{}
		}
		switch {
		case req.Method == "none" && len(req.Payload) > 0:
			err = parseError(msgUserAuthRequest)
		case !slices.Contains(c.config.Methods, method): // refused, whatever it holds
		case method == "password":
			refused, err = c.password(req.Payload)
			done = refused == nil
		case method == "keyboard-interactive":
			refused = c.config.Keyboard(c, c.ask)
			done = refused == nil
		case method == "publickey":
			done, answered, err = c.publicKey(req, &asked)
		}
		switch {
		case err != nil:
			return err
		case done:
			return c.transport.writePacket([]byte{msgUserAuthSuccess})
		case answered:
			continue
		}
		if n > 0 || req.Method != "none" {
			failures++
		}
		if failures >= c.config.MaxAuthTries {
			return errFailures
		}
		if err := c.transport.writePacket(gossh.Marshal(&userAuthFailureMsg{Methods: c.config.Methods})); err != nil {
			return err
		}
	}
	return errTries
}

// Password is one that a client offered. New is set when it asked to change the old one, which OpenSSH refuses unheard.
type Password struct {
	Text, New string
	Change    bool
}

// password asks the callback. err is for a message that does not parse.
func (c *Conn) password(p []byte) (refused, err error) {
	if len(p) < 1 {
		return nil, parseError(msgUserAuthRequest)
	}
	password, rest, ok := parseString(p[1:])
	renewed := []byte(nil)
	if p[0] != 0 && ok {
		renewed, rest, ok = parseString(rest)
	}
	if !ok || len(rest) > 0 || bytes.IndexByte(password, 0) >= 0 || bytes.IndexByte(renewed, 0) >= 0 {
		if c.config.Garbled != nil && len(password) > 0 {
			c.config.Garbled(c, string(password))
		}
		return nil, parseError(msgUserAuthRequest)
	}
	return c.config.Password(c, Password{string(password), string(renewed), p[0] != 0}), nil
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
	algo string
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
	var hostKey []byte
	bound := req.Method != "publickey"
	if bound { // with the question as well as with the signature: libssh asks so, OpenSSH's own client does not
		if hostKey, p, ok = parseString(p); !ok {
			return false, false, bad
		}
		if !slices.ContainsFunc(c.config.HostKeys, func(k gossh.Signer) bool { return bytes.Equal(k.PublicKey().Marshal(), hostKey) }) {
			return false, false, errors.New("ssh: login bound to another host key") // sshd ends the connection too
		}
	}
	algo := string(algoName)
	if last.blob == nil || last.algo != algo || !bytes.Equal(last.blob, blob) {
		*last = keyAnswer{algo, blob, c.config.PublicKey(c, algo, blob)}
	}
	if !signed && len(p) > 0 {
		return false, false, bad
	}
	if last.err != nil {
		return false, false, nil //nolint:nilerr // a refusal is an answer, not a failure of the connection
	}
	c.keys++ // sshd looks the key up each time
	if !signed {
		return false, true, c.transport.writePacket(gossh.Marshal(&userAuthPubKeyOkMsg{Algo: algo, PubKey: blob}))
	}
	raw, p, ok := parseString(p)
	if !ok || len(p) > 0 {
		return false, false, bad
	}
	done = c.verify(req, algo, blob, hostKey, bound, raw)
	if c.config.Signed != nil {
		c.config.Signed(c, done)
	}
	return done, false, nil
}

// verify checks a signature over the login request (RFC 4252 section 7, and OpenSSH's PROTOCOL for the bound form).
func (c *Conn) verify(req *userAuthRequestMsg, algo string, blob, hostKey []byte, bound bool, raw []byte) bool {
	key, err := gossh.ParsePublicKey(blob)
	if err != nil {
		return false
	}
	var sig gossh.Signature
	if err := gossh.Unmarshal(raw, &sig); err != nil || sig.Format != algo {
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

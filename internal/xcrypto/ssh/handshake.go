// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	gossh "golang.org/x/crypto/ssh"
)

const (
	// chanSize is the buffering between the goroutines of a connection.
	chanSize = 16
	// maxPendingPackets is how many packets wait for a key exchange before writers do.
	maxPendingPackets = 64
	// maxKeyExchanges stops a client that asks for new keys all day to use up our processor.
	maxKeyExchanges = 64
	// packetRekeyThreshold keeps the 32-bit packet counters from coming round.
	packetRekeyThreshold = 1 << 31
)

// handshakeTransport adds key exchanges to a transport, and lets any goroutine write.
type handshakeTransport struct {
	conn          *transport
	config        *ServerConfig
	serverVersion []byte
	clientVersion []byte

	// On a read error incoming is closed, and readError is set.
	incoming  chan []byte
	readError error

	mu             sync.Mutex
	writeCond      *sync.Cond // on mu: a key exchange finished, or writing failed
	writeError     error
	sentInitPacket []byte
	sentInitMsg    *kexInitMsg // set while a key exchange is on
	pendingPackets [][]byte    // written during a key exchange

	writePacketsLeft uint32
	writeBytesLeft   int64

	requestKex  chan struct{}    // either loop wants a key exchange
	startKex    chan *pendingKex // the client's KEXINIT has come
	kexLoopDone chan struct{}
	exchanges   int

	algorithms atomic.Pointer[algorithms]

	// Used by readLoop alone.
	readPacketsLeft uint32
	readBytesLeft   int64

	sessionID []byte // nil until the first key exchange is done
	strict    bool
}

type pendingKex struct {
	otherInit []byte
	done      chan error
}

// newHandshakeTransport sends our KEXINIT and starts the loops.
func newHandshakeTransport(conn *transport, clientVersion, serverVersion []byte, config *ServerConfig, start func(func())) (*handshakeTransport, error) {
	t := &handshakeTransport{
		conn:          conn,
		config:        config,
		serverVersion: serverVersion,
		clientVersion: clientVersion,
		incoming:      make(chan []byte, chanSize),
		requestKex:    make(chan struct{}, 1),
		startKex:      make(chan *pendingKex),
		kexLoopDone:   make(chan struct{}),
	}
	t.writeCond = sync.NewCond(&t.mu)
	t.resetReadThresholds()
	t.resetWriteThresholds()
	if err := t.sendKexInit(); err != nil {
		return nil, err
	}
	start(t.readLoop)
	start(t.kexLoop)
	return t, nil
}

// waitSession waits for the first key exchange.
func (t *handshakeTransport) waitSession() error {
	p, err := t.readPacket()
	if err == nil && p[0] != msgNewKeys {
		err = unexpected(msgNewKeys, p[0])
	}
	return err
}

func (t *handshakeTransport) readPacket() ([]byte, error) {
	p, ok := <-t.incoming
	if !ok {
		return nil, t.readError
	}
	return p, nil
}

func (t *handshakeTransport) readLoop() {
	for {
		var p []byte
		err := t.config.guard(func() (err error) { p, err = t.readOnePacket(); return })
		if err != nil {
			t.readError = err
			close(t.incoming)
			break
		}
		if p[0] == msgIgnore {
			continue // a key exchange that went by
		}
		t.incoming <- p
	}
	t.recordWriteError(t.readError) // stop writers too
	close(t.startKex)               // and unblock kexLoop
}

func (t *handshakeTransport) getWriteError() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.writeError
}

func (t *handshakeTransport) recordWriteError(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.writeError == nil && err != nil {
		t.writeError = err
		t.writeCond.Broadcast()
	}
}

func (t *handshakeTransport) requestKeyExchange() {
	select {
	case t.requestKex <- struct{}{}:
	default: // asked for already
	}
}

func (t *handshakeTransport) resetWriteThresholds() {
	t.writePacketsLeft, t.writeBytesLeft = packetRekeyThreshold, 1<<30
	if a := t.algorithms.Load(); a != nil {
		t.writeBytesLeft = a.write.rekeyBytes()
	}
}

func (t *handshakeTransport) resetReadThresholds() {
	t.readPacketsLeft, t.readBytesLeft = packetRekeyThreshold, 1<<30
	if a := t.algorithms.Load(); a != nil {
		t.readBytesLeft = a.read.rekeyBytes()
	}
}

func (t *handshakeTransport) kexLoop() {
write:
	for t.getWriteError() == nil {
		var request *pendingKex
		var sent bool
		for request == nil || !sent {
			var ok bool
			select {
			case request, ok = <-t.startKex:
				if !ok {
					break write
				}
			case <-t.requestKex:
			}
			if !sent {
				if err := t.sendKexInit(); err != nil {
					t.recordWriteError(err)
					break
				}
				sent = true
			}
		}
		if err := t.getWriteError(); err != nil {
			if request != nil {
				request.done <- err
			}
			break
		}

		// The client cannot ask for another key exchange until we answer on request.done.
		err := t.config.guard(func() error { return t.enterKeyExchange(request.otherInit) })

		t.mu.Lock()
		t.writeError = err
		t.sentInitPacket, t.sentInitMsg = nil, nil
		t.resetWriteThresholds()
		select {
		case <-t.requestKex: // this exchange was the answer to that
		default:
		}
		request.done <- t.writeError
		for _, p := range t.pendingPackets {
			if t.writeError != nil {
				break
			}
			t.writeError = t.conn.writePacket(p)
		}
		t.pendingPackets = nil
		t.writeCond.Broadcast()
		t.mu.Unlock()
	}
	_ = t.conn.Close() // unblocks readLoop
	for request := range t.startKex {
		request.done <- t.getWriteError()
	}
	close(t.kexLoopDone)
}

// maxEarly is how many messages before KEXINIT are answered with UNIMPLEMENTED.
const maxEarly = 64

func (t *handshakeTransport) readOnePacket() ([]byte, error) {
	p, err := t.conn.readPacket()
	if err != nil {
		return nil, err
	}
	if t.readPacketsLeft > 0 {
		t.readPacketsLeft--
	} else {
		t.requestKeyExchange()
	}
	if t.readBytesLeft > 0 {
		t.readBytesLeft -= int64(len(p))
	} else {
		t.requestKeyExchange()
	}

	for early := 0; t.sessionID == nil && p[0] != msgKexInit; early++ {
		switch {
		case early == maxEarly || p[0] >= msgUserAuthRequest:
			return nil, unexpected(msgKexInit, p[0])
		case p[0] != msgUnimplemented:
			t.mu.Lock()
			err := t.conn.writePacket(gossh.Marshal(&unimplementedMsg{t.conn.reader.seq - 1}))
			t.mu.Unlock()
			if err != nil {
				return nil, err
			}
		}
		if p, err = t.conn.readPacket(); err != nil {
			return nil, err
		}
	}
	if p[0] != msgKexInit {
		return p, nil
	}

	first := t.sessionID == nil
	kex := pendingKex{otherInit: p, done: make(chan error, 1)}
	t.startKex <- &kex
	if err := <-kex.done; err != nil {
		return nil, err
	}
	t.resetReadThresholds()
	if first {
		return []byte{msgNewKeys}, nil // what waitSession waits for
	}
	return []byte{msgIgnore}, nil
}

// sendKexInit starts a key exchange, unless ours has been sent.
func (t *handshakeTransport) sendKexInit() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sentInitMsg != nil {
		return nil
	}
	msg := &kexInitMsg{
		KexAlgos:                slices.Clone(kexAlgos),
		ServerHostKeyAlgos:      hostKeyAlgos(t.config.HostKeys),
		CiphersClientServer:     cipherAlgos,
		CiphersServerClient:     cipherAlgos,
		MACsClientServer:        macAlgos,
		MACsServerClient:        macAlgos,
		CompressionClientServer: compressionAlgos,
		CompressionServerClient: compressionAlgos,
	}
	if t.sessionID == nil {
		msg.KexAlgos = append(msg.KexAlgos, extInfoServer, kexStrictServer)
	}
	if _, err := io.ReadFull(t.config.Rand, msg.Cookie[:]); err != nil {
		return err
	}
	packet := gossh.Marshal(msg)
	if err := t.conn.writePacket(packet); err != nil {
		return err
	}
	t.sentInitMsg, t.sentInitPacket = msg, packet
	return nil
}

func (t *handshakeTransport) writePacket(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.writeError != nil {
		return t.writeError
	}
	if t.sentInitMsg != nil {
		if len(t.pendingPackets) < maxPendingPackets {
			t.pendingPackets = append(t.pendingPackets, bytes.Clone(p))
			return nil
		}
		for t.sentInitMsg != nil {
			t.writeCond.Wait()
			if t.writeError != nil {
				return t.writeError
			}
		}
	}
	if t.writeBytesLeft > 0 {
		t.writeBytesLeft -= int64(len(p))
	} else {
		t.requestKeyExchange()
	}
	if t.writePacketsLeft > 0 {
		t.writePacketsLeft--
	} else {
		t.requestKeyExchange()
	}
	if err := t.conn.writePacket(p); err != nil {
		t.writeError = err
		t.writeCond.Broadcast()
		return err
	}
	return nil
}

// Close ends the connection and waits for both loops.
func (t *handshakeTransport) Close() error {
	err := t.conn.Close()
	<-t.kexLoopDone
	return err
}

func (t *handshakeTransport) enterKeyExchange(otherInitPacket []byte) error {
	client := &kexInitMsg{}
	if err := gossh.Unmarshal(otherInitPacket, client); err != nil {
		return err
	}
	server := t.sentInitMsg
	first := t.sessionID == nil
	if first && t.config.ClientInit != nil {
		t.config.ClientInit(clientInit(client))
	}
	if t.exchanges++; t.exchanges > maxKeyExchanges {
		return errors.New("ssh: too many key exchanges")
	}
	algs, err := agree(client, server)
	if err != nil {
		return err
	}
	if first && slices.Contains(client.KexAlgos, kexStrictClient) {
		t.strict = true
		if err := t.conn.setStrict(); err != nil {
			return err
		}
	}
	// The client may have guessed the method and sent its first message already. A wrong guess is ignored
	// (RFC 4253 section 7).
	if client.FirstKexFollows && (client.KexAlgos[0] != server.KexAlgos[0] || client.ServerHostKeyAlgos[0] != server.ServerHostKeyAlgos[0]) {
		if _, err := t.conn.readPacket(); err != nil {
			return err
		}
	}
	method, key := kexMethods[algs.kex], hostKeyFor(t.config.HostKeys, algs.hostKey)
	if method == nil || key == nil {
		return fmt.Errorf("ssh: cannot do %s with %s", algs.kex, algs.hostKey)
	}
	result, err := exchange(t.conn, t.config.Rand, method, &handshakeMagics{t.clientVersion, t.serverVersion,
		otherInitPacket, t.sentInitPacket}, key, algs.hostKey)
	if err != nil {
		return err
	}
	if first {
		t.sessionID = result.h
	}
	result.sessionID = t.sessionID
	if err := t.conn.prepareKeyChange(algs, result); err != nil {
		return err
	}
	if err := t.conn.writePacket([]byte{msgNewKeys}); err != nil {
		return err
	}
	if first && slices.Contains(client.KexAlgos, extInfoClient) {
		if err := t.conn.writePacket(extInfo("server-sig-algs", strings.Join(sigAlgs, ","),
			"publickey-hostbound@openssh.com", "0", "ping@openssh.com", "0")); err != nil {
			return err
		}
	}
	p, err := t.conn.readPacket()
	if err != nil {
		return err
	}
	if p[0] != msgNewKeys {
		return unexpected(msgNewKeys, p[0])
	}
	t.algorithms.Store(algs)
	return nil
}

// extInfo makes an EXT_INFO message of names and values.
func extInfo(kv ...string) []byte {
	m := &extInfoMsg{NumExtensions: uint32(len(kv) / 2)}
	for _, s := range kv {
		m.Payload = appendString(m.Payload, s)
	}
	return gossh.Marshal(m)
}

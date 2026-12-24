// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"encoding/binary"
	"fmt"
	"sync"

	gossh "golang.org/x/crypto/ssh"
)

// maxChannels is how many channels a connection may have open. A SOCKS proxy uses dozens; nobody needs more.
const maxChannels = 128

// mux carries many channels over one packet transport.
type mux struct {
	conn   packetConn
	config *ServerConfig

	mu     sync.Mutex
	chans  []*channel // by our number for them; nil where one has gone
	closed bool

	incomingChannels chan NewChannel
	incomingRequests chan *Request
	done             chan struct{}
	err              error // set before done closes
}

func newMux(p packetConn, config *ServerConfig, start func(func())) *mux {
	m := &mux{conn: p, config: config, incomingChannels: make(chan NewChannel, chanSize),
		incomingRequests: make(chan *Request, chanSize), done: make(chan struct{})}
	start(m.loop)
	return m
}

// add numbers a channel. It reports false when there are too many, or the connection is over.
func (m *mux) add(ch *channel) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	for i, c := range m.chans {
		if c == nil {
			m.chans[i], ch.localID = ch, uint32(i)
			return true
		}
	}
	if len(m.chans) == maxChannels {
		return false
	}
	ch.localID = uint32(len(m.chans))
	m.chans = append(m.chans, ch)
	return true
}

func (m *mux) get(id uint32) *channel {
	m.mu.Lock()
	defer m.mu.Unlock()
	if uint64(id) < uint64(len(m.chans)) {
		return m.chans[id]
	}
	return nil
}

func (m *mux) remove(id uint32) {
	m.mu.Lock()
	if uint64(id) < uint64(len(m.chans)) {
		m.chans[id] = nil
	}
	m.mu.Unlock()
}

func (m *mux) send(msg any) error { return m.conn.writePacket(gossh.Marshal(msg)) }

// loop handles packets until one fails, then closes everything.
func (m *mux) loop() {
	var err error
	for err == nil {
		err = m.config.guard(m.onePacket)
	}
	m.mu.Lock()
	chans := m.chans
	m.chans, m.closed = nil, true
	m.mu.Unlock()
	for _, ch := range chans {
		if ch != nil {
			ch.close()
		}
	}
	close(m.incomingChannels)
	close(m.incomingRequests)
	_ = m.conn.Close()
	m.err = err
	close(m.done)
}

func (m *mux) onePacket() error {
	packet, err := m.conn.readPacket()
	if err != nil {
		return err
	}
	switch packet[0] {
	case msgChannelOpen:
		return m.handleChannelOpen(packet)
	case msgGlobalRequest:
		var msg globalRequestMsg
		if err := gossh.Unmarshal(packet, &msg); err != nil {
			return err
		}
		m.incomingRequests <- &Request{Type: msg.Type, WantReply: msg.WantReply, Payload: msg.Data, mux: m}
		return nil
	case msgRequestSuccess, msgRequestFailure:
		return nil // we never ask for a reply
	case msgPing:
		var msg pingMsg
		if err := gossh.Unmarshal(packet, &msg); err != nil {
			return err
		}
		return m.send(pongMsg(msg))
	}
	if len(packet) < 5 {
		return parseError(packet[0])
	}
	id := binary.BigEndian.Uint32(packet[1:])
	if ch := m.get(id); ch != nil {
		return ch.handlePacket(packet)
	}
	return fmt.Errorf("ssh: message type %d for channel %d, which is not open", packet[0], id)
}

func (m *mux) handleChannelOpen(packet []byte) error {
	var msg channelOpenMsg
	if err := gossh.Unmarshal(packet, &msg); err != nil {
		return err
	}
	c := newChannel(m, &msg)
	if msg.MaxPacketSize < minPacketLength || msg.MaxPacketSize > 1<<31 || !m.add(c) {
		return m.send(channelOpenFailureMsg{PeersID: msg.PeersID, Reason: ConnectionFailed, Message: "open failed"})
	}
	m.incomingChannels <- c
	return nil
}

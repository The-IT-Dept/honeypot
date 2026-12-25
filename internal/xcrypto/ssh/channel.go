// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	gossh "golang.org/x/crypto/ssh"
)

const (
	// A client that takes less than minPacketLength bytes at once gets maxSmall packets and no more: each costs as much
	// as a large one.
	minPacketLength = 9
	maxSmall        = 1 << 14
	// channelMaxPacket and channelWindowSize are OpenSSH's.
	channelMaxPacket  = 1 << 15
	channelWindowSize = 64 * channelMaxPacket
)

// NewChannel is a request to open a channel, to be answered with Accept or Reject.
type NewChannel interface {
	// Accept opens the channel. The requests must be read until their Go channel closes, or the connection stalls.
	Accept() (Channel, <-chan *Request, error)
	Reject(reason RejectionReason, message string) error
	ChannelType() string
	// ExtraData is the part of the request that depends on the type.
	ExtraData() []byte
}

// Channel is one stream of an SSH connection.
type Channel interface {
	io.ReadWriteCloser
	// Start lets the client of a session send. As sshd does, a session takes no data until its program runs; the
	// other kinds take it from the beginning, and this does nothing.
	Start() error
	// CloseWrite sends EOF. Requests may still be sent after it.
	CloseWrite() error
	// SendRequest sends a request that wants no reply, such as an exit status.
	SendRequest(name string, payload []byte) error
	Stderr() io.Writer
}

// Request is a message beside the data: about a channel, or about the whole connection.
type Request struct {
	Type      string
	WantReply bool
	Payload   []byte

	ch  *channel
	mux *mux
}

// Reply answers a request, if it wants that. Only a global request's reply can have a payload.
func (r *Request) Reply(ok bool, payload []byte) error {
	switch {
	case !r.WantReply:
		return nil
	case r.ch != nil && ok:
		return r.ch.send(channelRequestSuccessMsg{r.ch.remoteID})
	case r.ch != nil:
		return r.ch.send(channelRequestFailureMsg{r.ch.remoteID})
	case ok:
		return r.mux.send(globalRequestSuccessMsg{payload})
	}
	return r.mux.send(globalRequestFailureMsg{})
}

// RejectionReason says why a channel was not opened (RFC 4254 section 5.1).
type RejectionReason uint32

// The reasons.
const (
	Prohibited RejectionReason = iota + 1
	ConnectionFailed
	UnknownChannelType
	ResourceShortage
)

// window is how much may still be sent on a channel.
type window struct {
	mu     sync.Mutex
	cond   *sync.Cond
	win    uint32
	closed bool
}

func (w *window) add(n uint32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.win+n < w.win {
		return false
	}
	w.win += n
	w.cond.Broadcast()
	return true
}

func (w *window) close() {
	w.mu.Lock()
	w.closed = true
	w.cond.Broadcast()
	w.mu.Unlock()
}

// wait is for the end.
func (w *window) wait() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for !w.closed {
		w.cond.Wait()
	}
	return io.EOF
}

// reserve waits for room, and takes up to n bytes of it.
func (w *window) reserve(n uint32) (uint32, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.win == 0 && !w.closed {
		w.cond.Wait()
	}
	if w.closed {
		return 0, io.EOF
	}
	n = min(n, w.win)
	w.win -= n
	return n, nil
}

type channel struct {
	kind              string
	extra             []byte
	localID, remoteID uint32
	maxPacket         uint32 // the most data the client takes at once
	mux               *mux
	open              atomic.Bool // accepted

	requests  chan *Request
	remoteWin window
	in        *buffer // from the client
	closeOnce sync.Once
	left      atomic.Bool // the client has closed it, and its program has not ended
	small     int         // packets sent to a client that takes little at once

	windowMu   sync.Mutex
	myWindow   uint32 // what the client may still send
	myConsumed uint32 // read since the window was last raised
	begun      bool   // Start was called

	writeMu   sync.Mutex // keeps EOF and CLOSE after the data
	sentEOF   bool
	sentClose bool
}

func newChannel(m *mux, msg *channelOpenMsg) *channel {
	ch := &channel{kind: msg.ChanType, extra: msg.TypeSpecificData, remoteID: msg.PeersID,
		maxPacket: min(msg.MaxPacketSize, channelMaxPacket), mux: m, requests: make(chan *Request, chanSize),
		in: newBuffer(), myWindow: channelWindowSize}
	if ch.kind == "session" {
		ch.myWindow = 0
	}
	ch.remoteWin.win = msg.PeersWindow
	ch.remoteWin.cond = sync.NewCond(&ch.remoteWin.mu)
	return ch
}

func (ch *channel) ChannelType() string { return ch.kind }
func (ch *channel) ExtraData() []byte   { return ch.extra }

func (ch *channel) Accept() (Channel, <-chan *Request, error) {
	ch.open.Store(true)
	err := ch.send(channelOpenConfirmMsg{PeersID: ch.remoteID, MyID: ch.localID, MyWindow: ch.myWindow,
		MaxPacketSize: channelMaxPacket})
	return ch, ch.requests, err
}

func (ch *channel) Start() error {
	ch.windowMu.Lock()
	begun := ch.begun || ch.kind != "session"
	ch.begun = true
	if !begun {
		ch.myWindow = channelWindowSize
	}
	ch.windowMu.Unlock()
	if begun {
		return nil
	}
	return ch.send(windowAdjustMsg{PeersID: ch.remoteID, AdditionalBytes: channelWindowSize})
}

func (ch *channel) Reject(reason RejectionReason, message string) error {
	ch.mux.remove(ch.localID)
	return ch.send(channelOpenFailureMsg{PeersID: ch.remoteID, Reason: reason, Message: message})
}

func (ch *channel) send(msg any) error { return ch.writePacket(gossh.Marshal(msg)) }

// writePacket sends a packet for this channel, unless it is closed.
func (ch *channel) writePacket(p []byte) error {
	ch.writeMu.Lock()
	defer ch.writeMu.Unlock()
	if ch.sentClose || ch.sentEOF && (p[0] == msgChannelData || p[0] == msgChannelExtendedData || p[0] == msgChannelEOF) {
		return io.EOF
	}
	ch.sentClose = p[0] == msgChannelClose
	ch.sentEOF = ch.sentEOF || p[0] == msgChannelEOF
	return ch.mux.conn.writePacket(p)
}

func (ch *channel) Write(data []byte) (int, error) { return ch.write(data, nil) }

// write sends data as packets, with ext (the type of extended data) before it.
func (ch *channel) write(data, ext []byte) (n int, err error) {
	if ch.maxPacket < minPacketLength {
		ch.writeMu.Lock()
		if ch.small += len(data); ch.small > maxSmall || ch.maxPacket == 0 {
			ch.writeMu.Unlock()
			return 0, ch.remoteWin.wait() // it can never be sent
		}
		ch.writeMu.Unlock()
	}
	kind := byte(msgChannelData)
	if len(ext) > 0 {
		kind = msgChannelExtendedData
	}
	for len(data) > 0 {
		space, err := ch.remoteWin.reserve(uint32(min(len(data), int(ch.maxPacket))))
		if err != nil {
			return n, err
		}
		p := make([]byte, 0, 13+space)
		p = binary.BigEndian.AppendUint32(append(p, kind), ch.remoteID)
		p = binary.BigEndian.AppendUint32(append(p, ext...), space)
		if err := ch.writePacket(append(p, data[:space]...)); err != nil {
			return n, err
		}
		n += int(space)
		data = data[space:]
	}
	return n, nil
}

type stderr struct{ ch *channel }

func (s stderr) Write(p []byte) (int, error) { return s.ch.write(p, []byte{0, 0, 0, 1}) }

func (ch *channel) Stderr() io.Writer { return stderr{ch} }
func (ch *channel) CloseWrite() error { return ch.send(channelEOFMsg{ch.remoteID}) }

// Close ends the channel. What the client sent and nobody has read is dropped, and what it still sends.
func (ch *channel) Close() error {
	ch.mux.config.release(ch.in.drop())
	err := ch.send(channelCloseMsg{ch.remoteID})
	if ch.left.Load() {
		ch.mux.remove(ch.localID)
	}
	return err
}

func (ch *channel) SendRequest(name string, payload []byte) error {
	return ch.send(channelRequestMsg{PeersID: ch.remoteID, Request: name, RequestSpecificData: payload})
}

func (ch *channel) Read(p []byte) (int, error) {
	n, err := ch.in.Read(p)
	if n > 0 {
		ch.mux.config.release(n)
		if err := ch.adjustWindow(uint32(n)); err != nil && !errors.Is(err, io.EOF) {
			return n, err // not EOF: that comes once the buffer is empty
		}
		err = nil
	}
	return n, err
}

// adjustWindow lets the client send more after n bytes have been read.
func (ch *channel) adjustWindow(n uint32) error {
	ch.windowMu.Lock()
	ch.myConsumed += n
	var more uint32
	if channelWindowSize-ch.myWindow > 3*channelMaxPacket || ch.myWindow < channelWindowSize/2 {
		more = ch.myConsumed
		ch.myConsumed = 0
		ch.myWindow += more
	}
	ch.windowMu.Unlock()
	if more == 0 {
		return nil
	}
	return ch.send(windowAdjustMsg{PeersID: ch.remoteID, AdditionalBytes: more})
}

func (ch *channel) close() {
	ch.writeMu.Lock()
	ch.sentClose = true
	ch.writeMu.Unlock()
	ch.stop()
}

func (ch *channel) handlePacket(packet []byte) error {
	if !ch.open.Load() {
		return nil // too early: nothing may be sent before we accept
	}
	switch packet[0] {
	case msgChannelData, msgChannelExtendedData:
		return ch.handleData(packet)
	case msgChannelEOF:
		if len(packet) != 5 {
			return parseError(packet[0])
		}
		if ch.running() { // sshd forgets one that comes before the program
			ch.in.eof()
		}
		return nil
	case msgChannelClose:
		switch {
		case len(packet) != 5:
			return parseError(packet[0])
		case ch.left.Load():
			return nil
		}
		ch.leave()
		return nil
	case msgChannelOpenConfirm:
		return fatal(fmt.Sprintf("Received open confirmation for non-opening channel %d.", ch.localID))
	case msgChannelOpenFailure:
		return fatal(fmt.Sprintf("Received open failure for non-opening channel %d.", ch.localID))
	case msgChannelWindowAdjust:
		var msg windowAdjustMsg
		if err := gossh.Unmarshal(packet, &msg); err != nil {
			return errWindow
		}
		if !ch.remoteWin.add(msg.AdditionalBytes) {
			return errors.New("ssh: window grew past its limit")
		}
		return nil
	case msgChannelRequest:
		if ch.left.Load() {
			return nil
		}
		var msg channelRequestMsg
		if err := gossh.Unmarshal(packet, &msg); err != nil {
			return err
		}
		ch.requests <- &Request{Type: msg.Request, WantReply: msg.WantReply, Payload: msg.RequestSpecificData, ch: ch}
		return nil
	case msgChannelSuccess, msgChannelFailure:
		return nil // we never ask for a reply
	}
	return fmt.Errorf("ssh: unexpected message type %d on channel %d", packet[0], ch.localID)
}

const errWindow = fatal("Invalid window adjust message")

// running reports whether the channel takes data: a session does once its program runs.
func (ch *channel) running() bool {
	ch.windowMu.Lock()
	defer ch.windowMu.Unlock()
	return ch.begun || ch.kind != "session"
}

// leave is the client's CLOSE. A program that runs gets the end of its input, and only its own end closes the channel,
// after the status that nobody waits for: then whoever runs it calls Close.
func (ch *channel) leave() {
	ch.writeMu.Lock()
	wait := ch.kind == "session" && ch.running() && !ch.sentClose
	ch.sentEOF = ch.sentEOF || wait
	ch.left.Store(wait)
	ch.writeMu.Unlock()
	if !wait {
		_ = ch.Close()
		ch.mux.remove(ch.localID)
		ch.close()
		return
	}
	ch.stop()
}

// stop ends what the client had to do with the channel.
func (ch *channel) stop() {
	ch.closeOnce.Do(func() {
		ch.in.eof()
		close(ch.requests)
		ch.remoteWin.close()
	})
}

func (ch *channel) handleData(packet []byte) error {
	data := packet[5:]
	extended := packet[0] == msgChannelExtendedData
	if extended {
		if len(data) < 4 {
			return parseError(packet[0])
		}
		data = data[4:]
	}
	data, rest, ok := parseString(data)
	if !ok || len(rest) > 0 {
		return parseError(packet[0])
	}
	n := uint32(len(data))
	if n > channelMaxPacket || !ch.running() {
		return nil // as sshd does with it
	}
	ch.windowMu.Lock()
	over := ch.myWindow < n
	if !over {
		ch.myWindow -= n
	}
	ch.windowMu.Unlock()
	switch {
	case over, n == 0: // sshd drops what the client had no room to send
		return nil
	case extended: // a client has no use for it; drop it and give the window back
		if err := ch.adjustWindow(n); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		return nil
	}
	if err := ch.mux.config.charge(len(data)); err != nil {
		return err
	}
	if !ch.in.write(data) {
		ch.mux.config.release(len(data))
	}
	return nil
}

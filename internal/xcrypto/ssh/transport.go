// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sync/atomic"

	gossh "golang.org/x/crypto/ssh"
)

// packetConn sends and receives whole packets. A packet read is never empty.
type packetConn interface {
	writePacket(packet []byte) error
	readPacket() ([]byte, error)
	Close() error
}

// transport is the packet layer: encryption, integrity, compression and sequence numbers. One goroutine at a time may
// read, and one may write.
type transport struct {
	io.Closer
	r      *bufio.Reader
	w      *bufio.Writer
	rand   io.Reader
	reader half
	writer half
	strict bool
	keyed  bool // the client's first NEWKEYS has come
	// authed is set as the login succeeds, which is when delayed compression starts.
	authed atomic.Bool
}

// half is one direction, with keys and algorithms of its own.
type half struct {
	cipher  packetCipher
	seq     uint32
	pending chan *half // the next cipher, waiting for NEWKEYS
	zlib    bool       // compression was agreed
	deflate *deflater
	inflate *inflater
}

func newTransport(c io.WriteCloser, r *bufio.Reader, rand io.Reader) *transport {
	return &transport{Closer: c, r: r, w: bufio.NewWriter(c), rand: rand,
		reader: half{cipher: plainPacketCipher(), pending: make(chan *half, 1)},
		writer: half{cipher: plainPacketCipher(), pending: make(chan *half, 1)}}
}

// setStrict turns on strict key exchange, which must be asked for in the client's very first packet.
func (t *transport) setStrict() error {
	if t.reader.seq != 1 {
		return errors.New("ssh: sequence number != 1 when strict KEX mode requested")
	}
	t.strict = true
	return nil
}

// prepareKeyChange makes the keys that take over with the next NEWKEYS sent and received.
func (t *transport) prepareKeyChange(a *algorithms, r *kexResult) error {
	in, err := newHalf(a.read, r, 'A')
	if err != nil {
		return err
	}
	out, err := newHalf(a.write, r, 'B')
	if err != nil {
		return err
	}
	t.reader.pending <- in
	t.writer.pending <- out
	return nil
}

func (h *half) newKeys(strict bool) error {
	select {
	case n := <-h.pending:
		h.cipher, h.zlib, h.deflate, h.inflate = n.cipher, n.zlib, nil, nil
		if strict {
			h.seq = 0
		}
		return nil
	default:
		return errors.New("ssh: NEWKEYS without a key exchange")
	}
}

// readPacket skips IGNORE and DEBUG, except where strict key exchange forbids them, so that whoever expected something
// else there fails.
func (t *transport) readPacket() ([]byte, error) {
	for {
		p, err := t.readAny()
		if err != nil || p[0] != msgIgnore && p[0] != msgDebug || t.strict && !t.keyed {
			return p, err
		}
	}
}

func (t *transport) readAny() ([]byte, error) {
	h := &t.reader
	p, err := h.cipher.readCipherPacket(h.seq, t.r)
	h.seq++
	if err != nil {
		return nil, err
	}
	if h.zlib && t.authed.Load() {
		if h.inflate == nil {
			h.inflate = &inflater{}
		}
		if p, err = h.inflate.inflate(p); err != nil {
			return nil, err
		}
	}
	if len(p) == 0 {
		return nil, errors.New("ssh: zero length packet")
	}
	switch p[0] {
	case msgNewKeys:
		if len(h.pending) == 0 && !t.keyed {
			break // before any key exchange it is just a message out of place
		}
		if err := h.newKeys(t.strict); err != nil {
			return nil, err
		}
		t.keyed = true
	case msgDisconnect:
		var msg disconnectMsg
		if err := gossh.Unmarshal(p, &msg); err != nil {
			return nil, err
		}
		return nil, &msg
	}
	return bytes.Clone(p), nil
}

func (t *transport) writePacket(p []byte) error {
	h := &t.writer
	kind := p[0]
	if h.deflate != nil {
		p = h.deflate.deflate(p)
	}
	if len(p) > maxPacket-300 {
		return errors.New("ssh: packet too large")
	}
	if kind == msgUserAuthSuccess {
		t.authed.Store(true) // before the client can know, and so before it can compress anything
	}
	if err := h.cipher.writeCipherPacket(h.seq, t.w, t.rand, p); err != nil {
		return err
	}
	if err := t.w.Flush(); err != nil {
		return err
	}
	h.seq++
	if kind == msgNewKeys {
		if err := h.newKeys(t.strict); err != nil {
			return err
		}
	}
	if h.zlib && h.deflate == nil && t.authed.Load() {
		h.deflate = &deflater{}
	}
	return nil
}

// newHalf derives a direction's keys (RFC 4253 section 7.2). tag is 'A' towards the server and 'B' towards the client.
func newHalf(a directionAlgorithms, r *kexResult, tag byte) (*half, error) {
	c := cipherModes[a.cipher]
	if c == nil {
		return nil, fmt.Errorf("ssh: unsupported cipher %q", a.cipher)
	}
	m := &macMode{}
	if !c.aead {
		if m = macModes[a.mac]; m == nil {
			return nil, fmt.Errorf("ssh: unsupported MAC %q", a.mac)
		}
	}
	pc, err := c.new(deriveKey(r, tag+2, c.keySize), deriveKey(r, tag, c.ivSize), deriveKey(r, tag+4, m.keySize), m)
	return &half{cipher: pc, zlib: a.compression == compressionDelayed}, err
}

func deriveKey(r *kexResult, tag byte, n int) []byte {
	var out []byte
	for len(out) < n {
		h := r.hash.New()
		h.Write(r.k)
		h.Write(r.h)
		if len(out) == 0 {
			h.Write([]byte{tag})
			h.Write(r.sessionID)
		} else {
			h.Write(out)
		}
		out = h.Sum(out)
	}
	return out[:n]
}

// IdentError is a first line that is not an SSH client's. Got is what arrived, up to 8 KiB.
type IdentError struct{ Got []byte }

func (e *IdentError) Error() string { return "ssh: invalid identification string" }

// maxIdent is how much OpenSSH reads while it looks for the end of the line.
const maxIdent = 8192

var identLine = regexp.MustCompile(`^SSH-(\d+)\.(\d+)-[^\r\n]`)

// exchangeVersions announces us and reads the client's line, refusing a bad one in OpenSSH's words.
func exchangeVersions(w io.Writer, r *bufio.Reader, ours string) ([]byte, error) {
	if _, err := io.WriteString(w, ours+"\r\n"); err != nil {
		return nil, err
	}
	var line []byte
	for ended := false; !ended; {
		b, err := r.ReadByte()
		if err != nil {
			if len(line) > 0 {
				return nil, &IdentError{line}
			}
			return nil, err
		}
		line = append(line, b)
		ended = b == '\n' || len(line) > maxIdent
	}
	refuse := func(why string) ([]byte, error) {
		_, _ = io.WriteString(w, why+"\r\n")
		rest, _ := r.Peek(min(r.Buffered(), maxIdent)) // the rest of an HTTP request, say
		return nil, &IdentError{append(line, rest...)}
	}
	m := identLine.FindSubmatch(line)
	if m == nil || len(line) > maxIdent {
		return refuse("Invalid SSH identification string.")
	}
	if major := string(m[1]); major != "2" && (major != "1" || string(m[2]) != "99") {
		return refuse("Protocol major versions differ.")
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")), nil
}

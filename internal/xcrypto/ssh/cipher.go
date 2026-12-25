// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/poly1305" //nolint:staticcheck // deprecated for new designs; this cipher is an old one
)

// maxPacket is OpenSSH's limit too. A length is checked against it before anything is allocated.
const maxPacket = 256 * 1024

var (
	errMAC    = errors.New("ssh: MAC failure")
	errLength = errors.New("ssh: invalid packet length")
)

// packetCipher seals and opens packets in one direction. writeCipherPacket scrambles packet; what readCipherPacket
// returns is good until the next call.
type packetCipher interface {
	writeCipherPacket(seqnum uint32, w io.Writer, rand io.Reader, packet []byte) error
	readCipherPacket(seqnum uint32, r io.Reader) ([]byte, error)
}

type cipherMode struct {
	keySize, ivSize int
	aead            bool
	new             func(key, iv, macKey []byte, mac *macMode) (packetCipher, error)
}

var cipherModes = map[string]*cipherMode{
	cipherChaCha:             {64, 0, true, newChaCha20Cipher},
	"aes128-ctr":             {16, aes.BlockSize, false, newCTRCipher},
	"aes192-ctr":             {24, aes.BlockSize, false, newCTRCipher},
	"aes256-ctr":             {32, aes.BlockSize, false, newCTRCipher},
	"aes128-gcm@openssh.com": {16, 12, true, newGCMCipher},
	"aes256-gcm@openssh.com": {32, 12, true, newGCMCipher},
}

func isAEAD(name string) bool { m := cipherModes[name]; return m != nil && m.aead }

// padding returns how much to add to n bytes, at least 4, to reach a multiple of block.
func padding(n, block int) int {
	p := block - n%block
	if p < 4 {
		p += block
	}
	return p
}

// grow returns b with length n, reusing its memory if it can.
func grow(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

// unpad checks a decrypted packet, padding length first, and returns its payload.
func unpad(plain []byte) ([]byte, error) {
	if len(plain) > 0 && plain[0] < 4 {
		return nil, fatal(fmt.Sprintf("Corrupted padlen %d on input.", plain[0]))
	}
	if len(plain) < 1 || int(plain[0])+1 >= len(plain) {
		return nil, errLength
	}
	return plain[1 : len(plain)-int(plain[0])], nil
}

// noneCipher does nothing: it is used until the first key exchange is done.
type noneCipher struct{}

func (noneCipher) XORKeyStream(dst, src []byte) { copy(dst, src) }

// streamPacketCipher is a stream cipher with a separate MAC, or with none.
type streamPacketCipher struct {
	cipher cipher.Stream
	mac    hash.Hash
	etm    bool
	block  int // packets are padded to a multiple of this
	buf    []byte
	sum    []byte
}

func plainPacketCipher() packetCipher { return &streamPacketCipher{cipher: noneCipher{}, block: 8} }

func newCTRCipher(key, iv, macKey []byte, mac *macMode) (packetCipher, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &streamPacketCipher{cipher: cipher.NewCTR(c, iv), mac: mac.new(macKey), etm: mac.etm, block: aes.BlockSize}, nil
}

func (s *streamPacketCipher) startMAC(seqNum uint32) {
	s.mac.Reset()
	s.mac.Write(binary.BigEndian.AppendUint32(nil, seqNum))
}

func (s *streamPacketCipher) readCipherPacket(seqNum uint32, r io.Reader) ([]byte, error) {
	// The first block tells the length, which is in the clear when the MAC covers the encrypted packet.
	s.buf = grow(s.buf, 5)
	if _, err := io.ReadFull(r, s.buf); err != nil {
		return nil, err
	}
	macSize := 0
	if s.mac != nil {
		s.startMAC(seqNum)
		macSize = s.mac.Size()
		if s.etm {
			s.mac.Write(s.buf)
			s.cipher.XORKeyStream(s.buf[4:], s.buf[4:])
		} else {
			s.cipher.XORKeyStream(s.buf, s.buf)
			s.mac.Write(s.buf)
		}
	}
	n := binary.BigEndian.Uint32(s.buf)
	if n < 6 || n > maxPacket {
		return nil, errLength
	}
	pad := s.buf[4]
	s.buf = grow(s.buf, int(n)+macSize)
	s.buf[0] = pad
	if _, err := io.ReadFull(r, s.buf[1:]); err != nil {
		return nil, err
	}
	body := s.buf[1:n]
	if s.mac != nil && s.etm {
		s.mac.Write(body)
	}
	s.cipher.XORKeyStream(body, body)
	if s.mac != nil {
		if !s.etm {
			s.mac.Write(body)
		}
		s.sum = s.mac.Sum(s.sum[:0])
		if subtle.ConstantTimeCompare(s.sum, s.buf[n:]) != 1 {
			return nil, errMAC
		}
	}
	return unpad(s.buf[:n])
}

func (s *streamPacketCipher) writeCipherPacket(seqNum uint32, w io.Writer, rand io.Reader, packet []byte) error {
	clear4 := 0 // bytes of the length that stay in the clear, and do not count towards the padding
	if s.mac != nil && s.etm {
		clear4 = 4
	}
	pad := padding(5+len(packet)-clear4, s.block)
	n := 1 + len(packet) + pad
	s.buf = grow(s.buf, 4+n)
	b := s.buf
	binary.BigEndian.PutUint32(b, uint32(n))
	b[4] = byte(pad)
	copy(b[5:], packet)
	if s.mac == nil {
		clear(b[5+len(packet):]) // OpenSSH pads with zeros while nothing is encrypted, and scanners look
	} else if _, err := io.ReadFull(rand, b[5+len(packet):]); err != nil {
		return err
	}
	if s.mac != nil {
		s.startMAC(seqNum)
		if !s.etm {
			s.mac.Write(b)
		}
	}
	s.cipher.XORKeyStream(b[clear4:], b[clear4:])
	if s.mac != nil {
		if s.etm {
			s.mac.Write(b)
		}
		s.buf = s.mac.Sum(b)
	}
	_, err := w.Write(s.buf)
	return err
}

type gcmCipher struct {
	aead cipher.AEAD
	iv   []byte
	buf  []byte
}

func newGCMCipher(key, iv, _ []byte, _ *macMode) (packetCipher, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	return &gcmCipher{aead: aead, iv: iv}, nil
}

// next counts up the last eight bytes of the nonce.
func (c *gcmCipher) next() {
	binary.BigEndian.PutUint64(c.iv[4:], binary.BigEndian.Uint64(c.iv[4:])+1)
}

func (c *gcmCipher) writeCipherPacket(_ uint32, w io.Writer, rand io.Reader, packet []byte) error {
	pad := padding(1+len(packet), aes.BlockSize)
	n := 1 + len(packet) + pad
	c.buf = grow(c.buf, 4+n+c.aead.Overhead())
	binary.BigEndian.PutUint32(c.buf, uint32(n))
	body := c.buf[4 : 4+n]
	body[0] = byte(pad)
	copy(body[1:], packet)
	if _, err := io.ReadFull(rand, body[1+len(packet):]); err != nil {
		return err
	}
	c.aead.Seal(body[:0], c.iv, body, c.buf[:4])
	c.next()
	_, err := w.Write(c.buf)
	return err
}

func (c *gcmCipher) readCipherPacket(_ uint32, r io.Reader) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n > maxPacket {
		return nil, errLength
	}
	c.buf = grow(c.buf, int(n)+c.aead.Overhead())
	if _, err := io.ReadFull(r, c.buf); err != nil {
		return nil, err
	}
	plain, err := c.aead.Open(c.buf[:0], c.iv, c.buf, prefix[:])
	if err != nil {
		return nil, errMAC
	}
	c.next()
	return unpad(plain)
}

// chachaCipher is chacha20-poly1305@openssh.com: one key hides the length, the other the packet.
type chachaCipher struct {
	contentKey, lengthKey [32]byte
	buf                   []byte
}

func newChaCha20Cipher(key, _, _ []byte, _ *macMode) (packetCipher, error) {
	c := &chachaCipher{}
	copy(c.contentKey[:], key[:32])
	copy(c.lengthKey[:], key[32:])
	return c, nil
}

// start returns the streams for a packet, and its one-time MAC key.
func (c *chachaCipher) start(seqNum uint32) (length, content *chacha20.Cipher, mac [32]byte, err error) {
	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[8:], seqNum)
	if length, err = chacha20.NewUnauthenticatedCipher(c.lengthKey[:], nonce[:]); err != nil {
		return
	}
	if content, err = chacha20.NewUnauthenticatedCipher(c.contentKey[:], nonce[:]); err != nil {
		return
	}
	content.XORKeyStream(mac[:], mac[:])
	content.SetCounter(1)
	return
}

func (c *chachaCipher) readCipherPacket(seqNum uint32, r io.Reader) ([]byte, error) {
	length, content, key, err := c.start(seqNum)
	if err != nil {
		return nil, err
	}
	var sealed, open [4]byte
	if _, err := io.ReadFull(r, sealed[:]); err != nil {
		return nil, err
	}
	length.XORKeyStream(open[:], sealed[:])
	n := binary.BigEndian.Uint32(open[:])
	if n > maxPacket {
		return nil, errLength
	}
	end := 4 + int(n)
	c.buf = grow(c.buf, end+poly1305.TagSize)
	copy(c.buf, sealed[:])
	if _, err := io.ReadFull(r, c.buf[4:]); err != nil {
		return nil, err
	}
	if !poly1305.Verify((*[poly1305.TagSize]byte)(c.buf[end:]), c.buf[:end], &key) {
		return nil, errMAC
	}
	content.XORKeyStream(c.buf[4:end], c.buf[4:end])
	return unpad(c.buf[4:end])
}

func (c *chachaCipher) writeCipherPacket(seqNum uint32, w io.Writer, rand io.Reader, packet []byte) error {
	length, content, key, err := c.start(seqNum)
	if err != nil {
		return err
	}
	pad := padding(1+len(packet), 8)
	end := 5 + len(packet) + pad
	c.buf = grow(c.buf, end+poly1305.TagSize)
	b := c.buf
	binary.BigEndian.PutUint32(b, uint32(end-4))
	b[4] = byte(pad)
	copy(b[5:], packet)
	if _, err := io.ReadFull(rand, b[5+len(packet):end]); err != nil {
		return err
	}
	length.XORKeyStream(b[:4], b[:4])
	content.XORKeyStream(b[4:end], b[4:end])
	poly1305.Sum((*[poly1305.TagSize]byte)(b[end:]), b[:end], &key)
	_, err = w.Write(b)
	return err
}

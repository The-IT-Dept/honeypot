package ssh

import (
	"encoding/binary"
	"math/bits"
)

// deflater makes one zlib stream, packet by packet, each ended by the partial flush OpenSSH uses. It knows only the
// fixed code and looks for repeats in one place, so a connection costs 100 KiB rather than compress/flate's megabyte.
type deflater struct {
	win    []byte
	base   int          // how much of the stream is before win
	last   [1 << 12]int // where in the stream a hash was last seen, plus one
	out    []byte
	acc    uint64
	nacc   int
	header bool
}

func (d *deflater) put(v uint32, n int) {
	d.acc |= uint64(v) << d.nacc
	d.nacc += n
	for d.nacc >= 8 {
		d.out = append(d.out, byte(d.acc))
		d.acc >>= 8
		d.nacc -= 8
	}
}

// code puts a symbol of the fixed literal code, whose bits go most significant first.
func (d *deflater) code(s int) {
	c, n := uint16(0), 8
	switch {
	case s < 144:
		c = uint16(0x30 + s)
	case s < 256:
		c, n = uint16(0x190+s-144), 9
	case s < 280:
		c, n = uint16(s-256), 7
	default:
		c = uint16(0xc0 + s - 280)
	}
	d.put(uint32(bits.Reverse16(c)>>(16-n)), n)
}

// slot finds the row of a base table that v falls in.
func slot(base []int, v int) int {
	i := len(base) - 1
	for base[i] > v {
		i--
	}
	return i
}

func (d *deflater) copy(n, back int) {
	i := slot(lenBase[:], n)
	d.code(257 + i)
	d.put(uint32(n-lenBase[i]), lenExtra[i])
	i = slot(distBase[:], back)
	d.put(uint32(bits.Reverse8(uint8(i))>>3), 5)
	d.put(uint32(back-distBase[i]), distExtra[i])
}

func (d *deflater) find(at int) (n, back int) {
	b := d.win
	if at+4 > len(b) {
		return 0, 0
	}
	h := binary.LittleEndian.Uint32(b[at:]) * 2654435761 >> 20
	was := d.last[h] - 1 - d.base
	d.last[h] = d.base + at + 1
	if was < 0 || at-was > inflateWindow {
		return 0, 0
	}
	for n < 258 && at+n < len(b) && b[was+n] == b[at+n] {
		n++
	}
	return n, at - was
}

// deflate returns the bytes to send for a packet's payload. They are good until the next call.
func (d *deflater) deflate(p []byte) []byte {
	d.out = d.out[:0]
	if !d.header {
		d.out, d.header = append(d.out, 0x78, 0x9c), true
	}
	if n := len(d.win) - inflateWindow; n > 0 {
		d.win = append(d.win[:0], d.win[n:]...)
		d.base += n
	}
	at := len(d.win)
	d.win = append(d.win, p...)
	d.put(2, 3) // a block with the fixed code, not the last
	for at < len(d.win) {
		if n, back := d.find(at); n >= 4 {
			d.copy(n, back)
			at += n
			continue
		}
		d.code(int(d.win[at]))
		at++
	}
	d.code(256)
	d.put(2, 3) // the flush: an empty block, long enough to push out the end of the one before
	d.code(256)
	return d.out
}

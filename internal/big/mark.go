package big

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"math/bits"
	"net/netip"
)

// Each visitor gets a copy of his own. It differs from the others in the lowest bits of some of the numbers in it, by
// which nobody could tell that anything is wrong with them, and which say who took it.
//
// A mark has 64 bits: the address of the source, encrypted with a key from the seed. One word of four bytes in eight
// carries one bit of it, in its own lowest bit. Which words do, which bit it is, and whether it is turned over, follows
// from the other 31 bits of the word and the key. So a piece of a file is enough, from anywhere in it, and it may have
// been cut out, renamed or packed into another format: whoever has the seed finds the words again, and about 20 KB have
// every bit of the mark in them, most of them several times.

// Key is what marks are made and read with. It comes from the seed.
type Key struct {
	find uint64
	seal [6][32]byte
}

// NewKey makes the one of an install.
func NewKey(seed []byte) *Key {
	sum := func(what string) (out [32]byte) {
		m := hmac.New(sha256.New, seed)
		m.Write([]byte("big/mark/" + what))
		copy(out[:], m.Sum(nil))
		return out
	}
	k := &Key{}
	f := sum("find")
	k.find = binary.LittleEndian.Uint64(f[:])
	for i := range k.seal {
		k.seal[i] = sum("seal/" + string(rune('0'+i)))
	}
	return k
}

func (k *Key) round(i int, half uint32) uint32 {
	h := sha256.Sum256(append(binary.BigEndian.AppendUint32(nil, half), k.seal[i][:]...))
	return binary.BigEndian.Uint32(h[:])
}

// Mark is that of a source: an IPv4 address, or an IPv6 /64.
func (k *Key) Mark(p netip.Prefix) uint64 {
	if k == nil {
		return 0
	}
	var n uint64
	if a := p.Addr().Unmap(); a.Is4() {
		b := a.As4()
		n = uint64(binary.BigEndian.Uint32(b[:]))
	} else {
		b := a.As16()
		n = binary.BigEndian.Uint64(b[:])
	}
	l, r := uint32(n>>32), uint32(n) //nolint:gosec // its halves
	for i := range k.seal {
		l, r = r, l^k.round(i, r)
	}
	return uint64(l)<<32 | uint64(r)
}

// Source is whose mark m is. A number that is no mark gives an address like any other.
func (k *Key) Source(m uint64) netip.Prefix {
	l, r := uint32(m>>32), uint32(m) //nolint:gosec // its halves
	for i := len(k.seal) - 1; i >= 0; i-- {
		l, r = r^k.round(i, l), l
	}
	n := uint64(l)<<32 | uint64(r)
	if n>>32 == 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n)) //nolint:gosec // just checked
		return netip.PrefixFrom(netip.AddrFrom4(b), 32)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:], n)
	return netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

// place says whether a word carries a bit of a mark, given all of it but the lowest bit, and if so which and whether it
// is turned over.
func (k *Key) place(w uint32) (bit uint, turned uint32, ok bool) {
	h := (uint64(w>>1) ^ k.find) * (k.find | 1)
	return uint(h >> 58), uint32(h >> 57 & 1), h>>54&7 == 0
}

// put marks words.
func (k *Key) put(b []byte, mark uint64) {
	find, times := k.find, k.find|1 // place, in line
	for len(b) >= 4 {
		w := binary.LittleEndian.Uint32(b)
		if h := (uint64(w>>1) ^ find) * times; h>>54&7 == 0 {
			b[0] = b[0]&^1 | byte(mark>>(h>>58)^h>>57)&1
		}
		b = b[4:]
	}
}

// Reading is what was found of a mark in a file.
type Reading struct {
	Mark  uint64
	Seen  uint64  // which of its bits were found
	Agree float64 // the share of what was read more than once that says the same again: half for what has no mark
	again int
}

// Sure reports whether the reading is of a whole mark, and not of noise.
func (r Reading) Sure() bool { return r.Seen == math.MaxUint64 && r.again >= 40 && r.Agree > 0.95 }

// Fits reports whether what was read is a mark that is known already, for which a small piece has enough.
func (r Reading) Fits(mark uint64) bool {
	return bits.OnesCount64(r.Seen) >= 40 && bits.OnesCount64((r.Mark^mark)&r.Seen) <= 3
}

// Read looks for a mark in what comes from r.
func (k *Key) Read(r io.Reader) (best Reading, _ error) {
	var votes [4][64][2]int // the file may be a piece that does not begin with a word
	buf := make([]byte, 256<<10)
	have := 0
	for {
		n, err := io.ReadFull(r, buf[have:])
		b := buf[:have+n]
		at := 0
		for ; at+7 <= len(b); at += 4 {
			for a := range votes {
				w := binary.LittleEndian.Uint32(b[at+a:])
				if bit, turned, ok := k.place(w); ok {
					votes[a][bit][w&1^turned]++
				}
			}
		}
		have = copy(buf, b[at:])
		if err == io.EOF || err == io.ErrUnexpectedEOF { //nolint:errorlint // ReadFull returns them as they are
			break
		}
		if err != nil {
			return best, err
		}
	}
	for _, v := range votes {
		x, agree := Reading{}, 0
		for bit, n := range v {
			if n[0]+n[1] == 0 {
				continue
			}
			x.Seen |= 1 << bit
			x.again += n[0] + n[1] - 1
			agree += max(n[0], n[1]) - 1
			if n[1] > n[0] {
				x.Mark |= 1 << bit
			}
		}
		if x.again > 0 {
			x.Agree = float64(agree) / float64(x.again)
		}
		if x.Agree > best.Agree || best.Seen == 0 {
			best = x
		}
	}
	return best, nil
}

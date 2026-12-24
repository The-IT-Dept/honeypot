package ssh

import (
	"encoding/binary"
	"errors"
)

// inflater undoes zlib one packet at a time. compress/flate cannot: OpenSSH ends each packet with a partial flush, after
// which that reader waits for more input before it gives up what it has.
type inflater struct {
	in     []byte // input not used yet
	bit    int    // bits of in that are used
	win    []byte // output, of which the last 32 KiB are the window
	total  int64  // bytes put out so far
	header bool   // the zlib header has been read
	block  blockKind
	stored int // bytes left in a stored block
	lit    huffman
	dist   huffman
}

type blockKind byte

const (
	blockNone blockKind = iota // between blocks
	blockStored
	blockCodes
	blockEnd // the last block is over, and nothing may follow
)

const (
	inflateWindow = 32 << 10
	inflateTotal  = 256 << 20 // for one direction of a connection
)

var (
	errInflate = errors.New("ssh: bad compressed data")
	errMore    = errors.New("more input needed")
	errBomb    = errors.New("ssh: compressed data grows too large")
)

// inflate returns the bytes a packet's payload stands for. They are good until the next call.
func (z *inflater) inflate(p []byte) ([]byte, error) {
	if n := len(z.win); n > inflateWindow {
		z.win = append(z.win[:0], z.win[n-inflateWindow:]...)
	}
	start := len(z.win)
	z.in = append(z.in, p...)
	for {
		at := z.bit
		err := z.step(start + maxPacket)
		if errors.Is(err, errMore) {
			z.bit = at // try that step again when the next packet is here
			break
		}
		if err != nil {
			return nil, err
		}
	}
	z.in = append(z.in[:0], z.in[z.bit/8:]...)
	z.bit %= 8
	z.total += int64(len(z.win) - start)
	if z.total > inflateTotal {
		return nil, errBomb
	}
	return z.win[start:], nil
}

// step reads one header, one symbol, or a run of stored bytes. The output may reach limit.
func (z *inflater) step(limit int) error {
	switch {
	case !z.header:
		v, err := z.bits(16)
		if err != nil {
			return err
		}
		cmf, flg := v&0xff, v>>8
		if cmf&15 != 8 || cmf>>4 > 7 || (cmf<<8|flg)%31 != 0 || flg&0x20 != 0 {
			return errInflate
		}
		z.header = true
		return nil
	case z.block == blockNone:
		return z.start()
	case z.block == blockStored:
		avail := z.in[z.bit/8:] // the header left us on a byte
		n := min(len(avail), z.stored, limit-len(z.win))
		if n == 0 {
			if len(avail) == 0 {
				return errMore
			}
			return errBomb
		}
		z.win = append(z.win, avail[:n]...)
		z.bit += 8 * n
		if z.stored -= n; z.stored == 0 {
			z.block = blockNone
		}
		return nil
	case z.block == blockCodes:
		return z.symbol(limit)
	}
	if z.bit < 8*len(z.in) {
		return errInflate
	}
	return errMore
}

// bits takes n bits, at most 16.
func (z *inflater) bits(n int) (int, error) {
	if z.bit+n > 8*len(z.in) {
		return 0, errMore
	}
	v := 0
	for i := range n {
		v |= int(z.in[(z.bit+i)/8]>>((z.bit+i)%8)&1) << i
	}
	z.bit += n
	return v, nil
}

// start reads a block's header.
func (z *inflater) start() error {
	h, err := z.bits(3)
	if err != nil {
		return err
	}
	if h&1 != 0 {
		return errInflate // a last block: an SSH stream has none
	}
	switch h >> 1 {
	case 0:
		at := (z.bit + 7) / 8
		if at+4 > len(z.in) {
			return errMore
		}
		n := binary.LittleEndian.Uint16(z.in[at:])
		if n != ^binary.LittleEndian.Uint16(z.in[at+2:]) {
			return errInflate
		}
		z.bit = 8 * (at + 4)
		if z.stored = int(n); n > 0 {
			z.block = blockStored
		}
	case 1:
		z.lit, z.dist = fixedLit, fixedDist
		z.block = blockCodes
	case 2:
		if err := z.tables(); err != nil {
			return err
		}
		z.block = blockCodes
	default:
		return errInflate
	}
	return nil
}

var codeOrder = [19]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

// tables reads the code lengths of a dynamic block.
func (z *inflater) tables() error {
	h, err := z.bits(14)
	if err != nil {
		return err
	}
	nlit, ndist, ncode := h&31+257, h>>5&31+1, h>>10+4
	if nlit > 286 || ndist > 30 {
		return errInflate
	}
	var lens [320]byte
	for _, i := range codeOrder[:ncode] {
		n, err := z.bits(3)
		if err != nil {
			return err
		}
		lens[i] = byte(n)
	}
	var codes huffman
	if !codes.build(lens[:19]) {
		return errInflate
	}
	lens = [320]byte{}
	for i := 0; i < nlit+ndist; {
		s, err := z.decode(&codes)
		if err != nil {
			return err
		}
		if s < 16 {
			lens[i] = byte(s)
			i++
			continue
		}
		var v byte
		extra, base := 2, 3
		switch s {
		case 16:
			if i == 0 {
				return errInflate
			}
			v = lens[i-1] //nolint:gosec // i is below nlit+ndist, at most 316
		case 17:
			extra = 3
		case 18:
			extra, base = 7, 11
		}
		n, err := z.bits(extra)
		if err != nil {
			return err
		}
		if n += base; i+n > nlit+ndist {
			return errInflate
		}
		for ; n > 0; n-- {
			lens[i] = v
			i++
		}
	}
	if lens[256] == 0 || !z.lit.build(lens[:nlit]) || !z.dist.build(lens[nlit:nlit+ndist]) {
		return errInflate
	}
	return nil
}

var (
	lenBase   = [29]int{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
	lenExtra  = [29]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	distBase  = [30]int{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
	distExtra = [30]int{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
)

// symbol reads a literal, a copy or the end of the block.
func (z *inflater) symbol(limit int) error {
	s, err := z.decode(&z.lit)
	if err != nil {
		return err
	}
	switch {
	case s < 256:
		if len(z.win) >= limit {
			return errBomb
		}
		z.win = append(z.win, byte(s))
		return nil
	case s == 256:
		z.block = blockNone
		return nil
	case s-257 >= len(lenBase):
		return errInflate
	}
	n, err := z.bits(lenExtra[s-257])
	if err != nil {
		return err
	}
	n += lenBase[s-257]
	d, err := z.decode(&z.dist)
	if err != nil {
		return err
	}
	if d >= len(distBase) {
		return errInflate
	}
	back, err := z.bits(distExtra[d])
	if err != nil {
		return err
	}
	back += distBase[d]
	if back > len(z.win) {
		return errInflate
	}
	if len(z.win)+n > limit {
		return errBomb
	}
	for range n { // the copy may overlap itself
		z.win = append(z.win, z.win[len(z.win)-back])
	}
	return nil
}

// huffman is a canonical code: how many codes there are of each length, and their symbols in order.
type huffman struct {
	count  [16]uint16
	symbol [288]uint16
}

// build makes the code for the given lengths. An incomplete one is refused unless it has one code or none.
func (h *huffman) build(lens []byte) bool {
	*h = huffman{}
	for _, n := range lens {
		h.count[n]++
	}
	used := len(lens) - int(h.count[0])
	h.count[0] = 0
	left := 1
	var next [16]uint16
	for n := 1; n < 16; n++ {
		left = left<<1 - int(h.count[n])
		if left < 0 {
			return false
		}
		next[n] = next[n-1] + h.count[n-1]
	}
	for s, n := range lens {
		if n > 0 {
			h.symbol[next[n]] = uint16(s)
			next[n]++
		}
	}
	return left == 0 || used <= 1
}

func (z *inflater) decode(h *huffman) (int, error) {
	code, first, index := 0, 0, 0
	for n := 1; n < 16; n++ {
		if z.bit >= 8*len(z.in) {
			return 0, errMore
		}
		code |= int(z.in[z.bit/8] >> (z.bit % 8) & 1)
		z.bit++
		c := int(h.count[n])
		if code-first < c {
			return int(h.symbol[index+code-first]), nil
		}
		index += c
		first = (first + c) << 1
		code <<= 1
	}
	return 0, errInflate
}

var fixedLit, fixedDist = func() (lit, dist huffman) {
	var l [288]byte
	for i := range l {
		switch {
		case i < 144:
			l[i] = 8
		case i < 256:
			l[i] = 9
		case i < 280:
			l[i] = 7
		default:
			l[i] = 8
		}
	}
	lit.build(l[:])
	var d [32]byte
	for i := range d {
		d[i] = 5
	}
	dist.build(d[:])
	return
}()

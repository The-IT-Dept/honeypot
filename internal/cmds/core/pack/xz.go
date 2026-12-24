package pack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"hash/crc64"
)

const (
	xzMagic = "\xfd7zXZ\x00"
	xzEnd   = "YZ"
)

var ecma = crc64.MakeTable(crc64.ECMA)

func sum32(b []byte) []byte { return binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(b)) }

func pad(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// XZ packs data as "xz -6" does: one stream of one block with a CRC64. It returns nil when ctx ends first.
func XZ(ctx context.Context, data []byte) []byte {
	flags := []byte{0, 4}
	out := append(append([]byte(xzMagic), flags...), sum32(flags)...)
	index := []byte{0}
	if len(data) > 0 {
		block := []byte{2, 0, 0x21, 1, 22, 0, 0, 0} // LZMA2 with an 8 MiB dictionary
		block = append(block, sum32(block)...)
		body := lzma2(ctx, data)
		if body == nil {
			return nil
		}
		n := len(block) + len(body) + 8
		out = append(append(out, block...), pad(body)...)
		out = binary.LittleEndian.AppendUint64(out, crc64.Checksum(data, ecma))
		index = binary.AppendUvarint(append(index, 1), uint64(n))
		index = binary.AppendUvarint(index, uint64(len(data)))
	} else {
		index = append(index, 0)
	}
	index = pad(index)
	index = append(index, sum32(index)...)
	foot := append(binary.LittleEndian.AppendUint32(nil, uint32(len(index)/4-1)), flags...)
	out = append(out, index...)
	out = append(append(out, sum32(foot)...), foot...)
	return append(out, xzEnd...)
}

// ErrFormat is data that is not xz or lzma at all.
var ErrFormat = errors.New("File format not recognized") //nolint:staticcheck // xz's own words

var errOptions = errors.New("Unsupported options") //nolint:staticcheck // xz's own words

// UnXZ unpacks .xz and .lzma data into at most limit bytes. With an error it returns what came before it.
func UnXZ(ctx context.Context, b []byte, limit int) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte(xzMagic)) {
		return unLZMA(b, limit)
	}
	var out []byte
	for len(b) > 0 {
		if !bytes.HasPrefix(b, []byte(xzMagic)) {
			return out, errData
		}
		var err error
		if out, b, err = stream(ctx, b, out, limit); err != nil {
			return out, err
		}
		for len(b) >= 4 && binary.LittleEndian.Uint32(b) == 0 { // padding between streams
			b = b[4:]
		}
	}
	return out, nil
}

// stream unpacks one stream and returns what follows it.
func stream(ctx context.Context, b, out []byte, limit int) ([]byte, []byte, error) {
	if len(b) < 12 {
		return out, nil, ErrShort
	}
	if !bytes.Equal(sum32(b[6:8]), b[8:12]) {
		return out, nil, errData
	}
	check := b[7] & 15
	size := map[byte]int{0: 0, 1: 4, 4: 8, 10: 32}
	n, ok := size[check]
	if !ok || b[6] != 0 {
		return out, nil, errOptions
	}
	b = b[12:]
	for {
		if ctx.Err() != nil {
			return out, nil, ctx.Err()
		}
		if len(b) < 8 {
			return out, nil, ErrShort
		}
		if b[0] == 0 {
			break
		}
		from := len(out)
		used, more, err := block(b, out, limit)
		if out = more; err != nil {
			return out, nil, err
		}
		for used%4 != 0 {
			used++
		}
		if len(b) < used+n {
			return out, nil, ErrShort
		}
		var sum []byte
		switch check {
		case 1:
			sum = sum32(out[from:])
		case 4:
			sum = binary.LittleEndian.AppendUint64(nil, crc64.Checksum(out[from:], ecma))
		case 10:
			var h = sha256.New()
			_, _ = h.Write(out[from:])
			sum = h.Sum(nil)
		}
		if !bytes.Equal(sum, b[used:used+n]) {
			return out, nil, errData
		}
		b = b[used+n:]
	}
	// The index: how many blocks, two numbers for each, padding and a checksum.
	i := 1
	number := func() uint64 {
		v, n := binary.Uvarint(b[min(i, len(b)):])
		if n <= 0 {
			i = len(b) + 1
			return 0
		}
		i += n
		return v
	}
	for k := 2 * min(number(), uint64(len(b))); k > 0 && i <= len(b); k-- {
		number()
	}
	i = (i + 3) &^ 3
	if len(b) < i+16 {
		return out, nil, ErrShort
	}
	if !bytes.Equal(sum32(b[:i]), b[i:i+4]) || string(b[i+14:i+16]) != xzEnd {
		return out, nil, errData
	}
	return out, b[i+16:], nil
}

// block unpacks a block without its check, returning how much of b it was.
func block(b, out []byte, limit int) (int, []byte, error) {
	size := (int(b[0]) + 1) * 4
	if len(b) < size {
		return 0, out, ErrShort
	}
	head := b[:size-4]
	if !bytes.Equal(sum32(head), b[size-4:size]) {
		return 0, out, errData
	}
	flags := head[1]
	head = head[2:]
	number := func() uint64 {
		v, n := binary.Uvarint(head)
		if n <= 0 {
			head = nil
			return 1 << 62
		}
		head = head[n:]
		return v
	}
	for _, f := range []byte{0x40, 0x80} {
		if flags&f != 0 {
			number()
		}
	}
	x86, delta := false, 0
	for i := range int(flags&3) + 1 {
		id, n := number(), number()
		if n > uint64(len(head)) {
			return 0, out, errData
		}
		props := head[:n]
		head = head[n:]
		last := i == int(flags&3)
		switch {
		case id == 0x21 && n == 1 && last:
		case id == 4 && !last:
			x86 = true
		case id == 3 && n == 1 && !last:
			delta = int(props[0]) + 1
		default:
			return 0, out, errOptions
		}
	}
	from := len(out)
	used, out, err := unLZMA2(b[size:], out, limit)
	if delta > 0 {
		for i := from + delta; i < len(out); i++ {
			out[i] += out[i-delta]
		}
	}
	if x86 {
		unx86(out[from:])
	}
	return size + used, out, err
}

func unLZMA2(b, out []byte, limit int) (int, []byte, error) {
	d := &decoder{out: out, from: len(out), limit: limit}
	var m *model
	i := 0
	for {
		if i >= len(b) {
			return i, d.out, ErrShort
		}
		c := b[i]
		switch {
		case c == 0:
			return i + 1, d.out, nil
		case c > 2 && c < 0x80 || c == 2 && len(d.out) == d.from:
			return i, d.out, errData
		case i+6 > len(b):
			return i, d.out, ErrShort
		}
		if c == 1 || c >= 0xe0 {
			d.from = len(d.out)
		}
		n := int(b[i+1])<<8 + int(b[i+2]) + 1
		if c <= 2 {
			i += 3
			if i+n > len(b) {
				return i, d.out, ErrShort
			}
			if len(d.out)+n > limit {
				return i, d.out, ErrTooMuch
			}
			d.out = append(d.out, b[i:i+n]...)
			i += n
			continue
		}
		n += int(c&31) << 16
		packed := int(b[i+3])<<8 + int(b[i+4]) + 1
		i += 5
		if c >= 0xc0 {
			var ok bool
			if m, ok = parameters(b[i]); !ok || m.lc+m.lp > 4 {
				return i, d.out, errData
			}
			i++
		} else if m == nil {
			return i, d.out, errData
		} else if c >= 0xa0 {
			m.reset()
		}
		if i+packed > len(b) {
			return i, d.out, ErrShort
		}
		d.in = b[i : i+packed]
		d.start()
		if err := d.run(m, len(d.out)+n); err != nil {
			if errors.Is(err, ErrShort) {
				err = errData
			}
			return i, d.out, err
		}
		i += packed
	}
}

func parameters(p byte) (*model, bool) {
	if p >= 9*5*5 {
		return nil, false
	}
	return newModel(uint(p%9), uint(p/9%5), uint(p/45)), true
}

// unLZMA unpacks the older .lzma format: the parameters, the dictionary's size and the data's, then the data.
func unLZMA(b []byte, limit int) ([]byte, error) {
	if len(b) < 14 || b[0] >= 9*5*5 || b[13] != 0 {
		return nil, ErrFormat
	}
	n := binary.LittleEndian.Uint64(b[5:])
	if n != 1<<64-1 && n > 1<<38 {
		return nil, ErrFormat
	}
	m, _ := parameters(b[0])
	d := &decoder{in: b[13:], limit: limit}
	d.start()
	end := -1
	if n <= 1<<38 {
		end = int(n)
	}
	err := d.run(m, end)
	return d.out, err
}

// unx86 undoes the filter that turns the targets of calls and jumps into absolute addresses.
func unx86(b []byte) {
	top := func(c byte) bool { return c == 0 || c == 0xff }
	mask, last := uint32(0), -5
	for i := 0; i+5 <= len(b); {
		if b[i]&0xfe != 0xe8 {
			i++
			continue
		}
		if gap := i - last; gap > 5 {
			mask = 0
		} else {
			for range gap {
				mask = mask & 0x77 << 1
			}
		}
		last = i
		if !top(b[i+4]) || mask>>1 > 4 || mask>>1 == 3 {
			if mask |= 1; top(b[i+4]) {
				mask |= 0x10
			}
			i++
			continue
		}
		src := binary.LittleEndian.Uint32(b[i+1:])
		at := uint32(i + 5)
		dst := src - at
		for mask != 0 {
			k := [5]uint{0, 1, 2, 2, 3}[mask>>1] * 8
			if !top(byte(dst >> (24 - k))) {
				break
			}
			src = dst ^ (1<<(32-k) - 1)
			dst = src - at
		}
		dst = dst&0x1ffffff | -(dst >> 24 & 1 << 24)
		binary.LittleEndian.PutUint32(b[i+1:], dst)
		mask = 0
		i += 5
	}
}

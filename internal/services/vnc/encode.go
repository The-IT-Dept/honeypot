package vnc

import (
	"encoding/binary"
	"errors"
	"io"
)

var be = binary.BigEndian

const (
	encRaw     = 0
	encHextile = 5
)

// format is how the client wants its pixels.
type format struct {
	bytes  int // for each: 1, 2 or 4
	big    bool
	mapped bool // pixels are places in the palette
	pixels [len(palette)][4]byte
}

var errFormat = errors.New("bad pixel format")

// parseFormat reads the 16 bytes of a pixel format and works out every colour in it.
func parseFormat(b []byte) (format, error) {
	f := format{bytes: int(b[0]) / 8, big: b[2] != 0, mapped: b[3] == 0}
	if b[0] != 8 && b[0] != 16 && b[0] != 32 {
		return f, errFormat
	}
	for i, c := range palette {
		v := uint32(i) //nolint:gosec // small
		if !f.mapped {
			v = 0
			for k := range 3 {
				most, shift := uint32(be.Uint16(b[4+2*k:])), b[10+k]
				if shift >= b[0] {
					return f, errFormat
				}
				v |= (uint32(c[k])*most + 127) / 255 << shift
			}
		}
		p := &f.pixels[i]
		switch {
		case f.bytes == 1:
			p[0] = byte(v)
		case f.bytes == 2 && f.big:
			be.PutUint16(p[:], uint16(v)) //nolint:gosec // the client's shifts decide what is lost
		case f.bytes == 2:
			binary.LittleEndian.PutUint16(p[:], uint16(v)) //nolint:gosec // likewise
		case f.big:
			be.PutUint32(p[:], v)
		default:
			binary.LittleEndian.PutUint32(p[:], v)
		}
	}
	return f, nil
}

// colourMap tells a client that asked for it which colour is where.
func colourMap() []byte {
	b := be.AppendUint16([]byte{1, 0, 0, 0}, uint16(len(palette)))
	for _, c := range palette {
		for _, v := range c {
			b = append(b, v, v)
		}
	}
	return b
}

// update sends rectangles of a picture, a strip of 16 rows at a time.
func update(w io.Writer, p *picture, f *format, encoding int32, rects []rect) error {
	head := be.AppendUint16([]byte{0, 0}, uint16(len(rects))) //nolint:gosec // a few
	if _, err := w.Write(head); err != nil {
		return err
	}
	var strip [16][width]byte
	var b []byte
	for _, r := range rects {
		b = b[:0]
		for _, v := range []int{r.x, r.y, r.w, r.h} {
			b = be.AppendUint16(b, uint16(v)) //nolint:gosec // inside the screen
		}
		b = be.AppendUint32(b, uint32(encoding)) //nolint:gosec // one of two
		for y := r.y; y < r.y+r.h; y += 16 {
			h := min(16, r.y+r.h-y)
			for i := range h {
				p.draw(y+i, strip[i][:])
			}
			if encoding == encHextile {
				for x := r.x; x < r.x+r.w; x += 16 {
					b = tile(b, f, strip[:h], x, min(16, r.x+r.w-x))
				}
			} else {
				for i := range h {
					for _, c := range strip[i][r.x : r.x+r.w] {
						b = append(b, f.pixels[c][:f.bytes]...)
					}
				}
			}
			if _, err := w.Write(b); err != nil {
				return err
			}
			b = b[:0]
		}
	}
	return nil
}

// tile adds one of Hextile's: a background and runs of other colours on it, or every pixel if that is shorter.
func tile(b []byte, f *format, strip [][width]byte, x, w int) []byte {
	back := strip[0][x]
	var seen [len(palette)]int
	kinds := 0
	for i := range strip {
		for _, c := range strip[i][x : x+w] {
			if seen[c]++; seen[c] == 1 {
				kinds++
			}
		}
	}
	for c, n := range seen {
		if n > seen[back] {
			back = byte(c) //nolint:gosec // a palette is small
		}
	}
	if kinds == 1 {
		return append(append(b, 2), f.pixels[back][:f.bytes]...)
	}
	start := len(b)
	most := 1 + len(strip)*w*f.bytes
	b = append(append(b, 2|8|16), f.pixels[back][:f.bytes]...)
	count := len(b)
	b = append(b, 0)
	n := 0
	for y := range strip {
		row := strip[y][x : x+w]
		for i := 0; i < w; {
			c := row[i]
			from := i
			for i < w && row[i] == c {
				i++
			}
			if c == back {
				continue
			}
			n++
			b = append(append(b, f.pixels[c][:f.bytes]...), byte(from<<4|y), byte((i-from-1)<<4)) //nolint:gosec // both below 16
		}
	}
	if n > 255 || len(b)-start > most {
		b = append(b[:start], 1)
		for y := range strip {
			for _, c := range strip[y][x : x+w] {
				b = append(b, f.pixels[c][:f.bytes]...)
			}
		}
		return b
	}
	b[count] = byte(n)
	return b
}

package git

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // git's checksums
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// maxPacked is how many objects of a pack are read.
const maxPacked = 50000

var kinds = []string{"", "commit", "tree", "blob", "tag"}

var errPack = errors.New("bad pack")

// Reach lists all the objects that the commits in from need and those in not do not.
func (r Repo) Reach(from, not []string) (l []string) {
	seen := map[string]bool{}
	for _, c := range r.Walk(not, nil) {
		for _, x := range r.Below(c.Tree) {
			seen[x] = true
		}
		if len(seen) > maxPacked {
			break
		}
	}
	for _, c := range r.Walk(from, not) {
		for _, x := range append([]string{c.ID}, r.Below(c.Tree)...) {
			if !seen[x] && len(l) < maxPacked {
				seen[x] = true
				l = append(l, x)
			}
		}
	}
	return l
}

// Below lists a tree and all that is in it.
func (r Repo) Below(tree string) (l []string) {
	seen := map[string]bool{}
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		if seen[id] || depth > maxDepth || len(seen) > maxPacked {
			return
		}
		seen[id], l = true, append(l, id)
		in, _ := r.Tree(id)
		for _, e := range in {
			switch {
			case e.Mode == Dir:
				walk(e.ID, depth+1)
			case e.Mode != "160000" && !seen[e.ID]: // a submodule is somewhere else
				seen[e.ID], l = true, append(l, e.ID)
			}
		}
	}
	walk(tree, 0)
	return l
}

// maxBundle is about how large a pack gets.
const maxBundle = 12 << 20

// Bundle is a pack with the objects of those names, each of them whole.
func (r Repo) Bundle(ids []string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("PACK")
	b.Write(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 2), uint32(len(ids))))
	for _, id := range ids {
		kind, data, err := r.Object(id)
		if err != nil {
			return nil, err
		}
		was := b.Len()
		if was > maxBundle {
			return nil, errPack
		}
		n := len(data)
		c := byte(max(0, slices.Index(kinds, kind)))<<4 | byte(n&15)
		for n >>= 4; n > 0; n >>= 7 {
			b.WriteByte(c | 0x80)
			c = byte(n & 0x7f)
		}
		b.WriteByte(c)
		z := zlib.NewWriter(&b)
		_, _ = z.Write(data)
		_ = z.Close()
		r.room(-len(data))
		if !r.room(b.Len() - was) {
			return nil, errPack
		}
	}
	sum := sha1.Sum(b.Bytes()) //nolint:gosec // as above
	b.Write(sum[:])
	return b.Bytes(), nil
}

// Unbundle stores the objects of a pack, which may hold most bytes in all, and says how many there were.
func (r Repo) Unbundle(p []byte, most int) (int, error) {
	if len(p) < 32 || string(p[:4]) != "PACK" {
		return 0, errPack
	}
	n := binary.BigEndian.Uint32(p[8:])
	if n > maxPacked {
		return 0, errPack
	}
	at := map[int]string{} // where the objects begin
	in := bytes.NewReader(p[:len(p)-20])
	_, _ = in.Seek(12, io.SeekStart)
	for range n {
		start := len(p) - 20 - in.Len()
		c, err := in.ReadByte()
		if err != nil {
			return 0, errPack
		}
		kind, size, base := int(c>>4&7), int(c&15), ""
		for s := 4; c&0x80 != 0; s += 7 {
			if c, err = in.ReadByte(); err != nil || s > 32 {
				return 0, errPack
			}
			size |= int(c&0x7f) << s
		}
		switch kind {
		case 6: // a change of one that came before
			off := 0
			for i := 0; ; i++ {
				if c, err = in.ReadByte(); err != nil || i > 5 {
					return 0, errPack
				}
				if off = off<<7 | int(c&0x7f); c&0x80 == 0 {
					break
				}
				off++
			}
			base = at[start-off]
		case 7: // of one that is known by its name
			var id [20]byte
			if _, err = io.ReadFull(in, id[:]); err != nil {
				return 0, errPack
			}
			base = hex.EncodeToString(id[:])
		}
		if most -= size + 64; size > maxObject || most < 0 || !r.room(size) {
			return 0, errPack
		}
		data := make([]byte, size)
		z, err := zlib.NewReader(in)
		if err != nil {
			return 0, errPack
		}
		if _, err = io.ReadFull(z, data); err != nil {
			return 0, errPack
		}
		if k, err := z.Read(make([]byte, 1)); k != 0 || !errors.Is(err, io.EOF) {
			return 0, errPack
		}
		var name string
		if kind == 6 || kind == 7 {
			k, old, err := r.Object(base)
			if err != nil {
				return 0, errPack
			}
			made, err := apply(old, data, most, r.room)
			r.room(-len(old))
			if err != nil {
				return 0, err
			}
			most -= len(made)
			name, err = r.Put(k, made)
			r.room(-len(made))
			if err != nil {
				return 0, err
			}
		} else if kind < 1 || kind > 4 {
			return 0, errPack
		} else if name, err = r.Put(kinds[kind], data); err != nil {
			return 0, err
		}
		r.room(-size)
		at[start] = name
	}
	return int(n), nil
}

// apply makes the content that a delta makes of another.
func apply(old, d []byte, most int, room func(int) bool) ([]byte, error) {
	from, n := binary.Uvarint(d)
	if n <= 0 || from != uint64(len(old)) {
		return nil, errPack
	}
	d = d[n:]
	size, n := binary.Uvarint(d)
	if n <= 0 || size > maxObject || int(size) > most || !room(int(size)) {
		return nil, errPack
	}
	d = d[n:]
	out := make([]byte, 0, size)
	for len(d) > 0 {
		c := d[0]
		d = d[1:]
		if c&0x80 == 0 { // so many new bytes
			if c == 0 || int(c) > len(d) || len(out)+int(c) > int(size) {
				return nil, errPack
			}
			out, d = append(out, d[:c]...), d[c:]
			continue
		}
		var v [7]int
		for i := range v {
			if c>>i&1 != 0 {
				if len(d) == 0 {
					return nil, errPack
				}
				v[i], d = int(d[0]), d[1:]
			}
		}
		off, count := v[0]|v[1]<<8|v[2]<<16|v[3]<<24, v[4]|v[5]<<8|v[6]<<16
		if count == 0 {
			count = 0x10000
		}
		if off+count > len(old) || len(out)+count > int(size) {
			return nil, errPack
		}
		out = append(out, old[off:off+count]...)
	}
	if len(out) != int(size) {
		return nil, errPack
	}
	return out, nil
}

// Line is s as one packet of git's protocol; Flush ends a list of them.
func Line(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// Flush is the packet without content.
const Flush = "0000"

// Packets takes the packets off the front of b up to the next flush, and gives the rest. A list of them never holds more
// than b does.
func Packets(b []byte) (l []string, rest []byte, ok bool) {
	for len(b) >= 4 {
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		switch {
		case err != nil || int(n) > len(b) || n > 0 && n < 4:
			return l, b, false
		case n == 0:
			return l, b[4:], true
		}
		l = append(l, strings.TrimSuffix(string(b[4:n]), "\n"))
		b = b[n:]
	}
	return l, b, len(b) == 0
}

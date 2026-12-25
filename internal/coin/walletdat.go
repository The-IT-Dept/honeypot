package coin

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// The checksum at the end of an output descriptor (BIP 380).
const (
	descIn  = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
	descOut = digits32
)

// Described adds the checksum to a descriptor.
func Described(s string) string {
	c := uint64(1)
	step := func(v int) {
		top := c >> 35
		c = c&0x7ffffffff<<5 ^ uint64(v) //nolint:gosec // below 32
		for i, k := range [5]uint64{0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd} {
			if top>>i&1 == 1 {
				c ^= k
			}
		}
	}
	class, n := 0, 0
	for i := range len(s) {
		p := strings.IndexByte(descIn, s[i])
		if p < 0 {
			return s
		}
		step(p & 31)
		if class, n = class*3+p>>5, n+1; n == 3 {
			step(class)
			class, n = 0, 0
		}
	}
	if n > 0 {
		step(class)
	}
	for range 8 {
		step(0)
	}
	c ^= 1
	out := make([]byte, 8)
	for i := range out {
		out[i] = descOut[c>>(5*(7-i))&31]
	}
	return s + "#" + string(out)
}

// Descriptor is one of the eight that a wallet of Bitcoin Core has: a kind of address, for receiving or for change.
type Descriptor struct {
	Text     string // with its checksum, and with the public half of the key
	Secret   string // the same with the private half
	Internal bool
	kind     byte
}

// Descriptors are those of the wallet that grows from root, in the order in which the program makes them.
func Descriptors(root Branch) (l []Descriptor) {
	for _, change := range []int{0, 1} {
		for i, f := range []string{"pkh(%s/44h/0h/0h/%d/*)", "sh(wpkh(%s/49h/0h/0h/%d/*))", "wpkh(%s/84h/0h/0h/%d/*)", "tr(%s/86h/0h/0h/%d/*)"} {
			l = append(l, Descriptor{Text: Described(fmt.Sprintf(f, root.Public(), change)), Secret: Described(fmt.Sprintf(f, root.Private(), change)), Internal: change == 1, kind: byte(i)}) //nolint:gosec // below 4
		}
	}
	return l
}

func le32(b []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(b, v) }
func le64(b []byte, v uint64) []byte { return binary.LittleEndian.AppendUint64(b, v) }

func text(b []byte, s string) []byte {
	if len(s) < 0xfd {
		return append(append(b, byte(len(s))), s...)
	}
	return append(binary.LittleEndian.AppendUint16(append(b, 0xfd), uint16(len(s))), s...) //nolint:gosec // short
}

// der is a private key as OpenSSL wrote it, which the wallet's file still has it as.
func (k Key) der() []byte {
	hx := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	return slices.Concat(hx("3081d30201010420"), k.Bytes(), hx("a08185308182020101302c06072a8648ce3d0101022100"), prime.Bytes(), hx("300604010004010704210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798022100"), order.Bytes(), hx("020101a124032200"), k.Compressed())
}

// WalletDat is the file of a wallet of Bitcoin Core: a database of SQLite with the descriptors and their key. version
// is the program's (320100), and labels are the names of its addresses.
func WalletDat(root Branch, version uint32, born uint64, labels [][2]string) []byte {
	var rows [][2][]byte
	put := func(k, v []byte) { rows = append(rows, [2][]byte{k, v}) }
	put(text(nil, "version"), le32(nil, version))
	put(text(nil, "minversion"), le32(nil, 169900))
	put(text(nil, "flags"), le64(nil, 1<<34|1<<2))
	pub, private := string(root.Compressed()), string(root.der())
	for _, d := range Descriptors(root) {
		body, _, _ := strings.Cut(d.Text, "#")
		id := sha256.Sum256([]byte(Described(strings.ReplaceAll(body, "h/", "'/")))) // as it was before it wrote an h
		put(append(text(nil, "walletdescriptor"), id[:]...), le32(le32(le32(le64(text(nil, d.Text), born), 0), 0), 0))
		put(text(append(text(nil, "walletdescriptorkey"), id[:]...), pub), append(text(nil, private), twice([]byte(pub+private))...))
		name := "activeexternalspk"
		if d.Internal {
			name = "activeinternalspk"
		}
		put(append(text(nil, name), d.kind), id[:])
	}
	for _, l := range labels {
		put(text(text(nil, "purpose"), l[0]), text(nil, "receive"))
		put(text(text(nil, "name"), l[0]), text(nil, l[1]))
	}
	return sqlite(rows)
}

func varint(b []byte, n int) []byte {
	var t [9]byte
	i := len(t) - 1
	for t[i] = byte(n & 127); n > 127; {
		n >>= 7
		i--
		t[i] = byte(n&127 | 128)
	}
	return append(b, t[i:]...)
}

const page = 4096

// record is a row, or a key of an index, of blobs, numbers and texts.
func record(v ...any) []byte {
	var kinds, body []byte
	for _, x := range v {
		switch x := x.(type) {
		case []byte:
			kinds, body = varint(kinds, 12+2*len(x)), append(body, x...)
		case string:
			kinds, body = varint(kinds, 13+2*len(x)), append(body, x...)
		case int:
			kinds, body = append(kinds, 2), binary.BigEndian.AppendUint16(body, uint16(x)) //nolint:gosec // a page or a row, of which there are few
		case nil:
			kinds = append(kinds, 0)
		}
	}
	return slices.Concat(varint(nil, len(kinds)+1), kinds, body)
}

// leaf is a page of a tree with its cells; head is how far into the page it begins.
func leaf(kind byte, cells [][]byte, head int, last uint32) []byte {
	p := make([]byte, page)
	end := page
	at := head + 8
	if last > 0 {
		at += 4
		binary.BigEndian.PutUint32(p[head+8:], last)
	}
	for _, c := range cells {
		end -= len(c)
		copy(p[end:], c)
		binary.BigEndian.PutUint16(p[at:], uint16(end)) //nolint:gosec // within a page
		at += 2
	}
	p[head] = kind
	binary.BigEndian.PutUint16(p[head+3:], uint16(len(cells))) //nolint:gosec // few
	binary.BigEndian.PutUint16(p[head+5:], uint16(end))        //nolint:gosec // within a page
	return p
}

// sqlite is a database with the one table that Bitcoin Core makes. The rows must fit an index of one page.
func sqlite(rows [][2][]byte) []byte {
	var leaves, index [][]byte
	var cells, tops [][]byte
	size, n := 0, 0
	flush := func() {
		leaves = append(leaves, leaf(13, cells, 0, 0))
		tops = append(tops, varint(nil, n))
		cells, size = nil, 0
	}
	type entry struct {
		k []byte
		n int
	}
	var keys []entry
	for i, r := range rows {
		b := record(r[0], r[1])
		c := append(varint(varint(nil, len(b)), i+1), b...)
		if size += len(c) + 2; size > page-8 {
			flush()
			size = len(c) + 2
		}
		cells, n = append(cells, c), i+1
		keys = append(keys, entry{r[0], i + 1})
	}
	flush()
	slices.SortFunc(keys, func(a, b entry) int { return bytes.Compare(a.k, b.k) })
	for _, k := range keys {
		b := record(k.k, k.n)
		index = append(index, append(varint(nil, len(b)), b...))
	}
	const table, first = 2, 4 // the pages: what there is, the table, its index, and the leaves of the table
	var up [][]byte
	for i := range len(leaves) - 1 {
		up = append(up, append(binary.BigEndian.AppendUint32(nil, uint32(first+i)), tops[i]...)) //nolint:gosec // few
	}
	const sql = "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)"
	var what [][]byte
	for i, b := range [][]byte{record("table", "main", "main", table, sql), record("index", "sqlite_autoindex_main_1", "main", table+1, nil)} {
		what = append(what, append(varint(varint(nil, len(b)), i+1), b...))
	}
	p1 := leaf(13, what, 100, 0)
	h := append([]byte("SQLite format 3\x00"), page>>8, 0, 1, 1, 0, 64, 32, 32)
	for _, v := range []uint32{7, uint32(3 + len(leaves)), 0, 0, 1, 4, 0, 0, 1, 0, 0, 0xf9beb4d9, 0, 0, 0, 0, 0, 7, 3046001} { //nolint:gosec // few
		h = binary.BigEndian.AppendUint32(h, v)
	}
	copy(p1, h)
	out := append(p1, leaf(5, up, 0, uint32(first+len(leaves)-1))...) //nolint:gosec // few
	out = append(out, leaf(10, index, 0, 0)...)
	for _, l := range leaves {
		out = append(out, l...)
	}
	return out
}

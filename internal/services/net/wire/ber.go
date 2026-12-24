package wire

import (
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// ErrBER means bytes that are not valid BER, or not a kind of it we read.
var ErrBER = errors.New("wire: bad BER")

// TLV reads one BER element: LDAP and SNMP are made of them. Tags of more than one byte and indefinite lengths are refused.
func TLV(b []byte) (tag byte, val, rest []byte, err error) {
	if len(b) < 2 || b[0]&0x1f == 0x1f {
		return 0, nil, nil, ErrBER
	}
	tag, n, b := b[0], int(b[1]), b[2:]
	if n >= 0x80 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(b) < k {
			return 0, nil, nil, ErrBER
		}
		n = 0
		for _, c := range b[:k] {
			n = n<<8 | int(c)
		}
		b = b[k:]
	}
	if n > len(b) {
		return 0, nil, nil, ErrBER
	}
	return tag, b[:n], b[n:], nil
}

// Seq reads the elements of a constructed value, at most limit of them, as tag and value pairs.
func Seq(b []byte, limit int) (out []Element, err error) {
	for len(b) > 0 {
		if len(out) == limit {
			return out, ErrTooBig
		}
		var e Element
		if e.Tag, e.Val, b, err = TLV(b); err != nil {
			return out, err
		}
		out = append(out, e)
	}
	return out, nil
}

// Element is one BER element.
type Element struct {
	Tag byte
	Val []byte
}

// BER builds an element from the parts of its value.
func BER(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := []byte{tag}
	switch {
	case n < 0x80:
		b = append(b, byte(n))
	case n < 0x100:
		b = append(b, 0x81, byte(n))
	case n < 0x10000:
		b = append(b, 0x82, byte(n>>8), byte(n))
	default:
		b = binary.BigEndian.AppendUint32(append(b, 0x84), uint32(n))
	}
	b = slices.Grow(b, n)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// BERInt is a signed whole number in as few bytes as it needs, under any tag.
func BERInt(tag byte, n int64) []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(n))
	for len(b) > 1 && (b[0] == 0 && b[1] < 0x80 || b[0] == 0xff && b[1] >= 0x80) {
		b = b[1:]
	}
	return BER(tag, b)
}

// Int reads a whole number of up to eight bytes.
func (e Element) Int() int64 {
	if len(e.Val) == 0 || len(e.Val) > 8 {
		return 0
	}
	n := int64(int8(e.Val[0]))
	for _, c := range e.Val[1:] {
		n = n<<8 | int64(c)
	}
	return n
}

// OID encodes a dotted object identifier. It panics on one that is not: they are all constants.
func OID(s string) []byte {
	var n []uint64
	for f := range strings.SplitSeq(s, ".") {
		v, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			panic(err)
		}
		n = append(n, v)
	}
	b := []byte{byte(n[0]*40 + n[1])}
	for _, v := range n[2:] {
		part := []byte{byte(v & 0x7f)}
		for v >>= 7; v > 0; v >>= 7 {
			part = append(part, byte(v&0x7f)|0x80)
		}
		slices.Reverse(part)
		b = append(b, part...)
	}
	return b
}

// OIDString writes an encoded object identifier with dots.
func OIDString(b []byte) string {
	if len(b) == 0 || len(b) > 256 {
		return ""
	}
	out := []byte(strconv.Itoa(int(min(b[0]/40, 2))))
	first := int(b[0]) - int(min(b[0]/40, 2))*40
	out = strconv.AppendInt(append(out, '.'), int64(first), 10)
	var v uint64
	for _, c := range b[1:] {
		v = v<<7 | uint64(c&0x7f)
		if c < 0x80 {
			out = strconv.AppendUint(append(out, '.'), v, 10)
			v = 0
		}
	}
	return string(out)
}

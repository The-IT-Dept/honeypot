package redis

import (
	"encoding/binary"
	"hash/crc64"
	"math"
	"strconv"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

var jones = crc64.MakeTable(0x95ac9329ac4bc9b5)

// crc is Redis's checksum. The library inverts the value before and after, which Redis does not.
func crc(v uint64, b []byte) uint64 { return ^crc64.Update(^v, jones, b) }

// rdb is a file or a payload in Redis's own format.
type rdb struct{ b []byte }

func (r *rdb) length(n int) {
	switch {
	case n < 1<<6:
		r.b = append(r.b, byte(n))
	case n < 1<<14:
		r.b = append(r.b, 0x40|byte(n>>8), byte(n))
	default:
		r.b = binary.BigEndian.AppendUint32(append(r.b, 0x80), uint32(n))
	}
}

// str writes a string. Small numbers are packed. Long strings would be too, but attackers use SAVE to write a file of
// their choosing with text of theirs in it, and that has to be there for cron or sshd to find.
func (r *rdb) str(s string) {
	if n, err := strconv.ParseInt(s, 10, 32); err == nil && strconv.FormatInt(n, 10) == s {
		switch {
		case n == int64(int8(n)):
			r.b = append(r.b, 0xc0, byte(n))
		case n == int64(int16(n)):
			r.b = binary.LittleEndian.AppendUint16(append(r.b, 0xc1), uint16(n))
		default:
			r.b = binary.LittleEndian.AppendUint32(append(r.b, 0xc2), uint32(n))
		}
		return
	}
	r.length(len(s))
	r.b = append(r.b, s...)
}

var kinds = map[string]byte{"string": 0, "list": 1, "set": 2, "hash": 4, "zset": 5}

func (r *rdb) value(v *value) {
	switch v.kind {
	case "string":
		r.str(v.s)
		return
	case "hash", "zset":
		r.length(len(v.l) / 2)
	default:
		r.length(len(v.l))
	}
	for i, s := range v.l {
		if f, _ := float(s); v.kind == "zset" && i%2 == 1 {
			r.b = binary.LittleEndian.AppendUint64(r.b, math.Float64bits(f))
			continue
		}
		r.str(s)
	}
}

// dump is the database as a file, or as a replica gets it. Streams are left out.
func (s *store) dump(seed identity.Seed, replica string, now time.Time) []byte {
	r := &rdb{[]byte("REDIS0010")}
	aux := [][2]string{{"redis-ver", version}, {"redis-bits", "64"}, {"ctime", strconv.FormatInt(now.Unix(), 10)}, {"used-mem", strconv.Itoa(s.used(seed))}}
	if replica != "" {
		aux = append(aux, [2]string{"repl-stream-db", "0"}, [2]string{"repl-id", replica}, [2]string{"repl-offset", "0"})
	}
	for _, a := range append(aux, [2]string{"aof-base", "0"}) {
		r.b = append(r.b, 0xfa)
		r.str(a[0])
		r.str(a[1])
	}
	for db := range s.db {
		keys := s.keys(db)
		if len(keys) == 0 {
			continue
		}
		timed := 0
		for _, k := range keys {
			if !s.db[db][k].ttl.IsZero() {
				timed++
			}
		}
		r.b = append(r.b, 0xfe, byte(db), 0xfb)
		r.length(len(keys))
		r.length(timed)
		for _, k := range keys {
			v := s.db[db][k]
			kind, ok := kinds[v.kind]
			if !ok {
				continue
			}
			if !v.ttl.IsZero() {
				r.b = binary.LittleEndian.AppendUint64(append(r.b, 0xfc), uint64(v.ttl.UnixMilli()))
			}
			r.b = append(r.b, kind)
			r.str(k)
			r.value(v)
		}
	}
	r.b = append(r.b, 0xff)
	return binary.LittleEndian.AppendUint64(r.b, crc(0, r.b))
}

// payload is what DUMP gives.
func (v *value) payload() string {
	r := &rdb{[]byte{kinds[v.kind]}}
	r.value(v)
	r.b = append(r.b, 10, 0)
	return string(binary.LittleEndian.AppendUint64(r.b, crc(0, r.b)))
}

// parsePayload reads one. genuine says that it came out of a DUMP; v is nil for a form this cannot read.
func parsePayload(p string) (v *value, genuine bool) {
	b := []byte(p)
	if len(b) < 11 || b[len(b)-10] > 10 || b[len(b)-9] != 0 || crc(0, b[:len(b)-8]) != binary.LittleEndian.Uint64(b[len(b)-8:]) {
		return nil, false
	}
	kind, b := b[0], b[1:len(b)-10]
	ok := true
	length := func() (n int, packed bool) {
		if len(b) == 0 {
			ok = false
			return 0, false
		}
		c := b[0]
		b = b[1:]
		switch c >> 6 {
		case 0:
			return int(c), false
		case 1:
			if len(b) > 0 {
				n = int(c&0x3f)<<8 | int(b[0])
				b = b[1:]
				return n, false
			}
		case 2:
			if len(b) >= 4 && c == 0x80 {
				n = int(binary.BigEndian.Uint32(b))
				b = b[4:]
				return n, false
			}
		default:
			return int(c & 0x3f), true
		}
		ok = false
		return 0, false
	}
	str := func() string {
		n, packed := length()
		switch {
		case !ok:
			return ""
		case packed && n < 3 && len(b) >= 1<<n:
			var i int64
			switch n {
			case 0:
				i = int64(int8(b[0]))
			case 1:
				i = int64(int16(binary.LittleEndian.Uint16(b)))
			case 2:
				i = int64(int32(binary.LittleEndian.Uint32(b)))
			}
			b = b[1<<n:]
			return strconv.FormatInt(i, 10)
		case packed && n == 3:
			packedLen, _ := length()
			full, _ := length()
			if !ok || packedLen > len(b) || full > maxBulk {
				ok = false
				return ""
			}
			s, good := unpack(b[:packedLen], full)
			b, ok = b[packedLen:], good
			return s
		case packed || n > len(b):
			ok = false
			return ""
		}
		s := string(b[:n])
		b = b[n:]
		return s
	}
	v = &value{}
	for k, c := range kinds {
		if c == kind {
			v.kind = k
		}
	}
	if v.kind == "string" && kind == 0 {
		v.s = str()
	} else {
		n, _ := length()
		if v.kind == "" || !ok || n > len(b) {
			return nil, true
		}
		if v.kind == "hash" || v.kind == "zset" {
			n *= 2
		}
		for i := 0; i < n && ok; i++ {
			if v.kind != "zset" || i%2 == 0 {
				v.l = append(v.l, str())
				continue
			}
			if len(b) < 8 {
				ok = false
				break
			}
			v.l = append(v.l, num(math.Float64frombits(binary.LittleEndian.Uint64(b))))
			b = b[8:]
		}
	}
	if !ok || len(b) > 0 || !v.sound() {
		return nil, true
	}
	return v, true
}

// unpack undoes LZF.
func unpack(b []byte, n int) (string, bool) {
	out := make([]byte, 0, min(n, 64*len(b)))
	for len(b) > 0 {
		c := int(b[0])
		b = b[1:]
		if c < 32 {
			if c+1 > len(b) || len(out)+c+1 > n {
				return "", false
			}
			out = append(out, b[:c+1]...)
			b = b[c+1:]
			continue
		}
		l := c >> 5
		if l == 7 {
			if len(b) == 0 {
				return "", false
			}
			l += int(b[0])
			b = b[1:]
		}
		if len(b) == 0 {
			return "", false
		}
		at := len(out) - (c&31)<<8 - int(b[0]) - 1
		b = b[1:]
		if at < 0 || len(out)+l+2 > n {
			return "", false
		}
		for range l + 2 {
			out = append(out, out[at])
			at++
		}
	}
	return string(out), len(out) == n
}

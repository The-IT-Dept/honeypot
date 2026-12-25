package redis

import (
	"context"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/data/redis/lua"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

const (
	wrongType = "WRONGTYPE Operation against a key holding the wrong kind of value"
	full      = "OOM command not allowed when used memory > 'maxmemory'."
	notInt    = "ERR value is not an integer or out of range"
	notFloat  = "ERR value is not a valid float"
	syntax    = "ERR syntax error"
)

// float reads a number the way Redis does for scores: also inf, and never nan.
func float(s string) (float64, bool) {
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil && !math.IsNaN(f)
}

// num writes one.
func num(f float64) string { return lua.Format(f, 17) }

// whole reads an integer argument, or tells the client.
func (x *conn) whole(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil {
		x.o.fail(notInt)
	}
	return n, err == nil
}

// get returns a copy to change of a key of the kind, or an empty one. ok is false when it is something else, which the
// client has been told.
func (x *conn) get(k, kind string) (v *value, ok bool) {
	old := x.st.get(x.db, k)
	if strings.Contains(commands[x.last].flags, "readonly") {
		if old != nil {
			x.st.hits++
		} else {
			x.st.misses++
		}
	}
	switch {
	case old == nil:
		return &value{kind: kind}, true
	case old.kind != kind:
		x.o.fail(wrongType)
		return nil, false
	}
	c := *old
	c.l = slices.Clone(old.l)
	return &c, true
}

// put stores a key; one with nothing left in it goes. What is big is kept, however it ends.
func (x *conn) put(k string, v *value) bool {
	if v.kind != "string" && v.kind != "stream" && len(v.l) == 0 {
		x.st.del(x.db, k)
		return true
	}
	if !x.grown[k] {
		wire.Keep(x.d, x.c.Sess, v.s, "redis "+k)
	}
	for _, s := range v.l[max(0, len(v.l)-4):] {
		wire.Keep(x.d, x.c.Sess, s, "redis "+k)
	}
	if len(v.s) > maxBulk || len(v.l) > maxMembers || !x.st.put(x.db, k, v) {
		x.o.fail(full)
		return false
	}
	return true
}

// grow is put for a string that comes in pieces.
func (x *conn) grow(k string, v *value) bool {
	if len(x.grown) < 64 {
		x.grown[k] = true
	}
	return x.put(k, v)
}

func (x *conn) text(k, s string) bool {
	delete(x.grown, k)
	return x.put(k, &value{kind: "string", s: s})
}

func get(x *conn, _ context.Context, a []string) {
	if v, ok := x.get(a[1], "string"); ok {
		if x.st.get(x.db, a[1]) == nil {
			x.o.null()
			return
		}
		x.o.bulk(v.s)
	}
}

func set(x *conn, _ context.Context, a []string) {
	v := &value{kind: "string", s: a[2]}
	old := x.st.get(x.db, a[1])
	nx, xx := false, false
	for i := 3; i < len(a); i++ {
		switch o := strings.ToLower(a[i]); {
		case o == "nx" && !xx:
			nx = true
		case o == "xx" && !nx:
			xx = true
		case o == "keepttl":
			if old != nil {
				v.ttl = old.ttl
			}
		case (o == "ex" || o == "px") && i+1 < len(a):
			i++
			n, ok := x.whole(a[i])
			if !ok {
				return
			}
			if n <= 0 {
				x.o.fail("ERR invalid expire time in 'set' command")
				return
			}
			v.ttl = time.Now().Add(span(int64(n), map[string]time.Duration{"ex": time.Second, "px": time.Millisecond}[o]))
		default:
			x.o.fail(syntax)
			return
		}
	}
	if nx && old != nil || xx && old == nil {
		x.o.null()
		return
	}
	delete(x.grown, a[1])
	if x.put(a[1], v) {
		wire.Ransom(x.c.Sess, a[1], v.s)
		x.o.ok()
	}
}

// span is n units, short of overflowing.
func span(n int64, unit time.Duration) time.Duration {
	most := int64(100 * 365 * 24 * time.Hour / unit)
	return time.Duration(min(max(n, -1), most)) * unit
}

func setex(x *conn, _ context.Context, a []string) {
	n, ok := x.whole(a[2])
	if !ok {
		return
	}
	if n <= 0 {
		x.o.fail("ERR invalid expire time in '" + a[0] + "' command")
		return
	}
	unit := time.Second
	if a[0] == "psetex" {
		unit = time.Millisecond
	}
	if x.put(a[1], &value{kind: "string", s: a[3], ttl: time.Now().Add(span(int64(n), unit))}) {
		x.o.ok()
	}
}

func setnx(x *conn, _ context.Context, a []string) {
	if x.st.get(x.db, a[1]) != nil {
		x.o.int(0)
	} else if x.text(a[1], a[2]) {
		x.o.int(1)
	}
}

func getset(x *conn, _ context.Context, a []string) {
	if _, ok := x.get(a[1], "string"); !ok {
		return
	}
	old := x.st.get(x.db, a[1])
	if !x.text(a[1], a[2]) {
		return
	}
	if old == nil {
		x.o.null()
		return
	}
	x.o.bulk(old.s)
}

func mset(x *conn, _ context.Context, a []string) {
	if len(a)%2 == 0 {
		x.o.fail("ERR wrong number of arguments for MSET")
		return
	}
	if a[0] == "msetnx" {
		for i := 1; i < len(a); i += 2 {
			if x.st.get(x.db, a[i]) != nil {
				x.o.int(0)
				return
			}
		}
	}
	for i := 1; i < len(a); i += 2 {
		if !x.text(a[i], a[i+1]) {
			return
		}
	}
	if a[0] == "msetnx" {
		x.o.int(1)
		return
	}
	x.o.ok()
}

func mget(x *conn, _ context.Context, a []string) {
	x.o.array(len(a) - 1)
	for _, k := range a[1:] {
		if v := x.st.get(x.db, k); v != nil && v.kind == "string" {
			x.o.bulk(v.s)
		} else {
			x.o.null()
		}
	}
}

func appendTo(x *conn, _ context.Context, a []string) {
	if v, ok := x.get(a[1], "string"); ok {
		if v.s += a[2]; x.grow(a[1], v) {
			x.o.int(len(v.s))
		}
	}
}

func strlen(x *conn, _ context.Context, a []string) {
	if v, ok := x.get(a[1], "string"); ok {
		x.o.int(len(v.s))
	}
}

// bounds turns Redis's start and stop, which may count from the end, into a slice's.
func bounds(from, to string, n int) (i, j int, ok bool) {
	i, e1 := strconv.Atoi(from)
	j, e2 := strconv.Atoi(to)
	if e1 != nil || e2 != nil {
		return 0, 0, false
	}
	if i < 0 {
		i = max(0, n+i)
	}
	if j < 0 {
		j = n + j
	}
	i = min(i, n)
	return i, max(i, min(j, n-1)+1), true
}

func getrange(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	i, j, ok := bounds(a[2], a[3], len(v.s))
	if !ok {
		x.o.fail(notInt)
		return
	}
	x.o.bulk(v.s[i:j])
}

func setrange(x *conn, _ context.Context, a []string) {
	n, ok := x.whole(a[2])
	if !ok {
		return
	}
	if n < 0 {
		x.o.fail("ERR offset is out of range")
		return
	}
	v, ok := x.get(a[1], "string")
	switch {
	case !ok:
	case n+len(a[3]) > maxBulk || n > maxBulk:
		x.o.fail("ERR string exceeds maximum allowed size (512MB)")
	case a[3] == "":
		x.o.int(len(v.s))
	default:
		b := []byte(v.s)
		if need := n + len(a[3]); need > len(b) {
			b = append(b, make([]byte, need-len(b))...)
		}
		copy(b[n:], a[3])
		if v.s = string(b); x.grow(a[1], v) {
			x.o.int(len(b))
		}
	}
}

func incr(x *conn, _ context.Context, a []string) {
	by := int64(1)
	if len(a) == 3 {
		n, ok := x.whole(a[2])
		if !ok {
			return
		}
		by = int64(n)
	}
	if strings.HasPrefix(a[0], "decr") {
		if by == math.MinInt64 {
			x.o.fail("ERR decrement would overflow")
			return
		}
		by = -by
	}
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	if v.s == "" && x.st.get(x.db, a[1]) == nil {
		v.s = "0"
	}
	n, err := strconv.ParseInt(v.s, 10, 64)
	switch {
	case err != nil:
		x.o.fail(notInt)
	case by > 0 && n > math.MaxInt64-by, by < 0 && n < math.MinInt64-by:
		x.o.fail("ERR increment or decrement would overflow")
	default:
		if v.s = strconv.FormatInt(n+by, 10); x.put(a[1], v) {
			x.o.raw(":" + v.s + "\r\n")
		}
	}
}

func incrFloat(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	if v.s == "" {
		v.s = "0"
	}
	n, ok := float(v.s)
	by, ok2 := float(a[2])
	if !ok || !ok2 {
		x.o.fail(notFloat)
		return
	}
	if math.IsInf(n+by, 0) || math.IsNaN(n+by) {
		x.o.fail("ERR increment would produce NaN or Infinity")
		return
	}
	if v.s = human10(n + by); x.put(a[1], v) {
		x.o.bulk(v.s)
	}
}

// human10 is a number without an exponent.
func human10(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func setbit(x *conn, _ context.Context, a []string) {
	n, err := strconv.Atoi(a[2])
	if err != nil || n < 0 || n >= maxBulk*8 {
		x.o.fail("ERR bit offset is not an integer or out of range")
		return
	}
	if a[3] != "0" && a[3] != "1" {
		x.o.fail("ERR bit is not an integer or out of range")
		return
	}
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	b := []byte(v.s)
	if n/8 >= len(b) {
		b = append(b, make([]byte, n/8+1-len(b))...)
	}
	old := b[n/8] >> (7 - n%8) & 1
	b[n/8] = b[n/8]&^(0x80>>(n%8)) | (a[3][0]-'0')<<(7-n%8)
	if v.s = string(b); x.grow(a[1], v) {
		x.o.int(int(old))
	}
}

func getbit(x *conn, _ context.Context, a []string) {
	n, err := strconv.Atoi(a[2])
	if err != nil || n < 0 {
		x.o.fail("ERR bit offset is not an integer or out of range")
		return
	}
	if v, ok := x.get(a[1], "string"); ok {
		if n/8 >= len(v.s) {
			x.o.int(0)
			return
		}
		x.o.int(int(v.s[n/8] >> (7 - n%8) & 1))
	}
}

func bitcount(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	s := v.s
	if len(a) == 4 {
		i, j, ok := bounds(a[2], a[3], len(s))
		if !ok {
			x.o.fail(notInt)
			return
		}
		s = s[i:j]
	} else if len(a) != 2 {
		x.o.fail(syntax)
		return
	}
	n := 0
	for i := range len(s) {
		n += bits.OnesCount8(s[i])
	}
	x.o.int(n)
}

func bitpos(x *conn, _ context.Context, a []string) {
	if a[2] != "0" && a[2] != "1" {
		x.o.fail("ERR The bit argument must be 1 or 0.")
		return
	}
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	from, to := "0", "-1"
	if len(a) > 3 {
		from = a[3]
	}
	if len(a) > 4 {
		to = a[4]
	}
	i, j, ok := bounds(from, to, len(v.s))
	if !ok {
		x.o.fail(notInt)
		return
	}
	for k := i; k < j; k++ {
		c := v.s[k]
		if a[2] == "0" {
			c = ^c
		}
		if c != 0 {
			x.o.int(k*8 + bits.LeadingZeros8(c))
			return
		}
	}
	if a[2] == "0" && len(a) < 5 {
		x.o.int(len(v.s) * 8)
		return
	}
	x.o.int(-1)
}

func bitop(x *conn, _ context.Context, a []string) {
	op := strings.ToLower(a[1])
	if !strings.Contains(" and or xor not ", " "+op+" ") {
		x.o.fail(syntax)
		return
	}
	if op == "not" && len(a) != 4 {
		x.o.fail("ERR BITOP NOT must be called with a single source key.")
		return
	}
	var src []string
	n := 0
	for _, k := range a[3:] {
		v, ok := x.get(k, "string")
		if !ok {
			return
		}
		src = append(src, v.s)
		n = max(n, len(v.s))
	}
	if n*len(src) > 4*maxBulk {
		x.o.fail(full)
		return
	}
	b := make([]byte, n)
	for i := range b {
		for j, s := range src {
			c := byte(0)
			if i < len(s) {
				c = s[i]
			}
			switch {
			case op == "not":
				b[i] = ^c
			case j == 0:
				b[i] = c
			case op == "and":
				b[i] &= c
			case op == "or":
				b[i] |= c
			default:
				b[i] ^= c
			}
		}
	}
	if n == 0 {
		x.st.del(x.db, a[2])
	} else if !x.text(a[2], string(b)) {
		return
	}
	x.o.int(n)
}

// bitfield does the operations one after the other. Whatever overflows wraps round.
func bitfield(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	b := []byte(v.s)
	var out []int
	wrote := false
	for i := 2; i < len(a); {
		op := strings.ToLower(a[i])
		if op == "overflow" && i+1 < len(a) {
			i += 2
			continue
		}
		args := map[string]int{"get": 2, "set": 3, "incrby": 3}[op]
		if args == 0 || i+args >= len(a) {
			x.o.fail(syntax)
			return
		}
		t := strings.ToLower(a[i+1])
		w, err := strconv.Atoi(strings.TrimLeft(t, "iu"))
		if t == "" || t[0] != 'i' && t[0] != 'u' || err != nil || w < 1 || w > 64 || t[0] == 'u' && w > 63 {
			x.o.fail("ERR Invalid bitfield type. Use something like i16 u8. Note that u64 is not supported but i64 is.")
			return
		}
		at, by := a[i+2], 1
		if strings.HasPrefix(at, "#") {
			at, by = at[1:], w
		}
		off, err := strconv.Atoi(at)
		if err != nil || off < 0 || off > maxBulk*8/by {
			x.o.fail("ERR bit offset is not an integer or out of range")
			return
		}
		off *= by
		var old uint64
		for k := off; k < off+w; k++ {
			if old <<= 1; k/8 < len(b) {
				old |= uint64(b[k/8] >> (7 - k%8) & 1)
			}
		}
		signed := func(u uint64) int {
			if t[0] == 'i' {
				return int(int64(u<<(64-w)) >> (64 - w))
			}
			return int(u)
		}
		if op == "get" {
			out = append(out, signed(old))
			i += 3
			continue
		}
		n, ok := x.whole(a[i+3])
		if !ok {
			return
		}
		res := uint64(n)
		if op == "incrby" {
			res += old
		}
		res &= ^uint64(0) >> (64 - w)
		if need := (off + w + 7) / 8; need > len(b) {
			b = append(b, make([]byte, need-len(b))...)
		}
		for k := range w {
			at := off + k
			b[at/8] = b[at/8]&^(0x80>>(at%8)) | byte(res>>(w-1-k)&1)<<(7-at%8)
		}
		wrote = true
		if op == "set" {
			out = append(out, signed(old))
		} else {
			out = append(out, signed(res))
		}
		i += 4
	}
	if v.s = string(b); wrote && !x.grow(a[1], v) {
		return
	}
	x.o.array(len(out))
	for _, n := range out {
		x.o.int(n)
	}
}

// A HyperLogLog here has its members beside it, and counts them.
const hll = "HYLL\x01\x00\x00\x00"

func (x *conn) hll(k string) (*value, bool) {
	v, ok := x.get(k, "string")
	if ok && v.s != "" && !strings.HasPrefix(v.s, "HYLL") {
		x.o.fail("WRONGTYPE Key is not a valid HyperLogLog string value.")
		return nil, false
	}
	return v, ok
}

func pfadd(x *conn, _ context.Context, a []string) {
	v, ok := x.hll(a[1])
	if !ok {
		return
	}
	n := 0
	if v.s == "" {
		n = 1
	}
	for _, s := range a[2:] {
		if s = sha1Hex(s)[:16]; !slices.Contains(v.l, s) {
			v.l = append(v.l, s)
			n = 1
		}
	}
	v.s = hll + strings.Repeat("\x00", 8) + "\x7f\xff"
	if n == 0 || x.put(a[1], v) {
		x.o.int(n)
	}
}

func (x *conn) hllUnion(ks []string) (l []string, ok bool) {
	for _, k := range ks {
		v, ok := x.hll(k)
		if !ok {
			return nil, false
		}
		l = append(l, v.l...)
	}
	slices.Sort(l)
	return slices.Compact(l), true
}

func pfcount(x *conn, _ context.Context, a []string) {
	if l, ok := x.hllUnion(a[1:]); ok {
		x.o.int(len(l))
	}
}

func pfmerge(x *conn, _ context.Context, a []string) {
	if l, ok := x.hllUnion(a[1:]); ok && x.put(a[1], &value{kind: "string", s: hll + strings.Repeat("\x00", 8) + "\x7f\xff", l: l}) {
		x.o.ok()
	}
}

func lcs(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	w, ok := x.get(a[2], "string")
	if !ok {
		return
	}
	s, t := v.s, w.s
	if len(s)*len(t) > 1<<22 {
		x.o.fail(full)
		return
	}
	m := make([][]uint16, len(s)+1)
	for i := range m {
		m[i] = make([]uint16, len(t)+1)
	}
	for i := len(s) - 1; i >= 0; i-- {
		for j := len(t) - 1; j >= 0; j-- {
			if s[i] == t[j] {
				m[i][j] = m[i+1][j+1] + 1
			} else {
				m[i][j] = max(m[i+1][j], m[i][j+1])
			}
		}
	}
	if len(a) > 3 && strings.EqualFold(a[3], "len") {
		x.o.int(int(m[0][0]))
		return
	}
	var b []byte
	for i, j := 0, 0; i < len(s) && j < len(t); {
		switch {
		case s[i] == t[j]:
			b = append(b, s[i])
			i, j = i+1, j+1
		case m[i+1][j] >= m[i][j+1]:
			i++
		default:
			j++
		}
	}
	x.o.bulk(string(b))
}

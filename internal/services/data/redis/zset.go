package redis

import (
	"cmp"
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
)

type scored struct {
	m string
	f float64
}

func (v *value) scored() []scored {
	out := make([]scored, len(v.l)/2)
	for i := range out {
		out[i].m = v.l[2*i]
		out[i].f, _ = float(v.l[2*i+1])
	}
	return out
}

// zset sorts the members and makes a key of them.
func zset(l []scored) *value {
	slices.SortFunc(l, func(a, b scored) int { return cmp.Or(cmp.Compare(a.f, b.f), strings.Compare(a.m, b.m)) })
	v := &value{kind: "zset", l: make([]string, 0, 2*len(l))}
	for _, s := range l {
		v.l = append(v.l, s.m, num(s.f))
	}
	return v
}

func (x *conn) zput(k string, old *value, l []scored) bool {
	v := zset(l)
	v.ttl = old.ttl
	return x.put(k, v)
}

func zadd(x *conn, _ context.Context, a []string) {
	nx, xx, ch, inc, gt, lt := false, false, false, false, false, false
	i := 2
options:
	for ; i < len(a); i++ {
		switch strings.ToLower(a[i]) {
		case "nx":
			nx = true
		case "xx":
			xx = true
		case "ch":
			ch = true
		case "incr":
			inc = true
		case "gt":
			gt = true
		case "lt":
			lt = true
		default:
			break options
		}
	}
	rest := a[i:]
	switch {
	case len(rest) == 0 || len(rest)%2 != 0:
		x.o.fail(syntax)
		return
	case nx && xx:
		x.o.fail("ERR XX and NX options at the same time are not compatible")
		return
	case gt && lt || nx && (gt || lt):
		x.o.fail("ERR GT, LT, and/or NX options at the same time are not compatible")
		return
	case inc && len(rest) != 2:
		x.o.fail("ERR INCR option supports a single increment-element pair")
		return
	}
	add := make([]scored, len(rest)/2)
	for i := range add {
		f, ok := float(rest[2*i])
		if !ok {
			x.o.fail(notFloat)
			return
		}
		add[i] = scored{rest[2*i+1], f}
	}
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	l := v.scored()
	at := make(map[string]int, len(l))
	for i, s := range l {
		at[s.m] = i
	}
	n, changed, touched := 0, 0, false
	last := 0.0
	for _, s := range add {
		i, have := at[s.m]
		if have && nx || !have && xx {
			continue
		}
		if touched = true; !have {
			at[s.m] = len(l)
			l = append(l, s)
			n++
			last = s.f
			continue
		}
		if inc {
			if s.f += l[i].f; math.IsNaN(s.f) {
				x.o.fail("ERR resulting score is not a number (NaN)")
				return
			}
		}
		if gt && s.f <= l[i].f || lt && s.f >= l[i].f {
			touched = false
			continue
		}
		if l[i].f != s.f {
			l[i].f = s.f
			changed++
		}
		last = s.f
	}
	if n+changed > 0 && !x.zput(a[1], v, l) {
		return
	}
	switch {
	case inc && !touched:
		x.o.null()
	case inc:
		x.o.float(last)
	case ch:
		x.o.int(n + changed)
	default:
		x.o.int(n)
	}
}

func zincrby(x *conn, c context.Context, a []string) {
	zadd(x, c, []string{"zadd", a[1], "incr", a[2], a[3]})
}

func zscore(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	if a[0] == "zmscore" {
		x.o.array(len(a) - 2)
	}
	for _, m := range a[2:] {
		if i := v.at(m); i >= 0 {
			f, _ := float(v.l[i+1])
			x.o.float(f)
			continue
		}
		x.o.null()
	}
}

func zrank(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	i := v.at(a[2])
	switch {
	case i < 0:
		x.o.null()
	case a[0] == "zrevrank":
		x.o.int((len(v.l)-i)/2 - 1)
	default:
		x.o.int(i / 2)
	}
}

func zrem(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	out := index(a[2:])
	x.remove(a[1], "zset", 2, func(i int) bool { return out[v.l[2*i]] })
}

// between reads a range of scores, such as (1 +inf, or of members, such as [a (b.
func (x *conn) between(lo, hi string, lex bool) (in func(scored) bool, ok bool) {
	edge := func(s string) (f float64, m string, open, ok bool) {
		if !lex {
			s, open = strings.CutPrefix(s, "(")
			f, ok = float(s)
			return f, "", open, ok
		}
		switch {
		case s == "-":
			return -1, "", false, true
		case s == "+":
			return 1, "", false, true
		case s != "" && (s[0] == '[' || s[0] == '('):
			return 0, s[1:], s[0] == '(', true
		}
		return 0, "", false, false
	}
	f, m, open, ok := edge(lo)
	g, n, shut, ok2 := edge(hi)
	if !ok || !ok2 {
		if lex {
			x.o.fail("ERR min or max not valid string range item")
		} else {
			x.o.fail("ERR min or max is not a float")
		}
		return nil, false
	}
	side := func(s scored, f float64, m string) int {
		if !lex {
			return cmp.Compare(s.f, f)
		}
		return cmp.Or(cmp.Compare(0, f), strings.Compare(s.m, m))
	}
	return func(s scored) bool {
		a, b := side(s, f, m), side(s, g, n)
		return (a > 0 || a == 0 && !open) && (b < 0 || b == 0 && !shut)
	}, true
}

func zcount(x *conn, _ context.Context, a []string) {
	in, ok := x.between(a[2], a[3], a[0] == "zlexcount")
	if !ok {
		return
	}
	if v, ok := x.get(a[1], "zset"); ok {
		n := 0
		for _, s := range v.scored() {
			if in(s) {
				n++
			}
		}
		x.o.int(n)
	}
}

func (x *conn) scored(l []scored, scores bool) {
	switch {
	case !scores:
		x.o.array(len(l))
	case x.o.v3:
		x.o.array(len(l))
	default:
		x.o.array(2 * len(l))
	}
	for _, s := range l {
		if scores && x.o.v3 {
			x.o.array(2)
		}
		if x.o.bulk(s.m); scores {
			x.o.float(s.f)
		}
	}
}

func zrange(x *conn, _ context.Context, a []string) {
	scores := len(a) == 5 && strings.EqualFold(a[4], "withscores")
	if len(a) > 4 && !scores {
		x.o.fail(syntax)
		return
	}
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	l := v.scored()
	if a[0] == "zrevrange" {
		slices.Reverse(l)
	}
	i, j, ok := bounds(a[2], a[3], len(l))
	if !ok {
		x.o.fail(notInt)
		return
	}
	x.scored(l[i:j], scores)
}

// zby is the four that take a range of scores or of members.
func zby(x *conn, _ context.Context, a []string) {
	rev, lex := strings.HasPrefix(a[0], "zrev"), strings.HasSuffix(a[0], "lex")
	lo, hi := a[2], a[3]
	if rev {
		lo, hi = hi, lo
	}
	scores, from, count := false, 0, -1
	for i := 4; i < len(a); i++ {
		switch {
		case !lex && strings.EqualFold(a[i], "withscores"):
			scores = true
		case strings.EqualFold(a[i], "limit") && i+2 < len(a):
			var ok bool
			if from, ok = x.whole(a[i+1]); !ok {
				return
			}
			if count, ok = x.whole(a[i+2]); !ok {
				return
			}
			i += 2
		default:
			x.o.fail(syntax)
			return
		}
	}
	in, ok := x.between(lo, hi, lex)
	if !ok {
		return
	}
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	l := slices.DeleteFunc(v.scored(), func(s scored) bool { return !in(s) })
	if rev {
		slices.Reverse(l)
	}
	if from < 0 {
		from = len(l)
	}
	l = l[min(from, len(l)):]
	if count >= 0 {
		l = l[:min(count, len(l))]
	}
	x.scored(l, scores)
}

func zremrange(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	if a[0] == "zremrangebyrank" {
		i, j, ok := bounds(a[2], a[3], len(v.l)/2)
		if !ok {
			x.o.fail(notInt)
			return
		}
		x.remove(a[1], "zset", 2, func(k int) bool { return k >= i && k < j })
		return
	}
	in, ok := x.between(a[2], a[3], a[0] == "zremrangebylex")
	if !ok {
		return
	}
	l := v.scored()
	x.remove(a[1], "zset", 2, func(i int) bool { return in(l[i]) })
}

// shift takes up to n off an end of a sorted set.
func (x *conn) shift(k string, high bool, n int) []scored {
	v := x.st.get(x.db, k)
	if v == nil || v.kind != "zset" {
		return nil
	}
	l := v.scored()
	if high {
		slices.Reverse(l)
	}
	n = min(max(n, 0), len(l))
	out := slices.Clone(l[:n])
	if n > 0 && !x.zput(k, v, l[n:]) {
		return nil
	}
	return out
}

func zpop(x *conn, _ context.Context, a []string) {
	n := 1
	if len(a) > 3 {
		x.o.fail(syntax)
		return
	}
	if len(a) == 3 {
		var ok bool
		if n, ok = x.whole(a[2]); !ok {
			return
		}
	}
	if _, ok := x.get(a[1], "zset"); ok {
		x.scored(x.shift(a[1], a[0] == "zpopmax", n), true)
	}
}

func bzpop(x *conn, ctx context.Context, a []string) {
	until, ok := x.timeout(a[len(a)-1])
	for ok {
		for _, k := range a[1 : len(a)-1] {
			if _, ok := x.get(k, "zset"); !ok {
				return
			}
			if l := x.shift(k, a[0] == "bzpopmax", 1); len(l) > 0 {
				x.o.array(3)
				x.o.bulk(k)
				x.o.bulk(l[0].m)
				x.o.float(l[0].f)
				return
			}
		}
		if ok = x.wait(ctx, until); !ok {
			x.o.none()
		}
	}
}

func zstore(x *conn, _ context.Context, a []string) {
	n, ok := x.whole(a[2])
	if !ok {
		return
	}
	if n < 1 {
		x.o.fail("ERR at least 1 input key is needed for '" + a[0] + "' command")
		return
	}
	if n > len(a)-3 {
		x.o.fail(syntax)
		return
	}
	src, rest := a[3:3+n], a[3+n:]
	weight := make([]float64, n)
	for i := range weight {
		weight[i] = 1
	}
	how := "sum"
	for i := 0; i < len(rest); i++ {
		switch {
		case strings.EqualFold(rest[i], "weights") && i+n < len(rest):
			for j := range weight {
				if weight[j], ok = float(rest[i+1+j]); !ok {
					x.o.fail("ERR weight value is not a float")
					return
				}
			}
			i += n
		case strings.EqualFold(rest[i], "aggregate") && i+1 < len(rest):
			i++
			if how = strings.ToLower(rest[i]); how != "sum" && how != "min" && how != "max" {
				x.o.fail(syntax)
				return
			}
		default:
			x.o.fail(syntax)
			return
		}
	}
	type sum struct {
		f float64
		n int
	}
	all := map[string]sum{}
	for i, k := range src {
		v := x.st.get(x.db, k)
		if v == nil {
			continue
		}
		var l []scored
		switch v.kind {
		case "zset":
			l = v.scored()
		case "set":
			for _, m := range v.l {
				l = append(l, scored{m, 1})
			}
		default:
			x.o.fail(wrongType)
			return
		}
		for _, s := range l {
			f := s.f * weight[i]
			if math.IsNaN(f) {
				f = 0
			}
			o, have := all[s.m]
			switch {
			case !have:
			case how == "sum":
				if f += o.f; math.IsNaN(f) {
					f = 0
				}
			case how == "min":
				f = min(f, o.f)
			default:
				f = max(f, o.f)
			}
			all[s.m] = sum{f, o.n + 1}
		}
	}
	var out []scored
	for m, s := range all {
		if a[0] == "zunionstore" || a[0] == "zinterstore" && s.n == n || a[0] == "zdiffstore" && s.n == 1 && x.scoreIn(src[0], m) {
			out = append(out, scored{m, s.f})
		}
	}
	if x.put(a[1], zset(out)) {
		x.o.int(len(out))
	}
}

// The places of the GEO commands are scores: 26 bits of longitude and of latitude, one after the other.

const earth = 6372797.560856 // the radius that Redis has, in metres

func spread(lon, lat float64) float64 {
	cell := func(v, lo, hi float64) uint64 { return uint64((v - lo) / (hi - lo) * (1 << 26)) }
	x, y := cell(lon, -180, 180), cell(lat, -85.05112878, 85.05112878)
	var n uint64
	for i := range 26 {
		n |= (x>>i&1)<<(2*i+1) | (y>>i&1)<<(2*i)
	}
	return float64(n)
}

func place(f float64) (lon, lat float64) {
	n := uint64(max(f, 0))
	var x, y uint64
	for i := range 26 {
		x |= n >> (2*i + 1) & 1 << i
		y |= n >> (2 * i) & 1 << i
	}
	mid := func(v uint64, lo, hi float64) float64 {
		a, b := lo+float64(v)/(1<<26)*(hi-lo), lo+float64(v+1)/(1<<26)*(hi-lo)
		return (a + b) / 2
	}
	return mid(x, -180, 180), mid(y, -85.05112878, 85.05112878)
}

// distance is that in metres from a point to where a score says.
func distance(lon1, lat1, score float64) float64 {
	rad := func(d float64) float64 { return d * math.Pi / 180 }
	lon2, lat2 := place(score)
	u, v := math.Sin((rad(lat2)-rad(lat1))/2), math.Sin((rad(lon2)-rad(lon1))/2)
	return 2 * earth * math.Asin(math.Sqrt(u*u+math.Cos(rad(lat1))*math.Cos(rad(lat2))*v*v))
}

func geoadd(x *conn, c context.Context, a []string) {
	if len(a)%3 != 2 {
		x.o.fail("ERR syntax error. Try GEOADD key [x1] [y1] [name1] [x2] [y2] [name2] ... ")
		return
	}
	b := []string{"zadd", a[1]}
	for i := 2; i < len(a); i += 3 {
		lon, ok := float(a[i])
		lat, ok2 := float(a[i+1])
		if !ok || !ok2 {
			x.o.fail(notFloat)
			return
		}
		if lon < -180 || lon > 180 || lat < -85.05112878 || lat > 85.05112878 {
			x.o.fail("ERR invalid longitude,latitude pair " + strconv.FormatFloat(lon, 'f', 6, 64) + "," + strconv.FormatFloat(lat, 'f', 6, 64))
			return
		}
		b = append(b, num(spread(lon, lat)), a[i+2])
	}
	zadd(x, c, b)
}

func (x *conn) unit(s string) (float64, bool) {
	u := map[string]float64{"m": 1, "km": 1000, "ft": 0.3048, "mi": 1609.34}[strings.ToLower(s)]
	if u == 0 {
		x.o.fail("ERR unsupported unit provided. please use M, KM, FT, MI")
	}
	return u, u != 0
}

func (v *value) score(m string) (float64, bool) {
	i := v.at(m)
	if i < 0 {
		return 0, false
	}
	return float(v.l[i+1])
}

func geodist(x *conn, _ context.Context, a []string) {
	u, ok := 1.0, true
	if len(a) == 5 {
		u, ok = x.unit(a[4])
	} else if len(a) > 5 {
		x.o.fail(syntax)
		return
	}
	if !ok {
		return
	}
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	f, ok := v.score(a[2])
	g, ok2 := v.score(a[3])
	if !ok || !ok2 {
		x.o.null()
		return
	}
	lon, lat := place(f)
	x.o.bulk(strconv.FormatFloat(distance(lon, lat, g)/u, 'f', 4, 64))
}

func coordinate(f float64) string {
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(f, 'f', 17, 64), "0"), ".")
}

func geopos(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	x.o.array(len(a) - 2)
	for _, m := range a[2:] {
		if f, ok := v.score(m); ok {
			lon, lat := place(f)
			x.o.list(coordinate(lon), coordinate(lat))
		} else {
			x.o.none()
		}
	}
}

func geohash(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	x.o.array(len(a) - 2)
	for _, m := range a[2:] {
		f, ok := v.score(m)
		if !ok {
			x.o.null()
			continue
		}
		lon, lat := place(f)
		// The usual kind of geohash has the whole range of latitudes.
		cell := func(v, lo, hi float64) uint64 { return uint64((v - lo) / (hi - lo) * (1 << 26)) }
		lo, la := cell(lon, -180, 180), cell(lat, -90, 90)
		var n uint64
		for i := range 26 {
			n |= (lo>>i&1)<<(2*i+1) | (la>>i&1)<<(2*i)
		}
		var b strings.Builder
		for i := range 11 {
			c := uint64(0)
			if i < 10 {
				c = n >> (52 - 5*(i+1)) & 31
			}
			b.WriteByte("0123456789bcdefghjkmnpqrstuvwxyz"[c])
		}
		x.o.bulk(b.String())
	}
}

func georadius(x *conn, _ context.Context, a []string) {
	member := strings.HasPrefix(a[0], "georadiusbymember")
	v, ok := x.get(a[1], "zset")
	if !ok {
		return
	}
	var lon, lat float64
	rest := a[3:]
	if member {
		from, ok := v.score(a[2])
		if !ok && len(v.l) == 0 {
			x.o.array(0)
			return
		}
		if !ok {
			x.o.fail("ERR could not decode requested zset member")
			return
		}
		lon, lat = place(from)
	} else {
		var ok2 bool
		lon, ok = float(a[2])
		if lat, ok2 = float(a[3]); !ok || !ok2 {
			x.o.fail(notFloat)
			return
		}
		rest = a[4:]
	}
	most, ok := float(rest[0])
	if !ok {
		x.o.fail("ERR need numeric radius")
		return
	}
	u, ok := x.unit(rest[1])
	if !ok {
		return
	}
	if len(v.l) == 0 {
		x.o.array(0)
		return
	}
	var dist, coord, hash bool
	order, count := 0, -1
	for i := 2; i < len(rest); i++ {
		switch o := strings.ToLower(rest[i]); {
		case o == "withdist":
			dist = true
		case o == "withcoord":
			coord = true
		case o == "withhash":
			hash = true
		case o == "asc":
			order = 1
		case o == "desc":
			order = -1
		case o == "count" && i+1 < len(rest):
			i++
			if count, ok = x.whole(rest[i]); !ok {
				return
			}
			if count <= 0 {
				x.o.fail("ERR COUNT must be > 0")
				return
			}
		default:
			x.o.fail(syntax)
			return
		}
	}
	type hit struct {
		scored
		d float64
	}
	var l []hit
	for _, s := range v.scored() {
		if d := distance(lon, lat, s.f); d <= most*u {
			l = append(l, hit{s, d / u})
		}
	}
	if order != 0 || count > 0 {
		slices.SortStableFunc(l, func(a, b hit) int { return cmp.Compare(a.d, b.d) * cmp.Or(order, 1) })
	}
	if count > 0 {
		l = l[:min(count, len(l))]
	}
	x.o.array(len(l))
	extra := 0
	for _, b := range []bool{dist, coord, hash} {
		if b {
			extra++
		}
	}
	for _, h := range l {
		if extra > 0 {
			x.o.array(1 + extra)
		}
		x.o.bulk(h.m)
		if dist {
			x.o.bulk(strconv.FormatFloat(h.d, 'f', 4, 64))
		}
		if hash {
			x.o.int(int(h.f))
		}
		if coord {
			lon, lat := place(h.f)
			x.o.list(coordinate(lon), coordinate(lat))
		}
	}
}

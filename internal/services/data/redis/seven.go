package redis

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What Redis 7.0 has and the 6.0 before it had not.

// inner runs a command and returns its reply instead of sending it.
func (x *conn) inner(ctx context.Context, a ...string) string {
	keep := x.o
	x.o = &out{v3: keep.v3}
	defer func() { x.o = keep }()
	commands[a[0]].run(x, ctx, a)
	if x.o.Buffer == nil {
		return ""
	}
	return x.o.String()
}

// counted takes "2 a b LIMIT 5" apart.
func (x *conn) counted(a []string) (keys []string, limit int, ok bool) {
	n, err := strconv.Atoi(a[0])
	switch {
	case err != nil || n < 1:
		x.o.fail("ERR numkeys should be greater than 0")
		return nil, 0, false
	case n > len(a)-1:
		x.o.fail("ERR Number of keys can't be greater than number of args")
		return nil, 0, false
	}
	keys, rest := a[1:1+n], a[1+n:]
	if len(rest) == 0 {
		return keys, 0, true
	}
	if len(rest) != 2 || !strings.EqualFold(rest[0], "limit") {
		x.o.fail(syntax)
		return nil, 0, false
	}
	if limit, err = strconv.Atoi(rest[1]); err != nil || limit < 0 {
		x.o.fail("ERR LIMIT can't be negative")
		return nil, 0, false
	}
	return keys, limit, true
}

func capped(n, most int) int {
	if most > 0 {
		return min(n, most)
	}
	return n
}

func reset(x *conn, _ context.Context, _ []string) {
	x.multi, x.watch, x.topics, x.name, x.monitor, x.o.v3, x.db, x.user = nil, nil, nil, "", false, false, 0, ""
	if x.st.users["default"].open() {
		x.user = "default"
	}
	x.o.simple("RESET")
}

func copyKey(x *conn, _ context.Context, a []string) {
	db, replace := x.db, false
	for i := 3; i < len(a); i++ {
		switch {
		case strings.EqualFold(a[i], "replace"):
			replace = true
		case strings.EqualFold(a[i], "db") && i+1 < len(a):
			i++
			n, ok := x.whole(a[i])
			if !ok {
				return
			}
			if db = n; db < 0 || db >= len(x.st.db) {
				x.o.fail("ERR DB index is out of range")
				return
			}
		default:
			x.o.fail(syntax)
			return
		}
	}
	if db == x.db && a[1] == a[2] {
		x.o.fail("ERR source and destination objects are the same")
		return
	}
	v := x.st.get(x.db, a[1])
	if v == nil || x.st.get(db, a[2]) != nil && !replace {
		x.o.int(0)
		return
	}
	c := *v
	c.l, c.ours = slices.Clone(v.l), false
	if x.st.put(db, a[2], &c) {
		x.o.int(1)
		return
	}
	x.o.fail(full)
}

func getdel(x *conn, _ context.Context, a []string) {
	if v, ok := x.get(a[1], "string"); ok {
		if x.st.get(x.db, a[1]) == nil {
			x.o.null()
			return
		}
		x.o.bulk(v.s)
		x.st.del(x.db, a[1])
	}
}

func getex(x *conn, ctx context.Context, a []string) {
	v, ok := x.get(a[1], "string")
	if !ok {
		return
	}
	there := x.st.get(x.db, a[1]) != nil
	switch {
	case len(a) == 2:
	case len(a) == 3 && strings.EqualFold(a[2], "persist"):
		if there {
			x.st.db[x.db][a[1]].ttl = time.Time{}
		}
	case len(a) == 4 && slices.Contains([]string{"ex", "px", "exat", "pxat"}, strings.ToLower(a[2])):
		as := map[string]string{"ex": "expire", "px": "pexpire", "exat": "expireat", "pxat": "pexpireat"}[strings.ToLower(a[2])]
		if n, ok := x.whole(a[3]); !ok {
			return
		} else if n <= 0 {
			x.o.fail("ERR invalid expire time in 'getex' command")
			return
		}
		x.inner(ctx, as, a[1], a[3])
	default:
		x.o.fail(syntax)
		return
	}
	if !there {
		x.o.null()
		return
	}
	x.o.bulk(v.s)
}

// manyPop is LMPOP and ZMPOP, and those that wait: from the first key that has something.
func manyPop(x *conn, ctx context.Context, a []string) {
	until, block := time.Now(), a[0][0] == 'b'
	l := a[1:]
	if block {
		ok := false
		if until, ok = x.timeout(a[1]); !ok {
			return
		}
		l = a[2:]
	}
	n, err := strconv.Atoi(l[0])
	if err != nil || n < 1 {
		x.o.fail("ERR numkeys should be greater than 0")
		return
	}
	if len(l) < n+2 {
		x.o.fail(syntax)
		return
	}
	keys, end, count := l[1:1+n], strings.ToLower(l[1+n]), 1
	if rest := l[2+n:]; len(rest) == 2 && strings.EqualFold(rest[0], "count") {
		if count, err = strconv.Atoi(rest[1]); err != nil || count < 1 {
			x.o.fail("ERR count should be greater than 0")
			return
		}
	} else if len(rest) > 0 {
		x.o.fail(syntax)
		return
	}
	kind, first, second := "list", "left", "right"
	if strings.HasSuffix(a[0], "zmpop") {
		kind, first, second = "zset", "min", "max"
	}
	if end != first && end != second {
		x.o.fail(syntax)
		return
	}
	for {
		for _, k := range keys {
			if _, ok := x.get(k, kind); !ok {
				return
			}
			if x.st.get(x.db, k) == nil {
				continue
			}
			x.o.array(2)
			x.o.bulk(k)
			if kind == "zset" {
				out := x.shift(k, end == second, count)
				x.o.array(len(out))
				for _, s := range out {
					x.o.array(2)
					x.o.bulk(s.m)
					x.o.float(s.f)
				}
				return
			}
			var out []string
			for range count {
				s, ok := x.take(k, end == second)
				if !ok {
					break
				}
				out = append(out, s)
			}
			x.o.list(out...)
			return
		}
		if !block || !x.wait(ctx, until) {
			x.o.none()
			return
		}
	}
}

// randomOf is HRANDFIELD and ZRANDMEMBER.
func randomOf(x *conn, _ context.Context, a []string) {
	kind, with := "hash", "withvalues"
	if a[0][0] == 'z' {
		kind, with = "zset", "withscores"
	}
	v, ok := x.get(a[1], kind)
	if !ok {
		return
	}
	n := len(v.l) / 2
	if len(a) == 2 {
		if n == 0 {
			x.o.null()
			return
		}
		x.o.bulk(v.l[2*pick(n)])
		return
	}
	count, ok := x.whole(a[2])
	if !ok {
		return
	}
	if len(a) > 4 || len(a) == 4 && !strings.EqualFold(a[3], with) {
		x.o.fail(syntax)
		return
	}
	var at []int
	if count >= 0 {
		at = rand.Perm(n)[:min(n, count)] //nolint:gosec // not a secret
	} else if n > 0 {
		for range min(-count, 1<<16) {
			at = append(at, pick(n))
		}
	}
	x.o.array(len(at) * (len(a) - 2))
	for _, i := range at {
		if x.o.bulk(v.l[2*i]); len(a) == 4 {
			x.o.bulk(v.l[2*i+1])
		}
	}
}

// passing is a key that holds a result for a moment. No client can name it: it has more bytes than a key may.
const passing = "\x00passing"

// scoreIn reports whether m is in the sorted set or the set at k.
func (x *conn) scoreIn(k, m string) bool {
	v := x.st.get(x.db, k)
	return v != nil && (v.kind == "zset" && v.at(m) >= 0 || v.kind == "set" && slices.Contains(v.l, m))
}

// zread is what ZUNIONSTORE and its like do, with the result as the answer, and ZRANGESTORE, which is the other way
// round.
func zread(x *conn, ctx context.Context, a []string) {
	defer x.st.del(x.db, passing)
	if a[0] == "zrangestore" {
		if _, ok := x.get(a[2], "zset"); !ok {
			return
		}
		r := x.inner(ctx, append([]string{"zrange"}, append(slices.Clone(a[2:]), "withscores")...)...)
		if strings.HasPrefix(r, "-") {
			x.o.raw(r)
			return
		}
		var l []scored
		got, _ := reply(r)
		for i := 0; i+1 < len(got.l); i += 2 {
			f, _ := float(got.l[i+1].s)
			l = append(l, scored{got.l[i].s, f})
		}
		if x.put(a[1], zset(l)) {
			x.o.int(len(l))
		}
		return
	}
	if a[0] == "zintercard" {
		keys, limit, ok := x.counted(a[1:])
		if !ok {
			return
		}
		r := x.inner(ctx, append([]string{"zinterstore", passing, strconv.Itoa(len(keys))}, keys...)...)
		if n, err := strconv.Atoi(strings.Trim(r, ":\r\n")); err == nil {
			x.o.int(capped(n, limit))
			return
		}
		x.o.raw(r)
		return
	}
	l, scores := a[1:], false
	if strings.EqualFold(l[len(l)-1], "withscores") {
		l, scores = l[:len(l)-1], true
	}
	if r := x.inner(ctx, append([]string{a[0] + "store", passing}, l...)...); strings.HasPrefix(r, "-") {
		x.o.raw(strings.Replace(r, a[0]+"store", a[0], 1))
		return
	}
	v := x.st.get(x.db, passing)
	if v == nil {
		x.o.array(0)
		return
	}
	x.scored(v.scored(), scores)
}

// geosearch turns GEOSEARCH into the older command that does the same.
func geosearch(x *conn, ctx context.Context, a []string) {
	at, store := 1, ""
	if a[0] == "geosearchstore" {
		at, store = 2, a[1]
	}
	l := []string{"georadius", a[at]}
	var centre, size, more []string
	for i := at + 1; i < len(a); i++ {
		switch o := strings.ToLower(a[i]); {
		case o == "frommember" && i+1 < len(a):
			l[0], centre = "georadiusbymember", a[i+1:i+2]
			i++
		case o == "fromlonlat" && i+2 < len(a):
			centre = a[i+1 : i+3]
			i += 2
		case o == "byradius" && i+2 < len(a):
			size = a[i+1 : i+3]
			i += 2
		case o == "bybox" && i+3 < len(a):
			w, ok := float(a[i+1])
			h, ok2 := float(a[i+2])
			if !ok || !ok2 {
				x.o.fail("ERR need numeric width")
				return
			}
			size = []string{num(max(w, h) / 2), a[i+3]}
			i += 3
		default:
			more = append(more, a[i])
		}
	}
	switch {
	case centre == nil:
		x.o.fail("ERR exactly one of FROMMEMBER or FROMLONLAT can be specified for " + a[0])
		return
	case size == nil:
		x.o.fail("ERR exactly one of BYRADIUS and BYBOX can be specified for " + a[0])
		return
	}
	if l = slices.Concat(l, centre, size, more); store != "" {
		l = append(l, "store", store)
	}
	x.o.raw(x.inner(ctx, l...))
}

// function manages the libraries that FCALL runs. None is ever loaded.
func function(x *conn, _ context.Context, a []string) {
	switch sub := strings.ToLower(a[1]); {
	case sub == "list":
		x.o.array(0)
	case sub == "stats" && len(a) == 2:
		x.o.pairs(2)
		x.o.bulk("running_script")
		x.o.null()
		x.o.bulk("engines")
		x.o.pairs(1)
		x.o.bulk("LUA")
		x.o.pairs(2)
		x.o.bulk("libraries_count")
		x.o.int(0)
		x.o.bulk("functions_count")
		x.o.int(0)
	case sub == "flush" && len(a) < 4:
		x.o.ok()
	case sub == "kill" && len(a) == 2:
		x.o.fail("NOTBUSY No scripts in execution right now.")
	case sub == "delete" && len(a) == 3:
		x.o.fail("ERR Library not found")
	case sub == "load" && len(a) > 2:
		if body := a[len(a)-1]; !strings.HasPrefix(body, "#!") {
			x.o.fail("ERR Missing library metadata")
			return
		}
		x.o.fail("ERR No functions registered")
	case sub == "dump" && len(a) == 2:
		r := []byte{10, 0} // the version of the format, and a sum of nothing else
		x.o.bulk(string(binary.LittleEndian.AppendUint64(r, crc(0, r))))
	default:
		x.unknown(a)
	}
}

func fcall(x *conn, _ context.Context, _ []string) { x.o.fail("ERR Function not found") }

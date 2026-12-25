package redis

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
)

func push(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	if strings.HasSuffix(a[0], "x") && len(v.l) == 0 {
		x.o.int(0)
		return
	}
	add := slices.Clone(a[2:])
	if a[0][0] == 'l' {
		slices.Reverse(add)
		v.l = append(add, v.l...)
	} else {
		v.l = append(v.l, add...)
	}
	if x.put(a[1], v) {
		x.o.int(len(v.l))
	}
}

// take removes and returns the first of a list, or the last. ok is false when there is none.
func (x *conn) take(k string, last bool) (s string, ok bool) {
	v := x.st.get(x.db, k)
	if v == nil || v.kind != "list" || len(v.l) == 0 {
		return "", false
	}
	n, i := *v, 0
	n.ours = false
	if last {
		i = len(v.l) - 1
	}
	s = v.l[i]
	n.l = slices.Delete(slices.Clone(v.l), i, i+1)
	return s, x.put(k, &n)
}

func pop(x *conn, _ context.Context, a []string) {
	if _, ok := x.get(a[1], "list"); !ok {
		return
	}
	if s, ok := x.take(a[1], a[0] == "rpop"); ok {
		x.o.bulk(s)
		return
	}
	x.o.null()
}

func blpop(x *conn, ctx context.Context, a []string) {
	until, ok := x.timeout(a[len(a)-1])
	for ok {
		for _, k := range a[1 : len(a)-1] {
			if _, ok := x.get(k, "list"); !ok {
				return
			}
			if s, ok := x.take(k, a[0] == "brpop"); ok {
				x.o.list(k, s)
				return
			}
		}
		if ok = x.wait(ctx, until); !ok {
			x.o.none()
		}
	}
}

func popPush(x *conn, ctx context.Context, a []string) {
	_, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	if _, ok = x.get(a[2], "list"); !ok {
		return
	}
	block, last, front := a[0] == "brpoplpush" || a[0] == "blmove", true, true
	if strings.HasSuffix(a[0], "lmove") {
		from, to := strings.ToLower(a[3]), strings.ToLower(a[4])
		if last, front = from == "right", to == "left"; from != "left" && !last || to != "right" && !front {
			x.o.fail(syntax)
			return
		}
	}
	until, ok := x.timeout("0")
	if block {
		until, ok = x.timeout(a[len(a)-1])
	}
	for ok {
		if s, got := x.take(a[1], last); got {
			v, good := x.get(a[2], "list")
			if !good {
				return
			}
			if v.l = slices.Insert(v.l, map[bool]int{true: 0, false: len(v.l)}[front], s); x.put(a[2], v) {
				x.o.bulk(s)
			}
			return
		}
		if ok = block && x.wait(ctx, until); !ok {
			x.o.null()
		}
	}
}

func length(x *conn, _ context.Context, a []string) {
	kind := map[byte]string{'h': "hash", 'l': "list", 's': "set", 'z': "zset"}[a[0][0]]
	if v, ok := x.get(a[1], kind); ok {
		n := len(v.l)
		if kind == "hash" || kind == "zset" {
			n /= 2
		}
		x.o.int(n)
	}
}

func lrange(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	i, j, ok := bounds(a[2], a[3], len(v.l))
	if !ok {
		x.o.fail(notInt)
		return
	}
	x.o.list(v.l[i:j]...)
}

func ltrim(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	i, j, ok := bounds(a[2], a[3], len(v.l))
	if !ok {
		x.o.fail(notInt)
		return
	}
	if v.l = v.l[i:j]; x.put(a[1], v) {
		x.o.ok()
	}
}

func lindex(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	i, ok := x.whole(a[2])
	if !ok {
		return
	}
	if i < 0 {
		i += len(v.l)
	}
	if i < 0 || i >= len(v.l) {
		x.o.null()
		return
	}
	x.o.bulk(v.l[i])
}

func lset(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	if len(v.l) == 0 {
		x.o.fail("ERR no such key")
		return
	}
	i, ok := x.whole(a[2])
	if !ok {
		return
	}
	if i < 0 {
		i += len(v.l)
	}
	if i < 0 || i >= len(v.l) {
		x.o.fail("ERR index out of range")
		return
	}
	if v.l[i] = a[3]; x.put(a[1], v) {
		x.o.ok()
	}
}

func linsert(x *conn, _ context.Context, a []string) {
	after := strings.EqualFold(a[2], "after")
	if !after && !strings.EqualFold(a[2], "before") {
		x.o.fail(syntax)
		return
	}
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	i := slices.Index(v.l, a[3])
	switch {
	case len(v.l) == 0:
		x.o.int(0)
		return
	case i < 0:
		x.o.int(-1)
		return
	case after:
		i++
	}
	if v.l = slices.Insert(v.l, i, a[4]); x.put(a[1], v) {
		x.o.int(len(v.l))
	}
}

func lrem(x *conn, _ context.Context, a []string) {
	n, ok := x.whole(a[2])
	if !ok {
		return
	}
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	left := max(n, -n)
	if n == 0 {
		left = len(v.l)
	}
	if n < 0 {
		slices.Reverse(v.l)
	}
	was := len(v.l)
	v.l = slices.DeleteFunc(v.l, func(s string) bool {
		if s != a[3] || left == 0 {
			return false
		}
		left--
		return true
	})
	if n < 0 {
		slices.Reverse(v.l)
	}
	if was == len(v.l) || x.put(a[1], v) {
		x.o.int(was - len(v.l))
	}
}

func lpos(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "list")
	if !ok {
		return
	}
	rank, count, most := 1, -1, 0
	for i := 3; i < len(a); i += 2 {
		if i+1 == len(a) {
			x.o.fail(syntax)
			return
		}
		n, ok := x.whole(a[i+1])
		if !ok {
			return
		}
		switch strings.ToLower(a[i]) {
		case "rank":
			if rank = n; n == 0 {
				x.o.fail("ERR RANK can't be zero: use 1 to start from the first match, 2 from the second, ...")
				return
			}
		case "count":
			if count = n; n < 0 {
				x.o.fail("ERR COUNT can't be negative")
				return
			}
		case "maxlen":
			if most = n; n < 0 {
				x.o.fail("ERR MAXLEN can't be negative")
				return
			}
		default:
			x.o.fail(syntax)
			return
		}
	}
	var hits []int
	skip := max(rank, -max(rank, -math.MaxInt)) - 1
	for i := range v.l {
		if most > 0 && i >= most {
			break
		}
		at := i
		if rank < 0 {
			at = len(v.l) - 1 - i
		}
		if v.l[at] != a[2] {
			continue
		}
		if skip--; skip >= 0 {
			continue
		}
		if hits = append(hits, at); count < 0 || count > 0 && len(hits) == count {
			break
		}
	}
	if count < 0 {
		if len(hits) == 0 {
			x.o.null()
			return
		}
		x.o.int(hits[0])
		return
	}
	x.o.array(len(hits))
	for _, h := range hits {
		x.o.int(h)
	}
}

func index(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, s := range l {
		m[s] = true
	}
	return m
}

func sadd(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "set")
	if !ok {
		return
	}
	have, n := index(v.l), 0
	for _, s := range a[2:] {
		if !have[s] {
			have[s] = true
			v.l = append(v.l, s)
			n++
		}
	}
	if n == 0 || x.put(a[1], v) {
		x.o.int(n)
	}
}

// remove takes members out of a list of them, each step long.
func (x *conn) remove(k, kind string, step int, gone func(i int) bool) {
	v, ok := x.get(k, kind)
	if !ok {
		return
	}
	var keep []string
	n := 0
	for i := 0; i < len(v.l); i += step {
		if gone(i / step) {
			n++
		} else {
			keep = append(keep, v.l[i:i+step]...)
		}
	}
	v.l = keep
	if n == 0 || x.put(k, v) {
		x.o.int(n)
	}
}

func srem(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "set")
	if !ok {
		return
	}
	out := index(a[2:])
	x.remove(a[1], "set", 1, func(i int) bool { return out[v.l[i]] })
}

// sorted puts numbers first and in order, as a set of numbers is kept.
func members(v *value) []string {
	if v.encoding() == "intset" {
		slices.SortFunc(v.l, func(a, b string) int {
			i, _ := strconv.ParseInt(a, 10, 64)
			j, _ := strconv.ParseInt(b, 10, 64)
			if i < j {
				return -1
			}
			return 1
		})
	}
	return v.l
}

func (x *conn) members(l []string) {
	x.o.set(len(l))
	for _, s := range l {
		x.o.bulk(s)
	}
}

func smembers(x *conn, _ context.Context, a []string) {
	if v, ok := x.get(a[1], "set"); ok {
		x.members(members(v))
	}
}

func (x *conn) flag(b bool) {
	if b {
		x.o.int(1)
	} else {
		x.o.int(0)
	}
}

func sismember(x *conn, _ context.Context, a []string) {
	if v, ok := x.get(a[1], "set"); ok {
		if a[0] == "smismember" {
			x.o.array(len(a) - 2)
		}
		for _, m := range a[2:] {
			x.flag(slices.Contains(v.l, m))
		}
	}
}

func smove(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "set")
	w, ok2 := x.get(a[2], "set")
	if !ok || !ok2 {
		return
	}
	i := slices.Index(v.l, a[3])
	if i < 0 {
		x.o.int(0)
		return
	}
	if v.l = slices.Delete(v.l, i, i+1); !x.put(a[1], v) {
		return
	}
	if slices.Contains(w.l, a[3]) || x.put(a[2], &value{kind: "set", l: append(w.l, a[3]), ttl: w.ttl}) {
		x.o.int(1)
	}
}

func spop(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "set")
	if !ok {
		return
	}
	n, many := 1, len(a) > 2
	if many {
		if n, ok = x.whole(a[2]); !ok {
			return
		}
		if n < 0 {
			x.o.fail("ERR index out of range")
			return
		}
	}
	var out []string
	for ; n > 0 && len(v.l) > 0; n-- {
		i := pick(len(v.l))
		out = append(out, v.l[i])
		v.l[i] = v.l[len(v.l)-1]
		v.l = v.l[:len(v.l)-1]
	}
	if len(out) > 0 && !x.put(a[1], v) {
		return
	}
	switch {
	case many:
		x.members(out)
	case len(out) == 0:
		x.o.null()
	default:
		x.o.bulk(out[0])
	}
}

func srandmember(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "set")
	if !ok {
		return
	}
	if len(a) == 2 {
		if len(v.l) == 0 {
			x.o.null()
			return
		}
		x.o.bulk(v.l[pick(len(v.l))])
		return
	}
	n, ok := x.whole(a[2])
	if !ok {
		return
	}
	var out []string
	if n < 0 && len(v.l) > 0 { // the same one may come again
		for range min(-max(n, -maxMembers), maxMembers) {
			out = append(out, v.l[pick(len(v.l))])
		}
	} else if n > 0 {
		for i := range v.l {
			j := i + pick(len(v.l)-i)
			v.l[i], v.l[j] = v.l[j], v.l[i]
		}
		out = v.l[:min(n, len(v.l))]
	}
	x.o.list(out...)
}

// combine is SINTER, SUNION and SDIFF, with STORE or without.
func combine(x *conn, _ context.Context, a []string) {
	op, store := strings.CutSuffix(a[0], "store")
	src := a[1:]
	if store {
		src = a[2:]
	}
	most := 0
	if a[0] == "sintercard" {
		var ok bool
		if src, most, ok = x.counted(a[1:]); !ok {
			return
		}
		op = "sinter"
	}
	var out []string
	for i, k := range src {
		v, ok := x.get(k, "set")
		if !ok {
			return
		}
		have := index(v.l)
		switch {
		case i == 0:
			out = members(v)
		case op == "sinter":
			out = slices.DeleteFunc(out, func(s string) bool { return !have[s] })
		case op == "sdiff":
			out = slices.DeleteFunc(out, func(s string) bool { return have[s] })
		default:
			old := index(out)
			for _, s := range v.l {
				if !old[s] {
					out = append(out, s)
				}
			}
		}
	}
	if a[0] == "sintercard" {
		x.o.int(capped(len(out), most))
		return
	}
	if !store {
		x.members(members(&value{kind: "set", l: out}))
		return
	}
	if x.put(a[1], &value{kind: "set", l: out}) {
		x.o.int(len(out))
	}
}

// at finds a name in a hash, or a member in a sorted set.
func (v *value) at(name string) int {
	for i := 0; i < len(v.l); i += 2 {
		if v.l[i] == name {
			return i
		}
	}
	return -1
}

func hset(x *conn, _ context.Context, a []string) {
	if len(a)%2 != 0 {
		x.o.fail("ERR wrong number of arguments for '" + a[0] + "' command")
		return
	}
	v, ok := x.get(a[1], "hash")
	if !ok {
		return
	}
	at := make(map[string]int, len(v.l)/2)
	for i := 0; i < len(v.l); i += 2 {
		at[v.l[i]] = i
	}
	n := 0
	for i := 2; i < len(a); i += 2 {
		if j, ok := at[a[i]]; ok {
			if a[0] == "hsetnx" {
				x.o.int(0)
				return
			}
			v.l[j+1] = a[i+1]
			continue
		}
		at[a[i]] = len(v.l)
		v.l = append(v.l, a[i], a[i+1])
		n++
	}
	if !x.put(a[1], v) {
		return
	}
	if a[0] == "hmset" {
		x.o.ok()
		return
	}
	x.o.int(n)
}

// hget is all that asks for named fields.
func hget(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "hash")
	if !ok {
		return
	}
	if a[0] == "hmget" {
		x.o.array(len(a) - 2)
	}
	for _, f := range a[2:] {
		i := v.at(f)
		switch {
		case a[0] == "hexists":
			x.flag(i >= 0)
		case a[0] == "hstrlen" && i < 0:
			x.o.int(0)
		case a[0] == "hstrlen":
			x.o.int(len(v.l[i+1]))
		case i < 0:
			x.o.null()
		default:
			x.o.bulk(v.l[i+1])
		}
	}
}

func hgetall(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "hash")
	if !ok {
		return
	}
	if a[0] == "hgetall" {
		x.o.pairs(len(v.l) / 2)
	} else {
		x.o.array(len(v.l) / 2)
	}
	for i, s := range v.l {
		if a[0] == "hgetall" || (i%2 == 0) == (a[0] == "hkeys") {
			x.o.bulk(s)
		}
	}
}

func hdel(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "hash")
	if !ok {
		return
	}
	out := index(a[2:])
	x.remove(a[1], "hash", 2, func(i int) bool { return out[v.l[2*i]] })
}

func hincr(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "hash")
	if !ok {
		return
	}
	i := v.at(a[2])
	if i < 0 {
		i = len(v.l)
		v.l = append(v.l, a[2], "0")
	}
	if a[0] == "hincrbyfloat" {
		by, ok := float(a[3])
		if !ok {
			x.o.fail(notFloat)
			return
		}
		n, ok := float(v.l[i+1])
		if !ok {
			x.o.fail("ERR hash value is not a float")
			return
		}
		if v.l[i+1] = human10(n + by); x.put(a[1], v) {
			x.o.bulk(v.l[i+1])
		}
		return
	}
	by, ok := x.whole(a[3])
	if !ok {
		return
	}
	n, err := strconv.Atoi(v.l[i+1])
	switch {
	case err != nil:
		x.o.fail("ERR hash value is not an integer")
		return
	case by > 0 && n > math.MaxInt-by, by < 0 && n < math.MinInt-by:
		x.o.fail("ERR increment or decrement would overflow")
		return
	}
	if v.l[i+1] = strconv.Itoa(n + by); x.put(a[1], v) {
		x.o.int(n + by)
	}
}

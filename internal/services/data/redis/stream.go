package redis

import (
	"cmp"
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

type id struct{ ms, seq uint64 }

func (i id) String() string {
	return strconv.FormatUint(i.ms, 10) + "-" + strconv.FormatUint(i.seq, 10)
}

func (i id) compare(j id) int { return cmp.Or(cmp.Compare(i.ms, j.ms), cmp.Compare(i.seq, j.seq)) }

// parseID reads 1-2, or 1 with the second part given.
func parseID(s string, seq uint64) (id, bool) {
	a, b, two := strings.Cut(s, "-")
	ms, err := strconv.ParseUint(a, 10, 64)
	if err == nil && two {
		seq, err = strconv.ParseUint(b, 10, 64)
	}
	return id{ms, seq}, err == nil
}

type item struct {
	id     id
	fields []string
}

func (v *value) entries() (out []item) {
	for i := 0; i+1 < len(v.l); {
		at, _ := parseID(v.l[i], 0)
		n, _ := strconv.Atoi(v.l[i+1])
		out = append(out, item{at, v.l[i+2 : i+2+n]})
		i += 2 + n
	}
	return out
}

func stream(l []item, last string) *value {
	v := &value{kind: "stream", s: last}
	for _, e := range l {
		v.l = append(append(v.l, e.id.String(), strconv.Itoa(len(e.fields))), e.fields...)
	}
	return v
}

const badID = "ERR Invalid stream ID specified as stream command argument"

func (x *conn) entries(l []item) {
	x.o.array(len(l))
	for _, e := range l {
		x.o.array(2)
		x.o.bulk(e.id.String())
		x.o.list(e.fields...)
	}
}

func xadd(x *conn, _ context.Context, a []string) {
	i, most := 2, -1
	if strings.EqualFold(a[i], "maxlen") && len(a) > i+2 {
		if i++; a[i] == "~" || a[i] == "=" {
			i++
		}
		var ok bool
		if most, ok = x.whole(a[min(i, len(a)-1)]); !ok {
			return
		}
		i++
	}
	if len(a)-i < 3 || (len(a)-i)%2 != 1 {
		x.o.fail("ERR wrong number of arguments for 'xadd' command")
		return
	}
	v, ok := x.get(a[1], "stream")
	if !ok {
		return
	}
	last, _ := parseID(v.s, 0)
	var at id
	if a[i] == "*" {
		if at.ms = uint64(time.Now().UnixMilli()); at.compare(last) <= 0 {
			at = id{last.ms, last.seq + 1}
		}
	} else {
		if ms, some := strings.CutSuffix(a[i], "-*"); some { // the next of that moment
			if at, ok = parseID(ms, 0); ok && at.ms == last.ms {
				at.seq = last.seq + 1
			}
		} else {
			at, ok = parseID(a[i], 0)
		}
		if !ok {
			x.o.fail(badID)
			return
		}
		if at == (id{}) {
			x.o.fail("ERR The ID specified in XADD must be greater than 0-0")
			return
		}
		if at.compare(last) <= 0 {
			x.o.fail("ERR The ID specified in XADD is equal or smaller than the target stream top item")
			return
		}
	}
	l := append(v.entries(), item{at, a[i+1:]})
	if most >= 0 {
		l = l[max(0, len(l)-most):]
	}
	if x.put(a[1], stream(l, at.String())) {
		x.o.bulk(at.String())
	}
}

func xlen(x *conn, _ context.Context, a []string) {
	if v, ok := x.get(a[1], "stream"); ok {
		x.o.int(len(v.entries()))
	}
}

func xrange(x *conn, _ context.Context, a []string) {
	from, to := a[2], a[3]
	if a[0] == "xrevrange" {
		from, to = to, from
	}
	lo, ok := parseID(from, 0)
	hi, ok2 := parseID(to, math.MaxUint64)
	if from == "-" {
		lo, ok = id{}, true
	}
	if to == "+" {
		hi, ok2 = id{math.MaxUint64, math.MaxUint64}, true
	}
	if !ok || !ok2 {
		x.o.fail(badID)
		return
	}
	n := -1
	if len(a) == 6 && strings.EqualFold(a[4], "count") {
		if n, ok = x.whole(a[5]); !ok {
			return
		}
		n = max(n, 0)
	} else if len(a) > 4 {
		x.o.fail(syntax)
		return
	}
	v, ok := x.get(a[1], "stream")
	if !ok {
		return
	}
	l := slices.DeleteFunc(v.entries(), func(e item) bool { return e.id.compare(lo) < 0 || e.id.compare(hi) > 0 })
	if a[0] == "xrevrange" {
		slices.Reverse(l)
	}
	if n >= 0 {
		l = l[:min(n, len(l))]
	}
	x.entries(l)
}

func xdel(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], "stream")
	if !ok {
		return
	}
	var gone []id
	for _, s := range a[2:] {
		i, ok := parseID(s, 0)
		if !ok {
			x.o.fail(badID)
			return
		}
		gone = append(gone, i)
	}
	l := v.entries()
	n := len(l)
	l = slices.DeleteFunc(l, func(e item) bool { return slices.Contains(gone, e.id) })
	if n -= len(l); n == 0 || x.put(a[1], stream(l, v.s)) {
		x.o.int(n)
	}
}

func xtrim(x *conn, _ context.Context, a []string) {
	i := 3
	if len(a) > 4 && (a[3] == "~" || a[3] == "=") {
		i++
	}
	if len(a) <= i || !strings.EqualFold(a[2], "maxlen") {
		x.o.fail(syntax)
		return
	}
	most, ok := x.whole(a[i])
	if !ok {
		return
	}
	if most < 0 {
		x.o.fail("ERR The MAXLEN argument must be >= 0.")
		return
	}
	v, ok := x.get(a[1], "stream")
	if !ok {
		return
	}
	l := v.entries()
	n := max(0, len(l)-most)
	if n == 0 || x.put(a[1], stream(l[n:], v.s)) {
		x.o.int(n)
	}
}

// xread is XREAD, and XREADGROUP, whose groups are not kept: each reads what is there.
func xread(x *conn, ctx context.Context, a []string) {
	count := -1
	var until time.Time
	i := 1
	for ; i < len(a) && !strings.EqualFold(a[i], "streams"); i++ {
		switch o := strings.ToLower(a[i]); {
		case (o == "count" || o == "block") && i+1 < len(a):
			i++
			n, ok := x.whole(a[i])
			if !ok {
				return
			}
			if o == "count" {
				count = max(n, 0)
			} else if n == 0 || n > 300_000 {
				until = time.Now().Add(5 * time.Minute)
			} else {
				until = time.Now().Add(time.Duration(n) * time.Millisecond)
			}
		case o == "group" && i+2 < len(a):
			i += 2
		case o == "noack":
		default:
			x.o.fail(syntax)
			return
		}
	}
	rest := a[min(i+1, len(a)):]
	if len(rest) == 0 {
		x.o.fail(syntax)
		return
	}
	if len(rest)%2 != 0 {
		x.o.fail("ERR Unbalanced XREAD list of streams: for each stream key an ID or '$' must be specified.")
		return
	}
	n := len(rest) / 2
	after := make([]id, n)
	for i := range after {
		v, ok := x.get(rest[i], "stream")
		if !ok {
			return
		}
		switch s := rest[n+i]; s {
		case "$":
			after[i], _ = parseID(v.s, 0)
		case ">":
		default:
			if after[i], ok = parseID(s, 0); !ok {
				x.o.fail(badID)
				return
			}
		}
	}
	for {
		var hit []string
		var got [][]item
		for i, k := range rest[:n] {
			v := x.st.get(x.db, k)
			if v == nil || v.kind != "stream" {
				continue
			}
			l := slices.DeleteFunc(v.entries(), func(e item) bool { return e.id.compare(after[i]) <= 0 })
			if count > 0 {
				l = l[:min(count, len(l))]
			}
			if len(l) > 0 {
				hit, got = append(hit, k), append(got, l)
			}
		}
		if len(hit) > 0 {
			if x.o.v3 {
				x.o.pairs(len(hit))
			} else {
				x.o.array(len(hit))
			}
			for i, k := range hit {
				if !x.o.v3 {
					x.o.array(2)
				}
				x.o.bulk(k)
				x.entries(got[i])
			}
			return
		}
		if !x.wait(ctx, until) {
			x.o.none()
			return
		}
	}
}

func xinfo(x *conn, _ context.Context, a []string) {
	sub := strings.ToLower(a[1])
	if sub == "help" {
		x.unknown(a)
		return
	}
	if len(a) < 3 || sub != "stream" && sub != "groups" && sub != "consumers" {
		x.unknown(a)
		return
	}
	v, ok := x.get(a[2], "stream")
	switch {
	case !ok:
		return
	case x.st.get(x.db, a[2]) == nil:
		x.o.fail("ERR no such key")
		return
	case sub != "stream":
		x.o.array(0)
		return
	}
	l := v.entries()
	x.o.pairs(10)
	for _, f := range []struct {
		k string
		n int
	}{{"length", len(l)}, {"radix-tree-keys", (len(l) + 99) / 100}, {"radix-tree-nodes", (len(l)+99)/100 + 1}} {
		x.o.bulk(f.k)
		x.o.int(f.n)
	}
	x.o.bulk("last-generated-id")
	x.o.bulk(v.s)
	x.o.pair("max-deleted-entry-id", "0-0")
	x.o.bulk("entries-added")
	x.o.int(len(l))
	x.o.pair("recorded-first-entry-id", append(l, item{})[0].id.String())
	x.o.bulk("groups")
	x.o.int(0)
	for _, f := range []struct {
		k string
		i int
	}{{"first-entry", 0}, {"last-entry", len(l) - 1}} {
		if x.o.bulk(f.k); len(l) == 0 {
			x.o.null()
			continue
		}
		x.o.array(2)
		x.o.bulk(l[f.i].id.String())
		x.o.list(l[f.i].fields...)
	}
}

func xgroup(x *conn, _ context.Context, a []string) {
	sub := strings.ToLower(a[1])
	if len(a) < 4 || !strings.Contains(" create setid destroy delconsumer ", " "+sub+" ") {
		x.unknown(a)
		return
	}
	if _, ok := x.get(a[2], "stream"); !ok {
		return
	}
	if x.st.get(x.db, a[2]) == nil {
		if sub != "create" || !strings.EqualFold(a[len(a)-1], "mkstream") {
			x.o.fail("ERR The XGROUP subcommand requires the key to exist. Note that for CREATE you may want to use the MKSTREAM option to create an empty stream automatically.")
			return
		}
		if !x.put(a[2], stream(nil, "0-0")) {
			return
		}
	}
	if sub == "create" || sub == "setid" {
		x.o.ok()
		return
	}
	x.o.int(1)
}

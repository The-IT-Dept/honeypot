package redis

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"
)

func selectDB(x *conn, _ context.Context, a []string) {
	n, err := strconv.Atoi(a[1])
	switch {
	case err != nil:
		x.o.fail(notInt)
	case n < 0 || n > 15:
		x.o.fail("ERR DB index is out of range")
	default:
		x.db = n
		x.o.ok()
	}
}

func keys(x *conn, _ context.Context, a []string) {
	x.o.list(slices.DeleteFunc(x.st.keys(x.db), func(k string) bool { return !glob(a[1], k) })...)
}

// page reads the cursor and the options of the SCAN family.
type page struct {
	at, count   int
	match, kind string
}

func (x *conn) page(a []string) (p page, ok bool) {
	at, err := strconv.ParseUint(a[0], 10, 63)
	if err != nil {
		x.o.fail("ERR invalid cursor")
		return p, false
	}
	p = page{at: int(at), count: 10, match: "*"}
	for i := 1; i < len(a); i += 2 {
		if i+1 == len(a) {
			x.o.fail(syntax)
			return p, false
		}
		switch strings.ToLower(a[i]) {
		case "match":
			p.match = a[i+1]
		case "count":
			if p.count, ok = x.whole(a[i+1]); !ok {
				return p, false
			}
			if p.count < 1 {
				x.o.fail(syntax)
				return p, false
			}
		case "type":
			p.kind = strings.ToLower(a[i+1])
		default:
			x.o.fail(syntax)
			return p, false
		}
	}
	return p, true
}

// cut returns the part of n things that this page is of, and answers with the next cursor.
func (x *conn) cut(p page, n int) (from, to int) {
	from = min(p.at, n)
	to, next := n, 0
	if p.count < n-from {
		to = from + p.count
		next = to
	}
	x.o.array(2)
	x.o.bulk(strconv.Itoa(next))
	return from, to
}

func scan(x *conn, _ context.Context, a []string) {
	p, ok := x.page(a[1:])
	if !ok {
		return
	}
	l := x.st.keys(x.db)
	i, j := x.cut(p, len(l))
	var out []string
	for _, k := range l[i:j] {
		if glob(p.match, k) && (p.kind == "" || x.st.db[x.db][k].kind == p.kind) {
			out = append(out, k)
		}
	}
	x.o.list(out...)
}

// scanIn is SCAN for the members of a key.
func scanIn(x *conn, _ context.Context, a []string) {
	v, ok := x.get(a[1], map[byte]string{'h': "hash", 's': "set", 'z': "zset"}[a[0][0]])
	if !ok {
		return
	}
	p, ok := x.page(a[2:])
	if !ok {
		return
	}
	step := 2
	if v.kind == "set" {
		step = 1
	}
	if len(v.l)/step <= 128 { // a small one comes in one go
		p.count = len(v.l) + 1
	}
	i, j := x.cut(p, len(v.l)/step)
	var out []string
	for ; i < j; i++ {
		if glob(p.match, v.l[i*step]) {
			out = append(out, v.l[i*step:(i+1)*step]...)
		}
	}
	x.o.list(out...)
}

func del(x *conn, _ context.Context, a []string) {
	n := 0
	for _, k := range a[1:] {
		if x.st.get(x.db, k) != nil && x.st.del(x.db, k) {
			n++
		}
	}
	x.o.int(n)
}

func exists(x *conn, _ context.Context, a []string) {
	n := 0
	for _, k := range a[1:] {
		if x.st.get(x.db, k) != nil {
			n++
		}
	}
	x.o.int(n)
}

func typeOf(x *conn, _ context.Context, a []string) {
	if v := x.st.get(x.db, a[1]); v != nil {
		x.o.simple(v.kind)
		return
	}
	x.o.simple("none")
}

func ttl(x *conn, _ context.Context, a []string) {
	unit := time.Second
	if a[0][0] == 'p' {
		unit = time.Millisecond
	}
	switch v := x.st.get(x.db, a[1]); {
	case v == nil:
		x.o.int(-2)
	case v.ttl.IsZero():
		x.o.int(-1)
	case strings.HasSuffix(a[0], "time"):
		x.o.int(int(v.ttl.UnixMilli() / unit.Milliseconds()))
	default:
		x.o.int(int((time.Until(v.ttl) + unit/2) / unit))
	}
}

func expire(x *conn, _ context.Context, a []string) {
	n, ok := x.whole(a[2])
	if !ok {
		return
	}
	v := x.st.get(x.db, a[1])
	if v == nil {
		x.o.int(0)
		return
	}
	unit := time.Second
	if a[0][0] == 'p' {
		unit = time.Millisecond
	}
	at := time.Now().Add(span(int64(n), unit))
	if strings.HasSuffix(a[0], "at") {
		at = time.Unix(0, 0).Add(span(int64(n), unit))
	}
	if x.st.q.Add(0); !at.After(time.Now()) {
		x.st.del(x.db, a[1])
	} else {
		v.ttl = at
	}
	x.o.int(1)
}

func persist(x *conn, _ context.Context, a []string) {
	v := x.st.get(x.db, a[1])
	if v == nil || v.ttl.IsZero() {
		x.o.int(0)
		return
	}
	v.ttl = time.Time{}
	x.st.q.Add(0)
	x.o.int(1)
}

func rename(x *conn, _ context.Context, a []string) {
	v := x.st.get(x.db, a[1])
	nx := a[0] == "renamenx"
	switch {
	case v == nil:
		x.o.fail("ERR no such key")
		return
	case nx && x.st.get(x.db, a[2]) != nil:
		x.o.int(0)
		return
	}
	if x.grown[a[1]] {
		x.grown[a[2]] = true
	}
	x.st.del(x.db, a[1])
	x.st.put(x.db, a[2], v)
	if nx {
		x.o.int(1)
		return
	}
	x.o.ok()
}

func move(x *conn, _ context.Context, a []string) {
	n, err := strconv.Atoi(a[2])
	v := x.st.get(x.db, a[1])
	switch {
	case err != nil || n < 0 || n > 15:
		x.o.fail("ERR index out of range")
	case n == x.db:
		x.o.fail("ERR source and destination objects are the same")
	case v == nil || x.st.get(n, a[1]) != nil:
		x.o.int(0)
	default:
		x.st.del(x.db, a[1])
		x.st.put(n, a[1], v)
		x.o.int(1)
	}
}

func swapDB(x *conn, _ context.Context, a []string) {
	i, e1 := strconv.Atoi(a[1])
	j, e2 := strconv.Atoi(a[2])
	switch {
	case e1 != nil:
		x.o.fail("ERR invalid first DB index")
	case e2 != nil:
		x.o.fail("ERR invalid second DB index")
	case i < 0 || i > 15 || j < 0 || j > 15:
		x.o.fail("ERR DB index is out of range")
	default:
		x.st.db[i], x.st.db[j] = x.st.db[j], x.st.db[i]
		x.st.q.Add(0)
		x.o.ok()
	}
}

func randomKey(x *conn, _ context.Context, _ []string) {
	if l := x.st.keys(x.db); len(l) > 0 {
		x.o.bulk(l[pick(len(l))])
		return
	}
	x.o.null()
}

// encoding is how a real server would hold the value.
func (v *value) encoding() string {
	small := !slices.ContainsFunc(v.l, func(s string) bool { return len(s) > 64 })
	switch v.kind {
	case "string":
		if n, err := strconv.ParseInt(v.s, 10, 64); err == nil && strconv.FormatInt(n, 10) == v.s {
			return "int"
		}
		if len(v.s) <= 44 {
			return "embstr"
		}
		return "raw"
	case "list":
		return "quicklist"
	case "stream":
		return "stream"
	case "set":
		if len(v.l) <= 512 && !slices.ContainsFunc(v.l, func(s string) bool { _, err := strconv.ParseInt(s, 10, 64); return err != nil }) {
			return "intset"
		}
		return "hashtable"
	case "hash":
		if small && len(v.l) <= 1024 {
			return "listpack"
		}
		return "hashtable"
	}
	if small && len(v.l) <= 256 {
		return "listpack"
	}
	return "skiplist"
}

func object(x *conn, _ context.Context, a []string) {
	sub := strings.ToLower(a[1])
	if len(a) != 3 || !strings.Contains(" encoding freq idletime refcount ", " "+sub+" ") {
		x.unknown(a)
		return
	}
	v := x.st.get(x.db, a[2])
	switch {
	case v == nil:
		x.o.null()
	case sub == "encoding":
		x.o.bulk(v.encoding())
	case sub == "freq":
		x.o.fail("ERR An LFU maxmemory policy is not selected, access frequency not tracked. Please note that when switching between policies at runtime LRU and LFU data will take some time to adjust.")
	case sub == "idletime":
		x.o.int(0)
	default:
		x.o.int(1)
	}
}

func flush(x *conn, _ context.Context, a []string) {
	if len(a) > 2 || len(a) == 2 && !strings.EqualFold(a[1], "async") {
		x.o.fail(syntax)
		return
	}
	for db := range x.st.db {
		if db != x.db && a[0] == "flushdb" {
			continue
		}
		for _, k := range x.st.keys(db) {
			x.st.del(db, k)
		}
	}
	x.c.Sess.Tag("destroyer")
	x.o.ok()
}

func dump(x *conn, _ context.Context, a []string) {
	v := x.st.get(x.db, a[1])
	if v == nil || v.kind == "stream" {
		x.o.null()
		return
	}
	x.o.bulk(v.payload())
}

func restore(x *conn, _ context.Context, a []string) {
	replace := false
	for _, o := range a[4:] {
		replace = replace || strings.EqualFold(o, "replace")
	}
	if !replace && x.st.get(x.db, a[1]) != nil {
		x.o.fail("BUSYKEY Target key name already exists.")
		return
	}
	n, ok := x.whole(a[2])
	if !ok {
		return
	}
	if n < 0 {
		x.o.fail("ERR Invalid TTL value, must be >= 0")
		return
	}
	v, ok := parsePayload(a[3])
	switch {
	case !ok:
		x.o.fail("ERR DUMP payload version or checksum are wrong")
		return
	case v == nil:
		x.o.fail("ERR Bad data format")
		return
	}
	if n > 0 {
		v.ttl = time.Now().Add(span(int64(n), time.Millisecond))
	}
	if x.put(a[1], v) {
		x.o.ok()
	}
}

func sortKey(x *conn, _ context.Context, a []string) {
	v := x.st.get(x.db, a[1])
	if v == nil {
		v = &value{kind: "list"}
	}
	if v.kind != "list" && v.kind != "set" && v.kind != "zset" {
		x.o.fail(wrongType)
		return
	}
	l := slices.Clone(v.l)
	if v.kind == "zset" {
		l = l[:0]
		for i := 0; i < len(v.l); i += 2 {
			l = append(l, v.l[i])
		}
	}
	by, store := "", ""
	var gets []string
	alpha, desc, limited := false, false, false
	from, count := 0, -1
	for i := 2; i < len(a); i++ {
		o := strings.ToLower(a[i])
		switch {
		case o == "asc":
			desc = false
		case o == "desc":
			desc = true
		case o == "alpha":
			alpha = true
		case o == "limit" && i+2 < len(a):
			var ok, ok2 bool
			from, ok = x.whole(a[i+1])
			if !ok {
				return
			}
			if count, ok2 = x.whole(a[i+2]); !ok2 {
				return
			}
			limited = true
			i += 2
		case (o == "by" || o == "get" || o == "store") && i+1 < len(a):
			i++
			switch o {
			case "by":
				by = a[i]
			case "get":
				gets = append(gets, a[i])
			default:
				store = a[i]
			}
		default:
			x.o.fail(syntax)
			return
		}
	}
	// look follows a pattern such as weight_* or obj_*->field.
	look := func(p, s string) (string, bool) {
		if p == "#" {
			return s, true
		}
		k, f, isHash := strings.Cut(strings.Replace(p, "*", s, 1), "->")
		v := x.st.get(x.db, k)
		switch {
		case v == nil:
		case isHash && v.kind == "hash":
			for i := 0; i < len(v.l); i += 2 {
				if v.l[i] == f {
					return v.l[i+1], true
				}
			}
		case !isHash && v.kind == "string":
			return v.s, true
		}
		return "", false
	}
	if len(l)*(1+len(gets)) > 4*maxMembers {
		x.o.fail(full)
		return
	}
	if by == "" || strings.Contains(by, "*") {
		type item struct {
			s, w string
			n    float64
		}
		items := make([]item, len(l))
		for i, s := range l {
			it := item{s: s, w: s}
			if by != "" {
				it.w, _ = look(by, s)
			}
			if !alpha && it.w != "" {
				var ok bool
				if it.n, ok = float(it.w); !ok {
					x.o.fail("ERR One or more scores can't be converted into double")
					return
				}
			}
			items[i] = it
		}
		slices.SortStableFunc(items, func(a, b item) int {
			c := cmp.Compare(a.n, b.n)
			if alpha {
				c = strings.Compare(a.w, b.w)
			}
			if c = cmp.Or(c, strings.Compare(a.s, b.s)); desc {
				return -c
			}
			return c
		})
		for i, it := range items {
			l[i] = it.s
		}
	}
	if limited {
		from = min(max(from, 0), len(l))
		l = l[from:]
		if count >= 0 {
			l = l[:min(count, len(l))]
		}
	}
	var out []string
	var there []bool
	for _, s := range l {
		if len(gets) == 0 {
			out, there = append(out, s), append(there, true)
		}
		for _, g := range gets {
			v, ok := look(g, s)
			out, there = append(out, v), append(there, ok)
		}
	}
	if store != "" {
		if x.put(store, &value{kind: "list", l: out}) {
			x.o.int(len(out))
		}
		return
	}
	x.o.array(len(out))
	for i, s := range out {
		if there[i] {
			x.o.bulk(s)
		} else {
			x.o.null()
		}
	}
}

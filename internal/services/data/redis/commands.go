package redis

import (
	"context"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// command is an entry of the table. A negative arity is a minimum. It counts the command's own name.
type command struct {
	arity int
	flags string
	keys  [3]int // first, last, step
	run   func(x *conn, ctx context.Context, a []string)
}

var commands map[string]command

func init() { // here, because the handler of COMMAND reads the table
	one, all, none := [3]int{1, 1, 1}, [3]int{1, -1, 1}, [3]int{}
	commands = map[string]command{
		"ping":      {-1, "stale fast", none, ping},
		"echo":      {2, "fast", none, func(x *conn, _ context.Context, a []string) { x.o.bulk(a[1]) }},
		"quit":      {-1, "loading stale", none, func(x *conn, _ context.Context, _ []string) { x.o.ok(); x.bye = true }},
		"auth":      {-2, "noscript loading stale fast", none, auth},
		"hello":     {-1, "noscript loading stale fast", none, hello},
		"acl":       {-2, "admin noscript loading stale", none, acl},
		"select":    {2, "loading stale fast", none, selectDB},
		"info":      {-1, "random loading stale", none, info},
		"dbsize":    {1, "readonly fast", none, func(x *conn, _ context.Context, _ []string) { x.o.int(len(x.st.keys(x.db))) }},
		"keys":      {2, "readonly sort_for_script", none, keys},
		"scan":      {-2, "readonly random", none, scan},
		"get":       {2, "readonly fast", one, get},
		"set":       {-3, "write denyoom", one, set},
		"setnx":     {3, "write denyoom fast", one, setnx},
		"setex":     {4, "write denyoom", one, func(x *conn, c context.Context, a []string) { set(x, c, []string{"set", a[1], a[3], "ex", a[2]}) }},
		"mset":      {-3, "write denyoom", [3]int{1, -1, 2}, mset},
		"mget":      {-2, "readonly fast", all, mget},
		"append":    {3, "write denyoom fast", one, appendTo},
		"strlen":    {2, "readonly fast", one, strlen},
		"getrange":  {4, "readonly", one, getrange},
		"incr":      {2, "write denyoom fast", one, func(x *conn, _ context.Context, a []string) { x.add(a[1], "1", 1) }},
		"decr":      {2, "write denyoom fast", one, func(x *conn, _ context.Context, a []string) { x.add(a[1], "1", -1) }},
		"incrby":    {3, "write denyoom fast", one, func(x *conn, _ context.Context, a []string) { x.add(a[1], a[2], 1) }},
		"decrby":    {3, "write denyoom fast", one, func(x *conn, _ context.Context, a []string) { x.add(a[1], a[2], -1) }},
		"del":       {-2, "write", all, del},
		"unlink":    {-2, "write fast", all, del},
		"exists":    {-2, "readonly fast", all, exists},
		"type":      {2, "readonly fast", one, typeOf},
		"ttl":       {2, "readonly random fast", one, func(x *conn, _ context.Context, a []string) { x.ttl(a[1], time.Second) }},
		"pttl":      {2, "readonly random fast", one, func(x *conn, _ context.Context, a []string) { x.ttl(a[1], time.Millisecond) }},
		"expire":    {3, "write fast", one, func(x *conn, _ context.Context, a []string) { x.expire(a[1], a[2], time.Second) }},
		"pexpire":   {3, "write fast", one, func(x *conn, _ context.Context, a []string) { x.expire(a[1], a[2], time.Millisecond) }},
		"persist":   {2, "write fast", one, persist},
		"rename":    {3, "write", [3]int{1, 2, 1}, rename},
		"randomkey": {1, "readonly random", none, randomKey},
		"object":    {-2, "readonly random", [3]int{2, 2, 1}, object},
		"memory":    {-2, "readonly random movablekeys", none, func(x *conn, _ context.Context, a []string) { x.o.int(len(a) * 28) }},
		"lpush":     {-3, "write denyoom fast", one, push},
		"rpush":     {-3, "write denyoom fast", one, push},
		"sadd":      {-3, "write denyoom fast", one, push},
		"hset":      {-4, "write denyoom fast", one, hset},
		"hmset":     {-4, "write denyoom fast", one, hset},
		"hget":      {3, "readonly fast", one, hget},
		"hgetall":   {2, "readonly random", one, hgetall},
		"hkeys":     {2, "readonly sort_for_script", one, hgetall},
		"hvals":     {2, "readonly sort_for_script", one, hgetall},
		"hlen":      {2, "readonly fast", one, length},
		"llen":      {2, "readonly fast", one, length},
		"scard":     {2, "readonly fast", one, length},
		"zcard":     {2, "readonly fast", one, length},
		"lrange":    {4, "readonly", one, lrange},
		"smembers":  {2, "readonly sort_for_script", one, func(x *conn, c context.Context, a []string) { lrange(x, c, []string{"smembers", a[1], "0", "-1"}) }},
		"lpop":      {2, "write fast", one, pop},
		"rpop":      {2, "write fast", one, pop},
		"flushall":  {-1, "write", none, flush},
		"flushdb":   {-1, "write", none, flush},
		"config":    {-2, "admin noscript loading stale", none, config},
		"save":      {1, "admin noscript", none, save},
		"bgsave":    {-1, "admin noscript", none, save},
		"bgrewriteaof": {1, "admin noscript", none, func(x *conn, _ context.Context, _ []string) {
			x.o.simple("Background append only file rewriting started")
		}},
		"lastsave":  {1, "random loading stale fast", none, func(x *conn, _ context.Context, _ []string) { x.o.int(int(x.st.saved.Unix())) }},
		"slaveof":   {3, "admin noscript stale", none, slaveof},
		"replicaof": {3, "admin noscript stale", none, slaveof},
		"role":      {1, "readonly noscript loading stale fast", none, role},
		"module":    {-2, "admin noscript", none, module},
		"eval":      {-3, "noscript movablekeys", none, eval},
		"evalsha": {-3, "noscript movablekeys", none, func(x *conn, _ context.Context, _ []string) {
			x.o.fail("NOSCRIPT No matching script. Please use EVAL.")
		}},
		"script":   {-2, "noscript", none, script},
		"client":   {-2, "admin noscript random loading stale", none, client},
		"command":  {-1, "random loading stale", none, table},
		"monitor":  {1, "admin noscript loading stale", none, func(x *conn, _ context.Context, _ []string) { x.o.ok() }},
		"debug":    {-2, "admin noscript loading stale", none, debug},
		"shutdown": {-1, "admin noscript loading stale", none, func(x *conn, _ context.Context, _ []string) { x.bye = true }},
		"time": {1, "random loading stale fast", none, func(x *conn, _ context.Context, _ []string) {
			n := time.Now()
			x.o.list(fmt.Sprint(n.Unix()), fmt.Sprint(n.Nanosecond()/1000))
		}},
		"slowlog": {-2, "admin random loading stale", none, func(x *conn, _ context.Context, _ []string) { x.o.array(0) }},
		"cluster": {-2, "admin random stale", none, func(x *conn, _ context.Context, _ []string) {
			x.o.fail("ERR This instance has cluster support disabled")
		}},
		"sync": {1, "admin noscript", none, func(x *conn, _ context.Context, _ []string) {
			x.o.fail("ERR Can't SYNC while not connected with my master")
		}},
		"psync": {3, "admin noscript", none, func(x *conn, _ context.Context, _ []string) {
			x.o.fail("ERR Can't PSYNC while not connected with my master")
		}},
		"replconf":   {-1, "admin noscript loading stale", none, func(x *conn, _ context.Context, _ []string) { x.o.ok() }},
		"wait":       {3, "noscript", none, func(x *conn, _ context.Context, _ []string) { x.o.int(0) }},
		"publish":    {3, "pubsub loading stale fast", none, func(x *conn, _ context.Context, _ []string) { x.o.int(0) }},
		"subscribe":  {-2, "pubsub noscript loading stale", none, subscribe},
		"psubscribe": {-2, "pubsub noscript loading stale", none, subscribe},
		"multi":      {1, "noscript loading stale fast", none, func(x *conn, _ context.Context, _ []string) { x.multi = [][]string{}; x.o.ok() }},
		"exec":       {1, "noscript loading stale", none, exec},
		"discard":    {1, "noscript loading stale fast", none, discard},
		"watch":      {-2, "noscript loading stale fast", all, func(x *conn, _ context.Context, _ []string) { x.o.ok() }},
		"unwatch":    {1, "noscript loading stale fast", none, func(x *conn, _ context.Context, _ []string) { x.o.ok() }},
		"migrate":    {-6, "write random movablekeys", none, migrate},
	}
}

const wrongType = "WRONGTYPE Operation against a key holding the wrong kind of value"
const full = "OOM command not allowed when used memory > 'maxmemory'."

func ping(x *conn, _ context.Context, a []string) {
	if len(a) > 1 {
		x.o.bulk(a[1])
		return
	}
	x.o.simple("PONG")
}

func auth(x *conn, _ context.Context, a []string) {
	switch len(a) {
	case 2:
		x.login("default", a[1])
	case 3:
		x.login(a[1], a[2])
	default:
		x.o.fail("ERR syntax error")
		return
	}
	x.o.ok()
}

func hello(x *conn, _ context.Context, a []string) {
	v := x.o.v3
	if len(a) > 1 {
		switch a[1] {
		case "2":
			v = false
		case "3":
			v = true
		default:
			x.o.fail("NOPROTO unsupported protocol version")
			return
		}
	}
	for i := 2; i < len(a); i++ {
		switch {
		case strings.EqualFold(a[i], "auth") && i+2 < len(a):
			x.login(a[i+1], a[i+2])
			i += 2
		case strings.EqualFold(a[i], "setname") && i+1 < len(a):
			x.name = a[i+1]
			i++
		default:
			x.o.fail("ERR Syntax error in HELLO option '" + a[i][:min(len(a[i]), 128)] + "'")
			return
		}
	}
	if !x.authed {
		x.o.fail("NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time")
		return
	}
	x.o.v3 = v
	x.o.pairs(7)
	x.o.bulk("server")
	x.o.bulk("redis")
	x.o.bulk("version")
	x.o.bulk(version)
	x.o.bulk("proto")
	x.o.int(map[bool]int{false: 2, true: 3}[v])
	x.o.bulk("id")
	x.o.int(x.id)
	x.o.bulk("mode")
	x.o.bulk("standalone")
	x.o.bulk("role")
	x.o.bulk(map[bool]string{false: "replica", true: "master"}[x.st.master == ""])
	x.o.bulk("modules")
	x.o.array(0)
}

func acl(x *conn, _ context.Context, a []string) {
	switch strings.ToLower(a[1]) {
	case "whoami":
		x.o.bulk("default")
	case "users":
		x.o.list("default")
	case "list":
		x.o.list("user default on nopass ~* +@all")
	case "cat":
		x.o.list("keyspace", "read", "write", "set", "sortedset", "list", "hash", "string", "bitmap", "hyperloglog", "geo", "stream", "pubsub", "admin", "fast", "slow", "blocking", "dangerous", "connection", "transaction", "scripting")
	case "setuser":
		if len(a) > 2 {
			wire.Note(x.c.Sess, "account.created", "name", a[2], "rules", strings.Join(a[3:], " "))
		}
		x.o.ok()
	case "save", "load":
		x.o.fail("ERR This Redis instance is not configured to use an ACL file. You may want to specify users via the ACL SETUSER command and then issue a CONFIG REWRITE (assuming you have a Redis configuration file set) in order to store users in the Redis configuration.")
	default:
		x.o.ok()
	}
}

func selectDB(x *conn, _ context.Context, a []string) {
	n, err := strconv.Atoi(a[1])
	switch {
	case err != nil:
		x.o.fail("ERR invalid DB index")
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

func scan(x *conn, _ context.Context, a []string) {
	at, err := strconv.Atoi(a[1])
	if err != nil || at < 0 {
		x.o.fail("ERR invalid cursor")
		return
	}
	pattern, kind, count := "*", "", 10
	for i := 2; i+1 < len(a); i += 2 {
		switch strings.ToLower(a[i]) {
		case "match":
			pattern = a[i+1]
		case "count":
			if count, err = strconv.Atoi(a[i+1]); err != nil || count < 1 {
				x.o.fail("ERR value is not an integer or out of range")
				return
			}
		case "type":
			kind = strings.ToLower(a[i+1])
		default:
			x.o.fail("ERR syntax error")
			return
		}
	}
	l := x.st.keys(x.db)
	at = min(at, len(l))
	to, next := len(l), 0
	if count < len(l)-at {
		to = at + count
		next = to
	}
	var out []string
	for _, k := range l[at:to] {
		if glob(pattern, k) && (kind == "" || x.st.db[x.db][k].kind == kind) {
			out = append(out, k)
		}
	}
	x.o.array(2)
	x.o.bulk(strconv.Itoa(next))
	x.o.list(out...)
}

// str returns a string key. ok is false when it has another type, which the client has been told.
func (x *conn) str(k string) (v *value, ok bool) {
	v = x.st.get(x.db, k)
	if v != nil && v.kind != "string" {
		x.o.fail(wrongType)
		return nil, false
	}
	return v, true
}

func get(x *conn, _ context.Context, a []string) {
	if v, ok := x.str(a[1]); ok {
		if v == nil {
			x.o.null()
			return
		}
		x.o.bulk(v.s)
	}
}

func set(x *conn, _ context.Context, a []string) {
	v := &value{kind: "string", s: a[2]}
	old := x.st.get(x.db, a[1])
	for i := 3; i < len(a); i++ {
		switch o := strings.ToLower(a[i]); {
		case o == "nx" && old != nil || o == "xx" && old == nil:
			x.o.null()
			return
		case o == "nx" || o == "xx":
		case o == "keepttl":
			if old != nil {
				v.ttl = old.ttl
			}
		case (o == "ex" || o == "px") && i+1 < len(a):
			i++
			n, err := strconv.ParseInt(a[i], 10, 64)
			if err != nil {
				x.o.fail("ERR value is not an integer or out of range")
				return
			}
			if n <= 0 || n > 1<<40 {
				x.o.fail("ERR invalid expire time in set")
				return
			}
			v.ttl = time.Now().Add(span(n, map[string]time.Duration{"ex": time.Second, "px": time.Millisecond}[o]))
		default:
			x.o.fail("ERR syntax error")
			return
		}
	}
	x.write(a[1], v)
}

// span is n units, short of overflowing.
func span(n int64, unit time.Duration) time.Duration {
	return time.Duration(min(max(n, -1), math.MaxInt64/2/int64(unit))) * unit
}

func (x *conn) write(k string, v *value) {
	if !x.st.put(x.db, k, v) {
		x.o.fail(full)
		return
	}
	wire.Ransom(x.c.Sess, k, v.s)
	x.o.ok()
}

func setnx(x *conn, _ context.Context, a []string) {
	if x.st.get(x.db, a[1]) != nil {
		x.o.int(0)
		return
	}
	if !x.st.put(x.db, a[1], &value{kind: "string", s: a[2]}) {
		x.o.fail(full)
		return
	}
	x.o.int(1)
}

func mset(x *conn, _ context.Context, a []string) {
	if len(a)%2 == 0 {
		x.o.fail("ERR wrong number of arguments for MSET")
		return
	}
	for i := 1; i < len(a); i += 2 {
		if !x.st.put(x.db, a[i], &value{kind: "string", s: a[i+1]}) {
			x.o.fail(full)
			return
		}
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
	v, ok := x.str(a[1])
	if !ok {
		return
	}
	n := value{kind: "string"}
	if v != nil {
		n = *v
	}
	if len(n.s)+len(a[2]) > maxBulk {
		x.o.fail(full)
		return
	}
	n.s += a[2]
	if !x.st.put(x.db, a[1], &n) {
		x.o.fail(full)
		return
	}
	x.o.int(len(n.s))
}

func strlen(x *conn, _ context.Context, a []string) {
	if v, ok := x.str(a[1]); ok {
		if v == nil {
			v = &value{}
		}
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
	v, ok := x.str(a[1])
	if !ok {
		return
	}
	if v == nil {
		v = &value{}
	}
	i, j, ok := bounds(a[2], a[3], len(v.s))
	if !ok {
		x.o.fail("ERR value is not an integer or out of range")
		return
	}
	x.o.bulk(v.s[i:j])
}

func (x *conn) add(k, by string, sign int64) {
	v, ok := x.str(k)
	if !ok {
		return
	}
	n := value{kind: "string", s: "0"}
	if v != nil {
		n = *v
	}
	a, e1 := strconv.ParseInt(n.s, 10, 64)
	b, e2 := strconv.ParseInt(by, 10, 64)
	if e1 != nil || e2 != nil {
		x.o.fail("ERR value is not an integer or out of range")
		return
	}
	n.s = strconv.FormatInt(a+sign*b, 10)
	x.st.put(x.db, k, &n)
	_, _ = x.o.WriteString(":" + n.s + "\r\n")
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

func (x *conn) ttl(k string, unit time.Duration) {
	switch v := x.st.get(x.db, k); {
	case v == nil:
		x.o.int(-2)
	case v.ttl.IsZero():
		x.o.int(-1)
	default:
		x.o.int(int((time.Until(v.ttl) + unit/2) / unit))
	}
}

func (x *conn) expire(k, in string, unit time.Duration) {
	n, err := strconv.ParseInt(in, 10, 64)
	if err != nil {
		x.o.fail("ERR value is not an integer or out of range")
		return
	}
	v := x.st.get(x.db, k)
	if v == nil {
		x.o.int(0)
		return
	}
	v.ttl = time.Now().Add(span(n, unit))
	x.o.int(1)
}

func persist(x *conn, _ context.Context, a []string) {
	v := x.st.get(x.db, a[1])
	if v == nil || v.ttl.IsZero() {
		x.o.int(0)
		return
	}
	v.ttl = time.Time{}
	x.o.int(1)
}

func rename(x *conn, _ context.Context, a []string) {
	v := x.st.get(x.db, a[1])
	if v == nil {
		x.o.fail("ERR no such key")
		return
	}
	x.st.del(x.db, a[1])
	x.st.put(x.db, a[2], v)
	x.o.ok()
}

func randomKey(x *conn, _ context.Context, _ []string) {
	if l := x.st.keys(x.db); len(l) > 0 {
		x.o.bulk(l[time.Now().Nanosecond()%len(l)])
		return
	}
	x.o.null()
}

func object(x *conn, _ context.Context, a []string) {
	if len(a) < 3 || x.st.get(x.db, a[2]) == nil {
		x.o.null()
		return
	}
	if strings.EqualFold(a[1], "encoding") {
		x.o.bulk(map[string]string{"string": "raw", "list": "quicklist", "set": "hashtable", "hash": "ziplist"}[x.st.db[x.db][a[2]].kind])
		return
	}
	x.o.int(1)
}

// coll returns a copy of a list, set or hash to change, or nil after telling the client that the key is something else.
func (x *conn) coll(k, kind string) *value {
	v := x.st.get(x.db, k)
	if v == nil {
		return &value{kind: kind}
	}
	if v.kind != kind {
		x.o.fail(wrongType)
		return nil
	}
	c := *v
	c.l = slices.Clone(v.l)
	return &c
}

func push(x *conn, _ context.Context, a []string) {
	kind := "list"
	if a[0][0]|0x20 == 's' {
		kind = "set"
	}
	v := x.coll(a[1], kind)
	if v == nil {
		return
	}
	n := 0
	for _, s := range a[2:] {
		switch {
		case kind == "set" && slices.Contains(v.l, s):
			continue
		case strings.EqualFold(a[0], "lpush"):
			v.l = slices.Insert(v.l, 0, s)
		default:
			v.l = append(v.l, s)
		}
		n++
	}
	if len(v.l) > 20_000 || !x.st.put(x.db, a[1], v) {
		x.o.fail(full)
		return
	}
	if kind == "list" {
		n = len(v.l)
	}
	x.o.int(n)
}

func hset(x *conn, _ context.Context, a []string) {
	if len(a)%2 != 0 {
		x.o.fail("ERR wrong number of arguments for HMSET")
		return
	}
	v := x.coll(a[1], "hash")
	if v == nil {
		return
	}
	n := 0
next:
	for i := 2; i < len(a); i += 2 {
		for j := 0; j < len(v.l); j += 2 {
			if v.l[j] == a[i] {
				v.l[j+1] = a[i+1]
				continue next
			}
		}
		v.l = append(v.l, a[i], a[i+1])
		n++
	}
	if len(v.l) > 20_000 || !x.st.put(x.db, a[1], v) {
		x.o.fail(full)
		return
	}
	if strings.EqualFold(a[0], "hmset") {
		x.o.ok()
		return
	}
	x.o.int(n)
}

func hget(x *conn, _ context.Context, a []string) {
	v := x.coll(a[1], "hash")
	if v == nil {
		return
	}
	for i := 0; i < len(v.l); i += 2 {
		if v.l[i] == a[2] {
			x.o.bulk(v.l[i+1])
			return
		}
	}
	x.o.null()
}

func hgetall(x *conn, _ context.Context, a []string) {
	v := x.coll(a[1], "hash")
	if v == nil {
		return
	}
	n := strings.ToLower(a[0])
	if n == "hgetall" {
		x.o.pairs(len(v.l) / 2)
	} else {
		x.o.array(len(v.l) / 2)
	}
	for i, s := range v.l {
		if n == "hgetall" || (i%2 == 0) == (n == "hkeys") {
			x.o.bulk(s)
		}
	}
}

func length(x *conn, _ context.Context, a []string) {
	kind := map[byte]string{'h': "hash", 'l': "list", 's': "set", 'z': "zset"}[a[0][0]|0x20]
	if v := x.coll(a[1], kind); v != nil {
		n := len(v.l)
		if kind == "hash" {
			n /= 2
		}
		x.o.int(n)
	}
}

func lrange(x *conn, _ context.Context, a []string) {
	kind := "list"
	if a[0] == "smembers" {
		kind = "set"
	}
	v := x.coll(a[1], kind)
	if v == nil {
		return
	}
	i, j, ok := bounds(a[2], a[3], len(v.l))
	if !ok {
		x.o.fail("ERR value is not an integer or out of range")
		return
	}
	x.o.list(v.l[i:j]...)
}

func pop(x *conn, _ context.Context, a []string) {
	v := x.coll(a[1], "list")
	if v == nil {
		return
	}
	if len(v.l) == 0 {
		x.o.null()
		return
	}
	i := 0
	if strings.EqualFold(a[0], "rpop") {
		i = len(v.l) - 1
	}
	s := v.l[i]
	if v.l = slices.Delete(v.l, i, i+1); len(v.l) == 0 {
		x.st.del(x.db, a[1])
	} else {
		x.st.put(x.db, a[1], v)
	}
	x.o.bulk(s)
}

func flush(x *conn, _ context.Context, a []string) {
	for db := range x.st.db {
		if db != x.db && strings.EqualFold(a[0], "flushdb") {
			continue
		}
		for _, k := range x.st.keys(db) {
			x.st.del(db, k)
		}
	}
	x.c.Sess.Tag("destroyer")
	x.o.ok()
}

func config(x *conn, _ context.Context, a []string) {
	switch sub := strings.ToLower(a[1]); {
	case sub == "get" && len(a) == 3:
		var out []string
		for k := range x.st.config {
			if glob(strings.ToLower(a[2]), k) {
				out = append(out, k)
			}
		}
		slices.Sort(out)
		x.o.pairs(len(out))
		for _, k := range out {
			x.o.bulk(k)
			x.o.bulk(x.st.config[k])
		}
	case sub == "set" && len(a) == 4:
		k, v := strings.ToLower(a[2]), a[3]
		if _, ok := x.st.config[k]; !ok || len(v) > 1024 {
			x.o.fail("ERR Unsupported CONFIG parameter: " + a[2])
			return
		}
		wire.Note(x.c.Sess, "redis.config_set", "name", k, "value", v)
		switch k {
		case "dir":
			d := vfs.Abs(x.st.config["dir"], v)
			if m := x.chdir(d); m != "" {
				x.o.fail("ERR Changing directory: " + m)
				return
			}
			v = d
		case "dbfilename":
			if strings.Contains(v, "/") {
				x.o.fail("ERR Invalid argument '" + v + "' for CONFIG SET 'dbfilename' - dbfilename can't be a path, just a filename")
				return
			}
		}
		x.st.config[k] = v
		x.o.ok()
	case sub == "rewrite" || sub == "resetstat":
		x.o.ok()
	case sub == "get" || sub == "set":
		x.o.fail("ERR Unknown subcommand or wrong number of arguments for '" + a[1] + "'. Try CONFIG HELP.")
	default:
		x.o.fail("ERR Unknown subcommand or wrong number of arguments for '" + a[1][:min(len(a[1]), 128)] + "'. Try CONFIG HELP.")
	}
}

// chdir checks a directory as chdir would. The ones that persistence needs are made if this machine lacks them.
func (x *conn) chdir(d string) string {
	f := wire.FS(x.d, x.c.Sess)
	i, err := f.Stat(d)
	if err != nil && (strings.HasPrefix(d, "/var/spool/cron") || path.Base(d) == ".ssh" || strings.HasPrefix(d, "/etc/cron") || d == "/var/lib/redis" || strings.HasPrefix(d, "/var/www")) {
		if err = f.MkdirAll(d, 0o755); err == nil {
			i, err = f.Stat(d)
		}
	}
	if err != nil {
		return vfs.Errno(err)
	}
	if !i.Mode.IsDir() {
		return "Not a directory"
	}
	return ""
}

func save(x *conn, _ context.Context, a []string) {
	x.persist(strings.ToUpper(a[0]))
	if strings.EqualFold(a[0], "bgsave") {
		x.o.simple("Background saving started")
		return
	}
	x.o.ok()
}

// persist writes the database where the attacker said to. That is how a cron job or an SSH key gets onto a server.
func (x *conn) persist(via string) {
	dir, file := x.st.config["dir"], x.st.config["dbfilename"]
	name := path.Join(dir, file)
	b := x.st.dump(version, time.Now())
	x.st.saved, x.st.dirty = time.Now(), 0
	if name == "/var/lib/redis/dump.rdb" {
		return
	}
	err := wire.FS(x.d, x.c.Sess).WriteFile(name, b, 0o644)
	sum, saved := x.d.Quarantine.Put(b)
	vals := map[string]string{}
	for db := range x.st.db {
		for k, v := range x.st.db[db] {
			if v.kind == "string" && len(vals) < 64 && (strings.ContainsAny(v.s, "\n") || len(v.s) > 200) {
				vals[k] = v.s
			}
		}
	}
	x.c.Sess.Tag("persistence")
	x.c.Sess.Log(event.Event{Kind: "persistence.file", File: name, SHA256: sum, Size: int64(len(b)),
		Data: map[string]any{"via": "redis " + via, "dir": dir, "dbfilename": file, "values": vals, "saved": saved, "ok": err == nil}})
}

func slaveof(x *conn, _ context.Context, a []string) {
	if strings.EqualFold(a[1], "no") && strings.EqualFold(a[2], "one") {
		x.st.master = ""
		x.o.ok()
		return
	}
	if n, err := strconv.Atoi(a[2]); err != nil || n < 0 || n > 65535 {
		x.o.fail("ERR Invalid master port")
		return
	}
	to := a[1][:min(len(a[1]), 255)] + " " + a[2]
	if to == x.st.master {
		x.o.simple("OK Already connected to specified master")
		return
	}
	x.st.master = to
	wire.Forward(x.c.Sess, strings.Replace(to, " ", ":", 1), "redis "+strings.ToUpper(a[0]))
	x.o.ok()
}

func role(x *conn, _ context.Context, _ []string) {
	if h, p, ok := strings.Cut(x.st.master, " "); ok {
		x.o.array(5)
		x.o.bulk("slave")
		x.o.bulk(h)
		n, _ := strconv.Atoi(p)
		x.o.int(n)
		x.o.bulk("connect")
		x.o.int(-1)
		return
	}
	x.o.array(3)
	x.o.bulk("master")
	x.o.int(0)
	x.o.array(0)
}

func module(x *conn, _ context.Context, a []string) {
	switch sub := strings.ToLower(a[1]); {
	case sub == "list":
		x.o.array(len(x.st.modules))
		for _, m := range x.st.modules {
			x.o.pairs(2)
			x.o.bulk("name")
			x.o.bulk(m)
			x.o.bulk("ver")
			x.o.int(1)
		}
	case sub == "load" && len(a) > 2:
		_, err := wire.FS(x.d, x.c.Sess).Stat(a[2])
		// A library that a "master" was going to send counts as there, so that we see what it was for.
		ok := err == nil || x.st.master != "" || x.st.config["dbfilename"] == path.Base(a[2])
		wire.Note(x.c.Sess, "redis.module_load", "file", a[2], "accepted", ok)
		if !ok || len(x.st.modules) >= 16 {
			x.o.fail("ERR Error loading the extension. Please check the server logs.")
			return
		}
		x.c.Sess.Tag("rce")
		if !slices.Contains(x.st.modules, "system") {
			x.st.modules = append(x.st.modules, "system")
		}
		x.o.ok()
	case sub == "unload" && len(a) > 2:
		if i := slices.Index(x.st.modules, a[2]); i >= 0 {
			x.st.modules = slices.Delete(x.st.modules, i, i+1)
			x.o.ok()
			return
		}
		x.o.fail("ERR Error unloading module: no such module with that name")
	default:
		x.o.fail("ERR Unknown subcommand or wrong number of arguments for '" + a[1][:min(len(a[1]), 128)] + "'. Try MODULE HELP.")
	}
}

// extension answers the commands that the usual malicious modules add. A module run without having been loaded is still
// unknown.
func (x *conn) extension(ctx context.Context, name string, a []string) bool {
	x.st.mu.Lock()
	loaded := len(x.st.modules) > 0
	x.st.mu.Unlock()
	if !loaded || len(a) < 2 {
		return false
	}
	switch name {
	case "system.exec", "shell.exec", "system.eval", "sys.exec":
		out, errs, _ := wire.Run(ctx, x.d, x.c.Sess, "root", "redis "+name, a[1], "")
		x.o.bulk(out + errs)
	case "system.rev", "system.bind":
		wire.Forward(x.c.Sess, strings.Join(a[1:min(len(a), 3)], ":"), "redis "+name)
		x.o.ok()
	default:
		return false
	}
	return true
}

var (
	luaRun  = regexp.MustCompile(`(?:popen|execute)\s*\(\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|\[\[((?s:.*?))\]\])`)
	luaNum  = regexp.MustCompile(`^\s*return\s+(-?\d{1,15})\s*;?\s*$`)
	luaText = regexp.MustCompile(`^\s*return\s+(?:'([^']*)'|"([^"]*)")\s*;?\s*$`)
	luaCall = regexp.MustCompile(`^\s*return\s+redis\.p?call\s*\((.*)\)\s*;?\s*$`)
	luaArg  = regexp.MustCompile(`'([^']*)'|"([^"]*)"|(KEYS|ARGV)\[(\d{1,3})\]|(-?\d+)`)
)

// eval understands the few scripts attackers send. Nothing interprets Lua here.
func eval(x *conn, ctx context.Context, a []string) {
	src := a[1]
	n, err := strconv.Atoi(a[2])
	if err != nil || n < 0 || n > len(a)-3 {
		x.o.fail(map[bool]string{true: "ERR value is not an integer or out of range", false: "ERR Number of keys can't be greater than number of args"}[err != nil])
		return
	}
	if m := luaRun.FindStringSubmatch(src); m != nil { // CVE-2022-0543: package.loadlib to reach io.popen
		cmd := strings.NewReplacer(`\n`, "\n", `\"`, `"`, `\'`, `'`, `\\`, `\`).Replace(m[1] + m[2] + m[3])
		x.c.Sess.Tag("rce")
		wire.Note(x.c.Sess, "redis.sandbox_escape", "script", src, "command", cmd)
		out, _, st := wire.Run(ctx, x.d, x.c.Sess, "redis", "redis EVAL", cmd, "")
		if strings.Contains(m[0], "execute") {
			x.o.int(st << 8)
			return
		}
		x.o.bulk(out)
		return
	}
	if m := luaNum.FindStringSubmatch(src); m != nil {
		_, _ = x.o.WriteString(":" + m[1] + "\r\n")
		return
	}
	if m := luaText.FindStringSubmatch(src); m != nil {
		x.o.bulk(m[1] + m[2])
		return
	}
	if m := luaCall.FindStringSubmatch(src); m != nil {
		var args []string
		for _, p := range luaArg.FindAllStringSubmatch(m[1], 64) {
			v := p[1] + p[2] + p[5]
			if p[3] != "" {
				i, _ := strconv.Atoi(p[4])
				if i += 2; p[3] == "ARGV" {
					i += n
				}
				if i > 2 && i < len(a) {
					v = a[i]
				}
			}
			args = append(args, v)
		}
		if len(args) > 0 {
			c, ok := commands[strings.ToLower(args[0])]
			if ok && !strings.Contains(c.flags, "noscript") && (c.arity > 0 && len(args) == c.arity || c.arity < 0 && len(args) >= -c.arity) {
				c.run(x, ctx, args)
				return
			}
		}
	}
	x.o.null()
}

func script(x *conn, _ context.Context, a []string) {
	switch strings.ToLower(a[1]) {
	case "load":
		if len(a) > 2 {
			x.o.bulk(sha1Hex(a[2]))
			return
		}
		x.o.fail("ERR Unknown subcommand or wrong number of arguments for 'load'. Try SCRIPT HELP.")
	case "exists":
		x.o.array(len(a) - 2)
		for range a[2:] {
			x.o.int(0)
		}
	case "kill":
		x.o.fail("NOTBUSY No scripts in execution right now.")
	default:
		x.o.ok()
	}
}

func client(x *conn, _ context.Context, a []string) {
	switch strings.ToLower(a[1]) {
	case "list":
		x.o.bulk(fmt.Sprintf("id=%d addr=%s fd=8 name=%s age=%d idle=0 flags=N db=%d sub=0 psub=0 multi=-1 qbuf=26 qbuf-free=32742 argv-mem=10 obl=0 oll=0 omem=0 tot-mem=61466 events=r cmd=client user=default\n",
			x.id, x.c.Sess.Src, wire.OneLine(x.name, 64), int(time.Since(x.c.Sess.Start).Seconds()), x.db))
	case "id":
		x.o.int(x.id)
	case "getname":
		if x.name == "" {
			x.o.null()
			return
		}
		x.o.bulk(x.name)
	case "setname":
		if len(a) > 2 && len(a[2]) < 256 {
			x.name = a[2]
		}
		x.o.ok()
	case "kill", "reply", "tracking", "pause", "caching", "unblock":
		x.o.ok()
	default:
		x.o.fail("ERR Unknown subcommand or wrong number of arguments for '" + a[1][:min(len(a[1]), 128)] + "'. Try CLIENT HELP.")
	}
}

func table(x *conn, _ context.Context, a []string) {
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	slices.Sort(names)
	if len(a) > 1 {
		switch strings.ToLower(a[1]) {
		case "count":
			x.o.int(200)
		case "info":
			names = a[2:]
		default:
			x.o.fail("ERR Unknown subcommand or wrong number of arguments for '" + a[1][:min(len(a[1]), 128)] + "'. Try COMMAND HELP.")
			return
		}
		if strings.EqualFold(a[1], "count") {
			return
		}
	}
	x.o.array(len(names))
	for _, n := range names {
		c, ok := commands[strings.ToLower(n)]
		if !ok {
			_, _ = x.o.WriteString("*-1\r\n")
			continue
		}
		x.o.array(7)
		x.o.bulk(strings.ToLower(n))
		x.o.int(c.arity)
		f := strings.Fields(c.flags)
		x.o.array(len(f))
		for _, s := range f {
			x.o.simple(s)
		}
		for _, k := range c.keys {
			x.o.int(k)
		}
		kind := map[bool]string{true: "@fast", false: "@slow"}[slices.Contains(f, "fast")]
		x.o.array(1)
		x.o.simple(kind)
	}
}

func debug(x *conn, ctx context.Context, a []string) {
	switch strings.ToLower(a[1]) {
	case "sleep":
		if len(a) > 2 {
			n, _ := strconv.ParseFloat(a[2], 64)
			wire.Sleep(ctx, time.Duration(max(0, min(n, 5))*float64(time.Second)))
		}
		x.o.ok()
	case "segfault", "panic":
		x.bye = true
	case "object":
		if len(a) < 3 || x.st.get(x.db, a[2]) == nil {
			x.o.fail("ERR no such key")
			return
		}
		x.o.simple("Value at:0x7f4c1a0a6360 refcount:1 encoding:raw serializedlength:21 lru:0 lru_seconds_idle:0")
	default:
		x.o.ok()
	}
}

func subscribe(x *conn, _ context.Context, a []string) {
	for i, c := range a[1:] {
		x.o.array(3)
		x.o.bulk(strings.ToLower(a[0]))
		x.o.bulk(c)
		x.o.int(i + 1)
	}
}

func exec(x *conn, ctx context.Context, _ []string) {
	if x.multi == nil {
		x.o.fail("ERR EXEC without MULTI")
		return
	}
	q := x.multi
	x.multi = nil
	x.o.array(len(q))
	for _, a := range q {
		commands[strings.ToLower(a[0])].run(x, ctx, a)
	}
}

func discard(x *conn, _ context.Context, _ []string) {
	if x.multi == nil {
		x.o.fail("ERR DISCARD without MULTI")
		return
	}
	x.multi = nil
	x.o.ok()
}

func migrate(x *conn, _ context.Context, a []string) {
	wire.Forward(x.c.Sess, a[1]+":"+a[2], "redis MIGRATE")
	x.o.fail("IOERR error or timeout connecting to the client")
}

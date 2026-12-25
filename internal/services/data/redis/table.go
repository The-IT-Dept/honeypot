package redis

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed" // the lists
	"io"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// commands.gz is what COMMAND says on a real 7.0.15, and docs.gz what COMMAND DOCS does, which redis-cli asks for first.
//
//go:embed commands.gz
var commandList []byte

//go:embed docs.gz
var docsList []byte

// config.txt is what CONFIG GET * says there. An exclamation mark follows what cannot be changed while the server runs.
//
//go:embed config.txt
var configList string

// help.txt is what HELP says, by command.
//
//go:embed help.txt
var helpText string

type command struct {
	arity      int
	flags      string
	keys       [3]int // first, last, step
	categories string
	in         uint32            // the same, as bits
	subs       map[string]uint32 // the categories of its subcommands
	raw        string            // its entry in COMMAND
	run        func(x *conn, ctx context.Context, a []string)
}

var (
	commands        = map[string]command{}
	settings        [][2]string
	settingDefaults = map[string]string{}
	helps           = map[string][]string{}
)

// fixed are the settings that cannot be changed while the server runs.
var fixed = map[string]bool{}

func init() { // here, because the handlers read the tables
	handlers := handlers()
	for t := range strings.SplitSeq(strings.TrimPrefix(strings.TrimSpace(helpText), "= "), "\n= ") {
		l := strings.Split(t, "\n")
		helps[l[0]] = l[1:]
	}
	all, _ := reply(unzip(commandList))
	for _, c := range all.l {
		f := func(i int) (l []string) {
			for _, x := range c.l[i].l {
				l = append(l, strings.TrimPrefix(x.s, "@"))
			}
			return l
		}
		cmd := command{arity: c.l[1].n, flags: strings.Join(f(2), " "), keys: [3]int{c.l[3].n, c.l[4].n, c.l[5].n}, categories: strings.Join(f(6), " "), in: mask(f(6)), run: handlers[c.l[0].s], raw: c.raw, subs: map[string]uint32{}}
		for _, sub := range c.l[9].l {
			_, name, _ := strings.Cut(sub.l[0].s, "|")
			var cats []string
			for _, x := range sub.l[6].l {
				cats = append(cats, strings.TrimPrefix(x.s, "@"))
			}
			cmd.subs[name] = mask(cats)
			cmd.in |= cmd.subs[name]
		}
		commands[c.l[0].s] = cmd
	}
	for l := range strings.Lines(configList) {
		f := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
		settings = append(settings, [2]string{f[0], f[1]})
		settingDefaults[f[0]], fixed[f[0]] = f[1], len(f) > 2
	}
}

func unzip(b []byte) string {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		panic(err)
	}
	var s strings.Builder
	if _, err = io.Copy(&s, io.LimitReader(r, 1<<20)); err != nil {
		panic(err)
	}
	return s.String()
}

// recorded is a reply of the real server.
type recorded struct {
	s   string
	n   int
	l   []recorded
	raw string
}

// reply takes the first one off b.
func reply(b string) (r recorded, rest string) {
	head, rest, _ := strings.Cut(b, "\r\n")
	r.s = head[1:]
	r.n, _ = strconv.Atoi(r.s)
	switch head[0] {
	case '$':
		r.s, rest = rest[:r.n], rest[r.n+2:]
	case '*':
		for range r.n {
			var x recorded
			x, rest = reply(rest)
			r.l = append(r.l, x)
		}
	}
	r.raw = b[:len(b)-len(rest)]
	return r, rest
}

// docs has the pair of each command in COMMAND DOCS.
var docs = sync.OnceValue(func() map[string]string {
	all, _ := reply(unzip(docsList))
	m := map[string]string{}
	for i := 0; i+1 < len(all.l); i += 2 {
		m[all.l[i].s] = all.l[i].raw + all.l[i+1].raw
	}
	return m
})

func mask(list []string) (b uint32) {
	for _, c := range list {
		if i := slices.Index(categories, c); i >= 0 {
			b |= 1 << i
		}
	}
	return b
}

// is reports whether the command belongs to a category.
func (c command) is(category string) bool {
	i := slices.Index(categories, category)
	return category == "all" || i >= 0 && c.in&(1<<i) != 0
}

// where returns the keys among the arguments.
func (c command) where(a []string) (out []string) {
	first, last, step := c.keys[0], c.keys[1], c.keys[2]
	if last < 0 {
		last += len(a)
	}
	for i := first; first > 0 && i <= last && i < len(a); i += step {
		out = append(out, a[i])
	}
	if n := map[string]int{"eval": 2, "evalsha": 2, "zunionstore": 2, "zinterstore": 2, "eval_ro": 2, "evalsha_ro": 2, "fcall": 2, "fcall_ro": 2, "zdiffstore": 2, "zunion": 1, "zinter": 1, "zdiff": 1, "zintercard": 1, "sintercard": 1, "lmpop": 1, "zmpop": 1, "blmpop": 2, "bzmpop": 2}[a[0]]; n > 0 && len(a) > n {
		if k, err := strconv.Atoi(a[n]); err == nil && k > 0 {
			out = append(out, a[n+1:min(len(a), n+1+min(k, len(a)))]...)
		}
	}
	return out
}

func table(x *conn, _ context.Context, a []string) {
	all := make([]string, 0, len(commands))
	for n := range commands {
		all = append(all, n)
	}
	slices.Sort(all)
	x.d.Machine.Seed.Rand("redis/commands").Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	if len(a) > 1 {
		switch sub := strings.ToLower(a[1]); {
		case sub == "count" && len(a) == 2:
			x.o.int(len(all))
			return
		case sub == "list" && len(a) == 2:
			x.o.list(all...)
			return
		case sub == "docs":
			names, n := all, 0
			if len(a) > 2 {
				names = a[2:]
			}
			var b strings.Builder
			for _, name := range names {
				if d := docs()[strings.ToLower(name)]; d != "" {
					b.WriteString(d)
					n++
				}
			}
			x.o.pairs(n)
			x.o.raw(b.String())
			return
		case sub == "info":
			if len(a) > 2 {
				all = a[2:]
			}
		case sub == "getkeys" && len(a) > 3:
			b := slices.Clone(a[2:])
			b[0] = strings.ToLower(b[0])
			switch c, ok := commands[b[0]]; {
			case !ok:
				x.o.fail("ERR Invalid command specified")
			case c.keys[0] == 0 && len(c.where(b)) == 0:
				x.o.fail("ERR The command has no key arguments")
			case !c.takes(len(b)):
				x.o.fail("ERR Invalid number of arguments specified for command")
			default:
				x.o.list(c.where(b)...)
			}
			return
		default:
			x.unknown(a)
			return
		}
	}
	x.o.array(len(all))
	for _, n := range all {
		if c, ok := commands[strings.ToLower(n)]; ok {
			x.o.raw(c.raw)
		} else {
			x.o.null()
		}
	}
}

// unknown is the answer to a subcommand that is not there or has too few arguments, and to HELP.
func (x *conn) unknown(a []string) {
	sub := strings.ToLower(a[1])
	switch {
	case len(a) == 2 && sub == "help":
		x.o.lines(helps[a[0]]...)
	case commands[a[0]].subs[sub] != 0:
		x.o.fail("ERR wrong number of arguments for '" + a[0] + "|" + sub + "' command")
	default:
		x.o.fail("ERR unknown subcommand '" + a[1][:min(len(a[1]), 128)] + "'. Try " + strings.ToUpper(a[0]) + " HELP.")
	}
}

func pick(n int) int { return rand.IntN(n) } //nolint:gosec // RANDOMKEY and its like

type handler = func(x *conn, ctx context.Context, a []string)

// say answers with something that is always the same.
func say(raw string) handler {
	return func(x *conn, _ context.Context, _ []string) { x.o.raw(raw) }
}

func handlers() map[string]handler {
	noCluster := say("-ERR This instance has cluster support disabled\r\n")
	return map[string]handler{
		"ping": ping, "echo": func(x *conn, _ context.Context, a []string) { x.o.bulk(a[1]) },
		"auth": auth, "hello": hello, "acl": acl, "reset": reset, "select": selectDB, "info": info, "command": table, "client": client, "config": config, "debug": debug, "module": module, "memory": memory, "latency": latency,
		"slowlog": slowlog, "lolwut": say("$18\r\nRedis ver. " + version + "\n\r\n"), "time": now, "role": role, "slaveof": slaveof, "replicaof": slaveof, "sync": sync_, "psync": sync_, "replconf": replconf,
		"wait": waitReplicas, "save": save, "bgsave": save, "bgrewriteaof": say("+Background append only file rewriting started\r\n"), "lastsave": func(x *conn, _ context.Context, _ []string) { x.o.int(int(x.st.saved.Unix())) },
		"shutdown": shutdown, "monitor": monitor, "cluster": noCluster, "readonly": noCluster, "readwrite": noCluster, "asking": noCluster, "migrate": migrate, "eval": eval, "evalsha": eval, "eval_ro": eval, "evalsha_ro": eval, "script": script, "function": function, "fcall": fcall, "fcall_ro": fcall, "failover": say("-ERR FAILOVER requires connected replicas.\r\n"),
		"multi": multi, "exec": exec, "discard": discard, "watch": watch, "unwatch": func(x *conn, _ context.Context, _ []string) { x.watch = nil; x.o.ok() },
		"subscribe": subscribe, "psubscribe": subscribe, "unsubscribe": unsubscribe, "punsubscribe": unsubscribe, "ssubscribe": subscribe, "sunsubscribe": unsubscribe, "spublish": publish, "publish": publish, "pubsub": pubsub, "post": say(""), "host:": say(""), "pfselftest": say("+OK\r\n"), "pfdebug": say("-ERR Unknown PFDEBUG subcommand 'x'\r\n"),

		"dbsize": func(x *conn, _ context.Context, _ []string) { x.o.int(len(x.st.keys(x.db))) }, "keys": keys, "scan": scan, "del": del, "unlink": del, "exists": exists, "touch": exists, "type": typeOf, "ttl": ttl, "pttl": ttl, "expire": expire, "pexpire": expire,
		"expireat": expire, "pexpireat": expire, "persist": persist, "rename": rename, "renamenx": rename, "randomkey": randomKey, "object": object, "move": move, "swapdb": swapDB, "flushall": flush, "flushdb": flush, "dump": dump, "restore": restore, "restore-asking": restore, "sort": sortKey, "sort_ro": sortKey, "copy": copyKey, "expiretime": ttl, "pexpiretime": ttl,

		"get": get, "set": set, "setnx": setnx, "setex": setex, "psetex": setex, "getset": getset, "getdel": getdel, "getex": getex, "mset": mset, "msetnx": mset, "mget": mget, "append": appendTo, "strlen": strlen, "getrange": getrange, "substr": getrange, "setrange": setrange,
		"incr": incr, "decr": incr, "incrby": incr, "decrby": incr, "incrbyfloat": incrFloat, "setbit": setbit, "getbit": getbit, "bitcount": bitcount, "bitpos": bitpos, "bitop": bitop, "bitfield": bitfield, "bitfield_ro": bitfield, "pfadd": pfadd, "pfcount": pfcount, "pfmerge": pfmerge, "lcs": lcs,

		"lpush": push, "rpush": push, "lpushx": push, "rpushx": push, "lpop": pop, "rpop": pop, "blpop": blpop, "brpop": blpop, "rpoplpush": popPush, "lmove": popPush, "blmove": popPush, "lmpop": manyPop, "blmpop": manyPop, "zmpop": manyPop, "bzmpop": manyPop, "brpoplpush": popPush, "llen": length, "lrange": lrange, "lindex": lindex, "lset": lset, "linsert": linsert, "lrem": lrem, "ltrim": ltrim, "lpos": lpos,
		"sadd": sadd, "srem": srem, "scard": length, "smembers": smembers, "sismember": sismember, "smismember": sismember, "sintercard": combine, "smove": smove, "spop": spop, "srandmember": srandmember, "sinter": combine, "sunion": combine, "sdiff": combine, "sinterstore": combine, "sunionstore": combine, "sdiffstore": combine, "sscan": scanIn,
		"hset": hset, "hmset": hset, "hsetnx": hset, "hget": hget, "hmget": hget, "hgetall": hgetall, "hkeys": hgetall, "hvals": hgetall, "hlen": length, "hexists": hget, "hstrlen": hget, "hdel": hdel, "hincrby": hincr, "hincrbyfloat": hincr, "hscan": scanIn, "hrandfield": randomOf,

		"zadd": zadd, "zincrby": zincrby, "zcard": length, "zscore": zscore, "zmscore": zscore, "zrandmember": randomOf, "zrank": zrank, "zrevrank": zrank, "zrem": zrem, "zcount": zcount, "zlexcount": zcount, "zrange": zrange, "zrevrange": zrange, "zrangebyscore": zby, "zrevrangebyscore": zby, "zrangebylex": zby, "zrevrangebylex": zby,
		"zremrangebyrank": zremrange, "zremrangebyscore": zremrange, "zremrangebylex": zremrange, "zpopmin": zpop, "zpopmax": zpop, "bzpopmin": bzpop, "bzpopmax": bzpop, "zunionstore": zstore, "zinterstore": zstore, "zdiffstore": zstore, "zunion": zread, "zinter": zread, "zdiff": zread, "zintercard": zread, "zrangestore": zread, "zscan": scanIn,
		"geoadd": geoadd, "geodist": geodist, "geohash": geohash, "geopos": geopos, "georadius": georadius, "georadius_ro": georadius, "georadiusbymember": georadius, "georadiusbymember_ro": georadius, "geosearch": geosearch, "geosearchstore": geosearch,

		"xadd": xadd, "xlen": xlen, "xrange": xrange, "xrevrange": xrange, "xdel": xdel, "xtrim": xtrim, "xread": xread, "xreadgroup": xread, "xinfo": xinfo, "xgroup": xgroup, "xack": say(":0\r\n"), "xpending": say("*4\r\n:0\r\n$-1\r\n$-1\r\n*-1\r\n"), "xclaim": say("*0\r\n"), "xautoclaim": say("*3\r\n$3\r\n0-0\r\n*0\r\n*0\r\n"), "xsetid": say("+OK\r\n"),
	}
}

package redis

import (
	"context"
	_ "embed" // the two lists
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
)

// commands.txt is what COMMAND says on a real 6.0: name, arity, flags, first and last key, step, categories. A negative
// arity is a minimum, and counts the name.
//
//go:embed commands.txt
var commandList string

// config.txt is what CONFIG GET * says there, in its order.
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
	in         uint32 // the same, as bits
	run        func(x *conn, ctx context.Context, a []string)
}

var (
	commands        = map[string]command{}
	settings        [][2]string
	settingDefaults = map[string]string{}
	helps           = map[string][]string{}
)

// fixed are the settings that cannot be changed while the server runs.
const fixed = " rdbchecksum daemonize io-threads-do-reads always-show-logo syslog-enabled cluster-enabled aclfile unixsocket pidfile syslog-ident appendfilename server_cpulist bio_cpulist aof_rewrite_cpulist bgsave_cpulist supervised syslog-facility databases port io-threads tcp-backlog tls-port logfile unixsocketperm slaveof replicaof bind "

func init() { // here, because the handlers read the tables
	handlers := handlers()
	for t := range strings.SplitSeq(strings.TrimPrefix(strings.TrimSpace(helpText), "= "), "\n= ") {
		l := strings.Split(t, "\n")
		helps[l[0]] = l[1:]
	}
	for l := range strings.Lines(commandList) {
		f := strings.Fields(l)
		n := make([]int, 4)
		for i, s := range []string{f[1], f[3], f[4], f[5]} {
			n[i], _ = strconv.Atoi(s)
		}
		commands[f[0]] = command{n[0], strings.ReplaceAll(strings.Trim(f[2], "-"), ",", " "), [3]int(n[1:]), strings.ReplaceAll(f[6], ",", " "), mask(f[6]), handlers[f[0]]}
	}
	debian := map[string]string{"dir": "/var/lib/redis", "bind": "0.0.0.0 ::", "daemonize": "yes", "supervised": "systemd", "logfile": "/var/log/redis/redis-server.log", "pidfile": "/run/redis/redis-server.pid", "save": "900 1 300 10 60 10000", "always-show-logo": "yes"}
	for l := range strings.Lines(configList) {
		k, v, _ := strings.Cut(strings.TrimSuffix(l, "\n"), "\t")
		if d, ok := debian[k]; ok {
			v = d
		}
		settings = append(settings, [2]string{k, v})
		settingDefaults[k] = v
	}
}

func mask(list string) (b uint32) {
	for _, c := range strings.Split(list, ",") {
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
	if n := map[string]int{"eval": 2, "evalsha": 2, "zunionstore": 2, "zinterstore": 2}[a[0]]; n > 0 && len(a) > n {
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
		case sub == "info":
			all = a[2:]
		case sub == "getkeys" && len(a) > 2:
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
			x.unknown(a, "COMMAND HELP.")
			return
		}
	}
	x.o.array(len(all))
	for _, n := range all {
		c, ok := commands[strings.ToLower(n)]
		if !ok {
			x.o.null()
			continue
		}
		x.o.array(7)
		x.o.bulk(strings.ToLower(n))
		x.o.int(c.arity)
		f := strings.Fields(c.flags)
		x.o.set(len(f))
		for _, s := range f {
			x.o.simple(s)
		}
		for _, k := range c.keys {
			x.o.int(k)
		}
		f = strings.Fields(c.categories)
		x.o.set(len(f))
		for _, s := range f {
			x.o.simple("@" + s)
		}
	}
}

// unknown is the answer to a subcommand that is not there, and to HELP.
func (x *conn) unknown(a []string, help string) {
	if len(a) == 2 && strings.EqualFold(a[1], "help") {
		x.o.lines(helps[a[0]]...)
		return
	}
	x.o.fail("ERR Unknown subcommand or wrong number of arguments for '" + a[1][:min(len(a[1]), 128)] + "'. Try " + help)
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
		"ping": ping, "echo": func(x *conn, _ context.Context, a []string) { x.o.bulk(a[1]) }, "quit": func(x *conn, _ context.Context, _ []string) { x.o.ok(); x.bye = true },
		"auth": auth, "hello": hello, "acl": acl, "select": selectDB, "info": info, "command": table, "client": client, "config": config, "debug": debug, "module": module, "memory": memory, "latency": latency,
		"slowlog": slowlog, "lolwut": say("$18\r\nRedis ver. " + version + "\n\r\n"), "time": now, "role": role, "slaveof": slaveof, "replicaof": slaveof, "sync": sync_, "psync": sync_, "replconf": replconf,
		"wait": waitReplicas, "save": save, "bgsave": save, "bgrewriteaof": say("+Background append only file rewriting started\r\n"), "lastsave": func(x *conn, _ context.Context, _ []string) { x.o.int(int(x.st.saved.Unix())) },
		"shutdown": shutdown, "monitor": monitor, "cluster": noCluster, "readonly": noCluster, "readwrite": noCluster, "asking": noCluster, "migrate": migrate, "eval": eval, "evalsha": eval, "script": script,
		"multi": multi, "exec": exec, "discard": discard, "watch": watch, "unwatch": func(x *conn, _ context.Context, _ []string) { x.watch = nil; x.o.ok() },
		"subscribe": subscribe, "psubscribe": subscribe, "unsubscribe": unsubscribe, "punsubscribe": unsubscribe, "publish": publish, "pubsub": pubsub, "post": say(""), "host:": say(""), "pfselftest": say("+OK\r\n"), "pfdebug": say("-ERR Unknown PFDEBUG subcommand 'x'\r\n"),

		"dbsize": func(x *conn, _ context.Context, _ []string) { x.o.int(len(x.st.keys(x.db))) }, "keys": keys, "scan": scan, "del": del, "unlink": del, "exists": exists, "touch": exists, "type": typeOf, "ttl": ttl, "pttl": ttl, "expire": expire, "pexpire": expire,
		"expireat": expire, "pexpireat": expire, "persist": persist, "rename": rename, "renamenx": rename, "randomkey": randomKey, "object": object, "move": move, "swapdb": swapDB, "flushall": flush, "flushdb": flush, "dump": dump, "restore": restore, "restore-asking": restore, "sort": sortKey,

		"get": get, "set": set, "setnx": setnx, "setex": setex, "psetex": setex, "getset": getset, "mset": mset, "msetnx": mset, "mget": mget, "append": appendTo, "strlen": strlen, "getrange": getrange, "substr": getrange, "setrange": setrange,
		"incr": incr, "decr": incr, "incrby": incr, "decrby": incr, "incrbyfloat": incrFloat, "setbit": setbit, "getbit": getbit, "bitcount": bitcount, "bitpos": bitpos, "bitop": bitop, "bitfield": bitfield, "bitfield_ro": bitfield, "pfadd": pfadd, "pfcount": pfcount, "pfmerge": pfmerge, "stralgo": stralgo,

		"lpush": push, "rpush": push, "lpushx": push, "rpushx": push, "lpop": pop, "rpop": pop, "blpop": blpop, "brpop": blpop, "rpoplpush": popPush, "brpoplpush": popPush, "llen": length, "lrange": lrange, "lindex": lindex, "lset": lset, "linsert": linsert, "lrem": lrem, "ltrim": ltrim, "lpos": lpos,
		"sadd": sadd, "srem": srem, "scard": length, "smembers": smembers, "sismember": sismember, "smove": smove, "spop": spop, "srandmember": srandmember, "sinter": combine, "sunion": combine, "sdiff": combine, "sinterstore": combine, "sunionstore": combine, "sdiffstore": combine, "sscan": scanIn,
		"hset": hset, "hmset": hset, "hsetnx": hset, "hget": hget, "hmget": hget, "hgetall": hgetall, "hkeys": hgetall, "hvals": hgetall, "hlen": length, "hexists": hget, "hstrlen": hget, "hdel": hdel, "hincrby": hincr, "hincrbyfloat": hincr, "hscan": scanIn,

		"zadd": zadd, "zincrby": zincrby, "zcard": length, "zscore": zscore, "zrank": zrank, "zrevrank": zrank, "zrem": zrem, "zcount": zcount, "zlexcount": zcount, "zrange": zrange, "zrevrange": zrange, "zrangebyscore": zby, "zrevrangebyscore": zby, "zrangebylex": zby, "zrevrangebylex": zby,
		"zremrangebyrank": zremrange, "zremrangebyscore": zremrange, "zremrangebylex": zremrange, "zpopmin": zpop, "zpopmax": zpop, "bzpopmin": bzpop, "bzpopmax": bzpop, "zunionstore": zstore, "zinterstore": zstore, "zscan": scanIn,
		"geoadd": geoadd, "geodist": geodist, "geohash": geohash, "geopos": geopos, "georadius": georadius, "georadius_ro": georadius, "georadiusbymember": georadius, "georadiusbymember_ro": georadius,

		"xadd": xadd, "xlen": xlen, "xrange": xrange, "xrevrange": xrange, "xdel": xdel, "xtrim": xtrim, "xread": xread, "xreadgroup": xread, "xinfo": xinfo, "xgroup": xgroup, "xack": say(":0\r\n"), "xpending": say("*4\r\n:0\r\n$-1\r\n$-1\r\n*-1\r\n"), "xclaim": say("*0\r\n"), "xsetid": say("+OK\r\n"),
	}
}

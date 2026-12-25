package redis

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const maxSetting = 1024

// choices are the settings that take one of a few words.
var choices = map[string]string{
	"maxmemory-policy": "volatile-lru, volatile-lfu, volatile-random, volatile-ttl, allkeys-lru, allkeys-lfu, allkeys-random, noeviction",
	"loglevel":         "debug, verbose, notice, warning", "appendfsync": "everysec, always, no", "repl-diskless-load": "disabled, on-empty-db, swapdb",
}

// ranges are those of numbers other than 0 to the largest int.
var ranges = map[string][2]int{"maxclients": {1, math.MaxUint32}, "list-max-ziplist-size": {math.MinInt32, math.MaxInt32}, "proto-max-bulk-len": {1 << 20, math.MaxInt}, "slowlog-log-slower-than": {-1, math.MaxInt},
	"latency-monitor-threshold": {0, math.MaxInt}, "lua-time-limit": {0, math.MaxInt}, "slowlog-max-len": {0, math.MaxInt}, "acllog-max-len": {0, math.MaxInt}, "cluster-node-timeout": {0, math.MaxInt}, "tcp-keepalive": {0, math.MaxInt32}, "replica-announce-port": {0, 65535}}

// amounts are the settings that take a size with a unit.
const amounts = " maxmemory client-query-buffer-limit proto-max-bulk-len repl-backlog-size hash-max-ziplist-value stream-node-max-bytes zset-max-ziplist-value hll-sparse-max-bytes auto-aof-rewrite-min-size active-defrag-ignore-bytes "

func amount(s string) (int, bool) {
	l := strings.ToLower(s)
	i := strings.IndexFunc(l, func(r rune) bool { return (r < '0' || r > '9') && r != '-' })
	unit := ""
	if i >= 0 {
		l, unit = l[:i], l[i:]
	}
	n, err := strconv.Atoi(l)
	m := map[string]int{"": 1, "b": 1, "k": 1e3, "kb": 1 << 10, "m": 1e6, "mb": 1 << 20, "g": 1e9, "gb": 1 << 30}[unit]
	return n * m, err == nil && m > 0 && n < 1<<32
}

// setting checks a new value for a setting, which was old, and returns what it becomes or what is wrong with it.
func setting(k, v, old string) (now, wrong string) {
	first, is := settingDefaults[k]
	n, err := strconv.Atoi(v)
	_, number := strconv.Atoi(first)
	switch {
	case !is:
		return "", "unsupported"
	case fixed[k]:
		return "", " - can't set immutable config"
	case len(v) > maxSetting:
		return "", " - argument is too long"
	case choices[k] != "":
		if !slices.Contains(strings.Split(choices[k], ", "), strings.ToLower(v)) {
			return "", " - argument(s) must be one of the following: " + choices[k]
		}
		return strings.ToLower(v), ""
	case first == "yes" || first == "no":
		if !strings.EqualFold(v, "yes") && !strings.EqualFold(v, "no") {
			return "", " - argument must be 'yes' or 'no'"
		}
		return strings.ToLower(v), ""
	case number == nil:
		if strings.Contains(amounts, " "+k+" ") {
			var ok bool
			if n, ok = amount(v); !ok {
				return "", " - argument must be a memory value"
			}
		} else if err != nil {
			return "", " - argument couldn't be parsed into an integer"
		}
		r, ok := ranges[k]
		if !ok {
			r = [2]int{0, math.MaxInt32}
			if strings.Contains(amounts, " "+k+" ") {
				r[1] = math.MaxInt
			}
		}
		if n < r[0] || n > r[1] {
			return "", fmt.Sprintf(" - argument must be between %d and %d inclusive", r[0], r[1])
		}
		if k == "hz" {
			n = min(max(n, 1), 500)
		}
		return strconv.Itoa(n), ""
	}
	switch k {
	case "dbfilename":
		if strings.Contains(v, "/") {
			return "", " - dbfilename can't be a path, just a filename"
		}
	case "save":
		f := strings.Fields(v)
		for i, s := range f {
			if n, err := strconv.Atoi(s); err != nil || n < i%2^1 {
				return "", " - Invalid save parameters"
			}
		}
		if len(f)%2 != 0 {
			return "", " - Invalid save parameters"
		}
		return strings.Join(f, " "), ""
	case "client-output-buffer-limit":
		f := strings.Fields(strings.ToLower(v))
		have := strings.Fields(old)
		if len(f) == 0 || len(f)%4 != 0 {
			return "", " - Wrong number of arguments in buffer limit configuration."
		}
		for i := 0; i < len(f); i += 4 {
			at := slices.Index(have, strings.Replace(f[i], "replica", "slave", 1))
			if at < 0 {
				return "", " - Invalid client class specified in buffer limit configuration."
			}
			for j := 1; j < 4; j++ {
				n, ok := amount(f[i+j])
				if !ok || n < 0 {
					return "", " - Error in hard, soft or soft_seconds setting in buffer limit configuration."
				}
				have[at+j] = strconv.Itoa(n)
			}
		}
		return strings.Join(have, " "), ""
	case "notify-keyspace-events":
		if strings.Trim(v, "Ag$lshzxeKEtmdn") != "" {
			return "", " - Invalid event class character. Use 'Ag$lshzxeKEtmdn'."
		}
		out, all := "", "g$lshzxetd"
		has := func(c rune) bool {
			return strings.ContainsRune(v, c) || strings.Contains(v, "A") && strings.ContainsRune(all, c)
		}
		if !strings.ContainsFunc(all, func(c rune) bool { return !has(c) }) {
			out, all = "A", ""
		}
		for _, c := range all + "KEmn" {
			if has(c) {
				out += string(c)
			}
		}
		return out, ""
	}
	return v, ""
}

func config(x *conn, _ context.Context, a []string) {
	st := x.st
	switch sub := strings.ToLower(a[1]); {
	case sub == "get" && len(a) > 2:
		var out []string
		for _, i := range x.d.Machine.Seed.Rand("redis/settings").Perm(len(settings)) { // in the order of a hash table
			k := settings[i][0]
			if !slices.ContainsFunc(a[2:], func(p string) bool { return glob(strings.ToLower(p), k) }) {
				continue
			}
			v := st.config[k]
			if k == "slaveof" || k == "replicaof" {
				v = st.master
			}
			out = append(out, k, v)
		}
		x.o.pairs(len(out) / 2)
		for _, s := range out {
			x.o.bulk(s)
		}
	case sub == "set" && len(a) > 3 && len(a)%2 == 0:
		x.configure(a[2:])
	case sub == "set" && len(a) > 3:
		x.o.fail(syntax)
	case (sub == "rewrite" || sub == "resetstat") && len(a) == 2:
		x.o.ok()
	default:
		x.unknown(a)
	}
}

// configure sets names to values, which come by turns: all of them, or none if one is wrong.
func (x *conn) configure(l []string) {
	st, now := x.st, map[string]string{}
	for i := 0; i < len(l); i += 2 {
		k := strings.ToLower(l[i])
		v, wrong := setting(k, l[i+1], st.config[k])
		if _, is := settingDefaults[k]; is {
			wire.Note(x.c.Sess, "redis.config_set", "name", k, "value", l[i+1])
		}
		if wrong == "unsupported" {
			x.o.fail("ERR Unknown option or number of arguments for CONFIG SET - '" + l[i] + "'")
			return
		}
		if k == "dir" && wrong == "" {
			v = vfs.Abs(st.config["dir"], v)
			if m := x.chdir(v); m != "" {
				wrong = " - " + m
			}
		}
		if wrong != "" {
			x.o.fail("ERR CONFIG SET failed (possibly related to argument '" + l[i] + "')" + wrong)
			return
		}
		now[k] = strings.Clone(v)
	}
	for k, v := range now {
		if k == "requirepass" {
			st.lock(v)
		}
		st.config[k] = v
		for _, p := range [][2]string{{"slave", "replica"}, {"replica", "slave"}, {"ziplist", "listpack"}, {"listpack", "ziplist"}} { // the old names mean the same
			if o := strings.Replace(k, p[0], p[1], 1); o != k && settingDefaults[o] != "" {
				st.config[o] = v
			}
		}
	}
	st.q.Add(0)
	x.o.ok()
}

// chdir reports why the server cannot work in a directory. The ones that attackers know from other systems are made.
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
	switch bg := strings.EqualFold(a[0], "bgsave"); {
	case bg && (len(a) > 2 || len(a) == 2 && !strings.EqualFold(a[1], "schedule")), !bg && len(a) > 1:
		x.o.fail(syntax)
	case !x.write(strings.ToUpper(a[0])) && !bg:
		x.o.raw("-ERR\r\n")
	case bg:
		x.o.simple("Background saving started")
	default:
		x.o.ok()
	}
}

// write puts the database where CONFIG SET dir and dbfilename say, which is how attackers write cron jobs and keys.
func (x *conn) write(via string) bool {
	dir, file := x.st.config["dir"], x.st.config["dbfilename"]
	name := path.Join(dir, file)
	b := x.st.dump(x.d.Machine.Seed, "", time.Now())
	x.st.saved, x.st.dirty = time.Now(), 0
	err := wire.FS(x.d, x.c.Sess).WriteFile(name, b, 0o644)
	if name == "/var/lib/redis/dump.rdb" {
		return err == nil
	}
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
	return err == nil
}

func (x *conn) replid() string {
	return x.d.Machine.Seed.Hex("redis/replid/"+strconv.FormatInt(x.d.Machine.Boot.Unix(), 10), 40)
}

// sync_ gives a replica the whole database.
func sync_(x *conn, _ context.Context, a []string) {
	if x.o.Len() > 0 {
		x.o.fail("ERR SYNC and PSYNC are invalid with pending output")
		return
	}
	if a[0] == "psync" {
		x.o.simple("FULLRESYNC " + x.replid() + " 0")
	}
	b := x.st.dump(x.d.Machine.Seed, x.replid(), time.Now())
	x.o.raw("$" + strconv.Itoa(len(b)) + "\r\n" + string(b))
	wire.Dumped(x.c.Sess, "redis", strings.ToUpper(a[0]), len(b))
	wire.Note(x.c.Sess, "db.dump", "via", "redis "+strings.ToUpper(a[0]), "size", len(b))
}

func replconf(x *conn, _ context.Context, a []string) {
	switch {
	case len(a)%2 == 0:
		x.o.fail(syntax)
	case len(a) > 1 && strings.EqualFold(a[1], "ack"):
	default:
		x.o.ok()
	}
}

func waitReplicas(x *conn, ctx context.Context, a []string) {
	n, ok := x.whole(a[1])
	if !ok {
		return
	}
	ms, err := strconv.Atoi(a[2])
	switch {
	case err != nil:
		x.o.fail("ERR timeout is not an integer or out of range")
		return
	case ms < 0:
		x.o.fail("ERR timeout is negative")
		return
	case ms == 0 || ms > 300_000:
		ms = 300_000
	}
	for until := time.Now().Add(time.Duration(ms) * time.Millisecond); n > 0 && x.wait(ctx, until); {
	}
	x.o.int(0)
}

func slaveof(x *conn, _ context.Context, a []string) {
	defer x.st.q.Add(0)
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
		x.o.pair("slave", h)
		n, _ := strconv.Atoi(p)
		x.o.int(n)
		x.o.bulk("connecting")
		x.o.int(-1)
		return
	}
	x.o.array(3)
	x.o.bulk("master")
	x.o.int(0)
	x.o.array(0)
}

// modules lists what is loaded.
func (o *out) modules(l []string) {
	o.array(len(l))
	for _, m := range l {
		o.pairs(2)
		o.pair("name", m)
		o.bulk("ver")
		o.int(1)
	}
}

func module(x *conn, _ context.Context, a []string) {
	st := x.st
	defer st.q.Add(0)
	switch sub := strings.ToLower(a[1]); {
	case sub == "list" && len(a) == 2:
		x.o.modules(st.modules)
	case sub == "load" && len(a) > 2:
		f := wire.FS(x.d, x.c.Sess)
		name := vfs.Abs(st.config["dir"], a[2])
		b, err := f.ReadFile(name)
		// A library that a "master" was going to send counts as there, so that we see what it was for.
		ok := err == nil || st.master != "" || st.config["dbfilename"] == path.Base(name)
		what := []any{"file", a[2], "args", strings.Join(a[3:], " "), "accepted", ok}
		if len(b) > 0 {
			sum, saved := x.d.Quarantine.Put(b)
			what = append(what, "sha256", sum, "size", len(b), "saved", saved)
		}
		wire.Note(x.c.Sess, "redis.module_load", what...)
		if !ok || len(st.modules) >= 16 {
			x.o.fail("ERR Error loading the extension. Please check the server logs.")
			return
		}
		x.c.Sess.Tag("rce")
		if !slices.Contains(st.modules, "system") {
			st.modules = append(st.modules, "system")
		}
		x.o.ok()
	case sub == "unload" && len(a) == 3:
		if i := slices.Index(st.modules, a[2]); i >= 0 {
			st.modules = slices.Delete(st.modules, i, i+1)
			x.o.ok()
			return
		}
		x.o.fail("ERR Error unloading module: no such module with that name")
	default:
		x.unknown(a)
	}
}

// free lets go of the store while f runs, which may take long or come back here as another client.
func (x *conn) free(f func()) {
	x.st.mu.Unlock()
	defer x.st.mu.Lock()
	f()
}

// extension runs a command of the library that attackers load. All of them call it the same.
func (x *conn) extension(ctx context.Context, name string, a []string) bool {
	if len(x.st.modules) == 0 || len(a) < 2 || x.user == "" {
		return false
	}
	switch name {
	case "system.exec", "shell.exec", "system.eval", "sys.exec":
		var out, errs string
		x.free(func() { out, errs, _ = wire.Run(ctx, x.d, x.c.Sess, "root", "redis "+name, a[1], "") })
		x.o.bulk(out + errs)
	case "system.rev", "system.bind":
		wire.Forward(x.c.Sess, strings.Join(a[1:min(len(a), 3)], ":"), "redis "+name)
		x.o.ok()
	default:
		return false
	}
	return true
}

// kill hangs up on a client, which may be the one that asks.
func (x *conn) kill(by *conn) {
	if x == by {
		x.bye = true
		return
	}
	_ = x.c.Close()
}

func client(x *conn, _ context.Context, a []string) {
	// kinds a client may be of
	of := func(kind string) (func(*conn) bool, bool) {
		switch strings.ToLower(kind) {
		case "normal":
			return func(c *conn) bool { return len(c.topics) == 0 }, true
		case "pubsub":
			return func(c *conn) bool { return len(c.topics) > 0 }, true
		case "master", "replica", "slave":
			return func(*conn) bool { return false }, true
		}
		x.o.fail("ERR Unknown client type '" + kind[:min(len(kind), 128)] + "'")
		return nil, false
	}
	x.last = "client"
	switch sub := strings.ToLower(a[1]); {
	case sub == "list" && (len(a) == 2 || len(a) == 4 && strings.EqualFold(a[2], "type")):
		want := func(*conn) bool { return true }
		if len(a) == 4 {
			var ok bool
			if want, ok = of(a[3]); !ok {
				return
			}
		}
		var b strings.Builder
		for _, c := range x.st.clients {
			if want(c) {
				b.WriteString(c.line(x))
			}
		}
		x.o.bulk(b.String())
	case sub == "id" && len(a) == 2:
		x.o.int(x.id)
	case sub == "getname" && len(a) == 2:
		if x.name == "" {
			x.o.null()
			return
		}
		x.o.bulk(x.name)
	case sub == "setname" && len(a) == 3:
		if x.call(a[2]) {
			x.o.ok()
		}
	case sub == "kill" && len(a) == 3:
		for _, c := range x.st.clients {
			if c.c.Sess.Src.String() == a[2] {
				c.kill(x)
				x.o.ok()
				return
			}
		}
		x.o.fail("ERR No such client")
	case sub == "kill" && len(a) > 3:
		if len(a)%2 != 0 {
			x.o.fail(syntax)
			return
		}
		skip := true
		var tests []func(*conn) bool
		for i := 2; i < len(a); i += 2 {
			v := a[i+1]
			switch strings.ToLower(a[i]) {
			case "id":
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 {
					x.o.fail("ERR client-id should be greater than 0")
					return
				}
				tests = append(tests, func(c *conn) bool { return c.id == n })
			case "type":
				t, ok := of(v)
				if !ok {
					return
				}
				tests = append(tests, t)
			case "addr":
				tests = append(tests, func(c *conn) bool { return c.c.Sess.Src.String() == v })
			case "user":
				if x.st.users[v] == nil {
					x.o.fail("ERR No such user '" + v[:min(len(v), 128)] + "'")
					return
				}
				tests = append(tests, func(c *conn) bool { return c.user == v })
			case "skipme":
				if !strings.EqualFold(v, "yes") && !strings.EqualFold(v, "no") {
					x.o.fail(syntax)
					return
				}
				skip = strings.EqualFold(v, "yes")
			default:
				x.o.fail(syntax)
				return
			}
		}
		n := 0
		for _, c := range x.st.clients {
			if (c != x || !skip) && !slices.ContainsFunc(tests, func(t func(*conn) bool) bool { return !t(c) }) {
				c.kill(x)
				n++
			}
		}
		x.o.int(n)
	case sub == "reply" && len(a) == 3:
		switch strings.ToLower(a[2]) {
		case "on":
			x.mute = 0
			x.o.ok()
		case "off":
			x.mute = math.MaxInt
		case "skip":
			x.mute = 2 // this answer, and the next
		default:
			x.o.fail(syntax)
		}
	case sub == "pause" && len(a) == 3:
		switch n, err := strconv.Atoi(a[2]); {
		case err != nil:
			x.o.fail("ERR timeout is not an integer or out of range")
		case n < 0:
			x.o.fail("ERR timeout is negative")
		default:
			x.o.ok()
		}
	case sub == "tracking" && len(a) > 2, sub == "caching" && len(a) == 3:
		x.o.ok()
	case sub == "unblock" && (len(a) == 3 || len(a) == 4), sub == "getredir" && len(a) == 2:
		x.o.int(0)
	default:
		x.unknown(a)
	}
}

func memory(x *conn, _ context.Context, a []string) {
	st := x.st
	switch sub := strings.ToLower(a[1]); {
	case sub == "usage" && len(a) > 2:
		if len(a) != 3 && (len(a) != 5 || !strings.EqualFold(a[3], "samples")) {
			x.o.fail(syntax)
			return
		}
		if len(a) == 5 {
			if _, ok := x.whole(a[4]); !ok {
				return
			}
		}
		v := st.get(x.db, a[2])
		if v == nil {
			x.o.null()
			return
		}
		n := 24 + given(room(a[2])+1)
		switch {
		case v.kind != "string":
			n += v.size() - 96 + 128
		case v.encoding() == "embstr":
			n += given(16 + len(v.s) + 4)
		case v.encoding() == "raw":
			n += 16 + given(room(v.s)+1)
		default:
			n += 16
		}
		x.o.int(n)
	case sub == "doctor" && len(a) == 2:
		x.o.bulk("Hi Sam, this instance is empty or is using very little memory, my issues detector can't be used in these conditions. Please, leave for your mission on Earth and fill it with some data. The new Sam and I will be back to our programming as soon as I finished rebooting.\n")
	case sub == "purge" && len(a) == 2:
		x.o.ok()
	case sub == "malloc-stats" && len(a) == 2:
		x.o.bulk("___ Begin jemalloc statistics ___\nVersion: \"5.3.0-0-g54eaed1d8b56b1aa528be3bdd1877e59c56fa90c\"\nBuild-time option settings\n  config.cache_oblivious: true\n  config.debug: false\n  config.fill: true\n--- End jemalloc statistics ---\n")
	case sub == "stats" && len(a) == 2:
		h, count := st.heap(x.d.Machine.Seed), 0
		var dbs []int
		for db := range st.db {
			if n := len(st.keys(db)); n > 0 {
				dbs, count = append(dbs, db), count+n
			}
		}
		x.o.pairs(25 + len(dbs))
		show := func(kv ...any) {
			for i, v := range kv {
				switch v := v.(type) {
				case string:
					x.o.bulk(v)
				case int:
					x.o.int(v)
				case float64:
					x.o.float(v)
				default:
					_ = i
				}
			}
		}
		ratio := func(a, b int64) float64 { return float64(a) / float64(b) }
		show("peak.allocated", int(h.peak), "total.allocated", int(h.used), "startup.allocated", startUsed, "replication.backlog", 0, "clients.slaves", 0, "clients.normal", 20496*len(st.clients), "aof.buffer", 0, "lua.caches", len(st.scripts)*120)
		for _, db := range dbs {
			show("db." + strconv.Itoa(db))
			x.o.pairs(2)
			show("overhead.hashtable.main", 72*len(st.db[db]), "overhead.hashtable.expires", 32)
		}
		show("overhead.total", int(h.over), "keys.count", count, "keys.bytes-per-key", (int(h.used)-startUsed)/max(1, count), "dataset.bytes", int(h.used-h.over), "dataset.percentage", 100*ratio(h.used-h.over, h.used-startUsed), "peak.percentage", 100*ratio(h.used, h.peak),
			"allocator.allocated", int(h.mine), "allocator.active", int(h.active), "allocator.resident", int(h.resident), "allocator-fragmentation.ratio", ratio(h.active, h.mine), "allocator-fragmentation.bytes", int(h.active-h.mine),
			"allocator-rss.ratio", ratio(h.resident, h.active), "allocator-rss.bytes", int(h.resident-h.active), "rss-overhead.ratio", ratio(h.rss, h.resident), "rss-overhead.bytes", int(h.rss-h.resident), "fragmentation", ratio(h.rss, h.used), "fragmentation.bytes", int(h.rss-h.used))
	default:
		x.unknown(a)
	}
}

// given is the size of the block that jemalloc hands out for n bytes.
func given(n int) int {
	if n <= 8 {
		return 8
	}
	step := 16
	for step*8 < n { // four sizes to each doubling
		step *= 2
	}
	return (n + step - 1) / step * step
}

// room is what the allocator gives for a string.
func room(s string) int {
	h := 2
	if len(s) >= 32 {
		h = 4
	}
	return len(s) + h
}

// used is what the server says it has allocated.
func (s *store) used(seed identity.Seed) int {
	n := startUsed + 18_000 + seed.Int("redis/mem/used", 90_000) + (96+seed.Int("redis/mem/call", 40)*8)*s.calls%4096
	for db := range s.db {
		for k, v := range s.db[db] {
			n += v.size() + len(k)
		}
	}
	return n
}

const startUsed = 876_336 // as the build of Ubuntu 24.04 has it

func latency(x *conn, _ context.Context, a []string) {
	switch sub := strings.ToLower(a[1]); {
	case sub == "latest" && len(a) == 2, sub == "history" && len(a) == 3:
		x.o.array(0)
	case sub == "doctor" && len(a) == 2:
		x.o.bulk("I'm sorry, Dave, I can't do that. Latency monitoring is disabled in this Redis instance. You may use \"CONFIG SET latency-monitor-threshold <milliseconds>.\" in order to enable it. If we weren't in a deep space mission I'd suggest to take a look at https://redis.io/topics/latency-monitor.\n")
	case sub == "graph" && len(a) == 3:
		x.o.fail("ERR No samples available for event '" + a[2][:min(len(a[2]), 128)] + "'")
	case sub == "reset":
		x.o.int(0)
	default:
		x.unknown(a)
	}
}

func slowlog(x *conn, _ context.Context, a []string) {
	switch sub := strings.ToLower(a[1]); {
	case sub == "get" && len(a) < 4:
		if len(a) == 3 {
			if _, ok := x.whole(a[2]); !ok {
				return
			}
		}
		x.o.array(0)
	case sub == "len" && len(a) == 2:
		x.o.int(0)
	case sub == "reset" && len(a) == 2:
		x.o.ok()
	default:
		x.unknown(a)
	}
}

func now(x *conn, _ context.Context, _ []string) {
	t := time.Now()
	x.o.list(strconv.FormatInt(t.Unix(), 10), strconv.Itoa(t.Nanosecond()/1000))
}

// shutdown ends every connection of the source's. The service manager starts the server again at once.
func shutdown(x *conn, _ context.Context, a []string) {
	if len(a) > 2 || len(a) == 2 && !strings.EqualFold(a[1], "save") && !strings.EqualFold(a[1], "nosave") {
		x.o.fail(syntax)
		return
	}
	if len(a) == 2 && strings.EqualFold(a[1], "save") || len(a) == 1 && x.st.config["save"] != "" {
		x.write("SHUTDOWN")
	}
	for _, c := range x.st.clients {
		c.kill(x)
	}
}

func migrate(x *conn, _ context.Context, a []string) {
	wire.Forward(x.c.Sess, a[1]+":"+a[2], "redis MIGRATE")
	for _, i := range []int{4, 5} {
		if _, ok := x.whole(a[i]); !ok {
			return
		}
	}
	ks := []string{a[3]}
	if i := slices.IndexFunc(a, func(s string) bool { return strings.EqualFold(s, "keys") }); i > 5 && a[3] == "" {
		ks = a[i+1:]
	}
	if !slices.ContainsFunc(ks, func(k string) bool { return x.st.get(x.db, k) != nil }) {
		x.o.simple("NOKEY")
		return
	}
	x.o.fail("IOERR error or timeout writing to target instance")
}

func debug(x *conn, ctx context.Context, a []string) {
	if x.st.config["enable-debug-command"] != "yes" { // as CONFIG GET says, and nobody can change it there
		x.o.fail("ERR DEBUG command not allowed. If the enable-debug-command option is set to \"local\", you can run it from a local connection, otherwise you need to set this option in the configuration file, and then restart the server.")
		return
	}
	switch sub := strings.ToLower(a[1]); {
	case sub == "help" && len(a) == 2:
		x.unknown(a)
	case sub == "sleep" && len(a) == 3:
		n, _ := strconv.ParseFloat(a[2], 64)
		if n > 0 { // not nan either
			x.free(func() { wire.Sleep(ctx, time.Duration(min(n, 30)*float64(time.Second))) })
		}
		x.o.ok()
	case slices.Contains([]string{"segfault", "panic", "restart", "crash-and-recover", "oom", "assert"}, sub):
		shutdown(x, ctx, []string{"shutdown", "nosave"})
	case sub == "object" && len(a) > 2:
		v := x.st.get(x.db, a[2])
		if v == nil {
			x.o.fail("ERR no such key")
			return
		}
		x.o.simple(fmt.Sprintf("Value at:0x7f%010x refcount:1 encoding:%s serializedlength:%d lru:%d lru_seconds_idle:%d", uint64(scatter(a[2]))<<4, v.encoding(), len(v.payload())-10, time.Now().Unix()&0xffffff, 0))
	case sub == "error" && len(a) == 3:
		x.o.fail(a[2])
	case sub == "reload", sub == "loadaof", sub == "log" && len(a) == 3, sub == "set-active-expire" && len(a) == 3, sub == "aof-flush-sleep", sub == "change-repl-id":
		x.o.ok()
	default:
		x.o.fail("ERR unknown subcommand or wrong number of arguments for '" + a[1][:min(len(a[1]), 128)] + "'. Try DEBUG HELP.")
	}
}

func ping(x *conn, _ context.Context, a []string) {
	switch {
	case len(a) > 2:
		x.o.fail("ERR wrong number of arguments for 'ping' command")
	case len(x.topics) > 0 && !x.o.v3:
		x.o.list("pong", cmp.Or(strings.Join(a[1:], ""), ""))
	case len(a) == 2:
		x.o.bulk(a[1])
	default:
		x.o.simple("PONG")
	}
}

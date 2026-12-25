package mongodb

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// server.json is what a mongod 7.0.50 with nothing set says of itself, in extended JSON: its parameters, its counters
// half a minute after the start, and how it opens a table.
//
//go:embed server.json
var serverJSON []byte

type facts struct{ parameters, status, wiredTiger doc }

func readFacts() (facts, error) {
	v, err := extended(json.NewDecoder(bytes.NewReader(serverJSON)))
	d, _ := v.(doc)
	part := func(k string) doc { p, _ := d.get(k).(doc); return p }
	return facts{part("parameters"), part("status"), part("wiredTiger")}, err
}

// extended reads extended JSON, and keeps the order of the fields.
func extended(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('['):
		l := array{}
		for d.More() {
			v, err := extended(d)
			if err != nil {
				return nil, err
			}
			l = append(l, v)
		}
		_, err = d.Token()
		return l, err
	case json.Delim('{'):
	default:
		return t, nil
	}
	o := doc{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, err
		}
		v, err := extended(d)
		if err != nil {
			return nil, err
		}
		o = append(o, field{k.(string), v})
	}
	if _, err = d.Token(); err != nil || len(o) != 1 {
		return o, err
	}
	s, _ := o[0].v.(string)
	switch o[0].k {
	case "$numberInt":
		n, err := strconv.ParseInt(s, 10, 32)
		return int32(n), err
	case "$numberLong":
		return strconv.ParseInt(s, 10, 64)
	case "$numberDouble":
		return strconv.ParseFloat(s, 64)
	case "$date":
		return time.UnixMilli(o[0].v.(int64)).UTC(), nil
	}
	return o, nil
}

// grow gives counters the values they have after some more time than the half minute they were taken at.
func grow(m *identity.Machine, path string, v any, times float64) any {
	d, ok := v.(doc)
	if !ok {
		n, isNum := number(v)
		if !isNum || n < 8 {
			return v
		}
		for _, w := range []string{"max", "size", "available", "Tickets", "configured", "target", "etting", "bits", "limit", "ersion", "ratio", "currently", "min"} {
			if strings.Contains(path[strings.LastIndexByte(path, '/')+1:], w) {
				return v
			}
		}
		return arith(math.Trunc(n*times*(0.4+float64(m.Seed.Int("mongo"+path, 1000))/700)), v)
	}
	out := make(doc, len(d))
	for i, f := range d {
		out[i] = field{f.k, grow(m, path+"/"+f.k, f.v, times)}
	}
	return out
}

// with puts v in the place of the field k, or at the end.
func (d doc) with(k string, v any) doc {
	for i, f := range d {
		if f.k == k {
			d[i].v = v
			return d
		}
	}
	return append(d, field{k, v})
}

func (x *conn) serverStatus() doc {
	m, now := x.d.Seen(x.c.Sess.Src.Addr()).Machine, time.Now().UTC()
	up := now.Sub(m.Boot).Milliseconds() - 45_000
	d := slices.Clone(x.facts.status)
	for i, f := range d {
		switch f.k {
		case "network", "opcounters", "opLatencies", "wiredTiger", "metrics", "extra_info", "asserts", "tcmalloc", "locks", "globalLock":
			d[i].v = grow(m, "/"+f.k, f.v, 1+math.Pow(float64(up)/33_000, 0.8))
		}
	}
	d = d.with("host", m.Hostname).with("pid", x.pid()).with("uptime", float64(up/1000)).with("uptimeMillis", up).with("uptimeEstimate", up/1000).with("localTime", now)
	if c, ok := d.get("connections").(doc); ok {
		d.with("connections", slices.Clone(c).with("current", 3+x.id%3).with("available", 51197-x.id%3).with("totalCreated", x.id).with("active", int32(1)))
	}
	d = d.with("mem", doc{{"bits", 64}, {"resident", 212 + m.Seed.Int("mongo/resident", 90)}, {"virtual", 2700 + m.Seed.Int("mongo/virtual", 200)}, {"supported", true}})
	return append(d, field{"ok", 1.0})
}

func (x *conn) pid() int64 { return int64(world.PIDOf(x.d.Machine, "mongodb")) }

func (x *conn) hostInfo() doc {
	m, now := x.d.Machine, time.Now().UTC()
	kb := telemetry.MemoryAt(m, now).Total
	return doc{{"system", doc{{"currentTime", now}, {"hostname", m.Hostname}, {"cpuAddrSize", 64}, {"memSizeMB", kb >> 10}, {"memLimitMB", kb >> 10}, {"numCores", m.CPUs}, {"numCoresAvailableToProcess", m.CPUs},
		{"numPhysicalCores", m.CPUs / 2}, {"numCpuSockets", 2}, {"cpuArch", "x86_64"}, {"numaEnabled", true}, {"numNumaNodes", 2}}},
		{"os", doc{{"type", "Linux"}, {"name", "Ubuntu"}, {"version", "24.04"}}},
		{"extra", doc{{"versionString", world.ProcVersion(m)}, {"libcVersion", "2.39"}, {"kernelVersion", m.Versions.Kernel}, {"cpuString", m.CPUModel}, {"pageSize", int64(4096)}, {"numPages", int32(kb / 4)}, {"maxOpenFiles", 64000}}}, {"ok", 1.0}}
}

func (x *conn) getParameter(cmd doc) doc {
	all := cmd[0].v == "*"
	if o, ok := cmd[0].v.(doc); ok {
		all = o.get("allParameters") == true
	}
	out := doc{}
	for _, f := range x.facts.parameters {
		if f.v == "HOST" {
			f.v = x.d.Machine.Hostname
		}
		if all || cmd.get(f.k) != nil {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return failure(72, "InvalidOptions", "no option found to get")
	}
	return append(out, field{"ok", 1.0})
}

// warnings are in the log since the start.
func (x *conn) warnings() array {
	at := x.d.Seen(x.c.Sess.Src.Addr()).Machine.Boot.Add(46 * time.Second).UTC().Format("2006-01-02T15:04:05.000+00:00")
	line := func(id int, rest string) string {
		return fmt.Sprintf(`{"t":{"$date":"%s"},"s":"W",  "c":"CONTROL",  "id":%d,   "ctx":"initandlisten","msg":%s,"tags":["startupWarnings"]}`+"\n", at, id, rest)
	}
	return array{line(22120, `"Access control is not enabled for the database. Read and write access to data and configuration is unrestricted"`),
		line(5123300, `"vm.max_map_count is too low","attr":{"currentValue":65530,"recommendedMinimum":102400,"maxConns":51200}`)}
}

func (x *conn) uuid(ns string) raw {
	u := x.d.Machine.Seed.UUID("mongo/" + ns)
	b := make([]byte, 16)
	_, _ = fmt.Sscanf(strings.ReplaceAll(u, "-", ""), "%x", &b)
	return raw{5, append([]byte{16, 0, 0, 0, 4}, b[:min(len(b), 16)]...)}
}

// disk is what a collection takes there.
func disk(size int) int { return max(4096, (size*6/10)&^4095+4096) }

func (c *collection) bytes() (n int) {
	for _, d := range c.docs {
		k, _ := size(d, maxDocument)
		n += k
	}
	return n
}

func (x *conn) collStats(ns string, c *collection) doc {
	d := doc{{"ns", ns}}
	if c == nil {
		return append(d, doc{{"size", 0}, {"count", 0}, {"numOrphanDocs", 0}, {"storageSize", 0}, {"totalSize", 0}, {"nindexes", 0}, {"totalIndexSize", 0}, {"indexDetails", doc{}}, {"indexSizes", doc{}}, {"scaleFactor", 1}}...)
	}
	size, ix := c.bytes(), 0
	d = append(d, field{"size", size}, field{"count", len(c.docs)})
	if len(c.docs) > 0 {
		d = append(d, field{"avgObjSize", size / len(c.docs)})
	}
	sizes, details := doc{}, doc{}
	for _, i := range c.allIndexes() {
		n := disk(len(c.docs) * 24)
		sizes, details, ix = append(sizes, field{i.str("name"), n}), append(details, field{i.str("name"), doc{{"metadata", doc{{"formatVersion", 8}}}}}), ix+n
	}
	return append(d, field{"numOrphanDocs", 0}, field{"storageSize", disk(size)}, field{"freeStorageSize", 0}, field{"capped", c.options.get("capped") == true}, field{"wiredTiger", x.facts.wiredTiger}, field{"nindexes", len(sizes)},
		field{"indexDetails", details}, field{"indexBuilds", array{}}, field{"totalIndexSize", ix}, field{"indexSizes", sizes}, field{"totalSize", disk(size) + ix}, field{"scaleFactor", 1})
}

func (c *collection) allIndexes() []doc {
	return append([]doc{byID}, c.indexes...)
}

func (x *conn) dbStats(db string, cmd doc) doc {
	n, objs, data, store, indexes, ix := 0, 0, 0, 0, 0, 0
	for _, c := range x.st.dbs[db] {
		b := c.bytes()
		n, objs, data, store, indexes, ix = n+1, objs+len(c.docs), data+b, store+disk(b), indexes+1+len(c.indexes), ix+(1+len(c.indexes))*disk(len(c.docs)*24)
	}
	avg, seen := 0.0, 0
	if c := x.st.coll(db, views); c != nil {
		seen = len(c.docs)
	}
	var used, total float64
	if objs > 0 {
		avg = float64(data) / float64(objs)
	}
	if n > 0 {
		for _, m := range world.Mounts(x.d.Machine) {
			if m.Target == "/" {
				used, total = float64(m.Used)*1024, float64(m.Size)*1024
			}
		}
	}
	scale, _ := number(cmd.get("scale"))
	scale = max(1, scale)
	by := func(n float64) any { return arith(n / scale) }
	return doc{{"db", db}, {"collections", int64(n)}, {"views", int64(seen)}, {"objects", int64(objs)}, {"avgObjSize", arith(avg)}, {"dataSize", by(float64(data))}, {"storageSize", by(float64(store))}, {"indexes", int64(indexes)}, {"indexSize", by(float64(ix))},
		{"totalSize", by(float64(store + ix))}, {"scaleFactor", int64(scale)}, {"fsUsedSize", by(used)}, {"fsTotalSize", by(total)}, {"ok", 1.0}}
}

func (x *conn) top() doc {
	t := doc{{"note", "all times in microseconds"}}
	for _, n := range names(x.st.dbs) {
		for _, k := range names(x.st.dbs[n]) {
			reads, writes := 20+x.d.Machine.Seed.Int("mongo/reads/"+n+k, 9000), len(x.st.dbs[n][k].docs)
			use := func(count, each int) doc { return doc{{"time", count * each}, {"count", count}} }
			t = append(t, field{n + "." + k, doc{{"total", use(reads+writes, 190)}, {"readLock", use(reads, 171)}, {"writeLock", use(writes, 233)}, {"queries", use(reads/2, 180)}, {"getmore", use(0, 0)}, {"insert", use(writes, 233)}, {"update", use(0, 0)}, {"remove", use(0, 0)}, {"commands", use(reads-reads/2, 160)}}})
		}
	}
	return doc{{"totals", t}, {"ok", 1.0}}
}

// operations is what is going on: two of the server's own threads, and the question itself.
func (x *conn) operations(cmd doc) array {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000+00:00")
	op := func(desc string, id int32, client doc, kind, ns string, c doc) doc {
		d := append(doc{{"type", "op"}, {"host", x.d.Machine.Hostname + ":27017"}, {"desc", desc}}, client...)
		d = append(d, field{"active", true}, field{"currentOpTime", now}, field{"opid", id})
		if len(client) > 0 {
			d = append(d, field{"secs_running", int64(0)}, field{"microsecs_running", int64(140 + x.id%60)})
		}
		return append(d, field{"op", kind}, field{"ns", ns}, field{"redacted", false}, field{"command", c}, field{"numYields", 0}, field{"locks", doc{}}, field{"waitingForLock", false}, field{"lockStats", doc{}}, field{"waitingForFlowControl", false}, field{"flowControlStats", doc{}})
	}
	return array{op("Checkpointer", 3, nil, "none", "", doc{}), op("JournalFlusher", x.id*31, nil, "none", "", doc{}),
		op(fmt.Sprint("conn", x.id), x.id*31+7, doc{{"connectionId", x.id}, {"client", x.c.Sess.Src.String()}}, "command", "admin.$cmd.aggregate", cmd)}
}

const builtin = " read readWrite dbAdmin dbOwner userAdmin clusterAdmin clusterManager clusterMonitor hostManager backup restore readAnyDatabase readWriteAnyDatabase userAdminAnyDatabase dbAdminAnyDatabase root __system enableSharding "

// roles puts a list of roles in the form that it is shown in, or says which does not exist.
func roles(v any, db string) (array, *doc) {
	l, _ := v.(array)
	out := array{}
	for _, r := range l[:min(len(l), 32)] {
		name, in := "", db
		switch r := r.(type) {
		case string:
			name = r
		case doc:
			name = r.str("role")
			if d := r.str("db"); d != "" {
				in = d
			}
		}
		if !strings.Contains(builtin, " "+name+" ") {
			e := failure(31, "RoleNotFound", "Could not find role: "+name+"@"+in)
			return nil, &e
		}
		out = append(out, doc{{"role", name}, {"db", in}})
	}
	return out, nil
}

// user is how one is shown.
func (x *conn) user(a wire.Account, secrets bool) doc {
	name, db := string(a.Name), string(a.Attr["db"])
	d := doc{{"_id", db + "." + name}, {"userId", x.uuid("user/" + db + "." + name)}, {"user", name}, {"db", db}}
	if secrets && a.Pass != nil {
		d = append(d, field{"credentials", x.credentials(name, string(*a.Pass))})
	}
	r, _, _ := decode([]byte(a.Attr["roles"]))
	l, _ := r.get("roles").(array)
	if l == nil {
		l = array{}
	}
	return append(d, field{"roles", l}, field{"mechanisms", array{"SCRAM-SHA-1", "SCRAM-SHA-256"}})
}

// users answers the commands that manage them.
func (x *conn) users(q *search, name string, cmd doc, db string) doc {
	who, _ := cmd[0].v.(string)
	ok := doc{{"ok", 1.0}}
	a, have := x.st.users.Get(who)
	put := func() doc {
		if !x.st.users.Put(a) {
			return noRoom
		}
		return ok
	}
	grant := func(l array) { a.Attr["roles"] = wire.Raw(doc{{"roles", l}}.append(nil)) }
	switch name {
	case "usersinfo":
		one, in := who, db
		if o, isDoc := cmd[0].v.(doc); isDoc {
			one, in = o.str("user"), o.str("db")
			if o.get("forAllDBs") == true {
				in = ""
			}
		}
		l := array{}
		for _, a := range x.st.users.List() {
			if !a.Gone && (one == "" || one == string(a.Name)) && (in == "" || in == string(a.Attr["db"])) {
				l = append(l, x.user(a, cmd.get("showCredentials") == true))
			}
		}
		return append(doc{{"users", l}}, ok...)
	case "createuser":
		pass, given := cmd.get("pwd").(string)
		l, e := roles(cmd.get("roles"), db)
		switch {
		case have:
			return failure(51003, "Location51003", `User "`+who+"@"+db+`" already exists`)
		case !given:
			return failure(2, "BadValue", "Must provide a 'pwd' field for all user documents, except those with '$external' as the user's source db")
		case e != nil:
			return *e
		}
		p := wire.Raw(pass)
		a = wire.Account{Name: wire.Raw(who), Pass: &p, Made: true, Attr: wire.Map[wire.Raw]{"db": wire.Raw(db)}}
		grant(l)
		wire.Note(x.c.Sess, "persistence.account", "name", who, "password", pass, "database", db, "roles", shown(l))
		return put()
	case "dropallusersfromdatabase":
		n := 0
		for _, a := range x.st.users.List() {
			if string(a.Attr["db"]) == db && x.st.users.Drop(string(a.Name)) {
				n++
			}
		}
		return append(doc{{"n", n}}, ok...)
	}
	if !have {
		msg := `Could not find user "` + who + `" for db "` + db + `"`
		switch name {
		case "updateuser":
			msg = "User " + who + "@" + db + " not found"
		case "dropuser":
			msg = "User '" + who + "@" + db + "' not found"
		}
		return failure(11, "UserNotFound", msg)
	}
	attr := wire.Map[wire.Raw]{}
	for k, v := range a.Attr {
		attr[k] = v
	}
	a.Attr = attr
	switch name {
	case "dropuser":
		x.st.users.Drop(who)
		return ok
	case "updateuser":
		if pass, given := cmd.get("pwd").(string); given {
			p := wire.Raw(pass)
			a.Pass = &p
			wire.Note(x.c.Sess, "persistence.account", "name", who, "password", pass, "database", db)
		}
		if cmd.get("roles") == nil {
			return put()
		}
		grant(nil)
	}
	more, e := roles(cmd.get("roles"), db)
	if e != nil {
		return *e
	}
	r, _, _ := decode([]byte(a.Attr["roles"]))
	l, _ := r.get("roles").(array)
	l = slices.DeleteFunc(slices.Clone(l), func(v any) bool {
		return slices.ContainsFunc(more, func(w any) bool { return q.order(v, w) == 0 })
	})
	if name != "revokerolesfromuser" {
		l = append(l, more...)
	}
	grant(l)
	return put()
}

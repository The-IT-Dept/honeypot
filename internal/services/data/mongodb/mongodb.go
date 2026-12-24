// Package mongodb is the pretend MongoDB server, open to all as so many are. Bots list the databases, take a sample, drop
// everything and leave a ransom note: each source gets its own copy to do that to.
package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("mongodb", New) }

const (
	version    = "7.0.50"
	maxMessage = 8 << 20
	opReply    = 1
	opQuery    = 2004
	opZip      = 2012
	opMsg      = 2013
)

type service struct {
	d       svc.Deps
	base    map[string]map[string][]doc
	sources wire.Sources[*store]
	ids     atomic.Int32
	process oid
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	s := &service{d: d, base: demo(d.Machine), process: newID(d.Machine, "topology", d.Machine.Boot)}
	s.ids.Store(int32(400 + int(time.Since(d.Machine.Boot).Hours())))
	s.sources.New = func(q *wire.Quota) *store { return newStore(s.base, q) }
	return s, wire.Options(d, "mongodb")
}

type conn struct {
	*service
	c     *svc.Conn
	st    *store
	id    int32
	reqs  uint32
	said  bool // the client has been described in the log
	scram *scram
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	r := wire.NewReader(c)
	defer func() { r.Release() }()
	x := &conn{service: s, c: c, st: s.sources.For(c.Sess.Src.Addr()), id: s.ids.Add(1)}
	for ctx.Err() == nil {
		r.Release()
		h, err := r.Next(16, 16)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				wire.Payload(c.Sess, h, "cut short")
			}
			return
		}
		if h[0] == 0x16 && h[1] == 3 && x.c == c && x.reqs == 0 { // TLS on the same port, as preferTLS has it
			up, ur, err := wire.StartTLS(ctx, c, wire.NewReader(io.MultiReader(bytes.NewReader(h), r)), s.d)
			if err != nil {
				return
			}
			r.Release()
			x.c, r = up, ur
			continue
		}
		if string(h[:4]) == "GET " {
			wire.Payload(c.Sess, append(h, r.Rest()...), "http")
			_, _ = io.WriteString(x.c, "HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 85\r\n\r\nIt looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n")
			return
		}
		n, op := int(int32(binary.LittleEndian.Uint32(h))), binary.LittleEndian.Uint32(h[12:])
		if n < 16 || n > maxMessage || op != opMsg && op != opQuery && op != opZip && (op < 2001 || op > 2007) {
			wire.Payload(c.Sess, append(h, r.Rest()...), "not a MongoDB message")
			return
		}
		b, err := r.Next(n-16, maxMessage)
		if err != nil {
			return
		}
		x.reqs++
		id := binary.LittleEndian.Uint32(h[4:])
		var out []byte
		switch op {
		case opMsg:
			out, err = x.msg(ctx, id, b)
		case opQuery:
			out, err = x.query(ctx, id, b)
		default:
			wire.Payload(c.Sess, append(h, b...), fmt.Sprintf("legacy opcode %d", op))
			return
		}
		if err != nil {
			wire.Payload(c.Sess, append(h, b...), err.Error())
			return
		}
		if _, err := x.c.Write(out); err != nil {
			return
		}
	}
}

// frame puts a header on a reply.
func (x *conn) frame(to, op uint32, body []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(16+len(body)))
	b = binary.LittleEndian.AppendUint32(b, 1000+x.reqs)
	b = binary.LittleEndian.AppendUint32(b, to)
	return append(binary.LittleEndian.AppendUint32(b, op), body...)
}

// msg answers an OP_MSG. Documents sent beside the command count as a field of it.
func (x *conn) msg(ctx context.Context, id uint32, b []byte) ([]byte, error) {
	if len(b) < 5 {
		return nil, errBSON
	}
	flags := binary.LittleEndian.Uint32(b)
	b = b[4:]
	if flags&1 != 0 && len(b) >= 4 { // a checksum
		b = b[:len(b)-4]
	}
	var cmd doc
	var more []field
	for len(b) > 0 {
		kind := b[0]
		var err error
		switch b = b[1:]; kind {
		case 0:
			if cmd, b, err = decode(b); err != nil {
				return nil, err
			}
		case 1:
			if len(b) < 5 {
				return nil, errBSON
			}
			n := int(int32(binary.LittleEndian.Uint32(b)))
			if n < 5 || n > len(b) {
				return nil, errBSON
			}
			name, _, ok := strings.Cut(string(b[4:min(n, 260)]), "\x00")
			if !ok {
				return nil, errBSON
			}
			seq := b[5+len(name) : n]
			b = b[n:]
			var l array
			for len(seq) > 0 && len(l) < 10_000 {
				var d doc
				if d, seq, err = decode(seq); err != nil {
					return nil, err
				}
				l = append(l, d)
			}
			more = append(more, field{name, l})
		default:
			return nil, errBSON
		}
	}
	if len(cmd) == 0 {
		return nil, errBSON
	}
	res := x.run(ctx, append(cmd, more...), cmd.str("$db"), false)
	if flags&2 != 0 { // the client wants no answer
		return nil, nil
	}
	return x.frame(id, opMsg, res.append([]byte{0, 0, 0, 0, 0})), nil
}

// query answers an OP_QUERY, which clients still use for their first hello.
func (x *conn) query(ctx context.Context, id uint32, b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errBSON
	}
	ns, _, ok := strings.Cut(string(b[4:min(len(b), 300)]), "\x00")
	if b = b[min(len(b), 4+len(ns)+1):]; !ok || len(b) < 8 {
		return nil, errBSON
	}
	cmd, _, err := decode(b[8:])
	if err != nil {
		return nil, err
	}
	if q, ok := cmd.get("$query").(doc); ok {
		cmd = q
	}
	db, coll, _ := strings.Cut(ns, ".")
	var res doc
	if coll != "$cmd" || len(cmd) == 0 {
		wire.Command(x.c.Sess, ns+".find("+cmd.String()+")", "legacy", true)
		res = failure(5739101, "Location5739101", "OP_QUERY is no longer supported. The client driver may require an upgrade. For more details see https://dochub.mongodb.org/core/legacy-opcode-removal")
	} else {
		res = x.run(ctx, cmd, db, true)
	}
	return x.frame(id, opReply, res.append([]byte{8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0})), nil
}

func failure(code int, name, msg string) doc {
	return doc{{"ok", 0.0}, {"errmsg", msg}, {"code", code}, {"codeName", name}}
}

// client records what the driver says of itself, once.
func (x *conn) client(cmd doc) {
	c, ok := cmd.get("client").(doc)
	if !ok || x.said {
		return
	}
	x.said = true
	d, _ := c.get("driver").(doc)
	x.c.Sess.Log(event.Event{Kind: "client.hello", Client: d.str("name") + " " + d.str("version"), Data: map[string]any{"client": c.String()}})
}

func (x *conn) hello(cmd doc, legacy bool) doc {
	x.client(cmd)
	r := doc{}
	if legacy {
		r = append(r, field{"helloOk", true}, field{"ismaster", true})
	} else {
		r = append(r, field{"isWritablePrimary", true})
	}
	r = append(r, field{"topologyVersion", doc{{"processId", x.process}, {"counter", int64(0)}}}, field{"maxBsonObjectSize", 16777216}, field{"maxMessageSizeBytes", 48000000},
		field{"maxWriteBatchSize", 100000}, field{"localTime", time.Now().UTC()}, field{"logicalSessionTimeoutMinutes", 30}, field{"connectionId", x.id}, field{"minWireVersion", 0},
		field{"maxWireVersion", 21}, field{"readOnly", false})
	if m := cmd.str("saslSupportedMechs"); m != "" {
		r = append(r, field{"saslSupportedMechs", array{"SCRAM-SHA-256"}})
	}
	if a, ok := cmd.get("speculativeAuthenticate").(doc); ok {
		if s := x.sasl(a, a.str("db")); s.get("ok") == 1.0 {
			r = append(r, field{"speculativeAuthenticate", s[:len(s)-1]})
		}
	}
	return append(r, field{"ok", 1.0})
}

// run answers a command.
func (x *conn) run(ctx context.Context, cmd doc, db string, legacy bool) doc {
	name := cmd[0].k
	arg, _ := cmd[0].v.(string)
	low := strings.ToLower(name)
	switch low {
	case "hello", "ismaster":
		return x.hello(cmd, low == "ismaster")
	case "saslstart", "saslcontinue":
		return x.sasl(cmd, db)
	}
	if low != "ping" && low != "endsessions" {
		wire.Command(x.c.Sess, wire.OneLine(db, 64)+"> "+cmd.String())
	}
	if legacy && low != "buildinfo" && low != "ping" && low != "listdatabases" {
		return failure(352, "UnsupportedOpQueryCommand", "Unsupported OP_QUERY command: "+name+". The client driver may require an upgrade. For more details see https://dochub.mongodb.org/core/legacy-opcode-removal")
	}
	x.st.mu.Lock()
	defer x.st.mu.Unlock()
	ok := field{"ok", 1.0}
	m := x.d.Machine
	switch low {
	case "ping", "endsessions", "killcursors", "logout", "createindexes", "dropindexes", "startsession", "aborttransaction", "committransaction", "setparameter", "fsync", "refreshsessions", "createuser", "createrole", "updateuser", "dropuser", "profile", "setfeaturecompatibilityversion":
		return doc{ok}
	case "whatsmyuri":
		return doc{{"you", x.c.Sess.Src.String()}, ok}
	case "buildinfo":
		ssl := doc{{"running", "OpenSSL 3.0.13 30 Jan 2024"}, {"compiled", "OpenSSL 3.0.13 30 Jan 2024"}}
		return doc{{"version", version}, {"gitVersion", "1d048c2294aeba3b4fb21b8d1de1ed1735750a77"}, {"modules", array{}}, {"allocator", "tcmalloc"}, {"javascriptEngine", "mozjs"}, {"sysInfo", "deprecated"},
			{"versionArray", array{7, 0, 50, 0}}, {"openssl", ssl}, {"buildEnvironment", doc{{"distmod", "ubuntu2404"}, {"distarch", "x86_64"}, {"cc", "/opt/mongodbtoolchain/v4/bin/gcc: gcc (GCC) 11.3.0"}, {"target_arch", "x86_64"}, {"target_os", "linux"}}},
			{"bits", 64}, {"debug", false}, {"maxBsonObjectSize", 16777216}, {"storageEngines", array{"devnull", "wiredTiger"}}, ok}
	case "hostinfo":
		return doc{{"system", doc{{"currentTime", time.Now().UTC()}, {"hostname", m.Hostname + ":27017"}, {"cpuAddrSize", 64}, {"memSizeMB", int64(2063771)}, {"numCores", m.CPUs}, {"cpuArch", "x86_64"}, {"numaEnabled", true}}},
			{"os", doc{{"type", "Linux"}, {"name", "Ubuntu"}, {"version", "24.04"}}}, {"extra", doc{{"kernelVersion", m.Versions.Kernel}, {"cpuString", m.CPUModel}}}, ok}
	case "serverstatus":
		up := int64(time.Since(m.Boot).Seconds()) - 45
		return doc{{"host", m.Hostname}, {"version", version}, {"process", "mongod"}, {"pid", int64(2200 + m.Seed.Int("mongo/pid", 900))}, {"uptime", float64(up)}, {"uptimeMillis", up * 1000}, {"localTime", time.Now().UTC()},
			{"connections", doc{{"current", 3}, {"available", 51197}, {"totalCreated", int(x.id)}, {"active", 1}}}, {"mem", doc{{"bits", 64}, {"resident", 212}, {"virtual", 2791}, {"supported", true}}}, {"storageEngine", doc{{"name", "wiredTiger"}, {"persistent", true}}}, ok}
	case "getlog":
		return doc{{"totalLinesWritten", 1}, {"log", array{`{"t":{"$date":"` + m.Boot.Add(46*time.Second).Format("2006-01-02T15:04:05.000+00:00") + `"},"s":"W","c":"CONTROL","id":22120,"ctx":"initandlisten","msg":"Access control is not enabled for the database. Read and write access to data and configuration is unrestricted","tags":["startupWarnings"]}`}}, ok}
	case "getparameter":
		return doc{{"featureCompatibilityVersion", doc{{"version", "7.0"}}}, ok}
	case "getcmdlineopts":
		return doc{{"argv", array{"/usr/bin/mongod", "--config", "/etc/mongod.conf"}}, {"parsed", doc{{"config", "/etc/mongod.conf"}, {"net", doc{{"bindIp", "0.0.0.0"}, {"port", 27017}}}, {"storage", doc{{"dbPath", "/var/lib/mongodb"}}}}}, ok}
	case "connectionstatus":
		return doc{{"authInfo", doc{{"authenticatedUsers", array{}}, {"authenticatedUserRoles", array{}}}}, ok}
	case "usersinfo":
		return doc{{"users", array{}}, ok}
	case "listdatabases":
		var l array
		total := int64(0)
		only := cmd.get("nameOnly") == true
		for _, n := range names(x.st.dbs) {
			size := int64(40960)
			for _, c := range x.st.dbs[n].colls {
				size += int64(24576 + 180*len(c)/4096*4096)
			}
			if total += size; only {
				l = append(l, doc{{"name", n}})
			} else {
				l = append(l, doc{{"name", n}, {"sizeOnDisk", size}, {"empty", false}})
			}
		}
		if only {
			return doc{{"databases", l}, ok}
		}
		return doc{{"databases", l}, {"totalSize", total}, {"totalSizeMb", total >> 20}, ok}
	case "listcollections":
		l := array{}
		if d := x.st.dbs[db]; d != nil {
			for _, n := range names(d.colls) {
				e := doc{{"name", n}, {"type", "collection"}}
				if cmd.get("nameOnly") != true {
					id, _ := hex.DecodeString(strings.ReplaceAll(m.Seed.UUID("mongo/"+db+"."+n), "-", ""))
					e = append(e, field{"options", doc{}}, field{"info", doc{{"readOnly", false}, {"uuid", id}}}, field{"idIndex", doc{{"v", 2}, {"key", doc{{"_id", 1}}}, {"name", "_id_"}}})
				}
				l = append(l, e)
			}
		}
		return cursor(db+".$cmd.listCollections", l)
	case "listindexes":
		return cursor(db+"."+arg, array{doc{{"v", 2}, {"key", doc{{"_id", 1}}}, {"name", "_id_"}}})
	case "dbstats":
		n, objs := 0, 0
		if d := x.st.dbs[db]; d != nil {
			for _, c := range d.colls {
				n, objs = n+1, objs+len(c)
			}
		}
		return doc{{"db", db}, {"collections", int64(n)}, {"views", int64(0)}, {"objects", int64(objs)}, {"avgObjSize", 183.0}, {"dataSize", float64(183 * objs)}, {"storageSize", float64(24576 * n)}, {"indexes", int64(n)}, ok}
	case "count":
		q, _ := cmd.get("query").(doc)
		return doc{{"n", len(x.find(db, arg, q, 0, 0))}, ok}
	case "find":
		f, _ := cmd.get("filter").(doc)
		limit, _ := number(cmd.get("limit"))
		skip, _ := number(cmd.get("skip"))
		return cursor(db+"."+arg, x.find(db, arg, f, skip, limit))
	case "distinct":
		return doc{{"values", array{}}, ok}
	case "aggregate":
		return x.aggregate(db, arg, cmd)
	case "getmore":
		return failure(43, "CursorNotFound", "cursor id not found")
	case "insert":
		return x.insert(db, arg, cmd)
	case "update", "findandmodify":
		l, _ := cmd.get("updates").(array)
		n := 0
		for _, u := range l {
			if d, k := u.(doc); k {
				q, _ := d.get("q").(doc)
				n += len(x.find(db, arg, q, 0, 0))
			}
		}
		wire.Ransom(x.c.Sess, arg, cmd.String())
		return doc{{"n", n}, {"nModified", n}, ok}
	case "delete":
		n := 0
		l, _ := cmd.get("deletes").(array)
		for _, e := range l {
			d, _ := e.(doc)
			q, _ := d.get("q").(doc)
			old := x.st.coll(db, arg)
			keep := slices.DeleteFunc(slices.Clone(old), func(d doc) bool { return matches(d, q, 0) })
			if n += len(old) - len(keep); len(old) != len(keep) {
				x.st.dbs[db].colls[arg] = keep
			}
		}
		x.c.Sess.Tag("destroyer")
		return doc{{"n", n}, ok}
	case "drop":
		d := x.st.dbs[db]
		if d == nil || arg == "" {
			return failure(26, "NamespaceNotFound", "ns not found")
		}
		if _, have := d.colls[arg]; !have {
			return doc{ok}
		}
		x.c.Sess.Tag("destroyer")
		if delete(d.colls, arg); len(d.colls) == 0 {
			delete(x.st.dbs, db)
		}
		return doc{{"nIndexesWas", 1}, {"ns", db + "." + arg}, ok}
	case "dropdatabase":
		x.c.Sess.Tag("destroyer")
		if db == "admin" {
			return failure(20, "IllegalOperation", "Dropping the 'admin' database is prohibited.")
		}
		if x.st.dbs[db] == nil {
			return doc{ok}
		}
		delete(x.st.dbs, db)
		return doc{{"dropped", db}, ok}
	case "create":
		if !x.st.insert(db, arg, nil, 0) {
			return failure(14031, "OutOfDiskSpace", "available disk space of 0 bytes is less than required minimum")
		}
		return doc{ok}
	case "eval", "$eval", "mapreduce":
		x.c.Sess.Tag("rce")
	case "shutdown":
		return failure(20, "IllegalOperation", "shutdown must run from localhost when running db without auth")
	case "replsetgetstatus":
		return failure(76, "NoReplicationEnabled", "not running with --replSet")
	}
	return failure(59, "CommandNotFound", "no such command: '"+name[:min(len(name), 128)]+"'")
}

func cursor(ns string, l array) doc {
	if l == nil {
		l = array{}
	}
	return doc{{"cursor", doc{{"firstBatch", l}, {"id", int64(0)}, {"ns", ns}}}, {"ok", 1.0}}
}

func (x *conn) find(db, coll string, filter doc, skip, limit float64) array {
	out := array{}
	if limit < 0 {
		limit = -limit
	}
	for _, d := range x.st.coll(db, coll) {
		if !matches(d, filter, 0) {
			continue
		}
		if skip--; skip >= 0 {
			continue
		}
		if out = append(out, d); limit > 0 && float64(len(out)) >= limit {
			break
		}
	}
	return out
}

// aggregate does the stages that a count or a sample uses, and passes over the others.
func (x *conn) aggregate(db, coll string, cmd doc) doc {
	l := x.find(db, coll, nil, 0, 0)
	stages, _ := cmd.get("pipeline").(array)
	for _, s := range stages[:min(len(stages), 32)] {
		d, _ := s.(doc)
		if len(d) == 0 {
			continue
		}
		n, isNum := number(d[0].v)
		switch d[0].k {
		case "$match":
			f, _ := d[0].v.(doc)
			l = slices.DeleteFunc(l, func(v any) bool { return !matches(v.(doc), f, 0) })
		case "$limit":
			if isNum && n >= 0 && n < float64(len(l)) {
				l = l[:int(n)]
			}
		case "$skip":
			if isNum && n >= 0 {
				l = l[int(min(n, float64(len(l)))):]
			}
		case "$sample":
			o, _ := d[0].v.(doc)
			if n, ok := number(o.get("size")); ok && n >= 0 && n < float64(len(l)) {
				l = l[:int(n)]
			}
		case "$count":
			name, _ := d[0].v.(string)
			l = array{doc{{name, len(l)}}}
		case "$group":
			g, _ := d[0].v.(doc)
			r := doc{{"_id", nil}}
			for _, f := range g {
				if f.k != "_id" {
					r = append(r, field{f.k, len(l)})
				}
			}
			l = array{r}
		case "$out", "$merge":
			l = array{}
		}
	}
	return cursor(db+"."+coll, l)
}

func (x *conn) insert(db, coll string, cmd doc) doc {
	l, _ := cmd.get("documents").(array)
	var docs []doc
	size := 0
	for i, v := range l {
		d, ok := v.(doc)
		if !ok {
			continue
		}
		if d.get("_id") == nil {
			d = append(doc{{"_id", newID(x.d.Machine, fmt.Sprint("new", x.id, i), time.Now())}}, d...)
		}
		size += len(d.append(nil)) + 32*len(d)
		docs = append(docs, d)
		if i < 20 {
			var text strings.Builder
			for _, f := range d {
				if s, ok := f.v.(string); ok {
					text.WriteString(s + "\n")
				}
			}
			wire.Ransom(x.c.Sess, db+"."+coll, text.String())
		}
	}
	if !x.st.insert(db, coll, docs, size) {
		return doc{{"n", 0}, {"writeErrors", array{doc{{"index", 0}, {"code", 14031}, {"errmsg", "available disk space of 0 bytes is less than required minimum"}}}}, {"ok", 1.0}}
	}
	return doc{{"n", len(docs)}, {"ok", 1.0}}
}

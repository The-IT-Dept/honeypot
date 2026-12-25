package mongodb

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

var noRoom = failure(14031, "OutOfDiskSpace", "available disk space of 0 bytes is less than required minimum")

// adminOnly are the commands that a real server takes in no other database.
const adminOnly = " listdatabases top currentop hostinfo getcmdlineopts getparameter setparameter getlog shutdown renamecollection replsetgetstatus replsetgetconfig fsync setfeaturecompatibilityversion replsetinitiate "

// run answers a command.
func (x *conn) run(ctx context.Context, cmd doc, db string, legacy bool) doc {
	name := cmd[0].k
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
	if db != "admin" && strings.Contains(adminOnly, " "+low+" ") {
		return failure(13, "Unauthorized", name+" may only be run against the admin database.")
	}
	q := newSearch(ctx)
	r := x.locked(q, low, cmd, db)
	if q.nap > 0 {
		wire.Note(x.c.Sess, "db.function", "name", "$where", "sleep_ms", q.nap)
		wire.Sleep(ctx, time.Duration(min(q.nap, 30_000))*time.Millisecond)
	}
	if r == nil {
		if strings.Contains(low, "eval") {
			x.c.Sess.Tag("rce")
		}
		return failure(59, "CommandNotFound", "no such command: '"+name[:min(len(name), 128)]+"'")
	}
	return r
}

// locked runs a command on the store. The next command of the same source waits here and not in line for the processor,
// where it would be in the way of the one it waits for.
func (x *conn) locked(q *search, low string, cmd doc, db string) (r doc) {
	x.st.mu.Lock()
	defer x.st.mu.Unlock()
	if r = x.general(q, low, cmd, db); r != nil || !strings.Contains(onOne, " "+low+" ") {
		return r
	}
	budget.Work(q.ctx, maxTime, func(ctx context.Context) {
		q.ctx = ctx
		defer q.done()
		if r = x.onCollection(q, low, cmd, db); q.over() != nil {
			r = q.over()
		} else if e := q.fits(r); e != nil {
			r = *e
		}
	})
	return r
}

// general answers what is not about one collection, or returns nil.
func (x *conn) general(q *search, low string, cmd doc, db string) doc {
	ok := field{"ok", 1.0}
	switch low {
	case "ping", "endsessions", "logout", "startsession", "aborttransaction", "committransaction", "refreshsessions", "killsessions", "createrole", "droprole", "updaterole", "setfeaturecompatibilityversion", "logrotate":
		if low == "startsession" {
			return doc{{"id", doc{{"id", x.uuid(fmt.Sprint("session", x.id, x.reqs))}}}, {"timeoutMinutes", 30}, ok}
		}
		return doc{ok}
	case "fsync":
		return doc{{"numFiles", 1}, ok}
	case "profile":
		return doc{{"was", 0}, {"slowms", 100}, {"sampleRate", 1.0}, ok}
	case "whatsmyuri":
		return doc{{"you", x.c.Sess.Src.String()}, ok}
	case "buildinfo":
		ssl := doc{{"running", "OpenSSL 3.0.13 30 Jan 2024"}, {"compiled", "OpenSSL 3.0.13 30 Jan 2024"}}
		return doc{{"version", version}, {"gitVersion", gitVersion}, {"modules", array{}}, {"allocator", "tcmalloc"}, {"javascriptEngine", "mozjs"}, {"sysInfo", "deprecated"},
			{"versionArray", array{7, 0, 50, 0}}, {"openssl", ssl}, {"buildEnvironment", doc{{"distmod", "ubuntu2404"}, {"distarch", "x86_64"}, {"cc", "/opt/mongodbtoolchain/v4/bin/gcc: gcc (GCC) 11.3.0"}, {"target_arch", "x86_64"}, {"target_os", "linux"}}},
			{"bits", 64}, {"debug", false}, {"maxBsonObjectSize", 16777216}, {"storageEngines", array{"devnull", "wiredTiger"}}, ok}
	case "hostinfo":
		return x.hostInfo()
	case "serverstatus":
		return x.serverStatus()
	case "getlog":
		switch what, _ := cmd[0].v.(string); what {
		case "*":
			return doc{{"names", array{"global", "startupWarnings"}}, ok}
		case "startupWarnings", "global":
			l := x.warnings()
			return doc{{"totalLinesWritten", len(l)}, {"log", l}, ok}
		default:
			return failure(96, "OperationFailed", "No log named '"+what+"'")
		}
	case "getparameter":
		return x.getParameter(cmd)
	case "setparameter":
		for _, f := range cmd[1:] {
			if strings.HasPrefix(f.k, "$") || f.k == "lsid" || f.k == "comment" {
				continue
			}
			was := x.facts.parameters.get(f.k)
			if was == nil {
				return failure(72, "InvalidOptions", "attempted to set unrecognized parameter ["+f.k+"], use help:true to see options ")
			}
			return doc{{"was", was}, ok}
		}
		return failure(72, "InvalidOptions", "no option found to set, use help:true to see options ")
	case "getcmdlineopts":
		return doc{{"argv", array{"/usr/bin/mongod", "--config", "/etc/mongod.conf"}}, {"parsed", doc{{"config", "/etc/mongod.conf"}, {"net", doc{{"bindIp", "0.0.0.0"}, {"port", 27017}}}, {"processManagement", doc{{"timeZoneInfo", "/usr/share/zoneinfo"}}},
			{"storage", doc{{"dbPath", "/var/lib/mongodb"}}}, {"systemLog", doc{{"destination", "file"}, {"logAppend", true}, {"path", "/var/log/mongodb/mongod.log"}}}}}, ok}
	case "connectionstatus":
		users, granted := array{}, array{}
		if x.name != "" {
			users = array{doc{{"user", x.name}, {"db", x.authDB}}}
			granted = array{doc{{"role", "root"}, {"db", "admin"}}}
			if a, have := x.st.users.Get(x.name); have {
				granted, _ = x.user(a, false).get("roles").(array)
			}
		}
		info := doc{{"authenticatedUsers", users}, {"authenticatedUserRoles", granted}}
		if cmd.get("showPrivileges") == true {
			info = append(info, field{"authenticatedUserPrivileges", array{}})
		}
		return doc{{"authInfo", info}, ok}
	case "usersinfo", "createuser", "updateuser", "dropuser", "dropallusersfromdatabase", "grantrolestouser", "revokerolesfromuser":
		return x.users(q, low, cmd, db)
	case "rolesinfo":
		l := array{}
		if r, _ := cmd[0].v.(string); r != "" && strings.Contains(builtin, " "+r+" ") {
			l = append(l, doc{{"db", db}, {"role", r}, {"roles", array{}}, {"inheritedRoles", array{}}, {"isBuiltin", true}})
		}
		return doc{{"roles", l}, ok}
	case "top":
		return x.top()
	case "currentop":
		return doc{{"inprog", x.operations(cmd)}, ok}
	case "listdatabases":
		return x.listDatabases(q, cmd)
	case "listcollections":
		return x.listCollections(q, cmd, db)
	case "dbstats":
		return x.dbStats(db, cmd)
	case "getmore":
		id, _ := cmd[0].v.(int64)
		return x.more(id, cmd)
	case "killcursors":
		killed, missing := array{}, array{}
		l, _ := cmd.get("cursors").(array)
		for _, v := range l {
			if id, _ := v.(int64); x.st.cursors[id] != nil {
				delete(x.st.cursors, id)
				killed = append(killed, v)
			} else {
				missing = append(missing, v)
			}
		}
		return doc{{"cursorsKilled", killed}, {"cursorsNotFound", missing}, {"cursorsAlive", array{}}, {"cursorsUnknown", array{}}, ok}
	case "dropdatabase":
		x.c.Sess.Tag("destroyer")
		if db == "admin" {
			return failure(20, "IllegalOperation", "Dropping the '"+db+"' database is prohibited.")
		}
		if x.st.dbs[db] == nil {
			return doc{ok}
		}
		for _, k := range names(x.st.dbs[db]) {
			x.st.drop(db, k)
		}
		return doc{{"dropped", db}, ok}
	case "renamecollection":
		return x.rename(cmd)
	case "shutdown":
		x.c.Sess.Tag("destroyer")
		return failure(20, "IllegalOperation", "shutdown must run from localhost when running db without auth")
	case "replsetgetstatus", "replsetgetconfig":
		return failure(76, "NoReplicationEnabled", "not running with --replSet")
	case "replsetinitiate":
		return failure(76, "NoReplicationEnabled", "This node was not started with replication enabled.")
	}
	return nil
}

func (x *conn) listDatabases(q *search, cmd doc) doc {
	l := array{}
	total := int64(0)
	only := cmd.get("nameOnly") == true
	f, _ := cmd.get("filter").(doc)
	if e := q.check(f, 0); e != nil {
		return *e
	}
	for _, n := range names(x.st.dbs) {
		size := int64(0)
		for _, c := range x.st.dbs[n] {
			size += int64(disk(c.bytes()) + (1+len(c.indexes))*disk(24*len(c.docs)))
		}
		d := doc{{"name", n}, {"sizeOnDisk", size}, {"empty", false}}
		if !q.matches(d, f, 0) {
			continue
		}
		if total += size; only {
			d = d[:1]
		}
		l = append(l, d)
	}
	r := doc{{"databases", l}}
	if !only {
		r = append(r, field{"totalSize", total}, field{"totalSizeMb", total >> 20})
	}
	return append(r, field{"ok", 1.0})
}

func (x *conn) listCollections(q *search, cmd doc, db string) doc {
	l := array{}
	f, _ := cmd.get("filter").(doc)
	if e := q.check(f, 0); e != nil {
		return *e
	}
	all := names(x.st.dbs[db])
	if c := x.st.coll(db, views); c != nil {
		for _, d := range c.docs {
			all = append(all, strings.TrimPrefix(d.str("_id"), db+"."))
		}
	}
	order := map[string]string{} // that of a real server is by chance
	for _, n := range all {
		order[n] = string(x.uuid(db + "." + n).b)
	}
	slices.SortFunc(all, func(a, b string) int {
		return cmp.Or(cmp.Compare(kinds(x, db, a), kinds(x, db, b)), strings.Compare(order[a], order[b]))
	})
	for _, n := range all {
		e := doc{{"name", n}, {"type", "collection"}}
		if v := x.st.view(db, n); v != nil {
			e = doc{{"name", n}, {"type", "view"}, {"options", v[1:]}, {"info", doc{{"readOnly", true}}}}
			if cmd.get("nameOnly") == true {
				e = e[:2]
			}
		} else if cmd.get("nameOnly") != true {
			e = append(e, field{"options", append(doc{}, x.st.dbs[db][n].options...)}, field{"info", doc{{"readOnly", false}, {"uuid", x.uuid(db + "." + n)}}}, field{"idIndex", doc{{"v", 2}, {"key", doc{{"_id", 1}}}, {"name", "_id_"}}})
		}
		if q.matches(e, f, 0) {
			l = append(l, e)
		}
	}
	return early(x.cursor(db+".$cmd.listCollections", l, cmd))
}

func (x *conn) rename(cmd doc) doc {
	from, _ := cmd[0].v.(string)
	a, b, _ := strings.Cut(from, ".")
	c, d, _ := strings.Cut(cmd.str("to"), ".")
	was := x.st.coll(a, b)
	switch {
	case x.st.view(a, b) != nil:
		return failure(166, "CommandNotSupportedOnView", "cannot rename view: "+from)
	case x.st.view(c, d) != nil:
		return failure(48, "NamespaceExists", "a view already exists with that name: "+c+"."+d)
	case was == nil:
		return failure(26, "NamespaceNotFound", "Source collection "+from+" does not exist")
	case c == "" || d == "":
		return failure(73, "InvalidNamespace", "Invalid target namespace: "+cmd.str("to"))
	case x.st.coll(c, d) != nil && cmd.get("dropTarget") != true:
		return failure(48, "NamespaceExists", "target namespace exists")
	}
	if from == c+"."+d {
		return failure(20, "IllegalOperation", "Can't rename a collection to itself")
	}
	x.st.drop(c, d)
	if x.st.open(c, d) == nil || !x.st.own(was) {
		return noRoom
	}
	*x.st.dbs[c][d] = *was
	if delete(x.st.dbs[a], b); len(x.st.dbs[a]) == 0 {
		delete(x.st.dbs, a)
	}
	return doc{{"ok", 1.0}}
}

const (
	firstBatch = 101
	maxBatch   = 16 << 20 // bytes
	maxCursors = 32
)

type open struct {
	ns   string
	rest array
	used time.Time
	all  int // bytes of a collection that is read from end to end, or 0
}

// batch splits off what goes in one answer.
func batch(l array, most int) (now, rest array) {
	sum := 0
	for i, v := range l {
		d, _ := v.(doc)
		n, _ := size(d, maxBatch)
		if sum += n + 8; i >= most || i > 0 && sum > maxBatch {
			return l[:i], l[i:]
		}
	}
	return l, nil
}

// cursor is the first part of a result. The rest waits for getMore.
func (x *conn) cursor(ns string, l array, cmd doc) doc {
	most := firstBatch
	o := cmd
	if c, ok := cmd.get("cursor").(doc); ok {
		o = c
	}
	if n, ok := number(o.get("batchSize")); ok {
		most = int(min(n, 1e6))
	}
	now, rest := batch(l, most)
	var id int64
	if len(rest) > 0 && cmd.get("singleBatch") != true {
		id = rand.Int64()>>1 + 1 //nolint:gosec // only looks
		if len(x.st.cursors) >= maxCursors {
			var old int64
			for k, c := range x.st.cursors {
				if old == 0 || c.used.Before(x.st.cursors[old].used) {
					old = k
				}
			}
			delete(x.st.cursors, old)
		}
		x.st.cursors[id] = &open{ns: ns, rest: rest, used: time.Now()}
	}
	if now == nil {
		now = array{}
	}
	return doc{{"cursor", doc{{"firstBatch", now}, {"id", id}, {"ns", ns}}}, {"ok", 1.0}}
}

// whole notes that r begins to give all of a collection, which mongodump and mongoexport do.
func (x *conn) whole(ns string, l array, r doc) {
	all := 0
	for _, v := range l {
		d, _ := v.(doc)
		n, _ := size(d, maxBatch)
		all += n
	}
	if db, _, _ := strings.Cut(ns, "."); all == 0 || db == "admin" || db == "config" || db == "local" {
		return
	}
	first, _ := r[0].v.(doc)
	if id, _ := first.get("id").(int64); x.st.cursors[id] != nil {
		x.st.cursors[id].all = all
		return
	}
	wire.Dumped(x.c.Sess, "mongodb/"+ns, "find", all)
}

// kinds puts views after collections.
func kinds(x *conn, db, name string) int {
	if x.st.view(db, name) != nil {
		return 1
	}
	return 0
}

// early is a first part in the order of fields that it has when it was made without a plan.
func early(r doc) doc {
	c, _ := r[0].v.(doc)
	r[0].v = append(slices.Clone(c[1:]), c[0])
	return r
}

func (x *conn) more(id int64, cmd doc) doc {
	c := x.st.cursors[id]
	if c == nil {
		return failure(43, "CursorNotFound", fmt.Sprintf("cursor id %d not found", id))
	}
	most := len(c.rest)
	if n, ok := number(cmd.get("batchSize")); ok && n > 0 {
		most = int(min(n, 1e6))
	}
	now, rest := batch(c.rest, most)
	if c.rest, c.used = rest, time.Now(); len(rest) == 0 {
		delete(x.st.cursors, id)
		id = 0
		if c.all > 0 {
			wire.Dumped(x.c.Sess, "mongodb/"+c.ns, "find", c.all)
		}
	}
	return doc{{"cursor", doc{{"nextBatch", now}, {"id", id}, {"ns", c.ns}}}, {"ok", 1.0}}
}

// onOne are the commands about one collection, and maxTime is how long one may take.
const (
	onOne   = " collstats listindexes count find distinct aggregate insert update findandmodify delete drop create createindexes dropindexes deleteindexes validate mapreduce compact collmod convertocapped explain "
	maxTime = 20 * time.Second
)

// onCollection answers what is about one collection.
func (x *conn) onCollection(q *search, low string, cmd doc, db string) doc {
	if low == "explain" {
		return x.explain(q, db, cmd)
	}
	arg, isName := cmd[0].v.(string)
	bare := low == "aggregate" && !isName
	if !isName && !bare {
		return failure(2, "BadValue", "collection name has invalid type "+typeName(cmd[0].v))
	}
	ns := db + "." + arg
	if strings.HasPrefix(arg, "$") {
		return failure(73, "InvalidNamespace", "Invalid collection name specified '"+ns[:min(len(ns), 300)]+"'")
	}
	if db == "" || arg == "" && !bare || len(ns) > 255 || strings.ContainsAny(db, "/\\. \"$\x00") {
		return failure(73, "InvalidNamespace", "Invalid namespace specified '"+ns[:min(len(ns), 300)]+"'")
	}
	ok := field{"ok", 1.0}
	if v := x.st.view(db, arg); v != nil {
		if r := x.asked(q, low, db, arg, v, cmd); r != nil {
			return r
		}
	} else if arg == views && strings.Contains(" insert update delete findandmodify createindexes ", " "+low+" ") {
		return failure(73, "InvalidNamespace", "cannot write to "+ns)
	}
	c := x.st.coll(db, arg)
	filter := func(k string) (doc, *doc) { f, _ := cmd.get(k).(doc); return f, q.check(f, 0) }
	switch low {
	case "collstats":
		return append(x.collStats(ns, c), ok)
	case "listindexes":
		if c == nil {
			return failure(26, "NamespaceNotFound", "ns does not exist: "+ns)
		}
		l := array{}
		for _, i := range c.allIndexes() {
			l = append(l, i)
		}
		return early(x.cursor(ns, l, cmd))
	case "count":
		f, e := filter("query")
		if e != nil {
			return *e
		}
		l := q.find(&collection{docs: x.read(q, db, arg, 0)}, f)
		if q.err != nil {
			return *q.err
		}
		return doc{{"n", len(q.page(l, cmd))}, ok}
	case "find":
		f, e := filter("filter")
		if e != nil {
			return *e
		}
		if n, isNum := number(cmd.get("limit")); isNum && n < 0 {
			return failure(51024, "Location51024", "BSON field 'limit' value must be >= 0, actual value '"+shown(cmd.get("limit"))+"'")
		}
		spec, _ := cmd.get("projection").(doc)
		p, e := q.parsePlan(spec, false)
		if e != nil {
			return *e
		}
		by, _ := cmd.get("sort").(doc)
		out, all := array{}, x.read(q, db, arg, 0)
		q.during = "Executor error during find command"
		for _, d := range q.page(q.arrange(q.find(&collection{docs: all}, f), by), cmd) {
			out = append(out, q.project(d, p))
		}
		if q.err != nil {
			return *q.err
		}
		r := x.cursor(ns, out, cmd)
		if n, _ := number(cmd.get("limit")); len(f) == 0 && n == 0 && cmd.get("skip") == nil {
			x.whole(ns, out, r)
		}
		if c == nil && x.st.view(db, arg) == nil {
			return early(r)
		}
		return r
	case "distinct":
		if cmd.str("key") == "" {
			return failure(40414, "IDLFailedToParse", "BSON field 'distinct.key' is missing but a required field")
		}
		f, e := filter("query")
		if e != nil {
			return *e
		}
		out, seen := array{}, map[string]bool{}
		for _, d := range q.find(&collection{docs: x.read(q, db, arg, 0)}, f) {
			for _, v := range q.lookup(d, cmd.str("key")) {
				l, isList := v.(array)
				if !isList {
					l = array{v}
				}
				for _, v := range l {
					if k := q.key(v); !seen[k] && q.take(100+len(k)) {
						seen[k] = true
						out = append(out, v)
					}
				}
			}
		}
		if !q.spend(len(out) * 20) {
			return nil
		}
		slices.SortStableFunc(out, q.order)
		return doc{{"values", out}, ok}
	case "aggregate":
		return x.aggregate(q, db, arg, cmd)
	case "insert":
		return x.insert(q, db, arg, cmd)
	case "update":
		return x.update(q, db, arg, cmd)
	case "findandmodify":
		return x.findAndModify(q, db, arg, cmd)
	case "delete":
		return x.delete(q, c, cmd)
	case "drop":
		if c == nil {
			return doc{ok}
		}
		x.c.Sess.Tag("destroyer")
		n := 1 + len(c.indexes)
		x.st.drop(db, arg)
		return doc{{"nIndexesWas", n}, {"ns", ns}, ok}
	case "create":
		return x.create(q, db, arg, cmd)
	case "createindexes":
		made := c == nil
		if c = x.st.open(db, arg); c == nil {
			return noRoom
		}
		return x.createIndexes(q, ns, c, cmd, made)
	case "dropindexes", "deleteindexes":
		return x.dropIndexes(q, ns, c, cmd.get("index"))
	case "validate":
		if c == nil {
			return failure(26, "NamespaceNotFound", "Collection '"+ns+"' does not exist to validate.")
		}
		keys, details := doc{}, doc{}
		for _, i := range c.allIndexes() {
			keys, details = append(keys, field{i.str("name"), len(c.docs)}), append(details, field{i.str("name"), doc{{"valid", true}}})
		}
		return doc{{"ns", ns}, {"uuid", x.uuid(ns)}, {"nInvalidDocuments", 0}, {"nNonCompliantDocuments", 0}, {"nrecords", len(c.docs)}, {"nIndexes", len(keys)}, {"keysPerIndex", keys}, {"indexDetails", details}, {"valid", true}, {"repaired", false},
			{"warnings", array{}}, {"errors", array{}}, {"extraIndexEntries", array{}}, {"missingIndexEntries", array{}}, {"corruptRecords", array{}}, ok}
	case "mapreduce": // whose functions are in the log and are not run
		x.c.Sess.Tag("rce")
		return doc{{"results", array{}}, ok}
	}
	if low == "collmod" && c != nil && cmd.get("viewOn") != nil {
		return failure(72, "InvalidOptions", "option only supported on a view: pipeline")
	}
	if c == nil { // compact, collMod
		if low == "compact" {
			return failure(26, "NamespaceNotFound", "collection does not exist")
		}
		return failure(26, "NamespaceNotFound", "ns does not exist")
	}
	return doc{ok}
}

const gitVersion = "1d048c2294aeba3b4fb21b8d1de1ed1735750a77"

const maxIndexes = 63

func (q *search) find(c *collection, f doc) []doc {
	if c == nil {
		return nil
	}
	if len(f) == 0 {
		return slices.Clone(c.docs)
	}
	var out []doc
	for _, d := range c.docs {
		if q.left <= 0 {
			break
		}
		if q.matches(d, f, 0) {
			out = append(out, d)
		}
	}
	return out
}

// page is the part that skip and limit leave.
func (q *search) page(l []doc, cmd doc) []doc {
	if n, ok := number(cmd.get("skip")); ok && n > 0 {
		l = l[int(min(n, float64(len(l)))):]
	}
	if n, ok := number(cmd.get("limit")); ok && n != 0 {
		l = l[:int(min(max(n, -n), float64(len(l))))]
	}
	return l
}

func (x *conn) aggregate(q *search, db, coll string, cmd doc) doc {
	stages, _ := cmd.get("pipeline").(array)
	if rank(cmd.get("cursor")) != 4 && cmd.get("explain") == nil {
		return failure(9, "FailedToParse", "The 'cursor' option is required, except for aggregate with the explain argument")
	}
	ns := db + "." + coll
	if coll == "" {
		ns = db + ".$cmd.aggregate"
	}
	if stages = stages[:min(len(stages), 100)]; stages == nil {
		stages = array{}
	}
	if e := q.checkStages(stages); e != nil {
		return *e
	}
	l := x.stages(q, db, coll, stages, cmd, 0)
	if q.err != nil {
		return *q.err
	}
	out := make(array, len(l))
	for i, d := range l {
		out[i] = d
	}
	return x.cursor(ns, out, cmd)
}

// stages runs a pipeline that checkStages let pass, on a collection or a view. What goes wrong is in q.err.
func (x *conn) stages(q *search, db, coll string, stages array, cmd doc, depth int) []doc {
	ns := db + "." + coll
	q.during = "PlanExecutor error during aggregation"
	l := x.read(q, db, coll, depth)
	end := func(e doc) []doc { q.err = &e; return nil }
	for _, s := range stages {
		if q.err != nil {
			return nil
		}
		f := s.(doc)[0]
		spec, _ := f.v.(doc)
		switch f.k {
		case "$collStats":
			c := x.st.coll(db, coll)
			if c == nil {
				return end(failure(26, "NamespaceNotFound", "PlanExecutor error during aggregation :: caused by :: Unable to retrieve storageStats in $collStats stage :: caused by :: Collection ["+ns+"] not found."))
			}
			d := doc{{"ns", ns}, {"host", x.d.Machine.Hostname + ":27017"}, {"localTime", time.Now().UTC()}}
			if spec.get("storageStats") != nil {
				d = append(d, field{"storageStats", x.collStats(ns, c)[1:]})
			}
			if spec.get("count") != nil {
				d = append(d, field{"count", len(c.docs)})
			}
			l = []doc{d}
		case "$indexStats":
			l = nil
			if c := x.st.coll(db, coll); c != nil {
				for _, ix := range c.allIndexes() {
					l = append(l, doc{{"name", ix.str("name")}, {"key", ix.get("key")}, {"host", x.d.Machine.Hostname + ":27017"}, {"accesses", doc{{"ops", int64(0)}, {"since", x.d.Machine.Boot.Add(46 * time.Second).UTC()}}}, {"spec", ix}})
				}
			}
		case "$currentOp":
			l = nil
			for _, d := range x.operations(cmd) {
				l = append(l, d.(doc))
			}
		case "$lookup":
			other := x.read(q, db, spec.str("from"), depth+1)
			for i, d := range l {
				if q.left <= 0 {
					break
				}
				v := q.value(d, spec.str("localField"))
				var with array
				for _, o := range other {
					if q.left <= 0 {
						break
					}
					if q.is(q.lookup(o, spec.str("foreignField")), v) && q.take(48) {
						with = append(with, o)
					}
				}
				l[i] = q.set(d, spec.str("as"), with)
			}
		case "$out", "$merge":
			to, in := "", db
			switch v := f.v.(type) {
			case string:
				to = v
			case doc:
				to = v.str("coll") + v.str("into")
				if o, ok := v.get("into").(doc); ok {
					to, v = o.str("coll"), o
				}
				if v.str("db") != "" {
					in = v.str("db")
				}
			}
			if x.st.view(in, to) != nil {
				return end(failure(166, "CommandNotSupportedOnView", "PlanExecutor error during aggregation :: caused by :: Namespace "+in+"."+to+" is a view, not a collection"))
			}
			if f.k == "$out" {
				x.st.drop(in, to)
			}
			c := x.st.open(in, to)
			if c == nil || to == views {
				return end(noRoom)
			}
			at := map[string]int{}
			for i, d := range c.docs {
				at[key(d.get("_id"))] = i
			}
			for _, d := range l {
				if d.get("_id") == nil {
					d = append(doc{{"_id", x.oid()}}, d...)
				}
				i, there := at[key(d.get("_id"))]
				if !there {
					i, at[key(d.get("_id"))] = -1, len(c.docs)
				}
				if e := x.st.put(q, in+"."+to, c, i, d); e != nil {
					if e.get("code") == 11000 {
						*e = e.with("errmsg", "PlanExecutor error during aggregation :: caused by :: "+map[bool]string{true: "$merge failed due to a DuplicateKey error :: caused by :: "}[f.k == "$merge"]+e.str("errmsg"))
					}
					return end(*e)
				}
			}
			l = nil
		default:
			l = q.stage(l, f)
		}
		if e := q.over(); e != nil {
			return end(e)
		}
		if e := q.fits(l...); e != nil {
			return end(*e)
		}
	}
	return l
}

// stage is one step of an aggregation that needs no other collection. One it does not know leaves things as they are.
func (q *search) stage(l []doc, f field) []doc {
	spec, _ := f.v.(doc)
	n, isNum := number(f.v)
	each := func(do func(doc) doc) []doc {
		out := make([]doc, len(l))
		for i, d := range l {
			if out[i] = do(d); !q.take(24+32*len(out[i])) || !q.spend(1) {
				return nil
			}
		}
		return out
	}
	switch f.k {
	case "$match":
		return q.find(&collection{docs: l}, spec)
	case "$limit", "$skip":
		if isNum && n > 0 {
			return q.page(l, doc{{f.k[1:], n}})
		}
	case "$sample":
		l = slices.Clone(l)
		rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] }) //nolint:gosec // $sample
		if n, ok := number(spec.get("size")); ok && n > 0 {
			return q.page(l, doc{{"limit", n}})
		}
	case "$count":
		if name, _ := f.v.(string); len(l) > 0 {
			return []doc{{{name, len(l)}}}
		}
	case "$sort":
		return q.arrange(l, spec)
	case "$group":
		return q.group(l, spec)
	case "$sortByCount":
		return q.arrange(q.group(l, doc{{"_id", f.v}, {"count", doc{{"$sum", 1}}}}), doc{{"count", -1}})
	case "$project":
		p, e := q.parsePlan(spec, true)
		if e != nil {
			q.err = e
			return l
		}
		return each(func(d doc) doc { return q.project(d, p) })
	case "$set", "$addFields":
		return each(func(d doc) doc {
			out := d
			for _, a := range spec {
				out = q.give(out, d, a.k, a.v)
			}
			return out
		})
	case "$unset":
		ks, isList := f.v.(array)
		if !isList {
			ks = array{f.v}
		}
		tree := doc{}
		for _, k := range ks {
			if k, ok := k.(string); ok {
				tree = q.set(tree, k, false)
			}
		}
		return each(func(d doc) doc { return q.project(d, plan{tree: tree}) })
	case "$replaceRoot", "$replaceWith":
		by := f.v
		if f.k == "$replaceRoot" {
			by = spec.get("newRoot")
		}
		return each(func(d doc) doc {
			v := q.expr(d, by)
			o, ok := v.(doc)
			if !ok {
				q.stop(40228, "Location40228", "'newRoot' expression  must evaluate to an object, but resulting value was: "+shown(v)+". Type of resulting value: '"+typeName(v)+"'. Input document: "+d.String()[:min(len(d.String()), 512)])
			}
			return o
		})
	case "$unwind":
		path, _ := f.v.(string)
		if spec != nil {
			path = spec.str("path")
		}
		path = strings.TrimPrefix(path, "$")
		var out []doc
		for _, d := range l {
			switch v := q.value(d, path).(type) {
			case nil:
			case array:
				for _, e := range v {
					if q.spend(len(d)) && q.take(24+32*len(d)) {
						out = append(out, q.set(d, path, e))
					}
				}
			default:
				out = append(out, d)
			}
		}
		return out
	}
	return l
}

// oid makes a new one, as the server does.
func (x *conn) oid() oid {
	o := x.process
	binary.BigEndian.PutUint32(o[:], uint32(time.Now().Unix()))
	n := x.made.Add(1)
	o[9], o[10], o[11] = byte(n>>16), byte(n>>8), byte(n)
	return o
}

// big keeps the big values of a document. The parts of a file wait for the file.
func (x *conn) big(v any, where string) {
	switch v := v.(type) {
	case doc:
		for _, f := range v {
			x.big(f.v, where)
		}
	case array:
		for _, e := range v {
			x.big(e, where)
		}
	case string:
		wire.Keep(x.d, x.c.Sess, v, where)
	case []byte:
		wire.Keep(x.d, x.c.Sess, string(v), where)
	}
}

func (x *conn) insert(q *search, db, coll string, cmd doc) doc {
	l, given := cmd.get("documents").(array)
	if !given {
		return failure(40414, "IDLFailedToParse", "BSON field 'insert.documents' is missing but a required field")
	}
	if len(l) == 0 {
		return failure(16, "InvalidLength", "Write batch sizes must be between 1 and 100000. Got 0 operations.")
	}
	n := 0
	errs := array{}
	for i, v := range l {
		d, ok := v.(doc)
		if !ok {
			continue
		}
		if e := x.insertOne(q, db, coll, d, i < 20); e != nil {
			errs = append(errs, append(doc{{"index", i}}, e...))
			if cmd.get("ordered") != false {
				break
			}
			continue
		}
		n++
	}
	r := doc{{"n", n}}
	if len(errs) > 0 {
		r = append(r, field{"writeErrors", errs})
	}
	return append(r, field{"ok", 1.0})
}

// insertOne returns what goes in writeErrors.
func (x *conn) insertOne(q *search, db, coll string, d doc, look bool) doc {
	bucket, part := strings.CutSuffix(coll, ".chunks")
	if !part || d.get("files_id") == nil {
		x.big(d, "mongodb "+db+"."+coll)
	}
	if look {
		var text strings.Builder
		for _, f := range d {
			if s, ok := f.v.(string); ok {
				text.WriteString(s + "\n")
			}
		}
		wire.Ransom(x.c.Sess, db+"."+coll, text.String())
	}
	if id := d.get("_id"); id == nil {
		d = append(doc{{"_id", x.oid()}}, d...)
	} else if d[0].k != "_id" {
		d = append(doc{{"_id", id}}, slices.DeleteFunc(slices.Clone(d), func(f field) bool { return f.k == "_id" })...)
	}
	if rank(d.get("_id")) == 5 {
		return doc{{"code", 53}, {"errmsg", "The '_id' value cannot be of type array"}}
	}
	e := &noRoom
	if c := x.st.open(db, coll); c != nil {
		e = x.st.put(q, db+"."+coll, c, -1, d)
	}
	if e != nil {
		if part && e.get("code") != 11000 {
			x.big(d, "mongodb "+db+"."+bucket+", part of a file")
		}
		return writeError(0, *e)[1:]
	}
	if bucket, ok := strings.CutSuffix(coll, ".files"); ok {
		x.file(db, bucket, d)
	}
	return nil
}

// part is the place of a chunk in its file.
func part(d doc) float64 { n, _ := number(d.get("n")); return n }

// file puts together a file that came through GridFS, and keeps it.
func (x *conn) file(db, bucket string, d doc) {
	c := x.st.coll(db, bucket+".chunks")
	if c == nil {
		return
	}
	var parts []doc
	size, id := 0, key(d.get("_id"))
	for _, p := range c.docs {
		if b, ok := p.get("data").([]byte); ok && key(p.get("files_id")) == id {
			parts = append(parts, p)
			size += len(b)
		}
	}
	if size == 0 {
		return
	}
	slices.SortStableFunc(parts, func(a, b doc) int { return cmp.Compare(part(a), part(b)) })
	b := make([]byte, 0, size)
	for _, p := range parts {
		b = append(b, p.get("data").([]byte)...)
	}
	sum, saved := x.d.Quarantine.Put(b)
	x.c.Sess.Log(event.Event{Kind: "persistence.file", SHA256: sum, Size: int64(size), Data: map[string]any{"path": d.str("filename"), "via": "mongodb gridfs " + db + "." + bucket, "saved": saved}})
}

func writeError(i int, e doc) doc {
	r := doc{{"index", i}, {"code", e.get("code")}, {"errmsg", e.get("errmsg")}}
	if v := e.get("keyPattern"); v != nil {
		r = append(r, field{"keyPattern", v}, field{"keyValue", e.get("keyValue")})
	}
	return r
}

func (x *conn) update(q *search, db, coll string, cmd doc) doc {
	l, given := cmd.get("updates").(array)
	if !given || len(l) == 0 {
		return failure(40414, "IDLFailedToParse", "BSON field 'update.updates' is missing but a required field")
	}
	n, changed := 0, 0
	errs, made := array{}, array{}
	wire.Ransom(x.c.Sess, coll, cmd.String())
	for i, v := range l {
		o, _ := v.(doc)
		f, _ := o.get("q").(doc)
		x.big(o.get("u"), "mongodb "+db+"."+coll)
		a, b, id, e := x.updateOne(q, db, coll, f, o.get("u"), o.get("multi") == true, o.get("upsert") == true)
		n, changed = n+a, changed+b
		if id != nil {
			made = append(made, doc{{"index", i}, {"_id", id}})
		}
		if e != nil {
			if errs = append(errs, writeError(i, *e)); cmd.get("ordered") != false {
				break
			}
		}
	}
	r := doc{{"n", n}}
	if len(errs) > 0 {
		r = append(r, field{"writeErrors", errs})
	}
	if len(made) > 0 {
		r = append(r, field{"upserted", made})
	}
	return append(r, field{"nModified", changed}, field{"ok", 1.0})
}

// updateOne does one update. id is that of the document an upsert made.
func (x *conn) updateOne(q *search, db, coll string, f doc, u any, multi, upsert bool) (n, changed int, id any, e *doc) {
	if e = q.check(f, 0); e == nil {
		e = q.checkUpdate(u, multi)
	}
	if e != nil {
		return
	}
	if c := x.st.coll(db, coll); c != nil {
		for i, d := range c.docs {
			if q.left <= 0 {
				return
			}
			if !q.matches(d, f, 0) {
				continue
			}
			var now doc
			if now, e = q.update(d, u, false); e != nil {
				return
			}
			n++
			if q.order(now, d) != 0 {
				if e = x.st.put(q, db+"."+coll, c, i, now); e != nil {
					return 0, 0, nil, e
				}
				changed++
			}
			if !multi {
				break
			}
		}
	}
	if n > 0 || !upsert {
		return
	}
	d, e := x.upsert(q, db, coll, f, u)
	if e != nil {
		return 0, 0, nil, e
	}
	return 1, 0, d.get("_id"), nil
}

func (x *conn) upsert(q *search, db, coll string, f doc, u any) (doc, *doc) {
	d, e := q.update(q.seedOf(f), u, true)
	if e != nil {
		return nil, e
	}
	if d.get("_id") == nil {
		d = append(doc{{"_id", x.oid()}}, d...)
	}
	if e := x.insertOne(q, db, coll, d, true); e != nil {
		w := append(failure(0, "DuplicateKey", e.str("errmsg")).with("code", e.get("code")), e[2:]...)
		return nil, &w
	}
	return d, nil
}

// modifying is an error in the words of findAndModify.
func modifying(e doc) doc {
	return slices.Clone(e).with("errmsg", "Plan executor error during findAndModify :: caused by :: "+e.str("errmsg"))
}

func (x *conn) findAndModify(q *search, db, coll string, cmd doc) doc {
	f, _ := cmd.get("query").(doc)
	by, _ := cmd.get("sort").(doc)
	spec, _ := cmd.get("fields").(doc)
	p, e := q.parsePlan(spec, false)
	if e == nil {
		e = q.check(f, 0)
	}
	remove, u := cmd.get("remove") == true, cmd.get("update")
	if e == nil && !remove {
		if u == nil {
			return failure(9, "FailedToParse", "Either an update or remove=true must be specified")
		}
		x.big(u, "mongodb "+db+"."+coll)
		e = q.checkUpdate(u, false)
	}
	if e != nil {
		return *e
	}
	var was, now doc
	c := x.st.coll(db, coll)
	if l := q.arrange(q.find(c, f), by); len(l) > 0 {
		was = l[0]
	}
	last := doc{{"n", 0}}
	is := func(d doc) bool { return q.order(d.get("_id"), was.get("_id")) == 0 }
	switch {
	case remove && was != nil:
		x.c.Sess.Tag("destroyer")
		x.st.remove(c, is)
		last = doc{{"n", 1}}
	case remove:
	case was != nil:
		if now, e = q.update(was, u, false); e != nil {
			return *e
		}
		if e = x.st.put(q, db+"."+coll, c, slices.IndexFunc(c.docs, is), now); e != nil {
			return modifying(*e)
		}
		last = doc{{"n", 1}, {"updatedExisting", true}}
	case cmd.get("upsert") == true:
		if now, e = x.upsert(q, db, coll, f, u); e != nil {
			return modifying(*e)
		}
		last = doc{{"n", 1}, {"updatedExisting", false}, {"upserted", now.get("_id")}}
	default:
		last = append(last, field{"updatedExisting", false})
	}
	if cmd.get("new") == true {
		was = now
	}
	var v any
	if was != nil {
		v = q.project(was, p)
	}
	return doc{{"lastErrorObject", last}, {"value", v}, {"ok", 1.0}}
}

func (x *conn) delete(q *search, c *collection, cmd doc) doc {
	x.c.Sess.Tag("destroyer")
	n := 0
	l, _ := cmd.get("deletes").(array)
	for _, v := range l {
		o, _ := v.(doc)
		if o.get("limit") == nil {
			return failure(40414, "IDLFailedToParse", "BSON field 'delete.deletes.limit' is missing but a required field")
		}
	}
	errs := array{}
	for i, v := range l {
		o, _ := v.(doc)
		f, _ := o.get("q").(doc)
		if e := q.check(f, 0); e != nil {
			errs = append(errs, writeError(i, *e))
			break
		}
		if c == nil {
			continue
		}
		one, _ := number(o.get("limit"))
		done := false
		n += x.st.remove(c, func(d doc) bool {
			if done || !q.matches(d, f, 0) {
				return false
			}
			done = one == 1
			return true
		})
	}
	r := doc{{"n", n}}
	if len(errs) > 0 {
		r = append(r, field{"writeErrors", errs})
	}
	return append(r, field{"ok", 1.0})
}

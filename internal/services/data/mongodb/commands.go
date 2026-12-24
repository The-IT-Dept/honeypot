package mongodb

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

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
	q := newSearch()
	r := func() doc {
		x.st.mu.Lock()
		defer x.st.mu.Unlock()
		if r := x.general(low, cmd, db); r != nil {
			return r
		}
		return x.onCollection(q, low, cmd, db)
	}()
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

// general answers what is not about one collection, or returns nil.
func (x *conn) general(low string, cmd doc, db string) doc {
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
		return doc{{"version", version}, {"gitVersion", "1d048c2294aeba3b4fb21b8d1de1ed1735750a77"}, {"modules", array{}}, {"allocator", "tcmalloc"}, {"javascriptEngine", "mozjs"}, {"sysInfo", "deprecated"},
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
		return x.users(low, cmd, db)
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
		return x.listDatabases(cmd)
	case "listcollections":
		return x.listCollections(cmd, db)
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

func (x *conn) listDatabases(cmd doc) doc {
	l := array{}
	total := int64(0)
	only := cmd.get("nameOnly") == true
	f, _ := cmd.get("filter").(doc)
	q := newSearch()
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

func (x *conn) listCollections(cmd doc, db string) doc {
	l := array{}
	f, _ := cmd.get("filter").(doc)
	q := newSearch()
	if e := q.check(f, 0); e != nil {
		return *e
	}
	for _, n := range names(x.st.dbs[db]) {
		e := doc{{"name", n}, {"type", "collection"}}
		if cmd.get("nameOnly") != true {
			e = append(e, field{"options", doc{}}, field{"info", doc{{"readOnly", false}, {"uuid", x.uuid(db + "." + n)}}}, field{"idIndex", doc{{"v", 2}, {"key", doc{{"_id", 1}}}, {"name", "_id_"}}})
		}
		if q.matches(e, f, 0) {
			l = append(l, e)
		}
	}
	return x.cursor(db+".$cmd.listCollections", l, cmd)
}

func (x *conn) rename(cmd doc) doc {
	from, _ := cmd[0].v.(string)
	a, b, _ := strings.Cut(from, ".")
	c, d, _ := strings.Cut(cmd.str("to"), ".")
	was := x.st.coll(a, b)
	switch {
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
	maxBatch   = 8 << 20 // bytes
	maxCursors = 32
)

type open struct {
	ns   string
	rest array
	used time.Time
}

// batch splits off what goes in one answer.
func batch(l array, most int) (now, rest array) {
	size := 0
	for i, v := range l {
		d, _ := v.(doc)
		if size += len(d.append(nil)); i >= most || i > 0 && size > maxBatch {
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
		x.st.cursors[id] = &open{ns, rest, time.Now()}
	}
	if now == nil {
		now = array{}
	}
	return doc{{"cursor", doc{{"firstBatch", now}, {"id", id}, {"ns", ns}}}, {"ok", 1.0}}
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
	}
	return doc{{"cursor", doc{{"nextBatch", now}, {"id", id}, {"ns", c.ns}}}, {"ok", 1.0}}
}

// onCollection answers what is about one collection, or returns nil.
func (x *conn) onCollection(q *search, low string, cmd doc, db string) doc {
	if !strings.Contains(" collstats listindexes count find distinct aggregate insert update findandmodify delete drop create createindexes dropindexes deleteindexes validate mapreduce compact collmod convertocapped ", " "+low+" ") {
		return nil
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
		return x.cursor(ns, l, cmd)
	case "count":
		f, e := filter("query")
		if e != nil {
			return *e
		}
		return doc{{"n", len(q.page(q.find(c, f), cmd))}, ok}
	case "find":
		f, e := filter("filter")
		if e != nil {
			return *e
		}
		if n, isNum := number(cmd.get("limit")); isNum && n < 0 {
			return failure(51024, "Location51024", "BSON field 'limit' value must be >= 0, actual value '"+shown(cmd.get("limit"))+"'")
		}
		spec, _ := cmd.get("projection").(doc)
		p, e := parsePlan(spec)
		if e != nil {
			return *e
		}
		by, _ := cmd.get("sort").(doc)
		out := array{}
		for _, d := range q.page(q.arrange(q.find(c, f), by), cmd) {
			out = append(out, q.project(d, p))
		}
		return x.cursor(ns, out, cmd)
	case "distinct":
		if cmd.str("key") == "" {
			return failure(40414, "IDLFailedToParse", "BSON field 'distinct.key' is missing but a required field")
		}
		f, e := filter("query")
		if e != nil {
			return *e
		}
		out, seen := array{}, map[string]bool{}
		for _, d := range q.find(c, f) {
			for _, v := range lookup(d, cmd.str("key")) {
				l, isList := v.(array)
				if !isList {
					l = array{v}
				}
				for _, v := range l {
					if k := key(v); !seen[k] {
						seen[k] = true
						out = append(out, v)
					}
				}
			}
		}
		slices.SortStableFunc(out, order)
		return doc{{"values", out}, ok}
	case "aggregate":
		return x.aggregate(q, db, arg, cmd)
	case "insert":
		return x.insert(db, arg, cmd)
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
	case "create", "createindexes":
		if low == "create" && c != nil {
			return doc{ok}
		}
		made := c == nil
		if c = x.st.open(db, arg); c == nil {
			return noRoom
		}
		if low == "create" {
			return doc{ok}
		}
		return x.createIndexes(c, cmd, made)
	case "dropindexes", "deleteindexes":
		if c == nil {
			return failure(26, "NamespaceNotFound", "ns not found "+ns)
		}
		n := 1 + len(c.indexes)
		what := cmd.get("index")
		if what == "*" {
			c.indexes = nil
			x.st.q.Add(0)
			return doc{{"nIndexesWas", n}, {"msg", "non-_id indexes dropped for collection"}, ok}
		}
		c.indexes = slices.DeleteFunc(slices.Clone(c.indexes), func(d doc) bool { return d.str("name") == what || order(d.get("key"), what) == 0 })
		if s, _ := what.(string); n == 1+len(c.indexes) {
			return failure(27, "IndexNotFound", "index not found with name ["+s+"]")
		}
		x.st.q.Add(0)
		return doc{{"nIndexesWas", n}, ok}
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
	if c == nil { // compact, collMod
		if low == "compact" {
			return failure(26, "NamespaceNotFound", "collection does not exist")
		}
		return failure(26, "NamespaceNotFound", "ns does not exist")
	}
	return doc{ok}
}

const maxIndexes = 63

func (x *conn) createIndexes(c *collection, cmd doc, made bool) doc {
	l, _ := cmd.get("indexes").(array)
	before := 1 + len(c.indexes)
	for _, v := range l {
		d, _ := v.(doc)
		if d.str("name") == "" || rank(d.get("key")) != 4 {
			return failure(9, "FailedToParse", "Error in specification "+shown(d)+" :: caused by :: The 'name' field is a required property of an index specification")
		}
		if slices.ContainsFunc(c.allIndexes(), func(i doc) bool { return i.str("name") == d.str("name") }) {
			continue
		}
		d = append(doc{{"v", 2}}, d...)
		if n := weigh(d); len(c.indexes) >= maxIndexes || n > 4096 || !x.st.q.Add(n) {
			return failure(67, "CannotCreateIndex", "add index fails, too many indexes")
		}
		c.indexes = append(c.indexes, d)
	}
	r := doc{{"numIndexesBefore", before}, {"numIndexesAfter", 1 + len(c.indexes)}}
	if before == 1+len(c.indexes) {
		r = append(r, field{"note", "all indexes already exist"})
	} else {
		r = append(r, field{"createdCollectionAutomatically", made})
	}
	return append(r, field{"ok", 1.0})
}

func (q *search) find(c *collection, f doc) []doc {
	if c == nil {
		return nil
	}
	if len(f) == 0 {
		return slices.Clone(c.docs)
	}
	var out []doc
	for _, d := range c.docs {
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
	l := q.find(x.st.coll(db, coll), nil)
	stages = stages[:min(len(stages), 100)]
	for _, s := range stages {
		d, _ := s.(doc)
		if len(d) != 1 {
			return failure(40323, "Location40323", "A pipeline stage specification object must contain exactly one field.")
		}
		if !strings.Contains(" $match $limit $skip $sample $count $group $project $addFields $set $unset $sort $unwind $replaceRoot $replaceWith $lookup $out $merge $collStats $indexStats $currentOp $listSessions $listLocalSessions $facet $sortByCount $unionWith $bucket $bucketAuto $graphLookup $redact $geoNear $search $documents $setWindowFields $densify $fill ", " "+d[0].k+" ") {
			return failure(40324, "Location40324", "Unrecognized pipeline stage name: '"+d[0].k+"'")
		}
		if f, ok := d[0].v.(doc); ok && d[0].k == "$match" {
			if e := q.check(f, 0); e != nil {
				return *e
			}
		}
	}
	for _, s := range stages {
		f := s.(doc)[0]
		spec, _ := f.v.(doc)
		switch f.k {
		case "$collStats":
			c := x.st.coll(db, coll)
			if c == nil {
				return failure(26, "NamespaceNotFound", "PlanExecutor error during aggregation :: caused by :: Unable to retrieve storageStats in $collStats stage :: caused by :: Collection ["+ns+"] not found.")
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
			other := q.find(x.st.coll(db, spec.str("from")), nil)
			for i, d := range l {
				v := value(d, spec.str("localField"))
				var with array
				for _, o := range other {
					if q.is(lookup(o, spec.str("foreignField")), v) && q.spend(len(o)) {
						with = append(with, o)
					}
				}
				l[i] = set(d, spec.str("as"), with)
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
			if f.k == "$out" {
				x.st.drop(in, to)
			}
			c := x.st.open(in, to)
			if c == nil {
				return noRoom
			}
			for _, d := range l {
				if d.get("_id") == nil {
					d = append(doc{{"_id", x.oid()}}, d...)
				}
				if c.has(d.get("_id")) {
					i := slices.IndexFunc(c.docs, func(o doc) bool { return order(o.get("_id"), d.get("_id")) == 0 })
					if i >= 0 && !x.st.replace(c, i, d) {
						return noRoom
					}
				} else if !x.st.add(c, d) {
					return noRoom
				}
			}
			l = nil
		default:
			l = q.stage(l, f)
		}
	}
	out := make(array, len(l))
	for i, d := range l {
		out[i] = d
	}
	return x.cursor(ns, out, cmd)
}

// stage is one step of an aggregation that needs no other collection. One it does not know leaves things as they are.
func (q *search) stage(l []doc, f field) []doc {
	spec, _ := f.v.(doc)
	n, isNum := number(f.v)
	each := func(do func(doc) doc) []doc {
		out := make([]doc, len(l))
		for i, d := range l {
			out[i] = do(d)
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
		p, e := parsePlan(spec)
		if e != nil {
			q.err = e
			return l
		}
		return each(func(d doc) doc { return q.project(d, p) })
	case "$set", "$addFields":
		return each(func(d doc) doc {
			for _, a := range spec {
				d = set(d, a.k, q.expr(d, a.v, 0))
			}
			return d
		})
	case "$unset":
		ks, isList := f.v.(array)
		if !isList {
			ks = array{f.v}
		}
		tree := doc{}
		for _, k := range ks {
			if k, ok := k.(string); ok {
				tree = set(tree, k, false)
			}
		}
		return each(func(d doc) doc { return q.project(d, plan{tree: tree}) })
	case "$replaceRoot", "$replaceWith":
		by := f.v
		if f.k == "$replaceRoot" {
			by = spec.get("newRoot")
		}
		return each(func(d doc) doc {
			if o, ok := q.expr(d, by, 0).(doc); ok {
				return o
			}
			return d
		})
	case "$unwind":
		path, _ := f.v.(string)
		if spec != nil {
			path = spec.str("path")
		}
		path = strings.TrimPrefix(path, "$")
		var out []doc
		for _, d := range l {
			switch v := value(d, path).(type) {
			case nil:
			case array:
				for _, e := range v {
					if q.spend(len(d)) {
						out = append(out, set(d, path, e))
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

func (x *conn) insert(db, coll string, cmd doc) doc {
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
		if e := x.insertOne(db, coll, d, i < 20); e != nil {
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
func (x *conn) insertOne(db, coll string, d doc, look bool) doc {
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
	c := x.st.open(db, coll)
	if c != nil && c.has(d.get("_id")) {
		id := doc{{"_id", d.get("_id")}}
		return doc{{"code", 11000}, {"errmsg", "E11000 duplicate key error collection: " + db + "." + coll + " index: _id_ dup key: { _id: " + shown(d.get("_id")) + " }"}, {"keyPattern", doc{{"_id", 1}}}, {"keyValue", id}}
	}
	if c == nil || !x.st.add(c, d) {
		if part {
			x.big(d, "mongodb "+db+"."+bucket+", part of a file")
		}
		return doc{{"code", noRoom.get("code")}, {"errmsg", noRoom.str("errmsg")}}
	}
	if bucket, ok := strings.CutSuffix(coll, ".files"); ok {
		x.file(db, bucket, d)
	}
	return nil
}

// file puts together a file that came through GridFS, and keeps it.
func (x *conn) file(db, bucket string, d doc) {
	c := x.st.coll(db, bucket+".chunks")
	if c == nil {
		return
	}
	var parts []doc
	size := 0
	for _, p := range c.docs {
		if b, ok := p.get("data").([]byte); ok && order(p.get("files_id"), d.get("_id")) == 0 {
			parts = append(parts, p)
			size += len(b)
		}
	}
	if size == 0 {
		return
	}
	slices.SortStableFunc(parts, func(a, b doc) int { return order(a.get("n"), b.get("n")) })
	b := make([]byte, 0, size)
	for _, p := range parts {
		b = append(b, p.get("data").([]byte)...)
	}
	sum, saved := x.d.Quarantine.Put(b)
	x.c.Sess.Log(event.Event{Kind: "persistence.file", SHA256: sum, Size: int64(size), Data: map[string]any{"path": d.str("filename"), "via": "mongodb gridfs " + db + "." + bucket, "saved": saved}})
}

func writeError(i int, e doc) doc {
	return doc{{"index", i}, {"code", e.get("code")}, {"errmsg", e.get("errmsg")}}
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
			if !q.matches(d, f, 0) {
				continue
			}
			var now doc
			if now, e = q.update(d, u, false); e != nil {
				return
			}
			n++
			if string(now.append(nil)) != string(d.append(nil)) {
				if !x.st.replace(c, i, now) {
					return n - 1, changed, nil, &noRoom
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
	d, e := q.update(seedOf(f), u, true)
	if e != nil {
		return nil, e
	}
	if d.get("_id") == nil {
		d = append(doc{{"_id", x.oid()}}, d...)
	}
	if e := x.insertOne(db, coll, d, true); e != nil {
		w := failure(0, "DuplicateKey", e.str("errmsg")).with("code", e.get("code"))
		return nil, &w
	}
	return d, nil
}

func (x *conn) findAndModify(q *search, db, coll string, cmd doc) doc {
	f, _ := cmd.get("query").(doc)
	by, _ := cmd.get("sort").(doc)
	spec, _ := cmd.get("fields").(doc)
	p, e := parsePlan(spec)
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
	is := func(d doc) bool { return order(d.get("_id"), was.get("_id")) == 0 }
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
		if !x.st.replace(c, slices.IndexFunc(c.docs, is), now) {
			return noRoom
		}
		last = doc{{"n", 1}, {"updatedExisting", true}}
	case cmd.get("upsert") == true:
		if now, e = x.upsert(q, db, coll, f, u); e != nil {
			return *e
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

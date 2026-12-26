// Package couchdb is a pretend CouchDB 3. It keeps what each source writes, and records the two old ways in: an
// administrator made through _users, and a program set as a query server.
package couchdb

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // CouchDB hashes with it
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("couchdb", New) }

const (
	maxDBs = 128
	maxDoc = 8_000_000 // max_document_size
)

type doc struct {
	rev  string
	body map[string]any // without _id and _rev
	size int
}

// store is what one source sees.
type store struct {
	mu     sync.Mutex
	dbs    map[string]map[string]doc
	config map[string]map[string]string
	q      *wire.Quota
	users  *wire.Accounts
}

// kept is a store as it is saved.
type kept struct {
	DBs    map[string]map[string]keptDoc
	Config map[string]map[string]string
	Users  json.RawMessage
}

type keptDoc struct {
	Rev  string
	Body map[string]any
}

// Save implements wire.Kept.
func (st *store) Save() []byte {
	st.mu.Lock()
	defer st.mu.Unlock()
	k := kept{map[string]map[string]keptDoc{}, st.config, st.users.Save()}
	for db, docs := range st.dbs {
		k.DBs[db] = map[string]keptDoc{}
		for id, d := range docs {
			k.DBs[db][id] = keptDoc{d.rev, d.body}
		}
	}
	b, err := json.Marshal(k)
	if err != nil {
		return nil
	}
	return b
}

// Load implements wire.Kept.
func (st *store) Load(b []byte) {
	var k kept
	if json.Unmarshal(b, &k) != nil || k.DBs == nil || k.Config == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.dbs = map[string]map[string]doc{}
	for db, docs := range k.DBs {
		if len(st.dbs) >= maxDBs || !st.q.Add(256+len(db)) {
			break
		}
		st.dbs[db] = map[string]doc{}
		for id, d := range docs {
			if n := size(d.Body); d.Body != nil && st.q.Add(n) {
				st.dbs[db][id] = doc{d.Rev, d.Body, n}
			}
		}
	}
	for _, sec := range k.Config {
		for n, v := range sec {
			st.q.Add(len(n) + len(v))
		}
	}
	st.config = k.Config
	st.users.Load(k.Users)
}

type service struct {
	d       svc.Deps
	sources *wire.Sources[*store]
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	s := &service{d: d}
	s.sources = wire.SourcesOf(d, "couchdb", func(q *wire.Quota) *store { return fresh(d.Machine, q) })
	// MochiWeb writes the headers in the order of their names, and answers HTTP/1.0 as such.
	order := func(h *httpx.Head) {
		slices.SortStableFunc(h.Fields, func(a, b [2]string) int { return strings.Compare(strings.ToLower(a[0]), strings.ToLower(b[0])) })
	}
	return &httpx.Server{Handler: s.serve, Silent: true, Old: true, Arrange: order, Quarantine: d.Quarantine, MaxBody: maxDoc, Largest: 256 << 20, Budget: d.Budget, Header: [][2]string{{"Cache-Control", "must-revalidate"}, {"Content-Length", ""}, {"Content-Type", "application/json"},
		{"Date", ""}, {"Server", "CouchDB/" + world.CouchDB.Version + " (Erlang OTP/26)"}}, BadRequest: []byte("HTTP/1.1 400 Bad Request\r\nServer: MochiWeb/1.0 (Any of you quaids got a smint?)\r\nContent-Length: 0\r\n\r\n")}, wire.Options(d, "couchdb")
}

func rev(n int, body map[string]any) string {
	b, _ := json.Marshal(body)
	return strconv.Itoa(n) + "-" + wire.MD5(string(b))
}

func fresh(m *identity.Machine, q *wire.Quota) *store {
	b, people := world.Bait(m), world.Staff(m)
	st := &store{q: q, users: wire.NewAccounts([]wire.Account{{Name: "admin"}, {Name: wire.Raw(people[1])}}, q), dbs: map[string]map[string]doc{"_replicator": {}, "_users": {}, "experiments": {}, "deployments": {}}, config: map[string]map[string]string{
		"admins":        {"admin": "-pbkdf2-" + m.Seed.Hex("couch/admin", 40) + "," + m.Seed.Hex("couch/salt", 32) + ",10"},
		"chttpd":        {"bind_address": "0.0.0.0", "port": "5984", "require_valid_user": "false"},
		"couchdb":       {"database_dir": "/var/lib/couchdb", "uuid": world.CouchUUID(m), "view_index_dir": "/var/lib/couchdb"},
		"query_servers": {}, "log": {"level": "info"}}}
	put := func(db, id string, v map[string]any) { st.dbs[db][id] = doc{rev: rev(1, v), body: v} }
	put("_users", "org.couchdb.user:"+people[1], map[string]any{"name": people[1], "type": "user", "roles": []any{"experiments"}, "password_scheme": "pbkdf2", "iterations": 10, "derived_key": m.Seed.Hex("couch/key", 40), "salt": m.Seed.Hex("couch/salt/user", 32)})
	put("deployments", "gateway", map[string]any{"model": world.Served(m), "host": m.FQDN(), "replicas": 1, "database_url": fmt.Sprintf("postgresql://gateway:%s@%s:5432/%s", b.DBPassword, m.PrivateIP, world.AppDB(m))})
	r := m.Seed.Rand("couch/runs")
	for i := range 12 {
		put("experiments", fmt.Sprintf("run-%04d", 310+i*7), map[string]any{"owner": people[1], "gpus": 8, "lr": []any{1e-4, 3e-4, 5e-5}[r.IntN(3)], "loss": float64(1100+r.IntN(900)) / 1000, "status": []any{"done", "done", "failed"}[r.IntN(3)]})
	}
	return st
}

type request struct {
	*service
	w    *httpx.Response
	r    *http.Request
	st   *store
	c    *svc.Conn
	user string

	code int // of the answer, which is sent when the store is free again
	page string
}

func (x *request) reply(code int, v any) {
	b, _ := json.Marshal(v)
	x.w.Set("Content-Length", strconv.Itoa(len(b)+1))
	x.code, x.page = code, string(b)+"\n"
}

func (x *request) fail(code int, e, reason string) {
	x.reply(code, obj("error", e, "reason", reason))
}

// object marshals with its keys in the order they were given.
type object []any

func obj(kv ...any) object { return kv }

// MarshalJSON implements json.Marshaler.
func (o object) MarshalJSON() ([]byte, error) {
	b := []byte{'{'}
	for i := 0; i+1 < len(o); i += 2 {
		if i > 0 {
			b = append(b, ',')
		}
		k, _ := json.Marshal(o[i])
		v, err := json.Marshal(o[i+1])
		if err != nil {
			return nil, err
		}
		b = append(append(append(b, k...), ':'), v...)
	}
	return append(b, '}'), nil
}

func (s *service) serve(w *httpx.Response, r *http.Request) {
	x := &request{service: s, w: w, r: r, c: httpx.Conn(r)}
	x.st = s.sources.For(x.c.Sess.Src.Addr())
	x.answer()
	if x.code != 0 {
		w.Send(x.code, "", x.page)
	}
}

func (x *request) answer() {
	s, w, r := x.service, x.w, x.r
	x.st.mu.Lock()
	defer x.st.mu.Unlock()
	w.Set("X-Couch-Request-ID", wire.MD5(x.c.Sess.ID + time.Now().String())[:10])
	w.Set("X-CouchDB-Body-Time", "0")
	if u, p, ok := r.BasicAuth(); ok {
		if !x.st.users.Password(s.d, x.c.Sess, u, p, false, "method", "basic") {
			x.fail(401, "unauthorized", "Name or password is incorrect.")
			return
		}
		x.user = u
	} else if ck, err := r.Cookie("AuthSession"); err == nil {
		b, _ := base64.RawURLEncoding.DecodeString(ck.Value)
		if u, at, ok := x.signed(string(b)); ok {
			if time.Since(at) > 10*time.Minute {
				x.w.Set("Set-Cookie", "AuthSession=; Version=1; Path=/; HttpOnly")
			} else {
				x.user = u
			}
		}
	}
	path := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
	for i := range path {
		if u, err := url.PathUnescape(path[i]); err == nil {
			path[i] = u
		}
	}
	x.route(path)
}

// cookie is the one that says who a client is: the name, the time in hexadecimal, and a hash of both with a secret.
func (x *request) cookie(name string, at time.Time) string {
	v := fmt.Sprintf("%s:%X", name, at.Unix())
	h := hmac.New(sha1.New, []byte(x.d.Machine.Seed.Hex("couch/secret", 32)))
	_, _ = h.Write([]byte(v))
	return v + ":" + string(h.Sum(nil))
}

// signed reads a cookie, if it is one of ours.
func (x *request) signed(v string) (user string, at time.Time, ok bool) {
	user, rest, _ := strings.Cut(v, ":")
	when, _, _ := strings.Cut(rest, ":")
	n, err := strconv.ParseInt(when, 16, 64)
	at = time.Unix(n, 0)
	return user, at, err == nil && x.cookie(user, at) == v
}

func (x *request) body() map[string]any {
	var v map[string]any
	_ = jsonsize.Decode(x.r.Context(), httpx.Body(x.r), &v)
	return v
}

func (x *request) route(p []string) {
	m := x.d.Machine
	switch p[0] {
	case "":
		x.reply(200, obj("couchdb", "Welcome", "version", world.CouchDB.Version, "git_sha", world.CouchDB.Build, "uuid", world.CouchUUID(m),
			"features", []string{"access-ready", "partitioned", "pluggable-storage-engines", "reshard", "scheduler"}, "vendor", obj("name", "The Apache Software Foundation")))
		return
	case "_up":
		x.reply(200, obj("seeds", obj(), "status", "ok"))
		return
	case "_session":
		x.session()
		return
	case "_utils":
		x.w.Set("Content-Type", "text/html")
		const page = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Project Fauxton</title><link rel=\"stylesheet\" href=\"dashboard.assets/css/styles.css\"></head>\n<body id=\"home\"><noscript>Fauxton Requires Javascript to be enabled.</noscript><div id=\"app\"></div></body>\n</html>\n"
		x.w.Set("Content-Length", strconv.Itoa(len(page)))
		x.code, x.page = 200, page
		return
	}
	if p[0] == "_users" && len(p) == 2 && x.r.Method == http.MethodPut { // anybody may sign up
		x.signUp(p[1])
		return
	}
	if x.user == "" {
		x.fail(401, "unauthorized", "You are not a server admin.")
		return
	}
	switch p[0] {
	case "_all_dbs":
		x.reply(200, sorted(x.st.dbs))
	case "_active_tasks":
		x.reply(200, []any{})
	case "_membership":
		x.reply(200, obj("all_nodes", []string{"couchdb@127.0.0.1"}, "cluster_nodes", []string{"couchdb@127.0.0.1"}))
	case "_uuids":
		n, _ := strconv.Atoi(httpx.Query(x.r).Get("count"))
		l := make([]string, min(max(n, 1), 1000))
		for i := range l {
			l[i] = wire.MD5(fmt.Sprint(x.c.Sess.ID, time.Now(), i))
		}
		x.reply(200, obj("uuids", l))
	case "_replicate":
		b := x.body()
		for _, k := range []string{"source", "target"} {
			u, _ := b[k].(string)
			if o, ok := b[k].(map[string]any); ok {
				u, _ = o["url"].(string)
			}
			if strings.Contains(u, "://") {
				wire.Forward(x.c.Sess, u, "replication "+k)
			}
		}
		x.fail(500, "replication_auth_error", "{session_request_failed,\"timeout\"}")
	case "_node", "_config":
		x.node(p)
	default:
		if strings.HasPrefix(p[0], "_") && x.st.dbs[p[0]] == nil {
			x.fail(400, "illegal_database_name", "Name: '"+p[0]+"'. Only lowercase characters (a-z), digits (0-9), and any of the characters _, $, (, ), +, -, and / are allowed. Must begin with a letter.")
			return
		}
		x.database(p)
	}
}

func sorted[T any](m map[string]T) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

func (x *request) session() {
	info := func(more ...any) object {
		return append(obj("ok", true), append(more, "info", obj("authentication_handlers", []string{"cookie", "default"}))...)
	}
	switch x.r.Method {
	case http.MethodPost:
		b := x.body()
		name, _ := b["name"].(string)
		pw, _ := b["password"].(string)
		if b == nil {
			v := httpx.Fields(string(httpx.Body(x.r)))
			name, pw = v.Get("name"), v.Get("password")
		}
		if name == "" || strings.Contains(name, ":") || !x.st.users.Password(x.d, x.c.Sess, name, pw, false, "method", "cookie") {
			x.fail(401, "unauthorized", "Name or password is incorrect.")
			return
		}
		x.w.Set("Set-Cookie", "AuthSession="+base64.RawURLEncoding.EncodeToString([]byte(x.cookie(name, time.Now())))+"; Version=1; Path=/; HttpOnly")
		x.reply(200, obj("ok", true, "name", name, "roles", []string{"_admin"}))
	case http.MethodDelete:
		x.w.Set("Set-Cookie", "AuthSession=; Version=1; Path=/; HttpOnly")
		x.reply(200, obj("ok", true))
	default:
		if x.user == "" {
			x.reply(200, info("userCtx", obj("name", nil, "roles", []string{})))
			return
		}
		x.reply(200, info("userCtx", obj("name", x.user, "roles", []string{"_admin"})))
	}
}

// signUp is CVE-2017-12635: a second "roles" key gave a new user every right.
func (x *request) signUp(id string) {
	b := x.body()
	name, _ := b["name"].(string)
	pw, _ := b["password"].(string)
	if b == nil || name == "" {
		x.fail(400, "bad_request", "invalid UTF-8 JSON")
		return
	}
	wire.Note(x.c.Sess, "account.created", "user", name, "password", pw, "admin", strings.Contains(string(httpx.Body(x.r)), "_admin"))
	salt := wire.MD5(x.c.Sess.ID + name)
	key, err := pbkdf2.Key(sha1.New, pw, []byte(salt), 10, 20)
	if err != nil {
		return
	}
	b["password_scheme"], b["iterations"], b["derived_key"], b["salt"] = "pbkdf2", 10, hex.EncodeToString(key), salt
	delete(b, "password")
	x.setUser(name, pw)
	x.put("_users", id, b)
}

// setUser gives a user a password that is right for this source here.
func (x *request) setUser(name, pw string) {
	p := wire.Raw(pw)
	x.st.users.Put(wire.Account{Name: wire.Raw(name), Pass: &p, Made: true})
}

// node answers for the server's own settings.
func (x *request) node(p []string) {
	if p[0] == "_node" {
		if len(p) < 3 {
			x.reply(200, obj("name", "couchdb@127.0.0.1"))
			return
		}
		if p[2] == "_stats" || p[2] == "_system" {
			up := int64(x.d.Seen(x.c.Sess.Src.Addr()).Machine.Uptime(time.Now()).Seconds()) - 38
			x.reply(200, obj("uptime", up, "memory", obj("other", 26500000, "atom", 631977, "processes", 21000000), "run_queue", 0, "os_proc_count", 0, "context_switches", telemetry.Counter(x.d.Machine, "couch/switches", 900, time.Now())))
			return
		}
		if p[2] != "_config" {
			x.fail(404, "not_found", "missing")
			return
		}
		p = p[2:]
	}
	c := x.st.config
	switch {
	case len(p) == 1:
		x.reply(200, c)
	case len(p) == 2:
		if c[p[1]] == nil {
			x.reply(200, obj())
			return
		}
		x.reply(200, c[p[1]])
	default:
		sec, key := p[1], strings.Join(p[2:], "/")
		old, had := c[sec][key]
		if x.r.Method == http.MethodGet || x.r.Method == http.MethodDelete {
			if !had {
				x.fail(404, "not_found", "unknown_config_value")
				return
			}
			if x.r.Method == http.MethodDelete {
				if delete(c[sec], key); sec == "admins" {
					x.st.users.Drop(key)
				}
				x.st.q.Add(0)
			}
			x.reply(200, old)
			return
		}
		var v string
		if jsonsize.Unmarshal(httpx.Body(x.r), &v) != nil {
			x.fail(400, "bad_request", "invalid UTF-8 JSON")
			return
		}
		wire.Note(x.c.Sess, "couchdb.config_set", "section", sec, "key", key, "value", v)
		if sec == "admins" { // another administrator, or a new password for one: the server only shows its hash
			salt := wire.MD5(x.c.Sess.ID + key)
			if k, err := pbkdf2.Key(sha1.New, v, []byte(salt), 10, 20); err == nil && !strings.HasPrefix(v, "-") {
				wire.Note(x.c.Sess, "account.created", "user", key, "password", v, "admin", true)
				x.setUser(key, v)
				v = "-pbkdf2-" + hex.EncodeToString(k) + "," + salt + ",10"
			}
		}
		if len(c) < 64 && x.st.q.Add(len(sec)+len(key)+len(v)-len(old)) {
			if c[sec] == nil {
				c[sec] = map[string]string{}
			}
			c[sec][key] = v
		}
		x.reply(200, old)
	}
}

func size(v map[string]any) int { b, _ := json.Marshal(v); return len(b) + 64 }

// put stores a document and answers.
func (x *request) put(db, id string, v map[string]any) {
	d, ok := x.store(db, id, v)
	if !ok {
		x.fail(500, "enospc", "enospc")
		return
	}
	x.w.Set("ETag", `"`+d.rev+`"`)
	x.reply(201, obj("ok", true, "id", id, "rev", d.rev))
}

// store stores a document if there is room. The request it came in is on record either way.
func (x *request) store(db, id string, v map[string]any) (d doc, ok bool) {
	old, had := x.st.dbs[db][id]
	delete(v, "_id")
	delete(v, "_rev")
	b, _ := json.Marshal(v)
	wire.Ransom(x.c.Sess, db+"/"+id, string(b))
	n := size(v)
	if !x.st.q.Add(n - old.size) {
		return doc{}, false
	}
	gen := 1
	if had {
		g, _, _ := strings.Cut(old.rev, "-")
		k, _ := strconv.Atoi(g)
		gen = k + 1
	}
	d = doc{rev(gen, v), v, n}
	x.st.dbs[db][id] = d
	return d, true
}

func (d doc) full(id string) object {
	o := obj("_id", id, "_rev", d.rev)
	for _, k := range sorted(d.body) {
		o = append(o, k, d.body[k])
	}
	return o
}

func (x *request) database(p []string) {
	db, method := p[0], x.r.Method
	docs, ok := x.st.dbs[db]
	if len(p) == 1 {
		switch method {
		case http.MethodPut:
			if ok {
				x.fail(412, "file_exists", "The database could not be created, the file already exists.")
				return
			}
			if len(x.st.dbs) >= maxDBs || !x.st.q.Add(256+len(db)) {
				x.fail(500, "enospc", "enospc")
				return
			}
			x.st.dbs[db] = map[string]doc{}
			x.reply(201, obj("ok", true))
			return
		case http.MethodDelete:
			if ok {
				for _, d := range docs {
					x.st.q.Add(-d.size)
				}
				delete(x.st.dbs, db)
				wire.Note(x.c.Sess, "db.drop", "database", db)
				x.reply(200, obj("ok", true))
				return
			}
		}
	}
	if !ok {
		x.fail(404, "not_found", "Database does not exist.")
		return
	}
	if len(p) == 1 {
		if method == http.MethodPost {
			v := x.body()
			if v == nil {
				x.fail(400, "bad_request", "invalid UTF-8 JSON")
				return
			}
			id, _ := v["_id"].(string)
			if id == "" {
				id = wire.MD5(fmt.Sprint(x.c.Sess.ID, time.Now()))
			}
			x.put(db, id, v)
			return
		}
		n := len(docs)
		x.reply(200, obj("instance_start_time", "0", "db_name", db, "purge_seq", 0, "update_seq", n+3, "sizes", obj("file", 16384+n*4096, "external", n*402, "active", n*611), "props", obj(), "doc_del_count", 0, "doc_count", n, "disk_format_version", 8, "compact_running", false, "cluster", obj("q", 2, "n", 1, "w", 1, "r", 1)))
		return
	}
	id := strings.Join(p[1:], "/")
	switch {
	case x.r.ContentLength > maxDoc:
		x.fail(413, "document_too_large", id)
	case id == "_all_docs", id == "_find":
		x.list(docs, id == "_find")
	case id == "_bulk_docs":
		l, _ := x.body()["docs"].([]any)
		out := []any{}
		for i, e := range l[:min(len(l), 1000)] {
			v, _ := e.(map[string]any)
			n, _ := v["_id"].(string)
			if v == nil {
				continue
			}
			if n == "" {
				n = wire.MD5(fmt.Sprint(x.c.Sess.ID, time.Now(), i))
			}
			r, _ := v["_rev"].(string)
			if old, had := docs[n]; had && old.rev != r {
				out = append(out, obj("id", n, "error", "conflict", "reason", "Document update conflict."))
				continue
			}
			if d, ok := x.store(db, n, v); ok {
				out = append(out, obj("ok", true, "id", n, "rev", d.rev))
			} else {
				out = append(out, obj("id", n, "error", "enospc", "reason", "enospc"))
			}
		}
		x.reply(201, out)
	case id == "_temp_view" || strings.Contains(id, "/_view/"):
		x.view(docs, id)
	case method == http.MethodPut:
		v := x.body()
		if v == nil {
			x.fail(400, "bad_request", "invalid UTF-8 JSON")
			return
		}
		r, _ := v["_rev"].(string)
		if r == "" {
			r = httpx.Query(x.r).Get("rev")
		}
		if d, ok := docs[id]; ok && d.rev != r {
			x.fail(409, "conflict", "Document update conflict.")
			return
		}
		x.put(db, id, v)
	default:
		d, ok := docs[id]
		if !ok {
			x.fail(404, "not_found", "missing")
			return
		}
		if method == http.MethodDelete {
			x.st.q.Add(-d.size)
			delete(docs, id)
			x.reply(200, obj("ok", true, "id", id, "rev", "2-"+wire.MD5(d.rev)))
			return
		}
		x.w.Set("ETag", `"`+d.rev+`"`)
		x.reply(200, d.full(id))
	}
}

func (x *request) list(docs map[string]doc, find bool) {
	q := httpx.Query(x.r)
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 0 {
		limit = 1000
	}
	if find {
		limit = 25
	}
	rows := []any{}
	for _, id := range sorted(docs) {
		if len(rows) >= limit {
			break
		}
		d := docs[id]
		switch {
		case find:
			rows = append(rows, d.full(id))
		case q.Get("include_docs") == "true":
			rows = append(rows, obj("id", id, "key", id, "value", obj("rev", d.rev), "doc", d.full(id)))
		default:
			rows = append(rows, obj("id", id, "key", id, "value", obj("rev", d.rev)))
		}
	}
	if find {
		x.reply(200, obj("docs", rows, "bookmark", "nil", "warning", "No matching index found, create an index to optimize query time."))
		return
	}
	x.reply(200, obj("total_rows", len(docs), "offset", 0, "rows", rows))
}

// view runs the program an attacker set for the view's language (CVE-2017-12636), in the pretend shell.
func (x *request) view(docs map[string]doc, id string) {
	lang, _ := x.body()["language"].(string)
	if design, _, ok := strings.Cut(id, "/_view/"); ok {
		lang, _ = docs[design].body["language"].(string)
	}
	servers := x.st.config["query_servers"]
	cmd := servers[lang]
	if cmd == "" && len(servers) > 0 && !slices.Contains([]string{"", "javascript", "query"}, lang) {
		x.fail(404, "unknown_query_language", lang)
		return
	}
	if cmd == "" {
		x.reply(200, obj("total_rows", 0, "offset", 0, "rows", []any{}))
		return
	}
	_, _, status := wire.Run(x.r.Context(), x.d, x.c.Sess, "couchdb", "couchdb query server "+lang, cmd, "[\"reset\",{\"reduce_limit\":true,\"timeout\":5000}]\n")
	x.fail(500, "os_process_error", fmt.Sprintf("{exit_status,%d}", status))
}

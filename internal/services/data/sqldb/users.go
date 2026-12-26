package sqldb

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // MySQL's older method
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/world"
)

// invalidHash is what MySQL's packages give the accounts that nobody may log in with.
const invalidHash = "$A$005$THISISACOMBINATIONOFINVALIDSALTANDPASSWORDTHATMUSTNEVERBRBEUSED"

type attrs = wire.Map[wire.Raw]

// Users are the accounts an install starts with. The roles that the baits elsewhere on the machine name are among them.
// In MySQL they may do anything. In PostgreSQL they are what such roles are: each owns its database, or was given what is
// in it, and only postgres is a superuser.
func Users(m *identity.Machine, d Dialect) []wire.Account {
	switch d {
	case MySQL:
		out := []wire.Account{{Name: "root", Attr: attrs{"host": "%,localhost", "all": "t"}}, {Name: "debian-sys-maint", Attr: attrs{"host": "localhost", "all": "t"}}, {Name: wire.Raw(world.AppDB(m)), Attr: attrs{"host": "%", "all": "t"}},
			{Name: "mysql.infoschema", Attr: attrs{"host": "localhost", "locked": "t", "g:*.*": "SELECT"}, Hash: invalidHash}, {Name: "mysql.session", Attr: attrs{"host": "localhost", "locked": "t", "g:*.*": "SHUTDOWN, SUPER"}, Hash: invalidHash}, {Name: "mysql.sys", Attr: attrs{"host": "localhost", "locked": "t"}, Hash: invalidHash}}
		maint := wire.Raw(world.MaintPassword(m))
		out[1].Pass = &maint
		for i, u := range out {
			if out[i].Attr["plugin"] = "caching_sha2_password"; u.Hash == "" {
				out[i].Hash = wire.Raw(sha2Hash(m.Seed, string(u.Name), ""))
			}
		}
		return out
	case Postgres:
		out := []wire.Account{role("postgres", 10, "super createrole createdb login repl bypassrls")}
		for i, n := range slices.Compact([]string{world.AppDB(m), "gateway", "mlflow", "scheduler", "grafana"}) { // the first may be the second
			out = append(out, role(n, 16384+i, "login"))
		}
		if m.Role == "head" {
			out = append(out, role("litellm", 16389, "login"))
		}
		for i := range out {
			out[i].Hash = wire.Raw(scramHash(m.Seed, string(out[i].Name), m.Seed.Hex("pg/noise/"+string(out[i].Name), 16)))
		}
		return out
	}
	return []wire.Account{{Name: "default"}}
}

func role(name string, id int, can string) wire.Account {
	a := attrs{"id": wire.Raw(fmt.Sprint(id)), "limit": "-1"}
	for w := range strings.FieldsSeq(can) {
		a[wire.Raw(w)] = "t"
	}
	return wire.Account{Name: wire.Raw(name), Attr: a}
}

// sha2Hash looks like what caching_sha2_password stores. It says nothing about the password but that it changed.
func sha2Hash(seed identity.Seed, user, pass string) string {
	r := seed.Rand("mysql/hash/" + user + "/" + pass)
	b := make([]byte, 63)
	for i := range b {
		if b[i] = byte(0x23 + r.IntN(0x5b)); i >= 20 || b[i] == '\'' || b[i] == '\\' {
			b[i] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[r.IntN(64)]
		}
	}
	return "$A$005$" + string(b)
}

// nativeHash is what mysql_native_password stores.
func nativeHash(pass string) string {
	a := sha1.Sum([]byte(pass)) //nolint:gosec // the protocol's
	b := sha1.Sum(a[:])         //nolint:gosec // the protocol's
	return "*" + strings.ToUpper(hex.EncodeToString(b[:]))
}

// scramHash is what PostgreSQL stores for a password.
func scramHash(seed identity.Seed, user, pass string) string {
	salt := []byte(seed.Hex("pg/salt/"+user+"/"+pass, 32))
	salt, _ = hex.DecodeString(string(salt))
	k, err := pbkdf2.Key(sha256.New, pass, salt, 4096, 32)
	if err != nil {
		return ""
	}
	mac := func(s string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(s)); return h.Sum(nil) }
	stored := sha256.Sum256(mac("Client Key"))
	e := base64.StdEncoding.EncodeToString
	return "SCRAM-SHA-256$4096:" + e(salt) + "$" + e(stored[:]) + ":" + e(mac("Server Key"))
}

// ending is the key of what happens when a session ends.
type ending struct{ *Session }

// Arrived makes sure that somebody who was let in has an account, with every right.
func (s *Session) Arrived() {
	if s.D == MySQL {
		s.Sess.AtEnd(ending{s}, s.Over)
	}
	if _, ok := s.Store.Accounts.Get(s.User); ok || s.User == "" {
		return
	}
	if s.D == MySQL {
		s.Store.Accounts.Put(wire.Account{Name: wire.Raw(s.User), Hash: wire.Raw(sha2Hash(s.Deps.Machine.Seed, s.User, "")), Attr: attrs{"host": "%", "all": "t", "plugin": "caching_sha2_password"}})
		return
	}
	a := role(s.User, s.roleID(), "super createdb login")
	a.Hash = wire.Raw(scramHash(s.Deps.Machine.Seed, s.User, s.Deps.Machine.Seed.Hex("pg/noise/"+s.User, 16)))
	s.Store.Accounts.Put(a)
}

func (s *Session) users() []wire.Account {
	return slices.DeleteFunc(s.Store.Accounts.List(), func(a wire.Account) bool { return a.Gone })
}

func (s *Session) roleID() int {
	id := 16390
	for _, a := range s.Store.Accounts.List() {
		n := 0
		if _, err := fmt.Sscan(string(a.Attr["id"]), &n); err == nil {
			id = max(id, n)
		}
	}
	return id + 1
}

// super reports whether the user may do anything.
func (s *Session) super() bool {
	a, ok := s.Store.Accounts.Get(s.who())
	return !ok || a.Is("super") || a.Is("all") || s.D == ClickHouse
}

// Super is super, for what a server tells a client that has just come.
func (s *Session) Super() bool { return s.super() }

// account reads 'user'@'host'.
func (p *parser) account() (user, host string) {
	t := p.next()
	if t.kind != word && t.kind != quoted && t.kind != str {
		p.refuse()
	}
	user, host = t.s, "%"
	if p.d == Postgres {
		return p.fold(t), ""
	}
	if a := p.peek(); a.kind == variable && !strings.HasPrefix(a.s, "@@") {
		host, _ = strings.CutPrefix(p.next().s, "@")
		if host == "" || p.peek().op("%") && p.peek().at == a.stop {
			host += p.next().s
		}
	}
	return user, host
}

// secret reads what says a password. hashed tells that it is only what the server would store.
func (s *Session) secret(p *parser) (pass, plugin string, hashed, ok bool) {
	if s.D == Postgres {
		_ = p.has("encrypted") || p.has("unencrypted")
		if !p.has("password") {
			return "", "", false, false
		}
		if p.has("null") {
			return "", "", true, true
		}
		pass = p.next().s
		return pass, "", strings.HasPrefix(pass, "SCRAM-SHA-256$") || strings.HasPrefix(pass, "md5") && len(pass) == 35, true
	}
	if !p.has("identified") {
		return "", "", false, false
	}
	plugin = "caching_sha2_password"
	if p.has("with") {
		plugin = p.next().s
	}
	switch {
	case p.has("by", "password"), p.has("as"):
		return p.next().s, plugin, true, true
	case p.has("by"):
		if p.has("random", "password") {
			return "", plugin, true, true
		}
		return p.next().s, plugin, false, true
	}
	return "", plugin, false, true
}

// setPassword changes an account and tells the log.
func (s *Session) setPassword(a *wire.Account, pass, plugin string, hashed bool, src string) {
	a.Pass, a.Open = nil, hashed
	if a.Hash = wire.Raw(pass); !hashed {
		p := wire.Raw(strings.Clone(pass))
		a.Pass = &p
		switch {
		case s.D == Postgres:
			a.Hash = wire.Raw(scramHash(s.Deps.Machine.Seed, string(a.Name), pass))
		case plugin == "mysql_native_password":
			a.Hash = wire.Raw(nativeHash(pass))
		default:
			a.Hash = wire.Raw(sha2Hash(s.Deps.Machine.Seed, string(a.Name), pass))
		}
	}
	if plugin != "" {
		a.Attr["plugin"] = wire.Raw(plugin)
	}
	wire.Note(s.Sess, "persistence.account", "user", string(a.Name), "password", pass, "hashed", hashed, "sql", src)
}

func (s *Session) userFailed(what, user, host string) *Error {
	return fault(1396, "HY000", "Operation "+what+" failed for '"+user+"'@'"+host+"'", "")
}

func (s *Session) createUser(p *parser, src string, quiet bool) Result {
	for {
		user, host := p.account()
		a, had := s.Store.Accounts.Get(user)
		if s.D == Postgres {
			if had {
				s.fail(fault(0, "42710", `role "`+user+`" already exists`, ""))
			}
			if !s.has("createrole") {
				s.fail(fault(0, "42501", "permission denied to create role", "Only roles with the CREATEROLE attribute may create roles."))
			}
			a = role(user, s.roleID(), "inherit")
			if p.toks[1].is("user") {
				a.Attr["login"] = "t"
			}
			s.options(p, &a, src)
		} else {
			hosts := strings.Split(string(a.Attr["host"]), ",")
			if had && slices.Contains(hosts, host) {
				if quiet {
					s.remark("Note", 3163, "Authorization ID '%s'@'%s' already exists.", user, host)
					return Result{}
				}
				s.fail(s.userFailed("CREATE USER", user, host))
			}
			if a.Attr = maps.Clone(a.Attr); !had {
				a = wire.Account{Name: wire.Raw(user), Attr: attrs{"plugin": "caching_sha2_password"}}
				hosts = nil
			}
			a.Attr["host"] = wire.Raw(strings.Join(append(hosts, host), ","))
			if pass, plugin, hashed, ok := s.secret(p); ok || !had {
				s.setPassword(&a, pass, plugin, hashed, src)
			}
		}
		if a.Made = true; !s.Store.Accounts.Put(a) {
			s.fail(fault(1114, "53100", s.words("The table 'user' is full", "could not extend file: No space left on device"), ""))
		}
		if !p.sym(",") {
			return Result{Tag: "CREATE ROLE"}
		}
	}
}

// options reads what CREATE ROLE and ALTER ROLE say of a role.
func (s *Session) options(p *parser, a *wire.Account, src string) {
	a.Attr = maps.Clone(a.Attr)
	doing := strings.ToLower(p.toks[0].s)
	p.has("with")
	for p.peek().kind != end {
		if pass, _, hashed, ok := s.secret(p); ok {
			s.setPassword(a, pass, "", hashed, src)
			continue
		}
		w := strings.ToLower(p.next().s)
		on := wire.Raw("t")
		name := w
		if v, no := strings.CutPrefix(w, "no"); no {
			name, on = v, ""
		}
		switch name {
		case "superuser":
			switch {
			case !s.super():
				s.fail(fault(0, "42501", "permission denied to "+doing+" role", "Only roles with the SUPERUSER attribute may "+map[bool]string{true: "create roles with", false: "change"}[doing == "create"]+" the SUPERUSER attribute."))
			case on == "" && a.Attr["id"] == "10":
				s.fail(fault(0, "42501", "permission denied to alter role", "The bootstrap user must have the SUPERUSER attribute."))
			}
			a.Attr["super"] = on
		case "createrole", "createdb", "login", "inherit", "bypassrls":
			a.Attr[wire.Raw(name)] = on
		case "replication":
			a.Attr["repl"] = on
		case "valid":
			p.has("until")
			a.Attr["until"] = wire.Raw(p.next().s)
		case "connection":
			p.has("limit")
			p.sym("-")
			p.next()
		case "in", "role", "admin", "user", "sysid":
			for p.peek().kind != end {
				p.next()
			}
		default:
			s.fail(fault(0, "42601", `unrecognized role option "`+w+`"`, "").here(p.toks[p.last].at))
		}
	}
	a.Attr = maps.Collect(func(yield func(wire.Raw, wire.Raw) bool) {
		for k, v := range a.Attr {
			if v != "" && !yield(k, v) {
				return
			}
		}
	})
}

func (s *Session) alterUser(p *parser, src string) Result {
	r := Result{Tag: "ALTER ROLE"}
	quiet := p.has("if", "exists")
	user, host := "", ""
	if p.peek().is("current_user", "user", "session_user") {
		p.next()
		p.brackets()
		user = s.User
	} else {
		user, host = p.account()
	}
	a, ok := s.Store.Accounts.Get(user)
	switch {
	case !ok && quiet && s.D == Postgres:
		return r
	case !ok && s.D == Postgres:
		s.fail(fault(0, "42704", `role "`+user+`" does not exist`, ""))
	case !ok, s.D == MySQL && host != "" && !slices.Contains(strings.Split(string(a.Attr["host"]), ","), host):
		if quiet {
			s.remark("Note", 3162, "Authorization ID '%s'@'%s' does not exist.", user, host)
			return r
		}
		s.fail(s.userFailed("ALTER USER", user, host))
	}
	if s.D == Postgres {
		if !s.has("createrole") && (user != s.who() || !p.peek().is("password", "encrypted", "set", "reset") && !p.peek().is("with") && !p.peek().is("superuser", "nosuperuser")) {
			s.fail(s.errAlterRole(p, user))
		}
		switch {
		case p.has("rename", "to"):
			n := p.ident()
			s.Store.Accounts.Drop(user)
			a.Name = wire.Raw(n)
		case p.has("set"), p.has("reset"), p.has("in"):
			return r
		default:
			s.options(p, &a, src)
		}
	} else {
		a.Attr = maps.Clone(a.Attr)
		if pass, plugin, hashed, ok := s.secret(p); ok {
			s.setPassword(&a, pass, plugin, hashed, src)
		}
		if p.has("account", "lock") {
			a.Attr["locked"] = "t"
		} else if p.has("account", "unlock") {
			delete(a.Attr, "locked")
		}
	}
	s.Store.Accounts.Put(a)
	return r
}

// errAlterRole says why somebody who may not make roles cannot change this one.
func (s *Session) errAlterRole(p *parser, user string) *Error {
	p.has("with")
	why := `Only roles with the CREATEROLE attribute and the ADMIN option on role "` + user + `" may alter this role.`
	switch {
	case p.peek().is("superuser", "nosuperuser"):
		why = "Only roles with the SUPERUSER attribute may change the SUPERUSER attribute."
	case p.peek().is("password", "encrypted"):
		why = "To change another role's password, the current user must have the CREATEROLE attribute and the ADMIN option on the role."
	}
	return fault(0, "42501", "permission denied to alter role", why)
}

// password is MySQL's SET PASSWORD [FOR user] = '…'.
func (s *Session) password(p *parser) {
	user := s.User
	if p.has("for") {
		user, _ = p.account()
	}
	p.want("=")
	if p.has("password") {
		p.want("(")
	}
	pass := p.next()
	a, ok := s.Store.Accounts.Get(user)
	if !ok {
		s.fail(fault(1133, "42000", "Can't find any matching row in the user table", ""))
	}
	a.Attr = maps.Clone(a.Attr)
	s.setPassword(&a, pass.s, "", false, p.src)
	s.Store.Accounts.Put(a)
}

func (s *Session) dropUser(p *parser, quiet bool) Result {
	if !s.has("createrole") {
		s.fail(fault(0, "42501", "permission denied to drop role", "Only roles with the CREATEROLE attribute and the ADMIN option on the target roles may drop roles."))
	}
	for {
		user, host := p.account()
		a, ok := s.Store.Accounts.Get(user)
		hosts := strings.Split(string(a.Attr["host"]), ",")
		switch {
		case s.D == Postgres && !ok && quiet:
			s.notices = append(s.notices, `role "`+user+`" does not exist, skipping`)
		case s.D == Postgres && !ok:
			s.fail(fault(0, "42704", `role "`+user+`" does not exist`, ""))
		case s.D == Postgres && (user == s.User || user == s.who()):
			s.fail(fault(0, "55006", "current user cannot be dropped", ""))
		case s.D == Postgres && a.Attr["id"] == "10":
			s.fail(fault(0, "2BP01", `cannot drop role `+user+` because it is required by the database system`, ""))
		case s.D == Postgres:
			if why := s.needs(user); len(why) > 0 {
				s.fail(fault(0, "2BP01", `role "`+user+`" cannot be dropped because some objects depend on it`, strings.Join(why, "\n")))
			}
			s.Store.Accounts.Drop(user)
		case !ok || !slices.Contains(hosts, host):
			if !quiet {
				s.fail(s.userFailed("DROP USER", user, host))
			}
			s.remark("Note", 3162, "Authorization ID '%s'@'%s' does not exist.", user, host)
		case len(hosts) > 1:
			a.Attr = maps.Clone(a.Attr)
			a.Attr["host"] = wire.Raw(strings.Join(slices.DeleteFunc(hosts, func(h string) bool { return h == host }), ","))
			s.Store.Accounts.Put(a)
		default:
			s.Store.Accounts.Drop(user)
		}
		if !p.sym(",") {
			return Result{Tag: "DROP ROLE"}
		}
	}
}

// renameUser is MySQL's RENAME USER a TO b.
func (s *Session) renameUser(p *parser) {
	for {
		from, host := p.account()
		if !p.has("to") {
			p.fail()
		}
		to, at := p.account()
		a, ok := s.Store.Accounts.Get(from)
		if _, there := s.Store.Accounts.Get(to); !ok || there {
			s.fail(s.userFailed("RENAME USER", from, host))
		}
		s.Store.Accounts.Drop(from)
		a.Name, a.Attr = wire.Raw(to), maps.Clone(a.Attr)
		a.Attr["host"] = wire.Raw(at)
		s.Store.Accounts.Put(a)
		if !p.sym(",") {
			return
		}
	}
}

// grant carries out GRANT and REVOKE.
func (s *Session) grant(p *parser, src string) Result {
	give := p.next().is("grant")
	if s.D == Postgres {
		return s.pgGrant(p, give)
	}
	s.ends()
	r := Result{}
	from := p.i
	for p.peek().kind != end && !p.peek().is("on", "to", "from") {
		p.next()
	}
	what := strings.ToUpper(strings.Join(strings.Fields(p.text(from, p.i)), " "))
	scope := ""
	if p.has("on") {
		_ = p.has("table") || p.has("function") || p.has("procedure")
		at := p.i
		for p.peek().kind != end && !p.peek().is("to", "from") {
			p.next()
		}
		scope = strings.ReplaceAll(p.text(at, p.i), "`", "")
		if !strings.Contains(scope, ".") {
			if scope == "*" && s.DB == "" || s.DB == "" {
				s.fail(fault(1046, "3D000", "No database selected", ""))
			}
			scope = s.DB + "." + scope
		}
	}
	p.next()
	what = strings.ReplaceAll(strings.ReplaceAll(what, ", ", ","), ",", ", ")
	if what == "ALL" {
		what = "ALL PRIVILEGES"
	}
	everything := !give && scope == "" && (what == "ALL PRIVILEGES, GRANT OPTION" || what == "ALL, GRANT OPTION")
	for {
		user, host := p.account()
		a, ok := s.Store.Accounts.Get(user)
		pass, plugin, hashed, old := s.secret(p) // up to 5.7 GRANT made the user, and set the password
		if ok = ok && slices.Contains(strings.Split(string(a.Attr["host"]), ","), host); !ok {
			switch {
			case give:
			case everything:
				s.fail(fault(1269, "HY000", "Can't revoke all privileges for one or more of the requested users", ""))
			default:
				s.fail(fault(1141, "42000", "There is no such grant defined for user '"+user+"' on host '"+host+"'", ""))
			}
			if old {
				s.fail(s.errNear(p.text(p.last, len(p.toks)), 1))
			}
			s.fail(fault(1410, "42000", "You are not allowed to create a user with GRANT", ""))
		}
		a.Attr = maps.Clone(a.Attr)
		if old {
			s.setPassword(&a, pass, plugin, hashed, src)
		}
		if everything {
			delete(a.Attr, "all")
			maps.DeleteFunc(a.Attr, func(k, _ wire.Raw) bool { return strings.HasPrefix(string(k), "g:") })
			s.Store.Accounts.Put(a)
			if !p.sym(",") {
				return r
			}
			continue
		}
		key := wire.Raw("g:" + scope)
		list := strings.Split(string(a.Attr[key]), ", ")
		switch {
		case give && what == "ALL PRIVILEGES":
			a.Attr[key] = "ALL PRIVILEGES"
		case give && a.Attr[key] != "ALL PRIVILEGES":
			for w := range strings.SplitSeq(what, ", ") {
				if !slices.Contains(list, w) {
					list = append(list, w)
				}
			}
			a.Attr[key] = wire.Raw(strings.Trim(strings.Join(list, ", "), ", "))
		case !give && what != "ALL PRIVILEGES":
			a.Attr[key] = wire.Raw(strings.Join(slices.DeleteFunc(list, func(w string) bool { return strings.Contains(", "+what+",", ", "+w+",") }), ", "))
		case !give:
			delete(a.Attr, key)
		}
		if a.Attr[key] == "" {
			delete(a.Attr, key)
		}
		if scope == "*.*" && what == "ALL PRIVILEGES" {
			if delete(a.Attr, "all"); give {
				a.Attr["all"] = "t"
			}
		}
		if len(a.Attr) < 200 {
			s.Store.Accounts.Put(a)
		}
		if give {
			wire.Note(s.Sess, "db.grant", "user", user, "privileges", what, "on", scope)
		}
		if !p.sym(",") {
			return r
		}
	}
}

// grants is SHOW GRANTS.
func (s *Session) grants(user, host string) Result {
	a, ok := s.Store.Accounts.Get(user)
	hosts := strings.Split(string(a.Attr["host"]), ",")
	if host == "" {
		if host = "%"; ok && !slices.Contains(hosts, "%") {
			host = hosts[0]
		}
	}
	if !ok || !slices.Contains(hosts, host) {
		s.fail(fault(1141, "42000", "There is no such grant defined for user '"+user+"' on host '"+host+"'", ""))
	}
	who := "`" + user + "`@`" + host + "`"
	r := Result{Cols: []Column{{"Grants for " + user + "@" + host, Text}}}
	add := func(l string) { r.Rows = append(r.Rows, []Value{text(l)}) }
	if a.Is("all") {
		for _, l := range section(MySQL, "grants") {
			if !strings.Contains(l, "PROXY") || user == "root" && host == "localhost" {
				add(strings.ReplaceAll(l, "`root`@`localhost`", who))
			}
		}
		return r
	}
	first := "GRANT USAGE ON *.* TO " + who
	if g := a.Attr["g:*.*"]; g != "" {
		first = "GRANT " + string(g) + " ON *.* TO " + who
	}
	add(first)
	for _, k := range slices.Sorted(maps.Keys(a.Attr)) {
		if on, ok := strings.CutPrefix(string(k), "g:"); ok && on != "*.*" {
			db, t, _ := strings.Cut(on, ".")
			if t != "*" {
				t = "`" + t + "`"
			}
			add("GRANT " + string(a.Attr[k]) + " ON `" + db + "`." + t + " TO " + who)
		}
	}
	return r
}

// showUser is SHOW CREATE USER.
func (s *Session) showUser(user, host string) Result {
	a, ok := s.Store.Accounts.Get(user)
	if !ok {
		s.fail(s.userFailed("SHOW CREATE USER", user, host))
	}
	lock := "UNLOCK"
	if a.Is("locked") {
		lock = "LOCK"
	}
	return Result{Cols: []Column{{"CREATE USER for " + user + "@" + host, Text}}, Rows: [][]Value{{text("CREATE USER `" + user + "`@`" + host + "` IDENTIFIED WITH '" + string(a.Attr["plugin"]) + "' AS '" + strings.ReplaceAll(string(a.Hash), "'", "\\'") +
		"' REQUIRE NONE PASSWORD EXPIRE DEFAULT ACCOUNT " + lock + " PASSWORD HISTORY DEFAULT PASSWORD REUSE INTERVAL DEFAULT PASSWORD REQUIRE CURRENT DEFAULT")}}}
}

// userTable is mysql.user, sorted as its primary key is.
func (s *Session) userTable() *Table {
	t := sheet(MySQL, "mysql", "user")
	yes := func(b bool) Value { return text(map[bool]string{true: "Y", false: "N"}[b]) }
	changed := s.Deps.Machine.Installed.UTC().Format("2006-01-02 15:04:05")
	for _, a := range s.users() {
		global := ", " + string(a.Attr["g:*.*"]) + ","
		for h := range strings.SplitSeq(string(a.Attr["host"]), ",") {
			row := make([]Value, len(t.Cols))
			for i, c := range t.Cols {
				if p, ok := strings.CutSuffix(c.Name, "_priv"); ok {
					row[i] = yes(a.Is("all") || strings.Contains(global, ", "+privilege(p)+","))
				} else if c.Type == Text {
					row[i] = text("")
				} else if c.Type == Int {
					row[i] = integer(0)
				}
			}
			t.Rows = append(t.Rows, row)
			t.put(row, "Host", text(h), "User", text(string(a.Name)), "plugin", text(string(a.Attr["plugin"])), "authentication_string", text(string(a.Hash)), "password_expired", text("N"), "password_last_changed", Value{changed, Time}, "account_locked", yes(a.Is("locked")),
				"password_lifetime", Value{}, "Password_reuse_history", Value{}, "Password_reuse_time", Value{}, "Password_require_current", Value{}, "User_attributes", Value{})
		}
	}
	slices.SortStableFunc(t.Rows, func(a, b []Value) int {
		if c := strings.Compare(a[0].S, b[0].S); c != 0 {
			return c
		}
		return strings.Compare(a[1].S, b[1].S)
	})
	return t
}

// privilege is the words of a GRANT for a column of mysql.user.
func privilege(col string) string {
	switch w := strings.ToUpper(strings.ReplaceAll(col, "_", " ")); w {
	case "SHOW DB":
		return "SHOW DATABASES"
	case "CREATE TMP TABLE":
		return "CREATE TEMPORARY TABLES"
	case "REPL SLAVE":
		return "REPLICATION SLAVE"
	case "REPL CLIENT":
		return "REPLICATION CLIENT"
	default:
		return w
	}
}

// changeUsers carries out a DELETE from mysql.user or an UPDATE of a hash there: the old way to change accounts.
func (s *Session) changeUsers(before, after *Table) {
	if !after.brief || s.D != MySQL || after.Name != "user" || s.dry {
		return
	}
	left := map[string][]string{}
	hash := map[string]string{}
	for _, r := range after.Rows {
		u := after.at(r, "User").S
		left[u] = append(left[u], after.at(r, "Host").S)
		hash[u] = after.at(r, "authentication_string").S
	}
	for _, r := range before.Rows {
		u := before.at(r, "User").S
		a, ok := s.Store.Accounts.Get(u)
		if !ok {
			continue
		}
		if left[u] == nil {
			s.Store.Accounts.Drop(u)
			continue
		}
		a.Attr = maps.Clone(a.Attr)
		a.Attr["host"] = wire.Raw(strings.Join(left[u], ","))
		if h := hash[u]; h != string(a.Hash) {
			s.setPassword(&a, h, "", true, s.src)
		}
		s.Store.Accounts.Put(a)
	}
	for u, hosts := range left {
		if _, ok := s.Store.Accounts.Get(u); !ok && u != "" {
			a := wire.Account{Name: wire.Raw(u), Made: true, Attr: attrs{"host": wire.Raw(strings.Join(hosts, ",")), "plugin": "caching_sha2_password", "all": "t"}}
			s.setPassword(&a, hash[u], "", true, s.src)
			s.Store.Accounts.Put(a)
		}
	}
}

// builtInRoles are those every PostgreSQL 16 has besides its users.
var builtInRoles = []struct{ id, name string }{{"3373", "pg_monitor"}, {"3374", "pg_read_all_settings"}, {"3375", "pg_read_all_stats"}, {"3377", "pg_stat_scan_tables"}, {"4200", "pg_signal_backend"}, {"4544", "pg_checkpoint"}, {"4550", "pg_use_reserved_connections"},
	{"4569", "pg_read_server_files"}, {"4570", "pg_write_server_files"}, {"4571", "pg_execute_server_program"}, {"6171", "pg_database_owner"}, {"6181", "pg_read_all_data"}, {"6182", "pg_write_all_data"}, {"6304", "pg_create_subscription"}}

// roleTable is pg_authid and the views on it.
func (s *Session) roleTable(name string) *Table {
	t := sheet(Postgres, "pg_catalog", name)
	b := func(a wire.Account, w string) Value { return s.boolean(a.Is(w)) }
	list := s.users()
	slices.SortStableFunc(list, func(a, b wire.Account) int { return strings.Compare(string(a.Name), string(b.Name)) })
	hidden := name == "pg_user" || name == "pg_roles"
	for _, a := range list {
		n, id, hash := text(string(a.Name)), Value{string(a.Attr["id"]), Int}, text(string(a.Hash))
		if hidden {
			hash = text("********")
		} else if a.Hash == "" {
			hash = Value{}
		}
		until := Value{}
		if u := a.Attr["until"]; u != "" {
			until = Value{string(u), Time}
		}
		if name == "pg_user" || name == "pg_shadow" {
			if !a.Is("login") {
				continue
			}
			t.add("usename", n, "usesysid", id, "usecreatedb", b(a, "createdb"), "usesuper", b(a, "super"), "userepl", b(a, "repl"), "usebypassrls", b(a, "bypassrls"), "passwd", hash, "valuntil", until)
			continue
		}
		t.add("oid", id, "rolname", n, "rolsuper", b(a, "super"), "rolinherit", s.boolean(true), "rolcreaterole", b(a, "createrole"), "rolcreatedb", b(a, "createdb"), "rolcanlogin", b(a, "login"), "rolreplication", b(a, "repl"),
			"rolbypassrls", b(a, "bypassrls"), "rolconnlimit", integer(-1), "rolpassword", hash, "rolvaliduntil", until)
	}
	if name == "pg_roles" || name == "pg_authid" {
		for _, r := range builtInRoles {
			no := s.boolean(false)
			t.add("oid", Value{r.id, Int}, "rolname", text(r.name), "rolsuper", no, "rolinherit", s.boolean(true), "rolcreaterole", no, "rolcreatedb", no, "rolcanlogin", no, "rolreplication", no,
				"rolbypassrls", no, "rolconnlimit", integer(-1), "rolpassword", map[bool]Value{true: text("********")}[hidden])
		}
	}
	return t
}

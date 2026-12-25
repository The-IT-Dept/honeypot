package sqldb

import (
	"maps"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// What PostgreSQL lets a role do. A superuser may do anything, the owner of a table anything with it, and others what
// somebody granted. An intruder who came in as an application finds the walls that are there in every such database.

// rights are the letters that access lists have for what one can do with a table, in their order.
const rights = "arwdDxt"

var rightNames = map[string]string{"insert": "a", "select": "r", "update": "w", "delete": "d", "truncate": "D", "references": "x", "trigger": "t", "all": rights, "usage": "", "execute": "", "create": "", "connect": "", "temporary": "", "temp": "", "maintain": ""}

// who is the role whose rights count: the one that logged in, unless SET ROLE chose another.
func (s *Session) who() string {
	if s.Role != "" {
		return s.Role
	}
	return s.User
}

// roles are a role and all it is a member of.
func (s *Session) roles(of string) []string {
	out := []string{of}
	for i := 0; i < len(out) && len(out) < 64; i++ {
		a, _ := s.Store.Accounts.Get(out[i])
		for _, r := range memberOf(a) {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

func memberOf(a wire.Account) []string {
	return strings.FieldsFunc(string(a.Attr["in"]), func(r rune) bool { return r == ',' })
}

func (t *Table) owner() string {
	if t.Owner == "" {
		return "postgres"
	}
	return string(t.Owner)
}

func (d *DB) owner() string {
	if d.Owner == "" {
		return "postgres"
	}
	return d.Owner
}

// may reports whether the current role has one of the rights on a table.
func (s *Session) may(t *Table, right byte) bool {
	if s.D != Postgres || s.super() {
		return true
	}
	if t.brief {
		return !slices.Contains([]string{"pg_authid", "pg_shadow", "pg_statistic", "pg_hba_file_rules", "pg_user_mapping"}, t.Name)
	}
	mine := s.roles(s.who())
	if slices.Contains(mine, t.owner()) {
		return true
	}
	for role, can := range t.Rights {
		if (role == "" || slices.Contains(mine, string(role))) && strings.IndexByte(string(can), right) >= 0 {
			return true
		}
	}
	return false
}

func kindOf(t *Table) string {
	switch {
	case t.Step != 0:
		return "sequence"
	case t.View != "", t.brief && slices.Contains([]string{"pg_shadow", "pg_hba_file_rules"}, t.Name):
		return "view"
	}
	return "table"
}

// must fails if the current role lacks a right on a table. Nothing is checked of a statement that is only described.
func (s *Session) must(t *Table, right byte) {
	if !s.dry && !s.may(t, right) {
		s.fail(fault(0, "42501", "permission denied for "+kindOf(t)+" "+t.Name, ""))
	}
}

// owned fails if the current role may not change what a table is.
func (s *Session) owned(t *Table) {
	if s.D == Postgres && !s.dry && !s.super() && (t.brief || !slices.Contains(s.roles(s.who()), t.owner())) {
		s.fail(fault(0, "42501", "must be owner of "+kindOf(t)+" "+t.Name, ""))
	}
}

// mayCreate fails if the current role may not make a relation in a schema. The one called public is only for the owner
// of the database.
func (s *Session) mayCreate(schema string, at int) {
	if s.D != Postgres || s.super() || schema != "" && schema != "public" {
		return
	}
	if d := s.Store.db(s.DB); d != nil && !slices.Contains(s.roles(s.who()), d.owner()) {
		s.fail(fault(0, "42501", "permission denied for schema public", "").here(at))
	}
}

// has reports whether the current role is a superuser or has an attribute.
func (s *Session) has(attr string) bool {
	a, _ := s.Store.Accounts.Get(s.who())
	return s.D != Postgres || s.super() || a.Is(attr)
}

// newTable gives a table to the current role and puts it in the database.
func (s *Session) newTable(d *DB, t *Table) {
	if w := s.who(); s.D == Postgres && w != "postgres" {
		t.Owner = wire.Raw(w)
	}
	if !s.Store.createTable(d, t) {
		s.full(t)
	}
}

// newOwner reads a role after OWNER TO.
func (s *Session) newOwner(p *parser, t *Table) {
	if !p.has("to") {
		p.fail()
	}
	r := s.role(p)
	s.own(t)
	t.Owner = wire.Raw(strings.Clone(r))
}

// role reads the name of one there is.
func (s *Session) role(p *parser) string {
	if p.peek().is("current_user", "current_role", "session_user") {
		if p.next(); p.toks[p.last].is("session_user") {
			return s.User
		}
		return s.who()
	}
	n, _ := p.account()
	if _, ok := s.Store.Accounts.Get(n); !ok && !slices.ContainsFunc(builtInRoles, func(r struct{ id, name string }) bool { return r.name == n }) {
		s.fail(fault(0, "42704", `role "`+n+`" does not exist`, ""))
	}
	return n
}

// setRole is SET ROLE and SET SESSION AUTHORIZATION. It reports false for any other SET.
func (s *Session) setRole(p *parser) bool {
	from := p.i
	_ = p.has("session") || p.has("local")
	who := false
	switch {
	case p.has("role"):
	case p.has("authorization"):
		who = true
	default:
		p.i = from
		return false
	}
	_ = p.has("to") || p.sym("=")
	if p.has("none") || p.has("default") {
		s.Role = ""
		return true
	}
	n, _ := p.account()
	switch _, ok := s.Store.Accounts.Get(n); {
	case !ok:
		s.fail(fault(0, "22023", `role "`+n+`" does not exist`, ""))
	case who && !s.super() && n != s.User:
		s.fail(fault(0, "42501", `permission denied to set session authorization "`+n+`"`, ""))
	}
	was := s.Role
	if s.Role = ""; !s.super() && !slices.Contains(s.roles(s.User), n) { // it is the one that logged in who may, or may not
		s.Role = was
		s.fail(fault(0, "42501", `permission denied to set role "`+n+`"`, ""))
	}
	if s.Role = strings.Clone(n); n == s.User {
		s.Role = ""
	}
	return true
}

// reset is RESET of one setting or of all.
func (s *Session) reset(p *parser) Result {
	p.next()
	switch w := p.next(); {
	case w.is("role"), w.is("session") && p.has("authorization"):
		s.Role = ""
	case w.is("all"):
		s.vars = nil
	default:
		delete(s.vars, strings.ToLower(w.s))
	}
	return Result{Tag: "RESET"}
}

// pgGrant is PostgreSQL's GRANT and REVOKE: of rights on tables, or of roles.
func (s *Session) pgGrant(p *parser, give bool) Result {
	r := Result{Tag: map[bool]string{true: "GRANT", false: "REVOKE"}[give]}
	_ = p.has("grant", "option", "for") || p.has("admin", "option", "for")
	var words []token
	for !p.peek().is("on", "to", "from") {
		if p.peek().kind == end {
			p.fail()
		}
		if t := p.next(); t.kind == word || t.kind == quoted {
			words = append(words, t)
		} else if t.op("(") { // some columns only
			p.i--
			p.brackets()
		}
	}
	if !p.peek().is("on") {
		s.grantRoles(p, words, give)
		return Result{Tag: r.Tag + " ROLE"}
	}
	letters := ""
	for _, w := range words {
		l, ok := rightNames[strings.ToLower(w.s)]
		if !ok && !w.is("privileges", "set", "alter", "system") {
			s.fail(fault(0, "42601", `unrecognized privilege type "`+strings.ToLower(w.s)+`"`, "").here(-1))
		}
		letters += l
	}
	p.next()
	var on []*Table
	switch {
	case p.has("all", "tables", "in", "schema"):
		p.ident()
		on = s.tables(s.DB)
	case p.peek().is("database", "schema", "sequence", "function", "procedure", "routine", "language", "tablespace", "type", "domain", "foreign", "parameter", "large", "all") && p.after(1).kind != op:
		for !p.peek().is("to", "from") {
			if p.next().kind == end {
				p.fail()
			}
		}
	default:
		for p.has("table"); ; {
			schema, name := p.name()
			t := s.find(schema, name)
			if !s.dry && (t.brief && !s.super() || !t.brief && !s.super() && !slices.Contains(s.roles(s.who()), t.owner())) {
				s.fail(fault(0, "42501", "permission denied for "+kindOf(t)+" "+t.Name, ""))
			}
			if on = append(on, t); !p.sym(",") {
				break
			}
		}
	}
	if !p.has("to") && !p.has("from") {
		p.fail()
	}
	for {
		p.has("group")
		who := ""
		if !p.has("public") {
			who = s.role(p)
		}
		for _, t := range on {
			if !t.brief {
				s.allow(t, who, letters, give)
			}
		}
		if !p.sym(",") {
			break
		}
	}
	s.Store.q.Add(0)
	return r
}

// allow changes what a role may do with a table. The first change writes down what its owner may.
func (s *Session) allow(t *Table, who, letters string, give bool) {
	s.own(t)
	if t.Rights = maps.Clone(t.Rights); t.Rights == nil {
		t.Rights = wire.Map[wire.Raw]{wire.Raw(t.owner()): rights}
	}
	has := string(t.Rights[wire.Raw(who)])
	var b strings.Builder
	for _, l := range rights {
		if in := strings.ContainsRune(has, l); strings.ContainsRune(letters, l) && give || in && (give || !strings.ContainsRune(letters, l)) {
			b.WriteRune(l)
		}
	}
	if b.Len() == 0 {
		delete(t.Rights, wire.Raw(who))
	} else if len(t.Rights) < maxRights {
		t.Rights[wire.Raw(strings.Clone(who))] = wire.Raw(b.String())
	}
}

// acl is a table's access list as the catalogue has it: the owner, everybody, and the rest by name.
func (t *Table) acl() Value {
	if t.Rights == nil {
		return Value{}
	}
	var l []string
	add := func(role string) {
		if can := t.Rights[wire.Raw(role)]; can != "" {
			l = append(l, role+"="+string(can)+"/"+t.owner())
		}
	}
	add(t.owner())
	for _, r := range slices.Sorted(maps.Keys(t.Rights)) {
		if string(r) != t.owner() {
			add(string(r))
		}
	}
	return text("{" + strings.Join(l, ",") + "}")
}

func (s *Session) grantRoles(p *parser, words []token, give bool) {
	var list []string
	for _, w := range words {
		n := p.fold(w)
		if _, ok := s.Store.Accounts.Get(n); !ok && !slices.ContainsFunc(builtInRoles, func(r struct{ id, name string }) bool { return r.name == n }) {
			s.fail(fault(0, "42704", `role "`+n+`" does not exist`, ""))
		}
		list = append(list, strings.Clone(n))
	}
	if !p.has("to") && !p.has("from") {
		p.fail()
	}
	for {
		p.has("group")
		a, _ := s.Store.Accounts.Get(s.role(p))
		if !s.has("createrole") {
			s.fail(fault(0, "42501", `permission denied to grant role "`+list[0]+`"`, `Only roles with the ADMIN option on role "`+list[0]+`" may grant this role.`))
		}
		in := memberOf(a)
		for _, r := range list {
			switch at := slices.Index(in, r); {
			case give && at < 0 && len(in) < 64:
				if slices.Contains(s.roles(r), string(a.Name)) {
					s.fail(fault(0, "0LP01", `role "`+string(a.Name)+`" is a member of role "`+r+`"`, ""))
				}
				in = append(in, r)
			case !give && at < 0:
				s.warn(`role "` + string(a.Name) + `" has not been granted membership in role "` + r + `" by role "` + s.who() + `"`)
			case !give:
				in = slices.Delete(in, at, at+1)
			}
		}
		a.Attr = maps.Clone(a.Attr)
		if a.Attr["in"] = wire.Raw(strings.Join(in, ",")); len(in) == 0 {
			delete(a.Attr, "in")
		}
		s.Store.Accounts.Put(a)
		if !p.sym(",") {
			return
		}
	}
}

// needs lists what would be left without its role, as DROP ROLE says it.
func (s *Session) needs(role string) (out []string) {
	for _, d := range s.Store.dbs {
		if d.owner() == role {
			out = append(out, "owner of database "+d.Name)
		}
		if d.Name != s.DB {
			continue
		}
		for _, t := range d.Tables {
			if t.owner() == role {
				out = append(out, "owner of "+kindOf(t)+" "+t.Name)
			} else if t.Rights[wire.Raw(role)] != "" {
				out = append(out, "privileges for "+kindOf(t)+" "+t.Name)
			}
		}
	}
	return out
}

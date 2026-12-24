// Package sqldb is a very small SQL engine over a made-up database, shared by the fake MySQL, PostgreSQL and ClickHouse
// servers. It answers what intruders ask of a database they have got into: what is here, show me some of it, drop it, leave
// a note. Whatever would reach outside a real server (files, programs, libraries) reaches the pretend machine and is recorded.
package sqldb

import (
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// Dialect is whose SQL it speaks.
type Dialect uint8

// The dialects.
const (
	MySQL Dialect = iota
	Postgres
	ClickHouse
)

// Table is a table. Rows are never changed in place, so that tables nobody has touched are shared between sources.
type Table struct {
	Name string
	Cols []Column
	Rows [][]Value

	loose bool // a catalogue table: columns it lacks are NULL, not errors
}

// DB is a database.
type DB struct {
	Name   string
	Tables []*Table
}

func (d *DB) table(name string) *Table {
	for _, t := range d.Tables {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

// Store is one source's databases.
type Store struct {
	mu    sync.Mutex
	dbs   []*DB
	funcs map[string]string // user-defined functions, and the library each came from
	large map[string][]byte // PostgreSQL's large objects
	q     *wire.Quota
}

const (
	maxDBs    = 64
	maxTables = 256 // in one database
	maxCols   = 256
)

// NewStore returns the databases as a new source finds them.
func NewStore(base []*DB, q *wire.Quota) *Store {
	s := &Store{q: q, funcs: map[string]string{}, large: map[string][]byte{}}
	for _, d := range base {
		c := &DB{Name: d.Name}
		for _, t := range d.Tables {
			u := *t
			c.Tables = append(c.Tables, &u)
		}
		s.dbs = append(s.dbs, c)
	}
	return s
}

func (s *Store) db(name string) *DB {
	for _, d := range s.dbs {
		if strings.EqualFold(d.Name, name) {
			return d
		}
	}
	return nil
}

func weight(row []Value) int {
	n := 48
	for _, v := range row {
		n += len(v.S) + 24
	}
	return n
}

func (s *Store) insert(t *Table, rows [][]Value) bool {
	n := 0
	for _, r := range rows {
		n += weight(r)
	}
	if !s.q.Add(n) {
		return false
	}
	t.Rows = append(slices.Clip(t.Rows), rows...)
	return true
}

func (s *Store) createDB(name string) bool {
	if len(s.dbs) >= maxDBs || len(name) > 64 || !s.q.Add(256) {
		return false
	}
	s.dbs = append(s.dbs, &DB{Name: strings.Clone(name)})
	return true
}

func (s *Store) createTable(d *DB, t *Table) bool {
	if len(d.Tables) >= maxTables || len(t.Cols) > maxCols || len(t.Name) > 128 || !s.q.Add(256+64*len(t.Cols)) {
		return false
	}
	d.Tables = append(d.Tables, t)
	return true
}

var (
	first  = strings.Fields("Alex Bianca Chen Daria Emeka Fatima Goran Hana Ivan Jia Kofi Lena Mateo Nadia Omar Priya Quinn Rosa Sven Tala Uma Viktor Wren Xavier Yuki Zane")
	last   = strings.Fields("Abara Berg Costa Dimitrov Eriksen Fujita Grant Haddad Ibarra Jensen Kaur Lindqvist Moreau Novak Okafor Petrov Quist Rahman Sato Tran Ueda Varga Weiss Xu Yilmaz Zhou")
	models = strings.Fields("llama-3.3-70b qwen3-235b deepseek-v3.2 glm-5 whisper-large-v3 flux-1-dev")
)

// Demo is the made-up company behind every install: who uses its GPU service, and what they pay. Every address is at
// example.com, every key and card token is noise, and it all comes from the seed.
func Demo(m *identity.Machine, d Dialect) []*DB {
	r := m.Seed.Rand("sqldb/demo")
	day := func(n int) string { return m.Boot.AddDate(0, 0, -n).Format("2006-01-02") + " " }
	clock := func() string {
		return string([]byte{'0' + byte(r.IntN(2)), '0' + byte(r.IntN(10)), ':', '0' + byte(r.IntN(6)), '0' + byte(r.IntN(10)), ':', '0' + byte(r.IntN(6)), '0' + byte(r.IntN(10))})
	}
	hash := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[r.IntN(64)]
		}
		return string(b)
	}
	hexa := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "0123456789abcdef"[r.IntN(16)]
		}
		return string(b)
	}
	at := func(s string) Value { return Value{s, Time} }
	users := &Table{Name: "users", Cols: []Column{{"id", Int}, {"email", Text}, {"name", Text}, {"password_hash", Text}, {"role", Text}, {"credit_usd", Float}, {"created_at", Time}, {"last_login", Time}}}
	keys := &Table{Name: "api_keys", Cols: []Column{{"id", Int}, {"user_id", Int}, {"key_prefix", Text}, {"key_sha256", Text}, {"scopes", Text}, {"created_at", Time}, {"revoked", Int}}}
	usage := &Table{Name: "usage_daily", Cols: []Column{{"day", Time}, {"user_id", Int}, {"model", Text}, {"requests", Int}, {"prompt_tokens", Int}, {"completion_tokens", Int}}}
	customers := &Table{Name: "customers", Cols: []Column{{"id", Int}, {"company", Text}, {"contact", Text}, {"email", Text}, {"country", Text}, {"plan", Text}}}
	payments := &Table{Name: "payments", Cols: []Column{{"id", Int}, {"customer_id", Int}, {"card_token", Text}, {"card_last4", Text}, {"amount_usd", Float}, {"status", Text}, {"paid_at", Time}}}
	pick := func(l ...string) string { return l[r.IntN(len(l))] }
	n := 180 + r.IntN(140)
	for i := 1; i <= n; i++ {
		f, l := pick(first...), pick(last...)
		mail := strings.ToLower(f+"."+l) + pick("", "", "2", "7", "31") + "@example.com"
		role := "user"
		if i <= 2 {
			role = "admin"
		} else if r.IntN(20) == 0 {
			role = "billing"
		}
		made := 20 + (n-i)*2 + r.IntN(2)
		users.Rows = append(users.Rows, []Value{integer(i), text(mail), text(f + " " + l), text("$2b$12$" + hash(53)), text(role),
			{money(r.IntN(90000)), Float}, at(day(made) + clock()), at(day(r.IntN(18)) + clock())})
		if r.IntN(3) > 0 {
			keys.Rows = append(keys.Rows, []Value{integer(len(keys.Rows) + 1), integer(i), text("gw-" + hexa(6)), text(hexa(64)), text(pick("inference", "inference,embeddings", "inference,admin")), at(day(made-1) + clock()), integer(r.IntN(8) / 7)})
		}
		if i%3 == 0 {
			usage.Rows = append(usage.Rows, []Value{at(strings.TrimSpace(day(r.IntN(14)))), integer(i), text(pick(models...)), integer(20 + r.IntN(9000)), integer(9000 + r.IntN(4_000_000)), integer(4000 + r.IntN(1_500_000))})
		}
		if i%5 == 0 {
			c := len(customers.Rows) + 1
			customers.Rows = append(customers.Rows, []Value{integer(c), text(l + " " + pick("Labs", "Robotics", "Analytics", "Health", "Studios", "Systems")), text(f + " " + l), text(mail), text(pick("AU", "SG", "JP", "US", "DE", "NL", "GB")), text(pick("reserved-8xB", "on-demand", "enterprise"))})
			for range 1 + r.IntN(4) {
				payments.Rows = append(payments.Rows, []Value{integer(len(payments.Rows) + 1), integer(c), text("tok_demo_" + hexa(24)), text(pick("0000", "0001", "0002", "0004")), {money(100000 + r.IntN(4_000_000)), Float}, text(pick("paid", "paid", "paid", "refunded", "failed")), at(day(r.IntN(300)) + clock())})
			}
		}
	}
	dbs := []*DB{{Name: "billing", Tables: []*Table{customers, payments}}, {Name: "inference", Tables: []*Table{keys, usage, users}}}
	if d == Postgres {
		runs := &Table{Name: "runs", Cols: []Column{{"run_uuid", Text}, {"name", Text}, {"status", Text}, {"artifact_uri", Text}}}
		for range 24 {
			id := hexa(32)
			runs.Rows = append(runs.Rows, []Value{text(id), text(pick("sft", "dpo", "pretrain", "distil", "eval") + "-" + pick(models...)), text(pick("FINISHED", "FINISHED", "FAILED", "RUNNING")), text("s3://mlflow/1/" + id + "/artifacts")})
		}
		dbs = append(dbs, &DB{Name: "mlflow", Tables: []*Table{runs}}, &DB{Name: "postgres"})
	}
	return dbs
}

// money writes cents as an amount.
func money(cents int) string {
	s := integer(cents).S
	for len(s) < 3 {
		s = "0" + s
	}
	return s[:len(s)-2] + "." + s[len(s)-2:]
}

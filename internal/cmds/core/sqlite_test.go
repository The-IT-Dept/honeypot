package core

import (
	"crypto/aes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
)

// TestSQLite has one program keep something in a file of SQLite's, and others find it there. What is wanted here is what
// Python 3.12 with SQLite 3.45 said to the same.
func TestSQLite(t *testing.T) {
	b := newBox(t)
	b.want(`cd /tmp; cat > a.py <<'E'
import sqlite3
c = sqlite3.connect('box.db')
c.executescript("""create table part (id integer primary key autoincrement, name text unique not null, price real, made date);
create table bin(id integer primary key, part int, n int default 1); create index bins on bin(part);""")
c.executemany('insert into part(name, price) values(?, ?)', [('nut', 0.5), ('bolt', '0.75'), ('gear', None)])
print(c.execute("insert into bin(part, n) values (1, 40), (2, 7), (2, 9)").rowcount, c.in_transaction)
c.commit()
try:
    with c:
        c.execute("insert into part(name) values('key')")
        c.execute("insert into part(name) values('nut')")
except sqlite3.IntegrityError as e:
    print(e, e.sqlite_errorname)
E
python3 a.py; file box.db | cut -d, -f1-3`, "3 True\nUNIQUE constraint failed: part.name SQLITE_CONSTRAINT_UNIQUE\nbox.db: SQLite 3.x database, last written using SQLite version 3045001, file counter 4\n")
	for q, want := range map[string]string{
		`select name, sum(n) s from part p left join bin b on b.part = p.id group by p.id order by s desc`:          "[('nut', 40), ('bolt', 16), ('gear', None)]",
		`select upper(name) || '-' || printf('%.2f', price) from part where price is not null and name <> 'a'`:      "[('NUT-0.50',), ('BOLT-0.75',)]",
		`with recursive c(x) as (select 1 union all select x + 1 from c where x < 5) select max(x) from c`:          "[(5,)]",
		`with recursive c(x) as (select 1 union all select x + 1 from c where x < 5) select count(*) from c a, c b`: "[(25,)]",
		`select type from pragma_table_info('part')`:                                                                "[('INTEGER',), ('TEXT',), ('REAL',), ('date',)]",
		`select type, name from sqlite_master where name not like 'sqlite_%'`:                                       "[('table', 'part'), ('table', 'bin'), ('index', 'bins')]",
		`select name from part where id in (select part from bin where n > 8) limit 1 offset 1`:                     "[('bolt',)]",
		`select date('2026-02-28', '+1 day'), json_extract('{"a":[1,2]}', '$.a[1]'), 7 / 2, 1 / 0`:                  "[('2026-03-01', 2, 3, None)]",
		`select nothing from part`: "OperationalError: no such column: nothing",
		`select * from none`:       "OperationalError: no such table: none",
		`selec 1`:                  `OperationalError: near "selec": syntax error`,
	} {
		got, _ := b.as("root", `cd /tmp; python3 -c 'import sqlite3, sys; print(sqlite3.connect("box.db").execute(sys.argv[1]).fetchall())' "`+strings.ReplaceAll(strings.ReplaceAll(q, `"`, `\"`), "$", `\$`)+`" 2>&1 | tail -1`)
		if strings.TrimSpace(got) != want && !strings.HasSuffix(strings.TrimSpace(got), want) {
			t.Errorf("%s\n got %s\nwant %s", q, got, want)
		}
	}
	few := "600"
	if raced.On { // more would reach the limit of a line
		few = "150"
	}
	// The rows come in the order of their numbers, a row more costs the same however many there are, and a statement that
	// fails leaves nothing.
	b.want(`cd /tmp; cat > b.py <<'E'
import sqlite3, time
c = sqlite3.connect(':memory:')
c.execute('create table a(id integer primary key, n text unique, m)')
c.execute("insert into a values(5, 'e', 0), (2, 'b', 0), (9, 'i', 0)")
try:
    c.execute("insert into a values(3, 'c', 0), (4, 'e', 0)")
except sqlite3.IntegrityError as e:
    print(e)
c.execute("insert into a values(2, 'z', 1) on conflict(id) do update set m = excluded.m")
print(c.execute('select * from a').fetchall())
def fill(n):
    c.execute('create table t%d(a integer unique, b)' % n)
    was = time.process_time()
    c.executemany('insert into t%d values(?, ?)' % n, ((i, 'x') for i in range(n)))
    return time.process_time() - was
fill(300)
print(fill(10 * `+few+`) < 40 * fill(`+few+`))
E
python3 b.py`, "UNIQUE constraint failed: a.n\n[(2, 'b', 1), (5, 'e', 0), (9, 'i', 0)]\nTrue\n")
	b.want(`cd /tmp; printf 'hello, this is no database at all' > no.db; python3 -c 'import sqlite3; sqlite3.connect("no.db").execute("select * from a")' 2>&1 | tail -1; python3 -c 'import sqlite3; sqlite3.connect("/none/a.db")' 2>&1 | tail -1`,
		"sqlite3.DatabaseError: file is not a database\nsqlite3.OperationalError: unable to open database file\n")
}

// TestServiceDatabases reads the files that Grafana and Open WebUI keep, which hold what the services say, and secrets
// that open with the key in the configuration.
func TestServiceDatabases(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{3000: "openwebui", 3001: "grafana"}})()
	b := newBox(t)
	ask := func(file, q string) string {
		t.Helper()
		s, st := b.as("root", `python3 -c 'import sqlite3, sys; [print(*r, sep="|") for r in sqlite3.connect(sys.argv[1]).execute(sys.argv[2])]' `+file+` "`+q+`" 2>&1`)
		if st != 0 {
			t.Fatalf("%s: %s", q, s)
		}
		return strings.TrimSpace(s)
	}
	m, db := b.d.Machine, "/var/lib/grafana/grafana.db"
	if s := ask(db, "select name, type, user from data_source order by id"); s != "Prometheus|prometheus|\nMLflow|postgres|mlflow" {
		t.Errorf("the sources: %s", s)
	}
	salt, hash, _ := strings.Cut(ask(db, "select salt, password from user where login = 'admin'"), "|")
	k, _ := pbkdf2.Key(sha256.New, world.Bait(m).IPMI, []byte(salt), 10000, 50)
	if ini, _ := b.as("root", "cat /etc/grafana/grafana.ini"); hash != hex.EncodeToString(k) || !strings.Contains(ini, "admin_password = "+world.Bait(m).IPMI) || !strings.Contains(ini, "secret_key = "+world.GrafanaKey(m)) {
		t.Errorf("the administrator's password is not that of the settings: %s\n%s", hash, ini)
	}
	sealed, err := base64.StdEncoding.DecodeString(ask(db, "select json_extract(secure_json_data, '\\$.password') from data_source where id = 2"))
	if err != nil || len(sealed) < 25 {
		t.Fatalf("the sealed password: %x %v", sealed, err)
	}
	k, _ = pbkdf2.Key(sha256.New, world.GrafanaKey(m), sealed[:8], 10000, 32)
	block, _ := aes.NewCipher(k)
	last, text, pad := sealed[8:24], sealed[24:], make([]byte, 16)
	open := ""
	for i := range text {
		if i%16 == 0 {
			block.Encrypt(pad, last)
			last = text[i:min(i+16, len(text))]
		}
		open += string(rune(text[i] ^ pad[i%16]))
	}
	if open != world.Bait(m).DBPassword {
		t.Errorf("the sealed password is %q", open)
	}
	db = "/opt/open-webui/data/webui.db"
	url, key := world.WebUIUpstream(m)
	if s := ask(db, "select json_extract(data, '\\$.openai.api_base_urls[0]'), json_extract(data, '\\$.openai.api_keys[0]') from config"); s != url+"|"+key {
		t.Errorf("the settings: %s", s)
	}
	if s := ask(db, "select count(*), (select count(*) from sqlite_master where sql like '%PRIMARY KEY (%') from sqlite_master where name like 'sqlite_autoindex_%'"); s != "5|5" {
		t.Errorf("indexes and keys that need one: %s", s)
	}
	if s := ask(db, "select count(*) from user join auth using (id) where role = 'admin'"); s != fmt.Sprint(map[bool]int{false: 1}[world.WebUIFresh(m)]) {
		t.Errorf("%s accounts", s)
	}
	if s, _ := b.as("root", "file /var/lib/grafana/grafana.db /opt/open-webui/data/webui.db | grep -c 'SQLite 3.x'; strings /var/lib/grafana/grafana.db | grep -c 'CREATE TABLE'; stat -c '%U %a' /var/lib/grafana/grafana.db /etc/grafana/grafana.ini /etc/grafana/provisioning/datasources/datasources.yaml"); !strings.HasPrefix(s, "2\n") || !strings.HasSuffix(s, "\ngrafana 640\nroot 640\nroot 640\n") {
		t.Errorf("%s", s)
	}
}

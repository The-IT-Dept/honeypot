package sqlitefile

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The pages are where the head says, and hold what was put in, in order.
func TestFile(t *testing.T) {
	var rows [][]any
	for i := range 300 {
		rows = append(rows, []any{i + 1, strings.Repeat("x", 40)})
	}
	b, err := File(31, []Table{
		{Name: "a", SQL: "CREATE TABLE a (id INTEGER PRIMARY KEY, t TEXT)", Key: 1, Rows: rows},
		{Name: "b", SQL: "CREATE TABLE b (k TEXT PRIMARY KEY)", Rows: [][]any{{"z"}, {"y"}}, Indexes: []Index{{Name: "sqlite_autoindex_b_1", Cols: []int{0}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "SQLite format 3\x00") || len(b)%page != 0 || int(binary.BigEndian.Uint32(b[28:])) != len(b)/page || binary.BigEndian.Uint32(b[60:]) != 31 ||
		binary.BigEndian.Uint32(b[92:]) != binary.BigEndian.Uint32(b[24:]) || binary.BigEndian.Uint32(b[96:]) != 3046001 {
		t.Errorf("the head is %q", b[:100])
	}
	count := 0
	for i := page; i < len(b); i += page {
		if b[i] == 0x0d {
			count += int(binary.BigEndian.Uint16(b[i+3:]))
		}
	}
	if count != len(rows)+2 {
		t.Errorf("%d rows", count)
	}
	if last := b[len(b)-page:]; last[0] != 0x0a || strings.Index(string(last), "y") < strings.Index(string(last), "z") { // from the back
		t.Error("the index is not in order")
	}
	if _, err := File(0, []Table{{Name: "c", Rows: [][]any{{strings.Repeat("x", maxFile)}}}}); err == nil {
		t.Error("a file of more than fits in memory")
	}
}

// The real SQLite, where there is one, finds nothing wrong with what the package writes, and finds the rows by the indexes.
func TestRealSQLite(t *testing.T) {
	tool, err := exec.LookPath("sqlite3")
	if err != nil {
		t.Skip("no sqlite3 here")
	}
	d := Read(`CREATE TABLE "a" ("id" integer PRIMARY KEY AUTOINCREMENT NOT NULL, "name" varchar(20) NOT NULL UNIQUE, "body" text, "at" real, "state" text NOT NULL DEFAULT 'new;', CONSTRAINT "x" CHECK ("id" > 0));
CREATE TABLE sqlite_sequence(name,seq);
CREATE INDEX "a_at" ON "a" ("at", "name");
CREATE UNIQUE INDEX a_body
	ON a (name) WHERE body IS NULL;
CREATE TABLE k (a TEXT, -- with, a (comment
	b INT, c, PRIMARY KEY (b, a), UNIQUE (a, b), UNIQUE (b, a)) WITHOUT ROWID;
CREATE TABLE e (id TEXT PRIMARY KEY, UNIQUE (id));
CREATE TRIGGER up AFTER UPDATE ON a BEGIN UPDATE a SET at = 1; UPDATE a SET at = 2; END;
CREATE VIEW v AS SELECT name FROM a;
`)
	for i := range 900 {
		var body any
		if i%3 > 0 {
			body = strings.Repeat("long", i*i%1500)
		}
		d.Add("a", "name body at", []any{strings.Repeat("n", i%90) + string(rune('a'+i%26)) + strings.Repeat("m", i%1200), body, float64(i*7%100) / 3})
		d.Add("k", "a b c", []any{strings.Repeat("k", i%50), i * 7919 % 3001 * (1 << (i % 40)) * (1 - i%2*2), []byte{1, 2}})
	}
	d.User, d.Pages = 7, 3300
	b, err := d.File()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 3300*page {
		t.Errorf("it has %d pages", len(b)/page)
	}
	file := filepath.Join(t.TempDir(), "x.db")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]string{
		"PRAGMA integrity_check": "ok", "PRAGMA user_version": "7", "SELECT count(*), sum(length(body)) FROM a": "", "SELECT seq FROM sqlite_sequence": "900",
		"SELECT count(*) FROM k INDEXED BY sqlite_autoindex_k_2": "900", "SELECT count(*) FROM a INDEXED BY a_body WHERE body IS NULL": "300",
		"SELECT state FROM a WHERE id = 899": "new;", "SELECT count(DISTINCT id) FROM a INDEXED BY a_at WHERE at >= 0": "900", "SELECT count(*) FROM v": "900",
		"SELECT name FROM sqlite_schema WHERE tbl_name IN ('k', 'e') ORDER BY name": "e\nk\nsqlite_autoindex_e_1\nsqlite_autoindex_k_2",
	} {
		out, err := exec.Command(tool, "-readonly", file, q).CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || want != "" && got != want {
			t.Errorf("%s: %.600q, %v", q, got, err)
		}
	}
}

// What a schema does not allow is an error and no broken file.
func TestAddErrors(t *testing.T) {
	const schema = "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT NOT NULL, at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)"
	for name, do := range map[string]func(*DB){
		"no table": func(d *DB) { d.Add("b", "id", []any{1}) }, "no column": func(d *DB) { d.Add("a", "name at x", []any{"", "", ""}) },
		"nothing": func(d *DB) { d.Add("a", "at", []any{""}) }, "a time that is not made up": func(d *DB) { d.Add("a", "name", []any{""}) },
		"too few": func(d *DB) { d.Add("a", "name at", []any{""}) }, "another type": func(d *DB) { d.Add("a", "name at", []any{"", uint(1)}) },
	} {
		d := Read(schema)
		if do(d); d.err == nil {
			t.Error(name)
		}
	}
	for _, s := range []string{"DROP TABLE a", "CREATE TABLE", "CREATE TABLE a (", "CREATE INDEX a ON b (c)", schema + "; CREATE INDEX i ON a (name DESC)", "CREATE TABLE a (b TEXT, UNIQUE (c))", "CREATE TRIGGER a"} {
		if _, err := Read(s).File(); err == nil && s != "CREATE TABLE a (" {
			t.Error(s)
		}
	}
}

// The real FTS5 finds words by the index that the package writes, and nothing wrong with it.
func TestTrigrams(t *testing.T) {
	tool, err := exec.LookPath("sqlite3")
	if err != nil {
		t.Skip("no sqlite3 here")
	}
	const schema = `CREATE VIRTUAL TABLE f USING fts5(s, tokenize='trigram');
CREATE TABLE 'f_data'(id INTEGER PRIMARY KEY, block BLOB);
CREATE TABLE 'f_idx'(segid, term, pgno, PRIMARY KEY(segid, term)) WITHOUT ROWID;
CREATE TABLE 'f_content'(id INTEGER PRIMARY KEY, c0);
CREATE TABLE 'f_docsize'(id INTEGER PRIMARY KEY, sz BLOB);
CREATE TABLE 'f_config'(k PRIMARY KEY, v) WITHOUT ROWID;`
	words := []string{"The cable of the switch", "Köln and the other site", "ab", "", "drain the node, then the switch port, then wait"}
	for _, n := range []int{0, 5, 500} {
		var texts []string
		for i := range n {
			texts = append(texts, words[i%len(words)]+strings.Repeat(string(rune('a'+i%26)), i%5))
		}
		d := Read(schema)
		d.Trigrams("f", texts)
		b, err := d.File()
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "f.db")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(tool, file, "INSERT INTO f(f) VALUES ('integrity-check'); PRAGMA integrity_check; SELECT count(*) FROM f WHERE f MATCH 'switch'; SELECT count(*) FROM f WHERE f MATCH 'köl'").CombinedOutput()
		if want := fmt.Sprintf("ok\n%d\n%d\n", 2*n/5, n/5); err != nil || string(out) != want {
			t.Errorf("%d texts: %s, not %s: %v", n, out, want, err)
		}
	}
}

// A schema is read once, and not again from each statement on: somebody who lists a directory waits for it.
func TestReadOnce(t *testing.T) {
	const n = 2000
	schema := strings.Repeat("-- a word 'of it\nCREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT);\n", n)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	d := Read(schema)
	runtime.ReadMemStats(&after)
	if len(d.tables) != n || d.err != nil {
		t.Errorf("%d tables, %v", len(d.tables), d.err)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 100 {
		t.Errorf("it took %d MB", mb)
	}
}

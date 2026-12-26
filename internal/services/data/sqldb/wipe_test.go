package sqldb

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// What whoever holds a server for ransom does to it, and what a real one answered. Lines are run one after the other.
func TestWipe(t *testing.T) {
	s, _ := open(t, MySQL)
	s.Deps.Machine.Boot = time.Now().Add(time.Hour) // so that the application writes nothing, however long this takes
	for _, c := range [][2]string{
		{"reset master", ""},
		{"show master status", "binlog.000001|157|||"},
		{"create database x1", ""},
		{"show master status", "binlog.000001|336|||"},
		{"flush logs", ""},
		{"show binary logs", "binlog.000001|380|No\nbinlog.000002|157|No"},
		{"reset master to 0", "ERR The requested value '0' for the next binary log index is out of range."},
		{"purge binary logs to 'binlog.000009'", "ERR Target log not found in binlog index"},
		{"purge binary logs to 'binlog.000002'", ""},
		{"show master logs", "binlog.000002|157|No"},
		{"create database if not exists x1", ""},
		{"show warnings", "Note|1007|Can't create database 'x1'; database exists"},
		{"show count(*) warnings", "1"},
		{"select 1", "1"},
		{"show warnings", ""},
		{"grant shutdown on *.* to ``@`%`", "ERR You are not allowed to create a user with GRANT"},
		{"revoke all privileges, grant option from ``@'%'", "ERR Can't revoke all privileges for one or more of the requested users"},
		{"create user ''@'%'", ""},
		{"grant create, drop on *.* to ``@`%`", ""},
		{"show grants for ''@'%'", "GRANT CREATE, DROP ON *.* TO ``@`%`"},
		{"revoke all privileges, grant option from ``@'%'", ""},
		{"show grants for ''@'%'", "GRANT USAGE ON *.* TO ``@`%`"},
		{"alter user 'root'@'192.0.2.1' identified by 'x'", "ERR Operation ALTER USER failed for 'root'@'192.0.2.1'"},
		{"alter user if exists 'root'@'192.0.2.1' identified by 'x'", ""},
		{"show warnings", "Note|3162|Authorization ID 'root'@'192.0.2.1' does not exist."},
		{"select 1<<3+1, 9>>2, 1<<63, -1>>1, 1<<64", "16|2|9223372036854775808|9223372036854775807|0"},
		{"set autocommit=0", ""},
		{"create table x1.a (id int)", ""},
		{"insert into x1.a values (1)", ""},
		{"rollback", ""},
		{"select count(*) from x1.a", "0"},
	} {
		if got := flat(s, c[0]); !strings.HasPrefix(got, c[1]) || c[1] == "" && got != "" {
			t.Errorf("%s\n got %s\nwant %s", c[0], got, c[1])
		}
	}
}

// Only whoever has the right may end the server.
func TestMayShutDown(t *testing.T) {
	s, _ := open(t, MySQL)
	flat(s, "create user low@'%'")
	s.User = "low"
	if got := flat(s, "shutdown"); s.Halt || !strings.HasPrefix(got, "ERR Access denied; you need") {
		t.Errorf("%q", got)
	}
	s.User = "root"
	flat(s, "grant shutdown on *.* to low@'%'")
	if s.User = "low"; flat(s, "shutdown") != "" || !s.Halt {
		t.Error("refused with the right")
	}
	if flat(s, "restart"); !s.Again {
		t.Error("RESTART is only a SHUTDOWN")
	}
}

func TestListsAreNamedAfterThePattern(t *testing.T) {
	s, _ := open(t, MySQL)
	for q, want := range map[string]string{"show databases like 'my%'": "Database (my%)", "show databases": "Database", "show tables in mysql like 'us%'": "Tables_in_mysql (us%)"} {
		if r := s.Exec(context.Background(), q); r[0].Err != nil || r[0].Cols[0].Name != want {
			t.Errorf("%s: %+v", q, r[0].Cols)
		}
	}
}

func TestLogsAreKept(t *testing.T) {
	s, _ := open(t, MySQL)
	flat(s, "reset master to 7")
	s.Ended(time.Now())
	o := NewStore(MySQL, nil, nil, &wire.Quota{})
	o.Load(s.Store.Save())
	if o.logs.First != 7 || len(o.logs.Sizes) != 2 || o.started.IsZero() {
		t.Errorf("%+v, started %v", o.logs, o.started)
	}
}

func TestJSONSchema(t *testing.T) {
	s, _ := open(t, MySQL)
	for _, c := range [][3]string{
		{`{"enum":[0]}`, `0`, "1"}, {`{"enum":[0]}`, `"` + strings.Repeat("x", 5000) + `"`, "0"}, {`{"enum":[]}`, `1`, "1"},
		{`{"enum":[{"a":1}]}`, `{"a":1}`, "1"},
		{`{"type":["string","null"]}`, `null`, "1"}, {`{"type":"integer"}`, `1.5`, "0"},
		{`{"required":["a"],"properties":{"a":{"minimum":3}}}`, `{"a":2}`, "0"}, {`{"required":["a"]}`, `{}`, "0"},
		{`{"items":{"type":"string"},"maxItems":2}`, `["a","b"]`, "1"}, {`{"uniqueItems":true}`, `[1,1]`, "0"},
		{`{"pattern":"^a+$"}`, `"aab"`, "0"}, {`{"anyOf":[{"type":"string"},{"minimum":5}]}`, `4`, "0"},
		{`{"$ref":"#/a"}`, `1`, "1"}, {`{"$ref":"#/a/b","a":{"b":{"type":"string"}}}`, `1`, "0"}, {`{"properties":{"n":{"$ref":"#"}},"type":"object"}`, `{"n":{"n":1}}`, "0"},
		{`{"$ref":"#"}`, `1`, "ERR The JSON document exceeds the maximum depth."},
		{`{"$ref":"http://example.com/a"}`, `1`, "ERR This version of MySQL doesn't yet support 'references in JSON Schema'"},
		{`{`, `1`, `ERR Invalid JSON text in argument 1 to function json_schema_valid: "Missing a name for object member." at position 1.`},
		{`{}`, `x`, `ERR Invalid JSON text in argument 2 to function json_schema_valid: "Invalid value." at position 0.`},
		{`{}`, `"abc`, `ERR Invalid JSON text in argument 2 to function json_schema_valid: "Missing a closing quotation mark in string." at position 4.`},
		{`{"maximum":1e999999999}`, `1`, `ERR Invalid JSON text in argument 1 to function json_schema_valid: "Number too big to be stored in double." at position 11.`},
		{`{}`, strings.Repeat("[", 101) + strings.Repeat("]", 101), "ERR The JSON document exceeds the maximum depth."},
		{`{}`, "[" + strings.Repeat("1,", 60_000) + "1]", "ERR Out of sort memory, consider increasing server sort buffer size"},
		{`[]`, `1`, "ERR Invalid JSON type in argument 1 to function json_schema_valid; an object is required."},
	} {
		if got := flat(s, "select json_schema_valid('"+c[0]+"','"+c[1]+"')"); got != c[2] {
			t.Errorf("%s of %.40s: %s", c[0], c[1], got)
		}
	}
	want := `{"valid": false, "reason": "The JSON document location '#/a' failed requirement 'minimum' at JSON Schema location '#/properties/a'", "schema-location": "#/properties/a", "document-location": "#/a", "schema-failed-keyword": "minimum"}`
	if got := flat(s, `select json_schema_validation_report('{"properties":{"a":{"minimum":3}}}','{"a":2}')`); got != want {
		t.Error(got)
	}
	if got := flat(s, "select json_schema_valid('{}')"); got != "ERR Incorrect parameter count in the call to native function 'JSON_SCHEMA_VALID'" {
		t.Error(got)
	}
}

// What a real server said of the same columns: type, size, flags, digits.
func TestMeta(t *testing.T) {
	s, _ := open(t, MySQL)
	flat(s, "create table m (id int primary key auto_increment, i int not null, n decimal(8,2), who varchar(40), u bigint unsigned, e enum('a','bcd'), at datetime(3), b blob)")
	r := s.Exec(context.Background(), "select o.*, count(*), i+1, 'abc', i/2, max(n), version() from m o group by id")
	want := []Meta{
		{Code: 3, Size: 11, Flags: 16899}, {Code: 3, Size: 11, Flags: 4097}, {Code: 246, Size: 10, Dec: 2}, {Code: 253, Size: 40}, {Code: 8, Size: 20, Flags: 32}, {Code: 254, Size: 3, Flags: 256}, {Code: 12, Size: 23, Flags: 128, Dec: 3}, {Code: 252, Size: 65535, Flags: 144},
		{Code: 8, Size: 21, Flags: 129}, {Code: 8, Size: 12, Flags: 129}, {Code: 253, Size: 3, Flags: 1, Dec: 31}, {Code: 246, Size: 16, Flags: 128, Dec: 4}, {Code: 246, Size: 10, Flags: 128, Dec: 2},
	}
	if len(r) != 1 || len(r[0].Meta) != len(want)+1 {
		t.Fatalf("%+v", r)
	}
	for i, w := range want {
		g := r[0].Meta[i]
		if g.Code != w.Code || g.Size != w.Size || g.Flags != w.Flags || g.Dec != w.Dec {
			t.Errorf("%s: %+v, want %+v", r[0].Cols[i].Name, g, w)
		}
		if i < 8 && (g.Alias != "o" || g.Table != "m" || g.DB != app || g.Name == "") {
			t.Errorf("%s is from %+v", r[0].Cols[i].Name, g)
		}
	}
}

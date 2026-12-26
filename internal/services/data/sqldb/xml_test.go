package sqldb

import "testing"

// What a look round a database asks for: the beginning of a value, and the rows of every table in one statement.
func TestCountsOfAllTables(t *testing.T) {
	s, _ := open(t, Postgres)
	for _, x := range [][2]string{
		{`create table "Odd one" (a int, b text); insert into "Odd one" values (1, 'x<y'), (2, null)`, ""},
		{`select a, left(b, 2), right(b, 1) from "Odd one" order by a limit 1`, "1|x<|y"},
		{`select left('abcdef', 3)`, "abc"},
		{`select left('abcdef', -1), right('abcdef', -1), left('abcdef', -9), right('abc', 5)`, "abcde|bcdef||abc"},
		{`select format('select %s from %I.%I where a = %L', 'x', 'public', 'Odd one', 'it''s')`, `select x from public."Odd one" where a = 'it''s'`},
		{`select query_to_xml('select a, b from "Odd one" order by a', false, true, '')`,
			"<row xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n  <a>1</a>\n  <b>x&lt;y</b>\n</row>\n\n<row xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n  <a>2</a>\n</row>\n\n"},
		{`select table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text::int from information_schema.tables where table_name = 'Odd one'`, "Odd one|2"},
		{`select query_to_xml('select 1 as "1.a:b", 2 as "a-b_x"', true, true, '')`, "<row xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n  <_x0031_.a_x003A_b>1</_x0031_.a_x003A_b>\n  <a-b_x005F_x>2</a-b_x005F_x>\n</row>\n\n"},
		{`select xpath('/a', '<a n="1">b<c/></a>')`, `{"<a n=\"1\">b<c/></a>"}`},
		{`select xpath('/a', '<a>')`, "ERR could not parse XML document"},
		{`select xpath(repeat('/a', 100000), repeat('<a>', 200000) || repeat('</a>', 200000))`, "ERR could not parse XML document"}, // it is not looked at any deeper
		{`select xpath('//a', repeat('<a>', 250) || repeat('y', 1000000) || repeat('</a>', 250))`, "ERR out of memory"},
		{`select query_to_xml('select 1 from nowhere', false, true, '')`, `ERR relation "nowhere" does not exist`},
	} {
		if got := flat(s, x[0]); got != x[1] {
			t.Errorf("%s\n got %q\nwant %q", x[0], got, x[1])
		}
	}
}

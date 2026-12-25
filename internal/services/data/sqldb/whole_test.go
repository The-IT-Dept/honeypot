package sqldb

import "testing"

func TestWhole(t *testing.T) {
	for q, want := range map[string]string{
		"SELECT /*!40001 SQL_NO_CACHE */ * FROM `users`":                    "shop.users mysqldump",
		"SELECT /*!40001 SQL_NO_CACHE */ `id`, `name` FROM `users` WHERE 1": "shop.users mysqldump",
		"select * from other.users;":                                        "other.users SELECT",
		"COPY public.users (id, name) TO stdout;":                           "shop.public.users COPY",
		"select * from users limit 5":                                       "",
		"select * from users where id = 1":                                  "",
		"select * from information_schema.tables":                           "",
		"SELECT /*!40001 SQL_NO_CACHE */ count(*) FROM users":               "",
		"copy users from stdin":                                             "",
		"select * from users union select 1; drop table users":              "",
	} {
		got := ""
		if table, how, ok := Whole(q, "shop"); ok {
			got = table + " " + how
		}
		if got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
}

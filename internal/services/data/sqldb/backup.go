package sqldb

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/pgdump"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { world.AppDump = backup }

// The numbers that PostgreSQL gives to the catalogues which the parts of a dump are listed in.
const (
	ofClass      = 1259
	ofConstraint = 2606
	ofDefault    = 2604
	ofDatabase   = 1262
	released     = "16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)"
)

// backup is the nightly dump of the application's database: the tables that the server shows, as they were then.
func backup(m *identity.Machine, at time.Time) []byte {
	g := &maker{m, Postgres, at.UTC()}
	db := world.AppDB(m)
	tables := g.service()
	slices.SortFunc(tables, func(a, b *Table) int { return cmp.Compare(a.Name, b.Name) })
	a := pgdump.Archive{DB: db, At: at.UTC(), Server: released, By: released}
	// pg_dump numbers what it finds first, and sorts it later.
	next, oid := 3300+m.Seed.Int("pgdump/first", 60), uint32(16385+m.Seed.Int("pgdump/oid", 900)) //nolint:gosec // it is small
	add := func(e pgdump.Entry) int {
		if e.ID == 0 {
			next++
			e.ID = next
		}
		a.Entries = append(a.Entries, e)
		return e.ID
	}
	add(pgdump.Entry{Section: pgdump.Pre, Tag: "ENCODING", Desc: "ENCODING", Def: "SET client_encoding = 'UTF8';\n"})
	add(pgdump.Entry{Section: pgdump.Pre, Tag: "STDSTRINGS", Desc: "STDSTRINGS", Def: "SET standard_conforming_strings = 'on';\n"})
	add(pgdump.Entry{Section: pgdump.Pre, Tag: "SEARCHPATH", Desc: "SEARCHPATH", Def: "SELECT pg_catalog.set_config('search_path', '', false);\n"})
	add(pgdump.Entry{Section: pgdump.Pre, Table: ofDatabase, OID: oid, Tag: db, Desc: "DATABASE", Owner: db, Drop: "DROP DATABASE " + db + ";\n",
		Def: "CREATE DATABASE " + db + " WITH TEMPLATE = template0 ENCODING = 'UTF8' LOCALE_PROVIDER = libc LOCALE = 'C.UTF-8';\n"})
	var defaults, rows, sets, keys []pgdump.Entry
	small := 200 + 2*len(tables)
	for i, t := range tables {
		full, seq := "public."+t.Name, ""
		number := oid + uint32(3+8*i) //nolint:gosec // it is small
		var cols, defs, key []string
		id := small + 1 + 2*i
		for k, c := range t.Cols {
			d := t.Decl[k]
			cols = append(cols, c.Name)
			def := "    " + c.Name + " " + d.Type
			if d.Auto {
				seq = t.Name + "_" + c.Name + "_seq"
				defaults = append(defaults, pgdump.Entry{Section: pgdump.Pre, Table: ofDefault, OID: number + 3, Tag: t.Name + " " + c.Name, Desc: "DEFAULT", Schema: "public", Owner: db, Needs: []int{id, id + 1},
					Def: "ALTER TABLE ONLY " + full + " ALTER COLUMN " + c.Name + " SET DEFAULT nextval('public." + seq + "'::regclass);\n", Drop: "ALTER TABLE " + full + " ALTER COLUMN " + c.Name + " DROP DEFAULT;\n"})
			} else if d.Default != "" {
				def += " DEFAULT " + d.Default
			}
			if d.NotNull {
				def += " NOT NULL"
			}
			if defs = append(defs, def); d.Key {
				key = append(key, c.Name)
			}
		}
		add(pgdump.Entry{ID: id, Section: pgdump.Pre, Table: ofClass, OID: number, Tag: t.Name, Desc: "TABLE", Schema: "public", Owner: db, Method: "heap",
			Def: "CREATE TABLE " + full + " (\n" + strings.Join(defs, ",\n") + "\n);\n", Drop: "DROP TABLE " + full + ";\n"})
		if seq != "" {
			whole := "    AS integer\n"
			if t.Decl[0].Type == "bigint" {
				whole = ""
			}
			add(pgdump.Entry{ID: id + 1, Section: pgdump.Pre, Table: ofClass, OID: number - 1, Tag: seq, Desc: "SEQUENCE", Schema: "public", Owner: db, Needs: []int{id}, Drop: "DROP SEQUENCE public." + seq + ";\n",
				Def: "CREATE SEQUENCE public." + seq + "\n" + whole + "    START WITH 1\n    INCREMENT BY 1\n    NO MINVALUE\n    NO MAXVALUE\n    CACHE 1;\n"})
			add(pgdump.Entry{Section: pgdump.Pre, Tag: seq, Desc: "SEQUENCE OWNED BY", Schema: "public", Owner: db, Needs: []int{id + 1}, Def: "ALTER SEQUENCE public." + seq + " OWNED BY " + full + "." + t.Cols[0].Name + ";\n"})
			sets = append(sets, pgdump.Entry{Section: pgdump.Data, Tag: seq, Desc: "SEQUENCE SET", Schema: "public", Owner: db, Needs: []int{id + 1},
				Def: "SELECT pg_catalog.setval('public." + seq + "', " + strconv.FormatInt(max(1, t.Next-1), 10) + ", true);\n"})
		}
		text := copying{sep: '\t', null: `\N`, quote: '"'}.write(t.Cols, t.Rows) + "\\.\n\n\n"
		rows = append(rows, pgdump.Entry{Section: pgdump.Data, OID: number, Tag: t.Name, Desc: "TABLE DATA", Schema: "public", Owner: db, Needs: []int{id}, Rows: []byte(text),
			Copy: "COPY " + full + " (" + strings.Join(cols, ", ") + ") FROM stdin;\n"})
		if len(key) > 0 {
			name := t.Name + "_pkey"
			keys = append(keys, pgdump.Entry{Section: pgdump.Post, Table: ofConstraint, OID: number + 4, Tag: t.Name + " " + name, Desc: "CONSTRAINT", Schema: "public", Owner: db, Needs: []int{id},
				Def: "ALTER TABLE ONLY " + full + "\n    ADD CONSTRAINT " + name + " PRIMARY KEY (" + strings.Join(key, ", ") + ");\n", Drop: "ALTER TABLE ONLY " + full + " DROP CONSTRAINT " + name + ";\n"})
		}
	}
	for _, l := range [][]pgdump.Entry{defaults, rows, sets, keys} {
		for _, e := range l {
			add(e)
		}
	}
	return a.Bytes()
}

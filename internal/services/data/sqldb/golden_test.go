package sqldb

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// The files in testdata are scripts and what psql and mysql printed when they were run against a real PostgreSQL 16 and
// MySQL 8.0.

// aligned prints a result as psql does.
func aligned(r Result, title string) string {
	var b strings.Builder
	n := len(r.Cols)
	wide := make([]int, n)
	for i, c := range r.Cols {
		wide[i] = utf8.RuneCountInString(c.Name)
		for _, v := range r.Rows {
			wide[i] = max(wide[i], utf8.RuneCountInString(v[i].Text()))
		}
	}
	centre := func(s string, w int) string {
		l := max(0, w-utf8.RuneCountInString(s))
		return strings.Repeat(" ", l/2) + s + strings.Repeat(" ", l-l/2)
	}
	var head, rule []string
	for i, c := range r.Cols {
		head = append(head, " "+centre(c.Name, wide[i])+" ")
		rule = append(rule, strings.Repeat("-", wide[i]+2))
	}
	b.WriteString(strings.Join(head, "|") + "\n" + strings.Join(rule, "+") + "\n")
	for _, v := range r.Rows {
		var l []string
		for i := range v {
			s := v[i].Text()
			pad := strings.Repeat(" ", max(0, wide[i]-utf8.RuneCountInString(s)))
			switch t := r.Cols[i].Type; {
			case t == Int || t == Big || t == Float:
				s = pad + s
			case i < n-1:
				s += pad
			}
			l = append(l, " "+s)
		}
		b.WriteString(strings.Join(l, " |") + "\n")
	}
	if title == "" {
		if len(r.Rows) == 1 {
			b.WriteString("(1 row)\n")
		} else {
			fmt.Fprintf(&b, "(%d rows)\n", len(r.Rows))
		}
	}
	return b.String() + "\n"
}

func diff(t *testing.T, got, want string) {
	t.Helper()
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	// The longest common part, by lines.
	at := make([][]int, len(g)+1)
	for i := range at {
		at[i] = make([]int, len(w)+1)
	}
	for i := len(g) - 1; i >= 0; i-- {
		for j := len(w) - 1; j >= 0; j-- {
			if g[i] == w[j] {
				at[i][j] = at[i+1][j+1] + 1
			} else {
				at[i][j] = max(at[i+1][j], at[i][j+1])
			}
		}
	}
	var b strings.Builder
	for i, j := 0, 0; i < len(g) || j < len(w); {
		switch {
		case i < len(g) && j < len(w) && g[i] == w[j]:
			i, j = i+1, j+1
		case j < len(w) && (i == len(g) || at[i][j+1] >= at[i+1][j]):
			b.WriteString("real    " + w[j] + "\n")
			j++
		default:
			b.WriteString("pretend " + g[i] + "\n")
			i++
		}
	}
	if b.Len() > 0 {
		t.Errorf("not what the real server says:\n%s", b.String())
	}
}

func TestGoldenPostgres(t *testing.T) {
	for _, name := range []string{"postgres", "postgres-keys", "postgres-rights"} {
		t.Run(name, func(t *testing.T) { goldenPostgres(t, name) })
	}
}

func goldenPostgres(t *testing.T, name string) {
	s, _ := open(t, Postgres)
	s.DB, s.User = "postgres", "postgres"
	s.Store.Accounts.Replace(s.Store.Accounts.List()[:1])
	script, err := os.ReadFile("testdata/" + name + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/" + name + ".out")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	lines := strings.Split(strings.TrimSuffix(string(script), "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, `\`) {
			continue // psql's own queries: TestPsqlCommands
		}
		for _, r := range s.Exec(context.Background(), l) {
			for _, n := range r.Notices {
				level := "NOTICE"
				if w, ok := strings.CutPrefix(n, "WARNING:"); ok {
					level, n = "WARNING", w
				}
				fmt.Fprintf(&out, "psql:%s.sql:%d: %s:  %s\n", name, i+1, level, n)
			}
			switch {
			case r.Err != nil:
				fmt.Fprintf(&out, "psql:%s.sql:%d: ERROR:  %s\n", name, i+1, r.Err.Msg)
				if r.Err.Pos > 0 {
					fmt.Fprintf(&out, "LINE 1: %s\n%s^\n", l, strings.Repeat(" ", 7+r.Err.Pos))
				}
				if r.Err.Detail != "" {
					out.WriteString("DETAIL:  " + r.Err.Detail + "\n")
				}
				if r.Err.Hint != "" {
					out.WriteString("HINT:  " + r.Err.Hint + "\n")
				}
			case r.Copy != nil && r.Copy.In:
				var data strings.Builder
				for i++; lines[i] != `\.`; i++ {
					data.WriteString(lines[i] + "\n")
				}
				n, e := r.Copy.Take(t.Context(), data.String())
				if e != nil {
					t.Fatal(e)
				}
				fmt.Fprintf(&out, "COPY %d\n", n)
			case r.Copy != nil:
				out.WriteString(r.Copy.Text)
			case r.Cols != nil:
				out.WriteString(aligned(r, ""))
				if !strings.HasPrefix(r.Tag, "SELECT") && !strings.HasPrefix(r.Tag, "SHOW") && !strings.HasPrefix(r.Tag, "EXPLAIN") {
					out.WriteString(r.Tag + "\n")
				}
			default:
				out.WriteString(r.Tag + "\n")
			}
		}
	}
	// Leave out what \d and its like printed.
	var keep []string
	skip := false
	for l := range strings.SplitSeq(string(want), "\n") {
		if regexp.MustCompile(`^ +(List of|Table "public)`).MatchString(l) {
			skip = true
		}
		if !skip {
			keep = append(keep, l)
		} else if l == "" {
			skip = false
		}
	}
	diff(t, out.String(), strings.Join(keep, "\n"))
}

func TestGoldenMySQL(t *testing.T) {
	for _, name := range []string{"mysql", "mysql-keys"} {
		t.Run(name, func(t *testing.T) { goldenMySQL(t, name) })
	}
}

func goldenMySQL(t *testing.T, name string) {
	s, _ := open(t, MySQL)
	s.DB, s.User, s.Host, s.Version = "", "root", "localhost", "8.0.46"
	script, err := os.ReadFile("testdata/" + name + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/" + name + ".out")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for i, l := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(script), "inference", app), "\n"), "\n") {
		for q := range strings.SplitSeq(strings.TrimSuffix(l, ";"), "; ") {
			for _, r := range s.Exec(context.Background(), q) {
				if r.Err != nil {
					fmt.Fprintf(&out, "ERROR %d (%s) at line %d: %s\n", r.Err.Code, r.Err.State, i+1, r.Err.Msg)
				}
				if len(r.Rows) == 0 {
					continue
				}
				var h []string
				for _, c := range r.Cols {
					h = append(h, c.Name)
				}
				out.WriteString(strings.Join(h, "\t") + "\n")
				for _, v := range r.Rows {
					var c []string
					for _, x := range v {
						if x.T == Null {
							x.S = "NULL"
						}
						c = append(c, strings.ReplaceAll(x.S, "\n", `\n`))
					}
					out.WriteString(strings.Join(c, "\t") + "\n")
				}
			}
		}
	}
	diff(t, out.String(), string(want))
}

package core

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(column, "column") }

func column(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "t,table s:,separator o:,output-separator c:,output-width x,fillrows N:,table-columns n:,table-name J,json L,keep-empty-lines e,table-header-repeat "+
		"R:,table-right T:,table-truncate W:,table-wrap E:,table-noextreme H:,table-hide O:,table-order C:,table-column d,table-noheadings l:,table-columns-limit m,table-maxout r:,tree i:,tree-id p:,tree-parent", 1)
	if f == nil {
		return st
	}
	if f.has("J") {
		if !f.has("N", "C") {
			return errf(p, "option --table-columns or --table-column required for --json")
		}
	} else if !f.has("t") && f.has("N", "C", "R", "T", "W", "E", "H", "O", "n", "d", "l", "m") {
		return errf(p, "option --table required for all --table-*")
	}
	if f.has("r") && !f.has("i", "p") {
		return errf(p, "options --tree-id and --tree-parent are required for tree formatting")
	}
	width, _ := p.Size()
	if v := f.get("c", ""); v == "unlimited" {
		width = 1 << 20
	} else if v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return errf(p, "invalid columns argument: '%s'", v)
		}
		width = min(n, 1<<20)
	}
	l, st := readAllLines(ctx, p, f.args, '\n')
	if st != 0 {
		return st
	}
	if f.has("t", "J") {
		return table(p, f, l)
	}
	o := stdout(p)
	defer o.flush()
	var items []string
	for _, s := range l {
		if s != "" || f.has("L") {
			items = append(items, s)
		}
	}
	grid(o, items, width, 8, f.has("x"))
	return 0
}

// table lays the lines out in columns.
func table(p *shell.Proc, f *flags, l []string) int {
	var names []string
	if f.has("N") {
		names = strings.Split(f.get("N", ""), ",")
	}
	right := map[int]bool{}
	for _, c := range f.all("C") { // name=x,right
		n := ""
		for _, a := range strings.Split(c, ",") {
			if v, ok := strings.CutPrefix(a, "name="); ok {
				n = v
			} else if a == "right" {
				right[len(names)] = true
			}
		}
		names = append(names, n)
	}
	most := 1 << 20
	if v := f.get("l", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return errf(p, "invalid columns limit argument: '%s'", v)
		}
		most = n
	}
	sep := f.get("s", " \t")
	var rows [][]string
	cells, across := 0, len(names)
	for _, s := range l {
		if strings.TrimSpace(s) == "" && !f.has("L") {
			continue
		}
		var r []string
		for s != "" {
			if !f.has("s") { // blanks count as one
				if s = strings.TrimLeft(s, sep); s == "" {
					break
				}
			}
			i := strings.IndexAny(s, sep)
			if i < 0 || len(r) == most-1 {
				r = append(r, s)
				break
			}
			r = append(r, s[:i])
			s = s[i+1:]
		}
		if cells += len(r) + 1; cells > 1<<20 {
			break
		}
		rows = append(rows, r)
		across = max(across, len(r))
	}
	if across*len(rows) > 1<<22 {
		return errf(p, "failed to allocate output line")
	}
	// A list of columns names them, or gives their numbers from 1. 0 is all of them, and - those without a name.
	pick := func(k string, do func(int)) bool {
		if !f.has(k) {
			return true
		}
		for _, c := range strings.Split(f.get(k, ""), ",") {
			n, err := strconv.Atoi(c)
			switch i := slices.Index(names, c); {
			case i >= 0:
				do(i)
			case c == "-" || c == "0":
				for i := range across {
					if c == "0" || i >= len(names) {
						do(i)
					}
				}
			case err == nil && n > 0 && n <= across:
				do(n - 1)
			default:
				errf(p, "undefined column name '%s'", c)
				return false
			}
		}
		return true
	}
	hidden, seen := map[int]bool{}, map[int]bool{}
	var order []int
	if !pick("R", func(i int) { right[i] = true }) || !pick("H", func(i int) { hidden[i] = true }) ||
		!pick("O", func(i int) {
			if !seen[i] {
				order, seen[i] = append(order, i), true
			}
		}) {
		return 1
	}
	for i := range across {
		if !seen[i] {
			order = append(order, i)
		}
	}
	order = slices.DeleteFunc(order, func(i int) bool { return hidden[i] })
	cell := func(r []string, i int) string {
		if i < len(r) {
			return r[i]
		}
		return ""
	}
	o := stdout(p)
	defer o.flush()
	if len(rows) == 0 {
		return 0
	}
	if f.has("J") {
		text := func(s string) string {
			var b bytes.Buffer
			e := json.NewEncoder(&b)
			e.SetEscapeHTML(false)
			_ = e.Encode(s)
			return strings.TrimSuffix(b.String(), "\n")
		}
		o.f("{\n   %s: [\n", text(strings.ToLower(f.get("n", "table"))))
		for n, r := range rows {
			if n == 0 {
				o.s("      {\n")
			} else {
				o.s(",{\n")
			}
			for k, i := range order {
				v := "null"
				if i < len(r) {
					v = text(r[i])
				}
				o.f("         %s: %s", text(strings.ToLower(cell(names, i))), v)
				if k < len(order)-1 {
					o.s(",")
				}
				o.s("\n")
			}
			o.s("      }")
		}
		o.s("\n   ]\n}\n")
		return 0
	}
	if names != nil && !f.has("d") {
		rows = append([][]string{names}, rows...)
	}
	wide := make([]int, across)
	for _, r := range rows {
		for i, c := range r {
			if i < across {
				wide[i] = max(wide[i], textWidth(c))
			}
		}
	}
	gap := f.get("o", "  ")
	for _, r := range rows {
		for k, i := range order {
			c := cell(r, i)
			pad := strings.Repeat(" ", max(0, wide[i]-textWidth(c)))
			if right[i] {
				o.s(pad)
			}
			o.s(c)
			if k < len(order)-1 {
				if !right[i] {
					o.s(pad)
				}
				o.s(gap)
			}
		}
		if !o.s("\n") {
			return 1
		}
	}
	return 0
}

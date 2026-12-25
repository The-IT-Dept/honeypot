package sys

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/accounts"
	aijson "github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// This file is what --output makes of the answers of aws: lines of words, tables and YAML.

// plainly gives a value that is no list and no object, as those formats write it.
func plainly(v any) (string, bool) {
	switch t := v.(type) {
	case accounts.O, accounts.A:
		return "", false
	case nil:
		return "None", true
	case bool:
		return pick(t, "True", "False"), true
	case string:
		return t, true
	}
	return aijson.Compact.JSON(v), true
}

// fieldsOf gives the names in some objects, in order: those of plain values, and the others.
func fieldsOf(l ...any) (flat, deep []string) {
	seen := map[string]bool{}
	for _, x := range l {
		o, _ := x.(accounts.O)
		for i := 0; i+1 < len(o); i += 2 {
			k, _ := o[i].(string)
			if _, ok := plainly(o[i+1]); ok && !seen["="+k] {
				seen["="+k] = true
				flat = append(flat, k)
			} else if !ok && !seen["+"+k] {
				seen["+"+k] = true
				deep = append(deep, k)
			}
		}
	}
	slices.Sort(flat)
	slices.Sort(deep)
	return flat, deep
}

func hasMember(o accounts.O, k string) bool {
	for i := 0; i+1 < len(o); i += 2 {
		if o[i] == k {
			return true
		}
	}
	return false
}

// textOut is --output text: a line for each object with its plain values by the order of their names, after the name of the
// list that it is in, and the objects in it below.
func textOut(b *strings.Builder, name string, v any) {
	line := func(l []string) {
		if name != "" {
			l = append([]string{strings.ToUpper(name)}, l...)
		}
		b.WriteString(strings.Join(l, "\t") + "\n")
	}
	object := func(o accounts.O, flat []string) {
		var l []string
		for _, k := range flat {
			s, _ := plainly(o.Get(k))
			l = append(l, pick(hasMember(o, k), s, ""))
		}
		if len(l) > 0 {
			line(l)
		}
		_, deep := fieldsOf(o)
		for _, k := range deep {
			textOut(b, k, o.Get(k))
		}
	}
	switch t := v.(type) {
	case accounts.O:
		flat, _ := fieldsOf(t)
		object(t, flat)
	case accounts.A:
		flat, _ := fieldsOf(t...) // all have the columns of all
		var words []string
		var rest []any
		for _, x := range t {
			if s, ok := plainly(x); ok {
				words = append(words, s)
			} else {
				rest = append(rest, x)
			}
		}
		if name == "" && len(words) > 0 {
			line(words)
		} else {
			for _, s := range words {
				line([]string{s})
			}
		}
		for _, x := range rest {
			if o, ok := x.(accounts.O); ok {
				object(o, flat)
			} else {
				textOut(b, name, x)
			}
		}
	default:
		s, _ := plainly(v)
		b.WriteString(s + "\n")
	}
}

// tier is a part of a table, which is as deep as there are bars beside it.
type tier struct {
	title string
	depth int
	head  []string
	rows  [][]string
}

// widest gives the width of each column.
func (t tier) widest() (w []int) {
	for _, r := range append([][]string{t.head}, t.rows...) {
		for i, s := range r {
			if i == len(w) {
				w = append(w, 0)
			}
			w[i] = max(w[i], len([]rune(s)))
		}
	}
	return w
}

func (t tier) width() int {
	n := 2
	for _, w := range t.widest() {
		n += w + 4
	}
	return max(n, len([]rune(t.title))+2) + 2*t.depth
}

// tiers takes an answer apart. Rows of unlike lengths are left short, where aws gives up.
func tiers(l []tier, title string, v any, depth int) []tier {
	if depth > 12 || len(l) > 3000 {
		return l
	}
	cells := func(o accounts.O, flat []string) (r []string) {
		for _, k := range flat {
			s, _ := plainly(o.Get(k))
			r = append(r, pick(hasMember(o, k), s, ""))
		}
		return r
	}
	switch t := v.(type) {
	case accounts.O:
		if len(t) == 0 {
			return l
		}
		flat, deep := fieldsOf(t)
		now := tier{title: title, depth: depth}
		if len(flat) == 1 {
			now.rows = [][]string{append([]string{flat[0]}, cells(t, flat)...)}
		} else if len(flat) > 1 {
			now.head, now.rows = flat, [][]string{cells(t, flat)}
		}
		l = append(l, now)
		for _, k := range deep {
			l = tiers(l, k, t.Get(k), depth+1)
		}
	case accounts.A:
		if len(t) == 0 {
			return l
		}
		if _, ok := t[0].(accounts.O); ok {
			flat, deep := fieldsOf(t...)
			for i, x := range t {
				o, _ := x.(accounts.O)
				if i == 0 || len(deep) > 0 {
					l = append(l, tier{title: title, depth: depth, head: flat})
				}
				now := &l[len(l)-1]
				now.rows = append(now.rows, cells(o, flat))
				for _, k := range deep {
					l = tiers(l, k, o.Get(k), depth+1)
				}
			}
			return l
		}
		l = append(l, tier{title: title, depth: depth})
		at := len(l) - 1
		for _, x := range t {
			if s, ok := plainly(x); ok {
				l[at].rows = append(l[at].rows, []string{s})
				continue
			}
			var r []string
			row, _ := x.(accounts.A)
			for _, y := range row {
				s, ok := plainly(y)
				if !ok {
					r = nil
					break
				}
				r = append(r, s)
			}
			if r != nil {
				l[at].rows = append(l[at].rows, r)
			} else {
				l = tiers(l, "", x, depth+1)
			}
		}
	default:
		l = append(l, tier{title: title, depth: depth})
	}
	return l
}

// maxTable is where a table ends: one long word makes all the rows as wide as it is.
const maxTable = 4 << 20

// tableOut is --output table for a terminal of so many columns. What would be wider has a row of its own for each value.
func tableOut(title string, v any, columns int) string {
	l := tiers(nil, title, v, 0)
	if len(l) == 0 {
		return ""
	}
	widest := func() (n int) {
		for _, t := range l {
			n = max(n, t.width())
		}
		return n
	}
	all := widest()
	if all > columns {
		for i, t := range l {
			if len(t.rows) != 1 || t.head == nil {
				continue
			}
			l[i].head, l[i].rows = nil, nil
			for j, k := range t.head {
				l[i].rows = append(l[i].rows, []string{k, t.rows[0][j]})
			}
		}
		all = widest()
	}
	var b strings.Builder
	b.WriteString(strings.Repeat("-", all) + "\n")
	for _, t := range l {
		if b.Len() > maxTable {
			break
		}
		bars, width := strings.Repeat("|", t.depth), all-2*t.depth
		line := func(s string) { b.WriteString(bars + s + bars + "\n") }
		blank := func(n int) string { return strings.Repeat(" ", max(n, 0)) }
		middle := func(s string, n int, left string) string { // n is with the edges
			long := len([]rune(s))
			before := max(n/2-long/2-1, 0)
			return left + blank(before) + s + blank(n-1-len(left)-before-long) + "|"
		}
		if t.title != "" {
			line(middle(t.title, width, "|"))
		}
		w := spreadOver(t.widest(), width)
		if len(w) == 0 {
			line("+" + strings.Repeat("-", max(width-2, 0)) + "+")
			continue
		}
		rule := "+"
		for i, n := range w {
			rule += strings.Repeat("-", max(n-pick(i == 0, 2, 1), 0)) + "+"
		}
		if t.head != nil {
			s := ""
			for i, h := range t.head {
				s += middle(h, w[i], pick(i == 0, "|", ""))
			}
			line(rule)
			line(s)
		}
		line(rule)
		for _, r := range t.rows {
			if b.Len() > maxTable {
				break
			}
			s := ""
			for i, n := range w {
				c, edge := "", pick(i == 0, "|", "")
				if i < len(r) {
					c = r[i]
				}
				pad := pick(n-len([]rune(c))-len(edge)-3 >= 0, "  ", "")
				s += edge + pad + c + blank(n-len(edge)-len(pad)-len([]rune(c))-1) + "|"
			}
			line(s)
		}
		line(rule)
	}
	return b.String()
}

// spreadOver makes columns as wide as the table together, in proportion. What rounding leaves over goes to the last ones,
// and what it takes too much comes from the first.
func spreadOver(w []int, width int) []int {
	sum := 0
	for _, n := range w {
		sum += n + 4
	}
	left := width
	for i, n := range w {
		w[i] = int(math.RoundToEven(float64(width) / float64(sum) * float64(n+4)))
		left -= w[i]
	}
	for i := 0; left != 0 && len(w) > 0; i++ {
		if left > 0 {
			w[len(w)-1-i%len(w)]++
			left--
		} else {
			w[i%len(w)]--
			left++
		}
	}
	return w
}

// yamlText is --output yaml.
func yamlText(v any, in string, item bool) string {
	switch t := v.(type) {
	case accounts.O:
		if len(t) == 0 {
			return pick(item, "{}\n", " {}\n")
		}
		var b strings.Builder
		if !item && in != "" {
			b.WriteString("\n")
		}
		for i := 0; i+1 < len(t); i += 2 {
			k, _ := t[i].(string)
			b.WriteString(pick(item && i == 0, "", in) + k + ":" + yamlText(t[i+1], in+"  ", false))
		}
		return b.String()
	case accounts.A:
		if len(t) == 0 {
			return pick(item, "[]\n", " []\n")
		}
		var b strings.Builder
		b.WriteString(pick(item || in == "", "", "\n"))
		at := strings.TrimSuffix(in, "  ")
		for _, x := range t {
			b.WriteString(at + "- " + strings.TrimPrefix(yamlText(x, at+"  ", true), "\n"))
		}
		return b.String()
	case string:
		_, err := strconv.ParseFloat(t, 64)
		if err == nil || slices.Contains([]string{"", "true", "false", "null", "yes", "no", "on", "off"}, strings.ToLower(t)) || strings.ContainsAny(t[:1], "*&!|>'\"%@`{}[]#-?:, ") || strings.Contains(t, ": ") || strings.Contains(t, " #") || strings.HasSuffix(t, ":") {
			t = "'" + strings.ReplaceAll(t, "'", "''") + "'"
		}
		if strings.ContainsAny(t, "\n\t") {
			t = strconv.Quote(strings.Trim(t, "'"))
		}
		return pick(item, "", " ") + t + "\n"
	}
	return pick(item, "", " ") + aijson.Compact.JSON(v) + "\n"
}

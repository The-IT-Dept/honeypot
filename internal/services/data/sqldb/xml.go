package sqldb

import (
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
)

// xmlFunc are what makes XML of a query and finds something in it, which is how people count the rows of all
// tables at once.
func (s *Session) xmlFunc(name string, a []Value) (Value, bool) {
	switch {
	case name == "query_to_xml" && len(a) == 4:
		if s.dry {
			return text(""), true
		}
		return s.queryToXML(a[0].S, a[1].S == "t" || a[1].S == "1", a[2].S == "t" || a[2].S == "1"), true
	case name == "xpath" && len(a) >= 2:
		return s.xpath(a[0].S, a[1].S), true
	}
	return Value{}, false
}

// format is that of PostgreSQL: %s, %I for a name and %L for a value.
func (s *Session) format(a []Value) Value {
	if a[0].T == Null {
		return Value{}
	}
	var b strings.Builder
	f, n := a[0].S, 1
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		if f[i] == '%' {
			b.WriteByte('%')
			continue
		}
		if !strings.ContainsRune("sIL", rune(f[i])) {
			s.fail(fault(0, "22023", `unrecognized format() type specifier "`+f[i:i+1]+`"`, ""))
		}
		if n >= len(a) {
			s.fail(fault(0, "22023", "too few arguments for format()", ""))
		}
		v := a[n]
		n++
		s.room(b.Len() + 2*len(v.S))
		switch {
		case f[i] == 'L' && v.T == Null:
			b.WriteString("NULL")
		case f[i] == 'L':
			b.WriteString("'" + strings.ReplaceAll(v.S, "'", "''") + "'")
		case f[i] == 'I' && v.T == Null:
			s.fail(fault(0, "22004", "null values cannot be formatted as an SQL identifier", ""))
		case f[i] == 'I' && (v.S == "" || v.S[0] <= '9' || strings.Trim(v.S, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" || slices.Contains(reserved, v.S)):
			b.WriteString(`"` + strings.ReplaceAll(v.S, `"`, `""`) + `"`)
		default:
			b.WriteString(v.S)
		}
	}
	return s.made(b.String())
}

const xsi = ` xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`

func (s *Session) queryToXML(sql string, nulls, forest bool) Value {
	r := s.inner(sql, nil)
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#x0d;")
	names := make([]string, len(r.Cols))
	for i, c := range r.Cols {
		names[i] = xmlName(c.Name)
	}
	var b strings.Builder
	if !forest {
		b.WriteString("<table" + xsi + ">\n\n")
	}
	for _, row := range r.Rows {
		if b.WriteString("<row"); forest {
			b.WriteString(xsi)
		}
		b.WriteString(">\n")
		for i, v := range row {
			n := names[i]
			s.room(b.Len() + 2*len(n) + len(v.S) + 5*(strings.Count(v.S, "&")+strings.Count(v.S, "<")+strings.Count(v.S, ">")+strings.Count(v.S, "\r")))
			switch {
			case v.T != Null:
				b.WriteString("  <" + n + ">" + esc.Replace(v.S) + "</" + n + ">\n")
			case nulls:
				b.WriteString("  <" + n + ` xsi:nil="true"/>` + "\n")
			}
		}
		b.WriteString("</row>\n\n")
		s.room(b.Len())
	}
	if !forest {
		b.WriteString("</table>\n")
	}
	return s.made(b.String())
}

// xmlName is the name that an element has for a column: what may not be in one is there as its number.
func xmlName(col string) string {
	if strings.Trim(col, "abcdefghijklmnopqrstuvwyz0123456789_") == "" && col != "" && col[0] > '9' {
		return col
	}
	var b strings.Builder
	for i, c := range col {
		first := unicode.IsLetter(c) || c == '_'
		switch {
		case c == '_' && strings.HasPrefix(col[i:], "_x"), i == 0 && len(col) >= 3 && strings.EqualFold(col[:3], "xml"), !first && (i == 0 || !unicode.IsDigit(c) && c != '-' && c != '.'):
			fmt.Fprintf(&b, "_x%04X_", c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// maxXML is how deep a document may be, as for libxml2.
const maxXML = 256

// xpath finds what a plain path leads to, /row/c or //c with or without text() at its end, and gives it as an array.
func (s *Session) xpath(path, doc string) Value {
	s.room(2 * len(doc))
	words, isText := strings.CutSuffix(path, "/text()")
	anywhere := strings.HasPrefix(words, "//")
	want := strings.Split(strings.Trim(words, "/"), "/")
	bad := func() { s.fail(fault(0, "2200M", "could not parse XML document", "")) }
	var out, at []string
	var from []int64 // where in the text those of at begin
	var b strings.Builder
	d := xml.NewDecoder(strings.NewReader(doc))
	for one, size := false, 0; ; {
		s.step()
		start := d.InputOffset()
		t, err := d.Token()
		if err != nil {
			if err != io.EOF || !one { //nolint:errorlint // it is not wrapped
				bad()
			}
			break
		}
		switch x := t.(type) {
		case xml.StartElement:
			if at, from, one = append(at, x.Name.Local), append(from, start), true; len(at) > maxXML {
				bad()
			}
			b.Reset()
		case xml.CharData:
			b.Write(x)
		case xml.EndElement:
			if len(at) >= len(want) && (anywhere || len(at) == len(want)) && slices.Equal(at[len(at)-len(want):], want) {
				if !isText {
					v := doc[from[len(at)-1]:d.InputOffset()]
					size += 2 * len(v)
					s.room(size) // one may be in another, over and over
					out = append(out, v)
				} else if v := b.String(); v != "" {
					out = append(out, v)
				}
			}
			at, from = at[:len(at)-1], from[:len(at)-1]
			b.Reset()
		}
	}
	for i, v := range out {
		if v == "" || strings.ContainsAny(v, `{}," \`) {
			out[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
		}
	}
	return s.made("{" + strings.Join(out, ",") + "}")
}

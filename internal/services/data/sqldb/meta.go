package sqldb

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Meta is what MySQL tells a client of a column besides its name and roughly its type. Drivers turn the text of a value
// into a type of their own by it, and tools that dump a database print it.
type Meta struct {
	DB, Alias, Table, Name string // where it is from: the table as the query calls it, and the real one
	Code                   byte   // the protocol's number for its type
	Size                   uint32 // in characters, if it is text
	Flags                  uint16
	Dec                    byte
	Text                   bool // in the client's character set, not bytes or a number
}

// The protocol's numbers for types, and its flags.
const (
	codeTiny, codeShort, codeLong, codeFloat, codeDouble, codeNull, codeStamp, codeLongLong, codeMedium = 1, 2, 3, 4, 5, 6, 7, 8, 9
	codeDate, codeTime, codeDateTime, codeYear, codeBit                                                 = 10, 11, 12, 13, 16
	codeJSON, codeDecimal, codeBlob, codeVar, codeChar                                                  = 245, 246, 252, 253, 254

	flagNotNull, flagKey, flagUnique, flagMore, flagBlob, flagUnsigned, flagBinary = 1, 2, 4, 8, 16, 32, 128
	flagEnum, flagAuto, flagStamp, flagSet, flagNoDefault, flagUpdate, flagPart    = 256, 512, 1024, 2048, 4096, 8192, 16384

	anyDec = 31 // digits after the point when there is no fixed number of them
)

// whole are the numbers of the types for whole numbers, with their width as it was printed once.
var wholes = map[string]Meta{"tinyint": {Code: codeTiny, Size: 4}, "smallint": {Code: codeShort, Size: 6}, "mediumint": {Code: codeMedium, Size: 9}, "int": {Code: codeLong, Size: 11}, "bigint": {Code: codeLongLong, Size: 20},
	"year": {Code: codeYear, Size: 4, Flags: flagUnsigned | 64}, "bit": {Code: codeBit, Size: 1, Flags: flagUnsigned}}

var longs = map[string]uint32{"tiny": 255, "": 65535, "medium": 1<<24 - 1, "long": 1<<32 - 1}

// metaOf is the protocol's word for a declared type.
func metaOf(ty typ) Meta {
	unsigned := strings.Contains(ty.name, " unsigned")
	if m, ok := wholes[ty.word]; ok {
		switch {
		case ty.name == "tinyint(1)":
			m.Size = 1
		case ty.word == "bit" && ty.n > 0:
			m.Size = uint32(min(ty.n, 64))
		case unsigned:
			if m.Flags |= flagUnsigned; ty.word != "bigint" && ty.word != "mediumint" {
				m.Size--
			} else if ty.word == "mediumint" {
				m.Size = 8
			}
		}
		return m
	}
	n := uint32(max(0, min(ty.n, 65535)))
	fsp := byte(max(0, min(ty.n, 6)))
	switch ty.word {
	case "decimal":
		m := Meta{Code: codeDecimal, Size: n + 1, Dec: byte(max(0, min(ty.dec, 30)))}
		if m.Dec > 0 {
			m.Size++
		}
		if unsigned {
			m.Size--
			m.Flags |= flagUnsigned
		}
		return m
	case "float":
		return Meta{Code: codeFloat, Size: 12, Dec: anyDec}
	case "double":
		return Meta{Code: codeDouble, Size: 22, Dec: anyDec}
	case "date":
		return Meta{Code: codeDate, Size: 10, Flags: flagBinary}
	case "time", "datetime", "timestamp":
		m := map[string]Meta{"time": {Code: codeTime, Size: 10}, "datetime": {Code: codeDateTime, Size: 19}, "timestamp": {Code: codeStamp, Size: 19}}[ty.word]
		if m.Flags, m.Dec = flagBinary, fsp; fsp > 0 {
			m.Size += 1 + uint32(fsp)
		}
		return m
	case "json":
		return Meta{Code: codeJSON, Size: 1<<32 - 1, Flags: flagBlob | flagBinary}
	case "varchar":
		return Meta{Code: codeVar, Size: n, Text: true}
	case "char":
		return Meta{Code: codeChar, Size: max(1, n), Text: true}
	case "varbinary":
		return Meta{Code: codeVar, Size: n, Flags: flagBinary}
	case "binary":
		return Meta{Code: codeChar, Size: max(1, n), Flags: flagBinary}
	case "enum", "set":
		most, all := 0, 0
		_, list, _ := strings.Cut(strings.TrimSuffix(ty.name, ")"), "(")
		for w := range strings.SplitSeq(list, ",") {
			w = strings.Trim(strings.TrimSpace(w), "'")
			most, all = max(most, len([]rune(w))), all+len([]rune(w))+1
		}
		if ty.word == "set" {
			return Meta{Code: codeChar, Size: uint32(max(0, all-1)), Flags: flagSet, Text: true}
		}
		return Meta{Code: codeChar, Size: uint32(most), Flags: flagEnum, Text: true}
	}
	if w, ok := strings.CutSuffix(ty.word, "blob"); ok {
		return Meta{Code: codeBlob, Size: longs[w], Flags: flagBlob | flagBinary}
	}
	if w, ok := strings.CutSuffix(ty.word, "text"); ok {
		return Meta{Code: codeBlob, Size: longs[w], Flags: flagBlob, Text: true}
	}
	return Meta{Code: codeVar, Size: 255, Text: true}
}

// sheetMetas are the columns of the server's own tables.
var sheetMetas = sync.OnceValue(func() map[string][]Meta {
	m := map[string][]Meta{}
	for _, l := range section(MySQL, "tables") {
		f := strings.Fields(l)
		var out []Meta
		for _, w := range f[1:] {
			out = append(out, parseMeta(strings.Split(w[strings.LastIndexByte(w, ':')+1:], ",")))
		}
		m[strings.ToLower(f[0])] = out
	}
	return m
})

// metas are the columns of a table.
func (s *Session) metas(t *Table, db, alias string) []Meta {
	keys := t.indexes(MySQL)
	out := make([]Meta, len(t.Cols))
	own := sheetMetas()[strings.ToLower(db+"."+t.Name)]
	for i, c := range t.Cols {
		m := Meta{Code: codeVar, Size: 64, Text: true}
		switch {
		case i < len(t.Decl):
			d := t.Decl[i]
			if m = metaOf(s.typeOfDecl(d.Type)); d.NotNull {
				if m.Flags |= flagNotNull; d.Default == "" && !d.Auto {
					m.Flags |= flagNoDefault
				}
			}
			if d.Auto {
				m.Flags |= flagAuto
			}
			if m.Code == codeStamp && strings.HasPrefix(d.Default, "CURRENT_TIMESTAMP") {
				if m.Flags |= flagStamp; strings.Contains(strings.ToLower(d.Default), "on update") {
					m.Flags |= flagUpdate
				}
			}
			m.Flags |= map[string]uint16{"PRI": flagKey, "UNI": flagUnique, "MUL": flagMore}[t.keyWord(i)]
			if slices.ContainsFunc(keys, func(x Index) bool { return slices.Contains(x.Cols, i) }) {
				m.Flags |= flagPart
			}
		case i < len(own):
			m = own[i]
		case c.Type != Text:
			m = plainMeta(c.Type)
		}
		m.DB, m.Alias, m.Table, m.Name = db, alias, t.Name, c.Name
		if strings.EqualFold(db, "information_schema") {
			m.DB, m.Table = "information_schema", ""
		}
		out[i] = m
	}
	return out
}

// plainMeta is for a value of which nothing is known but its type.
func plainMeta(t Type) Meta {
	switch t {
	case Int, Big:
		return Meta{Code: codeLongLong, Size: 21, Flags: flagBinary}
	case Bool:
		return Meta{Code: codeLongLong, Size: 1, Flags: flagBinary}
	case Float:
		return Meta{Code: codeDecimal, Size: 14, Dec: 2, Flags: flagBinary}
	case Time:
		return Meta{Code: codeDateTime, Size: 19, Flags: flagBinary}
	case Bytes:
		return Meta{Code: codeVar, Size: 1 << 16, Dec: anyDec, Flags: flagBinary}
	case Null:
		return Meta{Code: codeNull, Flags: flagBinary}
	}
	return Meta{Code: codeVar, Size: 255, Dec: anyDec, Text: true}
}

// callMetas are what functions give, whatever they are given.
var callMetas = sync.OnceValue(func() map[string]Meta {
	m := map[string]Meta{}
	for l := range strings.SplitSeq(`count 8 21 129 0
connection_id 8 21 161 0
now sysdate current_timestamp localtime localtimestamp utc_timestamp 12 19 129 0
from_unixtime date_add date_sub 12 19 128 0
curdate current_date utc_date 10 10 129 0
curtime current_time utc_time 11 8 129 0
unix_timestamp sleep 8 21 129 0
length char_length character_length octet_length ascii ord instr locate 8 10 128 0
json_schema_valid json_valid isnull 8 1 129 0
version 253 0 1 31
user current_user session_user system_user 253 288 0 31
database schema 253 64 0 31
uuid 253 36 0 31
md5 253 32 0 31
sha sha1 253 40 0 31
rand sqrt pow power exp ln log log2 log10 sin cos tan 5 23 128 31
json_extract json_object json_array json_schema_validation_report 245 1073741823 128 31`, "\n") {
		f := strings.Fields(l)
		k := parseMeta(f[len(f)-4:])
		for _, n := range f[:len(f)-4] {
			m[n] = k
		}
	}
	return m
})

// parseMeta reads a type, a size, flags and decimals.
func parseMeta(f []string) (m Meta) {
	_, _ = fmt.Sscan(strings.Join(f, " "), &m.Code, &m.Size, &m.Flags, &m.Dec)
	m.Text = m.Code == codeJSON || m.Code >= codeVar || m.Code == 250 || m.Code == 251 && m.Flags&flagBlob == 0 || m.Code == codeBlob // of the system's tables only text has these
	return m
}

// told are the columns of a query.
func (s *Session) told(items []item, tabs []joined, cols []Column, rows [][]Value) []Meta {
	out := make([]Meta, len(items))
	for i, it := range items {
		m, ok := s.express(it.x, tabs)
		if _, plain := it.x.(column); !ok || !plain && !holds(m.Code, rows, i) {
			m = guess(cols[i].Type, rows, i)
		} else if m.Size == 0 && m.Code == codeVar {
			m.Size = guess(Text, rows, i).Size
		}
		out[i] = m
	}
	return out
}

// guess goes by what a column holds.
func guess(t Type, rows [][]Value, i int) Meta {
	m := plainMeta(t)
	longest := 0
	for _, r := range rows {
		v := r[i]
		longest = max(longest, len(v.S))
		if t == Float {
			_, d, _ := strings.Cut(v.S, ".")
			m.Dec = max(m.Dec, byte(min(len(d), 30)))
		}
		if t == Time && len(v.S) > 0 && len(v.S) < 19 {
			if m.Code, m.Size = codeDate, 10; strings.Contains(v.S, ":") {
				m.Code = codeTime
			}
		}
	}
	if m.Text {
		m.Size = uint32(max(1, longest))
	}
	return m
}

// holds reports whether the column can be sent as what the protocol calls it.
func holds(code byte, rows [][]Value, i int) bool {
	number := code >= codeTiny && code <= codeDouble || code == codeLongLong || code == codeMedium || code == codeDecimal
	for _, r := range rows {
		if v := r[i]; number && v.T != Null {
			if _, err := strconv.ParseFloat(v.S, 64); err != nil {
				return false
			}
		}
	}
	return true
}

// express works out what an expression is. ok is false if only its value can tell.
func (s *Session) express(x expr, tabs []joined) (m Meta, ok bool) {
	truth := Meta{Code: codeLongLong, Size: 1, Flags: flagBinary}
	switch x := x.(type) {
	case vari:
		if !strings.HasPrefix(x.name, "@@") && s.variable(x.name).T <= Text {
			return Meta{Code: codeVar, Size: 65532, Dec: anyDec, Flags: flagBinary}, true
		}
	}
	switch x := x.(type) {
	case lit:
		switch m = plainMeta(x.v.T); x.v.T {
		case Null:
			return m, true
		case Text:
			m.Size = uint32(len([]rune(x.v.S)))
		case Float:
			_, d, _ := strings.Cut(x.v.S, ".")
			m.Size, m.Dec = uint32(len(x.v.S)+1), byte(min(len(d), 30))
		case Int:
			if _, err := strconv.ParseInt(x.v.S, 10, 64); err != nil && x.v.S[0] != '-' {
				m.Flags |= flagUnsigned
			}
			fallthrough
		default:
			m.Size = uint32(len(strings.TrimPrefix(x.v.S, "-")) + 1)
		}
		m.Flags |= flagNotNull
		return m, true
	case column:
		for _, t := range tabs {
			if x.table != "" && !strings.EqualFold(x.table, t.name) {
				continue
			}
			for i := range min(len(t.cols), len(t.meta)) {
				if strings.EqualFold(t.cols[i].Name, x.name) {
					return t.meta[i], true
				}
			}
		}
	case unary:
		m, ok = s.express(x.x, tabs)
		set := m.Flags & flagNotNull
		if x.op == "-" || x.op == "+" {
			m = unnamed(m)
			m.Flags |= set
			return m, ok
		}
		truth.Flags |= set
		return truth, true
	case in, between:
		return truth, true
	case sub:
		truth.Flags |= flagNotNull
		return truth, x.exists
	case binary:
		return s.expressBinary(x, tabs, truth)
	case cast:
		switch x.to.word {
		case "signed":
			return Meta{Code: codeLongLong, Size: 21, Flags: flagBinary}, true
		case "unsigned":
			return Meta{Code: codeLongLong, Size: 21, Flags: flagBinary | flagUnsigned}, true
		case "decimal", "date", "datetime", "time", "double", "float", "json":
			return unnamed(metaOf(x.to)), true
		}
	case vari:
		if name, server := strings.CutPrefix(x.name, "@@"); server {
			switch v := s.variable(x.name); {
			case v.T == Int && slices.Contains([]string{"ON", "OFF"}, s.myVars(strings.HasPrefix(name, "global."))[name[strings.LastIndexByte(name, '.')+1:]]):
				return truth, true
			case v.T == Int:
				return Meta{Code: codeLongLong, Size: 21, Flags: flagBinary | flagUnsigned}, true
			}
			return Meta{Code: codeVar, Size: 21845, Dec: anyDec, Text: true}, true
		}
	case call:
		if x.name == "load_file" {
			return Meta{Code: 251, Size: 1<<32 - 1, Dec: anyDec, Flags: flagBlob | flagBinary}, true
		}
		if m, ok = callMetas()[x.name]; ok || len(x.args) == 0 {
			return m, ok
		}
		of, known := s.express(x.args[0], tabs)
		if of = unnamed(of); !known {
			return m, false
		}
		switch x.name {
		case "min", "max":
			if of.Text {
				of.Dec = anyDec
			}
			return of, true
		case "sum", "avg":
			if of.Code != codeDecimal && of.Code != codeLong && of.Code != codeLongLong && of.Code != codeShort && of.Code != codeTiny && of.Code != codeMedium {
				return Meta{Code: codeDouble, Size: 23, Dec: anyDec, Flags: flagBinary}, true
			}
			if of.Code == codeDecimal && of.Dec > 0 {
				of.Size--
			}
			of.Code = codeDecimal
			if of.Size += 22; x.name == "avg" {
				of.Size, of.Dec = of.Size-22+5, of.Dec+4
			} else if of.Dec > 0 {
				of.Size++
			}
			return of, true
		}
	}
	return m, false
}

// expressBinary is express for what stands between two others.
func (s *Session) expressBinary(x binary, tabs []joined, truth Meta) (Meta, bool) {
	l, a := s.express(x.l, tabs)
	r, b := s.express(x.r, tabs)
	set := l.Flags & r.Flags & flagNotNull
	switch x.op {
	case "&", "|", "^", "<<", ">>":
		return Meta{Code: codeLongLong, Size: 21, Flags: flagBinary | flagUnsigned | set}, true
	case "+", "-", "*", "/", "%", "mod", "div":
	case "like", "and", "or":
		return truth, true
	default:
		truth.Flags |= set
		return truth, true
	}
	if !a || !b {
		return Meta{}, false
	}
	exact := func(m Meta) bool {
		return m.Code == codeDecimal || m.Code != codeFloat && m.Code != codeDouble && !m.Text
	}
	switch {
	case !exact(l) || !exact(r):
		return Meta{Code: codeDouble, Size: 23, Dec: anyDec, Flags: flagBinary}, true
	case x.op == "/":
		return Meta{Code: codeDecimal, Size: l.Size + 5, Dec: l.Dec + 4, Flags: flagBinary}, true
	case x.op != "div" && (l.Code == codeDecimal || r.Code == codeDecimal):
		return Meta{Code: codeDecimal, Size: max(l.Size, r.Size) + 1, Dec: max(l.Dec, r.Dec), Flags: flagBinary}, true
	case x.op == "%" || x.op == "div":
		return Meta{Code: codeLongLong, Size: l.Size, Flags: flagBinary}, true
	}
	return Meta{Code: codeLongLong, Size: min(21, max(l.Size, r.Size)+1), Flags: flagBinary | set}, true
}

// unnamed is a column's type once something was made of it: it is from no table, and no key.
func unnamed(m Meta) Meta {
	m.DB, m.Alias, m.Table, m.Name = "", "", "", ""
	m.Flags &= flagUnsigned | flagBinary | flagBlob
	if !m.Text {
		m.Flags |= flagBinary
	}
	return m
}

// shown are the columns of SHOW and of EXPLAIN, as a real server has them.
type shown struct {
	cols []Column
	meta []Meta
}

var shows = sync.OnceValue(func() map[string]shown {
	m := map[string]shown{}
	for _, l := range section(MySQL, "shown") {
		f := strings.Split(l, "\t")
		var o shown
		for _, w := range f[1:] {
			p := strings.Split(w, "|")
			k := parseMeta(strings.Fields(p[4]))
			if k.Alias, k.Table, k.DB = p[1], p[2], p[3]; k.Alias != "" {
				k.Name = p[0]
			}
			ty := Text
			switch k.Code {
			case codeLongLong, codeLong:
				ty = Int
			case codeDouble:
				ty = Float
			case codeStamp, codeDateTime:
				ty = Time
			}
			o.cols, o.meta = append(o.cols, Column{p[0], ty}), append(o.meta, k)
		}
		m[f[0]] = o
	}
	return m
})

// blank is a SHOW that has nothing to say.
func blank(what string) Result { o := shows()[what]; return Result{Cols: o.cols, Meta: o.meta} }

// sameName allows for the names in which a column names something: Tables_in_app.
func sameName(a, b string) bool {
	for _, w := range []string{"Tables_in_", "Grants for ", "CREATE USER for "} {
		if strings.HasPrefix(a, w) && strings.HasPrefix(b, w) {
			return true
		}
	}
	return a == b
}

// describeCols fills in what a result says of its columns, for those that no query made.
func describeCols(r *Result) {
	if len(r.Cols) == 0 || len(r.Meta) == len(r.Cols) {
		return
	}
	for what, o := range shows() {
		if what != "tables" && len(o.cols) == len(r.Cols) && slices.EqualFunc(o.cols, r.Cols, func(a, b Column) bool { return sameName(a.Name, b.Name) }) {
			r.Meta = o.meta
			return
		}
	}
	if o := shows()["tables"]; len(r.Cols) < 3 && sameName(o.cols[0].Name, r.Cols[0].Name) { // without FULL there is one
		r.Meta = slices.Clone(o.meta[:len(r.Cols)])
		r.Meta[0].Name = r.Cols[0].Name
		return
	}
	r.Meta = make([]Meta, len(r.Cols))
	for i, c := range r.Cols {
		if r.Meta[i] = plainMeta(c.Type); c.Type == Text {
			r.Meta[i] = guess(c.Type, r.Rows, i)
		}
		r.Meta[i].Flags |= flagNotNull
	}
}

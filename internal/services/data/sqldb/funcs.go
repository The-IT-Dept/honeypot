package sqldb

import (
	"crypto/md5"  //nolint:gosec // SQL has it
	"crypto/sha1" //nolint:gosec // SQL has it
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

func (s *Session) words(my, other string) string {
	if s.D == MySQL {
		return my
	}
	return other
}

func (s *Session) call(c call, sc *scope) Value {
	if c.over != nil {
		s.fail(fault(3593, map[bool]string{true: "HY000", false: "42P20"}[s.D == MySQL], s.words("You cannot use the window function '"+c.name+"' in this context.'", "window functions are not allowed here"), "").here(c.at))
	}
	if aggregates[c.name] {
		return s.aggregate(c, sc)
	}
	switch c.name { // these do not look at every argument
	case "coalesce", "ifnull", "nvl":
		for _, a := range c.args {
			if v := s.eval(a, sc); v.T != Null {
				return v
			}
		}
		return Value{}
	case "values": // in ON DUPLICATE KEY UPDATE: what would have been inserted
		if k, ok := append(c.args, nil)[0].(column); ok && s.D == MySQL && sc != nil && len(sc.rows) == 2 {
			if i := slices.IndexFunc(sc.cols[1], func(o Column) bool { return strings.EqualFold(o.Name, k.name) }); i >= 0 {
				return sc.rows[1][i]
			}
		}
	case "timestampdiff":
		if u, ok := append(c.args, nil)[0].(column); ok && len(c.args) == 3 {
			return s.since(u.name, s.eval(c.args[1], sc), s.eval(c.args[2], sc))
		}
	case "extract":
		if len(c.args) == 2 {
			f, _ := c.args[0].(column)
			return s.extract(f.name, s.eval(c.args[1], sc))
		}
	case "if":
		if len(c.args) == 3 {
			if s.eval(c.args[0], sc).truth() {
				return s.eval(c.args[1], sc)
			}
			return s.eval(c.args[2], sc)
		}
	}
	args := make([]Value, len(c.args))
	null := false
	for i, a := range c.args {
		args[i] = s.eval(a, sc)
		null = null || args[i].T == Null
		s.touch(len(args[i].S))
	}
	a := func(i int) Value {
		if i < len(args) {
			return args[i]
		}
		return Value{}
	}
	unknown := func() { s.fail(s.errNoFunction(c, args)) }
	if v, ok := s.special(c, args); ok {
		return v
	}
	if slices.Contains(windows, c.name) && s.D == Postgres {
		s.fail(fault(0, "42P20", "window function "+c.name+" requires an OVER clause", "").here(c.at))
	}
	if len(args) == 0 && !slices.Contains(nullary, c.name) {
		unknown()
	}
	switch c.name {
	case "concat_ws":
		var p []string
		for _, v := range args[min(1, len(args)):] {
			if v.T != Null {
				p = append(p, v.S)
			}
		}
		s.charge(args)
		s.room(len(p) * len(a(0).S))
		return s.made(strings.Join(p, a(0).S))
	case "concat":
		if s.D == MySQL && null {
			return Value{}
		}
		s.charge(args)
		var b strings.Builder
		for _, v := range args {
			b.WriteString(v.Text())
		}
		return s.made(b.String())
	case "now", "current_timestamp", "sysdate", "clock_timestamp", "statement_timestamp", "transaction_timestamp":
		if s.D == Postgres {
			return Value{time.Now().UTC().Format("2006-01-02 15:04:05.000000+00"), Time}
		}
		return Value{time.Now().UTC().Format("2006-01-02 15:04:05"), Time}
	case "localtime", "localtimestamp", "utc_timestamp":
		return Value{time.Now().UTC().Format(s.words("2006-01-02 15:04:05", "2006-01-02 15:04:05.000000")), Time}
	case "current_date", "curdate", "today", "utc_date":
		return Value{time.Now().UTC().Format("2006-01-02"), Time}
	case "current_time", "curtime", "utc_time":
		return Value{time.Now().UTC().Format(s.words("15:04:05", "15:04:05.000000+00")), Time}
	case "unix_timestamp":
		if t, ok := moment(a(0).S); ok {
			return integer(t.Unix())
		}
		return integer(time.Now().Unix())
	case "rand", "random":
		return Value{strconv.FormatFloat(rand.Float64(), 'f', 15, 64), Float} //nolint:gosec // a fake database
	case "version":
		return text(s.Version)
	case "pg_typeof":
		return text(pgNames[a(0).T])
	case "gen_random_uuid":
		b := make([]byte, 16)
		for i := range b {
			b[i] = byte(rand.IntN(256)) //nolint:gosec // a fake database
		}
		b[6], b[8] = b[6]&15|64, b[8]&63|128
		h := hex.EncodeToString(b)
		return text(h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:])
	case "greatest", "least":
		var best Value
		for _, v := range args {
			if d := s.compared(v, best, s.D == MySQL); v.T != Null && (best.T == Null || (d > 0) == (c.name == "greatest") && d != 0) {
				best = v
			}
		}
		return best
	case "nullif":
		if s.compared(a(0), a(1), s.D == MySQL) == 0 {
			return Value{}
		}
		return a(0)
	case "isnull":
		return s.boolean(a(0).T == Null)
	}
	if null {
		return Value{}
	}
	if s.D != ClickHouse && len(args) > 0 {
		if v, ok := s.clock(c, args); ok {
			return v
		}
	}
	switch c.name {
	case "length", "octet_length":
		return integer(len(a(0).S))
	case "char_length", "character_length", "lengthutf8":
		return integer(utf8.RuneCountInString(a(0).S))
	case "bit_length":
		return integer(8 * len(a(0).S))
	case "initcap":
		b := []byte(strings.ToLower(a(0).S))
		for i := range b {
			if letter(b[i]) && b[i] < 0x80 && (i == 0 || !letter(b[i-1]) && !digit(b[i-1])) {
				b[i] &^= 0x20
			}
		}
		return s.made(string(b))
	case "lpad", "rpad":
		n, fill := int(max(0, min(a(1).num(), maxBytes))), a(2).S
		if len(args) < 3 {
			fill = " "
		}
		v := a(0).S
		if n <= len(v) || fill == "" {
			return s.made(v[:min(n, len(v))])
		}
		s.charge([]Value{{S: v}})
		s.room(n)
		pad := (strings.Repeat(fill, (n-len(v))/len(fill)) + fill)[:n-len(v)]
		if c.name == "lpad" {
			return s.made(pad + v)
		}
		return s.made(v + pad)
	case "space":
		n := int(max(0, min(a(0).num(), maxBytes)))
		s.room(n)
		return s.made(strings.Repeat(" ", n))
	case "substring_index":
		return s.made(before(a(0).S, a(1).S, int(a(2).num())))
	case "strcmp":
		return integer(s.compared(Value{a(0).S, Text}, Value{a(1).S, Text}, s.D == MySQL))
	case "elt":
		if i := int(a(0).num()); i >= 1 && i < len(args) {
			return a(i)
		}
		return Value{}
	case "field":
		for i, v := range args[1:] {
			if s.compared(args[0], v, true) == 0 {
				return integer(i + 1)
			}
		}
		return integer(0)
	case "find_in_set":
		i := 0
		for v := range strings.SplitSeq(a(1).S, ",") {
			if i++; v == a(0).S {
				return integer(i)
			}
		}
		return integer(0)
	case "conv":
		n, err := strconv.ParseUint(strings.ToLower(a(0).S), int(max(2, min(36, a(1).num()))), 64)
		if err != nil {
			return text("0")
		}
		return text(strings.ToUpper(strconv.FormatUint(n, int(max(2, min(36, a(2).num()))))))
	case "bin":
		return text(strconv.FormatInt(int64(a(0).num()), 2))
	case "oct":
		return text(strconv.FormatInt(int64(a(0).num()), 8))
	case "to_hex":
		return text(strconv.FormatInt(int64(a(0).num()), 16))
	case "sign":
		return integer(s.compared(a(0), integer(0), false))
	case "mod":
		return s.binary(binary{"%", lit{a(0)}, lit{a(1)}}, nil)
	case "pow", "power":
		return s.power(a(0), a(1))
	case "sqrt":
		return float(math.Sqrt(a(0).num()))
	case "cbrt":
		return float(math.Cbrt(a(0).num()))
	case "regexp_like":
		return s.boolean(s.match(a(0).S, a(1).S, s.D == MySQL && !strings.Contains(a(2).S, "c") || strings.Contains(a(2).S, "i")))
	case "exp":
		if a(0).num() > 709 && s.D == MySQL {
			s.fail(fault(1690, "22003", "DOUBLE value is out of range in 'exp("+a(0).S+")'", ""))
		}
		return float(math.Exp(a(0).num()))
	case "ln", "log":
		return float(math.Log(a(0).num()))
	case "extractvalue", "updatexml": // a favourite way to read data out of an error
		if x := a(1).S; s.D == MySQL && x != "" && !letter(x[0]) && x[0] != '/' && x[0] != '.' {
			s.fail(fault(1105, "HY000", "XPATH syntax error: '"+x[:min(len(x), 32)]+"'", ""))
		}
		return text("")
	case "regexp_replace":
		s.search(len(a(0).S), len(a(1).S))
		re, err := rxsize.Compile(a(1).S)
		if err != nil {
			s.fail(fault(3692, "2201B", "invalid regular expression: "+err.Error(), ""))
		}
		s.charge([]Value{a(0), a(2)})
		if all := strings.Contains(a(3).S, "g") || s.D != Postgres; !all {
			if m := re.FindStringIndex(a(0).S); m != nil {
				return s.made(a(0).S[:m[0]] + a(2).S + a(0).S[m[1]:])
			}
			return a(0)
		}
		if _, whole := rxsize.Ask(re, rxsize.Within(re, a(0).S), -1); !whole || len(rxsize.Within(re, a(0).S)) < len(a(0).S) {
			s.fail(s.errMemory())
		}
		n := len(a(0).S)
		return s.made(re.ReplaceAllStringFunc(a(0).S, func(string) string {
			n += len(a(2).S)
			s.room(n)
			return a(2).S
		}))
	case "json_extract", "json_extract_path_text":
		v := a(0)
		for k := range strings.SplitSeq(strings.Trim(a(1).S, "$."), ".") {
			if v = s.member(v.S, text(k), c.name != "json_extract"); v.T == Null {
				break
			}
		}
		return v
	case "json_schema_valid", "json_schema_validation_report":
		if s.D != MySQL {
			break
		}
		return s.jsonSchema(c.name, args, c.name != "json_schema_valid")
	case "json_valid":
		return s.boolean(json.Valid([]byte(a(0).S)))
	case "to_json", "to_jsonb", "json_quote":
		s.room(3 * len(a(0).S))
		b, _ := json.Marshal(a(0).S)
		return s.made(string(b))
	case "get_byte":
		if i := int(a(1).num()); i >= 0 && i < len(a(0).S) {
			return integer(int(a(0).S[i]))
		}
		s.fail(fault(0, "2202E", "index "+a(1).S+" out of valid range, 0.."+integer(len(a(0).S)-1).S, ""))
	case "convert_from":
		b, _ := bytea(a(0))
		return s.made(b.S)
	case "convert_to":
		s.made(a(0).S)
		return Value{a(0).S, Bytes}
	case "lower", "lcase":
		return s.made(strings.ToLower(a(0).S))
	case "upper", "ucase":
		return s.made(strings.ToUpper(a(0).S))
	case "trim", "ltrim", "rtrim", "btrim":
		return s.made(strings.TrimSpace(a(0).S))
	case "reverse":
		b := []byte(a(0).S)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return s.made(string(b))
	case "substr", "substring", "mid":
		n := math.Inf(1)
		if len(args) > 2 {
			n = a(2).num()
		}
		return s.made(slice(a(0).S, a(1).num(), n))
	case "left", "right":
		v, n := a(0).S, a(1).num()
		if n < 0 && s.D == Postgres { // all but so many
			n = max(0, float64(len(v))+n)
		}
		if c.name == "right" {
			return s.made(slice(v, max(1, float64(len(v))-n+1), math.Inf(1)))
		}
		return s.made(slice(v, 1, n))
	case "replace":
		if a(1).S == "" {
			return a(0)
		}
		return s.made(s.replaced(a(0).S, a(1).S, a(2).S))
	case "repeat":
		n := max(0, min(a(1).num(), maxBytes+1))
		if n*float64(len(a(0).S)) > maxBytes {
			s.fail(s.errMemory())
		}
		return s.made(strings.Repeat(a(0).S, int(n)))
	case "instr", "locate", "strpos", "position":
		h, n := a(0).S, a(1).S
		if c.name == "locate" {
			h, n = n, h
		}
		return integer(strings.Index(h, n) + 1)
	case "hex":
		if a(0).T == Int {
			return s.made(strings.ToUpper(strings.TrimLeft(hex.EncodeToString([]byte{byte(int64(a(0).num()) >> 24), byte(int64(a(0).num()) >> 16), byte(int64(a(0).num()) >> 8), byte(int64(a(0).num()))}), "0")))
		}
		s.room(2 * len(a(0).S))
		return s.made(strings.ToUpper(hex.EncodeToString([]byte(a(0).S))))
	case "unhex":
		b, err := hex.DecodeString(a(0).S)
		if err != nil {
			return Value{}
		}
		return s.made(string(b))
	case "encode", "decode", "to_base64", "from_base64":
		return s.encoding(c.name, a(0), strings.ToLower(a(1).S))
	case "md5":
		h := md5.Sum([]byte(a(0).S)) //nolint:gosec // SQL has it
		return s.made(hex.EncodeToString(h[:]))
	case "sha", "sha1":
		h := sha1.Sum([]byte(a(0).S)) //nolint:gosec // SQL has it
		return s.made(hex.EncodeToString(h[:]))
	case "sha2", "sha256":
		h := sha256.Sum256([]byte(a(0).S))
		if s.D == Postgres {
			return Value{string(h[:]), Bytes}
		}
		return s.made(hex.EncodeToString(h[:]))
	case "ascii", "ord":
		if a(0).S == "" {
			return integer(0)
		}
		return integer(int(a(0).S[0]))
	case "char", "chr":
		var b []byte
		for _, v := range args {
			b = append(b, byte(int64(v.num())))
		}
		return s.made(string(b))
	case "abs":
		return float(math.Abs(a(0).num()))
	case "floor":
		return float(math.Floor(a(0).num()))
	case "ceil", "ceiling":
		return float(math.Ceil(a(0).num()))
	case "round":
		m := math.Pow(10, max(-9, min(9, a(1).num())))
		return float(math.Round(a(0).num()*m) / m)
	case "array":
		s.charge(args)
		var p []string
		for _, v := range args {
			p = append(p, v.Text())
		}
		return s.made("{" + strings.Join(p, ",") + "}")
	case "array_length", "array_upper", "cardinality":
		if in := strings.Trim(a(0).S, "{}"); in != "" {
			return integer(strings.Count(in, ",") + 1)
		}
		return Value{}
	case "string_to_array":
		return s.made("{" + s.replaced(a(0).S, a(1).S, ",") + "}")
	case "array_to_string":
		return s.made(s.replaced(strings.Trim(a(0).S, "{}"), ",", a(1).S))
	case "split_part":
		v, _ := nth(a(0).S, a(1).S, int(a(2).num()))
		return text(v)
	case "date_format":
		at, ok := moment(a(0).S)
		if !ok {
			return Value{}
		}
		s.room(5 * len(a(1).S)) // %M is September at most
		return s.made(strings.NewReplacer("%Y", at.Format("2006"), "%y", at.Format("06"), "%m", at.Format("01"), "%d", at.Format("02"), "%H", at.Format("15"), "%h", at.Format("03"), "%i", at.Format("04"),
			"%s", at.Format("05"), "%S", at.Format("05"), "%M", at.Format("January"), "%b", at.Format("Jan"), "%W", at.Format("Monday"), "%a", at.Format("Mon"), "%T", at.Format("15:04:05"), "%f", "000000", "%%", "%").Replace(a(1).S))
	case "from_unixtime":
		return Value{time.Unix(int64(a(0).num()), 0).UTC().Format("2006-01-02 15:04:05"), Time}
	case "quote_literal":
		return s.made("'" + s.replaced(a(0).S, "'", "''") + "'")
	case "to_char", "format", "quote_ident", "tostring":
		if c.name == "format" && s.D == Postgres {
			return s.format(args)
		}
		return a(0)
	}
	unknown()
	return Value{}
}

// nullary are the functions that can do without an argument.
var nullary = strings.Fields("now current_timestamp sysdate localtime localtimestamp clock_timestamp statement_timestamp transaction_timestamp current_date curdate current_time curtime today unix_timestamp utc_date utc_time utc_timestamp rand random version array concat char gen_random_uuid")

// pgNames are the types as PostgreSQL's messages name them.
var pgNames = map[Type]string{Null: "unknown", Text: "text", Int: "integer", Big: "bigint", Float: "numeric", Bool: "boolean", Time: "timestamp with time zone", Bytes: "bytea"}

// moment reads a date, with or without a time.
func moment(v string) (time.Time, bool) {
	if len(v) > 64 { // the error of time.Parse has a copy of it
		return time.Time{}, false
	}
	for _, f := range []string{"2006-01-02 15:04:05.999999999Z07", "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02", "2006-01-02 15:04", "2006-01-02T15:04:05Z07:00"} {
		if t, err := time.Parse(f, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func (s *Session) extract(field string, v Value) Value {
	t, ok := moment(v.S)
	if !ok {
		a, is := spanOf(v.S)
		if !is || s.D != Postgres || v.T != Text {
			return Value{}
		}
		if strings.EqualFold(field, "epoch") {
			return Value{strconv.FormatFloat(float64(a.months)*2629800+float64(a.days)*86400+a.rest.Seconds(), 'f', 6, 64), Float}
		}
		t = time.Date(a.months/12, time.Month(a.months%12), 1, 0, 0, 0, 0, time.UTC).Add(a.rest)
		switch strings.ToLower(field) {
		case "month":
			return integer(a.months % 12)
		case "day":
			return integer(a.days)
		case "year":
			return integer(a.months / 12)
		}
	}
	switch strings.ToLower(field) {
	case "dow":
		return integer(int(t.Weekday()))
	case "doy":
		return integer(t.YearDay())
	case "quarter":
		return integer((int(t.Month()) + 2) / 3)
	case "week":
		_, w := t.ISOWeek()
		return integer(w)
	case "epoch":
		return Value{strconv.FormatFloat(float64(t.UnixMicro())/1e6, 'f', 6, 64), Float}
	case "year":
		return integer(t.Year())
	case "month":
		return integer(int(t.Month()))
	case "day":
		return integer(t.Day())
	case "hour":
		return integer(t.Hour())
	case "minute":
		return integer(t.Minute())
	case "second":
		return integer(t.Second())
	}
	return Value{}
}

func (s *Session) power(a, b Value) Value {
	v := math.Pow(a.num(), b.num())
	if math.IsInf(v, 0) {
		s.fail(fault(1690, "22003", s.words("DOUBLE value is out of range in 'pow("+a.S+","+b.S+")'", "value out of range: overflow"), ""))
	}
	return float(v)
}

// member is one part of a JSON value, as JSON or as the text it holds.
func (s *Session) member(doc string, k Value, plain bool) Value {
	var v json.RawMessage
	if n := int(k.num()); k.T == Int {
		l := s.list(doc)
		if n < 0 || n >= len(l) {
			return Value{}
		}
		v = l[n]
	} else {
		var o map[string]json.RawMessage
		if !s.decode(doc, &o) || o[k.S] == nil {
			return Value{}
		}
		v = o[k.S]
	}
	return s.part(v, plain)
}

// decode reads JSON of a sane size.
func (s *Session) decode(doc string, into any) bool {
	s.touch(8 * len(doc))
	b := []byte(doc)
	size := jsonsize.Of(b, 0)
	return size.Values <= jsonsize.MaxValues && size.Depth <= jsonsize.MaxDepth && json.Unmarshal(b, into) == nil
}

func (s *Session) list(doc string) (l []json.RawMessage) {
	if !s.decode(doc, &l) {
		return nil
	}
	return l
}

func (s *Session) part(v json.RawMessage, plain bool) Value {
	if plain {
		var t string
		if string(v) == "null" {
			return Value{}
		}
		if json.Unmarshal(v, &t) == nil {
			return s.made(t)
		}
	}
	return s.made(string(v))
}

func (s *Session) charge(v []Value) {
	n := 0
	for _, x := range v {
		if n += len(x.S); x.T == Bytes {
			n += len(x.S)
		}
	}
	s.room(n)
}

// nth is the part of v with that number, from 1, when sep cuts it.
func nth(v, sep string, n int) (string, bool) {
	if sep == "" {
		return v, n == 1
	}
	for p := range strings.SplitSeq(v, sep) {
		if n--; n == 0 {
			return p, true
		}
	}
	return "", false
}

// before is v up to the nth sep, or from the nth before the end if n is negative.
func before(v, sep string, n int) string {
	if sep == "" || n == 0 {
		return ""
	}
	at := 0
	if n > 0 {
		for ; n > 0; n-- {
			i := strings.Index(v[at:], sep)
			if i < 0 {
				return v
			}
			at += i + len(sep)
		}
		return v[:at-len(sep)]
	}
	for at = len(v); n < 0; n++ {
		i := strings.LastIndex(v[:at], sep)
		if i < 0 {
			return v
		}
		at = i
	}
	return v[at+len(sep):]
}

// slice is SQL's substring: from counts from 1, or from the end when negative.
func slice(v string, from, n float64) string {
	l := float64(len(v))
	if from < 0 {
		from = l + from + 1
	} else if from == 0 {
		return ""
	}
	i := max(0, min(l, from-1))
	j := max(i, min(l, i+max(0, n)))
	return v[int(i):int(j)]
}

func (s *Session) encoding(name string, arg Value, how string) Value {
	pg := s.D == Postgres
	switch name {
	case "to_base64":
		name, how = "encode", "base64"
	case "from_base64":
		name, how = "decode", "base64"
	default:
		if pg && how != "hex" && how != "base64" && how != "escape" {
			s.fail(fault(0, "22023", `unrecognized encoding: "`+how+`"`, ""))
		}
	}
	if name == "encode" {
		if pg {
			arg, _ = bytea(arg)
		}
		v := []byte(arg.S)
		switch how {
		case "base64": // both servers fold it at 76 characters
			s.room(4 * len(v) / 3)
			w := base64.StdEncoding.EncodeToString(v)
			var b strings.Builder
			for ; len(w) > 76; w = w[76:] {
				b.WriteString(w[:76] + "\n")
			}
			return s.made(b.String() + w)
		case "hex":
			s.room(2 * len(v))
			return s.made(hex.EncodeToString(v))
		}
		s.room(2 * len(v))
		var b strings.Builder
		for _, c := range v {
			switch {
			case c == '\\':
				b.WriteString(`\\`)
			case c == 0 || c >= 0x80:
				b.WriteString(`\` + string([]byte{'0' + c>>6, '0' + c>>3&7, '0' + c&7}))
			default:
				b.WriteByte(c)
			}
		}
		return s.made(b.String())
	}
	var b []byte
	var err error
	v := strings.NewReplacer("\n", "", "\r", "", " ", "", "\t", "").Replace(arg.S)
	switch how {
	case "hex":
		if b, err = hex.DecodeString(v); err != nil && pg {
			s.fail(fault(0, "22023", "invalid hexadecimal data: odd number of digits", ""))
		}
	case "escape":
		w, ok := bytea(text(strings.TrimPrefix(arg.S, `\x`)))
		if !ok {
			s.fail(fault(0, "22P02", "invalid input syntax for type bytea", ""))
		}
		b = []byte(w.S)
	default:
		if b, err = base64.StdEncoding.DecodeString(v); err != nil && pg {
			s.fail(fault(0, "22023", "invalid base64 end sequence", "").hint("Input data is missing padding, is truncated, or is otherwise corrupted."))
		}
	}
	if err != nil {
		return Value{}
	}
	s.made(string(b))
	return Value{string(b), map[bool]Type{true: Bytes, false: Text}[pg]}
}

func (s *Session) aggregate(c call, sc *scope) Value {
	if sc == nil || sc.group == nil {
		return Value{}
	}
	if c.filter != nil {
		g := *sc
		g.group = []scope{}
		for i := range sc.group {
			if s.eval(c.filter, &sc.group[i]).truth() {
				s.spend(120)
				g.group = append(g.group, sc.group[i])
			}
		}
		c.filter, sc = nil, &g
	}
	if strings.HasPrefix(c.name, "uniq") { // ClickHouse's
		c.name, c.distinct = "count", true
	}
	if c.distinct = c.distinct || c.name == "groupuniqarray"; c.distinct && c.star {
		s.fail(s.errNoFunction(c, nil))
	}
	if c.name == "count" && (c.star || len(c.args) == 0) {
		return integer(len(sc.group))
	}
	if len(c.args) == 0 {
		s.fail(s.errNoFunction(c, nil))
	}
	n, sum := 0, 0.0
	var best Value
	var parts []string
	seen := map[string]bool{}
	group := sc.group
	if len(c.order) > 0 {
		o := c.order[0]
		type by struct {
			sc scope
			v  Value
		}
		s.spend(32 * len(group))
		l := make([]by, len(group))
		for i := range group {
			l[i] = by{group[i], s.eval(o.x, &group[i])}
		}
		slices.SortStableFunc(l, func(a, b by) int {
			if d := s.compared(a.v, b.v, s.D == MySQL); o.desc {
				return -d
			} else {
				return d
			}
		})
		group = slices.Clone(group)
		for i := range l {
			group[i] = l[i].sc
		}
	}
	for i := range group {
		v := s.eval(c.args[0], &group[i])
		if v.T == Null || c.distinct && seen[v.S] {
			continue
		}
		seen[v.S] = c.distinct
		n++
		sum += v.num()
		if d := s.compared(v, best, s.D == MySQL); best.T == Null || c.name == "max" && d > 0 || c.name == "min" && d < 0 {
			best = v
		}
		if c.name == "group_concat" || c.name == "string_agg" || c.name == "array_agg" {
			s.spend(len(v.S) + 16)
			if v.T == Bytes {
				s.spend(len(v.S))
			}
			parts = append(parts, v.Text())
		}
		if strings.HasPrefix(c.name, "group") && strings.HasSuffix(c.name, "array") {
			s.spend(2*len(v.S) + 16)
			if v.T == Text || v.T == Time {
				v.S = "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v.S) + "'"
			}
			parts = append(parts, v.S)
		}
	}
	switch {
	case strings.HasPrefix(c.name, "group") && strings.HasSuffix(c.name, "array"):
		return s.made("[" + strings.Join(parts, ",") + "]")
	case c.name == "count":
		return integer(n)
	case n == 0:
		return Value{}
	case c.name == "sum":
		return float(sum)
	case c.name == "avg":
		return Value{float(math.Round(sum/float64(n)*10000) / 10000).S, Float}
	case c.name == "max" || c.name == "min" || c.name == "any_value":
		return best
	case c.name == "array_agg":
		return s.made("{" + strings.Join(parts, ",") + "}")
	}
	sep := ","
	if len(c.args) > 1 {
		sep = s.eval(c.args[1], sc).S
	}
	s.room(len(sep) * len(parts))
	return s.made(strings.Join(parts, sep))
}

// sleep waits as asked, within reason: blind injection tests time it.
func (s *Session) sleep(seconds float64) {
	if s.dry {
		return
	}
	defer budget.Away(s.ctx)()
	wire.Sleep(s.ctx, time.Duration(max(0, min(seconds, 10))*float64(time.Second)))
}

// readFile reads a file of the pretend machine as the server's account.
func (s *Session) readFile(name string) (string, bool) {
	if s.dry {
		return "", false
	}
	u := wire.Daemon(s.Deps, s.Sess, s.daemon())
	b, err := wire.FS(s.Deps, s.Sess).ReadFile(path.Clean("/" + name))
	if err == nil && u.UID != 0 {
		b, err = s.Deps.Homes.For(homeKey(s.Sess)).As(u.UID, u.GID).ReadFile(path.Clean("/" + name))
	}
	wire.Note(s.Sess, "file.read", "file", name, "ok", err == nil)
	if err != nil || len(b) > maxBytes {
		return "", false
	}
	return string(b), true
}

func (s *Session) daemon() string {
	return map[Dialect]string{MySQL: "mysql", Postgres: "postgres", ClickHouse: "clickhouse"}[s.D]
}

// keep puts a big value in the quarantine, whatever becomes of the statement.
func (s *Session) keep(v Value, where string) {
	if !s.dry {
		wire.Keep(s.Deps, s.Sess, v.S, where)
	}
}

// writeFile puts a file an attacker made with SQL on the pretend machine, and keeps a copy.
func (s *Session) writeFile(name string, data []byte, via string) error {
	f := wire.FS(s.Deps, s.Sess)
	name = path.Clean("/" + name)
	_, was := f.Stat(name)
	err := f.WriteFile(name, data, 0o644)
	if u := wire.Daemon(s.Deps, s.Sess, s.daemon()); was != nil && err == nil {
		_ = f.Chown(name, u.UID, u.GID)
	}
	sum, saved := s.Deps.Quarantine.Put(data)
	s.Sess.Log(event.Event{Kind: "persistence.file", File: name, SHA256: sum, Size: int64(len(data)),
		Data: map[string]any{"via": via, "content": data[:min(len(data), 4096)], "saved": saved, "ok": err == nil}})
	return err
}

package sqldb

import (
	"crypto/md5"  //nolint:gosec // SQL has it
	"crypto/sha1" //nolint:gosec // SQL has it
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

func (s *Session) words(my, other string) string {
	if s.D == MySQL {
		return my
	}
	return other
}

func (s *Session) call(c call, sc *scope) Value {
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
	}
	a := func(i int) Value {
		if i < len(args) {
			return args[i]
		}
		return Value{}
	}
	if v, ok := s.special(c.name, args); ok {
		return v
	}
	s.need(c.name, len(args))
	switch c.name {
	case "concat_ws":
		var p []string
		for _, v := range args[min(1, len(args)):] {
			if v.T != Null {
				p = append(p, v.S)
			}
		}
		s.charge(args)
		return s.made(strings.Join(p, a(0).S))
	case "concat":
		if s.D == MySQL && null {
			return Value{}
		}
		s.charge(args)
		var b strings.Builder
		for _, v := range args {
			b.WriteString(v.S)
		}
		return s.made(b.String())
	case "now", "current_timestamp", "sysdate", "localtime", "clock_timestamp", "statement_timestamp", "transaction_timestamp":
		if s.D == Postgres {
			return Value{time.Now().UTC().Format("2006-01-02 15:04:05.000000+00"), Time}
		}
		return Value{time.Now().UTC().Format("2006-01-02 15:04:05"), Time}
	case "current_date", "curdate", "today":
		return Value{time.Now().UTC().Format("2006-01-02"), Time}
	case "unix_timestamp":
		return integer(time.Now().Unix())
	case "rand", "random":
		return Value{strconv.FormatFloat(rand.Float64(), 'f', 15, 64), Float} //nolint:gosec // a fake database
	case "version":
		return text(s.Version)
	case "nullif":
		if compare(a(0), a(1), s.D == MySQL) == 0 {
			return Value{}
		}
		return a(0)
	case "isnull":
		return s.boolean(a(0).T == Null)
	}
	if null {
		return Value{}
	}
	switch c.name {
	case "length", "octet_length":
		return integer(len(a(0).S))
	case "char_length", "character_length", "lengthutf8":
		return integer(len([]rune(a(0).S)))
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
	case "left":
		return s.made(slice(a(0).S, 1, a(1).num()))
	case "right":
		return s.made(slice(a(0).S, float64(len(a(0).S))-a(1).num()+1, math.Inf(1)))
	case "replace":
		if a(1).S == "" {
			return a(0)
		}
		if n := strings.Count(a(0).S, a(1).S); n*len(a(2).S) > maxBytes {
			s.fail(s.errTimeout())
		}
		return s.made(strings.ReplaceAll(a(0).S, a(1).S, a(2).S))
	case "repeat":
		n := max(0, min(a(1).num(), maxBytes+1))
		if n*float64(len(a(0).S)) > maxBytes {
			s.fail(s.errTimeout())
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
		return s.made(strings.ToUpper(hex.EncodeToString([]byte(a(0).S))))
	case "unhex":
		b, err := hex.DecodeString(a(0).S)
		if err != nil {
			return Value{}
		}
		return s.made(string(b))
	case "encode", "decode", "to_base64", "from_base64":
		return s.encoding(c.name, a(0).S, strings.ToLower(a(1).S))
	case "md5":
		h := md5.Sum([]byte(a(0).S)) //nolint:gosec // SQL has it
		return s.made(hex.EncodeToString(h[:]))
	case "sha", "sha1":
		h := sha1.Sum([]byte(a(0).S)) //nolint:gosec // SQL has it
		return s.made(hex.EncodeToString(h[:]))
	case "sha2", "sha256":
		h := sha256.Sum256([]byte(a(0).S))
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
		var p []string
		for _, v := range args {
			p = append(p, v.S)
		}
		s.charge(args)
		return s.made("{" + strings.Join(p, ",") + "}")
	case "array_to_string":
		return s.made(strings.ReplaceAll(strings.Trim(a(0).S, "{}"), ",", a(1).S))
	case "split_part":
		p := strings.Split(a(0).S, a(1).S)
		if i := int(a(2).num()); i >= 1 && i <= len(p) {
			return text(p[i-1])
		}
		return text("")
	case "date_format", "from_unixtime", "to_char", "format", "quote_ident", "quote_literal", "tostring", "convert_from", "convert_to":
		return a(0)
	}
	s.fail(s.errNoFunction(c.name, len(args)))
	return Value{}
}

// need checks the functions that cannot do without an argument.
func (s *Session) need(name string, n int) {
	if n == 0 {
		switch name {
		case "now", "current_timestamp", "sysdate", "localtime", "clock_timestamp", "statement_timestamp", "transaction_timestamp", "current_date", "curdate",
			"today", "unix_timestamp", "rand", "random", "version", "array", "concat", "char":
			return
		}
		s.fail(s.errNoFunction(name, 0))
	}
}

func (s *Session) charge(v []Value) {
	n := 0
	for _, x := range v {
		n += len(x.S)
	}
	if s.bytes+n > maxBytes {
		s.fail(s.errTimeout())
	}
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

func (s *Session) encoding(name, v, how string) Value {
	switch name {
	case "to_base64":
		name, how = "encode", "base64"
	case "from_base64":
		name, how = "decode", "base64"
	}
	switch {
	case name == "encode" && how == "base64":
		return s.made(base64.StdEncoding.EncodeToString([]byte(v)))
	case name == "encode" && how == "hex":
		return s.made(hex.EncodeToString([]byte(v)))
	case name == "encode":
		return s.made(event.Printable([]byte(v)))
	}
	var b []byte
	var err error
	if how == "hex" {
		b, err = hex.DecodeString(v)
	} else {
		b, err = base64.StdEncoding.DecodeString(strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(v))
	}
	if err != nil {
		return Value{}
	}
	return s.made(string(b))
}

func (s *Session) aggregate(c call, sc *scope) Value {
	if sc == nil || sc.group == nil {
		return Value{}
	}
	if c.name == "count" && (c.star || len(c.args) == 0) {
		return integer(len(sc.group))
	}
	if len(c.args) == 0 {
		s.fail(s.errNoFunction(c.name, 0))
	}
	n, sum := 0, 0.0
	var best Value
	var parts []string
	for i := range sc.group {
		v := s.eval(c.args[0], &sc.group[i])
		if v.T == Null {
			continue
		}
		n++
		sum += v.num()
		if d := compare(v, best, s.D == MySQL); best.T == Null || c.name == "max" && d > 0 || c.name == "min" && d < 0 {
			best = v
		}
		if c.name == "group_concat" || c.name == "string_agg" || c.name == "array_agg" {
			s.made(v.S)
			parts = append(parts, v.S)
		}
	}
	switch {
	case c.name == "count":
		return integer(n)
	case n == 0:
		return Value{}
	case c.name == "sum":
		return float(sum)
	case c.name == "avg":
		return Value{float(math.Round(sum/float64(n)*10000) / 10000).S, Float}
	case c.name == "max" || c.name == "min":
		return best
	case c.name == "array_agg":
		return s.made("{" + strings.Join(parts, ",") + "}")
	}
	sep := ","
	if len(c.args) > 1 {
		sep = s.eval(c.args[1], sc).S
	}
	if len(sep)*len(parts) > maxBytes {
		s.fail(s.errTimeout())
	}
	return s.made(strings.Join(parts, sep))
}

// sleep waits as asked, within reason: blind injection tests time it.
func (s *Session) sleep(seconds float64) {
	if s.dry {
		return
	}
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
	if err != nil || len(b) > 1<<20 {
		return "", false
	}
	return string(b), true
}

func (s *Session) daemon() string {
	return map[Dialect]string{MySQL: "mysql", Postgres: "postgres", ClickHouse: "clickhouse"}[s.D]
}

// writeFile puts a file an attacker made with SQL on the pretend machine, and keeps a copy.
func (s *Session) writeFile(name string, data []byte, via string) error {
	f := wire.FS(s.Deps, s.Sess)
	name = path.Clean("/" + name)
	err := f.WriteFile(name, data, 0o644)
	sum, saved := s.Deps.Quarantine.Put(data)
	s.Sess.Log(event.Event{Kind: "persistence.file", File: name, SHA256: sum, Size: int64(len(data)),
		Data: map[string]any{"via": via, "content": data[:min(len(data), 4096)], "saved": saved, "ok": err == nil}})
	return err
}

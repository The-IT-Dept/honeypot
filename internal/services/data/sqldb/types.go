package sqldb

import (
	"math"
	"strconv"
	"strings"
)

// typ is a type somebody wrote.
type typ struct {
	name string // as the server prints it, with its length: "character varying(40)"
	word string // what the server calls it inside: "varchar"
	kind Type
	n    int  // its length or number of digits, or -1
	dec  int  // the digits after the point, or -1
	auto bool // counts up by itself
}

type named struct {
	word, name string
	kind       Type
}

func table3(rows string) map[string]named {
	kinds := map[string]Type{"text": Text, "int": Int, "big": Big, "float": Float, "bool": Bool, "time": Time, "bytes": Bytes}
	m := map[string]named{}
	for l := range strings.SplitSeq(rows, "\n") {
		if f := strings.Split(l, ";"); len(f) == 4 {
			for a := range strings.SplitSeq(f[3], ",") {
				m[a] = named{f[0], f[1], kinds[f[2]]}
			}
		}
	}
	return m
}

var pgTypes = table3(`int4;integer;int;int,integer,int4,serial,serial4
int8;bigint;big;bigint,int8,bigserial,serial8
int2;smallint;int;smallint,int2,smallserial,serial2
text;text;text;text
varchar;character varying;text;varchar,character varying
bpchar;character;text;char,character,bpchar,nchar
name;name;text;name
bytea;bytea;bytes;bytea
bool;boolean;bool;bool,boolean
numeric;numeric;float;numeric,decimal
float8;double precision;float;double precision,float8,float
float4;real;float;real,float4
timestamp;timestamp without time zone;time;timestamp,timestamp without time zone
timestamptz;timestamp with time zone;time;timestamptz,timestamp with time zone
date;date;time;date
time;time without time zone;time;time,time without time zone
timetz;time with time zone;time;timetz,time with time zone
json;json;text;json
jsonb;jsonb;text;jsonb
uuid;uuid;text;uuid
inet;inet;text;inet
cidr;cidr;text;cidr
macaddr;macaddr;text;macaddr
money;money;text;money
xml;xml;text;xml
interval;interval;text;interval
oid;oid;int;oid
xid;xid;int;xid
regclass;regclass;text;regclass
regtype;regtype;text;regtype
regproc;regproc;text;regproc
regprocedure;regprocedure;text;regprocedure
regnamespace;regnamespace;text;regnamespace
regrole;regrole;text;regrole
record;record;text;record
void;void;text;void
trigger;trigger;text;trigger`)

var myTypes = table3(`int;int;int;int,integer,int4,mediumint4
tinyint;tinyint;int;tinyint,bool,boolean,int1
smallint;smallint;int;smallint,int2
mediumint;mediumint;int;mediumint,int3
bigint;bigint;big;bigint,int8,serial
signed;signed;big;signed,signed integer,signed int
unsigned;unsigned;big;unsigned,unsigned integer,unsigned int
bit;bit;int;bit
year;year;int;year
float;float;float;float,float4
double;double;float;double,double precision,real,float8
decimal;decimal;float;decimal,numeric,dec,fixed
varchar;varchar;text;varchar,nvarchar
char;char;text;char,nchar
tinytext;tinytext;text;tinytext
text;text;text;text
mediumtext;mediumtext;text;mediumtext
longtext;longtext;text;longtext
tinyblob;tinyblob;text;tinyblob
blob;blob;text;blob
mediumblob;mediumblob;text;mediumblob
longblob;longblob;text;longblob
binary;binary;text;binary
varbinary;varbinary;text;varbinary
enum;enum;text;enum
set;set;text;set
json;json;text;json
geometry;geometry;text;geometry
date;date;time;date
datetime;datetime;time;datetime
timestamp;timestamp;time;timestamp
time;time;time;time`)

// typ reads a type's name.
func (p *parser) typ() typ {
	from, at := p.i, p.peek().at
	t := typ{n: -1, dec: -1}
	w := strings.ToLower(p.ident())
	if p.sym(".") {
		from = p.i
		w = strings.ToLower(p.ident())
	}
	if p.d == ClickHouse {
		p.brackets()
		return chType(p.text(from, p.i))
	}
	for _, two := range []string{"double precision", "character varying", "signed integer", "unsigned integer", "signed int", "unsigned int"} {
		if a, b, _ := strings.Cut(two, " "); w == a && p.has(b) {
			w = two
		}
	}
	t.auto = strings.Contains(w, "serial")
	args := p.i
	if p.peek().op("(") {
		n := []*int{&t.n, &t.dec}
		for i, a := range strings.SplitN(strings.Trim(p.brackets(), "()"), ",", 2) {
			if v, err := strconv.Atoi(strings.TrimSpace(a)); err == nil {
				*n[i] = v
			}
		}
	}
	size := strings.ReplaceAll(p.text(args, p.i), ", ", ",")
	if args == p.i {
		size = ""
	}
	if w == "timestamp" || w == "time" {
		if p.has("with", "time", "zone") {
			w += " with time zone"
		} else {
			p.has("without", "time", "zone")
		}
	}
	list := myTypes
	if p.d == Postgres {
		list = pgTypes
	}
	k, ok := list[w]
	if !ok {
		if p.d == MySQL {
			p.refuse()
		}
		panic(p.missing(at, fault(0, "42704", `type "`+w+`" does not exist`, "")))
	}
	t.word, t.kind = k.word, k.kind
	switch head, rest, _ := strings.Cut(k.name, " with"); {
	case p.d == Postgres && rest != "":
		t.name = head + size + " with" + rest
	case p.d == MySQL && k.kind != Text && k.kind != Float && k.kind != Time && k.word != "bit": // the width says nothing, and is left out
		if t.name = k.name; w == "bool" || w == "boolean" || k.word == "tinyint" && t.n == 1 {
			t.name = "tinyint(1)"
		}
	case k.word == "decimal" && t.n < 0:
		t.name, t.n, t.dec = "decimal(10,0)", 10, 0
	case k.word == "decimal" && t.dec < 0:
		t.name, t.dec = "decimal("+strconv.Itoa(t.n)+",0)", 0
	default:
		t.name = k.name + size
	}
	if p.d == Postgres && k.word == "bpchar" && t.n < 0 {
		t.name, t.n = "character(1)", 1
	}
	for p.d == MySQL && p.peek().is("unsigned", "signed", "zerofill") {
		if u := p.next(); !u.is("signed") {
			t.name += " " + strings.ToLower(u.s)
		}
	}
	for p.d == Postgres && p.peek().op("[") {
		if p.next(); !p.sym("]") {
			p.next()
			p.want("]")
		}
		if t.kind = Text; !strings.HasSuffix(t.name, "[]") {
			t.name, t.word = t.name+"[]", "_"+t.word
		}
	}
	return t
}

// missing is an error about something at a place in the request.
func (p *parser) missing(at int, e *Error) *Error {
	e.at = at
	return e
}

// brackets reads brackets and everything in them, and returns the text.
func (p *parser) brackets() string {
	from := p.i
	if !p.sym("(") {
		return ""
	}
	for depth := 1; depth > 0; {
		switch t := p.next(); {
		case t.kind == end:
			p.refuse()
		case t.op("("):
			depth++
		case t.op(")"):
			depth--
		}
	}
	return p.text(from, p.i)
}

// chType is one of ClickHouse's, whose names are kept as they are written.
func chType(s string) typ {
	t := typ{name: s, word: strings.ToLower(s), n: -1, dec: -1, kind: Text}
	in := t.word
	for _, w := range []string{"nullable(", "lowcardinality("} {
		in = strings.TrimPrefix(in, w)
	}
	switch {
	case strings.HasPrefix(in, "int"), strings.HasPrefix(in, "uint"), strings.HasPrefix(in, "bigint"), strings.HasPrefix(in, "tinyint"), strings.HasPrefix(in, "smallint"):
		t.kind = Int
	case strings.HasPrefix(in, "float"), strings.HasPrefix(in, "decimal"), strings.HasPrefix(in, "double"):
		t.kind = Float
	case strings.HasPrefix(in, "date"):
		t.kind = Time
	case in == "bool", in == "boolean":
		t.kind = Bool
	}
	return t
}

// convert makes v a value of a type. An explicit cast cuts what does not fit; storing it in a table does not.
func (s *Session) convert(v Value, t typ) Value {
	if v.T == Null {
		return v
	}
	bad := func() {
		s.fail(fault(0, "22P02", "invalid input syntax for type "+strings.SplitN(t.name, "(", 2)[0]+`: "`+v.S+`"`, ""))
	}
	pg := s.D == Postgres
	switch t.kind {
	case Int, Big:
		if pg && v.T == Text {
			w := strings.TrimSpace(v.S)
			if t.word == "oid" {
				if o, ok := s.oid(w); ok {
					return integer(o)
				}
			}
			n, err := strconv.ParseInt(w, 10, 64)
			if err != nil {
				bad()
			}
			if t.word == "int4" && int64(int32(n)) != n {
				s.fail(fault(0, "22003", `value "`+v.S+`" is out of range for type integer`, ""))
			}
			return integer(n)
		}
		f := v.num()
		if math.Abs(f) < 1e15 {
			return integer(int64(math.Round(f)))
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(v.S), 10, 64); err == nil {
			return integer(n)
		}
		return Value{strconv.FormatFloat(f, 'f', 0, 64), Int}
	case Float:
		if pg && v.T == Text {
			if _, err := strconv.ParseFloat(strings.TrimSpace(v.S), 64); err != nil {
				bad()
			}
		}
		if t.dec >= 0 {
			return Value{strconv.FormatFloat(v.num(), 'f', min(t.dec, 30), 64), Float}
		}
		return number(v)
	case Bool:
		if l := strings.ToLower(v.S); v.T == Text {
			switch l {
			case "t", "true", "yes", "on", "1", "y":
				return s.boolean(true)
			case "f", "false", "no", "off", "0", "n":
				return s.boolean(false)
			}
			if pg {
				bad()
			}
		}
		return s.boolean(v.truth())
	case Bytes:
		b, ok := bytea(v)
		if !ok {
			s.fail(fault(0, "22P02", "invalid input syntax for type bytea", ""))
		}
		return b
	case Time:
		return s.timed(v, t.word)
	}
	if a, ok := spanOf(v.S); ok && t.word == "interval" {
		return text(a.String())
	}
	out := v.Text()
	if v.T == Bool && pg {
		out = map[bool]string{true: "true", false: "false"}[v.S == "t"]
	}
	if r := []rune(out); t.n >= 0 && len(r) > t.n && (t.word == "varchar" || t.word == "bpchar" || t.word == "char") {
		out = string(r[:t.n])
	}
	if v.T == Int && strings.HasPrefix(t.word, "reg") {
		switch t.word {
		case "regclass":
			if n, ok := s.relation(int(v.num())); ok {
				out = n
			}
		case "regrole":
			w, _ := s.pgFunc("pg_get_userbyid", []Value{v})
			out = w.S
		case "regtype":
			out = s.formatType(v.S, nil).S
		case "regnamespace":
			for _, n := range append([]string{"pg_toast", "pg_catalog", "public", "information_schema"}, s.Store.schemas...) {
				if id, _ := s.thing(n); id == int(v.num()) {
					out = n
				}
			}
		}
	}
	return text(out)
}

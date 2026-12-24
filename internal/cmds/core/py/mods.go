package py

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/md5"  //nolint:gosec // Python's hashlib has it
	"crypto/sha1" //nolint:gosec // as above
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"math/big"
	"math/rand/v2"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
)

var (
	errTooMany error = syscall.EMFILE
	errExists  error = syscall.EEXIST
)

type rnd = rand.Rand

func constants(m map[string]any, f func(name string) (func(c *Call) any, bool)) func(string) (any, bool) {
	return func(name string) (any, bool) {
		if v, ok := m[name]; ok {
			return v, true
		}
		if f == nil {
			return nil, false
		}
		g, ok := f(name)
		if !ok {
			return nil, false
		}
		n := &Native{name, g}
		m[name] = n
		return n, true
	}
}

// names makes a lookup of functions that share one switch.
func names(list string, call func(name string, c *Call) any) func(string) (func(c *Call) any, bool) {
	return func(n string) (func(c *Call) any, bool) {
		return func(c *Call) any { return call(n, c) }, strings.Contains(" "+list+" ", " "+n+" ")
	}
}

func (in *Interp) builtinModule(name string) (any, bool) {
	mod := func(m map[string]any, list string, call func(name string, c *Call) any) (any, bool) {
		if m == nil {
			m = map[string]any{}
		}
		return &Module{Name: name, Get: constants(m, names(list, call))}, true
	}
	switch name {
	case "builtins":
		return &Module{Name: name, Get: in.builtin}, true
	case "math":
		return mod(map[string]any{"pi": math.Pi, "e": math.E, "tau": 2 * math.Pi, "inf": math.Inf(1), "nan": math.NaN()},
			"sqrt floor ceil sin cos tan asin acos atan atan2 exp log log2 log10 pow fabs factorial gcd isnan isinf trunc hypot degrees radians comb isqrt prod", in.math)
	case "string":
		const lower, upper = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		return mod(map[string]any{"ascii_lowercase": lower, "ascii_uppercase": upper, "ascii_letters": lower + upper, "digits": "0123456789", "hexdigits": "0123456789abcdefABCDEF",
			"punctuation": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "whitespace": " \t\n\r\v\f"}, "", nil)
	case "json":
		return mod(map[string]any{"JSONDecodeError": in.class("json.decoder.JSONDecodeError", "ValueError")}, "dumps loads dump load", in.json)
	case "base64", "binascii":
		return mod(map[string]any{"Error": in.class("binascii.Error", "ValueError")}, "b64encode b64decode standard_b64decode standard_b64encode urlsafe_b64encode urlsafe_b64decode encodebytes decodebytes b16encode b16decode hexlify unhexlify a2b_base64 b2a_base64 a2b_hex b2a_hex crc32", in.base64)
	case "zlib":
		return mod(map[string]any{"error": in.class("zlib.error", "Exception")}, "crc32 decompress compress", in.zlib)
	case "gzip", "bz2":
		return mod(nil, "decompress compress", in.zlib)
	case "hashlib":
		return mod(nil, "md5 sha1 sha224 sha256 sha384 sha512 new", in.hash)
	case "random", "secrets":
		return mod(nil, "random randint randrange choice choices shuffle sample uniform seed getrandbits token_hex token_bytes randbelow", in.rand)
	case "struct":
		return mod(map[string]any{"error": in.class("struct.error", "Exception")}, "pack unpack calcsize", in.structs)
	case "itertools":
		return mod(nil, "chain product permutations combinations count islice repeat cycle accumulate zip_longest", in.itertools)
	case "functools":
		return mod(nil, "reduce partial wraps lru_cache cache", in.functools)
	case "collections":
		return mod(nil, "OrderedDict defaultdict Counter deque", in.collections)
	case "pprint":
		return mod(nil, "pprint", func(_ string, c *Call) any { in.print(in.Repr(append(c.A, nil)[0]) + "\n"); return nil })
	case "this":
		in.print(zen)
		return &Module{Name: name, Get: func(string) (any, bool) { return nil, false }}, true
	case "urllib.parse":
		return mod(nil, "quote quote_plus unquote unquote_plus urlencode urlparse urlsplit urljoin", in.urls)
	case "copy":
		return mod(nil, "copy deepcopy", func(n string, c *Call) any { return in.copy(append(c.A, nil)[0], n == "deepcopy") })
	case "re":
		return mod(map[string]any{"I": int64(2), "IGNORECASE": int64(2), "M": int64(8), "MULTILINE": int64(8), "S": int64(16), "DOTALL": int64(16), "error": in.class("re.error", "Exception")},
			"compile match search fullmatch findall finditer sub split escape", in.re)
	case "time":
		return mod(map[string]any{"timezone": int64(0), "tzname": Tuple{"UTC", "UTC"}}, "time sleep strftime ctime asctime gmtime localtime perf_counter monotonic time_ns process_time", in.time)
	case "datetime":
		var now func(name string, c *Call) any
		now = func(name string, c *Call) any {
			t := in.Now().UTC()
			switch name {
			case "fromtimestamp", "utcfromtimestamp":
				f, _ := toFloat(append(c.A, nil)[0])
				t = time.UnixMicro(int64(f * 1e6)).UTC()
			case "date", "today_":
				t = t.Truncate(24 * time.Hour)
			}
			return in.datetime(t)
		}
		dt := &Class{Name: "datetime", mod: "datetime", attrs: map[string]any{}, make: func(c *Call) any {
			c.Need("datetime", 3, 7)
			return in.datetime(time.Date(int(c.Int(0, 1)), time.Month(c.Int(1, 1)), int(c.Int(2, 1)), int(c.Int(3, 0)), int(c.Int(4, 0)), int(c.Int(5, 0)), int(c.Int(6, 0))*1000, time.UTC))
		}}
		for _, n := range strings.Fields("now utcnow today fromtimestamp utcfromtimestamp") {
			dt.attrs[n] = &Native{n, func(c *Call) any { return now(n, c) }}
		}
		return mod(map[string]any{"datetime": dt}, "", nil)
	case "traceback":
		return mod(nil, "print_exc format_exc", func(n string, _ *Call) any {
			s := "NoneType: None\n"
			if k := len(in.caught); k > 0 {
				s = in.Traceback(in.caught[k-1])
			}
			if n == "format_exc" {
				return s
			}
			_ = in.Err(s)
			return nil
		})
	case "io":
		return mod(nil, "StringIO BytesIO", func(n string, c *Call) any {
			s := ""
			if len(c.A) > 0 {
				s = c.Text(0)
			}
			return NewFile("<buffer>", s, n == "BytesIO")
		})
	case "sys":
		argv := &List{}
		for _, a := range in.Argv {
			argv.L = append(argv.L, a)
		}
		in2 := &File{name: "<stdin>", mode: "r", in: in.In}
		return mod(map[string]any{"argv": argv, "stdin": in2, "stdout": &File{name: "<stdout>", mode: "w", out: in.put1}, "stderr": &File{name: "<stderr>", mode: "w", out: in.Err},
			"platform": "linux", "maxsize": int64(math.MaxInt64), "byteorder": "little", "maxunicode": int64(0x10ffff), "prefix": "/usr", "exec_prefix": "/usr",
			"path":                &List{[]any{"", "/usr/lib/python312.zip", "/usr/lib/python3.12", "/usr/lib/python3.12/lib-dynload", "/usr/local/lib/python3.12/dist-packages", "/usr/lib/python3/dist-packages"}},
			"dont_write_bytecode": false}, "exit getrecursionlimit setrecursionlimit getdefaultencoding getfilesystemencoding getsizeof exc_info intern", func(n string, c *Call) any {
			switch n {
			case "exit":
				return in.call("exit", c)
			case "getrecursionlimit":
				return int64(1000)
			case "getdefaultencoding", "getfilesystemencoding":
				return "utf-8"
			case "getsizeof":
				return int64(49 + len(in.Repr(append(c.A, nil)[0])))
			case "exc_info":
				if k := len(in.caught); k > 0 {
					return Tuple{in.caught[k-1].Cls, in.caught[k-1], nil}
				}
				return Tuple{nil, nil, nil}
			case "intern":
				return append(c.A, nil)[0]
			}
			return nil
		})
	}
	return nil, false
}

func (in *Interp) math(name string, c *Call) any {
	num := func(i int) float64 {
		if i >= len(c.A) {
			in.Raise("TypeError", "math.%s() takes exactly %s argument%s (%d given)", name, map[bool]string{true: "one", false: "2"}[i == 0], map[bool]string{false: "s"}[i == 0], len(c.A))
		}
		f, ok := toFloat(c.A[i])
		if !ok {
			in.Raise("TypeError", "must be real number, not %s", typeName(c.A[i]))
		}
		return f
	}
	whole := func(f float64) any {
		if math.IsInf(f, 0) || math.IsNaN(f) {
			in.Raise("OverflowError", "cannot convert float infinity to integer")
		}
		b, _ := big.NewFloat(f).Int(nil)
		return norm(b)
	}
	if f := map[string]func(float64) float64{"sin": math.Sin, "cos": math.Cos, "tan": math.Tan, "asin": math.Asin, "acos": math.Acos, "atan": math.Atan, "exp": math.Exp, "fabs": math.Abs}[name]; f != nil {
		return f(num(0))
	}
	switch name {
	case "sqrt", "log", "log2", "log10":
		x := num(0)
		if x < 0 || x == 0 && name != "sqrt" {
			in.Raise("ValueError", "math domain error")
		}
		switch name {
		case "sqrt":
			return math.Sqrt(x)
		case "log2":
			return math.Log2(x)
		case "log10":
			return math.Log10(x)
		}
		if len(c.A) > 1 {
			return math.Log(x) / math.Log(num(1))
		}
		return math.Log(x)
	case "floor", "ceil", "trunc":
		if n, ok := toInt(append(c.A, nil)[0]); ok {
			return n
		}
		return whole(map[string]func(float64) float64{"floor": math.Floor, "ceil": math.Ceil, "trunc": math.Trunc}[name](num(0)))
	case "pow":
		return math.Pow(num(0), num(1))
	case "atan2":
		return math.Atan2(num(0), num(1))
	case "hypot":
		return math.Hypot(num(0), num(1))
	case "degrees":
		return num(0) * 180 / math.Pi
	case "radians":
		return num(0) * math.Pi / 180
	case "isnan":
		return math.IsNaN(num(0))
	case "isinf":
		return math.IsInf(num(0), 0)
	case "prod":
		var t any = int64(1)
		for _, x := range in.all(append(c.A, nil)[0]) {
			t = in.binary("*", t, x)
		}
		return t
	case "gcd":
		a, b := big.NewInt(c.Int(0, 0)), big.NewInt(c.Int(1, 0))
		return norm(new(big.Int).GCD(nil, nil, a.Abs(a), b.Abs(b)))
	}
	n := c.Int(0, 0)
	if n < 0 {
		in.Raise("ValueError", "%s() not defined for negative values", name)
	}
	if n > 20_000 && name != "isqrt" {
		in.Stop()
	}
	in.step(int(min(n, 20_000)) * 4)
	switch name {
	case "factorial":
		return norm(new(big.Int).MulRange(1, n))
	case "comb":
		return norm(new(big.Int).Binomial(n, c.Int(1, 0)))
	}
	return norm(new(big.Int).Sqrt(big.NewInt(n)))
}

func (in *Interp) jsonErr(e *Obj, name string, lines ...string) {
	lines = append(lines, "json/__init__.py:346:loads\treturn |_default_decoder.decode(s)|")
	if name == "load" {
		lines = append(lines, "json/__init__.py:293:load\treturn |loads(fp.read(),|")
	}
	in.Within(e, lines...)
	in.throw(e)
}

func (in *Interp) json(name string, c *Call) any {
	switch name {
	case "load", "loads":
		s := ""
		if f, ok := append(c.A, nil)[0].(*File); ok {
			s = f.data
			f.data = ""
		} else if len(c.A) == 0 || typeName(c.A[0]) != "str" && typeName(c.A[0]) != "bytes" {
			in.Raise("TypeError", "the JSON object must be str, bytes or bytearray, not %s", typeName(append(c.A, nil)[0]))
		} else {
			s = c.Text(0)
		}
		in.charge(len(s))
		d := json.NewDecoder(strings.NewReader(s))
		d.UseNumber()
		v, err := in.fromJSON(d, 0)
		if err == nil {
			if _, e := d.Token(); e != io.EOF {
				at := int(d.InputOffset())
				in.jsonErr(in.newErr(in.excs["json.decoder.JSONDecodeError"], "Extra data: "+place(s, at-1)), name, "json/decoder.py:340:decode\traise JSONDecodeError(\"Extra data\", s, end)")
			}
			return v
		}
		at, what := int(d.InputOffset()), "Expecting value"
		for at < len(s) && strings.IndexByte(" \t\r\n:,", s[at]) >= 0 {
			at++
		}
		var se *json.SyntaxError
		if at < len(s) && s[at] == '\'' || errors.As(err, &se) && strings.Contains(err.Error(), "object key") {
			if strings.Contains(s[:at], "{") {
				what = "Expecting property name enclosed in double quotes"
			}
		}
		e := in.newErr(in.excs["json.decoder.JSONDecodeError"], what+": "+place(s, at))
		raw := "json/decoder.py:353:raw_decode\tobj, end = |self.scan_once(s, idx)|"
		if what == "Expecting value" {
			raw = "json/decoder.py:355:raw_decode\traise JSONDecodeError(\"Expecting value\", s, err.value) from None"
		}
		in.jsonErr(e, name, raw, "json/decoder.py:337:decode\tobj, end = |self.raw_decode(s, idx=_w(s, 0).end())|")
	}
	if len(c.A) == 0 {
		in.Raise("TypeError", "%s() missing 1 required positional argument: 'obj'", name)
	}
	o := jsonOut{in: in, item: ", ", key: ": ", sort: truth(c.K["sort_keys"]), wide: c.K["ensure_ascii"] == false}
	switch v := c.K["indent"].(type) {
	case int64:
		o.indent, o.item = strings.Repeat(" ", int(max(0, min(v, 64)))), ","
		o.lines = true
	case string:
		o.indent, o.item, o.lines = v, ",", true
	}
	if s, ok := c.K["separators"].(Tuple); ok && len(s) == 2 {
		o.item, o.key = in.Str(s[0]), in.Str(s[1])
	}
	o.write(c.A[0], "\n")
	if name == "dump" {
		if f, ok := append(c.A, nil, nil)[1].(*File); ok {
			f.write(in, o.b.String())
		}
		return nil
	}
	return in.big(o.b.String())
}

func place(s string, at int) string {
	at = max(0, min(at, len(s)))
	line := strings.Count(s[:at], "\n") + 1
	return "line " + pyInt(line) + " column " + pyInt(at-strings.LastIndexByte(s[:at], '\n')) + " (char " + pyInt(at) + ")"
}

func (in *Interp) fromJSON(d *json.Decoder, depth int) (any, error) {
	if in.step(1); depth > 200 {
		in.Raise("RecursionError", "maximum recursion depth exceeded while decoding a JSON object from a unicode string")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := t.(type) {
	case json.Delim:
		if t == '[' {
			l := &List{}
			for d.More() {
				v, err := in.fromJSON(d, depth+1)
				if err != nil {
					return nil, err
				}
				in.charge(24)
				l.L = append(l.L, v)
			}
			_, err = d.Token()
			return l, err
		}
		m := &Dict{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			v, err := in.fromJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
			in.put(m, k, v)
		}
		_, err = d.Token()
		return m, err
	case json.Number:
		if n, ok := new(big.Int).SetString(t.String(), 10); ok {
			return norm(n), nil
		}
		return t.Float64()
	}
	return t, nil
}

type jsonOut struct {
	in                *Interp
	b                 strings.Builder
	indent, item, key string
	lines, sort, wide bool
}

func (o *jsonOut) write(v any, nl string) {
	in := o.in
	in.deeper()
	defer in.up()
	if in.charge(16); o.b.Len() > maxText {
		in.Raise("MemoryError", "")
	}
	list := func(open, end string, n int, each func(i int)) {
		o.b.WriteString(open)
		for i := range n {
			if i > 0 {
				o.b.WriteString(o.item)
			}
			if o.lines {
				o.b.WriteString(nl + o.indent)
			}
			each(i)
		}
		if o.lines && n > 0 {
			o.b.WriteString(nl)
		}
		o.b.WriteString(end)
	}
	switch v := v.(type) {
	case nil:
		o.b.WriteString("null")
	case bool:
		o.b.WriteString(strconv.FormatBool(v))
	case string:
		o.str(v)
	case *List:
		list("[", "]", len(v.L), func(i int) { o.write(v.L[i], nl+o.indent) })
	case Tuple:
		list("[", "]", len(v), func(i int) { o.write(v[i], nl+o.indent) })
	case *Dict:
		k := v.keys()
		if o.sort {
			k = in.sort(k, &Call{In: in})
		}
		list("{", "}", len(k), func(i int) {
			switch x := k[i].(type) {
			case string:
				o.str(x)
			case nil, bool:
				o.b.WriteString(`"`)
				o.write(x, "")
				o.b.WriteString(`"`)
			case int64, float64:
				o.str(in.Str(x))
			default:
				in.Raise("TypeError", "keys must be str, int, float, bool or None, not %s", typeName(x))
			}
			o.b.WriteString(o.key)
			x, _ := in.get(v, k[i])
			o.write(x, nl+o.indent)
		})
	case int64, *big.Int:
		o.b.WriteString(in.Str(v))
	case float64:
		s := floatRepr(v)
		o.b.WriteString(or(map[string]string{"inf": "Infinity", "-inf": "-Infinity", "nan": "NaN"}[s], s))
	default:
		in.Raise("TypeError", "Object of type %s is not JSON serializable", typeName(v))
	}
}

func (o *jsonOut) str(s string) {
	o.b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			o.b.WriteString(`\` + string(r))
		case strings.ContainsRune("\n\r\t\b\f", r):
			o.b.WriteString(map[rune]string{'\n': `\n`, '\r': `\r`, '\t': `\t`, '\b': `\b`, '\f': `\f`}[r])
		case r < ' ' || r > 0x7e && !o.wide:
			h := func(r rune) { o.b.WriteString(`\u` + strconv.FormatInt(int64(r)+0x10000, 16)[1:]) }
			if r > 0xffff {
				h(0xd800 + (r-0x10000)>>10)
				h(0xdc00 + (r-0x10000)&0x3ff)
			} else {
				h(r)
			}
		default:
			o.b.WriteRune(r)
		}
	}
	o.b.WriteByte('"')
}

func (in *Interp) base64(name string, c *Call) any {
	c.Need(name, 1, 3)
	s := c.Text(0)
	in.charge(2 * len(s))
	_, isText := c.A[0].(string)
	if isText && (strings.Contains(name, "encode") || strings.HasPrefix(name, "b2a") || name == "hexlify" || name == "crc32") {
		in.Raise("TypeError", "a bytes-like object is required, not 'str'")
	}
	enc := base64.StdEncoding
	if strings.HasPrefix(name, "urlsafe") {
		enc = base64.URLEncoding
	}
	switch name {
	case "crc32":
		return int64(crc32.ChecksumIEEE([]byte(s)))
	case "hexlify", "b2a_hex":
		return Bytes(hex.EncodeToString([]byte(s)))
	case "b16encode":
		return Bytes(strings.ToUpper(hex.EncodeToString([]byte(s))))
	case "unhexlify", "a2b_hex", "b16decode":
		b, err := hex.DecodeString(s)
		if err != nil {
			in.Raise("binascii.Error", "%s", map[bool]string{true: "Odd-length string", false: "Non-hexadecimal digit found"}[len(s)%2 == 1])
		}
		return Bytes(b)
	case "b64encode", "standard_b64encode", "urlsafe_b64encode":
		return Bytes(enc.EncodeToString([]byte(s)))
	case "b2a_base64":
		return Bytes(enc.EncodeToString([]byte(s)) + "\n")
	case "encodebytes":
		var b strings.Builder
		for ; s != ""; s = s[min(57, len(s)):] {
			b.WriteString(enc.EncodeToString([]byte(s[:min(57, len(s))])) + "\n")
		}
		return Bytes(b.String())
	}
	var t []byte
	for i := range len(s) { // what does not belong is left out
		if ch := s[i]; digit(ch) || ch|0x20 >= 'a' && ch|0x20 <= 'z' || ch == '=' || strings.IndexByte(map[bool]string{true: "-_", false: "+/"}[enc == base64.URLEncoding], ch) >= 0 {
			t = append(t, ch)
		}
	}
	n := len(bytes.TrimRight(t, "="))
	if n%4 == 1 {
		in.Raise("binascii.Error", "Invalid base64-encoded string: number of data characters (%d) cannot be 1 more than a multiple of 4", n)
	}
	if n%4 > 0 && len(t)-n < 4-n%4 {
		in.Raise("binascii.Error", "Incorrect padding")
	}
	b, _ := enc.WithPadding(base64.NoPadding).DecodeString(string(t[:n]))
	return Bytes(b)
}

func (in *Interp) hash(name string, c *Call) any {
	if name == "new" {
		name = c.Text(0)
		c = &Call{in, c.A[1:], c.K}
	}
	mk := map[string]func() hash.Hash{"md5": md5.New, "sha1": sha1.New, "sha224": sha256.New224, "sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New}[name]
	if mk == nil {
		in.Raise("ValueError", "unsupported hash type %s", name)
	}
	h := mk()
	add := func(c *Call) any {
		if len(c.A) > 0 {
			b, ok := c.A[0].(Bytes)
			if !ok {
				in.Raise("TypeError", "Strings must be encoded before hashing")
			}
			in.charge(len(b) / 4)
			_, _ = h.Write([]byte(b))
		}
		return nil
	}
	add(c)
	o := &Obj{&Class{Name: "HASH", mod: "_hashlib", attrs: map[string]any{}}, map[string]any{"name": name, "digest_size": int64(h.Size()), "block_size": int64(h.BlockSize())}}
	o.Attrs["update"] = &Native{"update", add}
	o.Attrs["digest"] = &Native{"digest", func(*Call) any { return Bytes(h.Sum(nil)) }}
	o.Attrs["hexdigest"] = &Native{"hexdigest", func(*Call) any { return hex.EncodeToString(h.Sum(nil)) }}
	return o
}

func (in *Interp) rand(name string, c *Call) any {
	if in.random == nil || name == "seed" {
		seed := uint64(in.Now().UnixNano())
		if name == "seed" && len(c.A) > 0 {
			seed = crcOf(in.Repr(c.A[0]))
		}
		in.random = rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // Python's random
	}
	r := in.random
	pick := func(n int64) int64 {
		if n <= 0 {
			in.Raise("ValueError", "empty range for %s()", name)
		}
		return r.Int64N(n)
	}
	switch name {
	case "random":
		return r.Float64()
	case "uniform":
		a, _ := toFloat(append(c.A, nil, nil)[0])
		b, _ := toFloat(append(c.A, nil, nil)[1])
		return a + (b-a)*r.Float64()
	case "randint":
		c.Need("randint", 2, 2)
		return c.Int(0, 0) + pick(c.Int(1, 0)-c.Int(0, 0)+1)
	case "randrange", "randbelow":
		if len(c.A) == 1 {
			return pick(c.Int(0, 0))
		}
		return c.Int(0, 0) + pick(c.Int(1, 0)-c.Int(0, 0))
	case "getrandbits":
		n := c.Int(0, 0)
		if n < 0 || n > 1<<16 {
			in.Raise("ValueError", "number of bits must be non-negative")
		}
		b := make([]byte, (n+7)/8)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return norm(new(big.Int).Rsh(new(big.Int).SetBytes(b), uint(len(b)*8)-uint(n)))
	case "token_hex", "token_bytes":
		b := make([]byte, max(0, min(c.Int(0, 32), 1<<16)))
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		if name == "token_hex" {
			return hex.EncodeToString(b)
		}
		return Bytes(b)
	case "choice", "choices", "sample", "shuffle":
		if len(c.A) == 0 {
			in.Raise("TypeError", "Random.%s() missing 1 required positional argument: 'seq'", name)
		}
		if name == "shuffle" {
			if l, ok := c.A[0].(*List); ok {
				r.Shuffle(len(l.L), func(i, j int) { l.L[i], l.L[j] = l.L[j], l.L[i] })
			}
			return nil
		}
		l := in.all(c.A[0])
		if len(l) == 0 {
			in.Raise("IndexError", "Cannot choose from an empty sequence")
		}
		if name == "choice" {
			return l[r.IntN(len(l))]
		}
		k, _ := c.Arg(map[string]int{"sample": 1, "choices": 9}[name], "k")
		n, ok := toInt(k)
		if !ok {
			n = 1
		}
		if n > 100_000 || name == "sample" && n > int64(len(l)) {
			in.Raise("ValueError", "Sample larger than population or is negative")
		}
		p := r.Perm(len(l))
		o := &List{}
		for i := range int(max(0, n)) {
			if name == "sample" {
				o.L = append(o.L, l[p[i]])
			} else {
				o.L = append(o.L, l[r.IntN(len(l))])
			}
		}
		return o
	}
	return nil
}

func crcOf(s string) uint64 { return uint64(crc32.ChecksumIEEE([]byte(s))) }

func (in *Interp) structs(name string, c *Call) any {
	f := c.Text(0)
	var o binary.ByteOrder = binary.LittleEndian
	native := true
	if f != "" && strings.IndexByte("<>!=@", f[0]) >= 0 {
		if native = f[0] == '@'; f[0] == '>' || f[0] == '!' {
			o = binary.BigEndian
		}
		f = f[1:]
	}
	sizes := map[byte]int{'x': 1, 'c': 1, 'b': 1, 'B': 1, '?': 1, 'h': 2, 'H': 2, 'i': 4, 'I': 4, 'l': 4, 'L': 4, 'q': 8, 'Q': 8, 'f': 4, 'd': 8, 's': 1}
	if native {
		sizes['l'], sizes['L'] = 8, 8
	}
	var out []byte
	var got Tuple
	in1 := []byte("")
	if name == "unpack" {
		in1 = []byte(c.Text(1))
	}
	args := c.A[1:]
	total := 0
	for i := 0; i < len(f); i++ {
		n, given := 0, false
		for ; i < len(f) && digit(f[i]); i++ {
			n, given = min(n*10+int(f[i]-'0'), 1<<20), true
		}
		if !given {
			n = 1
		}
		if i >= len(f) || sizes[f[i]] == 0 {
			if i < len(f) && f[i] == ' ' {
				continue
			}
			in.Raise("struct.error", "bad char in struct format")
		}
		k, w := f[i], sizes[f[i]]
		if native {
			for total%w != 0 {
				total++
				out = append(out, 0)
			}
		}
		if k == 's' {
			w, n = n, 1
		}
		for ; n > 0; n-- {
			at := total
			if total += w; total > maxText {
				in.Raise("MemoryError", "")
			}
			switch name {
			case "pack":
				b := make([]byte, 8+w)
				if k != 'x' {
					if len(args) == 0 {
						in.Raise("struct.error", "pack expected more items for packing (got %d)", len(c.A)-1)
					}
					v := args[0]
					args = args[1:]
					switch k {
					case 's', 'c':
						s, ok := v.(Bytes)
						if !ok {
							in.Raise("struct.error", "argument for '%c' must be a bytes object", k)
						}
						copy(b[:w], s)
					case 'f', 'd':
						x, _ := toFloat(v)
						if k == 'f' {
							o.PutUint32(b, math.Float32bits(float32(x)))
						} else {
							o.PutUint64(b, math.Float64bits(x))
						}
					default:
						x, ok := toBig(v)
						if !ok {
							in.Raise("struct.error", "required argument is not an integer")
						}
						signed := k >= 'a'
						if signed && x.BitLen() > w*8-1 && (x.Sign() >= 0 || x.TrailingZeroBits() != uint(w*8-1) || x.BitLen() != w*8) || !signed && (x.Sign() < 0 || x.BitLen() > w*8) {
							in.Raise("struct.error", "'%c' format requires a number in range", k)
						}
						u := new(big.Int).And(x, new(big.Int).SetUint64(math.MaxUint64)).Uint64()
						switch w {
						case 1:
							b[0] = byte(u)
						case 2:
							o.PutUint16(b, uint16(u))
						case 4:
							o.PutUint32(b, uint32(u))
						default:
							o.PutUint64(b, u)
						}
					}
				}
				out = append(out, b[:w]...)
			case "unpack":
				if at+w > len(in1) {
					in.Raise("struct.error", "unpack requires a buffer of %d bytes", total)
				}
				b := in1[at : at+w]
				var v any
				switch k {
				case 'x':
					continue
				case 's', 'c':
					v = Bytes(b)
				case 'f':
					v = float64(math.Float32frombits(o.Uint32(b)))
				case 'd':
					v = math.Float64frombits(o.Uint64(b))
				case '?':
					v = b[0] != 0
				default:
					var u uint64
					switch w {
					case 1:
						u = uint64(b[0])
					case 2:
						u = uint64(o.Uint16(b))
					case 4:
						u = uint64(o.Uint32(b))
					default:
						u = o.Uint64(b)
					}
					if k >= 'a' {
						v = int64(u<<(64-8*w)) >> (64 - 8*w)
					} else {
						v = norm(new(big.Int).SetUint64(u))
					}
				}
				in.charge(16)
				got = append(got, v)
			}
		}
	}
	switch name {
	case "calcsize":
		return int64(total)
	case "unpack":
		if len(in1) != total {
			in.Raise("struct.error", "unpack requires a buffer of %d bytes", total)
		}
		return got
	}
	if len(args) > 0 {
		in.Raise("struct.error", "pack expected %d items for packing (got %d)", len(c.A)-1-len(args), len(c.A)-1)
	}
	return Bytes(in.big(string(out)))
}

func (in *Interp) itertools(name string, c *Call) any {
	first := append(c.A, nil)[0]
	iter := func(next func() (any, bool)) any { return &Iter{name: "itertools." + name, next: next} }
	switch name {
	case "chain":
		var l []any
		for _, a := range c.A {
			l = append(l, in.all(a)...)
		}
		return &Iter{name: "itertools.chain", l: l}
	case "count":
		at, by := c.Int(0, 0), c.Int(1, 1)
		return iter(func() (any, bool) { in.step(1); at += by; return at - by, true })
	case "repeat":
		n := c.Int(1, math.MaxInt64)
		return iter(func() (any, bool) { in.step(1); n--; return first, n >= 0 })
	case "cycle":
		l := in.all(first)
		i := -1
		return iter(func() (any, bool) {
			if in.step(1); len(l) == 0 {
				return nil, false
			}
			i++
			return l[i%len(l)], true
		})
	case "islice":
		next := in.iter(first)
		from, to, by := int64(0), c.Int(1, math.MaxInt64), c.Int(3, 1)
		if len(c.A) > 2 {
			from, to = c.Int(1, 0), c.Int(2, math.MaxInt64)
		}
		i := int64(-1)
		return iter(func() (any, bool) {
			for {
				if i++; i >= to {
					return nil, false
				}
				in.step(1)
				v, ok := next()
				if !ok || i >= from && (i-from)%max(by, 1) == 0 {
					return v, ok
				}
			}
		})
	case "product", "permutations", "combinations":
		var pools [][]any
		k := 0
		if name == "product" {
			for r := max(1, func() int64 { n, _ := toInt(c.K["repeat"]); return n }()); r > 0; r-- {
				for _, a := range c.A {
					pools = append(pools, in.all(a))
				}
				if len(pools) > 64 {
					in.Stop()
				}
			}
			k = len(pools)
		} else {
			p := in.all(first)
			k = int(max(0, min(c.Int(1, int64(len(p))), int64(len(p)+1))))
			for range k {
				pools = append(pools, p)
			}
			if k > len(p) {
				return &Iter{name: "itertools." + name}
			}
		}
		at := make([]int, k)
		fresh := true
		valid := func() bool {
			for i := range at {
				for j := range i {
					if name == "permutations" && at[i] == at[j] || name == "combinations" && at[i] <= at[j] {
						return false
					}
				}
			}
			return true
		}
		return iter(func() (any, bool) {
			for {
				in.step(1)
				if !fresh {
					i := k - 1
					for ; i >= 0; i-- {
						if at[i]++; at[i] < len(pools[i]) {
							break
						}
						at[i] = 0
					}
					if i < 0 {
						return nil, false
					}
				}
				fresh = false
				if name != "product" && !valid() {
					continue
				}
				t := make(Tuple, k)
				for i := range t {
					if len(pools[i]) == 0 {
						return nil, false
					}
					t[i] = pools[i][at[i]]
				}
				in.charge(16 * k)
				return t, true
			}
		})
	case "accumulate":
		var t any
		next, started := in.iter(first), false
		return iter(func() (any, bool) {
			v, ok := next()
			switch {
			case !ok:
				return nil, false
			case !started:
				t, started = v, true
			case len(c.A) > 1:
				t = in.Call(c.A[1], []any{t, v}, nil)
			default:
				t = in.binary("+", t, v)
			}
			return t, true
		})
	}
	in.Stop()
	return nil
}

func (in *Interp) functools(name string, c *Call) any {
	first := append(c.A, nil)[0]
	switch name {
	case "reduce":
		c.Need("reduce", 2, 3)
		next := in.iter(c.A[1])
		var t any
		if len(c.A) > 2 {
			t = c.A[2]
		} else if first, ok := next(); ok {
			t = first
		} else {
			in.Raise("TypeError", "reduce() of empty iterable with no initial value")
		}
		for v, ok := next(); ok; v, ok = next() {
			in.step(1)
			t = in.Call(first, []any{t, v}, nil)
		}
		return t
	case "partial":
		return &Native{"partial", func(d *Call) any {
			kw := map[string]any{}
			for _, m := range []map[string]any{c.K, d.K} {
				for k, v := range m {
					kw[k] = v
				}
			}
			return in.Call(first, slices.Concat(c.A[1:], d.A), kw)
		}}
	}
	if _, ok := first.(*Func); ok && name != "wraps" {
		return first
	}
	return &Native{name, func(d *Call) any { return append(d.A, nil)[0] }}
}

// zen is PEP 20, which is in the public domain.
const zen = `The Zen of Python, by Tim Peters

Beautiful is better than ugly.
Explicit is better than implicit.
Simple is better than complex.
Complex is better than complicated.
Flat is better than nested.
Sparse is better than dense.
Readability counts.
Special cases aren't special enough to break the rules.
Although practicality beats purity.
Errors should never pass silently.
Unless explicitly silenced.
In the face of ambiguity, refuse the temptation to guess.
There should be one-- and preferably only one --obvious way to do it.
Although that way may not be obvious at first unless you're Dutch.
Now is better than never.
Although never is often better than *right* now.
If the implementation is hard to explain, it's a bad idea.
If the implementation is easy to explain, it may be a good idea.
Namespaces are one honking great idea -- let's do more of those!
`

func (in *Interp) urls(name string, c *Call) any {
	if name == "urlencode" {
		s := ""
		var pairs []any
		if d, ok := append(c.A, nil)[0].(*Dict); ok {
			pairs = in.all(in.getattrCall(d, "items"))
		} else {
			pairs = in.all(append(c.A, nil)[0])
		}
		for _, p := range pairs {
			kv := in.all(p)
			if len(kv) != 2 {
				in.Raise("TypeError", "not a valid non-string sequence or mapping object")
			}
			if s != "" {
				s += "&"
			}
			s = in.big(s + url.QueryEscape(in.Str(kv[0])) + "=" + url.QueryEscape(in.Str(kv[1])))
		}
		return s
	}
	s := c.Text(0)
	switch name {
	case "quote":
		return strings.NewReplacer("+", "%20", "%2F", "/", "%7E", "~").Replace(url.QueryEscape(s))
	case "quote_plus":
		return url.QueryEscape(s)
	case "unquote", "unquote_plus":
		if name == "unquote" {
			s = strings.ReplaceAll(s, "+", "%2B")
		}
		if t, err := url.QueryUnescape(s); err == nil {
			return t
		}
		return s
	case "urljoin":
		u, err := url.Parse(s)
		if err == nil {
			u, err = u.Parse(c.Text(1))
		}
		if err != nil {
			in.Raise("ValueError", "Invalid URL")
		}
		return u.String()
	}
	u, err := url.Parse(s)
	if err != nil {
		in.Raise("ValueError", "Invalid URL")
	}
	host := u.Host
	if u.User != nil {
		host = u.User.String() + "@" + host
	}
	path := u.Path
	if u.Opaque != "" {
		path = u.Opaque
	}
	t := Tuple{u.Scheme, host, path, "", u.RawQuery, u.Fragment}
	return &Named{"ParseResult", []string{"scheme", "netloc", "path", "params", "query", "fragment"}, t}
}

func (in *Interp) getattrCall(o any, name string) any { return in.Call(in.getattr(o, name), nil, nil) }

// zlib unpacks what programs carry packed, in whichever of the three ways.
func (in *Interp) zlib(name string, c *Call) any {
	if name == "crc32" {
		return in.base64(name, c)
	}
	s := c.Text(0)
	in.charge(len(s))
	if name == "compress" {
		var b bytes.Buffer
		w := zlib.NewWriter(&b)
		_, _ = io.WriteString(w, s)
		_ = w.Close()
		return Bytes(b.String())
	}
	var r io.Reader
	var err error
	switch {
	case strings.HasPrefix(s, "BZh"):
		r = bzip2.NewReader(strings.NewReader(s))
	case strings.HasPrefix(s, "\x1f\x8b"):
		r, err = gzip.NewReader(strings.NewReader(s))
	case c.Int(1, 15) < 0:
		r = flate.NewReader(strings.NewReader(s))
	default:
		r, err = zlib.NewReader(strings.NewReader(s))
	}
	if err != nil {
		in.Raise("zlib.error", "Error -3 while decompressing data: incorrect header check")
	}
	b, err := io.ReadAll(io.LimitReader(r, maxText))
	if err != nil {
		in.Raise("zlib.error", "Error -5 while decompressing data: incomplete or truncated stream")
	}
	in.charge(len(b))
	return Bytes(b)
}

func (in *Interp) collections(name string, c *Call) any {
	switch name {
	case "deque":
		if len(c.A) == 0 {
			return &List{}
		}
		return &List{slices.Clone(in.all(c.A[0]))}
	case "defaultdict":
		d := &Dict{name: name}
		if len(c.A) > 0 {
			d.Miss = c.A[0]
		}
		return d
	case "Counter":
		d := &Dict{name: name}
		if len(c.A) > 0 {
			for _, x := range in.all(c.A[0]) {
				n, _ := in.get(d, x)
				k, _ := toInt(n)
				in.put(d, x, k+1)
			}
		}
		return d
	}
	d := in.call("dict", c).(*Dict)
	d.name = name
	return d
}

func (in *Interp) copy(v any, deep bool) any {
	in.deeper()
	defer in.up()
	in.charge(32)
	part := func(x any) any {
		if deep {
			return in.copy(x, true)
		}
		return x
	}
	switch v := v.(type) {
	case *List:
		r := &List{make([]any, len(v.L))}
		in.charge(16 * len(v.L))
		for i, x := range v.L {
			r.L[i] = part(x)
		}
		return r
	case *Dict:
		r := &Dict{Miss: v.Miss, name: v.name}
		v.each(func(k, x any) { in.put(r, k, part(x)) })
		return r
	case *Set:
		return in.binary("|", v, &Set{})
	case *Obj:
		r := &Obj{v.Cls, map[string]any{}}
		for k, x := range v.Attrs {
			r.Attrs[k] = part(x)
		}
		return r
	}
	return v
}

// pattern compiles a regular expression. Go's are close to Python's, and do not run away.
func (in *Interp) pattern(v any, flags int64) *regexp.Regexp {
	s, ok := v.(string)
	if b, is := v.(Bytes); is {
		s, ok = string(b), true
	}
	if !ok {
		in.Raise("TypeError", "first argument must be string or compiled pattern")
	}
	if strings.Contains(s, "(?=") || strings.Contains(s, "(?!") || strings.Contains(s, "(?<") && !strings.Contains(s, "(?P<") {
		in.Stop()
	}
	pre := ""
	for _, f := range []struct {
		bit int64
		s   string
	}{{2, "i"}, {8, "m"}, {16, "s"}} {
		if flags&f.bit != 0 {
			pre += f.s
		}
	}
	if pre != "" {
		pre = "(?" + pre + ")"
	}
	in.charge(len(s) * 32)
	re, err := regexp.Compile(pre + strings.ReplaceAll(s, `\Z`, `\z`))
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "missing closing )"):
			in.Raise("re.error", "missing ), unterminated subpattern at position %d", max(0, strings.LastIndexByte(s, '(')))
		case strings.Contains(msg, "missing closing ]"):
			in.Raise("re.error", "unterminated character set at position %d", max(0, strings.LastIndexByte(s, '[')))
		case strings.Contains(msg, "missing argument to repetition"):
			in.Raise("re.error", "nothing to repeat at position 0")
		case strings.Contains(msg, "unexpected )"):
			in.Raise("re.error", "unbalanced parenthesis at position %d", max(0, strings.IndexByte(s, ')')))
		}
		in.Stop()
	}
	return re
}

func (in *Interp) re(name string, c *Call) any {
	c.Need(name, 1, 5)
	if name == "escape" {
		var b strings.Builder
		for _, r := range c.Text(0) {
			if strings.ContainsRune("()[]{}?*+-|^$\\.&~# \t\n\r\v\f", r) {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	at := map[string]int{"compile": 1, "sub": 4, "split": 3}[name]
	if at == 0 {
		at = 2
	}
	fl, _ := c.Arg(at, "flags")
	flags, _ := toInt(fl)
	if o, ok := c.A[0].(*Obj); ok && o.Cls.Name == "Pattern" {
		return in.Call(o.Attrs[name], c.A[1:], c.K)
	}
	re := in.pattern(c.A[0], flags)
	if name != "compile" {
		return in.reCall(re, name, &Call{in, c.A[1:], c.K})
	}
	cls := &Class{Name: "Pattern", mod: "re", attrs: map[string]any{}}
	o := &Obj{cls, map[string]any{"pattern": c.A[0], "flags": flags | 32}}
	cls.attrs["__repr__"] = &Native{"__repr__", func(*Call) any { return "re.compile(" + in.Repr(c.A[0]) + ")" }}
	for _, n := range strings.Fields("match search fullmatch findall finditer sub split") {
		o.Attrs[n] = &Native{n, func(d *Call) any { return in.reCall(re, n, d) }}
	}
	return o
}

func (in *Interp) reCall(re *regexp.Regexp, name string, c *Call) any {
	k := 0
	var by any
	if name == "sub" {
		c.Need("sub", 2, 4)
		by, k = c.A[0], 1
	}
	if k >= len(c.A) {
		in.Raise("TypeError", "%s() missing 1 required positional argument: 'string'", name)
	}
	mk := func(s string) any { return s }
	switch v := c.A[k].(type) {
	case string:
	case Bytes:
		mk = func(s string) any { return Bytes(s) }
	default:
		in.Raise("TypeError", "expected string or bytes-like object, got '%s'", typeName(v))
	}
	s := c.Text(k)
	in.charge(len(s))
	match := func(m []int) any {
		group := func(i int) any {
			if i < 0 || 2*i >= len(m) {
				in.Raise("IndexError", "no such group")
			}
			if m[2*i] < 0 {
				return nil
			}
			return mk(s[m[2*i]:m[2*i+1]])
		}
		num := func(v any) int {
			if t, ok := v.(string); ok {
				return re.SubexpIndex(t)
			}
			n, _ := toInt(v)
			return int(n)
		}
		cls := &Class{Name: "Match", mod: "re", attrs: map[string]any{}}
		o := &Obj{cls, map[string]any{"string": c.A[k]}}
		cls.attrs["__repr__"] = &Native{"__repr__", func(*Call) any {
			return "<re.Match object; span=(" + pyInt(utf8.RuneCountInString(s[:m[0]])) + ", " + pyInt(utf8.RuneCountInString(s[:m[1]])) + "), match=" + in.Repr(group(0)) + ">"
		}}
		cls.attrs["__getitem__"] = &Native{"__getitem__", func(d *Call) any { return group(num(append(d.A, nil)[0])) }}
		o.Attrs["group"] = &Native{"group", func(d *Call) any {
			if len(d.A) == 0 {
				return group(0)
			}
			var t Tuple
			for _, a := range d.A {
				t = append(t, group(num(a)))
			}
			if len(t) == 1 {
				return t[0]
			}
			return t
		}}
		o.Attrs["groups"] = &Native{"groups", func(*Call) any {
			t := Tuple{}
			for i := 1; 2*i < len(m); i++ {
				t = append(t, group(i))
			}
			return t
		}}
		o.Attrs["groupdict"] = &Native{"groupdict", func(*Call) any {
			d := &Dict{}
			for i, n := range re.SubexpNames() {
				if n != "" {
					in.put(d, n, group(i))
				}
			}
			return d
		}}
		for i, n := range []string{"start", "end"} {
			o.Attrs[n] = &Native{n, func(d *Call) any {
				return int64(utf8.RuneCountInString(s[:max(0, m[2*min(int(d.Int(0, 0)), len(m)/2-1)+i])]))
			}}
		}
		o.Attrs["span"] = &Native{"span", func(*Call) any {
			return Tuple{int64(utf8.RuneCountInString(s[:m[0]])), int64(utf8.RuneCountInString(s[:m[1]]))}
		}}
		return o
	}
	switch name {
	case "search", "match", "fullmatch":
		if name != "search" {
			re = in.pattern("^(?:"+re.String()+")"+map[bool]string{true: `\z`}[name == "fullmatch"], 0)
		}
		if m := re.FindStringSubmatchIndex(s); m != nil {
			return match(m)
		}
		return nil
	case "findall", "finditer":
		l := &List{}
		for _, m := range re.FindAllStringSubmatchIndex(s, 100_000) {
			in.charge(64)
			if name == "finditer" {
				l.L = append(l.L, match(m))
				continue
			}
			t := Tuple{}
			for i := 1; 2*i < len(m); i++ {
				t = append(t, mk(s[max(0, m[2*i]):max(0, m[2*i+1])]))
			}
			switch len(t) {
			case 0:
				l.L = append(l.L, mk(s[m[0]:m[1]]))
			case 1:
				l.L = append(l.L, t[0])
			default:
				l.L = append(l.L, t)
			}
		}
		if name == "finditer" {
			return &Iter{name: "callable_iterator", l: l.L}
		}
		return l
	case "split":
		l := &List{}
		at := 0
		n, _ := c.Arg(1, "maxsplit")
		most, _ := toInt(n)
		for i, m := range re.FindAllStringSubmatchIndex(s, 100_000) {
			if most > 0 && int64(i) >= most {
				break
			}
			l.L = append(l.L, mk(s[at:m[0]]))
			for i := 1; 2*i < len(m); i++ {
				l.L = append(l.L, mk(s[max(0, m[2*i]):max(0, m[2*i+1])]))
			}
			at = m[1]
		}
		l.L = append(l.L, mk(s[at:]))
		return l
	case "sub":
		n, _ := c.Arg(2, "count")
		most, _ := toInt(n)
		if most <= 0 {
			most = -1
		}
		var b strings.Builder
		at := 0
		for _, m := range re.FindAllStringSubmatchIndex(s, int(most)) {
			b.WriteString(s[at:m[0]])
			at = m[1]
			switch t := by.(type) {
			case string, Bytes:
				x, _ := t.(string)
				if y, ok := t.(Bytes); ok {
					x = string(y)
				}
				for i := 0; i < len(x); i++ {
					if x[i] != '\\' || i+1 >= len(x) {
						b.WriteByte(x[i])
						continue
					}
					i++
					var g int
					switch {
					case digit(x[i]):
						g = int(x[i] - '0')
					case x[i] == 'g' && strings.IndexByte(x[i:], '>') > 0:
						e := i + strings.IndexByte(x[i:], '>')
						if v, err := strconv.Atoi(x[min(i+2, e):e]); err == nil {
							g = v
						} else {
							g = re.SubexpIndex(x[min(i+2, e):e])
						}
						i = e
					default:
						b.WriteString(unescape(`\`+x[i:i+1], false, 1, 0))
						continue
					}
					if g < 0 || 2*g >= len(m) {
						in.Raise("re.error", "invalid group reference %d at position %d", g, i)
					}
					b.WriteString(s[max(0, m[2*g]):max(0, m[2*g+1])])
				}
			default:
				b.WriteString(in.Str(in.Call(by, []any{match(m)}, nil)))
			}
			if in.charge(16); b.Len() > maxText {
				in.Raise("MemoryError", "")
			}
		}
		b.WriteString(s[at:])
		return mk(in.big(b.String()))
	}
	return nil
}

var timeFields = strings.Fields("tm_year tm_mon tm_mday tm_hour tm_min tm_sec tm_wday tm_yday tm_isdst")

func (in *Interp) time(name string, c *Call) any {
	now := in.Now()
	at := func(i int) time.Time { // the moment an argument is, or now
		if len(c.A) <= i || c.A[i] == nil {
			return now.UTC()
		}
		if n, ok := c.A[i].(*Named); ok && len(n.Tuple) >= 6 {
			f := &Call{in, n.Tuple, nil}
			return time.Date(int(f.Int(0, 0)), time.Month(f.Int(1, 0)), int(f.Int(2, 0)), int(f.Int(3, 0)), int(f.Int(4, 0)), int(f.Int(5, 0)), 0, time.UTC)
		}
		f, ok := toFloat(c.A[i])
		if !ok {
			in.Raise("TypeError", "'%s' object cannot be interpreted as an integer", typeName(c.A[i]))
		}
		return time.Unix(int64(f), 0).UTC()
	}
	switch name {
	case "time":
		return float64(now.UnixNano()/100) / 1e7
	case "time_ns":
		return now.UnixNano()
	case "perf_counter", "monotonic", "process_time":
		return float64(now.UnixNano()%1e15) / 1e9
	case "ctime":
		return at(0).Format("Mon Jan _2 15:04:05 2006")
	case "asctime":
		return at(1).Format("Mon Jan _2 15:04:05 2006")
	case "strftime":
		return cfmt.Time(c.Text(0), at(1))
	case "gmtime", "localtime":
		t := at(0)
		return &Named{"time.struct_time", timeFields, Tuple{int64(t.Year()), int64(t.Month()), int64(t.Day()), int64(t.Hour()), int64(t.Minute()), int64(t.Second()), int64((t.Weekday() + 6) % 7), int64(t.YearDay()), int64(0)}}
	case "sleep":
		f, ok := toFloat(append(c.A, nil)[0])
		if !ok {
			in.Raise("TypeError", "'%s' object cannot be interpreted as an integer", typeName(append(c.A, nil)[0]))
		}
		if f < 0 {
			in.Raise("ValueError", "sleep length must be non-negative")
		}
		if !in.Sleep(time.Duration(min(f, 1e9) * float64(time.Second))) {
			in.Cancelled()
		}
	}
	return nil
}

// datetime is a moment, as far as printing it goes.
func (in *Interp) datetime(t time.Time) any {
	text := func(sep string) string {
		s := t.Format("2006-01-02" + sep + "15:04:05.000000")
		return strings.TrimSuffix(s, ".000000")
	}
	cls := &Class{Name: "datetime", mod: "datetime", attrs: map[string]any{}}
	cls.attrs["__str__"] = &Native{"__str__", func(*Call) any { return text(" ") }}
	cls.attrs["__format__"] = &Native{"__format__", func(c *Call) any { return cfmt.Time(c.Text(0), t) }}
	cls.attrs["__repr__"] = &Native{"__repr__", func(*Call) any {
		s := "datetime.datetime("
		for i, n := range []int{t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond() / 1000} {
			if i > 0 {
				s += ", "
			}
			s += pyInt(n)
		}
		return s + ")"
	}}
	o := &Obj{cls, map[string]any{}}
	for k, n := range map[string]int{"year": t.Year(), "month": int(t.Month()), "day": t.Day(), "hour": t.Hour(), "minute": t.Minute(), "second": t.Second(), "microsecond": t.Nanosecond() / 1000} {
		o.Attrs[k] = int64(n)
	}
	o.Attrs["isoformat"] = &Native{"isoformat", func(*Call) any { return text("T") }}
	o.Attrs["strftime"] = &Native{"strftime", func(c *Call) any { return cfmt.Time(c.Text(0), t) }}
	o.Attrs["timestamp"] = &Native{"timestamp", func(*Call) any { return float64(t.UnixMicro()) / 1e6 }}
	return o
}

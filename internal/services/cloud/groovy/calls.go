package groovy

import (
	"bytes"
	"crypto/md5"  //nolint:gosec // what scripts ask for
	"crypto/sha1" //nolint:gosec // the same
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"math"
	"math/big"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// className is Java's name for the class of v.
func className(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return "java.lang.String"
	case bool:
		return "java.lang.Boolean"
	case int32:
		return "java.lang.Integer"
	case int64:
		return "java.lang.Long"
	case float64:
		return "java.lang.Double"
	case dec:
		return "java.math.BigDecimal"
	case *big.Int:
		return "java.math.BigInteger"
	case *List:
		return "java.util.ArrayList"
	case *Map:
		return "java.util.LinkedHashMap"
	case rng:
		return "groovy.lang.IntRange"
	case []byte:
		return "[B"
	case *file:
		return "java.io.File"
	case *buffer:
		return "java.lang.StringBuilder"
	case *process:
		return "java.lang.ProcessImpl"
	case *builder:
		return "java.lang.ProcessBuilder"
	case *stream:
		return "java.lang.ProcessImpl$ProcessPipeInputStream"
	case *closure:
		return "Script1$_run_closure1"
	case *socket:
		return "java.net.Socket"
	case *pattern:
		return "java.util.regex.Pattern"
	case *matcher:
		return "java.util.regex.Matcher"
	case *Thrown:
		return x.Class
	case *Obj:
		return x.Class
	case class:
		return "java.lang.Class"
	}
	return "java.lang.Object"
}

// plain writes a value that needs nothing else to be written.
func plain(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case bool, int32, int64:
		return fmt.Sprint(x)
	case float64:
		return javaFloat(x)
	case dec:
		if x.scale < 0 { // 1E+3
			u := new(big.Rat).Quo(x.r, new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(-x.scale)), nil))).FloatString(0)
			sign, u := u[:len(u)-len(strings.TrimPrefix(u, "-"))], strings.TrimPrefix(u, "-")
			e := "E+" + strconv.Itoa(len(u)-1-x.scale)
			if len(u) > 1 {
				u = u[:1] + "." + u[1:]
			}
			return sign + u + e
		}
		return x.r.FloatString(x.scale)
	case *big.Int:
		return x.String()
	case []byte:
		return "[B@6d06d69c"
	case *file:
		return x.path
	case *buffer:
		return string(x.b)
	case *stream:
		return "java.lang.ProcessImpl$ProcessPipeInputStream@1b28cdfa"
	case *Thrown:
		return x.String()
	case *Obj:
		return x.Str
	case class:
		if strings.Contains(string(x), ".") {
			return "class " + string(x)
		}
		return "class java.lang." + string(x)
	case *process:
		return fmt.Sprintf("Process[pid=%d, exitValue=%d]", x.pid, x.status)
	case *pattern:
		return x.re.String()
	case *matcher:
		m := ""
		if x.at >= 0 && x.at < len(x.m) {
			m = x.m[x.at][0]
		}
		return fmt.Sprintf("java.util.regex.Matcher[pattern=%s region=0,%d lastmatch=%s]", x.re, len(x.s), m)
	}
	return className(v) + "@4e50df2e"
}

func javaFloat(f float64) string {
	switch a := math.Abs(f); {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 0):
		return strings.Replace(fmt.Sprint(f), "Inf", "Infinity", 1)[map[bool]int{true: 1}[f > 0]:]
	case a != 0 && (a >= 1e7 || a < 1e-3):
		s := strconv.FormatFloat(f, 'E', -1, 64)
		m, e, _ := strings.Cut(s, "E")
		if !strings.Contains(m, ".") {
			m += ".0"
		}
		n, _ := strconv.Atoi(e)
		return m + "E" + strconv.Itoa(n)
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

func (r *run) str(v any) string {
	var b strings.Builder
	r.format(&b, v, 0)
	r.hold(b.Len())
	return b.String()
}

func (r *run) format(b *strings.Builder, v any, deep int) {
	r.step(1)
	if deep > 40 {
		r.throw("java.lang.StackOverflowError", "")
	}
	if b.Len() > maxRoom {
		r.hold(b.Len())
	}
	switch x := v.(type) {
	case *List:
		b.WriteByte('[')
		for i, y := range x.L {
			if i > 0 {
				b.WriteString(", ")
			}
			r.format(b, y, deep+1)
		}
		b.WriteByte(']')
	case rng:
		r.format(b, &List{L: r.all(x)}, deep)
	case *Map:
		if len(x.keys) == 0 {
			b.WriteString("[:]")
			return
		}
		b.WriteByte('[')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteString(", ")
			}
			r.format(b, x.k[k], deep+1)
			b.WriteByte(':')
			r.format(b, x.m[k], deep+1)
		}
		b.WriteByte(']')
	default:
		s := plain(v)
		if r.touch(len(s)); r.room+b.Len()+len(s) > maxRoom {
			r.hold(b.Len() + len(s))
		}
		b.WriteString(s)
	}
}

// bytes are what a file, a stream or a text holds.
func (r *run) bytes(v any) []byte {
	switch x := v.(type) {
	case []byte:
		return x
	case *stream:
		if x.shut {
			r.throw("java.io.IOException", "Stream closed")
		}
		b := x.b
		x.b = nil
		return b
	case *file:
		b, err := r.h.Read(r.clean(x.path))
		if err != nil {
			r.ioError(x.path, err)
		}
		r.hold(len(b))
		return b
	case *buffer:
		r.hold(len(x.b))
		return slices.Clone(x.b)
	}
	s := r.str(v)
	r.hold(len(s))
	return []byte(s)
}

func (r *run) clean(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func (r *run) ioError(name string, err error) {
	why := "No such file or directory"
	switch {
	case errors.Is(err, fs.ErrPermission):
		why = "Permission denied"
	case !errors.Is(err, fs.ErrNotExist):
		why = "Is a directory"
	}
	r.throw("java.io.FileNotFoundException", name+" ("+why+")")
}

func (r *run) write(name string, b []byte, add bool) {
	if err := r.h.Write(r.clean(name), b, add); err != nil {
		r.ioError(name, err)
	}
}

func (r *run) missing(o any, name string, args []any) {
	if o == nil {
		r.throw("java.lang.NullPointerException", "Cannot invoke method "+name+"() on null object")
	}
	var kinds, vals []string
	for _, a := range args {
		kinds = append(kinds, className(a))
		v := r.str(a)
		r.hold(len(v))
		vals = append(vals, v)
	}
	r.throw("groovy.lang.MissingMethodException", "No signature of method: "+className(o)+"."+name+"() is applicable for argument types: ("+strings.Join(kinds, ", ")+") values: ["+strings.Join(vals, ", ")+"]")
}

// global1 calls a name without an object before it.
func (r *run) global1(name string, args []any, s *scope) any {
	if e := s.find(name); e != nil {
		return r.invoke(e.vars[name], args...)
	}
	switch name {
	case "println", "print", "printf":
		return r.call(class("System.out"), name, args)
	case "sleep":
		return r.call(class("Thread"), "sleep", args)
	case "getClass":
		return class("Script1")
	case "evaluate":
		if len(args) == 1 {
			if len(r.str(args[0])) > maxSource {
				panic(giveUp{"size"})
			}
			return r.exec(parse(r.str(args[0]), 1), r.global)
		}
	case "sh", "bat", "node", "pipeline", "stage", "echo", "steps":
		panic(giveUp{name}) // a pipeline's
	}
	r.missing(&Obj{Class: "Script1"}, name, args)
	return nil
}

func (r *run) argv(args []any) (out []string) {
	for _, a := range args {
		if l, ok := a.(*List); ok {
			out = append(out, r.argv(l.L)...)
		} else {
			out = append(out, r.str(a))
		}
	}
	return out
}

// words is strings.Fields.
func (r *run) words(s string) (l []string) {
	for w := range strings.FieldsSeq(s) {
		r.hold(32)
		l = append(l, w)
	}
	return l
}

func (r *run) start(argv []string, dir string, merge bool) *process {
	if len(argv) == 0 || argv[0] == "" {
		r.throw("java.lang.IllegalArgumentException", "Empty command")
	}
	r.step(200)
	out, bad, st := r.h.Run(argv, dir)
	r.hold(len(out) + len(bad))
	if st == 127 && strings.Contains(bad, "not found") && !strings.Contains(argv[0], " ") && len(argv) > 0 && !strings.HasSuffix(argv[0], "sh") || st == 127 && strings.Contains(bad, "No such file") && out == "" && !strings.HasSuffix(argv[0], "sh") {
		at := ""
		if dir != "" {
			at = " (in directory \"" + dir + "\")"
		}
		r.throw("java.io.IOException", "Cannot run program \""+argv[0]+"\""+at+": error=2, No such file or directory")
	}
	r.pid += 7
	p := &process{out: out, err: bad, status: st, pid: r.pid, argv: argv}
	if merge {
		p.out, p.err = out+bad, ""
	}
	return p
}

func (r *run) arg(args []any, i int) any {
	if 0 <= i && i < len(args) {
		return args[i]
	}
	return nil
}

func (r *run) create(n *node, args []any) any {
	a := r.arg(args, 0)
	switch n.s {
	case "File":
		if len(args) == 2 {
			return &file{path.Join(r.str(a), r.str(args[1]))}
		}
		return &file{r.str(a)}
	case "String":
		if len(args) == 0 {
			return ""
		}
		if l, ok := a.(*List); ok {
			r.hold(len(l.L))
			b := make([]byte, 0, len(l.L))
			for _, x := range l.L {
				b = append(b, byte(r.whole(x)))
			}
			return string(b)
		}
		return string(r.bytes(a))
	case "StringBuilder", "StringBuffer", "StringWriter", "ByteArrayOutputStream":
		b := &buffer{}
		if s, ok := a.(string); ok {
			r.hold(len(s))
			b.b = []byte(s)
		}
		return b
	case "ProcessBuilder":
		return &builder{argv: r.argv(args)}
	case "Socket":
		if len(args) < 2 {
			return &socket{}
		}
		return r.dial(r.str(a), r.whole(args[1]))
	case "InetSocketAddress":
		return &Obj{Class: "java.net.InetSocketAddress", Str: r.str(a), Props: map[string]any{"host": a, "port": r.arg(args, 1)}}
	case "URL", "URI":
		return &Obj{Class: "java.net." + n.s, Str: r.str(a)}
	case "Date":
		return &Obj{Class: "java.util.Date", Str: r.h.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006"), Props: map[string]any{"time": r.h.Now().UnixMilli()}}
	case "ArrayList", "LinkedList", "HashSet", "LinkedHashSet", "Vector":
		l := r.all(a)
		r.hold(16 * len(l))
		return &List{L: slices.Clone(l)}
	case "HashMap", "LinkedHashMap", "TreeMap", "Properties", "Hashtable":
		return NewMap()
	case "BufferedReader", "InputStreamReader", "BufferedInputStream", "DataInputStream", "Scanner", "BufferedWriter", "PrintWriter", "OutputStreamWriter", "PrintStream", "BufferedOutputStream", "DataOutputStream":
		switch x := a.(type) {
		case *stream, *buffer:
			return x
		case string:
			r.hold(len(x))
			return &stream{b: []byte(x)}
		case *file:
			if strings.Contains(n.s, "Writer") || strings.Contains(n.s, "Output") {
				return r.sink(x.path, false)
			}
			return &stream{b: r.bytes(x)}
		}
	case "FileInputStream", "FileReader":
		if s, ok := a.(string); ok {
			a = &file{s}
		}
		return &stream{b: r.bytes(a)}
	case "FileOutputStream", "FileWriter":
		return r.sink(r.str(a), truth(r.arg(args, 1)))
	case "ByteArrayInputStream", "StringReader":
		return &stream{b: r.bytes(a)}
	case "Integer", "Long", "BigInteger", "BigDecimal", "Double":
		if b, ok := r.arg(args, 1).([]byte); ok { // new BigInteger(1, digest)
			return new(big.Int).SetBytes(b[:min(len(b), 1024)])
		}
		return r.convert(a, n.s, true)
	case "Thread":
		return &Obj{Class: "java.lang.Thread", Str: "Thread[Thread-7,5,main]", Call: func(name string, _ []any) (any, bool) {
			if name == "start" || name == "run" {
				r.invoke(a)
			}
			return nil, true
		}}
	case "Object":
		return &Obj{Class: "java.lang.Object", Str: "java.lang.Object@5e2de80c"}
	case "GroovyShell":
		return &Obj{Class: "groovy.lang.GroovyShell", Str: "groovy.lang.GroovyShell@2f7a2457", Call: func(name string, args []any) (any, bool) {
			if name != "evaluate" || len(args) == 0 {
				return nil, false
			}
			src := string(r.bytes(args[0]))
			if len(src) > maxSource {
				panic(giveUp{"size"})
			}
			return r.exec(parse(src, 1), &scope{vars: map[string]any{}}), true
		}}
	}
	if strings.HasSuffix(n.s, "Exception") || strings.HasSuffix(n.s, "Error") {
		pkg := "java.lang."
		if n.s == "IOException" || n.s == "FileNotFoundException" {
			pkg = "java.io."
		}
		msg := ""
		if a != nil {
			msg = r.str(a)
		}
		return &Thrown{pkg + n.s, msg, n.line}
	}
	if r.h.Class != nil {
		if v, ok := r.h.Class(n.s, "new", args); ok {
			return v
		}
	}
	panic(giveUp{"new " + n.s})
}

func (r *run) sink(name string, add bool) *stream {
	if !add {
		r.write(name, nil, false)
	}
	return &stream{sink: true, file: name}
}

func (r *run) dial(host string, port int64) any {
	if why := r.h.Dial(host, port); why != "" {
		name := "java.net.ConnectException"
		switch {
		case strings.Contains(why, "not known"):
			name, why = "java.net.UnknownHostException", host
		case strings.Contains(why, "route"):
			name = "java.net.NoRouteToHostException"
			why += " (Host unreachable)"
		default:
			why += " (" + why + ")"
		}
		r.throw(name, why)
	}
	return &socket{host}
}

func (r *run) convert(v any, to string, strict bool) any {
	switch to {
	case "String", "CharSequence", "GString":
		if v == nil {
			return nil
		}
		return r.str(v)
	case "int", "Integer", "short", "Short", "byte", "Byte":
		if s, ok := v.(string); ok && !strict && utf8.RuneCountInString(s) == 1 {
			c, _ := utf8.DecodeRuneInString(s)
			return c
		}
		n := int32(r.whole(v))
		if to == "byte" || to == "Byte" {
			n = int32(int8(n))
		}
		return n
	case "long", "Long":
		return r.whole(v)
	case "float", "double", "Double", "Float":
		if s, ok := v.(string); ok {
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				r.throw("java.lang.NumberFormatException", "For input string: \""+s+"\"")
			}
			return f
		}
		return floatOf(v)
	case "BigInteger":
		if s, ok := v.(string); ok && len(s) < 1200 {
			if z, ok := new(big.Int).SetString(s, 10); ok {
				return z
			}
			r.throw("java.lang.NumberFormatException", "For input string: \""+s+"\"")
		}
		return new(big.Int).Set(ratOf(v).Num())
	case "BigDecimal":
		if s, ok := v.(string); ok {
			x, n := number(s)
			if n == len(s) && n > 0 {
				v = x
			}
		}
		if d, ok := v.(dec); ok {
			return d
		}
		return dec{ratOf(v), 0}
	case "boolean", "Boolean":
		return truth(v)
	case "char", "Character":
		if n, ok := v.(int32); ok {
			return string(n)
		}
	case "byte[]":
		if l, ok := v.(*List); ok {
			r.hold(len(l.L))
			b := make([]byte, len(l.L))
			for i, x := range l.L {
				b[i] = byte(r.whole(x))
			}
			return b
		}
	case "List", "ArrayList", "Set", "String[]", "[]", "Collection":
		if v == nil {
			return nil
		}
		l := r.all(v)
		r.hold(16 * len(l))
		return &List{L: slices.Clone(l)}
	}
	return v
}

func (r *run) isA(v any, name string) bool {
	switch v.(type) {
	case nil:
		return false
	case string:
		return name == "String" || name == "CharSequence" || name == "Object"
	case *List:
		return name == "List" || name == "Collection" || name == "ArrayList" || name == "Iterable" || name == "Object"
	case *Map:
		return name == "Map" || name == "LinkedHashMap" || name == "Object"
	}
	full := className(v)
	return name == "Object" || strings.HasSuffix(full, "."+name) || name == "Number" && rank(v) > 0
}

// getters are the names that a property has as a method, where it is not "get" with the name.
var getters = map[string]string{"in": "getInputStream", "err": "getErrorStream", "out": "getOutputStream", "class": "getClass", "directory": "isDirectory", "file": "isFile", "empty": "isEmpty", "alive": "isAlive"}

func (r *run) get(o any, name string) any {
	if name == "" {
		panic(giveUp{"a property without a name"})
	}
	switch x := o.(type) {
	case nil:
		r.throw("java.lang.NullPointerException", "Cannot get property '"+name+"' on null object")
	case *Map:
		v, _ := x.get(name)
		return v
	case *List:
		if name == "length" {
			return int32(len(x.L))
		}
		l := r.list(len(x.L))
		for _, y := range x.L { // which may be lists too, and in them the same ones again
			l.L = append(l.L, r.get(y, name))
		}
		return l
	case []byte:
		if name == "length" {
			return int32(len(x))
		}
	case *Obj:
		if v, ok := x.Props[name]; ok {
			return v
		}
		if name == "class" {
			return class(x.Class)
		}
	case class:
		return r.static(x, name, nil, true)
	case *Thrown:
		if name == "message" && x.Msg == "" {
			return nil
		}
	case *closure:
		panic(giveUp{name})
	}
	m, ok := getters[name]
	if _, isObj := o.(*Obj); !ok || isObj {
		m = "get" + strings.ToUpper(name[:1]) + name[1:]
	}
	defer func() {
		if e := recover(); e != nil {
			if t, ok := e.(*Thrown); ok && strings.HasPrefix(t.Msg, "No signature of method: "+className(o)+"."+m+"() ") {
				r.throw("groovy.lang.MissingPropertyException", "No such property: "+name+" for class: "+className(o))
			}
			panic(e)
		}
	}()
	return r.call(o, m, nil)
}

func (r *run) say(s string) any {
	r.hold(len(s))
	if r.h.Out(s) != nil {
		panic(stopped{})
	}
	return nil
}

func (r *run) call(o any, name string, args []any) any {
	r.step(1)
	a := r.arg(args, 0)
	switch name { // what everything has
	case "toString":
		if o != nil && len(args) == 0 {
			if s, ok := o.(*stream); ok {
				return plain(s)
			}
			return r.str(o)
		}
		if o == nil {
			return "null"
		}
	case "getClass":
		if o != nil {
			return class(className(o))
		}
	case "equals":
		return r.same(o, a)
	case "hashCode":
		var h int32
		for _, c := range r.str(o) {
			h = 31*h + c
		}
		return h
	case "with", "tap":
		if c, ok := a.(*closure); ok {
			v := r.invoke(c, o)
			if name == "tap" {
				return o
			}
			return v
		}
	case "print", "println":
		if _, ok := o.(*stream); !ok && o != nil {
			if c, ok := o.(class); !ok || !strings.HasPrefix(string(c), "System.") && !strings.HasPrefix(string(c), "java.lang.System.") {
				break
			}
			s := ""
			if len(args) > 0 {
				if b, ok := a.([]byte); ok { // Groovy writes an array as a list
					a = &List{L: r.all(b)}
				}
				s = r.str(a)
			}
			if name == "println" {
				s += "\n"
			}
			if strings.HasSuffix(string(o.(class)), ".err") {
				return nil // goes to the server's own log
			}
			return r.say(s)
		}
	}
	switch x := o.(type) {
	case nil:
		r.throw("java.lang.NullPointerException", "Cannot invoke method "+name+"() on null object")
	case class:
		return r.static(x, name, args, false)
	case string:
		return r.ofText(x, name, args)
	case int32, int64, float64, dec, *big.Int:
		return r.ofNumber(o, name, args)
	case *List:
		return r.ofList(x, name, args)
	case rng, *matcher:
		if m, ok := o.(*matcher); ok {
			switch name {
			case "find":
				m.at++
				return m.at < len(m.m)
			case "matches":
				return len(m.m) > 0 && m.m[0][0] == m.s
			case "group":
				i := 0
				if a != nil {
					i = int(r.whole(a))
				}
				if m.at < len(m.m) && len(m.m) > 0 && i >= 0 && i < len(m.m[max(m.at, 0)]) {
					return m.m[max(m.at, 0)][i]
				}
				r.throw("java.lang.IllegalStateException", "No match found")
			case "getCount":
				return int32(len(m.m))
			}
		}
		if v := r.ofList(&List{L: r.all(o)}, name, args); name != "each" && name != "eachWithIndex" {
			return v
		}
		return o
	case *Map:
		return r.ofMap(x, name, args)
	case []byte:
		switch name {
		case "encodeBase64":
			r.hold(4*len(x)/3 + 4)
			return base64.StdEncoding.EncodeToString(x)
		case "encodeHex":
			r.hold(2 * len(x))
			return hex.EncodeToString(x)
		case "size":
			return int32(len(x))
		}
		return r.ofList(&List{L: r.all(x)}, name, args)
	case *file:
		return r.ofFile(x, name, args)
	case *buffer:
		switch name {
		case "append", "leftShift", "write":
			if n, ok := a.(int32); ok && name == "write" {
				x.b = append(x.b, byte(n))
				return nil
			}
			b := r.bytes(a)
			r.hold(len(b))
			x.b = append(x.b, b...)
			return x
		case "length", "size":
			return int32(len(x.b))
		case "toByteArray":
			r.hold(len(x.b))
			return slices.Clone(x.b)
		case "setLength":
			x.b = x.b[:max(0, min(len(x.b), int(r.whole(a))))]
			return nil
		case "close", "flush":
			return nil
		case "getBuffer":
			return x
		}
		r.hold(len(x.b))
		return r.ofText(string(x.b), name, args)
	case *stream:
		return r.ofStream(x, name, args)
	case *process:
		return r.ofProcess(x, name, args)
	case *builder:
		switch name {
		case "start":
			return r.start(x.argv, x.dir, x.merge)
		case "command":
			x.argv = r.argv(args)
		case "redirectErrorStream":
			x.merge = truth(a)
		case "directory":
			x.dir = r.str(a)
		case "inheritIO", "redirectOutput", "redirectInput", "redirectError":
		case "environment":
			return NewMap()
		default:
			r.missing(o, name, args)
		}
		return x
	case *closure:
		if name == "call" || name == "doCall" || name == "run" {
			return r.invoke(x, args...)
		}
	case *socket:
		switch name {
		case "isClosed":
			return false
		case "connect":
			if to, ok := a.(*Obj); ok {
				return r.dial(r.str(to.Props["host"]), r.whole(to.Props["port"]))
			}
		case "getInputStream":
			return &stream{}
		case "getOutputStream":
			return &stream{sink: true}
		case "close", "setSoTimeout":
			return nil
		}
	case *Thrown:
		switch name {
		case "getMessage", "getLocalizedMessage":
			return x.Msg
		case "printStackTrace", "getStackTrace":
			return nil
		}
	case *pattern:
		if name == "matcher" {
			return r.binary("=~", a, x)
		}
	case bool:
	case *Obj:
		return r.ofObj(x, name, args)
	}
	if o == nil {
		r.missing(o, name, args)
	}
	panic(giveUp{className(o) + "." + name})
}

func (r *run) ofObj(x *Obj, name string, args []any) any {
	if x.Call != nil {
		if v, ok := x.Call(name, args); ok {
			return v
		}
	}
	if (strings.HasPrefix(name, "get") || strings.HasPrefix(name, "is")) && len(args) == 0 {
		n := strings.TrimPrefix(strings.TrimPrefix(name, "get"), "is")
		if n != "" {
			if v, ok := x.Props[strings.ToLower(n[:1])+n[1:]]; ok {
				return v
			}
			if v, ok := x.Props[n]; ok {
				return v
			}
		}
	}
	switch x.Class {
	case "java.net.URL", "java.net.URI":
		switch name {
		case "getText", "openStream", "getContent", "getInputStream":
			s, ok := r.h.Fetch(x.Str)
			if !ok {
				host := x.Str
				if u, err := url.Parse(x.Str); err == nil {
					host = u.Hostname()
				}
				r.throw("java.net.ConnectException", "Connection timed out (Connection timed out) "+host)
			}
			if name != "getText" {
				r.hold(len(s))
				return &stream{b: []byte(s)}
			}
			return s
		case "openConnection", "toURL", "toURI":
			return x
		case "setRequestMethod", "setRequestProperty", "setConnectTimeout", "setReadTimeout", "setDoOutput", "connect", "disconnect":
			return nil
		case "withInputStream", "eachLine":
			return r.call(r.call(x, "openStream", nil), name, args)
		}
	case "Script1":
		if f, ok := r.global.vars[name]; ok {
			return r.invoke(f, args...)
		}
	}
	panic(giveUp{x.Class + "." + name})
}

func (r *run) ofNumber(o any, name string, args []any) any {
	a := r.arg(args, 0)
	switch name {
	case "times", "upto":
		from, to := int64(0), int64(0)
		if name == "times" {
			to = r.whole(o)
		} else {
			from, to = r.whole(o), r.whole(a)+1
			a = r.arg(args, 1)
		}
		for i := from; i < to; i++ {
			r.invoke(a, int32(i))
		}
		return nil
	case "plus", "minus", "multiply", "div", "mod", "power":
		return r.math(map[string]string{"plus": "+", "minus": "-", "multiply": "*", "div": "/", "mod": "%", "power": "**"}[name], o, a)
	case "intValue", "toInteger", "intdiv":
		if name == "intdiv" {
			if r.whole(a) == 0 {
				r.throw("java.lang.ArithmeticException", "/ by zero")
			}
			return int32(r.whole(o) / r.whole(a))
		}
		return int32(r.whole(o))
	case "longValue", "toLong":
		return r.whole(o)
	case "doubleValue", "toDouble":
		return floatOf(o)
	case "toString":
		if n := r.whole(a); n >= 2 && n <= 36 && rank(o) <= 3 {
			return ratOf(o).Num().Text(int(n))
		}
	case "abs":
		if r.compare(o, int32(0)) < 0 {
			return r.math("*", o, int32(-1))
		}
		return o
	case "pow":
		return r.math("**", o, a)
	case "compareTo":
		return int32(r.compare(o, a))
	}
	r.missing(o, name, args)
	return nil
}

func (r *run) textOf(l iter.Seq[string]) *List {
	out := &List{}
	for s := range l {
		r.hold(40)
		out.L = append(out.L, s)
	}
	return out
}

// between is s from one character to another, if it has that many.
func between(s string, from, to int64) (string, bool) {
	n, a, b := int64(0), -1, -1
	for i := range s {
		if n == from {
			a = i
		}
		if n == to {
			b = i
		}
		n++
	}
	if n == from {
		a = len(s)
	}
	if n == to {
		b = len(s)
	}
	if a < 0 || b < a {
		return "", false
	}
	return s[a:b], true
}

// maxMatches is how many places of a text may be replaced.
const maxMatches = 100_000

// replaced puts what w gives in the place of the matches of re, of at most n of them.
func (r *run) replaced(re *regexp.Regexp, s string, n int, w func(b []byte, m []int) []byte) string {
	r.search(re, s)
	most := r.ask(re, s, maxMatches)
	l := re.FindAllStringSubmatchIndex(s, min(n, most))
	if len(l) == most {
		r.hold(maxRoom + 1)
	}
	var b []byte
	at, one := 0, []byte(nil)
	for _, m := range l {
		one = w(one[:0], m)
		r.hold(m[0] - at + len(one))
		b = append(append(b, s[at:m[0]]...), one...)
		at = m[1]
	}
	r.hold(len(s) - at)
	return string(append(b, s[at:]...))
}

func (r *run) ofText(s, name string, args []any) any {
	a := r.arg(args, 0)
	t := ""
	if a != nil {
		if _, ok := a.(*closure); !ok {
			t = r.str(a)
		}
	}
	r.touch(len(s))
	hold := func(v string) any { r.hold(len(v)); return v }
	switch name {
	case "execute":
		dir := ""
		if d := r.arg(args, 1); d != nil {
			dir = r.str(d)
		}
		return r.start(r.words(s), dir, false)
	case "length", "size":
		return int32(utf8.RuneCountInString(s))
	case "trim", "strip":
		return strings.TrimSpace(s)
	case "toUpperCase":
		return hold(strings.ToUpper(s))
	case "toLowerCase":
		return hold(strings.ToLower(s))
	case "capitalize":
		if s != "" {
			return hold(strings.ToUpper(s[:1]) + s[1:])
		}
		return s
	case "reverse":
		r.hold(len(s))
		b := make([]byte, 0, len(s))
		for t := s; t != ""; {
			c, n := utf8.DecodeLastRuneInString(t)
			b, t = utf8.AppendRune(b, c), t[:len(t)-n]
		}
		return string(b)
	case "contains":
		return strings.Contains(s, t)
	case "startsWith":
		return strings.HasPrefix(s, t)
	case "endsWith":
		return strings.HasSuffix(s, t)
	case "equalsIgnoreCase":
		return strings.EqualFold(s, t)
	case "isEmpty":
		return s == ""
	case "isInteger", "isNumber":
		_, err := strconv.ParseInt(s, 10, 64)
		return err == nil
	case "indexOf":
		return int32(strings.Index(s, t))
	case "lastIndexOf":
		return int32(strings.LastIndex(s, t))
	case "concat", "plus":
		return hold(s + t)
	case "leftShift":
		return &buffer{b: []byte(hold(s + t).(string))}
	case "multiply":
		return r.binary("*", s, a)
	case "minus":
		return r.binary("-", s, a)
	case "charAt", "getAt":
		return r.index(s, a)
	case "substring", "subSequence":
		n := int64(utf8.RuneCountInString(s))
		from, to := r.whole(a), n
		if len(args) > 1 {
			to = r.whole(args[1])
		}
		c, ok := between(s, from, to)
		if !ok {
			r.throw("java.lang.StringIndexOutOfBoundsException", fmt.Sprintf("begin %d, end %d, length %d", from, to, n))
		}
		return c
	case "replace":
		w := r.str(r.arg(args, 1))
		r.hold(budget.Replaced(s, t, w, -1))
		return strings.ReplaceAll(s, t, w)
	case "replaceAll", "replaceFirst":
		re := r.regexp(t)
		if c, ok := r.arg(args, 1).(*closure); ok {
			return r.replaced(re, s, maxMatches+1, func(b []byte, m []int) []byte { return append(b, r.str(r.invoke(c, s[m[0]:m[1]]))...) })
		}
		w := groupRef.ReplaceAllString(r.str(r.arg(args, 1)), "$${$1}")
		n := maxMatches + 1
		if name == "replaceFirst" {
			n = 1
		}
		refs := strings.Count(w, "$")
		return r.replaced(re, s, n, func(b []byte, m []int) []byte {
			if r.room+refs*(m[1]-m[0]) > maxRoom {
				r.hold(maxRoom + 1)
			}
			return re.ExpandString(b, w, s, m)
		})
	case "matches":
		return r.binary("==~", s, a)
	case "split":
		if a == nil {
			return r.textOf(strings.FieldsSeq(s))
		}
		re := r.regexp(t)
		r.search(re, s)
		l := re.Split(s, r.ask(re, s, 1<<16))
		for len(l) > 1 && l[len(l)-1] == "" {
			l = l[:len(l)-1]
		}
		return r.textOf(slices.Values(l))
	case "tokenize":
		if t == "" {
			t = " \t\n\r\f"
		}
		return r.textOf(strings.FieldsFuncSeq(s, func(c rune) bool { return strings.ContainsRune(t, c) }))
	case "readLines", "lines":
		return &List{L: r.linesOf(s)}
	case "eachLine", "splitEachLine":
		for _, l := range r.linesOf(s) {
			r.invoke(r.arg(args, len(args)-1), l)
		}
		return nil
	case "getBytes", "bytes":
		r.hold(len(s))
		return []byte(s)
	case "toCharArray", "chars", "toList":
		return &List{L: r.all(s)}
	case "encodeBase64":
		r.hold(4*len(s)/3 + 4)
		return base64.StdEncoding.EncodeToString([]byte(s))
	case "decodeBase64":
		r.hold(len(s))
		b, _ := base64.StdEncoding.DecodeString(s)
		return b
	case "decodeHex":
		r.hold(len(s))
		b, _ := hex.DecodeString(s)
		return b
	case "bytesHex", "encodeHex":
		r.hold(2 * len(s))
		return hex.EncodeToString([]byte(s))
	case "toInteger":
		return int32(r.whole(s))
	case "toLong":
		return r.whole(s)
	case "toDouble", "toFloat":
		return r.convert(s, "double", true)
	case "toBigInteger":
		return r.convert(s, "BigInteger", true)
	case "toURL", "toURI":
		return &Obj{Class: "java.net.URL", Str: s}
	case "padLeft", "padRight", "center":
		n := r.whole(a) - int64(utf8.RuneCountInString(s))
		with := " "
		if p := r.arg(args, 1); p != nil {
			with = r.str(p)
		}
		if n <= 0 || with == "" {
			return s
		}
		r.hold(int(min(n, maxRoom+1)) + len(s) + len(with))
		pad := strings.Repeat(with, int(n)/len(with)+1)[:n]
		if name == "padLeft" {
			return pad + s
		}
		return s + pad
	case "stripIndent", "intern", "normalize", "toCharacter", "text":
		return s
	case "compareTo":
		return int32(strings.Compare(s, t))
	case "format", "formatted":
		return r.format1(s, args)
	}
	if name == "each" || name == "collect" || name == "find" || name == "findAll" || name == "any" || name == "every" || name == "eachWithIndex" {
		return r.ofList(&List{L: r.all(s)}, name, args)
	}
	r.missing(s, name, args)
	return nil
}

var groupRef = regexp.MustCompile(`\$(\d)`)

var verbs = regexp.MustCompile(`%(-?\d{0,3}(?:\.\d{1,2})?)([sdxXfcbn%])`)

// format1 is String.format.
func (r *run) format1(f string, args []any) string {
	if len(args) == 1 {
		if l, ok := args[0].(*List); ok {
			args = l.L
		}
	}
	i := 0
	made := func(s string) string { r.hold(len(s)); return s }
	return made(verbs.ReplaceAllStringFunc(f, func(m string) string {
		v := verbs.FindStringSubmatch(m)
		switch v[2] {
		case "n":
			return "\n"
		case "%":
			return "%"
		}
		if i >= len(args) {
			r.throw("java.util.MissingFormatArgumentException", "Format specifier '"+m+"'")
		}
		x := args[i]
		i++
		switch v[2] {
		case "d":
			return made(fmt.Sprintf("%"+v[1]+"d", r.whole(x)))
		case "x", "X":
			n := r.whole(x)
			if _, ok := x.(int32); ok && n < 0 {
				n &= math.MaxUint32
			}
			return made(fmt.Sprintf("%"+v[1]+v[2], n))
		case "f":
			w := v[1]
			if !strings.Contains(w, ".") {
				w += ".6"
			}
			return made(fmt.Sprintf("%"+w+"f", floatOf(x)))
		}
		return made(fmt.Sprintf("%"+strings.Split(v[1], ".")[0]+"s", r.str(x)))
	}))
}

func (r *run) ofList(x *List, name string, args []any) any {
	a := r.arg(args, 0)
	test := func(v any) bool {
		if a == nil {
			return truth(v)
		}
		return truth(r.invoke(a, v))
	}
	switch name {
	case "execute":
		dir := ""
		if d := r.arg(args, 1); d != nil {
			dir = r.str(d)
		}
		return r.start(r.argv(x.L), dir, false)
	case "size", "length", "count":
		if a != nil {
			n := int32(0)
			for _, v := range x.L {
				if _, ok := a.(*closure); ok && test(v) || !ok && r.same(a, v) {
					n++
				}
			}
			return n
		}
		return int32(len(x.L))
	case "isEmpty":
		return len(x.L) == 0
	case "each", "forEach":
		r.touch(16 * len(x.L))
		for _, v := range slices.Clone(x.L) {
			r.invoke(a, v)
		}
		return x
	case "eachWithIndex":
		r.touch(16 * len(x.L))
		for i, v := range slices.Clone(x.L) {
			if c, ok := a.(*closure); ok && len(c.params) == 2 {
				r.invoke(a, v, int32(i))
			}
		}
		return x
	case "collect", "collectMany":
		l := &List{}
		for _, v := range x.L {
			y := []any{r.invoke(a, v)}
			if name == "collectMany" {
				y = r.all(y[0])
			}
			r.hold(32 * len(y))
			l.L = append(l.L, y...)
		}
		return l
	case "findAll", "grep":
		l := &List{}
		for _, v := range x.L {
			if test(v) {
				r.hold(32)
				l.L = append(l.L, v)
			}
		}
		return l
	case "find", "any", "every":
		for _, v := range x.L {
			if ok := test(v); ok != (name == "every") {
				if name == "find" {
					return v
				}
				return ok
			}
		}
		if name == "find" {
			return nil
		}
		return name == "every"
	case "inject":
		v, c := a, r.arg(args, 1)
		for _, y := range x.L {
			v = r.invoke(c, v, y)
		}
		return v
	case "join":
		sep := ""
		if a != nil {
			sep = r.str(a)
		}
		var b strings.Builder
		for i, v := range x.L {
			s := r.str(v)
			if i > 0 {
				s = sep + s
			}
			r.hold(len(s))
			b.WriteString(s)
		}
		return b.String()
	case "add", "leftShift", "push", "addAll":
		if name == "addAll" {
			l := r.all(a)
			r.hold(16 * len(l))
			x.L = append(x.L, l...)
			return true
		}
		r.hold(16)
		x.L = append(x.L, a)
		if name == "leftShift" {
			return x
		}
		return true
	case "contains":
		return slices.ContainsFunc(x.L, func(v any) bool { r.step(1); return r.same(v, a) })
	case "get", "getAt":
		return r.index(x, a)
	case "first", "head", "last", "pop":
		if len(x.L) == 0 {
			r.throw("java.util.NoSuchElementException", "Cannot access "+name+"() element from an empty List")
		}
		if name == "last" {
			return x.L[len(x.L)-1]
		}
		return x.L[0]
	case "tail", "drop", "take":
		n := 1
		if a != nil {
			n = int(max(r.whole(a), 0))
		}
		n = min(n, len(x.L))
		r.hold(16 * len(x.L))
		if name == "take" {
			return &List{L: slices.Clone(x.L[:n])}
		}
		return &List{L: slices.Clone(x.L[n:])}
	case "reverse", "sort", "unique", "toSorted", "toUnique", "toList", "toSet", "asImmutable", "clone", "stream", "toArray", "flatten":
		r.hold(16 * len(x.L))
		l := &List{L: slices.Clone(x.L)}
		switch name {
		case "reverse":
			slices.Reverse(l.L)
		case "sort", "toSorted":
			c, _ := a.(*closure)
			slices.SortStableFunc(l.L, func(p, q any) int {
				r.step(1)
				if c != nil && len(c.params) == 2 {
					return int(r.whole(r.invoke(c, p, q)))
				} else if c != nil {
					return r.compare(r.invoke(c, p), r.invoke(c, q))
				}
				return r.compare(p, q)
			})
			x.L = l.L
		case "unique", "toUnique", "toSet":
			seen := map[string]bool{}
			l.L = slices.DeleteFunc(l.L, func(v any) bool { k := keyOf(v); r.hold(len(k) + 32); was := seen[k]; seen[k] = true; return was })
		case "flatten":
			var out []any
			var flat func(v []any, deep int)
			flat = func(v []any, deep int) {
				for _, y := range v {
					r.step(1)
					r.hold(16)
					if z, ok := y.(*List); ok && deep < 40 {
						flat(z.L, deep+1)
					} else {
						out = append(out, y)
					}
				}
			}
			flat(x.L, 0)
			l.L = out
		}
		return l
	case "sum", "max", "min":
		if len(x.L) == 0 {
			return nil
		}
		v := x.L[0]
		for _, y := range x.L[1:] {
			switch c := r.compare(y, v); {
			case name == "sum":
				v = r.binary("+", v, y)
			case name == "max" && c > 0, name == "min" && c < 0:
				v = y
			}
		}
		return v
	case "clear":
		x.L = nil
		return nil
	case "indexOf":
		return int32(slices.IndexFunc(x.L, func(v any) bool { r.step(1); return r.same(v, a) }))
	case "iterator":
		panic(giveUp{name})
	case "collectEntries":
		m := NewMap()
		for _, v := range x.L {
			if l, ok := r.invoke(a, v).(*List); ok && len(l.L) == 2 {
				r.put1(m, l.L[0], l.L[1])
			}
		}
		return m
	}
	if strings.HasPrefix(name, "get") && len(name) > 3 && len(args) == 0 {
		return r.get(x, strings.ToLower(name[3:4])+name[4:])
	}
	r.missing(x, name, args)
	return nil
}

func (r *run) ofMap(x *Map, name string, args []any) any {
	a := r.arg(args, 0)
	c, _ := a.(*closure)
	two := func(e any) any {
		o := e.(*Obj)
		if len(c.params) == 2 {
			return r.invoke(c, o.Props["key"], o.Props["value"])
		}
		return r.invoke(c, e)
	}
	switch name {
	case "get", "getAt", "getOrDefault":
		if v, ok := x.get(a); ok {
			return v
		}
		return r.arg(args, 1)
	case "put":
		r.hold(64)
		r.put1(x, a, r.arg(args, 1))
		return nil
	case "containsKey":
		_, ok := x.get(a)
		return ok
	case "size":
		return int32(len(x.keys))
	case "isEmpty":
		return len(x.keys) == 0
	case "keySet", "values":
		l := r.list(len(x.keys))
		for _, k := range x.keys {
			if name == "values" {
				l.L = append(l.L, x.m[k])
			} else {
				l.L = append(l.L, x.k[k])
			}
		}
		return l
	case "entrySet":
		return &List{L: r.all(x)}
	case "each", "collect", "findAll", "any", "find", "every":
		if c == nil {
			break
		}
		out, sub := &List{}, NewMap()
		for _, e := range r.all(x) {
			v := two(e)
			switch {
			case name == "collect":
				r.hold(32)
				out.L = append(out.L, v)
			case name == "findAll" && truth(v):
				r.put1(sub, e.(*Obj).Props["key"], e.(*Obj).Props["value"])
			case name == "find" && truth(v):
				return e
			case name == "any" && truth(v):
				return true
			case name == "every" && !truth(v):
				return false
			}
		}
		switch name {
		case "each":
			return x
		case "collect":
			return out
		case "findAll":
			return sub
		case "find":
			return nil
		}
		return name == "every"
	}
	r.missing(x, name, args)
	return nil
}

func (r *run) ofFile(x *file, name string, args []any) any {
	a := r.arg(args, 0)
	st, err := r.h.Stat(r.clean(x.path))
	switch name {
	case "getText", "text", "readLines", "getBytes", "readBytes", "eachLine", "newInputStream", "newReader", "withReader", "withInputStream":
		b := r.bytes(x)
		switch name {
		case "getText", "text":
			return string(b)
		case "getBytes", "readBytes":
			return b
		case "newInputStream", "newReader":
			return &stream{b: b}
		case "withReader", "withInputStream":
			return r.invoke(a, &stream{b: b})
		}
		return r.ofText(string(b), name, args)
	case "exists":
		return err == nil
	case "isFile":
		return err == nil && st.Mode.IsRegular()
	case "isDirectory":
		return err == nil && st.Mode.IsDir()
	case "canRead", "canWrite", "canExecute":
		return err == nil && (name != "canExecute" || st.Mode&0o111 != 0)
	case "length", "size":
		if err != nil {
			return int64(0)
		}
		return st.Size
	case "lastModified":
		if err != nil {
			return int64(0)
		}
		return st.Time.UnixMilli()
	case "getName":
		return path.Base(x.path)
	case "getPath", "getAbsolutePath", "getCanonicalPath":
		if name == "getPath" {
			return x.path
		}
		return r.clean(x.path)
	case "getParent":
		return path.Dir(x.path)
	case "getParentFile":
		return &file{path.Dir(x.path)}
	case "toPath", "getAbsoluteFile", "getCanonicalFile":
		return x
	case "list", "listFiles", "eachFile", "eachDir", "eachFileRecurse":
		l, err := r.h.List(r.clean(x.path))
		if err != nil {
			if strings.HasPrefix(name, "each") {
				r.throw("java.io.FileNotFoundException", x.path)
			}
			return nil
		}
		out := &List{}
		for _, n := range l {
			r.hold(16)
			f := &file{path.Join(x.path, n)}
			switch name {
			case "list":
				out.L = append(out.L, n)
			case "listFiles":
				out.L = append(out.L, f)
			default:
				if d := truth(r.ofFile(f, "isDirectory", nil)); d || name != "eachDir" {
					r.invoke(r.arg(args, len(args)-1), f)
					if d && name == "eachFileRecurse" {
						r.ofFile(f, name, args)
					}
				}
			}
		}
		if strings.HasPrefix(name, "each") {
			return nil
		}
		return out
	case "write", "setText", "append", "leftShift", "setBytes":
		r.write(x.path, r.bytes(a), name == "append" || name == "leftShift")
		if name == "leftShift" {
			return x
		}
		return nil
	case "withWriter", "withOutputStream", "newOutputStream", "newWriter", "withPrintWriter":
		s := r.sink(x.path, false)
		if strings.HasPrefix(name, "with") {
			return r.invoke(a, s)
		}
		return s
	case "createNewFile":
		if err != nil {
			r.write(x.path, nil, false)
		}
		return err != nil
	case "delete", "deleteDir":
		return r.h.Del(r.clean(x.path)) == nil
	case "setExecutable", "setReadable", "setWritable":
		r.h.Run([]string{"chmod", map[string]string{"setExecutable": "+x", "setReadable": "+r", "setWritable": "+w"}[name], r.clean(x.path)}, "")
		return true
	case "mkdir", "mkdirs":
		_, _, code := r.h.Run([]string{"mkdir", "-p", r.clean(x.path)}, "")
		return code == 0 && err != nil
	case "deleteOnExit":
		return nil
	case "plus":
		return x.path + r.str(a)
	}
	r.missing(x, name, args)
	return nil
}

func (r *run) ofStream(x *stream, name string, args []any) any {
	a := r.arg(args, 0)
	if x.sink {
		switch name {
		case "write", "leftShift", "print", "println", "append", "writeBytes":
			var b []byte
			if n, ok := a.(int32); ok && name == "write" {
				b = []byte{byte(n)}
			} else if a != nil {
				b = r.bytes(a)
			}
			if name == "println" {
				b = append(slices.Clone(b), '\n')
			}
			if r.hold(len(b)); x.file != "" {
				r.write(x.file, b, true)
			}
			return x
		case "flush", "close":
			return nil
		}
		r.missing(x, name, args)
	}
	switch name {
	case "getText", "text":
		return string(r.bytes(x))
	case "getBytes", "readAllBytes", "bytes":
		return r.bytes(x)
	case "useDelimiter":
		x.split = r.str(a)
		return x
	case "next":
		if x.split == "\\A" || x.split == "\\Z" {
			return string(r.bytes(x))
		}
		b := bytes.TrimLeftFunc(x.b, unicode.IsSpace)
		if len(b) == 0 {
			r.throw("java.util.NoSuchElementException", "")
		}
		n := bytes.IndexFunc(b, unicode.IsSpace)
		if n < 0 {
			n = len(b)
		}
		r.hold(n)
		x.b = b[n:]
		return string(b[:n])
	case "hasNext", "hasNextLine", "ready":
		return len(x.b) > 0
	case "readLine", "nextLine":
		if len(x.b) == 0 {
			return nil
		}
		l, rest, _ := bytes.Cut(x.b, []byte{'\n'})
		r.hold(len(l))
		x.b = rest
		return strings.TrimSuffix(string(l), "\r")
	case "available":
		return int32(len(x.b))
	case "read":
		if b, ok := a.([]byte); ok {
			n := copy(b, x.b)
			if x.b = x.b[n:]; n == 0 {
				return int32(-1)
			}
			return int32(n)
		}
		if len(x.b) == 0 {
			return int32(-1)
		}
		c := x.b[0]
		x.b = x.b[1:]
		return int32(c)
	case "close":
		return nil
	case "readLines", "eachLine":
		return r.ofText(string(r.bytes(x)), name, args)
	case "withReader", "withInputStream":
		return r.invoke(a, x)
	}
	r.missing(x, name, args)
	return nil
}

func (r *run) ofProcess(x *process, name string, args []any) any {
	switch name {
	case "waitFor":
		if len(args) > 0 {
			return true
		}
		return int32(x.status)
	case "exitValue":
		return int32(x.status)
	case "getText": // which closes both streams
		s := string(r.bytes(&stream{b: []byte(x.out), shut: x.shut}))
		x.shut = true
		return s
	case "getInputStream", "getIn", "inputReader":
		r.hold(len(x.out))
		s := &stream{b: []byte(x.out), shut: x.shut}
		x.out = ""
		return s
	case "getErrorStream", "getErr", "errorReader":
		r.hold(len(x.err))
		s := &stream{b: []byte(x.err), shut: x.shut}
		x.err = ""
		return s
	case "getOutputStream", "getOut":
		return &stream{sink: true}
	case "consumeProcessOutput", "waitForProcessOutput", "consumeProcessOutputStream":
		for i, s := range []string{x.out, x.err} {
			if i < len(args) && args[i] != nil && s != "" {
				if c, ok := args[i].(class); ok && strings.HasPrefix(string(c), "System.") {
					r.call(c, "print", []any{s})
				} else {
					r.call(args[i], "leftShift", []any{s})
				}
			}
		}
		x.out, x.err = "", ""
		return nil
	case "waitForOrKill", "destroy", "destroyForcibly", "closeStreams":
		return nil
	case "isAlive":
		return false
	case "pid", "getPid", "toHandle":
		return int64(x.pid)
	case "pipeTo", "or":
		return r.binary("|", x, r.arg(args, 0))
	}
	r.missing(x, name, args)
	return nil
}

// static calls a method of a class, or reads one of its constants.
func (r *run) static(c class, name string, args []any, field bool) any {
	a := r.arg(args, 0)
	short := string(c)
	short = short[strings.LastIndexByte(short, '.')+1:]
	get := name
	if field && !strings.HasPrefix(name, "get") {
		get = "get" + strings.ToUpper(name[:1]) + name[1:]
	}
	switch short {
	case "Runtime":
		switch get {
		case "getRuntime":
			return c
		case "exec":
			argv := r.argv(args[:min(len(args), 1)])
			if s, ok := a.(string); ok {
				argv = r.words(s)
			}
			dir := ""
			if d := r.arg(args, 2); d != nil {
				dir = r.str(d)
			}
			return r.start(argv, dir, false)
		case "availableProcessors":
			s, _, _ := r.h.Run([]string{"nproc"}, "")
			return int32(r.whole(strings.TrimSpace(s)))
		case "totalMemory", "maxMemory":
			return int64(32178700288)
		case "freeMemory":
			return int64(29617028104)
		}
	case "System":
		switch get {
		case "getOut", "getErr":
			return class("System." + strings.ToLower(get[3:]))
		case "getProperty":
			if v, ok := r.h.Prop(r.str(a)); ok {
				return v
			}
			return r.arg(args, 1)
		case "getProperties":
			m := NewMap()
			for _, k := range strings.Fields("java.version java.vendor java.home os.name os.arch os.version user.name user.home user.dir file.separator java.io.tmpdir") {
				if v, ok := r.h.Prop(k); ok {
					m.Set(k, v)
				}
			}
			return m
		case "getEnv", "getenv":
			if len(args) > 0 {
				if v, ok := r.h.Env[r.str(a)]; ok {
					return v
				}
				return nil
			}
			m := NewMap()
			var ks []string
			for k := range r.h.Env {
				ks = append(ks, k)
			}
			slices.Sort(ks)
			for _, k := range ks {
				m.Set(k, r.h.Env[k])
			}
			return m
		case "currentTimeMillis":
			return r.h.Now().UnixMilli()
		case "nanoTime":
			return r.h.Now().UnixNano()
		case "exit":
			panic(stopped{})
		case "lineSeparator":
			return "\n"
		}
	case "out", "err":
		if name == "printf" && a != nil {
			return r.say(r.format1(r.str(a), args[1:]))
		}
		if name == "flush" || name == "close" {
			return nil
		}
		if name == "append" || name == "leftShift" || name == "write" {
			r.say(r.str(a))
			return c
		}
	case "Thread":
		if name == "sleep" {
			t := time.NewTimer(time.Duration(min(max(r.whole(a), 0), 600_000)) * time.Millisecond)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-r.h.Ctx.Done():
				panic(stopped{})
			}
		}
		if name == "start" {
			return r.invoke(a)
		}
	case "InetAddress":
		name1, _ := r.h.Prop("host.name")
		addr, _ := r.h.Prop("host.address")
		switch name {
		case "getLocalHost", "localHost":
			return &Obj{Class: "java.net.Inet4Address", Str: name1 + "/" + addr, Props: map[string]any{"hostName": name1, "canonicalHostName": name1, "hostAddress": addr, "address": addr}}
		case "getByName":
			s, _, code := r.h.Run([]string{"getent", "ahostsv4", r.str(a)}, "")
			if f := strings.Fields(s); code == 0 && len(f) > 0 {
				return &Obj{Class: "java.net.Inet4Address", Str: r.str(a) + "/" + f[0], Props: map[string]any{"hostName": a, "hostAddress": f[0]}}
			}
			r.throw("java.net.UnknownHostException", r.str(a)+": Name or service not known")
		}
	case "Integer", "Long", "Double", "BigInteger":
		switch name {
		case "parseInt", "parseLong", "valueOf", "parseDouble":
			if b := r.arg(args, 1); b != nil && r.whole(b) >= 2 && r.whole(b) <= 36 {
				n, err := strconv.ParseInt(r.str(a), int(r.whole(b)), 64)
				if err != nil {
					r.throw("java.lang.NumberFormatException", "For input string: \""+r.str(a)+"\"")
				}
				return shrink(big.NewInt(n))
			}
			return r.convert(a, short, true)
		case "toHexString":
			return strconv.FormatUint(uint64(uint32(r.whole(a))), 16)
		case "MAX_VALUE", "MIN_VALUE":
			switch short {
			case "Integer":
				return map[bool]int32{true: math.MaxInt32, false: math.MinInt32}[name[1] == 'A']
			case "Long":
				return map[bool]int64{true: math.MaxInt64, false: math.MinInt64}[name[1] == 'A']
			}
		}
	case "Math":
		if len(args) == 2 && (name == "max" || name == "min") {
			if (r.compare(a, args[1]) > 0) == (name == "max") {
				return a
			}
			return args[1]
		}
		if len(args) > 0 && rank(a) > 0 {
			f := floatOf(a)
			switch name {
			case "sqrt":
				return math.Sqrt(f)
			case "pow":
				return math.Pow(f, floatOf(r.arg(args, 1)))
			case "abs":
				return r.ofNumber(a, "abs", nil)
			case "floor":
				return math.Floor(f)
			case "ceil":
				return math.Ceil(f)
			case "round":
				return int64(math.Floor(f + 0.5))
			}
		}
		if name == "PI" {
			return math.Pi
		}
	case "String":
		switch name {
		case "valueOf":
			return r.str(a)
		case "format":
			return r.format1(r.str(a), args[min(1, len(args)):])
		case "join":
			return r.ofList(&List{L: r.all(r.arg(args, 1))}, "join", args[:min(1, len(args))])
		}
	case "Base64":
		switch name {
		case "getEncoder", "encoder", "getDecoder", "decoder", "getMimeDecoder", "getUrlDecoder":
			return class("Base64." + strings.ToLower(strings.TrimPrefix(name, "get")))
		}
	case "encoder", "decoder", "mimedecoder", "urldecoder":
		switch name {
		case "encodeToString":
			return r.ofText(string(r.bytes(a)), "encodeBase64", nil)
		case "encode":
			return r.bytes(r.ofText(string(r.bytes(a)), "encodeBase64", nil))
		case "decode":
			b := r.bytes(a)
			r.hold(3 * len(b))
			s := strings.NewReplacer("-", "+", "_", "/", "=", "", "\n", "", "\r", "").Replace(string(b))
			b, err := base64.RawStdEncoding.DecodeString(s)
			if err != nil {
				r.throw("java.lang.IllegalArgumentException", "Input byte array has incorrect ending byte at "+strconv.Itoa(len(s)))
			}
			return b
		}
	case "MessageDigest":
		if name == "getInstance" {
			return class("MessageDigest." + strings.ReplaceAll(r.str(a), "-", "_"))
		}
	case "MD5", "SHA_1", "SHA_256":
		if name == "digest" {
			switch b := r.bytes(a); short {
			case "MD5":
				x := md5.Sum(b) //nolint:gosec // as asked
				return x[:]
			case "SHA_1":
				x := sha1.Sum(b) //nolint:gosec // as asked
				return x[:]
			default:
				x := sha256.Sum256(b)
				return x[:]
			}
		}
	case "Arrays":
		if name == "asList" {
			if l, ok := a.(*List); ok && len(args) == 1 {
				return l
			}
			return &List{L: args}
		}
		if name == "toString" {
			return r.str(&List{L: r.all(a)})
		}
	case "Paths", "Path":
		if name == "get" || name == "of" {
			return &file{path.Join(r.argv(args)...)}
		}
	case "Files":
		f, ok := a.(*file)
		if !ok {
			break
		}
		switch name {
		case "readAllBytes":
			return r.bytes(f)
		case "readString":
			return string(r.bytes(f))
		case "readAllLines", "lines":
			return &List{L: r.linesOf(string(r.bytes(f)))}
		case "write", "writeString":
			r.write(f.path, r.bytes(r.arg(args, 1)), false)
			return f
		case "exists":
			return r.ofFile(f, "exists", nil)
		}
	case "IOUtils":
		if name == "toString" {
			return string(r.bytes(a))
		}
	case "JsonOutput":
		if name == "toJson" || name == "prettyPrint" {
			if s, ok := a.(string); ok && name == "prettyPrint" {
				return s
			}
			b, _ := json.Marshal(r.toJSON(a, 0))
			return string(b)
		}
	case "UUID":
		if name == "randomUUID" {
			s, _, _ := r.h.Run([]string{"cat", "/proc/sys/kernel/random/uuid"}, "")
			return strings.TrimSpace(s)
		}
	case "GroovySystem":
		if name == "version" || name == "getVersion" {
			return "2.4.21"
		}
	}
	if r.h.Class != nil {
		if v, ok := r.h.Class(short, name, args); ok {
			return v
		}
	}
	switch name {
	case "getName", "name":
		return strings.TrimPrefix(plain(c), "class ")
	case "getSimpleName", "simpleName":
		return short
	case "forName", "classLoader", "getClassLoader", "getMethods", "methods":
	}
	panic(giveUp{string(c) + "." + name})
}

func (r *run) toJSON(v any, deep int) any {
	r.step(1)
	if deep > 40 {
		return nil
	}
	switch x := v.(type) {
	case string:
		return r.quoted(x)
	case nil, bool, int32, int64, float64:
		r.hold(24)
		return x
	case *List:
		r.hold(16 * len(x.L))
		l := make([]any, len(x.L))
		for i, y := range x.L {
			l[i] = r.toJSON(y, deep+1)
		}
		return l
	case *Map:
		m := map[string]any{}
		for _, k := range x.keys {
			m[r.quoted(r.str(x.k[k]))] = r.toJSON(x.m[k], deep+1)
		}
		return m
	}
	return r.quoted(r.str(v))
}

// quoted counts what s becomes in JSON, once as the encoder grows its buffer and once as the string it ends in: with
// JSON inside JSON a quote takes twice as many bytes each time.
func (r *run) quoted(s string) string {
	n := len(s) + 2
	for _, c := range []byte(s) {
		switch {
		case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
			n++
		case c < ' ' || c == '<' || c == '>' || c == '&':
			n += 5
		}
	}
	r.hold(3 * n)
	return s
}

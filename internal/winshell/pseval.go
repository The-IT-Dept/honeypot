package winshell

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	mem "github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/rxsize"
)

const ps7Version = "7.5.4"

// psState is what a PowerShell remembers from one line to the next.
type psState struct {
	core  bool // PowerShell 7
	vars  map[string]any
	size  int
	funcs map[string]*psBlock
	ok    bool
}

func newPS(version string) *psState {
	return &psState{core: version == "7", vars: map[string]any{}, funcs: map[string]*psBlock{}, ok: true}
}

// hashT is a hashtable, which keeps the order its keys were added in.
type hashT struct {
	keys []string
	m    map[string]any // by lower-case key
}

func newHash() *hashT { return &hashT{m: map[string]any{}} }

func (h *hashT) put(k string, v any) {
	l := strings.ToLower(k)
	if _, ok := h.m[l]; !ok {
		if len(h.keys) >= 100_000 {
			return
		}
		h.keys = append(h.keys, k)
	}
	h.m[l] = v
}

// opaque is something from .NET that is only passed around. Whatever is asked of it, it gives another like itself.
type opaque struct{ name string }

// psThrow is panicked by an error that ends a statement.
type psThrow struct{ e *psError }

type psError struct {
	who      string // the command or token at fault
	msg      string
	category string // "ObjectNotFound: (foo:String) []"
	id       string
	at, end  int
	code     string // of a COM object, as "0x80072EE2"
}

const (
	flowNone = iota
	flowBreak
	flowContinue
	flowReturn
)

// psRun is one script or line being evaluated.
type psRun struct {
	*frame
	stdio
	src   string
	file  string
	flow  int
	depth int
	local []map[string]any // functions' own variables, innermost last
	last  *psError
	span  [2]int // of the pipeline that is running, for errors that do not know better
}

// stream carries objects into and out of a command.
type stream struct {
	in    []any
	piped bool
}

func (f *frame) runPS(src string, in io.Reader, out, errs io.Writer) {
	f.runScript(src, "", nil, stdio{in, out, errs})
}

// runScript evaluates a script and shows what it returns.
func (f *frame) runScript(src, file string, args []string, o stdio) {
	r := &psRun{frame: f, stdio: o, src: src, file: file}
	f.b.text(src)
	n, err := parsePS(src, f.b.tick)
	if err != nil {
		e := err.(*psSyntax) //nolint:errorlint,forcetypeassert // parsePS returns nothing else
		r.show(&psError{msg: e.msg, category: "ParserError: (:) [], ParentContainsErrorRecordException", id: e.id, at: e.at, end: e.at + 1})
		f.code = 1
		return
	}
	var a []any
	for _, x := range args {
		a = append(a, x)
	}
	r.setVar("args", a)
	f.code = 0
	for _, s := range n.(*psList).stmts {
		if f.quit || r.flow != flowNone {
			break
		}
		r.top(s)
	}
	if !f.ps.ok && f.code == 0 {
		f.code = 1
	}
}

// top runs a statement, showing its output, or the error that ended it.
func (r *psRun) top(s node) {
	defer func() {
		switch p := recover().(type) {
		case nil:
		case psThrow:
			r.show(p.e)
			r.ps.ok = false
		default:
			panic(p)
		}
	}()
	r.ps.ok = true
	var out []any
	if p, ok := s.(*psPipe); ok {
		out = r.pipe(p, false)
	} else {
		r.exec(s, func(v any) { out = append(out, v) })
	}
	r.display(out)
}

func (r *psRun) throw(e psError) {
	r.b.odd = true
	if e.end == 0 {
		e.at, e.end = r.span[0], r.span[1]
	}
	panic(psThrow{&e})
}

func (r *psRun) throwf(id, format string, a ...any) {
	r.throw(psError{msg: fmt.Sprintf(format, a...), category: "InvalidOperation: (:) [], RuntimeException", id: id})
}

func (r *psRun) enter() func() {
	r.tick()
	if r.depth++; r.depth > 400 {
		r.throwf("CallDepthOverflow", "The script failed due to call depth overflow.")
	}
	return func() { r.depth-- }
}

func (r *psRun) getVar(name string) any {
	if scope, n, ok := strings.Cut(name, ":"); ok {
		switch scope {
		case "env":
			if v, ok := r.env[strings.ToUpper(n)]; ok {
				return v
			}
			return nil
		case "global", "script", "local", "private", "variable", "using":
			name = n
		}
	}
	for i := len(r.local) - 1; i >= 0; i-- {
		if v, ok := r.local[i][name]; ok {
			return v
		}
	}
	if v, ok := r.ps.vars[name]; ok {
		return v
	}
	switch name {
	case "true":
		return true
	case "false":
		return false
	case "?":
		return r.ps.ok
	case "pwd":
		return newObject("System.Management.Automation.PathInfo", "Path", r.cwd())
	case "home":
		return r.user.home
	case "pid":
		return int64(12000 + int(r.now().Unix()/9)%4000*4)
	case "lastexitcode":
		return int64(r.code)
	case "erroractionpreference":
		return "Continue"
	case "progresspreference":
		return "Continue"
	case "executioncontext", "host", "psculture", "myinvocation":
		return opaque{name}
	case "pshome":
		if r.ps.core {
			return `C:\Program Files\PowerShell\7`
		}
		return `C:\Windows\System32\WindowsPowerShell\v1.0`
	case "iswindows":
		if r.ps.core {
			return true
		}
	case "psversiontable":
		h := newHash()
		if r.ps.core {
			for _, kv := range [][2]any{{"PSVersion", ps7Version}, {"PSEdition", "Core"}, {"GitCommitId", ps7Version}, {"OS", "Microsoft Windows 10.0.26100"}, {"Platform", "Win32NT"}, {"PSCompatibleVersions", "{1.0, 2.0, 3.0, 4.0…}"}, {"PSRemotingProtocolVersion", "2.3"}, {"SerializationVersion", "1.1.0.1"}, {"WSManStackVersion", "3.0"}} {
				h.put(kv[0].(string), kv[1])
			}
			return h
		}
		v := strings.TrimPrefix(Build, "10.0")
		for _, kv := range [][2]any{{"PSVersion", "5.1" + v}, {"PSEdition", "Desktop"}, {"PSCompatibleVersions", "{1.0, 2.0, 3.0, 4.0...}"}, {"BuildVersion", Build}, {"CLRVersion", "4.0.30319.42000"}, {"WSManStackVersion", "3.0"}, {"PSRemotingProtocolVersion", "2.3"}, {"SerializationVersion", "1.1.0.1"}} {
			h.put(kv[0].(string), kv[1])
		}
		return h
	case "error":
		if r.last != nil {
			return []any{r.record(r.last)}
		}
		return []any{}
	}
	return nil
}

func (r *psRun) record(e *psError) *object {
	return newObject("System.Management.Automation.ErrorRecord", "Exception", newObject("System.Exception", "Message", e.msg), "FullyQualifiedErrorId", e.id, "CategoryInfo", e.category)
}

func (r *psRun) setVar(name string, v any) {
	if scope, n, ok := strings.Cut(name, ":"); ok {
		if scope == "env" {
			r.setenv(n, r.str(v))
			return
		}
		if name = n; scope == "global" || scope == "script" {
			r.setGlobal(name, v)
			return
		}
	}
	if len(r.local) > 0 {
		r.local[len(r.local)-1][name] = v
		return
	}
	r.setGlobal(name, v)
}

func (r *psRun) setGlobal(name string, v any) {
	old := weigh(r.ps.vars[name])
	r.ps.size += weigh(v) - old
	if r.ps.size > maxHeap || len(r.ps.vars) > 10_000 {
		panic(halt{errKilled})
	}
	r.ps.vars[name] = v
}

// weigh is roughly how many bytes a value holds.
func weigh(v any) int {
	switch t := v.(type) {
	case string:
		return len(t) + 16
	case []byte:
		return len(t) + 24
	case []any:
		n := 24 + 16*len(t)
		for _, x := range t {
			if s, ok := x.(string); ok {
				n += len(s)
			}
		}
		return n
	}
	return 16
}

// exec runs a statement, giving what it returns to emit.
func (r *psRun) exec(n node, emit func(any)) {
	defer r.enter()()
	if r.flow != flowNone || r.quit {
		return
	}
	switch n := n.(type) {
	case nil:
	case *psList:
		for _, s := range n.stmts {
			r.exec(s, emit)
			if r.flow != flowNone || r.quit {
				return
			}
		}
	case *psPipe:
		for _, v := range r.pipe(n, true) {
			emit(v)
		}
	case *psAssign:
		r.assign(n)
	case *psIf:
		for i, c := range n.cond {
			if truth(r.value(c)) {
				r.exec(n.body[i], emit)
				return
			}
		}
		r.exec(n.els, emit)
	case *psEach:
		for _, v := range list(r.value(n.list)) {
			r.setVar(n.name, v)
			r.exec(n.body, emit)
			if r.loopDone() {
				return
			}
		}
	case *psFor:
		r.exec(n.init, func(any) {})
		for first := true; ; first = false {
			if (!n.after || !first) && n.cond != nil && truth(r.value(n.cond)) == n.until {
				return
			}
			r.exec(n.body, emit)
			if r.loopDone() {
				return
			}
			r.exec(n.step, func(any) {})
		}
	case *psFunc:
		if len(r.ps.funcs) < 1000 {
			r.ps.funcs[strings.ToLower(n.name)] = n.body
		}
	case *psTry:
		r.try(n, emit)
	case *psSwitch:
		v := r.value(n.val)
		hit := false
		for _, c := range n.cases {
			if c[0] == nil && !hit || c[0] != nil && equal(r, v, r.value(c[0])) {
				hit = true
				r.exec(c[1], emit)
				if r.flow == flowBreak {
					r.flow = flowNone
					return
				}
			}
		}
	case *psFlow:
		switch n.kind {
		case "return":
			if n.val != nil {
				r.exec(n.val, emit)
			}
			r.flow = flowReturn
		case "break":
			r.flow = flowBreak
		case "continue":
			r.flow = flowContinue
		case "exit":
			if n.val != nil {
				r.code = int(int32(number(r.value(n.val)))) //nolint:gosec // wraps
			}
			r.quit = true
		case "throw":
			m := "ScriptHalted"
			if n.val != nil {
				m = r.str(r.value(n.val))
			}
			r.throw(psError{msg: m, category: "OperationStopped: (" + clip(m, 40) + ":String) [], RuntimeException", id: m})
		}
	default:
		v := r.eval(n)
		for _, x := range list(v) {
			emit(x)
		}
	}
}

// loopDone reports whether a loop is over, taking up a break or continue meant for it.
func (r *psRun) loopDone() bool {
	switch r.flow {
	case flowBreak:
		r.flow = flowNone
		return true
	case flowContinue:
		r.flow = flowNone
	}
	return r.flow != flowNone || r.quit
}

func (r *psRun) try(n *psTry, emit func(any)) {
	if n.finally != nil {
		defer r.exec(n.finally, emit)
	}
	func() {
		defer func() {
			switch p := recover().(type) {
			case nil:
			case psThrow:
				r.last = p.e
				if n.catch != nil {
					old := r.getVar("_")
					r.setVar("_", r.record(p.e))
					r.exec(n.catch, emit)
					r.setVar("_", old)
				}
			default:
				panic(p)
			}
		}()
		r.exec(n.body, emit)
	}()
}

func (r *psRun) assign(n *psAssign) {
	v := r.value(n.val)
	if n.op != "=" {
		v = r.binary(n.op[:1], r.eval(n.to), v)
	}
	r.store(n.to, v)
}

func (r *psRun) store(to node, v any) {
	switch t := to.(type) {
	case *psVar:
		r.setVar(t.name, v)
	case *psCast:
		r.store(t.x, r.cast(t.typ, v))
	case *psMember:
		k := r.str(r.eval(t.name))
		switch o := r.eval(t.of).(type) {
		case *object:
			o.put(k, v)
		case *hashT:
			o.put(k, v)
		}
	case *psIndex:
		i := r.eval(t.i)
		switch o := r.eval(t.of).(type) {
		case *hashT:
			o.put(r.str(i), v)
		case []any:
			if k := at(number(i), len(o)); k >= 0 {
				o[k] = v
			}
		case []byte:
			if k := at(number(i), len(o)); k >= 0 {
				o[k] = byte(int64(number(v))) //nolint:gosec // wraps
			}
		}
	case *psArray:
		l := list(v)
		for i, x := range t.items {
			switch {
			case i == len(t.items)-1 && len(l) > i+1:
				r.store(x, append([]any(nil), l[i:]...))
			case i < len(l):
				r.store(x, l[i])
			default:
				r.store(x, nil)
			}
		}
	default:
		r.throwf("InvalidLeftHandSide", "The assignment expression is not valid. The input to an assignment operator must be an object that is able to accept assignments, such as a variable or a property.")
	}
}

func at(f float64, n int) int {
	i := int(f)
	if i < 0 {
		i += n
	}
	if i < 0 || i >= n {
		return -1
	}
	return i
}

// value evaluates a statement used as an expression: nothing, one thing, or an array.
func (r *psRun) value(n node) any {
	switch n := n.(type) {
	case nil:
		return nil
	case *psPipe:
		if len(n.stages) == 1 {
			if _, cmd := n.stages[0].(*psCmd); !cmd {
				r.span = [2]int{n.at, n.end}
				return r.eval(n.stages[0])
			}
		}
	case *psList, *psIf, *psEach, *psFor, *psTry, *psSwitch, *psFlow, *psAssign:
	default:
		return r.eval(n)
	}
	var out []any
	r.exec(n, func(v any) { out = r.keep(out, v) })
	return collapse(out)
}

// keep adds to a list, within what a line may hold.
func (r *psRun) keep(l []any, v any) []any {
	r.b.tick(1 + len(l)/100_000)
	r.b.kept += weigh(v)
	if len(l) >= 200_000 || r.b.kept > 4*maxHeap {
		panic(halt{errKilled})
	}
	return append(l, v)
}

func collapse(l []any) any {
	switch len(l) {
	case 0:
		return nil
	case 1:
		return l[0]
	}
	return l
}

// list is a value as a pipeline sees it.
func list(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	}
	return []any{v}
}

func truth(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case int64:
		return t != 0
	case float64:
		return t != 0
	case bareNumber:
		return truth(t.v)
	case []any:
		if len(t) == 1 {
			return truth(t[0])
		}
		return len(t) > 0
	}
	return true
}

func number(v any) float64 {
	switch t := v.(type) {
	case int64:
		return float64(t)
	case float64:
		return t
	case bool:
		if t {
			return 1
		}
	case string:
		if n, ok := psNumber(strings.TrimSpace(t)); ok {
			return number(n)
		}
	case bareNumber:
		return number(t.v)
	case time.Time:
		return float64(t.Unix())
	case []any:
		if len(t) == 1 {
			return number(t[0])
		}
	}
	return 0
}

// str is a value as text, the way "$x" shows it.
func (r *psRun) str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bareNumber:
		return t.text
	case bool:
		if t {
			return "True"
		}
		return "False"
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return psFloat(t)
	case time.Time:
		return t.Format("01/02/2006 15:04:05")
	case []byte:
		var b strings.Builder
		for i, x := range t {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(strconv.Itoa(int(x)))
			if b.Len() > maxText {
				break
			}
		}
		return b.String()
	case []any:
		defer r.enter()()
		var b strings.Builder
		for i, x := range t {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(r.str(x))
			if b.Len() > maxText {
				panic(halt{errKilled})
			}
		}
		return b.String()
	case *psBlock:
		return t.text
	case *psType:
		return t.name
	case *hashT:
		return "System.Collections.Hashtable"
	case opaque:
		return t.name
	case *bound:
		return t.name
	case *object:
		for _, k := range []string{"Path", "FullName", "ToString"} {
			if p, ok := t.get(k); ok && (k != "Path" || strings.HasSuffix(t.class, "PathInfo")) {
				return r.str(p)
			}
		}
		if strings.HasSuffix(t.class, "ErrorRecord") {
			e, _ := t.get("Exception")
			m, _ := e.(*object).get("Message")
			return r.str(m)
		}
		if n, ok := t.get("Name"); ok && strings.HasPrefix(t.class, "System.") {
			return t.class + " (" + r.str(n) + ")"
		}
		if strings.HasPrefix(t.class, "Win32_") {
			return `\\` + r.m.WinHostname + `\root\cimv2:` + t.class
		}
		if t.class == "PSCustomObject" {
			var kv []string
			for _, p := range t.props {
				if s, ok := p.val.(string); ok {
					kv = append(kv, p.name+"="+s)
				} else if _, deep := p.val.(*object); !deep {
					kv = append(kv, p.name+"="+r.str(p.val))
				}
			}
			return "@{" + strings.Join(kv, "; ") + "}"
		}
		return t.class
	}
	return fmt.Sprint(v)
}

func psFloat(f float64) string {
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strings.Replace(strconv.FormatFloat(f, 'G', 15, 64), "E", "E", 1)
}

func (r *psRun) eval(n node) any {
	v := r.compute(n)
	switch n.(type) {
	case *psText, *psArray, *psHash, *psBin, *psMember, *psCast: // the others find what is there already
		r.weighed(v)
	}
	return v
}

// weighed counts a value that was just made. Now and then it adds up what the variables really hold.
func (r *psRun) weighed(v any) {
	if r.b.made += weigh(v); r.b.made < maxHeap/4 {
		return
	}
	r.b.made = 0
	held, seen := 0, map[any]bool{}
	var walk func(v any)
	walk = func(v any) {
		if held > maxHeap {
			return
		}
		held += weigh(v)
		switch t := v.(type) {
		case []any:
			for _, x := range t {
				if _, plain := x.(string); !plain { // which was weighed with the list
					walk(x)
				}
			}
		case *hashT:
			if !seen[t] {
				seen[t] = true
				for k, x := range t.m {
					held += 2*len(k) + 80
					walk(x)
				}
			}
		case *object:
			if !seen[t] {
				seen[t] = true
				for _, x := range t.props {
					held += len(x.name) + 32
					walk(x.val)
				}
			}
		}
	}
	for _, x := range r.ps.vars {
		walk(x)
	}
	for _, l := range r.local {
		for _, x := range l {
			walk(x)
		}
	}
	h := mem.From(r.b.ctx)
	h.Release(int64(r.b.held))
	if r.b.held = held; held > maxHeap || h.Charge(int64(held)) != nil {
		r.b.held = 0
		panic(halt{errKilled})
	}
}

func (r *psRun) compute(n node) any {
	defer r.enter()()
	switch n := n.(type) {
	case nil:
		return nil
	case *psLit:
		return n.v
	case *psText:
		var b strings.Builder
		for _, p := range n.parts {
			b.WriteString(r.str(r.eval(p)))
			if b.Len() > maxText {
				panic(halt{errKilled})
			}
		}
		r.b.tick(1 + b.Len()/4096)
		r.b.link(b.String())
		return b.String()
	case *psVar:
		return r.getVar(n.name)
	case *psSub:
		var out []any
		if a, ok := n.body.(*psAssign); ok { // ($x = 5) is 5
			r.assign(a)
			return r.eval(a.to)
		}
		if !n.array {
			return r.value(n.body)
		}
		r.exec(n.body, func(v any) { out = r.keep(out, v) })
		if out == nil {
			out = []any{}
		}
		return out
	case *psArray:
		out := make([]any, 0, len(n.items))
		for _, x := range n.items {
			out = append(out, r.eval(x))
		}
		return out
	case *psHash:
		h := newHash()
		for i, k := range n.keys {
			h.put(r.str(r.eval(k)), r.value(n.vals[i]))
		}
		return h
	case *psBlock:
		return n
	case *psType:
		return n
	case *psCast:
		return r.cast(n.typ, r.eval(n.x))
	case *psUn:
		return r.unary(n)
	case *psBin:
		l := r.eval(n.l)
		switch strings.ToLower(n.op) {
		case "-and":
			return truth(l) && truth(r.eval(n.r))
		case "-or":
			return truth(l) || truth(r.eval(n.r))
		}
		return r.binary(strings.ToLower(n.op), l, r.eval(n.r))
	case *psIndex:
		of := r.eval(n.of)
		if b, ok := of.([]byte); ok {
			if x, ok := n.i.(*psBin); ok && x.op == ".." { // a part of a file, for which a list would be too long
				from, to := at(number(r.eval(x.l)), len(b)), int(number(r.eval(x.r)))
				if from >= 0 && to >= from {
					return b[from:min(to+1, len(b))]
				}
			}
		}
		return r.index(of, r.eval(n.i))
	case *psMember:
		return r.member(n)
	case *psCmd:
		return r.value(&psPipe{stages: []node{n}})
	}
	return r.value(n)
}

func (r *psRun) unary(n *psUn) any {
	switch n.op {
	case "++", "--", "post++", "post--":
		old := r.eval(n.x)
		op := "+"
		if strings.HasSuffix(n.op, "--") {
			op = "-"
		}
		v := r.binary(op, number2(old), int64(1))
		r.store(n.x, v)
		if strings.HasPrefix(n.op, "post") {
			return number2(old)
		}
		return v
	}
	v := r.eval(n.x)
	switch n.op {
	case "-not", "!":
		return !truth(v)
	case "-":
		return r.binary("-", int64(0), v)
	case "-bnot":
		return ^int64(number(v))
	case "-join":
		return r.join(v, "")
	case "-split":
		var out []any
		for _, s := range strings.Fields(r.str(v)) {
			out = append(out, s)
		}
		return out
	}
	return number2(v)
}

// number2 is a value as a whole number if it is one.
func number2(v any) any {
	f := number(v)
	if f == math.Trunc(f) && math.Abs(f) < 1<<62 {
		return int64(f)
	}
	return f
}

func (r *psRun) join(v any, sep string) string {
	var b strings.Builder
	for i, x := range list(v) {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(r.str(x))
		if b.Len() > maxText {
			panic(halt{errKilled})
		}
	}
	return b.String()
}

func (r *psRun) index(o, i any) any {
	if l, ok := i.([]any); ok {
		var out []any
		for _, x := range l {
			out = r.keep(out, r.index(o, x))
		}
		return out
	}
	switch t := o.(type) {
	case *hashT:
		return t.m[strings.ToLower(r.str(i))]
	case []any:
		if k := at(number(i), len(t)); k >= 0 {
			return t[k]
		}
	case []byte:
		if k := at(number(i), len(t)); k >= 0 {
			return int64(t[k])
		}
	case string:
		c := []rune(t)
		if k := at(number(i), len(c)); k >= 0 {
			return string(c[k])
		}
	case nil:
		r.throwf("NullArray", "Cannot index into a null array.")
	case opaque:
		return t
	default:
		if number(i) == 0 {
			return o
		}
	}
	return nil
}

func equal(r *psRun, a, b any) bool {
	switch a.(type) {
	case nil:
		return b == nil
	case int64, float64, bareNumber:
		if s, ok := b.(string); ok {
			if _, num := psNumber(s); !num {
				return false
			}
		}
		return b != nil && number(a) == number(b)
	case bool:
		return truth(a) == truth(b)
	case time.Time:
		return number(a) == number(b)
	}
	return strings.EqualFold(r.str(a), r.str(b))
}

func (r *psRun) compare(a, b any) int {
	if s, ok := a.(string); ok {
		if _, isNum := b.(int64); !isNum {
			return strings.Compare(strings.ToLower(s), strings.ToLower(r.str(b)))
		}
	}
	x, y := number(a), number(b)
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// regex compiles a .NET pattern as near as Go's go.
func (r *psRun) regex(p string, fold bool) *regexp.Regexp {
	if len(p) > 4096 {
		r.throwf("InvalidRegularExpression", "The regular expression pattern is not valid.")
	}
	if fold {
		p = "(?i)" + p
	}
	re, err := rxsize.Compile(p)
	if err != nil {
		r.throwf("InvalidRegularExpression", "The regular expression pattern %s is not valid.", strings.TrimPrefix(p, "(?i)"))
	}
	return re
}

var netGroup = regexp.MustCompile(`\$(\d+)`)

func (r *psRun) binary(op string, a, b any) any {
	switch op {
	case "-and":
		return truth(a) && truth(b)
	case "-or":
		return truth(a) || truth(b)
	case "-xor":
		return truth(a) != truth(b)
	case "+":
		switch t := a.(type) {
		case string:
			s := r.str(b)
			if len(t)+len(s) > maxText {
				panic(halt{errKilled})
			}
			r.b.tick(1 + (len(t)+len(s))/4096)
			r.b.link(t + s)
			return t + s
		case []any:
			l := list(b)
			if len(t)+len(l) > 200_000 {
				panic(halt{errKilled})
			}
			r.b.tick(1 + len(t)/256)
			return append(append(make([]any, 0, len(t)+len(l)), t...), l...)
		case *hashT:
			if h, ok := b.(*hashT); ok {
				o := newHash()
				for _, x := range []*hashT{t, h} {
					for _, k := range x.keys {
						o.put(k, x.m[strings.ToLower(k)])
					}
				}
				return o
			}
		case nil:
			return b
		}
		return r.sum(a, b, 1)
	case "-":
		if t, ok := a.(time.Time); ok {
			if u, ok := b.(time.Time); ok {
				return timeSpan(t.Sub(u))
			}
		}
		return r.sum(a, b, -1)
	case "*":
		if s, ok := a.(string); ok {
			n := number(b)
			if n < 0 || n*float64(len(s)) > maxText {
				panic(halt{errKilled})
			}
			return strings.Repeat(s, int(n))
		}
		if l, ok := a.([]any); ok {
			n := number(b)
			if n < 0 || n*float64(len(l)) > 200_000 {
				panic(halt{errKilled})
			}
			var out []any
			for range int(n) {
				out = append(out, l...)
			}
			return out
		}
		return whole(a, b, number(a)*number(b))
	case "/":
		if number(b) == 0 {
			r.throwf("RuntimeException", "Attempted to divide by zero.")
		}
		return number2(number(a) / number(b))
	case "%":
		if number(b) == 0 {
			r.throwf("RuntimeException", "Attempted to divide by zero.")
		}
		return whole(a, b, math.Mod(number(a), number(b)))
	case "..":
		x, y := int(number(a)), int(number(b))
		if x-y > 100_000 || y-x > 100_000 {
			panic(halt{errKilled})
		}
		var out []any
		for i := x; ; {
			out = append(out, int64(i))
			if i == y {
				break
			}
			if x < y {
				i++
			} else {
				i--
			}
		}
		r.b.tick(1 + len(out)/64)
		return out
	case "-f":
		return r.format(r.str(a), list(b))
	case "-band":
		return int64(number(a)) & int64(number(b))
	case "-bor":
		return int64(number(a)) | int64(number(b))
	case "-bxor":
		return int64(number(a)) ^ int64(number(b))
	case "-shl":
		return int64(number(a)) << (uint(number(b)) & 63)
	case "-shr":
		return int64(number(a)) >> (uint(number(b)) & 63)
	case "-join":
		return r.join(a, r.str(b))
	case "-split", "-csplit", "-isplit":
		var out []any
		for _, s := range list(a) {
			for _, x := range r.regex(r.str(b), op != "-csplit").Split(r.str(s), 100_000) {
				out = r.keep(out, x)
			}
		}
		return out
	case "-replace", "-creplace", "-ireplace":
		l := list(b)
		if len(l) == 0 {
			return a
		}
		to := ""
		if len(l) > 1 {
			to = netGroup.ReplaceAllString(r.str(l[1]), "$${$1}")
		}
		re := r.regex(r.str(l[0]), op != "-creplace")
		var out []any
		for _, s := range list(a) {
			t := r.str(s)
			if len(t)*(1+len(to)) > 64*maxText {
				panic(halt{errKilled})
			}
			r.b.tick(1 + len(t)/1024)
			if t = rxsize.Within(re, t); len(t) > rxsize.Short {
				if _, all := rxsize.Ask(re, t, -1); !all {
					panic(halt{errKilled})
				}
			}
			out = r.keep(out, re.ReplaceAllString(t, to))
		}
		return collapse(out)
	case "-contains", "-notcontains", "-in", "-notin":
		if strings.HasSuffix(op, "in") {
			a, b = b, a
		}
		hit := false
		for _, x := range list(a) {
			hit = hit || equal(r, x, b)
		}
		return hit != strings.Contains(op, "not")
	case "-is", "-isnot":
		t := strings.ToLower(r.str(b))
		got := strings.ToLower(typeOf(a))
		return (strings.HasSuffix(got, t) || t == "array" && strings.HasSuffix(got, "[]")) != (op == "-isnot")
	case "-as":
		return r.cast(r.str(b), a)
	}
	// Comparisons: with a list on the left they pick from it.
	test := func(x any) bool {
		switch strings.TrimPrefix(strings.TrimPrefix(op, "-"), "i") {
		case "eq", "ceq":
			return equal(r, x, b)
		case "ne", "cne":
			return !equal(r, x, b)
		case "gt":
			return r.compare(x, b) > 0
		case "ge":
			return r.compare(x, b) >= 0
		case "lt":
			return r.compare(x, b) < 0
		case "le":
			return r.compare(x, b) <= 0
		case "like", "clike":
			return match(r.str(b), r.str(x))
		case "notlike":
			return !match(r.str(b), r.str(x))
		case "notmatch":
			return !matches(r.regex(r.str(b), true), r.str(x))
		}
		m := r.regex(r.str(b), op != "-cmatch").FindStringSubmatch(r.str(x))
		if m != nil {
			h := newHash()
			for i, s := range m {
				h.put(strconv.Itoa(i), s)
			}
			r.setVar("matches", h)
		}
		return m != nil
	}
	if l, ok := a.([]any); ok {
		var out []any
		for _, x := range l {
			if test(x) {
				out = r.keep(out, x)
			}
		}
		if out == nil {
			return []any{}
		}
		return out
	}
	return test(a)
}

func whole(a, b any, v float64) any {
	_, x := a.(float64)
	_, y := b.(float64)
	if x || y || math.Abs(v) > 1<<62 {
		return v
	}
	return number2(v)
}

func (r *psRun) sum(a, b any, sign float64) any {
	if t, ok := a.(time.Time); ok {
		return t.Add(time.Duration(sign * number(b) * float64(time.Second)))
	}
	if s, ok := b.(string); ok {
		if _, num := psNumber(strings.TrimSpace(s)); !num {
			r.throw(psError{msg: `Cannot convert value "` + clip(s, 200) + `" to type "System.Int32". Error: "Input string was not in a correct format."`, category: "InvalidArgument: (:) [], RuntimeException", id: "InvalidCastFromStringToInteger"})
		}
	}
	return whole(a, b, number(a)+sign*number(b))
}

func timeSpan(d time.Duration) *object {
	o := newObject("System.TimeSpan", "Days", int64(d.Hours())/24, "Hours", int64(d.Hours())%24, "Minutes", int64(d.Minutes())%60, "Seconds", int64(d.Seconds())%60, "Milliseconds", d.Milliseconds()%1000,
		"Ticks", d.Nanoseconds()/100, "TotalDays", d.Hours()/24, "TotalHours", d.Hours(), "TotalMinutes", d.Minutes(), "TotalSeconds", d.Seconds(), "TotalMilliseconds", float64(d.Milliseconds()))
	return o
}

// typeOf is a value's .NET type.
func typeOf(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return "System.String"
	case bool:
		return "System.Boolean"
	case int64:
		if t > math.MaxInt32 || t < math.MinInt32 {
			return "System.Int64"
		}
		return "System.Int32"
	case bareNumber:
		return typeOf(t.v)
	case float64:
		return "System.Double"
	case time.Time:
		return "System.DateTime"
	case []byte:
		return "System.Byte[]"
	case []any:
		return "System.Object[]"
	case *hashT:
		return "System.Collections.Hashtable"
	case *psBlock:
		return "System.Management.Automation.ScriptBlock"
	case *psType:
		return "System.RuntimeType"
	case *object:
		if t.class == "PSCustomObject" {
			return "System.Management.Automation.PSCustomObject"
		}
		if strings.HasPrefix(t.class, "Win32_") {
			return "Microsoft.Management.Infrastructure.CimInstance"
		}
		return t.class
	case opaque:
		return t.name
	}
	return "System.Object"
}

func (r *psRun) cast(t string, v any) any {
	switch l := strings.TrimPrefix(strings.ToLower(t), "system."); l {
	case "void":
		return nil
	case "string":
		return r.str(v)
	case "int", "int32", "long", "int64", "uint32", "byte", "int16", "uint64":
		if s, ok := v.(string); ok {
			if _, num := psNumber(strings.TrimSpace(s)); !num && s != "" {
				r.throw(psError{msg: `Cannot convert value "` + clip(s, 200) + `" to type "System.Int32". Error: "Input string was not in a correct format."`, category: "InvalidArgument: (:) [], RuntimeException", id: "InvalidCastFromStringToInteger"})
			}
		}
		return int64(math.RoundToEven(number(v)))
	case "double", "single", "float", "decimal":
		return number(v)
	case "bool", "boolean", "switch":
		return truth(v)
	case "char":
		if s, ok := v.(string); ok && s != "" {
			return string([]rune(s)[:1])
		}
		return string(rune(int(number(v)) & 0xffff))
	case "char[]":
		if s, ok := v.(string); ok {
			var out []any
			for _, c := range s {
				out = r.keep(out, string(c))
			}
			return out
		}
		var out []any
		for _, x := range list(v) {
			out = r.keep(out, r.cast("char", x))
		}
		return out
	case "byte[]":
		if b, ok := v.([]byte); ok {
			return b
		}
		l := list(v)
		b := make([]byte, 0, len(l))
		for _, x := range l {
			b = append(b, byte(int(number(x))))
		}
		return b
	case "array", "object[]", "string[]", "int[]":
		if v == nil {
			return []any{}
		}
		return append([]any(nil), list(v)...)
	case "pscustomobject", "psobject", "management.automation.psobject", "ordered":
		h, ok := v.(*hashT)
		if !ok || l == "ordered" {
			return v
		}
		o := &object{class: "PSCustomObject"}
		for _, k := range h.keys {
			o.put(k, h.m[strings.ToLower(k)])
		}
		return o
	case "datetime":
		s := r.str(v)
		for _, f := range []string{"1/2/2006", "1/2/2006 15:04:05", "2006-01-02", "2006-01-02 15:04:05", time.RFC3339} {
			if d, err := time.Parse(f, s[:min(len(s), 64)]); err == nil { // the error has a copy of it
				return d
			}
		}
		return r.now()
	case "scriptblock":
		if s, ok := v.(string); ok {
			return r.compile(s)
		}
	case "type":
		return &psType{r.str(v)}
	case "xml":
		return opaque{"System.Xml.XmlDocument"}
	}
	return v
}

// compile makes a script block from text.
func (r *psRun) compile(s string) *psBlock {
	n, err := parsePS(s, r.b.tick)
	if err != nil {
		r.throw(psError{msg: err.Error(), category: "ParserError: (:) [], ParseException", id: "ParseException"})
	}
	r.b.text(s)
	return &psBlock{body: n, text: s}
}

// format is the -f operator.
func (r *psRun) format(s string, args []any) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c == '{' || c == '}') && i+1 < len(s) && s[i+1] == c {
			b.WriteByte(c)
			i++
			continue
		}
		if c != '{' {
			b.WriteByte(c)
			continue
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			r.throwf("FormatError", "Error formatting a string: Input string was not in a correct format..")
		}
		spec := s[i+1 : i+j]
		i += j
		head, f, _ := strings.Cut(spec, ":")
		idx, width, _ := strings.Cut(head, ",")
		n, err := strconv.Atoi(strings.TrimSpace(idx))
		if err != nil || n < 0 || n >= len(args) {
			r.throwf("FormatError", "Error formatting a string: Index (zero based) must be greater than or equal to zero and less than the size of the argument list..")
		}
		v := r.str(args[n])
		if f != "" {
			v = r.formatOne(args[n], f)
		}
		if w, err := strconv.Atoi(strings.TrimSpace(width)); err == nil && w > -4096 && w < 4096 {
			v = fmt.Sprintf("%*s", w, v)
		}
		b.WriteString(v)
		if b.Len() > maxText {
			panic(halt{errKilled})
		}
	}
	return b.String()
}

func (r *psRun) formatOne(v any, f string) string {
	if t, ok := v.(time.Time); ok {
		return t.Format(netTime(f))
	}
	digits, err := strconv.Atoi(f[1:])
	digits = min(max(digits, 0), 40)
	switch f[0] | 0x20 {
	case 'n':
		if err != nil {
			digits = 2
		}
		s := strconv.FormatFloat(math.Abs(number(v)), 'f', digits, 64)
		whole, frac, ok := strings.Cut(s, ".")
		for i := len(whole) - 3; i > 0; i -= 3 {
			whole = whole[:i] + "," + whole[i:]
		}
		if ok {
			whole += "." + frac
		}
		if number(v) < 0 {
			whole = "-" + whole
		}
		return whole
	case 'x':
		s := strconv.FormatInt(int64(number(v)), 16)
		if f[0] == 'X' {
			s = strings.ToUpper(s)
		}
		return strings.Repeat("0", max(0, digits-len(s))) + s
	case 'd':
		return fmt.Sprintf("%0*d", digits, int64(number(v)))
	case 'p':
		if err != nil {
			digits = 2
		}
		return strconv.FormatFloat(number(v)*100, 'f', digits, 64) + " %"
	case 'f':
		if err != nil {
			digits = 2
		}
		return strconv.FormatFloat(number(v), 'f', digits, 64)
	}
	if i := strings.IndexByte(f, '.'); i >= 0 && strings.Trim(f, "0#.,") == "" {
		return strconv.FormatFloat(number(v), 'f', len(f)-i-1, 64)
	}
	return r.str(v)
}

// netTime turns a .NET date format into Go's.
func netTime(f string) string {
	if f == "o" || f == "O" {
		return "2006-01-02T15:04:05.0000000Z07:00"
	}
	if f == "s" {
		return "2006-01-02T15:04:05"
	}
	return strings.NewReplacer("yyyy", "2006", "yy", "06", "MMMM", "January", "MMM", "Jan", "MM", "01", "dddd", "Monday", "ddd", "Mon", "dd", "02", "HH", "15", "hh", "03", "mm", "04", "ss", "05", "fff", "000",
		"tt", "PM", "M", "1", "d", "2", "h", "3").Replace(f)
}

// pipe runs a pipeline. Unless capture, its last command writes straight to the screen if it is a program.
func (r *psRun) pipe(n *psPipe, capture bool) []any {
	var in []any
	outer := r.span
	r.span = [2]int{n.at, n.end}
	for i, s := range n.stages {
		last := i == len(n.stages)-1
		var out []any
		emit := func(v any) { out = r.keep(out, v) }
		c, ok := s.(*psCmd)
		if !ok {
			if i > 0 {
				r.throw(psError{msg: "Expressions are only allowed as the first element of a pipeline.", category: "ParserError: (:) [], ParentContainsErrorRecordException", id: "ExpressionsMustBeFirstInPipeline"})
			}
			v := r.eval(s)
			if u, ok := s.(*psUn); ok && (strings.HasSuffix(u.op, "++") || strings.HasSuffix(u.op, "--")) {
				v = nil // counting shows nothing
			}
			if b, ok := v.([]byte); ok && (!last || !capture) {
				for _, x := range b[:min(len(b), 100_000)] {
					emit(int64(x))
				}
			} else {
				for _, x := range list(v) {
					emit(x)
				}
			}
		} else {
			r.command(c, stream{in, i > 0}, emit, last && !capture)
		}
		if in = out; r.flow != flowNone || r.quit {
			break
		}
	}
	r.span = outer
	return in
}

// wrapped lets a program started from PowerShell print to objects, a line each.
type wrapped struct{ bytes.Buffer }

func (w *wrapped) Write(p []byte) (int, error) {
	if w.Len()+len(p) > maxPipe {
		return 0, io.ErrClosedPipe
	}
	return w.Buffer.Write(p)
}

func encodeUTF16(s string) []byte {
	var b []byte
	for _, c := range s {
		if c > 0xffff {
			c -= 0x10000
			hi, lo := 0xd800+c>>10, 0xdc00+c&0x3ff
			b = append(b, byte(hi), byte(hi>>8), byte(lo), byte(lo>>8))
			continue
		}
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

// powerShell is powershell.exe and pwsh.exe.
func powerShell(c *call) int {
	f := c.child()
	v := "5"
	if strings.HasSuffix(c.name, "pwsh") {
		v = "7"
	}
	f.ps = newPS(v)
	args := c.args
	run := func(src, how string) int {
		if how != "" {
			f.scriptEvent(src, how, "")
		}
		f.runPS(src, c.in, c.out, c.err)
		return f.code
	}
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		if a == "" || a[0] != '-' && a[0] != '/' {
			if v == "7" { // pwsh takes a bare argument for a file
				return c.psFile(f, args[i], args[i+1:])
			}
			return run(strings.Join(args[i:], " "), "")
		}
		is := func(full string, least int) bool {
			n := a[1:]
			return len(n) >= least && strings.HasPrefix(full, n)
		}
		switch {
		case is("encodedcommand", 1) || a == "-ec":
			if i+1 >= len(args) {
				return c.fail("Cannot process the command because of a missing parameter. A command must follow -EncodedCommand.\n")
			}
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(args[i+1]))
			if err != nil {
				b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(args[i+1]), "="))
			}
			if err != nil {
				return c.fail("Cannot process the command because the value specified with -EncodedCommand is not properly encoded. The value must be Base64 encoded.\n")
			}
			src := utf16le(b[:min(len(b), 2*maxText)])
			return run(src, "encoded")
		case is("command", 1):
			rest := strings.Join(args[i+1:], " ")
			if rest == "-" {
				b, _ := io.ReadAll(io.LimitReader(c.in, maxText))
				return run(text(b), "stdin")
			}
			return run(rest, "")
		case is("file", 1):
			if i+1 >= len(args) {
				return c.fail("Cannot process the command because of a missing parameter. A file name must follow -File.\n")
			}
			return c.psFile(f, args[i+1], args[i+2:])
		case is("version", 1):
			if v == "7" {
				c.print("PowerShell " + ps7Version + "\n")
				return 0
			}
			i++
		case is("windowstyle", 1), is("executionpolicy", 2), a == "-ep", a == "-exec", is("inputformat", 2), is("outputformat", 1), is("configurationname", 3), is("workingdirectory", 2), is("psconsolefile", 1):
			i++
		case is("noprofile", 3), is("noninteractive", 4), is("nologo", 3), is("noexit", 3), is("sta", 1), is("mta", 1), is("interactive", 1), is("login", 1):
		case is("help", 1) || a == "-?" || a == "/?":
			c.print("\nPowerShell[.exe] [-PSConsoleFile <file> | -Version <version>]\n    [-NoLogo] [-NoExit] [-Sta] [-Mta] [-NoProfile] [-NonInteractive]\n    [-InputFormat {Text | XML}] [-OutputFormat {Text | XML}]\n    [-WindowStyle <style>] [-EncodedCommand <Base64EncodedCommand>]\n    [-ConfigurationName <string>]\n    [-File <filePath> <args>] [-ExecutionPolicy <ExecutionPolicy>]\n    [-Command { - | <script-block> [-args <arg-array>]\n                  | <string> [<CommandParameters>] } ]\n\n")
			return 0
		default:
			return run(strings.Join(args[i:], " "), "")
		}
	}
	if c.in != c.con {
		b, _ := io.ReadAll(io.LimitReader(c.in, maxText))
		return run(text(b), "stdin")
	}
	c.nested(f)
	return f.code
}

func (c *call) psFile(f *frame, name string, args []string) int {
	_, i, err := c.disk.Find(c.path(name))
	if err != nil {
		return c.fail("The argument '" + name + "' to the -File parameter does not exist. Provide the path to an existing '.ps1' file as an argument to the -File parameter.\n")
	}
	src := decodeText(i.Data[:min(len(i.Data), maxText)])
	f.scriptEvent(src, "file", WinPath(i.Path))
	f.runScript(src, WinPath(i.Path), args, c.stdio)
	return f.code
}

func matches(re *regexp.Regexp, s string) bool { return re.MatchString(rxsize.Within(re, s)) }

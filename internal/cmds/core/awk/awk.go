// Package awk interprets awk programs over streams it is given. It speaks like mawk 1.3.4, which is what Ubuntu
// installs. Time, memory and depth are all bounded, because the programs come from attackers.
package awk

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
)

// Config is what a program can reach.
type Config struct {
	Args    []string    // ARGV[1:]
	Vars    [][2]string // -v assignments, in order
	Stdin   io.Reader
	Stdout  io.Writer
	Environ []string // KEY=value
	File    string   // of the program, for messages
	Now     func() time.Time
	// Open reads a file, Create replaces or extends one, and Shell runs a command line.
	Open   func(name string) (io.Reader, error)
	Create func(name string, data []byte, appendTo bool) error
	Shell  func(ctx context.Context, cmd string, stdin io.Reader, stdout io.Writer) int
}

// The limits on one program.
const (
	MaxProgram = 256 << 10
	maxSteps   = 60_000_000
	maxString  = 1 << 20
	maxMemory  = 16 << 20
	maxFields  = 32767
	maxNesting = 20_000
	maxStreams = 64
)

// Error is a message to print after the program's name, with an exit status.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

type kind uint8

const (
	kUninit kind = iota
	kNum
	kStr
	kStrnum // input that looks like a number
)

type value struct {
	s string
	n float64
	k kind
}

func num(n float64) value { return value{n: n, k: kNum} }
func str(s string) value  { return value{s: s, k: kStr} }

// input makes the value of text that came from outside.
func input(s string) value {
	t := strings.Trim(s, " \t\n\r\f\v")
	if f, n := textNum(t); n > 0 && n == len(t) {
		return value{s: s, n: f, k: kStrnum}
	}
	return str(s)
}

func (v value) num() float64 {
	if v.k != kStr {
		return v.n
	}
	t := strings.TrimLeft(v.s, " \t\n\r\f\v")
	f, _ := textNum(t)
	return f
}

func (v value) bool() bool {
	switch v.k {
	case kNum, kStrnum:
		return v.n != 0
	case kStr:
		return v.s != ""
	}
	return false
}

func fmtNum(n float64, f string) string {
	if n == math.Trunc(n) && math.Abs(n) < 1<<63 {
		return strconv.FormatInt(int64(n), 10)
	}
	if s, k := cfmt.Parse(strings.TrimPrefix(f, "%")); k > 0 && strings.HasPrefix(f, "%") && strings.IndexByte("eEfgG", s.Verb) >= 0 {
		return s.Float(n) + f[1+k:]
	}
	return cfmt.Spec{Prec: 6, Verb: 'g'}.Float(n)
}

// cell is a variable: a scalar or an array. up is the caller's variable, for a parameter that may turn out to be one.
type cell struct {
	v   value
	arr map[string]value
	up  *cell
}

type special int

const (
	spNone special = iota
	spNF
	spNR
	spFNR
	spFS
	spOFS
	spORS
	spRS
	spSUBSEP
	spCONVFMT
	spOFMT
	spRSTART
	spRLENGTH
	spFILENAME
)

var specials = map[string]special{"NF": spNF, "NR": spNR, "FNR": spFNR, "FS": spFS, "OFS": spOFS, "ORS": spORS, "RS": spRS,
	"SUBSEP": spSUBSEP, "CONVFMT": spCONVFMT, "OFMT": spOFMT, "RSTART": spRSTART, "RLENGTH": spRLENGTH, "FILENAME": spFILENAME}

// builtins maps a name to its fewest and most arguments, as min*16+max.
var builtins = map[string]int{"length": 1, "substr": 2*16 + 3, "index": 2*16 + 2, "split": 2*16 + 4, "sub": 2*16 + 3,
	"gsub": 2*16 + 3, "match": 2*16 + 3, "sprintf": 1*16 + 15, "sin": 17, "cos": 17, "atan2": 34, "exp": 17, "log": 17,
	"sqrt": 17, "int": 17, "rand": 0*16 + 15, "srand": 1, "tolower": 17, "toupper": 17, "system": 17, "close": 17 + 1,
	"fflush": 1, "systime": 0*16 + 15, "strftime": 3}

type ctl int

const (
	ctlNone ctl = iota
	ctlBreak
	ctlContinue
	ctlNext
	ctlNextFile
	ctlExit
	ctlReturn
)

type interp struct {
	ctx   context.Context
	cfg   Config
	prog  *program
	out   *bufio.Writer
	sp    [spFILENAME + 1]value
	rec   string
	flds  []string // valid when split
	split bool
	stale bool // rec must be rebuilt from flds

	frame  []*cell
	calls  int
	depth  int
	steps  int
	looks  int // when it has come to that many steps, it looks whether it may go on
	mem    int
	lent   int // of that, for what is gone when its statement is over
	fresh  int // of that, for the fields that were set in this record
	meter  budget.Meter
	regex  map[string]*rx.Regexp
	ret    value
	status int
	rng    *rand.Rand
	seed   float64

	argi    int
	cur     *records
	inputs  map[string]*records
	outputs map[string]*output
	order   []string
	usedArg bool
}

type output struct {
	op  string
	buf bytes.Buffer
}

// Run runs a program and returns its exit status. An *Error is for the caller to print.
func Run(ctx context.Context, src string, cfg Config) (status int, err error) {
	in := &interp{ctx: ctx, cfg: cfg, out: bufio.NewWriterSize(cfg.Stdout, 32<<10), regex: map[string]*rx.Regexp{},
		inputs: map[string]*records{}, outputs: map[string]*output{}, seed: float64(cfg.Now().Unix())}
	in.rng = rand.New(rand.NewPCG(uint64(cfg.Now().UnixNano()), 1)) //nolint:gosec // awk's rand
	defer func() {
		if p := recover(); p != nil {
			f, ok := p.(fatal)
			if !ok {
				panic(p)
			}
			_ = in.out.Flush()
			status = f.status
			if f.msg != "" {
				if strings.HasPrefix(f.msg, "run time error") {
					f.msg += fmt.Sprintf("\n\tFILENAME=\"%s\" FNR=%s NR=%s", in.sp[spFILENAME].s, in.str(in.sp[spFNR]), in.str(in.sp[spNR]))
				} else if cfg.File != "" && strings.HasPrefix(f.msg, "line ") {
					f.msg = cfg.File + ": " + f.msg
				}
				err = &Error{f.status, f.msg}
			}
		}
	}()
	if len(src) > MaxProgram {
		fail(2, "program limit exceeded: program size=%d", MaxProgram)
	}
	in.sp = [spFILENAME + 1]value{spFS: str(" "), spOFS: str(" "), spORS: str("\n"), spRS: str("\n"), spSUBSEP: str("\x1c"),
		spCONVFMT: str("%.6g"), spOFMT: str("%.6g"), spRSTART: num(0), spRLENGTH: num(-1), spNR: num(0), spFNR: num(0)}
	in.prog = parse(src)
	in.array("ENVIRON", func(set func(k, v string)) {
		for _, kv := range cfg.Environ {
			k, v, _ := strings.Cut(kv, "=")
			set(k, v)
		}
	})
	in.array("ARGV", func(set func(k, v string)) {
		set("0", "awk")
		for i, a := range cfg.Args {
			set(strconv.Itoa(i+1), a)
		}
	})
	in.global("ARGC").cell.v = num(float64(len(cfg.Args) + 1))
	for _, v := range cfg.Vars {
		in.assignText(v[0], v[1])
	}
	return in.run(), nil
}

func (in *interp) global(name string) *varRef {
	v := in.prog.globals[name]
	if v == nil {
		v = &varRef{name: name, local: -1, cell: &cell{}, sp: specials[name]}
		in.prog.globals[name] = v
	}
	return v
}

func (in *interp) array(name string, fill func(func(k, v string))) {
	c := in.global(name).cell
	c.arr = map[string]value{}
	fill(func(k, v string) { c.arr[k] = input(v) })
}

// assignText does what "-v name=text" does.
func (in *interp) assignText(name, text string) {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			s, n := unescape(text[i+1:])
			b.WriteString(s)
			i += n
			continue
		}
		b.WriteByte(text[i])
	}
	in.set(in.global(name), input(b.String()))
}

func (in *interp) run() int {
	c := ctlNone
	needInput := false
	for _, r := range in.prog.rules {
		needInput = needInput || !r.begin
	}
	for _, r := range in.prog.rules {
		if r.begin && c != ctlExit {
			c = in.rule(r.body)
		}
	}
	if needInput && c != ctlExit {
	records:
		for {
			rec, ok := in.nextRecord()
			if !ok {
				break
			}
			in.setRecord(rec)
			for _, r := range in.prog.rules {
				if r.begin || r.end || !in.matches(r) {
					continue
				}
				if r.body == nil {
					in.write(in.record() + in.str(in.sp[spORS]))
					continue
				}
				if c = in.rule(r.body); c == ctlExit {
					break records
				}
				if c == ctlNextFile {
					in.cur = nil
				}
				if c == ctlNext || c == ctlNextFile {
					break
				}
			}
		}
	}
	for _, r := range in.prog.rules {
		if r.end && in.rule(r.body) == ctlExit { // an exit elsewhere still runs these
			break
		}
	}
	for _, k := range in.order {
		in.close(k)
	}
	if in.out.Flush() != nil {
		return 2
	}
	return in.status
}

// rule runs an action, and ends an exit that was made inside a function.
func (in *interp) rule(b block) (c ctl) {
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(exiting); !ok {
				panic(p)
			}
			in.frame, in.calls, in.depth = nil, 0, 0
			c = ctlExit
		}
	}()
	return in.block(b)
}

func (in *interp) matches(r *rule) bool {
	switch {
	case r.pat == nil:
		return true
	case r.pat2 == nil:
		return in.eval(r.pat).bool()
	case !r.on:
		if !in.eval(r.pat).bool() {
			return false
		}
		r.on = !in.eval(r.pat2).bool()
		return true
	}
	r.on = !in.eval(r.pat2).bool()
	return true
}

func (in *interp) step(n int) {
	if in.steps += n; in.steps >= in.looks || n > 1 {
		in.look()
	}
}

func (in *interp) look() {
	if in.steps < in.looks && !budget.Tight() {
		return
	}
	in.looks = in.steps + 4096
	if budget.Rest(in.ctx) != nil || in.steps > maxSteps {
		fail(137, "")
	}
}

func (in *interp) write(s string) {
	if in.step(1 + len(s)/64); s == "" {
		return
	}
	if _, err := in.out.WriteString(s); err != nil {
		fail(2, "")
	}
}

func (in *interp) charge(n int) {
	if in.mem += n; in.mem > maxMemory || !in.meter.Take(in.ctx, n) {
		fail(2, "program limit exceeded: out of memory")
	}
}

// free is the end of a charge.
func (in *interp) free(n int) {
	in.mem -= n
	in.meter.Back(n)
}

// sized charges for a string of n bytes that is about to be made, until its statement is over. A variable that keeps it is
// charged for it as well.
func (in *interp) sized(n int) {
	if n > maxString {
		fail(2, "program limit exceeded: string size=%d", maxString)
	}
	in.step(1 + n/32)
	in.charge(n)
	in.lent += n
}

// repay frees what was lent since it was lent.
func (in *interp) repay(lent int) {
	if in.lent != lent {
		in.free(in.lent - lent)
		in.lent = lent
	}
}

func (in *interp) join(l []string, sep string) string {
	n := max(0, len(l)-1) * len(sep)
	for _, s := range l {
		n += len(s) // of a program's length times maxString at most
	}
	in.sized(n)
	return strings.Join(l, sep)
}

func (in *interp) build() *budget.Text {
	return budget.NewText(in.ctx, maxString, func(err error) {
		switch {
		case errors.Is(err, budget.ErrLong):
			fail(2, "program limit exceeded: string size=%d", maxString)
		case errors.Is(err, budget.ErrSpent):
			fail(2, "program limit exceeded: out of memory")
		}
		fail(137, "")
	})
}

func (in *interp) built(b *budget.Text) string {
	in.sized(b.Len())
	return b.String()
}

// num is v.num for what may be a long text.
func (in *interp) num(v value) float64 {
	if v.k == kStr {
		in.step(len(v.s) / 64)
	}
	return v.num()
}

// part is p, which is a part of a string of n bytes. Were it kept as it is, all of the string would be kept with it, and
// only p is charged.
func part(p string, n int) string {
	if n > 128 && 2*len(p) < n {
		return strings.Clone(p)
	}
	return p
}

func (in *interp) str(v value) string {
	if v.k == kNum {
		return fmtNum(v.n, in.sp[spCONVFMT].s)
	}
	return v.s
}

func (in *interp) out1(v value) string {
	if v.k == kNum {
		return fmtNum(v.n, in.sp[spOFMT].s)
	}
	return v.s
}

// compile makes a regular expression, and words what is wrong with it as mawk does.
func compile(src string) (*rx.Regexp, error) {
	r, err := rx.Compile(src, rx.Awk, rx.Options{Groups: 9})
	if err != nil {
		s := strings.ToLower(err.Error()[:1]) + err.Error()[1:]
		if strings.HasPrefix(s, "unmatched (") {
			s = "missing ')'"
		}
		return nil, fmt.Errorf("regular expression compile failed (%s)\n%s", s, src)
	}
	return r, nil
}

func (in *interp) re(src string) *rx.Regexp {
	if r := in.regex[src]; r != nil {
		return r
	}
	r, err := compile(src)
	if err != nil {
		trouble("%s", err)
	}
	if len(in.regex) >= 64 {
		clear(in.regex)
	}
	in.step(1000)
	in.regex[src] = r
	return r
}

// reOf is the pattern an operand stands for: a literal is itself, anything else is a string to compile.
func (in *interp) reOf(x expr) *rx.Regexp {
	if g, ok := x.(*group1); ok {
		x = g.x
	}
	if r, ok := x.(regexLit); ok {
		return in.re(string(r))
	}
	return in.re(in.str(in.eval(x)))
}

// Records and fields.

func (in *interp) setRecord(s string) {
	in.free(in.fresh)
	in.rec, in.split, in.stale, in.fresh = s, false, false, 0
}

func (in *interp) fields() {
	if in.split {
		return
	}
	in.flds = in.splitText(in.rec, in.str(in.sp[spFS]))
	in.split = true
	in.sp[spNF] = num(float64(len(in.flds)))
}

func (in *interp) record() string {
	if in.stale {
		in.rec = in.join(in.flds, in.str(in.sp[spOFS]))
		in.stale = false
	}
	return in.rec
}

func (in *interp) splitText(s, fs string) []string {
	in.step(1 + len(s)/8)
	var f []string
	switch {
	case s == "":
		return nil
	case fs == " ":
		for x := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
			if f = append(f, x); len(f) > maxFields {
				break
			}
		}
	case fs == "":
		for i := 0; i < len(s) && i < maxFields; i++ {
			f = append(f, s[i:i+1])
		}
	case len(fs) == 1:
		f = strings.SplitN(s, fs, maxFields+1)
	default:
		i := 0
		for _, m := range in.re(fs).FindAllStringIndex(s, rx.MaxMatches) {
			if m[1] > m[0] {
				f = append(f, s[i:m[0]])
				i = m[1]
			}
		}
		f = append(f, s[i:])
	}
	if in.str(in.sp[spRS]) == "" && fs != " " && strings.Contains(s, "\n") { // a newline also separates fields then
		var g []string
		for _, x := range f {
			if g = append(g, strings.SplitN(x, "\n", maxFields+1)...); len(g) > maxFields {
				break
			}
		}
		f = g
	}
	if len(f) > maxFields {
		fail(2, "program limit exceeded: maximum number of fields size=%d", maxFields)
	}
	return f
}

func (in *interp) field(i float64) value {
	if i < 0 {
		trouble("negative field index $%v", i)
	}
	if i < 1 {
		return input(in.record())
	}
	in.fields()
	if i > float64(len(in.flds)) {
		return value{}
	}
	return input(part(in.flds[int(i)-1], len(in.rec)))
}

func (in *interp) setNF(n float64) {
	in.fields()
	if n < 0 {
		trouble("negative value assigned to NF")
	}
	if n > maxFields {
		fail(2, "program limit exceeded: maximum number of fields size=%d", maxFields)
	}
	for len(in.flds) < int(n) {
		in.flds = append(in.flds, "")
	}
	in.flds = in.flds[:int(n)]
	in.sp[spNF] = num(float64(int(n)))
	in.stale = true
}

func (in *interp) setField(i float64, s string) {
	if i < 0 || i > maxFields {
		fail(2, "program limit exceeded: maximum number of fields size=%d", maxFields)
	}
	if i < 1 {
		in.setRecord(s)
		return
	}
	in.fields()
	if int(i) > len(in.flds) {
		in.setNF(i)
	}
	in.charge(len(s))
	in.fresh += len(s)
	in.flds[int(i)-1] = s
	in.stale = true
}

// Variables.

func (in *interp) cell(v *varRef) *cell {
	if v.local >= 0 {
		return in.frame[v.local]
	}
	return v.cell
}

func (in *interp) arr(v *varRef) map[string]value {
	c := in.cell(v)
	for u := c; u != nil && c.arr == nil; u = u.up {
		c.arr = u.arr
	}
	if c.arr == nil {
		if c.v.k != kUninit || v.sp != spNone {
			fail(2, "line 1: illegal reference to variable %s", v.name)
		}
		c.arr = map[string]value{}
		for u := c.up; u != nil; u = u.up {
			u.arr = c.arr
		}
	}
	return c.arr
}

func (in *interp) get(v *varRef) value {
	if v.sp != spNone {
		if v.sp == spNF {
			in.fields()
		}
		return in.sp[v.sp]
	}
	c := in.cell(v)
	if c.arr != nil {
		fail(2, "line 1: illegal reference to array %s", v.name)
	}
	return c.v
}

func (in *interp) key(sub []expr) string {
	if len(sub) == 1 {
		return in.str(in.eval(sub[0]))
	}
	k := make([]string, len(sub))
	for i, x := range sub {
		k[i] = in.str(in.eval(x))
	}
	return in.join(k, in.str(in.sp[spSUBSEP]))
}

const slot = 64 // the rough cost of an array element besides its text

func (in *interp) set(to expr, v value) {
	switch t := to.(type) {
	case *varRef:
		if t.sp == spNF {
			in.setNF(v.num())
			return
		}
		if t.sp != spNone {
			in.charge(len(v.s) - len(in.sp[t.sp].s))
			in.sp[t.sp] = v
			switch t.sp {
			case spNR, spFNR, spRSTART, spRLENGTH:
				in.sp[t.sp] = num(v.num())
			case spFS, spOFS, spORS, spRS, spSUBSEP, spCONVFMT, spOFMT:
				in.sp[t.sp] = str(in.str(v))
			}
			return
		}
		c := in.cell(t)
		if c.arr != nil {
			fail(2, "line 1: illegal reference to array %s", t.name)
		}
		in.charge(len(v.s) - len(c.v.s))
		c.v = v
	case *fieldRef:
		in.setField(in.num(in.eval(t.i)), in.str(v))
	case *indexRef:
		in.store(in.arr(t.arr), in.key(t.sub), v)
	}
}

func (in *interp) store(a map[string]value, k string, v value) {
	old, had := a[k]
	if !had {
		in.charge(slot + len(k))
	}
	in.charge(len(v.s) - len(old.s))
	a[k] = v
}

func (in *interp) drop(a map[string]value, k string) {
	if v, ok := a[k]; ok {
		in.free(slot + len(k) + len(v.s))
		delete(a, k)
	}
}

func (in *interp) empty(a map[string]value) {
	for k := range a {
		in.step(1)
		in.drop(a, k)
	}
}

// Expressions.

func b2n(b bool) value {
	if b {
		return num(1)
	}
	return num(0)
}

func (in *interp) eval(x expr) value {
	if in.depth++; in.depth > maxNesting {
		fail(2, "function call nesting too deep")
	}
	in.step(1)
	v := in.eval1(x)
	in.depth--
	return v
}

func (in *interp) eval1(x expr) value {
	switch x := x.(type) {
	case numLit:
		return num(float64(x))
	case strLit:
		return str(string(x))
	case regexLit:
		return b2n(in.match(in.re(string(x)), in.record()))
	case *varRef:
		return in.get(x)
	case *group1:
		return in.eval(x.x)
	case *fieldRef:
		return in.field(in.num(in.eval(x.i)))
	case *indexRef:
		a, k := in.arr(x.arr), in.key(x.sub)
		v, ok := a[k]
		if !ok {
			in.store(a, k, v)
		}
		return v
	case *unary:
		v := in.eval(x.x)
		switch x.op {
		case "!":
			return b2n(!v.bool())
		case "-":
			return num(-in.num(v))
		}
		return num(in.num(v))
	case *binary:
		return in.binary(x)
	case *ternary:
		if in.eval(x.c).bool() {
			return in.eval(x.x)
		}
		return in.eval(x.y)
	case *assign:
		v := in.eval(x.x)
		if x.op != "" {
			v = num(arith(x.op, in.num(in.eval(x.to)), in.num(v)))
		}
		in.set(x.to, v)
		return v
	case *incDec:
		old := in.num(in.eval(x.to))
		in.set(x.to, num(old+x.by))
		if x.post {
			return num(old)
		}
		return num(old + x.by)
	case *inExpr:
		_, ok := in.arr(x.arr)[in.key(x.sub)]
		return b2n(ok)
	case *call:
		return in.call(x)
	case *builtin:
		return in.builtin(x)
	case *getline:
		return num(in.getline(x))
	case *group:
		return str(in.key(x.list))
	}
	return value{}
}

func (in *interp) match(re *rx.Regexp, s string) bool {
	in.step(1 + len(s)/8)
	return re.MatchString(s)
}

func arith(op string, a, b float64) float64 {
	switch op {
	case "+":
		return a + b
	case "-":
		return a - b
	case "*":
		return a * b
	case "/":
		return a / b // inf or nan for a zero
	case "%":
		return math.Mod(a, b)
	}
	return libm.Pow(a, b)
}

func (in *interp) binary(x *binary) value {
	switch x.op {
	case "&&":
		return b2n(in.eval(x.x).bool() && in.eval(x.y).bool())
	case "||":
		return b2n(in.eval(x.x).bool() || in.eval(x.y).bool())
	case "~", "!~":
		s := in.str(in.eval(x.x))
		return b2n(in.match(in.reOf(x.y), s) == (x.op == "~"))
	}
	a, b := in.eval(x.x), in.eval(x.y)
	switch x.op {
	case " ":
		s, t := in.str(a), in.str(b)
		in.sized(len(s) + len(t))
		return str(s + t)
	case "<", "<=", "==", "!=", ">", ">=":
		var c int
		if a.k != kStr && b.k != kStr {
			switch {
			case a.n < b.n:
				c = -1
			case a.n > b.n:
				c = 1
			}
		} else {
			s, t := in.str(a), in.str(b)
			in.step(min(len(s), len(t)) / 64)
			c = strings.Compare(s, t)
		}
		switch x.op {
		case "<":
			return b2n(c < 0)
		case "<=":
			return b2n(c <= 0)
		case "==":
			return b2n(c == 0)
		case "!=":
			return b2n(c != 0)
		case ">":
			return b2n(c > 0)
		}
		return b2n(c >= 0)
	}
	return num(arith(x.op, in.num(a), in.num(b)))
}

func (in *interp) call(c *call) value {
	if in.calls++; in.calls > 1000 {
		fail(2, "function call nesting too deep")
	}
	f := make([]*cell, len(c.fn.params))
	for i := range f {
		f[i] = &cell{}
		if i >= len(c.args) {
			continue
		}
		if v, ok := c.args[i].(*varRef); ok && v.sp == spNone {
			from := in.cell(v)
			for u := from; u != nil && from.arr == nil; u = u.up {
				from.arr = u.arr
			}
			f[i].arr, f[i].v = from.arr, from.v
			if from.arr == nil && from.v.k == kUninit {
				f[i].up = from
			}
		} else {
			f[i].v = in.eval(c.args[i])
		}
		in.charge(len(f[i].v.s))
	}
	was := in.frame
	in.frame, in.ret = f, value{}
	ct := in.block(c.fn.body)
	in.frame = was
	in.calls--
	for i, l := range f {
		if i >= len(c.args) && l.arr != nil { // nobody else has it
			in.empty(l.arr)
		}
		in.free(len(l.v.s))
	}
	if ct == ctlExit {
		panic(exiting{})
	}
	if ct == ctlNext || ct == ctlNextFile {
		fail(2, "next used in a function")
	}
	r := in.ret
	in.ret = value{}
	return r
}

// exiting unwinds an exit made inside a function.
type exiting struct{}

func (in *interp) arg(b *builtin, i int) value {
	if i >= len(b.args) {
		return value{}
	}
	return in.eval(b.args[i])
}

func (in *interp) builtin(b *builtin) value {
	n := func(i int) float64 { return in.num(in.arg(b, i)) }
	s := func(i int) string { return in.str(in.arg(b, i)) }
	switch b.name {
	case "length":
		if len(b.args) == 0 {
			return num(float64(len(in.record())))
		}
		if v, ok := b.args[0].(*varRef); ok && v.sp == spNone && in.isArray(v) {
			return num(float64(len(in.arr(v))))
		}
		return num(float64(len(s(0))))
	case "substr":
		t := s(0)
		return str(part(substr(t, n(1), n(2), len(b.args) > 2), len(t)))
	case "index":
		t, u := s(0), s(1)
		in.step(len(t) / 64)
		return num(float64(strings.Index(t, u) + 1))
	case "split":
		return in.splitCall(b)
	case "sub", "gsub":
		return in.sub(b)
	case "match":
		t := s(0)
		m := in.reOf(b.args[1]).FindStringIndex(t)
		in.step(len(t) / 8)
		st, l := 0.0, -1.0
		if m != nil {
			st, l = float64(m[0]+1), float64(m[1]-m[0])
		}
		in.sp[spRSTART], in.sp[spRLENGTH] = num(st), num(l)
		return num(st)
	case "sprintf":
		return str(in.sprintf("sprintf", b.args))
	case "sin":
		return num(libm.Sin(n(0)))
	case "cos":
		return num(libm.Cos(n(0)))
	case "atan2":
		return num(libm.Atan2(n(0), n(1)))
	case "exp":
		return num(libm.Exp(n(0)))
	case "log":
		return num(libm.Log(n(0)))
	case "sqrt":
		return num(math.Sqrt(n(0)))
	case "int":
		return num(math.Trunc(n(0)))
	case "rand":
		return num(in.rng.Float64())
	case "srand":
		old := in.seed
		in.seed = float64(in.cfg.Now().Unix())
		if len(b.args) > 0 {
			in.seed = n(0)
		}
		in.rng = rand.New(rand.NewPCG(math.Float64bits(in.seed), 1)) //nolint:gosec // awk's rand
		return num(old)
	case "tolower":
		t := s(0)
		in.sized(len(t))
		return str(mapASCII(t, 'A', 'Z'))
	case "toupper":
		t := s(0)
		in.sized(len(t))
		return str(mapASCII(t, 'a', 'z'))
	case "system":
		cmd := s(0)
		if in.cfg.Shell == nil || in.out.Flush() != nil {
			return num(127)
		}
		in.step(1000)
		return num(float64(in.cfg.Shell(in.ctx, cmd, strings.NewReader(""), in.cfg.Stdout)))
	case "close":
		return num(float64(in.close(s(0))))
	case "fflush":
		_ = in.out.Flush()
		return num(0)
	case "systime":
		return num(float64(in.cfg.Now().Unix()))
	case "strftime":
		f, at := "%c", in.cfg.Now()
		if len(b.args) > 0 {
			f = s(0)
		}
		if len(b.args) > 1 {
			at = time.Unix(int64(n(1)), 0).In(at.Location())
		}
		return str(cfmt.Time(f, at))
	}
	return value{}
}

func (in *interp) isArray(v *varRef) bool {
	for c := in.cell(v); c != nil; c = c.up {
		if c.arr != nil {
			return true
		}
	}
	return false
}

func mapASCII(s string, lo, hi byte) string {
	b := []byte(s)
	for i, c := range b {
		if c >= lo && c <= hi {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

// substr follows mawk 1.3.4 in what it does with a start before the text: the length grows by it.
func substr(s string, m, n float64, limited bool) string {
	m, n = math.Trunc(m), math.Trunc(n)
	if !limited {
		n = math.Inf(1)
	}
	if m < 1 {
		n -= m
		m = 1
	}
	end := math.Min(m+n, float64(len(s)+1))
	if !(m < end) {
		return ""
	}
	return s[int(m)-1 : int(end)-1]
}

func (in *interp) splitCall(b *builtin) value {
	s := in.str(in.eval(b.args[0]))
	v, ok := b.args[1].(*varRef)
	if !ok {
		fail(2, "type error in arg(2) in call to split")
	}
	fs := in.str(in.sp[spFS])
	if len(b.args) > 2 {
		x := b.args[2]
		if r, ok := x.(regexLit); ok {
			fs = string(r)
			if len(fs) == 1 && fs != "." && fs != "^" { // / / is one space, unlike " "
				fs = "[" + fs + "]"
			}
		} else {
			fs = in.str(in.eval(x))
		}
	}
	parts := in.splitText(s, fs)
	a := in.arr(v)
	in.empty(a)
	for i, p := range parts {
		in.step(1)
		in.store(a, strconv.Itoa(i+1), input(part(p, len(s))))
	}
	return num(float64(len(parts)))
}

func (in *interp) sub(b *builtin) value {
	re := in.reOf(b.args[0])
	repl := in.str(in.eval(b.args[1]))
	var to expr = &fieldRef{numLit(0)}
	if len(b.args) > 2 {
		to = b.args[2]
	}
	s := in.str(in.eval(to))
	in.step(1 + len(s)/8)
	limit := 1
	if b.name == "gsub" {
		limit = rx.MaxMatches
	}
	ms := re.FindAllStringIndex(s, limit)
	if len(ms) == 0 {
		return num(0)
	}
	o := in.build()
	i := 0
	for _, m := range ms {
		_, _ = o.WriteString(s[i:m[0]])
		for j := 0; j < len(repl); j++ {
			switch {
			case repl[j] == '\\' && j+1 < len(repl) && (repl[j+1] == '&' || repl[j+1] == '\\'):
				j++
				_ = o.WriteByte(repl[j])
			case repl[j] == '&':
				_, _ = o.WriteString(s[m[0]:m[1]])
			default:
				_ = o.WriteByte(repl[j])
			}
		}
		i = m[1]
	}
	_, _ = o.WriteString(s[i:])
	if lvalue(to) {
		in.set(to, str(in.built(o)))
	}
	return num(float64(len(ms)))
}

func (in *interp) sprintf(name string, args []expr) string {
	done := 0
	f := in.str(in.eval(args[0]))
	args = args[1:]
	o := in.build()
	next := func() value {
		if len(args) == 0 {
			if name == "printf" { // what came before is printed
				in.write(o.String())
			}
			trouble("not enough arguments passed to %s(\"%s\")", name, f)
		}
		v := in.eval(args[0])
		args = args[1:]
		return v
	}
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			_ = o.WriteByte(f[i])
			continue
		}
		if i+1 < len(f) && f[i+1] == '%' {
			_ = o.WriteByte('%')
			i++
			continue
		}
		s, n := cfmt.Parse(f[i+1:])
		if n == 0 { // it wants an argument whatever it is
			next()
			_, _ = o.WriteString(f[i:])
			break
		}
		done++
		if s.StarWidth {
			s.SetWidth(toInt(in.num(next())))
		}
		if s.StarPrec {
			s.SetPrec(toInt(in.num(next())))
		}
		switch s.Verb {
		case 'd', 'i', 'o', 'x', 'X', 'u':
			_, _ = o.WriteString(s.Int(toInt(in.num(next()))))
		case 'e', 'E', 'f', 'F', 'g', 'G', 'a', 'A':
			_, _ = o.WriteString(s.Float(in.num(next())))
		case 's':
			_, _ = o.WriteString(s.Str(in.str(next())))
		case 'c':
			v := next()
			c := in.str(v)
			if v.k == kNum {
				c = string([]byte{byte(toInt(v.n))})
			} else if len(c) > 1 {
				c = c[:1]
			} else if c == "" {
				c = "\x00"
			}
			s.Prec = -1
			_, _ = o.WriteString(s.Str(c))
		default:
			trouble("improper conversion(number %d) in %s(\"%s\")", done, name, f)
		}
		i += n
	}
	return in.built(o)
}

func toInt(f float64) int64 {
	switch {
	case math.IsNaN(f):
		return math.MinInt64
	case f >= math.MaxInt64:
		return math.MaxInt64
	case f <= math.MinInt64:
		return math.MinInt64
	}
	return int64(f)
}

// Statements.

func (in *interp) block(b block) ctl {
	for _, s := range b {
		if c := in.exec(s); c != ctlNone {
			return c
		}
	}
	return ctlNone
}

func (in *interp) exec(s stmt) ctl {
	in.step(1)
	lent := in.lent
	c := in.exec1(s)
	if in.lent != lent && c != ctlReturn { // whose value is the caller's
		in.repay(lent)
	}
	return c
}

func (in *interp) exec1(s stmt) (c ctl) {
	switch s := s.(type) {
	case *exprStmt:
		in.eval(s.x)
	case *printStmt:
		in.print(s)
	case block:
		return in.block(s)
	case *ifStmt:
		if in.eval(s.c).bool() {
			return in.exec(s.then)
		} else if s.alt != nil {
			return in.exec(s.alt)
		}
	case *loopStmt:
		if s.init != nil {
			in.exec(s.init)
		}
		lent := in.lent
		for first := true; ; first = false {
			if (!s.do || !first) && s.c != nil && !in.eval(s.c).bool() {
				return ctlNone
			}
			if c := in.exec(s.body); c == ctlBreak {
				return ctlNone
			} else if c != ctlNone && c != ctlContinue {
				return c
			}
			if s.post != nil {
				in.exec(s.post)
			}
			in.repay(lent)
			in.step(1)
		}
	case *forIn:
		a := in.arr(s.arr)
		in.charge(16 * len(a))
		in.lent += 16 * len(a)
		for _, k := range in.sortedKeys(a) {
			in.set(s.v, input(k))
			if c := in.exec(s.body); c == ctlBreak {
				return ctlNone
			} else if c != ctlNone && c != ctlContinue {
				return c
			}
		}
	case *deleteStmt:
		a := in.arr(s.arr)
		if s.sub != nil {
			in.drop(a, in.key(s.sub))
			return ctlNone
		}
		in.empty(a)
	case *jump:
		if s.x != nil {
			v := in.eval(s.x)
			if s.kind == ctlExit {
				in.status = int(toInt(v.num())) & 0xff
			} else {
				in.ret = v
			}
		}
		return s.kind
	}
	return ctlNone
}

// sortedKeys puts numbers first, in order: awk promises no order, and this one never surprises.
func (in *interp) sortedKeys(a map[string]value) []string {
	keys := make([]string, 0, len(a))
	for k := range a {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		x, y := keys[i], keys[j]
		in.step(1 + min(len(x), len(y))/64)
		a, e1 := strconv.Atoi(x[:min(len(x), 20)]) // more digits than that are no number either
		b, e2 := strconv.Atoi(y[:min(len(y), 20)])
		switch {
		case e1 == nil && e2 == nil && a != b:
			return a < b
		case (e1 == nil) != (e2 == nil):
			return e1 == nil
		}
		return x < y
	})
	return keys
}

func (in *interp) print(s *printStmt) {
	var text []string // not made one: the same megabyte may be in it a thousand times
	if s.format {
		text = []string{in.sprintf("printf", s.args)}
	} else {
		if len(s.args) == 0 {
			text = append(text, in.record())
		}
		for i, x := range s.args {
			if i > 0 {
				text = append(text, in.str(in.sp[spOFS]))
			}
			text = append(text, in.out1(in.eval(x)))
		}
		text = append(text, in.str(in.sp[spORS]))
	}
	write := func() {
		for _, t := range text {
			in.write(t)
		}
	}
	if s.op == "" {
		write()
		return
	}
	name := in.str(in.eval(s.dest))
	if s.op != "|" && (name == "/dev/stdout" || name == "-") {
		write()
		return
	}
	o := in.outputs[name]
	if o == nil {
		if len(in.outputs) >= maxStreams {
			fail(2, "program limit exceeded: open files")
		}
		o = &output{op: s.op}
		in.outputs[name] = o
		in.order = append(in.order, name)
		if s.op == ">" {
			if err := in.create(name, nil, false); err != nil {
				fail(2, "cannot open \"%s\" for output (%s)", name, err)
			}
		}
	}
	for _, t := range text {
		in.charge(len(t))
		in.step(1 + len(t)/64)
		o.buf.WriteString(t)
	}
}

func (in *interp) create(name string, data []byte, app bool) error {
	if in.cfg.Create == nil {
		return nil
	}
	return in.cfg.Create(name, data, app)
}

// close finishes a stream: what was printed to a command runs it now.
func (in *interp) close(name string) int {
	st := -1
	if r := in.inputs[name]; r != nil {
		delete(in.inputs, name)
		in.free(r.size)
		st = r.status
	}
	o := in.outputs[name]
	if o == nil {
		return st
	}
	delete(in.outputs, name)
	in.free(o.buf.Len())
	if o.op != "|" {
		if err := in.create(name, o.buf.Bytes(), true); err != nil {
			fail(2, "write failure (%s)", err)
		}
		return 0
	}
	if in.cfg.Shell == nil || in.out.Flush() != nil {
		return -1
	}
	return in.cfg.Shell(in.ctx, name, &o.buf, in.cfg.Stdout)
}

// getline returns 1, 0 at the end, or -1 when the source cannot be read.
func (in *interp) getline(g *getline) float64 {
	var rec string
	ok := false
	switch {
	case g.cmd != nil || g.file != nil:
		x := g.cmd
		if x == nil {
			x = g.file
		}
		name := in.str(in.eval(x))
		r := in.inputs[name]
		if r == nil {
			if len(in.inputs) >= maxStreams {
				fail(2, "program limit exceeded: open files")
			}
			r = &records{}
			if g.cmd != nil {
				if in.cfg.Shell == nil || in.out.Flush() != nil {
					return -1
				}
				b := &capped{}
				r.status = in.cfg.Shell(in.ctx, name, strings.NewReader(""), b)
				r.r = bytes.NewReader(b.b)
				r.size = len(b.b)
				in.charge(r.size)
			} else {
				f, err := in.open(name)
				if err != nil {
					return -1
				}
				r.r = f
			}
			in.inputs[name] = r
		}
		if rec, ok = r.next(in); !ok {
			return 0
		}
		if g.cmd != nil {
			in.sp[spNR] = num(in.sp[spNR].n + 1)
		}
	default:
		if rec, ok = in.nextRecord(); !ok {
			return 0
		}
	}
	if g.to != nil {
		in.set(g.to, input(rec))
	} else {
		in.setRecord(rec)
	}
	return 1
}

// capped keeps the first few megabytes a command prints.
type capped struct{ b []byte }

func (c *capped) Write(p []byte) (int, error) {
	if len(c.b)+len(p) > maxMemory/4 {
		return 0, io.ErrShortWrite
	}
	c.b = append(c.b, p...)
	return len(p), nil
}

func (in *interp) open(name string) (io.Reader, error) {
	if name == "-" || name == "/dev/stdin" {
		return in.cfg.Stdin, nil
	}
	if in.cfg.Open == nil {
		return nil, fmt.Errorf("No such file or directory") //nolint:staticcheck // the text the tools print
	}
	return in.cfg.Open(name)
}

// nextRecord reads the main input: each file in ARGV, or standard input.
func (in *interp) nextRecord() (string, bool) {
	for {
		if in.cur == nil {
			if !in.nextFile() {
				return "", false
			}
		}
		if rec, ok := in.cur.next(in); ok {
			in.sp[spNR] = num(in.sp[spNR].n + 1)
			in.sp[spFNR] = num(in.sp[spFNR].n + 1)
			return rec, true
		}
		in.cur = nil
	}
}

func (in *interp) nextFile() bool {
	argv := in.global("ARGV")
	argc := in.global("ARGC").cell.v.num()
	for in.argi++; float64(in.argi) < argc; in.argi++ {
		in.step(1)
		v, ok := in.arr(argv)[strconv.Itoa(in.argi)]
		a := in.str(v)
		if !ok || a == "" {
			continue
		}
		if k, t, ok := strings.Cut(a, "="); ok && isName(k) {
			in.assignText(k, t)
			continue
		}
		f, err := in.open(a)
		if err != nil {
			fail(2, "cannot open \"%s\" (%s)", a, err)
		}
		in.usedArg = true
		in.cur = &records{r: f}
		in.sp[spFILENAME], in.sp[spFNR] = str(a), num(0)
		return true
	}
	if in.usedArg {
		return false
	}
	in.usedArg = true
	in.cur = &records{r: in.cfg.Stdin}
	in.sp[spFILENAME] = str("-")
	return true
}

// isName reports whether s can name a variable.
func isName(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlpha(s[i]) && (i == 0 || !isDigit(s[i])) {
			return false
		}
	}
	return s != ""
}

// records splits a stream by RS.
type records struct {
	r      io.Reader
	buf    []byte
	eof    bool
	status int
	size   int // what it was charged
}

func (r *records) more(in *interp) {
	if r.eof {
		return
	}
	in.step(8)
	if in.ctx.Err() != nil {
		fail(137, "")
	}
	// Someone typing at us sees the answers before we wait for the next line.
	if in.out.Flush() != nil {
		fail(2, "")
	}
	var b [16 << 10]byte
	n, err := r.r.Read(b[:])
	if grow := len(r.buf) + n - r.size; grow > 0 {
		in.charge(grow)
		r.size += grow
	}
	r.buf = append(r.buf, b[:n]...)
	if err != nil {
		r.eof = true
	}
}

func (r *records) next(in *interp) (string, bool) {
	rs := in.str(in.sp[spRS])
	para := rs == ""
	from, window := 0, 1<<10 // a regular expression gets that much at first: a record is most often short
	for {
		if para {
			i := 0
			for i < len(r.buf) && r.buf[i] == '\n' {
				i++
			}
			r.buf = r.buf[i:]
		}
		at, end, seen := -1, 0, len(r.buf)-from // what was looked at, and is paid for: not all of the buffer for each line
		switch {
		case para:
			if i := bytes.Index(r.buf, []byte("\n\n")); i >= 0 {
				at, end, seen = i, i+2, i
			}
		case len(rs) == 1:
			if i := bytes.IndexByte(r.buf[from:], rs[0]); i >= 0 {
				at, end, seen = from+i, from+i+1, i
			}
			from = len(r.buf)
		default:
			// A match that touches the end of the buffer might go on.
			for re := in.re(rs); ; window *= 4 {
				b := r.buf[:min(window, len(r.buf))]
				seen = len(b)
				if m := re.FindIndex(b); m != nil && m[1] > m[0] && (m[1] < len(b) || len(b) == len(r.buf) && r.eof) {
					at, end = m[0], m[1]
				}
				if at >= 0 || len(b) == len(r.buf) {
					break
				}
				in.step(1 + seen/64)
			}
		}
		in.step(1 + seen/64)
		if at < 0 && len(r.buf) > maxString {
			at, end = len(r.buf), len(r.buf)
		}
		if at < 0 && r.eof {
			if len(r.buf) == 0 {
				return "", false
			}
			at, end = len(r.buf), len(r.buf)
			if para && r.buf[at-1] == '\n' {
				at--
			}
		}
		if at >= 0 {
			s := string(r.buf[:at])
			r.buf = r.buf[end:]
			in.step(1 + at/64)
			return s, true
		}
		r.more(in)
	}
}

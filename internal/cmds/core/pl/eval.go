package pl

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
)

// Host is where the program runs. Nothing in this package reaches further than these.
type Host struct {
	Ctx      context.Context
	Out, Err func(s string) error
	In       func() (string, error) // a line, with its end
	Sleep    func(d time.Duration) bool
	Now      func() time.Time
	Do       func(args, env []string, shell, capture bool) (string, int) // with what the program changed in the environment
	Read     func(name string) (string, error)
	Save     func(name, data string, end bool) error
	Test     func(op byte, name string) any // a file test
	File     func(op string, args []string) error
	Glob     func(pattern string) []string
	List     func(dir string) ([]string, error)
	Dial     func(host, port string) error // nothing is dialled, but it is recorded and takes its time
	Code     func(src string)              // told of code made at run time
	Unknown  func(what string)             // told of what this package cannot do
	TTY      func(fd int) bool
	Env      []string
	Dir      func() string
	Name     string // of the machine
	PID      int
	Seed     uint64
}

type (
	cell struct{ v any }
	arr  struct{ l []any }
	hash struct {
		m    map[string]any
		keys []string
		at   int // of each
	}
	code struct {
		name string
		body *node
		env  *scope
	}
	regex struct {
		re   *rx.Regexp
		text string
	}
	// object is a reference that was blessed.
	object struct {
		ref   any
		class string
	}
	// fault is $!, a number and a text at once.
	fault struct {
		n int
		s string
	}
	file struct {
		name string
		data string // still to be read
		held strings.Builder
		path string
		pipe string // the command it is written to
		std  int    // 0, 1 or 2 for the standard ones, or -1
		out  bool
		open bool
		eof  bool
		line int
		dir  []string
	}
)

type scope struct {
	vars map[string]any
	up   *scope
}

type (
	died   struct{ v any }
	leave  struct{ status int }
	jump   struct{ k, label string }
	result struct{ l []any }
)

// Interp is one running program.
type Interp struct {
	Host
	Argv   []string
	Inputs []string // files of <>, set from Argv when the program starts
	file   string
	global *scope
	env    *scope
	subs   map[string]*code
	files  map[string]*file
	ends   []*node
	undo   []func() // what local has to put back
	held   []byte
	depth  int
	steps  int
	room   int
	lent   int // of what was charged, for lists that are gone when their statement is over
	meter  budget.Meter
	line   int
	caps   []string // of the last match
	pos    map[*cell]int
	regs   map[string]*rx.Regexp
	list1  bool // whether the running sub was called for a list
	source *file
	last   *file // what was read from
	loops  bool  // -n or -p
	rnd    uint64
	lines  bool // -l
	Say    bool
}

const (
	memory  = 64 << 20
	maxText = 8 << 20
	freely  = 3_000_000
	maxLine = 128 << 10 // of a command: a longer one the kernel refuses
)

func New(h Host, name string, argv []string) *Interp {
	in := &Interp{Host: h, file: name, Argv: argv, subs: map[string]*code{}, files: map[string]*file{}, pos: map[*cell]int{}, regs: map[string]*rx.Regexp{}, room: memory, rnd: h.Seed | 1}
	in.global = &scope{vars: map[string]any{}}
	in.env = in.global
	for i, n := range []string{"STDIN", "STDOUT", "STDERR"} {
		in.files[n] = &file{name: n, std: i, out: i > 0, open: true}
	}
	l := &arr{}
	for _, a := range argv {
		l.l = append(l.l, a)
	}
	in.global.vars["@ARGV"] = l
	e := newHash()
	for _, kv := range h.Env {
		k, v, _ := strings.Cut(kv, "=")
		e.set(k, v)
	}
	in.global.vars["%ENV"] = e
	for k, v := range map[string]any{"0": name, "$": int64(h.PID), ",": nil, "\\": nil, "/": "\n", ";": "\x1c", "\"": " ", "]": 5.038002, "^O": "linux", "^T": h.Now().Unix(), "^W": int64(0), "^V": "v5.38.2", "^X": "/usr/bin/perl", "@": "", "!": fault{}, "?": int64(0), "|": int64(0), "(": "0 0", ")": "0 0", "<": int64(0), ">": int64(0)} {
		in.global.vars["$"+k] = &cell{v}
	}
	inc := &arr{}
	for _, d := range strings.Fields("/etc/perl /usr/local/lib/x86_64-linux-gnu/perl/5.38.2 /usr/local/share/perl/5.38.2 /usr/lib/x86_64-linux-gnu/perl5/5.38 /usr/share/perl5 /usr/lib/x86_64-linux-gnu/perl-base /usr/lib/x86_64-linux-gnu/perl/5.38 /usr/share/perl/5.38 /usr/local/lib/site_perl") {
		inc.l = append(inc.l, d)
	}
	in.global.vars["@INC"] = inc
	return in
}

func newHash() *hash { return &hash{m: map[string]any{}} }

func (h *hash) set(k string, v any) {
	if _, ok := h.m[k]; !ok {
		h.keys = append(h.keys, k)
	}
	h.m[k] = v
}

func (h *hash) del(k string) any {
	v, ok := h.m[k]
	if ok {
		delete(h.m, k)
		i := slices.Index(h.keys, k)
		h.keys = slices.Delete(h.keys, i, i+1)
	}
	return v
}

// Options are the switches that put a loop around the program.
type Options struct {
	Loop, Print, Split bool
	Sep                string // what to split at
	Lines              bool   // -l
	Slurp              bool   // -0777
	Paragraph          bool   // -00
	NUL                bool   // -0
	InPlace            bool
	Backup             string
	Check              bool
	Modules            []string
	Say                bool
}

// Run runs a program and returns its status.
func (in *Interp) Run(src string, o Options) (status int) {
	var prog *node
	status, ok := in.guard(func() {
		p := &parser{ask: in.charge, src: src, file: in.file, first: 1, subs: map[string]bool{}, say: o.Say}
		for _, m := range o.Modules {
			q := &parser{src: m + ";", file: in.file, subs: p.subs, mine: []map[string]bool{{}}}
			q.use("use")
			p.strict = p.strict || q.strict
		}
		prog = p.program()
	})
	if !ok {
		return status
	}
	if o.Check {
		_ = in.Err(in.file + " syntax OK\n")
		return 0
	}
	if o.Lines {
		in.lines = true
		in.get("$\\").(*cell).v = "\n"
	}
	switch rs := in.get("$/").(*cell); {
	case o.Slurp:
		rs.v = nil
	case o.Paragraph:
		rs.v = ""
	case o.NUL:
		rs.v = "\x00"
	}
	status, _ = in.guard(func() {
		in.hoist(prog)
		if !o.Loop {
			in.run(prog)
			return
		}
		in.loop(prog, o)
	})
	for i := len(in.ends) - 1; i >= 0; i-- {
		if st, ok := in.guard(func() { in.run(in.ends[i]) }); !ok {
			status = st
		}
	}
	_, _ = in.guard(func() {
		for _, f := range in.files {
			in.close(f)
		}
	})
	_ = in.flush()
	return status
}

// unknown tells the Host of what is missing here, with the line of the program.
func (in *Interp) unknown(what string) {
	if in.Unknown != nil {
		in.Unknown(what)
	}
}

func (in *Interp) guard(f func()) (status int, ok bool) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case jump, result:
		case giveUp:
			in.unknown("line " + strconv.Itoa(in.line))
			_ = in.flush()
			_ = in.Err("Out of memory in perl:util:safesysmalloc\n")
			status, ok = 1, false
		case leave:
			status, ok = e.status, false
		case *syntax:
			if status = 255; strings.HasPrefix(e.text, "Can't locate") {
				status = 2
			}
			in.unknown(strings.TrimSuffix(e.text, "\x00")) // it may be the program's mistake, or this package's
			text := strings.TrimSuffix(e.text, "\x00")
			if text == e.text && !strings.HasPrefix(text, "Can't find") && !strings.Contains(text, "not terminated") {
				if strings.Contains(text, "syntax error") {
					text = strings.TrimSuffix(text, ".")
				}
				text += "\nExecution of " + in.file + " aborted due to compilation errors."
			}
			_ = in.Err(text + "\n")
			ok = false
		case *died:
			_ = in.Err(in.str(e.v))
			if status, ok = 255, false; in.get("$!").(*cell).v.(fault).n != 0 {
				status = in.get("$!").(*cell).v.(fault).n
			}
		default:
			panic(e)
		}
	}()
	f()
	return 0, true
}

func (in *Interp) loop(prog *node, o Options) {
	def := in.get("$_").(*cell)
	in.loops = true
	in.inputs()
	for _, name := range append([]string{}, in.Inputs...) {
		in.source = nil
		in.Inputs = []string{name}
		if o.InPlace {
			s, err := in.Read(name)
			if err != nil {
				_ = in.Err(fmt.Sprintf("Can't open %s: %s.\n", name, in.errText(err)))
				continue
			}
			if o.Backup != "" {
				_ = in.Save(name+o.Backup, s, false)
			}
			in.source = &file{name: name, data: s, std: -1, open: true}
			in.Inputs = nil
		}
		out := in.build()
		was := in.Out
		held := in.held
		if o.InPlace {
			in.held = nil
			in.Out = func(s string) error { out.WriteString(s); return nil }
		}
		done := false
		for !done {
			l, ok := in.readLine(nil)
			if !ok {
				break
			}
			def.v = l
			if in.lines {
				def.v = strings.TrimSuffix(l, "\n")
			}
			if o.Split {
				f := &arr{}
				for _, w := range in.fields(in.str(def.v), o.Sep) {
					f.l = append(f.l, w)
				}
				in.global.vars["@F"] = f
			}
			next := in.once("", func() { in.run(prog) })
			if done = next == "last"; o.Print && !done {
				in.print(in.str(def.v) + in.str(in.get("$\\").(*cell).v))
			}
			in.step(10)
		}
		if o.InPlace {
			_ = in.flush()
			in.Out, in.held = was, held
			if err := in.Save(name, out.String(), false); err != nil {
				_ = in.Err(fmt.Sprintf("Can't do inplace edit on %s: %s.\n", name, in.errText(err)))
			}
		}
		if done {
			break
		}
	}
}

func (in *Interp) fields(s, sep string) []string {
	if sep == "" || sep == " " {
		var l []string
		for f := range strings.FieldsSeq(s) {
			in.charge(32)
			l = append(l, f)
		}
		return l
	}
	re := in.compile(strings.TrimSuffix(strings.TrimPrefix(sep, "/"), "/"), "")
	var l []string
	at := 0
	for _, m := range re.FindAllStringIndex(s, 1<<16) {
		in.charge(32)
		if m[1] == m[0] {
			continue
		}
		l = append(l, s[at:m[0]])
		at = m[1]
	}
	return append(l, s[at:])
}

func (in *Interp) step(n int) {
	if in.steps += n; in.steps < freely && in.steps&1023 > n && !budget.Tight() {
		return
	}
	if budget.Rest(in.Ctx) != nil {
		in.held = nil
		panic(leave{130})
	}
	if in.steps > freely {
		in.steps = freely - 20_000
		if !in.Sleep(50 * time.Millisecond) {
			in.held = nil
			panic(leave{130})
		}
	}
}

// charge takes n bytes of what the program may have, before they are made. Whatever makes text asks sized or writes to a
// build; what copies a list for the length of a statement asks lend.
func (in *Interp) charge(n int) {
	in.step(1 + n/256)
	if in.room -= n; in.room < 0 || !in.meter.Take(in.Ctx, n) {
		in.broke()
	}
}

func (in *Interp) broke() {
	_ = in.Err("Out of memory!\n")
	panic(leave{1})
}

// touch counts the reading of n bytes.
func (in *Interp) touch(n int) { in.step(n / 256) }

// sized charges for a text of n bytes.
func (in *Interp) sized(n int) {
	if n > maxText {
		in.broke()
	}
	in.charge(n)
}

// lend charges n bytes until the end of the statement.
func (in *Interp) lend(n int) {
	in.charge(n)
	in.lent += n
}

// repay gives back what was lent since it was lent.
func (in *Interp) repay(lent int) {
	if n := in.lent - lent; n > 0 {
		in.lent = lent
		in.room += n
		in.meter.Back(n)
	}
}

// build begins a text that grows, and built ends it.
func (in *Interp) build() *budget.Text {
	return budget.NewText(in.Ctx, maxText, func(err error) {
		if !errors.Is(err, budget.ErrLong) && !errors.Is(err, budget.ErrSpent) {
			in.held = nil
			panic(leave{130})
		}
		in.broke()
	})
}

func (in *Interp) built(b *budget.Text) string {
	s := b.String()
	in.charge(len(s))
	return s
}

func (in *Interp) concat(a, b, c string) string {
	in.sized(len(a) + len(b) + len(c))
	return a + b + c
}

func (in *Interp) die(format string, a ...any) {
	n := len(format)
	for _, x := range a {
		if s, ok := x.(string); ok {
			n += len(s)
		}
	}
	in.sized(n)
	panic(&died{fmt.Sprintf(format, a...) + fmt.Sprintf(" at %s line %d.\n", in.file, in.line)})
}

func (in *Interp) flush() error {
	s := string(in.held)
	in.held = in.held[:0]
	if s == "" {
		return nil
	}
	return in.Out(s)
}

// sh runs a command line and sets $?. One without anything for a shell in it is started without one.
func (in *Interp) sh(line string, capture bool) (string, int) {
	words, shell := []string{line}, true
	if w := strings.Fields(line[:min(len(line), maxLine)]); len(line) < maxLine && len(w) > 0 && !strings.ContainsAny(line, "$&*(){}[]'\";\\|?<>~`\n") && !strings.Contains(w[0], "=") && w[0] != "exec" {
		words, shell = w, false
	}
	out, st := in.Do(words, in.changed(), shell, capture)
	in.step(1024)
	in.get("$?").(*cell).v = int64(st << 8)
	if st == 127 && !shell {
		in.get("$!").(*cell).v = fault{2, "No such file or directory"}
		in.get("$?").(*cell).v = int64(-1)
	}
	return out, st
}

// changed is what the program did to its environment.
func (in *Interp) changed() (l []string) {
	h := in.get("%ENV").(*hash)
	for _, k := range h.keys {
		if kv := k + "=" + in.str(h.m[k]); !slices.Contains(in.Env, kv) {
			l = append(l, kv)
		}
	}
	return l
}

func (in *Interp) print(s string) {
	in.charge(len(s) / 8)
	if len(s) > 8192 { // no copy of what is long
		if in.flush() != nil || in.Out(s) != nil {
			panic(leave{141})
		}
		return
	}
	if in.held = append(in.held, s...); len(in.held) > 8192 || in.TTY(1) || in.truth(in.get("$|").(*cell).v) {
		if in.flush() != nil {
			panic(leave{141})
		}
	}
}

// Variables.

func (in *Interp) find(name string) (any, bool) {
	for s := in.env; s != nil; s = s.up {
		if v, ok := s.vars[name]; ok {
			return v, true
		}
	}
	v, ok := in.global.vars[name]
	return v, ok
}

// get is the variable of a name, made when it is not there.
func (in *Interp) get(name string) any {
	if v, ok := in.find(name); ok {
		return v
	}
	v := fresh(name[0])
	in.charge(64)
	in.global.vars[name] = v
	return v
}

func fresh(sigil byte) any {
	switch sigil {
	case '@':
		return &arr{}
	case '%':
		return newHash()
	}
	return &cell{}
}

// hoist finds the subs first, for they may be called before they are written.
func (in *Interp) hoist(n *node) {
	for _, x := range n.a {
		if x != nil && x.k == "end" {
			in.ends = append(in.ends, x.a[0])
		} else if x != nil && (x.k == "sub" || x.k == "block") {
			if x.k == "sub" {
				in.subs[x.s] = &code{name: x.s, body: x.a[0], env: in.global}
			} else {
				in.hoist(x)
			}
		}
	}
}

func (in *Interp) deeper() func() {
	if in.depth++; in.depth > 2000 {
		_ = in.Err("Out of memory!\n")
		panic(leave{1})
	}
	return func() { in.depth-- }
}

// scoped runs f with variables of its own.
func (in *Interp) scoped(f func()) {
	was, undo := in.env, len(in.undo)
	in.env = &scope{vars: map[string]any{}, up: was}
	defer func() {
		in.env = was
		for len(in.undo) > undo {
			in.undo[len(in.undo)-1]()
			in.undo = in.undo[:len(in.undo)-1]
		}
	}()
	f()
}

// run runs statements, and gives what the last one was.
func (in *Interp) run(b *node) (last []any) {
	for i, n := range b.a {
		in.step(1)
		in.line = n.line
		if i == len(b.a)-1 && in.value(n) {
			return in.eval(n, in.list1) // what was lent for it goes on until the statement round this block ends
		}
		lent := in.lent
		in.stmt(n)
		in.repay(lent)
	}
	return nil
}

func (in *Interp) value(n *node) bool {
	switch n.k {
	case "bare", "if", "while", "dowhile", "cfor", "foreach", "sub", "end", "use", "return", "last", "next", "block":
		return n.k == "if"
	}
	return true
}

// once runs the inside of a loop and says how it ended: "", "next" or "last".
func (in *Interp) once(label string, f func()) (how string) {
	env, depth, lent := in.env, in.depth, in.lent
	defer func() {
		in.repay(lent)
		if r := recover(); r != nil {
			j, ok := r.(jump)
			if !ok || j.label != "" && j.label != label {
				panic(r)
			}
			how, in.env, in.depth = j.k, env, depth
		}
	}()
	f()
	return ""
}

func (in *Interp) stmt(n *node) {
	defer in.deeper()()
	switch n.k {
	case "bare":
		in.once("", func() { in.scoped(func() { in.run(n.a[0]) }) })
	case "block":
		lent := in.lent
		in.scoped(func() { in.run(n) })
		in.repay(lent)
	case "if":
		if in.truth(in.scalar(n.a[0])) {
			in.stmt(n.a[1])
		} else if len(n.a) > 2 {
			in.stmt(n.a[2])
		}
	case "while":
		for {
			c := n.a[0]
			if c.k == "read" { // the line goes to $_
				c = &node{k: "defined", a: []*node{{k: "assign", a: []*node{{k: "$", s: "_"}, c}}}}
			} else if c.k == "assign" && (c.a[1].k == "read" || c.a[1].k == "fn" && (c.a[1].s == "shift" || c.a[1].s == "readdir")) && c.a[0].k != "paren" && (c.a[0].k != "my" || c.a[0].v != true) {
				c = &node{k: "defined", a: []*node{c}}
			}
			stop, lent := false, in.lent
			in.scoped(func() {
				if stop = !in.truth(in.scalar(c)); !stop {
					stop = in.once(n.s, func() { in.stmt(n.a[1]) }) == "last"
				}
			})
			if in.step(1); stop {
				return
			}
			if len(n.a) > 2 {
				in.stmt(n.a[2])
			}
			in.repay(lent)
		}
	case "dowhile":
		for lent := in.lent; ; in.repay(lent) {
			in.eval(n.a[1], false)
			if in.step(1); !in.truth(in.scalar(n.a[0])) {
				return
			}
		}
	case "cfor":
		in.scoped(func() {
			if n.a[0] != nil {
				in.eval(n.a[0], true)
			}
			for lent := in.lent; n.a[1] == nil || in.truth(in.scalar(n.a[1])); in.repay(lent) {
				if in.once(n.s, func() { in.stmt(n.a[3]) }) == "last" {
					return
				}
				if in.step(1); n.a[2] != nil {
					in.eval(n.a[2], true)
				}
			}
		})
	case "foreach":
		in.foreach(n)
	case "sub":
		in.subs[n.s] = &code{name: n.s, body: n.a[0], env: in.env}
	case "end": // kept for later by hoist
	case "use":
		if n.s == "constant" && n.a != nil {
			l := in.eval(n.a[0], true)
			in.charge(16 * len(l))
			c := &node{k: "values", v: slices.Clone(l[1:])}
			in.subs[in.str(l[0])] = &code{body: &node{k: "block", a: []*node{c}}, env: in.global}
		}
	default:
		in.eval(n, false)
	}
}

func (in *Interp) foreach(n *node) {
	src := n.a[1]
	for (src.k == "paren" || src.k == "list") && len(src.a) == 1 {
		src = src.a[0]
	}
	var from *arr // changing the variable changes these
	var l []any
	if src.k == "@" || src.k == "@*" {
		from = in.array(src)
		in.lend(16 * len(from.l))
		l = slices.Clone(from.l)
	} else {
		l = in.eval(n.a[1], true)
	}
	name := "$_"
	mine := false
	if v := n.a[0]; v != nil {
		if mine = v.k == "my"; mine {
			v = v.a[0]
		}
		name = "$" + v.s
	}
	in.scoped(func() {
		c := &cell{}
		if mine {
			in.env.vars[name] = c
		} else {
			old := in.get(name)
			at := in.global
			for s := in.env; s != nil; s = s.up {
				if _, ok := s.vars[name]; ok {
					at = s
					break
				}
			}
			at.vars[name] = c
			defer func() { at.vars[name] = old }()
		}
		for i, v := range l {
			c.v = v
			if mine { // each round has its own, for closures
				c = &cell{v}
				in.env.vars[name] = c
			}
			how := in.once(n.s, func() { in.stmt(n.a[2]) })
			if from != nil && i < len(from.l) {
				from.l[i] = c.v
			}
			if in.step(1); how == "last" {
				return
			}
		}
	})
}

// Values.

func (in *Interp) truth(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case string:
		return v != "" && v != "0"
	case int64:
		return v != 0
	case float64:
		return v != 0
	case fault:
		return v.n != 0
	}
	return true
}

func (in *Interp) str(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float64:
		switch {
		case math.IsInf(v, 1):
			return "Inf"
		case math.IsInf(v, -1):
			return "-Inf"
		case math.IsNaN(v):
			return "NaN"
		case v == math.Trunc(v) && math.Abs(v) < 1e15:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		s, _ := cfmt.Parse(".15g")
		return s.Float(v)
	case fault:
		return v.s
	case *regex:
		return v.text
	case *object:
		return v.class + "=" + in.str(v.ref)
	case *file:
		return "GLOB(0x" + in.address(v) + ")"
	}
	return kind(v) + "(0x" + in.address(v) + ")"
}

func (in *Interp) address(v any) string {
	h := uint64(14695981039346656037) ^ in.Seed
	for _, c := range fmt.Sprintf("%p", v) {
		h = (h ^ uint64(c)) * 1099511628211
	}
	return fmt.Sprintf("5%011x", h>>21&0xffffffffff8|8)[:12]
}

func kind(v any) string {
	switch v := v.(type) {
	case *arr:
		return "ARRAY"
	case *hash:
		return "HASH"
	case *code:
		return "CODE"
	case *cell:
		return "SCALAR"
	case *regex:
		return "Regexp"
	case *file:
		return "GLOB"
	case *object:
		return v.class
	}
	return ""
}

// num is a value as a number: an int64 when it is whole, else a float64.
func (in *Interp) num(v any) any {
	switch v := v.(type) {
	case int64, float64:
		return v
	case fault:
		return int64(v.n)
	case uint64:
		return whole(float64(v))
	case string:
		s := strings.TrimLeft(v, " \t\n")
		j, float := 0, false
		if j < len(s) && (s[j] == '-' || s[j] == '+') {
			j++
		}
		start := j
		for j < len(s) && digit(s[j]) {
			j++
		}
		if j < len(s) && s[j] == '.' {
			float = true
			for j++; j < len(s) && digit(s[j]); j++ {
			}
		}
		if j == start || j == start+1 && float {
			switch l := strings.ToLower(s[start:min(len(s), start+3)]); {
			case strings.HasPrefix(l, "inf"):
				return math.Inf(1 - 2*strings.Count(s[:start], "-"))
			case strings.HasPrefix(l, "nan"):
				return math.NaN()
			}
			return int64(0)
		}
		if j < len(s) && s[j]|0x20 == 'e' {
			k := j + 1
			if k < len(s) && (s[k] == '-' || s[k] == '+') {
				k++
			}
			if k < len(s) && digit(s[k]) {
				for float = true; k < len(s) && digit(s[k]); k++ {
				}
				j = k
			}
		}
		if in.touch(j); !float && j < 32 {
			if n, err := strconv.ParseInt(s[:j], 10, 64); err == nil {
				return n
			}
		}
		f, _ := strconv.ParseFloat(s[:min(j, 400)], 64)
		return f
	case nil:
		return int64(0)
	}
	n, _ := strconv.ParseInt(in.address(v), 16, 64)
	return n
}

func (in *Interp) float(v any) float64 {
	switch n := in.num(v).(type) {
	case int64:
		return float64(n)
	case float64:
		return n
	}
	return 0
}

func (in *Interp) int(v any) int64 {
	switch n := in.num(v).(type) {
	case int64:
		return n
	case float64:
		switch {
		case n >= math.MaxInt64:
			return math.MaxInt64
		case n <= math.MinInt64:
			return math.MinInt64
		case n != n:
			return 0
		}
		return int64(n)
	}
	return 0
}

func (in *Interp) bits(v any) uint64 {
	if n, ok := v.(uint64); ok {
		return n
	}
	return uint64(in.int(v))
}

func boolean(b bool) any {
	if b {
		return int64(1)
	}
	return ""
}

func whole(f float64) any {
	if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
		return int64(f)
	}
	return f
}

// array is what an array expression stands for, made when it is not there yet.
func (in *Interp) array(n *node) *arr {
	switch n.k {
	case "@":
		return in.get("@" + n.s).(*arr)
	case "my":
		in.eval(n, true)
		return in.array(n.a[0])
	case "@*":
		v := in.scalar(n.a[0])
		if o, ok := v.(*object); ok {
			v = o.ref
		}
		if v == nil {
			a := &arr{}
			in.charge(64)
			in.assign(n.a[0], a)
			return a
		}
		if a, ok := v.(*arr); ok {
			return a
		}
		in.notRef(v, "an ARRAY")
	}
	return &arr{in.eval(n, true)}
}

func (in *Interp) notRef(v any, what string) {
	if kind(v) == "" {
		in.die("Can't use string (\"%.32s\"%s) as %s ref while \"strict refs\" in use", in.str(v), map[bool]string{true: "..."}[len(in.str(v)) > 32], what)
	}
	in.die("Not %s reference", what)
}

func (in *Interp) hashOf(n *node) *hash {
	switch n.k {
	case "%":
		if n.s == "INC" {
			return newHash()
		}
		return in.get("%" + n.s).(*hash)
	case "my":
		in.eval(n, true)
		return in.hashOf(n.a[0])
	case "%*":
		v := in.scalar(n.a[0])
		if o, ok := v.(*object); ok {
			v = o.ref
		}
		if v == nil {
			h := newHash()
			in.charge(64)
			in.assign(n.a[0], h)
			return h
		}
		if h, ok := v.(*hash); ok {
			return h
		}
		in.notRef(v, "a HASH")
	}
	panic(giveUp{})
}

// cellOf is the variable behind a scalar, or nil when the expression is not one.
func (in *Interp) cellOf(n *node) *cell {
	switch n.k {
	case "$":
		if n.s == " undef" || n.s != "" && (digit(n.s[0]) && n.s != "0" || n.s == "&") {
			return nil
		}
		return in.get("$" + n.s).(*cell)
	case "my":
		if n.v != true && n.a[0].k == "$" {
			in.eval(n, false)
			return in.cellOf(n.a[0])
		}
	case "paren", "list":
		if len(n.a) == 1 {
			return in.cellOf(n.a[0])
		}
	case "assign", "opassign", "pre":
		in.eval(n, false)
		return in.cellOf(n.a[0])
	case "$*":
		v := in.scalar(n.a[0])
		if c, ok := v.(*cell); ok {
			return c
		}
		if v == nil {
			c := &cell{}
			in.assign(n.a[0], c)
			return c
		}
		in.notRef(v, "a SCALAR")
	}
	return nil
}

func (in *Interp) assign(n *node, v any) {
	in.charge(16) // the text of v is paid for
	if c := in.cellOf(n); c != nil {
		delete(in.pos, c)
		if n.k == "$" && n.s == "|" {
			_ = in.flush()
		}
		c.v = v
		return
	}
	switch n.k {
	case "$":
		if n.s != " undef" {
			in.die("Modification of a read-only value attempted")
		}
	case "el":
		a := in.array(n.a[0])
		i := in.int(in.scalar(n.a[1]))
		if i < 0 {
			i += int64(len(a.l))
		}
		if i < 0 {
			in.die("Modification of non-creatable array value attempted, subscript %d", i-int64(len(a.l)))
		}
		if i >= int64(len(a.l)) {
			if i > 1<<20 {
				in.charge(memory)
			}
			in.charge(16 * int(i-int64(len(a.l))+1))
			a.l = append(a.l, make([]any, int(i)-len(a.l)+1)...)
		}
		a.l[i] = v
	case "hel":
		h := in.hashOf(n.a[0])
		in.charge(64)
		h.set(in.str(in.scalar(n.a[1])), v)
	case "@", "@*", "%", "%*", "paren", "list", "slice", "hslice":
		in.assignList(n, []any{v})
	case "my":
		in.assignList(n, []any{v})
	case "local":
		in.eval(n, false)
		in.assign(n.a[0], v)
	case "$#":
		a := in.array(n.a[0])
		k := int(min(max(in.int(v)+1, 0), 1<<20))
		if more := k - len(a.l); more > 0 {
			in.charge(16 * more)
			a.l = append(a.l, make([]any, more)...)
		}
		a.l = a.l[:k]
	case "tern":
		if in.truth(in.scalar(n.a[0])) {
			in.assign(n.a[1], v)
		} else {
			in.assign(n.a[2], v)
		}
	case "fn":
		if n.s == "substr" && len(n.a) >= 2 {
			s := in.str(in.scalar(n.a[0]))
			from, to := in.span(n, len(s))
			in.assign(n.a[0], in.concat(s[:from], in.str(v), s[to:]))
			return
		}
		panic(giveUp{})
	default:
		panic(giveUp{})
	}
}

func isList(n *node) bool {
	switch n.k {
	case "@", "@*", "%", "%*", "paren", "list", "slice", "hslice":
		return true
	case "my":
		return n.v == true || n.a[0].k != "$"
	case "local":
		return isList(n.a[0])
	}
	return false
}

// assignList gives values to variables in turn; an array or a hash takes all that are left.
func (in *Interp) assignList(n *node, l []any) []any {
	in.charge(16 * len(l))
	switch n.k {
	case "my", "local":
		in.eval(n, true)
		for _, x := range n.a {
			l = in.assignList(x, l)
		}
		return l
	case "paren", "list":
		for _, x := range n.a {
			l = in.assignList(x, l)
		}
		return l
	case "@", "@*":
		in.array(n).l = slices.Clone(l)
		return nil
	case "%", "%*":
		h := in.hashOf(n)
		h.m, h.keys, h.at = map[string]any{}, nil, 0
		in.charge(48 * len(l))
		for i := 0; i < len(l); i += 2 {
			in.step(1)
			h.set(in.str(l[i]), nth(l, i+1))
		}
		return nil
	case "slice", "hslice":
		for _, k := range in.eval(n.a[1], true) {
			x := &node{k: "hel", a: []*node{n.a[0], {k: "values", v: []any{k}}}}
			if n.k == "slice" {
				x.k = "el"
			}
			in.assign(x, nth(l, 0))
			l = l[min(1, len(l)):]
		}
		return l
	}
	if len(l) == 0 {
		in.assign(n, nil)
		return nil
	}
	in.assign(n, l[0])
	return l[1:]
}

func (in *Interp) scalar(n *node) any {
	l := in.eval(n, false)
	if len(l) == 0 {
		return nil
	}
	return l[len(l)-1]
}

func one(v any) []any { return []any{v} }

func nth(l []any, i int) any {
	if i < len(l) {
		return l[i]
	}
	return nil
}

// eval gives what an expression is: a list, or one value when only one is wanted.
func (in *Interp) eval(n *node, list bool) []any {
	defer in.deeper()()
	in.step(1)
	switch n.k {
	case "c", "word":
		return one(n.v)
	case "values":
		return n.v.([]any)
	case "i":
		b := in.build()
		for _, x := range n.a {
			switch x.k {
			case "@", "@*", "slice", "hslice":
				l := in.eval(x, true)
				sep := in.str(in.get("$\"").(*cell).v)
				for i, v := range l {
					if i > 0 {
						_, _ = b.WriteString(sep)
					}
					in.step(1)
					_, _ = b.WriteString(in.str(v))
				}
			default:
				_, _ = b.WriteString(in.str(in.scalar(x)))
			}
		}
		return one(in.built(b))
	case "$":
		if n.s == "&" {
			if len(in.caps) == 0 {
				return one("")
			}
			return one(in.caps[0])
		}
		if n.s == ";" || n.s == "" {
			return one("")
		}
		if digit(n.s[0]) && n.s != "0" {
			i, _ := strconv.Atoi(n.s)
			if i < len(in.caps) {
				if in.caps[i] == "\x00none" {
					return one(nil)
				}
				return one(in.caps[i])
			}
			return one(nil)
		}
		return one(in.get("$" + n.s).(*cell).v)
	case "$*":
		return one(in.cellOf(n).v)
	case "@", "@*":
		a := in.array(n)
		if !list {
			return one(int64(len(a.l)))
		}
		in.lend(16 * len(a.l))
		return slices.Clone(a.l)
	case "%", "%*":
		h := in.hashOf(n)
		if !list {
			return one(int64(len(h.m)))
		}
		in.lend(48 * len(h.keys))
		var l []any
		for _, k := range h.keys {
			in.step(1)
			l = append(l, k, h.m[k])
		}
		return l
	case "$#":
		return one(int64(len(in.array(n.a[0]).l) - 1))
	case "el":
		a := in.array(n.a[0])
		i := in.int(in.scalar(n.a[1]))
		if i < 0 {
			i += int64(len(a.l))
		}
		if i < 0 || i >= int64(len(a.l)) {
			return one(nil)
		}
		return one(a.l[i])
	case "hel":
		h := in.hashOf(n.a[0])
		return one(h.m[in.str(in.scalar(n.a[1]))])
	case "slice", "hslice", "lslice":
		var l []any
		var a []any
		var h *hash
		switch n.k {
		case "slice":
			a = in.array(n.a[0]).l
		case "lslice":
			a = in.eval(n.a[0], true)
		default:
			h = in.hashOf(n.a[0])
		}
		for _, k := range in.eval(n.a[1], true) {
			if in.lend(16); h != nil {
				l = append(l, h.m[in.str(k)])
				continue
			}
			i := in.int(k)
			if i < 0 {
				i += int64(len(a))
			}
			if i < 0 || i >= int64(len(a)) {
				l = append(l, nil)
			} else {
				l = append(l, a[i])
			}
		}
		return l
	case "paren":
		return in.eval(n.a[0], list)
	case "list":
		if !list {
			var last []any
			for _, x := range n.a {
				last = in.eval(x, false)
			}
			return last
		}
		var l []any
		for _, x := range n.a {
			l = append(l, in.eval(x, true)...)
		}
		in.lend(16 * len(l))
		return l
	case "my":
		for _, v := range n.a {
			in.env.vars[v.k+v.s] = fresh(v.k[0])
		}
		in.charge(64 * len(n.a))
		if len(n.a) == 1 && n.a[0].k == "$" {
			return one(nil)
		}
		return nil
	case "local":
		in.local(n.a[0])
		return one(nil)
	case "assign":
		if isList(n.a[0]) {
			l := in.eval(n.a[1], true)
			in.assignList(n.a[0], l)
			if !list {
				return one(int64(len(l)))
			}
			if n.a[0].k == "my" {
				return l
			}
			return in.eval(n.a[0], true)
		}
		v := in.scalar(n.a[1])
		in.assign(n.a[0], v)
		return one(v)
	case "opassign":
		if isList(n.a[0]) {
			if n.s == "x" {
				l := in.eval(n.a[0], true)
				return in.assignList(n.a[0], in.times(l, in.int(in.scalar(n.a[1]))))
			}
			panic(giveUp{})
		}
		if n.a[0].k == "my" {
			in.eval(n.a[0], false)
		}
		old := in.scalar(n.a[0])
		switch n.s {
		case "||", "&&", "//":
			if keep := map[string]bool{"||": in.truth(old), "&&": !in.truth(old), "//": old != nil}[n.s]; keep {
				return one(old)
			}
			v := in.scalar(n.a[1])
			in.assign(n.a[0], v)
			return one(v)
		}
		v := in.binary(n.s, old, in.scalar(n.a[1]))
		in.assign(n.a[0], v)
		return one(v)
	case "pre", "post":
		old := in.scalar(n.a[0])
		var v any
		if s, ok := old.(string); ok && n.s == "+" && s != "" && !digit(s[0]) && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == "" {
			in.sized(len(s) + 1)
			v = successor(s)
		} else {
			v = in.binary(n.s, old, int64(1))
		}
		in.assign(n.a[0], v)
		if n.k == "pre" {
			return one(v)
		}
		if old == nil {
			old = int64(0)
		}
		return one(old)
	case "tern":
		if in.truth(in.scalar(n.a[0])) {
			return in.eval(n.a[1], list)
		}
		return in.eval(n.a[2], list)
	case "or":
		if v := in.scalar(n.a[0]); in.truth(v) {
			return one(v)
		}
		return in.eval(n.a[1], list)
	case "and":
		if v := in.scalar(n.a[0]); !in.truth(v) {
			return one(v)
		}
		return in.eval(n.a[1], list)
	case "dor":
		if v := in.scalar(n.a[0]); v != nil {
			return one(v)
		}
		return in.eval(n.a[1], list)
	case "xor":
		return one(boolean(in.truth(in.scalar(n.a[0])) != in.truth(in.scalar(n.a[1]))))
	case "not":
		return one(boolean(!in.truth(in.scalar(n.a[0]))))
	case "neg":
		v := in.scalar(n.a[0])
		if s, ok := v.(string); ok && s != "" && (s[0] == '_' || s[0] >= 'A' && word(s[0])) {
			return one(in.concat("-", s, ""))
		}
		return one(in.binary("-", int64(0), v))
	case "inv":
		return one(^in.bits(in.scalar(n.a[0])))
	case "bin":
		if n.s == "x" && list && n.a[0].k == "paren" {
			return in.times(in.eval(n.a[0], true), in.int(in.scalar(n.a[1])))
		}
		a := in.scalar(n.a[0])
		b := in.scalar(n.a[1])
		return one(in.binary(n.s, a, b))
	case "range":
		if !list { // on from where the first is true until the second is; numbers mean lines
			is := func(x *node) bool {
				v := in.scalar(x)
				if x.k == "c" {
					return in.float(v) == in.float(in.get("$.").(*cell).v)
				}
				return in.truth(v)
			}
			on, _ := n.v.(int64)
			if on == 0 && !is(n.a[0]) {
				return one("")
			}
			on++
			n.v = on
			if (on > 1 || n.s == "..") && is(n.a[1]) {
				n.v = int64(0)
			}
			return one(on)
		}
		a, b := in.scalar(n.a[0]), in.scalar(n.a[1])
		if s, ok := a.(string); ok && s != "" && !digit(s[0]) && s[0] != '-' {
			var l []any
			for end := in.str(b); len(s) <= len(end) && len(l) < 1<<20; s = successor(s) {
				if l = append(l, s); s == end {
					break
				}
				in.lend(16 + len(s))
			}
			return l
		}
		from, to := in.int(a), in.int(b)
		if to-from > 1<<21 {
			in.charge(memory)
		}
		in.lend(24 * int(max(0, to-from)))
		var l []any
		for ; from <= to; from++ {
			in.step(1)
			l = append(l, from)
		}
		return l
	case "[]":
		l := in.eval(n.a[0], true)
		in.charge(32 + 16*len(l))
		return one(&arr{l})
	case "{}":
		h := newHash()
		l := in.eval(n.a[0], true)
		in.charge(48 * len(l))
		for i := 0; i < len(l); i += 2 {
			in.step(1)
			h.set(in.str(l[i]), nth(l, i+1))
		}
		return one(h)
	case "anon":
		return one(&code{body: n.a[0], env: in.env})
	case "ref":
		return in.ref(n.a[0])
	case "block": // the inside of ${...}
		return in.block(n, list)
	case "do":
		return in.block(n.a[0], list)
	case "eval", "evals":
		return in.try(n, list)
	case "if":
		if in.truth(in.scalar(n.a[0])) {
			return in.tail(n.a[1], list)
		} else if len(n.a) > 2 {
			return in.tail(n.a[2], list)
		}
		return one("")
	case "return":
		var l []any
		if len(n.a) > 0 {
			l = in.eval(n.a[0], in.list1)
		}
		panic(result{l})
	case "last", "next":
		panic(jump{n.k, n.s})
	case "call":
		c := in.subs[n.s]
		if c == nil {
			in.die("Undefined subroutine &main::%s called", n.s)
		}
		return in.call(c, in.eval(n.a[0], true), list)
	case "callref":
		c, ok := in.scalar(n.a[0]).(*code)
		if !ok {
			in.die("Not a CODE reference")
		}
		return in.call(c, in.eval(n.a[1], true), list)
	case "method":
		return in.method(n, list)
	case "match", "subst", "tr":
		return in.match(n, list)
	case "qr":
		p := n.v.(*pattern)
		s := in.str(in.scalar(n.a[1]))
		in.compile(s, p.flags)
		return one(&regex{in.compile(s, p.flags), in.concat("(?^"+strings.Trim(p.flags, "go")+":", s, ")")})
	case "bt":
		_ = in.flush()
		out, st := in.sh(in.str(in.scalar(n.a[0])), true)
		in.charge(len(out))
		_ = st
		if !list {
			return one(out)
		}
		var l []any
		for s := range strings.SplitAfterSeq(out, "\n") {
			if in.charge(32); s != "" {
				l = append(l, s)
			}
		}
		return l
	case "read":
		f := in.handle(n)
		if !list {
			if l, ok := in.readLine(f); ok {
				return one(l)
			}
			return one(nil)
		}
		var l []any
		for {
			s, ok := in.readLine(f)
			if !ok {
				return l
			}
			in.charge(16)
			l = append(l, s)
		}
	case "fh":
		return one(in.files[n.s])
	case "filetest":
		return one(in.Test(n.s[0], in.str(in.scalar(n.a[0]))))
	case "defined":
		return one(boolean(in.scalar(n.a[0]) != nil))
	case "print":
		return one(in.output(n))
	case "each":
		return in.each(n, list)
	case "fn":
		return in.fn(n, list)
	default:
		in.stmt(n)
	}
	return nil
}

func (in *Interp) tail(n *node, list bool) []any {
	if n.k == "block" {
		return in.block(n, list)
	}
	if n.k == "foreach" || n.k == "while" || n.k == "bare" {
		in.stmt(n)
		return nil
	}
	return in.eval(n, list)
}

func (in *Interp) block(n *node, list bool) (l []any) {
	was := in.list1
	in.list1 = list
	defer func() { in.list1 = was }()
	in.scoped(func() { l = in.run(n) })
	return l
}

func (in *Interp) times(l []any, n int64) []any {
	if n <= 0 || len(l) == 0 {
		return nil
	}
	if n > 1<<22/int64(len(l)) {
		in.charge(memory)
	}
	in.lend(16 * len(l) * int(n))
	return slices.Repeat(l, int(n))
}

// local keeps the value of a variable until the block ends.
func (in *Interp) local(n *node) {
	if n.k == "paren" || n.k == "list" {
		for _, x := range n.a {
			in.local(x)
		}
		return
	}
	switch n.k {
	case "$":
		c := in.get("$" + n.s).(*cell)
		old := c.v
		in.undo = append(in.undo, func() { c.v = old })
		if c.v = nil; n.s == "/" || n.s == "|" || n.s == "," || n.s == "\\" {
			return
		}
	case "@":
		a := in.get("@" + n.s).(*arr)
		old := a.l
		in.undo = append(in.undo, func() { a.l = old })
		a.l = nil
	case "hel":
		h, k := in.hashOf(n.a[0]), in.str(in.scalar(n.a[1]))
		old, had := h.m[k]
		in.undo = append(in.undo, func() {
			if had {
				h.set(k, old)
			} else {
				h.del(k)
			}
		})
	default:
		panic(giveUp{})
	}
}

func successor(s string) string {
	b := []byte(s)
	for i := len(b) - 1; i >= 0; i-- {
		switch b[i] {
		case 'z':
			b[i] = 'a'
		case 'Z':
			b[i] = 'A'
		case '9':
			b[i] = '0'
		default:
			b[i]++
			return string(b)
		}
	}
	return string([]byte{map[byte]byte{'0': '1', 'a': 'a', 'A': 'A'}[b[0]]}) + string(b)
}

func (in *Interp) ref(n *node) []any {
	switch n.k {
	case "@", "@*":
		return one(in.array(n))
	case "%", "%*":
		return one(in.hashOf(n))
	case "my":
		if n.v != true {
			in.eval(n, false)
			return in.ref(n.a[0])
		}
	case "call":
		if c := in.subs[n.s]; c != nil {
			return one(c)
		}
	case "fh":
		return one(in.files[n.s])
	case "anon":
		return one(&cell{in.scalar(n)})
	}
	if c := in.cellOf(n); c != nil {
		return one(c)
	}
	if n.k == "el" || n.k == "hel" {
		panic(giveUp{})
	}
	return one(&cell{in.scalar(n)})
}

func (in *Interp) call(c *code, args []any, list bool) (l []any) {
	defer in.deeper()()
	env, was, line := in.env, in.list1, in.line
	in.env, in.list1 = c.env, list
	old := in.global.vars["@_"]
	in.global.vars["@_"] = &arr{args}
	defer func() {
		r := recover()
		in.env, in.list1, in.line = env, was, line
		if old == nil {
			delete(in.global.vars, "@_")
		} else {
			in.global.vars["@_"] = old
		}
		if res, ok := r.(result); ok {
			l = res.l
		} else if r != nil {
			panic(r)
		}
		if !list && len(l) > 1 {
			l = l[len(l)-1:]
		}
	}()
	in.charge(100)
	in.scoped(func() { l = in.run(c.body) })
	return l
}

func (in *Interp) try(n *node, list bool) (l []any) {
	why := in.get("$@").(*cell)
	env, depth, was, line := in.env, in.depth, in.list1, in.line
	defer func() {
		switch r := recover().(type) {
		case nil:
			why.v = ""
		case *died:
			in.env, in.depth, in.list1, in.line = env, depth, was, line
			why.v, l = r.v, one(nil)
		case *syntax:
			in.env, in.depth, in.list1, in.line = env, depth, was, line
			why.v, l = strings.TrimSuffix(r.text, "\x00")+"\n", one(nil)
		case result:
			in.env, in.depth, in.list1 = env, depth, was
			why.v, l = "", r.l
		default:
			panic(r)
		}
	}()
	if n.k == "eval" {
		return in.block(n.a[0], list)
	}
	src := in.str(in.scalar(n.a[0]))
	in.Code(src)
	in.charge(len(src))
	p := &parser{ask: in.charge, src: src, file: "(eval 1)", first: 1, subs: map[string]bool{}, say: in.Say}
	for s := range in.subs {
		p.subs[s] = true
	}
	b := p.program()
	in.hoist(b)
	return in.block(b, list)
}

func (in *Interp) binary(op string, a, b any) any {
	switch op {
	case ".":
		return in.concat(in.str(a), in.str(b), "")
	case "x":
		s, n := in.str(a), in.int(b)
		if n <= 0 || s == "" {
			return ""
		}
		if n > maxText/int64(len(s)) {
			in.charge(memory)
		}
		in.charge(len(s) * int(n))
		return strings.Repeat(s, int(n))
	case "eq", "ne", "lt", "gt", "le", "ge", "cmp":
		s, t := in.str(a), in.str(b)
		in.touch(min(len(s), len(t)))
		c := strings.Compare(s, t)
		if op == "cmp" {
			return int64(c)
		}
		return boolean(map[string]bool{"eq": c == 0, "ne": c != 0, "lt": c < 0, "gt": c > 0, "le": c <= 0, "ge": c >= 0}[op])
	case "&", "|", "^", "<<", ">>":
		x, y := in.bits(a), in.bits(b)
		switch op {
		case "&":
			x &= y
		case "|":
			x |= y
		case "^":
			x ^= y
		case "<<":
			x <<= min(y, 64)
		case ">>":
			x >>= min(y, 64)
		}
		if x > math.MaxInt64 {
			return x
		}
		return int64(x)
	}
	x, y := in.num(a), in.num(b)
	i, ok1 := x.(int64)
	j, ok2 := y.(int64)
	if ok1 && ok2 {
		switch op {
		case "+":
			if s := i + j; (s > i) == (j > 0) {
				return s
			}
		case "-":
			if s := i - j; (s < i) == (j > 0) {
				return s
			}
		case "*":
			if i == 0 || j == 0 {
				return int64(0)
			}
			if s := i * j; s/j == i && (i != -1 || j != math.MinInt64) && (j != -1 || i != math.MinInt64) {
				return s
			}
		case "%":
			if j == 0 {
				in.die("Illegal modulus zero")
			}
			if j == -1 {
				return int64(0)
			}
			r := i % j
			if r != 0 && (r < 0) != (j < 0) {
				r += j
			}
			return r
		}
	}
	f, g := in.float(x), in.float(y)
	switch op {
	case "+":
		return whole(f + g)
	case "-":
		return whole(f - g)
	case "*":
		return whole(f * g)
	case "/":
		if g == 0 {
			in.die("Illegal division by zero")
		}
		return whole(f / g)
	case "%":
		return in.binary("%", in.int(x), in.int(y))
	case "**":
		return whole(libm.Pow(f, g))
	case "==":
		return boolean(f == g)
	case "!=":
		return boolean(f != g)
	case "<":
		return boolean(f < g)
	case ">":
		return boolean(f > g)
	case "<=":
		return boolean(f <= g)
	case ">=":
		return boolean(f >= g)
	case "<=>":
		switch {
		case f < g:
			return int64(-1)
		case f > g:
			return int64(1)
		case f == g:
			return int64(0)
		}
		return nil
	}
	panic(giveUp{})
}

// Patterns.

func (in *Interp) compile(s, flags string) *rx.Regexp {
	fl := ""
	for _, c := range flags {
		if strings.ContainsRune("imsx", c) && !strings.ContainsRune(fl, c) {
			fl += string(c)
		}
	}
	if in.touch(len(s)); len(s) > 1<<20 {
		panic(giveUp{})
	}
	key := fl + "/" + s
	if re := in.regs[key]; re != nil {
		return re
	}
	pat := strings.ReplaceAll(s, "(?^", "(?")
	pat = strings.ReplaceAll(pat, "(?:)", "")
	if fl != "" {
		pat = "(?" + fl + ")" + pat
	}
	re, err := rx.Compile(pat, rx.Perl, rx.Options{})
	if err != nil {
		if strings.Contains(err.Error(), "missing closing parenthesis") {
			in.die("Unmatched ( in regex; marked by <-- HERE in m/%s/", strings.Replace(s, "(", "( <-- HERE ", 1))
		}
		panic(giveUp{})
	}
	in.charge(1000 + 20*len(s))
	if len(in.regs) > 200 {
		clear(in.regs)
	}
	in.regs[key] = re
	return re
}

func (in *Interp) keep(s string, m []int) {
	in.caps = make([]string, len(m)/2)
	for i := range in.caps {
		if m[2*i] >= 0 {
			in.caps[i] = s[m[2*i]:m[2*i+1]]
		} else {
			in.caps[i] = "\x00none"
		}
	}
}

func (in *Interp) match(n *node, list bool) []any {
	p := n.v.(*pattern)
	target := n.a[0]
	if target == nil {
		target = &node{k: "$", s: "_"}
	}
	s := in.str(in.scalar(target))
	if target.k == "my" || target.k == "assign" || target.k == "paren" && target.a[0].k == "list" && len(target.a[0].a) == 1 && target.a[0].a[0].k == "assign" { // (my $x = $y) =~ s/a/b/
		for target.k != "$" && len(target.a) > 0 {
			target = target.a[0]
		}
	}
	in.step(1 + len(s)/64)
	if n.k == "tr" {
		return in.translate(target, s, p)
	}
	var re *rx.Regexp
	if v := in.scalar(n.a[1]); v != nil {
		if r, ok := v.(*regex); ok {
			re = r.re
		} else {
			re = in.compile(in.str(v), p.flags)
		}
	} else {
		re = in.compile("", p.flags)
	}
	global := strings.Contains(p.flags, "g")
	if n.k == "subst" {
		return in.subst(n, target, s, re, global)
	}
	if !global {
		m := re.FindStringSubmatchIndex(s)
		if m == nil {
			if list {
				return nil
			}
			return one("")
		}
		in.keep(s, m)
		if !list || len(in.caps) == 1 {
			return one(int64(1))
		}
		return in.groups()
	}
	if list {
		var l []any
		for _, m := range re.FindAllStringSubmatchIndex(s, 1<<16) {
			in.charge(16 + 8*len(m))
			if in.keep(s, m); len(in.caps) == 1 {
				l = append(l, in.caps[0])
			} else {
				l = append(l, in.groups()...)
			}
		}
		return l
	}
	c := in.cellOf(target)
	at := in.pos[c]
	if c == nil || at > len(s) {
		at = 0
	}
	for _, m := range re.FindAllStringSubmatchIndex(s, 1<<16) {
		if m[0] < at || m[0] == at && m[1] == at && at > 0 {
			continue
		}
		if in.keep(s, m); c != nil {
			if at == 0 {
				in.charge(48)
			}
			in.pos[c] = max(m[1], m[0]+map[bool]int{true: 1}[m[0] == m[1]])
		}
		return one(int64(1))
	}
	delete(in.pos, c)
	return one("")
}

func (in *Interp) groups() []any {
	var l []any
	for _, c := range in.caps[1:] {
		if c == "\x00none" {
			l = append(l, nil)
		} else {
			l = append(l, c)
		}
	}
	return l
}

func (in *Interp) subst(n, target *node, s string, re *rx.Regexp, global bool) []any {
	p := n.v.(*pattern)
	most := 1
	if global {
		most = 1 << 16
	}
	all := re.FindAllStringSubmatchIndex(s, most)
	r := strings.Contains(p.flags, "r")
	if len(all) == 0 {
		if r {
			return one(s)
		}
		return one("")
	}
	b := in.build()
	at := 0
	for _, m := range all {
		_, _ = b.WriteString(s[at:m[0]])
		in.keep(s, m)
		with := in.scalar(n.a[2])
		if strings.Count(p.flags, "e") > 1 {
			with = in.scalar(&node{k: "evals", a: []*node{{k: "values", v: one(with)}}})
		}
		_, _ = b.WriteString(in.str(with))
		at = m[1]
	}
	_, _ = b.WriteString(s[at:])
	if r {
		return one(in.built(b))
	}
	in.assign(target, in.built(b))
	return one(int64(len(all)))
}

func (in *Interp) translate(target *node, s string, p *pattern) []any {
	set := func(t string) []rune {
		var l []rune
		var b strings.Builder
		for i := 0; i < len(t); {
			if t[i] == '\\' && i+1 < len(t) {
				e, n := escape(t[i:])
				b.WriteString(e)
				i += n
				continue
			}
			b.WriteByte(t[i])
			i++
		}
		r := []rune(b.String())
		for i := 0; i < len(r); i++ {
			if i+2 < len(r) && r[i+1] == '-' {
				for c := r[i]; c <= r[i+2] && len(l) < 1<<12; c++ {
					l = append(l, c)
				}
				i += 2
				continue
			}
			l = append(l, r[i])
		}
		return l
	}
	from, to := set(p.from), set(p.to)
	del, inverse := strings.Contains(p.flags, "d"), strings.Contains(p.flags, "c")
	if len(to) == 0 && !del {
		to = from
	}
	count := int64(0)
	last := rune(-1)
	place := map[rune]int{}
	for i, c := range slices.Backward(from) {
		place[c] = i // the first of them counts
	}
	in.step(1 + len(s)/16)
	out := in.mapped(s, func(c rune) rune {
		i, ok := place[c]
		if !ok {
			i = -1
		}
		if inverse {
			if i >= 0 {
				last = -1
				return c
			}
			i = len(to)
		} else if i < 0 {
			last = -1
			return c
		}
		count++
		r := c
		switch {
		case i < len(to):
			r = to[i]
		case del:
			return -1
		case len(to) > 0 && (!inverse || p.to != ""):
			r = to[len(to)-1]
		}
		if strings.Contains(p.flags, "s") && r == last {
			return -1
		}
		last = r
		return r
	})
	if strings.Contains(p.flags, "r") {
		return one(out)
	}
	if out != s {
		in.assign(target, out)
	}
	return one(count)
}

// mapped is s with each character what f makes of it, or without it where that is negative.
func (in *Interp) mapped(s string, f func(rune) rune) string {
	b := in.build()
	for _, c := range s {
		if c = f(c); c >= 0 {
			_, _ = b.WriteRune(c)
		}
	}
	return in.built(b)
}

// errText is the C library's words for an error of a file.
func (in *Interp) errText(err error) string { return in.fault(err).s }

func (in *Interp) fault(err error) fault {
	for _, x := range []struct {
		e syscall.Errno
		n int
		s string
	}{{syscall.ENOENT, 2, "No such file or directory"}, {syscall.EACCES, 13, "Permission denied"}, {syscall.EEXIST, 17, "File exists"}, {syscall.ENOTDIR, 20, "Not a directory"}, {syscall.EISDIR, 21, "Is a directory"},
		{syscall.EINVAL, 22, "Invalid argument"}, {syscall.EROFS, 30, "Read-only file system"}, {syscall.ENOTEMPTY, 39, "Directory not empty"}, {syscall.EPERM, 1, "Operation not permitted"}, {syscall.ENOSPC, 28, "No space left on device"},
		{syscall.ECONNREFUSED, 111, "Connection refused"}, {syscall.ETIMEDOUT, 110, "Connection timed out"}, {syscall.EHOSTUNREACH, 113, "No route to host"}, {syscall.EBADF, 9, "Bad file descriptor"}} {
		if errors.Is(err, x.e) {
			return fault{x.n, x.s}
		}
	}
	return fault{5, "Input/output error"}
}

// failed sets $! and gives false.
func (in *Interp) failed(err error) []any {
	in.get("$!").(*cell).v = in.fault(err)
	return one(int64(0))
}

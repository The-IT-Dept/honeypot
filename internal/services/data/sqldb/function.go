package sqldb

import (
	"path"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// code records a program sent to be stored or run inside the server.
func (s *Session) code(name, body, src string) {
	wire.Note(s.Sess, "db.function", "name", name, "body", body, "sql", src)
}

// untrusted are the languages in which a function may do anything on the machine.
var untrusted = strings.Fields("plpython3u plpythonu plpython2u plperlu pltclu plsh c")

// createFunction is PostgreSQL's CREATE FUNCTION and CREATE PROCEDURE.
func (s *Session) createFunction(p *parser, what, src string) Result {
	schema, name := p.name()
	f := function{Lang: "sql", Ret: "void"}
	p.want("(")
	for !p.sym(")") {
		_ = p.has("in") || p.has("inout") || p.has("variadic")
		from := p.i
		for depth := 0; depth > 0 || !p.peek().op(",", ")"); p.next() {
			switch t := p.peek(); {
			case t.kind == end:
				p.fail()
			case t.op("("):
				depth++
			case t.op(")"):
				depth--
			}
		}
		arg := ""
		if p.i-from > 1 && !p.toks[from+1].op("(", "[", ".") && !p.toks[from+1].is("varying", "precision", "default", "with", "without") {
			arg = p.fold(p.toks[from])
		}
		if arg != "" {
			from++
		}
		if len(f.Args) < 100 {
			f.Args = append(f.Args, wire.Raw(arg))
			f.Types = append(f.Types, wire.Raw(s.typeOfDecl(p.text(from, p.i)).name))
		}
		p.sym(",")
	}
	var body []string
	for p.peek().kind != end {
		switch t := p.next(); {
		case t.is("language"):
			f.Lang = strings.ToLower(p.next().s)
		case t.is("returns"):
			from := p.i
			p.has("setof")
			for p.peek().kind != end && !p.peek().is("as", "language", "immutable", "stable", "volatile", "strict", "security", "called", "parallel", "cost") {
				if p.brackets() == "" {
					p.next()
				}
			}
			f.Ret = wire.Raw(strings.ToLower(p.text(from, p.i)))
		case t.is("begin", "return"): // an SQL body without quotes
			p.i--
			body = append(body, strings.TrimSuffix(strings.TrimPrefix(p.text(p.i, len(p.toks)-1), "return "), ";"))
			for p.peek().kind != end {
				p.next()
			}
		case t.kind == str:
			body = append(body, t.s)
		}
	}
	if len(body) == 0 {
		s.fail(fault(0, "42P13", "no function body specified", ""))
	}
	s.code(what+" "+name, strings.Join(body, "\n"), src)
	if s.mayCreate(schema, 0); !s.super() && (f.Lang == "c" || f.Lang == "internal" || slices.Contains(untrusted, f.Lang)) {
		s.fail(fault(0, "42501", "permission denied for language "+f.Lang, ""))
	}
	f.Body = wire.Raw(strings.Join(body, "\n"))
	if f.Lang == "c" {
		f.Lib, f.Body = wire.Raw(body[0]), wire.Raw(name)
		if len(body) > 1 {
			f.Body = wire.Raw(body[1])
		}
		s.library(body[0])
	} else if !slices.Contains([]string{"sql", "plpgsql", "internal"}, f.Lang) && s.Store.globals["extension "+f.Lang].S == "" {
		s.fail(fault(0, "42704", `language "`+f.Lang+`" does not exist`, "").hint("Use CREATE EXTENSION to load the language into the database."))
	}
	if all := s.functions(); all == nil || len(all) >= maxFuncs || len(name) > 64 || !s.Store.q.Add(f.size()) {
		s.fail(fault(0, "53100", "could not extend file: No space left on device", ""))
	} else {
		all[strings.Clone(strings.ToLower(name))] = f
	}
	return Result{Tag: "CREATE " + strings.ToUpper(what)}
}

// library fails as the server would for a file that is not there, or is no library of its own.
func (s *Session) library(lib string) {
	name := strings.Replace(lib, "$libdir", "/usr/lib/postgresql/16/lib", 1)
	if !strings.HasPrefix(name, "/") {
		return
	}
	f := wire.FS(s.Deps, s.Sess)
	_, err := f.Stat(path.Clean(name))
	if err != nil {
		_, err = f.Stat(path.Clean(name) + ".so")
	}
	base := path.Base(name)
	switch {
	case strings.HasPrefix(base, "libc.so") || strings.HasPrefix(base, "libc-"):
		s.fail(fault(0, "XX000", `incompatible library "`+lib+`": missing magic block`, "").hint("Extension libraries are required to use the PG_MODULE_MAGIC macro."))
	case err != nil:
		s.fail(fault(0, "58P01", `could not access file "`+lib+`": No such file or directory`, ""))
	}
}

// funcs are the functions one can call here: PostgreSQL's belong to a database, and MySQL's to the server.
func (s *Session) functions() map[string]function {
	if s.D != Postgres {
		return s.Store.funcs
	}
	d := s.Store.db(s.DB)
	if d == nil {
		return nil
	}
	if d.funcs == nil {
		d.funcs = map[string]function{}
	}
	return d.funcs
}

// function runs one that the attacker made. ok is false when there is none of that name.
func (s *Session) function(name string, a []Value) (r Result, ok bool) {
	f, ok := s.functions()[name]
	if !ok {
		return r, false
	}
	one := func(v Value) Result { return Result{Cols: []Column{{name, v.T}}, Rows: [][]Value{{v}}} }
	if s.dry {
		return one(Value{}), true
	}
	if f.Lang == "sql" || f.Lang == "plpgsql" {
		if s.calls++; s.calls > maxCalls {
			s.fail(fault(0, "54001", "stack depth limit exceeded", "").hint(`Increase the configuration parameter "max_stack_depth" (currently 2048kB), after ensuring the platform's stack depth limit is adequate.`))
		}
		defer func(n map[string]Value, a []Value) { s.named, s.Args = n, a; s.calls-- }(s.named, s.Args)
		s.named, s.Args = map[string]Value{}, a
		for i, n := range f.Args {
			if n != "" && i < len(a) {
				s.named[string(n)] = a[i]
			}
		}
		if f.Lang == "sql" {
			r = s.inner(string(f.Body), a)
			if r.Cols == nil {
				return one(Value{}), true
			}
			return r, true
		}
		return one(s.block(string(f.Body))), true
	}
	if len(a) == 0 {
		return one(Value{}), true
	}
	// A function made from a C library or an untrusted language is nearly always a way to run its argument.
	out, st := s.command(s.daemon(), "function "+name+" "+string(f.Lib), a[0].S, "")
	if strings.HasPrefix(string(f.Ret), "int") {
		return one(integer(st << 8)), true
	}
	return one(s.made(out)), true
}

// program runs PL/pgSQL: enough of it for what intruders put in one, which is mostly a statement or two.
type program struct {
	*parser
	s    *Session
	src  string
	back Value
	over bool // RETURN was met
}

// block runs the text of a function or a DO, and gives what it returns.
func (s *Session) block(src string) Value {
	toks, ok := lex(src, false)
	x := &program{parser: &parser{toks: toks, d: Postgres}, s: s, src: src}
	x.parser.src = src[toks[0].at:]
	err := errSyntax
	if ok {
		err = catch(func() { x.run() })
	}
	if err != nil {
		e := s.errSyntax(statement{src: x.parser.src, toks: toks}, x.parser)
		e.at = 0
		s.fail(e)
	}
	return x.back
}

func (x *program) run() {
	defer x.enter()()
	if x.sym("<") { // <<label>>
		for !x.peek().is("declare", "begin") {
			if x.next().kind == end {
				x.refuse()
			}
		}
	}
	if x.has("declare") {
		for !x.peek().is("begin") {
			name := x.ident()
			x.has("constant")
			t := x.typ()
			v := Value{}
			x.has("not", "null")
			if x.sym(":=") || x.sym("=") || x.has("default") {
				v = x.s.convert(x.s.eval(x.expr(), nil), t)
			}
			x.want(";")
			x.set(name, v)
		}
	}
	if !x.has("begin") {
		x.fail()
	}
	start := x.i
	x.skipTo("exception")
	handler := x.i
	if !x.peek().is("exception") {
		x.i = start
		x.statements()
		x.finish()
		return
	}
	x.i = start
	func() {
		defer func() {
			e := caught(recover())
			if e == nil {
				return
			}
			x.i = handler
			for x.next(); !x.has("then"); {
				if x.next().kind == end {
					x.refuse()
				}
			}
			x.set("sqlerrm", text(e.Msg))
			x.set("sqlstate", text(e.State))
			x.over = false
			x.statements()
		}()
		x.statements()
	}()
	if !x.over {
		x.i = handler
		x.skipTo()
		x.finish()
	}
}

// finish reads the END of a block.
func (x *program) finish() {
	if x.over {
		return
	}
	if !x.has("end") {
		x.fail()
	}
	if x.peek().kind == word {
		x.next()
	}
	x.sym(";")
}

func (x *program) set(name string, v Value) {
	if x.s.named == nil {
		x.s.named = map[string]Value{}
	}
	if len(x.s.named) < 256 {
		x.s.named[name] = v
	}
}

// skipTo passes over statements up to one of the words, or the END of the block it is in.
func (x *program) skipTo(words ...string) {
	depth, first := 0, true
	for ; x.peek().kind != end; x.next() {
		t := x.peek()
		switch {
		case first && depth == 0 && (t.is(words...) || t.is("end")):
			return
		case first && t.is("end"):
			depth--
			for !x.peek().op(";") && x.peek().kind != end {
				x.next()
			}
		case first && t.is("if", "loop", "while", "for", "begin", "case"):
			depth++
		}
		first = x.peek().op(";") || t.is("then", "else", "loop", "begin") && (!first || !t.is("loop") || depth != 0)
	}
}

// statements runs them up to the END, ELSE or EXCEPTION that closes the list.
func (x *program) statements() {
	for !x.over && !x.peek().is("end", "else", "elsif", "elseif", "exception") {
		x.s.step()
		if x.sym(";") {
			continue
		}
		x.statement()
	}
}

func (x *program) statement() {
	s := x.s
	switch t := x.peek(); {
	case t.kind == end:
		x.fail()
	case t.is("begin", "declare"):
		x.run()
	case t.is("null") && x.after(1).op(";"):
		x.next()
	case t.is("return"):
		x.next()
		x.has("next")
		if x.has("query") {
			if r := s.inner(x.until(), nil); len(r.Rows) > 0 && len(r.Rows[0]) > 0 {
				x.back = r.Rows[0][0]
			}
			return
		}
		if !x.peek().op(";") {
			x.back = s.eval(x.expr(), nil)
		}
		x.over = true
	case t.is("raise"):
		x.raise()
	case t.is("perform"):
		x.next()
		s.inner("select "+x.until(), nil)
	case t.is("execute"):
		x.next()
		sql := s.eval(x.expr(), nil).S
		into := x.into()
		var args []Value
		if x.has("using") {
			for _, e := range x.exprs() {
				args = append(args, s.eval(e, nil))
			}
		}
		if into == nil {
			into = x.into()
		}
		x.store(into, s.inner(sql, args))
	case t.is("if"):
		x.next()
		x.branch()
	case x.after(1).op(":=", "=") && (t.kind == word || t.kind == quoted):
		name := x.ident()
		x.next()
		x.set(name, s.eval(x.expr(), nil))
	default:
		// Any other statement is SQL, and may put its result in variables.
		from := x.i
		for x.peek().kind != end && !x.peek().op(";") {
			x.next()
		}
		sql := x.source(from, x.i)
		var into []string
		if k := slices.IndexFunc(x.toks[from:x.i], func(t token) bool { return t.is("into") }); k > 0 && t.is("select", "with") {
			stop := x.i
			x.i = from + k
			into = x.into()
			sql = x.source(from, from+k) + " " + x.source(x.i, stop)
			x.i = stop
		}
		x.store(into, s.inner(sql, nil))
	}
}

// source is the text of some tokens.
func (x *program) source(from, to int) string {
	if from >= to {
		return ""
	}
	return x.src[x.toks[from].at:x.toks[to-1].stop]
}

// until is the text up to the semicolon.
func (x *program) until() string {
	from := x.i
	for x.peek().kind != end && !x.peek().op(";") {
		x.next()
	}
	return x.source(from, x.i)
}

func (x *program) into() (out []string) {
	if !x.has("into") {
		return nil
	}
	x.has("strict")
	for {
		out = append(out, x.ident())
		if !x.sym(",") {
			return out
		}
	}
}

func (x *program) store(names []string, r Result) {
	for i, n := range names {
		v := Value{}
		if len(r.Rows) > 0 && i < len(r.Rows[0]) {
			v = r.Rows[0][i]
		}
		x.set(n, v)
	}
}

func (x *program) branch() {
	done := false
	for {
		yes := !done && x.s.eval(x.expr(), nil).truth()
		if !x.has("then") {
			x.fail()
		}
		if yes {
			done = true
			if x.statements(); x.over {
				return
			}
		} else {
			x.skipTo("elsif", "elseif", "else")
		}
		if x.has("elsif") || x.has("elseif") {
			continue
		}
		if x.has("else") {
			if done {
				x.skipTo()
			} else if x.statements(); x.over {
				return
			}
		}
		if !x.has("end", "if") {
			x.fail()
		}
		return
	}
}

func (x *program) raise() {
	x.next()
	level := "exception"
	if t := x.peek(); t.is("notice", "warning", "info", "log", "debug", "exception") {
		level = strings.ToLower(x.next().s)
	}
	msg := x.next().s
	for x.sym(",") {
		msg = strings.Replace(msg, "%", x.s.eval(x.expr(), nil).Text(), 1)
	}
	x.until()
	switch level {
	case "exception":
		x.s.fail(fault(0, "P0001", msg, ""))
	case "notice":
		x.s.notices = append(x.s.notices, msg)
	case "warning", "info":
		x.s.notices = append(x.s.notices, strings.ToUpper(level)+":"+msg)
	}
}

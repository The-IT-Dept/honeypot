package py

import (
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// Exc is what an instance of an exception holds.
type Exc struct {
	cls            *Type
	args           *Tuple
	cause, context *Object
	suppress       bool
	tb             *Traceback
	f              map[string]Value // attributes that its kind of exception has
	mark
}

// Traceback is a place that an exception came through, and the next one further in.
type Traceback struct {
	next  *Traceback
	frame *Frame
	pos   place
	pc    int
	mark
}

// pyErr is a Python exception on its way up through Go.
type pyErr struct{ o *Object }

// exit ends the program at once.
type exit struct {
	status int
	now    bool // without what a program does at its end
}

// The exceptions.
var (
	BaseException       = holding("BaseException")
	ExceptionT          = excType("Exception", BaseException)
	SystemExit          = excType("SystemExit", BaseException, "code")
	KeyboardInterrupt   = excType("KeyboardInterrupt", BaseException)
	GeneratorExit       = excType("GeneratorExit", BaseException)
	StopIteration       = excType("StopIteration", ExceptionT, "value")
	StopAsyncIteration  = excType("StopAsyncIteration", ExceptionT)
	ArithmeticError     = excType("ArithmeticError", ExceptionT)
	OverflowError       = excType("OverflowError", ArithmeticError)
	ZeroDivisionError   = excType("ZeroDivisionError", ArithmeticError)
	_                   = excType("FloatingPointError", ArithmeticError)
	AssertionError      = excType("AssertionError", ExceptionT)
	AttributeError      = excType("AttributeError", ExceptionT, "name", "obj")
	BufferError         = excType("BufferError", ExceptionT)
	EOFError            = excType("EOFError", ExceptionT)
	ImportError         = excType("ImportError", ExceptionT, "msg", "name", "path", "name_from")
	ModuleNotFoundError = excType("ModuleNotFoundError", ImportError)
	LookupError         = excType("LookupError", ExceptionT)
	IndexError          = excType("IndexError", LookupError)
	KeyError            = excType("KeyError", LookupError)
	MemoryError         = excType("MemoryError", ExceptionT)
	NameError           = excType("NameError", ExceptionT, "name")
	UnboundLocalError   = excType("UnboundLocalError", NameError)
	OSError             = excType("OSError", ExceptionT, "errno", "strerror", "filename", "filename2")
	BlockingIOError     = excType("BlockingIOError", OSError, "characters_written")
	ChildProcessError   = excType("ChildProcessError", OSError)
	ConnectionError     = excType("ConnectionError", OSError)
	BrokenPipeError     = excType("BrokenPipeError", ConnectionError)
	connAborted         = excType("ConnectionAbortedError", ConnectionError)
	connRefused         = excType("ConnectionRefusedError", ConnectionError)
	connReset           = excType("ConnectionResetError", ConnectionError)
	FileExistsError     = excType("FileExistsError", OSError)
	FileNotFoundError   = excType("FileNotFoundError", OSError)
	InterruptedError    = excType("InterruptedError", OSError)
	IsADirectoryError   = excType("IsADirectoryError", OSError)
	NotADirectoryError  = excType("NotADirectoryError", OSError)
	PermissionError     = excType("PermissionError", OSError)
	ProcessLookupError  = excType("ProcessLookupError", OSError)
	TimeoutError        = excType("TimeoutError", OSError)
	ReferenceError      = excType("ReferenceError", ExceptionT)
	RuntimeError        = excType("RuntimeError", ExceptionT)
	NotImplementedError = excType("NotImplementedError", RuntimeError)
	RecursionError      = excType("RecursionError", RuntimeError)
	SyntaxError         = excType("SyntaxError", ExceptionT, "msg", "filename", "lineno", "offset", "text", "end_lineno", "end_offset", "print_file_and_line")
	IndentationError    = excType("IndentationError", SyntaxError)
	_                   = excType("TabError", IndentationError)
	SystemError         = excType("SystemError", ExceptionT)
	TypeError           = excType("TypeError", ExceptionT)
	ValueError          = excType("ValueError", ExceptionT)
	UnicodeError        = excType("UnicodeError", ValueError)
	UnicodeDecodeError  = excType("UnicodeDecodeError", UnicodeError, "encoding", "object", "start", "end", "reason")
	UnicodeEncodeError  = excType("UnicodeEncodeError", UnicodeError, "encoding", "object", "start", "end", "reason")
	_                   = excType("UnicodeTranslateError", UnicodeError, "object", "start", "end", "reason")
	Warning             = excType("Warning", ExceptionT)
	DeprecationWarning  = excType("DeprecationWarning", Warning)
	_                   = excType("PendingDeprecationWarning", Warning)
	RuntimeWarning      = excType("RuntimeWarning", Warning)
	syntaxWarning       = excType("SyntaxWarning", Warning)
	UserWarning         = excType("UserWarning", Warning)
	_                   = excType("FutureWarning", Warning)
	_                   = excType("ImportWarning", Warning)
	_                   = excType("UnicodeWarning", Warning)
	_                   = excType("BytesWarning", Warning)
	ResourceWarning     = excType("ResourceWarning", Warning)
	_                   = excType("EncodingWarning", Warning)
	BaseExceptionGroup  = excType("BaseExceptionGroup", BaseException, "message", "exceptions")
	ExceptionGroup      = excType("ExceptionGroup", BaseExceptionGroup)
)

// excTypes are all of them, by name.
var excTypes map[string]*Type

func excType(name string, base *Type, fields ...string) *Type {
	if excTypes == nil {
		excTypes = map[string]*Type{"BaseException": BaseException}
	}
	c := newType(name, base)
	excTypes[name] = c
	for _, f := range fields {
		g := c.attr(f, func(_ *Thread, self Value) Value {
			if v := self.(*Exc).f[f]; v != nil {
				return v
			}
			return None
		})
		g.set = func(_ *Thread, self, v Value) { self.(*Exc).put(f, v) }
		g.slot = true
	}
	return c
}

func (e *Exc) put(k string, v Value) {
	if v == nil {
		delete(e.f, k)
		return
	}
	if e.f == nil {
		e.f = map[string]Value{}
	}
	e.f[k] = v
}

// exc is what an exception holds.
func (o *Object) exc() *Exc { e, _ := o.val.(*Exc); return e }

// newExc makes an exception without running anything of Python's.
func newExc(c *Type, args ...Value) *Object {
	e := &Exc{cls: c, args: NewTuple(args...)}
	excFields(e)
	return &Object{cls: c, dict: NewDict(), val: e}
}

// excFields fills in what an exception makes of its arguments.
func excFields(e *Exc) {
	a := e.args.l
	switch {
	case e.cls.is(OSError):
		if len(a) >= 2 && len(a) <= 5 {
			e.put("errno", a[0])
			e.put("strerror", a[1])
			if len(a) > 2 && a[2] != None {
				e.put("filename", a[2])
				if e.args = NewTuple(a[:2]...); len(a) > 4 && a[4] != None {
					e.put("filename2", a[4])
				}
			}
		}
	case e.cls.is(StopIteration):
		if len(a) > 0 {
			e.put("value", a[0])
		}
	case e.cls.is(SystemExit):
		switch len(a) {
		case 0:
		case 1:
			e.put("code", a[0])
		default:
			e.put("code", e.args)
		}
	case e.cls.is(ImportError):
		if len(a) == 1 {
			e.put("msg", a[0])
		}
	case e.cls.is(SyntaxError):
		if len(a) > 0 {
			e.put("msg", a[0])
		}
		if len(a) == 2 {
			if l, ok := a[1].(*Tuple); ok {
				for i, k := range []string{"filename", "lineno", "offset", "text", "end_lineno", "end_offset"} {
					if i < len(l.l) {
						e.put(k, l.l[i])
					}
				}
			}
		}
	case e.cls.is(UnicodeDecodeError), e.cls.is(UnicodeEncodeError):
		if len(a) == 5 {
			for i, k := range []string{"encoding", "object", "start", "end", "reason"} {
				e.put(k, a[i])
			}
		}
	case e.cls.is(BaseExceptionGroup):
		if len(a) == 2 {
			e.put("message", a[0])
			e.put("exceptions", a[1])
		}
	}
}

func (t *Thread) raise(c *Type, format string, a ...any) {
	if s := t.sprintf(format, a...); s != "" {
		t.throw(newExc(c, s))
	}
	t.throw(newExc(c))
}

// throw raises an exception. What is being handled becomes its context.
func (t *Thread) throw(o *Object) {
	n := 400
	for _, v := range o.exc().args.l {
		if s, ok := v.(string); ok {
			n += len(s)
		}
	}
	t.note(n)
	t.context(o)
	panic(&pyErr{o})
}

func (t *Thread) context(o *Object) {
	e := o.exc()
	if h := t.handled(); h != nil && h != o && e.context == nil {
		for c := h; c != nil; c = c.exc().context { // no circles
			if c.exc().context == o {
				c.exc().context = nil
				break
			}
		}
		e.context = h
	}
}

// catch runs f and returns the exception it ended with, if that is one of these.
func (t *Thread) catch(f func(), of ...*Type) (o *Object) {
	fr, depth, h := t.frame, t.depth, t.exc
	defer func() {
		switch e := recover().(type) {
		case nil:
		case *pyErr:
			if len(of) > 0 && !slices.ContainsFunc(of, e.o.cls.is) {
				panic(e)
			}
			t.frame, t.depth, t.exc = fr, depth, h
			o = e.o
		default:
			panic(e)
		}
	}()
	f()
	return nil
}

func strerror(n int64) string { return unix.Strerror(n) }

var osErrors = map[int64]*Type{
	1: PermissionError, 13: PermissionError, 2: FileNotFoundError, 3: ProcessLookupError, 4: InterruptedError, 10: ChildProcessError, 11: BlockingIOError, 114: BlockingIOError, 115: BlockingIOError, 17: FileExistsError,
	20: NotADirectoryError, 21: IsADirectoryError, 32: BrokenPipeError, 108: BrokenPipeError, 103: connAborted, 104: connReset, 111: connRefused, 110: TimeoutError,
}

func errnoOf(err error) int64 { return unix.Number(err) }

// osError makes the exception of a system call that failed.
func osError(n int64, names ...Value) *Object {
	c := osErrors[n]
	if c == nil {
		c = OSError
	}
	a := []Value{n, strerror(n)}
	switch len(names) {
	case 1:
		a = append(a, names[0])
	case 2:
		a = append(a, names[0], None, names[1])
	}
	return newExc(c, a...)
}

// check raises err, if there is one, as OSError.
func (t *Thread) check(err error, names ...Value) {
	if err != nil {
		t.stopped()
		for i, v := range names {
			if v != nil && v != None && !t.isA(v, intT) && !t.isA(v, strT) && t.special(v, "__fspath__") != nil {
				names[i] = t.fsText(v)
			}
		}
		t.throw(osError(errnoOf(err), names...))
	}
}

func init() {
	c := BaseException
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		cls := a[0].(*Type)
		if cls == OSError && len(a) > 2 && len(a) < 7 {
			if n, ok := a[1].(int64); ok && osErrors[n] != nil {
				cls = osErrors[n]
			}
		}
		e := &Exc{cls: cls, args: &Tuple{l: t.clone(a[1:])}}
		excFields(e)
		return e
	}
	init := c.defRaw("__init__", func(t *Thread, a []Value, kw *Kw) Value {
		e := a[0].(*Object).exc()
		if kw != nil && !e.cls.is(ImportError) && !e.cls.is(AttributeError) && !e.cls.is(NameError) {
			t.raise(TypeError, "%s() takes no keyword arguments", e.cls.name)
		}
		e.args = NewTuple(t.clone(a[1:])...)
		excFields(e)
		if kw != nil {
			for i, k := range kw.k {
				if _, ok := e.cls.find(k).(*getset); !ok {
					t.raise(TypeError, "%s() got an unexpected keyword argument '%s'", e.cls.name, k)
				}
				e.put(k, kw.v[i])
			}
		}
		return None
	})
	init.whole = true
	c.def("__str__", "", func(t *Thread, a []Value) Value { return t.excText(a[0].(*Exc)) })
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		e := a[0].(*Exc)
		if len(e.args.l) == 1 {
			return t.cat(e.cls.name, "(", t.repr(e.args.l[0]), ")")
		}
		return t.cat(e.cls.name, t.repr(e.args))
	})
	c.def("with_traceback", "tb, /", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		t.setTB(o, a[1])
		return o
	}).whole = true
	c.def("add_note", "note, /", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		if _, ok := a[1].(string); !ok {
			t.raise(TypeError, "note must be a str, not '%s'", t.typeName(a[1]))
		}
		l, ok := o.dict.Str("__notes__")
		if !ok {
			l = NewList()
			o.dict.SetStr("__notes__", l)
		}
		if l, ok := l.(*List); ok {
			l.l = append(l.l, a[1])
		}
		return None
	}).whole = true
	c.def("__reduce__", "", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		if o.dict.Len() > 0 {
			return NewTuple(o.cls, o.exc().args, o.dict)
		}
		return NewTuple(o.cls, o.exc().args)
	}).whole = true
	c.def("__setstate__", "state, /", func(t *Thread, a []Value) Value {
		if d, ok := a[1].(*Dict); ok {
			for _, e := range d.ents {
				if s, ok := e.k.(string); ok {
					t.setattr(a[0], s, e.v)
				}
			}
		}
		return None
	}).whole = true
	args := c.attr("args", func(_ *Thread, v Value) Value { return v.(*Exc).args })
	args.set = func(t *Thread, v, x Value) { v.(*Exc).args = t.tuple(x) }
	link := func(name string, at func(e *Exc) **Object) {
		c.attr(name, func(_ *Thread, v Value) Value {
			if o := *at(v.(*Exc)); o != nil {
				return o
			}
			return None
		}).set = func(t *Thread, v, x Value) {
			o, _ := x.(*Object)
			if x != None && (o == nil || o.exc() == nil) {
				t.raise(TypeError, "exception %s must be None or derive from BaseException", strings.Trim(name, "_"))
			}
			if *at(v.(*Exc)) = o; name == "__cause__" {
				v.(*Exc).suppress = true
			}
		}
	}
	link("__cause__", func(e *Exc) **Object { return &e.cause })
	link("__context__", func(e *Exc) **Object { return &e.context })
	c.attr("__suppress_context__", func(_ *Thread, v Value) Value { return v.(*Exc).suppress }).set = func(t *Thread, v, x Value) { v.(*Exc).suppress = t.truth(x) }
	c.attr("__traceback__", func(_ *Thread, v Value) Value {
		if tb := v.(*Exc).tb; tb != nil {
			return tb
		}
		return None
	}).set = func(t *Thread, v, x Value) {
		tb, _ := x.(*Traceback)
		v.(*Exc).tb = tb
	}

	KeyError.def("__str__", "", func(t *Thread, a []Value) Value {
		if e := a[0].(*Exc); len(e.args.l) == 1 {
			return t.repr(e.args.l[0])
		}
		return t.excText(a[0].(*Exc))
	})

	g := BaseExceptionGroup
	groupOf := func(o *Object, l []Value) *Object {
		n := newExc(o.cls, o.exc().f["message"], NewList(l...))
		n.exc().put("exceptions", NewTuple(l...))
		n.exc().tb, n.exc().cause, n.exc().context = o.exc().tb, o.exc().cause, o.exc().context
		return n
	}
	g.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) != 3 {
			t.raise(TypeError, "BaseExceptionGroup.__new__() takes exactly 2 arguments (%d given)", len(a)-1)
		}
		l := t.list(a[2])
		if len(l) == 0 {
			t.raise(ValueError, "second argument (exceptions) must be a non-empty sequence")
		}
		for i, x := range l {
			if o, ok := x.(*Object); !ok || o.exc() == nil {
				t.raise(ValueError, "Item %d of second argument (exceptions) is not an exception", i)
			}
		}
		return &Exc{cls: a[0].(*Type), args: NewTuple(a[1], a[2]), f: map[string]Value{"message": a[1], "exceptions": NewTuple(l...)}}
	}
	g.defRaw("__init__", func(*Thread, []Value, *Kw) Value { return None })
	g.def("__str__", "", func(t *Thread, a []Value) Value {
		l := a[0].(*Exc).f["exceptions"].(*Tuple).l
		return t.cat(t.str(a[0].(*Exc).f["message"]), " (", formatInt(int64(len(l))), " sub-exception", plural(len(l)), ")")
	})
	var split func(t *Thread, o *Object, by Value) (yes, no Value)
	split = func(t *Thread, o *Object, by Value) (yes, no Value) {
		t.nest("")
		defer func() { t.depth -= nested }()
		var match bool
		if c, ok := by.(*Type); ok {
			match = t.isA(o, c)
		} else if _, ok := by.(*Tuple); ok {
			match = t.isInstance(o, by)
		} else {
			match = t.truth(t.call1(by, o))
		}
		if match {
			return o, None
		}
		if !o.cls.is(BaseExceptionGroup) {
			return None, o
		}
		var a, b []Value
		for _, x := range o.exc().f["exceptions"].(*Tuple).l {
			y, n := split(t, x.(*Object), by)
			if y != None {
				a = t.push(a, y)
			}
			if n != None {
				b = t.push(b, n)
			}
		}
		yes, no = None, None
		if a != nil {
			yes = groupOf(o, a)
		}
		if b != nil {
			no = groupOf(o, b)
		}
		return yes, no
	}
	g.def("split", "condition, /", func(t *Thread, a []Value) Value {
		y, n := split(t, a[0].(*Object), a[1])
		return NewTuple(y, n)
	}).whole = true
	g.def("subgroup", "condition, /", func(t *Thread, a []Value) Value {
		y, _ := split(t, a[0].(*Object), a[1])
		return y
	}).whole = true
	g.def("derive", "excs, /", func(t *Thread, a []Value) Value { return groupOf(a[0].(*Object), t.list(a[1])) }).whole = true
	groupSplit = split
}

var groupSplit func(t *Thread, o *Object, by Value) (yes, no Value)

func (t *Thread) setTB(o *Object, v Value) {
	tb, ok := v.(*Traceback)
	if !ok && v != None {
		t.raise(TypeError, "__traceback__ must be a traceback or None")
	}
	o.exc().tb = tb
}

// excText is str() of an exception.
func (t *Thread) excText(e *Exc) string {
	switch {
	case e.cls.is(OSError) && e.f["errno"] != nil:
		s := t.cat("[Errno ", t.str(e.f["errno"]), "] ", t.str(e.f["strerror"]))
		if f := e.f["filename"]; f != nil {
			s += t.cat(": ", t.repr(f))
			if g := e.f["filename2"]; g != nil {
				s += t.cat(" -> ", t.repr(g))
			}
		}
		return s
	case e.cls.is(SyntaxError):
		s := t.str(e.f["msg"])
		line := e.f["lineno"]
		name, _ := e.f["filename"].(string)
		name = name[strings.LastIndexByte(name, '/')+1:]
		if n, ok := line.(int64); ok {
			if name != "" {
				return t.cat(s, " (", name, ", line ", formatInt(n), ")")
			}
			return t.cat(s, " (line ", formatInt(n), ")")
		}
		return s
	case e.cls.is(ImportError) && e.f["msg"] != nil:
		return t.str(e.f["msg"])
	case e.cls.is(UnicodeDecodeError) && e.f["reason"] != nil:
		b, _ := base(e.f["object"]).(Bytes)
		from, _ := e.f["start"].(int64)
		to, _ := e.f["end"].(int64)
		if to == from+1 && from < int64(len(b)) {
			return t.sprintf("'%s' codec can't decode byte 0x%02x in position %d: %s", e.f["encoding"], b[from], from, e.f["reason"])
		}
		return t.sprintf("'%s' codec can't decode bytes in position %d-%d: %s", e.f["encoding"], from, to-1, e.f["reason"])
	case e.cls.is(UnicodeEncodeError) && e.f["reason"] != nil:
		s, _ := base(e.f["object"]).(string)
		from, _ := e.f["start"].(int64)
		to, _ := e.f["end"].(int64)
		if to == from+1 {
			var x index
			x.of(t, s)
			r, _ := firstRune(s[x.byteAt(int(from)):])
			return t.sprintf("'%s' codec can't encode character %s in position %d: %s", e.f["encoding"], t.replaced(t.ascii(t.quote(chr(r))), "\\\\", "\\", -1), from, e.f["reason"])
		}
		return t.sprintf("'%s' codec can't encode characters in position %d-%d: %s", e.f["encoding"], from, to-1, e.f["reason"])
	}
	switch l := e.args.l; len(l) {
	case 0:
		return ""
	case 1:
		return t.str(l[0])
	}
	return t.repr(e.args)
}

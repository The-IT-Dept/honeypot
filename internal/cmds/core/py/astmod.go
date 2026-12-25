package py

import (
	"math/big"
	"slices"
	"strings"
)

// This file is the module _ast: the tree of a program as Python objects.

// astText has the classes: name, base, fields, and which of those are None when they are left out.
const astText = `mod AST - -
Module mod body,type_ignores -
Interactive mod body -
Expression mod body -
FunctionType mod argtypes,returns -
stmt AST - -
FunctionDef stmt name,args,body,decorator_list,returns,type_comment,type_params returns,type_comment
AsyncFunctionDef stmt name,args,body,decorator_list,returns,type_comment,type_params returns,type_comment
ClassDef stmt name,bases,keywords,body,decorator_list,type_params -
Return stmt value value
Delete stmt targets -
Assign stmt targets,value,type_comment type_comment
TypeAlias stmt name,type_params,value -
AugAssign stmt target,op,value -
AnnAssign stmt target,annotation,value,simple value
For stmt target,iter,body,orelse,type_comment type_comment
AsyncFor stmt target,iter,body,orelse,type_comment type_comment
While stmt test,body,orelse -
If stmt test,body,orelse -
With stmt items,body,type_comment type_comment
AsyncWith stmt items,body,type_comment type_comment
Match stmt subject,cases -
Raise stmt exc,cause exc,cause
Try stmt body,handlers,orelse,finalbody -
TryStar stmt body,handlers,orelse,finalbody -
Assert stmt test,msg msg
Import stmt names -
ImportFrom stmt module,names,level module,level
Global stmt names -
Nonlocal stmt names -
Expr stmt value -
Pass stmt - -
Break stmt - -
Continue stmt - -
expr AST - -
BoolOp expr op,values -
NamedExpr expr target,value -
BinOp expr left,op,right -
UnaryOp expr op,operand -
Lambda expr args,body -
IfExp expr test,body,orelse -
Dict expr keys,values -
Set expr elts -
ListComp expr elt,generators -
SetComp expr elt,generators -
DictComp expr key,value,generators -
GeneratorExp expr elt,generators -
Await expr value -
Yield expr value value
YieldFrom expr value -
Compare expr left,ops,comparators -
Call expr func,args,keywords -
FormattedValue expr value,conversion,format_spec format_spec
JoinedStr expr values -
Constant expr value,kind kind
Attribute expr value,attr,ctx -
Subscript expr value,slice,ctx -
Starred expr value,ctx -
Name expr id,ctx -
List expr elts,ctx -
Tuple expr elts,ctx -
Slice expr lower,upper,step lower,upper,step
expr_context AST - -
Load expr_context - -
Store expr_context - -
Del expr_context - -
boolop AST - -
And boolop - -
Or boolop - -
operator AST - -
Add operator - -
Sub operator - -
Mult operator - -
MatMult operator - -
Div operator - -
Mod operator - -
Pow operator - -
LShift operator - -
RShift operator - -
BitOr operator - -
BitXor operator - -
BitAnd operator - -
FloorDiv operator - -
unaryop AST - -
Invert unaryop - -
Not unaryop - -
UAdd unaryop - -
USub unaryop - -
cmpop AST - -
Eq cmpop - -
NotEq cmpop - -
Lt cmpop - -
LtE cmpop - -
Gt cmpop - -
GtE cmpop - -
Is cmpop - -
IsNot cmpop - -
In cmpop - -
NotIn cmpop - -
comprehension AST target,iter,ifs,is_async -
excepthandler AST - -
ExceptHandler excepthandler type,name,body type,name
arguments AST posonlyargs,args,vararg,kwonlyargs,kw_defaults,kwarg,defaults vararg,kwarg
arg AST arg,annotation,type_comment annotation,type_comment
keyword AST arg,value arg
alias AST name,asname asname
withitem AST context_expr,optional_vars optional_vars
match_case AST pattern,guard,body guard
pattern AST - -
MatchValue pattern value -
MatchSingleton pattern value -
MatchSequence pattern patterns -
MatchMapping pattern keys,patterns,rest rest
MatchClass pattern cls,patterns,kwd_attrs,kwd_patterns -
MatchStar pattern name name
MatchAs pattern pattern,name pattern,name
MatchOr pattern patterns -
type_ignore AST - -
TypeIgnore type_ignore lineno,tag -
type_param AST - -
TypeVar type_param name,bound bound
ParamSpec type_param name -
TypeVarTuple type_param name -`

type astClass struct {
	typ    *Type
	fields []string
	placed bool
}

func init() {
	m := library("_ast", func(t *Thread, d *Dict) {
		for k, c := range t.astClasses() {
			d.SetStr(k, c.typ)
		}
	})
	m.set("PyCF_ONLY_AST", int64(1024))
	m.set("PyCF_TYPE_COMMENTS", int64(4096))
	m.set("PyCF_ALLOW_TOP_LEVEL_AWAIT", int64(8192))
}

// astClasses are the classes of one program, for the library changes them.
func (t *Thread) astClasses() map[string]*astClass {
	if t.in.ast != nil {
		return t.in.ast
	}
	all := map[string]*astClass{}
	t.in.ast = all
	own := func(name string, base *Type) *Type {
		c := &Type{name: name, qual: name, module: "ast", dict: NewDict(), bases: []*Type{base}, hasDict: true}
		c.mro = push(t, []*Type{c}, base.mro...)
		c.dict.SetStr("__module__", "ast")
		return c
	}
	root := own("AST", objectT)
	root.dict.SetStr("_fields", &Tuple{})
	root.dict.SetStr("_attributes", &Tuple{})
	root.dict.SetStr("__match_args__", &Tuple{})
	all["AST"] = &astClass{typ: root}
	marks := strTuple("lineno", "col_offset", "end_lineno", "end_col_offset")
	for l := range strings.Lines(astText) {
		f := strings.Fields(l)
		c := own(f[0], all[f[1]].typ)
		t.in.subs[all[f[1]].typ] = push(t, t.in.subs[all[f[1]].typ], c)
		x := &astClass{typ: c}
		if f[2] != "-" {
			x.fields = t.parts(f[2], ",", -1)
		}
		switch f[0] {
		case "stmt", "expr", "excepthandler", "arg", "keyword", "alias", "pattern", "type_param":
			c.dict.SetStr("_attributes", marks)
			c.dict.SetStr("end_lineno", None)
			c.dict.SetStr("end_col_offset", None)
		}
		x.placed = len(c.find("_attributes").(*Tuple).l) > 0
		c.dict.SetStr("_fields", strTuple(x.fields...))
		c.dict.SetStr("__match_args__", strTuple(x.fields...))
		if f[3] != "-" {
			for _, k := range t.parts(f[3], ",", -1) {
				c.dict.SetStr(k, None)
			}
		}
		all[f[0]] = x
	}
	root.defRaw("__init__", func(t *Thread, a []Value, kw *Kw) Value {
		o := a[0].(*Object)
		fields := t.list(t.getattr(o, "_fields"))
		if len(a)-1 > len(fields) {
			t.raise(TypeError, "%s constructor takes at most %d positional argument%s", o.cls.name, len(fields), plural(len(fields)))
		}
		for i, v := range a[1:] {
			t.setattr(o, t.str(fields[i]), v)
		}
		if kw != nil {
			for i, k := range kw.k {
				if slices.ContainsFunc(fields[:len(a)-1], func(v Value) bool { return v == k }) {
					t.raise(TypeError, "%s got multiple values for argument '%s'", o.cls.name, k)
				}
				t.setattr(o, k, kw.v[i])
			}
		}
		return None
	})
	root.def("__reduce_ex__", "protocol, /", func(t *Thread, a []Value) Value {
		return NewTuple(t.typeOf(a[0]), &Tuple{}, a[0].(*Object).dict)
	})
	return all
}

// treeMaker turns nodes into objects.
type treeMaker struct{ t *Thread }

func (m treeMaker) make(name string, at *place, vals ...Value) *Object {
	c := m.t.astClasses()[name]
	o := &Object{cls: c.typ, dict: NewDict()}
	for i, v := range vals {
		if v == nil {
			v = None
		}
		o.dict.SetStr(c.fields[i], v)
	}
	if at != nil && c.placed {
		o.dict.SetStr("lineno", int64(at.line))
		o.dict.SetStr("col_offset", int64(at.c0))
		o.dict.SetStr("end_lineno", int64(at.eline))
		o.dict.SetStr("end_col_offset", int64(at.c1))
	}
	m.t.charge(400)
	m.t.step(4)
	return o
}

func (m treeMaker) list(l []*Node, ctx string) Value {
	out := &List{}
	for _, n := range l {
		out.l = m.t.push(out.l, m.node(n, ctx))
	}
	return out
}

func (m treeMaker) opt(n *Node) Value {
	if n == nil {
		return None
	}
	return m.node(n, "Load")
}

func nameOr(s string) Value {
	if s == "" {
		return None
	}
	return s
}

func (m treeMaker) strs(l []string) Value {
	out := m.t.values(len(l))
	for i, s := range l {
		out[i] = s
	}
	return &List{l: out}
}

var opClasses = map[string]string{"+": "Add", "-": "Sub", "*": "Mult", "@": "MatMult", "/": "Div", "%": "Mod", "**": "Pow", "<<": "LShift", ">>": "RShift", "|": "BitOr", "^": "BitXor", "&": "BitAnd", "//": "FloorDiv", "and": "And", "or": "Or", "==": "Eq", "!=": "NotEq", "<": "Lt", "<=": "LtE", ">": "Gt", ">=": "GtE", "is": "Is", "is not": "IsNot", "in": "In", "not in": "NotIn"}

func (m treeMaker) args(a *arguments) Value {
	arg := func(n *Node) Value {
		if n == nil {
			return None
		}
		return m.make("arg", &n.at, n.s, m.opt(n.a), None)
	}
	var only, pos, kw, kwd, def []Value
	for i, n := range a.pos {
		if i < a.only {
			only = m.t.push(only, arg(n))
		} else {
			pos = m.t.push(pos, arg(n))
		}
		if n.b != nil {
			def = m.t.push(def, m.opt(n.b))
		}
	}
	for _, n := range a.kwonly {
		kw, kwd = m.t.push(kw, arg(n)), m.t.push(kwd, m.opt(n.b))
	}
	return m.make("arguments", nil, &List{l: only}, &List{l: pos}, arg(a.star), &List{l: kw}, &List{l: kwd}, arg(a.kw), &List{l: def})
}

func (m treeMaker) node(n *Node, ctx string) Value {
	if n == nil {
		return None
	}
	m.t.nest(" during ast construction")
	defer func() { m.t.depth -= nested }()
	at := &n.at
	in := func(n *Node) Value { return m.node(n, "Load") }
	mk := func(name string, vals ...Value) Value { return m.make(name, at, vals...) }
	async := func(name string) string {
		if n.n != 0 {
			return "Async" + name
		}
		return name
	}
	op := func(s string) Value { return m.make(opClasses[s], nil) }
	c := func() Value { return m.make(ctx, nil) }
	final, _ := n.x.([]*Node)
	switch n.k {
	case kModule:
		return mk("Module", m.list(n.l, ctx), &List{})
	case kFunctionDef:
		return mk(async("FunctionDef"), n.s, m.args(n.x.(*arguments)), m.list(n.l, ctx), m.list(n.m, ctx), in(n.a), None, m.list(n.o, ctx))
	case kClassDef:
		p := n.x.(*classParts)
		return mk("ClassDef", n.s, m.list(p.bases, ctx), m.list(p.keywords, ctx), m.list(n.l, ctx), m.list(n.m, ctx), m.list(n.o, ctx))
	case kReturn:
		return mk("Return", in(n.a))
	case kDelete:
		return mk("Delete", m.list(n.l, "Del"))
	case kAssign:
		return mk("Assign", m.list(n.l, "Store"), in(n.a), None)
	case kAugAssign:
		return mk("AugAssign", m.node(n.a, "Store"), op(n.s), in(n.b))
	case kAnnAssign:
		return mk("AnnAssign", m.node(n.a, "Store"), in(n.b), in(n.c), int64(n.n))
	case kTypeAlias:
		return mk("TypeAlias", m.node(n.a, "Store"), m.list(n.o, ctx), in(n.b))
	case kFor:
		return mk(async("For"), m.node(n.a, "Store"), in(n.b), m.list(n.l, ctx), m.list(n.m, ctx), None)
	case kWhile:
		return mk("While", in(n.a), m.list(n.l, ctx), m.list(n.m, ctx))
	case kIf:
		return mk("If", in(n.a), m.list(n.l, ctx), m.list(n.m, ctx))
	case kWith:
		return mk(async("With"), m.list(n.o, ctx), m.list(n.l, ctx), None)
	case kWithItem:
		return mk("withitem", in(n.a), m.node(n.b, "Store"))
	case kMatch:
		return mk("Match", in(n.a), m.list(n.o, ctx))
	case kMatchCase:
		return mk("match_case", in(n.a), in(n.b), m.list(n.l, ctx))
	case kRaise:
		return mk("Raise", in(n.a), in(n.b))
	case kTry:
		return mk(map[int]string{0: "Try", 1: "TryStar"}[n.n], m.list(n.l, ctx), m.list(n.o, ctx), m.list(n.m, ctx), m.list(final, ctx))
	case kHandler:
		return mk("ExceptHandler", in(n.a), nameOr(n.s), m.list(n.l, ctx))
	case kAssert:
		return mk("Assert", in(n.a), in(n.b))
	case kImport:
		return mk("Import", m.list(n.o, ctx))
	case kImportFrom:
		return mk("ImportFrom", nameOr(n.s), m.list(n.o, ctx), int64(n.n))
	case kAlias:
		return mk("alias", n.s, n.v)
	case kGlobal, kNonlocal:
		names, _ := n.x.([]string)
		return mk(map[kind]string{kGlobal: "Global", kNonlocal: "Nonlocal"}[n.k], m.strs(names))
	case kExpr:
		return mk("Expr", in(n.a))
	case kPass, kBreak, kContinue:
		return mk(map[kind]string{kPass: "Pass", kBreak: "Break", kContinue: "Continue"}[n.k])
	case kBoolOp:
		return mk("BoolOp", op(n.s), m.list(n.l, ctx))
	case kNamedExpr:
		return mk("NamedExpr", m.node(n.a, "Store"), in(n.b))
	case kBinOp:
		return mk("BinOp", in(n.a), op(n.s), in(n.b))
	case kUnaryOp:
		return mk("UnaryOp", m.make(map[string]string{"-": "USub", "+": "UAdd", "~": "Invert", "not": "Not"}[n.s], nil), in(n.a))
	case kLambda:
		return mk("Lambda", m.args(n.x.(*arguments)), in(n.a))
	case kIfExp:
		return mk("IfExp", in(n.a), in(n.b), in(n.c))
	case kDict:
		return mk("Dict", m.list(n.l, ctx), m.list(n.m, ctx))
	case kSet:
		return mk("Set", m.list(n.l, ctx))
	case kListComp, kSetComp, kGeneratorExp:
		return mk(map[kind]string{kListComp: "ListComp", kSetComp: "SetComp", kGeneratorExp: "GeneratorExp"}[n.k], in(n.a), m.list(n.o, ctx))
	case kDictComp:
		return mk("DictComp", in(n.a), in(n.b), m.list(n.o, ctx))
	case kComprehension:
		return mk("comprehension", m.node(n.a, "Store"), in(n.b), m.list(n.l, "Load"), int64(n.n))
	case kAwait:
		return mk("Await", in(n.a))
	case kYield:
		return mk("Yield", in(n.a))
	case kYieldFrom:
		return mk("YieldFrom", in(n.a))
	case kCompare:
		l := &List{}
		ops, _ := n.x.([]string)
		for _, s := range ops {
			l.l = m.t.push(l.l, op(s))
		}
		return mk("Compare", in(n.a), l, m.list(n.l, ctx))
	case kCall:
		return mk("Call", in(n.a), m.list(n.l, "Load"), m.list(n.m, "Load"))
	case kKeyword:
		return mk("keyword", nameOr(n.s), in(n.a))
	case kFormattedValue:
		conv := int64(n.n)
		if conv == 0 {
			conv = -1
		}
		return mk("FormattedValue", in(n.a), conv, in(n.b))
	case kJoinedStr:
		return mk("JoinedStr", m.list(n.l, ctx))
	case kConstant:
		return mk("Constant", orNone(n.v), None)
	case kAttribute:
		return mk("Attribute", in(n.a), n.s, c())
	case kSubscript:
		return mk("Subscript", in(n.a), in(n.b), c())
	case kStarred:
		return mk("Starred", m.node(n.a, ctx), c())
	case kName:
		return mk("Name", n.s, c())
	case kList:
		return mk("List", m.list(n.l, ctx), c())
	case kTuple:
		return mk("Tuple", m.list(n.l, ctx), c())
	case kSlice:
		return mk("Slice", in(n.a), in(n.b), in(n.c))
	case kMatchValue:
		return mk("MatchValue", in(n.a))
	case kMatchSingleton:
		return mk("MatchSingleton", orNone(n.v))
	case kMatchSequence:
		return mk("MatchSequence", m.list(n.l, ctx))
	case kMatchMapping:
		return mk("MatchMapping", m.list(n.l, ctx), m.list(n.m, ctx), nameOr(n.s))
	case kMatchClass:
		names, _ := n.x.([]string)
		return mk("MatchClass", in(n.a), m.list(n.l, ctx), m.strs(names), m.list(n.m, ctx))
	case kMatchStar:
		return mk("MatchStar", nameOr(n.s))
	case kMatchAs:
		return mk("MatchAs", in(n.a), nameOr(n.s))
	case kMatchOr:
		return mk("MatchOr", m.list(n.l, ctx))
	case kTypeVar:
		return mk("TypeVar", n.s, in(n.a))
	case kParamSpec:
		return mk("ParamSpec", n.s)
	case kTypeVarTuple:
		return mk("TypeVarTuple", n.s)
	}
	return None
}

// tree is what compile gives with PyCF_ONLY_AST.
func (t *Thread) tree(s, name, mode string) Value {
	if strings.IndexByte(s, 0) >= 0 {
		t.throw(newExc(SyntaxError, "source code string cannot contain null bytes"))
	}
	t.charge(len(s))
	var n *Node
	src := &source{name: name, text: s, bare: mode != "exec"}
	t.parsing(src, func() {
		if mode == "eval" {
			n, _ = parseExpr(src)
			return
		}
		n, _ = parseSource(src, false)
	})
	m := treeMaker{t}
	switch mode {
	case "eval":
		return m.make("Expression", nil, m.node(n, "Load"))
	case "single":
		return m.make("Interactive", nil, m.list(n.l, "Load"))
	}
	return m.node(n, "Load")
}

// compileTree compiles such objects, by way of the text that they stand for.
func (t *Thread) compileTree(o *Object, name, mode string) *Code {
	if !o.cls.is(t.astClasses()["mod"].typ) {
		t.raise(TypeError, "%s() arg 1 must be a string, bytes or code object", mode)
	}
	want := map[string]string{"exec": "Module", "eval": "Expression", "single": "Interactive"}[mode]
	if o.cls.name != want {
		t.raise(TypeError, "expected %s node, got %s", want, o.cls.name)
	}
	t.checkTree(o)
	return t.compileText(t.str(t.method(t.module("ast"), "unparse", o)), name, mode)
}

// checkTree complains about what is missing, as compile does.
func (t *Thread) checkTree(v Value) {
	t.nest(" during compilation")
	t.step(2)
	defer func() { t.depth -= nested }()
	switch x := v.(type) {
	case *List:
		for _, v := range x.l {
			t.checkTree(v)
		}
	case *Object:
		c := t.astClasses()[x.cls.name]
		if c == nil || !x.cls.is(c.typ) {
			return
		}
		if c.placed && t.attr(x, "lineno") == nil {
			t.raise(TypeError, "required field \"lineno\" missing from %s", map[bool]string{true: "stmt", false: "expr"}[x.cls.is(t.astClasses()["stmt"].typ)])
		}
		for _, f := range c.fields {
			y := t.attr(x, f)
			if y == nil {
				t.raise(TypeError, "required field \"%s\" missing from %s", f, x.cls.name)
			}
			switch y.(type) {
			case *List, *Object:
				t.checkTree(y)
			}
		}
	case *big.Int:
	}
}

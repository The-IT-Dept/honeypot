package py

type kind uint8

// Kinds of node, named as in the module ast.
const (
	kNone kind = iota
	kModule
	kFunctionDef
	kClassDef
	kReturn
	kDelete
	kAssign
	kAugAssign
	kAnnAssign
	kTypeAlias
	kFor
	kWhile
	kIf
	kWith
	kWithItem
	kMatch
	kMatchCase
	kRaise
	kTry
	kHandler
	kAssert
	kImport
	kImportFrom
	kAlias
	kGlobal
	kNonlocal
	kExpr
	kPass
	kBreak
	kContinue
	kBoolOp
	kNamedExpr
	kBinOp
	kUnaryOp
	kLambda
	kIfExp
	kDict
	kSet
	kListComp
	kSetComp
	kDictComp
	kGeneratorExp
	kComprehension
	kAwait
	kYield
	kYieldFrom
	kCompare
	kCall
	kKeyword
	kFormattedValue
	kJoinedStr
	kConstant
	kAttribute
	kSubscript
	kStarred
	kName
	kList
	kTuple
	kSlice
	kMatchValue
	kMatchSingleton
	kMatchSequence
	kMatchMapping
	kMatchClass
	kMatchStar
	kMatchAs
	kMatchOr
	kTypeVar
	kParamSpec
	kTypeVarTuple
	kArg
)

// place is where something stands in the source. op is the operator of an expression, or the bracket, for the marks
// below a line of a traceback.
type place struct {
	line, eline int32
	c0, c1      int32
	op, opEnd   int32
	opLine      int32
}

// Node is a piece of the program. Which of its fields mean what is written where the parser makes it, and in fields.
type Node struct {
	k       kind
	paren   bool
	n       int // async, a level, a conversion, or simple
	at      place
	s       string
	v       Value
	a, b, c *Node
	l, m, o []*Node
	x       any
	lazy    *lazyBody
}

// arguments are those of a def or a lambda.
type arguments struct {
	pos    []*Node // kArg: s is the name, a the annotation, b the default
	only   int     // so many of pos are positional only
	star   *Node
	kwonly []*Node
	kw     *Node
}

// classParts are the bases and so on of a class.
type classParts struct {
	bases, keywords []*Node
}

// lazyBody is the body of a function of the library, which is read when it is first called.
type lazyBody struct {
	off, line, start int
	indent, narrow   []int
}

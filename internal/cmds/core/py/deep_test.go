package py_test

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
)

// shallow says why a function that calls itself, by way of others or not, may do without nest and deeper.
var shallow = map[string]string{
	"compile.go":              "it follows a tree, which is no deeper than the parser made it",
	"scope.go":                "it follows a tree, which is no deeper than the parser made it",
	"match.go":                "it follows a tree, which is no deeper than the parser made it",
	"parse.go assignable":     "it follows a tree, which is no deeper than the parser made it",
	"parse.go generators":     "each is in brackets, of which the lexer lets 200 into one another",
	"parse.go field":          "a format in a format, of which the lexer lets two into one another",
	"lex.go fstring":          "it counts them itself",
	"lex.go ffield":           "it counts them itself",
	"fork.go":                 "what it copies it copies later, one after the other, but for classes, which have all of those above them in a list",
	"account.go look":         "a refusal does not ask again",
	"make.go sprintf":         "a refusal does not ask again",
	"make.go joinedBy":        "by way of a handler of signals, and there is one for each signal",
	"make.go values":          "by way of a handler of signals, and there is one for each signal",
	"bignum.go digits.write":  "halves",
	"bignum.go karatsuba":     "halves",
	"bignum.go number.read":   "halves",
	"mathmod.go product":      "halves",
	"seq.go sortBy.merge":     "halves",
	"builtins.go calledOver":  "the copy that a fork makes",
	"builtins.go filtered":    "the copy that a fork makes",
	"builtins.go numbered":    "the copy that a fork makes",
	"builtins.go zipped":      "the copy that a fork makes",
	"itertools.go counting":   "the copy that a fork makes",
	"functools.go keyOf":      "the copy that a fork makes",
	"datamod.go again":        "it does nothing a second time",
	"imports.go owned":        "it follows what Go's modules hold",
	"itertools.go repeating":  "the copy that a fork makes",
	"seq.go dictFrom":         "the copy that a fork makes",
	"seq.go listFrom":         "the copy that a fork makes",
	"seq.go rangeIter":        "the copy that a fork makes",
	"seq.go setFrom":          "the copy that a fork makes",
	"seq.go sliceIter":        "the copy that a fork makes",
	"seq.go strIter":          "the copy that a fork makes",
	"bytes.go bytesOf":        "for the value that an object has, which is not an object",
	"bytes.go isBytes":        "for the value that an object has, which is not an object",
	"dict.go keyOf":           "for the value that an object has, which is not an object, and packKey, which counts",
	"dict.go packKey":         "it counts them itself",
	"errors.go excText":       "what is in an exception is an object, whose str counts",
	"object.go index":         "for what __index__ gave, which is a number",
	"object.go contains":      "for the dict behind a view",
	"object.go item":          "for the dict behind a view",
	"object.go nativeCompare": "for the dict behind a view",
	"seq.go eachItem":         "for the dict behind a view",
	"seq.go setOp":            "once, with a set in place of a view",
	"num.go numCompare":       "once, the other way round",
	"value.go address":        "of an object, which has no hash of its own",
	"types.go sizeOf":         "for the value that an object has, which is not an object",
	"format.go formatWith":    "two, as in Python",
	"timemod.go strftime":     "for %c and the like, which stand for others",
	"traceback.go traceback":  "it stops at 20",
	"gridmod.go build.walk":   "an array has 32 dimensions at most",
	"gridmod.go draw":         "an array has 32 dimensions at most",
	"gridmod.go nested":       "an array has 32 dimensions at most",
	"imports.go module":       "for the modules of this package that need others of it",
	"sre.go group":            "the parts of a program, of which make lets a thousand into one another",
	"sre.go isElse":           "the parts of a program, of which make lets a thousand into one another",
	"sre.go try":              "the parts of a program, of which make lets a thousand into one another",
	"sre.go make":             "it counts them itself",
	"sreskip.go from":         "it looks at each instruction for each of four characters, and at 2000 of them",
	"xmlmod.go call":          "for the text before it",
	"xmlmod.go expand":        "it stops at 100",
}

// A value in a value in a value costs a visitor nothing, and Go ends the process when a stack is full. So whatever calls
// itself has a limit to that.
func TestNoneTooDeep(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, parser.SkipObjectResolution) //nolint:staticcheck // one package without build tags
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, n := range slices.Sorted(maps.Keys(pkgs["py"].Files)) {
		files = append(files, pkgs["py"].Files[n])
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: &stdOnly{importer.ForCompiler(fset, "source", nil), map[string]*types.Package{}}, Error: func(error) {}}
	_, _ = conf.Check("py", fset, files, info)
	calls, name := map[types.Object][]types.Object{}, map[types.Object]string{}
	// limits says that a statement counts how deep it is, for those after it.
	limits := func(s ast.Stmt) bool {
		if i, ok := s.(*ast.IfStmt); ok && i.Init != nil && len(i.Body.List) == 1 { // nest, written out
			s = i.Body.List[0]
		}
		e, ok := s.(*ast.ExprStmt)
		if !ok {
			return false
		}
		c, ok := e.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		f, ok := c.Fun.(*ast.SelectorExpr)
		return ok && slices.Contains([]string{"nest", "deeper", "enter", "tooDeep"}, f.Sel.Name)
	}
	var walk func(in types.Object, n ast.Node)
	list := func(in types.Object, l []ast.Stmt) {
		for _, s := range l {
			if limits(s) {
				return
			}
			walk(in, s)
		}
	}
	walk = func(in types.Object, n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BlockStmt:
				list(in, x.List)
				return false
			case *ast.CaseClause:
				for _, e := range x.List {
					walk(in, e)
				}
				list(in, x.Body)
				return false
			case *ast.AssignStmt:
				if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
					f, ok := x.Rhs[0].(*ast.FuncLit)
					id, isName := x.Lhs[0].(*ast.Ident)
					if ok && isName {
						o := info.Defs[id]
						if o == nil {
							o = info.Uses[id]
						}
						name[o] = name[in] + "." + id.Name
						walk(o, f.Body)
						return false
					}
				}
			case *ast.Ident:
				if o := info.Uses[x]; o != nil {
					calls[in] = append(calls[in], o)
				}
			}
			return true
		})
	}
	for _, f := range files {
		for _, d := range f.Decls {
			if g, ok := d.(*ast.FuncDecl); ok && g.Body != nil && info.Defs[g.Name] != nil {
				o := info.Defs[g.Name]
				name[o] = fset.Position(g.Pos()).Filename + " " + g.Name.Name
				walk(o, g.Body)
			}
		}
	}
	used := map[string]bool{}
	for o, n := range name {
		file, _, _ := strings.Cut(n, " ")
		for _, k := range []string{file, n} {
			if shallow[k] != "" {
				used[k] = true
				delete(calls, o)
			}
		}
	}
	for _, c := range rounds(calls) {
		var l []string
		for _, o := range c {
			l = append(l, name[o])
		}
		slices.Sort(l)
		t.Errorf("nothing limits how deep these go: %s", strings.Join(l, ", "))
	}
	for n := range shallow {
		if !used[n] {
			t.Errorf("%s is not there", n)
		}
	}
}

// rounds are the shortest ways from each back to itself, each way once.
func rounds[T comparable](to map[T][]T) (out [][]T) {
	seen := map[T]bool{}
	for v := range to {
		if seen[v] {
			continue
		}
		from := map[T]T{}
		line := []T{v}
		for len(line) > 0 {
			w := line[0]
			line = line[1:]
			for _, x := range to[w] {
				if x == v {
					c := []T{w}
					for w != v {
						w = from[w]
						c = append(c, w)
					}
					for _, w := range c {
						seen[w] = true
					}
					out = append(out, c)
					line = nil
					break
				}
				if _, was := from[x]; !was {
					from[x] = w
					line = append(line, x)
				}
			}
		}
	}
	return out
}

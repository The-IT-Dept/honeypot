package py_test

import (
	"fmt"
	"go/ast"
	"go/constant"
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

// large are the functions that make something as large as they are asked for, by package.
var large = map[string]string{
	"strings": "Repeat Join Replace ReplaceAll Map ToUpper ToLower ToTitle Title ToValidUTF8 Split SplitN SplitAfter SplitAfterN Fields FieldsFunc NewReplacer Clone",
	"bytes":   "NewBuffer NewBufferString Repeat Join Replace ReplaceAll Map ToUpper ToLower ToTitle Title ToValidUTF8 Split SplitN Fields FieldsFunc Clone Runes",
	"slices":  "Clone Concat Repeat Grow Collect Insert AppendSeq Sorted SortedFunc",
	"maps":    "Clone Collect",
	"fmt":     "Sprintf Sprint Sprintln Appendf Append Fprintf",
	"io":      "ReadAll",
	"strconv": "Quote QuoteToASCII",
	"hex":     "EncodeToString DecodeString Dump",
	"base64":  "NewEncoder",
	"big":     "Rat Float",
}

// own are those of this package that charge nothing.
const own = "quote ascii runes sprintf"

// small says why a function, or a whole file, may do without the constructors of make.go.
var small = map[string]string{
	"fork.go":                 "what it copies has been weighed and charged before, all at once",
	"lex.go":                  "its tokens are charged by put, and its texts, which are no longer than the source, by cost",
	"parse.go":                "it makes nodes and lists of them, which spend charges",
	"match.go":                "it makes nodes and lists of them, which spend charges",
	"scope.go":                "it makes lists of names, which cost charges",
	"compile.go":              "it makes instructions and lists of what they need, which cost charges",
	"code.go add":             "a warning about a few characters",
	"account.go without":      "a part of what is there, eight bytes for each",
	"astmod.go astClasses":    "a line of this package",
	"bytes.go codecName":      "a name of 100 characters at most",
	"cell.go init":            "what a command writes in one go, which is a part of what it has been charged for",
	"corelib.go smallModules": "a list of ours, with two more",
	"datamod.go begin":        "feed charges what comes out",
	"datamod.go hashName":     "a name of 32 characters at most",
	"dict.go tabled":          "eight bytes for two slots an entry, which entSize has charged",
	"dict.go tighten":         "all is charged first, and nothing is added to it",
	"dict.go copyOf":          "it fills what has been charged",
	"dict.go keys":            "it fills what has been charged",
	"dict.go tidy":            "all is charged first, and nothing is added to it",
	"imports.go":              "a list of ours",
	"posix.go init":           "a list of ours, and the working directory",
	"raymod.go init":          "objects of the cluster, which has a limit for them, and they are charged first",
	"raymod.go rayPlain":      "a word, or 4 KiB of a longer one",
	"run.go New":              "a word of the environment",
	"sockmod.go inetAton":     "five parts at most",
	"sre.go make":             "instructions, which size has charged",
	"sre.go push":             "it charges what it makes, and gives back what it leaves",
	"sre.go keep":             "it goes back over what is there",
	"sslmod.go":               "a word of ours",
	"str.go runes":            "used on a few characters and by make.go, which charges",
	"str.go quote":            "used on names and by make.go, which charges",
	"str.go quoted":           "used by quote and by make.go, which charges",
	"str.go ascii":            "used by make.go, which charges",
	"str.go runeNamed":        "a name of 100 characters at most",
	"sysmod.go strTuple":      "lists of ours",
	"timemod.go asc":          "nine numbers",
	"traceback.go distance":   "names of 40 characters at most",
	"type.go sprintf":         "used on names and by make.go, which charges",
	"type.go newType":         "the types of Go's, made before any program runs",
	"type.go newSpec":         "the parameters of Go's functions, made before any program runs",
	"type.go typeOf":          "a mistake of this package",
	"vm.go kwOf":              "it fills what has been charged",
	"vm.go unwind":            "a stack, no deeper than its code says",
	"vm.go exec":              "a stack, no deeper than its code says",
	"xmlmod.go":               "a list of ours",
	"zone.go zoneFile":        "a zone has some hundred changes, all of Go's own data",
	"gridmod.go stepsOf":      "an array has 32 dimensions at most",
	"gridmod.go written":      "it charges what it copies",
	"gridmod.go each":         "an array has 32 dimensions at most",
}

// What a program can make large is made in make.go and nowhere else.
// sums says why a function may put strings together with a plus.
var sums = map[string]string{
	"astmod.go node":          "a name of ours",
	"builtins.go init":        "a name of ours",
	"corelib.go codecsModule": "names of ours",
	"datamod.go hashModules":  "names of ours",
	"datamod.go hangul":       "three names of ours",
	"format.go general":       "a number's digits, which are charged by whoever asks for them",
	"functools.go operators":  "a name of ours",
	"gen.go init":             "names of ours",
	"itertools.go init":       "a name of ours",
	"num.go complexRepr":      "two numbers",
	"object.go":               "names of ours",
	"posix.go path":           "the name of a file that is there",
	"psutilmod.go hex2":       "two characters",
	"str.go concat":           "charged in the lines before",
	"structmod.go init":       "a name of ours",
	"threads.go constants":    "a name of ours",
	"timemod.go init":         "a name of ours",
	"type.go full":            "the names of a class, which result charges for",
	"type.go title":           "names of ours",
	"type.go def":             "parameters of ours",
	"type.go class":           "parameters of ours",
	"types.go init":           "the names of a class, which result charges for",
	"vm.go modPrefix":         "the name of a module, for an error",
}

func TestOnlyMade(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, parser.SkipObjectResolution) //nolint:staticcheck // one package without build tags
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, n := range slices.Sorted(maps.Keys(pkgs["py"].Files)) {
		files = append(files, pkgs["py"].Files[n])
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: &stdOnly{importer.ForCompiler(fset, "source", nil), map[string]*types.Package{}}, Error: func(error) {}}
	_, _ = conf.Check("py", fset, files, info)
	used := map[string]bool{}
	for _, f := range files {
		file := fset.Position(f.Pos()).Filename
		if file == "make.go" {
			continue
		}
		for _, d := range f.Decls {
			name := file
			if g, ok := d.(*ast.FuncDecl); ok {
				name += " " + g.Name.Name
			}
			tell := func(n ast.Node, format string, a ...any) {
				if b, ok := n.(*ast.BinaryExpr); ok && b.Op == token.ADD {
					for _, k := range []string{file, name} {
						if sums[k] != "" {
							used[k] = true
							return
						}
					}
				}
				for _, k := range []string{file, name} {
					if small[k] != "" {
						used[k] = true
						return
					}
				}
				t.Errorf("%s (%s): %s", fset.Position(n.Pos()), name, fmt.Sprintf(format, a...))
			}
			look(d, info, 0, tell)
		}
	}
	for _, k := range slices.Concat(slices.Collect(maps.Keys(small)), slices.Collect(maps.Keys(sums))) {
		if !used[k] {
			t.Errorf("%s needs no exception", k)
		}
	}
}

func look(n ast.Node, info *types.Info, loops int, tell func(n ast.Node, format string, a ...any)) {
	kind := func(e ast.Expr) string {
		if x := info.Types[e]; x.Type != nil && x.Value == nil {
			return x.Type.Underlying().String()
		} else if x.Value != nil {
			return "constant"
		}
		return "?"
	}
	ast.Inspect(n, func(m ast.Node) bool {
		if m == n || m == nil {
			return true
		}
		switch x := m.(type) {
		case *ast.ForStmt:
			look(x.Body, info, loops+1, tell)
			return false
		case *ast.RangeStmt:
			if l, ok := x.X.(*ast.CompositeLit); ok && len(l.Elts) < 64 {
				return true
			}
			if v := info.Types[x.X].Value; v != nil && constant.Compare(constant.ToInt(v), token.LEQ, constant.MakeInt64(64)) {
				return true
			}
			look(x.X, info, loops, tell)
			look(x.Body, info, loops+1, tell)
			return false
		case *ast.SelectorExpr:
			if p, ok := x.X.(*ast.Ident); ok && (p.Name == "strings" || p.Name == "bytes") && (x.Sel.Name == "Builder" || x.Sel.Name == "Buffer") {
				tell(x, "%s.%s", p.Name, x.Sel.Name)
			}
		case *ast.BinaryExpr:
			if x.Op == token.ADD && kind(x) == "string" {
				tell(x, "a sum of strings")
				return false
			}
		case *ast.AssignStmt:
			if x.Tok == token.ADD_ASSIGN && loops > 0 && kind(x.Lhs[0]) == "string" {
				tell(x, "a string grows in a loop")
			}
		case *ast.CallExpr:
			var arg ast.Expr
			if len(x.Args) > 0 {
				arg = x.Args[0]
			}
			switch f := x.Fun.(type) {
			case *ast.Ident:
				switch {
				case slices.Contains(strings.Fields(own), f.Name):
					tell(x, "%s charges nothing", f.Name)
				case f.Name == "make" && len(x.Args) > 1:
					for _, a := range x.Args[1:] {
						if kind(a) != "constant" {
							tell(x, "make with a size that is not constant")
							break
						}
					}
				case f.Name == "append" && loops > 0:
					tell(x, "append in a loop")
				case f.Name == "append" && x.Ellipsis != token.NoPos && kind(x.Args[1]) != "constant":
					tell(x, "append of a slice")
				case f.Name == "string" || f.Name == "Bytes":
					if k := kind(arg); k != "string" && k != "constant" && k != "rune" && k != "int32" && k != "untyped rune" && k != "byte" && k != "uint8" && !array(arg, info) {
						tell(x, "%s of %s", f.Name, k)
					}
				}
			case *ast.SelectorExpr:
				if p, ok := f.X.(*ast.Ident); ok && slices.Contains(strings.Fields(large[p.Name]), f.Sel.Name) {
					tell(x, "%s.%s", p.Name, f.Sel.Name)
				}
			case *ast.ArrayType:
				if k := kind(arg); k == "string" || k == "?" {
					tell(x, "a slice of a string")
				}
			}
		}
		return true
	})
}

// array says that e is a part of an array, whose size is fixed.
func array(e ast.Expr, info *types.Info) bool {
	s, ok := e.(*ast.SliceExpr)
	if !ok {
		return false
	}
	_, ok = info.Types[s.X].Type.Underlying().(*types.Array)
	return ok
}

// stdOnly imports what comes with Go; of others nothing is known.
type stdOnly struct {
	types.Importer
	fake map[string]*types.Package
}

func (s *stdOnly) Import(path string) (*types.Package, error) {
	if !strings.Contains(path, ".") {
		return s.Importer.Import(path)
	}
	if s.fake[path] == nil {
		p := types.NewPackage(path, path[strings.LastIndexByte(path, '/')+1:])
		p.MarkComplete()
		s.fake[path] = p
	}
	return s.fake[path], nil
}

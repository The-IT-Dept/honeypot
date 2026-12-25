// Package asked reads the source of an interpreter for what makes text or lists as large as a visitor likes without having
// asked for the memory: strings.Join, fmt.Sprintf, a strings.Builder, []byte(s), make with a size that is not constant. All of them
// have a counterpart that asks first, a budget.Text or the interpreter's own. It does not see s + t, nor
// string(b).
package asked

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"
)

// grows are the functions, by package, whose result may be longer than their arguments or as long as them.
var grows = map[string]string{
	"strings": " Builder Repeat Join Replace ReplaceAll Map ToUpper ToLower ToTitle Title ToValidUTF8 Split SplitN SplitAfter SplitAfterN Fields FieldsFunc NewReplacer Clone ",
	"bytes":   " Buffer NewBuffer NewBufferString Repeat Join Replace ReplaceAll Map ToUpper ToLower ToTitle Title ToValidUTF8 Split SplitN SplitAfter SplitAfterN Fields FieldsFunc Clone Runes ",
	"slices":  " Repeat Concat Clone Collect Sorted ",
	"maps":    " Clone ",
	"url":     " QueryEscape PathEscape ",
	"html":    " EscapeString ",
	"strconv": " Quote QuoteToASCII ",
	"io":      " ReadAll ",
	"fmt":     " Sprintf Sprint Sprintln Appendf Append Appendln ",
}

// First fails the test for every use in the package of the working directory that is not in allowed. That is by where it
// is, "function strings.Join" or only "function" or, for a whole file, "file.go", and says why it needs not ask.
func First(t *testing.T, allowed map[string]string) {
	t.Helper()
	p, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	In(t, p.GoFiles, allowed)
}

// In is First for some files of a package.
func In(t *testing.T, files []string, allowed map[string]string) {
	t.Helper()
	used := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		set := token.NewFileSet()
		f, err := parser.ParseFile(set, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Skip(err) // the compiler says it better
		}
		for _, d := range f.Decls {
			where := "var"
			if f, ok := d.(*ast.FuncDecl); ok {
				where = f.Name.Name
			}
			look(d, func(p token.Pos, what string) {
				for _, k := range []string{where + " " + what, where, name} {
					if allowed[k] != "" {
						used[k] = true
						return
					}
				}
				t.Errorf("%s: %s in %s does not ask for its memory", set.Position(p), what, where)
			})
		}
	}
	for k := range allowed {
		if !used[k] {
			t.Errorf("nothing needs the exception for %q", k)
		}
	}
}

func look(d ast.Node, found func(token.Pos, string)) {
	ast.Inspect(d, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && strings.Contains(grows[x.Name], " "+n.Sel.Name+" ") {
				found(n.Pos(), x.Name+"."+n.Sel.Name)
			} else if n.Sel.Name == "EncodeToString" || n.Sel.Name == "DecodeString" {
				found(n.Pos(), n.Sel.Name)
			}
		case *ast.CallExpr:
			switch f, _ := n.Fun.(*ast.Ident); {
			case f != nil && f.Name == "make" && len(n.Args) > 1 && slices.ContainsFunc(n.Args[1:], varies):
				found(n.Pos(), "make")
			case sprintfOfNumbers(n):
				return false
			}
			if t, ok := n.Fun.(*ast.ArrayType); ok && t.Len == nil && len(n.Args) == 1 { // []byte(s) and []rune(s)
				if _, fixed := n.Args[0].(*ast.BasicLit); !fixed {
					found(n.Pos(), "[]"+fmt.Sprint(t.Elt))
				}
			}
		}
		return true
	})
}

// varies reports whether a size is anything but a constant: a number, a name that is one, or what is made of these.
func varies(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.BasicLit:
		return false
	case *ast.BinaryExpr:
		return varies(e.X) || varies(e.Y)
	case *ast.ParenExpr:
		return varies(e.X)
	case *ast.CallExpr:
		if f, ok := e.Fun.(*ast.Ident); ok && f.Name == "min" { // one constant is enough
			return !slices.ContainsFunc(e.Args, func(e ast.Expr) bool { return !varies(e) })
		}
	}
	return true
}

// sprintfOfNumbers is a fmt.Sprintf whose format is a constant and has nothing in it but numbers.
func sprintfOfNumbers(n *ast.CallExpr) bool {
	s, ok := n.Fun.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "Sprintf" || len(n.Args) == 0 || fmt.Sprint(s.X) != "fmt" {
		return false
	}
	f, ok := n.Args[0].(*ast.BasicLit)
	if !ok {
		return false
	}
	for i, p := range strings.Split(strings.ReplaceAll(f.Value, "%%", ""), "%") {
		if v := strings.TrimLeft(p, "+-# 0123456789."); i > 0 && (v == "" || !strings.Contains("dxXcobtTpgef", v[:1])) {
			return false
		}
	}
	return true
}

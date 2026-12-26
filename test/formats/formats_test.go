// Package formats has no program, only a rule for the formats in all the others.
package formats

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var verb = regexp.MustCompile(`%[-+# 0]*(\*|\d+)?(?:\.(\*|\d+))?(?:\[(\d+)\])?([a-zA-Z%])`)

// again is the first value that a format takes a second time without saying so, or 0. After "%[1]s" a plain "%s" is the
// second value and not the next one, which vet lets pass: a file server had the address of another machine that way.
func again(format string) int {
	next, told, used := 1, false, map[int]bool{}
	for _, v := range verb.FindAllStringSubmatch(format, -1) {
		if v[4] == "%" {
			continue
		}
		for _, w := range v[1:3] {
			if w == "*" {
				used[next] = true
				next++
			}
		}
		if v[3] != "" {
			next, _ = strconv.Atoi(v[3])
			told = true
		} else if told && used[next] {
			return next
		}
		used[next] = true
		next++
	}
	return 0
}

func TestNoFormatTakesAValueTwiceBySilence(t *testing.T) {
	if again("%s %s %[1]s %s") != 2 || again("%s %[1]s %[2]d %-*d") != 0 {
		t.Fatal("the rule itself is wrong")
	}
	files := token.NewFileSet()
	seen := 0
	err := filepath.WalkDir("../../internal", func(p string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(p, ".go") {
			return err
		}
		f, err := parser.ParseFile(files, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			b, ok := n.(*ast.BasicLit)
			if !ok || b.Kind != token.STRING || !strings.Contains(b.Value, "%[") {
				return true
			}
			s, err := strconv.Unquote(b.Value)
			if err != nil {
				t.Error(err)
			}
			seen++
			if i := again(s); i > 0 {
				t.Errorf("%s: value %d comes twice, the second time without its number: %.120q", files.Position(b.Pos()), i, s)
			}
			return true
		})
		return nil
	})
	if err != nil || seen < 100 {
		t.Errorf("%d formats, %v", seen, err)
	}
}

package rxsize

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func TestCompile(t *testing.T) {
	for _, p := range []string{`a{1000}`, `^(\d{1,3}\.){3}\d{1,3}$`, `(?i)[a-z0-9._%+-]+@[a-z0-9.-]+`, `\pL+`, `[\x00-\x{10FFFF}]{50}`} {
		if _, err := Compile(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	bombs := []string{
		strings.Repeat("x", 250) + "{1000}", "(" + strings.Repeat("x", 1000) + "){1000}", "(?:(?:x{100}){10}){9}" + strings.Repeat("(?:abcdefghij){1000}", 300),
		strings.Repeat(`\pL`, 20_000), "(?i)[" + strings.Repeat(`\pL`, 20_000) + "]", strings.Repeat("(", 900) + "a{19}" + strings.Repeat("){1}", 900), "(?:" + strings.Repeat("(a)", 300) + "){60}",
		"(?i)" + strings.Repeat("[!-\U0001e943]", 8000), strings.Repeat("(?i:[!-\U0001e943])", 490), strings.Repeat("[[:^alpha:]]", 5000), strings.Repeat("[^a]", 16_000), strings.Repeat("a|", 30_000), strings.Repeat("(?:a?){9}", 1000), strings.Repeat("a", 60_000),
	}
	if raced.On {
		return // it measures memory and time
	}
	text := strings.Repeat("a", 1000) + "b"
	for _, p := range bombs {
		bomb.Run(t, p[:min(len(p), 40)], func(context.Context) {
			for range 3 {
				if re, err := Compile(p); err == nil {
					re.FindStringSubmatch(text)
				}
			}
		})
	}
	if _, err := Compile(bombs[1]); err != ErrLarge { //nolint:errorlint // it is never wrapped
		t.Errorf("%v", err)
	}
}

// What a visitor sent is compiled here and nowhere else.
func TestOnlyHere(t *testing.T) {
	err := filepath.WalkDir("..", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() && e.Name() == "rxsize" {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil //nolint:nilerr // the compiler says it better
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && (s.Sel.Name == "Compile" || s.Sel.Name == "CompilePOSIX" || s.Sel.Name == "Parse") {
				if x, ok := s.X.(*ast.Ident); ok && (x.Name == "regexp" || x.Name == "syntax" && s.Sel.Name == "Parse") {
					t.Errorf("%s: use rxsize.%s", p, s.Sel.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A search cannot be stopped, so all of those for one text must be over in a moment.
func TestSearchesAreShort(t *testing.T) {
	text := strings.Repeat("a", 4<<20)
	for _, p := range []string{"a", "(a|b)*a{900}", "a*b", "(a?){300}b", "(a*)*c|a", ".*?.*?.*?b", "^.*$", strings.Repeat("(a)?", 50)} {
		re, err := Compile(p)
		if err != nil {
			t.Fatal(p, err)
		}
		re.Longest()
		start := time.Now()
		s := Within(re, text)
		n, _ := Ask(re, s, -1)
		l := re.FindAllStringSubmatchIndex(s, n)
		if took := time.Since(start); took > raced.Limit(1500*time.Millisecond) || len(l) == 0 && p == "a" {
			t.Errorf("%s: %d matches of %d in %d bytes took %v", p, len(l), n, len(s), took)
		}
	}
	if s := Within(regexp.MustCompile("a|b"), text[:1<<20]); len(s) != 1<<20 {
		t.Error("an ordinary pattern does not see all of an ordinary text")
	}
}

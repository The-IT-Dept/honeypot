package yamlsize

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func TestDecode(t *testing.T) {
	var v map[string]any
	if err := Unmarshal(t.Context(), []byte("a: &a {x: 1}\nb: *a\nc:\n  <<: *a\n  y: 2\n"), &v); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(v); string(b) != `{"a":{"x":1},"b":{"x":1},"c":{"x":1,"y":2}}` {
		t.Errorf("%s", b)
	}
	if err := Unmarshal(t.Context(), nil, &v); err != nil || len(v) != 3 {
		t.Errorf("no document: %v, %v", err, v)
	}
	if err := Unmarshal(t.Context(), []byte("a: &a [*a]"), &v); err == nil || !strings.Contains(err.Error(), "contains itself") {
		t.Errorf("an anchor inside itself: %v", err)
	}
	d := NewDecoder(t.Context(), []byte("a: 1\n---\nb: 2\n"))
	for _, want := range []string{`{"a":1}`, `{"b":2}`} {
		v = nil
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(v); string(b) != want {
			t.Errorf("%s, not %s", b, want)
		}
	}
}

func bombs() []string {
	long := strings.Repeat("b", 100_000)
	deep := "a0: &a0 [x,x,x,x,x,x,x,x,x]\n"
	for i := range 9 {
		n, m := string(rune('0'+i)), string(rune('1'+i))
		deep += "a" + m + ": &a" + m + " [" + strings.Repeat("*a"+n+",", 9) + "]\n"
	}
	return []string{
		"x: &a " + long + "\ndata: [" + strings.Repeat("*a ,", 30_000) + "]",
		"x: &a " + long + "\nservices: {a: {command: [" + strings.Repeat("*a ,", 30_000) + "]}}",
		"x: &a {k: " + long + "}\ny:\n" + strings.Repeat("- {<<: *a}\n", 14_000),
		deep,
		strings.Repeat("[", 250_000), strings.Repeat("[", 9_999) + strings.Repeat("]", 9_999), strings.Repeat("{a: ", 9_999), strings.Repeat("- ", 120_000), strings.Repeat("? ", 120_000),
		strings.Repeat("a,", 1), "[" + strings.Repeat(",", 200_000) + "]", strings.Repeat("---\n", 60_000), strings.Repeat("&a ", 80_000), strings.Repeat("a: ", 80_000), "\"" + strings.Repeat("\\\n", 120_000), strings.Repeat("%TAG ! !\n", 28_000),
	}
}

func TestBombs(t *testing.T) {
	if raced.On {
		t.Skip("it measures memory and time")
	}
	for _, s := range bombs() {
		bomb.Run(t, s[:min(len(s), 60)], func(ctx context.Context) {
			d := NewDecoder(ctx, []byte(s))
			for range 64 {
				var v any
				if d.Decode(&v) != nil {
					break
				}
				_, _ = json.Marshal(v)
			}
		})
	}
	if err := Unmarshal(t.Context(), []byte(bombs()[0]), new(any)); err == nil || err.Error() != "yaml: document contains excessive aliasing" {
		t.Errorf("%v", err)
	}
}

// Everywhere else a visitor's YAML would be decoded without a limit.
func TestOnlyHere(t *testing.T) {
	err := filepath.WalkDir("..", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() && (e.Name() == "yamlsize" || e.Name() == "config") {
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
			if s, ok := n.(*ast.SelectorExpr); ok && (s.Sel.Name == "Unmarshal" || s.Sel.Name == "NewDecoder") {
				if x, ok := s.X.(*ast.Ident); ok && x.Name == "yaml" {
					t.Errorf("%s: use yamlsize.%s", p, s.Sel.Name)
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

func FuzzDecode(f *testing.F) {
	for _, s := range bombs() {
		f.Add([]byte(s[:min(len(s), 4000)]))
	}
	f.Add([]byte("a: &a {x: [1, 2]}\nb: {<<: *a}\n---\n- !!binary aGk=\n- |\n  text\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		start := time.Now()
		d := NewDecoder(t.Context(), b)
		for range 16 {
			var v any
			if d.Decode(&v) != nil {
				break
			}
			if j, err := json.Marshal(v); err == nil && len(j) > 8*maxOut {
				t.Errorf("%d bytes from %d", len(j), len(b))
			}
		}
		if d := time.Since(start); d > raced.Limit(2*time.Second) {
			t.Errorf("%v for %d bytes", d, len(b))
		}
	})
}

// Package safety holds the rules that keep attackers inside the honeypot, checked against the source itself.
package safety

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/the-it-dept/honeypot/"

// Nothing may start a program, load code or step around the type system.
var never = []string{"os/exec", "plugin", "unsafe", "syscall/js", "net/rpc", "text/template", "C"}

// Only these packages may touch the real file system or environment. None of them parses a protocol.
var mayUseOS = []string{"cmd/honeypot", "internal/config", "internal/quarantine", "internal/store", "internal/record",
	"internal/certs", "internal/report"}

// Only these may open a connection to somewhere else.
var mayDial = []string{"cmd/honeypot", "internal/fetch", "internal/certs"}

// Functions that open connections or listeners, by package.
var dials = map[string][]string{
	"net":        {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer", "Listen", "ListenPacket", "ListenConfig", "LookupHost", "LookupIP", "LookupAddr", "LookupTXT", "LookupMX", "LookupCNAME", "Resolver", "DefaultResolver"},
	"net/http":   {"Get", "Post", "PostForm", "Head", "Client", "DefaultClient", "Transport", "DefaultTransport", "ListenAndServe", "Serve"},
	"crypto/tls": {"Dial", "DialWithDialer", "Dialer", "Listen"},
}

// Goroutines started outside these must be started with Session.Go, which records a panic instead of dying of it.
var mayGo = []string{"cmd/honeypot", "internal/svc", "internal/event", "internal/store", "internal/record", "internal/admin", "internal/certs", "internal/fetch"}

func TestSourceRules(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && d.Name() != ".." && p != root || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		n++
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		pkg := filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		names := map[string]string{} // local name to import path
		for _, im := range f.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			local := path[strings.LastIndex(path, "/")+1:]
			if im.Name != nil {
				local = im.Name.Name
			}
			names[local] = path
			if slices.Contains(never, path) {
				t.Errorf("%s imports %s", p, path)
			}
			if (path == "os" || path == "io/ioutil" || path == "os/user" || path == "os/signal" || path == "golang.org/x/sys/unix") && !slices.Contains(mayUseOS, pkg) {
				t.Errorf("%s imports %s: only %v may", p, path, mayUseOS)
			}
			if local == "." {
				t.Errorf("%s has a dot import, which hides what it calls", p)
			}
		}
		ast.Inspect(f, func(x ast.Node) bool {
			switch x := x.(type) {
			case *ast.SelectorExpr:
				id, ok := x.X.(*ast.Ident)
				if !ok {
					return true
				}
				path := names[id.Name]
				if slices.Contains(dials[path], x.Sel.Name) && !slices.Contains(mayDial, pkg) && pkg != "internal/svc" {
					t.Errorf("%s: %s.%s: only %v may open connections", fset.Position(x.Pos()), path, x.Sel.Name, mayDial)
				}
				if path == "syscall" && (strings.HasPrefix(x.Sel.Name, "Exec") || strings.HasPrefix(x.Sel.Name, "Fork") || strings.HasPrefix(x.Sel.Name, "StartProcess") || strings.HasPrefix(x.Sel.Name, "Syscall") || strings.HasPrefix(x.Sel.Name, "RawSyscall") || x.Sel.Name == "Open" || x.Sel.Name == "Kill") {
					t.Errorf("%s: syscall.%s", fset.Position(x.Pos()), x.Sel.Name)
				}
			case *ast.GoStmt:
				if !slices.Contains(mayGo, pkg) {
					t.Errorf("%s: a bare go statement: use Session.Go", fset.Position(x.Pos()))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("only %d files checked: is the root right?", n)
	}
}

// The test above is only as good as its allow lists, so they may name only packages that exist.
func TestAllowListsNameRealPackages(t *testing.T) {
	for _, l := range [][]string{mayUseOS, mayDial, mayGo} {
		for _, p := range l {
			if m, _ := filepath.Glob(filepath.Join("..", "..", filepath.FromSlash(p))); len(m) == 0 {
				t.Errorf("%s does not exist", strings.TrimPrefix(p, module))
			}
		}
	}
}

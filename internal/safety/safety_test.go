// Package safety holds the rules that keep attackers inside the honeypot, checked against the source itself.
package safety

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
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

// Only these may open a connection to somewhere else. That of internal/notify goes to one address of the owner's.
var mayDial = []string{"cmd/honeypot", "internal/fetch", "internal/certs", "internal/notify"}

// Functions that open connections or listeners, by package.
var dials = map[string][]string{
	"net":        {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer", "Listen", "ListenPacket", "ListenConfig", "LookupHost", "LookupIP", "LookupAddr", "LookupTXT", "LookupMX", "LookupCNAME", "LookupNS", "LookupSRV", "LookupPort", "LookupNetIP", "Resolver", "DefaultResolver", "ResolveTCPAddr", "ResolveUDPAddr", "ResolveIPAddr", "ResolveUnixAddr", "ListenTCP", "ListenUDP", "ListenIP", "ListenUnix", "ListenUnixgram", "ListenMulticastUDP", "FileConn", "FileListener", "FilePacketConn"},
	"net/http":   {"Get", "Post", "PostForm", "Head", "Client", "DefaultClient", "Transport", "DefaultTransport", "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS"},
	"crypto/tls": {"Dial", "DialWithDialer", "Dialer", "Listen"},
}

// Functions that read real files without the os package, by package: only those that may use that may call them.
var reads = map[string][]string{
	"path/filepath":       {"Walk", "WalkDir", "Glob", "EvalSymlinks"},
	"net/http":            {"Dir", "FileServer", "ServeFile", "NewFileTransport"},
	"html/template":       {"ParseFiles", "ParseGlob"},
	"crypto/tls":          {"LoadX509KeyPair"},
	"github.com/pkg/sftp": {"NewServer"},
	"debug/elf":           {"Open"},
	"debug/macho":         {"Open"},
	"debug/pe":            {"Open"},
	"debug/buildinfo":     {"ReadFile"},
	"archive/zip":         {"OpenReader"},
}

// system is what may be used of syscall: the numbers of errors and signals and a few types. The functions are listed with
// the only packages that call them.
var system = regexp.MustCompile(`^(E[A-Z0-9]+|SIG[A-Z0-9]+|MSG_[A-Z]+|IPPROTO_[A-Z]+|TCP_[A-Z]+|RUSAGE_[A-Z]+|Errno|Signal|Conn|RawConn|Rusage|Stat_t|Statfs_t)$`)

var systemCalls = map[string][]string{"Access": {"cmd/honeypot"}, "GetsockoptInt": {"internal/svc"}, "Recvfrom": {"internal/svc"}, "Statfs": {"internal/quarantine"}}

// Goroutines started outside these must be started with Session.Go, which records a panic instead of dying of it.
var mayGo = []string{"cmd/honeypot", "internal/svc", "internal/event", "internal/store", "internal/record", "internal/admin", "internal/certs", "internal/fetch"}

func TestSourceRules(t *testing.T) {
	root := filepath.Join("..", "..")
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
		l, err := wrongs(filepath.ToSlash(rel), p, nil)
		for _, x := range l {
			t.Error(x)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("only %d files checked: is the root right?", n)
	}
}

// wrongs lists what a file of a package does against the rules. src is its text, or nil to read it.
func wrongs(pkg, p string, src any) (l []string, err error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, p, src, 0)
	if err != nil {
		return nil, err
	}
	bad := func(format string, a ...any) { l = append(l, fmt.Sprintf(format, a...)) }
	names := map[string]string{} // local name to import path
	for _, im := range f.Imports {
		path, _ := strconv.Unquote(im.Path.Value)
		local := path[strings.LastIndex(path, "/")+1:]
		if im.Name != nil {
			local = im.Name.Name
		}
		names[local] = path
		if slices.Contains(never, path) {
			bad("%s imports %s", p, path)
		}
		if (path == "os" || path == "io/ioutil" || path == "os/user" || path == "os/signal" || strings.HasPrefix(path, "golang.org/x/sys/")) && !slices.Contains(mayUseOS, pkg) {
			bad("%s imports %s: only %v may", p, path, mayUseOS)
		}
		if local == "." {
			bad("%s has a dot import, which hides what it calls", p)
		}
	}
	ast.Inspect(f, func(x ast.Node) bool {
		switch x := x.(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			if !ok {
				return true
			}
			path, name, at := names[id.Name], x.Sel.Name, fset.Position(x.Pos())
			if slices.Contains(dials[path], name) && !slices.Contains(mayDial, pkg) && pkg != "internal/svc" {
				bad("%s: %s.%s: only %v may open connections", at, path, name, mayDial)
			}
			if slices.Contains(reads[path], name) && !slices.Contains(mayUseOS, pkg) {
				bad("%s: %s.%s: only %v may read files", at, path, name, mayUseOS)
			}
			if path == "syscall" && !system.MatchString(name) && !slices.Contains(systemCalls[name], pkg) {
				bad("%s: syscall.%s", at, name)
			}
		case *ast.GoStmt:
			if !slices.Contains(mayGo, pkg) {
				bad("%s: a bare go statement: use Session.Go", fset.Position(x.Pos()))
			}
		}
		return true
	})
	return l, nil
}

// Each of these has been overlooked once.
func TestTheRulesCatch(t *testing.T) {
	for _, x := range []struct{ path, call string }{
		{"net", `net.ResolveTCPAddr("tcp", "a:1")`}, {"net", `net.ResolveUDPAddr("udp", "a:1")`}, {"net", `net.LookupNS("a")`}, {"net", `net.DialTCP("tcp", nil, nil)`}, {"net", `net.ListenUDP("udp", nil)`},
		{"syscall", `syscall.Socket(0, 0, 0)`}, {"syscall", `syscall.Connect(0, nil)`}, {"syscall", `syscall.Sendto(0, nil, 0, nil)`}, {"syscall", `syscall.Unlink("a")`}, {"syscall", `syscall.Open("a", 0, 0)`}, {"syscall", `syscall.Access("a", 0)`},
		{"path/filepath", `filepath.Walk("/", nil)`}, {"path/filepath", `filepath.Glob("/*")`}, {"net/http", `http.FileServer(nil)`}, {"net/http", `http.Dir("/")`}, {"html/template", `template.ParseFiles("a")`}, {"github.com/pkg/sftp", `sftp.NewServer(nil)`},
		{"os", `os.Exit(1)`}, {"os/exec", `exec.Command("a")`}, {"golang.org/x/sys/unix", `unix.Getpid()`},
	} {
		if l, err := wrongs("internal/services/web", "x.go", "package web\nimport \""+x.path+"\"\nvar _ = "+x.call+"\n"); err != nil || len(l) == 0 {
			t.Errorf("%s passes: %v", x.call, err)
		}
	}
	if l, err := wrongs("internal/services/web", "x.go", "package web\nimport \"syscall\"\nvar _ error = syscall.ENOENT\n"); err != nil || len(l) > 0 {
		t.Errorf("an error's number does not: %v %v", l, err)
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

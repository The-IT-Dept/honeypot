package shell

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

func (r *runner) builtinBracket(ctx context.Context, args []string) int {
	if len(args) == 0 || args[len(args)-1] != "]" {
		if r.dash {
			r.errorf("[: missing ]")
		} else {
			r.errorf("[: missing `]'")
		}
		return 2
	}
	return r.test("[", args[:len(args)-1])
}

func (r *runner) builtinTest(_ context.Context, args []string) int { return r.test("test", args) }

// tester parses the operands of test and [. Its rules for few operands are POSIX's.
type tester struct {
	r    *runner
	name string
	args []string
	bad  bool
	deep int
}

func (r *runner) test(name string, args []string) int {
	t := &tester{r: r, name: name, args: args}
	v := t.all(args)
	if t.bad {
		return 2
	}
	return b2i(!v)
}

func (t *tester) fail(bash, dash string) bool {
	if !t.bad {
		if t.r.dash {
			t.r.errorf("%s: %s", t.name, dash)
		} else {
			t.r.errorf("%s: %s", t.name, bash)
		}
	}
	t.bad = true
	return false
}

func (t *tester) all(a []string) bool {
	switch len(a) {
	case 0:
		return false
	case 1:
		return a[0] != ""
	case 2:
		if a[0] == "!" {
			return a[1] == ""
		}
		if isUnary(a[0]) {
			return t.unary(a[0], a[1])
		}
		return t.fail(a[0]+": unary operator expected", a[0]+": unexpected operator")
	case 3:
		if isBinary(a[1]) || a[1] == "-a" || a[1] == "-o" {
			return t.binary(a[0], a[1], a[2])
		}
		if a[0] == "!" {
			return !t.all(a[1:])
		}
		if a[0] == "(" && a[2] == ")" {
			return a[1] != ""
		}
		return t.fail(a[1]+": binary operator expected", a[0]+": unexpected operator")
	case 4:
		if a[0] == "!" {
			return !t.all(a[1:])
		}
		if a[0] == "(" && a[3] == ")" {
			return t.all(a[1:3])
		}
	}
	t.args = a
	v := t.or()
	if len(t.args) > 0 {
		return t.fail("too many arguments", t.args[0]+": unexpected operator")
	}
	return v
}

func (t *tester) peek() string {
	if len(t.args) == 0 {
		return ""
	}
	return t.args[0]
}

func (t *tester) or() bool {
	v := t.and()
	for t.peek() == "-o" && !t.bad {
		t.args = t.args[1:]
		w := t.and()
		v = v || w
	}
	return v
}

func (t *tester) and() bool {
	v := t.not()
	for t.peek() == "-a" && !t.bad {
		t.args = t.args[1:]
		w := t.not()
		v = v && w
	}
	return v
}

func (t *tester) not() bool {
	if t.deep++; t.deep > 1000 || t.bad {
		return t.fail("too many arguments", "too many arguments")
	}
	defer func() { t.deep-- }()
	a := t.args
	switch {
	case len(a) == 0:
		return t.fail("argument expected", "argument expected")
	case a[0] == "!" && len(a) > 1:
		t.args = a[1:]
		return !t.not()
	case len(a) > 2 && isBinary(a[1]):
		t.args = a[3:]
		return t.binary(a[0], a[1], a[2])
	case a[0] == "(" && len(a) > 1:
		t.args = a[1:]
		v := t.or()
		if t.peek() != ")" {
			return t.fail("`)' expected", "closing paren expected")
		}
		t.args = t.args[1:]
		return v
	case isUnary(a[0]) && len(a) > 1:
		t.args = a[2:]
		return t.unary(a[0], a[1])
	}
	t.args = a[1:]
	return a[0] != ""
}

func isUnary(s string) bool {
	return len(s) == 2 && s[0] == '-' && strings.IndexByte("abcdefghknoprstuvwxzGLNORS", s[1]) >= 0
}

var binaryTests = []string{"=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}

func isBinary(s string) bool { return slices.Contains(binaryTests, s) }

func (t *tester) unary(op, a string) bool { return t.r.unaryTest(op, a) }

func (t *tester) binary(a, op, b string) bool {
	switch op {
	case "=", "==":
		return a == b
	case "!=":
		return a != b
	case "<":
		return a < b
	case ">":
		return a > b
	case "-a":
		return a != "" && b != ""
	case "-o":
		return a != "" || b != ""
	case "-nt", "-ot", "-ef":
		return t.r.fileTest(a, op, b)
	}
	x, ok1 := testInt(a)
	y, ok2 := testInt(b)
	if !ok1 || !ok2 {
		s := a
		if ok1 {
			s = b
		}
		return t.fail(s+": integer expression expected", "Illegal number: "+s)
	}
	return compare(op, x, y)
}

func testInt(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n, err == nil
}

func compare(op string, x, y int64) bool {
	switch op {
	case "-eq":
		return x == y
	case "-ne":
		return x != y
	case "-lt":
		return x < y
	case "-le":
		return x <= y
	case "-gt":
		return x > y
	}
	return x >= y
}

func (r *runner) fileTest(a, op, b string) bool {
	x, err1 := r.stat(a)
	y, err2 := r.stat(b)
	switch op {
	case "-nt":
		return err1 == nil && (err2 != nil || x.MTime.After(y.MTime))
	case "-ot":
		return err2 == nil && (err1 != nil || x.MTime.Before(y.MTime))
	}
	return err1 == nil && err2 == nil && x.Path == y.Path
}

// stat looks a file up, giving the devices and descriptors that are not files a node of their own.
func (r *runner) stat(name string) (vfs.Info, error) {
	p := vfs.Abs(r.dir, name)
	i, err := r.sys.FS.Stat(p)
	if err != nil && name != "" {
		if f, ok, derr := r.deviceFile(p); ok && derr == nil {
			f.drop()
			return vfs.Info{Name: path.Base(p), Path: p, Node: &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, MTime: r.sys.Now()}}, nil
		}
	}
	return i, err
}

// unaryTest is -f FILE, -z STRING and the like.
func (r *runner) unaryTest(op, a string) bool {
	switch op {
	case "-z":
		return a == ""
	case "-n":
		return a != ""
	case "-v":
		name, idx, elem := strings.Cut(strings.TrimSuffix(a, "]"), "[")
		_, v := environ{r: r}.Get(name).Resolve(environ{r: r})
		switch {
		case !elem:
			return v.IsSet()
		case v.Kind == expand.Associative:
			_, ok := v.Map[strings.Trim(idx, `"'`)]
			return ok
		}
		_, ok := asList(v).get(atoi(idx))
		return ok
	case "-o":
		for _, f := range setFlags {
			if f.name == a {
				return *f.on(&r.opts)
			}
		}
		return a == "pipefail" && r.opts.pipefail
	case "-t":
		f := r.fds[atoi(a)]
		return f != nil && f.tty != nil && strings.Trim(a, "0123456789") == ""
	case "-R":
		return r.lookup(a).Kind == expand.NameRef
	}
	if a == "" {
		return false
	}
	if op == "-L" || op == "-h" {
		i, err := r.sys.FS.Lstat(vfs.Abs(r.dir, a))
		return err == nil && i.Mode&fs.ModeSymlink != 0
	}
	i, err := r.stat(a)
	if err != nil {
		return false
	}
	switch op {
	case "-f":
		return i.Mode.IsRegular()
	case "-d":
		return i.Mode.IsDir()
	case "-s":
		return i.Len() > 0
	case "-b":
		return i.Mode&fs.ModeDevice != 0 && i.Mode&fs.ModeCharDevice == 0
	case "-c":
		return i.Mode&fs.ModeCharDevice != 0
	case "-p":
		return i.Mode&fs.ModeNamedPipe != 0
	case "-S":
		return i.Mode&fs.ModeSocket != 0
	case "-u":
		return i.Mode&fs.ModeSetuid != 0
	case "-g":
		return i.Mode&fs.ModeSetgid != 0
	case "-k":
		return i.Mode&fs.ModeSticky != 0
	case "-O":
		return i.UID == r.sys.User.UID
	case "-G":
		return i.GID == r.sys.User.GID
	case "-N":
		return true
	case "-r":
		return r.may(i, 4)
	case "-w":
		return r.may(i, 2)
	case "-x":
		if i.Mode.IsDir() {
			return r.may(i, 1)
		}
		return r.sys.FS.CanExec(i.Path)
	}
	return true // -e, -a
}

func (r *runner) may(i vfs.Info, bit fs.FileMode) bool {
	u := r.sys.User
	m := i.Mode.Perm()
	switch {
	case u.UID == 0:
		return true
	case i.UID == u.UID:
		m >>= 6
	case i.GID == u.GID:
		m >>= 3
	}
	return m&bit != 0
}

// testClause is [[ … ]].
func (r *runner) testClause(ctx context.Context, c *syntax.TestClause) {
	defer r.cleanup(len(r.temps))
	r.subst = -1
	if r.opts.xtrace {
		r.printErr("+ " + r.text(c) + "\n")
	}
	v, ok := r.testExpr(ctx, c.X, 0)
	switch {
	case ok:
		r.status = b2i(!v)
	case r.flow == flowNone:
		r.status = 2
	}
}

func (r *runner) testExpr(ctx context.Context, x syntax.TestExpr, depth int) (v, ok bool) {
	if depth > maxNest {
		r.crash()
		return false, false
	}
	switch x := x.(type) {
	case *syntax.Word:
		s, ok := r.literal(ctx, x)
		return s != "", ok
	case *syntax.ParenTest:
		return r.testExpr(ctx, x.X, depth+1)
	case *syntax.UnaryTest:
		if x.Op == syntax.TsNot {
			v, ok := r.testExpr(ctx, x.X, depth+1)
			return !v, ok
		}
		w, isWord := x.X.(*syntax.Word)
		if !isWord {
			return false, false
		}
		s, ok := r.literal(ctx, w)
		return ok && r.unaryTest(x.Op.String(), s), ok
	case *syntax.BinaryTest:
		if x.Op == syntax.AndTest || x.Op == syntax.OrTest {
			v, ok := r.testExpr(ctx, x.X, depth+1)
			if !ok || v == (x.Op == syntax.OrTest) {
				return v, ok
			}
			return r.testExpr(ctx, x.Y, depth+1)
		}
		return r.binaryTest(ctx, x)
	}
	return false, false
}

func (r *runner) binaryTest(ctx context.Context, x *syntax.BinaryTest) (v, ok bool) {
	xw, ok1 := x.X.(*syntax.Word)
	yw, ok2 := x.Y.(*syntax.Word)
	if !ok1 || !ok2 {
		return false, false
	}
	a, ok := r.literal(ctx, xw)
	if !ok {
		return false, false
	}
	switch x.Op {
	case syntax.TsMatch, syntax.TsMatchShort, syntax.TsNoMatch:
		p, ok := r.pattern(ctx, yw)
		return ok && r.match(p, a) != (x.Op == syntax.TsNoMatch), ok
	case syntax.TsReMatch:
		return r.regexTest(ctx, a, yw)
	}
	b, ok := r.literal(ctx, yw)
	if !ok {
		return false, false
	}
	switch op := x.Op.String(); op {
	case "<":
		return a < b, true
	case ">":
		return a > b, true
	case "-nt", "-ot", "-ef":
		return r.fileTest(a, op, b), true
	default:
		var n [2]int64
		for i, s := range []string{a, b} { // each side is an arithmetic expression
			if v, ok := testInt(s); ok {
				n[i] = v
				continue
			}
			v, ok := r.arithm(ctx, "[[", &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Value: s}}})
			if !ok {
				return false, false
			}
			n[i] = int64(v)
		}
		return compare(op, n[0], n[1]), true
	}
}

// regexTest is =~. Quoted parts of the expression match literally.
func (r *runner) regexTest(ctx context.Context, s string, w *syntax.Word) (v, ok bool) {
	var b strings.Builder
	for _, p := range w.Parts {
		t, ok := r.literal(ctx, &syntax.Word{Parts: []syntax.WordPart{p}})
		if !ok {
			return false, false
		}
		switch p := p.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			b.WriteString(regexp.QuoteMeta(t))
		case *syntax.Lit:
			b.WriteString(p.Value) // backslashes belong to the expression
		default:
			b.WriteString(t)
		}
	}
	expr := b.String()
	if len(expr)*(len(s)+1) > maxMatch || len(expr) > 16<<10 {
		return false, true
	}
	flags := "(?s)"
	if r.opts.nocasematch {
		flags = "(?si)"
	}
	re, err := regexp.Compile(flags + r.decode(expr))
	if err != nil {
		return false, false
	}
	re.Longest()
	m := re.FindStringSubmatch(s)
	if m == nil {
		m = []string{}
	}
	r.assign("BASH_REMATCH", list(m))
	return len(m) > 0, true
}

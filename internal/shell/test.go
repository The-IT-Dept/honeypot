package shell

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/rxsize"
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
	return r.test(ctx, "[", args[:len(args)-1])
}

func (r *runner) builtinTest(ctx context.Context, args []string) int {
	return r.test(ctx, "test", args)
}

// tester parses the operands of test and [. Its rules for few operands are POSIX's.
type tester struct {
	r    *runner
	ctx  context.Context
	name string
	args []string
	bad  bool
	deep int
}

func (r *runner) test(ctx context.Context, name string, args []string) int {
	t := &tester{r: r, ctx: ctx, name: name, args: args}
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
		if t.isUnary(a[0]) {
			return t.unary(a[0], a[1])
		}
		return t.fail(a[0]+": unary operator expected", a[0]+": unexpected operator")
	case 3:
		if t.isBinary(a[1]) || a[1] == "-a" || a[1] == "-o" {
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
		return t.fail("too many arguments", a[len(a)-len(t.args)-1]+": unexpected operator")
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
	case len(a) > 2 && t.isBinary(a[1]):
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
	case t.isUnary(a[0]) && len(a) > 1:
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

// Dash has fewer of both.
func (t *tester) isUnary(s string) bool {
	return isUnary(s) && (!t.r.dash || strings.IndexByte("aovNR", s[1]) < 0)
}

func (t *tester) isBinary(s string) bool { return isBinary(s) && (!t.r.dash || s != "==") }

func (t *tester) unary(op, a string) bool { return t.r.unaryTest(t.ctx, op, a) }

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
	return err1 == nil && err2 == nil && (x.Path == y.Path || x.Ino != 0 && x.Ino == y.Ino)
}

// stat looks a file up, giving the devices and descriptors that are not files a node of their own.
func (r *runner) stat(name string) (vfs.Info, error) {
	p := vfs.Abs(r.dir, name)
	r.seen(p)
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
func (r *runner) unaryTest(ctx context.Context, op, a string) bool {
	switch op {
	case "-z":
		return a == ""
	case "-n":
		return a != ""
	case "-v":
		name, w, ok := r.target(a)
		if !ok {
			return false
		}
		v := r.get(name)
		switch {
		case w == nil:
			_, set := r.scalar(v)
			return set
		case w.src == "@" || w.src == "*":
			return len(v.elements()) > 0
		}
		_, set, _ := r.at(ctx, name, v, w)
		return set
	case "-o":
		on, _ := r.option(a)
		return on
	case "-t":
		f := r.fds[atoi(a)]
		return f != nil && f.tty != nil && strings.Trim(a, "0123456789") == ""
	case "-R":
		return r.lookup(a).Kind == kindRef
	}
	if a == "" {
		return false
	}
	if op == "-L" || op == "-h" {
		r.seen(vfs.Abs(r.dir, a))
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
		return i.MTime.After(i.Accessed())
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
func (r *runner) testClause(ctx context.Context, x *cond) {
	defer r.cleanup(len(r.temps))
	r.subst = -1
	v, ok := r.testExpr(ctx, x, false)
	switch {
	case ok:
		r.status = b2i(!v)
	case r.flow == flowNone:
		r.status = max(r.status, 1)
	}
}

func (r *runner) testExpr(ctx context.Context, x *cond, not bool) (v, ok bool) {
	switch x.op {
	case "(":
		return r.testExpr(ctx, x.x, false)
	case "!":
		v, ok := r.testExpr(ctx, x.x, !not)
		return !v, ok
	case "&&", "||":
		v, ok := r.testExpr(ctx, x.x, false)
		if !ok || v == (x.op == "||") {
			return v, ok
		}
		return r.testExpr(ctx, x.y, false)
	}
	if !r.b.step(ctx, 1) {
		return false, false
	}
	a, ok := r.literal(ctx, x.a)
	if !ok {
		return false, false
	}
	show := func(l ...string) {
		if !r.opts.xtrace {
			return
		}
		for i, s := range l {
			l[i] = or(s, "''")
		}
		s := strings.Join(l, " ")
		if not {
			s = "! " + s
		}
		r.traceText(ctx, "[[ "+s+" ]]")
	}
	switch {
	case x.op == "":
		show("-n", a)
		return a != "", true
	case x.b == nil:
		show(x.op, a)
		return r.unaryTest(ctx, x.op, a), true
	}
	f, ok := r.whole(ctx, x.b, false)
	if !ok {
		return false, false
	}
	switch x.op {
	case "=", "==", "!=":
		show(a, x.op, f.traced())
		m := r.matcher(true)
		return m.match(f.pattern(), a) != (x.op == "!="), true
	case "=~":
		show(a, x.op, f.traced())
		return r.regexTest(a, f)
	}
	b := f.text()
	show(a, x.op, b)
	switch x.op {
	case "<":
		return a < b, true
	case ">":
		return a > b, true
	case "-nt", "-ot", "-ef":
		return r.fileTest(a, x.op, b), true
	}
	var n [2]int64
	for i, s := range []string{a, b} { // each side is an arithmetic expression
		v, e := r.evaluate(ctx, s)
		if e != nil {
			r.arithErr("[[", e)
			r.status = 1
			return false, false
		}
		n[i] = v
	}
	return compare(x.op, n[0], n[1]), true
}

// traced is the field as set -x shows a pattern: what was quoted has a backslash before each character.
func (f field) traced() string {
	var b strings.Builder
	for _, c := range f {
		if !c.quoted {
			b.WriteString(c.s)
			continue
		}
		for _, x := range c.s {
			b.WriteByte('\\')
			b.WriteRune(x)
		}
	}
	return b.String()
}

// maxRegex is the longest expression that =~ takes.
const maxRegex = 16 << 10

// regexTest is =~. Quoted parts of the expression match literally.
func (r *runner) regexTest(s string, f field) (v, ok bool) {
	var b strings.Builder
	for _, c := range f {
		if c.quoted {
			b.WriteString(regexp.QuoteMeta(c.s))
		} else {
			b.WriteString(c.s)
		}
	}
	if b.Len() > maxRegex { // before the work of reading it: each [ looks for its end
		return false, true
	}
	expr := posixRegex(b.String(), r.wide)
	if r.narrow() {
		expr, s = encodeBytes(expr), encodeBytes(s)
	}
	if len(expr) > maxRegex || len(expr)*(len(s)+1) > maxMatch*4 {
		return false, true
	}
	flags := "(?s)"
	if r.opts.nocasematch {
		flags = "(?si)"
	}
	re, err := rxsize.Compile(flags + expr)
	if err != nil {
		r.status = 2
		return false, false
	}
	re.Longest()
	m := re.FindStringSubmatch(rxsize.Within(re, s))
	if m == nil {
		m = []string{}
	}
	for i := range m {
		m[i] = decodeRaw(m[i])
	}
	r.assign("BASH_REMATCH", list(m))
	return len(m) > 0, true
}

// letters are the classes that go beyond ASCII.
var letters = map[string]string{"alpha": `\p{L}`, "alnum": `\p{L}\p{N}`, "upper": `\p{Lu}`, "lower": `\p{Ll}`}

// posixRegex turns an extended regular expression of the C library into one of Go's, which reads a backslash in
// brackets and a brace that repeats nothing in another way.
func posixRegex(s string, wide bool) string {
	var b strings.Builder
	work := maxMatch
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			i++
			switch d := s[i]; {
			case d == '<' || d == '>':
				b.WriteString(`\b`)
			case strings.IndexByte("wWsSbB", d) >= 0 || strings.IndexByte(`.*+?()[]{}|^$\/`, d) >= 0:
				b.WriteString(`\` + string(d))
			default:
				b.WriteString(regexp.QuoteMeta(string([]byte{d})))
			}
		case c == '[':
			end := setEnd(s, i, &work)
			if end <= i {
				b.WriteByte(c)
				continue
			}
			in := s[i+1 : end]
			b.WriteByte('[')
			if strings.HasPrefix(in, "^") {
				b.WriteByte('^')
				in = in[1:]
			}
			for j := 0; j < len(in); j++ {
				switch {
				case in[j] == '[' && j+1 < len(in) && in[j+1] == ':':
					name, _, _ := strings.Cut(in[j+2:], ":")
					if set := letters[name]; wide && set != "" {
						b.WriteString(set)
						j += len(name) + 3
						continue
					}
					b.WriteByte('[')
					continue
				case in[j] == ']' && j > 0 && in[j-1] == ':', in[j] == '-', in[j] >= 0x80, nameByte(in[j]), in[j] == ':':
					b.WriteByte(in[j])
				default:
					b.WriteString(`\` + string(in[j]))
				}
			}
			b.WriteByte(']')
			i = end
		case c == '{':
			if n := strings.IndexByte(s[i:], '}'); n > 1 && strings.Trim(s[i+1:i+n], "0123456789,") == "" && s[i+1] != ',' {
				b.WriteByte(c)
			} else {
				b.WriteString(`\{`)
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

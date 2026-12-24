package winshell

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	maps.Copy(internal, map[string]program{"echo": echo, "set": set, "cd": cd, "chdir": cd, "dir": dir, "type": typ, "copy": copyFile, "move": move, "del": del, "erase": del,
		"ren": ren, "rename": ren, "md": md, "mkdir": md, "rd": rd, "rmdir": rd, "cls": cls, "ver": ver, "vol": vol, "title": title, "exit": exit, "rem": nothing, "call": callCmd,
		"goto": gotoCmd, "shift": shift, "setlocal": setLocal, "endlocal": endLocal, "pause": pause, "start": start, "pushd": pushd, "popd": popd, "prompt": prompt, "path": pathCmd,
		"date": date, "time": timeCmd, "assoc": assoc, "color": nothing, "verify": func(c *call) int { c.print("VERIFY is off.\n"); return 0 }, "break": nothing, "mklink": mklink})
}

func nothing(*call) int { return 0 }

func echo(c *call) int {
	t := c.raw
	if t != "" {
		if t[0] == '.' || t[0] == ':' || t[0] == '(' || t[0] == '/' {
			c.print(t[1:] + "\n")
			return c.code
		}
		t = t[1:]
	}
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "":
		state := "on"
		if c.noEcho {
			state = "off"
		}
		c.print("ECHO is " + state + ".\n")
	case "on":
		c.noEcho = false
	case "off":
		c.noEcho = true
	default:
		c.print(t + "\n")
	}
	return c.code
}

func set(c *call) int {
	a := strings.TrimLeft(c.raw, " \t")
	low := lower(a)
	switch {
	case strings.HasPrefix(low, "/a"):
		v, err := c.arith(strings.Trim(strings.TrimSpace(a[2:]), `"`))
		if err != "" {
			return c.fail(err + "\n")
		}
		if c.script == nil {
			c.print(v)
		}
		return 0
	case strings.HasPrefix(low, "/p"):
		k, ask, _ := strings.Cut(strings.Trim(strings.TrimSpace(a[2:]), `"`), "=")
		c.print(strings.Trim(ask, `"`))
		l, err := readLine(c)
		if err != nil && l == "" {
			return 1
		}
		c.setenv(k, l)
		return 0
	}
	if strings.HasPrefix(a, `"`) {
		a = a[1:]
		if i := strings.LastIndexByte(a, '"'); i >= 0 {
			a = a[:i]
		}
	}
	k, v, ok := strings.Cut(a, "=")
	if ok {
		if k == "" {
			return c.fail("The syntax of the command is incorrect.\n")
		}
		if !c.setenv(k, v) && v == "" {
			return 1
		}
		return 0
	}
	n := 0
	for _, u := range sorted(c.env) {
		if strings.HasPrefix(u, strings.ToUpper(strings.TrimSpace(a))) {
			c.print(c.names[u] + "=" + c.env[u] + "\n")
			n++
		}
	}
	if n == 0 {
		return c.fail("Environment variable " + a + " not defined\n")
	}
	return 0
}

// readLine reads a line from a command's input, a byte at a time so that the rest is there for the next.
func readLine(c *call) (string, error) {
	var b []byte
	x := make([]byte, 1)
	for len(b) < maxText {
		n, err := c.in.Read(x)
		if n > 0 && x[0] == '\n' {
			break
		}
		if n > 0 {
			b = append(b, x[0])
		}
		if err != nil {
			return strings.TrimSuffix(text(b), "\r"), err
		}
	}
	return strings.TrimSuffix(text(b), "\r"), nil
}

// arith evaluates SET /A: 32-bit integers, C's operators, and assignment.
func (f *frame) arith(s string) (string, string) {
	if len(s) > 8192 {
		return "", "The input line is too long."
	}
	e := &arith{f: f, s: s}
	var v int32
	for {
		v = e.assign()
		if e.skip(); e.i < len(s) && s[e.i] == ',' && e.err == "" {
			e.i++
			continue
		}
		break
	}
	if e.err == "" && e.i < len(s) {
		e.err = "Missing operator."
	}
	return strconv.Itoa(int(v)), e.err
}

type arith struct {
	f     *frame
	s     string
	i     int
	depth int
	err   string
}

func (e *arith) skip() {
	for e.i < len(e.s) && strings.IndexByte(" \t\"", e.s[e.i]) >= 0 {
		e.i++
	}
}

func (e *arith) ident() string {
	e.skip()
	i := e.i
	for i < len(e.s) && (isLetter(e.s[i]) || e.s[i] == '_' || i > e.i && e.s[i] >= '0' && e.s[i] <= '9') {
		i++
	}
	return e.s[e.i:i]
}

func (e *arith) assign() int32 {
	if name := e.ident(); name != "" {
		rest := strings.TrimLeft(e.s[e.i+len(name):], " ")
		for _, op := range []string{"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="} {
			if strings.HasPrefix(rest, op) && !strings.HasPrefix(rest, "==") {
				e.i = len(e.s) - len(rest) + len(op)
				v := e.assign()
				if op != "=" {
					v = e.apply(op[:len(op)-1], e.value(name), v)
				}
				if e.err == "" {
					e.f.setenv(name, strconv.Itoa(int(v)))
				}
				return v
			}
		}
	}
	return e.binary(0)
}

func (e *arith) value(name string) int32 {
	v, _ := e.f.lookVar(name)
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 0, 64)
	return int32(n) //nolint:gosec // wraps, as cmd.exe's does
}

var levels = [][]string{{"|"}, {"^"}, {"&"}, {"<<", ">>"}, {"+", "-"}, {"*", "/", "%"}}

func (e *arith) binary(level int) int32 {
	if level == len(levels) {
		return e.unary()
	}
	v := e.binary(level + 1)
next:
	for e.err == "" {
		e.skip()
		for _, op := range levels[level] {
			if strings.HasPrefix(e.s[e.i:], op) {
				e.i += len(op)
				v = e.apply(op, v, e.binary(level+1))
				continue next
			}
		}
		break
	}
	return v
}

func (e *arith) apply(op string, a, b int32) int32 {
	switch op {
	case "+":
		return a + b
	case "-":
		return a - b
	case "*":
		return a * b
	case "/", "%":
		if b == 0 {
			e.err = "Divide by zero error."
			return 0
		}
		if b == -1 {
			if op == "%" {
				return 0
			}
			return -a
		}
		if op == "/" {
			return a / b
		}
		return a % b
	case "&":
		return a & b
	case "|":
		return a | b
	case "^":
		return a ^ b
	case "<<":
		return a << (uint32(b) & 31) //nolint:gosec // masked
	}
	return a >> (uint32(b) & 31) //nolint:gosec // masked
}

func (e *arith) unary() int32 {
	e.skip()
	if e.depth++; e.depth > maxNest {
		e.err = "Missing operand."
		return 0
	}
	defer func() { e.depth-- }()
	if e.i >= len(e.s) || e.err != "" {
		if e.err == "" {
			e.err = "Missing operand."
		}
		return 0
	}
	switch c := e.s[e.i]; c {
	case '-', '+', '~', '!':
		e.i++
		v := e.unary()
		switch {
		case c == '-':
			return -v
		case c == '~':
			return ^v
		case c == '!' && v == 0:
			return 1
		case c == '!':
			return 0
		}
		return v
	case '(':
		e.i++
		v := e.assign()
		if e.skip(); e.i < len(e.s) && e.s[e.i] == ')' {
			e.i++
		} else if e.err == "" {
			e.err = "Unbalanced parenthesis."
		}
		return v
	}
	if name := e.ident(); name != "" {
		e.i += len(name)
		return e.value(name)
	}
	i := e.i
	for i < len(e.s) && (e.s[i] >= '0' && e.s[i] <= '9' || isLetter(e.s[i])) {
		i++
	}
	n, err := strconv.ParseInt(e.s[e.i:i], 0, 64)
	if i == e.i {
		e.err = "Missing operand."
		return 0
	}
	if err != nil {
		e.err = "Invalid number.  Numeric constants are either decimal (17),\nhexadecimal (0x11), or octal (021)."
		return 0
	}
	e.i = i
	return int32(n) //nolint:gosec // wraps
}

func cd(c *call) int {
	a := strings.TrimSpace(c.raw)
	drive := false
	if l := strings.ToLower(a); l == "/d" || strings.HasPrefix(l, "/d ") {
		drive, a = true, strings.TrimSpace(a[2:])
	}
	a = strings.Trim(a, `"`)
	if a == "" {
		c.print(c.cwd() + "\n")
		return 0
	}
	if len(a) == 2 && a[1] == ':' && !drive {
		d := c.dirs[a[0]&^0x20]
		if d == "" {
			return c.fail("The system cannot find the drive specified.\n")
		}
		c.print(d + "\n")
		return 0
	}
	return c.chdir(a, drive)
}

// chdir changes the directory of the drive a names, and with drive the current drive too.
func (c *call) chdir(a string, drive bool) int {
	p := c.path(a)
	f, i, err := c.disk.Find(p)
	switch {
	case err != nil:
		if errors.Is(err, errName) {
			return c.fail(winError(err) + "\n")
		}
		return c.fail("The system cannot find the path specified.\n")
	case !i.Mode.IsDir():
		return c.fail("The directory name is invalid.\n")
	}
	d := f[1]
	c.dirs[d] = WinPath(f)
	if drive {
		c.drive = d
	}
	return 0
}

func pushd(c *call) int {
	a := strings.Trim(strings.TrimSpace(c.raw), `"`)
	if a == "" {
		for _, d := range slices.Backward(c.pushed) {
			c.print(d + "\n")
		}
		return 0
	}
	was := c.cwd()
	if st := c.chdir(a, true); st != 0 {
		return st
	}
	if len(c.pushed) < 256 {
		c.pushed = append(c.pushed, was)
	}
	return 0
}

func popd(c *call) int {
	n := len(c.pushed)
	if n == 0 {
		return 1
	}
	d := c.pushed[n-1]
	c.pushed = c.pushed[:n-1]
	return c.chdir(d, true)
}

// listing is DIR's options.
type listing struct {
	bare, sub, wide, lower, owner bool
	attr                          string
	want                          bool // /A was given
	order                         string
}

func dir(c *call) int {
	var o listing
	var names []string
	for _, w := range words(strings.ReplaceAll(c.raw, "/", " /")) {
		if w[0] != '/' {
			names = append(names, strings.Trim(w, `"`))
			continue
		}
		w = strings.ToLower(w)
		v := strings.TrimPrefix(w[min(2, len(w)):], ":")
		switch strings.TrimPrefix(w, "/")[:min(1, len(w)-1)] {
		case "b":
			o.bare = true
		case "s":
			o.sub = true
		case "w", "d":
			o.wide = true
		case "l":
			o.lower = true
		case "q":
			o.owner = true
		case "a":
			o.want, o.attr = true, v
		case "o":
			o.order = v
			if v == "" {
				o.order = "gn"
			}
		case "p", "n", "x", "4", "c", "t", "r", "-":
		default:
			return c.fail("Invalid switch - \"" + strings.TrimPrefix(w, "/") + "\".\n")
		}
	}
	// A path with forward slashes was cut up above; people do not write those with DIR.
	if len(names) == 0 {
		names = []string{"."}
	}
	code := 0
	var files, dirs, bytes int64
	for _, n := range names {
		p := c.path(n)
		pat := "*"
		if strings.ContainsAny(n, "*?") {
			i := strings.LastIndexAny(n, `\/:`) + 1
			pat = n[i:]
			p = c.path(n[:i] + ".")
		}
		d, i, err := c.disk.Find(p)
		if err == nil && !i.Mode.IsDir() {
			pat = i.Name
			d = path.Dir(d)
		}
		drive := c.drive
		if len(p) > 1 && p[1] == ':' {
			drive = p[0]
		}
		if err != nil && (drive != 'C' && drive != 'D' || p == "") {
			if p == "" {
				return c.fail("The network path was not found.\n")
			}
			return c.fail("The system cannot find the path specified.\n")
		}
		if !o.bare {
			c.volume(drive)
		}
		if err != nil {
			code = c.fail("File Not Found\n")
			continue
		}
		all := []string{WinPath(d)}
		if o.sub {
			all = c.tree(WinPath(d))
		}
		hit := false
		for _, x := range all {
			f, n, k, size := c.listDir(x, pat, o)
			hit = hit || n > 0
			files, dirs, bytes = files+f, dirs+k, bytes+size
		}
		if !hit {
			if !o.bare && !o.sub {
				c.print("\n Directory of " + WinPath(d) + "\n\n")
			}
			code = c.fail("File Not Found\n")
			continue
		}
		if o.sub && !o.bare {
			c.print("\n     Total Files Listed:\n")
			c.print(fmt.Sprintf("%16d File(s) %14s bytes\n", files, commas(bytes)))
		}
		if !o.bare {
			c.print(fmt.Sprintf("%16d Dir(s)  %14s bytes free\n", dirs, commas(freeBytes(c.m, drive, c.now()))))
		}
	}
	return code
}

func (c *call) volume(drive byte) {
	label := " has no label."
	if drive == 'D' {
		label = " is DATA"
	}
	c.print(fmt.Sprintf(" Volume in drive %c%s\n Volume Serial Number is %s\n", drive, label, volume(c.m, drive)))
}

// listDir prints one directory and returns how many files it showed, how many entries, how many directories, and size.
func (c *call) listDir(p, pat string, o listing) (files, shown, dirs, bytes int64) {
	d, self, err := c.disk.Find(p)
	if err != nil {
		return
	}
	c.tick()
	var l []vfs.Info
	if len(d) > 3 && !o.bare && (pat == "*" || pat == "*.*") {
		up, _ := c.disk.fs.Stat(path.Dir(d))
		a, b := self, up
		a.Name, b.Name = ".", ".."
		l = append(l, a, b)
	}
	kids := c.disk.List(d)
	sort.SliceStable(kids, func(i, j int) bool { return strings.ToLower(kids[i].Name) < strings.ToLower(kids[j].Name) })
	order(kids, o.order)
	for _, i := range append(l, kids...) {
		if i.Name != "." && i.Name != ".." && !match(pat, i.Name) || !wanted(i, o) {
			continue
		}
		shown++
		isDir := i.Mode.IsDir()
		if isDir {
			dirs++
		} else {
			files++
			bytes += i.Len()
		}
		if shown == 1 && !o.bare {
			c.print("\n Directory of " + WinPath(d) + "\n\n")
		}
		name := i.Name
		if o.lower {
			name = strings.ToLower(name)
		}
		switch {
		case o.bare && o.sub:
			c.print(strings.TrimSuffix(WinPath(d), `\`) + `\` + name + "\n")
		case o.bare:
			c.print(name + "\n")
		case o.wide:
			if isDir {
				name = "[" + name + "]"
			}
			c.print(fmt.Sprintf("%-20s", name))
			if shown%5 == 0 {
				c.print("\n")
			}
		default:
			size := "   <DIR>          "
			if !isDir {
				size = fmt.Sprintf("%17s ", commas(i.Len()))
			}
			who := ""
			if o.owner {
				who = fmt.Sprintf("%-23s", c.owner(i))
			}
			c.print(i.MTime.UTC().Format("01/02/2006  03:04 PM ") + size + who + name + "\n")
		}
	}
	if shown > 0 && !o.bare {
		if o.wide && shown%5 != 0 {
			c.print("\n")
		}
		c.print(fmt.Sprintf("%16d File(s) %14s bytes\n", files, commas(bytes)))
	}
	return files, shown, dirs, bytes
}

func (s *Shell) owner(i vfs.Info) string {
	if s.mine(i) {
		return s.user.whole()
	}
	return `BUILTIN\Administrators`
}

func wanted(i vfs.Info, o listing) bool {
	if !o.want {
		return i.GID&(attrHidden|attrSystem) == 0
	}
	no := false
	for _, c := range o.attr {
		var has bool
		switch c {
		case '-':
			no = true
			continue
		case 'd':
			has = i.Mode.IsDir()
		case 'h':
			has = i.GID&attrHidden != 0
		case 's':
			has = i.GID&attrSystem != 0
		case 'r':
			has = i.GID&attrReadOnly != 0
		case 'a':
			has = !i.Mode.IsDir()
		}
		if has == no {
			return false
		}
		no = false
	}
	return true
}

func order(l []vfs.Info, by string) {
	no := false
	for i := len(by) - 1; i >= 0; i-- {
		no = i > 0 && by[i-1] == '-'
		var key func(a, b vfs.Info) bool
		switch by[i] {
		case 'n':
			key = func(a, b vfs.Info) bool { return strings.ToLower(a.Name) < strings.ToLower(b.Name) }
		case 's':
			key = func(a, b vfs.Info) bool { return a.Len() < b.Len() }
		case 'd':
			key = func(a, b vfs.Info) bool { return a.MTime.Before(b.MTime) }
		case 'e':
			key = func(a, b vfs.Info) bool { return path.Ext(a.Name) < path.Ext(b.Name) }
		case 'g':
			key = func(a, b vfs.Info) bool { return a.Mode.IsDir() && !b.Mode.IsDir() }
		default:
			continue
		}
		sort.SliceStable(l, func(i, j int) bool {
			if no {
				return key(l[j], l[i])
			}
			return key(l[i], l[j])
		})
	}
}

// files resolves arguments, wildcards and all, to files on the disk.
func (c *call) files(arg string) ([]vfs.Info, error) {
	if strings.ContainsAny(arg, "*?") {
		var out []vfs.Info
		for _, m := range c.glob(arg) {
			if !m.info.Mode.IsDir() {
				out = append(out, m.info)
			}
		}
		if len(out) == 0 {
			return nil, errNoFile
		}
		return out, nil
	}
	_, i, err := c.disk.Find(c.path(arg))
	if err != nil {
		return nil, err
	}
	return []vfs.Info{i}, nil
}

func plainArgs(raw string) (sw, rest []string) {
	for _, w := range words(raw) {
		if w[0] == '/' {
			sw = append(sw, strings.ToLower(w))
			continue
		}
		rest = append(rest, strings.Trim(w, `"`))
	}
	return sw, rest
}

func typ(c *call) int {
	_, names := plainArgs(c.raw)
	if len(names) == 0 {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	code := 0
	for _, n := range names {
		if strings.EqualFold(n, "nul") {
			continue
		}
		l, err := c.files(n)
		if err != nil {
			code = c.fail(winError(err) + "\n")
			if len(names) > 1 {
				_ = c.fail("Error occurred while processing: " + n + ".\n")
			}
			continue
		}
		for _, i := range l {
			if len(names) > 1 || len(l) > 1 {
				_ = c.fail("\n" + n + "\n\n\n")
			}
			b, err := c.disk.Read(WinPath(i.Path))
			if err != nil {
				code = c.fail(winError(err) + "\n")
				continue
			}
			_, _ = c.out.Write(b)
		}
	}
	return code
}

// ask puts a yes or no question, answering yes when there is nobody to ask.
func (c *call) ask(q string) bool {
	c.print(q)
	l, err := readLine(c)
	if err != nil && l == "" {
		c.print("\n")
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(l)), "y") || strings.HasPrefix(strings.ToLower(l), "a")
}

func copyFile(c *call) int {
	_, a := plainArgs(c.raw)
	if len(a) == 0 {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	to := "."
	if len(a) > 1 {
		to = a[len(a)-1]
		a = a[:len(a)-1]
	}
	src := strings.Split(strings.Join(a, " "), "+")
	n := 0
	var joined []byte
	for _, s := range src {
		s = strings.TrimSpace(s)
		if strings.EqualFold(s, "con") {
			for {
				l, err := readLine(c)
				if err != nil || strings.HasPrefix(l, "\x1a") {
					break
				}
				if len(joined) < maxText {
					joined = append(joined, l+"\r\n"...)
				}
			}
			continue
		}
		if p, ok := shadow(strings.Trim(s, `"`)); ok {
			if _, name := splitPath(p); c.takeHive(p, c.target(to, name)) {
				n++
				continue
			}
			s = p
		}
		l, err := c.files(s)
		if err != nil {
			return c.fail(winError(err) + "\n        0 file(s) copied.\n")
		}
		for _, i := range l {
			c.tick()
			b, err := c.disk.Read(WinPath(i.Path))
			if err != nil || i.Mode.IsDir() {
				return c.fail("Access is denied.\n        0 file(s) copied.\n")
			}
			if len(src) > 1 {
				if len(joined)+len(b) > maxDiskBytes {
					return c.fail("There is not enough space on the disk.\n        0 file(s) copied.\n")
				}
				joined = append(joined, b...)
				continue
			}
			if len(l) > 1 || strings.ContainsAny(s, "*?") {
				c.print(s[:strings.LastIndexAny(s, `\/:`)+1] + i.Name + "\n")
			}
			dst := c.target(to, i.Name)
			if strings.EqualFold(to, "nul") {
				n++
				continue
			}
			if strings.EqualFold(clean(dst), WinPath(i.Path)) {
				return c.fail("The file cannot be copied onto itself.\n        0 file(s) copied.\n")
			}
			p, err := c.disk.Write(dst, b, false)
			if err != nil {
				return c.fail(winError(err) + "\n        0 file(s) copied.\n")
			}
			if c.mine(i) {
				c.wroteFile(p, "copy")
			}
			n++
		}
	}
	if len(joined) > 0 {
		p, err := c.disk.Write(c.target(to, "con"), joined, false)
		if err != nil {
			return c.fail(winError(err) + "\n        0 file(s) copied.\n")
		}
		c.wroteFile(p, "copy")
		n = 1
	}
	c.print(fmt.Sprintf("%9d file(s) copied.\n", n))
	return 0
}

// target is where a file called name goes: into to when that is a directory.
func (f *frame) target(to, name string) string {
	p := f.path(to)
	if _, i, err := f.disk.Find(p); err == nil && i.Mode.IsDir() {
		return strings.TrimSuffix(p, `\`) + `\` + name
	}
	return p
}

func move(c *call) int {
	_, a := plainArgs(c.raw)
	if len(a) == 0 || len(a) > 2 {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	to := "."
	if len(a) == 2 {
		to = a[1]
	}
	l, err := c.files(a[0])
	if err != nil {
		return c.fail(winError(err) + "\n")
	}
	what := "file"
	for _, i := range l {
		c.tick()
		if i.Mode.IsDir() {
			what = "dir"
		}
		dst := c.target(to, i.Name)
		if _, old, err := c.disk.Find(dst); err == nil && !old.Mode.IsDir() && !i.Mode.IsDir() && old.UID != inUse {
			_ = c.disk.fs.Remove(old.Path)
		}
		if err := c.disk.Rename(WinPath(i.Path), dst); err != nil {
			return c.fail(winError(err) + "\n        0 file(s) moved.\n")
		}
	}
	c.print(fmt.Sprintf("%9d %s(s) moved.\n", len(l), what))
	return 0
}

func ren(c *call) int {
	_, a := plainArgs(c.raw)
	if len(a) != 2 || strings.ContainsAny(a[1], `\/:`) {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	l, err := c.files(a[0])
	if err != nil {
		return c.fail(winError(err) + "\n")
	}
	for _, i := range l {
		c.tick()
		to := a[1]
		if ext, ok := strings.CutPrefix(to, "*."); ok {
			to = strings.TrimSuffix(i.Name, path.Ext(i.Name)) + "." + ext
		}
		dst := WinPath(path.Dir(i.Path)) + `\` + to
		if _, x, err := c.disk.Find(dst); err == nil && x.Path != i.Path {
			return c.fail("A duplicate file name exists, or the file\ncannot be found.\n")
		}
		if err := c.disk.Rename(WinPath(i.Path), dst); err != nil {
			return c.fail(winError(err) + "\n")
		}
	}
	return 0
}

func del(c *call) int {
	sw, a := plainArgs(c.raw)
	if len(a) == 0 {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	sub, quiet, force := slices.Contains(sw, "/s"), slices.Contains(sw, "/q"), slices.Contains(sw, "/f")
	code := 0
	for _, n := range a {
		p := c.path(n)
		pat := "*"
		if _, i, err := c.disk.Find(p); err != nil || !i.Mode.IsDir() {
			i := strings.LastIndexAny(n, `\/:`) + 1
			pat = n[i:]
			p = c.path(n[:i] + ".")
		}
		if (pat == "*" || pat == "*.*") && !quiet && !c.ask(strings.TrimSuffix(p, `\`)+`\*, Are you sure (Y/N)? `) {
			continue
		}
		dirs := []string{p}
		if sub {
			dirs = c.tree(p)
		}
		gone := 0
		for _, d := range dirs {
			f, _, err := c.disk.Find(d)
			if err != nil {
				continue
			}
			for _, i := range c.disk.List(f) {
				if i.Mode.IsDir() || !match(pat, i.Name) || i.GID&(attrHidden|attrSystem) != 0 {
					continue
				}
				gone++
				c.tick()
				if i.UID == inUse || i.GID&attrReadOnly != 0 && !force {
					code = c.fail(WinPath(i.Path) + "\nAccess is denied.\n")
					continue
				}
				if c.disk.fs.Remove(i.Path) == nil && sub {
					c.print("Deleted file - " + WinPath(i.Path) + "\n")
				}
			}
		}
		if gone == 0 {
			_ = c.fail("Could Not Find " + strings.TrimSuffix(p, `\`) + `\` + pat + "\n")
		}
	}
	return code
}

func md(c *call) int {
	_, a := plainArgs(c.raw)
	if len(a) == 0 {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	code := 0
	for _, n := range a {
		if err := c.disk.Mkdir(c.path(n)); err == fs.ErrExist { //nolint:errorlint // Mkdir returns it bare
			code = c.fail("A subdirectory or file " + n + " already exists.\n")
		} else if err != nil {
			code = c.fail(winError(err) + "\n")
		}
	}
	return code
}

func rd(c *call) int {
	sw, a := plainArgs(c.raw)
	if len(a) == 0 {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	all, quiet := slices.Contains(sw, "/s"), slices.Contains(sw, "/q")
	code := 0
	for _, n := range a {
		_, i, err := c.disk.Find(c.path(n))
		if err == nil && !i.Mode.IsDir() {
			code = c.fail("The directory name is invalid.\n")
			continue
		}
		if err == nil && all && !quiet && !c.ask(n+", Are you sure (Y/N)? ") {
			continue
		}
		if err == nil {
			err = c.disk.Remove(c.path(n), all)
		}
		if err != nil {
			code = c.fail(winError(err) + "\n")
		}
	}
	return code
}

func cls(c *call) int {
	if c.o.TTY {
		c.print("\x1b[H\x1b[2J\x1b[3J")
	} else {
		c.print("\x0c")
	}
	return 0
}

func ver(c *call) int { c.print("\nMicrosoft Windows [Version " + Build + "]\n"); return 0 }

func vol(c *call) int {
	d := c.drive
	if a := strings.TrimSpace(c.raw); len(a) == 2 && a[1] == ':' {
		d = a[0] &^ 0x20
	}
	if d != 'C' && d != 'D' {
		return c.fail("The system cannot find the path specified.\n")
	}
	c.volume(d)
	return 0
}

func title(c *call) int {
	c.title = strings.TrimSpace(c.raw)
	if c.o.TTY {
		c.print("\x1b]0;" + strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return -1
			}
			return r
		}, c.title) + "\x07")
	}
	return 0
}

func exit(c *call) int {
	a := strings.Fields(c.raw)
	code := c.code
	b := len(a) > 0 && strings.EqualFold(a[0], "/b")
	if b {
		a = a[1:]
	}
	if len(a) > 0 {
		code, _ = strconv.Atoi(a[0])
	}
	if b && c.script != nil {
		c.script.at = -1
	} else {
		c.quit = true
	}
	return int(int32(code)) //nolint:gosec // wraps
}

func callCmd(c *call) int {
	t := strings.TrimSpace(c.raw)
	if t == "" {
		return 0
	}
	t = c.percent(t) // CALL expands a second time
	if t[0] == ':' && c.script != nil {
		w := words(t)
		if c.script.calls > maxDepth {
			panic(halt{errKilled})
		}
		sub := *c.script
		sub.args, sub.calls, sub.saved = append([]string{w[0]}, w[1:]...), sub.calls+1, nil
		old := c.script
		c.script = &sub
		if !c.jump(w[0]) {
			c.script = old
			return c.fail("The system cannot find the batch label specified - " + strings.TrimPrefix(w[0], ":") + "\n")
		}
		c.runLines(c.stdio)
		c.script = old
		return c.code
	}
	c.simple(t, c.stdio)
	return c.code
}

// jump moves the script to a label.
func (f *frame) jump(label string) bool {
	label = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(label), ":"))
	if label == "eof" {
		f.script.at = -1
		return true
	}
	f.b.tick(1 + len(f.script.lines)/64)
	for i, l := range f.script.lines {
		l = strings.TrimLeft(l, " \t")
		if strings.HasPrefix(l, ":") {
			if w := strings.FieldsFunc(l[1:], func(r rune) bool { return blank(r) || r == ':' || r == '&' }); len(w) > 0 && strings.ToLower(w[0]) == label {
				f.script.at = i + 1
				return true
			}
		}
	}
	return false
}

func gotoCmd(c *call) int {
	if c.script == nil {
		return 1
	}
	if !c.jump(strings.TrimSpace(c.raw)) {
		c.script.at = -1
		return c.fail("The system cannot find the batch label specified - " + strings.TrimSpace(c.raw) + "\n")
	}
	panic(leave{})
}

// leave is panicked by GOTO to abandon what is left of the line it is on.
type leave struct{}

func shift(c *call) int {
	if c.script != nil && len(c.script.args) > 0 {
		c.script.args = c.script.args[1:]
	}
	return 0
}

func setLocal(c *call) int {
	low := lower(c.raw)
	if c.script != nil && len(c.script.saved) < 32 {
		c.script.saved = append(c.script.saved, saved{maps.Clone(c.env), maps.Clone(c.names), c.size, c.delayed, c.drive, c.cwd()})
	}
	if strings.Contains(low, "enabledelayedexpansion") {
		c.delayed = true
	} else if strings.Contains(low, "disabledelayedexpansion") {
		c.delayed = false
	}
	return 0
}

func endLocal(c *call) int {
	if c.script != nil {
		c.endLocal()
	}
	return 0
}

func pause(c *call) int {
	c.print("Press any key to continue . . . ")
	if c.in == c.con {
		ctx := c.b.ctx
		c.con.start(ctx)
		_, err := c.con.next(ctx)
		_ = c.con.over(err)
	} else {
		_, _ = c.in.Read(make([]byte, 1))
	}
	c.print("\n")
	return 0
}

func start(c *call) int {
	w := words(c.raw)
	if len(w) > 0 && strings.HasPrefix(w[0], `"`) { // the window's title
		w = w[1:]
	}
	for len(w) > 0 && w[0][0] == '/' {
		if strings.EqualFold(w[0], "/d") && len(w) > 1 {
			w = w[1:]
		}
		w = w[1:]
	}
	if len(w) == 0 {
		return 0
	}
	if l := strings.ToLower(strings.Trim(w[0], `"`)); strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
		_, _, _ = c.download(strings.Trim(w[0], `"`), "start", "", "GET")
		return 0
	}
	n := c.child()
	name := progName(path.Base(strings.ReplaceAll(strings.Trim(w[0], `"`), `\`, "/")))
	if (name == "cmd" || name == "powershell" || name == "pwsh") && len(w) == 1 {
		return 0 // a new window nobody here can see
	}
	// What it prints goes to a window of its own.
	n.runCmd(strings.Join(w, " "), stdio{strings.NewReader(""), charge{c.Shell, discard{}}, charge{c.Shell, discard{}}})
	if n.code == 9009 {
		return c.fail("The system cannot find the file " + strings.Trim(w[0], `"`) + ".\n")
	}
	return 0
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func prompt(c *call) int {
	c.prompt = strings.TrimSpace(c.raw)
	if c.prompt == "" || len(c.prompt) > 256 {
		c.prompt = "$P$G"
	}
	return 0
}

func pathCmd(c *call) int {
	if a := strings.TrimLeft(c.raw, " ="); a != "" {
		c.setenv("Path", a)
		return 0
	}
	c.print("PATH=" + c.getenv("PATH") + "\n")
	return 0
}

func date(c *call) int {
	c.print("The current date is: " + c.now().Format("Mon 01/02/2006") + "\n")
	if !strings.Contains(strings.ToLower(c.raw), "/t") && strings.TrimSpace(c.raw) == "" {
		c.print("Enter the new date: (mm-dd-yy) ")
		_, _ = readLine(c)
	}
	return 0
}

func timeCmd(c *call) int {
	if strings.Contains(strings.ToLower(c.raw), "/t") {
		c.print(c.now().Format("03:04 PM") + "\n")
		return 0
	}
	if strings.TrimSpace(c.raw) == "" {
		c.print("The current time is: " + clock(c.now()) + "\nEnter the new time: ")
		_, _ = readLine(c)
	}
	return 0
}

func assoc(c *call) int {
	all := map[string]string{".bat": "batfile", ".cmd": "cmdfile", ".com": "comfile", ".exe": "exefile", ".js": "JSFile", ".ps1": "Microsoft.PowerShellScript.1", ".txt": "txtfilelegacy", ".vbs": "VBSFile"}
	a := strings.ToLower(strings.TrimSpace(c.raw))
	for _, k := range sorted(all) {
		if a == "" || a == k {
			c.print(k + "=" + all[k] + "\n")
		}
	}
	return 0
}

func mklink(c *call) int {
	_, a := plainArgs(c.raw)
	if len(a) != 2 {
		return c.fail("The syntax of the command is incorrect.\n")
	}
	from, _, err := c.disk.Find(c.path(a[1]))
	if err != nil {
		return c.fail(winError(err) + "\n")
	}
	to, _, err := c.disk.Find(c.path(a[0]))
	if err == nil {
		return c.fail("Cannot create a file when that file already exists.\n")
	}
	if c.disk.fs.Symlink(from, to) != nil {
		return c.fail("Access is denied.\n")
	}
	c.print("symbolic link created for " + a[0] + " <<===>> " + a[1] + "\n")
	return 0
}

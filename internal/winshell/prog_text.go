package winshell

import (
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	maps.Copy(programs, map[string]program{"find": find, "findstr": findStr, "sort": sortCmd, "more": more, "tree": treeCmd, "where": where, "choice": choice, "xcopy": xcopy, "robocopy": robocopy,
		"attrib": attrib, "icacls": icacls, "cacls": icacls, "takeown": takeOwn, "clip": func(c *call) int { _, _ = c.lines(c.in); return 0 }, "fsutil": fsUtil, "help": help, "fc": fc})
}

// lines reads a whole input as lines without their ends.
func (c *call) lines(r io.Reader) ([]string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxPipe))
	if err != nil {
		return nil, err
	}
	c.b.tick(1 + len(b)/1024)
	t := strings.ReplaceAll(decodeText(b), "\r\n", "\n")
	if t == "" {
		return nil, nil
	}
	return strings.Split(strings.TrimSuffix(t, "\n"), "\n"), nil
}

// source is a file's lines, or with no name the input's.
type source struct {
	name  string
	lines []string
}

func (c *call) sources(names []string, missing func(string)) []source {
	if len(names) == 0 {
		l, _ := c.lines(c.in)
		return []source{{"", l}}
	}
	var out []source
	for _, n := range names {
		fs, err := c.files(n)
		if err != nil {
			missing(n)
			continue
		}
		for _, i := range fs {
			b, err := c.disk.Read(WinPath(i.Path))
			if err != nil {
				missing(n)
				continue
			}
			l, _ := c.lines(strings.NewReader(string(b[:min(len(b), maxPipe)])))
			shown := n
			if len(fs) > 1 || strings.ContainsAny(n, "*?") {
				shown = n[:strings.LastIndexAny(n, `\/:`)+1] + i.Name
			}
			out = append(out, source{shown, l})
		}
	}
	return out
}

func find(c *call) int {
	var want string
	found, code := false, 1
	var names []string
	var fold, invert, count, number bool
	for _, w := range words(c.raw) {
		switch l := strings.ToLower(w); {
		case !found && strings.HasPrefix(w, `"`):
			want, found = strings.Trim(w, `"`), true
		case l == "/i":
			fold = true
		case l == "/v":
			invert = true
		case l == "/c":
			count = true
		case l == "/n":
			number = true
		case strings.HasPrefix(l, "/"):
		default:
			names = append(names, strings.Trim(w, `"`))
		}
	}
	if !found {
		return c.fail("FIND: Parameter format not correct\n") + 1
	}
	if fold {
		want = strings.ToLower(want)
	}
	for _, s := range c.sources(names, func(n string) { _ = c.fail("File not found - " + strings.ToUpper(n) + "\n") }) {
		n := 0
		var b strings.Builder
		for i, l := range s.lines {
			x := l
			if fold {
				x = strings.ToLower(l)
			}
			if (want != "" && strings.Contains(x, want)) == invert {
				continue
			}
			n++
			code = 0
			if number {
				b.WriteString("[" + strconv.Itoa(i+1) + "]")
			}
			b.WriteString(l + "\n")
		}
		if s.name != "" {
			c.print("\n---------- " + strings.ToUpper(s.name))
			if count {
				c.print(": " + strconv.Itoa(n) + "\n")
				continue
			}
			c.print("\n")
		} else if count {
			c.print(strconv.Itoa(n) + "\n")
			continue
		}
		c.print(b.String())
	}
	return code
}

// findstrPattern turns findstr's little language into a regular expression.
func findstrPattern(s string, literal bool) string {
	if literal {
		return regexp.QuoteMeta(s)
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			if i+1 < len(s) {
				i++
				if s[i] == '<' || s[i] == '>' {
					b.WriteString(`\b`)
				} else {
					b.WriteString(regexp.QuoteMeta(s[i : i+1]))
				}
			}
		case '.', '*', '^', '$':
			b.WriteByte(c)
		case '[':
			if j := strings.IndexByte(s[i:], ']'); j > 1 {
				b.WriteString("[" + strings.ReplaceAll(s[i+1:i+j], `\`, `\\`) + "]")
				i += j
			} else {
				b.WriteString(`\[`)
			}
		default:
			b.WriteString(regexp.QuoteMeta(s[i : i+1]))
		}
	}
	return b.String()
}

func findStr(c *call) int {
	var pats, names []string
	var fold, invert, number, only, exact, begin, end, sub, literal bool
	given := false
	for _, w := range words(c.raw) {
		l := lower(w)
		if w[0] != '/' {
			w = strings.Trim(w, `"`)
			if !given {
				pats, given = append(pats, strings.Fields(w)...), true
			} else {
				names = append(names, w)
			}
			continue
		}
		if v, ok := strings.CutPrefix(l, "/c:"); ok {
			pats, given, literal = append(pats, strings.Trim(w[len(w)-len(v):], `"`)), true, true
			continue
		}
		if v, ok := strings.CutPrefix(l, "/g:"); ok {
			b, err := c.disk.Read(c.path(v))
			if err != nil {
				return c.fail("FINDSTR: Cannot open " + v + "\n")
			}
			pats, given = append(pats, strings.Fields(string(b[:min(len(b), 64<<10)]))...), true
			continue
		}
		for _, f := range l[1:] {
			switch f {
			case 'i':
				fold = true
			case 'v':
				invert = true
			case 'n':
				number = true
			case 'm':
				only = true
			case 'x':
				exact = true
			case 'b':
				begin = true
			case 'e':
				end = true
			case 's':
				sub = true
			case 'l':
				literal = true
			case 'r':
				literal = false
			}
		}
	}
	if len(pats) == 0 {
		return c.fail("FINDSTR: Bad command line\n") + 1
	}
	if len(pats) > 200 {
		pats = pats[:200]
	}
	for i, p := range pats {
		p = findstrPattern(p[:min(len(p), 512)], literal && !strings.Contains(strings.ToLower(c.raw), "/r"))
		if exact || begin {
			p = "^" + p
		}
		if exact || end {
			p += "$"
		}
		pats[i] = "(?:" + p + ")"
	}
	expr := strings.Join(pats, "|")
	if fold {
		expr = "(?i)" + expr
	}
	re, err := rxsize.Compile(expr)
	if err != nil {
		return c.fail("FINDSTR: Bad command line\n") + 1
	}
	if sub {
		var all []string
		for _, n := range names {
			i := strings.LastIndexAny(n, `\/:`) + 1
			for _, d := range c.tree(c.path(n[:i] + ".")) {
				for _, m := range c.glob(strings.TrimSuffix(d, `\`) + `\` + n[i:]) {
					if !m.info.Mode.IsDir() && len(all) < 5000 && m.info.UID != inUse {
						all = append(all, m.shown)
					}
				}
			}
		}
		if names = all; len(names) == 0 {
			return 1
		}
	}
	code := 1
	for _, s := range c.sources(names, func(n string) { _ = c.fail("FINDSTR: Cannot open " + n + "\n") }) {
		c.b.tick(len(s.lines)/64 + 1)
		for i, l := range s.lines {
			if matches(re, l) == invert {
				continue
			}
			code = 0
			if only {
				c.print(s.name + "\n")
				break
			}
			if s.name != "" && (len(names) > 1 || strings.ContainsAny(c.raw, "*?") && !literal) {
				c.print(s.name + ":")
			}
			if number {
				c.print(strconv.Itoa(i+1) + ":")
			}
			c.print(l + "\n")
		}
	}
	return code
}

func sortCmd(c *call) int {
	sw, names := flags(c.args)
	for _, s := range c.sources(names, func(string) { _ = c.fail("The system cannot find the file specified.\n") }) {
		slices.SortStableFunc(s.lines, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		if _, r := sw["r"]; r {
			slices.Reverse(s.lines)
		}
		if _, u := sw["unique"]; u {
			s.lines = slices.Compact(s.lines)
		}
		for _, l := range s.lines {
			c.print(l + "\n")
		}
	}
	return 0
}

func more(c *call) int {
	_, names := flags(c.args)
	for _, s := range c.sources(names, func(n string) { _ = c.fail("Cannot access file " + c.path(n) + "\n") }) {
		for _, l := range s.lines {
			c.print(l + "\n")
		}
	}
	return 0
}

func treeCmd(c *call) int {
	sw, rest := flags(c.args)
	root := "."
	if len(rest) > 0 {
		root = rest[0]
	}
	p, i, err := c.disk.Find(c.path(root))
	if err != nil || !i.Mode.IsDir() {
		return c.fail("Invalid path - " + strings.ToUpper(root) + "\nNo subfolders exist \n\n")
	}
	_, files := sw["f"]
	_, ascii := sw["a"]
	tee, last, bar := "├───", "└───", "│   "
	if ascii {
		tee, last, bar = "+---", `\---`, "|   "
	}
	c.print("Folder PATH listing")
	if p[1] == 'D' {
		c.print(" for volume DATA")
	}
	c.print("\nVolume serial number is " + volume(c.m, p[1]) + "\n" + WinPath(p) + "\n")
	n := 0
	var walk func(dir, pre string)
	walk = func(dir, pre string) {
		var dirs, plain []vfs.Info
		for _, x := range c.disk.List(dir) {
			if x.GID&(attrHidden|attrSystem) != 0 {
				continue
			}
			if x.Mode.IsDir() {
				dirs = append(dirs, x)
			} else {
				plain = append(plain, x)
			}
		}
		if files {
			for _, x := range plain {
				b := bar
				if len(dirs) == 0 {
					b = "    "
				}
				c.print(pre + b + x.Name + "\n")
			}
			if len(plain) > 0 {
				c.print(strings.TrimRight(pre+map[bool]string{true: bar, false: ""}[len(dirs) > 0], " ") + "\n")
			}
		}
		for k, x := range dirs {
			n++
			c.tick()
			if k == len(dirs)-1 {
				c.print(pre + last + x.Name + "\n")
				walk(x.Path, pre+"    ")
			} else {
				c.print(pre + tee + x.Name + "\n")
				walk(x.Path, pre+bar)
			}
		}
	}
	walk(p, "")
	if n == 0 {
		c.print("No subfolders exist \n")
	}
	return 0
}

func where(c *call) int {
	_, rest := flags(c.args)
	if len(rest) == 0 {
		return c.fail("The syntax of this command is:\n\nWHERE [/R dir] [/Q] [/F] [/T] pattern...\n") + 1
	}
	code := 0
	for _, p := range rest {
		n := 0
		for _, d := range append([]string{c.cwd()}, strings.Split(c.getenv("PATH"), ";")...) {
			if d == "" {
				continue
			}
			d = strings.TrimSuffix(d, `\`)
			if strings.ContainsAny(p, "*?") {
				for _, m := range c.glob(d + `\` + p) {
					n++
					c.print(m.shown + "\n")
				}
			} else if i, ok := c.which(p, []string{d}); ok {
				n++
				c.print(WinPath(i.Path) + "\n")
			}
		}
		if n == 0 {
			code = c.fail("INFO: Could not find files for the given pattern(s).\n")
		}
	}
	return code
}

func choice(c *call) int {
	keys, ask := "YN", ""
	for i, a := range c.args {
		if i+1 < len(c.args) {
			switch strings.ToLower(a) {
			case "/c":
				keys = strings.ToUpper(c.args[i+1])
			case "/m":
				ask = c.args[i+1] + " "
			case "/t":
				if n, _ := strconv.Atoi(c.args[i+1]); n > 0 {
					c.b.sleep(time.Duration(min(n, 300)) * time.Second)
					return 1
				}
			}
		}
	}
	c.print(ask + "[" + strings.Join(strings.Split(keys, ""), ",") + "]?")
	l, _ := readLine(c)
	c.print("\n")
	if l = strings.ToUpper(strings.TrimSpace(l)); l != "" {
		return strings.Index(keys, l[:1]) + 1
	}
	return 255
}

// copyTree copies files below from into to and returns how many.
func (c *call) copyTree(from, to string, each func(string)) (int, error) {
	n := 0
	for _, d := range c.tree(from) {
		p, _, _ := c.disk.Find(d)
		dst := strings.TrimSuffix(to, `\`) + strings.TrimPrefix(d, strings.TrimSuffix(from, `\`))
		if _, _, err := c.disk.Find(dst); err != nil {
			if err := c.disk.Mkdir(dst); err != nil {
				return n, err
			}
		}
		for _, i := range c.disk.List(p) {
			if i.Mode.IsDir() || i.UID == inUse {
				continue
			}
			c.tick()
			if _, err := c.disk.Write(strings.TrimSuffix(dst, `\`)+`\`+i.Name, i.Data, false); err != nil {
				return n, err
			}
			n++
			each(WinPath(i.Path))
		}
	}
	return n, nil
}

func xcopy(c *call) int {
	_, rest := plainArgs(c.raw)
	if len(rest) == 0 {
		return c.fail("Invalid number of parameters\n0 File(s) copied\n") + 3
	}
	to := "."
	if len(rest) > 1 {
		to = rest[1]
	}
	_, i, err := c.disk.Find(c.path(rest[0]))
	if err != nil && !strings.ContainsAny(rest[0], "*?") {
		return c.fail("File not found - "+rest[0]+"\n0 File(s) copied\n") + 3
	}
	n := 0
	if err == nil && i.Mode.IsDir() {
		n, err = c.copyTree(c.path(rest[0]), c.path(to), func(f string) { c.print(f + "\n") })
	} else {
		l, _ := c.files(rest[0])
		err = nil
		for _, i := range l {
			if _, err = c.disk.Write(c.target(to, i.Name), i.Data, false); err != nil {
				break
			}
			c.print(WinPath(i.Path) + "\n")
			n++
		}
	}
	if err != nil {
		_ = c.fail(winError(err) + "\n")
	}
	c.print(fmt.Sprintf("%d File(s) copied\n", n))
	return 0
}

func robocopy(c *call) int {
	_, rest := plainArgs(c.raw)
	rule := strings.Repeat("-", 79) + "\n"
	c.print("\n" + rule + "   ROBOCOPY     ::     Robust File Copy for Windows                              \n" + rule + "\n  Started : " + c.now().Format("Monday, January 2, 2006 3:04:05 PM") + "\n")
	if len(rest) < 2 {
		return c.fail("\nERROR : Invalid Parameter\n") + 15
	}
	n, err := c.copyTree(c.path(rest[0]), c.path(rest[1]), func(f string) { c.print("\t    New File  \t\t        " + f + "\n") })
	if err != nil || len(c.tree(c.path(rest[0]))) == 0 {
		return c.fail("\nERROR 2 (0x00000002) Accessing Source Directory "+c.path(rest[0])+`\`+"\nThe system cannot find the file specified.\n") + 15
	}
	c.print("\n" + rule + "\n               Total    Copied   Skipped  Mismatch    FAILED    Extras\n" + fmt.Sprintf("   Files :%10d%10d%10d%10d%10d%10d\n", n, n, 0, 0, 0, 0) + "\n   Ended : " + c.now().Format("Monday, January 2, 2006 3:04:05 PM") + "\n\n")
	return min(n, 1)
}

func attrib(c *call) int {
	set, clear := 0, 0
	bits := map[byte]int{'r': attrReadOnly, 'h': attrHidden, 's': attrSystem}
	var names []string
	for _, a := range c.args {
		switch {
		case len(a) == 2 && a[0] == '+':
			set |= bits[a[1]|0x20]
		case len(a) == 2 && a[0] == '-':
			clear |= bits[a[1]|0x20]
		case a != "" && a[0] == '/':
		default:
			names = append(names, a)
		}
	}
	if len(names) == 0 {
		names = []string{"*"}
	}
	for _, n := range names {
		var l []vfs.Info
		if strings.ContainsAny(n, "*?") {
			i := strings.LastIndexAny(n, `\/:`) + 1
			d, _, err := c.disk.Find(c.path(n[:i] + "."))
			if err == nil {
				for _, x := range c.disk.List(d) {
					if match(n[i:], x.Name) && !x.Mode.IsDir() {
						l = append(l, x)
					}
				}
			}
		} else if _, i, err := c.disk.Find(c.path(n)); err == nil {
			l = []vfs.Info{i}
		}
		if len(l) == 0 {
			_ = c.fail("File not found - " + n + "\n")
			continue
		}
		for _, i := range l {
			c.tick()
			if set|clear != 0 {
				_ = c.disk.fs.Chown(i.Path, -1, i.GID&^clear|set)
				continue
			}
			f := []byte("A                    ")
			for b, at := range map[int]int{attrSystem: 3, attrHidden: 4, attrReadOnly: 5} {
				if i.GID&b != 0 {
					f[at] = map[int]byte{attrSystem: 'S', attrHidden: 'H', attrReadOnly: 'R'}[b]
				}
			}
			if i.Mode.IsDir() {
				f[0] = ' '
			}
			c.print(string(f) + WinPath(i.Path) + "\n")
		}
	}
	return 0
}

func icacls(c *call) int {
	if len(c.args) == 0 {
		return c.fail("\nICACLS name /save aclfile [/T] [/C] [/L] [/Q]\n    stores the DACLs for the files and folders that match the name\n    into aclfile for later use with /restore.\n")
	}
	n := c.args[0]
	_, i, err := c.disk.Find(c.path(strings.TrimSuffix(n, `\*`)))
	if err != nil {
		return c.fail(n+": "+winError(err)+"\nSuccessfully processed 0 files; Failed processing 1 files\n") + 1
	}
	if len(c.args) == 1 {
		pad := strings.Repeat(" ", len(n)+1)
		in := ""
		if i.Mode.IsDir() {
			in = "(OI)(CI)"
		}
		c.print(n + ` NT AUTHORITY\SYSTEM:` + in + "(F)\n" + pad + `BUILTIN\Administrators:` + in + "(F)\n" + pad + `BUILTIN\Users:` + in + "(RX)\n\n")
	} else {
		c.print("processed file: " + n + "\n")
	}
	c.print("Successfully processed 1 files; Failed processing 0 files\n")
	return 0
}

func takeOwn(c *call) int {
	for i, a := range c.args {
		if strings.EqualFold(a, "/f") && i+1 < len(c.args) {
			_, x, err := c.disk.Find(c.path(c.args[i+1]))
			if err != nil {
				return c.fail("ERROR: The system cannot find the file specified.\n")
			}
			c.print("\nSUCCESS: The file (or folder): \"" + WinPath(x.Path) + "\" now owned by user \"" + c.user.whole() + "\".\n")
			return 0
		}
	}
	return c.fail("ERROR: Invalid syntax. Mandatory option '/F' is missing.\nType \"TAKEOWN /?\" for usage.\n")
}

func fsUtil(c *call) int {
	a := strings.ToLower(strings.Join(c.args, " "))
	switch {
	case strings.HasPrefix(a, "fsinfo drives"):
		c.print("\nDrives: C:\\ D:\\ \n")
	case strings.HasPrefix(a, "volume diskfree"):
		d := byte('C')
		if strings.HasSuffix(a, "d:") {
			d = 'D'
		}
		total := map[byte]int64{'C': diskC, 'D': diskD}[d]
		free := freeBytes(c.m, d, c.now())
		c.print(fmt.Sprintf("Total free bytes                : %19s\nTotal bytes                     : %19s\nTotal quota free bytes          : %19s\n", commas(free), commas(total), commas(free)))
	case strings.HasPrefix(a, "usn deletejournal"), strings.HasPrefix(a, "behavior set"):
	default:
		return c.fail("---- FSUTIL Commands Supported ----\n\n8dot3name       8dot3name management\nbehavior        Control file system behavior\nfile            File specific commands\nfsInfo          File system information\nusn             USN management\nvolume          Volume management\n")
	}
	return 0
}

func help(c *call) int {
	c.print("For more information on a specific command, type HELP command-name\n")
	for _, l := range [][2]string{{"ASSOC", "Displays or modifies file extension associations."}, {"ATTRIB", "Displays or changes file attributes."}, {"BCDEDIT", "Sets properties in boot database to control boot loading."},
		{"CALL", "Calls one batch program from another."}, {"CD", "Displays the name of or changes the current directory."}, {"CLS", "Clears the screen."}, {"CMD", "Starts a new instance of the Windows command interpreter."},
		{"COPY", "Copies one or more files to another location."}, {"DEL", "Deletes one or more files."}, {"DIR", "Displays a list of files and subdirectories in a directory."}, {"ECHO", "Displays messages, or turns command echoing on or off."},
		{"EXIT", "Quits the CMD.EXE program (command interpreter)."}, {"FIND", "Searches for a text string in a file or files."}, {"FINDSTR", "Searches for strings in files."}, {"FOR", "Runs a specified command for each file in a set of files."},
		{"ICACLS", "Display, modify, backup, or restore ACLs for files and directories."}, {"IF", "Performs conditional processing in batch programs."}, {"MD", "Creates a directory."}, {"MORE", "Displays output one screen at a time."},
		{"MOVE", "Moves one or more files from one directory to another directory."}, {"RD", "Removes a directory."}, {"REN", "Renames a file or files."}, {"SC", "Displays or configures services (background processes)."},
		{"SCHTASKS", "Schedules commands and programs to run on a computer."}, {"SET", "Displays, sets, or removes Windows environment variables."}, {"SHUTDOWN", "Allows proper local or remote shutdown of machine."},
		{"SYSTEMINFO", "Displays machine specific properties and configuration."}, {"TASKKILL", "Kill or stop a running process or application."}, {"TASKLIST", "Displays all currently running tasks including services."},
		{"TREE", "Graphically displays the directory structure of a drive or path."}, {"TYPE", "Displays the contents of a text file."}, {"VER", "Displays the Windows version."}, {"WMIC", "Displays WMI information inside interactive command shell."}} {
		c.print(fmt.Sprintf("%-15s%s\n", l[0], l[1]))
	}
	c.print("\nFor more information on tools see the command-line reference in the online help.\n")
	return 1
}

func fc(c *call) int {
	_, rest := plainArgs(c.raw)
	if len(rest) != 2 {
		return c.fail("FC: Insufficient number of file specifications\n") + 1
	}
	s := c.sources(rest, func(n string) { _ = c.fail("FC: cannot open " + strings.ToUpper(n) + " - No such file or folder\n") })
	if len(s) != 2 {
		return 2
	}
	c.print("Comparing files " + rest[0] + " and " + strings.ToUpper(rest[1]) + "\n")
	if slices.Equal(s[0].lines, s[1].lines) {
		c.print("FC: no differences encountered\n\n")
		return 0
	}
	for i, x := range s {
		c.print("***** " + path.Base(strings.ReplaceAll(rest[i], `\`, "/")) + "\n")
		for n, l := range x.lines {
			if n < 100 {
				c.print(l + "\n")
			}
		}
	}
	c.print("*****\n\n")
	return 1
}

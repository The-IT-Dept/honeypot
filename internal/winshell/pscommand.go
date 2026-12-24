package winshell

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// cmdlet is one of PowerShell's commands. Its parameters are written as "Path,Filter Include Recurse!": those before the
// first space may be given by position, in that order, and ! marks a switch.
type cmdlet struct {
	name   string // as PowerShell spells it
	params string
	run    func(r *psRun, c *psCall)
}

// psCall is a cmdlet being run.
type psCall struct {
	*cmdlet
	stream
	set  map[string]any // by lower-case name
	rest []any          // arguments no parameter took
	emit func(any)
	node *psCmd
	code *psBlock // the first script block given by position
}

var cmdlets = map[string]*cmdlet{}

func addCmdlets(l ...cmdlet) {
	for i := range l {
		cmdlets[strings.ToLower(l[i].name)] = &l[i]
	}
}

var psAliases = map[string]string{
	"ls": "Get-ChildItem", "dir": "Get-ChildItem", "gci": "Get-ChildItem", "cat": "Get-Content", "type": "Get-Content", "gc": "Get-Content", "cd": "Set-Location", "sl": "Set-Location", "chdir": "Set-Location",
	"pwd": "Get-Location", "gl": "Get-Location", "echo": "Write-Output", "write": "Write-Output", "cp": "Copy-Item", "copy": "Copy-Item", "cpi": "Copy-Item", "mv": "Move-Item", "move": "Move-Item", "mi": "Move-Item",
	"rm": "Remove-Item", "del": "Remove-Item", "erase": "Remove-Item", "rd": "Remove-Item", "ri": "Remove-Item", "rmdir": "Remove-Item", "ren": "Rename-Item", "rni": "Rename-Item", "md": "mkdir", "ni": "New-Item",
	"ps": "Get-Process", "gps": "Get-Process", "kill": "Stop-Process", "spps": "Stop-Process", "start": "Start-Process", "saps": "Start-Process", "gsv": "Get-Service", "sasv": "Start-Service", "spsv": "Stop-Service",
	"iwr": "Invoke-WebRequest", "wget": "Invoke-WebRequest", "curl": "Invoke-WebRequest", "irm": "Invoke-RestMethod", "iex": "Invoke-Expression", "icm": "Invoke-Command", "select": "Select-Object", "where": "Where-Object",
	"?": "Where-Object", "%": "ForEach-Object", "foreach": "ForEach-Object", "sort": "Sort-Object", "measure": "Measure-Object", "group": "Group-Object", "gm": "Get-Member", "fl": "Format-List", "ft": "Format-Table",
	"fw": "Format-Table", "gwmi": "Get-WmiObject", "gcim": "Get-CimInstance", "gip": "Get-NetIPConfiguration", "tnc": "Test-NetConnection", "sleep": "Start-Sleep", "cls": "Clear-Host", "clear": "Clear-Host", "h": "Get-History",
	"history": "Get-History", "man": "Get-Help", "help": "Get-Help", "gcm": "Get-Command", "gal": "Get-Alias", "sls": "Select-String", "tee": "Tee-Object", "sc": "Set-Content", "ac": "Add-Content", "clc": "Clear-Content",
	"gp": "Get-ItemProperty", "sp": "Set-ItemProperty", "gi": "Get-Item", "set": "Set-Variable", "sv": "Set-Variable", "gv": "Get-Variable", "gu": "Get-Unique", "iwmi": "Invoke-WmiMethod", "icim": "Invoke-CimMethod",
	"oh": "Out-Host", "ogv": "Out-Null", "gin": "Get-ComputerInfo", "pushd": "Push-Location", "popd": "Pop-Location",
}

const commonParams = " ErrorAction ErrorVariable WarningAction WarningVariable OutVariable OutBuffer InformationAction PipelineVariable Verbose! Debug! WhatIf! Confirm!"

// str returns a parameter as text.
func (c *psCall) str(r *psRun, k string) string { return r.str(c.set[strings.ToLower(k)]) }
func (c *psCall) has(k string) bool             { v, ok := c.set[strings.ToLower(k)]; return ok && v != false }

// silent reports whether errors are not to be shown.
func (c *psCall) silent(r *psRun) bool {
	a := c.str(r, "ErrorAction")
	if a == "" {
		a = r.str(r.getVar("erroractionpreference"))
	}
	a = strings.ToLower(a)
	return a == "silentlycontinue" || a == "ignore" || a == "0"
}

// errorf reports an error that does not end the statement, unless -ErrorAction Stop makes it.
func (c *psCall) errorf(r *psRun, id, category, format string, a ...any) {
	e := psError{who: c.name, msg: fmt.Sprintf(format, a...), id: id + ",Microsoft.PowerShell.Commands." + strings.ReplaceAll(c.name, "-", "") + "Command", category: strings.Replace(category, "[]", "["+c.name+"]", 1), at: c.node.at, end: c.node.end}
	action := strings.ToLower(c.str(r, "ErrorAction"))
	if action == "stop" || action == "" && strings.EqualFold(r.str(r.getVar("erroractionpreference")), "stop") {
		r.throw(e)
	}
	r.ps.ok = false
	r.last = &e
	if !c.silent(r) {
		r.show(&e)
	}
}

// command runs one command of a pipeline.
func (r *psRun) command(n *psCmd, in stream, emit func(any), direct bool) {
	defer r.enter()()
	o := r.stdio
	defer func() { r.stdio = o }()
	null, toFile, add := false, "", false
	for _, x := range n.redirect {
		switch x.file {
		case nil: // 2>&1
			if strings.HasPrefix(x.op, "2>&1") && !direct {
				r.err = objects{emit}
			}
		default:
			f := r.str(r.eval(x.file))
			dead := f == "" || strings.EqualFold(f, "nul") || strings.EqualFold(f, "null")
			switch x.op[0] {
			case '2':
				r.err = charge{r.Shell, discard{}}
			case '*':
				r.err, r.out, null = charge{r.Shell, discard{}}, charge{r.Shell, discard{}}, dead
			case '>', '1':
				null = dead
			}
			if !dead && x.op[0] != '2' {
				toFile, add = f, strings.Contains(x.op, ">>")
			}
		}
	}
	if null || toFile != "" {
		var got []any
		r.commandOut(n, in, func(v any) { got = r.keep(got, v) }, false)
		if toFile != "" {
			t := r.render(got)
			f, err := r.disk.Write(r.path(toFile), append([]byte("\xff\xfe")[:map[bool]int{true: 0, false: 2}[add || r.ps.core]], psEncode(t, r.ps.core)...), add)
			if err != nil {
				r.throw(psError{who: "out-file", msg: "Could not find a part of the path '" + r.path(toFile) + "'.", category: "OpenError: (:) [Out-File], DirectoryNotFoundException", id: "FileOpenFailure,Microsoft.PowerShell.Commands.OutFileCommand"})
			}
			r.wroteFile(f, "powershell")
		}
		return
	}
	r.commandOut(n, in, emit, direct)
}

func psEncode(s string, core bool) []byte {
	if core {
		return []byte(s)
	}
	return encodeUTF16(s)
}

// objects makes a writer's lines into objects of the pipeline.
type objects struct{ emit func(any) }

func (o objects) Write(p []byte) (int, error) {
	for _, l := range textLines(string(p)) {
		o.emit(l)
	}
	return len(p), nil
}

func (r *psRun) commandOut(n *psCmd, in stream, emit func(any), direct bool) {
	what := r.eval(n.name)
	if b, ok := what.(*psBlock); ok {
		args, named := r.arguments(n)
		for _, v := range list(r.call(b, args, nil, named)) {
			emit(v)
		}
		return
	}
	name := r.str(what)
	low := strings.ToLower(strings.TrimSpace(name))
	if b := r.ps.funcs[low]; b != nil {
		args, named := r.arguments(n)
		old := r.getVar("input")
		r.setVar("input", in.in)
		for _, v := range list(r.call(b, args, nil, named)) {
			emit(v)
		}
		r.setVar("input", old)
		return
	}
	if r.ps.core && (low == "wget" || low == "curl" || low == "sc") {
		r.native(name, n, in, emit, direct)
		return
	}
	full := low
	if a := psAliases[low]; a != "" {
		full = strings.ToLower(a)
	}
	full = full[strings.LastIndexByte(full, '\\')+1:] // Microsoft.PowerShell.Utility\Invoke-Expression
	if c := cmdlets[full]; c != nil {
		r.bind(c, n, in, emit)
		return
	}
	r.native(name, n, in, emit, direct)
}

// arguments are what a function or script block is called with.
func (r *psRun) arguments(n *psCmd) (args []any, named map[string]any) {
	named = map[string]any{}
	for i := 0; i < len(n.args); i++ {
		a := n.args[i]
		switch {
		case a.param != "" && a.val != nil:
			named[strings.ToLower(a.param)] = r.eval(a.val)
		case a.param != "":
			if i+1 < len(n.args) && n.args[i+1].param == "" {
				i++
				named[strings.ToLower(a.param)] = r.eval(n.args[i].val)
			} else {
				named[strings.ToLower(a.param)] = true
			}
		default:
			args = append(args, r.eval(a.val))
		}
	}
	return args, named
}

// call runs a script block with arguments, and with item as $_ when it is not nil.
func (r *psRun) call(b *psBlock, args []any, item any, named map[string]any) any {
	defer r.enter()()
	if item != nil {
		old := r.getVar("_")
		r.setVar("_", item)
		defer r.setVar("_", old)
	}
	if args != nil || named != nil {
		scope := map[string]any{}
		rest := args
		for _, p := range b.params {
			switch v, ok := named[p.name]; {
			case ok:
				scope[p.name] = v
			case len(rest) > 0:
				scope[p.name], rest = rest[0], rest[1:]
			case p.def != nil:
				scope[p.name] = r.eval(p.def)
			default:
				scope[p.name] = nil
			}
		}
		if rest == nil {
			rest = []any{}
		}
		scope["args"] = rest
		r.local = append(r.local, scope)
		defer func() { r.local = r.local[:len(r.local)-1] }()
	}
	var out []any
	r.exec(b.body, func(v any) { out = r.keep(out, v) })
	if r.flow == flowReturn {
		r.flow = flowNone
	}
	return collapse(out)
}

// bind matches a command's arguments to a cmdlet's parameters and runs it.
func (r *psRun) bind(c *cmdlet, n *psCmd, in stream, emit func(any)) {
	head, more, _ := strings.Cut(c.params, " ")
	var pos []string
	if head != "" {
		pos = strings.Split(head, ",")
	}
	all := append(append([]string(nil), pos...), strings.Fields(more+commonParams)...)
	call := &psCall{cmdlet: c, stream: in, set: map[string]any{}, emit: emit, node: n}
	lookup := func(k string) (string, bool) {
		if short := map[string]string{"ea": "ErrorAction", "wa": "WarningAction", "ev": "ErrorVariable", "ov": "OutVariable", "usebasicparsing": "UseBasicParsing", "cn": "ComputerName", "psath": "Path", "literalpath": "Path"}[k]; short != "" {
			k = strings.ToLower(short)
		}
		for _, p := range all {
			if strings.EqualFold(strings.TrimSuffix(p, "!"), k) {
				return strings.ToLower(strings.TrimSuffix(p, "!")), strings.HasSuffix(p, "!")
			}
		}
		for _, p := range all {
			if len(p) > len(k) && strings.EqualFold(p[:len(k)], k) {
				return strings.ToLower(strings.TrimSuffix(p, "!")), strings.HasSuffix(p, "!")
			}
		}
		return "", false
	}
	var loose []any
	for i := 0; i < len(n.args); i++ {
		a := n.args[i]
		if a.param == "" {
			v := r.eval(a.val)
			if s, ok := a.val.(*psVar); ok && strings.HasPrefix(a.raw, "@") { // @splat
				if h, ok := r.getVar(s.name).(*hashT); ok {
					for _, k := range h.keys {
						if p, _ := lookup(strings.ToLower(k)); p != "" {
							call.set[p] = h.m[strings.ToLower(k)]
						}
					}
				}
				continue
			}
			loose = append(loose, v)
			continue
		}
		p, sw := lookup(strings.ToLower(a.param))
		if p == "" {
			r.throw(psError{who: c.name, msg: "A parameter cannot be found that matches parameter name '" + a.param + "'.", category: "InvalidArgument: (:) [" + c.name + "], ParameterBindingException",
				id: "NamedParameterNotFound,Microsoft.PowerShell.Commands." + strings.ReplaceAll(c.name, "-", "") + "Command", at: n.at, end: n.end})
		}
		switch {
		case a.val != nil:
			call.set[p] = r.eval(a.val)
		case sw:
			call.set[p] = true
		case i+1 < len(n.args) && n.args[i+1].param == "":
			i++
			call.set[p] = r.eval(n.args[i].val)
		default:
			r.throw(psError{who: c.name, msg: "Missing an argument for parameter '" + a.param + "'. Specify a parameter of type 'System.String' and try again.", category: "InvalidArgument: (:) [" + c.name + "], ParameterBindingException",
				id: "MissingArgument,Microsoft.PowerShell.Commands." + strings.ReplaceAll(c.name, "-", "") + "Command", at: n.at, end: n.end})
		}
	}
	for _, k := range []string{"scriptblock", "filterscript", "expression"} {
		if b, ok := call.set[k].(*psBlock); ok {
			call.code = b
		}
	}
	for _, v := range loose {
		if b, ok := v.(*psBlock); ok && call.code == nil {
			call.code = b
		}
		put := false
		for _, p := range pos {
			if _, had := call.set[strings.ToLower(p)]; !had {
				call.set[strings.ToLower(p)], put = v, true
				break
			}
		}
		if !put {
			call.rest = append(call.rest, v)
		}
	}
	c.run(r, call)
}

// native runs a program, a script file or something of cmd.exe's by name.
func (r *psRun) native(name string, n *psCmd, in stream, emit func(any), direct bool) {
	var raw strings.Builder
	for _, a := range n.args {
		raw.WriteByte(' ')
		if a.param != "" {
			raw.WriteString(a.raw)
			continue
		}
		vals := []any{r.eval(a.val)}
		if l, ok := vals[0].([]any); ok {
			if _, comma := a.val.(*psArray); comma { // a,b goes to a program as it was typed
				raw.WriteString(r.join(l, ","))
				continue
			}
			vals = l
		}
		for i, v := range vals {
			if i > 0 {
				raw.WriteByte(' ')
			}
			s := r.str(v)
			if strings.ContainsAny(s, " \t") && !strings.HasPrefix(s, `"`) || s == "" {
				s = `"` + s + `"`
			}
			raw.WriteString(s)
		}
		if raw.Len() > maxText {
			panic(halt{errKilled})
		}
	}
	low := strings.ToLower(name)
	if internal[low] != nil && programs[low] == nil || low == "" {
		r.unknown(name, n)
	}
	o := r.stdio
	if in.piped {
		o.in = strings.NewReader(r.join(in.in, "\r\n") + "\r\n")
	}
	var b wrapped
	if !direct {
		o.out = &b
	}
	ext := low[strings.LastIndexByte(low, '.')+1:]
	if ext == "ps1" {
		i, ok := r.which(name, []string{""})
		if !ok {
			r.unknown(name, n)
		}
		src := decodeText(i.Data[:min(len(i.Data), maxText)])
		r.scriptEvent(src, "file", WinPath(i.Path))
		blk := r.compile(src)
		args, named := r.arguments(n)
		for _, v := range list(r.call(blk, args, nil, named)) {
			emit(v)
		}
		return
	}
	c := &call{frame: r.frame, stdio: o, name: name, raw: raw.String(), args: argv(raw.String())}
	ps := r.ps
	code, ok := c.start()
	r.ps = ps
	if !ok {
		r.unknown(name, n)
	}
	r.code = code
	r.ps.ok = code == 0
	if !direct {
		for _, l := range textLines(text(b.Bytes())) {
			emit(l)
		}
	}
}

func (r *psRun) unknown(name string, n *psCmd) {
	kind := "script file, or operable program"
	if r.ps.core {
		kind = "script file, or executable program"
	}
	the := "the name"
	if r.ps.core {
		the = "a name"
	}
	r.throw(psError{who: name, msg: "The term '" + name + "' is not recognized as " + the + " of a cmdlet, function, " + kind + ". Check the spelling of the name, or if a path was included, verify that the path is correct and try again.",
		category: "ObjectNotFound: (" + name + ":String) [], CommandNotFoundException", id: "CommandNotFoundException", at: n.at, end: n.at + max(len(name), 1)})
}

// show writes an error the way the version at hand does.
func (r *psRun) show(e *psError) {
	r.last = e
	r.b.odd = true
	if r.err == r.errs && r.sink != nil && r.sink.Fault != nil {
		r.sink.Fault(Fault{Message: e.msg, Who: e.who, Category: e.category, ID: e.id})
		return
	}
	red, off := "", ""
	if r.o.TTY {
		red, off = "\x1b[91m", "\x1b[m"
		if r.ps.core {
			red, off = "\x1b[31;1m", "\x1b[0m"
		}
	}
	line, char, col, src := r.where(e.at)
	var b strings.Builder
	who := e.who
	if who != "" {
		if r.ps.core {
			who += ": "
		} else {
			who += " : "
		}
	}
	if r.ps.core {
		if r.file != "" || who == "" {
			who += "\n" // a script's errors show where they are
			who = strings.TrimSuffix(who, "\n")
		}
		b.WriteString(red + who + e.msg + off + "\n")
	} else {
		for _, l := range wrap(who+e.msg, 120) {
			b.WriteString(red + l + off + "\n")
		}
		at := fmt.Sprintf("At line:%d char:%d", line, char)
		if r.file != "" {
			at = fmt.Sprintf("At %s:%d char:%d", r.file, line, char)
		}
		n := min(max(e.end-e.at, 1), max(len(src)-col, 1), 110)
		category := "    + CategoryInfo          : " + e.category
		if len(category) > 118 { // the console breaks it wherever its edge falls
			category = category[:118] + " \n   " + category[118:]
		}
		for _, l := range []string{at, "+ " + strings.TrimLeft(src, " \t"), "+ " + strings.Repeat(" ", max(0, col-(len(src)-len(strings.TrimLeft(src, " \t"))))) + strings.Repeat("~", n),
			category, "    + FullyQualifiedErrorId : " + e.id, " "} {
			b.WriteString(red + l + off + "\n")
		}
	}
	_, _ = io.WriteString(r.err, crlf(b.String()))
}

// where turns an offset into a line number, a character in it, and that line, cut to what a screen shows; col is where the
// character is in what is left.
func (r *psRun) where(at int) (line, char, col int, src string) {
	at = min(max(at, 0), len(r.src))
	start := strings.LastIndexByte(r.src[:at], '\n') + 1
	end := strings.IndexByte(r.src[at:], '\n')
	if end < 0 {
		end = len(r.src)
	} else {
		end += at
	}
	src = strings.TrimRight(r.src[start:end], "\r")
	col = min(at-start, len(src))
	char = col + 1
	if col > 60 { // a long line is shown from near the fault
		src, col = "... "+src[col-40:], 44
	}
	if len(src) > 116 {
		src = src[:112] + " ..."
	}
	return 1 + strings.Count(r.src[:at], "\n"), char, min(col, len(src)), strings.ToValidUTF8(src, "")
}

// wrap breaks text at blanks to fit a width.
func wrap(s string, width int) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		for len(l) > width && len(out) < 1000 {
			i := strings.LastIndexByte(l[:width], ' ') + 1
			if i <= 0 {
				i = width
			}
			out = append(out, l[:i])
			l = l[i:]
		}
		out = append(out, l)
	}
	return out
}

// display shows objects as PowerShell does when nothing else takes them.
func (r *psRun) display(l []any) {
	if r.sunk() && r.sink.Value != nil {
		for _, v := range l {
			switch v := v.(type) {
			case formatted: // text already
				_, _ = io.WriteString(r.out, crlf(string(v)))
			case nil, opaque:
			default:
				r.sink.Value(r.export(v, 0))
			}
		}
		return
	}
	if len(l) > 0 {
		_, _ = io.WriteString(r.out, crlf(r.render(l)))
	}
}

// view is how a class of object is shown in a table.
type view struct {
	head  string // the two header lines
	row   func(r *psRun, o *object) string
	group func(o *object) string // a line above rows that share it
}

func get(o *object, k string) any { v, _ := o.get(k); return v }

var views map[string]view

func init() {
	views = map[string]view{
		"System.IO.FileInfo": {"Mode                 LastWriteTime         Length Name                                                                 \n----                 -------------         ------ ----                                                                 \n",
			func(r *psRun, o *object) string {
				t, _ := get(o, "LastWriteTime").(time.Time)
				size := r.str(get(o, "Length"))
				return fmt.Sprintf("%-6s        %10s  %8s %14s %-69s\n", r.str(get(o, "Mode")), t.Format("1/2/2006"), t.Format("3:04 PM"), size, r.str(get(o, "Name")))
			}, func(o *object) string { d, _ := get(o, "_dir").(string); return "    Directory: " + d }},
		"System.Diagnostics.Process": {"Handles  NPM(K)    PM(K)      WS(K)     CPU(s)     Id  SI ProcessName                                                  \n-------  ------    -----      -----     ------     --  -- -----------                                                  \n",
			func(r *psRun, o *object) string {
				cpu := ""
				if f := number(get(o, "CPU")); f > 0 {
					cpu = r.formatOne(f, "N2")
				}
				ws := int64(number(get(o, "WorkingSet64"))) / 1024
				return fmt.Sprintf("%7d %7d %8d %10d %10s %6d %3d %-61s\n", int64(number(get(o, "Handles"))), ws/700, ws*3/5, ws, cpu, int64(number(get(o, "Id"))), int64(number(get(o, "SessionId"))), r.str(get(o, "ProcessName")))
			}, nil},
		"System.ServiceProcess.ServiceController": {"Status   Name               DisplayName                           \n------   ----               -----------                           \n",
			func(r *psRun, o *object) string {
				cut := func(s string, n int) string {
					if len(s) > n {
						return s[:n-3] + "..."
					}
					return s
				}
				return fmt.Sprintf("%-8s %-18s %-37s\n", r.str(get(o, "Status")), cut(r.str(get(o, "Name")), 18), cut(r.str(get(o, "DisplayName")), 37))
			}, nil},
	}
	views["System.IO.DirectoryInfo"] = views["System.IO.FileInfo"]
}

// render turns objects into text.
func (r *psRun) render(l []any) string {
	var b strings.Builder
	for i := 0; i < len(l); {
		r.b.tick(1)
		if b.Len() > maxPipe {
			panic(halt{errKilled})
		}
		switch t := l[i].(type) {
		case *object:
			j := i
			if strings.HasSuffix(t.class, "MatchInfo") { // Select-String shows the lines alone
				b.WriteString("\n")
				for ; i < len(l); i++ {
					o, ok := l[i].(*object)
					if !ok || o.class != t.class {
						break
					}
					b.WriteString(r.str(o) + "\n")
				}
				b.WriteString("\n\n")
				continue
			}
			for j < len(l) {
				o, ok := l[j].(*object)
				if !ok || o.class != t.class && (!strings.HasPrefix(o.class, "System.IO.") || !strings.HasPrefix(t.class, "System.IO.")) {
					break
				}
				j++
			}
			b.WriteString(r.table(t.class, l[i:j]))
			i = j
			continue
		case *hashT:
			b.WriteString("\n" + fmt.Sprintf("%-30s %-88s\n%-30s %-88s\n", "Name", "Value", "----", "-----"))
			for _, k := range t.keys {
				fmt.Fprintf(&b, "%-30s %-88s\n", k, r.str(t.m[strings.ToLower(k)]))
			}
			b.WriteString("\n\n")
		case time.Time:
			b.WriteString("\n" + t.Format("Monday, January 2, 2006 3:04:05 PM") + "\n\n\n")
		case []any:
			b.WriteString(r.render(t))
		case []byte:
			for _, x := range t[:min(len(t), 20_000)] {
				fmt.Fprintln(&b, x)
			}
		case nil:
		case formatted:
			b.WriteString(string(t))
		case opaque: // nothing anybody would look at
		default:
			b.WriteString(r.str(t) + "\n")
		}
		i++
	}
	return b.String()
}

// clip cuts text for a column.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// formatted is output that Format-List and its like have made up already.
type formatted string

func (r *psRun) table(class string, l []any) string {
	first, _ := l[0].(*object)
	if v, ok := views[class]; ok && len(first.brief) == 0 {
		var b strings.Builder
		group := ""
		for i, x := range l {
			r.tick()
			o, _ := x.(*object)
			if v.group != nil {
				if g := v.group(o); g != group || i == 0 {
					if group = g; i > 0 {
						b.WriteString("\n")
					}
					b.WriteString("\n\n" + g + "\n\n\n" + v.head)
				}
			} else if i == 0 {
				b.WriteString("\n" + v.head)
			}
			b.WriteString(v.row(r, o))
		}
		return b.String() + "\n\n"
	}
	names := first.brief
	if len(names) == 0 {
		for _, p := range first.props {
			if !strings.HasPrefix(p.name, "_") {
				names = append(names, p.name)
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	if strings.HasPrefix(class, "list:") || len(names) > 4 && !strings.HasPrefix(class, "table:") {
		return r.asList(l, names)
	}
	return r.asTable(l, names)
}

func (r *psRun) cell(v any) string {
	if l, ok := v.([]any); ok {
		var s []string
		for i, x := range l {
			if i == 4 {
				s = append(s, "...")
				break
			}
			s = append(s, r.str(x))
		}
		return "{" + strings.Join(s, ", ") + "}"
	}
	return strings.NewReplacer("\r", "", "\n", " ").Replace(r.str(v))
}

func (r *psRun) asTable(l []any, names []string) string {
	width := make([]int, len(names))
	right := make([]bool, len(names))
	rows := make([][]string, 0, len(l))
	for i, n := range names {
		width[i] = len(n)
	}
	for k, x := range l {
		r.tick()
		row := make([]string, len(names))
		for i, n := range names {
			v := r.property(x, n)
			row[i] = r.cell(v)
			if len(row[i]) > 110 {
				row[i] = clip(row[i], 107) + "..."
			}
			width[i] = max(width[i], len(row[i]))
			switch v.(type) {
			case int64, float64:
				right[i] = right[i] || k == 0
			}
		}
		rows = append(rows, row)
	}
	cols, _ := r.con.size()
	for total, i := 0, 0; i < len(width); i++ { // the last column that fits is cut, and those after it left out
		if total += width[i] + 1; total <= cols || i == 0 {
			continue
		}
		if left := cols - (total - width[i]); left >= max(len(names[i]), 8) {
			for _, row := range rows {
				if len(row[i]) > left {
					row[i] = clip(row[i], left-3) + "..."
				}
			}
			width[i] = left
			i++
		}
		names, width = names[:i], width[:i]
		break
	}
	var b strings.Builder
	line := func(get func(i int) string) {
		for i := range names {
			if i > 0 {
				b.WriteByte(' ')
			}
			if right[i] {
				fmt.Fprintf(&b, "%*s", width[i], get(i))
			} else {
				fmt.Fprintf(&b, "%-*s", width[i], get(i))
			}
		}
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	line(func(i int) string { return names[i] })
	line(func(i int) string { return strings.Repeat("-", len(names[i])) })
	for _, row := range rows {
		line(func(i int) string { return row[i] })
	}
	return b.String() + "\n\n"
}

func (r *psRun) asList(l []any, names []string) string {
	w := 0
	for _, n := range names {
		w = max(w, len(n))
	}
	var b strings.Builder
	b.WriteByte('\n')
	for _, x := range l {
		r.tick()
		b.WriteByte('\n')
		for _, n := range names {
			fmt.Fprintf(&b, "%-*s : %s\n", w, n, r.cell(r.property(x, n)))
		}
		if b.Len() > maxPipe {
			panic(halt{errKilled})
		}
	}
	return b.String() + "\n\n\n"
}

// propNames resolves -Property against the first object, wildcards included. Calculated ones keep their hashtable.
func (r *psRun) propNames(v any, o any) []any {
	var out []any
	for _, x := range list(v) {
		s, ok := x.(string)
		if !ok || !strings.ContainsAny(s, "*?") {
			out = append(out, x)
			continue
		}
		if t, ok := o.(*object); ok {
			for _, p := range t.props {
				if match(s, p.name) && !strings.HasPrefix(p.name, "_") && !slices.ContainsFunc(out, func(y any) bool { return strings.EqualFold(r.str(y), p.name) }) {
					out = append(out, p.name)
				}
			}
		}
	}
	return out
}

// pickProps makes an object of some of another's properties.
func (r *psRun) pickProps(o any, names []any) *object {
	out := &object{class: "PSCustomObject"}
	for _, n := range names {
		if h, ok := n.(*hashT); ok {
			var label string
			var ex any
			for _, k := range h.keys {
				switch l := strings.ToLower(k); l[:1] {
				case "n", "l":
					label = r.str(h.m[l])
				case "e":
					ex = h.m[l]
				}
			}
			if b, ok := ex.(*psBlock); ok {
				out.put(label, r.call(b, nil, o, nil))
			} else {
				out.put(label, r.property(o, r.str(ex)))
			}
			continue
		}
		name := r.str(n)
		if t, ok := o.(*object); ok {
			for _, p := range t.props {
				if strings.EqualFold(p.name, name) {
					name = p.name
				}
			}
		}
		out.put(name, r.property(o, name))
	}
	return out
}

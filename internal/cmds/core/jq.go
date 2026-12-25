package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/jq"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(jqCmd, "jq") }

const jqUsage = `jq - commandline JSON processor [version 1.7]

Usage:	jq [options] <jq filter> [file...]
	jq [options] --args <jq filter> [strings...]
	jq [options] --jsonargs <jq filter> [JSON_TEXTS...]

jq is a tool for processing JSON inputs, applying the given filter to
its JSON text inputs and producing the filter's results as JSON on
standard output.

The simplest filter is ., which copies jq's input to its output
unmodified except for formatting. For more advanced filters see
the jq(1) manpage ("man jq") and/or https://jqlang.github.io/jq/.

Example:

	$ echo '{"foo": 0}' | jq .
	{
	  "foo": 0
	}
`

const jqHelp = jqUsage + `
Command options:
  -n, --null-input          use ` + "`null`" + ` as the single input value;
  -R, --raw-input           read each line as string instead of JSON;
  -s, --slurp               read all inputs into an array and use it as
                            the single input value;
  -c, --compact-output      compact instead of pretty-printed output;
  -r, --raw-output          output strings without escapes and quotes;
      --raw-output0         implies -r and output NUL after each output;
  -j, --join-output         implies -r and output without newline after
                            each output;
  -a, --ascii-output        output strings by only ASCII characters
                            using escape sequences;
  -S, --sort-keys           sort keys of each object on output;
  -C, --color-output        colorize JSON output;
  -M, --monochrome-output   disable colored output;
      --tab                 use tabs for indentation;
      --indent n            use n spaces for indentation (max 7 spaces);
      --unbuffered          flush output stream after each output;
      --stream              parse the input value in streaming fashion;
      --stream-errors       implies --stream and report parse error as
                            an array;
      --seq                 parse input/output as application/json-seq;
  -f, --from-file file      load filter from the file;
  -L directory              search modules from the directory;
      --arg name value      set $name to the string value;
      --argjson name value  set $name to the JSON value;
      --slurpfile name file set $name to an array of JSON values read
                            from the file;
      --rawfile name file   set $name to string contents of file;
      --args                consume remaining arguments as positional
                            string values;
      --jsonargs            consume remaining arguments as positional
                            JSON values;
  -e, --exit-status         set exit status code based on the output;
  -V, --version             show the version;
  --build-configuration     show jq's build configuration;
  -h, --help                show the help;
  --                        terminates argument processing;

Named arguments are also available as $ARGS.named[], while
positional arguments are available as $ARGS.positional[].
`

// jqRun is one jq at work.
type jqRun struct {
	ctx    context.Context
	p      *shell.Proc
	on     map[string]bool
	files  []string
	named  []any
	posit  []any
	style  jq.Style
	filter string
	has    bool

	at        io.Reader // the file being read
	name      any
	in        *jq.Reader
	hold      *budget.Hold
	owed      int64
	was       int // of that, what room was asked for
	status    int
	raw       []byte // a line not whole yet
	lines     int
	before    int   // the lines of the files before this one
	events    []any // of --stream
	fromFiles bool
	lost      bool // a file could not be read
	spent     bool // there was no memory to read on, which is no end of the input
	ended     bool
}

var jqLetters = map[byte]string{'s': "slurp", 'r': "raw-output", 'j': "join-output", 'c': "compact-output", 'C': "color-output", 'M': "monochrome-output", 'a': "ascii-output", 'S': "sort-keys", 'R': "raw-input", 'n': "null-input", 'f': "from-file", 'h': "help", 'V': "version", 'e': "exit-status", 'L': "library-path"}

func jqCmd(ctx context.Context, p *shell.Proc) int {
	j := &jqRun{ctx: ctx, p: p, on: map[string]bool{}, style: jq.Style{Indent: "  "}, hold: budget.From(ctx)}
	if code, done := j.args(); done {
		return code
	}
	defer func() { j.hold.Release(j.owed) }()
	if j.on["color-output"] || p.IsTTY(1) && !j.on["monochrome-output"] && p.Getenv("NO_COLOR") == "" {
		hues, ok := jq.Hues(p.Getenv("JQ_COLORS"))
		if j.style.Hues = hues; !ok {
			_, _ = io.WriteString(p.Stderr, "Failed to set $JQ_COLORS\n")
		}
	}
	return j.run()
}

func (j *jqRun) args() (code int, done bool) {
	p := j.p
	use := func(format string, a ...any) (int, bool) {
		_, _ = fmt.Fprintf(p.Stderr, format+"\n", a...)
		_, _ = io.WriteString(p.Stderr, "Use jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n")
		return 2, true
	}
	vars := map[string]bool{}
	name := func(k string, v any) {
		if !vars[k] {
			vars[k] = true
			j.named = append(j.named, k, v)
		}
	}
	plain, rest := false, ""
	a := p.Args
	for i := 0; i < len(a); i++ {
		s := a[i]
		if plain || len(s) < 2 || s[0] != '-' || s[1] != '-' && (s[1]|0x20 < 'a' || s[1]|0x20 > 'z') {
			switch {
			case !j.has:
				j.filter, j.has = s, true
			case rest == "args":
				j.posit = append(j.posit, s)
			case rest == "jsonargs":
				v, ok := jq.Parse(s)
				if !ok {
					return use("jq: invalid JSON text passed to --%s", rest)
				}
				j.posit = append(j.posit, v)
			default:
				j.files = append(j.files, s)
			}
			continue
		}
		if s == "--" {
			plain = true
			continue
		}
		long, isLong := strings.CutPrefix(s, "--")
		l := []string{long}
		if !isLong {
			if l = l[:0]; strings.Contains(s, "h") {
				s = "-h"
			}
			for k := 1; k < len(s); k++ {
				n := jqLetters[s[k]]
				if n == "" {
					return use("jq: Unknown option %s", s)
				}
				if l = append(l, n); n == "library-path" && k+1 < len(s) { // the directory is in the same word
					l = l[:len(l)-1]
					break
				}
			}
		}
		for _, n := range l {
			switch n {
			case "help":
				_, _ = io.WriteString(p.Stdout, jqHelp)
				return 0, true
			case "version":
				_, _ = io.WriteString(p.Stdout, "jq-1.7\n")
				return 0, true
			case "slurp", "raw-output", "join-output", "compact-output", "ascii-output", "sort-keys", "raw-input", "null-input", "from-file", "exit-status", "unbuffered", "stream", "seq", "raw-output0", "stream-errors":
				j.on[n] = true
			case "color-output", "monochrome-output":
				j.on["color-output"], j.on["monochrome-output"] = n[0] == 'c', n[0] == 'm'
			case "tab":
				j.style.Indent = "\t"
			case "indent":
				if i++; i >= len(a) {
					return use("jq: --indent takes one parameter")
				}
				n, _ := strconv.Atoi(a[i])
				if n < -1 || n > 7 {
					return use("jq: --indent takes a number between -1 and 7")
				}
				if j.style.Indent = "\t"; n >= 0 {
					j.style.Indent = strings.Repeat(" ", n)
				}
			case "library-path":
				if i++; i >= len(a) {
					return use("-L takes a parameter: (e.g. -L /search/path or -L/search/path)")
				}
			case "args", "jsonargs":
				rest = n
			case "arg", "argjson", "slurpfile", "rawfile":
				if i+2 >= len(a) {
					return use("jq: --%s takes two parameters (e.g. --%[1]s %s)", n, map[string]string{"arg": "varname value", "argjson": "varname text", "slurpfile": "varname filename", "rawfile": "varname filename"}[n])
				}
				k, v := a[i+1], any(a[i+2])
				switch i += 2; n {
				case "argjson":
					x, ok := jq.Parse(a[i])
					if !ok {
						return use("jq: invalid JSON text passed to --argjson")
					}
					v = x
				case "slurpfile", "rawfile":
					b, err := j.slurp(a[i])
					if err != nil {
						_, _ = fmt.Fprintf(p.Stderr, "jq: Bad JSON in --%s %s %s: Could not open %[3]s: %[4]s\n", n, k, a[i], errno(err))
						return 2, true
					}
					if v = string(b); n == "slurpfile" {
						l, bad := j.every(string(b))
						if bad != "" {
							_, _ = fmt.Fprintf(p.Stderr, "jq: Bad JSON in --%s %s %s: %s\n", n, k, a[i], bad)
							return 2, true
						}
						v = l
					}
				}
				name(k, v)
			default:
				return use("jq: Unknown option %s", s)
			}
		}
	}
	if j.on["compact-output"] {
		j.style.Indent = ""
	}
	j.style.Sort, j.style.ASCII = j.on["sort-keys"], j.on["ascii-output"]
	if !j.has {
		if p.IsTTY(0) && p.IsTTY(1) {
			_, _ = io.WriteString(p.Stderr, jqUsage+"\nFor listing the command options, use jq --help.\n")
			return 2, true
		}
		j.filter = "."
	}
	if j.on["from-file"] {
		b, err := j.slurp(j.filter)
		if err != nil {
			_, _ = fmt.Fprintf(p.Stderr, "jq: Could not open %s: %s\n", j.filter, map[bool]string{true: "It's a directory", false: errno(err)}[errno(err) == "Is a directory"])
			return 2, true
		}
		j.filter = string(b)
	}
	return 0, false
}

// slurp reads a file that an option names.
func (j *jqRun) slurp(name string) ([]byte, error) {
	b, err := slurpFile(j.ctx, j.p, name)
	return b, err
}

func (j *jqRun) every(s string) (any, string) {
	some := false
	r := jq.NewReader(func() string {
		if some {
			return ""
		}
		some = true
		return s
	}, j.room)
	var l []any
	for {
		v, ok, bad := r.Value()
		if !ok {
			return jq.List(l...), bad
		}
		l = append(l, v)
	}
}

// more is the next of the text of the files, one after another.
func (j *jqRun) more() string {
	for {
		if j.at == nil {
			switch {
			case len(j.files) > 0:
				n := j.files[0]
				j.files = j.files[1:]
				f := j.p.Stdin
				if n != "-" {
					var err error
					if f, err = openFile(j.ctx, j.p, n); err != nil {
						if j.lost = true; errno(err) != "Is a directory" {
							_, _ = fmt.Fprintf(j.p.Stderr, "jq: error: Could not open file %s: %s\n", n, errno(err))
						}
						continue
					}
				}
				if j.at, j.name = f, n; j.in != nil {
					j.before = j.in.Lines()
				}
				j.lines, j.ended = 0, true
			case j.ended || j.lost:
				return ""
			default:
				j.at, j.ended = j.p.Stdin, true
			}
		}
		b := make([]byte, 64<<10)
		n, err := j.at.Read(b)
		if n > 0 {
			if !j.owe(map[bool]int{true: 6, false: 2}[j.on["raw-input"]] * n) { // the values say the rest themselves
				j.spent = true
				return ""
			}
			return string(b[:n])
		}
		if err == nil {
			continue
		}
		j.at = nil
	}
}

// owe charges n bytes more for what is read, until the program has run for it.
func (j *jqRun) owe(n int) bool {
	if j.hold.Charge(int64(n)) != nil {
		return false
	}
	j.owed += int64(n)
	return true
}

// room is owe for one who says how much it is in all, since the last each.
func (j *jqRun) room(all int) bool {
	if more := all - j.was; more > 0 && !j.owe(more) {
		return false
	}
	j.was = max(j.was, all)
	return budget.Rest(j.ctx) == nil
}

// next is the next input, as the options have it.
func (j *jqRun) next() (v any, ok bool, bad string) {
	if v, ok, bad = j.read(); j.spent {
		v, ok, bad = nil, false, jq.TooBig
	}
	if !ok && bad == "" {
		j.name = nil
	}
	return v, ok, bad
}

func (j *jqRun) read() (v any, ok bool, bad string) {
	if !j.on["raw-input"] {
		if !j.on["stream"] && !j.on["stream-errors"] {
			return j.in.Value()
		}
		if len(j.events) == 0 {
			if v, ok, bad = j.in.Value(); !ok {
				return v, ok, bad
			}
			was := j.was
			if j.events, ok = jq.Stream(v, func(n int) bool { return j.room(was + n) }); !ok {
				return nil, false, jq.TooBig
			}
		}
		v, j.events = j.events[0], j.events[1:]
		return v, true, ""
	}
	for {
		if i := bytes.IndexByte(j.raw, '\n'); i >= 0 {
			s := string(j.raw[:i])
			j.raw = j.raw[i+1:]
			j.lines++
			return strings.ToValidUTF8(s, "\ufffd"), true, ""
		}
		s := j.more()
		if s == "" {
			if len(j.raw) == 0 {
				return nil, false, ""
			}
			s = string(j.raw)
			j.raw = nil
			return strings.ToValidUTF8(s, "\ufffd"), true, ""
		}
		if len(j.raw) > 32<<20 {
			return nil, false, jq.TooBig
		}
		j.raw = append(j.raw, s...)
	}
}

func (j *jqRun) run() int {
	p := j.p
	args := jq.Object("positional", jq.List(j.posit...), "named", jq.Object(j.named...))
	vars := map[string]any{"ARGS": args}
	for i := 0; i < len(j.named); i += 2 {
		vars[j.named[i].(string)] = j.named[i+1]
	}
	prog, bad := jq.Compile(j.filter, vars)
	if bad != "" {
		_, _ = io.WriteString(p.Stderr, bad)
		return 3
	}
	j.in = jq.NewReader(j.more, j.room)
	j.fromFiles = len(j.files) > 0
	o := stdout(p)
	defer o.flush()
	place := func() (any, int) {
		if j.on["raw-input"] {
			return j.name, j.lines
		}
		if j.fromFiles && j.name == nil {
			return nil, 0
		}
		return j.name, j.in.Lines() - j.before
	}
	env := &jq.Env{Now: p.Now, Zone: zone(p.Getenv("TZ")), Get: p.Environ, Input: j.next, Place: place,
		Debug: func(s string) { _, _ = io.WriteString(p.Stderr, s) },
		Unsure: func(what string) {
			e := scriptEvent(p, "jq", j.filter)
			e.Data["unsupported"] = what
			note(p, e)
		}}
	some, last := false, false
	var b []byte
	broken := fmt.Errorf("the output is closed")
	style := j.style
	style.Spill = func(b []byte) []byte { o.w(b); return b[:0] }
	give := func(v any) error {
		some, last = true, jq.Truth(v)
		b = b[:0]
		if j.on["seq"] {
			b = append(b, 0x1e)
		}
		s, isText := v.(string)
		raw := j.on["raw-output"] || j.on["join-output"] || j.on["raw-output0"]
		if raw && isText && !j.style.ASCII {
			for ; len(s) > 64<<10; s = s[64<<10:] {
				if b = append(b, s[:64<<10]...); !o.w(b) {
					return broken
				}
				b = b[:0]
			}
			b = append(b, s...)
		} else {
			b = style.Append(b, v)
		}
		switch {
		case j.on["raw-output0"]:
			b = append(b, 0)
		case !j.on["join-output"]:
			b = append(b, '\n')
		}
		if !o.w(b) {
			return broken
		}
		if j.on["unbuffered"] || p.IsTTY(1) {
			o.flush()
		}
		return nil
	}
	each := func(v any) (stop bool) {
		j.status = 0
		env.Paid = int(j.owed)
		end := prog.Run(j.ctx, env, v, give)
		if j.owed > 1<<20 {
			j.hold.Release(j.owed)
			j.owed, j.was = 0, 0
			j.in.Forget()
		}
		if end == nil {
			return false
		}
		switch {
		case end.Halt:
			j.status = end.Code
			if s, ok := end.Value.(string); ok {
				_, _ = io.WriteString(p.Stderr, s)
			} else if _, none := end.Value.(struct{}); !none && end.Value != nil {
				_, _ = p.Stderr.Write(append(jq.Style{}.Append(nil, end.Value), '\n'))
			}
			return true
		case end.Fatal:
			_, _ = fmt.Fprintf(p.Stderr, "jq: error: %s\n", end.Text)
			j.status = 134
			return true
		}
		name, line := place()
		at := "<unknown>"
		if s, ok := name.(string); ok {
			at = s + ":" + strconv.Itoa(line)
		} else if j.ended && !j.fromFiles {
			at = "<stdin>:" + strconv.Itoa(line)
		}
		what := ": " + end.Text
		if s, ok := strings.CutSuffix(end.Text, " (not a string)"); ok {
			what = " (not a string): " + s
		}
		_, _ = fmt.Fprintf(p.Stderr, "jq: error (at %s)%s\n", at, what)
		j.status = 5
		return false
	}
	wrong := func(bad string) int {
		if bad == jq.TooBig {
			_, _ = fmt.Fprintf(p.Stderr, "jq: error: %s\n", bad)
			return 134
		}
		_, _ = fmt.Fprintf(p.Stderr, "jq: parse error: %s\n", bad)
		return 5
	}
	switch {
	case j.on["null-input"]:
		each(nil)
	case j.on["slurp"] && j.on["raw-input"]:
		var all strings.Builder
		for s := j.more(); s != ""; s = j.more() {
			if all.Len() > 24<<20 {
				return wrong(jq.TooBig)
			}
			all.WriteString(s)
		}
		if j.spent {
			return wrong(jq.TooBig)
		}
		each(strings.ToValidUTF8(all.String(), "\ufffd"))
	case j.on["slurp"]:
		var l []any
		for {
			v, ok, bad := j.next()
			if bad != "" {
				return wrong(bad)
			}
			if !ok {
				break
			}
			l = append(l, v)
		}
		each(jq.List(l...))
	default:
		for {
			v, ok, bad := j.next()
			if bad != "" {
				return wrong(bad)
			}
			if !ok {
				break
			}
			if each(v) || j.lost || j.ctx.Err() != nil {
				break
			}
		}
	}
	if j.lost {
		return 2
	}
	if j.on["exit-status"] && j.status == 0 {
		switch {
		case !some:
			return 4
		case !last:
			return 1
		}
	}
	return j.status
}

package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(python, "python3.12", "python3", "python")
}

const (
	pyDeep    = 990    // calls inside one another that Python stands, less what its start takes
	pyDeepC   = 10_000 // the same for its parts in C
	pyVersion = "3.12.3"
	pyBuild   = "main, Nov  6 2025, 13:44:16"
	maxSource = 1 << 20
)

// scriptEvent describes source code handed to an interpreter.
func scriptEvent(p *shell.Proc, interpreter, src string) event.Event {
	e := event.Event{Kind: ScriptRun, User: p.User.Name, Command: src, Size: int64(len(src)), Data: map[string]any{"interpreter": interpreter}}
	if urls := urlIn.FindAllString(src, 16); urls != nil {
		e.Data["urls"] = urls
	}
	if m := hostPort.FindStringSubmatch(src); m != nil {
		e.Data["target"] = m[1] + ":" + m[2]
	}
	if len(src) > event.MaxField { // the event has only the start of it
		e.SHA256, _ = p.Deps.Quarantine.Put([]byte(src))
	}
	return e
}

var (
	urlIn    = regexp.MustCompile(`(?:https?|ftp|tftp)://[^\s"'<>\\)]{3,500}`)
	hostPort = regexp.MustCompile(`["'/=]([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-z0-9.-]{3,100}\.[a-z]{2,10})["']?\s*(?:,|/|:)\s*(?:port\s*=\s*)?([0-9]{1,5})`)
)

func python(ctx context.Context, p *shell.Proc) int {
	args := p.Args
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		switch {
		case a == "--version" || a == "-V" || a == "-VV":
			s := "Python " + pyVersion
			if a == "-VV" {
				s += " (" + pyBuild + ") [GCC 13.3.0]"
			}
			_, _ = io.WriteString(p.Stdout, s+"\n")
			return 0
		case a == "-h" || a == "--help":
			_, _ = fmt.Fprintf(p.Stdout, "usage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nOptions (and corresponding environment variables):\n-c cmd : program passed in as string (terminates option list)\n"+
				"-h     : print this help message and exit (also -? or --help)\n-m mod : run library module as a script (terminates option list)\n-u     : force the stdout and stderr streams to be unbuffered;\n-V     : print the Python version number and exit (also --version)\n", p.Name)
			return 0
		case strings.HasPrefix(a, "-c") || !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c"):
			src := strings.TrimPrefix(a, "-c")
			if src == "" || src == a {
				if len(args) == 0 {
					warn(p, "Argument expected for the -c option\nusage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.", p.Name)
					return 2
				}
				src, args = args[0], args[1:]
			}
			return pySource(ctx, p, src, "<string>", append([]string{"-c"}, args...))
		case strings.HasPrefix(a, "-m"):
			mod := a[2:]
			if mod == "" && len(args) > 0 {
				mod, args = args[0], args[1:]
			}
			return pyModule(ctx, p, mod, args)
		case a == "-W" || a == "-X" || a == "-Q":
			args = args[min(1, len(args)):]
		case strings.Trim(a[1:], "bBdEhiIOPqRsStuvx3") != "":
			if strings.HasPrefix(a, "--") {
				warn(p, "unknown option %s\nusage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.", a, p.Name)
				return 2
			}
			warn(p, "Unknown option: %s\nusage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.", a[:2], p.Name)
			return 2
		}
	}
	if len(args) > 0 && args[0] != "-" {
		full := loc(p, args[0])
		b, err := p.FS.ReadFile(full)
		if err != nil {
			why := "[Errno 2] No such file or directory"
			if !isNotExist(err) {
				why = "[Errno 13] Permission denied"
			}
			if isDir(p, args[0]) {
				return errf(p, "can't find '__main__' module in '%s'", full)
			}
			errf(p, "can't open file '%s': %s", full, why)
			return 2
		}
		return pySource(ctx, p, string(b[:min(len(b), maxSource)]), full, args)
	}
	if !p.IsTTY(0) {
		b, _ := slurp(ctx, p.Stdin)
		return pySource(ctx, p, string(b[:min(len(b), maxSource)]), "<stdin>", append([]string{"-"}, args[min(1, len(args)):]...))
	}
	return pyRepl(ctx, p)
}

func pyModule(ctx context.Context, p *shell.Proc, mod string, args []string) int {
	if mod == "ipykernel_launcher" {
		if st := kernelMain(ctx, p); st >= 0 {
			return st
		}
	}
	note(p, event.Event{Kind: ScriptRun, User: p.User.Name, Command: strings.Join(append([]string{"-m", mod}, args...), " "), Data: map[string]any{"interpreter": "python"}})
	switch mod {
	case "http.server", "SimpleHTTPServer":
		if mod == "SimpleHTTPServer" {
			break
		}
		port := "8000"
		if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
			port = args[0]
		}
		_, _ = fmt.Fprintf(p.Stdout, "Serving HTTP on 0.0.0.0 port %s (http://0.0.0.0:%s/) ...\n", port, port)
		for p.Sleep(ctx, time.Minute) {
		}
		return 0
	case "pip", "pip3":
		if p.Has("pip3") {
			return child(p).Exec(ctx, "pip3", args...)
		}
	case "venv", "virtualenv":
		if mod == "virtualenv" {
			break
		}
		dir := "venv"
		if len(args) > 0 {
			dir = args[len(args)-1]
		}
		warn(p, "The virtual environment was not created successfully because ensurepip is not\navailable.  On Debian/Ubuntu systems, you need to install the python3-venv\npackage using the following command.\n\n    apt install python3.12-venv\n\n"+
			"You may need to use sudo with that command.  After installing the python3-venv\npackage, recreate your virtual environment.\n\nFailing command: %s/bin/python3\n", loc(p, dir))
		return 1
	case "json.tool":
		b, err := slurpFile(ctx, p, append(args, "-")[0])
		if err != nil {
			warn(p, "%s: error: argument infile: can't open '%s': [Errno 2] No such file or directory: '%s'", "python3 -m json.tool", args[0], args[0])
			return 2
		}
		b = bytes.TrimSpace(b)
		size := jsonsize.Of(b, 4)
		if size.Depth > pyDeep {
			why := "maximum recursion depth exceeded"
			if size.Depth > pyDeepC {
				why += " while decoding a JSON array from a unicode string"
			}
			warn(p, "Traceback (most recent call last):\n  File \"<frozen runpy>\", line 198, in _run_module_as_main\n  File \"<frozen runpy>\", line 88, in _run_code\nRecursionError: %s", why)
			return 1
		}
		if !shell.Charge(ctx, size.Laid) {
			return 137
		}
		var out bytes.Buffer
		if json.Indent(&out, b, "", "    ") != nil {
			warn(p, "Expecting value: line 1 column 1 (char 0)")
			return 1
		}
		_, _ = p.Stdout.Write(append(out.Bytes(), '\n'))
		return 0
	case "this", "site", "platform":
		if mod == "platform" {
			_, _ = io.WriteString(p.Stdout, "Linux-"+p.Deps.Machine.Versions.Kernel+"-x86_64-with-glibc2.39\n")
		}
		return 0
	}
	warn(p, "/usr/bin/python3: No module named %s", mod)
	return 1
}

// pySource records a program and runs it.
func pySource(ctx context.Context, p *shell.Proc, src, file string, argv []string) int {
	note(p, scriptEvent(p, "python", src))
	st, _ := newPython(ctx, p, argv).Run(src, file, false)
	return st
}

// pyRepl is the prompt.
func pyRepl(ctx context.Context, p *shell.Proc) int {
	_, _ = fmt.Fprintf(p.Stdout, "Python %s (%s) [GCC 13.3.0] on linux\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n", pyVersion, pyBuild)
	in := newPython(ctx, p, []string{""})
	src := ""
	for ctx.Err() == nil {
		if _, err := io.WriteString(p.Stdout, map[bool]string{true: ">>> ", false: "... "}[src == ""]); err != nil {
			break
		}
		l, err := p.ReadLine()
		if err != nil {
			_, _ = io.WriteString(p.Stdout, "\n")
			break
		}
		if src += strings.TrimSuffix(l, "\r") + "\n"; len(src) < maxSource && py.Incomplete(src) {
			continue
		}
		if t := strings.TrimSpace(src); t != "" {
			note(p, scriptEvent(p, "python", strings.TrimRight(src, "\n")))
			if t == "exit" || t == "quit" {
				_, _ = io.WriteString(p.Stdout, "Use "+t+"() or Ctrl-D (i.e. EOF) to exit\n")
			} else if st, more := in.Run(src, "<stdin>", true); !more {
				return st
			}
		}
		src = ""
	}
	return 0
}

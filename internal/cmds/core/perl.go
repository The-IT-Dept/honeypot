package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/pl"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

const perlUsage = `
Usage: perl [switches] [--] [programfile] [arguments]
  -0[octal/hexadecimal] specify record separator (\0, if no argument)
  -a                    autosplit mode with -n or -p (splits $_ into @F)
  -c                    check syntax only (runs BEGIN and CHECK blocks)
  -e commandline        one line of program (several -e's allowed, omit programfile)
  -E commandline        like -e, but enables all optional features
  -F/pattern/           split() pattern for -a switch (//'s are optional)
  -i[extension]         edit <> files in place (makes backup if extension supplied)
  -l[octnum]            enable line ending processing, specifies line terminator
  -[mM][-]module        execute "use/no module..." before executing program
  -n                    assume "while (<>) { ... }" loop around program
  -p                    assume loop like -n but print line also, like sed
  -v                    print version, patchlevel and license
  -w                    enable many useful warnings

Run 'perldoc perl' for more help with Perl.
`

func perl(ctx context.Context, p *shell.Proc) int {
	var o pl.Options
	src, name, given := "", "", false
	args := p.Args
options:
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		if args = args[1:]; a == "--" {
			break
		}
		for i := 1; i < len(a); i++ {
			rest := a[i+1:]
			value := func() (string, bool) {
				if rest != "" {
					return rest, true
				}
				if len(args) == 0 {
					return "", false
				}
				v := args[0]
				args = args[1:]
				return v, true
			}
			switch c := a[i]; c {
			case 'e', 'E':
				v, ok := value()
				if !ok {
					warn(p, "No code specified for -%c.", c)
					return 2
				}
				src, given, name = src+v+"\n", true, "-e"
				o.Say = o.Say || c == 'E'
				continue options
			case 'n':
				o.Loop = true
			case 'p':
				o.Loop, o.Print = true, true
			case 'a':
				o.Loop, o.Split = true, true
			case 'F':
				o.Loop, o.Split, o.Sep = true, true, rest
				continue options
			case 'l':
				o.Lines = true
				for i+1 < len(a) && a[i+1] >= '0' && a[i+1] <= '7' {
					i++
				}
			case '0':
				j := i + 1
				for j < len(a) && a[j] >= '0' && a[j] <= '7' {
					j++
				}
				switch n, _ := strconv.ParseUint(a[i:j], 8, 16); {
				case n == 0 && j > i+1:
					o.Paragraph = true
				case n >= 0o400:
					o.Slurp = true
				default:
					o.NUL = n == 0
				}
				i = j - 1
			case 'i':
				o.InPlace, o.Backup = true, rest
				continue options
			case 'M', 'm':
				if m, imports, ok := strings.Cut(rest, "="); ok {
					rest = m + " qw(" + imports + ")"
				}
				if rest == "" {
					warn(p, "Missing argument to -%c", c)
					return 2
				}
				o.Modules = append(o.Modules, rest)
				continue options
			case 'c':
				o.Check = true
			case 'v':
				_, _ = io.WriteString(p.Stdout, "\nThis is perl 5, version 38, subversion 2 (v5.38.2) built for x86_64-linux-gnu-thread-multi\n(with 76 registered patches, see perl -V for more detail)\n\n"+
					"Copyright 1987-2023, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n\n"+
					"Complete documentation for Perl, including FAQ lists, should be found on\nthis system using \"man perl\" or \"perldoc perl\".  If you have access to the\nInternet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")
				return 0
			case 'V':
				_, _ = io.WriteString(p.Stdout, map[bool]string{true: "version='5.38.2';\n", false: "Summary of my perl5 (revision 5 version 38 subversion 2) configuration:\n   \n  Platform:\n    osname=linux\n    osvers=4.19.0\n    archname=x86_64-linux-gnu-thread-multi\n"}[rest == ":version"])
				return 0
			case 'h', '?':
				_, _ = io.WriteString(p.Stdout, perlUsage)
				return 0
			case 'w', 'W', 'X', 's', 'S', 't', 'T', 'u', 'U', 'f', 'g':
			case 'I', 'x', 'C', 'd', 'D':
				if c == 'I' {
					_, _ = value()
				}
				continue options
			case '-':
				if i == 1 {
					if a == "--help" {
						_, _ = io.WriteString(p.Stdout, perlUsage)
						return 0
					}
					warn(p, "Unrecognized switch: %s  (-h will show valid options).", a)
					return 29
				}
			default:
				warn(p, "Unrecognized switch: -%s  (-h will show valid options).", a[i:])
				return 29
			}
		}
	}
	if !given {
		name = "-"
		if len(args) > 0 {
			name, args = args[0], args[1:]
		}
		b, err := slurpFile(ctx, p, name)
		if err != nil {
			warn(p, "Can't open perl script \"%s\": %s", name, errno(err))
			return 2
		}
		src = string(b[:min(len(b), maxSource)])
		if l, _, _ := strings.Cut(src, "\n"); strings.HasPrefix(l, "#!") && !strings.Contains(l, "perl") && strings.HasPrefix(l, "#!/") {
			return child(p).Exec(ctx, name, args...)
		}
	}
	note(p, scriptEvent(p, "perl", src))
	h := perlHost(ctx, p)
	h.Unknown = func(what string) { // so that the operator learns what to add
		e := scriptEvent(p, "perl", src)
		e.Data["unsupported"] = what
		note(p, e)
	}
	return pl.New(h, name, args).Run(src, o)
}

func perlHost(ctx context.Context, p *shell.Proc) pl.Host {
	say := func(w io.Writer) func(string) error {
		return func(s string) error { _, err := io.WriteString(w, s); return err }
	}
	return pl.Host{
		Ctx: ctx, Out: say(p.Stdout), Err: say(p.Stderr), In: inputLines(p), TTY: p.IsTTY, Env: p.Environ(), PID: pid(p), Name: p.Deps.Nodename(), Seed: uint64(pid(p)),
		Dir:   func() string { return p.Dir },
		Now:   func() time.Time { return now(p) },
		Sleep: func(d time.Duration) bool { return longSleep(ctx, p, d) },
		Code:  func(src string) { note(p, scriptEvent(p, "perl", src)) },
		Read: func(name string) (string, error) {
			b, err := slurpFile(ctx, p, name)
			return string(b[:min(len(b), 8<<20)]), err
		},
		Save: func(name, data string, end bool) error { return save(p, name, []byte(data), umasked, end) },
		Do: func(args, env []string, sh, capture bool) (string, int) {
			var b bytes.Buffer
			q := p
			if len(env) > 0 {
				p := child(p).With(env...)
				q = p
			}
			if capture {
				q = with(q, nil, &transcript{&b}, nil)
			}
			st := 0
			switch {
			case sh && len(args) == 2: // what a pipe was given
				st = with(q, strings.NewReader(args[1]), nil, nil).Script(ctx, args[0])
			case sh:
				st = q.Script(ctx, args[0])
			case !p.Has(args[0]):
				return "", 127
			default:
				st = q.Exec(ctx, args[0], args[1:]...)
			}
			return b.String(), st
		},
		Test: func(op byte, name string) any { return perlTest(p, op, name) },
		File: func(op string, args []string) error { return perlFile(ctx, p, op, args) },
		List: func(dir string) ([]string, error) {
			if !isDir(p, dir) {
				if _, err := p.FS.Stat(loc(p, dir)); err != nil {
					return nil, err
				}
				return nil, syscall.ENOTDIR
			}
			l, err := listDir(p.FS, loc(p, dir))
			var names []string
			for _, i := range l {
				names = append(names, i.Name)
			}
			return names, err
		},
		Glob: func(pat string) []string { return globFiles(p, pat) },
		Dial: func(host, port string) error { // nothing is ever dialled
			note(p, event.Event{Kind: event.Forward, User: p.User.Name, Data: map[string]any{"target": host + ":" + port, "via": "perl"}})
			c, err := p.Connect(ctx, host, port, 0)
			if err == nil { // the interpreter has no sockets to read
				_ = c.Close()
				return syscall.ECONNRESET
			}
			if errors.Is(err, shell.ErrNoHost) {
				return syscall.EINVAL // what IO::Socket has for it
			}
			return err
		},
	}
}

// inputLines reads the standard input a line at a time, each with the newline it has.
func inputLines(p *shell.Proc) func() (string, error) {
	var r *bufio.Reader
	return func() (string, error) {
		if p.IsTTY(0) {
			l, err := p.ReadLine()
			return l + "\n", err
		}
		if r == nil {
			r = bufio.NewReader(p.Stdin)
		}
		var b []byte
		for len(b) < maxSlurp {
			s, err := r.ReadSlice('\n')
			if b = append(b, s...); err == nil {
				break
			} else if !errors.Is(err, bufio.ErrBufferFull) {
				if len(b) == 0 {
					return "", err
				}
				break
			}
		}
		return string(b), nil
	}
}

// longSleep waits for however long, and says whether nothing broke it off.
func longSleep(ctx context.Context, p *shell.Proc, d time.Duration) bool {
	for ; d > time.Minute; d -= time.Minute {
		if !p.Sleep(ctx, time.Minute) {
			return false
		}
	}
	return p.Sleep(ctx, d)
}

func perlTest(p *shell.Proc, op byte, name string) any {
	i, err := p.FS.Stat(loc(p, name))
	if op == 'l' {
		i, err = p.FS.Lstat(loc(p, name))
	}
	if err != nil {
		return nil
	}
	yes := func(b bool) any {
		if b {
			return int64(1)
		}
		return ""
	}
	switch op {
	case 'e', 'r', 'w':
		return int64(1)
	case 'x':
		return yes(i.Mode.IsDir() || i.Mode.Perm()&0o111 != 0)
	case 'f':
		return yes(i.Mode.IsRegular())
	case 'd':
		return yes(i.Mode.IsDir())
	case 'l':
		return yes(i.Mode&fs.ModeSymlink != 0)
	case 'S':
		mode := int64(i.Mode.Perm())
		if i.Mode.IsDir() {
			mode |= 0o40000
		} else {
			mode |= 0o100000
		}
		t := i.MTime.Unix()
		return []any{int64(0x802), int64(i.Ino), mode, int64(1), int64(i.UID), int64(i.GID), int64(0), i.Len(), t, t, t, int64(4096), (i.Len() + 511) / 512}
	case 'p':
		return yes(i.Mode&fs.ModeNamedPipe != 0)
	case 'b', 'c':
		return yes(i.Mode&fs.ModeDevice != 0)
	case 's':
		if i.Len() > 0 {
			return i.Len()
		}
		return ""
	case 'z':
		return yes(i.Len() == 0)
	}
	return yes(i.UID == p.User.UID)
}

func perlFile(ctx context.Context, p *shell.Proc, op string, args []string) error {
	name := loc(p, args[0])
	last := args[len(args)-1]
	run := func(cmd ...string) error {
		if with(p, nil, io.Discard, io.Discard).Exec(ctx, cmd[0], cmd[1:]...) != 0 {
			return syscall.ENOENT
		}
		return nil
	}
	i, err := p.FS.Lstat(name)
	switch op {
	case "unlink":
		if err == nil && i.Mode.IsDir() {
			return syscall.EISDIR
		}
		return p.FS.Remove(name)
	case "rmdir":
		if err == nil && !i.Mode.IsDir() {
			return syscall.ENOTDIR
		}
		return p.FS.Remove(name)
	case "mkdir":
		return p.FS.Mkdir(name, 0o755)
	case "mkpath":
		return p.FS.MkdirAll(name, 0o755)
	case "rmtree":
		return p.FS.RemoveAll(name)
	case "chdir":
		if !isDir(p, args[0]) {
			if _, err := p.FS.Stat(name); err != nil {
				return err
			}
			return syscall.ENOTDIR
		}
		p.Dir = name
		return nil
	case "rename":
		return p.FS.Rename(name, loc(p, last))
	case "move":
		return run("mv", "--", args[0], last)
	case "copy":
		return run("cp", "--", args[0], last)
	case "symlink":
		return p.FS.Symlink(args[0], loc(p, last))
	case "link":
		return p.FS.Link(name, loc(p, last))
	case "chmod":
		mode, _ := strconv.ParseUint(args[0], 8, 12)
		return p.FS.Chmod(loc(p, last), fromOctal(uint32(mode)))
	case "kill":
		return run("kill", "-"+strings.TrimPrefix(args[0], "-"), last)
	}
	_, err = p.FS.Stat(loc(p, last))
	return err
}

// globFiles finds the files a pattern matches; a pattern without a wildcard is its own answer.
func globFiles(p *shell.Proc, pat string) []string {
	if !strings.ContainsAny(pat, "*?[") {
		return []string{pat}
	}
	at := []string{""}
	if strings.HasPrefix(pat, "/") {
		at = []string{"/"}
	}
	for _, part := range strings.Split(strings.Trim(pat, "/"), "/") {
		var next []string
		for _, d := range at {
			if !strings.ContainsAny(part, "*?[") {
				if exists(p, d+part) {
					next = append(next, d+part)
				}
				continue
			}
			l, _ := listDir(p.FS, loc(p, d))
			for _, i := range l {
				if len(next) < 5000 && fnmatch(part, i.Name, false) && (i.Name[0] != '.' || part[0] == '.') {
					next = append(next, d+i.Name)
				}
			}
		}
		at = next[:len(next):len(next)]
		if !strings.HasSuffix(pat, part) {
			for i := range at {
				at[i] += "/"
			}
		}
	}
	for i := range at {
		at[i] = strings.TrimSuffix(at[i], "/")
	}
	return at
}

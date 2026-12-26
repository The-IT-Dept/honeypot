package core

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/js"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

const nodeUsage = `Usage: node [options] [ script.js ] [arguments]
       node inspect [options] [ script.js | host:port ] [arguments]

Options:
  -                           script read from stdin (default if no
                              file name is provided, interactive mode
                              if a tty)
  --                          indicate the end of node options
  -c, --check                 syntax check script without executing
  -C, --conditions=...        additional user conditions for conditional
                              exports and imports
  -e, --eval=...              evaluate script
  --env-file=...              set environment variables from supplied
                              file
  -h, --help                  print node command line options (currently
                              set)
  -i, --interactive           always enter the REPL even if stdin does
                              not appear to be a terminal
  --import=...                ES module to preload (option can be
                              repeated)
  --input-type=...            set module type for string input
  --inspect=[host:port]       activate inspector on host:port (default:
                              127.0.0.1:9229)
  --max-old-space-size=...    set the maximum size of the old space
  --no-warnings               silence all process warnings
  -p, --print [...]           evaluate script and print result
  -r, --require=...           CommonJS module to preload (option can be
                              repeated)
  --stack-trace-limit=...
  --test                      launch test runner on startup
  --title=...                 the process title to use on startup
  --use-openssl-ca            use OpenSSL's default CA store
  -v, --version               print Node.js version
  --watch                     run in watch mode

Environment variables:
FORCE_COLOR                   when set to 'true', 1, 2, 3, or an empty
                              string causes NO_COLOR and
                              NODE_DISABLE_COLORS to be ignored.
NO_COLOR                      Alias for NODE_DISABLE_COLORS
NODE_DEBUG                    ','-separated list of core modules that
                              should print debug information
NODE_DISABLE_COLORS           set to 1 to disable colors in the REPL
NODE_EXTRA_CA_CERTS           path to additional CA certificates file.
                              Only read once during process startup.
NODE_NO_WARNINGS              set to 1 to silence process warnings
NODE_OPTIONS                  set CLI options in the environment via a
                              space-separated list
NODE_PATH                     ':'-separated list of directories
                              prefixed to the module search path
NODE_TLS_REJECT_UNAUTHORIZED  set to 0 to disable TLS certificate
                              rejection

Documentation can be found at https://nodejs.org/
`

// nodeValues are the options of node that take the next argument when they have no =.
var nodeValues = map[string]string{"-r": "--require", "--require": "--require", "--import": "--import", "--input-type": "--input-type", "-C": "", "--conditions": "", "--env-file": "--env-file", "--title": "", "--loader": "", "--experimental-loader": ""}

// nodeVersion is what node -v says. The tests try both.
var nodeVersion = func() string { v, _ := world.NodeVersion(); return v }

func node(ctx context.Context, p *shell.Proc) int {
	var o js.Options
	const own = "node"
	src, given, tty := "", false, false
	args := p.Args
	var flags []string
	quiet := false
options:
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		name, v, has := a, "", false
		if strings.HasPrefix(a, "--") {
			name, v, has = strings.Cut(a, "=")
			name = strings.ReplaceAll(name[2:], "_", "-")
			name = "--" + name
		}
		value := func() bool {
			if has {
				return true
			}
			if len(args) == 0 {
				_, _ = io.WriteString(p.Stderr, own+": "+a+" requires an argument\n")
				return false
			}
			v, args = args[0], args[1:]
			return true
		}
		if to, ok := nodeValues[name]; ok {
			if !value() {
				return 9
			}
			switch flags = append(flags, a); to {
			case "--require", "--import":
				o.Load = append(o.Load, v)
			case "--input-type":
				o.Module = v == "module"
			case "--env-file":
				b, err := p.FS.ReadFile(p.Path(v))
				if err != nil {
					_, _ = io.WriteString(p.Stderr, "node: "+v+": not found\n")
					return 9
				}
				o.Env += string(b[:min(len(b), maxSource)]) + "\n"
			}
			continue
		}
		switch name {
		case "--":
			break options
		case "-v", "--version":
			_, _ = io.WriteString(p.Stdout, nodeVersion()+"\n")
			return 0
		case "-h", "--help":
			_, _ = io.WriteString(p.Stdout, nodeUsage)
			return 0
		case "-e", "--eval", "-p", "--print", "-pe", "-ep":
			o.Print = o.Print || name != "-e" && name != "--eval"
			if (name == "-p" || name == "--print") && !has && (len(args) == 0 || strings.HasPrefix(args[0], "-") && len(args[0]) > 1) {
				continue // the text may come with -e, or on standard input
			}
			if !value() {
				return 9
			}
			flags = append(flags, a, v)
			src, given = v, true
		case "-c", "--check":
			o.Check = true
		case "-i", "--interactive":
			tty = true
		case "--no-warnings":
			quiet = true
			flags = append(flags, a)
		default:
			if len(a) == 2 && !strings.Contains("bstw", a[1:]) || !nodeKnows(name) {
				_, _ = io.WriteString(p.Stderr, own+": bad option: "+a+"\n")
				return 9
			}
			flags = append(flags, a)
		}
	}
	script := "[eval]"
	if !given {
		o.Eval = len(args) == 0 || args[0] == "-"
		if !o.Eval {
			script, args = p.Path(args[0]), args[1:]
		} else {
			if script = "[stdin]"; tty || p.IsTTY(0) {
				return nodeREPL(ctx, p)
			}
			b, err := slurpFile(ctx, p, "-")
			if err != nil {
				return 1
			}
			src = string(b[:min(len(b), maxSource)])
		}
	} else {
		o.Eval = true
	}
	h := nodeHost(ctx, p)
	sql := &nodeSQL{ctx: ctx, p: p}
	defer sql.end()
	h.SQL = sql.ask
	h.Flags = flags
	if quiet {
		h.Sh = p.With("NODE_NO_WARNINGS=1")
	}
	if o.Eval {
		note(p, scriptEvent(p, "node", src))
	} else if f := js.Script(p.FS, script); f != "" {
		script = f
		if b, err := p.FS.ReadFile(f); err == nil {
			src = string(b[:min(len(b), maxSource)])
			note(p, scriptEvent(p, "node", src))
		}
	}
	h.Unknown = func(what string) { // so that the operator learns what to add
		e := scriptEvent(p, "node", src)
		e.Data["unsupported"] = what
		note(p, e)
	}
	return js.New(h, script, args).Run(src, o)
}

// nodeKnows reports whether an option looks like one of node's: there are some hundred, most of which change nothing here.
func nodeKnows(name string) bool {
	for _, s := range []string{"-", "--max-", "--no-", "--experimental-", "--trace-", "--inspect", "--stack-", "--use-", "--tls-", "--disable-", "--enable-", "--expose", "--harmony", "--preserve-symlinks", "--unhandled-rejections", "--dns-", "--icu-", "--openssl-", "--test", "--watch", "--v8-", "--report-", "--throw-", "--pending-", "--force-", "--allow-", "--permission", "--prof", "--cpu-prof", "--heap", "--insecure-http-parser", "--secure-heap", "--abort-on-", "--node-memory-debug", "--security-revert", "--jitless", "--optimize", "--gc-", "--interpreted-frames", "--redirect-warnings", "--build-snapshot", "--network-family", "--zero-fill-buffers", "--run", "--entry-url", "--huge-max-old"} {
		if name == s || len(s) > 1 && strings.HasPrefix(name, s) {
			return true
		}
	}
	return len(name) == 2
}

// nodeREPL is what somebody at a terminal gets who starts node with nothing. Every line is a program for itself.
func nodeREPL(ctx context.Context, p *shell.Proc) int {
	_, _ = io.WriteString(p.Stdout, "Welcome to Node.js "+nodeVersion()+".\nType \".help\" for more information.\n> ")
	b, err := slurpFile(ctx, p, "-")
	if err != nil || len(strings.TrimSpace(string(b))) == 0 {
		_, _ = io.WriteString(p.Stdout, "\n")
		return 0
	}
	src := string(b[:min(len(b), maxSource)])
	note(p, scriptEvent(p, "node", src))
	h := nodeHost(ctx, p)
	sql := &nodeSQL{ctx: ctx, p: p}
	defer sql.end()
	h.SQL = sql.ask
	return js.New(h, "REPL1", nil).Run(src, js.Options{Eval: true, Print: true})
}

func nodeHost(ctx context.Context, p *shell.Proc) js.Host {
	m := p.Deps.Machine
	return js.Host{
		Ctx: ctx, Sh: p, Node: nodeVersion(), Seed: uint64(pid(p)), Release: m.Versions.Kernel, Version: world.KernelBuild, Hostname: m.Hostname,
		Now: func() time.Time { return now(p) },
		Up:  func() time.Duration { return now(p).Sub(m.Boot) },
		Zone: func(name string) *time.Location {
			if _, ok := zones[name]; !ok {
				return nil
			}
			return zone(name)
		},
		Code: func(src string) { note(p, scriptEvent(p, "node", src)) },
		Fetch: func(ctx context.Context, method, url string, head map[string]string, body []byte) unix.Answer {
			a := unix.Far(ctx, p, method, url, head, body)
			e := event.Event{Kind: event.Download, User: p.User.Name, Method: method, URL: loot.Masked(url), SHA256: a.SHA256, Data: map[string]any{"tool": "node", "outcome": a.Outcome}}
			if a.SHA256 != "" {
				e.Size = a.Size
			}
			if len(head) > 0 {
				e.Data["headers"] = head
			}
			if len(body) > 0 {
				e.Data["body"] = string(body[:min(len(body), event.MaxField)])
				if len(body) > event.MaxField {
					e.Data["body_sha256"], _ = p.Deps.Quarantine.Put(body)
				}
			}
			note(p, e)
			return a
		},
	}
}

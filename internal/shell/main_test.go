package shell_test

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The commands themselves belong to other packages. These stand in for them: a few do their job, and the rest only
// have to be there.
func TestMain(m *testing.M) {
	fakes := map[string]shell.Command{
		"cat": func(ctx context.Context, p *shell.Proc) int {
			st := 0
			names := p.Args
			if len(names) == 0 {
				names = []string{"-"}
			}
			for _, a := range names {
				f, err := p.Open(ctx, a)
				if err != nil {
					_, _ = io.WriteString(p.Stderr, "cat: "+a+": No such file or directory\n")
					st = 1
					continue
				}
				_, _ = io.Copy(p.Stdout, f)
				_ = f.Close()
			}
			return st
		},
		"wc": func(_ context.Context, p *shell.Proc) int {
			b, _ := io.ReadAll(p.Stdin)
			_, _ = io.WriteString(p.Stdout, strconv.Itoa(bytes.Count(b, []byte("\n")))+"\n")
			return 0
		},
		"chmod": func(_ context.Context, p *shell.Proc) int {
			for _, a := range p.Args[1:] {
				if p.FS.Chmod(p.Path(a), 0o755) != nil {
					return 1
				}
			}
			return 0
		},
		"mkdir": func(_ context.Context, p *shell.Proc) int {
			return map[bool]int{false: 1}[p.FS.MkdirAll(p.Path(p.Args[len(p.Args)-1]), 0o755) == nil]
		},
		"whoami": func(_ context.Context, p *shell.Proc) int {
			_, _ = io.WriteString(p.Stdout, p.User.Name+"\n")
			return 0
		},
		"sudo": func(ctx context.Context, p *shell.Proc) int {
			root := p.As(p.Account("root"))
			if p.Args[0] == "-i" {
				return root.Exec(ctx, "bash", "-l")
			}
			if p.Args[0] == "-S" {
				_, _ = p.ReadLine()
				p.Args = p.Args[1:]
			}
			return root.Exec(ctx, p.Args[0], p.Args[1:]...)
		},
		"write-file": func(_ context.Context, p *shell.Proc) int {
			b, _ := io.ReadAll(p.Stdin)
			if strings.HasPrefix(p.Args[0], "/tmp/") {
				return map[bool]int{false: 1}[p.FS.WriteFile(p.Args[0], b, 0o644) == nil]
			}
			f, err := p.Create(p.Args[0], false)
			if err != nil {
				return 1
			}
			_, _ = f.Write(b)
			_ = f.Close()
			return 0
		},
		"raw-keys": func(_ context.Context, p *shell.Proc) int {
			defer p.Terminal(true, false)()
			_, _ = io.WriteString(p.Stdout, "ready")
			var got []byte
			for b := make([]byte, 1); !bytes.HasSuffix(got, []byte("q")); got = append(got, b[0]) {
				if n, err := p.Stdin.Read(b); n == 0 || err != nil {
					break
				}
			}
			_, _ = io.WriteString(p.Stdout, strconv.Quote(string(got)))
			return 0
		},
		"hog": hog,
		"twice": func(ctx context.Context, p *shell.Proc) int { // a program that becomes two, and the child does the work
			c, err := p.Fork(ctx, strings.Join(p.Args, " "), func(ctx context.Context, q *shell.Proc) int { return hog(ctx, &shell.Proc{Args: q.Args[1:]}) })
			if err != nil {
				return 1
			}
			defer shell.Idle(ctx)()
			<-c.Done()
			return 0
		},
		"leave-forking": func(ctx context.Context, p *shell.Proc) int { // the program ends, and its child starts others
			_, err := p.Fork(ctx, "child", func(ctx context.Context, q *shell.Proc) int {
				for range 300 {
					if c, err := q.Fork(ctx, "grandchild", func(context.Context, *shell.Proc) int { return 0 }); err == nil {
						back := shell.Idle(ctx)
						<-c.Done()
						back()
					}
				}
				return 0
			})
			return map[bool]int{false: 1}[err == nil]
		},
		"leave-asking": func(ctx context.Context, p *shell.Proc) int { // the program ends before a thread of its asks for the environment
			p.Thread(ctx, func() {
				for range 50 {
					_ = p.With("A=b").Getenv("PATH")
				}
			})
			return 0
		},
		"nohup":      func(ctx context.Context, p *shell.Proc) int { return p.Exec(ctx, p.Args[0], p.Args[1:]...) },
		"crash-test": func(context.Context, *shell.Proc) int { panic("a bug in a command") },
		"env": func(ctx context.Context, p *shell.Proc) int {
			i := 0
			for i < len(p.Args) && strings.Contains(p.Args[i], "=") {
				i++
			}
			q := p.With(p.Args[:i]...)
			if i == len(p.Args) {
				_, _ = io.WriteString(p.Stdout, strings.Join(q.Environ(), "\n")+"\n")
				return 0
			}
			return q.Exec(ctx, p.Args[i], p.Args[i+1:]...)
		},
	}
	for name, run := range fakes {
		if name != "cat" && name != "wc" && name != "whoami" && name != "crash-test" && name != "raw-keys" && name != "env" {
			run = needsArgs(run)
		}
		if _, ok := shell.Lookup(name); !ok {
			shell.Register("/usr/bin/"+name, run)
		}
	}
	for _, name := range strings.Fields(`ls id uname w free lscpu lspci nproc crontab rm cp mv wget curl ps top sed awk
		grep egrep head tail tr cut sort uniq base64 which df uptime chattr pkill passwd chpasswd touch busybox tftp date timeout
		hostname ssh openssl nvidia-smi dd last iptables cksum useradd usermod apt dmidecode`) {
		if _, ok := shell.Lookup(name); !ok {
			shell.Register("/usr/bin/"+name, func(_ context.Context, p *shell.Proc) int {
				if s, ok := map[string]string{"nproc": "224\n", "uname": "Linux\n"}[p.Name]; ok {
					_, _ = io.WriteString(p.Stdout, s)
				}
				return 0
			})
		}
	}
	shell.Quicken()
	os.Exit(m.Run())
}

func needsArgs(run shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if len(p.Args) == 0 || p.Name == "sudo" && p.Args[0] == "-S" && len(p.Args) == 1 {
			return 1
		}
		return run(ctx, p)
	}
}

// host is a machine that several logins can visit.
type host struct {
	t    testing.TB
	deps svc.Deps
	mem  *event.Memory
	stop func()
	src  string
}

// Making the machine is slow, and nothing changes it, so the tests share one.
var machine = sync.OnceValues(func() (svc.Deps, *vfs.Tree) {
	d, _, stop := testkit.Deps()
	stop()
	return d, world.Build(d.Machine, testkit.Now)
})

func newHost(t testing.TB) *host {
	d, tree := machine()
	mem := &event.Memory{}
	d.Bus = event.NewBus("test", mem)
	d.Homes, d.Quarantine = vfs.NewHomes(tree, 16), &quarantine.Store{}
	h := &host{t: t, deps: d, mem: mem, stop: sync.OnceFunc(d.Bus.Close), src: "198.51.100.7:40000"}
	t.Cleanup(h.stop)
	return h
}

func (h *host) options(user string, out, errs io.Writer) shell.Options {
	return shell.Options{Deps: h.deps, Sess: svc.NewSession(h.deps.Bus, "ssh", netip.MustParseAddrPort(h.src), 22), User: user,
		Stdin: strings.NewReader(""), Stdout: out, Stderr: errs, Remote: "198.51.100.7 40000 192.0.2.10 22"}
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// run executes a script as "ssh host script" does. Standard error is in the same stream.
func (h *host) run(src string) (string, int) {
	h.t.Helper()
	var out buffer
	st := h.exec("root", src, "", &out, &out)
	return out.String(), st
}

func (h *host) exec(user, src, stdin string, out, errs io.Writer) int {
	h.t.Helper()
	o := h.options(user, out, errs)
	o.Stdin = strings.NewReader(stdin)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	st := shell.New(o).Run(ctx, src)
	if ctx.Err() != nil {
		h.t.Errorf("%.80q did not finish", src)
	}
	return st
}

// want checks what a script prints and its status.
func (h *host) want(src, out string, status int) {
	h.t.Helper()
	if got, st := h.run(src); got != out || st != status {
		h.t.Errorf("%s\ngot  %d %q\nwant %d %q", src, st, got, status, out)
	}
}

// events closes the bus and returns what was logged of one kind.
func (h *host) events(k event.Kind) []event.Event {
	h.stop()
	return h.mem.Events(k)
}

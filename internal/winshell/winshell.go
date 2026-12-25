// Package winshell is a pretend Windows command prompt and PowerShell. The rules of package shell apply: it is parsers
// and Go functions over an in-memory disk, and there is no path from here to the host.
package winshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	mem "github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// ScriptRun records a script that came encoded, or in a file: its text is in Command.
const ScriptRun event.Kind = "script.run"

// What a login may cost. A line is one Run, or one line at a prompt.
const (
	maxSteps    = 200_000 // commands, loop turns, expressions and blocks of output
	slowAfter   = 20_000  // steps after which a line is slowed down
	maxWork     = 30 * time.Second
	maxLine     = 10 * time.Minute // with sleeping
	maxLineOut  = 8 << 20
	maxTotalOut = 16 << 20
	maxDepth    = 24        // interpreters, scripts and calls inside one another
	maxNest     = 100       // brackets in a line
	maxText     = 1 << 20   // one line, one script, one value
	maxEnv      = 1 << 20   // all variables of an interpreter
	maxPipe     = 4 << 20   // what one side of a pipe may leave for the other
	maxHeap     = 16 << 20  // what the variables of a PowerShell may hold
	maxTyped    = 256 << 10 // typed ahead
)

var slowPause = 20 * time.Millisecond // for every 1000 steps past slowAfter; tests shorten it

// Shell is one Windows login. Use it from one goroutine at a time, except for Resize.
type Shell struct {
	o     shell.Options
	d     svc.Deps
	m     *identity.Machine
	sess  *svc.Session
	h     *host
	disk  *View
	user  winUser
	con   *console
	out   *screen
	errs  *screen
	top   *frame
	b     *budget // of the line that is running
	sent  int64   // output so far
	wrote []written
	nest  int // interactive interpreters inside one another
	now   func() time.Time
	sink  *Sink // of the script that is running, or nil
}

// winUser is who logged in.
type winUser struct {
	name    string // as the machine spells it
	domain  string // the machine's own name for a local account
	home    string
	account *account // nil for a service's identity
	virtual string   // `NT SERVICE\MSSQLSERVER`, `NT AUTHORITY\SYSTEM`
}

// Whole is the name with its domain.
func (u winUser) whole() string {
	if u.virtual != "" {
		return u.virtual
	}
	return u.domain + `\` + u.name
}

// New opens a login. Any name works: "bob", `DOMAIN\bob`, bob@domain, and services' own, such as `NT SERVICE\MSSQLSERVER`.
// powershell starts it in PowerShell instead of cmd.exe.
func New(o shell.Options, powershell bool) *Shell {
	if o.Sess == nil {
		o.Sess = svc.NewSession(o.Deps.Bus, "winshell", netip.AddrPort{}, 0)
	}
	src := o.Sess.Src.Addr()
	s := &Shell{o: o, d: o.Deps, m: o.Deps.Machine, sess: o.Sess, h: hostFor(o.Deps.Machine, src), now: func() time.Time { return time.Now().UTC() }}
	s.disk = &View{fs: s.h.disk.As(0, 0)}
	s.disk.fs.Now = s.now
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.Stderr == nil || o.TTY {
		o.Stderr = o.Stdout
	}
	s.out, s.errs = &screen{s: s, w: o.Stdout}, &screen{s: s, w: o.Stderr}
	s.con = &console{s: s, src: o.Stdin, tty: o.TTY, wake: make(chan struct{})}
	s.Resize(o.Cols, o.Rows)
	s.user = s.login(o.User)
	s.top = s.newFrame(powershell)
	return s
}

// login finds the account a name means, making one, with a profile, for a name the machine does not have.
func (s *Shell) login(name string) winUser {
	name = strings.TrimSpace(name)
	dom, user, ok := strings.Cut(name, `\`)
	if !ok {
		dom, user = "", name
		if u, d, at := strings.Cut(name, "@"); at {
			user, dom = u, strings.SplitN(d, ".", 2)[0]
		}
	}
	if l := strings.ToLower(dom); l == "nt service" || l == "nt authority" {
		return winUser{virtual: strings.ToUpper(dom) + `\` + strings.ToUpper(userName(user)), name: s.m.WinHostname + "$", domain: s.m.WinDomain, home: `C:\Windows\system32\config\systemprofile`}
	}
	user = userName(user)
	domain := strings.EqualFold(dom, s.m.WinDomain) || strings.EqualFold(dom, strings.SplitN(Domain(s.m), ".", 2)[0])
	s.h.mu.Lock()
	var a *account
	for i, x := range s.h.accounts {
		if strings.EqualFold(x.name, user) && x.domain == domain {
			b := *x // others may be reading that one
			a, s.h.accounts[i] = &b, &b
			a.last = s.now()
		}
	}
	if a == nil {
		a = &account{name: user, rid: 1002 + s.m.Seed.Int("win/rid/"+strings.ToLower(user), 90), domain: domain, set: installed(s.m).Add(26 * time.Hour), last: s.now()}
		if domain {
			a.rid += 1100
		}
		if len(s.h.accounts) < maxListed {
			s.h.accounts = append(s.h.accounts, a)
			if !domain {
				s.h.groups["administrators"] = append(s.h.groups["administrators"], a.name)
			}
		}
	}
	s.h.mu.Unlock()
	u := winUser{name: a.name, domain: s.m.WinHostname, account: a, home: `C:\Users\` + a.name}
	if domain {
		u.domain = s.m.WinDomain
	}
	if _, _, err := s.disk.Find(u.home); err != nil {
		for _, d := range []string{"", `\AppData\Local\Temp`, `\AppData\Roaming`, `\Desktop`, `\Documents`, `\Downloads`, `\Music`, `\Pictures`, `\Videos`} {
			_ = s.disk.Mkdir(u.home + d)
		}
		if p, _, err := s.disk.Find(u.home + `\AppData`); err == nil {
			_ = s.disk.fs.Chown(p, -1, attrHidden)
		}
	}
	return u
}

// userName makes an offered name one that Windows would take.
func userName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0xfffd || strings.ContainsRune(`"/\[]:;|=,+*?<>`, r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 20 {
		s = string(r[:20])
	}
	s = strings.Trim(s, ". ")
	if s == "" {
		return "Administrator"
	}
	return s
}

// frame is one interpreter's state: a cmd.exe or a PowerShell, with its own variables and directories.
type frame struct {
	*Shell
	env     map[string]string // by upper-case name
	names   map[string]string // the case each name was written in
	size    int
	drive   byte
	dirs    map[byte]string // the directory on each drive, as `C:\Users`
	pushed  []string
	noEcho  bool
	delayed bool // !VAR! works
	code    int  // ERRORLEVEL
	depth   int
	script  *batch
	loop    map[byte]string // FOR variables
	title   string
	prompt  string
	ps      *psState // nil for cmd.exe
	quit    bool
}

func (s *Shell) newFrame(powershell bool) *frame {
	f := &frame{Shell: s, env: map[string]string{}, names: map[string]string{}, drive: 'C', dirs: map[byte]string{'C': s.user.home, 'D': `D:\`}, prompt: "$P$G"}
	if s.user.virtual != "" {
		f.dirs['C'] = `C:\Windows\system32`
	}
	home := s.user.home
	tmp := home + `\AppData\Local\Temp`
	if s.user.virtual != "" {
		tmp = `C:\Windows\TEMP`
	}
	for _, kv := range [][2]string{
		{"ALLUSERSPROFILE", `C:\ProgramData`}, {"APPDATA", home + `\AppData\Roaming`}, {"CommonProgramFiles", `C:\Program Files\Common Files`},
		{"CommonProgramFiles(x86)", `C:\Program Files (x86)\Common Files`}, {"COMPUTERNAME", s.m.WinHostname}, {"ComSpec", `C:\Windows\system32\cmd.exe`},
		{"CUDA_PATH", `C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA\v13.0`}, {"DriverData", `C:\Windows\System32\Drivers\DriverData`}, {"HOMEDRIVE", "C:"},
		{"HOMEPATH", home[2:]}, {"LOCALAPPDATA", home + `\AppData\Local`}, {"LOGONSERVER", `\\` + s.m.WinHostname}, {"NUMBER_OF_PROCESSORS", fmt.Sprint(cpuLogic)}, {"OS", "Windows_NT"},
		{"Path", `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\;C:\Windows\System32\OpenSSH\;C:\Program Files\PowerShell\7\;C:\Program Files\Git\cmd;C:\Program Files\Python312\;` + home + `\AppData\Local\Microsoft\WindowsApps;`},
		{"PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"}, {"PROCESSOR_ARCHITECTURE", "AMD64"},
		{"PROCESSOR_IDENTIFIER", "Intel64 Family 6 Model 143 Stepping 8, GenuineIntel"}, {"PROCESSOR_LEVEL", "6"}, {"PROCESSOR_REVISION", "8f08"},
		{"ProgramData", `C:\ProgramData`}, {"ProgramFiles", `C:\Program Files`}, {"ProgramFiles(x86)", `C:\Program Files (x86)`}, {"ProgramW6432", `C:\Program Files`},
		{"PSModulePath", `C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules`}, {"PUBLIC", `C:\Users\Public`},
		{"SystemDrive", "C:"}, {"SystemRoot", `C:\Windows`}, {"TEMP", tmp}, {"TMP", tmp}, {"USERDOMAIN", s.user.domain}, {"USERNAME", s.user.name},
		{"USERPROFILE", home}, {"windir", `C:\Windows`},
	} {
		f.setenv(kv[0], kv[1])
	}
	if p := strings.Fields(s.o.Remote); len(p) == 4 {
		f.setenv("SSH_CONNECTION", s.o.Remote)
		f.setenv("SSH_CLIENT", p[0]+" "+p[1]+" "+p[3])
	}
	for k, v := range s.o.Env {
		f.setenv(k, v)
	}
	if powershell {
		f.ps = newPS("5")
	}
	return f
}

// child is a new interpreter started from this one.
func (f *frame) child() *frame {
	c := *f
	c.env, c.names, c.dirs = maps.Clone(f.env), maps.Clone(f.names), maps.Clone(f.dirs)
	c.pushed, c.script, c.loop, c.ps = nil, nil, nil, nil
	c.noEcho, c.delayed, c.quit, c.code = false, false, false, 0
	if c.depth++; c.depth > maxDepth {
		panic(halt{errKilled})
	}
	return &c
}

func (f *frame) getenv(k string) string { return f.env[strings.ToUpper(k)] }

// setenv sets a variable, or removes it when v is empty. It reports whether there was room.
func (f *frame) setenv(k, v string) bool {
	u := strings.ToUpper(k)
	if u == "" || len(k)+len(v) > 32767 {
		return false
	}
	old, had := f.env[u]
	size := f.size + len(v) - len(old)
	if !had {
		size += len(u) + 64
	}
	switch {
	case v == "":
		if had {
			f.size -= len(old) + len(u) + 64
		}
		delete(f.env, u)
		delete(f.names, u)
		return had
	case size > maxEnv:
		return false
	}
	f.size = size
	f.env[u] = v
	if !had {
		f.names[u] = k
	}
	return true
}

func (f *frame) cwd() string { return f.dirs[f.drive] }

// halt is panicked to end a line from however deep inside it: its budget is spent, the client has gone, or Ctrl-C.
type halt struct{ why error }

var (
	errKilled    = errors.New("killed")
	errInterrupt = errors.New("interrupt")
	errGone      = errors.New("client gone")
)

type budget struct {
	ctx   context.Context
	steps int
	out   int64
	made  int // bytes of values since they were last added up
	held  int // that were charged then
	kept  int // bytes of values that commands gave
	turn  *mem.Runner
	rest  func() // turnOver
	start time.Time
	idle  time.Duration // spent asleep, or in a prompt inside this line
	traces
}

// turnOver lets others run when it is their turn.
func (b *budget) turnOver() {
	if !b.turn.Due() {
		return
	}
	at := time.Now()
	b.turn.Leave()
	b.turn.Enter(b.ctx)
	b.idle += time.Since(at)
}

// tick charges n steps and ends the line when it may not go on.
func (b *budget) tick(n int) {
	if err := b.ctx.Err(); err != nil {
		panic(halt{context.Cause(b.ctx)})
	}
	_ = mem.RestBy(b.ctx, b.rest)
	before := b.steps
	b.steps += n
	wall := time.Since(b.start)
	if b.steps > maxSteps || wall-b.idle > maxWork || wall > maxLine+b.idle {
		panic(halt{errKilled})
	}
	if b.steps > slowAfter && b.steps/1000 != before/1000 {
		b.sleep(slowPause)
	}
}

// sleep waits, unless the line is ended meanwhile.
func (b *budget) sleep(d time.Duration) {
	at := time.Now()
	left := maxLine - time.Since(b.start)
	b.turn.Leave()
	defer b.turn.Enter(b.ctx)
	t := time.NewTimer(min(d, max(left, 0)))
	defer t.Stop()
	select {
	case <-t.C:
	case <-b.ctx.Done():
		panic(halt{context.Cause(b.ctx)})
	}
	b.idle += time.Since(at)
	if d > left {
		panic(halt{errKilled})
	}
}

// screen counts what goes to the client.
type screen struct {
	s *Shell
	w io.Writer
}

func (o *screen) Write(p []byte) (int, error) {
	o.s.sent += int64(len(p))
	if o.s.sent > maxTotalOut {
		panic(halt{errKilled})
	}
	if b := o.s.b; b != nil {
		if b.out += int64(len(p)); b.out > maxLineOut {
			panic(halt{errKilled})
		}
		b.tick(1 + len(p)/4096)
	}
	if _, err := o.w.Write(p); err != nil {
		panic(halt{errGone})
	}
	return len(p), nil
}

// line runs do under its own budget. gone is true when the client has left, or the login's output is spent.
func (s *Shell) line(ctx context.Context, do func()) (gone bool) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	old, began := s.b, time.Now()
	s.b = &budget{ctx: ctx, start: began, turn: s.d.Budget.Turns().Runner(s.sess.Src.Addr())}
	s.b.rest = s.b.turnOver
	s.b.turn.Enter(ctx)
	restore := s.con.interrupts(func() { cancel(errInterrupt) })
	defer func() {
		restore()
		s.b.turn.Leave()
		mem.From(ctx).Release(int64(s.b.held)) // before the next line, which starts from nothing
		s.b = old
		if old != nil {
			old.idle += time.Since(began)
		}
		switch p := recover().(type) {
		case nil:
		case halt:
			gone = errors.Is(p.why, errGone) || s.sent > maxTotalOut || !errors.Is(p.why, errInterrupt) && !errors.Is(p.why, errKilled)
			if errors.Is(p.why, errInterrupt) {
				gone = s.say("^C\r\n")
			}
		default:
			s.sess.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(p), "stack": string(debug.Stack())}})
		}
	}()
	defer func() { s.salvage(ctx, &s.b.traces) }()
	do()
	return false
}

// say writes outside a line, reporting whether the client has gone.
func (s *Shell) say(text string) (gone bool) {
	if s.sent += int64(len(text)); s.sent > maxTotalOut {
		return true
	}
	_, err := io.WriteString(s.out.w, text)
	return err != nil
}

// Chdir goes to a directory without a command, when there is one of that name.
func (s *Shell) Chdir(dir string) {
	f := s.top
	if len(dir) > 260 || strings.Count(dir, "%") > 8 {
		return
	}
	if dir = f.percent(dir); len(dir) < 3 || dir[1] != ':' {
		return
	}
	if p, i, err := s.disk.Find(dir); err == nil && i.Mode.IsDir() {
		w := WinPath(p)
		f.drive = w[0]
		f.dirs[f.drive] = w
	}
}

// Run evaluates one command line and returns its exit code.
func (s *Shell) Run(ctx context.Context, src string) int {
	f := s.top
	f.code, f.quit = 0, false
	s.eval(ctx, f, src)
	f.quit = false
	return f.code
}

// eval runs and records a line.
func (s *Shell) eval(ctx context.Context, f *frame, src string) (gone bool) {
	at, wall, dir := s.now(), time.Now(), f.cwd()
	src = strings.TrimRight(src, "\r\n")
	whole, over := src, len(src) > maxText
	if over {
		src = src[:maxText]
	}
	end := s.sess.Begin(event.Event{Kind: event.Command, User: s.user.whole(), Persona: "windows", Command: src})
	defer end()
	gone = s.line(ctx, func() {
		switch {
		case over:
			f.code = 1
			_, _ = io.WriteString(s.errs, "The input line is too long.\r\n")
		case f.ps != nil:
			f.runPS(src, s.con, s.out, s.errs)
		default:
			f.runCmd(src, stdio{s.con, s.out, s.errs})
		}
	})
	s.sweep()
	if strings.TrimSpace(src) == "" {
		return gone
	}
	s.mark(src)
	name := "cmd"
	if f.ps != nil {
		name = "powershell"
	}
	e := event.Event{Kind: event.Command, Time: at, User: s.user.whole(), Persona: "windows", Command: src,
		Data: map[string]any{"status": f.code, "duration_ms": time.Since(wall).Milliseconds(), "cwd": dir, "shell": name}}
	if s.o.TTY {
		e.Data["tty"] = true
	}
	if len(whole) > event.MaxField { // the event has the beginning, and the sample all of it
		e.SHA256, _ = s.d.Quarantine.Put([]byte(whole))
		e.Size = int64(len(whole))
	}
	if s.o.OnCommand == nil || s.o.OnCommand(&e) {
		s.sess.Log(e)
	}
	return gone
}

// marks are words in a command that say what kind of attacker this is.
var marks = []struct{ text, tag string }{
	{"xmrig", "miner"}, {"stratum+", "miner"}, {"c3pool", "miner"}, {"moneroocean", "miner"}, {"nicehash", "miner"}, {"nbminer", "miner"}, {"nvidia-smi", "gpu-interest"},
	{"vssadmin delete", "ransomware"}, {"shadowcopy delete", "ransomware"}, {"recoveryenabled no", "ransomware"}, {"mimikatz", "credential-theft"}, {`config\sam`, "credential-theft"},
	{`hklm\sam`, "credential-theft"}, {"comsvcs", "credential-theft"}, {"set-mppreference", "defence-evasion"}, {"add-mppreference", "defence-evasion"}, {"schtasks /create", "persistence"},
	{`currentversion\run`, "persistence"}, {"net user", "accounts"}, {"tcpclient", "reverse-shell"},
}

func (s *Shell) mark(text string) {
	text = strings.ToLower(text)
	for _, m := range marks {
		if strings.Contains(text, m.text) {
			s.sess.Tag(m.tag)
		}
	}
}

func (s *Shell) log(e event.Event) {
	if e.User == "" {
		e.User = s.user.whole()
	}
	e.Persona = "windows"
	s.sess.Log(e)
}

// written is a file a line has made, recorded once the line is over.
type written struct{ path, via string }

func (s *Shell) wroteFile(path, via string) {
	if len(s.wrote) < maxListed {
		s.wrote = append(s.wrote, written{path, via})
	}
}

// sweep records and keeps the files a line made.
func (s *Shell) sweep() {
	done := map[string]bool{}
	for _, w := range s.wrote {
		i, err := s.disk.fs.Stat(w.path)
		if err != nil || done[w.path] || len(i.Data) == 0 || i.Size > 0 {
			continue
		}
		done[w.path] = true
		s.Uploaded(w.path, i.Data, w.via)
	}
	s.wrote = nil
}

// Uploaded records a file that came to be on the disk at path, the first time this source makes it.
func (s *Shell) Uploaded(path string, b []byte, via string) { uploaded(s.d, s.sess, s.h, path, b, via) }

// Uploaded is for services that write to the Disk themselves.
func Uploaded(d svc.Deps, sess *svc.Session, path string, b []byte, via string) {
	uploaded(d, sess, hostFor(d.Machine, sess.Src.Addr()), path, b, via)
}

func uploaded(d svc.Deps, sess *svc.Session, h *host, path string, b []byte, via string) {
	if len(b) == 0 || !h.fresh(path, b) {
		return
	}
	sum, saved := d.Quarantine.Put(b)
	sess.Log(event.Event{Kind: event.FileUpload, Persona: "windows", File: WinPath(path), SHA256: sum, Size: int64(len(b)),
		Data: map[string]any{"via": via, "saved": saved}})
}

// The next few are for services that reach the service manager without a command line, as psexec and its kind do.

// ServiceStatus tells whether the machine has a service, and whether it runs.
func (s *Shell) ServiceStatus(name string) (known, running bool) {
	x := s.h.service(name)
	return x != nil, x != nil && x.running
}

// AddService makes one that runs a command line, and records it.
func (s *Shell) AddService(name, display, run string, auto bool) {
	s.top.addService(name, display, run, auto)
}

// StartService runs its command line. started is false for all but Windows' own, since what an attacker installs is
// never a real service.
func (s *Shell) StartService(ctx context.Context, name string) (started bool) {
	s.line(ctx, func() {
		if x := s.h.service(name); x != nil {
			started = x.running || s.top.startService(x)
		}
	})
	s.sweep()
	return started
}

// StopService stops one.
func (s *Shell) StopService(ctx context.Context, name string) {
	s.line(ctx, func() {
		if x := s.h.service(name); x != nil && !x.guarded && x.running {
			s.top.stopService(x)
		}
	})
}

// DeleteService removes one.
func (s *Shell) DeleteService(name string) { s.top.dropService(name) }

// Interactive shows the banner and a prompt until exit. On a terminal it edits lines itself. Without one it writes the
// prompt and each command it reads, as cmd.exe does when its input is a pipe.
func (s *Shell) Interactive(ctx context.Context) int {
	s.interact(ctx, s.top)
	return s.top.code
}

const (
	cmdBanner = "Microsoft Windows [Version " + Build + "]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\n"
	psBanner  = "Windows PowerShell\r\nCopyright (C) Microsoft Corporation. All rights reserved.\r\n\r\nInstall the latest PowerShell for new features and improvements! https://aka.ms/PSWindows\r\n\r\n"
	ps7Banner = "PowerShell " + ps7Version + "\r\n"
)

// interact is one interpreter at a prompt. It reports whether the client has gone.
func (s *Shell) interact(ctx context.Context, f *frame) (gone bool) {
	s.nest++
	defer func() { s.nest-- }()
	banner := cmdBanner
	switch {
	case f.ps != nil && f.ps.core:
		banner = ps7Banner
	case f.ps != nil:
		banner = psBanner
	}
	if s.o.TTY && f.title == "" && f.ps == nil {
		banner = "\x1b]0;C:\\Windows\\system32\\cmd.exe\x07" + banner
	}
	if s.say(banner) {
		return true
	}
	for !f.quit {
		p := f.promptText()
		if s.say(p) {
			return true
		}
		src, err := s.con.readLine(ctx, true)
		if errors.Is(err, errInterrupt) {
			if s.say("^C\r\n") {
				return true
			}
			continue
		}
		if !s.o.TTY && (src != "" || err == nil) && s.say(src+"\r\n") {
			return true
		}
		if err != nil && src == "" {
			return ctx.Err() != nil
		}
		if f.ps != nil {
			// A line that ends inside brackets goes on at a ">>" prompt.
			for n := 0; n < 500 && len(src) < 64<<10 && psUnfinished(src); n++ {
				if s.say(">> ") {
					return true
				}
				more, err := s.con.readLine(ctx, true)
				if err != nil {
					src = ""
					break
				}
				src += "\n" + more
			}
		} else {
			for n := 0; n < 500 && len(src) < maxText && cmdUnfinished(src); n++ {
				if s.say("More? ") {
					return true
				}
				more, err := s.con.readLine(ctx, true)
				if err != nil {
					src = ""
					break
				}
				src += "\n" + more
			}
		}
		if s.eval(ctx, f, src) {
			return true
		}
		if f.ps == nil && !f.quit && s.say("\r\n") {
			return true
		}
	}
	return false
}

func (f *frame) promptText() string {
	if f.ps != nil {
		return "PS " + f.cwd() + "> "
	}
	var b strings.Builder
	for i := 0; i < len(f.prompt); i++ {
		c := f.prompt[i]
		if c != '$' || i+1 == len(f.prompt) {
			b.WriteByte(c)
			continue
		}
		i++
		switch f.prompt[i] | 0x20 {
		case 'p':
			b.WriteString(f.cwd())
		case 'g':
			b.WriteByte('>')
		case 'l':
			b.WriteByte('<')
		case 'n':
			b.WriteByte(f.drive)
		case 'd':
			b.WriteString(f.now().Format("Mon 01/02/2006"))
		case 't':
			b.WriteString(clock(f.now()))
		case 'v':
			b.WriteString("Microsoft Windows [Version " + Build + "]")
		case 's':
			b.WriteByte(' ')
		case 'e':
			b.WriteByte(27)
		case '_' | 0x20:
			b.WriteString("\r\n")
		case '$' | 0x20:
			b.WriteByte('$')
		}
	}
	return b.String()
}

// clock is %TIME%.
func clock(t time.Time) string {
	return fmt.Sprintf("%2d:%02d:%02d.%02d", t.Hour(), t.Minute(), t.Second(), t.Nanosecond()/1e7)
}

// Resize tells the shell its terminal changed size.
func (s *Shell) Resize(cols, rows int) {
	if cols > 0 && rows > 0 && cols <= 1000 && rows <= 1000 {
		s.con.resize(cols, rows)
	}
}

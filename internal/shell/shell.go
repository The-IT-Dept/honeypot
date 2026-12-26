// Package shell is a pretend Unix shell. It parses real shell syntax and evaluates it over an in-memory file system,
// calling Go functions for commands. Nothing in this package, or in one that registers a command, may import os/exec,
// os, net or syscall's process calls (internal/safety has the test): there is no path from here to the host.
package shell

import (
	"context"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// User is a pretend account.
type User struct {
	Name     string
	UID, GID int
	Home     string
	Shell    string
	Groups   []string
}

// Sys is what the commands of one login share.
type Sys struct {
	Deps  svc.Deps
	Sess  *svc.Session
	User  User
	FS    *vfs.FS
	Start time.Time
	TTY   string // "pts/0", or "" without a terminal
	Now   func() time.Time
	Procs *Procs

	mu         sync.Mutex
	cols, rows int
	bare       bool     // in a container
	parent     *Sys     // the login this one was made from (sudo, su), which knows the terminal's size
	visit      *visitor // what is remembered about the source between logins
	mask       uint32   // the umask, exclusive-or 022
	login      bool     // sshd or login let the visitor in, and no service of the machine's
	number     string   // logind's for the login, if somebody has given it one
	group      string   // see cgroup
}

func (s *Sys) umask() uint32 { return s.mask ^ 0o22 }

// forProcess is s as p sees it: with its own /proc/self and umask.
func (s *Sys) forProcess(p *process, umask uint32) *Sys {
	ufs := *s.FS
	if p != nil {
		ufs.Live = procFS{procs: s.Procs, self: p, files: ufs.Overlay(), machine: s.Deps.Machine, sys: s, groups: &cgroups{}}
	}
	c := &Sys{Deps: s.Deps, Sess: s.Sess, User: s.User, FS: &ufs, Start: s.Start, TTY: s.TTY, Now: s.Now, Procs: s.Procs,
		parent: s.first(), visit: s.visit, mask: umask ^ 0o22}
	c.watched(&ufs)
	return c
}

// first is the parent for one made from s: the login itself, and not what came between, which a program that changes its
// user back and forth would pile up for ever.
func (s *Sys) first() *Sys {
	if s.parent != nil {
		return s.parent
	}
	return s
}

// Size is the terminal's size, 80 by 24 without one.
func (s *Sys) Size() (cols, rows int) {
	if s.parent != nil {
		return s.parent.Size()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cols <= 0 || s.rows <= 0 {
		return 80, 24
	}
	return s.cols, s.rows
}

// Proc is a running command.
type Proc struct {
	*Sys
	PID    int      // 0 in some unit tests
	Name   string   // as typed: argv[0]
	Args   []string // without argv[0]
	Dir    string   // working directory
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Getenv reads the environment, Environ lists it as KEY=value, sorted.
	Getenv  func(string) string
	Environ func() []string
	// Sh is the shell running it, for commands that run others (sh, xargs, sudo). It is nil in some unit tests.
	Sh *Shell

	// Unit is that of systemd's whose program it is: see Serve.
	Unit string

	// Entry is set for what docker run and docker exec start: its parent is none that the container could see.
	Entry Entrance

	fds fdTable // the descriptors above 2 that it was given, which programs it runs get too; it only reads them
	ash bool    // it is busybox, whose sh has messages of its own
}

// Entrance is how a program comes into a container.
type Entrance int

// What is not of a container has the first, docker exec the second, and docker run, whose program is process 1, the third.
const (
	NoEntrance Entrance = iota
	FromOutside
	AsInit
)

// Path resolves an argument against the working directory.
func (p *Proc) Path(arg string) string { return vfs.Abs(p.Dir, arg) }

// Command is a program. It returns the exit status, writes only to p, and must return soon after ctx ends. It must not
// allocate in proportion to a number an attacker gave (seq 1e12, head -c 10T): stream, and stop on a write error,
// which is how a command learns its output limit is spent.
type Command func(ctx context.Context, p *Proc) int

// Entry is a registered command.
type Entry struct {
	Run Command
	// Path is where it is installed; the world puts a binary there.
	Path string
	// Builtin commands are found without a file (cd, export are the engine's own; this is for echo, printf, test…).
	Builtin bool
}

var commands = map[string]Entry{}

// Register installs a command at path, under the path's base name and any other names (which become links to it).
func Register(path string, run Command, names ...string) {
	register(Entry{Run: run, Path: path}, base(path), names)
}

// RegisterBuiltin installs a command the shell finds without looking at PATH. It also exists as a file at path when
// path is not empty.
func RegisterBuiltin(name, path string, run Command) {
	register(Entry{Run: run, Path: path, Builtin: true}, name, nil)
}

func register(e Entry, name string, more []string) {
	for _, n := range append([]string{name}, more...) {
		if _, dup := commands[n]; dup {
			panic("shell: two commands named " + n)
		}
		commands[n] = e
	}
}

func base(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

// Lookup finds a command by base name.
func Lookup(name string) (Entry, bool) { e, ok := commands[name]; return e, ok }

// Names lists the registered commands.
func Names() []string {
	out := make([]string, 0, len(commands))
	for k := range commands {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Process is a line of ps.
type Process struct {
	PID, PPID int
	User      string
	TTY       string // "?" for none
	Stat      string
	Start     time.Time
	CPU, MEM  float64
	VSZ, RSS  int64 // KiB
	Time      time.Duration
	Args      string // the command line
	Exe, Dir  string // what file a program is that nobody here runs, and where it was started
	Comm      string // its name, if it told one: world.Name has it for all
	CUDA      string // CUDA_VISIBLE_DEVICES when it started
	Cgroup    string // of one that nothing here runs, below /sys/fs/cgroup
	Threads   int    // 0 when nothing says
}

// Shared is how much of its memory is that of files, in KiB: most of a small program, and less of a large one.
func (x Process) Shared() int64 {
	if x.RSS < 16<<10 {
		return x.RSS * 7 / 10 &^ 3
	}
	return x.RSS * 3 / 10 &^ 3
}

// Procs is the process table one login sees: the machine's own, and what the attacker started.
type Procs struct {
	mu          sync.Mutex
	next        int
	clock       int // where the machine's own forks had taken the numbers when the last one was given
	born        int // how many the machine had when the table was made
	base, extra int // how many of list are the machine's own, and how many nothing here runs
	list        []Process
	running     map[int]*process
	small       bool            // a persona with few process numbers
	fresh       bool            // a PID namespace, whose numbers begin at 1 and move only with its own processes
	stood       map[int]Process // the machine's own whose places are taken by what runs here: process 1, and services
	grips       map[gripper]grips
	plays       map[int]*Play // the programs that are acted out, by number
	others      []int32       // the numbers of the machine's own, in place of list: see rest
}

// NewProcs returns a table holding list.
func NewProcs(list []Process) *Procs {
	if cap(list) > len(list)+16 { // it stays
		list = slices.Clone(list)
	}
	ps := &Procs{list: list, born: len(list), base: len(list), next: 1000, running: map[int]*process{}}
	for _, x := range list {
		ps.next = max(ps.next, x.PID+1)
	}
	ps.next += 7411
	return ps
}

// NewNamespace is NewProcs for a container.
func NewNamespace(list []Process) *Procs {
	ps := NewProcs(list)
	ps.next, ps.fresh = 1, true
	for _, x := range list {
		ps.next = max(ps.next, x.PID)
	}
	return ps
}

// List returns a copy, in PID order.
func (ps *Procs) List() []Process {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	out := slices.Clone(ps.list)
	slices.SortFunc(out, func(a, b Process) int { return a.PID - b.PID })
	return out
}

// Add starts a pretend process and returns its PID. At most 1024 are kept.
func (ps *Procs) Add(x Process) int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.insert(x, ps.clock, nil)
}

// Served is the environment of the service that runs what a session starts, and the directory that it is in. It is not ok
// for somebody who has logged in, or who is another user than the service. The world package sets it.
var Served = func(*Sys) (env []string, dir string, ok bool) { return nil, "", false }

// BaseProcesses makes the machine's own processes. The world package sets it.
var BaseProcesses = func(*Sys) []Process { return nil }

// Built finds what runs a program that was compiled on the machine, or nil. The package that has the compiler sets it.
var Built = func([]byte) Command { return nil }

// OnWrite, if set, is told of each file that a session changed: by a redirection, once it is closed, or by a command
// through the FS it was given. The package that records what lets an attacker back in sets it.
var OnWrite func(s *Sys, path string)

// OnRun, if set, is told of each line before it is run.
var OnRun func(s *Sys, line string)

// OnFile, if set, is told of each file with content that the visitor made, once they are done with it: when a line has
// passed without a change to it, when it is given a mode or another name, just before it goes, and at the end of the
// session. The package that records what attackers bring sets it.
var OnFile func(s *Sys, w vfs.Written)

// Settle tells OnFile of what the visitor is done with.
func (s *Sys) Settle(when vfs.When) {
	if OnFile != nil {
		for _, w := range s.overlay().Settled(s.Sess, when) {
			OnFile(s, w)
		}
	}
}

// watched has f tell OnWrite of what is written through it, and note it for OnFile.
func (s *Sys) watched(f *vfs.FS) {
	if OnFile != nil {
		f.By, f.OnLost = s.Sess, func(w vfs.Written) { OnFile(s, w) }
	}
	if OnWrite != nil {
		f.OnWrite = func(p string, _ *vfs.Node) { s.wrote(p) }
	}
}

// wrote is for a file that was written through quiet.
func (s *Sys) wrote(path string) {
	if Tuned != nil && (strings.HasPrefix(path, "/proc/sys/") || strings.HasPrefix(path, "/sys/")) {
		Tuned(s, path)
	}
	if OnWrite != nil {
		OnWrite(s, path)
	}
}

// quiet is f without its OnWrite, for a file that is written in pieces.
func quiet(f *vfs.FS) *vfs.FS {
	g := *f
	g.OnWrite = nil
	return &g
}

// Dial connects /dev/tcp and /dev/udp to a port of this machine, which is another part of the honeypot. It returns nil
// without an error for an address that is somewhere else: there is no way to reach it. The package that knows of ports
// the network does not reach may set a better one.
var Dial = func(ctx context.Context, s *Sys, proto, host, port string) (io.ReadWriteCloser, error) {
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil && host != "localhost" && host != s.Deps.Machine.Hostname {
		if !strings.Contains(host, ".") || strings.HasSuffix(host, ".invalid") {
			return nil, ErrNoHost
		}
		return nil, nil
	}
	if a = a.Unmap(); err == nil && !a.IsLoopback() && !a.IsUnspecified() && a != s.Deps.Machine.PrivateIP {
		return nil, nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if proto == "udp" {
		return nil, nil
	}
	if err != nil || n == 0 {
		return nil, syscall.ECONNREFUSED
	}
	c, err := svc.DialLocal(ctx, s.Sess, uint16(n))
	if err != nil { // not a nil net.Conn in an interface
		return nil, err
	}
	return c, nil
}

// Lost says how long a connection is tried to an address that Dial knows no way to, and how that ends.
var Lost = func(s *Sys, host string) (time.Duration, error) { return connectWait, syscall.EHOSTUNREACH }

// Connect is how a program opens a TCP connection. Nothing is sent to an address that is somewhere else: the network
// has no way there, which takes as long to say for every program, or limit if that is shorter and not 0.
func (p *Proc) Connect(ctx context.Context, host, port string, limit time.Duration) (io.ReadWriteCloser, error) {
	c, err := Dial(ctx, p.Sys, "tcp", host, port)
	if c != nil || err != nil {
		return c, err
	}
	wait, err := Lost(p.Sys, host)
	if limit > 0 && limit < wait {
		p.Sleep(ctx, limit)
		return nil, syscall.ETIMEDOUT
	}
	p.Sleep(ctx, wait)
	return nil, err
}

// Zone finds the time zone that $TZ names. The package with the date command knows more of them than this.
var Zone = func(name string) *time.Location { return time.UTC }

// Options opens a login.
type Options struct {
	Deps svc.Deps
	Sess *svc.Session
	User string // any name works; root and the accounts in /etc/passwd get their own homes
	Env  map[string]string
	Dir  string   // where it begins, in place of the user's home
	Bare []string // the whole environment of a command in a container, where a login's has more
	Init bool     // what is run is process 1, in place of the one that stood for it
	// Within says that a service of the machine's does by itself what is run, and does not start it: it has the service's
	// number and environment, and stands in the table in place of the service while it runs.
	Within bool
	// Few are the variables of a service's environment that it lets what is run have. Nil is all of them.
	Few []string
	// Ungreeted is a terminal that a program opened, not sshd or login, which print the message of the day. Plain is one
	// whose shell the program did not even ask to be a login shell.
	Ungreeted, Plain bool
	// TTY makes it a terminal session of Cols by Rows; otherwise it is an exec request.
	TTY        bool
	Line       string // the name of the terminal; empty for pts/0
	Cols, Rows int
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	// Stays is set below sshd and its like: Run and Interactive return when ctx ends, since the client has gone, and what
	// they ran goes on without it. See stay.go. What is put in the background always does.
	Stays bool
	// Paced says that Stdout is a connection, which has a pace of its own: how much goes there has no other limit, since
	// it is held nowhere.
	Paced bool
	// Mute is a login that does not tell of the last one, as that of a small device.
	Mute bool
	// Life ends everything that the login starts, as the end of a container does. Without one, what a container's shell
	// starts ends with ctx, and on the machine only its own limits end it.
	Life context.Context
	// Remote is the peer as "ip port ip port", for SSH_CONNECTION; empty for none.
	Remote string
	// OnStart, when set, is called once the shell is in the process table and has not run anything.
	OnStart func()
	// PID is that of sshd's process for it, as the logs have it; 0 for whichever is next.
	PID int
	// Last is when the user was here before and from where, as the logs have it: "Wed Dec 23 04:41:07 2026 from
	// 198.51.100.7". Empty for what the shell remembers.
	Last string
	// OnCommand, when set, sees the record of each command line just before it is logged. It may change the event (a
	// different Data field, a tag) or return false to leave the logging to the service. It is called on the goroutine
	// that ran the line, once for a line, after the line has finished, and also for lines cut short by a disconnect.
	OnCommand func(e *event.Event) bool
	// Commands are a persona's own programs, by name. They stand in front of the machine's, builtins included, wherever
	// a command is run: at the prompt, in $(…), and in a script that is run by its path.
	Commands map[string]Command
	// Processes are what runs on a persona before anybody logs in, in place of the server's.
	Processes []Process
	// CPU is the ELF machine a persona's processor runs, by its name in machines; empty for the server's x86.
	CPU string

	Window bool // a terminal of an X display, or of screen's or tmux's, which no sshd serves and which greets nobody
}

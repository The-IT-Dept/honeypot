// Package shell is a pretend Unix shell. It parses real shell syntax and evaluates it over an in-memory file system,
// calling Go functions for commands. Nothing in this package, or in one that registers a command, may import os/exec,
// os, net or syscall's process calls (internal/safety has the test): there is no path from here to the host.
package shell

import (
	"context"
	"io"
	"sort"
	"sync"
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
	parent     *Sys     // the login this one was made from (sudo, su), which knows the terminal's size
	visit      *visitor // what is remembered about the source between logins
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
}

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
	sort.Strings(out)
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
}

// Procs is the process table one login sees: the machine's own, and what the attacker started.
type Procs struct {
	mu   sync.Mutex
	next int
	list []Process
	stop map[int]func() // ends the pretend process with this PID, if it is really running something
}

// NewProcs returns a table holding list.
func NewProcs(list []Process) *Procs {
	p := &Procs{list: list, next: 1000}
	for _, x := range list {
		p.next = max(p.next, x.PID+1)
	}
	p.next += 7411
	return p
}

// List returns a copy, in PID order.
func (p *Procs) List() []Process {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := append([]Process(nil), p.list...)
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// Add starts a pretend process and returns its PID. At most 256 are kept.
func (p *Procs) Add(x Process) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next += 1 + len(p.list)%3
	x.PID = p.next
	if len(p.list) < 1024 {
		p.list = append(p.list, x)
	}
	return x.PID
}

// Kill removes a process, reporting whether it was there.
func (p *Procs) Kill(pid int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.list {
		if p.list[i].PID == pid {
			p.list = append(p.list[:i], p.list[i+1:]...)
			if f := p.stop[pid]; f != nil {
				delete(p.stop, pid)
				f()
			}
			return true
		}
	}
	return false
}

// BaseProcesses makes the machine's own processes. The world package sets it.
var BaseProcesses = func(*Sys) []Process { return nil }

// Options opens a login.
type Options struct {
	Deps svc.Deps
	Sess *svc.Session
	User string // any name works; root and the accounts in /etc/passwd get their own homes
	Env  map[string]string
	// TTY makes it a terminal session of Cols by Rows; otherwise it is an exec request.
	TTY        bool
	Cols, Rows int
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	// Remote is the peer as "ip port ip port", for SSH_CONNECTION; empty for none.
	Remote string
	// OnCommand, when set, sees the record of each command line just before it is logged. It may change the event (a
	// different Data field, a tag) or return false to leave the logging to the service. It is called on the goroutine
	// that ran the line, once for a line, after the line has finished, and also for lines cut short by a disconnect.
	OnCommand func(e *event.Event) bool
}

package winshell

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// This is the machine for services through which it is managed from outside, without a command line: what the shell's
// own programs show, in the form of structures.

// Service is one of the service manager's.
type Service struct {
	Name, Display, Path, User string
	Auto, Running, Guarded    bool // guarded ones cannot be changed
	PID                       int
}

// Services are all of them, by name.
func (s *Shell) Services() []Service {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	out := make([]Service, 0, len(s.h.services))
	for _, x := range s.h.services {
		out = append(out, x.shown())
	}
	slices.SortFunc(out, func(a, b Service) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func (x *service) shown() Service {
	return Service{x.name, x.display, x.path, x.user, x.auto, x.running, x.guarded, x.pid}
}

// Service finds one.
func (s *Shell) Service(name string) (Service, bool) {
	x := s.h.service(name)
	if x == nil {
		return Service{}, false
	}
	return x.shown(), true
}

// ChangeService gives a service another command line, name or start, and records it.
func (s *Shell) ChangeService(x Service) {
	was := s.h.service(x.Name)
	if was == nil {
		return
	}
	was.display, was.path, was.user, was.auto = x.Display, x.Path, x.User, x.Auto
	s.h.setService(*was)
	s.mark(x.Path)
	s.log(event.Event{Kind: "service.change", Command: x.Path, Data: map[string]any{"service": x.Name}})
}

// Account is a local user.
type Account struct {
	Name, Full, Comment string
	RID, Logons         int
	Disabled            bool
	Set, Last           time.Time
}

// Accounts are the local users, by number.
func (s *Shell) Accounts() []Account {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	var out []Account
	for _, a := range s.h.accounts {
		if !a.domain {
			out = append(out, Account{a.name, a.full, a.comment, a.rid, a.logons(s.m), a.disabled, a.set, a.last})
		}
	}
	slices.SortFunc(out, func(a, b Account) int { return a.RID - b.RID })
	return out
}

func (a *account) logons(m *identity.Machine) int {
	if a.last.IsZero() {
		return 0
	}
	return 3 + m.Seed.Int("win/logons/"+a.name, 90)
}

// Group is a local group with the identifiers of its members.
type Group struct {
	Name    string
	RID     int
	Members []string
}

// Groups are the local groups.
func (s *Shell) Groups() []Group {
	var out []Group
	for _, g := range groupNames {
		n, _ := strconv.Atoi(g[1][strings.LastIndexByte(g[1], '-')+1:])
		x := Group{Name: g[0], RID: n}
		for _, who := range s.top.members(g[0]) {
			if id := s.top.sidOf(who); id != "" {
				x.Members = append(x.Members, id)
			}
		}
		out = append(out, x)
	}
	return out
}

// MachineSID is the identifier of the machine, and DomainSID that of its domain.
func MachineSID(m *identity.Machine) string { return sid(m, "machine") }

// DomainSID is the identifier of the machine's domain.
func DomainSID(m *identity.Machine) string { return sid(m, "domain") }

// SID finds an account's or group's identifier by its name.
func (s *Shell) SID(name string) string { return s.top.sidOf(name) }

// Kinds of names, as Windows numbers them.
const (
	KindUser      = 1
	KindGroup     = 2
	KindDomain    = 3
	KindAlias     = 4
	KindWellKnown = 5
	KindUnknown   = 8
)

// named are identifiers that every machine has, or every domain, by what comes after its own.
var (
	named = map[string]string{"S-1-5-18": "SYSTEM", "S-1-5-11": "Authenticated Users", "S-1-5-4": "INTERACTIVE", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE", "S-1-5-2": "NETWORK",
		"S-1-5-3": "BATCH", "S-1-5-6": "SERVICE", "S-1-5-7": "ANONYMOUS LOGON", "S-1-5-9": "ENTERPRISE DOMAIN CONTROLLERS", "S-1-5-10": "SELF"}
	domainGroups = map[string]int{"domain admins": 512, "domain users": 513, "domain guests": 514, "domain computers": 515, "domain controllers": 516, "schema admins": 518, "enterprise admins": 519}
)

// Named is the reverse of SID. The domain is that of the name, and base its identifier.
func (s *Shell) Named(id string) (domain, name, base string, kind int) {
	if id == "S-1-1-0" {
		return "", "Everyone", "S-1-1", KindWellKnown
	}
	if n := named[id]; n != "" {
		return "NT AUTHORITY", n, "S-1-5", KindWellKnown
	}
	i := strings.LastIndexByte(id, '-')
	if i < 0 {
		return "", "", "", KindUnknown
	}
	rid, _ := strconv.Atoi(id[i+1:])
	switch base = id[:i]; base {
	case "S-1-5-32":
		for _, g := range groupNames {
			if g[1] == id {
				return "BUILTIN", g[0], base, KindAlias
			}
		}
	case MachineSID(s.m):
		if rid == 513 {
			return s.m.WinHostname, "None", base, KindGroup
		}
		for _, a := range s.Accounts() {
			if a.RID == rid {
				return s.m.WinHostname, a.Name, base, KindUser
			}
		}
	case DomainSID(s.m):
		for n, r := range domainGroups {
			if r == rid {
				w := strings.Fields(n)
				for i := range w {
					w[i] = strings.ToUpper(w[i][:1]) + w[i][1:]
				}
				return s.m.WinDomain, strings.Join(w, " "), base, KindGroup
			}
		}
		if rid == 500 {
			return s.m.WinDomain, "Administrator", base, KindUser
		}
	}
	return "", "", "", KindUnknown
}

// RegValue is a value in the registry, and RegKey a key with what is in it.
type (
	RegValue struct {
		Name string
		Kind uint32
		Data []byte
	}
	RegKey struct {
		Class  string
		Keys   []string
		Values []RegValue
	}
)

// Registry reads a key, whose name begins with that of its hive: HKEY_LOCAL_MACHINE\SOFTWARE.
func (s *Shell) Registry(key string) (k RegKey, ok bool) {
	key = regKey(key)
	s.h.mu.Lock()
	n, ok := s.h.regFind(key)
	s.h.mu.Unlock()
	if !ok {
		return k, false
	}
	k.Class, k.Keys = n.class, n.subs
	for _, v := range n.values {
		kind, data := v.bytes()
		k.Values = append(k.Values, RegValue{v.name, kind, data})
	}
	return k, true
}

// SetRegistry sets a value, or only makes the key if v is nil, and records it.
func (s *Shell) SetRegistry(key string, v *RegValue) bool {
	x := regValue{}
	if v != nil {
		x = valueOf(v.Name, v.Kind, v.Data)
	}
	return s.top.recordReg(regKey(key), x)
}

// DropRegistry removes a value, or the whole key if there is no name.
func (s *Shell) DropRegistry(key string, value *string) bool {
	key = regKey(key)
	if value != nil {
		return s.top.recordReg(key, regValue{name: *value})
	}
	s.log(event.Event{Kind: "registry.delete", Command: key})
	return s.top.regDrop(key)
}

// SaveRegistry writes a key to a file on the machine, as a hive.
func (s *Shell) SaveRegistry(key, file string) bool {
	b, ok := s.top.saveKey(regKey(key), false)
	if !ok {
		return false
	}
	return s.top.saveHive(key, s.top.path(file), b)
}

// Task is a scheduled one.
type Task struct{ Name, Command, User string }

// Tasks are all of them.
func (s *Shell) Tasks() []Task {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	var out []Task
	for _, t := range s.h.tasks {
		out = append(out, Task{t.name, t.run, t.user})
	}
	return out
}

// AddTask makes one from its description in XML and returns the command line in there.
func (s *Shell) AddTask(name, text string) (line string, ok bool) {
	line, user := taskCommand(text)
	if line == "" {
		return "", false
	}
	if user == "" {
		user = s.user.name
	}
	s.top.setTask(schedTask{name: name, run: line, user: user, schedule: "On demand only", ready: true})
	return line, true
}

// DropTask removes one.
func (s *Shell) DropTask(name string) bool {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	n := len(s.h.tasks)
	s.h.tasks = slices.DeleteFunc(s.h.tasks, func(x *schedTask) bool { return strings.EqualFold(x.name, name) })
	return len(s.h.tasks) < n
}

// taskCommand finds what a task's description runs and as whom.
func taskCommand(text string) (line, user string) {
	d := xml.NewDecoder(strings.NewReader(text)) //nolint:gosec // plain strings, and its size is bounded
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	d.Strict = false
	var t struct {
		Command   string `xml:"Actions>Exec>Command"`
		Arguments string `xml:"Actions>Exec>Arguments"`
		User      string `xml:"Principals>Principal>UserId"`
	}
	if d.Decode(&t) != nil && t.Command == "" {
		return "", ""
	}
	if user = strings.TrimSpace(t.User); user == "S-1-5-18" {
		user = "SYSTEM"
	}
	return strings.TrimSpace(strings.TrimSpace(t.Command) + " " + strings.TrimSpace(t.Arguments)), user
}

// Start runs a command line as a program of its own, whose output nobody sees. It says the program's number before that
// has done its work.
func (s *Shell) Start(ctx context.Context, line, dir string, begun func(pid int)) {
	s.Chdir(dir)
	at := s.now()
	s.line(ctx, func() {
		null := charge{s, discard{}}
		pid, run := s.top.prepare(line, stdio{strings.NewReader(""), null, null})
		s.log(event.Event{Kind: event.Command, Time: at, Command: line, Data: map[string]any{"cwd": s.top.cwd(), "pid": pid}})
		if begun != nil {
			begun(pid)
		}
		run()
	})
	s.sweep()
	s.mark(line)
}

// Kill ends a process, and reports whether there was one.
func (s *Shell) Kill(pid int) bool { return s.h.kill(pid) }

// Put writes a file and records it, for a program that is only pretended.
func (s *Shell) Put(file string, b []byte, via string) error {
	p, err := s.disk.Write(file, b, false)
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	s.Uploaded(p, b, via)
	return nil
}

// Installed is when the machine was set up.
func Installed(m *identity.Machine) time.Time { return installed(m) }

// Now is the machine's clock.
func (s *Shell) Now() time.Time { return s.now() }

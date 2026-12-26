package bmc

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// User is an account of a controller.
type User struct {
	ID   int
	Name string
	Pass string `json:",omitempty"` // that the source gave it; without one the policy of all services decides
	Set  bool   `json:",omitempty"` // that there is one
	Role string // Administrator, Operator or ReadOnly
	Off  bool   `json:",omitempty"`
	Made bool   `json:",omitempty"` // by the source
}

// Session is somebody who has logged in over the web.
type Session struct {
	ID, Token, User, From string
	At                    int64
}

// Media is an image that is put in as if it were a disk.
type Media struct {
	Image, User, Protocol string
	At                    int64
}

// Entry is a line of the event log.
type Entry struct {
	ID                    int
	At                    int64
	Sensor, Text, Message string
	Severity              string
}

// Task is something that takes a while: an image that is put in, a new firmware.
type Task struct {
	ID       int
	Name     string
	At, Ends int64
	Fails    string `json:",omitempty"`
}

// Boot is what the server is to start from.
type Boot struct{ Target, Enabled, Mode string }

// State is what one source did to one controller.
type State struct {
	Users    []User           `json:",omitempty"` // all of them, once one was changed
	Sessions []Session        `json:",omitempty"`
	Media    map[string]Media `json:",omitempty"`
	Log      []Entry          `json:",omitempty"`
	Cleared  int64            `json:",omitempty"` // when the log was
	Tasks    []Task           `json:",omitempty"`
	Boot     Boot
	Order    []string          `json:",omitempty"`
	Off      bool              `json:",omitempty"` // of a server that is not Near
	Again    int64             `json:",omitempty"` // when it was last started by hand
	Reset    int64             `json:",omitempty"` // when the controller itself was restarted
	Marks    map[string]string `json:",omitempty"` // settings that are only kept to be shown again
	Last     int               `json:",omitempty"`
}

const (
	maxUsers    = 16
	maxSessions = 8
	maxLog      = 64
	maxTasks    = 12
	maxMarks    = 32
	maxText     = 512
)

// Controller is a unit as one source sees it.
type Controller struct {
	Unit
	D   svc.Deps
	Src netip.Addr
}

// See is what src sees of a unit.
func See(d svc.Deps, src netip.Addr, u Unit) Controller { return Controller{u, box.Home(d), src} }

const key = "bmc"

// all is what the source did to every controller. Until done is called no other request of it changes that.
func (c Controller) all() (l map[string]State, put func(map[string]State), done func()) {
	o := c.D.Homes.For(shell.HomeKey(c.Src))
	done = box.Lock(o)
	l = map[string]State{}
	box.Load(o, key, &l)
	return l, func(l map[string]State) { box.Store(o, key, l) }, done
}

// State is what there is now.
func (c Controller) State() State {
	l, _, done := c.all()
	defer done()
	return c.whole(l[c.label])
}

func (c Controller) whole(s State) State {
	if s.Users == nil {
		s.Users = c.standard()
	}
	s.Users = slices.Clone(s.Users)
	return s
}

// Change has f alter it.
func (c Controller) Change(f func(*State)) {
	l, put, done := c.all()
	defer done()
	s := c.whole(l[c.label])
	f(&s)
	s.Users = s.Users[:min(len(s.Users), maxUsers)]
	s.Sessions = tail(s.Sessions, maxSessions)
	s.Log = tail(s.Log, maxLog)
	s.Tasks = tail(s.Tasks, maxTasks)
	for i := range s.Users {
		s.Users[i].Name, s.Users[i].Pass, s.Users[i].Role = cut(s.Users[i].Name), cut(s.Users[i].Pass), cut(s.Users[i].Role)
	}
	for k, v := range s.Media {
		v.Image, v.User, v.Protocol = cut(v.Image), cut(v.User), cut(v.Protocol)
		s.Media[k] = v
	}
	l[c.label] = s
	put(l)
}

func tail[T any](l []T, n int) []T { return l[max(0, len(l)-n):] }
func cut(s string) string          { return strings.Clone(s[:min(len(s), maxText)]) }

// Mark keeps a setting.
func (s *State) Mark(k, v string) {
	if s.Marks == nil {
		s.Marks = map[string]string{}
	}
	if _, ok := s.Marks[k]; ok || len(s.Marks) < maxMarks {
		s.Marks[cut(k)] = cut(v)
	}
}

// Next is a number that nothing else has.
func (s *State) Next() int { s.Last++; return s.Last }

// standard are the accounts that a unit has before anybody changes them.
func (c Controller) standard() []User {
	staff := world.Staff(c.D.Machine)
	first := 2
	if c.Make == HPE || c.Make == Lenovo {
		first = 1
	}
	l := []User{{ID: first, Name: c.Name, Role: "Administrator"}}
	if c.Make != Dell && c.Make != Lenovo {
		l = append(l, User{ID: first + 1, Name: staff[0], Role: "Administrator"})
	}
	return l
}

// account is what the policy of all services knows a user of a controller by: its accounts are not those of the server.
func (u Unit) account(user string) string { return u.label + " " + user }

// Find is a user by name.
func (s State) Find(name string) (User, bool) {
	i := slices.IndexFunc(s.Users, func(u User) bool { return u.Name == name })
	if i < 0 {
		return User{}, false
	}
	return s.Users[i], true
}

// Login reports whether a password is right. Where the maker's default still stands it is the only one.
func (c Controller) Login(user, pass string) (User, bool) {
	u, ok := c.State().Find(user)
	switch {
	case !ok || u.Off:
		return u, false
	case u.Set:
		return u, cut(pass) == u.Pass
	case user == c.Name && c.Pass != "" && pass == c.Pass:
		return u, c.Default
	case user == c.Name && c.Default:
		return u, false
	}
	return u, c.D.Access.Password(c.Src, c.account(user), pass, true)
}

// Secret is the password that a user has as far as is known, to sign with it before the client has said anything.
func (c Controller) Secret(user string) (pass string, ok bool) {
	u, ok := c.State().Find(user)
	if !ok || u.Off {
		return "", false
	}
	if u.Set {
		return u.Pass, true
	}
	if user == c.Name && c.Default {
		return c.Pass, true
	}
	if p, ok := c.D.Access.Current(c.Src, c.account(user)); ok {
		return p, true
	}
	if c.Make == NVIDIA && user == c.Name {
		return world.Bait(c.D.Machine).IPMI, true
	}
	return world.Token(c.D.Machine.Seed, c.label+"/pass/"+user, access64, 12), true
}

// Noted is the password that lies about for a user, which is right beside the one that Secret gives, unless somebody has
// set another.
func (c Controller) Noted(user string) (pass string, ok bool) {
	u, ok := c.State().Find(user)
	if !ok || u.Off || u.Set || user != c.Name || c.Default || c.Make != NVIDIA {
		return "", false
	}
	return world.Bait(c.D.Machine).IPMI, true
}

const access64 = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// Enter notes a session of the web interface.
func (c Controller) Enter(user, id, token string) {
	c.Change(func(s *State) {
		s.Sessions = append(s.Sessions, Session{ID: id, Token: token, User: cut(user), From: c.Src.String(), At: time.Now().Unix()})
	})
}

// Who is the session that a token belongs to.
func (c Controller) Who(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	for _, x := range c.State().Sessions {
		if x.Token == token {
			return x, true
		}
	}
	return Session{}, false
}

// Leave ends a session, by its token or its ID.
func (c Controller) Leave(which string) (gone bool) {
	c.Change(func(s *State) {
		n := len(s.Sessions)
		s.Sessions = slices.DeleteFunc(s.Sessions, func(x Session) bool { return x.Token == which || x.ID == which })
		gone = len(s.Sessions) < n
	})
	return gone
}

// AddUser makes an account and returns its number, or 0 if there are too many or it has that name already.
func (c Controller) AddUser(name, pass, role string) (id int) {
	c.Change(func(s *State) {
		if _, ok := s.Find(name); ok || name == "" || len(s.Users) >= maxUsers {
			return
		}
		for id = 2; slices.ContainsFunc(s.Users, func(u User) bool { return u.ID == id }); id++ {
		}
		s.Users = append(s.Users, User{ID: id, Name: name, Pass: pass, Set: true, Role: role, Made: true})
	})
	return id
}

// ChangeUser has f alter the user with a number, who is made if there is none: that is how IPMI does it.
func (c Controller) ChangeUser(id int, f func(*User)) {
	c.Change(func(s *State) {
		i := slices.IndexFunc(s.Users, func(u User) bool { return u.ID == id })
		if i < 0 {
			if len(s.Users) >= maxUsers {
				return
			}
			s.Users = append(s.Users, User{ID: id, Role: "ReadOnly", Off: true, Made: true, Set: true})
			i = len(s.Users) - 1
		}
		f(&s.Users[i])
		slices.SortFunc(s.Users, func(a, b User) int { return a.ID - b.ID })
	})
}

// DropUser removes the user with a number.
func (c Controller) DropUser(id int) (gone bool) {
	c.Change(func(s *State) {
		n := len(s.Users)
		s.Users = slices.DeleteFunc(s.Users, func(u User) bool { return u.ID == id })
		gone = len(s.Users) < n
	})
	return gone
}

// SetPassword gives a user another password.
func (c Controller) SetPassword(id int, pass string) {
	c.ChangeUser(id, func(u *User) { u.Pass, u.Set = pass, true })
}

// Begin starts something that takes a while.
func (c Controller) Begin(name string, takes time.Duration, fails string) (id int) {
	c.Change(func(s *State) {
		now := time.Now()
		id = s.Next()
		s.Tasks = append(s.Tasks, Task{ID: id, Name: cut(name), At: now.Unix(), Ends: now.Add(takes).Unix(), Fails: fails})
	})
	return id
}

// Say adds to the event log.
func (c Controller) Say(sensor, text, message, severity string) {
	c.Change(func(s *State) { s.say(sensor, text, message, severity) })
}

func (s *State) say(sensor, text, message, severity string) {
	s.Log = append(s.Log, Entry{At: time.Now().Unix(), Sensor: sensor, Text: text, Message: cut(message), Severity: severity})
}

// Box is the machine that it sits in, for whoever goes on there. ok is false if that has no more to it than its ports.
func (c Controller) Box() (d svc.Deps, ok bool) {
	if c.Near {
		if p := box.Peer(c.D, c.Server); p != nil {
			return *p, true
		}
	}
	return c.D, false
}

// Machine is the same machine as the source sees it, or nil. It does not have to be made for that.
func (c Controller) Machine() *identity.Machine {
	switch {
	case !c.Near:
		return nil
	case box.Made(c.D, c.Server):
		d, _ := c.Box()
		return d.Seen(c.Src).Machine
	}
	return world.Neighbour(c.D.Machine, c.Server)
}

// Log is the event log: what the machine did of itself, and what came of the source's doing.
func (c Controller) Log() []Entry {
	m, s := c.D.Seen(c.Src).Machine, c.State()
	var l []Entry
	boot := func(at time.Time) {
		if at.After(time.Now()) { // it is off, or on its way
			return
		}
		l = append(l, Entry{At: at.Unix(), Sensor: "System Boot Initiated #0x01", Text: "Initiated by power up", Message: "System boot initiated: power up", Severity: "OK"})
	}
	if x := c.Machine(); x != nil {
		boot(x.Installed.Add(-9 * time.Minute))
		boot(x.First)
		if x.Boot.After(x.First) {
			boot(x.Boot)
		}
	} else {
		n := 3 + m.Seed.Int(c.Site("boots"), 5)
		for i := range n {
			boot(m.First.Add(-time.Duration((n-i)*37+m.Seed.Int(c.Site("boot"), 600)) * 13 * time.Hour))
		}
	}
	l = append(l, s.Log...)
	slices.SortStableFunc(l, func(a, b Entry) int { return int(a.At - b.At) })
	l = slices.DeleteFunc(l, func(e Entry) bool { return e.At <= s.Cleared })
	if s.Cleared > 0 {
		l = slices.Insert(l, 0, Entry{At: s.Cleared, Sensor: "Event Logging Disabled SEL", Text: "Log area reset/cleared", Message: "Event log cleared", Severity: "OK"})
	}
	for i := range l {
		l[i].ID = i + 1
	}
	return l
}

// The orders that a controller gives to the power of its server.
const (
	On    = "on"
	Off   = "off"
	Cycle = "cycle"
	Reset = "reset"
	Soft  = "soft" // as if somebody pressed the button once
)

// Power gives one, and reports false when there is nothing to do: a server that is off cannot be reset. What the source
// has of the server is gone with it for some minutes; this controller is still there.
func (c Controller) Power(order string) bool {
	on := c.Powered()
	if on == (order == On) {
		return false
	}
	c.Change(func(s *State) {
		if order == On || order == Cycle || order == Reset {
			if s.Boot.Enabled == "Once" {
				s.Boot = Boot{}
			}
		}
		s.Off, s.Again = !c.Near && (order == Off || order == Soft), time.Now().Unix()
		switch order {
		case Off, Soft:
			s.say("System ACPI Power State ACPI_STATE", "S4/S5: soft-off", "System power state: off", "OK")
		case Cycle:
			s.say("Power Unit PWR_UNIT", "Power cycle", "System power cycled", "OK")
		case Reset:
			s.say("System Event SYS_EVENT", "OEM System boot event", "System hard reset", "OK")
		case On:
			s.say("System ACPI Power State ACPI_STATE", "S0/G0: working", "System power state: on", "OK")
		}
	})
	d, ok := c.Box()
	switch {
	case !ok:
	case order == On:
		box.TurnOn(d, c.Src)
	default:
		box.TakeDown(d, c.Src, order == Off || order == Soft)
	}
	return true
}

// Powered reports whether the server has power.
func (c Controller) Powered() bool {
	if c.Near {
		return box.Powered(svc.Deps{Bus: c.D.Bus, Machine: world.Neighbour(c.D.Machine, c.Server)}, c.Src, time.Now())
	}
	s := c.State()
	return !s.Off || time.Since(time.Unix(s.Again, 0)) > 15*time.Minute
}

// Started is when the server was.
func (c Controller) Started() time.Time {
	if x := c.Machine(); x != nil {
		return x.Boot
	}
	if s := c.State(); s.Again > 0 {
		return time.Unix(s.Again, 0)
	}
	m := c.D.Machine
	return m.First.Add(-time.Duration(m.Seed.Int(c.Site("boot"), 600)) * 13 * time.Hour)
}

// Role is the one that IPMI has a number for.
func Role(privilege int) string {
	switch privilege {
	case 4, 5:
		return "Administrator"
	case 3:
		return "Operator"
	}
	return "ReadOnly"
}

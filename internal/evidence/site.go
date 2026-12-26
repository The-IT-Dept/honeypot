package evidence

import (
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// This file is about a visit that goes on from the machine that visitors reach first to others of its site. What a
// program of ours does there in a session of its own is still the visitor's work, but the client is ours, and a login is
// a step of the way and no way in.

// route is what is known of a session beside its events: where it came from, and how the visitor got in with it.
type route struct {
	from    string // the session that it was opened from
	machine string
	how     string // he got in, for a session from outside
	door    string
	lure    bool
	user    string
	at      time.Time
	bait    string // that the login which comes next is with
}

const maxRoutes = 20_000

func (j *Journal) route(id string) *route {
	r := j.routes[id]
	if r == nil {
		if len(j.routes) >= maxRoutes {
			clear(j.routes)
		}
		r = &route{}
		j.routes[strings.Clone(id)] = r
	}
	return r
}

// opens notes a session that was opened from another.
func (j *Journal) opens(e *event.Event) {
	if from := text(e, "from_session"); from != "" {
		r := j.route(e.Session)
		r.from, r.machine = strings.Clone(event.Cut(from, 64)), strings.Clone(event.Cut(e.Machine, 100))
	}
}

// within reports whether a session is one that a program on a machine of ours opened. A log of which the connections are
// not read tells that only of other machines.
func (j *Journal) within(e *event.Event) bool {
	r := j.routes[e.Session]
	return e.Machine != "" || r != nil && r.from != ""
}

// outer is the session from outside that one belongs to.
func (j *Journal) outer(id string) *route {
	for range 10 {
		r := j.routes[id]
		if r == nil || r.from == "" {
			return r
		}
		id = r.from
	}
	return nil
}

// placeOf is the machine that an event was on: that of its session, or the device that the visitor was logged in to from
// there. "" is the one that visitors reach first.
func placeOf(e *event.Event) string {
	if e.Host != "" {
		switch text(e, "device") {
		case "bmc":
			return e.Host + "-bmc"
		case "switch":
			return e.Host
		}
	}
	return e.Machine
}

// through is the machine that the visitor was on when he went on to the place of an event.
func (j *Journal) through(e *event.Event) string {
	if placeOf(e) != e.Machine {
		return e.Machine
	}
	r := j.routes[e.Session]
	if r == nil {
		return ""
	}
	if r.machine != e.Machine { // a part of a session, such as a job, that runs on another machine
		return r.machine
	}
	if r = j.routes[r.from]; r != nil {
		return r.machine
	}
	return ""
}

// name is what a credential of ours is called that a login came with. That it is one is told once in a while and not
// each time, so it is remembered.
func (j *Journal) name(e *event.Event, lure string) string {
	if e.Key == "" && e.Password == "" {
		return lure
	}
	k := digest(e.Key, e.Password)
	if lure == "" {
		return j.named[k]
	}
	if len(j.named) >= 1000 {
		clear(j.named)
	}
	j.named[k] = lure
	return lure
}

// credential says who somebody logged in as, and with what.
func credential(e *event.Event, lure string) string {
	s := ""
	if e.User != "" {
		s = "as " + event.Cut(e.User, 40) + " "
	}
	switch {
	case lure != "":
		return s + "with the " + lure
	case e.Key != "":
		return s + "with the key " + event.Cut(e.Key, 60)
	case e.Password != "":
		return s + "with the password " + event.Cut(e.Password, 40)
	}
	return s + "without a password"
}

// The steps that only a visit of the site has: of the power switches, and of the way.
const (
	turnedOff = "turned machines off"
	turnedOn  = "turned machines on"
	restarted = "restarted machines"
	went      = "went on to other machines of the site"
	inwards   = "tunnelled to machines of the site"
)

var again = regexp.MustCompile(`(?i)\b(?:(?:hard|soft)?reset|cycle|reboot|reload|restart|forcerestart|gracefulrestart)\b|\bshutdown\b.*\s-r\b|\binit 6\b|\bpower(?:cycle|reset)\b`)
var switchedOn = regexp.MustCompile(`(?i)\b(?:on|up|start|powerup|poweron)\W*$`)

// powered says what a system.power event did, and to which machine.
func powered(e *event.Event) (what, item string) {
	item = e.Host
	if item == "" {
		item = e.Machine
	}
	if item == "" {
		item = "the first machine"
	}
	switch {
	case again.MatchString(e.Command):
		return restarted, item
	case switchedOn.MatchString(e.Command) || strings.HasPrefix(strings.ToLower(e.Command), "start"):
		return turnedOn, item
	}
	return turnedOff, item
}

// OwnKey is what the fingerprint of an SSH key of the site ends in when own is asked about it. Whoever looks finds those
// keys, so they do not tell one visitor from another either.
const OwnKey = ".key"

// inward reports whether a tunnel was to go to a machine of the site, and not out by it.
func inward(target string, own func(string) bool) bool {
	h, _, err := net.SplitHostPort(target)
	if err != nil {
		h = target
	}
	return own(strings.ToLower(strings.TrimSuffix(h, ".")))
}

// byAgent reports whether a forward event is only that a client has let its SSH agent be used here, which is no tunnel.
func byAgent(e *event.Event) bool { return e.Kind == event.Forward && text(e, "target") == "agent" }

// jobOf reports whether an event gave Slurm a job. Older versions called that a container.
func jobOf(e *event.Event) bool {
	switch t := text(e, "tool"); e.Kind {
	case "slurm.job":
		return t != "scancel"
	case "container.run":
		return slices.Contains([]string{"sbatch", "srun", "salloc"}, t)
	}
	return false
}

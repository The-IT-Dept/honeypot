package svc

import (
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Habits are how the program behind a port treats connections, as far as somebody who opens many of them, or one and
// says nothing, can measure. Real programs have each their own, so one set of limits on every port, and the same on
// every install, would be a fingerprint that needs no protocol at all.
type Habits struct {
	PerSource int           // connections from one source
	Startups  bool          // sshd's way: past ten that have not logged in, more and more are turned away at random
	Idle      time.Duration // silence before it hangs up; 0 for a program that waits for ever
	Session   time.Duration // the longest that we keep a connection, which no program has
	Bytes     int64         // the most that we take or send on one, which none has either
	Apart     bool          // a device of its own beside the machine, which stays when the machine restarts
}

// patiences are the programs that hang up on a client that says nothing, and when. The rest wait for ever, or have a
// limit that changes in the course of the conversation: such a service sets it itself, and so do the HTTP ones.
var patiences = map[string]time.Duration{
	"ftp": 5 * time.Minute, "smtp": 5 * time.Minute, // vsftpd's idle_session_timeout and Postfix's smtpd_timeout
	"imap": 3 * time.Minute, "pop3": 3 * time.Minute, // Dovecot's for a login
	"finger": time.Minute, "whois": time.Minute, "gopher": time.Minute,
}

// apart are the services of the management controller: it runs as long as the machine has a power cable.
func apart(service string) bool { return service == "bmc" || service == "ipmi" || service == "eapi" }

// HabitsOf are those of a service on a port of the install that seed belongs to.
func HabitsOf(service string, port uint16, seed identity.Seed) Habits {
	l := "habits/" + service + "/" + strconv.Itoa(int(port))
	return Habits{PerSource: 130 + seed.Int(l, 370), Startups: service == "ssh", Apart: apart(service), Idle: patiences[service],
		Session: time.Duration(50*60+seed.Int(l+"/session", 110*60)) * time.Second, Bytes: 64<<20 + int64(seed.Int(l+"/bytes", 64<<20))}
}

// under is what holds for a connection where the operator set limits too.
func (h Habits) under(l Limits) Limits {
	if l.PerSource == 0 {
		l.PerSource = h.PerSource
	}
	if l.Session == 0 { // for each connection another, since nothing in a real server ends them at one age
		l.Session = h.Session - time.Duration(rand.Int64N(int64(h.Session/4+1))) //nolint:gosec // not a secret
	}
	if l.Idle == 0 {
		l.Idle = h.Idle
	}
	if l.Bytes == 0 {
		l.Bytes = h.Bytes
	}
	return l
}

// startup reports whether sshd would turn away one more connection when n have not logged in yet. It is MaxStartups
// 10:30:100, sshd's default: from ten on 30 in a hundred, more with each, and from a hundred on all. sshd counts those
// of everybody. Here it is those of one source, or anybody could keep everybody else out.
func startup(n int) bool {
	const begin, rate, full = 10, 30, 100
	switch {
	case n < begin:
		return true
	case n >= full:
		return false
	}
	return rand.IntN(100) >= rate+(100-rate)*(n-begin)/(full-begin) //nolint:gosec // not a secret
}

// exceeded is what it says to one that it turns away.
const exceeded = "Exceeded MaxStartups\r\n"

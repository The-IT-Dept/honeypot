package shell

import (
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// What the commands and the services need of each other. Neither may import the other: the commands' tests run against
// the services, and these run commands.
var (
	// Deliver puts a message in the mailboxes of the machine's users that it is for. The mail services have those and set it.
	Deliver func(p *Proc, from string, to []string, text string)
	// Bounce has a unit of the machine end with a status, and start again after a while, as the session's source sees it in ps,
	// systemctl and the journal; up is told the number of its new process. systemctl sets it, for a service whose client
	// told it to end.
	Bounce func(d svc.Deps, s *svc.Session, unit string, code int, after time.Duration, up func(pid int))
	// Ended is told of one of the machine's processes that a signal has ended.
	Ended func(s *Sys, x Process, sig int)
	// Daemon is the process of the machine that serves the session: what a service starts is a child of it.
	// It is 0 for a session that nothing on the machine serves.
	Daemon func(s *Sys) (pid int)
	// Kernel makes a file of /proc that says something else to this source than to others: what a visitor left running is
	// in the load. Nil is for a name that it has nothing on. It is called with the files locked, what it returns is not.
	Kernel func(s *Sys, name string) func(now time.Time) []byte
	// Tuned is told of a file below /proc/sys or /sys that was written: the kernel does something about it, and what it
	// did can be read elsewhere.
	Tuned func(s *Sys, path string)
	// Unit is the control group of the service that a session came to, below /sys/fs/cgroup, or "" if it is one that people
	// log in to.
	Unit func(d svc.Deps, s *svc.Session) string
	// Cgroups makes what is in /sys/fs/cgroup for a login. It is called with the files locked, as what it returns is.
	Cgroups func(s *Sys) vfs.Live
	// OutOfMemory is told of a program just before it is killed for what it has cost, for the logs to say what a kernel
	// would: that its control group was out of memory.
	OutOfMemory func(s *Sys, v Victim)
)

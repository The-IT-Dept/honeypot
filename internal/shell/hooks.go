package shell

import (
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// What the commands and the services need of each other. Neither may import the other: the commands' tests run against
// the services, and these run commands.
var (
	// Deliver puts a message in the mailboxes of the machine's users that it is for. The mail services have those and set it.
	Deliver func(p *Proc, from string, to []string, text string)
	// Bounce has a unit of the machine stop, and start again after a while, as the session's source sees it in ps,
	// systemctl and the journal; up is told the number of its new process. systemctl sets it, for a service whose client
	// told it to end.
	Bounce func(d svc.Deps, s *svc.Session, unit string, after time.Duration, up func(pid int))
)

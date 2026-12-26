package box

import (
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// KernLog is where rsyslog writes what the kernel says.
const KernLog = "/var/log/kern.log"

func init() {
	shell.OutOfMemory, world.Squeezed = outOfMemory, logged
	shell.OnArrive = append(shell.OnArrive, func(s *shell.Sys, _ bool) { kernLog(s.Deps.Machine, s.FS.Overlay()) }) // which is not kept with the files
}

// outOfMemory has the logs of the machine that s sees say why a program of the visitor's was killed.
func outOfMemory(s *shell.Sys, v shell.Victim) {
	if x, ok := world.Starve(s, v); ok {
		logged(s, x)
	}
}

func logged(s *shell.Sys, x world.OOM) {
	m, o := s.Deps.Machine, s.FS.Overlay()
	defer lock(o)()
	at := world.AddOOM(o, m, x)
	kernLog(m, o)
	rsyslog(m, o, Syslog, at.Add(world.OOMTakes), true)
}

// kernLog puts the lines of the visitor's in the file, among the machine's own.
func kernLog(m *identity.Machine, o *vfs.Overlay) {
	all := world.Starved(o)
	if len(all) == 0 {
		return
	}
	last, before := all[len(all)-1].At, world.OOMsBefore(o, m)
	o.DeriveAt(KernLog, last, func(was []byte) []byte {
		l := slices.Collect(strings.Lines(string(was)))
		for _, x := range world.OOMJournal(m, all, before, all[0].At, last.Add(world.OOMTakes)) {
			if x.Prog == "kernel" {
				l = append(l, x.Syslog(m.Hostname))
			}
		}
		slices.SortStableFunc(l, func(a, b string) int { return strings.Compare(a[:min(len(a), 32)], b[:min(len(b), 32)]) })
		return []byte(strings.Join(l, ""))
	})
}

// Dmesg is the kernel's log as the visitor sees it.
func Dmesg(m *identity.Machine, o *vfs.Overlay) []world.KernelLine {
	return append(world.Dmesg(m), world.OOMLog(m, world.Starved(o), world.OOMsBefore(o, m))...)
}

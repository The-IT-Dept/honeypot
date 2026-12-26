package shell

import (
	"net/netip"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// OnArrive are told when a source's process table has been made, which has only what runs on the machine anyway: at the
// first login, at the first since the honeypot was started, and, booted, at the first since the source had the machine
// restarted. Packages add to it from init to have run again there what they know of.
var OnArrive []func(s *Sys, booted bool)

const bootKey = "booted" // in the overlay: until OnArrive was told

// Restart ends everything that runs on the machine src sees, and has it started again at boot. See vfs.Overlay.Restart
// for the files and for lost.
func Restart(d svc.Deps, src netip.Addr, down, boot time.Time, lost ...string) {
	k := visitorKey{weak.Make(d.Homes), HomeKey(src)}
	visitors.Lock()
	v := visitors.m[k]
	delete(visitors.m, k)
	visitors.Unlock()
	o := d.Homes.For(k.source)
	o.Restart(down, boot, lost...)
	o.SetState(bootKey, []byte("true"))
	if v != nil {
		if ps := v.known(); ps != nil {
			for _, x := range ps.List() {
				ps.Kill(x.PID)
			}
		}
	}
}

// arrive tells OnArrive, if the visitor has just been made.
func (s *Sys) arrive(made bool) {
	o := s.overlay()
	booted := o.State(bootKey) != nil
	if !made || s.bare {
		return
	}
	if o.SetState(bootKey, nil); booted {
		o.SetState(serversKey, nil) // only what is set to start with the machine does
	}
	for _, f := range OnArrive {
		f(s, booted)
	}
}

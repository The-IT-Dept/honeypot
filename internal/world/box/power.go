package box

import (
	"net/netip"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// servesAfter is the last part of a restart: the machine answers again some time after its kernel began.
const servesAfter = 62 * time.Second

// OnDown calls off what a source has planned for later: a restart that comes first is that one.
var OnDown = func(svc.Deps, netip.Addr) {}

func took(d svc.Deps, src netip.Addr) time.Duration {
	return world.RestartTook + servesAfter + time.Duration(d.Machine.Seed.Int("away/"+shell.HomeKey(src), 9000))*time.Millisecond
}

// TakeDown has the machine restart, as src sees it. One that is turned off comes back too, once somebody has pressed
// the button.
func TakeDown(d svc.Deps, src netip.Addr, off bool) {
	away := took(d, src)
	if off {
		away += 11*time.Minute + time.Duration(d.Machine.Seed.Int("off/"+shell.HomeKey(src), 500))*time.Second
	}
	down(d, src, away)
}

// TurnOn is the button: a machine that is off starts now.
func TurnOn(d svc.Deps, src netip.Addr) {
	if !Powered(d, src, time.Now()) {
		down(d, src, took(d, src))
	}
}

func down(d svc.Deps, src netip.Addr, away time.Duration) {
	OnDown(d, src)
	now := time.Now()
	d.TakeDown(src, now.Add(away))
	Restart(d, src, now, now.Add(away-servesAfter).UTC().Truncate(time.Second), "dmesg", "links", "modules", "mounts", "mux", "nft", "nvsmi")
}

// Powered reports whether the machine has power: one that restarts has.
func Powered(d svc.Deps, src netip.Addr, now time.Time) bool {
	return d.Back(src).Sub(now) <= took(d, src)
}

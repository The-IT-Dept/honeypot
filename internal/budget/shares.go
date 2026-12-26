package budget

import (
	"math"
	"runtime/debug"
)

// Everything that a visitor can make grow has a bound, and all of them follow the memory limit of the process (GOMEMLIMIT).
// This is the sum, in hundredths of the limit, with what it comes to for 1000 and 1100 MiB. Whoever adds something that
// grows takes its bound out of one of these.
//
//	the honeypot itself   22   220   242   the machines, the services, what the dashboard shows, buffers, stacks
//	Programs              25   250   275   what visitors' programs, uploads and connections hold: Account
//	Files                 12   120   132   what visitors leave on all machines: vfs.Homes
//	Boxes                 10   100   110   containers with their files, and images: internal/world/box
//	States                 6    60    66   databases, mailboxes and the like: internal/services/net/wire
//	                      --
//	alive at most         75   750   825   past this, whatever has grown is stopped: ledger.most
//	garbage               25   250   275   what is dead and not collected yet
//	                     ---
//	                     100
//
// The kernel counts more than the runtime does: the program itself as far as it is in memory (some 60 MiB), what the
// kernel holds for connections, and pages of files that were just written. That is why the limits of the unit, MemoryHigh
// and MemoryMax, are above GOMEMLIMIT: see deploy/honeypot.service and docs/install.md.
const (
	Programs = 25
	Files    = 12
	Boxes    = 10
	States   = 6
)

// Limit is how much memory the process may use.
func Limit() int64 {
	if n := debug.SetMemoryLimit(-1); n != math.MaxInt64 {
		return n
	}
	return unlimited
}

// Share is so many hundredths of the limit.
func Share(hundredths int64) int64 { return Limit() / 100 * hundredths }

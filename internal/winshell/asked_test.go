package winshell

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

// Every file that makes text or lists says by what they are bounded; a new one has to.
func TestMemoryIsAskedFor(t *testing.T) {
	const (
		values  = "one value is at most 1 MB, what the variables hold is added up as it grows, 16 MB in all, and one step makes a few copies at most"
		line    = "of one line or script, of 1 MB at most, or of what is written here"
		machine = "of what the machine has: its files, keys, processes and names"
		printed = "of what is printed, which has a limit for each line"
	)
	asked.First(t, map[string]string{
		"builtins.go":      line,
		"cim.go":           machine,
		"cmdexec.go":       line,
		"cmdparse.go":      line,
		"console.go":       line,
		"disk.go":          machine,
		"domain.go":        machine,
		"dotnet.go":        values,
		"facts.go":         machine,
		"files.go":         machine,
		"hive.go":          machine,
		"incoming.go":      line,
		"prog_admin.go":    machine,
		"prog_more.go":     machine,
		"prog_net.go":      machine,
		"prog_system.go":   machine,
		"prog_text.go":     printed,
		"pscmds.go":        values,
		"pscmds_item.go":   values,
		"pscmds_system.go": values,
		"pscommand.go":     values,
		"pseval.go":        values,
		"psmember.go":      values,
		"psparse.go":       line,
		"registry.go":      machine,
		"remote.go":        line,
		"run.go":           line,
		"salvage.go":       line,
		"sendoff.go":       "of what one request brings, of which no more than 4 MB are held",
		"winshell.go":      line,
	})
}

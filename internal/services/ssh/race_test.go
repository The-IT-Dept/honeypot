package ssh

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// What a visitor left for the next start of the machine runs beside the login that comes first, and looks at it at once.
func TestTheLoginIsWholeWhenOthersSeeIt(t *testing.T) {
	seen, old := make(chan string, 1), shell.OnArrive
	shell.OnArrive = append(old[:len(old):len(old)], func(s *shell.Sys, _ bool) { go func() { seen <- s.TTY }() })
	defer func() { shell.OnArrive = old }()
	d := deps(t)
	c, _, done := serve(t, d, nil)
	defer done()
	sit(t, dial(t, c, "root"), "root@"+d.Machine.Hostname+":~# ")
	if tty := <-seen; tty != "pts/0" {
		t.Errorf("a login on %q", tty)
	}
}

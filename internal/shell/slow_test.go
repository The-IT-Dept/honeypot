package shell_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What is made once for everybody, as a key is, does not count against the line that waits for it.
func TestTheWaitForAKeyIsNotCharged(t *testing.T) {
	h := newHost(t)
	tr := world.Build(h.deps.Machine, testkit.Now)
	const takes = 600 * time.Millisecond
	slow, made := true, 0
	tr.Add("/etc/slow", &vfs.Node{Mode: 0o600, Size: vfs.Measured, More: &vfs.More{Slow: func() bool { return slow }}, Gen: func(time.Time) []byte {
		if made++; slow {
			time.Sleep(takes)
		}
		return []byte("a key\n")
	}})
	h.deps.Homes = vfs.NewHomes(tr.Freeze(), 16)
	var out buffer
	s := shell.New(h.options("root", &out, io.Discard))
	if st := s.Run(t.Context(), "cat /etc/slow; cat < /etc/slow; cat /etc/slow | cat"); st != 0 || out.String() != "a key\na key\na key\n" || made != 3 {
		t.Fatalf("%d %q, made %d times", st, out.String(), made)
	}
	if d := s.Worked(); d > 2*takes {
		t.Errorf("the line has paid for %v of %v", d, 3*takes)
	}
	slow = false
	if s.Run(t.Context(), "cat /etc/slow"); made != 4 {
		t.Errorf("made %d times", made)
	}
	gone, cancel := context.WithTimeout(t.Context(), takes/6)
	defer cancel()
	slow = true
	if shell.New(h.options("root", io.Discard, io.Discard)).Run(gone, "cat /etc/slow"); made != 5 {
		t.Errorf("made %d times", made)
	}
}

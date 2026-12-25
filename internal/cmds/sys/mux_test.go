package sys

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// The words are those of tmux 3.4.
func TestTmuxWords(t *testing.T) {
	b := newSeat(t)
	for _, c := range [][2]string{
		{"tmux new -s m -d 'sleep 100'; echo $?; tmux ls", "0\nm: 1 windows (created "},
		{"tmux new -s m -d; echo $?", "duplicate session: m\n1\n"},
		{"tmux new -d; tmux ls -F '#{session_name}'", "m\n1\n"},
		{"tmux kill-session -t nope; echo $?", "can't find session: nope\n1\n"},
		{"tmux ki", "ambiguous command: ki, could be: kill-pane, kill-server, kill-session, kill-window\n"},
		{"tmux foo", "unknown command: foo\n"},
		{"tmux new -Z", "command new-session: unknown flag -Z\n"},
		{"tmux attach -t m", "open terminal failed: not a terminal\n"},
		{"tmux", "open terminal failed: not a terminal\n"},
		{"tmux kill-session -t m; tmux ls -F '#S'", "1\n"},
		{"tmux rename-s -t 1 abc; tmux neww -t abc -n two; tmux lsw -t abc -F '#I #W'", "0 bash\n1 two\n"},
		{"tmux new -d -s a.b; tmux ls -F '#S'", "a_b\n"},
		{"tmux kill-server; tmux ls", "no server running on /tmp/tmux-0/default\n"},
	} {
		if out := b.run("(" + c[0] + ") 2>&1"); !strings.Contains(out, c[1]) {
			t.Errorf("%s: %q, want %q", c[0], out, c[1])
		}
	}
	for _, e := range b.events(event.Internal) {
		t.Errorf("%v", e.Data)
	}
}

// What a pane shows can be read, and what is typed into one is recorded like any command.
func TestKeysSentToAPane(t *testing.T) {
	b := newSeat(t)
	b.run("tmux new -d -s w; tmux send-keys -t w 'echo $((40+2)) > /tmp/in; cat /tmp/in; tty' Enter")
	b.comes("tmux capture-pane -p -t w", "\n42\n/dev/pts/1\n")
	b.run("screen -dmS s; screen -S s -X stuff $'id -u > /tmp/id\\n'")
	b.comes("cat /tmp/id", "0\n")
	b.run("tmux kill-server; screen -S s -X quit")
	n := 0
	for _, e := range b.events(event.Command) {
		if e.Command == "id -u > /tmp/id" || strings.HasPrefix(e.Command, "echo $((40+2))") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d of the two lines are recorded", n)
	}
}

// A person makes a session, leaves it with the keys, hangs up, and finds it as it was.
func TestAttachAndDetach(t *testing.T) {
	b := newSeat(t)
	visit := func(steps ...string) string { // each is typed when the one before has been answered, and ends with what is waited for
		var out monitor
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r, w := io.Pipe()
		s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: b.user, TTY: true, Cols: 100, Rows: 30, Stdin: r, Stdout: &out})
		done := make(chan struct{})
		go func() { defer close(done); s.Interactive(ctx) }()
		at := 0
		for i := 0; i+1 < len(steps); i += 2 {
			out.settle(ctx)
			_, _ = io.WriteString(w, steps[i])
			for !strings.Contains(out.String()[at:], steps[i+1]) {
				if ctx.Err() != nil {
					t.Fatalf("after %q no %q in %q", steps[i], steps[i+1], out.String()[at:])
				}
				time.Sleep(20 * time.Millisecond)
			}
			at = len(out.String())
		}
		cancel()
		_ = w.Close()
		<-done
		return out.String()
	}
	out := visit("tmux new -s work\r", "[work] 0:bash* ", "cd /etc; echo a$((1+1))c\r", "a2c", "\x02d", "[detached (from session work)]", "echo ok$((3+4))\r", "ok7")
	if strings.Contains(out, "command not found") {
		t.Errorf("%q", out)
	}
	visit("tmux a\r", "a2c", "pwd\r", "/etc", "\x02c", "1:bash* ", "exit\r", "0:bash* ", "exit\r", "[exited]", "tmux ls\r", "no server running")
	visit("screen -S s\r", "# ", "echo b$((1+1))\r", "b2", "\x01d", ".s]", "screen -r\r", "b2", "exit\r", "[screen is terminating]", "echo z$((9+1))\r", "z10")
}

func FuzzTmux(f *testing.F) {
	for _, s := range []string{"new -d -s x", "ls", "send -t x ^C C-m", "capturep -p -S -", "neww -t :9.1", "lsw -F #{", "a -t =:", "k", "display -p #S ; kill-server"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		args := strings.Fields(s)
		if len(args) > 0 {
			_, _ = tmuxVerb(args[0])
		}
		_ = typedKeys(args, false)
		g := glass{cols: 20, rows: 5}
		_, _ = g.Write([]byte(s))
		_ = g.text(-3)
	})
}

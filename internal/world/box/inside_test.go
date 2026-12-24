package box_test

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// TestInside looks round a container as those who are not sure whether they are in one do.
func TestInside(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	sess := svc.NewSession(d.Bus, "docker", netip.AddrPortFrom(src, 40000), 2375)
	in := func(b *box.Box, tty bool, args ...string) string {
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		b.Exec(ctx, shell.Options{Sess: sess, Stdout: &out, Stderr: &out, TTY: tty, Cols: 80, Rows: 24}, "", args)
		return strings.ReplaceAll(out.String(), "\r\n", "\n")
	}
	s := spec("c0ffee", "alpine")
	s.Env = []string{"A=b"}
	b := box.Open(d, src, s)
	b.Start(sess, shell.Options{Stdout: io.Discard}, nil, func(int) {})
	defer b.Stop()
	const path = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
	if got := in(b, false, "env"); got != path+"HOSTNAME=c0ffee\nA=b\nHOME=/root\n" {
		t.Errorf("the environment is\n%s", got)
	}
	if got := in(b, true, "env"); got != path+"HOSTNAME=c0ffee\nTERM=xterm\nA=b\nHOME=/root\n" {
		t.Errorf("on a terminal the environment is\n%s", got)
	}
	got := in(b, false, "sh", "-c", "ps; echo $$")
	if l := strings.Split(got, "\n"); len(l) != 6 || l[0] != "PID   USER     TIME  COMMAND" || l[1] != "    1 root       0:00 sleep 900" || !strings.HasSuffix(l[2], " sh -c ps; echo $$") || !strings.HasSuffix(l[3], " ps") || len(l[4]) > 2 {
		t.Errorf("the processes are\n%s", got)
	}
	if got := in(b, false, "busybox"); !strings.HasPrefix(got, "BusyBox v1.38.0 (") || !strings.Contains(got, "create a\n\tlink to busybox") {
		t.Errorf("busybox says %.200q", got)
	}
	if got := in(b, false, "ls", "--help"); !strings.Contains(got, "Usage: ls [-1A") || strings.Contains(got, "Ubuntu") {
		t.Errorf("ls says %.200q", got)
	}
	if got := in(box.Open(d, src, spec("d0d0", "ubuntu")), false, "ps"); !strings.HasPrefix(got, "    PID TTY          TIME CMD\n") {
		t.Errorf("Ubuntu's ps says %q", got)
	}
}

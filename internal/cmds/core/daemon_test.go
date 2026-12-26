package core

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What a service starts is a child of the service and in its unit, not of a login that nobody made.
func TestChildOfAService(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{3000: "openwebui", 443: "https", 22: "ssh"}})()
	b := newBox(t)
	behind := ""
	run := func(service string, port uint16) string {
		var out bytes.Buffer
		sess := svc.NewSession(b.d.Bus, service, netip.MustParseAddrPort("198.51.100.7:40000"), port)
		sess.Behind(behind)
		s := shell.New(shell.Options{Deps: b.d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out})
		s.Run(context.Background(), `tr '\0' ' ' < /proc/$PPID/cmdline; echo; cat /proc/self/cgroup`)
		return out.String()
	}
	l := strings.Split(run("openwebui", 3000), "\n")
	if len(l) < 2 || !strings.Contains(l[0], "open-webui serve") || l[1] != "0::/system.slice/open-webui.service" {
		t.Errorf("a command of a service: %q", l)
	}
	behind = "openwebui"
	if s := run("https", 443); !strings.Contains(s, "open-webui serve") || !strings.HasSuffix(s, "0::/system.slice/open-webui.service\n") {
		t.Errorf("a command of a service behind the web server: %q", s)
	}
	behind = ""
	if s := run("ssh", 22); strings.Contains(s, "open-webui") || !strings.Contains(s, "0::/user.slice/") {
		t.Errorf("a command of a login: %q", s)
	}
}

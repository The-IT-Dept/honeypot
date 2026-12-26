package world_test

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// A process has open what it listens on, by the number that the kernel's table gives, and a service has what systemd
// tells every one.
func TestProcessesHaveFilesOpen(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{3000: "openwebui", 7860: "sdwebui", 8081: "jenkins"}}))
	now := time.Date(2026, 12, 24, 3, 4, 5, 0, time.UTC)
	m := identity.New(identity.Seed("opened"), "b300", netip.MustParseAddr("203.0.113.10"), now.Add(-48*time.Hour))
	fs := vfs.NewHomes(world.Build(m, now), 1).For("x").As(0, 0)
	read := func(p string) string {
		b, err := fs.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	link := func(p string) (string, error) {
		i, err := fs.Lstat(p)
		return i.Target, err
	}
	table := read("/proc/self/net/tcp")
	for _, s := range world.Sockets(m, nil) {
		if to, err := link(fmt.Sprintf("/proc/%d/fd/%d", s.PID, s.FD)); err != nil || !s.UDP && s.Local.Addr().Is4() && !strings.Contains(table, " "+strings.Trim(to, "socket:[]")+" 1 ") {
			t.Errorf("%+v: %q %v", s, to, err)
		}
	}
	for _, u := range world.Services(m, nil) {
		at := fmt.Sprintf("/proc/%d/", u.PID)
		if to, err := link(at + "fd/0"); to != "/dev/null" {
			t.Errorf("%s has %q %v", u.Name, to, err)
		}
		if env := read(at + "environ"); !strings.Contains(env, "\x00INVOCATION_ID=") || !strings.Contains(env, fmt.Sprintf("\x00SYSTEMD_EXEC_PID=%d\x00", u.PID)) || (u.User != "root") != strings.Contains(env, "\x00HOME=") {
			t.Errorf("%s of %s: %q", u.Name, u.User, env)
		}
		units := "/etc/systemd/system/"
		if u.Vendor {
			units = "/usr/lib/systemd/system/"
		}
		if to, _ := link(at + "cwd"); (u.Name == "jenkins") != (to == world.JenkinsHome) || u.Dir != "" && (to != u.Dir || !strings.Contains(read(units+u.Name+".service"), "\nWorkingDirectory="+to+"\n")) {
			t.Errorf("%s is in %q, not in %q", u.Name, to, u.Dir)
		}
	}
	if _, err := fs.ReadDir("/proc/2/fd"); err != nil {
		t.Error(err)
	}
	if s := read("/opt/open-webui/.env"); !strings.Contains(s, world.TokenKey(m, "openwebui")) {
		t.Error(s)
	}
}

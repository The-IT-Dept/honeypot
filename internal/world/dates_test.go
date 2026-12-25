package world_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// TestFilesHaveDatesOfTheirOwn looks for the second in which everything was made.
func TestFilesHaveDatesOfTheirOwn(t *testing.T) {
	now := time.Now()
	m := identity.New(identity.Seed("dates"), "b300", netip.Addr{}, now)
	fs := vfs.NewHomes(world.Build(m, now), 1).For("x").As(0, 0)
	seconds, files := map[int64]int{}, 0
	var walk func(dir string)
	walk = func(dir string) {
		l, _ := fs.ReadDir(dir)
		for _, i := range l {
			if p := dir + "/" + i.Name; i.Mode.IsDir() {
				walk(p)
			} else if files++; !strings.Contains(p, "/.git/") && i.Name != ".placeholder" && dir != "/etc/pam.d" && dir != "/etc/ssl/certs" { // those are one package's
				if seconds[i.MTime.Unix()]++; seconds[i.MTime.Unix()] == 6 {
					t.Errorf("six files were made at %v, the last is %s", i.MTime, p)
				}
			}
			if i.MTime.After(now) {
				t.Errorf("%s is from the future", dir+"/"+i.Name)
			}
		}
	}
	for _, d := range []string{"/etc", "/root", "/home", "/opt"} {
		walk(d)
	}
	if files < 150 {
		t.Errorf("only %d files", files)
	}
}

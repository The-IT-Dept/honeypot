package box_test

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// whole is all that somebody can find out about the files of a machine at one moment, by path.
func whole(t *testing.T, f *vfs.FS, now time.Time) map[string]string {
	t.Helper()
	f.Now = func() time.Time { return now }
	all := map[string]string{}
	for todo := []string{"/"}; len(todo) > 0; todo = todo[1:] {
		l, err := f.ReadDir(todo[0])
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range l {
			h := sha256.New()
			if i.Mode.IsRegular() {
				if r, err := f.Open(i.Path); err == nil {
					_, _ = io.Copy(h, io.LimitReader(r, 64<<10))
				}
			}
			if i.Path == "/proc/sys/kernel/random/uuid" { // another each time
				continue
			}
			all[i.Path] = fmt.Sprintf("%v %d:%d %d x%d %d bytes %d blocks %d %d %d %d %q %x %x", i.Mode, i.UID, i.GID, i.Ino, f.Links(i), i.Len(), i.Blocks(), i.MTime.UnixNano(), i.Accessed().UnixNano(), i.CTime.Time().UnixNano(), i.BTime.Time().UnixNano(), i.Target, i.Attr, h.Sum(nil)[:8])
			if i.Mode.IsDir() {
				todo = append(todo, i.Path)
			}
		}
	}
	return all
}

func differ(t *testing.T, what string, was, now map[string]string) {
	t.Helper()
	n := 0
	for p, x := range was {
		if y := now[p]; x != y {
			if n++; n < 10 {
				t.Errorf("%s: %s was\n%s\nand is\n%s", what, p, x, y)
			}
		}
	}
	if n > 0 || len(was) != len(now) {
		t.Errorf("%s: %d of %d files are different, and there are %d now", what, n, len(was), len(now))
	}
}

// A machine that nobody has been to for a while is let go of. When somebody comes it is the same one, down to the inode
// numbers, and has what he left there.
func TestAMachineIsMadeAgainAsItWas(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	d.Memory = &store.Visitors{Dir: t.TempDir()}
	svc.Remember(d.Memory, "linux", d.Homes)
	defer box.Forget(d)
	now := time.Now()
	was := map[string]map[string]string{}
	src := netip.MustParseAddr("198.51.100.7")
	peers := world.Peers(d.Machine)
	if testing.Short() {
		peers = peers[:2]
	}
	open := map[string]*vfs.FS{}
	for _, m := range peers {
		f := box.Peer(d, m.IP).Homes.For(shell.HomeKey(src)).As(0, 0)
		f.Now = func() time.Time { return now }
		if err := f.WriteFile("/root/left", []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = f.Remove("/etc/motd")
		_ = f.Chmod("/etc/passwd", 0o600)
		was[m.Name], open[m.Name] = whole(t, f, now), f
	}
	if n := d.Homes.Lie(time.Hour); n != 0 {
		t.Fatalf("%d files let go of while somebody is there", n)
	}
	if n := d.Homes.Lie(0); n < 1000*len(peers) {
		t.Fatalf("%d files let go of", n)
	}
	for _, m := range peers {
		differ(t, m.Name, was[m.Name], whole(t, box.Peer(d, m.IP).Homes.For(shell.HomeKey(src)).As(0, 0), now))
		if b, err := open[m.Name].ReadFile("/root/left"); string(b) != "mine" {
			t.Errorf("%s: %q %v in a session that was open all the time", m.Name, b, err)
		}
	}
}

// A container goes on with what it mounts although the files of the machine were put away.
func TestAMountOfFilesThatRest(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	d.Memory = &store.Visitors{Dir: t.TempDir()}
	svc.Remember(d.Memory, "linux", d.Homes)
	host := d.Homes.For(shell.HomeKey(src)).As(0, 0)
	_ = host.WriteFile("/etc/one", []byte("1"), 0o600)
	b := box.Open(d, src, spec("a", "alpine", "/etc:/host-etc"))
	in := b.FS()
	_ = in.WriteFile("/host-etc/two", []byte("2"), 0o600)
	b.Sync(true)
	b.Sync(false)
	was := whole(t, in, time.Now())
	d.Homes.Rest(0, 0)
	b.Sync(false)
	now := whole(t, in, time.Now())
	for _, p := range []string{"/host-etc/one", "/host-etc/two", "/host-etc"} {
		if was[p] != now[p] || was[p] == "" {
			t.Errorf("%s was\n%s\nand is\n%s", p, was[p], now[p])
		}
	}
	_ = host.WriteFile("/etc/one", []byte("3"), 0o600)
	_ = host.Remove("/etc/two")
	d.Homes.Rest(0, 0)
	b.Sync(false)
	if x, _ := in.ReadFile("/host-etc/one"); string(x) != "3" {
		t.Errorf("a change is not seen: %q", x)
	}
	if _, err := in.Stat("/host-etc/two"); err == nil {
		t.Error("nor that a file is gone")
	}
}

package box_test

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

var src = netip.MustParseAddr("198.51.100.7")

func spec(id, image string, binds ...string) box.Spec {
	return box.Spec{ID: id, Host: id, Image: image, Args: []string{"sleep", "900"}, Binds: binds, Address: "172.17.0.9", Started: time.Now()}
}

func TestBindsGoBothWays(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	host := d.Homes.For(shell.HomeKey(src)).As(0, 0)
	b := box.Open(d, src, spec("a", "alpine", "/etc:/host-etc", "/root:/ro:ro", "/new:/fresh"))
	in := b.FS()
	if x, err := in.ReadFile("/host-etc/shadow"); err != nil || !strings.HasPrefix(string(x), "root:") {
		t.Fatalf("the mount is not there: %v", err)
	}
	_ = in.WriteFile("/host-etc/x", []byte("in"), 0o600)
	_ = in.WriteFile("/ro/x", []byte("no"), 0o600)
	_ = in.WriteFile("/fresh/y", []byte("y"), 0o600)
	_ = in.Remove("/host-etc/issue")
	b.Sync(true)
	if x, _ := host.ReadFile("/etc/x"); string(x) != "in" {
		t.Errorf("/etc/x is %q", x)
	}
	if x, _ := host.ReadFile("/new/y"); string(x) != "y" {
		t.Errorf("/new/y is %q", x)
	}
	if _, err := host.Stat("/root/x"); err == nil {
		t.Error("a read-only mount was written to")
	}
	if _, err := host.Stat("/etc/issue"); err == nil {
		t.Error("what was deleted inside is still there")
	}
	_ = host.WriteFile("/etc/x", []byte("out"), 0o600)
	_ = host.Remove("/new/y")
	b.Sync(false)
	if x, _ := in.ReadFile("/host-etc/x"); string(x) != "out" {
		t.Errorf("inside, x is %q", x)
	}
	if _, err := in.Stat("/fresh/y"); err == nil {
		t.Error("what was deleted outside is still there")
	}
	if o := box.Outside(b.Deps); o.Homes != d.Homes || box.Of(b.Deps) != b || box.Of(d) != nil {
		t.Error("inside and outside are mixed up")
	}
}

// A copy of a file that is made when read has what is in it, and not only its size.
func TestCopiesOfFilesThatAreMade(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	host := d.Homes.For(shell.HomeKey(src)).As(0, 0)
	in := box.Open(d, src, spec("a", "alpine")).FS()
	for _, p := range []string{"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_rsa_key.pub", world.SiteCAFile(d.Machine)} {
		want, err := host.ReadFile(p)
		if err != nil || len(want) == 0 {
			t.Fatalf("%s: %v", p, err)
		}
		if !box.Copy(in, "/tmp/x", host, p) {
			t.Fatalf("%s was not copied", p)
		}
		if got, err := in.ReadFile("/tmp/x"); string(got) != string(want) {
			t.Errorf("%s: %v\n%.200q", p, err, got)
		}
	}
}

// The host's SSH key is made when read, and a container has it as any other file: a disk shows what is in it, whoever
// mounts one does not pay for a key that has to be made first, and what is removed inside is gone outside.
func TestKeysInsideAContainer(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	away, slow, charged := false, true, false
	tr := world.Build(d.Machine, testkit.Now)
	tr.Add("/etc/late.key", &vfs.Node{Mode: 0o600, Size: vfs.Measured, More: &vfs.More{Slow: func() bool { return slow }}, Gen: func(time.Time) []byte { charged = charged || slow && !away; slow = false; return []byte("late\n") }})
	d.Homes = vfs.NewHomes(tr.Freeze(), 16)
	host := d.Homes.For(shell.HomeKey(src)).As(0, 0)
	const key = "/etc/ssh/ssh_host_rsa_key"
	want, err := host.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	b := box.Open(d, src, spec("disk", "alpine"))
	b.Mount("/", "/m", func() func() { away = true; return func() { away = false } })
	if got, err := b.FS().ReadFile("/m" + key); string(got) != string(want) {
		t.Errorf("%v\n%.200q", err, got)
	}
	if got, err := b.FS().ReadFile("/m/etc/late.key"); string(got) != "late\n" || charged || away {
		t.Errorf("%q %v, charged: %v, still away: %v", got, err, charged, away)
	}
	b = box.Open(d, src, spec("bind", "alpine", "/etc:/e"))
	if err := b.FS().Remove("/e/ssh/ssh_host_rsa_key"); err != nil {
		t.Fatal(err)
	}
	b.Sync(true)
	if _, err := host.Stat(key); err == nil {
		t.Error("what was removed inside is still there outside")
	}
}

// One session commits a container while a command of another is over in it.
func TestKeepWhileInside(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	b := box.Open(d, src, spec("keep", "alpine", "/root:/r"))
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 50 {
			_ = b.FS().WriteFile(fmt.Sprintf("/r/%d", i), []byte("x"), 0o600)
			b.Sync(true)
		}
	})
	wg.Go(func() {
		for range 50 {
			b.Keep("layer")
		}
	})
	wg.Wait()
}

func TestBoxesAreBounded(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	first := box.Open(d, src, spec("0", "alpine"))
	for i := 1; i < 40; i++ {
		b := box.Open(d, src, spec(fmt.Sprint(i), "busybox"))
		if box.Open(d, src, spec(fmt.Sprint(i), "busybox")) != b {
			t.Fatal("a container is not itself")
		}
	}
	if box.Of(first.Deps) != nil {
		t.Error("the oldest was kept")
	}
	o := d.Homes.For(shell.HomeKey(src))
	for i := range 200 {
		box.ChangeCluster(o, func(c *box.Cluster) {
			c.Put(box.Object{Kind: "pods", Name: fmt.Sprint(i), Body: []byte(`"` + strings.Repeat("x", 9000) + `"`)})
		})
	}
	if n := len(box.OpenCluster(o).Made); n == 0 || n > 64 {
		t.Errorf("%d objects kept", n)
	}
}

func TestDockerRecord(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	o := d.Homes.For(shell.HomeKey(src))
	own := world.Containers(d.Machine)[0]
	box.ChangeDocker(o, func(r *box.Docker) {
		r.Add(world.Container{ID: strings.Repeat("ab", 32), Name: "x", Image: "alpine"})
		r.Stop(own.ID, time.Unix(4e9, 0), 137)
		r.Rename(own.ID, "y")
		r.AddImage(box.NewImage("docker.io/library/alpine"))
	})
	r := box.OpenDocker(o)
	if c, ok := r.Find(d.Machine, "/y"); !ok || c.Finished.Unix() != 4e9 || c.Exit != 137 {
		t.Errorf("%+v", c)
	}
	if _, ok := r.Image(d.Machine, "alpine:latest"); !ok {
		t.Error("no image")
	}
	if l := r.Containers(d.Machine); l[0].Name != "x" {
		t.Errorf("the newest is %s", l[0].Name)
	}
	if other := box.OpenDocker(d.Homes.For("elsewhere")); len(other.Added) != 0 {
		t.Error("one attacker sees another's")
	}
}

func TestStart(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s := svc.NewSession(d.Bus, "docker", netip.AddrPortFrom(src, 1), 2375)
	for _, x := range []struct {
		args string
		code int // -1: it stays up
	}{{"sh", 0}, {"exit3", 127}, {"sleep 900", -1}, {"true", 0}} {
		b := box.Open(d, src, box.Spec{ID: "s" + x.args, Host: "h", Image: "alpine", Args: strings.Fields(x.args), Started: time.Now()})
		over := make(chan int, 1)
		if !b.Start(s, shell.Options{}, nil, func(c int) { over <- c }) {
			t.Fatal("no room")
		}
		select {
		case c := <-over:
			if c != x.code {
				t.Errorf("%s ended with %d", x.args, c)
			}
		case <-time.After(400 * time.Millisecond):
			if x.code != -1 {
				t.Errorf("%s goes on", x.args)
			}
			if b.Stop(); <-over != 137 {
				t.Errorf("%s was not stopped", x.args)
			}
		}
	}
}

func FuzzManifests(f *testing.F) {
	f.Add("apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec: {hostPID: true, containers: [{image: x, command: [a], securityContext: {privileged: true}}]}\n---\nkind: List\nitems: [{kind: X, metadata: {generateName: y}}]\n")
	f.Add(`{"kind":"CronJob","metadata":{"name":"c"},"spec":{"schedule":"* * * * *","jobTemplate":{"spec":{"template":{"spec":{"containers":[{"image":"a"}]}}}}}}`)
	f.Add("a: &a [*a, *a]\n? [x]\n: 1\n")
	f.Fuzz(func(t *testing.T, s string) {
		l, _ := box.Manifests(t.Context(), []byte(s))
		if len(l) > 64 {
			t.Fatalf("%d objects", len(l))
		}
		for _, m := range l {
			o := box.Object{Kind: "pods", Name: m.Name, Body: m.Body, Done: 1}
			_, _, _, _, _ = o.Images(), o.Escapes(), o.Replicas(), o.Role(), o.Schedule()
			_, _ = o.Data()
			_, _, _ = o.Status(time.Now())
		}
	})
}

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// living is what the last of two collections left: what pools hold goes with the second.
func living() int64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc) //nolint:gosec // far below the limit
}

// mostLive is what the honeypot may hold with every service, all eleven machines and a dozen visitors: see the sum in
// budget.Share.
const mostLive = 450 << 20

func TestAllMachinesFit(t *testing.T) {
	if testing.Short() {
		t.Skip("it builds eleven machines")
	}
	cfg := profile(t, "everything")
	last := living()
	first := last // what other tests have left
	step := func(what string) {
		n := living()
		t.Logf("%-50s %7.1f MB more, %7.1f MB in all", what, float64(n-last)/(1<<20), float64(n)/(1<<20))
		last = n
	}
	now := time.Now()
	m := identity.Named(identity.Seed("memory"), cfg.Model, netip.MustParseAddr("203.0.113.9"), now.Add(-100*time.Hour), cfg.Names())
	bus := event.NewBus("", store.NewRecent())
	defer bus.Close()
	expose(cfg)
	step("identity")
	memory := &store.Visitors{Dir: t.TempDir()}
	d := svc.Deps{Machine: m, Homes: vfs.NewHomes(world.Build(m, now), homes), Bus: bus, Quarantine: &quarantine.Store{Dir: t.TempDir()}, Memory: memory,
		TLS: &certs.SelfSigned{Default: m.FQDN()}, Log: slog.New(slog.DiscardHandler), Zones: cfg.Zones, Access: access.New(cfg.Access()), Budget: budget.New(budget.Options{})}
	d.Homes.Mark = world.Marks(m)
	world.WatchKeys(m, d.Homes, d.Access)
	svc.Remember(memory, "linux", d.Homes)
	step("the first machine")
	l, err := build(cfg, d, false)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.KeepAlive(l)
	step("every service")
	all := []svc.Deps{d}
	for _, h := range world.Peers(m) {
		if p := box.Peer(d, h.IP); p != nil {
			all = append(all, *p)
		}
	}
	defer box.Forget(d)
	if len(all) != 11 {
		t.Fatalf("%d machines", len(all))
	}
	step("the other ten machines")
	visit := func(d svc.Deps, n int, lines ...string) {
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(n)}), 40000)
		sess := svc.NewSession(d.Bus, "ssh", src, 22)
		sh := shell.New(shell.Options{Deps: d, Sess: sess, User: "root", Stdout: io.Discard, Stderr: io.Discard})
		for _, x := range lines {
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			began := time.Now()
			sh.Run(ctx, x)
			if took := time.Since(began); took > 2*time.Second {
				t.Log(took, x)
			}
			stop()
		}
		sess.End()
	}
	for i, x := range all {
		for n := range 3 {
			visit(x, 1+(i+n)%12, "id; uname -a; ps aux; ls -la / /root /etc; cat /etc/passwd; df -h; free -m; nvidia-smi", "echo hello > /tmp/x; crontab -l; find / -name '*.pem' 2>/dev/null; last; ss -tlnp")
		}
	}
	step("three visits to each")
	for n := range 12 {
		visit(d, 1+n, "docker ps -a; docker run -d -v /:/host alpine sh -c 'sleep 100000'", "head -c 1000000 /dev/urandom > /var/tmp/payload; chmod +x /var/tmp/payload; ls -la /var/tmp", "head -c 300 /raid/*/*/*.json | tail -5; cat /var/log/auth.log | tail", "python3 -c 'import json, os, subprocess; print(json.dumps(os.listdir(\"/\")))'")
	}
	step("what a dozen visitors do")
	visit(d, 1, "find / -name '*.index.json' -exec cat {} + | wc -c", "find / -name '*.safetensors' | head -40 | xargs head -qc 100 | wc -c")
	step("the lists of all models")
	for n := range 100 {
		visit(d, 20+n, "id")
	}
	step("a hundred scanners that run a command")
	memory.Flush()
	step("saved")
	full := last
	defer func() {
		shell.Rest(0)
		step("process tables that nobody needs let go of")
		freed := d.Homes.Rest(0, 0)
		step("files of those who have gone on the disk")
		if d.Homes.Lie(0) == 0 {
			t.Error("the machines stay")
		}
		step("the other machines let go of")
		if held := d.Homes.Bytes(); freed < 10<<20 || held > 5<<20 || last > full-60<<20 {
			t.Errorf("%d bytes of files went and %d stay", freed, held)
		}
		if b, err := d.Homes.For("198.51.100.3").As(0, 0).ReadFile("/var/tmp/payload"); len(b) != 1e6 {
			t.Errorf("%d bytes of what a visitor left, %v", len(b), err)
		}
	}()
	if f := os.Getenv("HEAP"); f != "" {
		w, err := os.Create(f)
		if err != nil {
			t.Fatal(err)
		}
		_ = pprof.WriteHeapProfile(w)
		_ = w.Close()
	}
	if n := last - first; n > mostLive {
		t.Errorf("%s are held", fmt.Sprint(n>>20, " MB"))
	}
}

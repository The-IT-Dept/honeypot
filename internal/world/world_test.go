package world_test

import (
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

var now = time.Date(2026, 12, 24, 3, 4, 5, 0, time.UTC)

func machine(seed, model string) *identity.Machine {
	return identity.New(identity.Seed(seed), model, netip.MustParseAddr("203.0.113.10"), now.Add(-48*time.Hour))
}

func view(t *testing.T, m *identity.Machine) *vfs.FS {
	t.Helper()
	f := vfs.NewOverlay(world.Build(m, now), vfs.DefaultLimits).As(0, 0)
	f.Now = func() time.Time { return now }
	return f
}

func read(t *testing.T, f *vfs.FS, p string) string {
	t.Helper()
	b, err := f.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildIsSmallAndQuick(t *testing.T) {
	m := machine("size", "b300")
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	start := time.Now()
	tree := world.Build(m, now)
	took := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&b)
	if mb := (int64(b.HeapAlloc) - int64(a.HeapAlloc)) >> 20; mb > 25 {
		t.Errorf("the tree holds %d MB", mb)
	} else {
		t.Logf("%d MB in %v", mb, took)
	}
	if took > raced.Limit(5*time.Second) { // a second on an idle machine; the race detector is slow
		t.Errorf("Build took %v", took)
	}
	runtime.KeepAlive(tree)
}

// Every generated file must produce something, quickly and bounded, for both models.
func TestEveryFileReads(t *testing.T) {
	for _, model := range []string{"b200", "b300"} {
		if n := readAll(t, view(t, machine("read", model))); n < 5000 {
			t.Errorf("%s: only %d entries", model, n)
		}
	}
}

// readAll reads what is generated, and says how many files there are.
func readAll(t *testing.T, f *vfs.FS) (n int) {
	t.Helper()
	var walk func(string)
	walk = func(d string) {
		l, err := f.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range l {
			switch {
			case i.Mode.IsDir():
				walk(i.Path)
			case i.Gen != nil && (!strings.HasPrefix(i.Path, "/proc/") || n%50 == 0 || len(i.Path) < 30):
				b := i.Gen(now)
				if len(b) == 0 && !strings.HasSuffix(i.Path, "-json.log") || len(b) > 2<<20 { // a container may have said nothing
					t.Errorf("%s gives %d bytes", i.Path, len(b))
				}
			}
			n++
		}
	}
	walk("/")
	return n
}

func TestProgramsLookLikePrograms(t *testing.T) {
	f := view(t, machine("elf", "b300"))
	// The first 52 bytes of Ubuntu 24.04's /bin/echo, which loaders read to learn the architecture.
	want := "7f454c4602010100000000000000000003003e00010000001030000000000000400000000000000088" // up to the section offset
	got := fmt.Sprintf("%x", read(t, f, "/bin/echo")[:52])
	want = want[:80] + "c881000000000000" + "00000000"
	if got[:100] != want[:100] {
		t.Errorf("echo starts\n%s, want\n%s", got, want)
	}
	i, err := f.Stat("/bin/ls")
	if err != nil || i.Len() != 142312 || i.Path != "/usr/bin/ls" {
		t.Errorf("ls: %v %+v", err, i)
	}
	if read(t, f, "/bin/ls") == read(t, f, "/bin/cat") {
		t.Error("two programs have the same bytes")
	}
	if !strings.HasPrefix(read(t, f, "/proc/self/exe"), "\x7fELF") || !strings.HasPrefix(read(t, f, "/proc/1/exe"), "\x7fELF") {
		t.Error("/proc/…/exe is not a program")
	}
	for _, n := range shell.Names() {
		e, _ := shell.Lookup(n)
		if e.Path != "" && !f.CanExec(e.Path) {
			t.Errorf("%s has no program at %s", n, e.Path)
		}
	}
}

func TestProcAgreesWithTheProcessTable(t *testing.T) {
	m := machine("proc", "b300")
	f := view(t, m)
	seen := map[int]bool{}
	for _, p := range world.Processes(m, now) {
		if seen[p.PID] {
			t.Errorf("two processes have PID %d", p.PID)
		}
		seen[p.PID] = true
		d := fmt.Sprintf("/proc/%d/", p.PID)
		if c := strings.TrimSuffix(read(t, f, d+"comm"), "\n"); c != world.Comm(p.Args) || len(c) > 15 || c == "" {
			t.Errorf("%d: comm %q for %q", p.PID, c, p.Args)
		}
		cmd := strings.TrimSuffix(strings.ReplaceAll(read(t, f, d+"cmdline"), "\x00", " "), " ")
		if p.Args[0] == '[' {
			cmd = p.Args
		} else if _, err := f.Lstat(d + "exe"); err != nil {
			t.Errorf("%s: %v", p.Args, err)
		}
		if cmd != p.Args {
			t.Errorf("%d: cmdline %q, ps %q", p.PID, cmd, p.Args)
		}
		if s := read(t, f, d+"status"); !strings.Contains(s, fmt.Sprintf("\nPid:\t%d\n", p.PID)) || !strings.Contains(s, "TracerPid:\t0\n") {
			t.Errorf("%d: status\n%s", p.PID, s)
		}
	}
	for i := range m.GPUs {
		if !seen[telemetry.JobOf(m).PID+1+i] {
			t.Errorf("no worker for GPU %d", i)
		}
	}
	if n := len(seen); n > 950 {
		t.Errorf("%d processes leave no room in the table for the attacker's", n)
	}
}

func TestCPUInfo(t *testing.T) {
	for _, model := range []string{"b200", "b300"} {
		m := machine("cpu", model)
		s := string(world.ProcCPUInfo(m, now))
		if n := strings.Count(s, "\nmodel name\t: "+m.CPUModel+"\n"); n != m.CPUs {
			t.Errorf("%d processors, want %d", n, m.CPUs)
		}
		pairs := map[string]bool{}
		for n := range m.CPUs {
			k, c, th := world.Topology(m, n)
			pairs[fmt.Sprint(k, c, th)] = true
		}
		if len(pairs) != m.CPUs {
			t.Errorf("%d places for %d processors", len(pairs), m.CPUs)
		}
	}
	if m := machine("cpu", "b300"); world.NodeCPUs(m, 1) != "64-127,192-255" {
		t.Error(world.NodeCPUs(m, 1))
	}
}

func TestReadingsMoveButStayTogether(t *testing.T) {
	m := machine("move", "b300")
	last := int64(0)
	differ := false
	for i := range 2000 {
		at := now.Add(time.Duration(i) * 700 * time.Millisecond)
		x := telemetry.MemoryAt(m, at)
		if x.Free <= 0 || x.Free > x.Available || x.Available >= x.Total || x.Used()+x.BuffCache() > x.Total {
			t.Fatalf("impossible memory %+v", x)
		}
		c := telemetry.Counter(m, "x", 100, at)
		if c < last {
			t.Fatal("a counter went back")
		}
		last = c
		for k, g := range telemetry.Read(m, at) {
			if g.PowerW > float64(m.GPUPowerW) || g.UtilPct > 100 || g.MemUsedMiB >= m.GPUMemMiB || g.TempC > 80 {
				t.Fatalf("GPU %d: %+v", k, g)
			}
			differ = differ || g.UtilPct != 95
		}
	}
	if !differ {
		t.Error("the readings never change")
	}
}

func TestKeysAreRealKeys(t *testing.T) {
	m := machine("keys", "b200")
	f := view(t, m)
	u := world.Staff(m)[0]
	k, err := ssh.ParseRawPrivateKey([]byte(read(t, f, "/home/"+u+"/.ssh/id_ed25519")))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(read(t, f, "/home/"+u+"/.ssh/id_ed25519.pub")))
	if err != nil || string(pub.Marshal()) != string(s.PublicKey().Marshal()) {
		t.Errorf("the key pair does not match: %v", err)
	}
	if other, _ := world.SSHKey(machine("other", "b200"), "user/"+u+"/node", ""); strings.Contains(read(t, f, "/home/"+u+"/.ssh/id_ed25519"), other[60:200]) {
		t.Error("two installs share a key")
	}
}

// Two installs must share no serial number, address or credential.
func TestInstallsDiffer(t *testing.T) {
	a, b := machine("one", "b300"), machine("two", "b300")
	if world.Bait(a) == world.Bait(b) {
		t.Error("the same bait")
	}
	fa, fb := view(t, a), view(t, b)
	for _, p := range []string{"/etc/shadow", "/etc/machine-id", "/etc/hosts", "/etc/fstab", "/root/.aws/credentials", "/root/.kube/config", "/proc/net/route", "/sys/class/dmi/id/product_serial", "/etc/dgx-release"} {
		if read(t, fa, p) == read(t, fb, p) {
			t.Errorf("%s is the same on two installs", p)
		}
	}
	if x, y := read(t, view(t, machine("one", "b300")), "/etc/shadow"), read(t, fa, "/etc/shadow"); x != y {
		t.Error("the same install changed between two starts")
	}
}

func TestDatesFitTogether(t *testing.T) {
	older := 0
	for i := range 40 {
		m := machine(fmt.Sprint("dates", i), "")
		j := telemetry.JobOf(m)
		if !m.Installed.Before(world.InstalledOTA(m)) || !world.InstalledOTA(m).Before(m.Boot) || !m.Boot.Before(j.Start) || !j.Start.Before(now) {
			t.Fatalf("seed %d: installed %v, booted %v, job %v", i, m.Installed, m.Boot, j.Start)
		}
		h := world.History(m, now)
		if len(h) < 10 {
			t.Errorf("seed %d: only %d logins", i, len(h))
		}
		for k, l := range h {
			if !l.Out.After(l.In) || l.Out.After(now) || k > 0 && l.In.After(h[k-1].In) {
				t.Errorf("seed %d: login %+v", i, l)
			}
		}
		if h[len(h)-1].In.Before(m.Boot) {
			older++
		}
	}
	if older < 20 {
		t.Errorf("only %d of 40 machines know of a login from before they were started", older)
	}
}

// A login from the bastion or the head node lies within one of the same person there, and no two share a terminal.
func TestLoginsPassTheBastion(t *testing.T) {
	for i := range 20 {
		m := machine(fmt.Sprint("hops", i), "")
		p, all := world.Peers(m), map[string][]world.Login{}
		for _, h := range world.Hosts(m) {
			all[h.IP.String()] = world.History(world.Neighbour(m, h.IP), now)
		}
		for ip, l := range all {
			first := world.Neighbour(m, netip.MustParseAddr(ip)).First
			if len(l) < 5 {
				t.Errorf("seed %d: %d logins on %s", i, len(l), ip)
			}
			for k, x := range l {
				if k > 0 && x.TTY == l[k-1].TTY && l[k-1].In.Before(x.Out) {
					t.Errorf("seed %d: two at once on %s of %s", i, x.TTY, ip)
				}
				if ip == p[world.Bastion].IP.String() || x.In.Equal(first.Add(9*time.Minute)) {
					continue
				}
				if !slices.ContainsFunc(all[x.From], func(y world.Login) bool { return y.User == x.User && y.In.Before(x.In) && y.Out.After(x.Out) }) {
					t.Errorf("seed %d: %s came to %s at %v from %s, where he was not", i, x.User, ip, x.In, x.From)
				}
			}
		}
	}
}

func TestLogsAgreeBetweenReads(t *testing.T) {
	m := machine("logs", "b300")
	a := world.Journal(m, now.Add(-3*time.Hour), now)
	b := world.Journal(m, now.Add(-2*time.Hour), now.Add(time.Minute))
	if len(a) < 80 {
		t.Fatalf("%d lines in three hours", len(a))
	}
	last := a[len(a)-1]
	for _, l := range b {
		if l == last {
			return
		}
	}
	t.Errorf("a later read has lost %+v", last)
}

func TestPCI(t *testing.T) {
	for _, model := range []string{"b200", "b300"} {
		m := machine("pci", model)
		seen, gpus := map[string]bool{}, 0
		for _, p := range world.PCIs(m) {
			if seen[p.Slot] {
				t.Errorf("%s: two devices at %s", model, p.Slot)
			}
			seen[p.Slot] = true
			if p.ClassName() == "" {
				t.Errorf("no name for class %s", p.Class)
			}
			if p.ID == m.GPUPCI {
				gpus++
			}
		}
		if gpus != 8 {
			t.Errorf("%s: %d GPUs", model, gpus)
		}
		for _, r := range world.RDMAs(m) {
			if !seen[r.PCI] {
				t.Errorf("%s: %s at %s is not on the bus", model, r.Name, r.PCI)
			}
		}
		if n := len(world.NICs(m)) + 1; n > 10 {
			t.Errorf("%d interfaces: some miners take more than ten for a sandbox", n)
		}
	}
}

func TestTheCommandInDockerPS(t *testing.T) {
	for args, want := range map[string]string{"/docker-entrypoint.sh nginx -g": `"/docker-entrypoint.…"`, "sleep 100": `"sleep 100"`, "12345678901234567890": `"12345678901234567890"`} {
		if got := (world.Container{Args: strings.Fields(args)}).Brief(); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

// No two busy programs have used the same time to the second, and PostgreSQL has its helpers.
func TestProcessTimes(t *testing.T) {
	m := machine("times", "DGX B200")
	defer world.Expose(world.Ports{TCP: map[uint16]string{5432: "postgres", 3306: "mysql", 9200: "elasticsearch", 8080: "jenkins", 8265: "ray", 27017: "mongodb", 6379: "redis", 80: "http"}})()
	seen := map[time.Duration]string{}
	args := ""
	for _, p := range world.Processes(m, m.Boot.Add(58*24*time.Hour)) {
		args += p.Args + "\n"
		if p.Time < 10*time.Minute {
			if strings.Contains(p.Args, "java") || strings.Contains(p.Args, "dashboard.py") {
				t.Errorf("%s has used %v in 58 days", p.Args, p.Time)
			}
			continue
		}
		if o := seen[p.Time]; o != "" {
			t.Errorf("%s and %s have both used %v", o, p.Args, p.Time)
		}
		seen[p.Time] = p.Args
	}
	for _, n := range []string{"checkpointer", "background writer", "walwriter", "autovacuum launcher", "logical replication launcher"} {
		if !strings.Contains(args, "postgres: 16/main: "+n+"\n") {
			t.Errorf("no %s", n)
		}
	}
}

// A machine whose evaluation is called "swe" did not start.
func TestAContainerWithAShortName(t *testing.T) {
	for i := range 500 {
		m := machine(fmt.Sprint("short", i), "b300")
		if slices.ContainsFunc(world.Containers(m), func(c world.Container) bool { return len(c.Name) < 4 }) {
			world.Build(m, now)
			return
		}
	}
	t.Error("there is none")
}

// A sensor whose seed gives a name that some code does not expect does not start at all, and its operator cannot tell
// why. One seed in 150 did that once, by a container with a name of three letters. A build takes too long for thousands
// of them, so those are built that have the shortest and the longest of each kind of name.
func TestEverySeedStarts(t *testing.T) {
	type end struct {
		seed string
		n    int
	}
	short, long := map[string]end{}, map[string]end{}
	for i := range 3000 {
		seed := fmt.Sprint("start", i)
		m := machine(seed, "")
		see := func(kind, name string) {
			if e, ok := short[kind]; !ok || len(name) < e.n {
				short[kind] = end{seed, len(name)}
			}
			if len(name) > long[kind].n {
				long[kind] = end{seed, len(name)}
			}
		}
		for _, c := range world.Containers(m) {
			see("container", c.Name)
		}
		for _, p := range m.Story.People {
			see("login", p.Login)
		}
		for kind, name := range map[string]string{"host": m.Story.Hostname, "domain": m.Story.Domain, "short": m.Story.Short, "slug": m.Story.Slug, "project": m.Story.Project, "team": m.Story.Team, "environment": m.Story.Env} {
			see(kind, name)
		}
	}
	seeds := map[string]bool{}
	for _, l := range []map[string]end{short, long} {
		for _, e := range l {
			seeds[e.seed] = true
		}
	}
	for seed := range seeds {
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("%s: %v", seed, p)
				}
			}()
			world.Build(machine(seed, ""), now)
		}()
	}
}

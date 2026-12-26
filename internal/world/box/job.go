package box

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Phase is how far the inference server is.
type Phase int

// A server that starts reads its weights for minutes before it answers.
const (
	Down Phase = iota
	Loading
	Up
)

// Job is what holds the GPUs, as one source left it. The shell's nvidia-smi and load average, Docker on either side, the
// model server on its port, the exporter and the portal all read this one record, so that they agree after somebody
// stopped, killed or restarted it.
type Job struct {
	Phase         Phase
	Since         time.Time       // when it came to that
	Ready         time.Time       // when it will have loaded, or has
	Container     world.Container // of the server; without an ID when there is none
	Model, Served string          // the weights and the name it answers to
	Port          uint16          // on the host, 0 if it is not published
	first         bool            // it has run since long before the source came
	idle          time.Duration   // how long the GPUs had nothing to do before it
	workers       map[int]int     // the processes on the GPUs, or nil if nobody has looked
	guests        []Tenant
}

// JobOf reads the job as src sees it.
func JobOf(d svc.Deps, src netip.Addr, now time.Time) Job {
	d = Outside(d)
	j := jobIn(d.Machine, recordAt(d, src, now), now)
	j.look(d.Machine, shell.ProcsOf(d.Homes, shell.HomeKey(src)), now)
	return j
}

// NodeLoad tells the load average of any machine of the site at a moment, also of one that src has never seen.
func NodeLoad(d svc.Deps, src netip.Addr, now time.Time) func(*identity.Machine) float64 {
	d = Home(d)
	return func(m *identity.Machine) float64 {
		if d.Homes != nil && Made(d, m.PrivateIP) {
			if n := Peer(d, m.PrivateIP); n != nil {
				return JobOf(*n, src, now).Load(m, now)[0]
			}
		}
		return jobIn(m, Docker{}, now).Load(m, now)[0]
	}
}

// recordAt is what src had done to the containers by a moment that may be long ago, for who asks about the past:
// nothing, if its first change came later.
func recordAt(d svc.Deps, src netip.Addr, now time.Time) Docker {
	rec, first := OpenDocker(d.Homes.For(shell.HomeKey(src))), int64(0)
	for _, m := range []map[string]int64{rec.Stopped, rec.Started, {"": rec.Freed}} {
		for _, at := range m {
			if at > 0 && (first == 0 || at < first) {
				first = at
			}
		}
	}
	if now.Unix() < first {
		return Docker{Stopped: map[string]int64{}, Started: map[string]int64{}, Exits: map[string]int{}, PIDs: map[string]int{}}
	}
	return rec
}

func jobIn(m *identity.Machine, d Docker, now time.Time) Job {
	l := slices.DeleteFunc(d.Containers(m), func(c world.Container) bool { return !Serves(c) || !c.Finished.IsZero() })
	slices.SortStableFunc(l, func(a, b world.Container) int { return begunAt(a).Compare(begunAt(b)) })
	freed := d.Freed
	if m.Role == "" {
		freed = max(freed, d.Stopped[world.Containers(m)[0].ID])
	}
	if len(l) == 0 {
		if q, ok := world.Training(m, now); ok || m.Serves() {
			return Job{Phase: Up, Since: q.Start, Ready: q.Start, first: true}
		}
		return Job{Phase: Down, Since: time.Unix(freed, 0)}
	}
	c := l[0] // the first that came has the memory of the GPUs, and leaves none for the next
	j := Job{Phase: Up, Since: c.Created, Ready: c.Created, Container: c, first: d.Started[c.ID] == 0 && !slices.ContainsFunc(d.Added, func(x world.Container) bool { return x.ID == c.ID })}
	j.Model, j.Served, j.Port = served(c)
	if j.first {
		return j
	}
	if j.Since = c.Started; c.Started.IsZero() {
		j.Since = c.Created
	}
	if freed > 0 {
		j.idle = max(0, j.Since.Sub(time.Unix(freed, 0)))
	}
	j.Ready = j.Since.Add(loadTime(m, j.Model))
	if j.Phase = Loading; !now.Before(j.Ready) {
		j.Phase, j.Since = Up, j.Ready
	}
	return j
}

func begunAt(c world.Container) time.Time {
	if c.Started.IsZero() {
		return c.Created
	}
	return c.Started
}

// crowded is when a server that finds the GPUs full gives up: once it looks at their memory.
func crowded(m *identity.Machine, c world.Container) time.Duration {
	model, _, _ := served(c)
	return loadTime(m, model) * 54 / 1000
}

// loadTime is how long a server reads the weights. The script that starts the machine's own says nine minutes.
func loadTime(m *identity.Machine, model string) time.Duration {
	d := 8*time.Minute + 20*time.Second
	if model != telemetry.JobOf(m).Model {
		d = 2 * time.Minute
	}
	return d + time.Duration(m.Seed.Int("job/load/"+model, 90))*time.Second
}

// Serves reports whether a container runs a model server on the GPUs.
func Serves(c world.Container) bool {
	return c.GPUs && server(c.Args) == "vllm"
}

// Code is the status a container ends with when it is told to: most servers heed the signal, while a shell or a sleep
// that is the first process ignores it and is killed.
func Code(c world.Container, kill bool) int {
	if s := server(c.Args); !kill && s != "" && s != "tgi" {
		return 0
	}
	return 137
}

// server names the program of a container that runs until it is stopped, or "".
func server(args []string) string {
	line := strings.Join(args, " ")
	for _, x := range [][2]string{{"vllm serve", "vllm"}, {"vllm.entrypoints.openai.api_server", "vllm"}, {"vllm.entrypoints.api_server", "vllm"}, {"ollama serve", "ollama"}, {"redis-server", "redis"}, {"mysqld", "mysql"},
		{"nginx", "nginx"}, {"httpd-foreground", "httpd"}, {"httpd -DFOREGROUND", "httpd"}, {"dockerd", "docker"}, {"dcgm-exporter", "dcgm"}, {"sglang.launch_server", "sglang"}, {"text-generation-launcher", "tgi"}} {
		if at := strings.Index(line, x[0]); at >= 0 && len(args) < 128 && !strings.ContainsAny(line[:at], ";|&\n") && !strings.Contains(line, "--help") && !strings.Contains(line, "--version") {
			return x[1]
		}
	}
	return ""
}

// served takes a server's command line apart.
func served(c world.Container) (model, name string, port uint16) {
	inside := uint16(8000)
	for i, a := range c.Args {
		k, v, joined := strings.Cut(a, "=")
		if !joined && i+1 < len(c.Args) {
			v = c.Args[i+1]
		}
		switch k {
		case "serve", "--model":
			if model == "" && !strings.HasPrefix(v, "-") {
				model = v
			}
		case "--served-model-name":
			name = v
		case "--port":
			if n, err := strconv.ParseUint(v, 10, 16); err == nil {
				inside = uint16(n)
			}
		}
	}
	if model = short(model, 300); name == "" {
		name = model
	}
	if c.HostNet {
		return model, short(name, 200), inside
	}
	for _, p := range c.Ports {
		if p[1] == inside {
			port = p[0]
		}
	}
	return model, short(name, 200), port
}

func short(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// Answers reports whether something listens on a published port of one of the machine's own containers. A service whose
// container is down, or whose server is still loading, hangs up on its visitors at once.
func Answers(d svc.Deps, src netip.Addr, port uint16, now time.Time) bool {
	d = Outside(d)
	rec := recordAt(d, src, now)
	j := jobIn(d.Machine, rec, now)
	if j.Port == port && port != 0 {
		return j.Phase == Up
	}
	for _, c := range world.Containers(d.Machine) {
		if slices.ContainsFunc(c.Ports, func(p [2]uint16) bool { return p[0] == port }) {
			x, ok := rec.Find(d.Machine, c.ID)
			return ok && x.Finished.IsZero()
		}
	}
	return true
}

// share is how far a level has come after age, on its way to the next one.
func share(age time.Duration, over float64) float64 {
	return 1 - math.Exp(-max(0, age.Seconds())/over)
}

// own reads the GPUs: busy with the job, filling up while it loads, or cooling down since it went.
func (j Job) own(m *identity.Machine, now time.Time) []telemetry.GPU {
	busy, idle := telemetry.Read(m, now), telemetry.Idle(m, now)
	if j.first {
		return busy
	}
	age := now.Sub(j.Since)
	between := func(a, b int, part float64) int { return a + int(math.Round(float64(b-a)*part)) }
	for i := range idle {
		g, b := idle[i], busy[i]
		switch j.Phase {
		case Up:
			warm := share(age, 40)
			g = b
			g.TempC, g.MemTempC = between(idle[i].TempC, b.TempC, warm), between(idle[i].MemTempC, b.MemTempC, warm)
		case Loading: // first Python imports its libraries, then CUDA's take some, then the weights come piece by piece, last the cache for the attention
			part := float64(age) / float64(j.Ready.Sub(j.Since))
			g.SMClockMHz, g.PowerW = b.SMClockMHz, g.PowerW+38+float64(i%3)
			switch {
			case part < 0.02:
			case part < 0.06:
				g.MemUsedMiB = int((part - 0.02) / 0.04 * 520)
			case part < 0.93:
				g.MemUsedMiB = 620 + int((part-0.06)/0.87*0.61*float64(b.MemUsedMiB))
				g.MemUtilPct = 1 + (int(age.Seconds())+i)%3
			default:
				g.MemUsedMiB, g.UtilPct = b.MemUsedMiB, 20+(int(age.Seconds())*7+11*i)%60
			}
			g.TempC, g.MemTempC = g.TempC+3, g.MemTempC+4
		case Down:
			cold := share(age, 55)
			g.TempC, g.MemTempC = between(b.TempC, g.TempC, cold), between(b.MemTempC, g.MemTempC, cold)
			g.PowerW += (b.PowerW*0.42 - g.PowerW) * (1 - share(age, 9))
		}
		idle[i] = g
	}
	return idle
}

// Load is the load average, which follows the job with a delay. Without it the machine has next to nothing to do.
func (j Job) Load(m *identity.Machine, now time.Time) [3]float64 {
	l := telemetry.LoadAt(m, now)
	if j.first {
		return l
	}
	age := now.Sub(j.Since)
	for i, over := range []float64{60, 300, 900} {
		rest := 0.31 + 0.04*float64(i) + (l[i]-math.Floor(l[i]))/9
		switch j.Phase {
		case Down:
			l[i] = rest + (l[i]-rest)*(1-share(age, over))
		case Loading:
			from := rest + (l[i]-rest)*(1-share(j.idle, over))
			l[i] = from + (l[i]*0.8-from)*share(age, over)
		case Up:
			l[i] = l[i]*0.8 + l[i]*0.2*share(age, over)
		}
	}
	return l
}

// CPU is how the processors' time is shared, without what a job that is gone took of it.
func (j Job) CPU(m *identity.Machine, now time.Time) telemetry.CPU {
	c := telemetry.CPUAt(m, now)
	if j.Phase == Down {
		over := c.User * 0.94
		c.User, c.Idle = c.User-over, c.Idle+over
	}
	return c
}

// Requests is how many requests the server works on. The machine's own always has some.
func (j Job) Requests(m *identity.Machine, now time.Time) int {
	if j.Phase != Up || j.Port != 8000 {
		return 0
	}
	return telemetry.TrafficOf(m).Running(m, now)
}

// tree is what a container runs below its first process, which is not in it: PPID says how far up in the list the
// parent is, with 0 for the first process.
func tree(m *identity.Machine, c world.Container, at time.Time) (l []shell.Process) {
	if server(c.Args) != "vllm" || !c.GPUs {
		return nil
	}
	l = append(l, shell.Process{User: "root", TTY: "?", Stat: "Rl", Start: at.Add(3 * time.Second), VSZ: 41230188, RSS: 4210336, CPU: 101, Args: "VLLM::EngineCore"})
	for i := range m.GPUs {
		k := fmt.Sprintf("job/worker/%d", i)
		l = append(l, shell.Process{PPID: 1, User: "root", TTY: "?", Stat: "Rl", Start: at.Add(5 * time.Second), VSZ: 118201440 + int64(m.Seed.Int(k, 900))*4, RSS: 7190212 + int64(m.Seed.Int(k+"/rss", 9000))*4, CPU: 102.8 + float64(m.Seed.Int(k+"/cpu", 20))/10, Args: fmt.Sprintf("VLLM::Worker_TP%d", i)})
	}
	for i := range l {
		l[i] = world.Sized(m, l[i])
	}
	return l
}

func firstProcess(m *identity.Machine, c world.Container, tty bool, at time.Time) shell.Process {
	x := shell.Process{User: "root", TTY: pick(tty, "pts/0", "?"), Stat: "Ss", Start: at, VSZ: 2892, RSS: 1664, Args: short(strings.Join(c.Args, " "), 1024)}
	if Serves(c) {
		x.Stat, x.VSZ, x.RSS, x.CPU, x.Args = "Ssl", 38412904, 3120448, 6.8, "/usr/bin/python3 /usr/local/bin/"+x.Args
	}
	if image := pick(c.Base != "", c.Base, c.Image); image != "" && Foreign(image, c.Args) {
		if x.Stat, x.CPU = "Ssl", 0.3; CPUMiner.MatchString(x.Args) || GPUMiner.MatchString(x.Args) {
			x.VSZ, x.RSS, x.CPU = 2_781_340, 2_412_864, 97.3 // more for each thread it says it has
		}
	}
	return world.Sized(m, x)
}

// InPod are the processes that a node shows of a container of a pod's: its shim and, below that, its first.
func InPod(m *identity.Machine, c world.Container, at time.Time) (shim, first shell.Process) {
	return shell.Process{PPID: 1, User: "root", TTY: "?", Stat: "Sl", Start: at, VSZ: 1238976, RSS: 13824,
		Args: "/usr/bin/containerd-shim-runc-v2 -namespace k8s.io -id " + c.ID + " -address /run/containerd/containerd.sock"}, firstProcess(m, c, false, at)
}

// Began puts what runs because a container does in the process table of the source, and notes in the record that it runs.
func Began(s *shell.Sys, src netip.Addr, c world.Container, tty bool, now time.Time) (pid int) {
	shim := s.Procs.Add(shell.Process{PPID: 1, User: "root", TTY: "?", Stat: "Sl", Start: now, VSZ: 1238364, RSS: 13212, Cgroup: "system.slice/containerd.service",
		Args: "/usr/bin/containerd-shim-runc-v2 -namespace moby -id " + c.ID + " -address /run/containerd/containerd.sock"})
	x := firstProcess(s.Deps.Machine, c, tty, now)
	x.PPID, x.Cgroup = shim, "system.slice/docker-"+c.ID+".scope"
	own := x.Cgroup
	pid = s.Procs.Add(x)
	pids := []int{pid}
	for _, x := range tree(s.Deps.Machine, c, now) {
		x.PPID, x.Cgroup = pids[x.PPID], own
		pids = append(pids, s.Procs.Add(x))
	}
	if !c.HostNet {
		docker := 1
		for _, x := range s.Procs.List() {
			if world.Name(x) == "dockerd" {
				docker = x.PID
			}
		}
		at := cmp.Or(c.Address, Address(s.Deps.Machine, c.ID))
		for _, n := range c.Ports {
			for i, ip := range []string{"0.0.0.0", "::"} {
				s.Procs.Add(shell.Process{PPID: docker, User: "root", TTY: "?", Stat: "Sl", Start: now, VSZ: 1893456 - int64(i)*256, RSS: 4224 - int64(i)*128, Cgroup: "system.slice/docker.service",
					Args: fmt.Sprintf("/usr/bin/docker-proxy -proto tcp -host-ip %s -host-port %d -container-ip %s -container-port %d -use-listen-fd", ip, n[0], at, n[1])})
			}
		}
	}
	d := Outside(s.Deps)
	full := false
	ChangeDocker(d.Homes.For(shell.HomeKey(src)), func(r *Docker) {
		j := jobIn(d.Machine, *r, now)
		full = Serves(c) && j.Phase != Down && j.Container.ID != c.ID
		r.Start(c.ID, now)
		r.PIDs[c.ID] = pid
	})
	if full {
		after := crowded(d.Machine, c)
		Detach(s.Sess, func(ctx context.Context) {
			t := time.NewTimer(after)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
				if x, ok := OpenDocker(d.Homes.For(shell.HomeKey(src))).Find(d.Machine, c.ID); ok && x.Finished.IsZero() && x.PID == pid {
					Ended(s, src, x, now.Add(after), 1)
				}
			}
		})
	}
	return pid
}

// Ended takes everything that ran because a container did out of the process table, and notes its status. It is for a
// container that was stopped or ended by itself; Fell is for one that somebody killed from outside.
func Ended(s *shell.Sys, src netip.Addr, c world.Container, now time.Time, code int) {
	for _, x := range Family(s.Procs.List(), c) {
		world.Reap(s, x.PID)
	}
	d := Outside(s.Deps)
	ChangeDocker(d.Homes.For(shell.HomeKey(src)), func(r *Docker) { r.Stop(c.ID, now, code) })
}

// Family lists what runs because container c does: its shim, its proxies and everything under its first process.
func Family(all []shell.Process, c world.Container) (l []shell.Process) {
	mine := map[int]bool{c.PID: c.PID > 0}
	for range 4 { // no deeper than this, and parents may come later than their children
		for _, x := range all {
			mine[x.PID] = mine[x.PID] || mine[x.PPID] && x.PPID > 1
		}
	}
	for _, x := range all {
		proxy := strings.HasPrefix(x.Args, "/usr/bin/docker-proxy ") && slices.ContainsFunc(c.Ports, func(n [2]uint16) bool {
			return strings.Contains(x.Args, fmt.Sprintf("-host-port %d ", n[0]))
		})
		orphan := Serves(c) && x.PPID == 1 && strings.HasPrefix(x.Args, "VLLM::") // a worker whose engine was killed
		if mine[x.PID] || proxy || orphan || strings.Contains(x.Args, "-id "+c.ID+" ") {
			l = append(l, x)
		}
	}
	return l
}

// Reconcile brings the record of containers in line with the process table after something was killed there. A container
// is down without its first process, and a model server ends with its engine or any of its workers. Docker then starts it
// again if it was told to, since nobody used docker stop.
func Reconcile(s *shell.Sys, src netip.Addr, now time.Time) {
	d := Outside(s.Deps)
	files := d.Homes.For(shell.HomeKey(src))
	all := s.Procs.List()
	for _, c := range OpenDocker(files).Containers(d.Machine) {
		if !c.Finished.IsZero() || c.PID == 0 {
			continue
		}
		alive, parts := false, 0
		for _, x := range Family(all, c) {
			alive = alive || x.PID == c.PID
			if strings.HasPrefix(x.Args, "VLLM::") {
				parts++
			}
		}
		if alive && (!Serves(c) || parts == 1+len(d.Machine.GPUs)) {
			continue
		}
		Ended(s, src, c, now, 137)
		if b := peek(d, src, c.ID); b != nil {
			b.Stop()
		}
		if c.Restart == "always" || c.Restart == "unless-stopped" || strings.HasPrefix(c.Restart, "on-failure") {
			Began(s, src, c, false, now)
		}
	}
}

// ServerLog gives write what a model server printed until now, oldest first: all that Docker has kept, or the last n
// lines of it if n is not negative. Docker empties the file when it is full, so a server that has run for long shows no
// start.
func ServerLog(m *identity.Machine, c world.Container, now time.Time, n int, write func(string) bool) {
	begun := c.Created
	if !c.Started.IsZero() {
		begun = c.Started
	}
	end := now
	if !c.Finished.IsZero() {
		end = c.Finished
	}
	model, name, port := served(c)
	load := loadTime(m, model)
	ready := begun.Add(load)
	const full = 4 * time.Hour // of requests
	from := begun.Add(end.Sub(begun) / full * full)
	busy := port == 8000
	var lines []string
	if n < 0 || n > 400_000 {
		n = 400_000
	}
	for t := end.Truncate(logTick); busy && t.After(ready) && !t.Before(from) && len(lines) < n; t = t.Add(-logTick) {
		l := tickLog(m, t, end)
		slices.Reverse(l)
		lines = append(lines, l...)
	}
	if from.Equal(begun) && len(lines) < n {
		l := startLog(m, model, name, begun, load, end)
		if c.Exit == 1 && !c.Finished.IsZero() {
			l = append(l, fullLog(m, end)...)
		}
		slices.Reverse(l)
		lines = append(lines, l...)
	}
	for i := min(n, len(lines)) - 1; i >= 0; i-- {
		if !write(lines[i] + "\n") {
			return
		}
	}
}

// fullLog is the end of a server that found too little memory free on the GPUs.
func fullLog(m *identity.Machine, at time.Time) []string {
	gib := func(mib float64) string { return strconv.FormatFloat(mib/1024, 'f', 2, 64) }
	total, free := float64(m.GPUMemMiB), float64(m.GPUMemMiB)
	if l := telemetry.Read(m, at); len(l) > 0 {
		free -= float64(l[0].MemUsedMiB)
	}
	const engine, api = "(EngineCore_DP0 pid=272) ", "(APIServer pid=1) "
	when := at.UTC().Format("01-02 15:04:05")
	return []string{
		engine + "ERROR " + when + " [core.py:708] EngineCore failed to start.",
		engine + "ERROR " + when + " [core.py:708] ValueError: Free memory on device (" + gib(free) + "/" + gib(total) + " GiB) on startup is less than desired GPU memory utilization (0.9, " + gib(total*0.9) + " GiB). Decrease GPU memory utilization or reduce GPU memory used by other processes.",
		api + "RuntimeError: Engine core initialization failed. See root cause above. Failed core proc(s): {}",
	}
}

// ServerNews is what the server has printed since from.
func ServerNews(m *identity.Machine, c world.Container, from, now time.Time) (l []string) {
	begun := c.Created
	if !c.Started.IsZero() {
		begun = c.Started
	}
	model, name, port := served(c)
	load := loadTime(m, model)
	if ready := begun.Add(load); from.Before(ready) {
		l = startLog(m, model, name, begun, load, now)
		l = l[len(startLog(m, model, name, begun, load, from)):]
		if c.Exit == 1 && c.Finished.After(from) {
			l = append(l, fullLog(m, c.Finished)...)
		}
	} else if port == 8000 {
		for t := from.Truncate(logTick).Add(logTick); !t.After(now) && len(l) < 4096; t = t.Add(logTick) {
			l = append(l, tickLog(m, t, now)...)
		}
	}
	return l
}

const logTick = 10 * time.Second // how often vLLM reports its throughput

// tickLog is what the server printed in the ten seconds until t, as far as they are before end.
func tickLog(m *identity.Machine, t, end time.Time) (l []string) {
	if t.After(end) {
		return nil
	}
	r := m.Seed.Rand(fmt.Sprintf("vllm/log/%d", t.Unix()/10))
	gate := m.PrivateIP.As4()
	gate[3] = byte(20 + m.Seed.Int("vllm/client", 200)) //nolint:gosec // below 220
	for range 20 + r.IntN(50) {
		l = append(l, fmt.Sprintf("(APIServer pid=1) INFO:     %s:%d - \"POST /v1/%s HTTP/1.1\" 200 OK", netip.AddrFrom4(gate), 32768+r.IntN(28000), pick(r.IntN(9) == 0, "completions", "chat/completions")))
	}
	if r.IntN(3) == 0 {
		l = append(l, fmt.Sprintf("(APIServer pid=1) INFO:     %s:%d - \"GET /metrics HTTP/1.1\" 200 OK", m.PrivateIP, 32768+r.IntN(28000)))
	}
	run := 8 + r.IntN(22)
	return append(l, fmt.Sprintf("(APIServer pid=1) INFO %s [loggers.py:127] Engine 000: Avg prompt throughput: %.1f tokens/s, Avg generation throughput: %.1f tokens/s, Running: %d reqs, Waiting: 0 reqs, GPU KV cache usage: %.1f%%, Prefix cache hit rate: %.1f%%",
		t.UTC().Format("01-02 15:04:05"), 3000+r.Float64()*9000, float64(run)*61+r.Float64()*80, run, 4+float64(run)*0.6, 71+r.Float64()*3))
}

// thousands writes a number with commas.
func thousands(n int) string {
	if n < 1000 {
		return strconv.Itoa(n)
	}
	return fmt.Sprintf("%s,%03d", thousands(n/1000), n%1000)
}

// startLog is what the server prints while it starts, as far as end.
func startLog(m *identity.Machine, model, name string, begun time.Time, load time.Duration, end time.Time) (l []string) {
	at := func(part float64) time.Time { return begun.Add(time.Duration(part * float64(load))) }
	say := func(part float64, who, where, f string, a ...any) {
		if t := at(part); !t.After(end) {
			l = append(l, who+"INFO "+t.UTC().Format("01-02 15:04:05")+" ["+where+"] "+fmt.Sprintf(f, a...))
		}
	}
	job := telemetry.JobOf(m)
	cache := int(telemetry.TrafficOf(m).Cache)
	const api, engine = "(APIServer pid=1) ", "(EngineCore_DP0 pid=272) "
	say(0.02, "", "__init__.py:216", "Automatically detected platform cuda.")
	say(0.03, api, "api_server.py:1839", "vLLM API server version %s", m.Versions.VLLM)
	tools, thoughts := "", ""
	if model == job.Model { // somebody else's server was started with options of their own
		a, b := world.Parsers(model)
		tools = "'enable_auto_tool_choice': True, 'tool_call_parser': '" + a + "', "
		if b != "" {
			thoughts = ", 'reasoning_parser': '" + b + "'"
		}
	}
	say(0.03, api, "utils.py:233", "non-default args: {'model_tag': '%s', %[6]s'model': '%[1]s', 'max_model_len': %[4]d, 'served_model_name': ['%[2]s'], 'tensor_parallel_size': %[3]d, 'gpu_memory_utilization': %[5]v%[7]s}", model, name, len(m.GPUs), job.Room, job.Share, tools, thoughts)
	say(0.04, api, "model.py:1510", "Using max model len %d", job.Room)
	say(0.045, api, "scheduler.py:205", "Chunked prefill is enabled with max_num_batched_tokens=8192.")
	say(0.05, engine, "core.py:644", "Waiting for init message from front-end.")
	say(0.052, engine, "core.py:77", "Initializing a V1 LLM engine (v%s) with config: model='%s', tokenizer='%[2]s', dtype=torch.bfloat16, max_seq_len=%[3]d, tensor_parallel_size=%[4]d", m.Versions.VLLM, model, job.Room, len(m.GPUs))
	for i := range m.GPUs {
		say(0.055, engine+fmt.Sprintf("(Worker_TP%d pid=%d) ", i, 338+i*2), "gpu_model_runner.py:2602", "Starting to load model %s...", model)
	}
	shards := 40 + m.Seed.Int("job/shards/"+model, 120)
	spent := load.Seconds() * 0.87
	for i := 0; i <= shards; i += max(1, shards/40) {
		part := 0.06 + 0.87*float64(i)/float64(shards)
		if at(part).After(end) {
			return l
		}
		sec := spent * float64(i) / float64(shards)
		each := spent / float64(shards)
		if i == 0 {
			l = append(l, fmt.Sprintf("Loading safetensors checkpoint shards:   0%% Completed | 0/%d [00:00<?, ?it/s]", shards))
			continue
		}
		clock := func(s float64) string { return fmt.Sprintf("%02d:%02d", int(s)/60, int(s)%60) }
		l = append(l, fmt.Sprintf("Loading safetensors checkpoint shards: %3d%% Completed | %d/%d [%s<%s, %5.2fs/it]", 100*i/shards, i, shards, clock(sec), clock(spent-sec), each))
	}
	say(0.931, engine+"(Worker_TP0 pid=338) ", "default_loader.py:267", "Loading weights took %.2f seconds", spent)
	say(0.935, engine+"(Worker_TP0 pid=338) ", "gpu_model_runner.py:2653", "Model loading took %.4f GiB and %.6f seconds", float64(m.GPUMemMiB)*0.55/1024, spent+3.1)
	say(0.95, engine, "kv_cache_utils.py:1087", "GPU KV cache size: %s tokens", thousands(cache))
	say(0.952, engine, "kv_cache_utils.py:1091", "Maximum concurrency for %s tokens per request: %.2fx", thousands(job.Room), float64(cache)/float64(job.Room))
	say(0.985, engine, "core.py:210", "init engine (profile, create kv cache, warmup model) took %.2f seconds", load.Seconds()*0.05)
	say(0.995, api, "api_server.py:1912", "Starting vLLM API server 0 on http://0.0.0.0:8000")
	say(0.996, api, "launcher.py:34", "Available routes are:")
	for _, r := range [][2]string{{"/health", "GET"}, {"/load", "GET"}, {"/ping", "POST"}, {"/ping", "GET"}, {"/tokenize", "POST"}, {"/detokenize", "POST"}, {"/v1/models", "GET"}, {"/version", "GET"}, {"/v1/responses", "POST"}, {"/v1/chat/completions", "POST"}, {"/v1/completions", "POST"}, {"/v1/embeddings", "POST"}, {"/metrics", "GET"}} {
		say(0.996, api, "launcher.py:42", "Route: %s, Methods: %s", r[0], r[1])
	}
	if !at(1).After(end) {
		l = append(l, api+"INFO:     Started server process [1]", api+"INFO:     Waiting for application startup.", api+"INFO:     Application startup complete.")
	}
	return l
}

// peek finds a container that is open, without opening it.
func peek(d svc.Deps, src netip.Addr, id string) *Box {
	k := keyOf(d, src, id)
	boxes.Lock()
	b := boxes.m[k]
	boxes.Unlock()
	if b != nil {
		<-b.ready
	}
	return b
}

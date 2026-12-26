package box

import (
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Tenant is a program of the visitor's that holds memory on a GPU, and keeps it busy or not.
type Tenant struct {
	GPU, PID, MiB int
	Name          string
	Load          int       // per cent, 0 while it only holds the memory
	Since         time.Time // when the load began
	miner         bool
}

// Hog reports whether x is a busy program that the visitor brought: the machine's own are those of its job.
func Hog(m *identity.Machine, x shell.Process) bool {
	n := x.PID - telemetry.JobOf(m).PID
	return x.CPU > 50 && (n < 0 || n > len(m.GPUs)) && !strings.HasPrefix(x.Args, "VLLM") && !trains(m, x)
}

// trains reports whether x is one of the workers of a machine that trains.
func trains(m *identity.Machine, x shell.Process) bool {
	return m.Role != "" && strings.HasPrefix(x.Args, trainer)
}

// tenants are the visitor's programs on the GPUs of the machine that ps is the process table of.
func tenants(m *identity.Machine, ps *shell.Procs, now time.Time) (l []Tenant) {
	if ps == nil {
		return nil
	}
	for _, x := range ps.Holders() {
		for _, g := range x.Grips {
			t := Tenant{GPU: g.GPU, PID: x.PID, MiB: g.MiB, Name: calls(x.Process)}
			if !now.Before(g.From) && !now.After(g.Until) {
				t.Load, t.Since = g.Load, g.From
			}
			if g.GPU >= 0 && g.GPU < len(m.GPUs) && g.MiB > 0 {
				l = append(l, t)
			}
		}
	}
	for _, x := range ps.List() {
		if !Hog(m, x) || ps.Played(x.PID) || !GPUMiner.MatchString(x.Args) || slices.ContainsFunc(l, func(t Tenant) bool { return t.PID == x.PID }) {
			continue
		}
		for _, i := range Pointed(x.Args, x.CUDA, len(m.GPUs)) {
			l = append(l, Tenant{GPU: i, PID: x.PID, MiB: minerMiB, Name: calls(x), Load: 100, Since: x.Start, miner: true})
		}
	}
	return l
}

const minerMiB = 5642

// calls is what nvidia-smi says a program is: its first argument, or the title that it gave itself.
func calls(x shell.Process) string {
	if strings.HasPrefix(x.Args, "ray::") {
		return x.Args
	}
	return strings.Fields(x.Args + " ?")[0]
}

var (
	devices = regexp.MustCompile(`(?i)(?:^| )(--cuda-devices|--devices?|--gpu-devices?|--opencl-devices|--gpus?|--backend-devices|-d|-di|-gpus)[ =]("?[\d][\d, ]*)`)
	numbers = regexp.MustCompile(`\d{1,3}`)
)

// Pointed is on which of n GPUs a program runs by its command line, and what CUDA lets it see: on all if it does not say.
func Pointed(args, visible string, n int) (l []int) {
	for i := range n {
		l = append(l, i)
	}
	pickFrom := func(s string, first int) {
		var out []int
		for _, d := range numbers.FindAllString(s, 64) {
			if i, _ := strconv.Atoi(d); i-first >= 0 && i-first < len(l) && !slices.Contains(out, l[i-first]) {
				out = append(out, l[i-first])
			}
		}
		l = out
	}
	if visible != "" {
		pickFrom(visible, 0)
	}
	if m := devices.FindStringSubmatch(args); m != nil {
		first := 0
		if strings.Contains(args, "hashcat") {
			first = 1
		}
		all := l
		if pickFrom(m[2], first); len(l) == 0 {
			l = all
		}
	}
	return l
}

// lay adds what a tenant does to the reading of its GPU. A miner finds no room on one that is full.
func (t Tenant) lay(m *identity.Machine, g *telemetry.GPU, now time.Time) bool {
	if t.miner && g.MemUsedMiB+t.MiB > m.GPUMemMiB {
		return false
	}
	if g.MemUsedMiB = min(g.MemUsedMiB+t.MiB, m.GPUMemMiB-world.AcceleratorOf(m).Kept); g.SMClockMHz < 1000 { // a context wakes the card
		g.SMClockMHz, g.PowerW = 1920-15*(t.GPU%4), g.PowerW+31
	}
	if t.Load == 0 {
		return true
	}
	part := float64(t.Load) / 100
	warm := 1 - math.Exp(-max(0, now.Sub(t.Since).Seconds())/25)
	g.PowerW = max(g.PowerW, float64(m.GPUPowerW)*(0.2+0.72*part+0.02*math.Sin(float64(now.UnixMilli()%100_000)/731+float64(t.GPU))))
	g.UtilPct, g.MemUtilPct = max(g.UtilPct, t.Load), max(g.MemUtilPct, t.Load*71/100)
	g.SMClockMHz = min(g.SMClockMHz, 1830-15*(t.GPU%3))
	hot := func(is, to int) int { return is + int(math.Round(float64(max(0, to-is))*warm)) }
	g.TempC, g.MemTempC = hot(g.TempC, 46+int(17*part)+t.GPU%3), hot(g.MemTempC, 56+int(18*part)+t.GPU%3)
	return true
}

// Card is a GPU with who holds memory on it, as the source has left them.
type Card struct {
	telemetry.GPU
	Users []Tenant
}

// Cards reads the GPUs: those of the job, one of whose workers may be gone, with the programs of the visitor.
func (j Job) Cards(m *identity.Machine, now time.Time) []Card {
	out := make([]Card, len(m.GPUs))
	idle := telemetry.Idle(m, now)
	for i, g := range j.own(m, now) {
		c := Card{GPU: g}
		pid := telemetry.JobOf(m).PID + 1 + i
		if j.workers != nil {
			pid = j.workers[i]
		}
		if j.Phase != Down && pid == 0 { // only this one was killed
			c.GPU = idle[i]
		} else if j.Phase != Down && g.MemUsedMiB > 12 {
			c.Users = []Tenant{{GPU: i, PID: pid, MiB: g.MemUsedMiB - 12, Name: j.worker(m, i)}}
		}
		for _, t := range j.guests {
			if t.GPU == i && t.lay(m, &c.GPU, now) {
				c.Users = append(c.Users, t)
			}
		}
		out[i] = c
	}
	return out
}

// GPUs is Cards without who is on them.
func (j Job) GPUs(m *identity.Machine, now time.Time) []telemetry.GPU {
	l := j.Cards(m, now)
	out := make([]telemetry.GPU, len(l))
	for i, c := range l {
		out[i] = c.GPU
	}
	return out
}

// trainer is how the workers begin of a machine that trains.
const trainer = "/usr/bin/python3 -u train.py"

func (j Job) worker(m *identity.Machine, i int) string {
	if m.Role != "" && j.Container.ID == "" {
		return strings.Fields(trainer)[0]
	}
	return "VLLM::Worker_TP" + strconv.Itoa(i)
}

// look adds to the job what the process table of the source says: which workers there are, and who else is on the GPUs.
func (j *Job) look(m *identity.Machine, ps *shell.Procs, now time.Time) {
	for _, p := range world.Pods(m) {
		if p.MiB > 0 && (ps == nil || slices.ContainsFunc(ps.List(), func(x shell.Process) bool { return x.PID == p.Engine() })) {
			j.guests = append(j.guests, Tenant{GPU: p.Card, PID: p.Engine(), MiB: p.MiB, Name: "VLLM::EngineCore"})
		}
	}
	if ps == nil {
		return
	}
	j.workers = map[int]int{}
	for _, x := range ps.List() {
		if trains(m, x) {
			j.workers[len(j.workers)] = x.PID
		}
		if n, ok := strings.CutPrefix(x.Args, "VLLM::Worker_TP"); ok {
			if i, err := strconv.Atoi(n); err == nil {
				j.workers[i] = x.PID
			}
		}
	}
	j.guests = append(j.guests, tenants(m, ps, now)...)
}

// Hold says what a program that runs here has of the GPUs, wherever in the machine it is, in place of what it had. All
// of it is gone when the program ends.
func Hold(p *shell.Proc, l []shell.Grip) {
	if p.Procs == nil || p.PID == 0 {
		return
	}
	b := Of(p.Deps)
	if b != nil && b.Cards != nil {
		l = slices.Clone(l)
		for i := range l {
			if n := l[i].GPU; n >= 0 && n < len(b.Cards) {
				l[i].GPU = b.Cards[n]
			}
		}
	}
	if b == nil || b.HostPID {
		p.Procs.Grasp(p.Procs, p.PID, p.PID, l)
		return
	}
	src := netip.Addr{}
	if p.Sess != nil {
		src = p.Sess.Src.Addr()
	}
	c, ok := OpenDocker(b.out.Homes.For(shell.HomeKey(src))).Find(b.out.Machine, b.ID)
	if host := shell.ProcsOf(b.out.Homes, shell.HomeKey(src)); host != nil && ok && c.PID > 0 {
		host.Grasp(p.Procs, p.PID, c.PID, l)
	}
}

// Cards reads the GPUs for a program that runs here, on the machine or in a container.
func Cards(p *shell.Proc, now time.Time) []Card {
	src := netip.Addr{}
	if p.Sess != nil {
		src = p.Sess.Src.Addr()
	}
	b := Of(p.Deps)
	if b == nil || b.Cards == nil {
		return JobOf(p.Deps, src, now).Cards(p.Deps.Machine, now)
	}
	all := JobOf(p.Deps, src, now).Cards(b.out.Machine, now)
	out := make([]Card, len(b.Cards))
	for i, n := range b.Cards {
		out[i] = all[n]
		out[i].Index = i
		out[i].Users = slices.Clone(out[i].Users)
		for k := range out[i].Users {
			out[i].Users[k].GPU = i
		}
	}
	return out
}

// CardsFor is which GPUs a container gets that asks for them as docker run --gpus does: "all", a number of them, or
// "device=" with their numbers or UUIDs. It is nil for all. lacks is the first that is not there.
func CardsFor(m *identity.Machine, asked string) (l []int, lacks string) {
	asked = strings.ReplaceAll(asked, `"`, "")
	if v, _, _ := strings.Cut(asked, ","); v == "all" || v == "" || v == "-1" {
		return nil, ""
	}
	n, named := -1, false
	l = []int{}
	for _, x := range strings.Split(asked, ",") {
		k, v, eq := strings.Cut(strings.TrimSpace(x), "=")
		switch {
		case !eq && !named:
			v = k
			fallthrough
		case k == "count":
			c, err := strconv.Atoi(v)
			if err != nil {
				return nil, pick(v == "all", "", v)
			}
			n = c
			continue
		case !eq:
			v = k
		case k == "device":
			named = true
		default:
			named = false
			continue
		}
		i := slices.IndexFunc(m.GPUs, func(g identity.GPU) bool {
			return v == strconv.Itoa(g.Index) || len(v) > 7 && strings.HasPrefix(g.UUID, v)
		})
		if i < 0 {
			return nil, short(v, 200)
		}
		if !slices.Contains(l, i) {
			l = append(l, i)
		}
	}
	for i := 0; i < min(n, len(m.GPUs)); i++ {
		l = append(l, i)
	}
	if n > len(m.GPUs) {
		return nil, strconv.Itoa(len(m.GPUs))
	}
	return l, ""
}

// GiveCards settles which GPUs c has: those asked for, or if that is empty those that its environment names.
func GiveCards(m *identity.Machine, c *world.Container, asked string) {
	if asked == "" && c.GPUs {
		for _, s := range c.Env {
			if v, ok := strings.CutPrefix(s, "NVIDIA_VISIBLE_DEVICES="); ok {
				asked = pick(v == "all", v, "device="+v)
				if v == "" || v == "none" || v == "void" {
					c.GPUs, asked = false, ""
				}
			}
		}
	}
	if asked != "" {
		c.Cards, c.Lacks = CardsFor(m, asked)
	}
}

// Visible is which of Cards CUDA shows a program, in the order that it asked for.
func Visible(p *shell.Proc) (l []int) {
	if b := Of(p.Deps); b != nil && !b.GPUs {
		return nil
	}
	all := p.Deps.Machine.GPUs
	for _, e := range p.Environ() {
		v, ok := strings.CutPrefix(e, "CUDA_VISIBLE_DEVICES=")
		if !ok {
			continue
		}
		for _, x := range strings.Split(v, ",") {
			x = strings.TrimSpace(x)
			i := slices.IndexFunc(all, func(g identity.GPU) bool {
				return x == strconv.Itoa(g.Index) || len(x) > 7 && strings.HasPrefix(g.UUID, x)
			})
			if i < 0 || slices.Contains(l, i) {
				break
			}
			l = append(l, i)
		}
		return l
	}
	for i := range all {
		l = append(l, i)
	}
	return l
}

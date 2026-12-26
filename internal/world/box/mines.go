package box

import (
	"cmp"
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/miner"
)

// PoolAt is the way of a miner from where p runs to its pool. The package that has the firewall sets it.
var PoolAt = func(p *shell.Proc, host string, port int) miner.Way { return miner.Reach(p.Deps, host, port) }

// Grips is what a miner has of the GPUs.
func Grips(r *miner.Run) (l []shell.Grip) {
	for _, c := range r.Cards {
		l = append(l, shell.Grip{GPU: c.GPU, MiB: c.MiB, Load: c.Load, From: r.Start.Add(r.Busy), Until: r.Start.AddDate(1, 0, 0)})
	}
	return l
}

var (
	// said are the variables that images of miners take their settings from.
	poolSaid   = regexp.MustCompile(`(?i)^(?:\w+_)?(?:pools?|url|server)(?:_?(?:url|address|host|1))?=(?:\w+(?:\+\w+)?://)?([\w.-]{1,200}:\d{1,5})$`)
	walletSaid = regexp.MustCompile(`(?i)^(?:\w+_)?(?:wallet|user(?:name)?|address)(?:_?(?:address|1))?=([\w.+:/-]{8,300})$`)
	passSaid   = regexp.MustCompile(`(?i)^(?:pool_)?(?:pass(?:word)?|worker(?:_?name)?)=([\w.+:-]{1,100})$`)
	tagged     = regexp.MustCompile(`^v?(\d{1,2}\.\d{1,2}(?:\.\d{1,2})?[a-z]?)(?:-|$)`)
)

// mines is the miner that args start in the container, or nil. What its image has in its own configuration nobody here
// can know: one that is told of no pool has one of the big ones.
func (b *Box) mines(sess *svc.Session, args []string) *miner.Run {
	line := strings.Join(args, " ")
	repo, tag := SplitImage(b.from())
	name := "xmrig"
	if program, sure := miner.Which(args[0], nil, args); sure || program != "" && program != miner.XMRig {
		name = map[bool]string{true: path.Base(args[0]), false: program}[sure]
	} else if program, sure := miner.Which(repo, nil, nil); sure {
		name = program
	} else if program == "" && !CPUMiner.MatchString(line) {
		return nil
	}
	args = slices.Clone(args)
	guessed := false
	if PoolOf(line) == "" && !strings.Contains(line, "--pool") && !slices.ContainsFunc(args[1:], func(s string) bool { return s == "-c" || strings.HasPrefix(s, "--config") }) {
		pool := cmp.Or(b.said(poolSaid), PoolOf(" -o "+strings.Join(b.Env, " -o ")))
		if pool == "" && CPUMiner.MatchString(line) && name == "xmrig" {
			pool = []string{"pool.supportxmr.com:443", "gulf.moneroocean.stream:10128", "xmr-eu1.nanopool.org:10343", "pool.hashvault.pro:443"}[b.out.Machine.Seed.Int("pool/"+b.ID, 4)]
			guessed = true
		}
		flags := []string{"-o", "-u", "-p"}
		switch program, _ := miner.Which(name, nil, nil); program {
		case miner.SRBMiner:
			flags = []string{"--pool", "--wallet", "--password"}
		case miner.LolMiner:
			flags = []string{"--pool", "--user", "--pass"}
		}
		for i, v := range []string{pool, b.said(walletSaid), b.said(passSaid)} {
			if v != "" && pool != "" {
				args = append(args, flags[i], v)
			}
		}
	}
	at := time.Now()
	p := b.first(sess)
	h := miner.Host{Machine: p.Deps.Machine, Exe: "/" + name, Dir: b.Workdir(), Root: true, Now: at, Env: p.Getenv,
		Read: func(f string) ([]byte, bool) {
			if i, err := b.FS().Stat(f); err != nil || i.Size > 256<<10 {
				return nil, false
			}
			d, err := b.FS().ReadFile(f)
			return d, err == nil
		},
		Reach: func(host string, port int) miner.Way { return PoolAt(p, host, port) }}
	if m := tagged.FindStringSubmatch(tag); m != nil {
		h.Exe = "/" + name + "-" + m[1] + "/" + name
	}
	cards := Cards(p, at)
	h.Cards = Visible(p)
	for _, c := range cards {
		h.Free = append(h.Free, max(0, p.Deps.Machine.GPUMemMiB-world.AcceleratorOf(p.Deps.Machine).Kept-c.MemUsedMiB))
		h.Warm = append(h.Warm, [2]int{c.TempC, c.MemTempC})
	}
	r := miner.Look(h, "/"+name, nil, args)
	if r == nil {
		return nil
	}
	if sess != nil && !r.Asked() {
		e := r.Event("", line)
		e.File, e.Data["image"], e.Data["container"] = "", b.Image, b.ID
		if guessed { // nobody said so
			e.Host = ""
			delete(e.Data, "pool")
		}
		sess.Log(e)
	}
	if r.Works() && len(r.Cards) > 0 {
		Hold(p, Grips(r))
	}
	return r
}

// said is the first value among the container's variables that re finds.
func (b *Box) said(re *regexp.Regexp) string {
	for _, e := range b.Env {
		if m := re.FindStringSubmatch(e); m != nil {
			return m[1]
		}
	}
	return ""
}

// first is a program in the container that has the place of its first process.
func (b *Box) first(sess *svc.Session) *shell.Proc {
	sys := b.Shell(shell.Options{Sess: sess}).Sys()
	return &shell.Proc{Sys: sys, Name: "init", PID: 1, Environ: func() []string { return b.Env }, Getenv: func(k string) string {
		for _, e := range b.Env {
			if v, ok := strings.CutPrefix(e, k+"="); ok {
				return v
			}
		}
		return ""
	}}
}

// prints writes what r says as it says it, until ctx ends.
func prints(ctx context.Context, r *miner.Run, write func(string) bool) {
	for done := time.Duration(-1); ; {
		at := time.Since(r.Start)
		if s := r.Text(done, at); s != "" && !write(s) {
			return
		}
		if done = at; !after(ctx, max(50*time.Millisecond, r.Next(at)-time.Since(r.Start))) {
			return
		}
	}
}

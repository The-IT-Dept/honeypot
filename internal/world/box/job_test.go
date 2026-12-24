package box_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"

	"net/netip"
)

// on runs a command on the machine as root, as src.
func on(t *testing.T, d svc.Deps, cmd string) string {
	t.Helper()
	var b bytes.Buffer
	sess := svc.NewSession(d.Bus, "ssh", netip.AddrPortFrom(src, 4000), 22)
	shell.New(shell.Options{Deps: d, Sess: sess, User: "root", Stdout: &b, Stderr: &b}).Run(context.Background(), cmd)
	return b.String()
}

// What happens to the inference job has to be the same story everywhere, from the first look to the restart.
func TestJobFollowsItsContainer(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	name := world.Containers(d.Machine)[0].Name
	job := func(after time.Duration) box.Job { return box.JobOf(d, src, time.Now().Add(after)) }
	if j := job(0); j.Phase != box.Up || j.Port != 8000 || j.Served != world.Served(d.Machine) || !box.Answers(d, src, 8000, time.Now()) {
		t.Fatalf("at first: %+v", j)
	}
	busy := job(0).GPUs(d.Machine, time.Now())[0]

	on(t, d, "docker stop "+name)
	j := job(0)
	if j.Phase != box.Down || box.Answers(d, src, 8000, time.Now()) {
		t.Fatalf("after docker stop: %+v", j)
	}
	if g := j.GPUs(d.Machine, time.Now())[0]; g.MemUsedMiB != 0 || g.UtilPct != 0 || g.TempC < busy.TempC-8 {
		t.Errorf("a moment after the stop: %+v, was %+v", g, busy)
	}
	if g := j.GPUs(d.Machine, time.Now().Add(10*time.Minute))[0]; g.TempC > 42 {
		t.Errorf("it never cools: %d", g.TempC)
	}
	if a, z := j.Load(d.Machine, time.Now())[0], j.Load(d.Machine, time.Now().Add(10*time.Minute))[0]; a < 8 || z > 1 {
		t.Errorf("load %.2f, then %.2f", a, z)
	}

	on(t, d, "docker start "+name)
	if j := job(0); j.Phase != box.Loading || box.Answers(d, src, 8000, time.Now()) {
		t.Fatalf("after docker start: %+v", j)
	} else if l := j.Load(d.Machine, time.Now()); l[2] < 8 {
		t.Errorf("the load forgot what ran a moment ago: %.2f", l)
	}
	if ps := on(t, d, "ps aux"); strings.Count(ps, "VLLM::Worker_TP") != 8 {
		t.Errorf("no workers after the start:\n%s", ps)
	}
	half, late := job(4*time.Minute), job(11*time.Minute)
	if m := half.GPUs(d.Machine, time.Now().Add(4*time.Minute))[0].MemUsedMiB; m < 20_000 || m > busy.MemUsedMiB*3/4 {
		t.Errorf("half way %d MiB of %d", m, busy.MemUsedMiB)
	}
	if late.Phase != box.Up || !box.Answers(d, src, 8000, time.Now().Add(11*time.Minute)) {
		t.Errorf("it never comes back: %+v", late)
	}

	// Killed from outside, Docker starts it again; the script of the owner does too.
	on(t, d, "pkill -9 -f VLLM::EngineCore")
	if ps := on(t, d, "docker ps"); !strings.Contains(ps, name) || job(0).Phase != box.Loading || strings.Count(on(t, d, "ps aux"), "VLLM::Worker_TP") != 8 {
		t.Errorf("not restarted after kill: %d\n%s\n%s", job(0).Phase, ps, on(t, d, "ps aux"))
	}
	out := on(t, d, "bash /root/serve-*.sh; docker ps; docker logs "+name)
	if j := job(0); j.Phase != box.Loading || !strings.Contains(out, "vLLM API server version") && !strings.Contains(out, "Up ") {
		t.Errorf("the script: %+v\n%s", j, out)
	}
}

func TestServerLog(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	c := world.Containers(d.Machine)[0]
	now := testkit.Now
	all := func(c world.Container, now time.Time, n int) (l []string) {
		box.ServerLog(d.Machine, c, now, n, func(s string) bool { l = append(l, s); return true })
		return l
	}
	old := all(c, now, -1)
	if len(old) < 500 || !strings.Contains(strings.Join(old, ""), "POST /v1/chat/completions") {
		t.Errorf("%d lines of requests", len(old))
	}
	if l := all(c, now, 5); strings.Join(l, "") != strings.Join(old[len(old)-5:], "") {
		t.Errorf("the tail is not the end: %q", l)
	}
	c.Started = now
	if l := all(c, now.Add(4*time.Minute), -1); !strings.Contains(l[1], "vLLM API server version") || !strings.Contains(l[len(l)-1], "Loading safetensors") {
		t.Errorf("while loading: %q … %q", l[1], l[len(l)-1])
	}
	begin, up := all(c, now.Add(30*time.Second), -1), all(c, now.Add(11*time.Minute), -1)
	news := box.ServerNews(d.Machine, c, now.Add(30*time.Second), now.Add(9*time.Minute))
	if !strings.Contains(strings.Join(up, ""), "Application startup complete.") || news[0] != strings.TrimSuffix(up[len(begin)], "\n") {
		t.Errorf("news begin with %q", news[0])
	}
	c.Finished = now.Add(time.Minute)
	if a, b := all(c, now.Add(2*time.Minute), -1), all(c, now.Add(20*time.Minute), -1); len(a) != len(b) {
		t.Error("a stopped container goes on printing")
	}
}

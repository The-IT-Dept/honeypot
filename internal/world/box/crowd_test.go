package box_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The server that was there first has the GPUs' memory. One that comes later does not take its place.
func TestASecondServerFindsTheGPUsFull(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	now := testkit.Now
	src := netip.MustParseAddr("198.51.100.7")
	own := box.JobOf(d, src, now)
	c := world.Container{ID: "ab" + own.Container.ID[2:], Name: "m1", Image: "vllm/vllm-openai:v0.33.0", GPUs: true, Args: []string{"vllm", "serve", "--model", "Qwen/Qwen3-8B"}, Created: now}
	files := d.Homes.For(shell.HomeKey(src))
	box.ChangeDocker(files, func(r *box.Docker) { r.Add(c); r.Start(c.ID, now) })
	if j := box.JobOf(d, src, now.Add(time.Minute)); j.Container.ID != own.Container.ID || j.Port != own.Port || j.Phase != box.Up {
		t.Errorf("%+v has the GPUs", j)
	}
	box.ChangeDocker(files, func(r *box.Docker) { r.Stop(own.Container.ID, now, 0); r.Start(c.ID, now.Add(time.Second)) })
	if j := box.JobOf(d, src, now.Add(time.Minute)); j.Container.ID != c.ID {
		t.Errorf("nobody else is there, and %+v has them", j)
	}
}

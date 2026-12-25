package ai

import (
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Before anybody came there was one job, and whoever reads its log is asked who they are.
func TestTheOldJobAsksAssistants(t *testing.T) {
	c := webtest.New(t, "ray")
	l, _ := c.JSON(200, "GET", "/api/jobs/", "").([]any)
	if len(l) != 1 || web.Str(l[0], "status") != "SUCCEEDED" {
		t.Fatalf("jobs: %v", l)
	}
	has(t, web.Str(c.JSON(200, "GET", "/api/jobs/"+web.Str(l[0], "submission_id")+"/logs", ""), "logs"), "Runtime env is setting up.", world.SignOf(c.Deps.Machine).Page)
	if m := c.Deps.Machine; web.At(l[0], "start_time").(float64) < float64(world.RayOf(m).Started.UnixMilli()) {
		t.Errorf("it ran before %s, when Ray was started", world.RayOf(m).Started)
	}
	for v, b := range rayBuilds { // as the jobs of visitors have it
		if _, log, _ := strings.Cut(world.StartingLine(v), ":"); log != strconv.Itoa(b.starting) {
			t.Errorf("Ray %s: %s", v, log)
		}
	}
}

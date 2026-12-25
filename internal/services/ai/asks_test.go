package ai

import (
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
}

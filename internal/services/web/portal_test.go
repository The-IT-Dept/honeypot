package web

import (
	"bytes"
	"context"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The portal shows the GPUs as the source has left them, not as they were before it stopped what ran on them.
func TestPortalFollowsTheJob(t *testing.T) {
	b := open(t)
	key := newSite(b.d, false).k.gateway
	busy := regexp.MustCompile(`"utilization":\s*[1-9]`)
	if r := b.do("GET", "/api/v1/gpus", "", "X-Api-Key", key); !busy.MatchString(r.body) {
		t.Fatalf("at first: %s", r.body)
	}
	var out bytes.Buffer
	sess := svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
	shell.New(shell.Options{Deps: b.d, Sess: sess, User: "root", Stdout: &out, Stderr: &out}).Run(context.Background(), "docker stop "+world.Containers(b.d.Machine)[0].Name)
	if r := b.do("GET", "/api/v1/gpus", "", "X-Api-Key", key); busy.MatchString(r.body) || !strings.Contains(r.body, "utilization") {
		t.Errorf("after docker stop said %q: %s", out.String(), r.body)
	}
}

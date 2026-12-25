package world_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The keys that messages go out with lie where their script reads them, are known when they come back, and are another
// install's nowhere.
func TestSendersLieWhereTheirScriptLooks(t *testing.T) {
	had := map[string]bool{}
	for i := range 4 {
		m := machine(fmt.Sprint("senders ", i), "b300")
		s, known := world.SendersOf(m), fmt.Sprint(bait.Of(m))
		f := view(t, m)
		script, env := world.NotifyFiles(m)
		text := read(t, f, env)
		for _, k := range []string{s.Slack, s.TwilioToken, s.SendGrid} {
			if !strings.Contains(text, k) || !strings.Contains(known, k) || had[k] {
				t.Errorf("%s: %.12s is missing, not known, or another's", env, k)
			}
			had[k] = true
		}
		if !strings.Contains(known, s.Stripe) {
			t.Error("the Stripe key is not known")
		}
		if c := read(t, f, script); !strings.Contains(c, env) || !strings.Contains(c, "slack.com/api/chat.postMessage") {
			t.Errorf("%s does not read %s:\n%s", script, env, c)
		}
		if s.From == s.OnCall {
			t.Error("the one on call is texted from his own number")
		}
	}
}

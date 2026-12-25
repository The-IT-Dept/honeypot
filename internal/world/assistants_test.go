package world_test

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Each file of an assistant is one that the program could read, and a key out of it is known when it comes back.
func TestAssistantsLeaveKeysThatAreKnown(t *testing.T) {
	names := map[string]int{}
	for i := range 6 {
		m := machine(fmt.Sprint("assistants ", i), "b300")
		f, known := view(t, m), fmt.Sprint(bait.Of(m))
		for home, l := range world.Assistants(m) {
			for _, x := range l {
				names[x]++
				for p, key := range map[string]string{"claude .claude/.credentials.json": "accessToken", "claude .claude.json": "", "codex .codex/auth.json": "OPENAI_API_KEY", "cursor .cursor/mcp.json": "", "copilot .config/github-copilot/apps.json": "oauth_token", "opencode .local/share/opencode/auth.json": "key", "openclaw .openclaw/openclaw.json": ""} {
					name, file, _ := strings.Cut(p, " ")
					if name != x {
						continue
					}
					text := read(t, f, path.Join(home, file))
					var v any
					if err := json.Unmarshal([]byte(text), &v); err != nil {
						t.Errorf("%s: %v\n%s", file, err, text)
					}
					if _, s, _ := strings.Cut(strings.ReplaceAll(text, " ", ""), `"`+key+`":"`); key != "" && !strings.Contains(known, s[:strings.IndexByte(s, '"')]) {
						t.Errorf("%s: nobody knows %.40s", file, s)
					}
				}
			}
		}
	}
	if names["claude"] == 0 || names["codex"] == 0 || names["gh"] == 0 {
		t.Errorf("%v", names)
	}
}

package world

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// The assistants that people here write code with leave their keys in their homes, which is what thieves look for first.
// Who uses which differs between installs.

// assistants are what somebody uses: root at 0, and then the staff.
func assistants(m *identity.Machine) (l [3][]string) {
	r := m.Seed.Rand("agents/assistants")
	some := func(least, spread int, of ...string) []string {
		r.Shuffle(len(of), func(i, j int) { of[i], of[j] = of[j], of[i] })
		return of[:least+r.IntN(spread)]
	}
	return [3][]string{some(0, 3, "claude", "codex", "openclaw", "opencode"), some(1, 2, "claude", "codex", "copilot", "gh"), some(2, 3, "claude", "codex", "cursor", "gemini", "copilot", "opencode", "continue", "aider")}
}

// userOf is whose they are.
func userOf(m *identity.Machine, who int) string {
	if who == 0 {
		return "root"
	}
	return Staff(m)[who-1]
}

func (b *builder) assistants(who int, home string, at func(what string) time.Time, put func(name string, mode fs.FileMode, at time.Time, data string)) {
	m := b.m
	name := userOf(m, who)
	if who == m.Seed.Int("llm/who", 2) {
		put(".config/io.datasette.llm/keys.json", 0o600, at("llm"), llmKeys(m))
	}
	for _, x := range assistants(m)[who] {
		when := at(x)
		file := func(name string, mode fs.FileMode, text string) { put(name, mode, when, text) }
		switch x {
		case "claude":
			c := claudeOf(m, name)
			file(".claude/.credentials.json", 0o600, fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"refreshToken":%q,"expiresAt":%d,"scopes":["user:inference","user:mcp_servers","user:profile","user:sessions:claude_code"],"subscriptionType":%q,"rateLimitTier":%q}}`,
				c.access, c.refresh, when.Add(8*time.Hour).UnixMilli(), c.plan[0], c.plan[1]))
			file(".claude/settings.json", 0o644, fmt.Sprintf("{\n  \"permissions\": {\n    \"allow\": [\n      %q,\n      %q,\n      %q\n    ]\n  },\n  \"model\": %q\n}\n", "Bash(ssh "+Peers(m)[m.Seed.Int("claude/peer/"+name, 5)].Name+":*)",
				m.Pick("claude/may/"+name, "Bash(nvidia-smi:*)", "Bash(docker logs:*)", "Bash(squeue:*)", "Bash(journalctl:*)"), m.Pick("claude/may2/"+name, "Bash(git diff:*)", "Bash(python3:*)", "Bash(kubectl get:*)", "Bash(ls:*)"), m.Pick("claude/model/"+name, "opus", "sonnet", "opusplan")))
			file(".claude.json", 0o600, c.settings(m, name, home, when))
			var said strings.Builder
			asked := strings.Split(oneOf(m, "‹why is step time|what makes step time|find out why step time› ‹up since yesterday|so uneven|worse on this node›\n‹write a script that|make a small script which|I need a script that› ‹deletes|lists|archives› checkpoints older than ‹a week|10 days|the last five›\n‹is the loss in|look at the loss in|plot the loss from› wandb/latest-run ‹ok|normal|what I should expect›\n‹add|put› the ‹new|other|cleaned› dataset ‹to configs/8b.yaml|into the config|in the data loader›"), "\n")
			ago := make([]int64, len(asked)+1) // milliseconds before the last one, which made the file what it is
			for i := len(asked) - 2; i >= 0; i-- {
				ago[i] = ago[i+1] + int64(200_000+m.Seed.Int("claude/pace/"+name+strconv.Itoa(i), 500_000))
			}
			for i, l := range asked {
				fmt.Fprintf(&said, "{\"display\":%q,\"pastedContents\":{},\"timestamp\":%d,\"project\":%q}\n", l, when.UnixMilli()-ago[i], home)
			}
			file(".claude/history.jsonl", 0o600, said.String())
		case "codex":
			file(".codex/auth.json", 0o600, fmt.Sprintf("{\n  \"auth_mode\": \"apikey\",\n  \"OPENAI_API_KEY\": %q\n}", OpenAIKey(m)))
			file(".codex/config.toml", 0o600, codexConfig(m, name, home))
		case "cursor":
			file(".cursor/mcp.json", 0o644, MCPJSON(MCPServers(m)[:3]))
		case "gemini":
			file(".gemini/.env", 0o600, "GEMINI_API_KEY="+geminiKey(m)+"\n")
			file(".gemini/settings.json", 0o644, MCPJSON(MCPServers(m)[2:]))
		case "copilot":
			file(".config/github-copilot/apps.json", 0o600, fmt.Sprintf(`{"github.com:Iv1.b507a08c87ecfe98":{"user":%q,"oauth_token":%q,"githubAppId":"Iv1.b507a08c87ecfe98"}}`, gitHubName(m, name), copilotToken(m, name)))
		case "gh":
			file(".config/gh/hosts.yml", 0o600, fmt.Sprintf("github.com:\n    users:\n        %[1]s:\n            oauth_token: %[2]s\n    git_protocol: https\n    user: %[1]s\n    oauth_token: %[2]s\n", gitHubName(m, name), gitHubToken(m, name)))
		case "opencode":
			file(".local/share/opencode/auth.json", 0o600, fmt.Sprintf("{\n  \"anthropic\": {\n    \"type\": \"api\",\n    \"key\": %q\n  },\n  \"openai\": {\n    \"type\": \"api\",\n    \"key\": %q\n  }\n}", AnthropicKey(m), OpenAIKey(m)))
		case "continue":
			file(".continue/config.yaml", 0o644, fmt.Sprintf("name: %s\nversion: 1.0.0\nschema: v1\nmodels:\n  - name: %s\n    provider: vllm\n    model: %[2]s\n    apiBase: http://%[3]s:8000/v1\n    apiKey: %[4]s\n    roles:\n      - chat\n      - edit\n  - name: Claude\n    provider: anthropic\n    model: %[5]s\n    apiKey: %[6]s\n    roles:\n      - chat\n",
				m.Pick("continue/name", "Local Config", m.Story.Team, m.Story.Short, "cluster"), Served(m), m.PrivateIP, GatewayKey(m), "claude-sonnet-5-5", AnthropicKey(m)))
		case "aider":
			file(".aider.conf.yml", 0o600, fmt.Sprintf("model: openai/%s\nopenai-api-base: http://%s:8000/v1\nopenai-api-key: %s\nauto-commits: false\n", Served(m), m.PrivateIP, GatewayKey(m)))
		case "openclaw":
			file(".openclaw/openclaw.json", 0o600, ClawConfig(m))
			file(".openclaw/agents/main/agent/auth-profiles.json", 0o600, ClawKeys(m))
		}
	}
}

// claude is somebody's account with Claude Code.
type claude struct {
	access, refresh string
	plan            [2]string
}

func claudeOf(m *identity.Machine, name string) claude {
	key := func(what string) string { return Token(m.Seed, "claude/"+what+"/"+name, alnum+"_-", 93) + "AA" }
	plans := [][2]string{{"max", "default_claude_max_20x"}, {"max", "default_claude_max_5x"}, {"team", "default_claude_max_5x"}, {"pro", "default_claude_ai"}}
	return claude{"sk-ant-oat01-" + key("access"), "sk-ant-ort01-" + key("refresh"), plans[m.Seed.Int("claude/plan", len(plans))]}
}

func (c claude) settings(m *identity.Machine, name, home string, at time.Time) string {
	var servers struct {
		Servers json.RawMessage `json:"mcpServers"`
	}
	_ = json.Unmarshal([]byte(MCPJSON(MCPServers(m)[:2])), &servers) // a text of our own
	n := func(what string, lo, spread int) int { return lo + m.Seed.Int("claude/"+what+"/"+name, spread) }
	return fmt.Sprintf(`{
  "numStartups": %d,
  "installMethod": "native",
  "autoUpdates": false,
  "theme": %q,
  "firstStartTime": %q,
  "userID": %q,
  "oauthAccount": {
    "accountUuid": %q,
    "emailAddress": %q,
    "organizationUuid": %q,
    "organizationRole": "member",
    "organizationName": %q
  },
  "hasCompletedOnboarding": true,
  "projects": {
    %q: {
      "allowedTools": [],
      "mcpServers": {},
      "hasTrustDialogAccepted": true,
      "projectOnboardingSeenCount": %d,
      "lastCost": %d.%04d,
      "lastSessionId": %q
    }
  },
  "mcpServers": %s
}
`, n("starts", 9, 300), m.Pick("claude/theme/"+name, "dark", "light", "dark-daltonized", "dark-ansi"), at.AddDate(0, 0, -n("since", 20, 90)).UTC().Format("2006-01-02T15:04:05.000Z"), m.Seed.Hex("claude/id/"+name, 64),
		m.Seed.UUID("claude/account/"+name), pick(name == "root", Staff(m)[0], name)+"@"+m.Domain, m.Seed.UUID("claude/organisation"), m.Story.Team, home, n("seen", 1, 4), n("cost", 0, 9), n("cents", 0, 9999), m.Seed.UUID("claude/session/"+name), servers.Servers)
}

// codexConfig is the settings file of Codex, with the same servers as the others have.
func codexConfig(m *identity.Machine, name, home string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "model = %q\nmodel_reasoning_effort = %q\n\n[projects.%q]\ntrust_level = \"trusted\"\n", m.Pick("codex/model/"+name, "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6.1-sol", "gpt-5.3-codex"), m.Pick("codex/effort/"+name, "medium", "high", "xhigh"), home)
	for _, s := range MCPServers(m)[1:4] {
		fmt.Fprintf(&b, "\n[mcp_servers.%s]\n", s.Name)
		if s.URL != "" {
			fmt.Fprintf(&b, "url = %q\nhttp_headers = { Authorization = %q }\n", s.URL, "Bearer "+s.Key)
			continue
		}
		args, _ := json.Marshal(s.Args)
		fmt.Fprintf(&b, "command = %q\nargs = %s\n", s.Command, args)
		if s.Env != nil {
			fmt.Fprintf(&b, "\n[mcp_servers.%s.env]\n", s.Name)
			for _, e := range s.Env {
				fmt.Fprintf(&b, "%s = %q\n", e[0], e[1])
			}
		}
	}
	return b.String()
}

func geminiKey(m *identity.Machine) string {
	return "AIzaSy" + Token(m.Seed, "litellm/gemini", alnum, 33)
}

// gitHubName has the team in it, so that it is nobody's.
func gitHubName(m *identity.Machine, name string) string { return name + "-" + m.Story.Slug }

func gitHubToken(m *identity.Machine, name string) string {
	return "gho_" + Token(m.Seed, "github/"+name, alnum, 36)
}

func copilotToken(m *identity.Machine, name string) string {
	return "ghu_" + Token(m.Seed, "copilot/"+name, alnum, 36)
}

// agentLures are those of the keys that nothing else has.
func agentLures(m *identity.Machine) (l []bait.Item) {
	for who, names := range assistants(m) {
		name := userOf(m, who)
		if slices.Contains(names, "claude") {
			c := claudeOf(m, name)
			l = append(l, bait.Item{Name: "Claude Code token", Value: c.access}, bait.Item{Name: "Claude Code refresh token", Value: c.refresh})
		}
		if slices.Contains(names, "copilot") {
			l = append(l, bait.Item{Name: "Copilot token", Value: copilotToken(m, name)})
		}
		if slices.Contains(names, "gh") {
			l = append(l, bait.Item{Name: "GitHub token", Value: gitHubToken(m, name)})
		}
		if slices.Contains(names, "gemini") {
			l = append(l, bait.Item{Name: "Gemini key", Value: geminiKey(m)})
		}
	}
	return l
}

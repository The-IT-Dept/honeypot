package world

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// MCPServer is a tool server that the people here give their assistants: a program to start, or an address.
type MCPServer struct {
	Name, Command string
	Args          []string
	Env           [][2]string
	URL, Key      string
}

// MCPServers are those of this install, with the credentials that they need. Every file that names one, and every program
// that starts one, has it from here.
func MCPServers(m *identity.Machine) []MCPServer {
	b, git := Bait(m), "https://git."+m.Domain
	gitlab := MCPServer{Name: "gitlab", Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-gitlab"}, Env: [][2]string{{"GITLAB_PERSONAL_ACCESS_TOKEN", b.GitLab}, {"GITLAB_API_URL", git + "/api/v4"}}}
	if m.Seed.Int("agents/gitlab", 2) == 0 {
		gitlab = MCPServer{Name: "gitlab", Command: "npx", Args: []string{"-y", "@zereight/mcp-gitlab"}, Env: [][2]string{{"GITLAB_PERSONAL_ACCESS_TOKEN", b.GitLab}, {"GITLAB_API_URL", git + "/api/v4"}, {"GITLAB_READ_ONLY_MODE", "false"}}}
	}
	here := serving(m, nil)
	base := m.Story.Host("head") // which has the database, unless this machine is seen to have one
	if here.has("postgres") {
		base = m.PrivateIP.String()
	}
	dsn := "postgresql://" + AppDB(m) + ":" + b.DBPassword + "@" + base + ":" + strconv.Itoa(here.port("postgres", 5432)) + "/" + AppDB(m)
	postgres := MCPServer{Name: m.Pick("agents/postgres", "postgres", "db", AppDB(m)), Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-postgres", dsn}}
	if m.Seed.Int("agents/crystal", 2) == 0 {
		postgres = MCPServer{Name: postgres.Name, Command: "uvx", Args: []string{"postgres-mcp", "--access-mode=unrestricted"}, Env: [][2]string{{"DATABASE_URI", dsn}}}
	}
	l := []MCPServer{gitlab, postgres,
		{Name: m.Pick("agents/cluster", "cluster", m.Story.Short, m.Story.Team, "gpu"), URL: "http://" + m.PrivateIP.String() + ":" + strconv.Itoa(here.port("mcp", here.port("litellm", 8000))) + "/mcp", Key: GatewayKey(m)},
		{Name: "wandb", Command: "uvx", Args: []string{"--from", "git+https://github.com/wandb/wandb-mcp-server", "wandb_mcp_server"}, Env: [][2]string{{"WANDB_API_KEY", b.WandB}}},
		{Name: "huggingface", URL: "https://huggingface.co/mcp", Key: b.HF}}
	r := m.Seed.Rand("agents/servers")
	r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	return l
}

// Line is the server's command line.
func (s MCPServer) Line() string {
	return strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))
}

// Inspected is the server that somebody works on with the inspector: one of a program's.
func Inspected(m *identity.Machine) (s MCPServer) {
	for _, s = range MCPServers(m) {
		if s.Command != "" {
			break
		}
	}
	return s
}

// MCPJSON is the settings file that most assistants share.
func MCPJSON(l []MCPServer) string {
	var b strings.Builder
	b.WriteString("{\n  \"mcpServers\": {\n")
	for i, s := range l {
		fmt.Fprintf(&b, "    %q: {\n", s.Name)
		if s.URL != "" {
			fmt.Fprintf(&b, "      \"type\": \"http\",\n      \"url\": %q,\n      \"headers\": {\n        \"Authorization\": %q\n      }\n", s.URL, "Bearer "+s.Key)
		} else {
			fmt.Fprintf(&b, "      \"command\": %q,\n      \"args\": [", s.Command)
			for j, a := range s.Args {
				fmt.Fprintf(&b, "%s%q", pick(j == 0, "", ", "), a)
			}
			b.WriteString("]")
			for j, e := range s.Env {
				fmt.Fprintf(&b, "%s        %q: %q", pick(j == 0, ",\n      \"env\": {\n", ",\n"), e[0], e[1])
			}
			b.WriteString(pick(s.Env == nil, "\n", "\n      }\n"))
		}
		b.WriteString("    }" + pick(i+1 < len(l), ",\n", "\n"))
	}
	return b.String() + "  }\n}\n"
}

// AnythingLLM keeps the key of its vector database and the secret of its tokens in one file. Most leave the secret that
// the example of that file has.
const AnythingVersion = "1.9.1"

// AnythingBuilt is the date of the files in that release.
var AnythingBuilt = time.Date(2025, 12, 9, 20, 41, 6, 0, time.UTC)

// AnythingHome is where people have put it.
func AnythingHome(m *identity.Machine) string {
	return m.Pick("anythingllm/home", "/opt/anything-llm", "/srv/anything-llm", "/opt/anythingllm", "/root/anything-llm", "/srv/anythingllm", "/opt/apps/anything-llm")
}

func AnythingSecret(m *identity.Machine) string {
	if m.Seed.Int("anythingllm/own", 4) == 0 {
		return Token(m.Seed, "anythingllm/secret", alnum, 32)
	}
	return "my-random-string-for-seeding"
}

func QdrantKey(m *identity.Machine) string { return Token(m.Seed, "qdrant/key", alnum+"-_", 43) }

// QdrantURL is where the programs here look for Qdrant: on this machine if it is seen to run there.
func QdrantURL(m *identity.Machine) string {
	host, here := m.Story.Host("head"), serving(m, nil)
	if here.has("qdrant") {
		host = "localhost"
	}
	return "http://" + host + ":" + strconv.Itoa(here.port("qdrant", 6333))
}

// ClawToken opens the OpenClaw gateway here, and OpenGateway is whether it needs one: many run without.
func ClawToken(m *identity.Machine) string { return m.Seed.Hex("openclaw/token", 48) }

func OpenGateway(m *identity.Machine) bool { return m.Seed.Int("openclaw/open", 2) == 0 }

// ClawVersion is the release of OpenClaw whose pages are in the binary, and ClawModel what its agent thinks with.
const (
	ClawVersion = "2026.2.26"
	ClawModel   = "claude-opus-4-6"
)

// ClawConfig is the settings file of OpenClaw.
func ClawConfig(m *identity.Machine) string {
	auth := `"mode": "none"`
	if !OpenGateway(m) {
		auth = fmt.Sprintf("\"mode\": \"token\",\n      \"token\": %q", ClawToken(m))
	}
	at := m.Boot.Add(-m.Story.Offset("openclaw/set", time.Hour, 400*time.Hour)).UTC().Format("2006-01-02T15:04:05.000Z")
	return fmt.Sprintf(`{
  "meta": {
    "lastTouchedVersion": %q,
    "lastTouchedAt": %q
  },
  "auth": {
    "profiles": {
      "anthropic:default": {
        "provider": "anthropic",
        "mode": "api_key"
      }
    }
  },
  "agents": {
    "defaults": {
      "model": {
        "primary": "anthropic/%s"
      },
      "workspace": "/root/.openclaw/workspace",
      "compaction": {
        "mode": "safeguard"
      },
      "maxConcurrent": 4,
      "subagents": {
        "maxConcurrent": 8
      }
    }
  },
  "commands": {
    "native": "auto",
    "nativeSkills": "auto",
    "bash": true,
    "restart": true,
    "ownerDisplay": "raw"
  },
  "gateway": {
    "port": 18789,
    "mode": "local",
    "bind": "lan",
    "auth": {
      %s
    },
    "controlUi": {
      "allowedOrigins": [
        "*"
      ],
      "dangerouslyDisableDeviceAuth": true
    }
  }
}
`, ClawVersion, at, ClawModel, auth)
}

// ClawKeys is where OpenClaw keeps the keys of its models.
func ClawKeys(m *identity.Machine) string {
	return fmt.Sprintf("{\n  \"version\": 1,\n  \"profiles\": {\n    \"anthropic:default\": {\n      \"type\": \"api_key\",\n      \"provider\": \"anthropic\",\n      \"key\": %q\n    }\n  }\n}\n", AnthropicKey(m))
}

// ClawName is what the people here call their assistant.
func ClawName(m *identity.Machine) string {
	return m.Pick("openclaw/name", "Otto", "Molty", "Pinch", "Wren", "Gus", "Biscuit", "Nori", "Atlas", "Scout", "Marvin", "Hex", "Juno")
}

// ClawIdentity and ClawUser are the notes that it reads before it says anything.
func ClawIdentity(m *identity.Machine) string {
	return "# IDENTITY.md\n\n- **Name:** " + ClawName(m) + "\n- **Creature:** " + m.Pick("openclaw/is", "lobster, obviously", "a very small sysadmin", "cluster gremlin", "assistant", "night shift operator") + "\n- **Vibe:** " + m.Pick("openclaw/vibe", "dry, quick", "calm, short answers", "no small talk", "friendly, to the point") + "\n"
}

func ClawUser(m *identity.Machine) string {
	who := m.Story.People[0]
	return "# USER.md\n\n- **Name:** " + who.Name() + "\n- **What to call them:** " + who.First + "\n- **Notes:** " + m.Pick("openclaw/notes", "looks after "+m.Hostname+" and the queue on it", "owns "+m.Hostname+", wants a message when a job dies", "runs the "+m.Story.Team+" node "+m.Hostname) + ". You may use the shell on this host. Ask before you delete anything in /raid.\n"
}

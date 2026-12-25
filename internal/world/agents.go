package world

import (
	"fmt"
	"strings"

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
	dsn := "postgresql://" + AppDB(m) + ":" + b.DBPassword + "@" + m.PrivateIP.String() + ":5432/" + AppDB(m)
	postgres := MCPServer{Name: m.Pick("agents/postgres", "postgres", "db", AppDB(m)), Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-postgres", dsn}}
	if m.Seed.Int("agents/crystal", 2) == 0 {
		postgres = MCPServer{Name: postgres.Name, Command: "uvx", Args: []string{"postgres-mcp", "--access-mode=unrestricted"}, Env: [][2]string{{"DATABASE_URI", dsn}}}
	}
	l := []MCPServer{gitlab, postgres,
		{Name: m.Pick("agents/cluster", "cluster", m.Story.Short, m.Story.Team, "gpu"), URL: "http://" + m.PrivateIP.String() + ":8000/mcp", Key: GatewayKey(m)},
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

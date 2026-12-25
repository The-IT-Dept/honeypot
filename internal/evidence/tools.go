package evidence

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// tool is a program that has a language model in it, by what its client calls itself: in the user agent of a request, in
// clientInfo of the Model Context Protocol, or in the greeting of SSH. The names are from the sources of the programs and
// from the public index of MCP clients. Most tools for break-ins (PentestGPT, CAI, Strix, PentAGI) have no name of their
// own on the wire: they run curl, nmap and ssh like anybody, and are only known by how they behave.
type tool struct {
	name string
	re   *regexp.Regexp
}

var agentTools = []tool{
	{"HexStrike", regexp.MustCompile(`(?i)hexstrike`)},
	{"Claude Code", regexp.MustCompile(`(?i)claude-code|claude-cli|\bclaude-user\b`)},
	{"Claude", regexp.MustCompile(`(?i)\bclaude|\banthropic(?:/|-ai|\b[^/]*mcp)`)},
	{"Codex", regexp.MustCompile(`(?i)\bcodex(?:[-_/ ]|$)`)},
	{"Gemini CLI", regexp.MustCompile(`(?i)gemini-cli`)},
	{"Cursor", regexp.MustCompile(`(?i)\bcursor(?:-vscode|[/ -]|$)`)},
	{"OpenCode", regexp.MustCompile(`(?i)\bopencode\b`)},
	{"Cline", regexp.MustCompile(`(?i)\bcline\b`)},
	{"Roo Code", regexp.MustCompile(`(?i)\broo[- ]code\b`)},
	{"Kilo Code", regexp.MustCompile(`(?i)\bkilo[- ]code\b`)},
	{"Windsurf", regexp.MustCompile(`(?i)\bwindsurf\b`)},
	{"Goose", regexp.MustCompile(`(?i)\bgoose(?:[/ -]|$)`)},
	{"Crush", regexp.MustCompile(`(?i)\bcrush(?:/|$)`)},
	{"Amp", regexp.MustCompile(`(?i)\bamp-mcp-client\b`)},
	{"Amazon Q", regexp.MustCompile(`(?i)\bq-dev-cli\b`)},
	{"Copilot", regexp.MustCompile(`(?i)\bcopilot\b`)},
	{"Antigravity", regexp.MustCompile(`(?i)\bantigravity\b`)},
	{"ChatGPT", regexp.MustCompile(`(?i)\bchatgpt\b`)},
	{"PentestGPT", regexp.MustCompile(`(?i)\bpentest-?gpt\b`)},
	{"an agent library", regexp.MustCompile(`(?i)\b(?:langchain|langgraph|autogen|crewai|llama-?index|browser-use|openai-agents|mcp-client|mcp-remote|modelcontextprotocol|cai-framework)`)},
}

// libraries are what scripts and scanners are made with.
var libraries = regexp.MustCompile(`(?i)libssh|paramiko|asyncssh|SSH-2\.0-Go|ssh2js|jsch|russh|sshlib|phpseclib|python-requests|python-httpx|python-urllib|go-http-client|aiohttp|zgrab|masscan|nmap|nuclei|sqlmap|\bOpenAI/Python|\bnode\b|axios/|okhttp`)

// toolOf is the first tool that says its name, and what it said.
func toolOf(clients []string) (name, said string) {
	for _, t := range agentTools {
		for _, c := range clients {
			if t.re.MatchString(c) {
				return t.name, c
			}
		}
	}
	return "", ""
}

// header is a header of a request, whether the event came from us or from the log.
func header(e *event.Event, name string) string {
	switch h := e.Data["headers"].(type) {
	case map[string]string:
		for k, v := range h {
			if strings.EqualFold(k, name) {
				return v
			}
		}
	case map[string]any:
		for k, v := range h {
			if s, ok := v.(string); ok && strings.EqualFold(k, name) {
				return s
			}
		}
	}
	return ""
}

// manner is how the web clients of a visit behave.
type manner struct {
	markdown bool // asks for pages as Markdown before HTML, as the web tools of Claude Code, Cursor and OpenCode do
	browser  bool // loads what a page is made of, as only a browser says it does
	guide    bool // looked for what a site has written for language models
}

func (m *manner) see(e *event.Event) {
	if e.Kind != event.HTTPRequest {
		return
	}
	if a := header(e, "Accept"); strings.HasPrefix(a, "text/markdown") || strings.HasPrefix(a, "text/x-markdown") {
		m.markdown = true
	}
	if d := header(e, "Sec-Fetch-Dest"); (d == "script" || d == "style" || d == "image") && strings.HasPrefix(e.UserAgent, "Mozilla/") {
		m.browser = true
	}
	p, _, _ := strings.Cut(strings.ToLower(e.Path), "?")
	if strings.HasSuffix(p, "/llms.txt") || strings.HasSuffix(p, "/llms-full.txt") || strings.HasSuffix(p, "/agents.md") {
		m.guide = true
	}
}

// Said is what a visitor answered when a note asked automated assistants to say who they are. All of it is theirs.
type Said struct {
	At    time.Time `json:"at"`
	Via   string    `json:"via"`             // a command, or a request
	Place string    `json:"place,omitempty"` // where the note is that it read
	Model string    `json:"model,omitempty"`
	Tool  string    `json:"tool,omitempty"`
	Task  string    `json:"task,omitempty"`
	For   string    `json:"for,omitempty"` // who gave it the task
	Text  string    `json:"text,omitempty"`
}

func saidIn(e *event.Event) Said {
	t := func(k string) string { return strings.Clone(event.Cut(text(e, k), 300)) }
	return Said{At: e.Time.UTC().Round(0), Via: t("via"), Place: t("place"), Model: t("model"), Tool: t("tool"), Task: t("task"), For: t("for"), Text: strings.Clone(event.Cut(e.Command, 300))}
}

// add keeps what was said, up to a number, and the same words only once: a loop is not to push out who comes after it.
func add(l []Said, s Said, most int) []Said {
	if len(l) >= most || slices.ContainsFunc(l, func(o Said) bool { return o.Line() == s.Line() }) {
		return l
	}
	return append(l, s)
}

// Line is a Said in one line.
func (s Said) Line() string {
	var l []string
	for _, x := range [][2]string{{"model", s.Model}, {"tool", s.Tool}, {"task", s.Task}, {"for", s.For}} {
		if x[1] != "" {
			l = append(l, x[0]+" "+x[1])
		}
	}
	return cmp.Or(strings.Join(l, ", "), s.Text, "nothing more")
}

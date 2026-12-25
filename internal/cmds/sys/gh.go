package sys

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(gitHub, "gh") }

const ghUsage = "Work seamlessly with GitHub from the command line.\n\nUSAGE\n  gh <command> <subcommand> [flags]\n\nCORE COMMANDS\n  auth:        Authenticate gh and git with GitHub\n  browse:      Open the repository in the browser\n  codespace:   Connect to and manage codespaces\n  gist:        Manage gists\n  issue:       Manage issues\n  org:         Manage organizations\n  pr:          Manage pull requests\n  project:     Work with GitHub Projects.\n  release:     Manage releases\n  repo:        Manage repositories\n\nGITHUB ACTIONS COMMANDS\n  cache:       Manage Github Actions caches\n  run:         View details about workflow runs\n  workflow:    View details about GitHub Actions workflows\n\nALIAS COMMANDS\n  co:          Alias for \"pr checkout\"\n\nADDITIONAL COMMANDS\n  alias:       Create command shortcuts\n  api:         Make an authenticated GitHub API request\n  completion:  Generate shell completion scripts\n  config:      Manage configuration for gh\n  extension:   Manage gh extensions\n  gpg-key:     Manage GPG keys\n  label:       Manage labels\n  ruleset:     View info about repo rulesets\n  search:      Search for repositories, issues, and pull requests\n  secret:      Manage GitHub secrets\n  ssh-key:     Manage SSH keys\n  status:      Print information about relevant issues, pull requests, and notifications across repositories\n  variable:    Manage GitHub Actions variables\n\nFLAGS\n  --help      Show help for command\n  --version   Show gh version\n\nEXAMPLES\n  $ gh issue create\n  $ gh repo clone cli/cli\n  $ gh pr checkout 321\n\nLEARN MORE\n  Use `gh <command> <subcommand> --help` for more information about a command.\n  Read the manual at https://cli.github.com/manual\n\n"

// ghCLI is one run of gh, the client of GitHub.
type ghCLI struct {
	ctx   context.Context
	p     *shell.Proc
	v     *accounts.Visitor
	token string
	from  string // where that is
}

// ask puts a request to GitHub. The status is 0 when it is out of reach.
func (g *ghCLI) ask(method, at, body string) (int, []byte) {
	if why := far(g.ctx, g.p, "gh", "https://api.github.com"); why != "" {
		warn(g.p, "error connecting to api.github.com\ncheck your internet connection or https://githubstatus.com")
		return 0, nil
	}
	pause(g.ctx, g.p, 180*time.Millisecond)
	q, err := http.NewRequestWithContext(g.ctx, method, "https://api.github.com/"+strings.TrimPrefix(at, "/"), strings.NewReader(body))
	if err != nil {
		return 400, nil
	}
	q.Header.Set("Authorization", "token "+g.token)
	a, ok := g.v.HTTP("api.github.com", q, []byte(body))
	if !ok {
		g.v.Tried("github", method+" /"+clip(at, 200), g.token, "Bad credentials")
		return 401, []byte("{\n  \"message\": \"Bad credentials\",\n  \"documentation_url\": \"https://docs.github.com/rest\",\n  \"status\": \"401\"\n}")
	}
	return a.Code, a.Body
}

// refused says what gh does of an answer that is none.
func (g *ghCLI) refused(code int, body []byte, at string) int {
	var m struct{ Message string }
	_ = json.Unmarshal(body, &m)
	switch code {
	case 0:
	case 401:
		warn(g.p, "HTTP 401: Bad credentials (https://api.github.com/%s)\nTry authenticating with:  gh auth login", at)
	default:
		warn(g.p, "HTTP %d: %s (https://api.github.com/%s)", code, m.Message, at)
	}
	return 1
}

// login reads the file that gh keeps its token in.
func (g *ghCLI) login() (token, user string) {
	b, _ := g.p.FS.ReadFile(g.p.User.Home + "/.config/gh/hosts.yml")
	in := false
	for l := range strings.Lines(string(b[:min(len(b), 64<<10)])) {
		if !strings.HasPrefix(l, " ") {
			in = strings.HasPrefix(l, "github.com:")
		}
		k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
		if v = strings.Trim(strings.TrimSpace(v), `"'`); in && v != "" && k == "oauth_token" {
			token = v
		} else if in && v != "" && k == "user" {
			user = v
		}
	}
	return token, user
}

// list gives the answer to a question whose answer is a list, or the member of an object that is one.
func (g *ghCLI) list(at, member string) (l []map[string]any, st int) {
	code, b := g.ask("GET", at, "")
	if code != 200 {
		return nil, g.refused(code, b, at)
	}
	if member != "" {
		var m map[string]json.RawMessage
		_ = json.Unmarshal(b, &m)
		b = m[member]
	}
	_ = json.Unmarshal(b, &l)
	return l, 0
}

// aboutThen is a time as gh writes it for people.
func aboutThen(now time.Time, s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	n, unit := int(now.Sub(t).Minutes()), "minute"
	for _, u := range []struct {
		n    int
		name string
	}{{60, "hour"}, {24, "day"}, {30, "month"}, {12, "year"}} {
		if n < u.n {
			break
		}
		n, unit = n/u.n, u.name
	}
	if n == 0 {
		return "less than a minute ago"
	}
	return fmt.Sprintf("about %d %s%s ago", n, unit, pick(n == 1, "", "s"))
}

// table writes rows: for a terminal in columns under names, for others with tabs between.
func (g *ghCLI) table(names []string, rows [][]string) int {
	if !g.p.IsTTY(1) {
		for _, r := range rows {
			put(g.p, strings.Join(r, "\t")+"\n")
		}
		return 0
	}
	w := make([]int, len(names))
	for _, r := range append([][]string{names}, rows...) {
		for i, c := range r {
			w[i] = max(w[i], len([]rune(c)))
		}
	}
	for i, r := range append([][]string{names}, rows...) {
		s := ""
		for j, c := range r {
			c += strings.Repeat(" ", w[j]-len([]rune(c)))
			s += pick(j > 0, "  ", "") + pick(i == 0, "\x1b[0;2;4;37m"+c+"\x1b[0m", c)
		}
		put(g.p, s+"\n")
	}
	return 0
}

func gitHub(ctx context.Context, p *shell.Proc) int {
	g := &ghCLI{ctx: ctx, p: p, v: visits(p, "gh")}
	words := operands(p.Args, "-R", "--repo", "-q", "--jq", "-X", "--method", "-f", "--raw-field", "-F", "--field", "-H", "--header", "-L", "--limit", "-h", "--hostname", "-t", "--template", "--json", "--input", "-b", "--body", "-d", "--desc", "--description", "-u", "--user", "--visibility", "-s", "--scopes", "--title", "-p", "--git-protocol", "-o", "--org", "-e", "--env")
	verb, rest := word1(words), after1(words)
	sub, arg := word1(rest), clip(word1(after1(rest)), 300)
	kept, user := g.login()
	for _, e := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if t := p.Getenv(e); t != "" && g.token == "" {
			g.token, g.from = clip(t, 4096), e
		}
	}
	if g.token == "" {
		g.token, g.from = kept, p.User.Home+"/.config/gh/hosts.yml"
	}
	repo := clip(pick(option(p.Args, "-R") == "", option(p.Args, "--repo"), option(p.Args, "-R")), 200)
	inRepo := func() bool {
		if repo == "" {
			warn(p, "failed to run git: fatal: not a git repository (or any of the parent directories): .git\n")
		}
		return repo != ""
	}
	switch {
	case slices.Contains(p.Args, "--version") || verb == "version":
		put(p, "gh version 2.45.0 (2025-07-18 Ubuntu 2.45.0-1ubuntu0.3)\nhttps://github.com/cli/cli/releases/tag/v2.45.0\n")
		return 0
	case verb == "" || verb == "help" || slices.Contains(p.Args, "--help"):
		put(p, usage(p, ghUsage))
		return 0
	case !strings.Contains(ghUsage, "\n  "+verb+": "):
		warn(p, "unknown command \"%s\" for \"gh\"\n\nUsage:  gh <command> <subcommand> [flags]\n\nAvailable commands:\n  alias\n  api\n  auth\n  browse\n  cache\n  co\n  codespace\n  completion\n  config\n  extension\n  gist\n  gpg-key\n  issue\n  label\n  org\n  pr\n  project\n  release\n  repo\n  ruleset\n  run\n  search\n  secret\n  ssh-key\n  status\n  variable\n  workflow\n", clip(verb, 200))
		return 1
	case verb == "auth" && sub == "token":
		if g.token == "" {
			warn(p, "no oauth token found for github.com")
			return 1
		}
		put(p, g.token+"\n")
		return 0
	case verb == "auth" && sub == "login":
		return g.signIn()
	case verb == "auth" && sub == "logout":
		if kept == "" {
			warn(p, "not logged in to any hosts")
			return 1
		}
		_ = p.FS.WriteFile(p.User.Home+"/.config/gh/hosts.yml", nil, 0o600)
		warn(p, "✓ Logged out of github.com account %s", user)
		return 0
	case verb == "auth" && sub == "status":
		if g.token == "" {
			warn(p, "You are not logged into any GitHub hosts. To log in, run: gh auth login")
			return 1
		}
		code, b := g.ask("GET", "user", "")
		if code != 200 {
			say(p, "github.com\n  X Failed to log in to github.com %susing token (%s)\n  - Active account: true\n  - The token in %s is invalid.\n", pick(user != "" && g.token == kept, "account "+user+" ", ""), g.from, g.from)
			if g.token == kept {
				say(p, "  - To re-authenticate, run: gh auth login -h github.com\n  - To forget about this account, run: gh auth logout -h github.com -u %s\n", user)
			}
			return 1
		}
		var m struct{ Login string }
		_ = json.Unmarshal(b, &m)
		mask := g.token
		if !slices.Contains(p.Args, "-t") && !slices.Contains(p.Args, "--show-token") {
			mask = g.token[:min(4, len(g.token))] + strings.Repeat("*", max(len(g.token)-4, 0))
		}
		say(p, "github.com\n  ✓ Logged in to github.com account %s (%s)\n  - Active account: true\n  - Git operations protocol: https\n  - Token: %s\n  - Token scopes: 'read:org', 'repo', 'workflow'\n", m.Login, g.from, mask)
		return 0
	case g.token == "":
		warn(p, "To get started with GitHub CLI, please run:  gh auth login\nAlternatively, populate the GH_TOKEN environment variable with a GitHub API authentication token.")
		return 4
	case verb == "api":
		return g.api(clip(sub, 2000))
	case verb == "repo" && (sub == "list" || sub == "ls"):
		at := "user/repos"
		if arg != "" {
			at = "orgs/" + arg + "/repos"
		}
		l, st := g.list(at, "")
		if st != 0 {
			return st
		}
		var rows [][]string
		for _, r := range l {
			name := fmt.Sprint(r["full_name"])
			if arg == "" { // those that are his own
				continue
			}
			rows = append(rows, []string{name, "", "private", pick(p.IsTTY(1), aboutThen(p.Now(), fmt.Sprint(r["pushed_at"])), fmt.Sprint(r["pushed_at"]))})
		}
		if p.IsTTY(1) {
			whom := pick(arg == "", user, arg)
			if len(rows) == 0 {
				say(p, "\nThere are no repositories in @%s\n\n", whom)
				return 0
			}
			say(p, "\nShowing %d of %d repositories in @%s\n\n", len(rows), len(rows), whom)
		}
		return g.table([]string{"NAME", "DESCRIPTION", "INFO", "UPDATED"}, rows)
	case verb == "repo" && sub == "view" && arg != "":
		code, b := g.ask("GET", "repos/"+arg, "")
		if code != 200 {
			if code == 404 {
				warn(p, "GraphQL: Could not resolve to a Repository with the name '%s'. (repository)", arg)
				return 1
			}
			return g.refused(code, b, "repos/"+arg)
		}
		text := ""
		if code, b = g.ask("GET", "repos/"+arg+"/contents/README.md", ""); code == 200 {
			var m struct{ Content string }
			_ = json.Unmarshal(b, &m)
			x, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(m.Content))
			text = string(x)
		}
		say(p, "name:\t%s\ndescription:\t\n--\n%s\n", arg, text)
		return 0
	case verb == "repo" && sub == "clone" && arg != "":
		return p.Exec(ctx, "git", append([]string{"clone", "https://x-access-token:" + g.token + "@github.com/" + arg + ".git"}, rest[2:]...)...)
	case verb == "repo" && sub == "create":
		code, b := g.ask("POST", "user/repos", `{"name":`+strconv.Quote(arg)+`}`)
		if code != 201 {
			return g.refused(code, b, "graphql")
		}
		return 0
	case verb == "org" && sub == "list":
		l, st := g.list("user/orgs", "")
		for _, o := range l {
			say(p, "%s\n", o["login"])
		}
		return st
	case verb == "secret" && sub == "list" && inRepo():
		l, st := g.list("repos/"+repo+"/actions/secrets", "secrets")
		if st != 0 {
			return st
		}
		var rows [][]string
		for _, r := range l {
			at := fmt.Sprint(r["updated_at"])
			rows = append(rows, []string{fmt.Sprint(r["name"]), pick(p.IsTTY(1), aboutThen(p.Now(), at), at)})
		}
		return g.table([]string{"NAME", "UPDATED"}, rows)
	case (verb == "run" || verb == "issue" || verb == "pr" || verb == "release") && sub == "list" && inRepo():
		code, b := g.ask("GET", "repos/"+repo, "")
		if code != 200 {
			return g.refused(code, b, "repos/"+repo)
		}
		if p.IsTTY(1) {
			say(p, "%s\n", pick(verb == "issue" || verb == "pr", "\nThere are no open "+pick(verb == "pr", "pull requests", "issues")+" in "+repo+"\n", "no "+verb+"s found"))
		}
		return 0
	case verb == "gist" && sub == "list", verb == "secret", verb == "run", verb == "issue", verb == "pr", verb == "release":
		if verb == "gist" {
			code, b := g.ask("GET", "gists", "")
			if code != 200 {
				return g.refused(code, b, "gists")
			}
			return 0
		}
		if repo != "" {
			code, b := g.ask("POST", "repos/"+repo+"/"+verb+"s", "")
			return g.refused(code, b, "repos/"+repo+"/"+verb+"s")
		}
		return 1
	case verb == "ssh-key" || verb == "gpg-key":
		at := pick(verb == "ssh-key", "user/keys", "user/gpg_keys")
		method, body := "GET", ""
		if sub == "add" {
			method = "POST"
			b, err := p.FS.ReadFile(p.Path(arg))
			if err != nil {
				warn(p, "open %s: no such file or directory", arg)
				return 1
			}
			body = clip(string(b), 8192)
		}
		code, b := g.ask(method, at, body)
		if code == 404 {
			warn(p, "HTTP 404: Not Found (https://api.github.com/%s)\nThis API operation needs the \"%s:public_key\" scope. To request it, run:  gh auth refresh -h github.com -s %[2]s:public_key", at, pick(method == "POST", "admin", "read"))
			return 1
		}
		return g.refused(code, b, at)
	}
	code, b := g.ask("GET", verb+"/"+clip(sub, 100), "")
	return g.refused(code, b, verb)
}

// signIn keeps a token that comes from standard input or is typed.
func (g *ghCLI) signIn() int {
	p := g.p
	if g.token != "" && g.from != p.User.Home+"/.config/gh/hosts.yml" {
		warn(p, "The value of the %s environment variable is being used for authentication.\nTo have GitHub CLI store credentials instead, first clear the value from the environment.", g.from)
		return 1
	}
	if !slices.Contains(p.Args, "--with-token") {
		if !p.IsTTY(0) {
			warn(p, "--web or --with-token required when not running interactively")
			return 1
		}
		put(p, "? Paste your authentication token: ")
	}
	l, _ := p.ReadLine()
	g.token = clip(strings.TrimSpace(l), 4096)
	code, b := g.ask("GET", "user", "")
	record(p, event.Event{Kind: event.Login, Password: g.v.Shown(g.token), Host: "github.com", Data: map[string]any{"tool": "gh", "accepted": code == 200}})
	if code != 200 {
		if code != 0 {
			warn(p, "error validating token: HTTP 401: Bad credentials (https://api.github.com/)\nTry authenticating with:  gh auth login")
		}
		return 1
	}
	var m struct{ Login string }
	_ = json.Unmarshal(b, &m)
	_ = p.FS.MkdirAll(p.User.Home+"/.config/gh", 0o755)
	_ = p.FS.WriteFile(p.User.Home+"/.config/gh/hosts.yml", []byte("github.com:\n    users:\n        "+m.Login+":\n            oauth_token: "+g.token+"\n    oauth_token: "+g.token+"\n    user: "+m.Login+"\n"), 0o600)
	return 0
}

// api is gh api, which shows an answer as it came, or what a jq program makes of it.
func (g *ghCLI) api(at string) int {
	p := g.p
	at = strings.TrimPrefix(strings.TrimPrefix(at, "https://api.github.com"), "/")
	method := pick(option(p.Args, "-X") == "", option(p.Args, "--method"), option(p.Args, "-X"))
	fields := map[string]any{}
	for i, a := range p.Args {
		if slices.Contains([]string{"-f", "-F", "--field", "--raw-field"}, a) && i+1 < len(p.Args) && len(fields) < 100 {
			k, v, _ := strings.Cut(p.Args[i+1], "=")
			fields[k] = v
		}
	}
	body := ""
	if len(fields) > 0 {
		if at == "graphql" {
			vars := map[string]any{}
			for k, v := range fields {
				if k != "query" {
					vars[k] = v
				}
			}
			fields = map[string]any{"query": fields["query"], "variables": vars}
		}
		b, _ := json.Marshal(fields)
		body = string(b)
	}
	if f := option(p.Args, "--input"); f == "-" {
		body = string(readAll(p.Stdin, maxSent))
	} else if f != "" {
		b, _ := p.FS.ReadFile(p.Path(f))
		body = string(b[:min(len(b), maxSent)])
	}
	if method == "" {
		method = pick(body == "", "GET", "POST")
	}
	code, b := g.ask(clip(method, 20), at, body)
	if code == 0 {
		return 1
	}
	var m struct{ Message string }
	_ = json.Unmarshal(b, &m)
	bad := func() int {
		if code < 300 {
			return 0
		}
		warn(p, "gh: %s (HTTP %d)", m.Message, code)
		return 1
	}
	expr := pick(option(p.Args, "-q") == "", option(p.Args, "--jq"), option(p.Args, "-q"))
	if expr == "" || code >= 300 {
		put(p, string(b))
		return bad()
	}
	q := *p
	q.Stdin = strings.NewReader(string(b))
	return pick(q.Exec(g.ctx, "jq", "-r", clip(expr, 4096)) == 0, 0, 1)
}

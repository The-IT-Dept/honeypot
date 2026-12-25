package sys

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	aijson "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

const hubAt = "https://huggingface.co"

// hubCLI is one run of hf.
type hubCLI struct {
	ctx   context.Context
	p     *shell.Proc
	v     *accounts.Visitor
	token string
	form  string // --format
}

// hue colours s as hf does, which asks nobody whether it writes to a terminal.
func (h *hubCLI) hue(code, s string) string {
	if h.p.Getenv("NO_COLOR") != "" {
		return s
	}
	return code + s + "\x1b[0m"
}

func (h *hubCLI) hint(s string) { warn(h.p, "%s", h.hue("\x1b[90m", "Hint: "+s)) }

func (h *hubCLI) failed(s string) int {
	warn(h.p, "%s", h.hue("\x1b[1m\x1b[31m", "Error: "+s))
	h.hint("set HF_DEBUG=1 as environment variable for full traceback.")
	return 1
}

// done says what came of it: names and values in turn.
func (h *hubCLI) done(what string, kv ...string) int {
	switch h.form {
	case "json":
		o := accounts.O{}
		for i := 0; i+1 < len(kv); i += 2 {
			o = append(o, kv[i], kv[i+1])
		}
		put(h.p, aijson.Python.JSON(o)+"\n")
	case "quiet":
		put(h.p, kv[1]+"\n")
	default:
		s := h.hue("\x1b[32m", "✓ "+what) + "\n"
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] != "" {
				s += "  " + kv[i] + ": " + kv[i+1] + "\n"
			}
		}
		put(h.p, s)
	}
	return 0
}

// table shows rows under names, cut to the width of the terminal: a letter at a time from the widest column.
func (h *hubCLI) table(names []string, rows [][]string, right ...string) int {
	if len(rows) == 0 {
		put(h.p, pick(h.form == "json", "[]\n", "No results found.\n"))
		return 0
	}
	switch h.form {
	case "json":
		l := accounts.A{}
		for _, r := range rows {
			o := accounts.O{}
			for i, n := range names {
				o = append(o, n, r[i])
			}
			l = append(l, o)
		}
		put(h.p, aijson.Python.JSON(l)+"\n")
		return 0
	case "quiet":
		for _, r := range rows {
			put(h.p, r[0]+"\n")
		}
		return 0
	}
	w := make([]int, len(names))
	sum := len(names) - 1
	for i, n := range names {
		w[i] = len(n)
		for _, r := range rows {
			w[i] = max(w[i], len([]rune(r[i])))
		}
		sum += w[i]
	}
	cols := 80
	if h.p.IsTTY(1) {
		cols, _ = h.p.Size()
	}
	cut := false
	for ; sum > cols && !slices.Contains(h.p.Args, "--no-truncate"); sum-- {
		wide := -1
		for i, n := range names {
			if w[i] > max(len(n), 4) && (wide < 0 || w[i] > w[wide]) {
				wide = i
			}
		}
		if wide < 0 {
			break
		}
		w[wide]--
		cut = true
	}
	line := func(cells []string) {
		s := ""
		for i, c := range cells {
			if r := []rune(c); len(r) > w[i] {
				c = string(r[:w[i]-3]) + "..."
			}
			pad := strings.Repeat(" ", w[i]-len([]rune(c)))
			s += pick(i > 0, " ", "") + pick(slices.Contains(right, names[i]), pad+c, c+pad)
		}
		put(h.p, s+"\n")
	}
	var heads, rule []string
	for i, n := range names {
		heads, rule = append(heads, strings.ToUpper(n)), append(rule, strings.Repeat("-", w[i]))
	}
	line(heads)
	line(rule)
	for _, r := range rows {
		line(r)
	}
	if cut {
		h.hint("Use `--no-truncate` or `--format json` to display full values.")
	}
	return 0
}

// decimal is a size as hf writes it.
func decimal(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB"} {
		if f < 1000 {
			return pick(u == "B", fmt.Sprintf("%d %s", n, u), fmt.Sprintf("%.1f %s", f, u))
		}
		f /= 1000
	}
	return fmt.Sprintf("%.1f PB", f)
}

// ask sends a request to the pretend hub, with the token of this run.
func (h *hubCLI) ask(method, at string, in any) (int, map[string]any) {
	var body string
	if in != nil {
		body = aijson.Compact.JSON(in)
	}
	q, err := http.NewRequestWithContext(h.ctx, method, hubAt+at, strings.NewReader(body))
	if err != nil {
		return 400, nil
	}
	q.Header.Set("Authorization", "Bearer "+h.token)
	a, ok := h.v.HTTP("huggingface.co", q, []byte(body))
	if !ok {
		h.v.Tried("huggingface", method+" "+at, h.token, "Invalid username or password.")
		return 401, nil
	}
	var out map[string]any
	_ = json.Unmarshal(a.Body, &out)
	return a.Code, out
}

// huggingFace is hf, of huggingface_hub.
func huggingFace(ctx context.Context, p *shell.Proc) int {
	words := operands(p.Args, "--local-dir", "--token", "--revision", "--include", "--exclude", "--cache-dir", "--repo-type", "--type", "--max-workers", "--format", "--namespace", "--author", "--search", "--limit", "--filter", "--sort", "--commit-message", "--commit-description", "--token-name", "--expand", "--delete", "--every")
	verb, rest := word1(words), after1(words)
	h := &hubCLI{ctx: ctx, p: p, v: visits(p, "hf"), token: p.Getenv("HF_TOKEN"), form: option(p.Args, "--format")}
	if slices.Contains(p.Args, "--quiet") || slices.Contains(p.Args, "-q") {
		h.form = "quiet"
	} else if slices.Contains(p.Args, "--json") {
		h.form = "json"
	}
	dir := p.User.Home + "/.cache/huggingface"
	if d := p.Getenv("HF_HOME"); d != "" {
		dir = p.Path(d)
	}
	if b, err := p.FS.ReadFile(dir + "/token"); h.token == "" && err == nil {
		h.token = strings.TrimSpace(string(b[:min(len(b), 4096)]))
	}
	if t := option(p.Args, "--token"); t != "" {
		h.token = clip(t, 4096)
	}
	trace := func(why string) int {
		lib := world.WheelDir + "/httpx/_transports/default.py"
		warn(p, "Traceback (most recent call last):\n  File \"/usr/local/bin/hf\", line 6, in <module>\n    sys.exit(main())\n             ^^^^^^\n  File \"%s\", line 249, in handle_request\n    with map_httpcore_exceptions():\n         ^^^^^^^^^^^^^^^^^^^^^^^^^\n  File \"/usr/lib/python3.12/contextlib.py\", line 158, in __exit__\n    self.gen.throw(value)\n  File \"%[1]s\", line 118, in map_httpcore_exceptions\n    raise mapped_exc(message) from exc\nhttpx.ConnectError: %[2]s", lib, why)
		return 1
	}
	// A token of theirs is refused, and one of ours opens the account.
	ours := h.token != "" && h.token == world.Bait(h.v.M).HF
	kind := pick(option(p.Args, "--repo-type")+option(p.Args, "--type") == "dataset", "dataset", "model")
	if verb == "datasets" {
		kind = "dataset"
	}
	sub := word1(rest)
	switch {
	case slices.Contains(p.Args, "--version"):
		put(p, world.WheelVersion("huggingface-hub")+"\n")
		return 0
	case verb == "version":
		return h.done("hf version", "version", world.WheelVersion("huggingface-hub"))
	case verb == "" || slices.Contains(p.Args, "--help") && len(words) == 1:
		put(p, usage(p, hfUsage))
		return pick(verb == "" && len(p.Args) == 0, 2, 0)
	case verb == "auth" && sub == "whoami":
		if h.token == "" {
			warn(p, "%s", h.hue("\x1b[1m\x1b[31m", "Error: Not logged in"))
			return 1
		}
		if why := far(ctx, p, "hf", hubAt); why != "" {
			return trace(why)
		}
		if code, _ := h.ask("GET", "/api/whoami-v2", nil); code != 200 {
			return h.failed("Invalid user token." + pick(p.Getenv("HF_TOKEN") != "" && option(p.Args, "--token") == "", " The token from HF_TOKEN environment variable is invalid. Note that HF_TOKEN takes precedence over `hf auth login`.", ""))
		}
		user, org := accounts.HubUser(h.v.M)
		return h.done("Logged in", "user", user, "orgs", org)
	case verb == "auth" && sub == "token":
		if h.token == "" {
			warn(p, "%s", h.hue("\x1b[1m\x1b[31m", "Error: Not logged in. Run `hf auth login` first."))
			return 1
		}
		put(p, h.token+"\n")
		h.hint("Run `hf auth whoami` to see which account this token belongs to.")
		return 0
	case verb == "auth" && sub == "login":
		return h.login(dir)
	case verb == "auth" && sub == "logout":
		for _, f := range []string{"token", "stored_tokens"} {
			_ = p.FS.Remove(dir + "/" + f)
		}
		warn(p, "Successfully logged out from all access tokens.")
		return 0
	case verb == "auth" && (sub == "list" || sub == "ls") && option(p.Args, "--token") == "":
		b, err := p.FS.ReadFile(dir + "/stored_tokens")
		env := p.Getenv("HF_TOKEN") != ""
		if err != nil {
			put(p, "No stored access tokens found.\n"+pick(env, "Note: Environment variable `HF_TOKEN` is set and is the current active token.\n", ""))
			return 0
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(string(b[:min(len(b), 4096)]), "["), "]")
		_, t, _ := strings.Cut(string(b[:min(len(b), 4096)]), "hf_token = ")
		t = strings.TrimSpace(t)
		if env {
			put(p, "\nNote: Environment variable `HF_TOKEN` is set and is the current active token independently from the stored tokens listed above.\n")
		}
		n := max(len(name), 4)
		say(p, "  %-*s token      \n- %s -----------\n* %-*s hf_****%s\n", n, "name", strings.Repeat("-", n), n, name, t[max(0, len(t)-4):])
		return 0
	case verb == "cache":
		if at := dir + "/hub"; !exists(p, at) {
			return h.failed("Cache directory not found: " + at)
		}
		return 0
	case verb == "env":
		say(p, "\nCopy-and-paste the text below in your GitHub issue.\n\n- huggingface_hub version: %s\n- Platform: Linux-%s-x86_64-with-glibc2.39\n- Python version: 3.12.3\n- Running in iPython ?: No\n- Running in notebook ?: No\n- Running in Google Colab ?: No\n- Token path ?: %s/token\n- Has saved token ?: %s\n", world.WheelVersion("huggingface-hub"), p.Deps.Machine.Versions.Kernel, dir, pick(exists(p, dir+"/token"), "True", "False"))
		return 0
	case !strings.Contains(hfUsage, "\n  "+verb+" "):
		warn(p, "Usage: hf [OPTIONS] [COMMAND] [ARGS]...\nTry 'hf --help' for help.\n\nError: No such command '%s'.", clip(verb, 200))
		return 2
	case len(rest) == 0 && verb != "update":
		return p.Exec(ctx, "hf", "--help")
	case verb == "download":
		return h.download(kind, clip(rest[0], 300), rest[1:], ours, dir)
	case verb == "upload" || verb == "upload-large-folder":
		if len(rest) > 3 {
			warn(p, "Usage: hf upload [OPTIONS] REPO_ID [LOCAL_PATH] [PATH_IN_REPO]\nTry 'hf upload --help' for help.\n\nError: Got unexpected extra argument%s (%s)", pick(len(rest) > 4, "s", ""), clip(strings.Join(rest[3:], " "), 300))
			return 2
		}
	}
	if why := far(ctx, p, "hf", hubAt); why != "" {
		return trace(why)
	}
	if !ours {
		h.v.Tried("huggingface", "hf "+clip(verb+" "+sub, 200), h.token, "Invalid username or password.")
		return h.failed("Invalid username or password.")
	}
	repo := clip(word1(after1(rest)), 300)
	switch {
	case verb == "upload" || verb == "upload-large-folder":
		return h.upload(kind, rest)
	case (verb == "models" || verb == "datasets") && (sub == "ls" || sub == "list") && repo == "":
		by, word := strings.ToLower(option(p.Args, "--author")), strings.ToLower(option(p.Args, "--search"))
		h.v.Tried("huggingface", "GET /api/"+verb, h.token, "ok")
		var rows [][]string
		for _, r := range h.v.Repos() {
			if r.Kind == kind && (by == "" || strings.HasPrefix(strings.ToLower(r.Name), by+"/")) && strings.Contains(strings.ToLower(r.Name), word) {
				org, _, _ := strings.Cut(r.Name, "/")
				day := r.At.UTC().Format("2006-01-02")
				rows = append(rows, []string{r.Name, org, day, "", "3", "", day, "0", "✔", h.v.HubSHA(r), pick(kind == "model", "safetensors", "format:parquet") + ", region:us"})
			}
		}
		return h.table([]string{"id", "author", "created_at", "disabled", "downloads", "gated", "last_modified", "likes", "private", "sha", "tags"}, rows, "downloads", "likes")
	case verb == "repos" && (sub == "ls" || sub == "list"):
		user, _ := accounts.HubUser(h.v.M)
		if n := option(p.Args, "--namespace"); n != "" {
			user = n
		}
		h.v.Tried("huggingface", "GET /api/settings/repositories", h.token, "ok")
		var rows [][]string
		var all int64
		l := slices.DeleteFunc(h.v.Repos(), func(r accounts.HubRepo) bool { return !strings.HasPrefix(r.Name, user+"/") })
		for _, r := range l {
			all += r.Bytes()
		}
		for _, r := range l {
			rows = append(rows, []string{r.Name, r.Kind, r.At.UTC().Format("2006-01-02"), "private", decimal(r.Bytes()), fmt.Sprintf("%.1f%%", float64(r.Bytes()*100)/float64(max(all, 1)))})
		}
		return h.table([]string{"id", "type", "updated", "visibility", "storage", "%_of_total"}, rows, "storage", "%_of_total")
	case verb == "repos" && sub == "create" && repo != "":
		org, name, ok := strings.Cut(repo, "/")
		if !ok {
			org, name = "", repo
		}
		in := accounts.O{"name", name, "type", kind}
		if org != "" {
			in = in.With("organization", org)
		}
		code, out := h.ask("POST", "/api/repos/create", in)
		at, _ := out["url"].(string)
		if code == 409 && slices.Contains(p.Args, "--exist-ok") {
			code = 200
		}
		if code != 200 {
			s, _ := out["error"].(string)
			return h.failed(fmt.Sprintf("Client error '%d %s' for url '%s/api/repos/create' (Request ID: Root=1-%08x-%s)\n\n%s", code, http.StatusText(code), hubAt, p.Now().Unix(), h.v.HubCommitID()[:24], s))
		}
		return h.done("Repo created", "repo_id", strings.TrimPrefix(strings.TrimPrefix(at, hubAt+"/"), "datasets/"), "url", at)
	case verb == "repos" && sub == "delete" && repo != "":
		if !slices.Contains(p.Args, "--yes") && !slices.Contains(p.Args, "-y") {
			put(p, "You are about to permanently delete "+kind+" '"+repo+"'. Proceed? [y/N]: ")
			if l, _ := p.ReadLine(); !strings.HasPrefix(strings.ToLower(strings.TrimSpace(l)), "y") {
				warn(p, "Aborted!")
				return 1
			}
		}
		org, name, _ := strings.Cut(repo, "/")
		if code, _ := h.ask("DELETE", "/api/repos/delete", accounts.O{"name", name, "organization", org, "type", kind}); code != 200 {
			return h.failed(h.missing(kind, repo))
		}
		return h.done("Repo deleted", "repo_id", repo)
	case (verb == "models" || verb == "datasets") && repo != "":
		r, ok := h.find(kind, repo)
		if !ok {
			return h.failed(h.missing(kind, repo))
		}
		if sub == "ls" || sub == "list" {
			for _, f := range r.Files {
				say(p, "%12d  %-19s  %s\n", f.Size, "", f.Path)
			}
			return 0
		}
		l := accounts.A{}
		for _, f := range r.Files {
			l = append(l, accounts.O{"rfilename", f.Path})
		}
		org, _, _ := strings.Cut(r.Name, "/")
		at := r.At.UTC().Format("2006-01-02T15:04:05-07:00")
		put(p, aijson.Format{Comma: ",", Colon: ": ", Indent: "  ", End: "\n"}.JSON(accounts.O{"id", r.Name, "author", org, "created_at", at, "disabled", false, "downloads", 3, "gated", false, "last_modified", at, "likes", 0, "private", true, "sha", h.v.HubSHA(r), "siblings", l, "tags", accounts.A{"region:us"}, "used_storage", r.Bytes()}))
		return 0
	}
	h.v.Tried("huggingface", "hf "+clip(verb+" "+sub, 200), h.token, "404")
	return h.failed(fmt.Sprintf("Client error '404 Not Found' for url '%s/api/%s' (Request ID: Root=1-%08x-%s)\nFor more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/404\n\nSorry, we can't find the page you are looking for.", hubAt, clip(verb, 60), p.Now().Unix(), h.v.HubCommitID()[:24]))
}

func (h *hubCLI) find(kind, name string) (accounts.HubRepo, bool) {
	for _, r := range h.v.Repos() {
		if r.Kind == kind && strings.EqualFold(r.Name, name) {
			return r, true
		}
	}
	return accounts.HubRepo{}, false
}

func (h *hubCLI) missing(kind, name string) string {
	return pick(kind == "dataset", "Dataset '", "Model '") + name + "' not found.\nIf the repo is private, make sure you are authenticated and your token has the required permissions.\nIf the repo does not exist, create it with: hf repos create " + name + pick(kind == "dataset", " --type dataset", "")
}

// login keeps a token, which is ours or one that somebody brought. That one the service does not know.
func (h *hubCLI) login(dir string) int {
	p := h.p
	t := option(p.Args, "--token")
	if t == "" {
		put(p, "\n    _|    _|  _|    _|    _|_|_|    _|_|_|  _|_|_|  _|      _|    _|_|_|      _|_|_|_|    _|_|      _|_|_|  _|_|_|_|\n    _|    _|  _|    _|  _|        _|          _|    _|_|    _|  _|            _|        _|    _|  _|        _|\n    _|_|_|_|  _|    _|  _|  _|_|  _|  _|_|    _|    _|  _|  _|  _|  _|_|      _|_|_|    _|_|_|_|  _|        _|_|_|\n    _|    _|  _|    _|  _|    _|  _|    _|    _|    _|    _|_|  _|    _|      _|        _|    _|  _|        _|\n    _|    _|    _|_|      _|_|_|    _|_|_|  _|_|_|  _|      _|    _|_|_|      _|        _|    _|    _|_|_|  _|_|_|_|\n\nEnter your token (input will not be visible): ")
		l, _ := p.ReadLine()
		put(p, "\n")
		if t = strings.TrimSpace(clip(l, 4096)); t == "" {
			warn(p, "Aborted!")
			return 1
		}
	}
	warn(p, "The token has not been saved to the git credentials helper. Pass `add_to_git_credential=True` in this function directly or `--add-to-git-credential` if using via `hf`CLI if you want to set the git credential as well.")
	if why := far(h.ctx, p, "hf", hubAt); why != "" {
		return h.failed(why)
	}
	h.token = clip(t, 4096)
	if code, _ := h.ask("GET", "/api/whoami-v2", nil); code != 200 {
		return h.failed("Invalid user token.")
	}
	name := accounts.HubTokenName(h.v.M)
	_ = p.FS.MkdirAll(dir, 0o755)
	_ = p.FS.WriteFile(dir+"/stored_tokens", []byte("["+name+"]\nhf_token = "+h.token+"\n\n"), 0o600)
	_ = p.FS.WriteFile(dir+"/token", []byte(h.token), 0o600)
	warn(p, "Token is valid (permission: write).\nThe token `%s` has been saved to %s/stored_tokens\nYour token has been saved to %s/token\nLogin successful.", name, dir, dir)
	if p.Getenv("HF_TOKEN") != "" {
		warn(p, "Note: Environment variable`HF_TOKEN` is set and is the current active token independently from the token you've just configured.")
	}
	return 0
}

func (h *hubCLI) download(kind, name string, files []string, ours bool, dir string) int {
	p := h.p
	at := hubAt + "/" + pick(kind == "dataset", "datasets/", "") + name
	record(p, event.Event{Kind: event.Download, URL: at, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "hf", "outcome": pick(ours, "answered here", "not fetched")}})
	if why := far(h.ctx, p, "hf", hubAt); why != "" {
		return h.failed("Local entry not found. " + why)
	}
	r, ok := h.find(kind, name)
	if !ours || !ok { // which its site says to everybody whom it does not know
		h.v.Tried("huggingface", "GET /"+name, h.token, "Repository not found")
		return h.failed(h.missing(kind, name))
	}
	h.v.Tried("huggingface", "GET /"+name, h.token, "ok")
	var l []accounts.HubFile
	in, out := option(p.Args, "--include"), option(p.Args, "--exclude")
	for _, f := range r.Files {
		if len(files) > 0 && !slices.Contains(files, f.Path) || in != "" && !globbed(in, f.Path) || out != "" && globbed(out, f.Path) {
			continue
		}
		l = append(l, f)
	}
	if len(l) == 0 && len(files) > 0 {
		return h.failed("File not found in repository.\nURL: " + at + "/resolve/main/" + clip(files[0], 300))
	}
	sha := h.v.HubSHA(r)
	to := dir + "/hub/" + kind + "s--" + strings.ReplaceAll(r.Name, "/", "--") + "/snapshots/" + sha
	if d := option(p.Args, "--local-dir"); d != "" {
		to = p.Path(d)
	} else {
		_ = p.FS.MkdirAll(path.Dir(path.Dir(to))+"/refs", 0o755)
		_ = p.FS.WriteFile(path.Dir(path.Dir(to))+"/refs/main", []byte(sha), 0o644)
	}
	bar := func(n int) {
		if len(files) != 1 && h.form == "" {
			part := pick(len(l) == 0, 0, n*10/max(len(l), 1))
			_, _ = fmt.Fprintf(p.Stderr, "\rFetching %d files: %3d%%|%s| %d/%d [%s]", len(l), n*100/max(len(l), 1), strings.Repeat("█", part)+strings.Repeat(" ", 10-part), n, len(l), pick(n == 0, "00:00<?, ?it/s", fmt.Sprintf("00:0%d<00:00, %5.2fit/s", min(n/2, 9), 1.9)))
		}
	}
	bar(0)
	for i, f := range l {
		if !pause(h.ctx, p, min(time.Duration(float64(f.Size)/3.1e8*float64(time.Second)), 6*time.Second)) {
			return 130
		}
		_ = p.FS.MkdirAll(path.Dir(to+"/"+f.Path), 0o755)
		if err := keepSized(p, to+"/"+f.Path, f.Head(), f.Size); err != nil {
			return h.failed(errnoOf(err, to+"/"+f.Path))
		}
		bar(i + 1)
	}
	if len(files) != 1 && h.form == "" {
		warn(p, "")
	}
	return h.done("Downloaded", "path", to+pick(len(files) == 1, "/"+word1(files), ""))
}

func (h *hubCLI) upload(kind string, rest []string) int {
	p := h.p
	name, from, as := rest[0], "", ""
	switch {
	case len(rest) > 2:
		from, as = rest[1], rest[2]
	case len(rest) > 1:
		from = rest[1]
	default:
		if from = path.Base(name); !exists(p, from) {
			return h.failed("Invalid value. '" + clip(name, 300) + "' is not a local file or folder. Please set local_path explicitly.")
		}
	}
	i, err := p.FS.Stat(p.Path(from))
	if err != nil {
		return h.failed("No such file or directory: '" + clip(from, 300) + "'.")
	}
	user, org := accounts.HubUser(h.v.M)
	r, ok := h.find(kind, name)
	if !ok { // it makes one
		o, n, given := strings.Cut(name, "/")
		if !given {
			o, n = user, name
		}
		if code, _ := h.ask("POST", "/api/repos/create", accounts.O{"name", n, "organization", o, "type", kind}); code != 200 || o != user && o != org {
			return h.failed(fmt.Sprintf("Client error '403 Forbidden' for url '%s/api/repos/create' (Request ID: Root=1-%08x-%s)\n\nYou don't have the rights to create a %s under the namespace \"%s\"", hubAt, p.Now().Unix(), h.v.HubCommitID()[:24], kind, clip(o, 100)))
		}
		if r, ok = h.find(kind, o+"/"+n); !ok {
			return h.failed("Invalid username or password.")
		}
	}
	sent := 0
	send := func(file, as string) {
		i, err := p.FS.Stat(file)
		if err != nil || sent >= 100 {
			return
		}
		sent++
		pause(h.ctx, p, min(time.Duration(float64(i.Len())/9e7*float64(time.Second)), 5*time.Second))
		if b, size, done, err := lend(h.ctx, p, file); err == nil {
			h.v.HubCommit(r, as, size, b)
			done()
		}
	}
	if !i.Mode.IsDir() {
		send(p.Path(from), pick(as == "" || as == ".", path.Base(from), as))
	} else {
		var walk func(dir, as string, depth int)
		walk = func(dir, as string, depth int) {
			l, _ := p.FS.ReadDir(dir)
			for _, x := range l {
				if x.Name == ".git" || depth > 20 || h.ctx.Err() != nil {
					continue
				}
				if x.Mode.IsDir() {
					walk(dir+"/"+x.Name, path.Join(as, x.Name), depth+1)
				} else if x.Mode&fs.ModeType == 0 {
					send(dir+"/"+x.Name, path.Join(as, x.Name))
				}
			}
		}
		walk(p.Path(from), pick(as == ".", "", as), 0)
	}
	h.v.Tried("huggingface", "POST /api/"+kind+"s/"+r.Name+"/commit/main", h.token, "ok")
	return h.done("Uploaded", "url", hubAt+"/"+pick(kind == "dataset", "datasets/", "")+r.Name+"/commit/"+h.v.HubCommitID())
}

// keepSized writes a file that is as long as size, even where only its start is held.
func keepSized(p *shell.Proc, file string, head []byte, size int64) error {
	if int64(len(head)) >= size {
		return save(p, file, head[:size])
	}
	err := p.FS.WriteSized(p.Path(file), head, size, vfs.Made, 0o644)
	if at, e := p.FS.Resolve(p.Path(file)); e == nil {
		p.FS.Overlay().Recorded(at)
	}
	return err
}

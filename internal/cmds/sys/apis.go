package sys

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The clients of the services that a GPU server is used with. People who find keys on the machine try them from here,
// which says what they are after; the keys open nothing and the services are out of reach.

func init() {
	add(huggingFace, "/usr/local/bin/hf")
	add(weights, "/usr/local/bin/wandb")
	add(weights, "/usr/local/bin/wb")
	add(aws, "/usr/local/bin/aws")
}

// far tries to reach a service, and gives the errno that there is for it.
func far(ctx context.Context, p *shell.Proc, tool, base string) (failed string) {
	host, port := base, 443
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		host = u.Hostname()
		if port = pick(u.Scheme == "http", 80, 443); u.Port() != "" {
			port, _ = strconv.Atoi(u.Port())
		}
	}
	connectEvent(p, tool, host, port)
	switch _, e := reach(ctx, p, host, port, 0); e {
	case fine:
		return ""
	case noName:
		return "[Errno -3] " + unresolved(p, host)
	case refused:
		return "[Errno 111] Connection refused"
	case timedOut:
		return "[Errno 110] Connection timed out"
	default:
		return "[Errno 113] No route to host"
	}
}

func red(p *shell.Proc, s string) string {
	if p.IsTTY(2) {
		return "\x1b[1m\x1b[31m" + s + "\x1b[0m"
	}
	return s
}

const hfUsage = `Usage: hf [OPTIONS] [COMMAND] [ARGS]...

  Hugging Face Hub CLI

Options:
  --install-completion  Install completion for the current shell.
  --show-completion     Show completion for the current shell, to copy it or
                        customize the installation.
  -h, --help            Show this message and exit.

Main commands:
  auth                 Manage authentication (login, logout, etc.).
  buckets              Commands to interact with buckets.
  cache                Manage local cache directory.
  collections          Interact with collections on the Hub.
  cp                   Copy files between local paths, repositories, and
                       buckets.
  datasets             Interact with datasets on the Hub.
  discussions          Manage discussions and pull requests on the Hub.
  download             Download files from the Hub.
  endpoints            Manage Hugging Face Inference Endpoints.
  extensions           Manage hf CLI extensions. [alias: ext]
  jobs                 Run and manage Jobs on the Hub.
  models               Interact with models on the Hub.
  papers               Interact with papers on the Hub.
  repos                Manage repos on the Hub. [alias: repo]
  sandbox              Run and manage sandboxes on Hugging Face Jobs.
  skills               Manage skills for AI assistants.
  spaces               Interact with spaces on the Hub.
  sync                 Sync files between local directory and a bucket.
  upload               Upload a file or a folder to the Hub.
  upload-large-folder  [Deprecated] Upload a large folder to the Hub.
  webhooks             Manage webhooks on the Hub.

Help commands:
  env      Print information about the environment.
  update   Update the ` + "`hf`" + ` CLI to the latest version.
  version  Print information about the hf version.

Examples
  $ hf cp hf://username/my-model/config.json
  $ hf download meta-llama/Llama-3.2-1B-Instruct
  $ hf upload my-cool-model . .
  $ hf upload-large-folder Wauplin/my-cool-model ./large_model_dir

Learn more
  Use ` + "`hf <command> --help`" + ` for more information about a command.
  Read the documentation at
  https://huggingface.co/docs/huggingface_hub/en/guides/cli
`

// huggingFace is hf, of huggingface_hub.
func huggingFace(ctx context.Context, p *shell.Proc) int {
	words := operands(p.Args, "--local-dir", "--token", "--revision", "--include", "--exclude", "--cache-dir", "--repo-type", "--type", "--max-workers", "--format")
	verb, rest := word1(words), after1(words)
	failed := func(s string) int {
		warn(p, "%s\nHint: set HF_DEBUG=1 as environment variable for full traceback.", red(p, "Error: "+s))
		return 1
	}
	token := p.Getenv("HF_TOKEN")
	if b, err := p.FS.ReadFile(p.User.Home + "/.cache/huggingface/token"); token == "" && err == nil {
		token = strings.TrimSpace(string(b))
	}
	if t := option(p.Args, "--token"); t != "" {
		token = t
	}
	trace := func(why string) int {
		lib := world.WheelDir + "/httpx/_transports/default.py"
		warn(p, "Traceback (most recent call last):\n  File \"/usr/local/bin/hf\", line 6, in <module>\n    sys.exit(main())\n             ^^^^^^\n  File \"%s\", line 249, in handle_request\n    with map_httpcore_exceptions():\n         ^^^^^^^^^^^^^^^^^^^^^^^^^\n  File \"/usr/lib/python3.12/contextlib.py\", line 158, in __exit__\n    self.gen.throw(value)\n  File \"%[1]s\", line 118, in map_httpcore_exceptions\n    raise mapped_exc(message) from exc\nhttpx.ConnectError: %[2]s", lib, why)
		return 1
	}
	const hub = "https://huggingface.co"
	switch {
	case slices.Contains(p.Args, "--version"):
		put(p, world.WheelVersion("huggingface-hub")+"\n")
	case verb == "version":
		say(p, "✓ hf version\n  version: %s\n", world.WheelVersion("huggingface-hub"))
	case verb == "" || slices.Contains(p.Args, "--help") && len(words) == 1:
		put(p, usage(p, hfUsage))
		return pick(verb == "" && len(p.Args) == 0, 2, 0)
	case verb == "auth" && word1(rest) == "whoami":
		if token == "" {
			warn(p, "%s", red(p, "Error: Not logged in"))
			return 1
		}
		if why := far(ctx, p, "hf", hub); why != "" {
			return trace(why)
		}
		return failed("Invalid user token." + pick(p.Getenv("HF_TOKEN") != "" && option(p.Args, "--token") == "", " The token from HF_TOKEN environment variable is invalid. Note that HF_TOKEN takes precedence over `hf auth login`.", ""))
	case verb == "auth" && word1(rest) == "list" && option(p.Args, "--token") == "":
		put(p, "No stored access tokens found.\n")
		if p.Getenv("HF_TOKEN") != "" {
			put(p, "Note: Environment variable `HF_TOKEN` is set and is the current active token.\n")
		}
	case verb == "cache":
		if at := p.User.Home + "/.cache/huggingface/hub"; !exists(p, at) {
			return failed("Cache directory not found: " + at)
		}
	case verb == "download" && len(rest) > 0:
		kind := option(p.Args, "--repo-type") + option(p.Args, "--type")
		at := hub + "/" + pick(kind == "dataset", "datasets/", "") + clip(rest[0], 300)
		record(p, event.Event{Kind: event.Download, URL: at, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "hf", "outcome": "not fetched"}})
		if why := far(ctx, p, "hf", hub); why != "" {
			return failed("Local entry not found. " + why)
		}
		name := clip(rest[0], 300) // which its site says to everybody whom it does not know
		return failed(pick(kind == "dataset", "Dataset '", "Model '") + name + "' not found.\nIf the repo is private, make sure you are authenticated and your token has the required permissions.\nIf the repo does not exist, create it with: hf repos create " + name + pick(kind == "dataset", " --type dataset", ""))
	case strings.Contains(hfUsage, "\n  "+verb+" "):
		if len(rest) == 0 && verb != "update" && verb != "env" {
			return p.Exec(ctx, "hf", "--help")
		}
		if why := far(ctx, p, "hf", hub); why != "" {
			return trace(why)
		}
		return failed("Invalid username or password.")
	default:
		warn(p, "Usage: hf [OPTIONS] [COMMAND] [ARGS]...\nTry 'hf --help' for help.\n\nError: No such command '%s'.", clip(verb, 200))
		return 2
	}
	return 0
}

const wandbUsage = `Usage: wandb [OPTIONS] [COMMAND] [ARGS]...

Options:
  --version  Show the version and exit.
  --help     Show this message and exit.

Commands:
  agent         Start a sweep agent.
  artifact      Upload, download, and manage W&B artifacts.
  beta          Beta versions of wandb CLI commands.
  controller    Start a local sweep controller for a W&B hyperparameter...
  disabled      Disable W&B functionality.
  docker        Run code in a Docker container with W&B configured.
  docker-run    Wrap ` + "`docker run`" + ` and inject W&B environment variables...
  enabled       Re-enable W&B after it was deactivated with ` + "`wandb" + `...
  init          Initialize or update W&B configuration for the current...
  job           Commands for managing and viewing W&B jobs.
  launch        Launch or queue a W&B Job.
  launch-agent  Run a W&B launch agent.
  launch-sweep  Run a W&B launch sweep (Experimental).
  login         Authenticate your machine with W&B.
  offline       Save data logged to W&B locally without uploading it to...
  online        Re-enable cloud syncing for W&B runs.
  pull          Download files from a W&B run.
  purge-cache   Purges cached logs, run history, and artifacts from the...
  restore       Restore the code, config, or Docker environement from a...
  scheduler     Run a W&B launch sweep scheduler (Experimental).
  server        Commands for operating a local W&B server
  status        Display the current W&B configuration settings.
  sweep         Create, update, or manage a hyperparameter sweep.
  sync          Upload existing local W&B run data to the cloud.
  verify        Run integration checks against a self-hosted W&B instance.
`

// weights is the client of Weights & Biases.
func weights(ctx context.Context, p *shell.Proc) int {
	const api = "https://api.wandb.ai"
	words := operands(p.Args, "--host", "--project", "-p", "--entity", "-e")
	verb, rest := word1(words), after1(words)
	netrc := p.User.Home + "/.netrc"
	b, _ := p.FS.ReadFile(netrc)
	known := strings.Contains(string(b), "api.wandb.ai")
	log := func() { warn(p, "wandb: ERROR Find detailed error logs at: /tmp/debug-cli.%s.log", p.User.Name) }
	switch {
	case slices.Contains(p.Args, "--version"):
		put(p, "wandb, version "+world.WheelVersion("wandb")+"\n")
	case verb == "":
		put(p, usage(p, wandbUsage))
	case verb == "status":
		key := pick(p.Getenv("WANDB_API_KEY") == "", "null", strconv.Quote(p.Getenv("WANDB_API_KEY")))
		put(p, "Current Settings\n{\n  \"_extra_http_headers\": null,\n  \"_proxies\": null,\n  \"api_key\": "+key+",\n  \"base_url\": \""+api+"\",\n  \"entity\": null,\n  \"git_remote\": \"origin\",\n  \"ignore_globs\": [],\n  \"organization\": null,\n  \"project\": null,\n  \"root_dir\": null,\n  \"section\": \"default\"\n}\n")
	case verb == "login":
		key := word1(rest)
		if key == "" {
			key = p.Getenv("WANDB_API_KEY")
		}
		switch {
		case key == "" && known && !slices.Contains(p.Args, "--relogin"):
			warn(p, "wandb: [wandb.login()] Loaded credentials for %s from %s.\nwandb: W&B API key is configured. Use `wandb login --relogin` to force relogin", api, netrc)
			return 0
		case key == "":
			log()
			warn(p, "Error: No API key configured. Use `wandb login` to log in.")
			return 1
		case len(key) < 40:
			log()
			warn(p, "Error: API key must have 40+ characters, has %d.", len(key))
			return 1
		}
		record(p, event.Event{Kind: event.Login, Password: clip(key, 512), Command: clip(typed(p), 4096), Data: map[string]any{"tool": "wandb", "host": "api.wandb.ai"}})
		warn(p, "wandb: [wandb.login()] Using explicit session credentials for %s.", api)
		if len(b) == 0 {
			warn(p, "wandb: No netrc file found, creating one.")
		}
		warn(p, "wandb: Appending key for api.wandb.ai to your netrc file: %s\nwandb: W&B API key is configured. Use `wandb login --relogin` to force relogin", netrc)
		if !known {
			_ = p.FS.WriteFile(netrc, append(b, "machine api.wandb.ai\n  login user\n  password "+key+"\n"...), 0o600)
		}
	case verb == "sync" && len(rest) > 0 && !exists(p, p.Path(rest[0])):
		warn(p, "Usage: wandb sync [OPTIONS] [PATH]...\nTry 'wandb sync --help' for help.\n\nError: Invalid value for '[PATH]...': Path '%s' does not exist.", clip(rest[0], 300))
		return 2
	case !strings.Contains(wandbUsage, "\n  "+verb+" "):
		warn(p, "Usage: wandb [OPTIONS] [COMMAND] [ARGS]...\nTry 'wandb --help' for help.\n\nError: No such command '%s'.", clip(verb, 200))
		return 2
	default:
		if known {
			warn(p, "wandb: [wandb.Api()] Loaded credentials for %s from %s.", api, netrc)
		}
		if why := far(ctx, p, "wandb", api); why != "" {
			log()
			warn(p, "Error: An error occurred while verifying the API key.")
			return 1
		}
	}
	return 0
}

const awsUsage = "\nusage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\nTo see help text, you can run:\n\n  aws help\n  aws <command> help\n  aws <command> <subcommand> help"

var awsName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

// aws is the command line of Amazon's cloud, version 2.
func aws(ctx context.Context, p *shell.Proc) int {
	words := operands(p.Args, "--region", "--profile", "--endpoint-url", "--output", "--query", "--ca-bundle")
	failed := func(status int, s string) int {
		warn(p, "\naws: [ERROR]: %s", s)
		return status
	}
	settings := func(file, name string) string {
		b, _ := p.FS.ReadFile(p.User.Home + "/.aws/" + file)
		want, in := option(p.Args, "--profile"), false
		if want == "" {
			want = "default"
		}
		for _, l := range strings.Split(string(b[:min(len(b), 64<<10)]), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "[") {
				in = strings.TrimPrefix(strings.Trim(l, "[]"), "profile ") == want
			} else if k, v, ok := strings.Cut(l, "="); ok && in && strings.TrimSpace(k) == name {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	// value finds a setting: in the environment, or in the files of the profile.
	value := func(env, file, name string) (v, kind, at string) {
		for _, e := range strings.Fields(env) {
			if v = p.Getenv(e); v != "" {
				return v, "env", ""
			}
		}
		if v = settings(file, name); v != "" {
			return v, pick(file == "config", "config-file", "shared-credentials-file"), pick(file == "config", "~/.aws/config", "")
		}
		return "", "None", "None"
	}
	id, idKind, _ := value("AWS_ACCESS_KEY_ID", "credentials", "aws_access_key_id")
	secret, secretKind, _ := value("AWS_SECRET_ACCESS_KEY", "credentials", "aws_secret_access_key")
	region, regionKind, regionAt := value("AWS_REGION AWS_DEFAULT_REGION", "config", "region")
	if r := option(p.Args, "--region"); r != "" {
		region = r
	}
	service, op := word1(words), word1(after1(words))
	switch {
	case slices.Contains(p.Args, "--version"):
		say(p, "aws-cli/2.44.8 Python/3.14.10 Linux/%s exe/x86_64.ubuntu.24\n", p.Deps.Machine.Versions.Kernel)
		return 0
	case service == "":
		return failed(252, "An error occurred (ParamValidation): the following arguments are required: command\n"+awsUsage)
	case service == "help" || op == "help":
		put(p, usage(p, "usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\n"))
		return 0
	case !awsName.MatchString(service):
		return failed(252, "An error occurred (ParamValidation): argument command: Found invalid choice '"+clip(service, 200)+"'\n\n"+awsUsage)
	case service == "configure" && op == "list":
		hide := func(s string) string {
			if s == "" {
				return "<not set>"
			}
			return "****************" + s[max(0, len(s)-4):]
		}
		row := func(name, v, kind, at string) { say(p, "%-10s : %-24s : %-16s : %s\n", name, v, kind, at) }
		row("NAME", "VALUE", "TYPE", "LOCATION")
		row("profile", pick(option(p.Args, "--profile") == "", "<not set>", option(p.Args, "--profile")), "None", "None")
		row("access_key", hide(id), idKind, pick(id == "", "None", ""))
		row("secret_key", hide(secret), secretKind, pick(secret == "", "None", ""))
		row("region", pick(region == "", "<not set>", region), regionKind, regionAt)
		return 0
	case service == "configure":
		return configureAWS(p, words[1:])
	case op == "":
		return failed(252, "An error occurred (ParamValidation): the following arguments are required: operation\n"+awsUsage)
	case id == "" || secret == "":
		return failed(255, "An error occurred (NoCredentials): Unable to locate credentials. You can configure credentials by running \"aws configure\".")
	case region == "" && !slices.Contains([]string{"s3", "s3api", "iam", "sts"}, service):
		return failed(255, "An error occurred (NoRegion): You must specify a region. You can also configure your region by running \"aws configure\".")
	}
	if region == "" {
		region = "us-east-1"
	}
	host := map[string]string{"iam": "iam.amazonaws.com", "s3api": "s3." + region + ".amazonaws.com"}[service]
	if host == "" {
		host = service + "." + region + ".amazonaws.com"
	}
	at := "https://" + host + "/"
	if e := option(p.Args, "--endpoint-url"); e != "" {
		at = strings.TrimSuffix(clip(e, 500), "/") + "/"
	}
	args := words[2:]
	bucket := ""
	for _, a := range args {
		if b, ok := strings.CutPrefix(a, "s3://"); ok && bucket == "" {
			bucket = b
		}
	}
	name, key, _ := strings.Cut(bucket, "/")
	if service == "s3" && op != "ls" && name != "" { // these name the bucket in the path
		at += clip(name, 63) + "?list-type=2&prefix=" + url.QueryEscape(clip(key, 300)) + "&encoding-type=url"
	} else if service == "s3" && name != "" {
		at = strings.Replace(at, "://", "://"+clip(name, 63)+".", 1) + "?list-type=2&prefix=" + url.QueryEscape(clip(key, 300)) + "&delimiter=%2F&encoding-type=url"
	}
	base := at
	if service == "s3" && name != "" && option(p.Args, "--endpoint-url") == "" {
		base = "https://" + host // every bucket there has a name of its own, which no resolver here knows
	}
	why := ""
	for range 3 { // it tries that often
		if why = far(ctx, p, "aws", base); why == "" || !pause(ctx, p, 400*time.Millisecond) {
			break
		}
	}
	if why == "" {
		return failed(254, fmt.Sprintf("An error occurred (InvalidAccessKeyId) when calling the %s operation: The AWS Access Key Id you provided does not exist in our records.", camel(op)))
	}
	if service == "s3" && op != "ls" && op != "mb" && op != "rb" {
		warn(p, "fatal error: Could not connect to the endpoint URL: \"%s\"", at)
		return 1
	}
	return failed(255, pick(strings.HasPrefix(why, "[Errno 110]"), "Connect timeout on", "Could not connect to the")+" endpoint URL: \""+at+"\"")
}

// configureAWS sets and reads the settings, which may be keys somebody brought.
func configureAWS(p *shell.Proc, words []string) int {
	dir := p.User.Home + "/.aws/"
	file := func(name string) string {
		return dir + pick(strings.HasSuffix(name, "key") || strings.HasSuffix(name, "key_id") || name == "aws_session_token", "credentials", "config")
	}
	set := func(name, v string) {
		b, _ := p.FS.ReadFile(file(name))
		l := strings.Split(strings.TrimRight(string(b[:min(len(b), 64<<10)]), "\n"), "\n")
		if i := slices.IndexFunc(l, func(x string) bool { k, _, _ := strings.Cut(x, "="); return strings.TrimSpace(k) == name }); i >= 0 {
			l[i] = name + " = " + v
		} else if i := slices.Index(l, "[default]"); i >= 0 {
			l = slices.Insert(l, i+1, name+" = "+v)
		} else {
			l = append(l, "[default]", name+" = "+v)
		}
		_ = p.FS.MkdirAll(dir, 0o755)
		_ = p.FS.WriteFile(file(name), []byte(strings.TrimLeft(strings.Join(l, "\n"), "\n")+"\n"), 0o600)
	}
	get := func(name string) string {
		b, _ := p.FS.ReadFile(file(name))
		for _, x := range strings.Split(string(b[:min(len(b), 64<<10)]), "\n") {
			if k, v, ok := strings.Cut(x, "="); ok && strings.TrimSpace(k) == name {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	switch word1(words) {
	case "":
		for _, q := range [][2]string{{"AWS Access Key ID", "aws_access_key_id"}, {"AWS Secret Access Key", "aws_secret_access_key"}, {"Default region name", "region"}, {"Default output format", "output"}} {
			now := get(q[1])
			if strings.HasSuffix(q[1], "key") || strings.HasSuffix(q[1], "key_id") {
				now = pick(now == "", "", "****************"+now[max(0, len(now)-4):])
			}
			put(p, q[0]+" ["+pick(now == "", "None", now)+"]: ")
			l, err := p.ReadLine()
			if l = clip(strings.TrimSpace(l), 512); l != "" {
				set(q[1], l)
			}
			if err != nil {
				return 0
			}
		}
	case "set":
		if len(words) < 3 {
			warn(p, "\naws: [ERROR]: An error occurred (ParamValidation): the following arguments are required: %s", pick(len(words) < 2, "varname, value", "value"))
			return 252
		}
		set(strings.TrimPrefix(clip(words[1], 100), "default."), clip(words[2], 512))
	case "get":
		if v := get(strings.TrimPrefix(word1(words[1:]), "default.")); v != "" {
			put(p, v+"\n")
			return 0
		}
		return 1
	case "list-profiles":
		put(p, "default\n")
	}
	return 0
}

// camel makes ListBuckets of list-buckets.
func camel(s string) (out string) {
	for _, w := range strings.Split(clip(s, 80), "-") {
		if w != "" {
			out += strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return map[string]string{"Ls": "ListBuckets", "Cp": "PutObject", "Sync": "ListObjectsV2"}[out] + pick(slices.Contains([]string{"Ls", "Cp", "Sync"}, out), "", out)
}

// operands leaves out the options, and what follows those that take a value.
func operands(args []string, with ...string) (l []string) {
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			if slices.Contains(with, args[i]) {
				i++
			}
			continue
		}
		l = append(l, args[i])
	}
	return l
}

// option is the value of a long option, given either way.
func option(args []string, name string) string {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func word1(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func after1(l []string) []string { return l[min(1, len(l)):] }

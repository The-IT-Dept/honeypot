package sys

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The clients of the services that a GPU server is used with. People who find keys on the machine try them from here,
// which says what they are after. What they open is in internal/accounts.

func init() {
	add(huggingFace, "/usr/local/bin/hf")
	add(weights, "/usr/local/bin/wandb")
	add(weights, "/usr/local/bin/wb")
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
	v := visits(p, "wandb")
	netrc := p.User.Home + "/.netrc"
	b, _ := p.FS.ReadFile(netrc)
	known := strings.Contains(string(b), "api.wandb.ai")
	log := func() { warn(p, "wandb: ERROR Find detailed error logs at: /tmp/debug-cli.%s.log", p.User.Name) }
	saved := ""
	if _, x, ok := strings.Cut(string(b[:min(len(b), 64<<10)]), "machine api.wandb.ai"); ok {
		_, x, _ = strings.Cut(x, "password ")
		saved = word1(strings.Fields(x))
	}
	key, from := p.Getenv("WANDB_API_KEY"), "WANDB_API_KEY"
	if key == "" {
		key, from = saved, netrc
	}
	ours := key != "" && key == world.Bait(v.M).WandB
	user, team := accounts.WeightsUser(v.M)
	project, runs := accounts.Projects(v.M)
	switch {
	case slices.Contains(p.Args, "--version"):
		put(p, "wandb, version "+world.WheelVersion("wandb")+"\n")
	case verb == "":
		put(p, usage(p, wandbUsage))
	case verb == "status":
		put(p, "Current Settings\n{\n  \"_extra_http_headers\": null,\n  \"_proxies\": null,\n  \"api_key\": null,\n  \"base_url\": \""+api+"\",\n  \"entity\": null,\n  \"git_remote\": \"origin\",\n  \"ignore_globs\": [],\n  \"organization\": null,\n  \"project\": null,\n  \"root_dir\": null,\n  \"section\": \"default\"\n}\n")
	case verb == "login":
		given := word1(rest)
		verify := slices.Contains(p.Args, "--verify")
		switch {
		case given == "" && ours && !slices.Contains(p.Args, "--relogin"):
			if why := far(ctx, p, "wandb", api); why != "" {
				log()
				warn(p, "Error: An error occurred while verifying the API key.")
				return 1
			}
			v.Tried("wandb", "query Viewer", key, "ok")
			warn(p, "wandb: [wandb.login()] Loaded credentials for %s from %s.\nwandb: Currently logged in as: %s (%s) to %s. Use `wandb login --relogin` to force relogin", api, from, user, team, api)
			return 0
		case given == "" && known && !slices.Contains(p.Args, "--relogin"):
			warn(p, "wandb: [wandb.login()] Loaded credentials for %s from %s.\nwandb: W&B API key is configured. Use `wandb login --relogin` to force relogin", api, netrc)
			return 0
		case given == "" && key == "":
			log()
			warn(p, "Error: No API key configured. Use `wandb login` to log in.")
			return 1
		case given != "" && len(given) < 40:
			log()
			warn(p, "Error: API key must have 40+ characters, has %d.", len(given))
			return 1
		}
		if given != "" {
			key = given
		}
		ours = key == world.Bait(v.M).WandB
		record(p, event.Event{Kind: event.Login, Password: v.Shown(clip(key, 512)), Command: clip(typed(p), 4096), Data: map[string]any{"tool": "wandb", "host": "api.wandb.ai"}})
		warn(p, "wandb: [wandb.login()] Using explicit session credentials for %s.", api)
		if len(b) == 0 {
			warn(p, "wandb: No netrc file found, creating one.")
		}
		warn(p, "wandb: Appending key for api.wandb.ai to your netrc file: %s", netrc)
		if saved != "" {
			_ = p.FS.WriteFile(netrc, []byte(strings.Replace(string(b), saved, clip(key, 512), 1)), 0o600)
		} else {
			_ = p.FS.WriteFile(netrc, append(b, "machine api.wandb.ai\n  login user\n  password "+clip(key, 512)+"\n"...), 0o600)
		}
		if !verify {
			warn(p, "wandb: W&B API key is configured. Use `wandb login --relogin` to force relogin")
			v.Tried("wandb", "login", key, "kept")
			return 0
		}
		v.Tried("wandb", "query Viewer", key, pick(ours, "ok", "refused"))
		if far(ctx, p, "wandb", api) != "" || !ours {
			log()
			warn(p, "Error: An error occurred while verifying the API key.")
			return 1
		}
		warn(p, "wandb: Currently logged in as: %s (%s) to %s. Use `wandb login --relogin` to force relogin", user, team, api)
	case verb == "sync" && len(rest) > 0 && !exists(p, p.Path(rest[0])):
		warn(p, "Usage: wandb sync [OPTIONS] [PATH]...\nTry 'wandb sync --help' for help.\n\nError: Invalid value for '[PATH]...': Path '%s' does not exist.", clip(rest[0], 300))
		return 2
	case verb != "projects" && !strings.Contains(wandbUsage, "\n  "+verb+" "):
		warn(p, "Usage: wandb [OPTIONS] [COMMAND] [ARGS]...\nTry 'wandb --help' for help.\n\nError: No such command '%s'.", clip(verb, 200))
		return 2
	default:
		if key != "" {
			warn(p, "wandb: [wandb.Api()] Loaded credentials for %s from %s.", api, from)
		}
		why := far(ctx, p, "wandb", api)
		v.Tried("wandb", "wandb "+clip(verb, 40), key, pick(ours && why == "", "ok", "refused"))
		if ours && why == "" {
			switch {
			case verb == "projects":
				say(p, "Latest projects for \"%s\"\n%s - \n", pick(option(p.Args, "--entity") == "", "None", clip(option(p.Args, "--entity"), 100)), project)
				return 0
			case verb == "sync" && len(rest) > 0:
				warn(p, "Syncing: https://wandb.ai/%s/%s/runs/%s ... done.", team, project, runs[0][0])
				return 0
			case verb == "pull":
				warn(p, "Downloading: %s", clip(word1(rest), 300))
				return 0
			}
		}
		if !ours || why != "" {
			log()
			warn(p, "Error: An error occurred while verifying the API key.")
			return 1
		}
	}
	return 0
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

package sys

import (
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { bin(gitlabCtl, "gitlab-ctl") }

// gitlabUnits are what runsvdir looks after, and what the process of each has in its command line.
var gitlabUnits = [][2]string{{"gitaly", "/gitaly serve"}, {"gitlab-workhorse", "/gitlab-workhorse "}, {"logrotate", ""}, {"nginx", "nginx: master"}, {"postgresql", "/postgres -D"}, {"puma", "puma: cluster worker 0"}, {"redis", "/redis-server"}, {"sidekiq", "sidekiq "}}

// gitlabCtl is the program that GitLab's package is managed with. Nothing really stops or starts.
func gitlabCtl(ctx context.Context, p *shell.Proc) int {
	if box.Outside(p.Deps).Machine.Role != "git" {
		warn(p, "bash: gitlab-ctl: command not found")
		return 127
	}
	verb, only := "help", ""
	if len(p.Args) > 0 {
		verb = p.Args[0]
	}
	if len(p.Args) > 1 {
		only = path.Base(p.Args[1])
	}
	if !root(p) && slices.Contains([]string{"status", "start", "stop", "restart", "hup", "reconfigure", "kill", "term", "tail"}, verb) {
		warn(p, "Please run as root.")
		return 1
	}
	line := func(state, name string, up time.Duration, again bool) {
		pid := 0
		for _, x := range p.Procs.List() {
			for _, u := range gitlabUnits {
				if u[0] == name && (u[1] != "" && strings.Contains(x.Args, u[1]) || u[1] == "" && strings.HasPrefix(x.Args, "runsvdir")) {
					pid = x.PID + pick(u[1] == "", 40, 0)
				}
			}
		}
		if s := int(up.Seconds()); !again {
			say(p, "%s: %s: (pid %d) %ds; run: log: (pid %d) %[4]ds\n", state, name, pid, s, pid-3)
		} else {
			say(p, "%s: %s: (pid %d) %ds\n", state, name, pid, 0)
		}
	}
	switch verb {
	case "status", "start", "restart", "hup", "stop":
		up := p.Now().Sub(p.Deps.Machine.Boot) - 70*time.Second
		found := false
		for _, u := range gitlabUnits {
			if only != "" && only != u[0] {
				continue
			}
			if found = true; verb != "status" && !pause(ctx, p, 400*time.Millisecond) {
				return 130
			}
			line(pick(verb == "status" || verb == "stop", "run", "ok: run"), u[0], up, verb == "start" || verb == "restart")
		}
		if !found {
			warn(p, "fail: %s: unable to change to service directory: file does not exist", clip(only, 200))
			return 1
		}
	case "tail":
		dir := "/var/log/gitlab/" + only
		put(p, "==> "+path.Join(dir, "current")+" <==\n")
		for p.Sleep(ctx, time.Minute) {
		}
		return 130
	case "reconfigure":
		put(p, "Infra Phase starting, version 18.3.0\nCookbook Compilation complete\nConverging 280 resources\n")
		if !pause(ctx, p, 12*time.Second) {
			return 130
		}
		put(p, "Running handlers:\nRunning handlers complete\nInfra Phase complete, 4/812 resources updated in 12 seconds\ngitlab Reconfigured!\n")
	default:
		put(p, "omnibus-ctl: command (subcommand)\nService Management Commands\n  start\n    Start services if they are down, and restart them if they stop.\n  status\n    Show the status of all the services.\n  stop\n    Stop the services, and do not restart them.\n  tail\n    Watch the service logs of all enabled services.\n")
	}
	return 0
}

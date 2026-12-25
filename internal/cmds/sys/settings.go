package sys

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The settings of the package managers, read from the files they are in.

func init() { bin(aptConfig, "apt-config") }

var (
	aptLine = regexp.MustCompile(`(?m)^\s*([A-Za-z][\w:/.-]*)\s+"([^"]*)";`)
	pipLine = regexp.MustCompile(`(?m)^(?:\[([\w-]+)\]|([\w-]+)\s*=\s*(.*))$`)
	npmLine = regexp.MustCompile(`(?m)^([^\s=#;]+)\s*=\s*(.*)$`)
)

func aptConfig(_ context.Context, p *shell.Proc) int {
	conf := [][2]string{{"APT", ""}, {"APT::Architecture", "amd64"}, {"APT::Build-Essential", ""}, {"APT::Build-Essential::", "build-essential"}, {"APT::Install-Recommends", "1"}, {"APT::Install-Suggests", "0"}, {"APT::Sandbox", ""}, {"APT::Sandbox::User", "_apt"}, {"Dir", "/"}, {"Dir::State", "var/lib/apt"}, {"Dir::State::lists", "lists/"}, {"Dir::State::status", "/var/lib/dpkg/status"}, {"Dir::Cache", "var/cache/apt"}, {"Dir::Cache::archives", "archives/"}, {"Dir::Etc", "etc/apt"}, {"Dir::Etc::sourcelist", "sources.list"}, {"Dir::Etc::sourceparts", "sources.list.d"}, {"Dir::Etc::main", "apt.conf"}, {"Dir::Etc::parts", "apt.conf.d"}, {"Acquire", ""}}
	files, _ := p.FS.ReadDir("/etc/apt/apt.conf.d")
	for _, f := range files[:min(len(files), 100)] {
		b, _ := p.FS.ReadFile("/etc/apt/apt.conf.d/" + f.Name)
		for _, m := range aptLine.FindAllStringSubmatch(clip(string(b), 64<<10), 1000) {
			conf = append(conf, [2]string{m[1], m[2]})
		}
	}
	switch verb := append(slices.Clone(p.Args), "")[0]; verb {
	case "dump":
		for _, c := range conf {
			if !say(p, "%s \"%s\";\n", c[0], c[1]) {
				return 1
			}
		}
	case "shell":
		for i := 1; i+1 < len(p.Args); i += 2 {
			for _, c := range slices.Backward(conf) {
				if strings.EqualFold(c[0], strings.TrimSuffix(p.Args[i+1], "/f")) {
					say(p, "%s='%s'\n", p.Args[i], c[1])
					break
				}
			}
		}
	case "", "help", "-h", "--help":
		put(p, "apt 2.8.3 (amd64)\nUsage: apt-config [options] command\n\napt-config is an interface to the configuration settings used by\nall APT tools, mainly intended for debugging and shell scripting.\n\nMost used commands:\n  shell - get configuration values via shell evaluation\n  dump - show the active configuration setting\n\nSee apt-config(8) for more information about the available commands.\n")
	default:
		warn(p, "E: Invalid operation %s", clip(verb, 200))
		return 100
	}
	return 0
}

// pipConfig is pip config.
func pipConfig(p *shell.Proc, args []string) int {
	conf := map[string]string{}
	for _, f := range []string{"/etc/pip.conf", p.User.Home + "/.pip/pip.conf", p.User.Home + "/.config/pip/pip.conf"} {
		b, _ := p.FS.ReadFile(f)
		section := "global"
		for _, m := range pipLine.FindAllStringSubmatch(clip(string(b), 64<<10), 1000) {
			if m[1] != "" {
				section = m[1]
			} else {
				conf[section+"."+m[2]] = strings.TrimSpace(m[3])
			}
		}
	}
	switch args = append(args, "", ""); args[0] {
	case "list":
		names := make([]string, 0, len(conf))
		for k := range conf {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			say(p, "%s='%s'\n", k, conf[k])
		}
	case "get":
		v, ok := conf[args[1]]
		if !ok {
			warn(p, "ERROR: No such key - %s", clip(args[1], 300))
			return 1
		}
		put(p, v+"\n")
	case "":
		warn(p, "ERROR: Need an action (debug, edit, get, list, set, unset) to perform.")
		return 1
	}
	return 0
}

// npmConfig is npm config.
func npmConfig(p *shell.Proc, args []string) int {
	conf := map[string]string{"registry": "https://registry.npmjs.org/", "proxy": "null", "https-proxy": "null", "prefix": "/usr/local", "cache": p.User.Home + "/.npm", "userconfig": p.User.Home + "/.npmrc", "globalconfig": "/etc/npmrc"}
	list := ""
	for _, f := range [][2]string{{"/etc/npmrc", "global"}, {p.User.Home + "/.npmrc", "user"}} {
		b, err := p.FS.ReadFile(f[0])
		if err != nil {
			continue
		}
		list += "; \"" + f[1] + "\" config from " + f[0] + "\n\n"
		for _, m := range npmLine.FindAllStringSubmatch(clip(string(b), 64<<10), 1000) {
			v := strings.TrimSpace(m[2])
			conf[m[1]] = v
			list += m[1] + " = " + pick(strings.Contains(m[1], "_auth"), "(protected)", "\""+v+"\"") + "\n"
		}
		list += "\n"
	}
	switch args = append(args, "", ""); args[0] {
	case "get":
		if args[1] != "" {
			v, ok := conf[args[1]]
			put(p, pick(ok, v, "undefined")+"\n")
			return 0
		}
		fallthrough
	case "list", "ls":
		node, npm := world.NodeVersion()
		put(p, list+"; node bin location = /usr/bin/node\n; node version = "+node+"\n; npm local prefix = "+clip(p.Dir, 4096)+"\n; npm version = "+npm+"\n; cwd = "+clip(p.Dir, 4096)+"\n; HOME = "+p.User.Home+"\n; Run `npm config ls -l` to show all defaults.\n")
	}
	return 0
}

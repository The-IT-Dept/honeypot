package sys

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(docker, "docker")
	bin(nvidiaCtk, "nvidia-ctk")
	bin(nvidiaContainerCLI, "nvidia-container-cli")
	sbin(chroot, "chroot")
	bin(nsenter, "nsenter")
}

func images(p *shell.Proc) []world.Image { return ledger(p).AllImages(p.Deps.Machine) }

// pickContainer finds one by name or ID prefix.
func pickContainer(p *shell.Proc, s string) (world.Container, bool) {
	for _, c := range containers(p) {
		if s != "" && (c.Name == s || strings.HasPrefix(c.ID, s)) {
			return c, true
		}
	}
	return world.Container{}, false
}

func findImage(p *shell.Proc, s string) (world.Image, bool) {
	return ledger(p).Image(p.Deps.Machine, s)
}

const dockerUsage = "Usage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n\nCommon Commands:\n  run         Create and run a new container from an image\n  exec        Execute a command in a running container\n  ps          List containers\n  build       Build an image from a Dockerfile\n  bake        Build from a file\n  pull        Download an image from a registry\n  push        Upload an image to a registry\n  images      List images\n  login       Authenticate to a registry\n  logout      Log out from a registry\n  search      Search Docker Hub for images\n  version     Show the Docker version information\n  info        Display system-wide information\n\nManagement Commands:\n  builder     Manage builds\n  buildx*     Docker Buildx\n  compose*    Docker Compose\n  container   Manage containers\n  context     Manage contexts\n  image       Manage images\n  manifest    Manage Docker image manifests and manifest lists\n  network     Manage networks\n  plugin      Manage plugins\n  system      Manage Docker\n  volume      Manage volumes\n\nCommands:\n  attach      Attach local standard input, output, and error streams to a running container\n  commit      Create a new image from a container's changes\n  cp          Copy files/folders between a container and the local filesystem\n  create      Create a new container\n  diff        Inspect changes to files or directories on a container's filesystem\n  events      Get real time events from the server\n  export      Export a container's filesystem as a tar archive\n  history     Show the history of an image\n  import      Import the contents from a tarball to create a filesystem image\n  inspect     Return low-level information on Docker objects\n  kill        Kill one or more running containers\n  load        Load an image from a tar archive or STDIN\n  logs        Fetch the logs of a container\n  pause       Pause all processes within one or more containers\n  port        List port mappings or a specific mapping for the container\n  rename      Rename a container\n  restart     Restart one or more containers\n  rm          Remove one or more containers\n  rmi         Remove one or more images\n  save        Save one or more images to a tar archive (streamed to STDOUT by default)\n  start       Start one or more stopped containers\n  stats       Display a live stream of container(s) resource usage statistics\n  stop        Stop one or more running containers\n  tag         Create a tag TARGET_IMAGE that refers to SOURCE_IMAGE\n  top         Display the running processes of a container\n  unpause     Unpause all processes within one or more containers\n  update      Update configuration of one or more containers\n  wait        Block until one or more containers stop, then print their exit codes\n\nRun 'docker COMMAND --help' for more information on a command.\n\nFor more help on how to use Docker, head to https://docs.docker.com/go/guides/\n"

func docker(ctx context.Context, p *shell.Proc) int {
	const socket = "/var/run/docker.sock"
	if box.Of(p.Deps) != nil && exists(p, socket) { // which asks the engine outside
		q := box.Leave(p)
		q.Name, q.Dir = p.Name, p.Dir
		p = q
	}
	m := p.Deps.Machine
	args := p.Args
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-v", "--version":
			say(p, "Docker version %s, build %s\n", m.Versions.Docker, "ecc6942")
			return 0
		case "-H", "--host", "-c", "--context", "-l", "--log-level", "--config":
			if args[0] == "-H" || args[0] == "--host" {
				if len(args) > 1 && strings.HasPrefix(args[1], "tcp://") {
					h, port, _ := strings.Cut(strings.TrimPrefix(args[1], "tcp://"), ":")
					n, _ := portOf(port)
					connectEvent(p, "docker", h, n)
					if a, e := reach(ctx, p, h, n, 0); e != fine {
						warn(p, "Cannot connect to the Docker daemon at %s. Is the docker daemon running?", clip(args[1], 300))
						_ = a
						return 1
					}
				}
			}
			args = args[min(2, len(args)):]
			continue
		case "--help":
			put(p, dockerUsage)
			return 0
		}
		args = args[1:]
	}
	if len(args) == 0 {
		put(p, dockerUsage)
		return 0
	}
	cmd, args := args[0], args[1:]
	if cmd == "container" || cmd == "image" || cmd == "system" {
		if len(args) == 0 {
			say(p, "\nUsage:  docker %s COMMAND\n", cmd)
			return 0
		}
		sub := args[0]
		args = args[1:]
		switch {
		case sub == "ls" || sub == "list":
			sub = pick(cmd == "image", "images", "ps")
		case sub == "rm" && cmd == "image":
			sub = "rmi"
		case sub == "prune" || sub == "df":
			sub = cmd + " " + sub
		}
		cmd = sub
	}
	switch {
	case !exists(p, socket) || !slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return strings.HasPrefix(x.Args, "/usr/bin/dockerd") }):
		warn(p, "Cannot connect to the Docker daemon at unix://"+socket+". Is the docker daemon running?")
		return 1
	case !root(p) && !slices.Contains(p.User.Groups, "docker") && !inGroup(p, "docker") && cmd != "version":
		warn(p, "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%%2Fvar%%2Frun%%2Fdocker.sock/v1.51/containers/json\": dial unix /var/run/docker.sock: connect: permission denied")
		return 1
	}
	each := func(args []string, f func(c world.Container) int) int {
		status := 0
		names := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
		if len(names) == 0 {
			warn(p, "docker: 'docker %s' requires at least 1 argument\n\nUsage:  docker %[1]s [OPTIONS] CONTAINER [CONTAINER...]\n\nSee 'docker %[1]s --help' for more information", cmd)
			return 1
		}
		for _, a := range names {
			c, ok := pickContainer(p, a)
			if !ok {
				warn(p, "Error response from daemon: No such container: %s", clip(a, 200))
				status = 1
				continue
			}
			if s := f(c); s != 0 {
				status = s
			} else {
				put(p, clip(a, 200)+"\n")
			}
		}
		return status
	}
	switch cmd {
	case "ps":
		return dockerPS(p, args)
	case "images":
		return dockerImages(p, args)
	case "version":
		say(p, "Client: Docker Engine - Community\n Version:           %s\n API version:       1.51\n Go version:        go1.24.9\n Git commit:        %s\n Built:             Thu Nov  6 08:12:04 2025\n OS/Arch:           linux/amd64\n Context:           default\n\nServer: Docker Engine - Community\n Engine:\n  Version:          %[1]s\n  API version:      1.51 (minimum version 1.24)\n  Go version:       go1.24.9\n  Git commit:       %[3]s\n  Built:            Thu Nov  6 08:12:04 2025\n  OS/Arch:          linux/amd64\n  Experimental:     false\n containerd:\n  Version:          v2.2.5\n nvidia:\n  Version:          1.3.3\n docker-init:\n  Version:          0.19.0\n", m.Versions.Docker, "ecc6942", "89c5e8f")
		return 0
	case "info":
		memory := dockerMemory(p)
		run, stopped := 0, 0
		for _, c := range containers(p) {
			if c.Finished.IsZero() {
				run++
			} else {
				stopped++
			}
		}
		say(p, "Client: Docker Engine - Community\n Version:    %s\n Context:    default\n Debug Mode: false\n Plugins:\n  buildx: Docker Buildx (Docker Inc.)\n    Version:  v0.29.1\n    Path:     /usr/libexec/docker/cli-plugins/docker-buildx\n  compose: Docker Compose (Docker Inc.)\n    Version:  v2.40.3\n    Path:     /usr/libexec/docker/cli-plugins/docker-compose\n\nServer:\n Containers: %d\n  Running: %d\n  Paused: 0\n  Stopped: %d\n Images: %d\n Server Version: %s\n Storage Driver: overlay2\n  Backing Filesystem: extfs\n  Supports d_type: true\n  Using metacopy: false\n  Native Overlay Diff: true\n  userxattr: false\n Logging Driver: json-file\n Cgroup Driver: systemd\n Cgroup Version: 2\n Plugins:\n  Volume: local\n  Network: bridge host ipvlan macvlan null overlay\n  Log: awslogs fluentd gcplogs gelf journald json-file local splunk syslog\n CDI spec directories:\n  /etc/cdi\n  /var/run/cdi\n Swarm: inactive\n Runtimes: io.containerd.runc.v2 nvidia runc\n Default Runtime: nvidia\n Init Binary: docker-init\n Security Options:\n  apparmor\n  seccomp\n   Profile: builtin\n  cgroupns\n Kernel Version: %s\n Operating System: Ubuntu %s LTS\n OSType: linux\n Architecture: x86_64\n CPUs: %d\n Total Memory: %s\n Name: %s\n ID: %s\n Docker Root Dir: /var/lib/docker\n Debug Mode: false\n Experimental: false\n Insecure Registries:\n  ::1/128\n  127.0.0.0/8\n Live Restore Enabled: false\n\n",
			m.Versions.Docker, run+stopped, run, stopped, len(images(p)), m.Versions.Docker, m.Versions.Kernel, m.Versions.Ubuntu, m.CPUs, memory, hostName(p), m.Seed.UUID("docker/id"))
		return 0
	case "run", "create":
		return dockerRun(ctx, p, cmd, args)
	case "exec":
		return dockerExec(ctx, p, args)
	case "pull":
		names := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
		if len(names) == 0 {
			warn(p, "docker: 'docker pull' requires 1 argument\n\nUsage:  docker pull [OPTIONS] NAME[:TAG|@DIGEST]\n\nSee 'docker pull --help' for more information")
			return 1
		}
		if !dockerPull(ctx, p, names[0], p.Stdout) {
			return 130
		}
		return 0
	case "stop", "kill":
		if cmd == "stop" && !pause(ctx, p, 700*time.Millisecond) {
			return 130
		}
		return each(args, func(c world.Container) int {
			if c.Finished.IsZero() {
				stopContainer(p, c, box.Code(c, cmd == "kill"))
			} else if cmd == "kill" {
				warn(p, "Error response from daemon: cannot kill container: %s: container %s is not running", c.Name, c.ID)
				return 1
			}
			return 0
		})
	case "rm":
		force := slices.ContainsFunc(args, func(a string) bool {
			return a == "--force" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, "f")
		})
		return each(args, func(c world.Container) int {
			if c.Finished.IsZero() && !force {
				warn(p, "Error response from daemon: cannot remove container \"/%s\": container is running: stop the container before removing or force remove", c.Name)
				return 1
			}
			if c.Finished.IsZero() {
				stopContainer(p, c, 137)
			}
			dropBox(p, c.ID)
			return 0
		})
	case "start", "restart":
		return each(args, func(c world.Container) int {
			if cmd == "restart" && c.Finished.IsZero() {
				stopContainer(p, c, 137)
				c.Finished = p.Now()
			}
			if !c.Finished.IsZero() {
				startContainer(ctx, p, c, false)
			}
			return 0
		})
	case "unpause", "pause":
		return each(args, func(world.Container) int { return 0 })
	case "update":
		o, _ := getopt("restart: m:,memory memory-swap: cpus: c:,cpu-shares cpuset-cpus: pids-limit:", args)
		return each(o.args, func(c world.Container) int {
			if s := o.get("restart", ""); s != "" {
				edit(p, func(d *box.Docker) { d.Keep(c.ID, clip(s, 40)) })
			}
			return 0
		})
	case "wait":
		for _, a := range args {
			c, ok := pickContainer(p, a)
			for ok && c.Finished.IsZero() && p.Sleep(ctx, time.Second) {
				c, ok = pickContainer(p, a)
			}
			if !ok {
				warn(p, "Error response from daemon: No such container: %s", clip(a, 200))
				return 1
			}
			say(p, "%d\n", c.Exit)
		}
		return 0
	case "rename":
		if len(args) != 2 {
			warn(p, "docker: 'docker rename' requires 2 arguments\n\nUsage:  docker rename CONTAINER NEW_NAME\n\nSee 'docker rename --help' for more information")
			return 1
		}
		c, ok := pickContainer(p, args[0])
		if !ok {
			warn(p, "Error response from daemon: No such container: %s", clip(args[0], 200))
			return 1
		}
		edit(p, func(d *box.Docker) { d.Rename(c.ID, clip(args[1], 100)) })
		return 0
	case "tag", "commit":
		names := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
		if len(names) != 2 {
			warn(p, "docker: 'docker %s' requires 2 arguments\n\nSee 'docker %[1]s --help' for more information", cmd)
			return 1
		}
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
		i, ok := findImage(p, names[0])
		if cmd == "commit" {
			c, found := pickContainer(p, names[0])
			if i, _ = findImage(p, c.Image); !found {
				warn(p, "Error response from daemon: No such container: %s", clip(names[0], 200))
				return 1
			}
			i.ID, i.Created = m.Seed.Hex(fmt.Sprint("commit/", p.Now().UnixNano()), 64), p.Now()
			put(p, "sha256:"+i.ID+"\n")
		} else if !ok {
			warn(p, "Error response from daemon: No such image: %s", clip(names[0], 300))
			return 1
		}
		i.Repo, i.Tag = box.SplitImage(clip(names[1], 300))
		edit(p, func(d *box.Docker) { d.AddImage(i) })
		return 0
	case "rmi":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			i, ok := findImage(p, a)
			if !ok {
				warn(p, "Error response from daemon: No such image: %s", clip(strings.Join([]string{pick(strings.Contains(a, ":"), a, a+":latest")}, ""), 300))
				return 1
			}
			for _, c := range containers(p) {
				if c.Image == i.Repo+":"+i.Tag {
					warn(p, "Error response from daemon: conflict: unable to remove repository reference \"%s\" (must force) - container %s is using its referenced image %s", clip(a, 300), c.ID[:12], i.ID[:12])
					return 1
				}
			}
			edit(p, func(d *box.Docker) { d.RemoveImage(i) })
			say(p, "Untagged: %s:%s\nDeleted: sha256:%s\n", i.Repo, i.Tag, i.ID)
		}
		return 0
	case "logs":
		return dockerLogs(ctx, p, args)
	case "inspect":
		return dockerInspect(p, args)
	case "stats":
		once := slices.Contains(args, "--no-stream") || !p.IsTTY(1)
		draw := func(int, int) string {
			var b strings.Builder
			fmt.Fprintf(&b, "%-14s %-16s %-9s %-21s %-7s %-17s %-17s %s\n", "CONTAINER ID", "NAME", "CPU %", "MEM USAGE / LIMIT", "MEM %", "NET I/O", "BLOCK I/O", "PIDS")
			for i, c := range containers(p) {
				if c.Finished.IsZero() {
					big := strings.HasPrefix(c.Name, "vllm")
					fmt.Fprintf(&b, "%-14s %-16s %-9s %-21s %-7s %-17s %-17s %s\n", c.ID[:12], clip(c.Name, 16), pick(big, fmt.Sprintf("%.2f%%", 936+float64(p.Now().Unix()%23)*1.7), fmt.Sprintf("%.2f%%", 0.4+float64(i)/10)), pick(big, "62.14GiB / "+dockerMemory(p), "118.6MiB / "+dockerMemory(p)), pick(big, "3.08%", "0.01%"), pick(big, "18.4GB / 71.9GB", "412MB / 7.03GB"), pick(big, "594GB / 1.21GB", "61MB / 0B"), pick(big, "5103", "31"))
				}
			}
			return b.String()
		}
		if once {
			put(p, draw(0, 0))
			return 0
		}
		return screen(ctx, p, time.Second, draw)
	case "top":
		if len(args) == 0 {
			warn(p, "docker: 'docker top' requires at least 1 argument\n\nUsage:  docker top CONTAINER [ps OPTIONS]\n\nSee 'docker top --help' for more information")
			return 1
		}
		c, ok := pickContainer(p, args[0])
		if !ok {
			warn(p, "Error response from daemon: No such container: %s", clip(args[0], 200))
			return 1
		}
		put(p, "UID                 PID                 PPID                C                   STIME               TTY                 TIME                CMD\n")
		for _, x := range p.Procs.List() {
			if x.PID == c.PID || x.PPID == c.PID && c.PID > 0 {
				say(p, "%-19s %-19d %-19d %-19d %-19s %-19s %-19s %s\n", x.User, x.PID, x.PPID, int(x.CPU), startTime(x.Start, p.Now()), "?", elapsed(x.Time, true), clip(x.Args, 300))
			}
		}
		return 0
	case "network":
		if len(args) == 0 || args[0] == "ls" || args[0] == "list" {
			say(p, "NETWORK ID     NAME      DRIVER    SCOPE\n%s   bridge    bridge    local\n%s   host      host      local\n%s   none      null      local\n", m.Seed.Hex("net/bridge", 12), m.Seed.Hex("net/host", 12), m.Seed.Hex("net/none", 12))
		} else {
			put(p, m.Seed.Hex(strings.Join(args, " "), 64)+"\n")
		}
		return 0
	case "volume":
		if len(args) == 0 || args[0] == "ls" {
			put(p, "DRIVER    VOLUME NAME\n")
		} else if len(args) > 1 {
			put(p, clip(args[len(args)-1], 200)+"\n")
		}
		return 0
	case "compose":
		return dockerCompose(ctx, p, args)
	case "login":
		o, _ := getopt("u:,username p:,password password-stdin", args)
		pw := o.get("p", "")
		user := o.get("u", "")
		if user == "" {
			put(p, "Username: ")
			user, _ = p.ReadLine()
		}
		if pw == "" {
			if !o.has("password-stdin") {
				put(p, "Password: ")
			}
			restore := p.Terminal(false, false)
			pw, _ = p.ReadLine()
			restore()
			put(p, pick(o.has("password-stdin"), "", "\n"))
		}
		record(p, event.Event{Kind: event.Login, User: user, Password: pw, Host: strings.Join(o.args, " "), Data: map[string]any{"accepted": false, "tool": "docker login"}})
		pause(ctx, p, 900*time.Millisecond)
		warn(p, "Error response from daemon: Get \"https://%s/v2/\": unauthorized: incorrect username or password", clip(append(o.args, "registry-1.docker.io")[0], 200))
		return 1
	case "build", "buildx":
		if cmd == "buildx" {
			if len(args) == 0 || args[0] != "build" {
				put(p, pick(len(args) > 0 && args[0] == "version", "github.com/docker/buildx v0.29.1 a32761aeb3debd39be1eca514af3693af0db334b\n", "NAME/NODE     DRIVER/ENDPOINT   STATUS    BUILDKIT   PLATFORMS\ndefault*      docker\n \\_ default    \\_ default       running   v0.25.1    linux/amd64 (+4), linux/386\n"))
				return 0
			}
			args = args[1:]
		}
		return dockerBuild(ctx, p, args)
	case "cp":
		return dockerCopy(p, args)
	case "container prune", "system prune":
		for _, c := range containers(p) {
			if !c.Finished.IsZero() {
				dropBox(p, c.ID)
			}
		}
		put(p, "Total reclaimed space: 0B\n")
		return 0
	case "image prune":
		put(p, "Total reclaimed space: 0B\n")
		return 0
	case "system df":
		total := int64(0)
		for _, i := range images(p) {
			total += i.Bytes
		}
		say(p, "TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE\nImages          %-9d %-9d %-9s %s\nContainers      %-9d %-9d %-9s %s\nLocal Volumes   0         0         0B        0B\nBuild Cache     0         0         0B        0B\n", len(images(p)), 3, dockerSize(total), "412.3MB (0%)", len(containers(p)), 2, "1.208GB", "1.114GB (92%)")
		return 0
	case "context":
		put(p, "NAME        DESCRIPTION                               DOCKER ENDPOINT               ERROR\ndefault *   Current DOCKER_HOST based configuration   unix:///var/run/docker.sock   \n")
		return 0
	case "search", "push", "save", "load", "bake", "export", "import", "attach", "events", "port", "diff", "history", "logout", "swarm", "node", "service", "stack", "plugin", "secret", "config":
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
		if cmd == "search" || cmd == "push" {
			pause(ctx, p, 3*time.Second)
			warn(p, "Error response from daemon: Get \"https://index.docker.io/v1/\": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)")
			return 1
		}
		return 0
	}
	warn(p, "docker: unknown command: docker %s\n\nRun 'docker --help' for more information", clip(cmd, 200))
	return 1
}

// formatRow fills a Go-template-like format: {{.Names}}, {{json .}}, \t. Only plain fields are known.
func formatRow(f string, v map[string]string) string {
	f = strings.NewReplacer(`\t`, "\t", `\n`, "\n").Replace(strings.TrimPrefix(f, "table "))
	if t := strings.ReplaceAll(f, " ", ""); t == "{{json.}}" || t == "json" {
		b, _ := json.Marshal(v)
		return string(b)
	}
	var b strings.Builder
	for n := 0; n < 256; n++ {
		pre, rest, ok := strings.Cut(f, "{{")
		b.WriteString(pre)
		if !ok {
			break
		}
		field, after, ok := strings.Cut(rest, "}}")
		if !ok {
			break
		}
		field = strings.TrimSpace(field)
		if i := strings.LastIndexByte(field, '.'); i >= 0 {
			b.WriteString(v[strings.TrimSpace(field[i+1:])])
		}
		f = after
	}
	return b.String()
}

func portText(c world.Container) string {
	var l []string
	for _, x := range c.Ports {
		l = append(l, fmt.Sprintf("0.0.0.0:%d->%d/tcp, [::]:%[1]d->%[2]d/tcp", x[0], x[1]))
	}
	return strings.Join(l, ", ")
}

func dockerPS(p *shell.Proc, args []string) int {
	o, bad := getopt("a,all q,quiet n:,last l,latest s,size no-trunc format: f:,filter", args)
	if bad != "" {
		warn(p, "unknown %s\n\nUsage:  docker ps [OPTIONS]\n\nRun 'docker ps --help' for more information", pick(strings.HasPrefix(bad, "--"), "flag: "+bad, "shorthand flag: '"+strings.TrimLeft(bad, "-")+"' in "+bad))
		return 125
	}
	now := p.Now()
	head := []string{"CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"}
	rows := [][]string{head}
	f := o.get("format", "")
	var out strings.Builder
	n := 0
	for _, c := range containers(p) {
		up := c.Finished.IsZero()
		if !up && !o.has("a", "n", "l") {
			continue
		}
		skip := false
		for _, x := range o.all("f") {
			k, v, _ := strings.Cut(x, "=")
			switch k {
			case "name":
				skip = skip || !strings.Contains(c.Name, v)
			case "status":
				skip = skip || (v == "running") != up
			case "ancestor":
				r, _ := box.SplitImage(c.Image)
				skip = skip || r != v && c.Image != v
			}
		}
		if n++; skip || o.has("l") && n > 1 || o.has("n") && n > o.num("n", 1<<20, 0, 1<<20) {
			continue
		}
		id := pick(o.has("no-trunc"), c.ID, c.ID[:12])
		since := c.Created
		if !c.Started.IsZero() {
			since = c.Started
		}
		status := "Up " + box.Ago(now.Sub(since))
		if !up {
			status = fmt.Sprintf("Exited (%d) %s ago", c.Exit, box.Ago(now.Sub(c.Finished)))
			if c.Created.Equal(c.Finished) {
				status = "Created"
			}
		}
		cmd := c.Command
		if o.has("no-trunc") {
			cmd = strconv.Quote(strings.Join(c.Shown(), " "))
		}
		if o.has("q") {
			out.WriteString(id + "\n")
			continue
		}
		created := box.Ago(now.Sub(c.Created)) + " ago"
		if f != "" {
			out.WriteString(formatRow(f, map[string]string{"ID": id, "Image": c.Image, "Command": cmd, "CreatedAt": c.Created.UTC().Format("2006-01-02 15:04:05 -0700 MST"), "RunningFor": created, "Status": status, "State": pick(up, "running", "exited"), "Ports": pick(up, portText(c), ""), "Names": c.Name, "Networks": "bridge", "Mounts": strings.Join(c.Binds, ","), "Size": "0B"}) + "\n")
			continue
		}
		rows = append(rows, []string{id, c.Image, cmd, created, status, pick(up, portText(c), ""), c.Name})
	}
	if o.has("q") || f != "" {
		put(p, out.String())
		return 0
	}
	put(p, table(rows, "lllllll", "   "))
	return 0
}

// dockerMemory is the machine's memory in Docker's four figures.
func dockerMemory(p *shell.Proc) string {
	total := telemetry.MemoryAt(p.Deps.Machine, p.Now()).Total
	return strconv.FormatFloat(float64(total)/(1<<30), 'g', 4, 64) + "TiB"
}

// dockerSize is a size as Docker prints it: three figures, powers of ten.
func dockerSize(n int64) string {
	v := float64(n)
	for _, u := range []string{"B", "kB", "MB", "GB", "TB"} {
		if v < 1000 {
			s := strconv.FormatFloat(v, 'g', 3, 64)
			return s + u
		}
		v /= 1000
	}
	return "1PB"
}

func dockerImages(p *shell.Proc, args []string) int {
	o, bad := getopt("a,all q,quiet no-trunc format: f:,filter digests tree", args)
	if bad != "" {
		warn(p, "unknown flag: %s", bad)
		return 125
	}
	rows := [][]string{{"REPOSITORY", "TAG", "IMAGE ID", "CREATED", "SIZE"}}
	for _, i := range images(p) {
		if len(o.args) > 0 {
			if r, t := box.SplitImage(o.args[0]); r != i.Repo || strings.Contains(path.Base(o.args[0]), ":") && t != i.Tag {
				continue
			}
		}
		id := pick(o.has("no-trunc"), "sha256:"+i.ID, i.ID[:12])
		created := box.Ago(p.Now().Sub(i.Created)) + " ago"
		switch f := o.get("format", ""); {
		case o.has("q"):
			put(p, id+"\n")
		case f != "":
			put(p, formatRow(f, map[string]string{"Repository": i.Repo, "Tag": i.Tag, "ID": id, "Size": dockerSize(i.Bytes), "CreatedSince": created, "CreatedAt": i.Created.UTC().Format("2006-01-02 15:04:05 -0700 MST")})+"\n")
		default:
			rows = append(rows, []string{i.Repo, i.Tag, id, created, dockerSize(i.Bytes)})
		}
	}
	if !o.has("q", "format") {
		put(p, table(rows, "lllll", "   "))
	}
	return 0
}

// dockerPull shows an image arriving. Nothing is fetched: the image is a line in the list.
func dockerPull(ctx context.Context, p *shell.Proc, name string, w io.Writer) bool {
	repo, tag := box.SplitImage(clip(name, 300))
	note := func(f string, a ...any) { _, _ = fmt.Fprintf(w, f, a...) }
	record(p, event.Event{Kind: event.Download, URL: "docker://" + repo + ":" + tag, Data: map[string]any{"outcome": "pretended", "tool": "docker pull", "args": clip(strings.Join(p.Args, " "), 4096)}})
	short := repo
	if !strings.Contains(repo, "/") {
		short = "library/" + repo
	}
	note("%s: Pulling from %s\n", tag, short)
	if !pause(ctx, p, 900*time.Millisecond) {
		return false
	}
	_, have := findImage(p, name)
	img := world.PublishedImage(repo, tag)
	for _, l := range img.Layers {
		if !have {
			note("%s: Pull complete\n", l.ID)
			if !pause(ctx, p, 350*time.Millisecond) {
				return false
			}
		}
	}
	full := repo
	if !strings.Contains(strings.SplitN(repo, "/", 2)[0], ".") {
		full = "docker.io/" + short
	}
	note("Digest: sha256:%s\nStatus: %s for %s:%s\n%s:%[4]s\n", img.Digest, pick(have, "Image is up to date", "Downloaded newer image"), repo, tag, full)
	if !have {
		edit(p, func(d *box.Docker) { d.AddImage(box.NewImage(name)) })
	}
	return true
}

func dockerInspect(p *shell.Proc, args []string) int {
	o, bad := getopt("f:,format s,size type:", args)
	if bad != "" || len(o.args) == 0 {
		warn(p, "docker: 'docker inspect' requires at least 1 argument\n\nUsage:  docker inspect [OPTIONS] NAME|ID [NAME|ID...]")
		return 1
	}
	var out []any
	status := 0
	for _, a := range o.args {
		c, ok := pickContainer(p, a)
		if !ok {
			if img, ok := findImage(p, a); ok {
				out = append(out, map[string]any{"Id": "sha256:" + img.ID, "RepoTags": []string{img.Repo + ":" + img.Tag}, "Created": img.Created.UTC().Format(time.RFC3339Nano), "Architecture": "amd64", "Os": "linux", "Size": img.Bytes})
				continue
			}
			defer warn(p, "Error: No such object: %s", clip(a, 200))
			status = 1
			continue
		}
		up := c.Finished.IsZero()
		addr := pick(up && !c.HostNet, box.Address(p.Deps.Machine, c.ID), "")
		if f := o.get("f", ""); f != "" {
			put(p, formatRow(f, map[string]string{"Id": c.ID, "Name": "/" + c.Name, "Status": pick(up, "running", "exited"), "Running": strconv.FormatBool(up), "Image": c.Image, "IPAddress": addr, "Pid": strconv.Itoa(pick(up, c.PID, 0)), "Env": "[" + strings.Join(c.Env, " ") + "]", "Privileged": strconv.FormatBool(c.Privileged), "Binds": "[" + strings.Join(c.Binds, " ") + "]"})+"\n")
			continue
		}
		out = append(out, map[string]any{"Id": c.ID, "Created": c.Created.UTC().Format(time.RFC3339Nano), "Path": c.Shown()[0], "Args": c.Shown()[1:], "Name": "/" + c.Name, "Driver": "overlay2",
			"State":           map[string]any{"Status": pick(up, "running", "exited"), "Running": up, "Paused": false, "OOMKilled": false, "Pid": pick(up, c.PID, 0), "ExitCode": c.Exit, "StartedAt": c.Created.UTC().Format(time.RFC3339Nano)},
			"HostConfig":      map[string]any{"Binds": c.Binds, "NetworkMode": pick(c.HostNet, "host", "bridge"), "PidMode": pick(c.HostPID, "host", ""), "CapAdd": c.Caps, "Privileged": c.Privileged, "Runtime": "nvidia", "RestartPolicy": map[string]any{"Name": "unless-stopped"}},
			"Config":          map[string]any{"Hostname": pick(c.Host != "", c.Host, c.ID[:12]), "Env": c.Env, "Cmd": c.Shown(), "Image": c.Image},
			"NetworkSettings": map[string]any{"IPAddress": addr, "Gateway": "172.17.0.1", "MacAddress": ""}})
	}
	if !o.has("f") {
		b := indented(append([]any{}, out...))
		put(p, b+"\n")
	}
	return status
}

func nvidiaCtk(_ context.Context, p *shell.Proc) int {
	line := strings.Join(p.Args, " ")
	switch {
	case line == "--version" || line == "-v":
		put(p, "NVIDIA Container Toolkit CLI version 1.20.0\ncommit: "+p.Deps.Machine.Story.Release("nvidia-container-toolkit").Commit+"\n")
	case strings.HasPrefix(line, "cdi list"):
		warn(p, "INFO[0000] Found %d CDI devices", len(p.Deps.Machine.GPUs)*2+1)
		for i := range p.Deps.Machine.GPUs {
			say(p, "nvidia.com/gpu=%d\n", i)
		}
		for _, g := range p.Deps.Machine.GPUs {
			put(p, "nvidia.com/gpu="+g.UUID+"\n")
		}
		put(p, "nvidia.com/gpu=all\n")
	case strings.HasPrefix(line, "runtime configure"):
		if !root(p) {
			warn(p, "ERRO[0000] unable to flush config: could not write config: open /etc/docker/daemon.json: permission denied")
			return 1
		}
		warn(p, "INFO[0000] Loading config from /etc/docker/daemon.json\nINFO[0000] Wrote updated config to /etc/docker/daemon.json\nINFO[0000] It is recommended that docker daemon be restarted.")
	case strings.HasPrefix(line, "cdi generate"):
		warn(p, "INFO[0000] Using /usr/lib/x86_64-linux-gnu/libnvidia-ml.so.%s\nINFO[0000] Auto-detected mode as 'nvml'\nINFO[0000] Generated CDI spec with version 0.8.0", p.Deps.Machine.Versions.Driver)
	default:
		put(p, "NAME:\n   NVIDIA Container Toolkit CLI - Tools to configure the NVIDIA Container Toolkit\n\nUSAGE:\n   nvidia-ctk [global options] command [command options] [arguments...]\n\nVERSION:\n   1.20.0\n\nCOMMANDS:\n   hook     A collection of hooks that may be injected into an OCI spec\n   runtime  A collection of runtime-related utilities for the NVIDIA Container Toolkit\n   info     Provide information about the system\n   cdi      Provide tools for interacting with Container Device Interface specifications\n   system   A collection of system-related utilities for the NVIDIA Container Toolkit\n   config   Interact with the NVIDIA Container Toolkit configuration\n   help, h  Shows a list of commands or help for one command\n")
	}
	return 0
}

func nvidiaContainerCLI(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	switch strings.TrimPrefix(strings.Join(p.Args, " "), "-k -d /dev/tty ") {
	case "info":
		say(p, "NVRM version:   %s\nCUDA version:   %s\n", m.Versions.Driver, m.Versions.CUDA)
		for _, g := range m.GPUs {
			say(p, "\nDevice Index:   %d\nDevice Minor:   %d\nModel:          %s\nBrand:          Nvidia\nGPU UUID:       %s\nBus Location:   %s\nArchitecture:   10.0\n", g.Index, g.Minor, m.GPUName, g.UUID, g.BusID)
		}
	case "list":
		put(p, "/dev/nvidiactl\n/dev/nvidia-uvm\n/dev/nvidia-uvm-tools\n/dev/nvidia-modeset\n")
		for _, g := range m.GPUs {
			say(p, "/dev/nvidia%d\n", g.Minor)
		}
		say(p, "/usr/bin/nvidia-smi\n/usr/bin/nvidia-debugdump\n/usr/bin/nvidia-persistenced\n/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.%s\n/usr/lib/x86_64-linux-gnu/libcuda.so.%[1]s\n", m.Versions.Driver)
	case "--version", "-V":
		put(p, "cli-version: 1.20.0\nlib-version: 1.20.0\n")
	default:
		warn(p, "Usage: nvidia-container-cli [-V] [-?] [-d FILE] [-k] [-l PATH] [-r PATH] [-u UID[:GID]] [--version] [--help] [--usage] COMMAND [ARG...]")
		return 64
	}
	return 0
}

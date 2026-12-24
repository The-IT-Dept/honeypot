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
)

func init() {
	bin(docker, "docker")
	bin(nvidiaCtk, "nvidia-ctk")
	bin(nvidiaContainerCLI, "nvidia-container-cli")
	sbin(chroot, "chroot")
	bin(nsenter, "nsenter")
}

// dockerState is what the attacker did to the containers and images.
type dockerState struct {
	Added   []world.Container
	Stopped map[string]int64 // by ID: when, or 0 if it runs again
	Started map[string]int64
	Removed []string
	Images  []world.Image
	NoImage []string
}

func containers(p *shell.Proc) []world.Container {
	var st dockerState
	load(p, "docker", &st)
	alive := map[int]bool{}
	for _, x := range p.Procs.List() {
		alive[x.PID] = true
	}
	l := append(slices.Clone(st.Added), world.Containers(p.Deps.Machine)...)
	l = slices.DeleteFunc(l, func(c world.Container) bool { return slices.Contains(st.Removed, c.ID) })
	for i := range l {
		if at, ok := st.Stopped[l[i].ID]; ok && at > 0 {
			l[i].Finished = time.Unix(at, 0)
		} else if ok {
			l[i].Finished = time.Time{}
		} else if l[i].Finished.IsZero() && l[i].PID > 0 && !alive[l[i].PID] { // its process was killed
			l[i].Finished = p.Now()
		}
	}
	return l
}

// processesOf lists what runs because container c does: its shim, its proxies and everything under its first process.
func processesOf(p *shell.Proc, c world.Container) (l []shell.Process) {
	family := map[int]bool{c.PID: c.PID > 0}
	list := p.Procs.List()
	for range 4 { // no deeper than this, and parents may come later than their children
		for _, x := range list {
			family[x.PID] = family[x.PID] || family[x.PPID] && x.PPID > 1
		}
	}
	for _, x := range list {
		proxy := slices.ContainsFunc(c.Ports, func(n [2]uint16) bool {
			return strings.HasPrefix(x.Args, "/usr/bin/docker-proxy ") && strings.Contains(x.Args, fmt.Sprintf("-host-port %d ", n[0]))
		})
		if family[x.PID] || proxy || strings.Contains(x.Args, "-id "+c.ID+" ") {
			l = append(l, x)
		}
	}
	return l
}

func images(p *shell.Proc) []world.Image {
	var st dockerState
	load(p, "docker", &st)
	l := append(slices.Clone(st.Images), world.Images(p.Deps.Machine)...)
	return slices.DeleteFunc(l, func(i world.Image) bool { return slices.Contains(st.NoImage, i.Repo+":"+i.Tag) })
}

// stoppedNow notes when containers whose first process was just killed went down.
func stoppedNow(p *shell.Proc) {
	var st dockerState
	load(p, "docker", &st)
	changed := false
	for _, c := range containers(p) {
		if _, known := st.Stopped[c.ID]; !known && c.PID > 0 && !c.Finished.IsZero() {
			if st.Stopped == nil {
				st.Stopped, st.Started = map[string]int64{}, map[string]int64{}
			}
			st.Stopped[c.ID], changed = p.Now().Unix(), true
		}
	}
	if changed {
		store(p, "docker", st)
	}
}

// pickContainer finds one by name or ID prefix.
func pickContainer(p *shell.Proc, s string) (world.Container, bool) {
	for _, c := range containers(p) {
		if s != "" && (c.Name == s || strings.HasPrefix(c.ID, s)) {
			return c, true
		}
	}
	return world.Container{}, false
}

func splitImage(s string) (repo, tag string) {
	s, _, _ = strings.Cut(s, "@")
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, '/') {
		return s[:i], s[i+1:]
	}
	return s, "latest"
}

func findImage(p *shell.Proc, s string) (world.Image, bool) {
	repo, tag := splitImage(s)
	repo = strings.TrimPrefix(strings.TrimPrefix(repo, "docker.io/"), "library/")
	for _, i := range images(p) {
		if i.Repo == repo && i.Tag == tag || len(s) >= 6 && strings.HasPrefix(i.ID, strings.TrimPrefix(s, "sha256:")) {
			return i, true
		}
	}
	return world.Image{}, false
}

const dockerUsage = "Usage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n\nCommon Commands:\n  run         Create and run a new container from an image\n  exec        Execute a command in a running container\n  ps          List containers\n  build       Build an image from a Dockerfile\n  bake        Build from a file\n  pull        Download an image from a registry\n  push        Upload an image to a registry\n  images      List images\n  login       Authenticate to a registry\n  logout      Log out from a registry\n  search      Search Docker Hub for images\n  version     Show the Docker version information\n  info        Display system-wide information\n\nManagement Commands:\n  builder     Manage builds\n  buildx*     Docker Buildx\n  compose*    Docker Compose\n  container   Manage containers\n  context     Manage contexts\n  image       Manage images\n  manifest    Manage Docker image manifests and manifest lists\n  network     Manage networks\n  plugin      Manage plugins\n  system      Manage Docker\n  volume      Manage volumes\n\nCommands:\n  attach      Attach local standard input, output, and error streams to a running container\n  commit      Create a new image from a container's changes\n  cp          Copy files/folders between a container and the local filesystem\n  create      Create a new container\n  diff        Inspect changes to files or directories on a container's filesystem\n  events      Get real time events from the server\n  export      Export a container's filesystem as a tar archive\n  history     Show the history of an image\n  import      Import the contents from a tarball to create a filesystem image\n  inspect     Return low-level information on Docker objects\n  kill        Kill one or more running containers\n  load        Load an image from a tar archive or STDIN\n  logs        Fetch the logs of a container\n  pause       Pause all processes within one or more containers\n  port        List port mappings or a specific mapping for the container\n  rename      Rename a container\n  restart     Restart one or more containers\n  rm          Remove one or more containers\n  rmi         Remove one or more images\n  save        Save one or more images to a tar archive (streamed to STDOUT by default)\n  start       Start one or more stopped containers\n  stats       Display a live stream of container(s) resource usage statistics\n  stop        Stop one or more running containers\n  tag         Create a tag TARGET_IMAGE that refers to SOURCE_IMAGE\n  top         Display the running processes of a container\n  unpause     Unpause all processes within one or more containers\n  update      Update configuration of one or more containers\n  wait        Block until one or more containers stop, then print their exit codes\n\nRun 'docker COMMAND --help' for more information on a command.\n\nFor more help on how to use Docker, head to https://docs.docker.com/go/guides/\n"

func docker(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	args := p.Args
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-v", "--version":
			say(p, "Docker version %s, build %s\n", m.Versions.Docker, m.Seed.Hex("docker/build", 7))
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
	if !root(p) && !slices.Contains(p.User.Groups, "docker") && cmd != "version" {
		warn(p, "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%%2Fvar%%2Frun%%2Fdocker.sock/v1.51/containers/json\": dial unix /var/run/docker.sock: connect: permission denied")
		return 1
	}
	if !slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return strings.HasPrefix(x.Args, "/usr/bin/dockerd") }) {
		warn(p, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?")
		return 1
	}
	var st dockerState
	load(p, "docker", &st)
	if st.Stopped == nil {
		st.Stopped, st.Started = map[string]int64{}, map[string]int64{}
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
		store(p, "docker", st)
		return status
	}
	stop := func(c world.Container) {
		killed(p, processesOf(p, c))
		st.Stopped[c.ID] = p.Now().Unix()
	}
	switch cmd {
	case "ps":
		return dockerPS(p, args)
	case "images":
		return dockerImages(p, args)
	case "version":
		say(p, "Client: Docker Engine - Community\n Version:           %s\n API version:       1.51\n Go version:        go1.24.9\n Git commit:        %s\n Built:             Thu Nov  6 08:12:04 2025\n OS/Arch:           linux/amd64\n Context:           default\n\nServer: Docker Engine - Community\n Engine:\n  Version:          %[1]s\n  API version:      1.51 (minimum version 1.24)\n  Go version:       go1.24.9\n  Git commit:       %[3]s\n  Built:            Thu Nov  6 08:12:04 2025\n  OS/Arch:          linux/amd64\n  Experimental:     false\n containerd:\n  Version:          v2.2.5\n nvidia:\n  Version:          1.3.3\n docker-init:\n  Version:          0.19.0\n", m.Versions.Docker, m.Seed.Hex("docker/build", 7), m.Seed.Hex("docker/build/server", 7))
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
		return dockerRun(ctx, p, cmd, args, &st)
	case "exec":
		return dockerExec(ctx, p, args)
	case "pull":
		names := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
		if len(names) == 0 {
			warn(p, "docker: 'docker pull' requires 1 argument\n\nUsage:  docker pull [OPTIONS] NAME[:TAG|@DIGEST]\n\nSee 'docker pull --help' for more information")
			return 1
		}
		if !dockerPull(ctx, p, names[0], &st, p.Stdout) {
			return 130
		}
		store(p, "docker", st)
		return 0
	case "stop", "kill":
		if cmd == "stop" && !pause(ctx, p, 700*time.Millisecond) {
			return 130
		}
		return each(args, func(c world.Container) int {
			if c.Finished.IsZero() {
				stop(c)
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
				stop(c)
			}
			st.Added = slices.DeleteFunc(st.Added, func(x world.Container) bool { return x.ID == c.ID })
			st.Removed = append(st.Removed, c.ID)
			return 0
		})
	case "start", "restart", "unpause", "pause", "update", "wait", "rename":
		return each(args[:min(len(args), pick(cmd == "rename", 1, len(args)))], func(c world.Container) int {
			if cmd == "start" || cmd == "restart" {
				st.Stopped[c.ID], st.Started[c.ID] = 0, p.Now().Unix()
			}
			return 0
		})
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
			st.NoImage = append(st.NoImage, i.Repo+":"+i.Tag)
			store(p, "docker", st)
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
	case "build", "buildx", "bake":
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
		if !pause(ctx, p, 2*time.Second) {
			return 130
		}
		warn(p, "#0 building with \"default\" instance using docker driver\n\n#1 [internal] load build definition from Dockerfile\n#1 transferring dockerfile: 2B done\n#1 DONE 0.0s\nERROR: failed to build: failed to solve: failed to read dockerfile: open Dockerfile: no such file or directory")
		return 1
	case "container prune", "image prune", "system prune":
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
	case "search", "push", "save", "load", "commit", "tag", "cp", "export", "import", "attach", "events", "port", "diff", "history", "logout", "swarm", "node", "service", "stack", "plugin", "secret", "config":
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
	var st dockerState
	load(p, "docker", &st)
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
				r, _ := splitImage(c.Image)
				skip = skip || r != v && c.Image != v
			}
		}
		if n++; skip || o.has("l") && n > 1 || o.has("n") && n > o.num("n", 1<<20, 0, 1<<20) {
			continue
		}
		id := pick(o.has("no-trunc"), c.ID, c.ID[:12])
		since := c.Created
		if at := st.Started[c.ID]; at > 0 {
			since = time.Unix(at, 0)
		}
		status := "Up " + ago(now.Sub(since))
		if !up {
			code := 0
			if c.PID > 0 {
				code = 137
			}
			status = fmt.Sprintf("Exited (%d) %s ago", code, ago(now.Sub(c.Finished)))
		}
		cmd := c.Command
		if o.has("no-trunc") {
			cmd = strconv.Quote(strings.Join(c.Args, " "))
		}
		if o.has("q") {
			out.WriteString(id + "\n")
			continue
		}
		created := ago(now.Sub(c.Created)) + " ago"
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
			if r, t := splitImage(o.args[0]); r != i.Repo || strings.Contains(path.Base(o.args[0]), ":") && t != i.Tag {
				continue
			}
		}
		id := pick(o.has("no-trunc"), "sha256:"+i.ID, i.ID[:12])
		created := ago(p.Now().Sub(i.Created)) + " ago"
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
func dockerPull(ctx context.Context, p *shell.Proc, name string, st *dockerState, w io.Writer) bool {
	repo, tag := splitImage(clip(name, 300))
	seed := p.Deps.Machine.Seed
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
	n := 3 + seed.Int("layers/"+repo, 5)
	for i := range n {
		id := seed.Hex(fmt.Sprintf("layer/%s/%s/%d", repo, tag, i), 12)
		if !have {
			note("%s: Pull complete\n", id)
			if !pause(ctx, p, 350*time.Millisecond) {
				return false
			}
		}
	}
	full := repo
	if !strings.Contains(strings.SplitN(repo, "/", 2)[0], ".") {
		full = "docker.io/" + short
	}
	note("Digest: sha256:%s\nStatus: %s for %s:%s\n%s:%[4]s\n", seed.Hex("digest/"+repo+tag, 64), pick(have, "Image is up to date", "Downloaded newer image"), repo, tag, full)
	st.NoImage = slices.DeleteFunc(st.NoImage, func(s string) bool { return s == repo+":"+tag })
	if !have && len(st.Images) < 64 {
		st.Images = append(st.Images, world.Image{Repo: repo, Tag: tag, ID: seed.Hex("image/"+repo+":"+tag, 64), Created: p.Now().Add(-time.Duration(9+seed.Int("age/"+repo, 60)) * 24 * time.Hour), Bytes: 7_340_032 + int64(seed.Int("size/"+repo, 900_000_000))})
	}
	return true
}

const runSpec = "+d,detach i,interactive t,tty rm privileged gpus: v:,volume p:,publish P,publish-all e:,env name: network:,net pid: ipc: uts: userns: cap-add: cap-drop: security-opt: restart: mount: w:,workdir u:,user entrypoint: h:,hostname device: runtime: shm-size: m:,memory cpus: cpuset-cpus: c:,cpu-shares l:,label env-file: ulimit: add-host: dns: log-driver: log-opt: pull: platform: q,quiet init tmpfs: link: volumes-from: cgroupns: cgroup-parent: a:,attach memory-swap: oom-kill-disable read-only sysctl: stop-timeout: stop-signal: ip: expose: cidfile: group-add: health-cmd: no-healthcheck"

func dockerRun(ctx context.Context, p *shell.Proc, verb string, args []string, st *dockerState) int {
	o, bad := getopt(runSpec, args)
	switch {
	case bad != "":
		warn(p, "docker: unknown %s\n\nUsage:  docker run [OPTIONS] IMAGE [COMMAND] [ARG...]\n\nRun 'docker run --help' for more information", pick(strings.HasPrefix(bad, "--"), "flag: "+bad, "shorthand flag: '"+strings.TrimLeft(bad, "-")+"' in "+bad))
		return 125
	case len(o.args) == 0:
		warn(p, "docker: 'docker %s' requires at least 1 argument\n\nUsage:  docker %[1]s [OPTIONS] IMAGE [COMMAND] [ARG...]\n\nSee 'docker %[1]s --help' for more information", verb)
		return 1
	}
	image, cmd := clip(o.args[0], 300), o.args[1:]
	seed, now := p.Deps.Machine.Seed, p.Now()
	escape := o.has("privileged") || slices.Contains(o.all("pid"), "host") || o.has("cap-add")
	for _, v := range append(o.all("v"), o.all("mount")...) {
		src := strings.TrimPrefix(v, "type=bind,source=")
		escape = escape || strings.HasPrefix(src, "/:") || strings.HasPrefix(src, "/,") || strings.HasPrefix(src, "/etc") || strings.HasPrefix(src, "/root") || strings.Contains(src, "docker.sock")
	}
	if escape {
		tag(p, "container-escape")
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"image": image, "escape": escape, "volumes": o.all("v"), "command": strings.Join(cmd, " ")}})
	name := clip(o.get("name", ""), 100)
	if _, dup := pickContainer(p, name); dup && name != "" {
		c, _ := pickContainer(p, name)
		warn(p, "docker: Error response from daemon: Conflict. The container name \"/%s\" is already in use by container \"%s\". You have to remove (or rename) that container to be able to reuse that name.\n\nRun 'docker run --help' for more information", name, c.ID)
		return 125
	}
	if _, ok := findImage(p, image); !ok {
		r, t := splitImage(image)
		warn(p, "Unable to find image '%s:%s' locally", r, t)
		if !dockerPull(ctx, p, image, st, p.Stderr) {
			return 130
		}
	}
	id := seed.Hex(fmt.Sprintf("run/%s/%d", image, now.UnixNano()), 64)
	if name == "" {
		name = seed.Pick("run/a/"+id, "brave", "quirky", "nostalgic", "sharp", "eager", "vibrant", "modest", "jolly") + "_" + seed.Pick("run/b/"+id, "hopper", "turing", "lovelace", "curie", "noether", "ride", "shannon", "bose")
	}
	all := cmd
	if e := o.get("entrypoint", ""); e != "" {
		all = append([]string{e}, cmd...)
	}
	if len(all) == 0 {
		all = []string{pick(o.has("d") || verb == "create", path.Base(strings.SplitN(image, ":", 2)[0]), "sh")}
	}
	text := clip(strings.Join(all, " "), 1024)
	c := world.Container{ID: id, Image: image, Command: strconv.Quote(pick(len(text) > 20, clip(text, 19)+"…", text)), Name: name, Args: []string{text}, Created: now, Privileged: o.has("privileged"), Binds: o.all("v")}
	for _, x := range o.all("p") {
		f := strings.Split(x, ":")
		if len(f) > 1 {
			a, ok1 := portOf(f[len(f)-2])
			b, ok2 := portOf(strings.TrimSuffix(f[len(f)-1], "/tcp"))
			if ok1 && ok2 && len(c.Ports) < 32 {
				c.Ports = append(c.Ports, [2]uint16{uint16(a), uint16(b)}) //nolint:gosec // portOf has checked them
			}
		}
	}
	keep := func() {
		if len(st.Added) < 64 {
			st.Added = append([]world.Container{c}, st.Added...)
		}
		store(p, "docker", *st)
	}
	if !pause(ctx, p, 400*time.Millisecond) {
		return 130
	}
	unmount := mountBinds(p, o.all("v"))
	defer unmount()
	if o.has("d") || verb == "create" {
		if verb == "create" {
			c.Finished = now
		} else {
			c.PID = p.Procs.Add(shell.Process{PPID: 1, User: "root", TTY: "?", Stat: "Ssl", Start: now, VSZ: 712044, RSS: 21844, Args: text})
			if len(all) > 1 || strings.Contains(text, " ") {
				if background(ctx, p, func(ctx context.Context, q *shell.Proc) { q.Exec(ctx, all[0], all[1:]...) }) {
					world.Reap(p.Sys, c.PID)
					c.PID, c.Finished = 0, p.Now()
				}
			}
		}
		keep()
		put(p, id+"\n")
		return 0
	}
	status := 127
	if strings.Contains(all[0], "/") || p.Has(all[0]) {
		status = p.Exec(ctx, all[0], all[1:]...)
	} else {
		warn(p, "docker: Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: exec: \"%s\": executable file not found in $PATH: unknown\n\nRun 'docker run --help' for more information", clip(all[0], 200))
	}
	if !o.has("rm") {
		c.Finished = p.Now()
		keep()
	} else {
		store(p, "docker", *st)
	}
	return status
}

// essential directories stay where they are whatever is mounted over them; others, /mnt above all, step aside.
var essential = strings.Fields("bin boot dev etc home lib lib64 opt proc raid root run sbin snap sys tmp usr var")

const aside = ".lower"

// mountBinds makes host directories appear where a container mounts them, by links that last as long as the command: what
// an attacker writes under /host/etc lands in /etc, as it would.
func mountBinds(p *shell.Proc, binds []string) (undo func()) {
	f := rootFS(p)
	var links, moved []string
	for _, v := range binds[:min(len(binds), 16)] {
		x := strings.Split(v, ":")
		if len(x) < 2 || !strings.HasPrefix(x[0], "/") || !strings.HasPrefix(x[1], "/") || path.Clean(x[1]) == "/" || path.Clean(x[0]) == path.Clean(x[1]) {
			continue
		}
		at := path.Clean(x[1])
		if top := strings.Split(at, "/")[1]; !slices.Contains(essential, top) && f.Rename(at, at+aside) == nil {
			moved = append(moved, at)
		}
		if _, err := f.Lstat(at); err == nil {
			continue
		}
		_ = f.MkdirAll(path.Dir(at), 0o755)
		if f.Symlink(path.Clean(x[0]), at) == nil {
			links = append(links, at)
		}
	}
	return func() {
		for _, l := range links {
			_ = f.Remove(l)
		}
		for _, d := range moved {
			_ = f.Rename(d+aside, d)
		}
	}
}

func dockerExec(ctx context.Context, p *shell.Proc, args []string) int {
	o, bad := getopt("+d,detach i,interactive t,tty e:,env u:,user w:,workdir privileged env-file: detach-keys:", args)
	if bad != "" || len(o.args) < 2 {
		warn(p, "docker: 'docker exec' requires at least 2 arguments\n\nUsage:  docker exec [OPTIONS] CONTAINER COMMAND [ARG...]\n\nSee 'docker exec --help' for more information")
		return 1
	}
	c, ok := pickContainer(p, o.args[0])
	switch {
	case !ok:
		warn(p, "Error response from daemon: No such container: %s", clip(o.args[0], 200))
		return 1
	case !c.Finished.IsZero():
		warn(p, "Error response from daemon: container %s is not running", c.ID)
		return 1
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"image": c.Image, "container": c.Name, "command": strings.Join(o.args[1:], " ")}})
	if o.has("d") {
		return 0
	}
	if !strings.Contains(o.args[1], "/") && !p.Has(o.args[1]) {
		warn(p, "OCI runtime exec failed: exec failed: unable to start container process: exec: \"%s\": executable file not found in $PATH: unknown", clip(o.args[1], 200))
		return 127
	}
	return p.Exec(ctx, o.args[1], o.args[2:]...)
}

func dockerLogs(ctx context.Context, p *shell.Proc, args []string) int {
	o, bad := getopt("f,follow n:,tail t,timestamps since: until: details", args)
	if bad != "" || len(o.args) != 1 {
		warn(p, "docker: 'docker logs' requires 1 argument\n\nUsage:  docker logs [OPTIONS] CONTAINER\n\nSee 'docker logs --help' for more information")
		return 1
	}
	c, ok := pickContainer(p, o.args[0])
	if !ok {
		warn(p, "Error response from daemon: No such container: %s", clip(o.args[0], 200))
		return 1
	}
	m := p.Deps.Machine
	line := func(t time.Time) string { // vLLM reports every ten seconds
		n := t.Unix() / 10
		r := m.Seed.Rand(fmt.Sprintf("vllm/log/%d", n))
		run := 8 + r.IntN(22)
		return fmt.Sprintf("(APIServer pid=1) INFO %s [loggers.py:127] Engine 000: Avg prompt throughput: %.1f tokens/s, Avg generation throughput: %.1f tokens/s, Running: %d reqs, Waiting: 0 reqs, GPU KV cache usage: %.1f%%, Prefix cache hit rate: %.1f%%\n", t.UTC().Format("01-02 15:04:05"), 3000+r.Float64()*9000, float64(run)*61+r.Float64()*80, run, 4+float64(run)*0.6, 71+r.Float64()*3)
	}
	if !strings.HasPrefix(c.Name, "vllm") || !slices.ContainsFunc(world.Containers(m), func(x world.Container) bool { return x.ID == c.ID }) {
		if c.Name == "dcgm-exporter" {
			t := c.Created.UTC().Format(time.RFC3339)
			say(p, "time=%q level=info msg=\"Starting dcgm-exporter\"\ntime=%[1]q level=info msg=\"DCGM successfully initialized!\"\ntime=%[1]q level=info msg=\"Collecting DCP Metrics\"\ntime=%[1]q level=info msg=\"Pipeline starting\"\ntime=%[1]q level=info msg=\"Starting webserver\"\n", t)
		}
		return 0
	}
	end := p.Now().Truncate(10 * time.Second)
	n := 60
	if o.has("n") && o.get("n", "") != "all" {
		n = o.num("n", 60, 0, 5000)
	}
	for i := n - 1; i >= 0; i-- {
		if !put(p, line(end.Add(-time.Duration(i)*10*time.Second))) {
			return 1
		}
	}
	for o.has("f") && p.Sleep(ctx, 10*time.Second) {
		if !put(p, line(p.Now().Truncate(10*time.Second))) {
			return 1
		}
	}
	return 0
}

func dockerInspect(p *shell.Proc, args []string) int {
	o, bad := getopt("f:,format s,size type:", args)
	if bad != "" || len(o.args) == 0 {
		warn(p, "docker: 'docker inspect' requires at least 1 argument\n\nUsage:  docker inspect [OPTIONS] NAME|ID [NAME|ID...]")
		return 1
	}
	var out []any
	status := 0
	for i, a := range o.args {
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
		addr := pick(up, fmt.Sprintf("172.17.0.%d", 2+i%200), "")
		for n, x := range world.Containers(p.Deps.Machine) {
			if x.ID == c.ID && up {
				addr = fmt.Sprintf("172.17.0.%d", 2+n)
			}
		}
		if f := o.get("f", ""); f != "" {
			put(p, formatRow(f, map[string]string{"Id": c.ID, "Name": "/" + c.Name, "Status": pick(up, "running", "exited"), "Running": strconv.FormatBool(up), "Image": c.Image, "IPAddress": addr, "Pid": strconv.Itoa(pick(up, c.PID, 0)), "Env": "[" + strings.Join(c.Env, " ") + "]", "Privileged": strconv.FormatBool(c.Privileged), "Binds": "[" + strings.Join(c.Binds, " ") + "]"})+"\n")
			continue
		}
		out = append(out, map[string]any{"Id": c.ID, "Created": c.Created.UTC().Format(time.RFC3339Nano), "Path": c.Args[0], "Args": c.Args[1:], "Name": "/" + c.Name, "Driver": "overlay2",
			"State":           map[string]any{"Status": pick(up, "running", "exited"), "Running": up, "Paused": false, "OOMKilled": false, "Pid": pick(up, c.PID, 0), "ExitCode": 0, "StartedAt": c.Created.UTC().Format(time.RFC3339Nano)},
			"HostConfig":      map[string]any{"Binds": c.Binds, "NetworkMode": "bridge", "Privileged": c.Privileged, "Runtime": "nvidia", "RestartPolicy": map[string]any{"Name": "unless-stopped"}},
			"Config":          map[string]any{"Hostname": c.ID[:12], "Env": c.Env, "Cmd": c.Args, "Image": c.Image},
			"NetworkSettings": map[string]any{"IPAddress": addr, "Gateway": "172.17.0.1", "MacAddress": ""}})
	}
	if !o.has("f") {
		b, _ := json.MarshalIndent(append([]any{}, out...), "", "    ")
		put(p, string(b)+"\n")
	}
	return status
}

func dockerCompose(ctx context.Context, p *shell.Proc, args []string) int {
	verb := ""
	file := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "-f" || args[i] == "--file" || args[i] == "-p" || args[i] == "--env-file" {
			if i++; i < len(args) && args[i-1] != "-p" {
				file = args[i]
			}
		} else if verb == "" && !strings.HasPrefix(args[i], "-") {
			verb = args[i]
		} else if args[i] == "--version" {
			verb = "version"
		}
	}
	if verb == "version" {
		put(p, "Docker Compose version v2.40.3\n")
		return 0
	}
	if verb == "ls" {
		put(p, "NAME                STATUS              CONFIG FILES\n")
		return 0
	}
	for _, f := range []string{file, "compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"} {
		if f == "" || !exists(p, f) {
			continue
		}
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), File: p.Path(f)})
		if verb == "up" {
			if !pause(ctx, p, 1500*time.Millisecond) {
				return 130
			}
			warn(p, " Network %s_default  Created\n Container %[1]s-app-1  Started", path.Base(p.Dir))
		}
		return 0
	}
	warn(p, "%s", pick(file != "", "open "+p.Path(file)+": no such file or directory", "no configuration file provided: not found"))
	return pick(file != "", 14, 1)
}

func nvidiaCtk(_ context.Context, p *shell.Proc) int {
	line := strings.Join(p.Args, " ")
	switch {
	case line == "--version" || line == "-v":
		put(p, "NVIDIA Container Toolkit CLI version 1.20.0\ncommit: "+p.Deps.Machine.Seed.Hex("ctk/commit", 40)+"\n")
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

// chroot runs the command where it stands: every root an attacker can name is this machine's.
func chroot(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+userspec: groups: skip-chdir help version", p.Args)
	switch {
	case bad != "":
		return fail(p, 125, "unrecognized option '%s'\nTry 'chroot --help' for more information.", bad)
	case len(o.args) == 0:
		return fail(p, 125, "missing operand\nTry 'chroot --help' for more information.")
	case !root(p):
		return fail(p, 125, "cannot change root directory to '%s': Operation not permitted", clip(o.args[0], 4096))
	case !exists(p, o.args[0]):
		return fail(p, 125, "cannot change root directory to '%s': No such file or directory", clip(o.args[0], 4096))
	}
	tag(p, "container-escape")
	cmd := o.args[1:]
	if len(cmd) == 0 {
		cmd = []string{"/bin/bash", "-i"}
	}
	q := *p
	q.Dir = "/"
	return q.Exec(ctx, cmd[0], cmd[1:]...)
}

func nsenter(ctx context.Context, p *shell.Proc) int {
	var cmd []string
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		if a == "-t" || a == "--target" || a == "-S" || a == "-G" {
			i++
		} else if a == "--" {
			cmd = p.Args[i+1:]
			break
		} else if !strings.HasPrefix(a, "-") {
			cmd = p.Args[i:]
			break
		}
	}
	if !root(p) {
		return fail(p, 1, "cannot open /proc/1/ns/ipc: Permission denied")
	}
	tag(p, "container-escape")
	if len(cmd) == 0 {
		cmd = []string{"/bin/bash"}
	}
	return p.Exec(ctx, cmd[0], cmd[1:]...)
}

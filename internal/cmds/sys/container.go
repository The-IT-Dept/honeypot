package sys

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// source is where the attacker comes from.
func sourceOf(p *shell.Proc) netip.Addr {
	if p.Sess == nil {
		return netip.Addr{}
	}
	return p.Sess.Src.Addr()
}

// ledger is what the attacker did to the containers and images.
func ledger(p *shell.Proc) box.Docker { return box.OpenDocker(p.FS.Overlay()) }

func edit(p *shell.Proc, f func(*box.Docker)) { box.ChangeDocker(p.FS.Overlay(), f) }

// containers lists them. One whose first process was killed is down.
func containers(p *shell.Proc) []world.Container {
	l := ledger(p).Containers(p.Deps.Machine)
	alive := map[int]bool{}
	for _, x := range p.Procs.List() {
		alive[x.PID] = true
	}
	for i := range l {
		if l[i].Finished.IsZero() && l[i].PID > 0 && !alive[l[i].PID] {
			l[i].Finished, l[i].Exit = p.Now(), 137
		}
	}
	return l
}

// openBox opens a container.
func openBox(p *shell.Proc, c world.Container) *box.Box {
	return box.Open(p.Deps, sourceOf(p), box.FromContainer(p.Deps.Machine, c))
}

// stopContainer ends a container and what runs in it.
func stopContainer(p *shell.Proc, c world.Container, code int) {
	if box.Family(p.Procs.List(), c) != nil {
		record(p, event.Event{Kind: Kill, Command: typed(p), Data: map[string]any{"container": c.Name}})
	}
	box.Ended(p.Sys, sourceOf(p), c, p.Now(), code)
	openBox(p, c).Stop()
}

// startContainer runs what a container was made for, and waits a moment to see whether it is over at once.
func startContainer(ctx context.Context, p *shell.Proc, c world.Container, tty bool) {
	c.PID = box.Began(p.Sys, sourceOf(p), c, tty, p.Now())
	over := make(chan struct{})
	b := openBox(p, c)
	if b.Start(p.Sess, shell.Options{TTY: tty, Cols: 80, Rows: 24}, nil, func(code int) {
		box.Ended(p.Sys, sourceOf(p), c, p.Now(), code)
		close(over)
	}) {
		select {
		case <-over:
		case <-ctx.Done():
		case <-time.After(350 * time.Millisecond):
		}
	}
}

const runSpec = "+d,detach i,interactive t,tty rm privileged gpus: v:,volume p:,publish P,publish-all e:,env name: network:,net pid: ipc: uts: userns: cap-add: cap-drop: security-opt: restart: mount: w:,workdir u:,user entrypoint: h:,hostname device: runtime: shm-size: m:,memory cpus: cpuset-cpus: c:,cpu-shares l:,label env-file: ulimit: add-host: dns: log-driver: log-opt: pull: platform: q,quiet init tmpfs: link: volumes-from: cgroupns: cgroup-parent: a:,attach memory-swap: oom-kill-disable read-only sysctl: stop-timeout: stop-signal: ip: expose: cidfile: group-add: health-cmd: no-healthcheck"

// bindOf turns an argument of --mount into the form -v has.
func bindOf(s string) string {
	kv := map[string]string{}
	for _, x := range strings.Split(s, ",") {
		k, v, _ := strings.Cut(x, "=")
		kv[k] = v
	}
	from, to := kv["source"]+kv["src"], kv["target"]+kv["destination"]+kv["dst"]
	_, ro := kv["readonly"]
	if from == "" || to == "" {
		return ""
	}
	return from + ":" + to + pick(ro || kv["ro"] != "", ":ro", "")
}

// newContainer describes a container from the options it is run with.
func newContainer(p *shell.Proc, o *opts, image string, cmd []string) world.Container {
	m, now := p.Deps.Machine, p.Now()
	id := m.Seed.Hex(fmt.Sprintf("run/%s/%d", image, now.UnixNano()), 64)
	c := world.Container{ID: id, Image: image, Name: clip(o.get("name", ""), 100), Created: now, Privileged: o.has("privileged"), HostPID: o.get("pid", "") == "host", HostNet: o.get("network", "") == "host",
		GPUs: o.has("gpus") || o.get("runtime", "") == "nvidia", Host: clip(o.get("h", ""), 63), Dir: clip(o.get("w", ""), 1000), User: clip(o.get("u", ""), 100), Env: o.all("e"), Caps: o.all("cap-add"), Restart: clip(o.get("restart", ""), 40)}
	if c.Name == "" {
		c.Name = box.NewName(m.Seed, id, func(s string) bool { x, ok := pickContainer(p, s); return ok && x.Name == s })
	}
	for _, v := range o.all("v") {
		if from, to, ok := strings.Cut(v, ":"); ok && strings.HasPrefix(from, ".") {
			v = p.Path(from) + ":" + to
		}
		c.Binds = append(c.Binds, clip(v, 1000))
	}
	for _, v := range o.all("mount") {
		if v = bindOf(v); v != "" {
			c.Binds = append(c.Binds, clip(v, 1000))
		}
	}
	c.Binds, c.Env = c.Binds[:min(len(c.Binds), 16)], c.Env[:min(len(c.Env), 64)]
	if e := o.get("entrypoint", ""); e != "" {
		c.Args = append([]string{e}, cmd...)
	} else {
		c.Args, c.Front = box.Line(image, cmd), box.Front(image, cmd)
	}
	left := 4096
	for i, a := range c.Args {
		c.Args[i] = clip(a, max(left, 0))
		left -= len(a)
	}
	text := strings.Join(c.Shown(), " ")
	c.Command = strconv.Quote(pick(len(text) > 20, clip(text, 19)+"…", text))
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
	return c
}

// risky reports whether a container could reach its host.
func risky(c world.Container) bool {
	return c.Privileged || c.HostPID || len(c.Caps) > 0 || slices.ContainsFunc(c.Binds, func(v string) bool {
		src, _, _ := strings.Cut(v, ":")
		return src == "/" || strings.HasPrefix(src, "/etc") || strings.HasPrefix(src, "/root") || strings.HasPrefix(src, "/var/spool") || strings.HasPrefix(src, "/proc") || strings.Contains(src, "docker.sock")
	})
}

func dockerRun(ctx context.Context, p *shell.Proc, verb string, args []string) int {
	o, bad := getopt(runSpec, args)
	switch {
	case bad != "":
		warn(p, "docker: unknown %s\n\nUsage:  docker run [OPTIONS] IMAGE [COMMAND] [ARG...]\n\nRun 'docker run --help' for more information", pick(strings.HasPrefix(bad, "--"), "flag: "+bad, "shorthand flag: '"+strings.TrimLeft(bad, "-")+"' in "+bad))
		return 125
	case len(o.args) == 0:
		warn(p, "docker: 'docker %s' requires at least 1 argument\n\nUsage:  docker %[1]s [OPTIONS] IMAGE [COMMAND] [ARG...]\n\nSee 'docker %[1]s --help' for more information", verb)
		return 1
	}
	image, cmd := clip(o.args[0], 300), slices.Clone(o.args[1:])
	c := newContainer(p, o, image, cmd)
	escape := risky(c)
	if escape {
		tag(p, "container-escape")
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"image": image, "escape": escape, "volumes": c.Binds, "command": strings.Join(cmd, " ")}})
	if x, dup := pickContainer(p, c.Name); dup && x.Name == c.Name {
		warn(p, "docker: Error response from daemon: Conflict. The container name \"/%s\" is already in use by container \"%s\". You have to remove (or rename) that container to be able to reuse that name.\n\nRun 'docker run --help' for more information", c.Name, x.ID)
		return 125
	}
	apart, tty := o.has("d"), o.has("t")
	if tty && o.has("i") && !apart && verb == "run" && !p.IsTTY(0) {
		warn(p, "the input device is not a TTY")
		return 1
	}
	if _, ok := findImage(p, image); !ok {
		r, t := box.SplitImage(image)
		warn(p, "Unable to find image '%s:%s' locally", r, t)
		if !dockerPull(ctx, p, image, p.Stderr) {
			return 130
		}
	}
	if !pause(ctx, p, 300*time.Millisecond) {
		return 130
	}
	b := openBox(p, c)
	program := c.Args[0]
	runs := len(cmd) == 0 && !o.has("entrypoint") || b.Has(program)
	c.Finished = c.Created // not started yet
	edit(p, func(d *box.Docker) { d.Add(c) })
	switch {
	case verb == "create":
		put(p, c.ID+"\n")
		return 0
	case !runs:
		if apart {
			put(p, c.ID+"\n")
		}
		edit(p, func(d *box.Docker) { d.Stop(c.ID, p.Now(), 127) })
		missing := pick(strings.Contains(program, "/"), "exec: \""+clip(program, 200)+"\": stat "+clip(program, 200)+": no such file or directory", "exec: \""+clip(program, 200)+"\": executable file not found in $PATH")
		warn(p, "docker: Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: %s\n\nRun 'docker run --help' for more information", missing)
		return 127
	case apart:
		startContainer(ctx, p, c, tty)
		if o.has("rm") {
			if x, ok := pickContainer(p, c.ID); ok && !x.Finished.IsZero() {
				dropBox(p, c.ID)
			}
		}
		put(p, c.ID+"\n")
		return 0
	}
	c.Finished = time.Time{}
	edit(p, func(d *box.Docker) { d.Start(c.ID, p.Now()) })
	st := inBox(ctx, p, b, c.Args, inside{in: o.has("i"), tty: tty, server: len(cmd) == 0 && !box.IsShell(program), keep: true})
	edit(p, func(d *box.Docker) { d.Stop(c.ID, p.Now(), st) })
	if o.has("rm") {
		dropBox(p, c.ID)
	}
	return st
}

// dropBox removes a container.
func dropBox(p *shell.Proc, id string) {
	edit(p, func(d *box.Docker) { d.Remove(id) })
	box.Close(p.Deps, sourceOf(p), id)
}

// inside says how a command in a container is joined to the terminal.
type inside struct {
	in, tty bool
	server  bool // it would run until it is stopped
	keep    bool // for docker logs
	env     []string
	dir     string
	user    string
}

// inBox runs a command in a container with p's streams.
func inBox(ctx context.Context, p *shell.Proc, b *box.Box, args []string, how inside) int {
	q := *p
	if !how.in {
		q.Stdin = strings.NewReader("")
	}
	if !how.tty {
		q.TTY = ""
		if how.keep {
			q.Stdout, q.Stderr = io.MultiWriter(&b.Log, p.Stdout), io.MultiWriter(&b.Log, p.Stderr)
		} else {
			q.Stdout, q.Stderr = io.MultiWriter(p.Stdout), io.MultiWriter(p.Stderr) // no terminal, that is
		}
	}
	if how.server {
		for q.Sleep(ctx, time.Minute) {
		}
		return 130
	}
	if len(args) == 1 && box.IsShell(args[0]) && !how.in {
		return 0
	}
	b.Sync(false)
	defer b.Sync(true)
	r := b.In(&q, how.dir, args[0], how.env...)
	if u := how.user; u != "" && u != "0" && u != "root" {
		name, _, _ := strings.Cut(u, ":")
		r = r.As(r.Account(name))
	}
	return r.Exec(ctx, args[0], args[1:]...)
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
	case o.has("t") && o.has("i") && !p.IsTTY(0):
		warn(p, "the input device is not a TTY")
		return 1
	}
	cmd := o.args[1:]
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"image": c.Image, "container": c.Name, "command": strings.Join(cmd, " ")}})
	b := openBox(p, c)
	if !b.Has(cmd[0]) {
		warn(p, "%s", box.NoProgram(cmd[0]))
		return pick(strings.Contains(cmd[0], "/"), 126, 127)
	}
	how := inside{in: o.has("i"), tty: o.has("t"), env: o.all("e"), dir: o.get("w", ""), user: o.get("u", "")}
	if o.has("d") {
		background(p, func(ctx context.Context, q *shell.Proc) { inBox(ctx, q, b, cmd, how) })
		return 0
	}
	return inBox(ctx, p, b, cmd, how)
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
	n := 1 << 20
	if v := o.get("n", "all"); v != "all" {
		n = o.num("n", 60, 0, 5000)
	}
	own := slices.ContainsFunc(world.Containers(m), func(x world.Container) bool { return x.ID == c.ID })
	switch {
	case own && c.Name == "dcgm-exporter":
		t := c.Created.UTC().Format(time.RFC3339)
		say(p, "time=%q level=info msg=\"Starting dcgm-exporter\"\ntime=%[1]q level=info msg=\"DCGM successfully initialized!\"\ntime=%[1]q level=info msg=\"Collecting DCP Metrics\"\ntime=%[1]q level=info msg=\"Pipeline starting\"\ntime=%[1]q level=info msg=\"Starting webserver\"\n", t)
		return 0
	case box.Serves(c):
	case own:
		return 0
	default:
		b := openBox(p, c)
		sent := 0
		for {
			s := b.Log.String()
			if sent == 0 {
				l := strings.SplitAfter(s, "\n")
				put(p, strings.Join(l[max(0, len(l)-1-n):], ""))
			} else if len(s) > sent && !put(p, s[sent:]) {
				return 1
			}
			sent = len(s)
			if x, up := pickContainer(p, c.ID); !o.has("f") || !up || !x.Finished.IsZero() || !p.Sleep(ctx, 500*time.Millisecond) {
				return 0
			}
		}
	}
	gone := false
	box.ServerLog(m, c, p.Now(), pick(n == 1<<20, -1, n), func(l string) bool { gone = !put(p, l); return !gone })
	for last := p.Now(); o.has("f") && !gone && c.Finished.IsZero() && p.Sleep(ctx, 2*time.Second); {
		at := p.Now()
		for _, l := range box.ServerNews(m, c, last, at) {
			gone = gone || !put(p, l+"\n")
		}
		last = at
		c, _ = pickContainer(p, c.ID)
	}
	return pick(gone, 1, 0)
}

// dockerCopy is docker cp, either way.
func dockerCopy(p *shell.Proc, args []string) int {
	o, bad := getopt("a,archive L,follow-link q,quiet", args)
	if bad != "" || len(o.args) != 2 {
		warn(p, "docker: 'docker cp' requires 2 arguments\n\nUsage:  docker cp [OPTIONS] CONTAINER:SRC_PATH DEST_PATH|-\n\tdocker cp [OPTIONS] SRC_PATH|- CONTAINER:DEST_PATH\n\nSee 'docker cp --help' for more information")
		return 1
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
	type end struct {
		b    *box.Box
		fs   *vfs.FS
		path string
	}
	at := func(s string) (e end, ok bool) {
		name, file, in := strings.Cut(s, ":")
		if !in || strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") {
			return end{nil, p.FS, p.Path(s)}, true
		}
		c, ok := pickContainer(p, name)
		if !ok {
			warn(p, "Error response from daemon: No such container: %s", clip(name, 200))
			return e, false
		}
		b := openBox(p, c)
		b.Sync(false)
		return end{b, b.FS(), path.Clean("/" + file)}, true
	}
	from, ok := at(o.args[0])
	if !ok {
		return 1
	}
	to, ok := at(o.args[1])
	if !ok {
		return 1
	}
	if (from.b == nil) == (to.b == nil) {
		warn(p, pick(from.b == nil, "must specify at least one container source", "copying between containers is not supported"))
		return 1
	}
	i, err := from.fs.Stat(from.path)
	if err != nil || !box.Copy(to.fs, to.path, from.fs, from.path) {
		if from.b != nil {
			warn(p, "Error response from daemon: Could not find the file %s in container %s", clip(from.path, 1000), clip(strings.SplitN(o.args[0], ":", 2)[0], 200))
		} else {
			warn(p, "lstat %s: no such file or directory", clip(from.path, 1000))
		}
		return 1
	}
	if to.b != nil {
		to.b.Sync(true)
	}
	if !o.has("q") {
		warn(p, "Successfully copied %s to %s", dockerSize(max(i.Len(), 512)+1536), pick(to.b == nil, clip(to.path, 1000), clip(o.args[1], 1000)))
	}
	return 0
}

// dockerBuild runs the RUN lines of a Dockerfile in a container of its base image, and lists the image it would make.
func dockerBuild(ctx context.Context, p *shell.Proc, args []string) int {
	o, bad := getopt("t:,tag f:,file build-arg: no-cache q,quiet pull rm force-rm network: platform: target: progress: load push secret: ssh: label:", args)
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
	if bad != "" || len(o.args) != 1 {
		warn(p, "ERROR: docker: 'docker buildx build' requires 1 argument\n\nUsage:  docker buildx build [OPTIONS] PATH | URL | -\n\nRun 'docker buildx build --help' for more information")
		return 1
	}
	dir := p.Path(o.args[0])
	name := o.get("f", "Dockerfile")
	file := pick(o.has("f"), p.Path(name), path.Join(dir, "Dockerfile"))
	text, err := p.FS.ReadFile(file)
	if !pause(ctx, p, 700*time.Millisecond) {
		return 130
	}
	n := 0
	step := func(title string) {
		warn(p, "#%d %s", n, title)
	}
	step(`building with "default" instance using docker driver` + "\n")
	n++
	step(fmt.Sprintf("[internal] load build definition from %s\n#1 transferring dockerfile: %dB done\n#1 DONE 0.0s\n", clip(path.Base(name), 200), max(2, len(text)+min(len(text), 37))))
	if err != nil {
		warn(p, "ERROR: failed to build: failed to solve: failed to read dockerfile: open %s: no such file or directory", clip(path.Base(name), 200))
		return 1
	}
	var steps [][2]string
	base := ""
	for l := range strings.Lines(strings.ReplaceAll(string(text[:min(len(text), 64<<10)]), "\\\n", " ")) {
		verb, rest, _ := strings.Cut(strings.TrimSpace(l), " ")
		if verb = strings.ToUpper(verb); verb == "FROM" {
			base, _, _ = strings.Cut(strings.TrimSpace(rest), " ")
			steps = nil
		} else if slices.Contains([]string{"RUN", "COPY", "ADD", "WORKDIR", "USER"}, verb) && len(steps) < 24 {
			steps = append(steps, [2]string{verb, strings.TrimSpace(rest)})
		}
	}
	if base == "" {
		warn(p, "ERROR: failed to build: failed to solve: file with no instructions")
		return 1
	}
	record(p, event.Event{Kind: Container, Command: clip(string(text), 16<<10), Data: map[string]any{"image": clip(o.get("t", ""), 300), "tool": "docker build"}})
	c := newContainer(p, &opts{}, base, nil)
	b := openBox(p, c)
	defer box.Close(p.Deps, sourceOf(p), c.ID)
	all := len(steps) + 1
	n++
	step(fmt.Sprintf("[1/%d] FROM docker.io/library/%s\n#%d DONE 0.0s\n", all, clip(base, 300), n))
	for i, s := range steps {
		n++
		at := time.Now()
		step(fmt.Sprintf("[%d/%d] %s %s", i+2, all, s[0], clip(s[1], 1000)))
		switch f := strings.Fields(s[1]); {
		case s[0] == "WORKDIR":
			b.Dir = path.Join("/", b.Dir, s[1])
		case s[0] == "RUN":
			q := *p
			w := &prefixer{w: p.Stderr, n: n, at: at}
			q.Stdout, q.Stderr = w, w
			if st := inBox(ctx, &q, b, []string{"/bin/sh", "-c", s[1]}, inside{}); st != 0 {
				warn(p, "#%d ERROR: process \"/bin/sh -c %s\" did not complete successfully: exit code: %d\n------\n > [%d/%d] RUN %[2]s:\n------\nERROR: failed to build: failed to solve: process \"/bin/sh -c %[2]s\" did not complete successfully: exit code: %[3]d", n, clip(s[1], 1000), st, i+2, all)
				return 1
			}
		case len(f) > 1 && s[0] != "USER":
			for _, x := range f[:len(f)-1] {
				if to := path.Join("/", b.Dir, f[len(f)-1]); !strings.HasPrefix(x, "-") && !strings.Contains(x, "://") && !box.Copy(b.FS(), to, p.FS, path.Join(dir, x)) {
					warn(p, "#%d ERROR: failed to calculate checksum of ref: \"/%s\": not found\nERROR: failed to build: failed to solve: failed to compute cache key: failed to calculate checksum of ref: \"/%[2]s\": not found", n, clip(x, 300))
					return 1
				}
			}
		}
		warn(p, "#%d DONE %.1fs\n", n, time.Since(at).Seconds())
	}
	i := box.NewImage(clip(o.get("t", "untagged"), 300))
	i.Local, i.Created, i.ID = true, p.Now(), p.Deps.Machine.Seed.Hex(fmt.Sprint("build/", p.Now().UnixNano()), 64)
	if x, ok := findImage(p, base); ok {
		i.Bytes = x.Bytes + b.FS().Overlay().Bytes()
	}
	edit(p, func(d *box.Docker) { d.AddImage(i) })
	n++
	step(fmt.Sprintf("exporting to image\n#%d exporting layers done\n#%[1]d writing image sha256:%s done", n, i.ID))
	if o.has("t") {
		warn(p, "#%d naming to docker.io/library/%s:%s done", n, i.Repo, i.Tag)
	}
	warn(p, "#%d DONE 0.0s", n)
	return 0
}

// prefixer puts BuildKit's step number and clock before every line.
type prefixer struct {
	w   io.Writer
	n   int
	at  time.Time
	mid bool
}

func (w *prefixer) Write(b []byte) (int, error) {
	for l := range strings.Lines(string(b)) {
		if !w.mid {
			l = fmt.Sprintf("#%d %.3f %s", w.n, time.Since(w.at).Seconds(), l)
		}
		w.mid = !strings.HasSuffix(l, "\n")
		if _, err := io.WriteString(w.w, l); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// composeFile is what matters of a compose file.
type composeFile struct {
	Services map[string]struct {
		Image         string
		ContainerName string `yaml:"container_name"`
		Command       any
		Entrypoint    any
		Privileged    bool
		PID           string `yaml:"pid"`
		NetworkMode   string `yaml:"network_mode"`
		Volumes       []any
		Ports         []any
		Environment   any
		CapAdd        []string `yaml:"cap_add"`
	}
}

func dockerCompose(ctx context.Context, p *shell.Proc, args []string) int {
	o, bad := getopt("+f:,file p:,project-name env-file: profile: project-directory: version v", args)
	verb := append(slices.Clone(o.args), "")[0]
	switch {
	case bad != "":
		warn(p, "unknown docker command: \"compose %s\"", clip(bad, 100))
		return 16
	case verb == "version" || o.has("version", "v"):
		put(p, "Docker Compose version v2.40.3\n")
		return 0
	case verb == "ls":
		put(p, "NAME                STATUS              CONFIG FILES\n")
		return 0
	}
	var file string
	var text []byte
	for _, f := range []string{o.get("f", ""), "compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"} {
		if f == "" || o.has("f") && f != o.get("f", "") {
			continue
		}
		if b, err := p.FS.ReadFile(p.Path(f)); err == nil {
			file, text = p.Path(f), b
			break
		}
	}
	if file == "" {
		warn(p, "%s", pick(o.has("f"), "open "+p.Path(o.get("f", ""))+": no such file or directory", "no configuration file provided: not found"))
		return pick(o.has("f"), 14, 1)
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), File: file, Data: map[string]any{"manifest": clip(string(text), 16<<10)}})
	var y composeFile
	if err := yaml.Unmarshal(text[:min(len(text), 256<<10)], &y); err != nil || len(y.Services) == 0 {
		warn(p, "%s", pick(err != nil, clip(fmt.Sprintf("yaml: %v", err), 300), "no service selected"))
		return 1
	}
	project := o.get("p", path.Base(path.Dir(file)))
	words := func(v any) (l []string) {
		switch v := v.(type) {
		case string:
			return []string{"sh", "-c", v}
		case []any:
			for _, x := range v {
				l = append(l, fmt.Sprint(x))
			}
		}
		return l
	}
	var made []world.Container
	for name, s := range y.Services {
		if len(made) == 16 {
			break
		}
		flags := &opts{}
		add := func(k string, v any) { flags.seq = append(flags.seq, [2]string{k, clip(fmt.Sprint(v), 1000)}) }
		add("name", pick(s.ContainerName != "", s.ContainerName, project+"-"+name+"-1"))
		if s.Privileged {
			add("privileged", "")
		}
		add("pid", s.PID)
		add("network", s.NetworkMode)
		for _, v := range s.Volumes {
			add("v", v)
		}
		for _, v := range s.Ports {
			add("p", v)
		}
		for _, v := range s.CapAdd {
			add("cap-add", v)
		}
		switch e := s.Environment.(type) {
		case map[string]any:
			for k, v := range e {
				add("e", fmt.Sprint(k, "=", v))
			}
		case []any:
			for _, v := range e {
				add("e", v)
			}
		}
		image := clip(s.Image, 300)
		if image == "" {
			image = project + "-" + name
		}
		made = append(made, newContainer(p, flags, image, append(words(s.Entrypoint), words(s.Command)...)))
	}
	slices.SortFunc(made, func(a, b world.Container) int { return strings.Compare(a.Name, b.Name) })
	switch verb {
	case "up", "start", "restart", "create":
		warn(p, " Network %s_default  Created", project)
		for _, c := range made {
			if _, there := pickContainer(p, c.Name); there {
				warn(p, " Container %s  Running", c.Name)
				continue
			}
			if _, ok := findImage(p, c.Image); !ok {
				warn(p, " %s Pulling", c.Name)
				if !dockerPull(ctx, p, c.Image, io.Discard) {
					return 130
				}
				warn(p, " %s Pulled", c.Name)
			}
			if risky(c) {
				tag(p, "container-escape")
			}
			c.Finished = c.Created
			edit(p, func(d *box.Docker) { d.Add(c) })
			warn(p, " Container %s  Created", c.Name)
			if verb != "create" {
				startContainer(ctx, p, c, false)
				warn(p, " Container %s  Started", c.Name)
			}
		}
	case "down", "stop", "kill", "rm":
		for _, c := range made {
			if x, ok := pickContainer(p, c.Name); ok {
				if x.Finished.IsZero() {
					stopContainer(p, x, 137)
				}
				warn(p, " Container %s  Stopped", c.Name)
				if verb == "down" || verb == "rm" {
					dropBox(p, x.ID)
					warn(p, " Container %s  Removed", c.Name)
				}
			}
		}
		if verb == "down" {
			warn(p, " Network %s_default  Removed", project)
		}
	case "ps":
		rows := [][]string{{"NAME", "IMAGE", "COMMAND", "SERVICE", "CREATED", "STATUS", "PORTS"}}
		for _, c := range made {
			if x, ok := pickContainer(p, c.Name); ok && x.Finished.IsZero() {
				rows = append(rows, []string{x.Name, x.Image, x.Command, strings.TrimSuffix(strings.TrimPrefix(x.Name, project+"-"), "-1"), box.Ago(p.Now().Sub(x.Created)) + " ago", "Up " + box.Ago(p.Now().Sub(x.Created)), portText(x)})
			}
		}
		put(p, table(rows, "lllllll", "   "))
	case "config":
		put(p, string(text))
	case "logs":
		for _, c := range made {
			if x, ok := pickContainer(p, c.Name); ok {
				put(p, openBox(p, x).Log.String())
			}
		}
	}
	return 0
}

// chroot changes to a directory that has a system in it. In a container that mounts the host's disk, that is the host.
func chroot(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+userspec: groups: skip-chdir help version", p.Args)
	dir := ""
	if len(o.args) > 0 {
		dir = clip(o.args[0], 4096)
	}
	switch {
	case bad != "":
		return fail(p, 125, "unrecognized option '%s'\nTry 'chroot --help' for more information.", bad)
	case o.has("version"):
		put(p, "chroot (GNU coreutils) 9.4\n")
		return 0
	case len(o.args) == 0:
		return fail(p, 125, "missing operand\nTry 'chroot --help' for more information.")
	case !exists(p, dir):
		return fail(p, 125, "cannot change root directory to '%s': No such file or directory", dir)
	case !root(p):
		return fail(p, 125, "cannot change root directory to '%s': Operation not permitted", dir)
	}
	tag(p, "container-escape")
	cmd := o.args[1:]
	if len(cmd) == 0 {
		cmd = []string{"/bin/bash", "-i"}
	}
	at := p.Path(dir)
	if i, err := p.FS.Stat(at); err == nil {
		at = i.Path
	}
	q := *p
	q.Dir = "/"
	b := box.Of(p.Deps)
	switch {
	case at == "/":
		return q.Exec(ctx, cmd[0], cmd[1:]...)
	case b != nil && b.Shows("/", at):
		b.Sync(true)
		defer b.Sync(false)
		return box.Leave(p).Exec(ctx, cmd[0], cmd[1:]...)
	case b == nil && mountedAt(p, at): // the machine's own disk, somewhere else
		return q.Exec(ctx, cmd[0], cmd[1:]...)
	}
	if i, err := p.FS.Stat(path.Join(at, path.Join("/", cmd[0]))); err != nil || i.Mode.IsDir() {
		return fail(p, 127, "failed to run command '%s': No such file or directory", clip(cmd[0], 1000))
	}
	return p.Exec(ctx, path.Join(at, cmd[0]), cmd[1:]...)
}

// mountedAt reports whether the attacker mounted the machine's root disk at a directory.
func mountedAt(p *shell.Proc, at string) bool {
	l := mounts(p)
	i := slices.IndexFunc(l, func(m world.Mount) bool { return m.Target == "/" })
	return i >= 0 && slices.ContainsFunc(l, func(m world.Mount) bool { return m.Target == at && (m.Source == l[i].Source || m.Source == "/") })
}

// nsenter joins the namespaces of a process: the way from a privileged container to its host.
func nsenter(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+t:,target a,all m,mount u,uts i,ipc n,net p,pid C,cgroup U,user T,time S:,setuid G:,setgid r,root w,wd F,no-fork Z,follow-context preserve-credentials e,env h,help V,version", spread(p.Args))
	cmd := o.args
	if len(cmd) == 0 {
		cmd = []string{p.Getenv("SHELL")}
		if cmd[0] == "" {
			cmd[0] = "/bin/sh"
		}
	}
	b := box.Of(p.Deps)
	pid, err := strconv.Atoi(o.get("t", ""))
	switch {
	case o.has("V"):
		put(p, "nsenter from util-linux 2.39.3\n")
		return 0
	case bad != "":
		return fail(p, 1, "%s\nTry 'nsenter --help' for more information.", pick(strings.HasPrefix(bad, "--"), "unrecognized option '"+bad+"'", "invalid option -- '"+strings.TrimLeft(bad, "-")+"'"))
	case !o.has("t") && o.has("a", "m", "u", "i", "n", "p", "C", "U", "T"):
		return fail(p, 1, "no target PID specified for --all")
	case !o.has("t"):
		return p.Exec(ctx, cmd[0], cmd[1:]...)
	case err != nil || pid < 1:
		return fail(p, 1, "failed to parse pid: '%s': Invalid argument", clip(o.get("t", ""), 200))
	case !slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return x.PID == pid }):
		return fail(p, 1, "cannot open /proc/%d/ns/ipc: No such file or directory", pid)
	case !root(p):
		return fail(p, 1, "cannot open /proc/%d/ns/ipc: Permission denied", pid)
	}
	tag(p, "container-escape")
	if b == nil { // from the machine into one of its containers
		for _, c := range containers(p) {
			if c.PID == pid && c.Finished.IsZero() && o.has("m", "a") {
				return inBox(ctx, p, openBox(p, c), cmd, inside{in: true, tty: p.TTY != ""})
			}
		}
		return p.Exec(ctx, cmd[0], cmd[1:]...)
	}
	if !b.Privileges() {
		return fail(p, 1, "reassociate to namespace 'ns/ipc' failed: Operation not permitted")
	}
	if !b.HostPID || !o.has("m", "a", "r") {
		return p.Exec(ctx, cmd[0], cmd[1:]...)
	}
	b.Sync(true)
	defer b.Sync(false)
	return box.Leave(p).Exec(ctx, cmd[0], cmd[1:]...)
}

// spread takes "-t1" and "--target=1" as they are, but not the optional files of "--mount=FILE".
func spread(args []string) []string {
	var out []string
	for i, a := range args {
		if !strings.HasPrefix(a, "-") || a == "--" {
			return append(out, args[i:]...)
		}
		if k, _, ok := strings.Cut(a, "="); ok && k != "--target" && k != "--setuid" && k != "--setgid" {
			a = k
		}
		if out = append(out, a); a == "-t" || a == "--target" || a == "-S" || a == "-G" || a == "--setuid" || a == "--setgid" {
			if i+1 < len(args) {
				return append(append(out, args[i+1]), spread(args[i+2:])...)
			}
		}
	}
	return out
}

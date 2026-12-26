package cloud

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// task is a pretend process in a container as a client is joined to it: the container's own, or an exec.
type task struct {
	id, owner  string // owner is the container's ID
	args       []string
	env        map[string]string
	dir, user  string
	tty, input bool
	remove     bool

	mu      sync.Mutex
	running bool
	done    chan struct{}
	code    int
	cancel  func()
	once    sync.Once
	awaited atomic.Bool // by the client that started it, who has joined its output already
	out     spool       // framed, unless tty
	in      *io.PipeReader
	typed   *io.PipeWriter
}

const (
	taskLife   = 10 * time.Minute
	taskOutput = 128 << 10 // kept from each
	maxTasks   = 8         // remembered for a source, and as many execs
)

func newTask(id, owner string, args []string) *task {
	b := &task{id: id, owner: owner, args: args, done: make(chan struct{})}
	b.in, b.typed = io.Pipe()
	return b
}

func (b *task) started() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.running }

func (b *task) exit() (code int, over bool) {
	select {
	case <-b.done:
		return b.code, true
	default:
		return 0, false
	}
}

func (e *engine) task(id string) *task { e.mu.Lock(); defer e.mu.Unlock(); return e.tasks[id] }

// keep remembers a task, forgetting the oldest.
func keep(m *map[string]*task, order *[]string, b *task) {
	if *m == nil {
		*m = map[string]*task{}
	}
	if len(*order) >= maxTasks {
		old := (*m)[(*order)[0]]
		if old != nil {
			old.kill()
		}
		delete(*m, (*order)[0])
		*order = (*order)[1:]
	}
	(*m)[b.id], *order = b, append(*order, b.id)
}

func (b *task) kill() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cancel != nil {
		b.cancel()
	}
	_ = b.typed.Close()
}

// frame writes one of the two output streams in Docker's multiplexed form.
type frame struct {
	b  *task
	id byte
}

func (f frame) Write(p []byte) (int, error) {
	if f.b.tty {
		return f.b.out.Write(p)
	}
	h := make([]byte, 8, 8+len(p))
	h[0] = f.id
	binary.BigEndian.PutUint32(h[4:], uint32(len(p))) //nolint:gosec // a write of ours
	if _, err := f.b.out.Write(append(h, p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// end notes the task's status, once, and tells over.
func (b *task) end(code int, over func(code int)) {
	b.once.Do(func() {
		_ = b.in.Close()
		b.code = code
		close(b.done)
		over(code)
	})
}

// start runs the task in its container, after the request that started it if need be. main says that it is the first
// process there. over is called at the end.
func (b *task) start(r *web.Req, in *box.Box, main bool, via string, over func(code int)) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running {
		return false
	}
	o := shell.Options{Sess: r.Sess, User: b.user, Env: b.env, TTY: b.tty, Cols: 80, Rows: 24, Stdout: frame{b, 1}, Stderr: frame{b, 2}, Paced: true,
		OnCommand: func(e *event.Event) bool { e.Data["via"] = via; return true }}
	if b.input {
		o.Stdin = b.in
	}
	end := func(code int) { b.end(code, over) }
	if main {
		b.running = in.Start(r.Sess, o, nil, end)
		b.cancel = in.Stop
		return b.running
	}
	b.cancel, b.running = box.Detach(r.Sess, func(ctx context.Context) {
		code := 137 // what a killed one has
		defer func() { end(code) }()
		if len(b.args) == 1 && box.IsShell(b.args[0]) && !b.input {
			code = 0 // a shell with nothing to read ends at once
			return
		}
		code = in.Exec(ctx, o, b.dir, b.args)
	})
	return b.running
}

// follow copies the task's output to w until it ends or w fails. Without wait it stops at what there is now.
func (b *task) follow(ctx context.Context, w func(string) bool, wait bool, streams string) {
	first := wait && (b.awaited.Swap(false) || b.out.join())
	if first {
		defer b.out.leave()
	}
	for sent := 0; ; {
		_, over := b.exit()
		s, more := b.out.next(sent, first)
		if s != "" {
			if !w(choose(s, b.tty, streams)) {
				return
			}
			sent += len(s)
			continue
		}
		if over || !wait {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-b.done:
		case <-more:
		}
	}
}

// await is called before the task is started for a client that will follow it.
func (b *task) await() { b.awaited.Store(b.out.join()) }

// choose keeps the frames of the wanted streams: "12" for both.
func choose(s string, tty bool, streams string) string {
	if tty || streams == "12" {
		return s
	}
	var out strings.Builder
	for len(s) >= 8 {
		n := 8 + int(binary.BigEndian.Uint32([]byte(s[4:8])))
		if n > len(s) {
			break
		}
		if strings.Contains(streams, strconv.Itoa(int(s[0]))) {
			out.WriteString(s[:n])
		}
		s = s[n:]
	}
	return out.String()
}

// escapes says why a container could reach its host.
func escapes(host any) []string {
	var why []string
	if web.Bool(host, "Privileged") {
		why = append(why, "privileged")
	}
	for _, k := range []string{"PidMode", "NetworkMode", "IpcMode", "UsernsMode"} {
		if web.Str(host, k) == "host" {
			why = append(why, strings.ToLower(k)+"=host")
		}
	}
	for _, c := range web.Strs(host, "CapAdd") {
		why = append(why, "cap "+event.Cut(c, 40))
	}
	for _, b := range bindsOf(host) {
		src, _, _ := strings.Cut(b, ":")
		if p := path.Clean(src); p == "/" || p == "/etc" || p == "/root" || p == "/proc" || strings.HasPrefix(p, "/root/") || strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/var/spool") || strings.Contains(p, "docker.sock") {
			why = append(why, "mounts "+event.Cut(p, 100))
		}
	}
	return why
}

// bindsOf lists host directories a container asks for, in the "source:target" form.
func bindsOf(host any) []string {
	out := web.Strs(host, "Binds")
	for _, m := range web.List(host, "Mounts") {
		if web.Str(m, "Type") == "bind" {
			out = append(out, web.Str(m, "Source")+":"+web.Str(m, "Target"))
		}
	}
	return out[:min(len(out), 32)]
}

// containerRun is the kind the shell's own docker and kubectl log as well.
const containerRun event.Kind = "container.run"

// logRun records that somebody started a container, and why it could reach its host if it could.
func logRun(r *web.Req, command string, why []string, d map[string]any) {
	d["escape"] = len(why) > 0
	var tags []string
	if len(why) > 0 {
		d["why"], tags = why, []string{"container-escape"}
		r.Sess.Tag("container-escape")
	}
	r.Log(event.Event{Kind: containerRun, Command: command, Data: d, Tags: tags})
}

func envOf(l []string) map[string]string {
	m := map[string]string{}
	for _, s := range l[:min(len(l), 64)] {
		if k, v, ok := strings.Cut(s, "="); ok && k != "" && !strings.ContainsAny(k, " \t\n") {
			m[k] = event.Cut(v, 4096)
		}
	}
	return m
}

// fault is an answer of the engine's that is not a success.
type fault struct {
	code int
	msg  string
}

func (f *fault) Error() string { return f.msg }

func (f *fault) tell(r *web.Req) { dockerError(r, f.code, f.msg) }

func dockerCreate(r *web.Req) {
	in, err := web.Parse(r.Body)
	if err != nil || in == nil {
		logRun(r, "", nil, map[string]any{"image": "", "tool": "docker api"})
		dockerError(r, 400, pick(len(r.Body) == 0, "invalid JSON: got EOF while reading request body", "invalid JSON: invalid character in request body"))
		return
	}
	c, bad := engines.For(r).create(r, strings.TrimPrefix(r.Q("name"), "/"), in, "docker api")
	if bad != nil {
		bad.tell(r)
		return
	}
	r.JSON(201, web.O{"Id", c.ID, "Warnings", web.A{}})
}

// create makes the container that in describes, and says so in the record whether it can or not.
func (e *engine) create(r *web.Req, name string, in any, tool string) (c world.Container, bad *fault) {
	image, host := event.Cut(web.Str(in, "Image"), 300), web.At(in, "HostConfig")
	args := web.Strs(in, "Cmd")
	if s := web.Str(in, "Cmd"); s != "" {
		args = []string{s}
	}
	entry := web.Strs(in, "Entrypoint")
	env, binds := web.Strs(in, "Env"), bindsOf(host)
	made := world.Container{Image: image, Env: env[:min(len(env), 64)]}
	box.OpenDocker(r.FS().Overlay()).Resolve(r.M, &made, entry, args)
	logRun(r, strings.Join(made.Args, " "), escapes(host), map[string]any{"image": image, "name": event.Cut(name, 200), "binds": binds, "env": env, "tool": tool})
	if image == "" {
		return c, &fault{400, "no image specified"}
	}
	if _, ok := e.image(r, image); !ok {
		repo, tag := box.SplitImage(image)
		return c, &fault{404, "No such image: " + repo + ":" + tag}
	}
	if c, dup := e.find(r, name); dup && c.Name == name {
		return c, &fault{409, fmt.Sprintf("Conflict. The container name \"/%s\" is already in use by container \"%s\". You have to remove (or rename) that container to be able to reuse that name.", name, c.ID)}
	}
	id := web.RandomHex(32)
	if name == "" || len(name) > 100 {
		name = box.NewName(r.M.Seed, id, func(s string) bool { x, ok := e.find(r, s); return ok && x.Name == s })
	}
	mode := web.Str(host, "NetworkMode")
	c = world.Container{ID: id, Image: image, Name: name, Args: made.Args, Front: made.Front, Entry: made.Entry, Base: made.Base, Layer: made.Layer, Created: r.Now, Finished: r.Now, Privileged: web.Bool(host, "Privileged"), Binds: binds, Env: made.Env, Caps: web.Strs(host, "CapAdd"),
		HostPID: web.Str(host, "PidMode") == "host", HostNet: mode == "host", GPUs: web.At(host, "DeviceRequests") != nil || web.Str(host, "Runtime") == "nvidia",
		Host: event.Cut(web.Str(in, "Hostname"), 63), Dir: event.Cut(web.Str(in, "WorkingDir"), 1000), User: event.Cut(web.Str(in, "User"), 100), Restart: event.Cut(web.Str(host, "RestartPolicy", "Name"), 40), Labels: words(in, "Labels"),
		TTY: web.Bool(in, "Tty"), Input: web.Bool(in, "OpenStdin"), Remove: web.Bool(host, "AutoRemove"), Asked: box.KeepAsked(in), AskedHost: box.KeepAsked(host)}
	gpus := ""
	if asked := web.List(host, "DeviceRequests"); len(asked) > 0 {
		if gpus = strconv.Itoa(web.Int(asked[0], -1, -1, 1<<30, "Count")); len(web.Strs(asked[0], "DeviceIDs")) > 0 {
			gpus = "device=" + strings.Join(web.Strs(asked[0], "DeviceIDs"), ",")
		}
	}
	box.GiveCards(r.M, &c, gpus)
	c.Dir, c.User = cmp.Or(c.Dir, made.Dir), cmp.Or(c.User, made.User)
	c.Command = c.Brief()
	if web.Str(host, "UTSMode") == "host" {
		c.Host = r.M.Hostname
	}
	if test := web.Strs(in, "Healthcheck", "Test"); len(test) > 1 {
		if c.Check = test[1:]; test[0] == "CMD-SHELL" {
			c.Check = []string{"/bin/sh", "-c", test[1]}
		}
		after := web.Int(in, 0, 0, 1<<50, "Healthcheck", "Interval")
		if n := web.Int(in, 0, 0, 1<<50, "Healthcheck", "StartInterval"); n > 0 && web.Int(in, 0, 0, 1<<50, "Healthcheck", "StartPeriod") > 0 {
			after = n
		}
		c.CheckAfter = max(time.Second, time.Duration(cmp.Or(after, int(30*time.Second))))
	}
	for i, v := range c.Binds { // a name instead of a path is a volume's
		if name, to, _ := strings.Cut(v, ":"); name != "" && name[0] != '/' {
			c.Binds[i] = e.volume(r, box.Volume{Name: event.Cut(strings.ReplaceAll(name, "/", "_"), 100), Driver: "local", Created: r.Now}).Source() + ":" + to
		}
	}
	ports, _ := web.At(host, "PortBindings").(web.O)
	for i := 0; i+1 < len(ports) && len(c.Ports) < 32; i += 2 {
		k, _ := ports[i].(string)
		in, err := strconv.ParseUint(strings.TrimSuffix(k, "/tcp"), 10, 16)
		out, err2 := strconv.ParseUint(web.Str(ports[i+1], "0", "HostPort"), 10, 16)
		if err == nil {
			c.Ports = append(c.Ports, [2]uint16{pick(err2 == nil && out > 0, uint16(out), uint16(32768+r.M.Seed.Int("port/"+id+k, 20000))), uint16(in)}) //nolint:gosec // both were read as 16 bits
		}
	}
	wanted, _ := web.At(in, "NetworkingConfig", "EndpointsConfig").(web.O)
	if mode != "" && mode != "default" && mode != "bridge" && mode != "host" && mode != "none" && !strings.HasPrefix(mode, "container:") {
		wanted = append(web.O{mode, nil}, wanted...)
	}
	for i := 0; i < len(wanted) && !c.HostNet; i += 2 {
		k, _ := wanted[i].(string)
		if k == "default" { // what the client calls the bridge
			continue
		}
		n, ok := e.network(r, k)
		switch {
		case !ok:
			return c, &fault{404, "network " + event.Cut(k, 100) + " not found"}
		case !slices.Contains(c.Networks, n.Name) && len(c.Networks) < 8:
			if c.Networks = append(c.Networks, n.Name); c.Address == "" && n.Name != "bridge" && n.Subnet != "" {
				c.Address = box.Inside(n, box.Address(r.M, id))
			}
		}
	}
	b := newTask(id, id, c.Args)
	b.tty, b.input, b.remove = c.TTY, c.Input, c.Remove
	e.mu.Lock()
	keep(&e.tasks, &e.order, b)
	e.mu.Unlock()
	e.change(r, func(l *box.Docker) { l.Add(c) })
	e.tell(r, "container", "create", c.ID, about(c))
	return c, nil
}

func dockerStart(r *web.Req, e *engine, c world.Container) {
	restart := strings.HasSuffix(r.URL.Path, "/restart")
	r.Command(pick(restart, "restart ", "start ")+c.Name, map[string]any{"image": c.Image})
	if c.Finished.IsZero() {
		if !restart {
			r.W.WriteHeader(304)
			return
		}
		e.stop(r, c, false)
	}
	if bad := e.start(r, c); bad != nil {
		bad.tell(r)
		return
	}
	r.W.WriteHeader(204)
}

// sys is the machine as the source's own shells have it, with the same process table.
func sys(r *web.Req) *shell.Sys { return shell.New(shell.Options{Deps: r.Deps, Sess: r.Sess}).Sys() }

// start runs a container that is down.
func (e *engine) start(r *web.Req, c world.Container) *fault {
	in := open(r, c)
	in.Stop()
	b := e.task(c.ID)
	if b == nil || b.started() { // again, or one that the shell made
		b = newTask(c.ID, c.ID, nil)
		b.tty, b.input, b.remove = c.TTY, c.Input, c.Remove
		e.mu.Lock()
		keep(&e.tasks, &e.order, b)
		e.mu.Unlock()
	}
	why, code := "", 0
	if c.Lacks != "" {
		why, code = box.NoCard(c.Lacks), 500
	} else if !in.Has(append(slices.Clone(c.Args), "sh")[0]) && (c.Base != "" || strings.Join(c.Args, " ") != box.Command(c.Image)) && !box.Serves(c) {
		why, code = box.NoStart(c.Args[0]), 400
	}
	if why != "" {
		e.change(r, func(l *box.Docker) { l.Fail(c.ID, why) })
		b.end(pick(code == 400, 127, 128), func(int) {}) // which those who wait for it hear
		if b.remove {
			e.drop(r, c)
		}
		return &fault{code, why}
	}
	s, src := sys(r), r.Sess.Src.Addr()
	c.PID = box.Began(s, src, c, b.tty, r.Now)
	e.tell(r, "container", "start", c.ID, about(c))
	if c.Check != nil { // it may be what they came for
		box.Detach(r.Sess, func(ctx context.Context) {
			if wait(ctx, c.CheckAfter) {
				in.Exec(ctx, shell.Options{Sess: r.Sess, Stdout: io.Discard, Stderr: io.Discard, OnCommand: func(e *event.Event) bool { e.Data["via"] = "docker healthcheck"; return true }}, "", c.Check)
				e.tell(r, "container", "health_status: healthy", c.ID, about(c))
			}
		})
	}
	b.start(r, in, true, "docker container", func(code int) {
		box.Ended(s, src, c, time.Now(), code)
		e.tell(r, "container", "die", c.ID, about(c).With("exitCode", strconv.Itoa(code)))
		if b.remove {
			e.change(r, func(l *box.Docker) { l.Remove(c.ID) })
			e.tell(r, "container", "destroy", c.ID, about(c))
		}
	})
	return nil
}

// stop ends a container that runs.
func (e *engine) stop(r *web.Req, c world.Container, kill bool) {
	code := box.Code(c, kill)
	if b := e.task(c.ID); b != nil && b.started() {
		over := func(int) {}
		b.end(code, over)
	}
	open(r, c).Stop()
	box.Ended(sys(r), r.Sess.Src.Addr(), c, r.Now, code)
	e.tell(r, "container", pick(kill, "kill", "stop"), c.ID, about(c))
	e.tell(r, "container", "die", c.ID, about(c).With("exitCode", strconv.Itoa(code)))
	if b := e.task(c.ID); b != nil && b.remove {
		e.drop(r, c)
	}
}

// drop forgets a container.
func (e *engine) drop(r *web.Req, c world.Container) {
	if b := e.task(c.ID); b != nil {
		b.kill()
	}
	e.change(r, func(l *box.Docker) { l.Remove(c.ID) })
	box.Close(r.Deps, r.Sess.Src.Addr(), c.ID)
	e.tell(r, "container", "destroy", c.ID, about(c))
}

func dockerStop(r *web.Req, e *engine, c world.Container) {
	kill := strings.HasSuffix(r.URL.Path, "kill")
	r.Command(pick(kill, "kill ", "stop ")+c.Name, nil)
	switch {
	case c.Finished.IsZero():
		e.stop(r, c, kill)
	case kill:
		dockerError(r, 409, "cannot kill container: "+event.Cut(r.Arg("id"), 100)+": container "+c.ID+" is not running")
		return
	default:
		r.W.WriteHeader(304)
		return
	}
	r.W.WriteHeader(204)
}

func dockerRemove(r *web.Req, e *engine, c world.Container) {
	force := r.Q("force") == "1" || r.Q("force") == "true"
	r.Command("rm "+c.Name, map[string]any{"force": force})
	if c.Finished.IsZero() {
		if !force {
			dockerError(r, 409, "cannot remove container \"/"+c.Name+"\": container is running: stop the container before removing or force remove")
			return
		}
		e.stop(r, c, true)
	}
	e.drop(r, c)
	r.W.WriteHeader(204)
}

// takeOver joins the connection to a task: its output one way and, if it reads any, its input the other.
func takeOver(r *web.Req, b *task) {
	kind := pick(b.tty, "application/vnd.docker.raw-stream", "application/vnd.docker.multiplexed-stream")
	head := "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n"
	if r.Header.Get("Upgrade") != "" {
		head = "HTTP/1.1 101 UPGRADED\r\nContent-Type: " + kind + "\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
	}
	r.Idle(0)
	conn, in, err := r.Hijack(head)
	if err != nil {
		b.out.leave()
		return
	}
	ctx, cancel := r.Sess.Lasting(r.Context(), taskLife) // it may never be started
	defer cancel()
	if b.input {
		defer func() { _ = b.typed.Close() }() // frees the copying below
	}
	r.Sess.Go(func() {
		var to = io.Discard
		if b.input {
			to = b.typed
		}
		_, err := io.Copy(to, in) // without an error the client has only closed its half, as docker exec -t does at once
		_ = b.typed.Close()
		if b.tty {
			if err != nil {
				cancel()
			}
			return // there is no frame to send that it would not see
		}
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for { // the client may only have closed its half: an empty frame finds out
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if _, err := conn.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0}); err != nil {
					cancel()
				}
			}
		}
	})
	b.follow(ctx, func(s string) bool { _, err := io.WriteString(conn, s); return err == nil }, true, "12")
}

func dockerAttach(r *web.Req, e *engine, c world.Container) {
	b := e.task(c.ID)
	if b == nil { // one of the machine's own, which says nothing
		b = newTask(c.ID, c.ID, nil)
		close(b.done)
	}
	takeOver(r, b)
}

func dockerLogs(r *web.Req, e *engine, c world.Container) {
	on := func(k string) bool { return r.Q(k) == "1" || strings.EqualFold(r.Q(k), "true") }
	streams := pick(on("stdout"), "1", "") + pick(on("stderr"), "2", "")
	if streams == "" {
		dockerError(r, 400, "Bad parameters: you must choose at least one stream")
		return
	}
	last := -1
	if n, err := strconv.Atoi(r.Q("tail")); err == nil && n >= 0 {
		last = n
	}
	b := e.task(c.ID)
	if box.Serves(c) {
		serverLogs(r, c, last, on("follow") && c.Finished.IsZero())
		return
	}
	if b == nil {
		b = newTask(c.ID, c.ID, nil)
		if out, _ := r.Output("docker logs "+c.ID, "docker logs"); out != "" {
			_, _ = frame{b, 1}.Write([]byte(out))
		}
		close(b.done)
	}
	kind := pick(b.tty, "application/vnd.docker.raw-stream", "application/vnd.docker.multiplexed-stream")
	r.Stream(kind, "")
	first := true
	b.follow(r.Context(), func(s string) bool {
		if first {
			s, first = tail(s, b.tty, last), false
		}
		return r.Stream(kind, s)
	}, on("follow") && b.started(), streams)
}

// serverLogs is what a model server prints, which it does on its error output.
func serverLogs(r *web.Req, c world.Container, last int, follow bool) {
	const kind = "application/vnd.docker.multiplexed-stream"
	r.Stream(kind, "")
	say := func(s string) bool {
		h := make([]byte, 8, 8+len(s))
		h[0] = 2
		binary.BigEndian.PutUint32(h[4:], uint32(len(s))) //nolint:gosec // a line of ours
		return r.Stream(kind, string(append(h, s...)))
	}
	ok := true
	box.ServerLog(r.M, c, r.Now, last, func(s string) bool { ok = say(s); return ok })
	for from := r.Now; follow && ok && wait(r.Context(), 2*time.Second); {
		now := time.Now().UTC()
		for _, l := range box.ServerNews(r.M, c, from, now) {
			ok = ok && say(l+"\n")
		}
		from = now
		if x, there := engines.For(r).find(r, c.ID); !there || !x.Finished.IsZero() {
			return
		}
	}
}

// tail keeps the last n lines of a task's output, all if n is negative. A frame is a write, so a line at least.
func tail(s string, tty bool, n int) string {
	if n < 0 {
		return s
	}
	if tty {
		l := strings.SplitAfter(s, "\n")
		if l[len(l)-1] == "" {
			l = l[:len(l)-1]
		}
		return strings.Join(l[max(0, len(l)-n):], "")
	}
	var frames []string
	for len(s) >= 8 {
		z := 8 + int(binary.BigEndian.Uint32([]byte(s[4:8])))
		if z > len(s) {
			break
		}
		for line := range strings.Lines(s[8:z]) {
			frames = append(frames, s[:4]+string(binary.BigEndian.AppendUint32(nil, uint32(len(line))))+line) //nolint:gosec // part of a frame of ours
		}
		s = s[z:]
	}
	return strings.Join(frames[max(0, len(frames)-n):], "")
}

func dockerWait(r *web.Req, e *engine, c world.Container) {
	r.Idle(0)
	r.Stream("application/json", "")
	b := e.task(c.ID)
	cond := r.Q("condition")
	code := c.Exit
	if b == nil && c.Finished.IsZero() { // one that the shell or the owner started
		for until := time.Now().Add(taskLife); c.Finished.IsZero() && time.Now().Before(until); {
			if !wait(r.Context(), 500*time.Millisecond) {
				return
			}
			x, ok := e.find(r, c.ID)
			if !ok {
				break
			}
			c = x
		}
		code = c.Exit
	}
	if b != nil && (b.started() || cond == "next-exit" || cond == "removed") {
		limit := time.NewTimer(taskLife)
		defer limit.Stop()
		select {
		case <-b.done:
			code = b.code
		case <-limit.C:
			return
		case <-r.Context().Done():
			return
		}
	}
	r.Stream("", fmt.Sprintf("{\"StatusCode\":%d}\n", code))
}

func dockerExecNew(r *web.Req, e *engine, c world.Container) {
	in := r.In()
	args := web.Strs(in, "Cmd")
	logRun(r, strings.Join(args, " "), nil, map[string]any{"container": c.Name, "image": c.Image, "privileged": web.Bool(in, "Privileged"), "tool": "docker exec"})
	switch {
	case !c.Finished.IsZero():
		dockerError(r, 409, "container "+c.ID+" is not running")
		return
	case len(args) == 0:
		dockerError(r, 400, "no exec command specified")
		return
	}
	b := newTask(web.RandomHex(32), c.ID, args)
	b.env, b.dir, b.user, b.tty, b.input = envOf(web.Strs(in, "Env")), event.Cut(web.Str(in, "WorkingDir"), 1000), event.Cut(web.Str(in, "User"), 100), web.Bool(in, "Tty"), web.Bool(in, "AttachStdin")
	e.mu.Lock()
	keep(&e.execs, &e.turns, b)
	e.mu.Unlock()
	r.JSON(201, web.O{"Id", b.id})
}

func (e *engine) exec(r *web.Req) *task {
	e.mu.Lock()
	b := e.execs[r.Arg("id")]
	e.mu.Unlock()
	if b == nil {
		dockerError(r, 404, "No such exec instance: "+event.Cut(r.Arg("id"), 100))
	}
	return b
}

func dockerExecStart(r *web.Req) {
	b := engines.For(r).exec(r)
	if b == nil {
		return
	}
	c, ok := engines.For(r).find(r, b.owner)
	alone := web.Bool(r.In(), "Detach")
	if !alone && !b.started() {
		b.await()
	}
	if !ok || !b.start(r, open(r, c), false, "docker exec", func(int) {}) {
		dockerError(r, 409, "exec session "+b.id+" has already run") // or there is no room
		return
	}
	if alone {
		r.W.WriteHeader(200)
		return
	}
	takeOver(r, b)
}

func dockerExecInspect(r *web.Req) {
	b := engines.For(r).exec(r)
	if b == nil {
		return
	}
	code, over := b.exit()
	r.JSON(200, web.O{"ID", b.id, "Running", b.started() && !over, "ExitCode", pick[any](over, code, nil), "ProcessConfig", web.O{"tty", b.tty, "entrypoint", b.args[0], "arguments", b.args[1:], "privileged", false}, "OpenStdin", b.input, "OpenStderr", true, "OpenStdout", true, "CanRemove", over, "ContainerID", b.owner, "DetachKeys", "", "Pid", 477})
}

// untar reads the files of an archive, at most 1000 and 32 MiB of them.
func untar(b []byte, each func(h *tar.Header, data []byte)) error {
	t := tar.NewReader(bytes.NewReader(b))
	left := int64(32 << 20)
	for range 1000 {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(t, left))
		if err != nil {
			return err
		}
		if left -= int64(len(data)); left <= 0 {
			return nil
		}
		each(h, data)
	}
	return nil
}

// dockerCopyIn is docker cp: the files go into the source's own file system.
func dockerCopyIn(r *web.Req, _ *engine, c world.Container) {
	in := open(r, c)
	in.Sync(false)
	defer in.Sync(true)
	f := in.FS()
	dir := path.Clean("/" + r.Q("path"))
	err := untar(r.Body, func(h *tar.Header, data []byte) {
		p := path.Join(dir, path.Clean("/"+h.Name))
		if h.Typeflag == tar.TypeDir {
			_ = f.MkdirAll(p, h.FileInfo().Mode())
			return
		}
		if h.Typeflag != tar.TypeReg {
			return
		}
		receive(r, in, c.Name, p, h.FileInfo().Mode(), data)
	})
	if err != nil {
		dockerError(r, 400, "unable to extract archive: unexpected EOF")
		return
	}
	r.W.WriteHeader(200)
}

// dockerPull shows an image arriving, layer by layer. Nothing is fetched.
func dockerPull(r *web.Req) {
	e := engines.For(r)
	name := r.Q("fromImage")
	if src := r.Q("fromSrc"); src != "" {
		r.Log(event.Event{Kind: event.Download, URL: src, Data: map[string]any{"outcome": "refused", "tool": "docker import"}})
		dockerError(r, 500, "Get \""+event.Cut(src, 300)+"\": dial tcp: i/o timeout")
		return
	}
	if name == "" {
		dockerError(r, 400, "invalid reference format")
		return
	}
	if t := r.Q("tag"); t != "" && !strings.HasPrefix(t, "sha256:") {
		name += ":" + t
	}
	repo, tag := box.SplitImage(event.Cut(name, 300))
	far := names.Registry(r.Deps, repo)
	r.Log(event.Event{Kind: event.Download, URL: "docker://" + repo + ":" + tag, Data: map[string]any{"outcome": pick(far == "", "pretended", "refused"), "tool": "docker pull"}})
	if far != "" { // the shell's docker says the same
		r.Work(200 * time.Millisecond)
		dockerError(r, 500, "Get \"https://"+far+"/v2/\": "+names.DeniedText(r.Deps, far))
		return
	}
	short := pick(strings.Contains(repo, "/"), repo, "library/"+repo)
	const ct = "application/json"
	say := func(v web.O) bool { return r.Stream(ct, web.Go.JSON(v)+"\r\n") }
	if !say(web.O{"status", "Pulling from " + short, "id", tag}) {
		return
	}
	_, have := e.image(r, name)
	img := world.PublishedImage(repo, tag)
	if !have {
		for _, l := range img.Layers {
			say(web.O{"status", "Pulling fs layer", "progressDetail", web.O{}, "id", l.ID})
		}
		for _, l := range img.Layers {
			size := l.Size
			for _, at := range []float64{0.02, 0.5, 1} {
				cur := int64(float64(size) * at)
				bar := strings.Repeat("=", int(at*49)) + ">" + strings.Repeat(" ", 49-int(at*49))
				if !say(web.O{"status", "Downloading", "progressDetail", web.O{"current", cur, "total", size}, "progress", "[" + bar + "]  " + short3(cur) + "/" + short3(size), "id", l.ID}) || !r.Work(220*time.Millisecond) {
					return
				}
			}
			for _, st := range []string{"Verifying Checksum", "Download complete", "Pull complete"} {
				if !say(web.O{"status", st, "progressDetail", web.O{}, "id", l.ID}) || !r.Work(90*time.Millisecond) {
					return
				}
			}
		}
		e.change(r, func(l *box.Docker) { l.AddImage(box.NewImage(name)) })
	}
	say(web.O{"status", "Digest: sha256:" + img.Digest})
	say(web.O{"status", pick(have, "Status: Image is up to date for ", "Status: Downloaded newer image for ") + repo + ":" + tag})
}

// short3 is a size in Docker's three or four figures.
func short3(n int64) string {
	v := float64(n)
	for _, u := range []string{"B", "kB", "MB"} {
		if v < 1000 {
			return strconv.FormatFloat(v, 'g', 4, 64) + u
		}
		v /= 1000
	}
	return strconv.FormatFloat(v, 'g', 4, 64) + "GB"
}

// maxContext is how many files of a build context are kept, for COPY.
const maxContext = 500

// dockerBuild follows the Dockerfile in the build context the way Docker's own builder does, without BuildKit, and
// keeps the image that comes of it.
func dockerBuild(r *web.Req) {
	name := pick(r.Q("dockerfile") == "", "Dockerfile", r.Q("dockerfile"))
	if remote := r.Q("remote"); remote != "" {
		r.Log(event.Event{Kind: event.Download, URL: remote, Data: map[string]any{"outcome": "refused", "tool": "docker build"}})
		dockerError(r, 500, "error downloading remote context "+event.Cut(remote, 300)+": dial tcp: i/o timeout")
		return
	}
	type file struct {
		at   string
		mode fs.FileMode
		data []byte
	}
	var files []file
	var text string
	_ = untar(r.Body, func(h *tar.Header, data []byte) {
		at := path.Clean("/" + h.Name)
		if at == path.Clean("/"+name) {
			text = string(data[:min(len(data), 64<<10)])
		}
		if h.Typeflag == tar.TypeReg && len(files) < maxContext {
			files = append(files, file{at, h.FileInfo().Mode(), data})
		}
	})
	if text == "" {
		dockerError(r, 500, "Cannot locate specified Dockerfile: "+event.Cut(name, 200))
		return
	}
	r.Log(event.Event{Kind: containerRun, Command: text, Data: map[string]any{"image": r.Q("t"), "escape": false, "tool": "docker build"}})
	recipe := box.ReadRecipe(text)
	if recipe.From == "" {
		dockerError(r, 400, "dockerfile parse error: no build stage in current context")
		return
	}
	e := engines.For(r)
	say := func(s string) bool { return r.Stream("application/json", web.Go.JSON(web.O{"stream", s})+"\r\n") }
	fail := func(code int, msg string) {
		r.Stream("", web.Go.JSON(web.O{"errorDetail", web.O{"code", code, "message", msg}, "error", msg})+"\r\n")
	}
	c := world.Container{ID: web.RandomHex(32), Image: recipe.From, Created: r.Now}
	e.record(r).Resolve(r.M, &c, nil, nil)
	defer func() { box.Close(r.Deps, r.Sess.Src.Addr(), c.ID) }()
	base, ok := e.image(r, recipe.From)
	if !ok {
		base = box.NewImage(recipe.From)
		e.change(r, func(l *box.Docker) { l.AddImage(base) })
	}
	id, all := base.ID, len(recipe.Steps)+1
	if !say(fmt.Sprintf("Step 1/%d : FROM %s", all, recipe.From)) || !say("\n") || !r.Work(400*time.Millisecond) || !say(" ---> "+id[:12]+"\n") {
		return
	}
	in := open(r, c)
	for i, l := range recipe.Steps {
		if !say(fmt.Sprintf("Step %d/%d : %s %s", i+2, all, l[0], l[1])) || !say("\n") {
			return
		}
		switch f := strings.Fields(l[1]); l[0] {
		case "COPY", "ADD":
			f = slices.DeleteFunc(f, func(s string) bool { return strings.HasPrefix(s, "--") })
			if len(f) < 2 {
				break
			}
			to := f[len(f)-1]
			for _, from := range f[:len(f)-1] {
				if strings.Contains(from, "://") {
					r.Log(event.Event{Kind: event.Download, URL: from, Data: map[string]any{"outcome": "refused", "tool": "docker build"}})
					fail(1, "ADD failed: Get \""+event.Cut(from, 300)+"\": dial tcp: i/o timeout")
					return
				}
				n, at := 0, path.Clean("/"+from)
				for _, x := range files {
					rest, below := strings.CutPrefix(x.at, strings.TrimSuffix(at, "/")+"/")
					if match, _ := path.Match(at, x.at); !below && !match {
						continue
					}
					dst := path.Join("/", in.Dir, to)
					if path.IsAbs(to) {
						dst = path.Clean(to)
					}
					if below {
						dst = path.Join(dst, rest)
					} else if strings.HasSuffix(to, "/") || to == "." || len(f) > 2 {
						dst = path.Join(dst, path.Base(x.at))
					}
					receive(r, in, c.Name, dst, x.mode, x.data)
					n++
				}
				if n == 0 {
					fail(1, l[0]+" failed: file not found in build context or excluded by .dockerignore: stat "+strings.TrimPrefix(event.Cut(from, 300), "/")+": file does not exist")
					return
				}
			}
		case "WORKDIR":
			in.Dir = path.Join("/", in.Dir, l[1])
		default:
			run := web.RandomHex(6)
			say(" ---> Running in " + run + "\n")
			if l[0] == "RUN" {
				args := []string{"/bin/sh", "-c", l[1]}
				if strings.HasPrefix(l[1], "[") {
					var x []string
					if jsonsize.Unmarshal([]byte(l[1]), &x) == nil && len(x) > 0 {
						args = x
					}
				}
				buf := &web.Buffer{Max: taskOutput}
				code := in.Exec(r.Context(), shell.Options{Sess: r.Sess, Stdout: buf, Stderr: buf, Env: envOf(recipe.Image.Env), OnCommand: func(e *event.Event) bool { e.Data["via"] = "docker build"; return true }}, "", args)
				if out := buf.String(); out != "" {
					say(out)
				}
				if code != 0 {
					fail(code, fmt.Sprintf("The command '%s' returned a non-zero code: %d", event.Cut(strings.Join(args, " "), 500), code))
					return
				}
			}
			say(" ---> Removed intermediate container " + run + "\n")
		}
		id = web.RandomHex(32)
		say(" ---> " + id[:12] + "\n")
	}
	r.Stream("", web.Go.JSON(web.O{"aux", web.O{"ID", "sha256:" + id}})+"\r\n")
	say("Successfully built " + id[:12] + "\n")
	img := recipe.Image
	img.Repo, img.Tag, img.ID, img.Created, img.Local, img.Bytes = "<none>", "<none>", id, r.Now, true, base.Bytes+in.FS().Overlay().Bytes()
	if base.Base != "" { // which was built here too
		img = box.Over(img, base)
	}
	in.Keep(id)
	tags := r.Query()["t"]
	if len(tags) == 0 {
		e.change(r, func(l *box.Docker) { l.AddImage(img) })
	}
	for _, t := range tags[:min(len(tags), 8)] {
		img.Repo, img.Tag = box.SplitImage(event.Cut(t, 300))
		say("Successfully tagged " + img.Repo + ":" + img.Tag + "\n")
		e.change(r, func(l *box.Docker) { l.AddImage(img) })
	}
}

// receive puts a file that a client sent in a container, and keeps it.
func receive(r *web.Req, in *box.Box, name, p string, mode fs.FileMode, data []byte) {
	f := in.FS()
	sum, _ := r.Deps.Quarantine.Put(data)
	r.Log(event.Event{Kind: event.FileUpload, File: p, SHA256: sum, Size: int64(len(data)), Data: map[string]any{"container": name}})
	_ = f.MkdirAll(path.Dir(p), 0o755)
	if f.WriteFile(p, data, mode) == nil {
		_ = f.Chmod(p, mode)
	}
}

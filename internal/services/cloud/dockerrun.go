package cloud

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// box is a pretend process in a container: the container's own, or an exec.
type box struct {
	id, owner  string // owner is the container's ID
	args       []string
	env        map[string]string
	dir        string
	tty, input bool
	binds      []string
	remove     bool
	host, conf web.O // as created, given back by inspect

	mu      sync.Mutex
	running bool
	done    chan struct{}
	code    int
	cancel  context.CancelFunc
	out     web.Buffer // framed, unless tty
	in      *io.PipeReader
	typed   *io.PipeWriter
}

const (
	boxLife   = 10 * time.Minute
	boxOutput = 128 << 10 // kept from each
	boxes     = 8         // remembered for a source, and as many execs
)

var boxSlots = make(chan struct{}, 64) // processes at once, over all sources

func newBox(id, owner string, args []string) *box {
	b := &box{id: id, owner: owner, args: args, done: make(chan struct{}), out: web.Buffer{Max: boxOutput}}
	b.in, b.typed = io.Pipe()
	return b
}

func (b *box) started() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.running }

func (b *box) exit() (code int, over bool) {
	select {
	case <-b.done:
		return b.code, true
	default:
		return 0, false
	}
}

func (e *engine) box(id string) *box { e.mu.Lock(); defer e.mu.Unlock(); return e.boxes[id] }

// keep remembers a box, forgetting the oldest.
func keep(m *map[string]*box, order *[]string, b *box) {
	if *m == nil {
		*m = map[string]*box{}
	}
	if len(*order) >= boxes {
		old := (*m)[(*order)[0]]
		if old != nil {
			old.kill()
		}
		delete(*m, (*order)[0])
		*order = (*order)[1:]
	}
	(*m)[b.id], *order = b, append(*order, b.id)
}

func (b *box) kill() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cancel != nil {
		b.cancel()
	}
	_ = b.typed.Close()
}

// frame writes one of the two output streams in Docker's multiplexed form.
type frame struct {
	b  *box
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

// start runs the box in the shared shell, after the request that started it if need be. over is called at the end.
func (b *box) start(r *web.Req, via string, over func(code int)) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running {
		return false
	}
	select {
	case boxSlots <- struct{}{}:
	default:
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), boxLife)
	b.running, b.cancel = true, cancel
	r.Sess.Go(func() {
		code := 137 // what a killed one has
		defer func() {
			cancel()
			<-boxSlots
			_ = b.in.Close()
			b.code = code
			close(b.done)
			over(code)
		}()
		defer mountBinds(r.FS(), b.binds)()
		var stdin io.Reader
		if b.input {
			stdin = b.in
		}
		if b.tty && len(b.args) == 1 && isShell(b.args[0]) {
			sh := shell.New(shell.Options{Deps: r.Deps, Sess: r.Sess, User: "root", Env: b.env, TTY: true, Cols: 80, Rows: 24, Stdin: stdin, Stdout: &b.out,
				OnCommand: func(e *event.Event) bool { e.Data["via"] = via; return true }})
			code = sh.Interactive(ctx)
			return
		}
		src := web.Join(b.args)
		if len(b.args) == 1 && isShell(b.args[0]) && !b.input {
			src = "true" // a shell with nothing to read ends at once
		}
		code = web.Run(ctx, r.Deps, r.Sess, src, web.Cmd{Via: via, Dir: b.dir, Env: b.env, Stdin: stdin, Out: frame{b, 1}, Err: frame{b, 2}})
	})
	return true
}

func isShell(s string) bool {
	s = path.Base(s)
	return s == "sh" || s == "bash" || s == "ash" || s == "dash"
}

// follow copies the box's output to w until it ends or w fails. Without wait it stops at what there is now.
func (b *box) follow(ctx context.Context, w func(string) bool, wait bool, streams string) {
	sent := 0
	for {
		_, over := b.exit()
		if s := b.out.String(); len(s) > sent {
			if !w(choose(s[sent:], b.tty, streams)) {
				return
			}
			sent = len(s)
		}
		if over || !wait {
			return
		}
		t := time.NewTimer(40 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-b.done:
			t.Stop()
		case <-t.C:
		}
	}
}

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

// steady directories keep their own content whatever is mounted over them; others, /mnt above all, step aside.
var steady = strings.Fields("bin boot dev etc home lib lib64 opt proc raid root run sbin snap sys tmp usr var")

// mountBinds makes host directories appear where a container mounts them, by links that last as long as it runs. What is
// written under /host/etc lands in /etc, where a later login finds it.
func mountBinds(f *vfs.FS, binds []string) (undo func()) {
	const aside = ".lower"
	var links, moved []string
	for _, v := range binds[:min(len(binds), 16)] {
		x := strings.Split(v, ":")
		if len(x) < 2 || !path.IsAbs(x[0]) || !path.IsAbs(x[1]) || path.Clean(x[1]) == "/" || path.Clean(x[0]) == path.Clean(x[1]) {
			continue
		}
		at := path.Clean(x[1])
		if !slices.Contains(steady, strings.Split(at, "/")[1]) && f.Rename(at, at+aside) == nil {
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

func dockerCreate(r *web.Req) {
	e := engines.For(r)
	in, err := web.Parse(r.Body)
	image := event.Cut(web.Str(in, "Image"), 300)
	host := web.At(in, "HostConfig")
	args := append(web.Strs(in, "Entrypoint"), web.Strs(in, "Cmd")...)
	why := escapes(host)
	logRun(r, strings.Join(args, " "), why, map[string]any{"image": image, "binds": bindsOf(host), "env": web.Strs(in, "Env"), "tool": "docker api"})
	switch {
	case err != nil || in == nil:
		dockerError(r, 400, pick(len(r.Body) == 0, "invalid JSON: got EOF while reading request body", "invalid JSON: invalid character in request body"))
		return
	case image == "":
		dockerError(r, 400, "no image specified")
		return
	}
	if _, ok := e.image(r, image); !ok {
		repo, tag := splitImage(image)
		dockerError(r, 404, "No such image: "+repo+":"+tag)
		return
	}
	name := strings.TrimPrefix(r.Q("name"), "/")
	if c, dup := e.find(r, name); dup && c.Name == name {
		dockerError(r, 409, fmt.Sprintf("Conflict. The container name \"/%s\" is already in use by container \"%s\". You have to remove (or rename) that container to be able to reuse that name.", name, c.ID))
		return
	}
	id := web.RandomHex(32)
	if name == "" || len(name) > 100 {
		s := r.M.Seed
		name = s.Pick("run/a/"+id, "brave", "quirky", "nostalgic", "sharp", "eager", "vibrant", "modest", "jolly") + "_" + s.Pick("run/b/"+id, "hopper", "turing", "lovelace", "curie", "noether", "ride", "shannon", "bose")
	}
	if len(args) == 0 {
		args = []string{"sh"}
	}
	b := newBox(id, id, args)
	b.env, b.dir, b.tty, b.input, b.binds, b.remove = envOf(web.Strs(in, "Env")), event.Cut(web.Str(in, "WorkingDir"), 1000), web.Bool(in, "Tty"), web.Bool(in, "OpenStdin"), bindsOf(host), web.Bool(host, "AutoRemove")
	b.host, b.conf = keepSmall(host), keepSmall(in)
	text := event.Cut(strings.Join(args, " "), 1024)
	c := world.Container{ID: id, Image: image, Command: strconv.Quote(event.Cut(text, 30)), Name: name, Args: []string{text}, Created: r.Now, Finished: r.Now, Privileged: web.Bool(host, "Privileged"), Binds: b.binds}
	e.mu.Lock()
	keep(&e.boxes, &e.order, b)
	e.mu.Unlock()
	e.change(r, func(l *ledger) {
		if l.Added = append([]world.Container{c}, l.Added...); len(l.Added) > 64 {
			l.Added = l.Added[:64]
		}
	})
	r.JSON(201, web.O{"Id", id, "Warnings", web.A{}})
}

// keepSmall is a part of a request to give back in inspect, without what makes it large.
func keepSmall(v any) web.O {
	o, _ := v.(web.O)
	out := web.O{}
	for i := 0; i+1 < len(o); i += 2 {
		if o[i] != "HostConfig" && o[i] != "NetworkingConfig" && len(web.Compact.JSON(o[i+1])) < 2048 && len(out) < 160 {
			out = append(out, o[i], o[i+1])
		}
	}
	return out
}

func dockerStart(r *web.Req, e *engine, c world.Container) {
	r.Command("start "+c.Name, map[string]any{"image": c.Image})
	b := e.box(c.ID)
	if b == nil || b.started() {
		if b == nil && !c.Finished.IsZero() {
			e.change(r, func(l *ledger) { l.Stopped[c.ID], l.Started[c.ID] = 0, r.Now.Unix() })
			r.W.WriteHeader(204)
			return
		}
		r.W.WriteHeader(304)
		return
	}
	e.change(r, func(l *ledger) { l.Stopped[c.ID], l.Started[c.ID] = 0, r.Now.Unix() })
	b.start(r, "docker container", func(int) {
		e.change(r, func(l *ledger) {
			if l.Stopped[c.ID] = time.Now().Unix(); b.remove {
				l.Added = slices.DeleteFunc(l.Added, func(x world.Container) bool { return x.ID == c.ID })
			}
		})
	})
	r.W.WriteHeader(204)
}

func dockerStop(r *web.Req, e *engine, c world.Container) {
	r.Command(pick(strings.HasSuffix(r.URL.Path, "kill"), "kill ", "stop ")+c.Name, nil)
	if !c.Finished.IsZero() {
		if strings.HasSuffix(r.URL.Path, "kill") {
			dockerError(r, 409, "cannot kill container: "+event.Cut(r.Arg("id"), 100)+": container "+c.ID+" is not running")
			return
		}
		r.W.WriteHeader(304)
		return
	}
	if b := e.box(c.ID); b != nil {
		b.kill()
	}
	e.change(r, func(l *ledger) { l.Stopped[c.ID] = r.Now.Unix() })
	r.W.WriteHeader(204)
}

func dockerRemove(r *web.Req, e *engine, c world.Container) {
	force := r.Q("force") == "1" || r.Q("force") == "true"
	r.Command("rm "+c.Name, map[string]any{"force": force})
	if c.Finished.IsZero() && !force {
		dockerError(r, 409, "cannot remove container \"/"+c.Name+"\": container is running: stop the container before removing or force remove")
		return
	}
	if b := e.box(c.ID); b != nil {
		b.kill()
	}
	e.change(r, func(l *ledger) {
		n := len(l.Added)
		if l.Added = slices.DeleteFunc(l.Added, func(x world.Container) bool { return x.ID == c.ID }); len(l.Added) == n && len(l.Removed) < 64 {
			l.Removed = append(l.Removed, c.ID)
		}
	})
	r.W.WriteHeader(204)
}

// takeOver joins the connection to a box: its output one way and, if it reads any, its input the other.
func takeOver(r *web.Req, b *box) {
	kind := pick(b.tty, "application/vnd.docker.raw-stream", "application/vnd.docker.multiplexed-stream")
	head := "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n"
	if r.Header.Get("Upgrade") != "" {
		head = "HTTP/1.1 101 UPGRADED\r\nContent-Type: " + kind + "\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
	}
	r.Idle(boxLife)
	conn, in, err := r.Hijack(head)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), boxLife) // it may never be started
	defer cancel()
	if b.input {
		defer func() { _ = b.typed.Close() }() // frees the copying below
	}
	r.Sess.Go(func() {
		if b.input {
			_, _ = io.Copy(b.typed, in)
			_ = b.typed.Close()
		} else {
			_, _ = io.Copy(io.Discard, in)
		}
		if b.tty {
			cancel()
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
	b := e.box(c.ID)
	if b == nil { // one of the machine's own, which says nothing
		b = newBox(c.ID, c.ID, nil)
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
	b := e.box(c.ID)
	if b == nil {
		b = newBox(c.ID, c.ID, nil)
		if out, _ := r.Output("docker logs --tail 50 "+c.ID, "docker logs"); out != "" {
			_, _ = frame{b, 1}.Write([]byte(out))
		}
		close(b.done)
	}
	kind := pick(b.tty, "application/vnd.docker.raw-stream", "application/vnd.docker.multiplexed-stream")
	r.Stream(kind, "")
	b.follow(r.Context(), func(s string) bool { return r.Stream(kind, s) }, on("follow") && b.started(), streams)
}

func dockerWait(r *web.Req, e *engine, c world.Container) {
	r.Idle(boxLife)
	r.Stream("application/json", "")
	b := e.box(c.ID)
	cond := r.Q("condition")
	code := 0
	if b != nil && (b.started() || cond == "next-exit" || cond == "removed") {
		limit := time.NewTimer(boxLife)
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
	b := newBox(web.RandomHex(32), c.ID, args)
	b.env, b.dir, b.tty, b.input, b.binds = envOf(web.Strs(in, "Env")), event.Cut(web.Str(in, "WorkingDir"), 1000), web.Bool(in, "Tty"), web.Bool(in, "AttachStdin"), c.Binds
	e.mu.Lock()
	keep(&e.execs, &e.turns, b)
	e.mu.Unlock()
	r.JSON(201, web.O{"Id", b.id})
}

func (e *engine) exec(r *web.Req) *box {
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
	if !b.start(r, "docker exec", func(int) {}) {
		dockerError(r, 409, "exec session "+b.id+" has already run") // or there is no room
		return
	}
	if web.Bool(r.In(), "Detach") {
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

// untar reads the files of an archive, at most 1000 and 2 MiB of them.
func untar(b []byte, each func(h *tar.Header, data []byte)) error {
	t := tar.NewReader(bytes.NewReader(b))
	left := int64(2 << 20)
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
	f := r.FS()
	defer mountBinds(f, c.Binds)()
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
		sum, _ := r.Deps.Quarantine.Put(data)
		r.Log(event.Event{Kind: event.FileUpload, File: p, SHA256: sum, Size: int64(len(data)), Data: map[string]any{"container": c.Name}})
		_ = f.MkdirAll(path.Dir(p), 0o755)
		if f.WriteFile(p, data, h.FileInfo().Mode()) == nil {
			_ = f.Chmod(p, h.FileInfo().Mode())
		}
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
	repo, tag := splitImage(event.Cut(name, 300))
	r.Log(event.Event{Kind: event.Download, URL: "docker://" + repo + ":" + tag, Data: map[string]any{"outcome": "pretended", "tool": "docker pull"}})
	s := r.M.Seed
	short := pick(strings.Contains(repo, "/"), repo, "library/"+repo)
	const ct = "application/json"
	say := func(v web.O) bool { return r.Stream(ct, web.Go.JSON(v)+"\r\n") }
	if !say(web.O{"status", "Pulling from " + short, "id", tag}) {
		return
	}
	_, have := e.image(r, name)
	total := 7_340_032 + int64(s.Int("size/"+repo, 900_000_000))
	if !have {
		n := 1 + s.Int("layers/"+repo, 5)
		if repo == "alpine" || repo == "busybox" {
			n, total = 1, 4_092_319
		}
		layer := func(i int) string { return s.Hex(fmt.Sprintf("layer/%s/%s/%d", repo, tag, i), 12) }
		for i := range n {
			say(web.O{"status", "Pulling fs layer", "progressDetail", web.O{}, "id", layer(i)})
		}
		for i := range n {
			size := total / int64(n)
			for _, at := range []float64{0.02, 0.5, 1} {
				cur := int64(float64(size) * at)
				bar := strings.Repeat("=", int(at*49)) + ">" + strings.Repeat(" ", 49-int(at*49))
				if !say(web.O{"status", "Downloading", "progressDetail", web.O{"current", cur, "total", size}, "progress", "[" + bar + "]  " + short3(cur) + "/" + short3(size), "id", layer(i)}) || !r.Sleep(220*time.Millisecond) {
					return
				}
			}
			for _, st := range []string{"Verifying Checksum", "Download complete", "Pull complete"} {
				if !say(web.O{"status", st, "progressDetail", web.O{}, "id", layer(i)}) || !r.Sleep(90*time.Millisecond) {
					return
				}
			}
		}
		e.change(r, func(l *ledger) {
			l.NoImage = slices.DeleteFunc(l.NoImage, func(x string) bool { return x == repo+":"+tag })
			if len(l.Images) < 64 {
				l.Images = append(l.Images, world.Image{Repo: repo, Tag: tag, ID: s.Hex("image/"+repo+":"+tag, 64), Created: r.Now.Add(-time.Duration(9+s.Int("age/"+repo, 60)) * 24 * time.Hour), Bytes: total})
			}
		})
	}
	say(web.O{"status", "Digest: sha256:" + s.Hex("digest/"+repo+tag, 64)})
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

// dockerBuild runs the RUN lines of the Dockerfile in the build context, and says it built an image.
func dockerBuild(r *web.Req) {
	name := pick(r.Q("dockerfile") == "", "Dockerfile", r.Q("dockerfile"))
	var file string
	if remote := r.Q("remote"); remote != "" {
		r.Log(event.Event{Kind: event.Download, URL: remote, Data: map[string]any{"outcome": "refused", "tool": "docker build"}})
		dockerError(r, 500, "error downloading remote context "+event.Cut(remote, 300)+": dial tcp: i/o timeout")
		return
	}
	_ = untar(r.Body, func(h *tar.Header, data []byte) {
		if path.Clean(h.Name) == path.Clean(name) {
			file = string(data[:min(len(data), 64<<10)])
		}
	})
	if file == "" {
		dockerError(r, 500, "Cannot locate specified Dockerfile: "+event.Cut(name, 200))
		return
	}
	r.Log(event.Event{Kind: containerRun, Command: file, Data: map[string]any{"image": r.Q("t"), "escape": false, "tool": "docker build"}})
	var steps []string
	for l := range strings.Lines(strings.ReplaceAll(file, "\\\n", " ")) {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") && len(steps) < 24 {
			steps = append(steps, l)
		}
	}
	say := func(s string) bool { return r.Stream("application/json", web.Go.JSON(web.O{"stream", s})+"\r\n") }
	for i, l := range steps {
		if !say(fmt.Sprintf("Step %d/%d : %s", i+1, len(steps), l)) || !say("\n") {
			return
		}
		if verb, cmd, _ := strings.Cut(l, " "); strings.EqualFold(verb, "RUN") {
			out, code := r.Output(cmd, "docker build")
			say(" ---> Running in " + web.RandomHex(6) + "\n")
			if out != "" {
				say(out)
			}
			if code != 0 {
				msg := fmt.Sprintf("The command '/bin/sh -c %s' returned a non-zero code: %d", event.Cut(cmd, 500), code)
				r.Stream("", web.Go.JSON(web.O{"errorDetail", web.O{"code", code, "message", msg}, "error", msg})+"\r\n")
				return
			}
		}
		say(" ---> " + web.RandomHex(6) + "\n")
	}
	id := web.RandomHex(32)
	say("Successfully built " + id[:12] + "\n")
	if t := r.Q("t"); t != "" {
		repo, tag := splitImage(event.Cut(t, 300))
		engines.For(r).change(r, func(l *ledger) {
			if len(l.Images) < 64 {
				l.Images = append(l.Images, world.Image{Repo: repo, Tag: tag, ID: id, Created: r.Now, Bytes: 91_220_481})
			}
		})
		say("Successfully tagged " + repo + ":" + tag + "\n")
	}
}

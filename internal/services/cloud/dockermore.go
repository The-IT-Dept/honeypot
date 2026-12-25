package cloud

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// about is what an event says of a container.
func about(c world.Container) web.O {
	return append(box.Sorted(c.Labels), "image", c.Image, "name", c.Name)
}

const maxSaid = 64

// tell gives an event to those who follow them.
func (e *engine) tell(r *web.Req, kind, action, id string, of web.O) {
	now := time.Now().UTC()
	v := web.O{}
	if kind == "container" {
		v = web.O{"status", action, "id", id, "from", of.Get("image")}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.said = append(e.said, v.With("Type", kind, "Action", action, "Actor", web.O{"ID", id, "Attributes", of}, "scope", "local", "time", now.Unix(), "timeNano", now.UnixNano()))
	if n := len(e.said) - maxSaid; n > 0 {
		e.said, e.first = e.said[n:], e.first+n
	}
}

// wait is web.Sleep at its own pace even in tests: it is not a pretended delay.
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// dockerEvents follows what happens. Compose finds out from it that a container ended.
func dockerEvents(r *web.Req) {
	const kind = "application/json"
	e, f := engines.For(r), filters(r)
	e.mu.Lock()
	at := e.first + len(e.said)
	since, until := moment(r.Q("since"), r.Now), moment(r.Q("until"), r.Now)
	if !since.IsZero() {
		at = e.first
	}
	e.mu.Unlock()
	r.Idle(0)
	r.Stream(kind, "")
	end := time.Now().Add(taskLife)
	if !until.IsZero() && until.Before(end) {
		end = until
	}
	past := func(v web.O) bool {
		n, _ := v.Get("timeNano").(int64)
		return n >= since.UnixNano() && n <= end.UnixNano()
	}
	for ctx := r.Watch(); ; {
		e.mu.Lock()
		news := slices.Clone(e.said[min(max(at-e.first, 0), len(e.said)):])
		at = e.first + len(e.said)
		e.mu.Unlock()
		for _, v := range news {
			of := words(web.At(v, "Actor"), "Attributes")
			if past(v) && anyOf(f["type"], func(s string) bool { return s == web.Str(v, "Type") }) && anyOf(f["event"], func(s string) bool { return s == web.Str(v, "Action") }) && labelled(of, f["label"]) &&
				anyOf(f["container"], func(s string) bool {
					return of["name"] == s || s != "" && strings.HasPrefix(web.Str(v, "Actor", "ID"), s)
				}) && !r.Stream(kind, web.Go.JSON(v)+"\n") {
				return
			}
		}
		if !time.Now().Before(end) || !wait(ctx, 200*time.Millisecond) {
			return
		}
	}
}

// moment reads a time as the API takes it: seconds since 1970 with a fraction, a date, or how long ago.
func moment(s string, now time.Time) time.Time {
	if s == "" {
		return time.Time{}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 && f < 1<<33 {
		return time.UnixMilli(int64(f * 1000))
	}
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(-d)
	}
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func dockerPrune(r *web.Req) {
	r.Command("container prune", nil)
	e, gone := engines.For(r), web.A{}
	for _, c := range e.list(r) {
		if !c.Finished.IsZero() {
			e.drop(r, c)
			gone = append(gone, c.ID)
		}
	}
	r.JSON(200, web.O{"ContainersDeleted", gone, "SpaceReclaimed", 0})
}

func dockerUpdate(r *web.Req, e *engine, c world.Container) {
	policy := event.Cut(web.Str(r.In(), "RestartPolicy", "Name"), 40)
	r.Command("update "+c.Name, map[string]any{"restart": policy})
	if policy != "" {
		e.change(r, func(d *box.Docker) { d.Keep(c.ID, policy) })
	}
	r.JSON(200, web.O{"Warnings", nil})
}

// dockerCopyOut is docker cp from a container, and docker export of all of it.
func dockerCopyOut(r *web.Req, _ *engine, c world.Container) {
	in := open(r, c)
	in.Sync(false)
	p := path.Clean("/" + r.Q("path"))
	all := strings.HasSuffix(r.URL.Path, "/export")
	r.Command(pick(all, "export "+c.Name, "cp "+c.Name+":"+event.Cut(p, 1000)+" -"), nil)
	i, err := in.FS().Stat(p)
	if err != nil {
		dockerError(r, 404, "Could not find the file "+event.Cut(p, 1000)+" in container "+event.Cut(r.Arg("id"), 200))
		return
	}
	stat := web.Go.JSON(web.O{"name", path.Base(p), "size", i.Len(), "mode", uint32(i.Mode), "mtime", i.MTime.Format(time.RFC3339Nano), "linkTarget", i.Target})
	r.W.Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString([]byte(stat)))
	if r.Method == http.MethodHead {
		r.W.WriteHeader(200)
		return
	}
	r.W.Set("Content-Type", "application/x-tar")
	r.W.WriteHeader(200)
	r.W.Flush()
	how := pick(all, "docker export", "docker cp")
	sent := func(f *vfs.File, off, n int64) { r.Sess.Sends(f, off, n, how) }
	if all {
		_ = in.Export(r.Context(), r.W, sent)
		return
	}
	_ = box.Archive(r.Context(), r.W, in.FS(), p, strings.TrimPrefix(path.Base(p), "/"), sent)
}

func dockerChanges(r *web.Req, _ *engine, c world.Container) {
	l := web.A{}
	for _, x := range open(r, c).Changes() {
		l = append(l, web.O{"Path", x.Path, "Kind", x.Kind})
	}
	r.JSON(200, l)
}

func dockerCommit(r *web.Req) {
	e := engines.For(r)
	c, ok := e.find(r, r.Q("container"))
	if !ok {
		dockerError(r, 404, "No such container: "+event.Cut(r.Q("container"), 200))
		return
	}
	i := e.record(r).Commit(r.M, c, web.RandomHex(32), r.Now)
	open(r, c).Keep(i.ID)
	i.Repo, i.Tag = box.SplitImage(event.Cut(r.Q("repo"), 300) + ":" + event.Cut(pick(r.Q("tag") == "", "latest", r.Q("tag")), 100))
	r.Command("commit "+c.Name+" "+i.Repo+":"+i.Tag, map[string]any{"comment": r.Q("comment"), "author": r.Q("author")})
	if r.Q("repo") == "" {
		i.Repo, i.Tag = "<none>", "<none>"
	}
	e.change(r, func(d *box.Docker) { d.AddImage(i) })
	r.JSON(201, web.O{"Id", "sha256:" + i.ID})
}

// dockerStats is what docker stats draws from.
func dockerStats(r *web.Req, e *engine, c world.Container) {
	at := func(now time.Time) web.O {
		if !c.Finished.IsZero() {
			return web.O{"read", "0001-01-01T00:00:00Z", "preread", "0001-01-01T00:00:00Z", "pids_stats", web.O{}, "blkio_stats", web.O{}, "num_procs", 0, "storage_stats", web.O{}, "cpu_stats", web.O{}, "precpu_stats", web.O{}, "memory_stats", web.O{}, "name", "/" + c.Name, "id", c.ID}
		}
		u := box.Usage(r.M, box.JobOf(r.Deps, r.Sess.Src.Addr(), now), c, sys(r).Procs.List(), now)
		cpu := func(t time.Time) web.O {
			begun := pick(c.Started.IsZero(), c.Created, c.Started)
			ran := float64(max(0, t.Sub(begun)))
			return web.O{"cpu_usage", web.O{"total_usage", int64(ran * u.Cores), "usage_in_kernelmode", int64(ran * u.Cores * 0.21), "usage_in_usermode", int64(ran * u.Cores * 0.79)},
				"system_cpu_usage", int64(t.Sub(r.M.Boot)) * int64(r.M.CPUs), "online_cpus", r.M.CPUs, "throttling_data", web.O{"periods", 0, "throttled_periods", 0, "throttled_time", 0}}
		}
		total := telemetry.MemoryAt(r.M, now).Total << 10
		return web.O{"read", now.Format(time.RFC3339Nano), "preread", now.Add(-time.Second).Format(time.RFC3339Nano), "pids_stats", web.O{"current", max(u.PIDs, 1), "limit", 154417}, "blkio_stats", web.O{"io_service_bytes_recursive", web.A{web.O{"major", 259, "minor", 0, "op", "read", "value", u.IO}, web.O{"major", 259, "minor", 0, "op", "write", "value", u.Wrote}}}, "num_procs", 0, "storage_stats", web.O{},
			"cpu_stats", cpu(now), "precpu_stats", cpu(now.Add(-time.Second)), "memory_stats", web.O{"usage", u.Mem + u.Mem/40, "stats", web.O{"anon", u.Mem * 7 / 9, "file", u.Mem / 9, "inactive_file", u.Mem / 40}, "limit", total}, "name", "/" + c.Name, "id", c.ID,
			"networks", web.O{"eth0", web.O{"rx_bytes", u.In, "rx_packets", u.In / 410, "rx_errors", 0, "rx_dropped", 0, "tx_bytes", u.Out, "tx_packets", u.Out / 890, "tx_errors", 0, "tx_dropped", 0}}}
	}
	if s := r.Q("stream"); s == "0" || strings.EqualFold(s, "false") {
		r.JSON(200, at(r.Now))
		return
	}
	r.Idle(0)
	for now := r.Now; r.Stream("application/json", web.Go.JSON(at(now))+"\n") && now.Sub(r.Now) < taskLife && wait(r.Context(), time.Second); now = time.Now().UTC() {
		x, ok := e.find(r, c.ID)
		if !ok {
			return
		}
		c = x
	}
}

func dockerUsage(r *web.Req) {
	e, sum := engines.For(r), int64(0)
	images, all, vols := web.A{}, web.A{}, web.A{}
	list := e.list(r)
	for _, i := range e.images(r) {
		n := 0
		for _, c := range list {
			if c.Image == i.Repo+":"+i.Tag {
				n++
			}
		}
		sum += i.Bytes
		images = append(images, imageJSON(i).Set("Containers", n).Set("SharedSize", 0))
	}
	for _, c := range list {
		own := int64(r.M.Seed.Int("rw/"+c.ID, 90_000))
		all = append(all, e.row(r, c).With("SizeRw", own, "SizeRootFs", own+77_000_000))
	}
	for _, v := range box.OpenDocker(r.FS().Overlay()).Volumes {
		vols = append(vols, v.Inspect().With("UsageData", web.O{"RefCount", 0, "Size", 0}))
	}
	r.JSON(200, web.O{"LayersSize", sum, "Images", images, "Containers", all, "Volumes", vols, "BuildCache", web.A{}})
}

// dockerSearch cannot reach Docker Hub, as the command in the shell cannot.
func dockerSearch(r *web.Req) {
	r.Command("search "+event.Cut(r.Q("term"), 300), nil)
	if r.Work(3 * time.Second) {
		dockerError(r, 500, `Get "https://index.docker.io/v1/search?q=`+strings.ReplaceAll(event.Cut(r.Q("term"), 200), " ", "+")+`&n=25": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)`)
	}
}

// dockerSave is docker save: the images' descriptions, without the layers.
func dockerSave(r *web.Req) {
	names := r.Query()["names"]
	if n := r.Arg("name"); n != "" { // /images/NAME/get
		names = []string{strings.TrimSuffix(n, "/get")}
	}
	names = names[:min(len(names), 32)]
	r.Command("save "+event.Cut(strings.Join(names, " "), 1000), nil)
	b, missing := engines.For(r).record(r).Save(r.M, names)
	if missing != "" {
		dockerError(r, 404, "No such image: "+event.Cut(missing, 300))
		return
	}
	r.W.Send(200, "application/x-tar", string(b))
}

// dockerLoad takes an image that somebody brings. It is kept, and listed under the names it says it has.
func dockerLoad(r *web.Req) {
	sum, _ := r.Deps.Quarantine.Put(r.Body)
	r.Log(event.Event{Kind: event.FileUpload, File: "image.tar", SHA256: sum, Size: int64(len(r.Body)), Data: map[string]any{"tool": "docker load"}})
	var names []string
	bad := untar(r.Body, func(h *tar.Header, data []byte) {
		if path.Clean(h.Name) == "manifest.json" {
			v, _ := web.Parse(data)
			for _, m := range web.List(v) {
				names = append(names, web.Strs(m, "RepoTags")...)
			}
		}
	})
	if bad != nil || len(r.Body) == 0 {
		dockerError(r, 500, "archive/tar: invalid tar header")
		return
	}
	e := engines.For(r)
	for _, n := range names[:min(len(names), 16)] {
		n = event.Cut(n, 300)
		if _, ok := e.image(r, n); !ok {
			i := box.NewImage(n)
			i.Local, i.Bytes = true, int64(len(r.Body))
			e.change(r, func(d *box.Docker) { d.AddImage(i) })
		}
		r.Stream("application/json", web.Go.JSON(web.O{"stream", "Loaded image: " + n + "\n"})+"\r\n")
	}
	if len(names) == 0 {
		r.Stream("application/json", web.Go.JSON(web.O{"stream", "Loaded image ID: sha256:" + sum + "\n"})+"\r\n")
	}
}

package ai

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/raylet"
)

func init() { web.Register("ray", ray) } // 8265

//go:embed pages/ray-nodes.json
var rayNodePage string

//go:embed pages/ray-status.json
var rayStatusPage string

// rayBuild is what differs between releases of Ray: the aiohttp that pip gave it at the time, how the front page may be
// kept, and the lines of its source that its answers show, since they are tracebacks.
type rayBuild struct {
	aiohttp, index                                             string
	common, starting                                           int // in common.py and job_manager.py
	submit, submitIn, remove, removeIn, raise, exists, running int
	using, connecting, connected                               int // in worker.py
}

var rayBuilds = map[string]rayBuild{
	"2.44.1": {"3.11.16", "no-cache", 395, 531, 388, 89, 470, 113, 77, 505, 600, 1520, 1660, 1843},
	"2.49.2": {"3.12.15", "no-store", 395, 531, 493, 143, 569, 167, 131, 505, 603, 1630, 1771, 1942},
	"2.51.1": {"3.13.2", "no-store", 433, 568, 386, 135, 462, 159, 123, 542, 641, 1691, 1832, 2003},
}

func rayOf(m *identity.Machine) rayBuild { return rayBuilds[m.Story.Release("ray").Version] }

// rayFrame is a frame of a traceback in the module of the jobs.
func rayFrame(file string, line int, in, code string, mark ...int) string {
	s := fmt.Sprintf("  File \"/usr/local/lib/python3.12/dist-packages/ray/dashboard/modules/job/%s.py\", line %d, in %s\n    %s\n", file, line, in, code)
	if len(mark) == 2 {
		s += strings.Repeat(" ", 4+mark[0]) + strings.Repeat("^", mark[1]) + "\n"
	}
	return s
}

// rayFault is the 500 that the head gives when the agent refused what it passed on.
func rayFault(r *web.Req, code int, call string, line, inner int, does, answer string) {
	b := rayOf(r.M)
	r.Text(500, "Traceback (most recent call last):\n"+rayFrame("job_head", line, call, "resp = await job_agent_client."+does, 7, 6+len("job_agent_client."+does))+rayFrame("job_head", inner, call+"_internal", "await self._raise_error(resp)")+
		rayFrame("job_head", b.raise, "_raise_error", `raise RuntimeError(f"Request failed with status code {status}: {error_text}.")`)+"RuntimeError: Request failed with status code "+itoa(code)+": Traceback (most recent call last):\n"+answer+".")
}

// rayJob is a job a source submitted. Its log ends up in the pretend file system, where the shell can read it too.
type rayJob struct {
	id, entry    string
	number       int
	asks         map[string]float64 // of the cluster, before it begins
	waits        bool
	start        time.Time
	end          time.Time // zero while it runs
	code         int
	stopped      bool
	runtime, tag any
	out          *web.Buffer // while it runs
	cancel       context.CancelFunc
}

type rayJobs struct {
	mu   sync.Mutex
	n    int
	l    []*rayJob
	runs int // of them, those that have begun

	begun bool // whether the one from before is among them
}

// begins says whether another job may run beside those of its source, and of all others.
func (s *rayJobs) begins() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runs >= rayRuns {
		return false
	}
	select {
	case raySlots <- struct{}{}:
		s.runs++
		return true
	default:
		return false
	}
}

func (s *rayJobs) ends() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs--
	<-raySlots
}

var (
	raySources web.PerSource[rayJobs]
	raySlots   = make(chan struct{}, 256) // jobs running at once, over all sources
)

// raysOf are the jobs that a source sees: its own, and one that somebody here gave the cluster before it came.
func raysOf(r *web.Req) *rayJobs {
	s := raySources.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if x, ok := world.OldJob(r.M); ok && !s.begun {
		s.n++
		s.l = append(s.l, &rayJob{id: x.ID, entry: x.Entry, number: s.n + 1, start: x.Start, end: x.End, runtime: web.O{"working_dir", x.Package}, tag: web.O{}, cancel: func() {}})
	}
	s.begun = true
	return s
}

const (
	rayLog  = "/tmp/ray/session_latest/logs/"
	rayLife = 10 * time.Minute // after this a job is left as if it were still running
	rayRuns = 12               // jobs of one source that run at once, so that others find room
	rayKept = 512 << 10        // bytes of the commands of one source's jobs
)

// rayShared is what the source's programs have of the cluster, with the jobs among them.
func rayShared(r *web.Req) *raylet.Cluster {
	by, src := r.Deps.Budget, r.Sess.Src.Addr()
	open := func() (context.Context, *budget.Hold) {
		ctx, h := by.Open(context.Background(), src)
		h.Guest()
		return ctx, h
	}
	return raylet.Of(r.Deps.Homes, shell.HomeKey(src), open, world.RayOf(r.M).Total())
}

// rayPage fills in one of the recorded answers of a cluster with a single node.
func rayPage(r *web.Req, page string) {
	m, now, y := r.M, r.Now, world.RayOf(r.M)
	at, shared := y.Started, rayShared(r)
	total, _ := ramBytes(r)
	j := box.JobOf(r.Deps, r.Sess.Src.Addr(), now)
	c, l := j.CPU(m, now), j.Load(m, now)
	free := total - telemetry.MemoryAt(m, now).Used()<<10
	ram, all, left := y.Memory, shared.Total(), shared.Free()
	used := func(k string) string { return web.Python.JSON(all[k] - left[k]) }
	round := func(x float64, n int) string { return strconv.FormatFloat(x, 'f', n, 64) }
	gib := func(n int64) string { return round(float64(n)/(1<<30), 2) }
	var gpus web.A
	for _, g := range j.Cards(m, now) {
		on := web.A{}
		for _, u := range g.Users {
			on = append(on, web.O{"pid", u.PID, "gpuMemoryUsage", u.MiB})
		}
		gpus = append(gpus, web.O{"index", g.Index, "uuid", g.UUID, "name", m.GPUName, "utilizationGpu", g.UtilPct, "memoryUsed", g.MemUsedMiB, "memoryTotal", m.GPUMemMiB, "processesPids", on})
	}
	short := func(name string, lo, hi float64) string { // what a call took: it is measured anew every time
		return strconv.FormatFloat(lo+(hi-lo)*float64(now.UnixNano()/1000%9973+int64(m.Seed.Int(name, 997)))/10970, 'g', 16, 64)
	}
	root := world.Mounts(m)
	root = root[slices.IndexFunc(root, func(x world.Mount) bool { return x.Target == "/" }):]
	disk := web.O{"total", root[0].Size << 10, "used", root[0].Used << 10, "free", root[0].Avail << 10, "percent", web.Raw(round(100*float64(root[0].Used)/float64(root[0].Used+root[0].Avail), 1))}
	counter := func(name string, rate float64) int64 { return telemetry.Counter(m, "ray/"+name, rate, now) }
	speed := func(name string, rate float64) web.Raw { return web.Raw(short("ray/speed/"+name, rate/3, rate)) }
	node := y.Node
	spill, _ := json.Marshal(fmt.Sprintf(`{"type": "filesystem", "params": {"directory_path": "/tmp/ray/%s"}}`, y.Session))
	page = strings.Replace(page, "{config}", base64.StdEncoding.EncodeToString(fmt.Appendf(nil, `{"object_spilling_config": %s, "is_external_storage_type_fs": true}`, spill)), 1)
	r.Raw(200, strings.NewReplacer(append(append(rayProcess(m, now, "agent", 1.3, 126e6, 3478e6), rayProcess(m, now, "gcs", 1.7, 112e6, 760e6)...), "{session}", y.Session, "{node}", node, "{Node}", pythonTitle(node), "{cluster}", y.Cluster, "{ip}", m.PrivateIP.String(), "{host}", m.Hostname, "{commit}", y.Commit,
		"{port1}", itoa(y.NodePort), "{port2}", itoa(y.ObjectPort), "{port3}", itoa(y.MetricsPort), "{port4}", itoa(y.AgentPort), "{port5}", itoa(y.EnvPort), "{store}", fmt.Sprint(y.Store), "{ram}", fmt.Sprint(ram), "{ramGiB}", gib(ram), "{storeGiB}", gib(y.Store),
		"{now}", round(float64(now.UnixMicro())/1e6, 6), "{cpu}", round(100-c.Idle, 1), "{cpus}", itoa(m.CPUs), "{cores}", itoa(m.CPUs/2), "{mem}", fmt.Sprintf("%d, %d, %s, %d", total, free, round(100*float64(total-free)/float64(total), 1), total-free), "{shm}", fmt.Sprint(int64(178<<20+m.Seed.Int("ray/shm", 900<<20))),
		"{gpus}", itoa(len(m.GPUs)), "{type}", y.Accelerator, "{used}", used("CPU"), "{gpuused}", used("GPU"), "{startms}", fmt.Sprint(at.UnixMilli()+int64(400+m.Seed.Int("ray/up", 900))), "{start}", round(float64(at.UnixMilli())/1000, 2), "{agent}", itoa(y.PID+190+m.Seed.Int("ray/agent", 400)), "{gcs}", itoa(y.PID+4), "{monitor}", itoa(y.PID+66),
		"{boot}", fmt.Sprint(m.Boot.Unix()), "{load}", web.Python.JSON(web.A{web.A{l[0], l[1], l[2]}, web.A{web.Raw(round(l[0]/float64(m.CPUs), 2)), web.Raw(round(l[1]/float64(m.CPUs), 2)), web.Raw(round(l[2]/float64(m.CPUs), 2))}}),
		"{disk}", web.Python.JSON(web.O{"/", disk, "/tmp", disk}), "{io}", web.Python.JSON(web.A{counter("read", 9e6), counter("written", 4e6), counter("reads", 210), counter("writes", 160)}), "{iospeed}", web.Python.JSON(web.A{speed("read", 2e7), speed("written", 9e6), speed("reads", 400), speed("writes", 300)}),
		"{gpulist}", web.Python.JSON(gpus), "{net}", web.Python.JSON(web.A{counter("sent", 3e6), counter("received", 7e6)}), "{netspeed}", web.Python.JSON(web.A{speed("sent", 6e6), speed("received", 2e7)}),
		"{late}", short("ray/late", 9e-4, 4e-3), "{idle}", fmt.Sprint(int64(now.Sub(at).Seconds())), "{gcstime}", short("ray/gcs", 7e-4, 2e-3), "{autotime}", short("ray/auto", 1e-3, 3e-3), "{nodestime}", short("ray/nodes", 4e-6, 9e-6))...).Replace(page))
}

// rayProcess is what psutil says of one of the cluster's own processes: how many percent of a processor it takes, and
// what it held after its start, to which it adds a little every day.
func rayProcess(m *identity.Machine, now time.Time, name string, percent, held, mapped float64) []string {
	s := m.Story
	busy := s.Grown("ray/busy/"+name, now.Sub(world.RayOf(m).Started).Seconds()) * percent / 100
	share := 0.68 + s.Gauge("ray/share/"+name, 0, 0.1, m.Boot)
	pages := func(n float64) string { return strconv.FormatInt(int64(n)&^4095, 10) }
	held *= 0.96 + s.Gauge("ray/held/"+name, 0, 0.08, m.Boot) + 0.004*now.Sub(m.Boot).Hours()/24 + s.Gauge("ray/now/"+name, 0, 0.006, now)
	secs := func(x float64) string { return strconv.FormatFloat(math.Floor(100*x)/100, 'f', -1, 64) }
	return []string{"{" + name + "cpu}", web.Python.JSON(math.Round(10*s.Gauge("ray/cpu/"+name, 0.6*percent, 1.5*percent, now)) / 10), "{" + name + "user}", secs(busy * share), "{" + name + "sys}", secs(busy * (1 - share)),
		"{" + name + "rss}", pages(held), "{" + name + "uss}", pages(held * map[string]float64{"agent": 0.571, "gcs": 0.963}[name]), "{" + name + "vms}", pages(mapped * (1 + s.Gauge("ray/mapped/"+name, 0, 0.03, m.Boot))), "{" + name + "fds}", strconv.Itoa(58 + m.Seed.Int("ray/fds/"+name, 14))}
}

// pythonTitle is str.title(), which Ray puts node names through: a letter after anything but a letter is a capital.
func pythonTitle(s string) string {
	b := []byte(strings.ToLower(s))
	for i, c := range b {
		if c >= 'a' && c <= 'z' && (i == 0 || b[i-1] < 'a' && (b[i-1] < 'A' || b[i-1] > 'Z')) {
			b[i] -= 32
		}
	}
	return string(b)
}

// rayStateList is how the state API gives a list.
func rayStateList(n int, l any) web.O {
	return web.O{"result", true, "msg", "", "data", web.O{"result", web.O{"total", n, "num_after_truncation", n, "num_filtered", n, "result", l, "partial_failure_warning", "", "warnings", nil}}}
}

// raySummary counts the states of l by what each has as name, with what it has as kind beside it.
func raySummary(l []web.O, name, kind string, more web.O) web.O {
	type group struct {
		name, kind any
		states     web.O
	}
	var by []*group
	of := map[any]*group{}
	for _, x := range l {
		g := of[x.Get(name)]
		if g == nil {
			g = &group{name: x.Get(name), kind: x.Get(kind)}
			of[g.name], by = g, append(by, g)
		}
		state, _ := x.Get("state").(string)
		n, _ := g.states.Get(state).(int)
		g.states = g.states.Set(state, n+1)
	}
	all := web.O{}
	for _, g := range by {
		about := web.O{name, g.name}
		if kind != "" {
			about = append(about, kind, g.kind)
		}
		all = append(all, g.name, append(about, "state_counts", g.states))
	}
	return rayStateList(len(l), web.O{"node_id_to_summary", web.O{"cluster", append(web.O{"summary", all}, more...)}})
}

func ray(d svc.Deps) *web.App {
	version, build := d.Machine.Story.Release("ray").Version, rayOf(d.Machine)
	style := web.Aiohttp.With("Server", "Python/3.12 aiohttp/"+build.aiohttp)
	style.FileHead = func(r *web.Req, name string, size int64) {
		if strings.HasPrefix(name, "static/") {
			r.W.Set("Cache-Control", "max-age=31536000")
		}
		rayFile(r, name, size)
	}
	job := func(h func(*web.Req, *rayJobs, *rayJob)) web.Handler {
		return func(r *web.Req) {
			s := raysOf(r)
			s.mu.Lock()
			i := slices.IndexFunc(s.l, func(j *rayJob) bool { return j.id == r.Arg("id") })
			var j *rayJob
			if i >= 0 {
				j = s.l[i]
			}
			s.mu.Unlock()
			if j == nil {
				r.W.Send(404, "text/plain; charset=utf-8", "Job "+event.Cut(r.Arg("id"), 200)+" does not exist")
				return
			}
			h(r, s, j)
		}
	}
	list := func(r *web.Req) {
		s := raysOf(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		l, drivers := web.A{}, rayShared(r).Drivers()
		for _, j := range s.l {
			l = append(l, j.details(r, drivers))
		}
		for _, d := range drivers {
			if d.Submission == "" {
				l = append(l, rayDriver(r, d))
			}
		}
		r.JSON(200, l)
	}
	ok := func(msg string, data web.O) web.O {
		return web.O{"result", true, "msg", msg, "data", data}
	}
	files := web.Bundle("ray", version)
	list0 := func(path string) web.Route { // a list of the state API with nothing in it
		return web.On("GET", "/api/v0/"+path, func(r *web.Req) { r.JSON(200, rayStateList(0, web.A{})) })
	}
	about := func(r *web.Req) {
		y := world.RayOf(r.M)
		r.JSON(200, web.O{"version", "4", "ray_version", y.Version, "ray_commit", y.Commit, "session_name", y.Session})
	}
	return &web.App{Front: "ray/" + version, Style: style, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/packages/"),
		Before: func(r *web.Req) bool {
			if _, ok := r.Header["User-Agent"]; !ok { // which its middleware looks for without asking whether it is there
				r.Text(500, "500 Internal Server Error\n\nServer got itself in trouble")
				return false
			}
			return true
		},
		Missing: func(r *web.Req) {
			switch p := strings.TrimSuffix(r.URL.Path, "/"); {
			case p == "/static" || p == "/static/js" || p == "/static/css" || p == "/static/media": // the directories
				r.Text(403, "403: Forbidden")
				return
			case strings.HasPrefix(p, "/static/"):
				r.W.Set("Cache-Control", "max-age=31536000")
				r.W.Set("Content-Type", "application/octet-stream")
				r.W.WriteHeader(404)
				r.W.Flush() // in chunks, of which the last is the only one
				return
			}
			r.Text(404, "404: Not Found")
		},
		WrongMethod: func(r *web.Req) {
			r.W.Set("Allow", aiohttpAllow(r))
			r.Text(405, "405: Method Not Allowed")
		},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) {
				page := `<!doctype html><html lang="en"><head><meta charset="utf-8"/><link rel="shortcut icon" href="./favicon.ico"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>Ray Dashboard</title>` + web.Tags(files, `<script defer="defer" src="./static/js/%"></script>`, `<link href="./static/css/%" rel="stylesheet">`) + `</head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>`
				r.W.Set("Cache-Control", build.index)
				rayFile(r, "index.html", int64(len(page)))
				r.W.Set("Accept-Ranges", "bytes")
				r.W.Send(200, "text/html", page)
			}),
			web.On("GET", "/api/version", about), web.On("GET", "/api/ray/version", about),
			web.On("GET", "/timezone", func(r *web.Req) { r.JSON(200, web.O{"offset", "+00:00", "value", "Europe/London"}) }), // the first that it knows of that offset
			web.On("GET", "/api/cluster_status", func(r *web.Req) { rayPage(r, rayStatusPage) }),
			web.On("GET", "/nodes", func(r *web.Req) {
				switch r.Query().Get("view") {
				case "summary":
					rayPage(r, rayNodePage)
				case "hostNameList", "hostnamelist":
					r.JSON(200, ok("Node hostname list fetched.", web.O{"hostNameList", web.A{r.M.Hostname}}))
				default:
					r.JSON(500, web.O{"result", false, "msg", "Unknown view " + event.Cut(r.Query().Get("view"), 200), "data", web.O{}})
				}
			}),
			web.On("GET", "/api/v0/nodes", func(r *web.Req) {
				y, ip, total := world.RayOf(r.M), r.M.PrivateIP.String(), web.O{}
				for _, k := range raylet.Names(y.Total()) {
					total = append(total, k, y.Total()[k])
				}
				r.JSON(200, rayStateList(1, web.A{web.O{"state_message", nil, "resources_total", total, "is_head_node", true, "node_ip", ip, "node_name", ip, "state", "ALIVE", "labels", web.O{"ray.io/node-id", y.Node}, "node_id", y.Node}}))
			}),
			web.On("GET", "/api/v0/jobs", func(r *web.Req) {
				s := raysOf(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				l := web.A{}
				drivers := rayShared(r).Drivers()
				for _, j := range s.l {
					x := j.details(r, drivers)
					get := func(k string) any { return web.At(x, k) }
					l = append(l, web.O{"message", get("message"), "driver_info", get("driver_info"), "job_id", get("job_id"), "type", "SUBMISSION", "error_type", get("error_type"), "submission_id", j.id, "entrypoint", j.entry, "status", get("status")})
				}
				for _, d := range drivers { // those that somebody started in a shell
					if d.Submission == "" {
						l = append(l, rayDriver(r, d))
					}
				}
				r.JSON(200, rayStateList(len(l), l))
			}),
			web.On("GET", "/api/v0/tasks", func(r *web.Req) {
				l := web.A{}
				for _, x := range rayShared(r).Noted("task") {
					l = append(l, rayTask(x))
				}
				r.JSON(200, rayStateList(len(l), l))
			}),
			web.On("GET", "/api/v0/tasks/summarize", func(r *web.Req) {
				l := []web.O{}
				for _, x := range rayShared(r).Noted("task") {
					l = append(l, rayTask(x))
				}
				kinds := map[any]int{}
				for _, x := range l {
					kinds[x.Get("type")]++
				}
				r.JSON(200, raySummary(l, "func_or_class_name", "type", web.O{"total_tasks", kinds["NORMAL_TASK"], "total_actor_tasks", kinds["ACTOR_TASK"], "total_actor_scheduled", kinds["ACTOR_CREATION_TASK"], "summary_by", "func_name"}))
			}),
			web.On("GET", "/api/v0/actors/summarize", func(r *web.Req) {
				l := []web.O{}
				for _, a := range rayActors(r) {
					l = append(l, web.O{"class_name", a.Class, "state", a.State})
				}
				r.JSON(200, raySummary(l, "class_name", "", web.O{"total_actors", len(l), "summary_by", "class"}))
			}),
			web.On("GET", "/api/v0/objects/summarize", func(r *web.Req) {
				r.JSON(200, raySummary(nil, "", "", web.O{"total_objects", 0, "total_size_mb", 0.0, "callsite_enabled", false, "summary_by", "callsite"}))
			}),
			web.On("GET", "/api/v0/workers", func(r *web.Req) {
				l := web.A{}
				node, ip, seen := world.RayOf(r.M).Node, r.M.PrivateIP.String(), map[string]bool{}
				add := func(id, kind string, pid int, alive bool) {
					if how := any(nil); id != "" && !seen[id] {
						if seen[id] = true; !alive {
							how = "INTENDED_USER_EXIT"
						}
						l = append(l, web.O{"worker_id", id, "is_alive", alive, "worker_type", kind, "exit_type", how, "node_id", node, "ip", ip, "pid", pid})
					}
				}
				for _, a := range rayActors(r) {
					add(a.Work, "WORKER", a.PID, a.State == "ALIVE")
				}
				for _, d := range rayShared(r).Drivers() {
					add(rayJobID(d.Job)+strings.Repeat("f", 48), "DRIVER", d.PID, d.End.IsZero())
				}
				r.JSON(200, rayStateList(len(l), l))
			}),
			web.On("GET", "/api/v0/actors", func(r *web.Req) {
				l := web.A{}
				for _, a := range rayActors(r) {
					l = append(l, web.O{"actor_id", a.ID, "class_name", a.Class, "job_id", a.Job, "name", a.Name, "node_id", a.node(r), "pid", a.PID, "ray_namespace", a.Space, "state", a.State})
				}
				r.JSON(200, rayStateList(len(l), l))
			}),
			list0("objects"), list0("placement_groups"), list0("runtime_envs"), list0("cluster_events"),
			web.On("GET", "/api/v0/cluster_metadata", func(r *web.Req) {
				r.JSON(200, web.O{"result", true, "msg", "", "data", web.O{"rayVersion", version, "pythonVersion", "3.12.3", "rayInitCluster", false, "gitCommit", r.M.Story.Release("ray").Commit, "os", "linux", "sessionStartTimestampMs", world.RayOf(r.M).Started.UnixMilli(), "libcVersion", "glibc:2.39"}})
			}),
			web.On("GET", "/api/component_activities", func(r *web.Req) {
				state, why, n := "INACTIVE", any(nil), 0
				var last any
				for _, d := range rayShared(r).Drivers() {
					if d.End.IsZero() {
						n++
					} else {
						last = float64(d.End.UnixMicro()) / 1e6
					}
				}
				if n > 0 {
					state, why = "ACTIVE", "Number of active drivers: "+itoa(n)
				}
				r.JSON(200, web.O{"driver", web.O{"is_active", state, "reason", why, "timestamp", float64(r.Now.UnixMicro()) / 1e6, "last_activity_at", last}})
			}),
			web.On("GET", "/events", func(r *web.Req) { r.JSON(200, ok("All events fetched.", web.O{"events", web.O{}})) }),
			web.On("GET", "/usage_stats_enabled", func(r *web.Req) {
				r.JSON(200, ok("Fetched usage stats enabled", web.O{"usageStatsEnabled", true, "usageStatsPromptEnabled", true}))
			}),
			web.On("GET", "/cluster_id", func(r *web.Req) {
				r.JSON(200, ok("Fetched cluster id", web.O{"clusterId", world.RayOf(r.M).Cluster}))
			}),
			web.On("GET", "/api/gcs_healthz", func(r *web.Req) { r.W.Send(200, "application/text; charset=utf-8", "success") }),
			web.On("GET", "/api/prometheus_health", rayFinds(9090, "prometheus")), web.On("GET", "/api/grafana_health", rayFinds(3000, "grafana")),
			web.On("GET", "/api/jobs/", list), web.On("GET", "/api/jobs", list), web.On("POST", "/api/jobs/", raySubmit), web.On("POST", "/api/jobs", raySubmit),
			web.On("GET", "/api/jobs/{id}", job(func(r *web.Req, s *rayJobs, j *rayJob) {
				s.mu.Lock()
				defer s.mu.Unlock()
				r.JSON(200, j.details(r, rayShared(r).Drivers()))
			})),
			web.On("GET", "/api/jobs/{id}/logs", job(func(r *web.Req, s *rayJobs, j *rayJob) { r.JSON(200, web.O{"logs", j.log(r, s)}) })),
			web.On("GET", "/api/jobs/{id}/logs/tail", job(rayTail)),
			web.On("POST", "/api/jobs/{id}/stop", job(func(r *web.Req, s *rayJobs, j *rayJob) {
				r.Command("ray job stop "+j.id, nil)
				s.mu.Lock()
				defer s.mu.Unlock()
				going := j.end.IsZero()
				if going {
					j.stopped, j.end = true, r.Now
					j.cancel()
				}
				r.JSON(200, web.O{"stopped", going})
			})),
			web.On("DELETE", "/api/jobs/{id}", job(func(r *web.Req, s *rayJobs, j *rayJob) {
				r.Command("ray job delete "+j.id, nil)
				s.mu.Lock()
				defer s.mu.Unlock()
				if j.end.IsZero() {
					rayFault(r, 500, "delete_job", build.remove, build.removeIn, "delete_job_internal(job.submission_id)", rayFrame("job_agent", 130, "delete_job", "deleted = await self.get_job_manager().delete_job(job.submission_id)", 10, 57)+
						rayFrame("job_manager", build.running, "delete_job", "raise RuntimeError(")+"RuntimeError: Attempted to delete job '"+j.id+"', but it is in a non-terminal state "+web.Str(j.details(r, nil), "status")+".\n")
					return
				}
				s.l = slices.DeleteFunc(s.l, func(x *rayJob) bool { return x == j })
				r.JSON(200, web.O{"deleted", true})
			})),
			web.On("GET", "/api/packages/{proto}/{name}", func(r *web.Req) {
				if r.Arg("proto") == "gcs" && (rayThere(r, rayPackage(r.Arg("name"))) || rayThere(r, strings.TrimSuffix(rayPackage(r.Arg("name")), ".zip"))) {
					r.W.WriteHeader(200)
					return
				}
				r.Text(404, "Package "+event.Cut(r.Arg("proto")+"://"+r.Arg("name"), 200)+" does not exist")
			}),
			web.On("PUT", "/api/packages/{proto}/{name}", func(r *web.Req) {
				sum, _ := r.Deps.Quarantine.Put(r.Body)
				r.Log(event.Event{Kind: event.FileUpload, File: r.Arg("name"), SHA256: sum, Size: int64(len(r.Body))})
				rayUnpack(r.FS(), rayPackage(r.Arg("name")), r.Body)
				r.W.WriteHeader(200)
			}),
			web.On("GET", "/logical/actors", func(r *web.Req) {
				l := web.O{}
				for _, a := range rayActors(r) {
					l = append(l, a.ID, a.about(r))
				}
				r.JSON(200, ok("All actors fetched.", web.O{"actors", l}))
			}),
			web.On("GET", "/api/serve/applications/", func(r *web.Req) {
				r.Text(501, "Serve dependencies are not installed. Please run `pip install \"ray[serve]\"`.")
			}),
		}}
}

// pythonType is what Python calls the type of a value from JSON.
func pythonType(v any) string {
	switch v.(type) {
	case bool:
		return "bool"
	case []any:
		return "list"
	case map[string]any:
		return "dict"
	}
	return "int"
}

// rayFile sets what aiohttp says of a file: its entity tag is when it was written, in nanoseconds, and its size.
func rayFile(r *web.Req, name string, size int64) {
	at := r.M.Installed.Add(r.M.Story.Offset("ray/installed", 3*time.Hour, 60*time.Hour)).Add(r.M.Story.Offset("ray/file/"+name, 0, 900*time.Millisecond))
	r.W.Set("Etag", fmt.Sprintf(`"%x-%x"`, at.UnixNano(), size))
	r.W.Set("Last-Modified", at.UTC().Format(http.TimeFormat))
}

func raySubmit(r *web.Req) {
	in, b := r.In(), rayOf(r.M)
	entry := web.Str(in, "entrypoint")
	if v := web.At(in, "entrypoint"); entry == "" {
		if _, ok := in.(map[string]any); !ok {
			r.Text(500, "500 Internal Server Error\n\nServer got itself in trouble")
			return
		}
		why := "JobSubmitRequest.__init__() missing 1 required positional argument: 'entrypoint'"
		if v != nil {
			why = "entrypoint must be a string, got <class '" + pythonType(v) + "'>"
		}
		r.Text(400, "Traceback (most recent call last):\n"+rayFrame("utils", 141, "parse_and_validate_request", "return validate_request_type(json_data, request_type)", 7, 46)+rayFrame("common", b.common, "validate_request_type", "return request_type(**json_data)", 7, 25)+"TypeError: "+why+"\n")
		return
	}
	id := web.Str(in, "submission_id")
	if id == "" || strings.ContainsAny(id, "/ \n") || len(id) > 100 {
		id = "raysubmit_" + web.RandomToken(16)
	}
	need := map[string]float64{}
	for k, name := range map[string]string{"entrypoint_num_cpus": "CPU", "entrypoint_num_gpus": "GPU", "entrypoint_memory": "memory"} {
		if n, ok := web.At(in, k).(float64); ok && n > 0 {
			need[name] = n
		}
	}
	s := raysOf(r)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), rayLife)
	j := &rayJob{id: id, entry: event.Cut(entry, 256<<10), asks: need, start: r.Now, runtime: small64(web.At(in, "runtime_env")), tag: small64(web.At(in, "metadata")), out: &web.Buffer{Max: 256 << 10}, cancel: cancel}
	s.mu.Lock()
	if slices.ContainsFunc(s.l, func(x *rayJob) bool { return x.id == id }) {
		s.mu.Unlock()
		cancel()
		rayFault(r, 400, "submit_job", b.submit, b.submitIn, "submit_job_internal(submit_request)", rayFrame("job_agent", 46, "submit_job", "submission_id = await self.get_job_manager().submit_job(", 16, 40)+rayFrame("job_manager", b.exists, "submit_job", "raise ValueError(")+
			"ValueError: Job with submission_id "+id+" already exists. Please use a different submission_id.\n")
		return
	}
	s.n++
	j.number = s.n + 1
	s.l = append([]*rayJob{j}, s.l...)
	size, keep := 0, 0
	for _, x := range s.l {
		if size += len(x.entry); keep == 32 || size > rayKept {
			break
		}
		keep++
	}
	for _, x := range s.l[keep:] {
		x.cancel()
	}
	s.l = slices.Delete(s.l, keep, len(s.l))
	s.mu.Unlock()
	said := map[string]any{"job": id, "runtime_env": web.At(in, "runtime_env"), "metadata": web.At(in, "metadata")}
	if len(entry) > event.MaxField { // most of them are whole programs
		if sum, ok := r.Deps.Quarantine.Put([]byte(entry)); ok {
			said["sha256"] = sum
		}
	}
	r.Log(event.Event{Kind: "ray.job", Command: entry, Data: said})
	r.Sess.Go(func() {
		defer cancel()
		j.run(ctx, r, s)
	})
	r.JSON(200, web.O{"job_id", id, "submission_id", id})
}

// small64 keeps a part of a request that is given back later, unless it is large.
func small64(v any) any {
	if v != nil && len(web.Compact.JSON(v)) > 4096 {
		return web.O{}
	}
	return v
}

func (j *rayJob) run(ctx context.Context, r *web.Req, s *rayJobs) {
	at, b, y, shared := j.start, rayOf(r.M), world.RayOf(r.M), rayShared(r)
	set := func(f func()) { s.mu.Lock(); defer s.mu.Unlock(); f() }
	var claim int64
	var gpus []int
	if len(j.asks) > 0 {
		set(func() { j.waits = true })
		for ok := false; ; {
			if claim, gpus, ok = shared.Take(0, j.asks); ok {
				break
			}
			if !web.Sleep(ctx, time.Second) {
				return
			}
		}
		defer shared.Give(claim)
		set(func() { j.waits = false })
	}
	for !s.begins() { // too much is running: until it can begin this one looks as if it were, and says nothing
		if !web.Sleep(ctx, time.Second) {
			return
		}
	}
	defer s.ends()
	_, _ = fmt.Fprintf(j.out, "%s\tINFO job_manager.py:%d -- Runtime env is setting up.\n", strings.Replace(time.Now().UTC().Format("2006-01-02 15:04:05.000"), ".", ",", 1), b.starting)
	dir, env := j.place(r, y, gpus)
	code := web.Run(ctx, r.Deps, r.Sess, "exec /bin/sh -c "+web.Quote(j.entry), web.Cmd{Via: "ray job", Dir: dir, Env: env, Out: j.out, Shown: j.entry})
	if code > 128 && code < 160 && strings.Contains(j.entry, "$$") {
		code = 128 - code // what a signal ended has its number, below zero
	}
	done := web.Sleep(ctx, time.Duration(1700+r.M.Seed.Int("ray/least", 1100)+rand.IntN(400))*time.Millisecond-time.Since(at)) //nolint:gosec // no job is over sooner than this
	f := r.FS()
	_ = f.MkdirAll(rayLog, 0o755)
	saved := f.WriteFile(rayLog+"job-driver-"+j.id+".log", []byte(j.out.String()), 0o644) == nil
	set(func() {
		if done && j.end.IsZero() {
			j.end, j.code = time.Now().UTC(), code
		}
		if saved {
			j.out = nil
		}
	})
}

// place is where a job runs, and what the supervisor adds to its environment.
func (j *rayJob) place(r *web.Req, y world.RayCluster, gpus []int) (dir string, env map[string]string) {
	dir = "/tmp"
	env = map[string]string{"RAY_ADDRESS": y.Head, "RAY_CLIENT_MODE": "0", "RAY_LD_PRELOAD_ON_WORKERS": "0", "RAY_worker_niceness": "0", "PYTHONUNBUFFERED": "1", "PYTHONBREAKPOINT": "ray.util.rpdb.set_trace", "OMP_NUM_THREADS": "1", "SPT_NOENV": "1"}
	for _, k := range strings.Fields("ASCEND_RT_VISIBLE_DEVICES HABANA_VISIBLE_MODULES NEURON_RT_VISIBLE_CORES RBLN_DEVICES") {
		env[k] = ""
	}
	if n := j.asks["GPU"]; n > 0 {
		var l []string
		for _, i := range gpus {
			l = append(l, itoa(i))
		}
		env["CUDA_VISIBLE_DEVICES"] = strings.Join(l, ",")
	} else {
		env["RAY_EXPERIMENTAL_NOSET_CUDA_VISIBLE_DEVICES"] = "1"
	}
	var vars any
	if m, ok := web.At(j.runtime, "env_vars").(map[string]any); ok {
		vars = m
		for k, v := range m {
			if v, ok := v.(string); ok && len(env) < 64 {
				env[k] = v
			}
		}
	}
	if from, ok := strings.CutPrefix(web.Str(j.runtime, "working_dir"), "gcs://"); ok {
		if d := strings.TrimSuffix(rayPackage(from), ".zip"); rayThere(r, d) {
			dir = d
		}
	}
	meta := map[string]any{}
	if m, ok := j.tag.(map[string]any); ok {
		meta = maps.Clone(m)
	}
	about := web.O{"env_vars", vars}
	if vars == nil {
		about = web.O{"env_vars", web.O{"RAY_worker_niceness", "0"}}
	}
	named := web.O{"job_submission_id", j.id, "job_name", j.id}
	for _, k := range slices.Sorted(maps.Keys(meta)) {
		named = append(named, k, meta[k])
	}
	env["RAY_JOB_CONFIG_JSON_ENV_VAR"] = web.Python.JSON(web.O{"runtime_env", about, "metadata", named})
	return dir, env
}

func rayThere(r *web.Req, p string) bool { _, err := r.FS().Stat(p); return err == nil }

// rayPackage is where the cluster keeps what somebody uploaded for his jobs.
func rayPackage(name string) string {
	return world.RayDir + "session_latest/runtime_resources/working_dir_files/" + path.Base(path.Clean("/"+event.Cut(name, 200)))
}

// rayUnpack puts the files of a job's directory where the job looks for them.
func rayUnpack(f *vfs.FS, name string, b []byte) {
	_ = f.MkdirAll(path.Dir(name), 0o755)
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		_ = f.WriteFile(name, b[:min(len(b), 1<<20)], 0o644)
		return
	}
	dir, room := strings.TrimSuffix(name, ".zip"), int64(8<<20)
	_ = f.MkdirAll(dir, 0o755)
	for _, e := range z.File[:min(len(z.File), 256)] {
		p := path.Join(dir, path.Clean("/"+e.Name))
		if e.FileInfo().IsDir() {
			_ = f.MkdirAll(p, 0o755)
			continue
		}
		r, err := e.Open()
		if err != nil {
			return
		}
		data, err := io.ReadAll(io.LimitReader(r, min(room, 4<<20)))
		_ = r.Close()
		if room -= int64(len(data)); err != nil || room <= 0 {
			return
		}
		_ = f.MkdirAll(path.Dir(p), 0o755)
		size := int64(min(e.UncompressedSize64, 1<<30))
		if size > int64(len(data)) || f.WriteFile(p, data, 0o644) != nil { // of a large one the rest is only said to be there
			_ = f.WriteSized(p, data[:min(len(data), 64<<10)], size, vfs.Made, 0o644)
		}
	}
}

// log is the job's output so far.
func (j *rayJob) log(r *web.Req, s *rayJobs) string {
	s.mu.Lock()
	out, none := j.out, j.pending(r.Now)
	s.mu.Unlock()
	if none {
		return ""
	}
	if out != nil {
		return out.String()
	}
	b, _ := r.FS().ReadFile(rayLog + "job-driver-" + j.id + ".log")
	return string(b[:min(len(b), 256<<10)])
}

// pending reports whether nothing of it has begun yet.
func (j *rayJob) pending(now time.Time) bool {
	return j.end.IsZero() && (j.waits || now.Sub(j.start) < 700*time.Millisecond)
}

func (j *rayJob) details(r *web.Req, drivers []raylet.Driver) web.O {
	status, msg := "RUNNING", "Job is currently running."
	var end, code, kind any
	switch {
	case j.stopped:
		status, msg = "STOPPED", "Job was intentionally stopped."
	case !j.end.IsZero() && j.code == 0:
		status, msg = "SUCCEEDED", "Job finished successfully."
	case !j.end.IsZero():
		status, kind = "FAILED", "JOB_ENTRYPOINT_COMMAND_ERROR"
		msg = fmt.Sprintf("Job entrypoint command failed with exit code %d, last available logs (truncated to 20,000 chars):\n%s", j.code, j.last(r))
	case j.pending(r.Now):
		status, msg = "PENDING", "Job has not started yet. It may be waiting for resources (CPUs, GPUs, memory, custom resources) to become available."
	}
	if !j.end.IsZero() {
		if end = j.end.UnixMilli(); !j.stopped {
			code = j.code
		}
	}
	var at, node, id, driver any // where its driver runs, once it does
	if status != "PENDING" {
		at, node = "http://"+r.M.PrivateIP.String()+":52365", world.RayOf(r.M).Node
	}
	for _, d := range drivers { // the first of its programs that called ray.init
		if d.Submission == j.id {
			id = rayJobID(d.Job)
			driver = web.O{"id", id, "node_ip_address", r.M.PrivateIP.String(), "pid", itoa(d.PID)}
			break
		}
	}
	return web.O{"type", "SUBMISSION", "job_id", id, "submission_id", j.id, "driver_info", driver, "status", status, "entrypoint", j.entry, "message", msg, "error_type", kind,
		"start_time", j.start.UnixMilli(), "end_time", end, "metadata", j.tag, "runtime_env", j.runtime, "driver_agent_http_address", at, "driver_node_id", node, "driver_exit_code", code}
}

// last is the end of its log: ten lines, of which a cut one has its end only.
func (j *rayJob) last(r *web.Req) string {
	out := ""
	if j.out != nil {
		out = j.out.String()
	} else {
		b, _ := r.FS().ReadFile(rayLog + "job-driver-" + j.id + ".log")
		out = string(b)
	}
	out = out[max(0, len(out)-20_000):]
	l := strings.SplitAfter(out, "\n")
	if n := len(l); l[n-1] == "" {
		l = l[:n-1]
	}
	return strings.Join(l[max(0, len(l)-10):], "")
}

// rayJobID is how Ray writes the number of a job.
func rayJobID(n int) string {
	return fmt.Sprintf("%02x%02x%02x%02x", n&255, n>>8&255, n>>16&255, n>>24&255)
}

// rayDriver is a program that connected to the cluster by itself, as the jobs are listed.
func rayDriver(r *web.Req, d raylet.Driver) web.O {
	id, status, end := rayJobID(d.Job), "RUNNING", any(nil)
	if !d.End.IsZero() {
		status, end = "SUCCEEDED", d.End.UnixMilli()
	}
	return web.O{"type", "DRIVER", "job_id", id, "submission_id", nil, "driver_info", web.O{"id", id, "node_ip_address", r.M.PrivateIP.String(), "pid", itoa(d.PID)}, "status", status, "entrypoint", d.Entry, "message", nil, "error_type", nil,
		"start_time", d.Start.UnixMilli(), "end_time", end, "metadata", web.O{}, "runtime_env", web.O{}, "driver_agent_http_address", nil, "driver_node_id", nil, "driver_exit_code", nil}
}

// rayTask is a task as the state API lists it.
func rayTask(x raylet.Record) web.O {
	var f struct {
		ID     string `json:"task_id"`
		Name   string
		State  string
		Type   string
		Job    string  `json:"job_id"`
		Actor  *string `json:"actor_id"`
		Func   string  `json:"func_or_class_name"`
		Parent string  `json:"parent_task_id"`
		Node   *string `json:"node_id"`
		Worker *string `json:"worker_id"`
		PID    *int    `json:"worker_pid"`
		Error  *string `json:"error_type"`
		Tries  int     `json:"attempt_number"`
	}
	_ = json.Unmarshal([]byte(x.Fields), &f)
	null := func(s *string) any {
		if s == nil {
			return nil
		}
		return *s
	}
	var pid any
	if f.PID != nil {
		pid = *f.PID
	}
	return web.O{"task_id", f.ID, "attempt_number", f.Tries, "name", f.Name, "state", f.State, "job_id", f.Job, "actor_id", null(f.Actor), "type", f.Type, "func_or_class_name", f.Func, "parent_task_id", f.Parent, "node_id", null(f.Node), "worker_id", null(f.Worker), "worker_pid", pid, "error_type", null(f.Error)}
}

// rayActor is one that a program made, or the supervisor of a job.
type rayActor struct {
	ID    string `json:"actor_id"`
	Class string `json:"class_name"`
	Job   string `json:"job_id"`
	Name  string
	PID   int
	Space string `json:"ray_namespace"`
	State string
	Work  string `json:"worker_id"`
	GPUs  []int  `json:"gpus"`
	Need  map[string]float64
	Time  int64
	Why   string
}

func (a rayActor) node(r *web.Req) any {
	if a.State == "DEPENDENCIES_UNREADY" || a.State == "PENDING_CREATION" {
		return nil
	}
	return world.RayOf(r.M).Node
}

func rayActors(r *web.Req) (l []rayActor) {
	s := raySources.For(r)
	s.mu.Lock()
	for _, j := range s.l {
		h := sha256.Sum256([]byte(r.M.Hostname + j.id + j.start.String()))
		a := rayActor{ID: hex.EncodeToString(h[:12]) + "01000000", Class: "JobSupervisor", Job: "01000000", Name: "_ray_internal_job_actor_" + j.id, Space: "SUPERVISOR_ACTOR_RAY_NAMESPACE", State: "ALIVE", Work: hex.EncodeToString(h[4:]), PID: telemetry.PIDAt(r.M, j.start), Time: j.start.UnixMilli(), Need: j.asks}
		if !j.end.IsZero() {
			a.State, a.Time = "DEAD", j.end.UnixMilli()
			a.Why = "The actor is dead because its worker process has died. Worker exit type: INTENDED_USER_EXIT Worker exit detail: Worker exits by an user request. Worker exits with an exit code 0. exit_actor() is called."
		} else if j.pending(r.Now) {
			a.State = "PENDING_CREATION"
		}
		l = append(l, a)
	}
	s.mu.Unlock()
	for _, x := range rayShared(r).Noted("actor") {
		var a rayActor
		if json.Unmarshal([]byte(x.Fields), &a) == nil {
			l = append(l, a)
		}
	}
	return l
}

// about is what the dashboard's own page has of it.
func (a rayActor) about(r *web.Req) web.O {
	need, end := web.O{}, any(0)
	for _, k := range raylet.Names(a.Need) {
		need = append(need, k, a.Need[k])
	}
	if a.State == "DEAD" {
		end = a.Time
	}
	return web.O{"actorId", a.ID, "jobId", a.Job, "address", web.O{"nodeId", world.RayOf(r.M).Node, "ipAddress", r.M.PrivateIP.String(), "port", 10002 + a.PID%400, "workerId", a.Work}, "name", a.Name, "className", a.Class, "state", a.State, "numRestarts", "0", "timestamp", float64(a.Time), "pid", a.PID,
		"startTime", a.Time, "endTime", end, "reprName", "", "labelSelector", web.O{}, "actorClass", a.Class, "exitDetail", cmp.Or(a.Why, "-"), "requiredResources", need, "gpus", web.A{}, "processStats", nil, "mem", nil}
}

// rayTail follows a job's log over a WebSocket until the job ends.
func rayTail(r *web.Req, s *rayJobs, j *rayJob) {
	c := r.Upgrade()
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	sent := 0
	for range 600 {
		s.mu.Lock()
		done := !j.end.IsZero()
		s.mu.Unlock()
		if out := j.log(r, s); len(out) > sent {
			if c.Write(r.Context(), 1, []byte(out[sent:])) != nil {
				return
			}
			sent = len(out)
		}
		if done {
			_ = c.Close(1000, "")
			return
		}
		if !r.Sleep(time.Second) {
			return
		}
	}
}

// rayFinds is what the dashboard says of the two servers that it takes its charts from, which it looks for on this
// machine: somebody may have found one of them there already.
func rayFinds(port uint16, product string) web.Handler {
	name, wrong, why := "prometheus", "prometheus healthcheck failed.", "reason"
	if product == "grafana" {
		name, wrong, why = "Grafana", "Grafana healthcheck failed", "exception"
	}
	return func(r *web.Req) {
		old, wrong := strings.HasPrefix(r.M.Story.Release("ray").Version, "2.44."), wrong
		if product == "grafana" && old {
			wrong = "Grafana healtcheck failed" // as it was spelled then
		}
		fails := func(data web.O) { r.JSON(500, web.O{"result", false, "msg", wrong, "data", data}) }
		switch service, open := world.Answering(r.M, port); {
		case !open:
			fails(web.O{why, fmt.Sprintf("Cannot connect to host localhost:%d ssl:default [Connect call failed ('127.0.0.1', %[1]d)]", port)})
		case service != product: // something else is there, which has no such page
			fails(web.O{"status", 404})
		case product == "grafana":
			data := web.O{"grafanaHost", "http://localhost:3000"}
			if !old {
				data = append(data, "grafanaOrgId", "1")
			}
			data = append(data, "sessionName", world.RayOf(r.M).Session, "dashboardUids", web.O{"default", "rayDefaultDashboard", "serve", "rayServeDashboard", "serveDeployment", "rayServeDeploymentDashboard", "data", "rayDataDashboard"}, "dashboardDatasource", "Prometheus")
			if !old {
				data = append(data, "grafanaClusterFilter", nil)
			}
			r.JSON(200, web.O{"result", true, "msg", name + " running", "data", data})
		default:
			r.JSON(200, web.O{"result", true, "msg", name + " running", "data", web.O{}})
		}
	}
}

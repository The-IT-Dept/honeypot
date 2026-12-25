package ai

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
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
	start        time.Time
	end          time.Time // zero while it runs
	code         int
	stopped      bool
	runtime, tag any
	out          *web.Buffer // while it runs
	cancel       context.CancelFunc
}

type rayJobs struct {
	mu sync.Mutex
	n  int
	l  []*rayJob

	begun bool
}

var (
	raySources web.PerSource[rayJobs]
	raySlots   = make(chan struct{}, 48) // jobs running at once, over all sources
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
)

// raySession is the name of the pretend cluster's session: when it started, to the microsecond, and the process that
// started it.
func raySession(m *identity.Machine) string {
	at := rayStart(m)
	return fmt.Sprintf("session_%s_%06d_%d", at.Format("2006-01-02_15-04-05"), at.Nanosecond()/1000, rayPID(m))
}

func rayStart(m *identity.Machine) time.Time {
	return m.Boot.Add(m.Story.Offset("ray/start", 40*time.Second, 9*time.Minute)).Truncate(time.Microsecond)
}

func rayPID(m *identity.Machine) int { return telemetry.PIDAt(m, rayStart(m)) }

func rayNode(m *identity.Machine) string { return m.Seed.Hex("ray/node", 56) }

const rayStore int64 = 200_000_000_000 // bytes for objects, as much as it takes by itself

// rayMemory is what is left for tasks of what was free when it started.
func rayMemory(r *web.Req) int64 {
	total, _ := ramBytes(r)
	return total - total/100*int64(5+r.M.Seed.Int("ray/ram", 6)) - rayStore
}

// rayPage fills in one of the recorded answers of a cluster with a single node.
func rayPage(r *web.Req, page string) {
	m, now, at := r.M, r.Now, rayStart(r.M)
	total, _ := ramBytes(r)
	j := box.JobOf(r.Deps, r.Sess.Src.Addr(), now)
	c, l := j.CPU(m, now), j.Load(m, now)
	free := total - telemetry.MemoryAt(m, now).Used()<<10
	ram := rayMemory(r)
	round := func(x float64, n int) string { return strconv.FormatFloat(x, 'f', n, 64) }
	gib := func(n int64) string { return round(float64(n)/(1<<30), 2) }
	port := func(i int) string { return itoa(32768 + m.Seed.Int(fmt.Sprint("ray/port/", i), 28000)) }
	var gpus web.A
	for _, g := range j.GPUs(m, now) {
		gpus = append(gpus, web.O{"index", g.Index, "uuid", g.UUID, "name", m.GPUName, "utilizationGpu", g.UtilPct, "memoryUsed", g.MemUsedMiB, "memoryTotal", m.GPUMemMiB, "processesPids", web.A{}})
	}
	short := func(name string, lo, hi float64) string { // what a call took: it is measured anew every time
		return strconv.FormatFloat(lo+(hi-lo)*float64(now.UnixNano()/1000%9973+int64(m.Seed.Int(name, 997)))/10970, 'g', 16, 64)
	}
	root := world.Mounts(m)
	root = root[slices.IndexFunc(root, func(x world.Mount) bool { return x.Target == "/" }):]
	disk := web.O{"total", root[0].Size << 10, "used", root[0].Used << 10, "free", root[0].Avail << 10, "percent", web.Raw(round(100*float64(root[0].Used)/float64(root[0].Used+root[0].Avail), 1))}
	counter := func(name string, rate float64) int64 { return telemetry.Counter(m, "ray/"+name, rate, now) }
	speed := func(name string, rate float64) web.Raw { return web.Raw(short("ray/speed/"+name, rate/3, rate)) }
	node := rayNode(m)
	spill, _ := json.Marshal(fmt.Sprintf(`{"type": "filesystem", "params": {"directory_path": "/tmp/ray/%s"}}`, raySession(m)))
	page = strings.Replace(page, "{config}", base64.StdEncoding.EncodeToString(fmt.Appendf(nil, `{"object_spilling_config": %s, "is_external_storage_type_fs": true}`, spill)), 1)
	r.Raw(200, strings.NewReplacer(append(append(rayProcess(m, now, "agent", 1.3, 126e6, 3478e6), rayProcess(m, now, "gcs", 1.7, 112e6, 760e6)...), "{session}", raySession(m), "{node}", node, "{Node}", pythonTitle(node), "{cluster}", m.Seed.Hex("ray/cluster", 56), "{ip}", m.PrivateIP.String(), "{host}", m.Hostname, "{commit}", m.Story.Release("ray").Commit,
		"{port1}", port(1), "{port2}", port(2), "{port3}", port(3), "{port4}", port(4), "{port5}", port(5), "{store}", fmt.Sprint(rayStore), "{ram}", fmt.Sprint(ram), "{ramGiB}", gib(ram), "{storeGiB}", gib(rayStore),
		"{now}", round(float64(now.UnixMicro())/1e6, 6), "{cpu}", round(100-c.Idle, 1), "{cpus}", itoa(m.CPUs), "{cores}", itoa(m.CPUs/2), "{mem}", fmt.Sprintf("%d, %d, %s, %d", total, free, round(100*float64(total-free)/float64(total), 1), total-free), "{shm}", fmt.Sprint(int64(178<<20+m.Seed.Int("ray/shm", 900<<20))),
		"{gpus}", itoa(len(m.GPUs)), "{type}", strings.Fields(m.GPUName)[1], "{used}", "0.0", "{gpuused}", "0.0", "{startms}", fmt.Sprint(at.UnixMilli()+int64(400+m.Seed.Int("ray/up", 900))), "{start}", round(float64(at.UnixMilli())/1000, 2), "{agent}", itoa(rayPID(m)+190+m.Seed.Int("ray/agent", 400)), "{gcs}", itoa(rayPID(m)+4), "{monitor}", itoa(rayPID(m)+66),
		"{boot}", fmt.Sprint(m.Boot.Unix()), "{load}", web.Python.JSON(web.A{web.A{l[0], l[1], l[2]}, web.A{web.Raw(round(l[0]/float64(m.CPUs), 2)), web.Raw(round(l[1]/float64(m.CPUs), 2)), web.Raw(round(l[2]/float64(m.CPUs), 2))}}),
		"{disk}", web.Python.JSON(web.O{"/", disk, "/tmp", disk}), "{io}", web.Python.JSON(web.A{counter("read", 9e6), counter("written", 4e6), counter("reads", 210), counter("writes", 160)}), "{iospeed}", web.Python.JSON(web.A{speed("read", 2e7), speed("written", 9e6), speed("reads", 400), speed("writes", 300)}),
		"{gpulist}", web.Python.JSON(gpus), "{net}", web.Python.JSON(web.A{counter("sent", 3e6), counter("received", 7e6)}), "{netspeed}", web.Python.JSON(web.A{speed("sent", 6e6), speed("received", 2e7)}),
		"{late}", short("ray/late", 9e-4, 4e-3), "{idle}", fmt.Sprint(int64(now.Sub(at).Seconds())), "{gcstime}", short("ray/gcs", 7e-4, 2e-3), "{autotime}", short("ray/auto", 1e-3, 3e-3), "{nodestime}", short("ray/nodes", 4e-6, 9e-6))...).Replace(page))
}

// rayProcess is what psutil says of one of the cluster's own processes: how many percent of a processor it takes, and
// what it held after its start, to which it adds a little every day.
func rayProcess(m *identity.Machine, now time.Time, name string, percent, held, mapped float64) []string {
	s := m.Story
	busy := s.Grown("ray/busy/"+name, now.Sub(rayStart(m)).Seconds()) * percent / 100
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
		l := web.A{}
		for _, j := range s.l {
			l = append(l, j.details(r))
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
		r.JSON(200, web.O{"version", "4", "ray_version", version, "ray_commit", r.M.Story.Release("ray").Commit, "session_name", raySession(r.M)})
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
				ip, node := r.M.PrivateIP.String(), rayNode(r.M)
				r.JSON(200, rayStateList(1, web.A{web.O{"state_message", nil, "resources_total", web.O{"node:" + ip, 1.0, "node:__internal_head__", 1.0, "CPU", float64(r.M.CPUs), "GPU", float64(len(r.M.GPUs)), "accelerator_type:" + strings.Fields(r.M.GPUName)[1], 1.0, "object_store_memory", float64(rayStore)},
					"is_head_node", true, "node_ip", ip, "node_name", ip, "state", "ALIVE", "labels", web.O{"ray.io/node-id", node}, "node_id", node}}))
			}),
			web.On("GET", "/api/v0/jobs", func(r *web.Req) {
				s := raysOf(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				l := web.A{}
				for _, j := range s.l {
					x := j.details(r)
					get := func(k string) any { return web.At(x, k) }
					l = append(l, web.O{"message", get("message"), "driver_info", get("driver_info"), "job_id", get("job_id"), "type", "SUBMISSION", "error_type", get("error_type"), "submission_id", j.id, "entrypoint", j.entry, "status", get("status")})
				}
				r.JSON(200, rayStateList(len(l), l))
			}),
			list0("tasks"), list0("actors"), list0("objects"), list0("placement_groups"), list0("runtime_envs"), list0("cluster_events"),
			web.On("GET", "/api/v0/cluster_metadata", func(r *web.Req) {
				r.JSON(200, web.O{"result", true, "msg", "", "data", web.O{"rayVersion", version, "pythonVersion", "3.12.3", "rayInitCluster", false, "gitCommit", r.M.Story.Release("ray").Commit, "os", "linux", "sessionStartTimestampMs", rayStart(r.M).UnixMilli(), "libcVersion", "glibc:2.39"}})
			}),
			web.On("GET", "/api/component_activities", func(r *web.Req) {
				r.JSON(200, web.O{"driver", web.O{"is_active", "INACTIVE", "reason", nil, "timestamp", float64(r.Now.UnixMicro()) / 1e6, "last_activity_at", nil}})
			}),
			web.On("GET", "/events", func(r *web.Req) { r.JSON(200, ok("All events fetched.", web.O{"events", web.O{}})) }),
			web.On("GET", "/usage_stats_enabled", func(r *web.Req) {
				r.JSON(200, ok("Fetched usage stats enabled", web.O{"usageStatsEnabled", true, "usageStatsPromptEnabled", true}))
			}),
			web.On("GET", "/cluster_id", func(r *web.Req) {
				r.JSON(200, ok("Fetched cluster id", web.O{"clusterId", r.M.Seed.Hex("ray/cluster", 56)}))
			}),
			web.On("GET", "/api/gcs_healthz", func(r *web.Req) { r.W.Send(200, "application/text; charset=utf-8", "success") }),
			web.On("GET", "/api/prometheus_health", rayFinds(9090, "prometheus")), web.On("GET", "/api/grafana_health", rayFinds(3000, "grafana")),
			web.On("GET", "/api/jobs/", list), web.On("GET", "/api/jobs", list), web.On("POST", "/api/jobs/", raySubmit), web.On("POST", "/api/jobs", raySubmit),
			web.On("GET", "/api/jobs/{id}", job(func(r *web.Req, s *rayJobs, j *rayJob) {
				s.mu.Lock()
				defer s.mu.Unlock()
				r.JSON(200, j.details(r))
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
						rayFrame("job_manager", build.running, "delete_job", "raise RuntimeError(")+"RuntimeError: Attempted to delete job '"+j.id+"', but it is in a non-terminal state "+web.Str(j.details(r), "status")+".\n")
					return
				}
				s.l = slices.DeleteFunc(s.l, func(x *rayJob) bool { return x == j })
				r.JSON(200, web.O{"deleted", true})
			})),
			web.On("GET", "/api/packages/{proto}/{name}", func(r *web.Req) {
				r.Text(404, "Package "+event.Cut(r.Arg("proto")+"://"+r.Arg("name"), 200)+" does not exist")
			}),
			web.On("PUT", "/api/packages/{proto}/{name}", func(r *web.Req) {
				sum, _ := r.Deps.Quarantine.Put(r.Body)
				r.Log(event.Event{Kind: event.FileUpload, File: r.Arg("name"), SHA256: sum, Size: int64(len(r.Body))})
				r.W.WriteHeader(200)
			}),
			web.On("GET", "/logical/actors", func(r *web.Req) { r.JSON(200, ok("All actors fetched.", web.O{"actors", web.O{}})) }),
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
	s := raysOf(r)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), rayLife)
	j := &rayJob{id: id, entry: event.Cut(entry, 16<<10), start: r.Now, runtime: small64(web.At(in, "runtime_env")), tag: small64(web.At(in, "metadata")), out: &web.Buffer{Max: 256 << 10}, cancel: cancel}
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
	if s.l = append([]*rayJob{j}, s.l...); len(s.l) > 32 {
		s.l[32].cancel()
		s.l = s.l[:32]
	}
	s.mu.Unlock()
	r.Log(event.Event{Kind: "ray.job", Command: entry, Data: map[string]any{"job": id, "runtime_env": web.At(in, "runtime_env"), "metadata": web.At(in, "metadata")}})
	select {
	case raySlots <- struct{}{}:
		r.Sess.Go(func() {
			defer func() { <-raySlots; cancel() }()
			j.run(ctx, r, s)
		})
	default: // too much is running: this one looks as if it were, and says nothing
		cancel()
	}
	r.JSON(200, web.O{"job_id", id, "submission_id", id})
}

// small64 keeps a part of a request that is given back later, unless it is large.
func small64(v any) any {
	if v == nil || len(web.Compact.JSON(v)) > 4096 {
		return web.O{}
	}
	return v
}

func (j *rayJob) run(ctx context.Context, r *web.Req, s *rayJobs) {
	at, b, head := j.start, rayOf(r.M), r.M.PrivateIP.String()+":6379"
	say := func(file string, line int, text string) {
		_, _ = fmt.Fprintf(j.out, "%s\tINFO %s.py:%d -- %s\n", strings.Replace(time.Now().UTC().Format("2006-01-02 15:04:05.000"), ".", ",", 1), file, line, text)
	}
	say("job_manager", b.starting, "Runtime env is setting up.")
	code := 0
	if strings.Contains(j.entry, "cluster_resources") || strings.Contains(j.entry, "available_resources") {
		say("worker", b.using, "Using address "+head+" set in the environment variable RAY_ADDRESS")
		say("worker", b.connecting, "Connecting to existing Ray cluster at address: "+head+"...")
		say("worker", b.connected, "Connected to Ray cluster. View the dashboard at \x1b[1m\x1b[32mhttp://"+r.M.PrivateIP.String()+":8265 \x1b[39m\x1b[22m")
		_, _ = fmt.Fprintf(j.out, "{'CPU': %d.0, 'GPU': %d.0, 'memory': %d.0, 'object_store_memory': %d.0, 'node:__internal_head__': 1.0, 'node:%s': 1.0, 'accelerator_type:%s': 1.0}\n",
			r.M.CPUs, len(r.M.GPUs), rayMemory(r), rayStore, r.M.PrivateIP, strings.Fields(r.M.GPUName)[1])
	} else {
		code = web.Run(ctx, r.Deps, r.Sess, j.entry, web.Cmd{Via: "ray job", Dir: "/tmp", Env: map[string]string{"RAY_JOB_ID": j.id, "RAY_ADDRESS": head}, Out: j.out})
	}
	done := web.Sleep(ctx, time.Duration(1700+r.M.Seed.Int("ray/least", 1100)+rand.IntN(400))*time.Millisecond-time.Since(at)) //nolint:gosec // no job is over sooner than this
	f := r.FS()
	_ = f.MkdirAll(rayLog, 0o755)
	saved := f.WriteFile(rayLog+"job-driver-"+j.id+".log", []byte(j.out.String()), 0o644) == nil
	s.mu.Lock()
	defer s.mu.Unlock()
	if done && j.end.IsZero() {
		j.end, j.code = time.Now().UTC(), code
	}
	if saved {
		j.out = nil
	}
}

// log is the job's output so far.
func (j *rayJob) log(r *web.Req, s *rayJobs) string {
	s.mu.Lock()
	out := j.out
	s.mu.Unlock()
	if out != nil {
		return out.String()
	}
	b, _ := r.FS().ReadFile(rayLog + "job-driver-" + j.id + ".log")
	return string(b[:min(len(b), 256<<10)])
}

func (j *rayJob) details(r *web.Req) web.O {
	status, msg := "RUNNING", "Job is currently running."
	var end, code, kind any
	switch {
	case j.stopped:
		status, msg = "STOPPED", "Job was intentionally stopped."
	case !j.end.IsZero() && j.code == 0:
		status, msg = "SUCCEEDED", "Job finished successfully."
	case !j.end.IsZero():
		status, kind = "FAILED", "JOB_ENTRYPOINT_COMMAND_ERROR"
		msg = fmt.Sprintf("Job entrypoint command failed with exit code %d, last available logs (truncated to 20,000 chars):\n", j.code)
	case r.Now.Sub(j.start) < 700*time.Millisecond:
		status, msg = "PENDING", "Job has not started yet."
	}
	if !j.end.IsZero() {
		end, code = j.end.UnixMilli(), j.code
	}
	var at, node any // where its driver runs, once it does
	if status != "PENDING" {
		at, node = "http://"+r.M.PrivateIP.String()+":52365", rayNode(r.M)
	}
	return web.O{"type", "SUBMISSION", "job_id", nil, "submission_id", j.id, "driver_info", nil, "status", status, "entrypoint", j.entry, "message", msg, "error_type", kind,
		"start_time", j.start.UnixMilli(), "end_time", end, "metadata", j.tag, "runtime_env", j.runtime, "driver_agent_http_address", at, "driver_node_id", node, "driver_exit_code", code}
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
		switch service, open := world.Answering(port); {
		case !open:
			fails(web.O{why, fmt.Sprintf("Cannot connect to host localhost:%d ssl:default [Connect call failed ('127.0.0.1', %[1]d)]", port)})
		case service != product: // something else is there, which has no such page
			fails(web.O{"status", 404})
		case product == "grafana":
			data := web.O{"grafanaHost", "http://localhost:3000"}
			if !old {
				data = append(data, "grafanaOrgId", "1")
			}
			data = append(data, "sessionName", raySession(r.M), "dashboardUids", web.O{"default", "rayDefaultDashboard", "serve", "rayServeDashboard", "serveDeployment", "rayServeDeploymentDashboard", "data", "rayDataDashboard"}, "dashboardDatasource", "Prometheus")
			if !old {
				data = append(data, "grafanaClusterFilter", nil)
			}
			r.JSON(200, web.O{"result", true, "msg", name + " running", "data", data})
		default:
			r.JSON(200, web.O{"result", true, "msg", name + " running", "data", web.O{}})
		}
	}
}

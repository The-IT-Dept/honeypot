package ai

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { web.Register("ray", ray) } // 8265

const rayVersion = "2.61.0"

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
}

var (
	raySources web.PerSource[rayJobs]
	raySlots   = make(chan struct{}, 48) // jobs running at once, over all sources
)

const (
	rayLog  = "/tmp/ray/session_latest/logs/"
	rayLife = 10 * time.Minute // after this a job is left as if it were still running
)

// raySession is the name of the pretend cluster's session: when it started.
func raySession(m *identity.Machine) string {
	return fmt.Sprintf("session_%s_%s_%d", m.Boot.Add(3*time.Minute).Format("2006-01-02_15-04-05"), m.Seed.Digits("ray/us", 6), 2600+m.Seed.Int("ray/pid", 900))
}

func rayNode(m *identity.Machine) string { return m.Seed.Hex("ray/node", 56) }

func ray(svc.Deps) *web.App {
	job := func(h func(*web.Req, *rayJobs, *rayJob)) web.Handler {
		return func(r *web.Req) {
			s := raySources.For(r)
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
		s := raySources.For(r)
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
	files := web.Bundle("ray", rayVersion)
	return &web.App{Style: web.Aiohttp, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/packages/"), Missing: func(r *web.Req) { r.Text(404, "404: Not Found") }, WrongMethod: func(r *web.Req) { r.Text(405, "405: Method Not Allowed") },
		Routes: append(append(web.Assets("/static/js/", files[:1], web.Front{Title: "Ray", Colour: "#036dcf", Tabs: []web.Tab{{Name: "Jobs", Path: "/api/jobs/", Cols: []string{"submission_id", "entrypoint", "status", "message"}},
			{Name: "Cluster", Path: "/nodes?view=summary", At: "data.summary"}, {Name: "Version", Path: "/api/version"}}}), web.Assets("/static/css/", files[1:], web.Front{})...),
			web.Icon("/favicon.ico", "ray.ico"),
			web.On("GET", "/", func(r *web.Req) {
				r.W.Send(200, "text/html", `<!doctype html><html lang="en"><head><meta charset="utf-8"/><link rel="shortcut icon" href="./favicon.ico"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>Ray Dashboard</title>`+web.Tags(files, `<script defer="defer" src="./static/js/%"></script>`, `<link href="./static/css/%" rel="stylesheet">`)+`</head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>`)
			}),
			web.On("GET", "/api/version", func(r *web.Req) {
				r.JSON(200, web.O{"version", "4", "ray_version", rayVersion, "ray_commit", r.M.Story.Release("ray").Commit, "session_name", raySession(r.M)})
			}),
			web.On("GET", "/api/authentication_mode", func(r *web.Req) { r.JSON(200, web.O{"authentication_mode", "disabled"}) }),
			web.On("GET", "/timezone", func(r *web.Req) { r.JSON(200, web.O{"offset", "+00:00", "value", "Etc/UTC"}) }),
			web.On("GET", "/api/cluster_status", func(r *web.Req) {
				use := web.O{"CPU", web.A{9.0, float64(r.M.CPUs)}, "GPU", web.A{8.0, 8.0}, "memory", web.A{0.0, 1.4e12}, "object_store_memory", web.A{0.0, 2e11}}
				r.JSON(200, ok("Got cluster status.", web.O{"autoscalingStatus", nil, "autoscalingError", nil, "clusterStatus", web.O{"loadMetricsReport", web.O{"usage", use, "resourceDemand", web.A{}, "pgDemand", web.A{}, "requestDemand", web.A{}, "nodeTypes", web.A{web.A{web.O{"node:" + r.M.PrivateIP.String(), 1.0}, 1}}}}}))
			}),
			web.On("GET", "/nodes", rayNodes), web.On("GET", "/api/v0/nodes", rayNodes),
			web.On("GET", "/api/component_activities", func(r *web.Req) {
				r.JSON(200, web.O{"driver", web.O{"is_active", "INACTIVE", "reason", nil, "timestamp", float64(r.Now.Unix()), "last_activity_at", float64(r.M.Boot.Add(time.Hour).Unix())}})
			}),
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
					r.Text(500, "Traceback (most recent call last):\n  File \"/usr/local/lib/python3.12/dist-packages/ray/dashboard/modules/job/job_head.py\", line 502, in delete_job\nRuntimeError: Attempted to delete job '"+j.id+"', but it is in a non-terminal state RUNNING.")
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
				r.JSON(200, web.O{"controller_info", web.O{}, "proxy_location", nil, "applications", web.O{}, "target_capacity", nil})
			}),
		)}
}

func rayNodes(r *web.Req) {
	m := r.M
	total, free := ramBytes(r)
	var gpus web.A
	j := box.JobOf(r.Deps, r.Sess.Src.Addr(), r.Now)
	for _, g := range j.GPUs(m, r.Now) {
		gpus = append(gpus, web.O{"index", g.Index, "uuid", g.UUID, "name", m.GPUName, "utilizationGpu", g.UtilPct, "memoryUsed", g.MemUsedMiB, "memoryTotal", m.GPUMemMiB, "processesPids", web.A{}, "powerMw", int(g.PowerW * 1000), "temperatureC", g.TempC})
	}
	l := j.Load(m, r.Now)
	c := j.CPU(m, r.Now)
	r.JSON(200, web.O{"result", true, "msg", "Node summary fetched.", "data", web.O{"summary", web.A{web.O{"now", float64(r.Now.UnixMilli()) / 1000, "hostname", m.Hostname, "ip", m.PrivateIP.String(),
		"cpu", float64(int((100-c.Idle)*10)) / 10, "cpus", web.A{m.CPUs, m.CPUs / 2}, "mem", web.A{total, free, float64(int(1000*float64(total-free)/float64(total))) / 10, total - free}, "bootTime", float64(m.Boot.Unix()),
		"loadAvg", web.A{web.A{l[0], l[1], l[2]}, web.A{l[0] / float64(m.CPUs), l[1] / float64(m.CPUs), l[2] / float64(m.CPUs)}}, "gpus", gpus,
		"raylet", web.O{"numWorkers", 0, "nodeId", rayNode(m), "nodeManagerAddress", m.PrivateIP.String(), "nodeManagerPort", 32768 + m.Seed.Int("ray/port", 28000), "isHeadNode", true, "state", "ALIVE", "startTimeMs", m.Boot.Add(3 * time.Minute).UnixMilli()}}}}})
}

func raySubmit(r *web.Req) {
	in := r.In()
	entry := web.Str(in, "entrypoint")
	if entry == "" {
		r.Text(400, "Traceback (most recent call last):\n  File \"/usr/local/lib/python3.12/dist-packages/ray/dashboard/modules/job/utils.py\", line 254, in parse_and_validate_request\nTypeError: JobSubmitRequest.__init__() missing 1 required positional argument: 'entrypoint'\n")
		return
	}
	id := web.Str(in, "submission_id")
	if id == "" || strings.ContainsAny(id, "/ \n") || len(id) > 100 {
		id = "raysubmit_" + web.RandomToken(16)
	}
	s := raySources.For(r)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), rayLife)
	j := &rayJob{id: id, entry: event.Cut(entry, 16<<10), start: r.Now, runtime: small64(web.At(in, "runtime_env")), tag: small64(web.At(in, "metadata")), out: &web.Buffer{Max: 256 << 10}, cancel: cancel}
	s.mu.Lock()
	if slices.ContainsFunc(s.l, func(x *rayJob) bool { return x.id == id }) {
		s.mu.Unlock()
		cancel()
		r.Text(500, "Traceback (most recent call last):\nValueError: Job with submission_id "+id+" already exists. Please use a different submission_id.")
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
	at := j.start
	env := map[string]string{"RAY_JOB_ID": j.id, "RAY_ADDRESS": r.M.PrivateIP.String() + ":6379"}
	code := 0
	if strings.Contains(j.entry, "cluster_resources") || strings.Contains(j.entry, "available_resources") {
		_, _ = fmt.Fprintf(j.out, "%s\tINFO worker.py:1942 -- Connected to Ray cluster. View the dashboard at \x1b[1m\x1b[32mhttp://%s:8265 \x1b[39m\x1b[22m\n{'CPU': %d.0, 'GPU': 8.0, 'memory': 1418310025216.0, 'object_store_memory': 200000000000.0, 'node:__internal_head__': 1.0, 'node:%[2]s': 1.0, 'accelerator_type:%[4]s': 8.0}\n",
			r.Now.Format("2006-01-02 15:04:05,000"), r.M.PrivateIP, r.M.CPUs, strings.Fields(r.M.GPUName)[1])
	} else {
		code = web.Run(ctx, r.Deps, r.Sess, j.entry, web.Cmd{Via: "ray job", Dir: "/tmp", Env: env, Out: j.out})
	}
	done := web.Sleep(ctx, 2300*time.Millisecond-time.Since(at)) // no job is over sooner than this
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
		status, msg = "PENDING", "Job has not started yet. It may be waiting for the runtime environment to be set up."
	}
	if !j.end.IsZero() {
		end, code = j.end.UnixMilli(), j.code
	}
	num := fmt.Sprintf("%02x000000", j.number)
	return web.O{"type", "SUBMISSION", "job_id", num, "submission_id", j.id, "driver_info", web.O{"id", num, "node_ip_address", r.M.PrivateIP.String(), "pid", itoa(1 + telemetry.JobOf(r.M).PID + 911*j.number)}, "status", status, "entrypoint", j.entry, "message", msg, "error_type", kind,
		"start_time", j.start.UnixMilli(), "end_time", end, "metadata", j.tag, "runtime_env", j.runtime, "driver_agent_http_address", "http://" + r.M.PrivateIP.String() + ":52365", "driver_node_id", rayNode(r.M), "driver_exit_code", code}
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

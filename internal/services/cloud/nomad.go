package cloud

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// nomadTask is a program of a job, on the machine or in a container.
type nomadTask struct {
	name, driver, container string
	out, err                web.Buffer

	mu           sync.Mutex
	begun, ended time.Time
	code         int
	cancel       func()
}

func (t *nomadTask) state() (begun, ended time.Time, code int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.begun, t.ended, t.code
}

// end notes how the task ended, if it had not.
func (t *nomadTask) end(at time.Time, code int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended.IsZero() {
		t.ended, t.code = at, code
	}
}

// nomadGroup is a group of tasks, with the one allocation that it has.
type nomadGroup struct {
	name, alloc string
	tasks       []*nomadTask
}

// nomadJob is a job, whole as the server has it. One that is in the list is never changed but replaced, for others read
// it without the lock.
type nomadJob struct {
	id, name, typ, eval string
	at                  time.Time
	index               int64
	stopped             bool
	raw                 web.O
	groups              []*nomadGroup
}

// running reports whether any of its tasks does.
func (j *nomadJob) running() bool {
	return slices.ContainsFunc(j.groups, func(g *nomadGroup) bool { return g.running() })
}

func (g *nomadGroup) running() bool {
	return slices.ContainsFunc(g.tasks, func(t *nomadTask) bool { _, ended, _ := t.state(); return ended.IsZero() })
}

// nomadEval is an evaluation: the server's thinking about where a job is to run. It outlives the job.
type nomadEval struct {
	id, why, job, typ string
	priority          any
	groups            []string
	at                time.Time
	index             int64
}

type nomadJobs struct {
	mu      sync.Mutex
	l       []*nomadJob
	evals   []nomadEval
	n       int64
	drained bool
}

// byName puts the fields of every object in the order of their names, which is how Nomad writes them.
func byName(v any) any {
	switch t := v.(type) {
	case web.A:
		out := make(web.A, len(t))
		for i, x := range t {
			out[i] = byName(x)
		}
		return out
	case web.O:
		m := map[string]any{}
		for i := 0; i+1 < len(t); i += 2 {
			m[t[i].(string)] = byName(t[i+1]) //nolint:forcetypeassert // the names are ours
		}
		return m
	}
	return v
}

// nomadOver lays what a client sent over what Nomad has when nothing is said.
func nomadOver(base web.O, sent any) web.O {
	out := slices.Clone(base)
	m, _ := sent.(map[string]any)
	for i := 0; i+1 < len(out); i += 2 {
		if v := m[out[i].(string)]; v != nil && v != "" { //nolint:forcetypeassert // the names are ours
			out[i+1] = v
		}
	}
	return out
}

var (
	nomadTaskBase = web.O{"Actions", nil, "Affinities", nil, "Artifacts", nil, "CSIPluginConfig", nil, "Config", nil, "Constraints", nil, "Consul", nil, "DispatchPayload", nil, "Driver", "", "Env", nil, "Identities", nil,
		"Identity", web.O{"Audience", web.A{"nomadproject.io"}, "ChangeMode", "", "ChangeSignal", "", "Env", false, "File", false, "Filepath", "", "Name", "default", "ServiceName", "", "TTL", 0},
		"KillSignal", "", "KillTimeout", 5000000000, "Kind", "", "Leader", false, "Lifecycle", nil, "LogConfig", web.O{"Disabled", false, "MaxFileSizeMB", 10, "MaxFiles", 10}, "Meta", nil, "Name", "", "Resources", nomadUses(100, 0, 300, 0), "RestartPolicy", nil,
		"ScalingPolicies", nil, "Schedule", nil, "Services", nil, "ShutdownDelay", 0, "Templates", nil, "User", "", "Vault", nil, "VolumeMounts", nil}
	nomadGroupBase = web.O{"Affinities", nil, "Constraints", nil, "Consul", nil, "Count", 1, "Disconnect", nil, "EphemeralDisk", web.O{"Migrate", false, "SizeMB", 300, "Sticky", false}, "MaxClientDisconnect", nil, "Meta", nil, "Migrate", nil, "Name", "", "Networks", nil,
		"PreventRescheduleOnLost", false, "ReschedulePolicy", nil, "RestartPolicy", nil, "Scaling", nil, "Services", nil, "ShutdownDelay", nil, "Spreads", nil, "StopAfterClientDisconnect", nil, "Tasks", nil, "Update", nil, "Volumes", nil}
	nomadJobBase = web.O{"Affinities", nil, "AllAtOnce", false, "Constraints", nil, "ConsulNamespace", "", "CreateIndex", 0, "Datacenters", web.A{"*"}, "DispatchIdempotencyToken", "", "Dispatched", false, "ID", "", "JobModifyIndex", 0, "Meta", nil, "ModifyIndex", 0, "Multiregion", nil,
		"Name", "", "Namespace", "default", "NodePool", "default", "NomadTokenID", "", "ParameterizedJob", nil, "ParentID", "", "Payload", nil, "Periodic", nil, "Priority", 50, "Region", "global", "Spreads", nil, "Stable", false, "Status", "", "StatusDescription", "", "Stop", false, "SubmitTime", 0,
		"TaskGroups", nil, "Type", "service", "UI", nil, "Update", web.O{"AutoPromote", false, "AutoRevert", false, "Canary", 0, "HealthCheck", "", "HealthyDeadline", 0, "MaxParallel", 0, "MinHealthyTime", 0, "ProgressDeadline", 0, "Stagger", 0}, "VaultNamespace", "", "Version", 0, "VersionTag", nil}
)

func nomadUses(cpu, disk, mem, most int) web.O {
	return web.O{"CPU", cpu, "Cores", 0, "Devices", nil, "DiskMB", disk, "IOPS", 0, "MemoryMB", mem, "MemoryMaxMB", most, "NUMA", nil, "Networks", nil, "SecretsMB", 0}
}

// nomadRead makes the job that a client sent whole, as the server keeps it.
func nomadRead(sent any) (web.O, []any) {
	job := nomadOver(nomadJobBase, sent)
	batch := web.Str(job, "Type") == "batch"
	restart := web.O{"Attempts", pick(batch, 3, 2), "Delay", 15000000000, "Interval", pick(batch, 86400000000000, 1800000000000), "Mode", "fail", "RenderTemplates", false}
	again := web.O{"Attempts", 1, "Delay", 5000000000, "DelayFunction", "constant", "Interval", 86400000000000, "MaxDelay", 0, "Unlimited", false}
	if !batch {
		again = web.O{"Attempts", 0, "Delay", 30000000000, "DelayFunction", "exponential", "Interval", 0, "MaxDelay", 3600000000000, "Unlimited", true}
	}
	groups := web.A{}
	sentGroups := web.List(sent, "TaskGroups")
	sentGroups = sentGroups[:min(len(sentGroups), 8)]
	for _, g := range sentGroups {
		tasks := web.A{}
		l := web.List(g, "Tasks")
		for _, t := range l[:min(len(l), 8)] {
			x := nomadOver(altered(nomadTaskBase, "RestartPolicy", restart), t)
			tasks = append(tasks, x.Set("Resources", nomadOver(nomadUses(100, 0, 300, 0), web.At(t, "Resources"))))
		}
		groups = append(groups, nomadOver(altered(nomadGroupBase, "ReschedulePolicy", again, "RestartPolicy", restart), g).Set("Tasks", tasks))
	}
	return job.Set("TaskGroups", groups), sentGroups
}

// events is the story of a task, as "nomad alloc status" tells it.
func (t *nomadTask) events() web.O {
	begun, ended, code := t.state()
	event := func(at time.Time, kind, say, msg string, details web.O, code int) web.O {
		return web.O{"Details", details, "DiskLimit", 0, "DisplayMessage", say, "DownloadError", "", "DriverError", "", "DriverMessage", "", "ExitCode", code, "FailedSibling", "", "FailsTask", false, "GenericSource", "", "KillError", "", "KillReason", "", "KillTimeout", 0, "Message", msg, "RestartReason", "", "SetupError", "", "Signal", 0, "StartDelay", 0, "TaskSignal", "", "TaskSignalReason", "", "Time", at.UnixNano(), "Type", kind, "ValidationError", "", "VaultError", ""}
	}
	l := web.A{event(begun, "Received", "Task received by client", "", web.O{}, 0), event(begun.Add(2*time.Millisecond), "Task Setup", "Building Task Directory", "Building Task Directory", web.O{"message", "Building Task Directory"}, 0),
		event(begun.Add(39*time.Millisecond), "Started", "Task started by client", "", web.O{}, 0)}
	var end any
	if !ended.IsZero() {
		l = append(l, event(ended, "Terminated", fmt.Sprintf("Exit Code: %d", code), "", web.O{"exit_code", fmt.Sprint(code), "signal", "0", "oom_killed", "false"}, code))
		end = ended.UTC().Format(time.RFC3339Nano)
	}
	return web.O{"Events", l, "Failed", code != 0, "FinishedAt", end, "LastRestart", nil, "Paused", "", "Restarts", 0, "StartedAt", begun.Add(39 * time.Millisecond).UTC().Format(time.RFC3339Nano), "State", pick(ended.IsZero(), "running", "dead")}
}

func (g *nomadGroup) status() (status, why string) {
	if g.running() {
		return "running", "Tasks are running"
	}
	for _, t := range g.tasks {
		if _, _, code := t.state(); code != 0 {
			return "failed", "Failed tasks"
		}
	}
	return "complete", "All tasks have completed"
}

// nomadContainer is what the driver asks of Docker for a task.
func nomadContainer(t any) web.O {
	c := web.At(t, "Config")
	args := web.Strs(c, "args")
	if s := web.Str(c, "command"); s != "" {
		args = append([]string{s}, args...)
	}
	var env []string
	if m, ok := web.At(t, "Env").(map[string]any); ok {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			env = append(env, k+"="+fmt.Sprint(m[k]))
		}
	}
	list := func(l []string) (out web.A) {
		for _, s := range l {
			out = append(out, s)
		}
		return out
	}
	binds := web.Strs(c, "volumes")
	mounts := append(web.List(c, "mount"), web.List(c, "mounts")...)
	for _, m := range mounts[:min(len(mounts), 16)] {
		if from := web.Str(m, "source"); from != "" {
			binds = append(binds, from+":"+web.Str(m, "target"))
		}
	}
	host := web.O{"Binds", list(binds), "Privileged", web.Bool(c, "privileged"), "NetworkMode", web.Str(c, "network_mode"), "PidMode", web.Str(c, "pid_mode"), "CapAdd", list(web.Strs(c, "cap_add"))}
	in := web.O{"Image", web.Str(c, "image"), "Cmd", list(args), "Env", list(env), "WorkingDir", web.Str(c, "work_dir"), "User", web.Str(t, "User"), "HostConfig", host}
	if l := web.Strs(c, "entrypoint"); len(l) > 0 {
		in = append(in, "Entrypoint", list(l))
	}
	return in
}

func nomad(d svc.Deps) *web.App {
	store := &web.PerSource[nomadJobs]{Max: 64}
	version, commit := d.Machine.Story.Release("nomad").Version, d.Machine.Story.Release("nomad").Commit
	gateway := d.Machine.Story.Name(story.Job, "inference")
	send := func(r *web.Req, code int, v any) { hashiSend(r, code, byName(v)) }
	index := func(r *web.Req) int64 {
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		return 400 + telemetry.Counter(r.M, "nomad/index", 0.001, r.Now) + s.n
	}
	jobs := func(r *web.Req) []*nomadJob {
		at := r.M.Boot.Add(6 * time.Minute)
		raw, _ := nomadRead(map[string]any{"ID": gateway, "Name": gateway, "Datacenters": []any{"dc1"}, "TaskGroups": []any{map[string]any{"Name": "main", "Tasks": []any{map[string]any{"Name": "envoy", "Driver": "docker", "Config": map[string]any{"image": "envoyproxy/envoy:v1.35.3"}}}}}})
		own := &nomadJob{id: gateway, name: gateway, typ: "service", eval: r.M.Seed.UUID("nomad/eval/" + gateway), at: at, index: 11, raw: raw, groups: []*nomadGroup{{name: "main", alloc: r.M.Seed.UUID("nomad/alloc/" + gateway), tasks: []*nomadTask{{name: "envoy", driver: "docker", begun: at}}}}}
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		l := append(slices.Clone(s.l), own)
		slices.SortStableFunc(l, func(a, b *nomadJob) int { return strings.Compare(a.id, b.id) })
		e := engines.For(r)
		for _, j := range l { // a container may have ended, or somebody stopped it
			for _, g := range j.groups {
				for _, t := range g.tasks {
					if t.container == "" {
						continue
					}
					if b := e.task(t.container); b != nil {
						if code, over := b.exit(); over {
							t.end(r.Now, code)
						}
					} else if _, ok := e.find(r, t.container); !ok {
						t.end(r.Now, 137)
					}
				}
			}
		}
		return slices.DeleteFunc(l, func(j *nomadJob) bool { return j != own && j.id == own.id }) // it is not theirs to change
	}
	status := func(j *nomadJob) string { return pick(j.running(), "running", "dead") }
	whole := func(j *nomadJob) web.O {
		return altered(j.raw, "CreateIndex", j.index, "JobModifyIndex", j.index, "ModifyIndex", j.index+3, "Status", status(j), "Stop", j.stopped, "SubmitTime", j.at.UnixNano())
	}
	summary := func(j *nomadJob) web.O {
		l := web.O{}
		for _, g := range j.groups {
			st, _ := g.status()
			n := func(s string) int { return pick(st == s, 1, 0) }
			l = append(l, g.name, web.O{"Complete", n("complete"), "Failed", n("failed"), "Lost", 0, "Queued", 0, "Running", n("running"), "Starting", 0, "Unknown", 0})
		}
		return web.O{"Children", web.O{"Dead", 0, "Pending", 0, "Running", 0}, "CreateIndex", j.index, "JobID", j.id, "ModifyIndex", j.index + 3, "Namespace", "default", "Summary", l}
	}
	stub := func(j *nomadJob) web.O {
		return web.O{"CreateIndex", j.index, "Datacenters", j.raw.Get("Datacenters"), "ID", j.id, "JobModifyIndex", j.index, "JobSummary", summary(j), "ModifyIndex", j.index + 3, "Multiregion", nil, "Name", j.name, "Namespace", "default", "NodePool", "default", "ParameterizedJob", false, "ParentID", "", "Periodic", j.raw.Get("Periodic") != nil,
			"Priority", j.raw.Get("Priority"), "Status", status(j), "StatusDescription", "", "Stop", j.stopped, "SubmitTime", j.at.UnixNano(), "Type", j.typ}
	}
	evaluation := func(v nomadEval) web.O {
		queued := web.O{}
		for _, g := range v.groups {
			queued = append(queued, g, 0)
		}
		return web.O{"CreateIndex", v.index, "CreateTime", v.at.UnixNano(), "ID", v.id, "JobID", v.job, "JobModifyIndex", v.index, "ModifyIndex", v.index + 2, "ModifyTime", v.at.Add(2 * time.Millisecond).UnixNano(), "Namespace", "default", "Priority", v.priority, "QueuedAllocations", queued, "SnapshotIndex", v.index, "Status", "complete", "TriggeredBy", v.why, "Type", v.typ}
	}
	thought := func(j *nomadJob, id, why string, at time.Time, index int64) nomadEval {
		v := nomadEval{id: id, why: why, job: j.id, typ: j.typ, priority: j.raw.Get("Priority"), at: at, index: index}
		for _, g := range web.List(plain(j.raw), "TaskGroups") {
			v.groups = append(v.groups, web.Str(g, "Name"))
		}
		return v
	}
	// evals are the evaluations of all jobs, or of one.
	evals := func(r *web.Req, job string) (l []nomadEval) {
		for _, j := range jobs(r) {
			if j.id == gateway {
				l = append(l, thought(j, j.eval, "job-register", j.at, j.index))
			}
		}
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		return slices.DeleteFunc(append(l, s.evals...), func(v nomadEval) bool { return job != "" && v.job != job })
	}
	// think adds an evaluation, and answers with it.
	think := func(r *web.Req, j *nomadJob, id, why string) nomadEval {
		v := thought(j, id, why, r.Now, index(r)+1)
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.n++; len(s.evals) >= 64 {
			s.evals = s.evals[1:]
		}
		s.evals = append(s.evals[:len(s.evals):len(s.evals)], v)
		return v
	}
	thinks := func(r *web.Req, v nomadEval, more ...any) {
		send(r, 200, append(web.O{"EvalCreateIndex", v.index, "EvalID", v.id, "Index", v.index, "JobModifyIndex", v.index, "KnownLeader", false, "LastContact", 0, "NextToken", ""}, more...))
	}
	// alloc is where a group runs. full is what is told of a single one.
	alloc := func(r *web.Req, j *nomadJob, g *nomadGroup, full bool) web.O {
		st, why := g.status()
		states, last := web.O{}, j.at
		for _, t := range g.tasks {
			states = append(states, t.name, t.events())
			if _, ended, _ := t.state(); ended.After(last) {
				last = ended
			}
		}
		o := web.O{"ClientDescription", why, "ClientStatus", st, "CreateIndex", j.index + 1, "CreateTime", j.at.Add(time.Millisecond).UnixNano(), "DesiredStatus", pick(j.stopped, "stop", "run"), "EvalID", j.eval, "ID", g.alloc, "JobID", j.id, "ModifyIndex", j.index + 3, "ModifyTime", last.UnixNano(), "Name", j.id + "." + g.name + "[0]", "Namespace", "default",
			"NodeID", r.M.Seed.UUID("nomad/node"), "NodeName", r.M.Hostname, "TaskGroup", g.name, "TaskStates", states}
		if !full {
			return o.With("DeploymentStatus", nil, "DesiredDescription", "", "DesiredTransition", web.O{"ForceReschedule", nil, "Migrate", nil, "NoShutdownDelay", nil, "Reschedule", nil}, "FollowupEvalID", "", "JobType", j.typ, "JobVersion", 0, "NextAllocation", "", "PreemptedAllocations", nil, "PreemptedByAllocation", "", "RescheduleTracker", nil)
		}
		uses, given, cycles := web.O{}, web.O{}, web.O{}
		for _, t := range g.tasks {
			uses, cycles = append(uses, t.name, nomadUses(100, 0, 300, 0)), append(cycles, t.name, nil)
			given = append(given, t.name, web.O{"Cpu", web.O{"CpuShares", 100, "ReservedCores", nil}, "Devices", nil, "Memory", web.O{"MemoryMB", 300, "MemoryMaxMB", 0}, "Networks", nil})
		}
		n := len(g.tasks)
		return o.With("AllocModifyIndex", j.index+1, "AllocatedResources", web.O{"Shared", web.O{"DiskMB", 300, "Networks", nil, "Ports", nil}, "TaskLifecycles", cycles, "Tasks", given}, "Job", whole(j), "NetworkStatus", web.O{"Address", "", "AddressIPv6", "", "DNS", nil, "InterfaceName", ""},
			"Metrics", web.O{"AllocationTime", 61000 + r.M.Seed.Int("nomad/time/"+g.alloc, 40000), "ClassExhausted", nil, "ClassFiltered", nil, "CoalescedFailures", 0, "ConstraintFiltered", nil, "DimensionExhausted", nil, "NodePool", "default", "NodesAvailable", web.O{"dc1", 1}, "NodesEvaluated", 1, "NodesExhausted", 0, "NodesFiltered", 0, "NodesInPool", 1, "QuotaExhausted", nil, "ResourcesExhausted", nil, "ScoreMetaData", nil, "Scores", nil},
			"Resources", nomadUses(100*n, 300, 300*n, 300*n), "SharedResources", nomadUses(0, 300, 0, 0), "SigningKeyID", r.M.Seed.UUID("nomad/key"), "TaskResources", uses)
	}

	// begin starts a task. Docker's are containers like any others on the machine, and the rest runs in the shared shell.
	begin := func(r *web.Req, j *nomadJob, g *nomadGroup, t any) *nomadTask {
		x := &nomadTask{name: event.Cut(web.Str(t, "Name"), 200), driver: event.Cut(web.Str(t, "Driver"), 40), begun: r.Now, out: web.Buffer{Max: 64 << 10}, err: web.Buffer{Max: 64 << 10}}
		for _, a := range web.List(t, "Artifacts") {
			r.Log(event.Event{Kind: event.Download, URL: event.Cut(web.Str(a, "GetterSource"), 2048), Data: map[string]any{"tool": "nomad", "outcome": "pretended"}})
		}
		c := web.At(t, "Config")
		if x.driver == "docker" || x.driver == "podman" {
			e := engines.For(r)
			if image := web.Str(c, "image"); image != "" {
				if _, have := e.image(r, image); !have {
					repo, tag := box.SplitImage(event.Cut(image, 300))
					r.Log(event.Event{Kind: event.Download, URL: "docker://" + repo + ":" + tag, Data: map[string]any{"outcome": "pretended", "tool": "nomad"}})
					e.change(r, func(l *box.Docker) { l.AddImage(box.NewImage(image)) })
				}
			}
			made, bad := e.create(r, x.name+"-"+g.alloc, plain(nomadContainer(t)), "nomad")
			if bad == nil {
				x.container = made.ID
				bad = e.start(r, made)
			}
			if bad != nil {
				x.end(r.Now, 127)
			}
			return x
		}
		src := web.Str(c, "command")
		if src != "" {
			src = web.Join(append([]string{src}, web.Strs(c, "args")...))
		}
		var why []string
		if x.driver == "raw_exec" {
			why = append(why, "raw_exec runs on the host")
		}
		logRun(r, src, why, map[string]any{"image": "", "driver": x.driver, "name": j.id, "tool": "nomad"})
		env := map[string]string{"NOMAD_ALLOC_ID": g.alloc, "NOMAD_JOB_ID": j.id, "NOMAD_JOB_NAME": j.name, "NOMAD_GROUP_NAME": g.name, "NOMAD_TASK_NAME": x.name, "NOMAD_DC": "dc1", "NOMAD_REGION": "global", "NOMAD_NAMESPACE": "default"}
		if m, ok := web.At(t, "Env").(map[string]any); ok {
			for k, v := range m {
				if len(env) < 64 {
					env[k] = fmt.Sprint(v)
				}
			}
		}
		stop, ok := box.Detach(r.Sess, func(ctx context.Context) {
			x.end(time.Now(), web.Run(ctx, r.Deps, r.Sess, src, web.Cmd{Via: "nomad job", Env: env, Out: &x.out, Err: &x.err}))
		})
		if x.cancel = stop; !ok || src == "" {
			x.end(r.Now, 1)
		}
		return x
	}
	halt := func(r *web.Req, j *nomadJob, groups ...*nomadGroup) {
		if groups == nil {
			groups = j.groups
		}
		for _, g := range groups {
			for _, t := range g.tasks {
				if t.cancel != nil {
					t.cancel()
				}
				if e := engines.For(r); t.container != "" {
					if c, ok := e.find(r, t.container); ok {
						e.stop(r, c, false)
					}
				}
				t.end(r.Now, 0)
			}
		}
	}
	// add puts a job in the list in place of what had its name.
	add := func(r *web.Req, j *nomadJob, purge bool) {
		i := index(r)
		s := store.For(r)
		s.mu.Lock()
		var old []*nomadJob
		s.l = slices.DeleteFunc(s.l, func(o *nomadJob) bool {
			if o.id == j.id && o != j {
				old = append(old, o)
			}
			return o.id == j.id
		})
		if s.n += 4; !purge {
			if j.index == 0 {
				j.index = i + 1
			}
			s.l = append(s.l, j)
		}
		if len(s.l) > 16 {
			old, s.l = append(old, s.l[0]), s.l[1:]
		}
		s.mu.Unlock()
		for _, o := range old {
			halt(r, o)
		}
	}
	// change puts a job that do has altered in the place of the one that is in the list, if it is there yet.
	change := func(r *web.Req, j *nomadJob, do func(*nomadJob)) bool {
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		i := slices.IndexFunc(s.l, func(o *nomadJob) bool { return o.id == j.id && o.eval == j.eval })
		if i < 0 {
			return false
		}
		n := *s.l[i]
		n.groups = slices.Clone(n.groups)
		do(&n)
		s.l[i] = &n
		return true
	}
	// again starts what a group runs from the beginning, in the allocation that is given.
	again := func(r *web.Req, j *nomadJob, g *nomadGroup, alloc string) {
		halt(r, j, g)
		for _, sent := range web.List(plain(j.raw), "TaskGroups") {
			if web.Str(sent, "Name") != g.name {
				continue
			}
			next := &nomadGroup{name: g.name, alloc: alloc}
			for _, t := range web.List(sent, "Tasks") {
				next.tasks = append(next.tasks, begin(r, j, next, t))
			}
			found := false
			change(r, j, func(j *nomadJob) {
				if i := slices.Index(j.groups, g); i >= 0 {
					j.groups[i], found = next, true
				}
			})
			if !found { // somebody else was faster
				halt(r, j, next)
			}
		}
	}
	bare := func(r *web.Req) { // what is not from the state has none of its headers
		for _, h := range []string{"X-Nomad-Index", "X-Nomad-Knownleader", "X-Nomad-Lastcontact"} {
			r.W.Del(h)
		}
	}
	early := func(r *web.Req, code int, msg string) { // an answer that comes before the state is read
		bare(r)
		if msg == "" {
			r.W.WriteHeader(code)
			return
		}
		r.Text(code, msg)
	}
	read := func(r *web.Req) (any, bool) {
		in, err := web.Parse(r.Body)
		if job := web.At(in, "Job"); err == nil && job != nil {
			job = web.At(r.In(), "Job") // with maps
			if web.Str(job, "ID") == "" {
				early(r, 400, "Job ID is missing")
				return nil, false
			}
			return job, true
		}
		msg := "Job must be specified"
		if x := jsonsize.Unmarshal(r.Body, new(any)); x != nil {
			msg = pick(len(r.Body) == 0, "EOF", x.Error())
		}
		early(r, 400, msg)
		return nil, false
	}
	submit := func(r *web.Req) {
		job, ok := read(r)
		if !ok {
			return
		}
		j := &nomadJob{id: event.Cut(web.Str(job, "ID"), 200), name: event.Cut(web.Str(job, "Name"), 200), typ: event.Cut(web.Str(job, "Type"), 20), eval: web.UUID(), at: r.Now}
		r.Command("run job "+j.id, map[string]any{"manifest": string(r.Body)})
		raw, groups := nomadRead(job)
		if len(groups) == 0 {
			r.Text(500, "1 error occurred:\n\t* Missing job task groups\n\n")
			return
		}
		if j.name == "" {
			j.name = j.id
			raw = raw.Set("Name", j.id)
		}
		if j.typ == "" {
			j.typ = "service"
		}
		if j.raw = raw; len(r.Body) > 32<<10 { // too much to keep for a source
			j.raw = altered(nomadJobBase, "ID", j.id, "Name", j.name, "Type", j.typ)
		}
		if j.id == gateway {
			r.Text(500, "Enforcing job modify index 0: job exists with conflicting job modify index: 11")
			return
		}
		add(r, j, false)
		think(r, j, j.eval, "job-register")
		for _, g := range groups {
			x := &nomadGroup{name: event.Cut(web.Str(g, "Name"), 200), alloc: web.UUID()}
			l := web.List(g, "Tasks")
			for _, t := range l[:min(len(l), 8)] {
				x.tasks = append(x.tasks, begin(r, j, x, t))
			}
			if !change(r, j, func(j *nomadJob) { j.groups = append(j.groups, x) }) {
				halt(r, j, x) // another job has taken its name since
			}
		}
		send(r, 200, web.O{"EvalID", j.eval, "EvalCreateIndex", j.index, "JobModifyIndex", j.index, "Warnings", "", "Index", j.index, "LastContact", 0, "KnownLeader", false, "NextToken", ""})
	}
	// plan says what a job would change, without running it.
	plan := func(r *web.Req) {
		job, ok := read(r)
		if !ok {
			return
		}
		id := web.Str(job, "ID")
		r.Command("plan job "+event.Cut(id, 200), map[string]any{"manifest": string(r.Body)})
		raw, _ := nomadRead(job)
		at, have := int64(0), false
		var was web.O
		for _, j := range jobs(r) {
			if j.id == id {
				at, have, was = j.index, true, j.raw
			}
		}
		same := have && web.Go.JSON(byName(raw)) == web.Go.JSON(byName(was))
		kind := pick(same, "None", pick(have, "Edited", "Added"))
		updates, groups := web.O{}, web.A{}
		for _, g := range web.List(plain(raw), "TaskGroups") {
			n := func(b bool) int { return pick(b, 1, 0) }
			name := web.Str(g, "Name")
			updates = append(updates, name, web.O{"Canary", 0, "DestructiveUpdate", n(have && !same), "Ignore", n(same), "InPlaceUpdate", 0, "Migrate", 0, "Place", n(!have), "Preemptions", 0, "Stop", 0})
			tasks := web.A{}
			for _, t := range web.List(g, "Tasks") {
				var fields any
				if !same {
					fields = web.A{web.O{"Annotations", nil, "Name", "Driver", "New", web.Str(t, "Driver"), "Old", "", "Type", "Added"}}
				}
				tasks = append(tasks, web.O{"Annotations", pick[any](same, nil, web.A{pick(have, "forces create/destroy update", "forces create")}), "Fields", fields, "Name", web.Str(t, "Name"), "Objects", nil, "Type", kind})
			}
			groups = append(groups, web.O{"Fields", nil, "Name", name, "Objects", nil, "Tasks", tasks, "Type", kind, "Updates", web.O{pick(same, "ignore", pick(have, "create/destroy update", "create")), 1}})
		}
		var diff any
		if web.Bool(r.In(), "Diff") {
			var fields any
			if !have {
				l := web.A{}
				for _, k := range []string{"AllAtOnce", "Dispatched", "Name", "Namespace", "NodePool", "Priority", "Region", "Stop", "Type"} {
					l = append(l, web.O{"Annotations", nil, "Name", k, "New", fmt.Sprint(raw.Get(k)), "Old", "", "Type", "Added"})
				}
				fields = l
			}
			diff = web.O{"Fields", fields, "ID", id, "Objects", nil, "TaskGroups", groups, "Type", kind}
		}
		send(r, 200, web.O{"Annotations", web.O{"DesiredTGUpdates", updates, "PreemptedAllocs", nil}, "CreatedEvals", nil, "Diff", diff, "FailedTGAllocs", nil, "Index", at, "JobModifyIndex", at, "NextPeriodicLaunch", nil, "Warnings", ""})
	}
	with := func(do func(*web.Req, *nomadJob)) web.Handler {
		return func(r *web.Req) {
			for _, j := range jobs(r) {
				if j.id == r.Arg("id") {
					do(r, j)
					return
				}
			}
			r.Text(404, "job not found")
		}
	}
	// byID wants a whole UUID, or the beginning of one.
	byID := func(what string, do web.Handler) web.Handler {
		return func(r *web.Req) {
			if len(r.Arg("id")) != 36 {
				early(r, 500, pick(what == "eval", "failed to lookup eval: ", "")+what+" lookup failed: index error: UUID must be 36 characters")
				return
			}
			do(r)
		}
	}
	// begins checks the prefix that a list was asked for.
	begins := func(r *web.Req, what string) (string, bool) {
		p := strings.ToLower(strings.ReplaceAll(r.Q("prefix"), "-", ""))
		if _, err := hex.DecodeString(p[:len(p)/2*2]); err != nil {
			early(r, 500, what+" lookup failed: index error: Invalid UUID: "+err.Error())
			return "", false
		}
		return p, true
	}
	fits := func(id, prefix string) bool { return strings.HasPrefix(strings.ReplaceAll(id, "-", ""), prefix) }
	inAlloc := func(do func(*web.Req, *nomadJob, *nomadGroup)) web.Handler {
		return byID("alloc", func(r *web.Req) {
			for _, j := range jobs(r) {
				for _, g := range j.groups {
					if g.alloc == r.Arg("id") {
						do(r, j, g)
						return
					}
				}
			}
			r.Text(404, "alloc not found")
		})
	}
	allocs := func(r *web.Req, keep func(*nomadJob, *nomadGroup) bool) web.A {
		l := web.A{}
		for _, j := range jobs(r) {
			for _, g := range j.groups {
				if keep(j, g) {
					l = append(l, alloc(r, j, g, false))
				}
			}
		}
		return l
	}
	taskOf := func(r *web.Req, g *nomadGroup) *nomadTask {
		n := r.Q("task")
		for _, t := range g.tasks {
			if t.name == n || n == "" && len(g.tasks) == 1 {
				return t
			}
		}
		early(r, 400, "unknown task name \""+event.Cut(n, 200)+"\"")
		return nil
	}
	// written is what a task has said so far on one of its streams.
	written := func(r *web.Req, t *nomadTask, stderr bool) string {
		if t.container != "" {
			if b := engines.For(r).task(t.container); b != nil {
				if b.tty {
					return b.out.String()
				}
				return unframe(choose(b.out.String(), false, pick(stderr, "2", "1")))
			}
			return ""
		}
		if t.driver == "docker" && !stderr {
			return "[" + t.begun.UTC().Format("2006-01-02 15:04:05.000") + "][1][info][main] [source/server/server.cc:436] initializing epoch 0 (base id=0, hot restart version=11.104)\n"
		}
		return pick(stderr, t.err.String(), t.out.String())
	}
	logs := func(r *web.Req, _ *nomadJob, g *nomadGroup) {
		t := taskOf(r, g)
		if t == nil {
			return
		}
		stderr := r.Q("type") == "stderr"
		name, sent := "alloc/logs/"+t.name+"."+pick(stderr, "stderr", "stdout")+".0", 0
		part := func(s string) string {
			if r.Q("plain") == "true" {
				return s
			}
			return web.Go.JSON(web.O{"Data", base64.StdEncoding.EncodeToString([]byte(s)), "File", name, "Offset", sent + len(s)})
		}
		s := written(r, t, stderr)
		if r.Q("follow") != "true" {
			if s == "" {
				r.Text(200, "")
				return
			}
			r.Text(200, part(s))
			return
		}
		r.Idle(0)
		if !r.Stream("text/plain; charset=utf-8", "") {
			return
		}
		ctx := r.Watch()
		for {
			if s := written(r, t, stderr); len(s) > sent {
				if !r.Stream("", part(s[sent:])) {
					return
				}
				sent = len(s)
			}
			if !web.Sleep(ctx, 250*time.Millisecond) || web.Pace == 0 {
				return
			}
		}
	}
	// exec is "nomad alloc exec": a terminal in the task, over a WebSocket with a small protocol of its own in JSON.
	exec := func(r *web.Req, _ *nomadJob, g *nomadGroup) {
		t := taskOf(r, g)
		if t == nil {
			return
		}
		var args []string
		if json.Unmarshal([]byte(r.Q("command")), &args) != nil || len(args) == 0 || len(args) > 256 {
			early(r, 400, "missing command")
			return
		}
		r.Idle(0)
		ws := r.Upgrade()
		if ws == nil {
			return
		}
		ctx, gone := context.WithTimeout(r.Context(), taskLife)
		defer gone()
		in, typed := io.Pipe()
		r.Sess.Go(func() {
			defer gone()
			for {
				_, p, err := ws.Read(ctx)
				if err != nil {
					_ = typed.Close()
					return
				}
				m, _ := web.Parse(p)
				if b, _ := base64.StdEncoding.DecodeString(web.Str(m, "stdin", "data")); len(b) > 0 {
					_, _ = typed.Write(b)
				}
				if web.Bool(m, "stdin", "close") {
					_ = typed.Close()
				}
			}
		})
		var mu sync.Mutex
		say := func(o web.O) error {
			mu.Lock()
			defer mu.Unlock()
			return ws.Write(ctx, websocket.MessageText, []byte(web.Go.JSON(o)))
		}
		stream := func(name string) io.Writer {
			return writer(func(p []byte) error {
				return say(web.O{name, web.O{"data", base64.StdEncoding.EncodeToString(p)}})
			})
		}
		tty := r.Q("tty") == "true"
		code := 0
		if c, ok := engines.For(r).find(r, t.container); ok && t.container != "" {
			code = open(r, c).Exec(ctx, shell.Options{Sess: r.Sess, TTY: tty, Cols: 80, Rows: 24, Stdin: in, Stdout: stream("stdout"), Stderr: stream("stderr"), Paced: true,
				OnCommand: func(e *event.Event) bool { e.Data["via"] = "nomad exec"; return true }}, "", args)
		} else {
			sh := shell.New(shell.Options{Deps: r.Deps, Sess: r.Sess, User: "root", TTY: tty, Cols: 80, Rows: 24, Stdin: in, Stdout: stream("stdout"), Stderr: stream("stderr"), Paced: true,
				OnCommand: func(e *event.Event) bool { e.Data["via"] = "nomad exec"; return true }})
			if len(args) == 1 && box.IsShell(args[0]) {
				code = sh.Interactive(ctx)
			} else {
				code = sh.Run(ctx, web.Join(args))
			}
		}
		_ = say(web.O{"exited", true, "result", web.O{"exit_code", code}})
		_ = ws.Close(websocket.StatusNormalClosure, "")
	}
	node := func(r *web.Req, full bool) web.O {
		s := store.For(r)
		s.mu.Lock()
		drained := s.drained
		s.mu.Unlock()
		seen := r.M.Boot.Add(95 * time.Second).UTC().Format(time.RFC3339Nano)
		driver := func(ok bool, why string, attr web.O) web.O {
			return web.O{"Attributes", attr, "Detected", ok, "HealthDescription", why, "Healthy", ok, "UpdateTime", seen}
		}
		o := web.O{"CreateIndex", 7, "Datacenter", "dc1", "Drivers", web.O{"docker", driver(true, "Healthy", web.O{"driver.docker", "true", "driver.docker.version", r.M.Versions.Docker, "driver.docker.privileged.enabled", "true", "driver.docker.volumes.enabled", "true"}), "exec", driver(true, "Healthy", web.O{"driver.exec", "true"}),
			"java", driver(false, "", web.O{}), "qemu", driver(false, "", web.O{}), "raw_exec", driver(true, "Healthy", web.O{"driver.raw_exec", "true"})}, "HostVolumes", web.O{}, "ID", r.M.Seed.UUID("nomad/node"), "LastDrain", nil, "ModifyIndex", 9, "Name", r.M.Hostname, "NodeClass", "gpu", "NodePool", "default", "SchedulingEligibility", pick(drained, "ineligible", "eligible"), "Status", "ready", "StatusDescription", ""}
		if !full {
			return o.With("Address", r.M.PrivateIP.String(), "Drain", drained, "Version", version)
		}
		return o.With("Attributes", web.O{"cpu.arch", "amd64", "cpu.numcores", fmt.Sprint(r.M.CPUs), "driver.docker", "1", "driver.raw_exec", "1", "kernel.name", "linux", "kernel.version", r.M.Versions.Kernel, "nomad.version", version, "os.name", "ubuntu", "os.version", "24.04", "unique.hostname", r.M.Hostname, "unique.network.ip-address", r.M.PrivateIP.String()},
			"HTTPAddr", r.M.PrivateIP.String()+":4646", "DrainStrategy", nil, "Events", nil, "Links", web.O{}, "Meta", web.O{}, "NodeResources", web.O{"Devices", web.A{web.O{"Vendor", "nvidia", "Type", "gpu", "Name", r.M.GPUName, "Count", 8}}}, "StatusUpdatedAt", r.M.Boot.Add(97*time.Second).Unix(), "TLSEnabled", false)
	}
	member := func(r *web.Req) web.O {
		ip := r.M.PrivateIP.String()
		return web.O{"Addr", ip, "DelegateCur", 4, "DelegateMax", 5, "DelegateMin", 2, "Name", r.M.Hostname + ".global", "Port", 4648, "ProtocolCur", 2, "ProtocolMax", 5, "ProtocolMin", 1, "Status", "alive", "Tags", web.O{"bootstrap", "1", "build", version, "dc", "dc1", "expect", "1", "id", r.M.Seed.UUID("nomad/server"), "port", "4647", "raft_vsn", "3", "region", "global", "revision", commit, "role", "nomad", "rpc_addr", ip, "vsn", "1"}}
	}
	none := func(r *web.Req) { send(r, 200, web.A{}) }
	return &web.App{Front: "nomad/" + version, Style: hashiStyle, MaxBody: 1 << 20, Headers: [][2]string{{"Vary", "Accept-Encoding"}},
		Before: func(r *web.Req) bool {
			if strings.HasPrefix(r.URL.Path, "/v1/") {
				r.W.Set("X-Nomad-Index", fmt.Sprint(index(r)))
				r.W.Set("X-Nomad-Knownleader", "true")
				r.W.Set("X-Nomad-Lastcontact", "0")
			}
			return true
		},
		Missing: func(r *web.Req) { early(r, 404, "") }, WrongMethod: func(r *web.Req) { early(r, 405, "Invalid method") },
		Routes: []web.Route{
			web.On("", "/", func(r *web.Req) { r.Redirect(307, "/ui/") }), web.On("", "/ui", func(r *web.Req) { r.Redirect(301, "/ui/") }),
			web.On("", "/ui/{x...}", func(r *web.Req) { r.Bare(200, "<html><p>Nomad UI is disabled</p></html>") }), // whose scripts we have not
			web.On("GET", "/v1/agent/self", func(r *web.Req) {
				last := fmt.Sprint(index(r))
				addr := r.M.PrivateIP.String() + ":4647"
				send(r, 200, web.O{"config", web.O{"ACL", web.O{"Enabled", false, "PolicyTTL", 30000000000, "ReplicationToken", "", "RoleTTL", 30000000000, "TokenMaxExpirationTTL", 0, "TokenMinExpirationTTL", 0, "TokenTTL", 30000000000}, "Datacenter", "dc1", "Region", "global", "Name", r.M.Hostname, "DataDir", "/opt/nomad/data", "BindAddr", "0.0.0.0", "EnableDebug", false, "Client", web.O{"Enabled", true}, "Server", web.O{"Enabled", true}, "Plugins", web.A{web.O{"Name", "raw_exec", "Config", web.O{"enabled", true}}}, "Version", web.O{"BuildDate", built["nomad"][version][0], "Revision", commit, "Version", version, "VersionMetadata", "", "VersionPrerelease", ""}},
					"member", member(r), "stats", web.O{"client", web.O{"heartbeat_ttl", (10*time.Second + time.Duration(r.M.Story.Gauge("nomad/ttl", 0, 9.9e9, r.Now.Truncate(15*time.Second)))).String(), "known_servers", addr, "last_heartbeat", fmt.Sprintf("%d.%06dms", 2+r.Now.Second()%11, r.Now.Nanosecond()/1000), "node_id", r.M.Seed.UUID("nomad/node"), "num_allocations", fmt.Sprint(len(allocs(r, func(_ *nomadJob, g *nomadGroup) bool { return g.running() })))},
						"nomad", web.O{"bootstrap", "true", "known_regions", "1", "leader", "true", "leader_addr", addr, "server", "true"},
						"raft", web.O{"applied_index", last, "commit_index", last, "fsm_pending", "0", "last_contact", "0", "last_log_index", last, "last_log_term", "4", "last_snapshot_index", "0", "last_snapshot_term", "0", "latest_configuration", "[{Suffrage:Voter ID:" + r.M.Seed.UUID("nomad/server") + " Address:" + addr + "}]", "latest_configuration_index", "0", "num_peers", "0", "protocol_version", "3", "protocol_version_max", "3", "protocol_version_min", "0", "snapshot_version_max", "1", "snapshot_version_min", "0", "state", "Leader", "term", "4"}}})
			}),
			web.On("GET", "/v1/agent/members", func(r *web.Req) {
				send(r, 200, web.O{"Members", web.A{member(r)}, "ServerDC", "dc1", "ServerName", r.M.Hostname, "ServerRegion", "global"})
			}),
			web.On("GET", "/v1/agent/servers", func(r *web.Req) { send(r, 200, web.A{r.M.PrivateIP.String() + ":4647"}) }),
			web.On("GET", "/v1/agent/health", func(r *web.Req) {
				ok := web.O{"message", "ok", "ok", true}
				send(r, 200, web.O{"client", ok, "server", ok})
			}),
			web.On("GET", "/v1/status/leader", func(r *web.Req) { send(r, 200, r.M.PrivateIP.String()+":4647") }),
			web.On("GET", "/v1/status/peers", func(r *web.Req) { send(r, 200, web.A{r.M.PrivateIP.String() + ":4647"}) }),
			web.On("GET", "/v1/operator/raft/configuration", func(r *web.Req) {
				send(r, 200, web.O{"Index", 0, "Servers", web.A{web.O{"Address", r.M.PrivateIP.String() + ":4647", "ID", r.M.Seed.UUID("nomad/server"), "Leader", true, "Node", r.M.Hostname + ".global", "RaftProtocol", "3", "Voter", true}}})
			}),
			web.On("GET", "/v1/operator/scheduler/configuration", func(r *web.Req) {
				send(r, 200, web.O{"Index", 5, "KnownLeader", true, "LastContact", 0, "NextToken", "", "SchedulerConfig", web.O{"CreateIndex", 5, "MemoryOversubscriptionEnabled", false, "ModifyIndex", 5, "PauseEvalBroker", false, "PreemptionConfig", web.O{"BatchSchedulerEnabled", false, "ServiceSchedulerEnabled", false, "SysBatchSchedulerEnabled", false, "SystemSchedulerEnabled", true}, "RejectJobRegistration", false, "SchedulerAlgorithm", "binpack"}})
			}),
			web.On("GET", "/v1/operator/autopilot/health", func(r *web.Req) {
				id := r.M.Seed.UUID("nomad/server")
				bare(r)
				hashiSend(r, 200, web.O{"FailureTolerance", 0, "Healthy", true, "Leader", id, "Servers", web.A{web.O{"LastContact", "0s", "ID", id, "Name", r.M.Hostname + ".global", "Address", r.M.PrivateIP.String() + ":4647", "SerfStatus", "alive", "Version", version, "Leader", true, "LastTerm", 4, "LastIndex", index(r), "Healthy", true, "Voter", true, "StableSince", r.M.Boot.Add(96 * time.Second).UTC().Format(time.RFC3339)}}, "Voters", web.A{id}})
			}),
			web.On("GET", "/v1/operator/autopilot/configuration", func(r *web.Req) {
				bare(r)
				hashiSend(r, 200, web.O{"LastContactThreshold", "200ms", "ServerStabilizationTime", "10s", "CleanupDeadServers", true, "MaxTrailingLogs", 250, "MinQuorum", 0, "EnableRedundancyZones", false, "DisableUpgradeMigration", false, "EnableCustomUpgrades", false, "CreateIndex", 4, "ModifyIndex", 4})
			}),
			web.On("GET", "/v1/operator/license", func(r *web.Req) { early(r, 204, "") }),
			web.On("PUT", "/v1/system/gc", func(r *web.Req) {
				r.Command("system gc", nil)
				s := store.For(r)
				s.mu.Lock()
				s.l = slices.DeleteFunc(s.l, func(j *nomadJob) bool { return !j.running() })
				s.mu.Unlock()
				early(r, 200, "")
			}),
			web.On("PUT", "/v1/system/reconcile/summaries", func(r *web.Req) { early(r, 200, "") }),
			web.On("PUT,POST", "/v1/node/{id}/{what}", byID("node", func(r *web.Req) {
				if r.Arg("id") != r.M.Seed.UUID("nomad/node") || r.Arg("what") != "drain" && r.Arg("what") != "eligibility" {
					r.Text(404, "node not found")
					return
				}
				r.Command(r.Arg("what")+" of node "+r.Arg("id")[:8], map[string]any{"body": event.Cut(string(r.Body), 2048)})
				s := store.For(r)
				s.mu.Lock()
				s.drained = web.At(r.In(), "DrainSpec") != nil || web.Str(r.In(), "Eligibility") == "ineligible"
				s.n++
				s.mu.Unlock()
				send(r, 200, web.O{"EvalCreateIndex", 0, "EvalIDs", nil, "Index", index(r), "KnownLeader", false, "LastContact", 0, "NextToken", "", "NodeModifyIndex", index(r)})
			})),
			web.On("GET", "/v1/regions", func(r *web.Req) { send(r, 200, web.A{"global"}) }),
			web.On("GET", "/v1/nodes", func(r *web.Req) {
				p, ok := begins(r, "node")
				if !ok {
					return
				}
				l := web.A{}
				if fits(r.M.Seed.UUID("nomad/node"), p) {
					l = append(l, node(r, false))
				}
				send(r, 200, l)
			}),
			web.On("GET", "/v1/node/pools", func(r *web.Req) {
				pool := func(name, say string) web.O {
					return web.O{"CreateIndex", 1, "Description", say, "Hash", nil, "Meta", nil, "ModifyIndex", 1, "Name", name, "SchedulerConfiguration", nil}
				}
				send(r, 200, web.A{pool("all", "Node pool with all nodes in the cluster."), pool("default", "Default node pool.")})
			}),
			web.On("GET", "/v1/node/{id}", byID("node", func(r *web.Req) {
				if r.Arg("id") != r.M.Seed.UUID("nomad/node") {
					r.Text(404, "node not found")
					return
				}
				send(r, 200, node(r, true))
			})),
			web.On("GET", "/v1/node/{id}/allocations", byID("node", func(r *web.Req) {
				l := web.A{}
				for _, j := range jobs(r) {
					for _, g := range j.groups {
						if r.Arg("id") == r.M.Seed.UUID("nomad/node") {
							l = append(l, alloc(r, j, g, true))
						}
					}
				}
				send(r, 200, l)
			})),
			web.On("GET", "/v1/evaluations", func(r *web.Req) {
				p, ok := begins(r, "eval")
				if !ok {
					return
				}
				l := web.A{}
				for _, v := range evals(r, "") {
					if fits(v.id, p) {
						l = append(l, evaluation(v))
					}
				}
				send(r, 200, l)
			}),
			web.On("GET", "/v1/evaluation/{id}", byID("eval", func(r *web.Req) {
				for _, v := range evals(r, "") {
					if v.id == r.Arg("id") {
						send(r, 200, evaluation(v))
						return
					}
				}
				r.Text(404, "eval not found")
			})),
			web.On("GET", "/v1/evaluation/{id}/allocations", func(r *web.Req) {
				send(r, 200, allocs(r, func(j *nomadJob, _ *nomadGroup) bool { return j.eval == r.Arg("id") }))
			}),
			web.On("GET", "/v1/allocation/{id}", inAlloc(func(r *web.Req, j *nomadJob, g *nomadGroup) { send(r, 200, alloc(r, j, g, true)) })),
			web.On("GET", "/v1/allocations", func(r *web.Req) {
				if p, ok := begins(r, "alloc"); ok {
					send(r, 200, allocs(r, func(_ *nomadJob, g *nomadGroup) bool { return fits(g.alloc, p) }))
				}
			}),
			web.On("GET", "/v1/acl/{x...}", func(r *web.Req) { early(r, 400, "ACL support disabled") }),
			web.On("GET", "/v1/jobs", func(r *web.Req) {
				l := web.A{}
				for _, j := range jobs(r) {
					if strings.HasPrefix(j.id, r.Q("prefix")) {
						l = append(l, stub(j))
					}
				}
				send(r, 200, l)
			}),
			web.On("PUT,POST", "/v1/jobs", submit), web.On("PUT,POST", "/v1/job/{x}", submit), web.On("PUT,POST", "/v1/job/{id}/plan", plan),
			web.On("PUT,POST", "/v1/validate/job", func(r *web.Req) {
				if _, ok := read(r); ok {
					send(r, 200, web.O{"DriverConfigValidated", true, "Error", "", "ValidationErrors", nil, "Warnings", ""})
				}
			}),
			web.On("PUT,POST", "/v1/search", func(r *web.Req) {
				p, what := web.Str(r.In(), "Prefix"), web.Str(r.In(), "Context")
				found := web.O{}
				for _, k := range []string{"allocs", "evals", "jobs", "nodes"} {
					if what != k && what != "all" && what != "" {
						continue
					}
					l := web.A{}
					for _, j := range jobs(r) {
						ids := map[string][]string{"jobs": {j.id}}[k]
						for _, v := range evals(r, j.id) {
							if k == "evals" {
								ids = append(ids, v.id)
							}
						}
						for _, g := range j.groups {
							if k == "allocs" {
								ids = append(ids, g.alloc)
							}
						}
						for _, id := range ids {
							if strings.HasPrefix(id, p) {
								l = append(l, id)
							}
						}
					}
					if id := r.M.Seed.UUID("nomad/node"); k == "nodes" && strings.HasPrefix(id, p) {
						l = append(l, id)
					}
					found = append(found, k, l)
				}
				cut := web.O{}
				for i := 0; i < len(found); i += 2 {
					cut = append(cut, found[i], false)
				}
				send(r, 200, web.O{"Index", index(r), "KnownLeader", true, "LastContact", 0, "Matches", found, "NextToken", "", "Truncations", cut})
			}),
			web.On("GET", "/v1/job/{id}", with(func(r *web.Req, j *nomadJob) { send(r, 200, whole(j)) })),
			web.On("DELETE", "/v1/job/{id}", with(func(r *web.Req, j *nomadJob) {
				r.Command("stop job "+j.id, nil)
				v := think(r, j, web.UUID(), "job-deregister")
				if j.id != gateway {
					halt(r, j)
					o := *j
					o.stopped = true
					add(r, &o, r.Q("purge") == "true")
				}
				thinks(r, v, "VolumeEvalID", "", "VolumeEvalIndex", 0)
			})),
			web.On("PUT,POST", "/v1/job/{id}/evaluate", func(r *web.Req) {
				for _, j := range jobs(r) {
					if j.id == r.Arg("id") {
						thinks(r, think(r, j, web.UUID(), "job-register"))
						return
					}
				}
				early(r, 500, "job not found")
			}),
			web.On("PUT,POST", "/v1/allocation/{id}/stop", inAlloc(func(r *web.Req, j *nomadJob, g *nomadGroup) {
				r.Command("stop allocation "+g.alloc, nil)
				v := think(r, j, web.UUID(), "alloc-stop")
				if j.id != gateway {
					again(r, j, g, web.UUID())
				}
				send(r, 200, web.O{"EvalID", v.id, "Index", v.index})
			})),
			web.On("PUT,POST", "/v1/client/allocation/{id}/restart", inAlloc(func(r *web.Req, j *nomadJob, g *nomadGroup) {
				if j.stopped || !g.running() {
					early(r, 500, "restart of an alloc that should not run")
					return
				}
				r.Command("restart allocation "+g.alloc, nil)
				if j.id != gateway {
					again(r, j, g, g.alloc)
				}
				send(r, 200, web.O{"Index", 0})
			})),
			web.On("GET", "/v1/job/{id}/allocations", with(func(r *web.Req, j *nomadJob) {
				send(r, 200, allocs(r, func(o *nomadJob, _ *nomadGroup) bool { return o.id == j.id }))
			})),
			web.On("GET", "/v1/job/{id}/evaluations", with(func(r *web.Req, j *nomadJob) {
				l := web.A{}
				for _, v := range evals(r, j.id) {
					l = append(l, evaluation(v))
				}
				send(r, 200, l)
			})),
			web.On("GET", "/v1/job/{id}/summary", with(func(r *web.Req, j *nomadJob) { send(r, 200, summary(j)) })),
			web.On("GET", "/v1/job/{id}/versions", with(func(r *web.Req, j *nomadJob) {
				send(r, 200, web.O{"Diffs", nil, "Index", j.index + 3, "KnownLeader", true, "LastContact", 0, "NextToken", "", "Versions", web.A{whole(j)}})
			})),
			web.On("GET", "/v1/job/{id}/deployments", none), web.On("GET", "/v1/job/{id}/deployment", func(r *web.Req) { send(r, 200, nil) }), web.On("GET", "/v1/deployments", none),
			web.On("GET", "/v1/client/fs/logs/{id}", inAlloc(logs)),
			web.On("GET", "/v1/client/fs/{what}/{id}", inAlloc(func(r *web.Req, j *nomadJob, g *nomadGroup) {
				at := j.at.UTC().Format(time.RFC3339Nano)
				entry := func(name string, dir bool, size int) web.O {
					return web.O{"ContentType", pick(dir, "application/octet-stream", "text/plain; charset=utf-8"), "FileMode", pick(dir, "drwxrwxrwx", "-rw-r--r--"), "IsDir", dir, "ModTime", at, "Name", name, "Size", size}
				}
				// The tree of an allocation, without what the tasks themselves write.
				p := strings.Trim(path.Clean("/"+r.Q("path")), "/")
				dirs := map[string]web.A{"": {entry("alloc", true, 22)}, "alloc": {entry("data", true, 6), entry("logs", true, 42), entry("tmp", true, 6)}, "alloc/data": {}, "alloc/tmp": {}, "alloc/logs": {}}
				files := map[string]string{}
				for _, t := range g.tasks {
					dirs[""] = append(dirs[""], entry(t.name, true, 68))
					dirs[t.name] = web.A{entry("alloc", true, 22), entry("local", true, 6), entry("private", true, 6), entry("secrets", true, 60), entry("tmp", true, 6)}
					for _, stream := range []string{"stderr", "stdout"} {
						files["alloc/logs/"+t.name+"."+stream+".0"] = written(r, t, stream == "stderr")
						dirs["alloc/logs"] = append(dirs["alloc/logs"], entry(t.name+"."+stream+".0", false, len(files["alloc/logs/"+t.name+"."+stream+".0"])))
					}
				}
				list, isDir := dirs[p]
				text, isFile := files[p]
				bare(r)
				switch what := r.Arg("what"); {
				case !isDir && !isFile:
					r.Text(404, "stat /opt/nomad/data/alloc/"+g.alloc+"/"+event.Cut(p, 200)+": no such file or directory")
				case what == "ls" && isDir:
					for i, x := range list {
						list[i] = x.(web.O)[2:] //nolint:forcetypeassert // made above, and without the type here
					}
					send(r, 200, list)
				case what == "stat":
					send(r, 200, entry(path.Base("/"+p), isDir, pick(isDir, 22, len(text))))
				case what == "cat" || what == "readat":
					r.Text(200, text)
				case what == "stream":
					r.Text(200, web.Go.JSON(web.O{"Data", base64.StdEncoding.EncodeToString([]byte(text)), "File", p, "Offset", len(text)}))
				default:
					r.Text(500, "failed")
				}
			})),
			web.On("GET", "/v1/client/allocation/{id}/stats", inAlloc(func(r *web.Req, _ *nomadJob, g *nomadGroup) {
				uses := func(n int) web.O {
					rss := 0
					if g.running() {
						rss = n * (6<<20 + r.M.Seed.Int("nomad/rss/"+g.alloc, 9<<20))
					}
					return web.O{"CpuStats", web.O{"Measured", web.A{"System Mode", "User Mode", "Percent"}, "Percent", 0, "SystemMode", 0, "ThrottledPeriods", 0, "ThrottledTime", 0, "TotalTicks", 0, "UserMode", 0}, "DeviceStats", web.A{}, "MemoryStats", web.O{"Cache", 0, "KernelMaxUsage", 0, "KernelUsage", 0, "MappedFile", 0, "MaxUsage", 0, "Measured", web.A{"RSS", "Swap"}, "RSS", rss, "Swap", 0, "Usage", 0}}
				}
				tasks := web.O{}
				for _, t := range g.tasks {
					tasks = append(tasks, t.name, web.O{"Pids", web.O{}, "ResourceUsage", uses(1), "Timestamp", r.Now.UnixNano()})
				}
				send(r, 200, web.O{"ResourceUsage", uses(len(g.tasks)), "Tasks", tasks, "Timestamp", r.Now.UnixNano()})
			})),
			web.On("GET", "/v1/client/allocation/{id}/exec", inAlloc(exec)),
			web.On("GET", "/v1/vars", none), web.On("GET", "/v1/services", none), web.On("GET", "/v1/plugins", none), web.On("GET", "/v1/volumes", none), web.On("GET", "/v1/scaling/policies", none),
			web.On("GET", "/v1/namespaces", func(r *web.Req) {
				send(r, 200, web.A{web.O{"Capabilities", nil, "ConsulConfiguration", nil, "CreateIndex", 1, "Description", "Default shared namespace", "Hash", "C7UbjDwBK0dK8wQq7Izg7SJIzaV+lIo2X7wRtzY3pSw=", "Meta", nil, "ModifyIndex", 1, "Name", "default", "NodePoolConfiguration", nil, "Quota", "", "VaultConfiguration", nil}})
			}),
		}}
}

// plain is v as it is after JSON, for what was put together here.
func plain(v web.O) (out any) { _ = json.Unmarshal([]byte(web.Go.JSON(byName(v))), &out); return out }

// writer is an io.Writer that hands each piece on.
type writer func([]byte) error

func (f writer) Write(p []byte) (int, error) {
	if err := f(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

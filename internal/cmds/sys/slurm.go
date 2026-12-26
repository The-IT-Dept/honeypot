package sys

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The scheduler of the site: its queue is the pretend one of package world with what this source submitted. A job runs on
// the node that it was given, as a login there would, and leaves its output where it was submitted.

func init() {
	const lost = "Unable to contact slurm controller (connect failure)"
	bin(controlled(sinfo, "slurm_load_partitions: "+lost), "sinfo")
	bin(controlled(squeue, "slurm_load_jobs error: "+lost), "squeue")
	bin(controlled(sbatch, "sbatch: error: Batch job submission failed: "+lost), "sbatch")
	bin(controlled(srun, "srun: error: Unable to allocate resources: "+lost), "srun")
	bin(controlled(srun, "salloc: error: Job submit/allocate failed: "+lost), "salloc")
	bin(controlled(scancel, "scancel: error: slurm_kill_jobs2 failed: "+lost), "scancel")
	bin(controlled(scontrol, "slurm_load_ctl_conf error: "+lost), "scontrol")
	bin(controlled(sacct, "sacct: error: slurm_persist_conn_open_without_init: failed to open persistent connection to host:‹head›:6819: No route to host\nsacct: error: Sending PersistInit msg: No route to host\nsacct: error: Problem talking to the database: No route to host"), "sacct")
}

// controlled is a command that says lost while the head node, on which the controller runs, is away.
func controlled(f shell.Command, lost string) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		head := box.Home(p.Deps).Machine.Story.Host("head")
		switch {
		case p.Sess == nil || box.NoRoute(p.Deps, sourceOf(p), head) == "" || slices.Contains(p.Args, "-V") || slices.Contains(p.Args, "--version"):
			return f(ctx, p)
		case len(p.Args) > 0 && p.Args[0] == "ping":
			put(p, "Slurmctld(primary) at "+head+" is DOWN\n")
			return 1
		case p.Sleep(ctx, 3*time.Second):
			warn(p, "%s", strings.ReplaceAll(lost, "‹head›", head))
		}
		return 1
	}
}

const slurmVersion = "slurm-wlm 23.11.4\n"

// batchJob is one that a visitor submitted.
type batchJob struct {
	ID         int
	Name, User string
	UID        int
	Dir, Out   string
	Command    string
	Want, GPUs int
	Pinned     bool // to nodes that it named
	Nodes      []string
	At         int64
	Start, End int64
	Exit       int
	Cancelled  bool
	Step       bool // of srun or salloc
}

const (
	maxJobs  = 48
	maxBatch = 1 << 20
)

// slurmed is the record of a source's jobs. It is kept with the machine that visitors reach first.
type slurmed struct {
	Jobs []batchJob
	Gone []int // jobs of others that were cancelled
}

// ends are the jobs that run now, by record and number.
var ends sync.Map

type slurmKey struct {
	of *vfs.Overlay
	id int
}

var slurmLock sync.Mutex

// slurmRecord edits the record.
func slurmRecord(o *vfs.Overlay, f func(*slurmed)) {
	slurmLock.Lock()
	defer slurmLock.Unlock()
	var r slurmed
	box.Load(o, "slurm", &r)
	f(&r)
	r.Jobs = r.Jobs[max(0, len(r.Jobs)-maxJobs):]
	box.Store(o, "slurm", r)
}

func (j batchJob) queued() world.Queued {
	q := world.Queued{ID: j.ID, Name: j.Name, User: j.User, Nodes: j.Nodes, Want: j.Want, State: "PENDING"}
	if j.Start > 0 {
		q.Start, q.State = time.Unix(j.Start, 0), "RUNNING"
	}
	if j.End > 0 {
		q.End, q.State = time.Unix(j.End, 0), pick(j.Cancelled, "CANCELLED", pick(j.Exit == 0, "COMPLETED", "FAILED"))
	}
	return q
}

// slurmJobs is the queue as the source sees it, newest first.
func slurmJobs(p *shell.Proc) []world.Queued {
	var r slurmed
	box.Load(home(p), "slurm", &r)
	l := world.Jobs(p.Deps.Machine, p.Now())
	for i, q := range l {
		if slices.Contains(r.Gone, q.ID) && q.End.IsZero() {
			l[i].State, l[i].End = "CANCELLED", p.Now()
		}
	}
	for _, j := range r.Jobs {
		l = append(slices.DeleteFunc(l, func(q world.Queued) bool { return q.ID == j.ID }), j.queued())
	}
	boots := box.OpenCluster(home(p)).Boots
	for i := range l {
		for _, n := range l[i].Nodes {
			if at := boots[n]; at[1] > 0 {
				l[i] = onLostNode(l[i], time.Unix(at[0], 0), time.Unix(at[1], 0).Add(box.ServesAfter), p.Now())
			}
		}
	}
	slices.SortStableFunc(l, func(a, b world.Queued) int { return b.ID - a.ID })
	return l
}

const (
	pinged       = 40 * time.Second // until the controller has missed a node
	slurmdExpire = 5 * time.Minute  // SlurmdTimeout, after which it is down
)

// onLostNode is a job one of whose nodes was away from down to up. The controller gives the job up when it gives up the
// node, or when the node comes back and knows nothing of it.
func onLostNode(q world.Queued, down, up, now time.Time) world.Queued {
	switch {
	case q.Start.IsZero() || q.State == "CANCELLED" || !q.Start.Before(up) || !q.End.IsZero() && q.End.Before(down.Add(-2*time.Second)):
	case !q.Start.Before(down) && now.Before(up): // nothing starts there
		q.Start, q.End, q.State, q.Nodes = time.Time{}, time.Time{}, "PENDING", nil
	case !q.Start.Before(down):
		q.Start = up
	default:
		over := down.Add(slurmdExpire)
		if up.Before(over) {
			over = up
		}
		if q.State, q.End = "RUNNING", (time.Time{}); !now.Before(over) {
			q.State, q.End = "NODE_FAIL", over
		}
	}
	return q
}

// queued are the jobs in one of the states.
func queued(p *shell.Proc, states ...string) []world.Queued {
	return slices.DeleteFunc(slurmJobs(p), func(j world.Queued) bool { return !slices.Contains(states, j.State) })
}

// computing are the names of the nodes that jobs run on.
func computing(p *shell.Proc) []string {
	var l []string
	for _, h := range world.Hosts(p.Deps.Machine)[:6] {
		l = append(l, h.Name)
	}
	slices.Sort(l)
	return l
}

func slurmNodes(p *shell.Proc) (states []string, by map[string][]string) {
	by = map[string][]string{}
	busy := map[string]bool{}
	for _, j := range queued(p, "RUNNING") {
		for _, n := range j.Nodes {
			busy[n] = true
		}
	}
	boots := box.OpenCluster(home(p)).Boots
	for _, n := range computing(p) {
		s := pick(busy[n], "alloc", "idle")
		if at := boots[n]; at[1] > 0 && p.Now().Before(time.Unix(at[1], 0).Add(box.ServesAfter)) {
			switch gone := p.Now().Sub(time.Unix(at[0], 0)); {
			case gone >= slurmdExpire:
				s = "down*"
			case gone >= pinged:
				s += "*"
			}
		}
		by[s] = append(by[s], n)
	}
	return []string{"down*", "alloc*", "idle*", "alloc", "idle"}, by
}

func sinfo(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("N,Node l,long h,noheader R,list-reasons o:,format s,summarize V,version p:,partition n:,nodes t:,states a,all e,exact r,responding d,dead i: S:,sort", p.Args)
	if bad != "" {
		warn(p, "sinfo: unrecognized option '%s'\nTry \"sinfo --help\" for more information", bad)
		return 1
	}
	if o.has("V") {
		put(p, slurmVersion)
		return 0
	}
	states, by := slurmNodes(p)
	if want := o.get("t", ""); want != "" {
		states = slices.DeleteFunc(states, func(s string) bool { return !listed(want, strings.TrimSuffix(s, "*")) })
	}
	if o.has("n") {
		only := unfold(o.get("n", ""))
		for s := range by {
			by[s] = slices.DeleteFunc(by[s], func(n string) bool { return !slices.Contains(only, n) })
		}
	}
	head := !o.has("h")
	switch {
	case o.has("o"):
		m := box.Home(p.Deps).Machine
		row := func(state string, nodes []string) map[byte]string {
			n := len(nodes)
			long := state
			state = strings.TrimSuffix(state, "*")
			count := map[string]string{"down": fmt.Sprintf("0/0/%d/%[1]d", n*m.CPUs), "alloc": fmt.Sprintf("%d/0/0/%[1]d", n*m.CPUs), "idle": fmt.Sprintf("0/%d/0/%[1]d", n*m.CPUs)}
			return map[byte]string{'P': "batch*", 'R': "batch", 'a': "up", 'l': "infinite", 'D': strconv.Itoa(n), 'F': fmt.Sprintf("%d/%d/%d/%d", pick(state == "alloc", n, 0), pick(state == "idle", n, 0), pick(state == "down", n, 0), n), 't': long, 'T': strings.Replace(long, "alloc", "allocated", 1), 'N': hostList(nodes), 'n': strings.Join(nodes, ","),
				'c': strconv.Itoa(m.CPUs), 'C': cmp.Or(count[state], "0/0/0/0"), 'm': "2000000", 'G': "gpu:" + strings.ToLower(m.Model[4:]) + ":" + strconv.Itoa(len(m.GPUs)), 'E': pick(state == "down", "Not responding", "none"), 'f': "(null)", 'g': "all", 'd': "0", 'O': "14.02", 'e': "1911204", 'z': "2:64:2"}
		}
		if head {
			put(p, formatted(o.get("o", ""), map[byte]string{'P': "PARTITION", 'R': "PARTITION", 'a': "AVAIL", 'l': "TIMELIMIT", 'D': "NODES", 'F': "NODES(A/I/O/T)", 't': "STATE", 'T': "STATE", 'N': "NODELIST", 'n': "HOSTNAMES", 'c': "CPUS", 'C': "CPUS(A/I/O/T)", 'm': "MEMORY", 'G': "GRES", 'E': "REASON", 'f': "AVAIL_FEATURES", 'g': "GROUPS", 'd': "TMP_DISK", 'O': "CPU_LOAD", 'e': "FREE_MEM", 'z': "S:C:T"}))
		}
		each := o.has("N") || strings.Contains(o.get("o", ""), "n")
		for _, s := range states {
			for i := range by[s] {
				if !each {
					put(p, formatted(o.get("o", ""), row(s, by[s])))
					break
				}
				put(p, formatted(o.get("o", ""), row(s, by[s][i:i+1])))
			}
		}
	case o.has("R"):
		if head {
			put(p, "REASON               USER      TIMESTAMP           NODELIST\n")
		}
		for _, n := range by["down*"] {
			say(p, "%-20s %-9s %-19s %s\n", "Not responding", "slurm", slurmLost(p, n), n)
		}
	case o.has("N"):
		if head {
			put(p, "NODELIST       NODES PARTITION STATE \n")
		}
		for _, s := range states {
			for _, n := range by[s] {
				say(p, "%-14s %5d %9s %-6s\n", n, 1, "batch*", s)
			}
		}
	default:
		if head {
			put(p, "PARTITION AVAIL  TIMELIMIT  NODES  STATE NODELIST\n")
		}
		for _, s := range states {
			if n := by[s]; len(n) > 0 {
				say(p, "%-9s %5s %10s %6d %6s %s\n", "batch*", "up", "infinite", len(n), s, hostList(n))
			}
		}
	}
	return 0
}

// slurmLost is when the controller gave a node up.
func slurmLost(p *shell.Proc, node string) string {
	return time.Unix(box.OpenCluster(home(p)).Boots[node][0], 0).Add(slurmdExpire).UTC().Format("2006-01-02T15:04:05")
}

// formatted fills in one line of a -o format, %.18i and the like, with the fields of v.
func formatted(f string, v map[byte]string) string {
	var b strings.Builder
	for i := 0; i < len(f) && b.Len() < 64<<10; i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		right, w := f[i] == '.', 0
		for i < len(f)-1 && (f[i] == '.' || f[i] >= '0' && f[i] <= '9') {
			if f[i] != '.' {
				w = min(w*10+int(f[i]-'0'), 1000)
			}
			i++
		}
		switch x := v[f[i]]; {
		case w == 0:
			b.WriteString(x)
		case right:
			fmt.Fprintf(&b, "%*s", w, clip(x, w))
		default:
			fmt.Fprintf(&b, "%-*s", w, clip(x, w))
		}
	}
	return b.String() + "\n"
}

// listed reports whether one of the names in list, which commas join, is s or how a longer or shorter form of it begins.
func listed(list, s string) bool {
	return slices.ContainsFunc(strings.Split(strings.ToLower(list), ","), func(x string) bool {
		s := strings.ToLower(s)
		return x != "" && (strings.HasPrefix(x, s) || strings.HasPrefix(s, x)) || x == "all"
	})
}

func squeue(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("u:,user h,noheader l,long a,all me p:,partition j:,jobs n:,name o:,format t:,states V,version w:,nodelist start r,array S:,sort i:,iterate A:,account q:,qos s,steps v", p.Args)
	if bad != "" {
		warn(p, "squeue: unrecognized option '%s'\nTry \"squeue --help\" for more information", bad)
		return 1
	}
	if o.has("V") {
		put(p, slurmVersion)
		return 0
	}
	f := o.get("o", pick(o.has("l"), "%.18i %.9P %.8j %.8u %.8T %.10M %.9l %.6D %R", "%.18i %.9P %.8j %.8u %.2t %.10M %.6D %R"))
	if !o.has("h") {
		put(p, formatted(f, map[byte]string{'i': "JOBID", 'A': "JOBID", 'P': "PARTITION", 'j': "NAME", 'u': "USER", 't': "ST", 'T': "STATE", 'M': "TIME", 'l': "TIME_LIMIT", 'D': "NODES", 'R': "NODELIST(REASON)", 'N': "NODELIST", 'C': "CPUS", 'b': "TRES_PER_NODE", 'a': "ACCOUNT", 'q': "QOS", 'S': "START_TIME", 'Z': "WORK_DIR", 'o': "COMMAND", 'm': "MIN_MEMORY", 'Q': "PRIORITY", 'r': "REASON", 'V': "SUBMIT_TIME"}))
	}
	who, only := o.get("u", pick(o.has("me"), p.User.Name, "")), strings.Split(o.get("j", ""), ",")
	for _, j := range queued(p, "PENDING", "RUNNING") {
		runs := j.State == "RUNNING"
		switch {
		case who != "" && !slices.Contains(strings.Split(who, ","), j.User), o.has("j") && !slices.Contains(only, strconv.Itoa(j.ID)), o.has("w") && !slices.Contains(j.Nodes, o.get("w", "")),
			o.has("n") && !slices.Contains(strings.Split(o.get("n", ""), ","), j.Name), o.has("t") && !listed(o.get("t", ""), j.State) && !listed(o.get("t", ""), pick(runs, "R", "PD")):
			continue
		}
		put(p, formatted(f, map[byte]string{'i': strconv.Itoa(j.ID), 'A': strconv.Itoa(j.ID), 'P': "batch", 'j': j.Name, 'u': j.User, 't': pick(runs, "R", "PD"), 'T': j.State, 'M': j.Elapsed(p.Now()), 'l': "UNLIMITED", 'D': strconv.Itoa(j.Want),
			'R': pick(runs, hostList(j.Nodes), "(Resources)"), 'N': pick(runs, hostList(j.Nodes), ""), 'C': strconv.Itoa(j.Want * 256), 'b': "gres/gpu:8", 'a': "vision", 'q': "normal", 'S': pick(runs, j.Start.UTC().Format("2006-01-02T15:04:05"), "N/A"), 'V': j.Start.UTC().Format("2006-01-02T15:04:05"), 'm': "0", 'Q': "4294901" + fmt.Sprintf("%03d", (j.ID+499)%1000), 'r': pick(runs, "None", "Resources")}))
	}
	return 0
}

const sbatchOptions = "+N:,nodes n:,ntasks ntasks-per-node: p:,partition G:,gpus gres: t:,time c:,cpus-per-task w:,nodelist J:,job-name o:,output e:,error D:,chdir mem: mem-per-cpu: exclusive requeue no-requeue A:,account q:,qos gpus-per-node: wrap: export: parsable d:,dependency a:,array mail-type: mail-user: C:,constraint x:,exclude W,wait nice: comment: hold H begin: i:,input signal: s,oversubscribe open-mode: container-image: container-mounts: v Q,quiet V,version"

// sbatch takes a script, or what --wrap says, and has it run by itself.
func sbatch(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt(sbatchOptions, p.Args)
	switch {
	case bad != "":
		warn(p, "sbatch: unrecognized option '%s'\nTry \"sbatch --help\" for more information", bad)
		return 1
	case o.has("V"):
		put(p, slurmVersion)
		return 0
	}
	var script string
	var args []string
	name := "sbatch"
	switch {
	case o.has("wrap"):
		script, name = "#!/bin/sh\n# This script was created by sbatch --wrap.\n\n"+o.get("wrap", "")+"\n", "wrap"
	case len(o.args) > 0:
		b, err := p.FS.ReadFile(p.Path(o.args[0]))
		if err != nil {
			warn(p, "sbatch: error: Unable to open file %s", clip(o.args[0], 1024))
			return 1
		}
		script, args, name = string(b[:min(len(b), maxBatch)]), o.args[1:], path.Base(o.args[0])
	default:
		b, _ := io.ReadAll(io.LimitReader(p.Stdin, maxBatch))
		script = string(b)
	}
	if !strings.HasPrefix(script, "#!") {
		warn(p, "%s", pick(strings.TrimSpace(script) == "", "sbatch: error: Batch script is empty!", "sbatch: error: This does not look like a batch script.  The first\nsbatch: error: line must start with #! followed by the path to an interpreter.\nsbatch: error: For instance: #!/bin/sh"))
		return 1
	}
	for l := range strings.Lines(script) { // the script's own options count less than those of the command
		rest, ok := strings.CutPrefix(l, "#SBATCH ")
		if !ok {
			if t := strings.TrimSpace(l); t != "" && t[0] != '#' {
				break
			}
			continue
		}
		rest, _, _ = strings.Cut(rest, " #")
		in, bad := getopt(sbatchOptions, strings.Fields(rest))
		if bad != "" {
			warn(p, "sbatch: unrecognized option '%s'\nTry \"sbatch --help\" for more information", bad)
			return 1
		}
		o.seq = append(in.seq, o.seq...)
	}
	j, status := askFor(p, o, name)
	if status != 0 {
		return status
	}
	j.Out = clip(o.get("o", "slurm-%j.out"), 1024)
	j.Command = p.Path(cmp.Or(headOf(o.args), "(null)"))
	j = enqueue(p, j)
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "sbatch", "job": j.ID, "nodes": j.Nodes, "script": clip(script, 16<<10)}})
	if o.has("parsable") {
		say(p, "%d\n", j.ID)
	} else {
		say(p, "Submitted batch job %d\n", j.ID)
	}
	if len(j.Nodes) == 0 {
		return 0
	}
	run, sess, errs := home(p), session(p), j.file(clip(o.get("e", ""), 1024))
	over := make(chan struct{})
	stop, ok := box.Detach(sess, func(ctx context.Context) {
		defer close(over)
		batch(ctx, p, run, sess, j, script, args, errs)
	})
	if ok {
		ends.Store(slurmKey{run, j.ID}, stop)
	}
	if o.has("W") && ok {
		select {
		case <-over:
		case <-ctx.Done():
		}
	}
	return 0
}

func headOf(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

// askFor reads what a job asks for and gives it nodes, if there are any for it.
func askFor(p *shell.Proc, o *opts, name string) (j batchJob, status int) {
	if part := o.get("p", "batch"); part != "batch" {
		warn(p, "%s: error: invalid partition specified: %s\n%[1]s: error: Batch job submission failed: Invalid partition name specified", self(p), clip(part, 200))
		return j, 1
	}
	n, _, _ := strings.Cut(o.get("N", "1"), "-")
	want, err := strconv.Atoi(n)
	if err != nil || want < 1 {
		warn(p, "%s: error: Invalid numeric value \"%s\" for --nodes.", self(p), clip(n, 100))
		return j, 1
	}
	all := computing(p)
	j = batchJob{Name: clip(o.get("J", name), 200), User: p.User.Name, UID: p.User.UID, Dir: p.Path(o.get("D", ".")), Want: want, At: p.Now().Unix()}
	gpus := cmp.Or(o.get("G", ""), o.get("gpus-per-node", ""), strings.TrimPrefix(o.get("gres", ""), "gpu:"))
	j.GPUs, _ = strconv.Atoi(gpus[strings.LastIndexByte(gpus, ':')+1:])
	asked := unfold(o.get("w", ""))
	for _, x := range asked {
		if !slices.Contains(all, x) {
			warn(p, "%s: error: Batch job submission failed: Invalid node name specified", self(p))
			return j, 1
		}
	}
	if j.Want = max(want, len(asked)); j.Want > len(all) || j.GPUs > 8*max(1, j.Want) {
		warn(p, "%s: error: Batch job submission failed: Requested node configuration is not available", self(p))
		return j, 1
	}
	_, by := slurmNodes(p)
	free := by["idle"]
	if j.Pinned = len(asked) > 0; j.Pinned {
		if slices.ContainsFunc(asked, func(n string) bool { return !slices.Contains(free, n) }) {
			return j, 0
		}
		j.Nodes = asked
	}
	for _, x := range free {
		if len(j.Nodes) < j.Want && !slices.Contains(j.Nodes, x) {
			j.Nodes = append(j.Nodes, x)
		}
	}
	if len(j.Nodes) < j.Want {
		j.Nodes = nil
	}
	return j, 0
}

// unfold is hostList backwards: node[01-03],other.
func unfold(s string) (l []string) {
	for s != "" && len(l) < 64 {
		stem, rest, deep := strings.Cut(s, "[")
		if i := strings.IndexByte(stem, ','); i >= 0 || !deep {
			x, after, _ := strings.Cut(s, ",")
			if s = after; x != "" {
				l = append(l, clip(x, 128))
			}
			continue
		}
		in, after, _ := strings.Cut(rest, "]")
		s = strings.TrimPrefix(after, ",")
		for _, r := range strings.Split(in, ",") {
			from, to, ok := strings.Cut(r, "-")
			a, err := strconv.Atoi(from)
			b, _ := strconv.Atoi(pick(ok, to, from))
			for ; err == nil && a <= b && len(l) < 64; a++ {
				l = append(l, fmt.Sprintf("%s%0*d", stem, len(from), a))
			}
		}
	}
	return l
}

// enqueue gives a job its number.
func enqueue(p *shell.Proc, j batchJob) batchJob {
	top := slurmJobs(p)[0].ID
	slurmRecord(home(p), func(r *slurmed) {
		j.ID = top + 1
		for _, x := range r.Jobs {
			j.ID = max(j.ID, x.ID+1)
		}
		if len(j.Nodes) > 0 {
			j.Start = p.Now().Unix()
		}
		j.Out = j.file(j.Out)
		r.Jobs = append(r.Jobs, j)
	})
	return j
}

// file is where a job writes, whose name may have parts that stand for something of the job.
func (j batchJob) file(name string) string {
	if name == "" {
		return ""
	}
	for k, v := range map[string]string{"%j": strconv.Itoa(j.ID), "%A": strconv.Itoa(j.ID), "%x": j.Name, "%u": j.User, "%N": headOf(j.Nodes), "%n": "0", "%t": "0", "%a": "4294967294"} {
		name = strings.ReplaceAll(name, k, v)
	}
	if !path.IsAbs(name) {
		name = path.Join(j.Dir, name)
	}
	return name
}

// jobEnded notes the end of a job.
func jobEnded(o *vfs.Overlay, id, code int, now time.Time) {
	slurmRecord(o, func(r *slurmed) {
		for i := range r.Jobs {
			if x := &r.Jobs[i]; x.ID == id && x.End == 0 {
				x.End, x.Exit = now.Unix(), code
			}
		}
	})
}

// slurmEnv is what a job finds in its environment.
func slurmEnv(p *shell.Proc, j batchJob, node int) map[string]string {
	n := strconv.Itoa
	m := map[string]string{"SLURM_JOB_ID": n(j.ID), "SLURM_JOBID": n(j.ID), "SLURM_JOB_NAME": j.Name, "SLURM_JOB_NODELIST": hostList(j.Nodes), "SLURM_NODELIST": hostList(j.Nodes), "SLURM_JOB_NUM_NODES": n(j.Want), "SLURM_NNODES": n(j.Want),
		"SLURM_JOB_PARTITION": "batch", "SLURM_JOB_USER": j.User, "SLURM_JOB_UID": n(j.UID), "SLURM_SUBMIT_DIR": j.Dir, "SLURM_SUBMIT_HOST": box.Outside(p.Deps).Machine.Hostname, "SLURM_CLUSTER_NAME": p.Deps.Machine.Story.Team, "SLURMD_NODENAME": j.Nodes[node], "SLURM_NODEID": n(node), "SLURM_PROCID": n(node),
		"SLURM_LOCALID": "0", "SLURM_NTASKS": n(j.Want), "SLURM_NPROCS": n(j.Want), "SLURM_CPUS_ON_NODE": n(p.Deps.Machine.Front().CPUs), "SLURM_JOB_CPUS_PER_NODE": n(p.Deps.Machine.Front().CPUs), "SLURM_TASK_PID": n(telemetry.PIDAt(p.Deps.Machine, p.Now())), "SLURM_JOB_START_TIME": strconv.FormatInt(j.Start, 10)}
	if j.GPUs > 0 {
		var ids []string
		for i := range min(8, max(1, j.GPUs/max(1, j.Want))) {
			ids = append(ids, n(i))
		}
		m["CUDA_VISIBLE_DEVICES"], m["SLURM_GPUS_ON_NODE"], m["SLURM_JOB_GPUS"] = strings.Join(ids, ","), n(len(ids)), strings.Join(ids, ",")
	}
	return m
}

// nodeDeps is the machine that a node's name stands for.
func nodeDeps(ctx context.Context, p *shell.Proc, name string) *svc.Deps {
	for _, h := range world.Hosts(p.Deps.Machine) {
		if h.Name == name {
			return peerAt(ctx, p, h.IP)
		}
	}
	return nil
}

// batch runs a job's script on its first node.
func batch(ctx context.Context, p *shell.Proc, of *vfs.Overlay, sess *svc.Session, j batchJob, script string, args []string, errs string) {
	d := nodeDeps(ctx, p, j.Nodes[0])
	defer ends.Delete(slurmKey{of, j.ID})
	if d == nil {
		return
	}
	at := placeAt(p, d)
	files := func(d svc.Deps) *vfs.FS { return d.Homes.For(shell.HomeKey(sess.Src.Addr())).As(j.UID, j.UID) }
	there, here := files(*d), files(box.Outside(p.Deps))
	spool := fmt.Sprintf("/var/spool/slurmd/job%d", j.ID)
	system := d.Homes.For(shell.HomeKey(sess.Src.Addr())).As(0, 0)
	_ = system.MkdirAll(spool, 0o755)
	_ = system.WriteFile(spool+"/slurm_script", []byte(script), 0o700)
	_ = system.Chown(spool+"/slurm_script", j.UID, j.UID)
	defer func() { _ = system.RemoveAll(spool) }()
	out := &spooled{to: []*vfs.FS{there, here}, name: j.Out}
	if there.Overlay() == here.Overlay() {
		out.to = out.to[:1]
	}
	bad := out
	if errs != "" && errs != j.Out {
		bad = &spooled{to: out.to, name: errs}
	}
	_, _ = out.Write(nil)
	dir := j.Dir
	if i, err := there.Stat(dir); err != nil || !i.Mode.IsDir() {
		_, _ = fmt.Fprintf(bad, "slurmstepd: error: couldn't chdir to `%s': No such file or directory: going to /tmp instead\n", dir)
		dir = "/tmp"
	}
	sh := shell.New(shell.Options{Deps: *d, Sess: sess.On(at), User: j.User, Env: slurmEnv(p, j, 0), Stdin: strings.NewReader(""), Stdout: out, Stderr: bad, OnCommand: func(e *event.Event) bool {
		if e.Data == nil {
			e.Data = map[string]any{}
		}
		e.Data["via"], e.Data["job"] = "sbatch", j.ID
		return true
	}})
	begun := time.Now()
	code := sh.Run(ctx, "cd "+box.Quote([]string{dir})+" 2>/dev/null; "+box.Quote(append([]string{spool + "/slurm_script"}, args...)))
	if ctx.Err() != nil {
		var r slurmed
		if box.Load(of, "slurm", &r); slices.ContainsFunc(r.Jobs, func(x batchJob) bool { return x.ID == j.ID && x.Cancelled }) {
			_, _ = fmt.Fprintf(out, "slurmstepd: error: *** JOB %d ON %s CANCELLED AT %s ***\n", j.ID, j.Nodes[0], time.Now().UTC().Format("2006-01-02T15:04:05"))
		}
		return // or it goes on in name only
	}
	if box.Busy(sh.Sys().Procs.List(), begun) {
		return
	}
	jobEnded(of, j.ID, code, time.Now())
}

// spooled is a job's output, which is there on the node and where the job was submitted.
type spooled struct {
	mu   sync.Mutex
	to   []*vfs.FS
	name string
	n    int
}

const maxSpool = 4 << 20

func (s *spooled) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n += len(b); s.n < maxSpool {
		for _, f := range s.to {
			_ = f.AppendFile(s.name, b, 0o644)
		}
	}
	return len(b), nil
}

// srun runs a command on nodes and waits for it. salloc does so here, once the nodes are the user's.
func srun(ctx context.Context, p *shell.Proc) int {
	tool := self(p)
	o, bad := getopt(sbatchOptions+" pty l,label overlap jobid: mpi: container-name: immediate I k,no-kill u,unbuffered K r:", p.Args)
	switch {
	case bad != "":
		warn(p, "%s: unrecognized option '%s'\nTry \"%[1]s --help\" for more information", tool, bad)
		return 1
	case o.has("V"):
		put(p, slurmVersion)
		return 0
	case len(o.args) == 0 && tool == "srun":
		warn(p, "srun: fatal: No command given to execute.")
		return 1
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"tool": tool}})
	var j batchJob
	if id, err := strconv.Atoi(cmp.Or(o.get("jobid", ""), p.Getenv("SLURM_JOB_ID"))); err == nil && tool == "srun" { // a step of a job that has its nodes
		var r slurmed
		box.Load(home(p), "slurm", &r)
		if i := slices.IndexFunc(r.Jobs, func(x batchJob) bool { return x.ID == id && x.End == 0 && len(x.Nodes) > 0 }); i >= 0 {
			j = r.Jobs[i]
			if o.has("N") {
				j.Nodes = j.Nodes[:min(len(j.Nodes), o.num("N", 1, 1, 64))]
			}
		}
	}
	if j.ID == 0 {
		var status int
		if j, status = askFor(p, o, path.Base(cmp.Or(headOf(o.args), "interactive"))); status != 0 {
			return status
		}
		j.Step, j.Command = true, clip(strings.Join(o.args, " "), 1024)
		j = enqueue(p, j)
		files := home(p)
		if len(j.Nodes) == 0 {
			if _, by := slurmNodes(p); slices.ContainsFunc(unfold(o.get("w", "")), func(n string) bool { return slices.Contains(by["down*"], n) }) {
				warn(p, "%s: Required node not available (down, drained or reserved)", tool)
			}
			warn(p, "%s: job %d queued and waiting for resources", tool, j.ID)
			for len(j.Nodes) == 0 && p.Sleep(ctx, time.Second) {
				if again, _ := askFor(p, o, j.Name); len(again.Nodes) > 0 {
					j.Nodes, j.Start = again.Nodes, p.Now().Unix()
				}
			}
			if ctx.Err() != nil {
				jobEnded(files, j.ID, 1, p.Now())
				return 130
			}
			slurmRecord(files, func(r *slurmed) {
				for i := range r.Jobs {
					if r.Jobs[i].ID == j.ID {
						r.Jobs[i].Nodes, r.Jobs[i].Start = j.Nodes, j.Start
					}
				}
			})
			warn(p, "%s: job %d has been allocated resources", tool, j.ID)
		}
		code := 1
		defer func() { jobEnded(files, j.ID, code, time.Now()) }()
		if !pause(ctx, p, 300*time.Millisecond) {
			return 130
		}
		if tool == "salloc" {
			warn(p, "salloc: Granted job allocation %d\nsalloc: Nodes %s are ready for job", j.ID, hostList(j.Nodes))
			var env []string
			for k, v := range slurmEnv(p, j, 0) {
				env = append(env, k+"="+v)
			}
			args := o.args
			if len(args) == 0 {
				args = []string{cmp.Or(p.User.Shell, "/bin/bash")}
			}
			code = p.With(env...).Exec(ctx, args[0], args[1:]...)
			warn(p, "salloc: Relinquishing job allocation %d", j.ID)
			return code
		}
		code = step(ctx, p, o, j)
		return code
	}
	return step(ctx, p, o, j)
}

// step runs a command on every node of a job.
func step(ctx context.Context, p *shell.Proc, o *opts, j batchJob) (code int) {
	line := box.Quote(o.args)
	for i, n := range j.Nodes {
		d := nodeDeps(ctx, p, n)
		if d == nil || ctx.Err() != nil {
			return 1
		}
		opt := shell.Options{Deps: *d, Sess: session(p).On(placeAt(p, d)), User: p.User.Name, Env: slurmEnv(p, j, i), Stdin: p.Stdin, Stdout: p.Stdout, Stderr: p.Stderr}
		var keep *labelled
		if o.has("l") {
			keep = &labelled{w: p.Stdout, label: strconv.Itoa(i) + ": "}
			opt.Stdout, opt.Stderr = keep, keep
		}
		st := 0
		cd := "cd " + box.Quote([]string{p.Path(o.get("D", "."))}) + " 2>/dev/null; exec "
		back := budget.Away(ctx) // the shell over there takes its own turn
		if o.has("pty") && p.IsTTY(0) {
			restore := p.Terminal(true, false)
			opt.TTY = true
			opt.Cols, opt.Rows = p.Size()
			opt.Stdout, opt.Stderr = &cooked{w: p.Stdout}, &cooked{w: p.Stdout}
			if in, err := p.Open(ctx, "/dev/tty"); err == nil {
				opt.Stdin = in
				defer func() { _ = in.Close() }()
			}
			sh := shell.New(opt)
			if shellName := path.Base(o.args[0]); len(o.args) < 3 && (shellName == "bash" || shellName == "sh") {
				st = sh.Interactive(ctx)
			} else {
				st = sh.Run(ctx, cd+line)
			}
			restore()
		} else {
			st = shell.New(opt).Run(ctx, cd+line)
		}
		back()
		if keep != nil {
			keep.end()
		}
		if st != 0 {
			warn(p, "srun: error: %s: task %d: Exited with exit code %d", n, i, st)
			code = st
		}
	}
	return code
}

// labelled puts the number of the task before each line of its output.
type labelled struct {
	mu    sync.Mutex
	w     io.Writer
	label string
	line  []byte // what has no end yet
}

const maxLabelled = 8 << 10

func (l *labelled) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for x := range bytes.Lines(b) {
		l.line = append(l.line, x[:min(len(x), maxLabelled)]...)
		if x[len(x)-1] != '\n' && len(l.line) < maxLabelled {
			break
		}
		if err := l.flush(); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (l *labelled) flush() error {
	_, err := io.WriteString(l.w, l.label+strings.TrimSuffix(string(l.line), "\n")+"\n")
	l.line = l.line[:0]
	return err
}

func (l *labelled) end() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.line) > 0 {
		_ = l.flush()
	}
}

func scancel(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("u:,user n:,name t:,state s:,signal f,full b,batch Q,quiet v i me V,version", p.Args)
	switch {
	case bad != "":
		warn(p, "scancel: unrecognized option '%s'\nTry \"scancel --help\" for more information", bad)
		return 1
	case o.has("V"):
		put(p, slurmVersion)
		return 0
	case len(o.args) == 0 && !o.has("u", "n", "me", "t"):
		warn(p, "scancel: error: No job identification provided")
		return 1
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "scancel"}})
	status, files := 0, home(p)
	who := o.get("u", pick(o.has("me"), p.User.Name, ""))
	var want []world.Queued
	live := queued(p, "PENDING", "RUNNING")
	for _, a := range o.args {
		id, err := strconv.Atoi(strings.SplitN(strings.SplitN(a, ".", 2)[0], "_", 2)[0])
		i := slices.IndexFunc(live, func(q world.Queued) bool { return q.ID == id })
		if err != nil || i < 0 {
			warn(p, "scancel: error: %s", pick(err != nil, "Invalid job id "+clip(a, 100), "Kill job error on job id "+clip(a, 100)+": Invalid job id specified"))
			status = 1
			continue
		}
		want = append(want, live[i])
	}
	for _, q := range live {
		if len(o.args) == 0 && (who == "" || q.User == who) && (!o.has("n") || q.Name == o.get("n", "")) {
			want = append(want, q)
		}
	}
	for _, q := range want {
		if !root(p) && q.User != p.User.Name {
			warn(p, "scancel: error: Kill job error on job id %d: Access/permission denied", q.ID)
			status = 1
			continue
		}
		mine := false
		slurmRecord(files, func(r *slurmed) {
			for i := range r.Jobs {
				if x := &r.Jobs[i]; x.ID == q.ID {
					x.End, x.Cancelled, mine = p.Now().Unix(), true, true
				}
			}
			if !mine && len(r.Gone) < 64 {
				r.Gone = append(r.Gone, q.ID)
			}
		})
		if stop, ok := ends.LoadAndDelete(slurmKey{files, q.ID}); ok {
			stop.(func())()
		}
	}
	return status
}

func scontrol(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine.Front()
	a := append(slices.Clone(p.Args), "", "", "")
	switch {
	case a[0] == "--version" || a[0] == "-V":
		put(p, slurmVersion)
	case a[0] == "ping":
		put(p, "Slurmctld(primary) at "+m.Story.Host("head")+" is UP\n")
	case a[0] == "show" && strings.HasPrefix(a[1], "hostn"):
		for _, n := range unfold(cmp.Or(a[2], p.Getenv("SLURM_JOB_NODELIST"))) {
			put(p, n+"\n")
		}
	case a[0] == "show" && strings.HasPrefix(a[1], "no"):
		_, by := slurmNodes(p)
		for _, n := range computing(p) {
			if a[2] != "" && a[2] != n {
				continue
			}
			busy, silent := slices.Contains(by["alloc"], n) || slices.Contains(by["alloc*"], n), ""
			state := pick(busy, "ALLOCATED", "IDLE")
			if slices.Contains(by["down*"], n) {
				state, silent = "DOWN+NOT_RESPONDING", "   Reason=Not responding [slurm@"+slurmLost(p, n)+"]\n"
			} else if slices.Contains(by["alloc*"], n) || slices.Contains(by["idle*"], n) {
				state += "+NOT_RESPONDING"
			}
			load := 0.0
			if x := world.NodeOf(m, n); x != nil {
				load = box.NodeLoad(p.Deps, sourceOf(p), p.Now())(x)
			}
			say(p, "NodeName=%[1]s Arch=x86_64 CoresPerSocket=%[2]d \n   CPUAlloc=%[3]d CPUEfctv=%[4]d CPUTot=%[4]d CPULoad=%.2[5]f\n   Gres=gpu:%[6]s:8\n   NodeAddr=%[1]s NodeHostName=%[1]s Version=23.11.4\n   OS=Linux %[7]s\n   State=%[8]s ThreadsPerCore=2 TmpDisk=0 Weight=1\n   Partitions=batch \n%[9]s\n", n, world.CPUOf(m).CoresPerSocket, pick(busy, m.CPUs, 0), m.CPUs, load, strings.ToLower(m.Model[4:]), m.Versions.Kernel, state, silent)
		}
	case a[0] == "show" && strings.HasPrefix(a[1], "part"):
		all := computing(p)
		say(p, "PartitionName=batch\n   AllowGroups=ALL AllowAccounts=ALL AllowQos=ALL\n   AllocNodes=ALL Default=YES QoS=N/A\n   DefaultTime=NONE DisableRootJobs=NO ExclusiveUser=NO GraceTime=0 Hidden=NO\n   MaxNodes=UNLIMITED MaxTime=UNLIMITED MinNodes=0 LLN=NO MaxCPUsPerNode=UNLIMITED MaxCPUsPerSocket=UNLIMITED\n   Nodes=%s\n   PriorityJobFactor=1 PriorityTier=1 RootOnly=NO ReqResv=NO OverSubscribe=NO\n   OverTimeLimit=NONE PreemptMode=OFF\n   State=UP TotalCPUs=%d TotalNodes=%d SelectTypeParameters=NONE\n   JobDefaults=(null)\n   DefMemPerNode=UNLIMITED MaxMemPerNode=UNLIMITED\n\n", hostList(all), len(all)*m.CPUs, len(all))
	case a[0] == "show" && strings.HasPrefix(a[1], "jo"):
		showJobs(p, m, a[2])
	case a[0] == "show" && strings.HasPrefix(a[1], "conf"):
		put(p, world.SlurmConf(m))
	case slices.Contains([]string{"update", "hold", "release", "requeue", "suspend", "resume", "reconfigure", "shutdown", "reboot"}, a[0]) && !root(p):
		warn(p, "slurm_%s error: Invalid user id", pick(a[0] == "update", "update", a[0]))
		return 1
	}
	return 0
}

func showJobs(p *shell.Proc, m *identity.Machine, only string) {
	var r slurmed
	box.Load(home(p), "slurm", &r)
	shown := 0
	stamp := func(t time.Time) string {
		return pick(t.IsZero(), "Unknown", t.UTC().Format("2006-01-02T15:04:05"))
	}
	for _, j := range slices.Backward(slurmJobs(p)) {
		recent := j.State == "RUNNING" || j.State == "PENDING" || p.Now().Sub(j.End) < 5*time.Minute // MinJobAge
		if only != "" && only != strconv.Itoa(j.ID) || !recent {
			continue
		}
		shown++
		s := world.Staff(m)
		uid, from, more := 1000+max(0, slices.Index(s[:], j.User)), m.Story.Host("head"), ""
		if i := slices.IndexFunc(r.Jobs, func(x batchJob) bool { return x.ID == j.ID }); i >= 0 {
			x := r.Jobs[i]
			uid, from = x.UID, box.Outside(p.Deps).Machine.Hostname
			more = fmt.Sprintf("   Command=%s\n   WorkDir=%s\n", x.Command, x.Dir)
			if x.Out != "" {
				more += fmt.Sprintf("   StdErr=%s\n   StdIn=/dev/null\n   StdOut=%[1]s\n", x.Out)
			}
		}
		say(p, "JobId=%d JobName=%s\n   UserId=%s(%d) GroupId=%[3]s(%[4]d) MCS_label=N/A\n   JobState=%[5]s Reason=%[6]s Dependency=(null)\n   RunTime=%[7]s TimeLimit=UNLIMITED TimeMin=N/A\n   StartTime=%[8]s EndTime=%[15]s Deadline=N/A\n   Partition=batch AllocNode:Sid=%[9]s:%[10]d\n   NodeList=%[11]s\n   NumNodes=%[12]d NumCPUs=%[13]d NumTasks=%[12]d CPUs/Task=%[14]d\n   TresPerNode=gres/gpu:8\n%[16]s\n",
			j.ID, j.Name, j.User, uid, j.State, pick(j.State == "PENDING", "Resources", pick(j.State == "FAILED", "NonZeroExitCode", pick(j.State == "NODE_FAIL", "NodeDown", "None"))), j.Elapsed(p.Now()), stamp(j.Start), from, 4000+j.ID%9000, hostList(j.Nodes), j.Want, j.Want*m.CPUs, m.CPUs, stamp(j.End), more)
	}
	if shown == 0 && only != "" {
		warn(p, "slurm_load_jobs error: Invalid job id specified")
	}
}

func sacct(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("j:,jobs u:,user a,allusers S:,starttime E:,endtime s:,state o:,format X,allocations n,noheader P,parsable2 p,parsable l,long N:,nodelist V,version", p.Args)
	if bad != "" {
		warn(p, "sacct: unrecognized option '%s'\nTry \"sacct --help\" for more information", bad)
		return 1
	}
	if o.has("V") {
		put(p, slurmVersion)
		return 0
	}
	if !o.has("n") {
		put(p, "JobID           JobName  Partition    Account  AllocCPUS      State ExitCode \n------------ ---------- ---------- ---------- ---------- ---------- -------- \n")
	}
	var r slurmed
	box.Load(home(p), "slurm", &r)
	only := strings.Split(o.get("j", ""), ",")
	for _, j := range slices.Backward(queued(p, "RUNNING", "COMPLETED", "FAILED", "CANCELLED", "NODE_FAIL")) {
		if !root(p) && j.User != p.User.Name || o.has("j") && !slices.Contains(only, strconv.Itoa(j.ID)) || o.has("u") && j.User != o.get("u", "") {
			continue
		}
		code := pick(j.State == "FAILED" || j.State == "NODE_FAIL", "1:0", "0:0")
		for _, x := range r.Jobs {
			if x.ID == j.ID && x.End > 0 && !x.Cancelled && j.State != "NODE_FAIL" && j.State != "RUNNING" {
				code = fmt.Sprintf("%d:0", x.Exit)
			}
		}
		say(p, "%-12d %10s %10s %10s %10d %10s %8s \n", j.ID, clip(j.Name, 10), "batch", clip(p.Deps.Machine.Story.Team, 10), j.Want*p.Deps.Machine.Front().CPUs, j.State, code)
	}
	return 0
}

package world

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// Account is a line of /etc/passwd with what the rest of the world needs to know about it.
type Account struct {
	Name, Gecos, Home, Shell string
	UID, GID                 int
	Staff                    bool // a person or a deployment user, with a furnished home
}

// Staff returns the machine's three staff accounts: an administrator, a researcher and the deployment user.
func Staff(m *identity.Machine) [3]string {
	org := m.Story.Short[:min(len(m.Story.Short), 10)]
	return [3]string{m.Pick("user/admin", "nvadmin", "sysops", "clusteradm", "dgxadmin", "opsadmin", "infra", "ops", "sysadmin", org, org+"adm", "admin-"+org, m.Story.Team+"-ops"), m.Story.People[0].Login,
		m.Pick("user/bot", "svc-ci", "deploy", "svc-train", "gitlab-runner", "svc-eval", "svc-"+m.Story.Project, m.Story.Project+"-ci", org+"-deploy", "svc_"+m.Story.Team, "automation", "ci-runner")}
}

// Accounts lists /etc/passwd in order.
func Accounts(m *identity.Machine) []Account {
	const no = "/usr/sbin/nologin"
	l := []Account{{"root", "root", "/root", "/bin/bash", 0, 0, false}, {"daemon", "daemon", "/usr/sbin", no, 1, 1, false}, {"bin", "bin", "/bin", no, 2, 2, false},
		{"sys", "sys", "/dev", no, 3, 3, false}, {"sync", "sync", "/bin", "/bin/sync", 4, 65534, false}, {"games", "games", "/usr/games", no, 5, 60, false},
		{"man", "man", "/var/cache/man", no, 6, 12, false}, {"lp", "lp", "/var/spool/lpd", no, 7, 7, false}, {"mail", "mail", "/var/mail", no, 8, 8, false},
		{"news", "news", "/var/spool/news", no, 9, 9, false}, {"uucp", "uucp", "/var/spool/uucp", no, 10, 10, false}, {"proxy", "proxy", "/bin", no, 13, 13, false},
		{"www-data", "www-data", "/var/www", no, 33, 33, false}, {"backup", "backup", "/var/backups", no, 34, 34, false}, {"list", "Mailing List Manager", "/var/list", no, 38, 38, false},
		{"irc", "ircd", "/run/ircd", no, 39, 39, false}, {"_apt", "", "/nonexistent", no, 42, 65534, false}, {"nobody", "nobody", "/nonexistent", no, 65534, 65534, false},
		{"systemd-network", "systemd Network Management", "/", no, 998, 998, false}, {"systemd-timesync", "systemd Time Synchronization", "/", no, 996, 996, false},
		{"dhcpcd", "DHCP Client Daemon,,,", "/usr/lib/dhcpcd", "/bin/false", 100, 65534, false}, {"messagebus", "", "/nonexistent", no, 101, 101, false},
		{"syslog", "", "/nonexistent", no, 102, 102, false}, {"systemd-resolve", "systemd Resolver", "/", no, 991, 991, false}, {"uuidd", "", "/run/uuidd", no, 103, 103, false},
		{"tcpdump", "", "/nonexistent", no, 104, 105, false}, {"_rpc", "", "/run/rpcbind", no, 105, 65534, false}, {"statd", "", "/var/lib/nfs", no, 106, 65534, false},
		{"sshd", "", "/run/sshd", no, 107, 65534, false}, {"landscape", "", "/var/lib/landscape", no, 108, 108, false}, {"mosquitto", "", "/var/lib/mosquitto", no, 109, 110, false}, //nolint:misspell // the broker
		{"nvidia-persistenced", "NVIDIA Persistence Daemon,,,", "/nonexistent", no, 110, 111, false}, {"nvidia-dcgm", "", "/var/lib/nvidia-dcgm", no, 990, 990, false},
		{"munge", "", "/nonexistent", no, 111, 112, false}, {"slurm", "", "/var/spool/slurm", no, 989, 989, false}, {"node-exp", "", "/nonexistent", "/bin/false", 987, 987, false}}
	if m.Serves() {
		l = slices.DeleteFunc(l, func(a Account) bool { return ofGPUs(a.Name) })
	}
	s := Staff(m)
	return append(append(l, daemonAccounts(m)...), Account{s[0], strings.ToUpper(s[0][:1]) + s[0][1:], "/home/" + s[0], "/bin/bash", 1000, 1000, true},
		Account{s[1], "", "/home/" + s[1], "/bin/bash", 1001, 1001, true}, Account{s[2], "", "/home/" + s[2], "/bin/bash", 1002, 1002, true},
		Account{"lxd", "", "/var/snap/lxd/common/lxd", "/bin/false", 986, 100, false})
}

// UserName returns the name of a uid, or its number.
func UserName(m *identity.Machine, uid int) string {
	for _, a := range Accounts(m) {
		if a.UID == uid {
			return a.Name
		}
	}
	return fmt.Sprint(uid)
}

// Unit is a systemd service that runs a process.
type Unit struct {
	Name, Desc, User, Args string
	Exec                   string // what the unit file starts, if ps shows something else
	EnvFile                string // where its secrets are
	Env                    []string
	Dir                    string // where it is; empty for /
	PID                    int
	VSZ, RSS               int64
	CPU                    float64
	Stat                   string
	Tasks                  int
	Ports                  []uint16 // on every address
	Local                  []uint16 // on 127.0.0.1
	Vendor                 bool     // shipped enabled in /usr/lib/systemd/system
	Docs                   string
	Packages               []string // what brought it, for what is behind a port
}

// Units lists the machine's running services in PID order. They start with it.
func Units(m *identity.Machine) []Unit {
	l := []Unit{
		{Name: "systemd-journald", Desc: "Journal Service", Args: "/usr/lib/systemd/systemd-journald", VSZ: 212840, RSS: 148212, Stat: "S<s", CPU: 0.03, Docs: "man:systemd-journald.service(8)"},
		{Name: "systemd-udevd", Desc: "Rule-based Manager for Device Events and Files", Args: "/usr/lib/systemd/systemd-udevd", VSZ: 34120, RSS: 11264, Docs: "man:systemd-udevd.service(8)"},
		{Name: "rpcbind", Desc: "RPC bind portmap service", User: "_rpc", Args: "/sbin/rpcbind -f -w", VSZ: 7968, RSS: 3968, Ports: []uint16{111}, Docs: "man:rpcbind(8)"},
		{Name: "systemd-resolved", Desc: "Network Name Resolution", User: "systemd-resolve", Args: "/usr/lib/systemd/systemd-resolved", VSZ: 22124, RSS: 13696, CPU: 0.01, Docs: "man:systemd-resolved.service(8)"},
		{Name: "systemd-timesyncd", Desc: "Network Time Synchronization", User: "systemd-timesync", Args: "/usr/lib/systemd/systemd-timesyncd", VSZ: 91044, RSS: 7808, Stat: "Ssl", Tasks: 2, Docs: "man:systemd-timesyncd.service(8)"},
		{Name: "systemd-networkd", Desc: "Network Configuration", User: "systemd-network", Args: "/usr/lib/systemd/systemd-networkd", VSZ: 20312, RSS: 10752, Docs: "man:systemd-networkd.service(8)"},
		{Name: "dbus", Desc: "D-Bus System Message Bus", User: "messagebus", Args: "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", Exec: "@/usr/bin/dbus-daemon @dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", VSZ: 10020, RSS: 5248, Docs: "man:dbus-daemon(1)"},
		{Name: "irqbalance", Desc: "irqbalance daemon", Args: "/usr/sbin/irqbalance", VSZ: 82892, RSS: 5376, Stat: "Ssl", CPU: 0.06, Tasks: 2, Docs: "man:irqbalance(1)"},
		{Name: "rsyslog", Desc: "System Logging Service", User: "syslog", Args: "/usr/sbin/rsyslogd -n -iNONE", VSZ: 222508, RSS: 6912, Stat: "Ssl", CPU: 0.01, Tasks: 4, Docs: "man:rsyslogd(8)"},
		{Name: "systemd-logind", Desc: "User Login Management", Args: "/usr/lib/systemd/systemd-logind", VSZ: 18184, RSS: 9088, Docs: "man:sd-login(3)"},
		{Name: "rshim", Desc: "rshim driver for BlueField SoC", Args: "/usr/sbin/rshim", VSZ: 316872, RSS: 4480, Stat: "Ssl", CPU: 0.02, Tasks: 6, Docs: "man:rshim(8)"},
		{Name: "cron", Desc: "Regular background program processing daemon", Args: "/usr/sbin/cron -f -P", VSZ: 6824, RSS: 2816, Docs: "man:cron(8)"},
		{Name: "nvidia-persistenced", Desc: "NVIDIA Persistence Daemon", User: "nvidia-persistenced", Args: "/usr/bin/nvidia-persistenced --user nvidia-persistenced --verbose", VSZ: 5312, RSS: 2104},
		{Name: "nvidia-fabricmanager", Desc: "NVIDIA fabric manager service", Args: "/usr/bin/nv-fabricmanager -c /usr/share/nvidia/nvswitch/fabricmanager.cfg", VSZ: 1912436, RSS: 38120, Stat: "Ssl", CPU: 0.04, Tasks: 21},
		{Name: "node_exporter", Desc: "Prometheus Node Exporter", User: "node-exp", Args: "/usr/local/bin/node_exporter --collector.infiniband --collector.systemd", VSZ: 1241120, RSS: 24320, Stat: "Ssl", CPU: 0.12, Tasks: 14, Ports: []uint16{9100}},
		{Name: "munge", Desc: "MUNGE authentication service", User: "munge", Args: "/usr/sbin/munged", VSZ: 70984, RSS: 3712, Stat: "Sl", Tasks: 4, Docs: "man:munged(8)"},
		{Name: "nvidia-dcgm", Desc: "NVIDIA DCGM service", Args: "/usr/bin/nv-hostengine -n --service-account nvidia-dcgm", VSZ: 5418216, RSS: 96204, Stat: "Ssl", CPU: 1.2, Tasks: 13, Local: []uint16{5555}},
		{Name: "mosquitto", Desc: "Mosquitto MQTT Broker", User: "mosquitto", Args: "/usr/sbin/mosquitto -c /etc/mosquitto/mosquitto.conf", VSZ: 15808, RSS: 7296, CPU: 0.02, Local: []uint16{1883}, Docs: "man:mosquitto(8)"}, //nolint:misspell // the broker
		{Name: "nvsm-core", Desc: "NVSM Core Service", Args: "/usr/bin/nvsm_core -mode daemon", VSZ: 2318444, RSS: 61452, Stat: "Ssl", CPU: 0.4, Tasks: 38},
		{Name: "nvsm-api-gateway", Desc: "NVSM API Gateway", Args: "/usr/bin/nvsm_api_gateway -mode daemon", VSZ: 1932180, RSS: 28160, Stat: "Ssl", CPU: 0.05, Tasks: 27, Ports: []uint16{273}},
		{Name: "ssh", Desc: "OpenBSD Secure Shell server", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", Exec: "/usr/sbin/sshd -D $SSHD_OPTS", VSZ: 12020, RSS: 8080, Ports: []uint16{22}, Docs: "man:sshd(8)"},
		{Name: "containerd", Desc: "containerd container runtime", Args: "/usr/bin/containerd", VSZ: 9917040, RSS: 118436, Stat: "Ssl", CPU: 0.2, Tasks: 312, Docs: "https://containerd.io"},
		{Name: "slurmd", Desc: "Slurm node daemon", Args: "/usr/sbin/slurmd --systemd", VSZ: 286120, RSS: 9984, Stat: "Ssl", CPU: 0.01, Tasks: 2, Ports: []uint16{6818}, Docs: "man:slurmd(8)"},
		{Name: "kubelet", Desc: "kubelet: The Kubernetes Node Agent", Args: "/usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf --config=/var/lib/kubelet/config.yaml --node-ip=" + m.PrivateIP.String(), VSZ: 8123204, RSS: 134016, Stat: "Ssl", CPU: 1.1, Tasks: 118, Ports: []uint16{10250}, Local: []uint16{10248}, Docs: "https://kubernetes.io/docs/"},
		{Name: "docker", Desc: "Docker Application Container Engine", Args: "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock", VSZ: 12404120, RSS: 141880, Stat: "Ssl", CPU: 0.1, Tasks: 298, Docs: "https://docs.docker.com"},
	}
	if m.Serves() {
		l = slices.DeleteFunc(l, func(u Unit) bool { return spared(m.Role, u.Name) })
	}
	pid := 2100 + m.Own().Int("pid/units", 90)
	for i := range l {
		u := &l[i]
		pid += 23 + m.Own().Int("pid/"+u.Name, 260)
		u.PID, u.Vendor, u.CPU = pid, true, rate(m, u.Name, u.CPU)
		if u.User == "" {
			u.User = "root"
		}
		if u.Stat == "" {
			u.Stat = "Ss"
		}
		u.Tasks = max(1, u.Tasks)
	}
	return l
}

// rate is how much of a processor something takes over the weeks on this machine, when it usually takes about cpu per
// cent: no two that are busy have used the same.
func rate(m *identity.Machine, name string, cpu float64) float64 {
	return cpu * (0.55 + float64(m.Own().Int("rate/"+name, 90001))/1e5)
}

// irq is the interrupt of the first card.
func irq(m *identity.Machine) int { return 900 + m.Own().Int("irq", 700) }

// Sized gives a process the memory that it takes on this machine, on the host as in a container: near the usual, and what
// a program reserves for itself only differs when it runs on threads.
func Sized(m *identity.Machine, p shell.Process) shell.Process {
	p.RSS, p.VSZ = m.Own().About("rss/"+p.Args, p.RSS, 8), m.Own().About("vsz/"+p.Args, p.VSZ, pick(p.VSZ > 1<<20, 3, 0))
	return p
}

// Container is a Docker container.
type Container struct {
	ID, Image, Command, Name string
	Args                     []string
	Front                    []string // what Docker shows as its command, if a script of the image starts Args
	Entry                    int      // how many of Args are an entry point that it was given instead of its image's
	Created                  time.Time
	Started                  time.Time // zero: when it was created
	Finished                 time.Time // zero while it runs
	Exit                     int       // its status then
	Ports                    [][2]uint16
	Privileged, HostPID      bool
	HostNet, GPUs            bool
	Cards                    []int  // which of them; nil for all
	Lacks                    string // one that it asked for and that is not there
	Host, Dir, User          string // its host name if one was given, and where and as whom it runs
	Binds, Env, Caps         []string
	PID                      int               // its first process on the host
	Restart                  string            // what Docker does when it ends: "unless-stopped" and so on
	Labels                   map[string]string // Compose finds its containers by them
	Networks                 []string          // by name; empty for the bridge
	Address                  string            // on the first of them, if it is not the bridge
	Base, Layer              string            // of an image that was built here: what it was made from, and its ID
	TTY, Input, Remove       bool              // what it was made with: a terminal, an open input, and to go when it ends
	Paused                   bool
	Error                    string   // why it could not be started
	Check                    []string // the command of its health check, and when it runs first
	CheckAfter               time.Duration
	Asked, AskedHost         json.RawMessage // what the API was asked for, to give back in inspect
}

// Shown is its command as Docker has it.
func (c Container) Shown() []string {
	if c.Front != nil {
		return c.Front
	}
	return c.Args
}

// Brief is its command as docker ps has it: twenty characters at most.
func (c Container) Brief() string {
	r := []rune(strings.Join(c.Shown(), " "))
	if len(r) > 20 {
		r = append(r[:19:19], '…')
	}
	return strconv.Quote(string(r))
}

// Image is a Docker image.
type Image struct {
	Repo, Tag, ID string
	Created       time.Time
	Bytes         int64
	Local         bool // built or loaded here: no registry knows it

	Base            string // what one that was built here was made from, and what its Dockerfile says
	Entry, Cmd, Env []string
	Dir, User       string
}

// VLLMImage is the image the inference job runs.
func VLLMImage(m *identity.Machine) string { return "vllm/vllm-openai:v" + m.Versions.VLLM }

// Served is the model name the job answers to: the last part of its path.
func Served(m *identity.Machine) string { return path.Base(telemetry.JobOf(m).Model) }

// serveArgs is how the job was started: whoever did it wrote the options down in an order of their own.
func serveArgs(m *identity.Machine) []string {
	j := telemetry.JobOf(m)
	l := [][]string{{"--tensor-parallel-size", strconv.Itoa(len(m.GPUs))}, {"--max-model-len", strconv.Itoa(j.Room)}, {"--gpu-memory-utilization", fmt.Sprint(j.Share)}, {"--served-model-name", Served(m)},
		{"--host", "0.0.0.0"}, {"--port", "8000"}, {"--disable-fastapi-docs"}}
	tools, thoughts := Parsers(j.Model)
	if l = append(l, []string{"--enable-auto-tool-choice"}, []string{"--tool-call-parser", tools}); thoughts != "" {
		l = append(l, []string{"--reasoning-parser", thoughts})
	}
	m.Seed.Rand("job/args").Shuffle(len(l), func(i, k int) { l[i], l[k] = l[k], l[i] })
	return append([]string{"serve", j.Model}, slices.Concat(l...)...)
}

// Parsers are the names vLLM has for how a model writes tool calls, and for how it sets its thoughts apart, or "".
func Parsers(model string) (tools, thoughts string) {
	switch model = strings.ToLower(model); {
	case strings.Contains(model, "glm"):
		return "glm47", "glm45"
	case strings.Contains(model, "kimi"):
		return "kimi_k2", "kimi_k2"
	case strings.Contains(model, "deepseek"):
		return "deepseek_v32", "deepseek_v3"
	}
	return "hermes", ""
}

// Containers lists the machine's containers, newest first.
func Containers(m *identity.Machine) []Container {
	if m.Serves() {
		return nil
	}
	j := telemetry.JobOf(m)
	model := path.Base(j.Model)
	short := strings.ToLower(strings.SplitN(model, "-", 2)[0])
	mk := func(name string) string { return m.Own().Hex("container/"+name, 64) }
	before := func(what string, least, most time.Duration) time.Time {
		return j.Start.Add(-m.Story.Offset("container/"+what, least, most))
	}
	script, name := evaluation(m)
	l := []Container{
		{ID: mk("vllm"), Image: VLLMImage(m), Command: `"` + ("vllm serve " + telemetry.ModelsDir(m))[:18] + `…"`, Args: append([]string{"vllm"}, serveArgs(m)...), Name: "vllm-" + short, Created: j.Start, Ports: [][2]uint16{{8000, 8000}},
			Binds: []string{telemetry.ModelsDir(m) + ":" + telemetry.ModelsDir(m) + ":ro", "/root/.cache/huggingface:/root/.cache/huggingface"}, Env: []string{"HF_TOKEN=" + Bait(m).HF, "NVIDIA_VISIBLE_DEVICES=all", "VLLM_WORKER_MULTIPROC_METHOD=spawn"}, PID: j.PID - 86, GPUs: true, Restart: "unless-stopped"},
		{ID: mk("dcgm"), Image: "nvcr.io/nvidia/k8s/dcgm-exporter:4.6.1-4.8.4-distroless", Command: `"/usr/bin/dcgm-expor…"`, Args: []string{"/usr/bin/dcgm-exporter"}, Name: "dcgm-exporter",
			Created: before("dcgm", 12*time.Minute, 5*time.Hour), Ports: [][2]uint16{{9400, 9400}}, Privileged: true, Env: []string{"DCGM_EXPORTER_LISTEN=:9400"}, PID: j.PID - 212, Restart: "unless-stopped"},
		{ID: mk("eval"), Image: "nvcr.io/nvidia/pytorch:26.07-py3", Command: `"/usr/local/bin/entr…"`, Args: []string{"/usr/local/bin/entrypoint.sh", "python", script}, Name: name,
			Created: before("eval", 20*time.Hour, 60*time.Hour), Finished: before("eval/end", 6*time.Hour, 19*time.Hour), Binds: []string{m.Pick("eval/bind", "/raid:/raid", "/raid:/raid:ro", "/raid:/data", "/raid:/workspace/raid", "/raid:/mnt/raid", telemetry.ModelsDir(m)+":/models:ro", telemetry.ModelsDir(m)+":"+telemetry.ModelsDir(m), "/root:/workspace", "/raid:/scratch")}},
	}
	if m.Role != "" { // the scheduler has the GPUs of the others
		return l[1:]
	}
	return l
}

// evaluation is the program of the container that has ended, and that one's name. A benchmark has the name it has, but
// where the file is and what it is called is up to whoever wrote it.
func evaluation(m *identity.Machine) (script, name string) {
	what := m.Pick("eval/what", "mmlu", "gpqa", "gsm8k", "humaneval", "ifeval", "hellaswag", "arc", "mbpp", "bbh", "truthfulqa", "winogrande", "drop", "longbench", "mtbench")
	dir := m.Pick("eval/dir", "", "eval/", "evals/", "scripts/", "bench/", "tools/", "src/", "benchmarks/", "scripts/eval/", "tests/")
	script = dir + m.Pick("eval/form", "run_%s", "eval_%s", "%s", "%s_eval", "bench_%s", "%s_bench", "score_%s", "launch_%s") + ".py"
	switch name = m.Pick("eval/name", "eval", "bench", what, what+"-eval", m.Story.Project+"-eval", m.Story.Project+"-"+what); m.Own().Int("eval/number", 3) {
	case 0:
		name += "-" + m.Own().Hex("container/eval/name", 4)
	case 1:
		name += fmt.Sprintf("-%d", 1+m.Own().Int("eval/turn", 30))
	}
	return strings.Replace(script, "%s", what, 1), name
}

// Images lists the machine's Docker images, newest first.
func Images(m *identity.Machine) []Image {
	if m.Serves() {
		return nil
	}
	l := []Image{{Repo: "vllm/vllm-openai", Tag: "v" + m.Versions.VLLM}, {Repo: "nvcr.io/nvidia/k8s/dcgm-exporter", Tag: "4.6.1-4.8.4-distroless"},
		{Repo: "nvcr.io/nvidia/pytorch", Tag: "26.07-py3"}}
	for i, n := range []string{"cuda", "base", "tool"} { // what somebody tried once
		other := m.Pick("image/"+n, append([]string{"", "", ""}, [][]string{{"nvcr.io/nvidia/cuda:13.0.2-base-ubuntu24.04"}, {"ubuntu:22.04", "ubuntu:24.04", "debian:12", "alpine:3.20", "alpine:3.21", "ubuntu:20.04"},
			{"python:3.11-slim", "python:3.12-slim", "python:3.11", "python:3.12", "node:20", "redis:7", "postgres:16", "postgres:15", "registry:2"}}[i]...)...)
		if repo, tag, ok := strings.Cut(other, ":"); ok {
			l = append(l, Image{Repo: repo, Tag: tag})
		}
	}
	for i := range l {
		p := PublishedImage(l[i].Repo, l[i].Tag)
		l[i].ID, l[i].Created, l[i].Bytes = p.ID, p.Created, p.Unpacked
	}
	return l
}

// Processes is the machine's process table at now, before anything an attacker did to it.
func Processes(m *identity.Machine, now time.Time) []shell.Process {
	return processes(m, now, serving(m, nil))
}

func processes(m *identity.Machine, now time.Time, ports Ports) []shell.Process {
	var out []shell.Process
	total := float64(telemetry.MemoryAt(m, now).Total)
	add := func(p shell.Process) {
		if p.TTY == "" {
			p.TTY = "?"
		}
		if p.User == "" {
			p.User = "root"
		}
		if p.Start.IsZero() {
			p.Start = m.Boot
		}
		if p.PPID == 0 && p.PID > 2 {
			p.PPID = 1
		}
		if p.Time == 0 {
			p.Time = time.Duration(p.CPU / 100 * float64(max(0, now.Sub(p.Start)))).Truncate(time.Second)
		}
		p.CPU = float64(int(p.CPU*10+0.5)) / 10
		p = Sized(m, p)
		p.MEM = float64(int(float64(p.RSS)/total*1000)) / 10
		out = append(out, p)
	}
	add(shell.Process{PID: 1, Stat: "Ss", VSZ: 24824, RSS: 15220, CPU: 0.003, Args: "/sbin/init"})
	add(shell.Process{PID: 2, Stat: "S", Args: "[kthreadd]"})
	k := func(pid int, stat, name string, cpu float64) {
		add(shell.Process{PID: pid, PPID: 2, Stat: stat, CPU: rate(m, name, cpu), Args: "[" + name + "]"})
	}
	k(3, "S", "pool_workqueue_release", 0)
	for i, n := range []string{"rcu_g", "rcu_p", "slub_", "netns"} {
		k(4+i, "I<", "kworker/R-"+n, 0)
	}
	k(9, "I<", "kworker/0:0H-events_highpri", 0)
	k(12, "I<", "kworker/R-mm_pe", 0)
	for i, n := range []string{"rcu_tasks_kthread", "rcu_tasks_rude_kthread", "rcu_tasks_trace_kthread"} {
		k(13+i, "I", n, 0)
	}
	k(16, "S", "ksoftirqd/0", 0)
	k(17, "I", "rcu_preempt", 0.05)
	k(18, "S", "migration/0", 0)
	k(20, "S", "cpuhp/0", 0)
	for c := 1; c < m.CPUs; c++ {
		k(15+c*6, "S", fmt.Sprintf("cpuhp/%d", c), 0)
		k(17+c*6, "S", fmt.Sprintf("migration/%d", c), 0)
		k(18+c*6, "S", fmt.Sprintf("ksoftirqd/%d", c), 0)
	}
	pid := 15 + m.CPUs*6 + 11
	late := func(stat string, cpu float64, names ...string) {
		for _, n := range names {
			pid++
			k(pid, stat, n, cpu)
		}
	}
	late("S", 0, "kdevtmpfs", "kauditd", "khungtaskd", "oom_reaper", "kcompactd0", "kcompactd1")
	late("SN", 0, "ksmd", "khugepaged")
	late("I<", 0, "kworker/R-kinte", "kworker/R-kbloc", "kworker/R-blkcg", "kworker/R-md", "kworker/R-devfr")
	late("S", 0.01, "kswapd0", "kswapd1")
	late("I<", 0, "kworker/R-nvme-wq", "kworker/R-mlx5_", "kworker/R-ib-co", "kworker/R-rdma_", "kworker/R-ext4-")
	late("S", 0.02, "md0_raid1", "jbd2/md0-8")
	if m.Serves() {
		if m.Role == "storage" {
			late("S", 1.4, "md1_raid6", "xfsaild/md1")
			late("I", 0, "lockd")
			late("S", 0.9, slices.Repeat([]string{"nfsd"}, 64)...)
		}
	} else {
		late("S", 0.02, "jbd2/md1-8")
		late("S", 0, "nvidia-modeset/kthread_q", "nvidia-modeset/deferred_close_kthread_q")
	}
	for i := range m.GPUs {
		late("S", 0.3, fmt.Sprintf("irq/%d-nvidia", irq(m)+i))
		late("S", 0, "nv_queue")
	}
	if !m.Serves() {
		late("S", 0, "UVM global queue", "UVM deferred release queue", "UVM Tools Event Queue", "nfsv4.2-svc", "nvidia-drm/timeline-0")
	}
	u := units(m, ports)
	for i, x := range u {
		add(shell.Process{PID: x.PID, User: x.User, Stat: x.Stat, VSZ: x.VSZ, RSS: x.RSS, CPU: x.CPU, Args: x.Args})
		switch x.Name {
		case "nvidia-fabricmanager":
			add(shell.Process{PID: x.PID - 9, Stat: "Sl", VSZ: 1184212, RSS: 41872, CPU: rate(m, "nvlsm", 0.1), Args: "/opt/nvidia/nvlsm/sbin/nvlsm -F /usr/share/nvidia/nvlsm/nvlsm.conf -B --pid_file /var/run/nvidia-fabricmanager/nvlsm.pid"})
		case "cron":
			add(shell.Process{PID: u[i].PID + 7, Stat: "Ss+", TTY: "tty1", VSZ: 6104, RSS: 1920, Args: "/sbin/agetty -o -p -- \\u --noclear - linux"})
			add(shell.Process{PID: u[i].PID + 8, Stat: "Ss+", TTY: "ttyS0", VSZ: 6148, RSS: 2048, Args: "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 - vt220"})
		}
	}
	last := u[len(u)-1].PID
	for _, x := range behind(m, ports) {
		vsz, rss := x.memory(m)
		add(shell.Process{PID: x.pid, User: x.user, Stat: "Ssl", VSZ: vsz, RSS: rss, CPU: x.cpu(m), Args: x.args})
		for i, c := range x.children() {
			add(shell.Process{PID: x.pid + 1 + i, PPID: x.pid, User: c.user, Stat: c.stat, VSZ: vsz + c.vsz, RSS: c.rss + rss%4096, CPU: rate(m, x.unit+strconv.Itoa(i), c.cpu), Args: c.args})
		}
	}
	j := telemetry.JobOf(m)
	cs := Containers(m)
	for i, c := range cs {
		if !c.Finished.IsZero() {
			continue
		}
		p := c.Ports[0]
		add(shell.Process{PID: c.PID - 41, PPID: last, Start: c.Created, Stat: "Sl", VSZ: 1893456, RSS: 4224, Args: fmt.Sprintf("/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port %d -container-ip 172.17.0.%d -container-port %d -use-listen-fd", p[0], i+2, p[1])})
		add(shell.Process{PID: c.PID - 35, PPID: last, Start: c.Created, Stat: "Sl", VSZ: 1893200, RSS: 4096, Args: fmt.Sprintf("/usr/bin/docker-proxy -proto tcp -host-ip :: -host-port %d -container-ip 172.17.0.%d -container-port %d -use-listen-fd", p[0], i+2, p[1])})
		add(shell.Process{PID: c.PID - 22, Start: c.Created, Stat: "Sl", VSZ: 1238976, RSS: 14208, CPU: rate(m, "shim/"+c.Name, 0.02), Args: "/usr/bin/containerd-shim-runc-v2 -namespace moby -id " + c.ID + " -address /run/containerd/containerd.sock"})
	}
	for _, c := range cs {
		switch {
		case c.Name == "dcgm-exporter":
			add(shell.Process{PID: c.PID, PPID: c.PID - 22, Start: c.Created, Stat: "Ssl", VSZ: 2486120, RSS: 62208, CPU: rate(m, "dcgm-exporter", 0.4), Args: "/usr/bin/dcgm-exporter"})
		case c.GPUs && c.Finished.IsZero():
			add(shell.Process{PID: c.PID, PPID: c.PID - 22, Start: j.Start, Stat: "Ssl", VSZ: 38412904, RSS: 3120448, CPU: 6.8, Args: "/usr/bin/python3 /usr/local/bin/" + strings.Join(c.Args, " ")})
			add(shell.Process{PID: j.PID, PPID: c.PID, Start: j.Start.Add(19 * time.Second), Stat: "Rl", VSZ: 41230188, RSS: 4210336, CPU: 101, Args: "VLLM::EngineCore"})
			for i := range m.GPUs {
				l := fmt.Sprintf("job/worker/%d", i)
				add(shell.Process{PID: j.PID + 1 + i, PPID: j.PID, Start: j.Start.Add(31 * time.Second), Stat: "Rl", VSZ: 118201440 + int64(m.Own().Int(l, 900))*4, RSS: 7190212 + int64(m.Own().Int(l+"/rss", 9000))*4,
					CPU: 102.8 + float64(m.Own().Int(l+"/cpu", 20000))/1e4, Args: fmt.Sprintf("VLLM::Worker_TP%d", i)})
			}
		}
	}
	if q, ok := Training(m, now); ok {
		for _, x := range training8(m, q) {
			add(x)
		}
	}
	for _, p := range podProcesses(m) {
		add(p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// Comm is the kernel's 15-byte name for a process, from its command line.
func Comm(args string) string {
	c := strings.TrimPrefix(args, "[")
	if c != args {
		c = strings.TrimSuffix(c, "]")
	} else if !strings.HasPrefix(c, "VLLM::") {
		f := strings.Fields(c)
		if len(f) == 0 {
			return ""
		}
		c = strings.TrimSuffix(strings.TrimLeft(path.Base(f[0]), "-@"), ":")
		if strings.HasPrefix(c, "python3") && len(f) > 1 && strings.HasPrefix(f[1], "/") && !strings.HasSuffix(f[1], ".py") { // the program itself was started, and names its interpreter
			c = path.Base(f[1])
		}
		switch {
		case args == "/sbin/init":
			c = "systemd"
		case c == "php-fpm":
			c = "php-fpm8.3"
		case c == "next-server": // the thread is called what the process is
			c = args
		}
	}
	return c[:min(15, len(c))]
}

// Name is what a process goes by: what it calls itself, or what its command line says.
func Name(p shell.Process) string { return cmp.Or(p.Comm, Comm(p.Args)) }

// Exe is the program file of a process, or "" for a kernel thread.
func Exe(args string) string {
	f := strings.Fields(args)
	switch {
	case len(f) == 0 || f[0][0] == '[':
		return ""
	case args == "/sbin/init":
		return "/usr/lib/systemd/systemd"
	case strings.HasPrefix(args, "VLLM::") || strings.HasPrefix(f[0], "/usr/bin/python3"):
		return "/usr/bin/python3.12"
	case f[0] == "sshd:":
		return "/usr/sbin/sshd"
	case f[0] == "nginx:":
		return "/usr/sbin/nginx"
	case f[0] == "php-fpm:":
		return "/usr/sbin/php-fpm8.3"
	case f[0] == "postgres:":
		return "/usr/lib/postgresql/16/bin/postgres"
	case f[0] == "pickup" || f[0] == "qmgr":
		return "/usr/lib/postfix/sbin/" + f[0]
	case f[0] == "lightdm":
		return "/usr/sbin/lightdm"
	case strings.HasPrefix(f[0], "dovecot/"):
		return "/usr/lib/" + f[0]
	case f[0] == "next-server":
		return "/usr/bin/node"
	case f[0] == "@dbus-daemon":
		return "/usr/bin/dbus-daemon"
	case strings.HasPrefix(f[0], "/sbin/"):
		return "/usr" + f[0]
	case strings.HasPrefix(f[0], "/"):
		return f[0]
	}
	return "/usr/bin/" + path.Base(strings.TrimPrefix(f[0], "-"))
}

// Socket is a listening socket.
type Socket struct {
	UDP     bool
	Local   netip.AddrPort
	Dev     string // "lo" for the resolver's stub
	V6Any   bool   // a dual-stack socket, shown as "*"
	Backlog int
	Proc    string
	PID, FD int
	Systemd bool // held by systemd too
}

// Sockets lists what the machine listens on, with the ports that whoever logs to bus serves.
func Sockets(m *identity.Machine, bus *event.Bus) []Socket {
	ports := serving(m, bus)
	any4, any6, lo := netip.IPv4Unspecified(), netip.IPv6Unspecified(), netip.MustParseAddr("127.0.0.1")
	var out []Socket
	seen := map[uint16]bool{}
	for _, u := range units(m, ports) {
		name := Comm(u.Args)
		if u.Name == "systemd-resolved" {
			for i, a := range []string{"127.0.0.53", "127.0.0.54"} {
				s := Socket{Local: netip.AddrPortFrom(netip.MustParseAddr(a), 53), Backlog: 4096, Proc: name, PID: u.PID, FD: 15 + 2*i}
				if i == 0 {
					s.Dev = "lo"
				}
				d := s
				d.UDP, d.Backlog, d.FD = true, 0, s.FD-1
				out = append(out, d, s)
			}
		}
		for _, p := range u.Local {
			out = append(out, Socket{Local: netip.AddrPortFrom(lo, p), Backlog: pick(p == 1883, 100, 4096), Proc: name, PID: u.PID, FD: 5})
			seen[p] = true
		}
		for _, p := range u.Ports {
			seen[p] = true
			if p == 22 || p == 111 {
				out = append(out, Socket{Local: netip.AddrPortFrom(any4, p), Backlog: 4096, Proc: name, PID: u.PID, FD: 3, Systemd: true},
					Socket{Local: netip.AddrPortFrom(any6, p), Backlog: 4096, Proc: name, PID: u.PID, FD: 4, Systemd: true})
				if p == 111 {
					out = append(out, Socket{UDP: true, Local: netip.AddrPortFrom(any4, p), Proc: name, PID: u.PID, FD: 5, Systemd: true})
				}
				continue
			}
			out = append(out, Socket{Local: netip.AddrPortFrom(any6, p), V6Any: true, Backlog: 4096, Proc: name, PID: u.PID, FD: 3})
		}
	}
	for _, c := range Containers(m) {
		if !c.Finished.IsZero() {
			continue
		}
		for _, p := range c.Ports {
			seen[p[0]] = true
			out = append(out, Socket{Local: netip.AddrPortFrom(any4, p[0]), Backlog: 4096, Proc: "docker-proxy", PID: c.PID - 41, FD: 7},
				Socket{Local: netip.AddrPortFrom(any6, p[0]), Backlog: 4096, Proc: "docker-proxy", PID: c.PID - 35, FD: 7})
		}
	}
	for _, p := range Pods(m) {
		on := map[string][]string{"etcd": {"[::]:2379", "127.0.0.1:2380", "127.0.0.1:2381"}, "kube-apiserver": {"[::]:6443"},
			"kube-controller-manager": {"127.0.0.1:10257"}, "kube-scheduler": {"127.0.0.1:10259"}, "kube-proxy": {"127.0.0.1:10249", "[::]:10256"}}[p.App]
		for i, a := range on {
			x := netip.MustParseAddrPort(a)
			if !seen[x.Port()] || i > 0 {
				out = append(out, Socket{Local: x, V6Any: x.Addr().Is6(), Backlog: 4096, Proc: Comm(p.Args), PID: p.PID, FD: 7 + i})
			}
			seen[x.Port()] = true
		}
	}
	for _, x := range behind(m, ports) {
		fd := 6
		if x.unit == "gitlab-runsvdir" { // it is the nginx below it that listens
			x.args, x.pid = gitlabParts[0].args, x.pid+1
		}
		for _, p := range x.local {
			out = append(out, Socket{Local: netip.AddrPortFrom(lo, p), Backlog: pick(strings.Contains(x.args, "/java "), 100, 511), Proc: Comm(x.args), PID: x.pid, FD: 18 + m.Own().Int("web/fd/"+x.unit, 9)})
		}
		for _, o := range nodeSockets[x.unit] {
			if !seen[o.Local.Port()] || o.UDP {
				o.Proc, o.PID = Comm(x.args), x.pid
				out = append(out, o)
			}
		}
		for _, udp := range []bool{false, true} {
			for _, p := range pick(udp, x.udp, x.tcp) {
				if !udp && seen[p] {
					continue
				}
				if x.args == caddy { // Go has one socket for both families
					out = append(out, Socket{UDP: udp, Local: netip.AddrPortFrom(any6, p), V6Any: true, Backlog: pick(udp, 0, 4096), Proc: "caddy", PID: x.pid, FD: fd + 1})
					fd++
					continue
				}
				out = append(out, Socket{UDP: udp, Local: netip.AddrPortFrom(any4, p), Backlog: pick(udp, 0, cmp.Or(backlog(x.services), 4096)), Proc: Comm(x.args), PID: x.pid, FD: fd})
				if fd++; v6(x.services) {
					out = append(out, Socket{UDP: udp, Local: netip.AddrPortFrom(any6, p), Backlog: pick(udp, 0, cmp.Or(backlog(x.services), 4096)), Proc: Comm(x.args), PID: x.pid, FD: fd})
					fd++
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.UDP != b.UDP {
			return a.UDP
		}
		return !a.V6Any && !a.Local.Addr().Is6() && (b.V6Any || b.Local.Addr().Is6())
	})
	return out
}

// nodeSockets are those on which the nodes of coins speak with each other, or with a program beside them.
var nodeSockets = func() map[string][]Socket {
	at := func(s string, fd int) Socket {
		return Socket{Local: netip.MustParseAddrPort(s), Backlog: 4096, FD: fd}
	}
	all := func(s Socket) Socket { s.V6Any = true; return s }
	udp := func(s Socket) Socket { s.UDP, s.Backlog = true, 0; return s }
	return map[string][]Socket{
		"geth":     {at("127.0.0.1:8551", 11), all(at("[::]:30303", 9)), udp(all(at("[::]:30303", 10)))},
		"bitcoind": {at("127.0.0.1:8334", 27), at("0.0.0.0:8333", 26), at("[::]:8333", 25)},
		"sol":      {at("0.0.0.0:8001", 14), at("0.0.0.0:8900", 61), udp(at("0.0.0.0:8001", 13))},
	}
}()

// backlog is the queue the daemon behind services asks for, and v6 whether it listens on IPv6 with a socket of its own.
func backlog(services string) int {
	service, _, _ := strings.Cut(services, " ")
	return map[string]int{"http": 511, "https": 511, "redis": 511, "mysql": 151, "postgres": 200, "smtp": 100, "ftp": 32, "telnet": 10, "rsync": 5, "memcached": 1024, "dns": 10, "ldap": 2048, "pop3": 100, "imap": 100,
		"jupyter": 128, "comfyui": 128, "litellm": 2048, "openwebui": 2048, "langflow": 2048, "gradio": 2048, "sdwebui": 2048, "mlflow": 2048, "ray": 128, "mcp": 2048, "chroma": 2048, "marimo": 2048, "n8n": 511, "flowise": 511, "mcp-inspector": 511, "mcp-inspector-ui": 511, "openclaw": 511, "anythingllm": 511, "crawl4ai": 2048, "sglang": 2048, "lmdeploy": 2048, "kestra": 1024}[service]
}

func v6(services string) bool {
	service, _, _ := strings.Cut(services, " ")
	return map[string]bool{"http": true, "https": true, "smtp": true, "pop3": true, "imap": true, "ldap": true, "rsync": true, "dns": true, "postgres": true}[service]
}

// Reap removes a process the user was allowed to kill, from this login's table and from /proc, so it is still gone
// when the attacker comes back. It reports whether the process was there. Every command that kills should use it.
func Reap(s *shell.Sys, pid int) bool {
	if !s.Procs.Kill(pid) {
		return false
	}
	s.FS.Hide(fmt.Sprintf("/proc/%d", pid))
	return true
}

// baseProcesses is the table a login starts with: the machine's, less what this source killed earlier.
func baseProcesses(s *shell.Sys) []shell.Process {
	if s == nil || s.Deps.Machine == nil {
		return nil
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	ports := serving(s.Deps.Machine, s.Deps.Bus)
	all := processes(s.Deps.Machine, now, ports)
	if s.FS == nil {
		return all
	}
	root := *s.FS
	root.UID, root.GID = 0, 0
	Withdraw(&root, absent(s.Deps.Machine, ports))
	left, err := root.ReadDir("/proc")
	if err != nil {
		return all
	}
	have := make(map[string]bool, len(left))
	for _, i := range left {
		have[i.Name] = true
	}
	late := map[int]bool{} // programs that Build did not know of have no directory in /proc
	if exposed.Load() == nil && s.Deps.Machine.Role == "" {
		for _, x := range behind(s.Deps.Machine, ports) {
			for i := range 5 {
				late[x.pid+i] = true
			}
		}
	}
	if q, ok := Training(s.Deps.Machine, now); ok { // it may have begun since
		for _, x := range training8(s.Deps.Machine, q) {
			late[x.PID] = true
		}
	}
	out := all[:0]
	for _, p := range all {
		if have[fmt.Sprint(p.PID)] || late[p.PID] {
			out = append(out, p)
		}
	}
	return out
}

// daemonOf is the program that a session's commands are children of, as the visitor's process table has it: it may have been
// started again since the machine was.
func daemonOf(s *shell.Sys) int {
	x, ok := servant(s.Deps, s.Sess)
	if !ok {
		return 0
	}
	for _, p := range s.Procs.List() {
		if p.PID == x.pid || p.Args == x.args && p.User == x.user {
			return p.PID
		}
	}
	return 0
}

// served implements shell.Served from what /proc has of the service.
func served(s *shell.Sys) (env []string, dir string, ok bool) {
	x, ok := servant(s.Deps, s.Sess)
	if !ok || x.user != s.User.Name {
		return nil, "", false
	}
	at := "/proc/" + strconv.Itoa(x.pid)
	n, d := s.FS.Overlay().Original(at+"/environ"), s.FS.Overlay().Original(at+"/cwd")
	if n == nil || d == nil {
		return nil, "", false
	}
	return strings.Split(strings.TrimSuffix(string(n.Data), "\x00"), "\x00"), d.Target, true
}

// Serves is the command line of the service that a session came to, and nil for one that has logged in.
func Serves(d svc.Deps, s *svc.Session) []string {
	x, _ := servant(d, s)
	return strings.Fields(x.args)
}

func init() {
	shell.BaseProcesses, shell.Daemon, shell.Served = baseProcesses, daemonOf, served
}

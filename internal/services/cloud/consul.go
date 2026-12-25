package cloud

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// envoys are the releases of the proxy that each version of Consul knows how to configure.
var envoys = func() map[string]web.A {
	old := web.A{"1.33.0", "1.32.3", "1.31.5", "1.30.9", "1.29.12", "1.28.7"}
	mid := web.A{"1.34.1", "1.33.2", "1.32.5", "1.31.8"}
	return map[string]web.A{"1.20.6": old, "1.21.0": old, "1.21.1": old, "1.21.2": mid[1:], "1.21.3": mid, "1.21.4": mid,
		"1.21.5": {"1.34.7", "1.33.9", "1.32.12", "1.31.10"}, "1.22.0": {"1.35.3", "1.34.7", "1.33.9", "1.32.12"}}
}()

// goes are the versions of Go that they were built with.
var goes = map[string]string{"1.20.6": "1.23.8", "1.21.0": "1.23.7", "1.21.1": "1.23.7", "1.21.2": "1.23.10", "1.21.3": "1.23.10", "1.21.4": "1.23.12", "1.21.5": "1.25.0", "1.22.0": "1.25.3"}

type consulService struct {
	id, name, addr string
	port, index    int
	tags           web.A
	meta           web.O
}

type consulCheck struct {
	id, name, notes, status, out string
	kind, every, wait            string
	service                      *consulService // nil for one of the node
	index                        int
}

// consulNotes is what a source registered.
type consulNotes struct {
	mu       sync.Mutex
	services []*consulService
	checks   []consulCheck
	n        int
}

// next numbers a change.
func (n *consulNotes) next(r *web.Req) int {
	n.n++
	return int(9000+telemetry.Counter(r.M, "consul/index", 0.001, r.Now)) + n.n
}

// placed is a service of the catalogue with the node that it is on.
type placed struct {
	s  *consulService
	on world.Host
}

// consulNamed is how this organisation registers a service: what it calls it, and what it hangs on it.
func consulNamed(m *identity.Machine, name string, port, index int, h world.Host) *consulService {
	r := m.Seed.Rand("consul/service/" + name)
	env := m.Pick("consul/env", "prod", "production", "live", "main", "int", "core")
	switch m.Seed.Int("consul/names", 5) {
	case 0:
		name = env + "-" + name
	case 1:
		name += "-" + env
	case 2:
		name = m.Story.Team + "-" + name
	}
	id := name
	switch m.Seed.Int("consul/ids", 4) {
	case 0:
		id += "-" + h.Name
	case 1:
		id += "-1"
	}
	tags := web.A{}
	for _, i := range r.Perm(8)[:r.IntN(3)] {
		tags = append(tags, []string{env, "http", "internal", m.Story.Slug, "v" + strconv.Itoa(1+r.IntN(4)), "metrics", m.Story.Team, "tcp"}[i])
	}
	return &consulService{id: id, name: name, addr: h.IP.String(), port: port, tags: tags, meta: web.O{}, index: index}
}

// consulOwn is the service that the agent of this machine has.
func consulOwn(m *identity.Machine) *consulService {
	return consulNamed(m, m.Pick("consul/own", "vllm", "llm", "llm-api", "inference", "model-server", "completions", "serving", "chat-api"), 8000, 31, world.Host{Name: m.Hostname, IP: m.PrivateIP})
}

// consulOthers are what the other servers have registered.
func consulOthers(m *identity.Machine) (l []placed) {
	r, on := m.Seed.Rand("consul/others"), world.Peers(m)[5:]
	all := []struct {
		name string
		port int
	}{{"mlflow", 5000}, {"postgres", 5432}, {"redis", 6379}, {"registry", 5000}, {"grafana", 3000}, {"prometheus", 9090}, {"nats", 4222}, {"rabbitmq", 5672}, {"gitea", 3000}, {"loki", 3100}, {"clickhouse", 8123}, {"airflow", 8080}, {"temporal", 7233}, {"qdrant", 6333}}
	for n, i := range r.Perm(len(all))[:2+r.IntN(5)] {
		h := on[r.IntN(len(on))]
		l = append(l, placed{consulNamed(m, all[i].name, all[i].port, 18+2*n, h), h})
	}
	return l
}

func consul(d svc.Deps) *web.App {
	release := d.Machine.Story.Release("consul")
	version, commit := release.Version, release.Commit[:8]
	kv, notes := &web.PerSource[folder]{}, &web.PerSource[consulNotes]{}
	base := func(r *web.Req) map[string]string {
		b, of := world.Bait(r.M), r.M.Story.Word("config")
		return map[string]string{of + "/mlflow/database_url": "postgresql://mlflow:" + b.DBPassword + "@" + r.M.Story.Host("head") + ":5432/mlflow", of + "/registry/password": b.Registry, of + "/registry/username": "deploy", of + "/s3/access_key": b.S3ID, of + "/s3/endpoint": "http://" + r.M.Story.Host("storage") + ":9000", of + "/s3/secret_key": b.S3Secret, r.M.Story.Word("deploy") + "/" + r.M.Story.Word("inference") + "/model": world.Served(r.M)}
	}
	node := func(r *web.Req, h world.Host) web.O {
		return web.O{"ID", r.M.Seed.UUID("consul/" + h.Name), "Node", h.Name, "Address", h.IP.String(), "Datacenter", "dc1", "TaggedAddresses", web.O{"lan", h.IP.String(), "lan_ipv4", h.IP.String(), "wan", h.IP.String(), "wan_ipv4", h.IP.String()}, "Meta", web.O{"consul-network-segment", "", "consul-version", version}, "CreateIndex", 7, "ModifyIndex", 12}
	}
	all := func(r *web.Req) *consulNotes { return notes.For(r) }
	// run does what a health check does, which is how an open agent is turned into a shell. Its result is kept.
	run := func(r *web.Req, id string, c any) {
		status, out := "critical", ""
		script := web.Join(web.Strs(c, "Args"))
		if s := web.Join(web.Strs(c, "ScriptArgs")); s != "" {
			script = s
		}
		if s := web.Str(c, "Script"); s != "" {
			script = s
		}
		at := web.Str(c, "HTTP") + web.Str(c, "TCP") + web.Str(c, "GRPC")
		switch {
		case script != "":
			r.Sess.Tag("exploit")
			var n int
			out, n = r.Output(script, "consul check "+event.Cut(id, 100))
			status = pick(n == 0, "passing", pick(n == 1, "warning", "critical"))
		case at != "": // nothing is asked for it
			host := at
			if u, err := url.Parse(at); err == nil && u.Host != "" {
				host = u.Host
			}
			why := "dial tcp " + event.Cut(host, 200) + ": i/o timeout"
			if h, _, _ := strings.Cut(host, ":"); h == "localhost" || strings.HasPrefix(h, "127.") {
				why = "dial tcp " + event.Cut(host, 200) + ": connect: connection refused"
			}
			out = pick(web.Str(c, "HTTP") != "", "Get \""+event.Cut(at, 400)+"\": "+why, why)
		}
		n := all(r)
		n.mu.Lock()
		defer n.mu.Unlock()
		if i := slices.IndexFunc(n.checks, func(x consulCheck) bool { return x.id == id }); i >= 0 {
			n.checks[i].status, n.checks[i].out = status, event.Cut(out, 4096)
		}
	}
	// checks adds the checks of l, for a service or for the node, and runs them once the client has its answer.
	checks := func(r *web.Req, l []any, s *consulService) (run2 []func()) {
		n := all(r)
		n.mu.Lock()
		defer n.mu.Unlock()
		for i, c := range l[:min(len(l), 8)] {
			x := consulCheck{id: event.Cut(web.Str(c, "CheckID")+pick(web.Str(c, "CheckID") == "", web.Str(c, "ID"), ""), 200), name: event.Cut(web.Str(c, "Name"), 200), notes: event.Cut(web.Str(c, "Notes"), 400), status: "critical", every: event.Cut(web.Str(c, "Interval"), 20), wait: "0s", index: n.next(r)}
			switch {
			case web.Str(c, "TTL") != "":
				x.kind, x.every = "ttl", "0s"
			case web.Str(c, "HTTP") != "":
				x.kind = "http"
			case web.Str(c, "TCP") != "":
				x.kind = "tcp"
			case web.Str(c, "GRPC") != "":
				x.kind = "grpc"
			default:
				x.kind = "script"
			}
			if st := web.Str(c, "Status"); st == "passing" || st == "warning" {
				x.status = st
			}
			if s != nil {
				if x.id == "" {
					x.id = "service:" + s.id + pick(len(l) > 1, fmt.Sprintf(":%d", i+1), "")
				}
				if x.name == "" {
					x.name = "Service '" + s.name + "' check"
				}
				x.wait, x.service = "", s
			}
			if x.id == "" {
				x.id = x.name
			}
			n.checks = slices.DeleteFunc(n.checks, func(o consulCheck) bool { return o.id == x.id })
			if len(n.checks) < 64 {
				n.checks = append(n.checks, x)
			}
			if x.kind != "ttl" {
				run2 = append(run2, func() { run(r, x.id, c) })
			}
		}
		slices.SortFunc(n.checks, func(a, b consulCheck) int { return strings.Compare(a.id, b.id) })
		return run2
	}
	after := func(r *web.Req, l []func()) {
		r.W.WriteHeader(200)
		r.W.Flush()
		for _, f := range l {
			f()
		}
	}
	// lists are the checks that a registration has, under every name that was ever valid for them.
	lists := func(in any) (l []any) {
		for _, k := range []string{"Check", "check"} {
			if c := web.At(in, k); c != nil {
				l = append(l, c)
			}
		}
		return append(append(l, web.List(in, "Checks")...), web.List(in, "checks")...)
	}
	// input is what was sent. The names of its fields may be written in any way, and the client writes them with capitals.
	input := func(r *web.Req) (any, bool) {
		if r.In() == nil {
			err := jsonsize.Unmarshal(r.Body, new(any))
			r.Text(400, "Request decode failed: "+pick(err == nil || len(r.Body) == 0, "EOF", fmt.Sprint(err)))
			return nil, false
		}
		return hashiNames(r.In(), 0), true
	}
	register := func(r *web.Req) {
		in, ok := input(r)
		if !ok {
			return
		}
		name := event.Cut(web.Str(in, "Name"), 200)
		r.Command("register "+name, map[string]any{"body": string(r.Body)})
		if name == "" {
			r.Text(400, "Missing service name")
			return
		}
		n := all(r)
		s := &consulService{id: event.Cut(web.Str(in, "ID"), 200), name: name, addr: event.Cut(web.Str(in, "Address"), 200), port: web.Int(in, 0, 0, 65535, "Port"), meta: web.O{}, tags: web.A{}}
		if s.id == "" {
			s.id = name
		}
		for _, t := range web.Strs(in, "Tags") {
			if len(s.tags) < 32 {
				s.tags = append(s.tags, event.Cut(t, 200))
			}
		}
		if m, ok := web.At(in, "Meta").(map[string]any); ok && len(r.Body) < 16<<10 {
			for _, k := range slices.Sorted(maps.Keys(m)) {
				s.meta = append(s.meta, k, m[k])
			}
		}
		n.mu.Lock()
		s.index = n.next(r)
		n.services = slices.DeleteFunc(n.services, func(o *consulService) bool { return o.id == s.id })
		if len(n.services) < 64 {
			n.services = append(n.services, s)
			slices.SortFunc(n.services, func(a, b *consulService) int { return strings.Compare(a.id, b.id) })
		}
		n.mu.Unlock()
		after(r, checks(r, lists(in), s))
	}
	registerCheck := func(r *web.Req) {
		in, ok := input(r)
		if !ok {
			return
		}
		r.Command("register check "+event.Cut(web.Str(in, "Name"), 200), map[string]any{"body": string(r.Body)})
		if web.Str(in, "Name") == "" {
			r.Text(400, "Missing check name")
			return
		}
		kind := false
		for _, k := range []string{"Args", "ScriptArgs", "Script", "HTTP", "TCP", "UDP", "GRPC", "TTL", "AliasNode", "AliasService", "OSService", "H2PING"} {
			kind = kind || web.At(in, k) != nil && web.At(in, k) != ""
		}
		if !kind {
			r.Text(400, "Invalid check: TTL must be > 0 for TTL checks")
			return
		}
		var of *consulService
		if id := web.Str(in, "ServiceID"); id != "" {
			n := all(r)
			n.mu.Lock()
			if i := slices.IndexFunc(n.services, func(s *consulService) bool { return s.id == id }); i >= 0 {
				of = n.services[i]
			}
			n.mu.Unlock()
			if of == nil {
				r.Text(400, "ServiceID \""+event.Cut(id, 200)+"\" does not exist")
				return
			}
		}
		after(r, checks(r, []any{in}, of))
	}
	// global takes what is meant for the whole catalogue. An agent does not run the checks in it, but whoever sends one there
	// thinks that it does.
	global := func(r *web.Req) {
		in, ok := input(r)
		if !ok {
			return
		}
		r.Command("register node "+event.Cut(web.Str(in, "Node"), 200), map[string]any{"body": string(r.Body)})
		if web.Str(in, "Node") == "" || web.Str(in, "Address") == "" {
			r.Text(400, "Must provide node and address")
			return
		}
		hashiSend(r, 200, true)
	}
	gone := func(r *web.Req, id, what string) {
		n := all(r)
		n.mu.Lock()
		defer n.mu.Unlock()
		a, b := len(n.services), len(n.checks)
		if what == "service" {
			n.services = slices.DeleteFunc(n.services, func(s *consulService) bool { return s.id == id })
			n.checks = slices.DeleteFunc(n.checks, func(c consulCheck) bool { return c.service != nil && c.service.id == id })
		} else {
			n.checks = slices.DeleteFunc(n.checks, func(c consulCheck) bool { return c.id == id })
		}
		r.Command("deregister "+what+" "+event.Cut(id, 200), nil)
		if a == len(n.services) && b == len(n.checks) && (what != "service" || id != consulOwn(r.M).id) {
			r.Text(404, "Unknown "+what+" ID \""+event.Cut(id, 200)+"\". Ensure that the "+what+" ID is passed, not the "+what+" name.")
			return
		}
		r.W.WriteHeader(200)
	}
	here := func(r *web.Req) world.Host { return world.Host{Name: r.M.Hostname, IP: r.M.PrivateIP} }
	// local are the services of this agent.
	local := func(r *web.Req) []*consulService {
		n := all(r)
		n.mu.Lock()
		defer n.mu.Unlock()
		l := append([]*consulService{consulOwn(r.M)}, n.services...)
		slices.SortStableFunc(l, func(a, b *consulService) int { return strings.Compare(a.id, b.id) })
		return l
	}
	// checked are the checks on this agent, with those of one service or, if what is "", all. The catalogue has the one
	// that every node has as well, and numbers what changes.
	checked := func(r *web.Req, only func(consulCheck) bool, catalogue bool) (l web.A) {
		n := all(r)
		n.mu.Lock()
		defer n.mu.Unlock()
		l = web.A{}
		cs := slices.Clone(n.checks)
		if catalogue {
			cs = append(cs, consulCheck{id: "serfHealth", name: "Serf Health Status", status: "passing", out: "Agent alive and reachable", index: 11})
			slices.SortFunc(cs, func(a, b consulCheck) int { return strings.Compare(a.id, b.id) })
		}
		for _, c := range cs {
			if only != nil && !only(c) {
				continue
			}
			o := web.O{"Node", r.M.Hostname, "CheckID", c.id, "Name", c.name, "Status", c.status, "Notes", c.notes, "Output", c.out}
			if c.service != nil {
				o = append(o, "ServiceID", c.service.id, "ServiceName", c.service.name, "ServiceTags", c.service.tags)
			} else {
				o = append(o, "ServiceID", "", "ServiceName", "", "ServiceTags", web.A{})
			}
			at := pick(catalogue, c.index, 0)
			l = append(l, o.With("Type", c.kind, "Interval", c.every, "Timeout", c.wait, "ExposedPort", 0, "Definition", web.O{}, "CreateIndex", at, "ModifyIndex", at))
		}
		return l
	}
	of := func(name string) func(consulCheck) bool {
		return func(c consulCheck) bool { return c.service != nil && c.service.name == name }
	}
	agentService := func(s *consulService) web.O {
		return web.O{"ID", s.id, "Service", s.name, "Tags", s.tags, "Meta", s.meta, "Port", s.port, "Address", s.addr, "Weights", web.O{"Passing", 1, "Warning", 1}, "EnableTagOverride", false, "Datacenter", "dc1"}
	}
	member := func(r *web.Req) web.O {
		return web.O{"Name", r.M.Hostname, "Addr", r.M.PrivateIP.String(), "Port", 8301, "Tags", web.O{"acls", "0", "bootstrap", "1", "build", version + ":" + commit, "dc", "dc1", "ft_fs", "1", "ft_si", "1", "grpc_tls_port", "8503", "id", r.M.Seed.UUID("consul/" + r.M.Hostname), "port", "8300", "raft_vsn", "3", "role", "consul", "segment", "", "vsn", "2", "vsn_max", "3", "vsn_min", "2", "wan_join_port", "8302"},
			"Status", 1, "ProtocolMin", 1, "ProtocolMax", 5, "ProtocolCur", 2, "DelegateMin", 2, "DelegateMax", 5, "DelegateCur", 4}
	}
	index := func(r *web.Req) int64 { return 9000 + telemetry.Counter(r.M, "consul/index", 0.001, r.Now) }
	self := func(r *web.Req) {
		h, last := here(r), fmt.Sprint(index(r))
		n := all(r)
		n.mu.Lock()
		counts := [4]int{}
		for _, c := range n.checks {
			counts[pick(c.kind == "script", 0, pick(c.kind == "ttl", 1, 2))]++
		}
		counts[3] = len(n.services) + 1
		n.mu.Unlock()
		serf := web.O{"coordinate_resets", "0", "encrypted", "false", "event_queue", "0", "event_time", "2", "failed", "0", "health_score", "0", "intent_queue", "0", "left", "0", "member_time", "1", "members", "1", "query_queue", "0", "query_time", "1"}
		hashiSend(r, 200, web.O{"Config", web.O{"Datacenter", "dc1", "PrimaryDatacenter", "dc1", "NodeName", h.Name, "NodeID", r.M.Seed.UUID("consul/" + h.Name), "Revision", commit, "Server", true, "Version", version, "BuildDate", built["consul"][version][0]},
			"DebugConfig", web.O{"ACLsEnabled", false, "ACLTokens", web.O{"EnablePersistence", false}, "BindAddr", h.IP.String(), "Bootstrap", true, "ClientAddrs", web.A{"0.0.0.0"}, "DataDir", "/opt/consul", "DisableRemoteExec", true, "EnableLocalScriptChecks", true, "EnableRemoteScriptChecks", true, "EnableDebug", false, "HTTPPort", 8500, "UIConfig", web.O{"Enabled", false}},
			"Coord", web.O{"Vec", web.A{0, 0, 0, 0, 0, 0, 0, 0}, "Error", 1.5, "Adjustment", 0, "Height", web.Raw("1e-05")}, "Member", member(r),
			"Stats", web.O{"agent", web.O{"check_monitors", fmt.Sprint(counts[0]), "check_ttls", fmt.Sprint(counts[1]), "checks", fmt.Sprint(counts[0] + counts[1] + counts[2]), "services", fmt.Sprint(counts[3])},
				"build", web.O{"prerelease", "", "revision", commit, "version", version, "version_metadata", ""},
				"consul", web.O{"acl", "disabled", "bootstrap", "true", "known_datacenters", "1", "leader", "true", "leader_addr", h.IP.String() + ":8300", "server", "true"},
				"raft", web.O{"applied_index", last, "commit_index", last, "fsm_pending", "0", "last_contact", "0", "last_log_index", last, "last_log_term", "4", "last_snapshot_index", "0", "last_snapshot_term", "0", "latest_configuration", "[{Suffrage:Voter ID:" + r.M.Seed.UUID("consul/"+h.Name) + " Address:" + h.IP.String() + ":8300}]", "latest_configuration_index", "0", "num_peers", "0", "protocol_version", "3", "protocol_version_max", "3", "protocol_version_min", "0", "snapshot_version_max", "1", "snapshot_version_min", "0", "state", "Leader", "term", "4"},
				"runtime", web.O{"arch", "amd64", "cpu_count", fmt.Sprint(r.M.CPUs), "goroutines", fmt.Sprint(180 + r.M.Seed.Int("consul/goroutines", 60)), "max_procs", fmt.Sprint(r.M.CPUs), "os", "linux", "version", "go" + goes[version]}, "serf_lan", serf, "serf_wan", serf},
			"Meta", web.O{"consul-network-segment", "", "consul-version", version},
			"xDS", web.O{"SupportedProxies", web.O{"envoy", envoys[version]}, "Port", 8503, "Ports", web.O{"Plaintext", -1, "TLS", 8503}}})
	}
	peer := func(r *web.Req) web.O {
		return web.O{"ID", r.M.Seed.UUID("consul/" + r.M.Hostname), "Node", r.M.Hostname, "Address", r.M.PrivateIP.String() + ":8300", "Leader", true, "ProtocolVersion", "3", "Voter", true, "LastIndex", index(r)}
	}
	catalogue := func(r *web.Req) (l []placed) {
		l = append(l, placed{&consulService{id: "consul", name: "consul", port: 8300, tags: web.A{}, meta: web.O{"grpc_port", "-1", "grpc_tls_port", "8503", "non_voter", "false", "raft_version", "3", "read_replica", "false", "serf_protocol_current", "2", "serf_protocol_max", "5", "serf_protocol_min", "1", "version", version}, index: 14}, here(r)})
		l = append(l, consulOthers(r.M)...)
		for _, s := range local(r) {
			l = append(l, placed{s, here(r)})
		}
		slices.SortStableFunc(l, func(a, b placed) int { return strings.Compare(a.s.name, b.s.name) })
		return l
	}
	proxy := web.O{"Mode", "", "MeshGateway", web.O{}, "Expose", web.O{}}
	health := func(r *web.Req) web.A { // of the services with the name in the path
		l := web.A{}
		for _, x := range catalogue(r) {
			s := x.s
			if s.name != r.Arg("name") {
				continue
			}
			cs := web.A{web.O{"Node", x.on.Name, "CheckID", "serfHealth", "Name", "Serf Health Status", "Status", "passing", "Notes", "", "Output", "Agent alive and reachable", "ServiceID", "", "ServiceName", "", "ServiceTags", web.A{}, "Type", "", "Interval", "", "Timeout", "", "ExposedPort", 0, "Definition", web.O{}, "CreateIndex", 11, "ModifyIndex", 11}}
			if x.on.Name == r.M.Hostname {
				cs = checked(r, func(c consulCheck) bool { return c.service == nil || c.service.id == s.id }, true)
			}
			if r.Query().Has("passing") && slices.ContainsFunc(cs, func(c any) bool { return web.Str(c, "Status") != "passing" }) {
				continue
			}
			l = append(l, web.O{"Node", node(r, x.on), "Service", web.O{"ID", s.id, "Service", s.name, "Tags", s.tags, "Address", s.addr, "Meta", s.meta, "Port", s.port, "Weights", web.O{"Passing", 1, "Warning", 1}, "EnableTagOverride", false, "Proxy", proxy, "Connect", web.O{}, "PeerName", "", "CreateIndex", s.index, "ModifyIndex", s.index}, "Checks", cs})
		}
		return l
	}
	// ttl is how a program reports on itself.
	ttl := func(r *web.Req) {
		id, how := r.Arg("id"), r.Arg("how")
		status, out := map[string]string{"pass": "passing", "warn": "warning", "fail": "critical"}[how], r.Q("note")
		if how == "update" {
			status, out = web.Str(r.In(), "Status"), web.Str(r.In(), "Output")
		}
		n := all(r)
		n.mu.Lock()
		defer n.mu.Unlock()
		i := slices.IndexFunc(n.checks, func(c consulCheck) bool { return c.id == id })
		switch {
		case status == "":
			r.Text(400, "Invalid check status: '"+event.Cut(web.Str(r.In(), "Status"), 40)+"'")
		case i < 0:
			r.Text(404, "Unknown check ID \""+event.Cut(id, 200)+"\". Ensure that the check ID is passed, not the check name.")
		case n.checks[i].kind != "ttl":
			r.Text(500, "CheckID \""+event.Cut(id, 200)+"\" does not have associated TTL")
		default:
			n.checks[i].status, n.checks[i].out = event.Cut(status, 20), event.Cut(out, 4096)
			r.W.WriteHeader(200)
		}
	}
	// monitor is the agent's log as it is written: on a quiet machine only the checks that fail have something to say.
	monitor := func(r *web.Req) {
		r.Command("monitor", nil)
		if !r.Stream("text/plain; charset=utf-8", "") {
			return
		}
		ctx := r.Watch()
		for web.Sleep(ctx, 10*time.Second) {
			for _, c := range checked(r, nil, false) {
				if s := web.Str(c, "Status"); s != "passing" && web.Str(c, "Type") != "ttl" {
					if _, err := fmt.Fprintf(r.W, "%s [WARN]  agent: Check is now %s: check=%s\n", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), s, web.Str(c, "CheckID")); err != nil {
						return
					}
				}
			}
			r.W.Flush()
		}
	}
	// txn does several things with the keys at once.
	txn := func(r *web.Req) {
		in, ok := input(r)
		l, isList := in.([]any)
		if !ok || !isList || len(l) > 64 {
			if ok {
				r.Text(400, "Failed to parse body: "+pick(isList, "too many operations", "json: cannot unmarshal object into Go value of type api.TxnOps"))
			}
			return
		}
		f := kv.For(r)
		m, keys := f.over(base(r))
		done, bad := web.A{}, web.A{}
		show := func(k string, v any) {
			i := 40 + r.M.Seed.Int("consul/index/"+k, 9000)
			done = append(done, web.O{"KV", web.O{"LockIndex", 0, "Key", k, "Flags", 0, "Value", v, "CreateIndex", i, "ModifyIndex", i}})
		}
		for i, op := range l {
			verb, k := web.Str(op, "KV", "Verb"), event.Cut(web.Str(op, "KV", "Key"), 512)
			r.Command("kv "+event.Cut(verb, 40)+" "+event.Cut(k, 300), nil)
			switch verb {
			case "set", "cas", "lock":
				v, _ := base64.StdEncoding.DecodeString(web.Str(op, "KV", "Value"))
				f.set(k, string(v))
				show(k, nil)
			case "delete", "delete-cas", "delete-tree":
				for _, x := range keys {
					if x == k || verb == "delete-tree" && strings.HasPrefix(x, k) {
						f.set(x, "")
					}
				}
			case "get-tree":
				for _, x := range keys {
					if strings.HasPrefix(x, k) {
						show(x, base64.StdEncoding.EncodeToString([]byte(m[x])))
					}
				}
			case "get":
				if v, ok := m[k]; ok {
					show(k, base64.StdEncoding.EncodeToString([]byte(v)))
				} else {
					bad = append(bad, web.O{"OpIndex", i, "What", "key \"" + k + "\" doesn't exist"})
				}
			}
			m, keys = f.over(base(r))
		}
		if len(bad) > 0 {
			hashiSend(r, 409, web.O{"Results", nil, "Errors", bad, "Index", index(r), "LastContact", 0, "KnownLeader", true, "ConsistencyLevel", "", "NotModified", false, "Backend", 0, "ResultsFilteredByACLs", false})
			return
		}
		hashiSend(r, 200, web.O{"Results", done, "Errors", nil})
	}
	store := func(r *web.Req) {
		f, k := kv.For(r), r.Arg("key")
		m, keys := f.over(base(r))
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			var hit []string
			tree := r.Query().Has("recurse") || r.Query().Has("keys")
			for _, x := range keys {
				if x == k || tree && strings.HasPrefix(x, k) {
					hit = append(hit, x)
				}
			}
			if len(hit) == 0 && !r.Query().Has("keys") {
				r.W.WriteHeader(404)
				return
			}
			if r.Query().Has("keys") {
				hashiSend(r, 200, append([]string{}, hit...))
				return
			}
			if r.Query().Has("raw") {
				r.Text(200, m[hit[0]])
				return
			}
			l := web.A{}
			for _, x := range hit {
				i := 40 + r.M.Seed.Int("consul/index/"+x, 9000)
				l = append(l, web.O{"LockIndex", 0, "Key", x, "Flags", 0, "Value", base64.StdEncoding.EncodeToString([]byte(m[x])), "CreateIndex", i, "ModifyIndex", i})
			}
			hashiSend(r, 200, l)
		case http.MethodPut:
			r.Command("kv put "+event.Cut(k, 300), map[string]any{"value": event.Cut(string(r.Body), 4096)})
			hashiSend(r, 200, f.set(event.Cut(k, 512), string(r.Body)))
		case http.MethodDelete:
			r.Command("kv delete "+event.Cut(k, 300), nil)
			for _, x := range keys {
				if x == k || r.Query().Has("recurse") && strings.HasPrefix(x, k) {
					f.set(x, "")
				}
			}
			hashiSend(r, 200, true)
		}
	}
	return &web.App{Front: "consul/" + version, Style: hashiStyle, MaxBody: 1 << 20,
		Before: func(r *web.Req) bool {
			if strings.HasPrefix(r.URL.Path, "/v1/") {
				r.W.Set("Vary", "Accept-Encoding")
				r.W.Set("X-Consul-Default-Acl-Policy", "allow")
				if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/v1/agent") && !strings.HasPrefix(r.URL.Path, "/v1/status") && !strings.HasPrefix(r.URL.Path, "/v1/acl") && !strings.HasPrefix(r.URL.Path, "/v1/operator") {
					r.W.Set("X-Consul-Query-Backend", "blocking-query")
					r.W.Set("X-Consul-Index", fmt.Sprint(index(r)))
					r.W.Set("X-Consul-Knownleader", "true")
					r.W.Set("X-Consul-Lastcontact", "0")
				}
			}
			return true
		},
		Missing: func(r *web.Req) {
			for _, h := range []string{"Vary", "X-Consul-Default-Acl-Policy", "X-Consul-Query-Backend", "X-Consul-Index", "X-Consul-Knownleader", "X-Consul-Lastcontact"} {
				r.W.Del(h)
			}
			r.Bare(404, pick(strings.HasPrefix(r.URL.Path, "/v1/"), "Invalid URL path: not a recognized HTTP API endpoint\n", "Invalid URL path: if attempting to use the HTTP API, ensure the path starts with '/v1/'\n"))
		},
		WrongMethod: func(r *web.Req) {
			r.W.Set("Allow", "OPTIONS,"+r.Allowed())
			r.Text(405, "method "+event.Cut(r.Method, 20)+" not allowed")
		},
		Routes: []web.Route{
			// It is off unless somebody turns it on. Its page names a dozen scripts, and we have none of them.
			web.On("", "/", func(r *web.Req) {
				r.Bare(200, "Consul Agent: UI disabled. To enable, set ui_config.enabled=true in the agent configuration and restart.")
			}),
			web.On("GET", "/v1/agent/self", self),
			web.On("GET", "/v1/status/leader", func(r *web.Req) { hashiSend(r, 200, r.M.PrivateIP.String()+":8300") }),
			web.On("GET", "/v1/status/peers", func(r *web.Req) { hashiSend(r, 200, web.A{r.M.PrivateIP.String() + ":8300"}) }),
			web.On("GET", "/v1/agent/members", func(r *web.Req) { hashiSend(r, 200, web.A{member(r)}) }),
			web.On("GET", "/v1/catalog/datacenters", func(r *web.Req) { hashiSend(r, 200, web.A{"dc1"}) }),
			web.On("GET", "/v1/catalog/nodes", func(r *web.Req) {
				l := web.A{}
				for _, h := range cluster.Nodes(r.M) {
					l = append(l, node(r, h))
				}
				hashiSend(r, 200, l)
			}),
			web.On("GET", "/v1/catalog/services", func(r *web.Req) {
				tags := map[string][]string{}
				for _, x := range catalogue(r) {
					for _, t := range x.s.tags {
						tags[x.s.name] = append(tags[x.s.name], t.(string)) //nolint:forcetypeassert // they were strings when they came
					}
					tags[x.s.name] = append([]string{}, tags[x.s.name]...)
				}
				o := web.O{}
				for _, k := range slices.Sorted(maps.Keys(tags)) {
					slices.Sort(tags[k])
					o = append(o, k, slices.Compact(tags[k]))
				}
				hashiSend(r, 200, o)
			}),
			web.On("GET", "/v1/catalog/service/{name}", func(r *web.Req) {
				l := web.A{}
				for _, x := range catalogue(r) {
					if s := x.s; s.name == r.Arg("name") {
						n := node(r, x.on)
						n[slices.Index(n, any("Meta"))] = "NodeMeta"
						l = append(l, n[:len(n)-4].With("ServiceKind", "", "ServiceID", s.id, "ServiceName", s.name, "ServiceTags", s.tags, "ServiceAddress", s.addr, "ServiceWeights", web.O{"Passing", 1, "Warning", 1}, "ServiceMeta", s.meta, "ServicePort", s.port, "ServiceSocketPath", "", "ServiceEnableTagOverride", false, "ServiceProxy", proxy, "ServiceConnect", web.O{}, "ServiceLocality", nil, "CreateIndex", s.index, "ModifyIndex", s.index))
					}
				}
				hashiSend(r, 200, l)
			}),
			web.On("GET", "/v1/catalog/node/{name}", func(r *web.Req) {
				for _, h := range cluster.Nodes(r.M) {
					if h.Name != r.Arg("name") {
						continue
					}
					l := web.O{}
					for _, x := range catalogue(r) {
						if s := x.s; x.on.Name == h.Name {
							l = append(l, s.id, web.O{"ID", s.id, "Service", s.name, "Tags", s.tags, "Address", s.addr, "Meta", s.meta, "Port", s.port, "Weights", web.O{"Passing", 1, "Warning", 1}, "EnableTagOverride", false, "Proxy", proxy, "Connect", web.O{}, "PeerName", "", "CreateIndex", s.index, "ModifyIndex", s.index})
						}
					}
					hashiSend(r, 200, web.O{"Node", node(r, h), "Services", l})
					return
				}
				hashiSend(r, 200, nil)
			}),
			web.On("GET", "/v1/health/service/{name}", func(r *web.Req) { hashiSend(r, 200, health(r)) }),
			web.On("GET", "/v1/health/checks/{name}", func(r *web.Req) { hashiSend(r, 200, checked(r, of(r.Arg("name")), true)) }),
			web.On("GET", "/v1/health/state/{state}", func(r *web.Req) {
				hashiSend(r, 200, checked(r, func(c consulCheck) bool { return r.Arg("state") == "any" || r.Arg("state") == c.status }, true))
			}),
			web.On("GET", "/v1/health/node/{name}", func(r *web.Req) {
				hashiSend(r, 200, checked(r, func(consulCheck) bool { return r.Arg("name") == r.M.Hostname }, true))
			}),
			web.On("GET", "/v1/agent/services", func(r *web.Req) {
				o := web.O{}
				for _, s := range local(r) {
					o = append(o, s.id, agentService(s))
				}
				hashiSend(r, 200, o)
			}),
			web.On("GET", "/v1/agent/service/{id}", func(r *web.Req) {
				for _, s := range local(r) {
					if s.id == r.Arg("id") {
						o := agentService(s)
						hashiSend(r, 200, slices.Insert(o, len(o)-2, any("ContentHash"), any(r.M.Seed.Hex("consul/hash/"+s.id, 16))))
						return
					}
				}
				r.Text(404, "unknown service ID: "+event.Cut(r.Arg("id"), 200))
			}),
			web.On("GET", "/v1/agent/checks", func(r *web.Req) {
				o := web.O{}
				for _, c := range checked(r, nil, false) {
					o = append(o, web.Str(c, "CheckID"), c)
				}
				hashiSend(r, 200, o)
			}),
			web.On("PUT", "/v1/agent/service/register", register), web.On("PUT", "/v1/agent/check/register", registerCheck), web.On("PUT", "/v1/catalog/register", global),
			web.On("PUT", "/v1/agent/service/deregister/{id}", func(r *web.Req) { gone(r, r.Arg("id"), "service") }), web.On("PUT", "/v1/agent/check/deregister/{id}", func(r *web.Req) { gone(r, r.Arg("id"), "check") }),
			web.On("PUT", "/v1/agent/check/{how}/{id}", ttl), web.On("PUT", "/v1/catalog/deregister", func(r *web.Req) { hashiSend(r, 200, true) }),
			web.On("GET", "/v1/agent/monitor", monitor), web.On("PUT", "/v1/txn", txn),
			web.On("GET", "/v1/agent/version", func(r *web.Req) {
				hashiSend(r, 200, web.O{"SHA", commit, "BuildDate", built["consul"][version][0], "HumanVersion", version, "FIPS", ""})
			}),
			web.On("GET", "/v1/operator/raft/configuration", func(r *web.Req) { hashiSend(r, 200, web.O{"Servers", web.A{peer(r)}, "Index", 0}) }),
			web.On("GET", "/v1/operator/autopilot/health", func(r *web.Req) {
				hashiSend(r, 200, web.O{"Healthy", true, "FailureTolerance", 0, "Servers", web.A{web.O{"ID", r.M.Seed.UUID("consul/" + r.M.Hostname), "Name", r.M.Hostname, "Address", r.M.PrivateIP.String() + ":8300", "SerfStatus", "alive", "Version", version, "Leader", true, "LastContact", "0s", "LastTerm", 4, "LastIndex", index(r), "Healthy", true, "Voter", true, "StableSince", r.M.Boot.Add(41 * time.Second).UTC().Format(time.RFC3339)}}})
			}),
			web.On("GET", "/v1/operator/autopilot/state", func(r *web.Req) {
				id := r.M.Seed.UUID("consul/" + r.M.Hostname)
				hashiSend(r, 200, web.O{"Healthy", true, "FailureTolerance", 0, "OptimisticFailureTolerance", 0, "Servers", web.O{id, web.O{"ID", id, "Name", r.M.Hostname, "Address", r.M.PrivateIP.String() + ":8300", "NodeStatus", "alive", "Version", version, "LastContact", "0s", "LastTerm", 4, "LastIndex", index(r), "Healthy", true, "StableSince", r.M.Boot.Add(41 * time.Second).UTC().Format(time.RFC3339Nano), "ReadReplica", false, "Status", "leader",
					"Meta", web.O{"consul-network-segment", "", "consul-version", version}, "NodeType", "voter"}}, "Leader", id, "Voters", web.A{id}})
			}),
			web.On("GET", "/v1/connect/intentions", func(r *web.Req) { hashiSend(r, 200, web.A{}) }),
			web.On("PUT", "/v1/session/create", func(r *web.Req) { r.Command("session create", nil); hashiSend(r, 200, web.O{"ID", web.UUID()}) }),
			web.On("PUT", "/v1/session/destroy/{id}", func(r *web.Req) { hashiSend(r, 200, true) }),
			web.On("GET", "/v1/session/list", func(r *web.Req) { hashiSend(r, 200, web.A{}) }), web.On("GET", "/v1/event/list", func(r *web.Req) { hashiSend(r, 200, web.A{}) }),
			web.On("GET", "/v1/coordinate/nodes", func(r *web.Req) { hashiSend(r, 200, web.A{}) }), web.On("GET", "/v1/query", func(r *web.Req) { hashiSend(r, 200, web.A{}) }),
			web.On("GET", "/v1/config/{kind}", func(r *web.Req) { hashiSend(r, 200, web.A{}) }),
			web.On("PUT", "/v1/event/fire/{name}", func(r *web.Req) {
				r.Command("event fire "+event.Cut(r.Arg("name"), 200), map[string]any{"body": string(r.Body)})
				hashiSend(r, 200, web.O{"ID", web.UUID(), "Name", event.Cut(r.Arg("name"), 200), "Payload", pick[any](len(r.Body) == 0, nil, base64.StdEncoding.EncodeToString(r.Body)), "NodeFilter", event.Cut(r.Q("node"), 200), "ServiceFilter", event.Cut(r.Q("service"), 200), "TagFilter", event.Cut(r.Q("tag"), 200), "Version", 1, "LTime", 0})
			}),
			web.On("GET", "/v1/acl/{x...}", func(r *web.Req) { r.Text(401, "ACL support disabled") }), web.On("PUT", "/v1/acl/{x...}", func(r *web.Req) { r.Text(401, "ACL support disabled") }),
			web.On("GET,PUT,DELETE", "/v1/kv/{key...}", store),
		}}
}

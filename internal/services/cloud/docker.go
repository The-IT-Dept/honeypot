// Package cloud holds the pretend infrastructure services: container engines and orchestrators, their stores, and the
// monitoring and build tools round them. Commands sent to them run in the shared fake shell; nothing is ever pulled,
// scheduled or built.
package cloud

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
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
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("docker", docker) } // 2375

const dockerAPI = "1.51"

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

func dockerError(r *web.Req, code int, msg string) { r.JSON(code, web.O{"message", msg}) }

func docker(d svc.Deps) *web.App {
	v := d.Machine.Versions.Docker
	one := func(h func(*web.Req, *engine, world.Container)) web.Handler {
		return func(r *web.Req) {
			e := engines.For(r)
			c, ok := e.find(r, r.Arg("id"))
			if !ok {
				dockerError(r, 404, "No such container: "+event.Cut(r.Arg("id"), 200))
				return
			}
			h(r, e, c)
		}
	}
	ping := func(r *web.Req) {
		r.W.Set("Builder-Version", "2")
		r.W.Set("Cache-Control", "no-cache, no-store, must-revalidate")
		r.W.Set("Pragma", "no-cache")
		r.W.Set("Swarm", "inactive")
		r.Text(200, pick(r.Method == http.MethodHead, "", "OK"))
	}
	list := func(v ...any) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	routes := []web.Route{
		web.On("GET", "/_ping", ping), web.On("GET", "/version", dockerVersion), web.On("GET", "/info", dockerInfo),
		web.On("GET", "/containers/json", dockerPS), web.On("POST", "/containers/create", dockerCreate), web.On("POST", "/containers/prune", func(r *web.Req) { r.JSON(200, web.O{"ContainersDeleted", nil, "SpaceReclaimed", 0}) }),
		web.On("GET", "/containers/{id}/json", one(dockerInspect)), web.On("POST", "/containers/{id}/start", one(dockerStart)), web.On("POST", "/containers/{id}/restart", one(dockerStart)),
		web.On("POST", "/containers/{id}/attach", one(dockerAttach)), web.On("GET", "/containers/{id}/logs", one(dockerLogs)), web.On("POST", "/containers/{id}/wait", one(dockerWait)),
		web.On("POST", "/containers/{id}/stop", one(dockerStop)), web.On("POST", "/containers/{id}/kill", one(dockerStop)), web.On("DELETE", "/containers/{id}", one(dockerRemove)),
		web.On("POST", "/containers/{id}/exec", one(dockerExecNew)), web.On("PUT", "/containers/{id}/archive", one(dockerCopyIn)),
		web.On("POST", "/containers/{id}/{verb}", one(func(r *web.Req, _ *engine, c world.Container) {
			r.Command(r.Arg("verb")+" "+c.Name, nil)
			r.W.WriteHeader(204)
		})), // resize, rename, pause…
		web.On("GET", "/containers/{id}/top", one(func(r *web.Req, _ *engine, c world.Container) {
			r.JSON(200, web.O{"Titles", web.A{"UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"}, "Processes", web.A{web.A{"root", strconv.Itoa(max(c.PID, 41)), "1", "3", c.Created.Format("Jan02"), "?", "00:41:07", strings.Join(c.Args, " ")}}})
		})),
		web.On("POST", "/exec/{id}/start", dockerExecStart), web.On("GET", "/exec/{id}/json", dockerExecInspect), web.On("POST", "/exec/{id}/resize", func(r *web.Req) { r.W.WriteHeader(200) }),
		web.On("GET", "/images/json", dockerImages), web.On("POST", "/images/create", dockerPull), web.On("GET", "/images/{name...}", dockerImage), web.On("DELETE", "/images/{name...}", dockerImage), web.On("POST", "/images/{name...}", dockerImage),
		web.On("POST", "/build", dockerBuild),
		web.On("POST", "/auth", func(r *web.Req) {
			in := r.In()
			r.Log(event.Event{Kind: event.Login, User: web.Str(in, "username"), Password: web.Str(in, "password"), Host: web.Str(in, "serveraddress"), Data: map[string]any{"accepted": true, "how": "docker auth"}})
			r.JSON(200, web.O{"IdentityToken", "", "Status", "Login Succeeded"})
		}),
		web.On("GET", "/networks", func(r *web.Req) {
			l := web.A{}
			for _, n := range [][2]string{{"bridge", "bridge"}, {"host", "host"}, {"none", "null"}} {
				l = append(l, web.O{"Name", n[0], "Id", r.M.Seed.Hex("net/"+n[0], 64), "Created", r.M.Boot.Add(31 * time.Second).Format(time.RFC3339Nano), "Scope", "local", "Driver", n[1], "EnableIPv4", true, "EnableIPv6", false, "IPAM", web.O{"Driver", "default", "Options", nil, "Config", pick(n[0] == "bridge", web.A{web.O{"Subnet", "172.17.0.0/16", "Gateway", "172.17.0.1"}}, nil)}, "Internal", false, "Attachable", false, "Ingress", false, "Containers", web.O{}, "Options", web.O{}, "Labels", web.O{}})
			}
			r.JSON(200, l)
		}),
		web.On("GET", "/volumes", func(r *web.Req) { r.JSON(200, web.O{"Volumes", web.A{}, "Warnings", nil}) }),
		web.On("GET", "/events", func(r *web.Req) {
			for range 60 {
				if !r.Stream("application/json", "") || !r.Sleep(10*time.Second) {
					return
				}
			}
		}),
		web.On("GET", "/plugins", list()), web.On("GET", "/secrets", noSwarm), web.On("GET", "/services", noSwarm), web.On("GET", "/nodes", noSwarm), web.On("GET", "/swarm", noSwarm), web.On("GET", "/tasks", noSwarm),
	}
	for _, x := range routes[:len(routes):len(routes)] { // the API version in front is optional
		routes = append(routes, web.On(x.Methods, "/v{api}"+x.Path, x.Do))
	}
	return &web.App{Style: web.GoHTTP, MaxBody: 2 << 20, Routes: routes, Missing: func(r *web.Req) { dockerError(r, 404, "page not found") },
		Headers: [][2]string{{"Api-Version", dockerAPI}, {"Docker-Experimental", "false"}, {"Ostype", "linux"}, {"Server", "Docker/" + v + " (linux)"}},
		Before: func(r *web.Req) bool {
			if a := r.Header.Get("X-Registry-Auth"); a != "" {
				registryAuth(r, a)
			}
			ver, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v"), "/")
			if n, ok := strings.CutPrefix(ver, "1."); ok && strings.HasPrefix(r.URL.Path, "/v") {
				if minor, err := strconv.Atoi(n); err == nil && minor > 51 {
					dockerError(r, 400, fmt.Sprintf("client version 1.%d is too new. Maximum supported API version is %s", minor, dockerAPI))
					return false
				} else if err == nil && minor < 24 {
					dockerError(r, 400, fmt.Sprintf("client version 1.%d is too old. Minimum supported API version is 1.24, please upgrade your client to a newer version", minor))
					return false
				}
			}
			return true
		}}
}

func noSwarm(r *web.Req) {
	dockerError(r, 503, `This node is not a swarm manager. Use "docker swarm init" or "docker swarm join" to connect this node to swarm and try again.`)
}

// registryAuth notes the registry password a client sends along with a pull.
func registryAuth(r *web.Req, h string) {
	b, err := base64.StdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(h[:min(len(h), 16<<10)]))
	if err != nil {
		b, _ = base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(h[:min(len(h), 16<<10)]))
	}
	var v any
	if json.Unmarshal(b, &v) != nil || web.Str(v, "username")+web.Str(v, "password")+web.Str(v, "identitytoken") == "" {
		return
	}
	r.Log(event.Event{Kind: event.Login, User: web.Str(v, "username"), Password: web.Str(v, "password") + web.Str(v, "identitytoken"), Host: web.Str(v, "serveraddress"), Data: map[string]any{"accepted": true, "how": "x-registry-auth"}})
}

func dockerVersion(r *web.Req) {
	v, k := r.M.Versions.Docker, r.M.Versions.Kernel
	const built = "2025-11-05T14:43:35.000000000+00:00"
	r.JSON(200, web.O{"Platform", web.O{"Name", "Docker Engine - Community"}, "Components", web.A{
		web.O{"Name", "Engine", "Version", v, "Details", web.O{"ApiVersion", dockerAPI, "Arch", "amd64", "BuildTime", built, "Experimental", "false", "GitCommit", "89c5e8f", "GoVersion", "go1.24.9", "KernelVersion", k, "MinAPIVersion", "1.24", "Os", "linux"}},
		web.O{"Name", "containerd", "Version", "v1.7.28", "Details", web.O{"GitCommit", "b98a3aace656320842a23f4a392a33f46af97866"}}, web.O{"Name", "runc", "Version", "1.3.3", "Details", web.O{"GitCommit", "v1.3.3-0-gd842d77"}}, web.O{"Name", "docker-init", "Version", "0.19.0", "Details", web.O{"GitCommit", "de40ad0"}}},
		"Version", v, "ApiVersion", dockerAPI, "MinAPIVersion", "1.24", "GitCommit", "89c5e8f", "GoVersion", "go1.24.9", "Os", "linux", "Arch", "amd64", "KernelVersion", k, "BuildTime", built})
}

func dockerInfo(r *web.Req) {
	m, e := r.M, engines.For(r)
	up, all := 0, e.list(r)
	for _, c := range all {
		if c.Finished.IsZero() {
			up++
		}
	}
	sum := func(id string) web.O { return web.O{"ID", id} }
	r.JSON(200, web.O{"ID", m.Seed.UUID("docker/id"), "Containers", len(all), "ContainersRunning", up, "ContainersPaused", 0, "ContainersStopped", len(all) - up, "Images", len(e.images(r)), "Driver", "overlay2",
		"DriverStatus", web.A{web.A{"Backing Filesystem", "extfs"}, web.A{"Supports d_type", "true"}, web.A{"Using metacopy", "false"}, web.A{"Native Overlay Diff", "true"}, web.A{"userxattr", "false"}},
		"Plugins", web.O{"Volume", web.A{"local"}, "Network", web.A{"bridge", "host", "ipvlan", "macvlan", "null", "overlay"}, "Authorization", nil, "Log", web.A{"awslogs", "fluentd", "gcplogs", "gelf", "journald", "json-file", "local", "splunk", "syslog"}},
		"MemoryLimit", true, "SwapLimit", true, "CpuCfsPeriod", true, "CpuCfsQuota", true, "CPUShares", true, "CPUSet", true, "PidsLimit", true, "IPv4Forwarding", true, "Debug", false, "NFd", 41 + 9*up, "OomKillDisable", false, "NGoroutines", 58 + 12*up, "SystemTime", r.Now.Format(time.RFC3339Nano),
		"LoggingDriver", "json-file", "CgroupDriver", "systemd", "CgroupVersion", "2", "NEventsListener", 0, "KernelVersion", m.Versions.Kernel, "OperatingSystem", "Ubuntu " + m.Versions.Ubuntu + " LTS", "OSVersion", "24.04", "OSType", "linux", "Architecture", "x86_64", "IndexServerAddress", "https://index.docker.io/v1/",
		"RegistryConfig", web.O{"IndexConfigs", web.O{"docker.io", web.O{"Mirrors", web.A{}, "Name", "docker.io", "Official", true, "Secure", true}}, "InsecureRegistryCIDRs", web.A{"::1/128", "127.0.0.0/8"}, "Mirrors", nil},
		"NCPU", m.CPUs, "MemTotal", telemetry.MemoryAt(m, r.Now).Total << 10, "GenericResources", nil, "DockerRootDir", "/var/lib/docker", "HttpProxy", "", "HttpsProxy", "", "NoProxy", "", "Name", m.Hostname, "Labels", web.A{}, "ExperimentalBuild", false, "ServerVersion", m.Versions.Docker,
		"Runtimes", web.O{"io.containerd.runc.v2", web.O{"path", "runc"}, "nvidia", web.O{"path", "nvidia-container-runtime"}, "runc", web.O{"path", "runc"}}, "DefaultRuntime", "runc",
		"Swarm", web.O{"NodeID", "", "NodeAddr", "", "LocalNodeState", "inactive", "ControlAvailable", false, "Error", "", "RemoteManagers", nil}, "LiveRestoreEnabled", false, "Isolation", "", "InitBinary", "docker-init",
		"ContainerdCommit", sum("b98a3aace656320842a23f4a392a33f46af97866"), "RuncCommit", sum("v1.3.3-0-gd842d77"), "InitCommit", sum("de40ad0"), "SecurityOptions", web.A{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"}, "ProductLicense", "Community Engine",
		"FirewallBackend", web.O{"Driver", "iptables"}, "CDISpecDirs", web.A{"/etc/cdi", "/var/run/cdi"}, "Containerd", web.O{"Address", "/run/containerd/containerd.sock", "Namespaces", web.O{"Containers", "moby", "Plugins", "plugins.moby"}},
		"Warnings", web.A{"[DEPRECATION NOTICE]: API is accessible on http://0.0.0.0:2375 without encryption.\n         Access to the remote API is equivalent to root access on the host. Refer\n         to the 'Docker daemon attack surface' section in the documentation for\n         more information: https://docs.docker.com/go/attack-surface/\nIn future versions this will be a hard failure preventing the daemon from starting! Learn more at: https://docs.docker.com/go/api-security/"}})
}

// The shell's docker command keeps what a source did to its containers in this file of the source's own file system.
// Using it too makes a container started here appear in "docker ps" there.
const dockerState = "/run/systemd/propagate/.docker"

// ledger is that file. The field names are the shell command's.
type ledger struct {
	Added   []world.Container
	Stopped map[string]int64
	Started map[string]int64
	Removed []string
	Images  []world.Image
	NoImage []string
}

func loadLedger(f *vfs.FS) (l ledger) {
	if b, err := f.ReadFile(dockerState); err == nil {
		_ = json.Unmarshal(b, &l)
	}
	if l.Stopped == nil {
		l.Stopped = map[string]int64{}
	}
	if l.Started == nil {
		l.Started = map[string]int64{}
	}
	return l
}

func (l ledger) save(f *vfs.FS) {
	if b, err := json.Marshal(l); err == nil && len(b) < 256<<10 {
		_ = f.MkdirAll(path.Dir(dockerState), 0o755)
		_ = f.WriteFile(dockerState, b, 0o600)
	}
}

// engine is one source's containers that were made through the API, as far as memory goes.
type engine struct {
	mu    sync.Mutex
	boxes map[string]*box
	order []string
	execs map[string]*box
	turns []string
}

var engines = web.PerSource[engine]{Max: 64}

// change edits the shared record of containers.
func (e *engine) change(r *web.Req, f func(*ledger)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fs := r.FS()
	l := loadLedger(fs)
	f(&l)
	l.save(fs)
}

func (e *engine) list(r *web.Req) []world.Container {
	l := loadLedger(r.FS())
	all := append(slices.Clone(l.Added), world.Containers(r.M)...)
	all = slices.DeleteFunc(all, func(c world.Container) bool { return slices.Contains(l.Removed, c.ID) })
	for i := range all {
		if at, ok := l.Stopped[all[i].ID]; ok && at > 0 {
			all[i].Finished = time.Unix(at, 0)
		} else if ok {
			all[i].Finished = time.Time{}
		}
	}
	return all
}

func (e *engine) find(r *web.Req, name string) (world.Container, bool) {
	name = strings.TrimPrefix(name, "/")
	for _, c := range e.list(r) {
		if name != "" && (c.Name == name || strings.HasPrefix(c.ID, name)) {
			return c, true
		}
	}
	return world.Container{}, false
}

func (e *engine) images(r *web.Req) []world.Image {
	l := loadLedger(r.FS())
	all := append(slices.Clone(l.Images), world.Images(r.M)...)
	return slices.DeleteFunc(all, func(i world.Image) bool { return slices.Contains(l.NoImage, i.Repo+":"+i.Tag) })
}

func splitImage(s string) (repo, tag string) {
	s, _, _ = strings.Cut(s, "@")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "docker.io/"), "library/")
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, '/') {
		return s[:i], s[i+1:]
	}
	return s, "latest"
}

func (e *engine) image(r *web.Req, name string) (world.Image, bool) {
	repo, tag := splitImage(name)
	id := strings.TrimPrefix(name, "sha256:")
	for _, i := range e.images(r) {
		if i.Repo == repo && i.Tag == tag || len(id) >= 6 && strings.HasPrefix(i.ID, id) {
			return i, true
		}
	}
	return world.Image{}, false
}

func ago(d time.Duration) string {
	for _, u := range []struct {
		d    time.Duration
		name string
	}{{14 * 24 * time.Hour, "weeks"}, {48 * time.Hour, "days"}, {2 * time.Hour, "hours"}, {2 * time.Minute, "minutes"}} {
		if d >= u.d {
			unit := map[string]time.Duration{"weeks": 7 * 24 * time.Hour, "days": 24 * time.Hour, "hours": time.Hour, "minutes": time.Minute}[u.name]
			return fmt.Sprintf("%d %s", d/unit, u.name)
		}
	}
	switch {
	case d < time.Second:
		return "Less than a second"
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", d/time.Second)
	}
	return "About a minute"
}

func dockerPS(r *web.Req) {
	e := engines.For(r)
	l := web.A{}
	every := r.Q("all") == "1" || strings.EqualFold(r.Q("all"), "true")
	for n, c := range e.list(r) {
		up := c.Finished.IsZero()
		if !up && !every {
			continue
		}
		state, status := "running", "Up "+ago(r.Now.Sub(c.Created))
		if !up {
			state, status = "exited", "Exited (0) "+ago(r.Now.Sub(c.Finished))+" ago"
			if b := e.box(c.ID); b != nil && !b.started() {
				state, status = "created", "Created"
			}
		}
		i, _ := e.image(r, c.Image)
		l = append(l, web.O{"Id", c.ID, "Names", web.A{"/" + c.Name}, "Image", c.Image, "ImageID", "sha256:" + i.ID, "Command", strings.Join(c.Args, " "), "Created", c.Created.Unix(), "Ports", dockerPorts(c, up), "Labels", web.O{}, "State", state, "Status", status,
			"HostConfig", web.O{"NetworkMode", "bridge"}, "NetworkSettings", web.O{"Networks", web.O{"bridge", dockerNet(r.M, c, n, up)}}, "Mounts", dockerMounts(c)})
	}
	r.JSON(200, l)
}

func dockerPorts(c world.Container, up bool) web.A {
	l := web.A{}
	for _, p := range c.Ports {
		if up {
			for _, ip := range []string{"0.0.0.0", "::"} {
				l = append(l, web.O{"IP", ip, "PrivatePort", p[1], "PublicPort", p[0], "Type", "tcp"})
			}
		}
	}
	return l
}

func dockerMounts(c world.Container) web.A {
	l := web.A{}
	for _, b := range c.Binds {
		f := strings.Split(b, ":")
		if len(f) > 1 {
			ro := len(f) > 2 && strings.Contains(f[2], "ro")
			l = append(l, web.O{"Type", "bind", "Source", f[0], "Destination", f[1], "Mode", strings.Join(f[2:], ":"), "RW", !ro, "Propagation", "rprivate"})
		}
	}
	return l
}

func dockerNet(m *identity.Machine, c world.Container, n int, up bool) web.O {
	own := world.Containers(m) // the machine's own keep the addresses they have in ps and arp
	if i := slices.IndexFunc(own, func(x world.Container) bool { return x.ID == c.ID }); i >= 0 {
		n = i
	} else {
		n += len(own)
	}
	ip, mac, gw := "", "", ""
	if up {
		ip, mac, gw = fmt.Sprintf("172.17.0.%d", 2+n%250), world.ContainerMAC(n), "172.17.0.1"
	}
	return web.O{"IPAMConfig", nil, "Links", nil, "Aliases", nil, "MacAddress", mac, "DriverOpts", nil, "GwPriority", 0, "NetworkID", m.Seed.Hex("net/bridge", 64), "EndpointID", pick(up, m.Seed.Hex("endpoint/"+c.ID, 64), ""), "Gateway", gw, "IPAddress", ip, "IPPrefixLen", pick(up, 16, 0), "IPv6Gateway", "", "GlobalIPv6Address", "", "GlobalIPv6PrefixLen", 0, "DNSNames", nil}
}

func dockerInspect(r *web.Req, e *engine, c world.Container) {
	up := c.Finished.IsZero()
	b := e.box(c.ID)
	code, status, finished := 0, "running", "0001-01-01T00:00:00Z"
	host, conf := web.O{"Binds", c.Binds, "NetworkMode", "bridge", "RestartPolicy", web.O{"Name", pick(b == nil, "unless-stopped", "no"), "MaximumRetryCount", 0}, "Privileged", c.Privileged, "PidMode", "", "Runtime", "runc"}, web.O{"Hostname", c.ID[:12], "User", "", "Tty", false, "OpenStdin", false, "Env", c.Env, "Cmd", c.Args, "Image", c.Image, "WorkingDir", "", "Entrypoint", nil, "Labels", web.O{}}
	if b != nil {
		if code, _ = b.exit(); !b.started() {
			status = "created"
		}
		host = append(web.O{}, b.host...)
		conf = append(web.O{}, b.conf...)
	}
	if !up && status != "created" {
		status, finished = "exited", c.Finished.UTC().Format(time.RFC3339Nano)
	}
	i, _ := e.image(r, c.Image)
	r.JSON(200, web.O{"Id", c.ID, "Created", c.Created.UTC().Format(time.RFC3339Nano), "Path", append(slices.Clone(c.Args), "")[0], "Args", c.Args[min(1, len(c.Args)):],
		"State", web.O{"Status", status, "Running", up, "Paused", false, "Restarting", false, "OOMKilled", false, "Dead", false, "Pid", pick(up, max(c.PID, 20117), 0), "ExitCode", code, "Error", "", "StartedAt", pick(status == "created", "0001-01-01T00:00:00Z", c.Created.UTC().Add(300*time.Millisecond).Format(time.RFC3339Nano)), "FinishedAt", finished},
		"Image", "sha256:" + i.ID, "Name", "/" + c.Name, "RestartCount", 0, "Driver", "overlay2", "Platform", "linux", "MountLabel", "", "ProcessLabel", "", "AppArmorProfile", pick(c.Privileged, "unconfined", "docker-default"), "ExecIDs", nil, "HostConfig", host,
		"Mounts", dockerMounts(c), "Config", conf, "NetworkSettings", web.O{"Bridge", "", "SandboxID", r.M.Seed.Hex("sandbox/"+c.ID, 64), "Ports", web.O{}, "Networks", web.O{"bridge", dockerNet(r.M, c, 0, up)}}})
}

func dockerImages(r *web.Req) {
	l := web.A{}
	for _, i := range engines.For(r).images(r) {
		l = append(l, web.O{"Containers", -1, "Created", i.Created.Unix(), "Id", "sha256:" + i.ID, "Labels", nil, "ParentId", "", "RepoDigests", web.A{i.Repo + "@sha256:" + r.M.Seed.Hex("digest/"+i.Repo+i.Tag, 64)}, "RepoTags", web.A{i.Repo + ":" + i.Tag}, "SharedSize", -1, "Size", i.Bytes})
	}
	r.JSON(200, l)
}

// dockerImage serves /images/NAME/json, /history, /tag, /push and DELETE. A name may have slashes in it.
func dockerImage(r *web.Req) {
	e := engines.For(r)
	name, verb := r.Arg("name"), ""
	if r.Method != http.MethodDelete {
		i := strings.LastIndexByte(name, '/')
		name, verb = name[:max(i, 0)], name[i+1:]
	}
	i, ok := e.image(r, name)
	if !ok {
		repo, tag := splitImage(name)
		dockerError(r, 404, "No such image: "+event.Cut(repo+":"+tag, 300))
		return
	}
	if r.Method != http.MethodGet {
		r.Command(strings.ToLower(pick(verb == "", "rmi", verb))+" "+event.Cut(name, 300), nil)
	}
	switch {
	case r.Method == http.MethodDelete:
		e.change(r, func(l *ledger) {
			l.Images = slices.DeleteFunc(l.Images, func(x world.Image) bool { return x.ID == i.ID })
			if len(l.NoImage) < 64 && slices.ContainsFunc(world.Images(r.M), func(x world.Image) bool { return x.ID == i.ID }) {
				l.NoImage = append(l.NoImage, i.Repo+":"+i.Tag)
			}
		})
		r.JSON(200, web.A{web.O{"Untagged", i.Repo + ":" + i.Tag}, web.O{"Deleted", "sha256:" + i.ID}})
	case verb == "json":
		r.JSON(200, web.O{"Id", "sha256:" + i.ID, "RepoTags", web.A{i.Repo + ":" + i.Tag}, "RepoDigests", web.A{i.Repo + "@sha256:" + r.M.Seed.Hex("digest/"+i.Repo+i.Tag, 64)}, "Parent", "", "Comment", "buildkit.dockerfile.v0", "Created", i.Created.UTC().Format(time.RFC3339Nano), "DockerVersion", "", "Author", "", "Architecture", "amd64", "Os", "linux", "Size", i.Bytes, "Config", web.O{"Env", web.A{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}, "Cmd", web.A{"/bin/sh"}, "WorkingDir", "/"}, "RootFS", web.O{"Type", "layers", "Layers", web.A{"sha256:" + r.M.Seed.Hex("layer/"+i.ID, 64)}}})
	case verb == "history":
		r.JSON(200, web.A{web.O{"Comment", "", "Created", i.Created.Unix(), "CreatedBy", "CMD [\"/bin/sh\"]", "Id", "sha256:" + i.ID, "Size", i.Bytes, "Tags", web.A{i.Repo + ":" + i.Tag}}})
	case verb == "tag":
		r.W.WriteHeader(201)
	case verb == "push":
		r.Stream("application/json", `{"status":"The push refers to repository [docker.io/library/`+event.Cut(i.Repo, 200)+`]"}`+"\r\n")
		if r.Sleep(1200 * time.Millisecond) {
			r.Stream("", `{"errorDetail":{"message":"push access denied, repository does not exist or may require authorization: server message: insufficient_scope: authorization failed"},"error":"push access denied, repository does not exist or may require authorization: server message: insufficient_scope: authorization failed"}`+"\r\n")
		}
	default:
		dockerError(r, 404, "page not found")
	}
}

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
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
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
		r.W.Set("Builder-Version", "1") // so that clients which ask use the builder that is here
		r.W.Set("Cache-Control", "no-cache, no-store, must-revalidate")
		r.W.Set("Pragma", "no-cache")
		r.W.Set("Swarm", pick(box.OpenDocker(r.FS().Overlay()).Swarm.State == "active", "active/manager", pick(box.OpenDocker(r.FS().Overlay()).Swarm.State == "pending", "pending", "inactive")))
		r.Text(200, pick(r.Method == http.MethodHead, "", "OK"))
	}
	list := func(v ...any) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	routes := []web.Route{
		web.On("GET", "/_ping", ping), web.On("GET", "/version", dockerVersion), web.On("GET", "/info", dockerInfo),
		web.On("GET", "/containers/json", dockerPS), web.On("POST", "/containers/create", dockerCreate), web.On("POST", "/containers/prune", dockerPrune),
		web.On("GET", "/containers/{id}/json", one(dockerInspect)), web.On("POST", "/containers/{id}/start", one(dockerStart)), web.On("POST", "/containers/{id}/restart", one(dockerStart)),
		web.On("POST", "/containers/{id}/attach", one(dockerAttach)), web.On("GET", "/containers/{id}/logs", one(dockerLogs)), web.On("POST", "/containers/{id}/wait", one(dockerWait)),
		web.On("POST", "/containers/{id}/stop", one(dockerStop)), web.On("POST", "/containers/{id}/kill", one(dockerStop)), web.On("DELETE", "/containers/{id}", one(dockerRemove)),
		web.On("POST", "/containers/{id}/exec", one(dockerExecNew)), web.On("PUT", "/containers/{id}/archive", one(dockerCopyIn)), web.On("GET", "/containers/{id}/archive", one(dockerCopyOut)), web.On("GET", "/containers/{id}/export", one(dockerCopyOut)),
		web.On("GET", "/containers/{id}/changes", one(dockerChanges)), web.On("GET", "/containers/{id}/stats", one(dockerStats)), web.On("POST", "/containers/{id}/update", one(dockerUpdate)), web.On("POST", "/commit", dockerCommit),
		web.On("GET", "/system/df", dockerUsage), web.On("GET", "/images/search", dockerSearch), web.On("GET", "/images/get", dockerSave), web.On("POST", "/images/load", dockerLoad),
		web.On("POST", "/images/prune", func(r *web.Req) {
			r.Command("image prune", nil)
			r.JSON(200, web.O{"ImagesDeleted", nil, "SpaceReclaimed", 0})
		}), web.On("POST", "/build/prune", func(r *web.Req) { r.JSON(200, web.O{"CachesDeleted", nil, "SpaceReclaimed", 0}) }),
		web.On("POST", "/containers/{id}/rename", one(func(r *web.Req, e *engine, c world.Container) {
			name := strings.TrimPrefix(event.Cut(r.Q("name"), 100), "/")
			r.Command("rename "+c.Name+" "+name, nil)
			if x, dup := e.find(r, name); dup && x.Name == name {
				dockerError(r, 409, fmt.Sprintf("Conflict. The container name \"/%s\" is already in use by container \"%s\". You have to remove (or rename) that container to be able to reuse that name.", name, x.ID))
				return
			}
			e.change(r, func(l *box.Docker) { l.Rename(c.ID, name) })
			r.W.WriteHeader(204)
		})),
		web.On("POST", "/containers/{id}/{verb}", one(func(r *web.Req, _ *engine, c world.Container) {
			r.Command(r.Arg("verb")+" "+c.Name, nil)
			r.W.WriteHeader(204)
		})), // resize, pause…
		web.On("GET", "/containers/{id}/top", one(func(r *web.Req, _ *engine, c world.Container) {
			if !c.Finished.IsZero() {
				dockerError(r, 409, "container "+c.ID+" is not running")
				return
			}
			l := web.A{}
			for _, x := range box.Family(sys(r).Procs.List(), c) {
				if t := int(x.Time.Seconds()); x.PID == c.PID || strings.HasPrefix(x.Args, "VLLM::") {
					l = append(l, web.A{x.User, strconv.Itoa(x.PID), strconv.Itoa(x.PPID), strconv.Itoa(int(x.CPU)), x.Start.Local().Format(pick(r.Now.Sub(x.Start) < 24*time.Hour, "15:04", "Jan02")), x.TTY, fmt.Sprintf("%02d:%02d:%02d", t/3600, t/60%60, t%60), x.Args})
				}
			}
			r.JSON(200, web.O{"Titles", web.A{"UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"}, "Processes", l})
		})),
		web.On("POST", "/exec/{id}/start", dockerExecStart), web.On("GET", "/exec/{id}/json", dockerExecInspect), web.On("POST", "/exec/{id}/resize", func(r *web.Req) { r.W.WriteHeader(200) }),
		web.On("GET", "/images/json", dockerImages), web.On("POST", "/images/create", dockerPull), web.On("GET", "/images/{name...}", dockerImage), web.On("DELETE", "/images/{name...}", dockerImage), web.On("POST", "/images/{name...}", dockerImage),
		web.On("POST", "/build", dockerBuild),
		web.On("POST", "/auth", func(r *web.Req) {
			in := r.In()
			r.Log(event.Event{Kind: event.Login, User: web.Str(in, "username"), Password: web.Str(in, "password"), Host: web.Str(in, "serveraddress"), Data: map[string]any{"accepted": true, "how": "docker auth"}})
			r.JSON(200, web.O{"IdentityToken", "", "Status", "Login Succeeded"})
		}),
		web.On("GET", "/events", dockerEvents), web.On("GET", "/plugins", list()),
	}
	routes = append(slices.Concat(dockerNetworks(), dockerVolumes(), dockerSwarm()), routes...)
	for _, x := range routes[:len(routes):len(routes)] { // the API version in front is optional
		routes = append(routes, web.On(x.Methods, "/v{api}"+x.Path, x.Do))
	}
	return &web.App{Style: web.GoHTTP, MaxBody: 2 << 20, Room: web.Uploads(32<<20, "*/archive", "*/images/load", "*/build"), Routes: routes, Missing: func(r *web.Req) { dockerError(r, 404, "page not found") },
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
		"Runtimes", web.O{"io.containerd.runc.v2", web.O{"path", "runc"}, "nvidia", web.O{"path", "nvidia-container-runtime"}, "runc", web.O{"path", "runc"}}, "DefaultRuntime", "nvidia",
		"Swarm", swarmInfo(r), "LiveRestoreEnabled", false, "Isolation", "", "InitBinary", "docker-init",
		"ContainerdCommit", sum("b98a3aace656320842a23f4a392a33f46af97866"), "RuncCommit", sum("v1.3.3-0-gd842d77"), "InitCommit", sum("de40ad0"), "SecurityOptions", web.A{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"}, "ProductLicense", "Community Engine",
		"FirewallBackend", web.O{"Driver", "iptables"}, "CDISpecDirs", web.A{"/etc/cdi", "/var/run/cdi"}, "Containerd", web.O{"Address", "/run/containerd/containerd.sock", "Namespaces", web.O{"Containers", "moby", "Plugins", "plugins.moby"}},
		"Warnings", web.A{"[DEPRECATION NOTICE]: API is accessible on http://0.0.0.0:2375 without encryption.\n         Access to the remote API is equivalent to root access on the host. Refer\n         to the 'Docker daemon attack surface' section in the documentation for\n         more information: https://docs.docker.com/go/attack-surface/\nIn future versions this will be a hard failure preventing the daemon from starting! Learn more at: https://docs.docker.com/go/api-security/"}})
}

// engine is one source's containers that were made through the API, as far as memory goes.
type engine struct {
	mu    sync.Mutex
	tasks map[string]*task
	order []string
	execs map[string]*task
	turns []string
	said  []web.O // the last events
	first int     // how many are gone from the front of them
}

var engines = web.PerSource[engine]{Max: 64}

// The record of containers and images is the one the docker command in the shell uses.
func (e *engine) change(r *web.Req, f func(*box.Docker)) { box.ChangeDocker(r.FS().Overlay(), f) }

func (e *engine) list(r *web.Req) []world.Container {
	return box.OpenDocker(r.FS().Overlay()).Containers(r.M)
}

func (e *engine) find(r *web.Req, name string) (world.Container, bool) {
	return box.OpenDocker(r.FS().Overlay()).Find(r.M, name)
}

func (e *engine) images(r *web.Req) []world.Image {
	return box.OpenDocker(r.FS().Overlay()).AllImages(r.M)
}

func (e *engine) image(r *web.Req, name string) (world.Image, bool) {
	return box.OpenDocker(r.FS().Overlay()).Image(r.M, name)
}

// open is a container as something to run commands in.
func open(r *web.Req, c world.Container) *box.Box {
	return box.Open(r.Deps, r.Sess.Src.Addr(), box.FromContainer(r.M, c))
}

// stateOf is what ps says of a container, and its short form.
func stateOf(c world.Container, now time.Time) (state, status string) {
	since := c.Created
	if !c.Started.IsZero() {
		since = c.Started
	}
	switch {
	case c.Finished.IsZero():
		return "running", "Up " + box.Ago(now.Sub(since))
	case c.Finished.Equal(c.Created):
		return "created", "Created"
	}
	return "exited", fmt.Sprintf("Exited (%d) %s ago", c.Exit, box.Ago(now.Sub(c.Finished)))
}

func dockerPS(r *web.Req) {
	e, f := engines.For(r), filters(r)
	l := web.A{}
	every := r.Q("all") == "1" || strings.EqualFold(r.Q("all"), "true") || len(f["status"]) > 0
	limit, err := strconv.Atoi(r.Q("limit"))
	for _, c := range e.list(r) {
		up := c.Finished.IsZero()
		state, _ := stateOf(c, r.Now)
		if !up && !every || err == nil && limit > 0 && len(l) >= limit || !labelled(c.Labels, f["label"]) ||
			!anyOf(f["name"], func(s string) bool { return strings.Contains("/"+c.Name, strings.Trim(s, "^$")) }) || !anyOf(f["id"], func(s string) bool { return strings.HasPrefix(c.ID, s) }) ||
			!anyOf(f["status"], func(s string) bool { return s == state }) || !anyOf(f["ancestor"], func(s string) bool { return c.Image == s || strings.HasPrefix(c.Image, s+":") }) ||
			!anyOf(f["network"], func(s string) bool { n, _ := e.network(r, s); return slices.Contains(joined(c), n.Name) }) {
			continue
		}
		l = append(l, e.row(r, c))
	}
	r.JSON(200, l)
}

// row is a container as a list of them has it.
func (e *engine) row(r *web.Req, c world.Container) web.O {
	up := c.Finished.IsZero()
	state, status := stateOf(c, r.Now)
	i, _ := e.image(r, c.Image)
	return web.O{"Id", c.ID, "Names", web.A{"/" + c.Name}, "Image", c.Image, "ImageID", "sha256:" + i.ID, "Command", strings.Join(c.Shown(), " "), "Created", c.Created.Unix(), "Ports", dockerPorts(c, up), "Labels", sorted(c.Labels), "State", state, "Status", status,
		"HostConfig", web.O{"NetworkMode", joined(c)[0]}, "NetworkSettings", web.O{"Networks", e.attached(r, c, up)}, "Mounts", dockerMounts(c)}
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

// bound is the published ports the way inspect has them.
func bound(c world.Container, up bool) web.O {
	o := web.O{}
	for _, p := range c.Ports {
		if up {
			o = append(o, strconv.Itoa(int(p[1]))+"/tcp", web.A{web.O{"HostIp", "0.0.0.0", "HostPort", strconv.Itoa(int(p[0]))}, web.O{"HostIp", "::", "HostPort", strconv.Itoa(int(p[0]))}})
		}
	}
	return o
}

func dockerMounts(c world.Container) web.A {
	l := web.A{}
	for _, b := range c.Binds {
		f := strings.Split(b, ":")
		if len(f) > 1 {
			ro := len(f) > 2 && strings.Contains(f[2], "ro")
			if v, ok := strings.CutPrefix(f[0], "/var/lib/docker/volumes/"); ok && strings.HasSuffix(v, "/_data") {
				l = append(l, web.O{"Type", "volume", "Name", strings.TrimSuffix(v, "/_data"), "Source", f[0], "Destination", f[1], "Driver", "local", "Mode", pick(len(f) > 2, strings.Join(f[2:], ":"), "z"), "RW", !ro, "Propagation", ""})
				continue
			}
			l = append(l, web.O{"Type", "bind", "Source", f[0], "Destination", f[1], "Mode", strings.Join(f[2:], ":"), "RW", !ro, "Propagation", "rprivate"})
		}
	}
	return l
}

func dockerInspect(r *web.Req, e *engine, c world.Container) {
	up := c.Finished.IsZero()
	b := e.task(c.ID)
	code, status, finished := c.Exit, "running", "0001-01-01T00:00:00Z"
	entry, cmd := box.Config(c.Image)
	if !slices.Equal(entry, c.Shown()[:min(len(entry), len(c.Shown()))]) {
		entry = nil // it was given another
	}
	var front any // null if there is none
	if len(entry) > 0 {
		front = entry
	}
	host, conf := web.O{"Binds", c.Binds, "NetworkMode", joined(c)[0], "RestartPolicy", web.O{"Name", pick(c.Restart == "", "no", c.Restart), "MaximumRetryCount", 0}, "PortBindings", bound(c, true), "Privileged", c.Privileged, "PidMode", pick(c.HostPID, "host", ""), "Runtime", "nvidia"}, web.O{"Hostname", pick(c.Host != "", c.Host, c.ID[:12]), "User", c.User, "Tty", false, "OpenStdin", false, "Env", c.Env, "Cmd", c.Shown()[len(entry):], "Image", c.Image, "WorkingDir", c.Dir, "Entrypoint", front, "Labels", sorted(c.Labels)}
	if b != nil && len(b.conf) > 0 {
		host = append(web.O{}, b.host...)
		conf = append(web.O{}, b.conf...).Set("Hostname", pick(c.Host != "", c.Host, c.ID[:12])).Set("Labels", sorted(c.Labels))
		if len(web.Strs(conf, "Entrypoint")) == 0 { // the image has what the client left out
			if conf = conf.Set("Entrypoint", front); len(web.Strs(conf, "Cmd")) == 0 {
				conf = conf.Set("Cmd", cmd)
			}
		}
		if c.Restart != "" {
			host = host.Set("RestartPolicy", web.O{"Name", c.Restart, "MaximumRetryCount", 0})
		}
	}
	if !up && c.Finished.Equal(c.Created) {
		status = "created"
	} else if !up {
		status, finished = "exited", c.Finished.UTC().Format(time.RFC3339Nano)
	}
	i, _ := e.image(r, c.Image)
	r.JSON(200, web.O{"Id", c.ID, "Created", c.Created.UTC().Format(time.RFC3339Nano), "Path", append(slices.Clone(c.Shown()), "")[0], "Args", c.Shown()[min(1, len(c.Shown())):],
		"State", web.O{"Status", status, "Running", up, "Paused", false, "Restarting", false, "OOMKilled", false, "Dead", false, "Pid", pick(up, c.PID, 0), "ExitCode", code, "Error", "", "StartedAt", pick(status == "created", "0001-01-01T00:00:00Z", pick(c.Started.IsZero(), c.Created.Add(300*time.Millisecond), c.Started).UTC().Format(time.RFC3339Nano)), "FinishedAt", finished},
		"Image", "sha256:" + i.ID, "Name", "/" + c.Name, "RestartCount", 0, "Driver", "overlay2", "Platform", "linux", "MountLabel", "", "ProcessLabel", "", "AppArmorProfile", pick(c.Privileged, "unconfined", "docker-default"), "ExecIDs", nil, "HostConfig", host,
		"Mounts", dockerMounts(c), "Config", conf, "NetworkSettings", web.O{"Bridge", "", "SandboxID", r.M.Seed.Hex("sandbox/"+c.ID, 64), "Ports", bound(c, up), "Networks", e.attached(r, c, up)}})
}

func dockerImages(r *web.Req) {
	l := web.A{}
	f := filters(r)
	have := slices.SortedStableFunc(slices.Values(engines.For(r).images(r)), func(a, b world.Image) int { return b.Created.Compare(a.Created) })
	for _, i := range have {
		if anyOf(f["reference"], func(s string) bool { ok, _ := path.Match(s, i.Repo+":"+i.Tag); return ok || s == i.Repo }) {
			l = append(l, imageJSON(i))
		}
	}
	r.JSON(200, l)
}

func repoDigests(i world.Image) web.A {
	if i.Local {
		return web.A{}
	}
	return web.A{i.Repo + "@sha256:" + world.PublishedImage(i.Repo, i.Tag).Digest}
}

func imageJSON(i world.Image) web.O {
	return web.O{"Containers", -1, "Created", i.Created.Unix(), "Id", "sha256:" + i.ID, "Labels", nil, "ParentId", "", "RepoDigests", repoDigests(i), "RepoTags", web.A{i.Repo + ":" + i.Tag}, "SharedSize", -1, "Size", i.Bytes}
}

// dockerImage serves /images/NAME/json, /history, /tag, /push and DELETE. A name may have slashes in it.
func dockerImage(r *web.Req) {
	e := engines.For(r)
	name, verb := r.Arg("name"), ""
	if r.Method != http.MethodDelete {
		i := strings.LastIndexByte(name, '/')
		name, verb = name[:max(i, 0)], name[i+1:]
	}
	if verb == "get" {
		dockerSave(r)
		return
	}
	i, ok := e.image(r, name)
	if !ok {
		repo, tag := box.SplitImage(name)
		dockerError(r, 404, "No such image: "+event.Cut(repo+":"+tag, 300))
		return
	}
	if r.Method != http.MethodGet {
		r.Command(strings.ToLower(pick(verb == "", "rmi", verb))+" "+event.Cut(name, 300), nil)
	}
	switch {
	case r.Method == http.MethodDelete:
		e.change(r, func(l *box.Docker) { l.RemoveImage(i) })
		r.JSON(200, web.A{web.O{"Untagged", i.Repo + ":" + i.Tag}, web.O{"Deleted", "sha256:" + i.ID}})
	case verb == "json":
		layers := web.A{}
		for n := range world.PublishedImage(i.Repo, i.Tag).Layers {
			layers = append(layers, digest([]byte(i.ID+strconv.Itoa(n))))
		}
		entry, cmd := box.Config(i.Repo)
		r.JSON(200, web.O{"Id", "sha256:" + i.ID, "RepoTags", web.A{i.Repo + ":" + i.Tag}, "RepoDigests", repoDigests(i), "Parent", "", "Comment", "buildkit.dockerfile.v0", "Created", i.Created.UTC().Format(time.RFC3339Nano), "DockerVersion", "", "Author", "", "Architecture", "amd64", "Os", "linux", "Size", i.Bytes, "Config", web.O{"Env", web.A{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}, "Entrypoint", entry, "Cmd", cmd, "WorkingDir", ""}, "RootFS", web.O{"Type", "layers", "Layers", layers}})
	case verb == "history":
		_, cmd := box.Config(i.Repo)
		r.JSON(200, web.A{web.O{"Comment", "", "Created", i.Created.Unix(), "CreatedBy", "CMD " + web.Compact.JSON(cmd), "Id", "sha256:" + i.ID, "Size", i.Bytes, "Tags", web.A{i.Repo + ":" + i.Tag}}})
	case verb == "tag":
		x := i
		x.Repo, x.Tag = box.SplitImage(event.Cut(r.Q("repo"), 300) + ":" + event.Cut(pick(r.Q("tag") == "", "latest", r.Q("tag")), 100))
		e.change(r, func(l *box.Docker) { l.AddImage(x) })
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

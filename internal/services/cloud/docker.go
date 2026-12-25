// Package cloud holds the pretend infrastructure services: container engines and orchestrators, their stores, and the
// monitoring and build tools round them. Commands sent to them run in the shared fake shell; nothing is ever pulled,
// scheduled or built.
package cloud

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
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
		web.On("POST", "/containers/{id}/{verb}", one(func(r *web.Req, e *engine, c world.Container) { // resize, pause…
			verb := r.Arg("verb")
			if r.Command(verb+" "+c.Name, nil); verb == "pause" || verb == "unpause" {
				switch on := verb == "pause"; {
				case !c.Finished.IsZero():
					dockerError(r, 409, "container "+c.ID+" is not running")
					return
				case c.Paused == on:
					dockerError(r, 409, pick(on, "container "+c.ID+" is already paused", "Container "+c.ID+" is not paused"))
					return
				default:
					e.change(r, func(d *box.Docker) { d.Hold(c.ID, on) })
					e.tell(r, "container", verb, c.ID, about(c))
				}
			}
			r.W.WriteHeader(204)
		})),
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
	style := web.GoHTTP
	style.JSON = web.Format{Comma: ",", Colon: ":", End: "\n"} // the daemon tells Go's encoder to leave < and > alone
	return &web.App{Style: style, MaxBody: 2 << 20, Room: web.Uploads(32<<20, "*/archive", "*/images/load", "*/build"), Routes: routes, Missing: func(r *web.Req) { dockerError(r, 404, "page not found") },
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
	if jsonsize.Unmarshal(b, &v) != nil || web.Str(v, "username")+web.Str(v, "password")+web.Str(v, "identitytoken") == "" {
		return
	}
	r.Log(event.Event{Kind: event.Login, User: web.Str(v, "username"), Password: web.Str(v, "password") + web.Str(v, "identitytoken"), Host: web.Str(v, "serveraddress"), Data: map[string]any{"accepted": true, "how": "x-registry-auth"}})
}

func dockerVersion(r *web.Req) {
	v, k := r.M.Versions.Docker, r.M.Versions.Kernel
	const built = "2025-11-05T14:43:35.000000000+00:00"
	r.JSON(200, web.O{"Platform", web.O{"Name", "Docker Engine - Community"}, "Components", web.A{
		web.O{"Name", "Engine", "Version", v, "Details", web.O{"ApiVersion", dockerAPI, "Arch", "amd64", "BuildTime", built, "Experimental", "false", "GitCommit", "89c5e8f", "GoVersion", "go1.24.9", "KernelVersion", k, "MinAPIVersion", "1.24", "Os", "linux"}},
		web.O{"Name", "containerd", "Version", "v2.2.5", "Details", web.O{"GitCommit", "e53c7c1516c3b2bff98eb76f1f4117477e6f4e66"}}, web.O{"Name", "runc", "Version", "1.3.6", "Details", web.O{"GitCommit", "v1.3.6-0-g491b69ba"}}, web.O{"Name", "docker-init", "Version", "0.19.0", "Details", web.O{"GitCommit", "de40ad0"}}},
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
	// What the daemon has open grows with the containers, those that ended and its clients, of which some come and go. How
	// much it starts with is up to its age and its plugins.
	busy := m.Seed.Int("docker/clients/"+strconv.FormatInt(r.Now.Unix()/7, 10), 5)
	files := 31 + m.Seed.Int("docker/files", 37) + (6+m.Seed.Int("docker/files/each", 4))*up + (len(all) - up) + busy
	routines := 52 + m.Seed.Int("docker/routines", 58) + (8+m.Seed.Int("docker/routines/each", 7))*up + 3*busy
	r.JSON(200, web.O{"ID", m.Own().UUID("docker/id"), "Containers", len(all), "ContainersRunning", up, "ContainersPaused", 0, "ContainersStopped", len(all) - up, "Images", len(e.images(r)), "Driver", "overlay2",
		"DriverStatus", web.A{web.A{"Backing Filesystem", "extfs"}, web.A{"Supports d_type", "true"}, web.A{"Using metacopy", "false"}, web.A{"Native Overlay Diff", "true"}, web.A{"userxattr", "false"}},
		"Plugins", web.O{"Volume", web.A{"local"}, "Network", web.A{"bridge", "host", "ipvlan", "macvlan", "null", "overlay"}, "Authorization", nil, "Log", web.A{"awslogs", "fluentd", "gcplogs", "gelf", "journald", "json-file", "local", "splunk", "syslog"}},
		"MemoryLimit", true, "SwapLimit", true, "CpuCfsPeriod", true, "CpuCfsQuota", true, "CPUShares", true, "CPUSet", true, "PidsLimit", true, "IPv4Forwarding", true, "Debug", false, "NFd", files, "OomKillDisable", false, "NGoroutines", routines, "SystemTime", r.Now.Format(time.RFC3339Nano),
		"LoggingDriver", "json-file", "CgroupDriver", "systemd", "CgroupVersion", "2", "NEventsListener", 0, "KernelVersion", m.Versions.Kernel, "OperatingSystem", "Ubuntu " + m.Versions.Ubuntu + " LTS", "OSVersion", "24.04", "OSType", "linux", "Architecture", "x86_64", "IndexServerAddress", "https://index.docker.io/v1/",
		"RegistryConfig", web.O{"IndexConfigs", web.O{"docker.io", web.O{"Mirrors", web.A{}, "Name", "docker.io", "Official", true, "Secure", true}}, "InsecureRegistryCIDRs", web.A{"::1/128", "127.0.0.0/8"}, "Mirrors", nil},
		"NCPU", m.CPUs, "MemTotal", telemetry.MemoryAt(m, r.Now).Total << 10, "GenericResources", nil, "DockerRootDir", "/var/lib/docker", "HttpProxy", world.Proxy(m), "HttpsProxy", world.Proxy(m), "NoProxy", "localhost,127.0.0.0/8,." + m.Domain, "Name", m.Hostname, "Labels", web.A{}, "ExperimentalBuild", false, "ServerVersion", m.Versions.Docker,
		"Runtimes", web.O{"io.containerd.runc.v2", web.O{"path", "runc"}, "nvidia", web.O{"path", "nvidia-container-runtime"}, "runc", web.O{"path", "runc"}}, "DefaultRuntime", "nvidia",
		"Swarm", swarmInfo(r), "LiveRestoreEnabled", false, "Isolation", "", "InitBinary", "docker-init",
		"ContainerdCommit", sum("e53c7c1516c3b2bff98eb76f1f4117477e6f4e66"), "RuncCommit", sum("v1.3.6-0-g491b69ba"), "InitCommit", sum("de40ad0"), "SecurityOptions", web.A{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"}, "ProductLicense", "Community Engine",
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
	return e.record(r).Containers(r.M)
}

func (e *engine) find(r *web.Req, name string) (world.Container, bool) {
	return e.record(r).Find(r.M, name)
}

func (e *engine) images(r *web.Req) []world.Image {
	return e.record(r).AllImages(r.M)
}

func (e *engine) image(r *web.Req, name string) (world.Image, bool) {
	return e.record(r).Image(r.M, name)
}

// open is a container as something to run commands in.
func open(r *web.Req, c world.Container) *box.Box {
	return box.Open(r.Deps, r.Sess.Src.Addr(), box.FromContainer(r.M, c))
}

func dockerPS(r *web.Req) {
	e, f := engines.For(r), filters(r)
	l := web.A{}
	every := r.Q("all") == "1" || strings.EqualFold(r.Q("all"), "true") || len(f["status"]) > 0
	limit, err := strconv.Atoi(r.Q("limit"))
	for _, c := range e.list(r) {
		up := c.Finished.IsZero()
		state, _ := box.StateOf(c, r.Now)
		if !up && !every || err == nil && limit > 0 && len(l) >= limit || !labelled(c.Labels, f["label"]) ||
			!anyOf(f["name"], func(s string) bool { return strings.Contains("/"+c.Name, strings.Trim(s, "^$")) }) || !anyOf(f["id"], func(s string) bool { return strings.HasPrefix(c.ID, s) }) ||
			!anyOf(f["status"], func(s string) bool { return s == state }) || !anyOf(f["ancestor"], func(s string) bool { return c.Image == s || strings.HasPrefix(c.Image, s+":") }) ||
			!anyOf(f["network"], func(s string) bool { n, _ := e.network(r, s); return slices.Contains(box.Joined(c), n.Name) }) {
			continue
		}
		l = append(l, e.row(r, c))
	}
	r.JSON(200, l)
}

// row is a container as a list of them has it.
func (e *engine) row(r *web.Req, c world.Container) web.O {
	up := c.Finished.IsZero()
	state, status := box.StateOf(c, r.Now)
	i, _ := e.image(r, c.Image)
	return web.O{"Id", c.ID, "Names", web.A{"/" + c.Name}, "Image", c.Image, "ImageID", "sha256:" + i.ID, "Command", strings.Join(c.Shown(), " "), "Created", c.Created.Unix(), "Ports", dockerPorts(c, up), "Labels", box.Sorted(c.Labels), "State", state, "Status", status,
		"HostConfig", web.O{"NetworkMode", box.Joined(c)[0]}, "NetworkSettings", web.O{"Networks", e.record(r).Attached(r.M, c)}, "Mounts", box.Mounts(c)}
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

func dockerInspect(r *web.Req, e *engine, c world.Container) {
	r.JSON(200, e.record(r).Inspect(r.M, c, r.Now))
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
		r.JSON(200, e.record(r).InspectImage(r.M, i))
	case verb == "history":
		l := web.A{}
		for _, x := range e.record(r).History(r.M, i) {
			id, tags := pick(x.ID == "", "<missing>", "sha256:"+x.ID), any(nil)
			if len(x.Tags) > 0 {
				tags = x.Tags
			}
			l = append(l, web.O{"Comment", x.Note, "Created", x.Created.Unix(), "CreatedBy", x.By, "Id", id, "Size", x.Size, "Tags", tags})
		}
		r.JSON(200, l)
	case verb == "tag":
		x := i
		x.Repo, x.Tag = box.SplitImage(event.Cut(r.Q("repo"), 300) + ":" + event.Cut(pick(r.Q("tag") == "", "latest", r.Q("tag")), 100))
		e.change(r, func(l *box.Docker) { l.AddImage(x) })
		r.W.WriteHeader(201)
	case verb == "push":
		r.Stream("application/json", `{"status":"The push refers to repository [docker.io/library/`+event.Cut(i.Repo, 200)+`]"}`+"\r\n")
		if r.Work(1200 * time.Millisecond) {
			r.Stream("", `{"errorDetail":{"message":"push access denied, repository does not exist or may require authorization: server message: insufficient_scope: authorization failed"},"error":"push access denied, repository does not exist or may require authorization: server message: insufficient_scope: authorization failed"}`+"\r\n")
		}
	default:
		dockerError(r, 404, "page not found")
	}
}

package cloud

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// filters reads Docker's filters parameter, {"name":["x"]} or the older {"name":{"x":true}}.
func filters(r *web.Req) map[string][]string {
	v, _ := web.Parse([]byte(event.Cut(r.Q("filters"), 16<<10)))
	o, _ := v.(web.O)
	out := map[string][]string{}
	for i := 0; i+1 < len(o); i += 2 {
		k, _ := o[i].(string)
		out[k] = web.Strs(o[i+1])
		if in, ok := o[i+1].(web.O); ok {
			for j := 0; j+1 < len(in); j += 2 {
				if s, _ := in[j].(string); in[j+1] == true {
					out[k] = append(out[k], s)
				}
			}
		}
	}
	return out
}

// labelled reports whether labels meet every one of the filters, "key" or "key=value".
func labelled(labels map[string]string, want []string) bool {
	return !slices.ContainsFunc(want, func(w string) bool {
		k, v, exact := strings.Cut(w, "=")
		have, ok := labels[k]
		return !ok || exact && have != v
	})
}

// anyOf reports whether one of the wanted is met, or none is wanted.
func anyOf(want []string, f func(string) bool) bool {
	return len(want) == 0 || slices.ContainsFunc(want, f)
}

// words reads an object whose values are strings, such as labels.
func words(v any, key string) map[string]string {
	out := map[string]string{}
	in := web.At(v, key)
	if m, ok := in.(map[string]any); ok {
		for k, v := range m {
			if s, ok := v.(string); ok && len(out) < 64 {
				out[event.Cut(k, 200)] = event.Cut(s, 1000)
			}
		}
	}
	o, _ := in.(web.O)
	for i := 0; i+1 < len(o) && len(out) < 64; i += 2 {
		k, _ := o[i].(string)
		s, _ := o[i+1].(string)
		out[event.Cut(k, 200)] = event.Cut(s, 1000)
	}
	return out
}

func sorted(m map[string]string) web.O {
	o := web.O{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		o = append(o, k, m[k])
	}
	return o
}

// nets lists the networks: the three every engine has, and what the source made.
func (e *engine) nets(r *web.Req) []box.Network {
	l := slices.Clone(box.OpenDocker(r.FS().Overlay()).Networks)
	for _, n := range [][2]string{{"none", "null"}, {"host", "host"}, {"bridge", "bridge"}} {
		x := box.Network{Name: n[0], ID: r.M.Seed.Hex("net/"+n[0], 64), Driver: n[1], Created: r.M.Boot.Add(31 * time.Second)}
		if n[0] == "bridge" {
			x.Subnet, x.Gateway = "172.17.0.0/16", "172.17.0.1"
			x.Options = map[string]string{"com.docker.network.bridge.default_bridge": "true", "com.docker.network.bridge.enable_icc": "true", "com.docker.network.bridge.enable_ip_masquerade": "true", "com.docker.network.bridge.host_binding_ipv4": "0.0.0.0", "com.docker.network.bridge.name": "docker0", "com.docker.network.driver.mtu": "1500"}
		}
		l = append(l, x)
	}
	return l
}

func (e *engine) network(r *web.Req, name string) (box.Network, bool) {
	l := e.nets(r)
	i := slices.IndexFunc(l, func(n box.Network) bool { return n.Name == name || len(name) > 5 && strings.HasPrefix(n.ID, name) })
	if i < 0 {
		return box.Network{}, false
	}
	return l[i], true
}

// joined names the networks of a container, the first first.
func joined(c world.Container) []string {
	switch {
	case c.HostNet:
		return []string{"host"}
	case len(c.Networks) > 0:
		return c.Networks
	}
	return []string{"bridge"}
}

// attached is a container's part of its networks.
func (e *engine) attached(r *web.Req, c world.Container, up bool) web.O {
	out := web.O{}
	for i, name := range joined(c) {
		n, _ := e.network(r, name)
		ip, mac, gw := "", "", ""
		if up && name != "host" && n.Driver != "null" {
			if ip, gw = box.Address(r.M, c.ID), n.Gateway; c.Address != "" && i == 0 {
				ip = c.Address
			} else if name != "bridge" {
				ip = inside(n, ip)
			}
			last, _ := strconv.Atoi(ip[strings.LastIndexByte(ip, '.')+1:])
			mac = world.ContainerMAC(last - 2)
		}
		var names any
		if name != "bridge" && name != "host" {
			names = web.A{c.Name, c.ID[:12]}
		}
		out = append(out, name, web.O{"IPAMConfig", nil, "Links", nil, "Aliases", names, "MacAddress", mac, "DriverOpts", nil, "GwPriority", 0, "NetworkID", n.ID, "EndpointID", pick(up, r.M.Seed.Hex("endpoint/"+c.ID+name, 64), ""), "Gateway", gw, "IPAddress", ip, "IPPrefixLen", pick(ip != "", 16, 0), "IPv6Gateway", "", "GlobalIPv6Address", "", "GlobalIPv6PrefixLen", 0, "DNSNames", names})
	}
	return out
}

// inside moves an address on docker0 to another network.
func inside(n box.Network, ip string) string {
	return n.Subnet[:max(strings.LastIndexByte(n.Subnet, '.'), 0)] + ip[strings.LastIndexByte(ip, '.'):]
}

func (e *engine) netJSON(r *web.Req, n box.Network, full bool) web.O {
	in := web.O{}
	for _, c := range e.list(r) {
		if full && c.Finished.IsZero() && slices.Contains(joined(c), n.Name) {
			x := e.attached(r, c, true).Get(n.Name)
			ip := web.Str(x, "IPAddress")
			in = append(in, c.ID, web.O{"Name", c.Name, "EndpointID", web.At(x, "EndpointID"), "MacAddress", web.At(x, "MacAddress"), "IPv4Address", pick(ip == "", "", ip+"/16"), "IPv6Address", ""})
		}
	}
	return web.O{"Name", n.Name, "Id", n.ID, "Created", n.Created.UTC().Format(time.RFC3339Nano), "Scope", pick(n.Driver == "overlay", "swarm", "local"), "Driver", n.Driver, "EnableIPv4", true, "EnableIPv6", false,
		"IPAM", web.O{"Driver", "default", "Options", nil, "Config", pick[any](n.Subnet != "", web.A{web.O{"Subnet", n.Subnet, "Gateway", n.Gateway}}, pick[any](n.Name == "none" || n.Name == "host", nil, web.A{}))},
		"Internal", n.Internal, "Attachable", n.Attachable, "Ingress", false, "ConfigFrom", web.O{"Network", ""}, "ConfigOnly", false, "Containers", in, "Options", sorted(n.Options), "Labels", sorted(n.Labels)}
}

// addNetwork makes a network, with addresses of its own if it was given none.
func (e *engine) addNetwork(r *web.Req, n box.Network) {
	e.change(r, func(d *box.Docker) {
		if n.Subnet == "" || strings.Count(n.Subnet, ".") != 3 {
			n.Subnet = fmt.Sprintf("172.%d.0.0/16", 18+len(d.Networks)%14)
		}
		if n.Gateway == "" {
			n.Gateway = n.Subnet[:strings.LastIndexByte(n.Subnet, '.')] + ".1"
		}
		d.Networks = append([]box.Network{n}, d.Networks...)
	})
	e.tell(r, "network", "create", n.ID, web.O{"name", n.Name, "type", n.Driver})
}

func dockerNetworks() []web.Route {
	one := func(h func(*web.Req, *engine, box.Network)) web.Handler {
		return func(r *web.Req) {
			e := engines.For(r)
			n, ok := e.network(r, r.Arg("net"))
			if !ok {
				dockerError(r, 404, "network "+event.Cut(r.Arg("net"), 200)+" not found")
				return
			}
			h(r, e, n)
		}
	}
	// member joins a container to a network or takes it out.
	member := func(join bool) web.Handler {
		return one(func(r *web.Req, e *engine, n box.Network) {
			c, ok := e.find(r, web.Str(r.In(), "Container"))
			if !ok {
				dockerError(r, 404, "No such container: "+event.Cut(web.Str(r.In(), "Container"), 200))
				return
			}
			r.Command("network "+pick(join, "connect ", "disconnect ")+n.Name+" "+c.Name, nil)
			e.change(r, func(d *box.Docker) {
				d.Alter(c.ID, func(c *world.Container) {
					if c.Networks = slices.DeleteFunc(slices.Clone(joined(*c)), func(s string) bool { return s == n.Name }); join {
						c.Networks = append(c.Networks, n.Name)
					}
				})
			})
			r.W.WriteHeader(200)
		})
	}
	return []web.Route{
		web.On("GET", "/networks", func(r *web.Req) {
			e, f, l := engines.For(r), filters(r), web.A{}
			for _, n := range e.nets(r) {
				if anyOf(f["name"], func(s string) bool { return strings.Contains(n.Name, s) }) && anyOf(f["id"], func(s string) bool { return strings.HasPrefix(n.ID, s) }) &&
					anyOf(f["driver"], func(s string) bool { return s == n.Driver }) && labelled(n.Labels, f["label"]) {
					l = append(l, e.netJSON(r, n, false))
				}
			}
			r.JSON(200, l)
		}),
		web.On("POST", "/networks/create", func(r *web.Req) {
			e, in := engines.For(r), r.In()
			name := event.Cut(web.Str(in, "Name"), 100)
			r.Command("network create "+name, map[string]any{"request": keepSmall(in)})
			if name == "" {
				dockerError(r, 400, "invalid network name: name is empty")
				return
			}
			if _, dup := e.network(r, name); dup {
				dockerError(r, 409, "network with name "+name+" already exists")
				return
			}
			n := box.Network{Name: name, ID: web.RandomHex(32), Driver: event.Cut(pick(web.Str(in, "Driver") == "", "bridge", web.Str(in, "Driver")), 40), Created: r.Now, Internal: web.Bool(in, "Internal"), Attachable: web.Bool(in, "Attachable"),
				Labels: words(in, "Labels"), Options: words(in, "Options"), Subnet: event.Cut(web.Str(in, "IPAM", "Config", "0", "Subnet"), 60), Gateway: event.Cut(web.Str(in, "IPAM", "Config", "0", "Gateway"), 60)}
			e.addNetwork(r, n)
			r.JSON(201, web.O{"Id", n.ID, "Warning", ""})
		}),
		web.On("POST", "/networks/prune", func(r *web.Req) {
			r.Command("network prune", nil)
			var gone []string
			e := engines.For(r)
			all := e.list(r)
			e.change(r, func(d *box.Docker) {
				d.Networks = slices.DeleteFunc(d.Networks, func(n box.Network) bool {
					free := !slices.ContainsFunc(all, func(c world.Container) bool { return slices.Contains(joined(c), n.Name) })
					if free {
						gone = append(gone, n.Name)
					}
					return free
				})
			})
			r.JSON(200, web.O{"NetworksDeleted", gone})
		}),
		web.On("GET", "/networks/{net}", one(func(r *web.Req, e *engine, n box.Network) { r.JSON(200, e.netJSON(r, n, true)) })),
		web.On("POST", "/networks/{net}/connect", member(true)), web.On("POST", "/networks/{net}/disconnect", member(false)),
		web.On("DELETE", "/networks/{net}", one(func(r *web.Req, e *engine, n box.Network) {
			r.Command("network rm "+n.Name, nil)
			if n.Name == "bridge" || n.Name == "host" || n.Name == "none" {
				dockerError(r, 403, n.Name+" is a pre-defined network and cannot be removed")
				return
			}
			if in, _ := e.netJSON(r, n, true).Get("Containers").(web.O); len(in) > 0 {
				dockerError(r, 403, "error while removing network: network "+n.Name+" id "+n.ID+" has active endpoints")
				return
			}
			e.change(r, func(d *box.Docker) {
				d.Networks = slices.DeleteFunc(d.Networks, func(x box.Network) bool { return x.ID == n.ID })
			})
			e.tell(r, "network", "destroy", n.ID, web.O{"name", n.Name, "type", n.Driver})
			r.W.WriteHeader(204)
		})),
	}
}

func volumeJSON(v box.Volume) web.O {
	return web.O{"CreatedAt", v.Created.UTC().Format(time.RFC3339), "Driver", v.Driver, "Labels", sorted(v.Labels), "Mountpoint", "/var/lib/docker/volumes/" + v.Name + "/_data", "Name", v.Name, "Options", sorted(v.Options), "Scope", "local"}
}

// volume makes one unless it is there.
func (e *engine) volume(r *web.Req, v box.Volume) box.Volume {
	e.change(r, func(d *box.Docker) {
		if i := slices.IndexFunc(d.Volumes, func(x box.Volume) bool { return x.Name == v.Name }); i >= 0 {
			v = d.Volumes[i]
			return
		}
		d.Volumes = append([]box.Volume{v}, d.Volumes...)
	})
	_ = r.FS().MkdirAll("/var/lib/docker/volumes/"+v.Name+"/_data", 0o755)
	return v
}

func dockerVolumes() []web.Route {
	one := func(h func(*web.Req, *engine, box.Volume)) web.Handler {
		return func(r *web.Req) {
			for _, v := range box.OpenDocker(r.FS().Overlay()).Volumes {
				if v.Name == r.Arg("vol") {
					h(r, engines.For(r), v)
					return
				}
			}
			dockerError(r, 404, "get "+event.Cut(r.Arg("vol"), 200)+": no such volume")
		}
	}
	return []web.Route{
		web.On("GET", "/volumes", func(r *web.Req) {
			f, l := filters(r), web.A{}
			for _, v := range box.OpenDocker(r.FS().Overlay()).Volumes {
				if anyOf(f["name"], func(s string) bool { return strings.Contains(v.Name, s) }) && labelled(v.Labels, f["label"]) {
					l = append(l, volumeJSON(v))
				}
			}
			r.JSON(200, web.O{"Volumes", l, "Warnings", nil})
		}),
		web.On("POST", "/volumes/create", func(r *web.Req) {
			in := r.In()
			v := box.Volume{Name: event.Cut(web.Str(in, "Name"), 100), Driver: "local", Created: r.Now, Labels: words(in, "Labels"), Options: words(in, "DriverOpts")}
			if v.Name == "" {
				v.Name = web.RandomHex(32)
			}
			if strings.ContainsAny(v.Name, "/ \n") || v.Name[0] == '.' {
				dockerError(r, 400, fmt.Sprintf("create %s: %q includes invalid characters for a local volume name, only \"[a-zA-Z0-9][a-zA-Z0-9_.-]\" are allowed. If you intended to pass a host directory, use absolute path", v.Name, v.Name))
				return
			}
			r.Command("volume create "+v.Name, map[string]any{"options": v.Options}) // a volume can be a directory of the host too
			r.JSON(201, volumeJSON(engines.For(r).volume(r, v)))
		}),
		web.On("POST", "/volumes/prune", func(r *web.Req) {
			r.Command("volume prune", nil)
			r.JSON(200, web.O{"VolumesDeleted", web.A{}, "SpaceReclaimed", 0})
		}),
		web.On("GET", "/volumes/{vol}", one(func(r *web.Req, _ *engine, v box.Volume) { r.JSON(200, volumeJSON(v)) })),
		web.On("DELETE", "/volumes/{vol}", one(func(r *web.Req, e *engine, v box.Volume) {
			r.Command("volume rm "+v.Name, nil)
			e.change(r, func(d *box.Docker) {
				d.Volumes = slices.DeleteFunc(d.Volumes, func(x box.Volume) bool { return x.Name == v.Name })
			})
			r.W.WriteHeader(204)
		})),
	}
}

// swarmInfo is the machine's part in a swarm as /info has it.
func swarmInfo(r *web.Req) web.O {
	s := box.OpenDocker(r.FS().Overlay()).Swarm
	if s.State == "" {
		return web.O{"NodeID", "", "NodeAddr", "", "LocalNodeState", "inactive", "ControlAvailable", false, "Error", "", "RemoteManagers", nil}
	}
	o := web.O{"NodeID", s.Node, "NodeAddr", s.Addr, "LocalNodeState", s.State, "ControlAvailable", s.State == "active", "Error", "", "RemoteManagers", nil}
	if s.State == "active" {
		o = o.Set("RemoteManagers", web.A{web.O{"NodeID", s.Node, "Addr", s.Addr + ":2377"}}).With("Nodes", 1, "Managers", 1, "Cluster", clusterJSON(s))
	}
	return o
}

func clusterJSON(s box.Swarm) web.O {
	t := s.Since.UTC().Format(time.RFC3339Nano)
	return web.O{"ID", s.ID, "Version", web.O{"Index", 10}, "CreatedAt", t, "UpdatedAt", t, "Spec", web.O{"Name", "default", "Labels", web.O{}, "Orchestration", web.O{"TaskHistoryRetentionLimit", 5}, "Raft", web.O{"SnapshotInterval", 10000, "KeepOldSnapshots", 0, "LogEntriesForSlowFollowers", 500, "ElectionTick", 10, "HeartbeatTick", 1}, "Dispatcher", web.O{"HeartbeatPeriod", 5000000000}, "CAConfig", web.O{"NodeCertExpiry", 7776000000000000}, "TaskDefaults", web.O{}, "EncryptionConfig", web.O{"AutoLockManagers", false}},
		"RootRotationInProgress", false, "DefaultAddrPool", web.A{"10.0.0.0/8"}, "SubnetSize", 24, "DataPathPort", 4789}
}

// lower25 is an ID as SwarmKit makes them.
func lower25() string { return strings.ToLower(web.RandomToken(25)) }

func swarmToken(cluster string) string {
	return "SWMTKN-1-" + strings.ToLower(cluster) + "-" + lower25()
}

// swarmJoined writes down the swarm that somebody wants the machine in: joining a victim to one's own is how it is kept.
func swarmJoin(r *web.Req) {
	in := r.In()
	token, remote := event.Cut(web.Str(in, "JoinToken"), 300), web.Strs(in, "RemoteAddrs")
	r.Log(event.Event{Kind: event.Command, Command: "swarm join --token " + token + " " + event.Cut(strings.Join(remote, " "), 500), Tags: []string{"persistence"},
		Data: map[string]any{"token": token, "managers": remote, "advertise": web.Str(in, "AdvertiseAddr"), "listen": web.Str(in, "ListenAddr")}})
	d := box.OpenDocker(r.FS().Overlay())
	switch {
	case d.Swarm.State != "":
		dockerError(r, 503, `This node is already part of a swarm. Use "docker swarm leave" to leave this swarm and join another one.`)
		return
	case len(remote) == 0:
		dockerError(r, 400, "invalid address for remote manager: must specify address and port of the manager to join")
		return
	case !strings.HasPrefix(token, "SWMTKN-"):
		dockerError(r, 400, "invalid join token")
		return
	}
	engines.For(r).change(r, func(d *box.Docker) {
		d.Swarm = box.Swarm{State: "pending", Addr: r.M.PrivateIP.String(), Remote: event.Cut(strings.Join(remote, ","), 500), Since: r.Now}
	})
	if r.Sleep(20 * time.Second) { // nothing goes out from here, so it is as if a firewall ate the packets
		dockerError(r, 503, "Timeout was reached before node joined. The attempt to join the swarm will continue in the background. Use the \"docker info\" command to see the current swarm state of your node.")
	}
}

func dockerSwarm() []web.Route {
	manager := func(h func(*web.Req, box.Swarm)) web.Handler {
		return func(r *web.Req) {
			s := box.OpenDocker(r.FS().Overlay()).Swarm
			if s.State != "active" {
				dockerError(r, 503, `This node is not a swarm manager. Use "docker swarm init" or "docker swarm join" to connect this node to swarm and try again.`)
				return
			}
			h(r, s)
		}
	}
	node := func(r *web.Req, s box.Swarm) web.O {
		t := s.Since.UTC().Format(time.RFC3339Nano)
		return web.O{"ID", s.Node, "Version", web.O{"Index", 9}, "CreatedAt", t, "UpdatedAt", t, "Spec", web.O{"Labels", web.O{}, "Role", "manager", "Availability", "active"},
			"Description", web.O{"Hostname", r.M.Hostname, "Platform", web.O{"Architecture", "x86_64", "OS", "linux"}, "Resources", web.O{"NanoCPUs", int64(r.M.CPUs) * 1_000_000_000, "MemoryBytes", telemetry.MemoryAt(r.M, r.Now).Total << 10}, "Engine", web.O{"EngineVersion", r.M.Versions.Docker}},
			"Status", web.O{"State", "ready", "Addr", s.Addr}, "ManagerStatus", web.O{"Leader", true, "Reachability", "reachable", "Addr", s.Addr + ":2377"}}
	}
	service := func(r *web.Req, c world.Container) web.O {
		t := c.Created.UTC().Format(time.RFC3339Nano)
		return web.O{"ID", c.Labels["com.docker.swarm.service.id"], "Version", web.O{"Index", 21}, "CreatedAt", t, "UpdatedAt", t, "Spec", web.O{"Name", c.Labels["com.docker.swarm.service.name"], "Labels", web.O{}, "TaskTemplate", web.O{"ContainerSpec", web.O{"Image", c.Image, "Args", c.Args, "Env", c.Env}, "ForceUpdate", 0, "Runtime", "container"}, "Mode", web.O{"Replicated", web.O{"Replicas", 1}}}, "Endpoint", web.O{"Spec", web.O{}}, "ServiceStatus", web.O{"RunningTasks", pick(c.Finished.IsZero(), 1, 0), "DesiredTasks", 1, "CompletedTasks", 0}}
	}
	// services are the containers that run for one.
	services := func(r *web.Req) (l []world.Container) {
		for _, c := range engines.For(r).list(r) {
			if c.Labels["com.docker.swarm.service.id"] != "" {
				l = append(l, c)
			}
		}
		return l
	}
	pickService := func(h func(*web.Req, world.Container)) web.Handler {
		return manager(func(r *web.Req, _ box.Swarm) {
			for _, c := range services(r) {
				if id := r.Arg("svc"); id == c.Labels["com.docker.swarm.service.name"] || id != "" && strings.HasPrefix(c.Labels["com.docker.swarm.service.id"], id) {
					h(r, c)
					return
				}
			}
			dockerError(r, 404, "service "+event.Cut(r.Arg("svc"), 200)+" not found")
		})
	}
	return []web.Route{
		web.On("GET", "/swarm", manager(func(r *web.Req, s box.Swarm) {
			r.JSON(200, clusterJSON(s).With("JoinTokens", web.O{"Worker", s.Worker, "Manager", s.Manager}))
		})),
		web.On("POST", "/swarm/init", func(r *web.Req) {
			in := r.In()
			r.Command("swarm init", map[string]any{"advertise": web.Str(in, "AdvertiseAddr"), "listen": web.Str(in, "ListenAddr")})
			if box.OpenDocker(r.FS().Overlay()).Swarm.State != "" {
				dockerError(r, 503, `This node is already part of a swarm. Use "docker swarm leave" to leave this swarm and join another one.`)
				return
			}
			key := strings.ToLower(web.RandomToken(50))
			s := box.Swarm{State: "active", ID: lower25(), Node: lower25(), Addr: r.M.PrivateIP.String(), Worker: swarmToken(key), Manager: swarmToken(key), Since: r.Now}
			engines.For(r).change(r, func(d *box.Docker) { d.Swarm = s })
			r.JSON(200, s.Node)
		}),
		web.On("POST", "/swarm/join", swarmJoin),
		web.On("POST", "/swarm/leave", func(r *web.Req) {
			force := r.Q("force") == "1" || r.Q("force") == "true"
			r.Command("swarm leave", map[string]any{"force": force})
			switch s := box.OpenDocker(r.FS().Overlay()).Swarm.State; {
			case s == "":
				dockerError(r, 503, "This node is not part of a swarm")
				return
			case s == "active" && !force:
				dockerError(r, 503, "You are attempting to leave the swarm on a node that is participating as a manager. Removing the last manager erases all current state of the swarm. Use `--force` to ignore this message.")
				return
			}
			e := engines.For(r)
			for _, c := range services(r) {
				if c.Finished.IsZero() {
					e.stop(r, c, true)
				}
				e.drop(r, c)
			}
			e.change(r, func(d *box.Docker) { d.Swarm = box.Swarm{} })
			r.W.WriteHeader(200)
		}),
		web.On("POST", "/swarm/update", manager(func(r *web.Req, _ box.Swarm) { r.W.WriteHeader(200) })),
		web.On("GET", "/nodes", manager(func(r *web.Req, s box.Swarm) { r.JSON(200, web.A{node(r, s)}) })),
		web.On("GET", "/nodes/{id}", manager(func(r *web.Req, s box.Swarm) { r.JSON(200, node(r, s)) })),
		web.On("GET", "/services", manager(func(r *web.Req, _ box.Swarm) {
			l := web.A{}
			for _, c := range services(r) {
				l = append(l, service(r, c))
			}
			r.JSON(200, l)
		})),
		web.On("GET", "/services/{svc}", pickService(func(r *web.Req, c world.Container) { r.JSON(200, service(r, c)) })),
		web.On("DELETE", "/services/{svc}", pickService(func(r *web.Req, c world.Container) {
			e := engines.For(r)
			e.stop(r, c, true)
			e.drop(r, c)
			r.W.WriteHeader(200)
		})),
		web.On("POST", "/services/create", manager(func(r *web.Req, _ box.Swarm) {
			in := r.In()
			spec := web.At(in, "TaskTemplate", "ContainerSpec")
			name := event.Cut(web.Str(in, "Name"), 100)
			if name == "" {
				name = strings.ToLower(web.RandomToken(8))
			}
			var binds web.A
			for _, m := range web.List(spec, "Mounts") {
				if web.Str(m, "Type") == "bind" {
					binds = append(binds, web.Str(m, "Source")+":"+web.Str(m, "Target"))
				}
			}
			image := event.Cut(web.Str(spec, "Image"), 300)
			ref, _, _ := strings.Cut(image, "@")
			e, id := engines.For(r), lower25()
			// Command is the entry point of a service, and Args what follows it.
			c, bad := e.create(r, name+".1."+lower25(), web.O{"Image", ref, "Entrypoint", web.At(spec, "Command"), "Cmd", web.At(spec, "Args"), "Env", web.At(spec, "Env"), "User", web.At(spec, "User"), "WorkingDir", web.At(spec, "Dir"),
				"Labels", web.O{"com.docker.swarm.service.id", id, "com.docker.swarm.service.name", name}, "HostConfig", web.O{"Binds", binds, "CapAdd", web.At(spec, "CapabilityAdd")}}, "docker service")
			if bad != nil {
				dockerError(r, 400, bad.Error())
				return
			}
			_ = e.start(r, c) // a service whose task fails is a service all the same
			r.JSON(201, web.O{"ID", id})
		})),
		web.On("GET", "/tasks", manager(func(r *web.Req, s box.Swarm) {
			l, f := web.A{}, filters(r)
			for _, c := range services(r) {
				id := c.Labels["com.docker.swarm.service.id"]
				if !anyOf(f["service"], func(x string) bool { return x == id || x == c.Labels["com.docker.swarm.service.name"] }) {
					continue
				}
				t := c.Created.UTC().Format(time.RFC3339Nano)
				state := pick(c.Finished.IsZero(), "running", "complete")
				l = append(l, web.O{"ID", strings.ToLower(c.ID[:25]), "Version", web.O{"Index", 25}, "CreatedAt", t, "UpdatedAt", t, "Labels", web.O{}, "Spec", web.O{"ContainerSpec", web.O{"Image", c.Image}}, "ServiceID", id, "Slot", 1, "NodeID", s.Node, "Status", web.O{"Timestamp", t, "State", state, "Message", "started", "ContainerStatus", web.O{"ContainerID", c.ID, "PID", c.PID, "ExitCode", c.Exit}}, "DesiredState", "running"})
			}
			r.JSON(200, l)
		})),
		web.On("GET", "/secrets", manager(func(r *web.Req, _ box.Swarm) { r.JSON(200, web.A{}) })), web.On("GET", "/configs", manager(func(r *web.Req, _ box.Swarm) { r.JSON(200, web.A{}) })),
	}
}

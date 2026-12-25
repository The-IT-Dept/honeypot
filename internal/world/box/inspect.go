package box

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Nets lists Docker's networks: the three every engine has, and what the source made.
func (d Docker) Nets(m *identity.Machine) []Network {
	l := slices.Clone(d.Networks)
	// The first two date from the first start of the daemon and are kept, one some milliseconds after the other. The bridge
	// is made anew at each start.
	made := m.Installed.Add(m.Story.Offset("docker/first", 40*time.Minute, 5*time.Hour))
	up := map[string]time.Time{"none": made, "host": made.Add(m.Story.Offset("docker/host", 6*time.Millisecond, 70*time.Millisecond)), "bridge": m.Boot.Add(m.Story.Offset("docker/up", 19*time.Second, 70*time.Second))}
	for _, n := range [][2]string{{"none", "null"}, {"host", "host"}, {"bridge", "bridge"}} {
		x := Network{Name: n[0], ID: m.Seed.Hex("net/"+n[0], 64), Driver: n[1], Created: up[n[0]]}
		if n[0] == "bridge" {
			x.Subnet, x.Gateway = "172.17.0.0/16", "172.17.0.1"
			x.Options = map[string]string{"com.docker.network.bridge.default_bridge": "true", "com.docker.network.bridge.enable_icc": "true", "com.docker.network.bridge.enable_ip_masquerade": "true", "com.docker.network.bridge.host_binding_ipv4": "0.0.0.0", "com.docker.network.bridge.name": "docker0", "com.docker.network.driver.mtu": "1500"}
		}
		l = append(l, x)
	}
	return l
}

// Net finds one of them by name or by the start of its ID.
func (d Docker) Net(m *identity.Machine, name string) (Network, bool) {
	l := d.Nets(m)
	i := slices.IndexFunc(l, func(n Network) bool { return n.Name == name || len(name) > 5 && strings.HasPrefix(n.ID, name) })
	if i < 0 {
		return Network{}, false
	}
	return l[i], true
}

// InspectNet describes a network with those of the containers that are on it.
func (d Docker) InspectNet(m *identity.Machine, n Network, all []world.Container) web.O {
	in := web.O{}
	for _, c := range all {
		if c.Finished.IsZero() && slices.Contains(Joined(c), n.Name) {
			x := d.Attached(m, c).Get(n.Name)
			ip := web.Str(x, "IPAddress")
			in = append(in, c.ID, web.O{"Name", c.Name, "EndpointID", web.At(x, "EndpointID"), "MacAddress", web.At(x, "MacAddress"), "IPv4Address", pick(ip == "", "", ip+"/16"), "IPv6Address", ""})
		}
	}
	var pools any = web.A{}
	if n.Subnet != "" {
		pools = web.A{web.O{"Subnet", n.Subnet, "Gateway", n.Gateway}}
	} else if n.Name == "none" || n.Name == "host" {
		pools = nil
	}
	return web.O{"Name", n.Name, "Id", n.ID, "Created", n.Created.UTC().Format(time.RFC3339Nano), "Scope", pick(n.Driver == "overlay", "swarm", "local"), "Driver", n.Driver, "EnableIPv4", true, "EnableIPv6", false,
		"IPAM", web.O{"Driver", "default", "Options", nil, "Config", pools},
		"Internal", n.Internal, "Attachable", n.Attachable, "Ingress", false, "ConfigFrom", web.O{"Network", ""}, "ConfigOnly", false, "Containers", in, "Options", Sorted(n.Options), "Labels", Sorted(n.Labels)}
}

// Dir is where a volume is on the machine.
func (v Volume) Dir() string { return "/var/lib/docker/volumes/" + v.Name + "/_data" }

// Source is the directory of the machine whose files a volume has: with the local driver's bind option it is any the
// source likes, which is one more way to the machine's own.
func (v Volume) Source() string {
	if d := v.Options["device"]; path.IsAbs(d) && slices.ContainsFunc(strings.Split(v.Options["o"], ","), func(s string) bool { return s == "bind" || s == "rbind" }) {
		return path.Clean(d)
	}
	return v.Dir()
}

// Inspect describes a volume.
func (v Volume) Inspect() web.O {
	return web.O{"CreatedAt", v.Created.UTC().Format(time.RFC3339), "Driver", v.Driver, "Labels", Sorted(v.Labels), "Mountpoint", v.Dir(), "Name", v.Name, "Options", Sorted(v.Options), "Scope", "local"}
}

// Joined names the networks of a container, the first first.
func Joined(c world.Container) []string {
	switch {
	case c.HostNet:
		return []string{"host"}
	case len(c.Networks) > 0:
		return c.Networks
	}
	return []string{"bridge"}
}

// Attached is a container's part of its networks, as Docker's API has it.
func (d Docker) Attached(m *identity.Machine, c world.Container) web.O {
	out, up := web.O{}, c.Finished.IsZero()
	for i, name := range Joined(c) {
		n, _ := d.Net(m, name)
		ip, mac, gw := "", "", ""
		if up && name != "host" && n.Driver != "null" {
			if ip, gw = Address(m, c.ID), n.Gateway; c.Address != "" && i == 0 {
				ip = c.Address
			} else if name != "bridge" {
				ip = Inside(n, ip)
			}
			last, _ := strconv.Atoi(ip[strings.LastIndexByte(ip, '.')+1:])
			mac = world.ContainerMAC(last - 2)
		}
		var names any
		if name != "bridge" && name != "host" {
			names = web.A{c.Name, c.ID[:12]}
		}
		out = append(out, name, web.O{"IPAMConfig", nil, "Links", nil, "Aliases", names, "MacAddress", mac, "DriverOpts", nil, "GwPriority", 0, "NetworkID", n.ID, "EndpointID", pick(up, m.Seed.Hex("endpoint/"+c.ID+name, 64), ""), "Gateway", gw, "IPAddress", ip, "IPPrefixLen", pick(ip != "", 16, 0), "IPv6Gateway", "", "GlobalIPv6Address", "", "GlobalIPv6PrefixLen", 0, "DNSNames", names})
	}
	return out
}

// Inside moves an address on docker0 to another network.
func Inside(n Network, ip string) string {
	return n.Subnet[:max(strings.LastIndexByte(n.Subnet, '.'), 0)] + ip[strings.LastIndexByte(ip, '.'):]
}

// Mounts is what a container mounts, as Docker's API has it.
func Mounts(c world.Container) web.A {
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

// Bound is the published ports of a container by the ones inside.
func Bound(c world.Container, up bool) web.O {
	o := web.O{}
	for _, p := range c.Ports {
		if up {
			o = append(o, strconv.Itoa(int(p[1]))+"/tcp", web.A{web.O{"HostIp", "0.0.0.0", "HostPort", strconv.Itoa(int(p[0]))}, web.O{"HostIp", "::", "HostPort", strconv.Itoa(int(p[0]))}})
		}
	}
	return o
}

// Sorted is a map in the order of its keys.
func Sorted(m map[string]string) web.O {
	o := web.O{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		o = append(o, k, m[k])
	}
	return o
}

// StateOf is what docker ps says of a container, and its short form.
func StateOf(c world.Container, now time.Time) (state, status string) {
	since := c.Created
	if !c.Started.IsZero() {
		since = c.Started
	}
	switch {
	case c.Finished.IsZero() && c.Paused:
		return "paused", "Up " + Ago(now.Sub(since)) + " (Paused)"
	case c.Finished.IsZero():
		return "running", "Up " + Ago(now.Sub(since)) + map[string]string{"starting": " (health: starting)", "healthy": " (healthy)"}[healthOf(c, now)]
	case c.Finished.Equal(c.Created):
		return "created", "Created"
	}
	return "exited", fmt.Sprintf("Exited (%d) %s ago", c.Exit, Ago(now.Sub(c.Finished)))
}

// healthOf is what its health check says of a container that runs: well, once it has run at all.
func healthOf(c world.Container, now time.Time) string {
	switch {
	case c.Check == nil:
		return ""
	case now.Sub(c.Started) < c.CheckAfter:
		return "starting"
	}
	return "healthy"
}

// array is l as JSON, and null the same but for an empty one, which is null.
func array(l []string) web.A {
	a := make(web.A, len(l))
	for i := range l {
		a[i] = l[i]
	}
	return a
}

func null(l []string) any {
	if len(l) == 0 {
		return nil
	}
	return array(l)
}

// Settings returns the configuration of a container's image: that of the one it was made from with what was added here.
func (d Docker) Settings(m *identity.Machine, image string) web.O {
	i, _ := d.Image(m, image)
	base := image
	if i.Base != "" {
		base = i.Base
	}
	entry, cmd := Config(base)
	env, ports, dir, user := Setting(base)
	if i.Base != "" {
		if env = with(i.Env, env); len(i.Entry) > 0 {
			entry, cmd = i.Entry, i.Cmd
		} else if len(i.Cmd) > 0 {
			cmd = i.Cmd
		}
		if i.Dir != "" {
			dir = i.Dir
		}
		if i.User != "" {
			user = i.User
		}
	}
	o := web.O{}
	if user != "" {
		o = append(o, "User", user)
	}
	if len(ports) > 0 {
		o = append(o, "ExposedPorts", exposed(ports))
	}
	o = append(o, "Env", array(env))
	if len(entry) > 0 {
		o = append(o, "Entrypoint", array(entry))
	}
	if len(cmd) > 0 {
		o = append(o, "Cmd", array(cmd))
	}
	if dir != "" {
		o = append(o, "WorkingDir", dir)
	}
	return o
}

func exposed(ports []string) web.O {
	o := web.O{}
	for _, p := range ports {
		o = append(o, p, web.O{})
	}
	return o
}

// Inspect is what Docker says of a container, for its API and for docker inspect in the shell.
func (d Docker) Inspect(m *identity.Machine, c world.Container, now time.Time) web.O {
	up := c.Finished.IsZero()
	const never = "0001-01-01T00:00:00Z"
	state, _ := StateOf(c, now)
	started, finished := c.Started, never
	if started.IsZero() {
		started = c.Created.Add(300 * time.Millisecond)
	}
	begun := started.UTC().Format(time.RFC3339Nano)
	switch state {
	case "created":
		begun = never
	case "exited":
		finished = c.Finished.UTC().Format(time.RFC3339Nano)
	}
	img, _ := d.Image(m, c.Image)
	base := c.Image
	if c.Base != "" {
		base = c.Base
	}
	of := d.Settings(m, c.Image)
	entry, cmd := halves(c, web.Strs(of, "Entrypoint"))
	shown := c.Shown()
	env, ports, dir, user := Setting(base)
	ps := exposed(ports)
	for _, p := range c.Ports {
		if k := strconv.Itoa(int(p[1])) + "/tcp"; ps.Get(k) == nil {
			ps = append(ps, k, web.O{})
		}
	}
	dirs := "/var/lib/docker/containers/" + c.ID + "/"
	layer := "/var/lib/docker/overlay2/" + m.Seed.Hex("layer/"+c.ID, 64)
	published := web.O{}
	for _, p := range c.Ports {
		published = append(published, strconv.Itoa(int(p[1]))+"/tcp", web.A{web.O{"HostIp", "", "HostPort", strconv.Itoa(int(p[0]))}})
	}
	var gpus, security, masked, readonly any = nil, nil, web.A{"/proc/asound", "/proc/acpi", "/proc/interrupts", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"}, web.A{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
	if c.GPUs {
		var ids any
		if c.Cards != nil {
			ids = strings.Split(numbered(c.Cards), ",")
		}
		gpus = web.A{web.O{"Driver", "", "Count", pick(c.Cards == nil, -1, 0), "DeviceIDs", ids, "Capabilities", web.A{web.A{"gpu"}}, "Options", web.O{}}}
	}
	if c.Privileged {
		security, masked, readonly = web.A{"label=disable"}, nil, nil
	}
	host := web.O{"Binds", null(c.Binds), "ContainerIDFile", "", "LogConfig", web.O{"Type", "json-file", "Config", web.O{}}, "NetworkMode", Joined(c)[0], "PortBindings", published, "RestartPolicy", web.O{"Name", pick(c.Restart == "", "no", c.Restart), "MaximumRetryCount", 0}, "AutoRemove", c.Remove, "VolumeDriver", "", "VolumesFrom", nil, "ConsoleSize", web.A{0, 0},
		"CapAdd", null(c.Caps), "CapDrop", nil, "CgroupnsMode", pick(c.Privileged, "host", "private"), "Dns", web.A{}, "DnsOptions", web.A{}, "DnsSearch", web.A{}, "ExtraHosts", nil, "GroupAdd", nil, "IpcMode", "private", "Cgroup", "", "Links", nil, "OomScoreAdj", 0, "PidMode", pick(c.HostPID, "host", ""), "Privileged", c.Privileged, "PublishAllPorts", false, "ReadonlyRootfs", false,
		"SecurityOpt", security, "UTSMode", "", "UsernsMode", "", "ShmSize", 64 << 20, "Runtime", "nvidia", "Isolation", "", "CpuShares", 0, "Memory", 0, "NanoCpus", 0, "CgroupParent", "", "BlkioWeight", 0, "BlkioWeightDevice", web.A{}, "BlkioDeviceReadBps", web.A{}, "BlkioDeviceWriteBps", web.A{}, "BlkioDeviceReadIOps", web.A{}, "BlkioDeviceWriteIOps", web.A{},
		"CpuPeriod", 0, "CpuQuota", 0, "CpuRealtimePeriod", 0, "CpuRealtimeRuntime", 0, "CpusetCpus", "", "CpusetMems", "", "Devices", web.A{}, "DeviceCgroupRules", nil, "DeviceRequests", gpus, "MemoryReservation", 0, "MemorySwap", 0, "MemorySwappiness", nil, "OomKillDisable", nil, "PidsLimit", nil, "Ulimits", web.A{}, "CpuCount", 0, "CpuPercent", 0, "IOMaximumIOps", 0, "IOMaximumBandwidth", 0, "MaskedPaths", masked, "ReadonlyPaths", readonly}
	conf := web.O{"Hostname", pick(c.Host != "", c.Host, c.ID[:12]), "Domainname", "", "User", pick(c.User != "", c.User, user), "AttachStdin", false, "AttachStdout", false, "AttachStderr", false}
	if len(ps) > 0 {
		conf = append(conf, "ExposedPorts", ps)
	}
	conf = append(conf, "Tty", c.TTY, "OpenStdin", c.Input, "StdinOnce", false, "Env", array(with(c.Env, env)), "Cmd", null(cmd), "Image", c.Image, "Volumes", nil, "WorkingDir", pick(c.Dir != "", c.Dir, dir), "Entrypoint", null(entry), "Labels", Sorted(c.Labels))
	fill := func(to web.O, from json.RawMessage, but ...string) {
		v, _ := web.Parse(from)
		o, _ := v.(web.O)
		for i := 0; i+1 < len(o); i += 2 {
			if k, _ := o[i].(string); o[i+1] != nil && !slices.Contains(but, k) && slices.Contains(to, any(k)) {
				to.Set(k, o[i+1])
			}
		}
	}
	fill(host, c.AskedHost, "Binds", "NetworkMode", "RestartPolicy", "DeviceRequests")
	fill(conf, c.Asked, "Hostname", "Labels", "Env", "Cmd", "Entrypoint", "Image", "ExposedPorts", "WorkingDir", "User")
	nets := d.Attached(m, c)
	on := func(k string) any { return web.At(nets, "bridge", k) }
	or := func(v, none any) any {
		if v == nil {
			return none
		}
		return v
	}
	box := m.Seed.Hex("sandbox/"+c.ID, 64)
	is := web.O{"Status", state, "Running", up, "Paused", up && c.Paused, "Restarting", false, "OOMKilled", false, "Dead", false, "Pid", pick(up, c.PID, 0), "ExitCode", c.Exit, "Error", c.Error, "StartedAt", begun, "FinishedAt", finished}
	if s := healthOf(c, now); s != "" {
		log := web.A{}
		if at := c.Started.Add(c.CheckAfter); s == "healthy" {
			log = append(log, web.O{"Start", at.UTC().Format(time.RFC3339Nano), "End", at.Add(61 * time.Millisecond).UTC().Format(time.RFC3339Nano), "ExitCode", 0, "Output", ""})
		}
		is = append(is, "Health", web.O{"Status", pick(up, s, "unhealthy"), "FailingStreak", 0, "Log", log})
	}
	return web.O{"Id", c.ID, "Created", c.Created.UTC().Format(time.RFC3339Nano), "Path", append(slices.Clone(shown), "")[0], "Args", array(shown[min(1, len(shown)):]),
		"State", is,
		"Image", "sha256:" + img.ID, "ResolvConfPath", dirs + "resolv.conf", "HostnamePath", dirs + "hostname", "HostsPath", dirs + "hosts", "LogPath", dirs + c.ID + "-json.log", "Name", "/" + c.Name, "RestartCount", 0, "Driver", "overlay2", "Platform", "linux", "MountLabel", "", "ProcessLabel", "", "AppArmorProfile", pick(c.Privileged, "unconfined", "docker-default"), "ExecIDs", nil, "HostConfig", host,
		"GraphDriver", web.O{"Data", web.O{"ID", c.ID, "LowerDir", layer + "-init/diff", "MergedDir", layer + "/merged", "UpperDir", layer + "/diff", "WorkDir", layer + "/work"}, "Name", "overlay2"}, "Mounts", Mounts(c), "Config", conf,
		"NetworkSettings", web.O{"Bridge", "", "SandboxID", pick(up, box, ""), "SandboxKey", pick(up, "/var/run/docker/netns/"+box[:12], ""), "Ports", Bound(c, up), "HairpinMode", false, "LinkLocalIPv6Address", "", "LinkLocalIPv6PrefixLen", 0, "SecondaryIPAddresses", nil, "SecondaryIPv6Addresses", nil,
			"EndpointID", or(on("EndpointID"), ""), "Gateway", or(on("Gateway"), ""), "GlobalIPv6Address", "", "GlobalIPv6PrefixLen", 0, "IPAddress", or(on("IPAddress"), ""), "IPPrefixLen", or(on("IPPrefixLen"), 0), "IPv6Gateway", "", "MacAddress", or(on("MacAddress"), ""), "Networks", nets}}
}

// InspectImage is what Docker says of an image.
func (d Docker) InspectImage(m *identity.Machine, i world.Image) web.O {
	name := i.Repo + ":" + i.Tag
	layers, digests := web.A{}, web.A{}
	pub := world.PublishedImage(i.Repo, i.Tag)
	for n := range pub.Layers {
		layers = append(layers, "sha256:"+m.Seed.Hex("diff/"+i.ID+strconv.Itoa(n), 64))
	}
	if !i.Local {
		digests = web.A{i.Repo + "@sha256:" + pub.Digest}
	}
	layer := "/var/lib/docker/overlay2/" + m.Seed.Hex("layer/"+i.ID, 64)
	return web.O{"Id", "sha256:" + i.ID, "RepoTags", web.A{name}, "RepoDigests", digests, "Parent", "", "Comment", "buildkit.dockerfile.v0", "Created", i.Created.UTC().Format(time.RFC3339Nano), "DockerVersion", "", "Author", "", "Architecture", "amd64", "Os", "linux", "Size", i.Bytes,
		"GraphDriver", web.O{"Data", web.O{"MergedDir", layer + "/merged", "UpperDir", layer + "/diff", "WorkDir", layer + "/work"}, "Name", "overlay2"}, "RootFS", web.O{"Type", "layers", "Layers", layers}, "Metadata", web.O{"LastTagTime", "0001-01-01T00:00:00Z"}, "Config", d.Settings(m, name)}
}

// Format fills in the template of docker inspect -f as far as people use them: paths, json, len, index and range.
func Format(tmpl string, v any) string {
	var out strings.Builder
	steps := 0
	format(&out, tmpl, v, v, &steps)
	return out.String()
}

const (
	maxSteps  = 2000
	maxFilled = 64 << 10
)

// format writes tmpl with v as its dot, and returns what follows the {{end}} it stopped at.
func format(out *strings.Builder, tmpl string, v, top any, steps *int) (rest string) {
	for *steps++; *steps < maxSteps && out.Len() < maxFilled; *steps++ {
		pre, after, ok := strings.Cut(tmpl, "{{")
		out.WriteString(pre)
		if !ok {
			return ""
		}
		act, after, ok := strings.Cut(after, "}}")
		if !ok {
			return ""
		}
		tmpl = after
		f := strings.Fields(strings.Trim(act, "- "))
		switch {
		case len(f) == 0:
		case f[0] == "end":
			return tmpl
		case f[0] == "println":
			out.WriteByte('\n')
		case (f[0] == "range" || f[0] == "if" || f[0] == "with") && len(f) > 1:
			x := look(v, top, f[len(f)-1])
			var each []any
			switch o := x.(type) {
			case web.O:
				for i := 1; i < len(o); i += 2 {
					each = append(each, o[i])
				}
			case []any:
				each = o
			}
			if f[0] != "range" {
				if each = []any{v}; x == nil || x == false || x == "" || x == 0 {
					each = nil
				} else if f[0] == "with" {
					each = []any{x}
				}
			}
			var after string
			var none strings.Builder
			if after = format(&none, tmpl, nil, nil, steps); len(each) > 0 {
				for _, x := range each {
					format(out, tmpl, x, top, steps)
				}
			}
			tmpl = after
		case f[0] == "json" && len(f) > 1:
			out.WriteString(web.Compact.JSON(look(v, top, f[1])))
		case f[0] == "len" && len(f) > 1:
			switch x := look(v, top, f[1]).(type) {
			case web.O:
				out.WriteString(strconv.Itoa(len(x) / 2))
			case []any:
				out.WriteString(strconv.Itoa(len(x)))
			default:
				out.WriteByte('0')
			}
		case f[0] == "index" && len(f) > 2:
			x := look(v, top, f[1])
			for _, k := range f[2:] {
				x = web.At(x, strings.Trim(k, `"`))
			}
			out.WriteString(goText(x))
		default:
			out.WriteString(goText(look(v, top, f[len(f)-1])))
		}
	}
	return ""
}

func look(v, top any, p string) any {
	if strings.HasPrefix(p, "$.") {
		v, p = top, p[1:]
	}
	for k := range strings.SplitSeq(strings.Trim(p, "."), ".") {
		if k != "" {
			if v = web.At(v, k); v == nil {
				return nil
			}
		}
	}
	return v
}

// goText is how a Go template prints a value.
func goText(v any) string {
	switch x := v.(type) {
	case nil:
		return "<no value>"
	case []any:
		l := make([]string, len(x))
		for i := range x {
			l[i] = goText(x[i])
		}
		return "[" + strings.Join(l, " ") + "]"
	case web.O:
		var l []string
		for i := 0; i+1 < len(x); i += 2 {
			l = append(l, fmt.Sprint(x[i], ":", goText(x[i+1])))
		}
		return "map[" + strings.Join(l, " ") + "]"
	}
	return fmt.Sprint(v)
}

// KeepAsked is a part of a request to give back in inspect, without what makes it large.
func KeepAsked(v any) json.RawMessage {
	o, _ := v.(web.O)
	out := web.O{}
	for i := 0; i+1 < len(o); i += 2 {
		if o[i] != "HostConfig" && o[i] != "NetworkingConfig" && len(web.Compact.JSON(o[i+1])) < 1024 && len(out) < 160 {
			out = append(out, o[i], o[i+1])
		}
	}
	if s := web.Compact.JSON(out); len(s) < 8<<10 {
		return json.RawMessage(s)
	}
	return nil
}

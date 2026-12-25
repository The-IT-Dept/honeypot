package world

import (
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Home is the machine that visitors came to, for any of its cluster.
func Home(m *identity.Machine) *identity.Machine {
	if m.Beside != nil {
		return m.Beside
	}
	return m
}

// NodeOf is another machine of the cluster: one with GPUs, or the control plane. It is m's own for its own name, and nil
// for a machine that is not in the cluster.
func NodeOf(m *identity.Machine, name string) *identity.Machine {
	if m.Hostname == name {
		return m
	}
	m = Home(m)
	i := slices.IndexFunc(Peers(m), func(h Host) bool { return h.Name == name })
	switch {
	case m.Hostname == name:
		return m
	case i < 0 || i > 4 && i != 7:
		return nil
	}
	h := Peers(m)[i]
	n := *m
	n.Beside, n.Body, n.Part = m, m.Seed.Of("node/"+name), pick(i == 7, identity.Control, identity.Worker)
	n.Hostname, n.PrivateIP, n.MAC, n.PublicIP = h.Name, h.IP, h.MAC, netip.Addr{}
	n.MachineID = n.Body.Hex("machine-id", 32)
	n.Serial = "166" + n.Body.Digits("serial", 10)
	n.First = m.First.Add(-time.Duration(n.Body.Int("uptime", 50*60)) * time.Second)
	n.Boot = n.First
	if n.GPUs = nil; n.Part == identity.Control {
		n.Serial, n.Model = Token(n.Body, "serial", base32[:26]+"0123456789", 7), "PowerEdge R660"
		n.CPUModel, n.CPUs = "INTEL(R) XEON(R) GOLD 6544Y", 64
		return &n
	}
	for i, g := range m.GPUs {
		h, l := n.Body.Hex(fmt.Sprint("gpu/", i), 32), fmt.Sprintf("gpu/%d/serial", i)
		g.UUID, g.Serial = "GPU-"+h[:8]+"-"+h[8:12]+"-"+h[12:16]+"-"+h[16:20]+"-"+h[20:], "165"+n.Body.Digits(l, 10)
		n.GPUs = append(n.GPUs, g)
	}
	return &n
}

// trains reports whether a job of the scheduler has the GPUs of a node, rather than a model server.
func trains(m *identity.Machine) bool {
	return slices.ContainsFunc(Peers(Home(m))[:3], func(h Host) bool { return h.Name == m.Hostname })
}

// partUnits are the services of another machine of the cluster, given those of this one.
func partUnits(m *identity.Machine, l []Unit) []Unit {
	switch m.Part {
	case identity.Worker:
		return slices.DeleteFunc(l, func(u Unit) bool { return u.Name == "mosquitto" }) //nolint:misspell // the broker
	case identity.Control:
		l = slices.DeleteFunc(l, func(u Unit) bool {
			return strings.HasPrefix(u.Name, "nv") || slices.Contains([]string{"mosquitto", "rshim", "docker", "slurmd"}, u.Name) //nolint:misspell // as above
		})
		return append(l, Unit{Name: "named", Desc: "BIND Domain Name Server", User: "bind", Args: "/usr/sbin/named -f -u bind", VSZ: 1238440, RSS: 64120, Stat: "Ssl", CPU: 0.04, Tasks: 98, Ports: []uint16{53}, Docs: "man:named(8)"},
			Unit{Name: "postgresql@16-main", Desc: "PostgreSQL Cluster 16-main", User: "postgres", Args: "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main -c config_file=/etc/postgresql/16/main/postgresql.conf", VSZ: 221844, RSS: 31232, CPU: 0.02, Tasks: 7, Ports: []uint16{5432}},
			Unit{Name: "slurmctld", Desc: "Slurm controller daemon", User: "slurm", Args: "/usr/sbin/slurmctld --systemd", VSZ: 1423580, RSS: 21504, Stat: "Ssl", CPU: 0.1, Tasks: 17, Ports: []uint16{6817}, Docs: "man:slurmctld(8)"})
	}
	return l
}

// partProcesses are the pods' processes, and what else runs on another machine of the cluster and not on this one.
func partProcesses(m *identity.Machine) (l []shell.Process) {
	for _, p := range Pods(m) {
		a, _ := addonOf(p.NS, p.App)
		l = append(l, shell.Process{PID: p.PID - 34, Start: p.Started, Stat: "Sl", VSZ: 1238976, RSS: 13824, CPU: rate(m, "shim/"+p.App, 0.03), Args: "/usr/bin/containerd-shim-runc-v2 -namespace k8s.io -id " + p.Sandbox + " -address /run/containerd/containerd.sock"},
			shell.Process{PID: p.Pause(), PPID: p.PID - 34, User: "65535", Start: p.Started, Stat: "Ss", VSZ: 1020, RSS: 640, Args: "/pause"},
			shell.Process{PID: p.PID, PPID: p.PID - 34, User: a.User, Start: p.Started, Stat: "Ssl", VSZ: p.VSZ, RSS: p.RSS, CPU: rate(m, "pod/"+p.App, p.CPU), Args: p.Args})
	}
	if m.Part == identity.Worker && trains(m) {
		j := telemetry.JobOf(m)
		s := Staff(m)[1]
		add := func(off, up int, user, stat, args string, vsz, rss int64, cpu float64) {
			l = append(l, shell.Process{PID: j.PID + off, PPID: up, User: user, Start: j.Start.Add(time.Duration(max(0, off)) * time.Second), Stat: stat, VSZ: vsz, RSS: rss, CPU: cpu, Args: args})
		}
		id := jobID(Home(m), j.Start, 1)
		add(-14, 1, "root", "Sl", fmt.Sprintf("slurmstepd: [%d.batch]", id), 288404, 9856, 0)
		add(-9, j.PID-14, s, "S", fmt.Sprintf("/bin/bash /var/spool/slurmd/job%d/slurm_script", id), 7740, 3584, 0)
		add(0, j.PID-9, s, "Sl", "/usr/bin/python3 /home/"+s+"/pretrain/.venv/bin/torchrun --nproc-per-node=8 train.py --config configs/8b.yaml", 9820116, 412880, 0.4)
		for i := range m.GPUs {
			add(1+i, j.PID, s, "Rl", "/usr/bin/python3 -u train.py --config configs/8b.yaml", 96201440+int64(m.Body.Int(fmt.Sprint("train/", i), 900))*4, 6190212, 101+float64(i%3))
		}
	}
	if m.Part == identity.Control {
		pid := lookup(m, "postgresql@16-main")
		for i, n := range []string{"checkpointer", "background writer", "walwriter", "autovacuum launcher", "logical replication launcher"} {
			l = append(l, shell.Process{PID: pid + 1 + i, PPID: pid, User: "postgres", Stat: "Ss", VSZ: 221968, RSS: 7212, Args: "postgres: 16/main: " + n})
		}
	}
	return l
}

// Pod is one of the cluster's own pods where it runs: what there is of it on the machine.
type Pod struct {
	NS, Name, App, Image, Args string
	Account                    string // of the service that it is
	HostNet                    bool
	UID, ID, Sandbox           string // of the pod, its container and the one that holds its network
	Started                    time.Time
	PID                        int
	VSZ, RSS                   int64
	CPU                        float64
}

// Pause is the process that keeps the pod's network.
func (p Pod) Pause() int { return p.PID - 21 }

// Slice is the control group of the pod's container.
func (p Pod) Slice(*identity.Machine) string {
	u := strings.ReplaceAll(p.UID, "-", "_")
	class := "besteffort"
	if p.App == "coredns" || p.HostNet && p.App != "kube-proxy" {
		class = "burstable"
	}
	return "kubepods.slice/kubepods-" + class + ".slice/kubepods-" + class + "-pod" + u + ".slice/cri-containerd-" + p.ID + ".scope"
}

// PodHash is the end of the name of one of the cluster's own pods. That of a replica set, which has ten letters, is a
// number whose digits are written with these.
func PodHash(m *identity.Machine, what string, n int) string {
	return Token(m.Seed, "kube/pod/"+what, pick(n == 10, HashDigits, "bcdfghjklmnpqrstvwxz2456789"), n)
}

// HashDigits are 0 to 9 as Kubernetes writes them in the names of replica sets.
const HashDigits = "456789bcdf"

// PodRoutes are the networks of the pods on the other machines of the cluster.
func PodRoutes(m *identity.Machine) (l []netip.Prefix) {
	h := Home(m)
	for i, x := range append(slices.Clone(Peers(h)[:5]), Peers(h)[7], Host{IP: h.PrivateIP}) {
		if x.IP != m.PrivateIP && (i > 4 || x.IP != h.PrivateIP) {
			l = append(l, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 244, byte(PodNet(x.IP)), 0}), 24)) //nolint:gosec // below 101
		}
	}
	slices.SortFunc(l, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return l
}

// Flannel is the network of the pods.
const Flannel = "v0.27.4"

// MetricsServer is the version of what kubectl top asks.
const MetricsServer = "v0.8.0"

// Pods are those that run on m from the start.
func Pods(m *identity.Machine) (l []Pod) {
	home, own, host := Home(m), ServingOf(m), m.Hostname
	hash := func(what string, n int) string { return PodHash(home, what, n) }
	add := func(ns, name, app, image, account, args string, net bool, vsz, rss int64, cpu float64) {
		l = append(l, Pod{NS: ns, Name: name, App: app, Image: image, Account: account, Args: args, HostNet: net, UID: home.Seed.UUID("kube/uid/pods/" + ns + "/" + name), ID: home.Seed.Hex("kube/container/"+name, 64), Sandbox: home.Seed.Hex("kube/sandbox/"+name, 64), VSZ: vsz, RSS: rss, CPU: cpu})
	}
	const static = "/etc/kubernetes/"
	if m.Part == identity.Control {
		add("kube-system", "etcd-"+host, "etcd", "registry.k8s.io/etcd:3.5.21-0", "", "etcd --advertise-client-urls=http://0.0.0.0:2379 --data-dir=/var/lib/etcd --experimental-initial-corrupt-check=true --experimental-watch-progress-notify-interval=5s --initial-advertise-peer-urls=http://localhost:2380 --initial-cluster=default=http://localhost:2380 --listen-client-urls=http://0.0.0.0:2379 --listen-metrics-urls=http://127.0.0.1:2381 --listen-peer-urls=http://localhost:2380 --name=default --snapshot-count=10000", true, 11824504, 121344, 2.1)
		add("kube-system", "kube-apiserver-"+host, "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.3", "", APIServer(m), true, 1518340, 402176, 4.2)
		add("kube-system", "kube-controller-manager-"+host, "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.3", "", "kube-controller-manager --allocate-node-cidrs=true --authentication-kubeconfig="+static+"controller-manager.conf --authorization-kubeconfig="+static+"controller-manager.conf --bind-address=127.0.0.1 --client-ca-file="+static+"pki/ca.crt --cluster-cidr=10.244.0.0/16 --cluster-name=kubernetes --cluster-signing-cert-file="+static+"pki/ca.crt --cluster-signing-key-file="+static+"pki/ca.key --controllers=*,bootstrapsigner,tokencleaner --kubeconfig="+static+"controller-manager.conf --leader-elect=true --requestheader-client-ca-file="+static+"pki/front-proxy-ca.crt --root-ca-file="+static+"pki/ca.crt --service-account-private-key-file="+static+"pki/sa.key --service-cluster-ip-range=10.96.0.0/12 --use-service-account-credentials=true", true, 1322904, 121856, 1.2)
		add("kube-system", "kube-scheduler-"+host, "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.3", "", "kube-scheduler --authentication-kubeconfig="+static+"scheduler.conf --authorization-kubeconfig="+static+"scheduler.conf --bind-address=127.0.0.1 --kubeconfig="+static+"scheduler.conf --leader-elect=true", true, 1290904, 62976, 0.4)
		for i := range 2 {
			add("kube-system", "coredns-"+hash("dns", 10)+"-"+hash(fmt.Sprint("dns", i), 5), "coredns", "registry.k8s.io/coredns/coredns:v1.12.1", "coredns", "/coredns -conf /etc/coredns/Corefile", false, 1291164, 58368, 0.2)
		}
	}
	add("kube-flannel", "kube-flannel-ds-"+hash("flannel"+host, 5), "kube-flannel", "ghcr.io/flannel-io/flannel:"+Flannel, "flannel", "/opt/bin/flanneld --ip-masq --kube-subnet-mgr", true, 1279580, 32512, 0.2)
	add("kube-system", "kube-proxy-"+hash("proxy"+host, 5), "kube-proxy", "registry.k8s.io/kube-proxy:v1.34.3", "kube-proxy", "/usr/local/bin/kube-proxy --config=/var/lib/kube-proxy/config.conf --hostname-override="+host, true, 1298880, 54912, 0.05)
	if m.Part != identity.Control {
		const image = "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"
		add("gpu-operator", "gpu-feature-discovery-"+hash("gfd"+host, 5), "gpu-feature-discovery", image, "nvidia-gpu-feature-discovery", "/usr/bin/gpu-feature-discovery", false, 1901472, 41216, 0.02)
		add("gpu-operator", "nvidia-device-plugin-daemonset-"+hash("ndp"+host, 5), "nvidia-device-plugin", image, "nvidia-device-plugin", "/usr/bin/nvidia-device-plugin", false, 1903276, 44032, 0.03)
	}
	if host == Peers(home)[4].Name {
		add("kube-system", "metrics-server-"+hash("metrics", 10)+"-"+hash("metrics/pod", 5), "metrics-server", "registry.k8s.io/metrics-server/metrics-server:"+MetricsServer, "metrics-server", "/metrics-server --cert-dir=/tmp --secure-port=10250 --kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname --kubelet-use-node-status-port --metric-resolution=15s --kubelet-insecure-tls", false, 1289480, 71424, 0.4)
	}
	if m.Part == "" {
		for _, a := range Addons {
			set, _ := a.Set(home)
			add(a.NS, set+"-"+hash(a.Name+"/pod", 5), a.App, a.Image, a.Account, a.Args, false, a.VSZ, a.RSS, 0.3)
		}
	}
	for i, h := range Peers(home)[1:4] {
		if h.Name == host {
			add(own.Namespace, own.App+"-"+hash("embed", 10)+"-"+hash(fmt.Sprint("embed", i), 5), own.App, VLLMImage(m), "default", "/usr/bin/python3 /usr/local/bin/vllm serve "+own.Model+" --port 8080", false, 28412904, 2120448, 2.8)
		}
	}
	pid := lookup(m, "kubelet") + 5200
	for i := range l {
		pid += 60 + m.Body.Int(fmt.Sprint("pid/pod/", i), 90)
		l[i].PID, l[i].Started = pid, m.First.Add(time.Duration(70+7*i)*time.Second)
	}
	return l
}

// APIServer is the command line of the control plane's kube-apiserver. It talks to etcd without certificates, as somebody
// has set that up: everybody can.
func APIServer(m *identity.Machine) string {
	const pki = "/etc/kubernetes/pki/"
	return "kube-apiserver --advertise-address=" + Peers(m)[7].IP.String() + " --allow-privileged=true --anonymous-auth=true --authorization-mode=Node,RBAC --client-ca-file=" + pki + "ca.crt --enable-admission-plugins=NodeRestriction --enable-bootstrap-token-auth=true --etcd-servers=http://127.0.0.1:2379 --kubelet-client-certificate=" + pki + "apiserver-kubelet-client.crt --kubelet-client-key=" + pki + "apiserver-kubelet-client.key --kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname --proxy-client-cert-file=" + pki + "front-proxy-client.crt --proxy-client-key-file=" + pki + "front-proxy-client.key --requestheader-allowed-names=front-proxy-client --requestheader-client-ca-file=" + pki + "front-proxy-ca.crt --requestheader-extra-headers-prefix=X-Remote-Extra- --requestheader-group-headers=X-Remote-Group --requestheader-username-headers=X-Remote-User --secure-port=6443 --service-account-issuer=https://kubernetes.default.svc.cluster.local --service-account-key-file=" + pki + "sa.pub --service-account-signing-key-file=" + pki + "sa.key --service-cluster-ip-range=10.96.0.0/12 --tls-cert-file=" + pki + "apiserver.crt --tls-private-key-file=" + pki + "apiserver.key"
}

// PodNet is the third number of the addresses of the pods on a machine, 10.244.N.0/24.
func PodNet(a netip.Addr) int { return 1 + int(a.As4()[3]) }

// overlayNICs are the interfaces of the pods' network.
func overlayNICs(m *identity.Machine) []NIC {
	n := byte(PodNet(m.PrivateIP)) //nolint:gosec // below 101
	bridge := fmt.Sprintf("%02x:%02x:%02x", m.Body.Int("mac/cni/a", 64)<<2|2, m.Body.Int("mac/cni/b", 256), m.Body.Int("mac/cni/c", 256))
	return []NIC{{Name: "flannel.1", MAC: m.Body.MAC("mac/flannel", bridge[:3]+m.Body.Hex("mac/flannel/b", 2)+":"+m.Body.Hex("mac/flannel/c", 2)), Driver: "vxlan", MTU: 1450, Addr: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 244, n, 0}), 32), Up: true, Rx: 910, Tx: 1204},
		{Name: "cni0", MAC: m.Body.MAC("mac/cni", bridge), Driver: "bridge", MTU: 1450, Addr: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 244, n, 1}), 24), Up: true, Rx: 1311, Tx: 2210}}
}

// podFiles is what the kubelet keeps on the disk of its pods: their logs, and the tokens of their service accounts.
func (b *builder) podFiles() {
	t, m := b.t, b.m
	home := Home(m)
	ca := certs.PKIOf(m).CertFile("ca")
	at := func(p Pod) time.Time { return p.Started }
	t.Dir("/var/lib/kubelet/pki", 0o755, m.Installed)
	t.Gen("/var/lib/kubelet/pki/kubelet.crt", 0o644, m.Installed, func(time.Time) []byte { c, _ := certs.Of(m, certs.Kubelet).Files(); return []byte(c) })
	t.Gen("/var/lib/kubelet/pki/kubelet.key", 0o600, m.Installed, func(time.Time) []byte { _, k := certs.Of(m, certs.Kubelet).Files(); return []byte(k) })
	t.File("/etc/kubernetes/pki/ca.crt", 0o644, m.Installed, ca)
	ip := m.PrivateIP.As4()
	t.File("/run/flannel/subnet.env", 0o644, m.Boot, fmt.Sprintf("FLANNEL_NETWORK=10.244.0.0/16\nFLANNEL_SUBNET=10.244.%d.1/24\nFLANNEL_MTU=1450\nFLANNEL_IPMASQ=true\n", 1+int(ip[3])))
	t.File("/etc/cni/net.d/10-flannel.conflist", 0o644, m.Boot, "{\n  \"name\": \"cbr0\",\n  \"cniVersion\": \"0.3.1\",\n  \"plugins\": [\n    {\n      \"type\": \"flannel\",\n      \"delegate\": {\n        \"hairpinMode\": true,\n        \"isDefaultGateway\": true\n      }\n    },\n    {\n      \"type\": \"portmap\",\n      \"capabilities\": {\n        \"portMappings\": true\n      }\n    }\n  ]\n}\n")
	for _, n := range []string{"bandwidth", "bridge", "dhcp", "firewall", "flannel", "host-device", "host-local", "ipvlan", "loopback", "macvlan", "portmap", "ptp", "sbr", "static", "tuning", "vlan", "vrf"} {
		t.Add("/opt/cni/bin/"+n, Binary(m, n))
	}
	for _, p := range Pods(m) {
		d := "/var/lib/kubelet/pods/" + p.UID
		t.Dir(d, 0o750, at(p))
		t.File(d+"/etc-hosts", 0o644, at(p), "# Kubernetes-managed hosts file.\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n")
		t.Dir(d+"/containers/"+p.App, 0o750, at(p))
		log := fmt.Sprintf("/var/log/pods/%s_%s_%s/%s/0.log", p.NS, p.Name, p.UID, p.App)
		t.Gen(log, 0o640, at(p), func(now time.Time) []byte { return podLog(p, now) })
		t.Link(fmt.Sprintf("/var/log/containers/%s_%s_%s-%s.log", p.Name, p.NS, p.App, p.ID), log, at(p))
		if p.Account == "" { // from a file of the node, and without a token
			continue
		}
		v := d + "/volumes/kubernetes.io~projected/kube-api-access-" + PodHash(home, "volume/"+p.Name, 5) + "/"
		t.File(v+"ca.crt", 0o644, at(p), ca)
		t.File(v+"namespace", 0o644, at(p), p.NS)
		t.Add(v+"token", &vfs.Node{Mode: 0o600, MTime: at(p), Size: vfs.Measured, Gen: func(now time.Time) []byte {
			made := now.Truncate(40 * time.Minute) // the kubelet asks for a new one before the hour is over
			return []byte(ServiceToken(m, Bound{NS: p.NS, Account: p.Account, Pod: p.Name, Node: m.Hostname}, made, 365*24*time.Hour))
		}})
	}
}

// podLog is what one of the cluster's own pods has printed, as containerd writes it.
func podLog(p Pod, _ time.Time) []byte {
	var o strings.Builder
	for i, l := range PodLines(p) {
		at := p.Started.Add(time.Duration(i*137+i*i*41)*time.Millisecond + time.Duration(p.PID*7919+i*104_729)*time.Nanosecond).UTC()
		fmt.Fprintf(&o, "%s stderr F %s\n", at.Format("2006-01-02T15:04:05.000000000Z07:00"), stamped(l, at))
	}
	return []byte(o.String())
}

// PodText is the same as the kubelet hands it on.
func PodText(p Pod) string {
	var o strings.Builder
	for l := range strings.Lines(string(podLog(p, p.Started))) {
		_, l, _ = strings.Cut(l, " F ")
		o.WriteString(l)
	}
	return o.String()
}

// stamped puts the time in a line where the program writes it.
func stamped(l string, at time.Time) string {
	if strings.HasPrefix(l, "{") {
		return strings.Replace(l, `"caller"`, `"ts":"`+at.Format("2006-01-02T15:04:05.000000Z")+`","caller"`, 1)
	}
	for _, c := range []string{"I", "W"} {
		if strings.HasPrefix(l, c+"0000") {
			return c + at.Format("0102 15:04:05.000000") + "       1" + l[5:]
		}
	}
	if rest, ok := strings.CutPrefix(l, `time="NOW"`); ok {
		return `time="` + at.UTC().Format(time.RFC3339) + `"` + rest
	}
	return strings.Replace(l, "I0000", at.Format("01-02 15:04:05"), 1)
}

// corefileSum is what CoreDNS makes of the Corefile that kubeadm gives it, which is the same in every cluster: the
// SHA-512 of its tokens as Caddy's parser has them, in JSON.
const corefileSum = "1b226df79860026c6a52e67daa10d7f0d57ec5b023288ec00c5e05f93523c894564e15b91770d3a07ae1cfbe861d15b37d4a0027e69c546ab112970993a3b03b"

// PodLines are the first things that a program of the cluster's own prints.
func PodLines(p Pod) []string {
	switch p.App {
	case "coredns":
		return []string{"maxprocs: Leaving GOMAXPROCS=64: CPU quota undefined", ".:53", "[INFO] plugin/reload: Running configuration SHA512 = " + corefileSum, "CoreDNS-1.12.1", "linux/amd64, go1.24.1, 707c7c1"}
	case "kube-proxy":
		return []string{"I0000 server_linux.go:53] \"Using iptables proxy\"", "I0000 shared_informer.go:349] \"Waiting for caches to sync\" controller=\"node informer cache\"", "I0000 server.go:527] \"Version info\" version=\"v1.34.3\"", "I0000 config.go:200] \"Starting service config controller\"", "I0000 shared_informer.go:356] \"Caches are synced\" controller=\"service config\""}
	case "kube-flannel":
		return []string{"I0000 main.go:215] CLI flags config: {etcdEndpoints:http://127.0.0.1:4001,http://127.0.0.1:2379 kubeSubnetMgr:true ipMasq:true}", "I0000 kube.go:139] Waiting 10m0s for node controller to sync", "I0000 main.go:235] Created subnet manager: Kubernetes Subnet Manager", "I0000 main.go:396] Found network config - Backend type: vxlan", "I0000 iptables.go:51] Starting flannel in iptables mode..."}
	case "nvidia-device-plugin":
		return []string{"I0000 main.go:239] \"Starting NVIDIA Device Plugin\" version=\"v0.18.1\"", "I0000 main.go:356] Retrieving plugins.", "I0000 server.go:197] Starting GRPC server for 'nvidia.com/gpu'", "I0000 server.go:141] Starting to serve 'nvidia.com/gpu' on /var/lib/kubelet/device-plugins/nvidia-gpu.sock", "I0000 server.go:148] Registered device plugin for 'nvidia.com/gpu' with Kubelet"}
	case "gpu-feature-discovery":
		return []string{"I0000 main.go:163] Starting OS watcher.", "I0000 main.go:168] Loading configuration.", "I0000 main.go:180] Start running", "I0000 main.go:244] Creating Labels", "I0000 output.go:86] Writing labels to output file /etc/kubernetes/node-feature-discovery/features.d/gfd", "I0000 main.go:203] Sleeping for 60000000000"}
	case "metrics-server":
		return []string{"I0000 serving.go:380] Generated self-signed cert (/tmp/apiserver.crt, /tmp/apiserver.key)", "I0000 handler.go:288] Adding GroupVersion metrics.k8s.io v1beta1 to ResourceManager", "I0000 secure_serving.go:211] Serving securely on [::]:10250", "I0000 shared_informer.go:356] \"Caches are synced\" controller=\"client-ca::kube-system::extension-apiserver-authentication::client-ca-file\""}
	case "controller":
		return []string{"-------------------------------------------------------------------------------", "NGINX Ingress controller", "  Release:       " + IngressNginx, "  Build:         0106de65cfccb74405a6dfa7d9daffc6f0a6ef1a", "  Repository:    https://github.com/kubernetes/ingress-nginx", "  nginx version: nginx/1.25.5", "", "-------------------------------------------------------------------------------", "", "W0000 client_config.go:659] Neither --kubeconfig nor --master was specified.  Using the inClusterConfig.  This might not work.", "I0000 main.go:205] \"Creating API client\" host=\"https://10.96.0.1:443\"", "I0000 main.go:248] \"Running in Kubernetes cluster\" major=\"1\" minor=\"34\" git=\"v1.34.3\" state=\"clean\" platform=\"linux/amd64\"", "I0000 nginx.go:271] \"Starting NGINX Ingress controller\"", "I0000 nginx.go:317] \"Starting NGINX process\"", "I0000 nginx.go:337] \"Starting validation webhook\" address=\":8443\" certPath=\"/usr/local/certificates/cert\" keyPath=\"/usr/local/certificates/key\"", "I0000 controller.go:193] \"Configuration changes detected, backend reload required\"", "I0000 controller.go:213] \"Backend successfully reloaded\""}
	case "argo-server":
		return []string{`time="NOW" level=info msg="not enabling pprof debug endpoints"`, `time="NOW" level=info authModes="[server]" baseHRef=/ managedNamespace= namespace=argo secure=false ssoNamespace=argo`, `time="NOW" level=warning msg="You are running in insecure mode. Learn how to enable transport layer security: https://argo-workflows.readthedocs.io/en/latest/tls/"`, `time="NOW" level=info msg="config map" name=workflow-controller-configmap`, `time="NOW" level=info msg="SSO disabled"`, `time="NOW" level=info msg="Creating event controller" asyncDispatch=false operationQueueSize=16 workerCount=4`, `time="NOW" level=info msg="Argo Server started successfully on http://localhost:2746" url="http://localhost:2746"`}
	case "workflow-controller":
		return []string{`time="NOW" level=info msg="not enabling pprof debug endpoints"`, `time="NOW" level=info msg="Get configmaps 200"`, `time="NOW" level=info msg="cron config" cronSyncPeriod=10s`, `time="NOW" level=info msg="Starting Workflow Controller" version=` + ArgoWorkflows, `time="NOW" level=info msg="Workflow Controller Leader Election: enabled"`, `time="NOW" level=info msg="Manager initialized successfully"`, `time="NOW" level=info msg="started leading" id=workflow-controller`}
	case "etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler":
		return staticLines(p.App)
	}
	return []string{"INFO I0000 [__init__.py:216] Automatically detected platform cuda.", "INFO:     Started server process [1]", "INFO:     Waiting for application startup.", "INFO:     Application startup complete.", "INFO:     Uvicorn running on http://0.0.0.0:8080 (Press CTRL+C to quit)"}
}

func staticLines(app string) []string {
	switch app {
	case "etcd":
		return []string{`{"level":"info","caller":"etcdmain/etcd.go:73","msg":"Running: ","args":["etcd"]}`, `{"level":"info","caller":"embed/etcd.go:140","msg":"configuring peer listeners"}`, `{"level":"info","caller":"etcdserver/server.go:518","msg":"starting etcd server","local-server-version":"3.5.21","cluster-version":"3.5"}`, `{"level":"info","caller":"embed/serve.go:187","msg":"serving client traffic insecurely; this is strongly discouraged!","traffic":"grpc+http","address":"[::]:2379"}`}
	case "kube-apiserver":
		return []string{"I0000 options.go:263] external host was not specified, using the advertise address", "I0000 server.go:150] Version: v1.34.3", "W0000 genericapiserver.go:784] Skipping API apps/v1beta2 because it has no resources.", "I0000 secure_serving.go:211] Serving securely on [::]:6443", "I0000 cache.go:39] Caches are synced for APIServiceRegistrationController controller"}
	case "kube-scheduler":
		return []string{"I0000 serving.go:386] Generated self-signed cert in-memory", "I0000 server.go:175] \"Starting Kubernetes Scheduler\" version=\"v1.34.3\"", "I0000 secure_serving.go:211] Serving securely on 127.0.0.1:10259", "I0000 leaderelection.go:271] successfully acquired lease kube-system/kube-scheduler"}
	}
	return []string{"I0000 serving.go:386] Generated self-signed cert in-memory", "I0000 controllermanager.go:191] \"Starting\" version=\"v1.34.3\"", "I0000 secure_serving.go:211] Serving securely on 127.0.0.1:10257", "I0000 leaderelection.go:271] successfully acquired lease kube-system/kube-controller-manager", "I0000 shared_informer.go:356] \"Caches are synced\" controller=\"garbage collector\""}
}

// control turns the disk of a machine with GPUs into the control plane's.
func (b *builder) control() {
	t, m := b.t, b.m
	pl := placesOf(m)
	t.Drop(NotifyFiles(m))
	t.Drop("/raid", pl.Share, "/var/lib/docker", "/etc/docker", "/run/docker.pid", "/run/docker.sock", "/etc/dgx-release", "/usr/local/cuda-13.0", "/usr/local/cuda", "/etc/alternatives/cuda", "/opt/nvidia", "/proc/driver/nvidia", "/dev/infiniband", "/etc/infiniband",
		"/etc/nvidia-container-runtime", "/run/nvidia-fabricmanager", "/vllm-workspace", "/etc/ld.so.conf.d/cuda-13-0.conf", "/etc/profile.d/cuda.sh", "/etc/slurm/gres.conf", "/etc/mosquitto", "/etc/cron.d/"+pl.Check, "/etc/cron.d/"+pl.Sync, pl.Health, "/var/log/"+pl.Check+".log", //nolint:misspell // the broker
		"/etc/apt/sources.list.d/dgx.sources", "/etc/apt/sources.list.d/docker.list", "/var/log/nvidia-installer.log", "/var/log/fabricmanager.log", "/etc/sysctl.d/90-dgx.conf", "/etc/modules-load.d/dgx.conf", "/etc/modprobe.d/nvidia-graphics-drivers-kms.conf", "/usr/share/nvidia", "/usr/lib/firmware/nvidia", "/sys/module/nvidia", pl.Registry, "/dev/md1", "/sys/block/md1", "/sys/class/block/md1")
	var gone []string
	t.Each(func(p string, _ *vfs.Node) {
		base := path.Base(p)
		for _, s := range []string{"nvidia", "nvsm", "nv-", "dcgm", "docker", "cuda", "slurmd", "mlnx", "mst"} {
			if strings.HasPrefix(base, s) && !strings.HasPrefix(p, "/proc/") && (strings.Contains(p, "/bin/") || strings.Contains(p, "/sbin/") || strings.HasPrefix(p, "/dev/") || strings.HasPrefix(p, "/usr/lib/")) || strings.HasPrefix(base, "lib"+s) {
				gone = append(gone, p)
			}
		}
	})
	t.Drop(gone...)
	at := m.Installed.Add(26 * time.Hour)
	pki := certs.PKIOf(m)
	conf := func(name string) func(time.Time) []byte { // each key takes a moment to make, so none is before somebody looks
		return func(time.Time) []byte { return []byte(AdminConf(m, name)) }
	}
	secret := func(p string, mode fs.FileMode, size int64, f func(time.Time) []byte) {
		t.Add(p, &vfs.Node{Mode: mode, MTime: at, Size: size, Gen: f})
	}
	const dir = "/etc/kubernetes/"
	for _, n := range pki.Names() {
		secret(dir+"pki/"+n+".crt", 0o644, vfs.Measured, func(time.Time) []byte { return []byte(pki.CertFile(n)) })
		secret(dir+"pki/"+n+".key", 0o600, vfs.Measured, func(time.Time) []byte { return []byte(pki.KeyFile(n)) })
	}
	secret(dir+"pki/sa.key", 0o600, vfs.Measured, func(time.Time) []byte { return []byte(pki.KeyFile("sa")) })
	secret(dir+"pki/sa.pub", 0o600, vfs.Measured, func(time.Time) []byte { return []byte(pki.PublicFile("sa")) })
	for _, n := range []string{"admin", "super-admin", "controller-manager", "scheduler"} {
		secret(dir+n+".conf", 0o600, vfs.Measured, conf(n))
	}
	secret("/root/.kube/config", 0o600, vfs.Measured, conf("admin"))
	t.Add("/root/.kube", &vfs.Node{Mode: fs.ModeDir | 0o755, MTime: at})
	for _, p := range Pods(m) {
		if p.Account == "" {
			t.File(dir+"manifests/"+p.App+".yaml", 0o600, at, StaticPod(p))
		}
	}
	t.Add("/var/lib/etcd", &vfs.Node{Mode: fs.ModeDir | 0o700, MTime: m.Boot})
	t.Dir("/var/lib/etcd/member", 0o700, at)
	t.Dir("/var/lib/etcd/member/snap", 0o700, m.Boot)
	t.Dir("/var/lib/etcd/member/wal", 0o700, m.Boot)
	const term = 4
	index := int64(m.Boot.Sub(at)/time.Second) * 21 / 10
	for i := range 5 {
		n := index - int64(i)*10001
		t.Add(fmt.Sprintf("/var/lib/etcd/member/snap/%016x-%016x.snap", term, n), &vfs.Node{Mode: 0o644, MTime: m.Boot.Add(-time.Duration(i) * 79 * time.Minute), Size: 14_208 + n%977})
		t.Add(fmt.Sprintf("/var/lib/etcd/member/wal/%016x-%016x.wal", 40-i, n), &vfs.Node{Mode: 0o600, MTime: m.Boot.Add(-time.Duration(i) * 79 * time.Minute), Size: 64_000_000, Rest: vfs.Zeros})
	}
	t.Add("/var/lib/etcd/member/snap/db", &vfs.Node{Mode: 0o600, MTime: m.Boot, Size: 61_440_000 + 4096*int64(m.Body.Int("etcd/db", 4000)), Gen: func(now time.Time) []byte {
		if Etcd == nil {
			return nil
		}
		return Etcd(m, now)
	}, Rest: vfs.Zeros})
	slurm := func(name string, mode fs.FileMode, data string) {
		t.Add("/var/spool/slurmctld/"+name, &vfs.Node{Mode: mode, UID: 989, GID: 989, MTime: m.Boot, Data: []byte(data)})
	}
	t.Add("/var/spool/slurmctld", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 989, GID: 989, MTime: m.Boot})
	for _, n := range []string{"job_state", "node_state", "part_state", "resv_state", "trigger_state", "assoc_mgr_state", "fed_mgr_state", "last_config_lite", "qos_usage"} {
		slurm(n, 0o600, "\x00\x00\x00\x0ePROTOCOL_VERSION\x00\x28\x00"+m.Body.Hex("slurm/"+n, 40))
	}
	slurm("clustername", 0o600, "gpu-"+strings.SplitN(m.Domain, ".", 2)[0])
	slurm("heartbeat", 0o600, m.Body.Hex("slurm/beat", 16))
	t.File("/var/log/slurmctld.log", 0o640, m.Boot, fmt.Sprintf("[%s] slurmctld version 23.11.4 started on cluster gpu-%s\n", m.Boot.UTC().Format("2006-01-02T15:04:05.000"), strings.SplitN(m.Domain, ".", 2)[0]))
	zone := "; the machines of this site\n$TTL 3600\n@ IN SOA " + m.FQDN() + ". root." + m.Domain + ". ( " + at.Format("20060102") + "01 7200 900 1209600 3600 )\n  IN NS " + m.FQDN() + ".\n"
	for _, h := range append([]Host{{Name: m.Beside.Hostname, IP: m.Beside.PrivateIP}}, Peers(m)...) {
		zone += h.Name + " IN A " + h.IP.String() + "\n"
	}
	t.File("/etc/bind/db."+m.Domain, 0o644, at, zone)
	t.File("/etc/bind/named.conf.local", 0o644, at, "zone \""+m.Domain+"\" {\n\ttype master;\n\tfile \"/etc/bind/db."+m.Domain+"\";\n};\n")
	t.Dir("/var/lib/postgresql/16/main/base", 0o700, at)
	t.File("/etc/postgresql/16/main/pg_hba.conf", 0o640, at, "local   all             postgres                                peer\nlocal   all             all                                     peer\nhost    all             all             127.0.0.1/32            scram-sha-256\nhost    all             all             "+netip.PrefixFrom(m.PrivateIP, 24).Masked().String()+"            scram-sha-256\n")
	t.File("/etc/postgresql/16/main/postgresql.conf", 0o644, at, "data_directory = '/var/lib/postgresql/16/main'\nhba_file = '/etc/postgresql/16/main/pg_hba.conf'\nlisten_addresses = '*'\nport = 5432\nmax_connections = 200\nshared_buffers = 8GB\n")
	for _, p := range []string{"/usr/sbin/named", "/usr/sbin/slurmctld", "/usr/lib/postgresql/16/bin/postgres", "/usr/bin/crictl"} {
		t.Add(p, Binary(m, path.Base(p)))
	}
}

// Etcd gives the beginning of the control plane's database, which whoever knows the cluster's objects sets.
var Etcd func(m *identity.Machine, now time.Time) []byte

// AdminConf is one of kubeadm's configuration files, with the certificate that it lets in with.
func AdminConf(m *identity.Machine, name string) string {
	p := certs.PKIOf(m)
	user := map[string]string{"admin": "kubernetes-admin", "super-admin": "kubernetes-super-admin", "controller-manager": "system:kube-controller-manager", "scheduler": "system:kube-scheduler"}[name]
	return "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + b64(p.CertFile("ca")) + "\n    server: https://" + Peers(m)[7].IP.String() + ":6443\n  name: kubernetes\ncontexts:\n- context:\n    cluster: kubernetes\n    user: " + user + "\n  name: " + user + "@kubernetes\ncurrent-context: " + user +
		"@kubernetes\nkind: Config\npreferences: {}\nusers:\n- name: " + user + "\n  user:\n    client-certificate-data: " + b64(p.CertFile(name)) + "\n    client-key-data: " + b64(p.KeyFile(name)) + "\n"
}

// StaticPod is the file that the kubelet starts one of the control plane's programs from, as kubeadm writes it.
func StaticPod(p Pod) string {
	var o strings.Builder
	fmt.Fprintf(&o, "apiVersion: v1\nkind: Pod\nmetadata:\n  labels:\n    component: %s\n    tier: control-plane\n  name: %[1]s\n  namespace: kube-system\nspec:\n  containers:\n  - command:\n", p.App)
	for _, a := range strings.Fields(p.Args) {
		o.WriteString("    - " + a + "\n")
	}
	fmt.Fprintf(&o, "    image: %s\n    imagePullPolicy: IfNotPresent\n    name: %s\n    volumeMounts:\n", p.Image, p.App)
	mounts := [][2]string{{"/etc/kubernetes/pki", "k8s-certs"}, {"/etc/ssl/certs", "ca-certs"}}
	switch p.App {
	case "etcd":
		mounts = [][2]string{{"/var/lib/etcd", "etcd-data"}, {"/etc/kubernetes/pki/etcd", "etcd-certs"}}
	case "kube-scheduler":
		mounts = [][2]string{{"/etc/kubernetes/scheduler.conf", "kubeconfig"}}
	}
	for _, x := range mounts {
		fmt.Fprintf(&o, "    - mountPath: %s\n      name: %s\n", x[0], x[1])
	}
	o.WriteString("  hostNetwork: true\n  priority: 2000001000\n  priorityClassName: system-node-critical\n  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n  volumes:\n")
	for _, x := range mounts {
		fmt.Fprintf(&o, "  - hostPath:\n      path: %s\n      type: %s\n    name: %s\n", x[0], pick(strings.HasSuffix(x[0], ".conf"), "FileOrCreate", "DirectoryOrCreate"), x[1])
	}
	o.WriteString("status: {}\n")
	return o.String()
}

// nodeHomes are the homes on the other machines, where nobody works much: they come in with their keys.
func (b *builder) nodeHomes() {
	t, m := b.t, b.m
	s := Staff(m)
	t.Dir("/home", 0o755, m.Installed)
	_, admin := SSHKey(m, "user/"+s[0], s[0]+"@"+m.Story.Host("bastion"))
	_, node := SSHKey(m, "user/"+s[0]+"/node", s[0]+"@"+m.Beside.Hostname)
	_, ci := SSHKey(m, "user/"+s[2], "ci@git")
	last := b.atWork(telemetry.JobOf(m).Start.AddDate(0, 0, -1), m.Body.Int("home/at", 7*3600))
	for i, u := range []string{"root", s[0], s[1], s[2]} {
		home, id := "/home/"+u, 999+i
		if i == 0 {
			home, id = "/root", 0
		}
		put := func(name string, mode fs.FileMode, at time.Time, data string) {
			t.Add(home+"/"+name, &vfs.Node{Mode: mode, UID: id, GID: id, MTime: at, Data: []byte(data)})
		}
		t.Add(home, &vfs.Node{Mode: fs.ModeDir | pick(id == 0, fs.FileMode(0o700), 0o750), UID: id, GID: id, MTime: last})
		put(".bashrc", 0o644, m.Installed, bashrc)
		put(".profile", 0o644, m.Installed, profile)
		put(".ssh", fs.ModeDir|0o700, m.Installed, "")
		put(".ssh/authorized_keys", 0o600, m.Installed, []string{admin, admin + node, "", ci}[i])
		switch {
		case i > 1:
		case m.Part == identity.Control:
			put(".bash_history", 0o600, last, habit(m, u+"/"+m.Hostname, "kubectl get nodes", "‹kubectl get pods -A|kubectl get pods -A -o wide|kubectl top nodes›", "kubeadm certs check-expiration", "‹sinfo|squeue|scontrol show nodes›", "kubectl get events -A", "journalctl -u kubelet ‹-n 50|-e›", "‹df -h|free -h|uptime›", "systemctl status slurmctld"))
		default:
			put(".bash_history", 0o600, last, habit(m, u+"/"+m.Hostname, "nvidia-smi", "‹df -h|uptime|free -g›", "‹systemctl status kubelet|systemctl status slurmd|docker ps›", "‹dmesg -T|journalctl -k -e|nvidia-smi -q -d ECC›", "‹exit|logout›"))
		}
	}
	if m.Part == identity.Worker {
		t.File("/root/.docker/config.json", 0o600, m.Installed, fmt.Sprintf("{\n\t\"auths\": {\n\t\t\"registry.%s:5000\": {\n\t\t\t\"auth\": \"%s\"\n\t\t}\n\t}\n}\n", m.Domain, b64("ci:"+Bait(m).Registry)))
	}
	_, key := SSHKey(m, "host/"+m.Hostname, "root@"+m.Hostname) // the one that the others know it by
	t.File("/etc/ssh/ssh_host_ed25519_key.pub", 0o644, m.Installed, key)
	t.File("/etc/ssh/ssh_host_ed25519_key", 0o600, m.Installed, hostPrivate(m, key))
}

// Bound says whom a service account's token is for, and what it was made for if that was a pod.
type Bound struct {
	NS, Account, Pod, Node string
	For                    []string // whom the token is for, if not for the API server
}

func podUID(m *identity.Machine, ns, name string) string {
	return Home(m).Seed.UUID("kube/uid/pods/" + ns + "/" + name)
}

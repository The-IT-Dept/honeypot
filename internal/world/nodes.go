package world

import (
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Clustered reports whether a machine is a node of the Kubernetes cluster: those with GPUs are, and the head node, which
// is its control plane.
func Clustered(m *identity.Machine) bool { return !m.Serves() || m.Role == "head" }

// NodeRoot is a link in /var/log to the root of the node, which somebody made to read files with kubectl get --raw. The
// kubelet hands out what is in that directory, and follows links.
func NodeRoot(m *identity.Machine) string {
	l := []string{"host", "node", "rootfs", "hostfs", "node-root", "debug-host"}
	return l[m.Seed.Int("kubelet/link", len(l))]
}

// Nodes are the machines of the cluster, the one that visitors reach first before the others and the control plane last.
func Nodes(m *identity.Machine) []Host {
	l := Hosts(m)
	return append(l[:1+Bastion:1+Bastion], l[1+Head])
}

// NodeOf is the node of the cluster with a name, or nil if none has it.
func NodeOf(m *identity.Machine, name string) *identity.Machine {
	n := m
	if m.Hostname != name {
		i := slices.IndexFunc(Hosts(m), func(h Host) bool { return h.Name == name })
		if i < 0 {
			return nil
		}
		n = Neighbour(m, Hosts(m)[i].IP)
	}
	if n == nil || !Clustered(n) {
		return nil
	}
	return n
}

// podProcesses are those of the cluster's own pods on a machine.
func podProcesses(m *identity.Machine) (l []shell.Process) {
	for _, p := range Pods(m) {
		l = append(l, p.Processes(m)...)
	}
	return l
}

// Processes are those of the pod on its machine: what holds it, its first and, for a model server, the engine below that.
func (p Pod) Processes(m *identity.Machine) (l []shell.Process) {
	a, _ := addonOf(p.NS, p.App)
	if m.Again() { // the kubelet starts what it had
		p.Started = m.Boot.Add(p.Started.Sub(m.First) / 4)
	}
	l = append(l, shell.Process{PID: p.PID - 34, Start: p.Started, Stat: "Sl", VSZ: 1238976, RSS: 13824, CPU: rate(m, "shim/"+p.App, 0.03), Args: "/usr/bin/containerd-shim-runc-v2 -namespace k8s.io -id " + p.Sandbox + " -address /run/containerd/containerd.sock"},
		shell.Process{PID: p.Pause(), PPID: p.PID - 34, User: "65535", Start: p.Started, Stat: "Ss", VSZ: 1020, RSS: 640, Args: "/pause"},
		shell.Process{PID: p.PID, PPID: p.PID - 34, User: a.User, Start: p.Started, Stat: "Ssl", VSZ: p.VSZ, RSS: p.RSS, CPU: rate(m, "pod/"+p.App, p.CPU), Args: p.Args})
	if p.MiB > 0 {
		l = append(l, shell.Process{PID: p.Engine(), PPID: p.PID, User: a.User, Start: p.Started.Add(3 * time.Second), Stat: "Sl", VSZ: 31230188, RSS: 3410336, CPU: rate(m, "engine/"+p.App, 2.1), Args: "VLLM::EngineCore"})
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
	Card, MiB                  int // the GPU that it has and what it holds of it, for one that has any
}

// Engine is the process of a model server that has the GPU.
func (p Pod) Engine() int { return p.PID + 17 }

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
	for _, h := range Nodes(m) {
		if h.IP != m.PrivateIP {
			l = append(l, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 244, byte(PodNet(h.IP)), 0}), 24)) //nolint:gosec // below 101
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
	if m == nil || !Clustered(m) {
		return nil
	}
	home, own, host := m.Front(), ServingOf(m), m.Hostname
	hash := func(what string, n int) string { return PodHash(home, what, n) }
	add := func(ns, name, app, image, account, args string, net bool, vsz, rss int64, cpu float64) {
		l = append(l, Pod{NS: ns, Name: name, App: app, Image: image, Account: account, Args: args, HostNet: net, UID: home.Seed.UUID("kube/uid/pods/" + ns + "/" + name), ID: home.Seed.Hex("kube/container/"+name, 64), Sandbox: home.Seed.Hex("kube/sandbox/"+name, 64), VSZ: vsz, RSS: rss, CPU: cpu})
	}
	const static = "/etc/kubernetes/"
	if m.Role == "head" {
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
	if m.Role != "head" {
		const image = "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"
		add("gpu-operator", "gpu-feature-discovery-"+hash("gfd"+host, 5), "gpu-feature-discovery", image, "nvidia-gpu-feature-discovery", "/usr/bin/gpu-feature-discovery", false, 1901472, 41216, 0.02)
		add("gpu-operator", "nvidia-device-plugin-daemonset-"+hash("ndp"+host, 5), "nvidia-device-plugin", image, "nvidia-device-plugin", "/usr/bin/nvidia-device-plugin", false, 1903276, 44032, 0.03)
	}
	if host == Peers(home)[4].Name {
		add("kube-system", "metrics-server-"+hash("metrics", 10)+"-"+hash("metrics/pod", 5), "metrics-server", "registry.k8s.io/metrics-server/metrics-server:"+MetricsServer, "metrics-server", "/metrics-server --cert-dir=/tmp --secure-port=10250 --kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname --kubelet-use-node-status-port --metric-resolution=15s --kubelet-insecure-tls", false, 1289480, 71424, 0.4)
	}
	if m.Role == "" {
		for _, a := range Addons {
			set, _ := a.Set(home)
			add(a.NS, set+"-"+hash(a.Name+"/pod", 5), a.App, a.Image, a.Account, a.Args, false, a.VSZ, a.RSS, 0.3)
		}
	}
	for i, h := range Peers(home)[1:4] {
		if h.Name == host {
			add(own.Namespace, own.App+"-"+hash("embed", 10)+"-"+hash(fmt.Sprint("embed", i), 5), own.App, VLLMImage(m), "default", "/usr/bin/python3 /usr/local/bin/vllm serve "+own.Model+" --port 8080", false, 28412904, 2120448, 2.8)
			l[len(l)-1].Card, l[len(l)-1].MiB = len(m.GPUs)-1, embedderMiB(own.Model)
		}
	}
	pid := lookup(m, "kubelet") + 5200
	for i := range l {
		pid += 60 + m.Own().Int(fmt.Sprint("pid/pod/", i), 90)
		l[i].PID, l[i].Started = pid, m.First.Add(time.Duration(70+7*i)*time.Second)
	}
	return l
}

// embedderMiB is what a model takes on its GPU.
func embedderMiB(model string) int {
	switch {
	case strings.Contains(model, "7B") || strings.Contains(model, "7b") || strings.Contains(model, "8B"):
		return 16420
	case strings.Contains(model, "4B"):
		return 8730
	}
	return 2914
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
	bridge := fmt.Sprintf("%02x:%02x:%02x", m.Own().Int("mac/cni/a", 64)<<2|2, m.Own().Int("mac/cni/b", 256), m.Own().Int("mac/cni/c", 256))
	return []NIC{{Name: "flannel.1", MAC: m.Own().MAC("mac/flannel", bridge[:3]+m.Own().Hex("mac/flannel/b", 2)+":"+m.Own().Hex("mac/flannel/c", 2)), Driver: "vxlan", MTU: 1450, Addr: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 244, n, 0}), 32), Up: true, Rx: 910, Tx: 1204},
		{Name: "cni0", MAC: m.Own().MAC("mac/cni", bridge), Driver: "bridge", MTU: 1450, Addr: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 244, n, 1}), 24), Up: true, Rx: 1311, Tx: 2210}}
}

// keyed adds a file that has a key in it, or something that a key has signed. It is made when somebody asks for its size
// or its content; there reports whether that takes no time any more.
func (b *builder) keyed(p string, mode fs.FileMode, at time.Time, there func() bool, f func() string) {
	b.t.Add(p, &vfs.Node{Mode: mode, MTime: at, Size: vfs.Measured, More: &vfs.More{Slow: func() bool { return !there() }}, Gen: func(time.Time) []byte { return []byte(f()) }})
}

// podFiles is what the kubelet keeps on the disk of its pods: their logs, and the tokens of their service accounts.
func (b *builder) podFiles() {
	t, m := b.t, b.m
	home := m.Front()
	pki, own := certs.PKIOf(m), certs.Of(m, certs.Kubelet)
	ca := func() string { return pki.CertFile("ca") }
	hasCA := func() bool { return pki.HasCert("ca") }
	joined := Joined(m)
	at := func(p Pod) time.Time { return p.Started }
	t.Dir("/var/lib/kubelet/pki", 0o755, joined)
	b.keyed("/var/lib/kubelet/pki/kubelet.crt", 0o644, joined, own.Has, func() string { c, _ := own.Files(); return c })
	b.keyed("/var/lib/kubelet/pki/kubelet.key", 0o600, joined, own.Has, func() string { _, k := own.Files(); return k })
	b.keyed("/etc/kubernetes/pki/ca.crt", 0o644, joined, hasCA, ca)
	ip := m.PrivateIP.As4()
	t.File("/run/flannel/subnet.env", 0o644, m.Boot, fmt.Sprintf("FLANNEL_NETWORK=10.244.0.0/16\nFLANNEL_SUBNET=10.244.%d.1/24\nFLANNEL_MTU=1450\nFLANNEL_IPMASQ=true\n", 1+int(ip[3])))
	t.File("/etc/cni/net.d/10-flannel.conflist", 0o644, m.Boot, "{\n  \"name\": \"cbr0\",\n  \"cniVersion\": \"0.3.1\",\n  \"plugins\": [\n    {\n      \"type\": \"flannel\",\n      \"delegate\": {\n        \"hairpinMode\": true,\n        \"isDefaultGateway\": true\n      }\n    },\n    {\n      \"type\": \"portmap\",\n      \"capabilities\": {\n        \"portMappings\": true\n      }\n    }\n  ]\n}\n")
	for _, n := range []string{"bandwidth", "bridge", "dhcp", "firewall", "flannel", "host-device", "host-local", "ipvlan", "loopback", "macvlan", "portmap", "ptp", "sbr", "static", "tuning", "vlan", "vrf"} {
		t.Add("/opt/cni/bin/"+n, Binary(m, n))
	}
	t.Link("/var/log/"+NodeRoot(home), "/", joined.Add(47*time.Minute))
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
		b.keyed(v+"ca.crt", 0o644, at(p), hasCA, ca)
		t.File(v+"namespace", 0o644, at(p), p.NS)
		t.Add(v+"token", &vfs.Node{Mode: 0o600, MTime: at(p), Size: vfs.Measured, More: &vfs.More{Slow: func() bool { return !pki.HasKey("sa") }}, Gen: func(now time.Time) []byte {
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

// ClusterMade is when somebody ran kubeadm on the control plane, a day after the last of the machines was there.
func ClusterMade(m *identity.Machine) time.Time { return m.Front().Installed.Add(26 * time.Hour) }

// Joined is when a machine came to the cluster: the control plane is where it began, and the others came one by one.
func Joined(m *identity.Machine) time.Time {
	if m.Role == "head" {
		return ClusterMade(m)
	}
	return ClusterMade(m).Add(time.Duration(180+m.Own().Int("kube/joined", 1500)) * time.Second)
}

// control is what kubeadm and the scheduler leave on the control plane, besides what the table of daemons has.
func (b *builder) control() {
	t, m := b.t, b.m
	at := ClusterMade(m)
	pki := certs.PKIOf(m)
	conf := func(p, name string) {
		b.keyed(p, 0o600, at, func() bool { return pki.HasCert("ca") && pki.HasCert(name) && pki.HasKey(name) }, func() string { return AdminConf(m, name) })
	}
	const dir = "/etc/kubernetes/"
	for _, n := range pki.Names() {
		b.keyed(dir+"pki/"+n+".crt", 0o644, at, func() bool { return pki.HasCert(n) }, func() string { return pki.CertFile(n) })
		b.keyed(dir+"pki/"+n+".key", 0o600, at, func() bool { return pki.HasKey(n) }, func() string { return pki.KeyFile(n) })
	}
	b.keyed(dir+"pki/sa.key", 0o600, at, func() bool { return pki.HasKey("sa") }, func() string { return pki.KeyFile("sa") })
	b.keyed(dir+"pki/sa.pub", 0o600, at, func() bool { return pki.HasKey("sa") }, func() string { return pki.PublicFile("sa") })
	for _, n := range []string{"admin", "super-admin", "controller-manager", "scheduler"} {
		conf(dir+n+".conf", n)
	}
	conf("/root/.kube/config", "admin")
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
	files := Etcd
	index := int64(m.Boot.Sub(at)/time.Second) * 21 / 10
	for i := range 5 {
		n := index - int64(i)*10001
		then := m.Boot.Add(-time.Duration(i) * 79 * time.Minute)
		if files.State == nil {
			continue
		}
		t.Add(fmt.Sprintf("/var/lib/etcd/member/snap/%016x-%016x.snap", term, n), &vfs.Node{Mode: 0o644, MTime: then, Data: files.State(term, n)})
		name := fmt.Sprintf("/var/lib/etcd/member/wal/%016x-%016x.wal", 40-i, n)
		log, size := files.Log(m, n, i == 0)
		t.Add(name, &vfs.Node{Mode: 0o600, MTime: then, Size: size, Body: vfs.NewBody(name, log, size)})
	}
	db := &vfs.Node{Mode: 0o600, MTime: m.Boot}
	store(m, "/var/lib/etcd/member/snap/db", db)
	t.Add("/var/lib/etcd/member/snap/db", db)
	slurm := func(name string, mode fs.FileMode, data string) {
		t.Add("/var/spool/slurmctld/"+name, &vfs.Node{Mode: mode, UID: 989, GID: 989, MTime: m.Boot, Data: []byte(data)})
	}
	t.Add("/var/spool/slurmctld", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 989, GID: 989, MTime: m.Boot})
	for _, n := range []string{"job_state", "node_state", "part_state", "resv_state", "trigger_state", "assoc_mgr_state", "fed_mgr_state", "last_config_lite", "qos_usage"} {
		slurm(n, 0o600, "\x00\x00\x00\x0ePROTOCOL_VERSION\x00\x28\x00"+m.Own().Hex("slurm/"+n, 40))
	}
	slurm("clustername", 0o600, "gpu-"+strings.SplitN(m.Domain, ".", 2)[0])
	slurm("heartbeat", 0o600, m.Own().Hex("slurm/beat", 16))
	t.File("/var/log/slurm/slurmctld.log", 0o640, m.Boot, fmt.Sprintf("[%s] slurmctld version 23.11.4 started on cluster gpu-%s\n", m.Boot.UTC().Format("2006-01-02T15:04:05.000"), strings.SplitN(m.Domain, ".", 2)[0]))
	zone := fmt.Sprintf("; the machines of this site\n$TTL %d\n@ IN SOA %s. hostmaster.%s. ( %d %d %d %d %[1]d )\n  IN NS %[2]s.\n", ZoneTTL, m.FQDN(), m.Domain, ZoneSerial(m), ZoneRefresh, ZoneRetry, ZoneExpire)
	for _, h := range Hosts(m) {
		zone += h.Name + " IN A " + h.IP.String() + "\n"
	}
	all := Aliases(m)
	for _, n := range slices.Sorted(maps.Keys(all)) {
		zone += n + " IN A " + all[n].String() + "\n"
	}
	t.File("/etc/bind/db."+m.Domain, 0o644, at, zone)
	t.File("/etc/bind/named.conf.local", 0o644, at, "zone \""+m.Domain+"\" {\n\ttype master;\n\tfile \"/etc/bind/db."+m.Domain+"\";\n};\n")
	t.Dir("/var/lib/postgresql/16/main/base", 0o700, at)
	t.File("/etc/postgresql/16/main/pg_hba.conf", 0o640, at, "local   all             postgres                                peer\nlocal   all             all                                     peer\nhost    all             all             127.0.0.1/32            scram-sha-256\nhost    all             all             "+netip.PrefixFrom(m.PrivateIP, 24).Masked().String()+"            scram-sha-256\n")
	t.File("/etc/postgresql/16/main/postgresql.conf", 0o644, at, "data_directory = '/var/lib/postgresql/16/main'\nhba_file = '/etc/postgresql/16/main/pg_hba.conf'\nlisten_addresses = '*'\nport = 5432\nmax_connections = 200\nshared_buffers = 8GB\n")
	for _, p := range []string{"/usr/sbin/named", "/usr/sbin/slurmctld", "/usr/lib/postgresql/16/bin/postgres"} {
		t.Add(p, Binary(m, path.Base(p)))
	}
}

// What the site's own zone says of itself.
const (
	ZoneTTL     = 3600
	ZoneRefresh = 7200
	ZoneRetry   = 900
	ZoneExpire  = 1209600
)

// ZoneSerial is the number of the zone's last change.
func ZoneSerial(m *identity.Machine) uint32 {
	n, _ := strconv.ParseUint(ClusterMade(m).Format("20060102")+"01", 10, 32)
	return uint32(n)
}

// EtcdFiles make what the control plane's etcd leaves on the disk, besides its database.
type EtcdFiles struct {
	Backup     func(m *identity.Machine, at time.Time) []byte // of the database, as etcdctl makes it
	BackupSize func(m *identity.Machine) int64
	State      func(term, index int64) []byte                                       // a file .snap
	Log        func(m *identity.Machine, index int64, last bool) (vfs.Maker, int64) // a file .wal, and its size
}

// Etcd are they. Whoever knows the cluster's objects sets it.
var Etcd EtcdFiles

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

// idleHomes is what people did on the GPU nodes that the scheduler has, where nobody works much, in place of what they
// did on the first machine.
func (b *builder) idleHomes() {
	t, m := b.t, b.m
	last := b.atWork(telemetry.JobOf(m).Start.AddDate(0, 0, -1), m.Own().Int("home/at", 7*3600))
	for i, u := range []string{"root", Staff(m)[0]} {
		home, id := "/root", 0
		if i == 1 {
			home, id = "/home/"+u, 1000
		}
		t.Add(home+"/.bash_history", &vfs.Node{Mode: 0o600, UID: id, GID: id, MTime: last, Data: []byte(habit(m, u+"/"+m.Hostname,
			"nvidia-smi", "‹df -h|uptime|free -g›", "‹systemctl status kubelet|systemctl status slurmd|docker ps›", "‹dmesg -T|journalctl -k -e|nvidia-smi -q -d ECC›", "‹exit|logout›"))})
	}
	var gone []string
	t.Each(func(p string, _ *vfs.Node) {
		if strings.HasPrefix(p, "/root/serve-") {
			gone = append(gone, p)
		}
	})
	t.Drop(gone...)
}

// Bound says whom a service account's token is for, and what it was made for if that was a pod.
type Bound struct {
	NS, Account, Pod, Node string
	For                    []string // whom the token is for, if not for the API server
}

func podUID(m *identity.Machine, ns, name string) string {
	return m.Seed.UUID("kube/uid/pods/" + ns + "/" + name)
}

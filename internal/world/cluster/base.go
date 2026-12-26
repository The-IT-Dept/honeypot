package cluster

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// defaults are the objects that kube-apiserver v1.34.3 makes by itself, and the roles that kubeadm adds, a line for each
// with its kind before it. MADE is when.
//
//go:embed defaults.txt
var defaults string

// given has the lines of defaults by kind.
var given = sync.OnceValue(func() map[string][]string {
	l := map[string][]string{}
	for s := range strings.Lines(defaults) {
		kind, body, _ := strings.Cut(s, " ")
		l[kind] = append(l[kind], body)
	}
	const none = `"rules":null`
	roles := l["clusterroles"]
	find := func(name string) int {
		return slices.IndexFunc(roles, func(s string) bool { return strings.Contains(s, `{"metadata":{"name":"`+name+`"`) })
	}
	below := ""
	for _, name := range []string{"view", "edit", "admin"} { // the control plane adds these up from others
		if to, from := find(name), find("system:aggregate-to-"+name); to >= 0 && from >= 0 {
			o, _ := web.Parse([]byte(roles[from]))
			below = strings.TrimSuffix(web.Compact.JSON(web.At(o, "rules")), "]") + pick(below == "", "]", ","+strings.TrimPrefix(below, "["))
			roles[to] = strings.Replace(roles[to], none, `"rules":`+below, 1)
		}
	}
	return l
})

// born is when the cluster was made.
func born(m *identity.Machine) time.Time { return world.ClusterMade(m) }

// Nodes lists the GPU nodes, then the control plane.
func Nodes(m *identity.Machine) []world.Host {
	l := world.Nodes(m)
	slices.SortFunc(l[:len(l)-1], func(a, b world.Host) int { return strings.Compare(a.Name, b.Name) })
	return l
}

// settled is how long after the cluster itself something was made that came with it, or with a namespace: kubeadm needs
// some seconds for its own, and what people add comes when they add it.
func settled(m *identity.Machine, res, ns, name string) time.Duration {
	own, space := world.ServingOf(m), ns
	if res == "namespaces" {
		space = name
	}
	at, in := time.Duration(0), 9 // seconds
	switch {
	case space == own.Namespace && res == "secrets":
		at, in = time.Hour-10*time.Minute, 500
	case space == own.Namespace:
		at, in = time.Hour, 2
		if res == "namespaces" || name == "default" || name == "kube-root-ca.crt" {
			at -= 11 * time.Minute
		}
	case space == "gpu-operator":
		at, in = 20*time.Minute, 3
	case space == "kube-flannel" || name == "flannel":
		at, in = 95*time.Second, 2
	case space == "ingress-nginx" || space == "argo":
		at, in = 30*time.Hour-2*time.Second, 1
	case space == "metrics-server" || name == "metrics-server" || strings.HasPrefix(name, "metrics-server-") || strings.HasSuffix(name, "."+Measured):
		at, in = 26*time.Minute, 2
	case space != "" && space != "default" && !strings.HasPrefix(space, "kube-"): // what somebody asked for one day
		at, in = time.Duration(31+m.Seed.Int("kube/asked/"+space, 700))*time.Hour+time.Duration(m.Seed.Int("kube/asked/at/"+space, 3000))*time.Second, 1
	case res == "namespaces":
		in = 1
	}
	return at + time.Duration(m.Seed.Int("kube/settled/"+res+"/"+ns+"/"+name, in+1))*time.Second
}

// Base lists the objects of a kind that every visitor finds. Names and ages are those kubectl shows on the machine.
func Base(m *identity.Machine, now time.Time, x Resource) (l []Obj) {
	made := born(m)
	hash := func(s string, n int) string {
		return world.PodHash(m, s, n)
	}
	add := func(ns, name string, at time.Time, in web.O) {
		if at.Equal(made) && x.Name != "nodes" { // a node is there since it joined, and the first began it
			at = made.Add(settled(m, x.Name, ns, name))
		}
		l = append(l, Obj{x.Name, ns, name, Fill(m, x, ns, name, in, at)})
	}
	nodes := Nodes(m)
	head := nodes[6]
	for _, s := range given()[x.Name] {
		v, _ := web.Parse([]byte(strings.ReplaceAll(s, "MADE", made.UTC().Format(time.RFC3339))))
		o, _ := v.(web.O)
		add(web.Str(o, "metadata", "namespace"), web.Str(o, "metadata", "name"), made, o)
		if st := o.Get("status"); st != nil {
			k := &l[len(l)-1]
			k.Obj = append(k.Obj, "status", st)
		}
	}
	bait, own := world.Bait(m), world.ServingOf(m)
	switch x.Name {
	case "nodes":
		for i, h := range nodes {
			n := world.Neighbour(m, h.IP) // what it says of itself
			gpu := "8"
			labels := web.O{"kubernetes.io/arch", "amd64", "kubernetes.io/hostname", h.Name, "kubernetes.io/os", "linux", "node-role.kubernetes.io/worker", "", "nvidia.com/gpu.count", "8", "nvidia.com/gpu.present", "true", "nvidia.com/gpu.product", strings.ReplaceAll(m.GPUName, " ", "-"), "nvidia.com/gpu.memory", fmt.Sprint(m.GPUMemMiB)}
			if i == 6 {
				gpu, labels = "0", web.O{"kubernetes.io/arch", "amd64", "kubernetes.io/hostname", h.Name, "kubernetes.io/os", "linux", "node-role.kubernetes.io/control-plane", ""}
			}
			mem := telemetry.MemoryAt(n, now).Total
			size := web.O{"cpu", fmt.Sprint(n.CPUs), "ephemeral-storage", "1844284980Ki", "hugepages-1Gi", "0", "hugepages-2Mi", "0", "memory", fmt.Sprintf("%dKi", mem), "nvidia.com/gpu", gpu, "pods", "110"}
			free := slices.Clone(size).Set("memory", fmt.Sprintf("%dKi", mem-100<<10)).Set("ephemeral-storage", "1699693036000")
			conds := web.A{}
			for _, c := range [][4]string{{"MemoryPressure", "False", "KubeletHasSufficientMemory", "kubelet has sufficient memory available"}, {"DiskPressure", "False", "KubeletHasNoDiskPressure", "kubelet has no disk pressure"}, {"PIDPressure", "False", "KubeletHasSufficientPID", "kubelet has sufficient PID available"}, {"Ready", "True", "KubeletReady", "kubelet is posting ready status"}} {
				conds = append(conds, web.O{"type", c[0], "status", c[1], "lastHeartbeatTime", now.Add(-97 * time.Second).Format(time.RFC3339), "lastTransitionTime", n.Boot.UTC().Format(time.RFC3339), "reason", c[2], "message", c[3]})
			}
			cidr := fmt.Sprintf("10.244.%d.0/24", world.PodNet(h.IP))
			spec := web.O{"podCIDR", cidr, "podCIDRs", web.A{cidr}}
			if i == 6 {
				spec = append(spec, "taints", web.A{web.O{"key", "node-role.kubernetes.io/control-plane", "effect", "NoSchedule"}})
			}
			add("", h.Name, world.Joined(n), web.O{"metadata", web.O{"labels", labels}, "spec", spec})
			k := &l[len(l)-1]
			k.Obj = k.Obj.Set("status", web.O{"capacity", size, "allocatable", free, "conditions", conds, "addresses", web.A{web.O{"type", "InternalIP", "address", h.IP.String()}, web.O{"type", "Hostname", "address", h.Name}}, "daemonEndpoints", web.O{"kubeletEndpoint", web.O{"Port", 10250}},
				"nodeInfo", web.O{"machineID", n.MachineID, "systemUUID", world.SystemUUID(n), "bootID", world.Sysctls(n)["kernel.random.boot_id"], "kernelVersion", m.Versions.Kernel, "osImage", "Ubuntu " + m.Versions.Ubuntu + " LTS", "containerRuntimeVersion", "containerd://2.2.5", "kubeletVersion", Version, "kubeProxyVersion", "", "operatingSystem", "linux", "architecture", "amd64"}})
		}
	case "namespaces":
		for _, n := range spaces(m) {
			add("", n, made, web.O{})
		}
	case "pods":
		more := map[string]web.O{
			"etcd": {"resources", web.O{"requests", web.O{"cpu", "100m", "memory", "100Mi"}}}, "kube-apiserver": {"resources", web.O{"requests", web.O{"cpu", "250m"}}}, "kube-controller-manager": {"resources", web.O{"requests", web.O{"cpu", "200m"}}},
			"kube-scheduler": {"resources", web.O{"requests", web.O{"cpu", "100m"}}}, "coredns": {"args", web.A{"-conf", "/etc/coredns/Corefile"}, "resources", web.O{"limits", web.O{"memory", "170Mi"}, "requests", web.O{"cpu", "100m", "memory", "70Mi"}}},
			"kube-flannel": {"securityContext", web.O{"privileged", false, "capabilities", web.O{"add", web.A{"NET_ADMIN", "NET_RAW"}}}, "resources", web.O{"requests", web.O{"cpu", "100m", "memory", "50Mi"}}}, "kube-proxy": {"securityContext", web.O{"privileged", true}}, "nvidia-device-plugin": {"securityContext", web.O{"privileged", true}},
			own.App: {"env", web.A{web.O{"name", "HF_TOKEN", "valueFrom", secretKey(own.HubSecret, "token")}, web.O{"name", "AWS_ACCESS_KEY_ID", "valueFrom", secretKey(own.StoreSecret, "access-key")}, web.O{"name", "AWS_SECRET_ACCESS_KEY", "valueFrom", secretKey(own.StoreSecret, "secret-key")}}, "resources", web.O{"limits", web.O{"nvidia.com/gpu", "1"}, "requests", web.O{"nvidia.com/gpu", "1"}}},
		}
		for _, h := range nodes {
			for _, p := range world.Pods(world.NodeOf(m, h.Name)) {
				at := p.Started.Truncate(time.Second)
				c := web.O{"name", p.App, "image", p.Image}
				if p.App != "coredns" {
					var args web.A
					for _, a := range strings.Fields(p.Args) {
						args = append(args, a)
					}
					if p.App == own.App { // the image starts vllm by itself
						c = append(c, "args", args[2:])
					} else {
						c = append(c, "command", args)
					}
				}
				addon, added := world.AddonOf(p.NS, p.Name)
				if added {
					c = append(c, addonPorts(addon)...)
				}
				spec := web.O{"containers", web.A{append(c, more[p.App]...)}, "restartPolicy", "Always", "nodeName", h.Name}
				if p.Account != "" {
					spec = append(spec, "serviceAccountName", p.Account)
				}
				if p.HostNet {
					spec = append(spec, "hostNetwork", true)
				}
				if p.App != own.App && !added {
					spec = append(spec, "priorityClassName", pick(p.App == "coredns" || p.App == "metrics-server", "system-cluster-critical", "system-node-critical"), "priority", pick(p.App == "coredns" || p.App == "metrics-server", 2000000000, 2000001000))
				}
				meta := web.O{"labels", labelsOf(p.NS, p.Name, p.App)}
				if kind, owner := ownerOf(p.NS, p.Name); kind != "" {
					api, plural := pick(kind == "Node", "v1", "apps/v1"), pick(kind == "Node", "nodes", strings.ToLower(kind)+"s")
					meta = append(meta, "ownerReferences", web.A{web.O{"apiVersion", api, "kind", kind, "name", owner, "uid", m.Seed.UUID("kube/uid/" + plural + "/" + pick(kind == "Node", "", p.NS) + "/" + owner), "controller", true, "blockOwnerDeletion", true}})
				}
				o := Fill(m, x, p.NS, p.Name, web.O{"metadata", meta, "spec", spec}, at)
				l = append(l, Obj{"pods", p.NS, p.Name, o.Set("status", podStatus(m, p.Name, h, at, o))})
			}
		}
	case "services":
		port := func(name, protocol string, n, to int) web.O {
			return web.O{"name", name, "protocol", protocol, "port", n, "targetPort", to}
		}
		add("default", "kubernetes", made, web.O{"metadata", web.O{"labels", web.O{"component", "apiserver", "provider", "kubernetes"}}, "spec", web.O{"clusterIP", "10.96.0.1", "ports", web.A{port("https", "TCP", 443, 6443)}}})
		add(own.Namespace, own.App, made, web.O{"spec", web.O{"selector", web.O{"app", own.App}, "ports", web.A{web.O{"protocol", "TCP", "port", 8080, "targetPort", 8080}}}})
		add("kube-system", "kube-dns", made, web.O{"metadata", web.O{"labels", web.O{"k8s-app", "kube-dns", "kubernetes.io/cluster-service", "true", "kubernetes.io/name", "CoreDNS"}}, "spec", web.O{"clusterIP", "10.96.0.10", "selector", web.O{"k8s-app", "kube-dns"}, "ports", web.A{port("dns", "UDP", 53, 53), port("dns-tcp", "TCP", 53, 53), port("metrics", "TCP", 9153, 9153)}}})
		add("kube-system", "metrics-server", made, web.O{"metadata", web.O{"labels", web.O{"k8s-app", "metrics-server"}}, "spec", web.O{"selector", web.O{"k8s-app", "metrics-server"}, "ports", web.A{web.O{"appProtocol", "https", "name", "https", "port", 443, "protocol", "TCP", "targetPort", "https"}}}})
		for _, s := range addonServices {
			var ports web.A
			for _, x := range s.ports {
				ports = append(ports, web.O{"name", x.name, "protocol", "TCP", "port", x.port, "targetPort", x.to})
			}
			add(s.ns, s.name, made.Add(30*time.Hour), web.O{"metadata", web.O{"labels", labelsOf(s.ns, "", s.of)}, "spec", web.O{"selector", labelsOf(s.ns, "", s.of), "ports", ports}})
		}
	case "customresourcedefinitions":
		for _, k := range Resources() {
			if k.Group == Argo {
				add("", k.Full(k.Name), made.Add(30*time.Hour), web.O{"spec", web.O{"group", k.Group, "names", web.O{"kind", k.Kind, "listKind", k.Kind + "List", "plural", k.Name, "shortNames", k.Short, "singular", k.One}, "scope", pick(k.NS, "Namespaced", "Cluster"),
					"versions", web.A{web.O{"name", k.Version, "schema", web.O{"openAPIV3Schema", web.O{"type", "object", "x-kubernetes-preserve-unknown-fields", true}}, "served", true, "storage", true}}, "conversion", web.O{"strategy", "None"}}})
			}
		}
	case "ingressclasses":
		add("", "nginx", made.Add(30*time.Hour), web.O{"metadata", web.O{"labels", labelsOf("ingress-nginx", "", "ingress-nginx-controller")}, "spec", web.O{"controller", "k8s.io/ingress-nginx"}})
	case "validatingwebhookconfigurations":
		ca := base64.StdEncoding.EncodeToString([]byte(certs.Of(m, certs.Webhook).Authority()))
		add("", "ingress-nginx-admission", made.Add(30*time.Hour), web.O{"metadata", web.O{"labels", labelsOf("ingress-nginx", "", "ingress-nginx-controller")}, "webhooks", web.A{web.O{"name", "validate.nginx.ingress.kubernetes.io", "clientConfig", web.O{"service", web.O{"namespace", "ingress-nginx", "name", "ingress-nginx-controller-admission", "path", "/networking/v1/ingresses", "port", 443}, "caBundle", ca},
			"rules", web.A{web.O{"operations", web.A{"CREATE", "UPDATE"}, "apiGroups", web.A{"networking.k8s.io"}, "apiVersions", web.A{"v1"}, "resources", web.A{"ingresses"}, "scope", "*"}}, "failurePolicy", "Fail", "matchPolicy", "Equivalent", "namespaceSelector", web.O{}, "objectSelector", web.O{}, "sideEffects", "None", "timeoutSeconds", 10, "admissionReviewVersions", web.A{"v1"}}}})
	case "apiservices":
		add("", "v1beta1."+Measured, made, web.O{"metadata", web.O{"labels", web.O{"k8s-app", "metrics-server"}}, "spec", web.O{"service", web.O{"namespace", "kube-system", "name", "metrics-server", "port", 443}, "group", Measured, "version", "v1beta1", "insecureSkipTLSVerify", true, "groupPriorityMinimum", 100, "versionPriority", 100}})
		k := &l[len(l)-1]
		k.Obj = k.Obj.Set("status", web.O{"conditions", web.A{web.O{"type", "Available", "status", "True", "lastTransitionTime", made.Add(40 * time.Second).UTC().Format(time.RFC3339), "reason", "Passed", "message", "all checks passed"}}})
	case "secrets":
		id, secret, _ := strings.Cut(bait.KubeToken, ".")
		for _, s := range [][]string{{own.Namespace, own.HubSecret, "Opaque", "token", bait.HF}, {own.Namespace, own.StoreSecret, "Opaque", "access-key", bait.S3ID, "secret-key", bait.S3Secret}, {own.Namespace, own.Registry, "kubernetes.io/dockerconfigjson", ".dockerconfigjson", web.Compact.JSON(web.O{"auths", web.O{"registry." + m.Domain + ":5000", web.O{"username", world.Puller, "password", bait.Registry, "auth", base64.StdEncoding.EncodeToString([]byte(world.Puller + ":" + bait.Registry))}}})},
			{"kube-system", "bootstrap-token-" + id, "bootstrap.kubernetes.io/token", "auth-extra-groups", "system:bootstrappers:kubeadm:default-node-token", "description", "The default bootstrap token generated by 'kubeadm init'.", "token-id", id, "token-secret", secret, "usage-bootstrap-authentication", "true", "usage-bootstrap-signing", "true"}} {
			data := web.O{}
			for i := 3; i < len(s); i += 2 {
				data = append(data, s[i], base64.StdEncoding.EncodeToString([]byte(s[i+1])))
			}
			add(s[0], s[1], made, web.O{"data", data, "type", s[2]})
		}
		for _, x := range ownReleases(m) {
			name, o := x.secret(m)
			add(x.Namespace, name, x.At, o)
		}
		ns, admin := world.AdminAccount(m)
		add(ns, admin+"-token", made.Add(26*time.Hour), web.O{"metadata", web.O{"annotations", web.O{"kubernetes.io/service-account.name", admin, "kubernetes.io/service-account.uid", world.AccountUID(m, ns, admin)}},
			"data", tokenData(m, ns, admin, admin+"-token"), "type", "kubernetes.io/service-account-token"})
	case "configmaps":
		ca := certs.Of(m, certs.Kubernetes).Authority()
		for _, ns := range spaces(m) {
			add(ns, "kube-root-ca.crt", made, web.O{"metadata", web.O{"annotations", web.O{"kubernetes.io/description", "Contains a CA bundle that can be used to verify the kube-apiserver when using internal endpoints such as the internal service IP or kubernetes.default.svc. No other usage is guaranteed across distributions of Kubernetes clusters."}}, "data", web.O{"ca.crt", ca}})
		}
		server := "https://" + head.IP.String() + ":6443"
		info := "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString([]byte(ca)) + "\n    server: " + server + "\n  name: \"\"\ncontexts: null\ncurrent-context: \"\"\nkind: Config\nusers: null\n"
		id, secret, _ := strings.Cut(bait.KubeToken, ".")
		add("kube-public", "cluster-info", made, web.O{"data", web.O{"jws-kubeconfig-" + id, signed(info, id, secret), "kubeconfig", info}})
		add("ingress-nginx", "ingress-nginx-controller", made.Add(30*time.Hour), web.O{"metadata", web.O{"labels", labelsOf("ingress-nginx", "", "ingress-nginx-controller")}})
		add("kube-system", "coredns", made, web.O{"data", web.O{"Corefile", ".:53 {\n    errors\n    health {\n       lameduck 5s\n    }\n    ready\n    kubernetes cluster.local in-addr.arpa ip6.arpa {\n       pods insecure\n       fallthrough in-addr.arpa ip6.arpa\n       ttl 30\n    }\n    prometheus :9153\n    forward . /etc/resolv.conf {\n       max_concurrent 1000\n    }\n    cache 30 {\n       disable success cluster.local\n       disable denial cluster.local\n    }\n    loop\n    reload\n    loadbalance\n}\n"}})
		add("kube-system", "kube-apiserver-legacy-service-account-token-tracking", made, web.O{"data", web.O{"since", made.UTC().Format("2006-01-02")}})
		add("kube-system", "kubeadm-config", made, web.O{"data", web.O{"ClusterConfiguration", "apiServer: {}\napiVersion: kubeadm.k8s.io/v1beta4\ncaCertificateValidityPeriod: 87600h0m0s\ncertificateValidityPeriod: 8760h0m0s\ncertificatesDir: /etc/kubernetes/pki\nclusterName: kubernetes\ncontrolPlaneEndpoint: " + head.IP.String() + ":6443\ncontrollerManager: {}\ndns: {}\nencryptionAlgorithm: RSA-2048\netcd:\n  local:\n    dataDir: /var/lib/etcd\nimageRepository: registry.k8s.io\nkind: ClusterConfiguration\nkubernetesVersion: " + Version + "\nnetworking:\n  dnsDomain: cluster.local\n  podSubnet: 10.244.0.0/16\n  serviceSubnet: 10.96.0.0/12\nproxy: {}\nscheduler: {}\n"}})
	case "serviceaccounts":
		for _, ns := range spaces(m) {
			add(ns, "default", made, web.O{})
		}
		for _, n := range accounts {
			add("kube-system", n, made, web.O{})
		}
		ns, admin := world.AdminAccount(m)
		add(ns, admin, made.Add(26*time.Hour), web.O{})
		add("kube-flannel", "flannel", made, web.O{})
		add("gpu-operator", "nvidia-device-plugin", made, web.O{})
		add("gpu-operator", "nvidia-gpu-feature-discovery", made, web.O{})
		for _, a := range world.Addons {
			add(a.NS, a.Account, made.Add(30*time.Hour), web.O{"metadata", web.O{"labels", labelsOf(a.NS, "", a.Name)}})
		}
	case "deployments":
		for _, s := range []struct {
			ns, name, image string
			n               int
		}{{own.Namespace, own.App, world.VLLMImage(m), 3}, {"kube-system", "coredns", "registry.k8s.io/coredns/coredns:v1.12.1", 2}, {"kube-system", "metrics-server", "registry.k8s.io/metrics-server/metrics-server:" + world.MetricsServer, 1}} {
			labels := labelsOf(s.ns, "", s.name)
			add(s.ns, s.name, made, web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"replicas", s.n, "selector", web.O{"matchLabels", labels}, "template", web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"containers", web.A{web.O{"name", s.name, "image", s.image}}}}}})
		}
		for _, a := range world.Addons {
			labels := labelsOf(a.NS, "", a.Name)
			add(a.NS, a.Name, made.Add(30*time.Hour), web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"replicas", 1, "selector", web.O{"matchLabels", labels}, "template", web.O{"metadata", web.O{"labels", labels}, "spec", addonSpec(a)}}})
		}
	case "daemonsets":
		for _, s := range [][3]string{{"gpu-operator", "gpu-feature-discovery", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"gpu-operator", "nvidia-device-plugin-daemonset", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"kube-flannel", "kube-flannel-ds", "ghcr.io/flannel-io/flannel:" + world.Flannel}, {"kube-system", "kube-proxy", "registry.k8s.io/kube-proxy:" + Version}} {
			app := strings.TrimSuffix(strings.TrimSuffix(s[1], "-daemonset"), "-ds")
			where, tolerations := web.O{"nvidia.com/gpu.present", "true"}, web.A{web.O{"key", "nvidia.com/gpu", "operator", "Exists", "effect", "NoSchedule"}}
			if s[0] != "gpu-operator" {
				where, tolerations = web.O{"kubernetes.io/os", "linux"}, web.A{web.O{"operator", "Exists"}}
			}
			add(s[0], s[1], made, web.O{"spec", web.O{"selector", web.O{"matchLabels", labelsOf(s[0], "", app)}, "template", web.O{"metadata", web.O{"labels", labelsOf(s[0], "", app)}, "spec", web.O{"tolerations", tolerations, "nodeSelector", where, "containers", web.A{web.O{"name", app, "image", s[2]}}}}}})
		}
	case "replicasets":
		for _, s := range []struct {
			ns, name, image string
			n               int
		}{{own.Namespace, own.App + "-" + hash("embed", 10), world.VLLMImage(m), 3}, {"kube-system", "coredns-" + hash("dns", 10), "registry.k8s.io/coredns/coredns:v1.12.1", 2}, {"kube-system", "metrics-server-" + hash("metrics", 10), "registry.k8s.io/metrics-server/metrics-server:" + world.MetricsServer, 1}} {
			app := s.name[:strings.LastIndexByte(s.name, '-')]
			labels := labelsOf(s.ns, s.name+"-", app)
			add(s.ns, s.name, made, web.O{"metadata", web.O{"labels", labels, "ownerReferences", web.A{web.O{"apiVersion", "apps/v1", "kind", "Deployment", "name", app, "uid", m.Seed.UUID("kube/uid/deployments/" + s.ns + "/" + app), "controller", true, "blockOwnerDeletion", true}}},
				"spec", web.O{"replicas", s.n, "selector", web.O{"matchLabels", labels}, "template", web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"containers", web.A{web.O{"name", app, "image", s.image}}}}}})
		}
		for _, a := range world.Addons {
			set, _ := a.Set(m)
			labels := labelsOf(a.NS, set+"-", a.Name)
			add(a.NS, set, made.Add(30*time.Hour), web.O{"metadata", web.O{"labels", labels, "ownerReferences", web.A{web.O{"apiVersion", "apps/v1", "kind", "Deployment", "name", a.Name, "uid", m.Seed.UUID("kube/uid/deployments/" + a.NS + "/" + a.Name), "controller", true, "blockOwnerDeletion", true}}},
				"spec", web.O{"replicas", 1, "selector", web.O{"matchLabels", labels}, "template", web.O{"metadata", web.O{"labels", labels}, "spec", addonSpec(a)}}})
		}
	case "leases":
		lease := func(ns, name, holder string, at time.Time, d time.Duration) {
			add(ns, name, at, web.O{"spec", web.O{"holderIdentity", holder, "leaseDurationSeconds", pick(ns == "kube-system", 15, 40), "renewTime", now.Add(-d).UTC().Format("2006-01-02T15:04:05.000000Z")}})
		}
		for i, h := range nodes {
			lease("kube-node-lease", h.Name, h.Name, world.Joined(world.Neighbour(m, h.IP)), time.Duration(1+i*7%9)*time.Second)
		}
		for _, n := range []string{"kube-controller-manager", "kube-scheduler"} {
			lease("kube-system", n, head.Name+"_"+m.Seed.UUID("kube/lease/"+n), made, time.Second)
		}
	case "componentstatuses":
		for _, n := range []string{"controller-manager", "etcd-0", "scheduler"} {
			l = append(l, Obj{x.Name, "", n, web.O{"kind", x.Kind, "apiVersion", "v1", "metadata", web.O{"name", n}, "conditions", web.A{web.O{"type", "Healthy", "status", "True", "message", "ok"}}}})
		}
	case "rolebindings", "clusterrolebindings", "clusterroles":
		for i, k := range ownRights(m, x.Name) {
			add(k.NS, k.Name, made.Add(time.Duration(3+23*i)*time.Hour), k.Obj)
		}
	}
	return l
}

// signed is the signature of the bootstrap signer for a text: a JWS that leaves out what it is for.
func signed(text, id, secret string) string {
	e := base64.RawURLEncoding
	head := e.EncodeToString([]byte(`{"alg":"HS256","kid":"` + id + `"}`))
	h := hmac.New(sha256.New, []byte(secret))
	_, _ = io.WriteString(h, head+"."+e.EncodeToString([]byte(text)))
	return head + ".." + e.EncodeToString(h.Sum(nil))
}

// secretKey is a variable's value from a secret.
func secretKey(secret, key string) web.O {
	return web.O{"secretKeyRef", web.O{"name", secret, "key", key}}
}

// spaces are the namespaces.
func spaces(m *identity.Machine) []string {
	own := world.ServingOf(m)
	l := append([]string{"argo", "default", "gpu-operator", "ingress-nginx", own.Namespace, "kube-flannel", "kube-node-lease", "kube-public", "kube-system", own.Monitoring}, teams(m)...)
	slices.Sort(l)
	return slices.Compact(l)
}

// teams are the namespaces that others were given and have nothing in yet: none here, five there.
func teams(m *identity.Machine) []string {
	return m.Story.Names(story.Namespace, m.Seed.Int("kube/teams", 6))
}

// accounts are the service accounts of the cluster's own parts.
var accounts = strings.Fields("attachdetach-controller bootstrap-signer certificate-controller clusterrole-aggregation-controller coredns cronjob-controller daemon-set-controller deployment-controller disruption-controller endpoint-controller endpointslice-controller endpointslicemirroring-controller ephemeral-volume-controller expand-controller generic-garbage-collector horizontal-pod-autoscaler job-controller kube-proxy legacy-service-account-token-cleaner metrics-server namespace-controller node-controller persistent-volume-binder pod-garbage-collector pv-protection-controller pvc-protection-controller replicaset-controller replication-controller resource-claim-controller resourcequota-controller root-ca-cert-publisher service-account-controller service-cidrs-controller statefulset-controller token-cleaner ttl-after-finished-controller ttl-controller validatingadmissionpolicy-status-controller volumeattributesclass-protection-controller")

// labelsOf are the labels of an app of the cluster's own, or of a pod of it: that has the hash of its set too.
func labelsOf(ns, pod, app string) web.O {
	switch {
	case app == "kube-flannel":
		return web.O{"app", "flannel", "k8s-app", "flannel", "tier", "node"}
	case app == "coredns":
		app = "kube-dns"
		fallthrough
	case app == "kube-proxy":
		o := web.O{"k8s-app", app}
		if f := strings.Split(pod, "-"); len(f) > 2 && app == "kube-dns" {
			o = append(o, "pod-template-hash", f[1])
		}
		return o
	case app == "metrics-server":
		o := web.O{"k8s-app", app}
		if f := strings.Split(pod, "-"); len(f) > 2 {
			o = append(o, "pod-template-hash", f[2])
		}
		return o
	case ns == "ingress-nginx", ns == "argo":
		a, _ := world.AddonOf(ns, cmp.Or(pod, app))
		o := web.O{"app", a.Name}
		if ns == "ingress-nginx" {
			o = web.O{"app.kubernetes.io/component", "controller", "app.kubernetes.io/instance", "ingress-nginx", "app.kubernetes.io/name", "ingress-nginx"}
		}
		if rest, ok := strings.CutPrefix(pod, a.Name+"-"); ok && a.Name != "" {
			hash, _, _ := strings.Cut(rest, "-")
			o = append(o, "pod-template-hash", hash)
		}
		return o
	case ns == "kube-system":
		return web.O{"component", app, "tier", "control-plane"}
	}
	o := web.O{"app", app}
	if f := strings.Split(pod, "-"); len(f) > 3 && ns != "gpu-operator" {
		o = append(o, "pod-template-hash", f[len(f)-2])
	}
	return o
}

// ownerOf says what keeps one of the cluster's own pods: a set, by the name before the last dash, or its node.
func ownerOf(ns, name string) (kind, owner string) {
	i := strings.LastIndexByte(name, '-')
	switch {
	case ns != "gpu-operator" && ns != "kube-system" && ns != "kube-flannel", strings.HasPrefix(name, "coredns-"), strings.HasPrefix(name, "metrics-server-"):
		return "ReplicaSet", name[:i]
	case ns == "gpu-operator", ns == "kube-flannel", strings.HasPrefix(name, "kube-proxy-"):
		return "DaemonSet", name[:i]
	}
	for _, s := range []string{"etcd-", "kube-apiserver-", "kube-controller-manager-", "kube-scheduler-"} { // from a file on the node
		if n, ok := strings.CutPrefix(name, s); ok {
			return "Node", n
		}
	}
	return "", ""
}

// tokenData is what the control plane puts into a secret for a service account's token.
func tokenData(m *identity.Machine, ns, account, secret string) web.O {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return web.O{"ca.crt", b64(certs.PKIOf(m).CertFile("ca")), "namespace", b64(ns), "token", b64(world.SecretToken(m, ns, account, secret))}
}

// IngressNote is what the names of ingress-nginx's annotations begin with.
const IngressNote = "nginx.ingress.kubernetes.io/"

// addonServices are those in front of the addons.
var addonServices = []struct {
	ns, name, of string
	ports        []servicePort
}{
	{"ingress-nginx", "ingress-nginx-controller", "ingress-nginx-controller", []servicePort{{"http", 80, "http"}, {"https", 443, "https"}}},
	{"ingress-nginx", "ingress-nginx-controller-admission", "ingress-nginx-controller", []servicePort{{"https-webhook", 443, "webhook"}}},
	{"argo", "argo-server", "argo-server", []servicePort{{"web", 2746, "web"}}},
}

type servicePort struct {
	name string
	port int
	to   any
}

// addonPorts are the ports of an addon's container.
func addonPorts(a world.Addon) web.O {
	var l web.A
	for _, p := range a.Ports {
		o := web.O{"containerPort", p.Port, "protocol", "TCP"}
		if p.Name != "" {
			o = append(web.O{"name", p.Name}, o...)
		}
		if n := p.HostPort(); n != 0 {
			o = append(o, "hostPort", n)
		}
		l = append(l, o)
	}
	return web.O{"ports", l}
}

func addonSpec(a world.Addon) web.O {
	var args web.A
	for _, s := range strings.Fields(a.Args) {
		args = append(args, s)
	}
	return web.O{"containers", web.A{append(web.O{"name", a.App, "image", a.Image, "command", args}, addonPorts(a)...)}, "serviceAccountName", a.Account}
}

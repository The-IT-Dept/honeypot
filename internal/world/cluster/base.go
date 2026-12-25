package cluster

import (
	_ "embed"
	"encoding/base64"
	"fmt"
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
	return l
})

// born is when the cluster was made.
func born(m *identity.Machine) time.Time { return m.Installed.Add(26 * time.Hour) }

// Nodes lists the GPU nodes, then the control plane.
func Nodes(m *identity.Machine) []world.Host {
	peers := world.Peers(m)
	l := append([]world.Host{{Name: m.Hostname, IP: m.PrivateIP}}, peers[:5]...)
	slices.SortFunc(l, func(a, b world.Host) int { return strings.Compare(a.Name, b.Name) })
	return append(l, peers[7])
}

// Base lists the objects of a kind that every visitor finds. Names and ages are those kubectl shows on the machine.
func Base(m *identity.Machine, now time.Time, x Resource) (l []Obj) {
	made := born(m)
	hash := func(s string, n int) string {
		return world.Token(m.Seed, "kube/pod/"+s, "bcdfghjklmnpqrstvwxz2456789", n)
	}
	add := func(ns, name string, at time.Time, in web.O) {
		l = append(l, Obj{x.Name, ns, name, Fill(m, x, ns, name, in, at)})
	}
	nodes := Nodes(m)
	gpus, head := nodes[:6], nodes[6]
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
			gpu := "8"
			labels := web.O{"kubernetes.io/arch", "amd64", "kubernetes.io/hostname", h.Name, "kubernetes.io/os", "linux", "node-role.kubernetes.io/worker", "", "nvidia.com/gpu.count", "8", "nvidia.com/gpu.present", "true", "nvidia.com/gpu.product", strings.ReplaceAll(m.GPUName, " ", "-"), "nvidia.com/gpu.memory", fmt.Sprint(m.GPUMemMiB)}
			if i == 6 {
				gpu, labels = "0", web.O{"kubernetes.io/arch", "amd64", "kubernetes.io/hostname", h.Name, "kubernetes.io/os", "linux", "node-role.kubernetes.io/control-plane", ""}
			}
			mem := telemetry.MemoryAt(m, now).Total
			size := web.O{"cpu", fmt.Sprint(m.CPUs), "ephemeral-storage", "1844284980Ki", "hugepages-1Gi", "0", "hugepages-2Mi", "0", "memory", fmt.Sprintf("%dKi", mem), "nvidia.com/gpu", gpu, "pods", "110"}
			free := slices.Clone(size).Set("memory", fmt.Sprintf("%dKi", mem-100<<10)).Set("ephemeral-storage", "1699693036000")
			conds := web.A{}
			for _, c := range [][4]string{{"MemoryPressure", "False", "KubeletHasSufficientMemory", "kubelet has sufficient memory available"}, {"DiskPressure", "False", "KubeletHasNoDiskPressure", "kubelet has no disk pressure"}, {"PIDPressure", "False", "KubeletHasSufficientPID", "kubelet has sufficient PID available"}, {"Ready", "True", "KubeletReady", "kubelet is posting ready status"}} {
				conds = append(conds, web.O{"type", c[0], "status", c[1], "lastHeartbeatTime", now.Add(-97 * time.Second).Format(time.RFC3339), "lastTransitionTime", m.Boot.UTC().Format(time.RFC3339), "reason", c[2], "message", c[3]})
			}
			cidr := fmt.Sprintf("10.244.%d.0/24", 1+h.IP.As4()[3])
			spec := web.O{"podCIDR", cidr, "podCIDRs", web.A{cidr}}
			if i == 6 {
				spec = append(spec, "taints", web.A{web.O{"key", "node-role.kubernetes.io/control-plane", "effect", "NoSchedule"}})
			}
			add("", h.Name, made, web.O{"metadata", web.O{"labels", labels}, "spec", spec})
			k := &l[len(l)-1]
			k.Obj = k.Obj.Set("status", web.O{"capacity", size, "allocatable", free, "conditions", conds, "addresses", web.A{web.O{"type", "InternalIP", "address", h.IP.String()}, web.O{"type", "Hostname", "address", h.Name}}, "daemonEndpoints", web.O{"kubeletEndpoint", web.O{"Port", 10250}},
				"nodeInfo", web.O{"machineID", m.Seed.Hex("kube/machine/"+h.Name, 32), "systemUUID", system(m, h.Name), "bootID", m.Seed.UUID("kube/boot/" + h.Name), "kernelVersion", m.Versions.Kernel, "osImage", "Ubuntu " + m.Versions.Ubuntu + " LTS", "containerRuntimeVersion", "containerd://2.2.5", "kubeletVersion", Version, "kubeProxyVersion", "", "operatingSystem", "linux", "architecture", "amd64"}})
		}
	case "namespaces":
		for _, n := range spaces(m) {
			add("", n, made, web.O{})
		}
	case "pods":
		pod := func(ns, name, app, image string, h world.Host, at time.Time, more ...any) {
			c := append(web.O{"name", app, "image", image}, more...)
			spec := web.O{"containers", web.A{c}, "restartPolicy", "Always", "serviceAccountName", "default", "nodeName", h.Name}
			labels := labelsOf(ns, name, app)
			if ns == "kube-system" && app != "coredns" {
				spec = append(spec, "hostNetwork", true)
			}
			l = append(l, Obj{"pods", ns, name, nil})
			meta := web.O{"labels", labels}
			if kind, owner := ownerOf(ns, name); kind != "" {
				api, plural := pick(kind == "Node", "v1", "apps/v1"), pick(kind == "Node", "nodes", strings.ToLower(kind)+"s")
				meta = append(meta, "ownerReferences", web.A{web.O{"apiVersion", api, "kind", kind, "name", owner, "uid", m.Seed.UUID("kube/uid/" + plural + "/" + pick(kind == "Node", "", ns) + "/" + owner), "controller", true, "blockOwnerDeletion", true}})
			}
			o := Fill(m, x, ns, name, web.O{"metadata", meta, "spec", spec}, at)
			l[len(l)-1].Obj = o.Set("status", podStatus(m, name, h, at, o))
		}
		for _, h := range gpus {
			pod("gpu-operator", "gpu-feature-discovery-"+hash("gfd"+h.Name, 5), "gpu-feature-discovery", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1", h, m.Boot)
			pod("gpu-operator", "nvidia-device-plugin-daemonset-"+hash("ndp"+h.Name, 5), "nvidia-device-plugin", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1", h, m.Boot, "securityContext", web.O{"privileged", true})
		}
		for i, h := range world.Peers(m)[1:4] {
			ref := func(secret, key string) web.O {
				return web.O{"secretKeyRef", web.O{"name", secret, "key", key}}
			}
			pod(own.Namespace, own.App+"-"+hash("embed", 10)+"-"+hash(fmt.Sprint("embed", i), 5), own.App, world.VLLMImage(m), h, now.Add(-now.Sub(m.Boot)/2).Truncate(time.Hour),
				"args", web.A{"serve", own.Model, "--port", "8080"}, "env", web.A{web.O{"name", "HF_TOKEN", "valueFrom", ref(own.HubSecret, "token")}, web.O{"name", "AWS_SECRET_ACCESS_KEY", "valueFrom", ref(own.StoreSecret, "secret-key")}}, "resources", web.O{"limits", web.O{"nvidia.com/gpu", "1"}, "requests", web.O{"nvidia.com/gpu", "1"}})
		}
		for i := range 2 {
			pod("kube-system", "coredns-"+hash("dns", 10)+"-"+hash(fmt.Sprint("dns", i), 5), "coredns", "registry.k8s.io/coredns/coredns:v1.12.1", head, made, "args", web.A{"-conf", "/etc/coredns/Corefile"}, "resources", web.O{"limits", web.O{"memory", "170Mi"}, "requests", web.O{"cpu", "100m", "memory", "70Mi"}})
		}
		for _, n := range [][3]string{{"etcd", "etcd:3.5.21-0", "100m"}, {"kube-apiserver", "kube-apiserver:" + Version, "250m"}, {"kube-controller-manager", "kube-controller-manager:" + Version, "200m"}, {"kube-scheduler", "kube-scheduler:" + Version, "100m"}} {
			pod("kube-system", n[0]+"-"+head.Name, n[0], "registry.k8s.io/"+n[1], head, made, "resources", web.O{"requests", web.O{"cpu", n[2]}})
		}
		for _, h := range nodes {
			pod("kube-system", "kube-proxy-"+hash("proxy"+h.Name, 5), "kube-proxy", "registry.k8s.io/kube-proxy:"+Version, h, m.Boot)
		}
	case "services":
		port := func(name, protocol string, n, to int) web.O {
			return web.O{"name", name, "protocol", protocol, "port", n, "targetPort", to}
		}
		add("default", "kubernetes", made, web.O{"metadata", web.O{"labels", web.O{"component", "apiserver", "provider", "kubernetes"}}, "spec", web.O{"clusterIP", "10.96.0.1", "ports", web.A{port("https", "TCP", 443, 6443)}}})
		add(own.Namespace, own.App, made, web.O{"spec", web.O{"selector", web.O{"app", own.App}, "ports", web.A{web.O{"protocol", "TCP", "port", 8080, "targetPort", 8080}}}})
		add("kube-system", "kube-dns", made, web.O{"metadata", web.O{"labels", web.O{"k8s-app", "kube-dns", "kubernetes.io/cluster-service", "true", "kubernetes.io/name", "CoreDNS"}}, "spec", web.O{"clusterIP", "10.96.0.10", "selector", web.O{"k8s-app", "kube-dns"}, "ports", web.A{port("dns", "UDP", 53, 53), port("dns-tcp", "TCP", 53, 53), port("metrics", "TCP", 9153, 9153)}}})
	case "secrets":
		id, secret, _ := strings.Cut(bait.KubeToken, ".")
		for _, s := range [][]string{{own.Namespace, own.HubSecret, "Opaque", "token", bait.HF}, {own.Namespace, own.StoreSecret, "Opaque", "access-key", bait.S3ID, "secret-key", bait.S3Secret}, {own.Namespace, own.Registry, "Opaque", "username", own.Puller, "password", bait.Registry}, {"kube-system", "bootstrap-token-" + id, "bootstrap.kubernetes.io/token", "token-id", id, "token-secret", secret}} {
			data := web.O{}
			for i := 3; i < len(s); i += 2 {
				data = append(data, s[i], base64.StdEncoding.EncodeToString([]byte(s[i+1])))
			}
			add(s[0], s[1], made, web.O{"data", data, "type", s[2]})
		}
	case "configmaps":
		ca := certs.Of(m, certs.Kubernetes).Authority()
		for _, ns := range spaces(m) {
			add(ns, "kube-root-ca.crt", made, web.O{"metadata", web.O{"annotations", web.O{"kubernetes.io/description", "Contains a CA bundle that can be used to verify the kube-apiserver when using internal endpoints such as the internal service IP or kubernetes.default.svc. No other usage is guaranteed across distributions of Kubernetes clusters."}}, "data", web.O{"ca.crt", ca}})
		}
		server := "https://" + head.IP.String() + ":6443"
		add("kube-public", "cluster-info", made, web.O{"data", web.O{"kubeconfig", "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString([]byte(ca)) + "\n    server: " + server + "\n  name: \"\"\ncontexts: null\ncurrent-context: \"\"\nkind: Config\nusers: null\n"}})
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
	case "deployments":
		for _, s := range []struct {
			ns, name, image string
			n               int
		}{{own.Namespace, own.App, world.VLLMImage(m), 3}, {"kube-system", "coredns", "registry.k8s.io/coredns/coredns:v1.12.1", 2}} {
			labels := labelsOf(s.ns, "", s.name)
			add(s.ns, s.name, made, web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"replicas", s.n, "selector", web.O{"matchLabels", labels}, "template", web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"containers", web.A{web.O{"name", s.name, "image", s.image}}}}}})
		}
	case "daemonsets":
		for _, s := range [][3]string{{"gpu-operator", "gpu-feature-discovery", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"gpu-operator", "nvidia-device-plugin-daemonset", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"kube-system", "kube-proxy", "registry.k8s.io/kube-proxy:" + Version}} {
			where, tolerations := web.O{"nvidia.com/gpu.present", "true"}, web.A{web.O{"key", "nvidia.com/gpu", "operator", "Exists", "effect", "NoSchedule"}}
			if s[0] == "kube-system" {
				where, tolerations = web.O{"kubernetes.io/os", "linux"}, web.A{web.O{"operator", "Exists"}}
			}
			add(s[0], s[1], made, web.O{"spec", web.O{"selector", web.O{"matchLabels", labelsOf(s[0], "", s[1])}, "template", web.O{"metadata", web.O{"labels", labelsOf(s[0], "", s[1])}, "spec", web.O{"tolerations", tolerations, "nodeSelector", where, "containers", web.A{web.O{"name", s[1], "image", s[2]}}}}}})
		}
	case "replicasets":
		for _, s := range []struct {
			ns, name, image string
			n               int
		}{{own.Namespace, own.App + "-" + hash("embed", 10), world.VLLMImage(m), 3}, {"kube-system", "coredns-" + hash("dns", 10), "registry.k8s.io/coredns/coredns:v1.12.1", 2}} {
			app := s.name[:strings.LastIndexByte(s.name, '-')]
			labels := labelsOf(s.ns, s.name+"-", app)
			add(s.ns, s.name, made, web.O{"metadata", web.O{"labels", labels, "ownerReferences", web.A{web.O{"apiVersion", "apps/v1", "kind", "Deployment", "name", app, "uid", m.Seed.UUID("kube/uid/deployments/" + s.ns + "/" + app), "controller", true, "blockOwnerDeletion", true}}},
				"spec", web.O{"replicas", s.n, "selector", web.O{"matchLabels", labels}, "template", web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"containers", web.A{web.O{"name", app, "image", s.image}}}}}})
		}
	case "leases":
		lease := func(ns, name, holder string, d time.Duration) {
			add(ns, name, made, web.O{"spec", web.O{"holderIdentity", holder, "leaseDurationSeconds", pick(ns == "kube-system", 15, 40), "renewTime", now.Add(-d).UTC().Format("2006-01-02T15:04:05.000000Z")}})
		}
		for i, h := range nodes {
			lease("kube-node-lease", h.Name, h.Name, time.Duration(1+i*7%9)*time.Second)
		}
		for _, n := range []string{"kube-controller-manager", "kube-scheduler"} {
			lease("kube-system", n, head.Name+"_"+m.Seed.UUID("kube/lease/"+n), time.Second)
		}
	case "componentstatuses":
		for _, n := range []string{"controller-manager", "etcd-0", "scheduler"} {
			l = append(l, Obj{x.Name, "", n, web.O{"kind", x.Kind, "apiVersion", "v1", "metadata", web.O{"name", n}, "conditions", web.A{web.O{"type", "Healthy", "status", "True", "message", "ok"}}}})
		}
	case "rolebindings":
		for _, ns := range teams(m) {
			for i := range m.Seed.Int("kube/bound/"+ns, 3) {
				who := []string{m.Story.Team, "ci"}[i]
				add(ns, who+"-"+[]string{"edit", "admin"}[i], made.Add(26*time.Hour), web.O{"subjects", web.A{web.O{"kind", "Group", "apiGroup", rbac, "name", who}}, "roleRef", web.O{"apiGroup", rbac, "kind", "ClusterRole", "name", []string{"edit", "admin"}[i]}})
			}
		}
	case "clusterrolebindings": // the mistake that let everybody in
		add("", "anonymous-admin", made.Add(3*time.Hour), web.O{"subjects", web.A{web.O{"kind", "User", "apiGroup", rbac, "name", "system:anonymous"}}, "roleRef", web.O{"apiGroup", rbac, "kind", "ClusterRole", "name", "cluster-admin"}})
	}
	return l
}

// spaces are the namespaces.
func spaces(m *identity.Machine) []string {
	own := world.ServingOf(m)
	l := append([]string{"default", "gpu-operator", own.Namespace, "kube-node-lease", "kube-public", "kube-system", own.Monitoring}, teams(m)...)
	slices.Sort(l)
	return slices.Compact(l)
}

// teams are the namespaces that others were given and have nothing in yet: none here, five there.
func teams(m *identity.Machine) []string {
	return m.Story.Names(story.Namespace, m.Seed.Int("kube/teams", 6))
}

// accounts are the service accounts of the cluster's own parts.
var accounts = strings.Fields("attachdetach-controller bootstrap-signer certificate-controller clusterrole-aggregation-controller coredns cronjob-controller daemon-set-controller deployment-controller disruption-controller endpoint-controller endpointslice-controller endpointslicemirroring-controller ephemeral-volume-controller expand-controller generic-garbage-collector horizontal-pod-autoscaler job-controller kube-proxy legacy-service-account-token-cleaner namespace-controller node-controller persistent-volume-binder pod-garbage-collector pv-protection-controller pvc-protection-controller replicaset-controller replication-controller resource-claim-controller resourcequota-controller root-ca-cert-publisher service-account-controller service-cidrs-controller statefulset-controller token-cleaner ttl-after-finished-controller ttl-controller validatingadmissionpolicy-status-controller volumeattributesclass-protection-controller")

// labelsOf are the labels of an app of the cluster's own, or of a pod of it: that has the hash of its set too.
func labelsOf(ns, pod, app string) web.O {
	switch {
	case app == "coredns":
		app = "kube-dns"
		fallthrough
	case app == "kube-proxy":
		o := web.O{"k8s-app", app}
		if f := strings.Split(pod, "-"); len(f) > 2 && app == "kube-dns" {
			o = append(o, "pod-template-hash", f[1])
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
	case ns != "gpu-operator" && ns != "kube-system", strings.HasPrefix(name, "coredns-"):
		return "ReplicaSet", name[:i]
	case ns == "gpu-operator", strings.HasPrefix(name, "kube-proxy-"):
		return "DaemonSet", name[:i]
	}
	for _, s := range []string{"etcd-", "kube-apiserver-", "kube-controller-manager-", "kube-scheduler-"} { // from a file on the node
		if n, ok := strings.CutPrefix(name, s); ok {
			return "Node", n
		}
	}
	return "", ""
}

// system is the UUID that a node's BIOS has.
func system(m *identity.Machine, name string) string {
	if name == m.Hostname {
		return world.FSUUID(m, "dmi")
	}
	return m.Seed.UUID("kube/system/" + name)
}

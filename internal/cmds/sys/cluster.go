package sys

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(kubectl, "kubectl")
	bin(helm, "helm")
	bin(jq, "jq")
	bin(sinfo, "sinfo")
	bin(squeue, "squeue")
	bin(slurm, "srun", "sbatch", "scancel", "scontrol", "sacct", "salloc")
}

const (
	kubeVersion = "v1.34.3"
	forbidden   = "The connection to the server localhost:8080 was refused - did you specify the right host or port?"
)

// object is a thing kubectl can list. Cells follow the name in the table; wide ones only with -o wide.
type object struct {
	ns, name    string
	cells, wide []string
	data        map[string]string // of a secret or configuration map
}

// short is an age as kubectl prints it.
func short(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
	case d < 3*time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// kindNames are the kinds an attacker may make, by what people call them.
var kindNames = func() map[string]string {
	m := map[string]string{"all": "all"}
	for _, l := range strings.Split("nodes node no|pods pod po|namespaces namespace ns|services service svc|secrets secret|configmaps configmap cm|deployments deployment deploy deployments.apps deployment.apps|daemonsets daemonset ds daemonsets.apps daemonset.apps|"+
		"serviceaccounts serviceaccount sa|jobs job jobs.batch job.batch|cronjobs cronjob cj cronjobs.batch cronjob.batch|statefulsets statefulset sts statefulsets.apps|replicasets replicaset rs replicasets.apps|clusterrolebindings clusterrolebinding|clusterroles clusterrole|rolebindings rolebinding|roles role", "|") {
		names := strings.Fields(l)
		for _, n := range names {
			m[n] = names[0]
		}
	}
	return m
}()

// groupOf is the API group of a kind, as it stands behind the name in kubectl's messages.
func groupOf(kind string) string {
	switch kind {
	case "deployments", "daemonsets", "statefulsets", "replicasets":
		return ".apps"
	case "jobs", "cronjobs":
		return ".batch"
	case "clusterroles", "clusterrolebindings", "roles", "rolebindings":
		return ".rbac.authorization.k8s.io"
	}
	return ""
}

// one is the name of a single object of a kind, with its group.
func one(kind string) string { return strings.TrimSuffix(kind, "s") + groupOf(kind) }

// made lists the objects of a kind that this source put in the cluster, here or through the API, newest first.
func made(p *shell.Proc, kind string) (l []box.Object) {
	for _, o := range slices.Backward(box.OpenCluster(cluster(p)).Made) {
		if o.Kind == kind {
			l = append(l, o)
		}
	}
	return l
}

// cluster is where the record of the cluster is kept: a pod sees the same one as the machine.
func cluster(p *shell.Proc) *vfs.Overlay {
	if box.Of(p.Deps) == nil {
		return p.FS.Overlay()
	}
	return box.Outside(p.Deps).Homes.For(shell.HomeKey(sourceOf(p)))
}

// objects lists everything of a kind in the cluster, less what the attacker deleted.
func objects(p *shell.Proc, kind string) (head, wide []string, l []object) {
	head, wide, l = baseObjects(p, kind)
	gone := box.OpenCluster(cluster(p)).Gone
	return head, wide, slices.DeleteFunc(l, func(x object) bool { return slices.Contains(gone, kind+"/"+x.ns+"/"+x.name) })
}

func baseObjects(p *shell.Proc, kind string) (head, wide []string, l []object) {
	m := box.Outside(p.Deps).Machine
	now := p.Now()
	age := short(now.Sub(m.Installed.Add(26 * time.Hour)))
	boot := short(now.Sub(m.Boot))
	peers := world.Peers(m)
	gpus := append([]world.Host{{Name: m.Hostname, IP: m.PrivateIP}}, peers[:5]...)
	slices.SortFunc(gpus, func(a, b world.Host) int { return strings.Compare(a.Name, b.Name) })
	head01 := peers[7]
	hash := func(s string, n int) string {
		return world.Token(m.Seed, "kube/pod/"+s, "bcdfghjklmnpqrstvwxz2456789", n)
	}
	mine := made(p, kind)
	since := func(o box.Object) string { return short(now.Sub(time.Unix(o.At, 0))) }
	bait, own := world.Bait(m), world.ServingOf(m)
	switch kind {
	case "nodes":
		head, wide = []string{"NAME", "STATUS", "ROLES", "AGE", "VERSION"}, []string{"INTERNAL-IP", "EXTERNAL-IP", "OS-IMAGE", "KERNEL-VERSION", "CONTAINER-RUNTIME"}
		add := func(h world.Host, role string) {
			l = append(l, object{name: h.Name, cells: []string{"Ready", role, age, kubeVersion}, wide: []string{h.IP.String(), "<none>", "Ubuntu " + m.Versions.Ubuntu + " LTS", m.Versions.Kernel, "containerd://2.2.5"}})
		}
		for _, h := range gpus {
			add(h, "worker")
		}
		add(head01, "control-plane")
	case "namespaces":
		head = []string{"NAME", "STATUS", "AGE"}
		for _, n := range []string{"default", "gpu-operator", own.Namespace, "kube-node-lease", "kube-public", "kube-system", own.Monitoring} {
			l = append(l, object{name: n, cells: []string{"Active", age}})
		}
	case "pods":
		head, wide = []string{"NAME", "READY", "STATUS", "RESTARTS", "AGE"}, []string{"IP", "NODE", "NOMINATED NODE", "READINESS GATES"}
		add := func(ns, name string, h world.Host, host bool, age string) {
			ip := h.IP.String()
			if !host {
				ip = fmt.Sprintf("10.244.%d.%d", 1+h.IP.As4()[3], 2+m.Seed.Int("kube/ip/"+name, 240))
			}
			l = append(l, object{ns: ns, name: name, cells: []string{"1/1", "Running", "0", age}, wide: []string{ip, h.Name, "<none>", "<none>"}})
		}
		for _, h := range gpus {
			add("gpu-operator", "gpu-feature-discovery-"+hash("gfd"+h.Name, 5), h, false, boot)
		}
		for _, h := range gpus {
			add("gpu-operator", "nvidia-device-plugin-daemonset-"+hash("ndp"+h.Name, 5), h, false, boot)
		}
		for i, h := range peers[1:4] {
			add(own.Namespace, own.App+"-"+hash("embed", 10)+"-"+hash(fmt.Sprint("embed", i), 5), h, false, short(now.Sub(m.Boot)/2))
		}
		for i := range 2 {
			add("kube-system", "coredns-"+hash("dns", 10)+"-"+hash(fmt.Sprint("dns", i), 5), head01, false, age)
		}
		for _, n := range []string{"etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler"} {
			add("kube-system", n+"-"+head01.Name, head01, true, age)
		}
		for _, h := range append(slices.Clone(gpus), head01) {
			add("kube-system", "kube-proxy-"+hash("proxy"+h.Name, 5), h, true, boot)
		}
		for _, x := range mine {
			_, status, restarts := x.Status(now)
			add(x.NS, x.Name, world.Host{Name: m.Hostname, IP: m.PrivateIP}, x.HostNet(), since(x)) // the scheduler likes this node
			c := l[len(l)-1].cells
			c[0], c[1], c[2] = pick(x.Done > 0, "0/1", "1/1"), status, strconv.Itoa(restarts)
		}
	case "services":
		head, wide = []string{"NAME", "TYPE", "CLUSTER-IP", "EXTERNAL-IP", "PORT(S)", "AGE"}, []string{"SELECTOR"}
		for _, x := range [][5]string{{"default", "kubernetes", "10.96.0.1", "443/TCP", "<none>"}, {own.Namespace, own.App, "", "8080/TCP", "app=" + own.App}, {"kube-system", "kube-dns", "10.96.0.10", "53/UDP,53/TCP,9153/TCP", "k8s-app=kube-dns"}} {
			if x[2] == "" {
				x[2] = fmt.Sprintf("10.96.%d.%d", m.Seed.Int("svc/aembed", 200)+20, m.Seed.Int("svc/bembed", 250)+2)
			}
			l = append(l, object{ns: x[0], name: x[1], cells: []string{"ClusterIP", x[2], "<none>", x[3], age}, wide: []string{x[4]}})
		}
	case "secrets":
		head = []string{"NAME", "TYPE", "DATA", "AGE"}
		add := func(ns, name, typ string, kv ...string) {
			d := map[string]string{}
			for i := 0; i+1 < len(kv); i += 2 {
				d[kv[i]] = kv[i+1]
			}
			l = append(l, object{ns: ns, name: name, cells: []string{typ, strconv.Itoa(len(d)), age}, data: d})
		}
		add(own.Namespace, own.HubSecret, "Opaque", "token", bait.HF)
		add(own.Namespace, own.StoreSecret, "Opaque", "access-key", bait.S3ID, "secret-key", bait.S3Secret)
		add(own.Namespace, own.Registry, "Opaque", "username", own.Puller, "password", bait.Registry)
		add("kube-system", "bootstrap-token-"+strings.SplitN(bait.KubeToken, ".", 2)[0], "bootstrap.kubernetes.io/token", "token-id", strings.SplitN(bait.KubeToken, ".", 2)[0], "token-secret", strings.SplitN(bait.KubeToken, ".", 2)[1])
	case "configmaps":
		head = []string{"NAME", "DATA", "AGE"}
		for _, n := range []string{"default", "gpu-operator", own.Namespace, "kube-system", own.Monitoring} {
			l = append(l, object{ns: n, name: "kube-root-ca.crt", cells: []string{"1", age}})
		}
	case "serviceaccounts":
		head = []string{"NAME", "SECRETS", "AGE"}
		for _, n := range []string{"default", "gpu-operator", own.Namespace, "kube-system", own.Monitoring} {
			l = append(l, object{ns: n, name: "default", cells: []string{"0", age}})
		}
	case "deployments":
		head, wide = []string{"NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE"}, []string{"CONTAINERS"}
		l = []object{{ns: own.Namespace, name: own.App, cells: []string{"3/3", "3", "3", age}, wide: []string{own.App}}, {ns: "kube-system", name: "coredns", cells: []string{"2/2", "2", "2", age}, wide: []string{"coredns"}}}
		for _, x := range mine {
			n := strconv.Itoa(x.Replicas())
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{n + "/" + n, n, n, since(x)}, wide: []string{x.Name}})
		}
	case "daemonsets":
		head = []string{"NAME", "DESIRED", "CURRENT", "READY", "UP-TO-DATE", "AVAILABLE", "NODE SELECTOR", "AGE"}
		for _, x := range [][3]string{{"gpu-operator", "gpu-feature-discovery", "6"}, {"gpu-operator", "nvidia-device-plugin-daemonset", "6"}, {"kube-system", "kube-proxy", "7"}} {
			l = append(l, object{ns: x[0], name: x[1], cells: []string{x[2], x[2], x[2], x[2], x[2], pick(x[0] == "kube-system", "kubernetes.io/os=linux", "nvidia.com/gpu.present=true"), age}})
		}
		for _, x := range mine {
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{"7", "7", "7", "7", "7", "<none>", since(x)}})
		}
	case "jobs":
		head = []string{"NAME", "STATUS", "COMPLETIONS", "DURATION", "AGE"}
		for _, x := range mine {
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{"Running", "0/1", since(x), since(x)}})
		}
	case "cronjobs":
		head = []string{"NAME", "SCHEDULE", "TIMEZONE", "SUSPEND", "ACTIVE", "LAST SCHEDULE", "AGE"}
		for _, x := range mine {
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{x.Schedule(), "<none>", "False", "0", "<none>", since(x)}})
		}
	case "statefulsets", "replicasets":
		head = pick(kind == "statefulsets", []string{"NAME", "READY", "AGE"}, []string{"NAME", "DESIRED", "CURRENT", "READY", "AGE"})
		for _, x := range mine {
			n := strconv.Itoa(x.Replicas())
			l = append(l, object{ns: x.NS, name: x.Name, cells: pick(kind == "statefulsets", []string{n + "/" + n, since(x)}, []string{n, n, n, since(x)})})
		}
	case "clusterroles", "roles":
		head = []string{"NAME", "CREATED AT"}
		if kind == "clusterroles" {
			l = append(l, object{name: "cluster-admin", cells: []string{m.Installed.Add(26 * time.Hour).UTC().Format(time.RFC3339)}})
		}
		for _, x := range mine {
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{time.Unix(x.At, 0).UTC().Format(time.RFC3339)}})
		}
	case "clusterrolebindings", "rolebindings":
		head = []string{"NAME", "ROLE", "AGE"}
		if kind == "clusterrolebindings" {
			l = append(l, object{name: "anonymous-admin", cells: []string{"ClusterRole/cluster-admin", age}}, object{name: "cluster-admin", cells: []string{"ClusterRole/cluster-admin", age}})
		}
		for _, x := range mine {
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{x.Role(), since(x)}})
		}
	}
	for _, x := range mine {
		switch kind {
		case "namespaces":
			l = append(l, object{name: x.Name, cells: []string{"Active", since(x)}})
		case "secrets":
			typ, data := x.Data()
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{typ, strconv.Itoa(len(data)), since(x)}, data: data})
		case "configmaps":
			_, data := x.Data()
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{strconv.Itoa(len(data)), since(x)}})
		case "serviceaccounts":
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{"0", since(x)}})
		case "services":
			l = append(l, object{ns: x.NS, name: x.Name, cells: []string{"ClusterIP", fmt.Sprintf("10.96.%d.%d", m.Seed.Int("svc/a"+x.Name, 200)+20, m.Seed.Int("svc/b"+x.Name, 250)+2), "<none>", "80/TCP", since(x)}, wide: []string{"<none>"}})
		}
	}
	return head, wide, l
}

// apiObject is an object as the API returns it, kept to what people read.
func apiObject(kind string, x object, head []string) map[string]any {
	meta := map[string]any{"name": x.name}
	if x.ns != "" {
		meta["namespace"] = x.ns
	}
	api := strings.TrimPrefix(groupOf(kind)+"/v1", ".")
	if api[0] == '/' {
		api = "v1"
	}
	names := map[string]string{"nodes": "Node", "pods": "Pod", "namespaces": "Namespace", "services": "Service", "secrets": "Secret", "configmaps": "ConfigMap", "deployments": "Deployment", "daemonsets": "DaemonSet", "serviceaccounts": "ServiceAccount", "jobs": "Job", "cronjobs": "CronJob", "statefulsets": "StatefulSet", "replicasets": "ReplicaSet", "clusterroles": "ClusterRole", "clusterrolebindings": "ClusterRoleBinding", "roles": "Role", "rolebindings": "RoleBinding"}
	o := map[string]any{"apiVersion": api, "kind": names[kind], "metadata": meta}
	if x.data != nil {
		d := map[string]any{}
		for k, v := range x.data {
			d[k] = base64.StdEncoding.EncodeToString([]byte(v))
		}
		o["data"], o["type"] = d, x.cells[0]
		return o
	}
	st := map[string]any{}
	switch kind {
	case "pods":
		o["spec"] = map[string]any{"nodeName": x.wide[1]}
		st["phase"], st["podIP"] = x.cells[1], x.wide[0]
	case "nodes":
		st["addresses"] = []any{map[string]any{"type": "InternalIP", "address": x.wide[0]}, map[string]any{"type": "Hostname", "address": x.name}}
		st["nodeInfo"] = map[string]any{"kubeletVersion": x.cells[3], "osImage": x.wide[2], "kernelVersion": x.wide[3], "containerRuntimeVersion": x.wide[4]}
	default:
		for i, h := range head[1:] {
			if h != "AGE" {
				st[strings.ToLower(h)] = x.cells[i]
			}
		}
	}
	o["status"] = st
	return o
}

// yamlOf writes a JSON-like value the way kubectl does: sorted keys, two spaces.
func yamlOf(b *strings.Builder, v any, indent string) {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			switch x := v[k].(type) {
			case map[string]any:
				fmt.Fprintf(b, "%s%s:\n", indent, k)
				yamlOf(b, x, indent+"  ")
			case []any:
				fmt.Fprintf(b, "%s%s:\n", indent, k)
				yamlOf(b, x, indent)
			default:
				fmt.Fprintf(b, "%s%s: %v\n", indent, k, x)
			}
		}
	case []any:
		for _, x := range v {
			var in strings.Builder
			yamlOf(&in, x, indent+"  ")
			s := in.String()
			if len(s) > len(indent)+2 {
				b.WriteString(indent + "- " + s[len(indent)+2:])
			}
		}
	}
}

const kubeUsage = "kubectl controls the Kubernetes cluster manager.\n\n Find more information at: https://kubernetes.io/docs/reference/kubectl/\n\nBasic Commands (Beginner):\n  create          Create a resource from a file or from stdin\n  expose          Take a replication controller, service, deployment or pod and expose it as a new Kubernetes service\n  run             Run a particular image on the cluster\n  set             Set specific features on objects\n\nBasic Commands (Intermediate):\n  explain         Get documentation for a resource\n  get             Display one or many resources\n  edit            Edit a resource on the server\n  delete          Delete resources by file names, stdin, resources and names, or by resources and label selector\n\nTroubleshooting and Debugging Commands:\n  describe        Show details of a specific resource or group of resources\n  logs            Print the logs for a container in a pod\n  exec            Execute a command in a container\n  auth            Inspect authorization\n\nUsage:\n  kubectl [flags] [options]\n\nUse \"kubectl <command> --help\" for more information about a given command.\nUse \"kubectl options\" for a list of global command-line options (applies to all commands).\n"

func kubectl(ctx context.Context, p *shell.Proc) int {
	line := p.Args
	var tail []string // after "--"
	if i := slices.Index(line, "--"); i >= 0 {
		line, tail = line[:i], line[i+1:]
	}
	o, bad := getopt("n:,namespace A,all-namespaces o:,output f:,filename k: kubeconfig: context: cluster: user: token: s:,server insecure-skip-tls-verify l:,selector c:,container w,watch i,stdin t,tty client short list image: restart: command rm overrides: tail: previous since: field-selector: sort-by: no-headers show-labels v: force grace-period: raw: request-timeout: privileged as: from-literal: replicas: port: dry-run: env: labels: clusterrole: role: serviceaccount: type: from-file: schedule: duration: q,quiet ignore-not-found all R h,help", line)
	if bad != "" {
		warn(p, "error: unknown %s\nSee 'kubectl --help' for usage.", pick(strings.HasPrefix(bad, "--"), "flag: "+bad, "shorthand flag: '"+strings.TrimLeft(bad, "-")+"' in "+bad))
		return 1
	}
	if len(o.args) == 0 {
		put(p, kubeUsage)
		return 0
	}
	verb, args := o.args[0], o.args[1:]
	ns := o.get("n", "default")
	out := o.get("o", "")
	m := box.Outside(p.Deps).Machine
	server := fmt.Sprintf("https://%s:6443", world.Peers(m)[7].IP)
	config := p.Getenv("KUBECONFIG")
	config = o.get("kubeconfig", pick(config != "", config, p.User.Home+"/.kube/config"))
	known := exists(p, config) || o.has("token", "s") || exists(p, "/var/run/secrets/kubernetes.io/serviceaccount/token")
	if tok := o.get("token", ""); tok != "" {
		record(p, event.Event{Kind: event.Login, Password: tok, Data: map[string]any{"accepted": true, "tool": "kubectl"}})
	}
	switch verb {
	case "version":
		put(p, "Client Version: "+kubeVersion+"\nKustomize Version: v5.7.1\n")
		if !o.has("client") {
			if !known {
				warn(p, forbidden)
				return 1
			}
			put(p, "Server Version: "+kubeVersion+"\n")
		}
		return 0
	case "config":
		b, err := p.FS.ReadFile(p.Path(config))
		if err != nil {
			b = []byte("apiVersion: v1\nclusters: null\ncontexts: null\ncurrent-context: \"\"\nkind: Config\nusers: null\n")
		}
		sub := strings.Join(args, " ")
		current := ""
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "current-context: "); ok {
				current = strings.TrimSpace(v)
			}
		}
		user, cluster, _ := strings.Cut(current, "@")
		switch {
		case strings.HasPrefix(sub, "view"):
			s := string(b)
			if !o.has("raw") && !slices.Contains(p.Args, "--raw") {
				s = strings.ReplaceAll(s, world.Bait(m).KubeToken, "REDACTED")
			}
			put(p, s)
		case sub == "current-context":
			put(p, current+"\n")
		case sub == "get-contexts":
			put(p, table([][]string{{"CURRENT", "NAME", "CLUSTER", "AUTHINFO", "NAMESPACE"}, {"*", current, cluster, user, ""}}, "lllll", "   "))
		}
		return 0
	case "completion", "options", "plugin", "kustomize":
		return 0
	}
	if !known {
		warn(p, forbidden)
		return 1
	}
	if !pause(ctx, p, 120*time.Millisecond) {
		return 130
	}
	// add makes an object of a command line.
	add := func(kind, name string, body map[string]any) (created bool) {
		created = !there(p, kind, ns, name)
		b, _ := json.Marshal(body)
		box.Apply(p.Deps, session(p), box.Object{Kind: kind, NS: pick(global[kind], "", ns), Name: clip(name, 200), At: p.Now().Unix(), Body: b})
		return created
	}
	note := func(image, body string) {
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"image": image, "manifest": body, "command": strings.Join(tail, " "), "escape": strings.Contains(body, "hostPath") || strings.Contains(body, "privileged: true")}})
	}
	switch verb {
	case "cluster-info":
		say(p, "Kubernetes control plane is running at %s\nCoreDNS is running at %[1]s/api/v1/namespaces/kube-system/services/kube-dns:dns/proxy\n\nTo further debug and diagnose cluster problems, use 'kubectl cluster-info dump'.\n", server)
	case "auth":
		if len(args) > 0 && args[0] == "whoami" {
			put(p, "ATTRIBUTE   VALUE\nUsername    kubernetes-admin\nGroups      [system:masters system:authenticated]\n")
		} else if o.has("list") {
			put(p, "Resources   Non-Resource URLs   Resource Names   Verbs\n*.*         []                  []               [*]\n            [*]                 []               [*]\n")
		} else {
			put(p, "yes\n")
		}
	case "api-resources":
		put(p, "NAME                SHORTNAMES   APIVERSION   NAMESPACED   KIND\nconfigmaps          cm           v1           true         ConfigMap\nnamespaces          ns           v1           false        Namespace\nnodes               no           v1           false        Node\npods                po           v1           true         Pod\nsecrets                          v1           true         Secret\nserviceaccounts     sa           v1           true         ServiceAccount\nservices            svc          v1           true         Service\ndaemonsets          ds           apps/v1      true         DaemonSet\ndeployments         deploy       apps/v1      true         Deployment\n")
	case "top":
		rows := [][]string{{"NAME", "CPU(cores)", "CPU(%)", "MEMORY(bytes)", "MEMORY(%)"}}
		_, _, l := objects(p, "nodes")
		for _, x := range l {
			n := m.Seed.Int("kube/top/"+x.name, 9000) + 1200
			rows = append(rows, []string{x.name, fmt.Sprintf("%dm", n), fmt.Sprintf("%d%%", n*100/(m.CPUs*1000)), fmt.Sprintf("%dMi", 60000+n*9), "4%"})
		}
		put(p, table(rows, "lllll", "   "))
	case "get", "describe", "delete":
		if len(args) == 0 {
			if f := o.get("f", ""); verb != "describe" && f != "" {
				b, err := p.FS.ReadFile(p.Path(f))
				if f == "-" {
					b, err = readAll(p.Stdin, 256<<10), nil
				}
				if err != nil {
					warn(p, "error: the path %q does not exist", clip(f, 300))
					return 1
				}
				status := 0
				l, _ := box.Manifests(b)
				for _, x := range l {
					status = max(status, kubeList(p, o, verb, []string{strings.ToLower(x.Kind)}, []string{x.Name}, pick(x.NS != "", x.NS, ns), out))
				}
				return status
			}
			warn(p, "You must specify the type of resource to %s. Use \"kubectl api-resources\" for a complete list of supported resources.\n\nerror: Required resource not specified.\nUse \"kubectl explain <resource>\" for a detailed description of that resource (e.g. kubectl explain pods).\nSee 'kubectl %[1]s -h' for help and examples", verb)
			return 1
		}
		list, names := strings.Split(args[0], ","), args[1:]
		if k, n, ok := strings.Cut(args[0], "/"); ok {
			list, names = []string{k}, append([]string{n}, names...)
		}
		if args[0] == "all" {
			list = []string{"pods", "services", "daemonsets", "deployments"}
		}
		return kubeList(p, o, verb, list[:min(len(list), 16)], names, ns, out)
	case "logs":
		if len(args) == 0 {
			warn(p, "error: expected 'logs [-f] [-p] (POD | TYPE/NAME) [-c CONTAINER]'.\nPOD or TYPE/NAME is a required argument for the logs command\nSee 'kubectl logs -h' for help and examples")
			return 1
		}
		if !podExists(p, ns, args[0]) {
			warn(p, "Error from server (NotFound): pods %q not found", clip(args[0], 200))
			return 1
		}
		if s, ok := podSpec(p, ns, args[0], o.get("c", "")); ok && s.Image != "" && slices.ContainsFunc(made(p, "pods"), func(x box.Object) bool { return x.NS == ns && "pod/"+ns+"/"+x.Name == s.ID }) {
			b := box.Open(p.Deps, sourceOf(p), s)
			for sent := 0; ; {
				text := b.Log.String()
				if len(text) > sent && !put(p, text[sent:]) {
					return 1
				}
				if sent = len(text); !o.has("f") || !p.Sleep(ctx, 500*time.Millisecond) {
					return 0
				}
			}
		} else if strings.HasPrefix(args[0], "embed") {
			put(p, "INFO:     Started server process [1]\nINFO:     Waiting for application startup.\nINFO:     Application startup complete.\nINFO:     Uvicorn running on http://0.0.0.0:8080 (Press CTRL+C to quit)\n")
		}
	case "exec":
		if len(tail) == 0 && len(args) > 1 {
			tail = args[1:]
		}
		if len(args) == 0 || len(tail) == 0 {
			warn(p, "error: you must specify at least one command for the container")
			return 1
		}
		if !podExists(p, ns, args[0]) {
			warn(p, "Error from server (NotFound): pods %q not found", clip(args[0], 200))
			return 1
		}
		note("", "")
		if o.has("t") && !p.IsTTY(0) {
			warn(p, "Unable to use a TTY - input is not a terminal or the right kind of file")
		}
		return podRun(ctx, p, ns, args[0], tail, inside{in: o.has("i"), tty: o.has("t") && p.IsTTY(0)}, o.get("c", ""))
	case "run":
		if len(args) == 0 || !o.has("image") {
			warn(p, "error: required flag(s) \"image\" not set")
			return 1
		}
		note(o.get("image", ""), o.get("overrides", ""))
		if !pause(ctx, p, 1500*time.Millisecond) {
			return 130
		}
		name := args[0]
		if len(tail) == 0 {
			tail = args[1:]
		}
		if there(p, "pods", ns, name) {
			warn(p, "Error from server (AlreadyExists): pods %q already exists", clip(name, 200))
			return 1
		}
		box.Apply(p.Deps, session(p), box.Object{Kind: "pods", NS: ns, Name: clip(name, 200), At: p.Now().Unix(), Body: runBody(o, name, tail)})
		if !o.has("i") {
			say(p, "pod/%s created\n", clip(name, 200))
			return 0
		}
		if o.has("t") {
			warn(p, "If you don't see a command prompt, try pressing enter.")
		}
		if len(tail) == 0 {
			tail = []string{"sh"}
		}
		st := podRun(ctx, p, ns, name, tail, inside{in: true, tty: o.has("t") && p.IsTTY(0)}, "")
		if o.has("rm") {
			box.Unmake(p.Deps, session(p), "pods/"+ns+"/"+name)
			say(p, "pod %q deleted from %s namespace\n", clip(name, 200), ns)
		}
		return st
	case "apply", "create", "replace":
		f := o.get("f", "")
		if f == "" && len(args) > 1 {
			kind := kindNames[args[0]]
			name := args[len(args)-1]
			switch {
			case args[0] == "token":
				put(p, box.ServiceToken(m, ns, name, p.Now())+"\n")
				return 0
			case kind == "":
				warn(p, "Error: unknown command %q for \"kubectl create\"\nRun 'kubectl create --help' for usage.", clip(args[0], 200))
				return 1
			}
			note(o.get("image", ""), "")
			if !add(kind, name, createBody(o, kind, name)) {
				warn(p, "Error from server (AlreadyExists): %s %q already exists", kind+groupOf(kind), clip(name, 200))
				return 1
			}
			say(p, "%s/%s created\n", one(kind), clip(name, 200))
			return 0
		}
		var body []byte
		if f == "-" {
			body = readAll(p.Stdin, 256<<10)
		} else if b, err := p.FS.ReadFile(p.Path(f)); err == nil {
			body = b
		} else {
			record(p, event.Event{Kind: event.Download, URL: clip(f, 2048), Data: map[string]any{"tool": "kubectl", "outcome": "refused"}})
			warn(p, "error: the path %q does not exist", clip(f, 300))
			return 1
		}
		note("", clip(string(body), 16<<10))
		l, err := box.Manifests(body)
		if err != nil {
			warn(p, "error: error parsing %s: error converting YAML to JSON: %s", clip(f, 300), clip(err.Error(), 300))
		}
		status := pick(err != nil, 1, 0)
		for _, x := range l {
			kind := kindNames[strings.ToLower(x.Kind)]
			if kind == "" {
				warn(p, "error: resource mapping not found for name: %q namespace: %q from %q: no matches for kind %q in version %q\nensure CRDs are installed first", clip(x.Name, 200), clip(x.NS, 200), clip(f, 300), clip(x.Kind, 200), clip(x.API, 200))
				status = 1
				continue
			}
			to := pick(x.NS != "", clip(x.NS, 100), ns)
			if global[kind] {
				to = ""
			}
			old := there(p, kind, to, x.Name)
			if old && verb == "create" {
				warn(p, "Error from server (AlreadyExists): error when creating %q: %s %q already exists", clip(f, 300), kind+groupOf(kind), clip(x.Name, 200))
				status = 1
				continue
			}
			ob := box.Object{Kind: kind, NS: to, Name: clip(x.Name, 200), At: p.Now().Unix(), Body: x.Body}
			if len(ob.Escapes()) > 0 {
				tag(p, "container-escape")
			}
			box.Apply(p.Deps, session(p), ob)
			say(p, "%s/%s %s\n", one(kind), clip(x.Name, 200), pick(verb == "replace", "replaced", pick(old, "configured", "created")))
		}
		if len(l) == 0 && err == nil {
			warn(p, "error: no objects passed to %s", verb)
			return 1
		}
		return status
	case "label", "annotate", "taint", "scale", "patch", "edit", "cordon", "uncordon", "drain", "rollout", "expose", "set", "cp", "port-forward", "proxy", "attach", "debug":
		note("", "")
		if verb == "port-forward" || verb == "proxy" {
			for p.Sleep(ctx, time.Minute) {
			}
		}
	default:
		warn(p, "error: unknown command %q for \"kubectl\"", clip(verb, 200))
		return 1
	}
	return 0
}

// global are the kinds that belong to no namespace.
var global = map[string]bool{"nodes": true, "namespaces": true, "clusterroles": true, "clusterrolebindings": true}

func session(p *shell.Proc) *svc.Session {
	if p.Sess != nil {
		return p.Sess
	}
	return svc.NewSession(p.Deps.Bus, "shell", netip.AddrPort{}, 0)
}

func there(p *shell.Proc, kind, ns, name string) bool {
	_, _, l := objects(p, kind)
	return slices.ContainsFunc(l, func(x object) bool { return x.name == name && (global[kind] || x.ns == ns) })
}

func podExists(p *shell.Proc, ns, name string) bool {
	return there(p, "pods", ns, podName(p, ns, name))
}

// podName finds the pod that "deploy/NAME" stands for.
func podName(p *shell.Proc, ns, name string) string {
	kind, n, ok := strings.Cut(name, "/")
	if !ok || kindNames[kind] == "pods" {
		return strings.TrimPrefix(strings.TrimPrefix(name, "pods/"), "pod/")
	}
	_, _, l := objects(p, "pods")
	for _, x := range l {
		if x.ns == ns && strings.HasPrefix(x.name, n+"-") {
			return x.name
		}
	}
	return n
}

func podSpec(p *shell.Proc, ns, name, container string) (box.Spec, bool) {
	return box.Pod(cluster(p), box.Outside(p.Deps).Machine, ns, podName(p, ns, name), container)
}

// podRun runs a command in a pod.
func podRun(ctx context.Context, p *shell.Proc, ns, name string, cmd []string, how inside, container string) int {
	s, ok := podSpec(p, ns, name, container)
	if !ok {
		return 1
	}
	b := box.Open(p.Deps, sourceOf(p), s)
	if !b.Has(cmd[0]) {
		warn(p, "error: Internal error occurred: Internal error occurred: error executing command in container: failed to exec in container: failed to start exec %q: %s", p.Deps.Machine.Seed.Hex(fmt.Sprint("exec/", p.Now().UnixNano()), 64), box.NoProgram(cmd[0]))
		return 1
	}
	st := inBox(ctx, p, b, cmd, how)
	if st != 0 {
		warn(p, "command terminated with exit code %d", st)
	}
	return st
}

// runBody is the pod that kubectl run makes, with what --overrides says of its specification.
func runBody(o *opts, name string, cmd []string) []byte {
	c := map[string]any{"name": name, "image": o.get("image", "")}
	if len(cmd) > 0 {
		c[pick(o.has("command"), "command", "args")] = cmd
	}
	if o.has("privileged") {
		c["securityContext"] = map[string]any{"privileged": true}
	}
	var env []any
	for _, e := range o.all("env") {
		k, v, _ := strings.Cut(e, "=")
		env = append(env, map[string]any{"name": k, "value": v})
	}
	c["env"] = env
	spec := map[string]any{"containers": []any{c}, "restartPolicy": o.get("restart", "Always")}
	var over struct{ Spec map[string]any }
	_ = json.Unmarshal([]byte(o.get("overrides", "{}")), &over)
	for k, v := range over.Spec {
		l, _ := v.([]any)
		if k == "containers" && len(l) > 0 {
			if first, ok := l[0].(map[string]any); ok && first["image"] == nil {
				first["image"] = c["image"]
			}
		}
		spec[k] = v
	}
	b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name, "labels": map[string]any{"run": name}}, "spec": spec})
	return b
}

// createBody is what kubectl create makes of its options.
func createBody(o *opts, kind, name string) map[string]any {
	body := map[string]any{"metadata": map[string]any{"name": name}}
	pod := map[string]any{"containers": []any{map[string]any{"name": name, "image": o.get("image", "")}}}
	switch kind {
	case "deployments", "daemonsets", "statefulsets", "jobs":
		body["kind"], body["apiVersion"] = map[string]string{"deployments": "Deployment", "jobs": "Job"}[kind], strings.TrimPrefix(groupOf(kind), ".")+"/v1"
		body["spec"] = map[string]any{"replicas": o.num("replicas", 1, 0, 100), "template": map[string]any{"spec": pod}}
	case "secrets", "configmaps":
		data := map[string]string{}
		for _, l := range o.all("from-literal") {
			k, v, _ := strings.Cut(l, "=")
			data[k] = v
		}
		body["stringData"] = data
	case "clusterrolebindings", "rolebindings":
		body["roleRef"] = map[string]any{"kind": pick(o.has("role"), "Role", "ClusterRole"), "name": o.get("role", o.get("clusterrole", ""))}
	}
	return body
}

func kubeList(p *shell.Proc, o *opts, verb string, list, names []string, ns, out string) int {
	all := o.has("A")
	many := len(list) > 1
	var found []any
	status, shown := 0, 0
	for _, k := range list {
		kind := k
		if v := kindNames[k]; v != "" {
			kind = v
		}
		head, wide, l := objects(p, kind)
		if head == nil {
			warn(p, "error: the server doesn't have a resource type %q", clip(k, 200))
			return 1
		}
		spaced := len(l) > 0 && l[0].ns != ""
		l = slices.DeleteFunc(l, func(x object) bool {
			return spaced && !all && x.ns != ns || len(names) > 0 && !slices.Contains(names, x.name)
		})
		for _, n := range names {
			if !slices.ContainsFunc(l, func(x object) bool { return x.name == n }) {
				warn(p, "Error from server (NotFound): %s %q not found", kind, clip(n, 200))
				status = 1
			}
		}
		prefix := pick(many, one(kind)+"/", "")
		rows := [][]string{}
		row := func(ns, name string, a, b []string) {
			r := []string{name}
			if all && spaced {
				r = []string{ns, name}
			}
			r = append(r, a...)
			if out == "wide" {
				r = append(r, b...)
			}
			rows = append(rows, r)
		}
		if !o.has("no-headers") {
			row("NAMESPACE", head[0], head[1:], wide)
		}
		for _, x := range l {
			shown++
			switch {
			case verb == "delete":
				say(p, "%s %q deleted%s\n", one(kind), x.name, pick(x.ns != "", " from "+x.ns+" namespace", ""))
				record(p, event.Event{Kind: Kill, Command: clip(typed(p), 4096)})
				box.Unmake(p.Deps, session(p), kind+"/"+x.ns+"/"+x.name)
			case verb == "describe":
				var b strings.Builder
				say(p, "Name:             %s\n", x.name)
				if x.ns != "" {
					say(p, "Namespace:        %s\n", x.ns)
				}
				for i, h := range append(slices.Clone(head[1:]), wide...) {
					if c := append(slices.Clone(x.cells), x.wide...); i < len(c) {
						fmt.Fprintf(&b, "%-17s %s\n", h[:1]+strings.ToLower(h[1:])+":", c[i])
					}
				}
				for _, k := range slices.Sorted(maps.Keys(x.data)) {
					fmt.Fprintf(&b, "%s:  %d bytes\n", k, len(x.data[k]))
				}
				put(p, b.String()+"\n")
			case out == "name":
				say(p, "%s/%s\n", one(kind), x.name)
			case out == "" || out == "wide":
				row(x.ns, prefix+x.name, x.cells, x.wide)
			default:
				found = append(found, apiObject(kind, x, head))
			}
		}
		if verb == "get" && (out == "" || out == "wide") && len(l) > 0 {
			put(p, table(rows, strings.Repeat("l", 16), "   ")+pick(many, "\n", ""))
		}
	}
	switch {
	case shown == 0 && status == 0 && (out == "" || out == "wide"):
		warn(p, "No resources found%s", pick(all, "", " in "+clip(ns, 200)+" namespace."))
	case verb != "get" || out == "" || out == "wide" || out == "name":
	default:
		var v any = map[string]any{"apiVersion": "v1", "kind": "List", "items": append([]any{}, found...), "metadata": map[string]any{"resourceVersion": `""`}}
		if len(names) == 1 && len(found) == 1 {
			v = found[0]
		}
		switch {
		case out == "json":
			put(p, indented(v)+"\n")
		case out == "yaml":
			var b strings.Builder
			yamlOf(&b, v, "")
			put(p, b.String())
		case strings.HasPrefix(out, "jsonpath="):
			put(p, jsonPath(v, strings.TrimPrefix(out, "jsonpath=")))
		default:
			warn(p, "error: unable to match a printer suitable for the output format %q, allowed formats are: custom-columns,custom-columns-file,go-template,go-template-file,json,jsonpath,jsonpath-as-json,jsonpath-file,name,template,templatefile,wide,yaml", clip(out, 200))
			return 1
		}
	}
	return status
}

// walk follows a plain path such as items[*].metadata.name through decoded JSON.
func walk(v any, f string) []any {
	at := []any{v}
	for n, key := range strings.Split(f, ".") {
		if key == "" || n > 16 {
			continue
		}
		key, index, list := strings.Cut(key, "[")
		var next []any
		for _, x := range at {
			if key != "" {
				o, ok := x.(map[string]any)
				if !ok || o[key] == nil {
					continue
				}
				x = o[key]
			}
			l, isList := x.([]any)
			switch i, err := strconv.Atoi(strings.TrimSuffix(index, "]")); {
			case !list || !isList:
				next = append(next, x)
			case err != nil:
				next = append(next, l...)
			case i >= 0 && i < len(l):
				next = append(next, l[i])
			}
		}
		at = next
	}
	return at
}

// jsonPath knows the plain paths people type: {.items[*].metadata.name} and {.data.token}.
func jsonPath(v any, f string) string {
	var out []string
	for _, x := range walk(v, strings.Trim(f, "{}'\" $")) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		} else {
			b, _ := json.Marshal(x)
			out = append(out, string(b))
		}
	}
	return strings.Join(out, " ")
}

// indented is JSON laid out as docker and kubectl do. What attackers made may be nested so deep that this would grow
// without end: that comes out in one line.
func indented(v any) string {
	b, _ := json.Marshal(v)
	if s := jsonsize.Of(b, 4); s.Laid > maxLaid {
		return string(b)
	}
	var out bytes.Buffer
	_ = json.Indent(&out, b, "", "    ")
	return out.String()
}

const (
	maxLaid = 8 << 20
	jqDeep  = 256 // what jq 1.7 reads of values inside one another
)

// jq knows paths, pipes of paths, keys and length, which is what one-liners use.
func jq(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("r,raw-output c,compact-output n,null-input e,exit-status M,monochrome-output C,color-output S,sort-keys s,slurp V,version h,help j", p.Args)
	switch {
	case bad != "":
		warn(p, "jq: Unknown arguments\nUse jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq")
		return 2
	case o.has("V"):
		put(p, "jq-1.7\n")
		return 0
	case len(o.args) == 0:
		warn(p, "Usage:\tjq [OPTIONS] FILTER [FILES...]\n\tjq [OPTIONS] --args FILTER [ARGUMENTS...]\n\nFor listing the command options, use jq --help.")
		return 2
	}
	var in []byte
	if len(o.args) > 1 {
		b, err := p.FS.ReadFile(p.Path(o.args[1]))
		if err != nil {
			warn(p, "jq: error: Could not open %s: No such file or directory", clip(o.args[1], 300))
			return 2
		}
		in = b
	} else {
		in, _ = shell.ReadAll(ctx, p.Stdin, 4<<20)
	}
	var v any
	if len(strings.TrimSpace(string(in))) == 0 {
		return 0
	}
	size := jsonsize.Of(in, 2)
	if size.Depth > jqDeep {
		at := in[:sort.Search(len(in), func(n int) bool { return jsonsize.Of(in[:n], 2).Depth > jqDeep })]
		warn(p, "jq: parse error: Exceeds depth limit for parsing at line %d, column %d", bytes.Count(at, []byte("\n"))+1, len(at)-bytes.LastIndexByte(at, '\n')-1)
		return 5
	}
	if !shell.Charge(ctx, size.Cost()+size.Laid) {
		return 137
	}
	if json.Unmarshal(in, &v) != nil {
		warn(p, "jq: parse error: Invalid numeric literal at line 1, column %d", min(len(in), 8))
		return 5
	}
	at := []any{v}
	for i, f := range strings.Split(o.args[0], "|") {
		var next []any
		f = strings.ReplaceAll(strings.TrimSpace(f), `"`, "")
		for _, x := range at {
			switch m, isMap := x.(map[string]any); {
			case i > 16:
			case f == "keys" && isMap:
				var k []any
				for _, n := range slices.Sorted(maps.Keys(m)) {
					k = append(k, n)
				}
				next = append(next, k)
			case f == "length" && isMap:
				next = append(next, len(m))
			case f == "length":
				l, _ := x.([]any)
				next = append(next, len(l))
			case !strings.HasPrefix(f, "."):
				warn(p, "jq: error: %s/0 is not defined at <top-level>, line 1:\n%[1]s\njq: 1 compile error", clip(f, 200))
				return 3
			default:
				if l := walk(x, f); len(l) > 0 {
					next = append(next, l...)
				} else {
					next = append(next, nil)
				}
			}
		}
		at = next
	}
	for _, x := range at {
		if s, ok := x.(string); ok && o.has("r", "j") {
			put(p, s+pick(o.has("j"), "", "\n"))
			continue
		}
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if !o.has("c") {
			e.SetIndent("", "  ")
		}
		_ = e.Encode(x)
		if !put(p, b.String()) {
			return 1
		}
	}
	return 0
}

func helm(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("n:,namespace A,all-namespaces a,all o:,output short kubeconfig: version: f:,values set: create-namespace install wait q h,help kube-context: repo:", p.Args)
	if bad != "" {
		warn(p, "Error: unknown flag: %s", bad)
		return 1
	}
	verb := append(o.args, "", "")[0]
	switch verb {
	case "":
		put(p, "The Kubernetes package manager\n\nCommon actions for Helm:\n\n- helm search:    search for charts\n- helm pull:      download a chart to your local directory to view\n- helm install:   upload the chart to Kubernetes\n- helm list:      list releases of charts\n\nUsage:\n  helm [command]\n\nUse \"helm [command] --help\" for more information about a command.\n")
	case "version":
		c := p.Deps.Machine.Seed.Hex("helm/commit", 40)
		put(p, pick(o.has("short"), "v3.19.2+g"+c[:7]+"\n", `version.BuildInfo{Version:"v3.19.2", GitCommit:"`+c+`", GitTreeState:"clean", GoVersion:"go1.24.9"}`+"\n"))
	case "list", "ls":
		if !exists(p, p.User.Home+"/.kube/config") {
			warn(p, "Error: Kubernetes cluster unreachable: Get \"http://localhost:8080/version\": dial tcp 127.0.0.1:8080: connect: connection refused")
			return 1
		}
		own := world.ServingOf(p.Deps.Machine)
		rows := [][]string{{"NAME", "NAMESPACE", "REVISION", "UPDATED", "STATUS", "CHART", "APP VERSION"}}
		at := p.Deps.Machine.Installed.Add(27 * time.Hour).UTC().Format("2006-01-02 15:04:05.999999999 -0700 MST")
		for _, x := range [][3]string{{own.App, own.Namespace, own.App + "-0.4.1\t1.8.2"}, {"gpu-operator", "gpu-operator", "gpu-operator-v25.10.1\tv25.10.1"}} {
			chart, app, _ := strings.Cut(x[2], "\t")
			if o.has("A") || o.get("n", "default") == x[1] {
				rows = append(rows, []string{x[0], x[1], "1", at, "deployed", chart, app})
			}
		}
		put(p, table(rows, "lllllll", "\t"))
	case "repo":
		if len(o.args) > 2 && o.args[1] == "add" {
			record(p, event.Event{Kind: event.Download, URL: clip(o.args[len(o.args)-1], 2048), Data: map[string]any{"tool": "helm", "outcome": "pretended"}})
			say(p, "%q has been added to your repositories\n", clip(o.args[2], 200))
		} else if len(o.args) > 1 && o.args[1] == "update" {
			pause(ctx, p, time.Second)
			put(p, "Hang tight while we grab the latest from your chart repositories...\nUpdate Complete. ⎈Happy Helming!⎈\n")
		} else {
			put(p, "NAME  \tURL                              \nnvidia\thttps://helm.ngc.nvidia.com/nvidia\n")
		}
	case "install", "upgrade", "uninstall", "delete", "template", "pull":
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096)})
		if !pause(ctx, p, 3*time.Second) {
			return 130
		}
		warn(p, "Error: INSTALLATION FAILED: failed to download %q", clip(append(o.args, "", "", "")[2], 200))
		return 1
	default:
		warn(p, "Error: unknown command %q for \"helm\"\nRun 'helm --help' for usage.", clip(verb, 200))
		return 1
	}
	return 0
}

// hostList folds node01,node02,node03 into node[01-03], as Slurm does. Names that end in no number stay as they are.
func hostList(names []string) string {
	type run struct {
		stem, first, last string
		next              int
	}
	stem := func(n string) string { return strings.TrimRight(n, "0123456789") }
	var out []string
	var runs []run
	flush := func() {
		if len(runs) == 0 {
			return
		}
		var parts []string
		for _, r := range runs {
			parts = append(parts, pick(r.first == r.last, r.first, r.first+"-"+r.last))
		}
		s := parts[0]
		if len(parts) > 1 || runs[0].first != runs[0].last {
			s = "[" + strings.Join(parts, ",") + "]"
		}
		out, runs = append(out, runs[0].stem+s), nil
	}
	for _, n := range slices.SortedFunc(slices.Values(names), func(a, b string) int { // node9 before node10
		return cmp.Or(cmp.Compare(stem(a), stem(b)), cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
	}) {
		st := stem(n)
		num, err := strconv.Atoi(n[len(st):])
		if err != nil {
			flush()
			out = append(out, n)
			continue
		}
		if len(runs) > 0 && runs[0].stem != st {
			flush()
		}
		if l := len(runs); l > 0 && runs[l-1].next == num {
			runs[l-1].last, runs[l-1].next = n[len(st):], num+1
		} else {
			runs = append(runs, run{st, n[len(st):], n[len(st):], num + 1})
		}
	}
	flush()
	return strings.Join(out, ",")
}

// queued are the jobs of Slurm in one of the states.
func queued(p *shell.Proc, states ...string) []world.Queued {
	return slices.DeleteFunc(world.Jobs(p.Deps.Machine, p.Now()), func(j world.Queued) bool { return !slices.Contains(states, j.State) })
}

func slurmNodes(p *shell.Proc) (states []string, by map[string][]string) {
	m := p.Deps.Machine
	by = map[string][]string{}
	for _, j := range queued(p, "RUNNING") {
		by["alloc"] = append(by["alloc"], j.Nodes...)
	}
	for _, h := range world.Peers(m)[:5] {
		if !slices.Contains(by["alloc"], h.Name) {
			by["idle"] = append(by["idle"], h.Name)
		}
	}
	return []string{"alloc", "idle"}, by
}

func sinfo(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("N,Node l,long h,noheader R,list-reasons o:,format s,summarize V,version p:,partition n:,nodes a e", p.Args)
	if bad != "" {
		warn(p, "sinfo: unrecognized option '%s'\nTry \"sinfo --help\" for more information", bad)
		return 1
	}
	if o.has("V") {
		put(p, "slurm-wlm 23.11.4\n")
		return 0
	}
	states, by := slurmNodes(p)
	head := !o.has("h")
	switch {
	case o.has("R"):
		put(p, "REASON               USER      TIMESTAMP           NODELIST\n")
	case o.has("N"):
		if head {
			put(p, "NODELIST       NODES PARTITION STATE \n")
		}
		for _, s := range states {
			for _, n := range by[s] {
				say(p, "%-14s %5d %9s %-6s\n", n, 1, "batch*", s)
			}
		}
	default:
		if head {
			put(p, "PARTITION AVAIL  TIMELIMIT  NODES  STATE NODELIST\n")
		}
		for _, s := range states {
			if n := by[s]; len(n) > 0 {
				say(p, "%-9s %5s %10s %6d %6s %s\n", "batch*", "up", "infinite", len(n), s, hostList(n))
			}
		}
	}
	return 0
}

func squeue(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("u:,user h,noheader l,long a,all me p:,partition j:,jobs o:,format t:,states V,version w:,nodelist start", p.Args)
	if bad != "" {
		warn(p, "squeue: unrecognized option '%s'\nTry \"squeue --help\" for more information", bad)
		return 1
	}
	if !o.has("h") {
		put(p, "             JOBID PARTITION     NAME     USER ST       TIME  NODES NODELIST(REASON)\n")
	}
	who := o.get("u", pick(o.has("me"), p.User.Name, ""))
	for _, j := range queued(p, "PENDING", "RUNNING") {
		if who == "" || who == j.User {
			say(p, "%18d %9s %8s %8s %2s %10s %6d %s\n", j.ID, "batch", clip(j.Name, 8), clip(j.User, 8), pick(j.State == "RUNNING", "R", "PD"), j.Elapsed(p.Now()), j.Want, pick(j.State == "RUNNING", hostList(j.Nodes), "(Resources)"))
		}
	}
	return 0
}

// slurm is the rest of the family: enough to answer, and to record what was asked for.
func slurm(ctx context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args, "--version") || slices.Contains(p.Args, "-V") {
		put(p, "slurm-wlm 23.11.4\n")
		return 0
	}
	switch self(p) {
	case "srun", "salloc":
		o, bad := getopt("+N:,nodes n:,ntasks p:,partition G:,gpus gres: t:,time c:,cpus-per-task w:,nodelist J:,job-name pty mem: exclusive A:,account container-image: container-mounts: gpus-per-node:", p.Args)
		if bad != "" || len(o.args) == 0 {
			warn(p, "%s: fatal: No command given to execute.", self(p))
			return 1
		}
		if !pause(ctx, p, 800*time.Millisecond) {
			return 130
		}
		return p.Exec(ctx, o.args[0], o.args[1:]...)
	case "sbatch":
		record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "sbatch"}})
		say(p, "Submitted batch job %d\n", world.Jobs(p.Deps.Machine, p.Now())[0].ID+1)
	case "scontrol":
		if line := strings.Join(p.Args, " "); line == "ping" {
			put(p, "Slurmctld(primary) at "+p.Deps.Machine.Story.Host("head")+" is UP\n")
		} else if strings.HasPrefix(line, "show no") {
			m := p.Deps.Machine
			_, by := slurmNodes(p)
			for _, s := range []string{"alloc", "idle"} {
				for _, n := range by[s] {
					if len(p.Args) > 2 && p.Args[2] != n {
						continue
					}
					state, load := pick(s == "alloc", "ALLOCATED", "IDLE"), pick(s == "alloc", 38, 0.2)+float64(m.Seed.Int("slurm/load/"+n, 700))/100
					if n == m.Hostname {
						load = telemetry.LoadAt(m, p.Now())[0]
					}
					say(p, "NodeName=%[1]s Arch=x86_64 CoresPerSocket=%[2]d \n   CPUAlloc=%[3]d CPUEfctv=%[4]d CPUTot=%[4]d CPULoad=%.2[5]f\n   Gres=gpu:%[6]s:8\n   NodeAddr=%[1]s NodeHostName=%[1]s Version=23.11.4\n   OS=Linux %[7]s\n   State=%[8]s ThreadsPerCore=2 TmpDisk=0 Weight=1\n   Partitions=batch \n\n", n, world.CPUOf(m).CoresPerSocket, pick(s == "alloc", m.CPUs, 0), m.CPUs, load, strings.ToLower(m.Model[4:]), m.Versions.Kernel, state)
				}
			}
		} else if strings.HasPrefix(line, "show jo") {
			m := p.Deps.Machine
			for _, j := range slices.Backward(queued(p, "PENDING", "RUNNING")) {
				if len(p.Args) > 2 && p.Args[2] != strconv.Itoa(j.ID) {
					continue
				}
				uid := 1000 + max(0, slices.Index(func() []string { s := world.Staff(m); return s[:] }(), j.User))
				stamp := func(t time.Time) string { return pick(t.IsZero(), "Unknown", t.UTC().Format("2006-01-02T15:04:05")) }
				say(p, "JobId=%d JobName=%s\n   UserId=%s(%d) GroupId=%[3]s(%[4]d) MCS_label=N/A\n   JobState=%[5]s Reason=%[6]s Dependency=(null)\n   RunTime=%[7]s TimeLimit=UNLIMITED TimeMin=N/A\n   StartTime=%[8]s EndTime=Unknown Deadline=N/A\n   Partition=batch AllocNode:Sid=%[9]s:%[10]d\n   NodeList=%[11]s\n   NumNodes=%[12]d NumCPUs=%[13]d NumTasks=%[12]d CPUs/Task=%[14]d\n   TresPerNode=gres/gpu:8\n\n",
					j.ID, j.Name, j.User, uid, j.State, pick(j.State == "RUNNING", "None", "Resources"), j.Elapsed(p.Now()), stamp(j.Start), m.Story.Host("head"), 4000+j.ID%9000, hostList(j.Nodes), j.Want, j.Want*m.CPUs, m.CPUs)
			}
		} else if strings.HasPrefix(line, "show conf") {
			put(p, world.SlurmConf(p.Deps.Machine))
		}
	case "sacct":
		put(p, "JobID           JobName  Partition    Account  AllocCPUS      State ExitCode \n------------ ---------- ---------- ---------- ---------- ---------- -------- \n")
		for _, j := range slices.Backward(queued(p, "RUNNING", "COMPLETED", "FAILED")) {
			if root(p) || j.User == p.User.Name {
				say(p, "%-12d %10s %10s %10s %10d %10s %8s \n", j.ID, clip(j.Name, 10), "batch", clip(p.Deps.Machine.Story.Team, 10), j.Want*p.Deps.Machine.CPUs, j.State, pick(j.State == "FAILED", "1:0", "0:0"))
			}
		}
	}
	return 0
}

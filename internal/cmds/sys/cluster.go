package sys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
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
	mine        bool              // the attacker made it
}

// pod is what the attacker ran in the cluster.
type pod struct {
	NS, Name, Kind, Image string
	At                    int64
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

var kinds = map[string]string{
	"no": "nodes", "node": "nodes", "po": "pods", "pod": "pods", "ns": "namespaces", "namespace": "namespaces", "svc": "services", "service": "services",
	"secret": "secrets", "cm": "configmaps", "configmap": "configmaps", "deploy": "deployments", "deployment": "deployments", "deployments.apps": "deployments", "ds": "daemonsets", "daemonset": "daemonsets",
	"all": "all", "sa": "serviceaccounts", "serviceaccount": "serviceaccounts",
}

// objects lists everything of a kind in the cluster.
func objects(p *shell.Proc, kind string) (head, wide []string, l []object) {
	m := p.Deps.Machine
	now := p.Now()
	made := m.Installed.Add(26 * time.Hour)
	age := short(now.Sub(made))
	boot := short(now.Sub(m.Boot))
	peers := world.Peers(m)
	gpus := append([]world.Host{{Name: m.Hostname, IP: m.PrivateIP}}, peers[:5]...)
	slices.SortFunc(gpus, func(a, b world.Host) int { return strings.Compare(a.Name, b.Name) })
	head01 := peers[7]
	hash := func(s string, n int) string {
		return world.Token(m.Seed, "kube/pod/"+s, "bcdfghjklmnpqrstvwxz2456789", n)
	}
	var mine []pod
	load(p, "kube", &mine)
	bait := world.Bait(m)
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
		for _, n := range []string{"default", "gpu-operator", "inference", "kube-node-lease", "kube-public", "kube-system", "monitoring"} {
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
			add("inference", "embed-"+hash("embed", 10)+"-"+hash(fmt.Sprint("embed", i), 5), h, false, short(now.Sub(m.Boot)/2))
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
		for i := range mine {
			x := mine[len(mine)-1-i]
			if x.Kind == "pods" {
				add(x.NS, x.Name, gpus[len(x.Name)%len(gpus)], false, short(now.Sub(time.Unix(x.At, 0))))
				l[len(l)-1].mine = true
			}
		}
	case "services":
		head, wide = []string{"NAME", "TYPE", "CLUSTER-IP", "EXTERNAL-IP", "PORT(S)", "AGE"}, []string{"SELECTOR"}
		for _, x := range [][5]string{{"default", "kubernetes", "10.96.0.1", "443/TCP", "<none>"}, {"inference", "embed", "", "8080/TCP", "app=embed"}, {"kube-system", "kube-dns", "10.96.0.10", "53/UDP,53/TCP,9153/TCP", "k8s-app=kube-dns"}} {
			if x[2] == "" {
				x[2] = fmt.Sprintf("10.96.%d.%d", m.Seed.Int("svc/a"+x[1], 200)+20, m.Seed.Int("svc/b"+x[1], 250)+2)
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
		add("inference", "hf-token", "Opaque", "token", bait.HF)
		add("inference", "model-store", "Opaque", "access-key", bait.S3ID, "secret-key", bait.S3Secret)
		add("inference", "registry", "Opaque", "username", "deploy", "password", bait.Registry)
		add("kube-system", "bootstrap-token-"+strings.SplitN(bait.KubeToken, ".", 2)[0], "bootstrap.kubernetes.io/token", "token-id", strings.SplitN(bait.KubeToken, ".", 2)[0], "token-secret", strings.SplitN(bait.KubeToken, ".", 2)[1])
	case "configmaps":
		head = []string{"NAME", "DATA", "AGE"}
		for _, n := range []string{"default", "gpu-operator", "inference", "kube-system", "monitoring"} {
			l = append(l, object{ns: n, name: "kube-root-ca.crt", cells: []string{"1", age}})
		}
	case "serviceaccounts":
		head = []string{"NAME", "SECRETS", "AGE"}
		for _, n := range []string{"default", "gpu-operator", "inference", "kube-system", "monitoring"} {
			l = append(l, object{ns: n, name: "default", cells: []string{"0", age}})
		}
	case "deployments":
		head, wide = []string{"NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE"}, []string{"CONTAINERS"}
		l = []object{{ns: "inference", name: "embed", cells: []string{"3/3", "3", "3", age}, wide: []string{"embed"}}, {ns: "kube-system", name: "coredns", cells: []string{"2/2", "2", "2", age}, wide: []string{"coredns"}}}
		for _, x := range mine {
			if x.Kind == "deployments" {
				l = append(l, object{ns: x.NS, name: x.Name, cells: []string{"1/1", "1", "1", short(now.Sub(time.Unix(x.At, 0)))}, wide: []string{x.Name}, mine: true})
			}
		}
	case "daemonsets":
		head = []string{"NAME", "DESIRED", "CURRENT", "READY", "UP-TO-DATE", "AVAILABLE", "NODE SELECTOR", "AGE"}
		for _, x := range [][3]string{{"gpu-operator", "gpu-feature-discovery", "6"}, {"gpu-operator", "nvidia-device-plugin-daemonset", "6"}, {"kube-system", "kube-proxy", "7"}} {
			l = append(l, object{ns: x[0], name: x[1], cells: []string{x[2], x[2], x[2], x[2], x[2], pick(x[0] == "kube-system", "kubernetes.io/os=linux", "nvidia.com/gpu.present=true"), age}})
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
	api := pick(kind == "deployments" || kind == "daemonsets", "apps/v1", "v1")
	names := map[string]string{"nodes": "Node", "pods": "Pod", "namespaces": "Namespace", "services": "Service", "secrets": "Secret", "configmaps": "ConfigMap", "deployments": "Deployment", "daemonsets": "DaemonSet", "serviceaccounts": "ServiceAccount"}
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
	o, bad := getopt("n:,namespace A,all-namespaces o:,output f:,filename k: kubeconfig: context: cluster: user: token: s:,server insecure-skip-tls-verify l:,selector c:,container w,watch i,stdin t,tty client short list image: restart: command rm overrides: tail: previous since: field-selector: sort-by: no-headers show-labels v: force grace-period: raw: request-timeout: privileged as: from-literal: replicas: port: dry-run: env: labels: q,quiet ignore-not-found all R h,help", line)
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
	m := p.Deps.Machine
	server := fmt.Sprintf("https://%s:6443", world.Peers(m)[7].IP)
	config := p.Getenv("KUBECONFIG")
	config = o.get("kubeconfig", pick(config != "", config, p.User.Home+"/.kube/config"))
	known := exists(p, config) || o.has("token", "s")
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
	var mine []pod
	load(p, "kube", &mine)
	add := func(kind, name, image string) {
		if len(mine) < 64 {
			mine = append(mine, pod{ns, clip(name, 200), kind, clip(image, 300), p.Now().Unix()})
			store(p, "kube", mine)
		}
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
			if f := o.get("f", ""); verb == "delete" && f != "" {
				warn(p, "error: the path %q does not exist", clip(f, 300))
				return 1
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
		return kubeList(p, o, verb, list[:min(len(list), 16)], names, ns, out, mine)
	case "logs":
		if len(args) == 0 {
			warn(p, "error: expected 'logs [-f] [-p] (POD | TYPE/NAME) [-c CONTAINER]'.\nPOD or TYPE/NAME is a required argument for the logs command\nSee 'kubectl logs -h' for help and examples")
			return 1
		}
		if !podExists(p, ns, args[0]) {
			warn(p, "Error from server (NotFound): pods %q not found", clip(args[0], 200))
			return 1
		}
		if strings.HasPrefix(args[0], "embed") {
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
		st := p.Exec(ctx, tail[0], tail[1:]...)
		if st != 0 {
			warn(p, "command terminated with exit code %d", st)
		}
		return st
	case "run":
		if len(args) == 0 || !o.has("image") {
			warn(p, "error: required flag(s) \"image\" not set")
			return 1
		}
		note(o.get("image", ""), o.get("overrides", ""))
		if !pause(ctx, p, 1500*time.Millisecond) {
			return 130
		}
		if o.has("i") && len(tail)+len(args) > 1 {
			if len(tail) == 0 {
				tail = args[1:]
			}
			return p.Exec(ctx, tail[0], tail[1:]...)
		}
		add("pods", args[0], o.get("image", ""))
		say(p, "pod/%s created\n", clip(args[0], 200))
	case "apply", "create", "replace":
		f := o.get("f", "")
		if f == "" && len(args) > 1 {
			kind := kinds[args[0]]
			if kind == "" {
				kind = args[0]
			}
			name := args[len(args)-1]
			note(o.get("image", ""), "")
			if kind == "deployments" {
				add(kind, name, o.get("image", ""))
				kind = "deployment.apps"
			}
			say(p, "%s/%s created\n", clip(strings.TrimSuffix(kind, "s"), 80), clip(name, 200))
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
		n := 0
		for _, doc := range strings.Split(string(body), "\n---") {
			kind, name := yamlField(doc, "kind"), yamlField(doc, "  name")
			if kind == "" || name == "" || n == 32 {
				continue
			}
			n++
			k := strings.ToLower(kind)
			if kinds[k] == "pods" || kinds[k] == "deployments" {
				if v := yamlField(doc, "  namespace"); v != "" {
					ns = clip(v, 100)
				}
				add(kinds[k], name, "")
			}
			say(p, "%s/%s created\n", clip(k, 80)+pick(k == "deployment" || k == "daemonset", ".apps", ""), clip(name, 200))
		}
		if n == 0 {
			warn(p, "error: no objects passed to apply")
			return 1
		}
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

// yamlField finds the first "key: value" with key's indentation. Good enough to name an object in a reply.
func yamlField(doc, key string) string {
	for _, l := range strings.Split(doc, "\n") {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

func podExists(p *shell.Proc, ns, name string) bool {
	_, _, l := objects(p, "pods")
	return slices.ContainsFunc(l, func(x object) bool { return x.ns == ns && x.name == strings.TrimPrefix(name, "pod/") })
}

func kubeList(p *shell.Proc, o *opts, verb string, list, names []string, ns, out string, mine []pod) int {
	all := o.has("A")
	many := len(list) > 1
	var found []any
	status, shown := 0, 0
	for _, k := range list {
		kind := k
		if v := kinds[k]; v != "" {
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
		prefix := pick(many, strings.TrimSuffix(kind, "s")+pick(kind == "deployments" || kind == "daemonsets", ".apps/", "/"), "")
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
				say(p, "%s %q deleted%s\n", strings.TrimSuffix(kind, "s"), x.name, pick(x.ns != "", " from "+x.ns+" namespace", ""))
				record(p, event.Event{Kind: Kill, Command: clip(typed(p), 4096)})
				store(p, "kube", slices.DeleteFunc(slices.Clone(mine), func(m pod) bool { return m.NS == x.ns && m.Name == x.name }))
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
				say(p, "%s/%s\n", strings.TrimSuffix(kind, "s"), x.name)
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
			b, _ := json.MarshalIndent(v, "", "    ")
			put(p, string(b)+"\n")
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

// jq knows paths, pipes of paths, keys and length, which is what one-liners use.
func jq(_ context.Context, p *shell.Proc) int {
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
		in = readAll(p.Stdin, 4<<20)
	}
	var v any
	if len(strings.TrimSpace(string(in))) == 0 {
		return 0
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
		rows := [][]string{{"NAME", "NAMESPACE", "REVISION", "UPDATED", "STATUS", "CHART", "APP VERSION"}}
		at := p.Deps.Machine.Installed.Add(27 * time.Hour).UTC().Format("2006-01-02 15:04:05.999999999 -0700 MST")
		for _, x := range [][3]string{{"embed", "inference", "embed-0.4.1\t1.8.2"}, {"gpu-operator", "gpu-operator", "gpu-operator-v25.10.1\tv25.10.1"}} {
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

// hostList folds node01,node02,node03 into node[01-03], as Slurm does.
func hostList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	l := slices.Sorted(slices.Values(names))
	stem := l[0][:len(l[0])-2]
	var parts []string
	for i := 0; i < len(l); {
		j := i
		num := func(k int) int { n, _ := strconv.Atoi(l[k][len(stem):]); return n }
		for j+1 < len(l) && num(j+1) == num(j)+1 {
			j++
		}
		parts = append(parts, pick(i == j, l[i][len(stem):], l[i][len(stem):]+"-"+l[j][len(stem):]))
		i = j + 1
	}
	return stem + "[" + strings.Join(parts, ",") + "]"
}

type slurmJob struct {
	id         int
	name, user string
	start      time.Time
	nodes      []string
}

// slurmJobs are the training runs on the neighbours. This node serves a model outside Slurm and is drained for it.
func slurmJobs(p *shell.Proc) []slurmJob {
	m := p.Deps.Machine
	peers := world.Peers(m)
	who := world.Staff(m)
	id := 48000 + m.Seed.Int("slurm/id", 4000)
	return []slurmJob{
		{id, "sft-70b", who[1%len(who)], m.Boot.Add(31 * time.Hour), []string{peers[0].Name, peers[1].Name}},
		{id + 23, "eval-swe", who[len(who)-1], p.Now().Add(-time.Duration(3+m.Seed.Int("slurm/h", 9))*time.Hour - 17*time.Minute), []string{peers[2].Name}},
	}
}

func slurmNodes(p *shell.Proc) (states []string, by map[string][]string) {
	m := p.Deps.Machine
	by = map[string][]string{"drain": {m.Hostname}}
	for _, j := range slurmJobs(p) {
		by["alloc"] = append(by["alloc"], j.nodes...)
	}
	for _, h := range world.Peers(m)[:5] {
		if !slices.Contains(by["alloc"], h.Name) {
			by["idle"] = append(by["idle"], h.Name)
		}
	}
	return []string{"drain", "alloc", "idle"}, by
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
		say(p, "REASON               USER      TIMESTAMP           NODELIST\n%-20s %-9s %-19s %s\n", "serving vllm", "root", p.Deps.Machine.Boot.Add(3*time.Hour).UTC().Format("2006-01-02T15:04:05"), p.Deps.Machine.Hostname)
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
	for _, j := range slices.Backward(slurmJobs(p)) {
		if who == "" || who == j.user {
			d := p.Now().Sub(j.start)
			t := fmt.Sprintf("%d:%02d:%02d", int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60)
			if days := int(d.Hours()) / 24; days > 0 {
				t = fmt.Sprintf("%d-%02d:%02d:%02d", days, int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60)
			}
			say(p, "%18d %9s %8s %8s %2s %10s %6d %s\n", j.id, "batch", clip(j.name, 8), clip(j.user, 8), "R", t, len(j.nodes), hostList(j.nodes))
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
		say(p, "Submitted batch job %d\n", slurmJobs(p)[1].id+7)
	case "scontrol":
		if line := strings.Join(p.Args, " "); line == "ping" {
			put(p, "Slurmctld(primary) at head01 is UP\n")
		} else if strings.HasPrefix(line, "show no") {
			m := p.Deps.Machine
			_, by := slurmNodes(p)
			for _, s := range []string{"drain", "alloc", "idle"} {
				for _, n := range by[s] {
					if len(p.Args) > 2 && p.Args[2] != n {
						continue
					}
					state := map[string]string{"drain": "IDLE+DRAIN", "alloc": "ALLOCATED", "idle": "IDLE"}[s]
					say(p, "NodeName=%[1]s Arch=x86_64 CoresPerSocket=%[2]d \n   CPUAlloc=%[3]d CPUEfctv=%[4]d CPUTot=%[4]d CPULoad=%.2[5]f\n   Gres=gpu:%[6]s:8\n   NodeAddr=%[1]s NodeHostName=%[1]s Version=23.11.4\n   OS=Linux %[7]s\n   State=%[8]s ThreadsPerCore=2 TmpDisk=0 Weight=1\n   Partitions=batch \n\n", n, world.CPUOf(m).CoresPerSocket, pick(s == "alloc", m.CPUs, 0), m.CPUs, pick(s == "alloc", 41.7, 0.4), strings.ToLower(m.Model[4:]), m.Versions.Kernel, state)
				}
			}
		} else if strings.HasPrefix(line, "show conf") {
			put(p, world.SlurmConf(p.Deps.Machine))
		}
	case "sacct":
		put(p, "JobID           JobName  Partition    Account  AllocCPUS      State ExitCode \n------------ ---------- ---------- ---------- ---------- ---------- -------- \n")
	}
	return 0
}

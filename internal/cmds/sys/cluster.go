package sys

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	api "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

func init() {
	bin(kubectl, "kubectl")
	bin(helm, "helm")
	bin(sinfo, "sinfo")
	bin(squeue, "squeue")
	bin(slurm, "srun", "sbatch", "scancel", "scontrol", "sacct", "salloc")
}

const (
	kubeVersion = cluster.Version
	forbidden   = "The connection to the server localhost:8080 was refused - did you specify the right host or port?"
)

// kindOf finds a kind by what people call it. "all" is several, so it is none.
func kindOf(s string) (cluster.Resource, bool) { return cluster.Named(s) }

// one is the name of a single object of a kind, with its group.
func one(x cluster.Resource) string { return x.Full(x.One) }

// made lists the objects of a kind that this source put in the cluster, here or through the API, newest first.
func made(p *shell.Proc, kind string) (l []box.Object) {
	for _, o := range slices.Backward(box.OpenCluster(home(p)).Made) {
		if o.Kind == kind {
			l = append(l, o)
		}
	}
	return l
}

// home is where the record of the cluster is kept: a pod sees the same one as the machine.
func home(p *shell.Proc) *vfs.Overlay {
	if box.Of(p.Deps) == nil {
		return p.FS.Overlay()
	}
	return box.Outside(p.Deps).Homes.For(shell.HomeKey(sourceOf(p)))
}

// view is the cluster as the source of the shell sees it.
func view(p *shell.Proc) cluster.View {
	return cluster.View{Machine: box.Outside(p.Deps).Machine, Now: p.Now(), Did: box.OpenCluster(home(p))}
}

// yamlOf writes an object the way kubectl does: sorted keys, two spaces, and lists no deeper than their names.
func yamlOf(b *strings.Builder, v any, indent string) {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			name := yamlWord(k, indent)
			switch x := v[k].(type) {
			case map[string]any:
				if len(x) == 0 {
					fmt.Fprintf(b, "%s%s: {}\n", indent, name)
					continue
				}
				fmt.Fprintf(b, "%s%s:\n", indent, name)
				yamlOf(b, x, indent+"  ")
			case []any:
				if len(x) == 0 {
					fmt.Fprintf(b, "%s%s: []\n", indent, name)
					continue
				}
				fmt.Fprintf(b, "%s%s:\n", indent, name)
				yamlOf(b, x, indent)
			default:
				fmt.Fprintf(b, "%s%s: %s\n", indent, name, yamlWord(x, indent))
			}
		}
	case []any:
		for _, x := range v {
			m, isMap := x.(map[string]any)
			if l, isList := x.([]any); len(m) == 0 && !isList || isList && len(l) == 0 {
				fmt.Fprintf(b, "%s- %s\n", indent, pick(isMap, "{}", pick(isList, "[]", yamlWord(x, indent))))
				continue
			}
			var in strings.Builder
			yamlOf(&in, x, indent+"  ")
			b.WriteString(indent + "- " + in.String()[len(indent)+2:])
		}
	}
}

// yamlWord is a value on its own, in quotes where it would be taken for something else.
func yamlWord(v any, indent string) string {
	s, ok := v.(string)
	if !ok {
		b, _ := json.Marshal(v)
		return string(b)
	}
	if strings.Contains(s, "\n") && !strings.ContainsAny(s, "\r\t\x00") && s[0] != ' ' && s[0] != '\n' {
		mark := pick(strings.HasSuffix(s, "\n"), "|", "|-")
		return mark + "\n" + indent + "  " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+indent+"  ")
	}
	b, err := yaml.Marshal(s)
	if err != nil || strings.Contains(strings.TrimSuffix(string(b), "\n"), "\n") {
		return strconv.Quote(s)
	}
	return strings.TrimSuffix(string(b), "\n")
}

const kubeUsage = "kubectl controls the Kubernetes cluster manager.\n\n Find more information at: https://kubernetes.io/docs/reference/kubectl/\n\nBasic Commands (Beginner):\n  create          Create a resource from a file or from stdin\n  expose          Take a replication controller, service, deployment or pod and expose it as a new Kubernetes service\n  run             Run a particular image on the cluster\n  set             Set specific features on objects\n\nBasic Commands (Intermediate):\n  explain         Get documentation for a resource\n  get             Display one or many resources\n  edit            Edit a resource on the server\n  delete          Delete resources by file names, stdin, resources and names, or by resources and label selector\n\nTroubleshooting and Debugging Commands:\n  describe        Show details of a specific resource or group of resources\n  logs            Print the logs for a container in a pod\n  exec            Execute a command in a container\n  auth            Inspect authorization\n\nUsage:\n  kubectl [flags] [options]\n\nUse \"kubectl <command> --help\" for more information about a given command.\nUse \"kubectl options\" for a list of global command-line options (applies to all commands).\n"

func kubectl(ctx context.Context, p *shell.Proc) int {
	line := p.Args
	var tail []string // after "--"
	if i := slices.Index(line, "--"); i >= 0 {
		line, tail = line[:i], line[i+1:]
	}
	o, bad := getopt("n:,namespace A,all-namespaces o:,output f:,filename k: kubeconfig: context: cluster: user: group: token: s:,server insecure-skip-tls-verify l:,selector c:,container w,watch i,stdin t,tty client short list image: restart: command rm overrides: tail: previous since: field-selector: sort-by: no-headers show-labels v: force grace-period: raw: request-timeout: privileged as: from-literal: replicas: port: dry-run: env: labels: clusterrole: role: serviceaccount: type: from-file: schedule: duration: q,quiet ignore-not-found all R h,help", line)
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
		user, name, _ := strings.Cut(current, "@")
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
			put(p, table([][]string{{"CURRENT", "NAME", "CLUSTER", "AUTHINFO", "NAMESPACE"}, {"*", current, name, user, ""}}, "lllll", "   "))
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
	add := func(x cluster.Resource, name string, body map[string]any) (created bool) {
		created = !there(p, x, ns, name)
		b, _ := json.Marshal(body)
		box.Apply(p.Deps, session(p), box.Object{Kind: x.Name, NS: pick(x.NS, ns, ""), Name: clip(name, 200), At: p.Now().Unix(), Body: b})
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
		rows := [][]string{{"NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND"}}
		for _, x := range kinds() {
			rows = append(rows, []string{x.Name, strings.Join(x.Short, ","), x.API(), strconv.FormatBool(x.NS), x.Kind})
		}
		put(p, table(rows, "lllll", "   "))
	case "top":
		rows := [][]string{{"NAME", "CPU(cores)", "CPU(%)", "MEMORY(bytes)", "MEMORY(%)"}}
		nodes, _ := kindOf("nodes")
		for _, x := range view(p).All(nodes, "") {
			n := m.Seed.Int("kube/top/"+x.Name, 9000) + 1200
			rows = append(rows, []string{x.Name, fmt.Sprintf("%dm", n), fmt.Sprintf("%d%%", n*100/(m.CPUs*1000)), fmt.Sprintf("%dMi", 60000+n*9), "4%"})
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
				l, _ := box.Manifests(ctx, b)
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
			list = nil
			for _, x := range kinds() {
				if slices.Contains(x.Categories, "all") {
					list = append(list, x.Full(x.Name))
				}
			}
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
		if podExists(p, ns, name) {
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
			kind, known := kindOf(args[0])
			name := args[len(args)-1]
			switch {
			case args[0] == "token":
				accounts, _ := kindOf("serviceaccounts")
				if !there(p, accounts, ns, name) {
					warn(p, "error: failed to create token: serviceaccounts %q not found", clip(name, 200))
					return 1
				}
				life, err := time.ParseDuration(o.get("duration", "1h"))
				if err != nil || life > 0 && life < 10*time.Minute {
					warn(p, "error: failed to create token: TokenRequest.authentication.k8s.io %q is invalid: spec.expirationSeconds: Invalid value: %d: may not specify a duration less than 10 minutes", "", int(life.Seconds()))
					return 1
				}
				put(p, box.ServiceToken(m, ns, name, p.Now(), min(max(life, 10*time.Minute), 1<<32*time.Second))+"\n")
				return 0
			case !known:
				warn(p, "Error: unknown command %q for \"kubectl create\"\nRun 'kubectl create --help' for usage.", clip(args[0], 200))
				return 1
			}
			note(o.get("image", ""), "")
			if !add(kind, name, createBody(o, kind, name)) {
				warn(p, "Error from server (AlreadyExists): %s %q already exists", kind.Full(kind.Name), clip(name, 200))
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
		l, err := box.Manifests(ctx, body)
		if err != nil {
			warn(p, "error: error parsing %s: error converting YAML to JSON: %s", clip(f, 300), clip(err.Error(), 300))
		}
		status := pick(err != nil, 1, 0)
		for _, x := range l {
			kind, known := kindOf(x.Kind)
			if !known || kind.API() != x.API {
				warn(p, "error: resource mapping not found for name: %q namespace: %q from %q: no matches for kind %q in version %q\nensure CRDs are installed first", clip(x.Name, 200), clip(x.NS, 200), clip(f, 300), clip(x.Kind, 200), clip(x.API, 200))
				status = 1
				continue
			}
			to := pick(x.NS != "", clip(x.NS, 100), ns)
			spaces, _ := kindOf("namespaces")
			if !kind.NS {
				to = ""
			} else if !there(p, spaces, "", to) {
				warn(p, "Error from server (NotFound): error when creating %q: namespaces %q not found", clip(f, 300), to)
				status = 1
				continue
			}
			old := there(p, kind, to, x.Name)
			if old && verb == "create" {
				warn(p, "Error from server (AlreadyExists): error when creating %q: %s %q already exists", clip(f, 300), kind.Full(kind.Name), clip(x.Name, 200))
				status = 1
				continue
			}
			body, _ := api.Parse(x.Body)
			in, _ := body.(api.O)
			if l := cluster.Wrong(kind, in); len(l) > 0 {
				warn(p, "The %s %q is invalid: %s", kind.Kind, clip(x.Name, 200), pick(len(l) == 1, "", "\n* ")+strings.Join(l, "\n* "))
				status = 1
				continue
			}
			ob := box.Object{Kind: kind.Name, NS: to, Name: clip(x.Name, 200), At: p.Now().Unix(), Body: x.Body}
			if len(ob.Escapes()) > 0 {
				tag(p, "container-escape")
			}
			if old && verb == "apply" && slices.ContainsFunc(made(p, ob.Kind), func(was box.Object) bool { return was.Key() == ob.Key() && bytes.Equal(was.Body, ob.Body) }) {
				say(p, "%s/%s unchanged\n", one(kind), clip(x.Name, 200))
				continue
			}
			box.Apply(p.Deps, session(p), ob)
			say(p, "%s/%s %s\n", one(kind), clip(x.Name, 200), pick(verb == "replace", "replaced", pick(old, "configured", "created")))
		}
		if len(l) == 0 && err == nil {
			warn(p, "error: no objects passed to %s", verb)
			return 1
		}
		return status
	case "cp":
		note("", "")
		return kubeCopy(p, ns, args, o.get("c", ""))
	case "label", "annotate", "taint", "scale", "patch", "edit", "cordon", "uncordon", "drain", "rollout", "expose", "set", "port-forward", "proxy", "attach", "debug":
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

// kinds are those of the API that one can do more with than create, and those, in the order of kubectl.
func kinds() []cluster.Resource {
	l := slices.Clone(cluster.Resources())
	slices.SortStableFunc(l, func(a, b cluster.Resource) int { return strings.Compare(a.Group, b.Group) })
	return l
}

func session(p *shell.Proc) *svc.Session {
	if p.Sess != nil {
		return p.Sess
	}
	return svc.NewSession(p.Deps.Bus, "shell", netip.AddrPort{}, 0)
}

func there(p *shell.Proc, x cluster.Resource, ns, name string) bool {
	_, ok := view(p).Get(x, pick(x.NS, ns, ""), name)
	return ok
}

func podExists(p *shell.Proc, ns, name string) bool {
	pods, _ := kindOf("pods")
	return there(p, pods, ns, podName(p, ns, name))
}

// podName finds the pod that "deploy/NAME" stands for.
func podName(p *shell.Proc, ns, name string) string {
	kind, n, ok := strings.Cut(name, "/")
	pods, _ := kindOf("pods")
	if x, _ := kindOf(kind); !ok || x.Name == "pods" {
		return strings.TrimPrefix(strings.TrimPrefix(name, "pods/"), "pod/")
	}
	for _, x := range view(p).All(pods, ns) {
		if strings.HasPrefix(x.Name, n+"-") {
			return x.Name
		}
	}
	return n
}

func podSpec(p *shell.Proc, ns, name, container string) (box.Spec, bool) {
	return box.Pod(home(p), box.Outside(p.Deps).Machine, ns, podName(p, ns, name), container)
}

// kubeCopy is kubectl cp, either way, which is tar at both ends.
func kubeCopy(p *shell.Proc, ns string, args []string, container string) int {
	if len(args) != 2 {
		warn(p, "error: source and destination are required")
		return 1
	}
	type end struct {
		b    *box.Box
		fs   *vfs.FS
		path string
	}
	at := func(s string) (e end, ok bool) {
		pod, file, in := strings.Cut(s, ":")
		if !in || strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") {
			return end{nil, p.FS, p.Path(s)}, true
		}
		ns := ns
		if a, b, two := strings.Cut(pod, "/"); two {
			ns, pod = a, b
		}
		spec, ok := podSpec(p, ns, pod, container)
		if !ok || !podExists(p, ns, pod) {
			warn(p, "Error from server (NotFound): pods %q not found", clip(pod, 200))
			return e, false
		}
		b := box.Open(p.Deps, sourceOf(p), spec)
		b.Sync(false)
		return end{b, b.FS(), vfs.Abs(b.Workdir(), file)}, true
	}
	from, ok := at(args[0])
	if !ok {
		return 1
	}
	to, ok := at(args[1])
	if !ok {
		return 1
	}
	if (from.b == nil) == (to.b == nil) {
		warn(p, "error: one of src or dest must be a local file specification")
		return 1
	}
	i, err := from.fs.Stat(from.path)
	if from.b == nil {
		if err != nil || !box.Copy(to.fs, to.path, from.fs, from.path) {
			warn(p, "error: %s doesn't exist in local filesystem", clip(from.path, 1000))
			return 1
		}
		to.b.Sync(true)
		return 0
	}
	_, asked, _ := strings.Cut(args[0], ":")
	if strings.HasPrefix(asked, "/") {
		warn(p, "tar: Removing leading `/' from member names")
	}
	if err != nil {
		warn(p, "tar: %s: Cannot stat: No such file or directory\ntar: Exiting with failure status due to previous errors\ncommand terminated with exit code 2", clip(asked, 1000))
		return 1
	}
	if d, err := p.FS.Stat(to.path); err == nil && d.Mode.IsDir() && !i.Mode.IsDir() {
		warn(p, "error: open %s: is a directory", clip(args[1], 1000))
		return 1
	}
	if !box.Copy(to.fs, to.path, from.fs, from.path) {
		return 1
	}
	return 0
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
	_ = jsonsize.Unmarshal([]byte(o.get("overrides", "{}")), &over)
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
func createBody(o *opts, x cluster.Resource, name string) map[string]any {
	body := map[string]any{"metadata": map[string]any{"name": name}}
	pod := map[string]any{"containers": []any{map[string]any{"name": name, "image": o.get("image", "")}}}
	body["kind"], body["apiVersion"] = x.Kind, x.API()
	labels := map[string]any{"app": name}
	switch x.Name {
	case "deployments":
		body["metadata"].(map[string]any)["labels"] = labels //nolint:forcetypeassert // it was made above
		body["spec"] = map[string]any{"replicas": o.num("replicas", 1, 0, 100), "selector": map[string]any{"matchLabels": labels}, "template": map[string]any{"metadata": map[string]any{"labels": labels}, "spec": pod}}
	case "jobs":
		pod["restartPolicy"] = "Never"
		body["spec"] = map[string]any{"template": map[string]any{"spec": pod}}
	case "secrets", "configmaps":
		data := map[string]string{}
		for _, l := range o.all("from-literal") {
			k, v, _ := strings.Cut(l, "=")
			data[k] = v
		}
		body["stringData"] = data
	case "clusterrolebindings", "rolebindings":
		const group = "rbac.authorization.k8s.io"
		var who []any
		for _, u := range o.all("user") {
			who = append(who, map[string]any{"kind": "User", "apiGroup": group, "name": u})
		}
		for _, g := range o.all("group") {
			who = append(who, map[string]any{"kind": "Group", "apiGroup": group, "name": g})
		}
		for _, a := range o.all("serviceaccount") {
			ns, n, _ := strings.Cut(a, ":")
			who = append(who, map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": n})
		}
		body["subjects"] = who
		body["roleRef"] = map[string]any{"apiGroup": group, "kind": pick(o.has("role"), "Role", "ClusterRole"), "name": o.get("role", o.get("clusterrole", ""))}
	}
	return body
}

func kubeList(p *shell.Proc, o *opts, verb string, list, names []string, ns, out string) int {
	all := o.has("A")
	many := len(list) > 1
	var found []cluster.Obj
	status, shown := 0, 0
	v := view(p)
	for _, k := range list {
		kind, ok := kindOf(k)
		if !ok {
			warn(p, "error: the server doesn't have a resource type %q", clip(k, 200))
			return 1
		}
		if !kind.Can("l") {
			warn(p, "Error from server (MethodNotAllowed): the server does not allow this method on the requested resource")
			return 1
		}
		if kind.Name == "endpoints" && verb == "get" {
			warn(p, "Warning: v1 Endpoints is deprecated in v1.33+; use discovery.k8s.io/v1 EndpointSlice")
		}
		l := v.All(kind, pick(all || !kind.NS, "", ns))
		if want := o.get("l", ""); want != "" {
			l = cluster.Labelled(l, want)
		}
		if want := o.get("field-selector", ""); want != "" {
			l = cluster.Fielded(l, want)
		}
		if len(names) > 0 {
			l = slices.DeleteFunc(l, func(x cluster.Obj) bool { return !slices.Contains(names, x.Name) })
		}
		for _, n := range names {
			if !slices.ContainsFunc(l, func(x cluster.Obj) bool { return x.Name == n }) {
				if !o.has("ignore-not-found") {
					warn(p, "Error from server (NotFound): %s %q not found", kind.Full(kind.Name), clip(n, 200))
					status = 1
				}
			}
		}
		prefix := pick(many, one(kind)+"/", "")
		cols := slices.DeleteFunc(cluster.Columns(kind.Name), func(c cluster.Column) bool { return c.Wide && out != "wide" })
		rows := [][]string{}
		row := func(ns string, cell func(cluster.Column) string) {
			var r []string
			if all && kind.NS {
				r = append(r, ns)
			}
			for _, c := range cols {
				r = append(r, cell(c))
			}
			if o.has("show-labels") {
				r = append(r, cell(cluster.Labels))
			}
			rows = append(rows, r)
		}
		if !o.has("no-headers") {
			row("NAMESPACE", func(c cluster.Column) string { return strings.ToUpper(c.Name) })
		}
		for _, x := range l {
			shown++
			switch {
			case verb == "delete":
				say(p, "%s %q deleted%s\n", one(kind), x.Name, pick(x.NS != "", " from "+x.NS+" namespace", ""))
				record(p, event.Event{Kind: Kill, Command: clip(typed(p), 4096)})
				cluster.Delete(p.Deps, session(p), v, x)
			case verb == "describe":
				if shown > 1 {
					put(p, "\n\n")
				}
				put(p, v.Describe(x))
			case out == "name":
				say(p, "%s/%s\n", one(kind), x.Name)
			case out == "" || out == "wide":
				row(x.NS, func(c cluster.Column) string {
					s := fmt.Sprint(c.Cell(x, v.Now))
					return pick(c.Name == "Name", prefix+s, s)
				})
			default:
				found = append(found, x)
			}
		}
		if verb == "get" && (out == "" || out == "wide") && len(l) > 0 {
			put(p, pick(many && shown > len(l), "\n", "")+table(rows, strings.Repeat("l", 16), "   "))
		}
	}
	switch {
	case shown == 0 && status == 0 && (out == "" || out == "wide"):
		warn(p, "No resources found%s", pick(all, "", " in "+clip(ns, 200)+" namespace."))
	case verb != "get" || out == "" || out == "wide" || out == "name":
	default:
		items := []any{}
		for _, x := range found {
			var one any
			_ = json.Unmarshal([]byte(api.Compact.JSON(x.Obj)), &one)
			items = append(items, one)
		}
		var v any = map[string]any{"apiVersion": "v1", "kind": "List", "items": items, "metadata": map[string]any{"resourceVersion": ""}}
		if len(names) == 1 && len(items) == 1 {
			v = items[0]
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

const maxLaid = 8 << 20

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

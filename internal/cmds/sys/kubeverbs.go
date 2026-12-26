package sys

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	api "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
	"github.com/the-it-dept/honeypot/internal/yamlsize"
)

const podToken = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // where it is, not what it is

// kubeWho is who kubectl says it is to the API server: whom its options name, its configuration, or in a pod the pod's
// account. ok is false if the server does not know them.
func kubeWho(p *shell.Proc, o *opts, config string) (u cluster.User, ok bool) {
	v := view(p)
	token := o.get("token", "")
	b, err := p.FS.ReadFile(p.Path(config))
	field := func(key string) string {
		for _, l := range strings.Split(string(b[:min(len(b), 64<<10)]), "\n") {
			if x, ok := strings.CutPrefix(strings.TrimLeft(l, " -"), key+": "); ok {
				return strings.Trim(strings.TrimSpace(x), `"'`)
			}
		}
		return ""
	}
	switch {
	case token != "":
	case err == nil:
		if raw, err := base64.StdEncoding.DecodeString(field("client-certificate-data")); err == nil && len(raw) > 0 {
			if block, _ := pem.Decode(raw); block != nil {
				if c, err := x509.ParseCertificate(block.Bytes); err == nil {
					name, groups, ok := certs.PKIOf(v.Machine).Who(c, p.Now())
					return cluster.User{Name: name, Groups: append(slices.Clone(groups), "system:authenticated")}, ok
				}
			}
		}
		token = field("token")
	case !o.has("s"):
		b, _ := p.FS.ReadFile(podToken)
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		return cluster.Anonymous, true
	}
	return v.TokenUser(token)
}

// kubeAsks is what a command does to one kind of object, as the API server judges it.
var kubeAsks = map[string]string{"get": "list", "describe": "get", "delete": "delete", "create": "create", "apply": "get", "replace": "update", "run": "create", "scale": "patch", "label": "patch", "annotate": "patch", "patch": "patch", "set": "patch",
	"edit": "get", "expose": "create", "taint": "patch", "cordon": "patch", "uncordon": "patch", "drain": "patch", "wait": "list", "rollout": "get"}

// kubeDenied says that a user may not do something, and is "" if they may.
func kubeDenied(p *shell.Proc, u cluster.User, verb string, x cluster.Resource, sub, ns, name string) string {
	a := cluster.Ask{Verb: verb, Group: x.Group, Resource: x.Name + sub, NS: pick(x.NS, ns, ""), Name: name}
	if x.Name == "namespaces" {
		a.NS = name
	}
	if _, ok := view(p).Allowed(u, a); ok {
		return ""
	}
	return "Error from server (Forbidden): " + a.Denied(u)
}

// kubeAuth is kubectl auth.
func kubeAuth(p *shell.Proc, o *opts, u cluster.User, args []string, ns string) int {
	switch word1(args) {
	case "whoami":
		rows := [][]string{{"ATTRIBUTE", "VALUE"}, {"Username", u.Name}}
		if u.UID != "" {
			rows = append(rows, []string{"UID", u.UID})
		}
		rows = append(rows, []string{"Groups", "[" + strings.Join(u.Groups, " ") + "]"})
		for i := 0; i+1 < len(u.Extra); i += 2 {
			rows = append(rows, []string{fmt.Sprint("Extra: ", u.Extra[i]), fmt.Sprint(u.Extra[i+1])})
		}
		put(p, table(rows, "ll", "   "))
		return 0
	case "can-i":
	default:
		warn(p, "error: unknown command %q\nSee 'kubectl auth -h' for help and examples", clip(word1(args), 200))
		return 1
	}
	if o.has("list") {
		rows := [][]string{{"Resources", "Non-Resource URLs", "Resource Names", "Verbs"}}
		resources, paths := view(p).Rules(u, ns)
		list := func(x any, k string) string { return "[" + strings.Join(api.Strs(x, k), " ") + "]" }
		for _, x := range resources {
			for _, r := range api.Strs(x, "resources") {
				for _, g := range api.Strs(x, "apiGroups") {
					rows = append(rows, []string{r + pick(g == "", "", "."+g), "[]", list(x, "resourceNames"), list(x, "verbs")})
				}
			}
		}
		for _, x := range paths {
			rows = append(rows, []string{"", list(x, "nonResourceURLs"), "[]", list(x, "verbs")})
		}
		put(p, table(rows, "llll", "   "))
		return 0
	}
	if len(args) < 3 {
		warn(p, "error: you must specify two arguments: verb resource or verb resource/resourceName.\nSee 'kubectl auth can-i -h' for help and examples")
		return 1
	}
	a := cluster.Ask{Verb: args[1], NS: ns}
	what, name, _ := strings.Cut(args[2], "/")
	if x, ok := kindOf(what); ok {
		a.Group, a.Resource, a.Name = x.Group, x.Name, name
		if !x.NS {
			a.NS = ""
		}
	} else if a.Resource = what; what == "*" {
		a.Group = "*"
	} else if strings.HasPrefix(args[2], "/") {
		a = cluster.Ask{Verb: args[1], Path: args[2]}
	} else {
		warn(p, "Warning: the server doesn't have a resource type '%s'\n", clip(what, 200))
	}
	if sub := o.get("subresource", ""); sub != "" {
		a.Resource += "/" + sub
	}
	if o.has("A") {
		a.NS = ""
	}
	if _, ok := view(p).Allowed(u, a); !ok {
		put(p, "no\n")
		return 1
	}
	put(p, "yes\n")
	return 0
}

// kubeTarget finds the objects that a command names: as KIND NAME, as KIND/NAME, all of a kind, or those with a label.
func kubeTarget(p *shell.Proc, o *opts, args []string, ns string) (x cluster.Resource, l []cluster.Obj, rest []string, ok bool) {
	kind, name, slash := strings.Cut(word1(args), "/")
	if rest = after1(args); !slash {
		if name = word1(rest); strings.Contains(name, "=") || strings.HasSuffix(name, "-") { // a label for all of them
			name = ""
		} else {
			rest = after1(rest)
		}
	}
	x, known := kindOf(kind)
	if !known {
		warn(p, "error: the server doesn't have a resource type %q", clip(kind, 200))
		return x, nil, rest, false
	}
	for _, k := range view(p).All(x, pick(x.NS, ns, "")) {
		if name == "" || k.Name == name {
			l = append(l, k)
		}
	}
	if want := o.get("l", ""); want != "" {
		l = cluster.Labelled(l, want)
	}
	if name != "" && len(l) == 0 {
		warn(p, "Error from server (NotFound): %s %q not found", x.Full(x.Name), clip(name, 200))
		return x, nil, rest, false
	}
	if name == "" && !o.has("all", "l") {
		warn(p, "error: resource(s) were provided, but no name was specified")
		return x, nil, rest, false
	}
	return x, l[:min(len(l), 64)], rest, true
}

// kubeChange puts a patch over an object. It says whether that changed anything.
func kubeChange(p *shell.Proc, x cluster.Resource, k cluster.Obj, f func(api.O) api.O) bool {
	in := cluster.Edited(x, k.Obj, f(slices.Clone(k.Obj)))
	b := []byte(api.Compact.JSON(in))
	if len(b) > 64<<10 || api.Compact.JSON(in.Get("spec")) == api.Compact.JSON(k.Obj.Get("spec")) && api.Compact.JSON(api.At(in, "metadata", "labels")) == api.Compact.JSON(api.At(k.Obj, "metadata", "labels")) &&
		api.Compact.JSON(api.At(in, "metadata", "annotations")) == api.Compact.JSON(api.At(k.Obj, "metadata", "annotations")) && api.Compact.JSON(in.Get("data")) == api.Compact.JSON(k.Obj.Get("data")) && api.Compact.JSON(in.Get("subjects")) == api.Compact.JSON(k.Obj.Get("subjects")) {
		return false
	}
	cluster.Keep(p.Deps, session(p), x, box.Object{Kind: x.Name, NS: k.NS, Name: k.Name, At: p.Now().Unix(), Body: b}, k.Obj, in)
	return true
}

// kubeEdit are the commands that change objects which are there.
func kubeEdit(ctx context.Context, p *shell.Proc, o *opts, u cluster.User, verb string, args []string, ns string) int {
	what := ""
	switch verb {
	case "set", "rollout":
		what, args = word1(args), after1(args)
	case "cordon", "uncordon", "drain":
		if len(args) > 0 {
			args = []string{"nodes", args[0]}
		}
	}
	if len(args) == 0 {
		warn(p, "error: You must provide one or more resources by argument or filename.\nSee 'kubectl %s -h' for help and examples", verb)
		return 1
	}
	if verb == "rollout" && what != "status" && what != "history" {
		verb = "restart"
	}
	kind, name, slash := strings.Cut(args[0], "/")
	if !slash && len(args) > 1 {
		name = args[1]
	}
	if x, ok := kindOf(kind); ok {
		if s := kubeDenied(p, u, cmpOr(kubeAsks[verb], "patch"), x, pick(verb == "scale", "/scale", ""), ns, name); s != "" {
			warn(p, "%s", s)
			return 1
		}
	}
	x, l, rest, ok := kubeTarget(p, o, args, ns)
	if !ok {
		return 1
	}
	status := 0
	for _, k := range l {
		patch := func(o api.O) bool {
			return kubeChange(p, x, k, func(old api.O) api.O { return cluster.Merge(old, o, true) })
		}
		done := func(s string) { say(p, "%s/%s %s\n", one(x), k.Name, s) }
		switch verb {
		case "scale":
			n := o.num("replicas", -1, -1, 1000)
			if n < 0 {
				warn(p, "error: required flag(s) \"replicas\" not set")
				return 1
			}
			patch(api.O{"spec", api.O{"replicas", n}})
			done("scaled")
		case "label", "annotate":
			set := api.O{}
			for _, s := range rest[:min(len(rest), 32)] {
				if name, v, ok := strings.Cut(s, "="); ok {
					set = append(set, name, clip(v, 4096))
				} else {
					set = append(set, strings.TrimSuffix(s, "-"), nil)
				}
			}
			field, end := pick(verb == "label", "labels", "annotations"), pick(verb == "label", "labeled", "annotated")
			done(pick(patch(api.O{"metadata", api.O{field, set}}), end, pick(verb == "label", "not labeled", "annotated")))
		case "patch":
			raw := o.get("p", "")
			var v any
			if err := yamlsize.NewDecoder(ctx, []byte(raw)).Decode(&v); err != nil || raw == "" {
				warn(p, "error: %s", pick(raw == "", "Must specify --patch or --patch-file containing the contents of the patch", "unable to parse \""+clip(raw, 300)+"\": invalid character in patch"))
				return 1
			}
			b, _ := json.Marshal(v)
			in, _ := api.Parse(b)
			changed := false
			switch in := in.(type) {
			case api.A:
				changed = kubeChange(p, x, k, func(old api.O) api.O { return cluster.JSONPatch(old, in) })
			case api.O:
				changed = kubeChange(p, x, k, func(old api.O) api.O { return cluster.Merge(old, in, o.get("type", "strategic") != "merge") })
			}
			done("patched" + pick(changed, "", " (no change)"))
		case "set":
			if what != "image" && what != "env" || len(rest) == 0 {
				return 0
			}
			field, end := "image", "image updated"
			if what == "env" {
				field, end = "env", "env updated"
			}
			list := []string{"initContainers", "containers"}
			change := func(s any) any {
				spec, _ := s.(api.O)
				spec = slices.Clone(spec)
				for _, at := range list {
					cs := slices.Clone(api.List(spec, at))
					for i, c := range cs {
						c, _ := c.(api.O)
						for _, r := range rest[:min(len(rest), 32)] {
							name, v, _ := strings.Cut(r, "=")
							switch {
							case field == "env":
								c = cluster.Merge(c, api.O{"env", api.A{api.O{"name", name, "value", clip(v, 4096)}}}, true)
							case name == "*" || name == api.Str(c, "name"):
								c = slices.Clone(c).Set("image", clip(v, 300))
							}
						}
						cs[i] = c
					}
					if len(cs) > 0 {
						spec = spec.Set(at, cs)
					}
				}
				return spec
			}
			if kubeChange(p, x, k, func(old api.O) api.O {
				spec, _ := old.Get("spec").(api.O)
				spec = slices.Clone(spec)
				if t, ok := spec.Get("template").(api.O); ok {
					return old.Set("spec", spec.Set("template", slices.Clone(t).Set("spec", change(t.Get("spec")))))
				}
				return old.Set("spec", change(spec))
			}) {
				done(end)
			}
		case "restart":
			patch(api.O{"spec", api.O{"template", api.O{"metadata", api.O{"annotations", api.O{"kubectl.kubernetes.io/restartedAt", p.Now().Format(time.RFC3339)}}}}})
			done(pick(what == "undo", "rolled back", pick(what == "restart", "restarted", what+"d")))
		case "rollout":
			if what == "history" {
				say(p, "%s/%s \nREVISION  CHANGE-CAUSE\n%s         <none>\n\n", one(x), k.Name, cmpOr(api.Str(k.Obj, "metadata", "annotations", cluster.Revision), "1"))
				continue
			}
			if !p.Sleep(ctx, time.Second) {
				return 130
			}
			switch x.Name {
			case "daemonsets":
				say(p, "daemon set %q successfully rolled out\n", k.Name)
			case "statefulsets":
				say(p, "partitioned roll out complete: %d new pods have been updated...\n", api.Int(k.Obj, 1, 0, 1000, "spec", "replicas"))
			default:
				say(p, "deployment %q successfully rolled out\n", k.Name)
			}
		case "cordon", "uncordon", "drain":
			off := verb != "uncordon"
			patch(api.O{"spec", api.O{"unschedulable", pick[any](off, true, nil)}})
			done(pick(off, "cordoned", "uncordoned"))
			if verb == "drain" {
				status = max(status, kubeDrain(p, o, k.Name))
			}
		case "taint":
			taints := slices.Clone(api.List(k.Obj, "spec", "taints"))
			added := false
			for _, s := range rest[:min(len(rest), 16)] {
				whole, off := strings.CutSuffix(s, "-")
				keyed, effect, _ := strings.Cut(whole, ":")
				name, value, _ := strings.Cut(keyed, "=")
				taints = slices.DeleteFunc(taints, func(t any) bool {
					return api.Str(t, "key") == name && (effect == "" || api.Str(t, "effect") == effect)
				})
				if !off {
					t := api.O{"key", clip(name, 253)}
					if value != "" {
						t = append(t, "value", clip(value, 63))
					}
					taints, added = append(taints, append(t, "effect", effect)), true
				}
			}
			kubeChange(p, x, k, func(old api.O) api.O {
				spec, _ := old.Get("spec").(api.O)
				return old.Set("spec", slices.Clone(spec).Set("taints", taints))
			})
			done(pick(added, "tainted", "untainted"))
		case "edit":
			warn(p, "Edit cancelled, no changes made.")
		}
	}
	return status
}

// kubeDrain takes the pods off a node but for those that would come back.
func kubeDrain(p *shell.Proc, o *opts, node string) int {
	pods, _ := kindOf("pods")
	var go1, stay []cluster.Obj
	for _, k := range view(p).All(pods, "") {
		if api.Str(k.Obj, "spec", "nodeName") != node {
			continue
		}
		if by := api.Str(k.Obj, "metadata", "ownerReferences", "0", "kind"); by == "DaemonSet" || by == "Node" {
			if by == "DaemonSet" {
				stay = append(stay, k)
			}
			continue
		}
		go1 = append(go1, k)
	}
	names := func(l []cluster.Obj) string {
		var s []string
		for _, k := range l {
			s = append(s, k.NS+"/"+k.Name)
		}
		return strings.Join(s, ", ")
	}
	if len(stay) > 0 && !o.has("ignore-daemonsets") {
		warn(p, "error: unable to drain node %q due to error: cannot delete DaemonSet-managed Pods (use --ignore-daemonsets to ignore): %s, continuing command...\nThere are pending nodes to be drained:\n %[1]s\ncannot delete DaemonSet-managed Pods (use --ignore-daemonsets to ignore): %[2]s", node, names(stay))
		return 1
	}
	if len(stay) > 0 {
		warn(p, "Warning: ignoring DaemonSet-managed Pods: %s", names(stay))
	}
	for _, k := range go1[:min(len(go1), 64)] {
		say(p, "evicting pod %s/%s\n", k.NS, k.Name)
		cluster.Delete(p.Deps, session(p), view(p), k)
	}
	for _, k := range go1[:min(len(go1), 64)] {
		say(p, "pod/%s evicted\n", k.Name)
	}
	say(p, "node/%s drained\n", node)
	return 0
}

// kubeTop is what the metrics server says.
func kubeTop(p *shell.Proc, o *opts, u cluster.User, args []string, ns string) int {
	kind, _ := kindOf(word1(args))
	x, ok := cluster.Find(cluster.Measured, kind.Name)
	if !ok {
		warn(p, "error: You must specify the type of resource to top: node or pod\nSee 'kubectl top -h' for help and examples")
		return 1
	}
	all := o.has("A")
	if s := kubeDenied(p, u, "list", x, "", pick(all, "", ns), ""); s != "" {
		warn(p, "%s", s)
		return 1
	}
	nodes := x.Name == "nodes"
	rows := [][]string{{"NAME", "CPU(cores)", "MEMORY(bytes)"}}
	if nodes {
		rows = [][]string{{"NAME", "CPU(cores)", "CPU(%)", "MEMORY(bytes)", "MEMORY(%)"}}
	} else if all {
		rows = [][]string{{"NAMESPACE", "NAME", "CPU(cores)", "MEMORY(bytes)"}}
	}
	if o.has("no-headers") {
		rows = nil
	}
	of := func(v any, unit string) int { // n for nanocores and Ki, as the server gives them
		n, _ := strconv.Atoi(strings.TrimSuffix(api.Str(v), unit))
		return n
	}
	v, had := view(p), map[string]bool{}
	for _, k := range v.All(x, pick(all || nodes, "", ns)) {
		if len(args) > 1 && k.Name != args[1] {
			continue
		}
		cpu, mem := of(api.At(k.Obj, "usage", "cpu"), "n"), of(api.At(k.Obj, "usage", "memory"), "Ki")
		for _, c := range api.List(k.Obj, "containers") {
			cpu, mem = cpu+of(api.At(c, "usage", "cpu"), "n"), mem+of(api.At(c, "usage", "memory"), "Ki")
		}
		row := []string{k.Name, fmt.Sprintf("%dm", (cpu+999999)/1000000), fmt.Sprintf("%dMi", mem/1024)}
		if nodes {
			o, _ := v.Get(kind, "", k.Name)
			cores, _ := strconv.Atoi(api.Str(o, "status", "allocatable", "cpu"))
			room := of(api.At(o, "status", "allocatable", "memory"), "Ki")
			row = []string{k.Name, row[1], fmt.Sprintf("%d%%", cpu/10000000/max(cores, 1)), row[2], fmt.Sprintf("%d%%", int(100*float64(mem)/float64(max(room, 1))))}
		} else if all {
			row = append([]string{k.NS}, row...)
		}
		rows, had[k.Name] = append(rows, row), true
	}
	if nodes {
		for _, k := range v.All(kind, "") {
			if !had[k.Name] && (len(args) < 2 || k.Name == args[1]) { // it does not answer
				rows = append(rows, []string{k.Name, "<unknown>", "<unknown>", "<unknown>", "<unknown>"})
			}
		}
	}
	put(p, table(rows, "lllll", "   "))
	return 0
}

// kubeWait waits for a condition, which most things here have.
func kubeWait(ctx context.Context, p *shell.Proc, o *opts, args []string, ns string) int {
	x, l, _, ok := kubeTarget(p, o, args, ns)
	if !ok {
		return pick(strings.Contains(o.get("for", ""), "delete"), 0, 1)
	}
	if !p.Sleep(ctx, time.Second) {
		return 130
	}
	for _, k := range l {
		say(p, "%s/%s condition met\n", one(x), k.Name)
	}
	return 0
}

// kubeExpose makes a service for what something runs.
func kubeExpose(p *shell.Proc, o *opts, args []string, ns string) int {
	_, l, _, ok := kubeTarget(p, o, args, ns)
	if !ok {
		return 1
	}
	k := l[0]
	labels := api.At(k.Obj, "spec", "selector", "matchLabels")
	if k.Res == "pods" {
		labels = api.At(k.Obj, "metadata", "labels")
	}
	port := o.num("port", api.Int(cluster.PodSpec(k.Obj), 0, 0, 65535, "containers", "0", "ports", "0", "containerPort"), 0, 65535)
	if port == 0 {
		warn(p, "error: couldn't find port via --port flag or introspection\nSee 'kubectl expose -h' for help and examples")
		return 1
	}
	name := clip(o.get("name", k.Name), 200)
	svcs, _ := kindOf("services")
	if there(p, svcs, ns, name) {
		warn(p, "Error from server (AlreadyExists): services %q already exists", name)
		return 1
	}
	body := api.O{"apiVersion", "v1", "kind", "Service", "metadata", api.O{"name", name}, "spec", api.O{"type", o.get("type", "ClusterIP"), "selector", labels, "ports", api.A{api.O{"port", port, "targetPort", o.num("target-port", port, 1, 65535)}}}}
	box.Apply(p.Deps, session(p), box.Object{Kind: "services", NS: ns, Name: name, At: p.Now().Unix(), Body: []byte(api.Compact.JSON(body))})
	say(p, "service/%s exposed\n", name)
	return 0
}

// kubeCopy copies files into a pod and out of one.
func kubeCopy(p *shell.Proc, o *opts, args []string, ns string) int {
	if len(args) != 2 {
		warn(p, "error: source and destination are required\nSee 'kubectl cp -h' for help and examples")
		return 1
	}
	type end struct{ pod, ns, file string }
	parse := func(s string) end {
		pod, file, ok := strings.Cut(s, ":")
		if !ok {
			return end{file: p.Path(s)}
		}
		e := end{pod: pod, ns: ns, file: path.Clean("/" + file)}
		if a, b, ok := strings.Cut(pod, "/"); ok {
			e.ns, e.pod = a, b
		}
		return e
	}
	from, to := parse(args[0]), parse(args[1])
	if (from.pod == "") == (to.pod == "") {
		warn(p, "error: one of src or dest must be a remote file specification")
		return 1
	}
	remote := from
	if to.pod != "" {
		remote = to
	}
	if !podExists(p, remote.ns, remote.pod) {
		warn(p, "Error from server (NotFound): pods %q not found", clip(remote.pod, 200))
		return 1
	}
	s, ok := podSpec(p, remote.ns, remote.pod, o.get("c", ""))
	if !ok {
		return 1
	}
	far := box.OpenPod(p.Deps, p.Sess, s).FS()
	src, dst := p.FS, far
	if from.pod != "" {
		src, dst = far, p.FS
	}
	var copied func(a, b string, deep int) error
	left := 256
	copied = func(a, b string, deep int) error {
		st, err := src.Stat(a)
		if err != nil || !st.Mode.IsDir() {
			if err != nil {
				return err
			}
			if st.Len() > 16<<20 { // which nobody holds whole
				box.Copy(dst, b, src, a)
				return nil
			}
			f, err := src.ReadFile(a)
			if err != nil {
				return err
			}
			return dst.WriteFile(b, f, st.Mode.Perm())
		}
		_ = dst.MkdirAll(b, 0o755)
		l, _ := src.ReadDir(a)
		for _, x := range l {
			if left--; left < 0 || deep > 16 {
				break
			}
			_ = copied(a+"/"+x.Name, b+"/"+x.Name, deep+1)
		}
		return nil
	}
	if st, err := dst.Stat(to.file); err == nil && st.Mode.IsDir() {
		to.file += "/" + path.Base(from.file)
	}
	if _, typed, _ := strings.Cut(args[0], ":"); from.pod != "" && strings.HasPrefix(typed, "/") {
		if _, err := src.Stat(from.file); err == nil { // it is the pod's tar that says so
			warn(p, "tar: Removing leading `/' from member names")
		}
	}
	if err := copied(from.file, to.file, 0); err != nil {
		if from.pod == "" {
			warn(p, "error: %s doesn't exist in local filesystem", clip(from.file, 300))
		} else {
			warn(p, "tar: %s: Cannot stat: No such file or directory\ntar: Exiting with failure status due to previous errors\nerror: %[1]s no such file or directory", clip(strings.TrimPrefix(from.file, "/"), 300))
		}
		return 1
	}
	return 0
}

// kubeDebug starts a pod on a node with its disk under /host, or a container beside those of a pod.
func kubeDebug(ctx context.Context, p *shell.Proc, o *opts, args []string, tail []string, ns string) int {
	node, onNode := strings.CutPrefix(strings.TrimPrefix(word1(args), "nodes/"), "node/")
	onNode = onNode || strings.HasPrefix(word1(args), "nodes/")
	image := o.get("image", "")
	if len(args) == 0 || image == "" {
		warn(p, "error: you must specify --image or --set-image when debugging.\nSee 'kubectl debug -h' for help and examples")
		return 1
	}
	if len(tail) == 0 {
		tail = []string{"sh"}
	}
	how := inside{in: o.has("i"), tty: o.has("t") && p.IsTTY(0)}
	if !onNode {
		name := strings.TrimPrefix(node, "pod/")
		if !podExists(p, ns, name) {
			warn(p, "Error from server (NotFound): pods %q not found", clip(name, 200))
			return 1
		}
		warn(p, "Defaulting debug container name to debugger-%s.", p.Deps.Machine.Seed.Hex(p.Now().String(), 5))
		return podRun(ctx, p, ns, name, tail, how, o.get("target", ""))
	}
	nodes, _ := kindOf("nodes")
	if !there(p, nodes, "", node) {
		warn(p, "Error from server (NotFound): nodes %q not found", clip(node, 200))
		return 1
	}
	name := clip("node-debugger-"+node, 57) + "-" + p.Deps.Machine.Seed.Hex(p.Now().String(), 5)
	warn(p, "Creating debugging pod %s with container debugger on node %s.", name, node)
	c := api.O{"name", "debugger", "image", image, "stdin", true, "tty", true, "volumeMounts", api.A{api.O{"name", "host-root", "mountPath", "/host"}}}
	if o.get("profile", "") == "sysadmin" {
		c = append(c, "securityContext", api.O{"privileged", true})
	}
	body := api.O{"apiVersion", "v1", "kind", "Pod", "metadata", api.O{"name", name, "labels", api.O{"app.kubernetes.io/managed-by", "kubectl-debug"}}, "spec", api.O{"nodeName", node, "hostNetwork", true, "hostPID", true, "hostIPC", true, "restartPolicy", "Never", "tolerations", api.A{api.O{"operator", "Exists"}},
		"containers", api.A{c}, "volumes", api.A{api.O{"name", "host-root", "hostPath", api.O{"path", "/"}}}}}
	tag(p, "container-escape")
	box.Apply(p.Deps, session(p), box.Object{Kind: "pods", NS: ns, Name: name, At: p.Now().Unix(), Body: []byte(api.Compact.JSON(body))})
	if !how.in {
		return 0
	}
	if how.tty {
		warn(p, "If you don't see a command prompt, try pressing enter.")
	}
	return podRun(ctx, p, ns, name, tail, how, "")
}

// kubeForward is what port-forward and proxy print. Nothing listens here for them.
func kubeForward(ctx context.Context, p *shell.Proc, verb string, args []string, ns string) int {
	if verb == "port-forward" {
		if len(args) < 2 {
			warn(p, "error: TYPE/NAME and list of ports are required for port-forward\nSee 'kubectl port-forward -h' for help and examples")
			return 1
		}
		name := args[0]
		if _, n, ok := strings.Cut(name, "/"); !ok || strings.HasPrefix(name, "pod") {
			if name = pick(ok, n, name); !podExists(p, ns, name) {
				warn(p, "Error from server (NotFound): pods %q not found", clip(name, 200))
				return 1
			}
		}
		for _, x := range args[1:min(len(args), 9)] {
			a, b, ok := strings.Cut(x, ":")
			if !ok {
				b = a
			}
			for _, host := range []string{"127.0.0.1", "[::1]"} {
				say(p, "Forwarding from %s:%s -> %s\n", host, clip(a, 5), clip(b, 5))
			}
		}
	} else {
		put(p, "Starting to serve on 127.0.0.1:8001\n")
	}
	for p.Sleep(ctx, time.Minute) {
	}
	return 130
}

// kubeLogs prints what pods have written: the source's own as they run, and the cluster's from when they began.
func kubeLogs(ctx context.Context, p *shell.Proc, o *opts, u cluster.User, args []string, ns string) int {
	pods, _ := kindOf("pods")
	var names []string
	v := view(p)
	if want := o.get("l", ""); want != "" {
		if s := kubeDenied(p, u, "list", pods, "", ns, ""); s != "" {
			warn(p, "%s", s)
			return 1
		}
		for _, k := range cluster.Labelled(v.All(pods, ns), want) {
			names = append(names, k.Name)
		}
		if len(names) == 0 {
			warn(p, "No resources found in %s namespace.", ns)
			return 0
		}
	} else if len(args) == 0 {
		warn(p, "error: expected 'logs [-f] [-p] (POD | TYPE/NAME) [-c CONTAINER]'.\nPOD or TYPE/NAME is a required argument for the logs command\nSee 'kubectl logs -h' for help and examples")
		return 1
	} else if !podExists(p, ns, args[0]) {
		warn(p, "Error from server (NotFound): pods %q not found", clip(args[0], 200))
		return 1
	} else {
		names = []string{podName(p, ns, args[0])}
	}
	if s := kubeDenied(p, u, "get", pods, "/log", ns, pick(len(names) == 1, names[0], "")); s != "" {
		warn(p, "%s", s)
		return 1
	}
	tail := o.num("tail", pick(o.has("l"), 10, 1<<20), -1, 1<<20)
	last := func(s string) string {
		l := strings.SplitAfter(s, "\n")
		if n := len(l); tail >= 0 && n > tail+1 {
			l = l[n-tail-1:]
		}
		return strings.Join(l, "")
	}
	container := o.get("c", "")
	if container == "" && len(args) > 1 {
		container = args[1]
	}
	for _, name := range names[:min(len(names), 32)] {
		k, _ := v.Get(pods, ns, name)
		if why := box.NoRoute(p.Deps, sourceOf(p), api.Str(k, "spec", "nodeName")); why != "" {
			at, _, _ := strings.Cut(strings.TrimPrefix(why, "dial tcp "), ": ")
			warn(p, "Error from server: Get \"https://%s/containerLogs/%s/%s/%s\": %s", at, ns, name, cmp.Or(container, api.Str(k, "spec", "containers", "0", "name")), why)
			return 1
		}
		if s, ok := podSpec(p, ns, name, container); ok && s.Image != "" && v.Did.Has("pods/"+ns+"/"+name) {
			b := box.OpenPod(p.Deps, p.Sess, s)
			text := b.Log.String()
			if !put(p, last(text)) {
				return 1
			}
			for sent := len(text); o.has("f"); sent = len(text) {
				if !p.Sleep(ctx, 500*time.Millisecond) {
					return 0
				}
				if text = b.Log.String(); len(text) > sent && !put(p, text[sent:]) {
					return 1
				}
			}
			continue
		}
		m := world.NodeOf(v.Machine, api.Str(k, "spec", "nodeName"))
		if m == nil {
			continue
		}
		for _, x := range world.Pods(m) {
			if x.NS == ns && x.Name == name && !put(p, last(world.PodText(x))) {
				return 1
			}
		}
		for o.has("f") && p.Sleep(ctx, time.Minute) {
		}
	}
	return 0
}

// kubeRaw asks the API server for a path as it stands, which kubectl get --raw does.
func kubeRaw(ctx context.Context, p *shell.Proc, u cluster.User, method, at string) int {
	m := box.Home(p.Deps).Machine
	args := []string{"-sk", "-X", method, "-A", "kubectl/" + kubeVersion + " (linux/amd64) kubernetes/df11db1"}
	if u.Name != cluster.Anonymous.Name {
		args = append(args, "-H", "Authorization: Bearer "+world.Bait(m).KubeToken)
		if own, _ := view(p).TokenUser(world.Bait(m).KubeToken); own.Name != u.Name && !slices.Contains(u.Groups, "system:masters") {
			args = append(args, "-H", "Impersonate-User: "+u.Name)
			for _, g := range u.Groups {
				args = append(args, "-H", "Impersonate-Group: "+g)
			}
		}
	}
	var b bytes.Buffer
	q := *p
	q.Stdout = &b
	if q.Exec(ctx, "curl", append(args, "https://"+world.Peers(m)[world.Head].IP.String()+":6443/"+strings.TrimPrefix(at, "/"))...) != 0 {
		warn(p, "Unable to connect to the server: dial tcp %s:6443: connect: no route to host", world.Peers(m)[world.Head].IP)
		return 1
	}
	if v, err := api.Parse(b.Bytes()); err == nil && api.Str(v, "kind") == "Status" && api.Str(v, "status") == "Failure" {
		reason := api.Str(v, "reason")
		warn(p, "Error from server%s: %s", pick(reason == "" || reason == "InternalError", "", " ("+reason+")"), api.Str(v, "message"))
		return 1
	}
	if b.String() == "404 page not found\n" {
		warn(p, "Error from server (NotFound): the server could not find the requested resource")
		return 1
	}
	put(p, b.String())
	return 0
}

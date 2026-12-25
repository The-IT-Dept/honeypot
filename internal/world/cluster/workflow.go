package cluster

import (
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/yamlsize"
)

// Argo Workflows is in the cluster: its controller makes pods for the templates that a Workflow leads to. Whoever finds
// its server open runs containers with it, and that is all that they come for.

// Argo is the group of its kinds, and argoL what its labels begin with.
const (
	Argo  = "argoproj.io"
	argoL = "workflows.argoproj.io/"
)

// maxSteps is how many pods a workflow gets, and maxFilled how much text they may have together. A parameter that is
// named a thousand times comes to a thousand times its length.
const (
	maxSteps  = 8
	maxFilled = 128 << 10
)

// step is a pod or an object that a workflow makes.
type step struct {
	node, template string // its place, "wf[0].name", and what it runs
	spec           web.O
	makes          string // the manifest of something else
}

// steps follows the templates of a workflow from the one that it begins with.
func steps(name string, o web.O) (l []step) {
	spec, _ := o.Get("spec").(web.O)
	room := maxFilled
	templates := map[string]web.O{}
	all := web.List(spec, "templates")
	for _, t := range all[:min(len(all), 200)] {
		if t, ok := t.(web.O); ok {
			templates[web.Str(t, "name")] = t
		}
	}
	args := func(v any, in map[string]string, prefix string) map[string]string {
		m := map[string]string{}
		ps := web.List(v, "parameters")
		for _, p := range ps[:min(len(ps), 50)] {
			m[prefix+web.Str(p, "name")] = event.Cut(expanded(fmt.Sprint(cmp.Or(web.At(p, "value"), web.At(p, "default"), "")), in, &room), 16<<10)
		}
		return m
	}
	global := args(spec.Get("arguments"), nil, "workflow.parameters.")
	global["workflow.name"], global["workflow.namespace"] = name, web.Str(o, "metadata", "namespace")
	left := 200 // templates looked at: they may name each other
	var walk func(node string, t web.O, given map[string]string, deep int)
	walk = func(node string, t web.O, given map[string]string, deep int) {
		if left--; t == nil || deep > 8 || left < 0 || len(l) >= maxSteps || room <= 0 {
			return
		}
		in := map[string]string{}
		for k, v := range global {
			in[k] = v
		}
		for k, v := range args(t.Get("inputs"), given, "inputs.parameters.") {
			in[k] = v
		}
		for k, v := range given {
			if strings.HasPrefix(k, "inputs.parameters.") {
				in[k] = v
			}
		}
		next := func(at string, s any) {
			items := append(web.A{nil}, web.List(s, "withItems")...)
			if len(items) > 1 {
				items = items[1:]
			}
			for i, x := range items[:min(len(items), maxSteps)] {
				from, where := in, at+web.Str(s, "name")
				if x != nil {
					from = map[string]string{"item": event.Cut(fmt.Sprint(x), 4096)}
					for k, v := range in {
						from[k] = v
					}
					if y, ok := x.(web.O); ok {
						for j := 0; j+1 < len(y) && j < 40; j += 2 {
							from[fmt.Sprint("item.", y[j])] = event.Cut(fmt.Sprint(y[j+1]), 4096)
						}
					}
					where += fmt.Sprintf("(%d:%s)", i, event.Cut(fmt.Sprint(x), 60))
				}
				to := templates[web.Str(s, "template")]
				if y, ok := web.At(s, "inline").(web.O); ok {
					to = y
				}
				walk(where, to, args(web.At(s, "arguments"), from, "inputs.parameters."), deep+1)
			}
		}
		switch {
		case web.List(t, "steps") != nil:
			groups := web.List(t, "steps")
			for i, g := range groups[:min(len(groups), 50)] {
				l, ok := g.([]any)
				if !ok {
					l = []any{g}
				}
				for _, s := range l[:min(len(l), 50)] {
					next(fmt.Sprintf("%s[%d].", node, i), s)
				}
			}
			return
		case web.List(t, "dag", "tasks") != nil:
			tasks := web.List(t, "dag", "tasks")
			for _, s := range tasks[:min(len(tasks), 50)] {
				next(node+".", s)
			}
			return
		case web.Str(t, "resource", "manifest") != "":
			l = append(l, step{node: node, template: web.Str(t, "name"), makes: expanded(web.Str(t, "resource", "manifest"), in, &room)})
			return
		}
		if p := podOf(spec, t, in, &room); p != nil && room > 0 { // the API server takes no pod of that size
			l = append(l, step{node: node, template: web.Str(t, "name"), spec: p})
		}
	}
	walk(name, templates[web.Str(spec, "entrypoint")], nil, 0)
	return l
}

// expanded puts the values of parameters where a template names them. What it gives comes off room; with none left it is
// nothing.
func expanded(s string, in map[string]string, room *int) string {
	var b strings.Builder
	for strings.Contains(s, "{{") && b.Len() < *room {
		i := strings.Index(s, "{{")
		n := strings.Index(s[i:], "}}")
		if n < 0 {
			break
		}
		j := i + n
		b.WriteString(s[:i])
		if v, ok := in[strings.TrimPrefix(strings.TrimSpace(s[i+2:j]), "=")]; ok {
			b.WriteString(v)
		} else {
			b.WriteString(s[i : j+2])
		}
		s = s[j+2:]
	}
	if *room -= b.Len() + len(s); *room < 0 {
		return ""
	}
	if b.Len() == 0 {
		return s
	}
	return b.String() + s
}

// deeply is expanded for all of a value.
func deeply(v any, in map[string]string, room *int) any {
	switch t := v.(type) {
	case string:
		return expanded(t, in, room)
	case web.O:
		t = slices.Clone(t)
		for i := 1; i < len(t) && *room > 0; i += 2 {
			t[i] = deeply(t[i], in, room)
		}
		return t
	case []any:
		t = slices.Clone(t)
		for i := 0; i < len(t) && *room > 0; i++ {
			t[i] = deeply(t[i], in, room)
		}
		return t
	}
	return v
}

// podOf is what the pod of a template is made of, nil if it needs none.
func podOf(spec, t web.O, in map[string]string, room *int) web.O {
	var l web.A
	if c, ok := t.Get("container").(web.O); ok {
		l = web.A{slices.Clone(c).Set("name", "main")}
	} else if c, ok := t.Get("script").(web.O); ok { // its source is a file in the container
		c = slices.Clone(c)
		source := web.Str(c, "source")
		c = Merge(c, web.O{"source", nil, "name", "main"}, false)
		first := append(web.Strs(c, "command"), "sh")[0]
		how := "-c"
		if strings.Contains(first, "node") || strings.Contains(first, "perl") || strings.Contains(first, "ruby") {
			how = "-e"
		}
		l = web.A{c.Set("args", web.A{how, source})}
		if web.At(c, "command") == nil {
			l = web.A{c.Set("command", web.A{"sh"}).Set("args", web.A{how, source})}
		}
	} else if s := web.List(t, "containerSet", "containers"); s != nil {
		l = s[:min(len(s), 8)]
	}
	if l == nil {
		return nil
	}
	for _, c := range web.List(t, "sidecars") {
		if len(l) < 8 {
			l = append(l, c)
		}
	}
	p := web.O{"containers", deeply(l, in, room), "restartPolicy", "Never"}
	if l := web.List(t, "initContainers"); l != nil {
		p = append(p, "initContainers", deeply(l[:min(len(l), 8)], in, room))
	}
	var volumes web.A
	for _, from := range []web.O{spec, t} {
		for _, k := range []string{"hostNetwork", "hostPID", "hostIPC", "serviceAccountName", "nodeSelector", "tolerations", "affinity", "securityContext", "automountServiceAccountToken"} {
			if v := from.Get(k); v != nil {
				p = p.Set(k, deeply(v, in, room))
			}
		}
		if v := web.List(from, "volumes"); v != nil {
			volumes = append(volumes, v...)
		}
	}
	if volumes != nil {
		p = append(p, "volumes", deeply(volumes, in, room))
	}
	for _, from := range []web.O{spec, t} { // JSON or YAML, over all of the rest
		if s := web.Str(from, "podSpecPatch"); s != "" {
			var v any
			if yamlsize.NewDecoder(context.Background(), []byte(expanded(s, in, room))).Decode(&v) == nil {
				if o, ok := inOrder(v).(web.O); ok {
					p = Merge(p, o, true)
				}
			}
		}
	}
	return p
}

// podName is the name that the controller gives a step's pod.
func podName(workflow string, s step) string {
	if s.node == workflow {
		return workflow
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(s.node))
	return event.Cut(fmt.Sprintf("%s-%s", workflow, s.template), 240) + fmt.Sprintf("-%d", h.Sum32())
}

// workflow makes what a workflow asks for.
func workflow(d svc.Deps, sess *svc.Session, o box.Object, in web.O) {
	in = slices.Clone(in).Set("metadata", Merge(web.At(in, "metadata"), web.O{"namespace", o.NS}, false))
	l := steps(o.Name, in)
	for i, s := range l {
		if s.spec == nil {
			l, _ := box.Manifests(context.Background(), []byte(s.makes))
			for _, x := range l {
				i := slices.IndexFunc(Resources(), func(k Resource) bool { return k.Kind == x.Kind && k.API() == x.API && k.One != "-" })
				if i < 0 || Resources()[i].Group == Argo { // no workflow makes another
					continue
				}
				kind := Resources()[i]
				x.NS = pick(kind.NS, cmp.Or(x.NS, o.NS), "")
				if v, _ := web.Parse(x.Body); v != nil {
					in, _ := v.(web.O)
					Keep(d, sess, kind, box.Object{Kind: kind.Name, NS: x.NS, Name: x.Name, At: o.At, Body: x.Body}, nil, in)
				}
			}
			continue
		}
		body := web.O{"metadata", web.O{"labels", web.O{argoL + "completed", "false", argoL + "workflow", o.Name}, "annotations", web.O{"kubectl.kubernetes.io/default-container", "main", argoL + "node-id", nodeID(o.Name, s), argoL + "node-name", s.node},
			"ownerReferences", web.A{web.O{"apiVersion", Argo + "/v1alpha1", "kind", "Workflow", "name", o.Name, "uid", box.Home(d).Machine.Seed.UUID("kube/uid/" + o.Key()), "controller", true, "blockOwnerDeletion", true}}}, "spec", s.spec}
		x := box.Object{Kind: "pods", NS: o.NS, Name: podName(o.Name, s), Body: []byte(web.Compact.JSON(body))}
		var lines []string
		for _, c := range web.List(s.spec, "containers") {
			args := append(web.Strs(c, "command"), web.Strs(c, "args")...)
			if web.At(c, "command") == nil {
				args = box.Line(event.Cut(web.Str(c, "image"), 300), args)
			}
			lines = append(lines, web.Join(args))
		}
		why := x.Escapes()
		e := event.Event{Kind: "container.run", Command: event.Cut(strings.Join(lines, "\n"), 32<<10), Data: map[string]any{"image": event.Cut(web.Str(s.spec, "containers", "0", "image"), 300), "kind": "Workflow", "namespace": o.NS, "name": x.Name, "tool": "argo workflows", "escape": len(why) > 0}}
		if len(why) > 0 {
			e.Data["why"], e.Tags = why, []string{"container-escape"}
			sess.Tag("container-escape")
		}
		sess.Log(e)
		// Each begins at a second of its own: those of one second are taken for copies of one another.
		x.At = o.At - int64(len(l)-1-i)
		box.Apply(d, sess, x)
	}
}

func nodeID(name string, s step) string {
	if s.node == name {
		return name
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(s.node))
	return fmt.Sprintf("%s-%d", name, h.Sum32())
}

// withStatus is a workflow with how far it is, which its labels say as well.
func (v View) withStatus(in web.O, of box.Object) web.O {
	st := v.workflowStatus(in, of)
	phase := web.Str(st, "phase")
	return append(Merge(in, web.O{"metadata", web.O{"labels", web.O{argoL + "phase", phase, argoL + "completed", pick(phase == "Running", nil, any("true"))}}}, false), "status", st)
}

// workflowStatus is how far a workflow is, from its pods.
func (v View) workflowStatus(in web.O, of box.Object) web.O {
	stamp := func(at int64) string { return time.Unix(at, 0).UTC().Format(time.RFC3339) }
	spec, _ := in.Get("spec").(web.O)
	pods := map[string]box.Object{}
	for _, p := range v.Did.Made {
		if p.Owner() == of.Key() {
			pods[p.Name] = p
		}
	}
	l := steps(of.Name, in)
	nodes, done, failed, last := web.O{}, 0, 0, of.At
	for _, s := range l {
		n := web.O{"id", nodeID(of.Name, s), "name", s.node, "displayName", s.node[strings.LastIndexByte(s.node, '.')+1:], "type", "Pod", "templateName", s.template, "templateScope", "local/" + of.Name}
		p, ok := pods[podName(of.Name, s)]
		if !ok && s.spec != nil {
			continue // it was deleted
		}
		switch {
		case s.spec == nil:
			p.At, p.Done = of.At, of.At+1
			fallthrough
		case p.Done != 0 && p.Exit == 0:
			done++
			n = append(n, "phase", "Succeeded")
		case p.Done != 0:
			done++
			failed++
			n = append(n, "phase", "Failed", "message", fmt.Sprintf("Error (exit code %d)", p.Exit))
		default:
			n = append(n, "phase", "Running")
		}
		n = append(n, "startedAt", stamp(p.At), "finishedAt", nil)
		if last = max(last, p.Done); p.Done != 0 {
			n = n.Set("finishedAt", stamp(p.Done))
		}
		nodes = append(nodes, nodeID(of.Name, s), append(n, "progress", pick(p.Done == 0, "0/1", "1/1"), "hostNodeName", v.Machine.Hostname))
	}
	st := web.O{"phase", "Running", "startedAt", stamp(of.At), "finishedAt", nil}
	var what web.A
	switch {
	case !slices.ContainsFunc(web.List(spec, "templates"), func(t any) bool { return web.Str(t, "name") == web.Str(spec, "entrypoint") }):
		st = web.O{"phase", "Error", "startedAt", stamp(of.At), "finishedAt", stamp(of.At), "message", "invalid spec: spec.entrypoint template \"" + web.Str(spec, "entrypoint") + "\" undefined"}
		return st
	case done == len(l):
		if st = st.Set("phase", "Succeeded").Set("finishedAt", stamp(last)); failed > 0 {
			st = st.Set("phase", "Failed")
			for i := 1; i < len(nodes); i += 2 {
				if s := web.Str(nodes[i], "message"); s != "" && len(l) == 1 {
					st = append(st, "message", s)
				}
			}
		}
		what = append(what, web.O{"type", "PodRunning", "status", "False"}, web.O{"type", "Completed", "status", "True"})
	default:
		what = append(what, web.O{"type", "PodRunning", "status", "True"})
	}
	return append(st, "progress", fmt.Sprintf("%d/%d", done, len(l)), "nodes", nodes, "conditions", what)
}

// inOrder is what a YAML decoder gives, as the rest of the package has it.
func inOrder(v any) any {
	switch t := v.(type) {
	case map[string]any:
		o := web.O{}
		for _, k := range slices.Sorted(maps.Keys(t)) {
			o = append(o, k, inOrder(t[k]))
		}
		return o
	case []any:
		l := make(web.A, len(t))
		for i := range t {
			l[i] = inOrder(t[i])
		}
		return l
	}
	return v
}

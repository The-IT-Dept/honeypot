package sys

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	api "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { bin(crictl, "crictl") }

const crictlVersion = "v1.34.0"

// contained is a container of a pod on this machine, as containerd has it.
type contained struct {
	id, image, imageID, name, state, pod, podID, uid, ns, text string
	tries                                                      int
	began                                                      time.Time
}

// crictl asks this machine's containerd what the kubelet has it run.
func crictl(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+r:,runtime-endpoint i:,image-endpoint t:,timeout D,debug c:,config h,help v,version", p.Args)
	verb := word1(o.args)
	switch {
	case bad != "":
		warn(p, "FATA[0000] flag provided but not defined: %s", clip(bad, 100))
		return 1
	case o.has("v"):
		put(p, "crictl version "+crictlVersion+"\n")
		return 0
	case verb == "" || o.has("h") || verb == "help":
		put(p, "NAME:\n   crictl - client for CRI\n\nUSAGE:\n   crictl [global options] command [command options]\n\nVERSION:\n   "+crictlVersion+"\n\nCOMMANDS:\n   exec                Run a command in a running container\n   images, image, img  List images\n   logs                Fetch the logs of a container\n   ps                  List containers\n   pods                List pods\n   version             Display runtime version information\n")
		return 0
	case !root(p):
		warn(p, "FATA[0000] validate service connection: validate CRI v1 runtime API for endpoint \"unix:///run/containerd/containerd.sock\": rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial unix /run/containerd/containerd.sock: connect: permission denied\"")
		return 1
	}
	record(p, event.Event{Kind: Container, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "crictl"}})
	q, bad := getopt("+a,all q,quiet o:,output name: s:,state p:,pod n,last: namespace: l,latest v,verbose no-trunc digests i,interactive t,tty f,follow tail: since: timestamps", o.args[1:])
	if bad != "" {
		warn(p, "FATA[0000] flag provided but not defined: %s", clip(bad, 100))
		return 1
	}
	l, now := held(p), p.Now()
	short := func(s string) string { return pick(q.has("no-trunc"), s, s[:min(len(s), 13)]) }
	var rows [][]string
	switch verb {
	case "ps":
		rows = append(rows, []string{"CONTAINER", "IMAGE", "CREATED", "STATE", "NAME", "ATTEMPT", "POD ID", "POD", "NAMESPACE"})
		for _, c := range l {
			if c.state != "Running" && !q.has("a") || !strings.Contains(c.name, q.get("name", "")) || !strings.HasPrefix(c.podID, q.get("p", "")) {
				continue
			}
			if q.has("q") {
				put(p, c.id+"\n")
				continue
			}
			rows = append(rows, []string{short(c.id), short(c.imageID), box.Ago(now.Sub(c.began)) + " ago", c.state, c.name, fmt.Sprint(c.tries), short(c.podID), c.pod, c.ns})
		}
	case "pods":
		rows = append(rows, []string{"POD ID", "CREATED", "STATE", "NAME", "NAMESPACE", "ATTEMPT", "RUNTIME"})
		seen := map[string]bool{}
		for _, c := range l {
			if seen[c.podID] || !strings.Contains(c.pod, q.get("name", "")) || q.has("namespace") && c.ns != q.get("namespace", "") {
				continue
			}
			if seen[c.podID] = true; q.has("q") {
				put(p, c.podID+"\n")
				continue
			}
			rows = append(rows, []string{short(c.podID), box.Ago(now.Sub(c.began)) + " ago", pick(c.state == "Running", "Ready", "NotReady"), c.pod, c.ns, fmt.Sprint(c.tries), "(default)"})
		}
	case "images", "image", "img":
		rows = append(rows, []string{"IMAGE", "TAG", "IMAGE ID", "SIZE"})
		seen := map[string]bool{}
		for _, c := range l {
			if seen[c.image] {
				continue
			}
			seen[c.image] = true
			at := strings.LastIndexByte(c.image, ':')
			if at < strings.LastIndexByte(c.image, '/') {
				at = len(c.image)
			}
			mb := float64(world.PublishedImage(c.image[:at], strings.TrimPrefix(c.image[at:], ":")).Sent()) / 1e6
			rows = append(rows, []string{c.image[:at], pick(at < len(c.image), strings.TrimPrefix(c.image[at:], ":"), "latest"), short(c.imageID), pick(mb > 1000, fmt.Sprintf("%.3gGB", mb/1000), fmt.Sprintf("%.3gMB", mb))})
		}
	case "version":
		put(p, "Version:  0.1.0\nRuntimeName:  containerd\nRuntimeVersion:  v2.2.5\nRuntimeApiVersion:  v1\n")
		return 0
	case "logs", "exec":
		if len(q.args) == 0 || verb == "exec" && len(q.args) == 1 {
			warn(p, "FATA[0000] ID cannot be empty")
			return 1
		}
		for _, c := range l {
			if !strings.HasPrefix(c.id, q.args[0]) {
				continue
			}
			if verb == "exec" {
				return podRun(ctx, p, c.ns, c.pod, q.args[1:], inside{in: q.has("i"), tty: q.has("t") && p.IsTTY(0)}, c.name)
			}
			if s, ok := podSpec(p, c.ns, c.pod, c.name); ok && c.text == "" {
				c.text = box.OpenPod(p.Deps, p.Sess, s).Log.String()
			}
			put(p, c.text)
			return 0
		}
		warn(p, "FATA[0000] %s failed: rpc error: code = NotFound desc = an error occurred when try to find container \"%s\": not found", pick(verb == "exec", "execing command in container", "getting container status"), clip(q.args[0], 100))
		return 1
	default:
		warn(p, "FATA[0000] unknown command: %q", clip(verb, 100))
		return 1
	}
	if !q.has("q") {
		put(p, table(rows, strings.Repeat("l", len(rows[0])), "    "))
	}
	return 0
}

// held lists the containers of the pods on p's machine, the newest first.
func held(p *shell.Proc) (l []contained) {
	pods, _ := kindOf("pods")
	m := box.Outside(p.Deps).Machine
	v := view(p)
	for _, k := range v.All(pods, "") {
		if api.Str(k.Obj, "spec", "nodeName") != m.Hostname {
			continue
		}
		c := contained{pod: k.Name, ns: k.NS, uid: api.Str(k.Obj, "metadata", "uid"), podID: p.Deps.Machine.Seed.Hex("kube/sandbox/"+k.Name, 64)}
		if !v.Did.Has("pods/" + k.NS + "/" + k.Name) {
			for _, x := range world.Pods(m) {
				if x.NS == k.NS && x.Name == k.Name {
					c.text = world.PodText(x)
				}
			}
		}
		for _, x := range api.List(k.Obj, "status", "containerStatuses") {
			c.name, c.image = api.Str(x, "name"), api.Str(x, "image")
			c.id = strings.TrimPrefix(api.Str(x, "containerID"), "containerd://")
			c.imageID = world.PublishedImage(box.SplitImage(c.image)).ID
			c.tries = api.Int(x, 0, 0, 1<<20, "restartCount")
			c.state = pick(api.At(x, "state", "running") != nil, "Running", "Exited")
			c.began, _ = time.Parse(time.RFC3339, api.Str(x, "state", "running", "startedAt")+api.Str(x, "state", "terminated", "startedAt"))
			if c.id != "" {
				l = append(l, c)
			}
		}
	}
	return l
}

package cluster

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// kept is how long the API server keeps an event. A quiet cluster has none.
const kept = time.Hour

// events tells what happened to the pods that the source made, and to what made them.
func (v View) events(ns string) (l []Obj) {
	x, _ := Find("", "events")
	seed := v.Machine.Seed
	say := func(of Obj, part, kind, reason, message, from string, n int, first, last time.Time) {
		if v.Now.Sub(last) > kept || first.After(v.Now) {
			return
		}
		meta := web.O{"namespace", of.NS, "uid", web.Str(of.Obj, "metadata", "uid"), "apiVersion", web.Str(of.Obj, "apiVersion"), "resourceVersion", web.Str(of.Obj, "metadata", "resourceVersion")}
		who := append(web.O{"kind", web.Str(of.Obj, "kind")}, append(web.O{"name", of.Name}, meta...)...)
		if part != "" {
			who = append(who, "fieldPath", "spec.containers{"+part+"}")
		}
		name := of.Name + "." + seed.Hex("kube/event/"+of.Key()+reason+part+message, 16)
		in := web.O{"involvedObject", who, "reason", reason, "message", message, "source", web.O{"component", from}, "firstTimestamp", first.UTC().Format(time.RFC3339), "lastTimestamp", last.UTC().Format(time.RFC3339), "count", n, "type", kind, "eventTime", nil, "reportingComponent", from, "reportingInstance", ""}
		if from == "kubelet" {
			host := web.Str(of.Obj, "spec", "nodeName")
			in = in.Set("source", web.O{"component", from, "host", host}).Set("reportingInstance", host)
		}
		l = append(l, Obj{x.Name, of.NS, name, Fill(v.Machine, x, of.NS, name, in, last)})
	}
	const normal, warning = "Normal", "Warning"
	pods, _ := Find("", "pods")
	seen := map[string]bool{}
	for _, o := range v.Did.Made {
		if o.Kind != "pods" || ns != "" && o.NS != ns {
			continue
		}
		b, _ := web.Parse(o.Body)
		in, _ := b.(web.O)
		at := time.Unix(o.At, 0)
		p := Obj{o.Kind, o.NS, o.Name, Fill(v.Machine, pods, o.NS, o.Name, in, at)}
		say(p, "", normal, "Scheduled", "Successfully assigned "+o.NS+"/"+o.Name+" to "+web.Str(p.Obj, "spec", "nodeName"), "default-scheduler", 1, at, at)
		_, reason, again := o.Status(v.Now)
		last := at.Add(2 * time.Second)
		if again > 0 {
			last = v.Now.Add(-time.Duration(3+v.Now.Unix()%40) * time.Second)
		}
		for i, c := range web.List(p.Obj, "spec", "containers") {
			name, image := web.Str(c, "name"), web.Str(c, "image")
			if web.Str(c, "imagePullPolicy") == "Always" || i == 0 && !strings.Contains(image, "pause") {
				repo, tag := box.SplitImage(image)
				took := time.Duration(700+seed.Int("kube/pull/"+o.Name+name, 5200)) * time.Millisecond
				say(p, name, normal, "Pulling", fmt.Sprintf("Pulling image %q", image), "kubelet", 1+again, at.Add(time.Second), last)
				say(p, name, normal, "Pulled", fmt.Sprintf("Successfully pulled image %q in %s (%[2]s including waiting). Image size: %d bytes.", image, took, size(repo, tag)), "kubelet", 1, at.Add(time.Second+took).Truncate(time.Second), at.Add(time.Second+took).Truncate(time.Second))
			} else {
				say(p, name, normal, "Pulled", fmt.Sprintf("Container image %q already present on machine", image), "kubelet", 1+again, at.Add(time.Second), last)
			}
			say(p, name, normal, "Created", "Created container: "+name, "kubelet", 1+again, at.Add(2*time.Second), last)
			say(p, name, normal, "Started", "Started container "+name, "kubelet", 1+again, at.Add(2*time.Second), last)
			if reason == "CrashLoopBackOff" {
				say(p, name, warning, "BackOff", fmt.Sprintf("Back-off restarting failed container %s in pod %s_%s(%s)", name, o.Name, o.NS, web.Str(p.Obj, "metadata", "uid")), "kubelet", 2*again, at.Add(5*time.Second), v.Now.Add(-time.Duration(v.Now.Unix()%13)*time.Second))
			}
		}
		// What made it says so too.
		ref := web.At(p.Obj, "metadata", "ownerReferences", "0")
		who, set := web.Str(ref, "kind"), web.Str(ref, "name")
		if who == "" {
			continue
		}
		owner := Obj{strings.ToLower(who) + "s", o.NS, set, web.O{"kind", who, "apiVersion", web.Str(ref, "apiVersion"), "metadata", web.O{"uid", web.Str(ref, "uid")}}}
		say(owner, "", normal, "SuccessfulCreate", pick(who == "StatefulSet", "create Pod "+o.Name+" in StatefulSet "+set+" successful", "Created pod: "+o.Name), pick(who == "DaemonSet", "daemonset-controller", strings.ToLower(who)+"-controller"), 1, at, at)
		by := o.Owner()
		if up, ok := strings.CutPrefix(by, "deployments/"+o.NS+"/"); ok && !seen[set] {
			seen[set] = true
			n := 0
			for _, d := range v.Did.Made {
				if d.Key() == by {
					n = d.Replicas()
				}
			}
			if n == 0 { // one that was there before has only had a pod replaced, which is its replica set's business
				continue
			}
			dep := Obj{"deployments", o.NS, up, web.O{"kind", "Deployment", "apiVersion", "apps/v1", "metadata", web.O{"uid", seed.UUID("kube/uid/" + by)}}}
			say(dep, "", normal, "ScalingReplicaSet", fmt.Sprintf("Scaled up replica set %s from 0 to %d", set, n), "deployment-controller", 1, at, at)
		}
	}
	v.outages(ns, say)
	slices.SortStableFunc(l, func(a, b Obj) int { return strings.Compare(a.NS+"/"+a.Name, b.NS+"/"+b.Name) })
	return l
}

// size is what an image weighs as it is sent.
func size(repo, tag string) (n int64) {
	for _, l := range world.PublishedImage(repo, tag).Layers {
		n += l.Size
	}
	return n
}

// endpoints are the addresses behind each service.
func (v View) endpoints(ns string) (l []Obj) {
	x, _ := Find("", "endpoints")
	services, _ := Find("", "services")
	pods, _ := Find("", "pods")
	by := map[string][]Obj{}
	for _, p := range v.All(pods, ns) {
		by[p.NS] = append(by[p.NS], p)
	}
	for _, s := range v.All(services, ns) {
		var on web.A
		want, _ := web.At(s.Obj, "spec", "selector").(web.O)
		for _, p := range by[s.NS] {
			labels := web.At(p.Obj, "metadata", "labels")
			fits := len(want) > 0 && ready(p.Obj)
			for i := 0; i+1 < len(want) && fits; i += 2 {
				k, _ := want[i].(string)
				fits = web.At(labels, k) == want[i+1]
			}
			if fits {
				on = append(on, web.O{"ip", web.Str(p.Obj, "status", "podIP"), "nodeName", web.Str(p.Obj, "spec", "nodeName"), "targetRef", web.O{"kind", "Pod", "namespace", p.NS, "name", p.Name, "uid", web.Str(p.Obj, "metadata", "uid")}})
			}
		}
		if s.NS == "default" && s.Name == "kubernetes" {
			on = web.A{web.O{"ip", Nodes(v.Machine)[6].IP.String()}}
		} else if len(want) == 0 {
			continue
		}
		in := web.O{"metadata", web.O{"labels", web.At(s.Obj, "metadata", "labels")}}
		if len(on) > 0 {
			var ports web.A
			for _, p := range web.List(s.Obj, "spec", "ports") {
				o := web.O{}
				if n := web.Str(p, "name"); n != "" {
					o = web.O{"name", n}
				}
				ports = append(ports, append(o, "port", web.At(p, "targetPort"), "protocol", web.Str(p, "protocol")))
			}
			in = append(in, "subsets", web.A{web.O{"addresses", on, "ports", ports}})
		}
		at, _ := time.Parse(time.RFC3339, web.Str(s.Obj, "metadata", "creationTimestamp"))
		l = append(l, Obj{x.Name, s.NS, s.Name, Fill(v.Machine, x, s.NS, s.Name, in, at)})
	}
	return l
}

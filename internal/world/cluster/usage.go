package cluster

import (
	"fmt"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Measured is the group of the metrics server, whose objects are nowhere kept.
const Measured = "metrics.k8s.io"

// usage is what the nodes or the pods use, as kubectl top asks for it.
func (v View) usage(x Resource, ns string) (l []Obj) {
	at := v.Now.Truncate(15 * time.Second)
	stamp := at.UTC().Format(time.RFC3339)
	add := func(ns, name string, labels any, more web.O) {
		meta := web.O{"name", name}
		if ns != "" {
			meta = append(meta, "namespace", ns)
		}
		if meta = append(meta, "creationTimestamp", v.Now.UTC().Format(time.RFC3339)); labels != nil {
			meta = append(meta, "labels", labels)
		}
		l = append(l, Obj{x.Name, ns, name, append(web.O{"kind", x.Kind, "apiVersion", x.API(), "metadata", meta, "timestamp", stamp, "window", fmt.Sprintf("%d.%03ds", 14+at.Unix()%7, at.Unix()/15%1000)}, more...)})
	}
	use := func(cores float64, kib int64) web.O {
		return web.O{"cpu", fmt.Sprintf("%dn", int64(cores*1e9)), "memory", fmt.Sprintf("%dKi", kib)}
	}
	own := map[string]world.Pod{}
	what, _ := Find("", x.Name)
	for _, k := range v.All(what, ns) {
		if v.unmeasured(pick(x.Name == "nodes", k.Name, web.Str(k.Obj, "spec", "nodeName"))) {
			continue
		}
		if x.Name == "nodes" {
			if m := world.NodeOf(v.Machine, k.Name); m != nil {
				mem := telemetry.MemoryAt(m, at)
				add("", k.Name, web.At(k.Obj, "metadata", "labels"), web.O{"usage", use(min(v.Load(m), float64(m.CPUs)), mem.Used())})
			}
			continue
		}
		if len(own) == 0 {
			for _, h := range Nodes(v.Machine) {
				for _, p := range world.Pods(world.NodeOf(v.Machine, h.Name)) {
					own[p.NS+"/"+p.Name] = p
				}
			}
		}
		if web.At(k.Obj, "status", "containerStatuses", "0", "state", "running") == nil {
			continue
		}
		cs := web.A{}
		for i, c := range web.List(k.Obj, "spec", "containers") {
			cores, kib := 0.0001+float64(v.Machine.Seed.Int("top/"+k.Name, 40))/1e5, int64(700+v.Machine.Seed.Int("top/m/"+k.Name, 3000))
			if p, ok := own[k.NS+"/"+k.Name]; ok && i == 0 {
				cores, kib = p.CPU/100*(0.7+float64((at.Unix()/15+int64(p.PID))%13)/20), p.RSS*int64(88+v.Machine.Seed.Int("top/m/"+k.Name, 25))/100
			}
			cs = append(cs, web.O{"name", web.Str(c, "name"), "usage", use(cores, kib)})
		}
		add(k.NS, k.Name, web.At(k.Obj, "metadata", "labels"), web.O{"containers", cs})
	}
	return l
}

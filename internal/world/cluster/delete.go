package cluster

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// Delete takes an object away for the source of sess, and with a namespace all that is in it. A pod that something made
// comes back under another name, on a node that takes pods.
func Delete(d svc.Deps, sess *svc.Session, v View, k Obj) {
	if k.Res == "namespaces" {
		for _, o := range v.Did.Made {
			if o.NS == k.Name {
				box.Unmake(d, sess, o.Key())
			}
		}
	}
	box.Unmake(d, sess, k.Key())
	if web.Str(k.Obj, "metadata", "deletionTimestamp") == "" { // or another has its place already
		again(d, sess, v, k)
	}
}

// again has what made a pod make another.
func again(d svc.Deps, sess *svc.Session, v View, k Obj) {
	kind := web.Str(k.Obj, "metadata", "ownerReferences", "0", "kind")
	if k.Res != "pods" || kind == "" || kind == "Job" || kind == "CronJob" || kind == "Workflow" {
		return
	}
	files := box.Home(d).Homes.For(shell.HomeKey(sess.Src.Addr()))
	name, node := k.Name, web.Str(k.Obj, "spec", "nodeName")
	switch kind {
	case "Node": // from a file, so it is the same one again
		box.ChangeCluster(files, func(c *box.Cluster) { c.Gone = slices.DeleteFunc(c.Gone, func(s string) bool { return s == k.Key() }) })
		return
	case "StatefulSet":
	default:
		if i := strings.LastIndexByte(name, '-'); i > 0 {
			name = name[:i+1] + world.Token(v.Machine.Seed, "kube/again/"+name+v.Now.String(), "bcdfghjklmnpqrstvwxz2456789", 5)
		}
	}
	if kind != "DaemonSet" {
		node = v.free(node)
	}
	body, err := json.Marshal(json.RawMessage(web.Compact.JSON(Merge(k.Obj, web.O{"status", nil, "metadata", web.O{"creationTimestamp", nil}, "spec", web.O{"nodeName", node}}, false))))
	o := box.Object{Kind: "pods", NS: k.NS, Name: name, At: v.Now.Unix(), Body: body}
	switch {
	case err != nil:
	case v.Did.Has(k.Key()): // it is the source's own, and what it runs starts again
		box.Apply(d, sess, o)
	default:
		box.ChangeCluster(files, func(c *box.Cluster) { c.Put(o) })
	}
}

// free is the node that a pod goes to next: that of the machine unless it was cordoned.
func (v View) free(was string) string {
	x, _ := Find("", "nodes")
	l := v.All(x, "")
	at := func(name string) bool {
		return slices.ContainsFunc(l, func(k Obj) bool {
			return k.Name == name && !web.Bool(k.Obj, "spec", "unschedulable") && len(web.List(k.Obj, "spec", "taints")) == 0
		})
	}
	if at(v.Machine.Hostname) {
		return v.Machine.Hostname
	}
	for _, k := range l {
		if at(k.Name) {
			return k.Name
		}
	}
	return was
}

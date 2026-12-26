package cluster

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// A node that the source turned off falls silent. The control plane says so after a while, and later gives up what ran
// there.
const (
	graceful = 50 * time.Second // how long a node may be silent
	tolerant = 5 * time.Minute  // how long a pod may be on one that is
	measured = time.Minute      // for how long the metrics server has numbers of a node that no longer answers
)

// Open is the cluster as src has it now. sess is where a pod starts that takes the place of one on a node that was lost;
// without it none does.
func Open(d svc.Deps, sess *svc.Session, src netip.Addr, now time.Time) View {
	files := box.Home(d).Homes.For(shell.HomeKey(src))
	v := View{Machine: box.Home(d).Machine, Now: now, Did: box.OpenCluster(files), Load: box.NodeLoad(d, src, now)}
	if len(v.Did.Boots) == 0 || sess == nil {
		return v
	}
	changed := false
	for node, at := range v.Did.Boots {
		o := v.outage(node)
		if lost := o.silent().Add(tolerant); !now.Before(lost) && lost.Before(o.up) {
			mine := false
			box.ChangeCluster(files, func(c *box.Cluster) {
				if mine = c.Evicted[node] != at[0]; mine {
					if c.Evicted == nil {
						c.Evicted = map[string]int64{}
					}
					c.Evicted[node] = at[0]
				}
			})
			if mine {
				changed = true
				v.evict(d, sess, node, lost)
			}
		}
		if now.Before(o.up) {
			continue
		}
		for _, l := range v.Did.Lost { // the node is back, and hears what became of them
			if l.Node == node {
				changed = true
				if k, ok := v.find(l.Key); ok && web.Str(k.Obj, "metadata", "ownerReferences", "0", "kind") == "StatefulSet" {
					Delete(d, sess, v, k)
				}
				box.Unmake(d, sess, l.Key)
			}
		}
	}
	if changed {
		box.ChangeCluster(files, func(c *box.Cluster) {
			c.Lost = slices.DeleteFunc(c.Lost, func(l box.Lost) bool { return !now.Before(v.outage(l.Node).up) })
		})
		v.Did = box.OpenCluster(files)
	}
	return v
}

// evict gives up the pods of a node, and has what made them make others.
func (v View) evict(d svc.Deps, sess *svc.Session, node string, at time.Time) {
	v.Now = at
	x, _ := Find("", "pods")
	var l []box.Lost
	for _, k := range v.All(x, "") {
		by := web.Str(k.Obj, "metadata", "ownerReferences", "0", "kind")
		if web.Str(k.Obj, "spec", "nodeName") != node || by == "DaemonSet" || by == "Node" || slices.ContainsFunc(v.Did.Lost, func(l box.Lost) bool { return l.Key == k.Key() }) {
			continue
		}
		l = append(l, box.Lost{Key: k.Key(), Node: node, At: at.Unix()})
		if by == "ReplicaSet" || by == "ReplicationController" { // a stateful set waits until it is sure
			again(d, sess, v, k)
		}
	}
	box.ChangeCluster(box.Home(d).Homes.For(shell.HomeKey(sess.Src.Addr())), func(c *box.Cluster) { c.Lost = append(c.Lost, l...) })
}

// find is a pod by its key.
func (v View) find(key string) (Obj, bool) {
	x, _ := Find("", "pods")
	v.Did.Lost = nil
	for _, k := range v.All(x, "") {
		if k.Key() == key {
			return k, true
		}
	}
	return Obj{}, false
}

// outage is the last time that a node was away.
type outage struct{ down, boot, up time.Time }

func (v View) outage(node string) outage {
	at := v.Did.Boots[node]
	if at[1] == 0 {
		return outage{}
	}
	return outage{time.Unix(at[0], 0), time.Unix(at[1], 0), time.Unix(at[1], 0).Add(box.ServesAfter)}
}

func (o outage) silent() time.Time { return o.down.Add(graceful) }

// quiet reports whether the control plane knows that a node is away.
func (v View) quiet(node string) bool {
	o := v.outage(node)
	return !v.Now.Before(o.silent()) && v.Now.Before(o.up)
}

// unmeasured reports whether the metrics server has no numbers of a node.
func (v View) unmeasured(node string) bool {
	o := v.outage(node)
	return !v.Now.Before(o.down.Add(measured)) && v.Now.Before(o.up.Add(measured/2))
}

func stampOf(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// restarted tells what became of an object with a node that the source restarted or turned off. gone is true for a pod
// that there is no more.
func (v View) restarted(k *Obj, missing func() map[string]int) (gone bool) {
	switch k.Res {
	case "nodes":
		v.restartedNode(k)
	case "pods":
		return v.restartedPod(k)
	case "leases":
		if o := v.outage(k.Name); k.NS == "kube-node-lease" && v.Now.After(o.down) && v.Now.Before(o.up) {
			if spec, ok := k.Obj.Get("spec").(web.O); ok {
				spec.Set("renewTime", o.down.Add(-3*time.Second).UTC().Format("2006-01-02T15:04:05.000000Z"))
			}
		}
	case "deployments", "replicasets", "statefulsets", "replicationcontrollers", "daemonsets":
		n := missing()[k.Key()]
		st, _ := k.Obj.Get("status").(web.O)
		if n == 0 || st == nil {
			return false
		}
		for _, f := range []string{"readyReplicas", "availableReplicas", "numberReady", "numberAvailable"} {
			if st.Get(f) != nil {
				st.Set(f, max(0, web.Int(st, 0, 0, 1<<30, f)-n))
			}
		}
		k.Obj.Set("status", st.Set(pick(k.Res == "daemonsets", "numberUnavailable", "unavailableReplicas"), n))
	}
	return false
}

// missing counts the pods on nodes that are away, by what made them.
func (v View) missing() map[string]int {
	l := map[string]int{}
	x, _ := Find("", "pods")
	for _, k := range v.All(x, "") {
		ref := web.At(k.Obj, "metadata", "ownerReferences", "0")
		if by := web.Str(ref, "name"); by != "" && v.quiet(web.Str(k.Obj, "spec", "nodeName")) && web.Str(k.Obj, "metadata", "deletionTimestamp") == "" {
			l[strings.ToLower(web.Str(ref, "kind"))+"s/"+k.NS+"/"+by]++
			if i := strings.LastIndexByte(by, '-'); i > 0 && web.Str(ref, "kind") == "ReplicaSet" {
				l["deployments/"+k.NS+"/"+by[:i]]++
			}
		}
	}
	return l
}

func (v View) restartedNode(k *Obj) {
	n, o := world.NodeOf(v.Machine, k.Name), v.outage(k.Name)
	if n == nil || o.up.IsZero() {
		return
	}
	st, _ := k.Obj.Get("status").(web.O)
	for _, c := range web.List(st, "conditions") {
		c, ok := c.(web.O)
		switch {
		case !ok || v.Now.Before(o.silent()) && v.Now.Before(o.up):
		case v.quiet(k.Name):
			c.Set("status", "Unknown").Set("lastHeartbeatTime", stampOf(o.down)).Set("lastTransitionTime", stampOf(o.silent())).Set("reason", "NodeStatusUnknown").Set("message", "Kubelet stopped posting node status.")
		default:
			c.Set("lastTransitionTime", stampOf(o.up))
		}
	}
	if v.quiet(k.Name) {
		spec, _ := k.Obj.Get("spec").(web.O)
		taint := web.O{"key", "node.kubernetes.io/unreachable", "effect", "NoSchedule", "timeAdded", stampOf(o.silent())}
		k.Obj = k.Obj.Set("spec", slices.Clone(spec).Set("taints", append(slices.Clone(web.List(spec, "taints")), taint, slices.Clone(taint).Set("effect", "NoExecute"))))
	}
	if in, ok := st.Get("nodeInfo").(web.O); ok && !v.Now.Before(o.up) {
		in.Set("bootID", bootOf(v, k.Name))
	}
}

// bootOf is the identity of a node's present start.
func bootOf(v View, node string) string {
	return world.Sysctls(world.NodeOf(v.Machine, node).StartedAgain(v.outage(node).down, v.outage(node).boot))["kernel.random.boot_id"]
}

func (v View) restartedPod(k *Obj) (gone bool) {
	node := web.Str(k.Obj, "spec", "nodeName")
	o := v.outage(node)
	if o.up.IsZero() {
		return false
	}
	st, _ := k.Obj.Get("status").(web.O)
	begun, _ := time.Parse(time.RFC3339, web.Str(st, "startTime"))
	away := v.Now.Before(o.up)
	if i := slices.IndexFunc(v.Did.Lost, func(l box.Lost) bool { return l.Key == k.Key() }); i >= 0 {
		if !away {
			return true
		}
		meta, _ := k.Obj.Get("metadata").(web.O)
		k.Obj.Set("metadata", slices.Clone(meta).Set("deletionTimestamp", stampOf(time.Unix(v.Did.Lost[i].At, 0).Add(30*time.Second))).Set("deletionGracePeriodSeconds", 30))
	}
	if !begun.Before(o.down) {
		if away { // nobody there has heard of it
			k.Obj.Set("status", web.O{"phase", "Pending", "conditions", web.A{web.O{"type", "PodScheduled", "status", "True", "lastProbeTime", nil, "lastTransitionTime", stampOf(begun)}}, "qosClass", web.Str(st, "qosClass")})
		}
		return false
	}
	if away {
		for _, c := range web.List(st, "conditions") {
			if c, ok := c.(web.O); ok && v.quiet(node) && web.Str(c, "type") == "Ready" {
				c.Set("status", "False").Set("lastTransitionTime", stampOf(o.silent()))
			}
		}
		return false
	}
	stamp := stampOf(o.up)
	for _, c := range web.List(st, "containerStatuses") {
		c, ok := c.(web.O)
		if !ok || web.At(c, "state", "running") == nil {
			continue
		}
		c.Set("restartCount", web.Int(c, 0, 0, 1000, "restartCount")+1).Set("lastState", web.O{"terminated", web.O{"exitCode", 255, "reason", "Unknown", "startedAt", web.Str(c, "state", "running", "startedAt"), "finishedAt", stamp}}).
			Set("state", web.O{"running", web.O{"startedAt", stamp}})
	}
	return false
}

// ready reports whether a pod gets what is sent to its service.
func ready(pod web.O) bool {
	for _, c := range web.List(pod, "status", "conditions") {
		if web.Str(c, "type") == "Ready" && web.Str(c, "status") != "True" {
			return false
		}
	}
	return web.Bool(pod, "status", "containerStatuses", "0", "ready")
}

// outages are the events of the nodes that the source restarted.
func (v View) outages(ns string, say func(of Obj, part, kind, reason, message, from string, n int, first, last time.Time)) {
	const normal, warning, who = "Normal", "Warning", "node-controller"
	x, _ := Find("", "pods")
	for node := range v.Did.Boots {
		o := v.outage(node)
		if v.Now.Sub(o.up) > kept || world.NodeOf(v.Machine, node) == nil {
			continue
		}
		if ns == "" || ns == "default" {
			k := Obj{"nodes", "default", node, web.O{"kind", "Node", "apiVersion", "v1", "metadata", web.O{"uid", node}, "spec", web.O{"nodeName", node}}}
			if o.silent().Before(o.up) {
				say(k, "", normal, "NodeNotReady", "Node "+node+" status is now: NodeNotReady", who, 1, o.silent(), o.silent())
			}
			up := o.up.Truncate(time.Second)
			say(k, "", normal, "Starting", "Starting kubelet.", "kubelet", 1, up, up)
			for _, c := range [][2]string{{"NodeHasSufficientMemory", ""}, {"NodeHasNoDiskPressure", ""}, {"NodeHasSufficientPID", ""}, {"NodeReady", ""}} {
				say(k, "", normal, c[0], "Node "+node+" status is now: "+c[0], "kubelet", 1, up, up)
			}
			say(k, "", warning, "Rebooted", "Node "+node+" has been rebooted, boot id: "+bootOf(v, node), "kubelet", 1, up, up)
		}
		for _, p := range v.All(x, ns) {
			if web.Str(p.Obj, "spec", "nodeName") != node {
				continue
			}
			if begun, _ := time.Parse(time.RFC3339, web.Str(p.Obj, "status", "startTime")); !begun.Before(o.down) {
				continue
			}
			if o.silent().Before(o.up) {
				say(p, "", warning, "NodeNotReady", "Node is not ready", who, 1, o.silent(), o.silent())
			}
			if at := web.Str(p.Obj, "metadata", "deletionTimestamp"); at != "" {
				say(p, "", normal, "TaintManagerEviction", "Marking for deletion Pod "+p.NS+"/"+p.Name, "taint-eviction-controller", 1, o.silent().Add(tolerant), o.silent().Add(tolerant))
			}
			say(p, "", normal, "SandboxChanged", "Pod sandbox changed, it will be killed and re-created.", "kubelet", 1, o.up.Truncate(time.Second), o.up.Truncate(time.Second))
		}
	}
}

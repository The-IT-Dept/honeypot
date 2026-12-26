package cluster_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// A node that the source turned off is told of as the control plane does: after a while, and later without its pods.
func TestALostNode(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	sess := session(d)
	defer sess.End()
	files, start := d.Homes.For(shell.HomeKey(src)), time.Now().Truncate(time.Second)
	at := func(now time.Duration) cluster.View { return cluster.Open(d, sess, src, start.Add(now)) }
	cell := func(v cluster.View, k cluster.Obj, name string) string {
		for _, c := range cluster.Columns(k.Res) {
			if c.Name == name {
				return fmt.Sprint(c.Cell(k, v.Now))
			}
		}
		return "no " + name
	}
	var pod cluster.Obj // of a deployment, on a node that is not the first
	for _, k := range at(0).All(kind(t, "pods"), "") {
		if web.Str(k.Obj, "metadata", "ownerReferences", "0", "kind") == "ReplicaSet" && web.Str(k.Obj, "spec", "nodeName") != d.Machine.Hostname && web.Str(k.Obj, "spec", "nodeName") != world.Peers(d.Machine)[world.Head].Name {
			pod = k
		}
	}
	node := web.Str(pod.Obj, "spec", "nodeName")
	set := web.Str(pod.Obj, "metadata", "ownerReferences", "0", "name")
	body, _ := json.Marshal(map[string]any{"spec": map[string]any{"nodeName": node, "containers": []any{map[string]any{"name": "c", "image": "alpine", "command": []string{"sleep", "9999"}}}}})
	box.ChangeCluster(files, func(c *box.Cluster) {
		c.Boots = map[string][2]int64{node: {start.Unix(), start.Add(20 * time.Minute).Unix()}}
		c.Put(box.Object{Kind: "pods", NS: "default", Name: "bare", At: start.Add(-time.Minute).Unix(), Body: body})
		c.Put(box.Object{Kind: "pods", NS: "default", Name: "late", At: start.Add(time.Minute).Unix(), Body: body})
	})
	status := func(v cluster.View, key string) string {
		for _, k := range v.All(kind(t, strings.Split(key, "/")[0]), "") {
			if k.Key() == key {
				return cell(v, k, "Status")
			}
		}
		return "gone"
	}
	replicas := func(v cluster.View) (ready, pods int) {
		for _, k := range v.All(kind(t, "replicasets"), pod.NS) {
			if k.Name == set {
				ready = web.Int(k.Obj, 0, 0, 100, "status", "readyReplicas")
			}
		}
		for _, k := range v.All(kind(t, "pods"), pod.NS) {
			if web.Str(k.Obj, "metadata", "ownerReferences", "0", "name") == set {
				pods++
			}
		}
		return ready, pods
	}
	all, _ := replicas(at(0))
	for _, x := range []struct {
		at                     time.Duration
		node, own, bare, late  string
		ready, pods, unhealthy int
		measured               bool
	}{
		{20 * time.Second, "Ready", "Running", "Running", "Running", all, all, 0, true},
		{70 * time.Second, "NotReady", "Running", "Running", "Pending", all - 1, all, 2, false},
		{7 * time.Minute, "NotReady", "Terminating", "Terminating", "Terminating", all, all + 1, 2, false},
		{25 * time.Minute, "Ready", "gone", "gone", "gone", all, all, 0, true},
	} {
		v := at(x.at)
		if x.at < time.Minute {
			v.Did.Made = slices.DeleteFunc(v.Did.Made, func(o box.Object) bool { return o.Name == "late" })
			x.late = "gone"
		}
		got := []string{status(v, "nodes//"+node), status(v, pod.Key()), status(v, "pods/default/bare"), status(v, "pods/default/late")}
		if want := []string{x.node, x.own, x.bare, x.late}; !slices.Equal(got, want) {
			t.Errorf("after %v: %v, not %v", x.at, got, want)
		}
		if ready, pods := replicas(v); ready != x.ready || pods != x.pods {
			t.Errorf("after %v: %d ready of %d, not %d of %d", x.at, ready, pods, x.ready, x.pods)
		}
		k, _ := v.Get(kind(t, "nodes"), "", node)
		if n := len(web.List(k, "spec", "taints")); n != x.unhealthy {
			t.Errorf("after %v: %d taints", x.at, n)
		}
		use, _ := cluster.Find(cluster.Measured, "nodes")
		if _, ok := v.Get(use, "", node); ok != x.measured {
			t.Errorf("after %v: measured is %v", x.at, ok)
		}
	}
	said := map[string]bool{}
	for _, k := range at(25*time.Minute).All(kind(t, "events"), "default") {
		said[web.Str(k.Obj, "reason")] = true
	}
	for _, r := range []string{"NodeNotReady", "NodeReady", "Rebooted"} {
		if !said[r] {
			t.Errorf("no event says %s: %v", r, said)
		}
	}
	for _, k := range at(7*time.Minute).All(kind(t, "events"), pod.NS) { // the deployment has not been scaled
		if web.Str(k.Obj, "reason") == "ScalingReplicaSet" {
			t.Errorf("%s", web.Str(k.Obj, "message"))
		}
	}
	other := cluster.Open(d, nil, netip.MustParseAddr("203.0.113.9"), start.Add(time.Minute))
	if s := status(other, "nodes//"+node); s != "Ready" {
		t.Errorf("somebody else sees the node %s", s)
	}
}

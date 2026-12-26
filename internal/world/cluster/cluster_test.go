package cluster_test

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

var src = netip.MustParseAddr("198.51.100.7")

func kind(t *testing.T, name string) cluster.Resource {
	t.Helper()
	x, ok := cluster.Named(name)
	if !ok {
		t.Fatalf("no kind %s", name)
	}
	return x
}

func view(d svc.Deps) cluster.View {
	return cluster.View{Machine: d.Machine, Now: time.Now(), Did: box.OpenCluster(d.Homes.For(shell.HomeKey(src))), Load: box.NodeLoad(d, src, time.Now())}
}

func names(l []cluster.Obj) (out []string) {
	for _, k := range l {
		out = append(out, k.NS+"/"+k.Name)
	}
	return out
}

func session(d svc.Deps) *svc.Session {
	return svc.NewSession(d.Bus, "kube-apiserver", netip.AddrPortFrom(src, 1), 6443)
}

func TestKinds(t *testing.T) {
	if l := cluster.Discover("", "v1"); !strings.Contains(web.Compact.JSON(l), `"shortNames":["po"],"categories":["all"],"storageVersionHash":"xPOwRZ+Yhw8="`) || !strings.Contains(web.Compact.JSON(l), `"verbs":["create","delete","deletecollection","get","list","patch","update","watch"]`) {
		t.Errorf("version 1: %s", web.Compact.JSON(l))
	}
	if cluster.Discover("apps", "v1beta1") != nil || cluster.Discover("autoscaling", "v2") == nil {
		t.Error("the versions of the groups")
	}
	for _, s := range []string{"po", "Pod", "deploy", "deployments.apps", "deployment.v1.apps", "ev"} {
		kind(t, s)
	}
	if x, ok := cluster.Named("pods.apps"); ok {
		t.Errorf("pods.apps is %v", x)
	}
}

// Whatever is listed is in the order of the store, and has what the server puts in.
func TestObjects(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	v := view(d)
	for _, x := range cluster.Resources() {
		if x.Group == cluster.Measured { // which nobody keeps
			continue
		}
		l := v.All(x, "")
		if n := names(l); !slices.IsSorted(n) && x.Name != "componentstatuses" {
			t.Errorf("%s: %v", x.Name, n)
		}
		for _, k := range l {
			if rev := web.Str(k.Obj, "metadata", "resourceVersion"); x.Name != "componentstatuses" && len(rev) < 3 {
				t.Errorf("%s is at version %q", k.Key(), rev)
			}
			for _, c := range cluster.Columns(x.Name) {
				if s := fmt.Sprint(c.Cell(k, v.Now)); strings.Contains(s, "nil") || strings.Contains(s, "<unknown>") {
					t.Errorf("%s: %s is %s", k.Key(), c.Name, s)
				}
			}
			if s := v.Describe(k); strings.Contains(s, "%!") || strings.Contains(s, "<nil>") {
				t.Errorf("%s is described as\n%s", k.Key(), s)
			}
		}
	}
	for _, name := range []string{"namespaces", "secrets"} {
		if k := v.All(kind(t, name), "")[0]; web.At(k.Obj, "metadata", "generation") != nil {
			t.Errorf("%s has a generation", k.Key())
		}
	}
	for _, k := range v.All(kind(t, "endpoints"), "") {
		if web.Str(k.Obj, "subsets", "0", "addresses", "0", "ip") == "" {
			t.Errorf("nothing is behind %s", k.Key())
		}
	}
	class := map[string]bool{}
	for _, k := range v.All(kind(t, "pods"), "kube-system") {
		class[web.Str(k.Obj, "status", "qosClass")] = true
	}
	if !class["BestEffort"] || !class["Burstable"] {
		t.Errorf("classes: %v", class)
	}
	if n := len(v.All(kind(t, "clusterrolebindings"), "")); n < 50 {
		t.Errorf("%d bindings", n)
	}
}

// What people and kubeadm put there one after the other does not have one moment and one version.
func TestObjectsWereMadeInTurn(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	v, m := view(d), d.Machine
	revs, times := map[string]int{}, map[string]string{}
	n := 0
	for _, res := range []string{"namespaces", "secrets", "configmaps", "serviceaccounts", "deployments"} {
		for _, k := range v.All(kind(t, res), "") {
			n++
			revs[web.Str(k.Obj, "metadata", "resourceVersion")]++
			times[res+"/"+k.NS+"/"+k.Name] = web.Str(k.Obj, "metadata", "creationTimestamp")
		}
	}
	if len(revs) < n*3/4 {
		t.Errorf("%d versions of %d objects", len(revs), n)
	}
	own := world.ServingOf(m)
	if a, b, c := times["namespaces//kube-system"], times["namespaces//"+own.Namespace], times["deployments/"+own.Namespace+"/"+own.App]; a == "" || a >= b || b >= c {
		t.Errorf("the namespace of the cluster is of %s, ours of %s, and what is in it of %s", a, b, c)
	}
	data := func(res, ns, name, key string) string {
		o, ok := v.Get(kind(t, res), ns, name)
		if !ok {
			t.Fatalf("no %s", name)
		}
		s := web.Str(o, "data", key)
		if res == "secrets" {
			b, _ := base64.StdEncoding.DecodeString(s)
			s = string(b)
		}
		return s
	}
	id, _, _ := strings.Cut(world.Bait(m).KubeToken, ".")
	if s := data("secrets", "kube-system", "bootstrap-token-"+id, "usage-bootstrap-authentication"); s != "true" {
		t.Errorf("the token is good for authentication: %q", s)
	}
	if s := data("configmaps", "kube-public", "cluster-info", "jws-kubeconfig-"+id); strings.Count(s, ".") != 2 {
		t.Errorf("the signer signed %q", s)
	}
	user := "ci:" + world.Bait(m).Registry
	if s := data("secrets", own.Namespace, own.Registry, ".dockerconfigjson"); !strings.Contains(s, base64.StdEncoding.EncodeToString([]byte(user))) {
		t.Errorf("the secret for the registry: %s", s)
	}
	for _, o := range world.Objects(m, v.Now)["backups"] {
		if o.Key == "env/registry.env" && !strings.HasPrefix(o.Text, "REGISTRY_USER=ci\n") {
			t.Errorf("another user of the registry: %s", o.Text)
		}
	}
}

func TestChanges(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s, node := session(d), d.Machine.Hostname
	put := func(kind, ns, name, body string) {
		box.Apply(d, s, box.Object{Kind: kind, NS: ns, Name: name, At: time.Now().Unix(), Body: []byte(body)})
	}
	put("nodes", "", node, `{"metadata":{"labels":{"a":"b"}},"spec":{"unschedulable":true}}`)
	n, ok := view(d).Get(kind(t, "node"), "", node)
	if !ok || web.Str(n, "status", "nodeInfo", "kubeletVersion") != cluster.Version || web.Str(n, "metadata", "labels", "a") != "b" {
		t.Errorf("a node after a label: %v", n)
	}

	put("deployments", "default", "web", `{"kind":"Deployment","apiVersion":"apps/v1","spec":{"replicas":2,"selector":{"matchLabels":{"app":"w"}},"template":{"metadata":{"labels":{"app":"w"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}}}}`)
	put("services", "default", "web", `{"spec":{"selector":{"app":"w"},"ports":[{"port":80}]}}`)
	pods := view(d).All(kind(t, "pods"), "default")
	if len(pods) != 2 {
		t.Fatalf("pods: %v", names(pods))
	}
	if e, _ := view(d).Get(kind(t, "endpoints"), "default", "web"); len(web.List(e, "subsets", "0", "addresses")) != 2 {
		t.Errorf("endpoints: %v", e)
	}
	var reasons []string
	for _, e := range view(d).All(kind(t, "events"), "default") {
		reasons = append(reasons, web.Str(e.Obj, "reason"))
	}
	for _, r := range []string{"Scheduled", "SuccessfulCreate", "ScalingReplicaSet"} {
		if !slices.Contains(reasons, r) {
			t.Errorf("no event says %s: %v", r, reasons)
		}
	}
	cluster.Delete(d, s, view(d), pods[0]) // as a drain does
	after := view(d).All(kind(t, "pods"), "default")
	if len(after) != 2 || slices.Contains(names(after), names(pods)[0]) {
		t.Errorf("%v became %v", names(pods), names(after))
	}
	i := slices.IndexFunc(after, func(k cluster.Obj) bool { return !slices.Contains(names(pods), k.NS+"/"+k.Name) })
	if on := web.Str(after[i].Obj, "spec", "nodeName"); on == node || on == "" {
		t.Errorf("the new one is on %q", on)
	}

	// One of the cluster's own comes back too, and all go with what made them.
	own := view(d).All(kind(t, "deployments"), "kube-system")[0]
	dns := func() (l []string) {
		for _, k := range view(d).All(kind(t, "pods"), "kube-system") {
			if strings.HasPrefix(k.Name, own.Name) {
				l = append(l, k.Name)
			}
		}
		return l
	}
	was := dns()
	p, _ := view(d).Get(kind(t, "pods"), "kube-system", was[0])
	cluster.Delete(d, s, view(d), cluster.Obj{Res: "pods", NS: "kube-system", Name: was[0], Obj: p})
	if now := dns(); len(now) != len(was) || slices.Contains(now, was[0]) {
		t.Errorf("%v became %v", was, now)
	}
	cluster.Delete(d, s, view(d), own)
	if now := dns(); len(now) != 0 {
		t.Errorf("pods without a deployment: %v", now)
	}

	put("namespaces", "", "x", `{}`)
	put("pods", "x", "p", `{"spec":{"containers":[{"name":"c","image":"alpine","command":["sleep","900"]}]}}`)
	ns, _ := view(d).Get(kind(t, "ns"), "", "x")
	cluster.Delete(d, s, view(d), cluster.Obj{Res: "namespaces", Name: "x", Obj: ns})
	if l := view(d).All(kind(t, "pods"), "x"); len(l) != 0 {
		t.Errorf("left in the namespace: %v", names(l))
	}
}

// An image that only its maker knows runs in a pod as it does in a container, on every node that will have it.
func TestDaemonSet(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	body := `{"kind":"DaemonSet","apiVersion":"apps/v1","spec":{"selector":{"matchLabels":{"app":"w"}},"template":{"metadata":{"labels":{"app":"w"}},"spec":{%s"containers":[{"name":"c","image":"evil/xmrig","args":["-o","pool.example:3333"],"env":[{"name":"W","value":"1"}]}]}}}}`
	for more, n := range map[string]int{"": 6, `"tolerations":[{"operator":"Exists"}],`: 7} {
		box.Apply(d, session(d), box.Object{Kind: "daemonsets", NS: "kube-system", Name: "w", At: time.Now().Unix(), Body: []byte(fmt.Sprintf(body, more))})
		var l []cluster.Obj
		for _, p := range view(d).All(kind(t, "pods"), "kube-system") {
			if strings.HasPrefix(p.Name, "w-") {
				l = append(l, p)
			}
		}
		if ds, _ := view(d).Get(kind(t, "ds"), "kube-system", "w"); len(l) != n || web.Int(ds, 0, 0, 99, "status", "numberReady") != n {
			t.Errorf("%d pods, %v", len(l), web.At(ds, "status"))
		}
		s, ok := box.Pod(d.Homes.For(shell.HomeKey(src)), d.Machine, "kube-system", box.Ran(d.Homes.For(shell.HomeKey(src)), "kube-system", l[0].Name), "")
		if !ok || strings.Join(s.Args, " ") != "xmrig -o pool.example:3333" || !slices.Contains(s.Env, "W=1") {
			t.Errorf("it runs %+v", s)
		}
		for end := time.Now().Add(raced.Limit(4 * time.Second)); time.Now().Before(end); { // the first runs at once, and the others when they are made
			if time.Sleep(20 * time.Millisecond); strings.Contains(box.Open(d, src, s).Log.String(), "3333") {
				break
			}
		}
		if web.Str(l[0].Obj, "status", "phase") != "Running" || web.At(l[0].Obj, "status", "containerStatuses", "0", "restartCount") != 0 {
			t.Errorf("status: %v", web.At(l[0].Obj, "status"))
		}
		if log := box.Open(d, src, s).Log.String(); !strings.Contains(log, "pool.example:3333") {
			t.Errorf("the log: %q", log)
		}
	}
}

func TestWrong(t *testing.T) {
	for body, want := range map[string]string{
		`{"spec":{"hostPID":true}}`:                          `Pod "x" is invalid: spec.containers: Required value`,
		`{"spec":{"containers":[{"name":"c","image":"a"}]}}`: "",
	} {
		v, _ := web.Parse([]byte(body))
		in, _ := v.(web.O)
		l := cluster.Wrong(kind(t, "pods"), in)
		if want == "" && len(l) == 0 {
			continue
		}
		if s := cluster.Refusal(kind(t, "pods"), "x", l); s != want {
			t.Errorf("%s: %s", body, s)
		}
	}
	if s := cluster.Refusal(kind(t, "deploy"), "x", cluster.Wrong(kind(t, "deploy"), web.O{"spec", web.O{"replicas", 1}})); s != "Deployment.apps \"x\" is invalid: [spec.selector: Required value, spec.template.metadata.labels: Invalid value: null: `selector` does not match template `labels`, spec.template.spec.containers: Required value]" {
		t.Error(s)
	}
}

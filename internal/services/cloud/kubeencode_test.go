package cloud

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// What is stored in etcd reads as what the API server shows.
func TestKubeStored(t *testing.T) {
	v := cluster.View{Machine: testMachine, Now: webtest.New(t, "kube-apiserver").Deps.Machine.Boot.AddDate(0, 1, 0)}
	for _, name := range []string{"pods", "secrets", "nodes", "services", "deployments", "daemonsets", "configmaps", "serviceaccounts", "clusterroles", "clusterrolebindings", "namespaces", "leases"} {
		x, _ := cluster.Named(name)
		l := v.All(x, "")
		if len(l) == 0 {
			t.Errorf("no %s", name)
		}
		for _, k := range l {
			api, kind, raw, ok := kubeEnvelope([]byte(kubeStored(x.API(), x.Kind, k.Obj)))
			o, whole := kubeDecode(kind, raw, 0)
			if !ok || !whole || api != x.API() {
				t.Errorf("%s: %q cannot be read", k.Key(), raw[:min(len(raw), 80)])
				continue
			}
			for _, at := range [][]string{{"metadata", "uid"}, {"metadata", "labels"}, {"spec", "nodeName"}, {"spec", "template", "spec", "containers", "0", "image"}, {"spec", "volumes", "0", "projected", "sources", "0", "serviceAccountToken", "expirationSeconds"}, {"spec", "containers", "0", "volumeMounts", "0", "mountPath"},
				{"spec", "podCIDR"}, {"status", "podIP"}, {"status", "conditions", "0", "type"}, {"type"}, {"data"}, {"rules"}, {"roleRef", "name"}, {"subjects", "0", "name"}, {"status", "capacity", "memory"}, {"spec", "ports", "0", "targetPort"}} {
				if want, got := web.Compact.JSON(web.At(k.Obj, at...)), web.Compact.JSON(web.At(o, at...)); want != got && len(web.List(k.Obj, at...)) == 0 && !same(web.At(k.Obj, at...), web.At(o, at...)) {
					t.Errorf("%s %s is %.200s, not %.200s", k.Key(), strings.Join(at, "."), got, want)
				}
			}
		}
	}
}

// same compares objects whose fields are in another order.
func same(a, b any) bool {
	x, _ := a.(web.O)
	y, _ := b.(web.O)
	if x == nil || len(x) != len(y) {
		return false
	}
	for i := 0; i+1 < len(x); i += 2 {
		if k, _ := x[i].(string); web.Compact.JSON(y.Get(k)) != web.Compact.JSON(x[i+1]) {
			return false
		}
	}
	return true
}

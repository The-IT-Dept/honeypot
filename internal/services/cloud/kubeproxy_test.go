package cloud

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

// The API server hands requests on to the kubelet of any node and to what listens in the cluster.
func TestKubeProxy(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	form := "Content-Type: application/x-www-form-urlencoded"
	for _, n := range []string{testMachine.Hostname, world.Peers(testMachine)[2].Name, world.Peers(testMachine)[world.Head].Name} {
		at := "/api/v1/nodes/" + n + "/proxy"
		l := web.List(w.JSON(200, "GET", at+"/pods", ""), "items")
		if len(l) == 0 {
			t.Fatalf("%s has no pods", n)
		}
		for _, p := range l {
			if on := web.Str(p, "spec", "nodeName"); on != n {
				t.Errorf("%s lists a pod of %s", n, on)
			}
		}
		if _, b := w.Do("GET", "/api/v1/nodes/https:"+n+":10250/proxy/logs/", ""); !strings.Contains(b, `<a href="syslog">`) {
			t.Errorf("the logs of %s: %s", n, b)
		}
	}
	n := world.NodeOf(testMachine, world.Peers(testMachine)[1].Name)
	var p world.Pod
	for _, x := range world.Pods(n) {
		if x.MiB > 0 {
			p = x
		}
	}
	if _, b := w.Do("POST", "/api/v1/nodes/"+n.Hostname+"/proxy/run/"+p.NS+"/"+p.Name+"/x", "cmd=id;hostname", form); b != "uid=0(root) gid=0(root) groups=0(root)\n"+p.Name+"\n" {
		t.Errorf("run: %q", b)
	}
	w.JSON(404, "GET", "/api/v1/nodes/none/proxy/pods", "")
	if s := web.Str(w.JSON(503, "GET", "/api/v1/nodes/"+n.Hostname+":9999/proxy/", ""), "message"); !strings.HasSuffix(s, ":9999: connect: connection refused") {
		t.Errorf("%q", s)
	}
}

// The list of a directory that the kubelet gives has names only: it waits for none of the keys in it.
func TestKubeletListsWithoutKeys(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	head := world.Peers(testMachine)[world.Head].Name
	w.Do("GET", "/api/v1/nodes/"+head+"/proxy/logs/", "") // which needs that of the kubelet itself
	defer prime.Recall(nil)
	prime.Recall(nil)
	if _, b := w.Do("GET", "/api/v1/nodes/"+head+"/proxy/logs/..%2f..%2fetc%2fkubernetes%2fpki%2f", ""); !strings.Contains(b, `<a href="front-proxy-ca.key">`) || !strings.Contains(b, `<a href="etcd/">`) {
		t.Error(b)
	}
	if l := prime.Grown(); l != nil {
		t.Errorf("it took %d primes", len(l))
	}
}

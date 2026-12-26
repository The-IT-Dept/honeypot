package cloud

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/shell"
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
	if _, b := w.Do("GET", "/api/v1/nodes/"+head+"/proxy/logs/"+world.NodeRoot(testMachine)+"/etc/kubernetes/pki/", ""); !strings.Contains(b, `<a href="front-proxy-ca.key">`) || !strings.Contains(b, `<a href="etcd/">`) {
		t.Error(b)
	}
	if l := prime.Grown(); l != nil {
		t.Errorf("it took %d primes", len(l))
	}
}

// The kubelet hands out /var/log as a file server of Go's: everything in it with its dots, nothing beside it, and an error
// for what is not there.
func TestKubeletLogs(t *testing.T) {
	w := webtest.New(t, "kubelet")
	link := world.NodeRoot(testMachine)
	fs := w.Deps.Homes.For(shell.HomeKey(netip.MustParseAddr("127.0.0.1"))).As(0, 0)
	for _, p := range []string{"/var/log/zz/.kept", "/var/log/zz/a b.log"} {
		if err := errors.Join(fs.MkdirAll("/var/log/zz", 0o755), fs.WriteFile(p, []byte("x\n"), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct {
		path string
		code int
		to   string
		has  string
	}{
		{"/logs/", 200, "", "<a href=\"syslog\">syslog</a>\n"},
		{"/logs/", 200, "", "<a href=\"" + link + "\">" + link + "</a>\n"},
		{"/logs/" + link, 301, link + "/", ""},
		{"/logs/" + link + "/etc/", 200, "", "<a href=\"kubernetes/\">"},
		{"/logs/" + link + "/etc/hostname", 200, "", testMachine.Hostname + "\n"},
		{"/logs/zz/", 200, "", "<pre>\n<a href=\".kept\">.kept</a>\n<a href=\"a%20b.log\">a b.log</a>\n</pre>\n"},
		{"/logs/zz", 301, "zz/", ""},
		{"/logs/zz/a%20b.log", 200, "", "x\n"},
		{"/logs/zz/a%20b.log/", 301, "../a b.log", ""},
		{"/logs/none/", 404, "", "404 page not found\n"},
		{"/logs/none", 404, "", "404 page not found\n"},
		{"/logs/..%2f..%2fetc%2fhostname", 404, "", "404 page not found\n"},
		{"/logs/..%2fzz%2f", 200, "", ".kept"},
		{"/logs/../../root/", 301, "/root/", "Moved Permanently"},
		{"/logs/zz//.kept", 301, "/logs/zz/.kept", "Moved Permanently"},
	} {
		res, b := w.Do("GET", x.path, "")
		if res.StatusCode != x.code || res.Header.Get("Location") != x.to || !strings.Contains(b, x.has) || strings.Contains(b, "ls:") {
			t.Errorf("%s: %d %q %s", x.path, res.StatusCode, res.Header.Get("Location"), b)
		}
	}
}

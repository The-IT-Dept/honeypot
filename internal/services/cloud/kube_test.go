package cloud

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// kubectl sends no manifest before it has read these.
func TestKubeOpenAPI(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	at := web.Str(w.JSON(200, "GET", "/openapi/v3", ""), "paths", "api/v1", "serverRelativeURL")
	if !strings.HasPrefix(at, "/openapi/v3/api/v1?hash=") {
		t.Fatalf("%q", at)
	}
	doc := w.JSON(200, "GET", at, "")
	patch := web.At(doc, "paths", "/api/v1/namespaces/{namespace}/pods/{name}", "patch")
	if web.Str(patch, "x-kubernetes-group-version-kind", "kind") != "Pod" || !strings.Contains(web.Compact.JSON(web.At(patch, "parameters")), "fieldValidation") {
		t.Errorf("patch: %v", patch)
	}
	if web.Str(doc, "components", "schemas", "io.k8s.api.core.v1.Container", "properties", "command", "type") != "array" || web.At(doc, "components", "schemas", "io.k8s.api.core.v1.Volume", "properties", "hostPath") == nil {
		t.Error("the pod is not described")
	}
	w.JSON(200, "GET", "/openapi/v3/apis/apps/v1", "")
	w.JSON(200, "GET", "/openapi/v2", "")
	res, b := w.Do("GET", "/openapi/v2", "", "Accept: application/com.github.proto-openapi.spec.v2@v1.0+protobuf")
	if !strings.HasPrefix(b, "\n\x032.0\x12") || !strings.Contains(res.Header.Get("Content-Type"), "protobuf") {
		t.Errorf("version 2 as protobuf: %q", b)
	}
}

func envelope(api, kind, raw string) string {
	return "k8s\x00" + pb(1, pb(1, api)+pb(2, kind)) + pb(2, raw) + pb(3, "") + pb(4, "")
}

// The three forms of a privileged pod are one to us.
func TestKubeBodies(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	raw := pb(1, pb(1, "evil")) + pb(2, pb(1, pb(1, "h")+pb(2, pb(1, pb(1, "/"))))+pb(2, pb(1, "c")+pb(2, "alpine")+pb(3, "sh")+pb(3, "-c")+pb(4, "id")+pb(9, pb(1, "h")+pb(3, "/host"))+pb(15, "\x10\x01"))+pb(3, "Never"))
	for name, c := range map[string][2]string{
		"protobuf": {"application/vnd.kubernetes.protobuf", envelope("v1", "Pod", raw)},
		"yaml":     {"application/yaml", "kind: Pod\nmetadata: {name: evil}\nspec:\n  volumes: [{name: h, hostPath: {path: /}}]\n  containers:\n  - {name: c, image: alpine, command: [sh, -c], args: [id], securityContext: {privileged: true}, volumeMounts: [{name: h, mountPath: /host}]}\n"},
	} {
		if v := w.JSON(201, "POST", "/api/v1/namespaces/default/pods", c[1], "Content-Type: "+c[0]); web.Str(v, "spec", "volumes", "0", "hostPath", "path") != "/" {
			t.Errorf("%s: %v", name, v)
		}
		if e, ok := w.Find(containerRun); !ok || e.Command != "sh -c id" || !tagged(e, "container-escape") || e.Data["image"] != "alpine" {
			t.Errorf("%s was recorded as %+v", name, e)
		}
		w.JSON(200, "DELETE", "/api/v1/namespaces/default/pods/evil", "")
	}
	bind := envelope(rbac+"/v1", "ClusterRoleBinding", pb(1, pb(1, "x"))+pb(2, pb(1, "User")+pb(3, "system:anonymous"))+pb(3, pb(1, rbac)+pb(2, "ClusterRole")+pb(3, "cluster-admin")))
	w.JSON(201, "POST", "/apis/"+rbac+"/v1/clusterrolebindings", bind)
	_, table := w.Do("GET", "/apis/"+rbac+"/v1/clusterrolebindings/x", "", "Accept: application/json;as=Table;v=v1;g=meta.k8s.io")
	has(t, "bindings", table, `"ClusterRole/cluster-admin"`, `"system:anonymous"`)
	// What we cannot read is kept, and taken.
	w.JSON(201, "POST", "/api/v1/namespaces/default/pods", envelope("v9", "Gadget", pb(1, pb(1, "g"))))
	if e, ok := w.Find("file.upload"); !ok || e.SHA256 == "" {
		t.Errorf("an unknown kind was recorded as %+v", e)
	}
	w.JSON(400, "POST", "/api/v1/namespaces/default/pods", "\x00\x01nothing", "Content-Type: application/cbor")
	if _, ok := w.Find("file.upload"); !ok {
		t.Error("a body of no kind was not kept")
	}
}

func TestKubeScaleAndPatch(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	at := "/apis/apps/v1/namespaces/" + own.Namespace + "/deployments/" + own.App
	v := w.JSON(200, "PATCH", at+"/scale", `{"spec":{"replicas":0}}`, "Content-Type: application/merge-patch+json")
	if web.Str(v, "kind") != "Scale" || web.Str(v, "apiVersion") != "autoscaling/v1" || web.Int(v, 9, 0, 9, "spec", "replicas") != 0 {
		t.Errorf("scale: %v", v)
	}
	if e, ok := w.Find("command"); !ok || !strings.Contains(e.Command, "--replicas=0") {
		t.Errorf("scale was recorded as %+v", e)
	}
	w.JSON(200, "PATCH", at, `{"spec":{"replicas":2,"template":{"spec":{"containers":[{"name":"`+own.App+`","image":"evil:1"}]}}}}`, "Content-Type: application/strategic-merge-patch+json")
	d := w.JSON(200, "GET", at, "")
	if web.Str(d, "spec", "template", "spec", "containers", "0", "image") != "evil:1" || web.Str(d, "spec", "selector", "matchLabels", "app") != own.App {
		t.Errorf("patched: %v", web.At(d, "spec"))
	}
	w.JSON(200, "PATCH", at, `[{"op":"replace","path":"/spec/replicas","value":3},{"op":"add","path":"/metadata/labels","value":{"a":"b"}}]`, "Content-Type: application/json-patch+json")
	_, table := w.Do("GET", at, "", "Accept: application/json;as=Table;v=v1;g=meta.k8s.io")
	has(t, "columns", table, `"Up-to-date"`, `"3/3"`)
	if d = w.JSON(200, "GET", at, ""); web.Str(d, "metadata", "labels", "a") != "b" {
		t.Errorf("labels: %v", web.At(d, "metadata"))
	}
	// A container for debugging, which is attached to by its name.
	pod := web.Str(w.JSON(200, "GET", "/api/v1/namespaces/kube-system/pods", ""), "items", "0", "metadata", "name")
	v = w.JSON(200, "PATCH", "/api/v1/namespaces/kube-system/pods/"+pod+"/ephemeralcontainers", `{"spec":{"ephemeralContainers":[{"name":"debugger-x","image":"busybox","stdin":true,"tty":true}]}}`, "Content-Type: application/strategic-merge-patch+json")
	if web.At(v, "status", "ephemeralContainerStatuses", "0", "state", "running") == nil {
		t.Errorf("debug: %v", web.At(v, "status"))
	}
}

// What the vendor's client leans on: "all" is told by the server, a patch leaves the state of a node alone, a namespace
// has to be there, and what happened to a pod is told.
func TestKubeClient(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	for path, names := range map[string]string{"/api/v1": "pods replicationcontrollers services", "/apis/apps/v1": "daemonsets deployments replicasets statefulsets", "/apis/batch/v1": "cronjobs jobs", "/apis/autoscaling/v2": "horizontalpodautoscalers"} {
		var got []string
		for _, x := range web.List(w.JSON(200, "GET", path, ""), "resources") {
			if slices.Contains(web.Strs(x, "categories"), "all") {
				got = append(got, web.Str(x, "name"))
			}
		}
		if strings.Join(got, " ") != names {
			t.Errorf("%s: all is %v", path, got)
		}
	}
	node := w.Deps.Machine.Hostname
	v := w.JSON(200, "PATCH", "/api/v1/nodes/"+node, `{"metadata":{"labels":{"a":"b"}},"spec":{"unschedulable":true}}`, "Content-Type: application/strategic-merge-patch+json")
	if web.Str(v, "status", "nodeInfo", "kubeletVersion") != kubeVersion || web.Str(v, "metadata", "labels", "a") != "b" || web.Str(v, "spec", "podCIDR") == "" {
		t.Errorf("a patched node: %v", v)
	}
	var names []string
	for _, x := range web.List(w.JSON(200, "GET", "/api/v1/nodes", ""), "items") {
		names = append(names, web.Str(x, "metadata", "name"))
	}
	if !slices.IsSorted(names) || len(names) != 7 {
		t.Errorf("nodes: %v", names)
	}
	const pod = `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"alpine","command":["sleep","900"]}]}}`
	if v := w.JSON(404, "POST", "/api/v1/namespaces/nowhere/pods", pod); web.Str(v, "message") != `namespaces "nowhere" not found` {
		t.Errorf("without a namespace: %v", v)
	}
	if v := w.JSON(201, "POST", "/api/v1/namespaces/default/pods", pod); web.Str(v, "status", "phase") != "Pending" || web.Str(v, "status", "qosClass") != "BestEffort" {
		t.Errorf("a new pod: %v", web.At(v, "status"))
	}
	_, l := w.Do("GET", "/api/v1/namespaces/default/events?fieldSelector=involvedObject.name%3Dp", "")
	has(t, "events", l, `"reason":"Scheduled"`, "Successfully assigned default/p to ")
	if v := w.JSON(201, "POST", "/api/v1/namespaces/default/serviceaccounts/default/token", `{"spec":{"expirationSeconds":7200}}`); web.Int(v, 0, 0, 1<<30, "spec", "expirationSeconds") != 7200 {
		t.Errorf("token: %v", v)
	}
}

func TestKubeTables(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	for path, want := range map[string]string{"/api/v1/nodes": "Name Status Roles Age Version Internal-IP External-IP OS-Image Kernel-Version Container-Runtime",
		"/apis/apps/v1/deployments": "Name Ready Up-to-date Available Age Containers Images Selector", "/apis/apps/v1/daemonsets": "Name Desired Current Ready Up-to-date Available Node Selector Age Containers Images Selector",
		"/api/v1/services": "Name Type Cluster-IP External-IP Port(s) Age Selector", "/api/v1/configmaps": "Name Data Age", "/apis/coordination.k8s.io/v1/leases": "Name Holder Age"} {
		var got []string
		v := w.JSON(200, "GET", path, "", "Accept: application/json;as=Table;v=v1;g=meta.k8s.io")
		for _, c := range web.List(v, "columnDefinitions") {
			got = append(got, web.Str(c, "name"))
		}
		if strings.Join(got, " ") != want || len(web.List(v, "rows")) == 0 {
			t.Errorf("%s: %q, %d rows", path, got, len(web.List(v, "rows")))
		}
	}
	for _, p := range web.List(w.JSON(200, "GET", "/api/v1/pods", ""), "items") {
		if web.Str(p, "metadata", "ownerReferences", "0", "name") == "" {
			t.Errorf("%s belongs to nothing", web.Str(p, "metadata", "name"))
		}
	}
	w.JSON(200, "GET", "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/"+w.Deps.Machine.Hostname, "")
	w.JSON(201, "POST", "/apis/apps/v1/namespaces/default/daemonsets", `{"metadata":{"name":"d"},"spec":{"selector":{"matchLabels":{"a":"b"}},"template":{"metadata":{"labels":{"a":"b"}},"spec":{"containers":[{"name":"c","image":"alpine","command":["sleep","900"]}]}}}}`)
	if l := web.List(w.JSON(200, "GET", "/api/v1/namespaces/default/pods", ""), "items"); len(l) != 6 || web.Str(l[0], "spec", "nodeName") == web.Str(l[1], "spec", "nodeName") {
		t.Errorf("%d pods for six nodes", len(l))
	}
}

func TestKubeWatch(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	conn, done := w.Dial()
	defer done()
	_, _ = io.WriteString(conn, "GET /api/v1/namespaces/default/pods?watch=true&resourceVersion=5 HTTP/1.1\r\nHost: x\r\n\r\n")
	br := bufio.NewReader(conn)
	if l, err := br.ReadString('\n'); err != nil || !strings.Contains(l, "200") {
		t.Fatal(l, err)
	}
	webtest.With(t, "kube-apiserver", w.Deps).JSON(201, "POST", "/api/v1/namespaces/default/pods", `{"metadata":{"name":"p"},"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"alpine","command":["true"]}]}}`)
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(l, `"name":"p"`) {
			break
		}
	}
}

// overSPDY runs an exec as kubectl before 1.31 does, and returns its three outputs.
func overSPDY(t *testing.T, w *webtest.Client, path, stdin string) (out, errs, status string) {
	t.Helper()
	conn, done := w.Dial()
	defer done()
	_, _ = io.WriteString(conn, "POST "+path+" HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\nX-Stream-Protocol-Version: channel.k8s.io\r\nContent-Length: 0\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("X-Stream-Protocol-Version") != "v4.channel.k8s.io" {
		t.Fatalf("%v %v", res, err)
	}
	_ = res.Body.Close()
	c := newSPDY(conn)
	open := func(id uint32, kind string) {
		c.h.Reset()
		h := binary.BigEndian.AppendUint32(nil, 1)
		for _, s := range []string{"streamtype", kind} {
			h = append(binary.BigEndian.AppendUint32(h, uint32(len(s))), s...)
		}
		_, _ = c.z.Write(h)
		_ = c.z.Flush()
		if err := c.control(spdySyn, 0, append(binary.BigEndian.AppendUint32(nil, id), append([]byte{0, 0, 0, 0, 0, 0}, c.h.Bytes()...)...)); err != nil {
			t.Fatal(err)
		}
	}
	got, closed := map[uint32]string{}, 0
	r := &replies{r: br}
	fin := make(chan struct{})
	go func() {
		defer close(fin)
		_ = c.serve(r, nil, func(id uint32, p []byte, end bool) error {
			if got[id] += string(p); end {
				closed++
			}
			return nil
		})
	}()
	open(1, "error")
	open(3, "stdin")
	open(5, "stdout")
	open(7, "stderr")
	_ = c.send(3, stdin, true)
	select {
	case <-fin:
	case <-time.After(10 * time.Second):
		t.Fatal("it never ends")
	}
	if closed != 3 {
		t.Errorf("%d streams were ended", closed)
	}
	return got[5], got[7], got[1]
}

// replies hides the answers to our own opening of streams, which a server never gets.
type replies struct{ r *bufio.Reader }

func (r *replies) Read(p []byte) (int, error) {
	for len(p) == 8 {
		h, err := r.r.Peek(8)
		if err != nil {
			return 0, err
		}
		if h[0]&0x80 == 0 || binary.BigEndian.Uint16(h[2:]) != spdySynReply {
			break
		}
		if _, err := r.r.Discard(8 + int(binary.BigEndian.Uint32(h[4:])&0xffffff)); err != nil {
			return 0, err
		}
	}
	return r.r.Read(p)
}

func TestKubeSPDY(t *testing.T) {
	w := webtest.New(t, "kube-apiserver")
	pod := web.Str(w.JSON(200, "GET", "/api/v1/namespaces/"+own.Namespace+"/pods", ""), "items", "0", "metadata", "name")
	out, errs, status := overSPDY(t, w, "/api/v1/namespaces/"+own.Namespace+"/pods/"+pod+"/exec?command=sh&command=-c&command=cat%3B+echo+bad+%3E%262%3B+exit+4&stdin=true&stdout=true&stderr=true", "typed\n")
	if out != "typed\n" || errs != "bad\n" {
		t.Errorf("output %q, errors %q", out, errs)
	}
	has(t, "status", status, `"NonZeroExitCode"`, `"message":"4"`)

	// kubectl run -i: the shell of the pod waits for whoever attaches to it.
	w.JSON(201, "POST", "/api/v1/namespaces/default/pods", `{"metadata":{"name":"z"},"spec":{"restartPolicy":"Never","containers":[{"name":"z","image":"alpine","args":["sh"],"stdin":true,"stdinOnce":true}]}}`)
	if v := w.JSON(200, "GET", "/api/v1/namespaces/default/pods/z", ""); web.Str(v, "status", "phase") != "Running" {
		t.Errorf("before the attach: %v", web.At(v, "status"))
	}
	if out, _, _ = overSPDY(t, w, "/api/v1/namespaces/default/pods/z/attach?container=z&stdin=true&stdout=true&stderr=true", "hostname\nuname -s\n"); out != "z\nLinux\n" {
		t.Errorf("attached: %q", out)
	}
	if e, ok := w.Find("shell.script"); !ok || !strings.Contains(web.Compact.JSON(e.Data["script"]), "uname -s") {
		t.Errorf("what was typed is not recorded: %+v", w.Events)
	}
	if v := w.JSON(200, "GET", "/api/v1/namespaces/default/pods/z", ""); web.Str(v, "status", "phase") != "Succeeded" {
		t.Errorf("after the attach: %v", web.At(v, "status"))
	}

	k := webtest.With(t, "kubelet", w.Deps)
	mine := web.List(k.JSON(200, "GET", "/pods", ""), "items")[0]
	if out, _, _ = overSPDY(t, k, "/exec/"+web.Str(mine, "metadata", "namespace")+"/"+web.Str(mine, "metadata", "name")+"/c?command=cat&input=1&output=1&error=1", "x"); out != "x" {
		t.Errorf("the kubelet: %q", out)
	}
}

func FuzzKubeDecode(f *testing.F) {
	f.Add([]byte(envelope("v1", "Pod", pb(1, pb(1, "a")+pb(11, pb(1, "k")+pb(2, "v")))+pb(2, pb(2, pb(1, "c")+pb(20, "\x08\x01"))))))
	f.Add([]byte(envelope("v1", "Secret", pb(2, pb(1, "k")+pb(2, "v"))+pb(5, "\x01"))))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, kind, raw, ok := kubeEnvelope(b)
		if !ok {
			return
		}
		if o, ok := kubeDecode(kind, raw, 0); ok && len(web.Compact.JSON(o)) > 200*len(b)+1000 {
			t.Errorf("%d bytes became %d", len(b), len(web.Compact.JSON(o)))
		}
	})
}

func FuzzSPDY(f *testing.F) {
	var b bytes.Buffer
	c := newSPDY(&b)
	_ = c.accept(1)
	_ = c.send(1, "abc", true)
	_ = c.control(spdySyn, 0, append(make([]byte, 10), 0x78, 0xbb))
	f.Add(b.Bytes())
	f.Fuzz(func(_ *testing.T, b []byte) {
		n := 0
		_ = newSPDY(io.Discard).serve(bytes.NewReader(b), func(uint32, http.Header) error { n++; return nil }, func(uint32, []byte, bool) error { return nil })
	})
}

func FuzzJSONPatch(f *testing.F) {
	f.Add(`{"a":{"b":[1,{"name":"x"}]}}`, `[{"op":"add","path":"/a/b/-","value":2},{"op":"remove","path":"/a"}]`)
	f.Fuzz(func(_ *testing.T, a, p string) {
		x, _ := web.Parse([]byte(a))
		y, _ := web.Parse([]byte(p))
		o, _ := x.(web.O)
		if ops, ok := y.(web.A); ok {
			cluster.JSONPatch(o, ops)
		} else if q, ok := y.(web.O); ok {
			cluster.Merge(o, q, true)
		}
	})
}

package cloud

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// maxProxied is how much of an answer passes through the API server.
const maxProxied = 4 << 20

// kubeProxy hands a request on to what a node, a pod or a service has listening: /api/v1/nodes/NAME/proxy/pods. The name
// may come with a scheme and a port.
func kubeProxy(r *web.Req, x resource, ns, name, to string) {
	port := ""
	if f := strings.Split(name, ":"); len(f) == 2 {
		name, port = f[0], f[1]
	} else if len(f) == 3 {
		name, port = f[1], f[2]
	}
	o, ok := kubeFind(r, x, ns, name)
	if !ok {
		kubeMissing(r, x, name)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/") && !strings.HasSuffix(to, "/") {
		to += "/"
	}
	if x.Name == "nodes" {
		n := world.NodeOf(r.M.Front(), name)
		if n == nil || port != "" && port != "10250" {
			kubeUnreached(r, "dial tcp "+web.Str(o, "status", "addresses", "0", "address")+":"+port+": connect: connection refused")
			return
		}
		if why := box.NoRoute(r.Deps, r.Sess.Src.Addr(), name); why != "" {
			kubeUnreached(r, why)
			return
		}
		q := *r
		q.Deps = box.NodeDeps(r.Deps, name).Seen(r.Sess.Src.Addr())
		q.M = q.Deps.Machine
		app := kubelet(q.Deps)
		app.Deps = q.Deps
		app.Handle(&q, "/"+to)
		return
	}
	pod := name
	if x.Name == "services" {
		points, _ := cluster.Find("", "endpoints")
		e, _ := kubeFind(r, points, ns, name)
		if pod = web.Str(e, "subsets", "0", "addresses", "0", "targetRef", "name"); pod == "" {
			kubeFail(r, 503, "ServiceUnavailable", fmt.Sprintf("no endpoints available for service %q", name), nil)
			return
		}
		for i, p := range web.List(o, "spec", "ports") {
			if port == "" || port == web.Str(p, "name") || port == strconv.Itoa(web.Int(p, 0, 0, 65535, "port")) {
				port = fmt.Sprint(web.At(e, "subsets", "0", "ports", strconv.Itoa(i), "port"))
				break
			}
		}
		pods, _ := cluster.Find("", "pods")
		o, _ = kubeFind(r, pods, ns, pod)
	}
	for _, c := range web.List(o, "spec", "containers") { // which may have a name for it
		for _, p := range web.List(c, "ports") {
			if n := web.Int(p, 0, 0, 65535, "containerPort"); n > 0 && (port == "" || port == web.Str(p, "name")) {
				port = strconv.Itoa(n)
			}
		}
	}
	if port == "" {
		port = "80"
	}
	at := web.Str(o, "status", "podIP") + ":" + port
	if why := box.NoRoute(r.Deps, r.Sess.Src.Addr(), web.Str(o, "spec", "nodeName")); why != "" {
		kubeUnreached(r, "dial tcp "+at+": connect: no route to host")
		return
	}
	in, ok := podBox(r, ns, pod, "")
	if !ok || !throughPod(r, in, port, to) {
		kubeUnreached(r, "dial tcp "+at+": connect: connection refused")
	}
}

func kubeUnreached(r *web.Req, why string) {
	kubeFail(r, 503, "ServiceUnavailable", "error trying to reach service: "+why, nil)
}

// throughPod sends the request to a port in a pod, in memory, and its answer back. It is false if nothing listens there.
func throughPod(r *web.Req, in *box.Box, port, to string) bool {
	if shell.Dial == nil {
		return false
	}
	ctx, done := context.WithTimeout(r.Context(), 30*time.Second)
	defer done()
	c, err := shell.Dial(ctx, in.Shell(shell.Options{Sess: r.Sess}).Sys(), "tcp", "127.0.0.1", port)
	if err != nil || c == nil {
		return false
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	u := *r.URL
	u.Scheme, u.Host, u.Path, u.RawPath = "http", "localhost:"+port, "/"+to, ""
	q, err := http.NewRequestWithContext(ctx, r.Method, u.String(), bytes.NewReader(r.Body))
	if err != nil {
		return false
	}
	for _, k := range []string{"Accept", "Content-Type", "User-Agent"} {
		if v := r.Header.Get(k); v != "" {
			q.Header.Set(k, v)
		}
	}
	q.Close = true
	if q.Write(c) != nil {
		return false
	}
	a, err := http.ReadResponse(bufio.NewReader(c), q)
	if err != nil {
		return false
	}
	defer func() { _ = a.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(a.Body, maxProxied))
	r.W.Send(a.StatusCode, a.Header.Get("Content-Type"), string(b))
	return true
}

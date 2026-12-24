package cloud

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func init() { web.Register("kubelet", kubelet) } // 10250, TLS

func kubelet(d svc.Deps) *web.App {
	pods, _ := find("", "pods")
	own := func(r *web.Req) []kobj {
		var l []kobj
		for _, k := range clusters.For(r).all(r, pods, "") {
			if web.Str(k.obj, "spec", "nodeName") == r.M.Hostname {
				l = append(l, k)
			}
		}
		return l
	}
	known := func(r *web.Req) bool {
		for _, k := range own(r) {
			if k.ns == r.Arg("ns") && k.name == r.Arg("pod") {
				return true
			}
		}
		r.Text(404, "pod does not exist")
		return false
	}
	list := func(r *web.Req) {
		items := web.A{}
		for _, k := range own(r) {
			items = append(items, k.obj[4:])
		}
		r.W.Send(200, "application/json", web.Go.JSON(web.O{"kind", "PodList", "apiVersion", "v1", "metadata", web.O{}, "items", items}))
	}
	run := func(r *web.Req) {
		if !known(r) {
			return
		}
		src := r.Form().Get("cmd")
		if src == "" {
			r.Text(400, "missing cmd")
			return
		}
		defer podFiles(r, r.Arg("ns"), "default")()
		out, code := r.Output(src, "kubelet run")
		if code != 0 {
			out += fmt.Sprintf("command '%s' exited with %d: ", event.Cut(src, 500), code)
			r.Text(500, out)
			return
		}
		r.W.Send(200, "", out)
	}
	exec := func(r *web.Req) {
		if known(r) {
			podExec(r, r.Arg("ns"), r.Arg("pod"), false)
		}
	}
	return &web.App{Style: web.GoHTTP, TLS: web.TLSFor(d.Machine, fmt.Sprintf("%s@%d", d.Machine.Hostname, d.Machine.Installed.Unix())), MaxBody: 1 << 20,
		Missing:     func(r *web.Req) { r.Text(404, "404 page not found\n") },
		WrongMethod: func(r *web.Req) { r.Text(405, "405: Method Not Allowed") },
		Routes: []web.Route{
			web.On("GET", "/healthz", kubeOK), web.On("GET", "/pods", list), web.On("GET", "/pods/", list),
			web.On("GET", "/runningpods/", func(r *web.Req) {
				items := web.A{}
				for _, k := range own(r) {
					cs := web.A{}
					for _, c := range web.List(k.obj, "spec", "containers") {
						cs = append(cs, web.O{"name", web.Str(c, "name"), "image", web.Str(c, "image"), "resources", web.O{}})
					}
					items = append(items, web.O{"metadata", web.O{"name", k.name, "namespace", k.ns, "uid", web.Str(k.obj, "metadata", "uid")}, "spec", web.O{"containers", cs}, "status", web.O{}})
				}
				r.W.Send(200, "application/json", web.Go.JSON(web.O{"kind", "PodList", "apiVersion", "v1", "metadata", web.O{}, "items", items}))
			}),
			web.On("POST,GET", "/run/{ns}/{pod}/{container}", run), web.On("POST,GET", "/run/{ns}/{pod}/{uid}/{container}", run),
			web.On("POST,GET", "/exec/{ns}/{pod}/{container}", exec), web.On("POST,GET", "/exec/{ns}/{pod}/{uid}/{container}", exec),
			web.On("GET", "/containerLogs/{ns}/{pod}/{container}", func(r *web.Req) {
				if known(r) {
					c := clusters.For(r)
					o, _ := c.get(r, pods, r.Arg("ns"), r.Arg("pod"))
					kubeLog(r, c, r.Arg("ns"), r.Arg("pod"), o)
				}
			}),
			web.On("GET", "/logs/{file...}", func(r *web.Req) {
				p := "/var/log/" + strings.TrimLeft(r.Arg("file"), "/")
				if strings.HasSuffix(p, "/") {
					out, _ := r.Output("ls -1p "+web.Quote(p), "kubelet logs")
					var b strings.Builder
					for l := range strings.Lines(out) {
						l = strings.TrimSpace(l)
						b.WriteString("<a href=\"" + l + "\">" + l + "</a>\n")
					}
					r.HTML(200, "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n"+b.String()+"</pre>\n")
					return
				}
				b, err := r.FS().ReadFile(p)
				if err != nil {
					r.Text(404, "404 page not found\n")
					return
				}
				r.Text(200, string(b))
			}),
			web.On("GET", "/configz", func(r *web.Req) {
				r.W.Send(200, "application/json", web.Go.JSON(web.O{"kubeletconfig", web.O{"syncFrequency", "1m0s", "fileCheckFrequency", "20s", "address", "0.0.0.0", "port", 10250, "authentication", web.O{"webhook", web.O{"enabled", false}, "anonymous", web.O{"enabled", true}}, "authorization", web.O{"mode", "AlwaysAllow"}, "clusterDomain", "cluster.local", "clusterDNS", web.A{"10.96.0.10"}, "maxPods", 110, "cgroupDriver", "systemd"}}))
			}),
			web.On("GET", "/stats/summary", func(r *web.Req) {
				x := telemetry.MemoryAt(r.M, r.Now)
				at := r.Now.Format(time.RFC3339)
				r.W.Send(200, "application/json", web.Go.JSON(web.O{"node", web.O{"nodeName", r.M.Hostname, "startTime", r.M.Boot.UTC().Format(time.RFC3339), "cpu", web.O{"time", at, "usageNanoCores", int64(telemetry.LoadAt(r.M, r.Now)[0] * 1e9)}, "memory", web.O{"time", at, "availableBytes", x.Available << 10, "usageBytes", x.Used() << 10}}, "pods", web.A{}}))
			}),
			web.On("GET", "/metrics", func(r *web.Req) {
				var b web.Metrics
				b.One("kubelet_node_name", "gauge", "[ALPHA] The node's name. The count is always 1.", 1, "node", r.M.Hostname)
				b.One("kubelet_running_pods", "gauge", "[ALPHA] Number of pods that have a running pod sandbox", float64(len(own(r))))
				b.One("process_start_time_seconds", "gauge", "Start time of the process since unix epoch in seconds.", float64(r.M.Boot.Unix()+21))
				r.W.Send(200, web.MetricsType, b.String())
			}),
		}}
}

// podToken is a service account's token.
func podToken(r *web.Req, ns, account string) string {
	enc := base64.RawURLEncoding.EncodeToString
	s := r.M.Seed
	head := web.Compact.JSON(web.O{"alg", "RS256", "kid", s.Hex("kube/kid", 43)})
	body := web.Compact.JSON(web.O{"aud", web.A{"https://kubernetes.default.svc.cluster.local"}, "exp", r.Now.Add(365 * 24 * time.Hour).Unix(), "iat", r.Now.Add(-41 * time.Minute).Unix(), "iss", "https://kubernetes.default.svc.cluster.local", "kubernetes.io", web.O{"namespace", ns, "serviceaccount", web.O{"name", account, "uid", s.UUID("kube/uid/serviceaccounts/" + ns + "/" + account)}}, "sub", "system:serviceaccount:" + ns + ":" + account})
	sig := make([]byte, 256)
	g := s.Rand("kube/sig/" + ns + account)
	for i := range sig {
		sig[i] = byte(g.Uint32())
	}
	return enc([]byte(head)) + "." + enc([]byte(body)) + "." + enc(sig)
}

// podFiles puts a pod's service account token where every pod has it, while a command runs.
func podFiles(r *web.Req, ns, account string) (undo func()) {
	const top, dir = "/run/secrets", "/run/secrets/kubernetes.io/serviceaccount"
	f := r.FS()
	if _, err := f.Stat(top); err == nil {
		return func() {}
	}
	if f.MkdirAll(dir, 0o755) != nil {
		return func() {}
	}
	_ = f.WriteFile(dir+"/token", []byte(podToken(r, ns, account)), 0o644)
	_ = f.WriteFile(dir+"/namespace", []byte(ns), 0o644)
	return func() { _ = f.RemoveAll(top) }
}

// kubeLog sends what a pod printed.
func kubeLog(r *web.Req, c *cluster, ns, name string, o web.O) {
	c.mu.Lock()
	b := c.logs[ns+"/"+name]
	c.mu.Unlock()
	const ct = "text/plain"
	if b == nil {
		out := ""
		if web.Str(o, "metadata", "labels", "app") == "embed" {
			out = "INFO:     Started server process [1]\nINFO:     Waiting for application startup.\nINFO:     Application startup complete.\nINFO:     Uvicorn running on http://0.0.0.0:8080 (Press CTRL+C to quit)\n"
		}
		r.W.Send(200, ct, out)
		return
	}
	follow := r.Q("follow") == "true" || r.Q("follow") == "1"
	r.Stream(ct, "")
	b.follow(r.Context(), func(s string) bool { return r.Stream("", unframe(s)) }, follow && b.started(), "12")
}

// unframe takes Docker's frame headers out of a box's output.
func unframe(s string) string {
	var b strings.Builder
	for len(s) >= 8 {
		n := min(8+int(s[4])<<24+int(s[5])<<16+int(s[6])<<8+int(s[7]), len(s))
		b.WriteString(s[8:n])
		s = s[n:]
	}
	return b.String()
}

// podExec is kubectl exec over a WebSocket: each message starts with the number of its stream.
func podExec(r *web.Req, ns, pod string, attach bool) {
	args := r.URL.Query()["command"]
	args = args[:min(len(args), 256)]
	logRun(r, strings.Join(args, " "), nil, map[string]any{"namespace": ns, "name": pod, "tool": "kubernetes exec"})
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		if up := r.Header.Get("Upgrade"); up != "" { // SPDY, which kubectl tries last
			kubeFail(r, 403, "Forbidden", "unable to upgrade: unable to upgrade streams: "+event.Cut(up, 60)+" is disabled", nil)
			return
		}
		kubeFail(r, 400, "BadRequest", "Upgrade request required", nil)
		return
	}
	r.Idle(boxLife)
	ws := r.Upgrade("v5.channel.k8s.io", "v4.channel.k8s.io", "v4.base64.channel.k8s.io", "channel.k8s.io")
	if ws == nil {
		return
	}
	defer func() { _ = ws.CloseNow() }()
	b := newBox("", "", args)
	on := func(k string) bool { v := r.Q(k); return v == "true" || v == "1" }
	b.tty, b.input = on("tty"), on("stdin")
	if attach || len(args) == 0 {
		b.args = []string{"true"}
	}
	coded := ws.Subprotocol() == "v4.base64.channel.k8s.io"
	send := func(ch byte, p string) bool {
		if coded {
			return ws.Write(r.Context(), websocket.MessageText, []byte(string('0'+rune(ch))+base64.StdEncoding.EncodeToString([]byte(p)))) == nil
		}
		return ws.Write(r.Context(), websocket.MessageBinary, append([]byte{ch}, p...)) == nil
	}
	undo := podFiles(r, ns, "default")
	if !b.start(r, "kubernetes exec", func(int) { undo() }) {
		undo()
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r.Sess.Go(func() { podInput(ctx, ws, b, coded); cancel() })
	b.follow(ctx, func(s string) bool {
		if b.tty {
			return send(1, s)
		}
		for _, ch := range []string{"1", "2"} {
			if out := unframe(choose(s, false, ch)); out != "" && !send(ch[0]-'0', out) {
				return false
			}
		}
		return true
	}, true, "12")
	code, over := b.exit()
	if !over {
		b.kill()
		return
	}
	st := web.O{"metadata", web.O{}, "status", "Success"}
	if code != 0 {
		st = web.O{"metadata", web.O{}, "status", "Failure", "message", fmt.Sprintf("command terminated with non-zero exit code: error executing command %v, exit code %d", args, code), "reason", "NonZeroExitCode", "details", web.O{"causes", web.A{web.O{"reason", "ExitCode", "message", fmt.Sprint(code)}}}}
	}
	send(3, web.Go.JSON(st))
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

// podInput feeds what the client types to the box until the connection ends.
func podInput(ctx context.Context, ws *websocket.Conn, b *box, coded bool) {
	for {
		_, p, err := ws.Read(ctx)
		if err != nil {
			return
		}
		if len(p) == 0 {
			continue
		}
		ch, data := p[0], p[1:]
		if coded {
			ch -= '0'
			if data, err = base64.StdEncoding.DecodeString(string(data)); err != nil {
				return
			}
		}
		switch ch {
		case 0:
			if b.input {
				if _, err := b.typed.Write(data); err != nil && err != io.ErrClosedPipe {
					return
				}
			}
		case 255: // the client closed a stream
			if len(data) > 0 && data[0] == 0 {
				_ = b.typed.Close()
			}
		}
	}
}

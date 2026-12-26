package cloud

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

func init() { web.Register("kubelet", kubelet) } // 10250, TLS

func kubelet(d svc.Deps) *web.App {
	bare := func(k kobj) int { return pick(box.Bare(web.Str(k.Obj, "spec", "containers", "0", "image")), 1, 0) }
	pods, _ := cluster.Find("", "pods")
	own := func(r *web.Req) []kobj {
		var l []kobj
		for _, k := range kubeAll(r, pods, "") {
			if web.Str(k.Obj, "spec", "nodeName") == r.M.Hostname {
				l = append(l, k)
			}
		}
		slices.SortStableFunc(l, func(a, b kobj) int { // in no order that it promises: those that are of use first
			return bare(a) - bare(b)
		})
		return l
	}
	known := func(r *web.Req) bool {
		for _, k := range own(r) {
			if k.NS == r.Arg("ns") && k.Name == r.Arg("pod") {
				return true
			}
		}
		r.Text(404, "pod does not exist")
		return false
	}
	list := func(r *web.Req) {
		items := web.A{}
		for _, k := range own(r) {
			items = append(items, k.Obj[4:])
		}
		r.JSONAs(200, "application/json", web.Go, web.O{"kind", "PodList", "apiVersion", "v1", "metadata", web.O{}, "items", items})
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
		in, ok := podBox(r, r.Arg("ns"), r.Arg("pod"), r.Arg("container"))
		if !ok {
			return
		}
		buf := &web.Buffer{Max: 1 << 20}
		args := []string{"sh", "-c", src}
		if f := strings.Fields(src); !in.Has("sh") && len(f) > 0 {
			args = f
		}
		code := in.Exec(r.Context(), shell.Options{Sess: r.Sess, Stdout: buf, Stderr: buf, OnCommand: func(e *event.Event) bool { e.Data["via"] = "kubelet run"; return true }}, "", args)
		out := buf.String()
		if code != 0 {
			out += fmt.Sprintf("command '%s' exited with %d: ", event.Cut(src, 500), code)
			r.Text(500, out)
			return
		}
		r.W.Send(200, "", out)
	}
	join := func(attach bool) web.Handler {
		return func(r *web.Req) {
			if known(r) {
				podExec(r, r.Arg("ns"), r.Arg("pod"), attach)
			}
		}
	}
	exec, attach := join(false), join(true)
	forward := func(r *web.Req) {
		if known(r) {
			podForward(r, r.Arg("ns"), r.Arg("pod"))
		}
	}
	return &web.App{Style: web.GoHTTP.Waits(0, 90*time.Second), TLS: kubeTLS(d.Machine, certs.Kubelet), MaxBody: 1 << 20,
		Missing:     func(r *web.Req) { r.Text(404, "404 page not found\n") },
		WrongMethod: func(r *web.Req) { r.Text(405, "405: Method Not Allowed") },
		Routes: []web.Route{
			web.On("GET", "/healthz", kubeOK), web.On("GET", "/pods", list), web.On("GET", "/pods/", list),
			web.On("GET", "/runningpods/", func(r *web.Req) {
				items := web.A{}
				for _, k := range own(r) {
					cs := web.A{}
					for _, c := range web.List(k.Obj, "spec", "containers") {
						cs = append(cs, web.O{"name", web.Str(c, "name"), "image", web.Str(c, "image"), "resources", web.O{}})
					}
					items = append(items, web.O{"metadata", web.O{"name", k.Name, "namespace", k.NS, "uid", web.Str(k.Obj, "metadata", "uid")}, "spec", web.O{"containers", cs}, "status", web.O{}})
				}
				r.JSONAs(200, "application/json", web.Go, web.O{"kind", "PodList", "apiVersion", "v1", "metadata", web.O{}, "items", items})
			}),
			web.On("POST,GET", "/run/{ns}/{pod}/{container}", run), web.On("POST,GET", "/run/{ns}/{pod}/{uid}/{container}", run),
			web.On("POST,GET", "/exec/{ns}/{pod}/{container}", exec), web.On("POST,GET", "/exec/{ns}/{pod}/{uid}/{container}", exec),
			web.On("POST,GET", "/attach/{ns}/{pod}/{container}", attach), web.On("POST,GET", "/attach/{ns}/{pod}/{uid}/{container}", attach),
			web.On("POST,GET", "/portForward/{ns}/{pod}", forward), web.On("POST,GET", "/portForward/{ns}/{pod}/{uid}", forward),
			web.On("GET", "/containerLogs/{ns}/{pod}/{container}", func(r *web.Req) {
				if known(r) {
					o, _ := kubeFind(r, pods, r.Arg("ns"), r.Arg("pod"))
					kubeLog(r, r.Arg("ns"), r.Arg("pod"), o)
				}
			}),
			web.On("GET", "/logs/{file...}", kubeletLogs),
			web.On("GET", "/configz", func(r *web.Req) {
				r.JSONAs(200, "application/json", web.Go, web.O{"kubeletconfig", kubeletConfig})
			}),
			web.On("GET", "/stats/summary", func(r *web.Req) {
				x := telemetry.MemoryAt(r.M, r.Now)
				at := r.Now.Format(time.RFC3339)
				r.JSONAs(200, "application/json", web.Go, web.O{"node", web.O{"nodeName", r.M.Hostname, "startTime", r.M.Boot.UTC().Format(time.RFC3339), "cpu", web.O{"time", at, "usageNanoCores", int64(box.JobOf(r.Deps, r.Sess.Src.Addr(), r.Now).Load(r.M, r.Now)[0] * 1e9)}, "memory", web.O{"time", at, "availableBytes", x.Available << 10, "usageBytes", x.Used() << 10}}, "pods", podStats(r, own(r))})
			}),
			web.On("GET", "/metrics", func(r *web.Req) {
				r.Metrics(kubeletMetrics(r, own(r)))
			}),
			web.On("GET", "/metrics/cadvisor", func(r *web.Req) { r.Metrics(cadvisor(r, own(r))) }),
			web.On("GET", "/healthz/{x}", kubeOK),
		}}
}

// kubeletConfig is what kubeadm's configuration comes to with the defaults, but for who is let in.
var kubeletConfig = web.O{"enableServer", true, "staticPodPath", "/etc/kubernetes/manifests", "syncFrequency", "1m0s", "fileCheckFrequency", "20s", "httpCheckFrequency", "20s", "address", "0.0.0.0", "port", 10250,
	"tlsCertFile", "/var/lib/kubelet/pki/kubelet.crt", "tlsPrivateKeyFile", "/var/lib/kubelet/pki/kubelet.key", "rotateCertificates", true,
	"authentication", web.O{"x509", web.O{"clientCAFile", "/etc/kubernetes/pki/ca.crt"}, "webhook", web.O{"enabled", false, "cacheTTL", "2m0s"}, "anonymous", web.O{"enabled", true}},
	"authorization", web.O{"mode", "AlwaysAllow", "webhook", web.O{"cacheAuthorizedTTL", "5m0s", "cacheUnauthorizedTTL", "30s"}},
	"registryPullQPS", 5, "registryBurst", 10, "eventRecordQPS", 50, "eventBurst", 100, "enableDebuggingHandlers", true, "healthzPort", 10248, "healthzBindAddress", "127.0.0.1", "oomScoreAdj", -999,
	"clusterDomain", "cluster.local", "clusterDNS", web.A{"10.96.0.10"}, "streamingConnectionIdleTimeout", "4h0m0s", "nodeStatusUpdateFrequency", "10s", "nodeStatusReportFrequency", "5m0s", "nodeLeaseDurationSeconds", 40,
	"imageMinimumGCAge", "2m0s", "imageMaximumGCAge", "0s", "imageGCHighThresholdPercent", 85, "imageGCLowThresholdPercent", 80, "volumeStatsAggPeriod", "1m0s", "cgroupsPerQOS", true, "cgroupDriver", "systemd",
	"cpuManagerPolicy", "none", "cpuManagerReconcilePeriod", "10s", "memoryManagerPolicy", "None", "topologyManagerPolicy", "none", "topologyManagerScope", "container", "runtimeRequestTimeout", "2m0s",
	"hairpinMode", "promiscuous-bridge", "maxPods", 110, "podPidsLimit", -1, "resolvConf", "/run/systemd/resolve/resolv.conf", "cpuCFSQuota", true, "cpuCFSQuotaPeriod", "100ms", "nodeStatusMaxImages", 50,
	"maxOpenFiles", 1000000, "contentType", "application/vnd.kubernetes.protobuf", "kubeAPIQPS", 50, "kubeAPIBurst", 100, "serializeImagePulls", true,
	"evictionHard", web.O{"imagefs.available", "15%", "imagefs.inodesFree", "5%", "memory.available", "100Mi", "nodefs.available", "10%", "nodefs.inodesFree", "5%"}, "evictionPressureTransitionPeriod", "5m0s",
	"mergeDefaultEvictionSettings", false, "enableControllerAttachDetach", true, "makeIPTablesUtilChains", true, "iptablesMasqueradeBit", 14, "iptablesDropBit", 15, "failSwapOn", true, "memorySwap", web.O{},
	"containerLogMaxSize", "10Mi", "containerLogMaxFiles", 5, "containerLogMaxWorkers", 1, "containerLogMonitorInterval", "10s", "configMapAndSecretChangeDetectionStrategy", "Watch", "enforceNodeAllocatable", web.A{"pods"},
	"volumePluginDir", "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/", "logging", web.O{"format", "text", "flushFrequency", "5s", "verbosity", 0, "options", web.O{"text", web.O{"infoBufferSize", "0"}, "json", web.O{"infoBufferSize", "0"}}},
	"enableSystemLogHandler", true, "enableSystemLogQuery", false, "shutdownGracePeriod", "0s", "shutdownGracePeriodCriticalPods", "0s", "crashLoopBackOff", web.O{}, "enableProfilingHandler", true, "enableDebugFlagsHandler", true,
	"seccompDefault", false, "memoryThrottlingFactor", 0.9, "registerNode", true, "localStorageCapacityIsolation", true, "containerRuntimeEndpoint", "unix:///run/containerd/containerd.sock", "failCgroupV1", false}

// kubeletLogs serves /var/log as http.FileServer does, behind a http.ServeMux: a path with dots in it is sent to what it
// comes to. The mux looks at it before %2f is a slash. The dots that get by it so end at the top of the directory.
func kubeletLogs(r *web.Req) {
	clean := func(p string) string {
		return strings.TrimSuffix(path.Clean(p), "/") + pick(strings.HasSuffix(p, "/"), "/", "")
	}
	if p := r.URL.EscapedPath(); clean(p) != p {
		r.Redirect(301, (&url.URL{Path: clean(p), RawQuery: r.URL.RawQuery}).String())
		return
	}
	at := clean("/" + strings.TrimPrefix(r.URL.Path, "/logs/"))
	fs, p := r.FS(), "/var/log"+at
	x, err := fs.Stat(p)
	if err != nil {
		r.Text(404, "404 page not found\n")
		return
	}
	switch slash := strings.HasSuffix(at, "/"); {
	case x.Mode.IsDir() && !slash:
		r.W.Set("Location", path.Base(at)+"/")
		r.W.WriteHeader(301)
	case !x.Mode.IsDir() && slash:
		r.W.Set("Location", "../"+path.Base(at))
		r.W.WriteHeader(301)
	case x.Mode.IsDir():
		l, _ := fs.ReadDir(p)
		slices.SortFunc(l, func(a, b vfs.Info) int { return strings.Compare(a.Name, b.Name) })
		var b strings.Builder
		for _, x := range l {
			name := x.Name
			if x.Mode.IsDir() {
				name += "/"
			}
			b.WriteString("<a href=\"" + html.EscapeString((&url.URL{Path: name}).String()) + "\">" + html.EscapeString(name) + "</a>\n")
		}
		r.HTML(200, "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n"+b.String()+"</pre>\n")
	default:
		b, err := fs.ReadFile(p)
		if err != nil {
			r.Text(404, "404 page not found\n")
			return
		}
		kind := http.DetectContentType(b)
		if strings.HasSuffix(p, ".gz") {
			kind = "application/gzip"
		}
		r.W.Send(200, kind, string(b))
	}
}

// podBox is the container of a pod.
func podBox(r *web.Req, ns, pod, container string) (*box.Box, bool) {
	s, ok := box.Pod(record(r), r.M.Front(), ns, pod, container)
	if !ok {
		return nil, false
	}
	return box.OpenPod(r.Deps, r.Sess, s), true
}

// kubeLog sends what a pod printed.
func kubeLog(r *web.Req, ns, name string, o web.O) {
	const ct = "text/plain"
	if n := world.NodeOf(r.M.Front(), web.Str(o, "spec", "nodeName")); n != nil && !box.OpenCluster(record(r)).Has("pods/"+ns+"/"+name) {
		for _, p := range world.Pods(n) {
			if p.NS == ns && p.Name == name {
				kubeTail(r, world.PodText(p))
				return
			}
		}
	}
	in, ok := podBox(r, ns, box.Ran(record(r), ns, name), r.Q("container"))
	if !ok {
		r.W.Send(200, ct, "")
		return
	}
	follow := r.Q("follow") == "true" || r.Q("follow") == "1"
	r.Stream(ct, "")
	most := number(r.Q("tailLines"), 1<<20, 1<<20)
	for sent := 0; ; {
		text := in.Log.String()
		if l := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n"); sent == 0 && len(l) > most {
			sent = len(text) - len(strings.Join(l[len(l)-most:], "")) - (len(text) - len(strings.TrimSuffix(text, "\n")))
		}
		if len(text) > sent && !r.Stream("", text[sent:]) {
			return
		}
		if sent = len(text); !follow || !r.Sleep(300*time.Millisecond) {
			return
		}
	}
}

// kubeTail sends the lines that the request wants of what a pod printed long ago, and waits for more if it is to.
func kubeTail(r *web.Req, text string) {
	l := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n")
	if n, err := strconv.Atoi(r.Q("tailLines")); err == nil && n >= 0 {
		l = l[max(0, len(l)-n):]
	}
	if text = strings.Join(l, ""); text != "" {
		text = strings.TrimSuffix(text, "\n") + "\n"
	}
	if f := r.Q("follow"); f != "true" && f != "1" {
		r.W.Send(200, "text/plain", text)
		return
	}
	r.Idle(0)
	for r.Stream("text/plain", text) && r.Sleep(5*time.Second) {
		text = ""
	}
}

// unframe takes Docker's frame headers out of a task's output.
func unframe(s string) string {
	var b strings.Builder
	for len(s) >= 8 {
		n := min(8+int(s[4])<<24+int(s[5])<<16+int(s[6])<<8+int(s[7]), len(s))
		b.WriteString(s[8:n])
		s = s[n:]
	}
	return b.String()
}

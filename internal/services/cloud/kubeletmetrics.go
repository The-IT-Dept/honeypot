package cloud

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// kubeletMetrics is the part of the kubelet's own page that tells what it runs on.
func kubeletMetrics(r *web.Req, pods []kobj) string {
	m := r.M
	up := r.Now.Sub(m.Boot).Seconds() - 21
	grown := func(what string, rate float64) float64 {
		return math.Floor(m.Story.Rate("kubelet/"+what, rate) * m.Story.Grown("kubelet/"+what, up))
	}
	var b web.Metrics
	b.One("apiserver_audit_event_total", "counter", "[ALPHA] Counter of audit events generated and sent to the audit backend.", 0)
	b.One("go_goroutines", "gauge", "Number of goroutines that currently exist.", float64(380+m.Own().Int("kubelet/go", 90)))
	b.One("go_info", "gauge", "Information about the Go environment.", 1, "version", "go1.24.11")
	static := 0
	for _, k := range pods {
		if web.Str(k.Obj, "metadata", "ownerReferences", "0", "kind") == "Node" {
			static++
		}
	}
	b.Head("kubelet_active_pods", "gauge", "[ALPHA] The number of pods the kubelet considers active and which are being considered when admitting new pods.")
	b.Add("kubelet_active_pods", float64(len(pods)-static), "static", "")
	b.Add("kubelet_active_pods", float64(static), "static", "true")
	b.One("kubelet_certificate_manager_client_ttl_seconds", "gauge", "[ALPHA] Gauge of the TTL (time-to-live) of the Kubelet's client certificate.", float64(m.Installed.AddDate(1, 0, 0).Add(26*time.Hour).Unix()-r.Now.Unix()))
	b.One("kubelet_http_requests_total", "counter", "[ALPHA] Number of the http requests received since the server started", grown("http", 0.066), "long_running", "false", "method", "GET", "path", "metrics", "server_type", "readwrite")
	b.One("kubelet_managed_ephemeral_containers", "gauge", "[ALPHA] Current number of ephemeral containers in pods managed by this kubelet.", 0)
	b.One("kubelet_node_name", "gauge", "[ALPHA] The node's name. The count is always 1.", 1, "node", m.Hostname)
	b.Head("kubelet_pleg_relist_duration_seconds", "histogram", "[ALPHA] Duration in seconds for relisting pods in PLEG.")
	b.Add("kubelet_pleg_relist_duration_seconds_sum", grown("relist", 1)*0.0072)
	b.Add("kubelet_pleg_relist_duration_seconds_count", grown("relist", 1))
	b.Head("kubelet_running_containers", "gauge", "[ALPHA] Number of containers currently running")
	n := 0
	for _, k := range pods {
		n += len(web.List(k.Obj, "status", "containerStatuses"))
	}
	b.Add("kubelet_running_containers", float64(n), "container_state", "running")
	b.One("kubelet_running_pods", "gauge", "[ALPHA] Number of pods that have a running pod sandbox", float64(len(pods)))
	b.Head("kubelet_runtime_operations_total", "counter", "[ALPHA] Cumulative number of runtime operations by operation type.")
	for _, x := range []struct {
		op   string
		rate float64
	}{{"container_status", 0.09}, {"exec_sync", 0.1}, {"image_status", 0.02}, {"list_containers", 1.3}, {"list_podsandbox", 1.2}, {"podsandbox_status", 0.08}, {"status", 0.2}, {"version", 0.017}} {
		b.Add("kubelet_runtime_operations_total", grown("op/"+x.op, x.rate), "operation_type", x.op)
	}
	b.One("kubernetes_build_info", "gauge", "[ALPHA] A metric with a constant '1' value labeled by major, minor, git version, git commit, git tree state, build date, Go version, and compiler from which Kubernetes was built, and platform on which it is running.", 1,
		"build_date", "2025-12-09T14:59:13Z", "compiler", "gc", "git_commit", "df11db1c0f08fab3c0baee1e5ce6efbf816af7f1", "git_tree_state", "clean", "git_version", kubeVersion, "go_version", "go1.24.11", "major", "1", "minor", "34", "platform", "linux/amd64")
	b.One("process_cpu_seconds_total", "counter", "Total user and system CPU time spent in seconds.", grown("cpu", 0.031))
	b.One("process_open_fds", "gauge", "Number of open file descriptors.", float64(24+n))
	b.One("process_resident_memory_bytes", "gauge", "Resident memory size in bytes.", float64(118<<20+m.Own().Int("kubelet/rss", 9000)<<12))
	b.One("process_start_time_seconds", "gauge", "Start time of the process since unix epoch in seconds.", float64(m.Boot.Unix()+21))
	return b.String()
}

// cadvisor is what the containers use.
func cadvisor(r *web.Req, pods []kobj) string {
	own := map[string]world.Pod{}
	for _, p := range world.Pods(r.M) {
		own[p.NS+"/"+p.Name] = p
	}
	type row struct {
		labels        []string
		cpu, mem, beg float64
	}
	var l []row
	for _, k := range pods {
		begun, _ := time.Parse(time.RFC3339, web.Str(k.Obj, "status", "startTime"))
		for _, c := range web.List(k.Obj, "status", "containerStatuses") {
			name := web.Str(c, "name")
			cores, kib := 0.0004, int64(900+r.M.Seed.Int("cadvisor/"+k.Name, 4000))
			if p, ok := own[k.NS+"/"+k.Name]; ok {
				cores, kib = p.CPU/100, p.RSS
			}
			id := strings.TrimPrefix(web.Str(c, "containerID"), "containerd://")
			l = append(l, row{[]string{"container", name, "id", "/kubepods.slice/cri-containerd-" + id + ".scope", "image", web.Str(c, "image"), "name", id, "namespace", k.NS, "pod", k.Name}, cores * r.Now.Sub(begun).Seconds(), float64(kib << 10), float64(begun.Unix())})
		}
	}
	var b web.Metrics
	b.One("cadvisor_version_info", "gauge", "A metric with a constant '1' value labeled by kernel version, OS version, docker version, cadvisor version & cadvisor revision.", 1, "cadvisorRevision", "", "cadvisorVersion", "", "dockerVersion", "", "kernelVersion", r.M.Versions.Kernel, "osVersion", "Ubuntu "+r.M.Versions.Ubuntu+" LTS")
	add := func(name, kind, help string, v func(row) float64) {
		b.Head(name, kind, help)
		for _, x := range l {
			b.Add(name, v(x), x.labels...)
		}
	}
	add("container_cpu_usage_seconds_total", "counter", "Cumulative cpu time consumed in seconds.", func(x row) float64 { return math.Round(x.cpu*1e6) / 1e6 })
	add("container_memory_usage_bytes", "gauge", "Current memory usage in bytes, including all memory regardless of when it was accessed", func(x row) float64 { return x.mem * 1.2 })
	add("container_memory_working_set_bytes", "gauge", "Current working set in bytes.", func(x row) float64 { return x.mem })
	add("container_start_time_seconds", "gauge", "Start time of the container since unix epoch in seconds.", func(x row) float64 { return x.beg })
	b.One("machine_cpu_cores", "gauge", "Number of logical CPU cores.", float64(r.M.CPUs), "boot_id", world.Sysctls(r.M)["kernel.random.boot_id"], "machine_id", r.M.MachineID, "system_uuid", world.SystemUUID(r.M))
	b.One("machine_memory_bytes", "gauge", "Amount of memory installed on the machine.", float64(telemetry.MemoryAt(r.M, r.Now).Total<<10), "boot_id", world.Sysctls(r.M)["kernel.random.boot_id"], "machine_id", r.M.MachineID, "system_uuid", world.SystemUUID(r.M))
	return b.String()
}

// podStats are the pods in the kubelet's summary.
func podStats(r *web.Req, pods []kobj) web.A {
	use, _ := cluster.Find(cluster.Measured, "pods")
	at, out := r.Now.Format(time.RFC3339), web.A{}
	used := map[string]web.O{}
	for _, k := range view(r).All(use, "") {
		used[k.NS+"/"+k.Name] = k.Obj
	}
	for _, k := range pods {
		cs := web.A{}
		for i, c := range web.List(k.Obj, "status", "containerStatuses") {
			var nano, kib int64
			u := web.At(used[k.NS+"/"+k.Name], "containers", fmt.Sprint(i), "usage")
			_, _ = fmt.Sscanf(web.Str(u, "cpu"), "%dn", &nano)
			_, _ = fmt.Sscanf(web.Str(u, "memory"), "%dKi", &kib)
			cs = append(cs, web.O{"name", web.Str(c, "name"), "startTime", web.Str(k.Obj, "status", "startTime"), "cpu", web.O{"time", at, "usageNanoCores", nano}, "memory", web.O{"time", at, "usageBytes", kib << 10 * 6 / 5, "workingSetBytes", kib << 10, "rssBytes", kib << 10 * 4 / 5}})
		}
		out = append(out, web.O{"podRef", web.O{"name", k.Name, "namespace", k.NS, "uid", web.Str(k.Obj, "metadata", "uid")}, "startTime", web.Str(k.Obj, "status", "startTime"), "containers", cs})
	}
	return out
}

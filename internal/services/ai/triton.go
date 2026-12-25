package ai

import (
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func init() {
	web.Register("triton", triton)      // 8000
	web.Register("dcgm-exporter", dcgm) // 9400
}

func triton(d svc.Deps) *web.App {
	style := web.Style{Order: []string{"Content-Type", "Content-Length", "Transfer-Encoding", "*", "Connection"}, JSON: web.Go}
	pick := d.Machine.Seed.Pick
	models := []string{pick("triton/text", "bge-reranker-v2-m3", "bge-m3", "e5-large-v2", "gte-large", "jina-reranker-v2"), pick("triton/vision", "yolov9-c", "yolov8x", "rtdetr-l", "yolo11m", "resnet50")}
	model := func(h func(*web.Req, string)) web.Handler {
		return func(r *web.Req) {
			for _, m := range models {
				if m == r.Arg("model") {
					h(r, m)
					return
				}
			}
			n := event.Cut(r.Arg("model"), 200)
			r.JSON(404, web.O{"error", "Request for unknown model: '" + n + "' is not found"})
		}
	}
	meta := model(func(r *web.Req, m string) {
		r.JSON(200, web.O{"name", m, "versions", web.A{"1"}, "platform", "onnxruntime_onnx", "inputs", web.A{web.O{"name", "input", "datatype", "FP32", "shape", web.A{-1, 3, 640, 640}}}, "outputs", web.A{web.O{"name", "output", "datatype", "FP32", "shape", web.A{-1, 84, 8400}}}})
	})
	ok := func(r *web.Req) { r.W.WriteHeader(200) }
	infer := model(func(r *web.Req, m string) {
		in := r.In()
		r.Log(event.Event{Kind: event.Prompt, Command: event.Cut(string(r.Body), 4096), Data: map[string]any{"model": m, "shared_memory": web.At(in, "inputs", "0", "parameters", "shared_memory_region")}})
		if web.List(in, "inputs") == nil {
			r.JSON(400, web.O{"error", "failed to parse the request JSON buffer: The document is empty. at 0"})
			return
		}
		if s := web.Str(in, "inputs", "0", "parameters", "shared_memory_region"); s != "" {
			r.JSON(400, web.O{"error", "failed to open shared memory region: '" + event.Cut(s, 200) + "'"})
			return
		}
		v := web.A{}
		for _, f := range mind.Vector(string(r.Body[:min(len(r.Body), 4096)]), 84) {
			v = append(v, f)
		}
		r.JSON(200, web.O{"model_name", m, "model_version", "1", "outputs", web.A{web.O{"name", "output", "datatype", "FP32", "shape", web.A{1, 84}, "data", v}}})
	})
	return &web.App{Style: style, MaxBody: 4 << 20, Missing: func(r *web.Req) {
		r.W.Send(404, "text/html", "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n")
	}, WrongMethod: func(r *web.Req) {
		r.W.Send(405, "text/html", "<html><head><title>405 Method Not Allowed</title></head><body><h1>Method Not Allowed</h1></body></html>\n")
	},
		Routes: []web.Route{
			web.On("GET", "/v2", func(r *web.Req) {
				r.JSON(200, web.O{"name", "triton", "version", "2.76.0", "extensions", web.A{"infer_response_complete", "kserve", "generate", "kserve_shared_memory", "kserve_cuda_shared_memory", "binary_tensor_data", "parameters", "statistics", "trace", "logging"}})
			}),
			web.On("GET", "/v2/health/live", ok), web.On("GET", "/v2/health/ready", ok),
			web.On("GET", "/v2/models/{model}", meta), web.On("GET", "/v2/models/{model}/versions/{v}", meta), web.On("GET", "/v2/models/{model}/ready", model(func(r *web.Req, _ string) { ok(r) })),
			web.On("GET", "/v2/models/{model}/config", model(func(r *web.Req, m string) {
				r.JSON(200, web.O{"name", m, "platform", "onnxruntime_onnx", "max_batch_size", 8, "instance_group", web.A{web.O{"name", m, "kind", "KIND_GPU", "count", 1, "gpus", web.A{0}}}})
			})),
			web.On("GET", "/v2/models/{model}/stats", model(func(r *web.Req, m string) {
				n := telemetry.Counter(r.M, "triton/"+m, 0.4, r.Now)
				r.JSON(200, web.O{"model_stats", web.A{web.O{"name", m, "version", "1", "last_inference", r.Now.Add(-3 * time.Second).UnixMilli(), "inference_count", n, "execution_count", n * 5 / 8, "inference_stats", web.O{}}}})
			})),
			web.On("POST", "/v2/models/{model}/infer", infer), web.On("POST", "/v2/models/{model}/versions/{v}/infer", infer),
			web.On("GET", "/v2/repository/index", ok),
			web.On("GET", "/metrics", func(r *web.Req) {
				var b web.Metrics
				b.Head("triton_gpu_utilization", "gauge", "GPU utilization rate [0.0 - 1.0)")
				for _, g := range gpus(r) {
					b.Add("triton_gpu_utilization", float64(g.UtilPct)/100, "gpu_uuid", g.UUID)
				}
				r.W.Send(200, "text/plain; charset=utf-8", b.String())
			}),
		}}
}

func dcgm(d svc.Deps) *web.App {
	return &web.App{Up: published(d, 9400), Style: web.GoHTTP.Waits(10*time.Second, 10*time.Second), Missing: func(r *web.Req) { // it serves its front page for every path but these
		r.Bare(200, "<html>\n<head><title>GPU Exporter</title></head>\n<body>\n<h1>GPU Exporter</h1>\n<p><a href=\"./metrics\">Metrics</a></p>\n</body>\n</html>")
	}, Routes: []web.Route{
		web.On("GET", "/metrics", func(r *web.Req) { r.Metrics(DCGMMetrics(r, nil)) }),
		web.On("GET", "/health", func(r *web.Req) { r.Bare(200, "OK") }),
	}}
}

// engine is the share of the time in which the graphics engine was active: the profiler's own count, over another window
// than the utilisation in percent, so the two are near each other and never the same.
func engine(m *identity.Machine, g telemetry.GPU, now time.Time) float64 {
	return min(1, max(0, float64(g.UtilPct)/100*(1-m.Story.Gauge("dcgm/engine/"+g.UUID, 0.004, 0.06, now))))
}

// DCGMMetrics is the exporter's page, or only what is wanted of it. The readings are the ones nvidia-smi gives.
func DCGMMetrics(r *web.Req, only func(string) bool) string {
	var b strings.Builder
	m := r.M
	all := gpus(r)
	for _, f := range []struct {
		name, help, kind string
		v                func(g telemetry.GPU) string
	}{
		{"DCGM_FI_DEV_SM_CLOCK", "SM clock frequency (in MHz).", "gauge", func(g telemetry.GPU) string { return itoa(g.SMClockMHz) }},
		{"DCGM_FI_DEV_MEM_CLOCK", "Memory clock frequency (in MHz).", "gauge", func(g telemetry.GPU) string { return itoa(g.MemClkMHz) }},
		{"DCGM_FI_DEV_MEMORY_TEMP", "Memory temperature (in C).", "gauge", func(g telemetry.GPU) string { return itoa(g.MemTempC) }},
		{"DCGM_FI_DEV_GPU_TEMP", "GPU temperature (in C).", "gauge", func(g telemetry.GPU) string { return itoa(g.TempC) }},
		{"DCGM_FI_DEV_POWER_USAGE", "Power draw (in W).", "gauge", func(g telemetry.GPU) string { return fmt.Sprintf("%.6f", g.PowerW) }},
		{"DCGM_FI_DEV_TOTAL_ENERGY_CONSUMPTION", "Total energy consumption since boot (in mJ).", "counter", func(g telemetry.GPU) string {
			return fmt.Sprint(telemetry.Energy(m, g.Index, r.Now))
		}},
		{"DCGM_FI_DEV_PCIE_REPLAY_COUNTER", "Total number of PCIe retries.", "counter", func(telemetry.GPU) string { return "0" }},
		{"DCGM_FI_DEV_GPU_UTIL", "GPU utilization (in %).", "gauge", func(g telemetry.GPU) string { return itoa(g.UtilPct) }},
		{"DCGM_FI_DEV_MEM_COPY_UTIL", "Memory utilization (in %).", "gauge", func(g telemetry.GPU) string { return itoa(g.MemUtilPct) }},
		{"DCGM_FI_DEV_ENC_UTIL", "Encoder utilization (in %).", "gauge", func(telemetry.GPU) string { return "0" }},
		{"DCGM_FI_DEV_DEC_UTIL", "Decoder utilization (in %).", "gauge", func(telemetry.GPU) string { return "0" }},
		{"DCGM_FI_DEV_XID_ERRORS", "Value of the last XID error encountered.", "gauge", func(telemetry.GPU) string { return "0" }},
		{"DCGM_FI_DEV_FB_FREE", "Framebuffer memory free (in MiB).", "gauge", func(g telemetry.GPU) string { return itoa(m.GPUMemMiB - g.MemUsedMiB - 735) }},
		{"DCGM_FI_DEV_FB_USED", "Framebuffer memory used (in MiB).", "gauge", func(g telemetry.GPU) string { return itoa(g.MemUsedMiB) }},
		{"DCGM_FI_DEV_UNCORRECTABLE_REMAPPED_ROWS", "Number of remapped rows for uncorrectable errors", "counter", func(telemetry.GPU) string { return "0" }},
		{"DCGM_FI_DEV_NVLINK_BANDWIDTH_TOTAL", "Total number of NVLink bandwidth counters for all lanes.", "counter", func(g telemetry.GPU) string {
			return fmt.Sprint(telemetry.Counter(m, "dcgm/nvlink/"+g.UUID, 61000, r.Now))
		}},
		{"DCGM_FI_PROF_GR_ENGINE_ACTIVE", "Ratio of time the graphics engine is active.", "gauge", func(g telemetry.GPU) string { return fmt.Sprintf("%.6f", engine(m, g, r.Now)) }},
	} {
		if only != nil && !only(f.name) {
			continue
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %[1]s %[3]s\n", f.name, f.help, f.kind)
		for _, g := range all {
			fmt.Fprintf(&b, "%s{gpu=\"%d\",UUID=%q,pci_bus_id=%q,device=\"nvidia%[2]d\",modelName=%[5]q,Hostname=%[6]q,DCGM_FI_DRIVER_VERSION=%[7]q} %[8]s\n", f.name, g.Index, g.UUID, g.BusID, m.GPUName, m.Hostname, m.Versions.Driver, f.v(g))
		}
	}
	return b.String()
}

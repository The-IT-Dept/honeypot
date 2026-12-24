package ai

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	web.Register("comfyui", comfyui) // 8188
	web.Register("sdwebui", sdwebui) // 7860
	web.Register("gradio", gradio)   // 7860
}

const comfyVersion = "0.49.0"

// studio is what a source did to ComfyUI: the nodes it "installed", and the prompts it queued.
type studio struct {
	mu      sync.Mutex
	pending []string // installed, waiting for a restart
	nodes   []string
	down    time.Time // the pretend restart ends then
	history web.O
	n       int
}

var studios web.PerSource[studio]

// codeNodes are the custom nodes attackers install because they run code, by a word in the package's address.
var codeNodes = map[string]string{"srl": "SrlEval", "fl-nodes": "FL_CodeNode", "fill-nodes": "FL_CodeNode", "evaluate": "EvaluateMultiple1", "shell": "Shell-Executor", "pyobjects": "ExecPython"}

func comfyui(svc.Deps) *web.App {
	installed := func(r *web.Req) {
		src := strings.TrimSpace(string(r.Body))
		r.Log(event.Event{Kind: event.Download, URL: event.Cut(src, 2048), Data: map[string]any{"outcome": "pretended", "tool": "comfyui-manager"}})
		s := studios.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		name := "FL_CodeNode"
		for k, v := range codeNodes {
			if strings.Contains(strings.ToLower(src), k) {
				name = v
			}
		}
		if len(s.pending) < 8 {
			s.pending = append(s.pending, name)
		}
		r.W.WriteHeader(200)
	}
	routes := []web.Route{
		web.On("GET", "/system_stats", comfyStats), web.On("GET", "/object_info", comfyNodes), web.On("GET", "/object_info/{name}", comfyNodes),
		web.On("GET", "/prompt", func(r *web.Req) { r.JSON(200, web.O{"exec_info", web.O{"queue_remaining", 0}}) }), web.On("POST", "/prompt", comfyPrompt),
		web.On("GET", "/queue", func(r *web.Req) { r.JSON(200, web.O{"queue_running", web.A{}, "queue_pending", web.A{}}) }),
		web.On("POST", "/queue", func(r *web.Req) { r.W.WriteHeader(200) }), web.On("POST", "/interrupt", func(r *web.Req) { r.W.WriteHeader(200) }), web.On("POST", "/free", func(r *web.Req) { r.W.WriteHeader(200) }),
		web.On("GET", "/history", comfyHistory), web.On("GET", "/history/{id}", comfyHistory),
		web.On("POST", "/history", func(r *web.Req) {
			s := studios.For(r)
			s.mu.Lock()
			defer s.mu.Unlock()
			if web.Bool(r.In(), "clear") {
				s.history = nil
			}
			r.W.WriteHeader(200)
		}),
		web.On("GET", "/embeddings", func(r *web.Req) { r.JSON(200, web.A{}) }), web.On("GET", "/extensions", func(r *web.Req) {
			r.JSON(200, web.A{"/extensions/core/clipspace.js", "/extensions/core/groupNode.js", "/extensions/ComfyUI-Manager/comfyui-manager.js"})
		}),
		web.On("GET", "/models", func(r *web.Req) {
			r.JSON(200, web.A{"checkpoints", "loras", "vae", "text_encoders", "diffusion_models", "clip_vision", "controlnet", "upscale_models"})
		}),
		web.On("GET", "/models/{kind}", func(r *web.Req) {
			r.JSON(200, map[string]web.A{"checkpoints": checkpoints(), "vae": {"ae.safetensors"}, "loras": {}}[r.Arg("kind")])
		}),
		web.On("GET", "/users", func(r *web.Req) { r.JSON(200, web.O{"storage", "server", "migrated", true}) }),
		web.On("GET", "/view", func(r *web.Req) { r.W.WriteHeader(404) }),
		web.On("POST", "/upload/image", func(r *web.Req) {
			sum, _ := r.Deps.Quarantine.Put(r.Body)
			r.Log(event.Event{Kind: event.FileUpload, SHA256: sum, Size: int64(len(r.Body))})
			r.JSON(200, web.O{"name", "image.png", "subfolder", "", "type", "input"})
		}),
		web.On("POST", "/customnode/install/pip", installed), web.On("POST", "/customnode/install/git_url", installed), web.On("POST", "/customnode/install", installed), web.On("POST", "/manager/queue/install", installed),
		web.On("GET", "/customnode/getlist", func(r *web.Req) { r.JSON(200, web.O{"channel", "default", "node_packs", web.O{}}) }),
		web.On("GET", "/manager/version", func(r *web.Req) { r.Text(200, "V3.39.2") }),
		web.On("GET,POST", "/manager/reboot", func(r *web.Req) {
			s := studios.For(r)
			s.mu.Lock()
			s.nodes, s.pending = append(s.nodes, s.pending...), nil
			s.nodes = s.nodes[max(0, len(s.nodes)-16):]
			s.down = r.Now.Add(time.Duration(11 * web.Pace * float64(time.Second)))
			s.mu.Unlock()
			r.Command("comfyui reboot", nil)
			r.W.WriteHeader(200)
		}),
		web.On("GET", "/ws", comfySocket),
	}
	for _, x := range routes[:len(routes):len(routes)] { // every route is under /api as well
		routes = append(routes, web.On(x.Methods, "/api"+x.Path, x.Do))
	}
	routes = append(routes, web.On("GET", "/", func(r *web.Req) {
		r.W.Send(200, "text/html", `<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>ComfyUI</title><meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no"><link rel="stylesheet" type="text/css" href="user.css"/><script type="module" crossorigin src="./assets/index-`+r.M.Seed.Hex("comfy/js", 8)+`.js"></script></head><body class="litegraph grid"><div id="vue-app"></div></body></html>`)
	}))
	style := web.Aiohttp
	return &web.App{Style: style, MaxBody: 4 << 20, Routes: routes, Missing: func(r *web.Req) { r.Text(404, "404: Not Found") }, WrongMethod: func(r *web.Req) { r.Text(405, "405: Method Not Allowed") },
		Before: func(r *web.Req) bool { // while it "restarts" nothing answers
			s := studios.For(r)
			s.mu.Lock()
			defer s.mu.Unlock()
			if r.Now.Before(s.down) {
				r.W.Set("Connection", "close")
				r.Text(502, "502: Bad Gateway")
				return false
			}
			return true
		}}
}

func checkpoints() web.A {
	return web.A{"flux1-dev-fp8.safetensors", "sd_xl_base_1.0.safetensors", "sd3.5_large_fp8_scaled.safetensors"}
}

func comfyStats(r *web.Req) {
	ram, free := ramBytes(r)
	v, vfree := gpuMemory(r)
	r.JSON(200, web.O{"system", web.O{"os", "linux", "ram_total", ram, "ram_free", free, "comfyui_version", comfyVersion, "required_frontend_version", "1.36.14", "installed_templates_version", "0.7.69", "required_templates_version", "0.7.69", "comfy_package_versions", web.A{},
		"python_version", "3.12.3 (main, Nov  6 2025, 13:44:16) [GCC 13.3.0]", "pytorch_version", "2.11.0+cu130", "embedded_python", false, "deploy_environment", "local-git", "argv", web.A{"main.py", "--listen", "0.0.0.0", "--port", "8188"}},
		"devices", web.A{web.O{"name", "cuda:0 " + r.M.GPUName + " : cudaMallocAsync", "type", "cuda", "index", 0, "vram_total", v, "vram_free", vfree, "torch_vram_total", 0, "torch_vram_free", 0}}})
}

// comfyNodes describes the node types: the usual ones, and any the source installed.
func comfyNodes(r *web.Req) {
	samplers := web.A{"euler", "euler_ancestral", "heun", "dpmpp_2m", "dpmpp_2m_sde", "dpmpp_3m_sde", "ddim", "uni_pc"}
	num := func(def, lo, hi, step any) web.A {
		return web.A{"INT", web.O{"default", def, "min", lo, "max", hi, "step", step}}
	}
	fl := func(def, lo, hi, step any) web.A {
		return web.A{"FLOAT", web.O{"default", def, "min", lo, "max", hi, "step", step}}
	}
	one := func(s string) web.A { return web.A{s} }
	text := web.A{"STRING", web.O{"multiline", true, "dynamicPrompts", true}}
	l := web.O{}
	add := func(name, title, category, module string, out web.A, node bool, req web.O) {
		order := web.A{}
		for i := 0; i < len(req); i += 2 {
			order = append(order, req[i])
		}
		l = append(l, name, web.O{"input", web.O{"required", req}, "input_order", web.O{"required", order}, "is_input_list", false, "output", out, "output_is_list", slices.Repeat(web.A{false}, len(out)), "output_name", out,
			"name", name, "display_name", title, "description", "", "python_module", module, "category", category, "output_node", node, "deprecated", false, "experimental", false})
	}
	core := func(name, title, category string, out web.A, req ...any) {
		add(name, title, category, "nodes", out, strings.HasPrefix(name, "Save") || strings.HasPrefix(name, "Preview"), req)
	}
	core("KSampler", "KSampler", "sampling", web.A{"LATENT"}, "model", one("MODEL"), "seed", num(0, 0, 1<<53, 1), "steps", num(20, 1, 10000, 1), "cfg", fl(8.0, 0.0, 100.0, 0.1), "sampler_name", web.A{samplers}, "scheduler", web.A{web.A{"simple", "normal", "karras", "exponential", "sgm_uniform"}}, "positive", one("CONDITIONING"), "negative", one("CONDITIONING"), "latent_image", one("LATENT"), "denoise", fl(1.0, 0.0, 1.0, 0.01))
	core("CheckpointLoaderSimple", "Load Checkpoint", "loaders", web.A{"MODEL", "CLIP", "VAE"}, "ckpt_name", web.A{checkpoints()})
	core("CLIPTextEncode", "CLIP Text Encode (Prompt)", "conditioning", web.A{"CONDITIONING"}, "text", text, "clip", one("CLIP"))
	core("CLIPSetLastLayer", "CLIP Set Last Layer", "conditioning", web.A{"CLIP"}, "clip", one("CLIP"), "stop_at_clip_layer", num(-1, -24, -1, 1))
	core("VAEDecode", "VAE Decode", "latent", web.A{"IMAGE"}, "samples", one("LATENT"), "vae", one("VAE"))
	core("VAEEncode", "VAE Encode", "latent", web.A{"LATENT"}, "pixels", one("IMAGE"), "vae", one("VAE"))
	core("VAELoader", "Load VAE", "loaders", web.A{"VAE"}, "vae_name", web.A{web.A{"ae.safetensors", "pixel_space"}})
	core("EmptyLatentImage", "Empty Latent Image", "latent", web.A{"LATENT"}, "width", num(512, 16, 16384, 8), "height", num(512, 16, 16384, 8), "batch_size", num(1, 1, 4096, 1))
	core("LatentUpscale", "Upscale Latent", "latent", web.A{"LATENT"}, "samples", one("LATENT"), "upscale_method", web.A{web.A{"nearest-exact", "bilinear", "area", "bicubic", "bislerp"}}, "width", num(512, 0, 16384, 8), "height", num(512, 0, 16384, 8), "crop", web.A{web.A{"disabled", "center"}})
	core("LoraLoader", "Load LoRA", "loaders", web.A{"MODEL", "CLIP"}, "model", one("MODEL"), "clip", one("CLIP"), "lora_name", web.A{web.A{}}, "strength_model", fl(1.0, -100.0, 100.0, 0.01), "strength_clip", fl(1.0, -100.0, 100.0, 0.01))
	core("UNETLoader", "Load Diffusion Model", "advanced/loaders", web.A{"MODEL"}, "unet_name", web.A{web.A{"flux1-dev.safetensors"}}, "weight_dtype", web.A{web.A{"default", "fp8_e4m3fn", "fp8_e4m3fn_fast", "fp8_e5m2"}})
	core("DualCLIPLoader", "DualCLIPLoader", "advanced/loaders", web.A{"CLIP"}, "clip_name1", web.A{web.A{"clip_l.safetensors", "t5xxl_fp16.safetensors"}}, "clip_name2", web.A{web.A{"clip_l.safetensors", "t5xxl_fp16.safetensors"}}, "type", web.A{web.A{"sdxl", "sd3", "flux", "hunyuan_video"}})
	core("LoadImage", "Load Image", "image", web.A{"IMAGE", "MASK"}, "image", web.A{web.A{"example.png"}, web.O{"image_upload", true}})
	core("SaveImage", "Save Image", "image", web.A{}, "images", one("IMAGE"), "filename_prefix", web.A{"STRING", web.O{"default", "ComfyUI"}})
	core("PreviewImage", "Preview Image", "image", web.A{}, "images", one("IMAGE"))
	core("ImageScale", "Upscale Image", "image/upscaling", web.A{"IMAGE"}, "image", one("IMAGE"), "upscale_method", web.A{web.A{"nearest-exact", "bilinear", "area", "bicubic", "lanczos"}}, "width", num(512, 0, 16384, 1), "height", num(512, 0, 16384, 1), "crop", web.A{web.A{"disabled", "center"}})
	core("ConditioningCombine", "Conditioning (Combine)", "conditioning", web.A{"CONDITIONING"}, "conditioning_1", one("CONDITIONING"), "conditioning_2", one("CONDITIONING"))
	core("ControlNetLoader", "Load ControlNet Model", "loaders", web.A{"CONTROL_NET"}, "control_net_name", web.A{web.A{}})
	s := studios.For(r)
	s.mu.Lock()
	for _, n := range s.nodes {
		add(n, n, "custom", "custom_nodes."+n, web.A{"*"}, true, web.O{"code", text})
	}
	s.mu.Unlock()
	if n := r.Arg("name"); n != "" {
		if v := l.Get(n); v != nil {
			l = web.O{n, v}
		} else {
			l = web.O{}
		}
	}
	r.JSON(200, l)
}

// comfyPrompt queues a graph. Code inside its nodes is recorded, and the shell commands in it run in the fake shell.
func comfyPrompt(r *web.Req) {
	in := r.In()
	graph, _ := web.At(in, "prompt").(map[string]any)
	if graph == nil {
		r.JSON(400, web.O{"error", web.O{"type", "no_prompt", "message", "No prompt provided", "details", "No prompt provided", "extra_info", web.O{}}, "node_errors", web.O{}})
		return
	}
	output := ""
	for _, n := range graph {
		kind := web.Str(n, "class_type")
		inputs, _ := web.At(n, "inputs").(map[string]any)
		for k, v := range inputs {
			s, _ := v.(string)
			if s == "" {
				continue
			}
			low := strings.ToLower(kind)
			switch {
			case strings.HasPrefix(kind, "CLIPText"):
				r.Log(event.Event{Kind: event.Prompt, Command: s, Data: map[string]any{"model": "comfyui"}})
			case strings.Contains(low, "code") || strings.Contains(low, "eval") || strings.Contains(low, "exec") || strings.Contains(low, "shell") || strings.Contains(low, "python"):
				r.Sess.Tag("code-execution")
				r.Log(event.Event{Kind: "comfyui.code", Command: s, Data: map[string]any{"node": kind, "input": k}})
				cmd, ok := web.ShellIn(s)
				if strings.Contains(low, "shell") {
					cmd, ok = s, true
				}
				if ok && output == "" { // one for each request is enough
					output, _ = r.Output(cmd, "comfyui node")
				}
			}
		}
	}
	s := studios.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	id := web.UUID()
	out := web.O{}
	if output != "" {
		out = web.O{"1", web.O{"text", web.A{event.Cut(output, 4096)}}}
	}
	if s.history = append(s.history, id, web.O{"prompt", web.A{s.n, id, web.O{}, web.O{}, web.A{}}, "outputs", out, "status", web.O{"status_str", "success", "completed", true, "messages", web.A{}}, "meta", web.O{}}); len(s.history) > 32 {
		s.history = s.history[2:]
	}
	r.JSON(200, web.O{"prompt_id", id, "number", s.n, "node_errors", web.O{}})
	s.n++
}

func comfyHistory(r *web.Req) {
	s := studios.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if id := r.Arg("id"); id != "" {
		if v := s.history.Get(id); v != nil {
			r.JSON(200, web.O{id, v})
			return
		}
		r.JSON(200, web.O{})
		return
	}
	r.JSON(200, s.history.With())
}

func comfySocket(r *web.Req) {
	c := r.Upgrade()
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	hello := web.O{"type", "status", "data", web.O{"status", web.O{"exec_info", web.O{"queue_remaining", 0}}, "sid", pick(r.Q("clientId") != "", event.Cut(r.Q("clientId"), 64), web.RandomHex(16))}}
	if c.Write(r.Context(), 1, []byte(web.Python.JSON(hello))) != nil {
		return
	}
	for {
		if _, _, err := c.Read(r.Context()); err != nil {
			return
		}
	}
}

// picture is a dull generated image: two soft colours blended across, in base64.
func picture(seed uint64, w, h int) string {
	at := func(shift uint) color.RGBA {
		return color.RGBA{uint8(90 + seed>>shift%120), uint8(90 + seed>>(shift+8)%120), uint8(90 + seed>>(shift+16)%120), 255}
	}
	a, b := at(0), at(24)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	mix := func(x, y uint8, k int) uint8 { return uint8((int(x)*(256-k) + int(y)*k) >> 8) }
	for y := range h {
		for x := range w {
			k := (x + y) * 255 / (w + h)
			img.SetRGBA(x, y, color.RGBA{mix(a.R, b.R, k), mix(a.G, b.G, k), mix(a.B, b.B, k), 255})
		}
	}
	var buf bytes.Buffer
	_ = (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&buf, img)
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func sdwebui(svc.Deps) *web.App {
	model := func(r *web.Req, name string) web.O {
		sum := r.M.Seed.Hex("sd/"+name, 64)
		return web.O{"title", name + ".safetensors [" + sum[:10] + "]", "model_name", name, "hash", sum[:10], "sha256", sum, "filename", "/opt/stable-diffusion-webui/models/Stable-diffusion/" + name + ".safetensors", "config", nil}
	}
	list := func(names ...string) web.Handler {
		return func(r *web.Req) {
			l := web.A{}
			for _, n := range names {
				l = append(l, web.O{"name", n, "aliases", web.A{}, "options", web.O{}})
			}
			r.JSON(200, l)
		}
	}
	paint := func(r *web.Req) {
		in := r.In()
		if in == nil {
			r.JSON(422, web.O{"detail", web.A{web.O{"loc", web.A{"body"}, "msg", "value is not a valid dict", "type", "type_error.dict"}}})
			return
		}
		text := web.Str(in, "prompt")
		w, h := web.Int(in, 512, 64, 1024, "width"), web.Int(in, 512, 64, 1024, "height")
		r.Log(event.Event{Kind: event.Prompt, Command: text, Data: map[string]any{"model": "stable-diffusion", "negative": web.Str(in, "negative_prompt"), "script": web.Str(in, "script_name")}})
		select {
		case speaking <- struct{}{}:
			defer func() { <-speaking }()
		default:
			r.JSON(503, web.O{"error", "OutOfMemoryError", "detail", "", "body", "", "errors", "CUDA out of memory."})
			return
		}
		if !r.Sleep(time.Duration(web.Int(in, 20, 1, 60, "steps")) * 70 * time.Millisecond) {
			return
		}
		seed := hash(text, itoa(w), itoa(h))
		r.JSON(200, web.O{"images", web.A{picture(seed, w, h)}, "parameters", web.O{"prompt", event.Cut(text, 2000), "negative_prompt", "", "seed", -1, "steps", web.Int(in, 20, 1, 150, "steps"), "width", w, "height", h, "cfg_scale", 7.0, "sampler_name", nil},
			"info", web.Python.JSON(web.O{"seed", seed % (1 << 32), "width", w, "height", h, "sampler_name", "DPM++ 2M", "cfg_scale", 7.0, "steps", web.Int(in, 20, 1, 150, "steps"), "sd_model_name", "sd_xl_base_1.0", "version", "v1.10.1"})})
	}
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, Missing: notFound, WrongMethod: wrongMethod, Routes: append([]web.Route{
		web.On("GET", "/", func(r *web.Req) { r.HTML(200, gradioPage("Stable Diffusion", "3.41.2")) }),
		web.On("GET", "/sdapi/v1/sd-models", func(r *web.Req) {
			r.JSON(200, web.A{model(r, "sd_xl_base_1.0"), model(r, "dreamshaper_8"), model(r, "v1-5-pruned-emaonly")})
		}),
		web.On("GET", "/sdapi/v1/samplers", list("DPM++ 2M", "DPM++ SDE", "Euler a", "Euler", "LMS", "Heun", "DDIM", "UniPC")), web.On("GET", "/sdapi/v1/upscalers", list("None", "Lanczos", "Nearest", "ESRGAN_4x", "R-ESRGAN 4x+")),
		web.On("GET", "/sdapi/v1/loras", func(r *web.Req) { r.JSON(200, web.A{}) }), web.On("GET", "/sdapi/v1/scripts", func(r *web.Req) {
			r.JSON(200, web.O{"txt2img", web.A{"prompt matrix", "prompts from file or textbox", "x/y/z plot"}, "img2img", web.A{"img2img alternative test", "loopback", "outpainting mk2"}})
		}),
		web.On("GET", "/sdapi/v1/options", func(r *web.Req) {
			r.JSON(200, web.O{"samples_save", true, "outdir_txt2img_samples", "outputs/txt2img-images", "sd_model_checkpoint", model(r, "sd_xl_base_1.0").Get("title"), "sd_checkpoint_hash", r.M.Seed.Hex("sd/sd_xl_base_1.0", 64), "CLIP_stop_at_last_layers", 1.0})
		}),
		web.On("POST", "/sdapi/v1/options", func(r *web.Req) { r.Raw(200, "null") }),
		web.On("GET", "/sdapi/v1/cmd-flags", func(r *web.Req) {
			r.JSON(200, web.O{"f", false, "listen", true, "port", nil, "share", false, "api", true, "api_auth", nil, "gradio_auth", nil, "enable_insecure_extension_access", true, "xformers", true, "data_dir", "/opt/stable-diffusion-webui", "disable_safe_unpickle", false})
		}),
		web.On("GET", "/sdapi/v1/progress", func(r *web.Req) {
			r.JSON(200, web.O{"progress", 0.0, "eta_relative", 0.0, "state", web.O{"skipped", false, "interrupted", false, "stopping_generation", false, "job", "", "job_count", 0, "job_timestamp", "0", "job_no", 0, "sampling_step", 0, "sampling_steps", 0}, "current_image", nil, "textinfo", nil})
		}),
		web.On("GET", "/sdapi/v1/memory", func(r *web.Req) {
			ram, free := ramBytes(r)
			v, vfree := gpuMemory(r)
			zero := web.O{"current", 0, "peak", 0}
			r.JSON(200, web.O{"ram", web.O{"free", free, "used", ram - free, "total", ram}, "cuda", web.O{"system", web.O{"free", vfree, "used", v - vfree, "total", v}, "active", zero, "allocated", zero, "reserved", zero, "inactive", zero, "events", web.O{"retries", 0, "oom", 0}}})
		}),
		web.On("POST", "/sdapi/v1/txt2img", paint), web.On("POST", "/sdapi/v1/img2img", paint),
		web.On("GET", "/internal/sysinfo", func(r *web.Req) {
			r.JSON(200, web.O{"Platform", "Linux-" + r.M.Versions.Kernel + "-x86_64-with-glibc2.39", "Python", "3.10.14", "Version", "v1.10.1", "Script path", "/opt/stable-diffusion-webui", "Commandline", web.A{"launch.py", "--listen", "--api", "--enable-insecure-extension-access"}})
		}),
	}, gradioRoutes("3.41.2")...)}
}

// gradioPage is the shell of a Gradio application.
func gradioPage(title, version string) string {
	return `<!doctype html><html lang="en" style="margin: 0; padding: 0; min-height: 100%"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no, maximum-scale=1" /><meta property="og:title" content="` + title + `" /><title>` + title + `</title><script>window.__gradio_mode__ = "app";</script><script>window.gradio_config = {"version":"` + version + `","mode":"blocks","dev_mode":false,"analytics_enabled":false,"title":"` + title + `"};</script></head><body style="width: 100%; margin: 0; padding: 0; height: 100%"><gradio-app control_page_title="true" embed="false" eager="true" style="flex-grow: 1"></gradio-app></body></html>`
}

// gradioRoutes are the paths every Gradio application has.
func gradioRoutes(version string) []web.Route {
	file := func(r *web.Req) {
		p := event.Cut(r.Arg("path"), 300)
		r.Command("read file "+p, map[string]any{"outcome": "refused"})
		r.JSON(403, web.O{"detail", "File not allowed: " + p + "."})
	}
	upload := func(r *web.Req) {
		sum, _ := r.Deps.Quarantine.Put(r.Body)
		r.Log(event.Event{Kind: event.FileUpload, SHA256: sum, Size: int64(len(r.Body))})
		r.JSON(200, web.A{"/tmp/gradio/" + sum + "/file"})
	}
	return []web.Route{
		web.On("GET", "/config", func(r *web.Req) {
			r.JSON(200, web.O{"version", version, "mode", "blocks", "app_id", r.M.Seed.Int("gradio/app", 1<<40), "dev_mode", false, "analytics_enabled", false, "components", web.A{}, "css", nil, "title", "Gradio", "space_id", nil, "dependencies", web.A{}, "protocol", "sse_v3", "api_prefix", "/gradio_api"})
		}),
		web.On("GET", "/file={path...}", file), web.On("GET", "/gradio_api/file={path...}", file), web.On("GET", "/file/{path...}", file),
		web.On("POST", "/upload", upload), web.On("POST", "/gradio_api/upload", upload),
		web.On("GET", "/startup-events", func(r *web.Req) { r.Raw(200, "true") }), web.On("GET", "/gradio_api/startup-events", func(r *web.Req) { r.Raw(200, "true") }),
	}
}

// chats holds the last answer a source is waiting for from the Gradio demo.
type chats struct {
	mu sync.Mutex
	m  map[string]string
}

var chatting web.PerSource[chats]

func gradio(svc.Deps) *web.App {
	info := func(r *web.Req) {
		r.JSON(200, web.O{"named_endpoints", web.O{"/chat", web.O{"parameters", web.A{web.O{"label", "Message", "parameter_name", "message", "parameter_has_default", false, "type", web.O{"type", "string"}, "python_type", web.O{"type", "str", "description", ""}, "component", "Textbox", "example_input", "Hello!!"}}, "returns", web.A{web.O{"label", "Response", "type", web.O{"type", "string"}, "component", "Textbox"}}}}, "unnamed_endpoints", web.O{}})
	}
	call := func(r *web.Req) {
		text := strings.Join(web.Strs(r.In(), "data"), "\n")
		id := web.RandomHex(16)
		c := chatting.For(r)
		c.mu.Lock()
		if c.m == nil || len(c.m) > 32 {
			c.m = map[string]string{}
		}
		c.m[id] = event.Cut(text, 8<<10)
		c.mu.Unlock()
		r.JSON(200, web.O{"event_id", id})
	}
	result := func(r *web.Req) {
		c := chatting.For(r)
		c.mu.Lock()
		text, ok := c.m[r.Arg("id")]
		delete(c.m, r.Arg("id"))
		c.mu.Unlock()
		const ct = "text/event-stream; charset=utf-8"
		if !ok {
			r.Stream(ct, "event: error\ndata: null\n\n")
			return
		}
		s, ok := speak(r, prompt(r, "Llama-3.3-70B-Instruct", []turn{{"user", text}}, nil), nil)
		if !ok {
			r.Stream(ct, "event: error\ndata: null\n\n")
			return
		}
		r.Stream(ct, "event: complete\ndata: "+web.Python.JSON(web.A{s.text()})+"\n\n")
	}
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, Missing: notFound, WrongMethod: wrongMethod, Routes: append([]web.Route{
		web.On("GET", "/", func(r *web.Req) { r.HTML(200, gradioPage("Llama 3.3 70B Chat", "6.34.0")) }),
		web.On("GET", "/gradio_api/info", info), web.On("GET", "/info", info),
		web.On("POST", "/gradio_api/call/{fn}", call), web.On("GET", "/gradio_api/call/{fn}/{id}", result),
	}, gradioRoutes("6.34.0")...)}
}

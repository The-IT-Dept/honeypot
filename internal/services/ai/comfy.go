package ai

import (
	"context"
	"encoding/base64"
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { web.Register("comfyui", comfyui) } // 8188

const (
	comfyHome      = "/opt/ComfyUI"
	comfyVersion   = "0.9.2"
	comfyFront     = "1.36.14" // the front end is a package of its own
	comfyTemplates = "0.8.4"
)

// studio is what a source did to ComfyUI: the nodes it "installed", and the prompts it queued.
type studio struct {
	mu      sync.Mutex
	pending []string // installed, waiting for a restart
	nodes   []string
	any     bool      // something of their own is installed, and only they know what its nodes are called
	down    time.Time // the pretend restart ends then
	history web.O
	n       int
	pics    int
	socks   map[string]chan string // open sockets by their client id
	manager manager
}

var studios web.PerSource[studio]

// tell sends an event to one of the source's sockets, or to all of them. A socket that does not read misses it.
func (s *studio) tell(id, kind string, data web.O) {
	for k, c := range s.socks {
		if id == "" || id == k {
			select {
			case c <- web.Python.JSON(web.O{"type", kind, "data", data}):
			default:
			}
		}
	}
}

func comfyui(svc.Deps) *web.App {
	files := web.Bundle("comfyui", comfyFront)
	ok := func(r *web.Req) { r.W.WriteHeader(200) }
	routes := []web.Route{
		web.On("GET", "/system_stats", comfyStats), web.On("GET", "/object_info", comfyNodes), web.On("GET", "/object_info/{name}", comfyNodes),
		web.On("GET", "/prompt", func(r *web.Req) { r.JSON(200, web.O{"exec_info", web.O{"queue_remaining", 0}}) }), web.On("POST", "/prompt", comfyPrompt),
		web.On("GET", "/queue", func(r *web.Req) { r.JSON(200, web.O{"queue_running", web.A{}, "queue_pending", web.A{}}) }),
		web.On("POST", "/queue", ok), web.On("POST", "/interrupt", ok), web.On("POST", "/free", ok),
		web.On("GET", "/features", func(r *web.Req) { r.JSON(200, comfyFeatures) }),
		web.On("GET", "/history", comfyHistory), web.On("GET", "/history/{id}", comfyHistory),
		web.On("POST", "/history", func(r *web.Req) {
			s := studios.For(r)
			s.mu.Lock()
			defer s.mu.Unlock()
			if web.Bool(r.In(), "clear") {
				s.history = nil
			}
			ok(r)
		}),
		web.On("GET", "/embeddings", func(r *web.Req) { r.JSON(200, web.A{}) }), web.On("GET", "/extensions", func(r *web.Req) {
			r.JSON(200, web.A{"/extensions/core/clipspace.js", "/extensions/core/groupNode.js", "/extensions/ComfyUI-Manager/comfyui-manager.js"})
		}),
		web.On("GET", "/models", func(r *web.Req) {
			r.JSON(200, strings.Fields("checkpoints configs loras vae text_encoders diffusion_models clip_vision style_models embeddings diffusers vae_approx controlnet gligen upscale_models latent_upscale_models custom_nodes hypernetworks photomaker classifiers model_patches audio_encoders"))
		}),
		web.On("GET", "/models/{kind}", func(r *web.Req) {
			r.JSON(200, map[string]web.A{"checkpoints": checkpoints(), "vae": {"ae.safetensors"}, "loras": {}}[r.Arg("kind")])
		}),
		web.On("GET", "/users", func(r *web.Req) { r.JSON(200, web.O{"storage", "server", "migrated", true}) }),
		web.On("GET", "/view", comfyView), web.On("POST", "/upload/image", comfyUpload), web.On("POST", "/upload/mask", comfyUpload),
		web.On("GET", "/userdata", comfyFiles), web.On("GET,POST,DELETE", "/userdata/{file...}", comfyFile),
		web.On("GET", "/ws", comfySocket),
	}
	routes = append(routes, managerRoutes()...)
	for _, x := range routes[:len(routes):len(routes)] { // every route is under /api as well
		routes = append(routes, web.On(x.Methods, "/api"+x.Path, x.Do))
	}
	routes = append(routes, web.On("GET", "/", func(r *web.Req) {
		for _, h := range [][2]string{{"Accept-Ranges", "bytes"}, {"Cache-Control", "no-store, must-revalidate"}, {"Pragma", "no-cache"}, {"Expires", "0"}} {
			r.W.Set(h[0], h[1])
		}
		r.W.Send(200, "text/html", `<!doctype html><html lang="en"><head><link rel="stylesheet" href="user.css"><link rel="stylesheet" href="api/userdata/user.css"><meta charset="UTF-8"><title>ComfyUI</title><meta name="viewport" content="width=device-width,initial-scale=1,user-scalable=no">`+
			web.Tags(files[:1], `<script type="module" crossorigin src="./assets/%"></script>`, "")+web.Tags(files[1:], `<link rel="modulepreload" crossorigin href="./assets/%">`, `<link rel="stylesheet" crossorigin href="./assets/%">`)+`</head><body class="litegraph grid"><div id="vue-app"></div></body></html>`)
	}), web.File("/user.css", ""))
	routes = append(routes, web.Assets("/assets/", files, web.Front{Title: "ComfyUI", Colour: "#0b8ce9", Dark: true, Tabs: []web.Tab{{Name: "Queue", Path: "/api/history"}, {Name: "Models", Path: "/api/models/checkpoints"},
		{Name: "Nodes", Path: "/api/object_info", Cols: []string{"name", "display_name", "category", "python_module"}}, {Name: "System", Path: "/api/system_stats", At: "devices"}}})...)
	return &web.App{Style: web.Aiohttp, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/upload/", "/api/upload/"), Routes: routes, Missing: func(r *web.Req) { r.Text(404, "404: Not Found") },
		WrongMethod: func(r *web.Req) {
			r.W.Set("Allow", r.Allowed())
			r.Text(405, "405: Method Not Allowed")
		},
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

// crash is what aiohttp says when a handler raises.
func crash(r *web.Req) {
	r.W.Set("Connection", "close")
	r.Text(500, "500 Internal Server Error\n\nServer got itself in trouble")
}

var comfyFeatures = web.O{"supports_preview_metadata", true, "max_upload_size", 100 << 20, "extension", web.O{"manager", web.O{"supports_v4", true}}}

func comfyStats(r *web.Req) {
	ram, free := ramBytes(r)
	v, vfree := gpuMemory(r)
	r.JSON(200, web.O{"system", web.O{"os", "linux", "ram_total", ram, "ram_free", free, "comfyui_version", comfyVersion, "required_frontend_version", comfyFront, "installed_templates_version", comfyTemplates, "required_templates_version", comfyTemplates,
		"python_version", "3.12.3 (main, Nov  6 2025, 13:44:16) [GCC 13.3.0]", "pytorch_version", "2.11.0+cu130", "embedded_python", false, "argv", web.A{"main.py", "--listen", "0.0.0.0", "--port", "8188"}},
		"devices", web.A{web.O{"name", "cuda:0 " + r.M.GPUName + " : cudaMallocAsync", "type", "cuda", "index", 0, "vram_total", v, "vram_free", vfree, "torch_vram_total", 0, "torch_vram_free", 0}}})
}

func checkpoints() web.A {
	return web.A{"flux1-dev-fp8.safetensors", "sd_xl_base_1.0.safetensors", "sd3.5_large_fp8_scaled.safetensors"}
}

func comfyNodes(r *web.Req) {
	s := studios.For(r)
	s.mu.Lock()
	installed := slices.Clone(s.nodes)
	s.mu.Unlock()
	l := comfyTypes(installed)
	if n := r.Arg("name"); n != "" {
		if v := l.Get(n); v != nil {
			l = web.O{n, v}
		} else {
			l = web.O{}
		}
	}
	r.JSON(200, l)
}

// comfyTypes describes the node types: the usual ones, and those that the source installed.
func comfyTypes(installed []string) web.O {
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
	for _, n := range installed {
		add(n, n, "custom", "custom_nodes."+n, web.A{"*"}, true, web.O{"code", text})
	}
	return l
}

// picker is a node type that runs what it is given.
func picker(kind string) bool {
	low := strings.ToLower(kind)
	return slices.ContainsFunc([]string{"code", "eval", "exec", "shell", "python", "script", "command", "terminal"}, func(w string) bool { return strings.Contains(low, w) })
}

// comfyPrompt queues a graph. Code inside its nodes is recorded, also when the node is not installed, and what it runs
// runs in the pretend shell.
func comfyPrompt(r *web.Req) {
	in := r.In()
	if in == nil {
		crash(r)
		return
	}
	refuse := func(kind, message, details string, extra web.O) {
		r.JSON(400, web.O{"error", web.O{"type", kind, "message", message, "details", details, "extra_info", extra}, "node_errors", web.O{}})
	}
	graph, _ := web.At(in, "prompt").(map[string]any)
	if web.At(in, "prompt") == nil {
		refuse("no_prompt", "No prompt provided", "No prompt provided", web.O{})
		return
	}
	ids := make([]string, 0, len(graph))
	for k := range graph {
		ids = append(ids, k)
	}
	slices.Sort(ids)
	s := studios.For(r)
	s.mu.Lock()
	installed, own := slices.Clone(s.nodes), s.any
	s.mu.Unlock()
	have := comfyTypes(installed)
	missing, words := "", ""
	type piece struct{ id, code string }
	var code []piece
	for _, id := range ids {
		n := graph[id]
		kind := web.Str(n, "class_type")
		if have.Get(kind) == nil && !own && missing == "" {
			missing = id
		}
		inputs, _ := web.At(n, "inputs").(map[string]any)
		for k, v := range inputs {
			t, _ := v.(string)
			switch {
			case t == "":
			case strings.HasPrefix(kind, "CLIPText"):
				words = t
				record(r, "comfyui", []turn{{"user", t}}, nil, "")
			case picker(kind):
				if k == "code" || strings.Contains(k, "code") || strings.Contains(k, "command") || len(inputs) == 1 {
					code = append(code, piece{id, t})
				}
				r.Sess.Tag("code-execution")
				r.Log(event.Event{Kind: "comfyui.code", Command: t, Size: int64(len(t)), Data: map[string]any{"node": event.Cut(kind, 200), "input": event.Cut(k, 200), "installed": missing != id}})
			}
		}
	}
	if missing != "" {
		kind := web.Str(graph[missing], "class_type")
		title := web.Str(graph[missing], "_meta", "title")
		extra := web.O{"node_id", missing, "class_type", nil, "node_title", nil}
		message := "Node 'ID #" + missing + "' has no class_type. The workflow may be corrupted or a custom node is missing."
		if kind != "" {
			title = pick(title != "", title, kind)
			extra = web.O{"node_id", missing, "class_type", kind, "node_title", title}
			message = "Node '" + title + "' not found. The custom node may not be installed."
		}
		refuse("missing_node_type", message, "Node ID '#"+missing+"'", extra)
		return
	}
	if len(ids) == 0 {
		refuse("prompt_no_outputs", "Prompt has no outputs", "", web.O{})
		return
	}
	client, id := event.Cut(web.Str(in, "client_id"), 100), web.UUID()
	s.mu.Lock()
	number := s.n
	s.n++
	s.mu.Unlock()
	r.JSON(200, web.O{"prompt_id", id, "number", number, "node_errors", web.O{}})
	r.W.Flush()

	begun := time.Now().UnixMilli()
	out := web.O{}
	for _, c := range code[:min(len(code), 4)] {
		text := ""
		if strings.Contains(strings.ToLower(web.Str(graph[c.id], "class_type")), "shell") {
			text, _ = r.Output(c.code, "comfyui node")
		} else {
			v := runPython(r, c.code, "comfyui node", "")
			text = v.out + v.val
			if v.bad != nil && text == "" {
				text = v.bad.Name + ": " + v.bad.Text
			}
		}
		if text != "" {
			out = append(out, c.id, web.O{"text", web.A{event.Cut(text, 64<<10)}})
		}
	}
	for _, x := range ids {
		kind := web.Str(graph[x], "class_type")
		if kind != "SaveImage" && kind != "PreviewImage" || len(out) > 32 {
			continue
		}
		s.mu.Lock()
		s.pics++
		at := itoa(s.pics)
		s.mu.Unlock()
		prefix, where := web.Str(graph[x], "inputs", "filename_prefix"), "output"
		if kind == "PreviewImage" {
			prefix, where = "ComfyUI_temp_"+web.RandomHex(3)[:5], "temp"
		}
		name := pick(prefix != "", event.Cut(path.Base(path.Clean("/"+prefix)), 60), "ComfyUI") + "_" + strings.Repeat("0", max(0, 5-len(at))) + at + "_.png"
		b, _ := base64.StdEncoding.DecodeString(picture(hash(words, x), 512, 512))
		_ = r.FS().MkdirAll(comfyHome+"/"+where, 0o755)
		_ = r.FS().WriteFile(comfyHome+"/"+where+"/"+name, b, 0o644)
		out = append(out, x, web.O{"images", web.A{web.O{"filename", name, "subfolder", "", "type", where}}})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run := web.O{"prompt_id", id}
	now := time.Now().UnixMilli()
	s.tell(client, "execution_start", run.With("timestamp", begun))
	for _, x := range ids {
		s.tell(client, "executing", web.O{"node", x, "display_node", x, "prompt_id", id})
		if v := out.Get(x); v != nil {
			s.tell(client, "executed", web.O{"node", x, "display_node", x, "output", v, "prompt_id", id})
		}
	}
	s.tell(client, "execution_success", run.With("timestamp", now))
	s.tell(client, "executing", web.O{"node", nil, "prompt_id", id})
	s.tell("", "status", web.O{"status", web.O{"exec_info", web.O{"queue_remaining", 0}}})
	meta, last := web.O{}, web.A{}
	for i := 0; i < len(out); i += 2 {
		n := out[i]
		meta, last = append(meta, n, web.O{"node_id", n, "display_node", n, "parent_node", nil, "real_node_id", n}), append(last, n)
	}
	extra := web.O{"create_time", begun}
	if client != "" {
		extra = web.O{"client_id", client, "create_time", begun}
	}
	messages := web.A{web.A{"execution_start", run.With("timestamp", begun)}, web.A{"execution_cached", web.O{"nodes", web.A{}, "prompt_id", id, "timestamp", begun + 2}}, web.A{"execution_success", run.With("timestamp", now)}}
	kept := graph
	if len(r.Body) > 64<<10 { // the history is memory
		kept = nil
	}
	if s.history = append(s.history, id, web.O{"prompt", web.A{number, id, kept, extra, last}, "outputs", out, "status", web.O{"status_str", "success", "completed", true, "messages", messages}, "meta", meta}); len(s.history) > 64 {
		s.history = s.history[2:]
	}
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
	r.Idle(10 * time.Minute)
	id := event.Cut(r.Q("clientId"), 100)
	if id == "" {
		id = web.RandomHex(16)
	}
	out := make(chan string, 256)
	s := studios.For(r)
	s.mu.Lock()
	if s.socks == nil {
		s.socks = map[string]chan string{}
	}
	if len(s.socks) >= 16 {
		s.mu.Unlock()
		return
	}
	s.socks[id] = out
	s.tell(id, "status", web.O{"status", web.O{"exec_info", web.O{"queue_remaining", 0}}, "sid", id})
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.socks[id] == out {
			delete(s.socks, id)
		}
	}()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r.Sess.Go(func() {
		defer cancel()
		for first := true; ; first = false {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			if v, _ := web.Parse(b); first && web.Str(v, "type") == "feature_flags" {
				s.mu.Lock()
				s.tell(id, "feature_flags", comfyFeatures)
				s.mu.Unlock()
			}
		}
	})
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-out:
			if c.Write(ctx, websocket.MessageText, []byte(m)) != nil {
				return
			}
		}
	}
}

// comfyFolder is the directory of a kind of image.
func comfyFolder(kind, usual string) string {
	switch kind = pick(kind != "", kind, usual); kind {
	case "input", "output", "temp":
		return comfyHome + "/" + kind
	}
	return ""
}

// comfyUpload keeps an image under its own name, whatever is in it, as ComfyUI does.
func comfyUpload(r *web.Req) {
	fields, files := web.Multipart(r)
	i := slices.IndexFunc(files, func(f web.Upload) bool { return f.Field == "image" })
	if i < 0 || files[i].Name == "" {
		r.W.WriteHeader(400)
		return
	}
	f, kind := files[i], pick(fields["type"] != "", fields["type"], "input")
	root := comfyFolder(kind, "")
	at := path.Join(root, fields["subfolder"], f.Name)
	sum, _ := r.Deps.Quarantine.Put(f.Data)
	r.Log(event.Event{Kind: event.FileUpload, File: event.Cut(f.Name, 1000), SHA256: sum, Size: int64(len(f.Data)), Data: map[string]any{"path": event.Cut(at, 1000), "subfolder": event.Cut(fields["subfolder"], 1000)}})
	if root == "" {
		crash(r)
		return
	}
	if !strings.HasPrefix(at, root+"/") || len(path.Base(at)) > 255 {
		r.W.WriteHeader(400)
		return
	}
	fs := r.FS()
	name, ext := f.Name, path.Ext(f.Name)
	for n := 1; n < 100 && fields["overwrite"] != "true" && fields["overwrite"] != "1"; n++ {
		b, err := fs.ReadFile(at)
		if err != nil || string(b) == string(f.Data) {
			break
		}
		name = strings.TrimSuffix(f.Name, ext) + " (" + itoa(n) + ")" + ext
		at = path.Join(root, fields["subfolder"], name)
	}
	_ = fs.MkdirAll(path.Dir(at), 0o755)
	if fs.WriteFile(at, f.Data, 0o644) != nil {
		crash(r)
		return
	}
	r.JSON(200, web.O{"name", name, "subfolder", fields["subfolder"], "type", kind})
}

func comfyView(r *web.Req) {
	name, kind := r.Q("filename"), r.Q("type")
	for _, k := range []string{"output", "input", "temp"} { // "x.png [input]" says it as well
		if s, ok := strings.CutSuffix(name, "["+k+"]"); ok {
			name, kind = strings.TrimSuffix(s, " "), k
		}
	}
	if !r.URL.Query().Has("filename") {
		r.W.WriteHeader(404)
		return
	}
	root := comfyFolder(kind, "output")
	if name == "" || name[0] == '/' || strings.Contains(name, "..") || root == "" {
		r.W.WriteHeader(400)
		return
	}
	dir := path.Join(root, r.Q("subfolder"))
	if dir != root && !strings.HasPrefix(dir, root+"/") || strings.HasPrefix(r.Q("subfolder"), "/") {
		r.Command("read file "+event.Cut(path.Join(root, r.Q("subfolder"), name), 1000), map[string]any{"outcome": "refused"})
		r.W.WriteHeader(403)
		return
	}
	name = path.Base(name)
	b, err := r.FS().ReadFile(dir + "/" + name)
	if err != nil {
		r.W.WriteHeader(404)
		return
	}
	t := mimeOf(name)
	switch t {
	case "text/html", "application/xhtml+xml", "text/javascript", "text/css":
		t = "application/octet-stream"
	}
	r.W.Set("Content-Disposition", `filename="`+name+`"`)
	r.W.Set("Accept-Ranges", "bytes")
	r.W.Send(200, t, string(b))
}

// mimeOf is what Python's mimetypes says of a name.
func mimeOf(name string) string {
	switch ext := strings.ToLower(path.Ext(name)); ext {
	case ".js", ".mjs":
		return "text/javascript"
	case ".py":
		return "text/x-python"
	case ".sh":
		return "application/x-sh"
	default:
		t, _, _ := strings.Cut(mime.TypeByExtension(ext), ";")
		return pick(t != "", t, "application/octet-stream")
	}
}

const comfyUser = comfyHome + "/user/default"

// comfyFiles lists a directory of the user's files.
func comfyFiles(r *web.Req) {
	dir := r.Q("dir")
	at := path.Join(comfyUser, dir)
	switch {
	case dir == "":
		r.Text(400, "Directory not provided")
		return
	case strings.HasPrefix(dir, "/") || at != comfyUser && !strings.HasPrefix(at, comfyUser+"/"):
		r.Text(403, "Invalid directory")
		return
	}
	managerConfig(r)
	l, err := r.FS().ReadDir(at)
	if err != nil {
		r.Text(404, "Directory not found")
		return
	}
	names := web.A{}
	for _, x := range l {
		if !x.Mode.IsDir() && !strings.HasPrefix(x.Name, ".") {
			names = append(names, x.Name)
		}
	}
	r.JSON(200, names)
}

// comfyFile reads and writes the user's files. The Manager's settings are one of them, so that anybody may lower its
// security level (CVE-2025-67303).
func comfyFile(r *web.Req) {
	name := r.Arg("file")
	if strings.Contains(strings.TrimPrefix(strings.TrimPrefix(r.URL.EscapedPath(), "/api"), "/userdata/"), "/") {
		r.App.Missing(r) // only an escaped slash belongs to the name
		return
	}
	at := path.Join(comfyUser, name)
	if strings.HasPrefix(name, "/") || !strings.HasPrefix(at, comfyUser+"/") {
		r.Command(r.Method+" "+event.Cut(at, 1000), map[string]any{"outcome": "refused"})
		r.W.WriteHeader(403)
		return
	}
	managerConfig(r)
	fs := r.FS()
	b, err := fs.ReadFile(at)
	switch r.Method {
	case http.MethodPost:
		if err == nil && r.Q("overwrite") == "false" {
			r.Text(409, "File already exists")
			return
		}
		sum, _ := r.Deps.Quarantine.Put(r.Body)
		r.Log(event.Event{Kind: event.FileUpload, File: at, SHA256: sum, Size: int64(len(r.Body))})
		_ = fs.MkdirAll(path.Dir(at), 0o755)
		if fs.WriteFile(at, r.Body, 0o644) != nil {
			r.W.WriteHeader(400)
			return
		}
		if strings.EqualFold(r.Q("full_info"), "true") {
			r.JSON(200, web.O{"path", strings.TrimPrefix(at, comfyUser+"/"), "size", len(r.Body), "modified", r.Now.UnixMilli(), "created", r.Now.UnixMilli()})
			return
		}
		r.JSON(200, strings.TrimPrefix(at, comfyUser+"/"))
	case http.MethodDelete:
		if err != nil {
			r.W.WriteHeader(404)
			return
		}
		_ = fs.Remove(at)
		r.W.WriteHeader(204)
	default:
		if err != nil {
			if name == "user.css" { // its page always asks for this one
				r.W.Send(200, "text/css", "")
				return
			}
			r.W.WriteHeader(404)
			return
		}
		r.W.Set("Accept-Ranges", "bytes")
		r.W.Send(200, mimeOf(at), string(b))
	}
}

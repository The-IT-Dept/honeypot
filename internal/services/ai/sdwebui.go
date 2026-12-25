package ai

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"math"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("sdwebui", sdwebui) } // 7860

const (
	sdHome    = "/opt/stable-diffusion-webui"
	sdVersion = "v1.10.1"
	sdCommit  = "30c19445f94a3bfe2150603496605c4a1d15de20"
	sdGradio  = "3.41.2"
)

// sdModel is the i-th checkpoint of this install, as the API lists it.
func sdModel(r *web.Req, i int) web.O {
	x := world.Checkpoints(r.M)[i]
	return web.O{"title", x.Name + ".safetensors [" + x.SHA256[:10] + "]", "model_name", x.Name, "hash", x.SHA256[:10], "sha256", x.SHA256, "filename", world.CheckpointDir + x.Name + ".safetensors", "config", nil}
}

// The scripts of the page, in the order of their names. Search engines know the product by them.
var sdScripts = strings.Fields("aspectRatioOverlay contextMenus dragdrop edit-attention edit-order extensions extraNetworks generationParams hints hires_fix imageMaskFix imageviewer imageviewerGamepad inputAccordion localStorage localization notification profilerVisualization progressbar resizeHandle settings textualInversion token-counters ui ui_settings_hints")

// gradioHead is what an application adds to the head of Gradio's page.
func gradioHead(r *web.Req, version string) string {
	if version != sdGradio {
		return ""
	}
	at := "?" + itoa(int(r.M.Installed.Unix())+r.M.Seed.Int("sdwebui/cloned", 3*86400)) + "." + r.M.Seed.Digits("sdwebui/cloned", 7)
	b := "\n\t\t<script type=\"text/javascript\">window.localization = {}</script>\n<script type=\"text/javascript\" src=\"file=script.js" + at + "\"></script>\n"
	for _, s := range sdScripts {
		b += "<script type=\"text/javascript\" src=\"file=javascript/" + s + ".js" + at + "\"></script>\n"
	}
	return b + `<meta name="referrer" content="no-referrer"/><link rel="stylesheet" property="stylesheet" href="file=style.css` + at + `">`
}

func sdConfig(r *web.Req) string {
	list := func(id int, kind, label string, more ...any) web.O {
		return web.O{"id", id, "type", kind, "props", append(web.O{"label", label, "show_label", true, "name", kind, "visible", true}, more...), "serializer", "StringSerializable", "api_info", web.O{"info", web.O{"type", "string"}, "serialized_info", false}, "example_inputs", web.O{"raw", "Howdy!", "serialized", "Howdy!"}}
	}
	names := web.A{}
	for i := range 3 {
		names = append(names, sdModel(r, i).Get("title"))
	}
	versions := "\nversion: <a href=\"https://github.com/AUTOMATIC1111/stable-diffusion-webui/commit/" + sdCommit + "\">" + sdVersion + "</a>\n&#x2000;•&#x2000;\npython: <span title=\"3.10.14\">3.10.14</span>\n&#x2000;•&#x2000;\ntorch: 2.1.2+cu121\n&#x2000;•&#x2000;\nxformers: 0.0.23.post1\n&#x2000;•&#x2000;\ngradio: " + sdGradio + "\n&#x2000;•&#x2000;\ncheckpoint: <a id=\"sd_checkpoint_hash\">N/A</a>\n"
	return web.Compact.JSON(web.O{"version", sdGradio, "mode", "blocks", "dev_mode", false, "analytics_enabled", false, "components", web.A{
		list(1, "dropdown", "Stable Diffusion checkpoint", "elem_id", "setting_sd_model_checkpoint", "choices", names, "value", names[0]),
		list(2, "textbox", "Prompt", "elem_id", "txt2img_prompt", "lines", 3, "placeholder", "Prompt\n(Press Ctrl+Enter to generate, Alt+Enter to skip, Esc to interrupt)"),
		list(3, "textbox", "Negative prompt", "elem_id", "txt2img_neg_prompt", "lines", 3),
		list(4, "button", "Generate", "elem_id", "txt2img_generate", "variant", "primary", "value", "Generate"),
		list(5, "gallery", "Output", "elem_id", "txt2img_gallery"),
		list(6, "html", "", "elem_id", "footer", "value", versions)}, "css", "", "title", "Stable Diffusion", "is_space", false, "enable_queue", true, "show_error", true, "show_api", true, "is_colab", false, "stylesheets", web.A{}, "theme", "default",
		"layout", web.O{"id", 0, "children", web.A{web.O{"id", 1}, web.O{"id", 2}, web.O{"id", 3}, web.O{"id", 4}, web.O{"id", 5}, web.O{"id", 6}}},
		"dependencies", web.A{web.O{"targets", web.A{web.A{4, "click"}}, "inputs", web.A{2, 3}, "outputs", web.A{5}, "backend_fn", true, "js", "submit", "queue", nil, "api_name", "txt2img", "scroll_to_output", false, "show_progress", "hidden", "every", nil, "batch", false, "max_batch_size", 4, "cancels", web.A{}, "types", web.O{"continuous", false, "generator", false}, "collects_event_data", false, "trigger_after", nil, "trigger_only_on_success", false}},
		"root", ""})
}

func sdwebui(svc.Deps) *web.App {
	give := func(v any) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	names := func(l ...string) web.A {
		a := web.A{}
		for _, n := range l {
			a = append(a, web.O{"name", n, "aliases", web.A{}, "options", web.O{}})
		}
		return a
	}
	info := func(r *web.Req) {
		r.W.Set("content-disposition", `inline; filename="sysinfo-`+r.Now.Format("2006-01-02-15-04")+`.json"`)
		r.Text(200, web.Python.JSON(web.O{"Platform", "Linux-" + r.M.Versions.Kernel + "-x86_64-with-glibc2.39", "Python", "3.10.14", "Version", sdVersion, "Commit", sdCommit, "Script path", sdHome, "Data path", sdHome, "Extensions dir", sdHome + "/extensions",
			"Commandline", web.A{"launch.py", "--listen", "--api", "--xformers", "--enable-insecure-extension-access"}}))
	}
	routes := []web.Route{
		web.On("GET", "/sdapi/v1/sd-models", func(r *web.Req) { r.JSON(200, web.A{sdModel(r, 0), sdModel(r, 1), sdModel(r, 2)}) }),
		web.On("GET", "/sdapi/v1/samplers", give(names("DPM++ 2M", "DPM++ SDE", "Euler a", "Euler", "LMS", "Heun", "DDIM", "UniPC"))), web.On("GET", "/sdapi/v1/upscalers", give(names("None", "Lanczos", "Nearest", "ESRGAN_4x", "R-ESRGAN 4x+"))),
		web.On("GET", "/sdapi/v1/loras", give(web.A{})), web.On("GET", "/sdapi/v1/sd-vae", give(web.A{})), web.On("GET", "/sdapi/v1/hypernetworks", give(web.A{})), web.On("GET", "/sdapi/v1/prompt-styles", give(web.A{})),
		web.On("GET", "/sdapi/v1/embeddings", give(web.O{"loaded", web.O{}, "skipped", web.O{}})), web.On("GET", "/sdapi/v1/extensions", func(r *web.Req) { r.JSON(200, sdExtensions(r)) }),
		web.On("GET", "/sdapi/v1/scripts", give(web.O{"txt2img", web.A{"prompt matrix", "prompts from file or textbox", "x/y/z plot"}, "img2img", web.A{"img2img alternative test", "loopback", "outpainting mk2"}})),
		web.On("GET", "/sdapi/v1/options", func(r *web.Req) {
			m := sdModel(r, 0)
			r.JSON(200, web.O{"samples_save", true, "outdir_txt2img_samples", "outputs/txt2img-images", "sd_model_checkpoint", m.Get("title"), "sd_checkpoint_hash", m.Get("sha256"), "CLIP_stop_at_last_layers", 1.0})
		}),
		web.On("GET", "/sdapi/v1/cmd-flags", give(web.O{"f", false, "listen", true, "port", nil, "share", false, "api", true, "api_auth", nil, "gradio_auth", nil, "enable_insecure_extension_access", true, "xformers", true, "data_dir", sdHome, "disable_safe_unpickle", false})),
		web.On("GET", "/sdapi/v1/progress", give(web.O{"progress", 0.0, "eta_relative", 0.0, "state", web.O{"skipped", false, "interrupted", false, "stopping_generation", false, "job", "", "job_count", 0, "job_timestamp", "0", "job_no", 0, "sampling_step", 0, "sampling_steps", 0}, "current_image", nil, "textinfo", nil})),
		web.On("GET", "/sdapi/v1/memory", func(r *web.Req) {
			ram, free := ramBytes(r)
			v, vfree := gpuMemory(r)
			zero := web.O{"current", 0, "peak", 0}
			r.JSON(200, web.O{"ram", web.O{"free", free, "used", ram - free, "total", ram}, "cuda", web.O{"system", web.O{"free", vfree, "used", v - vfree, "total", v}, "active", zero, "allocated", zero, "reserved", zero, "inactive", zero, "events", web.O{"retries", 0, "oom", 0}}})
		}),
		web.On("POST", "/sdapi/v1/txt2img", paint), web.On("POST", "/sdapi/v1/img2img", paint),
		web.On("GET", "/internal/ping", give(web.O{})), web.On("GET", "/internal/sysinfo", info), web.On("GET", "/internal/sysinfo-download", info),
		web.On("POST", "/run/{fn}", sdRun), web.On("POST", "/api/{fn}", sdRun),
	}
	for _, p := range []string{"options", "interrupt", "skip", "refresh-embeddings", "refresh-checkpoints", "refresh-vae", "unload-checkpoint", "reload-checkpoint"} {
		routes = append(routes, web.On("POST", "/sdapi/v1/"+p, func(r *web.Req) { r.Raw(200, "null") }))
	}
	return gradioApp(sdGradio, sdConfig, routes)
}

// paint makes a picture for a prompt.
func paint(r *web.Req) {
	in := r.In()
	if in == nil {
		r.JSON(422, web.O{"detail", web.A{web.O{"loc", web.A{"body"}, "msg", "value is not a valid dict", "type", "type_error.dict"}}})
		return
	}
	text := web.Str(in, "prompt")
	w, h := web.Int(in, 512, 64, 1024, "width"), web.Int(in, 512, 64, 1024, "height")
	name, _ := sdModel(r, 0).Get("model_name").(string)
	turns := []mind.Turn{{Role: "user", Text: text}}
	if s := web.Str(in, "negative_prompt"); s != "" {
		turns = append(turns, mind.Turn{Role: "negative", Text: s})
	}
	a := newAsk(r, name, turns, parsed(r))
	leave, why := sdDesk.enter(r) // it paints one after the other
	if why != "" {
		a.note(why)
		r.JSON(500, web.O{"error", "OutOfMemoryError", "detail", "", "body", "", "errors", "CUDA out of memory."})
		return
	}
	defer leave()
	a.note("painted")
	steps := web.Int(in, 20, 1, 150, "steps")
	if !r.Sleep(time.Duration(min(steps, 60)) * 70 * time.Millisecond) {
		return
	}
	seed := uint64(web.Int(in, -1, -1, 1<<32-1, "seed")) //nolint:gosec // -1 is seen to
	if seed >= 1<<32 {                                   // any, as nearly everybody asks for
		seed = uint64(rand.Uint32()) //nolint:gosec // of a picture
	}
	canvas := mind.Hash(r.M.Seed.Hex("sd/canvas", 16), name, text, strconv.FormatUint(seed, 10))
	r.JSON(200, web.O{"images", web.A{picture(canvas, w, h)}, "parameters", web.O{"prompt", event.Cut(text, 2000), "negative_prompt", "", "seed", -1, "steps", steps, "width", w, "height", h, "cfg_scale", 7.0, "sampler_name", nil},
		"info", web.Python.JSON(web.O{"seed", seed, "width", w, "height", h, "sampler_name", "DPM++ 2M", "cfg_scale", 7.0, "steps", steps, "sd_model_name", name, "sd_model_hash", sdModel(r, 0).Get("hash"), "version", sdVersion})})
}

// sdRun is the page's own API, where a function goes by its number. The one that people come for installs an extension
// from an address: whatever address is sent is cloned.
func sdRun(r *web.Req) {
	if missingField(r, "data") {
		return
	}
	from := time.Now()
	data := web.List(r.In(), "data")
	out := web.A{}
	for _, x := range data[:min(len(data), 64)] {
		out = append(out, nil)
		s, _ := x.(string)
		if !isURL(s) || strings.ContainsAny(s, " \n") {
			continue
		}
		name := strings.TrimSuffix(path.Base(s), ".git")
		if _, code := r.Output("git clone "+web.Join([]string{event.Cut(s, 2048), sdHome + "/extensions/" + name}), "sdwebui extension"); code == 0 {
			out[len(out)-1] = "Installed into " + sdHome + "/extensions/" + name + ". Use Installed tab to restart."
		}
	}
	r.JSON(200, append(web.O{"data", out}, timing(from)...))
}

func sdExtensions(r *web.Req) web.A {
	l := web.A{}
	dirs, _ := r.FS().ReadDir(sdHome + "/extensions")
	for _, d := range dirs {
		if !d.Mode.IsDir() {
			continue
		}
		conf, _ := r.FS().ReadFile(sdHome + "/extensions/" + d.Name + "/.git/config")
		_, url, _ := strings.Cut(string(conf), "url = ")
		url, _, _ = strings.Cut(url, "\n")
		sum := r.M.Seed.Hex("git/"+url, 40)
		l = append(l, web.O{"name", d.Name, "remote", url, "branch", "main", "commit_hash", sum, "version", sum[:8], "commit_date", d.MTime.Unix(), "enabled", true})
	}
	return l
}

// picture is what a model makes of nothing much, in base64: patches of soft colour, with the grain that these have.
func picture(seed uint64, w, h int) string {
	g := rand.New(rand.NewPCG(seed, 0x5d)) //nolint:gosec // not a secret
	type patch struct {
		x, y, size float64
		c          [3]float64
	}
	colour := func() (c [3]float64) {
		light, tint := 40+150*g.Float64(), 10+60*g.Float64()
		for i := range c {
			c[i] = light + tint*(2*g.Float64()-1)
		}
		return c
	}
	l := make([]patch, 4+g.IntN(6))
	for i := range l {
		l[i] = patch{g.Float64() * float64(w), g.Float64() * float64(h), 1 / math.Pow((0.08+0.4*g.Float64())*float64(w+h)/2, 2), colour()}
	}
	ground, grain := colour(), 2+6*g.Float64()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			sum, c := 0.4, [3]float64{ground[0] * 0.4, ground[1] * 0.4, ground[2] * 0.4}
			for _, p := range l {
				dx, dy := float64(x)-p.x, float64(y)-p.y
				k := 1 / (1 + 4*(dx*dx+dy*dy)*p.size)
				k *= k
				sum += k
				for i := range c {
					c[i] += k * p.c[i]
				}
			}
			n := grain * (g.Float64() + g.Float64() - 1)
			at := img.Pix[img.PixOffset(x, y):]
			for i := range c {
				at[i] = uint8(min(max(c[i]/sum+n, 0), 255))
			}
			at[3] = 255
		}
	}
	var buf bytes.Buffer
	_ = (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&buf, img)
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

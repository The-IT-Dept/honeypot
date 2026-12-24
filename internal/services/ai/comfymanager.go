package ai

import (
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// ComfyUI-Manager installs node packs, which are programs. This is the last release whose settings anybody may write
// (CVE-2025-67303, CVE-2026-22777).
const (
	managerVersion = "V3.37.1"
	managerCommit  = "3a1563901a548dd6fcb825093ff8d349413c8ea8"
	managerFile    = comfyUser + "/ComfyUI-Manager/config.ini"
	managerDB      = "https://raw.githubusercontent.com/ltdrdata/ComfyUI-Manager/main"
	packTime       = 4 * time.Second // to install one
)

// manager is the part of a studio that the Manager keeps.
type manager struct {
	conf    web.O // read once, and again after a restart
	queue   []string
	done    int // tasks of the last run
	started time.Time
}

// pack is a node pack in the Manager's list. node is the type in it that runs code, if there is one.
type pack struct {
	author, title, id, repo string
	stars                   int
	updated, about, node    string
}

// The packs are the ones that people know, and those that attackers install because one of their nodes runs code.
// The descriptions are ours.
var packs = []pack{
	{"Dr.Lt.Data", "ComfyUI-Manager", "manager", "ltdrdata/ComfyUI-Manager", 12144, "2025-11-10 15:46:11", "Installs and updates custom nodes.", ""},
	{"Dr.Lt.Data", "ComfyUI Impact Pack", "comfyui-impact-pack", "ltdrdata/ComfyUI-Impact-Pack", 2789, "2025-10-09 16:44:27", "Detector and detailer nodes.", ""},
	{"Fannovel16", "ComfyUI's ControlNet Auxiliary Preprocessors", "comfyui_controlnet_aux", "Fannovel16/comfyui_controlnet_aux", 3527, "2025-10-24 04:18:35", "Preprocessors for ControlNet.", ""},
	{"city96", "ComfyUI-GGUF", "comfyui-gguf", "city96/ComfyUI-GGUF", 2739, "2025-11-08 18:35:19", "Loads models in the GGUF format.", ""},
	{"pythongosssss", "ComfyUI-Custom-Scripts", "comfyui-custom-scripts", "pythongosssss/ComfyUI-Custom-Scripts", 2780, "2025-08-09 16:18:21", "Additions to the user interface.", ""},
	{"cubiq", "ComfyUI_IPAdapter_plus", "ipadapter", "cubiq/ComfyUI_IPAdapter_plus", 5573, "2025-04-14 07:29:17", "IPAdapter models.", ""},
	{"Kosinkadink", "ComfyUI-VideoHelperSuite", "vhs", "Kosinkadink/ComfyUI-VideoHelperSuite", 1307, "2025-11-03 07:28:40", "Nodes for video.", ""},
	{"rgthree", "rgthree's ComfyUI Nodes", "rgthree", "rgthree/rgthree-comfy", 2394, "2025-11-10 00:59:52", "Nodes that keep large workflows tidy.", ""},
	{"kijai", "KJNodes for ComfyUI", "kjnodes", "kijai/ComfyUI-KJNodes", 1925, "2025-11-05 16:19:08", "Various nodes.", ""},
	{"Crystian", "Crystools", "crytools", "crystian/ComfyUI-Crystools", 1545, "2025-10-26 19:10:29", "Resource monitor and metadata.", ""},
	{"seanlynch", "SRL's nodes", "srl", "seanlynch/srl-nodes", 10, "2024-06-30 13:47:38", "Conditional interrupt, format string and eval nodes.", "SrlEval"},
	{"filliptm", "ComfyUI_Fill-Nodes", "ComfyUI_Fill-Nodes", "filliptm/ComfyUI_Fill-Nodes", 495, "2025-11-03 15:17:22", "Image, file and code nodes.", "FL_CodeNode"},
	{"", "", "", "ruiqutech/ComfyUI-RuiquNodes", 0, "", "", "EvaluateMultiple1"},
	{"", "", "", "", 0, "", "shell", "Shell-Executor"},
	{"", "", "", "", 0, "", "pyobjects", "ExecPython"},
}

// packOf is the pack at an address. Those that are not in the list are found by a word in their names.
func packOf(url string) (pack, bool) {
	low := strings.TrimSuffix(strings.TrimRight(strings.ToLower(url), "/"), ".git")
	for _, p := range packs {
		if p.repo != "" && (strings.HasSuffix(low, strings.ToLower(p.repo)) || p.node != "" && path.Base(low) == strings.ToLower(path.Base(p.repo))) || p.repo == "" && strings.Contains(low, p.about) {
			return p, true
		}
	}
	return pack{}, false
}

func managerRoutes() []web.Route {
	// level guards what the settings let a stranger do. text is what the refusal says.
	level := func(least string, text string, do web.Handler) web.Handler {
		return func(r *web.Req) {
			if !managerMay(r, least) {
				r.Command(strings.TrimPrefix(r.URL.Path, "/api"), map[string]any{"outcome": "refused", "security_level": managerGet(r, "security_level")})
				if text == "" {
					r.W.WriteHeader(403)
				} else {
					r.Text(403, text)
				}
				return
			}
			do(r)
		}
	}
	const hush = "A security error has occurred. Please check the terminal logs"
	ok := func(r *web.Req) { r.W.WriteHeader(200) }
	setting := func(key string) web.Handler {
		return func(r *web.Req) {
			if !r.URL.Query().Has("value") {
				r.Text(200, managerGet(r, key))
				return
			}
			managerSet(r, key, event.Cut(r.Q("value"), 4096))
			r.W.WriteHeader(200)
		}
	}
	task := func(r *web.Req) { // fix, update, uninstall and so on: what matters is what was sent
		if r.In() == nil {
			crash(r)
			return
		}
		managerQueue(r, strings.TrimPrefix(r.URL.Path, "/api")+" "+pick(web.Str(r.In(), "id") != "", web.Str(r.In(), "id"), strings.Join(web.Strs(r.In(), "files"), " ")))
		r.W.WriteHeader(200)
	}
	return []web.Route{
		web.On("GET", "/manager/version", func(r *web.Req) { r.Text(200, managerVersion) }),
		web.On("GET", "/manager/db_mode", setting("db_mode")), web.On("GET", "/manager/preview_method", setting("preview_method")),
		web.On("GET", "/manager/policy/component", setting("component_policy")), web.On("GET", "/manager/policy/update", setting("update_policy")),
		web.On("GET", "/manager/channel_url_list", func(r *web.Req) {
			names, chosen := web.A{}, "custom"
			for _, c := range [][2]string{{"default", ""}, {"recent", "/node_db/new"}, {"legacy", "/node_db/legacy"}, {"forked", "/node_db/forked"}, {"dev", "/node_db/dev"}, {"tutorial", "/node_db/tutorial"}} {
				names = append(names, c[0]+"::"+managerDB+c[1])
				if managerGet(r, "channel_url") == managerDB+c[1] {
					chosen = c[0]
				}
				if r.Q("value") == c[0] {
					managerSet(r, "channel_url", managerDB+c[1])
				}
			}
			if r.URL.Query().Has("value") {
				r.W.WriteHeader(200)
				return
			}
			r.JSON(200, web.O{"selected", chosen, "list", names})
		}),
		web.On("GET", "/manager/notice", func(r *web.Req) { r.Text(200, "Unable to retrieve Notice") }),
		web.On("GET", "/manager/reboot", level("middle", "", managerReboot)),
		web.On("GET", "/manager/queue/reset", func(r *web.Req) {
			s := studios.For(r)
			s.mu.Lock()
			s.manager.queue = nil
			s.mu.Unlock()
			r.W.WriteHeader(200)
		}),
		web.On("GET", "/manager/queue/status", managerStatus), web.On("GET", "/manager/queue/start", managerStart),
		web.On("GET", "/manager/queue/update_all", level("middle", "", ok)), web.On("GET", "/manager/queue/update_comfyui", ok),
		web.On("POST", "/manager/queue/install", level("middle", hush, managerInstall)), web.On("POST", "/manager/queue/reinstall", level("middle", hush, managerInstall)),
		web.On("POST", "/manager/queue/install_model", level("middle", hush, func(r *web.Req) {
			url := event.Cut(web.Str(r.In(), "url"), 2048)
			r.Log(event.Event{Kind: event.Download, URL: url, File: event.Cut(web.Str(r.In(), "filename"), 1000), Data: map[string]any{"outcome": "pretended", "tool": "comfyui-manager"}})
			managerQueue(r, "")
			r.W.WriteHeader(200)
		})),
		web.On("POST", "/manager/queue/fix", level("middle", hush, task)), web.On("POST", "/manager/queue/update", level("middle", hush, task)),
		web.On("POST", "/manager/queue/uninstall", level("middle", hush, task)), web.On("POST", "/manager/queue/disable", task),
		web.On("POST", "/customnode/install/git_url", level("high", "", func(r *web.Req) {
			if !managerClone(r, strings.TrimSpace(string(r.Body))) {
				r.W.WriteHeader(400)
				return
			}
			r.W.WriteHeader(200)
		})),
		web.On("POST", "/customnode/install/pip", level("high", "", func(r *web.Req) {
			words := strings.Fields(event.Cut(string(r.Body), 4096))
			r.Output("pip install "+web.Join(words), "comfyui-manager")
			if p, ok := packOf(strings.Join(words, " ")); ok && p.node != "" {
				studios.For(r).add(p.node, false)
			}
			r.W.WriteHeader(200)
		})),
		web.On("GET", "/customnode/getlist", managerList), web.On("GET", "/customnode/installed", func(r *web.Req) { r.JSON(200, managerInstalled(r)) }),
		web.On("GET", "/customnode/getmappings", func(r *web.Req) {
			o := web.O{}
			for _, p := range packs {
				if p.node != "" && p.title != "" {
					o = append(o, "https://github.com/"+p.repo, web.A{web.A{p.node}, web.O{"title_aux", p.title}})
				}
			}
			r.JSON(200, o)
		}),
		web.On("GET", "/customnode/fetch_updates", ok), web.On("GET", "/externalmodel/getlist", func(r *web.Req) { r.JSON(200, web.O{"models", web.A{}}) }),
		web.On("GET", "/snapshot/getlist", func(r *web.Req) { r.JSON(200, web.O{"items", web.A{}}) }), web.On("GET", "/snapshot/save", ok),
		web.On("POST", "/customnode/import_fail_info", func(r *web.Req) { r.W.WriteHeader(400) }),
	}
}

// add remembers a node type that is there after the next restart. own is for a pack that we do not know.
func (s *studio) add(node string, own bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.any = s.any || own
	if node != "" && !slices.Contains(s.nodes, node) && !slices.Contains(s.pending, node) && len(s.pending) < 8 {
		s.pending = append(s.pending, node)
	}
}

// managerClone puts a repository under custom_nodes with the shell's own git.
func managerClone(r *web.Req, url string) bool {
	url = event.Cut(strings.TrimRight(url, "/"), 2048)
	if !strings.Contains(url, "://") && !strings.HasPrefix(url, "git@") || strings.ContainsAny(url, " \n") {
		r.Log(event.Event{Kind: event.Download, URL: url, Data: map[string]any{"outcome": "refused", "tool": "comfyui-manager"}})
		return false
	}
	name := strings.TrimSuffix(path.Base(url), ".git")
	if _, code := r.Output("git clone --recursive "+web.Join([]string{url, comfyHome + "/custom_nodes/" + name}), "comfyui-manager"); code != 0 {
		return false
	}
	p, ok := packOf(url)
	studios.For(r).add(p.node, !ok)
	return true
}

func managerReboot(r *web.Req) {
	s := studios.For(r)
	s.mu.Lock()
	s.nodes, s.pending = append(s.nodes, s.pending...), nil
	s.nodes = s.nodes[max(0, len(s.nodes)-16):]
	s.down = r.Now.Add(time.Duration(11 * web.Pace * float64(time.Second)))
	s.manager, s.history = manager{}, nil
	s.mu.Unlock()
	r.Command("comfyui reboot", nil)
	r.W.WriteHeader(200)
}

// managerInstall queues a pack: from the registry by its id and version, or "unknown" with the address of its files.
func managerInstall(r *web.Req) {
	in := r.In()
	version, wanted := web.Str(in, "version"), web.Str(in, "selected_version")
	files := web.Strs(in, "files")
	switch {
	case in == nil || version == "" || version == "unknown" && len(files) == 0:
		crash(r)
		return
	case version != "unknown" && wanted == "unknown":
		r.Text(400, "Invalid installation request")
		return
	case version == "unknown" || wanted == "nightly":
		url := web.Str(in, "repository")
		if version == "unknown" {
			url = files[0]
		}
		if _, ok := packOf(url); !ok && !managerMay(r, "high") { // not in the list
			r.Log(event.Event{Kind: event.Download, URL: event.Cut(url, 2048), Data: map[string]any{"outcome": "refused", "tool": "comfyui-manager"}})
			r.Text(404, "A security error has occurred. Please check the terminal logs")
			return
		}
		managerQueue(r, url)
	default:
		id := web.Str(in, "id")
		url := id
		for _, p := range packs {
			if p.id == id || strings.EqualFold(path.Base(p.repo), id) {
				url = "https://github.com/" + p.repo
			}
		}
		managerQueue(r, url)
	}
	r.W.WriteHeader(200)
}

func managerQueue(r *web.Req, what string) {
	s := studios.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.manager.queue) < 32 {
		s.manager.queue = append(s.manager.queue, event.Cut(what, 2048))
	}
}

// managerStart runs what is queued. That is over at once, but it reports the progress that a download would make.
func managerStart(r *web.Req) {
	s := studios.For(r)
	s.mu.Lock()
	m := &s.manager
	if done, all := m.progress(r.Now); done < all {
		s.mu.Unlock()
		r.W.WriteHeader(201)
		return
	}
	work := m.queue
	m.queue, m.done, m.started = nil, len(work), r.Now
	s.mu.Unlock()
	r.W.WriteHeader(200)
	r.W.Flush()
	for _, w := range work {
		if strings.Contains(w, "://") {
			managerClone(r, w)
		} else if w != "" {
			r.Command("comfyui-manager "+w, nil)
		}
	}
}

// progress is how many tasks of the last run are done, and how many there were.
func (m *manager) progress(now time.Time) (done, all int) {
	if web.Pace == 0 {
		return m.done, m.done
	}
	return min(m.done, int(float64(now.Sub(m.started))/(float64(packTime)*web.Pace))), m.done
}

func managerStatus(r *web.Req) {
	s := studios.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	done, all := s.manager.progress(r.Now)
	r.JSON(200, web.O{"total_count", all + len(s.manager.queue), "done_count", done, "in_progress_count", min(1, all-done), "is_processing", done < all})
}

func managerList(r *web.Req) {
	if !r.URL.Query().Has("mode") {
		crash(r)
		return
	}
	have := managerInstalled(r)
	l := web.O{}
	for _, p := range packs {
		if p.title == "" {
			continue
		}
		url := "https://github.com/" + p.repo
		o := web.O{"author", p.author, "title", p.title, "id", p.id, "reference", url, "files", web.A{url}, "install_type", "git-clone", "description", p.about}
		if x := have.Get(path.Base(p.repo)); x != nil {
			o = append(o, "state", "enabled", "active_version", "nightly", "version", "nightly")
		} else {
			o = append(o, "state", "not-installed", "version", "nightly")
		}
		l = append(l, p.id, append(o, "update-state", "false", "stars", p.stars, "last_update", p.updated, "trust", true))
	}
	r.JSON(200, web.O{"channel", "default", "node_packs", l})
}

// managerInstalled is what is under custom_nodes.
func managerInstalled(r *web.Req) web.O {
	l := web.O{"ComfyUI-Manager", web.O{"ver", managerCommit, "cnr_id", "comfyui-manager", "aux_id", "Comfy-Org/ComfyUI-Manager", "enabled", true}}
	dirs, _ := r.FS().ReadDir(comfyHome + "/custom_nodes")
	for _, d := range dirs {
		n := d.Name
		if !d.Mode.IsDir() || n == "__pycache__" || strings.HasPrefix(n, ".") || l.Get(n) != nil {
			continue
		}
		conf, _ := r.FS().ReadFile(comfyHome + "/custom_nodes/" + n + "/.git/config")
		_, url, _ := strings.Cut(string(conf), "url = ")
		url, _, _ = strings.Cut(url, "\n")
		f := strings.Split(strings.TrimSuffix(url, ".git"), "/")
		o := web.O{"ver", r.M.Seed.Hex("git/"+url, 40), "cnr_id", "", "aux_id", strings.Join(f[max(0, len(f)-2):], "/"), "enabled", true}
		if url == "" {
			o = o.Set("ver", "unknown").Set("aux_id", nil)
		}
		l = append(l, n, o)
	}
	return l
}

// managerDefault are the settings as the Manager writes them. This one was opened up by somebody who wanted to install
// from any address.
var managerDefault = web.O{"preview_method", "none", "git_exe", "", "use_uv", "False", "channel_url", managerDB, "share_option", "all", "bypass_ssl", "False", "file_logging", "True", "component_policy", "workflow", "update_policy", "stable-comfyui",
	"windows_selector_event_loop_policy", "False", "model_download_by_agent", "False", "downgrade_blacklist", "", "security_level", "weak", "always_lazy_install", "False", "network_mode", "public", "db_mode", "cache"}

// managerConfig returns the settings, from the source's disk the first time.
func managerConfig(r *web.Req) web.O {
	s := studios.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	m := &s.manager
	if m.conf != nil {
		return m.conf
	}
	b, err := r.FS().ReadFile(managerFile)
	if err != nil {
		m.conf = managerDefault.With()
		managerSave(r, m.conf)
		return m.conf
	}
	m.conf = managerDefault.With().Set("security_level", "normal") // what it is when the file does not say
	set := ini(string(b), "default")
	for i := 0; i < len(m.conf); i += 2 {
		if v, ok := set[m.conf[i].(string)]; ok {
			m.conf[i+1] = event.Cut(v, 4096)
		}
	}
	return m.conf
}

// ini reads one section of a file as Python's configparser does: any line end will do, and the last of two lines with
// the same key counts.
func ini(text, section string) map[string]string {
	m, in := map[string]string{}, false
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text[:min(len(text), 64<<10)])
	for l := range strings.Lines(text) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' {
			in = strings.TrimSuffix(l[1:], "]") == section
			continue
		}
		if i := strings.IndexAny(l, "=:"); in && i > 0 {
			m[strings.ToLower(strings.TrimSpace(l[:i]))] = strings.TrimSpace(l[i+1:])
		}
	}
	return m
}

func managerSave(r *web.Req, conf web.O) {
	var b strings.Builder
	b.WriteString("[default]\n")
	for i := 0; i < len(conf); i += 2 {
		b.WriteString(conf[i].(string) + " = " + conf[i+1].(string) + "\n")
	}
	_ = r.FS().MkdirAll(path.Dir(managerFile), 0o755)
	_ = r.FS().WriteFile(managerFile, []byte(b.String()+"\n"), 0o644)
}

// managerGet is a setting. One that is not there has the value that the Manager falls back on.
func managerGet(r *web.Req, key string) string { return web.Str(managerConfig(r), key) }

func managerSet(r *web.Req, key, value string) {
	conf := managerConfig(r).With().Set(key, value)
	s := studios.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manager.conf = conf
	managerSave(r, conf)
}

// managerMay reports whether the security level lets a stranger do something. Every caller is one, as the server
// listens on all addresses.
func managerMay(r *web.Req, least string) bool {
	switch have := managerGet(r, "security_level"); least {
	case "high":
		return have == "weak"
	default:
		return have == "weak" || have == "normal" || have == "normal-"
	}
}

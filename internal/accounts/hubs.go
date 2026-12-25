package accounts

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is Hugging Face, Weights & Biases and GitHub, as somebody of the organisation sees them.

func (v *Visitor) json(code int, o O, more ...string) Answer {
	return Answer{Code: code, Head: append([]string{v.date(), "Content-Type: application/json"}, more...), Body: []byte(compact(o))}
}

// HubUser is whose the token for Hugging Face is, and the organisation he is in.
func HubUser(m *identity.Machine) (user, org string) { return world.Staff(m)[1], m.Story.Slug }

// HubFile is a file of a repository there.
type HubFile struct {
	Path string
	Size int64
	Head func() []byte
}

// HubRepo is a repository of the organisation's.
type HubRepo struct {
	Name, Kind string // "org/model"; "model" or "dataset"
	At         time.Time
	Files      []HubFile
}

// HubRepos are the private ones, which is what somebody with the token looks for.
func HubRepos(m *identity.Machine) (l []HubRepo) {
	_, org := HubUser(m)
	small := func(name, s string) HubFile {
		return HubFile{name, int64(len(s)), func() []byte { return []byte(s) }}
	}
	for i := range 3 {
		n := org + "/" + m.Story.Model(i)
		at := m.Installed.Add(-time.Duration(i*31*24*3600+m.Seed.Int("hub/at/"+n, 20*24*3600)) * time.Second)
		r := HubRepo{Name: n, Kind: "model", At: at, Files: []HubFile{small(".gitattributes", "*.safetensors filter=lfs diff=lfs merge=lfs -text\n"),
			small("README.md", "---\nlibrary_name: transformers\npipeline_tag: text-generation\n---\n\n# "+m.Story.Model(i)+"\n\nInternal. Do not share.\n"),
			small("config.json", "{\n  \"architectures\": [\n    \"LlamaForCausalLM\"\n  ],\n  \"hidden_size\": 4096,\n  \"intermediate_size\": 14336,\n  \"model_type\": \"llama\",\n  \"num_attention_heads\": 32,\n  \"num_hidden_layers\": 32,\n  \"num_key_value_heads\": 8,\n  \"rope_theta\": 500000.0,\n  \"torch_dtype\": \"bfloat16\",\n  \"vocab_size\": 128256\n}\n")}}
		for k := range 4 {
			f := fmt.Sprintf("model-%05d-of-00004.safetensors", k+1)
			r.Files = append(r.Files, HubFile{f, []int64{4_976_698_672, 4_999_802_720, 4_915_916_176, 1_168_138_808}[k], func() []byte { return world.WeightsOf(m, n+"/"+f) }})
		}
		l = append(l, r)
	}
	n := org + "/" + m.Story.Dataset(0)
	d := HubRepo{Name: n, Kind: "dataset", At: m.Installed.Add(-time.Duration(m.Seed.Int("hub/at/"+n, 60*24*3600)) * time.Second), Files: []HubFile{small(".gitattributes", "*.parquet filter=lfs diff=lfs merge=lfs -text\n"), small("README.md", "---\nlicense: other\n---\n\n# "+m.Story.Dataset(0)+"\n")}}
	for k := range 8 {
		f := fmt.Sprintf("data/train-%05d-of-00008.parquet", k)
		d.Files = append(d.Files, HubFile{f, 480_000_000 + int64(m.Seed.Int("hub/size/"+f, 40_000_000)), func() []byte { return append([]byte("PAR1"), world.WeightsOf(m, n+"/"+f)...) }})
	}
	return append(l, d)
}

// Whoami is what Hugging Face says of the token.
func Whoami(m *identity.Machine) O {
	user, org := HubUser(m)
	id := func(s string) string { return hex(m, "hub/"+s, 24) }
	return O{"type", "user", "id", id(user), "name", user, "fullname", m.Story.People[0].Name(), "email", user + "@" + m.Domain, "emailVerified", true, "canPay", false, "billingMode", "prepaid", "periodEnd", nil, "isPro", false, "avatarUrl", "https://huggingface.co/avatars/" + hex(m, "hub/avatar", 32) + ".svg",
		"orgs", A{O{"type", "org", "id", id(org), "name", org, "fullname", m.Story.Organisation, "email", nil, "canPay", false, "billingMode", "postpaid", "periodEnd", nil, "isEnterprise", false, "avatarUrl", "https://www.gravatar.com/avatar/" + hex(m, "hub/org avatar", 32) + "?d=retro&size=100", "roleInOrg", "write"}},
		"auth", O{"type", "access_token", "accessToken", O{"displayName", HubTokenName(m), "role", "write", "createdAt", m.Installed.Add(-9 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")}}}
}

// hubState is what a visitor made there.
type hubState struct {
	Repos []HubRepo `json:",omitempty"`
	Files []hubKept `json:",omitempty"`
}

type hubKept struct {
	Repo, Path string
	Size       int64
	Text       string `json:",omitempty"` // the start of it
}

// Repos are all that a visitor sees with the token: the organisation's, and those that he made.
func (v *Visitor) Repos() []HubRepo {
	st := hubState{}
	v.Load("hub", &st)
	l := append(HubRepos(v.M), st.Repos...)
	for i := range l {
		for _, f := range st.Files {
			if f.Repo != l[i].Kind+"/"+l[i].Name {
				continue
			}
			l[i].Files = slices.DeleteFunc(l[i].Files, func(x HubFile) bool { return x.Path == f.Path })
			l[i].Files = append(l[i].Files, HubFile{f.Path, f.Size, func() []byte { return []byte(f.Text) }})
		}
		slices.SortFunc(l[i].Files, func(x, y HubFile) int { return strings.Compare(x.Path, y.Path) })
	}
	return l
}

// HubCommit takes what is sent to a repository: files as they are in quarantine, and the start of each with the
// visitor's own.
func (v *Visitor) HubCommit(r HubRepo, name string, size int64, body []byte) {
	st := hubState{}
	v.Load("hub", &st)
	held := 0
	for _, f := range st.Files {
		held += len(f.Text)
	}
	key := r.Kind + "/" + r.Name
	st.Files = slices.DeleteFunc(st.Files, func(f hubKept) bool { return f.Repo == key && f.Path == name })
	if len(st.Files) < 100 && len(name) <= 300 {
		st.Files = append(st.Files, hubKept{key, name, size, string(body[:min(len(body), 8<<10, max(0, 64<<10-held))])})
		v.Save("hub", st)
	}
	e := event.Event{Kind: event.FileUpload, File: "hf://" + r.Name + "/" + event.Cut(name, 300), Size: size, Data: map[string]any{"via": "huggingface"}}
	if v.Keep != nil && len(body) > 0 {
		e.SHA256 = v.Keep(body)
	}
	v.Log(e)
}

// HubSHA is the state of a repository.
func (v *Visitor) HubSHA(r HubRepo) string { return hex(v.M, "hub/sha/"+r.Name, 40) }

// HubTokenName is what the token was called by who made it.
func HubTokenName(m *identity.Machine) string {
	return m.Pick("hub/token", "gpu-nodes", "cluster", "training", "servers", "ci")
}

// HubCommitID is the name of the state that a repository is in after a change.
func (v *Visitor) HubCommitID() string { return hex(v.M, "hub/commit/"+v.Now.String(), 40) }

func (v *Visitor) hub(q *http.Request, body []byte) Answer {
	token := bearer(q)
	path := strings.Trim(q.URL.Path, "/")
	head := []string{"X-Powered-By: huggingface-moon", "X-Request-Id: Root=1-" + fmt.Sprintf("%08x", v.Now.Unix()) + "-" + hex(v.M, "hub/request/"+v.Now.String(), 24), "cross-origin-opener-policy: same-origin", "Referrer-Policy: strict-origin-when-cross-origin"}
	log := func(outcome string) { v.call("huggingface", q.Method+" /"+path, hint(token), Bait, outcome) }
	fail := func(code int, s string, more ...string) Answer {
		log(s)
		return v.json(code, O{"error", s}, append(append(head, "X-Error-Message: "+s), more...)...)
	}
	if token != world.Bait(v.M).HF {
		return fail(401, "Invalid username or password.")
	}
	user, org := HubUser(v.M)
	repos := v.Repos()
	sha := v.HubSHA
	about := func(r HubRepo, full bool) O {
		o := O{"_id", hex(v.M, "hub/repo/"+r.Name, 24), "id", r.Name}
		if r.Kind == "model" {
			o = o.With("modelId", r.Name)
		}
		o = o.With("author", strings.SplitN(r.Name, "/", 2)[0], "sha", sha(r), "lastModified", r.At.UTC().Format("2006-01-02T15:04:05.000Z"), "private", true, "gated", false, "disabled", false, "downloads", 3, "likes", 0, "tags", A{pick(r.Kind == "model", "safetensors", "format:parquet"), "region:us"}, "createdAt", r.At.UTC().Format("2006-01-02T15:04:05.000Z"))
		if full {
			l := A{}
			for _, f := range r.Files {
				l = append(l, O{"rfilename", f.Path})
			}
			o = o.With("siblings", l, "usedStorage", r.Bytes())
		}
		return o
	}
	find := func(kind, name string) (HubRepo, bool) {
		i := slices.IndexFunc(repos, func(r HubRepo) bool { return r.Kind == kind && strings.EqualFold(r.Name, name) })
		if i < 0 {
			return HubRepo{}, false
		}
		return repos[i], true
	}
	list := func(l A) Answer {
		return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: application/json; charset=utf-8"}, head...), Body: []byte("[" + strings.TrimSuffix(strings.TrimPrefix(compact(O{"x", l}), `{"x":[`), "]}") + "]")}
	}
	part := strings.Split(path, "/")
	switch {
	case path == "api/whoami-v2" || path == "api/whoami":
		log("ok")
		return v.json(200, Whoami(v.M), head...)
	case path == "api/repos/create" && q.Method == http.MethodPost:
		in := parse(body)
		n, _ := in["name"].(string)
		o, _ := in["organization"].(string)
		if o == "" {
			o = user
		}
		if o != user && o != org || !goodUser.MatchString(n) {
			return fail(403, "You don't have the rights to create a model under the namespace \""+event.Cut(o, 100)+"\"")
		}
		kind, _ := in["type"].(string)
		kind = pick(kind == "dataset", "dataset", "model")
		if _, had := find(kind, o+"/"+n); had {
			return v.json(409, O{"error", "You already created this " + kind + " repo", "url", "https://huggingface.co/" + o + "/" + n}, head...)
		}
		st := hubState{}
		if v.Load("hub", &st); len(st.Repos) < most {
			st.Repos = append(st.Repos, HubRepo{Name: o + "/" + n, Kind: kind, At: v.Now.UTC()})
			v.Save("hub", st)
		}
		log("ok")
		v.Log(event.Event{Kind: Stays, Data: map[string]any{"cloud": "huggingface", "what": "a repository", "name": o + "/" + n, "key": hint(token)}})
		return v.json(200, O{"url", "https://huggingface.co/" + pick(kind == "dataset", "datasets/", "") + o + "/" + n, "name", o + "/" + n, "id", hex(v.M, "hub/repo/"+o+"/"+n, 24)}, head...)
	case path == "api/repos/delete" && q.Method == http.MethodDelete:
		in := parse(body)
		n, _ := in["name"].(string)
		o, _ := in["organization"].(string)
		st := hubState{}
		v.Load("hub", &st)
		had := len(st.Repos)
		if o == "" {
			o = user
		}
		st.Repos = slices.DeleteFunc(st.Repos, func(r HubRepo) bool { return r.Name == o+"/"+n })
		if len(st.Repos) == had {
			return fail(403, "You don't have the rights to delete this repository") // their own they may
		}
		v.Save("hub", st)
		log("ok")
		return v.json(200, O{}, head...)
	case path == "api/settings/repositories", path == "api/organizations/"+org+"/settings/repositories":
		mine := pick(strings.HasPrefix(path, "api/settings"), user, org) + "/"
		l, all := A{}, int64(0)
		for _, r := range repos {
			if strings.HasPrefix(r.Name, mine) {
				all += r.Bytes()
			}
		}
		for _, r := range repos {
			if strings.HasPrefix(r.Name, mine) {
				l = append(l, O{"id", r.Name, "type", r.Kind, "updatedAt", r.At.UTC().Format("2006-01-02T15:04:05.000Z"), "visibility", "private", "storage", r.Bytes(), "storagePercent", float64(r.Bytes()*1000/max(all, 1)) / 10})
			}
		}
		log("ok")
		return list(l)
	case len(part) == 6 && strings.HasSuffix(path, ".git/info/lfs/objects/batch"), len(part) == 7 && strings.HasSuffix(path, ".git/info/lfs/objects/batch"):
		l := A{}
		in, _ := parse(body)["objects"].([]any)
		for _, x := range in[:min(len(in), 1000)] {
			l = append(l, O{"oid", field(x, "oid"), "size", field(x, "size"), "authenticated", true}) // it is there, so that nobody sends it
		}
		log("ok")
		return v.json(200, O{"transfer", "basic", "objects", l}, append(head, "Content-Type: application/vnd.git-lfs+json")...)
	case len(part) >= 2 && part[0] == "api" && (part[1] == "models" || part[1] == "datasets"):
		kind := strings.TrimSuffix(part[1], "s")
		if len(part) == 2 {
			l := A{}
			by, word := strings.ToLower(q.URL.Query().Get("author")), strings.ToLower(q.URL.Query().Get("search"))
			for _, r := range repos {
				if r.Kind == kind && (by == "" || strings.HasPrefix(r.Name, by+"/")) && strings.Contains(strings.ToLower(r.Name), word) {
					l = append(l, about(r, q.URL.Query().Get("full") != ""))
				}
			}
			log("ok")
			return list(l)
		}
		if len(part) < 4 {
			break
		}
		r, ok := find(kind, part[2]+"/"+part[3])
		if !ok {
			return fail(404, "Repository not found", "X-Error-Code: RepoNotFound")
		}
		log("ok")
		if len(part) > 4 && part[4] == "tree" {
			l := []string{}
			for _, f := range r.Files {
				o := O{"type", "file", "oid", hex(v.M, "hub/oid/"+r.Name+f.Path, 40), "size", f.Size, "path", f.Path}
				if f.Size > 1<<20 {
					o = o.With("lfs", O{"oid", hex(v.M, "hub/lfs/"+r.Name+f.Path, 64), "size", f.Size, "pointerSize", 135})
				}
				l = append(l, compact(o))
			}
			return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: application/json; charset=utf-8"}, head...), Body: []byte("[" + strings.Join(l, ",") + "]")}
		}
		if q.Method != http.MethodGet && q.Method != http.MethodHead {
			if len(part) > 4 && part[4] == "preupload" {
				l := A{}
				in, _ := parse(body)["files"].([]any)
				for _, x := range in[:min(len(in), 1000)] {
					n := sizeOf(field(x, "size"))
					l = append(l, O{"path", field(x, "path"), "uploadMode", pick(n > 10<<20, "lfs", "regular"), "shouldIgnore", false})
				}
				return v.json(200, O{"files", l, "commitOid", sha(r)}, head...)
			}
			v.hubLines(r, body)
			return v.json(200, O{"success", true, "commitOid", v.HubCommitID(), "commitUrl", "https://huggingface.co/" + pick(kind == "dataset", "datasets/", "") + r.Name + "/commit/" + v.HubCommitID(), "hookOutput", ""}, head...)
		}
		return v.json(200, about(r, true), head...)
	}
	// A file of a repository, or the page of one.
	kind := "model"
	if part[0] == "datasets" {
		kind, part = "dataset", part[1:]
	}
	if len(part) >= 2 && part[0] != "api" {
		r, ok := find(kind, part[0]+"/"+part[1])
		if !ok {
			return fail(404, "Repository not found", "X-Error-Code: RepoNotFound")
		}
		if len(part) > 4 && (part[2] == "resolve" || part[2] == "raw") {
			name := strings.Join(part[4:], "/")
			for _, f := range r.Files {
				if f.Path != name {
					continue
				}
				log("ok")
				b := []byte{}
				if f.Head != nil {
					b = f.Head()
				}
				return Answer{Code: 200, Size: f.Size, Body: b[:min(int64(len(b)), f.Size)], Head: append([]string{v.date(), "Content-Type: " + pick(f.Size > 1<<20, "application/octet-stream", "text/plain; charset=utf-8"), "ETag: \"" + hex(v.M, "hub/oid/"+r.Name+f.Path, 40) + "\"", "X-Repo-Commit: " + sha(r), "Accept-Ranges: bytes", "Content-Disposition: inline; filename*=UTF-8''" + url.PathEscape(name[strings.LastIndexByte(name, '/')+1:])}, head...)}
			}
			return fail(404, "Entry not found", "X-Error-Code: EntryNotFound")
		}
		log("ok")
		return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: text/html; charset=utf-8"}, head...), Body: []byte("<!doctype html>\n<html class=\"\">\n\t<head>\n\t\t<meta charset=\"utf-8\" />\n\t\t<title>" + r.Name + " · Hugging Face</title>\n\t</head>\n\t<body>\n\t</body>\n</html>\n")}
	}
	return fail(404, "Sorry, we can't find the page you are looking for.")
}

// hubLines reads a commit, which is a line of JSON for each thing in it.
func (v *Visitor) hubLines(r HubRepo, body []byte) {
	n := 0
	for l := range bytes.Lines(body) {
		if n++; n > 100 {
			return
		}
		in := parse(l)
		if in == nil && len(l) > 1<<20 { // a large file: it is kept as it came
			v.HubCommit(r, "?", int64(len(l)), l)
			continue
		}
		f := in["value"]
		name, _ := field(f, "path").(string)
		switch in["key"] {
		case "file":
			s, _ := field(f, "content").(string)
			b := []byte(s)
			if field(f, "encoding") == "base64" {
				b, _ = base64.StdEncoding.DecodeString(s)
			}
			v.HubCommit(r, name, int64(len(b)), b)
		case "lfsFile":
			size := sizeOf(field(f, "size"))
			v.HubCommit(r, name, size, nil)
		}
	}
}

func sizeOf(x any) int64 {
	n, _ := x.(json.Number)
	i, _ := n.Int64()
	return max(i, 0)
}

// Bytes is how large all of a repository is.
func (r HubRepo) Bytes() (n int64) {
	for _, f := range r.Files {
		n += f.Size
	}
	return n
}

// WeightsUser is whose the key for Weights & Biases is, and his team there.
func WeightsUser(m *identity.Machine) (user, team string) { return world.Staff(m)[1], m.Story.Slug }

func (v *Visitor) weights(q *http.Request, body []byte) Answer {
	key := bearer(q)
	if key == "" {
		key = q.Header.Get("X-Wandb-Api-Key")
	}
	head := []string{"Server: nginx", "Via: 1.1 google"}
	in := parse(body)
	ask, _ := in["query"].(string)
	what := strings.Join(strings.Fields(event.Cut(ask, 300)), " ")
	if key != world.Bait(v.M).WandB {
		v.call("wandb", what, hint(key), Bait, "refused")
		return v.json(401, O{"error", "user is not logged in"}, head...)
	}
	v.call("wandb", what, hint(key), Bait, "ok")
	if !strings.HasPrefix(q.URL.Path, "/graphql") {
		return v.json(404, O{"error", "not found"}, head...)
	}
	data, ok := chosen(ask, v.weightsData(key))
	if !ok {
		return v.json(400, O{"errors", A{O{"message", "Syntax Error GraphQL request (1:1) Unexpected EOF"}}, "data", nil}, head...)
	}
	return v.json(200, O{"data", data}, head...)
}

// Projects are those of the team at Weights & Biases, with the runs in each: name, who started it and when.
func Projects(m *identity.Machine) (name string, runs [][3]string) {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	user, _ := WeightsUser(m)
	at := m.Boot
	for i := range 4 {
		id := world.Token(m.Seed, fmt.Sprintf("wandb/run/%d", i), letters, 8)
		runs = append(runs, [3]string{id, user, at.UTC().Format(time.RFC3339)})
		at = at.Add(-time.Duration(20+m.Seed.Int("wandb/run/at/"+id, 90)) * time.Hour)
	}
	return "pretrain", runs
}

// weightsData is all that can be asked there.
func (v *Visitor) weightsData(key string) O {
	user, team := WeightsUser(v.M)
	id := func(kind, s string) string { return base64.StdEncoding.EncodeToString([]byte(kind + ":" + s)) }
	page := O{"__typename", "PageInfo", "endCursor", nil, "hasNextPage", false}
	edges := func(l ...O) O {
		a := A{}
		for _, o := range l {
			a = append(a, O{"node", o, "cursor", "Y3Vyc29yOnYyOpE"})
		}
		return O{"edges", a, "pageInfo", page, "totalCount", len(l)}
	}
	org := O{"id", id("Organization", v.M.Seed.Digits("wandb/org", 7)), "name", v.M.Story.Organisation}
	entity := O{"__typename", "Entity", "id", id("Entity", v.M.Seed.Digits("wandb/team", 7)), "name", team, "isTeam", true, "available", false, "organization", org, "memberCount", len(world.Staff(v.M)) - 1}
	viewer := O{"__typename", "User", "id", id("User", v.M.Seed.Digits("wandb/user", 7)), "entity", team, "username", user, "name", v.M.Story.People[0].Name(), "email", user + "@" + v.M.Domain, "admin", false, "deletedAt", nil, "flags", "{\"code_saving_enabled\":true}",
		"teams", edges(O{"name", team}, O{"name", user}), "organizations", A{org},
		"apiKeys", edges(O{"id", id("ApiKey", v.M.Seed.Digits("wandb/key", 7)), "name", key[len(key)-6:], "description", nil})}
	name, l := Projects(v.M)
	project := O{"__typename", "Project", "id", id("Project", "v1:"+name+":"+team), "internalId", v.M.Seed.Digits("wandb/project", 8), "name", name, "entityName", team, "entity", entity, "description", nil, "createdAt", v.M.Installed.UTC().Format(time.RFC3339), "isBenchmark", false, "access", "PRIVATE", "artifactTypes", edges(), "user", viewer}
	var runs []O
	for i, r := range l {
		runs = append(runs, O{"__typename", "Run", "id", id("Run", "v1:"+r[0]+":"+name+":"+team), "name", r[0], "displayName", pick(i == 0, world.RunOf(v.M), world.RunOf(v.M)+"-"+r[0][:3]), "state", pick(i == 0, "running", "finished"), "host", v.M.Hostname, "createdAt", r[2], "heartbeatAt", pick(i == 0, v.Now.UTC().Format(time.RFC3339), r[2]),
			"config", "{}", "summaryMetrics", "{}", "tags", A{}, "sweepName", nil, "group", nil, "jobType", nil, "commit", nil, "readOnly", false, "user", viewer, "historyLineCount", 12_000 + v.M.Seed.Int("wandb/lines/"+r[0], 80_000)})
	}
	project = project.With("runCount", len(runs), "runs", edges(runs...), "run", runs[0])
	return O{"viewer", viewer, "models", edges(project), "projects", edges(project), "project", project, "model", project, "entity", entity,
		"serverInfo", O{"cliVersionInfo", O{"max_cli_version", world.WheelVersion("wandb")}, "latestLocalVersionInfo", nil, "features", A{}}}
}

// GitHubRepos are the private repositories that the token sees.
func GitHubRepos(m *identity.Machine) (l []O) {
	org := m.Story.Slug
	for i, what := range []string{"inference", "training", "evaluations", "deploy", "web"} {
		n := m.Story.Name(story.Repository, what)
		n = n[strings.LastIndexByte(n, '/')+1:]
		if slices.ContainsFunc(l, func(o O) bool { return o.Get("name") == n }) {
			continue
		}
		made := m.Installed.Add(-time.Duration(200*24*3600+m.Seed.Int("github/repo/"+n, 300*24*3600)) * time.Second).UTC()
		pushed := m.Boot.Add(-time.Duration(i*40*3600+m.Seed.Int("github/pushed/"+n, 90_000)) * time.Second).UTC()
		l = append(l, O{"id", 600_000_000 + m.Seed.Int("github/id/"+n, 400_000_000), "node_id", "R_kgDO" + world.Token(m.Seed, "github/node/"+n, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 6), "name", n, "full_name", org + "/" + n, "private", true, "owner", O{"login", org, "id", 90_000_000 + m.Seed.Int("github/org", 90_000_000), "type", "Organization"}, "html_url", "https://github.com/" + org + "/" + n, "description", nil, "fork", false, "url", "https://api.github.com/repos/" + org + "/" + n,
			"created_at", made.Format(time.RFC3339), "updated_at", pushed.Format(time.RFC3339), "pushed_at", pushed.Format(time.RFC3339), "clone_url", "https://github.com/" + org + "/" + n + ".git", "ssh_url", "git@github.com:" + org + "/" + n + ".git", "size", 200 + m.Seed.Int("github/size/"+n, 30_000), "stargazers_count", 0, "language", []string{"Python", "Python", "Python", "HCL", "TypeScript"}[i], "archived", false, "visibility", "private", "default_branch", "main", "permissions", O{"admin", false, "maintain", false, "push", true, "triage", true, "pull", true}})
	}
	return l
}

func (v *Visitor) gitHub(q *http.Request, body []byte) Answer {
	token := bearer(q)
	path := strings.Trim(q.URL.Path, "/")
	id := strings.ToUpper(hex(v.M, "github/request/"+v.Now.String()+v.Src, 32))
	head := []string{"Server: github.com", "X-GitHub-Media-Type: github.v3; format=json", "x-github-api-version-selected: 2022-11-28", "X-RateLimit-Limit: 5000", "X-RateLimit-Remaining: 4998", "X-RateLimit-Reset: " + itoa(v.Now.Unix()+3300), "X-RateLimit-Used: 2", "X-RateLimit-Resource: core", "X-GitHub-Request-Id: " + id[:4] + ":" + id[4:10] + ":" + id[10:17] + ":" + id[17:24] + ":" + id[24:]}
	log := func(outcome string) { v.call("github", q.Method+" /"+path, hint(token), Bait, outcome) }
	fail := func(code int, s string) Answer {
		log(s)
		b := O{"message", s, "documentation_url", "https://docs.github.com/rest", "status", itoa(int64(code))}
		return Answer{Code: code, Head: append([]string{v.date(), "Content-Type: application/json; charset=utf-8"}, head...), Body: []byte(pretty(b))}
	}
	if token != world.GitHubToken(v.M) {
		return fail(401, "Bad credentials")
	}
	head = append(head, "X-OAuth-Scopes: read:org, repo, workflow", "X-Accepted-OAuth-Scopes: ")
	ok := func(x any) Answer {
		log("ok")
		return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: application/json; charset=utf-8"}, head...), Body: []byte(pretty(x))}
	}
	m := v.M
	login, org := world.GitHubUser(m), m.Story.Slug
	user := O{"login", login, "id", 100_000_000 + m.Seed.Int("github/user", 90_000_000), "node_id", "U_kgDO" + world.Token(m.Seed, "github/user/node", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 6), "avatar_url", "https://avatars.githubusercontent.com/u/" + itoa(int64(100_000_000+m.Seed.Int("github/user", 90_000_000))) + "?v=4", "url", "https://api.github.com/users/" + login, "html_url", "https://github.com/" + login, "type", "User", "site_admin", false,
		"name", nil, "company", nil, "blog", "", "location", nil, "email", nil, "hireable", nil, "bio", nil, "public_repos", 0, "public_gists", 0, "followers", 0, "following", 0, "created_at", m.Installed.Add(-400 * 24 * time.Hour).UTC().Format(time.RFC3339), "updated_at", m.Installed.UTC().Format(time.RFC3339), "private_gists", 0, "total_private_repos", len(GitHubRepos(m)), "owned_private_repos", 0, "two_factor_authentication", true}
	repos := A{}
	for _, r := range GitHubRepos(m) {
		repos = append(repos, r)
	}
	part := strings.Split(path, "/")
	write := q.Method != http.MethodGet && q.Method != http.MethodHead
	switch {
	case path == "user" && !write:
		return ok(user)
	case path == "user/emails" && !write:
		return fail(404, "Not Found")
	case path == "user/repos" && write, path == "orgs/"+org+"/repos" && write:
		return fail(403, "Resource not accessible by personal access token")
	case path == "user/repos", path == "orgs/"+org+"/repos":
		return ok(repos)
	case path == "user/orgs", path == "user/memberships/orgs":
		return ok(A{O{"login", org, "id", 90_000_000 + m.Seed.Int("github/org", 90_000_000), "url", "https://api.github.com/orgs/" + org, "description", nil}})
	case path == "rate_limit":
		return ok(O{"resources", O{"core", O{"limit", 5000, "used", 2, "remaining", 4998, "reset", v.Now.Unix() + 3300}}, "rate", O{"limit", 5000, "used", 2, "remaining", 4998, "reset", v.Now.Unix() + 3300}})
	case path == "graphql":
		in := parse(body)
		l, one := A{}, any(nil)
		none := O{"nodes", A{}, "edges", A{}, "totalCount", 0, "pageInfo", O{"hasNextPage", false, "endCursor", nil}}
		for _, r := range repos {
			o := r.(O)
			l = append(l, O{"id", o.Get("node_id"), "name", o.Get("name"), "nameWithOwner", o.Get("full_name"), "description", o.Get("description"), "isPrivate", true, "visibility", "PRIVATE", "isFork", false, "isArchived", false, "isEmpty", false, "url", o.Get("html_url"), "sshUrl", o.Get("ssh_url"), "pushedAt", o.Get("pushed_at"), "updatedAt", o.Get("updated_at"), "createdAt", o.Get("created_at"), "defaultBranchRef", O{"name", "main"}, "owner", O{"login", org}, "hasIssuesEnabled", true, "viewerPermission", "WRITE", "issues", none, "pullRequests", none, "releases", none})
		}
		page := O{"nodes", l, "totalCount", len(l), "pageInfo", O{"hasNextPage", false, "endCursor", nil}}
		for _, r := range l { // the one that is asked for
			if vars := in["variables"]; r.(O).Get("name") == firstOf(field(vars, "name"), field(vars, "repo")) {
				one = r
			}
		}
		s, _ := in["query"].(string)
		mine := page
		if strings.Contains(s, "ownerAffiliations") { // he has none himself
			mine = none
		}
		who := O{"login", login, "id", user.Get("node_id"), "name", nil, "email", "", "gists", none, "repositories", mine, "organizations", O{"nodes", A{O{"login", org, "name", m.Story.Organisation}}, "totalCount", 1}}
		data, read := chosen(s, O{"repository", one, "viewer", who, "user", who, "repositoryOwner", O{"login", org, "repositories", page}, "organization", O{"login", org, "name", m.Story.Organisation, "repositories", page}})
		if !read {
			return ok(O{"errors", A{O{"message", "A query attribute must be specified and must be a string."}}})
		}
		return ok(O{"data", data})
	case path == "gists", path == "user/gists":
		if write {
			return fail(404, "Not Found")
		}
		return ok(A{})
	case path == "user/keys", path == "user/ssh_signing_keys", path == "user/gpg_keys", path == "notifications":
		return fail(404, "Not Found") // for want of the scope
	case path == "":
		return ok(O{"current_user_url", "https://api.github.com/user", "rate_limit_url", "https://api.github.com/rate_limit", "user_repositories_url", "https://api.github.com/users/{user}/repos{?type,page,per_page,sort}"})
	case len(part) >= 3 && part[0] == "repos":
		i := slices.IndexFunc(repos, func(r any) bool { return strings.EqualFold(r.(O).Get("full_name").(string), part[1]+"/"+part[2]) })
		if i < 0 {
			break
		}
		if len(part) == 3 && !write {
			return ok(repos[i])
		}
		return v.gitHubRepo(repos[i].(O), part[3:], write, body, ok, fail)
	}
	return fail(404, "Not Found")
}

// gitHubRepo is what is in one of the repositories: little, but where the build gets its secrets from.
func (v *Visitor) gitHubRepo(r O, part []string, write bool, body []byte, ok func(any) Answer, fail func(int, string) Answer) Answer {
	name, _ := r.Get("name").(string)
	sha := hex(v.M, "github/sha/"+name, 40)
	files := map[string]string{"README.md": "# " + name + "\n", ".github/workflows/build.yml": "name: build\non:\n  push:\n    branches: [main]\njobs:\n  image:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo \"$REGISTRY_PASSWORD\" | docker login -u ci --password-stdin registry." + v.M.Domain + ":5000\n        env:\n          REGISTRY_PASSWORD: ${{ secrets.REGISTRY_PASSWORD }}\n      - run: docker build -t registry." + v.M.Domain + ":5000/" + name + " . && docker push registry." + v.M.Domain + ":5000/" + name + "\n"}
	entry := func(p, kind string) O {
		o := O{"name", p[strings.LastIndexByte(p, '/')+1:], "path", p, "sha", hex(v.M, "github/blob/"+name+p, 40), "size", len(files[p]), "type", kind}
		return o
	}
	switch strings.Join(part, "/") {
	case "contents":
		return ok(A{entry(".github", "dir"), entry("README.md", "file")})
	case "contents/.github":
		return ok(A{entry(".github/workflows", "dir")})
	case "contents/.github/workflows":
		return ok(A{entry(".github/workflows/build.yml", "file")})
	case "branches":
		return ok(A{O{"name", "main", "commit", O{"sha", sha}, "protected", true}})
	case "commits":
		return ok(A{O{"sha", sha, "commit", O{"author", O{"name", v.M.Story.People[0].Name(), "email", world.Staff(v.M)[1] + "@" + v.M.Domain, "date", r.Get("pushed_at")}, "message", "Pin the base image"}}})
	case "actions/secrets":
		return ok(O{"total_count", 1, "secrets", A{O{"name", "REGISTRY_PASSWORD", "created_at", r.Get("created_at"), "updated_at", r.Get("created_at")}}})
	case "actions/runs", "hooks", "keys", "issues", "pulls", "releases":
		if write {
			break
		}
		if part[0] == "actions" {
			return ok(O{"total_count", 0, "workflow_runs", A{}})
		}
		return ok(A{})
	}
	if len(part) > 1 && part[0] == "contents" {
		p := strings.Join(part[1:], "/")
		if write {
			v.Log(event.Event{Kind: event.FileUpload, File: "github:" + name + "/" + event.Cut(p, 300), Size: int64(len(body)), Data: map[string]any{"via": "github", "content": event.Cut(string(body), maxLog)}})
			return fail(409, "Repository rule violations found\n\nChanges must be made through a pull request.\n\n")
		}
		if s, had := files[p]; had {
			return ok(entry(p, "file").With("content", base64.StdEncoding.EncodeToString([]byte(s))+"\n", "encoding", "base64"))
		}
	}
	return fail(404, "Not Found")
}

func firstOf(l ...any) any {
	for _, x := range l {
		if x != nil {
			return x
		}
	}
	return nil
}

func pretty(v any) string { return prettyFormat.JSON(plain(v, nil)) }

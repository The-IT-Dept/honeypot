package accounts

import (
	"encoding/base64"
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
		"auth", O{"type", "access_token", "accessToken", O{"displayName", m.Pick("hub/token", "gpu-nodes", "cluster", "training", "servers", "ci"), "role", "write", "createdAt", m.Installed.Add(-9 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")}}}
}

type hubState struct {
	Repos []HubRepo `json:",omitempty"`
}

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
	repos := HubRepos(v.M)
	st := hubState{}
	v.Load("hub", &st)
	repos = append(repos, st.Repos...)
	sha := func(r HubRepo) string { return hex(v.M, "hub/sha/"+r.Name, 40) }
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
			o = o.With("siblings", l, "usedStorage", func() (n int64) {
				for _, f := range r.Files {
					n += f.Size
				}
				return n
			}())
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
		if len(st.Repos) < most {
			st.Repos = append(st.Repos, HubRepo{Name: o + "/" + n, Kind: kind, At: v.Now.UTC()})
			v.Save("hub", st)
		}
		log("ok")
		v.Log(event.Event{Kind: Stays, Data: map[string]any{"cloud": "huggingface", "what": "a repository", "name": o + "/" + n, "key": hint(token)}})
		return v.json(200, O{"url", "https://huggingface.co/" + pick(kind == "dataset", "datasets/", "") + o + "/" + n, "name", o + "/" + n, "id", hex(v.M, "hub/repo/"+o+"/"+n, 24)}, head...)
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
			return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: application/json; charset=utf-8"}, head...), Body: []byte("[" + strings.TrimSuffix(strings.TrimPrefix(compact(O{"x", l}), `{"x":[`), "]}") + "]")}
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
			if v.Keep != nil && len(body) > 0 {
				v.Log(event.Event{Kind: event.FileUpload, File: "hf://" + r.Name, Size: int64(len(body)), SHA256: v.Keep(body), Data: map[string]any{"via": "huggingface"}})
			}
			return v.json(200, O{"success", true, "commitOid", hex(v.M, "hub/commit/"+v.Now.String(), 40), "commitUrl", "https://huggingface.co/" + r.Name + "/commit/" + hex(v.M, "hub/commit/"+v.Now.String(), 40), "hookOutput", ""}, head...)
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

// WeightsUser is whose the key for Weights & Biases is, and his team there.
func WeightsUser(m *identity.Machine) (user, team string) { return world.Staff(m)[1], m.Story.Slug }

func (v *Visitor) weights(q *http.Request, body []byte) Answer {
	key := bearer(q)
	if key == "" {
		key = q.Header.Get("X-Wandb-Api-Key")
	}
	user, team := WeightsUser(v.M)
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
	viewer := O{"id", base64.StdEncoding.EncodeToString([]byte("User:" + v.M.Seed.Digits("wandb/user", 7))), "entity", user, "username", user, "name", v.M.Story.People[0].Name(), "email", user + "@" + v.M.Domain, "admin", false, "flags", "{\"code_saving_enabled\":true}",
		"teams", O{"edges", A{O{"node", O{"name", team}}, O{"node", O{"name", user}}}}, "apiKeys", O{"edges", A{O{"node", O{"id", base64.StdEncoding.EncodeToString([]byte("ApiKey:" + v.M.Seed.Digits("wandb/key", 7))), "name", key[len(key)-6:]}}}}}
	data := O{}
	if strings.Contains(ask, "viewer") {
		data = data.With("viewer", viewer)
	}
	if strings.Contains(ask, "serverInfo") {
		data = data.With("serverInfo", O{"cliVersionInfo", O{"max_cli_version", world.WheelVersion("wandb")}, "latestLocalVersionInfo", nil})
	}
	run := O{"node", O{"id", base64.StdEncoding.EncodeToString([]byte("Run:v1:" + world.Token(v.M.Seed, "wandb/run", "abcdefghijklmnopqrstuvwxyz0123456789", 8) + ":pretrain:" + team)), "name", world.Token(v.M.Seed, "wandb/run", "abcdefghijklmnopqrstuvwxyz0123456789", 8), "displayName", world.RunOf(v.M), "state", "finished", "host", v.M.Hostname}}
	project := O{"id", base64.StdEncoding.EncodeToString([]byte("Project:v1:pretrain:" + team)), "name", "pretrain", "entityName", team, "createdAt", v.M.Installed.UTC().Format(time.RFC3339), "isBenchmark", false, "runCount", 1 + v.M.Seed.Int("wandb/runs", 80), "runs", O{"edges", A{run}, "pageInfo", O{"endCursor", nil, "hasNextPage", false}}}
	if strings.Contains(ask, "models(") || strings.Contains(ask, "projects(") || strings.Contains(ask, "projects{") || strings.Contains(ask, "projects {") {
		l := O{"edges", A{O{"node", project, "cursor", "Y3Vyc29yOnYyOpE"}}, "pageInfo", O{"endCursor", nil, "hasNextPage", false}}
		data = data.With("models", l, "projects", l)
	} else if strings.Contains(ask, "project(") {
		data = data.With("project", project)
	}
	if len(data) == 0 {
		return v.json(400, O{"errors", A{O{"message", "Syntax Error GraphQL request (1:1) Unexpected EOF"}}, "data", nil}, head...)
	}
	return v.json(200, O{"data", data}, head...)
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
		return ok(O{"data", O{"viewer", O{"login", login}}})
	case path == "gists", path == "user/gists":
		if write {
			return fail(404, "Not Found")
		}
		return ok(A{})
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

func pretty(v any) string { return prettyFormat.JSON(plain(v, nil)) }
